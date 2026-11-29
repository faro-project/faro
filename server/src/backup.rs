//! `faro-server backup --out FILE.tar` (§4.2 "Backups").
//!
//! Writes one consistent tarball:
//!
//! | Entry | What |
//! |---|---|
//! | `faro.db` | SQLite snapshot made with `VACUUM INTO` (consistent while the server runs) |
//! | `identity.key` | the instance identity: clients pin it, and token hashes derive from it |
//! | `faro.toml` | the config file, if one was given |
//! | `blobs/…` | every ciphertext blob, at its path under the data directory |
//! | `BACKUP-INFO.txt` | version, instance id, time, restore steps |
//!
//! The database is snapshotted **before** the blobs are copied, so every
//! blob the snapshot references is either in the archive or was deleted by
//! retention in between (which would have deleted it anyway). Blobs written
//! after the snapshot may also be included; with no row pointing at them
//! they are swept as orphans after a restore.
//!
//! With Postgres the database is not in the archive: `pg_dump` is the right
//! tool (guidance is printed), and the archive still carries the identity key
//! and blobs, which `pg_dump` cannot.
//!
//! The archive contains the identity key and possibly SMTP credentials, so it
//! is created with mode 0600. The database snapshot is staged in a scratch
//! directory created 0700 (and the snapshot itself is made 0600), so a full
//! copy of the database is never readable by other local users while the
//! backup runs, wherever `--out` points. The finished archive is published
//! without replacing anything that appeared at `--out` meanwhile. Backups follow the retention windows: rotate
//! them (keep at most `blob_days` worth) so deleted data does not live on.

use crate::config::Config;
use crate::db::repo::instance;
use crate::db::{Backend, Db, DbError};
use crate::identity::IDENTITY_FILE;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("{0} does not exist; is this the right data directory? (run `faro-server init`)")]
    NotInitialized(PathBuf),
    #[error("database: {0}")]
    Db(#[from] DbError),
    #[error("database: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("the database has no instance row; run `faro-server init` first")]
    NoInstance,
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("refusing to overwrite existing file {0}")]
    Exists(PathBuf),
    #[error("backup task failed: {0}")]
    Join(String),
    #[error("cannot snapshot the database into {0}: the path must be absolute UTF-8 without control characters")]
    BadSnapshotPath(PathBuf),
    #[error("the database snapshot was not written to {0}")]
    Snapshot(PathBuf),
}

/// The `VACUUM INTO` target inside `scratch`, as a string SQLite will treat
/// as a plain file path: canonical (absolute, no `..`, symlinks resolved),
/// valid UTF-8 (a lossy conversion would snapshot to a different file), free
/// of control characters, and so never starting with `file:`.
fn snapshot_target(scratch: &Path) -> Result<String, BackupError> {
    let dir = std::fs::canonicalize(scratch).map_err(io(scratch))?;
    let target = dir.join("faro.db");
    let bad = || BackupError::BadSnapshotPath(target.clone());
    let s = target.to_str().ok_or_else(bad)?;
    if !target.is_absolute()
        || s.chars().any(char::is_control)
        || s.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("file:"))
    {
        return Err(bad());
    }
    Ok(s.to_owned())
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> BackupError + '_ {
    move |source| BackupError::Io {
        path: path.to_owned(),
        source,
    }
}

/// What was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupReport {
    pub path: PathBuf,
    pub database_included: bool,
    pub blob_files: u64,
    /// Set for Postgres: how to back up the database itself.
    pub postgres_guidance: Option<String>,
}

/// Removes the scratch directory however the backup ends.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub const POSTGRES_GUIDANCE: &str = "This instance uses Postgres, so the database is not in \
    this archive. Back it up with pg_dump, for example:\n\n    \
    pg_dump --format=custom --file=faro-db.dump \"$FARO_DATABASE_URL\"\n\n\
    and restore with pg_restore. Keep the dump together with this archive: the identity key \
    and blobs in it belong to that database.";

/// Write a backup of the instance described by `cfg` to `out`.
pub async fn run(
    cfg: &Config,
    config_path: Option<&Path>,
    out: &Path,
) -> Result<BackupReport, BackupError> {
    if out.exists() {
        return Err(BackupError::Exists(out.to_owned()));
    }
    let identity = cfg.data_dir.join(IDENTITY_FILE);
    if !identity.is_file() {
        return Err(BackupError::NotInitialized(identity));
    }
    if cfg.database_url.is_none() && !cfg.data_dir.join("faro.db").is_file() {
        return Err(BackupError::NotInitialized(cfg.data_dir.join("faro.db")));
    }
    let db = Db::connect(&cfg.database_url()).await?;
    let inst = instance::get(db.pool())
        .await?
        .ok_or(BackupError::NoInstance)?;

    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_owned(),
        _ => PathBuf::from("."),
    };
    let partial = parent.join(format!(
        ".{}.partial",
        out.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "backup.tar".to_owned())
    ));
    sweep_stale(&parent, &partial, STALE_AFTER);
    let scratch_dir = parent.join(format!(".faro-backup-{}", crate::tokens::new_hex_id()));
    // Not `_all`: the random name must be new, so nothing else can have
    // planted a file where the snapshot goes. Private: it holds a full copy
    // of the database.
    create_private_dir(&scratch_dir).map_err(io(&scratch_dir))?;
    let scratch = Scratch(scratch_dir);

    let (snapshot, guidance) = match db.backend() {
        Backend::Sqlite => {
            let snap = snapshot_target(&scratch.0)?;
            // The target is a bound parameter (SQLite accepts any string
            // expression after INTO), so no path text is ever spliced into
            // SQL. `snapshot_target` additionally guarantees an absolute,
            // plain path, because sqlx opens SQLite with URI filenames
            // enabled and a `file:` string would be parsed as a URI.
            sqlx::query("VACUUM INTO $1")
                .bind(snap.as_str())
                .execute(db.pool())
                .await?;
            let snap = PathBuf::from(snap);
            if !snap.is_file() {
                return Err(BackupError::Snapshot(snap));
            }
            make_private(&snap).map_err(io(&snap))?;
            (Some(snap), None)
        }
        Backend::Postgres => (None, Some(POSTGRES_GUIDANCE.to_owned())),
    };
    db.close().await;

    let info = format!(
        "Faro instance backup\n\
         server version: {}\n\
         instance id:    {}\n\
         instance name:  {}\n\
         created (unix ms): {}\n\n\
         Restore:\n\
         1. Stop faro-server.\n\
         2. Delete faro.db, faro.db-wal and faro.db-shm from the data directory. A leftover\n\
            -wal file would be replayed onto the restored database.\n\
         3. Extract into the data directory: tar -xf <this file> -C <data_dir>\n\
            (faro.db is the SQLite database; if you use a custom database_url, move it there.)\n\
         4. Make sure identity.key is mode 0600 and the directory 0700, and that both belong\n\
            to the user faro-server runs as.\n\
         5. Start faro-server. It refuses to start if identity.key does not match the database.\n\
         \n\
         Devices that uploaded after this backup was made raise a chain-gap alert on their\n\
         next upload, and their allies are told. Warn members and allies before restoring.\n\
         See the self-hosting guide, section 9.\n\
         {}\n",
        crate::SERVER_VERSION,
        inst.id,
        inst.name,
        crate::clock::Clock::now_ms(&crate::clock::SystemClock),
        guidance.as_deref().unwrap_or(""),
    );

    let job = TarJob {
        out: out.to_owned(),
        partial,
        snapshot,
        identity,
        config: config_path.map(Path::to_owned),
        blobs: cfg.data_dir.join("blobs"),
        info,
    };
    let blob_files = tokio::task::spawn_blocking(move || job.write())
        .await
        .map_err(|e| BackupError::Join(e.to_string()))??;
    drop(scratch);
    Ok(BackupReport {
        path: out.to_owned(),
        database_included: guidance.is_none(),
        blob_files,
        postgres_guidance: guidance,
    })
}

struct TarJob {
    out: PathBuf,
    partial: PathBuf,
    snapshot: Option<PathBuf>,
    identity: PathBuf,
    config: Option<PathBuf>,
    blobs: PathBuf,
    info: String,
}

impl TarJob {
    fn write(self) -> Result<u64, BackupError> {
        let result = self
            .write_partial()
            .and_then(|n| publish_no_replace(&self.partial, &self.out).map(|()| n));
        if result.is_err() {
            let _ = std::fs::remove_file(&self.partial);
        }
        result
    }

    fn write_partial(&self) -> Result<u64, BackupError> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file: File = opts.open(&self.partial).map_err(io(&self.partial))?;
        let mut tar = tar::Builder::new(file);
        tar.follow_symlinks(false);

        let mut info = tar::Header::new_gnu();
        info.set_size(self.info.len() as u64);
        info.set_mode(0o600);
        info.set_mtime(0);
        info.set_cksum();
        tar.append_data(&mut info, "BACKUP-INFO.txt", self.info.as_bytes())
            .map_err(io(&self.partial))?;

        if let Some(s) = &self.snapshot {
            append_file(&mut tar, s, "faro.db")?;
        }
        append_file(&mut tar, &self.identity, IDENTITY_FILE)?;
        if let Some(c) = &self.config {
            append_file(&mut tar, c, "faro.toml")?;
        }
        let mut n = 0;
        // Canonical layout only: blobs/aa/bb/<id>; the tmp dir is skipped.
        for l1 in sorted_entries(&self.blobs)? {
            if l1 == "tmp" || l1.len() != 2 {
                continue;
            }
            let d1 = self.blobs.join(&l1);
            for l2 in sorted_entries(&d1)? {
                let d2 = d1.join(&l2);
                for name in sorted_entries(&d2)? {
                    if crate::blob::BlobId::parse(&name).is_none() {
                        continue;
                    }
                    let p = d2.join(&name);
                    match append_file(&mut tar, &p, &format!("blobs/{l1}/{l2}/{name}")) {
                        Ok(()) => n += 1,
                        // Deleted by retention while we were copying.
                        Err(BackupError::Io { source, .. })
                            if source.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        let mut file = tar.into_inner().map_err(io(&self.partial))?;
        file.flush().map_err(io(&self.partial))?;
        file.sync_all().map_err(io(&self.partial))?;
        Ok(n)
    }
}

/// Add the file at `path` under `name`, storing the bytes the path leads to.
/// A symlinked `identity.key` or config (a Kubernetes or Docker secret mount
/// is one) would otherwise be archived as a link to a path that doesn't exist
/// after a restore, and the backup would look fine without holding the key.
/// The file is opened (which follows links) and the header is made from the
/// open file, so what is archived is what was read.
fn append_file(tar: &mut tar::Builder<File>, path: &Path, name: &str) -> Result<(), BackupError> {
    let mut f = File::open(path).map_err(io(path))?;
    if !f.metadata().map_err(io(path))?.is_file() {
        return Err(io(path)(std::io::Error::other("not a regular file")));
    }
    tar.append_file(name, &mut f).map_err(io(path))
}

/// How old a leftover must be before a new backup removes it, so a backup
/// that is still running (a slow one, or an overlapping cron job) is left
/// alone.
const STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(3600);

/// Remove what a killed backup (SIGKILL, a container restart) left in
/// `dir`: `.faro-backup-<id>` scratch folders (each holds a full copy of the
/// database) and `.faro-*.partial` archives or `own_partial`, when older than
/// `max_age`. Best effort: failures are ignored.
fn sweep_stale(dir: &Path, own_partial: &Path, max_age: std::time::Duration) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for e in rd.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        let is_dir = name.starts_with(".faro-backup-");
        let is_partial =
            name.ends_with(".partial") && (name.starts_with(".faro-") || e.path() == own_partial);
        if !is_dir && !is_partial {
            continue;
        }
        let Ok(md) = e.path().symlink_metadata() else {
            continue;
        };
        let old = md
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age >= max_age);
        if !old {
            continue;
        }
        if md.is_dir() && is_dir {
            let _ = std::fs::remove_dir_all(e.path());
        } else if md.is_file() && is_partial {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Create a new directory only its owner can enter (0700 on Unix).
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    // `mut` is only needed for the Unix-only `mode` call below.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)
}

/// Restrict a file to its owner (0600 on Unix).
fn make_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Move the finished archive to `out` without ever replacing a file that
/// appeared there since the up-front check: a hard link fails if `out`
/// exists, then the temporary name is dropped. On a filesystem without hard
/// links, fall back to a checked rename.
fn publish_no_replace(partial: &Path, out: &Path) -> Result<(), BackupError> {
    match std::fs::hard_link(partial, out) {
        Ok(()) => {
            std::fs::remove_file(partial).map_err(io(partial))?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(BackupError::Exists(out.to_owned()))
        }
        Err(_) => {
            if out.exists() {
                return Err(BackupError::Exists(out.to_owned()));
            }
            std::fs::rename(partial, out).map_err(io(out))
        }
    }
}

fn sorted_entries(dir: &Path) -> Result<Vec<String>, BackupError> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(dir)(e)),
    };
    let mut v = Vec::new();
    for e in rd {
        let e = e.map_err(io(dir))?;
        if let Some(n) = e.file_name().to_str() {
            v.push(n.to_owned());
        }
    }
    v.sort();
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_target_is_canonical_and_plain() {
        let d = tempfile::tempdir().unwrap();
        let t = snapshot_target(d.path()).unwrap();
        assert!(Path::new(&t).is_absolute());
        assert!(t.ends_with("faro.db"));
        assert!(!t.to_ascii_lowercase().starts_with("file:"));
        // A relative or `..`-laden scratch path is resolved, not passed on.
        let nested = d.path().join("a");
        std::fs::create_dir(&nested).unwrap();
        let dotted = nested.join("..").join("a");
        // Compare as paths, not strings: the separator is `\\` on Windows.
        let resolved = snapshot_target(&dotted).unwrap();
        assert_eq!(resolved, snapshot_target(&nested).unwrap());
        assert_eq!(
            Path::new(&resolved),
            Path::new(&t).parent().unwrap().join("a").join("faro.db")
        );
        assert!(snapshot_target(&d.path().join("missing")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_file_is_archived_as_its_bytes() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real-key");
        std::fs::write(&real, b"seed-bytes").unwrap();
        let link = d.path().join("identity.key");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let out = d.path().join("x.tar");
        let mut tar = tar::Builder::new(File::create(&out).unwrap());
        append_file(&mut tar, &link, "identity.key").unwrap();
        // A directory is refused, not archived empty.
        assert!(append_file(&mut tar, d.path(), "dir").is_err());
        tar.into_inner().unwrap();
        let mut ar = tar::Archive::new(File::open(&out).unwrap());
        let mut e = ar.entries().unwrap().next().unwrap().unwrap();
        assert!(e.header().entry_type().is_file());
        let mut body = String::new();
        std::io::Read::read_to_string(&mut e, &mut body).unwrap();
        assert_eq!(body, "seed-bytes");
    }

    #[test]
    fn sweeping_removes_only_old_backup_leftovers() {
        let d = tempfile::tempdir().unwrap();
        let scratch = d.path().join(".faro-backup-abc");
        std::fs::create_dir(&scratch).unwrap();
        std::fs::write(scratch.join("faro.db"), b"x").unwrap();
        let own = d.path().join(".mine.tar.partial");
        let other = d.path().join(".faro-2026.tar.partial");
        let keep = d.path().join("faro-2026.tar");
        let unrelated = d.path().join(".other.partial");
        for f in [&own, &other, &keep, &unrelated] {
            std::fs::write(f, b"x").unwrap();
        }
        // Fresh: left alone, since a backup may be running.
        sweep_stale(d.path(), &own, STALE_AFTER);
        assert!(scratch.exists() && own.exists() && other.exists());
        sweep_stale(d.path(), &own, std::time::Duration::ZERO);
        assert!(!scratch.exists() && !own.exists() && !other.exists());
        assert!(keep.exists() && unrelated.exists());
    }

    #[test]
    fn publishing_never_replaces_an_existing_file() {
        let d = tempfile::tempdir().unwrap();
        let partial = d.path().join(".b.partial");
        let out = d.path().join("b.tar");
        std::fs::write(&partial, b"new").unwrap();
        std::fs::write(&out, b"someone else's").unwrap();
        assert!(matches!(
            publish_no_replace(&partial, &out),
            Err(BackupError::Exists(_))
        ));
        assert_eq!(std::fs::read(&out).unwrap(), b"someone else's");
        std::fs::remove_file(&out).unwrap();
        publish_no_replace(&partial, &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"new");
        assert!(!partial.exists());
    }

    #[cfg(unix)]
    #[test]
    fn staging_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("scratch");
        create_private_dir(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert!(create_private_dir(&dir).is_err(), "must be new");
        let f = dir.join("faro.db");
        std::fs::write(&f, b"x").unwrap();
        make_private(&f).unwrap();
        let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_target_rejects_control_characters() {
        let d = tempfile::tempdir().unwrap();
        let odd = d.path().join("x\ny");
        std::fs::create_dir(&odd).unwrap();
        assert!(matches!(
            snapshot_target(&odd),
            Err(BackupError::BadSnapshotPath(_))
        ));
    }
}
