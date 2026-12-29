//! The service's protected state directory.
//!
//! | File | Contents | Mode |
//! |---|---|---|
//! | `device.key` | 32-byte Ed25519 seed of the device key | 0600 |
//! | `enrollment.json` | [`Enrollment`]: pinned instance and member keys, device token | 0600 |
//! | `endorsement.json` | the member-signed `DeviceEndorsement`, once verified | 0600 |
//! | `settings.json` | the member settings last announced to allies; in effect when `service.toml` sets none ([`settings_in_effect`]) | 0600 |
//! | `outbox.sqlite3` | `faro_core::Outbox` (ciphertext only) | 0600 |
//! | `service.lock` | empty; [`StateDir::try_lock`] holds an exclusive lock on it | 0600 |
//! | `inbox.key` | 32-byte X25519 secret of the device's inbox key, which block lists are sealed to (BLOCKING.md §6.1) | 0600 |
//! | `inbox_key.json` | the `DeviceInboxKey` for it, signed with the device key, as published | 0600 |
//! | `blocking.json` | `faro_core::blocklist::BlockState`: the delay clock, the waiting unblocks and their unsent events, the choices in force, and the member-signed block list the checkpoint names, in one document written at once | 0600 |
//! | `permissions.json` | the accounts that granted Screen Recording on this enrollment (`never_granted` in `permission_revoked`), those whose Screen Recording was reported off and not yet seen back on (`restored`), and how much of its ten minutes to approve the screen share again after a change of the desktop's each account has used (`runtime::ASKING_MAX_MS`) | 0600 |
//! | `timeline.json` | the current report period's timeline, saved every minute and at every change, so a crash keeps unmonitored time (ARCHITECTURE.md §3.7) | 0600 |
//! | `status.json` | `faro_ipc::status::StatusReport`, what the running service is doing, for `faro-service status` (`runtime::status`) | 0600 |
//! | `update-trust.json`, `update-attempts.json`, `update-artifacts.json`, `updates/`, `update-install.log` | the update channel's trusted metadata, failed installs, installed models and blocklists (`artifacts/`), downloads and the installer's output (`crate::update`) | 0600 |
//! | `dns.json` | `runtime::dns::SavedDns`: each network service's DNS servers from before Faro pointed the computer at its resolver, and the encrypted-DNS firewall's token, written before anything is changed and removed once they are restored (BLOCKING.md §8.2) | 0600 |
//!
//! The directory is 0700 and must be owned by the service's user. Secrets
//! are written atomically (temp file created 0600, fsync, rename, fsync of
//! the directory), so a crash never leaves a half-written key.
//!
//! **Key storage.** The device key is a root-only file on every platform for
//! now. ARCHITECTURE.md §3.6 calls for the macOS Keychain / Secure Enclave,
//! TPM via CNG on Windows and optionally TPM2 on Linux; that is a follow-up,
//! and [`load_device_key`] / [`store_device_key`] are the only functions that
//! would change. The key is never logged: `faro_crypto::SigningKey`'s `Debug`
//! prints only the public half.

use faro_crypto::SigningKey;
use faro_proto::keys::{DeviceEndorsement, Signed};
use faro_proto::DeviceId;
use serde::{de::DeserializeOwned, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const DEVICE_KEY_FILE: &str = "device.key";
pub const ENROLLMENT_FILE: &str = "enrollment.json";
pub const ENDORSEMENT_FILE: &str = "endorsement.json";
pub const SETTINGS_FILE: &str = "settings.json";
/// Locked by whichever process writes the event chain (`run`, `goodbye`).
pub const LOCK_FILE: &str = "service.lock";
/// How often [`StateDir::lock_within`] tries a busy lock again.
const LOCK_POLL: Duration = Duration::from_millis(100);
/// Permissions the service has seen granted, so a revocation made while the
/// service was stopped is still reported (runtime/core.rs).
pub const PERMISSIONS_FILE: &str = "permissions.json";
/// The current report period's activity timeline, so a crash or power cut
/// does not lose it (runtime/journal.rs `SavedTimeline`).
pub const TIMELINE_FILE: &str = "timeline.json";
/// The member's time zone as their instance last named it (an IANA name, as
/// a JSON string): report days start at its midnight across restarts.
pub const REPORT_ZONE_FILE: &str = "report-zone.json";

/// The inbox key's secret ([`DEVICE_KEY_FILE`]'s neighbour).
pub const INBOX_KEY_FILE: &str = "inbox.key";
/// The signed inbox key, as published.
pub const INBOX_KEY_DOC_FILE: &str = "inbox_key.json";
/// The block list state (runtime/blocking.rs).
pub const BLOCK_STATE_FILE: &str = "blocking.json";
/// The system DNS settings to restore (runtime/dns).
pub const DNS_STATE_FILE: &str = "dns.json";

/// What [`StateDir::discard_leftovers`] removes. The database goes before
/// its journal files: SQLite ignores those beside a new database.
const LEFTOVERS: [&str; 4] = [
    ENDORSEMENT_FILE,
    faro_core::outbox::OUTBOX_FILE,
    "outbox.sqlite3-wal",
    "outbox.sqlite3-shm",
];
/// How long it waits for the state lock.
const LEFTOVERS_LOCK_WAIT: Duration = Duration::from_secs(5);

/// The secret files a [`SecretWrap`] protects: the device key and the inbox
/// key. Every other state file is read and written as it is.
pub const WRAPPED_SECRETS: [&str; 2] = [DEVICE_KEY_FILE, INBOX_KEY_FILE];

/// What a wrapped secret file starts with, so it is told apart from a plain
/// one written before wrapping existed (which is then wrapped on its first
/// read).
const WRAPPED_MAGIC: &[u8] = b"FARO-WRAPPED-1\n";

/// Why a [`SecretWrap`] couldn't do what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WrapError {
    /// The key that wrapped the file is gone for good (a reset, a restore
    /// onto another phone, a key the system invalidated). The secret can't
    /// be had again.
    KeyGone,
    /// The wrapping failed now (the key store is busy or broken). Nothing
    /// is lost, and nothing may be written in the clear instead.
    Failed(String),
}

/// A key held outside the state directory (Android's Keystore) that wraps
/// the secret files in [`WRAPPED_SECRETS`] at the one place they are read
/// and written (docs/ANDROID.md §10). Without one, they are plain files with
/// mode 0600, as on a computer.
pub trait SecretWrap: Send + Sync + std::fmt::Debug {
    fn wrap(&self, plain: &[u8]) -> Result<Vec<u8>, WrapError>;
    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, WrapError>;
}

/// Largest state file read back (they are all tiny).
const MAX_STATE_FILE: u64 = 1024 * 1024;
/// Largest [`BLOCK_STATE_FILE`] read back: a list at every limit, with the
/// same names again in the choices in force and in waiting unblocks.
pub const MAX_BLOCK_STATE_FILE: u64 = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("state directory {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("state directory {path} is unsafe: {reason}")]
    Unsafe { path: PathBuf, reason: String },
    /// The key that protects a secret file is gone, so the file can't be
    /// opened and never will be. The device has lost its keys.
    #[error("the key that protects {path} is gone")]
    KeyUnavailable { path: PathBuf },
    /// The key store failed just now. Try again; nothing was changed.
    #[error("state file {path} can't be wrapped or opened now: {reason}")]
    Wrap { path: PathBuf, reason: String },
    #[error("state file {path} is corrupt: {reason}")]
    Corrupt { path: PathBuf, reason: String },
    #[error("this device is not enrolled yet (run `faro-service enroll`)")]
    NotEnrolled,
    #[error("another faro-service (probably the running service) is using {path}; stop it first")]
    Busy { path: PathBuf },
    #[error("this device is already enrolled with {instance} as {device}; remove the state directory to enroll again")]
    AlreadyEnrolled { instance: String, device: DeviceId },
    /// A file of an enrollment that is over is still there and can't be
    /// removed. A new enrollment would take it for its own, so there is none
    /// until it is gone.
    #[error("{path} is left from an earlier enrollment and can't be removed: {source}. Close what is using it, or restart the device, and enroll again")]
    Leftover {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> StateError + '_ {
    move |source| StateError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// What enrollment established, persisted in `enrollment.json`.
pub use faro_client::Enrollment;

/// Handle to the (validated) state directory.
#[derive(Debug, Clone)]
pub struct StateDir {
    path: PathBuf,
    wrap: Option<Arc<dyn SecretWrap>>,
    /// The state lock, held as long as this handle or a clone of it is
    /// ([`StateDir::holding`]).
    held: Option<Arc<StateLock>>,
}

impl StateDir {
    /// Open `path`, creating it with mode 0700 if missing.
    ///
    /// On Unix an existing directory must be owned by the current user and
    /// not be a symlink; group/other permission bits are removed (with a
    /// warning) rather than refused, since an installer or a `cp -r` may have
    /// widened them.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StateError> {
        Self::open_with(path, None)
    }

    /// [`Self::open`], with the secret files in [`WRAPPED_SECRETS`] wrapped
    /// by `wrap`. A plain file left from before is wrapped the first time it
    /// is read: wrapped, opened again and compared, and only then does it
    /// replace the plain one.
    pub fn open_with(
        path: impl Into<PathBuf>,
        wrap: Option<Arc<dyn SecretWrap>>,
    ) -> Result<Self, StateError> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(StateError::Unsafe {
                path,
                reason: "must be an absolute path".into(),
            });
        }
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut b = fs::DirBuilder::new();
                b.recursive(true);
                #[cfg(unix)]
                std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
                b.create(&path).map_err(io_err(&path))?;
            }
            Err(e) => return Err(io_err(&path)(e)),
        }
        secure_dir(&path)?;
        Ok(StateDir {
            path,
            wrap,
            held: None,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// The wrapper for `name`, if it is one of the wrapped secrets.
    fn wrap_for(&self, name: &str) -> Option<&Arc<dyn SecretWrap>> {
        self.wrap
            .as_ref()
            .filter(|_| WRAPPED_SECRETS.contains(&name))
    }

    fn wrap_error(&self, name: &str, e: WrapError) -> StateError {
        let path = self.file(name);
        match e {
            WrapError::KeyGone => StateError::KeyUnavailable { path },
            WrapError::Failed(reason) => StateError::Wrap { path, reason },
        }
    }

    /// Atomically write `bytes` to `name` with mode 0600. A wrapped secret
    /// is wrapped and opened again to check it before anything is replaced;
    /// if that fails it is an error and the old file stays: a secret is
    /// never written in the clear instead.
    pub fn write_secret(&self, name: &str, bytes: &[u8]) -> Result<(), StateError> {
        let Some(w) = self.wrap_for(name) else {
            return self.write_raw(name, bytes);
        };
        let wrapped = w.wrap(bytes).map_err(|e| self.wrap_error(name, e))?;
        let back = w.unwrap(&wrapped).map_err(|e| self.wrap_error(name, e))?;
        if back.as_slice() != bytes {
            return Err(StateError::Wrap {
                path: self.file(name),
                reason: "the wrapped copy did not open to the same bytes".into(),
            });
        }
        let mut out = Zeroizing::new(Vec::with_capacity(WRAPPED_MAGIC.len() + wrapped.len()));
        out.extend_from_slice(WRAPPED_MAGIC);
        out.extend_from_slice(&wrapped);
        self.write_raw(name, &out)
    }

    fn write_raw(&self, name: &str, bytes: &[u8]) -> Result<(), StateError> {
        let target = self.file(name);
        let suffix: [u8; 8] = faro_crypto::random_bytes();
        let tmp = self.file(&format!(".{name}.tmp-{}", hex::encode(suffix)));
        let result = (|| {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            let mut f = opts.open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &target)?;
            sync_dir(&self.path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result.map_err(io_err(&target))
    }

    /// Read `name`, or `None` if it does not exist. Loose permissions are
    /// tightened to 0600.
    pub fn read_secret(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StateError> {
        self.read_secret_within(name, MAX_STATE_FILE)
    }

    /// [`Self::read_secret`] for a file that may be up to `max` bytes.
    pub fn read_secret_within(
        &self,
        name: &str,
        max: u64,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, StateError> {
        let path = self.file(name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_err(&path)(e)),
        };
        if !meta.is_file() {
            return Err(StateError::Unsafe {
                path,
                reason: "not a regular file".into(),
            });
        }
        if meta.len() > max {
            return Err(StateError::Corrupt {
                path,
                reason: "file is too large".into(),
            });
        }
        tighten_file(&path, &meta)?;
        let bytes = Zeroizing::new(fs::read(&path).map_err(io_err(&path))?);
        let Some(w) = self.wrap_for(name) else {
            if WRAPPED_SECRETS.contains(&name) && bytes.starts_with(WRAPPED_MAGIC) {
                // Wrapped by a build that had a key store; this one has none.
                return Err(StateError::KeyUnavailable { path });
            }
            return Ok(Some(bytes));
        };
        match bytes.strip_prefix(WRAPPED_MAGIC) {
            Some(wrapped) => w
                .unwrap(wrapped)
                .map(Some)
                .map_err(|e| self.wrap_error(name, e)),
            None => {
                // A plain file from before wrapping: wrap it now, which checks
                // the wrapped copy before it replaces this one.
                self.write_secret(name, &bytes)?;
                Ok(Some(bytes))
            }
        }
    }

    pub fn exists(&self, name: &str) -> bool {
        self.file(name).exists()
    }

    /// Remove `name`; a missing file is not an error.
    pub fn remove(&self, name: &str) -> Result<(), StateError> {
        let path = self.file(name);
        match fs::remove_file(&path) {
            Ok(()) => sync_dir(&self.path).map_err(io_err(&path)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err(&path)(e)),
        }
    }

    pub fn write_json<T: Serialize>(&self, name: &str, value: &T) -> Result<(), StateError> {
        let bytes =
            Zeroizing::new(
                serde_json::to_vec_pretty(value).map_err(|e| StateError::Corrupt {
                    path: self.file(name),
                    reason: e.to_string(),
                })?,
            );
        self.write_secret(name, &bytes)
    }

    pub fn read_json<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>, StateError> {
        self.read_json_within(name, MAX_STATE_FILE)
    }

    /// [`Self::read_json`] for a file that may be up to `max` bytes.
    pub fn read_json_within<T: DeserializeOwned>(
        &self,
        name: &str,
        max: u64,
    ) -> Result<Option<T>, StateError> {
        let Some(bytes) = self.read_secret_within(name, max)? else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| StateError::Corrupt {
                path: self.file(name),
                reason: e.to_string(),
            })
    }

    /// Take the exclusive lock that every writer of the event chain holds.
    ///
    /// The outbox has no lock of its own, and two processes appending to it
    /// would each sign a different event with the same `seq`: a forked
    /// chain, which the instance reports to allies as tamper. `run` holds
    /// the lock for its lifetime and `goodbye` for its own, so a `goodbye`
    /// can't be written while the service is still running. Both hold it
    /// until their last connection to the outbox has closed, which can be
    /// after they return, so whoever holds the lock may remove the files.
    /// The OS releases it when the process exits, however it exits.
    ///
    /// Returns [`StateError::Busy`] if somebody else holds it.
    pub fn try_lock(&self) -> Result<StateLock, StateError> {
        let path = self.file(LOCK_FILE);
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let file = opts.open(&path).map_err(io_err(&path))?;
        match file.try_lock() {
            Ok(()) => Ok(StateLock { _file: file }),
            Err(fs::TryLockError::WouldBlock) => Err(StateError::Busy { path }),
            Err(fs::TryLockError::Error(e)) => Err(io_err(&path)(e)),
        }
    }

    /// [`Self::try_lock`], tried again until `wait` has passed: whoever
    /// holds it may be stopping.
    pub async fn lock_within(&self, wait: Duration) -> Result<StateLock, StateError> {
        let deadline = Instant::now() + wait;
        loop {
            match self.try_lock() {
                Err(StateError::Busy { .. }) if Instant::now() < deadline => {
                    tokio::time::sleep(LOCK_POLL).await;
                }
                r => return r,
            }
        }
    }

    /// This handle with `lock` in it: the lock is released when the last
    /// clone is dropped. Whoever may still write here, or has a file here
    /// open, keeps a clone, so that a task that outlives the service it
    /// belonged to (one that was aborted, or an SQLite call that can't be)
    /// keeps everybody else out until it is done.
    pub(crate) fn holding(mut self, lock: StateLock) -> StateDir {
        self.held = Some(Arc::new(lock));
        self
    }

    /// Remove what an enrollment that is over left where the next would take
    /// it for its own: its event log (the outbox), which refuses any other
    /// device, and its endorsement. Something is left when clearing the
    /// enrollment was cut short or a file couldn't be removed. Nothing in it
    /// can be sent any more: the record with the device's token is gone.
    ///
    /// An error, and nothing may enroll, if one can't be removed. Does
    /// nothing if the device is enrolled.
    pub(crate) async fn discard_leftovers(&self) -> Result<(), StateError> {
        let any = || LEFTOVERS.iter().any(|n| self.exists(n));
        if self.exists(ENROLLMENT_FILE) || !any() {
            return Ok(());
        }
        let _lock = self.lock_within(LEFTOVERS_LOCK_WAIT).await?;
        if self.exists(ENROLLMENT_FILE) {
            return Ok(());
        }
        for name in LEFTOVERS {
            match self.remove(name) {
                Ok(()) => {}
                Err(StateError::Io { path, source }) => {
                    return Err(StateError::Leftover { path, source })
                }
                Err(e) => return Err(e),
            }
        }
        tracing::warn!("removed the event log an earlier enrollment left behind");
        Ok(())
    }

    /// The enrollment record, or [`StateError::NotEnrolled`].
    pub fn enrollment(&self) -> Result<Enrollment, StateError> {
        self.read_json(ENROLLMENT_FILE)?
            .ok_or(StateError::NotEnrolled)
    }

    /// The verified endorsement, if this device has been endorsed.
    pub fn endorsement(&self) -> Result<Option<Signed<DeviceEndorsement>>, StateError> {
        self.read_json(ENDORSEMENT_FILE)
    }
}

/// An exclusive hold on the state directory; released on drop.
#[derive(Debug)]
pub struct StateLock {
    _file: fs::File,
}

/// Generate a fresh device key and store it, replacing any previous one.
///
/// Called at the start of every enrollment: a key from an earlier attempt
/// may already be registered with an instance (and rejected as in use), and
/// a device key is never reused across enrollments.
pub fn store_device_key(dir: &StateDir) -> Result<SigningKey, StateError> {
    let key = SigningKey::generate();
    let seed = key.to_bytes();
    dir.write_secret(DEVICE_KEY_FILE, seed.as_ref())?;
    Ok(key)
}

/// The member settings the service runs with.
///
/// Settings set in `service.toml` win. Without them the device keeps the
/// settings it last announced to allies, so a default that changes in a new
/// release (`medium` flags became `urgent`) applies to new devices only and
/// never moves an existing device's mapping behind the member's back. A
/// device that has announced nothing yet, or whose `settings.json` can't be
/// read, starts from the defaults; startup then announces any difference.
pub fn settings_in_effect(
    dir: &StateDir,
    configured: Option<&faro_core::MemberSettings>,
) -> faro_core::MemberSettings {
    if let Some(s) = configured {
        return s.clone();
    }
    match dir.read_json(SETTINGS_FILE) {
        Ok(stored) => stored.unwrap_or_default(),
        Err(e) => {
            tracing::warn!(error = %e, "stored settings unreadable; using the defaults");
            faro_core::MemberSettings::default()
        }
    }
}

/// Load the device key.
pub fn load_device_key(dir: &StateDir) -> Result<SigningKey, StateError> {
    let bytes = dir
        .read_secret(DEVICE_KEY_FILE)?
        .ok_or(StateError::NotEnrolled)?;
    let seed: Zeroizing<[u8; 32]> =
        Zeroizing::new(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| StateError::Corrupt {
                    path: dir.file(DEVICE_KEY_FILE),
                    reason: "device key must be exactly 32 bytes".into(),
                })?,
        );
    Ok(SigningKey::from_bytes(&seed))
}

#[cfg(unix)]
fn secure_dir(path: &Path) -> Result<(), StateError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = fs::symlink_metadata(path).map_err(io_err(path))?;
    let unsafe_dir = |reason: String| StateError::Unsafe {
        path: path.to_path_buf(),
        reason,
    };
    if meta.file_type().is_symlink() {
        return Err(unsafe_dir("is a symlink".into()));
    }
    if !meta.is_dir() {
        return Err(unsafe_dir("is not a directory".into()));
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(unsafe_dir(format!(
            "owned by uid {}, expected {euid}",
            meta.uid()
        )));
    }
    if meta.mode() & 0o077 != 0 {
        tracing::warn!(path = %path.display(), mode = format!("{:o}", meta.mode() & 0o7777),
            "state directory was accessible to others; restricting to 0700");
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(io_err(path))?;
    }
    Ok(())
}

/// Windows: the state directory gets a protected SYSTEM + Administrators
/// DACL (§3.3 Windows) whenever a privileged process opens it, the
/// service or an administrator's `enroll`, `status` or `goodbye`. That
/// covers a directory an elevated command created before the service
/// ever ran, which would otherwise inherit `C:\ProgramData`'s default
/// ACL (readable, and creatable-in, by every user). `protect_state_dir`
/// refuses a reparse point anywhere in the tree and resets every child to
/// inherit, so it also repairs a key file someone loosened. It is applied
/// on every open rather than only when something looks wrong, because a
/// read grant is as bad as a write grant for the device key.
///
/// Unprivileged development runs (`--state-dir` in a temp folder, the
/// tests) keep their ACL: a SYSTEM/Administrators-only DACL would lock
/// the user who runs them out of their own state.
#[cfg(windows)]
fn secure_dir(path: &Path) -> Result<(), StateError> {
    use faro_platform_windows::acl;
    let meta = fs::symlink_metadata(path).map_err(io_err(path))?;
    let unsafe_dir = |reason: String| StateError::Unsafe {
        path: path.to_path_buf(),
        reason,
    };
    if meta.file_type().is_symlink() {
        return Err(unsafe_dir("is a symlink".into()));
    }
    if !meta.is_dir() {
        return Err(unsafe_dir("is not a directory".into()));
    }
    if acl::running_as_system() || acl::running_elevated() {
        acl::protect_state_dir(path).map_err(|e| {
            unsafe_dir(format!(
                "cannot restrict it to SYSTEM and Administrators: {e}"
            ))
        })?;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn secure_dir(path: &Path) -> Result<(), StateError> {
    let meta = fs::symlink_metadata(path).map_err(io_err(path))?;
    if !meta.is_dir() {
        return Err(StateError::Unsafe {
            path: path.to_path_buf(),
            reason: "is not a directory".into(),
        });
    }
    Ok(())
}

#[cfg(unix)]
fn tighten_file(path: &Path, meta: &fs::Metadata) -> Result<(), StateError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if meta.mode() & 0o077 != 0 {
        tracing::warn!(path = %path.display(), "state file was accessible to others; restricting to 0600");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(io_err(path))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn tighten_file(_path: &Path, _meta: &fs::Metadata) -> Result<(), StateError> {
    Ok(())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use faro_proto::{InstanceId, SignPublicKey, UserId};

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(p).unwrap().mode() & 0o7777
    }

    /// A key store for tests: "wraps" by XOR, and can lose its key or fail.
    #[derive(Debug, Default)]
    struct TestWrap {
        gone: std::sync::atomic::AtomicBool,
        broken: std::sync::atomic::AtomicBool,
    }

    impl TestWrap {
        fn state(&self) -> Result<(), WrapError> {
            use std::sync::atomic::Ordering::SeqCst;
            if self.gone.load(SeqCst) {
                return Err(WrapError::KeyGone);
            }
            if self.broken.load(SeqCst) {
                return Err(WrapError::Failed("the key store is busy".into()));
            }
            Ok(())
        }
    }

    impl SecretWrap for TestWrap {
        fn wrap(&self, plain: &[u8]) -> Result<Vec<u8>, WrapError> {
            self.state()?;
            Ok(plain.iter().map(|b| b ^ 0x5a).collect())
        }
        fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, WrapError> {
            self.state()?;
            Ok(Zeroizing::new(wrapped.iter().map(|b| b ^ 0x5a).collect()))
        }
    }

    fn wrapped_dir() -> (tempfile::TempDir, Arc<TestWrap>, StateDir) {
        let tmp = tempfile::tempdir().unwrap();
        let wrap = Arc::new(TestWrap::default());
        let dir = StateDir::open_with(tmp.path().join("state"), Some(wrap.clone())).unwrap();
        (tmp, wrap, dir)
    }

    #[test]
    fn wrapped_secrets_are_not_on_disk_in_the_clear() {
        let (_tmp, _wrap, dir) = wrapped_dir();
        let seed = [7u8; 32];
        dir.write_secret(DEVICE_KEY_FILE, &seed).unwrap();
        let on_disk = fs::read(dir.file(DEVICE_KEY_FILE)).unwrap();
        assert!(on_disk.starts_with(WRAPPED_MAGIC));
        assert!(
            !on_disk.windows(32).any(|w| w == seed),
            "the seed is in the file"
        );
        assert_eq!(
            dir.read_secret(DEVICE_KEY_FILE)
                .unwrap()
                .unwrap()
                .as_slice(),
            seed
        );
        // Other files are as they were.
        dir.write_secret("x", b"hello").unwrap();
        assert_eq!(fs::read(dir.file("x")).unwrap(), b"hello");
    }

    #[test]
    fn a_plain_secret_is_wrapped_on_its_first_read() {
        let (tmp, wrap, dir) = wrapped_dir();
        let seed = [9u8; 32];
        // What an earlier build wrote: no wrapper.
        let plain_dir = StateDir::open(tmp.path().join("state")).unwrap();
        plain_dir.write_secret(INBOX_KEY_FILE, &seed).unwrap();
        assert_eq!(fs::read(dir.file(INBOX_KEY_FILE)).unwrap(), seed);
        // A wrapper that is broken now leaves the plain file alone and fails.
        wrap.broken.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            dir.read_secret(INBOX_KEY_FILE),
            Err(StateError::Wrap { .. })
        ));
        assert_eq!(fs::read(dir.file(INBOX_KEY_FILE)).unwrap(), seed);
        wrap.broken
            .store(false, std::sync::atomic::Ordering::SeqCst);
        // Working again: read as it was, and replaced by the wrapped copy.
        assert_eq!(
            dir.read_secret(INBOX_KEY_FILE).unwrap().unwrap().as_slice(),
            seed
        );
        let on_disk = fs::read(dir.file(INBOX_KEY_FILE)).unwrap();
        assert!(on_disk.starts_with(WRAPPED_MAGIC));
        assert!(!on_disk.windows(32).any(|w| w == seed));
    }

    #[test]
    fn a_failing_wrapper_never_writes_a_secret_in_the_clear() {
        let (_tmp, wrap, dir) = wrapped_dir();
        dir.write_secret(DEVICE_KEY_FILE, &[1u8; 32]).unwrap();
        let before = fs::read(dir.file(DEVICE_KEY_FILE)).unwrap();
        wrap.broken.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            dir.write_secret(DEVICE_KEY_FILE, &[2u8; 32]),
            Err(StateError::Wrap { .. })
        ));
        assert_eq!(fs::read(dir.file(DEVICE_KEY_FILE)).unwrap(), before);
        // And with no file yet: still none.
        assert!(dir.write_secret(INBOX_KEY_FILE, &[3u8; 32]).is_err());
        assert!(!dir.exists(INBOX_KEY_FILE));
    }

    #[test]
    fn a_lost_key_is_told_apart_from_a_failing_one() {
        let (_tmp, wrap, dir) = wrapped_dir();
        dir.write_secret(DEVICE_KEY_FILE, &[1u8; 32]).unwrap();
        wrap.gone.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            dir.read_secret(DEVICE_KEY_FILE),
            Err(StateError::KeyUnavailable { .. })
        ));
        assert!(matches!(
            load_device_key(&dir),
            Err(StateError::KeyUnavailable { .. })
        ));
    }

    #[test]
    fn a_dir_with_no_wrapper_refuses_a_wrapped_file_instead_of_misreading_it() {
        let (tmp, _wrap, dir) = wrapped_dir();
        dir.write_secret(DEVICE_KEY_FILE, &[1u8; 32]).unwrap();
        let plain = StateDir::open(tmp.path().join("state")).unwrap();
        assert!(matches!(
            plain.read_secret(DEVICE_KEY_FILE),
            Err(StateError::KeyUnavailable { .. })
        ));
    }

    #[test]
    fn stored_settings_outlive_a_new_default() {
        use faro_core::{MemberSettings, UrgencyPolicy};
        use faro_proto::Urgency;
        let tmp = tempfile::tempdir().unwrap();
        let dir = StateDir::open(tmp.path().join("state")).unwrap();
        // A new device starts from the defaults: medium flags are urgent.
        let fresh = settings_in_effect(&dir, None);
        assert_eq!(fresh, MemberSettings::default());
        assert_eq!(fresh.urgency().medium(), Urgency::Urgent);
        // A device that announced the old default (medium = normal) keeps it.
        dir.write_secret(
            SETTINGS_FILE,
            br#"{"capture_mean_secs":60,"urgency":{"low":"none","medium":"normal","high":"urgent"}}"#,
        )
        .unwrap();
        let kept = settings_in_effect(&dir, None);
        assert_eq!(kept.urgency().medium(), Urgency::Normal);
        // `service.toml` still wins when it sets the member settings.
        let configured =
            MemberSettings::new(90, UrgencyPolicy::default(), false, false, None).unwrap();
        assert_eq!(settings_in_effect(&dir, Some(&configured)), configured);
        // Unreadable (here: below the floor) falls back to the defaults.
        dir.write_secret(
            SETTINGS_FILE,
            br#"{"capture_mean_secs":60,"urgency":{"low":"none","medium":"none","high":"urgent"}}"#,
        )
        .unwrap();
        assert_eq!(settings_in_effect(&dir, None), MemberSettings::default());
    }

    #[test]
    fn creates_private_dir_and_secret_files() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = StateDir::open(tmp.path().join("a/b/state")).unwrap();
        #[cfg(unix)]
        assert_eq!(mode(dir.path()), 0o700);
        dir.write_secret("x", b"hello").unwrap();
        #[cfg(unix)]
        assert_eq!(mode(&dir.file("x")), 0o600);
        assert_eq!(dir.read_secret("x").unwrap().unwrap().as_slice(), b"hello");
        assert!(dir.read_secret("missing").unwrap().is_none());
        // No temp files left behind.
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("x")]);
    }

    #[cfg(unix)]
    #[test]
    fn tightens_loose_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("state");
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        let dir = StateDir::open(&p).unwrap();
        assert_eq!(mode(&p), 0o700);
        fs::write(dir.file("f"), b"1").unwrap();
        fs::set_permissions(dir.file("f"), fs::Permissions::from_mode(0o644)).unwrap();
        dir.read_secret("f").unwrap();
        assert_eq!(mode(&dir.file("f")), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_state_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(
            StateDir::open(&link),
            Err(StateError::Unsafe { .. })
        ));
        assert!(matches!(
            StateDir::open("relative"),
            Err(StateError::Unsafe { .. })
        ));
    }

    #[test]
    fn device_key_roundtrip_and_corruption() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = StateDir::open(tmp.path().join("s")).unwrap();
        assert!(matches!(
            load_device_key(&dir),
            Err(StateError::NotEnrolled)
        ));
        let k = store_device_key(&dir).unwrap();
        assert_eq!(load_device_key(&dir).unwrap().public(), k.public());
        let k2 = store_device_key(&dir).unwrap();
        assert_ne!(k.public(), k2.public(), "a fresh key every enrollment");
        dir.write_secret(DEVICE_KEY_FILE, b"short").unwrap();
        assert!(matches!(
            load_device_key(&dir),
            Err(StateError::Corrupt { .. })
        ));
    }

    #[test]
    fn the_lock_is_exclusive_until_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = StateDir::open(tmp.path().join("state")).unwrap();
        let held = dir.try_lock().unwrap();
        // A second open file description (as another process would have)
        // is refused, not blocked.
        let again = StateDir::open(dir.path()).unwrap();
        assert!(matches!(again.try_lock(), Err(StateError::Busy { .. })));
        drop(held);
        let _second = again.try_lock().expect("free once the first is dropped");
        #[cfg(unix)]
        assert_eq!(mode(&dir.file(LOCK_FILE)), 0o600);
    }

    #[test]
    fn the_lock_is_held_as_long_as_any_clone_of_the_handle() {
        let tmp = tempfile::tempdir().unwrap();
        let other = StateDir::open(tmp.path().join("state")).unwrap();
        let dir = other.clone();
        let lock = dir.try_lock().unwrap();
        let dir = dir.holding(lock);
        let task = dir.clone();
        drop(dir);
        assert!(matches!(other.try_lock(), Err(StateError::Busy { .. })));
        drop(task);
        assert!(other.try_lock().is_ok());
    }

    #[tokio::test]
    async fn leftovers_go_before_an_enrollment_and_never_while_enrolled() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = StateDir::open(tmp.path().join("state")).unwrap();
        let fill = || {
            for n in LEFTOVERS {
                fs::write(dir.file(n), "old").unwrap();
            }
        };
        fill();
        fs::write(dir.file(DNS_STATE_FILE), "{}").unwrap();
        dir.write_secret(ENROLLMENT_FILE, b"{}").unwrap();
        dir.discard_leftovers().await.unwrap();
        assert!(LEFTOVERS.iter().all(|n| dir.exists(n)), "enrolled");
        dir.remove(ENROLLMENT_FILE).unwrap();
        dir.discard_leftovers().await.unwrap();
        assert!(!LEFTOVERS.iter().any(|n| dir.exists(n)));
        assert!(dir.exists(DNS_STATE_FILE), "still needed to restore DNS");

        // One that can't be removed (a directory, as an open file is on
        // Windows) is an error, not passed over.
        fs::create_dir(dir.file(LEFTOVERS[1])).unwrap();
        let e = dir.discard_leftovers().await.unwrap_err();
        assert!(matches!(e, StateError::Leftover { .. }), "{e}");
    }

    #[test]
    fn enrollment_debug_redacts_token() {
        let e = Enrollment {
            instance_url: "https://a.example/".into(),
            instance_id: InstanceId::new("inst_a"),
            instance_name: "A".into(),
            instance_identity_pubkey: SignPublicKey([1; 32]),
            device_id: DeviceId::new("dev_a"),
            device_token: "super-secret-token".into(),
            member_id: UserId::new("usr_m"),
            member_sign_pubkey: SignPublicKey([2; 32]),
            device_name: "Laptop".into(),
            enrolled_at_ms: 1,
            link_proof_sent: false,
        };
        let s = format!("{e:?}");
        assert!(!s.contains("super-secret-token"), "{s}");
        let tmp = tempfile::tempdir().unwrap();
        let dir = StateDir::open(tmp.path().join("s")).unwrap();
        assert!(matches!(dir.enrollment(), Err(StateError::NotEnrolled)));
        dir.write_json(ENROLLMENT_FILE, &e).unwrap();
        assert_eq!(dir.enrollment().unwrap(), e);
    }
}
