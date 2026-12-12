//! The core's own log file on a phone (PARITY.md §5, RPT-3).
//!
//! A phone has no `faro-service.log`: Android's core logs to logcat, which
//! an app cannot read back, and the iPhone's to the unified log. So the
//! problem report had nothing of the core's own to show. This is that
//! file: the same `info` lines, in the app's private storage, kept to about
//! two megabytes (the file and one older copy; see [`crate::logfile`]).
//!
//! What may be written is what the core logs anywhere: states, counters
//! and error messages, never pixels, addresses or titles
//! (`tests/log_privacy.rs`). The report builder ([`crate::report`]) still
//! redacts what it reads from here.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::logfile::{log_files, RotatingFile, Rotation};

/// The directory, under the app's data directory.
pub const LOG_DIR: &str = "logs";
/// The file's name inside [`LOG_DIR`].
pub const CORE_LOG: &str = "faro-core.log";
/// One megabyte, one older copy, readable by the app only.
pub const ROTATION: Rotation = Rotation {
    max_bytes: 1024 * 1024,
    keep: 1,
    mode: 0o600,
};

/// `<data_dir>/logs/faro-core.log`.
pub fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(LOG_DIR).join(CORE_LOG)
}

/// Open the log for appending, creating `<data_dir>/logs` (0700).
pub fn open(data_dir: &Path) -> io::Result<RotatingFile> {
    let dir = data_dir.join(LOG_DIR);
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    RotatingFile::open(path(data_dir), ROTATION)
}

/// The last `max_bytes` of the log, oldest line first, across the older
/// copy and the current file, cut at a line start. `None` when there is no
/// log yet.
pub fn read(data_dir: &Path, max_bytes: u64) -> Option<String> {
    // Newest file first: take from each what is still wanted.
    let mut parts: Vec<Vec<u8>> = Vec::new();
    let mut left = max_bytes;
    for file in log_files(&path(data_dir), &ROTATION) {
        if left == 0 {
            break;
        }
        if let Some(bytes) = tail(&file, left) {
            left -= bytes.len() as u64;
            parts.push(bytes);
        }
    }
    if parts.is_empty() {
        return None;
    }
    let bytes: Vec<u8> = parts.into_iter().rev().flatten().collect();
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// `2026-12-12T15:54:16Z` for a UTC time in seconds since the Unix epoch:
/// the start of each line in the file (logcat and the unified log stamp
/// their own lines; a plain file has to).
pub fn stamp(unix_secs: i64) -> String {
    let (y, m, d) = crate::zipw::civil(unix_secs.div_euclid(86_400));
    let s = unix_secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s % 3600 / 60,
        s % 60
    )
}

fn tail(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let from = len.saturating_sub(max_bytes);
    f.seek(SeekFrom::Start(from)).ok()?;
    let mut buf = Vec::new();
    f.take(max_bytes).read_to_end(&mut buf).ok()?;
    if from > 0 {
        // Started mid-line: drop up to and including the first newline.
        match buf.iter().position(|&b| b == b'\n') {
            Some(i) => {
                buf.drain(..=i);
            }
            None => buf.clear(),
        }
    }
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn appends_and_reads_back() {
        let d = tempfile::tempdir().unwrap();
        let mut f = open(d.path()).unwrap();
        f.write_all(b"one\n").unwrap();
        f.write_all(b"two\n").unwrap();
        assert_eq!(read(d.path(), 1024).unwrap(), "one\ntwo\n");
    }

    #[test]
    fn reads_across_the_older_copy_from_a_line_start() {
        let d = tempfile::tempdir().unwrap();
        let mut f = open(d.path()).unwrap();
        let mut line = vec![b'a'; 1023];
        line.push(b'\n');
        // 1.5 MiB of 1 KiB lines: one rotation.
        for i in 0..1536u32 {
            line[0] = b'0' + (i % 10) as u8;
            f.write_all(&line).unwrap();
        }
        let now = std::fs::metadata(path(d.path())).unwrap().len();
        assert!(crate::logfile::rotated_path(&path(d.path()), 1).exists());
        assert!(!crate::logfile::rotated_path(&path(d.path()), 2).exists());
        let t = read(d.path(), now + 2500).unwrap();
        assert!(t.len() as u64 > now, "spans both files");
        assert!(t.lines().all(|l| l.len() == 1023), "cut at a line start");
        assert!(
            t.ends_with(&format!("5{}\n", "a".repeat(1022))),
            "newest last"
        );
    }

    #[test]
    fn reopening_continues_the_same_file() {
        let d = tempfile::tempdir().unwrap();
        open(d.path()).unwrap().write_all(b"before\n").unwrap();
        open(d.path()).unwrap().write_all(b"after\n").unwrap();
        assert_eq!(read(d.path(), 1024).unwrap(), "before\nafter\n");
    }

    #[test]
    fn stamps_are_utc() {
        assert_eq!(stamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(stamp(1_797_090_856), "2026-12-12T15:54:16Z");
    }

    #[test]
    fn no_log_reads_as_none() {
        let d = tempfile::tempdir().unwrap();
        assert!(read(d.path(), 1024).is_none());
    }
}
