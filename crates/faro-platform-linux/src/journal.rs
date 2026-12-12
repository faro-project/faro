//! Whether the service's stderr goes to the systemd journal (LINUX.md §11:
//! the service log is the journal, `journalctl -u faro-service`).
//!
//! systemd sets `JOURNAL_STREAM` to `<device>:<inode>` of the stream it
//! connected to the service's stdout and stderr. Only if stderr is still
//! that stream does the service log for the journal: no colours, and no
//! time stamps of its own, since the journal records the time.

/// Parse `JOURNAL_STREAM` (`<device>:<inode>`, both decimal).
pub fn parse_journal_stream(v: &str) -> Option<(u64, u64)> {
    let (dev, ino) = v.trim().split_once(':')?;
    Some((dev.parse().ok()?, ino.parse().ok()?))
}

/// Whether this process's stderr is the journal stream systemd gave it.
#[cfg(target_os = "linux")]
pub fn stderr_is_journal() -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some((dev, ino)) = std::env::var("JOURNAL_STREAM")
        .ok()
        .as_deref()
        .and_then(parse_journal_stream)
    else {
        return false;
    };
    std::fs::metadata("/proc/self/fd/2").is_ok_and(|m| m.dev() == dev && m.ino() == ino)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_streams() {
        assert_eq!(parse_journal_stream("8:12345"), Some((8, 12345)));
        assert_eq!(parse_journal_stream("8:"), None);
        assert_eq!(parse_journal_stream("x:1"), None);
        assert_eq!(parse_journal_stream(""), None);
    }
}
