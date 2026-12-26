//! Where the installed agent logs (LINUX.md §11):
//! `~/.local/state/faro/faro-agent.log`.
//!
//! The service starts it with nothing on its standard error, so it keeps a
//! file, in its own account's home, that only that account (and root) can
//! read. A file that can't be opened doesn't stop it.

use crate::{layout, procfs};
use faro_platform::logfile::RotatingFile;
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

/// The mode of `~/.local/state/faro`.
const DIR_MODE: u32 = 0o700;

/// The log of the program at `exe` (the target of `/proc/self/exe`): of the
/// installed agent only, and only when nobody watches its standard error.
/// A replaced file is the installed one still.
pub fn path_for(exe: &Path, home: Option<PathBuf>, on_a_terminal: bool) -> Option<PathBuf> {
    let installed = procfs::without_deleted(exe.to_str()?) == layout::AGENT_PROGRAM;
    let home = home.filter(|h| h.is_absolute())?;
    (installed && !on_a_terminal).then(|| home.join(layout::AGENT_LOG_IN_HOME))
}

/// The log of this process, if it is to have one.
pub fn path() -> Option<PathBuf> {
    use std::io::IsTerminal as _;
    let exe = std::fs::read_link("/proc/self/exe").ok()?;
    let home = std::env::var_os("HOME").map(PathBuf::from);
    path_for(&exe, home, io::stderr().is_terminal())
}

/// Where the agent of this process keeps another file, `name`: beside its
/// log, if it has one.
pub fn beside(name: &str) -> Option<PathBuf> {
    Some(path()?.with_file_name(name))
}

/// Open the log, making its directory if needed. A home that isn't there is
/// not made.
pub fn open(log: &Path) -> io::Result<RotatingFile> {
    let dir = log
        .parent()
        .ok_or_else(|| io::Error::other("no log directory"))?;
    let make = |dir: &Path| match std::fs::DirBuilder::new().mode(DIR_MODE).create(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
        _ => Ok(()),
    };
    // `.local`, `.local/state`, `faro`.
    let mut above: Vec<&Path> = dir.ancestors().take(3).collect();
    above.reverse();
    above.into_iter().try_for_each(make)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(DIR_MODE))?;
    RotatingFile::open(log, layout::agent_log_rotation())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn only_the_installed_agent_keeps_a_file() {
        let home = || Some(PathBuf::from("/home/kim"));
        let log = Some(PathBuf::from("/home/kim/.local/state/faro/faro-agent.log"));
        let agent = Path::new(layout::AGENT_PROGRAM);
        assert_eq!(path_for(agent, home(), false), log);
        let replaced = format!("{} (deleted)", layout::AGENT_PROGRAM);
        assert_eq!(path_for(Path::new(&replaced), home(), false), log);
        assert_eq!(path_for(agent, home(), true), None);
        assert_eq!(path_for(agent, None, false), None);
        assert_eq!(path_for(agent, Some("kim".into()), false), None);
        let built = Path::new("/home/kim/faro/target/debug/faro-agent");
        assert_eq!(path_for(built, home(), false), None);
    }

    #[test]
    fn the_log_is_the_accounts_own() {
        let home = tempfile::tempdir().unwrap();
        let log = home.path().join(layout::AGENT_LOG_IN_HOME);
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        // One that was there, open to others.
        let dir = log.parent().unwrap();
        std::fs::create_dir_all(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        open(&log).unwrap().write_all(b"one\n").unwrap();
        open(&log).unwrap().write_all(b"two\n").unwrap();
        assert_eq!((mode(dir), mode(&log)), (0o700, 0o600));
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "one\ntwo\n");

        let gone = home.path().join("gone");
        assert!(open(&gone.join(layout::AGENT_LOG_IN_HOME)).is_err());
        assert!(!gone.exists());
    }
}
