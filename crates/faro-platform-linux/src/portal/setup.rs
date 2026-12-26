//! What the desktop was at the last good share ([`Setup`]), so that a
//! restore token refused after a dock, another monitor or an update can be
//! told from one that somebody took back ([`super::rules`]).
//!
//! An update takes effect when the member logs in again, so this is kept in
//! a file, next to the agent's log in the account's home. It holds no
//! secret. The member can change or delete it: a changed one gives them the
//! ten minutes of [`super::rules::TOKEN_LOST_AFTER_CHANGE`] before a lost
//! share is reported, and no more, because the service counts them for the
//! account over all its logins; without one nothing counts as changed.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use serde_json::{json, Value};

/// The file's name, in the directory of the agent's log.
pub const FILE: &str = "screen-share.json";
/// More than any real one.
const MAX_FILE: u64 = 16 * 1024;

/// The monitors and versions of one moment. What isn't known is `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Setup {
    /// Which monitors are in use, in order: a number for each one's maker,
    /// model and serial number, by which GNOME knows it again. Not where
    /// they are: moving one costs no approval.
    monitors: Option<Vec<u64>>,
    /// The version of the portal's screen-cast interface.
    portal: Option<u32>,
    /// The version of the desktop's shell.
    shell: Option<String>,
}

impl Setup {
    pub fn new(monitors: Option<&[u64]>, portal: u32, shell: Option<&str>) -> Setup {
        let monitors = monitors.map(|m| {
            let mut m = m.to_vec();
            m.sort_unstable();
            m
        });
        Setup {
            monitors,
            portal: Some(portal),
            shell: shell.map(str::to_owned),
        }
    }

    /// Whether anything known of both is different.
    pub fn differs_from(&self, last: &Setup) -> bool {
        fn differ<T: PartialEq>(a: &Option<T>, b: &Option<T>) -> bool {
            matches!((a, b), (Some(a), Some(b)) if a != b)
        }
        differ(&self.monitors, &last.monitors)
            || differ(&self.portal, &last.portal)
            || differ(&self.shell, &last.shell)
    }

    /// This one, and what `last` says of what isn't known now.
    pub fn or(self, last: Option<&Setup>) -> Setup {
        let last = last.cloned().unwrap_or_default();
        Setup {
            monitors: self.monitors.or(last.monitors),
            portal: self.portal.or(last.portal),
            shell: self.shell.or(last.shell),
        }
    }

    fn encode(&self) -> String {
        json!({ "monitors": self.monitors, "portal": self.portal, "shell": self.shell }).to_string()
    }

    fn decode(text: &str) -> Option<Setup> {
        let v: Value = serde_json::from_str(text).ok()?;
        Some(Setup {
            monitors: v
                .get("monitors")
                .and_then(Value::as_array)
                .and_then(|m| m.iter().map(Value::as_u64).collect()),
            portal: v
                .get("portal")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok()),
            shell: v.get("shell").and_then(Value::as_str).map(str::to_owned),
        })
    }

    /// The one in `file`; `None` when there is none that makes sense.
    pub fn load(file: &Path) -> Option<Setup> {
        // Never waits, should the member have put something else there.
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(file)
            .ok()?;
        if !f.metadata().ok()?.is_file() {
            return None;
        }
        let mut text = String::new();
        (&mut f).take(MAX_FILE).read_to_string(&mut text).ok()?;
        Self::decode(&text)
    }

    /// Put it in `file`, whose directory must be there.
    pub fn save(&self, file: &Path) -> std::io::Result<()> {
        let new = file.with_extension("new");
        match std::fs::remove_file(&new) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&new)?
            .write_all(self.encode().as_bytes())?;
        std::fs::rename(&new, file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_is_known_of_both_can_differ() {
        let last = Setup::new(Some(&[7, 3]), 5, Some("46.0"));
        let same = Setup::new(Some(&[3, 7]), 5, Some("46.0"));
        assert!(!same.differs_from(&last), "the order is no change");
        for now in [
            Setup::new(Some(&[3]), 5, Some("46.0")),
            Setup::new(Some(&[3, 8]), 5, Some("46.0")),
            Setup::new(Some(&[3, 7]), 6, Some("46.0")),
            Setup::new(Some(&[3, 7]), 5, Some("46.1")),
        ] {
            assert!(now.differs_from(&last), "{now:?}");
        }
        assert!(!Setup::new(None, 5, None).differs_from(&last));
        assert!(!last.differs_from(&Setup::default()));
    }

    #[test]
    fn what_is_not_known_now_stays_as_it_was() {
        let last = Setup::new(Some(&[3, 7]), 5, Some("46.0"));
        assert_eq!(
            Setup::new(None, 6, None).or(Some(&last)),
            Setup::new(Some(&[3, 7]), 6, Some("46.0"))
        );
        let now = Setup::new(Some(&[3]), 5, Some("46.1"));
        assert_eq!(now.clone().or(Some(&last)), now);
        assert_eq!(now.clone().or(None), now);
    }

    #[test]
    fn it_is_kept_in_a_file_of_the_accounts_own() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(FILE);
        assert_eq!(Setup::load(&file), None);
        for setup in [
            Setup::new(Some(&[u64::MAX, 0]), 5, Some("46.0")),
            Setup::new(None, 4, None),
        ] {
            setup.save(&file).unwrap();
            assert_eq!(Setup::load(&file), Some(setup));
        }
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o600);
        std::fs::write(&file, "not it").unwrap();
        assert_eq!(Setup::load(&file), None);
        // Something that would never end.
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink("/dev/zero", &file).unwrap();
        assert_eq!(Setup::load(&file), None);
        assert!(Setup::default()
            .save(&dir.path().join("none").join(FILE))
            .is_err());
    }
}
