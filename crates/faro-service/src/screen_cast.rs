//! The screen-cast restore tokens the service keeps, one per account
//! (docs/LINUX.md §6.5).
//!
//! On a Wayland desktop that shares the screen through the screen-cast
//! portal, the desktop asks the person once and gives the agent a restore
//! token, with which the next share needs no dialog. The token is the
//! account's standing approval, so it is kept here, in the service's state
//! directory (`accounts/<uid>/screencast.json`, 0600 in directories only
//! the service can read), never in the member's home, where the member
//! could read it or delete it to make Faro ask again at a moment of their
//! choosing.
//!
//! The agent gets its account's token after `Welcome`
//! (`ServiceMsg::ScreenCastToken`) and gives back the new one after every
//! start (`AgentMsg::ScreenCastToken`): each restore makes a new token, so
//! the stored one is always the latest.
//!
//! A token is never logged. An agent can make the service write at most
//! [`WRITES_PER_CONNECTION`] of them over one connection, each at most
//! `faro_ipc::MAX_SCREEN_CAST_TOKEN` bytes.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::state::StateDir;

/// The file in an account's directory.
const FILE: &str = "screencast.json";

/// The directory, under the state directory, that holds one directory per
/// account.
const ACCOUNTS_DIR: &str = "accounts";

/// How many token changes one agent connection may have the service
/// write. A session starts once and restores every few hours, so a real
/// agent sends a handful a day; more is a broken or hostile one.
pub const WRITES_PER_CONNECTION: u32 = 64;

/// What `permission_revoked` calls the desktop's screen share, which is
/// also what the agent's capture error says was denied
/// (`faro_platform_linux::portal::PERMISSION`).
pub const PERMISSION: &str = "screen_cast";

/// Keeps one restore token per account.
pub trait ScreenCastTokens: Send + Sync {
    /// The token kept for `account` (its uid as text), if any.
    fn load(&self, account: &str) -> Option<String>;
    /// Replace the token kept for `account`; `None` forgets it.
    fn save(&self, account: &str, token: Option<&str>);
}

#[derive(Serialize, Deserialize)]
struct Saved {
    token: String,
}

/// [`ScreenCastTokens`] in the service's state directory.
#[derive(Debug, Clone)]
pub struct TokenFiles {
    state_dir: PathBuf,
}

impl TokenFiles {
    /// Tokens under `state_dir` (the service's own, already checked).
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        TokenFiles {
            state_dir: state_dir.into(),
        }
    }

    /// The account's directory, created 0700 if missing. `None` for an
    /// account name that isn't a plain id (a uid): nothing an agent or a
    /// session list says may name a path.
    fn dir(&self, account: &str, create: bool) -> Option<StateDir> {
        let plain = !account.is_empty()
            && account.len() <= 64
            && account
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !plain {
            tracing::warn!("not keeping a screen-cast token for an account id that isn't plain");
            return None;
        }
        let path = self.state_dir.join(ACCOUNTS_DIR).join(account);
        if !create && !path.exists() {
            return None;
        }
        match StateDir::open(&path) {
            Ok(d) => Some(d),
            Err(e) => {
                tracing::warn!(error = %e, "the account's state directory can't be used");
                None
            }
        }
    }
}

impl ScreenCastTokens for TokenFiles {
    fn load(&self, account: &str) -> Option<String> {
        let dir = self.dir(account, false)?;
        match dir.read_json::<Saved>(FILE) {
            Ok(Some(s)) if faro_ipc::valid_screen_cast_token(&s.token) => Some(s.token),
            Ok(Some(_)) => {
                tracing::warn!(
                    account,
                    "the saved screen-cast token is not a token; ignored"
                );
                None
            }
            Ok(None) => None,
            Err(e) => {
                // The person is asked again, which is what a lost token
                // costs; the error names the file, never its contents.
                tracing::warn!(account, error = %e, "the saved screen-cast token can't be read");
                None
            }
        }
    }

    fn save(&self, account: &str, token: Option<&str>) {
        let result = match token {
            Some(t) => {
                let Some(dir) = self.dir(account, true) else {
                    return;
                };
                dir.write_json(
                    FILE,
                    &Saved {
                        token: t.to_owned(),
                    },
                )
            }
            None => match self.dir(account, false) {
                Some(dir) => dir.remove(FILE),
                None => return,
            },
        };
        match result {
            Ok(()) => tracing::info!(account, kept = token.is_some(), "screen-cast token updated"),
            Err(e) => tracing::warn!(account, error = %e, "the screen-cast token wasn't saved"),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, TokenFiles) {
        let dir = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()
            .unwrap();
        let files = TokenFiles::new(dir.path());
        (dir, files)
    }

    /// The service tells a declined share from any other failed capture
    /// by the permission's name in the agent's `CaptureFailed`, so the
    /// two crates must name it alike.
    #[test]
    fn a_declined_share_reads_as_this_permission() {
        #[cfg(target_os = "linux")]
        assert_eq!(PERMISSION, faro_platform_linux::portal::PERMISSION);
        let refused = faro_platform::PlatformError::PermissionDenied(PERMISSION.into());
        assert!(refused
            .to_string()
            .contains("permission denied: screen_cast"));
    }

    #[test]
    fn a_source_with_a_token_store_names_the_screen_share() {
        use crate::source::FrameSource;
        let (_dir, files) = store();
        let plain = crate::source::ipc::IpcFrameSource::new("/tmp/x.sock", []);
        assert_eq!(plain.capture_permission(), crate::runtime::SCREEN_RECORDING);
        let linux = crate::source::ipc::IpcFrameSource::new("/tmp/x.sock", [])
            .with_screen_cast_tokens(std::sync::Arc::new(files));
        assert_eq!(linux.capture_permission(), PERMISSION);
    }

    #[test]
    fn a_token_is_kept_per_account_and_forgotten() {
        let (dir, s) = store();
        assert_eq!(s.load("1000"), None);
        s.save("1000", Some("token-a"));
        s.save("1001", Some("token-b"));
        assert_eq!(s.load("1000").as_deref(), Some("token-a"));
        assert_eq!(s.load("1001").as_deref(), Some("token-b"));
        s.save("1000", Some("token-c"));
        assert_eq!(s.load("1000").as_deref(), Some("token-c"));
        // Another store on the same directory (the service restarted).
        assert_eq!(
            TokenFiles::new(dir.path()).load("1000").as_deref(),
            Some("token-c")
        );
        s.save("1000", None);
        assert_eq!(s.load("1000"), None);
        assert_eq!(s.load("1001").as_deref(), Some("token-b"));
        // Forgetting what was never kept makes no directory.
        s.save("1002", None);
        assert!(!dir.path().join("accounts/1002").exists());
    }

    #[test]
    fn the_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, s) = store();
        s.save("1000", Some("token-a"));
        let account = dir.path().join("accounts/1000");
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&account), 0o700);
        assert_eq!(mode(&account.join("screencast.json")), 0o600);
    }

    #[test]
    fn an_account_id_never_names_a_path() {
        let (dir, s) = store();
        for bad in ["", "..", "../x", "a/b", "1000\n", &"9".repeat(65)] {
            s.save(bad, Some("token"));
            assert_eq!(s.load(bad), None, "{bad:?}");
        }
        assert!(!dir.path().join("accounts").exists());
        assert!(!dir.path().join("x").exists());
    }

    #[test]
    fn a_damaged_file_is_no_token() {
        let (dir, s) = store();
        s.save("1000", Some("token-a"));
        let file = dir.path().join("accounts/1000/screencast.json");
        std::fs::write(&file, b"{ not json").unwrap();
        assert_eq!(s.load("1000"), None);
        std::fs::write(&file, br#"{"token":"a\nb"}"#).unwrap();
        assert_eq!(s.load("1000"), None, "control characters");
        // And a new one replaces it.
        s.save("1000", Some("token-b"));
        assert_eq!(s.load("1000").as_deref(), Some("token-b"));
    }
}
