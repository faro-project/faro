//! The screen-cast restore tokens the service keeps, one per account and
//! desktop (docs/LINUX.md §6.5).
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
//! A token is good only on the desktop that gave it: GNOME can't restore
//! KDE's, and shows its dialog when asked to. So each desktop has its own ([`Desktop`]), and an account that logs in to
//! another one doesn't lose the first one's. Which desktop a session is, the
//! service knows from what it started the agent with, never from the agent.
//!
//! The agent gets its account's token after `Welcome`
//! (`ServiceMsg::ScreenCastToken`) and gives back the new one after every
//! start (`AgentMsg::ScreenCastToken`): each restore makes a new token, so
//! the stored one is always the latest.
//!
//! A token is never logged. An agent can make the service write at most
//! [`WRITES_PER_CONNECTION`] of them over one connection, each at most
//! `faro_ipc::MAX_SCREEN_CAST_TOKEN` bytes.

use std::collections::BTreeMap;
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

/// Whose portal gave a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Desktop {
    Gnome,
    Kde,
    /// Any other Wayland desktop.
    Other,
}

impl Desktop {
    /// What the token is kept under.
    fn key(self) -> &'static str {
        match self {
            Desktop::Gnome => "gnome",
            Desktop::Kde => "kde",
            Desktop::Other => "other",
        }
    }
}

/// Which desktop a service session is on. `None`: not one that shares the
/// screen through a portal (X11), or not known.
pub type DesktopOf = std::sync::Arc<dyn Fn(&str) -> Option<Desktop> + Send + Sync>;

/// Keeps one restore token per account and desktop.
pub trait ScreenCastTokens: Send + Sync {
    /// The token kept for `account` (its uid as text) on `desktop`, if any.
    fn load(&self, account: &str, desktop: Desktop) -> Option<String>;
    /// Replace the token kept for `account` on `desktop`; `None` forgets it.
    fn save(&self, account: &str, desktop: Desktop, token: Option<&str>);
}

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    /// By [`Desktop::key`].
    #[serde(default)]
    tokens: BTreeMap<String, String>,
    /// The only token, of a desktop that isn't named: written before 0.8.2.
    #[serde(default, skip_serializing)]
    token: Option<String>,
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

impl TokenFiles {
    /// What is kept for the account; nothing when it can't be read. The
    /// person is asked again then, which is what a lost token costs.
    fn read(dir: &StateDir, account: &str) -> Saved {
        match dir.read_json::<Saved>(FILE) {
            Ok(saved) => saved.unwrap_or_default(),
            Err(e) => {
                // The error names the file, never its contents.
                tracing::warn!(account, error = %e, "the saved screen-cast tokens can't be read");
                Saved::default()
            }
        }
    }

    fn write(dir: &StateDir, account: &str, saved: &Saved) -> bool {
        let result = if saved.tokens.is_empty() {
            dir.remove(FILE)
        } else {
            dir.write_json(FILE, saved)
        };
        if let Err(e) = &result {
            tracing::warn!(account, error = %e, "the screen-cast token wasn't saved");
        }
        result.is_ok()
    }
}

impl ScreenCastTokens for TokenFiles {
    fn load(&self, account: &str, desktop: Desktop) -> Option<String> {
        let dir = self.dir(account, false)?;
        let mut saved = Self::read(&dir, account);
        if let Some(token) = saved.token.take() {
            // Most accounts have one desktop, so it is most likely this
            // one's. If not, this desktop asks once, as it would without.
            saved
                .tokens
                .entry(desktop.key().to_owned())
                .or_insert(token);
            if Self::write(&dir, account, &saved) {
                tracing::info!(
                    account,
                    ?desktop,
                    "a screen-cast token is this desktop's now"
                );
            }
        }
        let token = saved.tokens.remove(desktop.key())?;
        if !faro_ipc::valid_screen_cast_token(&token) {
            tracing::warn!(
                account,
                "the saved screen-cast token is not a token; ignored"
            );
            return None;
        }
        Some(token)
    }

    fn save(&self, account: &str, desktop: Desktop, token: Option<&str>) {
        let Some(dir) = self.dir(account, token.is_some()) else {
            return;
        };
        let mut saved = Self::read(&dir, account);
        match token {
            Some(t) => saved.tokens.insert(desktop.key().to_owned(), t.to_owned()),
            None => saved.tokens.remove(desktop.key()),
        };
        if Self::write(&dir, account, &saved) {
            tracing::info!(
                account,
                ?desktop,
                kept = token.is_some(),
                "screen-cast token updated"
            );
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::Desktop::{Gnome, Kde};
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
        assert_eq!(s.load("1000", Gnome), None);
        s.save("1000", Gnome, Some("token-a"));
        s.save("1001", Gnome, Some("token-b"));
        assert_eq!(s.load("1000", Gnome).as_deref(), Some("token-a"));
        assert_eq!(s.load("1001", Gnome).as_deref(), Some("token-b"));
        s.save("1000", Gnome, Some("token-c"));
        assert_eq!(s.load("1000", Gnome).as_deref(), Some("token-c"));
        // Another store on the same directory (the service restarted).
        assert_eq!(
            TokenFiles::new(dir.path()).load("1000", Gnome).as_deref(),
            Some("token-c")
        );
        s.save("1000", Gnome, None);
        assert_eq!(s.load("1000", Gnome), None);
        assert_eq!(s.load("1001", Gnome).as_deref(), Some("token-b"));
        // Forgetting what was never kept makes no directory.
        s.save("1002", Gnome, None);
        assert!(!dir.path().join("accounts/1002").exists());
    }

    #[test]
    fn each_desktop_keeps_its_own() {
        let (dir, s) = store();
        s.save("1000", Gnome, Some("token-g"));
        assert_eq!(s.load("1000", Kde), None, "KDE can't restore GNOME's");
        s.save("1000", Kde, Some("token-k"));
        s.save("1000", Kde, None);
        assert_eq!(s.load("1000", Gnome).as_deref(), Some("token-g"));
        s.save("1000", Gnome, None);
        assert!(!dir.path().join("accounts/1000/screencast.json").exists());
    }

    #[test]
    fn a_token_from_before_desktops_were_told_apart_is_its_first_users() {
        let (dir, s) = store();
        s.save("1000", Gnome, Some("made for the directory"));
        let file = dir.path().join("accounts/1000/screencast.json");
        std::fs::write(&file, br#"{"token":"old"}"#).unwrap();
        assert_eq!(s.load("1000", Kde).as_deref(), Some("old"));
        let kept: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(kept, serde_json::json!({"tokens": {"kde": "old"}}));
        assert_eq!(s.load("1000", Gnome), None);
        assert_eq!(s.load("1000", Kde).as_deref(), Some("old"));
    }

    #[test]
    fn the_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, s) = store();
        s.save("1000", Gnome, Some("token-a"));
        let account = dir.path().join("accounts/1000");
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&account), 0o700);
        assert_eq!(mode(&account.join("screencast.json")), 0o600);
    }

    #[test]
    fn an_account_id_never_names_a_path() {
        let (dir, s) = store();
        for bad in ["", "..", "../x", "a/b", "1000\n", &"9".repeat(65)] {
            s.save(bad, Gnome, Some("token"));
            assert_eq!(s.load(bad, Gnome), None, "{bad:?}");
        }
        assert!(!dir.path().join("accounts").exists());
        assert!(!dir.path().join("x").exists());
    }

    #[test]
    fn a_damaged_file_is_no_token() {
        let (dir, s) = store();
        s.save("1000", Gnome, Some("token-a"));
        let file = dir.path().join("accounts/1000/screencast.json");
        std::fs::write(&file, b"{ not json").unwrap();
        assert_eq!(s.load("1000", Gnome), None);
        for bad in [
            &br#"{"token":"a\nb"}"#[..],
            br#"{"tokens":{"gnome":"a\nb"}}"#,
            br#"{"tokens":["token-a"]}"#,
        ] {
            std::fs::write(&file, bad).unwrap();
            assert_eq!(s.load("1000", Gnome), None);
        }
        // And a new one replaces it.
        s.save("1000", Gnome, Some("token-b"));
        assert_eq!(s.load("1000", Gnome).as_deref(), Some("token-b"));
    }
}
