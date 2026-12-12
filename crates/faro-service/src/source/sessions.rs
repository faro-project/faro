//! Which interactive sessions exist right now (ARCHITECTURE.md §3.1: every
//! OS account is monitored, so the service needs the full list, not just
//! the console user).
//!
//! A session is identified as `uid:<uid>`, which is also what the agent
//! sends in `Hello` by default:
//!
//! * **macOS** has one GUI (Aqua) session per user, and the global
//!   LaunchAgent starts one agent in each. The list comes from the
//!   SystemConfiguration dynamic store (`MacServiceHost::list_sessions`),
//!   which includes users switched away from with fast user switching.
//! * **Linux** has one agent per graphical logind session, which the root
//!   service starts itself (LINUX.md §5.2, `source::linux_agents`). A
//!   session is `logind:<id>`; the list is logind's over D-Bus
//!   (`faro_platform_linux::logind`, watched by `crate::linux::logind`):
//!   sessions of type `x11` or `wayland`, class `user`, not closing, not
//!   root's.
//! * **Windows** has one Terminal Services (WTS) session per logon, at the
//!   console or over RDP, and per account switched away from. A session is
//!   `wts:<id>`; the list comes from `faro_platform_windows::service::
//!   enumerate_sessions` and each session's account is the SID of its
//!   logged-on user (`session_user_sid`, LocalSystem only).
//! * A **non-root (non-SYSTEM) development service** only ever serves its
//!   own user, so its list is that one session.

use faro_ipc::AccountId;
use std::sync::Arc;

/// One interactive session that should have an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEntry {
    /// What the agent sends as `session` in `Hello` (`uid:<uid>`, or
    /// `wts:<id>` on Windows).
    pub id: String,
    /// The account that owns the session; its agent must run as this uid
    /// (a SID on Windows).
    pub uid: AccountId,
    /// The account's short name, used as the label in events (§3.6).
    pub account: String,
    /// At the screen right now (the console user, or an active seat).
    pub active: bool,
}

/// Lists sessions. `None` means the lookup failed (the caller keeps the
/// last good list rather than concluding everyone logged out).
pub type SessionLister = Arc<dyn Fn() -> Option<Vec<SessionEntry>> + Send + Sync>;

/// The production lister: every OS session for a root service, our own
/// session otherwise.
pub fn default_lister() -> SessionLister {
    if is_privileged() {
        Arc::new(os_sessions)
    } else {
        Arc::new(|| Some(vec![own_session()]))
    }
}

/// Root on Unix, LocalSystem on Windows: the service that serves every
/// account rather than a developer's own.
pub fn is_privileged() -> bool {
    #[cfg(unix)]
    {
        euid() == 0
    }
    #[cfg(windows)]
    {
        crate::win::is_system()
    }
}

#[cfg(unix)]
fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// The one session a non-privileged service serves: its own.
#[cfg(windows)]
pub fn own_session() -> SessionEntry {
    let account = std::env::var("USERNAME")
        .ok()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| "user".to_owned());
    SessionEntry {
        id: format!("wts:{}", crate::win::own_session_id().unwrap_or(0)),
        uid: crate::win::own_account(),
        account,
        active: true,
    }
}

/// Every user session, with its account's SID.
#[cfg(windows)]
fn os_sessions() -> Option<Vec<SessionEntry>> {
    use faro_platform_windows::service::{enumerate_sessions, session_id, session_user_sid};
    let sessions = match enumerate_sessions() {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "cannot list login sessions");
            return None;
        }
    };
    let mut out = Vec::new();
    for s in sessions {
        // A session can end between the listing and the lookup; the next
        // re-check settles it.
        let sid = match session_user_sid(s.id) {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(session = s.id, error = %e, "cannot read a session's account");
                continue;
            }
        };
        let Ok(uid) = sid.parse() else {
            tracing::warn!(session = s.id, "a session's account SID is malformed");
            continue;
        };
        out.push(SessionEntry {
            id: session_id(s.id).0,
            uid,
            account: s.user.clone(),
            active: s.active(),
        });
    }
    Some(out)
}

/// The one session a non-root service serves: its own.
#[cfg(unix)]
pub fn own_session() -> SessionEntry {
    let uid = euid();
    let account = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .ok()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| format!("uid:{uid}"));
    SessionEntry {
        id: format!("uid:{uid}"),
        uid,
        account,
        active: true,
    }
}

#[cfg(target_os = "macos")]
fn os_sessions() -> Option<Vec<SessionEntry>> {
    use faro_platform::ServiceHost;
    let sessions = match faro_platform_macos::MacServiceHost::new().list_sessions() {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "cannot list login sessions");
            return None;
        }
    };
    Some(
        sessions
            .into_iter()
            .filter(|s| s.graphical)
            .filter_map(|s| {
                let uid = s.id.0.strip_prefix("uid:")?.parse().ok()?;
                Some(SessionEntry {
                    id: s.id.0,
                    uid,
                    account: s.user,
                    active: s.active,
                })
            })
            .collect(),
    )
}

/// Every graphical logind session that gets an agent, from the watcher's
/// last good listing. `None` until the first listing, or while the system
/// bus is lost.
#[cfg(target_os = "linux")]
fn os_sessions() -> Option<Vec<SessionEntry>> {
    let all = crate::linux::logind()?.sessions()?;
    Some(
        faro_platform_linux::logind::graphical_sessions(&all)
            .into_iter()
            .map(|s| SessionEntry {
                id: s.service_id(),
                uid: s.uid,
                account: s.account(),
                active: s.active,
            })
            .collect(),
    )
}

/// Other Unix systems have no session list Faro can read.
#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn os_sessions() -> Option<Vec<SessionEntry>> {
    tracing::warn!("cannot list login sessions on this operating system");
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_session_matches_the_agent_default() {
        let s = own_session();
        #[cfg(unix)]
        assert_eq!(s.id, format!("uid:{}", euid()));
        #[cfg(windows)]
        assert!(s.id.starts_with("wts:"), "{}", s.id);
        assert!(s.active && !s.account.is_empty());
    }
}
