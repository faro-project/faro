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
//!   sessions of type `x11` or `wayland` and class `user`, and any other in
//!   which a display server is found running (a desktop started from a text
//!   console). Root's are listed and never get an agent, so that they are
//!   reported as unmonitored.
//! * **Windows** has one Terminal Services (WTS) session per logon, at the
//!   console or over RDP, and per account switched away from. A session is
//!   `wts:<id>`; the list comes from `faro_platform_windows::service::
//!   enumerate_sessions` and each session's account is the SID of its
//!   logged-on user (`session_user_sid`, LocalSystem only).
//! * A **non-root (non-SYSTEM) development service** only ever serves its
//!   own user, so its list is that one session.

use faro_ipc::AccountId;
use faro_proto::report::DesktopSession;
use std::sync::Arc;

/// One interactive session that should have an agent: without one it is
/// reported (`unmonitored_user_session`).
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
    /// Where the session is, as far as the choice of whom to capture needs
    /// to know.
    pub place: Place,
    /// Linux: what runs in the session couldn't be looked through to the end
    /// (`logind::Search::CutShort`). An agent there may be on another
    /// desktop than the one in use, so it doesn't count as monitoring it.
    pub obscured: bool,
    /// Linux: the kind of session (type and desktop), as logind and the
    /// compositor that runs there have it, for the report (LINUX.md §8.4).
    /// Never what the agent says. `None` elsewhere.
    pub kind: Option<DesktopSession>,
}

impl SessionEntry {
    /// Whether an agent here that reports someone at work may be right: the
    /// session is at a screen, or it is one that can be used without being
    /// at one ([`Place::in_use_off_screen`]).
    pub fn may_be_in_use(&self) -> bool {
        self.active || self.place.in_use_off_screen()
    }
}

/// Where a session is. The order is the order of choice between sessions
/// that are at a screen at the same time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    /// The operating system has one screen, and a session that isn't at it
    /// may be in use over the network (macOS Screen Sharing, a Windows
    /// remote desktop): what each agent says decides.
    Anywhere,
    /// Linux: at the computer's own screen and keyboard (`seat0`).
    MainSeat,
    /// Linux: at a second seat (a screen and keyboard of its own).
    OtherSeat,
    /// Linux: at no seat (GNOME Remote Login, xrdp).
    NoSeat,
}

impl Place {
    /// Whether a session here that isn't at the screen may be in use all
    /// the same. One of a seat was switched away from: nobody sees it, and
    /// its desktop has stopped drawing, whatever its agent says.
    pub fn in_use_off_screen(self) -> bool {
        matches!(self, Place::Anywhere | Place::NoSeat)
    }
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
        place: Place::Anywhere,
        obscured: false,
        kind: None,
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
            place: Place::Anywhere,
            obscured: false,
            kind: None,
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
        place: Place::Anywhere,
        obscured: false,
        #[cfg(target_os = "linux")]
        kind: crate::linux::own_session_kind(),
        #[cfg(not(target_os = "linux"))]
        kind: None,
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
                    place: Place::Anywhere,
                    obscured: false,
                    kind: None,
                })
            })
            .collect(),
    )
}

/// Every logind session that must have an agent or be reported, from the
/// watcher's last good listing. `None` until the first listing, or while the system
/// bus is lost.
#[cfg(target_os = "linux")]
fn os_sessions() -> Option<Vec<SessionEntry>> {
    Some(entries(&crate::linux::logind()?.sessions()?))
}

/// logind's sessions as the service sees them. `active` is stricter than
/// logind's `Active`: logind calls a session without a seat active for as
/// long as it lives, so a remote session would count as "at the screen" of
/// a computer someone else is sitting at. Here it is one that may be in use
/// elsewhere, as one over Screen Sharing is on a Mac.
#[cfg(target_os = "linux")]
fn entries(all: &[faro_platform_linux::logind::LogindSession]) -> Vec<SessionEntry> {
    faro_platform_linux::logind::reported_sessions(all)
        .into_iter()
        .map(|s| {
            let place = match s.seat.as_str() {
                _ if s.remote => Place::NoSeat,
                "" => Place::NoSeat,
                "seat0" => Place::MainSeat,
                _ => Place::OtherSeat,
            };
            SessionEntry {
                id: s.service_id(),
                uid: s.uid,
                account: s.account(),
                active: s.active && place != Place::NoSeat,
                place,
                obscured: s.search == faro_platform_linux::logind::Search::CutShort,
                kind: crate::linux::session_kind(&s),
            }
        })
        .collect()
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
    /// Sessions as logind has them become places and "at the screen".
    #[cfg(target_os = "linux")]
    #[test]
    fn a_session_is_at_the_screen_only_on_a_seat() {
        use faro_platform_linux::logind::LogindSession;
        let session = |id: &str, seat: &str, active: bool, remote: bool| LogindSession {
            id: id.into(),
            uid: 1000,
            user: format!("user-{id}"),
            kind: "wayland".into(),
            desktop: "GNOME".into(),
            class: "user".into(),
            state: if active { "active" } else { "online" }.into(),
            active,
            remote,
            seat: seat.into(),
            ..Default::default()
        };
        let got: Vec<_> = entries(&[
            session("2", "seat0", true, false),
            session("3", "seat0", false, false),
            session("4", "seat1", true, false),
            // logind says "active" of both.
            session("5", "", true, true),
            session("6", "", true, false),
        ])
        .into_iter()
        .inspect(|s| assert_eq!(s.kind, Some(DesktopSession::new("wayland", "gnome"))))
        .map(|s| (s.id, s.account, s.active, s.place))
        .collect();
        let want = [
            ("2", true, Place::MainSeat),
            ("3", false, Place::MainSeat),
            ("4", true, Place::OtherSeat),
            ("5", false, Place::NoSeat),
            ("6", false, Place::NoSeat),
        ]
        .map(|(id, active, place)| (format!("logind:{id}"), format!("user-{id}"), active, place));
        assert_eq!(got, want);
    }

    /// A desktop of root's gets no agent (`logind::graphical_sessions`, what
    /// the launcher starts agents for), and is listed all the same: without
    /// an agent it is reported. A text console is neither.
    #[cfg(target_os = "linux")]
    #[test]
    fn roots_desktop_is_listed_without_an_agent() {
        use faro_platform_linux::display_server::{DisplayKind, DisplayServer};
        use faro_platform_linux::logind::{graphical_sessions, LogindSession};
        let mut root = LogindSession {
            id: "3".into(),
            uid: 0,
            user: "root".into(),
            kind: "tty".into(),
            class: "user".into(),
            state: "active".into(),
            active: true,
            seat: "seat0".into(),
            ..Default::default()
        };
        assert_eq!(entries(std::slice::from_ref(&root)), []);
        root.display_server = Some(DisplayServer {
            pid: 300,
            uid: 0,
            started: 1,
            kind: DisplayKind::X11,
            address: ":0".into(),
        });
        let all = [root];
        assert_eq!(graphical_sessions(&all), []);
        assert_eq!(
            entries(&all),
            [SessionEntry {
                id: "logind:3".into(),
                uid: 0,
                account: "root".into(),
                active: true,
                place: Place::MainSeat,
                obscured: false,
                kind: Some(DesktopSession::new("x11", "")),
            }]
        );
    }
}
