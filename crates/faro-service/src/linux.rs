//! Linux: the service's process-wide view of sessions and of the agents it
//! started (LINUX.md §5), shared by the launcher
//! (`source::linux_agents`), the session list (`source::sessions`) and the
//! peer check (`source::ipc`'s `PeerPolicy::Spawned`). The Linux
//! counterpart of `crate::win`.

use crate::screen_cast::Desktop;
use faro_ipc::PeerInfo;
use faro_platform_linux::logind::{LogindSession, Watcher};
use faro_platform_linux::session_display::desktop_of_logind;
use faro_platform_linux::{SessionKind, SessionType};
use faro_proto::report::DesktopSession;
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock, PoisonError};
use tokio::sync::watch;

/// The logind watcher, started on first use. `None` if its thread can't be
/// started (the lister then reports "lookup failed", never "nobody").
pub fn logind() -> Option<&'static Watcher> {
    static W: OnceLock<Option<Watcher>> = OnceLock::new();
    W.get_or_init(|| match Watcher::spawn() {
        Ok(w) => Some(w),
        Err(e) => {
            tracing::error!(error = %e, "cannot start watching logind sessions");
            None
        }
    })
    .as_ref()
}

/// Changes whenever logind's session list does.
pub fn session_changes() -> watch::Receiver<u64> {
    match logind() {
        Some(w) => w.changes(),
        None => watch::channel(0).1,
    }
}

// ---- the agents the service started ----------------------------------------

/// One agent the launcher started and still holds as its child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launched {
    pub uid: u32,
    pub pid: u32,
    /// The kind of session it was started for: what decides how it
    /// captures, and which desktop's token it is given
    /// ([`portal_desktop`]).
    pub kind: Option<SessionKind>,
}

/// The kind of a session, for the report and the status (LINUX.md §8.4).
/// What its agent was started for, which the service made up its mind about
/// from logind and the compositor on the session's display (the account's
/// own systemd manager is asked for the desktop's name only when neither
/// names one). Without an agent, logind's word.
pub fn session_kind(s: &LogindSession) -> Option<DesktopSession> {
    let launched = presence().launched.get(&s.id).and_then(|a| a.kind.clone());
    let kind = match launched {
        Some(k) => k,
        None => SessionKind {
            kind: SessionType::parse(&s.kind)?,
            desktop: desktop_of_logind(&s.desktop)
                .unwrap_or_else(|| faro_platform_linux::Desktop::parse(&s.desktop)),
        },
    };
    Some(carried(&kind))
}

/// The kind of the session a development service runs in itself.
pub fn own_session_kind() -> Option<DesktopSession> {
    SessionKind::from_env().as_ref().map(carried)
}

fn carried(kind: &SessionKind) -> DesktopSession {
    let desktop = match &kind.desktop {
        faro_platform_linux::Desktop::Other(name) => name,
        known => known.label(),
    };
    DesktopSession::new(kind.kind.as_str(), desktop)
}

/// The desktop of a session of this kind, as the token store tells them
/// apart.
pub fn portal_desktop(kind: Option<SessionKind>) -> Option<Desktop> {
    let kind = kind.filter(|k| k.kind == SessionType::Wayland)?;
    Some(match kind.desktop {
        faro_platform_linux::Desktop::Gnome => Desktop::Gnome,
        faro_platform_linux::Desktop::Kde => Desktop::Kde,
        _ => Desktop::Other,
    })
}

/// The desktop of service session `session`: what its agent was started
/// with. A service that starts no agents (development) runs in the session
/// itself.
pub fn desktop_of(session: &str) -> Option<Desktop> {
    let id = faro_platform_linux::logind::parse_service_id(session);
    match id.and_then(|id| presence().launched.get(id).cloned()) {
        Some(agent) => portal_desktop(agent.kind),
        None => portal_desktop(SessionKind::from_env()),
    }
}

#[derive(Default)]
struct Presence {
    /// logind session id → the agent started there. Only processes the
    /// launcher spawned itself are listed, and each is removed before it
    /// is reaped, so a listed pid is never a recycled one.
    launched: BTreeMap<String, Launched>,
    /// logind session id → the agent the service itself stopped there last,
    /// to start another ([`set_replaced`]).
    replaced: BTreeMap<String, u32>,
}

fn presence() -> std::sync::MutexGuard<'static, Presence> {
    static P: OnceLock<Mutex<Presence>> = OnceLock::new();
    P.get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Record the agent of logind session `session`.
pub fn set_launched(session: &str, agent: Launched) {
    let mut p = presence();
    // The kernel gave the new one the pid of the one that was replaced.
    if p.replaced.get(session) == Some(&agent.pid) {
        p.replaced.remove(session);
    }
    p.launched.insert(session.to_owned(), agent);
}

/// Forget `pid` as the agent of `session`. Another one recorded there since
/// (the session's id came back) stays.
pub fn forget_launched(session: &str, pid: u32) {
    let mut p = presence();
    if p.launched.get(session).is_some_and(|a| a.pid == pid) {
        p.launched.remove(session);
    }
}

/// Say that the service is about to stop agent `pid` of `session` itself, to
/// start another in its place. Said before the agent is told, so that it is
/// known by the time its connection closes.
pub fn set_replaced(session: &str, pid: u32) {
    presence().replaced.insert(session.to_owned(), pid);
}

/// Whether the agent `pid` that left the service session `session`
/// (`logind:<id>`) was stopped by the service ([`set_replaced`]). It says so
/// once.
pub fn take_replaced(session: &str, pid: Option<u32>) -> bool {
    let Some(id) = faro_platform_linux::logind::parse_service_id(session) else {
        return false;
    };
    let mut p = presence();
    let it_was = pid.is_some() && p.replaced.get(id).copied() == pid;
    if it_was {
        p.replaced.remove(id);
    }
    it_was
}

/// Every agent the launcher holds now.
pub fn launched() -> BTreeMap<String, Launched> {
    presence().launched.clone()
}

/// Whether `pid` is an agent the launcher started for account `uid`, in
/// any of its sessions (the socket is per account; [`session_pid_allowed`]
/// then pins the session at `Hello`).
fn launched_for_account(uid: u32, pid: u32) -> bool {
    presence()
        .launched
        .values()
        .any(|a| a.uid == uid && a.pid == pid)
}

/// Whether a connection naming the service session `session`
/// (`logind:<id>`) may come from `pid`: only from the agent the launcher
/// started in that very session.
pub fn session_pid_allowed(session: &str, pid: Option<u32>) -> bool {
    let Some(id) = faro_platform_linux::logind::parse_service_id(session) else {
        return false;
    };
    pid.is_some() && presence().launched.get(id).map(|a| a.pid) == pid
}

/// `PeerPolicy::Spawned` (LINUX.md §5.3), checked at accept, before a byte
/// is read: the peer is an agent the service started for this account,
/// running the installed agent file, which only root can change, and
/// nobody is tracing it.
pub fn check_spawned_peer(peer: &PeerInfo) -> Result<(), String> {
    use faro_platform_linux::{integrity, layout, procfs};
    let pid = peer.pid.ok_or("the kernel did not report the peer's pid")?;
    if !launched_for_account(peer.uid, pid) {
        return Err(format!(
            "pid {pid} is not an agent the service started for uid {}",
            peer.uid
        ));
    }
    // From Linux 6.5 on: that process, and not one that has its pid now.
    if peer.pidfd.as_ref().is_some_and(|p| !p.is_running_as(pid)) {
        return Err(format!("the process that connected as pid {pid} has ended"));
    }
    let program = std::path::Path::new(layout::AGENT_PROGRAM);
    if !procfs::runs_file(pid, program) {
        return Err(format!("pid {pid} does not run {}", layout::AGENT_PROGRAM));
    }
    if let Some(why) = integrity::program_tamper(program) {
        return Err(why);
    }
    match procfs::tracer(pid) {
        Some(t) => Err(format!("pid {pid} is being traced by pid {t}")),
        None if procfs::status(pid).is_some() => Ok(()),
        None => Err(format!("cannot read the status of pid {pid}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_launched_pid_may_speak_for_its_session() {
        set_launched(
            "t7",
            Launched {
                uid: 1000,
                pid: 4242,
                kind: SessionKind::from_vars(Some("wayland"), Some("KDE")),
            },
        );
        assert!(session_pid_allowed("logind:t7", Some(4242)));
        assert!(!session_pid_allowed("logind:t7", Some(4243)));
        assert!(!session_pid_allowed("logind:t7", None));
        assert!(!session_pid_allowed("logind:t8", Some(4242)));
        assert!(!session_pid_allowed("uid:1000", Some(4242)));
        assert!(launched_for_account(1000, 4242));
        assert!(!launched_for_account(1001, 4242));
        assert_eq!(desktop_of("logind:t7"), Some(Desktop::Kde));
        // Another agent's end doesn't touch it.
        forget_launched("t7", 4243);
        assert!(session_pid_allowed("logind:t7", Some(4242)));
        forget_launched("t7", 4242);
        assert!(!session_pid_allowed("logind:t7", Some(4242)));
    }

    #[test]
    fn the_kind_of_a_session_is_logind_s_or_what_its_agent_was_started_for() {
        let mut s = LogindSession {
            id: "t11".into(),
            kind: "wayland".into(),
            desktop: "ubuntu".into(),
            ..LogindSession::default()
        };
        let says = |s: &LogindSession| session_kind(s).map(|k| k.to_string());
        assert_eq!(says(&s).as_deref(), Some("GNOME on Wayland"));
        s.desktop = "Hypr\u{1b}land".into();
        assert_eq!(says(&s).as_deref(), Some("Hyprland on Wayland"));
        s.desktop = String::new();
        assert_eq!(says(&s).as_deref(), Some("Wayland"));
        // A desktop from a text console, which logind has no name for: the
        // compositor that was found there.
        let agent = |desktop| Launched {
            uid: 1000,
            pid: 77,
            kind: SessionKind::from_vars(Some("wayland"), Some(desktop)),
        };
        set_launched("t11", agent("sway"));
        assert_eq!(says(&s).as_deref(), Some("sway on Wayland"));
        forget_launched("t11", 77);
        s.kind = "x11".into();
        assert_eq!(says(&s).as_deref(), Some("X11"));
        s.kind = "tty".into();
        assert_eq!(says(&s), None);
    }

    #[test]
    fn only_a_wayland_session_has_a_portal_s_token() {
        let of = |t, d| portal_desktop(SessionKind::from_vars(Some(t), Some(d)));
        assert_eq!(of("wayland", "ubuntu:GNOME"), Some(Desktop::Gnome));
        assert_eq!(of("wayland", "KDE"), Some(Desktop::Kde));
        assert_eq!(of("wayland", "sway"), Some(Desktop::Other));
        assert_eq!(of("x11", "ubuntu:GNOME"), None);
        assert_eq!(portal_desktop(None), None);
    }

    #[test]
    fn a_replaced_agent_is_that_one_and_only_once() {
        set_replaced("t9", 51);
        assert!(!take_replaced("logind:t9", Some(52)));
        assert!(!take_replaced("logind:t9", None));
        assert!(!take_replaced("logind:t8", Some(51)));
        assert!(take_replaced("logind:t9", Some(51)));
        assert!(!take_replaced("logind:t9", Some(51)));
        // The next agent got the same pid; it is no longer that one.
        set_replaced("t9", 51);
        set_launched(
            "t9",
            Launched {
                uid: 1000,
                pid: 51,
                kind: None,
            },
        );
        assert_eq!(desktop_of("logind:t9"), None);
        assert!(!take_replaced("logind:t9", Some(51)));
        forget_launched("t9", 51);
    }
}
