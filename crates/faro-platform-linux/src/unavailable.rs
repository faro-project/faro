//! The backends for what this build can't do in a session (LINUX.md §2:
//! "An unknown desktop ... gets an agent that can't capture. That is
//! reported, never silent").
//!
//! Capture fails every time with [`PlatformError::Unavailable`], and the
//! service's capture-failure count reaches `capture_failing` at its usual
//! threshold. Since every Wayland desktop has a backend ([`crate::wlroots`]
//! says when a desktop is `unsupported_desktop`), this is left for an agent
//! that was given no graphical session.
//! The rest answer "nothing known": no app in front, never idle, never
//! locked. None of them pretends to have seen the screen.

use faro_platform::{
    AppInfo, ForegroundInfo, PermissionState, PlatformError, ScreenCapture, SessionState,
    TamperSignal, TamperSignals,
};

/// A capture that always fails, saying why.
#[derive(Debug, Clone)]
pub struct NoCapture {
    why: String,
}

impl NoCapture {
    /// `why` is shown in the service's status and log: the session kind
    /// and what is missing, never anything from the screen.
    pub fn new(why: impl Into<String>) -> Self {
        NoCapture { why: why.into() }
    }
}

impl ScreenCapture for NoCapture {
    fn capture_all_displays(&mut self) -> faro_platform::Result<Vec<faro_platform::Frame>> {
        Err(PlatformError::Unavailable(self.why.clone()))
    }

    /// No consent was asked for, and none can be given: the capture fails
    /// for want of a backend, not of a permission.
    fn permission_state(&self) -> PermissionState {
        PermissionState::NotRequired
    }
}

/// No foreground information.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoForeground;

impl ForegroundInfo for NoForeground {
    fn active_app(&self) -> Option<AppInfo> {
        None
    }

    fn window_title(&self) -> Option<String> {
        None
    }
}

/// No session state: never idle, never locked. Capture isn't paused by a
/// lock it can't see, so a locked screen it can't read counts as failed
/// captures, which is the honest outcome.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSession;

impl SessionState for NoSession {
    fn idle_secs(&self) -> u64 {
        0
    }

    fn is_locked(&self) -> bool {
        false
    }
}

/// No tamper signals of the agent's own.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoTamper;

impl TamperSignals for NoTamper {
    fn poll(&mut self) -> Vec<TamperSignal> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_fails_saying_why_and_asks_for_nothing() {
        let mut c = NoCapture::new("wayland/Hyprland: no capture backend");
        match c.capture_all_displays() {
            Err(PlatformError::Unavailable(why)) => assert!(why.contains("Hyprland")),
            other => panic!("{other:?}"),
        }
        assert_eq!(c.permission_state(), PermissionState::NotRequired);
        assert!(NoForeground.active_app().is_none());
        assert!(!NoSession.is_locked());
        assert!(NoTamper.poll().is_empty());
    }
}
