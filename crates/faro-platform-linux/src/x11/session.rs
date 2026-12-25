//! Idle, locked, display off and asleep on X11 (LINUX.md §7.3).
//!
//! * **Idle:** the screen saver extension's time since the last input
//!   (`MIT-SCREEN-SAVER`, `QueryInfo`), which every X server of the target
//!   desktops has. Without it, logind's idle hint; without that, never
//!   idle, so capture isn't skipped on a guess.
//! * **Display off:** DPMS (`DPMSInfo`): power management on, and the
//!   display at a level other than "on". A server that can't do DPMS (a
//!   virtual display) is never reported as off. Neither Xvfb nor Xorg's
//!   dummy driver can do DPMS, so the "off" half is tested against a
//!   stand-in X server only (`tests/x11_dpms.rs`; spike L14).
//! * **Locked:** X itself has no notion of a locked screen. logind's
//!   `LockedHint` for the agent's session, confirmed by the desktop, or the
//!   desktop's screen saver saying that it is up ([`crate::session`]). A
//!   locker that tells neither logind nor the session bus is not seen, and
//!   captures of its lock screen are ordinary captures.
//! * **Asleep:** as everywhere ([`crate::session`]).
//!
//! Each call is one round trip to the X server. A call that fails answers
//! "not idle, display on".

use faro_platform::{SessionChange, SessionState};
use x11rb::protocol::dpms::{ConnectionExt as _, DPMSMode};
use x11rb::protocol::screensaver::ConnectionExt as _;

use super::conn::{Display, XError};
use crate::session::{Desktop, IdleSource, LogindSessionState, Observed, Options, SessionFacts};

/// [`SessionState`] for an X11 session.
pub struct X11Session {
    display: Display,
    /// The lock, sleep and logind's hints.
    state: LogindSessionState,
}

impl X11Session {
    /// `logind_session` is the agent's logind session id
    /// (`XDG_SESSION_ID`), for the lock state; without one the session is
    /// never seen as locked.
    pub fn new(display: Display, logind_session: Option<&str>) -> X11Session {
        // The idle time and the display are read here.
        X11Session::with(display, logind_session, Options::new(Desktop::x11()))
    }

    /// As [`X11Session::new`], with other buses or waits (tests).
    pub fn with(display: Display, logind_session: Option<&str>, options: Options) -> X11Session {
        let state = logind_session
            .and_then(|id| LogindSessionState::start(id, options))
            .unwrap_or_else(LogindSessionState::clocks_only);
        X11Session { display, state }
    }

    /// What other parts of the agent may ask of the session.
    pub fn facts(&self) -> SessionFacts {
        self.state.facts()
    }

    /// What the buses said, for the session probe.
    pub fn observed(&self) -> Observed {
        self.state.observed()
    }

    /// Seconds without input, and who says so.
    pub fn idle(&self) -> (u64, IdleSource) {
        match self.x_idle_ms() {
            Some(ms) => (u64::from(ms) / 1000, IdleSource::XServer),
            None => {
                let j = self.state.observed().judged;
                (j.idle_secs, j.idle_source)
            }
        }
    }

    /// Milliseconds since the last input, from the X server.
    fn x_idle_ms(&self) -> Option<u32> {
        self.display
            .with(|x| {
                if !x.screensaver {
                    return Ok(None);
                }
                let info = x
                    .conn
                    .screensaver_query_info(x.root)?
                    .reply()
                    .map_err(|e| XError::reply("ScreenSaverQueryInfo", e))?;
                Ok(Some(info.ms_since_user_input))
            })
            .ok()
            .flatten()
    }
}

/// Whether DPMS has the display off: power management is on, and the
/// display is at standby, suspend or off. With power management off, the
/// level the server reports means nothing.
fn display_off(enabled: bool, level: DPMSMode) -> bool {
    enabled && level != DPMSMode::ON
}

impl SessionState for X11Session {
    fn idle_secs(&self) -> u64 {
        self.idle().0
    }

    fn is_locked(&self) -> bool {
        self.state.is_locked()
    }

    fn display_asleep(&self) -> bool {
        self.display
            .with(|x| {
                if !x.dpms {
                    return Ok(false);
                }
                let info = x
                    .conn
                    .dpms_info()?
                    .reply()
                    .map_err(|e| XError::reply("DPMSInfo", e))?;
                Ok(display_off(info.state, info.power_level))
            })
            .unwrap_or(false)
    }

    fn poll_changes(&mut self) -> Vec<SessionChange> {
        let asleep = self.display_asleep();
        self.state.changes_with_display(asleep)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_display_is_off_only_while_power_management_says_so() {
        assert!(!display_off(true, DPMSMode::ON));
        for level in [DPMSMode::STANDBY, DPMSMode::SUSPEND, DPMSMode::OFF] {
            assert!(display_off(true, level));
            assert!(!display_off(false, level), "power management is off");
        }
    }
}
