//! Idle, locked, display off and asleep on X11 (LINUX.md §7.3).
//!
//! * **Idle:** the screen saver extension's time since the last input
//!   (`MIT-SCREEN-SAVER`, `QueryInfo`), which every X server of the target
//!   desktops has. Without it, logind's idle hint; without that, never
//!   idle, so capture isn't skipped on a guess.
//! * **Display off:** DPMS (`DPMSInfo`): power management on, and the
//!   display at a level other than "on". A server that can't do DPMS (a
//!   virtual display) is never reported as off. Neither Xvfb nor Xorg's
//!   dummy driver can do DPMS, so this has only run against servers that
//!   say they can't: the request to one that can is untested (spike L14).
//! * **Locked:** logind's `LockedHint` for the agent's session, where the
//!   desktop sets it ([`crate::session`]); X itself has no notion of a
//!   locked screen. A desktop whose locker doesn't tell logind is never
//!   seen as locked, and captures of its lock screen are ordinary captures.
//! * **Asleep:** the two clocks, as everywhere ([`crate::session`]).
//!
//! Each call is one round trip to the X server. A call that fails answers
//! "not idle, display on".

use faro_platform::session::{SessionSnapshot, SessionWatch};
use faro_platform::{SessionChange, SessionState};
use x11rb::protocol::dpms::{ConnectionExt as _, DPMSMode};
use x11rb::protocol::screensaver::ConnectionExt as _;

use super::conn::{Display, XError};
use crate::session::{slept_now, LogindSessionState};

/// [`SessionState`] for an X11 session.
pub struct X11Session {
    display: Display,
    logind: Option<LogindSessionState>,
    watch: SessionWatch,
}

impl X11Session {
    /// `logind_session` is the agent's logind session id
    /// (`XDG_SESSION_ID`), for the lock state; without one the session is
    /// never seen as locked.
    pub fn new(display: Display, logind_session: Option<&str>) -> X11Session {
        // The X desktop's own idle time is read here, so Mutter is not asked.
        let logind = logind_session.and_then(|id| LogindSessionState::start(id, false));
        let baseline = SessionSnapshot {
            locked: false,
            display_asleep: false,
            slept: slept_now(),
        };
        X11Session {
            display,
            logind,
            watch: SessionWatch::new(baseline),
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
        match self.x_idle_ms() {
            Some(ms) => u64::from(ms) / 1000,
            None => self.logind.as_ref().map_or(0, |l| l.idle_secs()),
        }
    }

    fn is_locked(&self) -> bool {
        self.logind.as_ref().is_some_and(|l| l.is_locked())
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
        let next = SessionSnapshot {
            locked: self.is_locked(),
            display_asleep: self.display_asleep(),
            slept: slept_now(),
        };
        self.watch.observe(next)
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
