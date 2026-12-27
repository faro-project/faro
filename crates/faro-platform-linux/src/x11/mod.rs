//! The X11 backend (LINUX.md §6.1, §7; task T9): what the agent does in a
//! session whose type is `x11`, on any desktop.
//!
//! | Trait | Module | How |
//! |---|---|---|
//! | `ScreenCapture` | [`capture`] | `ShmGetImage` of the root window, one frame for each monitor; `GetImage` without shared memory |
//! | `ForegroundInfo` | [`foreground`] | `_NET_ACTIVE_WINDOW`, the window's `WM_CLASS` and title, its process from the X server |
//! | `SessionState` | [`session`] | the screen saver extension's idle time, DPMS, and [`crate::session`] for lock and sleep |
//! | `TamperSignals` | [`X11Tamper`] | a display that keeps failing while others capture |
//!
//! The X protocol is spoken in Rust (`x11rb`), so the agent links no X
//! library. [`pixels`], [`monitors`] and [`props`] are the pure half
//! (layouts, rectangles, property bytes), compiled and tested on every OS;
//! the rest needs an X server and is tested on Xvfb (`tests/x11_xvfb.rs`).
//!
//! The browser's address comes from the accessibility bus, as on every
//! desktop ([`crate::atspi`]).
//!
//! **Not here:** the block screen and Go back (§2), and the status icon (§10.2).
//! Capture, classification, reports and tamper signals don't need them;
//! website blocking's layer 2 does.
//!
//! **What X11 can't promise** (LINUX.md §5.4): any program the member runs
//! can read, draw over and relabel every window. Faro on X11 sees what the
//! session shows it.

pub mod monitors;
pub use crate::pixels;
pub mod props;

#[cfg(target_os = "linux")]
pub mod capture;
#[cfg(target_os = "linux")]
mod conn;
#[cfg(target_os = "linux")]
pub mod foreground;
#[cfg(target_os = "linux")]
pub mod session;

#[cfg(target_os = "linux")]
pub use capture::X11Capture;
#[cfg(target_os = "linux")]
pub use conn::Display;
#[cfg(target_os = "linux")]
pub use foreground::X11Foreground;
#[cfg(target_os = "linux")]
pub use session::X11Session;

#[cfg(target_os = "linux")]
use crate::atspi::Addresses;
#[cfg(target_os = "linux")]
use faro_platform::LockBelief;
use faro_platform::{DisplayHealth, TamperSignal, TamperSignals};

/// The agent's own tamper signals on X11: a monitor that has failed to
/// capture [`faro_platform::DISPLAY_FAIL_AFTER`] times in a row while
/// another captured, reported once as `capture_failing` for one monitor,
/// and that it is back.
/// Everything else
/// that can be observed on Linux is the service's to observe (LINUX.md
/// §8.1).
#[derive(Debug, Clone, Default)]
pub struct X11Tamper {
    displays: DisplayHealth,
}

impl X11Tamper {
    /// Reads the failures the capture sharing `displays` records.
    pub fn new(displays: DisplayHealth) -> X11Tamper {
        X11Tamper { displays }
    }
}

impl TamperSignals for X11Tamper {
    fn poll(&mut self) -> Vec<TamperSignal> {
        self.displays.take_signals()
    }

    fn poll_restored(&mut self) -> Vec<TamperSignal> {
        self.displays.take_restored()
    }
}

/// Everything the agent needs in an X11 session, on `display`.
/// `logind_session` is the agent's logind session id, for the lock state;
/// `belief` is the service's word for whether it believes that. `addresses`
/// reads the browsers' addresses, and is started here.
///
/// Nothing is opened here: the connection is made at the first capture or
/// observation, on the thread that makes it, and a display that isn't
/// there fails each capture saying so.
#[cfg(target_os = "linux")]
pub fn agent_platform(
    display: Display,
    logind_session: Option<&str>,
    belief: LockBelief,
    addresses: &Addresses,
) -> faro_platform::AgentPlatform {
    let session = X11Session::new(display.clone(), logind_session);
    session.facts().believed_as(belief);
    addresses.start(crate::atspi::Options::new(session.facts()));
    agent_platform_with(display, session, addresses)
}

/// The same with a session read in another way (tests).
#[cfg(target_os = "linux")]
pub fn agent_platform_with(
    display: Display,
    session: X11Session,
    addresses: &Addresses,
) -> faro_platform::AgentPlatform {
    let health = DisplayHealth::default();
    let facts = session.facts();
    let capture = X11Capture::new(display.clone()).with_health(health.clone());
    faro_platform::AgentPlatform {
        capture: Box::new(capture),
        foreground: Box::new(
            X11Foreground::new(display)
                .with_facts(facts)
                .with_addresses(addresses.clone()),
        ),
        session: Box::new(session),
        tamper: Box::new(crate::BothTamper(
            Box::new(X11Tamper::new(health)),
            Box::new(addresses.tamper()),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use faro_platform::DISPLAY_FAIL_AFTER;

    #[test]
    fn a_display_that_keeps_failing_is_reported_once() {
        let health = DisplayHealth::default();
        let mut tamper = X11Tamper::new(health.clone());
        assert!(tamper.poll().is_empty());
        for _ in 0..DISPLAY_FAIL_AFTER {
            health.record(&[70], &[71]);
        }
        assert_eq!(
            tamper.poll(),
            vec![TamperSignal::CaptureFailing {
                consecutive_failures: DISPLAY_FAIL_AFTER,
                one_display: true,
            }]
        );
        assert!(tamper.poll().is_empty());
    }
}
