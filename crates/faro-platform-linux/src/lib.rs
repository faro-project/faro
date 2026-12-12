//! # faro-platform-linux
//!
//! The Linux implementation of the `faro-platform` traits (docs/LINUX.md;
//! ARCHITECTURE.md §3.2). Targets: Ubuntu 22.04 and later, the Fedora
//! releases the Fedora project still supports, and Arch Linux; GNOME and
//! KDE on Wayland first, plus X11; wlroots later (LINUX.md §2, §21).
//!
//! | Concern | Module | Runs in |
//! |---|---|---|
//! | Which session, which backend | [`desktop`]: `XDG_SESSION_TYPE` and `XDG_CURRENT_DESKTOP` as the service set them | agent |
//! | What can't be done in a session | [`unavailable`]: capture that fails saying why | agent |
//! | `BootClock` | [`boot_clock`]: `CLOCK_BOOTTIME`, `/proc/sys/kernel/random/boot_id` | service |
//! | Package layout | [`layout`] | both |
//!
//! Nothing here has run on a Linux desktop yet (LINUX.md §18): what depends
//! on a spike says so where it matters.
//!
//! The pure half of each module (parsing, checks, decisions) is compiled
//! and tested on every OS; what talks to the kernel, the buses or the
//! display is `cfg(target_os = "linux")`. On other OSes this crate is only
//! that pure half.
//!
//! ## Privacy invariants
//!
//! Captured pixels only ever exist in memory, in a zeroizing
//! [`faro_platform::Frame`]. Nothing in this crate writes images to disk or
//! logs pixels, window titles, app names or URLs at `info` or above.

#![cfg_attr(not(target_os = "linux"), allow(unused))]

pub mod boot_clock;
pub mod desktop;
pub mod layout;
pub mod unavailable;

#[cfg(target_os = "linux")]
pub use boot_clock::LinuxBootClock;
pub use desktop::{CaptureBackend, Desktop, SessionKind, SessionType};

/// Constructors for the Linux platform bundle.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinuxPlatform;

impl LinuxPlatform {
    /// Everything the session agent needs, for the session kind the
    /// service gave it (`None`: the agent was started outside a graphical
    /// session, or by something other than the service).
    ///
    /// Each backend that this build doesn't have yet is
    /// [`unavailable`]: capture fails saying why, and the service reports
    /// `capture_failing` as for any session it can't see.
    pub fn agent_platform(kind: Option<&SessionKind>) -> faro_platform::AgentPlatform {
        let why = match kind {
            None => "no graphical session type was given to the agent".to_owned(),
            Some(k) => match k.capture_backend() {
                CaptureBackend::Unsupported => {
                    format!("{k}: Faro can't capture the screen in this kind of desktop session")
                }
                b => format!("{k}: this build has no {b:?} capture yet"),
            },
        };
        faro_platform::AgentPlatform {
            capture: Box::new(unavailable::NoCapture::new(why)),
            foreground: Box::new(unavailable::NoForeground),
            session: Box::new(unavailable::NoSession),
            tamper: Box::new(unavailable::NoTamper),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_session_gets_a_capture_that_says_why_it_fails() {
        let k = SessionKind::from_vars(Some("wayland"), Some("Hyprland"));
        let mut p = LinuxPlatform::agent_platform(k.as_ref());
        let err = p.capture.capture_all_displays().unwrap_err();
        assert!(err.to_string().contains("Hyprland"), "{err}");
        let mut none = LinuxPlatform::agent_platform(None);
        assert!(none.capture.capture_all_displays().is_err());
    }
}
