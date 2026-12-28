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
//! | An X11 session | [`x11`]: capture over shared memory for each monitor, the window in front, idle and display off | agent |
//! | KDE Plasma on Wayland | [`kde`]: KWin's `ScreenShot2`, one picture per screen, asked for by a helper process; the portal when KWin can't be asked. The app in front from a script the agent has KWin run ([`kde::front`]) | agent |
//! | GNOME on Wayland (and KDE's fallback) | [`portal`]: the screen-cast portal with a restore token, a share held open, the talking done by a helper process; [`pipewire`]: the newest picture of each monitor from it | agent |
//! | The app in front on GNOME's Wayland session | [`gnome`]: Faro's GNOME Shell extension, believed only from the shell's own connection and the installed copy; switched on once, reported when off or unable to run | agent |
//! | What every desktop shares for the app in front | [`front`]: from the desktop's words to an app and a title, the same on each, and neither behind a lock; [`xdg::apps`]: the names in the computer's desktop files | agent |
//! | The browser's address, on every desktop | [`atspi`]: the accessibility bus, switched on once; only the connection of the browser in front counts; the page is never entered; `scheme://host/` is all that is kept | agent |
//! | Idle time and dark screens on KDE | [`wayland`]: the agent's own connection to KWin | agent |
//! | Image bytes to a frame's pixels | [`pixels`]: any packed RGB layout, read once, at the frame's final size | agent |
//! | What can't be done in a session | [`unavailable`]: capture that fails saying why | agent |
//! | Idle, locked, display off, asleep | [`session`]: logind's hints as the desktop confirms them, Mutter's idle monitor and display, what KWin tells [`wayland`], logind's sleep signal and the two clocks | agent |
//! | The agent's log | `agent_log`: `~/.local/state/faro/faro-agent.log` | agent |
//! | `BootClock` | [`boot_clock`]: `CLOCK_BOOTTIME`, `/proc/sys/kernel/random/boot_id` | service |
//! | Sessions | [`logind`]: graphical logind sessions over D-Bus, watched; [`display_server`]: what runs in a session logind doesn't call graphical | service |
//! | Starting agents | [`launch`] (as the user, a scope, a pidfd) with the environment of [`agent_env`], on the session's own display ([`session_display`]) | service |
//! | The peer check | [`procfs`] (`TracerPid`, the running file) and [`integrity`] (who can change Faro's files) | service |
//! | The session's own programs | [`session_programs`]: which files the bus, the portal, the desktop and PipeWire must be, and whether they are | both |
//! | Virtual machine, VPN, remote desktop | [`tamper`], asking the kernel over [`netlink`] | service |
//! | Enrollment approval | [`polkit`]: `org.faro-project.enroll`, the agent's process as the subject | service |
//! | Clock set | [`clock_change`]: a `timerfd` cancelled when the clock is set | service |
//! | The journal | [`journal`]: whether stderr is systemd's journal stream | service |
//! | Update packages | [`pkgfile`]: the signed envelope, the version inside a `.deb`, `.rpm` or pacman package | service |
//! | Installing them | [`install_cmd`]: the distribution's tool in a `systemd-run` unit; which format is installed | service |
//! | Desktop files | [`xdg`]: an account's Desktop folder, `/etc/os-release` | service (`diagnose`) |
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

pub mod agent_env;
#[cfg(target_os = "linux")]
pub mod agent_log;
pub mod atspi;
pub mod boot_clock;
#[cfg(target_os = "linux")]
mod child;
#[cfg(target_os = "linux")]
pub mod clock_change;
pub mod desktop;
pub mod display_server;
pub mod front;
pub mod gnome;
pub mod install_cmd;
pub mod integrity;
pub mod journal;
pub mod kde;
#[cfg(target_os = "linux")]
pub mod launch;
pub mod layout;
pub mod logind;
pub mod netlink;
pub mod pipewire;
pub mod pixels;
pub mod pkgfile;
pub mod polkit;
pub mod portal;
pub mod procfs;
pub mod session;
pub mod session_display;
pub mod session_programs;
pub mod tamper;
pub mod unavailable;
pub mod wayland;
pub mod x11;
pub mod xdg;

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
    /// `belief` is the service's word for whether it believes the session's
    /// locks, which the agent's loop passes on in the same way as the
    /// tokens (`Agent::with_lock_belief`): the app in front is kept back only
    /// behind a lock it believes.
    ///
    /// `addresses` reads the address of the browser in front, on every
    /// desktop with a backend. It is started here; the agent asks the same
    /// handle whether the session's accessibility is on.
    ///
    /// * An X11 session gets the [`x11`] backend, on the display in
    ///   `DISPLAY`.
    /// * GNOME on Wayland gets the screen-cast [`portal`] backend.
    ///   `tokens` is where the restore token arrives from the service and
    ///   new ones leave: the agent's loop must be given the same handle
    ///   (`Agent::with_screen_cast_tokens`).
    /// * KDE on Wayland gets the [`kde`] backend: KWin's own capture, and
    ///   the portal (with the same `tokens`) when KWin can't be asked
    ///   (LINUX.md §6.3); the app in front from a KWin script.
    /// * Each backend that this build doesn't have yet is
    ///   [`unavailable`]: capture fails saying why, and the service
    ///   reports `capture_failing` as for any session it can't see.
    /// * On a desktop that Faro has no way to capture it is the same, but
    ///   the agent says so itself (`unsupported_desktop`), once.
    pub fn agent_platform(
        kind: Option<&SessionKind>,
        tokens: &faro_platform::RestoreTokens,
        belief: &faro_platform::LockBelief,
        addresses: &atspi::Addresses,
    ) -> faro_platform::AgentPlatform {
        // The signals of the backend, and the browsers that can't be read.
        #[cfg(target_os = "linux")]
        let with_unreadable = |backend: BothTamper| {
            Box::new(BothTamper(Box::new(backend), Box::new(addresses.tamper())))
        };
        #[cfg(target_os = "linux")]
        match kind.map(SessionKind::capture_backend) {
            Some(CaptureBackend::X11) => {
                let session = std::env::var("XDG_SESSION_ID").ok();
                let display = x11::Display::new(None);
                return x11::agent_platform(display, session.as_deref(), belief.clone(), addresses);
            }
            Some(CaptureBackend::Portal) => {
                let (session, facts) = session_state(kind, None);
                facts.believed_as(belief.clone());
                addresses.start(atspi::Options::new(facts.clone()));
                let options = portal::Options {
                    facts: facts.clone(),
                    desktop: Desktop::Gnome.label().to_owned(),
                    setup_file: agent_log::beside(portal::setup::FILE),
                    // GNOME says which monitors there are, so one left
                    // out of the share is noticed.
                    outputs: portal::Outputs::Mutter(
                        gnome::SHELL_PROGRAMS.iter().map(Into::into).collect(),
                    ),
                    reader: portal::pipewire_reader(gnome::SHELL_PROGRAMS.iter().copied()),
                    ..portal::Options::default()
                };
                let (capture, tamper) = portal::agent_capture(tokens.clone(), options);
                // The window in front: Faro's Shell extension, which a lock
                // switches off.
                let (front, extension_off) = gnome::agent_foreground(gnome::Options {
                    facts: facts.clone(),
                    ..gnome::Options::default()
                });
                return faro_platform::AgentPlatform {
                    capture: Box::new(capture),
                    foreground: Box::new(front.with_addresses(addresses.clone())),
                    session,
                    tamper: with_unreadable(BothTamper(Box::new(tamper), Box::new(extension_off))),
                };
            }
            Some(CaptureBackend::KwinScreenShot) => {
                // Idle time and dark screens, from KWin itself.
                let watch = wayland::Watch::start(wayland::Options::new());
                let (session, facts) = session_state(kind, Some(watch.clone()));
                facts.believed_as(belief.clone());
                addresses.start(atspi::Options::new(facts.clone()));
                let shared = std::sync::Arc::default();
                let front = kde::front::Options {
                    facts: facts.clone(),
                    shared: std::sync::Arc::clone(&shared),
                    ..kde::front::Options::default()
                };
                let options = kde::Options {
                    watch: Some(watch),
                    portal: Box::new(move || portal::Options {
                        facts: facts.clone(),
                        desktop: Desktop::Kde.label().to_owned(),
                        setup_file: agent_log::beside(portal::setup::FILE),
                        outputs: portal::Outputs::Kwin(
                            kde::KWIN_PROGRAMS.iter().map(Into::into).collect(),
                        ),
                        reader: portal::pipewire_reader(kde::KWIN_PROGRAMS.iter().copied()),
                        ..portal::Options::default()
                    }),
                    shared,
                    ..kde::Options::default()
                };
                let (foreground, script_off) = kde::front::agent_foreground(front);
                let (capture, tamper) = kde::agent_capture(tokens.clone(), options);
                return faro_platform::AgentPlatform {
                    capture: Box::new(capture),
                    // The same whether KWin or the portal captures.
                    foreground: Box::new(foreground.with_addresses(addresses.clone())),
                    session,
                    tamper: with_unreadable(BothTamper(Box::new(tamper), Box::new(script_off))),
                };
            }
            _ => {}
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (tokens, belief, addresses);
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
            session: session_state(kind, None).0,
            tamper: match kind {
                Some(k) if k.capture_backend() == CaptureBackend::Unsupported => {
                    Box::new(unavailable::UnsupportedTamper::new(k.desktop.label()))
                }
                _ => Box::new(unavailable::NoTamper),
            },
        }
    }
}

/// The tamper signals of two parts of one session's platform.
#[cfg(target_os = "linux")]
struct BothTamper(
    Box<dyn faro_platform::TamperSignals>,
    Box<dyn faro_platform::TamperSignals>,
);

#[cfg(target_os = "linux")]
impl faro_platform::TamperSignals for BothTamper {
    fn poll(&mut self) -> Vec<faro_platform::TamperSignal> {
        let mut all = self.0.poll();
        all.extend(self.1.poll());
        all
    }

    fn poll_restored(&mut self) -> Vec<faro_platform::TamperSignal> {
        let mut all = self.0.poll_restored();
        all.extend(self.1.poll_restored());
        all
    }
}

/// The state of a Wayland session, for the session the service named in
/// `XDG_SESSION_ID`; none known without one. And whether it is locked, for
/// the other backends.
#[cfg(target_os = "linux")]
fn session_state(
    kind: Option<&SessionKind>,
    compositor: Option<wayland::Watch>,
) -> (Box<dyn faro_platform::SessionState>, session::SessionFacts) {
    let desktop = match kind.map(|k| &k.desktop) {
        Some(desktop::Desktop::Gnome) => session::Desktop::gnome(),
        Some(desktop::Desktop::Kde) => session::Desktop::kwin(),
        _ => session::Desktop::Unknown,
    };
    let options = session::Options {
        compositor,
        ..session::Options::new(desktop)
    };
    std::env::var("XDG_SESSION_ID")
        .ok()
        .and_then(|id| session::LogindSessionState::start(&id, options))
        .map_or_else(
            || {
                let none: Box<dyn faro_platform::SessionState> = Box::new(unavailable::NoSession);
                (none, session::SessionFacts::default())
            },
            |s| {
                let facts = s.facts();
                (Box::new(s) as _, facts)
            },
        )
}

#[cfg(not(target_os = "linux"))]
fn session_state(
    _: Option<&SessionKind>,
    _: Option<()>,
) -> (Box<dyn faro_platform::SessionState>, ()) {
    (Box::new(unavailable::NoSession), ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_session_gets_a_capture_that_says_why_it_fails() {
        let k = SessionKind::from_vars(Some("wayland"), Some("Hyprland"));
        let tokens = faro_platform::RestoreTokens::new();
        let belief = faro_platform::LockBelief::default();
        let addresses = atspi::Addresses::default();
        let mut p = LinuxPlatform::agent_platform(k.as_ref(), &tokens, &belief, &addresses);
        let err = p.capture.capture_all_displays().unwrap_err();
        assert!(err.to_string().contains("Hyprland"), "{err}");
        let mut none = LinuxPlatform::agent_platform(None, &tokens, &belief, &addresses);
        assert!(none.capture.capture_all_displays().is_err());
        assert_eq!(none.tamper.poll(), []);
    }

    /// Said once, and only of a desktop with no way to be captured: not of
    /// sway, which has one that isn't built.
    #[test]
    fn a_desktop_without_any_backend_is_named_once() {
        let tokens = faro_platform::RestoreTokens::new();
        let belief = faro_platform::LockBelief::default();
        let addresses = atspi::Addresses::default();
        for (desktop, named) in [
            ("Hyprland", Some("Hyprland")),
            ("", Some("unknown")),
            ("sway", None),
        ] {
            let k = SessionKind::from_vars(Some("wayland"), Some(desktop));
            let mut p = LinuxPlatform::agent_platform(k.as_ref(), &tokens, &belief, &addresses);
            let want: Vec<_> = named
                .map(|d| faro_platform::TamperSignal::UnsupportedDesktop { desktop: d.into() })
                .into_iter()
                .collect();
            assert_eq!(p.tamper.poll(), want, "{desktop:?}");
            assert_eq!(p.tamper.poll(), []);
            assert_eq!(p.tamper.poll_restored(), []);
        }
    }
}
