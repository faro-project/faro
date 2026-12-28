//! Wayland desktops that are neither GNOME nor KDE (docs/LINUX.md §6.4):
//! what wlroots' compositors let a program ask, and for the rest the
//! screen-cast [`crate::portal`].
//!
//! | Part | Module |
//! |---|---|
//! | Which way to the screens there is; what a picture may look like | [`rules`] |
//! | The connection to the compositor and everything asked on it | `client` |
//! | The memory it draws into | `memory` |
//! | Whose window is in front, which only sway says | `sway` |
//! | Captures, and when the portal takes over | this module |
//!
//! **What decides is what the compositor offers,** not what the desktop is
//! called: sway, labwc, Wayfire, river and others are built on wlroots, and
//! Hyprland and COSMIC offer some of the same. sway is the one this was made
//! for; every other one is best effort, and nobody promises that it works
//! (LINUX.md §2).
//!
//! | The compositor offers | Captured with |
//! |---|---|
//! | `ext-image-copy-capture-v1` with a source for screens | that |
//! | `wlr-screencopy-unstable-v1` | that |
//! | neither | the screen-cast portal, whose dialog is that desktop's own |
//! | neither, and there is no portal with a screen cast | nothing: `unsupported_desktop`, which names the desktop, after a minute of use |
//!
//! A compositor that can't be reached, or that isn't a program of the
//! system's, is a capture that fails and never a reason for the portal.
//!
//! **One picture of each screen,** all asked for at once, without the
//! pointer, drawn into memory of the agent's that is wiped afterwards, read
//! once at the size of a frame. A monitor that stands on its side is sent
//! its picture lying down, so it is set upright ([`crate::pixels::Turn`]).
//!
//! **A screen that is off** (`wlr-output-power-management`) is left out of
//! the round: no picture and no failure, also when it goes off while it is
//! asked for. When all are, the session's display is off. A screen that is
//! unplugged meanwhile is no screen any more. One that fails while others
//! don't is reported as in the other backends
//! ([`faro_platform::DISPLAY_FAIL_AFTER`]).
//!
//! **Idle time** comes from `ext-idle-notify-v1`, asked as KWin is
//! ([`crate::wayland`]). **The app in front** and its title come from
//! `wlr-foreign-toplevel-management`, which doesn't say which process a
//! window belongs to. sway does, on its own socket. On any other compositor
//! the app goes by its app id alone, and a browser's address isn't read,
//! because nothing says which browser's window it is.
//!
//! **Whom it believes.** The process at the Wayland socket must be this
//! account's and run a program of the system's. Which session the socket
//! belongs to is the service's to check, before it starts the agent
//! ([`crate::session_display`]).
//!
//! # Not done
//!
//! * **Whether the session is locked** no compositor tells another program:
//!   `ext-session-lock-v1` speaks only to the one that locks. A desktop
//!   without a session manager seldom tells logind either, so the lock is
//!   known only where a script sets logind's `LockedHint` (LINUX.md §7.3).
//! * A monitor that is left out of the portal's share is not noticed here:
//!   the compositor's screens are known, but nothing says which of them a
//!   stream shows.
//! * The rotated picture of `ext-image-copy-capture-v1` has been read from a
//!   stand-in only. sway has it from 1.11 on.

pub mod rules;

#[cfg(target_os = "linux")]
pub mod client;
#[cfg(target_os = "linux")]
mod memory;
#[cfg(target_os = "linux")]
mod sway;

#[cfg(target_os = "linux")]
pub use backend::{agent_capture, producer, Options, WlrootsCapture, WlrootsTamper};
#[cfg(target_os = "linux")]
pub use client::Compositor;

#[cfg(target_os = "linux")]
mod backend {
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};

    use faro_platform::screen_cast::RestoreTokens;
    use faro_platform::{
        DisplayHealth, Frame, PermissionState, PixelFormat, PlatformError, Round, ScreenCapture,
        TamperSignal, TamperSignals,
    };

    use super::client::{is_the_systems, Compositor, Link};
    use crate::pipewire::{Judge, Producer};
    use crate::pixels::Scaled;
    use crate::portal::{self, PortalCapture, PortalTamper};

    /// How the capture is set up. [`Options::new`] is what the agent uses.
    pub struct Options {
        /// What the session is, for the reason of a capture that fails.
        pub session: String,
        /// How long a first capture waits for the connection.
        pub connect_limit: Duration,
        /// How long the pictures may take, which are all asked for at once.
        pub picture_limit: Duration,
        /// How long a whole capture may take. The service waits fifteen
        /// seconds, and then drops what comes.
        pub capture_limit: Duration,
        /// How the portal backend is set up, each time it takes over.
        pub portal: Box<dyn Fn() -> portal::Options + Send>,
    }

    impl Options {
        pub fn new(session: String, portal: Box<dyn Fn() -> portal::Options + Send>) -> Options {
            Options {
                session,
                connect_limit: Duration::from_secs(5),
                picture_limit: Duration::from_secs(5),
                capture_limit: Duration::from_secs(12),
                portal,
            }
        }
    }

    /// What the capture leaves for the tamper half.
    #[derive(Default)]
    struct Noted {
        health: DisplayHealth,
        /// The tamper half of the portal backend, while it is in use.
        portal: Option<PortalTamper>,
    }

    type Shared = Arc<Mutex<Noted>>;

    fn lock(noted: &Shared) -> MutexGuard<'_, Noted> {
        noted.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Screen capture from the compositor, or from the portal when that has
    /// no way to give it.
    pub struct WlrootsCapture {
        compositor: Compositor,
        options: Options,
        tokens: RestoreTokens,
        noted: Shared,
        portal: Option<PortalCapture>,
    }

    /// The backend's tamper signals (module docs).
    pub struct WlrootsTamper {
        noted: Shared,
    }

    /// The capture and tamper halves of an agent in such a session. `tokens`
    /// is the portal's, for when it takes over ([`portal::agent_capture`]).
    /// The desktop is asked for nothing before the first capture.
    pub fn agent_capture(
        compositor: Compositor,
        tokens: RestoreTokens,
        options: Options,
    ) -> (WlrootsCapture, WlrootsTamper) {
        let noted = Shared::default();
        (
            WlrootsCapture {
                compositor,
                options,
                tokens,
                noted: noted.clone(),
                portal: None,
            },
            WlrootsTamper { noted },
        )
    }

    /// Whether process `pid` may make the pictures of a screen share on a
    /// desktop Faro doesn't know: the compositor itself, or the system's
    /// part of the portal for some desktop, `xdg-desktop-portal-*`.
    fn may_make_pictures(compositor: &Compositor, pid: u32) -> bool {
        if compositor.pid() == Some(pid) {
            return true;
        }
        let program = crate::procfs::installed_program(pid).ok().flatten();
        let name = program.as_deref().and_then(|p| p.file_name()?.to_str());
        name.is_some_and(|n| n.starts_with("xdg-desktop-portal-")) && is_the_systems(pid)
    }

    /// The same, as the reader of the pictures wants it.
    pub fn producer(compositor: &Compositor) -> Producer {
        let maker = compositor.clone();
        let judge = move |pid| may_make_pictures(&maker, pid);
        Producer::Judged(Judge(Arc::new(judge)))
    }

    fn frame(mut scaled: Scaled, display_id: u32) -> Option<Frame> {
        // The buffer moves into the frame, which wipes it when dropped.
        let rgba = std::mem::take(&mut *scaled.rgba);
        let (w, h) = (scaled.width, scaled.height);
        Frame::new(w, h, PixelFormat::Rgba8, display_id, rgba).ok()
    }

    impl WlrootsCapture {
        /// Whether captures go through the portal now.
        pub fn uses_portal(&self) -> bool {
            self.portal.is_some()
        }

        fn from_compositor(&mut self, deadline: Instant) -> Result<Vec<Frame>, PlatformError> {
            let until = deadline.min(Instant::now() + self.options.picture_limit);
            let all = self
                .compositor
                .pictures(until)
                .map_err(PlatformError::Unavailable)?;
            let (mut ok, mut frames, mut failed) = (Vec::new(), Vec::new(), Vec::new());
            for (id, picture) in all.taken {
                match frame(picture, id) {
                    Some(f) => {
                        ok.push(id);
                        frames.push(f);
                    }
                    None => failed.push(id),
                }
            }
            let mut first_error = None;
            for (id, why) in all.failed {
                tracing::debug!(monitor = id, error = %why, "no picture of a monitor");
                failed.push(id);
                first_error.get_or_insert(why);
            }
            lock(&self.noted).health.record_round(Round {
                ok: &ok,
                failed: &failed,
                unasked: &all.dark,
                partial: false,
                by_order: false,
            });
            if !frames.is_empty() {
                return Ok(frames);
            }
            // With every screen off the service learns so within seconds, and
            // stops asking.
            let why = first_error.unwrap_or_else(|| match all.dark[..] {
                [] => "no screen is in use".into(),
                _ => "every screen is off".into(),
            });
            Err(PlatformError::Os(why))
        }

        fn from_portal(&mut self, deadline: Instant) -> Result<Vec<Frame>, PlatformError> {
            let portal = match &mut self.portal {
                Some(p) => p,
                none => {
                    tracing::info!(
                        "the compositor gives no pictures: the desktop's screen share is tried"
                    );
                    let (capture, tamper) =
                        portal::agent_capture(self.tokens.clone(), (self.options.portal)());
                    lock(&self.noted).portal = Some(tamper);
                    none.insert(capture)
                }
            };
            let left = deadline.saturating_duration_since(Instant::now());
            portal.capture_within(left).map_err(|e| match e {
                // Which desktop it is, is what somebody would want to know.
                PlatformError::Unavailable(why) => PlatformError::Unavailable(format!(
                    "{}: only the desktop's screen share is left: {why}",
                    self.options.session
                )),
                other => other,
            })
        }

        fn leave_portal(&mut self) {
            if self.portal.take().is_some() {
                tracing::info!("the compositor gives pictures; the screen share is closed");
                let tamper = lock(&self.noted).portal.take();
                drop(tamper);
            }
        }
    }

    impl ScreenCapture for WlrootsCapture {
        fn capture_all_displays(&mut self) -> Result<Vec<Frame>, PlatformError> {
            let deadline = Instant::now() + self.options.capture_limit;
            match self.compositor.link(self.options.connect_limit) {
                Link::Up(Some(_)) => {
                    self.leave_portal();
                    self.from_compositor(deadline)
                }
                Link::Up(None) => self.from_portal(deadline),
                Link::None(why) => Err(PlatformError::Unavailable(format!(
                    "{}: no connection to the compositor: {why}",
                    self.options.session
                ))),
                Link::Connecting => Err(PlatformError::Unavailable(format!(
                    "{}: the compositor hasn't answered yet",
                    self.options.session
                ))),
            }
        }

        /// The compositor asks nobody; the portal has a permission.
        fn permission_state(&self) -> PermissionState {
            self.portal
                .as_ref()
                .map_or(PermissionState::NotRequired, |p| p.permission_state())
        }
    }

    impl TamperSignals for WlrootsTamper {
        fn poll(&mut self) -> Vec<TamperSignal> {
            let mut noted = lock(&self.noted);
            let mut signals = noted.health.take_signals();
            if let Some(portal) = noted.portal.as_mut() {
                signals.extend(portal.poll());
            }
            signals
        }

        fn poll_restored(&mut self) -> Vec<TamperSignal> {
            let mut noted = lock(&self.noted);
            let mut restored = noted.health.take_restored();
            if let Some(portal) = noted.portal.as_mut() {
                restored.extend(portal.poll_restored());
            }
            restored
        }
    }
}
