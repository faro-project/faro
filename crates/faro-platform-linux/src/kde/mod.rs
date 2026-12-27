//! KDE Plasma on Wayland (docs/LINUX.md §6.3, task T13): the screen from
//! KWin itself, through its `org.kde.KWin.ScreenShot2` interface, with the
//! screen-cast [`crate::portal`] as the fallback.
//!
//! | Part | Module |
//! |---|---|
//! | KWin's names, its list of screens, its pictures as bytes | [`proto`] |
//! | Which process is KWin; when the portal takes over | [`rules`] |
//! | The conversation on the session bus | `client` |
//! | The process that makes the call KWin checks | `helper` |
//! | Rounds, displays, the fallback | this module |
//! | The app in front, from a script KWin runs | [`front`] |
//!
//! **One picture for each screen, when a capture is due.** Nothing is
//! shown to the member, nothing is held open, and there is no token. The
//! screens and their places come from KWin's `supportInformation`; each is
//! then asked for by name (`CaptureScreen`). KWin answers with the size
//! and format and writes the pixels to a pipe, which the agent reads into
//! memory, scales to a frame and wipes. Asking for the whole workspace in
//! one picture (`CaptureWorkspace`) would lose more of each screen in the
//! scaling, and one screen failing couldn't be told from the others.
//!
//! **Who is believed.** Only a KWin that the system installed: see
//! [`rules::is_program`] for how the agent tells, and why the file the
//! process runs is usually hidden from it.
//!
//! **Who KWin believes.** A program that an installed desktop file names,
//! with [`proto::SHOT_INTERFACE`] in its [`proto::RESTRICTED_KEY`]
//! ([`crate::layout::DESKTOP_FILE`] for the agent). KWin 5.27:
//!
//! * finds the caller by the file it runs, which the agent hides: so a
//!   short-lived helper process makes the call (see `helper`);
//! * compares it with the file each desktop entry's `Exec` starts with,
//!   and takes one entry that matches. With a second entry for the same
//!   program that lacks the key, which of the two it takes varies from
//!   one start of KWin to the next. An entry of the same file name in the
//!   member's `~/.local/share/applications` replaces the system's. Either
//!   way a member can take the permission away without root, which ends in
//!   the fallback and its dialog;
//! * says no with the error `NoAuthorized`, at once, showing nothing.
//!
//! **When the portal takes over.** When KWin can't be asked (it refuses,
//! isn't there, isn't the system's, has no such interface, or lists its
//! screens in a way Faro can't read) in [`rules::FALL_BACK_AFTER`]
//! captures in a row, each asked twice. That capture and the ones after
//! it go through the portal, whose dialog the member then sees once.
//! Every [`rules::KWIN_AGAIN_EVERY`] KWin is tried again, and when it
//! gives a picture the portal's share is closed. A capture that only
//! failed (no answer in time, a picture that can't be read) never brings
//! the portal up: it is a failed capture.
//!
//! **A screen that is off** is left out of the round (KWin says which are,
//! [`crate::wayland`]): no picture, and no failure. When all are, the
//! session's display is off, and the service asks for nothing.
//!
//! **What the agent reports.** Each failed round is a failed capture. A
//! screen that fails [`faro_platform::DISPLAY_FAIL_AFTER`] times in a row
//! while another is captured is `capture_failing`, as in the other
//! backends. On the fallback, also what the portal backend reports.
//!
//! **Limits.** Each picture has a time limit, as has the round; the bytes
//! read are bounded by what KWin said, and that by
//! [`proto::MAX_IMAGE_BYTES`]. Pixels exist only in memory that is wiped,
//! and are never logged; nor is KWin's description, or a screen's name
//! above `debug`.
//!
//! # Not done
//!
//! * For the app in front, see [`front`]'s own list.
//! * A program that holds KWin's name without being KWin is logged, not
//!   reported (§8.3, task T18), and the table of system programs of §5.4
//!   (`sessions.toml`) isn't read: [`KWIN_PROGRAMS`] is built in.
//! * No share has been completed through KDE's portal. It accepts the
//!   agent (through the portal backend's own helper process), but its
//!   dialog came up empty where this was run, without the rest of Plasma.
//! * On the fallback, a monitor left out of the dialog isn't noticed.
//! * KWin 5.27 gives no picture while the screen is locked, so a capture
//!   then fails after the time limit. The lock is the service's to know.
//!   What was asked for then waits in KWin past the unlock; `client` makes
//!   KWin draw the screen when a picture is late, which clears that.
//! * Run on KWin 5.27.11 only, headless, without the rest of Plasma
//!   (docs/LINUX.md §19). Never on Plasma 5.24 or 6.

pub mod front;
pub mod proto;
pub mod rules;

#[cfg(target_os = "linux")]
pub mod client;
#[cfg(target_os = "linux")]
pub mod helper;

#[cfg(target_os = "linux")]
pub use backend::{agent_capture, KdeCapture, KdeTamper, Options};

/// The files KWin runs from in a Wayland session, on the distributions
/// Faro supports.
pub const KWIN_PROGRAMS: &[&str] = &["/usr/bin/kwin_wayland"];
/// What starts KWin in a Plasma session, and again when it crashes. It makes
/// the Wayland socket and hands it down.
pub const KWIN_WRAPPERS: &[&str] = &["/usr/bin/kwin_wayland_wrapper"];

#[cfg(target_os = "linux")]
mod backend {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};

    use faro_platform::{
        DisplayHealth, Frame, PermissionState, PixelFormat, PlatformError, RestoreTokens, Round,
        ScreenCapture, TamperSignal, TamperSignals,
    };

    use super::helper::Helper;
    use super::proto::{self, KwinError};
    use super::rules::{Fallback, ASK_AGAIN_AFTER, KWIN_AGAIN_EVERY};
    use super::{client, KWIN_PROGRAMS};
    use crate::pixels::Scaled;
    use crate::portal::{self, PortalCapture, PortalTamper};
    use crate::wayland::Watch;

    /// How the backend is set up. [`Options::default`] is what the agent
    /// uses; tests change the bus, the programs and the waits.
    pub struct Options {
        /// A bus to use in place of the session bus.
        pub bus_address: Option<String>,
        /// The files KWin may run from.
        pub kwin_programs: Vec<PathBuf>,
        /// What makes the call KWin checks.
        pub helper: Helper,
        /// How long KWin may take to answer, and to give one picture.
        pub picture_limit: Duration,
        /// How long all pictures of a round may take.
        pub round_limit: Duration,
        /// See [`ASK_AGAIN_AFTER`].
        pub ask_again_after: Duration,
        /// See [`KWIN_AGAIN_EVERY`].
        pub kwin_again_every: Duration,
        /// How the portal backend is set up, each time it takes over.
        pub portal: Box<dyn Fn() -> portal::Options + Send>,
        /// Knows which screens are off. `None`: every one counts as on.
        pub watch: Option<Watch>,
    }

    impl Default for Options {
        fn default() -> Self {
            Options {
                bus_address: None,
                kwin_programs: KWIN_PROGRAMS.iter().map(PathBuf::from).collect(),
                helper: Helper::default(),
                picture_limit: Duration::from_secs(5),
                round_limit: Duration::from_secs(12),
                ask_again_after: ASK_AGAIN_AFTER,
                kwin_again_every: KWIN_AGAIN_EVERY,
                portal: Box::new(portal::Options::default),
                watch: None,
            }
        }
    }

    /// The tamper half of the portal backend, while it is in use.
    type PortalSignals = Arc<Mutex<Option<PortalTamper>>>;

    fn lock(signals: &PortalSignals) -> MutexGuard<'_, Option<PortalTamper>> {
        signals.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Screen capture from KWin, or from the portal when KWin can't be
    /// asked.
    pub struct KdeCapture {
        options: Options,
        tokens: RestoreTokens,
        health: DisplayHealth,
        fallback: Fallback,
        portal: Option<PortalCapture>,
        portal_signals: PortalSignals,
        /// When KWin was last tried while the portal is in use.
        kwin_tried: Instant,
    }

    /// The backend's tamper signals (module docs).
    pub struct KdeTamper {
        health: DisplayHealth,
        portal_signals: PortalSignals,
    }

    /// The capture and tamper halves of an agent in a KDE Wayland
    /// session. `tokens` is the portal's, for when it takes over
    /// ([`portal::agent_capture`]). Nothing is asked of KWin until the
    /// first capture.
    pub fn agent_capture(tokens: RestoreTokens, options: Options) -> (KdeCapture, KdeTamper) {
        let health = DisplayHealth::default();
        let portal_signals = PortalSignals::default();
        (
            KdeCapture {
                options,
                tokens,
                health: health.clone(),
                fallback: Fallback::default(),
                portal: None,
                portal_signals: portal_signals.clone(),
                kwin_tried: Instant::now(),
            },
            KdeTamper {
                health,
                portal_signals,
            },
        )
    }

    fn frame(mut scaled: Scaled, display_id: u32) -> Result<Frame, KwinError> {
        // The buffer moves into the frame, which wipes it when dropped.
        let rgba = std::mem::take(&mut *scaled.rgba);
        Frame::new(
            scaled.width,
            scaled.height,
            PixelFormat::Rgba8,
            display_id,
            rgba,
        )
        .map_err(|_| KwinError::Failed("the picture has no size".into()))
    }

    impl KdeCapture {
        /// Whether captures go through the portal now.
        pub fn uses_portal(&self) -> bool {
            self.portal.is_some()
        }

        /// Whether KWin says that `screen` is off.
        fn is_dark(&self, screen: &proto::Screen) -> bool {
            self.options.watch.as_ref().is_some_and(|w| {
                w.dark_screens()
                    .iter()
                    .any(|d| d.is(&screen.name, screen.position))
            })
        }

        /// One picture of every screen that isn't off. An error when there
        /// is none at all.
        async fn round(&self) -> Result<Vec<Frame>, KwinError> {
            let o = &self.options;
            let (kwin, screens) = tokio::time::timeout(o.picture_limit, async {
                let conn = client::connect(o.bus_address.as_deref()).await?;
                let kwin = client::kwin(&conn, &o.kwin_programs).await?;
                let screens = client::screens(&conn, kwin.as_str()).await?;
                Ok::<_, KwinError>((kwin, screens))
            })
            .await
            .map_err(|_| KwinError::Failed("no answer in time".into()))??;

            let started = Instant::now();
            let (mut frames, mut ok, mut failed) = (Vec::new(), Vec::new(), Vec::new());
            let mut first_error = None;
            let mut dark = Vec::new();
            for (screen, id) in screens.iter().zip(proto::display_ids(&screens)) {
                // KWin draws nothing on it, so asking only costs time.
                if self.is_dark(screen) {
                    dark.push(id);
                    continue;
                }
                let limit = o
                    .round_limit
                    .saturating_sub(started.elapsed())
                    .min(o.picture_limit);
                let picture = if limit.is_zero() {
                    Err(KwinError::Failed("the round took too long".into()))
                } else {
                    o.helper.capture(kwin.as_str(), screen, limit).await
                };
                match picture.and_then(|s| frame(s, id)) {
                    Ok(f) => {
                        ok.push(id);
                        frames.push(f);
                    }
                    // It is this program KWin refuses, not this screen.
                    Err(e @ KwinError::Unusable(_)) if frames.is_empty() => return Err(e),
                    // It went dark while it was asked for.
                    Err(_) if self.is_dark(screen) => dark.push(id),
                    Err(e) => {
                        tracing::debug!(monitor = id, screen = %screen.name, error = %e, "no picture of a monitor");
                        failed.push(id);
                        first_error.get_or_insert(e);
                    }
                }
            }
            // A screen that goes dark is neither lost nor back.
            self.health.record_round(Round {
                ok: &ok,
                failed: &failed,
                unasked: &dark,
                partial: false,
                by_order: false,
            });
            match first_error {
                Some(e) if frames.is_empty() => Err(e),
                // The service learns that the display is off within seconds,
                // and stops asking.
                None if frames.is_empty() && !dark.is_empty() => {
                    Err(KwinError::Failed("every screen is off".into()))
                }
                _ => Ok(frames),
            }
        }

        /// [`Self::round`], asked a second time when KWin can't be asked
        /// (`patient`), on a runtime of its own. The caller is the
        /// agent's platform thread, never a runtime's.
        fn ask_kwin(&self, patient: bool) -> Result<Vec<Frame>, KwinError> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| KwinError::Failed(format!("cannot start a runtime: {e}")))?;
            rt.block_on(async {
                match self.round().await {
                    Err(KwinError::Unusable(why)) if patient => {
                        tracing::debug!(%why, "asking KWin again");
                        tokio::time::sleep(self.options.ask_again_after).await;
                        self.round().await
                    }
                    other => other,
                }
            })
        }

        fn use_portal(&mut self, why: &str) {
            tracing::warn!(%why, "capturing through the desktop's screen share instead of KWin");
            let (capture, tamper) =
                portal::agent_capture(self.tokens.clone(), (self.options.portal)());
            self.portal = Some(capture);
            *lock(&self.portal_signals) = Some(tamper);
            self.kwin_tried = Instant::now();
        }

        fn leave_portal(&mut self) {
            tracing::info!("KWin gives the screen again; the screen share is closed");
            // The share closes when both halves are gone.
            self.portal = None;
            let tamper = lock(&self.portal_signals).take();
            drop(tamper);
            self.fallback.captured();
        }
    }

    impl ScreenCapture for KdeCapture {
        fn capture_all_displays(&mut self) -> Result<Vec<Frame>, PlatformError> {
            if self.portal.is_some() && self.kwin_tried.elapsed() >= self.options.kwin_again_every {
                self.kwin_tried = Instant::now();
                if let Ok(frames) = self.ask_kwin(false) {
                    self.leave_portal();
                    return Ok(frames);
                }
            }
            if self.portal.is_none() {
                match self.ask_kwin(true) {
                    Ok(frames) => {
                        self.fallback.captured();
                        return Ok(frames);
                    }
                    Err(e @ KwinError::Failed(_)) => return Err(PlatformError::Os(e.to_string())),
                    Err(e @ KwinError::Unusable(_)) => {
                        if !self.fallback.unusable() {
                            return Err(PlatformError::Unavailable(e.to_string()));
                        }
                        self.use_portal(&e.to_string());
                    }
                }
            }
            match &mut self.portal {
                Some(portal) => portal.capture_all_displays(),
                None => Err(PlatformError::Unavailable("no capture backend".into())),
            }
        }

        /// KWin asks nobody and there is nothing to grant; the portal has
        /// a permission.
        fn permission_state(&self) -> PermissionState {
            self.portal
                .as_ref()
                .map_or(PermissionState::NotRequired, |p| p.permission_state())
        }
    }

    impl TamperSignals for KdeTamper {
        fn poll(&mut self) -> Vec<TamperSignal> {
            let mut signals = self.health.take_signals();
            if let Some(portal) = lock(&self.portal_signals).as_mut() {
                signals.extend(portal.poll());
            }
            signals
        }

        fn poll_restored(&mut self) -> Vec<TamperSignal> {
            let mut restored = self.health.take_restored();
            if let Some(portal) = lock(&self.portal_signals).as_mut() {
                restored.extend(portal.poll_restored());
            }
            restored
        }
    }
}

#[cfg(test)]
mod tests {
    /// The packaged desktop file must name the agent, and the interface
    /// this module calls, or KWin refuses every capture.
    #[test]
    fn the_packaged_desktop_file_lets_the_agent_capture() {
        let file = include_str!("../../../../installers/linux/org.faro-project.Faro.desktop");
        let value = |key: &str| {
            file.lines()
                .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
                .map(str::trim)
        };
        assert_eq!(value("Exec"), Some(crate::layout::AGENT_PROGRAM));
        assert_eq!(
            value(super::proto::RESTRICTED_KEY),
            Some(super::proto::SHOT_INTERFACE)
        );
    }
}
