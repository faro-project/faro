//! KDE Plasma on Wayland (docs/LINUX.md §6.3, task T13): the screen from
//! KWin itself, through its `org.kde.KWin.ScreenShot2` interface, with the
//! screen-cast [`crate::portal`] as the fallback.
//!
//! | Part | Module |
//! |---|---|
//! | KWin's names, its list of screens, its pictures as bytes | [`proto`] |
//! | Which process is KWin; when the portal takes over | [`rules`] |
//! | Whether a member's desktop file took KWin's permission away | [`allowed`] |
//! | The session's monitors, for the portal | `outputs` |
//! | The conversation on the session bus | `client` |
//! | The process that makes the call KWin checks | `helper` |
//! | Rounds, displays, the fallback | this module |
//! | The app in front, from a script KWin runs | [`front`] |
//! | That script kept from running; windows kept out of captures | [`script`] |
//! | Which process an X11 window belongs to | `xowner` |
//!
//! **One picture for each screen, when a capture is due.** Nothing is
//! shown to the member, nothing is held open, and there is no token. The
//! screens and their places come from KWin's `supportInformation`; each is
//! then asked for by name (`CaptureScreen`), all at the same moment, so that
//! one that never answers costs the others nothing. KWin answers with the size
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
//!   the fallback and its dialog, and is reported (below);
//! * says no with the error `NoAuthorized`, at once, showing nothing.
//!
//! **When the portal takes over.** When KWin can't be asked (it refuses,
//! isn't there, isn't the system's, has no such interface, or lists its
//! screens in a way Faro can't read) in [`rules::FALL_BACK_AFTER`]
//! captures in a row, each asked twice. That capture and the ones after
//! it go through the portal, whose dialog the member then sees once.
//! Every [`rules::KWIN_AGAIN_EVERY`] KWin is tried again, for a short time
//! and after the share has given its pictures, and when it gives one the
//! share is closed. A capture that only failed (no answer in time, a
//! picture that can't be read, a helper that is gone) never brings the
//! portal up: it is a failed capture.
//!
//! **No screen at all** (every monitor unplugged) is a display that is off,
//! not a KWin that can't be asked: nothing the portal could help with.
//!
//! **A screen that is off** is left out of the round (KWin says which are,
//! [`crate::wayland`]): no picture, and no failure. When all are, the
//! session's display is off, and the service asks for nothing. A headset for
//! virtual reality is listed as a screen that KWin has no picture of, and is
//! left out as well.
//!
//! **What the agent reports.** Each failed round is a failed capture. A
//! screen that fails [`faro_platform::DISPLAY_FAIL_AFTER`] times in a row
//! while another is captured is `capture_failing`, as in the other
//! backends. A KWin that refuses because of a desktop file or a link in the
//! member's own folder is `permission_revoked` for `kwin_screenshot` ([`allowed`]),
//! over when KWin gives a picture. The script's half: [`script`]. On the
//! fallback, also what the portal backend reports, which KWin tells what
//! monitors there are.
//!
//! **After an update** the agent's program file is another one until the
//! agent is started again. The helper is then whatever file is at the old
//! one's path now, where only root can put one once Faro is installed
//! (`/usr/lib/faro`). That there is one is all that is checked. The agent
//! never falls back because of it (see `helper`).
//!
//! **Limits.** The pictures have a time limit, as has the whole capture,
//! below the service's own; the bytes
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
//! * KWin 5.27 gives no picture while the screen is locked, so a capture
//!   then fails after the time limit. The lock is the service's to know.
//!   What was asked for then waits in KWin past the unlock; `client` makes
//!   KWin draw the screen when a picture is late, which clears that.
//! * Pictures have come from KWin 5.27.11 only, headless, without the rest
//!   of Plasma (docs/LINUX.md §19). KWin 6.7.5 was run without a graphics
//!   card, where it has no `ScreenShot2`; Plasma 5.24 never.

pub mod allowed;
pub mod front;
pub mod proto;
pub mod rules;
pub mod script;

#[cfg(target_os = "linux")]
pub mod client;
#[cfg(target_os = "linux")]
pub mod helper;
#[cfg(target_os = "linux")]
pub(crate) mod outputs;
#[cfg(target_os = "linux")]
mod xowner;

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
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};

    use faro_platform::{
        DisplayHealth, Frame, PermissionState, PixelFormat, PlatformError, RestoreTokens, Round,
        ScreenCapture, TamperSignal, TamperSignals,
    };

    use super::helper::Helper;
    use super::proto::{self, KwinError, Screen};
    use super::rules::{Fallback, ASK_AGAIN_AFTER, KWIN_AGAIN_EVERY};
    use super::{allowed, client, KWIN_PROGRAMS};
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
        /// How long KWin may take to say which screens there are, and to give
        /// the pictures of them, which are all asked for at once.
        pub picture_limit: Duration,
        /// How long a whole capture may take, whatever has to be asked in it.
        /// The service waits fifteen seconds, and then drops what comes.
        pub capture_limit: Duration,
        /// How long KWin may take when it is only tried while the portal is in
        /// use.
        pub try_limit: Duration,
        /// See [`ASK_AGAIN_AFTER`].
        pub ask_again_after: Duration,
        /// See [`KWIN_AGAIN_EVERY`].
        pub kwin_again_every: Duration,
        /// How the portal backend is set up, each time it takes over.
        pub portal: Box<dyn Fn() -> portal::Options + Send>,
        /// Knows which screens are off. `None`: every one counts as on.
        pub watch: Option<Watch>,
        /// Which desktop files decide whether KWin lets the agent.
        pub files: allowed::Files,
        /// How long a capture waits for them to be looked through.
        pub search_limit: Duration,
        /// Set while captures come from the portal's share, for
        /// [`super::front::Options::shared`].
        pub shared: Arc<AtomicBool>,
    }

    impl Default for Options {
        fn default() -> Self {
            Options {
                bus_address: None,
                kwin_programs: KWIN_PROGRAMS.iter().map(PathBuf::from).collect(),
                helper: Helper::default(),
                picture_limit: Duration::from_secs(5),
                capture_limit: Duration::from_secs(12),
                try_limit: Duration::from_secs(4),
                ask_again_after: ASK_AGAIN_AFTER,
                kwin_again_every: KWIN_AGAIN_EVERY,
                portal: Box::new(portal::Options::default),
                watch: None,
                files: allowed::Files::default(),
                search_limit: Duration::from_secs(2),
                shared: Arc::default(),
            }
        }
    }

    /// Whether allies think that the member took KWin's permission away.
    #[derive(Default)]
    struct Permission {
        told_off: bool,
        /// KWin has given a picture, and nothing was reported since.
        known_on: bool,
        off: Vec<TamperSignal>,
        back: Vec<TamperSignal>,
    }

    impl Permission {
        fn signal() -> TamperSignal {
            TamperSignal::PermissionRevoked {
                permission: allowed::PERMISSION.into(),
                never_granted: false,
            }
        }

        fn taken_away(&mut self) {
            if !std::mem::replace(&mut self.told_off, true) {
                self.known_on = false;
                self.back.clear();
                self.off.push(Self::signal());
            }
        }

        /// The first picture says it too: an agent before this one may have
        /// reported it.
        fn given(&mut self) {
            if !std::mem::replace(&mut self.known_on, true) {
                self.told_off = false;
                self.back.push(Self::signal());
            }
        }
    }

    /// What the capture leaves for the tamper half.
    #[derive(Default)]
    struct Noted {
        /// Of the screens KWin was asked for. A new one after the portal was
        /// in use: what the portal reported of a monitor is then over as soon
        /// as KWin captures them all.
        health: DisplayHealth,
        permission: Permission,
        /// The tamper half of the portal backend, while it is in use.
        portal: Option<PortalTamper>,
    }

    type Shared = Arc<Mutex<Noted>>;

    fn lock(noted: &Shared) -> MutexGuard<'_, Noted> {
        noted.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Screen capture from KWin, or from the portal when KWin can't be
    /// asked.
    pub struct KdeCapture {
        options: Options,
        tokens: RestoreTokens,
        noted: Shared,
        fallback: Fallback,
        portal: Option<PortalCapture>,
        /// When KWin was last tried while the portal is in use.
        kwin_tried: Instant,
        search: Option<Search>,
    }

    /// How long after its limit a search may still be reading its last file.
    const SEARCH_ENDS_IN: Duration = Duration::from_secs(5);

    /// A search of the member's desktop files that is still going on.
    struct Search {
        began: Instant,
        answer: mpsc::Receiver<Option<allowed::InTheWay>>,
        /// KWin has given a picture since it began, so that its answer is
        /// about a refusal that is over.
        over: bool,
    }

    /// The backend's tamper signals (module docs).
    pub struct KdeTamper {
        noted: Shared,
    }

    /// The capture and tamper halves of an agent in a KDE Wayland
    /// session. `tokens` is the portal's, for when it takes over
    /// ([`portal::agent_capture`]). Nothing is asked of KWin until the
    /// first capture.
    pub fn agent_capture(tokens: RestoreTokens, options: Options) -> (KdeCapture, KdeTamper) {
        let noted = Shared::default();
        (
            KdeCapture {
                options,
                tokens,
                noted: noted.clone(),
                fallback: Fallback::default(),
                portal: None,
                kwin_tried: Instant::now(),
                search: None,
            },
            KdeTamper { noted },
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

    fn until(deadline: Instant, limit: Duration) -> Duration {
        deadline
            .saturating_duration_since(Instant::now())
            .min(limit)
    }

    impl KdeCapture {
        /// Whether captures go through the portal now.
        pub fn uses_portal(&self) -> bool {
            self.portal.is_some()
        }

        /// Whether KWin says that `screen` is off.
        fn is_dark(&self, screen: &Screen) -> bool {
            self.options.watch.as_ref().is_some_and(|w| {
                w.dark_screens()
                    .iter()
                    .any(|d| d.is(&screen.name, screen.position))
            })
        }

        /// KWin's address on the bus, and its screens.
        async fn list(&self, deadline: Instant) -> Result<(String, Vec<Screen>), KwinError> {
            let o = &self.options;
            tokio::time::timeout(until(deadline, o.picture_limit), async {
                let conn = client::connect(o.bus_address.as_deref()).await?;
                let kwin = client::kwin(&conn, &o.kwin_programs).await?;
                let screens = client::screens(&conn, kwin.as_str()).await?;
                Ok((kwin.to_string(), screens))
            })
            .await
            .map_err(|_| KwinError::Failed("no answer in time".into()))?
        }

        /// A picture of each of `screens`, all asked for at once: one that
        /// says nothing takes no time from the others.
        async fn pictures(
            &self,
            kwin: &str,
            screens: Vec<&Screen>,
            deadline: Instant,
        ) -> Vec<Result<Scaled, KwinError>> {
            let limit = until(deadline, self.options.picture_limit);
            let ask = |screen| self.options.helper.capture(kwin, screen, limit);
            futures_util::future::join_all(screens.into_iter().map(ask)).await
        }

        /// The picture of a screen that KWin says it doesn't have, by what it
        /// lists now. [`KwinError::NoSuchScreen`] when there is nothing to
        /// capture: the screen has gone, or KWin lists it and refuses it again
        /// (a headset for virtual reality).
        async fn look_again(
            &self,
            screen: &Screen,
            deadline: Instant,
        ) -> Result<Scaled, KwinError> {
            let (kwin, screens) = self.list(deadline).await?;
            let same = |s: &Screen| s.position == screen.position && s.size == screen.size;
            let Some(now) = screens.into_iter().find(same) else {
                return Err(KwinError::NoSuchScreen);
            };
            // It goes by the name of the one that is captured, where it
            // mirrors another.
            for name in std::iter::once(&now.name).chain(&now.also) {
                let named = Screen {
                    name: name.clone(),
                    ..now.clone()
                };
                let limit = until(deadline, self.options.picture_limit);
                match self.options.helper.capture(&kwin, &named, limit).await {
                    Err(KwinError::NoSuchScreen) => {}
                    other => return other,
                }
            }
            Err(KwinError::NoSuchScreen)
        }

        /// One picture of every screen that isn't off, before `deadline`. An
        /// error when there is none at all.
        async fn round(&self, deadline: Instant) -> Result<Vec<Frame>, KwinError> {
            let (kwin, screens) = self.list(deadline).await?;
            let (mut frames, mut ok, mut failed) = (Vec::new(), Vec::new(), Vec::new());
            let mut first_error = None;
            let (mut dark, mut wanted) = (Vec::new(), Vec::new());
            for (screen, id) in screens.iter().zip(proto::display_ids(&screens)) {
                // KWin draws nothing on it, so asking only costs time.
                if self.is_dark(screen) {
                    dark.push(id);
                } else {
                    wanted.push((screen, id));
                }
            }
            if wanted.is_empty() {
                // The service learns that the display is off within seconds,
                // and stops asking.
                let why = match dark[..] {
                    [] => "no screen is in use",
                    _ => "every screen is off",
                };
                return Err(KwinError::Failed(why.into()));
            }
            if until(deadline, self.options.picture_limit).is_zero() {
                // Nothing was asked, so no screen failed.
                return Err(KwinError::Failed("there was no time left to ask".into()));
            }
            let asked = wanted.iter().map(|(screen, _)| *screen).collect();
            let pictures = self.pictures(&kwin, asked, deadline).await;
            for ((screen, id), mut picture) in wanted.into_iter().zip(pictures) {
                if picture
                    .as_ref()
                    .is_err_and(|e| *e == KwinError::NoSuchScreen)
                {
                    picture = self.look_again(screen, deadline).await;
                }
                match picture.and_then(|s| frame(s, id)) {
                    Ok(f) => {
                        ok.push(id);
                        frames.push(f);
                    }
                    // Neither captured nor failed: there is no such display.
                    Err(e @ KwinError::NoSuchScreen) => {
                        tracing::debug!(screen = %screen.name, "KWin lists a screen it doesn't capture");
                        first_error.get_or_insert(e);
                    }
                    // It went dark while it was asked for.
                    Err(_) if self.is_dark(screen) => dark.push(id),
                    Err(e) => {
                        tracing::debug!(monitor = id, screen = %screen.name, error = %e, "no picture of a monitor");
                        failed.push(id);
                        // It is this program KWin turns down, not this screen.
                        if e.turned_down() || first_error == Some(KwinError::NoSuchScreen) {
                            first_error = Some(e);
                        } else {
                            first_error.get_or_insert(e);
                        }
                    }
                }
            }
            // A screen that goes dark is neither lost nor back.
            lock(&self.noted).health.record_round(Round {
                ok: &ok,
                failed: &failed,
                unasked: &dark,
                partial: false,
                by_order: false,
            });
            match first_error {
                Some(e) if frames.is_empty() => Err(e),
                None if frames.is_empty() => Err(KwinError::Failed("every screen is off".into())),
                _ => Ok(frames),
            }
        }

        /// [`Self::round`], asked a second time when KWin can't be asked
        /// (`patient`) and there is time, on a runtime of its own. The caller
        /// is the agent's platform thread, never a runtime's.
        fn ask_kwin(&self, patient: bool, deadline: Instant) -> Result<Vec<Frame>, KwinError> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| KwinError::Failed(format!("cannot start a runtime: {e}")))?;
            rt.block_on(async {
                let wait = self.options.ask_again_after;
                match self.round(deadline).await {
                    Err(e)
                        if patient && e.turned_down() && until(deadline, Duration::MAX) > wait =>
                    {
                        tracing::debug!(why = %e, "asking KWin again");
                        tokio::time::sleep(wait).await;
                        match self.round(deadline).await {
                            // Too late to ask: the first answer stands.
                            Err(_) if until(deadline, wait).is_zero() => Err(e),
                            other => other,
                        }
                    }
                    other => other,
                }
            })
        }

        /// KWin has refused this program for good, as far as can be told. Say
        /// so where it is the member's doing.
        fn refused(&mut self, deadline: Instant) {
            match self.in_the_way(until(deadline, self.options.search_limit)) {
                Ok(Some(how)) => {
                    tracing::warn!(?how, "KWin refuses Faro the screen: a desktop file or a link in this account's own folder takes the place of Faro's, or there is too much to look through");
                    lock(&self.noted).permission.taken_away();
                }
                Ok(None) => tracing::warn!("KWin refuses Faro the screen"),
                Err(_) => tracing::warn!(
                    "KWin refuses Faro the screen; this account's own desktop files can't be read in time"
                ),
            }
        }

        /// [`allowed::Files::in_the_way`], on a thread of its own: the files
        /// are the member's, and may lie where reading them never ends. A
        /// search that takes longer goes on, and its answer is taken the next
        /// time KWin refuses, unless KWin gave a picture in between: then
        /// another begins when that one has ended. So there is never more than
        /// one. It ends by itself after [`allowed::Files::limit`], also in a
        /// folder without an end. One that is not back a little after that
        /// waits for a folder or file that doesn't answer, or not fast
        /// enough, which counts like one that can't be looked through.
        fn in_the_way(
            &mut self,
            limit: Duration,
        ) -> Result<Option<allowed::InTheWay>, mpsc::RecvTimeoutError> {
            use mpsc::RecvTimeoutError::Timeout;
            let end = Instant::now() + limit;
            let hangs = |s: &Search| s.began.elapsed() > self.options.files.limit + SEARCH_ENDS_IN;
            let endless = Ok(Some(allowed::InTheWay::Endless));
            if let Some(old) = self.search.take_if(|s| s.over) {
                if old.answer.recv_timeout(limit) == Err(Timeout) {
                    let hangs = hangs(&old);
                    self.search = Some(old);
                    return if hangs { endless } else { Err(Timeout) };
                }
            }
            let search = self.search.take().unwrap_or_else(|| {
                let (found, answer) = mpsc::channel();
                let files = self.options.files.clone();
                let run = move || {
                    let _ = found.send(files.in_the_way());
                };
                // Without a thread nobody answers, which is the error below.
                let _ = std::thread::Builder::new()
                    .name("faro-kwin-files".into())
                    .spawn(run);
                Search {
                    began: Instant::now(),
                    answer,
                    over: false,
                }
            });
            let answer = search.answer.recv_timeout(until(end, limit));
            if answer == Err(Timeout) {
                let hangs = hangs(&search);
                self.search = Some(search);
                return if hangs { endless } else { answer };
            }
            answer
        }

        fn use_portal(&mut self, why: &KwinError) {
            tracing::warn!(%why, "capturing through the desktop's screen share instead of KWin");
            let (capture, tamper) =
                portal::agent_capture(self.tokens.clone(), (self.options.portal)());
            self.portal = Some(capture);
            self.options.shared.store(true, Ordering::Relaxed);
            lock(&self.noted).portal = Some(tamper);
            self.kwin_tried = Instant::now();
        }

        fn leave_portal(&mut self) {
            tracing::info!("KWin gives the screen again; the screen share is closed");
            // The share closes when both halves are gone.
            self.portal = None;
            self.options.shared.store(false, Ordering::Relaxed);
            let mut noted = lock(&self.noted);
            noted.health = DisplayHealth::default();
            let tamper = noted.portal.take();
            drop(noted);
            drop(tamper);
        }

        fn kwin_gave(&mut self) {
            self.fallback.captured();
            if let Some(search) = &mut self.search {
                search.over = true;
            }
            lock(&self.noted).permission.given();
        }
    }

    impl ScreenCapture for KdeCapture {
        fn capture_all_displays(&mut self) -> Result<Vec<Frame>, PlatformError> {
            let deadline = Instant::now() + self.options.capture_limit;
            if self.portal.is_none() {
                match self.ask_kwin(true, deadline) {
                    Ok(frames) => {
                        self.kwin_gave();
                        return Ok(frames);
                    }
                    Err(e) if e.turned_down() => {
                        if !self.fallback.unusable() {
                            return Err(PlatformError::Unavailable(e.to_string()));
                        }
                        if e == KwinError::Refused {
                            self.refused(deadline);
                        }
                        self.use_portal(&e);
                    }
                    Err(e) => return Err(PlatformError::Os(e.to_string())),
                }
            }
            let Some(portal) = &mut self.portal else {
                return Err(PlatformError::Unavailable("no capture backend".into()));
            };
            // The share first: whatever KWin does then, this capture is not
            // lost to it.
            let shared = portal.capture_within(until(deadline, Duration::MAX));
            if self.kwin_tried.elapsed() >= self.options.kwin_again_every {
                self.kwin_tried = Instant::now();
                let soon = deadline.min(Instant::now() + self.options.try_limit);
                match self.ask_kwin(false, soon) {
                    Ok(frames) => {
                        self.leave_portal();
                        self.kwin_gave();
                        return Ok(frames);
                    }
                    Err(KwinError::Refused) => self.refused(deadline),
                    Err(e) => tracing::debug!(why = %e, "KWin still gives no picture"),
                }
            }
            shared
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
            let mut noted = lock(&self.noted);
            let mut signals = noted.health.take_signals();
            signals.append(&mut noted.permission.off);
            if let Some(portal) = noted.portal.as_mut() {
                signals.extend(portal.poll());
            }
            signals
        }

        fn poll_restored(&mut self) -> Vec<TamperSignal> {
            let mut noted = lock(&self.noted);
            let mut restored = noted.health.take_restored();
            restored.append(&mut noted.permission.back);
            if let Some(portal) = noted.portal.as_mut() {
                restored.extend(portal.poll_restored());
            }
            restored
        }
    }

    #[cfg(test)]
    mod search_tests {
        use super::*;

        /// A folder of the member's that never answers, such as a FUSE file
        /// system whose program stopped, is no way to keep the refusal quiet.
        #[test]
        fn a_search_that_never_ends_counts() {
            let options = Options::default();
            let limit = options.files.limit;
            let (mut capture, _tamper) = agent_capture(RestoreTokens::new(), options);
            for over in [false, true] {
                let mut ask = |age: Duration| {
                    let (_found, answer) = mpsc::channel();
                    capture.search = Some(Search {
                        began: Instant::now().checked_sub(age).unwrap(),
                        answer,
                        over,
                    });
                    let answer = capture.in_the_way(Duration::ZERO);
                    // It is still the only one.
                    assert!(capture.search.is_some());
                    answer
                };
                let soon = ask(Duration::ZERO);
                assert_eq!(soon, Err(mpsc::RecvTimeoutError::Timeout));
                let late = ask(limit + Duration::from_secs(6));
                assert_eq!(late, Ok(Some(allowed::InTheWay::Endless)));
            }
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
