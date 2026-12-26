//! The screen-cast portal backend (LINUX.md §6.2, §6.5; tasks T11a and
//! T11b): how the agent captures in a GNOME session on Wayland, where no
//! program may read the screen without the desktop's say.
//!
//! | Part | Module |
//! |---|---|
//! | The portal's names, paths and stream descriptions | [`proto`] |
//! | What each answer means for the token, the permission and the next try | [`rules`] |
//! | The process that talks to the portal for the agent | `helper` |
//! | What the agent and it say to each other | [`wire`], over `channel` |
//! | The conversation on the session bus, in that process | `client` |
//! | What the desktop was at the last good share | `setup` |
//! | The desktop notification that explains the dialog | `notice` |
//! | Reading the shared monitors | [`crate::pipewire`] |
//! | Keeping a share open, restoring it, capturing from it | this module |
//!
//! **One share, held open.** A thread of the backend's own asks the portal
//! to share every monitor, with the restore token the service keeps for
//! the account ([`faro_platform::RestoreTokens`]). The first time, the
//! desktop shows its dialog and the person chooses; afterwards the token
//! restores the share with nobody asked. The share then stays open, and a
//! capture reads the newest picture of each monitor from it. When it ends
//! (the person pressed Stop in the desktop's indicator, the portal
//! restarted, PipeWire went away) it is restored at once, and every few
//! hours one that has a token is closed and restored on purpose
//! ([`rules`]). A lock ends it as well: it is restored when the session is
//! in use again, and the desktop is asked for nothing before
//! ([`crate::session::SessionFacts`]).
//!
//! **Nobody is asked before the service has spoken.** The desktop is asked
//! once the service has said which token it holds for this account on this
//! desktop. An agent that no service talks to shows no dialog.
//!
//! **Two processes.** The portal refuses a caller it can't look into,
//! which the agent is on purpose (LINUX.md §5.3 rule 3). So a helper, the
//! agent's own program started again, holds the conversation with the
//! portal while a share is open and hands the agent the PipeWire
//! connection (see `helper`). The agent keeps everything else: the rules,
//! the token's way to and from the service, reading PipeWire, looking at
//! which monitors there are. A helper that can't be started, says
//! nonsense or says nothing is a share that failed; one that stops is a
//! share that ended.
//!
//! **What the agent reports.**
//!
//! | Situation | Capture | Reported |
//! |---|---|---|
//! | Shared | a frame for each monitor | |
//! | Declined | fails, "permission denied: screen_cast" | the permission as denied; the service raises `permission_revoked` |
//! | The dialog is back although a token was held | fails until answered | `wayland_token_lost`, once; where the desktop changed since the last good share, only after ten minutes ([`rules`]), in which the captures say that it did and the service doesn't count them |
//! | Locked or asleep | the service asks for none; one asked for fails | |
//! | A monitor's stream gives nothing while another does | the others | `capture_failing` after [`faro_platform::DISPLAY_FAIL_AFTER`] rounds |
//! | A monitor of the session is in no stream (left out of the dialog, or plugged in since), where the desktop says which monitors there are ([`Outputs`]: GNOME) | the others | `capture_failing`, the same way |
//! | No portal, or it fails | fails saying why | the service's `capture_stalled` when it lasts |
//!
//! **What this does not do yet.**
//!
//! * On KDE nothing says which monitors the session has, so a monitor
//!   left out of the dialog is not noticed there. On GNOME it is
//!   reported, but the dialog is not brought back to add it (§6.6).
//! * A monitor swapped for another at the same place (a dock at the desk,
//!   say). GNOME leaves the share of the one that is gone open, and its
//!   last picture is handed out as a good capture until the share ends: at
//!   the next lock, or when it is next restored on purpose
//!   ([`rules::RESTORE_CHECK_EVERY`]). The check for monitors left out goes
//!   by place, and sees none missing.
//! * Faro's own window explaining the dialog before it shows (task T16a):
//!   a desktop notification stands in for it (`notice`).
//! * The check of who owns the portal's name (§5.4, task T18).
//! * None of it has run on a person's desktop: see LINUX.md §19 for what
//!   it was run against, and as whom.

pub mod proto;
pub mod rules;
pub mod wire;

#[cfg(target_os = "linux")]
pub mod channel;
#[cfg(target_os = "linux")]
pub mod client;
#[cfg(target_os = "linux")]
pub mod helper;
#[cfg(target_os = "linux")]
pub mod notice;
#[cfg(target_os = "linux")]
pub mod setup;

#[cfg(target_os = "linux")]
pub use backend::{
    agent_capture, FrameReader, Options, Outputs, PortalCapture, PortalTamper, ReaderFactory,
};

/// The name of the permission in "permission denied" and in the service's
/// `permission_revoked` (LINUX.md §8.1).
pub const PERMISSION: &str = "screen_cast";

#[cfg(target_os = "linux")]
mod backend {
    use std::cell::Cell;
    use std::os::fd::OwnedFd;
    use std::path::PathBuf;
    use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};

    use faro_platform::screen_cast::ASKING_AFTER_CHANGE;
    use faro_platform::{
        DisplayHealth, Frame, PermissionState, PixelFormat, PlatformError, RestoreTokens,
        ScreenCapture, TamperSignal, TamperSignals,
    };
    use tokio::sync::watch;

    use super::helper::{Asked, Helper, Share};
    use super::notice::{Notice, Notices};
    use super::rules::{
        Answer, LostAfter, PortalError, Rules, LOCK_SHOWS_AFTER, RESTORE_CHECK_EVERY, RETRY_FIRST,
    };
    use super::setup::Setup;
    use super::{proto, PERMISSION};
    use crate::gnome::{Layout, Monitors};
    use crate::pixels::Scaled;
    use crate::session::{Moment, SessionFacts};

    /// What reads a share's streams. [`crate::pipewire::Reader`], or a
    /// stand-in in tests.
    pub trait FrameReader: Send {
        /// The newest picture of each stream, in the order the nodes were
        /// given.
        fn frames(&self) -> Vec<Result<Scaled, String>>;
        /// Why the reader can't go on, once it can't.
        fn ended(&self) -> Option<String>;
    }

    impl FrameReader for crate::pipewire::Reader {
        fn frames(&self) -> Vec<Result<Scaled, String>> {
            crate::pipewire::Reader::frames(self)
        }
        fn ended(&self) -> Option<String> {
            crate::pipewire::Reader::ended(self)
        }
    }

    /// Opens a reader on a share's PipeWire connection and nodes.
    pub type ReaderFactory =
        Box<dyn Fn(OwnedFd, &[u32]) -> Result<Box<dyn FrameReader>, String> + Send>;

    /// How the backend is set up. [`Options::default`] is what the agent
    /// uses; tests change the bus, the reader and the waits.
    pub struct Options {
        /// A bus address in place of the session bus.
        pub bus_address: Option<String>,
        /// What talks to the portal.
        pub helper: Helper,
        pub reader: ReaderFactory,
        /// Whether the session is locked or asleep. The default knows
        /// nothing, and is always in use.
        pub facts: SessionFacts,
        /// How long the dialog may wait before a held token counts as lost.
        pub lost_after: LostAfter,
        /// See [`LOCK_SHOWS_AFTER`].
        pub lock_shows_after: Duration,
        /// Where to keep what the desktop was at the last good share
        /// ([`Setup`]); `None`: only in memory.
        pub setup_file: Option<PathBuf>,
        /// See [`RESTORE_CHECK_EVERY`].
        pub restore_check_every: Duration,
        /// How long after a failed try a capture can bring the next one
        /// forward.
        pub capture_retries_after: Duration,
        /// Which monitors the session has, to notice one the share leaves
        /// out.
        pub outputs: Outputs,
        /// How often the session's monitors are looked at again while a
        /// share is open (one may be plugged in).
        pub outputs_check_every: Duration,
    }

    /// Where the backend learns which monitors the session has (LINUX.md
    /// §6.6).
    pub enum Outputs {
        /// Nowhere: a monitor left out of the share is not noticed.
        NotChecked,
        /// GNOME: Mutter's `DisplayConfig`, from a process that runs one
        /// of these files.
        Mutter(Vec<std::path::PathBuf>),
    }

    impl Default for Options {
        fn default() -> Self {
            Options {
                bus_address: None,
                helper: Helper::default(),
                reader: Box::new(|remote, nodes| {
                    crate::pipewire::Reader::open(remote, nodes)
                        .map(|r| Box::new(r) as Box<dyn FrameReader>)
                }),
                facts: SessionFacts::default(),
                lost_after: LostAfter::default(),
                lock_shows_after: LOCK_SHOWS_AFTER,
                setup_file: None,
                restore_check_every: RESTORE_CHECK_EVERY,
                capture_retries_after: RETRY_FIRST,
                outputs: Outputs::NotChecked,
                outputs_check_every: Duration::from_secs(30),
            }
        }
    }

    /// How long a capture waits for a share that is being restored, or
    /// made for the first time with a token. The look for a lock takes part
    /// of it ([`LOCK_SHOWS_AFTER`]); the service waits fifteen seconds.
    const RESTORE_WAIT: Duration = Duration::from_secs(8);

    /// How long to wait for somebody to say whether the session is locked,
    /// before going by what was said last. As long as that counts at all.
    const LOOK_LIMIT: Duration = crate::session::STALE_AFTER;

    struct Open {
        reader: Box<dyn FrameReader>,
        /// A display id for each of the reader's streams.
        displays: Vec<u32>,
    }

    struct State {
        open: Option<Open>,
        permission: PermissionState,
        /// A share is on its way with nobody to wait for (the agent has
        /// just started and may hold a token, or a share that was open is
        /// being made again): a capture waits a moment for it.
        restoring: bool,
        /// The last try failed a while ago, and a capture brings the next
        /// one forward.
        retry_on_capture: bool,
        /// Monitors of the session the open share doesn't show, as
        /// display ids: each counts as a display that fails.
        left_out: Vec<u32>,
        /// Why there is no share, for the capture's error.
        why: String,
        signals: Vec<TamperSignal>,
    }

    struct Shared {
        state: Mutex<State>,
        changed: Condvar,
        /// Counts the captures that brought a try forward.
        wanted: watch::Sender<u64>,
    }

    impl Shared {
        fn lock(&self) -> MutexGuard<'_, State> {
            self.state.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn update(&self, f: impl FnOnce(&mut State)) {
            f(&mut self.lock());
            self.changed.notify_all();
        }
    }

    /// Stops the worker when the last of the capture and the tamper source
    /// is dropped.
    struct Running {
        stop: watch::Sender<bool>,
        thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    }

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.stop.send(true);
            let thread = self
                .thread
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(t) = thread {
                let _ = t.join();
            }
        }
    }

    /// Screen capture through the portal.
    pub struct PortalCapture {
        shared: Arc<Shared>,
        facts: SessionFacts,
        health: DisplayHealth,
        _running: Arc<Running>,
    }

    /// The portal backend's tamper signals: `wayland_token_lost`, and a
    /// monitor whose stream keeps giving nothing as `capture_failing`.
    pub struct PortalTamper {
        shared: Arc<Shared>,
        health: DisplayHealth,
        _running: Arc<Running>,
    }

    /// The capture and tamper halves of an agent in a portal session.
    /// `tokens` is where the service's token arrives and new ones leave
    /// (`Agent::with_screen_cast_tokens` takes the same handle). The
    /// portal is first asked on a thread of its own, a moment later:
    /// nothing here waits for it.
    pub fn agent_capture(tokens: RestoreTokens, options: Options) -> (PortalCapture, PortalTamper) {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                open: None,
                permission: PermissionState::NotDetermined,
                // The service asks for a capture as soon as the agent
                // connects, a moment before a token can have restored
                // the share.
                restoring: true,
                retry_on_capture: false,
                left_out: Vec::new(),
                why: "the screen has not been shared yet".into(),
                signals: Vec::new(),
            }),
            changed: Condvar::new(),
            wanted: watch::channel(0).0,
        });
        let facts = options.facts.clone();
        let (stop, stopped) = watch::channel(false);
        let thread = std::thread::Builder::new()
            .name("faro-screencast".into())
            .spawn({
                let shared = shared.clone();
                move || worker(&shared, &tokens, options, stopped)
            });
        let thread = match thread {
            Ok(t) => Some(t),
            Err(e) => {
                shared.update(|s| s.why = format!("cannot start the screen-cast thread: {e}"));
                None
            }
        };
        let running = Arc::new(Running {
            stop,
            thread: Mutex::new(thread),
        });
        let health = DisplayHealth::default();
        (
            PortalCapture {
                shared: shared.clone(),
                facts,
                health: health.clone(),
                _running: running.clone(),
            },
            PortalTamper {
                shared,
                health,
                _running: running,
            },
        )
    }

    fn frame(mut scaled: Scaled, display_id: u32) -> Option<Frame> {
        // The buffer moves into the frame, which wipes it when dropped.
        let rgba = std::mem::take(&mut *scaled.rgba);
        Frame::new(
            scaled.width,
            scaled.height,
            PixelFormat::Rgba8,
            display_id,
            rgba,
        )
        .ok()
    }

    impl ScreenCapture for PortalCapture {
        fn capture_all_displays(&mut self) -> Result<Vec<Frame>, PlatformError> {
            let mut state = self.shared.lock();
            if state.open.is_none() && std::mem::take(&mut state.retry_on_capture) {
                state.restoring = true;
                self.shared.wanted.send_modify(|n| *n += 1);
            }
            let deadline = Instant::now() + RESTORE_WAIT;
            // Behind a lock there is nothing to wait for.
            while state.open.is_none() && state.restoring && self.facts.now().in_use() {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                state = self
                    .shared
                    .changed
                    .wait_timeout(state, left)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            let Some(open) = &state.open else {
                return Err(match state.permission {
                    PermissionState::Denied => PlatformError::PermissionDenied(PERMISSION.into()),
                    _ => PlatformError::Unavailable(state.why.clone()),
                });
            };
            // The lock is held while the frames are read, so the share
            // isn't closed under a capture.
            let mut frames = Vec::with_capacity(open.displays.len());
            let (mut ok, mut failed) = (Vec::new(), Vec::new());
            let mut first_error = None;
            for (result, &id) in open.reader.frames().into_iter().zip(&open.displays) {
                match result.and_then(|s| frame(s, id).ok_or_else(|| "no size".to_owned())) {
                    Ok(f) => {
                        ok.push(id);
                        frames.push(f);
                    }
                    Err(e) => {
                        tracing::debug!(monitor = id, error = %e, "no picture of a monitor");
                        failed.push(id);
                        first_error.get_or_insert(e);
                    }
                }
            }
            if frames.is_empty() {
                return Err(PlatformError::Os(
                    first_error.unwrap_or_else(|| "the share has no streams".into()),
                ));
            }
            // A monitor the share leaves out is a display that fails
            // (LINUX.md §6.6), so it is reported like one.
            failed.extend(state.left_out.iter().filter(|id| !ok.contains(id)));
            self.health.record(&ok, &failed);
            Ok(frames)
        }

        fn permission_state(&self) -> PermissionState {
            self.shared.lock().permission
        }
    }

    impl TamperSignals for PortalTamper {
        fn poll(&mut self) -> Vec<TamperSignal> {
            let mut signals = std::mem::take(&mut self.shared.lock().signals);
            signals.extend(self.health.take_edges().into_iter().map(|(_, n)| {
                TamperSignal::CaptureFailing {
                    consecutive_failures: n,
                }
            }));
            signals
        }
    }

    /// How a wait ended.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Waited {
        /// It ran out, or something made the wait pointless.
        Over,
        Stop,
    }

    fn worker(
        shared: &Arc<Shared>,
        tokens: &RestoreTokens,
        options: Options,
        stopped: watch::Receiver<bool>,
    ) {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                shared.update(|s| s.why = format!("cannot start the screen-cast thread: {e}"));
                return;
            }
        };
        let mut sharer = Sharer {
            shared,
            tokens,
            rules: Rules::new(),
            known: Known::new(&options),
            notices: Notices::new(options.bus_address.clone(), stopped.clone()),
            last: options.setup_file.as_deref().and_then(Setup::load),
            changes: options.facts.changes(),
            options,
            stopped,
        };
        rt.block_on(sharer.serve());
        // Whatever was open closes with the worker.
        shared.update(|s| {
            s.open = None;
            s.restoring = false;
            s.why = "the agent is stopping".into();
        });
    }

    /// Why one round of [`Sharer::serve`] ended.
    enum Round {
        Stop,
        /// The person declined: ask again after this long.
        Declined(Duration),
        /// It failed: try again after this long, or sooner.
        Failed(Duration),
        /// The share was open and ended: restore it after this long. It may
        /// have been a lock that ended it.
        Ended(Duration),
        /// The share was closed to be restored.
        Closed,
    }

    /// The worker's side of the backend.
    struct Sharer<'a> {
        shared: &'a Arc<Shared>,
        tokens: &'a RestoreTokens,
        options: Options,
        rules: Rules,
        known: Known,
        notices: Notices,
        /// The desktop at the last good share.
        last: Option<Setup>,
        /// Tells of a lock, an unlock, a sleep, a wake.
        changes: watch::Receiver<Moment>,
        stopped: watch::Receiver<bool>,
    }

    /// How long the desktop may take to say which monitors there are.
    const OUTPUTS_LIMIT: Duration = Duration::from_secs(5);

    /// How often a try that waits for the desktop is looked at.
    const TICK: Duration = Duration::from_millis(100);

    /// How long a restore under way may go on when the agent is told to
    /// stop. The portal forgets a token when it is asked, and remembers the
    /// approval again when it answers: a restore cut off in between costs
    /// the member another dialog. Counted from the order to stop, whatever
    /// the restore is at: the agent has a second and a half to end.
    const LAST_ANSWER: Duration = Duration::from_secs(1);

    /// Told to stop. A receiver whose sender is gone counts.
    async fn stop(stopped: &mut watch::Receiver<bool>) {
        let _ = stopped.wait_for(|s| *s).await;
    }

    /// Which monitors the session has, as the desktop last said.
    struct Known {
        /// Whom to ask; nobody when the monitors aren't looked at.
        monitors: Option<Monitors>,
        last: Option<Layout>,
        /// The version of the shell that said it.
        shell: Option<String>,
    }

    impl Known {
        fn new(options: &Options) -> Known {
            Known {
                monitors: match &options.outputs {
                    Outputs::NotChecked => None,
                    Outputs::Mutter(shell_programs) => Some(Monitors::new(
                        options.bus_address.clone(),
                        shell_programs.clone(),
                    )),
                },
                last: None,
                shell: None,
            }
        }

        /// Ask. When the desktop can't be asked now, what it said last
        /// stands: a member who gets in the way of the question must not
        /// make a missing monitor go away.
        async fn look(&mut self) {
            let Some(monitors) = &mut self.monitors else {
                return;
            };
            let answer = tokio::time::timeout(OUTPUTS_LIMIT, monitors.layout())
                .await
                .unwrap_or_else(|_| Err("no answer in time".into()));
            match answer {
                Ok(layout) => {
                    self.last = Some(layout);
                    if self.shell.is_none() {
                        let version = monitors.shell_version();
                        self.shell = tokio::time::timeout(OUTPUTS_LIMIT, version)
                            .await
                            .unwrap_or(None);
                    }
                }
                Err(why) => {
                    tracing::debug!(%why, "cannot list the session's monitors; going by the last list");
                }
            }
        }

        fn setup(&self, portal: u32) -> Setup {
            let monitors = self.last.as_ref().map(|l| l.monitors.as_slice());
            Setup::new(monitors, portal, self.shell.as_deref())
        }
    }

    /// The session's monitors that `streams` don't show, as display ids.
    /// None when the monitors aren't looked at or were never known: nothing
    /// is guessed.
    async fn monitors_left_out(streams: &[proto::Stream], known: &mut Known) -> Vec<u32> {
        known.look().await;
        let Some(Layout { positions, .. }) = &known.last else {
            return Vec::new();
        };
        let missing = proto::left_out(positions, &proto::usable(streams));
        if !missing.is_empty() {
            tracing::warn!(
                monitors = positions.len(),
                left_out = missing.len(),
                "the screen share leaves a monitor out"
            );
        }
        missing
    }

    impl Sharer<'_> {
        async fn serve(&mut self) {
            // At once, while the shell most likely still has its name.
            tokio::select! {
                () = self.known.look() => {}
                () = stop(&mut self.stopped) => return,
            }
            if self.word_of_the_service().await == Waited::Stop {
                return;
            }
            let mut ended = false;
            loop {
                if self.in_use(ended).await == Waited::Stop {
                    return;
                }
                let round = self.round().await;
                ended = matches!(round, Round::Ended(_));
                let waited = match round {
                    Round::Stop => Waited::Stop,
                    Round::Closed => Waited::Over,
                    Round::Declined(wait) => self.pause(wait, false).await,
                    Round::Failed(wait) => self.pause(wait, true).await,
                    Round::Ended(wait) if wait.is_zero() => Waited::Over,
                    Round::Ended(wait) => self.pause(wait, true).await,
                };
                if waited == Waited::Stop {
                    return;
                }
            }
        }

        /// Until the service has said which token it holds, which it does
        /// right after the agent connects. Asking before it has would show
        /// the dialog to someone who has already answered it, and to
        /// someone whose computer isn't enrolled.
        async fn word_of_the_service(&mut self) -> Waited {
            let mut waited = Duration::ZERO;
            while self.tokens.current().is_none() {
                tokio::select! {
                    () = tokio::time::sleep(TICK) => waited += TICK,
                    () = stop(&mut self.stopped) => return Waited::Stop,
                }
                if waited == Duration::from_secs(15) {
                    tracing::info!(
                        "the service hasn't said which screen-cast token it holds; the desktop isn't asked before it has"
                    );
                }
            }
            Waited::Over
        }

        /// Until the session is seen to be in use, by a look made now, or,
        /// when the last share `ended`, once a lock that ended it shows.
        /// Never asks the desktop for a share before: see [`super::rules`].
        async fn in_use(&mut self, ended: bool) -> Waited {
            if ended && self.options.facts.is_read() {
                tokio::select! {
                    () = tokio::time::sleep(self.options.lock_shows_after) => {}
                    () = stop(&mut self.stopped) => return Waited::Stop,
                }
            }
            loop {
                self.changes.borrow_and_update();
                let look = async {
                    // The monitors first: what counts is the session's
                    // state right before the desktop is asked.
                    self.known.look().await;
                    self.options.facts.read_again(LOOK_LIMIT).await
                };
                let now = tokio::select! {
                    now = look => now,
                    () = stop(&mut self.stopped) => return Waited::Stop,
                };
                if now.in_use() {
                    return Waited::Over;
                }
                tracing::info!(
                    locked = now.locked,
                    asleep = now.asleep,
                    "the session isn't in use; the screen is shared again when it is"
                );
                self.shared
                    .update(|s| s.why = "the session is locked or asleep".into());
                while !self.options.facts.now().in_use() {
                    tokio::select! {
                        r = self.changes.changed() => if r.is_err() {
                            // Nobody reads the session any more.
                            break;
                        },
                        () = stop(&mut self.stopped) => return Waited::Stop,
                    }
                }
                // Whatever went wrong before had the lock for a reason, or
                // is long ago. The first capture waits for the share.
                self.rules.start_over();
                self.shared.update(|s| s.restoring = true);
            }
        }

        /// The wait before the next try. A lock, an unlock, a sleep or a wake
        /// ends it when it follows a failure (`failed`), and so does a
        /// capture; a person who declined is left alone.
        async fn pause(&mut self, wait: Duration, failed: bool) -> Waited {
            let mut wanted = self.shared.wanted.subscribe();
            let rest = tokio::time::sleep(wait);
            let not_yet = tokio::time::sleep(self.options.capture_retries_after);
            let capture = async {
                not_yet.await;
                // One that failed before this moment is over.
                wanted.borrow_and_update();
                self.shared.update(|s| s.retry_on_capture = true);
                let _ = wanted.changed().await;
            };
            let waited = tokio::select! {
                () = rest => Waited::Over,
                Ok(()) = self.changes.changed(), if failed => {
                    self.rules.start_over();
                    self.shared.update(|s| s.restoring = true);
                    Waited::Over
                }
                () = capture, if failed => {
                    self.rules.start_over();
                    Waited::Over
                }
                () = stop(&mut self.stopped) => Waited::Stop,
            };
            self.shared.update(|s| s.retry_on_capture = false);
            waited
        }

        /// One try: share, hold the share open until it ends.
        async fn round(&mut self) -> Round {
            let token = self.tokens.current().flatten();
            if token.is_none() {
                // The desktop will ask the person: nothing to wait for.
                self.shared.update(|s| s.restoring = false);
            }
            match self.approved(token.as_deref()).await {
                Ok(Some(asked)) => match self.open(asked).await {
                    Ok(Some((share, open, portal))) => self.hold(share, open, portal).await,
                    Ok(None) => Round::Stop,
                    Err(e) => self.not_shared(&e),
                },
                Ok(None) => Round::Stop,
                Err(e) => self.not_shared(&e),
            }
        }

        /// A try came to nothing.
        fn not_shared(&mut self, e: &PortalError) -> Round {
            let effects = self.rules.answered(&e.answer());
            if let Some(t) = effects.token {
                self.tokens.replace(t);
            }
            let declined = matches!(e, PortalError::Declined);
            if declined {
                tracing::warn!("sharing the screen was declined");
            } else {
                tracing::warn!(error = %e, "the screen is not shared");
            }
            self.shared.update(|s| {
                s.permission = effects.permission;
                s.restoring = false;
                s.why = e.to_string();
            });
            let wait = effects.retry_after.unwrap_or(Duration::ZERO);
            if declined {
                Round::Declined(wait)
            } else {
                Round::Failed(wait)
            }
        }

        /// Ask the desktop, and wait for its yes. `None`: told to stop.
        async fn approved(&mut self, token: Option<&str>) -> Result<Option<Asked>, PortalError> {
            // A restore is let finish; a dialog isn't waited for.
            let grace = match token {
                Some(_) => LAST_ANSWER,
                None => Duration::ZERO,
            };
            let mut stopped = self.stopped.clone();
            // The dialog of a token that isn't good is waited for no longer
            // than a dialog without one.
            let dialog = Cell::new(false);
            let cut_off = async {
                stop(&mut stopped).await;
                let since = Instant::now();
                while !dialog.get() && since.elapsed() < grace {
                    tokio::time::sleep(TICK).await;
                }
            };
            tokio::pin!(cut_off);
            let asked = tokio::select! {
                asked = self.options.helper.ask(self.options.bus_address.as_deref(), token) => asked?,
                // The helper goes with the try, and the dialog with it.
                () = &mut cut_off => return Ok(None),
            };
            // Not before: a desktop that can't ask is not about to.
            if token.is_none() {
                self.notices.show(Notice::Asking).await;
            }
            let changed = match &self.last {
                Some(last) => self.known.setup(asked.portal).differs_from(last),
                // Never shared yet, or not known.
                None => false,
            };
            let began = self.options.facts.time_in_use();
            let waited = |facts: &SessionFacts| facts.time_in_use().saturating_sub(began);
            let mut answer = Box::pin(asked.answer());
            let answered = loop {
                tokio::select! {
                    a = &mut answer => break a,
                    () = &mut cut_off => return Ok(None),
                    () = tokio::time::sleep(TICK) => {}
                }
                let waited = waited(&self.options.facts);
                if token.is_none() || waited < self.options.lost_after.unchanged {
                    continue;
                }
                let first = !dialog.replace(true);
                let limits = self.options.lost_after;
                let lost = self.rules.unanswered(waited, changed, limits);
                let why = if self.rules.has_time(waited, changed, limits) {
                    ASKING_AFTER_CHANGE
                } else {
                    "the desktop is asking again whether to share the screen"
                };
                self.shared.update(|s| {
                    s.restoring = false;
                    if s.why != why {
                        s.why = why.into();
                    }
                    s.signals.extend(lost);
                });
                if first {
                    tracing::warn!(
                        desktop_changed = changed,
                        "the desktop is asking to share the screen again although it had been allowed"
                    );
                    self.notices.show(Notice::AskingAgain).await;
                }
            };
            drop(answer);
            let token = match answered {
                Ok(token) => token,
                Err(e) => {
                    if token.is_some() {
                        self.rules.gave_up(waited(&self.options.facts));
                    }
                    self.notices.answered().await;
                    return Err(e);
                }
            };
            // Kept before anything else can fail: the person has answered.
            let restorable = token.is_some();
            let effects = self.rules.answered(&Answer::Approved { token });
            if let Some(t) = effects.token {
                self.tokens.replace(t);
            }
            self.shared.update(|s| {
                s.permission = effects.permission;
                // A capture from now on waits for it to open.
                s.restoring = true;
            });
            tracing::info!(restorable, "the desktop shares the screen");
            self.notices.answered().await;
            Ok((!*self.stopped.borrow()).then_some(asked))
        }

        /// Open what was approved. `None`: told to stop.
        async fn open(&mut self, asked: Asked) -> Result<Option<(Share, Open, u32)>, PortalError> {
            let portal = asked.portal;
            let mut share = tokio::select! {
                share = asked.open() => share?,
                () = stop(&mut self.stopped) => return Ok(None),
            };
            match open_reader(&mut share, &self.options) {
                Ok(open) => Ok(Some((share, open, portal))),
                Err(e) => {
                    share.close().await;
                    Err(PortalError::Failed(e))
                }
            }
        }

        /// Look which monitors the share leaves out.
        async fn left_out(&mut self, share: &Share) -> Option<Vec<u32>> {
            tokio::select! {
                l = monitors_left_out(&share.streams, &mut self.known) => Some(l),
                () = stop(&mut self.stopped) => None,
            }
        }

        /// Hold the open share until it ends, or is due to be restored.
        async fn hold(&mut self, share: Share, open: Open, portal: u32) -> Round {
            self.rules.answered(&Answer::Shared);
            tracing::info!(monitors = open.displays.len(), "the screen is shared");
            // `None` is seen again below, where the share is closed.
            let left_out = self.left_out(&share).await.unwrap_or_default();
            let mut told = !left_out.is_empty();
            self.shared.update(|s| {
                s.open = Some(open);
                s.left_out = left_out;
                s.restoring = false;
            });
            self.remember(self.known.setup(portal));
            if told {
                self.notices.show(Notice::LeftOut).await;
            }
            let since = Instant::now();
            let mut outputs_checked = Instant::now();

            /// Why the share is not held any longer.
            enum Over {
                Stop,
                Ended(String),
                RestoreCheck,
            }
            let over = loop {
                tokio::select! {
                    why = share.ended() => break Over::Ended(why),
                    () = tokio::time::sleep(Duration::from_secs(1)) => {}
                    () = stop(&mut self.stopped) => break Over::Stop,
                }
                // `try_lock`: a capture holds the lock while it reads.
                if let Ok(state) = self.shared.state.try_lock() {
                    if let Some(why) = state.open.as_ref().and_then(|o| o.reader.ended()) {
                        break Over::Ended(why);
                    }
                }
                if since.elapsed() >= self.options.restore_check_every && self.can_restore() {
                    // Looked at before the share is closed: a session just
                    // locked keeps the one it has.
                    tokio::select! {
                        now = self.options.facts.read_again(LOOK_LIMIT) => if now.in_use() {
                            break Over::RestoreCheck;
                        },
                        why = share.ended() => break Over::Ended(why),
                        () = stop(&mut self.stopped) => break Over::Stop,
                    }
                }
                if outputs_checked.elapsed() >= self.options.outputs_check_every {
                    outputs_checked = Instant::now();
                    let Some(left_out) = self.left_out(&share).await else {
                        break Over::Stop;
                    };
                    let tell = !std::mem::replace(&mut told, !left_out.is_empty()) && told;
                    self.shared.update(|s| s.left_out = left_out);
                    if tell {
                        self.notices.show(Notice::LeftOut).await;
                    }
                }
            };
            // Close between captures: the lock waits for one under way.
            let old = {
                let mut state = self.shared.lock();
                state.restoring = !matches!(over, Over::Stop);
                state.why = "the screen share is being restored".into();
                state.left_out.clear();
                state.open.take()
            };
            drop(old);
            self.shared.changed.notify_all();
            share.close().await;
            match over {
                Over::Stop => Round::Stop,
                Over::RestoreCheck => {
                    tracing::debug!("checking that the share still restores");
                    Round::Closed
                }
                Over::Ended(why) => {
                    // A lock does it too: `in_use` finds out.
                    tracing::info!(%why, "the screen share ended");
                    Round::Ended(self.rules.share_ended(since.elapsed()))
                }
            }
        }

        /// Whether closing the share would bring it back with nobody asked:
        /// only with a token, and only while nobody is behind a lock.
        fn can_restore(&self) -> bool {
            self.tokens.current().flatten().is_some() && self.options.facts.now().in_use()
        }

        /// A share is good, and this is the desktop it was made on.
        /// What can't be told now is as it was: otherwise the next refused
        /// token would count as one with nothing changed.
        fn remember(&mut self, setup: Setup) {
            let setup = setup.or(self.last.as_ref());
            if self.last.as_ref() == Some(&setup) {
                return;
            }
            if let Some(file) = &self.options.setup_file {
                if let Err(e) = setup.save(file) {
                    tracing::info!(error = %e, "cannot keep what the desktop was at the last share");
                }
            }
            self.last = Some(setup);
        }
    }

    fn open_reader(share: &mut Share, options: &Options) -> Result<Open, String> {
        let streams = proto::usable(&share.streams);
        if streams.is_empty() {
            return Err("the desktop shared no monitor".into());
        }
        let remote = share
            .remote
            .take()
            .ok_or("the share has no PipeWire connection")?;
        let nodes: Vec<u32> = streams.iter().map(|s| s.node).collect();
        let reader = (options.reader)(remote, &nodes)?;
        Ok(Open {
            reader,
            displays: proto::display_ids(&streams),
        })
    }
}
