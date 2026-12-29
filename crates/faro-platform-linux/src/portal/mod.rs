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
//! | A monitor's stream gives nothing while another does | the others; the share is made again at once, and then seldom ([`rules::MEND_AFTER`]) | `capture_failing` after [`faro_platform::DISPLAY_FAIL_AFTER`] rounds |
//! | A monitor of the session is in no stream (left out of the dialog, or plugged in since), where the desktop says which monitors there are ([`Outputs`]: GNOME, KDE) | the others, while a second share is asked for beside the first | `capture_failing`, the same way |
//! | A shared monitor is unplugged (GNOME, KDE) | the others | |
//! | The portal has no screen cast (the desktop has no backend for it, or it was switched off) | fails saying so ([`faro_platform::screen_cast::NO_WAY_TO_SHARE`]) | `unsupported_desktop`, once, after [`rules::NO_SCREEN_CAST_AFTER`]; the service leaves the captures that fail to that report, before it and after it |
//! | No portal, on a desktop that may have none ([`Options::portal_optional`]) | the same | the same |
//! | No portal elsewhere, or it fails | fails saying why | the service's `capture_failing` when it lasts |
//!
//! **What this does not do yet.**
//!
//! * KDE's portal doesn't always say where a shared monitor is: 5.27 never
//!   does, and 6.7 not for a stream of the whole workspace or of a part the
//!   member drew (read in its sources). A monitor left out is then told by
//!   the streams' sizes, so one of two monitors of the same size is said to
//!   be missing without saying which. One monitor can't be told from another
//!   at the next share: one that was reported is back when there is a
//!   picture of every monitor shared, and of as many as there were
//!   ([`faro_platform::Round::by_order`]). One swapped for another of its
//!   size between two shares passes for it.
//! * Faro's own window explaining the dialog before it shows (task T16a):
//!   a desktop notification stands in for it (`notice`).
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
    agent_capture, pipewire_reader, pipewire_reader_of, FrameReader, Options, Outputs,
    PortalCapture, PortalTamper, ReaderFactory,
};

/// The name of the permission in "permission denied" and in the service's
/// `permission_revoked` (LINUX.md §8.1).
pub const PERMISSION: &str = "screen_cast";

#[cfg(target_os = "linux")]
mod backend {
    use std::cell::Cell;
    use std::future::Future;
    use std::os::fd::OwnedFd;
    use std::path::PathBuf;
    use std::pin::Pin;
    use std::rc::Rc;
    use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};

    use faro_platform::screen_cast::{ASKING_AFTER_CHANGE, NO_WAY_TO_SHARE};
    use faro_platform::{
        DisplayHealth, Frame, PermissionState, PixelFormat, PlatformError, RestoreTokens,
        Round as HealthRound, ScreenCapture, TamperSignal, TamperSignals,
    };
    use tokio::sync::watch;

    use super::helper::{Asked, Helper, Share};
    use super::notice::{Notice, Notices};
    use super::proto::{Compared, Output, Shown};
    use super::rules::{
        Answer, LostAfter, PortalError, Rules, Tries, ASK_AGAIN_AFTER, LOCK_SHOWS_AFTER,
        MENDED_AFTER, MEND_AFTER, NEW_MONITOR_AFTER, NO_SCREEN_CAST_AFTER, RESTORE_CHECK_EVERY,
        RETRY_FIRST,
    };
    use super::setup::Setup;
    use super::{proto, PERMISSION};
    use crate::gnome::{self, Layout};
    use crate::pixels::Scaled;
    use crate::session::{Moment, SessionFacts};

    /// What reads a share's streams. [`crate::pipewire::Reader`], or a
    /// stand-in in tests.
    pub trait FrameReader: Send {
        /// The newest picture of each stream, in the order the nodes were
        /// given; an error for those that aren't `wanted`.
        fn frames(&self, wanted: &[bool]) -> Vec<Result<Scaled, String>>;
        /// For each stream, whether only a new share can bring its picture
        /// back.
        fn stalled(&self) -> Vec<bool>;
        /// Why the reader can't go on, once it can't.
        fn ended(&self) -> Option<String>;
    }

    impl FrameReader for crate::pipewire::Reader {
        fn frames(&self, wanted: &[bool]) -> Vec<Result<Scaled, String>> {
            crate::pipewire::Reader::frames_of(self, wanted)
        }
        fn stalled(&self) -> Vec<bool> {
            crate::pipewire::Reader::stalled(self)
        }
        fn ended(&self) -> Option<String> {
            crate::pipewire::Reader::ended(self)
        }
    }

    /// Opens a reader on a share's PipeWire connection and nodes.
    pub type ReaderFactory =
        Box<dyn Fn(OwnedFd, &[u32]) -> Result<Box<dyn FrameReader>, String> + Send>;

    /// The reader the agent uses: the pictures must be made by a process that
    /// runs one of these files, the desktop's own.
    pub fn pipewire_reader(desktop: impl IntoIterator<Item = &'static str>) -> ReaderFactory {
        use crate::pipewire::Producer;
        pipewire_reader_of(Producer::Runs(
            desktop.into_iter().map(Into::into).collect(),
        ))
    }

    /// [`pipewire_reader`], with the judge of who made the pictures.
    pub fn pipewire_reader_of(desktop: crate::pipewire::Producer) -> ReaderFactory {
        use crate::pipewire::{Reader, Resends, Watch, FRESH_FOR};
        // One compositor, whatever the share.
        let resends = Resends::default();
        Box::new(move |remote, nodes| {
            let (by, resends) = (desktop.clone(), resends.clone());
            Reader::open_with(remote, nodes, Watch::Own, by, FRESH_FOR, resends)
                .map(|r| Box::new(r) as Box<dyn FrameReader>)
        })
    }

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
        /// The desktop's name, for when it has no screen cast.
        pub desktop: String,
        /// See [`NO_SCREEN_CAST_AFTER`].
        pub no_screen_cast_after: Duration,
        /// A desktop without any portal is one that can't be captured, too:
        /// for a desktop Faro doesn't know, which may be made without one.
        /// GNOME and KDE have one, so that it is gone is a fault there.
        pub portal_optional: bool,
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
        /// See [`NEW_MONITOR_AFTER`].
        pub new_monitor_after: Duration,
        /// See [`ASK_AGAIN_AFTER`]; for a second share only.
        pub ask_again_after: &'static [Duration],
    }

    /// Where the backend learns which monitors the session has (LINUX.md
    /// §6.6).
    pub enum Outputs {
        /// Nowhere: a monitor left out of the share is not noticed.
        NotChecked,
        /// GNOME: Mutter's `DisplayConfig`, from a process that runs one
        /// of these files.
        Mutter(Vec<std::path::PathBuf>),
        /// KDE: the screens KWin lists, from a process that runs one of these
        /// files.
        Kwin(Vec<std::path::PathBuf>),
    }

    /// Whom to ask for them.
    enum Monitors {
        Mutter(gnome::Monitors),
        Kwin(crate::kde::outputs::Screens),
    }

    impl Monitors {
        async fn layout(&mut self) -> Result<Layout, String> {
            match self {
                Monitors::Mutter(shell) => shell.layout().await,
                Monitors::Kwin(kwin) => kwin.layout().await,
            }
        }

        /// The version of the shell, where a new one may forget the share.
        async fn shell_version(&self) -> Option<String> {
            match self {
                Monitors::Mutter(shell) => shell.shell_version().await,
                Monitors::Kwin(_) => None,
            }
        }
    }

    impl Default for Options {
        fn default() -> Self {
            use crate::session_programs::{GNOME_SHELL, KWIN};
            Options {
                bus_address: None,
                helper: Helper::default(),
                reader: pipewire_reader([GNOME_SHELL, KWIN].concat()),
                facts: SessionFacts::default(),
                desktop: "unknown".into(),
                no_screen_cast_after: NO_SCREEN_CAST_AFTER,
                portal_optional: false,
                lost_after: LostAfter::default(),
                lock_shows_after: LOCK_SHOWS_AFTER,
                setup_file: None,
                restore_check_every: RESTORE_CHECK_EVERY,
                capture_retries_after: RETRY_FIRST,
                outputs: Outputs::NotChecked,
                outputs_check_every: Duration::from_secs(30),
                new_monitor_after: NEW_MONITOR_AFTER,
                ask_again_after: &ASK_AGAIN_AFTER,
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
        /// What each of them shows.
        shown: Vec<Shown>,
        /// Those whose monitor is no longer in use. They are not read: the
        /// desktop leaves them their last picture. One that is plugged in
        /// again is read again.
        gone: Vec<bool>,
    }

    impl Open {
        /// The displays that only a new share can bring back.
        fn broken(&self) -> Vec<u32> {
            let streams = self.displays.iter().zip(self.reader.stalled());
            streams
                .zip(&self.gone)
                .filter(|((_, stalled), gone)| *stalled && !**gone)
                .map(|((id, _), _)| *id)
                .collect()
        }

        /// Whether no stream's monitor is in use any more.
        fn all_gone(&self) -> bool {
            self.gone.iter().all(|gone| *gone)
        }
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
        /// `left_out` is all there is: the desktop has said which monitors
        /// there are.
        monitors_known: bool,
        /// What was reported and is over, later than `signals`.
        restored: Vec<TamperSignal>,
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
    /// monitor whose stream keeps giving nothing as `capture_failing`; and
    /// that either is over.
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
                monitors_known: false,
                restored: Vec::new(),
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

    impl PortalCapture {
        /// [`ScreenCapture::capture_all_displays`], waiting no longer than
        /// `limit` for a share that is on its way.
        pub fn capture_within(&mut self, limit: Duration) -> Result<Vec<Frame>, PlatformError> {
            let mut state = self.shared.lock();
            if state.open.is_none() && std::mem::take(&mut state.retry_on_capture) {
                state.restoring = true;
                self.shared.wanted.send_modify(|n| *n += 1);
            }
            let deadline = Instant::now() + limit.min(RESTORE_WAIT);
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
            let wanted: Vec<bool> = open.gone.iter().map(|gone| !gone).collect();
            let read = open.reader.frames(&wanted).into_iter();
            for ((result, &id), wanted) in read.zip(&open.displays).zip(&wanted) {
                // An unplugged monitor is no display, and doesn't fail.
                if !wanted {
                    continue;
                }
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
                    first_error.unwrap_or_else(|| "no shared monitor is in use".into()),
                ));
            }
            // A monitor the share leaves out is a display that fails
            // (LINUX.md §6.6), so it is reported like one.
            failed.extend(state.left_out.iter().filter(|id| !ok.contains(id)));
            self.health.record_round(HealthRound {
                ok: &ok,
                failed: &failed,
                unasked: &[],
                partial: !state.monitors_known,
                by_order: open.shown.iter().any(|s| s.position.is_none()),
            });
            Ok(frames)
        }
    }

    impl ScreenCapture for PortalCapture {
        fn capture_all_displays(&mut self) -> Result<Vec<Frame>, PlatformError> {
            self.capture_within(RESTORE_WAIT)
        }

        fn permission_state(&self) -> PermissionState {
            self.shared.lock().permission
        }
    }

    impl TamperSignals for PortalTamper {
        fn poll(&mut self) -> Vec<TamperSignal> {
            let mut signals = std::mem::take(&mut self.shared.lock().signals);
            signals.extend(self.health.take_signals());
            signals
        }

        fn poll_restored(&mut self) -> Vec<TamperSignal> {
            let mut restored = std::mem::take(&mut self.shared.lock().restored);
            restored.extend(self.health.take_restored());
            restored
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
            mends: Tries::new(&MEND_AFTER),
            asks: Tries::new(options.ask_again_after),
            second: None,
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
        /// The share was closed to be restored at once.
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
        /// Making the share again for the sake of one stream.
        mends: Tries,
        /// Asking for a second share, for a monitor that the first leaves
        /// out.
        asks: Tries,
        /// The question, until it is answered. A lock ends the first share
        /// and leaves it be: its dialog is there after the unlock, and
        /// GNOME's portal (46.2) crashes when the one who asked goes away.
        second: Option<Second>,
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
                    Outputs::Mutter(programs) => Some(Monitors::Mutter(gnome::Monitors::new(
                        options.bus_address.clone(),
                        programs.clone(),
                    ))),
                    Outputs::Kwin(programs) => {
                        Some(Monitors::Kwin(crate::kde::outputs::Screens::new(
                            options.bus_address.clone(),
                            programs.clone(),
                        )))
                    }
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

        /// The monitors in use; `None` when they aren't looked at or were
        /// never known: nothing is guessed.
        fn outputs(&self) -> Option<&[Output]> {
            self.last.as_ref().map(|l| l.outputs.as_slice())
        }

        /// How `shown` compares with them.
        fn compare(&self, shown: &[Shown]) -> Compared {
            match self.outputs() {
                Some(outputs) => proto::compare(outputs, shown),
                None => Compared {
                    gone: vec![false; shown.len()],
                    left_out: Vec::new(),
                },
            }
        }

        fn setup(&self, portal: u32) -> Setup {
            let monitors: Option<Vec<u64>> = self
                .outputs()
                .map(|o| o.iter().flat_map(|o| o.monitors.clone()).collect());
            Setup::new(monitors.as_deref(), portal, self.shell.as_deref())
        }
    }

    /// The conversation that was approved, and the token it gave.
    type Answered = Result<(Asked, Option<String>), PortalError>;

    /// A second share that is being asked for while the first is open: what
    /// it takes until the desktop has answered.
    struct Second {
        /// The dialog shows.
        asking: Rc<Cell<bool>>,
        told: bool,
        answer: Pin<Box<dyn Future<Output = Answered>>>,
    }

    impl Second {
        /// Without the token: with it the desktop would restore the first
        /// share's monitors and ask nobody.
        fn ask(helper: Helper, bus: Option<String>) -> Second {
            let asking = Rc::new(Cell::new(false));
            Second {
                asking: asking.clone(),
                told: false,
                answer: Box::pin(async move {
                    let asked = helper.ask(bus.as_deref(), None).await?;
                    asking.set(true);
                    let token = asked.answer().await?;
                    Ok((asked, token))
                }),
            }
        }

        /// The answer of the one there is; never, when there is none.
        async fn answered(second: &mut Option<Second>) -> Answered {
            match second {
                Some(second) => (&mut second.answer).await,
                None => std::future::pending().await,
            }
        }
    }

    fn say_left_out(left_out: &[u32]) {
        if !left_out.is_empty() {
            tracing::warn!(
                left_out = left_out.len(),
                "the screen share leaves a monitor out"
            );
        }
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
            let missing = match e {
                PortalError::NoScreenCast(_) => true,
                PortalError::NoPortal(_) => self.options.portal_optional,
                _ => false,
            };
            let unsupported = self.rules.no_screen_cast(
                missing,
                self.options.facts.time_in_use(),
                self.options.no_screen_cast_after,
            );
            if unsupported {
                tracing::warn!("this desktop has no way to share the screen; reported");
            }
            self.shared.update(|s| {
                s.permission = effects.permission;
                s.restoring = false;
                s.why = if missing {
                    // What is counted above, in the words the service knows
                    // it by.
                    format!("{NO_WAY_TO_SHARE}: {e}")
                } else {
                    e.to_string()
                };
                if unsupported {
                    s.signals.push(TamperSignal::UnsupportedDesktop {
                        desktop: self.options.desktop.clone(),
                    });
                }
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
                    if let Some(lost) = lost {
                        s.restored.retain(|back| *back != lost);
                        s.signals.push(lost);
                    }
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
            if self.second.is_none() {
                self.notices.answered().await;
            }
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

        /// Ask which monitors there are now. False: told to stop.
        async fn look(&mut self) -> bool {
            tokio::select! {
                () = self.known.look() => true,
                () = stop(&mut self.stopped) => false,
            }
        }

        /// What `open` leaves out, and which of its monitors are gone, by the
        /// last look.
        fn compare(&self, open: &mut Open) -> Vec<u32> {
            let Compared { gone, left_out } = self.known.compare(&open.shown);
            if gone != open.gone {
                tracing::info!(
                    monitors = gone.len(),
                    gone = gone.iter().filter(|gone| **gone).count(),
                    "a shared monitor was unplugged or came back"
                );
                open.gone = gone;
            }
            left_out
        }

        /// Hold the open share until it ends, or is due to be restored.
        async fn hold(&mut self, mut share: Share, mut open: Open, portal: u32) -> Round {
            self.rules.answered(&Answer::Shared);
            tracing::info!(monitors = open.displays.len(), "the screen is shared");
            // A stop is seen again below, where the share is closed.
            self.look().await;
            open.shown = Shown::of(&proto::usable(&share.streams), self.known.outputs());
            let left_out = self.compare(&mut open);
            say_left_out(&left_out);
            let back = self.rules.found_again();
            let monitors_known = self.known.outputs().is_some();
            self.shared.update(|s| {
                s.open = Some(open);
                s.left_out = left_out;
                s.monitors_known = monitors_known;
                s.restoring = false;
                s.restored.extend(back);
            });
            self.remember(self.known.setup(portal));
            let mut since = Instant::now();
            let mut outputs_checked = Instant::now();
            // Since when a monitor lacks a stream, all shared ones are gone,
            // and every stream has worked.
            let (mut missing_since, mut gone_since) = (None, None);
            let mut whole_since = Instant::now();
            let mut was_broken = Vec::new();
            let mut missed = 0;

            /// Why the share is not held any longer.
            enum Over {
                Stop,
                Ended(String),
                /// It is closed on purpose, to be restored at once.
                Restore(&'static str),
            }
            let over = loop {
                let answered = tokio::select! {
                    // In this order: a yes that is there counts before the
                    // end of the first share, which came along with it.
                    biased;
                    () = stop(&mut self.stopped) => break Over::Stop,
                    answer = Second::answered(&mut self.second) => Some(answer),
                    why = share.ended() => break Over::Ended(why),
                    () = tokio::time::sleep(Duration::from_secs(1)) => None,
                };
                if let Some(answer) = answered {
                    self.second = None;
                    self.notices.answered().await;
                    let mut ended = None;
                    let better = match answer {
                        Ok((asked, token)) => {
                            // The member has said yes: it is opened also when
                            // the first share ends meanwhile.
                            let mut second = std::pin::pin!(self.second_share(asked, token));
                            loop {
                                tokio::select! {
                                    better = &mut second => break better,
                                    why = share.ended(), if ended.is_none() => ended = Some(why),
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "the screens left out are still not shared");
                            None
                        }
                    };
                    if let Some(new) = better {
                        // The first has been replaced, and nothing reads it.
                        std::mem::replace(&mut share, new).close().await;
                        since = Instant::now();
                        whole_since = Instant::now();
                        ended = None;
                    }
                    self.asks.tried(self.options.facts.time_in_use());
                    if let Some(why) = ended {
                        break Over::Ended(why);
                    }
                    outputs_checked = Instant::now();
                    missing_since = None;
                }
                if let Some(second) = &mut self.second {
                    if second.asking.get() && !std::mem::replace(&mut second.told, true) {
                        self.notices.show(Notice::LeftOut).await;
                    }
                }

                let broken = {
                    // `try_lock`: a capture holds the lock while it reads.
                    // But captures that follow each other closely and take
                    // long must not keep this from ever looking.
                    let state = match self.shared.state.try_lock() {
                        Ok(state) => state,
                        Err(_) if missed < 3 => {
                            missed += 1;
                            continue;
                        }
                        Err(_) => self.shared.lock(),
                    };
                    missed = 0;
                    let Some(open) = state.open.as_ref() else {
                        continue;
                    };
                    match open.reader.ended() {
                        Some(why) => Err(why),
                        None => Ok(open.broken()),
                    }
                };
                let mut broken = match broken {
                    Ok(broken) => broken,
                    Err(why) => break Over::Ended(why),
                };

                if broken != was_broken
                    || outputs_checked.elapsed() >= self.options.outputs_check_every
                {
                    // Before anything is done for a stream that stopped: its
                    // monitor may be gone.
                    outputs_checked = Instant::now();
                    if !self.look().await {
                        break Over::Stop;
                    }
                    let mut state = self.shared.lock();
                    state.monitors_known = self.known.outputs().is_some();
                    if let Some(open) = state.open.as_mut() {
                        let left_out = self.compare(open);
                        if left_out != state.left_out {
                            say_left_out(&left_out);
                        }
                        broken = state.open.as_ref().map(Open::broken).unwrap_or_default();
                        state.left_out = left_out;
                    }
                    was_broken.clone_from(&broken);
                }
                let (left_out, any_gone, all_gone) = {
                    let state = self.shared.lock();
                    let open = state.open.as_ref();
                    (
                        !state.left_out.is_empty(),
                        open.is_some_and(|o| o.gone.contains(&true)),
                        open.is_some_and(Open::all_gone),
                    )
                };
                let now = Instant::now();
                let used = self.options.facts.time_in_use();
                let lasts = |since: &mut Option<Instant>, is: bool| {
                    if !is {
                        *since = None;
                    }
                    is && since.get_or_insert(now).elapsed() >= self.options.new_monitor_after
                };

                // Another monitor is in use, and none of the shared ones: the
                // first way to ask is the usual one, with the token and its
                // rules for a desktop that changed.
                if lasts(&mut gone_since, all_gone && left_out)
                    && self.second.is_none()
                    && self.asks.due(used)
                {
                    break Over::Restore("the shared monitors are no longer in use");
                }
                if broken.is_empty() {
                    if whole_since.elapsed() >= MENDED_AFTER {
                        self.mends.start_over();
                    }
                } else {
                    whole_since = now;
                }
                // With a monitor gone, the desktop would refuse the token.
                let restorable = !any_gone && self.can_restore();
                let restore = if restorable && !broken.is_empty() && self.mends.due(used) {
                    Some("a screen stream gives no picture")
                } else if restorable && since.elapsed() >= self.options.restore_check_every {
                    Some("checking that the share still restores")
                } else {
                    None
                };
                let missing = left_out || !broken.is_empty() && !restorable;
                if !missing && broken.is_empty() {
                    self.asks.start_over();
                }
                // An answer to a dialog is a person's: it is never taken away
                // because the reason for it went.
                let ask = lasts(&mut missing_since, missing && !all_gone)
                    && self.second.is_none()
                    && self.asks.due(used);
                if restore.is_some() && self.second.is_none() || ask {
                    // Looked at before anything is asked: a session just
                    // locked keeps the share it has.
                    let now = tokio::select! {
                        now = self.options.facts.read_again(LOOK_LIMIT) => now,
                        why = share.ended() => break Over::Ended(why),
                        () = stop(&mut self.stopped) => break Over::Stop,
                    };
                    if !now.in_use() {
                        continue;
                    }
                    if let Some(why) = restore {
                        if !broken.is_empty() {
                            self.mends.tried(self.options.facts.time_in_use());
                        }
                        break Over::Restore(why);
                    }
                    tracing::info!("asking the desktop to share the screens left out, too");
                    self.second = Some(Second::ask(
                        self.options.helper.clone(),
                        self.options.bus_address.clone(),
                    ));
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
                Over::Restore(why) => {
                    tracing::info!(why, "the screen share is made again");
                    Round::Closed
                }
                Over::Ended(why) => {
                    // A lock does it too: `in_use` finds out.
                    tracing::info!(%why, "the screen share ended");
                    Round::Ended(self.rules.share_ended(since.elapsed()))
                }
            }
        }

        /// The desktop agreed to a second share. Open it, and put it in the
        /// place of the first if it shows more. `None`: the first stays, with
        /// its token.
        async fn second_share(&mut self, asked: Asked, token: Option<String>) -> Option<Share> {
            let (share, mut open, portal) = match self.open(asked).await {
                Ok(Some(opened)) => opened,
                Ok(None) => return None,
                Err(e) => {
                    tracing::warn!(error = %e, "the second screen share can't be opened");
                    return None;
                }
            };
            if !self.look().await {
                return None;
            }
            open.shown = Shown::of(&proto::usable(&share.streams), self.known.outputs());
            let left_out = self.compare(&mut open);
            let monitors = open.displays.len();
            let old = {
                let mut state = self.shared.lock();
                let mut before = state.left_out.clone();
                before.extend(state.open.iter().flat_map(Open::broken));
                let more =
                    left_out.len() < before.len() && left_out.iter().all(|id| before.contains(id));
                if more {
                    // Its token first: whoever sees the share finds it. A
                    // desktop that won't remember this one still knows the
                    // first by its token.
                    if token.is_some() {
                        if let Some(t) = self.rules.answered(&Answer::Approved { token }).token {
                            self.tokens.replace(t);
                        }
                    }
                    state.left_out.clone_from(&left_out);
                    state.open.replace(open)
                } else {
                    drop(state);
                    drop(open);
                    None
                }
            };
            if old.is_none() {
                tracing::warn!("the second screen share shows no more than the first, which stays");
                share.close().await;
                return None;
            }
            drop(old);
            tracing::info!(monitors, "the screen is shared anew");
            say_left_out(&left_out);
            self.remember(self.known.setup(portal));
            Some(share)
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
            shown: Shown::of(&streams, None),
            gone: vec![false; streams.len()],
        })
    }
}
