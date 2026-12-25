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
//! hours it is closed and restored on purpose ([`rules`]).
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
//! | The dialog is back although a token was held | fails until answered | `wayland_token_lost`, once |
//! | A monitor's stream gives nothing while another does | the others | `capture_failing` after [`faro_platform::DISPLAY_FAIL_AFTER`] rounds |
//! | A monitor of the session is in no stream (left out of the dialog, or plugged in since), where the desktop says which monitors there are ([`Outputs`]: GNOME) | the others | `capture_failing`, the same way |
//! | No portal, or it fails | fails saying why | the service's `capture_stalled` when it lasts |
//!
//! **What this does not do yet.**
//!
//! * On KDE nothing says which monitors the session has, so a monitor
//!   left out of the dialog is not noticed there. On GNOME it is
//!   reported, but the dialog is not brought back to add it (§6.6).
//! * Faro's own window explaining the dialog before it shows (task T16a).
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
pub use backend::{
    agent_capture, FrameReader, Options, Outputs, PortalCapture, PortalTamper, ReaderFactory,
};

/// The name of the permission in "permission denied" and in the service's
/// `permission_revoked` (LINUX.md §8.1).
pub const PERMISSION: &str = "screen_cast";

#[cfg(target_os = "linux")]
mod backend {
    use std::os::fd::OwnedFd;
    use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};

    use faro_platform::{
        DisplayHealth, Frame, PermissionState, PixelFormat, PlatformError, RestoreTokens,
        ScreenCapture, TamperSignal, TamperSignals,
    };
    use tokio::sync::watch;

    use super::helper::{Helper, Share};
    use super::rules::{Answer, PortalError, Rules, RESTORE_CHECK_EVERY, TOKEN_LOST_AFTER};
    use super::{proto, PERMISSION};
    use crate::gnome::Monitors;
    use crate::pixels::Scaled;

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
        /// See [`TOKEN_LOST_AFTER`].
        pub token_lost_after: Duration,
        /// See [`RESTORE_CHECK_EVERY`].
        pub restore_check_every: Duration,
        /// How long to wait for the service to say which token it holds
        /// before asking the portal without one.
        pub wait_for_token: Duration,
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
                token_lost_after: TOKEN_LOST_AFTER,
                restore_check_every: RESTORE_CHECK_EVERY,
                wait_for_token: Duration::from_secs(15),
                outputs: Outputs::NotChecked,
                outputs_check_every: Duration::from_secs(30),
            }
        }
    }

    /// How long a capture waits for a share that is being restored, or
    /// made for the first time with a token.
    const RESTORE_WAIT: Duration = Duration::from_secs(5);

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
                left_out: Vec::new(),
                why: "the screen has not been shared yet".into(),
                signals: Vec::new(),
            }),
            changed: Condvar::new(),
        });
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
            let deadline = Instant::now() + RESTORE_WAIT;
            while state.open.is_none() && state.restoring {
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

    /// Sleeps for `d`; `true` if told to stop meanwhile.
    async fn pause(stopped: &mut watch::Receiver<bool>, d: Duration) -> bool {
        let stop = tokio::select! {
            () = tokio::time::sleep(d) => false,
            _ = stopped.wait_for(|s| *s) => true,
        };
        stop || *stopped.borrow()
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
        rt.block_on(serve(shared, tokens, options, stopped));
        // Whatever was open closes with the worker.
        shared.update(|s| {
            s.open = None;
            s.restoring = false;
            s.why = "the agent is stopping".into();
        });
    }

    /// Why one round of [`serve`] ended.
    enum Round {
        Stop,
        /// Try again after this long.
        Again(Duration),
    }

    async fn serve(
        shared: &Arc<Shared>,
        tokens: &RestoreTokens,
        options: Options,
        mut stopped: watch::Receiver<bool>,
    ) {
        // At once, while the shell most likely still has its name.
        let mut known = Known::new(&options);
        tokio::select! {
            () = known.look() => {}
            _ = stopped.wait_for(|s| *s) => return,
        }
        // The service says which token it holds right after the agent
        // connects. Asking before it has would show the dialog to someone
        // who has already answered it.
        let asked = Instant::now();
        while tokens.current().is_none() && asked.elapsed() < options.wait_for_token {
            if pause(&mut stopped, Duration::from_millis(100)).await {
                return;
            }
        }
        if tokens.current().is_none() {
            tracing::warn!(
                "the service has not said which screen-cast token it holds; asking the desktop without one"
            );
        }
        let mut rules = Rules::new();
        loop {
            match round(
                shared,
                tokens,
                &options,
                &mut rules,
                &mut known,
                &mut stopped,
            )
            .await
            {
                Round::Stop => return,
                Round::Again(wait) => {
                    if pause(&mut stopped, wait).await {
                        return;
                    }
                }
            }
        }
    }

    /// How long the desktop may take to say which monitors there are.
    const OUTPUTS_LIMIT: Duration = Duration::from_secs(5);

    /// Where the session's monitors are, as the desktop last said.
    struct Known {
        /// Whom to ask; nobody when the monitors aren't looked at.
        monitors: Option<Monitors>,
        last: Option<Vec<(i32, i32)>>,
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
            }
        }

        /// Ask. When the desktop can't be asked now, what it said last
        /// stands: a member who gets in the way of the question must not
        /// make a missing monitor go away.
        async fn look(&mut self) {
            let Some(monitors) = &mut self.monitors else {
                return;
            };
            let answer = tokio::time::timeout(OUTPUTS_LIMIT, monitors.positions())
                .await
                .unwrap_or_else(|_| Err("no answer in time".into()));
            match answer {
                Ok(outputs) => self.last = Some(outputs),
                Err(why) => {
                    tracing::debug!(%why, "cannot list the session's monitors; going by the last list");
                }
            }
        }
    }

    /// The session's monitors that `streams` don't show, as display ids.
    /// None when the monitors aren't looked at or were never known: nothing
    /// is guessed.
    async fn monitors_left_out(streams: &[proto::Stream], known: &mut Known) -> Vec<u32> {
        known.look().await;
        let Some(outputs) = &known.last else {
            return Vec::new();
        };
        let missing = proto::left_out(outputs, &proto::usable(streams));
        if !missing.is_empty() {
            tracing::warn!(
                monitors = outputs.len(),
                left_out = missing.len(),
                "the screen share leaves a monitor out"
            );
        }
        missing
    }

    /// One try: share, hold the share open until it ends, say how long to
    /// wait before the next.
    async fn round(
        shared: &Arc<Shared>,
        tokens: &RestoreTokens,
        options: &Options,
        rules: &mut Rules,
        known: &mut Known,
        stopped: &mut watch::Receiver<bool>,
    ) -> Round {
        if known.last.is_none() {
            // The dialog can stay open for long, and in the meantime
            // another program can take the shell's name.
            tokio::select! {
                () = known.look() => {}
                _ = stopped.wait_for(|s| *s) => return Round::Stop,
            }
        }
        let token = tokens.current().flatten();
        rules.asking();
        if token.is_none() {
            // The desktop will ask the person: nothing to wait for.
            shared.update(|s| s.restoring = false);
        }
        let unanswered = || {
            if let Some(signal) = rules.unanswered(token.is_some()) {
                tracing::warn!(
                    "the desktop is asking to share the screen again although it had been allowed"
                );
                shared.update(|s| {
                    s.signals.push(signal);
                    s.restoring = false;
                    s.why = "the desktop is asking again whether to share the screen".into();
                });
            }
        };
        let try_share = options.helper.share(
            options.bus_address.as_deref(),
            token.as_deref(),
            options.token_lost_after,
            unanswered,
        );
        let shared_or_not = tokio::select! {
            r = try_share => r,
            // The helper goes with the try, and the dialog with it.
            _ = stopped.wait_for(|s| *s) => return Round::Stop,
        };
        let opened = match shared_or_not {
            Ok(mut share) => match open_reader(&mut share, options) {
                Ok(open) => Ok((share, open)),
                Err(e) => {
                    share.close().await;
                    Err(PortalError::Failed(e))
                }
            },
            Err(e) => Err(e),
        };
        let (share, open) = match opened {
            Ok(o) => o,
            Err(e) => {
                let effects = rules.answered(&e.answer());
                if let Some(t) = effects.token {
                    tokens.replace(t);
                }
                match &e {
                    PortalError::Declined => tracing::warn!("sharing the screen was declined"),
                    other => tracing::warn!(error = %other, "the screen is not shared"),
                }
                shared.update(|s| {
                    s.permission = effects.permission;
                    s.restoring = false;
                    s.why = e.to_string();
                });
                return Round::Again(effects.retry_after.unwrap_or(Duration::ZERO));
            }
        };

        let effects = rules.answered(&Answer::Shared {
            token: share.token.clone(),
        });
        if let Some(t) = effects.token {
            tokens.replace(t);
        }
        tracing::info!(
            monitors = open.displays.len(),
            restorable = share.token.is_some(),
            "the screen is shared"
        );
        let left_out = tokio::select! {
            l = monitors_left_out(&share.streams, known) => l,
            // Seen again below, where the share is closed.
            _ = stopped.wait_for(|s| *s) => Vec::new(),
        };
        shared.update(|s| {
            s.open = Some(open);
            s.left_out = left_out;
            s.permission = effects.permission;
            s.restoring = false;
        });
        let since = Instant::now();
        let mut outputs_checked = Instant::now();

        // Hold it open.
        let outcome = loop {
            tokio::select! {
                why = share.ended() => break Some(why),
                stop = pause(stopped, Duration::from_secs(1)) => {
                    if stop {
                        break None;
                    }
                }
            }
            // `try_lock`: a capture holds the lock while it reads.
            if let Ok(state) = shared.state.try_lock() {
                if let Some(why) = state.open.as_ref().and_then(|o| o.reader.ended()) {
                    break Some(why);
                }
            }
            if since.elapsed() >= options.restore_check_every {
                break Some("checking that the share still restores".to_owned());
            }
            if outputs_checked.elapsed() >= options.outputs_check_every {
                outputs_checked = Instant::now();
                tokio::select! {
                    left_out = monitors_left_out(&share.streams, known) => {
                        shared.update(|s| s.left_out = left_out);
                    }
                    _ = stopped.wait_for(|s| *s) => break None,
                }
            }
        };
        // Close between captures: the lock waits for one under way.
        let closing = outcome.is_some();
        let old = {
            let mut state = shared.lock();
            state.restoring = closing;
            state.why = "the screen share is being restored".into();
            state.left_out.clear();
            state.open.take()
        };
        drop(old);
        shared.changed.notify_all();
        share.close().await;
        match outcome {
            None => Round::Stop,
            Some(why) => {
                let deliberate = since.elapsed() >= options.restore_check_every;
                let wait = if deliberate {
                    Duration::ZERO
                } else {
                    tracing::warn!(%why, "the screen share ended; restoring it");
                    rules.share_ended(since.elapsed())
                };
                Round::Again(wait)
            }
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
