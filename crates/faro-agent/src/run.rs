//! The agent's connection loop.
//!
//! ```text
//!  ┌──────────── run ─────────────┐
//!  │ connect (verified) + Hello   │──fail──▶ wait(backoff) ──┐
//!  │        │ Welcome             │  (keeps polling, queues   │
//!  │        ▼                     │   edges and tamper)       │
//!  │ serve: select! {             │◀──────────────────────────┘
//!  │   stop        → Goodbye, exit│
//!  │   ServiceMsg  → capture/pong/│
//!  │                 notice/exit  │
//!  │   capture done→ Frames | Permission+CaptureFailed
//!  │   observation → edges, tamper, changed state
//!  │   poll tick   → ask platform for an observation
//!  │ }  connection lost ──────────┼──▶ wait(backoff) → reconnect
//!  └──────────────────────────────┘
//! ```
//!
//! The loop never captures on its own initiative: the service owns the
//! schedule (§3.4). One capture runs at a time; `CaptureNow` requests that
//! arrive while one is running are coalesced into a single follow-up
//! capture, so the service always gets a frame taken *after* its most
//! recent request without the agent queueing captures it cannot keep up
//! with.
//!
//! **Block screen.** The service decides, from the `Browser` host the agent
//! reports, whether the front tab is on a blocked site, and says so with
//! `Blocked { host, .. }` / `Unblocked` (docs/BLOCKING.md §9). The agent holds
//! only the host it was told, never the list. While that host is the front
//! tab's, the [`BlockScreen`] covers the browser window; it follows the
//! window on every sample and goes at once when the tab, the app or the
//! window changes, without waiting for `Unblocked`. A sample that read the
//! same tab but not the window's frame leaves it where it was. While a browser is in
//! front the agent samples it every
//! [`AgentConfig::browser_poll_interval`] (500 ms) with a light probe that
//! reads only the address bar and the window, and sends `Browser` when it
//! changed. It tells the service when the screen is shown and when **Go
//! back** was used (`BlockScreenShown`, `BlockScreenWentBack`), which count
//! into `block_screen_summary`.
//!
//! **The member's words.** The service may hand the agent the words and the
//! art set the member chose for their block screen (`BlockWords`,
//! docs/BLOCKING.md §9.1). The agent keeps the latest for this connection
//! and draws them on every block screen until told otherwise; before any
//! arrive, and after the connection is lost, there are none. The day's
//! picture is chosen when the screen is shown, so one left up past
//! midnight (UTC) takes the next day's. The words go to the block screen
//! and nowhere else: never to a notice, the status menu or the log.
//!
//! **The screen-cast token** (Linux, docs/LINUX.md §6.5). A capture backend
//! that shares the screen through the desktop's portal needs the restore
//! token the service keeps for the account. The loop is the courier
//! ([`Agent::with_screen_cast_tokens`]): the service's `ScreenCastToken`
//! goes into the shared [`RestoreTokens`], and a token the backend got from
//! the desktop goes back to the service, after each capture and each
//! observation, and again on the next connection if the send failed. The
//! token is never logged.
//!
//! **A lock the service doesn't believe** (Linux, docs/LINUX.md §7.1). The
//! platform keeps the app in front back behind a lock. The service's
//! `LockBelieved` goes into the shared [`LockBelief`]
//! ([`Agent::with_lock_belief`]), and the loop then looks at the session again
//! at once.
//!
//! **The app with the picture.** The service rates a picture with the last
//! `Foreground` it got. So when that named no app, the loop looks once more
//! before it captures: someone may have unlocked the screen, or a lock may no
//! longer be believed, since the last poll.
//!
//! **Reach out.** When the person confirms "Reach out to my allies…" the
//! UI asks the loop ([`Agent::with_reach_out_requests`]), which sends
//! `ReachOut` once and waits for the service's `ReachOutResult`, never
//! retrying it: one tap, one request. Every request gets exactly one
//! answer for the [`NoticeSink`]: the service's; `Unreachable` when the
//! agent isn't connected (nothing was sent); or
//! [`Answer::Lost`](crate::reach_out::Answer::Lost) when the connection
//! drops, or [`AgentConfig::reach_out_wait`] passes, before the answer
//! (it may have been sent). A tap while one is on its way is ignored; the
//! menus don't offer one then.

use std::future::Future;
use std::pin::{pin, Pin};
use std::time::Duration;

use faro_ipc::ClientStream as UnixStream;
use faro_ipc::{
    hello, AgentConnection, AgentHello, AgentMsg, IpcClient, IpcError, PeerVerifier, ServiceMsg,
    ShutdownReason, WirePermissionState, WireReachOutOutcome,
};
use faro_platform::{
    AgentPlatform, AppInfo, Art, BlockScreen, BrowserContext, BrowserWindow, Chosen, LockBelief,
    NoBlockScreen, PermissionState, RestoreTokens, TamperSignal, Words,
};
use faro_proto::screen::ArtSet;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, Interval, MissedTickBehavior};

use crate::config::AgentConfig;
use crate::notice::{LogNotices, NoticeSink};
use crate::pending::{Pending, Signal};
use crate::platform::{
    AccessibilityProbe, Capture, CaptureOutcome, Observation, PlatformWorker, Probe, WorkerGone,
};
use crate::reach_out::Answer;
use crate::status_menu::{Enrollment, Seen};

/// The version this agent reports in `Hello`.
pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Longest `CaptureFailed::reason` the agent sends. Reasons are diagnostics
/// from the OS layer; bounding them keeps the service's log tidy.
const MAX_REASON_LEN: usize = 256;

/// How long a best-effort `Goodbye` may take before the agent exits anyway.
const GOODBYE_TIMEOUT: Duration = Duration::from_secs(1);

/// How long the enroll socket may take to say whether the computer is
/// enrolled, for the status menu (`Status` reads two files).
const ENROLL_STATUS_TIMEOUT: Duration = Duration::from_secs(3);

/// Why [`Agent::run`] returned normally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    /// The service told the agent to exit.
    Shutdown(ShutdownReason),
    /// The caller's `stop` future completed (e.g. SIGTERM at logout).
    Stopped,
}

/// Failures the agent cannot recover from by reconnecting.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("could not start the platform thread: {0}")]
    SpawnPlatform(#[source] std::io::Error),
    #[error(transparent)]
    PlatformGone(#[from] WorkerGone),
}

/// The session agent. Build it, then [`run`](Self::run) it.
pub struct Agent {
    config: AgentConfig,
    platform: AgentPlatform,
    accessibility: Option<AccessibilityProbe>,
    notices: Box<dyn NoticeSink>,
    reach_outs: Option<mpsc::Receiver<()>>,
    block_screen: Box<dyn BlockScreen>,
    tokens: Option<RestoreTokens>,
    lock_belief: LockBelief,
}

impl std::fmt::Debug for Agent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Agent")
            .field("config", &self.config)
            .field("accessibility_probe", &self.accessibility.is_some())
            .finish_non_exhaustive()
    }
}

impl Agent {
    pub fn new(config: AgentConfig, platform: AgentPlatform) -> Self {
        Agent {
            config,
            platform,
            accessibility: None,
            notices: Box::new(LogNotices),
            reach_outs: None,
            block_screen: Box::new(NoBlockScreen),
            tokens: None,
            lock_belief: LockBelief::default(),
        }
    }

    /// Carry the screen-cast restore token between the service and the
    /// capture backend that shares `tokens` (see the module docs). Without
    /// it a `ScreenCastToken` from the service is ignored.
    pub fn with_screen_cast_tokens(mut self, tokens: RestoreTokens) -> Self {
        self.tokens = Some(tokens);
        self
    }

    /// Pass on whether the service believes the session's locks to the
    /// platform that shares `belief` (see the module docs).
    pub fn with_lock_belief(mut self, belief: LockBelief) -> Self {
        self.lock_belief = belief;
        self
    }

    /// Draw the block screen with `screen` (see the module docs). Without
    /// one nothing is drawn, but the service is still told the host.
    pub fn with_block_screen(mut self, screen: impl BlockScreen + 'static) -> Self {
        self.block_screen = Box::new(screen);
        self
    }

    /// Reach out to the member's allies once for every `()` received: the
    /// person confirmed "Reach out to my allies…" (see the module docs).
    /// Each is answered through the notice sink's
    /// [`reach_out_result`](NoticeSink::reach_out_result).
    pub fn with_reach_out_requests(mut self, requests: mpsc::Receiver<()>) -> Self {
        self.reach_outs = Some(requests);
        self
    }

    /// Report the Accessibility permission (macOS) in `Permission` messages.
    pub fn with_accessibility_probe(mut self, probe: AccessibilityProbe) -> Self {
        self.accessibility = Some(probe);
        self
    }

    /// Where `ShowNotice` goes. Defaults to [`LogNotices`].
    pub fn with_notice_sink(mut self, sink: impl NoticeSink + 'static) -> Self {
        self.notices = Box::new(sink);
        self
    }

    /// Run until the service says `Shutdown`, `stop` completes, or the
    /// platform thread dies. Connection problems are never fatal: the agent
    /// reconnects with backoff for as long as it runs.
    ///
    /// Must be called inside a Tokio runtime with I/O and time enabled.
    pub async fn run(self, stop: impl Future<Output = ()>) -> Result<ExitReason, AgentError> {
        let worker = PlatformWorker::spawn(self.platform, self.accessibility)
            .map_err(AgentError::SpawnPlatform)?;
        let mut poll = tokio::time::interval(self.config.poll_interval.max(MIN_POLL));
        poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let fast = self.config.browser_poll_interval.map(|d| {
            let mut i = tokio::time::interval(d.max(MIN_POLL));
            i.set_missed_tick_behavior(MissedTickBehavior::Delay);
            i
        });
        let mut rt = Runtime {
            verifier: self.config.service_trust.verifier(),
            config: self.config,
            worker,
            notices: self.notices,
            pending: Pending::default(),
            observing: None,
            look_again: false,
            poll,
            screen_off_noticed: false,
            seen: Seen::Starting,
            reach_outs: self.reach_outs,
            reach_out_due: None,
            screen: Screen::new(self.block_screen),
            fast,
            probing: None,
            tokens: self.tokens,
            lock_belief: self.lock_belief,
        };
        rt.run(pin!(stop)).await
    }
}

/// A zero interval would make `tokio::time::interval` panic and a tiny one
/// would spin the platform thread.
const MIN_POLL: Duration = Duration::from_millis(10);

/// What ended a connection, internally.
enum Fail {
    /// Reconnect.
    Lost(IpcError),
    /// Exit with an error.
    Fatal(AgentError),
}

impl From<IpcError> for Fail {
    fn from(e: IpcError) -> Self {
        Fail::Lost(e)
    }
}

impl From<WorkerGone> for Fail {
    fn from(e: WorkerGone) -> Self {
        Fail::Fatal(e.into())
    }
}

/// Session state as compared for "did it change": the exact idle seconds
/// change every poll, so only crossing the idle threshold counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionKey {
    locked: bool,
    display_asleep: bool,
    idle: bool,
}

/// What this connection's service was last told. Reset per connection, so
/// the full state goes out right after every handshake.
#[derive(Default)]
struct Reported {
    permission: Option<(WirePermissionState, Option<bool>)>,
    session: Option<SessionKey>,
    foreground: Option<(Option<AppInfo>, Option<String>)>,
    browser: Option<Option<BrowserContext>>,
    last_full: Option<Instant>,
}

impl Reported {
    /// The service has no app to rate a picture with.
    fn names_no_app(&self) -> bool {
        !matches!(self.foreground, Some((Some(_), _)))
    }
}

/// The capture the service asked for.
#[derive(Default)]
struct Capturing {
    running: Option<oneshot::Receiver<CaptureOutcome>>,
    /// Start it once the observation asked for ([`Runtime::look_again`]) is
    /// on its way to the platform thread, which takes them in order.
    after_look: bool,
    /// Asked for again meanwhile.
    again: bool,
}

struct Runtime {
    config: AgentConfig,
    verifier: Box<dyn PeerVerifier>,
    worker: PlatformWorker,
    notices: Box<dyn NoticeSink>,
    pending: Pending,
    /// The in-flight observation. Kept across connections: the platform has
    /// already drained the edges and tamper signals in it.
    observing: Option<oneshot::Receiver<Observation>>,
    /// Observe once more as soon as that one is back: something changed
    /// after it was asked for.
    look_again: bool,
    poll: Interval,
    /// The user was told Screen Recording is off, and no capture has
    /// worked since. (A capture, not the permission check: if the check
    /// says granted while captures are still refused, the notice must not
    /// come back with every capture.)
    screen_off_noticed: bool,
    /// What the notice sink was last told of the service (status menu).
    seen: Seen,
    /// The UI's reach-out requests; `None` without a UI (or once it's gone).
    reach_outs: Option<mpsc::Receiver<()>>,
    /// A reach out was sent to the service, which hasn't answered; give up
    /// waiting at this time.
    reach_out_due: Option<Instant>,
    /// The block screen and what it was told.
    screen: Screen,
    /// Samples the front browser while one is in front; `None` when
    /// [`AgentConfig::browser_poll_interval`] is.
    fast: Option<Interval>,
    /// The in-flight probe.
    probing: Option<oneshot::Receiver<Probe>>,
    /// The screen-cast restore token shared with the capture backend.
    tokens: Option<RestoreTokens>,
    /// Whether the service believes the session's locks, shared with the
    /// platform.
    lock_belief: LockBelief,
}

/// The block screen as the agent drives it.
struct Screen {
    draw: Box<dyn BlockScreen>,
    /// The host the service said is blocked, until `Unblocked`.
    blocked: Option<String>,
    /// Drawn now.
    shown: bool,
    /// A browser was in front at the last sample, so the fast poll runs.
    browser_in_front: bool,
    /// The browser window and host at the last sample.
    last: Option<(String, BrowserWindow)>,
    /// The front tab's address at the last sample.
    url: Option<String>,
    /// [`Self::url`] when **Go back** presses were last taken.
    url_at_last_look: Option<String>,
    /// **Go back** was pressed and the tab hasn't been seen to move: when,
    /// and the address it was on.
    went_back: Option<(Instant, String)>,
    /// The words the member chose (`BlockWords`), until told otherwise.
    words: Option<Words>,
    /// The art set the member chose; [`ArtSet::None`] for none or one this
    /// agent doesn't know.
    art_set: ArtSet,
    /// The picture for a day, so it is looked up once a day, not on every
    /// sample.
    art: Option<(u64, Option<Art>)>,
}

impl Screen {
    fn new(draw: Box<dyn BlockScreen>) -> Self {
        Screen {
            draw,
            blocked: None,
            shown: false,
            browser_in_front: false,
            last: None,
            url: None,
            url_at_last_look: None,
            went_back: None,
            words: None,
            art_set: ArtSet::None,
            art: None,
        }
    }

    /// The member chose `words` and `art` (`BlockWords`, already checked
    /// by the codec).
    fn choose(&mut self, passage: &str, reference: &str, source: &str, art: &str) {
        self.words = Words::new(passage, reference, source);
        self.art_set = ArtSet::from_name(art);
        self.art = None;
    }

    /// What to draw with the block screen at `now_ms`: the words, and the
    /// picture the art set shows that day.
    fn chosen(&mut self, now_ms: i64) -> Chosen {
        let day = faro_art::day_of(now_ms);
        let art = match &self.art {
            Some((d, art)) if *d == day => art.clone(),
            _ => {
                let art = faro_art::work_for_day(self.art_set, day).map(|w| Art {
                    jpeg: w.jpeg,
                    caption: w.caption(),
                    alt: w.alt.clone(),
                });
                self.art = Some((day, art.clone()));
                art
            }
        };
        Chosen {
            words: self.words.clone(),
            art,
        }
    }

    fn hide(&mut self) {
        if std::mem::take(&mut self.shown) {
            self.draw.hide();
        }
    }

    /// **Go back** sends the browser its Back shortcut, which does nothing
    /// in a tab with no earlier page: one another app opened on the blocked
    /// site. The screen covers the tab strip, so the member would be stuck
    /// behind it. When the blocked tab (`covered`) is still on the address
    /// it had before the press once `wait` has passed, close it.
    ///
    /// A tab that moved to another address on the same blocked site did go
    /// back, and stays: the screen still covers it, and the next press
    /// starts again from the new address.
    fn close_a_tab_that_cannot_go_back(
        &mut self,
        pressed: bool,
        covered: Option<BrowserWindow>,
        wait: Duration,
    ) {
        // The button was pressed some time since the last call, over the
        // address seen then: Back may already have moved the tab.
        let before = std::mem::replace(&mut self.url_at_last_look, self.url.clone());
        let (Some(window), Some(url)) = (covered, self.url.as_deref()) else {
            // The tab moved off the blocked site, or another app is in
            // front: nothing of ours to close.
            self.went_back = None;
            return;
        };
        match &self.went_back {
            Some((_, from)) if from != url => self.went_back = None,
            Some((at, _)) if at.elapsed() >= wait => {
                tracing::info!("Go back changed nothing: closing the blocked tab");
                self.draw.close_tab(&window);
                self.went_back = None;
                return;
            }
            // Still waiting; pressing again doesn't start the wait again.
            Some(_) => return,
            None => {}
        }
        if pressed && before.as_deref() == Some(url) {
            self.went_back = Some((Instant::now(), url.to_owned()));
        }
    }

    /// Back to nothing known: a new connection, or a lost one. The words
    /// too: the service sends them again after `Welcome`.
    fn reset(&mut self) {
        self.hide();
        self.blocked = None;
        self.last = None;
        self.url = None;
        self.url_at_last_look = None;
        self.went_back = None;
        self.choose("", "", "", faro_proto::screen::ART_NONE);
    }
}

/// The host of a reduced `scheme://host/` URL, lowercase, for comparing the
/// front tab with the host the service named. Never logged.
fn host_of(b: &BrowserContext) -> Option<String> {
    let rest = b.url.as_deref()?.split_once("://")?.1;
    let host = rest.split(['/', '?', '#']).next()?;
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Ticks while a browser is in front (and the fast poll is on); pending
/// forever otherwise. Cancellation-safe.
async fn fast_tick(fast: &mut Option<Interval>, browser_in_front: bool) {
    match fast {
        Some(i) if browser_in_front => {
            i.tick().await;
        }
        _ => std::future::pending().await,
    }
}

/// The next reach-out request: `true`, or `false` once the UI is gone.
/// Pending forever without one. Cancellation-safe.
async fn reach_out_asked(rx: &mut Option<mpsc::Receiver<()>>) -> bool {
    match rx {
        Some(rx) => rx.recv().await.is_some(),
        None => std::future::pending().await,
    }
}

/// Sleep until `due`; pending forever without one.
async fn until_due(due: Option<Instant>) {
    match due {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Await an optional one-shot; pending forever when there is none, so it can
/// sit in a `select!` branch. Polling by reference is cancellation-safe.
async fn recv_opt<T>(
    rx: &mut Option<oneshot::Receiver<T>>,
) -> Result<T, oneshot::error::RecvError> {
    match rx {
        Some(rx) => rx.await,
        None => std::future::pending().await,
    }
}

/// Send with a deadline. `Connection::send` is not cancellation-safe, so a
/// timeout leaves the connection write-broken and the caller reconnects.
async fn send(
    conn: &mut AgentConnection<UnixStream>,
    timeout: Duration,
    msg: &AgentMsg,
) -> Result<(), IpcError> {
    match tokio::time::timeout(timeout, conn.send(msg)).await {
        Ok(r) => r,
        Err(_) => Err(IpcError::Timeout {
            what: "sending to the service",
            after: timeout,
        }),
    }
}

fn bounded_reason(mut s: String) -> String {
    if s.len() > MAX_REASON_LEN {
        let mut cut = MAX_REASON_LEN;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

impl Runtime {
    async fn run<F: Future<Output = ()>>(
        &mut self,
        mut stop: Pin<&mut F>,
    ) -> Result<ExitReason, AgentError> {
        let mut delay = self.config.backoff.initial;
        loop {
            // Connect first when both are ready: a handshake that just
            // completed is then closed properly (with `Goodbye`) by `serve`,
            // which checks `stop` before anything else.
            let attempt = tokio::select! {
                biased;
                r = self.connect() => r,
                () = &mut stop => return Ok(ExitReason::Stopped),
            };
            match attempt {
                Ok(mut conn) => {
                    delay = self.config.backoff.initial;
                    let served = self.serve(&mut conn, stop.as_mut()).await;
                    match served {
                        Ok(exit) => return Ok(exit),
                        Err(Fail::Fatal(e)) => return Err(e),
                        Err(Fail::Lost(e)) => {
                            tracing::info!(error = %e, "connection to the service lost; reconnecting");
                            // Without the service nothing says the site is
                            // still blocked: take the screen away.
                            self.screen.reset();
                            self.probing = None;
                            // Its answer can't come now (it's the old
                            // connection's), and it may have been sent.
                            if self.reach_out_due.take().is_some() {
                                tracing::warn!("lost the service before it answered the reach out");
                                self.notices.reach_out_result(Answer::Lost);
                            }
                        }
                    }
                }
                Err(Fail::Lost(IpcError::PeerShutdown(reason))) => {
                    tracing::info!(
                        ?reason,
                        "service declined the connection with Shutdown; exiting"
                    );
                    return Ok(ExitReason::Shutdown(reason));
                }
                Err(Fail::Lost(e)) => {
                    tracing::warn!(
                        error = %e,
                        socket = %self.config.socket_path.display(),
                        retry_in = ?delay,
                        "could not connect to the service"
                    );
                }
                Err(Fail::Fatal(e)) => return Err(e),
            }
            // Not connected: the status menu says why, from the enroll
            // socket (enrolled? approved?).
            let enrollment = tokio::select! {
                biased;
                () = &mut stop => return Ok(ExitReason::Stopped),
                e = self.enrollment() => e,
            };
            self.tell(Seen::NotConnected(enrollment));
            if self.wait(delay, stop.as_mut()).await? {
                return Ok(ExitReason::Stopped);
            }
            delay = self.config.backoff.next(delay);
        }
    }

    // `&mut self` (not `&self`) keeps the future `Send` without requiring
    // `Runtime: Sync` (the notice sink is only `Send`).
    async fn connect(&mut self) -> Result<AgentConnection<UnixStream>, Fail> {
        let timeout = self.config.hello_timeout;
        // A root service binds one socket per account (every account is
        // monitored, §3.1); re-resolved on every attempt because it appears
        // only once the service has seen this session.
        let socket = resolve_socket(&self.config.socket_path);
        let connecting = IpcClient::connect_verified(&socket, self.verifier.as_ref());
        let mut conn = match tokio::time::timeout(timeout, connecting).await {
            Ok(r) => r?,
            Err(_) => {
                return Err(Fail::Lost(IpcError::Timeout {
                    what: "connecting to the service",
                    after: timeout,
                }))
            }
        };
        let greeting = AgentHello::new(
            AGENT_VERSION,
            self.config.session.clone(),
            self.config.user.clone(),
        );
        let welcome = hello(&mut conn, greeting, timeout).await?;
        tracing::info!(
            service_version = %welcome.service_version,
            "connected to the service"
        );
        Ok(conn)
    }

    /// Sleep for `delay` while the service is away, still polling the
    /// platform so session edges and tamper signals are queued, not missed.
    /// Returns `true` if `stop` fired.
    async fn wait<F: Future<Output = ()>>(
        &mut self,
        delay: Duration,
        mut stop: Pin<&mut F>,
    ) -> Result<bool, AgentError> {
        let mut deadline = pin!(tokio::time::sleep(delay));
        loop {
            tokio::select! {
                biased;
                () = &mut stop => return Ok(true),
                () = &mut deadline => return Ok(false),
                obs = recv_opt(&mut self.observing) => {
                    self.observing = None;
                    let mut obs = obs.map_err(|_| WorkerGone)?;
                    self.note_screen_permission(obs.permission);
                    self.queue_signals(&mut obs);
                }
                _ = self.poll.tick() => self.start_observe()?,
                asked = reach_out_asked(&mut self.reach_outs) => {
                    if asked {
                        // Not connected: nothing can be sent, and nothing was.
                        tracing::warn!("asked to reach out while not connected to the service");
                        self.notices.reach_out_result(Answer::Outcome(
                            WireReachOutOutcome::Unreachable,
                        ));
                    } else {
                        self.reach_outs = None;
                    }
                }
            }
        }
    }

    /// Tell the notice sink what is known of the service, if it changed.
    fn tell(&mut self, seen: Seen) {
        if seen != self.seen {
            self.notices.status(&seen);
            self.seen = seen;
        }
    }

    /// Ask the enroll socket whether the computer is enrolled and approved
    /// (`Status`, which changes nothing).
    async fn enrollment(&mut self) -> Enrollment {
        let socket = match faro_ipc::current_account() {
            Ok(account) => faro_ipc::resolve_enroll_socket(&self.config.socket_path, account),
            Err(_) => self.config.socket_path.clone(),
        };
        let answer = crate::enroll::enrollment_status(
            &socket,
            self.config.service_trust,
            ENROLL_STATUS_TIMEOUT,
        )
        .await;
        if let Err(e) = &answer {
            tracing::debug!(error = %e, "no enrollment status from the service");
        }
        Enrollment::from_status(answer.as_ref().map_err(String::as_str))
    }

    fn start_observe(&mut self) -> Result<(), WorkerGone> {
        if self.observing.is_none() {
            self.observing = Some(self.worker.observe()?);
        }
        Ok(())
    }

    /// An observation that begins from now on.
    fn look_now(&mut self) -> Result<(), WorkerGone> {
        self.look_again = self.observing.is_some();
        self.start_observe()
    }

    /// Start a capture, after another look at the app in front if the service
    /// has none for it.
    fn start_capture(
        &mut self,
        capture: &mut Capturing,
        reported: &Reported,
    ) -> Result<(), WorkerGone> {
        if reported.names_no_app() {
            self.look_now()?;
        }
        if self.look_again {
            capture.after_look = true;
        } else {
            capture.running = Some(self.worker.capture()?);
        }
        Ok(())
    }

    /// Tell the user when Screen Recording is off: once, and again only
    /// after a capture worked in between. Their allies hear about it from
    /// the service (§3.7); this is how the person at the screen does.
    fn note_screen_permission(&mut self, screen: PermissionState) {
        if screen == PermissionState::Denied
            && !std::mem::replace(&mut self.screen_off_noticed, true)
        {
            tracing::warn!("Screen Recording is off for Faro; telling the user");
            self.notices.screen_recording_off();
        }
    }

    fn queue_signals(&mut self, obs: &mut Observation) {
        for c in obs.changes.drain(..) {
            tracing::debug!(change = ?c, "session change");
            self.pending.push(Signal::Session(c.into()));
        }
        for t in obs.tamper.drain(..) {
            tracing::info!(signal = ?t, "tamper signal observed");
            if let TamperSignal::WindowHiddenFromCapture { app } = &t {
                // The person at the screen hears it too (§3.7, §12).
                let (title, body) = crate::notice::window_hidden_notice(app);
                self.notices.show(&title, &body);
            }
            self.pending.push(Signal::Tamper(t));
        }
        // Behind the signals they end.
        for t in obs.restored.drain(..) {
            tracing::debug!(signal = ?t, "reported condition not there, or no longer");
            self.pending.push(Signal::Restored(t));
        }
    }

    async fn flush_pending(&mut self, conn: &mut AgentConnection<UnixStream>) -> Result<(), Fail> {
        while let Some(sig) = self.pending.front() {
            let msg = match sig {
                Signal::Session(c) => AgentMsg::SessionChanged(*c),
                Signal::Tamper(t) => AgentMsg::Tamper(t.clone()),
                Signal::Restored(t) => AgentMsg::Restored(t.clone()),
            };
            // Pop only once sent: a signal must survive a failed send.
            send(conn, self.config.send_timeout, &msg).await?;
            self.pending.pop_front();
        }
        Ok(())
    }

    /// Tell the service a restore token the capture backend got from the
    /// desktop (or that the old one is gone). A change that can't be sent
    /// stays for the next connection.
    async fn flush_token(&mut self, conn: &mut AgentConnection<UnixStream>) -> Result<(), Fail> {
        let Some(tokens) = &self.tokens else {
            return Ok(());
        };
        let Some(change) = tokens.take_outgoing() else {
            return Ok(());
        };
        if change
            .as_deref()
            .is_some_and(|t| !faro_ipc::valid_screen_cast_token(t))
        {
            // The service would refuse it, and the connection with it.
            tracing::warn!("the desktop's screen-cast token is not one the service takes; dropped");
            return Ok(());
        }
        let msg = AgentMsg::ScreenCastToken { token: change };
        if let Err(e) = send(conn, self.config.send_timeout, &msg).await {
            if let AgentMsg::ScreenCastToken { token } = msg {
                tokens.unsent(token);
            }
            return Err(e.into());
        }
        tracing::debug!("told the service the screen-cast token changed");
        Ok(())
    }

    async fn serve<F: Future<Output = ()>>(
        &mut self,
        conn: &mut AgentConnection<UnixStream>,
        mut stop: Pin<&mut F>,
    ) -> Result<ExitReason, Fail> {
        let mut reported = Reported::default();
        self.screen.reset();
        // A new connection: this service hasn't said yet.
        self.lock_belief.service_said(true);
        let mut capture = Capturing::default();
        // Deliver what was queued while disconnected, then sample at once so
        // the service has the full state right after the handshake.
        self.flush_pending(conn).await?;
        self.flush_token(conn).await?;
        self.poll.reset_immediately();
        loop {
            tokio::select! {
                biased;
                () = &mut stop => {
                    goodbye(conn).await;
                    return Ok(ExitReason::Stopped);
                }
                msg = conn.recv() => match msg? {
                    ServiceMsg::CaptureNow { reason } => {
                        tracing::debug!(?reason, "capture requested");
                        if capture.running.is_some() || capture.after_look {
                            capture.again = true;
                        } else {
                            self.start_capture(&mut capture, &reported)?;
                        }
                    }
                    ServiceMsg::Ping { nonce } => {
                        send(conn, self.config.send_timeout, &AgentMsg::Pong { nonce }).await?;
                    }
                    ServiceMsg::ShowNotice { title, body } => self.notices.show(&title, &body),
                    ServiceMsg::Shutdown { reason } => {
                        tracing::info!(?reason, "service requested shutdown");
                        goodbye(conn).await;
                        return Ok(ExitReason::Shutdown(reason));
                    }
                    ServiceMsg::Welcome { .. } => {
                        tracing::warn!("ignoring an unexpected Welcome from the service");
                    }
                    // Shown, never acted on: nothing in it changes what the
                    // agent does.
                    ServiceMsg::Status(s) => self.tell(Seen::Connected(s)),
                    ServiceMsg::Blocked { host, .. } => {
                        // The category isn't shown: the screen says only
                        // the site the member chose to block.
                        tracing::info!("the front tab is on a blocked site");
                        self.screen.blocked = Some(host.to_ascii_lowercase());
                        self.update_screen(conn).await?;
                    }
                    ServiceMsg::Unblocked => {
                        self.screen.blocked = None;
                        self.update_screen(conn).await?;
                    }
                    ServiceMsg::BlockWords { passage, reference, source, art } => {
                        // Never logged: they are the member's own words.
                        self.screen.choose(&passage, &reference, &source, &art);
                        // A screen that is up takes them at once.
                        self.update_screen(conn).await?;
                    }
                    ServiceMsg::ScreenCastToken { token } => {
                        // Never logged: it is the account's approval.
                        match &self.tokens {
                            Some(tokens) => {
                                tracing::debug!(held = token.is_some(), "the service said which screen-cast token it holds");
                                tokens.service_said(token);
                            }
                            None => tracing::debug!("ignoring a screen-cast token: this session's capture uses none"),
                        }
                    }
                    ServiceMsg::LockBelieved { believed } => {
                        if self.lock_belief.service_said(believed) {
                            tracing::debug!(believed, "the service said whether it believes a lock");
                            self.look_now()?;
                        }
                    }
                    ServiceMsg::ReachOutResult(o) => {
                        if self.reach_out_due.take().is_some() {
                            tracing::info!(outcome = ?o, "the service answered the reach out");
                            self.notices.reach_out_result(Answer::Outcome(o));
                        } else {
                            // Late (after `reach_out_wait`) or never asked:
                            // the person was already told.
                            tracing::warn!(outcome = ?o, "ignoring a reach-out answer nobody is waiting for");
                        }
                    }
                },
                asked = reach_out_asked(&mut self.reach_outs) => {
                    if !asked {
                        self.reach_outs = None;
                    } else if self.reach_out_due.is_some() {
                        tracing::info!("a reach out is already on its way; ignoring another");
                    } else {
                        tracing::info!("asking the service to reach out to the member's allies");
                        // Waiting from before the send: if the send fails,
                        // the service may still have it, so the answer is
                        // `Lost`, never "nothing was sent".
                        self.reach_out_due = Some(Instant::now() + self.config.reach_out_wait);
                        send(conn, self.config.send_timeout, &AgentMsg::ReachOut).await?;
                    }
                }
                () = until_due(self.reach_out_due) => {
                    self.reach_out_due = None;
                    tracing::warn!("the service didn't answer the reach out in time");
                    self.notices.reach_out_result(Answer::Lost);
                }
                // Before the capture: one asked for ahead of it is done by
                // then, and the service needs it first.
                obs = recv_opt(&mut self.observing) => {
                    self.observing = None;
                    let obs = obs.map_err(|_| WorkerGone)?;
                    self.on_observation(conn, obs, &mut capture, &mut reported).await?;
                }
                out = recv_opt(&mut capture.running) => {
                    capture.running = None;
                    let out = out.map_err(|_| WorkerGone)?;
                    // Both can come in between the two looks of one `select!`.
                    if let Some(obs) = self.observing.as_mut().and_then(|o| o.try_recv().ok()) {
                        self.observing = None;
                        self.on_observation(conn, obs, &mut capture, &mut reported).await?;
                    }
                    self.deliver_capture(conn, out, &mut reported).await?;
                    self.flush_token(conn).await?;
                    if std::mem::take(&mut capture.again) {
                        self.start_capture(&mut capture, &reported)?;
                    }
                }
                probe = recv_opt(&mut self.probing) => {
                    self.probing = None;
                    let probe = probe.map_err(|_| WorkerGone)?;
                    self.on_probe(conn, probe, &mut reported).await?;
                }
                _ = self.poll.tick() => self.start_observe()?,
                () = fast_tick(&mut self.fast, self.screen.browser_in_front) => {
                    // Behind a full observation, which reads the same.
                    if self.probing.is_none() && self.observing.is_none() {
                        self.probing = Some(self.worker.probe()?);
                    }
                }
            }
        }
    }

    async fn on_observation(
        &mut self,
        conn: &mut AgentConnection<UnixStream>,
        obs: Observation,
        capture: &mut Capturing,
        reported: &mut Reported,
    ) -> Result<(), Fail> {
        self.report(conn, obs, reported).await?;
        self.flush_token(conn).await?;
        if std::mem::take(&mut self.look_again) {
            self.start_observe()?;
        }
        if std::mem::take(&mut capture.after_look) {
            capture.running = Some(self.worker.capture()?);
        }
        Ok(())
    }

    async fn deliver_capture(
        &mut self,
        conn: &mut AgentConnection<UnixStream>,
        out: CaptureOutcome,
        reported: &mut Reported,
    ) -> Result<(), Fail> {
        let timeout = self.config.send_timeout;
        match out.result {
            Ok(Capture {
                captured_at_mono_ms,
                frames,
            }) => {
                self.screen_off_noticed = false;
                let displays = frames.len();
                // Each batch is dropped (zeroized) right after it is written;
                // on a failed send the rest drop with the iterator.
                for msg in AgentMsg::frames_batches(captured_at_mono_ms, frames) {
                    send(conn, timeout, &msg).await?;
                }
                tracing::debug!(displays, "capture sent");
            }
            Err(e) => {
                if e.is_permission_denied() {
                    // The capture itself was refused, so report "denied" even
                    // if the preflight check raced and still says granted.
                    let screen = match out.permission {
                        PermissionState::Granted => PermissionState::Denied,
                        other => other,
                    };
                    self.note_screen_permission(screen);
                    let perm = (WirePermissionState::from(screen), out.accessibility);
                    send(
                        conn,
                        timeout,
                        &AgentMsg::Permission {
                            screen: perm.0,
                            accessibility: perm.1,
                        },
                    )
                    .await?;
                    reported.permission = Some(perm);
                }
                tracing::warn!(error = %e, "capture failed");
                let reason = bounded_reason(e.to_string());
                send(conn, timeout, &AgentMsg::CaptureFailed { reason }).await?;
            }
        }
        Ok(())
    }

    async fn report(
        &mut self,
        conn: &mut AgentConnection<UnixStream>,
        mut obs: Observation,
        reported: &mut Reported,
    ) -> Result<(), Fail> {
        let timeout = self.config.send_timeout;
        self.note_screen_permission(obs.permission);
        self.queue_signals(&mut obs);
        self.flush_pending(conn).await?;

        let now = Instant::now();
        let full = reported
            .last_full
            .is_none_or(|t| now.duration_since(t) >= self.config.resend_interval);

        let perm = (WirePermissionState::from(obs.permission), obs.accessibility);
        if full || reported.permission != Some(perm) {
            if let Some(prev) = reported.permission.filter(|p| *p != perm) {
                tracing::info!(
                    from = ?prev.0, to = ?perm.0,
                    accessibility = ?perm.1,
                    "permission state changed"
                );
            }
            send(
                conn,
                timeout,
                &AgentMsg::Permission {
                    screen: perm.0,
                    accessibility: perm.1,
                },
            )
            .await?;
            reported.permission = Some(perm);
        }

        let key = SessionKey {
            locked: obs.locked,
            display_asleep: obs.display_asleep,
            idle: obs.idle_secs >= self.config.idle_threshold.as_secs(),
        };
        if full || reported.session != Some(key) {
            send(
                conn,
                timeout,
                &AgentMsg::Session {
                    idle_secs: obs.idle_secs,
                    locked: obs.locked,
                    display_asleep: obs.display_asleep,
                },
            )
            .await?;
            reported.session = Some(key);
        }

        let foreground = (obs.app, obs.title);
        let foreground_changed = reported.foreground.as_ref() != Some(&foreground);
        if full || foreground_changed {
            // Titles are sensitive: debug only (crate docs).
            tracing::debug!(app = ?foreground.0, title = ?foreground.1, "foreground");
            let msg = AgentMsg::Foreground {
                app: foreground.0.clone(),
                title: foreground.1.clone(),
            };
            send(conn, timeout, &msg).await?;
            reported.foreground = Some(foreground);
        }

        // After `Foreground`: the service drops the browser context when the
        // app changes, and this brings the new one. `None` goes out as an
        // empty context, which clears it. URLs are never logged.
        // (Also when only the window changed: the service drops the tab on
        // a new app, so it must hear the new one even if it looks the same.)
        let (browser, window) = (obs.browser, obs.window);
        if full || foreground_changed || reported.browser.as_ref() != Some(&browser) {
            let msg = AgentMsg::Browser(browser.clone().unwrap_or_default());
            send(conn, timeout, &msg).await?;
            reported.browser = Some(browser.clone());
        }
        self.sample_screen(conn, browser.as_ref(), window).await?;

        if full {
            reported.last_full = Some(now);
        }
        Ok(())
    }
}

impl Runtime {
    /// A probe came back: send the tab if it changed, and move the screen.
    async fn on_probe(
        &mut self,
        conn: &mut AgentConnection<UnixStream>,
        probe: Probe,
        reported: &mut Reported,
    ) -> Result<(), Fail> {
        let same_app = reported
            .foreground
            .as_ref()
            .is_some_and(|(app, _)| *app == probe.app);
        if !same_app {
            // The app changed since the last observation. It reports
            // `Foreground` first and then the tab, so the service sees them
            // in that order: observe now rather than send the tab early.
            self.screen.browser_in_front = probe.browser.is_some();
            self.hide_for_other_app();
            self.poll.reset_immediately();
            return Ok(());
        }
        if reported.browser.as_ref() != Some(&probe.browser) {
            let msg = AgentMsg::Browser(probe.browser.clone().unwrap_or_default());
            send(conn, self.config.send_timeout, &msg).await?;
            reported.browser = Some(probe.browser.clone());
        }
        self.sample_screen(conn, probe.browser.as_ref(), probe.window)
            .await
    }

    /// The front app isn't the browser the screen covers.
    fn hide_for_other_app(&mut self) {
        self.screen.last = None;
        // A press before the person switched away is not acted on when
        // they come back.
        self.screen.went_back = None;
        self.screen.hide();
    }

    /// Record what the latest sample saw, and move the screen to match.
    async fn sample_screen(
        &mut self,
        conn: &mut AgentConnection<UnixStream>,
        browser: Option<&BrowserContext>,
        window: Option<BrowserWindow>,
    ) -> Result<(), Fail> {
        self.screen.browser_in_front = browser.is_some();
        self.screen.url = browser.and_then(|b| b.url.clone());
        self.screen.last = match (browser.and_then(host_of), window) {
            (Some(host), Some(window)) => Some((host, window)),
            // The tab was read and the window's frame wasn't (a busy
            // browser answers one request and not the next): the same tab
            // is where it was. Dropping it would take the block screen
            // down and put it back, once for each such sample.
            (Some(host), None) => self.screen.last.take().filter(|(h, _)| *h == host),
            (None, _) => None,
        };
        self.update_screen(conn).await
    }

    /// Show, move or hide the block screen from what the service said and
    /// what the last sample saw, and report what the person did with it.
    async fn update_screen(&mut self, conn: &mut AgentConnection<UnixStream>) -> Result<(), Fail> {
        let timeout = self.config.send_timeout;
        let covering = match (&self.screen.blocked, &self.screen.last) {
            // Only while the front tab is still the blocked host.
            (Some(blocked), Some((host, window))) if blocked == host => {
                Some((blocked.clone(), *window))
            }
            _ => None,
        };
        let covered = covering.as_ref().map(|(_, window)| *window);
        match covering {
            Some((host, window)) => {
                let chosen = self.screen.chosen(now_ms());
                match self.screen.draw.show(&host, &window, &chosen) {
                    Ok(()) => {
                        if !std::mem::replace(&mut self.screen.shown, true) {
                            send(conn, timeout, &AgentMsg::BlockScreenShown).await?;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "could not draw the block screen");
                        self.screen.hide();
                    }
                }
            }
            None => self.screen.hide(),
        }
        let went_back = self.screen.draw.take_went_back();
        for _ in 0..went_back {
            send(conn, timeout, &AgentMsg::BlockScreenWentBack).await?;
        }
        self.screen.close_a_tab_that_cannot_go_back(
            went_back > 0,
            covered,
            self.config.go_back_wait,
        );
        // Pressed twice before the question shows: one question.
        if self.screen.draw.take_reach_out() > 0 {
            tracing::info!("the person chose to reach out from the block screen");
            self.notices.ask_reach_out();
        }
        Ok(())
    }
}

/// Wall-clock milliseconds since 1970, for the day's picture.
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Best effort: the agent is leaving either way.
async fn goodbye(conn: &mut AgentConnection<UnixStream>) {
    if let Err(e) = send(conn, GOODBYE_TIMEOUT, &AgentMsg::Goodbye).await {
        tracing::debug!(error = %e, "could not say Goodbye");
    }
}

/// The socket to connect to: this account's own socket next to the
/// configured path if the service bound one, else the configured path.
fn resolve_socket(base: &std::path::Path) -> std::path::PathBuf {
    match faro_ipc::current_account() {
        Ok(account) => faro_ipc::resolve_agent_socket(base, account),
        Err(_) => base.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_are_bounded_on_char_boundaries() {
        assert_eq!(bounded_reason("short".into()), "short");
        let long = "é".repeat(MAX_REASON_LEN);
        let cut = bounded_reason(long);
        assert!(cut.len() <= MAX_REASON_LEN);
        assert!(cut.chars().all(|c| c == 'é'));
    }
}
