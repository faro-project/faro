//! The session agents over `faro-ipc` (ARCHITECTURE.md §3.1 "Local IPC").
//!
//! Every OS account is monitored, so the service serves **one agent per
//! interactive session**, for every account at once.
//!
//! * **Sessions.** The list of interactive sessions comes from a
//!   [`SessionLister`] ([`sessions::default_lister`]: the OS session list
//!   for a root service, our own session for a development service). It is
//!   re-read every `recheck` and whenever an agent claims a session the
//!   service has not seen yet.
//! * **Sockets.** A root service binds one socket per account,
//!   [`faro_ipc::session_socket_path`] (`agent.<uid>.sock` next to the
//!   configured path), owned by that account with mode 0600, in a
//!   root-owned directory (created 0755 if missing; `faro-ipc` refuses one
//!   anyone else can write to). Sockets follow the session list: a new
//!   account's socket appears within one recheck of its login, and an
//!   account's socket is removed when its last session ends. A non-root
//!   development service binds the configured path itself.
//! * **Peers.** Every connection is checked by the kernel's peer
//!   credentials before a byte is read: the uid must be the socket's
//!   account (root service) or own a listed session (development service),
//!   or be one of `ipc.allowed_uids`. A uid is not enough on its own, since
//!   every process the account runs has it, so the binary's **code
//!   signature** must also satisfy `ipc.agent_requirement`
//!   ([`super::codesign`]). A root service without a requirement refuses
//!   every agent unless the crate is built with the `dev` feature
//!   ([`IpcFrameSource::peer_policy`]).
//! * **One agent per session.** The agent's `Hello` names its session; the
//!   session must be listed and owned by the connecting uid (an allowed uid
//!   may claim any listed session). While a session's agent is connected,
//!   further connections for it are closed before `Welcome` (a real agent
//!   retries with backoff). An agent whose session ended is told
//!   `Shutdown { SessionEnded }`.
//! * **Departures are classified by the service, not the agent.** An agent
//!   saying `Goodbye` proves nothing: anything running as the user can send
//!   it, and `launchctl bootout` or `pkill` make the real agent send it too.
//!   A disconnect counts as *expected* only when the service sees the
//!   agent's session end (its user logged out) within a short grace
//!   period, or (Linux) stopped the agent itself to start another; every
//!   other departure is unexpected and goes to supervision (§3.7), however
//!   politely the agent left. Switching users does not end the switched-away
//!   session, so its agent must stay connected.
//! * **Capture follows the screen.** Captures go to the agent of the active
//!   session (the one at the screen; [`SourceEvent::CaptureTarget`]), and
//!   only its frames, foreground, idle/lock and permission state reach the
//!   core. Other agents' latest state is kept and replayed when their
//!   session becomes active (fast user switching).
//! * **Every session in use.** A session whose agent reports input within
//!   [`IN_USE_IDLE_SECS`], an unlocked screen and an awake display is in use
//!   ([`in_use`]). When the core asks for a capture, the source asks every
//!   such session as well, and sends what comes back as
//!   [`SourceEvent::SessionFrames`] with that agent's last foreground. The
//!   target is the session at the screen, unless it reports it is not in use
//!   while another session is, then the first of those (a locked console
//!   with a Screen Sharing session in use: #210), so the schedule follows
//!   the person who is working. On Linux a session switched away from is
//!   never in use, whatever its agent says ([`sessions::Place`]), and with
//!   several seats the one at `seat0` comes first. A session that has told
//!   nothing yet counts
//!   as in use only if it is the one at the screen. Tamper signals are
//!   forwarded from every agent, labelled with the account, but only those
//!   an agent may originate, bounded and rate-limited per connection
//!   ([`super::agent_tamper`]).
//! * **Bounded text.** Window titles, app ids and names, and browser URLs
//!   and titles are cut to [`faro_ipc::limits`] on arrival, so no agent
//!   string can make an event too large for the instance. A URL is reduced
//!   again to `scheme://host/` ([`reduce_url`]), as the agent should have
//!   sent it: no path, query, user name or port reaches an event, whatever
//!   the agent is.
//! * **Handshakes.** At most [`MAX_PENDING_HELLOS`] connections per socket
//!   wait for their `Hello` at once, and a `Hello` is capped at
//!   [`faro_ipc::MAX_HELLO_PAYLOAD_LEN`] from its header, so a peer can't
//!   make the service hold many large buffers before its session is
//!   checked. Refusals are logged at most [`REFUSAL_LOG_BURST`] a minute,
//!   so a peer can't roll earlier log lines out. What an agent names in
//!   `Hello` is logged with `Debug` (escaped); its session id holds only
//!   `[A-Za-z0-9:_-]` (`faro_ipc::valid_session_id`).
//! * **Sends time out.** A message to an agent that stops reading for
//!   [`SEND_TIMEOUT`] ends the connection, as a departure.
//! * **Frames only on request.** The service owns the schedule (§3.4):
//!   `Frames` that do not answer an outstanding `CaptureNow` are dropped
//!   (and zeroized) unread, so frames are classified only when the
//!   schedule asked for them. (An agent can still bring a capture forward
//!   by reporting a new app or URL, a trigger the scheduler rate-limits
//!   itself.) Repeated
//!   unsolicited frames end the connection as a protocol violation. A
//!   *late* answer (to a request whose answer window closed, or that was
//!   withdrawn when the screen changed hands) is dropped too, but not held
//!   against the agent: a slow agent is not a misbehaving one.
//! * **Captures on time.** The schedule is only as unpredictable as the
//!   agent is prompt (§3.4), so an answer must arrive within
//!   [`CAPTURE_ANSWER_WINDOW`] and its capture must have started within
//!   [`CAPTURE_START_MAX_MS`] of the request, on the monotonic clock both
//!   sides read. A capture stamped before the request answers an earlier
//!   one and is dropped as late; one that started too late is a failed
//!   capture (`CaptureFailed`, which counts towards `capture_failing`).
//!   One capture carries at most [`MAX_FRAMES_PER_CAPTURE`] frames.
//! * **Liveness.** Every agent is pinged every `ping_every`; a pong missing
//!   after `ping_timeout` drops the connection (a hung agent counts as a
//!   disconnect, §3.7). Deadlines are checked every second, not only when
//!   the next ping is due.
//!   The session list, with whether each session has an agent, is reported
//!   to the core as [`SourceEvent::Sessions`], so it can raise tamper for a
//!   session nobody monitors.
//! * **Status menu.** Each agent gets `ServiceMsg::Status` right after
//!   `Welcome` and whenever its view changes: [`MemberStatus::for_session`]
//!   of the service's latest report (`SourceIo::status`), so one account's
//!   agent never hears another's name, session or permissions. Only the
//!   service sends it; nothing an agent sends changes it.
//! * **Reach out.** An agent's `ReachOut` (the person at the screen chose
//!   "Reach out to my allies…" and confirmed) is sent to the instance by
//!   [`SourceIo::reach_out`], the runtime's device client: once, never
//!   retried, on a task of its own, so captures, pings and the rest of
//!   this loop never wait for the instance. The answer
//!   (`ReachOutResult`) goes back to the connection that asked, and only
//!   to it: if that agent left meanwhile, the answer is logged and
//!   dropped. One reach out per connection is in flight at a time; another
//!   `ReachOut` before the answer is ignored (the agent sends one per
//!   confirmed tap and waits). Every session's agent may ask: the computer
//!   has one enrollment, so it reaches that member's allies, and the log
//!   names the account it came from. Without a `reach_out` (a source
//!   driven without a service) the answer is `Unreachable` at once.
//! * **Screen-cast tokens** (Linux, docs/LINUX.md §6.5). A source given a
//!   token store ([`IpcFrameSource::with_screen_cast_tokens`]) sends each
//!   agent its account's restore token for the session's desktop right
//!   after `Welcome` (`ScreenCastToken`, `None` when it keeps none) and
//!   keeps the one the agent sends back, for that agent's account and
//!   desktop only: the account is the one the service listed for the
//!   session, the desktop the one it started the agent for
//!   ([`crate::screen_cast::DesktopOf`]), never anything the agent says. At most [`WRITES_PER_CONNECTION`] changes are written per
//!   connection, and a token is never logged. Without a store (macOS,
//!   Windows) nothing is sent and an agent's token is ignored.
//! * **Locks that aren't believed** (Linux, docs/LINUX.md §7.1). The core's
//!   [`SourceCommand::LockBelieved`] goes to that session's agent as
//!   `LockBelieved`. Agents elsewhere have no use for it and may be too old
//!   to read it, so they are never sent one.

use super::agent_tamper::TamperGate;
use super::codesign;
use super::sessions::{self, SessionEntry, SessionLister};
use super::{
    BlockScreenHost, BoxFuture, CaptureTarget, FrameSource, ReachOut, SessionStatus, SourceCommand,
    SourceEvent, SourceIo,
};
use crate::runtime::BlockWords;
use crate::screen_cast::{Desktop, DesktopOf, ScreenCastTokens, WRITES_PER_CONNECTION};
use faro_core::clock::{Clock, SystemClock};
use faro_ipc::{
    limits, read_agent_hello, welcome_agent, AccountId, AgentHello, AgentMsg, BindOptions,
    IpcError, IpcServer, MemberStatus, PeerInfo, ServerStream, ServiceConnection, ServiceMsg,
    ShutdownReason, StatusReport, WireReachOutOutcome, HELLO_TIMEOUT,
};
use faro_platform::browser_url::reduce_url;
use faro_proto::body::account_label;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// How long a `CaptureNow` stays answerable: a capture that starts within
/// [`CAPTURE_START_MAX_MS`] and then waits out ScreenCaptureKit's 5 s
/// deadline for the display list and for a display
/// (`faro_platform_macos::bridge::DEFAULT_TIMEOUT`). A normal capture
/// answers within a second; Windows' desktop duplication and GDI are
/// faster still.
const CAPTURE_ANSWER_WINDOW: Duration = Duration::from_secs(15);
/// Latest an answering capture may *start* after its request, on the
/// monotonic clock agents stamp captures with (the agent reads its clock
/// before it captures, so the stamp does not include the capture itself).
/// Between the two the request crosses the socket and waits for the
/// agent's platform worker, which may be busy with one state poll: on
/// macOS at most a few Accessibility reads of 0.25 s each and a 0.5 s
/// browser read. Normally a few milliseconds. A later start is a capture
/// moved away from the moment the schedule picked (§3.4: a held or stopped
/// agent), and fails.
pub const CAPTURE_START_MAX_MS: u64 = 5_000;
/// Most displays one capture may carry. More batches or frames sharing a
/// capture time are unsolicited.
const MAX_FRAMES_PER_CAPTURE: usize = 16;
/// Most `Frames` messages one capture may take.
const MAX_BATCHES_PER_CAPTURE: usize =
    MAX_FRAMES_PER_CAPTURE.div_ceil(faro_ipc::MAX_FRAMES_PER_MESSAGE);
/// Longest wait between deadline checks (pong and capture-answer
/// deadlines); shorter when those deadlines are.
const DEADLINE_CHECK: Duration = Duration::from_secs(1);
/// Unsolicited `Frames` tolerated per connection before disconnecting.
const MAX_UNSOLICITED: u32 = 3;
/// Late answers an agent can be owed at once (see [`Agent::late`]).
const MAX_LATE: u32 = 4;
/// How often the session list is re-read.
const SESSION_RECHECK: Duration = Duration::from_secs(5);
/// How long the session list may be unknown on Linux before allies are told
/// that a session may be unmonitored. logind and the bus are away for
/// seconds when they are upgraded; one session that can never be read, or a
/// logind kept too busy to answer, would hide every later login.
const SESSIONS_LOST_AFTER: Duration = Duration::from_secs(300);
/// How long after an agent leaves the service waits to see its session end
/// (at logout launchd stops the agent a moment before the session list
/// changes) before calling the departure unexpected.
const SESSION_END_GRACE: Duration = Duration::from_secs(10);
/// How recent a session's input must be for it to be in use (the monthly
/// notice's rule, `AT_SCREEN_IDLE_SECS`).
pub const IN_USE_IDLE_SECS: u64 = crate::runtime::monthly_notice::AT_SCREEN_IDLE_SECS;
/// Messages queued to one agent before it counts as stuck.
const AGENT_QUEUE: usize = 16;
/// Connections per socket waiting for their `Hello` at once; more are
/// closed at once (a real agent retries with backoff).
pub const MAX_PENDING_HELLOS: usize = 4;
/// Refusals logged a minute before they are only counted.
pub const REFUSAL_LOG_BURST: u32 = 10;
/// Longest a message to an agent may take to write.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Refused connections are logged at most [`REFUSAL_LOG_BURST`] a minute
/// (#249): with the log rotating at 5 MiB, a peer refused in a loop could
/// otherwise roll earlier lines out. The rest are counted and the count
/// logged when the minute is over.
struct RefusalLog {
    window: Mutex<(std::time::Instant, u32)>,
}

fn refusals() -> &'static RefusalLog {
    static LOG: std::sync::OnceLock<RefusalLog> = std::sync::OnceLock::new();
    LOG.get_or_init(|| RefusalLog {
        window: Mutex::new((std::time::Instant::now(), 0)),
    })
}

impl RefusalLog {
    /// Whether this refusal may be logged.
    fn allow(&self) -> bool {
        let mut w = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        if w.0.elapsed() >= Duration::from_secs(60) {
            if w.1 > REFUSAL_LOG_BURST {
                tracing::warn!(
                    not_logged = w.1 - REFUSAL_LOG_BURST,
                    "more agent connections were refused than logged"
                );
            }
            *w = (std::time::Instant::now(), 0);
        }
        w.1 = w.1.saturating_add(1);
        w.1 <= REFUSAL_LOG_BURST
    }
}

/// Log a refused agent connection, within [`REFUSAL_LOG_BURST`].
macro_rules! refused {
    ($($arg:tt)*) => {
        if refusals().allow() {
            tracing::warn!($($arg)*);
        }
    };
}

/// How connecting agents are verified beyond their uid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerPolicy {
    /// The binary's code signature must satisfy this designated requirement.
    CodeRequirement(String),
    /// Linux, which has no code signature for a running process: the peer
    /// must be an agent the service started itself, running the installed
    /// agent file, which only root can change, with nobody tracing it
    /// (LINUX.md §5.3, `crate::linux::check_spawned_peer`).
    #[cfg(target_os = "linux")]
    Spawned,
    /// The uid check only: a non-root service (which has nothing a user
    /// could not already do), or a `dev` build.
    UidOnly,
}

/// See the module docs.
#[derive(Clone)]
pub struct IpcFrameSource {
    socket_path: PathBuf,
    allowed_uids: BTreeSet<AccountId>,
    ping_every: Duration,
    ping_timeout: Duration,
    code_requirement: Option<String>,
    sessions: SessionLister,
    per_account_sockets: bool,
    capture_window: Duration,
    session_end_grace: Duration,
    recheck: Duration,
    /// How long the session list may be unknown before allies are told
    /// ([`SESSIONS_LOST_AFTER`]); `None`: they are not.
    sessions_lost_after: Option<Duration>,
    /// Windows: require the connection to come from the Windows session its
    /// hello names. On unless [`IpcFrameSource::with_sessions`] replaced the
    /// lister with a model.
    check_windows_session: bool,
    /// The clock agents stamp captures with (`faro_agent::identity::mono_ms`
    /// reads the same OS clock as [`SystemClock`]); tests share theirs.
    clock: Arc<dyn Clock>,
    /// Where each account's screen-cast restore token is kept (Linux).
    screen_cast: Option<Arc<dyn ScreenCastTokens>>,
    /// Which desktop a session is on, for its token.
    desktop_of: DesktopOf,
}

impl fmt::Debug for IpcFrameSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcFrameSource")
            .field("socket_path", &self.socket_path)
            .field("allowed_uids", &self.allowed_uids)
            .field("ping_every", &self.ping_every)
            .field("code_requirement", &self.code_requirement)
            .field("per_account_sockets", &self.per_account_sockets)
            .finish_non_exhaustive()
    }
}

impl IpcFrameSource {
    pub fn new(
        socket_path: impl Into<PathBuf>,
        allowed_uids: impl IntoIterator<Item = AccountId>,
    ) -> Self {
        IpcFrameSource {
            socket_path: socket_path.into(),
            allowed_uids: allowed_uids.into_iter().collect(),
            ping_every: Duration::from_secs(30),
            ping_timeout: faro_ipc::DEFAULT_PING_TIMEOUT,
            code_requirement: None,
            sessions: sessions::default_lister(),
            per_account_sockets: sessions::is_privileged(),
            capture_window: CAPTURE_ANSWER_WINDOW,
            session_end_grace: SESSION_END_GRACE,
            recheck: SESSION_RECHECK,
            sessions_lost_after: cfg!(target_os = "linux").then_some(SESSIONS_LOST_AFTER),
            check_windows_session: true,
            clock: Arc::new(SystemClock::new()),
            screen_cast: None,
            #[cfg(target_os = "linux")]
            desktop_of: Arc::new(crate::linux::desktop_of),
            #[cfg(not(target_os = "linux"))]
            desktop_of: Arc::new(|_| None),
        }
    }

    /// Keep each account's screen-cast restore token in `store`, and hand
    /// it to that account's agents (see the module docs). Linux only: no
    /// other platform's capture has such a token.
    pub fn with_screen_cast_tokens(mut self, store: Arc<dyn ScreenCastTokens>) -> Self {
        self.screen_cast = Some(store);
        self
    }

    /// Ask `desktop_of` which desktop a session is on (tests).
    #[cfg(test)]
    fn with_desktops(mut self, desktop_of: DesktopOf) -> Self {
        self.desktop_of = desktop_of;
        self
    }

    /// Read capture request times from `clock` instead of the OS clock
    /// (tests whose agents stamp captures with the same clock).
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_ping(mut self, every: Duration, timeout: Duration) -> Self {
        self.ping_every = every.max(Duration::from_millis(10));
        self.ping_timeout = timeout.max(Duration::from_millis(10));
        self
    }

    /// Require connecting agents to satisfy this code-signing requirement
    /// (`ipc.agent_requirement`).
    pub fn with_code_requirement(mut self, requirement: Option<String>) -> Self {
        self.code_requirement = requirement;
        self
    }

    /// Replace the session list (default: [`sessions::default_lister`]).
    /// Tests use this to model logins, logouts and user switches. The
    /// modelled session ids are not real Windows sessions, so this also
    /// turns off the check (Windows) that a connection comes from the
    /// session it names; production never calls it.
    pub fn with_sessions(mut self, lister: SessionLister) -> Self {
        self.sessions = lister;
        self.check_windows_session = false;
        self
    }

    /// Shorten the capture-answer window, the session-end grace period and
    /// the session re-check interval (tests).
    pub fn with_timings(
        mut self,
        capture_window: Duration,
        session_end_grace: Duration,
        recheck: Duration,
    ) -> Self {
        self.capture_window = capture_window.max(Duration::from_millis(10));
        self.session_end_grace = session_end_grace;
        self.recheck = recheck.max(Duration::from_millis(10));
        self
    }

    /// How peers will be verified, or why no agent can be accepted. See
    /// [`peer_policy`].
    pub fn peer_policy(&self) -> Result<PeerPolicy, String> {
        peer_policy(self.code_requirement.as_deref())
    }
}

/// How the agent is verified beyond its uid, or why it can't be. The agent
/// sockets and the enroll socket (`crate::enroll_server`) use the same rule.
///
/// A root service must verify the agent's code signature: otherwise any
/// program the member runs could stand in for the agent and report a
/// sleeping or locked screen forever. Only a `dev` build may skip it.
pub fn peer_policy(code_requirement: Option<&str>) -> Result<PeerPolicy, String> {
    if let Some(r) = code_requirement {
        codesign::check_requirement(r).map_err(|e| format!("ipc.agent_requirement: {e}"))?;
        return Ok(PeerPolicy::CodeRequirement(r.to_owned()));
    }
    if !sessions::is_privileged() || cfg!(feature = "dev") {
        return Ok(PeerPolicy::UidOnly);
    }
    // Linux: the service starts every agent itself (LINUX.md §5.2), and
    // that is what stands in for a signature.
    #[cfg(target_os = "linux")]
    {
        Ok(PeerPolicy::Spawned)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(
            "a root service needs `ipc.agent_requirement` (the agent's code-signing \
             requirement) to tell the real agent from any program the user runs; \
             only builds with the `dev` feature accept agents by uid alone"
                .into(),
        )
    }
}

/// Check `peer` against `policy` (after its uid was checked).
pub(crate) fn check_policy(
    peer: &PeerInfo,
    policy: &Result<PeerPolicy, String>,
) -> faro_ipc::Result<()> {
    match policy {
        Ok(PeerPolicy::UidOnly) => Ok(()),
        Ok(PeerPolicy::CodeRequirement(r)) => codesign::verify_peer(peer, r)
            .map_err(|e| IpcError::peer_rejected(format!("pid {:?}: {e}", peer.pid))),
        #[cfg(target_os = "linux")]
        Ok(PeerPolicy::Spawned) => {
            crate::linux::check_spawned_peer(peer).map_err(IpcError::peer_rejected)
        }
        Err(why) => Err(IpcError::peer_rejected(why.clone())),
    }
}

/// The account a connecting peer runs as: its uid on Unix, the SID of the
/// token it opened the pipe with on Windows.
pub(crate) fn peer_account(peer: &PeerInfo) -> Option<AccountId> {
    #[cfg(unix)]
    {
        Some(peer.uid)
    }
    #[cfg(windows)]
    {
        peer.windows_sid
    }
}

/// The last good session list, shared with the peer verifiers.
type SessionSnapshot = Arc<Mutex<Vec<SessionEntry>>>;

fn snapshot_uids(s: &SessionSnapshot) -> BTreeSet<AccountId> {
    s.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|e| e.uid)
        .collect()
}

/// Which uids a listener admits (checked before any byte is read).
#[derive(Clone)]
enum Admit {
    /// A per-account socket: only that account (or an allowed uid).
    Account(AccountId),
    /// The development socket: any uid that owns a listed session.
    AnySession(SessionSnapshot),
}

fn verifier(
    admit: Admit,
    allowed: BTreeSet<AccountId>,
    policy: Result<PeerPolicy, String>,
) -> impl Fn(&PeerInfo) -> faro_ipc::Result<()> + Send + Sync {
    move |peer: &PeerInfo| {
        let account = peer_account(peer);
        let ok = account.is_some_and(|a| {
            allowed.contains(&a)
                || match &admit {
                    Admit::Account(uid) => a == *uid,
                    Admit::AnySession(s) => snapshot_uids(s).contains(&a),
                }
        });
        if !ok {
            return Err(IpcError::peer_rejected(format!(
                "account {} has no session this socket serves",
                account.map_or_else(|| "?".to_owned(), |a| a.to_string())
            )));
        }
        check_policy(peer, &policy)
    }
}

/// How a listener is bound: an owner-only socket (mode 0600, owned by the
/// account) on Unix; a pipe whose DACL names the account on Windows.
/// `None`: the account this process runs as (a development service).
pub(crate) fn bind_options(owner: Option<AccountId>) -> BindOptions {
    #[cfg(unix)]
    {
        BindOptions {
            mode: 0o600,
            group: None,
            owner,
        }
    }
    #[cfg(windows)]
    {
        owner.map_or_else(BindOptions::default, BindOptions::for_account)
    }
}

/// Create the socket's directory (0755) if it is missing. A pipe name has
/// no directory.
#[cfg(windows)]
pub(crate) fn ensure_socket_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Create the socket's directory (0755) if it is missing.
#[cfg(unix)]
pub(crate) fn ensure_socket_dir(path: &Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        if !dir.exists() {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true);
            std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o755);
            b.create(dir)?;
        }
    }
    Ok(())
}

/// A connection whose `Hello` was read but not yet answered.
struct Arrival {
    conn: ServiceConnection<ServerStream>,
    hello: AgentHello,
}

/// A bound socket accepting connections; dropping it closes the socket
/// (and `IpcServer` removes its own socket file).
struct Listener(JoinHandle<()>);

impl Drop for Listener {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Accept connections and read each one's `Hello` in its own task, so a
/// slow or silent client cannot hold up the source.
async fn listen(server: IpcServer, arrivals: mpsc::Sender<Arrival>) {
    let pending = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_HELLOS));
    loop {
        // Windows verifies an agent's Authenticode signature, which can wait
        // on the network: do it on a task of its own, not in this loop.
        #[cfg(windows)]
        {
            match server.accept_pending().await {
                Ok(conn_pending) => {
                    let Ok(permit) = pending.clone().try_acquire_owned() else {
                        refused!("too many agent connections waiting for their Hello; closed one");
                        continue;
                    };
                    let tx = arrivals.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let mut conn = match conn_pending.verify().await {
                            Ok(c) => c,
                            Err(e) => {
                                refused!(error = %e, "agent connection refused");
                                return;
                            }
                        };
                        match read_agent_hello(&mut conn, HELLO_TIMEOUT).await {
                            Ok(hello) => {
                                let _ = tx.send(Arrival { conn, hello }).await;
                            }
                            Err(e) => refused!(error = %e, "agent handshake failed"),
                        }
                    });
                }
                Err(e) => {
                    refused!(error = %e, "agent connection refused");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            continue;
        }
        #[cfg(not(windows))]
        match server.accept().await {
            Ok(mut conn) => {
                let Ok(permit) = pending.clone().try_acquire_owned() else {
                    refused!("too many agent connections waiting for their Hello; closed one");
                    continue;
                };
                let tx = arrivals.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    match read_agent_hello(&mut conn, HELLO_TIMEOUT).await {
                        Ok(hello) => {
                            let _ = tx.send(Arrival { conn, hello }).await;
                        }
                        Err(e) => refused!(error = %e, "agent handshake failed"),
                    }
                });
            }
            Err(e) => {
                // A rejected peer or a transient accept error: keep
                // listening, without spinning on a persistent error.
                refused!(error = %e, "agent connection refused");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

/// From an agent's connection task.
struct Inbound {
    conn_id: u64,
    msg: faro_ipc::Result<AgentMsg>,
}

/// Own one agent's connection: forward what it sends, send what the source
/// queues. Ends when either side closes; a `Shutdown` is the last message.
async fn serve_agent(
    mut conn: ServiceConnection<ServerStream>,
    conn_id: u64,
    mut outbox: mpsc::Receiver<ServiceMsg>,
    inbox: mpsc::Sender<Inbound>,
) {
    loop {
        tokio::select! {
            out = outbox.recv() => {
                let Some(m) = out else { return };
                let last = matches!(m, ServiceMsg::Shutdown { .. });
                // Every send is bounded (#249): an agent that stops reading
                // must not hold this task, its socket and its buffer.
                let wait = if last { Duration::from_secs(1) } else { SEND_TIMEOUT };
                let sent = match tokio::time::timeout(wait, conn.send(&m)).await {
                    Ok(r) => r,
                    Err(_) if last => Ok(()),
                    Err(_) => Err(IpcError::Timeout {
                        what: "a message to the agent",
                        after: wait,
                    }),
                };
                if let Err(e) = sent {
                    let _ = inbox.send(Inbound { conn_id, msg: Err(e) }).await;
                    return;
                }
                if last {
                    return;
                }
            }
            // `recv` is cancellation-safe; `send` (above) is never raced.
            r = conn.recv() => {
                let end = r.is_err();
                if inbox.send(Inbound { conn_id, msg: r }).await.is_err() || end {
                    return;
                }
            }
        }
    }
}

/// What an agent last reported about its session, replayed to the core
/// when its session becomes the capture target.
#[derive(Default)]
struct Cached {
    foreground: Option<SourceEvent>,
    browser: Option<SourceEvent>,
    session: Option<SourceEvent>,
    permission: Option<SourceEvent>,
}

impl Cached {
    /// Whether the session is in use by what its agent last said: `None`
    /// before it has said anything.
    fn in_use(&self) -> Option<bool> {
        match self.session {
            Some(SourceEvent::Session {
                idle_secs,
                locked,
                display_asleep,
            }) => Some(idle_secs < IN_USE_IDLE_SECS && !locked && !display_asleep),
            _ => None,
        }
    }

    /// The foreground the agent last reported.
    fn context(&self) -> faro_detect::ContextSignals {
        let mut c = faro_detect::ContextSignals::default();
        if let Some(SourceEvent::Foreground { app, title }) = &self.foreground {
            c.app = app.clone();
            c.window_title = title.clone();
        }
        if let Some(SourceEvent::Browser(b)) = &self.browser {
            // An empty context is how the agent says no tab is known.
            c.browser = (*b != faro_proto::body::BrowserContext::default()).then(|| b.clone());
        }
        c
    }

    fn replay(&self) -> Vec<SourceEvent> {
        [
            &self.permission,
            &self.session,
            &self.foreground,
            &self.browser,
        ]
        .into_iter()
        .filter_map(|e| e.as_ref().and_then(clone_state))
        .collect()
    }
}

/// Copies of the state events [`Cached`] holds (never frames).
fn clone_state(e: &SourceEvent) -> Option<SourceEvent> {
    Some(match e {
        SourceEvent::Foreground { app, title } => SourceEvent::Foreground {
            app: app.clone(),
            title: title.clone(),
        },
        SourceEvent::Browser(b) => SourceEvent::Browser(b.clone()),
        SourceEvent::Session {
            idle_secs,
            locked,
            display_asleep,
        } => SourceEvent::Session {
            idle_secs: *idle_secs,
            locked: *locked,
            display_asleep: *display_asleep,
        },
        SourceEvent::Permission {
            screen,
            accessibility,
        } => SourceEvent::Permission {
            screen: *screen,
            accessibility: *accessibility,
        },
        _ => return None,
    })
}

struct Agent {
    conn_id: u64,
    /// Its process, as the kernel gave it.
    pid: Option<u32>,
    tx: mpsc::Sender<ServiceMsg>,
    session: String,
    account: String,
    /// The outstanding `CaptureNow`.
    capture: Option<Request>,
    unsolicited: u32,
    /// Requests that closed before any frames came (window passed, or
    /// withdrawn): the agent may still answer each once, late. Capped, so
    /// this cannot excuse a flood.
    late: u32,
    /// The capture time of the late answer being dropped, so its later
    /// batches are excused too.
    late_ts: Option<u64>,
    ping: Option<(u64, Instant)>,
    goodbye: bool,
    cached: Cached,
    /// The status view last queued to this agent.
    status_sent: Option<MemberStatus>,
    /// Which of its tamper signals are taken, and how many.
    tamper: TamperGate,
    /// Its reach out is being sent: another is ignored until the answer.
    reaching_out: bool,
    /// The host this agent was last sent `Blocked` for, until `Unblocked`.
    blocked: Option<String>,
    /// The host of its latest `Browser`, kept to decide again when the
    /// block list changes. Dropped with the agent; never logged.
    host: Option<String>,
    /// Its build reads `ServiceMsg::BlockWords` ([`knows_block_words`]).
    knows_words: bool,
    /// The member's words it was last sent on this connection; `None` for
    /// none, which is where every connection starts. Never logged.
    words: Option<BlockWords>,
    /// How many screen-cast token changes this connection may still have
    /// written.
    token_writes: u32,
    /// The desktop whose token it has. Kept here because the launcher
    /// forgets an agent before its last message is read.
    desktop: Option<Desktop>,
}

/// Whether an agent that says it is `agent_version` reads
/// `ServiceMsg::BlockWords`, which agents have since 0.8.0. An older one
/// can't decode it and would drop the connection, so it is never sent one
/// (it draws the plain block screen, as before). The service and the agent
/// come in one package, so the two differ only while an update is going on.
/// A version that isn't a release number is a development build: current.
fn knows_block_words(agent_version: &str) -> bool {
    let mut parts = agent_version.split('.');
    let number = |p: Option<&str>| p.and_then(|p| p.parse::<u32>().ok());
    match (number(parts.next()), number(parts.next())) {
        (Some(major), Some(minor)) => (major, minor) >= (0, 8),
        _ => true,
    }
}

/// `words` as the message that sets them, or that clears them (`None`).
/// Words that the agent would refuse are sent as none: they came out of a
/// verified block screen, so this is not expected.
fn block_words_msg(words: Option<&BlockWords>) -> ServiceMsg {
    let none = || ServiceMsg::BlockWords {
        passage: String::new(),
        reference: String::new(),
        source: String::new(),
        art: faro_proto::screen::ART_NONE.to_owned(),
    };
    match words {
        Some(w)
            if faro_proto::screen::validate_words(&w.passage, &w.reference, &w.source, &w.art)
                .is_ok() =>
        {
            ServiceMsg::BlockWords {
                passage: w.passage.clone(),
                reference: w.reference.clone(),
                source: w.source.clone(),
                art: w.art.clone(),
            }
        }
        Some(_) => {
            tracing::warn!("the block screen's words are not ones an agent takes; sending none");
            none()
        }
        None => none(),
    }
}

/// The instance's answer to a connection's reach out.
struct ReachOutDone {
    conn_id: u64,
    outcome: WireReachOutOutcome,
}

/// An outstanding `CaptureNow`.
#[derive(Debug, Clone, Copy)]
struct Request {
    /// Asked of a session in use that is not the capture target: its frames
    /// are forwarded as [`SourceEvent::SessionFrames`].
    peer: bool,
    /// When it was sent; the answer window runs from here.
    sent: Instant,
    /// The same moment on the clock agents stamp captures with.
    sent_mono_ms: u64,
    /// The capture time of the first answering batch (later batches of the
    /// same capture share it).
    first: Option<u64>,
    /// `Frames` messages and frames taken for it so far.
    batches: usize,
    frames: usize,
}

impl Request {
    fn new(sent_mono_ms: u64) -> Self {
        Request {
            peer: false,
            sent: Instant::now(),
            sent_mono_ms,
            first: None,
            batches: 0,
            frames: 0,
        }
    }

    fn unanswered(&self) -> bool {
        self.first.is_none()
    }

    fn for_peer(sent_mono_ms: u64) -> Self {
        Request {
            peer: true,
            ..Request::new(sent_mono_ms)
        }
    }
}

/// Windows: the connection must come from the session it names, and, where
/// the service launches the agents, from the very process it launched there.
/// The account check alone admits any process the user runs (their own
/// `faro-agent.exe` copy that passes Authenticode is not enough: only the
/// service-spawned process has the protected descriptor).
#[cfg(windows)]
fn windows_peer_ok(
    peer: Option<&PeerInfo>,
    session: &str,
    check_session: bool,
) -> Result<(), &'static str> {
    let peer = peer.ok_or("no peer credentials")?;
    let claimed = faro_platform_windows::service::parse_session_id(&faro_platform::SessionId(
        session.to_owned(),
    ));
    if check_session {
        let claimed = claimed.ok_or("not a Windows session id")?;
        if peer.windows_session_id != Some(claimed) {
            return Err("the connection is from a different Windows session than it names");
        }
    }
    if !claimed.is_none_or(|c| crate::win::agent_pid_allowed(c, peer.pid)) {
        return Err("the connecting process is not the agent the service launched in this session");
    }
    Ok(())
}

/// An agent that closed its connection; whether that was expected is
/// decided once the service has seen whether its session ended.
struct Departure {
    account: String,
    reason: String,
    goodbye: bool,
    /// The service stopped it itself, to start another
    /// ([`stopped_by_the_service`]).
    replaced: bool,
    deadline: Instant,
}

/// Whether the service stopped the agent `pid` of `session` itself, because
/// the session had become another one (Linux, `source::linux_agents`).
/// Elsewhere it never does that.
fn stopped_by_the_service(session: &str, pid: Option<u32>) -> bool {
    #[cfg(target_os = "linux")]
    return crate::linux::take_replaced(session, pid);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (session, pid);
        false
    }
}

enum Handled {
    Forward(SourceEvent),
    Nothing,
    Violation(String),
    /// The agent asked to reach out.
    ReachOut,
    /// The agent's screen-cast restore token changed.
    ScreenCastToken(Option<String>),
}

/// The running source. See the module docs.
struct Run {
    cfg: IpcFrameSource,
    policy: Result<PeerPolicy, String>,
    events: mpsc::Sender<SourceEvent>,
    arrivals_tx: mpsc::Sender<Arrival>,
    inbox_tx: mpsc::Sender<Inbound>,
    sessions: Vec<SessionEntry>,
    /// Since when the list can't be read, and whether allies were told.
    sessions_lost: Option<(Instant, bool)>,
    snapshot: SessionSnapshot,
    listeners: BTreeMap<Option<AccountId>, Listener>,
    /// Consecutive `AddrInUse` failures binding each account pipe: someone
    /// else holds the name.
    bind_squatted: BTreeMap<Option<AccountId>, u32>,
    agents: BTreeMap<String, Agent>,
    departed: BTreeMap<String, Departure>,
    /// The last `Sessions` sent to the core.
    reported: Option<Vec<SessionStatus>>,
    /// The last `CaptureTarget` sent to the core.
    target: Option<CaptureTarget>,
    next_conn: u64,
    nonce: u64,
    /// The service's status reports, made into each agent's view.
    status: watch::Receiver<Option<Arc<StatusReport>>>,
    /// The feed's sender is still there (a closed feed is not polled).
    status_open: bool,
    /// Sends a reach out ([`SourceIo::reach_out`]).
    reach_out: Option<ReachOut>,
    /// Where the reach-out tasks bring the instance's answers.
    reach_done_tx: mpsc::Sender<ReachOutDone>,
    /// Decides the block screen ([`SourceIo::block_screen`]).
    block_screen: Option<Arc<dyn BlockScreenHost>>,
}

/// The core is gone: stop.
struct Closed;

type Step = Result<(), Closed>;

impl Run {
    async fn emit(&self, ev: SourceEvent) -> Step {
        self.events.send(ev).await.map_err(|_| Closed)
    }

    /// Re-read the session list; on failure keep the last good one.
    fn refresh_sessions(&mut self) {
        if let Some(mut list) = (self.cfg.sessions)() {
            list.sort_by(|a, b| a.id.cmp(&b.id));
            list.dedup_by(|a, b| a.id == b.id);
            // The main screen first: several sessions can be at a screen at
            // once on Linux (one per seat), and here and in the core the
            // first of them counts.
            list.sort_by_key(|s| s.place);
            for s in &mut list {
                s.account = account_label(&s.account);
            }
            *self.snapshot.lock().unwrap_or_else(PoisonError::into_inner) = list.clone();
            self.sessions = list;
            self.sessions_lost = None;
        } else {
            self.sessions_lost.get_or_insert((Instant::now(), false));
        }
    }

    /// Tell allies, once, when the list has been unknown for so long that a
    /// login may have gone unseen: nobody can say whose, or whether there
    /// was one.
    async fn report_lost_sessions(&mut self) -> Step {
        let (Some(limit), Some((since, told))) =
            (self.cfg.sessions_lost_after, &mut self.sessions_lost)
        else {
            return Ok(());
        };
        if *told || since.elapsed() < limit {
            return Ok(());
        }
        *told = true;
        tracing::error!(
            unknown_for_ms = since.elapsed().as_millis() as u64,
            "the login sessions cannot be listed; a new login would not be noticed"
        );
        self.emit(SourceEvent::Tamper {
            signal: faro_proto::body::TamperSignal::UnmonitoredUserSession {
                user: "unknown".to_owned(),
            },
            account: None,
            session: None,
        })
        .await
    }

    fn listed(&self, session: &str) -> Option<&SessionEntry> {
        self.sessions.iter().find(|s| s.id == session)
    }

    fn bind(
        &self,
        path: &Path,
        owner: Option<AccountId>,
        admit: Admit,
    ) -> faro_ipc::Result<IpcServer> {
        ensure_socket_dir(path)?;
        let options = bind_options(owner);
        IpcServer::bind_with(
            path,
            options,
            verifier(admit, self.cfg.allowed_uids.clone(), self.policy.clone()),
        )
    }

    /// Bind sockets for accounts that gained a session, close those whose
    /// sessions all ended.
    fn sync_listeners(&mut self) {
        let wanted: BTreeSet<Option<AccountId>> = if self.cfg.per_account_sockets {
            self.sessions
                .iter()
                .map(|s| s.uid)
                .chain(self.cfg.allowed_uids.iter().copied())
                .map(Some)
                .collect()
        } else {
            [None].into()
        };
        self.listeners.retain(|k, _| wanted.contains(k));
        for key in wanted {
            if self.listeners.contains_key(&key) {
                continue;
            }
            let bound = match key {
                Some(uid) => {
                    let path = faro_ipc::session_socket_path(&self.cfg.socket_path, uid);
                    self.bind(&path, Some(uid), Admit::Account(uid))
                }
                None => self.bind(
                    &self.cfg.socket_path,
                    None,
                    Admit::AnySession(self.snapshot.clone()),
                ),
            };
            match bound {
                Ok(server) => {
                    self.bind_squatted.remove(&key);
                    tracing::info!(path = %server.path().display(), uid = ?key, "listening for session agents");
                    let task = tokio::spawn(listen(server, self.arrivals_tx.clone()));
                    self.listeners.insert(key, Listener(task));
                }
                Err(IpcError::AddrInUse(path)) => self.pipe_squatted(key, &path),
                Err(e) => {
                    tracing::warn!(error = %e, uid = ?key, "cannot bind agent socket; will retry")
                }
            }
        }
    }

    /// Binding an account pipe keeps failing because the name is taken
    /// (`ERROR_ACCESS_DENIED` / `ERROR_PIPE_BUSY` on creation). Nothing
    /// legitimate holds the name, so after a few tries this is someone
    /// squatting it to keep the real agent out: log it and raise the
    /// no-agent tamper path now instead of after the usual silent period.
    fn pipe_squatted(&mut self, key: Option<AccountId>, path: &Path) {
        const SQUAT_AFTER: u32 = 3;
        let n = self.bind_squatted.entry(key).or_insert(0);
        *n += 1;
        let n = *n;
        if n < SQUAT_AFTER {
            tracing::warn!(path = %path.display(), uid = ?key, attempt = n, "agent pipe name is in use; will retry");
            return;
        }
        let account = self
            .sessions
            .iter()
            .find(|s| Some(s.uid) == key)
            .map(|s| s.account.clone());
        if n == SQUAT_AFTER {
            tracing::error!(path = %path.display(), uid = ?key, account = ?account, attempts = n, "the agent pipe name is held by another process: possible squatting to keep the agent out; raising tamper");
            let user = account.clone().unwrap_or_else(|| "unknown".to_owned());
            let _ = self.events.try_send(SourceEvent::Tamper {
                signal: faro_proto::body::TamperSignal::UnmonitoredUserSession { user },
                account,
                session: None,
            });
        }
    }

    fn statuses(&self) -> Vec<SessionStatus> {
        self.sessions
            .iter()
            .map(|s| SessionStatus {
                id: s.id.clone(),
                account: s.account.clone(),
                active: s.active,
                agent: self.agents.contains_key(&s.id) && !s.obscured,
                kind: s.kind.clone(),
            })
            .collect()
    }

    async fn report_sessions(&mut self) -> Step {
        #[cfg(windows)]
        crate::win::set_connected_agents(
            self.agents
                .keys()
                .filter_map(|id| id.strip_prefix("wts:")?.parse().ok())
                .collect(),
        );
        let now = self.statuses();
        if self.reported.as_ref() == Some(&now) {
            return Ok(());
        }
        self.reported = Some(now.clone());
        self.emit(SourceEvent::Sessions(now)).await
    }

    /// Point captures at the active session's agent. While the current
    /// target's departure is still being classified, keep it: the core
    /// hears the departure first, then the change.
    async fn sync_target(&mut self) -> Step {
        let in_use_state = |id: &str| self.agents.get(id).and_then(|a| a.cached.in_use());
        let at_screen = self
            .sessions
            .iter()
            .find(|s| s.active && self.agents.contains_key(&s.id));
        // The session at the screen, unless it has said it is not in use
        // while another session has said it is, and can be.
        let busy_elsewhere = self.sessions.iter().find(|s| {
            Some(&s.id) != at_screen.map(|a| &a.id)
                && s.may_be_in_use()
                && self.agents.contains_key(&s.id)
                && in_use_state(&s.id) == Some(true)
        });
        let desired = match (at_screen, busy_elsewhere) {
            (Some(a), Some(b)) if in_use_state(&a.id) == Some(false) => Some(b),
            (Some(a), _) => Some(a),
            // Nobody is at the screen (the login window, which isn't
            // listed): a session in use over the network is captured. A
            // session at the screen that has no agent is not made up for by
            // another: that is tamper, and nothing is captured.
            (None, Some(b)) if !self.sessions.iter().any(|s| s.active) => Some(b),
            (None, _) => None,
        }
        .map(|s| CaptureTarget {
            session: s.id.clone(),
            account: s.account.clone(),
        });
        if desired == self.target {
            return Ok(());
        }
        if desired.is_none()
            && self
                .target
                .as_ref()
                .is_some_and(|t| self.departed.contains_key(&t.session))
        {
            return Ok(());
        }
        tracing::info!(from = ?self.target.as_ref().map(|t| &t.account), to = ?desired.as_ref().map(|t| &t.account), "capture target changed");
        self.target = desired.clone();
        // An answer to a capture sent to the old target no longer counts
        // (and arrives late, which is not the agent's fault).
        for a in self.agents.values_mut() {
            if a.capture.take().is_some_and(|r| r.unanswered()) {
                a.late = (a.late + 1).min(MAX_LATE);
            }
        }
        self.emit(SourceEvent::CaptureTarget(desired.clone()))
            .await?;
        if let Some(t) = desired {
            let replay = self
                .agents
                .get(&t.session)
                .map(|a| a.cached.replay())
                .unwrap_or_default();
            for ev in replay {
                self.emit(ev).await?;
            }
        }
        Ok(())
    }

    fn is_target(&self, session: &str) -> bool {
        self.target.as_ref().is_some_and(|t| t.session == session)
    }

    /// Classify a pending departure: `Some(expected)` once it is decided
    /// (the session ended, the grace period passed, or `force`).
    fn decide(&self, session: &str, d: &Departure, force: bool) -> Option<(bool, String)> {
        if self.listed(session).is_none() {
            return Some((true, format!("{}; the agent's session ended", d.reason)));
        }
        if d.replaced {
            return Some((true, "the service replaced the agent".to_owned()));
        }
        if force || Instant::now() >= d.deadline {
            let reason = if d.goodbye {
                "the agent said goodbye but its session is still active".to_owned()
            } else {
                d.reason.clone()
            };
            return Some((false, reason));
        }
        None
    }

    async fn resolve_departures(&mut self, force_session: Option<&str>) -> Step {
        let ids: Vec<String> = self.departed.keys().cloned().collect();
        for id in ids {
            let force = force_session == Some(id.as_str());
            let Some(d) = self.departed.get(&id) else {
                continue;
            };
            if let Some((expected, reason)) = self.decide(&id, d, force) {
                let d = self.departed.remove(&id).expect("present");
                // The core stops capturing from a session whose agent is
                // reported gone. Forget the target here too, so that an
                // agent reconnecting in the same session (a restart) is
                // announced as the target again. Otherwise the target
                // looks unchanged, nothing is announced, and captures stop
                // without a word.
                let was_target = self.target.as_ref().is_some_and(|t| t.session == id);
                self.emit(SourceEvent::AgentDisconnected {
                    session: id,
                    account: d.account,
                    reason,
                    expected,
                })
                .await?;
                if was_target {
                    self.target = None;
                    self.emit(SourceEvent::CaptureTarget(None)).await?;
                }
            }
        }
        Ok(())
    }

    /// The agent's connection ended: it closed, or a write failed because
    /// it went away. Whether that was expected is decided by its session,
    /// now or within the grace period.
    async fn agent_left(&mut self, session: &str, reason: String) -> Step {
        let Some(a) = self.agents.remove(session) else {
            return Ok(());
        };
        let replaced = stopped_by_the_service(session, a.pid);
        tracing::info!(%reason, account = %a.account, goodbye = a.goodbye, replaced, "agent left");
        self.departed.insert(
            session.to_owned(),
            Departure {
                account: a.account,
                reason,
                goodbye: a.goodbye,
                replaced,
                deadline: Instant::now() + self.cfg.session_end_grace,
            },
        );
        self.resolve_departures(None).await?;
        self.report_sessions().await?;
        self.sync_target().await
    }

    /// Drop an agent after misbehaviour the service observed itself (ping
    /// timeout, protocol violation): always unexpected.
    async fn drop_agent(&mut self, session: &str, why: ShutdownReason, reason: String) -> Step {
        let Some(a) = self.agents.remove(session) else {
            return Ok(());
        };
        tracing::warn!(%reason, account = %a.account, "agent connection dropped");
        let _ = a.tx.try_send(ServiceMsg::Shutdown { reason: why });
        self.emit(SourceEvent::AgentDisconnected {
            session: session.to_owned(),
            account: a.account,
            reason,
            expected: false,
        })
        .await?;
        self.report_sessions().await?;
        self.sync_target().await
    }

    /// Queue `session`'s status view to its agent if it changed since the
    /// last one (`ServiceMsg::Status`, for the status menu). The view is
    /// [`MemberStatus::for_session`]: that session's own state and the
    /// computer's, nothing about other accounts. Best effort: a full queue
    /// skips it (the next change brings it up to date) rather than counting
    /// against the agent, since the service, not the agent, chose to send.
    fn offer_status(&mut self, session: &str) {
        let Some(report) = self.status.borrow().clone() else {
            return;
        };
        let Some(a) = self.agents.get_mut(session) else {
            return;
        };
        let view = MemberStatus::for_session(&report, session);
        if a.status_sent.as_ref() == Some(&view) {
            return;
        }
        if a.tx.try_send(ServiceMsg::Status(view.clone())).is_ok() {
            a.status_sent = Some(view);
        }
    }

    fn offer_status_to_all(&mut self) {
        let sessions: Vec<String> = self.agents.keys().cloned().collect();
        for s in sessions {
            self.offer_status(&s);
        }
    }

    /// Queue a message to an agent; a full or closed queue means the agent
    /// is gone or stuck.
    async fn send_to(&mut self, session: &str, msg: ServiceMsg) -> Step {
        let Some(a) = self.agents.get(session) else {
            return Ok(());
        };
        match a.tx.try_send(msg) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.agent_left(session, "agent connection closed".into())
                    .await
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.drop_agent(
                    session,
                    ShutdownReason::ProtocolViolation,
                    "agent stopped reading its connection".into(),
                )
                .await
            }
        }
    }

    async fn on_arrival(&mut self, mut arrival: Arrival) -> Step {
        let peer_uid = arrival.conn.peer().and_then(peer_account);
        let hello = arrival.hello;
        if self.listed(&hello.session).is_none() {
            // Perhaps a login the last recheck has not seen yet.
            self.refresh_sessions();
        }
        let owner_ok = match (self.listed(&hello.session), peer_uid) {
            (Some(s), Some(uid)) => s.uid == uid || self.cfg.allowed_uids.contains(&uid),
            _ => false,
        };
        if !owner_ok {
            refused!(session = ?hello.session, uid = ?peer_uid.map(|a| a.to_string()), "refusing an agent for a session that is not listed or not its own");
            return Ok(());
        }
        #[cfg(windows)]
        if let Err(why) = windows_peer_ok(
            arrival.conn.peer(),
            &hello.session,
            self.cfg.check_windows_session,
        ) {
            refused!(session = ?hello.session, why, "refusing an agent connection");
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if matches!(self.policy, Ok(PeerPolicy::Spawned))
            && !crate::linux::session_pid_allowed(
                &hello.session,
                arrival.conn.peer().and_then(|p| p.pid),
            )
        {
            refused!(session = ?hello.session, "refusing an agent connection: not the agent the service started in this session");
            return Ok(());
        }
        if self.agents.contains_key(&hello.session) {
            // The session's agent is connected and healthy (a hung one is
            // dropped by the ping check). A second connection is either an
            // impostor or a relaunched agent racing the old one's close;
            // closing before `Welcome` makes a real agent retry shortly.
            refused!(session = ?hello.session, uid = ?peer_uid.map(|a| a.to_string()), "refusing a second agent connection for a session whose agent is connected");
            return Ok(());
        }
        if let Err(e) = welcome_agent(&mut arrival.conn).await {
            tracing::warn!(error = %e, "agent handshake failed");
            return Ok(());
        }
        // Report the previous agent's departure before the new arrival: a
        // reconnect within the grace period is a restart.
        if self.departed.contains_key(&hello.session) {
            self.resolve_departures(Some(&hello.session)).await?;
        }
        let account = self
            .listed(&hello.session)
            .map(|s| s.account.clone())
            .unwrap_or_default();
        self.next_conn += 1;
        let conn_id = self.next_conn;
        let pid = arrival.conn.peer().and_then(|p| p.pid);
        let (tx, rx) = mpsc::channel(AGENT_QUEUE);
        tokio::spawn(serve_agent(
            arrival.conn,
            conn_id,
            rx,
            self.inbox_tx.clone(),
        ));
        tracing::info!(pid = hello.pid, uid = ?peer_uid.map(|a| a.to_string()), account = ?account, version = ?hello.agent_version, "agent connected");
        self.agents.insert(
            hello.session.clone(),
            Agent {
                conn_id,
                pid,
                tx,
                session: hello.session.clone(),
                account: account.clone(),
                capture: None,
                unsolicited: 0,
                late: 0,
                late_ts: None,
                ping: None,
                goodbye: false,
                cached: Cached::default(),
                status_sent: None,
                tamper: TamperGate::new(Instant::now()),
                reaching_out: false,
                blocked: None,
                host: None,
                knows_words: knows_block_words(&hello.agent_version),
                words: None,
                token_writes: WRITES_PER_CONNECTION,
                desktop: (self.cfg.desktop_of)(&hello.session),
            },
        );
        self.offer_token(&hello.session);
        self.offer_status(&hello.session);
        self.emit(SourceEvent::AgentConnected {
            session: hello.session,
            account,
            agent_version: hello.agent_version,
        })
        .await?;
        self.report_sessions().await?;
        self.sync_target().await
    }

    /// The account whose screen-cast token `session`'s agent may read and
    /// replace: the one the session list gives the session, as the
    /// directory name the store uses.
    fn token_account(&self, session: &str) -> Option<String> {
        self.listed(session).map(|s| s.uid.to_string())
    }

    /// Send `session`'s new agent the restore token kept for its account on
    /// its desktop (`None` when there is none), so it knows whether to restore or to
    /// ask. Only a source with a token store does (Linux).
    fn offer_token(&mut self, session: &str) {
        let Some(store) = self.cfg.screen_cast.clone() else {
            return;
        };
        let Some(account) = self.token_account(session) else {
            return;
        };
        let Some(a) = self.agents.get(session) else {
            return;
        };
        let token = a.desktop.and_then(|d| store.load(&account, d));
        tracing::debug!(
            session,
            held = token.is_some(),
            "sending the agent its account's screen-cast token"
        );
        // The queue is new and empty; a failure means the agent left.
        let _ = a.tx.try_send(ServiceMsg::ScreenCastToken { token });
    }

    /// `session`'s agent got a new restore token from the desktop, or lost
    /// the one it had (`None`): keep it for the account.
    fn keep_token(&mut self, session: &str, token: Option<String>) {
        let Some(store) = self.cfg.screen_cast.clone() else {
            tracing::debug!(
                session,
                "ignoring a screen-cast token: this service keeps none"
            );
            return;
        };
        let Some(account) = self.token_account(session) else {
            return;
        };
        let Some(a) = self.agents.get_mut(session) else {
            return;
        };
        let Some(desktop) = a.desktop else {
            tracing::debug!(
                session,
                "a screen-cast token from a session without a portal"
            );
            return;
        };
        if a.token_writes == 0 {
            tracing::debug!(session, "screen-cast token change over the limit; dropped");
            return;
        }
        a.token_writes -= 1;
        if a.token_writes == 0 {
            tracing::warn!(
                session,
                limit = WRITES_PER_CONNECTION,
                "agent changed its screen-cast token more often than allowed; ignoring the rest"
            );
        }
        store.save(&account, desktop, token.as_deref());
    }

    fn session_of(&self, conn_id: u64) -> Option<String> {
        self.agents
            .values()
            .find(|a| a.conn_id == conn_id)
            .map(|a| a.session.clone())
    }

    async fn on_inbound(&mut self, inbound: Inbound) -> Step {
        let Some(session) = self.session_of(inbound.conn_id) else {
            // From a connection already dropped; frames zeroize here.
            return Ok(());
        };
        let msg = match inbound.msg {
            Ok(m) => m,
            Err(e) => {
                let reason = match e {
                    IpcError::Closed => "agent closed the connection".to_owned(),
                    other => other.to_string(),
                };
                return self.agent_left(&session, reason).await;
            }
        };
        let target = self.is_target(&session);
        let window = self.cfg.capture_window;
        let is_session_state = matches!(msg, AgentMsg::Session { .. });
        let Some(a) = self.agents.get_mut(&session) else {
            return Ok(());
        };
        // The block screen's own messages, and the front tab's host.
        let tab = match &msg {
            AgentMsg::BlockScreenShown | AgentMsg::BlockScreenWentBack => {
                // Only an agent that was told to draw it can have drawn it.
                if a.blocked.is_some() {
                    if let Some(h) = &self.block_screen {
                        if matches!(msg, AgentMsg::BlockScreenShown) {
                            h.shown();
                        } else {
                            h.went_back();
                        }
                    }
                }
                return Ok(());
            }
            AgentMsg::Browser(b) => Some(block_host(b)),
            _ => None,
        };
        let handled = handle_msg(a, msg, window, target);
        if let Some(host) = &tab {
            if let Some(a) = self.agents.get_mut(&session) {
                a.host = host.clone();
            }
        }
        let step = match handled {
            Handled::Forward(ev) => {
                let ev = match self.agents.get(&session) {
                    Some(a) if !target => peer_event(a, ev),
                    _ => Some(ev),
                };
                match ev {
                    Some(ev) => self.emit(ev).await,
                    None => Ok(()),
                }
            }
            Handled::Nothing => Ok(()),
            Handled::Violation(why) => {
                self.drop_agent(&session, ShutdownReason::ProtocolViolation, why)
                    .await
            }
            Handled::ReachOut => self.start_reach_out(&session).await,
            Handled::ScreenCastToken(token) => {
                self.keep_token(&session, token);
                Ok(())
            }
        };
        step?;
        if tab.is_some() {
            self.sync_block(&session).await?;
        }
        if is_session_state {
            // Whether the session is in use may have changed.
            self.sync_target().await?;
        }
        Ok(())
    }

    /// Tell `session`'s agent whether its front tab is on a blocked host,
    /// when that has changed: `Blocked` for a blocked one, `Unblocked` when
    /// it no longer is. Nothing is sent for an allowed host that was
    /// allowed before.
    ///
    /// Before that, the words and art the member chose for their block
    /// screen (BLOCKING.md §9.1), when they differ from what this agent was
    /// last sent: `BlockWords`, so the screen that `Blocked` raises has
    /// them. An agent starts each connection with none, so one whose member
    /// chose none is sent nothing. This runs on every front-tab report and,
    /// through [`Self::resync_blocks`], on every deadline tick, so words
    /// that change reach a screen that is already up.
    async fn sync_block(&mut self, session: &str) -> Step {
        let Some(hook) = self.block_screen.clone() else {
            return Ok(());
        };
        let Some(a) = self.agents.get_mut(session) else {
            return Ok(());
        };
        let words = hook.words();
        let words_msg = (a.knows_words && a.words != words).then(|| {
            let msg = block_words_msg(words.as_ref());
            a.words = words;
            msg
        });
        let decision = a
            .host
            .as_deref()
            .and_then(|h| hook.decide(h).map(|c| (h.to_owned(), c)));
        let msg = match (decision, a.blocked.as_deref()) {
            (Some((host, category)), now) if now != Some(host.as_str()) => {
                a.blocked = Some(host.clone());
                Some(ServiceMsg::Blocked { host, category })
            }
            (None, Some(_)) => {
                a.blocked = None;
                Some(ServiceMsg::Unblocked)
            }
            _ => None,
        };
        if let Some(words) = words_msg {
            // If this ends the connection, the agent is gone and the next
            // send finds nobody.
            self.send_to(session, words).await?;
        }
        match msg {
            Some(msg) => self.send_to(session, msg).await,
            None => Ok(()),
        }
    }

    /// Decide again for every agent: the block list or the bundle may have
    /// changed under a tab that stays open.
    async fn resync_blocks(&mut self) -> Step {
        if self.block_screen.is_none() {
            return Ok(());
        }
        let sessions: Vec<String> = self.agents.keys().cloned().collect();
        for s in sessions {
            self.sync_block(&s).await?;
        }
        Ok(())
    }

    /// `session`'s agent asked to reach out: send it once, on a task of its
    /// own so nothing here waits for the instance, and answer that
    /// connection when the instance has ([`Run::on_reach_out_done`]).
    async fn start_reach_out(&mut self, session: &str) -> Step {
        let Some(a) = self.agents.get_mut(session) else {
            return Ok(());
        };
        if a.reaching_out {
            tracing::info!(account = %a.account, "this agent's reach out is still being sent; ignoring another");
            return Ok(());
        }
        let Some(send) = self.reach_out.clone() else {
            tracing::warn!(account = %a.account, "this service can't send a reach out; answering unreachable");
            return self
                .send_to(
                    session,
                    ServiceMsg::ReachOutResult(WireReachOutOutcome::Unreachable),
                )
                .await;
        };
        a.reaching_out = true;
        tracing::info!(account = %a.account, "reaching out to the member's allies");
        let conn_id = a.conn_id;
        let done = self.reach_done_tx.clone();
        tokio::spawn(async move {
            let outcome = send().await;
            let _ = done.send(ReachOutDone { conn_id, outcome }).await;
        });
        Ok(())
    }

    /// The instance answered a reach out: tell the connection that asked,
    /// if it is still there.
    async fn on_reach_out_done(&mut self, d: ReachOutDone) -> Step {
        let Some(session) = self.session_of(d.conn_id) else {
            tracing::warn!(outcome = ?d.outcome, "the agent that reached out left before the answer came; it isn't told");
            return Ok(());
        };
        if let Some(a) = self.agents.get_mut(&session) {
            a.reaching_out = false;
            tracing::info!(account = %a.account, outcome = ?d.outcome, "reach out answered");
        }
        self.send_to(&session, ServiceMsg::ReachOutResult(d.outcome))
            .await
    }

    async fn on_command(&mut self, cmd: SourceCommand) -> Step {
        match cmd {
            SourceCommand::Shutdown => Ok(()),
            SourceCommand::LockBelieved { session, believed } => {
                if !cfg!(target_os = "linux") {
                    return Ok(());
                }
                self.send_to(&session, ServiceMsg::LockBelieved { believed })
                    .await
            }
            SourceCommand::CaptureNow(reason) => {
                let session = self
                    .target
                    .as_ref()
                    .map(|t| t.session.clone())
                    .filter(|s| self.agents.contains_key(s));
                let Some(session) = session else {
                    return self
                        .emit(SourceEvent::CaptureFailed {
                            reason: "no agent connected for the session at the screen".into(),
                        })
                        .await;
                };
                let sent_mono_ms = self.cfg.clock.mono_ms();
                if let Some(a) = self.agents.get_mut(&session) {
                    a.capture = Some(Request::new(sent_mono_ms));
                }
                self.send_to(&session, ServiceMsg::CaptureNow { reason })
                    .await?;
                // Every other session in use, with the same reason.
                let peers: Vec<String> = self
                    .agents
                    .iter()
                    .filter(|(id, a)| {
                        // Not while its last request is still waiting.
                        **id != session
                            && a.capture.is_none_or(|r| r.first.is_some())
                            && a.cached.in_use() == Some(true)
                            && self.listed(id).is_some_and(SessionEntry::may_be_in_use)
                    })
                    .map(|(id, _)| id.clone())
                    .collect();
                for peer in peers {
                    if let Some(a) = self.agents.get_mut(&peer) {
                        a.capture = Some(Request::for_peer(sent_mono_ms));
                    }
                    self.send_to(&peer, ServiceMsg::CaptureNow { reason })
                        .await?;
                }
                Ok(())
            }
            SourceCommand::ShowNotice {
                session,
                title,
                body,
            } => {
                let to: Vec<String> = match session {
                    Some(s) => vec![s],
                    None => self.agents.keys().cloned().collect(),
                };
                for s in to {
                    self.send_to(
                        &s,
                        ServiceMsg::ShowNotice {
                            title: title.clone(),
                            body: body.clone(),
                        },
                    )
                    .await?;
                }
                Ok(())
            }
        }
    }

    /// Enforce the pong and capture-answer deadlines. Runs every
    /// [`DEADLINE_CHECK`] (or sooner), not only when the next ping is due,
    /// so an agent has the ping timeout to answer, not the ping interval.
    async fn on_deadlines(&mut self) -> Step {
        let sessions: Vec<String> = self.agents.keys().cloned().collect();
        for session in sessions {
            let timeout = self.cfg.ping_timeout;
            let window = self.cfg.capture_window;
            let Some(a) = self.agents.get_mut(&session) else {
                continue;
            };
            if a.ping.is_some_and(|(_, sent)| sent.elapsed() > timeout) {
                self.drop_agent(
                    &session,
                    ShutdownReason::ProtocolViolation,
                    "agent stopped answering pings".into(),
                )
                .await?;
                continue;
            }
            let mut unanswered = false;
            if let Some(r) = a.capture {
                if r.sent.elapsed() > window {
                    // The answer window closed. Only a request that got no
                    // frames at all is a failure; an answered one just
                    // stops accepting continuation batches.
                    a.capture = None;
                    unanswered = r.unanswered();
                    if unanswered {
                        a.late = (a.late + 1).min(MAX_LATE);
                    }
                }
            }
            if unanswered && self.is_target(&session) {
                self.emit(SourceEvent::CaptureFailed {
                    reason: "agent did not answer the capture request".into(),
                })
                .await?;
            }
        }
        self.resync_blocks().await
    }

    async fn on_ping(&mut self) -> Step {
        self.on_deadlines().await?;
        let sessions: Vec<String> = self.agents.keys().cloned().collect();
        for session in sessions {
            let Some(a) = self.agents.get_mut(&session) else {
                continue;
            };
            if a.ping.is_some() {
                continue;
            }
            self.nonce = self.nonce.wrapping_add(1);
            let nonce = self.nonce;
            a.ping = Some((nonce, Instant::now()));
            self.send_to(&session, ServiceMsg::Ping { nonce }).await?;
        }
        Ok(())
    }

    async fn on_recheck(&mut self) -> Step {
        self.refresh_sessions();
        self.report_lost_sessions().await?;
        self.sync_listeners();
        // An agent still connected after its session ended (a process
        // lingering past logout) is told so; leaving then is expected.
        let ended: Vec<String> = self
            .agents
            .keys()
            .filter(|id| self.listed(id).is_none())
            .cloned()
            .collect();
        for session in ended {
            if let Some(a) = self.agents.remove(&session) {
                let _ = a.tx.try_send(ServiceMsg::Shutdown {
                    reason: ShutdownReason::SessionEnded,
                });
                self.emit(SourceEvent::AgentDisconnected {
                    session,
                    account: a.account,
                    reason: "the agent's session ended".into(),
                    expected: true,
                })
                .await?;
            }
        }
        self.resolve_departures(None).await?;
        self.report_sessions().await?;
        self.sync_target().await
    }

    async fn shutdown(&mut self) {
        for a in self.agents.values() {
            let _ = a.tx.try_send(ServiceMsg::Shutdown {
                reason: ShutdownReason::ServiceStopping,
            });
        }
        // Let the connection tasks deliver it.
        let tasks: Vec<_> = std::mem::take(&mut self.agents)
            .into_values()
            .map(|a| a.tx)
            .collect();
        let deadline = Instant::now() + Duration::from_secs(1);
        for tx in tasks {
            let left = deadline.saturating_duration_since(Instant::now());
            let _ = tokio::time::timeout(left, tx.closed()).await;
        }
        self.listeners.clear();
        #[cfg(windows)]
        crate::win::set_connected_agents(Default::default());
    }
}

/// Session changes the SCM reported (Windows), so the list is re-read at
/// once rather than at the next recheck. Never ready elsewhere.
#[cfg(windows)]
fn session_change_feed() -> Option<watch::Receiver<u64>> {
    Some(crate::win::session_changes())
}

#[cfg(not(windows))]
fn session_change_feed() -> Option<watch::Receiver<u64>> {
    None
}

async fn session_changed(feed: &mut Option<watch::Receiver<u64>>) {
    if let Some(rx) = feed {
        if rx.changed().await.is_ok() {
            return;
        }
    }
    std::future::pending::<()>().await
}

impl IpcFrameSource {
    async fn run_inner(self, io: SourceIo) {
        let SourceIo {
            mut commands,
            events,
            status,
            reach_out,
            block_screen,
        } = io;
        let policy = self.peer_policy();
        if let Err(why) = &policy {
            // Fail closed and loudly: every agent is refused, and the core
            // raises tamper once a session has had no agent for a while.
            tracing::error!(%why, "no agent can be verified; refusing all agent connections");
        }
        let (arrivals_tx, mut arrivals) = mpsc::channel(8);
        let (inbox_tx, mut inbox) = mpsc::channel(32);
        let (reach_done_tx, mut reach_done) = mpsc::channel(8);
        let mut ping_tick = tokio::time::interval(self.ping_every);
        ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut session_feed = session_change_feed();
        let mut recheck = tokio::time::interval(self.recheck);
        recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut deadlines = tokio::time::interval(
            DEADLINE_CHECK
                .min(self.ping_timeout / 4)
                .min(self.capture_window / 4)
                .max(Duration::from_millis(10)),
        );
        deadlines.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut run = Run {
            cfg: self,
            policy,
            events,
            arrivals_tx,
            inbox_tx,
            sessions: Vec::new(),
            sessions_lost: None,
            snapshot: Arc::default(),
            listeners: BTreeMap::new(),
            bind_squatted: BTreeMap::new(),
            agents: BTreeMap::new(),
            departed: BTreeMap::new(),
            reported: None,
            target: None,
            next_conn: 0,
            nonce: 0,
            status,
            status_open: true,
            reach_out,
            reach_done_tx,
            block_screen,
        };
        run.refresh_sessions();
        run.sync_listeners();
        if run.report_sessions().await.is_err() {
            return;
        }

        loop {
            let step = tokio::select! {
                c = commands.recv() => match c {
                    None | Some(SourceCommand::Shutdown) => break,
                    Some(c) => run.on_command(c).await,
                },
                Some(a) = arrivals.recv() => run.on_arrival(a).await,
                Some(m) = inbox.recv() => run.on_inbound(m).await,
                Some(d) = reach_done.recv() => run.on_reach_out_done(d).await,
                _ = ping_tick.tick() => run.on_ping().await,
                _ = deadlines.tick() => run.on_deadlines().await,
                _ = recheck.tick() => run.on_recheck().await,
                _ = session_changed(&mut session_feed) => run.on_recheck().await,
                r = run.status.changed(), if run.status_open => {
                    match r {
                        Ok(()) => run.offer_status_to_all(),
                        Err(_) => run.status_open = false,
                    }
                    Ok(())
                }
            };
            if step.is_err() {
                break;
            }
        }
        run.shutdown().await;
    }
}

/// The host of the front tab, for the block screen: `http` and `https`
/// only, lowercase. The agent already reduced the URL to `scheme://host/`.
fn block_host(b: &faro_platform::BrowserContext) -> Option<String> {
    let u = url::Url::parse(b.url.as_deref()?).ok()?;
    if !matches!(u.scheme(), "http" | "https") {
        return None;
    }
    u.host_str().map(|h| h.to_ascii_lowercase())
}

fn handle_msg(a: &mut Agent, msg: AgentMsg, window: Duration, target: bool) -> Handled {
    match msg {
        AgentMsg::Hello { .. } => Handled::Violation("second Hello".into()),
        AgentMsg::Frames {
            captured_at_mono_ms,
            frames,
        } => {
            let answers = match a.capture {
                Some(r) if r.sent.elapsed() <= window => match r.first {
                    // A capture taken before the request answers an earlier
                    // one (the agent coalesces requests that arrive while
                    // it captures), never this one.
                    None => captured_at_mono_ms >= r.sent_mono_ms,
                    Some(t) => t == captured_at_mono_ms,
                },
                _ => false,
            };
            if !answers {
                // A late answer: to a request still open but past its window
                // (the deadline check has not closed it yet), to one that
                // closed unanswered, a capture taken before the request, or
                // more batches of such an answer.
                let open_but_late = matches!(a.capture,
                    Some(r) if r.unanswered() && r.sent.elapsed() > window);
                let excused = if open_but_late || a.late_ts == Some(captured_at_mono_ms) {
                    true
                } else if a.late > 0 {
                    a.late -= 1;
                    true
                } else {
                    false
                };
                // `frames` drops here, zeroizing the pixels unread.
                drop(frames);
                if excused {
                    a.late_ts = Some(captured_at_mono_ms);
                    tracing::debug!("late capture answer dropped");
                    return Handled::Nothing;
                }
                a.unsolicited += 1;
                tracing::warn!(count = a.unsolicited, "agent sent frames nobody asked for");
                return if a.unsolicited > MAX_UNSOLICITED {
                    Handled::Violation("repeated unsolicited frames".into())
                } else {
                    Handled::Nothing
                };
            }
            if !target && !a.capture.is_some_and(|r| r.peer) {
                // Asked before its session left the screen.
                drop(frames);
                a.capture = None;
                return Handled::Nothing;
            }
            let Some(r) = a.capture.as_mut() else {
                // `answers` needs an outstanding request.
                return Handled::Nothing;
            };
            if r.unanswered() {
                let lag_ms = captured_at_mono_ms - r.sent_mono_ms;
                if lag_ms > CAPTURE_START_MAX_MS {
                    // Taken well after the moment the schedule picked: a
                    // failed capture. Its other batches are dropped quietly.
                    drop(frames);
                    a.capture = None;
                    a.late_ts = Some(captured_at_mono_ms);
                    tracing::warn!(lag_ms, "capture taken long after the request; refused");
                    return Handled::Forward(SourceEvent::CaptureFailed {
                        reason: format!(
                            "capture taken {} s after the request",
                            lag_ms.div_ceil(1000)
                        ),
                    });
                }
                r.first = Some(captured_at_mono_ms);
            }
            r.batches += 1;
            r.frames = r.frames.saturating_add(frames.len());
            if r.batches > MAX_BATCHES_PER_CAPTURE || r.frames > MAX_FRAMES_PER_CAPTURE {
                // More displays than a capture has: unsolicited frames under
                // an answered capture's time.
                drop(frames);
                a.capture = None;
                a.unsolicited += 1;
                tracing::warn!(
                    count = a.unsolicited,
                    "agent sent more frames than a capture has"
                );
                return if a.unsolicited > MAX_UNSOLICITED {
                    Handled::Violation("repeated unsolicited frames".into())
                } else {
                    Handled::Nothing
                };
            }
            let mut out = Vec::with_capacity(frames.len());
            for wf in frames {
                match wf.into_frame() {
                    Ok(f) => out.push(f),
                    Err(e) => {
                        // `out` drops (zeroized) with the rest.
                        return Handled::Forward(SourceEvent::CaptureFailed {
                            reason: format!("invalid frame from agent: {e}"),
                        });
                    }
                }
            }
            if out.is_empty() {
                return Handled::Forward(SourceEvent::CaptureFailed {
                    reason: "agent returned no frames".into(),
                });
            }
            Handled::Forward(SourceEvent::Frames(out))
        }
        AgentMsg::Foreground { mut app, mut title } => {
            // Any app picks its own title: bound it before it can reach a
            // `flag` body (faro_ipc::limits).
            let cut = app.as_mut().is_some_and(limits::clamp_app)
                | limits::clamp_opt(&mut title, limits::MAX_TITLE_BYTES);
            if cut {
                tracing::debug!("agent foreground text cut to the IPC limits");
            }
            state(
                target,
                &mut a.cached.foreground,
                SourceEvent::Foreground { app, title },
            )
        }
        AgentMsg::Browser(mut b) => {
            if limits::clamp_browser(&mut b) {
                tracing::debug!("agent browser context cut to the IPC limits");
            }
            let reduced = b.url.as_deref().and_then(reduce_url);
            if reduced != b.url {
                tracing::debug!("agent URL reduced again to its scheme and host");
                b.url = reduced;
            }
            state(target, &mut a.cached.browser, SourceEvent::Browser(b))
        }
        AgentMsg::Session {
            idle_secs,
            locked,
            display_asleep,
        } => state(
            target,
            &mut a.cached.session,
            SourceEvent::Session {
                idle_secs,
                locked,
                display_asleep,
            },
        ),
        AgentMsg::SessionChanged(c) => {
            if target {
                Handled::Forward(SourceEvent::SessionChanged(c.into()))
            } else {
                Handled::Nothing
            }
        }
        AgentMsg::Permission {
            screen,
            accessibility,
        } => state(
            target,
            &mut a.cached.permission,
            SourceEvent::Permission {
                screen: screen.into(),
                accessibility,
            },
        ),
        AgentMsg::Tamper(t) => match a.tamper.admit(t, Instant::now()) {
            Some(signal) => Handled::Forward(SourceEvent::Tamper {
                signal,
                session: Some(a.session.clone()),
                account: Some(a.account.clone()).filter(|s| !s.is_empty()),
            }),
            None => Handled::Nothing,
        },
        AgentMsg::Restored(t) => match a.tamper.admit_restored(t, Instant::now()) {
            Some(signal) => Handled::Forward(SourceEvent::Restored {
                signal,
                account: Some(a.account.clone()).filter(|s| !s.is_empty()),
            }),
            None => Handled::Nothing,
        },
        AgentMsg::CaptureFailed { reason } => {
            a.capture = None;
            if !target {
                // Not the capture target's: not the core's concern.
                return Handled::Nothing;
            }
            let reason: String = reason
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect();
            Handled::Forward(SourceEvent::CaptureFailed { reason })
        }
        AgentMsg::Pong { nonce } => {
            if a.ping.is_some_and(|(n, _)| n == nonce) {
                a.ping = None;
            }
            Handled::Nothing
        }
        AgentMsg::Goodbye => {
            // Recorded for the log only: the departure is classified by
            // whether the session ended, not by what the agent says.
            a.goodbye = true;
            Handled::Nothing
        }
        // From any session's agent, not only the one at the screen.
        AgentMsg::ReachOut => Handled::ReachOut,
        // Already bounded by the codec's `validate`.
        AgentMsg::ScreenCastToken { token } => Handled::ScreenCastToken(token),
        // Counted in `on_inbound`, which knows whether this agent was told
        // to draw the block screen.
        AgentMsg::BlockScreenShown | AgentMsg::BlockScreenWentBack => Handled::Nothing,
    }
}

/// What reaches the core from an agent that is not the capture target:
/// frames of a capture asked of it as a session in use, with its account and
/// foreground, and its tamper signals. Anything else of the session is not
/// the core's concern (a capture that failed, or ran too late, is dropped).
fn peer_event(a: &Agent, ev: SourceEvent) -> Option<SourceEvent> {
    match ev {
        SourceEvent::Frames(frames) => Some(SourceEvent::SessionFrames {
            session: a.session.clone(),
            account: a.account.clone(),
            frames,
            context: a.cached.context(),
        }),
        SourceEvent::CaptureFailed { .. } => None,
        other => Some(other),
    }
}

/// Keep the latest state event; forward it if the agent is the target.
fn state(target: bool, slot: &mut Option<SourceEvent>, ev: SourceEvent) -> Handled {
    let forward = if target { clone_state(&ev) } else { None };
    *slot = Some(ev);
    match forward {
        Some(ev) => Handled::Forward(ev),
        None => Handled::Nothing,
    }
}

impl FrameSource for IpcFrameSource {
    fn name(&self) -> &'static str {
        "ipc"
    }

    /// With a screen-cast token store this is a Linux service, where the
    /// one permission an agent's capture can be refused is the desktop's
    /// screen share (LINUX.md §8.1); an X11 session needs none.
    fn capture_permission(&self) -> &'static str {
        if self.screen_cast.is_some() {
            crate::screen_cast::PERMISSION
        } else {
            crate::runtime::SCREEN_RECORDING
        }
    }

    fn run(self: Box<Self>, io: SourceIo) -> BoxFuture {
        Box::pin((*self).run_inner(io))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn a_windows_peer_must_come_from_the_session_it_names() {
        let peer = |session: Option<u32>| PeerInfo {
            uid: PeerInfo::NO_ID,
            gid: PeerInfo::NO_ID,
            pid: Some(4242),
            pidfd: None,
            macos_audit_token: None,
            windows_sid: None,
            windows_session_id: session,
        };
        assert!(windows_peer_ok(Some(&peer(Some(3))), "wts:3", true).is_ok());
        assert!(windows_peer_ok(Some(&peer(Some(4))), "wts:3", true).is_err());
        assert!(windows_peer_ok(Some(&peer(None)), "wts:3", true).is_err());
        assert!(windows_peer_ok(Some(&peer(Some(3))), "uid:501", true).is_err());
        assert!(windows_peer_ok(None, "wts:3", true).is_err());
    }

    use super::super::sessions::Place;
    use faro_ipc::{hello, AgentConnection, IpcClient, WireFrame, WirePixelFormat};

    fn own_account() -> AccountId {
        faro_ipc::current_account().unwrap()
    }

    fn wire_frame() -> WireFrame {
        WireFrame::new(4, 4, WirePixelFormat::Rgba8, 0, vec![7u8; 64]).unwrap()
    }

    /// Sessions the test can log into, out of and switch between. Every
    /// session belongs to our own uid (a test cannot create accounts), and
    /// is told apart by its id, as distinct accounts' sessions would be.
    #[derive(Clone, Default)]
    struct Logins(Arc<Mutex<Vec<SessionEntry>>>);

    impl Logins {
        fn with(ids: &[(&str, bool)]) -> Logins {
            let l = Logins::default();
            for (id, active) in ids {
                l.log_in(id, *active);
            }
            l
        }
        fn log_in(&self, id: &str, active: bool) {
            self.0.lock().unwrap().push(SessionEntry {
                id: id.into(),
                uid: own_account(),
                account: format!("acct-{id}"),
                active,
                place: Place::Anywhere,
                obscured: false,
                kind: None,
            });
        }
        /// As on Linux, where each session has a place.
        fn placed(sessions: &[(&str, bool, Place)]) -> Logins {
            let l = Logins::default();
            for (id, active, place) in sessions {
                l.log_in(id, *active);
                l.0.lock().unwrap().last_mut().expect("just added").place = *place;
            }
            l
        }
        fn log_out(&self, id: &str) {
            self.0.lock().unwrap().retain(|s| s.id != id);
        }
        /// Make `id` the session at the screen.
        fn switch_to(&self, id: &str) {
            for s in self.0.lock().unwrap().iter_mut() {
                s.active = s.id == id;
            }
        }
        fn lister(&self) -> SessionLister {
            let l = self.0.clone();
            Arc::new(move || Some(l.lock().unwrap().clone()))
        }
    }

    struct Harness {
        sock: PathBuf,
        cmd: mpsc::Sender<SourceCommand>,
        ev: mpsc::Receiver<SourceEvent>,
        task: JoinHandle<()>,
        status: watch::Sender<Option<Arc<StatusReport>>>,
        /// The clock the source reads request times from, which the test
        /// agents stamp their captures with (it starts at 0).
        clock: Arc<faro_core::ManualClock>,
        _dir: tempfile::TempDir,
    }

    impl Harness {
        async fn start(logins: &Logins, capture_window: Duration) -> Harness {
            Self::start_with(logins, capture_window, |s| s).await
        }

        /// As [`start`](Self::start), with `configure` applied to the source.
        async fn start_with(
            logins: &Logins,
            capture_window: Duration,
            configure: impl FnOnce(IpcFrameSource) -> IpcFrameSource,
        ) -> Harness {
            Self::start_full(logins, capture_window, configure, None, None).await
        }

        /// As [`start`](Self::start), with `host` deciding the block screen.
        async fn start_blocking(logins: &Logins, host: Arc<dyn BlockScreenHost>) -> Harness {
            Self::start_full(logins, Duration::from_secs(30), |s| s, None, Some(host)).await
        }

        /// As [`start`](Self::start), sending reach outs with `reach_out`.
        async fn start_reaching(logins: &Logins, reach_out: ReachOut) -> Harness {
            Self::start_full(
                logins,
                Duration::from_secs(30),
                |s| s,
                Some(reach_out),
                None,
            )
            .await
        }

        async fn start_full(
            logins: &Logins,
            capture_window: Duration,
            configure: impl FnOnce(IpcFrameSource) -> IpcFrameSource,
            reach_out: Option<ReachOut>,
            block_screen: Option<Arc<dyn BlockScreenHost>>,
        ) -> Harness {
            // Private, whatever the umask: the socket checks refuse a group-writable
            // directory, and tempfile leaves the mode to the umask (002 on many Linux
            // accounts).
            #[cfg(unix)]
            let dir = tempfile::Builder::new()
                .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .tempdir()
                .unwrap();
            #[cfg(windows)]
            let dir = tempfile::tempdir().unwrap();
            #[cfg(unix)]
            let sock = dir.path().join("run").join("agent.sock");
            // A pipe name is unique per harness; the temp directory only
            // supplies the unique part.
            #[cfg(windows)]
            let sock = PathBuf::from(format!(
                r"\\.\pipe\faro-test-{}\agent",
                dir.path().file_name().unwrap().to_string_lossy()
            ));
            let src = IpcFrameSource::new(&sock, [])
                .with_ping(Duration::from_millis(50), Duration::from_secs(60))
                .with_sessions(logins.lister())
                .with_timings(
                    capture_window,
                    Duration::from_millis(1000),
                    Duration::from_millis(20),
                );
            let clock = Arc::new(faro_core::ManualClock::new(0, 0));
            let mut src = configure(src.with_clock(clock.clone()));
            // Even when the tests run as root: one socket for everyone.
            src.per_account_sockets = false;
            // The made-up session ids are not Windows sessions.
            src.check_windows_session = false;
            let (cmd, cmd_rx) = mpsc::channel(4);
            let (ev_tx, mut ev) = mpsc::channel(64);
            let (status, status_rx) = watch::channel(None);
            let task = tokio::spawn(Box::new(src).run(SourceIo {
                commands: cmd_rx,
                events: ev_tx,
                status: status_rx,
                reach_out,
                block_screen,
            }));
            assert!(matches!(ev.recv().await, Some(SourceEvent::Sessions(_))));
            // The listeners are bound before the first `Sessions` report.
            #[cfg(unix)]
            for _ in 0..400 {
                if sock.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Harness {
                sock,
                cmd,
                ev,
                task,
                status,
                clock,
                _dir: dir,
            }
        }

        /// Connect an agent for `session`; returns once the source reports
        /// it connected.
        async fn connect(&mut self, session: &str) -> AgentConnection<faro_ipc::ClientStream> {
            self.connect_as("test-agent", session).await
        }

        /// [`Self::connect`], as an agent that says it is `version`.
        async fn connect_as(
            &mut self,
            version: &str,
            session: &str,
        ) -> AgentConnection<faro_ipc::ClientStream> {
            // A pipe notices an agent's departure a moment after a socket
            // would, so a reconnect can be refused (before `Welcome`, as a
            // real agent expects) while the old connection is still being
            // cleared. Retry like a real agent.
            let mut tries = 0;
            let agent = loop {
                let mut agent = IpcClient::connect(&self.sock).await.unwrap();
                let said = hello(
                    &mut agent,
                    AgentHello::new(version, session, "me"),
                    Duration::from_secs(5),
                )
                .await;
                match said {
                    Ok(_) => break agent,
                    Err(_) if tries < 50 => {
                        tries += 1;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    Err(e) => panic!("agent handshake: {e}"),
                }
            };
            self.until(
                |e| matches!(e, SourceEvent::AgentConnected { session: s, .. } if s == session),
            )
            .await;
            agent
        }

        async fn next(&mut self) -> SourceEvent {
            tokio::time::timeout(Duration::from_secs(10), self.ev.recv())
                .await
                .expect("an event in time")
                .expect("source still running")
        }

        /// Skip events until one matches.
        async fn until(&mut self, mut want: impl FnMut(&SourceEvent) -> bool) -> SourceEvent {
            loop {
                let e = self.next().await;
                if want(&e) {
                    return e;
                }
            }
        }

        async fn stop(self) {
            self.cmd.send(SourceCommand::Shutdown).await.unwrap();
            self.task.await.unwrap();
        }
    }

    fn target_is(e: &SourceEvent, session: Option<&str>) -> bool {
        matches!(e, SourceEvent::CaptureTarget(t) if t.as_ref().map(|t| t.session.as_str()) == session)
    }

    /// Answer pings until `want` arrives.
    async fn serve_until(
        agent: &mut AgentConnection<faro_ipc::ClientStream>,
        mut want: impl FnMut(&ServiceMsg) -> bool,
    ) -> ServiceMsg {
        loop {
            let m = agent.recv().await.unwrap();
            if want(&m) {
                return m;
            }
            match m {
                ServiceMsg::Ping { nonce } => agent.send(&AgentMsg::Pong { nonce }).await.unwrap(),
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    /// Answer pings for `d` of real time.
    async fn serve_for(agent: &mut AgentConnection<faro_ipc::ClientStream>, d: Duration) {
        let _ = tokio::time::timeout(d, serve_until(agent, |_| false)).await;
    }

    #[tokio::test]
    async fn agent_roundtrip_and_unsolicited_frames() {
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut agent = h.connect("s1").await;
        h.until(|e| target_is(e, Some("s1"))).await;

        // Unsolicited frames are dropped, not forwarded.
        agent
            .send(&AgentMsg::Frames {
                captured_at_mono_ms: 1,
                frames: vec![wire_frame()],
            })
            .await
            .unwrap();
        agent
            .send(&AgentMsg::Tamper(faro_proto::body::TamperSignal::VpnActive))
            .await
            .unwrap();
        match h.until(|e| !matches!(e, SourceEvent::Sessions(_))).await {
            SourceEvent::Tamper { account, .. } => assert_eq!(account.as_deref(), Some("acct-s1")),
            other => panic!("unexpected {other:?}"),
        }

        // A requested capture is answered.
        h.cmd
            .send(SourceCommand::CaptureNow(
                faro_ipc::CaptureReason::Scheduled,
            ))
            .await
            .unwrap();
        serve_until(&mut agent, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
        agent
            .send(&AgentMsg::Frames {
                captured_at_mono_ms: 2,
                frames: vec![wire_frame()],
            })
            .await
            .unwrap();
        match h.next().await {
            SourceEvent::Frames(f) => assert_eq!(f[0].width(), 4),
            other => panic!("unexpected {other:?}"),
        }
        drop(agent);
        h.stop().await;
    }

    /// #249: whatever the agent sends, the core sees only `scheme://host/`.
    #[tokio::test]
    async fn the_service_reduces_urls_again() {
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut agent = h.connect("s1").await;
        h.until(|e| target_is(e, Some("s1"))).await;
        agent
            .send(&AgentMsg::Browser(faro_platform::BrowserContext {
                url: Some("https://alex:secret@example.org:8443/inbox?id=42".into()),
                title: None,
                incognito: false,
            }))
            .await
            .unwrap();
        match h.until(|e| matches!(e, SourceEvent::Browser(_))).await {
            SourceEvent::Browser(b) => assert_eq!(b.url.as_deref(), Some("https://example.org/")),
            other => panic!("{other:?}"),
        }
        drop(agent);
        h.stop().await;
    }

    /// #249: only a few connections per socket wait for their `Hello`; one
    /// more is closed at once, and once they go a real agent gets in.
    #[tokio::test]
    async fn waiting_handshakes_are_bounded() {
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut silent = Vec::new();
        for _ in 0..MAX_PENDING_HELLOS {
            silent.push(IpcClient::connect(&h.sock).await.unwrap());
        }
        // Let the listener take them all.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut extra = IpcClient::connect(&h.sock).await.unwrap();
        let r = hello(
            &mut extra,
            AgentHello::new("test-agent", "s1", "me"),
            Duration::from_secs(3),
        )
        .await;
        assert!(r.is_err(), "{r:?}");
        drop(silent);
        let agent = h.connect("s1").await;
        drop(agent);
        h.stop().await;
    }

    /// #249: a session listed for another account can't be claimed, even by
    /// a uid this (development) socket admits for a session of its own.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_agent_cannot_claim_another_account_s_session() {
        let logins = Logins::with(&[("mine", true)]);
        logins.0.lock().unwrap().push(SessionEntry {
            id: "theirs".into(),
            uid: own_account() + 1,
            account: "acct-theirs".into(),
            active: false,
            place: Place::Anywhere,
            obscured: false,
            kind: None,
        });
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut impostor = IpcClient::connect(&h.sock).await.unwrap();
        let r = hello(
            &mut impostor,
            AgentHello::new("test-agent", "theirs", "me"),
            Duration::from_secs(3),
        )
        .await;
        assert!(r.is_err(), "{r:?}");
        let agent = h.connect("mine").await;
        drop((impostor, agent));
        h.stop().await;
    }

    /// An agent can't forge the service's own tamper signals, flood them, or
    /// send a title too large for a `flag` body (#190, #191).
    #[tokio::test]
    async fn agent_input_is_bounded_and_service_signals_are_refused() {
        use faro_proto::body::{AppInfo, TamperSignal};
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut agent = h.connect("s1").await;
        h.until(|e| target_is(e, Some("s1"))).await;

        let forged = [
            TamperSignal::AgentKilledRepeatedly {
                count: 99,
                window_secs: 1,
            },
            TamperSignal::IntegrityFailure {
                component: "faro-service".into(),
            },
            TamperSignal::ClockManipulation {
                wall_delta_ms: 1,
                mono_delta_ms: 0,
            },
            TamperSignal::CaptureFailing {
                consecutive_failures: 5,
                one_display: false,
            },
            TamperSignal::UnmonitoredUserSession {
                user: "someone-else".into(),
            },
        ];
        for t in forged {
            agent.send(&AgentMsg::Tamper(t)).await.unwrap();
        }
        // Many more than the burst of one allowed signal.
        for i in 0..(super::super::agent_tamper::BURST * 3) {
            agent
                .send(&AgentMsg::Tamper(TamperSignal::WindowHiddenFromCapture {
                    app: format!("App {i}"),
                }))
                .await
                .unwrap();
        }
        agent
            .send(&AgentMsg::Foreground {
                app: Some(AppInfo {
                    id: "x".repeat(1 << 20),
                    name: Some("Viewer".into()),
                }),
                title: Some("t".repeat(5 << 20)),
            })
            .await
            .unwrap();
        let mut tampers = Vec::new();
        loop {
            match h.until(|e| !matches!(e, SourceEvent::Sessions(_))).await {
                SourceEvent::Tamper { signal, .. } => tampers.push(signal),
                SourceEvent::Foreground { app, title } => {
                    assert_eq!(title.map(|t| t.len()), Some(limits::MAX_TITLE_BYTES));
                    assert_eq!(app.map(|a| a.id.len()), Some(limits::MAX_APP_ID_BYTES));
                    break;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        // The Windows agent's per-display check sends `capture_failing`.
        let capture_failing = TamperSignal::CaptureFailing {
            consecutive_failures: 5,
            one_display: false,
        };
        assert_eq!(
            tampers[..2],
            [
                TamperSignal::IntegrityFailure {
                    component: super::super::agent_tamper::REFUSED_COMPONENT.into()
                },
                capture_failing,
            ],
            "one report for the refused signals"
        );
        let hidden = tampers[2..]
            .iter()
            .filter(|s| matches!(s, TamperSignal::WindowHiddenFromCapture { .. }))
            .count();
        assert_eq!(tampers.len(), 2 + hidden);
        assert_eq!(
            hidden + 1,
            super::super::agent_tamper::BURST as usize,
            "rate-limited per connection (capture_failing used one)"
        );
        drop(agent);
        h.stop().await;
    }

    /// Regression: an answered capture used to be reported as failed once
    /// the answer window passed.
    #[tokio::test]
    async fn answered_capture_is_not_reported_failed_after_the_window() {
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start(&logins, Duration::from_millis(200)).await;
        let mut agent = h.connect("s1").await;
        h.until(|e| target_is(e, Some("s1"))).await;
        h.cmd
            .send(SourceCommand::CaptureNow(
                faro_ipc::CaptureReason::Scheduled,
            ))
            .await
            .unwrap();
        serve_until(&mut agent, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
        agent
            .send(&AgentMsg::Frames {
                captured_at_mono_ms: 2,
                frames: vec![wire_frame()],
            })
            .await
            .unwrap();
        assert!(matches!(h.next().await, SourceEvent::Frames(_)));
        // Well past the window, with pings ticking every 50 ms.
        serve_for(&mut agent, Duration::from_millis(700)).await;
        assert!(
            h.ev.try_recv().is_err(),
            "no CaptureFailed for an answered capture"
        );
        // An unanswered request still fails.
        h.cmd
            .send(SourceCommand::CaptureNow(
                faro_ipc::CaptureReason::Scheduled,
            ))
            .await
            .unwrap();
        serve_until(&mut agent, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
        let served = serve_for(&mut agent, Duration::from_secs(10));
        let ev = tokio::select! {
            _ = served => panic!("no capture failure"),
            ev = h.next() => ev,
        };
        match ev {
            SourceEvent::CaptureFailed { reason } => assert!(reason.contains("did not answer")),
            other => panic!("unexpected {other:?}"),
        }
        drop(agent);
        h.stop().await;
    }

    /// Regression: a slow agent answering after the answer window was
    /// counted as sending unsolicited frames, and dropped for a protocol
    /// violation after a few slow captures (told `Shutdown`, so it exited
    /// for good). Late answers are dropped without counting; frames nobody
    /// ever asked for still end the connection.
    #[tokio::test]
    async fn late_answers_are_excused_but_floods_are_not() {
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start(&logins, Duration::from_millis(100)).await;
        let mut agent = h.connect("s1").await;
        h.until(|e| target_is(e, Some("s1"))).await;
        for i in 0..(MAX_UNSOLICITED + 3) {
            h.cmd
                .send(SourceCommand::CaptureNow(
                    faro_ipc::CaptureReason::Scheduled,
                ))
                .await
                .unwrap();
            serve_until(&mut agent, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
            // Too slow: the window closes first.
            let failed = tokio::select! {
                _ = serve_for(&mut agent, Duration::from_secs(10)) => panic!("no capture failure"),
                ev = h.until(|e| matches!(e, SourceEvent::CaptureFailed { .. })) => ev,
            };
            assert!(matches!(failed, SourceEvent::CaptureFailed { .. }));
            // Two batches of the same late capture.
            for _ in 0..2 {
                agent
                    .send(&AgentMsg::Frames {
                        captured_at_mono_ms: 100 + u64::from(i),
                        frames: vec![wire_frame()],
                    })
                    .await
                    .unwrap();
            }
            // Let the source read them before the next request: answers
            // carry no request id, so a late answer arriving after the next
            // `CaptureNow` simply answers that one.
            serve_for(&mut agent, Duration::from_millis(150)).await;
        }
        serve_for(&mut agent, Duration::from_millis(300)).await;
        while let Ok(ev) = h.ev.try_recv() {
            assert!(
                !matches!(
                    ev,
                    SourceEvent::AgentDisconnected { .. } | SourceEvent::Frames(_)
                ),
                "late answers are neither forwarded nor held against the agent: {ev:?}"
            );
        }

        // Frames for requests that were never made: a flood ends it.
        for i in 0..=(MAX_UNSOLICITED + MAX_LATE) {
            let sent = agent
                .send(&AgentMsg::Frames {
                    captured_at_mono_ms: 1_000 + u64::from(i),
                    frames: vec![wire_frame()],
                })
                .await;
            // The service may close the connection before the last one.
            if sent.is_err() {
                break;
            }
        }
        match h
            .until(|e| matches!(e, SourceEvent::AgentDisconnected { .. }))
            .await
        {
            SourceEvent::AgentDisconnected {
                reason, expected, ..
            } => {
                assert!(!expected && reason.contains("unsolicited"), "{reason}")
            }
            _ => unreachable!(),
        }
        drop(agent);
        h.stop().await;
    }

    /// Ask the source for a capture and wait for the agent to receive it.
    async fn request(h: &Harness, agent: &mut AgentConnection<faro_ipc::ClientStream>) {
        h.cmd
            .send(SourceCommand::CaptureNow(
                faro_ipc::CaptureReason::Scheduled,
            ))
            .await
            .unwrap();
        serve_until(agent, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
    }

    /// #192: an answer is judged by when its capture was taken. Taken
    /// before the request, it answers an earlier one and is dropped; taken
    /// more than a few seconds after, it is a failed capture, whenever it
    /// arrives. One capture carries a bounded number of frames.
    #[tokio::test]
    async fn captures_must_be_taken_promptly_after_the_request() {
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut agent = h.connect("s1").await;
        h.until(|e| target_is(e, Some("s1"))).await;
        h.clock.advance(10_000);

        request(&h, &mut agent).await;
        // Stamped before the request: not an answer.
        agent
            .send(&AgentMsg::Frames {
                captured_at_mono_ms: 9_000,
                frames: vec![wire_frame()],
            })
            .await
            .unwrap();
        // The agent was held for 6 s before capturing.
        let late = 10_000 + CAPTURE_START_MAX_MS + 1_000;
        for _ in 0..2 {
            agent
                .send(&AgentMsg::Frames {
                    captured_at_mono_ms: late,
                    frames: vec![wire_frame()],
                })
                .await
                .unwrap();
        }
        // An agent's messages are handled in order: once this tamper signal
        // is out, so is the second late batch, which must be settled before
        // the next request (or it would count as a late answer to it).
        agent
            .send(&AgentMsg::Tamper(faro_proto::body::TamperSignal::VpnActive))
            .await
            .unwrap();
        match h.until(|e| !matches!(e, SourceEvent::Sessions(_))).await {
            SourceEvent::CaptureFailed { reason } => {
                assert_eq!(reason, "capture taken 6 s after the request")
            }
            other => panic!("{other:?}"),
        }
        match h.until(|e| !matches!(e, SourceEvent::Sessions(_))).await {
            SourceEvent::Tamper { .. } => {}
            other => panic!("only the first late batch fails the capture: {other:?}"),
        }

        // A prompt answer is forwarded, up to MAX_FRAMES_PER_CAPTURE frames.
        request(&h, &mut agent).await;
        let batches = MAX_BATCHES_PER_CAPTURE + 2;
        for i in 0..batches {
            let sent = agent
                .send(&AgentMsg::Frames {
                    captured_at_mono_ms: 10_050,
                    frames: (0..faro_ipc::MAX_FRAMES_PER_MESSAGE)
                        .map(|_| wire_frame())
                        .collect(),
                })
                .await;
            if let Err(e) = sent {
                // Say why the service let the agent go.
                let left = h
                    .until(|e| matches!(e, SourceEvent::AgentDisconnected { .. }))
                    .await;
                panic!("batch {i} of {batches}: {e}; the service: {left:?}");
            }
        }
        let mut frames = 0;
        while frames < MAX_FRAMES_PER_CAPTURE {
            match h.until(|e| !matches!(e, SourceEvent::Sessions(_))).await {
                SourceEvent::Frames(f) => frames += f.len(),
                other => panic!("{other:?}"),
            }
        }
        serve_for(&mut agent, Duration::from_millis(300)).await;
        while let Ok(ev) = h.ev.try_recv() {
            assert!(
                matches!(ev, SourceEvent::Sessions(_)),
                "nothing past the bound, nothing else: {ev:?}"
            );
        }
        assert_eq!(frames, MAX_FRAMES_PER_CAPTURE);
        drop(agent);
        h.stop().await;
    }

    /// A session that couldn't be looked through counts as one without an
    /// agent, whether or not one is connected.
    #[tokio::test]
    async fn an_agent_in_an_obscured_session_does_not_count() {
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let _agent = h.connect("s1").await;
        let counts = |want: bool| move |e: &SourceEvent| matches!(e, SourceEvent::Sessions(s) if s[0].agent == want);
        h.until(counts(true)).await;
        logins.0.lock().unwrap()[0].obscured = true;
        h.until(counts(false)).await;
        logins.0.lock().unwrap()[0].obscured = false;
        h.until(counts(true)).await;
        h.stop().await;
    }

    /// A list that stays unknown is told once each time, not at once, and
    /// never changes who is logged in.
    #[tokio::test]
    async fn a_session_list_lost_for_long_is_reported() {
        use std::sync::atomic::Ordering::Relaxed;
        let logins = Logins::with(&[("s1", true)]);
        let known = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let lister = {
            let (list, known) = (logins.lister(), known.clone());
            Arc::new(move || known.load(Relaxed).then(|| list()).flatten())
        };
        let limit = Duration::from_millis(400);
        let mut h = Harness::start_with(&logins, Duration::from_secs(30), |src| {
            let mut src = src.with_sessions(lister);
            src.sessions_lost_after = Some(limit);
            src
        })
        .await;
        for _ in 0..2 {
            known.store(false, Relaxed);
            let lost = Instant::now();
            match h.next().await {
                SourceEvent::Tamper {
                    signal: faro_proto::body::TamperSignal::UnmonitoredUserSession { user },
                    account: None,
                    ..
                } => assert_eq!(user, "unknown"),
                e => panic!("{e:?}"),
            }
            assert!(lost.elapsed() >= limit);
            tokio::time::sleep(limit * 2).await;
            assert!(h.ev.try_recv().is_err(), "once, and the list is kept");
            known.store(true, Relaxed);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        h.stop().await;
    }

    /// A pong is due within the ping timeout, not by the next ping.
    #[tokio::test]
    async fn a_missed_pong_is_noticed_before_the_next_ping() {
        let logins = Logins::with(&[("s1", true)]);
        // Pings every 3 s, answered within 200 ms.
        let mut h = Harness::start_with(&logins, Duration::from_secs(30), |src| {
            src.with_ping(Duration::from_secs(3), Duration::from_millis(200))
        })
        .await;
        let mut agent = h.connect("s1").await;
        // The first ping goes out when the source starts, which may be before
        // the agent is there: then this is the second. Never answer it.
        let m = agent.recv().await.unwrap();
        assert!(matches!(m, ServiceMsg::Ping { .. }), "{m:?}");
        let gone = tokio::time::timeout(
            Duration::from_secs(2),
            h.until(|e| matches!(e, SourceEvent::AgentDisconnected { .. })),
        )
        .await
        .expect("dropped well before the next ping");
        match gone {
            SourceEvent::AgentDisconnected { reason, .. } => {
                assert!(reason.contains("pings"), "{reason}")
            }
            _ => unreachable!(),
        }
        drop(agent);
        h.stop().await;
    }

    /// Regression: a second same-uid connection used to supersede the real
    /// agent (which then exited for good) with an expected disconnect.
    #[tokio::test]
    async fn second_connection_is_refused_while_the_agent_is_connected() {
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut agent = h.connect("s1").await;
        h.until(|e| target_is(e, Some("s1"))).await;

        let mut impostor = IpcClient::connect(&h.sock).await.unwrap();
        let r = hello(
            &mut impostor,
            AgentHello::new("impostor", "s1", "me"),
            Duration::from_secs(5),
        )
        .await;
        assert!(r.is_err(), "the impostor gets no Welcome");
        // A session that is not listed is refused too.
        let mut stray = IpcClient::connect(&h.sock).await.unwrap();
        let r = hello(
            &mut stray,
            AgentHello::new("stray", "nobody-logged-in", "me"),
            Duration::from_secs(5),
        )
        .await;
        assert!(r.is_err(), "an unlisted session gets no Welcome");
        // The real agent is untouched: no Shutdown, still pinged.
        let m = serve_until(&mut agent, |m| matches!(m, ServiceMsg::Ping { .. })).await;
        let ServiceMsg::Ping { nonce } = m else {
            unreachable!()
        };
        agent.send(&AgentMsg::Pong { nonce }).await.unwrap();
        serve_for(&mut agent, Duration::from_millis(200)).await;
        assert!(h.ev.try_recv().is_err(), "no disconnect reported");
        drop(agent);
        drop(impostor);
        drop(stray);
        h.stop().await;
    }

    /// The service stopped the agent itself, to start another: nobody
    /// killed it. The next one to go is judged on its own.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_agent_the_service_replaced_was_expected_to_leave() {
        let logins = Logins::with(&[("logind:r1", true)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        for replaced in [true, false] {
            let mut agent = h.connect("logind:r1").await;
            if replaced {
                crate::linux::set_replaced("r1", std::process::id());
            }
            agent.send(&AgentMsg::Goodbye).await.unwrap();
            drop(agent);
            let left = |e: &SourceEvent| matches!(e, SourceEvent::AgentDisconnected { .. });
            match h.until(left).await {
                SourceEvent::AgentDisconnected {
                    expected, reason, ..
                } => assert_eq!(expected, replaced, "{reason}"),
                other => panic!("unexpected {other:?}"),
            }
        }
        h.stop().await;
    }

    /// Regression: `Goodbye` used to make any departure "expected".
    #[tokio::test]
    async fn departures_are_classified_by_the_session_not_the_agent() {
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;

        // Goodbye while the session is still active: unexpected (after the
        // grace period).
        let mut agent = h.connect("s1").await;
        agent.send(&AgentMsg::Goodbye).await.unwrap();
        drop(agent);
        match h
            .until(|e| matches!(e, SourceEvent::AgentDisconnected { .. }))
            .await
        {
            // (The reason depends on whether the service read the Goodbye
            // or hit the closed socket with a ping first.)
            SourceEvent::AgentDisconnected {
                expected, reason, ..
            } => {
                assert!(!expected, "{reason}")
            }
            other => panic!("unexpected {other:?}"),
        }
        h.until(|e| target_is(e, None)).await;

        // A crash (no goodbye) is unexpected too.
        let agent = h.connect("s1").await;
        drop(agent);
        match h
            .until(|e| matches!(e, SourceEvent::AgentDisconnected { .. }))
            .await
        {
            SourceEvent::AgentDisconnected { expected, .. } => assert!(!expected),
            other => panic!("unexpected {other:?}"),
        }

        // Leaving at logout (the session ends within the grace period) is
        // expected, and the core hears that the session is gone.
        let mut agent = h.connect("s1").await;
        // (At logout the agent is stopped a moment before the session list
        // changes; either order must work within the grace period.)
        agent.send(&AgentMsg::Goodbye).await.unwrap();
        drop(agent);
        logins.log_out("s1");
        let mut saw_empty = false;
        loop {
            match h.next().await {
                SourceEvent::AgentDisconnected {
                    expected, reason, ..
                } => {
                    assert!(expected, "{reason}");
                    break;
                }
                SourceEvent::Sessions(s) if s.is_empty() => saw_empty = true,
                SourceEvent::Sessions(_) | SourceEvent::CaptureTarget(_) => {}
                other => panic!("unexpected {other:?}"),
            }
        }
        if !saw_empty {
            h.until(|e| matches!(e, SourceEvent::Sessions(s) if s.is_empty()))
                .await;
        }
        h.stop().await;
    }

    /// An agent that restarts within the grace period (it said goodbye, or
    /// crashed, and the same session's agent connects again) is the capture
    /// target again. Before, the source kept the old target through the
    /// departure, saw nothing change on reconnect and never told the core,
    /// which had dropped its target: captures stopped silently.
    #[tokio::test]
    async fn a_restarted_agent_is_the_capture_target_again() {
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut agent = h.connect("s1").await;
        h.until(|e| target_is(e, Some("s1"))).await;

        for crash in [false, true] {
            if !crash {
                agent.send(&AgentMsg::Goodbye).await.unwrap();
            }
            drop(agent);
            // Reconnect at once, well within the grace period.
            agent = h.connect("s1").await;
            // The departure was reported (the core drops its target then)...
            // and the restarted agent is announced as the target again.
            h.until(|e| target_is(e, Some("s1"))).await;
        }
        drop(agent);
        h.stop().await;
    }

    /// What an agent says is over reaches the core with its account, whether
    /// or not it is the capture target, and only what is an agent's to say.
    #[tokio::test]
    async fn the_end_of_a_condition_is_taken_from_any_agent() {
        use faro_proto::body::TamperSignal;
        let logins = Logins::with(&[("s1", true), ("s2", false)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut a1 = h.connect("s1").await;
        h.until(|e| target_is(e, Some("s1"))).await;
        let mut a2 = h.connect("s2").await;
        let whole_screen = TamperSignal::CaptureFailing {
            consecutive_failures: 0,
            one_display: false,
        };
        for (agent, account) in [(&mut a1, "acct-s1"), (&mut a2, "acct-s2")] {
            for over in [whole_screen.clone(), TamperSignal::WaylandTokenLost] {
                agent.send(&AgentMsg::Restored(over)).await.unwrap();
            }
            match h.until(|e| !matches!(e, SourceEvent::Sessions(_))).await {
                SourceEvent::Restored { signal, account: a } => {
                    assert_eq!(signal, TamperSignal::WaylandTokenLost);
                    assert_eq!(a.as_deref(), Some(account));
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        h.stop().await;
    }

    /// Two accounts logged in at once (fast user switching): both agents
    /// stay connected, captures follow the session at the screen, the
    /// background agent's state is replayed when its session comes to the
    /// front, and a session that has no agent is reported as such.
    #[tokio::test]
    async fn one_agent_per_session_and_capture_follows_the_screen() {
        let logins = Logins::with(&[("s1", true), ("s2", false)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut a1 = h.connect("s1").await;
        h.until(|e| target_is(e, Some("s1"))).await;
        let mut a2 = h.connect("s2").await;
        match h.until(|e| matches!(e, SourceEvent::Sessions(_))).await {
            SourceEvent::Sessions(s) => {
                assert!(s.iter().all(|s| s.agent), "{s:?}");
                assert_eq!(s.iter().filter(|s| s.active).count(), 1);
            }
            _ => unreachable!(),
        }
        // The background agent's state is kept, not forwarded.
        a2.send(&AgentMsg::Session {
            idle_secs: 7,
            locked: false,
            display_asleep: false,
        })
        .await
        .unwrap();
        a2.send(&AgentMsg::Tamper(faro_proto::body::TamperSignal::VpnActive))
            .await
            .unwrap();
        match h.next().await {
            SourceEvent::Tamper { account, .. } => assert_eq!(account.as_deref(), Some("acct-s2")),
            other => panic!("the background session state leaked: {other:?}"),
        }

        // Switch users: captures now go to s2, and its state is replayed.
        logins.switch_to("s2");
        let ev = h
            .until(|e| matches!(e, SourceEvent::CaptureTarget(_)))
            .await;
        match ev {
            SourceEvent::CaptureTarget(Some(t)) => {
                assert_eq!((t.session.as_str(), t.account.as_str()), ("s2", "acct-s2"))
            }
            other => panic!("unexpected {other:?}"),
        }
        match h.next().await {
            SourceEvent::Session { idle_secs, .. } => assert_eq!(idle_secs, 7),
            other => panic!("unexpected {other:?}"),
        }
        h.cmd
            .send(SourceCommand::CaptureNow(
                faro_ipc::CaptureReason::Scheduled,
            ))
            .await
            .unwrap();
        serve_until(&mut a2, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
        // The switched-away agent is still pinged, never asked to capture.
        serve_until(&mut a1, |m| matches!(m, ServiceMsg::Ping { .. })).await;

        // A third account logs in at the screen; no agent connects for it.
        // The core hears that the session has no agent, then that nobody
        // can capture.
        logins.log_in("s3", false);
        logins.switch_to("s3");
        h.until(|e| {
            matches!(e, SourceEvent::Sessions(s)
                if s.iter().any(|s| s.id == "s3" && s.active && !s.agent))
        })
        .await;
        h.until(|e| target_is(e, None)).await;

        // A notice for every session reaches both agents.
        h.cmd
            .send(SourceCommand::ShowNotice {
                session: None,
                title: "t".into(),
                body: "b".into(),
            })
            .await
            .unwrap();
        for a in [&mut a1, &mut a2] {
            serve_until(a, |m| matches!(m, ServiceMsg::ShowNotice { .. })).await;
        }
        drop((a1, a2));
        h.stop().await;
    }

    /// Only Linux agents keep the app back behind a lock, and know the
    /// message.
    #[tokio::test]
    async fn an_agent_is_told_whether_its_lock_is_believed() {
        let logins = Logins::with(&[("test:1", true), ("test:2", false)]);
        let mut h = Harness::start(&logins, CAPTURE_ANSWER_WINDOW).await;
        let mut agent = h.connect("test:1").await;
        h.until(|e| target_is(e, Some("test:1"))).await;
        let mut other = h.connect("test:2").await;
        h.cmd
            .send(SourceCommand::LockBelieved {
                session: "test:1".into(),
                believed: false,
            })
            .await
            .unwrap();
        capture_now(&h).await;
        // Any other message on the way fails the wait.
        if cfg!(target_os = "linux") {
            let not_believed = ServiceMsg::LockBelieved { believed: false };
            serve_until(&mut agent, |m| *m == not_believed).await;
        }
        serve_until(&mut agent, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
        h.cmd
            .send(SourceCommand::ShowNotice {
                session: Some("test:2".into()),
                title: "t".into(),
                body: "b".into(),
            })
            .await
            .unwrap();
        serve_until(&mut other, |m| matches!(m, ServiceMsg::ShowNotice { .. })).await;
        drop((agent, other));
        h.stop().await;
    }

    async fn says(agent: &mut AgentConnection<faro_ipc::ClientStream>, idle_secs: u64) {
        agent
            .send(&AgentMsg::Session {
                idle_secs,
                locked: false,
                display_asleep: false,
            })
            .await
            .unwrap();
    }

    async fn capture_now(h: &Harness) {
        let scheduled = faro_ipc::CaptureReason::Scheduled;
        let command = SourceCommand::CaptureNow(scheduled);
        h.cmd.send(command).await.unwrap();
    }

    /// The id of the next target the core is given.
    async fn next_target(h: &mut Harness) -> Option<String> {
        match h
            .until(|e| matches!(e, SourceEvent::CaptureTarget(_)))
            .await
        {
            SourceEvent::CaptureTarget(t) => t.map(|t| t.session),
            _ => unreachable!(),
        }
    }

    /// Nothing is said about the target for a while (several rechecks of
    /// the session list).
    async fn target_stays(h: &mut Harness) {
        let quiet = tokio::time::timeout(Duration::from_millis(400), next_target(h)).await;
        assert!(quiet.is_err(), "the target changed to {quiet:?}");
    }

    /// Linux: someone at the screen and someone over the network, both in
    /// use. The one at the screen is captured, whichever has the lower id
    /// and whichever agent connects first; the other once the one at the
    /// screen pauses.
    #[tokio::test]
    async fn the_seat_comes_before_a_remote_session() {
        for (here, remote) in [("s2", "s1"), ("s1", "s2")] {
            let logins = Logins::placed(&[
                (here, true, Place::MainSeat),
                (remote, false, Place::NoSeat),
            ]);
            let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
            let mut r = h.connect(remote).await;
            says(&mut r, 0).await;
            let mut a = h.connect(here).await;
            assert_eq!(next_target(&mut h).await.as_deref(), Some(here));
            says(&mut a, 0).await;
            target_stays(&mut h).await;
            // The other one is in use, so it is captured along.
            capture_now(&h).await;
            serve_until(&mut a, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
            serve_until(&mut r, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
            says(&mut a, 3600).await;
            assert_eq!(next_target(&mut h).await.as_deref(), Some(remote));
            drop((a, r));
            h.stop().await;
        }
    }

    /// Linux: only a remote session, with the login screen (which isn't
    /// listed) at the computer. It is captured while it is in use.
    #[tokio::test]
    async fn a_remote_session_alone_is_captured_while_in_use() {
        let logins = Logins::placed(&[("s1", false, Place::NoSeat)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut a = h.connect("s1").await;
        target_stays(&mut h).await;
        says(&mut a, 0).await;
        assert_eq!(next_target(&mut h).await.as_deref(), Some("s1"));
        // Someone sits down at the computer, whose agent never comes: that
        // is tamper, and the remote session doesn't make up for it.
        logins.log_in("s0", true);
        logins.0.lock().unwrap().last_mut().unwrap().place = Place::MainSeat;
        assert_eq!(next_target(&mut h).await, None);
        drop(a);
        h.stop().await;
    }

    /// Linux: a session switched away from is not in use, whatever its
    /// agent says (a desktop with a wrong idle time says 0 for ever), not
    /// when the one at the screen pauses and not at the login screen.
    #[tokio::test]
    async fn a_session_switched_away_from_is_never_in_use() {
        let logins = Logins::placed(&[
            ("s1", false, Place::MainSeat),
            ("s2", true, Place::MainSeat),
        ]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut away = h.connect("s1").await;
        says(&mut away, 0).await;
        let mut here = h.connect("s2").await;
        assert_eq!(next_target(&mut h).await.as_deref(), Some("s2"));
        // It isn't captured along either.
        capture_now(&h).await;
        serve_until(&mut here, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
        let quiet = serve_until(&mut away, |m| {
            assert!(!matches!(m, ServiceMsg::CaptureNow { .. }), "captured");
            false
        });
        let _ = tokio::time::timeout(Duration::from_millis(300), quiet).await;
        says(&mut here, 3600).await;
        target_stays(&mut h).await;
        logins.switch_to("the login screen");
        assert_eq!(next_target(&mut h).await, None);
        target_stays(&mut h).await;
        logins.switch_to("s1");
        assert_eq!(next_target(&mut h).await.as_deref(), Some("s1"));
        drop((away, here));
        h.stop().await;
    }

    /// Linux: two seats, each with its own screen and someone at it. The
    /// main one is captured, also when the other has the lower id, and the
    /// core lists it first; the other one while the main one is paused.
    #[tokio::test]
    async fn the_main_seat_comes_before_another() {
        let logins = Logins::placed(&[
            ("s1", true, Place::OtherSeat),
            ("s2", true, Place::MainSeat),
        ]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut main = h.connect("s2").await;
        assert_eq!(next_target(&mut h).await.as_deref(), Some("s2"));
        let mut other = h.connect("s1").await;
        match h.until(|e| matches!(e, SourceEvent::Sessions(_))).await {
            SourceEvent::Sessions(s) => {
                let ids: Vec<_> = s.iter().map(|s| s.id.as_str()).collect();
                assert_eq!(ids, ["s2", "s1"]);
            }
            _ => unreachable!(),
        }
        says(&mut other, 0).await;
        says(&mut main, 0).await;
        target_stays(&mut h).await;
        says(&mut main, 3600).await;
        assert_eq!(next_target(&mut h).await.as_deref(), Some("s1"));
        drop((main, other));
        h.stop().await;
    }

    #[test]
    fn uid_only_policy_is_for_non_root_or_dev() {
        let src = IpcFrameSource::new("/tmp/x.sock", []);
        if !sessions::is_privileged() || cfg!(feature = "dev") {
            assert_eq!(src.peer_policy(), Ok(PeerPolicy::UidOnly));
        } else if cfg!(target_os = "linux") {
            #[cfg(target_os = "linux")]
            assert_eq!(src.peer_policy(), Ok(PeerPolicy::Spawned));
        } else {
            assert!(src.peer_policy().is_err());
        }
        #[cfg(target_os = "macos")]
        {
            let bad = src.clone().with_code_requirement(Some("nonsense (".into()));
            assert!(
                bad.peer_policy().is_err(),
                "a bad requirement fails at start"
            );
            let ok = src.with_code_requirement(Some("anchor apple generic".into()));
            assert!(matches!(
                ok.peer_policy(),
                Ok(PeerPolicy::CodeRequirement(_))
            ));
        }
        #[cfg(not(target_os = "macos"))]
        {
            let req = src.with_code_requirement(Some("anything".into()));
            assert!(req.peer_policy().is_err(), "no silent fallback to uid-only");
        }
    }

    fn status_report(target: &str, failures: u32) -> StatusReport {
        use faro_ipc::status::{CaptureState, SessionReport};
        let mut r = StatusReport {
            instance_name: Some("Sam's Faro".into()),
            instance_url: Some("https://faro.example.org/".into()),
            ..StatusReport::default()
        };
        for s in ["s1", "s2"] {
            r.sessions.push(SessionReport {
                session: s.into(),
                account: format!("acct-{s}"),
                at_screen: s == target,
                agent_connected: true,
                capture_target: s == target,
                ..SessionReport::default()
            });
        }
        r.capture.state = CaptureState::Active;
        r.capture.target_account = Some(format!("acct-{target}"));
        r.capture.consecutive_failures = failures;
        r.permissions.account = Some(format!("acct-{target}"));
        r.permissions.accessibility = Some(true);
        r
    }

    /// Answer pings until a `Status` arrives.
    async fn next_status(agent: &mut AgentConnection<faro_ipc::ClientStream>) -> MemberStatus {
        match serve_until(agent, |m| matches!(m, ServiceMsg::Status(_))).await {
            ServiceMsg::Status(s) => s,
            _ => unreachable!(),
        }
    }

    #[tokio::test]
    async fn each_agent_gets_its_own_status_view() {
        use faro_ipc::status::CaptureState;
        let logins = Logins::with(&[("s1", true), ("s2", false)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        h.status
            .send(Some(Arc::new(status_report("s1", 0))))
            .unwrap();

        // On connecting, each agent is sent its view at once.
        let mut a1 = h.connect("s1").await;
        let s1 = next_status(&mut a1).await;
        assert_eq!(s1.capture, Some(CaptureState::Active));
        assert_eq!(s1.accessibility, Some(true));
        assert_eq!(s1.instance_name, "Sam's Faro");
        let mut a2 = h.connect("s2").await;
        let s2 = next_status(&mut a2).await;
        assert_eq!((s2.capture, s2.accessibility), (None, None));
        assert_eq!(s2.instance_url, "https://faro.example.org/");

        // A change only one view sees goes to that agent only.
        h.status
            .send(Some(Arc::new(status_report("s1", 4))))
            .unwrap();
        assert_eq!(next_status(&mut a1).await.consecutive_failures, 4);
        serve_for(&mut a2, Duration::from_millis(300)).await;

        // The screen changes hands: both views change.
        h.status
            .send(Some(Arc::new(status_report("s2", 0))))
            .unwrap();
        assert_eq!(next_status(&mut a1).await.capture, None);
        assert_eq!(
            next_status(&mut a2).await.capture,
            Some(CaptureState::Active)
        );
        h.stop().await;
    }

    /// A reach out that answers `outcome` once the test adds a permit to
    /// the returned gate, and counts how often it was sent.
    fn gated_reach_out(
        outcome: WireReachOutOutcome,
    ) -> (
        ReachOut,
        Arc<std::sync::atomic::AtomicU32>,
        Arc<tokio::sync::Semaphore>,
    ) {
        use std::sync::atomic::{AtomicU32, Ordering};
        let sent = Arc::new(AtomicU32::new(0));
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (s, g) = (sent.clone(), gate.clone());
        let f: ReachOut = Arc::new(move || {
            let (s, g) = (s.clone(), g.clone());
            Box::pin(async move {
                s.fetch_add(1, Ordering::SeqCst);
                g.acquire().await.unwrap().forget();
                outcome
            })
        });
        (f, sent, gate)
    }

    fn sent(n: &std::sync::atomic::AtomicU32) -> u32 {
        n.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Answer pings until the reach out's answer arrives.
    async fn next_reach_out(
        agent: &mut AgentConnection<faro_ipc::ClientStream>,
    ) -> WireReachOutOutcome {
        match serve_until(agent, |m| matches!(m, ServiceMsg::ReachOutResult(_))).await {
            ServiceMsg::ReachOutResult(o) => o,
            _ => unreachable!(),
        }
    }

    /// One tap, one request: a second `ReachOut` before the answer is not
    /// sent again. The answer goes to the agent that asked (any session's,
    /// not only the one at the screen), and captures go on meanwhile.
    #[tokio::test]
    async fn a_reach_out_is_sent_once_and_answered_to_its_agent() {
        let logins = Logins::with(&[("s1", true), ("s2", false)]);
        let (reach_out, count, gate) = gated_reach_out(WireReachOutOutcome::Sent { recipients: 2 });
        let mut h = Harness::start_reaching(&logins, reach_out).await;
        let mut a1 = h.connect("s1").await;
        h.until(|e| target_is(e, Some("s1"))).await;
        let mut a2 = h.connect("s2").await;

        a2.send(&AgentMsg::ReachOut).await.unwrap();
        a2.send(&AgentMsg::ReachOut).await.unwrap();
        serve_for(&mut a2, Duration::from_millis(200)).await;
        assert_eq!(sent(&count), 1, "the second ReachOut is not sent");

        // The instance hasn't answered: the screen's agent still captures.
        request(&h, &mut a1).await;
        a1.send(&AgentMsg::Frames {
            captured_at_mono_ms: 1,
            frames: vec![wire_frame()],
        })
        .await
        .unwrap();
        assert!(matches!(
            h.until(|e| !matches!(e, SourceEvent::Sessions(_))).await,
            SourceEvent::Frames(_)
        ));

        gate.add_permits(1);
        assert_eq!(
            next_reach_out(&mut a2).await,
            WireReachOutOutcome::Sent { recipients: 2 }
        );
        // The other agent hears nothing of it (`serve_for` fails on any
        // message but a ping).
        serve_for(&mut a1, Duration::from_millis(200)).await;

        // Answered, so the next tap is sent again.
        a2.send(&AgentMsg::ReachOut).await.unwrap();
        gate.add_permits(1);
        assert_eq!(
            next_reach_out(&mut a2).await,
            WireReachOutOutcome::Sent { recipients: 2 }
        );
        assert_eq!(sent(&count), 2);
        h.stop().await;
    }

    /// An agent that left before the answer isn't told, and neither is the
    /// agent that replaced it: the answer was the old connection's.
    #[tokio::test]
    async fn an_answer_for_an_agent_that_left_is_dropped() {
        let logins = Logins::with(&[("s1", true)]);
        let (reach_out, count, gate) = gated_reach_out(WireReachOutOutcome::TooMany);
        let mut h = Harness::start_reaching(&logins, reach_out).await;
        let mut agent = h.connect("s1").await;
        agent.send(&AgentMsg::ReachOut).await.unwrap();
        serve_for(&mut agent, Duration::from_millis(200)).await;
        assert_eq!(sent(&count), 1);
        drop(agent);
        h.until(|e| matches!(e, SourceEvent::AgentDisconnected { .. }))
            .await;

        let mut again = h.connect("s1").await;
        gate.add_permits(1);
        serve_for(&mut again, Duration::from_millis(300)).await;
        // The new connection has a reach out of its own.
        again.send(&AgentMsg::ReachOut).await.unwrap();
        gate.add_permits(1);
        assert_eq!(
            next_reach_out(&mut again).await,
            WireReachOutOutcome::TooMany
        );
        assert_eq!(sent(&count), 2);
        h.stop().await;
    }

    /// A source with no way to send (no service) says so at once, and
    /// sends nothing.
    #[tokio::test]
    async fn without_a_sender_a_reach_out_is_unreachable() {
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut agent = h.connect("s1").await;
        agent.send(&AgentMsg::ReachOut).await.unwrap();
        assert_eq!(
            next_reach_out(&mut agent).await,
            WireReachOutOutcome::Unreachable
        );
        h.stop().await;
    }

    /// A block screen host that blocks `blocked.example` and the hosts under
    /// it, and counts.
    #[derive(Default)]
    struct FakeScreen {
        decided: Mutex<Vec<String>>,
        shown: std::sync::atomic::AtomicU32,
        went_back: std::sync::atomic::AtomicU32,
        /// Stop blocking: the member removed the site.
        off: std::sync::atomic::AtomicBool,
        /// The words the member chose for their block screen.
        words: Mutex<Option<BlockWords>>,
    }

    impl FakeScreen {
        fn choose(&self, words: Option<BlockWords>) {
            *self.words.lock().unwrap() = words;
        }
    }

    impl BlockScreenHost for FakeScreen {
        fn decide(&self, host: &str) -> Option<String> {
            self.decided.lock().unwrap().push(host.to_owned());
            let blocked = host == "blocked.example" || host.ends_with(".blocked.example");
            (blocked && !self.off.load(std::sync::atomic::Ordering::SeqCst))
                .then(|| "member_list".to_owned())
        }
        fn shown(&self) {
            self.shown.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn went_back(&self) {
            self.went_back
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn words(&self) -> Option<BlockWords> {
            self.words.lock().unwrap().clone()
        }
    }

    fn tab(url: &str) -> AgentMsg {
        AgentMsg::Browser(faro_platform::BrowserContext {
            url: (!url.is_empty()).then(|| url.to_owned()),
            title: None,
            incognito: false,
        })
    }

    /// The `Blocked` and `Unblocked` the agent is sent in `d`, answering
    /// pings. Anything else, `BlockWords` included, is a failure: an agent
    /// whose member chose no words is never sent any.
    async fn block_messages(
        agent: &mut AgentConnection<faro_ipc::ClientStream>,
        d: Duration,
    ) -> Vec<ServiceMsg> {
        let got = screen_messages(agent, d).await;
        assert!(
            !got.iter()
                .any(|m| matches!(m, ServiceMsg::BlockWords { .. })),
            "words nobody chose: {got:?}"
        );
        got
    }

    /// [`block_messages`], and the `BlockWords` among them, in order.
    async fn screen_messages(
        agent: &mut AgentConnection<faro_ipc::ClientStream>,
        d: Duration,
    ) -> Vec<ServiceMsg> {
        let mut got = Vec::new();
        let _ = tokio::time::timeout(d, async {
            loop {
                match agent.recv().await.unwrap() {
                    ServiceMsg::Ping { nonce } => {
                        agent.send(&AgentMsg::Pong { nonce }).await.unwrap()
                    }
                    m @ (ServiceMsg::Blocked { .. }
                    | ServiceMsg::Unblocked
                    | ServiceMsg::BlockWords { .. }) => got.push(m),
                    other => panic!("unexpected {other:?}"),
                }
            }
        })
        .await;
        got
    }

    fn chosen(passage: &str, art: &str) -> BlockWords {
        BlockWords {
            passage: passage.into(),
            reference: "1 Corinthians 10:13".into(),
            source: "BSB".into(),
            art: art.into(),
        }
    }

    fn words_msg(w: &BlockWords) -> ServiceMsg {
        ServiceMsg::BlockWords {
            passage: w.passage.clone(),
            reference: w.reference.clone(),
            source: w.source.clone(),
            art: w.art.clone(),
        }
    }

    fn no_words_msg() -> ServiceMsg {
        ServiceMsg::BlockWords {
            passage: String::new(),
            reference: String::new(),
            source: String::new(),
            art: "none".into(),
        }
    }

    fn blocked(host: &str) -> ServiceMsg {
        ServiceMsg::Blocked {
            host: host.into(),
            category: "member_list".into(),
        }
    }

    /// A blocked front tab gets `Blocked` once (not again on every resend),
    /// an allowed one gets nothing, and moving on gets `Unblocked`.
    #[tokio::test]
    async fn a_blocked_tab_is_told_once_and_an_allowed_one_never() {
        let logins = Logins::with(&[("s1", true)]);
        let screen = Arc::new(FakeScreen::default());
        let mut h = Harness::start_blocking(&logins, screen.clone()).await;
        let mut agent = h.connect("s1").await;

        agent.send(&tab("https://fine.example/")).await.unwrap();
        agent.send(&tab("https://fine.example/")).await.unwrap();
        assert!(block_messages(&mut agent, Duration::from_millis(200))
            .await
            .is_empty());

        agent
            .send(&tab("https://www.blocked.example/"))
            .await
            .unwrap();
        agent
            .send(&tab("https://www.blocked.example/"))
            .await
            .unwrap();
        assert_eq!(
            block_messages(&mut agent, Duration::from_millis(300)).await,
            vec![blocked("www.blocked.example")]
        );

        // Another blocked host replaces it.
        agent.send(&tab("https://blocked.example/")).await.unwrap();
        assert_eq!(
            block_messages(&mut agent, Duration::from_millis(200)).await,
            vec![blocked("blocked.example")]
        );

        agent.send(&tab("https://fine.example/")).await.unwrap();
        assert_eq!(
            block_messages(&mut agent, Duration::from_millis(200)).await,
            vec![ServiceMsg::Unblocked]
        );
        // Nothing more for an allowed host that stays allowed.
        agent.send(&tab("")).await.unwrap();
        assert!(block_messages(&mut agent, Duration::from_millis(150))
            .await
            .is_empty());
        h.stop().await;
    }

    /// A tab that isn't a web page (no URL, another scheme) is never decided.
    #[tokio::test]
    async fn only_web_pages_are_decided() {
        let logins = Logins::with(&[("s1", true)]);
        let screen = Arc::new(FakeScreen::default());
        let mut h = Harness::start_blocking(&logins, screen.clone()).await;
        let mut agent = h.connect("s1").await;
        agent.send(&tab("")).await.unwrap();
        agent.send(&tab("file://blocked.example/")).await.unwrap();
        assert!(block_messages(&mut agent, Duration::from_millis(200))
            .await
            .is_empty());
        assert!(screen.decided.lock().unwrap().is_empty());
        h.stop().await;
    }

    /// Only the agent whose tab is blocked is told, never another session's.
    #[tokio::test]
    async fn only_that_agent_is_told() {
        let logins = Logins::with(&[("s1", true), ("s2", false)]);
        let screen = Arc::new(FakeScreen::default());
        let mut h = Harness::start_blocking(&logins, screen).await;
        let mut a1 = h.connect("s1").await;
        let mut a2 = h.connect("s2").await;
        a2.send(&tab("https://blocked.example/")).await.unwrap();
        assert_eq!(
            block_messages(&mut a2, Duration::from_millis(200)).await,
            vec![blocked("blocked.example")]
        );
        assert!(block_messages(&mut a1, Duration::from_millis(100))
            .await
            .is_empty());
        h.stop().await;
    }

    /// A tab that stays open is decided again when the list changes.
    #[tokio::test]
    async fn a_list_change_reaches_a_tab_that_stays_open() {
        let logins = Logins::with(&[("s1", true)]);
        let screen = Arc::new(FakeScreen::default());
        let mut h = Harness::start_blocking(&logins, screen.clone()).await;
        let mut agent = h.connect("s1").await;
        agent.send(&tab("https://blocked.example/")).await.unwrap();
        assert_eq!(
            block_messages(&mut agent, Duration::from_millis(200)).await,
            vec![blocked("blocked.example")]
        );
        screen.off.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            block_messages(&mut agent, Duration::from_millis(400)).await,
            vec![ServiceMsg::Unblocked]
        );
        screen.off.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            block_messages(&mut agent, Duration::from_millis(400)).await,
            vec![blocked("blocked.example")]
        );
        h.stop().await;
    }

    /// BLOCKING.md §9.1: the words and art the member chose reach an agent
    /// before the `Blocked` that raises its screen, once, and again when
    /// they change or are removed, also under a screen that is already up.
    /// A new connection starts with none and is sent them afresh.
    #[tokio::test]
    async fn the_members_words_reach_the_agent_before_its_screen() {
        let logins = Logins::with(&[("s1", true)]);
        let screen = Arc::new(FakeScreen::default());
        let first = chosen("No temptation has seized you.", "engravings_no_christ");
        screen.choose(Some(first.clone()));
        let mut h = Harness::start_blocking(&logins, screen.clone()).await;
        let mut agent = h.connect("s1").await;
        agent.send(&tab("https://blocked.example/")).await.unwrap();
        assert_eq!(
            screen_messages(&mut agent, Duration::from_millis(300)).await,
            vec![words_msg(&first), blocked("blocked.example")],
            "the words first, then the screen, and neither twice"
        );

        // Other words under the screen that is up: no new `Blocked`.
        let second = chosen("Watch and pray.", "none");
        screen.choose(Some(second.clone()));
        assert_eq!(
            screen_messages(&mut agent, Duration::from_millis(400)).await,
            vec![words_msg(&second)]
        );

        // Removed: the plain screen again.
        screen.choose(None);
        assert_eq!(
            screen_messages(&mut agent, Duration::from_millis(400)).await,
            vec![no_words_msg()]
        );
        assert_eq!(
            screen_messages(&mut agent, Duration::from_millis(300)).await,
            vec![],
            "nothing more while nothing changes"
        );

        // A new connection knows nothing: it is sent the words again, also
        // before it reports any tab.
        screen.choose(Some(second.clone()));
        assert_eq!(
            screen_messages(&mut agent, Duration::from_millis(400)).await,
            vec![words_msg(&second)]
        );
        drop(agent);
        let mut agent = h.connect("s1").await;
        assert_eq!(
            screen_messages(&mut agent, Duration::from_millis(400)).await,
            vec![words_msg(&second)]
        );
        h.stop().await;
    }

    /// An agent from before 0.8.0 can't read `BlockWords` and would drop
    /// its connection on one: it is sent none and draws the plain screen.
    #[tokio::test]
    async fn an_older_agent_is_never_sent_words() {
        let logins = Logins::with(&[("s1", true)]);
        let screen = Arc::new(FakeScreen::default());
        screen.choose(Some(chosen("Be still.", "engravings")));
        let mut h = Harness::start_blocking(&logins, screen.clone()).await;
        let mut agent = h.connect_as("0.7.5-beta.1", "s1").await;
        agent.send(&tab("https://blocked.example/")).await.unwrap();
        assert_eq!(
            block_messages(&mut agent, Duration::from_millis(400)).await,
            vec![blocked("blocked.example")]
        );
        screen.choose(None);
        assert_eq!(
            block_messages(&mut agent, Duration::from_millis(300)).await,
            vec![]
        );
        h.stop().await;
    }

    #[test]
    fn agents_read_block_words_from_0_8() {
        for old in ["0.7.5-beta.1", "0.7.99", "0.1.0", "0.0.9"] {
            assert!(!knows_block_words(old), "{old}");
        }
        for new in ["0.8.0-alpha.1", "0.8.0", "0.10.2", "1.0.0", "2.3.4-rc.1"] {
            assert!(knows_block_words(new), "{new}");
        }
        // Not a release number: a development build, which is current.
        for dev in ["test-agent", "", "dev", "0"] {
            assert!(knows_block_words(dev), "{dev:?}");
        }
    }

    /// Words an agent would refuse are sent as none, never as they are.
    #[test]
    fn words_an_agent_would_refuse_are_sent_as_none() {
        let good = chosen("Be still.", "engravings");
        assert_eq!(block_words_msg(Some(&good)), words_msg(&good));
        assert_eq!(block_words_msg(None), no_words_msg());
        for bad in [
            chosen("two\nlines", "none"),
            chosen("Be still.", "Not A Set"),
        ] {
            assert_eq!(block_words_msg(Some(&bad)), no_words_msg());
        }
        for m in [block_words_msg(Some(&good)), no_words_msg()] {
            assert!(faro_ipc::codec::encode(&m).is_ok(), "an agent takes it");
        }
    }

    /// The agent's counts are taken only while it was told to draw the
    /// block screen.
    #[tokio::test]
    async fn the_block_screen_is_counted_only_while_blocked() {
        let logins = Logins::with(&[("s1", true)]);
        let screen = Arc::new(FakeScreen::default());
        let mut h = Harness::start_blocking(&logins, screen.clone()).await;
        let mut agent = h.connect("s1").await;
        agent.send(&AgentMsg::BlockScreenShown).await.unwrap();
        agent.send(&AgentMsg::BlockScreenWentBack).await.unwrap();
        serve_for(&mut agent, Duration::from_millis(150)).await;
        assert_eq!(screen.shown.load(std::sync::atomic::Ordering::SeqCst), 0);

        agent.send(&tab("https://blocked.example/")).await.unwrap();
        let _ = block_messages(&mut agent, Duration::from_millis(150)).await;
        agent.send(&AgentMsg::BlockScreenShown).await.unwrap();
        agent.send(&AgentMsg::BlockScreenWentBack).await.unwrap();
        serve_for(&mut agent, Duration::from_millis(150)).await;
        assert_eq!(screen.shown.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            screen.went_back.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        h.stop().await;
    }

    fn busy(idle_secs: u64) -> AgentMsg {
        AgentMsg::Session {
            idle_secs,
            locked: false,
            display_asleep: false,
        }
    }

    /// DSK-4 (#210): a session in use that is not the one at the screen is
    /// captured along with it, and answers as `SessionFrames` carrying its
    /// own account and foreground.
    #[tokio::test]
    async fn a_session_in_use_besides_the_target_is_captured_too() {
        let logins = Logins::with(&[("s1", true), ("s2", false)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut a1 = h.connect("s1").await;
        h.until(|e| target_is(e, Some("s1"))).await;
        let mut a2 = h.connect("s2").await;
        a2.send(&AgentMsg::Foreground {
            app: Some(faro_proto::body::AppInfo {
                id: "com.example.editor".into(),
                name: None,
            }),
            title: Some("notes".into()),
        })
        .await
        .unwrap();
        a2.send(&busy(3)).await.unwrap();
        a1.send(&busy(1)).await.unwrap();
        // Only the target's state reaches the core, and the target stays.
        match h.until(|e| matches!(e, SourceEvent::Session { .. })).await {
            SourceEvent::Session { idle_secs, .. } => assert_eq!(idle_secs, 1),
            other => panic!("unexpected {other:?}"),
        }

        h.cmd
            .send(SourceCommand::CaptureNow(
                faro_ipc::CaptureReason::Scheduled,
            ))
            .await
            .unwrap();
        serve_until(&mut a1, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
        serve_until(&mut a2, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
        for a in [&mut a1, &mut a2] {
            a.send(&AgentMsg::Frames {
                captured_at_mono_ms: 2,
                frames: vec![wire_frame()],
            })
            .await
            .unwrap();
        }
        // The two answers come over two connections, so the source may
        // handle either first: take both, each once, in whichever order.
        let (mut at_screen, mut in_use) = (None, None);
        while at_screen.is_none() || in_use.is_none() {
            match h.next().await {
                SourceEvent::Frames(f) => {
                    assert!(at_screen.replace(f).is_none(), "the target's frames twice");
                }
                e @ SourceEvent::SessionFrames { .. } => {
                    assert!(in_use.replace(e).is_none(), "a session's frames twice");
                }
                _ => {}
            }
        }
        assert_eq!(at_screen.map(|f| f.len()), Some(1));
        match in_use {
            Some(SourceEvent::SessionFrames {
                session,
                account,
                frames,
                context,
            }) => {
                assert_eq!((session.as_str(), account.as_str()), ("s2", "acct-s2"));
                assert_eq!(frames.len(), 1);
                assert_eq!(
                    context.app.map(|a| a.id).as_deref(),
                    Some("com.example.editor")
                );
                assert_eq!(context.window_title.as_deref(), Some("notes"));
            }
            other => panic!("unexpected {other:?}"),
        }
        // A session that did not answer in time, or failed, is no one's
        // concern but its own: nothing reaches the core.
        h.cmd
            .send(SourceCommand::CaptureNow(
                faro_ipc::CaptureReason::Scheduled,
            ))
            .await
            .unwrap();
        serve_until(&mut a1, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
        serve_until(&mut a2, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
        a2.send(&AgentMsg::CaptureFailed {
            reason: "no screen".into(),
        })
        .await
        .unwrap();
        a1.send(&AgentMsg::Frames {
            captured_at_mono_ms: 3,
            frames: vec![wire_frame()],
        })
        .await
        .unwrap();
        match h.next().await {
            SourceEvent::Frames(_) => {}
            other => panic!("a background session's failure leaked: {other:?}"),
        }
        drop((a1, a2));
        h.stop().await;
    }

    /// A session that is idle, locked or has not said anything is not asked.
    #[tokio::test]
    async fn a_session_not_in_use_is_not_captured() {
        let logins = Logins::with(&[("s1", true), ("s2", false), ("s3", false)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut a1 = h.connect("s1").await;
        h.until(|e| target_is(e, Some("s1"))).await;
        let mut a2 = h.connect("s2").await;
        let mut a3 = h.connect("s3").await;
        a2.send(&busy(IN_USE_IDLE_SECS)).await.unwrap();
        a3.send(&AgentMsg::Session {
            idle_secs: 0,
            locked: true,
            display_asleep: false,
        })
        .await
        .unwrap();
        h.cmd
            .send(SourceCommand::CaptureNow(
                faro_ipc::CaptureReason::Scheduled,
            ))
            .await
            .unwrap();
        serve_until(&mut a1, |m| matches!(m, ServiceMsg::CaptureNow { .. })).await;
        // Both are pinged, and neither is asked to capture (`serve_until`
        // refuses anything else).
        serve_for(&mut a2, Duration::from_millis(300)).await;
        serve_for(&mut a3, Duration::from_millis(300)).await;
        drop((a1, a2, a3));
        h.stop().await;
    }

    /// The capture target is the session at the screen, unless it says it is
    /// not in use while another says it is (a locked console and a Screen
    /// Sharing session in use).
    #[tokio::test]
    async fn the_target_follows_whoever_is_working() {
        let logins = Logins::with(&[("s1", true), ("s2", false)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut a1 = h.connect("s1").await;
        h.until(|e| target_is(e, Some("s1"))).await;
        let mut a2 = h.connect("s2").await;
        a2.send(&busy(0)).await.unwrap();
        a1.send(&busy(0)).await.unwrap();
        // The screen is locked: s2 is the one in use.
        a1.send(&AgentMsg::Session {
            idle_secs: 0,
            locked: true,
            display_asleep: false,
        })
        .await
        .unwrap();
        h.until(|e| target_is(e, Some("s2"))).await;
        // Unlocked again: back to the session at the screen.
        a1.send(&busy(0)).await.unwrap();
        h.until(|e| target_is(e, Some("s1"))).await;
        // Both idle: the session at the screen keeps it.
        a2.send(&busy(IN_USE_IDLE_SECS + 1)).await.unwrap();
        a1.send(&busy(IN_USE_IDLE_SECS + 1)).await.unwrap();
        serve_for(&mut a1, Duration::from_millis(300)).await;
        while let Ok(Some(e)) = tokio::time::timeout(Duration::from_millis(50), h.ev.recv()).await {
            assert!(!target_is(&e, Some("s2")), "{e:?}");
        }
        drop((a1, a2));
        h.stop().await;
    }
    /// Nobody at the screen (the login window) and a session in use over
    /// Screen Sharing: that one is the target.
    #[tokio::test]
    async fn a_session_in_use_is_the_target_when_nobody_is_at_the_screen() {
        let logins = Logins::with(&[("s2", false)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut a2 = h.connect("s2").await;
        a2.send(&busy(2)).await.unwrap();
        h.until(|e| target_is(e, Some("s2"))).await;
        a2.send(&busy(IN_USE_IDLE_SECS)).await.unwrap();
        h.until(|e| target_is(e, None)).await;
        drop(a2);
        h.stop().await;
    }
    /// A token store in memory, keyed by account id and desktop.
    #[derive(Default)]
    struct MemoryTokens(Mutex<BTreeMap<(String, String), String>>);

    /// Every session is on GNOME.
    fn on_gnome() -> DesktopOf {
        Arc::new(|_| Some(Desktop::Gnome))
    }

    impl ScreenCastTokens for MemoryTokens {
        fn load(&self, account: &str, desktop: Desktop) -> Option<String> {
            let key = (account.to_owned(), format!("{desktop:?}"));
            self.0.lock().unwrap().get(&key).cloned()
        }
        fn save(&self, account: &str, desktop: Desktop, token: Option<&str>) {
            let key = (account.to_owned(), format!("{desktop:?}"));
            let mut m = self.0.lock().unwrap();
            match token {
                Some(t) => m.insert(key, t.to_owned()),
                None => m.remove(&key),
            };
        }
    }

    async fn token_sent(agent: &mut AgentConnection<faro_ipc::ClientStream>) -> Option<String> {
        match serve_until(agent, |m| matches!(m, ServiceMsg::ScreenCastToken { .. })).await {
            ServiceMsg::ScreenCastToken { token } => token,
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Wait until the store holds `want` for our account.
    async fn until_kept(store: &MemoryTokens, want: Option<&str>) {
        let account = own_account().to_string();
        for _ in 0..400 {
            if store.load(&account, Desktop::Gnome).as_deref() == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the store never held {:?}", want.is_some());
    }

    #[tokio::test]
    async fn the_screen_cast_token_is_kept_for_the_account_and_handed_back() {
        let store = Arc::new(MemoryTokens::default());
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start_with(&logins, Duration::from_secs(30), {
            let store = store.clone();
            move |s| s.with_screen_cast_tokens(store).with_desktops(on_gnome())
        })
        .await;

        // A new agent is told there is none, so it knows it may ask.
        let mut agent = h.connect("s1").await;
        assert_eq!(token_sent(&mut agent).await, None);

        // The token the desktop gave it is kept, and each newer one
        // replaces it.
        for t in ["token-1", "token-2"] {
            agent
                .send(&AgentMsg::ScreenCastToken {
                    token: Some(t.into()),
                })
                .await
                .unwrap();
            until_kept(&store, Some(t)).await;
        }

        // The next agent of the account gets the latest.
        drop(agent);
        h.until(|e| matches!(e, SourceEvent::AgentDisconnected { .. }))
            .await;
        let mut agent = h.connect("s1").await;
        assert_eq!(token_sent(&mut agent).await.as_deref(), Some("token-2"));

        // Losing it forgets it.
        agent
            .send(&AgentMsg::ScreenCastToken { token: None })
            .await
            .unwrap();
        until_kept(&store, None).await;
        h.stop().await;
    }

    /// The desktop is the service's word, asked when the agent connects.
    #[tokio::test]
    async fn a_screen_cast_token_stays_with_its_desktop() {
        let store = Arc::new(MemoryTokens::default());
        let on = Arc::new(Mutex::new(Some(Desktop::Gnome)));
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start_with(&logins, Duration::from_secs(30), {
            let (store, on) = (store.clone(), on.clone());
            move |s| {
                s.with_screen_cast_tokens(store)
                    .with_desktops(Arc::new(move |_| *on.lock().unwrap()))
            }
        })
        .await;
        let kept = |d| store.load(&own_account().to_string(), d);
        let mut agent = h.connect("s1").await;
        assert_eq!(token_sent(&mut agent).await, None);
        // The next login is on KDE. What the first agent still sends is
        // GNOME's.
        *on.lock().unwrap() = Some(Desktop::Kde);
        let token = Some("from-gnome".to_owned());
        agent
            .send(&AgentMsg::ScreenCastToken { token })
            .await
            .unwrap();
        until_kept(&store, Some("from-gnome")).await;
        for (desktop, held) in [
            (Some(Desktop::Kde), None),
            // X11: no portal, and so no token.
            (None, None),
            (Some(Desktop::Gnome), Some("from-gnome")),
        ] {
            drop(agent);
            h.until(|e| matches!(e, SourceEvent::AgentDisconnected { .. }))
                .await;
            *on.lock().unwrap() = desktop;
            agent = h.connect("s1").await;
            assert_eq!(token_sent(&mut agent).await.as_deref(), held);
        }
        assert_eq!(kept(Desktop::Kde), None);
        h.stop().await;
    }

    #[tokio::test]
    async fn an_agent_cannot_make_the_service_write_tokens_without_end() {
        let store = Arc::new(MemoryTokens::default());
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start_with(&logins, Duration::from_secs(30), {
            let store = store.clone();
            move |s| s.with_screen_cast_tokens(store).with_desktops(on_gnome())
        })
        .await;
        let mut agent = h.connect("s1").await;
        assert_eq!(token_sent(&mut agent).await, None);
        for i in 0..WRITES_PER_CONNECTION + 5 {
            agent
                .send(&AgentMsg::ScreenCastToken {
                    token: Some(format!("token-{i}")),
                })
                .await
                .unwrap();
        }
        let last_kept = format!("token-{}", WRITES_PER_CONNECTION - 1);
        until_kept(&store, Some(&last_kept)).await;
        // The rest are dropped, and the agent stays connected.
        agent
            .send(&AgentMsg::Tamper(faro_proto::body::TamperSignal::VpnActive))
            .await
            .unwrap();
        h.until(|e| matches!(e, SourceEvent::Tamper { .. })).await;
        assert_eq!(
            store
                .load(&own_account().to_string(), Desktop::Gnome)
                .as_deref(),
            Some(last_kept.as_str())
        );
        h.stop().await;
    }

    #[tokio::test]
    async fn without_a_store_a_token_is_neither_sent_nor_kept() {
        let logins = Logins::with(&[("s1", true)]);
        let mut h = Harness::start(&logins, Duration::from_secs(30)).await;
        let mut agent = h.connect("s1").await;
        agent
            .send(&AgentMsg::ScreenCastToken {
                token: Some("token".into()),
            })
            .await
            .unwrap();
        // Ignored, not a violation: the agent is still served, and the
        // only messages it gets are pings (`serve_until` refuses others).
        agent
            .send(&AgentMsg::Tamper(faro_proto::body::TamperSignal::VpnActive))
            .await
            .unwrap();
        h.until(|e| matches!(e, SourceEvent::Tamper { .. })).await;
        serve_for(&mut agent, Duration::from_millis(100)).await;
        h.stop().await;
    }
}
