//! Where frames and session context come from (ARCHITECTURE.md §3.1).
//!
//! In production the capture side is the per-session **agent**, connected
//! over `faro-ipc` ([`ipc::IpcFrameSource`]: Unix sockets, or named pipes
//! on Windows, where [`win_agents`] also launches the agents, as
//! `linux_agents` does on Linux). Tests, the
//! headless E2E client and development builds can instead drive an
//! [`AgentPlatform`](faro_platform::AgentPlatform) in-process
//! ([`InProcessFrameSource`], e.g. over `faro_platform::synthetic::Script`).
//!
//! A source is an actor: the service sends it [`SourceCommand`]s (capture
//! now, show a notice, shut down) and receives [`SourceEvent`]s. The service
//! owns the schedule (§3.4); a source never captures on its own initiative.
//!
//! **Sessions.** Every OS account is monitored (§3.1), so a source can have
//! one agent per interactive session. It reports each agent's arrival and
//! departure ([`SourceEvent::AgentConnected`] / [`SourceEvent::AgentDisconnected`],
//! for supervision), the list of sessions and whether each has an agent
//! ([`SourceEvent::Sessions`], so the core can raise tamper for a session
//! nobody monitors), and which agent captures ([`SourceEvent::CaptureTarget`]:
//! the agent of the session at the screen). Capture-side events (frames,
//! foreground, idle and lock state, permissions) come from the capture
//! target only; tamper signals come from every agent, labelled with its
//! account. **Sessions in use.** Another session whose agent reports recent
//! input, an unlocked screen and an awake display is in use too (a second
//! account over Screen Sharing or Remote Desktop while the first is at the
//! console), so the source captures from it as well whenever it captures
//! from the target, and answers with [`SourceEvent::SessionFrames`], which
//! carries that session's own account and foreground (ARCHITECTURE.md §3.1).
//!
//! **Privacy.** [`SourceEvent::Frames`] carries unblurred
//! [`Frame`](faro_platform::Frame)s. They are moved, never copied, and are
//! zeroized when dropped (including if a channel is closed with frames still
//! queued). `SourceEvent`'s `Debug` never prints pixels.

// The agent over IPC, its code-signature checks and the OS session list
// are desktop only: Android has no agent process, and captures in-process
// (`crates/faro-android`).
#[cfg(all(any(unix, windows), not(target_os = "android")))]
pub mod agent_tamper;
#[cfg(all(any(unix, windows), not(target_os = "android")))]
pub mod codesign;
mod in_process;
#[cfg(all(any(unix, windows), not(target_os = "android")))]
pub mod ipc;
#[cfg(target_os = "linux")]
pub mod linux_agents;
#[cfg(all(any(unix, windows), not(target_os = "android")))]
pub mod sessions;
#[cfg(windows)]
pub mod win_agents;

pub use in_process::InProcessFrameSource;

use faro_ipc::{CaptureReason, StatusReport, WireReachOutOutcome};
use faro_platform::{Frame, PermissionState, SessionChange};
use faro_proto::body::{AppInfo, BrowserContext, TamperSignal};
use faro_proto::report::DesktopSession;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

/// What an in-process platform's capture returns, as
/// `PlatformError::Unavailable`, when a window kept out of captures is in
/// front and nothing else could be captured
/// ([`SourceEvent::CaptureHidden`]).
pub const HIDDEN_FROM_CAPTURE: &str = "window hidden from capture";

/// Commands from the service to the capture side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceCommand {
    /// Capture every display of the capture target's session now and answer
    /// with `Frames` or `CaptureFailed`.
    CaptureNow(CaptureReason),
    /// Show a user-visible notice (the login notice and the monthly consent
    /// notice, §12) in one session, or in every session if `session` is
    /// `None`.
    ShowNotice {
        session: Option<String>,
        title: String,
        body: String,
    },
    /// Whether `session` is believed when it says that it is locked
    /// (`crate::runtime`'s lock account), for the agent of that session:
    /// behind a lock that isn't, it must name the app in front again. Only a
    /// source whose agents keep it back has a use for it (Linux).
    LockBelieved { session: String, believed: bool },
    /// Stop: tell the agents the service is stopping and return.
    Shutdown,
}

/// One interactive session, as a source sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStatus {
    /// The session id agents send in `Hello` (`uid:<uid>`, `wts:<id>` on
    /// Windows).
    pub id: String,
    /// The account's short name (the label in events, §3.6).
    pub account: String,
    /// At the screen right now.
    pub active: bool,
    /// Its agent is connected, and is known to see the session that is in
    /// use (`SessionEntry::obscured`).
    pub agent: bool,
    /// What kind of session it is, where there is more than one (Linux).
    pub kind: Option<DesktopSession>,
}

/// The agent captures go to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureTarget {
    pub session: String,
    /// Empty if the source does not know the account.
    pub account: String,
}

/// Events from the capture side.
pub enum SourceEvent {
    /// A session's agent completed the handshake.
    AgentConnected {
        session: String,
        account: String,
        agent_version: String,
    },
    /// A session's agent went away. `expected` is true only when the source
    /// itself saw the agent's session end (logout), or the service stopped
    /// the agent to start another; an agent saying goodbye
    /// while its session continues, a dropped connection, a protocol failure
    /// and a missed ping are all unexpected (§3.7).
    AgentDisconnected {
        session: String,
        account: String,
        reason: String,
        expected: bool,
    },
    /// The interactive sessions right now, sent whenever the list or an
    /// agent's presence changes. Sources that cannot list sessions (the
    /// in-process platform, which is always connected) never send it.
    Sessions(Vec<SessionStatus>),
    /// Captures now go to (and capture-side events come from) this agent;
    /// `None`: no agent can capture (nobody at the screen, or the agent of
    /// the session at the screen is not connected).
    CaptureTarget(Option<CaptureTarget>),
    /// The answer to a `CaptureNow`: one frame per display.
    Frames(Vec<Frame>),
    /// A session in use that is not the capture target answered the capture
    /// the source asked of it, together with the target's. The frames are
    /// rated like the target's, with this session's foreground, and a flag
    /// carries its account. A capture of such a session that fails is not
    /// reported to the core: it is not the capture target, and a session
    /// kept running in the background (Windows) cannot always be captured.
    SessionFrames {
        session: String,
        account: String,
        frames: Vec<Frame>,
        /// What the session's agent last said about its foreground.
        context: faro_detect::ContextSignals,
    },
    /// A requested capture failed. Never contains screen content.
    CaptureFailed {
        reason: String,
    },
    /// A requested capture saw only a window that keeps itself out of
    /// captures (Android's `FLAG_SECURE`: the screenshot is refused). The
    /// source reports the window as a tamper signal itself, after its own
    /// debounce, so the core counts this as a failed capture but not
    /// towards `capture_failing` (one cause, one signal: ARCHITECTURE.md
    /// §3.7). Only the in-process source produces it, from a platform
    /// error reading [`HIDDEN_FROM_CAPTURE`].
    CaptureHidden,
    Foreground {
        app: Option<AppInfo>,
        title: Option<String>,
    },
    Browser(BrowserContext),
    Session {
        idle_secs: u64,
        locked: bool,
        display_asleep: bool,
    },
    SessionChanged(SessionChange),
    Permission {
        screen: PermissionState,
        accessibility: Option<bool>,
    },
    /// A tamper or context signal from an agent, with its session's account
    /// (`None` if unknown) and the session, for a signal about the session
    /// itself (`None` if the source has only one). From an IPC agent, only the signals
    /// [`agent_tamper`] lets through, with their text bounded.
    Tamper {
        signal: TamperSignal,
        account: Option<String>,
        session: Option<String>,
    },
    /// The condition of `signal`, reported earlier, has ended (Android's
    /// web filter on again): a `restored` event (PROTOCOL.md §3.7). Of the
    /// conditions the core keeps account of (`runtime::core`'s
    /// `agent_condition`), it passes on only one that was reported.
    Restored {
        signal: TamperSignal,
        account: Option<String>,
    },
}

impl fmt::Debug for SourceEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SourceEvent::AgentConnected {
                session,
                account,
                agent_version,
            } => f
                .debug_struct("AgentConnected")
                .field("session", session)
                .field("account", account)
                .field("agent_version", agent_version)
                .finish(),
            SourceEvent::AgentDisconnected {
                session,
                account,
                reason,
                expected,
            } => f
                .debug_struct("AgentDisconnected")
                .field("session", session)
                .field("account", account)
                .field("reason", reason)
                .field("expected", expected)
                .finish(),
            SourceEvent::Sessions(s) => f.debug_tuple("Sessions").field(s).finish(),
            SourceEvent::CaptureTarget(t) => f.debug_tuple("CaptureTarget").field(t).finish(),
            SourceEvent::Frames(frames) => write!(f, "Frames({} frames)", frames.len()),
            SourceEvent::SessionFrames {
                session, frames, ..
            } => write!(f, "SessionFrames({session}, {} frames)", frames.len()),
            SourceEvent::CaptureFailed { reason } => f
                .debug_struct("CaptureFailed")
                .field("reason", reason)
                .finish(),
            SourceEvent::CaptureHidden => f.write_str("CaptureHidden"),
            // Window titles and URLs are sensitive; keep them out of logs.
            SourceEvent::Foreground { app, .. } => f
                .debug_struct("Foreground")
                .field("app", &app.as_ref().map(|a| &a.id))
                .finish_non_exhaustive(),
            SourceEvent::Browser(_) => f.write_str("Browser(..)"),
            SourceEvent::Session {
                idle_secs,
                locked,
                display_asleep,
            } => f
                .debug_struct("Session")
                .field("idle_secs", idle_secs)
                .field("locked", locked)
                .field("display_asleep", display_asleep)
                .finish(),
            SourceEvent::SessionChanged(c) => f.debug_tuple("SessionChanged").field(c).finish(),
            SourceEvent::Permission {
                screen,
                accessibility,
            } => f
                .debug_struct("Permission")
                .field("screen", screen)
                .field("accessibility", accessibility)
                .finish(),
            SourceEvent::Tamper {
                signal,
                account,
                session,
            } => f
                .debug_struct("Tamper")
                .field("signal", signal)
                .field("account", account)
                .field("session", session)
                .finish(),
            SourceEvent::Restored { signal, account } => f
                .debug_struct("Restored")
                .field("signal", &signal.name())
                .field("account", account)
                .finish(),
        }
    }
}

/// Sends the member's reach out to the instance (`faro_client::reach_out`):
/// one request per call, never retried, answered with what happened. The
/// runtime makes it from its device client; a source with agents calls it
/// when one asks (`AgentMsg::ReachOut`), off its own loop.
pub type ReachOut =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = WireReachOutOutcome> + Send>> + Send + Sync>;

/// What a source with agents asks of the service's block screen side
/// (docs/BLOCKING.md §9; `runtime::screen::LayerTwo`). The agent never holds
/// the block list: the service decides, here.
pub trait BlockScreenHost: Send + Sync {
    /// Whether `host` (the front tab's) is blocked: the category it is
    /// blocked under, or `None` for an allowed host. Nothing is kept for
    /// an allowed host.
    fn decide(&self, host: &str) -> Option<String>;
    /// An agent drew the block screen.
    fn shown(&self);
    /// The person used **Go back**.
    fn went_back(&self);
    /// Layer 1 blocked a lookup of `name` (lowercased, no trailing dot):
    /// the bypass check (BLOCKING.md §11) needs it. Only for a host whose
    /// DNS filter lives outside the service's own resolver (Android's VPN,
    /// in the app); the default hears nothing.
    fn layer1_blocked(&self, _name: &str) {}
    /// Whether that DNS filter is running now. Bypasses are only checked
    /// while it is.
    fn set_layer1_running(&self, _running: bool) {}
    /// The words and art the member chose for their own block screen
    /// (BLOCKING.md §9.1), for the list in force, or `None`: drawn with
    /// the block screen and nowhere else. The default has none.
    fn words(&self) -> Option<crate::runtime::BlockWords> {
        None
    }
    /// Follows [`Self::words`]: changes when the words do (after the block
    /// list state is saved). `None` from a host that has no words to give.
    fn words_feed(&self) -> Option<watch::Receiver<Option<crate::runtime::BlockWords>>> {
        None
    }
}

/// The channels a running source uses.
pub struct SourceIo {
    /// Closed (returns `None`) when the service is gone: the source must
    /// then stop.
    pub commands: mpsc::Receiver<SourceCommand>,
    pub events: mpsc::Sender<SourceEvent>,
    /// The service's latest status report (`None` until the first). A
    /// source with agents sends each one its
    /// [`MemberStatus`](faro_ipc::MemberStatus) view of it
    /// (`ServiceMsg::Status`); others ignore it.
    pub status: watch::Receiver<Option<Arc<StatusReport>>>,
    /// How an agent's reach out is sent. `None` (tests, sources driven
    /// without a service): every reach out is answered `Unreachable`, and
    /// nothing is sent.
    pub reach_out: Option<ReachOut>,
    /// Decides which front-tab hosts get a block screen, and counts it.
    /// `None` (tests, sources driven without a service): no agent is ever
    /// sent `Blocked`.
    pub block_screen: Option<Arc<dyn BlockScreenHost>>,
}

impl SourceIo {
    /// The channels with a status feed that never changes (tests, and
    /// sources driven without a service).
    pub fn new(commands: mpsc::Receiver<SourceCommand>, events: mpsc::Sender<SourceEvent>) -> Self {
        let (_tx, status) = watch::channel(None);
        SourceIo {
            commands,
            events,
            status,
            reach_out: None,
            block_screen: None,
        }
    }
}

/// A boxed, sendable future.
pub type BoxFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// The capture side of the service. See the module docs.
pub trait FrameSource: Send + 'static {
    /// Run until [`SourceCommand::Shutdown`] or until the command channel
    /// closes. The service spawns the returned future.
    fn run(self: Box<Self>, io: SourceIo) -> BoxFuture;

    /// Short name for logs.
    fn name(&self) -> &'static str;

    /// The OS permission captures need, as `permission_revoked` names it:
    /// Screen Recording on desktops, the accessibility service on Android.
    fn capture_permission(&self) -> &'static str {
        crate::runtime::SCREEN_RECORDING
    }
}
