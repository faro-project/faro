//! Typed messages exchanged between the per-user agent and the privileged
//! service (ARCHITECTURE.md §3.1).
//!
//! **Encoding stability.** Messages are encoded with postcard, which encodes
//! enum variants by *index* and struct fields by *position*. Therefore:
//! variants and fields here are append-only, and any change that is not a
//! pure append at the end of an enum requires bumping
//! [`PROTOCOL_VERSION`](crate::codec::PROTOCOL_VERSION).
//!
//! **Why wire mirrors.** Several `faro-proto` / `faro-platform` types are
//! designed for JSON (`skip_serializing_if`, internally tagged enums) and do
//! not round-trip through a non-self-describing format like postcard. Rather
//! than change those frozen types, each one crossing this boundary is
//! serialized through a private positional mirror (the `compat` module); the
//! public API still uses the canonical types.

use serde::{Deserialize, Serialize};

use faro_platform::{PermissionState, SessionChange};
use faro_proto::body::{AppInfo, BrowserContext, TamperSignal};

use crate::codec::MAX_FRAMES_PER_MESSAGE;
use crate::error::{IpcError, Result};
use crate::status::{MemberStatus, MAX_MEMBER_TEXT, MAX_MEMBER_UNBLOCKS};
use crate::wire_frame::WireFrame;

/// Messages the agent sends to the service.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub enum AgentMsg {
    /// First message on every connection. See [`crate::handshake`].
    Hello {
        protocol_version: u16,
        agent_version: String,
        /// The agent's own pid; cross-checked against the kernel's view of
        /// the socket peer when available.
        pid: u32,
        /// Opaque OS session identifier (`faro_platform::SessionId`).
        session: String,
        /// Login name of the session user.
        user: String,
    },
    /// One capture of every display. Raw pixels only — never an encoded
    /// image format (§3.1, §9). At most [`MAX_FRAMES_PER_MESSAGE`] frames;
    /// use [`AgentMsg::frames_batches`] for machines with more displays.
    Frames {
        /// Monotonic ms since boot at capture time; frames sharing a value
        /// belong to the same capture.
        captured_at_mono_ms: u64,
        /// Capped at [`MAX_FRAMES_PER_MESSAGE`] *while decoding*, not just
        /// by `validate()` afterwards (see the private `frames_capped`
        /// module), so a hostile frame count is refused before allocation.
        #[serde(deserialize_with = "frames_capped::deserialize")]
        frames: Vec<WireFrame>,
    },
    /// The frontmost app and window title changed.
    Foreground {
        #[serde(with = "compat::opt_app_info")]
        app: Option<AppInfo>,
        title: Option<String>,
    },
    /// Browser context from the extension bridge.
    Browser(#[serde(with = "compat::browser_context")] BrowserContext),
    /// Periodic session state snapshot.
    Session {
        idle_secs: u64,
        locked: bool,
        display_asleep: bool,
    },
    /// An edge in session state (lock, sleep, ...).
    SessionChanged(WireSessionChange),
    /// Current OS permission state. `accessibility` is `None` on platforms
    /// without such a permission.
    Permission {
        screen: WirePermissionState,
        accessibility: Option<bool>,
    },
    /// A tamper or context signal observed in the session (§3.7).
    Tamper(#[serde(with = "compat::tamper_signal")] TamperSignal),
    /// A capture was requested or scheduled but failed. The reason is a short
    /// human-readable diagnostic and must not contain screen content.
    CaptureFailed { reason: String },
    /// Reply to [`ServiceMsg::Ping`], echoing its nonce.
    Pong { nonce: u64 },
    /// The agent is exiting deliberately (logout, shutdown request).
    Goodbye,
    /// The person at the screen asked, from the status menu and after
    /// confirming, to tell the member's allies they're reaching out
    /// (GROUPS.md §8.3). The service sends it to the instance once, never
    /// retried, and answers with [`ServiceMsg::ReachOutResult`]. It carries
    /// nothing: the reach out is content-free. At most one is answered at
    /// a time per connection; another sent before the answer is ignored.
    ReachOut,
    /// The agent drew the block screen (docs/BLOCKING.md §9): once each
    /// time it goes from hidden to shown. The service counts it into
    /// `block_screen_summary`; it carries no site.
    BlockScreenShown,
    /// The person used **Go back** on the block screen. Counted like
    /// [`AgentMsg::BlockScreenShown`].
    BlockScreenWentBack,
    /// Linux, a Wayland session captured through the screen-cast portal
    /// (docs/LINUX.md §6.5): the restore token the portal gave the agent
    /// when the screen was shared, which lets the next agent of this
    /// account share it again without the desktop asking. The service
    /// keeps it for the account, in its own state directory, and hands it
    /// back with [`ServiceMsg::ScreenCastToken`]. Each restore makes a new
    /// one, so the agent sends it after every start. `None`: the share was
    /// declined or the token no longer works, so the service forgets the
    /// one it has.
    ///
    /// The token is the account's standing approval to share the screen:
    /// never logged, on either side. At most
    /// [`MAX_SCREEN_CAST_TOKEN`] bytes, with no control characters.
    ScreenCastToken { token: Option<String> },
    /// The condition of this signal, which an agent of the account sent as
    /// [`AgentMsg::Tamper`] earlier, has ended: GNOME's extension is on again,
    /// a monitor can be seen again (PROTOCOL.md §3.7). Only the fields that
    /// name the condition count. An agent doesn't know what the one before it
    /// sent, so it may say this of a condition nobody reported. The service
    /// passes it on only when one was, and takes only a few
    /// (`faro_service::source::agent_tamper`).
    Restored(#[serde(with = "compat::tamper_signal")] TamperSignal),
}

/// Messages the service sends to the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceMsg {
    /// Reply to a valid `Hello`.
    Welcome {
        protocol_version: u16,
        service_version: String,
    },
    /// Capture all displays now and reply with `Frames` (or `CaptureFailed`).
    /// The service owns the schedule (§3.4); the agent never captures on its
    /// own initiative.
    CaptureNow { reason: CaptureReason },
    /// Liveness probe; the agent must answer `Pong { nonce }` promptly.
    Ping { nonce: u64 },
    /// Show a user-visible notice, e.g. the monthly consent notice listing
    /// current allies and the instance operator (§12).
    ShowNotice { title: String, body: String },
    /// The agent should exit.
    Shutdown { reason: ShutdownReason },
    /// What the service is doing, as far as it concerns this session and
    /// this computer, for the agent's status menu. Sent after `Welcome` and
    /// whenever it changes. The agent only shows it: no message changes
    /// any of it. See [`MemberStatus`] for what it may hold.
    Status(MemberStatus),
    /// The answer to [`AgentMsg::ReachOut`], sent only to the connection
    /// that asked.
    ReachOutResult(WireReachOutOutcome),
    /// The front browser's host is on the member's block list
    /// (docs/BLOCKING.md §9): draw the block screen over it. The service
    /// decides, from the `Browser` host the agent sent, with the same
    /// `Filter` as layer 1, and sends this only to that agent, only for a
    /// blocked host, and again only when the host changes. `category` is
    /// the category it is blocked under (`member_list`, `adult`…); the
    /// block screen doesn't show it.
    Blocked { host: String, category: String },
    /// The front tab is no longer on the host named by the last
    /// [`ServiceMsg::Blocked`]: take the block screen away.
    Unblocked,
    /// What the member chose to see on their own block screen
    /// (docs/BLOCKING.md §9.1): the words of the `BlockScreen` that came
    /// with the block list the service holds, after it verified it
    /// (PROTOCOL.md §12.6). The agent keeps the latest for every block
    /// screen it draws on this connection, until the next one; before the
    /// first there are none. An empty `passage` is no words, and `art`
    /// `none` (or a set this agent doesn't know) is no picture, so all
    /// four empty but `art: "none"` clears it.
    ///
    /// The service sends it after `Welcome` and whenever it changes, only
    /// to agents of the member's own sessions, and the agent shows it only
    /// on the block screen: never in the status menu, a notice or a log.
    /// The bounds are [`faro_proto::screen::validate_words`]'s, the same as
    /// a signed `BlockScreen`'s.
    BlockWords {
        passage: String,
        reference: String,
        source: String,
        art: String,
    },
    /// Linux (docs/LINUX.md §6.5): the screen-cast restore token the
    /// service holds for this agent's account, or `None` when it holds
    /// none. Sent once, right after `Welcome`, only by a service that
    /// keeps tokens (Linux), so the agent of a portal session knows
    /// whether to restore or to ask before it opens the portal. See
    /// [`AgentMsg::ScreenCastToken`] for the bounds; never logged.
    ScreenCastToken { token: Option<String> },
    /// Linux (docs/LINUX.md §7.1): whether the service believes this
    /// session when it says that it is locked. It stops doing so when
    /// someone works behind the lock, and captures again; the agent then
    /// gives the app in front and its title behind the lock too, which it
    /// otherwise keeps back. It holds until the next one, also when the lock
    /// is let go. Sent to the agent captures go to, when it becomes that and
    /// whenever the service changes its mind about a lock, before any
    /// `CaptureNow` that follows from it. Until the first one on a
    /// connection, a lock is believed.
    LockBelieved { believed: bool },
}

/// The longest screen-cast restore token carried
/// ([`AgentMsg::ScreenCastToken`]). The portal's are UUIDs (36 bytes).
pub const MAX_SCREEN_CAST_TOKEN: usize = 256;

/// Whether `token` is one the IPC carries: not empty, at most
/// [`MAX_SCREEN_CAST_TOKEN`] bytes, no control characters.
pub fn valid_screen_cast_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_SCREEN_CAST_TOKEN
        && !token.chars().any(char::is_control)
}

fn check_screen_cast_token(token: Option<&str>) -> Result<()> {
    match token {
        Some(t) if t.len() > MAX_SCREEN_CAST_TOKEN => Err(IpcError::FieldTooLong {
            field: "screen_cast_token",
            len: t.len(),
            max: MAX_SCREEN_CAST_TOKEN,
        }),
        Some(t) if !valid_screen_cast_token(t) => Err(IpcError::BadField {
            field: "screen_cast_token",
            why: "is empty or holds control characters",
        }),
        _ => Ok(()),
    }
}

/// What happened to a reach out ([`AgentMsg::ReachOut`]): the wire mirror
/// of `faro_client::ReachOutOutcome`, which the service maps from the
/// instance's answer. Order is part of the wire format: append only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WireReachOutOutcome {
    /// Sent: this many allies were told.
    Sent { recipients: u32 },
    /// The member has no allies yet, so there is nobody to tell.
    NoAllies,
    /// Already 3 reach outs in the last hour (from a device or the web app).
    TooMany,
    /// The member hasn't approved this computer yet.
    NotApproved,
    /// The instance won't send for this account (disabled, being deleted,
    /// or this computer was removed).
    NotAllowed,
    /// The instance couldn't be reached, or failed, or the service can't
    /// send at all right now: nothing was sent, as far as the service knows.
    Unreachable,
}

/// Why the service asked for a capture (§3.4). Carried so the agent can make
/// cheap decisions (e.g. skip the dHash-unchanged shortcut on `Burst`) and for
/// diagnostics; it never changes what is captured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CaptureReason {
    /// The randomized exponential schedule fired.
    Scheduled,
    /// Burst mode after a borderline/flagged result.
    Burst,
    /// Event trigger: the foreground app changed.
    ForegroundChanged,
    /// Event trigger: a new URL was reported.
    UrlChanged,
    /// Event trigger: a watch-listed DNS domain was resolved.
    WatchedDomain,
    /// The session resumed (unlock / wake).
    SessionResumed,
    /// First capture after the agent connected.
    Startup,
}

/// Why the service is telling the agent to exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShutdownReason {
    /// The service itself is stopping.
    ServiceStopping,
    /// An update is being installed; the agent will be relaunched.
    Updating,
    /// The user session ended.
    SessionEnded,
    /// A newer agent connection for the same session replaced this one.
    Superseded,
    /// The agent's protocol version is not supported.
    IncompatibleVersion,
    /// The agent sent something it should not have.
    ProtocolViolation,
    /// Faro is being uninstalled.
    Uninstalling,
}

/// Wire mirror of [`PermissionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WirePermissionState {
    Granted,
    Denied,
    NotDetermined,
    NotRequired,
}

impl From<PermissionState> for WirePermissionState {
    fn from(p: PermissionState) -> Self {
        match p {
            PermissionState::Granted => WirePermissionState::Granted,
            PermissionState::Denied => WirePermissionState::Denied,
            PermissionState::NotDetermined => WirePermissionState::NotDetermined,
            PermissionState::NotRequired => WirePermissionState::NotRequired,
        }
    }
}

impl From<WirePermissionState> for PermissionState {
    fn from(p: WirePermissionState) -> Self {
        match p {
            WirePermissionState::Granted => PermissionState::Granted,
            WirePermissionState::Denied => PermissionState::Denied,
            WirePermissionState::NotDetermined => PermissionState::NotDetermined,
            WirePermissionState::NotRequired => PermissionState::NotRequired,
        }
    }
}

/// Wire mirror of [`SessionChange`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WireSessionChange {
    Locked,
    Unlocked,
    DisplaySleep,
    DisplayWake,
    SystemSleep,
    SystemWake,
}

impl From<SessionChange> for WireSessionChange {
    fn from(c: SessionChange) -> Self {
        match c {
            SessionChange::Locked => WireSessionChange::Locked,
            SessionChange::Unlocked => WireSessionChange::Unlocked,
            SessionChange::DisplaySleep => WireSessionChange::DisplaySleep,
            SessionChange::DisplayWake => WireSessionChange::DisplayWake,
            SessionChange::SystemSleep => WireSessionChange::SystemSleep,
            SessionChange::SystemWake => WireSessionChange::SystemWake,
        }
    }
}

impl From<WireSessionChange> for SessionChange {
    fn from(c: WireSessionChange) -> Self {
        match c {
            WireSessionChange::Locked => SessionChange::Locked,
            WireSessionChange::Unlocked => SessionChange::Unlocked,
            WireSessionChange::DisplaySleep => SessionChange::DisplaySleep,
            WireSessionChange::DisplayWake => SessionChange::DisplayWake,
            WireSessionChange::SystemSleep => SessionChange::SystemSleep,
            WireSessionChange::SystemWake => SessionChange::SystemWake,
        }
    }
}

impl AgentMsg {
    /// Variant name, safe to log (never includes content).
    pub fn kind(&self) -> &'static str {
        match self {
            AgentMsg::Hello { .. } => "Hello",
            AgentMsg::Frames { .. } => "Frames",
            AgentMsg::Foreground { .. } => "Foreground",
            AgentMsg::Browser(_) => "Browser",
            AgentMsg::Session { .. } => "Session",
            AgentMsg::SessionChanged(_) => "SessionChanged",
            AgentMsg::Permission { .. } => "Permission",
            AgentMsg::Tamper(_) => "Tamper",
            AgentMsg::CaptureFailed { .. } => "CaptureFailed",
            AgentMsg::Pong { .. } => "Pong",
            AgentMsg::Goodbye => "Goodbye",
            AgentMsg::ReachOut => "ReachOut",
            AgentMsg::BlockScreenShown => "BlockScreenShown",
            AgentMsg::BlockScreenWentBack => "BlockScreenWentBack",
            AgentMsg::ScreenCastToken { .. } => "ScreenCastToken",
            AgentMsg::Restored(_) => "Restored",
        }
    }

    /// Split one capture of many displays into as many `Frames` messages as
    /// needed to respect [`MAX_FRAMES_PER_MESSAGE`]. All batches share
    /// `captured_at_mono_ms`, which is how the service regroups them.
    ///
    /// Frames are moved, never copied. Returns an empty vec for no frames.
    pub fn frames_batches(captured_at_mono_ms: u64, frames: Vec<WireFrame>) -> Vec<AgentMsg> {
        let mut out = Vec::with_capacity(frames.len().div_ceil(MAX_FRAMES_PER_MESSAGE));
        let mut iter = frames.into_iter().peekable();
        while iter.peek().is_some() {
            let batch: Vec<WireFrame> = iter.by_ref().take(MAX_FRAMES_PER_MESSAGE).collect();
            out.push(AgentMsg::Frames {
                captured_at_mono_ms,
                frames: batch,
            });
        }
        out
    }
}

impl ServiceMsg {
    /// Variant name, safe to log.
    pub fn kind(&self) -> &'static str {
        match self {
            ServiceMsg::Welcome { .. } => "Welcome",
            ServiceMsg::CaptureNow { .. } => "CaptureNow",
            ServiceMsg::Ping { .. } => "Ping",
            ServiceMsg::ShowNotice { .. } => "ShowNotice",
            ServiceMsg::Shutdown { .. } => "Shutdown",
            ServiceMsg::Status(_) => "Status",
            ServiceMsg::ReachOutResult(_) => "ReachOutResult",
            ServiceMsg::Blocked { .. } => "Blocked",
            ServiceMsg::Unblocked => "Unblocked",
            ServiceMsg::BlockWords { .. } => "BlockWords",
            ServiceMsg::ScreenCastToken { .. } => "ScreenCastToken",
            ServiceMsg::LockBelieved { .. } => "LockBelieved",
        }
    }
}

/// Deserialize `Frames::frames` with the frame-count cap enforced up front.
///
/// Why not just `validate()` after decoding: the smallest encoded
/// `WireFrame` is 5 bytes but occupies 40 bytes in memory, so a max-size
/// payload of ~1.9 M empty frames made the privileged service allocate
/// ~200 MB (≈ 21× the payload cap) and spend a second building and zeroizing
/// them before `validate()` rejected the message — defeating the point of
/// the payload cap, which is to bound what one hostile peer can make the
/// service allocate. Postcard announces the sequence length first, so we
/// refuse an over-long sequence before decoding a single element (and also
/// count elements, for formats without a length hint).
///
/// The serde error type cannot carry a typed reason through postcard, so the
/// rejected count is parked in a thread-local that
/// [`codec::decode_payload`](crate::codec::decode_payload) turns back into
/// [`IpcError::TooManyFrames`]. Decoding is synchronous on one thread, so the
/// value can't leak between messages; `decode_payload` clears it before and
/// after every decode.
pub(crate) mod frames_capped {
    use std::cell::Cell;
    use std::fmt;

    use serde::de::{Deserializer, SeqAccess, Visitor};

    use crate::codec::MAX_FRAMES_PER_MESSAGE;
    use crate::wire_frame::WireFrame;

    thread_local! {
        static OVER_CAP: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// Take (and clear) the frame count of the last over-cap sequence seen
    /// on this thread.
    pub(crate) fn take_over_cap() -> Option<usize> {
        OVER_CAP.with(Cell::take)
    }

    fn reject<E: serde::de::Error>(count: usize) -> E {
        OVER_CAP.with(|c| c.set(Some(count)));
        E::invalid_length(count, &FramesVisitor)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<WireFrame>, D::Error> {
        d.deserialize_seq(FramesVisitor)
    }

    struct FramesVisitor;

    impl<'de> Visitor<'de> for FramesVisitor {
        type Value = Vec<WireFrame>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "at most {MAX_FRAMES_PER_MESSAGE} frames")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let hint = seq.size_hint();
            if let Some(n) = hint {
                if n > MAX_FRAMES_PER_MESSAGE {
                    return Err(reject(n));
                }
            }
            // At most MAX_FRAMES_PER_MESSAGE slots, so this never grows; and
            // growing a Vec<WireFrame> would only move pointers, not pixels.
            let mut out = Vec::with_capacity(hint.unwrap_or(0).min(MAX_FRAMES_PER_MESSAGE));
            while let Some(frame) = seq.next_element::<WireFrame>()? {
                if out.len() == MAX_FRAMES_PER_MESSAGE {
                    // `frame` and `out` drop here, zeroizing their pixels.
                    return Err(reject(MAX_FRAMES_PER_MESSAGE + 1));
                }
                out.push(frame);
            }
            Ok(out)
        }
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::AgentMsg {}
    impl Sealed for super::ServiceMsg {}
    impl Sealed for crate::enroll::EnrollRequest {}
    impl Sealed for crate::enroll::EnrollResponse {}
}

/// A message type the codec can carry. Sealed: only [`AgentMsg`] and
/// [`ServiceMsg`] go on the agent's session wire, and
/// [`EnrollRequest`](crate::EnrollRequest) and
/// [`EnrollResponse`](crate::EnrollResponse) on the enroll socket.
pub trait WireMessage:
    Serialize + for<'de> Deserialize<'de> + std::fmt::Debug + sealed::Sealed
{
    /// Semantic checks beyond what the type system enforces. Run before
    /// encoding (so we never send what the peer would reject) and after
    /// decoding (so the receiver never acts on an invalid message).
    fn validate(&self) -> Result<()>;

    /// Variant name, safe to log.
    fn kind_name(&self) -> &'static str;
}

impl WireMessage for AgentMsg {
    fn validate(&self) -> Result<()> {
        if let AgentMsg::Frames { frames, .. } = self {
            if frames.len() > MAX_FRAMES_PER_MESSAGE {
                return Err(IpcError::TooManyFrames {
                    count: frames.len(),
                    max: MAX_FRAMES_PER_MESSAGE,
                });
            }
            for f in frames {
                f.check()?;
            }
        }
        if let AgentMsg::ScreenCastToken { token } = self {
            check_screen_cast_token(token.as_deref())?;
        }
        Ok(())
    }

    fn kind_name(&self) -> &'static str {
        self.kind()
    }
}

impl WireMessage for ServiceMsg {
    fn validate(&self) -> Result<()> {
        if let ServiceMsg::ScreenCastToken { token } = self {
            check_screen_cast_token(token.as_deref())?;
        }
        if let ServiceMsg::BlockWords {
            passage,
            reference,
            source,
            art,
        } = self
        {
            faro_proto::screen::validate_words(passage, reference, source, art)
                .map_err(IpcError::InvalidBlockWords)?;
        }
        if let ServiceMsg::Status(s) = self {
            for (field, text) in [
                ("service_version", &s.service_version),
                ("instance_name", &s.instance_name),
                ("instance_url", &s.instance_url),
            ] {
                if text.len() > MAX_MEMBER_TEXT {
                    return Err(IpcError::FieldTooLong {
                        field,
                        len: text.len(),
                        max: MAX_MEMBER_TEXT,
                    });
                }
            }
            if s.unblocks_waiting_ms.len() > MAX_MEMBER_UNBLOCKS {
                return Err(IpcError::FieldTooLong {
                    field: "unblocks_waiting_ms",
                    len: s.unblocks_waiting_ms.len(),
                    max: MAX_MEMBER_UNBLOCKS,
                });
            }
        }
        Ok(())
    }

    fn kind_name(&self) -> &'static str {
        self.kind()
    }
}

/// Positional (postcard-safe) mirrors of `faro-proto` types whose serde
/// attributes assume a self-describing format.
///
/// * `AppInfo` / `BrowserContext` use `skip_serializing_if` on `Option`
///   fields: postcard would omit the field on encode but still expect it on
///   decode, desynchronizing the stream.
/// * `TamperSignal` is internally tagged (`#[serde(tag = "signal")]`), which
///   requires `deserialize_any`, which postcard does not support.
///
/// Conversions are exhaustive matches, so adding a variant/field upstream is
/// a compile error here rather than a silent wire change.
mod compat {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct WireAppInfo {
        id: String,
        name: Option<String>,
    }

    pub mod opt_app_info {
        use super::*;

        pub fn serialize<S: serde::Serializer>(
            v: &Option<AppInfo>,
            s: S,
        ) -> std::result::Result<S::Ok, S::Error> {
            let mirror = v.as_ref().map(|a| WireAppInfo {
                id: a.id.clone(),
                name: a.name.clone(),
            });
            mirror.serialize(s)
        }

        pub fn deserialize<'de, D: serde::Deserializer<'de>>(
            d: D,
        ) -> std::result::Result<Option<AppInfo>, D::Error> {
            let mirror = Option::<WireAppInfo>::deserialize(d)?;
            Ok(mirror.map(|m| AppInfo {
                id: m.id,
                name: m.name,
            }))
        }
    }

    #[derive(Serialize, Deserialize)]
    struct WireBrowserContext {
        url: Option<String>,
        title: Option<String>,
        incognito: bool,
    }

    pub mod browser_context {
        use super::*;

        pub fn serialize<S: serde::Serializer>(
            v: &BrowserContext,
            s: S,
        ) -> std::result::Result<S::Ok, S::Error> {
            let BrowserContext {
                url,
                title,
                incognito,
            } = v;
            WireBrowserContext {
                url: url.clone(),
                title: title.clone(),
                incognito: *incognito,
            }
            .serialize(s)
        }

        pub fn deserialize<'de, D: serde::Deserializer<'de>>(
            d: D,
        ) -> std::result::Result<BrowserContext, D::Error> {
            let m = WireBrowserContext::deserialize(d)?;
            Ok(BrowserContext {
                url: m.url,
                title: m.title,
                incognito: m.incognito,
            })
        }
    }

    /// Externally tagged, positional mirror of [`TamperSignal`]. Order is part
    /// of the wire format: append only.
    #[derive(Serialize, Deserialize)]
    enum WireTamperSignal {
        /// Without `never_granted`: only the service knows whether it saw
        /// the permission granted on this enrollment, so it decides that
        /// itself, and an agent's signal always arrives as `false`.
        PermissionRevoked {
            permission: String,
        },
        AgentKilledRepeatedly {
            count: u32,
            window_secs: u64,
        },
        IntegrityFailure {
            component: String,
        },
        ClockManipulation {
            wall_delta_ms: i64,
            mono_delta_ms: i64,
        },
        WaylandTokenLost,
        CaptureFailing {
            consecutive_failures: u32,
        },
        BrowserWithoutExtension {
            browser: String,
        },
        VpnActive,
        VirtualMachine,
        RemoteDesktop,
        UnmonitoredUserSession {
            user: String,
        },
        WindowHiddenFromCapture {
            app: String,
        },
        /// `CaptureFailing` with `one_display`. A variant of its own, since
        /// a field can't be added to one here.
        DisplayCaptureFailing {
            consecutive_failures: u32,
        },
        UnsupportedDesktop {
            desktop: String,
        },
    }

    /// The iPhone-only signals have no wire form: an agent never sends them.
    impl TryFrom<&TamperSignal> for WireTamperSignal {
        type Error = &'static str;

        fn try_from(t: &TamperSignal) -> std::result::Result<Self, Self::Error> {
            use TamperSignal as T;
            use WireTamperSignal as W;
            Ok(match t.clone() {
                T::PermissionRevoked { permission, .. } => W::PermissionRevoked { permission },
                T::AgentKilledRepeatedly { count, window_secs } => {
                    W::AgentKilledRepeatedly { count, window_secs }
                }
                T::IntegrityFailure { component } => W::IntegrityFailure { component },
                T::ClockManipulation {
                    wall_delta_ms,
                    mono_delta_ms,
                } => W::ClockManipulation {
                    wall_delta_ms,
                    mono_delta_ms,
                },
                T::WaylandTokenLost => W::WaylandTokenLost,
                T::CaptureFailing {
                    consecutive_failures,
                    one_display: false,
                } => W::CaptureFailing {
                    consecutive_failures,
                },
                T::CaptureFailing {
                    consecutive_failures,
                    one_display: true,
                } => W::DisplayCaptureFailing {
                    consecutive_failures,
                },
                T::BrowserWithoutExtension { browser } => W::BrowserWithoutExtension { browser },
                T::VpnActive => W::VpnActive,
                T::VirtualMachine => W::VirtualMachine,
                T::RemoteDesktop => W::RemoteDesktop,
                T::UnmonitoredUserSession { user } => W::UnmonitoredUserSession { user },
                T::WindowHiddenFromCapture { app } => W::WindowHiddenFromCapture { app },
                T::UnsupportedDesktop { desktop } => W::UnsupportedDesktop { desktop },
                T::ScreenTimeRevoked
                | T::FilterOff { .. }
                | T::SettingsCleared
                | T::DohDropped
                | T::OtherVpn
                | T::JailbreakSuspected => return Err("iPhone-only tamper signal"),
                T::BatteryOptimizationOn | T::UsbDebuggingOn => {
                    return Err("Android-only tamper signal")
                }
                // The service raises these itself (docs/BLOCKING.md §11).
                T::FilterBypassed | T::HostsOverride => return Err("service-only tamper signal"),
            })
        }
    }

    impl From<WireTamperSignal> for TamperSignal {
        fn from(w: WireTamperSignal) -> Self {
            use TamperSignal as T;
            use WireTamperSignal as W;
            match w {
                W::PermissionRevoked { permission } => T::PermissionRevoked {
                    permission,
                    never_granted: false,
                },
                W::AgentKilledRepeatedly { count, window_secs } => {
                    T::AgentKilledRepeatedly { count, window_secs }
                }
                W::IntegrityFailure { component } => T::IntegrityFailure { component },
                W::ClockManipulation {
                    wall_delta_ms,
                    mono_delta_ms,
                } => T::ClockManipulation {
                    wall_delta_ms,
                    mono_delta_ms,
                },
                W::WaylandTokenLost => T::WaylandTokenLost,
                W::CaptureFailing {
                    consecutive_failures,
                } => T::CaptureFailing {
                    consecutive_failures,
                    one_display: false,
                },
                W::DisplayCaptureFailing {
                    consecutive_failures,
                } => T::CaptureFailing {
                    consecutive_failures,
                    one_display: true,
                },
                W::BrowserWithoutExtension { browser } => T::BrowserWithoutExtension { browser },
                W::VpnActive => T::VpnActive,
                W::VirtualMachine => T::VirtualMachine,
                W::RemoteDesktop => T::RemoteDesktop,
                W::UnmonitoredUserSession { user } => T::UnmonitoredUserSession { user },
                W::WindowHiddenFromCapture { app } => T::WindowHiddenFromCapture { app },
                W::UnsupportedDesktop { desktop } => T::UnsupportedDesktop { desktop },
            }
        }
    }

    pub mod tamper_signal {
        use super::*;

        pub fn serialize<S: serde::Serializer>(
            v: &TamperSignal,
            s: S,
        ) -> std::result::Result<S::Ok, S::Error> {
            WireTamperSignal::try_from(v)
                .map_err(serde::ser::Error::custom)?
                .serialize(s)
        }

        pub fn deserialize<'de, D: serde::Deserializer<'de>>(
            d: D,
        ) -> std::result::Result<TamperSignal, D::Error> {
            WireTamperSignal::deserialize(d).map(TamperSignal::from)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire_frame::WirePixelFormat;

    fn frame(id: u32) -> WireFrame {
        WireFrame::new(1, 1, WirePixelFormat::Rgba8, id, vec![0; 4]).unwrap()
    }

    #[test]
    fn frames_batches_respects_cap_and_order() {
        for n in 0..=(3 * MAX_FRAMES_PER_MESSAGE + 1) {
            let frames: Vec<_> = (0..n as u32).map(frame).collect();
            let batches = AgentMsg::frames_batches(77, frames);
            assert_eq!(batches.len(), n.div_ceil(MAX_FRAMES_PER_MESSAGE));
            let mut ids = Vec::new();
            for b in &batches {
                b.validate().unwrap();
                let AgentMsg::Frames {
                    captured_at_mono_ms,
                    frames,
                } = b
                else {
                    panic!("not a Frames message");
                };
                assert_eq!(*captured_at_mono_ms, 77);
                assert!(!frames.is_empty() && frames.len() <= MAX_FRAMES_PER_MESSAGE);
                ids.extend(frames.iter().map(|f| f.display_id()));
            }
            assert_eq!(ids, (0..n as u32).collect::<Vec<_>>());
        }
    }

    #[test]
    fn validate_rejects_too_many_frames() {
        let msg = AgentMsg::Frames {
            captured_at_mono_ms: 0,
            frames: (0..=MAX_FRAMES_PER_MESSAGE as u32).map(frame).collect(),
        };
        assert!(matches!(
            msg.validate(),
            Err(IpcError::TooManyFrames { .. })
        ));
    }

    #[test]
    fn platform_enum_conversions_roundtrip() {
        for p in [
            PermissionState::Granted,
            PermissionState::Denied,
            PermissionState::NotDetermined,
            PermissionState::NotRequired,
        ] {
            assert_eq!(PermissionState::from(WirePermissionState::from(p)), p);
        }
        for c in [
            SessionChange::Locked,
            SessionChange::Unlocked,
            SessionChange::DisplaySleep,
            SessionChange::DisplayWake,
            SessionChange::SystemSleep,
            SessionChange::SystemWake,
        ] {
            assert_eq!(SessionChange::from(WireSessionChange::from(c)), c);
        }
    }

    /// Variants are appended, never inserted: the ones added since protocol
    /// version 1 keep the indices after every older variant, so an older
    /// peer still decodes every message it knows the same way (no version
    /// bump, see the module docs).
    #[test]
    fn appended_variants_keep_their_indices() {
        let index = |bytes: Vec<u8>| bytes[0];
        assert_eq!(
            index(postcard::to_allocvec(&AgentMsg::Goodbye).unwrap()),
            10
        );
        assert_eq!(
            postcard::to_allocvec(&AgentMsg::ReachOut).unwrap(),
            vec![11]
        );
        assert_eq!(
            index(postcard::to_allocvec(&ServiceMsg::Status(MemberStatus::default())).unwrap()),
            5
        );
        assert_eq!(
            postcard::to_allocvec(&ServiceMsg::ReachOutResult(WireReachOutOutcome::Sent {
                recipients: 2
            }))
            .unwrap(),
            vec![6, 0, 2]
        );
        assert_eq!(
            postcard::to_allocvec(&ServiceMsg::ReachOutResult(
                WireReachOutOutcome::Unreachable
            ))
            .unwrap(),
            vec![6, 5]
        );
        assert_eq!(
            postcard::to_allocvec(&AgentMsg::BlockScreenShown).unwrap(),
            vec![12]
        );
        assert_eq!(
            postcard::to_allocvec(&AgentMsg::BlockScreenWentBack).unwrap(),
            vec![13]
        );
        assert_eq!(
            postcard::to_allocvec(&ServiceMsg::Blocked {
                host: "a.b".into(),
                category: "adult".into()
            })
            .unwrap(),
            vec![7, 3, b'a', b'.', b'b', 5, b'a', b'd', b'u', b'l', b't']
        );
        assert_eq!(
            postcard::to_allocvec(&ServiceMsg::Unblocked).unwrap(),
            vec![8]
        );
        assert_eq!(
            postcard::to_allocvec(&ServiceMsg::BlockWords {
                passage: "Be still.".into(),
                reference: "Ps 46:10".into(),
                source: "".into(),
                art: "none".into(),
            })
            .unwrap(),
            [
                &[9u8, 9][..],
                b"Be still.",
                &[8],
                b"Ps 46:10",
                &[0, 4],
                b"none"
            ]
            .concat()
        );
        assert_eq!(
            postcard::to_allocvec(&AgentMsg::ScreenCastToken { token: None }).unwrap(),
            vec![14, 0]
        );
        assert_eq!(
            postcard::to_allocvec(&ServiceMsg::ScreenCastToken {
                token: Some("ab".into())
            })
            .unwrap(),
            vec![10, 1, 2, b'a', b'b']
        );
        assert_eq!(
            postcard::to_allocvec(&ServiceMsg::LockBelieved { believed: true }).unwrap(),
            vec![11, 1]
        );
        // The signals inside `Tamper`: the whole screen as it always was,
        // and one monitor as the first appended one.
        for (one_display, index) in [(false, 5), (true, 12)] {
            let failing = AgentMsg::Tamper(TamperSignal::CaptureFailing {
                consecutive_failures: 3,
                one_display,
            });
            assert_eq!(postcard::to_allocvec(&failing).unwrap(), vec![7, index, 3]);
        }
        let unsupported = AgentMsg::Tamper(TamperSignal::UnsupportedDesktop {
            desktop: "ab".into(),
        });
        assert_eq!(
            postcard::to_allocvec(&unsupported).unwrap(),
            vec![7, 13, 2, b'a', b'b']
        );
        assert_eq!(
            postcard::to_allocvec(&AgentMsg::Restored(TamperSignal::WaylandTokenLost)).unwrap(),
            vec![15, 4]
        );
    }

    #[test]
    fn screen_cast_tokens_are_bounded() {
        let agent = |t: Option<&str>| AgentMsg::ScreenCastToken {
            token: t.map(str::to_owned),
        };
        let service = |t: Option<&str>| ServiceMsg::ScreenCastToken {
            token: t.map(str::to_owned),
        };
        let longest = "t".repeat(MAX_SCREEN_CAST_TOKEN);
        for ok in [None, Some("0b9c3a5e-7a1e"), Some(longest.as_str())] {
            agent(ok).validate().unwrap();
            service(ok).validate().unwrap();
        }
        let too_long = "t".repeat(MAX_SCREEN_CAST_TOKEN + 1);
        assert!(matches!(
            agent(Some(&too_long)).validate(),
            Err(IpcError::FieldTooLong {
                field: "screen_cast_token",
                ..
            })
        ));
        for bad in ["", "a\nb", "a\u{0}"] {
            assert!(
                matches!(agent(Some(bad)).validate(), Err(IpcError::BadField { .. })),
                "{bad:?}"
            );
            assert!(service(Some(bad)).validate().is_err(), "{bad:?}");
        }
    }

    fn words(passage: &str, reference: &str, source: &str, art: &str) -> ServiceMsg {
        ServiceMsg::BlockWords {
            passage: passage.into(),
            reference: reference.into(),
            source: source.into(),
            art: art.into(),
        }
    }

    /// The words are bounded as a signed `BlockScreen`'s are
    /// (`faro_proto::screen`), in both directions of the codec.
    #[test]
    fn block_words_are_bounded_like_a_block_screen() {
        use faro_proto::screen::{
            BlockScreenError, MAX_PASSAGE_CHARS, MAX_REFERENCE_CHARS, MAX_SOURCE_CHARS,
        };
        for ok in [
            words("", "", "", "none"),
            words(
                "No temptation has seized you except what is common to man.",
                "1 Corinthians 10:13",
                "BSB",
                "engravings_no_christ",
            ),
            words(&"é".repeat(MAX_PASSAGE_CHARS), "", "", "engravings"),
            words("Words of my own & nobody else's.", "", "", "icons_2"),
        ] {
            assert!(ok.validate().is_ok(), "{ok:?}");
            let bytes = crate::codec::encode(&ok).unwrap();
            assert_eq!(crate::codec::decode::<ServiceMsg>(&bytes).unwrap(), ok);
        }
        for (bad, why) in [
            (
                words(&"a".repeat(MAX_PASSAGE_CHARS + 1), "", "", "none"),
                "passage",
            ),
            (
                words("", &"a".repeat(MAX_REFERENCE_CHARS + 1), "", "none"),
                "reference",
            ),
            (
                words("", "", &"a".repeat(MAX_SOURCE_CHARS + 1), "none"),
                "source",
            ),
            (words("two\nlines", "", "", "none"), "passage"),
            (words("hidden\u{202E}", "", "", "none"), "passage"),
            (words("", " ref", "", "none"), "reference"),
            (words("", "", "", ""), "art"),
            (words("", "", "", "Engravings"), "art"),
        ] {
            let e = bad.validate().unwrap_err();
            let field = match &e {
                IpcError::InvalidBlockWords(
                    BlockScreenError::TooLong { field, .. } | BlockScreenError::NotPlain(field),
                ) => *field,
                IpcError::InvalidBlockWords(BlockScreenError::BadArt) => "art",
                other => panic!("{other:?}"),
            };
            assert_eq!(field, why, "{bad:?}");
            assert!(crate::codec::encode(&bad).is_err(), "never sent");
            // Nor taken from the wire.
            let raw = postcard::to_allocvec(&bad).unwrap();
            assert!(matches!(
                crate::codec::decode_payload::<ServiceMsg>(crate::PROTOCOL_VERSION, &raw),
                Err(IpcError::InvalidBlockWords(_))
            ));
            // The error names the field, never the words.
            assert!(!e.to_string().contains("lines"), "{e}");
        }
    }

    /// An agent can't claim a permission was never granted: the service
    /// decides that from its own record, and the field isn't on the wire
    /// (so the wire format is unchanged).
    #[test]
    fn never_granted_is_not_carried() {
        let sent = AgentMsg::Tamper(TamperSignal::PermissionRevoked {
            permission: "screen_recording".into(),
            never_granted: true,
        });
        let old = AgentMsg::Tamper(TamperSignal::PermissionRevoked {
            permission: "screen_recording".into(),
            never_granted: false,
        });
        let bytes = postcard::to_allocvec(&sent).unwrap();
        assert_eq!(bytes, postcard::to_allocvec(&old).unwrap());
        assert_eq!(postcard::from_bytes::<AgentMsg>(&bytes).unwrap(), old);
    }

    /// Documents why the compat mirrors exist: the proto types' JSON-oriented
    /// serde attributes do not survive postcard. If this ever starts passing,
    /// the mirrors could be dropped (with a protocol version bump).
    #[test]
    fn proto_types_are_not_directly_postcard_safe() {
        let ctx = BrowserContext {
            url: None,
            title: Some("t".into()),
            incognito: true,
        };
        let direct = postcard::to_allocvec(&ctx)
            .ok()
            .and_then(|b| postcard::from_bytes::<BrowserContext>(&b).ok());
        assert_ne!(direct, Some(ctx));

        let sig = TamperSignal::VpnActive;
        let direct = postcard::to_allocvec(&sig)
            .ok()
            .and_then(|b| postcard::from_bytes::<TamperSignal>(&b).ok());
        assert_ne!(direct, Some(sig));
    }
}
