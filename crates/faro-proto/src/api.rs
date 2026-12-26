//! HTTP API request/response types (ARCHITECTURE.md §4.5).

use crate::encoding::{
    b64, Canonical, EncPublicKey, Hash32, LinkNonce, LinkTag, SignPublicKey, Signature,
};
use crate::event::{EventHeader, EventKind, SignedEvent, Urgency};
use crate::ids::{DeviceId, InstanceId, UserId};
use crate::keys::{
    AccountPublicKeys, DeviceEndorsement, KeyRewrap, MemberEncKeyBinding, PersonEndorsement,
    RecipientManifest, Signed,
};
use crate::report::ReportHeader;
use serde::{Deserialize, Serialize};

/// Wire protocol version advertised in `/.well-known/faro`: 2, one key set
/// for each account (PROTOCOL.md §15). There is no upgrade from 1: a client
/// refuses an instance whose number isn't its own (§15.11).
pub const PROTOCOL_VERSION: u16 = 2;

/// Path of the discovery document.
pub const WELL_KNOWN_PATH: &str = "/.well-known/faro";

/// `GET /.well-known/faro`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WellKnown {
    pub instance_id: InstanceId,
    pub name: String,
    /// Ed25519 instance identity key; pinned by clients at enrollment.
    pub identity_pubkey: SignPublicKey,
    pub server_version: String,
    pub min_client_version: String,
    pub protocol: u16,
    /// What the instance offers the Faro Ally app. Absent from an instance
    /// older than app sign-in, which the app cannot be used with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ally_app: Option<AllyAppSupport>,
}

/// [`WellKnown::ally_app`]. Its presence means the instance has app sign-in
/// (`POST /v1/auth/app/start`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllyAppSupport {
    /// The origin of the push relay the instance sends through, if its
    /// operator turned push on. The app offers push only when this is the
    /// relay it was built for.
    pub push_relay: Option<String>,
}

/// Base path of the instance's update mirror (ARCHITECTURE.md §3.8,
/// PROTOCOL.md §8). Everything under it is public and read-only:
/// project-signed metadata and artifacts, which clients verify against the
/// project's root of trust themselves, never against the instance.
pub const UPDATES_PATH: &str = "/v1/updates";

/// `GET /v1/updates`: what the instance's mirror offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatesInfo {
    /// Whether the instance has verified update metadata to serve. `false`
    /// when the mirror is off or has not completed a refresh yet.
    pub available: bool,
    /// The release channel the instance admin chose for its clients:
    /// a channel name (`stable`, `beta`) or the pin `stable-1`. Clients
    /// follow it but never downgrade because of it.
    pub channel: String,
}

/// Client platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Macos,
    Windows,
    Linux,
    /// An iPhone. It blocks rather than watches (docs/IOS.md): no captures,
    /// and it takes data bundles with platform `any`, never packages.
    Ios,
    /// An Android phone or tablet (docs/ANDROID.md). It watches like a
    /// computer: captures, the on-device classifier and blurred thumbnails.
    /// Instances older than the release that added it reject its enroll
    /// request, so the Android client checks `WellKnown::server_version`.
    Android,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Platform::Macos => "macos",
            Platform::Windows => "windows",
            Platform::Linux => "linux",
            Platform::Ios => "ios",
            Platform::Android => "android",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "macos" => Some(Self::Macos),
            "windows" => Some(Self::Windows),
            "linux" => Some(Self::Linux),
            "ios" => Some(Self::Ios),
            "android" => Some(Self::Android),
            _ => None,
        }
    }
}

/// Longest `faro://enroll` link a device accepts (a real one is ~100
/// bytes). `faro_client::link` parses links up to this, and the Windows
/// agent forwards none longer to the agent already running.
pub const MAX_ENROLL_LINK_LEN: usize = 4096;

/// Proof that whoever redeemed a link held the secret in it, naming their
/// own public key (PROTOCOL.md §5.3). `faro_crypto::LinkSecret` makes one
/// and only the client of the member who made the link can check it; the
/// instance stores and serves it as it is. Nothing in it is secret. A
/// missing or failing proof is never an error: the member compares codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkProof {
    /// The link's nonce, echoed.
    pub nonce: LinkNonce,
    /// The link's expiry, echoed. The tag's key is bound to it.
    pub expires_at_ms: i64,
    /// `BLAKE3-keyed(link secret, statement)`.
    pub tag: LinkTag,
}

/// `POST /v1/devices/enroll`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// One-time code the member created in the web app (`XXXX-XXXX`).
    pub enroll_code: String,
    pub sign_pubkey: SignPublicKey,
    pub platform: Platform,
    pub device_name: String,
    pub client_version: String,
    /// The device's proof that it held the enrollment link's secret
    /// (PROTOCOL.md §5.3). Left out when the link carried none; an instance
    /// older than link proofs ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_proof: Option<LinkProof>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub instance_id: InstanceId,
    pub device_id: DeviceId,
    /// Bearer token; every request is *also* signed with the device key.
    pub device_token: String,
    pub member_id: UserId,
    /// The member's account signing key. The device pins it and trusts its
    /// own endorsement, its recipient manifests and its block lists only if
    /// they are signed by this key.
    pub member_sign_pubkey: SignPublicKey,
}

/// `POST /v1/devices/{id}/endorse` (from the member's web/tray session).
pub type DeviceEndorseRequest = Signed<DeviceEndorsement>;

/// `GET /v1/members/{id}/keys`: a member's account keys, for their own
/// devices. Devices pick recipients from the [`SignedRecipientManifest`]
/// only (PROTOCOL.md §5.1); the member's endorsements of other people are
/// served to the member alone ([`MyEndorsements`]), so none are listed here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberKeysResponse {
    pub member_id: UserId,
    pub member_sign_pubkey: SignPublicKey,
    pub member_enc_key: Signed<MemberEncKeyBinding>,
}

/// A member-signed [`RecipientManifest`]: the only thing devices use to pick
/// recipients.
///
/// * `GET /v1/members/{id}/recipient-manifest` (that member's device, or the
///   member): the **latest** manifest the instance holds.
/// * `PUT /v1/me/recipient-manifest` (member session): upload a new version.
///   The instance verifies the signature with the member's signing key and
///   requires `version` to be exactly one more than the stored version, and
///   every listed ally to have an active or just-approved link whose stored
///   key matches. Approving or removing an ally, and any key rotation, must
///   come with a new manifest.
///
/// See `docs/PROTOCOL.md` §5.1 for the device-side rules.
pub type SignedRecipientManifest = Signed<RecipientManifest>;

/// Header names for device request authentication.
pub mod auth_headers {
    pub const DEVICE: &str = "faro-device";
    pub const TIMESTAMP: &str = "faro-timestamp";
    pub const SIGNATURE: &str = "faro-signature";
}

/// Canonical bytes a device signs for each authenticated request. The
/// signature goes in the `faro-signature` header (base64url), alongside a
/// bearer device token. Servers reject timestamps more than 5 minutes off.
pub fn request_signing_bytes(
    method: &str,
    path_and_query: &str,
    device_id: &DeviceId,
    ts_ms: i64,
    body: &[u8],
) -> Vec<u8> {
    Canonical::new("faro/request/v1")
        .str(&method.to_ascii_uppercase())
        .str(path_and_query)
        .str(device_id.as_str())
        .i64(ts_ms)
        .fixed(Hash32::of(body).as_bytes())
        .finish()
}

/// Maximum allowed clock skew for signed requests.
pub const REQUEST_MAX_SKEW_MS: i64 = 5 * 60 * 1000;

/// `POST /v1/events:batch`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventsBatchRequest {
    /// Must be in ascending `seq` order.
    pub events: Vec<SignedEvent>,
}

/// The [`EventResult::Rejected`] reason for "send this event again later":
/// the only refusal a device keeps the event for (PROTOCOL.md, device upload
/// rules).
pub const RETRY_LATER: &str = "retry_later";

/// Per-event outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EventResult {
    Accepted {
        seq: u64,
    },
    /// Already stored with an identical header; safe to drop from the outbox.
    Duplicate {
        seq: u64,
    },
    Rejected {
        seq: u64,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventsBatchResponse {
    pub results: Vec<EventResult>,
    /// Highest contiguous seq the instance holds for this device; the device
    /// may prune its outbox up to here.
    pub acked_through: Option<u64>,
}

/// Device state as reported in heartbeats (plaintext metadata; §3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceState {
    Active,
    Idle,
    Locked,
    Paused,
    /// Sent just before the OS sleeps, so silence afterwards is explained.
    Sleeping,
    /// Sent during an orderly shutdown.
    ShuttingDown,
}

impl DeviceState {
    pub fn as_str(self) -> &'static str {
        match self {
            DeviceState::Active => "active",
            DeviceState::Idle => "idle",
            DeviceState::Locked => "locked",
            DeviceState::Paused => "paused",
            DeviceState::Sleeping => "sleeping",
            DeviceState::ShuttingDown => "shutting_down",
        }
    }
}

/// `POST /v1/heartbeat` — signed liveness ping; not part of the hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub instance_id: InstanceId,
    pub device_id: DeviceId,
    pub ts_ms: i64,
    pub mono_ms: u64,
    pub boot_id: String,
    pub state: DeviceState,
    /// The device's latest chain position, so the instance can tell when the
    /// device holds events it has not uploaded. `u64::MAX` and the all-zero
    /// hash are refused: they would sign as `None` or as another value.
    #[serde(default, with = "crate::encoding::signed_opt_u64")]
    pub last_seq: Option<u64>,
    #[serde(default, with = "crate::encoding::signed_opt_hash")]
    pub last_hash: Option<Hash32>,
    /// The version of the member's block list this device enforces
    /// (docs/BLOCKING.md §6.3), so the web app can say when a device lags.
    /// Left out of the JSON, and out of the signed bytes, when the device
    /// holds no list. A device sends it only once it holds a list, which it
    /// can only have fetched from an instance that knows the field: an
    /// instance that predates it would ignore it and refuse the signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_list_applied: Option<u64>,
}

impl Heartbeat {
    /// `Canonical("faro/heartbeat/v1")` over the fields in order, then,
    /// **only when present**, `.str("block_list_applied").u64(version)`. A
    /// heartbeat without it signs exactly the bytes it always did.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let c = Canonical::new("faro/heartbeat/v1")
            .str(self.instance_id.as_str())
            .str(self.device_id.as_str())
            .i64(self.ts_ms)
            .u64(self.mono_ms)
            .str(&self.boot_id)
            .str(self.state.as_str())
            .opt_u64(self.last_seq)
            .fixed(self.last_hash.unwrap_or(Hash32::ZERO).as_bytes());
        match self.block_list_applied {
            Some(v) => c.str("block_list_applied").u64(v),
            None => c,
        }
        .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHeartbeat {
    pub heartbeat: Heartbeat,
    pub sig: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    /// Server wall clock, Unix ms — the device compares it with its own clock.
    pub server_time_ms: i64,
    /// Suggested next heartbeat interval.
    pub next_in_secs: u64,
    /// Latest contiguous seq held, so the device can resend anything missing.
    pub acked_through: Option<u64>,
    /// The latest version of the member's block list the instance holds
    /// (docs/BLOCKING.md §6.3). A device holding a lower one fetches
    /// [`DEVICE_BLOCK_LIST_PATH`]. Left out when there is none, and by
    /// instances that predate block lists; devices that predate them ignore
    /// it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_list_version: Option<u64>,
    /// The time zone the member lives by, an IANA name (`America/New_York`):
    /// the device starts each daily report at its midnight. Left out by
    /// instances that predate it; then the device keeps its configured UTC
    /// offset. Devices that predate it ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_time_zone: Option<String>,
}

/// `PUT /v1/devices/self/inbox-key` path: a device publishes its
/// [`DeviceInboxKey`](crate::block::DeviceInboxKey), signed with its own
/// key ([`DeviceInboxKeyUpload`]), as a signed device request.
pub const DEVICE_INBOX_KEY_PATH: &str = "/v1/devices/self/inbox-key";

/// `PUT /v1/devices/self/inbox-key` body.
pub type DeviceInboxKeyUpload = Signed<crate::block::DeviceInboxKey>;

/// `GET /v1/devices/self/block-list` path: the latest
/// [`SealedBlockList`](crate::block::SealedBlockList) of the device's
/// member. Clients read at most
/// [`MAX_BLOCK_LIST_FETCH_BYTES`](crate::block::MAX_BLOCK_LIST_FETCH_BYTES).
pub const DEVICE_BLOCK_LIST_PATH: &str = "/v1/devices/self/block-list";

/// `POST /v1/devices/self/reach-out` path: a member's own device tells
/// their allies they're struggling (GROUPS.md §8.3).
pub const DEVICE_REACH_OUT_PATH: &str = "/v1/devices/self/reach-out";

/// `POST /v1/devices/self/reach-out` body: the member reaches out to their
/// allies from an enrolled device, with one tap. It carries nothing: the
/// device never holds account keys, so it can't sign or seal a message.
/// The allies get the same content-free reach out the web app sends while
/// the member's keys are locked ("Sent through the server. Can't be
/// verified."). Choosing
/// who, or writing a message, is done in the web app.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceReachOut {}

/// `POST /v1/devices/self/reach-out` response (`201`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceReachOutResponse {
    /// The reach out's id, as `GET /v1/me/reach-outs` lists it.
    pub reach_out_id: String,
    /// How many allies were told.
    pub recipients: u32,
}

/// Alerts the **instance** raises on its own (it can see only metadata).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerAlertKind {
    MissedCheckin,
    ChainGap,
    InvalidSignature,
    ClockSkew,
    DeviceRemoved,
    AllyRemoved,
    /// The member approved a new ally (§5.4: "ally added or removed").
    AllyAdded,
    /// The member changed a setting held on the server (for example shorter
    /// retention), so allies are told just as for device settings changes.
    MemberSettingsChanged,
    /// The device's signed heartbeats claim events (`last_seq`) the instance
    /// has not received, for longer than the liveness grace period: it is
    /// alive but not uploading what it records. Tamper-class.
    UploadStalled,
    /// An instance admin disabled the member's account: they can no longer
    /// sign in (their devices keep reporting). Raised on the disabled user,
    /// who is told although disabled, and their allies. Tamper-class: it is
    /// never silent.
    AccountDisabled,
    /// An admin re-enabled the member's account.
    AccountEnabled,
    /// An admin disabled the account of one of the member's allies, who can
    /// no longer sign in to see the member's alerts. Raised on the member;
    /// the alert names the ally. Tamper-class, like removing an ally.
    AllyDisabled,
    /// An admin re-enabled the account of one of the member's allies.
    AllyEnabled,
    /// The person asked for their account to be deleted. Nothing is removed
    /// during a 7-day hold (they can cancel, and their computers keep
    /// reporting); after it, everything about them is purged. Raised on
    /// that person and told to them and their allies. Tamper-class.
    AccountDeleted,
    /// One of the member's allies asked for their account to be deleted:
    /// when the hold ends they stop being an ally. Raised on the member;
    /// the alert names the ally. Tamper-class.
    AllyDeleted,
    /// A requested deletion was cancelled during the hold. Raised and told
    /// exactly like the deletion notice it follows (on the person, and on
    /// each member they are an ally for, naming them). Tamper-class.
    AccountDeletionCancelled,
    /// A device or member exceeded the instance's alert rate limit, so
    /// further alerts in the interval were folded into this one; its detail
    /// says how many (`coalesced;folded=N`). Tamper-class: never silent.
    AlertsCoalesced,
    /// A device is over its storage quota: events keep their signed headers
    /// but their encrypted bodies were not stored (and reports are refused).
    /// Tamper-class: it is never silent.
    StorageQuota,
}

impl ServerAlertKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ServerAlertKind::MissedCheckin => "missed_checkin",
            ServerAlertKind::ChainGap => "chain_gap",
            ServerAlertKind::InvalidSignature => "invalid_signature",
            ServerAlertKind::ClockSkew => "clock_skew",
            ServerAlertKind::DeviceRemoved => "device_removed",
            ServerAlertKind::AllyRemoved => "ally_removed",
            ServerAlertKind::AllyAdded => "ally_added",
            ServerAlertKind::MemberSettingsChanged => "member_settings_changed",
            ServerAlertKind::UploadStalled => "upload_stalled",
            ServerAlertKind::AccountDisabled => "account_disabled",
            ServerAlertKind::AccountEnabled => "account_enabled",
            ServerAlertKind::AllyDisabled => "ally_disabled",
            ServerAlertKind::AllyEnabled => "ally_enabled",
            ServerAlertKind::AccountDeleted => "account_deleted",
            ServerAlertKind::AllyDeleted => "ally_deleted",
            ServerAlertKind::AccountDeletionCancelled => "account_deletion_cancelled",
            ServerAlertKind::AlertsCoalesced => "alerts_coalesced",
            ServerAlertKind::StorageQuota => "storage_quota",
        }
    }

    pub const ALL: [ServerAlertKind; 18] = [
        ServerAlertKind::MissedCheckin,
        ServerAlertKind::ChainGap,
        ServerAlertKind::InvalidSignature,
        ServerAlertKind::ClockSkew,
        ServerAlertKind::DeviceRemoved,
        ServerAlertKind::AllyRemoved,
        ServerAlertKind::AllyAdded,
        ServerAlertKind::MemberSettingsChanged,
        ServerAlertKind::UploadStalled,
        ServerAlertKind::AccountDisabled,
        ServerAlertKind::AccountEnabled,
        ServerAlertKind::AllyDisabled,
        ServerAlertKind::AllyEnabled,
        ServerAlertKind::AccountDeleted,
        ServerAlertKind::AllyDeleted,
        ServerAlertKind::AccountDeletionCancelled,
        ServerAlertKind::AlertsCoalesced,
        ServerAlertKind::StorageQuota,
    ];

    /// Inverse of [`Self::as_str`].
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    pub fn urgency(self) -> Urgency {
        match self {
            ServerAlertKind::MissedCheckin
            | ServerAlertKind::ChainGap
            | ServerAlertKind::InvalidSignature
            | ServerAlertKind::ClockSkew
            | ServerAlertKind::DeviceRemoved
            | ServerAlertKind::UploadStalled
            | ServerAlertKind::AccountDisabled
            | ServerAlertKind::AllyDisabled
            | ServerAlertKind::AlertsCoalesced
            | ServerAlertKind::StorageQuota
            | ServerAlertKind::AccountDeleted => Urgency::Urgent,
            ServerAlertKind::AllyRemoved
            | ServerAlertKind::AllyAdded
            | ServerAlertKind::MemberSettingsChanged
            | ServerAlertKind::AccountEnabled
            | ServerAlertKind::AllyEnabled
            | ServerAlertKind::AllyDeleted
            | ServerAlertKind::AccountDeletionCancelled => Urgency::Normal,
        }
    }
}

/// One row in `GET /v1/ally/feed`: metadata only; content is fetched as a blob
/// and decrypted in the browser.
///
/// Events and reports carry the device-signed header and its signature, so
/// a reader can check them against the member-signed device endorsement
/// (the feed response carries those) instead of trusting the instance's
/// copy of the metadata (PROTOCOL.md §3.5). The plain fields repeat what
/// the header says, for readers that don't check. `header` and `sig` are
/// absent from older instances.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FeedItem {
    Event {
        member_id: UserId,
        device_id: DeviceId,
        seq: u64,
        ts_ms: i64,
        kind: EventKind,
        /// The effective urgency: the signed one raised to the kind's floor.
        urgency: Urgency,
        blob_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        header: Option<Box<EventHeader>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sig: Option<Signature>,
    },
    Report {
        member_id: UserId,
        device_id: DeviceId,
        report_id: String,
        period_start_ms: i64,
        period_end_ms: i64,
        blob_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        header: Option<Box<ReportHeader>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sig: Option<Signature>,
    },
    Alert {
        member_id: UserId,
        device_id: Option<DeviceId>,
        alert_id: String,
        kind: ServerAlertKind,
        urgency: Urgency,
        ts_ms: i64,
        detail: Option<String>,
    },
}

/// One stored event header in `GET /v1/ally/chain`: the device-signed
/// header, its signature, and when the instance received it. No body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainLink {
    pub received_at_ms: i64,
    pub header: EventHeader,
    pub sig: Signature,
}

/// Uniform JSON error body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
    pub message: String,
}

/// Largest `wrapped_keys` the instance stores, as JSON text (PROTOCOL.md
/// §4.3). To the instance it is a JSON object of at most this size and
/// nothing more.
pub const MAX_WRAPPED_KEYS_BYTES: usize = 16 * 1024;

/// An account's keys as its own sessions upload and read them (PROTOCOL.md
/// §4.3):
///
/// * `PUT /v1/me/keys`: once. `409 keys_exist` afterwards. The instance
///   checks both keys (§4.2, §5.1 rule 4), that the binding names this
///   instance, this account and `enc_pubkey`, and that it verifies under
///   `sign_pubkey`.
/// * `GET /v1/me/keys`: the same four fields.
/// * `POST /v1/me/keys/replace`: the same body, for a new seed
///   ([`ReplaceKeysResponse`], §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyKeys {
    pub sign_pubkey: SignPublicKey,
    pub enc_pubkey: EncPublicKey,
    pub enc_binding: Signed<MemberEncKeyBinding>,
    /// `faro_crypto::WrappedKeys`, opaque to the instance: a JSON object of
    /// at most [`MAX_WRAPPED_KEYS_BYTES`].
    pub wrapped_keys: serde_json::Value,
}

impl MyKeys {
    /// The three public fields, as the instance serves them to others.
    pub fn public(&self) -> AccountPublicKeys {
        AccountPublicKeys {
            sign_pubkey: self.sign_pubkey,
            enc_pubkey: self.enc_pubkey,
            enc_binding: self.enc_binding.clone(),
        }
    }
}

/// `PUT /v1/me/keys/wrapped` body: a signed [`KeyRewrap`] (format 2),
/// flattened with `sig` (PROTOCOL.md §4.3).
pub type KeyRewrapRequest = Signed<KeyRewrap>;

/// `POST /v1/me/keys/replace` body: what `PUT /v1/me/keys` takes, for a new
/// seed (PROTOCOL.md §4.3). It needs a sign-in within the last 10 minutes
/// (`403 reauth_required`).
pub type ReplaceKeysRequest = MyKeys;

/// `POST /v1/me/keys/replace` answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaceKeysResponse {
    pub sign_pubkey: SignPublicKey,
    pub enc_pubkey: EncPublicKey,
    /// Everyone whose active ally link with the account ended, in either
    /// direction, and was started again as pending.
    pub to_reapprove: Vec<UserId>,
}

/// How long after a key replacement another one is refused with
/// [`key_errors::KEYS_REPLACED_RECENTLY`] (PROTOCOL.md §4.3).
pub const KEYS_REPLACE_COOLDOWN_MS: i64 = 24 * 60 * 60 * 1000;

/// The `error` codes of the account key routes (PROTOCOL.md §4.3).
pub mod key_errors {
    /// `409`: `PUT /v1/me/keys` when the account already has keys.
    pub const KEYS_EXIST: &str = "keys_exist";
    /// `409`: something that needs account keys (accepting an invitation,
    /// a replacement) from an account that has none.
    pub const KEYS_REQUIRED: &str = "keys_required";
    /// `409`: a replacement within [`super::KEYS_REPLACE_COOLDOWN_MS`] of
    /// the last one.
    pub const KEYS_REPLACED_RECENTLY: &str = "keys_replaced_recently";
    /// `400`: a replacement with the keys the account already has.
    pub const KEYS_UNCHANGED: &str = "keys_unchanged";
}

/// `PUT /v1/me/endorsements/{user_id}` body: the caller's signed
/// [`PersonEndorsement`] of that person (PROTOCOL.md §5.2). One is kept for
/// each subject; a newer one replaces it. `DELETE` on the same path takes
/// no body.
pub type PersonEndorsementUpload = Signed<PersonEndorsement>;

/// `GET /v1/me/endorsements` answer: the caller's own endorsements. Nobody
/// else is served them, the subject included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyEndorsements {
    pub endorsements: Vec<Signed<PersonEndorsement>>,
}

/// `POST /v1/me/allies/{ally_id}/approve` body (PROTOCOL.md §5.1): the
/// member's [`PersonEndorsement`] of the ally and the next version of their
/// recipient manifest with the ally added, with exactly the signing key
/// endorsed and the encryption key bound to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveAllyRequest {
    pub endorsement: Signed<PersonEndorsement>,
    pub manifest: SignedRecipientManifest,
}

/// Longest sealed key transfer the instance accepts: the decoded `sealed`
/// bytes of a [`KeyTransfer`] (PROTOCOL.md §4.4). A real one is under 300.
pub const MAX_KEY_TRANSFER_BYTES: usize = 512;
/// How long the instance keeps a key transfer.
pub const KEY_TRANSFER_TTL_MS: i64 = 5 * 60 * 1000;
/// Key transfers the instance accepts for one account in an hour.
pub const KEY_TRANSFERS_PER_HOUR: u32 = 10;
/// A key transfer id: 16 bytes as lowercase hex.
pub const KEY_TRANSFER_ID_LEN: usize = 32;

/// Whether `id` can be a key transfer id (`faro_crypto::key_transfer_id`):
/// [`KEY_TRANSFER_ID_LEN`] lowercase hex digits.
pub fn is_well_formed_key_transfer_id(id: &str) -> bool {
    id.len() == KEY_TRANSFER_ID_LEN && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A key transfer (PROTOCOL.md §4.4): the body of
/// `PUT /v1/me/key-transfers/{id}` and the answer of
/// `GET /v1/me/key-transfers/{id}`. `sealed` is a `crypto_box_seal` to the
/// receiving device's one-use key (`faro_crypto::seal_key_transfer`), at
/// most [`MAX_KEY_TRANSFER_BYTES`]. The instance keeps one waiting
/// transfer for an account, for [`KEY_TRANSFER_TTL_MS`], and serves it
/// once, to a session of the account that stored it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyTransfer {
    #[serde(with = "b64")]
    pub sealed: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_names_round_trip_including_mobile() {
        for p in [
            Platform::Macos,
            Platform::Windows,
            Platform::Linux,
            Platform::Ios,
            Platform::Android,
        ] {
            assert_eq!(Platform::parse(p.as_str()), Some(p));
            assert_eq!(
                serde_json::to_value(p).unwrap(),
                serde_json::json!(p.as_str())
            );
        }
        assert_eq!(Platform::Ios.as_str(), "ios");
        assert_eq!(Platform::Android.as_str(), "android");
        assert_eq!(Platform::parse("chromeos"), None);
    }

    #[test]
    fn an_enroll_request_carries_a_link_proof_only_when_it_has_one() {
        let old = r#"{"enroll_code":"ABCD-EFGH","sign_pubkey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","platform":"linux","device_name":"Laptop","client_version":"1.0.0"}"#;
        let mut req: EnrollRequest = serde_json::from_str(old).unwrap();
        assert_eq!(req.link_proof, None);
        assert_eq!(serde_json::to_string(&req).unwrap(), old);

        req.link_proof = Some(LinkProof {
            nonce: LinkNonce([1; 16]),
            expires_at_ms: 5,
            tag: LinkTag([2; 32]),
        });
        let v = serde_json::to_value(&req).unwrap();
        assert_eq!(
            v["link_proof"],
            serde_json::json!({
                "nonce": crate::encoding::b64_encode(&[1; 16]),
                "expires_at_ms": 5,
                "tag": crate::encoding::b64_encode(&[2; 32]),
            })
        );
        assert_eq!(
            serde_json::from_value::<EnrollRequest>(v.clone()).unwrap(),
            req
        );
        // Sizes are enforced.
        for (field, len) in [("nonce", 15), ("nonce", 17), ("tag", 31), ("tag", 33)] {
            let mut bad = v.clone();
            bad["link_proof"][field] = crate::encoding::b64_encode(&vec![0; len]).into();
            assert!(serde_json::from_value::<EnrollRequest>(bad).is_err());
        }
    }

    #[test]
    fn request_bytes_bind_everything() {
        let d = DeviceId::new("dev_a");
        let a = request_signing_bytes("post", "/v1/heartbeat", &d, 1, b"{}");
        assert_eq!(
            a,
            request_signing_bytes("POST", "/v1/heartbeat", &d, 1, b"{}")
        );
        assert_ne!(
            a,
            request_signing_bytes("POST", "/v1/heartbeat", &d, 2, b"{}")
        );
        assert_ne!(
            a,
            request_signing_bytes("POST", "/v1/heartbeat", &d, 1, b"{ }")
        );
        assert_ne!(
            a,
            request_signing_bytes("POST", "/v1/events:batch", &d, 1, b"{}")
        );
    }

    fn heartbeat() -> Heartbeat {
        Heartbeat {
            instance_id: InstanceId::new("inst_a"),
            device_id: DeviceId::new("dev_a"),
            ts_ms: 5,
            mono_ms: 6,
            boot_id: "boot".into(),
            state: DeviceState::Idle,
            last_seq: Some(3),
            last_hash: Some(Hash32([4; 32])),
            block_list_applied: None,
        }
    }

    #[test]
    fn heartbeat_keeps_its_bytes_and_json_without_a_block_list() {
        // The exact encoding signed before block lists existed.
        let hb = heartbeat();
        let old = Canonical::new("faro/heartbeat/v1")
            .str("inst_a")
            .str("dev_a")
            .i64(5)
            .u64(6)
            .str("boot")
            .str("idle")
            .u64(4)
            .fixed(&[4; 32])
            .finish();
        assert_eq!(hb.signing_bytes(), old);
        let v = serde_json::to_value(&hb).unwrap();
        assert!(v.get("block_list_applied").is_none(), "{v}");
        let back: Heartbeat = serde_json::from_value(v).unwrap();
        assert_eq!(back, hb);

        // With a list, the version is appended under its own label, so it
        // is signed and can't be confused with anything before it.
        let hb = Heartbeat {
            block_list_applied: Some(0),
            ..heartbeat()
        };
        let mut want = old.clone();
        want.extend(
            Canonical::new("x")
                .str("block_list_applied")
                .u64(0)
                .finish()
                .split_off(2),
        );
        assert_eq!(hb.signing_bytes(), want);
        let v = serde_json::to_value(&hb).unwrap();
        assert_eq!(v["block_list_applied"], 0);
        assert_eq!(serde_json::from_value::<Heartbeat>(v).unwrap(), hb);
        let five = Heartbeat {
            block_list_applied: Some(5),
            ..heartbeat()
        };
        assert_ne!(five.signing_bytes(), hb.signing_bytes());
    }

    #[test]
    fn heartbeat_values_that_would_sign_as_others_are_refused() {
        // `last_seq: None` and `last_hash: None` sign as 0 and as 32 zero
        // bytes. Before, `u64::MAX` wrapped to that 0 and the all-zero hash
        // was that hash, so a heartbeat signed without them verified with
        // them too (#251).
        let none = Heartbeat {
            last_seq: None,
            last_hash: None,
            ..heartbeat()
        };
        let mut v = serde_json::to_value(&none).unwrap();
        assert_eq!(
            serde_json::from_value::<Heartbeat>(v.clone()).unwrap(),
            none
        );
        v["last_seq"] = serde_json::json!(u64::MAX);
        assert!(serde_json::from_value::<Heartbeat>(v.clone()).is_err());
        v["last_seq"] = serde_json::json!(u64::MAX - 1);
        assert!(serde_json::from_value::<Heartbeat>(v.clone()).is_ok());
        v["last_hash"] = serde_json::json!(Hash32::ZERO);
        assert!(serde_json::from_value::<Heartbeat>(v.clone()).is_err());
        // Missing fields still read as `None`.
        let mut v = serde_json::to_value(&none).unwrap();
        let o = v.as_object_mut().unwrap();
        o.remove("last_seq");
        o.remove("last_hash");
        assert_eq!(serde_json::from_value::<Heartbeat>(v).unwrap(), none);
    }

    #[test]
    fn heartbeat_response_block_list_version_is_optional() {
        let old = r#"{"server_time_ms":1,"next_in_secs":300,"acked_through":null}"#;
        let r: HeartbeatResponse = serde_json::from_str(old).unwrap();
        assert_eq!(r.block_list_version, None);
        assert_eq!(serde_json::to_string(&r).unwrap(), old);
        let r = HeartbeatResponse {
            block_list_version: Some(4),
            ..r
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["block_list_version"], 4);
        assert_eq!(serde_json::from_value::<HeartbeatResponse>(v).unwrap(), r);
    }

    #[test]
    fn server_alert_kinds_roundtrip() {
        for k in ServerAlertKind::ALL {
            assert_eq!(ServerAlertKind::parse(k.as_str()), Some(k));
            assert_eq!(
                serde_json::to_string(&k).unwrap(),
                format!("\"{}\"", k.as_str())
            );
        }
        assert_eq!(ServerAlertKind::parse("nope"), None);
    }

    #[test]
    fn server_alert_urgency() {
        assert_eq!(ServerAlertKind::ChainGap.urgency(), Urgency::Urgent);
        assert_eq!(ServerAlertKind::MissedCheckin.urgency(), Urgency::Urgent);
    }

    fn binding() -> Signed<MemberEncKeyBinding> {
        Signed {
            body: MemberEncKeyBinding {
                instance_id: InstanceId::new("inst_a"),
                member_id: UserId::new("usr_a"),
                member_enc_pubkey: EncPublicKey([2; 32]),
                endorsed_at_ms: 1,
            },
            sig: Signature([0; 64]),
        }
    }

    fn my_keys(wrapped_keys: serde_json::Value) -> MyKeys {
        MyKeys {
            sign_pubkey: SignPublicKey([1; 32]),
            enc_pubkey: EncPublicKey([2; 32]),
            enc_binding: binding(),
            wrapped_keys,
        }
    }

    #[test]
    fn opaque_json_survives_being_stored_as_text() {
        // Found by the `api` fuzz target. The server stores opaque wrapped
        // keys as `to_string()` and may match a row by the text of the
        // value it parsed back; without correctly rounded float parsing
        // this number came back one ulp off, so the text changed and the
        // match could never succeed.
        let x = r#"{"x":9555555555555555555555555555555555555555555555555555556.0472870}"#;
        let up = my_keys(serde_json::from_str(x).unwrap());
        let json = serde_json::to_string(&up).unwrap();
        let up: MyKeys = serde_json::from_str(&json).unwrap();
        let stored = up.wrapped_keys.to_string();
        let back: serde_json::Value = serde_json::from_str(&stored).unwrap();
        assert_eq!(back, up.wrapped_keys);
        assert_eq!(back.to_string(), stored);
    }

    #[test]
    fn account_key_wire_shapes() {
        let k = my_keys(serde_json::json!({"v": 2, "recovery": {}}));
        let v = serde_json::to_value(&k).unwrap();
        let fields: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(
            fields,
            ["enc_binding", "enc_pubkey", "sign_pubkey", "wrapped_keys"]
        );
        assert_eq!(serde_json::from_value::<MyKeys>(v).unwrap(), k);
        let p = k.public();
        assert_eq!(
            (p.sign_pubkey, p.enc_pubkey, &p.enc_binding),
            (k.sign_pubkey, k.enc_pubkey, &k.enc_binding)
        );

        let r = ReplaceKeysResponse {
            sign_pubkey: SignPublicKey([1; 32]),
            enc_pubkey: EncPublicKey([2; 32]),
            to_reapprove: vec![UserId::new("usr_b")],
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["to_reapprove"], serde_json::json!(["usr_b"]));
        assert_eq!(serde_json::from_value::<ReplaceKeysResponse>(v).unwrap(), r);

        let e = Signed {
            body: PersonEndorsement {
                instance_id: InstanceId::new("inst_a"),
                signer_id: UserId::new("usr_a"),
                subject_id: UserId::new("usr_b"),
                subject_sign_pubkey: SignPublicKey([3; 32]),
                endorsed_at_ms: 1,
            },
            sig: Signature([0; 64]),
        };
        let mine = MyEndorsements {
            endorsements: vec![e.clone()],
        };
        let v = serde_json::to_value(&mine).unwrap();
        assert_eq!(v["endorsements"][0]["subject_id"], "usr_b");
        assert_eq!(serde_json::from_value::<MyEndorsements>(v).unwrap(), mine);

        let approve = ApproveAllyRequest {
            endorsement: e,
            manifest: Signed {
                body: RecipientManifest {
                    format: crate::keys::MANIFEST_FORMAT,
                    instance_id: InstanceId::new("inst_a"),
                    member_id: UserId::new("usr_a"),
                    version: 1,
                    prev_hash: None,
                    issued_at_ms: 1,
                    member_enc_pubkey: EncPublicKey([2; 32]),
                    allies: vec![],
                },
                sig: Signature([0; 64]),
            },
        };
        let v = serde_json::to_value(&approve).unwrap();
        assert!(v["endorsement"].get("sig").is_some() && v["manifest"].get("sig").is_some());
        assert_eq!(
            serde_json::from_value::<ApproveAllyRequest>(v).unwrap(),
            approve
        );
    }

    #[test]
    fn key_transfers() {
        let t = KeyTransfer {
            sealed: vec![1, 2, 3],
        };
        let v = serde_json::to_value(&t).unwrap();
        assert_eq!(v, serde_json::json!({"sealed": "AQID"}));
        assert_eq!(serde_json::from_value::<KeyTransfer>(v).unwrap(), t);
        assert!(is_well_formed_key_transfer_id(&"0a".repeat(16)));
        assert!(!is_well_formed_key_transfer_id(&"0A".repeat(16)));
        assert!(!is_well_formed_key_transfer_id(&"0a".repeat(15)));
        assert!(!is_well_formed_key_transfer_id(&"0a".repeat(17)));
        assert!(!is_well_formed_key_transfer_id(&"0g".repeat(16)));
        assert!(!is_well_formed_key_transfer_id(""));
    }

    #[test]
    fn member_keys_no_longer_list_endorsements() {
        let r = MemberKeysResponse {
            member_id: UserId::new("usr_a"),
            member_sign_pubkey: SignPublicKey([1; 32]),
            member_enc_key: binding(),
        };
        let v = serde_json::to_value(&r).unwrap();
        assert!(v.get("allies").is_none());
        assert_eq!(serde_json::from_value::<MemberKeysResponse>(v).unwrap(), r);
    }
}
