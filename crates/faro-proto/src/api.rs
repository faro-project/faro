//! HTTP API request/response types (ARCHITECTURE.md §4.5).

use crate::encoding::{Canonical, EncPublicKey, Hash32, SignPublicKey, Signature};
use crate::event::{EventHeader, EventKind, SignedEvent, Urgency};
use crate::ids::{DeviceId, InstanceId, UserId};
use crate::keys::{
    AllyEndorsement, DeviceEndorsement, MemberEncKeyBinding, RecipientManifest, Signed,
};
use crate::report::ReportHeader;
use serde::{Deserialize, Serialize};

/// Wire protocol version advertised in `/.well-known/faro`.
pub const PROTOCOL_VERSION: u16 = 1;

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

/// `POST /v1/devices/enroll`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// One-time code the member created in the web app (`XXXX-XXXX`).
    pub enroll_code: String,
    pub sign_pubkey: SignPublicKey,
    pub platform: Platform,
    pub device_name: String,
    pub client_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub instance_id: InstanceId,
    pub device_id: DeviceId,
    /// Bearer token; every request is *also* signed with the device key.
    pub device_token: String,
    pub member_id: UserId,
    /// The member's signing key. The device pins it and only trusts ally keys
    /// and its own endorsement if signed by this key.
    pub member_sign_pubkey: SignPublicKey,
}

/// `POST /v1/devices/{id}/endorse` (from the member's web/tray session).
pub type DeviceEndorseRequest = Signed<DeviceEndorsement>;

/// `GET /v1/members/{id}/keys`: a member's key directory, with the
/// individual approvals the member signed. Devices don't pick recipients
/// from it: endorsements can't express removal, so they use the
/// [`SignedRecipientManifest`] (PROTOCOL.md §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberKeysResponse {
    pub member_id: UserId,
    pub member_sign_pubkey: SignPublicKey,
    pub member_enc_key: Signed<MemberEncKeyBinding>,
    /// Active allies only. Anyone who reads one checks its signature
    /// against the member's key first.
    pub allies: Vec<Signed<AllyEndorsement>>,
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
/// device holds no member keys, so it can't sign or seal a message. The
/// allies get the same content-free reach out the web app sends without
/// member keys ("Sent through the server. Can't be verified."). Choosing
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

/// An ally's public encryption key as uploaded at invite acceptance, together
/// with their passphrase-wrapped private key (opaque to the server).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllyKeyUpload {
    pub enc_pubkey: EncPublicKey,
    /// Serialized `faro_crypto::WrappedSecret`, opaque to the server.
    pub wrapped_privkey: serde_json::Value,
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

    #[test]
    fn opaque_json_survives_being_stored_as_text() {
        // Found by the `api` fuzz target. The server stores
        // `wrapped_privkey.to_string()` and later matches the row by the
        // text of the value it parsed back; without correctly rounded
        // float parsing this number came back one ulp off, so the text
        // changed and the match could never succeed.
        let json = r#"{"enc_pubkey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
            "wrapped_privkey":{"x":9555555555555555555555555555555555555555555555555555556.0472870}}"#;
        let up: AllyKeyUpload = serde_json::from_str(json).unwrap();
        let stored = up.wrapped_privkey.to_string();
        let back: serde_json::Value = serde_json::from_str(&stored).unwrap();
        assert_eq!(back, up.wrapped_privkey);
        assert_eq!(back.to_string(), stored);
    }
}
