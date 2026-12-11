//! What the core tells the shell and the pages: the command contract's
//! types (apps/ally/README.md). Everything here is `snake_case` JSON.

use crate::error::CoreError;
use faro_proto::push::{PushEnvironment, PushPlatform};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppInfo {
    pub version: String,
    /// `macos`, `windows`, `linux`, `ios` or `android`.
    pub platform: String,
    pub mobile: bool,
    /// A development build: `http://localhost` instances are allowed.
    pub dev: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserBrief {
    pub id: String,
    pub email: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    /// The instance's id or key is no longer the pinned one.
    IdentityChanged,
    /// The instance has no app sign-in.
    InstanceTooOld,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PushState {
    /// Not a phone, or the instance has no relay or names another one.
    Unavailable,
    Off,
    On,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppAccount {
    pub id: String,
    /// Without a trailing slash.
    pub instance_url: String,
    pub instance_name: String,
    pub instance_id: String,
    pub identity_key_id: String,
    pub signed_in: bool,
    pub user: Option<UserBrief>,
    pub problem: Option<Problem>,
    pub notifications: bool,
    pub push: PushState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountList {
    pub accounts: Vec<AppAccount>,
    pub active: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstanceProbe {
    pub instance_url: String,
    pub instance_name: String,
    pub instance_id: String,
    pub identity_key_id: String,
    pub server_version: String,
    /// `protocol` of `/.well-known/faro`. The core refuses to add or use an
    /// instance that doesn't speak [`faro_proto::api::PROTOCOL_VERSION`].
    pub protocol: u16,
    pub supported: bool,
    pub push_relay: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiResponse {
    pub status: u16,
    pub retry_after_secs: Option<u64>,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiBytes {
    pub status: u16,
    pub content_type: Option<String>,
    pub body_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingSignIn {
    pub account: String,
    pub email: String,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemberCount {
    pub member_id: String,
    pub display_name: String,
    pub is_self: bool,
    pub urgent: u32,
    pub normal: u32,
    pub newest_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountSummary {
    pub account: String,
    /// False if the last poll failed; the counts are then the previous ones.
    pub ok: bool,
    pub checked_at_ms: i64,
    pub members: Vec<MemberCount>,
}

/// A link the app was opened with that the pages must handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PendingLink {
    Invite {
        /// The account on the link's instance, or `null` if the instance
        /// isn't in the app yet: the pages add it first, showing its name.
        account: Option<String>,
        /// Without a trailing slash.
        instance_url: String,
        token: String,
    },
}

/// A notification the shell should show. Never anything decrypted: only
/// what the instance's own alert email says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Notification {
    pub account: String,
    pub member_id: String,
    pub title: String,
    pub body: String,
}

/// What the core tells the shell as things happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    AccountsChanged(AccountList),
    SummaryChanged(Vec<AccountSummary>),
    SigninFinished { account: String },
    SigninFailed(CoreError),
    LinkReceived,
    Notify(Notification),
    Live(LiveHint),
}

/// Something changed on an account's instance (`live-hint` in the window):
/// its pages reload what it names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveHint {
    pub account: String,
    /// `feed` (one member's activity), `inbox` (reach-outs to this person),
    /// or `resync` (anything may have changed).
    pub kind: String,
    /// The member whose feed changed, with `feed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
}

/// Where the core's events go. The shell forwards them to the window and
/// the notification centre.
pub trait Events: Send + Sync {
    fn emit(&self, event: Event);
}

/// An [`Events`] that drops everything.
pub struct NoEvents;

impl Events for NoEvents {
    fn emit(&self, _event: Event) {}
}

/// This phone's push address, as the system gave it to the app.
#[derive(Clone)]
pub struct PushToken {
    pub platform: PushPlatform,
    pub environment: PushEnvironment,
    pub token: String,
}

impl std::fmt::Debug for PushToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushToken")
            .field("platform", &self.platform)
            .finish_non_exhaustive()
    }
}

pub type TokenFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<PushToken, CoreError>> + Send + 'a>>;

/// How the core gets the phone's push address. The shell implements it
/// with the platform's plugin; a computer has none.
pub trait PushTokens: Send + Sync {
    /// With `prompt`, ask the person for permission if they haven't been
    /// asked. Without it, answer only if permission is already given.
    /// Errors: `permission_denied`, `push_unavailable`.
    fn token(&self, prompt: bool) -> TokenFuture<'_>;
}

// ---------------------------------------------------------------------------
// Unlocking keys with a fingerprint or a face (docs/ALLY-APP.md §9.3).

/// What the device has for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BioAvailability {
    /// Nothing: no sensor, no secure hardware, or a build that can't use it.
    Unavailable,
    /// A sensor, with no fingerprint or face enrolled.
    NotSetUp,
    Ready,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BioMethod {
    TouchId,
    FaceId,
    OpticId,
}

/// The device's answer, without asking the person anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BioDevice {
    pub available: BioAvailability,
    pub method: Option<BioMethod>,
}

/// What the pages are told about one key of one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BioStatus {
    pub available: BioAvailability,
    pub method: Option<BioMethod>,
    /// A copy of this key is kept for the fingerprint or face to open.
    pub enabled: bool,
}

/// The key the fingerprint or face released, for the pages to unlock with.
#[derive(Clone, Serialize)]
pub struct BioSecret {
    /// What `bio_enable` was given: base64 as the API writes it (URL-safe,
    /// unpadded).
    pub secret: String,
}

impl std::fmt::Debug for BioSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BioSecret").finish_non_exhaustive()
    }
}

impl Drop for BioSecret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BioError {
    /// The device can't do it, now or at all.
    Unavailable,
    /// The person, the app or the system dismissed the question.
    Cancelled,
    /// What was sealed can't be opened any more: other fingerprints or
    /// another face are enrolled now, or it was sealed for something else.
    Invalidated,
    Failed(String),
}

/// The device's secure hardware and its fingerprint or face sensor. The
/// shell implements it (on Apple devices, with the Secure Enclave); the
/// core decides what is sealed, for whom, and where the result is kept.
///
/// What an implementation must guarantee: `open` succeeds only after the
/// device itself has checked the person's fingerprint or face, for this
/// one call, in hardware the app can't talk its way past; and what `seal`
/// returns is useless on any other device and without that check.
pub trait Biometrics: Send + Sync {
    fn device(&self) -> BioDevice;
    /// Seal `secret` for `context`. Asks the person nothing.
    fn seal(&self, secret: &[u8], context: &[u8]) -> Result<Vec<u8>, BioError>;
    /// Open what `seal` made for the same `context`. The system asks for
    /// the fingerprint or face, showing `reason`, and this call waits for
    /// the answer: it must not run on a thread the window needs.
    fn open(
        &self,
        sealed: &[u8],
        context: &[u8],
        reason: &str,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, BioError>;
}

// ---------------------------------------------------------------------------
// What is kept on disk (`accounts.json`). Never a secret.

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PushRecord {
    pub platform: PushPlatform,
    pub registered_at_ms: i64,
    /// BLAKE3 of the push address the registration was made with, to
    /// notice when the system changes it.
    pub token_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingRecord {
    pub email: String,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Record {
    pub id: String,
    /// Normalized, ending in `/`.
    pub instance_url: String,
    pub instance_name: String,
    pub instance_id: String,
    pub identity_pubkey: faro_proto::SignPublicKey,
    /// The relay the instance last said it sends through.
    #[serde(default)]
    pub push_relay: Option<String>,
    #[serde(default)]
    pub user: Option<UserBrief>,
    #[serde(default)]
    pub signed_in: bool,
    #[serde(default)]
    pub problem: Option<Problem>,
    #[serde(default = "yes")]
    pub notifications: bool,
    #[serde(default)]
    pub push: Option<PushRecord>,
    #[serde(default)]
    pub pending: Option<PendingRecord>,
    /// Counts start here: when the person last looked (the instance's clock).
    #[serde(default)]
    pub seen_at_ms: i64,
    /// Per member, the newest urgent item already notified about.
    #[serde(default)]
    pub notified: BTreeMap<String, i64>,
    /// Whether a sealed copy of the account's keys is kept, for the
    /// fingerprint or face to open. Only that there is one: the copy is in
    /// the secret store.
    #[serde(default, rename = "bio_copy")]
    pub bio: bool,
    /// What an older version wrote as `bio`: the kinds of key it kept a
    /// copy of, under a name for each. Read only to find them, so
    /// `Core::open` can delete those copies; never written.
    #[serde(default, rename = "bio", skip_serializing)]
    pub bio_by_kind: Option<serde_json::Value>,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct AccountsFile {
    pub v: u32,
    #[serde(default)]
    pub active: Option<String>,
    #[serde(default)]
    pub accounts: Vec<Record>,
}
