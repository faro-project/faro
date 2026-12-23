//! What the core tells the shell and the pages: the command contract's
//! types (apps/ally/README.md). Everything here is `snake_case` JSON.

use crate::error::CoreError;
use crate::link::InvitePrivate;
use crate::secrets::SecretPlace;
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

/// Where the session tokens are kept, for the pages to say (Settings, and
/// the sign-in screen on Linux when there is no keyring).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SecretsStatus {
    pub place: SecretPlace,
    /// The secrets are in a file because no keyring was running at the
    /// start, and one is now: they can be moved to it
    /// (`secrets_move_to_keyring`).
    pub keyring_offered: bool,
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
        /// The member's key and the link secret, if they sent the link
        /// themself (PROTOCOL.md §5.3).
        own: Option<InvitePrivate>,
    },
    /// A click on a notification: open a member's feed (ALLY-APP.md §12).
    Open {
        account: String,
        /// Without a trailing slash.
        instance_url: String,
        /// The instance's own name for itself, as text.
        instance_name: String,
        member_id: String,
        member_name: String,
        /// Ask the person first. False only for a link made by this run's
        /// own notification, for the account that is open.
        confirm: bool,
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
    /// What a click on it opens: a `faro-ally://open` link with this run's
    /// nonce, for the shell to hand back to the core.
    pub link: String,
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

pub type ForgetFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>;

/// How the core gets the phone's push address. The shell implements it
/// with the platform's plugin; a computer has none.
pub trait PushTokens: Send + Sync {
    /// With `prompt`, ask the person for permission if they haven't been
    /// asked. Without it, answer only if permission is already given.
    /// Errors: `permission_denied`, `no_play_services`, `no_push_address`,
    /// `push_unavailable`.
    fn token(&self, prompt: bool) -> TokenFuture<'_>;

    /// No account on this phone uses push: give the push address up, where
    /// the system lets an app do that (Android: the FCM token is deleted,
    /// and the app stops talking to Firebase). The core calls this every
    /// time it finds push unused, so it must cost nothing when there is no
    /// address to give up. It never fails: what couldn't be done now is
    /// tried again at the next call.
    fn forget(&self) -> ForgetFuture<'_> {
        Box::pin(async {})
    }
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
    /// Windows Hello: a face, a fingerprint or the Hello PIN. The app can't
    /// ask for the first two alone.
    WindowsHello,
    /// Android's biometric prompt, with a Class 3 (strong) sensor.
    AndroidBiometric,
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
///
/// Both `seal` and `open` may show the system's prompt and wait for the
/// person, so neither may run on a thread the window needs. On Android
/// every method, `device` too, is answered on the system's UI thread, which
/// is the thread a Tauri command that isn't `async` runs on: the shell
/// calls none of them there.
///
/// `account` is the app's account id. Apple's enclave key travels inside
/// the sealed copy, so it needs nothing from it; Windows Hello and the
/// Android Keystore keep a key of their own for each account, under a name
/// made from it.
pub trait Biometrics: Send + Sync {
    fn device(&self) -> BioDevice;
    /// Seal `secret` for `context`. May ask the person: on Apple devices it
    /// never does (it uses the enclave key's public half); on Windows and
    /// Android sealing needs a check of its own (ALLY-APP.md §9.3). The
    /// caller runs it off the window's thread.
    fn seal(&self, account: &str, secret: &[u8], context: &[u8]) -> Result<Vec<u8>, BioError>;
    /// Open what `seal` made for the same `context`. The system asks for
    /// the fingerprint or face, showing `reason`, and this call waits for
    /// the answer: it must not run on a thread the window needs.
    fn open(
        &self,
        account: &str,
        sealed: &[u8],
        context: &[u8],
        reason: &str,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, BioError>;
    /// The account's sealed copy was deleted: delete the device key that
    /// opened it too, if it lives outside the copy. Asks the person
    /// nothing, and has nothing to report: a key that stays is useless
    /// without its copy.
    fn discard(&self, account: &str);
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
    /// Where the secrets were first kept, chosen once (Linux:
    /// ALLY-APP.md §9.6) and never changed but by the person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<SecretPlace>,
    #[serde(default)]
    pub active: Option<String>,
    #[serde(default)]
    pub accounts: Vec<Record>,
}
