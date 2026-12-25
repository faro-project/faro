//! What Kotlin sees: the [`AndroidPlatform`] it implements, and the records,
//! enums and errors of [`crate::FaroAndroid`]. Kotlin names are UniFFI's
//! camelCase of these; error enums become `…Exception` classes.

use std::fmt;

/// The Android side of the platform, implemented in Kotlin (a foreign
/// trait). Rust calls it from its own worker threads, never the main
/// thread, one call at a time.
#[uniffi::export(with_foreign)]
pub trait AndroidPlatform: Send + Sync {
    /// One screenshot of the default display, already downscaled on the
    /// Kotlin side so the longest side is at most 768 px, as tightly packed
    /// RGBA8888 rows (`rgba.len() == width * height * 4`). Kotlin keeps no
    /// copy: it recycles its bitmaps and zeroes its own byte array once this
    /// returns.
    fn capture_screen(&self) -> Result<CapturedFrame, CaptureError>;
    /// Whether the accessibility service is enabled and connected.
    fn permission_state(&self) -> PermissionState;
    fn foreground_app(&self) -> Option<ForegroundApp>;
    /// The active browser tab's address, reduced by Kotlin to
    /// `scheme://host/` (never a path or query). Rust checks it again.
    fn browser(&self) -> Option<BrowserTab>;
    fn idle_secs(&self) -> u64;
    fn is_locked(&self) -> bool;
    fn display_asleep(&self) -> bool;
    /// Signals observed since the last call.
    fn poll_tamper(&self) -> Vec<AndroidTamper>;
    /// Show the monitoring notice (ARCHITECTURE.md §12).
    fn show_notice(&self, text: String);
    /// The boot clock the unblock delay runs on (BLOCKING.md §7 "Clock"):
    /// `SystemClock.elapsedRealtime()` and `Settings.Global.BOOT_COUNT`.
    /// Must not throw; unreadable is `boot_id: None`.
    fn boot_clock(&self) -> BootReading;
    /// Wrap a secret (the device key or the inbox key) with the Android
    /// Keystore's key for it, making that key the first time (docs/ANDROID.md
    /// §10). `None` if the Keystore can't do it now: nothing is written then.
    fn wrap_secret(&self, plain: Vec<u8>) -> Option<Vec<u8>>;
    /// Open what [`Self::wrap_secret`] made. Never makes a key.
    fn unwrap_secret(&self, wrapped: Vec<u8>) -> SecretOpened;
}

/// What opening a wrapped secret came to.
#[derive(uniffi::Enum)]
pub enum SecretOpened {
    Opened {
        plain: Vec<u8>,
    },
    /// The Keystore key is gone for good (a reset, a restore, an
    /// invalidated key): the phone has lost its keys.
    KeyGone,
    /// The Keystore failed just now: try again later, change nothing.
    Failed,
}

/// One reading of Android's boot clock.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BootReading {
    /// Which boot `boot_ms` counts from (the boot count), or `None` when
    /// the phone won't say: the delay clock then counts every reading as a
    /// possible restart and credits less.
    pub boot_id: Option<String>,
    /// Milliseconds since boot, deep sleep included. Nobody can set it.
    pub boot_ms: u64,
}

/// The website block list in force on this phone: what the DNS filter and
/// the block screen enforce (docs/BLOCKING.md §10). It never holds a
/// loosening that is still waiting out its delay. Read-only.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct BlockFilter {
    /// Sites blocked, with their subdomains.
    pub sites: Vec<String>,
    /// Categories blocked (`adult`, `gambling`, ...).
    pub categories: Vec<String>,
    /// Sites allowed, with their subdomains.
    pub allowed: Vec<String>,
    /// The instance's own host name, which is always allowed.
    pub instance_host: Option<String>,
    /// The list version it comes from; `None` before the first list, when
    /// nothing is blocked.
    pub list_version: Option<u64>,
}

/// What the member chose to see on their own block screen (docs/BLOCKING.md
/// §9.1), for the list in force: their words, and the day's picture.
/// Only from a screen signed by the member key the phone pinned and made
/// for that list. For the block screen and nothing else: never log it,
/// report it or show it anywhere an ally could see. `Debug` leaves the
/// words out.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct BlockScreenWords {
    /// The words, one line, at most 600 characters. Empty when the member
    /// chose only a picture.
    pub passage: String,
    /// Under the passage: `1 Corinthians 10:13`. May be empty.
    pub reference: String,
    /// After the reference: `BSB`. May be empty.
    pub source: String,
    /// The line under the passage: the reference and the source joined by
    /// " · ", either alone when the other is empty, empty when both are.
    pub attribution: String,
    /// The day's picture from the member's art set, or `None` when they
    /// chose none (or a set this build doesn't know).
    pub picture: Option<BlockScreenPicture>,
}

impl fmt::Debug for BlockScreenWords {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockScreenWords")
            .field("passage_chars", &self.passage.chars().count())
            .field("picture", &self.picture)
            .finish_non_exhaustive()
    }
}

/// One of the pictures compiled into the core (`faro-art`): an opaque JPEG,
/// 3:4 portrait, amber on graphite.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct BlockScreenPicture {
    /// The JPEG's bytes (`BitmapFactory.decodeByteArray`).
    pub jpeg: Vec<u8>,
    pub width: u32,
    pub height: u32,
    /// Under the picture, like a museum label:
    /// `Knight, Death, and the Devil · Albrecht Dürer, 1513`.
    pub caption: String,
    /// What is in it, for a screen reader (`contentDescription`).
    pub alt: String,
}

impl fmt::Debug for BlockScreenPicture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockScreenPicture")
            .field("jpeg", &format_args!("<{} bytes>", self.jpeg.len()))
            .field("caption", &self.caption)
            .finish_non_exhaustive()
    }
}

/// Told when [`BlockFilter`] changes (a list arrived, a tightening applied,
/// a waiting loosening came due). Called on one of Rust's worker threads.
#[uniffi::export(with_foreign)]
pub trait FilterListener: Send + Sync {
    fn filter_changed(&self, filter: BlockFilter);
}

/// A screenshot. Holds unblurred pixels: Rust moves `rgba` into a zeroizing
/// `faro_platform::Frame` as soon as it arrives, and `Debug` never prints
/// it.
#[derive(uniffi::Record)]
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl fmt::Debug for CapturedFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedFrame")
            .field("width", &self.width)
            .field("height", &self.height)
            .field(
                "rgba",
                &format_args!("<{} bytes redacted>", self.rgba.len()),
            )
            .finish()
    }
}

/// Why [`AndroidPlatform::capture_screen`] returned no frame.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum CaptureError {
    /// The accessibility service isn't enabled or connected.
    #[error("the accessibility service is off")]
    PermissionDenied,
    /// A `FLAG_SECURE` window is on the screen (Android 14 and later: the
    /// screenshot's secure-window error; before: a blank frame). Android
    /// doesn't say which window is secure, so Kotlin lists the app windows
    /// on the screen, and Rust decides whom to name
    /// ([`crate::platform::secure_window_owner`]): never the system's own
    /// UI while another app is visible next to it.
    #[error("a secure window is on the screen")]
    SecureWindow { windows: Vec<VisibleWindow> },
    /// Rate limited, display off, or an internal error.
    #[error("capture unavailable: {reason}")]
    Unavailable { reason: String },
}

/// An app window on the screen when a capture was refused for a secure
/// window (one in full screen; two in split screen; more in freeform).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VisibleWindow {
    /// Its app's package.
    pub package: String,
    /// The window the person is using (active or focused).
    pub active: bool,
    /// The class of the screen its app last brought to the front, as the
    /// accessibility events name it, if known: tells the settings app's
    /// credential prompt from its other screens.
    pub activity: Option<String>,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for CaptureError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        CaptureError::Unavailable { reason: e.reason }
    }
}

/// The accessibility service's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PermissionState {
    Granted,
    Denied,
    NotDetermined,
}

/// The app in front.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ForegroundApp {
    pub package: String,
    pub label: Option<String>,
}

/// The active browser tab. `origin` is `scheme://host/` at most; never log
/// it.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct BrowserTab {
    pub browser_package: String,
    pub origin: String,
    pub incognito: bool,
}

impl fmt::Debug for BrowserTab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserTab")
            .field("browser_package", &self.browser_package)
            .field("incognito", &self.incognito)
            .finish_non_exhaustive()
    }
}

/// Tamper and context signals the app observes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum AndroidTamper {
    /// The accessibility service was turned off or lost its connection:
    /// `permission_revoked` (`accessibility_service`), urgent.
    AccessibilityDisabled,
    /// Device admin `onDisableRequested` / `onDisabled`:
    /// `permission_revoked` (`device_admin`), urgent.
    DeviceAdminDisableRequested,
    /// Faro isn't an active device admin, so it could be uninstalled or
    /// force-stopped with nothing said until the missed check-in:
    /// `permission_revoked` (`device_admin`, `never_granted` when it never
    /// was), urgent. Kotlin raises it once the member has had time to
    /// finish setup.
    DeviceAdminInactive { never_granted: bool },
    /// A `FLAG_SECURE` window of `app` (its package) is in front. Rust
    /// debounces it like a capture refused for it.
    SecureWindow { app: String },
    /// The DNS-only VPN is off (BLOCKING.md §10): `filter_off`, urgent. The
    /// website filter isn't running, so the sites the member chose to block
    /// aren't blocked. Kotlin raises it once the VPN has been down past its
    /// grace (a reconnect, a network change), and again if it stays down.
    FilterOff { cause: FilterOffReason },
    /// Every cause of [`Self::FilterOff`] raised before has cleared: the
    /// DNS-only VPN is up again, Always-on VPN is back on and Private DNS
    /// is off. A `restored` event (`filter_off`), normal urgency, so the
    /// allies' alert can say the filter has been back on since then
    /// (PROTOCOL.md §3.7). Kotlin raises it only after a `FilterOff`.
    FilterOn,
    /// Context only (the daily report).
    BatteryOptimizationOn,
    /// Context only (the daily report).
    UsbDebuggingOn,
}

/// How the DNS-only VPN came to be off, as far as Kotlin can tell.
/// Mirrors `faro_proto::body::FilterOffCause` for what Android can see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum FilterOffReason {
    /// The VPN stopped: the member turned it off, or the system did.
    VpnDisconnected,
    /// Another VPN took over (Android lets only one run).
    OtherVpn,
    /// Always-on VPN was turned off for Faro.
    OnDemandOff,
    /// Private DNS (DNS over TLS) is on, which the filter can't see into.
    EncryptedDns,
}

/// A change in the phone's session, as Kotlin learns it from broadcasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SessionEvent {
    Locked,
    Unlocked,
    DisplaySleep,
    DisplayWake,
}

/// What [`crate::FaroAndroid::preview_enrollment`] shows the member to
/// confirm.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnrollPreview {
    /// The instance's name, from its discovery document (sanitized).
    pub instance_name: String,
    pub instance_url: String,
    /// The member key fingerprint the link names (`m`), if it names one:
    /// enrollment then refuses any other member key.
    pub member_fingerprint: Option<String>,
}

/// The enrolled device.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnrolledDevice {
    pub device_id: String,
    /// The device key's fingerprint, which the member compares with the
    /// one the web app shows before approving, unless a link proof does it
    /// for them.
    pub device_fingerprint: String,
    /// The device sent a link proof (PROTOCOL.md §5.3): the web app approves
    /// it without a comparison, by itself if the page that made the link is
    /// still open. `false` for a link without a secret (`s`).
    pub link_proof_sent: bool,
}

/// The member's decision on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ApprovalState {
    /// Enrolled, waiting for the member to approve it in the web app.
    Pending,
    /// Approved: the recipients are known and the runtime can run.
    Active,
    /// The member removed the device (or the account was deleted). Final:
    /// enroll again with a new code.
    Refused,
}

/// How [`crate::FaroAndroid::leave`] ended. In each case monitoring has
/// ended and the enrollment is cleared: the app can be uninstalled, or the
/// phone enrolled again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LeaveOutcome {
    /// The instance acknowledged the `goodbye`: the allies are told that
    /// Faro was removed from this phone.
    Told,
    /// The `goodbye` was written but the instance didn't acknowledge it in
    /// time; the allies will see that the phone stopped checking in.
    NotConfirmed,
    /// The member never approved this phone, so there were no allies to
    /// tell.
    NotApproved,
    /// The instance had already retired this phone; the allies were told
    /// then.
    AlreadyRemoved,
    /// The phone wasn't enrolled.
    NotEnrolled,
}

/// What happened when the member tapped Reach out
/// ([`crate::FaroAndroid::reach_out`]); the words are the app's. Mirrors
/// `faro_client::ReachOutOutcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ReachOutResult {
    /// Sent: this many allies were told.
    Sent { recipients: u32 },
    /// No allies yet, so nobody to tell.
    NoAllies,
    /// Already 3 reach outs in the last hour.
    TooMany,
    /// The member hasn't approved this phone yet.
    NotApproved,
    /// The instance won't send for this account or phone.
    NotAllowed,
    /// The instance couldn't be reached. Nothing was sent, as far as the
    /// phone knows.
    Unreachable,
}

impl From<faro_client::ReachOutOutcome> for ReachOutResult {
    fn from(o: faro_client::ReachOutOutcome) -> Self {
        use faro_client::ReachOutOutcome as O;
        match o {
            O::Sent { recipients } => ReachOutResult::Sent { recipients },
            O::NoAllies => ReachOutResult::NoAllies,
            O::TooMany => ReachOutResult::TooMany,
            O::NotApproved => ReachOutResult::NotApproved,
            O::NotAllowed => ReachOutResult::NotAllowed,
            O::Unreachable => ReachOutResult::Unreachable,
        }
    }
}

/// For the status screen and the notification text. State only: nothing
/// here changes monitoring.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AndroidStatus {
    /// One line ("Monitoring", "Accessibility is off", "Paused").
    pub headline: String,
    /// What it means and what to do.
    pub detail: Option<String>,
    pub enrolled: bool,
    /// Approved, so the runtime can run ([`ApprovalState::Active`]); not
    /// "capturing right now".
    pub active: bool,
    /// While paused: when the pause ends by itself, if it has an end (ms
    /// since the epoch).
    pub paused_until_ms: Option<i64>,
    /// A stable code for what is wrong, if anything, so the app can offer
    /// the fix: `accessibility_off`, `capture_failing`, `unreachable`,
    /// `identity_mismatch`, `removed`, `left`, `start_failed`.
    pub problem: Option<String>,
    /// This phone's clock is far off the instance's (beyond
    /// `faro_core::ClockGuard`'s threshold, the one at which allies are
    /// told): how far, which way and what to do, in one paragraph for the
    /// enrollment and status screens. Faro corrects for it meanwhile.
    pub clock_warning: Option<String>,
}

/// What the app gathers for a problem report (PARITY.md §5): text the
/// core cannot see. Each becomes one file. None may hold a site, an app's
/// name or a window title; the core redacts them all the same.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ReportFacts {
    /// The app's version name.
    pub app_version: String,
    /// What the status screen shows now.
    pub status: String,
    /// The permissions and settings Faro depends on, and whether each is
    /// as it should be.
    pub permissions: String,
    /// Android's version, the phone's model, free storage, battery saver,
    /// the kind of network.
    pub system: String,
    /// The kind and time of each tamper signal the app raised lately
    /// (a permission turned off, the device admin removed); empty if none.
    pub tamper: String,
    /// Names to remove wherever they appear: the member's, as the app
    /// knows it. The core adds the phone's name itself.
    pub private_people: Vec<String>,
}

/// A problem report, built and redacted but not written anywhere. The app
/// shows `summary` (and `full_text` on request) and writes `zip` to its
/// cache only when the member chooses to share it.
#[derive(Clone, uniffi::Record)]
pub struct ProblemReport {
    /// The zip's file name (`faro-report-….zip`).
    pub file_name: String,
    /// Each file, its size and what it is, and what was taken out.
    pub summary: String,
    /// Everything in the report, file after file.
    pub full_text: String,
    /// The zip itself.
    pub zip: Vec<u8>,
}

impl fmt::Debug for ProblemReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProblemReport")
            .field("file_name", &self.file_name)
            .field("zip_len", &self.zip.len())
            .finish_non_exhaustive()
    }
}

/// Why a call failed. Kotlin sees `FaroAndroidException.<Variant>` with the
/// message; the variant is what the app acts on.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum FaroAndroidError {
    /// The link, code or device name is malformed, or the call isn't
    /// valid now (enroll before preview).
    #[error("{0}")]
    Invalid(String),
    /// Couldn't reach the instance, or it failed; try again later.
    #[error("{0}")]
    Network(String),
    /// The instance answered, but its TLS certificate couldn't be verified
    /// (an issuer this phone doesn't trust, an expired certificate, another
    /// name). Not the phone's network; the instance's operator fixes it.
    #[error("{0}")]
    Certificate(String),
    /// The instance refused, isn't a Faro instance this app can use, or is
    /// too old to know Android.
    #[error("{0}")]
    Instance(String),
    /// Something the instance sent doesn't check out (a changed identity, a
    /// member key the link doesn't name, a forged endorsement). Nothing was
    /// trusted or stored.
    #[error("{0}")]
    Integrity(String),
    /// Not enrolled, already enrolled, or removed.
    #[error("{0}")]
    State(String),
    /// Local storage (the data directory) failed.
    #[error("{0}")]
    Storage(String),
}
