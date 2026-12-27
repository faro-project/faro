//! Plaintext event bodies. These are JSON-serialized and then encrypted; the
//! instance never sees them. Only the member's devices, the member and their
//! allies can read them.
//!
//! **Invariant (§3.5):** the only image type that can appear here is
//! [`BlurredThumbnail`]. There is deliberately no field, variant or setting
//! that can carry an unblurred frame.

use crate::encoding::b64;
use serde::{Deserialize, Serialize};

/// Outcome of the fusion/policy engine for one capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rating {
    Clean,
    Low,
    Medium,
    High,
}

/// Where a reason came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonSource {
    Image,
    Domain,
    Title,
    App,
    Ocr,
    Context,
    /// A burst of blocked DNS lookups on an iPhone (`dns:adult ×6, 4 hosts,
    /// 3 min, screen on`). The label carries the whole explanation.
    Dns,
}

/// One explainable reason, e.g. `image:explicit 0.93` or `domain:adult`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reason {
    pub source: ReasonSource,
    pub label: String,
    /// Classifier score in `[0, 1]`, if the reason has one.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "finite_score"
    )]
    pub score: Option<f32>,
}

/// A score must be a finite `f32`. JSON numbers beyond its range (`1e39`)
/// would otherwise decode as infinity, which encodes as `null`: the score
/// would silently vanish the next time the body is written.
fn finite_score<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<f32>, D::Error> {
    match Option::<f32>::deserialize(d)? {
        Some(s) if !s.is_finite() => Err(serde::de::Error::custom(
            "reason score is not a finite 32-bit number",
        )),
        s => Ok(s),
    }
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let src = serde_json::to_value(self.source)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        match self.score {
            Some(s) => write!(f, "{src}:{} {s:.2}", self.label),
            None => write!(f, "{src}:{}", self.label),
        }
    }
}

/// Longest side of a [`BlurredThumbnail`], in pixels: `faro-detect`'s
/// `THUMBNAIL_SIDE`.
pub const MAX_THUMBNAIL_SIDE: u32 = 320;
/// Largest PNG a [`BlurredThumbnail`] carries: more than an uncompressed
/// 320 × 320 RGB image needs (about 300 KiB), so any encoder's output fits.
pub const MAX_THUMBNAIL_PNG: usize = 512 * 1024;
/// Longest transform marker, in bytes.
pub const MAX_THUMBNAIL_TRANSFORM: usize = 32;

/// A heavily blurred and pixelated PNG thumbnail (~320 px wide, σ≈12 blur).
///
/// It carries already-blurred bytes and a marker of the transform used.
/// The blur itself is `faro-detect`'s (`blur_thumbnail`), which this crate
/// can't check. What it does check, everywhere one is made or decoded
/// ([`BlurredThumbnail::new`], and `Deserialize` through the same checks),
/// is the shape: a PNG of at most [`MAX_THUMBNAIL_SIDE`] a side whose
/// header matches `width` and `height`, so no full-size frame fits in one.
/// The fields can be read but not set outside this crate
/// (`#[non_exhaustive]`): the constructor is the only way to make one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ThumbnailFields")]
#[non_exhaustive]
pub struct BlurredThumbnail {
    pub width: u32,
    pub height: u32,
    /// Describes the irreversible transform, e.g. `"gauss12+pix8"`.
    pub transform: String,
    #[serde(with = "b64")]
    pub png: Vec<u8>,
}

/// Why bytes can't be a [`BlurredThumbnail`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ThumbnailError {
    #[error("thumbnail is {0}×{1}; a side must be 1 to {MAX_THUMBNAIL_SIDE} px")]
    Size(u32, u32),
    #[error(
        "thumbnail transform must be 1 to {MAX_THUMBNAIL_TRANSFORM} printable ASCII characters"
    )]
    Transform,
    #[error("thumbnail is not a PNG")]
    NotPng,
    #[error("thumbnail PNG is {0}×{1}, not the size it claims")]
    PngSize(u32, u32),
    #[error("thumbnail PNG is larger than {MAX_THUMBNAIL_PNG} bytes")]
    TooLarge,
}

impl BlurredThumbnail {
    /// A thumbnail from the blur's output: `png` is its PNG encoding,
    /// `width × height` its size and `transform` names the transform. Only
    /// the blur (`faro_detect::blur_thumbnail`) should call this; it checks
    /// the shape, not the blur.
    pub fn new(
        width: u32,
        height: u32,
        transform: &str,
        png: Vec<u8>,
    ) -> Result<Self, ThumbnailError> {
        let side = 1..=MAX_THUMBNAIL_SIDE;
        if !side.contains(&width) || !side.contains(&height) {
            return Err(ThumbnailError::Size(width, height));
        }
        if transform.is_empty()
            || transform.len() > MAX_THUMBNAIL_TRANSFORM
            || !transform.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(ThumbnailError::Transform);
        }
        if png.len() > MAX_THUMBNAIL_PNG {
            return Err(ThumbnailError::TooLarge);
        }
        // The signature, then the IHDR chunk, which PNG requires first:
        // length 13, type, width and height (big-endian).
        const SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
        let ihdr = png
            .strip_prefix(SIGNATURE)
            .and_then(|r| r.strip_prefix(&[0, 0, 0, 13]))
            .and_then(|r| r.strip_prefix(b"IHDR"))
            .filter(|r| r.len() >= 8)
            .ok_or(ThumbnailError::NotPng)?;
        let be = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let (pw, ph) = (be(&ihdr[..4]), be(&ihdr[4..8]));
        if (pw, ph) != (width, height) {
            return Err(ThumbnailError::PngSize(pw, ph));
        }
        Ok(BlurredThumbnail {
            width,
            height,
            transform: transform.to_owned(),
            png,
        })
    }
}

/// The JSON fields of a [`BlurredThumbnail`], before its checks.
#[derive(Deserialize)]
struct ThumbnailFields {
    width: u32,
    height: u32,
    transform: String,
    #[serde(with = "b64")]
    png: Vec<u8>,
}

impl TryFrom<ThumbnailFields> for BlurredThumbnail {
    type Error = ThumbnailError;

    fn try_from(f: ThumbnailFields) -> Result<Self, ThumbnailError> {
        BlurredThumbnail::new(f.width, f.height, &f.transform, f.png)
    }
}

/// Foreground application info.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AppInfo {
    /// Bundle id / executable name, e.g. `com.google.Chrome` or `chrome.exe`.
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Browser context reported by the extension or OS accessibility fallback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BrowserContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default)]
    pub incognito: bool,
}

/// Body of a `flag` event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlagBody {
    pub rating: Rating,
    pub reasons: Vec<Reason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<AppInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<BrowserContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail: Option<BlurredThumbnail>,
    /// True if this capture was taken during burst mode.
    #[serde(default)]
    pub burst: bool,
    /// The OS account whose session was captured (§3.6), as a short local
    /// label (see [`account_label`]). Only inside the encrypted body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

/// Longest OS-account label carried in an event body or report.
pub const MAX_ACCOUNT_LABEL: usize = 64;

/// The short local label for an OS account (ARCHITECTURE.md §3.6): the
/// account's short name with control characters removed, trimmed and cut
/// to [`MAX_ACCOUNT_LABEL`] characters. It travels only inside encrypted
/// bodies, so the instance never sees it.
pub fn account_label(name: &str) -> String {
    let cut: String = name
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(MAX_ACCOUNT_LABEL)
        .collect();
    // The cut can land just after a space, so trim again.
    cut.trim_end().to_owned()
}

/// Longest name of a desktop carried in a signal or report, in UTF-8 bytes.
pub const MAX_DESKTOP_LABEL: usize = 64;

/// The name of a desktop session's desktop as it is carried ("gnome",
/// "Hyprland"): it is whatever the login program or the member's own setup
/// says, and allies read it, so control characters and those that reorder or
/// hide text are removed (the list in PROTOCOL.md §5.1), and it is trimmed
/// and cut to [`MAX_DESKTOP_LABEL`] bytes on a character boundary. Empty when
/// nothing is left. It travels only inside encrypted bodies.
pub fn desktop_label(name: &str) -> String {
    let mut out: String = name
        .chars()
        .filter(|c| !c.is_control() && !crate::keys::stripped_from_names(*c))
        .collect::<String>()
        .trim()
        .to_owned();
    let mut end = out.len().min(MAX_DESKTOP_LABEL);
    while !out.is_char_boundary(end) {
        end -= 1;
    }
    out.truncate(end);
    out.truncate(out.trim_end().len());
    out
}

/// Tamper signals (§3.7). Context-only signals are listed here too
/// ([`TamperSignal::is_context_only`]); they go to the daily report instead
/// of becoming `tamper` events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "signal", rename_all = "snake_case")]
pub enum TamperSignal {
    /// A permission Faro needs is off. `never_granted` means the service
    /// never saw it granted to this account on this enrollment (a new
    /// install, or a reinstall that dropped the grant) rather than saw it
    /// turned off (§3.7). Bodies without the field read as `false`.
    PermissionRevoked {
        permission: String,
        #[serde(default, skip_serializing_if = "is_false")]
        never_granted: bool,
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
    /// Captures keep failing: of the whole screen, or, with `one_display`,
    /// of one monitor while the others are captured (§3.7). Which monitor
    /// is not said: its id means nothing to a reader. Bodies without the
    /// field read as `false`.
    CaptureFailing {
        consecutive_failures: u32,
        #[serde(default, skip_serializing_if = "is_false")]
        one_display: bool,
    },
    /// An interactive session of the OS account `user` has had no connected
    /// agent for 90 s (§3.1, §3.7). Every account on the computer is
    /// monitored, so this is active tamper, not context: switching to or
    /// creating another account must not be a way around Faro.
    UnmonitoredUserSession {
        user: String,
    },
    /// A large on-screen window of the app named `app` is excluded from
    /// screen capture (on macOS, `NSWindow.sharingType = .none`), so
    /// captures show what is behind it instead (§3.7). `app` is the app's
    /// display name, or its bundle id when it has none; never a window
    /// title.
    WindowHiddenFromCapture {
        app: String,
    },
    /// iPhone: Screen Time authorization is no longer approved, so the
    /// shields and `denyAppRemoval` are gone and Faro can be deleted
    /// (docs/IOS.md §10.2).
    ScreenTimeRevoked,
    /// The DNS filter is off: the iPhone's tunnel, a computer's resolver
    /// (docs/BLOCKING.md §11) or Android's DNS-only VPN (§10). `cause` says
    /// how, as far as the device could tell.
    FilterOff {
        cause: FilterOffCause,
    },
    /// iPhone: Faro's ManagedSettings store was found cleared or changed
    /// while authorization still stands.
    SettingsCleared,
    /// A computer or Android: a blocked site reached the screen without
    /// going through the DNS filter. The block screen saw a blocked host,
    /// and the filter hadn't blocked a lookup for it in the last 5 minutes
    /// (outside the 2 minutes after a list change), so something got around
    /// it: a browser's own secure DNS, a cached name, a proxy
    /// (docs/BLOCKING.md §11). Active tamper, so a `tamper` event. It names
    /// no site.
    FilterBypassed,
    /// Linux: Faro has no way to see the screen in this kind of desktop
    /// session (docs/LINUX.md §8.3). `desktop` is its name as the session
    /// gives it ([`desktop_label`]), `unknown` when it gives none. Active
    /// tamper, since nothing shown there is seen, and raised in place of
    /// `capture_failing`, once for each agent.
    UnsupportedDesktop {
        desktop: String,
    },
    // Context-only (reported in the daily report, never paged):
    BrowserWithoutExtension {
        browser: String,
    },
    VpnActive,
    VirtualMachine,
    RemoteDesktop,
    /// iPhone: connections to DNS-over-HTTPS resolvers were dropped.
    DohDropped,
    /// iPhone: another VPN is connected.
    OtherVpn,
    /// iPhone: the phone looks jailbroken.
    JailbreakSuspected,
    /// Android: battery optimisation is on for Faro, so the system may stop
    /// it in the background (docs/ANDROID.md §8).
    BatteryOptimizationOn,
    /// Android: USB debugging is on (docs/ANDROID.md §8).
    UsbDebuggingOn,
    /// A computer: the hosts file has an entry for a name the block list or
    /// a blocked category covers (docs/BLOCKING.md §11). It names no site.
    HostsOverride,
}

/// Why a device's DNS filter is off. The first five came with the iPhone;
/// computers and Android add the rest (docs/BLOCKING.md §10, §11), and
/// Android also uses `vpn_disconnected`, `on_demand_off` (Always-on VPN off)
/// and `other_vpn`, and a computer `other_vpn` (a VPN took over DNS).
/// Readers that don't know a cause show the signal without it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterOffCause {
    /// The VPN was switched off.
    VpnDisconnected,
    /// Connect On Demand (iPhone) or Always-on VPN (Android) was turned off.
    OnDemandOff,
    /// Another VPN took over.
    OtherVpn,
    /// The Faro VPN profile was deleted.
    ProfileRemoved,
    /// The tunnel stopped reporting and nothing says why.
    Unknown,
    /// A computer: its DNS no longer points at Faro's resolver after a
    /// re-apply.
    DnsChanged,
    /// Encrypted DNS was turned on for the whole computer, or Android's
    /// Private DNS was set to a provider's host name, so lookups go around
    /// the filter.
    EncryptedDns,
    /// A computer: the resolver can't bind port 53, because another program
    /// holds it.
    ResolverDown,
}

/// One host in a [`EventBody::BlockedSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedHost {
    /// The host only, never a path or query.
    pub host: String,
    pub category: String,
    pub count: u32,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl TamperSignal {
    /// The signal's name on the wire: its `signal` tag.
    pub fn name(&self) -> &'static str {
        match self {
            TamperSignal::PermissionRevoked { .. } => "permission_revoked",
            TamperSignal::AgentKilledRepeatedly { .. } => "agent_killed_repeatedly",
            TamperSignal::IntegrityFailure { .. } => "integrity_failure",
            TamperSignal::ClockManipulation { .. } => "clock_manipulation",
            TamperSignal::WaylandTokenLost => "wayland_token_lost",
            TamperSignal::CaptureFailing { .. } => "capture_failing",
            TamperSignal::UnmonitoredUserSession { .. } => "unmonitored_user_session",
            TamperSignal::WindowHiddenFromCapture { .. } => "window_hidden_from_capture",
            TamperSignal::ScreenTimeRevoked => "screen_time_revoked",
            TamperSignal::FilterOff { .. } => "filter_off",
            TamperSignal::SettingsCleared => "settings_cleared",
            TamperSignal::FilterBypassed => "filter_bypassed",
            TamperSignal::UnsupportedDesktop { .. } => "unsupported_desktop",
            TamperSignal::BrowserWithoutExtension { .. } => "browser_without_extension",
            TamperSignal::VpnActive => "vpn_active",
            TamperSignal::VirtualMachine => "virtual_machine",
            TamperSignal::RemoteDesktop => "remote_desktop",
            TamperSignal::DohDropped => "doh_dropped",
            TamperSignal::OtherVpn => "other_vpn",
            TamperSignal::JailbreakSuspected => "jailbreak_suspected",
            TamperSignal::BatteryOptimizationOn => "battery_optimization_on",
            TamperSignal::UsbDebuggingOn => "usb_debugging_on",
            TamperSignal::HostsOverride => "hosts_override",
        }
    }

    /// Whether this is a context signal (reported in the daily report) rather
    /// than an active tamper attempt.
    pub fn is_context_only(&self) -> bool {
        matches!(
            self,
            TamperSignal::BrowserWithoutExtension { .. }
                | TamperSignal::VpnActive
                | TamperSignal::VirtualMachine
                | TamperSignal::RemoteDesktop
                | TamperSignal::DohDropped
                | TamperSignal::OtherVpn
                | TamperSignal::JailbreakSuspected
                | TamperSignal::BatteryOptimizationOn
                | TamperSignal::UsbDebuggingOn
                | TamperSignal::HostsOverride
        )
    }
}

/// A single setting change that allies are told about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingChange {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new: Option<String>,
}

/// Why a device said goodbye.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoodbyeReason {
    Uninstalled,
    MovedInstance { new_instance_host: String },
    AccountDeleted,
}

/// The decrypted body of any event. `kind` in the header must match the variant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventBody {
    Capture {
        rating: crate::body::Rating,
        count: u32,
    },
    Flag(FlagBody),
    Tamper {
        signal: TamperSignal,
        /// The OS account the signal came from, when it concerns one
        /// session rather than the whole computer (§3.6). See
        /// [`account_label`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
    },
    SettingsChange {
        changes: Vec<SettingChange>,
        /// Pending loosening (docs/IOS.md §9), all in ms since the epoch.
        /// When the member asked for the loosening.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requested_at: Option<i64>,
        /// When it will apply.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        takes_effect_at: Option<i64>,
        /// When the member cancelled it, if they did.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cancelled_at: Option<i64>,
        /// The delay that was in force, in seconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delay_secs: Option<u64>,
    },
    /// iPhone: blocked DNS lookups in one bucket (docs/IOS.md §11). A
    /// `capture`-class event, so its header urgency is `none`.
    BlockedSummary {
        /// Start of the bucket, ms since the epoch.
        bucket_start: i64,
        bucket_secs: u64,
        /// Blocked lookups per category.
        by_category: std::collections::BTreeMap<String, u32>,
        /// The hosts listed (adult and gambling only).
        hosts: Vec<BlockedHost>,
        /// Blocked lookups of hosts not listed above.
        other_hosts: u32,
    },
    /// iPhone: how often a Screen Time shield was shown or closed in one
    /// bucket. Counts only, never app names. A `capture`-class event.
    ShieldSummary {
        /// Start of the bucket, ms since the epoch.
        bucket_start: i64,
        bucket_secs: u64,
        shown: u32,
        closed: u32,
    },
    /// A computer or Android: how often the block screen was shown, and how
    /// often its **Go back** button was used, in one bucket (10 minutes,
    /// docs/BLOCKING.md §9). Counts only, never a site. The computer's
    /// `shield_summary`, and `capture`-class like it.
    BlockScreenSummary {
        /// Start of the bucket, ms since the epoch.
        bucket_start: i64,
        bucket_secs: u64,
        shown: u32,
        went_back: u32,
    },
    AgentRestarted {
        count_last_hour: u32,
    },
    Paused {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until_ms: Option<i64>,
    },
    Resumed,
    /// A condition a `tamper` event reported has ended: the device has
    /// seen it back to normal (PROTOCOL.md §3.7). Its header `kind` is
    /// `resumed` and its urgency `normal`, so a reader that predates it
    /// shows "Monitoring resumed". Sent only by a device that saw the
    /// condition end, never for one that merely went quiet.
    Restored {
        /// The `signal` of the tamper signal whose condition ended
        /// ([`TamperSignal::name`]): `permission_revoked`,
        /// `capture_failing` or `filter_off` today. A string, so a reader
        /// can show one it doesn't know.
        signal: String,
        /// For `permission_revoked`: which permission is back.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        permission: Option<String>,
        /// For `capture_failing`: it was one monitor that couldn't be seen,
        /// not the whole screen, as on the `tamper` body.
        #[serde(default, skip_serializing_if = "is_false")]
        one_display: bool,
        /// The OS account it concerns, as on the `tamper` body.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
    },
    Goodbye {
        reason: GoodbyeReason,
    },
    Boot {
        os: String,
        client_version: String,
    },
    Shutdown,
}

impl EventBody {
    /// A `tamper` body that concerns the whole computer.
    pub fn tamper(signal: TamperSignal) -> Self {
        EventBody::Tamper {
            signal,
            account: None,
        }
    }

    /// A `restored` body saying the condition of `signal` has ended.
    pub fn restored(signal: &TamperSignal, account: Option<String>) -> Self {
        EventBody::Restored {
            signal: signal.name().to_owned(),
            permission: match signal {
                TamperSignal::PermissionRevoked { permission, .. } => Some(permission.clone()),
                _ => None,
            },
            one_display: matches!(
                signal,
                TamperSignal::CaptureFailing {
                    one_display: true,
                    ..
                }
            ),
            account,
        }
    }

    /// A `settings_change` body with no pending-loosening fields.
    pub fn settings_change(changes: Vec<SettingChange>) -> Self {
        EventBody::SettingsChange {
            changes,
            requested_at: None,
            takes_effect_at: None,
            cancelled_at: None,
            delay_secs: None,
        }
    }

    pub fn kind(&self) -> crate::event::EventKind {
        use crate::event::EventKind as K;
        match self {
            EventBody::Capture { .. }
            | EventBody::BlockedSummary { .. }
            | EventBody::ShieldSummary { .. }
            | EventBody::BlockScreenSummary { .. } => K::Capture,
            EventBody::Flag(_) => K::Flag,
            EventBody::Tamper { .. } => K::Tamper,
            EventBody::SettingsChange { .. } => K::SettingsChange,
            EventBody::AgentRestarted { .. } => K::AgentRestarted,
            EventBody::Paused { .. } => K::Paused,
            EventBody::Resumed | EventBody::Restored { .. } => K::Resumed,
            EventBody::Goodbye { .. } => K::Goodbye,
            EventBody::Boot { .. } => K::Boot,
            EventBody::Shutdown => K::Shutdown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The start of a PNG of `w × h`: signature and IHDR.
    fn png_head(w: u32, h: u32) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        v.extend(w.to_be_bytes());
        v.extend(h.to_be_bytes());
        v.extend([8, 2, 0, 0, 0, 0, 0, 0, 0]);
        v
    }

    #[test]
    fn a_thumbnail_is_a_thumbnail_sized_png() {
        let t = BlurredThumbnail::new(320, 200, "gauss12+pix8", png_head(320, 200)).unwrap();
        // The JSON is what it always was, and it decodes through the checks.
        let v = serde_json::to_value(&t).unwrap();
        assert_eq!(
            v.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["height", "png", "transform", "width"]
        );
        assert_eq!(
            serde_json::from_value::<BlurredThumbnail>(v.clone()).unwrap(),
            t
        );

        let bad = |w, h, tr: &str, png| BlurredThumbnail::new(w, h, tr, png).unwrap_err();
        // A full-size frame doesn't fit, nor does an empty one.
        assert_eq!(
            bad(1920, 1080, "gauss12+pix8", png_head(1920, 1080)),
            ThumbnailError::Size(1920, 1080)
        );
        assert_eq!(bad(0, 1, "x", png_head(0, 1)), ThumbnailError::Size(0, 1));
        // The PNG must say the size the fields say.
        assert_eq!(
            bad(320, 200, "x", png_head(321, 200)),
            ThumbnailError::PngSize(321, 200)
        );
        assert_eq!(
            bad(320, 200, "x", b"GIF89a".to_vec()),
            ThumbnailError::NotPng
        );
        assert_eq!(
            bad(320, 200, "x", png_head(320, 200)[..20].to_vec()),
            ThumbnailError::NotPng
        );
        let mut big = png_head(320, 200);
        big.resize(MAX_THUMBNAIL_PNG + 1, 0);
        assert_eq!(bad(320, 200, "x", big), ThumbnailError::TooLarge);
        for tr in [
            "",
            "two words",
            "\u{e9}",
            &"x".repeat(MAX_THUMBNAIL_TRANSFORM + 1),
        ] {
            assert_eq!(
                bad(320, 200, tr, png_head(320, 200)),
                ThumbnailError::Transform
            );
        }
        // Decoding applies the same checks.
        let mut v2 = v.clone();
        v2["width"] = serde_json::json!(1920);
        assert!(serde_json::from_value::<BlurredThumbnail>(v2).is_err());
        let mut v3 = v;
        v3["png"] = serde_json::json!(crate::encoding::b64_encode(&png_head(1920, 1080)));
        assert!(serde_json::from_value::<BlurredThumbnail>(v3).is_err());
    }

    #[test]
    fn reason_display() {
        let r = Reason {
            source: ReasonSource::Image,
            label: "explicit".into(),
            score: Some(0.934),
        };
        assert_eq!(r.to_string(), "image:explicit 0.93");
        let r = Reason {
            source: ReasonSource::Domain,
            label: "adult".into(),
            score: None,
        };
        assert_eq!(r.to_string(), "domain:adult");
    }

    #[test]
    fn body_json_tagged() {
        let b = EventBody::Tamper {
            signal: TamperSignal::PermissionRevoked {
                permission: "screen_recording".into(),
                never_granted: false,
            },
            account: Some("alex".into()),
        };
        let j = serde_json::to_value(&b).unwrap();
        assert_eq!(j["type"], "tamper");
        assert_eq!(j["signal"]["signal"], "permission_revoked");
        assert_eq!(j["account"], "alex");
        let back: EventBody = serde_json::from_value(j).unwrap();
        assert_eq!(back, b);
        assert_eq!(back.kind(), crate::event::EventKind::Tamper);
    }

    #[test]
    fn account_is_optional_on_the_wire() {
        // Bodies written before the field existed still parse, and a body
        // without an account does not carry the key.
        let old = r#"{"type":"tamper","signal":{"signal":"vpn_active"}}"#;
        let b: EventBody = serde_json::from_str(old).unwrap();
        assert_eq!(b, EventBody::tamper(TamperSignal::VpnActive));
        assert!(!serde_json::to_string(&b).unwrap().contains("account"));
    }

    #[test]
    fn a_signal_name_is_its_tag() {
        let all = [
            TamperSignal::PermissionRevoked {
                permission: "x".into(),
                never_granted: true,
            },
            TamperSignal::AgentKilledRepeatedly {
                count: 1,
                window_secs: 1,
            },
            TamperSignal::IntegrityFailure {
                component: "x".into(),
            },
            TamperSignal::ClockManipulation {
                wall_delta_ms: 1,
                mono_delta_ms: 1,
            },
            TamperSignal::WaylandTokenLost,
            TamperSignal::CaptureFailing {
                consecutive_failures: 1,
                one_display: true,
            },
            TamperSignal::UnmonitoredUserSession { user: "x".into() },
            TamperSignal::WindowHiddenFromCapture { app: "x".into() },
            TamperSignal::ScreenTimeRevoked,
            TamperSignal::FilterOff {
                cause: FilterOffCause::Unknown,
            },
            TamperSignal::SettingsCleared,
            TamperSignal::FilterBypassed,
            TamperSignal::UnsupportedDesktop {
                desktop: "x".into(),
            },
            TamperSignal::BrowserWithoutExtension {
                browser: "x".into(),
            },
            TamperSignal::VpnActive,
            TamperSignal::VirtualMachine,
            TamperSignal::RemoteDesktop,
            TamperSignal::DohDropped,
            TamperSignal::OtherVpn,
            TamperSignal::JailbreakSuspected,
            TamperSignal::BatteryOptimizationOn,
            TamperSignal::UsbDebuggingOn,
            TamperSignal::HostsOverride,
        ];
        for s in all {
            let v = serde_json::to_value(&s).unwrap();
            assert_eq!(v["signal"], s.name(), "{s:?}");
        }
    }

    #[test]
    fn a_desktops_name_is_plain_and_short() {
        assert_eq!(desktop_label("Hyprland"), "Hyprland");
        assert_eq!(
            desktop_label("  my\nown\u{1b}[31m\u{202E}desktop\t"),
            "myown[31mdesktop"
        );
        assert_eq!(desktop_label("\u{200e}\n "), "");
        // 64 bytes, and never half a character.
        assert_eq!(desktop_label(&"d".repeat(1000)).len(), MAX_DESKTOP_LABEL);
        assert_eq!(desktop_label(&"\u{20ac}".repeat(40)), "\u{20ac}".repeat(21));
        assert_eq!(
            desktop_label(&format!("{} b", "a".repeat(63))),
            "a".repeat(63)
        );
    }

    #[test]
    fn an_unsupported_desktop_is_active_tamper() {
        let s = TamperSignal::UnsupportedDesktop {
            desktop: "Hyprland".into(),
        };
        assert!(!s.is_context_only());
        assert_eq!(
            serde_json::to_string(&s).unwrap(),
            r#"{"signal":"unsupported_desktop","desktop":"Hyprland"}"#
        );
    }

    #[test]
    fn a_restored_body_is_a_resumed_event() {
        let b = EventBody::restored(
            &TamperSignal::PermissionRevoked {
                permission: "screen_recording".into(),
                never_granted: false,
            },
            Some("alex".into()),
        );
        assert_eq!(b.kind(), crate::event::EventKind::Resumed);
        assert_eq!(
            serde_json::to_string(&b).unwrap(),
            r#"{"type":"restored","signal":"permission_revoked","permission":"screen_recording","account":"alex"}"#
        );
        // The filter's cause isn't carried: it is on again, whatever took it off.
        let f = EventBody::restored(
            &TamperSignal::FilterOff {
                cause: FilterOffCause::DnsChanged,
            },
            None,
        );
        assert_eq!(
            serde_json::to_string(&f).unwrap(),
            r#"{"type":"restored","signal":"filter_off"}"#
        );
        let back: EventBody =
            serde_json::from_str(r#"{"type":"restored","signal":"filter_off"}"#).unwrap();
        assert_eq!(back, f);
        // A plain resume encodes as it always did.
        assert_eq!(
            serde_json::to_string(&EventBody::Resumed).unwrap(),
            r#"{"type":"resumed"}"#
        );
    }

    #[test]
    fn one_display_is_optional_on_the_wire() {
        // As it was before the field existed, for the whole screen.
        let old = r#"{"signal":"capture_failing","consecutive_failures":5}"#;
        let whole = TamperSignal::CaptureFailing {
            consecutive_failures: 5,
            one_display: false,
        };
        assert_eq!(serde_json::from_str::<TamperSignal>(old).unwrap(), whole);
        assert_eq!(serde_json::to_string(&whole).unwrap(), old);
        let old = r#"{"type":"restored","signal":"capture_failing"}"#;
        let back = EventBody::restored(&whole, None);
        assert_eq!(serde_json::from_str::<EventBody>(old).unwrap(), back);
        assert_eq!(serde_json::to_string(&back).unwrap(), old);

        let one = TamperSignal::CaptureFailing {
            consecutive_failures: 3,
            one_display: true,
        };
        assert_eq!(
            serde_json::to_string(&one).unwrap(),
            r#"{"signal":"capture_failing","consecutive_failures":3,"one_display":true}"#
        );
        let back = serde_json::to_string(&EventBody::restored(&one, Some("a".into()))).unwrap();
        assert_eq!(
            back,
            r#"{"type":"restored","signal":"capture_failing","one_display":true,"account":"a"}"#
        );
    }

    #[test]
    fn never_granted_is_optional_on_the_wire() {
        // Bodies written before the field existed read as "turned off", and
        // a signal without it encodes exactly as before, so older readers
        // see the same JSON.
        let old = r#"{"signal":"permission_revoked","permission":"screen_recording"}"#;
        let s: TamperSignal = serde_json::from_str(old).unwrap();
        assert_eq!(
            s,
            TamperSignal::PermissionRevoked {
                permission: "screen_recording".into(),
                never_granted: false,
            }
        );
        assert_eq!(serde_json::to_string(&s).unwrap(), old);
        let missing = TamperSignal::PermissionRevoked {
            permission: "screen_recording".into(),
            never_granted: true,
        };
        let j = serde_json::to_value(&missing).unwrap();
        assert_eq!(j["signal"], "permission_revoked");
        assert_eq!(j["never_granted"], true);
        assert_eq!(serde_json::from_value::<TamperSignal>(j).unwrap(), missing);
        assert!(!missing.is_context_only());
    }

    #[test]
    fn unmonitored_session_is_active_tamper() {
        let s = TamperSignal::UnmonitoredUserSession {
            user: "guest".into(),
        };
        assert!(!s.is_context_only());
        assert!(TamperSignal::VpnActive.is_context_only());
    }

    #[test]
    fn hidden_window_is_active_tamper() {
        let s = TamperSignal::WindowHiddenFromCapture {
            app: "Viewer".into(),
        };
        assert!(!s.is_context_only());
        let j = serde_json::to_value(EventBody::tamper(s.clone())).unwrap();
        assert_eq!(j["signal"]["signal"], "window_hidden_from_capture");
        assert_eq!(j["signal"]["app"], "Viewer");
    }

    #[test]
    fn account_labels_are_short_and_clean() {
        assert_eq!(account_label("  alex \n"), "alex");
        assert_eq!(account_label("a\u{7}b"), "ab");
        assert_eq!(
            account_label(&"x".repeat(200)).chars().count(),
            MAX_ACCOUNT_LABEL
        );
    }

    #[test]
    fn reason_scores_must_be_finite() {
        // Found by the `report` fuzz target: 1E93 decoded as infinity and
        // re-encoded as `null`, dropping the score.
        let r = |score: &str| {
            serde_json::from_str::<Reason>(&format!(
                r#"{{"source":"image","label":"x","score":{score}}}"#
            ))
        };
        assert!(r("1E93").is_err());
        assert!(r("-1e39").is_err());
        assert_eq!(r("0.93").unwrap().score, Some(0.93));
        assert_eq!(r("null").unwrap().score, None);
        let missing: Reason = serde_json::from_str(r#"{"source":"app","label":"x"}"#).unwrap();
        assert_eq!(missing.score, None);
    }

    #[test]
    fn account_label_cut_never_leaves_trailing_space() {
        // Found by the `encoding` fuzz target: a space at the cut point
        // survived the trim, which ran before the cut.
        let name = format!("{}{}", "a".repeat(MAX_ACCOUNT_LABEL - 1), " b");
        let label = account_label(&name);
        assert_eq!(label, "a".repeat(MAX_ACCOUNT_LABEL - 1));
        assert_eq!(label.trim(), label);
    }

    #[test]
    fn rating_order() {
        assert!(
            Rating::High > Rating::Medium
                && Rating::Medium > Rating::Low
                && Rating::Low > Rating::Clean
        );
    }

    fn ios_signals() -> Vec<TamperSignal> {
        let mut v = vec![
            TamperSignal::ScreenTimeRevoked,
            TamperSignal::SettingsCleared,
        ];
        for cause in [
            FilterOffCause::VpnDisconnected,
            FilterOffCause::OnDemandOff,
            FilterOffCause::OtherVpn,
            FilterOffCause::ProfileRemoved,
            FilterOffCause::Unknown,
        ] {
            v.push(TamperSignal::FilterOff { cause });
        }
        v
    }

    #[test]
    fn ios_tamper_signals_round_trip_and_are_floored_urgent() {
        for signal in ios_signals() {
            assert!(!signal.is_context_only(), "{signal:?}");
            let b = EventBody::tamper(signal);
            let back: EventBody =
                serde_json::from_str(&serde_json::to_string(&b).unwrap()).unwrap();
            assert_eq!(back, b);
            assert_eq!(b.kind(), crate::event::EventKind::Tamper);
            assert_eq!(
                b.kind().min_urgency(),
                crate::event::Urgency::Urgent,
                "{b:?}"
            );
        }
        let j = serde_json::to_value(TamperSignal::FilterOff {
            cause: FilterOffCause::ProfileRemoved,
        })
        .unwrap();
        assert_eq!(
            j,
            serde_json::json!({"signal": "filter_off", "cause": "profile_removed"})
        );
        let j = serde_json::to_value(TamperSignal::ScreenTimeRevoked).unwrap();
        assert_eq!(j, serde_json::json!({"signal": "screen_time_revoked"}));
        let j = serde_json::to_value(TamperSignal::SettingsCleared).unwrap();
        assert_eq!(j, serde_json::json!({"signal": "settings_cleared"}));
    }

    #[test]
    fn ios_context_signals_are_context_only() {
        for (s, name) in [
            (TamperSignal::DohDropped, "doh_dropped"),
            (TamperSignal::OtherVpn, "other_vpn"),
            (TamperSignal::JailbreakSuspected, "jailbreak_suspected"),
        ] {
            assert!(s.is_context_only());
            assert_eq!(
                serde_json::to_value(&s).unwrap(),
                serde_json::json!({ "signal": name })
            );
        }
    }

    #[test]
    fn android_context_signals_are_context_only() {
        for (s, name) in [
            (
                TamperSignal::BatteryOptimizationOn,
                "battery_optimization_on",
            ),
            (TamperSignal::UsbDebuggingOn, "usb_debugging_on"),
        ] {
            assert!(s.is_context_only());
            assert_eq!(
                serde_json::to_value(&s).unwrap(),
                serde_json::json!({ "signal": name })
            );
        }
    }

    #[test]
    fn summaries_round_trip_and_are_capture_class() {
        let b = EventBody::BlockedSummary {
            bucket_start: 1_700_000_000_000,
            bucket_secs: 300,
            by_category: [("adult".to_owned(), 6), ("gambling".to_owned(), 1)].into(),
            hosts: vec![BlockedHost {
                host: "example.test".into(),
                category: "adult".into(),
                count: 6,
            }],
            other_hosts: 1,
        };
        let s = EventBody::ShieldSummary {
            bucket_start: 1_700_000_000_000,
            bucket_secs: 300,
            shown: 4,
            closed: 3,
        };
        for body in [b, s] {
            let back: EventBody =
                serde_json::from_str(&serde_json::to_string(&body).unwrap()).unwrap();
            assert_eq!(back, body);
            assert_eq!(body.kind(), crate::event::EventKind::Capture);
            assert_eq!(body.kind().min_urgency(), crate::event::Urgency::None);
        }
        let j = serde_json::to_value(EventBody::ShieldSummary {
            bucket_start: 0,
            bucket_secs: 60,
            shown: 1,
            closed: 0,
        })
        .unwrap();
        assert_eq!(j["type"], "shield_summary");
    }

    #[test]
    fn blocking_signals_and_causes() {
        // The computer's and Android's causes, by name.
        for (cause, name) in [
            (FilterOffCause::DnsChanged, "dns_changed"),
            (FilterOffCause::EncryptedDns, "encrypted_dns"),
            (FilterOffCause::ResolverDown, "resolver_down"),
        ] {
            let s = TamperSignal::FilterOff { cause };
            assert!(!s.is_context_only());
            assert_eq!(
                serde_json::to_value(&s).unwrap(),
                serde_json::json!({"signal": "filter_off", "cause": name})
            );
        }
        // A bypass is active tamper: a `tamper` event, floored urgent.
        let b = EventBody::tamper(TamperSignal::FilterBypassed);
        assert!(!TamperSignal::FilterBypassed.is_context_only());
        assert_eq!(
            serde_json::to_value(&b).unwrap(),
            serde_json::json!({"type": "tamper", "signal": {"signal": "filter_bypassed"}})
        );
        assert_eq!(b.kind().min_urgency(), crate::event::Urgency::Urgent);
        // A hosts-file entry is context, for the daily report.
        assert!(TamperSignal::HostsOverride.is_context_only());
        assert_eq!(
            serde_json::to_value(TamperSignal::HostsOverride).unwrap(),
            serde_json::json!({"signal": "hosts_override"})
        );
        // Every existing cause keeps its name.
        for (cause, name) in [
            (FilterOffCause::VpnDisconnected, "vpn_disconnected"),
            (FilterOffCause::OnDemandOff, "on_demand_off"),
            (FilterOffCause::OtherVpn, "other_vpn"),
            (FilterOffCause::ProfileRemoved, "profile_removed"),
            (FilterOffCause::Unknown, "unknown"),
        ] {
            assert_eq!(serde_json::to_value(cause).unwrap(), name);
        }
    }

    #[test]
    fn block_screen_summary_is_capture_class() {
        let b = EventBody::BlockScreenSummary {
            bucket_start: 1_700_000_000_000,
            bucket_secs: 600,
            shown: 3,
            went_back: 2,
        };
        assert_eq!(
            serde_json::to_value(&b).unwrap(),
            serde_json::json!({
                "type": "block_screen_summary",
                "bucket_start": 1_700_000_000_000i64,
                "bucket_secs": 600,
                "shown": 3,
                "went_back": 2,
            })
        );
        let back: EventBody = serde_json::from_str(&serde_json::to_string(&b).unwrap()).unwrap();
        assert_eq!(back, b);
        assert_eq!(b.kind(), crate::event::EventKind::Capture);
        assert_eq!(b.kind().min_urgency(), crate::event::Urgency::None);
    }

    #[test]
    fn dns_reason_round_trips() {
        let r = Reason {
            source: ReasonSource::Dns,
            label: "adult ×6, 4 hosts, 3 min, screen on".into(),
            score: None,
        };
        assert_eq!(r.to_string(), "dns:adult ×6, 4 hosts, 3 min, screen on");
        let back: Reason = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back, r);
        assert_eq!(serde_json::to_value(&r).unwrap()["source"], "dns");
    }

    #[test]
    fn settings_change_gains_pending_fields_and_reads_old_json() {
        let old = r#"{"type":"settings_change","changes":[{"key":"k","old":"1","new":"2"}]}"#;
        let b: EventBody = serde_json::from_str(old).unwrap();
        assert_eq!(
            b,
            EventBody::settings_change(vec![SettingChange {
                key: "k".into(),
                old: Some("1".into()),
                new: Some("2".into()),
            }])
        );
        // Unset fields stay out of the JSON, so old readers see old bodies.
        assert_eq!(
            serde_json::to_value(&b).unwrap(),
            serde_json::from_str::<serde_json::Value>(old).unwrap()
        );
        let pending = EventBody::SettingsChange {
            changes: vec![],
            requested_at: Some(10),
            takes_effect_at: Some(20),
            cancelled_at: Some(15),
            delay_secs: Some(86_400),
        };
        let back: EventBody =
            serde_json::from_str(&serde_json::to_string(&pending).unwrap()).unwrap();
        assert_eq!(back, pending);
    }
}
