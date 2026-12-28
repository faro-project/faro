//! The service's core actor: one task that owns the event writer, the
//! scheduler, the detector, the clock guard and the current report, and
//! turns what the capture side and the instance tell it into events.
//!
//! | Input | Effect |
//! |---|---|
//! | tick | clock check, report rollover, scheduler → `CaptureNow` |
//! | `Frames` | detector (frames consumed and zeroized) → report; `medium`+ → `flag` event |
//! | tamper signal | [`route_signal`]: `tamper` event (urgent), or report context |
//! | captures failing past the threshold (failures among the last [`CAPTURE_OUTCOME_WINDOW`] attempts) | one `capture_failing`, or `permission_revoked` (`never_granted` if it never was) when Screen Recording is off |
//! | captures failing because the changed desktop asks the member again (Linux) | in the report and the status alone, for [`ASKING_MAX_MS`]; then as any other |
//! | captures failing because the desktop offers no way (Linux) | the same until the agent has said so (`unsupported_desktop`), for at most [`NO_WAY_MAX_MS`] |
//! | agent drop / reconnect (any session) | `agent_restarted`, `agent_killed_repeatedly` past the threshold |
//! | a session (any account) without an agent | `unmonitored_user_session` tamper after [`AGENT_ABSENT_MS`], or [`ABSENT_IN_WINDOW_MS`] within [`ABSENCE_WINDOW_MS`]; again every [`ABSENCE_RERAISE_MS`] |
//! | the session at the screen has its agent, but nothing captures from it | `capture_failing` tamper after [`capture_stall_ms`] |
//! | an agent connects | the login notice in its session (§12) |
//! | member pause / resume | `paused` / `resumed` events |
//! | settings change | `settings_change` event |
//! | start / orderly stop | `boot` / `shutdown` events, partial report |
//! | the image model fails on [`CoreParts::capture_failure_threshold`] frames in a row | one `integrity_failure` (`image model (failing)`); those frames are rated from context |
//! | the detector panics | `integrity_failure` (`image model (panicked)`), context-only detection until restart |
//! | the capture side ends | `integrity_failure` (`capture driver (stopped)`); the runtime then stops with an error, so the service manager restarts it |
//!
//! Lock, idle and sleep pauses are *not* events (they would page allies'
//! digests on every screen lock); they appear on the report timeline, and
//! the heartbeat state explains silence to the instance.
//!
//! **Every account is monitored (§3.1).** The source reports every
//! interactive session and whether its agent is connected. A session of
//! any account, at the screen or switched away from, whose agent has not
//! been connected for [`AGENT_ABSENT_MS`] of awake time raises
//! `unmonitored_user_session` for that account (urgent). Stopping the agent
//! (`launchctl bootout`, `pkill`, turning off its login item), or switching
//! to or creating an account without one, must not quietly end monitoring.
//!
//! **A connected agent must be captured from.** A session at the screen
//! whose agent is connected, with nothing pausing capture (a member pause,
//! a locked screen, sleep, idle), should see a capture attempt every
//! regular interval. If the core has had no capture target for it, or made
//! no attempt, for [`capture_stall_ms`] of awake time, that is a bug or
//! tamper that would otherwise stop monitoring without a word (an agent
//! restart once left the core without a target): it raises
//! `capture_failing` for that account (urgent), once until the next
//! attempt. Allies read "Faro couldn't see the screen N times in a row",
//! N being the captures missed at the mean interval.
//!
//! **Capture follows the screen.** Captures go to the *capture target*, the
//! agent of the session at the screen. Heartbeats stop saying `active`
//! while there is none. Session state the target reported (sleeping,
//! locked, permissions, foreground) is forgotten when the target changes,
//! so a departing agent can't leave the service believing the machine
//! sleeps, and one account's state is never attributed to another.
//!
//! **Accounts in events.** Flags and per-session tamper signals carry the
//! account's short name inside the encrypted body (§3.6), and the report
//! timeline records which account was at the screen.

use super::journal::{ReportDays, ReportJournal, SavedTimeline, DAY_MS};
use super::lock_claim::LockClaim;
use super::monthly_notice::{
    monthly_notice, Allies, Notices, AT_SCREEN_IDLE_SECS, NOTICES_FILE, NOTICE_CHECK_MS,
};
use super::net::OutboxHandle;
use super::status::{ErrorSource, StatusTx};
use super::supervisor::Supervisor;
use crate::source::{CaptureTarget, SessionStatus, SourceCommand, SourceEvent};
use crate::state::{
    Enrollment, StateDir, PERMISSIONS_FILE, REPORT_ZONE_FILE, SETTINGS_FILE, TIMELINE_FILE,
};
use crate::update::artifacts::Swaps;
use faro_core::clock::{Clock, ClockGuard, SystemClock};
use faro_core::scheduler::interval_bounds_ms;
use faro_core::{
    route_signal, seal_report, CaptureCause, CaptureInfo, Decision, EventWriter, MemberSettings,
    OutboxError, RecipientSet, Scheduler, SessionSnapshot, SignalRoute, Transition, Trigger,
};
use faro_detect::{
    Classifier, ContextSignals, DetectionOutcome, Detector, DetectorConfig, NullClassifier,
};
use faro_ipc::status::{CaptureFailure, CaptureState, PermissionsReport, SessionReport};
use faro_ipc::CaptureReason;
use faro_platform::{Frame, PermissionState, SessionChange};
use faro_proto::api::DeviceState;
use faro_proto::body::{BrowserContext, EventBody, FlagBody, Rating, TamperSignal};
use faro_proto::report::{ActivityState, DesktopSession};
use faro_proto::Urgency;
use rand::rngs::StdRng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch, Notify};

/// A capture that has not been answered after this long counts as failed.
const CAPTURE_TIMEOUT_MS: u64 = 60_000;
/// Later `Frames` batches of one capture (machines with more displays than
/// `faro_ipc::MAX_FRAMES_PER_MESSAGE`) are accepted this long after the
/// first. The IPC source only forwards batches sharing the first batch's
/// capture time, so this cannot admit unsolicited frames.
const CAPTURE_CONTINUATION_MS: u64 = 5_000;
/// Tamper signals with the same [`SignalKey`] within this window are
/// reported once (the agent and the service can both notice the same
/// permission revocation).
const SIGNAL_DEDUPE_MS: u64 = 60_000;

/// How many committed `tamper` events are remembered by seq, to be written
/// again if the instance refuses them ([`Control::TamperRefused`]).
const SENT_TAMPER_KEPT: usize = 32;

/// How often one `tamper` event is written again after such a refusal.
const TAMPER_REWRITES: u8 = 2;

/// A `tamper` event this run committed, and where.
struct SentTamper {
    seq: u64,
    signal: TamperSignal,
    account: Option<String>,
    /// Times it has been written again already.
    rewrites: u8,
}

/// What makes two tamper signals one report within [`SIGNAL_DEDUPE_MS`]:
/// the variant and the account, and for the variants whose detail comes
/// from a short fixed list, the permission (and `never_granted`), the
/// component, or whether captures fail for one monitor or for the whole
/// screen. Agents may only name permissions the IPC source allows, and
/// never send `integrity_failure`. Free text and counters are left out, so
/// changing them does not defeat the dedupe.
type SignalKey = (
    std::mem::Discriminant<TamperSignal>,
    Option<String>,
    Option<String>,
);

/// What the `boot` event calls the system: `linux x86_64`, or on Linux what
/// the distribution calls itself, `Ubuntu 24.04.1 LTS (x86_64)`.
fn os_name() -> String {
    let arch = std::env::consts::ARCH;
    #[cfg(target_os = "linux")]
    {
        let named = ["/etc/os-release", "/usr/lib/os-release"]
            .iter()
            .find_map(|f| std::fs::read_to_string(f).ok())
            .and_then(|text| faro_platform_linux::xdg::os_name(&text));
        if let Some(name) = named {
            return format!("{name} ({arch})");
        }
    }
    format!("{} {arch}", std::env::consts::OS)
}

fn signal_key(sig: &TamperSignal, account: &Option<String>) -> SignalKey {
    let detail = match sig {
        TamperSignal::PermissionRevoked {
            permission,
            never_granted,
        } => Some(format!("{permission}/{never_granted}")),
        TamperSignal::IntegrityFailure { component } => Some(component.clone()),
        TamperSignal::CaptureFailing { one_display, .. } => Some(format!("one:{one_display}")),
        _ => None,
    };
    (std::mem::discriminant(sig), detail, account.clone())
}

/// The conditions that begin when an agent says so, under the names they
/// are remembered by for an account ([`SeenPermissions::conditions`]) from
/// when they are reported until they are over.
const AGENT_CONDITIONS: [Condition; 8] = [
    ("accessibility", || permission_off("accessibility")),
    ("gnome_shell_extension", || {
        permission_off("gnome_shell_extension")
    }),
    ("gnome_shell_extension_unavailable", || {
        permission_off("gnome_shell_extension_unavailable")
    }),
    ("kwin_script", || permission_off("kwin_script")),
    ("kwin_screenshot", || permission_off("kwin_screenshot")),
    ("one_display", || TamperSignal::CaptureFailing {
        consecutive_failures: 0,
        one_display: true,
    }),
    ("wayland_token_lost", || TamperSignal::WaylandTokenLost),
    // Over once anything can be captured for the account: the service sees
    // that itself.
    (UNSUPPORTED_DESKTOP, || TamperSignal::UnsupportedDesktop {
        desktop: String::new(),
    }),
];

const UNSUPPORTED_DESKTOP: &str = "unsupported_desktop";

/// The agent's `unsupported_desktop` came when allies had been told of the
/// same session that captures fail, and wasn't told as well
/// ([`Core::told_as_failing`]). It is over when that condition is, and
/// "back on" then names what they were told. No signal of an agent's begins
/// it. A build from before this name leaves it alone.
const TOLD_AS_FAILING: Condition = ("told_as_capture_failing", || TamperSignal::CaptureFailing {
    consecutive_failures: 0,
    one_display: false,
});

/// A condition's name, and the signal that says it holds.
type Condition = (&'static str, fn() -> TamperSignal);

fn permission_off(permission: &str) -> TamperSignal {
    TamperSignal::PermissionRevoked {
        permission: permission.into(),
        never_granted: false,
    }
}

/// The name of `sig`'s condition in [`AGENT_CONDITIONS`], if it is one.
fn agent_condition(sig: &TamperSignal) -> Option<&'static str> {
    let key = signal_key(sig, &None);
    AGENT_CONDITIONS
        .iter()
        .find(|(_, signal)| signal_key(&signal(), &None) == key)
        .map(|(name, _)| *name)
}

/// Events whose commit failed wait in memory for the next tick, at most
/// this many (flags carry a thumbnail). Past it the least urgent are
/// dropped, and the count is logged.
const MAX_QUEUED_EVENTS: usize = 32;
/// Commits that keep failing for this long stop the heartbeats (see
/// [`Core::note_commit_result`]). Three heartbeat intervals.
const COMMIT_FAILING_ALARM_MS: u64 = 15 * 60 * 1000;

/// A "reported once" condition. It is set when the tamper event for it has
/// committed, never before, so a failed commit leaves the condition to be
/// raised again.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Latch {
    Absence(String),
    /// A session's absences added up within [`ABSENCE_WINDOW_MS`].
    AbsenceWindow(String),
    Stall,
    /// A capture target's failures were reported (its session id).
    CaptureFailing(String),
    ScreenOff,
    AgentKilled,
    /// The image model failed on enough frames in a row.
    ModelFailing,
}

/// What happens once a queued event commits.
enum Follow {
    /// A flag: it goes on the report and the status counter.
    Flag(FlagBody),
    /// A tamper event: the dedupe entry and the latches are set.
    Tamper { key: SignalKey, latches: Vec<Latch> },
    /// A settings change: it is now announced, so remember that.
    Settings(MemberSettings),
    /// Nothing more than the report's record of the seq.
    Seq,
    /// A `tamper` event written again after the instance refused it, this
    /// many times so far ([`Core::rewrite_refused_tamper`]).
    Rewritten(u8),
}

impl Follow {
    /// How often the event this follows has been written again.
    fn rewrites(&self) -> u8 {
        match self {
            Follow::Rewritten(n) => *n,
            _ => 0,
        }
    }
}

struct Queued {
    body: EventBody,
    urgency: Urgency,
    follow: Follow,
}

/// How an event that was handed to [`Core::emit_queued`] ended up.
#[derive(Debug, PartialEq, Eq)]
enum Emitted {
    /// Committed as `(seq, ts_ms)`.
    Committed(u64, i64),
    /// Kept for the next tick.
    Queued,
    /// Not kept: it cannot be built, or the queue was full of more urgent
    /// events.
    Dropped,
}

/// Why a commit attempt failed.
#[derive(Debug, PartialEq, Eq)]
enum CommitFail {
    /// The outbox or the recipient set could not be used; worth retrying.
    Transient,
    /// The event cannot be built; retrying changes nothing.
    Permanent,
}

/// Awake time a session can go without a connected agent before the
/// service raises `unmonitored_user_session` (§3.7): two missed pings of
/// the slowest allowed ping interval plus launchd's relaunch throttle, with
/// margin. A real agent restart reconnects within seconds.
pub const AGENT_ABSENT_MS: u64 = 90_000;
/// The sliding window over which a session's absences add up (#193), so
/// an agent that leaves for just under [`AGENT_ABSENT_MS`] again and again
/// is caught too.
pub const ABSENCE_WINDOW_MS: u64 = 3_600_000;
/// Awake time without an agent within [`ABSENCE_WINDOW_MS`] that raises
/// `unmonitored_user_session` although no single absence reached
/// [`AGENT_ABSENT_MS`]: 3 minutes an hour (5 %). An agent restart (crash,
/// update) or a login reconnects within seconds, so it takes many of them
/// to get there, and the kill-loop signal counts those.
pub const ABSENT_IN_WINDOW_MS: u64 = 2 * AGENT_ABSENT_MS;
/// While a reported absence lasts, `unmonitored_user_session` is raised
/// again after this much more awake time: allies hear it is still going
/// on, since heartbeats can only say `idle` (no state the instance has
/// means "unmonitored").
pub const ABSENCE_RERAISE_MS: u64 = 3_600_000;
/// Absence is kept in buckets of this much monotonic time.
const ABSENCE_BUCKET_MS: u64 = 60_000;
/// Capture attempts over which failures are counted towards
/// `capture_failing` (#192): twice the largest allowed
/// `capture_failure_threshold`, so N failures in a row are always caught,
/// and so are N failures among the last ten, which no success in between
/// resets (half of all captures at the default of 5). Counted in attempts,
/// not time, so it holds at the slower idle capture rate too.
pub const CAPTURE_OUTCOME_WINDOW: usize = 10;
/// How long, in all, captures may fail unheard because the desktop changed
/// and asks the member again whether to share the screen
/// ([`faro_platform::screen_cast::ASKING_AFTER_CHANGE`], docs/LINUX.md
/// §6.5): awake time in which nothing pauses capture. The agent says so for
/// as long and then reports `wayland_token_lost`; this is the service's own
/// limit on its word. It is the account's, over all its logins and over
/// restarts of the service ([`Asked`]): a new agent begins its own count
/// again, this one goes on. Only [`CAPTURE_OUTCOME_WINDOW`] captures that
/// worked, with no failure between them, give the time back, so a desktop
/// changed again and again gives no more.
pub const ASKING_MAX_MS: u64 = 600_000;
/// The time counted towards [`ASKING_MAX_MS`] or [`NO_WAY_MAX_MS`] is
/// written down each time it has grown by this much: what a restart of the
/// service can lose of it.
const ASKING_SAVE_MS: u64 = 15_000;
/// How long, in all, an account's captures may fail unheard because its
/// desktop offers no way to share the screen
/// ([`faro_platform::screen_cast::NO_WAY_TO_SHARE`], docs/LINUX.md §8.3):
/// awake time in which nothing pauses capture. The agent reports such a
/// desktop itself (`unsupported_desktop`) after a minute of use and three
/// tries, which its waits between tries can stretch to about 100 seconds;
/// the rest is for a slow computer. If it hasn't by then, the failures count
/// as any others do, those of the session until then included. It is the
/// account's, over all its logins and over restarts of the service, or
/// logging out in time would hide them for good. Only the agent's report
/// gives it back, since allies then know: so an account that logs in to such
/// a desktop every day has it each time. Captures that work don't, unlike
/// [`ASKING_MAX_MS`]: without it nothing is reported twice either
/// ([`Core::told_as_failing`]), only sooner and as `capture_failing`.
pub const NO_WAY_MAX_MS: u64 = 180_000;
/// Awake time the session at the screen may go without a capture attempt,
/// while its agent is connected and nothing pauses capture, before the
/// service raises `capture_failing` (§3.7): the longest regular interval
/// plus two mean intervals. 5 minutes at the default 60 s mean, 25 at the
/// 300 s maximum (changing the mean is announced to allies). Always longer
/// than any interval the scheduler draws and than [`CAPTURE_TIMEOUT_MS`].
pub fn capture_stall_ms(mean_secs: u32) -> u64 {
    let (_, longest) = interval_bounds_ms(mean_secs);
    longest.saturating_add(u64::from(mean_secs).saturating_mul(2_000))
}
/// The session key used when the source does not list sessions (the
/// in-process platform): one implicit session, monitored while the source
/// has a capture target.
const IMPLICIT_SESSION: &str = "";
/// Longest gap between ticks counted as awake time. A longer gap is the
/// machine sleeping (the tick loop does not run), so it must not count
/// towards [`AGENT_ABSENT_MS`] without an agent.
const MAX_TICK_GAP_MS: u64 = 5_000;
/// Awake time after which an agent's claim that the system sleeps is no
/// longer believed: a sleeping machine does not keep running the service.
/// Generous, because macOS dark wakes (Power Nap) run processes briefly.
///
/// The budget is spent across claims and restored only by real sleep (a
/// tick gap of [`SLEPT_GAP_MS`]), so claiming sleep again after a claimed
/// wake does not start a new one.
const SLEEP_CLAIM_MAX_AWAKE_MS: u64 = 600_000;
/// A gap between ticks this long is the machine having slept (or being
/// off): the monotonic clock counts sleep, the tick loop does not run.
const SLEPT_GAP_MS: u64 = 30_000;
/// How often the report timeline is saved ([`TIMELINE_FILE`]) besides at
/// every change, so its end is known after a power cut.
const TIMELINE_SAVE_MS: u64 = 60_000;
/// How often an unsealed daily report is retried.
const REPORT_RETRY_MS: u64 = 60_000;
/// Unsealed reports kept for retry; older ones are given up (with an error).
const MAX_UNSEALED_REPORTS: usize = 8;

/// `integrity_failure` components the core raises for detection and capture
/// themselves failing (ARCHITECTURE.md §3.7).
pub const MODEL_FAILING: &str = "image model (failing)";
pub const MODEL_PANICKED: &str = "image model (panicked)";
pub const CAPTURE_DRIVER_STOPPED: &str = "capture driver (stopped)";

/// The permission name in `permission_revoked` for Screen Recording, the
/// permission desktop captures need. A source can name another one
/// ([`crate::source::FrameSource::capture_permission`]: Android's
/// accessibility service); "Screen Recording" in this module means
/// whichever permission that is.
pub const SCREEN_RECORDING: &str = "screen_recording";

/// How a capture refused for want of `permission` reads in
/// `CaptureFailed` (the agent's `PlatformError::PermissionDenied`):
/// `permission denied: screen_recording` on desktops.
fn denied_reason(permission: &str) -> String {
    format!("permission denied: {permission}")
}

/// Whether the capture permission going from `was` (`None`: the first word
/// from this capture target) to `now` is a revocation to report.
/// `granted_before`: this account granted it at some point on this
/// enrollment. `reported`: allies were already told it is off, and nothing
/// showed it back on since.
///
/// * **Nothing to grant** ([`PermissionState::NotRequired`]: X11, KDE
///   through KWin, Windows) is never a revocation, whatever the account
///   granted in another kind of session.
/// * **The Linux screen share** (`screen_cast`) is off only when it was
///   declined. A new agent says [`PermissionState::NotDetermined`] until
///   the desktop has restored the share from its token, which is "not known
///   yet". A share that never comes back still fails every capture, and
///   that is reported (`Core::capture_failed`).
/// * **Every other permission** (macOS Screen Recording, Android's
///   accessibility service): anything but granted. A permission macOS
///   reset arrives as not determined.
fn is_revocation(
    permission: &str,
    was: Option<PermissionState>,
    now: PermissionState,
    granted_before: bool,
    reported: bool,
) -> bool {
    use PermissionState::{Denied, Granted, NotDetermined, NotRequired};
    match now {
        Granted | NotRequired => false,
        _ if permission == crate::screen_cast::PERMISSION => {
            now == Denied
                && !reported
                && match was {
                    Some(Granted) => true,
                    Some(Denied) => false,
                    None | Some(NotDetermined | NotRequired) => granted_before,
                }
        }
        Denied | NotDetermined => match was {
            // Revoked while we watched, or while the service was stopped.
            Some(prev) => prev == Granted,
            None => granted_before,
        },
    }
}

/// Persisted in [`PERMISSIONS_FILE`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct SeenPermissions {
    /// Assume screen recording was granted for every account: written by
    /// earlier versions, and set (not persisted) when the file is
    /// unreadable, so a denied permission is reported rather than missed.
    #[serde(default)]
    screen_granted: bool,
    /// Accounts that granted screen recording at some point on this
    /// enrollment (the permission is per account on macOS).
    #[serde(default)]
    screen_granted_accounts: BTreeSet<String>,
    /// Accounts whose capture permission was reported off
    /// (`permission_revoked`) and not yet seen back, so that seeing it
    /// granted, or a capture working where none is needed, is reported
    /// (`restored`), across restarts too.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    screen_off_accounts: BTreeSet<String>,
    /// How much of [`ASKING_MAX_MS`] each account has used, within
    /// [`ASKING_SAVE_MS`]; none for one that has all of it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    asked_ms: BTreeMap<String, u64>,
    /// How much of [`NO_WAY_MAX_MS`] each account has used; none for one
    /// that has all of it. The file is up to [`ASKING_SAVE_MS`] behind. A
    /// build from before this field ignores it, and drops it when it writes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    no_way_ms: BTreeMap<String, u64>,
    /// For each account, the [`AGENT_CONDITIONS`] allies were told of and
    /// not yet that they are over. `true`: seen over, which is said once
    /// the report is [`SIGNAL_DEDUPE_MS`] old ([`Core::say_over`]). Kept
    /// here because it outlives the agent: one started at the next login
    /// finds GNOME's extension on and can't know that it was ever off.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    conditions: BTreeMap<String, BTreeMap<String, bool>>,
}

impl SeenPermissions {
    fn granted_before(&self, account: &str) -> bool {
        self.screen_granted || self.screen_granted_accounts.contains(account)
    }
}

/// One capture target's recent capture attempts, kept per session (#255):
/// after a user switch the new account's failures count from its own
/// record, and switching back finds the old one's where it was.
#[derive(Debug, Default)]
struct CaptureHealth {
    failures_in_row: u32,
    /// The last [`CAPTURE_OUTCOME_WINDOW`] attempts: `true` failed.
    outcomes: VecDeque<bool>,
    /// `capture_failing` (or `permission_revoked`) was raised for the run
    /// of failures in `outcomes`.
    reported: bool,
    /// A `capture_failing` event (not `permission_revoked`) went out for
    /// this target, so captures working again are reported (`restored`).
    alerted: bool,
    /// The last capture failed because the desktop is asking again after a
    /// change ([`ASKING_MAX_MS`]).
    asking: bool,
    /// The agent said that Faro has no way to see this session's screen
    /// (`unsupported_desktop`). Until a capture works, those that fail say
    /// nothing more.
    unsupported: bool,
    /// That was not told, because `capture_failing` had been
    /// ([`TOLD_AS_FAILING`]). Until a capture works.
    told_as_failing: bool,
    /// The last capture failed because the desktop offers no way
    /// ([`NO_WAY_MAX_MS`]), and the agent hasn't reported it yet.
    no_way: bool,
    /// The captures that failed so and aren't in `outcomes`, since the last
    /// one that worked.
    no_way_failures: u32,
}

impl CaptureHealth {
    fn note(&mut self, failed: bool) {
        if self.outcomes.len() >= CAPTURE_OUTCOME_WINDOW {
            self.outcomes.pop_front();
        }
        self.outcomes.push_back(failed);
    }
}

/// How long the desktop has asked one account again after a change, since
/// its captures last worked for a while. Kept apart from [`CaptureHealth`],
/// which ends with the session: the member can log out and in as they like.
#[derive(Debug, Default)]
struct Asked {
    ms: u64,
    /// The account's captures that worked since its last failure.
    worked_in_row: usize,
}

/// How long one session has been without an agent.
#[derive(Debug, Default)]
struct Absence {
    ms: u64,
    reported: bool,
    /// Raise it again once `ms` reaches this ([`ABSENCE_RERAISE_MS`]).
    reraise_at_ms: u64,
}

impl Absence {
    /// For the status: past the limit, or reported (also when its window
    /// was).
    fn unmonitored(&self) -> bool {
        self.ms >= AGENT_ABSENT_MS || self.reported
    }
}

/// How long the session at the screen has had a connected agent that
/// nothing was captured from.
#[derive(Debug, Default)]
struct Stall {
    /// The session counted; the count restarts when another one is at the
    /// screen.
    session: Option<String>,
    /// Awake, unpaused time since the last capture attempt.
    ms: u64,
    reported: bool,
}

/// The login notice shown in every account's session (§12). It says how
/// many allies the member's manifest lists and never who they are:
/// everyone who signs in to the computer sees it (IOS.md §19). The
/// manifest does carry their names (format 4), for the web app and the
/// iPhone's own notice.
pub fn login_notice(
    instance_name: &str,
    device_name: &str,
    allies: Option<usize>,
) -> (String, String) {
    let shared = match allies {
        Some(0) => "the member (no allies yet)".to_owned(),
        Some(1) => "the member and their 1 ally".to_owned(),
        Some(n) => format!("the member and their {n} allies"),
        None => "the member and their allies".to_owned(),
    };
    if cfg!(target_os = "android") {
        // A phone: Faro covers the Android user it is installed in, not
        // every account (docs/ANDROID.md §13), so the notice claims no more.
        return (
            "This phone is monitored by Faro".to_owned(),
            format!(
                "This phone (\"{device_name}\") is monitored by Faro for a member of \
                 {instance_name}. Screenshots are blurred on this phone and shared, \
                 encrypted, only with {shared}."
            ),
        );
    }
    (
        "This computer is monitored by Faro".to_owned(),
        format!(
            "Every account on this computer (\"{device_name}\") is monitored by Faro for a \
             member of {instance_name}. Screenshots are blurred on this computer and shared, \
             encrypted, only with {shared}. Switching to or creating another account does \
             not turn monitoring off. If websites are blocked, they are blocked for every \
             account on this computer, and unblocking one waits first."
        ),
    )
}

/// An account name as an event label: `None` if unknown.
fn label(account: &str) -> Option<String> {
    Some(faro_proto::body::account_label(account)).filter(|a| !a.is_empty())
}

/// A member's request to pause monitoring (allies are told, §5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PauseRequest {
    pub reason: Option<String>,
    /// Resume automatically after this long (measured on the monotonic
    /// clock, so changing the wall clock can't extend it). At most
    /// [`MAX_PAUSE`]; `None` is that.
    pub duration: Option<Duration>,
}

/// The longest a member pause lasts (#255): every pause ends by itself.
pub const MAX_PAUSE: Duration = Duration::from_secs(24 * 3600);

/// Control messages from the [`ServiceHandle`](super::ServiceHandle) and the
/// network tasks.
#[derive(Debug)]
pub enum Control {
    /// Start (`Some`) or end a member pause; answered with whether it took
    /// effect ([`Core::set_pause`]).
    SetPause(Option<PauseRequest>, oneshot::Sender<bool>),
    UpdateSettings(MemberSettings, oneshot::Sender<bool>),
    /// Seal the current report up to now and start a new one.
    CloseReport(oneshot::Sender<bool>),
    /// A heartbeat answer arrived: compare clocks.
    ServerTime {
        local_wall_ms: i64,
        server_time_ms: i64,
    },
    /// The instance named the member's time zone (an IANA name): report
    /// days start at its midnight ([`Core::set_report_zone`]).
    ReportZone(String),
    /// A tamper signal from a task outside the core (an update package
    /// that failed its signature check).
    Tamper(TamperSignal),
    /// The same, about one account's sessions.
    AccountTamper(TamperSignal, String),
    /// The instance refused the `tamper` events at these seqs because it
    /// holds another history there (the event log was lost or put back to
    /// an older copy, and they were written before the first contact). The
    /// chain has moved past the instance's head by now: what they said is
    /// written again there ([`Core::rewrite_refused_tamper`]).
    TamperRefused(Vec<u64>),
    /// The condition of a tamper signal, reported earlier, has ended (the
    /// DNS filter is on again): a `restored` event (PROTOCOL.md §3.7).
    Restored(TamperSignal),
    /// The OS says the system clock was set (Windows
    /// `SERVICE_CONTROL_TIMECHANGE`): compare wall and monotonic time now
    /// instead of at the next tick.
    ClockChanged,
    /// `settings_change` events from the block list (runtime/blocking.rs),
    /// oldest first: seal and commit them in order, and answer with the ids
    /// of those now in the outbox (stopping at the first that can't be).
    BlockEvents(
        Vec<faro_core::EventRequest>,
        oneshot::Sender<BTreeSet<String>>,
    ),
    /// `blocked_summary` events and `dns` burst flags from the resolver
    /// (runtime/dns), oldest first: commit them in order, and answer with
    /// how many are done (committed, or dropped as unbuildable), stopping at
    /// the first that can't be committed yet.
    DnsEvents(Vec<EventBody>, oneshot::Sender<usize>),
    /// A closed `block_screen_summary` bucket (runtime/screen.rs): commit it
    /// and add it to the day's report. A capture-class event: if it can't
    /// be committed it is dropped, not retried.
    Summary(EventBody),
}

struct MemberPause {
    until_mono: Option<u64>,
    /// The same end on the wall clock, as allies were told it, for the
    /// status (the menu's "Paused until …"). Never used to end the pause.
    until_ms: Option<i64>,
}

#[derive(Default)]
struct Session {
    idle_secs: u64,
    locked: bool,
    display_asleep: bool,
}

pub struct CoreParts {
    pub clock: Arc<dyn Clock>,
    pub enrollment: Arc<Enrollment>,
    pub state_dir: StateDir,
    pub writer: EventWriter<Arc<dyn Clock>>,
    pub outbox: OutboxHandle,
    pub detector: Detector,
    /// What `detector` was built with: a detector rebuilt after a panic
    /// keeps the thresholds (and takes the domain list in force).
    pub detector_config: DetectorConfig,
    pub scheduler: Scheduler<StdRng>,
    pub settings: MemberSettings,
    pub utc_offset_minutes: i32,
    pub supervisor: Supervisor,
    pub capture_failure_threshold: u32,
    /// The permission captures need, as `permission_revoked` names it
    /// ([`SCREEN_RECORDING`] on desktops).
    pub capture_permission: &'static str,
    pub source_tx: mpsc::Sender<SourceCommand>,
    pub hb_state: watch::Sender<DeviceState>,
    pub upload_poke: Arc<Notify>,
    pub status: StatusTx,
    /// New models and domain lists from the update task.
    pub swaps: Arc<Swaps>,
}

pub struct Core {
    clock: Arc<dyn Clock>,
    enrollment: Arc<Enrollment>,
    state_dir: StateDir,
    writer: EventWriter<Arc<dyn Clock>>,
    outbox: OutboxHandle,
    recipients: Option<RecipientSet>,
    detector: Option<Detector>,
    detector_config: DetectorConfig,
    /// Frames in a row the image model failed on (rated from context).
    model_errors_in_row: u32,
    /// `image model (failing)` was raised and the model has not rated a
    /// frame since.
    model_failing_reported: bool,
    scheduler: Scheduler<StdRng>,
    settings: MemberSettings,
    session: Session,
    member_pause: Option<MemberPause>,
    sleeping: bool,
    context: ContextSignals,
    /// The agent captures go to (the session at the screen).
    target: Option<CaptureTarget>,
    /// Connected agents: session id → account.
    agents: BTreeMap<String, String>,
    /// Connected agents: session id → version (for the status).
    agent_versions: BTreeMap<String, String>,
    /// The sessions the source listed (`None`: it does not list them).
    sessions: Option<Vec<SessionStatus>>,
    /// Sessions currently without an agent.
    absence: BTreeMap<String, Absence>,
    /// Awake time each listed session was without an agent, in
    /// `(bucket start, ms)` buckets of monotonic time, over the last
    /// [`ABSENCE_WINDOW_MS`].
    absent_history: BTreeMap<String, VecDeque<(u64, u64)>>,
    /// Sessions whose windowed absence has been reported; cleared after a
    /// window with no absence.
    absence_window_reported: BTreeSet<String>,
    /// The session at the screen has its agent but is not captured from.
    stall: Stall,
    /// Sessions shown the login notice since they began.
    noticed: BTreeSet<String>,
    capture_in_flight: Option<(u64, CaptureInfo)>,
    /// The capture whose first batch was just answered: `(mono, info)`.
    last_answered: Option<(u64, CaptureInfo)>,
    /// The account the detector's unchanged-frame cache was filled for.
    detector_account: Option<String>,
    journal: ReportJournal,
    activity: ActivityState,
    /// The account recorded with `activity` on the timeline.
    activity_account: Option<String>,
    /// The kind of that account's session, where it is known.
    activity_session: Option<DesktopSession>,
    /// Where report days start: the member's time zone once the instance
    /// names it, else the config file's UTC offset.
    days: ReportDays,
    guard: ClockGuard,
    supervisor: Supervisor,
    /// Each capture target's attempts, by session id.
    capture_health: BTreeMap<String, CaptureHealth>,
    /// By account; none for one that has all of [`ASKING_MAX_MS`].
    asked: BTreeMap<String, Asked>,
    capture_failure_threshold: u32,
    /// [`CoreParts::capture_permission`].
    capture_permission: &'static str,
    screen_permission: Option<PermissionState>,
    /// A Screen Recording `permission_revoked` was sent for the capture
    /// target since its permission was last seen granted. The failures it
    /// causes are then not reported a second time (§3.7). Set only where
    /// the service itself saw the permission off, never by a signal a
    /// source forwarded, so a forged one cannot silence later reports.
    screen_off_reported: bool,
    accessibility: Option<bool>,
    seen_permissions: SeenPermissions,
    recent_signals: HashMap<SignalKey, u64>,
    /// The latest `tamper` events this run committed, oldest first.
    sent_tamper: VecDeque<SentTamper>,
    /// Awake time the agent has said the system sleeps, since it last
    /// really slept.
    asleep_awake_ms: u64,
    /// How far the capture target's word that it is locked is believed.
    lock_claim: LockClaim,
    /// The session `lock_claim` is about. It outlives the agent, so that
    /// starting the agent again doesn't renew what is believed.
    lock_session: String,
    /// The same of the sessions that were at the screen before and haven't
    /// ended: switching to another one and back renews nothing either.
    other_lock_claims: BTreeMap<String, LockClaim>,
    /// What the target's agent was last told of whether its locks are
    /// believed; `None` before it was.
    lock_belief_told: Option<bool>,
    /// When the timeline is next saved (monotonic).
    next_timeline_save: u64,
    /// When each account last got the monthly notice (§12).
    notices: Notices,
    next_notice_check: u64,
    last_tick_mono: Option<u64>,
    /// Finished report periods whose sealing failed, with their end.
    unsealed: Vec<(ReportJournal, i64)>,
    next_report_retry: u64,
    /// Events that could not be committed yet, oldest first.
    queued: Vec<Queued>,
    /// Since when (monotonic) commits have been failing, if they are.
    commit_failing_since: Option<u64>,
    /// Events dropped from a full queue since start.
    dropped_events: u64,
    source_tx: mpsc::Sender<SourceCommand>,
    hb_state: watch::Sender<DeviceState>,
    upload_poke: Arc<Notify>,
    status: StatusTx,
    swaps: Arc<Swaps>,
}

/// Whose screen a batch of frames shows.
struct Origin {
    /// The account's label.
    account: Option<String>,
    /// The foreground its agent reported.
    context: ContextSignals,
    /// A session in use besides the capture target.
    peer: bool,
}

fn capture_reason(cause: CaptureCause) -> CaptureReason {
    match cause {
        CaptureCause::Scheduled => CaptureReason::Scheduled,
        CaptureCause::Burst => CaptureReason::Burst,
        CaptureCause::Trigger(Trigger::ForegroundAppChanged) => CaptureReason::ForegroundChanged,
        CaptureCause::Trigger(Trigger::NewUrl) => CaptureReason::UrlChanged,
        CaptureCause::Trigger(Trigger::WatchlistedDomain) => CaptureReason::WatchedDomain,
        CaptureCause::Resume => CaptureReason::SessionResumed,
    }
}

/// An empty context is how the agent says no browser tab is known.
fn browser_context(b: BrowserContext) -> Option<BrowserContext> {
    (b != BrowserContext::default()).then_some(b)
}

fn url_host(b: &BrowserContext) -> Option<String> {
    let u = url::Url::parse(b.url.as_deref()?).ok()?;
    u.host_str().map(str::to_owned)
}

impl Core {
    pub fn new(p: CoreParts) -> Self {
        let now = p.clock.wall_ms();
        let days = match p.state_dir.read_json::<String>(REPORT_ZONE_FILE) {
            Ok(Some(name)) => ReportDays::zone(&name),
            Ok(None) => None,
            Err(e) => {
                tracing::warn!(error = %e, "stored report time zone unreadable");
                None
            }
        }
        .unwrap_or(ReportDays::Offset(p.utc_offset_minutes));
        let journal =
            ReportJournal::for_day_of(now, &days, ActivityState::Off, p.settings.report_options());
        let seen_permissions = match p.state_dir.read_json(PERMISSIONS_FILE) {
            Ok(v) => v.unwrap_or_default(),
            Err(e) => {
                // Fail towards reporting: assume it was granted, so a denied
                // permission at start is reported rather than missed.
                tracing::warn!(error = %e, "stored permission state unreadable");
                SeenPermissions {
                    screen_granted: true,
                    ..SeenPermissions::default()
                }
            }
        };
        let asked = seen_permissions
            .asked_ms
            .iter()
            .map(|(account, &ms)| {
                let asked = Asked {
                    ms,
                    ..Asked::default()
                };
                (account.clone(), asked)
            })
            .collect();
        let notices = match p.state_dir.read_json::<Notices>(NOTICES_FILE) {
            Ok(v) => v.unwrap_or_default(),
            Err(e) => {
                // Unreadable: start again from enrollment. At worst one
                // notice comes early.
                tracing::warn!(error = %e, "stored notice times unreadable");
                Notices::default()
            }
        };
        Core {
            clock: p.clock,
            enrollment: p.enrollment,
            state_dir: p.state_dir,
            writer: p.writer,
            outbox: p.outbox,
            recipients: None,
            detector: Some(p.detector),
            detector_config: p.detector_config,
            model_errors_in_row: 0,
            model_failing_reported: false,
            scheduler: p.scheduler,
            settings: p.settings,
            session: Session::default(),
            member_pause: None,
            sleeping: false,
            context: ContextSignals::default(),
            target: None,
            agents: BTreeMap::new(),
            agent_versions: BTreeMap::new(),
            sessions: None,
            absence: BTreeMap::new(),
            absent_history: BTreeMap::new(),
            absence_window_reported: BTreeSet::new(),
            stall: Stall::default(),
            noticed: BTreeSet::new(),
            capture_in_flight: None,
            last_answered: None,
            detector_account: None,
            journal,
            activity: ActivityState::Off,
            activity_account: None,
            activity_session: None,
            days,
            guard: ClockGuard::default(),
            supervisor: p.supervisor,
            capture_health: BTreeMap::new(),
            asked,
            capture_failure_threshold: p.capture_failure_threshold,
            capture_permission: p.capture_permission,
            screen_permission: None,
            screen_off_reported: false,
            accessibility: None,
            seen_permissions,
            recent_signals: HashMap::new(),
            sent_tamper: VecDeque::new(),
            asleep_awake_ms: 0,
            lock_claim: LockClaim::default(),
            lock_session: IMPLICIT_SESSION.to_owned(),
            other_lock_claims: BTreeMap::new(),
            lock_belief_told: None,
            next_timeline_save: 0,
            notices,
            next_notice_check: 0,
            last_tick_mono: None,
            unsealed: Vec::new(),
            next_report_retry: 0,
            queued: Vec::new(),
            commit_failing_since: None,
            dropped_events: 0,
            source_tx: p.source_tx,
            hb_state: p.hb_state,
            upload_poke: p.upload_poke,
            status: p.status,
            swaps: p.swaps,
        }
    }

    // ---- events -------------------------------------------------------

    async fn recipients(&mut self) -> Option<RecipientSet> {
        if let Some(s) = &self.recipients {
            return Some(s.clone());
        }
        match self.outbox.recipients(&self.enrollment).await {
            Ok(Some(s)) => {
                self.status.update(|st| {
                    st.manifest = Some(s.manifest_ref());
                    st.clear_error(ErrorSource::Recipients);
                });
                self.recipients = Some(s.clone());
                Some(s)
            }
            Ok(None) => {
                tracing::error!("no recipient manifest accepted; cannot seal events");
                None
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot load the recipient set");
                self.status
                    .update(|s| s.set_error(ErrorSource::Recipients, &e));
                None
            }
        }
    }

    /// Seal `body` to the current recipient manifest, sign it, chain it and
    /// durably commit it. Returns its `(seq, ts_ms)`. A failure is not
    /// retried: for a flag or a tamper event use [`Self::emit_queued`].
    async fn emit(&mut self, body: EventBody) -> Option<(u64, i64)> {
        let urgency = self.settings.urgency().urgency_for(&body);
        let r = self.try_commit(&body, urgency).await;
        self.note_commit_result(&r);
        r.ok()
    }

    /// [`Self::emit`] for an event that must not be lost: when the commit
    /// fails it waits in a bounded in-memory queue and is retried on every
    /// tick, re-sealed then (so to a newer manifest if one was accepted
    /// meanwhile; its timestamp is the commit's). `follow` runs when it has
    /// committed, now or later.
    async fn emit_queued(&mut self, body: EventBody, follow: Follow) -> Emitted {
        let urgency = self.settings.urgency().urgency_for(&body);
        // Behind events already waiting, so the chain keeps their order.
        if self.queued.is_empty() {
            let r = self.try_commit(&body, urgency).await;
            self.note_commit_result(&r);
            match r {
                Ok((seq, ts)) => {
                    self.remember_tamper(&body, seq, follow.rewrites());
                    self.apply_follow(follow, seq, ts);
                    return Emitted::Committed(seq, ts);
                }
                Err(CommitFail::Permanent) => return Emitted::Dropped,
                Err(CommitFail::Transient) => {}
            }
        }
        let kind = body.kind();
        if self.queued.len() >= MAX_QUEUED_EVENTS {
            // Make room by dropping the least urgent, the oldest of those
            // (the newest says the most about the present), unless the new
            // event is less urgent than all of them.
            let least = self.queued.iter().map(|e| e.urgency).min();
            let victim = least
                .filter(|l| *l <= urgency)
                .and_then(|l| self.queued.iter().position(|e| e.urgency == l));
            self.dropped_events += 1;
            let dropped = self.dropped_events;
            match victim {
                Some(i) => {
                    self.queued.remove(i);
                    tracing::error!(
                        dropped,
                        "the event queue is full; dropped its least urgent event"
                    );
                }
                None => {
                    tracing::error!(%kind, dropped, "the event queue is full of more urgent events; dropped this one");
                    return Emitted::Dropped;
                }
            }
        }
        tracing::warn!(%kind, queued = self.queued.len() + 1, "event not committed; will retry");
        self.queued.push(Queued {
            body,
            urgency,
            follow,
        });
        Emitted::Queued
    }

    /// Commit the queued events, most urgent first, until one fails.
    async fn retry_queued(&mut self) {
        // Stable: equal urgencies keep their order.
        self.queued.sort_by_key(|q| std::cmp::Reverse(q.urgency));
        while let Some(q) = self.queued.first() {
            let (body, urgency) = (q.body.clone(), q.urgency);
            let r = self.try_commit(&body, urgency).await;
            self.note_commit_result(&r);
            let q = match r {
                Err(CommitFail::Transient) => return,
                Ok((seq, ts)) => {
                    let q = self.queued.remove(0);
                    self.remember_tamper(&q.body, seq, q.follow.rewrites());
                    self.apply_follow(q.follow, seq, ts);
                    continue;
                }
                Err(CommitFail::Permanent) => self.queued.remove(0),
            };
            tracing::error!(kind = %q.body.kind(), "dropped a queued event that cannot be built");
        }
    }

    /// Track how long commits have been failing. Once it has been
    /// [`COMMIT_FAILING_ALARM_MS`], heartbeats stop (`Heartbeater::send`):
    /// the instance's liveness monitor alerts on silence, and nothing else
    /// it can see would tell it that this device can no longer record.
    fn note_commit_result(&mut self, r: &Result<(u64, i64), CommitFail>) {
        match r {
            Ok(_) => {
                if self.commit_failing_since.take().is_some() {
                    tracing::info!("the outbox accepts events again");
                    self.status.update(|s| s.commit_failing = false);
                }
            }
            Err(CommitFail::Permanent) => {}
            Err(CommitFail::Transient) => {
                let now = self.clock.mono_ms();
                let since = *self.commit_failing_since.get_or_insert(now);
                if now.saturating_sub(since) >= COMMIT_FAILING_ALARM_MS {
                    self.status.update_if(|s| {
                        let first = !s.commit_failing;
                        s.commit_failing = true;
                        first
                    });
                }
            }
        }
    }

    /// Remember a committed `tamper` event by its seq
    /// ([`Self::rewrite_refused_tamper`]).
    fn remember_tamper(&mut self, body: &EventBody, seq: u64, rewrites: u8) {
        let EventBody::Tamper { signal, account } = body else {
            return;
        };
        if self.sent_tamper.len() >= SENT_TAMPER_KEPT {
            self.sent_tamper.pop_front();
        }
        self.sent_tamper.push_back(SentTamper {
            seq,
            signal: signal.clone(),
            account: account.clone(),
            rewrites,
        });
    }

    /// The instance refused the `tamper` events at `seqs` because its
    /// history there differs, and the uploader dropped them. They were
    /// written to a chain the instance was ahead of (a computer that
    /// started out of reach after its event log was lost writes "event log
    /// missing" at a seq the instance holds another event at). Without
    /// this, what they said would be gone, and allies would hear only what
    /// the instance says about the chain. The chain head is past the
    /// instance's by now, so the same signals are committed again there:
    /// not a new report (no dedupe, latches or counter), the same one.
    async fn rewrite_refused_tamper(&mut self, seqs: &[u64]) {
        for seq in seqs {
            let Some(i) = self.sent_tamper.iter().position(|t| t.seq == *seq) else {
                continue;
            };
            let Some(sent) = self.sent_tamper.remove(i) else {
                continue;
            };
            if sent.rewrites >= TAMPER_REWRITES {
                tracing::error!(seq, "a tamper event was refused again; not written again");
                continue;
            }
            tracing::warn!(
                seq,
                signal = sent.signal.name(),
                "the instance refused a tamper event its history differs at; writing it again"
            );
            let body = EventBody::Tamper {
                signal: sent.signal,
                account: sent.account,
            };
            // Queued if it cannot be committed now, like the first time.
            let _ = self
                .emit_queued(body, Follow::Rewritten(sent.rewrites + 1))
                .await;
        }
    }

    fn apply_follow(&mut self, follow: Follow, seq: u64, ts: i64) {
        match follow {
            Follow::Flag(flag) => {
                self.journal.flag(seq, ts, &flag);
                self.status.update(|s| s.flags += 1);
            }
            Follow::Tamper { key, latches } => {
                self.recent_signals.insert(key, self.clock.mono_ms());
                // `capture_failing`, not Screen Recording off: captures
                // working again are worth saying (`restored`).
                if !latches.contains(&Latch::ScreenOff) {
                    for l in &latches {
                        if let Latch::CaptureFailing(id) = l {
                            self.capture_health.entry(id.clone()).or_default().alerted = true;
                        }
                    }
                }
                for l in latches {
                    self.set_latch(l);
                }
            }
            Follow::Settings(new) => {
                self.journal.seq(seq);
                self.persist_settings(&new);
            }
            Follow::Seq | Follow::Rewritten(_) => self.journal.seq(seq),
        }
    }

    fn set_latch(&mut self, l: Latch) {
        match l {
            Latch::Absence(id) => {
                if let Some(a) = self.absence.get_mut(&id) {
                    a.reported = true;
                    a.reraise_at_ms = a.ms.saturating_add(ABSENCE_RERAISE_MS);
                }
                self.update_session_status();
            }
            Latch::AbsenceWindow(id) => {
                // Only while the window still holds absence; otherwise the
                // condition is already over.
                if self.absent_history.get(&id).is_some_and(|h| !h.is_empty()) {
                    self.absence_window_reported.insert(id);
                }
            }
            Latch::Stall => self.stall.reported = true,
            Latch::CaptureFailing(id) => self.capture_health.entry(id).or_default().reported = true,
            Latch::ScreenOff => self.screen_off_reported = true,
            Latch::AgentKilled => self.supervisor.mark_reported(self.clock.mono_ms()),
            Latch::ModelFailing => self.model_failing_reported = true,
        }
    }

    /// A tamper event that sets this latch is waiting to commit.
    fn latch_pending(&self, l: &Latch) -> bool {
        self.queued.iter().any(|q| match &q.follow {
            Follow::Tamper { latches, .. } => latches.contains(l),
            _ => false,
        })
    }

    /// The condition behind `l` is over: a queued event must not set it
    /// when it commits.
    fn cancel_latch(&mut self, l: &Latch) {
        for q in &mut self.queued {
            if let Follow::Tamper { latches, .. } = &mut q.follow {
                latches.retain(|x| x != l);
            }
        }
    }

    /// One attempt to seal and commit `body`, with the recovery from a
    /// stale manifest or chain head.
    async fn try_commit(
        &mut self,
        body: &EventBody,
        urgency: Urgency,
    ) -> Result<(u64, i64), CommitFail> {
        for attempt in 0..3 {
            let Some(set) = self.recipients().await else {
                return Err(CommitFail::Transient);
            };
            let prepared = match self.writer.prepare(body, urgency, &set) {
                Ok(p) => p,
                Err(e) => {
                    tracing::error!(error = %e, kind = %body.kind(), "cannot build event");
                    return Err(CommitFail::Permanent);
                }
            };
            let to_commit = prepared.clone();
            match self.outbox.run(move |o| o.commit(&to_commit)).await {
                Ok(_) => {
                    if let Err(e) = self.writer.adopt_committed(&prepared) {
                        tracing::error!(error = %e, "writer head out of sync after commit");
                    }
                    let h = &prepared.event().header;
                    let (seq, ts) = (h.seq, h.ts_ms);
                    tracing::debug!(seq, kind = %h.kind, urgency = %h.urgency, "event committed");
                    self.status.update(|s| {
                        s.events_committed += 1;
                        s.last_seq = Some(seq);
                        s.clear_error(ErrorSource::Commit);
                    });
                    if h.urgency >= Urgency::Normal {
                        self.upload_poke.notify_one();
                    }
                    return Ok((seq, ts));
                }
                Err(OutboxError::StaleRecipients { .. }) if attempt < 2 => {
                    // A newer manifest was accepted meanwhile (perhaps one
                    // that removes an ally): reload and seal again.
                    self.recipients = None;
                }
                Err(
                    OutboxError::NotNextSeq { .. }
                    | OutboxError::PrevHashMismatch { .. }
                    | OutboxError::NotSuccessor,
                ) if attempt < 2 => match self.outbox.run(|o| o.head()).await {
                    Ok(head) => self.writer.set_head(head),
                    Err(e) => {
                        tracing::error!(error = %e, "cannot re-read the chain head");
                        return Err(CommitFail::Transient);
                    }
                },
                Err(e) => {
                    tracing::error!(error = %e, kind = %body.kind(), "cannot commit event");
                    self.status.update(|s| s.set_error(ErrorSource::Commit, &e));
                    return Err(CommitFail::Transient);
                }
            }
        }
        Err(CommitFail::Transient)
    }

    /// Route a tamper or context signal that concerns the whole computer
    /// (§3.7, PROTOCOL.md §3.3).
    pub async fn signal(&mut self, sig: TamperSignal) {
        self.signal_for(sig, None).await;
    }

    /// Route a signal from `account`'s session.
    async fn signal_for(&mut self, sig: TamperSignal, account: Option<String>) {
        self.signal_latched(sig, account, Vec::new()).await;
    }

    /// [`Self::signal_for`] for a condition that is reported once: `latches`
    /// are set when the event has committed.
    async fn signal_latched(
        &mut self,
        sig: TamperSignal,
        account: Option<String>,
        latches: Vec<Latch>,
    ) {
        let wall = self.clock.wall_ms();
        match route_signal(&sig) {
            SignalRoute::ReportContext => self.journal.signal(None, wall, sig, account),
            SignalRoute::TamperEvent => {
                let now = self.clock.mono_ms();
                self.recent_signals
                    .retain(|_, t| now.saturating_sub(*t) < SIGNAL_DEDUPE_MS);
                let key = signal_key(&sig, &account);
                let waiting = self
                    .queued
                    .iter()
                    .any(|q| matches!(&q.follow, Follow::Tamper { key: k, .. } if *k == key));
                if self.recent_signals.contains_key(&key) || waiting {
                    tracing::debug!(signal = ?sig, "duplicate tamper signal suppressed");
                    // It began again before its end was said, which it then
                    // isn't.
                    self.condition_reported(&sig, account.as_deref());
                    return;
                }
                // Off again before "back on" could be committed: that
                // "back on" is no longer true, and would follow this event
                // in the chain (urgent events are retried first).
                let again = EventBody::restored(&sig, account.clone());
                self.queued.retain(|q| q.body != again);
                tracing::debug!(signal = ?sig, "tamper signal detail");
                tracing::warn!(account = ?account, "tamper signal");
                // The dedupe entry and the latches are set when it commits.
                let follow = Follow::Tamper { key, latches };
                let body = EventBody::Tamper {
                    signal: sig.clone(),
                    account: account.clone(),
                };
                let seq_ts = match self.emit_queued(body, follow).await {
                    Emitted::Committed(seq, ts) => {
                        self.condition_reported(&sig, account.as_deref());
                        Some((seq, ts))
                    }
                    Emitted::Queued => {
                        self.condition_reported(&sig, account.as_deref());
                        None
                    }
                    Emitted::Dropped => None,
                };
                let ts = seq_ts.map_or(wall, |(_, ts)| ts);
                self.journal
                    .signal(seq_ts.map(|(s, _)| s), ts, sig, account);
                self.status.update(|s| s.tamper_events += 1);
            }
        }
    }

    /// The condition of `sig` (reported earlier with a `tamper` event) has
    /// ended: say so with a `restored` event, queued so it isn't lost and
    /// stays behind the `tamper` event if that is still waiting (PROTOCOL.md
    /// §3.7). Only for what the service or the platform saw back to normal,
    /// never for a device that merely went quiet.
    async fn restored(&mut self, sig: &TamperSignal, account: Option<String>) {
        tracing::info!(signal = sig.name(), account = ?account, "reported condition ended");
        let body = EventBody::restored(sig, account);
        if self.queued.iter().any(|q| q.body == body) {
            return;
        }
        let _ = self.emit_queued(body, Follow::Seq).await;
    }

    /// Allies are told that `sig`'s condition holds for `account`: if it is
    /// one of [`AGENT_CONDITIONS`], remember it until it is over.
    fn condition_reported(&mut self, sig: &TamperSignal, account: Option<&str>) {
        // Captures fail again before "back on" was said of the last time,
        // which it then isn't.
        if signal_key(sig, &None) == signal_key(&TOLD_AS_FAILING.1(), &None) {
            let of_account = (self.seen_permissions.conditions).get(account.unwrap_or_default());
            if of_account.is_some_and(|c| c.contains_key(TOLD_AS_FAILING.0)) {
                self.remember_condition(TOLD_AS_FAILING.0, account);
            }
            return;
        }
        let Some(condition) = agent_condition(sig) else {
            return;
        };
        self.remember_condition(condition, account);
    }

    fn remember_condition(&mut self, condition: &str, account: Option<&str>) {
        let conditions = &mut self.seen_permissions.conditions;
        let of_account = conditions
            .entry(account.unwrap_or_default().to_owned())
            .or_default();
        if of_account.insert(condition.to_owned(), false) != Some(false) {
            self.persist_permissions();
        }
    }

    /// The end of `account`'s `condition` was said in another way, or needn't
    /// be.
    fn forget_condition(&mut self, condition: &str, account: Option<&str>) {
        let conditions = &mut self.seen_permissions.conditions;
        let key = account.unwrap_or_default();
        let Some(of_account) = conditions.get_mut(key) else {
            return;
        };
        if of_account.remove(condition).is_none() {
            return;
        }
        if of_account.is_empty() {
            conditions.remove(key);
        }
        self.persist_permissions();
    }

    /// `account`'s `condition` was seen not to hold. Said to allies only if
    /// they were told that it did.
    async fn condition_over(&mut self, condition: &str, account: Option<&str>) {
        let over = self
            .seen_permissions
            .conditions
            .get_mut(account.unwrap_or_default())
            .and_then(|c| c.get_mut(condition));
        match over {
            Some(over) if !*over => *over = true,
            _ => return,
        }
        self.persist_permissions();
        self.say_over().await;
    }

    /// Say of each condition that is over that it is (`restored`), once its
    /// report has gone out and is [`SIGNAL_DEDUPE_MS`] old. Within that time
    /// the same report again would be left out as a duplicate, and "back on"
    /// would be the last word on something that is off. One that comes and
    /// goes makes at most one of each in that time.
    async fn say_over(&mut self) {
        let now = self.clock.mono_ms();
        let mut said = Vec::new();
        for (account, conditions) in &self.seen_permissions.conditions {
            for (name, _) in conditions.iter().filter(|(_, over)| **over) {
                let mut known = AGENT_CONDITIONS.iter().chain([&TOLD_AS_FAILING]);
                let Some((_, signal)) = known.find(|(n, _)| n == name) else {
                    continue;
                };
                let account = Some(account.clone()).filter(|a| !a.is_empty());
                let key = signal_key(&signal(), &account);
                let recent = self
                    .recent_signals
                    .get(&key)
                    .is_some_and(|t| now.saturating_sub(*t) < SIGNAL_DEDUPE_MS);
                let waiting = self
                    .queued
                    .iter()
                    .any(|q| matches!(&q.follow, Follow::Tamper { key: k, .. } if *k == key));
                if !recent && !waiting {
                    said.push((account, name.clone(), signal()));
                }
            }
        }
        if said.is_empty() {
            return;
        }
        for (account, name, signal) in said {
            let conditions = &mut self.seen_permissions.conditions;
            let key = account.clone().unwrap_or_default();
            if let Some(c) = conditions.get_mut(&key) {
                c.remove(&name);
                if c.is_empty() {
                    conditions.remove(&key);
                }
            }
            self.restored(&signal, account).await;
        }
        self.persist_permissions();
    }

    /// Remember that `account`'s capture permission was reported off, so
    /// that seeing it granted again is reported.
    fn note_screen_off(&mut self, account: Option<&str>) {
        if self
            .seen_permissions
            .screen_off_accounts
            .insert(account.unwrap_or_default().to_owned())
        {
            self.persist_permissions();
        }
    }

    /// `account`'s captures are no longer held back by the permission:
    /// it was granted, or a capture worked in a session that needs none.
    /// Reported (`restored`) if allies were told it was off.
    async fn capture_permission_back(&mut self, account: Option<String>) {
        // Turning it off again is a new signal.
        self.screen_off_reported = false;
        self.cancel_latch(&Latch::ScreenOff);
        let key = account.clone().unwrap_or_default();
        if self.seen_permissions.screen_off_accounts.remove(&key) {
            self.persist_permissions();
            self.restored(
                &TamperSignal::PermissionRevoked {
                    permission: self.capture_permission.into(),
                    never_granted: false,
                },
                account,
            )
            .await;
        }
    }

    fn persist_permissions(&self) {
        if let Err(e) = self
            .state_dir
            .write_json(PERMISSIONS_FILE, &self.seen_permissions)
        {
            tracing::error!(error = %e, "cannot persist the permission state");
        }
    }

    // ---- lifecycle ----------------------------------------------------

    /// `boot` event and announcement of any settings change since the last
    /// run (or since the defaults, on first start).
    pub async fn startup(&mut self) {
        self.recover_timeline().await;
        let body = EventBody::Boot {
            os: os_name(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
        };
        if let Some((seq, _)) = self.emit(body).await {
            self.journal.seq(seq);
        }
        let announced: Option<MemberSettings> = match self.state_dir.read_json(SETTINGS_FILE) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "stored settings unreadable; re-announcing");
                None
            }
        };
        let baseline = announced.clone().unwrap_or_default();
        let current = self.settings.clone();
        // Queued if it cannot be committed now: the settings from
        // `service.toml` are in force, and must still be announced.
        self.announce_settings(&baseline, &current, announced.is_none(), true)
            .await;
    }

    async fn announce_settings(
        &mut self,
        old: &MemberSettings,
        new: &MemberSettings,
        force_store: bool,
        queue: bool,
    ) -> bool {
        if let Some(body) = MemberSettings::change_event(old, new) {
            if queue {
                // Remembered as announced once the event has committed.
                return matches!(
                    self.emit_queued(body, Follow::Settings(new.clone())).await,
                    Emitted::Committed(..)
                );
            }
            let Some((seq, _)) = self.emit(body).await else {
                // Not persisted, so the change is announced on the next try.
                return false;
            };
            self.journal.seq(seq);
        } else if !force_store {
            return true;
        }
        self.persist_settings(new);
        true
    }

    /// Commit the block list's `settings_change` events in order, at the
    /// urgency [`super::blocking::event_urgency`] gives each. Returns the
    /// ids committed; the rest stay with the blocker for the next try.
    async fn block_events(&mut self, events: Vec<faro_core::EventRequest>) -> BTreeSet<String> {
        let mut committed = BTreeSet::new();
        for e in events {
            let urgency = super::blocking::event_urgency(&e);
            let r = self.try_commit(&e.body(), urgency).await;
            self.note_commit_result(&r);
            match r {
                Ok((seq, _)) => {
                    self.journal.seq(seq);
                    committed.insert(e.id);
                }
                Err(CommitFail::Permanent) => {
                    // It can never be built; keeping it would block the
                    // ones behind it.
                    tracing::error!(kind = ?e.kind, "dropped a block list event that cannot be built");
                    committed.insert(e.id);
                }
                Err(CommitFail::Transient) => break,
            }
        }
        committed
    }

    async fn dns_events(&mut self, bodies: Vec<EventBody>) -> usize {
        let mut done = 0;
        for body in bodies {
            let urgency = self.settings.urgency().urgency_for(&body);
            let r = self.try_commit(&body, urgency).await;
            self.note_commit_result(&r);
            match r {
                Ok((seq, ts)) => match &body {
                    EventBody::Flag(flag) => {
                        self.journal.flag(seq, ts, flag);
                        self.status.update(|s| s.flags += 1);
                    }
                    _ => self.journal.seq(seq),
                },
                Err(CommitFail::Permanent) => {
                    tracing::error!(kind = ?body.kind(), "dropped a DNS filter event that cannot be built");
                }
                Err(CommitFail::Transient) => break,
            }
            done += 1;
        }
        done
    }

    /// Commit a `block_screen_summary` and count it in today's report.
    async fn block_screen_summary(&mut self, body: EventBody) {
        let EventBody::BlockScreenSummary {
            bucket_start,
            shown,
            went_back,
            ..
        } = &body
        else {
            tracing::error!("not a block screen summary; dropped");
            return;
        };
        let (start, shown, went_back) = (*bucket_start, *shown, *went_back);
        if let Some((seq, _)) = self.emit(body).await {
            self.journal.seq(seq);
        }
        self.journal.block_screen(start, shown, went_back);
    }

    fn persist_settings(&self, new: &MemberSettings) {
        if let Err(e) = self.state_dir.write_json(SETTINGS_FILE, new) {
            tracing::error!(error = %e, "cannot persist announced settings");
        }
    }

    /// `shutdown` event and the partial report for today so far.
    pub async fn shutdown(&mut self) {
        self.status
            .update(|s| s.phase = super::status::Phase::ShuttingDown);
        self.hb_state.send_replace(DeviceState::ShuttingDown);
        // A tamper event still waiting (the capture side just ended, say)
        // gets one more try: memory is all it is kept in.
        self.retry_queued().await;
        if let Some((seq, _)) = self.emit(EventBody::Shutdown).await {
            self.journal.seq(seq);
        }
        self.retry_unsealed().await;
        let now = self.clock.wall_ms();
        if now > self.journal.start_ms() {
            let j = self.journal.clone();
            if self.seal(&j, now.min(j.end_ms())).await {
                if let Err(e) = self.state_dir.remove(TIMELINE_FILE) {
                    tracing::warn!(error = %e, "cannot remove the saved report timeline");
                }
            } else {
                // Its timeline is recovered at the next start.
                tracing::error!("the partial report for this run could not be sealed");
                self.save_timeline();
            }
        }
        let _ = self.source_tx.try_send(SourceCommand::Shutdown);
    }

    // ---- reports ------------------------------------------------------

    async fn seal(&mut self, journal: &ReportJournal, end_ms: i64) -> bool {
        let report = match journal.build(
            end_ms,
            &self.enrollment.device_id,
            &self.enrollment.device_name,
        ) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "cannot build report");
                return false;
            }
        };
        for _ in 0..2 {
            let Some(set) = self.recipients().await else {
                return false;
            };
            let sealed = match seal_report(
                &report,
                &self.enrollment.instance_id,
                &self.enrollment.member_id,
                &set,
                self.writer.signing_key(),
            ) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!(error = %e, "cannot seal report");
                    return false;
                }
            };
            match self.outbox.run(move |o| o.add_report(&sealed)).await {
                Ok(_) => {
                    tracing::info!(
                        start = report.period_start_ms,
                        end = report.period_end_ms,
                        "report queued"
                    );
                    self.status.update(|s| s.reports_queued += 1);
                    self.upload_poke.notify_one();
                    return true;
                }
                Err(OutboxError::StaleRecipients { .. }) => self.recipients = None,
                Err(e) => {
                    tracing::error!(error = %e, "cannot queue report");
                    return false;
                }
            }
        }
        false
    }

    async fn rollover(&mut self, wall: i64) {
        let end = self.journal.end_ms();
        let next_end = self.days.period_end(end);
        let next = if wall < next_end {
            ReportJournal::new(end, next_end, self.activity, self.settings.report_options())
        } else {
            // The wall clock jumped by more than a day (or the machine was
            // off): start from now.
            ReportJournal::for_day_of(
                wall,
                &self.days,
                self.activity,
                self.settings.report_options(),
            )
        };
        let done = std::mem::replace(&mut self.journal, next);
        self.reopen_activity();
        // Saved first: a crash after sealing must not seal it again.
        self.save_timeline();
        if !self.seal(&done, end).await {
            self.keep_unsealed(done, end);
        }
    }

    /// The instance named the member's time zone: from now on report days
    /// start at its midnight. The day under way ends at the next one (or
    /// the one after, if that is under an hour away), so no report is cut
    /// short. Kept across restarts ([`REPORT_ZONE_FILE`]).
    fn set_report_zone(&mut self, name: &str) {
        if self.days.name() == Some(name) {
            return;
        }
        let Some(days) = ReportDays::zone(name) else {
            tracing::warn!(
                zone = name,
                "the instance named a time zone this build doesn't know"
            );
            return;
        };
        let now = self.clock.wall_ms();
        self.journal.set_end(days.period_end(now), now);
        self.days = days;
        tracing::info!(zone = name, "report days follow the member's time zone");
        if let Err(e) = self.state_dir.write_json(REPORT_ZONE_FILE, &name) {
            tracing::warn!(error = %e, "cannot save the report time zone");
        }
        self.save_timeline();
    }

    /// Save the current period's timeline ([`TIMELINE_FILE`]), so a power
    /// cut or crash does not lose it (#193): unmonitored time in particular
    /// is on the report only. Recovered by [`Self::recover_timeline`].
    fn save_timeline(&mut self) {
        self.next_timeline_save = self.clock.mono_ms().saturating_add(TIMELINE_SAVE_MS);
        let saved = self.journal.saved_timeline(self.clock.wall_ms());
        if let Err(e) = self.state_dir.write_json(TIMELINE_FILE, &saved) {
            tracing::warn!(error = %e, "cannot save the report timeline");
        }
    }

    /// The previous run ended without sealing its report (a crash or power
    /// cut): put its saved timeline back. The same report day continues in
    /// the current journal, with the time the service was not running as
    /// `off`; an earlier day is sealed as its own report, up to when the
    /// timeline was last saved. Counts and flags from before are not saved
    /// (the flags were delivered as events).
    async fn recover_timeline(&mut self) {
        let saved: SavedTimeline = match self.state_dir.read_json(TIMELINE_FILE) {
            Ok(Some(t)) => t,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(error = %e, "saved report timeline unreadable; dropped");
                self.save_timeline();
                return;
            }
        };
        let now = self.clock.wall_ms();
        let start = self.journal.start_ms();
        // The saved day is still under way: it continues, with its own end
        // (which a time zone change may have moved off today's midnight).
        if saved.end_ms > start
            && saved.start_ms < start
            && saved.end_ms <= start.saturating_add(2 * DAY_MS)
        {
            tracing::info!("recovered today's report timeline from the last run");
            self.journal = ReportJournal::recovered(
                &saved,
                saved.saved_ms.min(now),
                self.settings.report_options(),
            );
            self.reopen_activity();
        } else if saved.end_ms <= start && saved.saved_ms > saved.start_ms {
            let until = saved.saved_ms.min(saved.end_ms);
            let j = ReportJournal::recovered(&saved, until, self.settings.report_options());
            tracing::info!("sealing the last run's unsealed report from its saved timeline");
            if !self.seal(&j, until).await {
                self.keep_unsealed(j, until);
            }
        } else {
            tracing::warn!("saved report timeline does not fit the current period; dropped");
        }
        self.save_timeline();
    }

    /// A new journal opens in the current state; record its account too.
    fn reopen_activity(&mut self) {
        if self.activity_account.is_some() {
            let start = self.journal.start_ms();
            self.journal.state(
                start,
                self.activity,
                self.activity_account.clone(),
                self.activity_session.clone(),
            );
        }
    }

    /// Keep a finished period whose report could not be sealed, to retry
    /// it, instead of silently dropping a day of reporting.
    fn keep_unsealed(&mut self, journal: ReportJournal, end: i64) {
        tracing::error!(
            start = journal.start_ms(),
            end,
            "cannot seal the report; will retry"
        );
        if self.unsealed.len() >= MAX_UNSEALED_REPORTS {
            let (old, _) = self.unsealed.remove(0);
            tracing::error!(
                start = old.start_ms(),
                "giving up on an unsealed report after repeated failures"
            );
        }
        self.unsealed.push((journal, end));
        self.next_report_retry = self.clock.mono_ms().saturating_add(REPORT_RETRY_MS);
        let n = self.unsealed.len() as u64;
        self.status.update(|s| {
            s.reports_unsealed = n;
            s.set_error(
                ErrorSource::Report,
                "a report could not be sealed; retrying",
            );
        });
    }

    async fn retry_unsealed(&mut self) {
        let pending = std::mem::take(&mut self.unsealed);
        for (journal, end) in pending {
            if !self.seal(&journal, end).await {
                self.unsealed.push((journal, end));
            }
        }
        self.next_report_retry = self.clock.mono_ms().saturating_add(REPORT_RETRY_MS);
        let n = self.unsealed.len() as u64;
        self.status.update(|s| {
            s.reports_unsealed = n;
            if n == 0 {
                s.clear_error(ErrorSource::Report);
            }
        });
    }

    /// Seal `[start, now)` and start a fresh journal at now.
    async fn close_report_now(&mut self) -> bool {
        let now = self.clock.wall_ms();
        if now <= self.journal.start_ms() {
            return false;
        }
        let end = now.min(self.journal.end_ms());
        let next = ReportJournal::new(
            end,
            self.journal.end_ms(),
            self.activity,
            self.settings.report_options(),
        );
        let done = std::mem::replace(&mut self.journal, next);
        self.reopen_activity();
        self.save_timeline();
        self.seal(&done, end).await
    }

    /// Record what the device is doing, and which account is at the screen
    /// while that matters.
    fn set_activity(&mut self, state: ActivityState) {
        let account = match state {
            ActivityState::Active | ActivityState::Idle | ActivityState::Locked => {
                self.target_account()
            }
            ActivityState::Unmonitored => self
                .target_account()
                .or_else(|| self.active_session().and_then(|s| label(&s.account))),
            ActivityState::Asleep | ActivityState::Paused | ActivityState::Off => None,
        };
        let session = account.as_ref().and_then(|_| self.kind_at_screen());
        if state != self.activity
            || account != self.activity_account
            || session != self.activity_session
        {
            self.journal.state(
                self.clock.wall_ms(),
                state,
                account.clone(),
                session.clone(),
            );
            self.activity = state;
            self.activity_account = account;
            self.activity_session = session;
            self.save_timeline();
        }
    }

    /// The kind of the session captures go to, else of the one at the
    /// screen: the one whose account [`Self::set_activity`] names. What the
    /// source listed, never what an agent said.
    fn kind_at_screen(&self) -> Option<DesktopSession> {
        let listed = self.sessions.as_ref()?;
        let session = match &self.target {
            Some(t) => listed.iter().find(|s| s.id == t.session),
            None => self.active_session(),
        };
        session.and_then(|s| s.kind.clone())
    }

    // ---- sessions -----------------------------------------------------

    fn capturing(&self) -> bool {
        self.target.is_some()
    }

    fn target_account(&self) -> Option<String> {
        self.target.as_ref().and_then(|t| label(&t.account))
    }

    fn active_session(&self) -> Option<&SessionStatus> {
        self.sessions.as_ref()?.iter().find(|s| s.active)
    }

    /// Someone is at the screen (always assumed when the source does not
    /// list sessions).
    fn someone_active(&self) -> bool {
        self.sessions
            .as_ref()
            .is_none_or(|l| l.iter().any(|s| s.active))
    }

    /// Point captures at another agent (or none). Everything the previous
    /// target reported is forgotten.
    fn set_target(&mut self, target: Option<CaptureTarget>) {
        if target == self.target {
            return;
        }
        tracing::info!(
            account = ?target.as_ref().map(|t| &t.account),
            "capture target"
        );
        if let (Some(t), Some(false)) = (&self.target, self.lock_belief_told) {
            // Nobody keeps its account up now: what an agent starts with.
            let _ = self.source_tx.try_send(SourceCommand::LockBelieved {
                session: t.session.clone(),
                believed: true,
            });
        }
        self.target = target;
        self.capture_in_flight = None;
        self.last_answered = None;
        self.sleeping = false;
        // `asleep_awake_ms` is kept: it is about the machine, and an agent
        // restart must not renew it.
        self.session = Session::default();
        self.lock_claim.agent_left();
        if let Some(t) = &self.target {
            if t.session != self.lock_session {
                let claim = self
                    .other_lock_claims
                    .remove(&t.session)
                    .unwrap_or_default();
                let session = std::mem::replace(&mut self.lock_session, t.session.clone());
                let before = std::mem::replace(&mut self.lock_claim, claim);
                // A session that ended before the switch is forgotten.
                let ended =
                    (self.sessions.as_ref()).is_some_and(|l| !l.iter().any(|s| s.id == session));
                if !ended {
                    self.other_lock_claims.insert(session, before);
                }
            }
        }
        self.lock_belief_told = None;
        self.tell_lock_belief();
        self.context = ContextSignals::default();
        self.screen_permission = None;
        self.screen_off_reported = false;
        self.cancel_latch(&Latch::ScreenOff);
        self.accessibility = None;
        let connected = self.capturing();
        let account = self.target_account();
        // The new target's own record (#255), not the previous one's.
        let in_row = self
            .capture_health
            .get(&self.health_key())
            .map_or(0, |h| h.failures_in_row);
        self.status.update(|s| {
            s.agent_connected = connected;
            s.capture_account = account.clone();
            s.capture.consecutive_failures = in_row;
            s.permissions = PermissionsReport {
                account,
                ..PermissionsReport::default()
            };
        });
        self.update_session_status();
        match &self.target {
            // Same state, another account: a new span on the timeline.
            Some(_) => self.set_activity(self.activity),
            None if !self.someone_active() => self.set_activity(ActivityState::Off),
            None => {}
        }
        self.publish_state();
    }

    /// Show the login notice (§12) once per session.
    async fn login_notice(&mut self, session: &str) {
        if !self.noticed.insert(session.to_owned()) {
            return;
        }
        let allies = self.recipients().await.map(|s| s.allies().len());
        let (title, body) = login_notice(
            &self.enrollment.instance_name,
            &self.enrollment.device_name,
            allies,
        );
        if self
            .source_tx
            .try_send(SourceCommand::ShowNotice {
                session: Some(session.to_owned()),
                title,
                body,
            })
            .is_err()
        {
            tracing::warn!("cannot queue the login notice");
            self.noticed.remove(session);
        }
    }

    /// Show the monthly notice (§12) in the session at the screen, if its
    /// account is due one and someone is there to read it.
    async fn monthly_notice(&mut self, wall: i64) {
        let Some((session, account)) = self
            .target
            .as_ref()
            .map(|t| (t.session.clone(), t.account.clone()))
        else {
            return;
        };
        if self.sleeping
            || self.session.locked
            || self.session.display_asleep
            || self.session.idle_secs >= AT_SCREEN_IDLE_SECS
            || !self
                .notices
                .due(&account, self.enrollment.enrolled_at_ms, wall)
        {
            return;
        }
        let allies = match self.recipients().await {
            Some(s) => Allies::Count(s.allies().len()),
            None => Allies::Unknown,
        };
        let (title, body) = monthly_notice(
            &self.enrollment.instance_name,
            &self.enrollment.instance_url,
            &self.enrollment.device_name,
            allies,
        );
        if self
            .source_tx
            .try_send(SourceCommand::ShowNotice {
                session: Some(session),
                title,
                body,
            })
            .is_err()
        {
            // Try again at the next check.
            tracing::warn!("cannot queue the monthly notice");
            return;
        }
        self.notices.shown(&account, wall);
        if let Err(e) = self.state_dir.write_json(NOTICES_FILE, &self.notices) {
            // Not saved: the account may get it again after a restart.
            tracing::warn!(error = %e, "cannot save the notice times");
        }
    }

    fn update_session_status(&self) {
        let missing: Vec<String> = self
            .absence
            .iter()
            .filter(|(_, a)| a.unmonitored())
            .map(|(id, _)| self.account_of(id))
            .collect();
        let sessions = self.sessions.as_ref().map_or(1, Vec::len);
        let agents = self.agents.len();
        let list = self.session_list();
        self.status.update(|s| {
            s.agent_missing = !missing.is_empty();
            s.unmonitored_accounts = missing;
            s.sessions = sessions;
            s.agents = agents;
            s.session_list = list;
        });
    }

    /// Every session the source listed, and any connected agent it did not
    /// list (a source that does not list sessions), for the status.
    fn session_list(&self) -> Vec<SessionReport> {
        let target = self.target.as_ref().map(|t| t.session.as_str());
        let entry = |id: &str, account: &str, at_screen: bool| SessionReport {
            session: id.to_owned(),
            account: account.to_owned(),
            kind: None,
            at_screen,
            agent_connected: self.agents.contains_key(id),
            agent_version: self.agent_versions.get(id).cloned(),
            capture_target: target == Some(id),
            unmonitored: self.absence.get(id).is_some_and(Absence::unmonitored),
        };
        let listed = self.sessions.as_deref().unwrap_or_default();
        let mut out: Vec<SessionReport> = listed
            .iter()
            .map(|s| SessionReport {
                kind: s.kind.clone(),
                ..entry(&s.id, &s.account, s.active)
            })
            .collect();
        for (id, account) in &self.agents {
            if !listed.iter().any(|s| &s.id == id) {
                out.push(entry(id, account, target == Some(id.as_str())));
            }
        }
        out
    }

    /// Whether captures run, and why not, for the status.
    fn capture_state(&self) -> CaptureState {
        if self.member_pause.is_some() {
            CaptureState::Paused
        } else if self.sleeping {
            CaptureState::Asleep
        } else if !self.capturing() {
            if self.someone_active() {
                CaptureState::NoAgent
            } else {
                CaptureState::LoginWindow
            }
        } else if self.session.locked {
            CaptureState::Locked
        } else if self.session.display_asleep {
            CaptureState::Idle
        } else {
            CaptureState::Active
        }
    }

    fn account_of(&self, session: &str) -> String {
        self.sessions
            .as_ref()
            .and_then(|l| l.iter().find(|s| s.id == session))
            .map(|s| s.account.clone())
            .or_else(|| self.agents.get(session).cloned())
            .unwrap_or_default()
    }

    // ---- scheduling ---------------------------------------------------

    fn snapshot(&self) -> SessionSnapshot {
        SessionSnapshot {
            locked: self.session.locked,
            idle_secs: self.session.idle_secs,
            display_asleep: self.session.display_asleep || self.sleeping,
            member_paused: self.member_pause.is_some(),
        }
    }

    fn device_state(&self) -> DeviceState {
        if self.sleeping {
            DeviceState::Sleeping
        } else if self.member_pause.is_some() {
            DeviceState::Paused
        } else if !self.capturing() {
            // Nothing is being captured. `idle` is the closest state the
            // protocol has (an `unmonitored` state is a faro-proto request);
            // never `active`, and the missing agent itself is a tamper event.
            DeviceState::Idle
        } else if self.session.locked {
            DeviceState::Locked
        } else if self.session.display_asleep
            || self.session.idle_secs >= self.scheduler.config().idle_threshold_secs
        {
            // Display asleep, or awake with no input (capturing at the lower
            // rate).
            DeviceState::Idle
        } else {
            DeviceState::Active
        }
    }

    fn publish_state(&self) {
        let state = self.capture_state();
        let account = self.target_account();
        let paused_until = self.member_pause.as_ref().and_then(|p| p.until_ms);
        self.status.update_if(|s| {
            let changed = s.capture.state != state
                || s.capture.target_account != account
                || s.capture.paused_until_ms != paused_until;
            s.capture.state = state;
            s.capture.target_account = account;
            s.capture.paused_until_ms = paused_until;
            changed
        });
        let s = self.device_state();
        self.hb_state.send_if_modified(|cur| {
            if *cur == s || *cur == DeviceState::ShuttingDown {
                false
            } else {
                *cur = s;
                true
            }
        });
    }

    pub async fn tick(&mut self) {
        self.apply_swaps();
        let mono = self.clock.mono_ms();
        let wall = self.clock.wall_ms();
        let gap = self.last_tick_mono.map_or(0, |t| mono.saturating_sub(t));
        let awake = gap.min(MAX_TICK_GAP_MS);
        self.last_tick_mono = Some(mono);
        if gap >= SLEPT_GAP_MS {
            // The machine really slept: a later sleep claim is believed
            // again for a while.
            self.asleep_awake_ms = 0;
        }
        self.retry_queued().await;
        if let Some(sig) = self.guard.observe_clock(&*self.clock) {
            self.signal(sig).await;
        }
        self.check_agent_absence(awake).await;
        self.check_capture_stall(awake).await;
        self.count_asking(awake);
        self.count_no_way(awake);
        self.say_over().await;
        if self.sleeping {
            self.asleep_awake_ms = self.asleep_awake_ms.saturating_add(awake);
            if self.asleep_awake_ms > SLEEP_CLAIM_MAX_AWAKE_MS {
                tracing::warn!(
                    awake_ms = self.asleep_awake_ms,
                    "the agent reported system sleep but the service kept running; resuming capture"
                );
                // The budget stays spent until the machine really sleeps.
                self.sleeping = false;
            }
        }
        if !self.sleeping {
            let threshold = self.scheduler.config().idle_threshold_secs;
            self.lock_claim.pass(awake, threshold);
            self.apply_lock_claim();
        }
        if mono >= self.next_timeline_save {
            self.save_timeline();
        }
        if !self.unsealed.is_empty() && mono >= self.next_report_retry {
            self.retry_unsealed().await;
        }
        if self
            .member_pause
            .as_ref()
            .and_then(|p| p.until_mono)
            .is_some_and(|u| mono >= u)
        {
            self.set_pause(None).await;
        }
        if wall >= self.journal.end_ms() {
            self.rollover(wall).await;
        }
        if mono >= self.next_notice_check {
            self.next_notice_check = mono.saturating_add(NOTICE_CHECK_MS);
            self.monthly_notice(wall).await;
        }
        if self
            .capture_in_flight
            .is_some_and(|(t, _)| mono.saturating_sub(t) > CAPTURE_TIMEOUT_MS)
        {
            self.capture_in_flight = None;
            self.capture_failed("capture request timed out").await;
        }
        if !self.capturing() {
            self.publish_state();
            return;
        }
        let decision = self.scheduler.on_tick(mono, &self.snapshot());
        for t in self.scheduler.drain_transitions() {
            match t {
                Transition::Paused { reason, .. } => self.set_activity(reason.activity_state()),
                Transition::Resumed { .. } => self.set_activity(ActivityState::Active),
            }
        }
        if self.scheduler.paused().is_none() {
            // Input-idle with the display on is not a pause: capture goes on
            // at the lower rate, and the timeline says "idle".
            self.set_activity(if self.scheduler.is_idle() {
                ActivityState::Idle
            } else {
                ActivityState::Active
            });
        }
        self.publish_state();
        if let Decision::CaptureNow(info) = decision {
            if self.capture_in_flight.is_some() {
                return;
            }
            // An attempt, answered or not: a failure is counted by
            // `capture_failed`, not as a stall.
            self.stall.ms = 0;
            self.stall.reported = false;
            self.cancel_latch(&Latch::Stall);
            self.status
                .update(|s| s.capture.last_attempt_ms = Some(wall));
            match self
                .source_tx
                .try_send(SourceCommand::CaptureNow(capture_reason(info.cause)))
            {
                Ok(()) => self.capture_in_flight = Some((mono, info)),
                Err(_) => {
                    self.capture_failed("capture driver is not accepting requests")
                        .await
                }
            }
        }
    }

    /// Set `session.locked` from the target's word, as far as it is believed
    /// ([`super::lock_claim`]).
    fn apply_lock_claim(&mut self) {
        let was = self.session.locked;
        let threshold = self.scheduler.config().idle_threshold_secs;
        self.session.locked = self.lock_claim.believed(threshold);
        if was && !self.session.locked && self.lock_claim.claimed() {
            tracing::warn!(
                unproven_ms = self.lock_claim.unproven_ms(),
                "the agent reports a locked screen that is in use; resuming capture"
            );
        }
        self.tell_lock_belief();
    }

    /// Tell the target's agent whether its locks are believed, when that is
    /// news. In the same channel as the capture requests, so before any that
    /// follows from it.
    fn tell_lock_belief(&mut self) {
        let Some(target) = &self.target else {
            return;
        };
        let threshold = self.scheduler.config().idle_threshold_secs;
        let Some(believed) = self.lock_claim.news(self.lock_belief_told, threshold) else {
            return;
        };
        let session = target.session.clone();
        // A full channel: at the next tick.
        if self
            .source_tx
            .try_send(SourceCommand::LockBelieved { session, believed })
            .is_ok()
        {
            self.lock_belief_told = Some(believed);
        }
    }

    /// Add `awake_ms` of absence to `session`'s window, and return the
    /// window's total.
    fn note_absent(&mut self, session: &str, now: u64, awake_ms: u64) -> u64 {
        let h = self.absent_history.entry(session.to_owned()).or_default();
        if awake_ms > 0 {
            let bucket = now - now % ABSENCE_BUCKET_MS;
            match h.back_mut() {
                Some((b, ms)) if *b == bucket => *ms = ms.saturating_add(awake_ms),
                _ => h.push_back((bucket, awake_ms)),
            }
        }
        h.iter().map(|(_, ms)| *ms).sum()
    }

    /// Drop absence older than [`ABSENCE_WINDOW_MS`] and the windows of
    /// sessions that ended; a window left empty re-arms its report.
    fn trim_absence_windows(&mut self, now: u64) {
        let listed: Vec<String> = match &self.sessions {
            Some(list) => list.iter().map(|s| s.id.clone()).collect(),
            None => vec![IMPLICIT_SESSION.to_owned()],
        };
        self.absent_history.retain(|id, h| {
            while h
                .front()
                .is_some_and(|(b, _)| now.saturating_sub(*b) > ABSENCE_WINDOW_MS)
            {
                h.pop_front();
            }
            listed.contains(id) && !h.is_empty()
        });
        let over: Vec<String> = self
            .absence_window_reported
            .iter()
            .filter(|id| !self.absent_history.contains_key(*id))
            .cloned()
            .collect();
        for id in over {
            self.absence_window_reported.remove(&id);
            self.cancel_latch(&Latch::AbsenceWindow(id));
        }
    }

    /// Count awake time each session has been without an agent, and raise
    /// `unmonitored_user_session` for its account once that passes
    /// [`AGENT_ABSENT_MS`] in one go, or [`ABSENT_IN_WINDOW_MS`] within
    /// [`ABSENCE_WINDOW_MS`]; again every [`ABSENCE_RERAISE_MS`] while one
    /// absence lasts. Only awake time counts (a member pause counts too).
    async fn check_agent_absence(&mut self, awake_ms: u64) {
        // Counted during a member pause too (#255): the agent stays
        // connected while paused, so a session without one is still news.
        let missing: Vec<(String, String, bool)> = match &self.sessions {
            Some(list) => list
                .iter()
                .filter(|s| !s.agent)
                .map(|s| (s.id.clone(), s.account.clone(), s.active))
                .collect(),
            None if !self.capturing() => vec![(
                IMPLICIT_SESSION.to_owned(),
                self.agents.values().next().cloned().unwrap_or_default(),
                true,
            )],
            None => Vec::new(),
        };
        self.absence
            .retain(|id, _| missing.iter().any(|(m, _, _)| m == id));
        let now = self.clock.mono_ms();
        self.trim_absence_windows(now);
        let mut newly = Vec::new();
        for (id, account, active) in missing {
            let in_window = self.note_absent(&id, now, awake_ms);
            let window_open = !self.absence_window_reported.contains(&id);
            let a = self.absence.entry(id.clone()).or_default();
            a.ms = a.ms.saturating_add(awake_ms);
            // Latched once the event has committed; until then it is
            // raised again each tick, unless one is already waiting.
            let first = !a.reported
                && (a.ms >= AGENT_ABSENT_MS || (window_open && in_window >= ABSENT_IN_WINDOW_MS));
            let again = a.reported && a.ms >= a.reraise_at_ms;
            if first || again {
                newly.push((id, account, active, a.ms));
            }
        }
        newly.retain(|(id, ..)| !self.latch_pending(&Latch::Absence(id.clone())));
        if newly.is_empty() {
            return;
        }
        // Publish the missing accounts before the tamper events count up, so
        // nobody watching the status sees a tamper event without its cause.
        self.update_session_status();
        for (id, account, active, absent_ms) in newly {
            tracing::warn!(
                %account,
                absent_ms,
                "a session has had no Faro agent connected"
            );
            let user = label(&account).unwrap_or_else(|| "unknown".to_owned());
            // Any report of a session's absence also covers its window.
            self.signal_latched(
                TamperSignal::UnmonitoredUserSession { user },
                label(&account),
                vec![Latch::Absence(id.clone()), Latch::AbsenceWindow(id)],
            )
            .await;
            if active && !self.capturing() {
                self.set_activity(ActivityState::Unmonitored);
            }
        }
    }

    /// The session at the screen, if its agent is connected: `(id,
    /// account)`. With a source that does not list sessions, the connected
    /// agent's.
    fn monitored_session(&self) -> Option<(String, String)> {
        match &self.sessions {
            Some(list) => list
                .iter()
                .find(|s| s.active && s.agent && self.agents.contains_key(&s.id))
                .map(|s| (s.id.clone(), s.account.clone())),
            None => self
                .agents
                .iter()
                .next()
                .map(|(id, account)| (id.clone(), account.clone())),
        }
    }

    /// Capture is legitimately paused: by the member (allies were told),
    /// or because the session is locked or the display asleep (the
    /// scheduler's pause reasons, plus system sleep). Input-idle is not a
    /// pause.
    fn capture_paused(&self) -> bool {
        let s = self.snapshot();
        s.member_paused || s.display_asleep || s.locked
    }

    /// Count awake time the session at the screen has had its agent
    /// connected while the core made no capture attempt (it has no capture
    /// target, or the schedule produced nothing), and raise
    /// `capture_failing` for its account once that passes
    /// [`capture_stall_ms`]. Pauses stop the count without resetting it;
    /// an attempt resets it.
    async fn check_capture_stall(&mut self, awake_ms: u64) {
        let Some((session, account)) = self.monitored_session() else {
            // The login window, or no agent (`unmonitored_user_session`
            // covers that).
            self.stall = Stall::default();
            return;
        };
        if self.stall.session.as_deref() != Some(session.as_str()) {
            self.stall = Stall {
                session: Some(session),
                ..Stall::default()
            };
        }
        if self.capture_in_flight.is_some() || self.capture_paused() {
            return;
        }
        self.stall.ms = self.stall.ms.saturating_add(awake_ms);
        let mean_secs = self.scheduler.mean_secs();
        let mut limit = capture_stall_ms(mean_secs);
        if self.scheduler.is_idle() {
            // Input-idle stretches the interval; the stall limit follows.
            let cfg = self.scheduler.config();
            limit =
                limit.max(cfg.idle_interval_max_ms + u64::from(mean_secs).saturating_mul(2_000));
        }
        if self.stall.ms < limit || self.stall.reported || self.latch_pending(&Latch::Stall) {
            return;
        }
        let missed = self.stall.ms / u64::from(mean_secs.max(1)).saturating_mul(1000);
        let missed = u32::try_from(missed).unwrap_or(u32::MAX).max(1);
        tracing::warn!(
            %account,
            stalled_ms = self.stall.ms,
            has_target = self.capturing(),
            "the session at the screen has its agent connected but nothing is captured from it"
        );
        self.signal_latched(
            TamperSignal::CaptureFailing {
                consecutive_failures: missed,
                one_display: false,
            },
            label(&account),
            vec![Latch::Stall],
        )
        .await;
    }

    /// The session whose [`CaptureHealth`] the current attempt counts
    /// towards: the capture target's.
    fn health_key(&self) -> String {
        self.target
            .as_ref()
            .map_or_else(|| IMPLICIT_SESSION.to_owned(), |t| t.session.clone())
    }

    fn health(&mut self) -> &mut CaptureHealth {
        let key = self.health_key();
        self.capture_health.entry(key).or_default()
    }

    /// Record one capture attempt's outcome in the target's window;
    /// returns the failures in it.
    fn note_capture_outcome(&mut self, failed: bool) -> u32 {
        let h = self.health();
        h.note(failed);
        h.asking = false;
        h.no_way = false;
        if failed {
            h.failures_in_row = h.failures_in_row.saturating_add(1);
        } else {
            h.failures_in_row = 0;
            h.no_way_failures = 0;
        }
        let n = h.outcomes.iter().filter(|f| **f).count();
        self.note_asked_outcome(failed);
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    /// The account whose [`Asked`] the current attempt counts towards.
    fn asked_key(&self) -> String {
        self.target_account().unwrap_or_default()
    }

    /// Give the account its [`ASKING_MAX_MS`] back once enough captures in
    /// a row have worked.
    fn note_asked_outcome(&mut self, failed: bool) {
        let account = self.asked_key();
        let Some(a) = self.asked.get_mut(&account) else {
            return;
        };
        a.worked_in_row = if failed { 0 } else { a.worked_in_row + 1 };
        if a.worked_in_row >= CAPTURE_OUTCOME_WINDOW {
            self.asked.remove(&account);
            if self.seen_permissions.asked_ms.remove(&account).is_some() {
                self.persist_permissions();
            }
        }
    }

    /// `awake_ms` went by. While the desktop asks the member again after a
    /// change it counts towards [`ASKING_MAX_MS`], unless capture is paused:
    /// nobody answers a dialog behind a lock.
    fn count_asking(&mut self, awake_ms: u64) {
        if self.capture_paused() {
            return;
        }
        if !self
            .capture_health
            .get(&self.health_key())
            .is_some_and(|h| h.asking)
        {
            return;
        }
        let account = self.asked_key();
        let a = self.asked.entry(account.clone()).or_default();
        a.ms = a.ms.saturating_add(awake_ms).min(ASKING_MAX_MS);
        let ms = a.ms;
        let saved = self.seen_permissions.asked_ms.get(&account).copied();
        let grown = ms.saturating_sub(saved.unwrap_or(0));
        if grown >= ASKING_SAVE_MS || (ms == ASKING_MAX_MS && grown > 0) {
            self.seen_permissions.asked_ms.insert(account, ms);
            self.persist_permissions();
        }
    }

    /// Whether a capture failed for want of an answer the member still has
    /// time to give.
    fn may_be_asking(&mut self, reason: &str) -> bool {
        if !reason.contains(faro_platform::screen_cast::ASKING_AFTER_CHANGE) {
            return false;
        }
        self.note_asked_outcome(true);
        let used = self.asked.get(&self.asked_key()).map_or(0, |a| a.ms);
        let h = self.health();
        h.asking = used < ASKING_MAX_MS;
        h.no_way = false;
        h.asking
    }

    /// `awake_ms` went by. While the desktop offers no way to share the
    /// screen it counts towards the account's [`NO_WAY_MAX_MS`], unless
    /// capture is paused, when the agent tries nothing either.
    fn count_no_way(&mut self, awake_ms: u64) {
        let health = self.capture_health.get(&self.health_key());
        if self.capture_paused() || !health.is_some_and(|h| h.no_way) {
            return;
        }
        let account = self.target_account().unwrap_or_default();
        let used = self.seen_permissions.no_way_ms.entry(account).or_default();
        let before = *used;
        *used = before.saturating_add(awake_ms).min(NO_WAY_MAX_MS);
        if *used / ASKING_SAVE_MS != before / ASKING_SAVE_MS {
            self.persist_permissions();
        }
    }

    /// The agent reported `session`'s desktop: its captures are waiting for
    /// that no longer, and `account` has its [`NO_WAY_MAX_MS`] again.
    fn no_way_reported(&mut self, session: &str, account: Option<&str>) {
        if let Some(h) = self.capture_health.get_mut(session) {
            h.no_way = false;
        }
        let used = &mut self.seen_permissions.no_way_ms;
        if used.remove(account.unwrap_or_default()).is_some() {
            self.persist_permissions();
        }
    }

    /// Whether a capture failed for what the agent is about to report as
    /// `unsupported_desktop`. Once it has had the time for that, the
    /// failures that were left to it are counted after all.
    fn may_be_unsupported(&mut self, reason: &str) -> bool {
        if !reason.contains(faro_platform::screen_cast::NO_WAY_TO_SHARE) {
            return false;
        }
        let account = self.target_account().unwrap_or_default();
        let used = self.seen_permissions.no_way_ms.get(&account).copied();
        let h = self.health();
        if used.unwrap_or(0) < NO_WAY_MAX_MS {
            h.no_way = true;
            h.asking = false;
            h.no_way_failures = h.no_way_failures.saturating_add(1);
            self.note_asked_outcome(true);
            return true;
        }
        let left = std::mem::take(&mut h.no_way_failures);
        h.failures_in_row = h.failures_in_row.saturating_add(left);
        for _ in 0..left.min(CAPTURE_OUTCOME_WINDOW as u32) {
            h.note(true);
        }
        false
    }

    /// The agent said that `session`'s desktop offers no way to capture it.
    /// Whether allies already know that captures fail there: they are then
    /// not told the same thing twice (docs/LINUX.md §8.3), and hear that it
    /// is over once anything can be captured for the account.
    fn told_as_failing(&mut self, session: String, account: Option<&str>) -> bool {
        let waiting = self.capture_failing_waits(&session);
        let h = self.capture_health.entry(session.clone()).or_default();
        h.unsupported = true;
        if h.told_as_failing {
            return true;
        }
        if !h.alerted && !waiting {
            return false;
        }
        // The report is the condition's from here on, also when it still
        // waits to commit; the session's own record begins anew.
        h.told_as_failing = true;
        h.alerted = false;
        h.reported = false;
        h.outcomes.clear();
        self.cancel_latch(&Latch::CaptureFailing(session));
        self.remember_condition(TOLD_AS_FAILING.0, account);
        tracing::info!("the desktop can't be captured; allies know that captures fail there");
        true
    }

    /// A `capture_failing` of `session`'s waits to commit.
    fn capture_failing_waits(&self, session: &str) -> bool {
        let latch = Latch::CaptureFailing(session.to_owned());
        self.queued.iter().any(|q| match &q.follow {
            Follow::Tamper { latches, .. } => {
                latches.contains(&latch) && !latches.contains(&Latch::ScreenOff)
            }
            _ => false,
        })
    }

    /// Count a failed capture, and raise `capture_failing` (or
    /// `permission_revoked`) once `capture_failure_threshold` of the last
    /// [`CAPTURE_OUTCOME_WINDOW`] attempts failed.
    async fn capture_failed(&mut self, reason: &str) {
        tracing::warn!(%reason, "capture failed");
        // One cause, one signal: allies know why nothing is seen here, or
        // are about to hear it.
        if self.health().unsupported
            || self.may_be_asking(reason)
            || self.may_be_unsupported(reason)
        {
            self.failure_apart(reason);
            return;
        }
        let in_window = self.note_capture_outcome(true);
        let key = self.health_key();
        let (in_row, reported) = {
            let h = self.health();
            (h.failures_in_row, h.reported)
        };
        self.journal.capture_failure();
        let failure = CaptureFailure {
            at_ms: self.clock.wall_ms(),
            reason: faro_ipc::status::short_reason(reason),
        };
        self.status.update(|s| {
            s.capture_failures += 1;
            s.capture.consecutive_failures = in_row;
            s.capture.last_failure = Some(failure);
        });
        if in_window >= self.capture_failure_threshold
            && !reported
            && !self.latch_pending(&Latch::CaptureFailing(key.clone()))
        {
            let account = self.target_account();
            let denied = reason.contains(&denied_reason(self.capture_permission))
                || self.screen_permission == Some(PermissionState::Denied);
            let mut latches = vec![Latch::CaptureFailing(key.clone())];
            let sig = match (denied, self.screen_off_reported) {
                // Allies were already told Screen Recording is off.
                (true, true) => {
                    self.health().reported = true;
                    return;
                }
                // Off without a revocation the service saw: never granted
                // here (a new install, or a reinstall that dropped the
                // grant), or turned off in a way it missed.
                (true, false) => {
                    latches.push(Latch::ScreenOff);
                    self.note_screen_off(account.as_deref());
                    TamperSignal::PermissionRevoked {
                        permission: self.capture_permission.into(),
                        never_granted: !self
                            .seen_permissions
                            .granted_before(account.as_deref().unwrap_or_default()),
                    }
                }
                (false, _) => TamperSignal::CaptureFailing {
                    consecutive_failures: in_row.max(in_window),
                    one_display: false,
                },
            };
            self.signal_latched(sig, account, latches).await;
        }
    }

    /// A capture that saw only a window kept out of captures (Android's
    /// `FLAG_SECURE`). It failed, and counts as a failure on the report
    /// and in the status, but not towards `capture_failing`: the source
    /// reports the window itself (`window_hidden_from_capture`, after its
    /// own debounce, or not at all for the system's own windows), and one
    /// cause gives one signal (§3.7).
    fn capture_hidden(&mut self) {
        tracing::info!("capture hidden by a secure window");
        self.failure_apart(crate::source::HIDDEN_FROM_CAPTURE);
    }

    /// Count a failed capture on the report and in the status, and not
    /// towards `capture_failing`.
    fn failure_apart(&mut self, reason: &str) {
        self.journal.capture_failure();
        let failure = CaptureFailure {
            at_ms: self.clock.wall_ms(),
            reason: faro_ipc::status::short_reason(reason),
        };
        self.status.update(|s| {
            s.capture_failures += 1;
            s.capture.last_failure = Some(failure);
        });
    }

    /// Hand a model or domain list the update task installed to the
    /// detector. Between captures only: never while frames are being
    /// classified, and no frame is involved.
    fn apply_swaps(&mut self) {
        let model = self.swaps.take_model();
        let domains = self.swaps.take_blocklist();
        if model.is_none() && domains.is_none() {
            return;
        }
        if self.detector.is_none() {
            // The detector could not be rebuilt after a panic: start a new
            // one for the update (the domain list in force goes with it).
            match Detector::new(
                &self.detector_config,
                Box::new(NullClassifier::new()),
                self.domains_in_force(),
            ) {
                Ok(d) => self.detector = Some(d),
                Err(e) => {
                    tracing::error!(error = %e, "no detector to take the update; it applies at the next start");
                    return;
                }
            }
        }
        if model.is_some() {
            // A new model starts with a clean record.
            self.model_errors_in_row = 0;
            self.model_failing_reported = false;
            self.cancel_latch(&Latch::ModelFailing);
        }
        let Some(det) = self.detector.as_mut() else {
            return;
        };
        if let Some(m) = model {
            tracing::info!(model = %m.label, "image model switched");
            det.set_classifier(m.value);
            let report = super::status::artifact(&m.label, true);
            self.status.update(|s| {
                s.model = Some(m.label);
                s.detection.model = Some(report);
                s.detection.model_missing = None;
            });
        }
        if let Some(d) = domains {
            tracing::info!(list = %d.label, "domain list switched");
            det.set_domains(Some(d.value));
            let report = super::status::artifact(&d.label, true);
            self.status.update(|s| {
                s.blocklist = Some(d.label);
                s.detection.domains = Some(report);
                s.detection.domains_missing = None;
            });
        }
    }

    /// The domain list in force (the one the block screen decides with),
    /// for a detector built after start.
    fn domains_in_force(&self) -> Option<faro_detect::DomainCategorizer> {
        self.swaps.bundle().get().map(|d| (*d).clone())
    }

    /// The detector panicked on a frame; the frames went with it
    /// (zeroized), and so did the model. Keep capturing with a detector
    /// that rates from context, with the same thresholds and the domain
    /// list in force, and say so: the status shows no model, and allies get
    /// an urgent `integrity_failure`. A model from the update channel, or a
    /// restart, brings the image model back.
    async fn detector_panicked(&mut self) {
        tracing::error!(
            "the detector panicked; rating from context signals only until the service restarts"
        );
        let classifier: Box<dyn Classifier> = Box::new(NullClassifier::new());
        let label = format!("{} {}", classifier.info().name, classifier.info().version);
        match Detector::new(&self.detector_config, classifier, self.domains_in_force()) {
            Ok(d) => self.detector = Some(d),
            // Not expected: the same configuration built the first one.
            // Every capture then fails, which is reported too.
            Err(e) => tracing::error!(error = %e, "cannot rebuild the detector"),
        }
        self.model_errors_in_row = 0;
        self.model_failing_reported = false;
        self.cancel_latch(&Latch::ModelFailing);
        self.status.update(|s| {
            s.model = Some(label);
            s.detection.model = None;
            s.detection.model_missing = Some(format!(
                "{MODEL_PANICKED}; rating from context signals only until the service restarts"
            ));
        });
        self.signal(TamperSignal::IntegrityFailure {
            component: MODEL_PANICKED.into(),
        })
        .await;
    }

    /// Count frames the image model failed on (they were rated from
    /// context, [`DetectionOutcome::model_error`]), and raise
    /// `integrity_failure` (`image model (failing)`) once
    /// `capture_failure_threshold` are in a row. A frame the model rates
    /// again re-arms it. Reused results say nothing about the model.
    async fn note_model_health(&mut self, outcomes: &[DetectionOutcome]) {
        if outcomes.iter().all(|o| o.reused) {
            return;
        }
        let error = outcomes
            .iter()
            .filter(|o| !o.reused)
            .find_map(|o| o.model_error.clone());
        let Some(error) = error else {
            if self.model_errors_in_row > 0 {
                tracing::info!(
                    after = self.model_errors_in_row,
                    "the image model rates frames again"
                );
            }
            self.model_errors_in_row = 0;
            self.cancel_latch(&Latch::ModelFailing);
            if std::mem::take(&mut self.model_failing_reported) {
                self.status.update(|s| {
                    if s.detection
                        .model_missing
                        .as_deref()
                        .is_some_and(|m| m.starts_with(MODEL_FAILING))
                    {
                        s.detection.model_missing = None;
                    }
                });
            }
            return;
        };
        self.model_errors_in_row = self.model_errors_in_row.saturating_add(1);
        tracing::warn!(%error, in_row = self.model_errors_in_row, "the image model failed; rated from context only");
        if self.model_errors_in_row < self.capture_failure_threshold
            || self.model_failing_reported
            || self.latch_pending(&Latch::ModelFailing)
        {
            return;
        }
        let why = faro_ipc::status::short_reason(&format!("{MODEL_FAILING}: {error}"));
        self.status
            .update(|s| s.detection.model_missing = Some(why));
        self.signal_latched(
            TamperSignal::IntegrityFailure {
                component: MODEL_FAILING.into(),
            },
            None,
            vec![Latch::ModelFailing],
        )
        .await;
    }

    async fn on_frames(&mut self, frames: Vec<Frame>) {
        self.apply_swaps();
        let now = self.clock.mono_ms();
        let (info, continuation) = match self.capture_in_flight.take() {
            Some((_, info)) => {
                self.last_answered = Some((now, info));
                (info, false)
            }
            None => match self.last_answered {
                Some((t, info)) if now.saturating_sub(t) <= CAPTURE_CONTINUATION_MS => (info, true),
                _ => {
                    // Only answers to our own requests are classified.
                    drop(frames);
                    tracing::warn!("frames without an outstanding capture request; dropped");
                    return;
                }
            },
        };
        let origin = Origin {
            account: self.target_account(),
            context: self.context.clone(),
            peer: false,
        };
        self.classify_frames(frames, info, continuation, origin)
            .await;
    }

    /// Frames of a session in use that is not the capture target
    /// ([`SourceEvent::SessionFrames`]): rated with that session's own
    /// foreground and flagged with its account. The source asked for them
    /// together with the target's capture, so they take that capture's
    /// burst flag. They don't feed the schedule, which follows the target,
    /// and no failure of theirs counts (see the event).
    async fn on_session_frames(
        &mut self,
        account: &str,
        frames: Vec<Frame>,
        context: ContextSignals,
    ) {
        self.apply_swaps();
        let info = self
            .capture_in_flight
            .map(|(_, info)| info)
            .or(self.last_answered.map(|(_, info)| info))
            .unwrap_or(CaptureInfo {
                cause: CaptureCause::Scheduled,
                burst: false,
            });
        let origin = Origin {
            account: label(account),
            context,
            peer: true,
        };
        self.classify_frames(frames, info, false, origin).await;
    }

    /// Rate `frames` (one capture's, or a continuation of it) shown by
    /// `origin`, journal the capture and flag what is found.
    async fn classify_frames(
        &mut self,
        frames: Vec<Frame>,
        info: CaptureInfo,
        continuation: bool,
        origin: Origin,
    ) {
        let Some(mut det) = self.detector.take() else {
            // Only after a panic whose detector could not be rebuilt.
            drop(frames);
            if !continuation && !origin.peer {
                self.capture_failed("no detector").await;
            }
            return;
        };
        // A result must not carry over from one account's screen to
        // another's.
        if origin.account != self.detector_account {
            det.clear_cache();
            self.detector_account = origin.account.clone();
        }
        let signals = origin.context.clone();
        // Classification is CPU-bound (and ONNX later): off the async
        // threads. Each frame is moved into `process`, which zeroizes it.
        let joined = tokio::task::spawn_blocking(move || {
            let mut outcomes: Vec<DetectionOutcome> = Vec::new();
            let mut errors = Vec::new();
            for f in frames {
                match det.process(f, &signals) {
                    Ok(o) => outcomes.push(o),
                    Err(e) => errors.push(e.to_string()),
                }
            }
            (det, outcomes, errors)
        })
        .await;
        let (outcomes, errors) = match joined {
            Ok((det, o, e)) => {
                self.detector = Some(det);
                (o, e)
            }
            Err(_) => {
                self.detector_panicked().await;
                (Vec::new(), vec!["detector panicked".to_owned()])
            }
        };
        for e in &errors {
            tracing::warn!(error = %e, "frame classification failed");
        }
        self.note_model_health(&outcomes).await;
        let borderline = outcomes.iter().any(|o| o.borderline);
        let Some(best) = outcomes.into_iter().max_by_key(|o| o.rating) else {
            if !continuation && !origin.peer {
                self.capture_failed("no frame could be classified").await;
            }
            return;
        };
        if !continuation && !origin.peer {
            let h = self.health();
            h.unsupported = false;
            h.told_as_failing = false;
            let account = self.target_account();
            self.condition_over(UNSUPPORTED_DESKTOP, account.as_deref())
                .await;
            if self.screen_permission == Some(PermissionState::NotRequired) {
                self.capture_permission_back(account.clone()).await;
                // Nor is a share needed that was lost in another session.
                self.condition_over("wayland_token_lost", account.as_deref())
                    .await;
            }
            let in_window = self.note_capture_outcome(false);
            // Re-armed once the window no longer holds enough failures.
            if in_window < self.capture_failure_threshold {
                let key = self.health_key();
                // A `capture_failing` still waiting to commit goes out all
                // the same, so it is followed by "back on" too.
                let waiting = self.capture_failing_waits(&key);
                let h = self.health();
                h.reported = false;
                let alerted = std::mem::take(&mut h.alerted) || waiting;
                self.cancel_latch(&Latch::CaptureFailing(key));
                if alerted {
                    // One "back on" for both, if another session of the
                    // account's was told of too.
                    self.forget_condition(TOLD_AS_FAILING.0, account.as_deref());
                    self.restored(
                        &TamperSignal::CaptureFailing {
                            consecutive_failures: 0,
                            one_display: false,
                        },
                        account,
                    )
                    .await;
                }
            }
            // Not while this session has a report of its own open.
            let key = self.health_key();
            if !self.health().alerted && !self.capture_failing_waits(&key) {
                let account = self.target_account();
                self.condition_over(TOLD_AS_FAILING.0, account.as_deref())
                    .await;
            }
        }
        let mono = self.clock.mono_ms();
        let wall = self.clock.wall_ms();
        if !origin.peer {
            self.scheduler.on_result(mono, best.rating, borderline);
        }
        // A continuation batch is more displays of a capture already
        // counted; it can still raise a flag for what those displays show.
        if !continuation {
            self.journal.capture(wall, best.rating);
            if let Some(app) = &origin.context.app {
                self.journal.app(app);
            }
            if let Some(host) = origin.context.browser.as_ref().and_then(url_host) {
                self.journal.domain(&host);
            }
            let peer = origin.peer;
            self.status.update(|s| {
                s.captures += 1;
                if !peer {
                    s.capture.last_success_ms = Some(wall);
                    s.capture.consecutive_failures = 0;
                }
            });
        }
        if best.rating >= Rating::Medium {
            let flag = FlagBody {
                rating: best.rating,
                reasons: best.reasons,
                app: origin.context.app.clone(),
                window_title: origin.context.window_title.clone(),
                browser: origin.context.browser.clone(),
                thumbnail: best.thumbnail,
                burst: info.burst,
                account: origin.account,
            };
            // Kept for a retry if the commit fails.
            self.emit_queued(EventBody::Flag(flag.clone()), Follow::Flag(flag))
                .await;
        }
    }

    // ---- inputs -------------------------------------------------------

    pub async fn on_source(&mut self, ev: SourceEvent) {
        let mono = self.clock.mono_ms();
        match ev {
            SourceEvent::AgentConnected {
                session,
                account,
                agent_version,
            } => {
                tracing::info!(?agent_version, ?account, "agent connected");
                self.agents.insert(session.clone(), account);
                self.agent_versions.insert(session.clone(), agent_version);
                self.absence.remove(&session);
                self.cancel_latch(&Latch::Absence(session.clone()));
                self.update_session_status();
                if let Some(r) = self.supervisor.on_connect(mono, &session) {
                    self.journal.agent_restart();
                    if let Some((seq, _)) = self
                        .emit(EventBody::AgentRestarted {
                            count_last_hour: r.count_last_hour,
                        })
                        .await
                    {
                        self.journal.seq(seq);
                    }
                }
                self.login_notice(&session).await;
            }
            SourceEvent::AgentDisconnected {
                session,
                account,
                reason,
                expected,
            } => {
                tracing::info!(%reason, %account, expected, "agent disconnected");
                self.agents.remove(&session);
                self.agent_versions.remove(&session);
                if self.target.as_ref().is_some_and(|t| t.session == session) {
                    self.set_target(None);
                    self.set_activity(if expected || !self.someone_active() {
                        ActivityState::Off
                    } else {
                        ActivityState::Unmonitored
                    });
                }
                if let Some(sig) = self.supervisor.on_disconnect(mono, &session, expected) {
                    if !self.latch_pending(&Latch::AgentKilled) {
                        self.signal_latched(sig, label(&account), vec![Latch::AgentKilled])
                            .await;
                    }
                }
                self.update_session_status();
                self.publish_state();
            }
            SourceEvent::Sessions(list) => {
                if let Some(old) = &self.sessions {
                    for ended in old.iter().filter(|o| !list.iter().any(|n| n.id == o.id)) {
                        tracing::info!(account = %ended.account, "session ended");
                        self.supervisor.forget(&ended.id);
                        self.noticed.remove(&ended.id);
                    }
                }
                self.other_lock_claims
                    .retain(|id, _| list.iter().any(|s| s.id == *id));
                self.sessions = Some(list);
                let target = self.health_key();
                let (listed, agents) = (&self.sessions, &self.agents);
                self.capture_health.retain(|id, _| {
                    *id == target
                        || agents.contains_key(id)
                        || listed.iter().flatten().any(|s| &s.id == id)
                });
                if !self.capturing() && !self.someone_active() {
                    // Nobody to monitor (the login window).
                    self.set_activity(ActivityState::Off);
                } else if self.capturing() {
                    // The kind of a session can be known, or change, later
                    // than that it is there.
                    self.set_activity(self.activity);
                }
                self.update_session_status();
            }
            SourceEvent::CaptureTarget(t) => self.set_target(t),
            SourceEvent::Frames(frames) => self.on_frames(frames).await,
            SourceEvent::SessionFrames {
                account,
                frames,
                context,
                ..
            } => self.on_session_frames(&account, frames, context).await,
            SourceEvent::CaptureFailed { reason } => {
                self.capture_in_flight = None;
                self.capture_failed(&reason).await;
            }
            SourceEvent::CaptureHidden => {
                self.capture_in_flight = None;
                self.capture_hidden();
            }
            SourceEvent::Foreground { app, title } => {
                let changed =
                    self.context.app.as_ref().map(|a| &a.id) != app.as_ref().map(|a| &a.id);
                self.context.app = app;
                self.context.window_title = title;
                if changed {
                    // The tab belonged to the previous app. The agent sends
                    // the new app's tab, if any, right after.
                    self.context.browser = None;
                }
                if changed && self.capturing() {
                    self.scheduler
                        .on_trigger(mono, Trigger::ForegroundAppChanged);
                }
            }
            SourceEvent::Browser(b) => {
                let changed = b.url.is_some()
                    && self.context.browser.as_ref().and_then(|c| c.url.as_ref()) != b.url.as_ref();
                self.context.browser = browser_context(b);
                if changed && self.capturing() {
                    self.scheduler.on_trigger(mono, Trigger::NewUrl);
                }
            }
            SourceEvent::Session {
                idle_secs,
                locked,
                display_asleep,
            } => {
                self.session.idle_secs = idle_secs;
                self.session.display_asleep = display_asleep;
                let threshold = self.scheduler.config().idle_threshold_secs;
                self.lock_claim.report(locked, idle_secs, threshold);
                self.apply_lock_claim();
                self.publish_state();
            }
            SourceEvent::SessionChanged(c) => {
                match c {
                    SessionChange::Locked => {
                        self.lock_claim.changed(true);
                        self.apply_lock_claim();
                    }
                    SessionChange::Unlocked => {
                        self.lock_claim.changed(false);
                        self.session.idle_secs = 0;
                        self.apply_lock_claim();
                    }
                    SessionChange::DisplaySleep => self.session.display_asleep = true,
                    SessionChange::DisplayWake => self.session.display_asleep = false,
                    SessionChange::SystemSleep => {
                        if self.asleep_awake_ms > SLEEP_CLAIM_MAX_AWAKE_MS {
                            tracing::warn!(
                                "the agent reported system sleep again without the machine sleeping; ignored"
                            );
                        } else {
                            self.sleeping = true;
                            self.set_activity(ActivityState::Asleep);
                        }
                    }
                    SessionChange::SystemWake => {
                        self.sleeping = false;
                        if !SystemClock::COUNTS_SLEEP {
                            self.guard.reset();
                        }
                    }
                }
                self.publish_state();
            }
            SourceEvent::Permission {
                screen,
                accessibility,
            } => {
                let account = self.target_account();
                let key = account.clone().unwrap_or_default();
                let was = self.screen_permission.replace(screen);
                let granted = screen == PermissionState::Granted;
                let revoked = is_revocation(
                    self.capture_permission,
                    was,
                    screen,
                    self.seen_permissions.granted_before(&key),
                    self.screen_off_reported,
                );
                if revoked {
                    self.note_screen_off(account.as_deref());
                    self.signal_latched(
                        TamperSignal::PermissionRevoked {
                            permission: self.capture_permission.into(),
                            never_granted: false,
                        },
                        account.clone(),
                        vec![Latch::ScreenOff],
                    )
                    .await;
                }
                // `NotRequired` only says that nobody has to be asked. That
                // captures are back is known when one works
                // (`classify_frames`): KDE says it before KWin has given a
                // single picture, and may yet refuse them all.
                if granted {
                    self.capture_permission_back(account.clone()).await;
                }
                if granted && self.seen_permissions.screen_granted_accounts.insert(key) {
                    if let Err(e) = self
                        .state_dir
                        .write_json(PERMISSIONS_FILE, &self.seen_permissions)
                    {
                        tracing::error!(error = %e, "cannot persist the permission state");
                    }
                }
                let reported = PermissionsReport {
                    account: account.clone(),
                    screen_recording: Some(screen.into()),
                    accessibility,
                };
                self.status.update(|s| s.permissions = reported);
                if let Some(now) = accessibility {
                    let was = self.accessibility.replace(now);
                    // On Linux the agent switches it on when it starts. One
                    // that says "off" first couldn't, or is a new agent (or
                    // this a new service) after it was switched off: said
                    // unless allies know. Elsewhere the member may never have
                    // given the permission, which is no event.
                    let could_not = cfg!(target_os = "linux")
                        && was.is_none()
                        && (self.seen_permissions.conditions)
                            .get(account.as_deref().unwrap_or_default())
                            .and_then(|c| c.get("accessibility"))
                            != Some(&false);
                    if !now && (was == Some(true) || could_not) {
                        self.signal_for(permission_off("accessibility"), account)
                            .await;
                    } else if now {
                        self.condition_over("accessibility", account.as_deref())
                            .await;
                    }
                }
            }
            SourceEvent::Tamper {
                signal,
                account,
                session,
            } => {
                let account = account.as_deref().and_then(label);
                if matches!(signal, TamperSignal::UnsupportedDesktop { .. }) {
                    let session = session.unwrap_or_else(|| self.health_key());
                    self.no_way_reported(&session, account.as_deref());
                    if self.told_as_failing(session, account.as_deref()) {
                        return;
                    }
                }
                self.signal_for(signal, account).await
            }
            SourceEvent::Restored { signal, account } => {
                let account = account.as_deref().and_then(label);
                match agent_condition(&signal) {
                    Some(c) => self.condition_over(c, account.as_deref()).await,
                    None => self.restored(&signal, account).await,
                }
            }
        }
    }

    /// The capture side ended (its task returned or panicked), which it
    /// never does while the service runs: nothing is captured from now on.
    /// Every agent counts as gone unexpectedly, every session as without
    /// one, and allies get an urgent `integrity_failure`. The runtime then
    /// stops with an error, so that launchd or the Service Control Manager
    /// starts the service again (ARCHITECTURE.md goal 6: monitoring never
    /// stops silently).
    pub async fn source_gone(&mut self) {
        let agents: Vec<(String, String)> = std::mem::take(&mut self.agents).into_iter().collect();
        for (session, account) in agents {
            self.agents.insert(session.clone(), account.clone());
            self.on_source(SourceEvent::AgentDisconnected {
                session,
                account,
                reason: "capture driver stopped".into(),
                expected: false,
            })
            .await;
        }
        if let Some(list) = self.sessions.as_mut() {
            for s in list.iter_mut() {
                s.agent = false;
            }
        }
        self.set_target(None);
        self.update_session_status();
        self.signal(TamperSignal::IntegrityFailure {
            component: CAPTURE_DRIVER_STOPPED.into(),
        })
        .await;
    }

    /// Start or end a member pause; whether the request took effect.
    ///
    /// A pause starts only once its `paused` event is committed (allies
    /// are told before anything stops), always ends (at most
    /// [`MAX_PAUSE`] later; a request without a duration gets that), and
    /// is kept in memory only, so a restart ends it: towards monitoring.
    /// Ending one never waits for the `resumed` event, which is retried
    /// like a tamper event if it can't be committed.
    async fn set_pause(&mut self, req: Option<PauseRequest>) -> bool {
        let done = match (req, self.member_pause.is_some()) {
            (Some(r), _) => {
                let d = r.duration.unwrap_or(MAX_PAUSE).min(MAX_PAUSE);
                let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
                let until_mono = self.clock.mono_ms().saturating_add(ms);
                let until_ms = self
                    .clock
                    .wall_ms()
                    .saturating_add(i64::try_from(ms).unwrap_or(i64::MAX));
                let body = EventBody::Paused {
                    reason: r.reason,
                    until_ms: Some(until_ms),
                };
                match self.emit(body).await {
                    Some((seq, _)) => {
                        self.journal.seq(seq);
                        self.member_pause = Some(MemberPause {
                            until_mono: Some(until_mono),
                            until_ms: Some(until_ms),
                        });
                        true
                    }
                    None => {
                        tracing::warn!("the paused event can't be committed; not pausing");
                        false
                    }
                }
            }
            (None, true) => {
                self.member_pause = None;
                self.emit_queued(EventBody::Resumed, Follow::Seq).await;
                true
            }
            (None, false) => true,
        };
        self.publish_state();
        done
    }

    pub async fn on_control(&mut self, c: Control) {
        match c {
            Control::SetPause(r, reply) => {
                let ok = self.set_pause(r).await;
                let _ = reply.send(ok);
            }
            Control::UpdateSettings(new, reply) => {
                let old = self.settings.clone();
                let ok = self.announce_settings(&old, &new, false, false).await;
                if ok {
                    if let Err(e) = self.scheduler.set_mean(new.capture_mean_secs()) {
                        tracing::error!(error = %e, "scheduler refused the new capture mean");
                    }
                    self.journal.set_options(new.report_options());
                    self.settings = new;
                }
                let _ = reply.send(ok);
            }
            Control::CloseReport(reply) => {
                let ok = self.close_report_now().await;
                let _ = reply.send(ok);
            }
            Control::ServerTime {
                local_wall_ms,
                server_time_ms,
            } => {
                if let Some(sig) = self.guard.check_server_wall(local_wall_ms, server_time_ms) {
                    self.signal(sig).await;
                }
            }
            Control::ReportZone(name) => self.set_report_zone(&name),
            Control::Tamper(sig) => self.signal(sig).await,
            Control::AccountTamper(sig, account) => self.signal_for(sig, Some(account)).await,
            Control::TamperRefused(seqs) => self.rewrite_refused_tamper(&seqs).await,
            Control::Restored(sig) => self.restored(&sig, None).await,
            Control::BlockEvents(events, done) => {
                let committed = self.block_events(events).await;
                let _ = done.send(committed);
            }
            Control::DnsEvents(bodies, done) => {
                let n = self.dns_events(bodies).await;
                let _ = done.send(n);
            }
            Control::Summary(body) => self.block_screen_summary(body).await,
            Control::ClockChanged => {
                if let Some(sig) = self.guard.observe_clock(&*self.clock) {
                    self.signal(sig).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_boot_names_the_system() {
        let name = os_name();
        assert!(name.contains(std::env::consts::ARCH), "{name}");
        // Every Linux distribution this is tested on calls itself something.
        assert!(!name.starts_with("linux "), "{name}");
    }

    /// The file of a build from before [`TOLD_AS_FAILING`] and
    /// [`SeenPermissions::no_way_ms`] is read as it is, and that build reads
    /// one with them: the first is another name among the conditions, which
    /// are looked up by name, and the second a field it doesn't know.
    #[test]
    fn what_is_kept_of_a_desktop_without_a_way_changes_no_file_format() {
        let old = r#"{"screen_granted":false,"screen_granted_accounts":["alex"],
            "asked_ms":{"alex":15000},
            "conditions":{"alex":{"unsupported_desktop":false}}}"#;
        let mut seen: SeenPermissions = serde_json::from_str(old).unwrap();
        assert!(seen.no_way_ms.is_empty());
        let untouched = serde_json::to_string(&seen).unwrap();
        assert!(!untouched.contains("no_way_ms"), "{untouched}");
        let of_alex = seen.conditions.get_mut("alex").unwrap();
        assert_eq!(of_alex.get(UNSUPPORTED_DESKTOP), Some(&false));
        of_alex.insert(TOLD_AS_FAILING.0.to_owned(), false);
        seen.no_way_ms.insert("alex".to_owned(), 45_000);

        // As that build declares it.
        #[derive(Deserialize)]
        struct Before {
            #[serde(default)]
            screen_granted: bool,
            #[serde(default)]
            screen_granted_accounts: BTreeSet<String>,
            #[serde(default)]
            screen_off_accounts: BTreeSet<String>,
            #[serde(default)]
            asked_ms: BTreeMap<String, u64>,
            #[serde(default)]
            conditions: BTreeMap<String, BTreeMap<String, bool>>,
        }
        let new = serde_json::to_string(&seen).unwrap();
        let read: Before = serde_json::from_str(&new).unwrap();
        assert!(!read.screen_granted && read.screen_off_accounts.is_empty());
        assert!(read.screen_granted_accounts.contains("alex"));
        assert_eq!(read.asked_ms["alex"], 15_000);
        assert_eq!(read.conditions["alex"].len(), 2);
        assert_eq!(serde_json::from_str::<SeenPermissions>(&new).unwrap(), seen);
        // Never begun or ended by what an agent says.
        assert_eq!(agent_condition(&TOLD_AS_FAILING.1()), None);
    }

    #[test]
    fn which_permission_changes_are_revocations() {
        use PermissionState::{Denied, Granted, NotDetermined, NotRequired};
        let cast = crate::screen_cast::PERMISSION;
        // (permission, was, now, granted before, reported) → revoked
        for (permission, was, now, before, reported, want) in [
            // The screen share: only a refusal.
            (cast, None, NotDetermined, true, false, false),
            (cast, Some(NotDetermined), Granted, true, false, false),
            (cast, Some(Granted), NotDetermined, true, false, false),
            (cast, None, Denied, true, false, true),
            (cast, Some(NotDetermined), Denied, true, false, true),
            (cast, Some(NotRequired), Denied, true, false, true),
            (cast, Some(Granted), Denied, true, false, true),
            // Never granted: left to the failing captures.
            (cast, Some(NotDetermined), Denied, false, false, false),
            // Asked again and declined again: said once.
            (cast, Some(NotDetermined), Denied, true, true, false),
            (cast, Some(Denied), Denied, true, false, false),
            (cast, None, NotRequired, true, false, false),
            (cast, Some(Granted), NotRequired, true, false, false),
            // macOS: anything but granted.
            (SCREEN_RECORDING, None, Denied, true, false, true),
            (SCREEN_RECORDING, None, NotDetermined, true, false, true),
            (SCREEN_RECORDING, None, NotDetermined, false, false, false),
            (
                SCREEN_RECORDING,
                Some(Granted),
                NotDetermined,
                true,
                false,
                true,
            ),
            (
                SCREEN_RECORDING,
                Some(NotDetermined),
                Denied,
                true,
                false,
                false,
            ),
            // Windows, whatever an unreadable state file made us assume.
            (SCREEN_RECORDING, None, NotRequired, true, false, false),
        ] {
            assert_eq!(
                is_revocation(permission, was, now, before, reported),
                want,
                "{permission}: {was:?} to {now:?}, before {before}, reported {reported}"
            );
        }
    }

    #[test]
    fn empty_browser_context_clears() {
        assert_eq!(browser_context(BrowserContext::default()), None);
        let private = BrowserContext {
            incognito: true,
            ..BrowserContext::default()
        };
        assert_eq!(browser_context(private.clone()), Some(private));
    }

    #[test]
    fn a_stall_outlasts_every_interval_and_a_lost_answer() {
        assert_eq!(capture_stall_ms(60), 300_000);
        assert_eq!(capture_stall_ms(300), 1_500_000);
        for mean in faro_core::scheduler::MEAN_MIN_SECS..=faro_core::scheduler::MEAN_MAX_SECS {
            let (_, longest) = interval_bounds_ms(mean);
            let stall = capture_stall_ms(mean);
            assert!(stall > longest && stall > CAPTURE_TIMEOUT_MS, "{mean}");
        }
    }

    #[test]
    fn reduced_urls_keep_their_host() {
        let b = BrowserContext {
            url: Some("https://example.test/".into()),
            ..BrowserContext::default()
        };
        assert_eq!(url_host(&b).as_deref(), Some("example.test"));
    }
}
