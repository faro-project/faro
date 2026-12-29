//! [`FaroAndroid`]: enrollment, approval, and faro-service's runtime
//! embedded in the app process.

use crate::dnsfilter::{DnsFilter, HostSlot};
use crate::error::{enroll_err, service_err, state_err};
use crate::platform::{
    map_tamper, mono_clock, KotlinBootClock, KotlinSecretWrap, MonoClock, Shared, ACCESSIBILITY,
};
use crate::status::{android_status, clock_warning, Seen};
use crate::types::{
    AndroidPlatform, AndroidStatus, AndroidTamper, ApprovalState, BlockFilter, BlockScreenPicture,
    BlockScreenWords, EnrollPreview, EnrolledDevice, FaroAndroidError, FilterListener,
    LeaveOutcome, ProblemReport, ReachOutResult, ReportFacts, SessionEvent,
};
use faro_client::reach_out::{web_reach_out_url, ReachOutOutcome};
use faro_core::clock::{Clock, SystemClock};
use faro_core::Outbox;
use faro_detect::Classifier;
use faro_ipc::MemberStatus;
use faro_platform::report;
use faro_proto::api::Platform;
use faro_proto::body::{GoodbyeReason, TamperSignal};
use faro_proto::screen::ArtSet;
use faro_proto::SignPublicKey;
use faro_service::client::{device_clock_skew, ClientOptions, InstanceClient};
use faro_service::enroll::{self, EndorsementPoll, EnrollError, EnrollParams, InstanceInfo};
use faro_service::link::{parse_enroll_link, parse_instance_url, EnrollCode, EnrollLink};
use faro_service::runtime::dns::dns_event_bodies;
use faro_service::state::{self, StateDir, StateError, StateLock, ENDORSEMENT_FILE, LOCK_FILE};
use faro_service::{
    say_goodbye, BlockWords, Config, EffectiveFilter, GoodbyeError, GoodbyeOptions, GoodbyeOutcome,
    InProcessFrameSource, Phase, Service, ServiceError, ServiceHandle, ServiceSignals,
    ServiceStatus,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The oldest instance that knows the `android` platform. `faro-server`
/// learned it in the first release that has this crate, `0.1.0-beta.1`
/// (pre-releases sort below it, so `0.1.0-alpha.*` and anything older is
/// refused). Instances report their version in `/.well-known/faro`
/// (`server_version`); one that isn't a semantic version is refused too.
/// **Raise this** if Android ships in a later release than the server
/// change that added the platform.
pub const MIN_SERVER_VERSION: &str = "0.1.0-beta.1";

/// Where the packaged image model's manifest is, under the data directory
/// the app passes in (not the core's own state directory, `<data_dir>/faro`):
/// `models/opennsfw/manifest.json`, next to the `opennsfw-int8.onnx` it
/// names. The app copies both there from its assets before it creates
/// [`FaroAndroid`] (`PackagedAssets` in the Kotlin app).
pub const MODEL_MANIFEST: &str = "models/opennsfw/manifest.json";

/// Where the packaged domain list's manifest is, under the data directory:
/// `domains/domains.manifest.json`, next to the `domains.bin` it names. The
/// app copies both there from its assets (`PackagedAssets` in the Kotlin
/// app), as it does the model.
pub const DOMAINS_MANIFEST: &str = "domains/domains.manifest.json";

/// Left in the state directory once the enrollment was cleared because
/// the instance retired this phone (its member removed or refused it, or
/// the account was deleted) or the member left Faro: the status says
/// which, and the phone can be enrolled again. The next enrollment removes
/// it.
pub const RETIRED_FILE: &str = "retired.json";

/// What [`RETIRED_FILE`] holds.
#[derive(serde::Serialize, serde::Deserialize)]
struct RetiredMark {
    /// When the enrollment was cleared (Unix ms).
    cleared_at_ms: i64,
    /// The member left on purpose ([`FaroAndroid::leave`]), rather than
    /// the instance retiring the phone.
    #[serde(default)]
    left: bool,
    /// The Keystore key that wrapped the phone's keys was gone
    /// ([`forget_lost_keys`]).
    #[serde(default)]
    keys_lost: bool,
}

/// How long [`FaroAndroid::leave`] waits for the instance to acknowledge
/// the goodbye.
const GOODBYE_DELIVER: Duration = Duration::from_secs(20);
/// How long it waits for the runtime to let go of the state, and clearing an
/// enrollment for the last SQLite call of the runtime that used it.
const GOODBYE_LOCK_WAIT: Duration = Duration::from_secs(10);

/// A `dev` build's lowered detection thresholds, under the data directory:
/// a `[dev_thresholds]` section as in a desktop service.toml. Read only by a
/// build with the `dev` feature (faro_service::thresholds).
#[cfg(feature = "dev")]
pub const DEV_THRESHOLDS_FILE: &str = "dev-thresholds.toml";

/// The session the in-process source reports (the status menu's view is
/// scoped to it).
const SESSION: &str = "android";
/// How often the platform's state (foreground, session, permission,
/// tamper) is polled.
const POLL_EVERY: Duration = Duration::from_secs(2);
/// [`FaroAndroid::start`] waits this long for the service to come up when
/// an earlier one is still stopping, before returning and finishing the
/// start in the background.
const START_WAIT: Duration = Duration::from_millis(500);
/// [`FaroAndroid::report_tamper_now`]'s budget.
const TAMPER_BUDGET: Duration = Duration::from_secs(5);
/// Of which waiting for the event to be recorded.
const TAMPER_RECORD_WAIT: Duration = Duration::from_millis(1500);

/// Whether an instance that reports `server_version` knows Android.
pub fn server_supports_android(server_version: &str) -> bool {
    let min = semver::Version::parse(MIN_SERVER_VERSION).expect("valid constant");
    semver::Version::parse(server_version.trim()).is_ok_and(|v| v >= min)
}

fn check_instance(info: &InstanceInfo) -> Result<(), FaroAndroidError> {
    if server_supports_android(&info.well_known.server_version) {
        Ok(())
    } else {
        Err(FaroAndroidError::Instance(format!(
            "{} runs Faro {}, which is too old for Android phones (it needs {MIN_SERVER_VERSION} \
             or later). Ask its operator to update it.",
            info.name,
            info.well_known
                .server_version
                .chars()
                .take(40)
                .collect::<String>()
        )))
    }
}

/// Builds a fresh classifier for each start (tests).
pub type ClassifierFactory = Arc<dyn Fn() -> Box<dyn Classifier> + Send + Sync>;
/// Adjusts the service configuration (tests).
pub type Configure = Arc<dyn Fn(&mut Config) + Send + Sync>;

/// How [`FaroAndroid`] is set up. Kotlin always gets the defaults
/// ([`FaroAndroid::new`]); tests change them ([`FaroAndroid::with_options`]).
#[derive(Clone)]
pub struct AndroidOptions {
    pub client: ClientOptions,
    /// How often the platform is polled.
    pub poll_every: Duration,
    /// The service's tick.
    pub tick: Duration,
    /// Instead of the packaged model.
    pub classifier: Option<ClassifierFactory>,
    /// The app was built with the image model in its assets. Then the model
    /// at [`MODEL_MANIFEST`] must be there and work: missing, changed or
    /// unloadable is an urgent `integrity_failure`, and a build without
    /// ONNX Runtime counts as unloadable. Not set (a development build with
    /// no model), the core rates from context signals and raises nothing.
    pub model_packaged: bool,
    /// The app was built with the domain list in its assets. Then the list
    /// at [`DOMAINS_MANIFEST`] must be there and load: missing or unloadable
    /// is an urgent `integrity_failure` (`domain list (missing)` or
    /// `(changed)`), as for a desktop package. Not set (a development
    /// build), the core rates without it and raises nothing.
    pub domains_packaged: bool,
    pub configure: Option<Configure>,
    /// For the secure-window debounce.
    pub mono: MonoClock,
    pub clock: Arc<dyn Clock>,
}

impl Default for AndroidOptions {
    fn default() -> Self {
        AndroidOptions {
            client: ClientOptions {
                product: "faro-android",
                ..ClientOptions::default()
            },
            poll_every: POLL_EVERY,
            tick: Duration::from_secs(1),
            classifier: None,
            model_packaged: false,
            domains_packaged: false,
            configure: None,
            mono: mono_clock(),
            clock: Arc::new(SystemClock::new()),
        }
    }
}

/// What the member confirmed in [`FaroAndroid::preview_enrollment`].
struct Pin {
    instance: url::Url,
    identity: SignPublicKey,
}

#[derive(Default)]
struct Run {
    /// The member wants it running (the last call was `start`).
    want: bool,
    /// A start waits for an earlier runtime to finish stopping.
    starting: bool,
    handle: Option<ServiceHandle>,
    signals: Option<ServiceSignals>,
    started_ms: i64,
    /// The shutdown of the previous runtime.
    stopping: Option<tokio::task::JoinHandle<()>>,
    /// Why the last start failed.
    error: Option<String>,
}

struct Inner {
    /// The directory the app passed in; the app writes the model under it.
    data_dir: PathBuf,
    dir: StateDir,
    shared: Arc<Shared>,
    opts: AndroidOptions,
    rt: Option<tokio::runtime::Runtime>,
    preview: Mutex<Option<Pin>>,
    /// Endorsed and bootstrapped: the runtime can run.
    approved: AtomicBool,
    /// The member removed the device (or the account was deleted).
    retired: Arc<AtomicBool>,
    /// [`FaroAndroid::leave`] is saying goodbye: nothing may start the
    /// runtime meanwhile.
    leaving: AtomicBool,
    run: Mutex<Run>,
    /// The block list in force, as the runtime last published it.
    filter: Mutex<BlockFilter>,
    /// Told when [`Inner::filter`] changes (the app's DNS filter and block screen).
    filter_listener: Mutex<Option<Arc<dyn FilterListener>>>,
    /// The runtime's block screen host while it runs, and what the DNS filter
    /// last said about itself (`attach_dns`).
    host: Arc<HostSlot>,
    /// Whether the screen is on, from [`FaroAndroid::session_changed`]: the
    /// runtime keeps its live connection open only then
    /// (`ServiceBuilder::live_while`), and heartbeats each time it comes on.
    /// On until the app says otherwise: the member is using the phone when
    /// Faro starts, and the first time the screen goes off closes it.
    screen_on: tokio::sync::watch::Sender<bool>,
    /// What the instance's `Date` taught about this phone's clock, shared by
    /// every client the core makes for a call (`InstanceClient::with_shared_clock_offset`):
    /// one made per poll would forget it, and with a clock far enough off
    /// every poll would be refused (`401 clock_skew`). The status reads it
    /// while the runtime isn't running.
    clock_offset: Arc<AtomicI64>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Droppable anywhere, an async context included.
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The service's runtime ended by itself (its status channel closed).
fn ended(h: &ServiceHandle) -> bool {
    h.subscribe().has_changed().is_err()
}

/// Faro on the phone: one per process, owned by the foreground service.
///
/// Enrollment calls (`preview_enrollment`, `enroll`, `poll_approval`) talk
/// to the instance and block the calling thread for up to the request
/// timeout: call them off the main thread. `start`, `stop`, `status` and
/// `session_changed` return at once and are safe from any thread.
/// `report_tamper_now` blocks for up to about five seconds.
#[derive(uniffi::Object)]
pub struct FaroAndroid {
    inner: Arc<Inner>,
}

#[uniffi::export]
impl FaroAndroid {
    /// Open Faro on `data_dir` (the app's no-backup files directory; the
    /// state lives in `<data_dir>/faro`, created 0700). `model_packaged` is
    /// whether the app carries the image model (its manifest is in the
    /// assets); the app has then copied it to `<data_dir>/models/opennsfw`
    /// ([`MODEL_MANIFEST`]), and the core treats a model that isn't there,
    /// or doesn't match its manifest, as tamper. `domains_packaged` is the
    /// same for the domain list ([`DOMAINS_MANIFEST`]).
    #[uniffi::constructor]
    pub fn new(
        data_dir: String,
        platform: Arc<dyn AndroidPlatform>,
        model_packaged: bool,
        domains_packaged: bool,
    ) -> Result<Arc<Self>, FaroAndroidError> {
        crate::logging::init(Path::new(&data_dir));
        let opts = AndroidOptions {
            model_packaged,
            domains_packaged,
            ..AndroidOptions::default()
        };
        Self::with_options(PathBuf::from(data_dir), platform, opts)
    }

    /// Parse a `faro://enroll?…` link (or an instance address and code,
    /// separated by white space), ask the instance who it is, and return
    /// what the member confirms. Refuses instances too old to know Android
    /// ([`MIN_SERVER_VERSION`]).
    pub fn preview_enrollment(&self, link: String) -> Result<EnrollPreview, FaroAndroidError> {
        let link = parse_link(&link)?;
        let i = &self.inner;
        let client =
            InstanceClient::new(link.instance.clone(), i.opts.clock.clone(), &i.opts.client)
                .map_err(|e| enroll_err(e.into()))?
                .with_shared_clock_offset(i.clock_offset.clone());
        let info = i.block_on(enroll::discover(&client))?.map_err(enroll_err)?;
        check_instance(&info)?;
        *lock(&i.preview) = Some(Pin {
            instance: info.url.clone(),
            identity: info.well_known.identity_pubkey,
        });
        Ok(EnrollPreview {
            instance_name: info.name,
            instance_url: info.url.to_string(),
            member_fingerprint: link.member_key,
        })
    }

    /// Enroll with the instance the member confirmed in
    /// [`Self::preview_enrollment`] (which must come first, for the same
    /// instance): it must still answer with the identity shown. Creates
    /// the device key, registers as `android`, pins the member key (the
    /// link's `m`, when it has one) and returns the device fingerprint, and whether
    /// the link had a secret with which the device proved its key (PROTOCOL.md
    /// §5.3): if not, the member compares the fingerprint in the web app. The
    /// device then waits for approval.
    pub fn enroll(
        &self,
        link: String,
        device_name: String,
    ) -> Result<EnrolledDevice, FaroAndroidError> {
        let link = parse_link(&link)?;
        let i = &self.inner;
        let identity = match &*lock(&i.preview) {
            Some(p) if p.instance == link.instance => p.identity,
            _ => {
                return Err(FaroAndroidError::Invalid(
                    "confirm the instance first (preview the enrollment link)".into(),
                ))
            }
        };
        let device_name = enroll::device_name(Some(&device_name)).map_err(enroll_err)?;
        let params = EnrollParams {
            instance: link.instance.clone(),
            code: link.code,
            device_name,
            client: i.opts.client.clone(),
            member_key: link.member_key,
            link_secret: link.link_secret,
        };
        // Before the code is used up: what is left of an earlier enrollment
        // goes, or this one can't begin.
        finish_clearing(&i.dir).map_err(state_err)?;
        let mut too_old = None;
        let dir = i.dir.clone();
        let clock = i.opts.clock.clone();
        let result = i.block_on(async {
            enroll::enroll_as(&dir, clock, &params, Platform::Android, |info| {
                if let Err(e) = check_instance(info) {
                    too_old = Some(e);
                    return false;
                }
                info.well_known.identity_pubkey == identity
            })
            .await
        })?;
        let enrollment = match result {
            Ok(e) => e,
            Err(EnrollError::Declined) => {
                return Err(too_old.unwrap_or_else(|| {
                    FaroAndroidError::Integrity(
                        "the instance answered with another identity than the one shown; \
                         enroll again from the start"
                            .into(),
                    )
                }))
            }
            Err(e) => return Err(enroll_err(e)),
        };
        *lock(&i.preview) = None;
        i.retired.store(false, Ordering::SeqCst);
        i.approved.store(false, Ordering::SeqCst);
        if let Err(e) = i.dir.remove(RETIRED_FILE) {
            tracing::warn!(error = %e, "cannot remove {RETIRED_FILE}");
        }
        let key = state::load_device_key(&i.dir).map_err(state_err)?;
        Ok(EnrolledDevice {
            device_id: enrollment.device_id.to_string(),
            device_fingerprint: enroll::key_fingerprint(&key.public()),
            link_proof_sent: enrollment.link_proof_sent,
        })
    }

    /// Ask the instance once whether the member has approved this device.
    /// On approval the endorsement is verified against the member key
    /// pinned at enrollment, and the recipients are bootstrapped no lower
    /// than the anchor the member signed into it. While the runtime runs it
    /// does this itself, and this only reads its state.
    pub fn poll_approval(&self) -> Result<ApprovalState, FaroAndroidError> {
        let i = &self.inner;
        let e = match i.dir.enrollment() {
            Ok(e) => e,
            // Cleared after the instance refused it: still refused, until
            // the phone enrolls again.
            Err(StateError::NotEnrolled) if i.dir.exists(RETIRED_FILE) => {
                return Ok(ApprovalState::Refused)
            }
            Err(e) => return Err(state_err(e)),
        };
        if i.retired.load(Ordering::SeqCst) {
            return Ok(ApprovalState::Refused);
        }
        if i.approved.load(Ordering::SeqCst) {
            return Ok(ApprovalState::Active);
        }
        if let Some(phase) = i.running_phase() {
            return Ok(if phase == Phase::Running {
                i.approved.store(true, Ordering::SeqCst);
                ApprovalState::Active
            } else {
                ApprovalState::Pending
            });
        }
        // Not running: activate here, holding the state directory so a
        // runtime can't start meanwhile.
        let lock = match i.dir.try_lock() {
            Ok(l) => l,
            Err(faro_service::state::StateError::Busy { .. }) => return Ok(ApprovalState::Pending),
            Err(e) => return Err(state_err(e)),
        };
        let key = Arc::new(state::load_device_key(&i.dir).map_err(state_err)?);
        let client = i.device_client(&e, key.clone())?;
        let dir = i.dir.clone();
        let outcome = i.block_on(async {
            match enroll::poll_endorsement(&client, &e, &key.public()).await? {
                EndorsementPoll::Pending => Ok(false),
                EndorsementPoll::Endorsed(signed) => {
                    enroll::activate(&dir, &client, &e, &key, &signed).await?;
                    Ok(true)
                }
            }
        })?;
        match outcome {
            Ok(true) => {
                i.approved.store(true, Ordering::SeqCst);
                tracing::info!("the member approved this phone");
                Ok(ApprovalState::Active)
            }
            Ok(false) => Ok(ApprovalState::Pending),
            Err(e) if is_retired(&e) => {
                i.retired.store(true, Ordering::SeqCst);
                forget_enrollment(&i.dir, i.opts.clock.wall_ms(), &lock, Cleared::Retired);
                Ok(ApprovalState::Refused)
            }
            Err(e) => Err(enroll_err(e)),
        }
    }

    /// Tell the member's allies they're struggling (one tap): a
    /// content-free urgent alert the phone sends signed with its own key
    /// (`POST /v1/devices/self/reach-out`). Sent **once**, never retried: a
    /// lost answer must not alert everyone twice, so the member is told and
    /// taps again. Blocks for up to the request timeout; call it off the
    /// main thread. Fails only when the phone isn't enrolled or its
    /// credentials can't be read; every answer of the instance, and a
    /// network failure, is a [`ReachOutResult`].
    pub fn reach_out(&self) -> Result<ReachOutResult, FaroAndroidError> {
        let i = &self.inner;
        let e = i.dir.enrollment().map_err(state_err)?;
        if i.retired.load(Ordering::SeqCst) {
            return Ok(ReachOutResult::NotAllowed);
        }
        let key = Arc::new(state::load_device_key(&i.dir).map_err(state_err)?);
        let client = i.device_client(&e, key)?;
        let result = i.block_on(client.reach_out())?;
        let outcome = ReachOutOutcome::from_result(&result);
        if let Err(e) = &result {
            if e.retired().is_some() {
                i.retired.store(true, Ordering::SeqCst);
                // A running runtime is refused too and stops; the
                // enrollment is cleared then (`reap`).
                if let Ok(lock) = i.dir.try_lock() {
                    forget_enrollment(&i.dir, i.opts.clock.wall_ms(), &lock, Cleared::Retired);
                }
            }
        }
        tracing::info!(sent = outcome.is_sent(), "reach out");
        Ok(outcome.into())
    }

    /// The web app's Reach out dialog on this phone's instance
    /// (`{instance}/?reach-out`), where the member chooses who to tell and
    /// can write a message. Open it in the browser; nothing is sent.
    pub fn web_reach_out_link(&self) -> Result<String, FaroAndroidError> {
        let e = self.inner.dir.enrollment().map_err(state_err)?;
        let base = url::Url::parse(&e.instance_url).map_err(|e| {
            FaroAndroidError::State(format!("the instance address is invalid: {e}"))
        })?;
        Ok(web_reach_out_url(&base).to_string())
    }

    /// Start the embedded runtime on Faro's own threads. Idempotent.
    /// Requires an enrollment (before approval the runtime only heartbeats
    /// and waits for it). Returns at once; if an earlier runtime is still
    /// stopping, the start completes when it has.
    pub fn start(&self) -> Result<(), FaroAndroidError> {
        Inner::start(&self.inner)
    }

    /// Stop gracefully (a `shutdown` event, a final upload and the
    /// shutting-down heartbeat), in the background. Returns at once.
    /// Idempotent.
    pub fn stop(&self) {
        self.inner.stop();
    }

    /// The status screen's and the notification's state.
    pub fn status(&self) -> AndroidStatus {
        self.inner.status()
    }

    /// The website block list in force now (BLOCKING.md §10): what the DNS
    /// filter and the block screen enforce. A tightening is in it at once;
    /// a loosening is not until its delay has passed. Empty (nothing
    /// blocked) until the runtime has started and a list has arrived.
    pub fn block_filter(&self) -> BlockFilter {
        lock(&self.inner.filter).clone()
    }

    /// Be told when [`Self::block_filter`] changes, on a Rust worker
    /// thread. One listener at a time; `None` removes it. Call
    /// `block_filter` after setting it to catch what came before.
    pub fn set_filter_listener(&self, listener: Option<Arc<dyn FilterListener>>) {
        *lock(&self.inner.filter_listener) = listener;
    }

    /// Connect the VPN's DNS filter to the block screen's bypass check
    /// (BLOCKING.md §11): the lookups it blocks, and whether it runs, are
    /// told to layer 2, which raises `filter_bypassed` when a blocked site
    /// reaches the screen anyway. Call it once, right after making the
    /// filter; it holds on to the runtime's host as it comes and goes.
    pub fn attach_dns(&self, filter: Arc<DnsFilter>) {
        filter.attach(self.inner.host.clone());
    }

    /// Record what the DNS filter has seen (bursts of blocked lookups, and
    /// the counts of blocked sites per ten minutes) as events, in the
    /// chain. Call it about once a minute from the VPN service. The filter
    /// forgets what the core took and keeps the rest, so nothing is lost
    /// while the runtime is stopped or its queue is full. Blocks; call it
    /// off the main thread. Returns how many events were recorded.
    pub fn report_dns(&self, filter: Arc<DnsFilter>, now_ms: i64) -> u32 {
        let Some(signals) = lock(&self.inner.run).signals.clone() else {
            return 0;
        };
        let (bursts, closed) = filter.pending_events(now_ms);
        if bursts.is_empty() && closed.is_empty() {
            return 0;
        }
        let nb = bursts.len();
        let bodies = dns_event_bodies(bursts, closed.clone());
        let taken = self.inner.block_on(signals.dns_events(bodies)).unwrap_or(0);
        // Bursts come first, then the buckets, oldest first; the core takes
        // from the front.
        let bursts_taken = taken.min(nb);
        filter.discard_bursts(bursts_taken);
        filter.put_back(closed.into_iter().skip(taken - bursts_taken));
        u32::try_from(taken).unwrap_or(u32::MAX)
    }

    /// Whether `host` (the front browser tab's, without a scheme or port)
    /// is on the block list, so the accessibility service should draw the
    /// block screen over it (BLOCKING.md §9). Quick; false while the
    /// runtime isn't running or has no list. Adult content is blocked here
    /// only when the instance's list says so, the same as in the DNS
    /// filter.
    pub fn blocked_host(&self, host: String) -> bool {
        self.inner
            .host
            .get()
            .is_some_and(|h| h.decide(&host).is_some())
    }

    /// What the member chose to see on their own block screen
    /// (BLOCKING.md §9.1), for the list in force, with the picture for the
    /// day of `now_ms` (the same on all their devices): ask when the block
    /// screen is about to show. `None` while the runtime isn't running, has
    /// no list, or the list came without words or a picture: then the plain
    /// block screen. Quick; the picture is compiled in, so nothing is read
    /// from storage or fetched. Never log what it returns.
    pub fn block_screen_words(&self, now_ms: i64) -> Option<BlockScreenWords> {
        let w = self.inner.host.get()?.words()?;
        Some(block_screen_words(&w, now_ms))
    }

    /// The block screen was drawn: counted for the daily report.
    pub fn block_screen_shown(&self) {
        if let Some(h) = self.inner.host.get() {
            h.shown();
        }
    }

    /// The member used Go back on the block screen: counted likewise.
    pub fn block_screen_went_back(&self) {
        if let Some(h) = self.inner.host.get() {
            h.went_back();
        }
    }

    /// Build a problem report (PARITY.md §5) from what the app gathered
    /// and what the core knows: its own status and its own log. Everything is redacted here; only the instance's host
    /// name is kept. Nothing is written or sent: the app shows it and the
    /// member decides. Works enrolled or not.
    pub fn problem_report(&self, facts: ReportFacts) -> Result<ProblemReport, FaroAndroidError> {
        let i = &self.inner;
        let enrollment = i.dir.enrollment().ok();
        let host = enrollment.as_ref().and_then(|e| {
            url::Url::parse(&e.instance_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
        });
        let device = enrollment.as_ref().map(|e| e.device_name.clone());
        let hosts: Vec<&str> = device.iter().map(String::as_str).collect();
        let people: Vec<&str> = facts.private_people.iter().map(String::as_str).collect();
        let log = crate::logging::read_log(&i.data_dir, report::MAX_FILE_BYTES as u64);
        // The core's view first, then the screen's: they should agree, and
        // a report where they don't says so.
        let (s, skew) = i.status_and_skew();
        let status = format!(
            "core: {}\n  enrolled: {}\n  active: {}\n  paused: {}\n  problem: {}\n  clock: {}\n\nscreen:\n{}\n",
            s.headline,
            s.enrolled,
            s.active,
            s.paused_until_ms.is_some(),
            s.problem.as_deref().unwrap_or("none"),
            skew.map_or_else(
                || "not known to be wrong".to_owned(),
                faro_ipc::status::clock_skew_words
            ),
            facts.status
        );
        let tamper = if facts.tamper.trim().is_empty() {
            "none\n".to_owned()
        } else {
            facts.tamper.clone()
        };
        let report = report::build(
            report::Phone::Android,
            &report::Facts {
                app_version: &facts.app_version,
                instance_host: host.as_deref(),
                private_hosts: &hosts,
                private_people: &people,
                status: &status,
                permissions: &facts.permissions,
                system: &facts.system,
                tamper: &tamper,
                blocking: None,
                core_log: log.as_deref(),
            },
            i.opts.clock.wall_ms(),
        );
        let zip = report
            .zip()
            .map_err(|e| FaroAndroidError::Storage(format!("couldn't build the report: {e}")))?;
        Ok(ProblemReport {
            file_name: report.zip_name(),
            summary: report.summary(),
            full_text: report.full_text(),
            zip,
        })
    }

    /// An urgent signal Kotlin learns by callback (device admin
    /// `onDisableRequested`). Records it and tries to upload it before
    /// returning, within about five seconds; if that fails it stays queued.
    /// A secure window goes through the same debounce as a refused capture.
    pub fn report_tamper_now(&self, signal: AndroidTamper) {
        self.inner.report_tamper_now(signal);
    }

    /// Leave Faro on purpose (Settings → Leave Faro, docs/ANDROID.md §13):
    /// monitoring stops, the allies get an urgent `goodbye` ("Faro was
    /// removed from this phone"), and the enrollment is cleared, so the app
    /// can be uninstalled or the phone enrolled again. Leaving is always
    /// allowed and never silent: if the instance can't be reached nothing
    /// changes (a `Network` error, and monitoring goes on), so the member
    /// tries again online. Kotlin then deactivates the device admin.
    /// Blocks for up to about half a minute; call it off the main thread.
    pub fn leave(&self) -> Result<LeaveOutcome, FaroAndroidError> {
        let i = &self.inner;
        if i.dir.enrollment().is_err() {
            return Ok(LeaveOutcome::NotEnrolled);
        }
        i.leaving.store(true, Ordering::SeqCst);
        let result = self.say_goodbye();
        i.leaving.store(false, Ordering::SeqCst);
        let outcome = match result? {
            Ok(GoodbyeOutcome::Delivered { .. }) => LeaveOutcome::Told,
            Ok(GoodbyeOutcome::Queued { error, .. }) => {
                tracing::warn!(%error, "the goodbye wasn't acknowledged");
                LeaveOutcome::NotConfirmed
            }
            Ok(GoodbyeOutcome::NotActivated) => LeaveOutcome::NotApproved,
            Ok(GoodbyeOutcome::AlreadyRetired(_)) => LeaveOutcome::AlreadyRemoved,
            Ok(GoodbyeOutcome::NotEnrolled) => return Ok(LeaveOutcome::NotEnrolled),
            Err(e) => {
                // Nothing was written: monitoring goes on.
                tracing::warn!(error = %e, "cannot leave now");
                let _ = Inner::start(i);
                return Err(match e {
                    GoodbyeError::Unreachable(c) | GoodbyeError::Refused(c) => {
                        crate::error::client_err(c)
                    }
                    GoodbyeError::State(e) => state_err(e),
                    GoodbyeError::Enroll(e) => enroll_err(e),
                    e => FaroAndroidError::Storage(e.to_string()),
                });
            }
        };
        let cleared = match i.block_on(i.dir.lock_within(GOODBYE_LOCK_WAIT))? {
            Ok(lock) => forget_enrollment(&i.dir, i.opts.clock.wall_ms(), &lock, Cleared::Left),
            Err(e) => {
                tracing::error!(error = %e, "cannot lock the state directory");
                false
            }
        };
        if !cleared {
            tracing::error!("left, but the enrollment couldn't be cleared");
        }
        i.retired.store(false, Ordering::SeqCst);
        i.approved.store(false, Ordering::SeqCst);
        tracing::info!(?outcome, "the member left Faro");
        Ok(outcome)
    }

    /// The screen locked or unlocked, or the display slept or woke. The
    /// runtime sees it at its next poll (within two seconds). The display
    /// waking (or the phone unlocking) also opens the live connection and
    /// sends a heartbeat at once, so a block list saved while the screen
    /// was off is fetched then; it sleeping closes the connection
    /// (BLOCKING.md §6.3).
    pub fn session_changed(&self, change: SessionEvent) {
        let on = match change {
            SessionEvent::DisplayWake | SessionEvent::Unlocked => Some(true),
            SessionEvent::DisplaySleep => Some(false),
            SessionEvent::Locked => None,
        };
        if let Some(on) = on {
            self.inner.screen_on.send_if_modified(|v| {
                let changed = *v != on;
                *v = on;
                changed
            });
        }
        self.inner.shared.session_changed(change);
    }
}

impl FaroAndroid {
    /// Stop the runtime, wait for it, and say goodbye.
    fn say_goodbye(&self) -> Result<Result<GoodbyeOutcome, GoodbyeError>, FaroAndroidError> {
        let i = &self.inner;
        i.stop();
        let stopping = lock(&i.run).stopping.take();
        let mut cfg = Config {
            state_dir: i.dir.path().to_owned(),
            ..Config::default()
        };
        if let Some(c) = &i.opts.configure {
            c(&mut cfg);
        }
        let mut opts = GoodbyeOptions::new(GoodbyeReason::Uninstalled);
        opts.deliver_within = GOODBYE_DELIVER;
        opts.lock_wait = GOODBYE_LOCK_WAIT;
        opts.clock = Some(i.opts.clock.clone());
        opts.secret_wrap = Some(Arc::new(KotlinSecretWrap(i.shared.platform().clone())));
        let client = i.opts.client.clone();
        let goodbye = async move {
            if let Some(s) = stopping {
                let _ = s.await;
            }
            cfg.network.ca_file = cfg.network.ca_file.or(client.ca_file);
            say_goodbye(&cfg, opts).await
        };
        i.block_on(goodbye)
    }

    /// [`Self::new`] with other options (tests).
    pub fn with_options(
        data_dir: PathBuf,
        platform: Arc<dyn AndroidPlatform>,
        opts: AndroidOptions,
    ) -> Result<Arc<Self>, FaroAndroidError> {
        if !data_dir.is_absolute() {
            return Err(FaroAndroidError::Invalid(
                "the data directory must be an absolute path".into(),
            ));
        }
        // The device key and the inbox key are wrapped by the Android Keystore, through Kotlin
        // (AND-6). Plain ones from before are wrapped when first read, just below.
        let dir = StateDir::open_with(
            data_dir.join("faro"),
            Some(Arc::new(KotlinSecretWrap(platform.clone()))),
        )
        .map_err(state_err)?;
        forget_lost_keys(&dir, opts.clock.wall_ms());
        if let Err(e) = finish_clearing(&dir) {
            tracing::warn!(error = %e, "an earlier enrollment isn't quite cleared; enrolling tries again");
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("faro-rt")
            .enable_all()
            .build()
            .map_err(|e| FaroAndroidError::Storage(format!("cannot start Faro's threads: {e}")))?;
        let approved = is_approved(&dir);
        Ok(Arc::new(FaroAndroid {
            inner: Arc::new(Inner {
                data_dir,
                dir,
                shared: Shared::new(platform, opts.mono.clone()),
                opts,
                rt: Some(rt),
                preview: Mutex::default(),
                approved: AtomicBool::new(approved),
                retired: Arc::new(AtomicBool::new(false)),
                leaving: AtomicBool::new(false),
                run: Mutex::default(),
                filter: Mutex::default(),
                filter_listener: Mutex::default(),
                host: Arc::default(),
                screen_on: tokio::sync::watch::Sender::new(true),
                clock_offset: Arc::default(),
            }),
        }))
    }

    /// The state directory (tests).
    pub fn state_dir(&self) -> &std::path::Path {
        self.inner.dir.path()
    }

    /// The running runtime's status (tests).
    pub fn service_status(&self) -> Option<ServiceStatus> {
        lock(&self.inner.run)
            .handle
            .as_ref()
            .map(ServiceHandle::status)
    }
}

/// What Kotlin sees of the runtime's filter. Both lists are sorted, so two
/// equal filters compare equal.
fn block_filter_of(f: &EffectiveFilter) -> BlockFilter {
    let sorted = |v: &[String]| {
        let mut v = v.to_vec();
        v.sort();
        v
    };
    BlockFilter {
        sites: sorted(&f.config.block),
        categories: f.config.categories.iter().map(|c| c.to_string()).collect(),
        allowed: sorted(&f.config.allow),
        instance_host: f.config.instance_host.clone(),
        list_version: f.list_version,
    }
}

/// The line under the passage: the reference and the source joined by
/// " · ", either alone when the other is empty (BLOCKING.md §9.1).
pub fn attribution(reference: &str, source: &str) -> String {
    match (reference.is_empty(), source.is_empty()) {
        (false, false) => format!("{reference} · {source}"),
        (false, true) => reference.to_owned(),
        (true, false) => source.to_owned(),
        (true, true) => String::new(),
    }
}

/// What Kotlin sees of the member's words, and the picture `faro-art`
/// shows on the day of `now_ms`.
pub fn block_screen_words(w: &BlockWords, now_ms: i64) -> BlockScreenWords {
    let picture =
        faro_art::work_for_day(ArtSet::from_name(&w.art), faro_art::day_of(now_ms)).map(|work| {
            BlockScreenPicture {
                jpeg: work.jpeg.to_vec(),
                width: faro_art::WIDTH,
                height: faro_art::HEIGHT,
                caption: work.caption(),
                alt: work.alt.clone(),
            }
        });
    BlockScreenWords {
        passage: w.passage.clone(),
        reference: w.reference.clone(),
        source: w.source.clone(),
        attribution: attribution(&w.reference, &w.source),
        picture,
    }
}

/// Endorsed, and the outbox bootstrapped from the endorsement.
fn is_approved(dir: &StateDir) -> bool {
    let Ok(e) = dir.enrollment() else {
        return false;
    };
    if !dir.file(ENDORSEMENT_FILE).exists() {
        return false;
    }
    Outbox::open(dir.path(), &e.instance_id, &e.device_id)
        .and_then(|o| o.manifest_checkpoint())
        .is_ok_and(|c| c.is_some())
}

fn is_retired(e: &EnrollError) -> bool {
    match e {
        EnrollError::DeviceRemoved => true,
        EnrollError::Client(c) => c.retired().is_some(),
        _ => false,
    }
}

/// Clear the enrollment of a phone the instance has retired (#215): the
/// enrollment record first, so the phone counts as not enrolled even if the
/// rest fails, then every other file of the state directory (the device
/// key, the outbox, the settings and timeline), and leave [`RETIRED_FILE`].
/// The instance refuses this device for good, its allies were told when
/// that happened, and nothing queued can be delivered, so nothing is lost.
/// The phone can then be enrolled again with a new code.
///
/// `_lock` is the state lock. A runtime (or a goodbye) holds it until its
/// last connection to the outbox has closed ([`StateDir::lock_within`]), so
/// no file goes while it is open: SQLite may go on writing to a deleted
/// database, and some systems refuse to delete it. A file that can't be
/// removed all the same is tried again by [`finish_clearing`].
fn forget_enrollment(dir: &StateDir, now_ms: i64, _lock: &StateLock, why: Cleared) -> bool {
    if let Err(e) = dir.remove(state::ENROLLMENT_FILE) {
        tracing::error!(error = %e, "cannot clear the retired enrollment");
        return false;
    }
    if let Err(e) = remove_enrollment_files(dir) {
        tracing::warn!(error = %e, "cannot remove a retired enrollment's file");
    }
    if let Err(e) = dir.write_json(
        RETIRED_FILE,
        &RetiredMark {
            cleared_at_ms: now_ms,
            left: why == Cleared::Left,
            keys_lost: why == Cleared::KeysLost,
        },
    ) {
        tracing::warn!(error = %e, "cannot write {RETIRED_FILE}");
    }
    tracing::info!(
        left = why == Cleared::Left,
        keys_lost = why == Cleared::KeysLost,
        "the enrollment is cleared"
    );
    true
}

/// Remove everything in the state directory but the lock and
/// [`RETIRED_FILE`]. Goes on after a file that can't be removed, and then
/// returns the first such error ([`StateError::Leftover`]).
fn remove_enrollment_files(dir: &StateDir) -> Result<(), StateError> {
    let leftover = |path: &Path, source| StateError::Leftover {
        path: path.to_owned(),
        source,
    };
    let mut first = Ok(());
    for entry in std::fs::read_dir(dir.path()).map_err(|e| leftover(dir.path(), e))? {
        let removed = entry
            .map_err(|e| leftover(dir.path(), e))
            .and_then(|entry| {
                if entry.file_name() == LOCK_FILE || entry.file_name() == RETIRED_FILE {
                    return Ok(());
                }
                let path = entry.path();
                match entry.file_type() {
                    Ok(t) if t.is_dir() => std::fs::remove_dir_all(&path),
                    _ => std::fs::remove_file(&path),
                }
                .map_err(|e| leftover(&path, e))
            });
        if first.is_ok() {
            first = removed;
        }
    }
    first
}

/// Finish clearing an enrollment that is over: the app can be killed between
/// two files of [`forget_enrollment`], and a file can refuse to go. The next
/// enrollment would take what is left (the outbox, the endorsement, the
/// settings) for its own. Does nothing while enrolled; an error means the
/// phone can't be enrolled yet.
fn finish_clearing(dir: &StateDir) -> Result<(), StateError> {
    if dir.exists(state::ENROLLMENT_FILE) {
        return Ok(());
    }
    let _lock = dir.try_lock()?;
    if dir.exists(state::ENROLLMENT_FILE) {
        return Ok(());
    }
    remove_enrollment_files(dir)
}

/// Why an enrollment was cleared ([`RetiredMark`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cleared {
    /// The instance retired the phone.
    Retired,
    /// The member left on purpose.
    Left,
    /// The Keystore key that protected the phone's keys is gone.
    KeysLost,
}

/// An enrolled phone whose device key or inbox key can't be opened any more,
/// because the Keystore key that wrapped it is gone (a factory reset, a
/// restore onto another phone, an invalidated key), has lost its keys:
/// nothing in the state directory can be used again. Clear it, as for a
/// retired phone, so the status says so and the phone enrolls again. Allies
/// see a missed check-in and then a new phone (ANDROID.md §10). A Keystore
/// that merely fails now clears nothing. Also wraps plain keys left by an
/// earlier build, since reading them does.
fn forget_lost_keys(dir: &StateDir, now_ms: i64) {
    if dir.enrollment().is_err() {
        return;
    }
    for name in state::WRAPPED_SECRETS {
        match dir.read_secret(name) {
            Err(StateError::KeyUnavailable { .. }) => {
                tracing::error!("the Keystore key for this phone's keys is gone");
                // Busy: a runtime still uses it; the next start clears it.
                match dir.try_lock() {
                    Ok(lock) => {
                        forget_enrollment(dir, now_ms, &lock, Cleared::KeysLost);
                    }
                    Err(e) => tracing::warn!(error = %e, "cannot clear the enrollment now"),
                }
                return;
            }
            Err(e) => tracing::warn!(error = %e, "cannot check this phone's keys now"),
            Ok(_) => {}
        }
    }
}

/// A `faro://enroll` link, or `<instance address> <code>`.
fn parse_link(s: &str) -> Result<EnrollLink, FaroAndroidError> {
    let s = s.trim();
    let invalid = |e: faro_service::link::LinkError| FaroAndroidError::Invalid(e.to_string());
    if s.starts_with("faro:") {
        return parse_enroll_link(s).map_err(invalid);
    }
    let mut parts = s.split_whitespace();
    match (parts.next(), parts.next(), parts.next()) {
        (Some(url), Some(code), None) => Ok(EnrollLink {
            instance: parse_instance_url(url).map_err(invalid)?,
            code: EnrollCode::parse(code).map_err(invalid)?,
            member_key: None,
            link_secret: None,
        }),
        _ => Err(FaroAndroidError::Invalid(
            "expected an enrollment link (faro://enroll?…), or the instance's address and the \
             code"
                .into(),
        )),
    }
}

impl Inner {
    fn rt(&self) -> &tokio::runtime::Runtime {
        self.rt.as_ref().expect("the runtime lives as long as Faro")
    }

    /// Run `f` on Faro's runtime and wait for it. Refuses (rather than
    /// panicking) when called from inside a Tokio runtime.
    fn block_on<F: std::future::Future>(&self, f: F) -> Result<F::Output, FaroAndroidError> {
        if tokio::runtime::Handle::try_current()
            .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread)
        {
            return Err(FaroAndroidError::Invalid(
                "this call blocks; make it from a background thread".into(),
            ));
        }
        Ok(tokio::task::block_in_place(|| self.rt().block_on(f)))
    }

    /// A client for a call of the enrolled phone, keeping what it learns
    /// about the clock ([`Inner::clock_offset`]).
    fn device_client(
        &self,
        e: &faro_service::state::Enrollment,
        key: Arc<faro_crypto::SigningKey>,
    ) -> Result<InstanceClient, FaroAndroidError> {
        Ok(
            enroll::device_client(e, key, self.opts.clock.clone(), &self.opts.client, None)
                .map_err(enroll_err)?
                .with_shared_clock_offset(self.clock_offset.clone()),
        )
    }

    /// The running runtime's phase, if one runs.
    fn running_phase(&self) -> Option<Phase> {
        let mut run = lock(&self.run);
        self.reap(&mut run);
        run.handle.as_ref().map(|h| h.status().phase)
    }

    /// Forget a runtime that ended by itself, and learn why.
    fn reap(&self, run: &mut Run) {
        if !run.handle.as_ref().is_some_and(ended) {
            return;
        }
        let h = run.handle.take().expect("checked");
        self.shut_down(run, h);
    }

    /// Shut `h` down in the background, after any earlier runtime, and
    /// learn why it ended. Once the instance has retired the phone, its
    /// enrollment is cleared after the runtime has let go of the state.
    fn shut_down(&self, run: &mut Run, h: ServiceHandle) {
        run.signals = None;
        self.host.set(None);
        let retired = self.retired.clone();
        let (dir, clock) = (self.dir.clone(), self.opts.clock.clone());
        let prev = run.stopping.take();
        run.stopping = Some(self.rt().spawn(async move {
            if let Some(p) = prev {
                let _ = p.await;
            }
            match h.shutdown().await {
                Ok(()) => tracing::info!("the runtime stopped"),
                Err(ServiceError::DeviceRemoved) => {
                    tracing::warn!("the member removed this phone; the runtime stopped");
                    retired.store(true, Ordering::SeqCst);
                }
                Err(e) => tracing::error!(error = %e, "the runtime stopped with an error"),
            }
            if retired.load(Ordering::SeqCst) {
                // The runtime's last tasks can still have the outbox open.
                match dir.lock_within(GOODBYE_LOCK_WAIT).await {
                    Ok(lock) => {
                        forget_enrollment(&dir, clock.wall_ms(), &lock, Cleared::Retired);
                    }
                    Err(e) => tracing::error!(error = %e, "cannot clear the retired enrollment"),
                }
            }
        }));
    }

    /// Stop the runtime once the instance says it retired this phone
    /// (`ServiceStatus::retired`, from a refused upload or heartbeat); the
    /// enrollment is then cleared ([`Self::shut_down`]).
    fn watch_retirement(this: &Arc<Inner>, mut rx: tokio::sync::watch::Receiver<ServiceStatus>) {
        let weak = Arc::downgrade(this);
        this.rt().spawn(async move {
            // An error: the runtime ended first.
            if rx.wait_for(|s| s.retired.is_some()).await.is_err() {
                return;
            }
            let Some(inner) = weak.upgrade() else {
                return;
            };
            tracing::warn!("the instance retired this phone; stopping");
            inner.retired.store(true, Ordering::SeqCst);
            inner.stop();
        });
    }

    fn start(this: &Arc<Inner>) -> Result<(), FaroAndroidError> {
        this.dir.enrollment().map_err(state_err)?;
        if this.leaving.load(Ordering::SeqCst) {
            return Err(FaroAndroidError::State("leaving Faro".into()));
        }
        if this.retired.load(Ordering::SeqCst) {
            return Err(FaroAndroidError::State(
                "the member removed this phone; enroll it again".into(),
            ));
        }
        let mut run = lock(&this.run);
        run.want = true;
        this.reap(&mut run);
        if run.handle.is_some() || run.starting {
            return Ok(());
        }
        if let Some(prev) = run.stopping.take() {
            if !prev.is_finished() {
                run.starting = true;
                drop(run);
                let weak = Arc::downgrade(this);
                let (tx, rx) = std::sync::mpsc::channel();
                this.rt().spawn(async move {
                    let _ = prev.await;
                    if let Some(inner) = weak.upgrade() {
                        let _ = tx.send(Inner::finish_start(&inner));
                    }
                });
                return match rx.recv_timeout(START_WAIT) {
                    Ok(r) => r,
                    Err(_) => Ok(()),
                };
            }
        }
        Inner::build_into(this, &mut run)
    }

    /// A start that waited for the previous runtime to stop.
    fn finish_start(this: &Arc<Inner>) -> Result<(), FaroAndroidError> {
        let mut run = lock(&this.run);
        run.starting = false;
        if !run.want || run.handle.is_some() {
            return Ok(());
        }
        Inner::build_into(this, &mut run)
    }

    fn build_into(this: &Arc<Inner>, run: &mut Run) -> Result<(), FaroAndroidError> {
        match this.build() {
            Ok((handle, signals, filter)) => {
                Inner::watch_retirement(this, handle.subscribe());
                Inner::watch_filter(this, filter);
                run.handle = Some(handle);
                run.signals = Some(signals);
                run.started_ms = this.opts.clock.wall_ms();
                run.error = None;
                tracing::info!("the runtime started");
                Ok(())
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot start the runtime");
                run.error = Some(e.to_string());
                Err(e)
            }
        }
    }

    /// Keeps [`Inner::filter`] equal to the runtime's filter and tells the
    /// listener of each change, until the runtime ends.
    fn watch_filter(this: &Arc<Inner>, mut rx: tokio::sync::watch::Receiver<EffectiveFilter>) {
        let weak = Arc::downgrade(this);
        this.rt().spawn(async move {
            loop {
                let next = block_filter_of(&rx.borrow_and_update());
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                let changed = {
                    let mut now = lock(&inner.filter);
                    let changed = *now != next;
                    *now = next.clone();
                    changed
                };
                let listener = lock(&inner.filter_listener).clone();
                drop(inner);
                if let (true, Some(l)) = (changed, listener) {
                    // Kotlin's code runs off the async workers.
                    let _ = tokio::task::spawn_blocking(move || l.filter_changed(next)).await;
                }
                if rx.changed().await.is_err() {
                    return;
                }
            }
        });
    }

    fn build(
        &self,
    ) -> Result<
        (
            ServiceHandle,
            ServiceSignals,
            tokio::sync::watch::Receiver<EffectiveFilter>,
        ),
        FaroAndroidError,
    > {
        let mut cfg = Config {
            state_dir: self.dir.path().to_owned(),
            ..Config::default()
        };
        #[cfg(feature = "dev")]
        {
            // A development build: `[dev_thresholds]` from the data
            // directory, as a desktop `dev` build reads it from service.toml.
            let path = self.data_dir.join(DEV_THRESHOLDS_FILE);
            if let Ok(text) = std::fs::read_to_string(&path) {
                match Config::from_toml_str(&text) {
                    Ok(c) => cfg.dev_thresholds = c.dev_thresholds,
                    Err(e) => tracing::warn!(error = %e, "ignoring {DEV_THRESHOLDS_FILE}"),
                }
            }
        }
        if let Some(c) = &self.opts.configure {
            c(&mut cfg);
        }
        let platform = self.shared.platform().clone();
        let source = InProcessFrameSource::new(self.shared.agent_platform(), self.opts.poll_every)
            .with_label(SESSION)
            .with_capture_permission(ACCESSIBILITY)
            .with_notice(move |title, body| platform.show_notice(format!("{title}\n\n{body}")))
            .with_block_screen({
                let slot = self.host.clone();
                move |host| slot.set(Some(host))
            });
        let mut b = Service::builder(cfg)
            .clock(self.opts.clock.clone())
            .boxed_frame_source(Box::new(source))
            // The delay runs on Kotlin's boot clock: without it every
            // reading is a possible restart and a loosening waits longer.
            .boot_clock(Arc::new(KotlinBootClock(self.shared.platform().clone())))
            // The runtime opens the state folder itself: it must unwrap the same keys.
            .secret_wrap(Arc::new(KotlinSecretWrap(self.shared.platform().clone())))
            .tick_interval(self.opts.tick)
            .live_while(self.screen_on.subscribe());
        if let Some(c) = &self.opts.classifier {
            b = b.classifier(c());
        } else if self.opts.model_packaged {
            // `model_manifest` makes the model required: missing, changed
            // or unloadable raises `integrity_failure`.
            b = b.model_manifest(self.data_dir.join(MODEL_MANIFEST));
        }
        // A list that is there but doesn't load is the service's own
        // `domain list (changed)`. One that isn't there the service only
        // reports for a desktop package, so the core does it here.
        let manifest = self.data_dir.join(DOMAINS_MANIFEST);
        let domains_missing = self.opts.domains_packaged && !manifest.is_file();
        b = b.domains_manifest(manifest);
        let service = b.build().map_err(service_err)?;
        let signals = service.signals();
        let filter = service.filter();
        if domains_missing {
            tracing::error!("the packaged domain list is missing");
            signals.tamper(TamperSignal::IntegrityFailure {
                component: faro_service::update::artifacts::BLOCKLIST_MISSING.into(),
            });
        }
        let _enter = self.rt().enter();
        Ok((service.spawn(), signals, filter))
    }

    fn stop(&self) {
        let mut run = lock(&self.run);
        run.want = false;
        let Some(h) = run.handle.take() else {
            return;
        };
        self.shut_down(&mut run, h);
    }

    fn status(&self) -> AndroidStatus {
        self.status_and_skew().0
    }

    /// The status, and how far the phone's clock is off the instance's
    /// when the person should be told (`device - instance`, ms).
    fn status_and_skew(&self) -> (AndroidStatus, Option<i64>) {
        let Ok(e) = self.dir.enrollment() else {
            let mark = self
                .dir
                .read_json::<RetiredMark>(RETIRED_FILE)
                .ok()
                .flatten();
            let st = android_status(match mark {
                Some(m) if m.keys_lost => &Seen::KeysLost,
                Some(m) if m.left => &Seen::Left,
                Some(_) => &Seen::Removed,
                None => &Seen::NotEnrolled,
            });
            return (st, None);
        };
        if self.retired.load(Ordering::SeqCst) {
            return (android_status(&Seen::Removed), None);
        }
        let awaiting = || Seen::AwaitingApproval {
            instance_name: e.instance_name.clone(),
            link_proof_sent: e.link_proof_sent,
        };
        let mut run = lock(&self.run);
        self.reap(&mut run);
        let approved = self.approved.load(Ordering::SeqCst);
        // The runtime's own client learns the clock once it runs; until
        // then, the core's calls do.
        let mut skew = device_clock_skew(self.clock_offset.load(Ordering::Relaxed));
        let seen = match &run.handle {
            Some(h) => {
                let s = h.status();
                if s.phase == Phase::Running {
                    self.approved.store(true, Ordering::SeqCst);
                }
                let report = s.report(run.started_ms, self.opts.clock.wall_ms());
                let m = MemberStatus::for_session(&report, SESSION);
                if s.heartbeats_sent > 0 || s.last_contact_ms.is_some() {
                    skew = m.clock_skew_ms;
                }
                // The runtime's view doesn't say how the phone enrolled.
                if s.phase == Phase::AwaitingEndorsement {
                    awaiting()
                } else {
                    Seen::Running(m)
                }
            }
            None if approved => Seen::NotRunning {
                error: run.error.clone(),
            },
            None => awaiting(),
        };
        let mut st = android_status(&seen);
        // Approval is known even while the runtime still says it waits.
        st.active = st.active || (approved && st.problem.as_deref() != Some("removed"));
        st.clock_warning = skew.map(|ms| clock_warning(ms, &e.instance_name));
        (st, skew)
    }

    fn report_tamper_now(self: &Arc<Self>, signal: AndroidTamper) {
        let sig = match &signal {
            AndroidTamper::SecureWindow { app } => {
                self.shared.observe_secure(app);
                return;
            }
            other => match map_tamper(other) {
                Some(s) => s,
                // `FilterOn` comes through `poll_tamper` only.
                None => {
                    tracing::warn!(?signal, "not an urgent signal; ignored");
                    return;
                }
            },
        };
        if self.dir.enrollment().is_err() {
            tracing::warn!(signal = ?sig, "not enrolled; the signal has nowhere to go");
            return;
        }
        let deadline = Instant::now() + TAMPER_BUDGET;
        if lock(&self.run).handle.is_none() {
            if let Err(e) = Inner::start(self) {
                tracing::error!(error = %e, signal = ?sig, "cannot start the runtime to record a signal");
                return;
            }
        }
        let this = self.clone();
        let wait = async move {
            // The runtime may still be starting (after an earlier stop).
            let (signals, mut rx) = loop {
                {
                    let run = lock(&this.run);
                    if let (Some(s), Some(h)) = (&run.signals, &run.handle) {
                        break (s.clone(), h.subscribe());
                    }
                }
                if Instant::now() >= deadline {
                    tracing::warn!("the runtime didn't start in time; the signal is lost");
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            let before = rx.borrow().tamper_events;
            tracing::warn!(signal = ?sig, "urgent signal from the app");
            // Queued until the runtime runs, if it is still starting.
            signals.tamper(sig);
            let left = |cap: Option<Duration>| {
                let rest = deadline.saturating_duration_since(Instant::now());
                cap.map_or(rest, |c| c.min(rest))
            };
            let recorded = tokio::time::timeout(
                left(Some(TAMPER_RECORD_WAIT)),
                rx.wait_for(|s| s.tamper_events > before),
            )
            .await
            .is_ok_and(|r| r.is_ok());
            if !recorded {
                // A duplicate within the dedupe window, or not running yet.
                tracing::info!("the signal isn't recorded yet");
            }
            if let Some(h) = &lock(&this.run).handle {
                h.upload_now();
            }
            let uploaded = tokio::time::timeout(
                left(None),
                rx.wait_for(|s| s.last_seq.is_some() && s.acked_through >= s.last_seq),
            )
            .await
            .is_ok_and(|r| r.is_ok());
            if uploaded {
                tracing::info!("the signal is uploaded");
            } else {
                tracing::warn!("the signal stays queued; it is uploaded later");
            }
        };
        if self.block_on(async {}).is_err() {
            // Inside a single-threaded runtime (not how Kotlin calls it):
            // don't block it.
            self.rt().spawn(wait);
            return;
        }
        let _ = self.block_on(wait);
    }
}
