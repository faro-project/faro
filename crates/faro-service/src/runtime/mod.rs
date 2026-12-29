//! `faro-service run`: the long-running service (ARCHITECTURE.md §3.1).
//!
//! ```text
//!             ┌──────────── FrameSource (agent over IPC / in-process) ───────────┐
//!             │ Frames, foreground, session, tamper            CaptureNow, ...   │
//!             ▼                                                     ▲            │
//!   ┌──────────────────── core actor ───────────────────────────────┴─┐          │
//!   │ scheduler · detector · clock guard · supervisor · report journal│          │
//!   │ EventWriter ──▶ Outbox (sealed to the current manifest only)    │          │
//!   └───────┬───────────────────────────────▲─────────────────────────┘          │
//!           │ poke                          │ server time                        │
//!   uploader (events, reports, prune)   heartbeat   manifest + identity refresh  │
//! ```
//!
//! Everything is constructible in-process ([`Service::builder`]) with an
//! injectable clock, frame source, classifier and instance URL, so the
//! whole runtime can be driven against a real in-process `faro-server` in
//! tests.
//!
//! Before the device is endorsed the service only heartbeats and polls for
//! the endorsement; it seals nothing until the outbox is bootstrapped from
//! the endorsement's manifest anchor (PROTOCOL.md §5.1).

pub mod blocking;
pub mod bypass;
mod core;
pub mod dns;
mod goodbye;
pub mod journal;
mod live;
mod lock_claim;
pub mod monthly_notice;
mod net;
pub mod screen;
pub mod spawn;
pub mod status;
pub mod supervisor;
mod updates;

pub use self::core::{
    capture_stall_ms, PauseRequest, ABSENCE_RERAISE_MS, ABSENT_IN_WINDOW_MS, AGENT_ABSENT_MS,
    ASKING_MAX_MS, MAX_PAUSE, NO_WAY_MAX_MS, SCREEN_RECORDING,
};
pub use blocking::{BlockWords, EffectiveFilter, BLOCK_TICK};
pub use dns::{DnsSetup, StandaloneResolver};
pub use goodbye::{say_goodbye, GoodbyeError, GoodbyeOptions, GoodbyeOutcome};
pub use spawn::AgentSpawn;
pub use status::{Phase, ServiceStatus};

use self::core::{Control, Core, CoreParts};
use crate::backoff::Backoff;
use crate::client::{ClientError, ClientOptions, InstanceClient};
use crate::config::Config;
use crate::enroll::{self, EndorsementPoll, EnrollError};
use crate::model::ModelRuntime;
use crate::source::{FrameSource, SourceCommand, SourceEvent, SourceIo};
use crate::state::{self, Enrollment, StateDir, StateError, ENDORSEMENT_FILE};
use crate::update::artifacts::{self, ArtifactConfig, Artifacts, Swaps};
use crate::update::fetch::{FetchError, UpdateFetcher};
use crate::update::install::Installer;
use crate::update::{CheckError, ClientSpec, ClientUpdater, Package};
use blocking::{BlockLinks, Blocker, BlockerParts};
use faro_core::clock::{Clock, SystemClock};
use faro_core::{
    EventWriter, MemberSettings, OutboxError, PrunePolicy, Scheduler, SchedulerConfig,
    SchedulerError,
};
use faro_crypto::SigningKey;
use faro_detect::{Classifier, DetectError, Detector, DomainCategorizer};
use faro_platform::BootClock;
use faro_proto::api::DeviceState;
use faro_proto::body::TamperSignal;
use net::{
    periodic, Heartbeater, IdentityGate, ManifestRefresher, OutboxHandle, UploadStop, Uploader,
};
use rand::SeedableRng;
use status::StatusTx;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::task::JoinSet;
use url::Url;

/// How often outbox retention runs.
const PRUNE_EVERY: Duration = Duration::from_secs(3600);
/// Final upload attempt on shutdown.
const SHUTDOWN_FLUSH: Duration = Duration::from_secs(10);
/// Final heartbeat attempt on shutdown.
const SHUTDOWN_HEARTBEAT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error(transparent)]
    Config(#[from] crate::config::ConfigError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error(transparent)]
    Outbox(#[from] OutboxError),
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    Enroll(#[from] EnrollError),
    #[error("detector: {0}")]
    Detect(#[from] DetectError),
    #[error("scheduler: {0}")]
    Scheduler(#[from] SchedulerError),
    #[error("no frame source is available on this platform; inject one with ServiceBuilder::frame_source")]
    NoFrameSource,
    #[error("cannot verify the session agent: {0}")]
    AgentVerification(String),
    #[error("the member removed this device on the instance")]
    DeviceRemoved,
    #[error("the service task failed: {0}")]
    Join(String),
    /// The capture side ended while the service ran (it never does on its
    /// own: a panic). Allies were sent an `integrity_failure`; the process
    /// exits with an error so the service manager starts it again.
    #[error("the capture driver stopped unexpectedly")]
    CaptureStopped,
    #[error("updates: {0}")]
    Update(#[from] Box<CheckError>),
    #[error("updates: {0}")]
    UpdateFetch(#[from] Box<FetchError>),
}

/// Test overrides for the update task ([`ServiceBuilder::updates`]).
#[derive(Debug, Clone, Default)]
pub struct UpdateOverrides {
    /// The root of trust instead of the packaged file.
    pub root: Option<Vec<u8>>,
    /// The installer instead of the platform one. With this or `spec` the
    /// computer isn't asked how Faro was installed.
    pub installer: Option<Arc<dyn Installer>>,
    /// This computer, instead of [`ClientSpec::this_machine`].
    pub spec: Option<ClientSpec>,
    /// Delay before the first check.
    pub first_check: Option<Duration>,
    /// What runs models from the update channel, instead of this build's
    /// ([`crate::model::default_runtime`]).
    pub model_runtime: Option<Arc<dyn ModelRuntime>>,
    /// Where notices of installed models and blocklists go, instead of
    /// [`artifacts::default_notices_dir`].
    pub notices_dir: Option<PathBuf>,
}

/// The `integrity_failure` component for a root of trust that exists but
/// doesn't load (a damaged or replaced `update-root.json`).
pub const UPDATE_ROOT_UNUSABLE: &str = "update root of trust (cannot load)";

/// The `integrity_failure` component for an event log that is gone from a
/// computer that was approved before (its endorsement is still there): the
/// chain starts again from nothing, which must never pass unremarked.
pub const OUTBOX_MISSING: &str = "event log (missing)";

/// The packaged root of trust, if this platform ships one and it exists.
fn packaged_update_root() -> Option<Vec<u8>> {
    #[cfg(target_os = "macos")]
    let path = Some(std::path::Path::new(
        faro_platform_macos::pkg_layout::UPDATE_ROOT,
    ));
    #[cfg(windows)]
    let path = Some(std::path::Path::new(
        faro_platform_windows::layout::UPDATE_ROOT,
    ));
    #[cfg(target_os = "linux")]
    let path = Some(std::path::Path::new(
        faro_platform_linux::layout::UPDATE_ROOT,
    ));
    #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
    let path: Option<&std::path::Path> = None;
    let path = path?;
    match std::fs::read(path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::info!(path = %path.display(), "no update root of trust; updates are off");
            None
        }
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "cannot read the update root of trust; updates are off");
            None
        }
    }
}

/// Builds a [`Service`]. See the module docs.
pub struct ServiceBuilder {
    config: Config,
    clock: Option<Arc<dyn Clock>>,
    source: Option<Box<dyn FrameSource>>,
    classifier: Option<Box<dyn Classifier>>,
    model_manifest: Option<PathBuf>,
    domains: Option<DomainCategorizer>,
    domains_manifest: Option<PathBuf>,
    base_url: Option<Url>,
    seed: Option<u64>,
    tick: Duration,
    spawn_agent: Option<AgentSpawn>,
    updates: UpdateOverrides,
    boot_clock: Option<Arc<dyn BootClock>>,
    secret_wrap: Option<Arc<dyn state::SecretWrap>>,
    block_tick: Duration,
    dns: Option<DnsSetup>,
    live_while: Option<watch::Receiver<bool>>,
}

impl ServiceBuilder {
    pub fn new(config: Config) -> Self {
        ServiceBuilder {
            config,
            clock: None,
            source: None,
            classifier: None,
            model_manifest: None,
            domains: None,
            domains_manifest: None,
            base_url: None,
            seed: None,
            tick: Duration::from_secs(1),
            spawn_agent: None,
            updates: UpdateOverrides::default(),
            boot_clock: None,
            secret_wrap: None,
            block_tick: BLOCK_TICK,
            dns: None,
            live_while: None,
        }
    }

    /// Run the DNS filter (BLOCKING.md §8): the resolver, and with
    /// [`DnsSetup::system`] the computer pointed at it. Without this the
    /// service runs no resolver, so tests never touch the computer's DNS;
    /// `faro-service run` passes [`DnsSetup::platform`].
    pub fn dns(mut self, setup: DnsSetup) -> Self {
        self.dns = Some(setup);
        self
    }

    /// Override `config.state_dir` (`--state-dir`).
    pub fn state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.config.state_dir = dir.into();
        self
    }

    /// Default: [`SystemClock`].
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Default: the agent over IPC at `config.ipc.socket_path` (Unix).
    pub fn frame_source(mut self, source: impl FrameSource) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    pub fn boxed_frame_source(mut self, source: Box<dyn FrameSource>) -> Self {
        self.source = Some(source);
        self
    }

    /// Use this classifier instead of loading a model (tests).
    pub fn classifier(mut self, classifier: Box<dyn Classifier>) -> Self {
        self.classifier = Some(classifier);
        self
    }

    /// Load the image model from this manifest instead of the packaged one
    /// ([`crate::model::packaged_manifest`]). A model missing from here is
    /// reported like a missing packaged one.
    pub fn model_manifest(mut self, path: impl Into<PathBuf>) -> Self {
        self.model_manifest = Some(path.into());
        self
    }

    pub fn domains(mut self, domains: DomainCategorizer) -> Self {
        self.domains = Some(domains);
        self
    }

    /// Without [`Self::domains`], load the domain bundle from this manifest
    /// instead of the packaged one
    /// ([`artifacts::packaged_domains_manifest`]). Tests point it at a path
    /// that doesn't exist, so a Faro package installed on the machine running
    /// them isn't picked up.
    pub fn domains_manifest(mut self, path: impl Into<PathBuf>) -> Self {
        self.domains_manifest = Some(path.into());
        self
    }

    /// Talk to this base URL instead of the enrolled `instance_url` (tests
    /// whose in-process server listens on an ephemeral port). The pinned
    /// identity is still enforced.
    pub fn instance_base_url(mut self, url: Url) -> Self {
        self.base_url = Some(url);
        self
    }

    /// Deterministic capture schedule (tests).
    pub fn scheduler_seed(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    /// How often the core re-evaluates the schedule and clocks (default
    /// 1 s). Tests driving a `ManualClock` use a short tick.
    pub fn tick_interval(mut self, tick: Duration) -> Self {
        self.tick = tick.max(Duration::from_millis(1));
        self
    }

    /// The boot clock the unblock delay runs on (BLOCKING.md §7). Default:
    /// the platform's ([`blocking::platform_boot_clock`]). Android's comes
    /// from Kotlin (#322); tests use a manual one.
    pub fn boot_clock(mut self, clock: Arc<dyn BootClock>) -> Self {
        self.boot_clock = Some(clock);
        self
    }

    /// Wraps the device and inbox keys at rest ([`state::SecretWrap`]).
    /// Android's is the Keystore (AND-6); the others keep files with the
    /// owner-only mode.
    pub fn secret_wrap(mut self, wrap: Arc<dyn state::SecretWrap>) -> Self {
        self.secret_wrap = Some(wrap);
        self
    }

    /// How often the block list's delay clock ticks (default
    /// [`BLOCK_TICK`], a minute). Tests use a short one.
    pub fn block_tick(mut self, tick: Duration) -> Self {
        self.block_tick = tick.max(Duration::from_millis(1));
        self
    }

    /// Keep the live connection (PROTOCOL.md §9) open only while `awake`
    /// is true, and send a heartbeat each time it turns true, so a block
    /// list saved meanwhile is fetched at once. Android passes whether the
    /// screen is on: a socket held open while it is off would keep the
    /// radio awake. Without this a computer keeps the connection open all
    /// the time, and Android opens none.
    pub fn live_while(mut self, awake: watch::Receiver<bool>) -> Self {
        self.live_while = Some(awake);
        self
    }

    /// Override parts of the update task (tests).
    pub fn updates(mut self, o: UpdateOverrides) -> Self {
        self.updates = o;
        self
    }

    /// Development: launch and relaunch the agent binary.
    pub fn spawn_agent(mut self, spec: AgentSpawn) -> Self {
        self.spawn_agent = Some(spec);
        self
    }

    pub fn build(self) -> Result<Service, ServiceError> {
        self.config.validate()?;
        let dir = StateDir::open_with(&self.config.state_dir, self.secret_wrap.clone())?;
        // Before reading the chain head: nothing else may append to it. Held
        // until the last task that has this handle, or the outbox, is gone.
        let lock = dir.try_lock()?;
        let dir = dir.holding(lock);
        let enrollment = Arc::new(dir.enrollment()?);
        let key = state::load_device_key(&dir)?;
        let clock: Arc<dyn Clock> = self.clock.unwrap_or_else(|| Arc::new(SystemClock::new()));
        let opts = ClientOptions {
            timeout: self.config.network.request_timeout(),
            ca_file: self.config.network.ca_file.clone(),
            ..ClientOptions::default()
        };
        let key_for_net = Arc::new(SigningKey::from_bytes(&key.to_bytes()));
        let client = enroll::device_client(
            &enrollment,
            key_for_net.clone(),
            clock.clone(),
            &opts,
            self.base_url,
        )?;
        // A root of trust that doesn't load turns updates off, never the
        // service: it is reported as an integrity failure at start.
        let mut updates_off: Option<String> = None;
        let mut root_tamper: Option<TamperSignal> = None;
        let updater = match self.updates.root.clone().or_else(packaged_update_root) {
            Some(root) => {
                let fetch = UpdateFetcher::new(client.base_url().clone(), &opts)
                    .map_err(|e| ServiceError::UpdateFetch(Box::new(e)))?;
                let installer = self.updates.installer.clone();
                let ask = installer.is_none() && self.updates.spec.is_none();
                let spec = self
                    .updates
                    .spec
                    .clone()
                    .unwrap_or_else(ClientSpec::this_machine);
                match ClientUpdater::new(dir.clone(), root, fetch, clock.clone(), spec, installer) {
                    // Not asked here: a package database can keep it waiting.
                    Ok(u) if ask => {
                        // Only the path: the lock isn't held for this.
                        let path = dir.path().to_owned();
                        Some(u.asking(Arc::new(move || Package::this_service(&path))))
                    }
                    Ok(u) => Some(u),
                    Err(e) => {
                        tracing::error!(error = %e, "the update root of trust doesn't load; running with updates off");
                        updates_off = Some(faro_ipc::status::short_reason(&format!(
                            "the update root of trust doesn't load: {e}"
                        )));
                        root_tamper = Some(TamperSignal::IntegrityFailure {
                            component: UPDATE_ROOT_UNUSABLE.into(),
                        });
                        None
                    }
                }
            }
            None => None,
        };
        let update_first_check = self.updates.first_check;
        // The endorsement is written by a run, after that run created the
        // outbox: with it there and the outbox gone, the event log was lost
        // or deleted. `Outbox::open` starts a fresh chain at seq 0; the
        // instance's head moves it on at first contact (and says so), but
        // the computer says so itself at once, online or not.
        let outbox_lost = !dir.path().join(faro_core::outbox::OUTBOX_FILE).exists()
            && dir.path().join(ENDORSEMENT_FILE).exists();
        if outbox_lost {
            tracing::error!(
                "the event log is missing from an approved computer; starting a new one"
            );
        }
        let outbox =
            faro_core::Outbox::open(dir.path(), &enrollment.instance_id, &enrollment.device_id)?;
        let head = outbox.head()?;
        let source = match self.source {
            Some(s) => s,
            None => default_source(&self.config)?,
        };
        let packaged_model = match self.classifier {
            Some(classifier) => crate::model::ModelLoad {
                classifier,
                tamper: None,
            },
            None => {
                let (path, required) = match self.model_manifest {
                    Some(p) => (Some(p), true),
                    None => (
                        crate::model::packaged_manifest(),
                        crate::model::model_required(),
                    ),
                };
                crate::model::load_classifier(path.as_deref(), required)
            }
        };
        let (packaged_domains, domains_tamper) = match self.domains {
            Some(categorizer) => (
                Some(artifacts::PackagedDomains {
                    categorizer,
                    version: None,
                }),
                None,
            ),
            None => match self
                .domains_manifest
                .or_else(artifacts::packaged_domains_manifest)
            {
                Some(p) => artifacts::load_packaged_domains(&p, artifacts::is_packaged_service()),
                None => (None, None),
            },
        };
        let start = Artifacts::start(
            ArtifactConfig {
                dir: dir.clone(),
                notices: self
                    .updates
                    .notices_dir
                    .clone()
                    .unwrap_or_else(|| artifacts::default_notices_dir(dir.path())),
                runtime: self
                    .updates
                    .model_runtime
                    .clone()
                    .or_else(crate::model::default_runtime),
            },
            packaged_model,
            packaged_domains,
        );
        let bundle_in_force = start.domains.clone();
        let mut detection = start_detection(&start, domains_tamper.as_ref());
        let mut model_tamper = start.tamper;
        model_tamper.extend(domains_tamper);
        model_tamper.extend(root_tamper);
        if outbox_lost {
            model_tamper.push(TamperSignal::IntegrityFailure {
                component: OUTBOX_MISSING.into(),
            });
        }
        let thresholds = crate::thresholds::build_use(self.config.dev_thresholds.as_ref());
        thresholds.log();
        detection.thresholds = thresholds.report();
        let detector_config = crate::thresholds::detector_config(&thresholds);
        let detector = Detector::new(&detector_config, start.classifier, start.domains)?;
        let artifacts = start.artifacts;
        if let Some(bundle) = bundle_in_force {
            // The block screen decides with the same bundle.
            artifacts.swaps().bundle().set(bundle);
        }
        let settings = state::settings_in_effect(&dir, self.config.member_settings.as_ref());
        let rng = match self.seed {
            Some(s) => rand::rngs::StdRng::seed_from_u64(s),
            None => rand::rngs::StdRng::from_entropy(),
        };
        let scheduler = Scheduler::new(
            SchedulerConfig {
                mean_secs: settings.capture_mean_secs(),
                ..SchedulerConfig::default()
            },
            rng,
        )?;
        let writer = EventWriter::new(
            key,
            enrollment.instance_id.clone(),
            enrollment.device_id.clone(),
            head,
            clock.clone(),
        );
        let (status, status_rx) = StatusTx::new();
        let updates = faro_ipc::status::UpdatesReport {
            enabled: updater.is_some(),
            disabled_reason: updater.is_none().then(|| {
                updates_off
                    .unwrap_or_else(|| "this build has no root of trust for updates".to_owned())
            }),
            ..Default::default()
        };
        status.update(|s| {
            s.model = Some(start.model_label);
            s.blocklist = start.blocklist_label;
            s.detection = detection;
            s.updates = updates;
            s.instance_name = Some(enrollment.instance_name.clone());
            s.instance_url = Some(enrollment.instance_url.clone());
        });
        let (control_tx, control_rx) = mpsc::channel(64);
        let gate = IdentityGate::new_open();
        let boot = self
            .boot_clock
            .unwrap_or_else(blocking::platform_boot_clock);
        let (blocker, block_links) = Blocker::load(BlockerParts {
            dir: dir.clone(),
            enrollment: enrollment.clone(),
            device_key: key_for_net.clone(),
            client: client.clone(),
            clock: clock.clone(),
            boot: boot.clone(),
            status: status.clone(),
            gate: gate.clone(),
            control: control_tx.clone(),
            tick: self.block_tick,
        })?;
        Ok(Service {
            config: self.config,
            outbox: OutboxHandle::new(outbox, dir.clone()),
            dir,
            enrollment,
            key: key_for_net,
            clock,
            client,
            source,
            detector,
            detector_config,
            scheduler,
            settings,
            writer,
            tick: self.tick,
            spawn_agent: self.spawn_agent,
            status,
            status_rx,
            control_tx,
            stopping: watch::Sender::new(false),
            control_rx,
            pokes: Pokes::default(),
            updater,
            update_first_check,
            model_tamper,
            artifacts,
            gate,
            boot,
            blocker,
            block_links,
            dns: self.dns,
            live_while: self.live_while,
        })
    }
}

/// The model and domain list the service starts with, for the status; when
/// there is none, why (the integrity failure reported for it, if any).
fn start_detection(
    start: &artifacts::Start,
    domains_tamper: Option<&TamperSignal>,
) -> faro_ipc::status::DetectionReport {
    let reason = |prefix: &str| {
        start
            .tamper
            .iter()
            .chain(domains_tamper)
            .find_map(|t| match t {
                TamperSignal::IntegrityFailure { component } if component.starts_with(prefix) => {
                    Some(component.clone())
                }
                _ => None,
            })
    };
    let (model, model_missing) = if start.classifier.info().name == "null" {
        let why = reason("image model").unwrap_or_else(|| {
            if crate::model::default_runtime().is_none() {
                "this build has no ONNX Runtime; rating from context signals only".to_owned()
            } else {
                "no image model installed; rating from context signals only".to_owned()
            }
        });
        (None, Some(why))
    } else {
        let a = status::artifact(&start.model_label, start.model_from_channel);
        (Some(a), None)
    };
    let (domains, domains_missing) = match &start.blocklist_label {
        Some(l) => (
            Some(status::artifact(l, start.blocklist_from_channel)),
            None,
        ),
        None => (
            None,
            Some(reason("domain list").unwrap_or_else(|| "no domain list installed".to_owned())),
        ),
    };
    faro_ipc::status::DetectionReport {
        model,
        model_missing,
        domains,
        domains_missing,
        thresholds: Default::default(),
    }
}

#[cfg(all(any(unix, windows), not(target_os = "android")))]
fn default_source(config: &Config) -> Result<Box<dyn FrameSource>, ServiceError> {
    let ping = Duration::from_secs(config.capture.agent_ping_secs);
    // `allowed_uids` are Unix uids; Windows has no such setting.
    #[cfg(unix)]
    let allowed = config.ipc.allowed_uids.iter().copied();
    #[cfg(windows)]
    let allowed = std::iter::empty();
    let source = crate::source::ipc::IpcFrameSource::new(&config.ipc.socket_path, allowed)
        .with_ping(ping, faro_ipc::DEFAULT_PING_TIMEOUT.min(ping))
        .with_code_requirement(config.ipc.effective_agent_requirement());
    // A Wayland session shared through the screen-cast portal has a
    // restore token, which the service keeps per account (LINUX.md §6.5).
    #[cfg(target_os = "linux")]
    let source = source.with_screen_cast_tokens(std::sync::Arc::new(
        crate::screen_cast::TokenFiles::new(&config.state_dir),
    ));
    // Refuse to start rather than run a service no agent can connect to
    // (or, worse, one any program can pose as the agent to).
    source
        .peer_policy()
        .map_err(ServiceError::AgentVerification)?;
    Ok(Box::new(source))
}

/// Android has no agent: its app injects an in-process source
/// (`crates/faro-android`).
#[cfg(not(all(any(unix, windows), not(target_os = "android"))))]
fn default_source(_config: &Config) -> Result<Box<dyn FrameSource>, ServiceError> {
    Err(ServiceError::NoFrameSource)
}

#[derive(Clone, Default)]
struct Pokes {
    upload: Arc<Notify>,
    heartbeat: Arc<Notify>,
    manifest: Arc<Notify>,
}

/// A built, not yet running service.
pub struct Service {
    config: Config,
    /// With the state lock ([`StateDir::holding`]).
    dir: StateDir,
    enrollment: Arc<Enrollment>,
    key: Arc<SigningKey>,
    clock: Arc<dyn Clock>,
    client: InstanceClient,
    outbox: OutboxHandle,
    source: Box<dyn FrameSource>,
    detector: Detector,
    detector_config: faro_detect::DetectorConfig,
    scheduler: Scheduler<rand::rngs::StdRng>,
    settings: MemberSettings,
    writer: EventWriter<Arc<dyn Clock>>,
    tick: Duration,
    spawn_agent: Option<AgentSpawn>,
    status: StatusTx,
    status_rx: watch::Receiver<ServiceStatus>,
    control_tx: mpsc::Sender<Control>,
    /// Set when it stops ([`ServiceSignals::stopping`]).
    stopping: watch::Sender<bool>,
    control_rx: mpsc::Receiver<Control>,
    pokes: Pokes,
    updater: Option<ClientUpdater>,
    update_first_check: Option<Duration>,
    /// The image model or domain list is missing, altered or unusable
    /// ([`crate::model::ModelLoad::tamper`], [`Artifacts::start`]), or the
    /// update root of trust doesn't load; reported at start.
    model_tamper: Vec<TamperSignal>,
    /// Models and blocklists from the update channel.
    artifacts: Artifacts,
    /// Shared by the network tasks.
    gate: IdentityGate,
    boot: Arc<dyn BootClock>,
    /// The block list task (runtime/blocking.rs), and what it publishes.
    blocker: Blocker,
    block_links: BlockLinks,
    /// The DNS filter (runtime/dns), if it runs.
    dns: Option<DnsSetup>,
    /// [`ServiceBuilder::live_while`].
    live_while: Option<watch::Receiver<bool>>,
}

impl Service {
    pub fn builder(config: Config) -> ServiceBuilder {
        ServiceBuilder::new(config)
    }

    pub fn enrollment(&self) -> &Enrollment {
        &self.enrollment
    }

    /// The block list in force, as the resolver (#317, #318) and the block
    /// screen (#319) enforce it. It changes only after the block list state
    /// is saved, and never to a loosening that still waits. The status
    /// ([`ServiceStatus::blocking`], `faro_ipc::status::BlockingReport`)
    /// says what waits.
    pub fn filter(&self) -> watch::Receiver<EffectiveFilter> {
        self.block_links.filter.clone()
    }

    /// The words and art the member chose for their own block screen
    /// (BLOCKING.md §9.1), for the list in force, or `None`: what an agent
    /// draws on the block screen. The current value is there to read when
    /// an agent connects (`borrow`), and it changes, after the block list
    /// state is saved, when a list with other words (or none) is taken.
    /// For the member's own block screen only: never report or log it.
    pub fn block_words(&self) -> watch::Receiver<Option<BlockWords>> {
        self.block_links.words.clone()
    }

    /// A handle for reporting things the OS tells the service about
    /// itself (the Windows service control handler), usable while
    /// [`Service::run`] runs.
    pub fn signals(&self) -> ServiceSignals {
        ServiceSignals {
            control: self.control_tx.clone(),
            stopping: self.stopping.subscribe(),
        }
    }

    /// Run on the current task until `shutdown` completes, then stop
    /// gracefully (`shutdown` event, partial report, final upload and a
    /// `shutting_down` heartbeat).
    pub async fn run(self, shutdown: impl Future<Output = ()> + Send) -> Result<(), ServiceError> {
        let Service {
            config,
            dir,
            enrollment,
            key,
            clock,
            client,
            outbox,
            source,
            detector,
            detector_config,
            scheduler,
            settings,
            writer,
            tick,
            spawn_agent,
            status,
            status_rx,
            control_tx,
            stopping: stop_tx,
            mut control_rx,
            pokes,
            updater,
            update_first_check,
            model_tamper,
            artifacts,
            gate,
            boot,
            blocker,
            block_links,
            dns,
            live_while,
        } = self;
        let swaps: Arc<Swaps> = artifacts.swaps();
        let dns_filter = block_links.filter.clone();
        tokio::pin!(shutdown);
        let stop_rx = stop_tx.subscribe();
        // Layer 2: the block screen's decisions, counts and bypass check.
        let layer_two = screen::LayerTwo::new(
            block_links.filter.clone(),
            block_links.words.clone(),
            swaps.clone(),
            clock.clone(),
            control_tx.clone(),
        );
        // Nothing is captured until the core runs and has a capture target
        // (after the endorsement): until it says otherwise, `idle`.
        let (hb_state_tx, hb_state_rx) = watch::channel(DeviceState::Idle);
        let heartbeater = Arc::new(Heartbeater {
            client: client.clone(),
            outbox: outbox.clone(),
            clock: clock.clone(),
            key: key.clone(),
            enrollment: enrollment.clone(),
            status: status.clone(),
            gate: gate.clone(),
            boot,
            blocking: block_links,
            control: Some(control_tx.clone()),
        });
        let uploader = Arc::new(Uploader {
            client: client.clone(),
            outbox: outbox.clone(),
            clock: clock.clone(),
            status: status.clone(),
            gate: gate.clone(),
            prune: PrunePolicy::default(),
            control: Some(control_tx.clone()),
            deferral: Default::default(),
            last_refused: Default::default(),
            refused_tamper: Default::default(),
        });
        let refresher = Arc::new(ManifestRefresher {
            client: client.clone(),
            outbox: outbox.clone(),
            enrollment: enrollment.clone(),
            status: status.clone(),
            gate: gate.clone(),
        });
        let mut tasks = JoinSet::new();
        tasks.spawn(layer_two.clone().run(stop_rx.clone()));
        let started_ms = clock.wall_ms();
        tasks.spawn(status::write_loop(
            dir.clone(),
            status_rx.clone(),
            clock.clone(),
            started_ms,
            stop_rx.clone(),
        ));
        let final_status = |status: &StatusTx| {
            status.update(|s| s.phase = Phase::Stopped);
            let last = status_rx.borrow().clone();
            if let Err(e) = status::write_status_file(&dir, &last, started_ms, clock.wall_ms()) {
                tracing::warn!(error = %e, "cannot write the status file");
            }
        };

        // The pin is checked before anything is sent; a transient failure
        // here is fine (the refresh loop re-checks).
        if let Err(e) = refresher.check_identity().await {
            tracing::warn!(error = %e, "could not confirm the instance identity at start");
        }
        // Updates run from the start, before activation too: a computer
        // waiting for its member's endorsement still gets fixes.
        if let Some(updater) = updater {
            tasks.spawn(updates::update_loop(
                updater,
                artifacts,
                update_first_check.unwrap_or_else(updates::default_first_check),
                config.updates.check_interval(),
                control_tx.clone(),
                status.clone(),
                stop_rx.clone(),
            ));
        }
        // Before the first heartbeat, whose answer it observes. It runs
        // before activation too: a pending device publishes its inbox key.
        tasks.spawn(blocker.run(stop_rx.clone()));
        // The DNS filter runs before activation too, so blocking holds
        // while a device waits for approval (BLOCKING.md §8.1).
        if let Some(setup) = dns {
            dns::spawn(
                dns::DnsParts {
                    setup,
                    dir: dir.clone(),
                    clock: clock.clone(),
                    filter: dns_filter,
                    swaps: swaps.clone(),
                    control: control_tx.clone(),
                    sink: layer_two.clone(),
                    status: status.clone(),
                },
                &mut tasks,
                stop_rx.clone(),
            );
        }
        tasks.spawn(heartbeat_loop(
            heartbeater.clone(),
            hb_state_rx,
            pokes.heartbeat.clone(),
            control_tx.clone(),
            config.network.heartbeat_interval(),
            stop_rx.clone(),
        ));

        // ---- activation --------------------------------------------------
        let bootstrapped = outbox.run(|o| o.manifest_checkpoint()).await?.is_some();
        if !bootstrapped {
            status.update(|s| s.phase = Phase::AwaitingEndorsement);
            let activation = activate_loop(
                &dir,
                &client,
                &enrollment,
                &key,
                &outbox,
                config.network.endorsement_poll_interval(),
            );
            tokio::select! {
                r = activation => r?,
                _ = &mut shutdown => {
                    tracing::info!("stopping before activation completed");
                    let _ = stop_tx.send(true);
                    let _ = tokio::time::timeout(
                        SHUTDOWN_HEARTBEAT,
                        heartbeater.send(DeviceState::ShuttingDown),
                    )
                    .await;
                    finish(tasks).await;
                    final_status(&status);
                    return Ok(());
                }
            }
        }
        status.update(|s| s.phase = Phase::Running);

        // ---- running -----------------------------------------------------
        let (src_cmd_tx, src_cmd_rx) = mpsc::channel::<SourceCommand>(8);
        let (src_ev_tx, src_ev_rx) = mpsc::channel::<SourceEvent>(64);
        tracing::info!(source = source.name(), "starting capture driver");
        let capture_permission = source.capture_permission();
        let (feed_tx, feed_rx) = watch::channel(None);
        tasks.spawn(status::feed_loop(
            status_rx.clone(),
            feed_tx,
            clock.clone(),
            started_ms,
            stop_rx.clone(),
        ));
        let mut source_task = tokio::spawn(source.run(SourceIo {
            commands: src_cmd_rx,
            events: src_ev_tx,
            status: feed_rx,
            // An agent's reach out goes out on the device client, once.
            reach_out: Some(net::reach_out(client.clone(), gate.clone())),
            block_screen: Some(layer_two.clone()),
        }));
        if let Some(spec) = spawn_agent {
            #[cfg(not(target_os = "android"))]
            tasks.spawn(spawn::supervise(spec, stop_rx.clone()));
            // No agent process to launch: the capture side is in-process.
            #[cfg(target_os = "android")]
            tracing::warn!(program = %spec.program.display(), "agent spawning is desktop only; ignored");
        }
        {
            let up = uploader.clone();
            tasks.spawn(periodic(
                config.network.upload_interval(),
                pokes.upload.clone(),
                stop_rx.clone(),
                move || {
                    let up = up.clone();
                    async move { upload_pass(&up).await }
                },
            ));
        }
        {
            let up = uploader.clone();
            tasks.spawn(periodic(
                PRUNE_EVERY,
                Arc::new(Notify::new()),
                stop_rx.clone(),
                move || {
                    let up = up.clone();
                    async move {
                        up.prune().await;
                        true
                    }
                },
            ));
        }
        // Hints that bring the block list and manifest checks forward. On
        // Android only while the screen is on (`live_while`): a socket held
        // open while it is off would keep the radio awake.
        if cfg!(not(target_os = "android")) || live_while.is_some() {
            tasks.spawn(live::run(
                client.clone(),
                gate.clone(),
                live::LivePokes {
                    block_list: pokes.heartbeat.clone(),
                    manifest: pokes.manifest.clone(),
                },
                live_while,
                stop_rx.clone(),
            ));
        }
        {
            let r = refresher.clone();
            tasks.spawn(periodic(
                config.network.manifest_refresh_interval(),
                pokes.manifest.clone(),
                stop_rx.clone(),
                move || {
                    let r = r.clone();
                    async move {
                        let id = r.check_identity().await;
                        let m = r.refresh().await;
                        match (&id, &m) {
                            (Err(e), _) | (Ok(()), Err(e)) => {
                                tracing::info!(error = %e, "manifest refresh failed; will retry");
                                false
                            }
                            _ => true,
                        }
                    }
                },
            ));
        }

        let mut core = Core::new(CoreParts {
            clock: clock.clone(),
            enrollment: enrollment.clone(),
            state_dir: dir.clone(),
            writer,
            outbox: outbox.clone(),
            detector,
            detector_config,
            scheduler,
            settings,
            utc_offset_minutes: config.report.utc_offset_minutes,
            supervisor: supervisor::Supervisor::new(
                config.capture.agent_kill_threshold,
                config.capture.agent_kill_window_secs,
            ),
            capture_failure_threshold: config.capture.capture_failure_threshold,
            capture_permission,
            source_tx: src_cmd_tx,
            hb_state: hb_state_tx,
            upload_poke: pokes.upload.clone(),
            status: status.clone(),
            swaps,
        });
        core.startup().await;
        for sig in model_tamper {
            core.signal(sig).await;
        }
        pokes.upload.notify_one();

        let mut ticker = tokio::time::interval(tick);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut src_ev_rx = Some(src_ev_rx);
        let mut capture_stopped = false;
        enum Step {
            Stop,
            Source(Option<SourceEvent>),
            Control(Option<Control>),
            Tick,
        }
        loop {
            let step = tokio::select! {
                _ = &mut shutdown => Step::Stop,
                ev = recv_opt(&mut src_ev_rx) => Step::Source(ev),
                c = control_rx.recv() => Step::Control(c),
                _ = ticker.tick() => Step::Tick,
            };
            match step {
                Step::Stop => break,
                Step::Source(Some(ev)) => core.on_source(ev).await,
                Step::Source(None) => {
                    // Never while the service runs. Report it, then stop in
                    // order and exit with an error: launchd (`KeepAlive`)
                    // and the Service Control Manager (recovery actions)
                    // start the service again, capture side and all.
                    tracing::error!("capture driver stopped unexpectedly; stopping the service so it is restarted");
                    core.source_gone().await;
                    capture_stopped = true;
                    break;
                }
                Step::Control(Some(c)) => core.on_control(c).await,
                // We hold a sender ourselves, so this can't happen.
                Step::Control(None) => {}
                Step::Tick => core.tick().await,
            }
        }

        // ---- graceful shutdown -------------------------------------------
        tracing::info!("shutting down");
        let _ = stop_tx.send(true);
        core.shutdown().await;
        match tokio::time::timeout(Duration::from_secs(3), &mut source_task).await {
            Ok(Err(e)) if e.is_panic() => tracing::error!("the capture driver panicked"),
            Ok(_) => {}
            Err(_) => source_task.abort(),
        }
        drop(core);
        match tokio::time::timeout(SHUTDOWN_FLUSH, uploader.drain()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!(error = ?e, "final upload incomplete; events stay queued"),
            Err(_) => tracing::warn!("final upload timed out; events stay queued"),
        }
        if let Ok(Err(e)) = tokio::time::timeout(
            SHUTDOWN_HEARTBEAT,
            heartbeater.send(DeviceState::ShuttingDown),
        )
        .await
        {
            tracing::warn!(error = ?e, "could not send the shutting-down heartbeat");
        }
        finish(tasks).await;
        final_status(&status);
        if capture_stopped {
            return Err(ServiceError::CaptureStopped);
        }
        Ok(())
    }

    /// Spawn on the current Tokio runtime and return a control handle.
    pub fn spawn(self) -> ServiceHandle {
        let control = self.control_tx.clone();
        let status = self.status_rx.clone();
        let filter = self.filter();
        let words = self.block_words();
        let pokes = self.pokes.clone();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let join = tokio::spawn(self.run(async move {
            let _ = stop_rx.await;
        }));
        ServiceHandle {
            control,
            stop: Some(stop_tx),
            join,
            status,
            pokes,
            filter,
            words,
        }
    }
}

async fn recv_opt(rx: &mut Option<mpsc::Receiver<SourceEvent>>) -> Option<SourceEvent> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

async fn finish(mut tasks: JoinSet<()>) {
    let drain = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(Duration::from_secs(3), drain)
        .await
        .is_err()
    {
        tasks.abort_all();
    }
}

async fn upload_pass(up: &Uploader) -> bool {
    match up.drain().await {
        Ok(()) | Err(UploadStop::Gated) => true,
        Err(UploadStop::Client(e)) if e.is_pending_endorsement() => true,
        Err(UploadStop::Deferred(left)) => {
            tracing::debug!(
                left_secs = left.as_secs(),
                "upload deferred at the instance's request"
            );
            false
        }
        Err(UploadStop::Client(e)) => {
            tracing::info!(error = %e, "upload failed; events stay queued");
            false
        }
        Err(UploadStop::Outbox(e)) => {
            tracing::error!(error = %e, "outbox error during upload");
            false
        }
    }
}

async fn heartbeat_loop(
    hb: Arc<Heartbeater>,
    mut state_rx: watch::Receiver<DeviceState>,
    poke: Arc<Notify>,
    control: mpsc::Sender<Control>,
    every: Duration,
    mut stop: watch::Receiver<bool>,
) {
    let mut backoff = Backoff::new(Duration::from_secs(2), every);
    let mut wait = Duration::ZERO;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = poke.notified() => {}
            r = state_rx.changed() => if r.is_err() { return },
            _ = stop.wait_for(|s| *s) => return,
        }
        if *stop.borrow() {
            return;
        }
        let state = *state_rx.borrow_and_update();
        match hb.send(state).await {
            Ok(resp) => {
                backoff.reset();
                let _ = control.try_send(Control::ServerTime {
                    local_wall_ms: hb.clock.wall_ms(),
                    server_time_ms: resp.server_time_ms,
                });
                if let Some(zone) = resp.report_time_zone.clone() {
                    let _ = control.try_send(Control::ReportZone(zone));
                }
                // Follow the instance's suggestion within sane bounds.
                let suggested = Duration::from_secs(resp.next_in_secs.clamp(60, 900));
                wait = suggested.min(every);
            }
            Err(UploadStop::Gated) => wait = every,
            Err(e) => {
                wait = backoff.next_delay().min(every);
                tracing::info!(error = ?e, retry_in = ?wait, "heartbeat failed");
            }
        }
    }
}

/// Wait for the member's endorsement, verify it, and bootstrap the outbox
/// from the endorsement's manifest anchor. Retries until it succeeds; a
/// forged endorsement or a manifest below the anchor is refused and waited
/// out, never accepted.
async fn activate_loop(
    dir: &StateDir,
    client: &InstanceClient,
    enrollment: &Enrollment,
    key: &SigningKey,
    outbox: &OutboxHandle,
    poll: Duration,
) -> Result<(), ServiceError> {
    tracing::info!(
        fingerprint = %enroll::key_fingerprint(&key.public()),
        "waiting for the member to endorse this device"
    );
    let mut backoff = Backoff::new(poll, Duration::from_secs(300));
    loop {
        let r = activate_once(dir, client, enrollment, key, outbox).await;
        let delay = match r {
            Ok(true) => return Ok(()),
            Ok(false) => {
                backoff.reset();
                poll
            }
            Err(EnrollError::DeviceRemoved) => return Err(ServiceError::DeviceRemoved),
            Err(EnrollError::Client(e)) if e.is_transient() => backoff.next_delay(),
            Err(e) => {
                tracing::warn!(error = %e, "activation refused; waiting for a valid endorsement and manifest");
                backoff.next_delay().max(poll)
            }
        };
        tokio::time::sleep(delay).await;
    }
}

/// `Ok(true)` once bootstrapped, `Ok(false)` while still pending.
async fn activate_once(
    dir: &StateDir,
    client: &InstanceClient,
    enrollment: &Enrollment,
    key: &SigningKey,
    outbox: &OutboxHandle,
) -> Result<bool, EnrollError> {
    let signed = match enroll::poll_endorsement(client, enrollment, &key.public()).await? {
        EndorsementPoll::Pending => return Ok(false),
        EndorsementPoll::Endorsed(s) => *s,
    };
    let endorsement = enroll::verify_endorsement(&signed, enrollment, &key.public())?;
    dir.write_json(ENDORSEMENT_FILE, &signed)?;
    let manifest = client.recipient_manifest(&enrollment.member_id).await?;
    let e = enrollment.clone();
    let set = outbox
        .run(move |o| {
            if o.manifest_checkpoint()?.is_some() {
                return o
                    .current_recipients(&e.member_sign_pubkey, &e.member_id)?
                    .ok_or(OutboxError::NotBootstrapped);
            }
            enroll::bootstrap_from_endorsement(o, &manifest, &e, &endorsement)
        })
        .await?;
    tracing::info!(
        version = set.manifest_ref().version,
        allies = set.allies().len(),
        "device endorsed; recipient manifest bootstrapped"
    );
    Ok(true)
}

/// Reports OS-level tamper evidence to a running [`Service`]
/// ([`Service::signals`]). Cheap to clone.
#[derive(Debug, Clone)]
pub struct ServiceSignals {
    control: mpsc::Sender<Control>,
    stopping: watch::Receiver<bool>,
}

impl ServiceSignals {
    /// Returns once the service stops or has stopped, for whatever reason:
    /// it was asked to, or its capture side ended and it is to be started
    /// again. The last uploads can still take a while after that.
    pub async fn stopping(&self) {
        // An error: the service is gone.
        let _ = self.stopping.clone().wait_for(|s| *s).await;
    }

    /// The system clock was set: check it against the monotonic clock now
    /// (`ClockManipulation`, §3.7).
    pub fn clock_changed(&self) {
        let _ = self.control.try_send(Control::ClockChanged);
    }

    /// An active tamper signal from outside the core, for example Faro's
    /// own files changing (`IntegrityFailure`).
    ///
    /// Returns whether the core's queue took it; if not (it is full), the
    /// caller should report the same signal again later.
    pub fn tamper(&self, signal: TamperSignal) -> bool {
        self.tamper_in(signal, None)
    }

    /// As [`Self::tamper`], about the sessions of the account named
    /// `account`, as events carry it (§3.6).
    pub fn tamper_in(&self, signal: TamperSignal, account: Option<String>) -> bool {
        let control = match account {
            Some(a) => Control::AccountTamper(signal, a),
            None => Control::Tamper(signal),
        };
        self.control.try_send(control).is_ok()
    }

    /// Events from a DNS filter that runs outside the service (Android's
    /// VPN: bursts and `blocked_summary` buckets, see
    /// [`dns::dns_event_bodies`]), committed in order. Returns how many the
    /// core took, from the front; the caller keeps the rest and offers them
    /// again. `0` if the queue is full, the service is gone or the core
    /// didn't answer in time.
    pub async fn dns_events(&self, bodies: Vec<faro_proto::body::EventBody>) -> usize {
        let (tx, rx) = oneshot::channel();
        if self
            .control
            .try_send(Control::DnsEvents(bodies, tx))
            .is_err()
        {
            return 0;
        }
        tokio::time::timeout(Duration::from_secs(30), rx)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(0)
    }
}

/// Controls a service started with [`Service::spawn`].
pub struct ServiceHandle {
    control: mpsc::Sender<Control>,
    stop: Option<oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<Result<(), ServiceError>>,
    status: watch::Receiver<ServiceStatus>,
    pokes: Pokes,
    filter: watch::Receiver<EffectiveFilter>,
    words: watch::Receiver<Option<BlockWords>>,
}

impl ServiceHandle {
    /// [`Service::filter`].
    pub fn filter(&self) -> watch::Receiver<EffectiveFilter> {
        self.filter.clone()
    }

    /// [`Service::block_words`].
    pub fn block_words(&self) -> watch::Receiver<Option<BlockWords>> {
        self.words.clone()
    }

    /// The latest status.
    pub fn status(&self) -> ServiceStatus {
        self.status.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<ServiceStatus> {
        self.status.clone()
    }

    /// Wait until `pred` holds for the status (or the service stops).
    pub async fn wait_for(&self, mut pred: impl FnMut(&ServiceStatus) -> bool) -> ServiceStatus {
        let mut rx = self.status.clone();
        let found = rx
            .wait_for(|s| pred(s) || s.phase == Phase::Stopped)
            .await
            .map(|s| s.clone());
        found.unwrap_or_else(|_| self.status())
    }

    /// Upload queued events and reports now.
    pub fn upload_now(&self) {
        self.pokes.upload.notify_one();
    }

    /// Send a heartbeat now.
    pub fn heartbeat_now(&self) {
        self.pokes.heartbeat.notify_one();
    }

    /// Re-check the instance identity and fetch the recipient manifest now.
    pub fn refresh_manifest_now(&self) {
        self.pokes.manifest.notify_one();
    }

    /// Member pause (allies get a `paused` event). Returns whether it
    /// started: not if the `paused` event couldn't be committed. It ends by
    /// itself after the request's duration, at most
    /// [`MAX_PAUSE`](MAX_PAUSE), or at a restart.
    pub async fn pause(&self, req: PauseRequest) -> bool {
        self.set_pause(Some(req)).await
    }

    /// End a member pause (allies get a `resumed` event).
    pub async fn resume(&self) {
        self.set_pause(None).await;
    }

    async fn set_pause(&self, req: Option<PauseRequest>) -> bool {
        let (tx, rx) = oneshot::channel();
        if self.control.send(Control::SetPause(req, tx)).await.is_err() {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    /// Apply new member settings; allies get a `settings_change` event.
    /// Returns false if the change could not be recorded (and was not
    /// applied).
    pub async fn update_settings(&self, settings: MemberSettings) -> bool {
        let (tx, rx) = oneshot::channel();
        if self
            .control
            .send(Control::UpdateSettings(settings, tx))
            .await
            .is_err()
        {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    /// Seal the report for the period so far and queue it.
    pub async fn close_report(&self) -> bool {
        let (tx, rx) = oneshot::channel();
        if self.control.send(Control::CloseReport(tx)).await.is_err() {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    /// Stop gracefully and wait for the service to finish.
    pub async fn shutdown(mut self) -> Result<(), ServiceError> {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        self.join
            .await
            .map_err(|e| ServiceError::Join(e.to_string()))?
    }
}
