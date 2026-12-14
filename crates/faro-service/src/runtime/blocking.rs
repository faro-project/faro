//! The member's block list on this computer (docs/BLOCKING.md §6, §7): the
//! inbox key, fetching and applying the list on the delay clock, and the
//! effective filter the resolver and the block screen read.
//!
//! One [`Blocker`] task per service owns the device's one
//! [`DelayClock`](faro_core::DelayClock) (inside its
//! [`BlockState`]), so no time is ever credited twice.
//!
//! ```text
//!  heartbeat ── BlockMsg::Heartbeat (server time, list version) ─▶ Blocker ──▶ blocking.json
//!  ticker (every minute) ──────────────────────────────────────▶   │  ├─ GET  /v1/devices/self/block-list
//!                                                                  │  └─ PUT  /v1/devices/self/inbox-key
//!                         Control::BlockEvents ◀───────────────────┤
//!  core: seals settings_change events, answers what it committed ──┘
//!  watch: EffectiveFilter (resolver #317/#318, block screen #319), block_list_applied (heartbeat),
//!         BlockWords (the member's words on their own block screen, BLOCKING.md §9.1)
//! ```
//!
//! # The rules it keeps
//!
//! * **Observe before every step, one step per observation.** Every
//!   [`Observation`] (the boot clock, the wall clock, and the instance's time
//!   when one is to hand) goes to exactly one step of the state: the minute
//!   tick, the heartbeat answer, the inbox key answer, or the fetched list.
//!   For each request the boot clock is read before sending
//!   ([`InstanceTime::sent_boot_ms`]) and the answer's time (the heartbeat's
//!   `server_time_ms`, or the `Date` header) is observed before acting on
//!   what it carries.
//! * **Saved after every step**, the clock, the waiting unblocks, their
//!   events, the choices in force and the signed list together in
//!   [`BLOCK_STATE_FILE`], one atomic write. The tick runs every minute, so
//!   the state is saved at least every minute.
//! * **The effective filter changes only after the save.** A crash never
//!   leaves a filter that blocks less than the saved state.
//! * **Events at least once.** A step's `settings_change` events stay in the
//!   saved state until the core says they are in the outbox. A crash between
//!   the outbox commit and the next save sends one again; one is never lost.
//!   The request of an unblock is `urgent`, every other event `normal`
//!   ([`event_urgency`]).
//! * **The inbox key** is made once, next to the device key, and published
//!   at every start (the instance replaces a key only with a newer one) and
//!   again when a list arrives that this device can't open.
//! * **The list in force is asked for once more after a start.** A build
//!   from before 0.8.0 kept no block screen: it took a list, dropped the
//!   member's words and picture that came with it, and saved the list
//!   alone. A newer build that starts on that state holds the latest
//!   version, so nothing would fetch it again, and the member's screen
//!   would stay plain until their next save. So once per start, when the
//!   heartbeat names the very version in force, the list is fetched again:
//!   the same list changes nothing but gives its screen to a state without
//!   one ([`BlockState::accept_sealed`]). It is asked whether or not a
//!   screen is held, so the instance learns nothing from it.
//! * **Deleting the state is reported.** `blocking.json` is written before
//!   the inbox key exists, so a missing or unreadable one beside an inbox
//!   key means it was removed or edited, which would drop every waiting
//!   unblock's wait: an `integrity_failure`.

use super::core::Control;
use super::net::IdentityGate;
use super::status::StatusTx;
use crate::backoff::Backoff;
use crate::client::InstanceClient;
use crate::state::{
    Enrollment, StateDir, StateError, BLOCK_STATE_FILE, INBOX_KEY_DOC_FILE, INBOX_KEY_FILE,
    MAX_BLOCK_STATE_FILE,
};
use faro_client::block::{inbox_key, is_stale_inbox_key};
use faro_core::blocklist::{Accepted, BlockListRefusal, BlockState, Pins};
use faro_core::clock::Clock;
use faro_core::loosening::{EventRequest, InstanceTime, Observation};
use faro_crypto::{verify_signed, EncryptionKeypair, SigningKey};
use faro_detect::Category;
use faro_dnsfilter::FilterConfig;
use faro_ipc::status::{short_reason, BlockingReport, WaitingUnblock};
use faro_platform::BootClock;
use faro_proto::api::DeviceInboxKeyUpload;
use faro_proto::block::setting;
use faro_proto::body::TamperSignal;
use faro_proto::Urgency;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use zeroize::Zeroizing;

/// How often the delay clock is observed and what is due applied.
pub const BLOCK_TICK: Duration = Duration::from_secs(60);
/// After a list was refused, the same version isn't fetched again for this
/// long (a newer one is fetched at once).
const REFUSED_RETRY: Duration = Duration::from_secs(3600);
/// How long publishing the inbox key backs off, at most.
const PUBLISH_BACKOFF_MAX: Duration = Duration::from_secs(3600);

/// The urgency of a block list's `settings_change`: `urgent` for the event
/// that tells allies an unblock was asked for, `normal` for taking effect,
/// cancelling and every tightening (BLOCKING.md §7, §12; PROTOCOL.md §12.5).
pub fn event_urgency(e: &EventRequest) -> Urgency {
    e.suggested_urgency()
}

/// What the resolver (#317, #318) and the block screen (#319) enforce: the
/// choices in force now (never a loosening still waiting), as
/// `faro_dnsfilter` takes them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectiveFilter {
    /// Categories, sites, allowed sites and the instance's host. A category
    /// this build doesn't know is left out; one the domain bundle doesn't
    /// have is the resolver's to drop.
    pub config: FilterConfig,
    /// The list version it comes from; `None` until the first list, when
    /// nothing is blocked.
    pub list_version: Option<u64>,
}

/// The words and art the member chose for their own block screen
/// (BLOCKING.md §9.1, PROTOCOL.md §12.6), for the list in force: what an
/// agent draws under "Words you chose for this moment". Only from a screen
/// that verified under the pinned member key and was made for that list
/// (`faro_core::blocklist::BlockState::screen`).
///
/// It is the member's own voice: it goes to their block screen and nowhere
/// else, never into a report, an event, the status or a log. `Debug`
/// leaves the passage out for that reason.
#[derive(Clone, PartialEq, Eq)]
pub struct BlockWords {
    /// The words in full, one line, at most 600 characters; may be empty
    /// when the member chose only art.
    pub passage: String,
    /// Shown under the passage (`1 Corinthians 10:13`); may be empty.
    pub reference: String,
    /// Shown after the reference (`BSB`); may be empty.
    pub source: String,
    /// The art set's name (`faro_proto::screen::ArtSet::from_name`; one this
    /// build doesn't know is no picture).
    pub art: String,
}

impl std::fmt::Debug for BlockWords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockWords")
            .field("passage_chars", &self.passage.chars().count())
            .field("art", &self.art)
            .finish_non_exhaustive()
    }
}

impl BlockWords {
    fn of(state: &BlockState) -> Option<BlockWords> {
        state.screen().map(|s| BlockWords {
            passage: s.passage.clone(),
            reference: s.reference.clone(),
            source: s.source.clone(),
            art: s.art.clone(),
        })
    }
}

/// What the network tasks tell the blocker.
#[derive(Debug, Clone)]
pub enum BlockMsg {
    /// A heartbeat was answered.
    Heartbeat {
        /// The boot clock read just before it was sent.
        sent_boot_ms: u64,
        server_time_ms: i64,
        /// `HeartbeatResponse::block_list_version`.
        block_list_version: Option<u64>,
    },
}

/// The blocker's outputs, for the rest of the service.
#[derive(Clone)]
pub struct BlockLinks {
    /// To the blocker.
    pub tx: mpsc::Sender<BlockMsg>,
    /// The version to put in heartbeats as `block_list_applied`.
    pub applied: watch::Receiver<Option<u64>>,
    pub filter: watch::Receiver<EffectiveFilter>,
    /// The member's words for the list in force, or `None`. Changes only
    /// after the block list state is saved, like `filter`.
    pub words: watch::Receiver<Option<BlockWords>>,
}

/// What the blocker needs.
pub struct BlockerParts {
    pub dir: StateDir,
    pub enrollment: Arc<Enrollment>,
    pub device_key: Arc<SigningKey>,
    pub client: InstanceClient,
    pub clock: Arc<dyn Clock>,
    pub boot: Arc<dyn BootClock>,
    pub status: StatusTx,
    pub gate: IdentityGate,
    pub control: mpsc::Sender<Control>,
    pub tick: Duration,
}

/// The block list task (module docs).
pub struct Blocker {
    p: BlockerParts,
    pins: Pins,
    instance_host: Option<String>,
    state: BlockState,
    inbox: EncryptionKeypair,
    inbox_doc: DeviceInboxKeyUpload,
    published: bool,
    next_publish: Instant,
    publish_backoff: Backoff,
    /// The latest version the instance named.
    latest: Option<u64>,
    /// A version refused, and when.
    refused: Option<(u64, Instant)>,
    next_fetch: Instant,
    /// Whether the instance answered, since this start, when asked for the
    /// list (module docs: the list in force is asked for once more).
    fetched: bool,
    warning: Option<String>,
    /// Events handed to the core and not answered yet.
    in_flight: Option<(BTreeSet<String>, oneshot::Receiver<BTreeSet<String>>)>,
    /// Tamper found while loading, reported once the task runs.
    tamper: Vec<TamperSignal>,
    rx: mpsc::Receiver<BlockMsg>,
    applied_tx: watch::Sender<Option<u64>>,
    filter_tx: watch::Sender<EffectiveFilter>,
    words_tx: watch::Sender<Option<BlockWords>>,
}

fn new_id() -> String {
    hex::encode(faro_crypto::random_bytes::<16>())
}

impl Blocker {
    /// Load (or make) the inbox key and the block list state. Nothing is
    /// sent until [`Blocker::run`].
    pub fn load(p: BlockerParts) -> Result<(Blocker, BlockLinks), StateError> {
        let e = &p.enrollment;
        let pins = Pins {
            instance_id: e.instance_id.clone(),
            member_id: e.member_id.clone(),
            member_sign_pubkey: e.member_sign_pubkey,
            device_id: e.device_id.clone(),
        };
        let mut tamper = Vec::new();
        let had_inbox = p.dir.exists(INBOX_KEY_DOC_FILE);
        let state = match p
            .dir
            .read_json_within::<BlockState>(BLOCK_STATE_FILE, MAX_BLOCK_STATE_FILE)
        {
            Ok(Some(mut s)) => match s.verify(&pins) {
                Ok(()) => Some(s),
                Err(err) => {
                    tracing::error!(error = %err, "the stored block list doesn't verify; starting over");
                    tamper.push(integrity(
                        "block list state: the stored list doesn't verify",
                    ));
                    None
                }
            },
            Ok(None) => {
                if had_inbox {
                    tracing::error!("the block list state is missing; starting over");
                    tamper.push(integrity("block list state: missing"));
                }
                None
            }
            Err(err) => {
                tracing::error!(error = %err, "the block list state is unreadable; starting over");
                tamper.push(integrity("block list state: unreadable"));
                None
            }
        };
        let mut state = match state {
            Some(s) => s,
            None => {
                let s = BlockState::new();
                // Written before the inbox key, so the key without the state
                // means the state was removed (module docs).
                p.dir.write_json(BLOCK_STATE_FILE, &s)?;
                s
            }
        };
        // This is the only sender, and nothing is in flight yet.
        state.release_all();
        let inbox = load_inbox_key(&p.dir)?;
        let inbox_doc = load_inbox_doc(&p.dir, e, &p.device_key, &inbox, p.clock.wall_ms())?;
        let instance_host = url::Url::parse(&e.instance_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned));
        let (tx, rx) = mpsc::channel(16);
        let (applied_tx, applied) = watch::channel(state.applied_version());
        let (filter_tx, filter) = watch::channel(effective(&state, instance_host.clone()));
        let (words_tx, words) = watch::channel(BlockWords::of(&state));
        let now = Instant::now();
        let b = Blocker {
            p,
            pins,
            instance_host,
            state,
            inbox,
            inbox_doc,
            published: false,
            next_publish: now,
            publish_backoff: Backoff::new(Duration::from_secs(5), PUBLISH_BACKOFF_MAX),
            latest: None,
            refused: None,
            next_fetch: now,
            fetched: false,
            warning: None,
            in_flight: None,
            tamper,
            rx,
            applied_tx,
            filter_tx,
            words_tx,
        };
        b.report();
        Ok((
            b,
            BlockLinks {
                tx,
                applied,
                filter,
                words,
            },
        ))
    }

    /// Run until `stop` flips.
    pub async fn run(mut self, mut stop: watch::Receiver<bool>) {
        for sig in std::mem::take(&mut self.tamper) {
            if self.p.control.try_send(Control::Tamper(sig)).is_err() {
                tracing::error!("cannot report the block list state's tamper");
            }
        }
        let mut ticker = tokio::time::interval(self.p.tick);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        enum Wake {
            Stop,
            Tick,
            Msg(Option<BlockMsg>),
            Committed((BTreeSet<String>, Option<BTreeSet<String>>)),
        }
        loop {
            let wake = tokio::select! {
                _ = stop.wait_for(|s| *s) => Wake::Stop,
                _ = ticker.tick() => Wake::Tick,
                m = self.rx.recv() => Wake::Msg(m),
                r = in_flight(&mut self.in_flight) => Wake::Committed(r),
            };
            match wake {
                Wake::Stop | Wake::Msg(None) => {
                    // A last observation, saved, so a restart within this
                    // boot loses nothing. Events wait for the next start.
                    self.step(None);
                    self.save();
                    return;
                }
                Wake::Tick => self.on_tick().await,
                Wake::Msg(Some(m)) => self.on_msg(m).await,
                Wake::Committed(r) => self.on_committed(r),
            }
        }
    }

    /// The clocks right now, with the instance's time if this follows an
    /// answer from it.
    fn observe(&self, instance: Option<InstanceTime>) -> Observation {
        let r = self.p.boot.read();
        Observation {
            boot_id: r.boot_id,
            boot_ms: r.boot_ms,
            wall_ms: self.p.clock.wall_ms(),
            instance,
        }
    }

    /// One step with nothing else to do: credit and apply what is due.
    fn step(&mut self, instance: Option<InstanceTime>) {
        let obs = self.observe(instance);
        if self.state.tick(&obs, &mut new_id) {
            tracing::info!("a waiting unblock took effect");
        }
    }

    async fn on_tick(&mut self) {
        self.step(None);
        self.after_step();
        if !self.published && Instant::now() >= self.next_publish {
            self.publish().await;
        }
        if self.wants_fetch() {
            self.fetch().await;
        }
    }

    async fn on_msg(&mut self, m: BlockMsg) {
        match m {
            BlockMsg::Heartbeat {
                sent_boot_ms,
                server_time_ms,
                block_list_version,
            } => {
                self.step(Some(InstanceTime {
                    instance_ms: server_time_ms,
                    sent_boot_ms,
                }));
                self.after_step();
                if block_list_version != self.latest {
                    self.latest = block_list_version;
                    self.next_fetch = Instant::now();
                }
                if self.wants_fetch() {
                    self.fetch().await;
                }
            }
        }
    }

    /// The instance holds a newer list than this device enforces, and it
    /// isn't one just refused; or it holds the one in force, which hasn't
    /// been asked for since this start (module docs).
    fn wants_fetch(&self) -> bool {
        let Some(latest) = self.latest else {
            return false;
        };
        let applied = self.state.applied_version();
        let newer = applied.is_none_or(|v| v < latest);
        let once_more = !self.fetched && applied == Some(latest);
        if !newer && !once_more {
            return false;
        }
        if Instant::now() < self.next_fetch {
            return false;
        }
        match self.refused {
            Some((v, at)) => latest > v || at.elapsed() >= REFUSED_RETRY,
            None => true,
        }
    }

    async fn fetch(&mut self) {
        if !self.p.gate.is_open() {
            return;
        }
        self.next_fetch = Instant::now() + self.p.tick;
        let sent = self.p.boot.read().boot_ms;
        let dated = match self.p.client.device_block_list().await {
            Ok(Some(d)) => d,
            Ok(None) => {
                self.fetched = true;
                tracing::info!("the instance has no block list for this member");
                return;
            }
            Err(e) if e.is_pending_endorsement() => {
                self.fetched = true;
                return;
            }
            Err(e) => {
                tracing::info!(error = %e, "cannot fetch the block list; will retry");
                return;
            }
        };
        self.fetched = true;
        let instance = dated.date_ms.map(|instance_ms| InstanceTime {
            instance_ms,
            sent_boot_ms: sent,
        });
        let obs = self.observe(instance);
        let sealed = dated.value;
        match self
            .state
            .accept_sealed(&obs, &sealed, &self.pins, &self.inbox, &mut new_id)
        {
            Ok(Accepted::Advanced { list, result }) => {
                tracing::info!(
                    version = list.version,
                    blocked_now = result.applied_now.len(),
                    waiting = result.waiting.len(),
                    unblocked_now = result.loosened_now.len(),
                    cancelled = result.superseded.len(),
                    "applied a new block list"
                );
                self.warning = None;
                self.refused = None;
            }
            Ok(Accepted::Unchanged) => {}
            Err(refusal) => {
                tracing::warn!(error = %refusal, version = sealed.version,
                    "refused the instance's block list; keeping the one in force");
                if refusal == BlockListRefusal::NotSealedToThisDevice {
                    // The member's browser doesn't have this key (yet).
                    self.published = false;
                    self.next_publish = Instant::now();
                }
                self.warning = Some(short_reason(&refusal.to_string()));
                self.refused = Some((sealed.version, Instant::now()));
            }
        }
        self.after_step();
        if !self.published {
            self.publish().await;
        }
    }

    async fn publish(&mut self) {
        if !self.p.gate.is_open() {
            return;
        }
        let sent = self.p.boot.read().boot_ms;
        match self.p.client.put_inbox_key(&self.inbox_doc).await {
            Ok(date) => {
                tracing::info!("inbox key published");
                self.published = true;
                self.publish_backoff.reset();
                self.step(date.map(|instance_ms| InstanceTime {
                    instance_ms,
                    sent_boot_ms: sent,
                }));
                self.after_step();
            }
            Err(e) => {
                if is_stale_inbox_key(&e) {
                    tracing::error!(
                        "the instance holds a newer inbox key for this device than this one"
                    );
                    self.warning = Some(short_reason(
                        "the instance holds a newer inbox key for this device",
                    ));
                } else {
                    tracing::info!(error = %e, "cannot publish the inbox key; will retry");
                }
                self.next_publish = Instant::now() + self.publish_backoff.next_delay();
                self.report();
            }
        }
    }

    /// After every step: save, then show the new state, then hand new
    /// events to the core.
    fn after_step(&mut self) {
        self.save();
        let applied = self.state.applied_version();
        self.applied_tx.send_if_modified(|v| {
            let changed = *v != applied;
            *v = applied;
            changed
        });
        let filter = effective(&self.state, self.instance_host.clone());
        self.filter_tx.send_if_modified(|f| {
            let changed = *f != filter;
            *f = filter;
            changed
        });
        // The words tell nobody: nothing here reports or logs them.
        let words = BlockWords::of(&self.state);
        self.words_tx.send_if_modified(|w| {
            let changed = *w != words;
            *w = words;
            changed
        });
        self.report();
        self.send_events();
    }

    /// The clock, the pending state, the choices and the list, at once.
    fn save(&self) {
        match self.p.dir.write_json(BLOCK_STATE_FILE, &self.state) {
            Ok(()) => self
                .p
                .status
                .update_if(|s| s.clear_error(super::status::ErrorSource::BlockState)),
            Err(e) => {
                tracing::error!(error = %e, "cannot save the block list state");
                self.p
                    .status
                    .update(|s| s.set_error(super::status::ErrorSource::BlockState, &e));
            }
        }
    }

    fn send_events(&mut self) {
        if self.in_flight.is_some() || !self.state.has_events() {
            return;
        }
        let events = self.state.claim_events(self.p.clock.wall_ms());
        if events.is_empty() {
            return;
        }
        let ids: BTreeSet<String> = events.iter().map(|e| e.id.clone()).collect();
        let (done, rx) = oneshot::channel();
        match self.p.control.try_send(Control::BlockEvents(events, done)) {
            Ok(()) => self.in_flight = Some((ids, rx)),
            Err(_) => {
                // The core's queue is full; the next step tries again.
                self.state.release(&ids);
            }
        }
    }

    fn on_committed(&mut self, r: (BTreeSet<String>, Option<BTreeSet<String>>)) {
        self.in_flight = None;
        let (sent, committed) = r;
        let committed = committed.unwrap_or_default();
        let failed: BTreeSet<String> = sent.difference(&committed).cloned().collect();
        self.state.complete(&committed);
        self.state.release(&failed);
        self.save();
        if failed.is_empty() {
            self.send_events();
        }
    }

    fn report(&self) {
        let c = self.state.choices();
        let wall = self.p.clock.wall_ms();
        let count = |key: &str| u32::try_from(c.set(key).len()).unwrap_or(u32::MAX);
        let report = BlockingReport {
            list_version: self.state.applied_version(),
            latest_version: self.latest,
            sites: count(setting::SITE),
            categories: count(setting::CATEGORY_PREFIX),
            allowed: count(setting::ALLOWED),
            delay_hours: c.delay_hours(),
            waiting: self
                .state
                .waiting(wall)
                .into_iter()
                .map(|w| WaitingUnblock {
                    requested_at_ms: w.requested_at_ms,
                    remaining_ms: w.remaining_ms,
                    changes: u32::try_from(w.changes).unwrap_or(u32::MAX),
                })
                .collect(),
            clock_paused: self.state.is_uncertain(),
            inbox_key_published: self.published,
            list_warning: self.warning.clone(),
        };
        self.p.status.update_if(|s| {
            let changed = s.blocking != report;
            s.blocking = report;
            changed
        });
    }
}

/// Wait for the core's answer about the events in flight; never with none.
async fn in_flight(
    f: &mut Option<(BTreeSet<String>, oneshot::Receiver<BTreeSet<String>>)>,
) -> (BTreeSet<String>, Option<BTreeSet<String>>) {
    match f {
        Some((ids, rx)) => {
            let r = rx.await.ok();
            (ids.clone(), r)
        }
        None => std::future::pending().await,
    }
}

fn integrity(component: &str) -> TamperSignal {
    TamperSignal::IntegrityFailure {
        component: component.to_owned(),
    }
}

/// The filter for the choices in force.
fn effective(state: &BlockState, instance_host: Option<String>) -> EffectiveFilter {
    let c = state.choices();
    EffectiveFilter {
        config: FilterConfig {
            categories: c
                .set(setting::CATEGORY_PREFIX)
                .iter()
                .filter_map(|n| n.parse::<Category>().ok())
                .collect(),
            block: c.set(setting::SITE).iter().cloned().collect(),
            allow: c.set(setting::ALLOWED).iter().cloned().collect(),
            instance_host,
        },
        list_version: state.applied_version(),
    }
}

/// The inbox key's secret, made the first time.
fn load_inbox_key(dir: &StateDir) -> Result<EncryptionKeypair, StateError> {
    if let Some(bytes) = dir.read_secret(INBOX_KEY_FILE)? {
        if let Ok(seed) = <[u8; 32]>::try_from(bytes.as_slice()) {
            let seed = Zeroizing::new(seed);
            let kp = EncryptionKeypair::from_secret_bytes(&seed);
            if faro_crypto::validate_enc_pubkey(&kp.public()).is_ok() {
                return Ok(kp);
            }
        }
        tracing::error!("the inbox key is unusable; making a new one");
    }
    let kp = EncryptionKeypair::generate();
    dir.write_secret(INBOX_KEY_FILE, kp.secret_bytes().as_ref())?;
    Ok(kp)
}

/// The signed inbox key for `inbox`: the stored one if it is this
/// enrollment's and this key's, otherwise a new one, signed now (never
/// older than the one it replaces, so the instance takes it).
fn load_inbox_doc(
    dir: &StateDir,
    e: &Enrollment,
    device_key: &SigningKey,
    inbox: &EncryptionKeypair,
    now_ms: i64,
) -> Result<DeviceInboxKeyUpload, StateError> {
    let stored: Option<DeviceInboxKeyUpload> = dir.read_json(INBOX_KEY_DOC_FILE).unwrap_or(None);
    if let Some(d) = &stored {
        let b = &d.body;
        if b.instance_id == e.instance_id
            && b.member_id == e.member_id
            && b.device_id == e.device_id
            && b.inbox_pubkey == inbox.public()
            && verify_signed(&device_key.public(), d).is_ok()
        {
            return Ok(d.clone());
        }
    }
    let created = stored
        .map(|d| d.body.created_at_ms.saturating_add(1))
        .unwrap_or(i64::MIN)
        .max(now_ms);
    let doc = inbox_key(e, device_key, inbox, created);
    dir.write_json(INBOX_KEY_DOC_FILE, &doc)?;
    Ok(doc)
}

/// The boot clock of this platform: `mach_continuous_time` and
/// `kern.bootsessionuuid` on a Mac.
#[cfg(target_os = "macos")]
pub fn platform_boot_clock() -> Arc<dyn BootClock> {
    Arc::new(faro_platform_macos::MacBootClock::new())
}

/// The boot clock of this platform: `QueryInterruptTime`, with a boot id
/// per process (made here, in the service process).
#[cfg(windows)]
pub fn platform_boot_clock() -> Arc<dyn BootClock> {
    Arc::new(faro_platform_windows::WinBootClock::new())
}

/// The boot clock of this platform: `CLOCK_BOOTTIME` and the kernel's
/// boot id (LINUX.md §8.5).
#[cfg(target_os = "linux")]
pub fn platform_boot_clock() -> Arc<dyn BootClock> {
    Arc::new(faro_platform_linux::LinuxBootClock::new())
}

/// The boot clock of this platform: none of its own ([`UnreadableBootClock`]).
#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
pub fn platform_boot_clock() -> Arc<dyn BootClock> {
    Arc::new(UnreadableBootClock::default())
}

/// Where the service has no boot clock of its own (Android until #322
/// hands in Kotlin's): the boot id is unreadable, so the delay clock
/// treats every observation as a restart and credits only what the wall
/// clock and the instance's time agree on.
#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
#[derive(Debug)]
pub struct UnreadableBootClock(std::time::Instant);

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
impl Default for UnreadableBootClock {
    fn default() -> Self {
        UnreadableBootClock(std::time::Instant::now())
    }
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
impl BootClock for UnreadableBootClock {
    fn read(&self) -> faro_platform::BootClockReading {
        faro_platform::BootClockReading {
            boot_id: None,
            boot_ms: u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }
}

#[cfg(test)]
mod tests;
