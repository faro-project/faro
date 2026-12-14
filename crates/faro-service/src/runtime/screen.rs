//! Layer 2 of the website filter, in the service (docs/BLOCKING.md §9, §11):
//! deciding whether the front browser tab is on a blocked host, counting
//! the block screen, and feeding the bypass check.
//!
//! ```text
//!   agent ──Browser(host)──▶ source/ipc.rs ──decide(host)──▶ LayerTwo
//!                              ◀─ Blocked/Unblocked ─┘        │  │  │
//!   agent ──BlockScreenShown/WentBack──▶ shown()/went_back()─┘  │  │
//!                                       filter watch ───────────┘  │
//!             Control::Tamper(FilterBypassed) ◀── bypass::poll ────┤
//!             Control::Summary(BlockScreenSummary) ◀── buckets ────┘
//! ```
//!
//! * **Deciding.** The service holds the list; the agent never does. A
//!   [`faro_dnsfilter::Filter`] is built from the effective block list
//!   ([`EffectiveFilter`], from `Service::filter`) and the domain bundle
//!   ([`Bundle`]), and rebuilt when either changes. With no block list yet
//!   nothing is blocked: a member who never turned blocking on must not get
//!   the filter's built-in `adult` default on their browser. With one, the
//!   filter blocks exactly what it says (`FilterOptions::EXACT`, as layer 1
//!   does), so `adult` only when the list names it. The filter's
//!   always-blocked names (encrypted-DNS and Private Relay hosts) are about
//!   lookups, not pages the member chose, so layer 2 ignores them.
//! * **Nothing about allowed hosts** is kept, sent or logged
//!   (docs/BLOCKING.md §4 principle 2): [`BlockScreenHost::decide`] returns
//!   `None` for them and touches nothing.
//! * **Counting.** `block_screen_summary`: shown and went back, per
//!   10-minute bucket aligned to the epoch, counts only. Closed buckets go
//!   to the core as [`Control::Summary`], which commits them and adds them to
//!   the day's report.
//! * **The member's words** (BLOCKING.md §9.1): what the member chose to
//!   read on their own block screen, for the list in force, is
//!   [`BlockScreenHost::words`] (the current value, to send an agent when
//!   it connects or before `Blocked`) and [`LayerTwo::words_feed`] (which
//!   changes when they do). They are never counted, reported or logged, and
//!   changing them changes nothing about what is blocked.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use faro_core::clock::Clock;
use faro_detect::{DomainCategorizer, DomainCategorizerBuilder};
use faro_dnsfilter::{BlockReason, Filter, FilterOptions, Verdict};
use faro_proto::body::{EventBody, TamperSignal};
use tokio::sync::{mpsc, watch};

use super::blocking::{BlockWords, EffectiveFilter};
use super::bypass::BypassCheck;
use super::core::Control;
use crate::source::BlockScreenHost;
use crate::update::artifacts::Swaps;

/// Length of one `block_screen_summary` bucket.
pub const BUCKET_SECS: u64 = 600;
const BUCKET_MS: i64 = BUCKET_SECS as i64 * 1000;

/// How often the bypass check and the buckets are looked at.
const TICK: Duration = Duration::from_secs(5);

/// Shown and went-back counts per bucket. Pure: times come from the caller.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Buckets {
    /// Bucket start (ms since the epoch) to `(shown, went_back)`.
    counts: BTreeMap<i64, (u32, u32)>,
}

impl Buckets {
    fn start_of(wall_ms: i64) -> i64 {
        wall_ms.div_euclid(BUCKET_MS) * BUCKET_MS
    }

    /// The block screen was shown at `wall_ms`.
    pub fn shown(&mut self, wall_ms: i64) {
        let e = self.counts.entry(Self::start_of(wall_ms)).or_default();
        e.0 = e.0.saturating_add(1);
    }

    /// **Go back** was used at `wall_ms`.
    pub fn went_back(&mut self, wall_ms: i64) {
        let e = self.counts.entry(Self::start_of(wall_ms)).or_default();
        e.1 = e.1.saturating_add(1);
    }

    /// The buckets that ended by `wall_ms`, oldest first, removed.
    pub fn take_closed(&mut self, wall_ms: i64) -> Vec<(i64, u32, u32)> {
        let open = Self::start_of(wall_ms);
        let closed: Vec<i64> = self.counts.range(..open).map(|(k, _)| *k).collect();
        closed
            .into_iter()
            .filter_map(|k| self.counts.remove(&k).map(|(s, w)| (k, s, w)))
            .collect()
    }

    /// Every bucket, including the open one, removed (at shutdown).
    pub fn take_all(&mut self) -> Vec<(i64, u32, u32)> {
        std::mem::take(&mut self.counts)
            .into_iter()
            .map(|(k, (s, w))| (k, s, w))
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }
}

/// The event for one bucket.
pub fn summary_event(bucket_start: i64, shown: u32, went_back: u32) -> EventBody {
    EventBody::BlockScreenSummary {
        bucket_start,
        bucket_secs: BUCKET_SECS,
        shown,
        went_back,
    }
}

struct Inner {
    /// `None` until a block list is in force.
    filter: Option<Arc<Filter>>,
    check: BypassCheck,
    buckets: Buckets,
}

/// The service's side of layer 2. See the module docs.
pub struct LayerTwo {
    inner: Mutex<Inner>,
    effective: Mutex<watch::Receiver<EffectiveFilter>>,
    /// The member's words for the list in force (`Service::block_words`).
    words: watch::Receiver<Option<BlockWords>>,
    swaps: Arc<Swaps>,
    clock: Arc<dyn Clock>,
    control: mpsc::Sender<Control>,
}

impl LayerTwo {
    pub fn new(
        effective: watch::Receiver<EffectiveFilter>,
        words: watch::Receiver<Option<BlockWords>>,
        swaps: Arc<Swaps>,
        clock: Arc<dyn Clock>,
        control: mpsc::Sender<Control>,
    ) -> Arc<Self> {
        let me = Arc::new(LayerTwo {
            inner: Mutex::new(Inner {
                filter: None,
                check: BypassCheck::new(),
                buckets: Buckets::default(),
            }),
            effective: Mutex::new(effective),
            words,
            swaps,
            clock,
            control,
        });
        me.rebuild(false);
        me
    }

    /// Rebuild the filter from the block list and the bundle in force.
    /// `change` says the block screen's answers may differ from before, so
    /// the bypass check starts a quiet period.
    fn rebuild(&self, change: bool) {
        let (config, version) = match self.effective.lock() {
            Ok(mut rx) => {
                let e = rx.borrow_and_update();
                (e.config.clone(), e.list_version)
            }
            Err(_) => return,
        };
        let filter = version.and_then(|_| {
            let bundle = self.swaps.bundle().get().unwrap_or_else(|| {
                Arc::new(
                    DomainCategorizerBuilder::new()
                        .build()
                        .expect("an empty bundle builds"),
                )
            });
            // Exactly what the list says, as layer 1 decides (runtime/dns):
            // `adult` only when the list names it, so a site the resolver lets
            // through is never a block screen, nor a bypass.
            match Filter::with_options(
                Arc::<DomainCategorizer>::clone(&bundle),
                &config,
                FilterOptions::EXACT,
            ) {
                Ok(f) => Some(Arc::new(f)),
                Err(e) => {
                    tracing::error!(error = %e, "the block screen can't use the block list");
                    None
                }
            }
        });
        if let Ok(mut i) = self.inner.lock() {
            i.filter = filter;
            if change {
                i.check.list_changed(self.clock.mono_ms());
            }
        }
    }

    /// Feeds the bypass check from layer 1 (#317, #318): a lookup it
    /// blocked.
    ///
    /// The resolver calls it (runtime/dns, `Layer1Sink::blocked`) for every
    /// lookup the filter blocked, with the name asked for.
    pub fn layer1_blocked(&self, name: &str) {
        if let Ok(mut i) = self.inner.lock() {
            i.check.layer1_blocked(name, self.clock.mono_ms());
        }
    }

    /// Feeds the bypass check from layer 1: whether the DNS filter is
    /// running now.
    ///
    /// The DNS keeper calls it (runtime/dns, `Layer1Sink::running`): `true`
    /// while the computer points at the resolver and the filter hasn't been
    /// reported off, `false` otherwise. Until it says `true`, the bypass
    /// check never raises.
    pub fn set_layer1_running(&self, running: bool) {
        if let Ok(mut i) = self.inner.lock() {
            i.check.set_layer1_running(running, self.clock.mono_ms());
        }
    }

    /// The member's words, following the block list: read it (`borrow`)
    /// when an agent connects, and wait on it (`changed`) to send the new
    /// words to the agents that are connected. The same channel as
    /// `Service::block_words`.
    pub fn words_feed(&self) -> watch::Receiver<Option<BlockWords>> {
        self.words.clone()
    }

    /// Run until `stop`: follow the block list and the bundle, and every few
    /// seconds raise bypasses and commit closed buckets.
    pub async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut list = match self.effective.lock() {
            Ok(rx) => rx.clone(),
            Err(_) => return,
        };
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = stop.changed() => break,
                r = list.changed() => {
                    if r.is_err() {
                        break;
                    }
                    self.rebuild(true);
                }
                () = self.swaps.bundle().changed() => self.rebuild(true),
                _ = tick.tick() => self.on_tick().await,
            }
        }
        // Counts of the open bucket are kept, not lost, at shutdown.
        let rest = self
            .inner
            .lock()
            .map(|mut i| i.buckets.take_all())
            .unwrap_or_default();
        for (start, shown, went_back) in rest {
            let _ = self
                .control
                .try_send(Control::Summary(summary_event(start, shown, went_back)));
        }
    }

    async fn on_tick(&self) {
        let (bypasses, closed) = match self.inner.lock() {
            Ok(mut i) => (
                i.check.poll(self.clock.mono_ms()),
                i.buckets.take_closed(self.clock.wall_ms()),
            ),
            Err(_) => return,
        };
        for b in bypasses {
            tracing::warn!("a blocked site reached a browser without a blocked lookup");
            tracing::debug!(host = %b.host, "bypassed host");
            let _ = self
                .control
                .send(Control::Tamper(TamperSignal::FilterBypassed))
                .await;
        }
        for (start, shown, went_back) in closed {
            let _ = self
                .control
                .send(Control::Summary(summary_event(start, shown, went_back)))
                .await;
        }
    }
}

impl BlockScreenHost for LayerTwo {
    fn decide(&self, host: &str) -> Option<String> {
        let mut i = self.inner.lock().ok()?;
        let filter = i.filter.clone()?;
        match filter.decide(host, 1) {
            Verdict::Block {
                reason: BlockReason::AlwaysBlocked,
                ..
            }
            | Verdict::Allow => None,
            Verdict::Block { category, .. } => {
                i.check.layer2_saw_blocked(host, self.clock.mono_ms());
                Some(category.to_string())
            }
        }
    }

    fn shown(&self) {
        if let Ok(mut i) = self.inner.lock() {
            i.buckets.shown(self.clock.wall_ms());
        }
    }

    fn layer1_blocked(&self, name: &str) {
        LayerTwo::layer1_blocked(self, name);
    }

    fn set_layer1_running(&self, running: bool) {
        LayerTwo::set_layer1_running(self, running);
    }

    fn went_back(&self) {
        if let Ok(mut i) = self.inner.lock() {
            i.buckets.went_back(self.clock.wall_ms());
        }
    }

    fn words(&self) -> Option<BlockWords> {
        self.words.borrow().clone()
    }

    fn words_feed(&self) -> Option<watch::Receiver<Option<BlockWords>>> {
        Some(LayerTwo::words_feed(self))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_ten_minutes_and_close_when_they_end() {
        let mut b = Buckets::default();
        let t = 1_000 * BUCKET_MS;
        b.shown(t + 5);
        b.shown(t + BUCKET_MS - 1);
        b.went_back(t + 10);
        b.shown(t + BUCKET_MS); // the next bucket
        assert!(b.take_closed(t + BUCKET_MS - 1).is_empty(), "still open");
        assert_eq!(b.take_closed(t + BUCKET_MS), vec![(t, 2, 1)]);
        assert!(b.take_closed(t + BUCKET_MS).is_empty(), "taken once");
        assert_eq!(b.take_all(), vec![(t + BUCKET_MS, 1, 0)]);
        assert!(b.is_empty());
    }

    #[test]
    fn buckets_before_the_epoch_and_counts_saturate() {
        let mut b = Buckets::default();
        b.shown(-1);
        assert_eq!(b.take_all(), vec![(-BUCKET_MS, 1, 0)]);
        b.counts.insert(0, (u32::MAX, 0));
        b.shown(0);
        assert_eq!(b.take_all(), vec![(0, u32::MAX, 0)]);
    }

    #[test]
    fn the_event_names_no_site() {
        let e = summary_event(600_000, 3, 1);
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(json["type"], "block_screen_summary");
        assert_eq!(json["shown"], 3);
        assert_eq!(json["went_back"], 1);
        assert_eq!(json["bucket_secs"], 600);
    }

    use faro_core::ManualClock;
    use faro_dnsfilter::FilterConfig;

    struct Fx {
        layer: Arc<LayerTwo>,
        clock: Arc<ManualClock>,
        list: watch::Sender<EffectiveFilter>,
        control: mpsc::Receiver<Control>,
    }

    fn fx() -> Fx {
        let (list, rx) = watch::channel(EffectiveFilter::default());
        let clock = Arc::new(ManualClock::new(1_800_000_000_000, 10_000_000));
        let (tx, control) = mpsc::channel(16);
        let (_, words) = watch::channel(None);
        let layer = LayerTwo::new(rx, words, Arc::new(Swaps::default()), clock.clone(), tx);
        Fx {
            layer,
            clock,
            list,
            control,
        }
    }

    fn list(version: u64, block: &[&str]) -> EffectiveFilter {
        EffectiveFilter {
            config: FilterConfig {
                block: block.iter().map(|s| (*s).to_owned()).collect(),
                ..FilterConfig::default()
            },
            list_version: Some(version),
        }
    }

    #[test]
    fn nothing_is_blocked_before_a_list_and_the_adult_default_waits_for_one() {
        let f = fx();
        assert_eq!(f.layer.decide("blocked.example"), None);
        f.list.send_replace(list(1, &["blocked.example"]));
        f.layer.rebuild(true);
        assert_eq!(
            f.layer.decide("www.blocked.example").as_deref(),
            Some("member_list")
        );
        assert_eq!(f.layer.decide("fine.example"), None);
    }

    #[test]
    fn adult_is_blocked_only_when_the_list_names_it_as_layer_1_does() {
        let swaps = Arc::new(Swaps::default());
        let mut b = DomainCategorizerBuilder::new();
        b.add_domain("porn.test", faro_detect::Category::Adult)
            .unwrap();
        swaps.bundle().set(b.build().unwrap());
        let (list_tx, rx) = watch::channel(list(1, &["blocked.example"]));
        let clock = Arc::new(ManualClock::new(1_800_000_000_000, 10_000_000));
        let (tx, _control) = mpsc::channel(16);
        let (_, words) = watch::channel(None);
        let layer = LayerTwo::new(rx, words, swaps, clock, tx);
        assert_eq!(layer.decide("porn.test"), None);
        let mut with_adult = list(2, &["blocked.example"]);
        with_adult
            .config
            .categories
            .insert(faro_detect::Category::Adult);
        list_tx.send_replace(with_adult);
        layer.rebuild(true);
        assert_eq!(layer.decide("porn.test").as_deref(), Some("adult"));
    }

    #[test]
    fn encrypted_dns_names_are_not_a_page_the_member_chose() {
        let f = fx();
        f.list.send_replace(list(1, &["blocked.example"]));
        f.layer.rebuild(true);
        assert_eq!(f.layer.decide("dns.google"), None);
        assert_eq!(f.layer.decide("cloudflare-dns.com"), None);
    }

    #[test]
    fn a_removed_site_is_allowed_again() {
        let f = fx();
        f.list.send_replace(list(1, &["blocked.example"]));
        f.layer.rebuild(true);
        assert!(f.layer.decide("blocked.example").is_some());
        f.list.send_replace(list(2, &[]));
        f.layer.rebuild(true);
        assert_eq!(f.layer.decide("blocked.example"), None);
    }

    #[test]
    fn counts_become_summary_events_when_their_bucket_closes() {
        let mut f = fx();
        f.layer.shown();
        f.layer.shown();
        f.layer.went_back();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            f.layer.on_tick().await;
            assert!(f.control.try_recv().is_err(), "the bucket is still open");
            f.clock.advance(BUCKET_MS as u64);
            f.layer.on_tick().await;
            let Some(Control::Summary(EventBody::BlockScreenSummary {
                shown,
                went_back,
                bucket_secs,
                bucket_start,
            })) = f.control.try_recv().ok()
            else {
                panic!("a summary");
            };
            assert_eq!((shown, went_back, bucket_secs), (2, 1, 600));
            assert_eq!(bucket_start % BUCKET_MS, 0);
            assert!(f.control.try_recv().is_err());
        });
    }

    /// The whole path of the bypass check, with layer 1 connected the way
    /// #317 will: it is raised once, as an urgent-class tamper signal that
    /// names no site.
    #[test]
    fn a_blocked_site_layer_1_never_blocked_raises_filter_bypassed_once() {
        let mut f = fx();
        f.list.send_replace(list(1, &["blocked.example"]));
        f.layer.rebuild(true);
        f.layer.set_layer1_running(true);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Past the quiet period after the list and layer 1 settled.
            f.clock.advance(3 * 60_000);
            assert!(f.layer.decide("blocked.example").is_some());
            f.layer.on_tick().await;
            assert!(f.control.try_recv().is_err(), "grace first");
            f.clock.advance(30_000);
            // The agent keeps reporting the tab.
            assert!(f.layer.decide("blocked.example").is_some());
            f.layer.on_tick().await;
            let got = f.control.try_recv().ok();
            assert!(
                matches!(got, Some(Control::Tamper(TamperSignal::FilterBypassed))),
                "{got:?}"
            );
            f.clock.advance(60_000);
            assert!(f.layer.decide("blocked.example").is_some());
            f.layer.on_tick().await;
            assert!(f.control.try_recv().is_err(), "once an hour");
        });
    }

    #[test]
    fn a_layer_1_block_keeps_the_signal_away() {
        let mut f = fx();
        f.list.send_replace(list(1, &["blocked.example"]));
        f.layer.rebuild(true);
        f.layer.set_layer1_running(true);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            f.clock.advance(3 * 60_000);
            f.layer.layer1_blocked("blocked.example");
            f.clock.advance(1_000);
            assert!(f.layer.decide("blocked.example").is_some());
            f.clock.advance(30_000);
            f.layer.on_tick().await;
            assert!(f.control.try_recv().is_err());
        });
    }

    /// Until layer 1 is connected (#317) nothing is ever raised.
    #[test]
    fn without_layer_1_connected_nothing_is_raised() {
        let mut f = fx();
        f.list.send_replace(list(1, &["blocked.example"]));
        f.layer.rebuild(true);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            f.clock.advance(10 * 60_000);
            assert!(f.layer.decide("blocked.example").is_some());
            f.clock.advance(60_000);
            f.layer.on_tick().await;
            assert!(f.control.try_recv().is_err());
        });
    }

    #[test]
    fn the_host_gives_the_member_s_words_as_they_are_now() {
        let (list, rx) = watch::channel(EffectiveFilter::default());
        let (words_tx, words) = watch::channel(None);
        let clock = Arc::new(ManualClock::new(1_800_000_000_000, 10_000_000));
        let (tx, _control) = mpsc::channel(16);
        let layer = LayerTwo::new(rx, words, Arc::new(Swaps::default()), clock, tx);
        let host: Arc<dyn BlockScreenHost> = layer.clone();
        assert_eq!(host.words(), None);
        let mut feed = host.words_feed().expect("a feed");
        let w = BlockWords {
            passage: "Be still.".into(),
            reference: "Psalm 46:10".into(),
            source: "BSB".into(),
            art: "engravings".into(),
        };
        words_tx.send_replace(Some(w.clone()));
        assert!(feed.has_changed().unwrap());
        assert_eq!(host.words(), Some(w.clone()));
        assert_eq!(*feed.borrow_and_update(), Some(w));
        // The words decide nothing: no list, nothing blocked.
        assert_eq!(host.decide("blocked.example"), None);
        drop(list);
    }

    #[test]
    fn words_never_show_their_passage_in_debug() {
        let w = BlockWords {
            passage: "Words only the member reads.".into(),
            reference: "Psalm 46:10".into(),
            source: "BSB".into(),
            art: "engravings".into(),
        };
        let d = format!("{w:?}");
        assert!(!d.contains("member reads"), "{d}");
        assert!(!d.contains("Psalm"), "{d}");
    }
}
