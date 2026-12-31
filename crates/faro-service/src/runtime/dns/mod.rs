//! Layer 1 on a computer: the DNS filter (BLOCKING.md §8, §11).
//!
//! ```text
//!   EffectiveFilter (blocker) ─┐        ┌─▶ Control::DnsEvents (blocked_summary, dns burst flags) ─▶ core
//!   domain bundle (Swaps) ─────┼▶ resolver ─▶ Layer1Sink::blocked (layer 2's bypass check, runtime/screen.rs)
//!   upstreams ◀── keeper ──────┘   │  ▲
//!                  │  ▲            │  └ 127.0.0.1:53, [::1]:53, UDP and TCP ◀── the computer's lookups
//!                  │  └── ResolverState (bound addresses, the filter, list in force)
//!                  └──▶ SystemDns (point at the resolver, check, restore, flush), DohFirewall, hosts file
//!                       Control::Tamper (FilterOff, HostsOverride, DohDropped)
//!                       Layer1Sink::running (layer 2's bypass check)
//! ```
//!
//! * **The resolver** ([`resolver`]) is OS-independent. It starts with the
//!   service, before activation, and answers every lookup it is sent:
//!   `NXDOMAIN` for a blocked name, otherwise the answer of the resolvers the
//!   system had before Faro, fetched from a socket of its own, and checked
//!   (`faro_dnsfilter::MessageSession`). It counts blocked lookups and bursts
//!   as the iPhone does, and hands them to the core as `blocked_summary`
//!   events and `dns` flags.
//! * **The keeper** ([`keeper`]) points the computer at the resolver and keeps
//!   it there, through the platform's [`SystemDns`] and [`DohFirewall`]
//!   (`faro_platform::dns`). The platform only reads and writes settings; the
//!   rules are here, the same for every OS.
//! * **Before the first list** the resolver runs and forwards everything but
//!   the always-blocked names, and the keeper changes nothing: the computer
//!   is not pointed at the resolver, no firewall rule is added and nothing is
//!   reported. A member who never blocks anything is never affected
//!   (BLOCKING.md §18 P3).
//! * **Restoring.** The keeper puts the original servers back and removes the
//!   firewall rules when the service stops cleanly, when the resolver can't
//!   listen, and when there is no list any more; `faro-service restore-dns`
//!   does the same for the uninstaller ([`restore_saved`]). A crash leaves the
//!   computer pointed at the resolver, so it has no DNS until launchd starts
//!   the service again (fail closed, spike K2's simple option).
//!
//! Only the installed service uses the real platform ([`DnsSetup::platform`],
//! root only). [`crate::ServiceBuilder`] runs no resolver unless it is given
//! a [`DnsSetup`], so tests never touch the computer's DNS.

mod keeper;
#[cfg(all(test, target_os = "linux"))]
mod linux_rig;
mod resolver;
#[cfg(test)]
mod tests;

pub use keeper::{restore_saved, SavedDns, DNS_CHANGE_WINDOW};
pub use resolver::{dns_event_bodies, RESOLVER_LISTEN};

use super::blocking::EffectiveFilter;
use super::core::Control;
use crate::state::StateDir;
use crate::update::artifacts::Swaps;
use faro_core::clock::Clock;
use faro_detect::DomainCategorizer;
use faro_platform::dns::{DohFirewall, SystemDns};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

/// How often the keeper checks the system's DNS, the firewall and the hosts
/// file, and the resolver retries a port it couldn't bind (BLOCKING.md
/// §8.2, §11: "the 60 s check").
pub const DNS_CHECK_EVERY: Duration = Duration::from_secs(60);

/// What [`restore_saved`] restores with: the system DNS and, if there is
/// one, the firewall.
pub type RestoreWith = (Arc<dyn SystemDns>, Option<Arc<dyn DohFirewall>>);

/// How the DNS filter runs ([`crate::ServiceBuilder::dns`]).
#[derive(Clone)]
pub struct DnsSetup {
    /// Where the resolver listens. Default [`RESOLVER_LISTEN`]; tests use a
    /// high port on `127.0.0.1`.
    pub listen: Vec<SocketAddr>,
    /// The computer's DNS settings. `None`: the computer is never pointed
    /// at the resolver (tests), and [`Self::upstreams`] are forwarded to.
    pub system: Option<Arc<dyn SystemDns>>,
    /// The encrypted-DNS firewall, if this platform has one.
    pub firewall: Option<Arc<dyn DohFirewall>>,
    /// The upstreams when there is no [`Self::system`].
    pub upstreams: Vec<SocketAddr>,
    /// [`DNS_CHECK_EVERY`] by default.
    pub check_every: Duration,
}

impl DnsSetup {
    /// A resolver on `listen` forwarding to `upstreams`, with no system DNS
    /// to change (tests).
    pub fn resolver_only(listen: Vec<SocketAddr>, upstreams: Vec<SocketAddr>) -> Self {
        DnsSetup {
            listen,
            system: None,
            firewall: None,
            upstreams,
            check_every: DNS_CHECK_EVERY,
        }
    }

    /// The real thing for this computer, for the installed service: the
    /// resolver on [`RESOLVER_LISTEN`], and the platform's system DNS and
    /// firewall (macOS: `SCPreferences` and `pf`; Windows: the NRPT rule and
    /// WFP). `None` where there is no platform implementation (Linux) or when
    /// not running as root (`LocalSystem` on Windows), so a development run
    /// never changes the computer's DNS.
    pub fn platform() -> Option<DnsSetup> {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: geteuid has no preconditions.
            if unsafe { libc::geteuid() } != 0 {
                tracing::info!("not running as root: the DNS filter is off");
                return None;
            }
            let system: Arc<dyn SystemDns> =
                Arc::new(faro_platform_macos::dns::MacSystemDns::new());
            let firewall: Arc<dyn DohFirewall> =
                Arc::new(faro_platform_macos::pf::PfFirewall::new());
            Some(DnsSetup {
                listen: RESOLVER_LISTEN.to_vec(),
                system: Some(system),
                firewall: Some(firewall),
                upstreams: Vec::new(),
                check_every: DNS_CHECK_EVERY,
            })
        }
        #[cfg(windows)]
        {
            // The installed service runs as LocalSystem; a development run
            // (even elevated) never changes the computer's DNS.
            if !faro_platform_windows::acl::running_as_system() {
                tracing::info!("not running as LocalSystem: the DNS filter is off");
                return None;
            }
            use faro_platform_windows::dns::{wfp::WfpFirewall, win::system_dns, Method};
            // NRPT until spike K3 says otherwise (Method::AdapterDns).
            let system: Arc<dyn SystemDns> = Arc::new(system_dns(Method::Nrpt));
            let firewall: Arc<dyn DohFirewall> = Arc::new(WfpFirewall::new());
            Some(DnsSetup {
                listen: RESOLVER_LISTEN.to_vec(),
                system: Some(system),
                firewall: Some(firewall),
                upstreams: Vec::new(),
                check_every: DNS_CHECK_EVERY,
            })
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            None
        }
    }

    /// The system DNS and firewall [`restore_saved`] needs, for
    /// `faro-service restore-dns`. `None` where [`Self::platform`] is.
    pub fn platform_restore() -> Option<RestoreWith> {
        let p = Self::platform()?;
        Some((p.system?, p.firewall))
    }
}

/// Where layer 1 tells layer 2's bypass check what it does (BLOCKING.md
/// §11, `FilterBypassed`; runtime/screen.rs, #319). The service's is its
/// `screen::LayerTwo`.
///
/// * [`Self::blocked`]: the resolver blocked a lookup of `name` (the name a
///   program asked for, lowercased, without the trailing dot), because the
///   filter blocks it (the always-blocked list, the member's list or a
///   category). Not for a name blocked only because its answer pointed at a
///   blocked one, which layer 2 doesn't block either. Only blocked names.
/// * [`Self::running`]: whether the computer's lookups go through the
///   resolver now: a list is in force, the resolver listens, the computer
///   points at it and nothing has reported the filter off. Bypasses are only
///   checked while it is `true`, so a filter already reported off (`filter_off`)
///   isn't reported a second time as bypassed.
pub trait Layer1Sink: Send + Sync {
    fn blocked(&self, name: &str);
    fn running(&self, running: bool);
}

impl Layer1Sink for super::screen::LayerTwo {
    fn blocked(&self, name: &str) {
        self.layer1_blocked(name);
    }

    fn running(&self, running: bool) {
        self.set_layer1_running(running);
    }
}

/// A [`Layer1Sink`] that remembers, for [`StandaloneResolver`].
#[derive(Default)]
struct RecordingSink {
    blocked: Mutex<Vec<String>>,
    running: std::sync::atomic::AtomicBool,
}

impl Layer1Sink for RecordingSink {
    fn blocked(&self, name: &str) {
        if let Ok(mut b) = self.blocked.lock() {
            if b.len() < 10_000 {
                b.push(name.to_owned());
            }
        }
    }

    fn running(&self, running: bool) {
        self.running
            .store(running, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A resolver on its own, without a service or a system DNS to change: for
/// integration tests and tools. Its events (counts, bursts) are taken and
/// dropped; [`StandaloneResolver::events`] counts them.
pub struct StandaloneResolver {
    stop: watch::Sender<bool>,
    state: watch::Receiver<resolver::ResolverState>,
    sink: Arc<RecordingSink>,
    bundle: Arc<Swaps>,
    events: Arc<std::sync::atomic::AtomicUsize>,
    tasks: tokio::task::JoinSet<()>,
}

impl StandaloneResolver {
    /// Listen on `listen` and forward allowed names to `upstreams`, with
    /// the block list `filter` says and the domain bundle `domains`.
    /// Upstreams on loopback (another port) are taken, so a test can run
    /// one; the resolver's own addresses never are.
    pub fn spawn(
        listen: Vec<SocketAddr>,
        upstreams: Vec<SocketAddr>,
        filter: watch::Receiver<EffectiveFilter>,
        domains: Option<DomainCategorizer>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let (control, mut control_rx) = mpsc::channel(64);
        let events = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut tasks = tokio::task::JoinSet::new();
        let counted = events.clone();
        tasks.spawn(async move {
            while let Some(c) = control_rx.recv().await {
                if let Control::DnsEvents(bodies, done) = c {
                    counted.fetch_add(bodies.len(), std::sync::atomic::Ordering::SeqCst);
                    let _ = done.send(bodies.len());
                }
            }
        });
        let bundle = Arc::new(Swaps::default());
        if let Some(d) = domains {
            bundle.bundle().set(d);
        }
        let (state_tx, state) = watch::channel(resolver::ResolverState::default());
        let (_up_tx, up_rx) = watch::channel(upstreams);
        let (stop, stop_rx) = watch::channel(false);
        let (_released_tx, released) = watch::channel(true);
        let sink = Arc::new(RecordingSink::default());
        tasks.spawn(resolver::run(
            resolver::ResolverParts {
                listen,
                clock,
                filter,
                swaps: bundle.clone(),
                upstreams: up_rx,
                control,
                sink: sink.clone(),
                report_running: true,
                loopback_upstreams: true,
                state: state_tx,
                retry_every: DNS_CHECK_EVERY,
            },
            stop_rx,
            released,
        ));
        StandaloneResolver {
            stop,
            state,
            sink,
            bundle,
            events,
            tasks,
        }
    }

    /// The addresses it listens on, once it has tried; `None` if it can't.
    pub async fn bound(&mut self) -> Option<Vec<SocketAddr>> {
        let s = self.state.wait_for(|s| s.ready).await.ok()?;
        s.bound.clone()
    }

    /// How many filter changes it has taken (1 at start).
    pub fn filter_generation(&self) -> u64 {
        self.state.borrow().generation
    }

    /// Wait until it has taken `n` filter changes.
    pub async fn wait_generation(&mut self, n: u64) {
        let _ = self.state.wait_for(|s| s.generation >= n).await;
    }

    /// Switch to another domain bundle, as an update would.
    pub fn set_domains(&self, domains: DomainCategorizer) {
        self.bundle.bundle().set(domains);
    }

    /// The names it told layer 2 it blocked, in order.
    pub fn blocked_names(&self) -> Vec<String> {
        self.sink
            .blocked
            .lock()
            .map(|b| b.clone())
            .unwrap_or_default()
    }

    /// What it last told layer 2 about running.
    pub fn running(&self) -> bool {
        self.sink.running.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Event bodies (`blocked_summary`, burst flags) it has handed over.
    pub fn events(&self) -> usize {
        self.events.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub async fn stop(mut self) {
        let _ = self.stop.send(true);
        while self.tasks.join_next().await.is_some() {
            self.tasks.abort_all();
        }
    }
}

/// What the DNS tasks need from the service ([`spawn`]).
pub(crate) struct DnsParts {
    pub setup: DnsSetup,
    pub dir: StateDir,
    pub clock: Arc<dyn Clock>,
    pub filter: watch::Receiver<EffectiveFilter>,
    /// The domain bundle in force (`Swaps::bundle`), shared with the
    /// detector and the block screen.
    pub swaps: Arc<Swaps>,
    pub control: mpsc::Sender<Control>,
    /// Layer 2's bypass check.
    pub sink: Arc<dyn Layer1Sink>,
    /// Where the keeper says whether layer 1 runs and why it is off
    /// ([`faro_ipc::status::DnsReport`]).
    pub status: super::status::StatusTx,
}

/// Start the resolver and, with a system DNS, the keeper, on `tasks`. Both
/// stop when `stop` turns true: the keeper restores the system first, and
/// the resolver keeps answering until it has.
pub(crate) fn spawn(
    p: DnsParts,
    tasks: &mut tokio::task::JoinSet<()>,
    stop: watch::Receiver<bool>,
) {
    let (state_tx, state_rx) = watch::channel(resolver::ResolverState::default());
    let (up_tx, up_rx) = watch::channel(p.setup.upstreams.clone());
    let (released_tx, released_rx) = watch::channel(p.setup.system.is_none());
    let keeper = p.setup.system.clone().is_some();
    if let Some(system) = p.setup.system.clone() {
        let keeper = keeper::Keeper::load(keeper::KeeperParts {
            dns: system,
            firewall: p.setup.firewall.clone(),
            dir: p.dir.clone(),
        });
        tasks.spawn(keeper::run(
            keeper,
            keeper::KeeperLinks {
                state: state_rx,
                upstreams: up_tx,
                control: p.control.clone(),
                clock: p.clock.clone(),
                every: p.setup.check_every,
                released: released_tx,
                sink: p.sink.clone(),
                status: p.status.clone(),
            },
            stop.clone(),
        ));
    } else {
        drop(state_rx);
        drop(released_tx);
    }
    tasks.spawn(resolver::run(
        resolver::ResolverParts {
            listen: p.setup.listen,
            clock: p.clock,
            filter: p.filter,
            swaps: p.swaps,
            upstreams: up_rx,
            control: p.control,
            sink: p.sink,
            // With a keeper, it says whether the computer points here.
            report_running: !keeper,
            loopback_upstreams: false,
            state: state_tx,
            retry_every: p.setup.check_every,
        },
        stop,
        released_rx,
    ));
}
