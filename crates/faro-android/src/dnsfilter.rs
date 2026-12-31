//! [`DnsFilter`]: the DNS-only VPN's filter (docs/ANDROID.md §8, BLOCKING.md
//! §10), which is `faro_dnsfilter::Session` behind UniFFI, the way
//! `faro_mobile::DnsFilter` is for the iPhone's tunnel.
//!
//! The VPN service hands every packet it reads to [`DnsFilter::handle_packet`]
//! and does what the [`DnsStep`] says: write packets back, or send a query to
//! the network's resolver over UDP (or TCP, for a truncated answer) and hand
//! the answer to [`DnsFilter::handle_answer`]. Everything else is here: the
//! block decision, the alias check on answers, ids, timeouts, failover,
//! fragments and the counters.
//!
//! * **The block list is the runtime's.** Kotlin passes the core's
//!   [`BlockFilter`] ([`crate::FaroAndroid::block_filter`]) in
//!   [`DnsFilter::set_filter`], and again whenever the core says it changed,
//!   so a tightening applies at once and a loosening waits out its delay
//!   (BLOCKING.md §7) without this code knowing about either. The domain
//!   list is the packaged one, loaded with `faro_detect::load_domains`.
//!   Without a usable list the filter still blocks the always-blocked names
//!   and the member's sites.
//! * **Layer 2 is told.** Once the filter is attached to the core
//!   ([`crate::FaroAndroid::attach_dns`]), every lookup it blocks goes to the
//!   block screen's bypass check, and so does whether the filter is running
//!   (BLOCKING.md §11, "filter bypassed"). Names go there and nowhere else:
//!   they are never logged.
//! * **Upstreams** are the network's own resolvers, which the VPN service
//!   reads from the system ([`DnsFilter::set_upstreams`]). There is no
//!   fallback: without one, allowed names get `SERVFAIL`.

use faro_detect::{load_domains, Category, DomainCategorizer, DomainCategorizerBuilder};
use faro_dnsfilter::session::Step;
use faro_dnsfilter::{
    dns, is_resolver_addr, packet, tunnel, BlockedSummary, BurstCandidate, Engine, Filter,
    FilterConfig, FilterOptions, Session, Skipped,
};
use faro_service::source::BlockScreenHost;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::types::BlockFilter;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the VPN service does next.
#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DnsStep {
    /// Write these packets to the tunnel, in order.
    Reply { packets: Vec<Vec<u8>> },
    /// Send `payload` over UDP to the upstream `server` (a key from
    /// [`DnsFilter::set_upstreams`]), and the answer to
    /// [`DnsFilter::handle_answer`].
    Send { server: String, payload: Vec<u8> },
    /// Send `payload` over TCP to `server`, with its length as two bytes in
    /// front, and the answer (without its length) to
    /// [`DnsFilter::handle_answer`] with `tcp` set; if that fails, call
    /// [`DnsFilter::upstream_failed`] with `id`.
    SendTcp {
        server: String,
        id: u16,
        payload: Vec<u8>,
    },
    /// Nothing to do.
    Nothing,
}

impl std::fmt::Debug for DnsStep {
    /// Sizes only: a forwarded payload holds an allowed name.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsStep::Reply { packets } => write!(f, "Reply({} packets)", packets.len()),
            DnsStep::Send { server, payload } => {
                write!(f, "Send({server}, {} bytes)", payload.len())
            }
            DnsStep::SendTcp {
                server,
                id,
                payload,
            } => write!(f, "SendTcp({server}, {id}, {} bytes)", payload.len()),
            DnsStep::Nothing => f.write_str("Nothing"),
        }
    }
}

impl From<Step> for DnsStep {
    fn from(s: Step) -> Self {
        match s {
            Step::Reply(packets) => DnsStep::Reply { packets },
            Step::Send { server, payload } => DnsStep::Send {
                server: server.to_string(),
                payload,
            },
            Step::SendTcp {
                server,
                id,
                payload,
            } => DnsStep::SendTcp {
                server: server.to_string(),
                id,
                payload,
            },
            Step::Nothing(_) => DnsStep::Nothing,
        }
    }
}

/// An upstream resolver the filter accepted.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UpstreamServer {
    /// How [`DnsStep`] names it, and what [`DnsFilter::handle_answer`] takes
    /// back: `192.168.1.1:53`, `[fe80::1%4]:53`.
    pub key: String,
    /// The address without the scope: `192.168.1.1`, `fe80::1`.
    pub host: String,
    pub port: u16,
    /// The interface index of a link-local IPv6 address, else 0.
    pub scope_id: u32,
}

/// The VPN's network settings (docs/ANDROID.md §8): the addresses it gives
/// the interface, and the only routes it takes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TunnelNetwork {
    pub ipv4_address: String,
    pub ipv4_dns: String,
    pub ipv6_address: String,
    pub ipv6_dns: String,
    pub mtu: u32,
    /// Host routes (/32): the DNS address and the resolver addresses whose
    /// encrypted DNS is dropped. Nothing else is routed into the tunnel.
    pub ipv4_routes: Vec<String>,
    /// Host routes (/128), likewise.
    pub ipv6_routes: Vec<String>,
}

/// The VPN's network settings, the same on every run.
#[uniffi::export]
pub fn tunnel_network() -> TunnelNetwork {
    TunnelNetwork {
        ipv4_address: tunnel::TUNNEL_V4.to_string(),
        ipv4_dns: tunnel::DNS_V4.to_string(),
        ipv6_address: tunnel::TUNNEL_V6.to_string(),
        ipv6_dns: tunnel::DNS_V6.to_string(),
        mtu: tunnel::MTU as u32,
        ipv4_routes: tunnel::routes_v4()
            .iter()
            .map(ToString::to_string)
            .collect(),
        ipv6_routes: tunnel::routes_v6()
            .iter()
            .map(ToString::to_string)
            .collect(),
    }
}

/// Where the filter stands, for the VPN service's log. Holds no name.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsFilterStatus {
    /// The domain list in use, if any.
    pub domains_version: Option<String>,
    /// Why there is no domain list, if there is none. A reason, never a
    /// path.
    pub domains_error: Option<String>,
    /// The version of the block list this filter was last given
    /// ([`DnsFilter::set_filter`]), `None` before the first. Compared with
    /// the core's ([`crate::FaroAndroid::block_filter`]), it tells a list
    /// that hasn't reached the phone from one that hasn't reached the
    /// running filter.
    pub list_version: Option<u64>,
    /// Whether the block list in force was refused, and the defaults (the
    /// always-blocked names only) are in use.
    pub filter_refused: bool,
    pub blocked_categories: Vec<String>,
    pub upstreams: u32,
    pub pending: u32,
}

/// Where the filter tells layer 2's bypass check what it does (BLOCKING.md
/// §11). The core fills it in with the runtime's block screen host when it
/// starts ([`crate::FaroAndroid::attach_dns`], `InProcessFrameSource`), and
/// empties it when the runtime stops, so the filter never holds a stale one.
#[derive(Default)]
pub(crate) struct HostSlot {
    host: Mutex<Option<Arc<dyn BlockScreenHost>>>,
    /// What the filter last said, kept for a host that arrives later.
    running: AtomicBool,
}

impl HostSlot {
    /// The runtime's host, or none once it has stopped.
    pub(crate) fn set(&self, host: Option<Arc<dyn BlockScreenHost>>) {
        *lock(&self.host) = host.clone();
        if let Some(h) = host {
            h.set_layer1_running(self.running.load(Ordering::SeqCst));
        }
    }

    /// The runtime's host, for the block screen.
    pub(crate) fn get(&self) -> Option<Arc<dyn BlockScreenHost>> {
        lock(&self.host).clone()
    }

    fn blocked(&self, name: &str) {
        if let Some(h) = self.get() {
            h.layer1_blocked(name);
        }
    }

    fn running(&self, running: bool) {
        self.running.store(running, Ordering::SeqCst);
        if let Some(h) = self.get() {
            h.set_layer1_running(running);
        }
    }
}

/// The name a reply blocked: `NXDOMAIN` straight back to a query is the
/// filter blocking the name asked for, and the name is the query's. A
/// `SERVFAIL` is not a block. `None` for anything that doesn't parse.
fn blocked_name(query: &[u8], reply: &[u8]) -> Option<String> {
    let r = packet::parse_udp(reply).ok()?;
    if r.payload.get(3).map(|b| b & 0x0f) != Some(3) {
        return None;
    }
    let q = packet::parse_udp(query).ok()?;
    let q = dns::parse_query(q.payload).ok()?;
    Some(q.name.as_str().to_owned())
}

/// Whether an IP packet is addressed to one of the known encrypted-DNS
/// resolvers routed into the tunnel. Reads the destination address only.
fn to_resolver(packet: &[u8]) -> bool {
    let dst = match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            let b: [u8; 4] = packet[16..20].try_into().expect("4 bytes");
            IpAddr::from(b)
        }
        Some(6) if packet.len() >= 40 => {
            let b: [u8; 16] = packet[24..40].try_into().expect("16 bytes");
            IpAddr::from(b)
        }
        _ => return false,
    };
    is_resolver_addr(dst)
}

struct Inner {
    session: Session,
    categorizer: Arc<DomainCategorizer>,
    filter: BlockFilter,
    version: Option<String>,
    domains_error: Option<String>,
    filter_refused: bool,
    /// Packets to a known encrypted-DNS resolver dropped since the last
    /// [`DnsFilter::take_doh_dropped`].
    doh_dropped: u64,
}

impl Inner {
    /// Rebuild the filter from the categorizer and the core's block list. A
    /// list the filter refuses falls back to the empty one, which still
    /// blocks the always-blocked names.
    fn rebuild(&mut self) {
        let config = FilterConfig {
            // A category this domain list has no bit for can't match
            // anything; one this build doesn't know is left out.
            categories: self
                .filter
                .categories
                .iter()
                .filter_map(|c| c.parse::<Category>().ok())
                .filter(|c| c.bit().is_some())
                .collect::<BTreeSet<_>>(),
            block: self.filter.sites.clone(),
            allow: self.filter.allowed.clone(),
            instance_host: self.filter.instance_host.clone(),
        };
        // `adult` only when the list names it, as the desktop resolver does:
        // the member's choices and the instance's list are the only rule.
        let built = Filter::with_options(self.categorizer.clone(), &config, FilterOptions::EXACT);
        let filter = match built {
            Ok(f) => {
                self.filter_refused = false;
                f
            }
            Err(_) => {
                self.filter_refused = true;
                let fallback = FilterConfig {
                    instance_host: self.filter.instance_host.clone(),
                    ..FilterConfig::default()
                };
                match Filter::with_options(
                    self.categorizer.clone(),
                    &fallback,
                    FilterOptions::EXACT,
                ) {
                    Ok(f) => f,
                    Err(_) => return,
                }
            }
        };
        self.session.engine_mut().set_filter(filter);
    }
}

/// An upstream address as the system reports it: `192.168.1.1`,
/// `2001:db8::1`, `fe80::1%4` (a numeric scope), or a socket address with a
/// port. Port 53 unless one is given.
fn parse_upstream(s: &str) -> Option<SocketAddr> {
    let s = s.trim();
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some(a);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    let (ip, scope) = s.split_once('%')?;
    let ip: Ipv6Addr = ip.parse().ok()?;
    Some(SocketAddr::V6(SocketAddrV6::new(
        ip,
        53,
        0,
        scope.parse().ok()?,
    )))
}

fn server_record(a: &SocketAddr) -> UpstreamServer {
    let scope_id = match a {
        SocketAddr::V6(v6) => v6.scope_id(),
        SocketAddr::V4(_) => 0,
    };
    UpstreamServer {
        key: a.to_string(),
        host: a.ip().to_string(),
        port: a.port(),
        scope_id,
    }
}

/// The DNS filter for one VPN run. Every method is quick and takes a lock
/// briefly; call them from the VPN service's packet thread and its
/// forwarders.
#[derive(uniffi::Object)]
pub struct DnsFilter {
    inner: Mutex<Inner>,
    slot: Mutex<Option<Arc<HostSlot>>>,
}

#[uniffi::export]
impl DnsFilter {
    /// A filter over the packaged domain list (`manifest_path`, the
    /// `domains.manifest.json` the app unpacked). A list that doesn't load
    /// is left out and reported in [`DnsFilter::status`]; the filter runs
    /// regardless, with nothing blocked until [`DnsFilter::set_filter`]
    /// except the always-blocked names.
    #[uniffi::constructor]
    pub fn new(manifest_path: Option<String>) -> Arc<Self> {
        let (categorizer, version, domains_error) = match manifest_path {
            Some(path) => match load_domains(&path) {
                Ok(l) => (l.categorizer, Some(l.manifest.version), None),
                Err(e) => (
                    empty_categorizer(),
                    None,
                    Some(format!("the packaged domain list didn't load: {e}")),
                ),
            },
            None => (
                empty_categorizer(),
                None,
                Some("no packaged domain list".to_owned()),
            ),
        };
        let categorizer = Arc::new(categorizer);
        let filter = Filter::with_options(
            categorizer.clone(),
            &FilterConfig::default(),
            FilterOptions::EXACT,
        )
        .unwrap_or_else(|e| unreachable!("the empty config always builds: {e}"));
        let seed = u64::from_le_bytes(faro_crypto::random_bytes::<8>());
        let session = Session::new(Engine::new(filter), seed);
        Arc::new(DnsFilter {
            inner: Mutex::new(Inner {
                session,
                categorizer,
                filter: BlockFilter::default(),
                version,
                domains_error,
                filter_refused: false,
                doh_dropped: 0,
            }),
            slot: Mutex::new(None),
        })
    }

    /// The block list in force: the core's [`BlockFilter`], at start and
    /// whenever it changes. Applies from the next packet.
    pub fn set_filter(&self, filter: BlockFilter) {
        let running = filter.list_version.is_some();
        {
            let mut inner = lock(&self.inner);
            if inner.filter == filter {
                return;
            }
            inner.filter = filter;
            inner.rebuild();
        }
        // With no list yet, lookups pass: that isn't a filter to bypass.
        if let Some(slot) = lock(&self.slot).clone() {
            slot.running(running);
        }
    }

    /// The VPN has stopped: layer 2 must not count a blocked site as a
    /// bypass of a filter that isn't running (the VPN's own tamper signal
    /// says it is off).
    pub fn stopped(&self) {
        if let Some(slot) = lock(&self.slot).clone() {
            slot.running(false);
        }
    }

    /// One packet read from the tunnel. `now_ms` is the wall clock (Unix
    /// ms), `screen_on` whether the phone is awake.
    pub fn handle_packet(&self, packet: Vec<u8>, now_ms: i64, screen_on: bool) -> DnsStep {
        let (step, blocked) = {
            let mut inner = lock(&self.inner);
            let step = inner.session.packet(&packet, now_ms, screen_on);
            if matches!(step, Step::Nothing(Skipped::Dropped(_))) && to_resolver(&packet) {
                inner.doh_dropped = inner.doh_dropped.saturating_add(1);
            }
            let blocked = match &step {
                Step::Reply(replies) => replies
                    .first()
                    .and_then(|reply| blocked_name(&packet, reply)),
                _ => None,
            };
            (step, blocked)
        };
        if let Some(name) = blocked {
            if let Some(slot) = lock(&self.slot).clone() {
                slot.blocked(&name);
            }
        }
        step.into()
    }

    /// How many packets to the known encrypted-DNS resolvers (DNS over
    /// HTTPS, TLS or QUIC) were dropped since the last call, which resets
    /// the count. A count only, never an address or a name.
    pub fn take_doh_dropped(&self) -> u64 {
        std::mem::take(&mut lock(&self.inner).doh_dropped)
    }

    /// An answer from upstream `server` (an [`UpstreamServer::key`]), over
    /// UDP, or over TCP (`tcp`, without the length in front).
    pub fn handle_answer(
        &self,
        server: String,
        answer: Vec<u8>,
        tcp: bool,
        now_ms: i64,
        screen_on: bool,
    ) -> DnsStep {
        let Ok(server) = server.parse::<SocketAddr>() else {
            return DnsStep::Nothing;
        };
        lock(&self.inner)
            .session
            .answer(server, &answer, tcp, now_ms, screen_on)
            .into()
    }

    /// Sending the query `id` upstream failed: it goes to the next resolver
    /// (`Send`), or, if each has had it or it was over TCP, the client gets
    /// `SERVFAIL`.
    pub fn upstream_failed(&self, id: u16, now_ms: i64) -> DnsStep {
        lock(&self.inner).session.failed(id, now_ms).into()
    }

    /// Use these resolvers, the network's own, as the system reports them
    /// (see `parse_upstream`), in order of preference. Unparseable and
    /// unusable ones (the tunnel's own address among them) are left out.
    /// Returns the ones kept.
    pub fn set_upstreams(&self, servers: Vec<String>) -> Vec<UpstreamServer> {
        let parsed = servers.iter().filter_map(|s| parse_upstream(s));
        lock(&self.inner)
            .session
            .set_upstreams(parsed)
            .iter()
            .map(server_record)
            .collect()
    }

    /// The resolvers in use.
    pub fn upstreams(&self) -> Vec<UpstreamServer> {
        lock(&self.inner)
            .session
            .upstreams()
            .iter()
            .map(server_record)
            .collect()
    }

    pub fn status(&self) -> DnsFilterStatus {
        let inner = lock(&self.inner);
        let engine = inner.session.engine();
        DnsFilterStatus {
            domains_version: inner.version.clone(),
            domains_error: inner.domains_error.clone(),
            list_version: inner.filter.list_version,
            filter_refused: inner.filter_refused,
            blocked_categories: engine
                .filter()
                .blocked_categories()
                .iter()
                .map(ToString::to_string)
                .collect(),
            upstreams: inner.session.upstreams().len() as u32,
            pending: inner.session.pending() as u32,
        }
    }
}

fn empty_categorizer() -> DomainCategorizer {
    DomainCategorizerBuilder::new()
        .build()
        .unwrap_or_else(|e| unreachable!("an empty bundle always builds: {e}"))
}

/// Rust-only API, for [`crate::FaroAndroid`].
impl DnsFilter {
    /// Tell the runtime's block screen what this filter does
    /// ([`HostSlot`]); the filter's current state goes with it.
    pub(crate) fn attach(&self, slot: Arc<HostSlot>) {
        let running = lock(&self.inner).filter.list_version.is_some();
        slot.running(running);
        *lock(&self.slot) = Some(slot);
    }

    /// The bursts seen so far, left in the filter until
    /// [`DnsFilter::discard_bursts`], and the counter buckets that have
    /// ended by `now_ms`, taken out of the counters (put back by
    /// [`DnsFilter::put_back`] if the core did not take them).
    pub(crate) fn pending_events(&self, now_ms: i64) -> (Vec<BurstCandidate>, Vec<BlockedSummary>) {
        let mut inner = lock(&self.inner);
        let bursts = inner.session.bursts().to_vec();
        let counters = inner.session.engine_mut().counters_mut();
        counters.pull_forward(now_ms);
        let closed = counters.take_closed(now_ms);
        (bursts, closed)
    }

    pub(crate) fn discard_bursts(&self, n: usize) {
        lock(&self.inner).session.discard_bursts(n);
    }

    /// Buckets the core did not take.
    pub(crate) fn put_back(&self, buckets: impl IntoIterator<Item = BlockedSummary>) {
        let mut inner = lock(&self.inner);
        let counters = inner.session.engine_mut().counters_mut();
        for b in buckets {
            if counters.put_back(b).is_err() {
                tracing::warn!("a bucket of blocked lookups was not kept");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    /// Records what the filter tells the bypass check.
    #[derive(Default)]
    struct Spy {
        blocked: Mutex<Vec<String>>,
        running: Mutex<Vec<bool>>,
    }

    impl BlockScreenHost for Spy {
        fn decide(&self, _host: &str) -> Option<String> {
            None
        }
        fn shown(&self) {}
        fn went_back(&self) {}
        fn layer1_blocked(&self, name: &str) {
            lock(&self.blocked).push(name.to_owned());
        }
        fn set_layer1_running(&self, running: bool) {
            lock(&self.running).push(running);
        }
    }

    const NOW: i64 = 1_800_000_000_000;
    const PHONE: SocketAddr =
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 1), 40000));

    fn query_message(id: u16, name: &str) -> Vec<u8> {
        query_message_of_type(id, name, 1)
    }

    fn query_message_of_type(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut m = vec![
            (id >> 8) as u8,
            id as u8,
            0x01,
            0x00,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&[0, 1]);
        m
    }

    fn query_packet(id: u16, name: &str) -> Vec<u8> {
        let dns = SocketAddr::new(IpAddr::V4(tunnel::DNS_V4), 53);
        packet::build_udp(PHONE, dns, &query_message(id, name)).expect("builds")
    }

    fn filter(sites: &[&str]) -> BlockFilter {
        BlockFilter {
            sites: sites.iter().map(|s| (*s).to_owned()).collect(),
            list_version: Some(1),
            ..BlockFilter::default()
        }
    }

    fn reply_rcode(step: &DnsStep) -> u8 {
        let DnsStep::Reply { packets } = step else {
            panic!("not a reply: {step:?}");
        };
        packet::parse_udp(&packets[0]).unwrap().payload[3] & 0x0f
    }

    #[test]
    fn a_blocked_name_gets_nxdomain_and_layer_two_hears_of_it() {
        let f = DnsFilter::new(None);
        let spy = Arc::new(Spy::default());
        let slot = Arc::new(HostSlot::default());
        slot.set(Some(spy.clone()));
        f.attach(slot);
        f.set_filter(filter(&["blocked.example"]));
        f.set_upstreams(vec!["192.0.2.53".into()]);

        let step = f.handle_packet(query_packet(7, "www.blocked.example"), NOW, true);
        assert_eq!(reply_rcode(&step), 3, "NXDOMAIN: {step:?}");
        assert_eq!(*lock(&spy.blocked), ["www.blocked.example"]);
        assert_eq!(lock(&spy.running).last(), Some(&true));

        // An allowed name goes upstream, and is not reported as blocked.
        let step = f.handle_packet(query_packet(8, "fine.example"), NOW, true);
        let DnsStep::Send { server, payload } = step else {
            panic!("not forwarded: {step:?}");
        };
        assert_eq!(server, "192.0.2.53:53");
        assert_eq!(payload.len(), query_message(0, "fine.example").len());
        assert_eq!(
            lock(&spy.blocked).len(),
            1,
            "an allowed name is not a block"
        );
    }

    /// The list a tester used on a Samsung phone (2026-12-14): `youtube.com`
    /// blocked, `accounts.youtube.com` allowed. Every lookup a browser makes
    /// for the site, to either of the tunnel's DNS addresses, for addresses
    /// (A, AAAA) and for the HTTPS record Chrome asks for first, gets
    /// `NXDOMAIN`.
    #[test]
    fn a_blocked_site_is_blocked_for_every_lookup_a_browser_makes() {
        let f = DnsFilter::new(None);
        f.set_upstreams(vec!["192.0.2.53".into()]);
        f.set_filter(BlockFilter {
            allowed: vec!["accounts.youtube.com".into()],
            ..filter(&["youtube.com"])
        });
        let phone_v6 = SocketAddr::new(IpAddr::V6(tunnel::TUNNEL_V6), 40001);
        let dns_v4 = SocketAddr::new(IpAddr::V4(tunnel::DNS_V4), 53);
        let dns_v6 = SocketAddr::new(IpAddr::V6(tunnel::DNS_V6), 53);
        let names = [
            "youtube.com",
            "www.youtube.com",
            "m.youtube.com",
            "WWW.YouTube.com",
        ];
        let mut id = 0;
        for name in names {
            for qtype in [1u16, 28, 65] {
                for (from, to) in [(PHONE, dns_v4), (phone_v6, dns_v6)] {
                    id += 1;
                    let q = packet::build_udp(from, to, &query_message_of_type(id, name, qtype))
                        .expect("builds");
                    let step = f.handle_packet(q, NOW, true);
                    assert_eq!(
                        reply_rcode(&step),
                        3,
                        "{name} type {qtype} to {to}: {step:?}"
                    );
                }
            }
        }
        // The block list comes before the allow list (BLOCKING.md §5): an
        // allowed site under a blocked one stays blocked.
        let step = f.handle_packet(query_packet(100, "accounts.youtube.com"), NOW, true);
        assert_eq!(reply_rcode(&step), 3, "{step:?}");
        // A name that only ends in the same letters is not the site.
        let step = f.handle_packet(query_packet(101, "notyoutube.com"), NOW, true);
        assert!(matches!(step, DnsStep::Send { .. }), "{step:?}");
    }

    #[test]
    fn the_status_says_which_list_the_running_filter_has() {
        let f = DnsFilter::new(None);
        assert_eq!(f.status().list_version, None);
        f.set_filter(BlockFilter {
            list_version: Some(4),
            ..filter(&["blocked.example"])
        });
        let s = f.status();
        assert_eq!(s.list_version, Some(4));
        assert!(!s.filter_refused);
        // A list the filter can't use is still the list it was given, and
        // says so.
        f.set_filter(BlockFilter {
            list_version: Some(5),
            ..filter(&["not a name"])
        });
        let s = f.status();
        assert_eq!(s.list_version, Some(5));
        assert!(s.filter_refused);
    }

    #[test]
    fn without_an_upstream_an_allowed_name_fails_and_is_not_a_block() {
        let f = DnsFilter::new(None);
        let spy = Arc::new(Spy::default());
        let slot = Arc::new(HostSlot::default());
        slot.set(Some(spy.clone()));
        f.attach(slot);
        f.set_filter(filter(&["blocked.example"]));

        let step = f.handle_packet(query_packet(9, "fine.example"), NOW, true);
        assert_eq!(reply_rcode(&step), 2, "SERVFAIL: {step:?}");
        assert!(lock(&spy.blocked).is_empty());
    }

    #[test]
    fn a_new_list_applies_from_the_next_packet() {
        let f = DnsFilter::new(None);
        f.set_upstreams(vec!["192.0.2.53".into()]);
        f.set_filter(filter(&["blocked.example"]));
        let step = f.handle_packet(query_packet(1, "blocked.example"), NOW, true);
        assert_eq!(reply_rcode(&step), 3);

        // A loosening the core has let through.
        f.set_filter(filter(&[]));
        let step = f.handle_packet(query_packet(2, "blocked.example"), NOW, true);
        assert!(matches!(step, DnsStep::Send { .. }), "{step:?}");

        // The instance's own host is always allowed.
        let mut keep = filter(&["faro.example"]);
        keep.instance_host = Some("faro.example".into());
        f.set_filter(keep);
        let step = f.handle_packet(query_packet(3, "faro.example"), NOW, true);
        assert!(matches!(step, DnsStep::Send { .. }), "{step:?}");
    }

    #[test]
    fn the_filter_tells_layer_two_whether_it_runs() {
        let f = DnsFilter::new(None);
        let spy = Arc::new(Spy::default());
        let slot = Arc::new(HostSlot::default());
        f.attach(slot.clone());
        // The runtime starts after the filter: it hears the state then.
        f.set_filter(filter(&["blocked.example"]));
        slot.set(Some(spy.clone()));
        assert_eq!(lock(&spy.running).as_slice(), [true]);
        f.stopped();
        assert_eq!(lock(&spy.running).as_slice(), [true, false]);
        // No list yet is not a filter to bypass.
        f.set_filter(BlockFilter::default());
        assert_eq!(lock(&spy.running).last(), Some(&false));
    }

    #[test]
    fn blocked_lookups_are_counted_for_the_core_and_kept_until_it_takes_them() {
        let f = DnsFilter::new(None);
        f.set_filter(filter(&["blocked.example"]));
        for id in 0..3 {
            f.handle_packet(query_packet(id, "blocked.example"), NOW, true);
        }
        // Nothing has ended yet.
        let (_, closed) = f.pending_events(NOW);
        assert!(closed.is_empty());
        // Ten minutes on, the bucket has closed.
        let (_, closed) = f.pending_events(NOW + 11 * 60_000);
        assert_eq!(closed.len(), 1);
        // The member's own sites are counted, not itemised (only adult and
        // gambling hosts are).
        assert_eq!(closed[0].by_category.values().sum::<u32>(), 3);
        // The core was away: the bucket is put back and offered again.
        f.put_back(closed);
        let (_, closed) = f.pending_events(NOW + 11 * 60_000);
        assert_eq!(closed.len(), 1);
    }

    #[test]
    fn the_tunnel_network_is_the_same_on_every_run() {
        let n = tunnel_network();
        assert_eq!(n, tunnel_network());
        assert_eq!(n.ipv4_dns, tunnel::DNS_V4.to_string());
        assert!(n.ipv4_routes.contains(&n.ipv4_dns));
        assert_eq!(n.mtu, 1500);
    }

    #[test]
    fn upstreams_parse_as_the_system_reports_them() {
        assert_eq!(
            parse_upstream("192.0.2.1"),
            Some("192.0.2.1:53".parse().unwrap())
        );
        assert_eq!(
            parse_upstream("[2001:db8::1]:5353"),
            Some("[2001:db8::1]:5353".parse().unwrap())
        );
        let scoped = parse_upstream("fe80::1%4").unwrap();
        assert_eq!(server_record(&scoped).scope_id, 4);
        // Java's `Inet6Address.getHostAddress` can name the interface
        // instead; the VPN service passes the number (`scopeId`).
        assert_eq!(parse_upstream("fe80::1%wlan0"), None);
        assert_eq!(parse_upstream("not an address"), None);
    }
}
