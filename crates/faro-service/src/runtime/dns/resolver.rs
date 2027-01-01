//! The resolver: `127.0.0.1:53` and `[::1]:53`, UDP and TCP (BLOCKING.md
//! §8.1), over `faro_dnsfilter::MessageSession`.
//!
//! One task owns the session; small tasks read the sockets and send what
//! they read to it, so every decision, count and id is made in one place.
//!
//! * **UDP**: each datagram is one query; the reply goes back from the same
//!   socket to the same peer. A truncated upstream answer is fetched again
//!   over TCP by the session and sent whole, so the send buffer is raised
//!   above macOS's 9216-byte `net.inet.udp.maxdgram`.
//! * **TCP**: each message has its two-byte length stripped before the
//!   session sees it and put back on the reply (RFC 7766). At most
//!   [`MAX_TCP_CONNS`] connections, each closed after [`TCP_IDLE`] without
//!   a query.
//! * **Upstreams** come from the keeper (the system's own servers from
//!   before Faro) and are reached from sockets of the resolver's own, bound
//!   to the wildcard address, never through `127.0.0.1`.
//! * **Which upstream is asked** is [`FAILOVER`]: on Linux one
//!   after another until one answers, in order, since the last ones may be named
//!   by a stranger there (`faro_platform_linux::dns`), and a name that several
//!   programs look up at the same time once for all of them; on a Mac and on Windows one stays until it
//!   is silent.
//! * **The filter** is rebuilt with `FilterOptions::EXACT` whenever the
//!   effective block list or the domain bundle changes: a computer blocks
//!   exactly what its list says, and only the always-blocked names before
//!   it has one (BLOCKING.md §18 P3).
//! * **Counts and bursts** are taken every [`COLLECT_EVERY`] and handed to
//!   the core as `blocked_summary` events and `dns` burst flags
//!   ([`dns_event_bodies`]), oldest first, kept until the core says they are
//!   in the outbox.

use super::{Control, Layer1Sink};
use crate::runtime::blocking::EffectiveFilter;
use crate::update::artifacts::Swaps;
use faro_core::clock::Clock;
use faro_detect::{DomainCategorizer, DomainCategorizerBuilder};
use faro_dnsfilter::session::MessageStep;
use faro_dnsfilter::{
    BlockedSummary, BurstCandidate, Engine, Failover, Filter, FilterConfig, FilterOptions,
    FramedStep, MessageFramer, MessageReply, MessageSession,
};
use faro_proto::body::{BlockedHost, EventBody, FlagBody, Rating, Reason, ReasonSource};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// Where the resolver listens on a computer.
pub const RESOLVER_LISTEN: [SocketAddr; 2] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), faro_dnsfilter::DNS_PORT),
    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), faro_dnsfilter::DNS_PORT),
];
/// How the resolver goes from one upstream to another.
const FAILOVER: Failover = if cfg!(target_os = "linux") {
    Failover::InOrder
} else {
    Failover::Stay
};
/// Most TCP connections at once.
pub const MAX_TCP_CONNS: usize = 64;
/// A TCP connection with no query for this long is closed.
pub const TCP_IDLE: Duration = Duration::from_secs(10);
/// How long an upstream TCP fetch may take
/// (`faro_dnsfilter::session::TCP_TIMEOUT_MS`).
const TCP_FETCH: Duration = Duration::from_millis(faro_dnsfilter::session::TCP_TIMEOUT_MS as u64);
/// How often counts and bursts are handed to the core.
pub const COLLECT_EVERY: Duration = Duration::from_secs(10);
/// Most event bodies kept for the core (a day of buckets and a few bursts).
const MAX_WAITING_EVENTS: usize = 200;
/// Hosts a `blocked_summary` lists at most (as on the iPhone).
const MAX_SUMMARY_HOSTS: usize = 200;
/// Socket buffers: room for the largest reply, several times over.
const SOCKET_BUFFER: usize = 256 * 1024;
/// The largest datagram read.
const MAX_DATAGRAM: usize = 65_535;

/// What the resolver tells the keeper.
#[derive(Debug, Clone, Default)]
pub(crate) struct ResolverState {
    /// The first attempt to listen has been made.
    pub ready: bool,
    /// The addresses it listens on, or `None` while it can't.
    pub bound: Option<Vec<SocketAddr>>,
    /// The filter in use.
    pub filter: Option<Arc<Filter>>,
    /// A list is in force.
    pub list: bool,
    /// Counts filter changes.
    pub generation: u64,
}

/// Where a reply goes. Holds no name (it shows in the session's `Debug`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Client {
    Udp { socket: usize, peer: SocketAddr },
    Tcp(u64),
}

enum Ev {
    UdpQuery {
        socket: usize,
        peer: SocketAddr,
        msg: Vec<u8>,
    },
    TcpOpen {
        conn: u64,
        tx: mpsc::Sender<Vec<u8>>,
    },
    TcpQuery {
        conn: u64,
        msg: Vec<u8>,
    },
    TcpClosed {
        conn: u64,
    },
    Answer {
        server: SocketAddr,
        msg: Vec<u8>,
    },
    TcpAnswer {
        server: SocketAddr,
        id: u16,
        answer: Option<Vec<u8>>,
    },
}

/// Aborts its task when dropped.
struct Abort(JoinHandle<()>);

impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) struct ResolverParts {
    pub listen: Vec<SocketAddr>,
    pub clock: Arc<dyn Clock>,
    pub filter: watch::Receiver<EffectiveFilter>,
    /// The domain bundle in force (`Swaps::bundle`).
    pub swaps: Arc<Swaps>,
    pub upstreams: watch::Receiver<Vec<SocketAddr>>,
    pub control: mpsc::Sender<Control>,
    pub sink: Arc<dyn Layer1Sink>,
    /// Tell the sink it runs whenever a list is in force and it listens
    /// (no keeper to say whether the computer points here).
    pub report_running: bool,
    /// Take upstreams on loopback (`MessageFramer::with_loopback_upstreams`):
    /// [`super::StandaloneResolver`] only, never for the computer's DNS.
    pub loopback_upstreams: bool,
    pub state: watch::Sender<ResolverState>,
    pub retry_every: Duration,
}

/// The listening sockets and their reader tasks.
struct Listening {
    udp: Vec<Arc<UdpSocket>>,
    addrs: Vec<SocketAddr>,
    _tasks: Vec<Abort>,
}

/// The upstream sockets, one per family.
struct Upstream {
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    _tasks: Vec<Abort>,
}

fn udp_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    // Best effort: the replies still go out, only the largest may not.
    let _ = s.set_send_buffer_size(SOCKET_BUFFER);
    let _ = s.set_recv_buffer_size(SOCKET_BUFFER);
    s.bind(&addr.into())?;
    s.set_nonblocking(true)?;
    UdpSocket::from_std(s.into())
}

fn tcp_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    // A restart can listen again at once; another listener still can't
    // share the port.
    s.set_reuse_address(true)?;
    s.bind(&addr.into())?;
    s.listen(128)?;
    s.set_nonblocking(true)?;
    TcpListener::from_std(s.into())
}

/// Listen on every address that can be bound. `Err` if none can, or if
/// another program holds the port on one (then the system would reach it,
/// not us).
fn listen(addrs: &[SocketAddr], ev: &mpsc::Sender<Ev>) -> io::Result<Listening> {
    let mut udp = Vec::new();
    let mut bound = Vec::new();
    let mut tasks = Vec::new();
    let conns = Arc::new(AtomicUsize::new(0));
    let next_conn = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut last_err = None;
    for &a in addrs {
        let pair = udp_socket(a).and_then(|u| Ok((u, tcp_listener(a)?)));
        let (u, t) = match pair {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => return Err(e),
            Err(e) => {
                tracing::warn!(addr = %a, error = %e, "the resolver can't listen here");
                last_err = Some(e);
                continue;
            }
        };
        let u = Arc::new(u);
        let idx = udp.len();
        udp.push(u.clone());
        bound.push(a);
        tasks.push(Abort(tokio::spawn(read_udp(u, idx, ev.clone()))));
        tasks.push(Abort(tokio::spawn(accept_tcp(
            t,
            ev.clone(),
            conns.clone(),
            next_conn.clone(),
        ))));
    }
    if bound.is_empty() {
        return Err(last_err.unwrap_or_else(|| io::Error::other("no address to listen on")));
    }
    Ok(Listening {
        udp,
        addrs: bound,
        _tasks: tasks,
    })
}

async fn read_udp(sock: Arc<UdpSocket>, socket: usize, ev: mpsc::Sender<Ev>) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        match sock.recv_from(&mut buf).await {
            Ok((n, peer)) => {
                let msg = buf[..n].to_vec();
                if ev.send(Ev::UdpQuery { socket, peer, msg }).await.is_err() {
                    return;
                }
            }
            // ICMP port unreachable from an earlier reply, and the like.
            Err(e) => tracing::debug!(error = %e, "resolver UDP read"),
        }
    }
}

async fn accept_tcp(
    l: TcpListener,
    ev: mpsc::Sender<Ev>,
    conns: Arc<AtomicUsize>,
    next: Arc<std::sync::atomic::AtomicU64>,
) {
    loop {
        let (stream, _) = match l.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!(error = %e, "resolver TCP accept");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if conns.fetch_add(1, Ordering::SeqCst) >= MAX_TCP_CONNS {
            conns.fetch_sub(1, Ordering::SeqCst);
            drop(stream);
            continue;
        }
        let conn = next.fetch_add(1, Ordering::SeqCst);
        let ev = ev.clone();
        let conns = conns.clone();
        tokio::spawn(async move {
            tcp_conn(stream, conn, &ev).await;
            let _ = ev.send(Ev::TcpClosed { conn }).await;
            conns.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

async fn tcp_conn(stream: TcpStream, conn: u64, ev: &mpsc::Sender<Ev>) {
    let (mut rd, mut wr) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(16);
    if ev.send(Ev::TcpOpen { conn, tx }).await.is_err() {
        return;
    }
    let reader = async {
        loop {
            let mut len = [0u8; 2];
            match tokio::time::timeout(TCP_IDLE, rd.read_exact(&mut len)).await {
                Ok(Ok(_)) => {}
                _ => return,
            }
            let mut msg = vec![0u8; usize::from(u16::from_be_bytes(len))];
            match tokio::time::timeout(TCP_IDLE, rd.read_exact(&mut msg)).await {
                Ok(Ok(_)) => {}
                _ => return,
            }
            if ev.send(Ev::TcpQuery { conn, msg }).await.is_err() {
                return;
            }
        }
    };
    let writer = async {
        while let Some(frame) = rx.recv().await {
            if wr.write_all(&frame).await.is_err() {
                return;
            }
        }
    };
    // The reader ending closes the connection; replies still on their way
    // are dropped with it.
    tokio::select! {
        _ = reader => {}
        _ = writer => {}
    }
}

impl Upstream {
    fn open(ev: &mpsc::Sender<Ev>) -> Upstream {
        let mut tasks = Vec::new();
        let mut open = |addr: SocketAddr| match udp_socket(addr) {
            Ok(s) => {
                let s = Arc::new(s);
                tasks.push(Abort(tokio::spawn(read_answers(s.clone(), ev.clone()))));
                Some(s)
            }
            Err(e) => {
                tracing::warn!(error = %e, family = if addr.is_ipv6() { "IPv6" } else { "IPv4" }, "no upstream socket");
                None
            }
        };
        let v4 = open(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let v6 = open(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0));
        Upstream {
            v4,
            v6,
            _tasks: tasks,
        }
    }

    async fn send(&self, server: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let s = match server {
            SocketAddr::V4(_) => self.v4.as_ref(),
            SocketAddr::V6(_) => self.v6.as_ref(),
        };
        let s = s.ok_or_else(|| io::Error::other("no socket for this family"))?;
        s.send_to(payload, server).await.map(|_| ())
    }
}

async fn read_answers(sock: Arc<UdpSocket>, ev: mpsc::Sender<Ev>) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        match sock.recv_from(&mut buf).await {
            Ok((n, server)) => {
                let msg = buf[..n].to_vec();
                if ev.send(Ev::Answer { server, msg }).await.is_err() {
                    return;
                }
            }
            Err(e) => tracing::debug!(error = %e, "resolver upstream read"),
        }
    }
}

async fn tcp_fetch(server: SocketAddr, payload: Vec<u8>) -> Option<Vec<u8>> {
    let fetch = async {
        let mut s = TcpStream::connect(server).await?;
        let len = u16::try_from(payload.len()).map_err(io::Error::other)?;
        let mut frame = len.to_be_bytes().to_vec();
        frame.extend_from_slice(&payload);
        s.write_all(&frame).await?;
        let mut len = [0u8; 2];
        s.read_exact(&mut len).await?;
        let mut answer = vec![0u8; usize::from(u16::from_be_bytes(len))];
        s.read_exact(&mut answer).await?;
        io::Result::Ok(answer)
    };
    match tokio::time::timeout(TCP_FETCH, fetch).await {
        Ok(Ok(a)) => Some(a),
        _ => None,
    }
}

/// A `dns` burst flag and `blocked_summary` events for what the session
/// collected, as the iPhone records them (`faro_mobile`): a burst is a
/// `medium` flag with one `dns` reason; a summary lists at most 200 hosts,
/// and hosts it can't carry (over the cap, or with `_`) are counted in
/// `other_hosts`. Bursts first, then the buckets, oldest first.
pub fn dns_event_bodies(
    bursts: Vec<BurstCandidate>,
    closed: Vec<BlockedSummary>,
) -> Vec<EventBody> {
    let mut out = Vec::with_capacity(bursts.len() + closed.len());
    for b in bursts {
        out.push(EventBody::Flag(FlagBody {
            rating: Rating::Medium,
            reasons: vec![Reason {
                source: ReasonSource::Dns,
                label: b.to_string(),
                score: None,
            }],
            app: None,
            window_title: None,
            browser: None,
            thumbnail: None,
            burst: true,
            account: None,
        }));
    }
    for s in closed {
        let mut other = s.other_hosts;
        let mut hosts = Vec::new();
        for h in s.hosts {
            let fits = hosts.len() < MAX_SUMMARY_HOSTS
                && !h.host.is_empty()
                && h.host.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'
                });
            if fits {
                hosts.push(BlockedHost {
                    host: h.host,
                    category: h.category,
                    count: h.count,
                });
            } else {
                other = other.saturating_add(h.count);
            }
        }
        out.push(EventBody::BlockedSummary {
            bucket_start: s.bucket_start,
            bucket_secs: u64::from(s.bucket_secs),
            by_category: s.by_category.into_iter().collect::<BTreeMap<_, _>>(),
            hosts,
            other_hosts: other,
        });
    }
    out
}

struct Resolver {
    session: MessageSession<Client>,
    categorizer: Arc<DomainCategorizer>,
    filter: Arc<Filter>,
    list: bool,
    generation: u64,
    clock: Arc<dyn Clock>,
    sink: Arc<dyn Layer1Sink>,
    tcp: HashMap<u64, mpsc::Sender<Vec<u8>>>,
    /// Event bodies for the core, oldest first.
    waiting: VecDeque<EventBody>,
}

fn empty_categorizer() -> Arc<DomainCategorizer> {
    Arc::new(
        DomainCategorizerBuilder::new()
            .build()
            .unwrap_or_else(|e| unreachable!("an empty bundle always builds: {e}")),
    )
}

impl Resolver {
    fn new(p: &ResolverParts) -> Self {
        let categorizer = p.swaps.bundle().get().unwrap_or_else(empty_categorizer);
        let filter = Filter::with_options(
            categorizer.clone(),
            &FilterConfig::default(),
            FilterOptions::EXACT,
        )
        .unwrap_or_else(|e| unreachable!("the empty config always builds: {e}"));
        let seed = u64::from_le_bytes(faro_crypto::random_bytes::<8>());
        let engine = Engine::new(filter.clone());
        let mut session = if p.loopback_upstreams {
            MessageSession::with_framer(engine, MessageFramer::with_loopback_upstreams(), seed)
        } else {
            MessageSession::new(engine, seed)
        };
        session.set_failover(FAILOVER);
        Resolver {
            session,
            categorizer,
            filter: Arc::new(filter),
            list: false,
            generation: 0,
            clock: p.clock.clone(),
            sink: p.sink.clone(),
            tcp: HashMap::new(),
            waiting: VecDeque::new(),
        }
    }

    /// Take the effective filter (and the current bundle) into a new
    /// filter. A config the filter refuses keeps the one in use.
    fn rebuild(&mut self, eff: &EffectiveFilter) {
        let mut config = eff.config.clone();
        // A category this bundle has no bit for can't match anything.
        config.categories.retain(|c| c.bit().is_some());
        match Filter::with_options(self.categorizer.clone(), &config, FilterOptions::EXACT) {
            Ok(f) => {
                self.session.engine_mut().set_filter(f.clone());
                self.filter = Arc::new(f);
                self.list = eff.list_version.is_some();
                self.generation += 1;
                tracing::info!(
                    list = ?eff.list_version,
                    categories = ?self.filter.blocked_categories(),
                    sites = config.block.len(),
                    allowed = config.allow.len(),
                    "the resolver's filter changed"
                );
            }
            Err(e) => {
                tracing::error!(error = %e, "the resolver refused the block list; keeping the filter in use")
            }
        }
    }

    fn state(&self, bound: Option<Vec<SocketAddr>>) -> ResolverState {
        ResolverState {
            ready: true,
            bound,
            filter: Some(self.filter.clone()),
            list: self.list,
            generation: self.generation,
        }
    }

    fn collect(&mut self) {
        let bursts = self.session.take_bursts();
        let closed = self.session.engine_mut().take_closed(self.clock.wall_ms());
        self.waiting.extend(dns_event_bodies(bursts, closed));
        while self.waiting.len() > MAX_WAITING_EVENTS {
            self.waiting.pop_front();
            tracing::warn!("dropped the oldest blocked-lookup event: the core hasn't taken them");
        }
    }

    /// One query from a client.
    async fn query(
        &mut self,
        client: Client,
        msg: &[u8],
        listening: Option<&Listening>,
        upstream: &Upstream,
        ev: &mpsc::Sender<Ev>,
    ) {
        let now = self.clock.wall_ms();
        let step = self.session.query(client, msg, now, true);
        self.act(step, Some(msg), listening, upstream, ev).await;
    }

    /// What the session wants besides: after each event, and when it says.
    async fn next_steps(
        &mut self,
        listening: Option<&Listening>,
        upstream: &Upstream,
        ev: &mpsc::Sender<Ev>,
    ) {
        while let Some(step) = self.session.next_step(self.clock.wall_ms()) {
            self.act(step, None, listening, upstream, ev).await;
        }
    }

    /// Do what the session says, and what follows from it (a failed send).
    async fn act(
        &mut self,
        mut step: MessageStep<Client>,
        query: Option<&[u8]>,
        listening: Option<&Listening>,
        upstream: &Upstream,
        ev: &mpsc::Sender<Ev>,
    ) {
        loop {
            match step {
                FramedStep::Reply(MessageReply { client, message }) => {
                    if let Some(q) = query {
                        self.note_block(q, &message);
                    }
                    self.reply(client, message, listening).await;
                    return;
                }
                FramedStep::Send { server, payload } => {
                    if let Err(e) = upstream.send(server, &payload).await {
                        tracing::debug!(%server, error = %e, "upstream send failed");
                        let id = payload
                            .get(..2)
                            .map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
                        step = self.session.failed(id, self.clock.wall_ms());
                        continue;
                    }
                    return;
                }
                FramedStep::SendTcp {
                    server,
                    id,
                    payload,
                } => {
                    let ev = ev.clone();
                    tokio::spawn(async move {
                        let answer = tcp_fetch(server, payload).await;
                        let _ = ev.send(Ev::TcpAnswer { server, id, answer }).await;
                    });
                    return;
                }
                FramedStep::Nothing(_) => return,
            }
        }
    }

    /// A reply straight to a query with `NXDOMAIN` is the filter blocking
    /// the name asked: remember it for the bypass check. (A forwarded query
    /// never gets a reply here, and `SERVFAIL` is not a block.)
    fn note_block(&self, query: &[u8], reply: &[u8]) {
        if reply.get(3).map(|b| b & 0x0f) != Some(3) {
            return;
        }
        if let Ok(q) = faro_dnsfilter::dns::parse_query(query) {
            self.sink.blocked(q.name.as_str());
        }
    }

    async fn reply(&mut self, client: Client, message: Vec<u8>, listening: Option<&Listening>) {
        match client {
            Client::Udp { socket, peer } => {
                let Some(s) = listening.and_then(|l| l.udp.get(socket)) else {
                    return;
                };
                if let Err(e) = s.send_to(&message, peer).await {
                    tracing::debug!(error = %e, bytes = message.len(), "resolver reply not sent");
                }
            }
            Client::Tcp(conn) => {
                let Some(tx) = self.tcp.get(&conn) else {
                    return;
                };
                let Ok(len) = u16::try_from(message.len()) else {
                    return;
                };
                let mut frame = Vec::with_capacity(message.len() + 2);
                frame.extend_from_slice(&len.to_be_bytes());
                frame.extend_from_slice(&message);
                let _ = tx.try_send(frame);
            }
        }
    }
}

/// Wait for the core's answer about the events in flight; never with none.
async fn in_flight(f: &mut Option<(usize, oneshot::Receiver<usize>)>) -> (usize, Option<usize>) {
    match f {
        Some((n, rx)) => {
            let r = rx.await.ok();
            (*n, r)
        }
        None => std::future::pending().await,
    }
}

/// A watch's next change, or never once its sender is gone.
async fn changed<T>(rx: &mut Option<watch::Receiver<T>>) {
    let gone = match rx {
        Some(r) => r.changed().await.is_err(),
        None => std::future::pending().await,
    };
    if gone {
        *rx = None;
        std::future::pending::<()>().await;
    }
}

/// Run until `stop`, and then until the keeper has restored the system
/// (`released`), so lookups are answered until the computer no longer
/// points here.
pub(crate) async fn run(
    p: ResolverParts,
    mut stop: watch::Receiver<bool>,
    mut released: watch::Receiver<bool>,
) {
    let (ev_tx, mut ev_rx) = mpsc::channel::<Ev>(1024);
    let mut r = Resolver::new(&p);
    let ResolverParts {
        listen: addrs,
        filter,
        swaps,
        upstreams,
        control,
        state,
        retry_every,
        sink,
        report_running,
        ..
    } = p;
    let mut filter = Some(filter);
    let mut domain_swaps = Some(swaps.bundle().subscribe());
    let mut upstreams = Some(upstreams);
    let current = |rx: &mut Option<watch::Receiver<EffectiveFilter>>| {
        rx.as_mut()
            .map(|f| f.borrow_and_update().clone())
            .unwrap_or_default()
    };
    let eff = current(&mut filter);
    r.rebuild(&eff);
    let upstream = Upstream::open(&ev_tx);
    let set_upstreams = |r: &mut Resolver, up: &[SocketAddr]| {
        // Never itself, whatever it is told.
        let up = up.iter().copied().filter(|a| !addrs.contains(a));
        let kept = r.session.set_upstreams(up).len();
        tracing::info!(upstreams = kept, "the resolver's upstreams changed");
    };
    if let Some(u) = upstreams.as_mut() {
        let up = u.borrow_and_update().clone();
        set_upstreams(&mut r, &up);
    }
    let try_listen = |addrs: &[SocketAddr]| match listen(addrs, &ev_tx) {
        Ok(l) => {
            tracing::info!(addrs = ?l.addrs, "the resolver is listening");
            Some(l)
        }
        Err(e) => {
            tracing::error!(error = %e, "the resolver can't listen; trying again in a minute");
            None
        }
    };
    let mut listening = try_listen(&addrs);
    let publish = |r: &Resolver, l: &Option<Listening>| {
        state.send_replace(r.state(l.as_ref().map(|l| l.addrs.clone())));
        if report_running {
            sink.running(r.list && l.is_some());
        }
    };
    publish(&r, &listening);

    let stopping = async {
        let _ = stop.wait_for(|s| *s).await;
        let _ = tokio::time::timeout(Duration::from_secs(10), released.wait_for(|r| *r)).await;
    };
    tokio::pin!(stopping);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_collect = tokio::time::Instant::now();
    let mut last_listen = tokio::time::Instant::now();
    let mut flight: Option<(usize, oneshot::Receiver<usize>)> = None;
    loop {
        // (Never on another system than Linux: `FAILOVER`.)
        let now = r.clock.wall_ms();
        let due = r.session.next_step_ms(now);
        let due = due.map(|at| Duration::from_millis(at.saturating_sub(now).max(1) as u64));
        tokio::select! {
            _ = &mut stopping => break,
            _ = tokio::time::sleep(due.unwrap_or_default()), if due.is_some() => {
                r.next_steps(listening.as_ref(), &upstream, &ev_tx).await;
            }
            Some(ev) = ev_rx.recv() => {
                let now = r.clock.wall_ms();
                match ev {
                    Ev::UdpQuery { socket, peer, msg } => {
                        let client = Client::Udp { socket, peer };
                        r.query(client, &msg, listening.as_ref(), &upstream, &ev_tx).await;
                    }
                    Ev::TcpQuery { conn, msg } => {
                        let client = Client::Tcp(conn);
                        r.query(client, &msg, listening.as_ref(), &upstream, &ev_tx).await;
                    }
                    Ev::TcpOpen { conn, tx } => {
                        r.tcp.insert(conn, tx);
                    }
                    Ev::TcpClosed { conn } => {
                        r.tcp.remove(&conn);
                    }
                    Ev::Answer { server, msg } => {
                        let step = r.session.answer(server, &msg, false, now, true);
                        r.act(step, None, listening.as_ref(), &upstream, &ev_tx).await;
                    }
                    Ev::TcpAnswer { server, id, answer } => {
                        let step = match answer {
                            Some(a) => r.session.answer(server, &a, true, now, true),
                            None => r.session.failed(id, now),
                        };
                        r.act(step, None, listening.as_ref(), &upstream, &ev_tx).await;
                    }
                }
                r.next_steps(listening.as_ref(), &upstream, &ev_tx).await;
            }
            _ = changed(&mut filter) => {
                let eff = current(&mut filter);
                r.rebuild(&eff);
                publish(&r, &listening);
            }
            _ = changed(&mut domain_swaps) => {
                if let Some(d) = domain_swaps.as_mut() {
                    d.borrow_and_update();
                }
                if let Some(d) = swaps.bundle().get() {
                    tracing::info!(entries = d.len(), "the resolver took the new domain list");
                    r.categorizer = d;
                    let eff = filter.as_ref().map(|f| f.borrow().clone()).unwrap_or_default();
                    r.rebuild(&eff);
                    publish(&r, &listening);
                }
            }
            _ = changed(&mut upstreams) => {
                if let Some(u) = upstreams.as_mut() {
                    let up = u.borrow_and_update().clone();
                    set_upstreams(&mut r, &up);
                }
            }
            (n, done) = in_flight(&mut flight) => {
                flight = None;
                if let Some(done) = done {
                    r.waiting.drain(..done.min(n).min(r.waiting.len()));
                }
            }
            _ = tick.tick() => {
                r.session.expire(r.clock.wall_ms());
                r.next_steps(listening.as_ref(), &upstream, &ev_tx).await;
                if last_collect.elapsed() >= COLLECT_EVERY {
                    last_collect = tokio::time::Instant::now();
                    r.collect();
                    if flight.is_none() && !r.waiting.is_empty() {
                        let batch: Vec<EventBody> = r.waiting.iter().cloned().collect();
                        let n = batch.len();
                        let (tx, rx) = oneshot::channel();
                        if control.try_send(Control::DnsEvents(batch, tx)).is_ok() {
                            flight = Some((n, rx));
                        }
                    }
                }
                if listening.is_none() && last_listen.elapsed() >= retry_every {
                    last_listen = tokio::time::Instant::now();
                    listening = try_listen(&addrs);
                    if listening.is_some() {
                        publish(&r, &listening);
                    }
                }
            }
        }
    }
    if report_running {
        sink.running(false);
    }
    tracing::info!("the resolver stopped");
}
