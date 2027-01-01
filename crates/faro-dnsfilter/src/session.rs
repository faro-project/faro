//! Forwarding, as the tunnel or the resolver runs it: a [`FramedSession`]
//! wraps the [`Engine`] with the queries in flight, so the caller only
//! moves bytes between its clients and its sockets.
//!
//! ```text
//! packet  ─▶ Session::packet ───────┬▶ Reply: send it back (NXDOMAIN, or SERVFAIL without an upstream)
//! message ─▶ MessageSession::query ─┤
//!                                   └▶ Send: UDP to the upstream resolver ─▶ answer ─┬▶ Reply: the checked answer
//!                                                                                    ├▶ SendTcp: fetch it again over TCP
//!                                                                                    └▶ Nothing
//! ```
//!
//! The session is generic over a [`Framer`], which says how queries
//! arrive and replies leave ([`framer`](crate::framer) has the table):
//!
//! * [`Session`] (an [`IpFramer`]) takes raw IP packets from a packet
//!   tunnel and gives packets back: the iPhone, and Android.
//! * [`MessageSession`] (a [`MessageFramer`]) takes bare DNS messages from
//!   a resolver's UDP and TCP sockets, each with the caller's token for the
//!   client, and gives each reply back with that token: a computer. A TCP
//!   query comes without its two-byte length; the caller strips it.
//!
//! Everything below is the same for both.
//!
//! * **Ids.** Each forwarded query gets a random id of the session's own,
//!   unused by any other query in flight, so two clients that picked the
//!   same id can't get each other's answers. The client's id is put back
//!   in the answer. An answer must come from the server its query went to,
//!   carry exactly the query's question, and arrive within
//!   [`UDP_TIMEOUT_MS`] (or [`TCP_TIMEOUT_MS`] once fetched over TCP).
//!   Anything else is ignored.
//! * **Truncated answers.** One with `TC` set is never passed on, because
//!   the client would retry over TCP and the tunnel answers no TCP. The
//!   session asks for the whole answer from the same resolver over TCP
//!   ([`FramedStep::SendTcp`]) and sends that back over UDP, in fragments
//!   when it is larger than [`tunnel::MTU`](crate::tunnel::MTU). A [`MessageSession`] does the
//!   same, and sends the whole answer as one message (one datagram to a
//!   UDP client).
//! * **Every answer is checked** ([`Engine::check_answer`]) before it goes
//!   back: a blocked alias target gets `NXDOMAIN`, an answer that can't be
//!   read gets `SERVFAIL`.
//! * **No resolver.** With no upstream known (none found, or none usable),
//!   an allowed name gets `SERVFAIL` at once: the filter fails closed, and
//!   apps fail fast rather than wait. Faro never falls back to a resolver of
//!   its own choosing.
//! * **Failover.** When a query sent to the preferred resolver times out,
//!   the next one becomes preferred, until one sent to it does. The client
//!   retries on its own. That is [`Failover::Stay`], which every session has
//!   unless its caller chose [`Failover::InOrder`]
//!   ([`FramedSession::set_failover`]): there the resolvers get a query one
//!   after another until one answers it, the first being the one to rely on, the
//!   same query at the same time is sent once, and a circle ends
//!   ([`failover`](crate::failover) has the rule).
//! * **A query that can't be sent** ([`FramedSession::failed`]: no route, no
//!   IPv6) goes to the next resolver at once, and to each at most once. Which
//!   one is preferred stays as it is.
//! * **Upstreams that would loop** are refused ([`Framer::upstream_addr`]):
//!   loopback (where a computer's resolver itself listens) and the
//!   tunnel's own addresses, among others.
//!
//! **Privacy.** The session holds a forwarded query (and so its name) only
//! while it is in flight: until its answer comes back, it fails, or it
//! times out. At most [`MAX_PENDING`] are held, each at most
//! [`MAX_QUERY`] bytes, so an app flooding the tunnel can't make it hold
//! more than 2 MiB of them. Its `Debug` output never shows one.
//! (Under [`Failover::InOrder`] each is held four times; a name and its answer
//! stay for as long as another resolver still has the query, and for
//! [`UDP_TIMEOUT_MS`] where the name was looked up twice; and
//! a name that failed while it was looked up twice, for some
//! [`SHUT_MS`](crate::failover::SHUT_MS) after that.)

use crate::dns;
use crate::failover::{Failover, InOrder, Next};
use crate::framer::{Framer, IpFramer, MessageFramer, MessageReply};
use crate::{Action, AnswerCheck, BurstCandidate, Engine, Reject};
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;

/// Most queries in flight. When full, the oldest is given up.
pub const MAX_PENDING: usize = 512;
/// Largest query forwarded. Real ones are a few hundred bytes, EDNS
/// padding included; a larger one gets `SERVFAIL`.
pub const MAX_QUERY: usize = 4096;
/// How long an answer over UDP may take.
pub const UDP_TIMEOUT_MS: i64 = 4_000;
/// How long an answer fetched again over TCP may take.
pub const TCP_TIMEOUT_MS: i64 = 10_000;
/// Most upstream resolvers kept.
pub const MAX_UPSTREAMS: usize = 8;
/// Most burst candidates held until [`FramedSession::take_bursts`].
pub const MAX_BURSTS: usize = 16;

/// Why a step does nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skipped {
    /// The packet or message was dropped ([`Action::Drop`]).
    Dropped(Reject),
    /// An answer to no query in flight: late, a duplicate, or forged.
    NotPending,
    /// From another server than the one its query went to.
    WrongServer,
    /// Its question is not the query's.
    WrongQuestion,
    /// A UDP answer to a query that is being fetched over TCP.
    AwaitingTcp,
    /// With [`Failover::InOrder`]: [`FramedSession::next_step`] says what comes
    /// of it.
    Waits,
    /// The reply could not be built (an answer too large for a datagram).
    Unbuildable,
}

/// What the tunnel should do next: a [`FramedStep`] whose replies are
/// packets.
pub type Step = FramedStep<Vec<Vec<u8>>>;

/// What the resolver should do next: a [`FramedStep`] whose replies are
/// DNS messages, each for one of its clients.
pub type MessageStep<C> = FramedStep<MessageReply<C>>;

/// What the caller should do next. `R` is the framer's reply
/// ([`Framer::Reply`]).
#[derive(Clone, PartialEq, Eq)]
pub enum FramedStep<R> {
    /// Send this back: for a [`Session`], packets to write to the tunnel,
    /// in order; for a [`MessageSession`], one message and the client it
    /// goes to.
    Reply(R),
    /// Send `payload` to `server` over UDP, and the answer to
    /// [`FramedSession::answer`].
    Send {
        server: SocketAddr,
        payload: Vec<u8>,
    },
    /// Send `payload` to `server` over TCP (with the two-byte length in
    /// front), and the answer, without its length, to
    /// [`FramedSession::answer`] with `tcp` set. If that fails, call
    /// [`FramedSession::failed`] with `id`.
    SendTcp {
        server: SocketAddr,
        id: u16,
        payload: Vec<u8>,
    },
    /// Nothing to do.
    Nothing(Skipped),
}

impl<R> FramedStep<R> {
    /// Sizes only: a forwarded payload holds an allowed name, and so may
    /// a reply.
    fn fmt_with(
        &self,
        f: &mut fmt::Formatter<'_>,
        reply: impl FnOnce(&R, &mut fmt::Formatter<'_>) -> fmt::Result,
    ) -> fmt::Result {
        match self {
            FramedStep::Reply(r) => reply(r, f),
            FramedStep::Send { server, payload } => {
                write!(f, "Send({server}, {} bytes)", payload.len())
            }
            FramedStep::SendTcp {
                server,
                id,
                payload,
            } => write!(f, "SendTcp({server}, id {id}, {} bytes)", payload.len()),
            FramedStep::Nothing(why) => write!(f, "Nothing({why:?})"),
        }
    }
}

impl fmt::Debug for Step {
    /// Sizes only: a forwarded payload holds an allowed name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_with(f, |p, f| write!(f, "Reply({} packets)", p.len()))
    }
}

impl<C: fmt::Debug> fmt::Debug for MessageStep<C> {
    /// Sizes only: a forwarded payload or a reply holds an allowed name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_with(f, |r, f| write!(f, "Reply({r:?})"))
    }
}

/// A query in flight. `R` is the framer's [`Framer::ReplyTo`].
struct Pending<R> {
    reply_to: R,
    /// The client's query, with the client's id.
    query: Vec<u8>,
    server: SocketAddr,
    sent_ms: i64,
    tcp: bool,
    /// The resolvers it was sent to, or tried to be.
    tried: Vec<SocketAddr>,
}

impl<R> Pending<R> {
    fn expired(&self, now_ms: i64) -> bool {
        let limit = if self.tcp {
            TCP_TIMEOUT_MS
        } else {
            UDP_TIMEOUT_MS
        };
        overdue(self.sent_ms, now_ms, limit)
    }

    /// The query as it goes upstream: the session's id in front.
    fn upstream(&self, id: u16) -> Vec<u8> {
        with_id(&self.query, id)
    }
}

impl<R: fmt::Debug> fmt::Debug for Pending<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending")
            .field("reply_to", &self.reply_to)
            .field("query_bytes", &self.query.len())
            .field("server", &self.server)
            .field("sent_ms", &self.sent_ms)
            .field("tcp", &self.tcp)
            .field("tried", &self.tried)
            .finish()
    }
}

/// A clock that jumped back counts as time passing.
pub(crate) fn overdue(sent_ms: i64, now_ms: i64, limit: i64) -> bool {
    now_ms.saturating_sub(sent_ms).unsigned_abs() > limit.unsigned_abs()
}

/// `query` with this id in front.
pub(crate) fn with_id(query: &[u8], id: u16) -> Vec<u8> {
    let mut q = query.to_vec();
    if let Some(head) = q.get_mut(..2) {
        head.copy_from_slice(&id.to_be_bytes());
    }
    q
}

/// Whether `answer` repeats the question of `query`, byte for byte.
pub(crate) fn same_question(query: &[u8], answer: &[u8]) -> bool {
    dns::parse_query(query).is_ok_and(|q| {
        let q = q.question_bytes();
        answer.get(4..6) == Some(&[0u8, 1][..]) && answer.get(12..12 + q.len()) == Some(q)
    })
}

/// The session of a packet tunnel (the iPhone, Android): IP packets in,
/// IP packets out.
pub type Session = FramedSession<IpFramer>;

/// The session of a resolver on the computer itself: DNS messages in,
/// each with the caller's token `C` for its client, and messages out to
/// that client.
pub type MessageSession<C> = FramedSession<MessageFramer<C>>;

/// The engine with the queries in flight, for one tunnel or resolver.
pub struct FramedSession<F: Framer> {
    engine: Engine,
    framer: F,
    upstreams: Vec<SocketAddr>,
    preferred: usize,
    pending: HashMap<u16, Pending<F::ReplyTo>>,
    /// With [`Failover::InOrder`], in the place of `preferred` and `pending`.
    in_order: Option<InOrder<F::ReplyTo>>,
    rng: u64,
    bursts: Vec<BurstCandidate>,
}

impl<F: Framer> fmt::Debug for FramedSession<F> {
    /// Leaves out the id generator's state, from which the next ids could
    /// be guessed, and the framer's.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("engine", &self.engine)
            .field("upstreams", &self.upstreams)
            .field("preferred", &self.preferred)
            .field("pending", &self.pending)
            .field("in_order", &self.in_order)
            .field("bursts", &self.bursts)
            .finish()
    }
}

impl FramedSession<IpFramer> {
    /// A tunnel's session over `engine`. `seed` seeds the query ids: pass
    /// random bytes from the OS, so an off-path attacker can't guess them.
    pub fn new(engine: Engine, seed: u64) -> Self {
        FramedSession::with_framer(engine, IpFramer::default(), seed)
    }

    /// One packet from the tunnel.
    pub fn packet(&mut self, packet: &[u8], now_ms: i64, screen_on: bool) -> Step {
        self.expire(now_ms);
        let h = self.engine.handle_packet(packet, now_ms, screen_on);
        self.note_burst(h.burst);
        match h.action {
            Action::Reply(p) => FramedStep::Reply(vec![p]),
            Action::Drop(r) => FramedStep::Nothing(Skipped::Dropped(r)),
            Action::Forward { payload, reply_to } => self.forward(payload, reply_to, now_ms),
        }
    }
}

impl<C: Clone + fmt::Debug> FramedSession<MessageFramer<C>> {
    /// A resolver's session over `engine`. `seed` seeds the query ids: pass
    /// random bytes from the OS, so an off-path attacker can't guess them.
    pub fn new(engine: Engine, seed: u64) -> Self {
        FramedSession::with_framer(engine, MessageFramer::default(), seed)
    }

    /// One DNS query from `client`: a UDP datagram's payload, or one
    /// message read from a TCP connection **without** its two-byte length
    /// (the caller strips it, and puts one in front of the reply).
    /// `client` is the caller's own token, handed back with the reply; it
    /// must hold no name, since the session's `Debug` output shows it.
    pub fn query(
        &mut self,
        client: C,
        message: &[u8],
        now_ms: i64,
        screen_on: bool,
    ) -> MessageStep<C> {
        self.expire(now_ms);
        let h = self.engine.handle_dns(message, now_ms, screen_on);
        self.note_burst(h.burst);
        match h.action {
            Action::Reply(message) => FramedStep::Reply(MessageReply { client, message }),
            Action::Drop(r) => FramedStep::Nothing(Skipped::Dropped(r)),
            Action::Forward { payload, reply_to } => {
                self.forward(payload, (client, reply_to), now_ms)
            }
        }
    }
}

impl<F: Framer> FramedSession<F> {
    /// A session over `engine` with this framer. `seed` seeds the query
    /// ids: pass random bytes from the OS, so an off-path attacker can't
    /// guess them. [`Session::new`] and [`MessageSession::new`] are this
    /// with Faro's two framers.
    pub fn with_framer(engine: Engine, framer: F, seed: u64) -> Self {
        let mut s = FramedSession {
            engine,
            framer,
            upstreams: Vec::new(),
            preferred: 0,
            pending: HashMap::new(),
            in_order: None,
            rng: seed,
            bursts: Vec::new(),
        };
        let r = s.next_random();
        s.framer.seed(r);
        s
    }

    /// How to go from one resolver to another. A caller that chooses
    /// [`Failover::InOrder`] calls [`Self::next_step`] after each query and
    /// each answer, and at [`Self::next_step_ms`].
    pub fn set_failover(&mut self, how: Failover) {
        self.preferred = 0;
        self.in_order = match how {
            Failover::Stay => None,
            Failover::InOrder => {
                let seed = self.next_random();
                Some(InOrder::new(&self.upstreams, seed))
            }
        };
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    pub fn engine_mut(&mut self) -> &mut Engine {
        &mut self.engine
    }

    /// Use these resolvers, the network's own, in order of preference.
    /// Unusable addresses ([`Framer::upstream_addr`]:
    /// [`tunnel::upstream_addr`](crate::tunnel::upstream_addr) for a tunnel,
    /// [`message_upstream_addr`](crate::framer::message_upstream_addr) for
    /// a resolver) and duplicates are left out, and at most
    /// [`MAX_UPSTREAMS`] kept. Returns the ones kept.
    pub fn set_upstreams(
        &mut self,
        servers: impl IntoIterator<Item = SocketAddr>,
    ) -> &[SocketAddr] {
        let mut kept: Vec<SocketAddr> = Vec::new();
        for s in servers
            .into_iter()
            .filter_map(|a| self.framer.upstream_addr(a))
        {
            if !kept.contains(&s) && kept.len() < MAX_UPSTREAMS {
                kept.push(s);
            }
        }
        if kept != self.upstreams {
            self.upstreams = kept;
            self.preferred = 0;
            if let Some(o) = &mut self.in_order {
                o.set_servers(&self.upstreams);
            }
        }
        &self.upstreams
    }

    /// The resolvers in use, in order of preference.
    pub fn upstreams(&self) -> &[SocketAddr] {
        &self.upstreams
    }

    /// The resolver new queries go to.
    pub fn preferred_upstream(&self) -> Option<SocketAddr> {
        match &self.in_order {
            Some(o) => o.first(),
            None => self.upstreams.get(self.preferred).copied(),
        }
    }

    /// Queries in flight.
    pub fn pending(&self) -> usize {
        let waiting = self.in_order.as_ref().map_or(0, InOrder::waiting);
        self.pending.len() + waiting
    }

    /// Bursts seen and not yet taken or discarded, oldest first.
    pub fn bursts(&self) -> &[BurstCandidate] {
        &self.bursts
    }

    /// Drop the first `n` bursts, once they have been recorded.
    pub fn discard_bursts(&mut self, n: usize) {
        self.bursts.drain(..n.min(self.bursts.len()));
    }

    /// Bursts seen since the last call, oldest first.
    pub fn take_bursts(&mut self) -> Vec<BurstCandidate> {
        std::mem::take(&mut self.bursts)
    }

    fn forward(
        &mut self,
        payload: &[u8],
        reply_to: F::ReplyTo,
        now_ms: i64,
    ) -> FramedStep<F::Reply> {
        if self.upstreams.is_empty() || payload.len() > MAX_QUERY {
            return self.error_reply(&reply_to, payload, Rcode::ServFail);
        }
        if let Some(o) = &mut self.in_order {
            o.ask(reply_to, payload, now_ms);
            return FramedStep::Nothing(Skipped::Waits);
        }
        if self.pending.len() >= MAX_PENDING {
            let oldest = self.pending.iter().min_by_key(|(_, p)| p.sent_ms);
            if let Some(id) = oldest.map(|(id, _)| *id) {
                self.pending.remove(&id);
            }
        }
        let p = Pending {
            reply_to,
            query: payload.to_vec(),
            server: self.upstreams[0],
            sent_ms: now_ms,
            tcp: false,
            tried: Vec::new(),
        };
        self.send(p, now_ms)
    }

    /// To the preferred resolver, or the next after it that `p` wasn't sent to
    /// yet, under a new id. With none left the client gets `SERVFAIL`.
    fn send(&mut self, mut p: Pending<F::ReplyTo>, now_ms: i64) -> FramedStep<F::Reply> {
        let n = self.upstreams.len();
        let mut all = (0..n).map(|k| self.upstreams[(self.preferred + k) % n]);
        let Some(server) = all.find(|s| !p.tried.contains(s)) else {
            return self.error_reply(&p.reply_to, &p.query, Rcode::ServFail);
        };
        p.server = server;
        p.sent_ms = now_ms;
        p.tcp = false;
        p.tried.push(server);
        let id = self.free_id();
        let step = FramedStep::Send {
            server,
            payload: p.upstream(id),
        };
        self.pending.insert(id, p);
        step
    }

    /// With [`Failover::InOrder`]: what is to be done now. Perform it like any
    /// other step, until this is `None`; after each query, answer and failure,
    /// and at [`Self::next_step_ms`].
    pub fn next_step(&mut self, now_ms: i64) -> Option<FramedStep<F::Reply>> {
        Some(match self.in_order.as_mut()?.next(now_ms)? {
            Next::Send { server, payload } => FramedStep::Send { server, payload },
            Next::SendTcp {
                server,
                id,
                payload,
            } => FramedStep::SendTcp {
                server,
                id,
                payload,
            },
            // (On a computer, where the screen always counts as on.)
            Next::Answer {
                reply_to,
                query,
                answer: Some(answer),
            } => self.finish(&reply_to, &query, &answer, now_ms, true),
            Next::Answer {
                reply_to, query, ..
            } => self.error_reply(&reply_to, &query, Rcode::ServFail),
        })
    }

    /// When [`Self::next_step`] has something to do though nothing comes: call
    /// it then. `None` if it has nothing.
    pub fn next_step_ms(&self, now_ms: i64) -> Option<i64> {
        self.in_order.as_ref()?.next_ms(now_ms)
    }

    /// An answer from `server` over UDP, or over TCP (`tcp`, without the
    /// length in front) after [`FramedStep::SendTcp`].
    pub fn answer(
        &mut self,
        server: SocketAddr,
        answer: &[u8],
        tcp: bool,
        now_ms: i64,
        screen_on: bool,
    ) -> FramedStep<F::Reply> {
        self.expire(now_ms);
        if let Some(o) = &mut self.in_order {
            return FramedStep::Nothing(o.answer(server, answer, tcp, now_ms));
        }
        let Some(&[hi, lo]) = answer.get(..2) else {
            return FramedStep::Nothing(Skipped::NotPending);
        };
        let id = u16::from_be_bytes([hi, lo]);
        let Some(p) = self.pending.get_mut(&id) else {
            return FramedStep::Nothing(Skipped::NotPending);
        };
        if p.server != server {
            return FramedStep::Nothing(Skipped::WrongServer);
        }
        if !dns::is_response_to(answer, id) {
            return FramedStep::Nothing(Skipped::NotPending);
        }
        if p.tcp && !tcp {
            return FramedStep::Nothing(Skipped::AwaitingTcp);
        }
        if !same_question(&p.query, answer) {
            return FramedStep::Nothing(Skipped::WrongQuestion);
        }
        if !tcp && dns::is_truncated(answer) {
            p.tcp = true;
            p.sent_ms = now_ms;
            return FramedStep::SendTcp {
                server,
                id,
                payload: p.upstream(id),
            };
        }
        let Some(p) = self.pending.remove(&id) else {
            return FramedStep::Nothing(Skipped::NotPending);
        };
        self.finish(&p.reply_to, &p.query, answer, now_ms, screen_on)
    }

    /// `answer` to `query` for the client, if the engine lets it through.
    fn finish(
        &mut self,
        reply_to: &F::ReplyTo,
        query: &[u8],
        answer: &[u8],
        now_ms: i64,
        screen_on: bool,
    ) -> FramedStep<F::Reply> {
        // (It parsed when it came.)
        let Ok(q) = dns::parse_query(query) else {
            return FramedStep::Nothing(Skipped::NotPending);
        };
        match self.engine.check_answer(&q.name, answer, now_ms, screen_on) {
            AnswerCheck::Pass => {
                let mut out = answer.to_vec();
                if let Some(head) = out.get_mut(..2) {
                    head.copy_from_slice(&self.framer.client_id(reply_to).to_be_bytes());
                }
                match self.framer.answer(reply_to, &out) {
                    Ok(reply) => FramedStep::Reply(reply),
                    Err(_) => self.error_reply(reply_to, query, Rcode::ServFail),
                }
            }
            AnswerCheck::Blocked { burst, .. } => {
                self.note_burst(burst);
                self.error_reply(reply_to, query, Rcode::NxDomain)
            }
            AnswerCheck::Unreadable(_) => self.error_reply(reply_to, query, Rcode::ServFail),
        }
    }

    /// Sending the query with `id` failed. Over UDP it goes to the next
    /// resolver now (another [`FramedStep::Send`], with another id). If each
    /// has had it, the client gets `SERVFAIL` rather than waiting. So it does
    /// if the fetch over TCP failed. (With [`Failover::InOrder`] either is an
    /// error like any other, and [`Self::next_step`] says what comes of it.)
    pub fn failed(&mut self, id: u16, now_ms: i64) -> FramedStep<F::Reply> {
        self.expire(now_ms);
        if let Some(o) = &mut self.in_order {
            return FramedStep::Nothing(o.failed(id, now_ms));
        }
        let Some(p) = self.pending.remove(&id) else {
            return FramedStep::Nothing(Skipped::NotPending);
        };
        if p.tcp {
            return self.error_reply(&p.reply_to, &p.query, Rcode::ServFail);
        }
        self.send(p, now_ms)
    }

    /// Give up on queries whose answer is overdue, and move on from the
    /// preferred resolver if one of them went there (or to another, since it
    /// couldn't be sent there: then from both). Every other call does
    /// this first; the caller needs no timer for it. Returns how many were
    /// given up.
    pub fn expire(&mut self, now_ms: i64) -> usize {
        let before = self.pending();
        if let Some(o) = &mut self.in_order {
            o.run(now_ms);
            return before - self.pending();
        }
        // How far from the preferred one, itself included, one was left
        // unanswered that it had, or was to have.
        let mut left = 0;
        let (n, first) = (self.upstreams.len(), self.preferred);
        let preferred = self.preferred_upstream();
        self.pending.retain(|_, p| {
            let keep = !p.expired(now_ms);
            if !keep && p.tried.iter().any(|s| Some(*s) == preferred) {
                let at = self.upstreams.iter().position(|s| *s == p.server);
                left = left.max(at.map_or(0, |at| (at + n - first) % n + 1));
            }
            keep
        });
        if left > 0 {
            self.preferred = (first + left) % n;
        }
        before - self.pending()
    }

    fn note_burst(&mut self, burst: Option<BurstCandidate>) {
        if let Some(b) = burst {
            if self.bursts.len() >= MAX_BURSTS {
                self.bursts.remove(0);
            }
            self.bursts.push(b);
        }
    }

    fn next_random(&mut self) -> u64 {
        splitmix(&mut self.rng)
    }

    /// A random id no query in flight uses. There are at most
    /// [`MAX_PENDING`] of 65536 in use, so a few tries always find one.
    fn free_id(&mut self) -> u16 {
        loop {
            let r = self.next_random();
            for shift in [0, 16, 32, 48] {
                let id = (r >> shift) as u16;
                if !self.pending.contains_key(&id) {
                    return id;
                }
            }
        }
    }

    /// An `NXDOMAIN` or `SERVFAIL` for the client's query, to the client.
    fn error_reply(
        &mut self,
        reply_to: &F::ReplyTo,
        query: &[u8],
        rcode: Rcode,
    ) -> FramedStep<F::Reply> {
        let Ok(q) = dns::parse_query(query) else {
            return FramedStep::Nothing(Skipped::Unbuildable);
        };
        let msg = match rcode {
            Rcode::NxDomain => q.nxdomain(),
            Rcode::ServFail => q.servfail(),
        };
        match self.framer.error(reply_to, &msg) {
            Ok(reply) => FramedStep::Reply(reply),
            Err(_) => FramedStep::Nothing(Skipped::Unbuildable),
        }
    }
}

/// splitmix64.
pub(crate) fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[derive(Clone, Copy)]
enum Rcode {
    NxDomain,
    ServFail,
}
