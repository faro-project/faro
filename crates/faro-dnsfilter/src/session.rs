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
//!   ([`FramedSession::set_failover`]): there the first resolver is gone back
//!   to, an error goes on to the next, and a circle ends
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
//! times out. (Under [`Failover::InOrder`] also up to as many copies,
//! as briefly.) At most [`MAX_PENDING`] are held, each at most
//! [`MAX_QUERY`] bytes, so an app flooding the tunnel can't make it hold
//! more than 2 MiB of them. Its `Debug` output never shows one.

use crate::dns::{self, DnsQuery};
use crate::failover::{Failover, InOrder, ALIKE_AND_FAILED, MAX_ALIKE, PATIENCE_MS};
use crate::framer::{Framer, IpFramer, MessageFramer, MessageReply};
use crate::{Action, AnswerCheck, BurstCandidate, Engine, Reject};
use std::collections::{BTreeSet, HashMap};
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
    /// The answer to a copy ([`FramedSession::next_step`]) of a query that has
    /// been answered.
    Copy,
    /// Not good enough, and the query's copy is on its way to a resolver that
    /// may have a better answer.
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
    question: Question,
    server: SocketAddr,
    sent_ms: i64,
    tcp: bool,
    /// The same wherever it is sent.
    lookup: u64,
    /// How many had been sent with this one.
    number: u64,
    /// The resolvers it was sent to, or tried to be; `server` is the last.
    tried: Vec<SocketAddr>,
    /// What an earlier one of them answered, if a later one has nothing better.
    best: Option<Vec<u8>>,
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

    /// The parsed query. It parsed when it was stored, so this always
    /// succeeds.
    fn parsed(&self) -> Option<DnsQuery<'_>> {
        dns::parse_query(&self.query).ok()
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
            .field("best_bytes", &self.best.as_ref().map(Vec::len))
            .finish()
    }
}

/// A copy of a query for a resolver that is passed over, to see whether it is
/// back.
struct Again {
    server: SocketAddr,
    /// The one it is a copy of.
    lookup: u64,
    query: Vec<u8>,
    question: Question,
    now_ms: i64,
    /// Its id and number once [`FramedSession::next_step`] gave it out.
    sent: Option<(u16, u64)>,
}

impl Again {
    fn expired(&self, now_ms: i64) -> bool {
        overdue(self.now_ms, now_ms, UDP_TIMEOUT_MS)
    }
}

/// A clock that jumped back counts as time passing.
fn overdue(sent_ms: i64, now_ms: i64, limit: i64) -> bool {
    now_ms.saturating_sub(sent_ms).unsigned_abs() > limit.unsigned_abs()
}

/// `query` with this id in front.
fn with_id(query: &[u8], id: u16) -> Vec<u8> {
    let mut q = query.to_vec();
    if let Some(head) = q.get_mut(..2) {
        head.copy_from_slice(&id.to_be_bytes());
    }
    q
}

/// What a query asks, the same for all that ask the same in whatever case.
#[derive(Clone, PartialEq, Eq)]
struct Question(Vec<u8>);

impl Question {
    fn of(query: &[u8]) -> Question {
        let Ok(q) = dns::parse_query(query) else {
            return Question(Vec::new());
        };
        // (`DnsName` is in lower case.)
        let mut all = q.name.as_str().as_bytes().to_vec();
        all.extend(q.qtype.to_be_bytes());
        all.extend(q.qclass.to_be_bytes());
        Question(all)
    }
}

/// Whether `answer` repeats the question of `query`, byte for byte.
fn same_question(query: &[u8], answer: &[u8]) -> bool {
    dns::parse_query(query).is_ok_and(|q| {
        let q = q.question_bytes();
        answer.get(4..6) == Some(&[0u8, 1][..]) && answer.get(12..12 + q.len()) == Some(q)
    })
}

/// Why a query needs a resolver.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Why {
    New,
    /// It couldn't be sent to another.
    Unsent,
    /// Another answered this lookup with an error.
    Error(u64),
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
    /// With [`Failover::InOrder`], in the place of `preferred`.
    in_order: Option<InOrder>,
    /// Queries sent, copies too.
    sent: u64,
    pending: HashMap<u16, Pending<F::ReplyTo>>,
    again: Vec<Again>,
    /// Whom not to ask what, while anything like it is in flight there.
    shut: Vec<(SocketAddr, Question)>,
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
            .field("in_order", &self.in_order)
            .field("pending", &self.pending)
            .field("again", &self.again.len())
            .field("shut", &self.shut.len())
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
            in_order: None,
            sent: 0,
            pending: HashMap::new(),
            again: Vec::new(),
            shut: Vec::new(),
            rng: seed,
            bursts: Vec::new(),
        };
        let r = s.next_random();
        s.framer.seed(r);
        s
    }

    /// How to go from one resolver to another. A caller that chooses
    /// [`Failover::InOrder`] calls [`Self::next_step`] after each query, and
    /// about once a second.
    pub fn set_failover(&mut self, how: Failover) {
        self.preferred = 0;
        self.again.clear();
        self.shut.clear();
        self.in_order = (how == Failover::InOrder).then(|| {
            let mut o = InOrder::default();
            o.reset(self.upstreams.len());
            o
        });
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
            self.again.clear();
            self.shut.clear();
            if let Some(o) = &mut self.in_order {
                o.reset(self.upstreams.len());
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
        let at = match &self.in_order {
            Some(o) => o.first(|_| true)?,
            None => self.preferred,
        };
        self.upstreams.get(at).copied()
    }

    /// Queries in flight.
    pub fn pending(&self) -> usize {
        self.pending.len()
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
        let question = Question::of(payload);
        if self.pending.len() >= MAX_PENDING {
            if self.in_order.is_some() && self.comes_round(&question) {
                return self.error_reply(&reply_to, payload, Rcode::ServFail);
            }
            let oldest = self
                .pending
                .iter()
                .min_by_key(|(_, p)| p.sent_ms)
                .map(|(id, _)| *id);
            if let Some(id) = oldest {
                self.pending.remove(&id);
            }
        }
        let Some(server) = self.pick(&question, &[], Why::New) else {
            return self.error_reply(&reply_to, payload, Rcode::ServFail);
        };
        self.sent += 1;
        let lookup = self.sent;
        self.copy_for_those_passed(payload, &question, lookup, server, now_ms);
        let p = Pending {
            reply_to,
            query: payload.to_vec(),
            question,
            server,
            sent_ms: now_ms,
            tcp: false,
            lookup,
            number: 0,
            tried: Vec::new(),
            best: None,
        };
        self.send(p, server, now_ms)
    }

    /// To `server`, under a new id.
    fn send(
        &mut self,
        mut p: Pending<F::ReplyTo>,
        server: SocketAddr,
        now_ms: i64,
    ) -> FramedStep<F::Reply> {
        self.sent += 1;
        p.number = self.sent;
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

    /// The resolver for `question`, which `tried` have had.
    fn pick(&mut self, question: &Question, tried: &[SocketAddr], why: Why) -> Option<SocketAddr> {
        self.reopen();
        loop {
            let upstreams = &self.upstreams;
            let open = |i: usize| {
                let server = upstreams[i];
                let shut = |(s, q): &(SocketAddr, Question)| (*s, q) == (server, question);
                !tried.contains(&server) && !self.shut.iter().any(shut)
            };
            let Some(o) = &self.in_order else {
                let n = upstreams.len();
                let mut next = (0..n).map(|k| (self.preferred + k) % n);
                return next.find(|i| open(*i)).map(|i| upstreams[i]);
            };
            let i = match why {
                Why::New | Why::Unsent => o.first(open)?,
                Why::Error(lookup) => {
                    o.after_error(open, |i| self.copy_of(lookup, upstreams[i]).is_some())?
                }
            };
            let server = upstreams[i];
            // (The first is spared the count.)
            if i == 0 || self.alike_at(server, question) < MAX_ALIKE {
                return Some(server);
            }
            self.shut.push((server, question.clone()));
        }
    }

    /// The copy of this lookup that is on its way to `server`.
    fn copy_of(&self, lookup: u64, server: SocketAddr) -> Option<usize> {
        let of_this = |a: &Again| (a.lookup, a.server) == (lookup, server) && a.sent.is_some();
        self.again.iter().position(of_this)
    }

    /// How many lookups with this question are in flight at `server`, those
    /// too whose client has its answer from elsewhere.
    fn alike_at(&self, server: SocketAddr, question: &Question) -> usize {
        let there = self.pending.values().filter(|p| p.server == server);
        let copies = self.again.iter().filter(|a| a.server == server);
        there.filter(|p| p.question == *question).count()
            + copies.filter(|a| a.question == *question).count()
    }

    fn shut_out(&mut self, server: SocketAddr, question: &Question) {
        let it = (server, question.clone());
        if !self.shut.contains(&it) {
            self.shut.push(it);
        }
    }

    fn reopen(&mut self) {
        let mut shut = std::mem::take(&mut self.shut);
        shut.retain(|(server, question)| self.alike_at(*server, question) > 0);
        self.shut = shut;
    }

    /// As many as can be are in flight. Whether `question` is one of them,
    /// come round again; then it isn't asked where they are.
    fn comes_round(&mut self, question: &Question) -> bool {
        let like = self.pending.values().filter(|p| p.question == *question);
        let at: BTreeSet<SocketAddr> = like.map(|p| p.server).collect();
        for server in &at {
            self.shut_out(*server, question);
        }
        !at.is_empty()
    }

    /// `query` goes to `server`: those before it that are passed over get a
    /// copy, if it is time.
    fn copy_for_those_passed(
        &mut self,
        query: &[u8],
        question: &Question,
        lookup: u64,
        server: SocketAddr,
        now_ms: i64,
    ) {
        let at = self.place(server);
        let (Some(o), Some(at)) = (&mut self.in_order, at) else {
            return;
        };
        for i in o.retry(at, now_ms) {
            let server = self.upstreams[i];
            // Each may come back here for another one.
            if self.alike_at(server, question) >= MAX_ALIKE {
                self.shut_out(server, question);
            }
            let shut = self.shut.contains(&(server, question.clone()));
            if !shut && self.again.len() < MAX_PENDING {
                self.again.push(Again {
                    server,
                    lookup,
                    query: query.to_vec(),
                    question: question.clone(),
                    now_ms,
                    sent: None,
                });
            }
        }
    }

    /// With [`Failover::InOrder`]: what else is to be done now. Perform it like
    /// any other step, until this is `None`; after each query, and about once a
    /// second. It is a copy of a query for a resolver that is passed over, to
    /// see whether it is back, or an answer that was kept back for a better one
    /// long enough.
    pub fn next_step(&mut self, now_ms: i64) -> Option<FramedStep<F::Reply>> {
        if let Some(at) = self.again.iter().position(|a| a.sent.is_none()) {
            let id = self.free_id();
            self.sent += 1;
            let a = self.again.get_mut(at)?;
            a.sent = Some((id, self.sent));
            return Some(FramedStep::Send {
                server: a.server,
                payload: with_id(&a.query, id),
            });
        }
        let late = |p: &Pending<_>| p.best.is_some() && overdue(p.sent_ms, now_ms, PATIENCE_MS);
        let id = self
            .pending
            .iter()
            .find(|(_, p)| late(p))
            .map(|(id, _)| *id)?;
        let p = self.pending.remove(&id)?;
        let at = self.place(p.server);
        let o = self.in_order.as_ref();
        if at.is_some_and(|at| o.is_some_and(|o| o.is_passed_over(at))) {
            self.miss(p.server, p.number, now_ms);
        }
        // What it does with this one still counts.
        if self.again.len() < MAX_PENDING {
            self.again.push(Again {
                server: p.server,
                lookup: p.lookup,
                query: p.query.clone(),
                question: p.question.clone(),
                now_ms: p.sent_ms,
                sent: Some((id, p.number)),
            });
        }
        let best = p.best.as_deref()?;
        Some(self.finish(&p, best, now_ms, true))
    }

    fn place(&self, server: SocketAddr) -> Option<usize> {
        self.upstreams.iter().position(|s| *s == server)
    }

    /// On to the next resolver with `p`, else back to the client with the best
    /// there was.
    fn pass_on(
        &mut self,
        mut p: Pending<F::ReplyTo>,
        why: Why,
        now_ms: i64,
        screen_on: bool,
    ) -> FramedStep<F::Reply> {
        if let Some(server) = self.pick(&p.question, &p.tried, why) {
            if why == Why::Unsent {
                self.copy_for_those_passed(&p.query, &p.question, p.lookup, server, now_ms);
            }
            if let Some(at) = self.copy_of(p.lookup, server) {
                let a = self.again.remove(at);
                if let Some((id, number)) = a.sent {
                    p.tried.push(server);
                    let p = Pending {
                        server,
                        number,
                        sent_ms: a.now_ms,
                        tcp: false,
                        ..p
                    };
                    self.pending.insert(id, p);
                    return FramedStep::Nothing(Skipped::Waits);
                }
            }
            return self.send(p, server, now_ms);
        }
        match &p.best {
            Some(best) => self.finish(&p, best, now_ms, screen_on),
            None => self.error_reply(&p.reply_to, &p.query, Rcode::ServFail),
        }
    }

    /// What `answer`, a whole one from where `p` went, says of that resolver,
    /// and where `p` goes instead of back to the client.
    fn judge(&mut self, p: &Pending<F::ReplyTo>, answer: &[u8], now_ms: i64) -> Option<Why> {
        let at = self.place(p.server)?;
        let o = self.in_order.as_mut()?;
        if !is_proper(answer) {
            o.bad(at);
            if self.alike_at(p.server, &p.question) >= ALIKE_AND_FAILED {
                self.shut_out(p.server, &p.question);
            }
            return Some(Why::Error(p.lookup));
        }
        o.good(at, now_ms);
        let untried = |i: usize| !p.tried.contains(&self.upstreams[i]);
        (rcode(answer) == NO_SUCH_NAME && o.in_doubt(at, untried).is_some())
            .then_some(Why::Error(p.lookup))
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
        let Some(&[hi, lo]) = answer.get(..2) else {
            return FramedStep::Nothing(Skipped::NotPending);
        };
        let id = u16::from_be_bytes([hi, lo]);
        if let Some(step) = self.copy_answered(id, server, answer, now_ms, screen_on) {
            return step;
        }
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
        let Some(mut p) = self.pending.remove(&id) else {
            return FramedStep::Nothing(Skipped::NotPending);
        };
        if let Some(why) = self.judge(&p, answer, now_ms) {
            // "No such name" is better than an error, and of two alike the
            // first is as good.
            let better = |best: &Vec<u8>| is_proper(answer) && !is_proper(best);
            if p.best.as_ref().is_none_or(better) {
                p.best = Some(answer.to_vec());
            }
            return self.pass_on(p, why, now_ms, screen_on);
        }
        self.finish(&p, answer, now_ms, screen_on)
    }

    /// An answer to a copy says how its resolver stands, and is the client's if
    /// the query itself still waits.
    fn copy_answered(
        &mut self,
        id: u16,
        server: SocketAddr,
        answer: &[u8],
        now_ms: i64,
        screen_on: bool,
    ) -> Option<FramedStep<F::Reply>> {
        let of_this = |a: &Again| a.sent.is_some_and(|(its, _)| its == id);
        let at = self.again.iter().position(of_this)?;
        let a = &self.again[at];
        let skipped = if a.server != server {
            Skipped::WrongServer
        } else if !dns::is_response_to(answer, id) {
            Skipped::NotPending
        } else if !same_question(&a.query, answer) {
            Skipped::WrongQuestion
        } else {
            let a = self.again.remove(at);
            let at = self.place(server);
            let (Some(at), Some(o)) = (at, &mut self.in_order) else {
                return Some(FramedStep::Nothing(Skipped::Copy));
            };
            if !is_proper(answer) {
                o.bad(at);
                return Some(FramedStep::Nothing(Skipped::Copy));
            }
            o.good(at, now_ms);
            // (One that was cut only says that somebody is there.)
            let waits = self
                .pending
                .iter_mut()
                .find(|(_, p)| p.lookup == a.lookup && !dns::is_truncated(answer));
            let earlier = |p: &Pending<_>| self.upstreams[..at].contains(&p.server);
            let waits = match waits {
                // It is kept: `next_step` waits a little for the one before.
                // (While that is being fetched over TCP it is there.)
                Some((_, p)) if rcode(answer) == NO_SUCH_NAME && earlier(p) => {
                    if !p.tcp {
                        p.tried.insert(0, server);
                        if p.best.as_ref().is_none_or(|b| !is_proper(b)) {
                            p.best = Some(answer.to_vec());
                        }
                    }
                    return Some(FramedStep::Nothing(Skipped::Waits));
                }
                waits => waits.map(|(id, _)| *id),
            };
            if let Some(p) = waits.and_then(|id| self.pending.remove(&id)) {
                return Some(self.finish(&p, answer, now_ms, screen_on));
            }
            Skipped::Copy
        };
        Some(FramedStep::Nothing(skipped))
    }

    /// `answer` to the client of `p`, if the engine lets it through.
    fn finish(
        &mut self,
        p: &Pending<F::ReplyTo>,
        answer: &[u8],
        now_ms: i64,
        screen_on: bool,
    ) -> FramedStep<F::Reply> {
        let Some(q) = p.parsed() else {
            return FramedStep::Nothing(Skipped::NotPending);
        };
        match self.engine.check_answer(&q.name, answer, now_ms, screen_on) {
            AnswerCheck::Pass => {
                let mut out = answer.to_vec();
                if let Some(head) = out.get_mut(..2) {
                    head.copy_from_slice(&self.framer.client_id(&p.reply_to).to_be_bytes());
                }
                match self.framer.answer(&p.reply_to, &out) {
                    Ok(reply) => FramedStep::Reply(reply),
                    Err(_) => self.error_reply(&p.reply_to, &p.query, Rcode::ServFail),
                }
            }
            AnswerCheck::Blocked { burst, .. } => {
                self.note_burst(burst);
                self.error_reply(&p.reply_to, &p.query, Rcode::NxDomain)
            }
            AnswerCheck::Unreadable(_) => self.error_reply(&p.reply_to, &p.query, Rcode::ServFail),
        }
    }

    /// Sending the query with `id` failed. Over UDP it goes to the next
    /// resolver now (another [`FramedStep::Send`], with another id). If each
    /// has had it, the client gets `SERVFAIL` rather than waiting. So it does
    /// if the fetch over TCP failed, but with [`Failover::InOrder`], where that
    /// is an error like any other.
    pub fn failed(&mut self, id: u16, now_ms: i64) -> FramedStep<F::Reply> {
        self.expire(now_ms);
        let of_this = |a: &Again| a.sent.is_some_and(|(its, _)| its == id);
        if let Some(at) = self.again.iter().position(of_this) {
            let a = self.again.remove(at);
            self.miss(a.server, self.sent, now_ms);
            return FramedStep::Nothing(Skipped::Copy);
        }
        let Some(p) = self.pending.remove(&id) else {
            return FramedStep::Nothing(Skipped::NotPending);
        };
        let why = match (p.tcp, self.in_order.is_some()) {
            (false, _) => Why::Unsent,
            (true, true) => Why::Error(p.lookup),
            (true, false) => return self.error_reply(&p.reply_to, &p.query, Rcode::ServFail),
        };
        // (Whether the screen is on matters to an answer that is kept, so with
        // `InOrder` alone: on a computer, where it always counts as on.)
        self.pass_on(p, why, now_ms, true)
    }

    /// Give up on queries whose answer is overdue, and move on from the
    /// preferred resolver if one of them went there (or to another, since it
    /// couldn't be sent there: then from both). Every other call does
    /// this first; the caller needs no timer for it. Returns how many were
    /// given up.
    pub fn expire(&mut self, now_ms: i64) -> usize {
        let before = self.pending.len();
        let preferred = self.preferred_upstream();
        let mut missed: Vec<(SocketAddr, u64)> = Vec::new();
        // How far from the preferred one, itself included, one was left
        // unanswered that it had, or was to have.
        let mut left = 0;
        let (n, first) = (self.upstreams.len(), self.preferred);
        self.pending.retain(|_, p| {
            let keep = !p.expired(now_ms);
            if !keep {
                missed.push((p.server, p.number));
                if p.tried.iter().any(|s| Some(*s) == preferred) {
                    let at = self.upstreams.iter().position(|s| *s == p.server);
                    left = left.max(at.map_or(0, |at| (at + n - first) % n + 1));
                }
            }
            keep
        });
        let given_up = before - self.pending.len();
        if self.in_order.is_none() {
            if left > 0 {
                self.preferred = (first + left) % n;
            }
            return given_up;
        }
        self.again.retain(|a| {
            let keep = !a.expired(now_ms);
            if let (false, Some((_, number))) = (keep, a.sent) {
                missed.push((a.server, number));
            }
            keep
        });
        for (server, number) in missed {
            self.miss(server, number, now_ms);
        }
        self.reopen();
        given_up
    }

    fn miss(&mut self, server: SocketAddr, number: u64, now_ms: i64) {
        if let (Some(at), Some(o)) = (self.place(server), &mut self.in_order) {
            o.miss(at, number, self.sent, now_ms);
        }
    }

    fn note_burst(&mut self, burst: Option<BurstCandidate>) {
        if let Some(b) = burst {
            if self.bursts.len() >= MAX_BURSTS {
                self.bursts.remove(0);
            }
            self.bursts.push(b);
        }
    }

    /// splitmix64.
    fn next_random(&mut self) -> u64 {
        self.rng = self.rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A random id no query in flight uses. There are at most
    /// [`MAX_PENDING`] of 65536 in use, so a few tries always find one.
    fn free_id(&mut self) -> u16 {
        loop {
            let r = self.next_random();
            for shift in [0, 16, 32, 48] {
                let id = (r >> shift) as u16;
                let copy = |a: &Again| a.sent.is_some_and(|(its, _)| its == id);
                if !self.pending.contains_key(&id) && !self.again.iter().any(copy) {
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

const NO_SUCH_NAME: u8 = 3;

/// The code of an answer, which has a header.
fn rcode(answer: &[u8]) -> u8 {
    answer.get(3).map_or(0, |b| b & 0x0f)
}

/// Not an error: an address, or that there is none.
fn is_proper(answer: &[u8]) -> bool {
    matches!(rcode(answer), 0 | NO_SUCH_NAME)
}

#[derive(Clone, Copy)]
enum Rcode {
    NxDomain,
    ServFail,
}
