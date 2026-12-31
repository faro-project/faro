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
//! as briefly, and as many questions that ended in an error, for some
//! [`SHUT_MS`] after it.) At most [`MAX_PENDING`] are held, each at most
//! [`MAX_QUERY`] bytes, so an app flooding the tunnel can't make it hold
//! more than 2 MiB of them. Its `Debug` output never shows one.

use crate::dns::{self, DnsQuery};
use crate::failover::{
    Failover, InOrder, ALIKE_AND_FAILED, MAX_ALIKE, MAX_FAILED, PATIENCE_MS, SHUT_MS,
};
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
    /// The resolvers it was sent to, or tried to be, in a copy too.
    tried: Vec<SocketAddr>,
    /// When it was last sent to one of them.
    last_ms: i64,
    /// What one of them answered, if no other has anything better. While there
    /// is one the query doesn't expire: `next_step` ends it.
    best: Option<Vec<u8>>,
}

impl<R> Pending<R> {
    fn expired(&self, now_ms: i64) -> bool {
        let limit = if self.tcp {
            TCP_TIMEOUT_MS
        } else {
            UDP_TIMEOUT_MS
        };
        self.best.is_none() && overdue(self.sent_ms, now_ms, limit)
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
#[derive(Clone, PartialEq, Eq, Hash)]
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

/// A question that `server` failed.
struct Failed {
    server: SocketAddr,
    question: Question,
    /// How often, with no longer than [`SHUT_MS`] in between.
    times: usize,
    /// When it did so last, or was shut.
    since_ms: i64,
    /// It goes in a circle, or as good as: it isn't asked there now.
    shut: bool,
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
    /// At most [`MAX_PENDING`].
    failed: Vec<Failed>,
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
            .field("failed", &self.failed.len())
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
            failed: Vec::new(),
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
        self.again.clear();
        self.failed.clear();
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
            self.failed.clear();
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
            if self.in_order.is_some() && self.comes_round(&question, now_ms) {
                return self.error_reply(&reply_to, payload, Rcode::ServFail);
            }
            let given_up = self.most_asked().or_else(|| {
                let oldest = self.pending.iter().min_by_key(|(_, p)| p.sent_ms);
                oldest.map(|(id, _)| *id)
            });
            if let Some(id) = given_up {
                self.pending.remove(&id);
            }
        }
        self.sent += 1;
        let p = Pending {
            reply_to,
            query: payload.to_vec(),
            question,
            server: self.upstreams[0],
            sent_ms: now_ms,
            tcp: false,
            lookup: self.sent,
            number: 0,
            tried: Vec::new(),
            last_ms: now_ms,
            best: None,
        };
        self.go_on(p, now_ms, true)
    }

    /// `p`, which nobody has now, goes to a resolver that hasn't had it: a new
    /// one, and one that another failed or couldn't be sent. With none left it
    /// waits for those that still have it, else the client gets the best there
    /// was. (A "no such name" waits only for those that may know better.)
    fn go_on(
        &mut self,
        mut p: Pending<F::ReplyTo>,
        now_ms: i64,
        screen_on: bool,
    ) -> FramedStep<F::Reply> {
        if p.best.as_deref().is_some_and(is_proper) {
            return self.finish_with_best(&p, now_ms, screen_on);
        }
        if let Some(server) = self.pick(&p.question, &p.tried, now_ms) {
            self.copy_for_others(&mut p, server, now_ms);
            return self.send(p, server, now_ms);
        }
        if let Some(at) = self.copy_of(p.lookup, |_| true) {
            return self.wait_for(p, at, now_ms);
        }
        self.finish_with_best(&p, now_ms, screen_on)
    }

    fn finish_with_best(
        &mut self,
        p: &Pending<F::ReplyTo>,
        now_ms: i64,
        screen_on: bool,
    ) -> FramedStep<F::Reply> {
        match &p.best {
            Some(best) => self.finish(p, best, now_ms, screen_on),
            None => self.error_reply(&p.reply_to, &p.query, Rcode::ServFail),
        }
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
        p.last_ms = now_ms;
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
    fn pick(
        &mut self,
        question: &Question,
        tried: &[SocketAddr],
        now_ms: i64,
    ) -> Option<SocketAddr> {
        self.reopen(now_ms);
        loop {
            let open = |i: usize| self.is_open(i, question, tried);
            let i = match &self.in_order {
                Some(o) => o.first(open)?,
                None => {
                    let n = self.upstreams.len();
                    (0..n)
                        .map(|k| (self.preferred + k) % n)
                        .find(|i| open(*i))?
                }
            };
            let server = self.upstreams[i];
            // (The first is spared the count.)
            if i == 0 || self.in_order.is_none() || self.alike_at(server, question) < MAX_ALIKE {
                return Some(server);
            }
            self.shut_out(server, question, now_ms);
        }
    }

    /// Whether the resolver in this place can be asked `question`, which
    /// `tried` have had.
    fn is_open(&self, at: usize, question: &Question, tried: &[SocketAddr]) -> bool {
        let server = self.upstreams[at];
        let shut = |f: &Failed| f.shut && f.server == server && f.question == *question;
        !tried.contains(&server) && !self.failed.iter().any(shut)
    }

    /// The copy of this lookup, of those that `at` holds for, that went out
    /// last.
    fn copy_of(&self, lookup: u64, at: impl Fn(SocketAddr) -> bool) -> Option<usize> {
        let of_this = self.again.iter().enumerate();
        of_this
            .filter(|(_, a)| a.lookup == lookup && at(a.server))
            .max_by_key(|(_, a)| a.sent.map_or(u64::MAX, |(_, number)| number))
            .map(|(i, _)| i)
    }

    /// `p`, which nobody has now, waits for the answer to this copy of it.
    fn wait_for(
        &mut self,
        mut p: Pending<F::ReplyTo>,
        copy: usize,
        now_ms: i64,
    ) -> FramedStep<F::Reply> {
        let a = self.again.remove(copy);
        let Some((id, number)) = a.sent else {
            return self.send(p, a.server, now_ms);
        };
        (p.server, p.number, p.sent_ms, p.tcp) = (a.server, number, a.now_ms, false);
        self.pending.insert(id, p);
        FramedStep::Nothing(Skipped::Waits)
    }

    /// How many lookups with this question are in flight at `server`, those
    /// too whose client has its answer from elsewhere.
    fn alike_at(&self, server: SocketAddr, question: &Question) -> usize {
        let there = self.pending.values().filter(|p| p.server == server);
        let copies = self.again.iter().filter(|a| a.server == server);
        there.filter(|p| p.question == *question).count()
            + copies.filter(|a| a.question == *question).count()
    }

    /// `question` isn't asked of `server` for a while.
    fn shut_out(&mut self, server: SocketAddr, question: &Question, now_ms: i64) {
        self.note_failed(server, question, now_ms);
        if let Some(f) = self.failed.last_mut() {
            (f.shut, f.since_ms) = (true, now_ms);
        }
    }

    /// `server` failed `question`; the last of `failed` is that then.
    fn note_failed(&mut self, server: SocketAddr, question: &Question, now_ms: i64) {
        let it = |f: &Failed| f.server == server && f.question == *question;
        let mut f = match self.failed.iter().position(it) {
            Some(at) => self.failed.remove(at),
            None => Failed {
                server,
                question: question.clone(),
                times: 0,
                since_ms: now_ms,
                shut: false,
            },
        };
        f.times += 1;
        if !f.shut {
            (f.shut, f.since_ms) = (f.times >= MAX_FAILED, now_ms);
        }
        if self.failed.len() >= MAX_PENDING {
            let open = self.failed.iter().position(|f| !f.shut);
            self.failed.remove(open.unwrap_or(0));
        }
        self.failed.push(f);
    }

    fn forget_failed(&mut self, server: SocketAddr, question: &Question) {
        self.failed
            .retain(|f| f.server != server || f.question != *question);
    }

    fn reopen(&mut self, now_ms: i64) {
        let mut failed = std::mem::take(&mut self.failed);
        failed.retain(|f| {
            !overdue(f.since_ms, now_ms, SHUT_MS)
                || f.shut && self.alike_at(f.server, &f.question) > 0
        });
        self.failed = failed;
    }

    /// With [`Failover::InOrder`]: of the lookups in flight whose question the
    /// most have, the last, if they are as many as in a circle. That fills the
    /// table with its own, and the first of them is somebody's.
    fn most_asked(&self) -> Option<u16> {
        self.in_order.as_ref()?;
        let mut times: HashMap<&Question, usize> = HashMap::new();
        for p in self.pending.values() {
            *times.entry(&p.question).or_default() += 1;
        }
        let (question, n) = times.into_iter().max_by_key(|(_, n)| *n)?;
        let like = self.pending.iter().filter(|(_, p)| p.question == *question);
        let last = like.max_by_key(|(_, p)| p.number).map(|(id, _)| *id);
        last.filter(|_| n >= MAX_ALIKE)
    }

    /// As many as can be are in flight. Whether `question` is one of them,
    /// come round again; then it isn't asked where they are.
    fn comes_round(&mut self, question: &Question, now_ms: i64) -> bool {
        let like = self.pending.values().filter(|p| p.question == *question);
        let at: BTreeSet<SocketAddr> = like.map(|p| p.server).collect();
        for server in &at {
            self.shut_out(*server, question, now_ms);
        }
        !at.is_empty()
    }

    /// `p` goes to `server`: those that are passed over get a copy, if it is
    /// time.
    fn copy_for_others(&mut self, p: &mut Pending<F::ReplyTo>, server: SocketAddr, now_ms: i64) {
        let Some(at) = self.place(server) else {
            return;
        };
        let Some(mut o) = self.in_order.take() else {
            return;
        };
        let open = |i: usize| self.is_open(i, &p.question, &p.tried);
        let copies = o.copies(at, open, now_ms);
        self.in_order = Some(o);
        for i in copies {
            let server = self.upstreams[i];
            // Each may come back here for another one.
            if self.alike_at(server, &p.question) >= MAX_ALIKE {
                self.shut_out(server, &p.question, now_ms);
            } else if self.again.len() < MAX_PENDING {
                p.tried.push(server);
                self.again.push(Again {
                    server,
                    lookup: p.lookup,
                    query: p.query.clone(),
                    question: p.question.clone(),
                    now_ms,
                    sent: None,
                });
            }
        }
    }

    /// With [`Failover::InOrder`]: what else is to be done now. Perform it like
    /// any other step, until this is `None`; after each query and each answer,
    /// and at [`Self::next_step_ms`]. It is a copy of a query for a resolver
    /// that is passed over, or what becomes of a query whose answer wasn't good
    /// enough when no better one came in time.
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
        let late = |p: &Pending<_>| {
            let patience = self.patience(p, now_ms);
            patience.is_some_and(|ms| overdue(p.last_ms, now_ms, ms))
        };
        let late = self.pending.iter().find(|(_, p)| late(p));
        let id = late.map(|(id, _)| *id)?;
        let p = self.pending.remove(&id)?;
        self.watch_on(id, &p);
        // Those that are passed over let it wait: that is a second time.
        let waited = self.again.iter().filter(|a| a.lookup == p.lookup);
        let waited: Vec<(SocketAddr, u64)> = waited
            .filter(|a| overdue(a.now_ms, now_ms, PATIENCE_MS))
            .filter_map(|a| a.sent.map(|(_, number)| (a.server, number)))
            .collect();
        for (server, number) in waited {
            let o = self.in_order.as_ref();
            let at = self.place(server);
            if o.zip(at).is_some_and(|(o, at)| o.is_passed_over(at)) {
                self.miss(server, number, now_ms);
            }
        }
        // (On a computer the screen always counts as on.)
        Some(match self.has_untried(&p) {
            true => self.go_on(p, now_ms, true),
            false => self.finish_with_best(&p, now_ms, true),
        })
    }

    /// `p`, which was sent with `id`, isn't in flight any more, but its resolver
    /// may still answer: whether it does says how that one stands.
    fn watch_on(&mut self, id: u16, p: &Pending<F::ReplyTo>) {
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
    }

    /// When [`Self::next_step`] has something to do though nothing comes: call
    /// it then. `None` if it has nothing.
    pub fn next_step_ms(&self, now_ms: i64) -> Option<i64> {
        let of = |p: &Pending<_>| Some(p.last_ms.saturating_add(self.patience(p, now_ms)? + 1));
        self.pending.values().filter_map(of).min()
    }

    fn has_untried(&self, p: &Pending<F::ReplyTo>) -> bool {
        (0..self.upstreams.len()).any(|i| self.is_open(i, &p.question, &p.tried))
    }

    /// How long `p`, which has an answer that isn't good enough, waits for a
    /// better one.
    fn patience(&self, p: &Pending<F::ReplyTo>, now_ms: i64) -> Option<i64> {
        let best = p.best.as_deref()?;
        let o = self.in_order.as_ref()?;
        // (Somebody is there who sends it over TCP.)
        if p.tcp {
            return Some(UDP_TIMEOUT_MS);
        }
        if is_proper(best) || self.has_untried(p) {
            return Some(PATIENCE_MS);
        }
        let copies = self.again.iter().filter(|a| a.lookup == p.lookup);
        let mut have_it = copies.map(|a| a.server).chain([p.server]);
        let likely = have_it.any(|s| {
            self.place(s)
                .is_some_and(|at| o.is_likely_there(at, now_ms))
        });
        Some(if likely { UDP_TIMEOUT_MS } else { PATIENCE_MS })
    }

    fn place(&self, server: SocketAddr) -> Option<usize> {
        self.upstreams.iter().position(|s| *s == server)
    }

    /// What `answer`, a whole one to `question`, says of `server`. Whether it
    /// is a "no such name" that an earlier resolver may know better than; then
    /// which of the earlier ones that could be.
    fn judge(
        &mut self,
        server: SocketAddr,
        question: &Question,
        answer: &[u8],
        now_ms: i64,
    ) -> Option<Vec<SocketAddr>> {
        let at = self.place(server)?;
        let o = self.in_order.as_mut()?;
        if !is_proper(answer) {
            o.bad(at);
            if self.alike_at(server, question) >= ALIKE_AND_FAILED {
                self.shut_out(server, question, now_ms);
            } else {
                self.note_failed(server, question, now_ms);
            }
            return None;
        }
        let was_well = o.is_well(at, now_ms);
        o.good(at, now_ms);
        let doubted = |i: &usize| !was_well || o.may_be_back(*i);
        let earlier = (0..at).filter(doubted).map(|i| self.upstreams[i]);
        let earlier: Vec<SocketAddr> = earlier.collect();
        self.forget_failed(server, question);
        (rcode(answer) == NO_SUCH_NAME && !earlier.is_empty()).then_some(earlier)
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
            p.last_ms = now_ms;
            return FramedStep::SendTcp {
                server,
                id,
                payload: p.upstream(id),
            };
        }
        let Some(mut p) = self.pending.remove(&id) else {
            return FramedStep::Nothing(Skipped::NotPending);
        };
        if self.in_order.is_none() {
            return self.finish(&p, answer, now_ms, screen_on);
        }
        let better = self.judge(server, &p.question, answer, now_ms);
        if !is_proper(answer) {
            // (Of two errors the first is as good.)
            if p.best.is_none() {
                p.best = Some(answer.to_vec());
            }
            return self.go_on(p, now_ms, screen_on);
        }
        if let Some(earlier) = better {
            if let Some(at) = self.copy_of(p.lookup, |s| earlier.contains(&s)) {
                p.best = Some(answer.to_vec());
                return self.wait_for(p, at, now_ms);
            }
            // It wasn't asked before, as it was passed over then.
            let untried = |s: &&SocketAddr| {
                let at = self.place(**s);
                at.is_some_and(|at| self.is_open(at, &p.question, &p.tried))
            };
            if let Some(server) = earlier.iter().find(untried).copied() {
                p.best = Some(answer.to_vec());
                return self.send(p, server, now_ms);
            }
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
            let better = self.judge(server, &a.question, answer, now_ms);
            let its = |(_, p): &(&u16, &Pending<_>)| p.lookup == a.lookup;
            let waits = self.pending.iter().find(its).map(|(id, _)| *id);
            let Some(mut p) = waits.and_then(|id| self.pending.remove(&id)) else {
                return Some(FramedStep::Nothing(Skipped::Copy));
            };
            let its = waits.unwrap_or_default();
            // It waits on for the others: a bad answer, or one before this has
            // it too. (While that is being fetched over TCP it is there.)
            let has_it = |s: &SocketAddr| {
                *s == p.server || self.copy_of(p.lookup, |other| other == *s).is_some()
            };
            let known_better = better.is_some_and(|earlier| earlier.iter().any(has_it));
            if !is_proper(answer) || known_better || p.tcp && dns::is_truncated(answer) {
                let improves = |best: &Vec<u8>| !is_proper(best);
                if known_better && !p.tcp && p.best.as_ref().is_none_or(improves) {
                    p.best = Some(answer.to_vec());
                }
                self.pending.insert(its, p);
                return Some(FramedStep::Nothing(match known_better {
                    true => Skipped::Waits,
                    false => Skipped::Copy,
                }));
            }
            self.watch_on(its, &p);
            if dns::is_truncated(answer) {
                // The whole one is here, so not where the query is now.
                (p.server, p.sent_ms, p.last_ms, p.tcp) = (server, now_ms, now_ms, true);
                let payload = p.upstream(id);
                self.pending.insert(id, p);
                return Some(FramedStep::SendTcp {
                    server,
                    id,
                    payload,
                });
            }
            return Some(self.finish(&p, answer, now_ms, screen_on));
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
        if p.tcp && self.in_order.is_none() {
            return self.error_reply(&p.reply_to, &p.query, Rcode::ServFail);
        }
        // (Whether the screen is on matters to an answer that is kept, so with
        // `InOrder` alone: on a computer, where it always counts as on.)
        self.go_on(p, now_ms, true)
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
        self.reopen(now_ms);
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
