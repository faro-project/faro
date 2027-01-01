//! Which of several upstream resolvers a [`FramedSession`] asks, when the
//! caller chose [`Failover::InOrder`]: for a list whose first resolver is the
//! one to rely on and whose last may be a stranger's.
//!
//! # The rule
//!
//! 1. **One question, asked together, is asked once.** Lookups that are the
//!    same and come within [`TOGETHER_MS`] of the first share what is in flight,
//!    and what becomes of it. A later one is asked afresh, since what was sent
//!    for the first may be lost, and then shares with those that come within
//!    `TOGETHER_MS` of it. One that comes after an answer gets that at once,
//!    whatever was asked afresh since: while some resolver still has the
//!    question that was answered, and for [`UDP_TIMEOUT_MS`] after the answer if
//!    the question came again before it.
//! 2. **The resolvers have the question one after another, and all that had it
//!    are listened to.** The next one gets it as soon as the one before failed
//!    it (an error, or it can't be reached), gave no answer for [`PATIENCE_MS`],
//!    or was in doubt to begin with. Each has [`UDP_TIMEOUT_MS`] for its answer
//!    from when it got the question, and [`TCP_TIMEOUT_MS`] more to fetch one
//!    that was cut.
//! 3. **The first proper answer is the client's**: an address, or "no such
//!    name". The second waits for an earlier resolver that has the question too
//!    and may know better: for [`PATIENCE_MS`] from when that one got it, and if
//!    that one isn't in doubt and the question didn't come again, for
//!    [`UDP_TIMEOUT_MS`]. An error is the client's only
//!    once every resolver failed the question or had its time.
//! 4. **In doubt** is a resolver that let a lookup's whole time pass and has
//!    answered nothing properly since that was sent. Its next proper answer ends
//!    it. Doubt never means that it isn't asked: only that the next one is asked
//!    along with it.
//! 5. **A circle** is a resolver that leads back here. Its question comes again
//!    while it is in flight. What such a
//!    resolver "answers" to a question that came again, after another had
//!    answered it, is only what it heard from here. So one that had
//!    `PATIENCE_MS` for a question, and then says what another said meanwhile,
//!    is in doubt for [`ROUND_MS`], or until it answers something else first.
//!    And one that gave nothing for a question that came again, or an error
//!    after more than `PATIENCE_MS`, [`MAX_ROUNDS`] times in a row (each sent
//!    after it had failed the one before), isn't asked that question until
//!    [`SHUT_MS`] have passed in which no resolver did so, or until it is back
//!    from a silence, by an answer that can't be a circle's.
//!
//! # What it holds
//!
//! Each is checked for every list of two and of three resolvers of eighteen
//! kinds, with twenty-five histories and sixteen loads (`failover_sweep.rs`).
//!
//! * **P1. What one of them knows is found.** If a resolver that doesn't lead
//!   back here has the name and answers within `UDP_TIMEOUT_MS`, the client gets
//!   it: whatever the others do, whatever was looked up before, and however many
//!   lookups come at once. Not so:
//!   * beyond [`MAX_PENDING`] lookups waiting at a
//!     time, where the oldest is dropped without a word. (A name that goes in a
//!     circle counts again for each time that it comes round meanwhile.)
//!   * where two disagree. "No such name" from one is an answer, though another
//!     has the name: an earlier one is heard, as rule 3 says, a later one isn't.
//!     So the later one's "no" is believed over an earlier one that is slower
//!     than `PATIENCE_MS`, if that one is in doubt or the name is looked up by
//!     two at once. And of two addresses the first to come is taken;
//!   * a name that rule 5 keeps from a resolver that is no circle. It has
//!     to be looked up again while it is in flight, in vain, three times in a
//!     row: for twelve seconds if the resolver is silent, or for three errors
//!     that take longer than `PATIENCE_MS`. Then it can take `SHUT_MS` longer to
//!     be found there, and with several such resolvers that much after the last
//!     of them was found out;
//!   * a question that is lost, or that comes to a resolver just before it is
//!     back. It isn't sent there again, and the lookups that share it fail with
//!     it: also where an earlier question of the same is answered while they
//!     wait. The same lookup made again gets that answer if there is one, and
//!     else is sent, if it comes more than `TOGETHER_MS` after the last that
//!     was; but a fifth, while four such are in flight ([`MAX_ALIKE`]), shares
//!     the last (one that came round from a circle counts among them).
//! * **P2. In a bounded time**: that resolver's own, and at most `PATIENCE_MS`
//!   for each one before it in the list. Where none has it the client hears so
//!   within `UDP_TIMEOUT_MS`, and `PATIENCE_MS` for each but the first; "no such
//!   name" can take as long too, while an earlier one is silent and that isn't
//!   known yet. Longer only where rule 5 kept a resolver from the name and lets
//!   it in while the lookup is in flight: that one then has all its
//!   `UDP_TIMEOUT_MS` from there. So an error can take twice as long, and never
//!   longer than `UDP_TIMEOUT_MS` for each resolver in the list. (An answer that
//!   is cut and fetched again over TCP comes on top, with at most
//!   [`TCP_TIMEOUT_MS`]; also where nobody has the name and that one never
//!   comes.)
//! * **P3. A circle ends.** A name that somebody else answers goes round until
//!   that answer is there. A name that nobody answers is asked of the circle
//!   again only as often as somebody asks again, and no more once it failed
//!   three times in a row, until `SHUT_MS` later. In the sweep all was quiet
//!   54 s after the last lookup, 92 s with a resolver that cuts its
//!   answers and never gives them over TCP; and one name had been asked 53
//!   times at most, or 161 where it was looked up forty times in three minutes.
//!   It costs
//!   other names nothing but time, where the circle stands before the one that
//!   knows them: `PATIENCE_MS`, for the names of the first moment, once in
//!   `ROUND_MS` and after a name that nobody answers; for a "no such name" each
//!   time. Not ended is one that takes longer than `UDP_TIMEOUT_MS` to come back
//!   here, or that itself goes on asking again after each error for longer than
//!   `SHUT_MS`.
//! * **P4. The first resolver that is well is the one that counts.** One behind
//!   it gets only: a name that each before it failed or left alone for
//!   `PATIENCE_MS`, once for each time that it is asked afresh; and, each time
//!   that the first one left a name
//!   unanswered with nothing else answered since, the names that wait then and
//!   come until its next answer. (One that took longer than `PATIENCE_MS` for a name looked up by
//!   two at once can be taken for a circle, and then the next gets all names for
//!   up to `ROUND_MS`.)
//! * **P5. Memory is bounded**: `MAX_PENDING` lookups, as many questions in
//!   flight or answered a moment ago, [`MAX_HELD`] bytes of answers that were given and as many that
//!   wait for a better one, and `MAX_PENDING` questions that failed.
//!
//! This is the order alone, without sockets or the filter.
//!
//! [`FramedSession`]: crate::session::FramedSession

use crate::dns;
use crate::session::{
    overdue, same_question, splitmix, with_id, Skipped, MAX_PENDING, MAX_QUERY, MAX_UPSTREAMS,
    TCP_TIMEOUT_MS, UDP_TIMEOUT_MS,
};
use std::collections::VecDeque;
use std::fmt;
use std::net::SocketAddr;
use std::ops::Range;

/// How a [`FramedSession`](crate::session::FramedSession) goes from one
/// upstream resolver to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Failover {
    /// For resolvers that are as good as each other: one that leaves a lookup
    /// unanswered is left for the next, which is asked from then on until it
    /// does so itself. An error is an answer like any other.
    #[default]
    Stay,
    /// The first is the best, and is gone back to; see the
    /// [module](crate::failover).
    InOrder,
}

/// How long a resolver has a question to itself before the next one gets it
/// too.
pub const PATIENCE_MS: i64 = 500;
/// Lookups of the same that come no later than this after one that was sent
/// share its question. Programs that got no answer ask again later than this.
pub const TOGETHER_MS: i64 = 250;
/// Most times that one question is in flight at once: asked afresh, or in
/// another form (EDNS options, flags). Beyond that a lookup shares the last,
/// whatever its form. So a circle that changes the message each time ends too.
pub const MAX_ALIKE: usize = 4;
/// So often in a row a resolver can give nothing for a question that came again,
/// until it isn't asked it for a while.
pub const MAX_ROUNDS: u32 = 3;
/// For how long. Longer than any one lookup can take ([`LONGEST_MS`]): a circle
/// asks again after each error, and is to have given up by then.
pub const SHUT_MS: i64 = 20_000;
/// The longest that a question is in flight: the last resolver of a full list
/// gets it, its answer comes at the last moment and is cut, and nothing comes
/// over TCP. (But for one that a resolver is let in to meanwhile. Until
/// [`SHUT_MS`] have passed that is only one that is back from a silence.)
pub const LONGEST_MS: i64 =
    PATIENCE_MS * (MAX_UPSTREAMS as i64 - 1) + UDP_TIMEOUT_MS + TCP_TIMEOUT_MS;
const _: () = assert!(LONGEST_MS < SHUT_MS);
/// For how long a resolver is in doubt whose answer had come round.
pub const ROUND_MS: i64 = 60_000;
/// Most bytes of answers held for lookups that come after them (rule 1).
pub const MAX_HELD: usize = 2 << 20;

const NO_SUCH_NAME: u8 = 3;

/// The code of an answer, which has a header.
fn rcode(answer: &[u8]) -> u8 {
    answer.get(3).map_or(0, |b| b & 0x0f)
}

/// Not an error: an address, or that there is none.
fn is_proper(answer: &[u8]) -> bool {
    matches!(rcode(answer), 0 | NO_SUCH_NAME)
}

/// `query` without its id and with its name in lower case, and where in that
/// the question is. Two lookups with the same are the same.
fn form(query: &[u8]) -> (Vec<u8>, Range<usize>) {
    let mut all = query.get(2..).unwrap_or_default().to_vec();
    let of = dns::parse_query(query).map_or(0, |q| q.question_bytes().len());
    let question = 10.min(all.len())..(10 + of).min(all.len());
    // (The length of a label is less than any letter.)
    if let Some(name) = all.get_mut(question.clone()) {
        name.make_ascii_lowercase();
    }
    (all, question)
}

/// `answer` with the question as `query` has it: another client may have
/// written the name in other letters.
fn for_query(answer: &[u8], query: &[u8]) -> Vec<u8> {
    let mut out = answer.to_vec();
    if let Ok(q) = dns::parse_query(query) {
        let q = q.question_bytes();
        if let Some(there) = out.get_mut(12..12 + q.len()) {
            there.copy_from_slice(q);
        }
    }
    out
}

/// What is to be done next.
pub(crate) enum Next<R> {
    Send {
        server: SocketAddr,
        payload: Vec<u8>,
    },
    SendTcp {
        server: SocketAddr,
        id: u16,
        payload: Vec<u8>,
    },
    /// The client's query, and its answer; `None` if no resolver gave any.
    Answer {
        reply_to: R,
        query: Vec<u8>,
        answer: Option<Vec<u8>>,
    },
}

struct Server {
    addr: SocketAddr,
    /// It let a question's whole time pass, and has answered none properly that
    /// was sent since.
    is_silent: bool,
    /// When what it answered had come round.
    round_ms: Option<i64>,
    /// How many questions had been sent when it last answered one properly.
    good_at: u64,
}

impl Server {
    fn is_in_doubt(&self, now_ms: i64) -> bool {
        let lasts = |at: i64| !overdue(at, now_ms, ROUND_MS);
        self.is_silent || self.round_ms.is_some_and(lasts)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    /// It has the question.
    Waiting,
    Answered,
    /// By an error or by silence.
    Failed,
}

/// A question, as one resolver has it.
struct Sent {
    /// Which, by its place in the list.
    to: usize,
    id: u16,
    /// The so manieth that was sent.
    number: u64,
    at_ms: i64,
    /// When its answer was cut, and is being fetched over TCP since.
    tcp_ms: Option<i64>,
    /// It had [`PATIENCE_MS`] for it before the next one got it.
    alone: bool,
    state: State,
}

impl Sent {
    /// Its time is up.
    fn is_overdue(&self, now_ms: i64) -> bool {
        match self.tcp_ms {
            Some(at) => overdue(at, now_ms, TCP_TIMEOUT_MS),
            None => overdue(self.at_ms, now_ms, UDP_TIMEOUT_MS),
        }
    }

    /// When something may have to be done about it.
    fn deadlines(&self) -> impl Iterator<Item = i64> {
        let at = |from: i64, ms: i64| from.saturating_add(ms + 1);
        let udp = [PATIENCE_MS, UDP_TIMEOUT_MS].map(|ms| at(self.at_ms, ms));
        let tcp = self.tcp_ms.map(|from| at(from, TCP_TIMEOUT_MS));
        udp.into_iter().chain(tcp)
    }

    fn waits(&self) -> bool {
        self.state == State::Waiting
    }

    /// It has had the question for less than [`PATIENCE_MS`].
    fn is_young(&self, now_ms: i64) -> bool {
        !overdue(self.at_ms, now_ms, PATIENCE_MS)
    }
}

struct Waiter<R> {
    reply_to: R,
    /// Its query, with its id.
    query: Vec<u8>,
}

/// One question, for all the lookups that share it.
struct Ask<R> {
    /// [`form`].
    form: Vec<u8>,
    /// Where in it the question is.
    question: Range<usize>,
    /// As the first lookup had it.
    query: Vec<u8>,
    waiters: Vec<Waiter<R>>,
    /// When the first lookup came.
    began_ms: i64,
    /// The last one last.
    sent: Vec<Sent>,
    /// The best answer so far, and the place of the resolver that gave it.
    best: Option<(usize, Vec<u8>)>,
    /// When `best` became the clients'. What is still on its way then is only
    /// listened to.
    answered_ms: Option<i64>,
    /// The question came again meanwhile.
    came_again: bool,
}

impl<R> Ask<R> {
    fn question(&self) -> &[u8] {
        self.form.get(self.question.clone()).unwrap_or_default()
    }

    fn has_proper(&self) -> bool {
        self.best.as_ref().is_some_and(|(_, a)| is_proper(a))
    }

    fn is_waited_for(&self) -> bool {
        self.sent.iter().any(Sent::waits)
    }

    /// Its answer is kept for those who ask again: while a resolver has the
    /// question still, and for some time if it came again before.
    fn is_kept(&self, now_ms: i64) -> bool {
        let lasts = |at: i64| !overdue(at, now_ms, UDP_TIMEOUT_MS);
        self.is_waited_for() || self.came_again && self.answered_ms.is_some_and(lasts)
    }

    fn held(&self) -> usize {
        match &self.best {
            Some((_, a)) if self.answered_ms.is_some() => a.len(),
            _ => 0,
        }
    }
}

/// A question that came again, and those that took their time over it in vain.
struct Vain {
    question: Vec<u8>,
    by: Vec<InVain>,
    /// When one of them did so last, those left out that aren't asked any more.
    last_ms: i64,
}

struct InVain {
    /// Which, by its place in the list.
    to: usize,
    /// So often in a row, and when last.
    times: u32,
    last_ms: i64,
}

/// [`Failover::InOrder`]: the lookups in flight and how the resolvers stand.
/// `R` says where a reply goes.
pub(crate) struct InOrder<R> {
    servers: Vec<Server>,
    /// The oldest first.
    asks: Vec<Ask<R>>,
    vain: Vec<Vain>,
    next: VecDeque<Next<R>>,
    sent: u64,
    /// When [`Self::run`] last ran: what was due by then is done.
    ran_ms: i64,
    rng: u64,
}

impl<R> fmt::Debug for InOrder<R> {
    /// Sizes only: a question holds an allowed name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let is_silent = self.servers.iter().map(|s| s.is_silent);
        f.debug_struct("InOrder")
            .field("is_silent", &is_silent.collect::<Vec<_>>())
            .field("waiting", &self.waiting())
            .field("asks", &self.asks.len())
            .field("held", &self.held())
            .field("vain", &self.vain.len())
            .finish()
    }
}

impl<R> InOrder<R> {
    /// `seed` seeds the ids.
    pub fn new(servers: &[SocketAddr], seed: u64) -> Self {
        let mut o = InOrder {
            servers: Vec::new(),
            asks: Vec::new(),
            vain: Vec::new(),
            next: VecDeque::new(),
            sent: 0,
            ran_ms: i64::MIN,
            rng: seed,
        };
        o.set_servers(servers);
        o
    }

    /// A new list. Who waits for an answer is asked for anew.
    pub fn set_servers(&mut self, servers: &[SocketAddr]) {
        let new = |addr: &SocketAddr| Server {
            addr: *addr,
            is_silent: false,
            round_ms: None,
            good_at: 0,
        };
        self.servers = servers.iter().map(new).collect();
        self.vain.clear();
        self.next.retain(|n| matches!(n, Next::Answer { .. }));
        self.asks.retain(|a| !a.waiters.is_empty());
        for a in &mut self.asks {
            a.sent.clear();
            a.best = None;
            a.came_again = false;
        }
    }

    /// The first that isn't silent, else the first.
    pub fn first(&self) -> Option<SocketAddr> {
        let fine = self.servers.iter().find(|s| !s.is_silent);
        fine.or(self.servers.first()).map(|s| s.addr)
    }

    /// Lookups that wait for their answer.
    pub fn waiting(&self) -> usize {
        self.asks.iter().map(|a| a.waiters.len()).sum()
    }

    fn held(&self) -> usize {
        self.asks.iter().map(Ask::held).sum()
    }

    /// A lookup. What comes of it, [`Self::next`] says.
    pub fn ask(&mut self, reply_to: R, query: &[u8], now_ms: i64) {
        if self.waiting() >= MAX_PENDING {
            let oldest = self.asks.iter_mut().find(|a| !a.waiters.is_empty());
            if let Some(a) = oldest {
                a.waiters.remove(0);
            }
        }
        let waiter = Waiter {
            reply_to,
            query: query.to_vec(),
        };
        let (form, question) = form(query);
        let (mut alike, mut last) = (0, None);
        let (mut answered, mut young) = (None, None);
        for (i, a) in self.asks.iter_mut().enumerate() {
            if a.question() != &form[question.clone()] {
                continue;
            }
            a.came_again = true;
            (alike, last) = (alike + 1, Some(i));
            if a.form != form {
                continue;
            }
            if a.answered_ms.is_some() {
                answered = Some(i);
            } else if !overdue(a.began_ms, now_ms, TOGETHER_MS) {
                young = Some(i);
            }
        }
        // (An answer first: what was sent for the young one may be lost.)
        let same = answered.or(young);
        let same = same.or(last.filter(|_| alike >= MAX_ALIKE));
        match same.and_then(|i| self.asks.get_mut(i)) {
            Some(a) => a.waiters.push(waiter),
            None => {
                if self.asks.len() >= MAX_PENDING {
                    let done = self.asks.iter().position(|a| a.waiters.is_empty());
                    self.asks.remove(done.unwrap_or(0));
                }
                self.asks.push(Ask {
                    form,
                    question,
                    query: query.to_vec(),
                    waiters: vec![waiter],
                    began_ms: now_ms,
                    sent: Vec::new(),
                    best: None,
                    answered_ms: None,
                    came_again: false,
                });
            }
        }
        self.run(now_ms);
    }

    /// A message from `server`, over TCP if `tcp`. Why it does nothing, or that
    /// [`Self::next`] says what it does.
    pub fn answer(&mut self, server: SocketAddr, answer: &[u8], tcp: bool, now_ms: i64) -> Skipped {
        let Some(&[hi, lo]) = answer.get(..2) else {
            return Skipped::NotPending;
        };
        let id = u16::from_be_bytes([hi, lo]);
        let Some((a, k)) = self.find(id) else {
            return Skipped::NotPending;
        };
        let ask = &mut self.asks[a];
        let s = &mut ask.sent[k];
        let to = s.to;
        if self.servers.get(to).is_none_or(|it| it.addr != server) {
            return Skipped::WrongServer;
        }
        if !dns::is_response_to(answer, id) {
            return Skipped::NotPending;
        }
        if s.tcp_ms.is_some() && !tcp {
            return Skipped::AwaitingTcp;
        }
        if !same_question(&ask.query, answer) {
            return Skipped::WrongQuestion;
        }
        let cut = !tcp && dns::is_truncated(answer);
        if !cut && !is_proper(answer) {
            // (Of two errors the first is as good; none that fills the memory.)
            if ask.best.is_none() && answer.len() <= MAX_QUERY {
                ask.best = Some((to, answer.to_vec()));
            }
            self.gave_nothing(a, k, now_ms);
            self.run(now_ms);
            return Skipped::Waits;
        }
        // An answer that others had before it, to a question that came again,
        // may be just that: theirs, come round.
        let had_its_time = s.alone && !s.is_young(now_ms);
        let has_proper = ask.has_proper();
        let came_round = ask.came_again && has_proper;
        let s = &mut ask.sent[k];
        if cut && ask.answered_ms.is_none() {
            s.tcp_ms = Some(now_ms);
            self.next.push_back(Next::SendTcp {
                server,
                id,
                payload: with_id(&ask.query, id),
            });
        } else {
            s.state = State::Answered;
            // (An address is better than "no such name", and that than an error;
            // also for those who ask later.)
            if !cut && (!has_proper || rcode(answer) == 0) {
                ask.best = Some((to, answer.to_vec()));
            }
        }
        // So it is no circle for this question; nor for any, if it is back.
        let was_silent = self.servers.get(to).is_some_and(|it| it.is_silent);
        if !came_round {
            let question = ask.question();
            self.vain.retain_mut(|v| {
                if was_silent || !cut && v.question == question {
                    v.by.retain(|it| it.to != to);
                }
                !v.by.is_empty()
            });
        }
        if let Some(it) = self.servers.get_mut(to).filter(|_| is_proper(answer)) {
            (it.is_silent, it.good_at) = (false, self.sent);
            if came_round && had_its_time {
                it.round_ms = Some(now_ms);
            } else if !came_round {
                it.round_ms = None;
            }
        }
        self.run(now_ms);
        Skipped::Waits
    }

    /// The question with this id couldn't be sent, or not be fetched.
    pub fn failed(&mut self, id: u16, now_ms: i64) -> Skipped {
        let Some((a, k)) = self.find(id) else {
            return Skipped::NotPending;
        };
        self.gave_nothing(a, k, now_ms);
        self.run(now_ms);
        Skipped::Waits
    }

    /// The question that waits with this id.
    fn find(&self, id: u16) -> Option<(usize, usize)> {
        self.asks.iter().enumerate().find_map(|(a, ask)| {
            let k = ask.sent.iter().position(|s| s.id == id && s.waits())?;
            Some((a, k))
        })
    }

    /// What is to be done now, until there is nothing more.
    pub fn next(&mut self, now_ms: i64) -> Option<Next<R>> {
        if self.next.is_empty() {
            self.run(now_ms);
        }
        self.next.pop_front()
    }

    /// When [`Self::next`] has something though nothing comes.
    pub fn next_ms(&self, now_ms: i64) -> Option<i64> {
        if !self.next.is_empty() || self.asks.iter().any(|a| a.sent.is_empty()) {
            return Some(now_ms);
        }
        let waiting = self.asks.iter().flat_map(|a| a.sent.iter());
        waiting
            .filter(|s| s.waits())
            .flat_map(Sent::deadlines)
            .filter(|at| *at > self.ran_ms)
            .min()
    }

    /// Whatever the time and the answers so far lead to.
    pub fn run(&mut self, now_ms: i64) {
        self.ran_ms = now_ms;
        self.vain.retain(|v| !overdue(v.last_ms, now_ms, SHUT_MS));
        for a in 0..self.asks.len() {
            for k in 0..self.asks[a].sent.len() {
                let s = &self.asks[a].sent[k];
                if s.waits() && s.is_overdue(now_ms) {
                    let (to, number) = (s.to, s.number);
                    self.gave_nothing(a, k, now_ms);
                    self.silent(to, number);
                }
            }
        }
        let mut i = 0;
        while i < self.asks.len() {
            self.go_on(i, now_ms);
            let a = &self.asks[i];
            if a.waiters.is_empty() && !a.is_kept(now_ms) {
                self.asks.remove(i);
            } else {
                i += 1;
            }
        }
        while self.held() > MAX_HELD {
            let Some(i) = self.asks.iter().position(|a| a.answered_ms.is_some()) else {
                break;
            };
            self.asks.remove(i);
        }
    }

    /// The `i`th question: who gets it now, and whether its clients do have
    /// their answer.
    fn go_on(&mut self, i: usize, now_ms: i64) {
        while !self.asks[i].waiters.is_empty() && self.asks[i].answered_ms.is_none() {
            let ask = &self.asks[i];
            let in_doubt = |s: &Sent| {
                let it = self.servers.get(s.to);
                it.is_none_or(|it| it.is_in_doubt(now_ms))
            };
            if let Some((by, best)) = ask.best.as_ref().filter(|_| ask.has_proper()) {
                let knows_better = |s: &Sent| {
                    s.to < *by
                        && s.waits()
                        && !overdue(s.at_ms, now_ms, UDP_TIMEOUT_MS)
                        && (s.is_young(now_ms) || !ask.came_again && !in_doubt(s))
                };
                let may_wait = rcode(best) == NO_SUCH_NAME && best.len() <= MAX_QUERY;
                if may_wait && ask.sent.iter().any(knows_better) {
                    return;
                }
                self.asks[i].answered_ms = Some(now_ms);
                break;
            }
            let has_time = |s: &Sent| s.waits() && s.is_young(now_ms) && !in_doubt(s);
            if ask.sent.iter().any(has_time) {
                return;
            }
            let had_it = |to: usize| ask.sent.iter().any(|s| s.to == to);
            let next = (0..self.servers.len())
                .find(|to| !had_it(*to) && !self.is_shut(*to, ask.question()));
            match next {
                Some(to) => self.send(i, to, now_ms),
                None if ask.is_waited_for() => return,
                // Everybody failed it.
                None => break,
            }
        }
        // Everybody who waits for it, also those who came after the answer.
        let ask = &mut self.asks[i];
        let answer = ask.best.as_ref().map(|(_, a)| a);
        for w in ask.waiters.drain(..) {
            self.next.push_back(Next::Answer {
                answer: answer.map(|a| for_query(a, &w.query)),
                reply_to: w.reply_to,
                query: w.query,
            });
        }
    }

    fn send(&mut self, i: usize, to: usize, now_ms: i64) {
        let id = self.free_id();
        self.sent += 1;
        let ask = &mut self.asks[i];
        ask.sent.push(Sent {
            to,
            id,
            number: self.sent,
            at_ms: now_ms,
            tcp_ms: None,
            alone: !self.servers[to].is_in_doubt(now_ms),
            state: State::Waiting,
        });
        self.next.push_back(Next::Send {
            server: self.servers[to].addr,
            payload: with_id(&ask.query, id),
        });
    }

    /// The `k`th that has the `a`th question gave an error or nothing. If the
    /// question came again meanwhile, and that one took its time, it may be a
    /// circle.
    fn gave_nothing(&mut self, a: usize, k: usize, now_ms: i64) {
        let ask = &mut self.asks[a];
        let s = &mut ask.sent[k];
        s.state = State::Failed;
        if !ask.came_again || s.is_young(now_ms) {
            return;
        }
        let (to, at_ms) = (s.to, s.at_ms);
        let question = ask.question();
        let at = self.vain.iter().position(|v| v.question == question);
        let at = at.unwrap_or_else(|| {
            if self.vain.len() >= MAX_PENDING {
                self.vain.remove(0);
            }
            self.vain.push(Vain {
                question: question.to_vec(),
                by: Vec::new(),
                last_ms: now_ms,
            });
            self.vain.len() - 1
        });
        let v = &mut self.vain[at];
        match v.by.iter_mut().find(|it| it.to == to) {
            None => v.by.push(InVain {
                to,
                times: 1,
                last_ms: now_ms,
            }),
            // (Those in flight together count once.)
            Some(it) if it.times < MAX_ROUNDS && at_ms >= it.last_ms => {
                (it.times, it.last_ms) = (it.times + 1, now_ms);
            }
            Some(_) => return,
        }
        v.last_ms = now_ms;
    }

    /// `question` goes round there, or is not worth asking for a while.
    fn is_shut(&self, server: usize, question: &[u8]) -> bool {
        let shut = |it: &InVain| it.to == server && it.times >= MAX_ROUNDS;
        let it = self.vain.iter().find(|v| v.question == question);
        it.is_some_and(|v| v.by.iter().any(shut))
    }

    /// It left alone what was the `number`th sent.
    fn silent(&mut self, server: usize, number: u64) {
        if let Some(s) = self.servers.get_mut(server) {
            s.is_silent |= s.good_at < number;
        }
    }

    /// A random id that no question in flight has. (Few of them are in use.)
    fn free_id(&mut self) -> u16 {
        loop {
            let id = splitmix(&mut self.rng) as u16;
            if self.find(id).is_none() {
                return id;
            }
        }
    }
}
