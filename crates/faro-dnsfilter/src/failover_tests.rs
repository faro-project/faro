//! [`Failover::InOrder`], against servers of every kind in a time of their
//! own: the session sees exactly what a computer's resolver would.

use crate::failover::{
    MAX_ALIKE, MAX_HELD, MAX_ROUNDS, PATIENCE_MS, ROUND_MS, SHUT_MS, TOGETHER_MS,
};
use crate::session::{MAX_PENDING, UDP_TIMEOUT_MS};
use crate::tests::{addr, ask, engine_for, response, rr, PTR_Q};
use crate::*;
use std::collections::BTreeMap;
use std::net::SocketAddr;

pub(crate) const KNOWN: &str = "192.168.1.1:53";
pub(crate) const STRANGER: &str = "192.168.1.2:53";
pub(crate) const THIRD: &str = "192.168.1.3:53";
const T0: i64 = 1_700_000_000_000;

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Kind {
    /// Knows every name, but those that begin with `private`.
    Answers,
    /// The same with those, and a name that begins with `slow` or `broken`
    /// gets no answer or an error, as if its own servers were down. There is no
    /// name that begins with `none`. The answer
    /// to one with `long` in it is cut over UDP.
    Knows,
    /// The same, but it takes so many ms for each answer.
    Slow(i64),
    Silent,
    Refuses,
    /// `SERVFAIL` to everything.
    Fails,
    /// Like [`Knows`], but each answer is cut over UDP. Over TCP it takes so
    /// many ms more, or never comes.
    Cut(Option<i64>),
    /// Nothing can be sent there.
    NoRoute,
    /// Asks the session itself. Refuses when so many wait, and asks as often
    /// again after an error.
    Circle {
        most: usize,
        more: u32,
    },
    /// Asks the session itself, and again each so many ms while it waits. After
    /// so many times it gives up, with an error.
    Nags {
        every: i64,
        times: i64,
    },
}
pub(crate) use Kind::*;

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Client {
    /// The person's lookup with this number.
    Person(usize),
    /// A round of a [`Circle`] at this server.
    Round(usize),
}

pub(crate) enum Ev {
    /// The server's answer to this message, whose sender it goes back to.
    Answer(SocketAddr, Vec<u8>),
    /// The same over TCP.
    Whole(SocketAddr, Vec<u8>),
    /// A round of a circle arrives.
    Round(usize),
    /// A circle waits no longer.
    GivesUp(usize),
}

/// A lookup that waits at a circle.
pub(crate) struct Round {
    server: SocketAddr,
    question: Vec<u8>,
    more: u32,
    pub(crate) done: bool,
}

pub(crate) struct World {
    pub(crate) s: MessageSession<Client>,
    pub(crate) kinds: BTreeMap<SocketAddr, Kind>,
    pub(crate) now: i64,
    /// How long a server takes for its answer.
    pub(crate) latency: i64,
    /// How long one that leads back takes to ask the session, and to hand on
    /// what it heard.
    pub(crate) round: i64,
    /// Until then what is sent to this server is lost.
    pub(crate) deaf: BTreeMap<SocketAddr, i64>,
    pub(crate) events: BTreeMap<(i64, u64), Ev>,
    pub(crate) n: u64,
    /// What each server was asked, by its first label.
    pub(crate) asked: Vec<(SocketAddr, String)>,
    /// The same with the time, and never cleared.
    pub(crate) sent: Vec<(i64, SocketAddr, String)>,
    pub(crate) rounds: Vec<Round>,
    pub(crate) replies: BTreeMap<usize, u8>,
    /// When each came.
    pub(crate) when: BTreeMap<usize, i64>,
    pub(crate) lookups: usize,
    /// So many waited that the next can have cost the oldest its answer.
    pub(crate) was_full: bool,
}

impl World {
    pub(crate) fn new(servers: &[(&str, Kind)]) -> World {
        let mut s = MessageSession::new(engine_for(FilterConfig::default()), 7);
        s.set_failover(Failover::InOrder);
        s.set_upstreams(servers.iter().map(|(a, _)| addr(a)));
        World {
            s,
            kinds: servers.iter().map(|(a, k)| (addr(a), *k)).collect(),
            now: T0,
            latency: 2,
            round: 1,
            deaf: BTreeMap::new(),
            events: BTreeMap::new(),
            n: 0,
            asked: Vec::new(),
            sent: Vec::new(),
            rounds: Vec::new(),
            replies: BTreeMap::new(),
            when: BTreeMap::new(),
            lookups: 0,
            was_full: false,
        }
    }

    pub(crate) fn is(&mut self, server: &str, kind: Kind) {
        self.kinds.insert(addr(server), kind);
    }

    pub(crate) fn at(&mut self, ms: i64, ev: Ev) {
        self.n += 1;
        self.events.insert((self.now + ms, self.n), ev);
    }

    pub(crate) fn act(&mut self, mut step: MessageStep<Client>) {
        loop {
            match step {
                FramedStep::Reply(r) => {
                    let code = r.message[3] & 0x0f;
                    match r.client {
                        Client::Person(n) => {
                            assert_eq!(self.replies.insert(n, code), None, "answered twice");
                            self.when.insert(n, self.now);
                        }
                        Client::Round(n) => self.back(n, code),
                    }
                    return;
                }
                FramedStep::Send { server, payload } => {
                    let q = dns::parse_query(&payload).unwrap();
                    let name = q.name.as_str().to_owned();
                    let first = name.split('.').next().unwrap().to_owned();
                    let kind = self.kinds[&server];
                    if kind == NoRoute {
                        let id = u16::from_be_bytes([payload[0], payload[1]]);
                        step = self.s.failed(id, self.now);
                        continue;
                    }
                    self.asked.push((server, first.clone()));
                    self.sent.push((self.now, server, first.clone()));
                    if self
                        .deaf
                        .get(&server)
                        .is_some_and(|until| self.now < *until)
                    {
                        return;
                    }
                    let code = match kind {
                        Silent | NoRoute => None,
                        Refuses => Some(5),
                        Fails => Some(2),
                        Knows | Slow(_) | Cut(_) if first.starts_with("slow") => None,
                        Knows | Slow(_) | Cut(_) if first.starts_with("broken") => Some(2),
                        Knows | Slow(_) | Cut(_) if first.starts_with("none") => Some(3),
                        Answers if first.starts_with("private") => Some(3),
                        Answers | Knows | Slow(_) | Cut(_) => Some(0),
                        Circle { most, more } => {
                            let waiting = self.rounds.iter().filter(|r| !r.done).count();
                            if waiting < most {
                                self.rounds.push(Round {
                                    server,
                                    question: payload.clone(),
                                    more,
                                    done: false,
                                });
                                self.at(self.round, Ev::Round(self.rounds.len() - 1));
                                None
                            } else {
                                Some(5)
                            }
                        }
                        Nags { every, times } => {
                            self.rounds.push(Round {
                                server,
                                question: payload.clone(),
                                more: 0,
                                done: false,
                            });
                            let n = self.rounds.len() - 1;
                            for i in 0..times {
                                self.at(self.round + i * every, Ev::Round(n));
                            }
                            self.at(self.round + times * every, Ev::GivesUp(n));
                            None
                        }
                    };
                    if let Some(code) = code {
                        let mut answer = with(&payload, code);
                        let is_cut = match kind {
                            Knows => first.contains("long"),
                            Cut(_) => code != 2,
                            _ => false,
                        };
                        if is_cut {
                            answer[2] |= 0x02;
                        }
                        let takes = match kind {
                            Slow(ms) => ms,
                            _ => self.latency,
                        };
                        self.at(takes, Ev::Answer(server, answer));
                    }
                    return;
                }
                FramedStep::Nothing(_) => return,
                FramedStep::SendTcp {
                    server, payload, ..
                } => {
                    let takes = match self.kinds[&server] {
                        Cut(takes) => takes,
                        _ => Some(2 * self.latency),
                    };
                    let name = dns::parse_query(&payload).unwrap().name;
                    let code = if name.as_str().starts_with("none") {
                        3
                    } else {
                        0
                    };
                    if let Some(takes) = takes {
                        self.at(takes, Ev::Whole(server, with(&payload, code)));
                    }
                    return;
                }
            }
        }
    }

    /// A circle hears what came of its round.
    pub(crate) fn back(&mut self, n: usize, code: u8) {
        let r = &mut self.rounds[n];
        if r.done {
            return;
        }
        if ![0, 3].contains(&code) && r.more > 0 {
            r.more -= 1;
            self.at(self.round, Ev::Round(n));
            return;
        }
        r.done = true;
        let (server, answer) = (r.server, with(&r.question, code));
        self.at(self.round, Ev::Answer(server, answer));
    }

    pub(crate) fn query(&mut self, client: Client, q: &[u8]) {
        self.was_full |= self.s.pending() == MAX_PENDING;
        let step = self.s.query(client, q, self.now, true);
        self.act(step);
        self.next_steps();
    }

    pub(crate) fn next_steps(&mut self) {
        while let Some(step) = self.s.next_step(self.now) {
            self.act(step);
        }
    }

    /// So much time passes, with what happens in it.
    pub(crate) fn wait(&mut self, ms: i64) {
        let end = self.now + ms;
        while end - self.now > 1_000 {
            self.pass(self.now + 1_000);
        }
        self.pass(end);
    }

    pub(crate) fn pass(&mut self, end: i64) {
        loop {
            // As the resolver does: something comes, or the session has
            // something to do. Its clock went on since the last step.
            let due = self.s.next_step_ms(self.now + 1).filter(|at| *at <= end);
            let next = self.events.keys().next().map(|k| k.0);
            if due.is_some_and(|at| next.is_none_or(|n| at < n)) {
                self.now = self.now.max(due.unwrap());
                self.next_steps();
                continue;
            }
            let Some(e) = self.events.first_entry().filter(|e| e.key().0 <= end) else {
                break;
            };
            assert!(self.asked.len() < 200_000, "it goes round for ever");
            self.now = e.key().0;
            match e.remove() {
                Ev::Answer(server, m) => {
                    let step = self.s.answer(server, &m, false, self.now, true);
                    self.act(step);
                }
                Ev::Whole(server, m) => {
                    let step = self.s.answer(server, &m, true, self.now, true);
                    self.act(step);
                }
                Ev::Round(n) if self.rounds[n].done => {}
                Ev::GivesUp(n) => self.back(n, 2),
                Ev::Round(n) => {
                    let q = self.rounds[n].question.clone();
                    self.query(Client::Round(n), &q);
                }
            }
            self.next_steps();
        }
        self.now = end;
        self.s.expire(self.now);
        self.next_steps();
    }

    pub(crate) fn ask(&mut self, name: &str) -> usize {
        self.lookups += 1;
        self.query(Client::Person(self.lookups), &ask(&format!("{name}.test")));
        self.lookups
    }

    /// Whether in this time a server was asked for `name` that hadn't been when
    /// its turn was: it had been kept from it until then.
    pub(crate) fn was_let_in(&self, name: &str, from: i64, until: i64) -> bool {
        let turn = from + PATIENCE_MS * (self.kinds.len() as i64 - 1) + 10;
        let asked = |server: &SocketAddr, at: std::ops::Range<i64>| {
            let mut all = self.sent.iter();
            all.any(|(t, s, n)| at.contains(t) && s == server && n == name)
        };
        let mut servers = self.kinds.keys();
        servers.any(|s| !asked(s, from - TOGETHER_MS..turn) && asked(s, turn..until))
    }

    /// Nothing is in flight. After how many seconds, at most a minute.
    pub(crate) fn until_quiet(&mut self) -> usize {
        let mut s = 0;
        while !(self.events.is_empty() && self.s.pending() == 0) && s < 60 {
            self.wait(1_000);
            s += 1;
        }
        s
    }

    /// What the person hears within half a second.
    pub(crate) fn lookup(&mut self, name: &str) -> Option<u8> {
        let n = self.ask(name);
        self.wait(500);
        self.replies.get(&n).copied()
    }

    /// Ten names, each found at once. Who was asked for them, in how many
    /// questions.
    pub(crate) fn ten(&mut self) -> BTreeMap<SocketAddr, usize> {
        self.asked.clear();
        for i in 0..10 {
            assert_eq!(self.lookup(&format!("n{i}")), Some(0), "n{i}");
        }
        let mut n = BTreeMap::new();
        for (server, _) in self.asked.iter().filter(|(_, name)| name.starts_with('n')) {
            *n.entry(*server).or_default() += 1;
        }
        n
    }

    pub(crate) fn only(&mut self, server: &str) {
        assert_eq!(self.ten(), BTreeMap::from([(addr(server), 10)]));
    }

    /// A name whose lookup nobody answers, as glibc has it: twice, five
    /// seconds each.
    pub(crate) fn slow(&mut self) {
        for _ in 0..2 {
            self.ask("slow");
            self.wait(5_000);
        }
    }
}

fn with(query: &[u8], code: u8) -> Vec<u8> {
    let address = [rr(PTR_Q, 1, &[192, 0, 2, 1])];
    let mut a = response(query, if code == 0 { &address } else { &[] });
    a[3] |= code;
    a
}

#[test]
fn one_slow_name_moves_nobody_for_good() {
    for kind in [
        Answers,
        Refuses,
        Silent,
        NoRoute,
        Circle { most: 150, more: 0 },
        Circle { most: 150, more: 2 },
        Circle {
            most: usize::MAX,
            more: 0,
        },
        Circle {
            most: usize::MAX,
            more: 2,
        },
    ] {
        println!("{kind:?}");
        let mut w = World::new(&[(KNOWN, Knows), (STRANGER, kind)]);
        w.only(KNOWN);
        w.slow();
        // (With a silent one everybody is, and it takes a moment more.)
        if kind == Silent {
            w.ten();
        } else {
            for name in ["a", "b", "c"] {
                assert_eq!(w.lookup(name), Some(0));
            }
        }
        w.only(KNOWN);
        // Once, and a name straight after it.
        w.ask("slow");
        w.wait(4_001);
        assert_eq!(w.lookup("a"), Some(0));
        w.only(KNOWN);
    }
}

#[test]
fn a_strangers_no_isnt_believed_while_the_known_one_may_be_back() {
    let mut w = World::new(&[(KNOWN, Knows), (STRANGER, Answers)]);
    w.ask("slow");
    w.wait(4_001);
    assert_eq!(w.lookup("private"), Some(0));
    w.only(KNOWN);
    // The known one is gone: it is waited for a little, then not at all.
    w.is(KNOWN, Silent);
    w.ask("a");
    w.wait(4_001);
    let n = w.ask("private");
    w.wait(400);
    assert_eq!(w.replies.get(&n), None);
    w.wait(200);
    assert_eq!(w.replies.get(&n), Some(&3));
    assert_eq!(w.lookup("private"), Some(3));
    // It is back, but answers with an error: the stranger's no is better.
    w.is(KNOWN, Knows);
    w.ten();
    w.ask("slow");
    w.wait(4_001);
    w.is(KNOWN, Refuses);
    assert_eq!(w.lookup("private"), Some(3));
}

/// The known one is slow, but not in doubt: it is heard for all its time.
#[test]
fn a_strangers_no_isnt_believed_while_the_known_one_is_slow() {
    for before in [0, 15] {
        let mut w = World::new(&[(KNOWN, Slow(3_900)), (STRANGER, Answers)]);
        for i in 0..before {
            w.ask(&format!("w{i}"));
            w.wait(1_000);
        }
        let n = w.ask("private");
        w.wait(3_910);
        assert_eq!(w.replies.get(&n), Some(&0));
    }
}

#[test]
fn the_known_one_is_asked_again_when_it_is_back() {
    let mut w = World::new(&[(KNOWN, Silent), (STRANGER, Answers)]);
    assert_eq!(w.lookup("a"), None);
    w.wait(4_000);
    // Both have each.
    for _ in 0..3 {
        let asked = w.ten();
        assert_eq!((asked[&addr(STRANGER)], asked[&addr(KNOWN)]), (10, 10));
    }
    w.is(KNOWN, Knows);
    assert_eq!(w.lookup("a"), Some(0));
    w.only(KNOWN);
}

#[test]
fn an_error_goes_on_to_the_next() {
    // The first refuses everybody from outside its own network.
    let mut w = World::new(&[(KNOWN, Refuses), (STRANGER, Answers)]);
    let asked = w.ten();
    assert_eq!((asked[&addr(KNOWN)], asked[&addr(STRANGER)]), (10, 10));
    // Nobody has anything better: the first one's error, not another.
    let mut w = World::new(&[(KNOWN, Knows), (STRANGER, Refuses)]);
    assert_eq!(w.lookup("broken"), Some(2));
    assert_eq!(w.asked.len(), 2, "each once");
    w.only(KNOWN);
    // One that says nothing may be the only one that knows it, and slow: the
    // error is believed once its time is up.
    let mut w = World::new(&[(KNOWN, Knows), (STRANGER, Silent)]);
    w.only(KNOWN);
    for _ in 0..3 {
        let n = w.ask("broken");
        w.wait(UDP_TIMEOUT_MS);
        assert_eq!(w.replies.get(&n), None);
        w.wait(10);
        assert_eq!(w.replies.get(&n), Some(&2));
        w.only(KNOWN);
    }
    // It is back, and knows the name.
    w.is(STRANGER, Answers);
    assert_eq!(w.lookup("broken"), Some(0));
    w.only(KNOWN);
}

#[test]
fn a_known_one_out_of_reach_and_another_silent() {
    let mut w = World::new(&[(KNOWN, NoRoute), (THIRD, Silent), (STRANGER, Answers)]);
    w.ask("a");
    w.wait(4_001);
    w.ten();
    // The silent one is back, though the first still isn't.
    w.is(THIRD, Knows);
    w.wait(1_000);
    assert_eq!(w.lookup("a"), Some(0));
    w.only(THIRD);
    w.is(KNOWN, Knows);
    w.only(KNOWN);
}

#[test]
fn after_all_were_silent_the_first_is_the_first_again() {
    let all = [KNOWN, THIRD, STRANGER];
    let mut w = World::new(&all.map(|a| (a, Silent)));
    for i in 0..20 {
        w.ask(&format!("a{i}"));
        w.wait(4_001);
    }
    for a in all {
        assert!(w.asked.iter().filter(|(s, _)| *s == addr(a)).count() > 4);
        w.is(a, Knows);
    }
    w.ask("a");
    w.wait(1_000);
    w.ten();
    w.only(KNOWN);
}

#[test]
fn a_circle_ends_whoever_begins_it() {
    for most in [20, 150, usize::MAX] {
        for more in [0, 2] {
            let circle = Circle { most, more };
            println!("{circle:?}");
            // By an error of the known one.
            let mut w = World::new(&[(KNOWN, Knows), (STRANGER, circle)]);
            // (Its own question waits for itself, so for all its time.)
            let n = w.ask("broken");
            w.wait(UDP_TIMEOUT_MS + 10);
            assert_eq!(w.replies.get(&n), Some(&2));
            w.wait(20_000);
            let there = w.asked.iter().filter(|(s, _)| *s == addr(STRANGER));
            assert!(there.count() <= MAX_ROUNDS as usize);
            assert_eq!(w.s.pending(), 0);
            w.only(KNOWN);
            // The known one is gone. Many names at once, more than would each
            // reach the limit for one.
            w.is(KNOWN, Silent);
            for i in 0..100 {
                w.ask(&format!("m{i}"));
            }
            w.wait(4_001);
            for i in 0..100 {
                w.ask(&format!("m{i}"));
            }
            w.wait(30_000);
            assert!(w.events.is_empty(), "it is over");
            assert_eq!(w.s.pending(), 0);
            w.is(KNOWN, Knows);
            w.ask("a");
            w.wait(1_000);
            w.ten();
            w.only(KNOWN);
        }
    }
}

/// More goes round than one chain of lookups: each server that fails the name
/// takes its time, and a circle asks again after each error. A lookup whose
/// client had its answer meanwhile is still there.
#[test]
fn a_circle_among_several_ends() {
    let circle = Circle {
        most: usize::MAX,
        more: 2,
    };
    for servers in [
        vec![(KNOWN, Knows), (THIRD, Knows), (STRANGER, circle)],
        vec![(KNOWN, circle), (STRANGER, Knows)],
        vec![(KNOWN, Silent), (THIRD, Knows), (STRANGER, circle)],
        vec![(KNOWN, Knows), (THIRD, circle), (STRANGER, circle)],
    ] {
        for names in [
            vec!["broken"],
            vec!["slow", "broken"],
            vec!["broken", "slow", "slow", "broken"],
        ] {
            let mut w = World::new(&servers);
            for (i, name) in names.iter().enumerate() {
                w.ask(&format!("{name}{i}"));
                w.wait(1_130);
            }
            w.wait(30_000);
            println!("{servers:?} {names:?}: {} asked", w.asked.len());
            assert!(w.events.is_empty() && w.s.pending() == 0, "it is over");
            // Each server gets each name so often at most: a few times at once,
            // in every round.
            let each = MAX_ALIKE * (MAX_ROUNDS as usize + 1);
            assert!(w.asked.len() <= each * servers.len() * names.len());
        }
    }
}

/// Where the only one there is leads back here nothing is found, but it ends.
#[test]
fn a_circle_through_the_only_one_ends() {
    for more in [0, 2] {
        let mut w = World::new(&[(
            KNOWN,
            Circle {
                most: usize::MAX,
                more,
            },
        )]);
        w.ask("a");
        w.wait(30_000);
        assert!(w.events.is_empty() && w.s.pending() == 0);
        println!("{more}: {} rounds", w.asked.len());
        assert!(w.asked.len() <= MAX_ROUNDS as usize);
        w.is(KNOWN, Knows);
        w.only(KNOWN);
    }
}

#[test]
fn many_lookups_at_once_are_no_circle() {
    let mut w = World::new(&[(KNOWN, Knows), (STRANGER, Answers)]);
    // Of one name, and of many while names that nobody answers fill the table.
    let ns: Vec<usize> = (0..100).map(|_| w.ask("same")).collect();
    w.wait(100);
    assert!(ns.iter().all(|n| w.replies.get(n) == Some(&0)));
    for i in 0..MAX_PENDING + 100 {
        w.ask(&format!("slow{i}"));
    }
    w.only(KNOWN);
    assert!(w.s.pending() <= MAX_PENDING);
}

/// What is kept of an allowed name goes soon after the lookup, and never shows.
#[test]
fn nothing_is_kept_or_shown() {
    let circle = Circle {
        most: usize::MAX,
        more: 2,
    };
    let mut w = World::new(&[(KNOWN, Silent), (STRANGER, circle), (THIRD, Refuses)]);
    let nothing = "waiting: 0, asks: 0, held: 0, vain: 0";
    assert!(format!("{:?}", w.s).contains(nothing));
    w.ask("secretmarker");
    w.wait(6_000);
    for _ in 0..MAX_PENDING + 10 {
        w.ask("secretmarker");
    }
    let shown = format!("{:?}", w.s);
    assert!(!shown.contains("waiting: 0") && !shown.contains("vain: 0"));
    assert!(!shown.contains("secretmarker"), "{shown}");
    assert_eq!(w.s.pending(), MAX_PENDING);
    w.wait(40_000);
    assert!(format!("{:?}", w.s).contains(nothing), "{:?}", w.s);
}

/// An answer is held for as long as a resolver still has the question, and no
/// more of them than said.
#[test]
fn no_more_is_held_than_said() {
    let (known, stranger) = (addr(KNOWN), addr(STRANGER));
    let mut s = MessageSession::new(engine_for(FilterConfig::default()), 7);
    s.set_failover(Failover::InOrder);
    s.set_upstreams([known, stranger]);
    for i in 0..100 {
        s.query(Client::Person(i), &ask(&format!("n{i}.test")), T0, true);
        let now = T0 + PATIENCE_MS + 1;
        let mut replied = false;
        while let Some(step) = s.next_step(now) {
            match step {
                FramedStep::Send { server, payload } if server == stranger => {
                    let mut a = with(&payload, 0);
                    a.resize(40_000, 0);
                    s.answer(server, &a, false, now, true);
                }
                FramedStep::Reply(_) => replied = true,
                _ => {}
            }
        }
        assert!(replied, "n{i}");
    }
    let shown = format!("{s:?}");
    let held = shown.split("held: ").nth(1).unwrap();
    let held: usize = held.split(',').next().unwrap().parse().unwrap();
    assert!(held > MAX_HELD - 40_000 && held <= MAX_HELD, "{held}");
}

/// Lookups that share an answer each get it with their own id and their own
/// letters, whenever they came; and never as the direct reply to the query,
/// which a caller takes for the filter's.
#[test]
fn a_shared_answer_is_each_ones_own() {
    let (known, stranger) = (addr(KNOWN), addr(STRANGER));
    let mut s = MessageSession::new(engine_for(FilterConfig::default()), 7);
    s.set_failover(Failover::InOrder);
    s.set_upstreams([known, stranger]);
    let names = ["Gone.Test", "gone.test", "GONE.test"];
    let query = |i: usize| {
        let mut q = ask(names[i]);
        q[..2].copy_from_slice(&(100 + i as u16).to_be_bytes());
        q
    };
    let waits = FramedStep::Nothing(Skipped::Waits);
    for i in [0, 1] {
        assert_eq!(s.query(Client::Person(i), &query(i), T0, true), waits);
    }
    let Some(FramedStep::Send { server, .. }) = s.next_step(T0) else {
        panic!();
    };
    assert_eq!((server, s.next_step(T0)), (known, None), "one question");
    let now = T0 + PATIENCE_MS + 1;
    let Some(FramedStep::Send { server, payload }) = s.next_step(now) else {
        panic!();
    };
    assert_eq!(server, stranger);
    assert_eq!(
        s.answer(stranger, &with(&payload, 3), false, now, true),
        waits
    );
    // The known one still has the question, so one who comes now gets it too.
    assert_eq!(s.query(Client::Person(2), &query(2), now, true), waits);
    for i in 0..3 {
        let Some(FramedStep::Reply(r)) = s.next_step(now) else {
            panic!();
        };
        let q = query(i);
        assert_eq!(r.client, Client::Person(i));
        assert_eq!((&r.message[..2], r.message[3] & 15), (&q[..2], 3));
        assert_eq!(r.message[12..12 + 11], q[12..12 + 11]);
    }
    assert_eq!(s.next_step(now), None);
    // And then not any more.
    let late = now + UDP_TIMEOUT_MS + 1;
    assert_eq!(s.query(Client::Person(2), &query(2), late, true), waits);
    assert!(matches!(
        s.next_step(late),
        Some(FramedStep::Send { server, .. }) if server == known
    ));
}

/// A circle that writes the message anew each time ends as well, and asks no
/// more often than said.
#[test]
fn a_circle_that_changes_the_message_ends() {
    let mut s = MessageSession::new(engine_for(FilterConfig::default()), 7);
    s.set_failover(Failover::InOrder);
    s.set_upstreams([addr(KNOWN)]);
    let (mut asked, mut replies) = (0, 0);
    let mut q = ask("a.test");
    for round in 0..3_000 {
        s.query(Client::Round(round), &q, T0 + round as i64, true);
        while let Some(step) = s.next_step(T0 + round as i64) {
            match step {
                FramedStep::Send { payload, .. } => {
                    asked += 1;
                    q = payload;
                    // (The recursion it asks for, and what it says of itself.)
                    q[2] ^= round as u8 & 1;
                    q[3] = round as u8 & 0x70;
                }
                FramedStep::Reply(_) => replies += 1,
                _ => {}
            }
        }
    }
    assert!(asked <= MAX_ALIKE && replies == 0, "{asked} {replies}");
}

/// One that comes long after another of the same has a whole lookup of its own,
/// not the rest of that one's.
#[test]
fn a_later_lookup_has_all_its_time() {
    let mut w = World::new(&[(KNOWN, Silent)]);
    w.ask("a");
    w.wait(UDP_TIMEOUT_MS - 100);
    w.is(KNOWN, Slow(3_000));
    let n = w.ask("a");
    w.wait(3_010);
    assert_eq!(w.replies.get(&n), Some(&0));
}

/// The first leads back here. That costs one name half a second, and then
/// nothing for a minute; also where others fail or are silent.
#[test]
fn a_first_one_that_leads_back_costs_half_a_second_a_minute() {
    let circle = Circle {
        most: usize::MAX,
        more: 2,
    };
    for servers in [
        vec![(KNOWN, circle), (STRANGER, Knows)],
        vec![(KNOWN, circle), (THIRD, Refuses), (STRANGER, Knows)],
    ] {
        let mut w = World::new(&servers);
        for _ in 0..3 {
            for i in 0..50 {
                let (n, at) = (w.ask(&format!("n{i}")), w.now);
                w.wait(1_000);
                let most = if i == 0 { PATIENCE_MS + 10 } else { 10 };
                assert!(w.when[&n] - at <= most, "{i}");
            }
            w.wait(ROUND_MS);
        }
    }
}

#[test]
fn a_new_list_begins_anew() {
    let mut w = World::new(&[(KNOWN, Silent), (STRANGER, Answers)]);
    w.ask("a");
    w.wait(UDP_TIMEOUT_MS + 1);
    assert_eq!(w.s.preferred_upstream(), Some(addr(STRANGER)));
    w.s.set_upstreams([addr(KNOWN), addr(STRANGER)]);
    assert_eq!(w.s.preferred_upstream(), Some(addr(STRANGER)), "the same");
    // Answers and silence of one that isn't in the list any more.
    w.ask("b");
    w.s.set_upstreams([addr(THIRD)]);
    w.is(THIRD, Knows);
    w.wait(UDP_TIMEOUT_MS + 1);
    w.only(THIRD);
}

/// Anything in any order, a third of it names that fail: it always ends, and
/// next to nothing that the known server has is lost to a stranger's that
/// fails.
#[test]
fn whatever_is_asked_it_ends_and_is_found() {
    let mut x = 12345u64;
    let mut below = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    for kind in [
        Answers,
        Silent,
        Refuses,
        NoRoute,
        Circle { most: 150, more: 0 },
        Circle { most: 5, more: 2 },
        Circle {
            most: usize::MAX,
            more: 2,
        },
    ] {
        let (mut all, mut lost, mut denied) = (0, 0, 0);
        for _ in 0..30 {
            let mut w = World::new(&[(KNOWN, Knows), (STRANGER, kind)]);
            let mut known = Vec::new();
            for i in 0..60 {
                let n = below(4);
                match below(6) {
                    0 => _ = w.ask(&format!("slow{n}")),
                    1 => _ = w.ask(&format!("broken{n}")),
                    2 => known.push(w.ask(&format!("private{i}"))),
                    _ => known.push(w.ask(&format!("n{i}"))),
                }
                w.wait([0, 1, 100, 1000, 4001][below(5) as usize]);
            }
            w.wait(20_000);
            assert!(w.events.is_empty() && w.s.pending() == 0, "{kind:?}");
            all += known.len();
            for n in known {
                match w.replies.get(&n) {
                    Some(0) => {}
                    Some(_) => denied += 1,
                    None => lost += 1,
                }
            }
        }
        println!("{kind:?}: {all} lookups, {lost} lost, {denied} denied");
        match kind {
            // What only the known one has, while a stranger is in its place.
            Answers => assert!(lost == 0 && denied < all / 10),
            Silent => assert!(denied == 0 && lost < all / 30),
            _ => assert!(lost + denied <= all / 200),
        }
    }
}

/// The names that aren't found of a new one every `gap` ms, for so many ms.
fn not_found(w: &mut World, gap: i64, ms: i64) -> (usize, usize) {
    let mut all = Vec::new();
    for _ in 0..ms / gap {
        let long = ["", "", "long"][w.lookups % 3];
        let name = format!("x{}{long}", w.lookups);
        all.push(w.ask(&name));
        w.wait(gap);
    }
    w.wait(5_000);
    let lost = |n: &&usize| w.replies.get(n) != Some(&0);
    (all.iter().filter(lost).count(), all.len())
}

/// Steps that don't divide the time a server has for its answer: with one
/// that does, an answer always comes just as the silence is noticed.
const GAPS: [i64; 7] = [97, 251, 333, 730, 1_130, 2_100, 4_700];

/// The known one is gone for good, and the one that works in its place leaves
/// a name unanswered, or several: nobody goes back to the dead one for that.
#[test]
fn where_the_known_one_is_dead_a_slow_name_costs_no_other() {
    let mut wrong = Vec::new();
    let circle = Circle { most: 150, more: 2 };
    for servers in [
        vec![(KNOWN, Silent), (STRANGER, Knows)],
        vec![(KNOWN, NoRoute), (STRANGER, Knows)],
        vec![(KNOWN, Silent), (THIRD, Silent), (STRANGER, Knows)],
        vec![(KNOWN, Silent), (THIRD, Knows), (STRANGER, Silent)],
        vec![(KNOWN, Silent), (THIRD, Knows), (STRANGER, Refuses)],
        vec![(KNOWN, Silent), (THIRD, Knows), (STRANGER, circle)],
    ] {
        for gap in GAPS {
            // Once with others straight after it; as glibc has it, with nothing
            // else looked up meanwhile; and three such names, one by one.
            for (slow, idle) in [(1, 0), (2, 5_000), (3, 4_500)] {
                let mut w = World::new(&servers);
                for i in 0..15 {
                    w.ask(&format!("w{i}"));
                    w.wait(1_000);
                }
                for i in 0..slow {
                    w.ask(&format!("slow{i}"));
                    w.wait(idle);
                }
                let (lost, of) = not_found(&mut w, gap, 20_000);
                if lost > 0 {
                    wrong.push(format!("{servers:?} {slow} slow, {gap} ms: {lost} of {of}"));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} cases:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// The one behind it was silent a moment ago, for one name or altogether, when
/// the known one goes: it is asked again all the same, wherever it is.
#[test]
fn when_the_known_one_goes_whoever_is_back_is_found() {
    let mut wrong = Vec::new();
    for others in [vec![STRANGER], vec![THIRD, STRANGER]] {
        for gap in GAPS {
            for before in [1, 2] {
                let mut servers = vec![(KNOWN, Knows)];
                servers.extend(others.iter().map(|a| (*a, Silent)));
                let mut w = World::new(&servers);
                for i in 0..before {
                    w.ask(&format!("broken{i}"));
                    w.wait(4_001);
                }
                w.is(STRANGER, Knows);
                w.is(KNOWN, Silent);
                w.ask("a");
                w.wait(4_001);
                let (lost, of) = not_found(&mut w, gap, 20_000);
                // What was asked in the second until each has its turn.
                if lost as i64 > 1 + 1_000 * (others.len() as i64 - 1) / gap {
                    wrong.push(format!(
                        "{others:?} {before} before, {gap} ms: {lost} of {of}"
                    ));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} cases:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// Both left a name unanswered, and the known one is asked: the stranger's
/// "no such name" comes first and isn't believed at once.
#[test]
fn a_strangers_no_isnt_believed_while_the_known_one_is_asked() {
    for slow in [1, 2] {
        let mut w = World::new(&[(KNOWN, Knows), (STRANGER, Silent)]);
        for i in 0..slow {
            w.ask(&format!("broken{i}"));
            w.wait(1);
            w.ask(&format!("slow{i}"));
            w.wait(4_500);
        }
        w.is(STRANGER, Answers);
        assert_eq!(w.lookup("private"), Some(0), "{slow}");
        w.wait(1_000);
        w.ten();
        w.only(KNOWN);
    }
    // Is it the known one that says nothing, half a second is enough.
    let mut w = World::new(&[(KNOWN, Silent), (STRANGER, Silent)]);
    for i in 0..4 {
        w.ask(&format!("a{i}"));
        w.wait(4_001);
    }
    w.is(STRANGER, Answers);
    let n = w.ask("private");
    w.wait(510);
    assert_eq!(w.replies.get(&n), Some(&3));
}

/// What the person looked up for some time, with a server's silence behind it
/// that is known by then.
fn some_time_after(servers: &[(&str, Kind)], latency: i64) -> World {
    let mut w = World::new(servers);
    w.latency = latency;
    for i in 0..15 {
        w.ask(&format!("w{i}"));
        w.wait(1_000);
    }
    w
}

fn none(wrong: Vec<String>) {
    let n = wrong.len();
    assert!(wrong.is_empty(), "{n} cases:\n{}", wrong.join("\n"));
}

/// One that refuses is ahead of the one that works, whatever else is there and
/// whatever that one left unanswered: each name is found.
#[test]
fn one_that_refuses_ahead_stops_no_lookup() {
    let mut wrong = Vec::new();
    for kinds in [
        vec![Refuses, Knows],
        vec![Silent, Refuses, Knows],
        vec![Refuses, Silent, Knows],
        vec![Refuses, Knows, Silent],
        vec![Refuses, Refuses, Knows],
        vec![Refuses, NoRoute, Knows],
        vec![NoRoute, Refuses, Knows],
    ] {
        let all = [KNOWN, THIRD, STRANGER];
        let servers: Vec<_> = all.into_iter().zip(kinds).collect();
        for latency in [2, 40, 300, 700] {
            for (slow, idle) in [(0, 0), (1, 0), (1, 5_000), (2, 0), (2, 5_000), (3, 5_000)] {
                for gap in [331, 4_700] {
                    let mut w = some_time_after(&servers, latency);
                    for i in 0..slow {
                        w.ask(&format!("slow{i}"));
                        w.wait(idle);
                    }
                    let (lost, of) = not_found(&mut w, gap, 20_000);
                    if lost > 0 {
                        wrong.push(format!(
                            "{servers:?} {latency} ms, {slow} slow, {idle} ms each, {gap} ms: {lost} of {of}"
                        ));
                    }
                }
            }
        }
    }
    none(wrong);
}

/// A page asks for many names before the first answer is back. A name that
/// nobody answers was looked up before it, as glibc does it: two questions, both
/// again after five seconds.
#[test]
fn a_page_after_a_slow_name_is_found() {
    let mut wrong = Vec::new();
    for kinds in [
        vec![Knows, Silent],
        vec![Knows, Silent, Silent],
        vec![Knows, Knows, Silent],
        vec![Knows, Refuses],
        vec![Knows, Knows],
        vec![Knows, NoRoute],
        vec![Silent, Knows],
        vec![Silent, Silent, Knows],
        vec![Silent, Knows, Silent],
        vec![Refuses, Knows],
        vec![Silent, Refuses, Knows],
        vec![Refuses, Silent, Knows],
        vec![Refuses, Knows, Silent],
        vec![Knows, Refuses, Silent],
        vec![Knows, Silent, Refuses],
    ] {
        let all = [KNOWN, THIRD, STRANGER];
        let servers: Vec<_> = all.into_iter().zip(kinds).collect();
        for latency in [2, 40, 150] {
            for tries in 0..5 {
                for then in [0, 700, 3_000] {
                    let mut w = some_time_after(&servers, latency);
                    for _ in 0..tries {
                        w.ask("slow");
                        w.ask("slow6");
                        w.wait(5_000);
                    }
                    w.wait(then);
                    let page: Vec<usize> = (0..12)
                        .map(|i| {
                            let long = ["", "long"][i % 2];
                            let n = w.ask(&format!("p{i}{long}"));
                            w.wait(3);
                            n
                        })
                        .collect();
                    w.wait(1_000);
                    let lost = |n: &&usize| w.replies.get(n) != Some(&0);
                    let lost = page.iter().filter(lost).count();
                    if lost > 0 {
                        wrong.push(format!(
                            "{servers:?} {latency} ms, {tries} tries, then {then} ms: {lost} of 12"
                        ));
                    }
                }
            }
        }
    }
    none(wrong);
}

/// Pairs of circles with one that works, and names that it fails: they end, and
/// no other name is lost.
#[test]
fn two_circles_end_and_cost_no_other_name() {
    two_circles(&[(5, 0), (5, 1), (5, 2), (150, 1)], 3_000);
}

/// The same with every pair, and with circles that never refuse.
#[test]
#[ignore = "about a minute, if built with optimization"]
fn every_two_circles_end_and_cost_no_other_name() {
    let of = |most| [0, 1, 2].map(|more| (most, more));
    two_circles(&[5, 20, 150, usize::MAX].map(of).concat(), 10_000);
}

fn two_circles(circles: &[(usize, u32)], for_ms: i64) {
    let circle = |(most, more): &(usize, u32)| Circle {
        most: *most,
        more: *more,
    };
    let circles: Vec<Kind> = circles.iter().map(circle).collect();
    let (mut wrong, mut longest, mut most) = (Vec::new(), 0, 0);
    for a in &circles {
        for b in &circles {
            for kinds in [[Knows, *a, *b], [*a, Knows, *b], [*a, *b, Knows]] {
                let all = [KNOWN, THIRD, STRANGER];
                let servers: Vec<_> = all.into_iter().zip(kinds).collect();
                for names in [
                    &["broken0"][..],
                    &["slow0"],
                    &["slow0", "broken1"],
                    &["broken0", "slow1", "slow2", "broken3"],
                ] {
                    let mut w = World::new(&servers);
                    for name in names {
                        w.ask(name);
                        w.wait(1_130);
                    }
                    let (lost, of) = not_found(&mut w, 97, for_ms);
                    let s = w.until_quiet();
                    longest = longest.max(s);
                    most = most.max(w.asked.len());
                    if lost > 0 || s == 60 {
                        wrong.push(format!(
                            "{servers:?} {names:?}: {lost} of {of} lost, {s} s more, {} asked",
                            w.asked.len()
                        ));
                    }
                }
            }
        }
    }
    println!("at most {longest} s after the last name, and {most} asked in all");
    none(wrong);
}

/// Two to four servers of any kind and speed, one of which works, and names
/// that fail between the others: nothing is lost.
#[test]
fn whatever_the_servers_are_what_one_knows_is_found() {
    whatever_the_servers_are(60);
}

#[test]
#[ignore = "about half a minute, if built with optimization"]
fn whatever_the_servers_are_for_longer() {
    whatever_the_servers_are(5_000);
}

fn whatever_the_servers_are(lists: usize) {
    let mut x = 987_654_321u64;
    let mut below = move |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let mut wrong = Vec::new();
    for _ in 0..lists {
        let n = 2 + below(3);
        let mut kinds = vec![Knows; n];
        let works = below(n);
        for (_, kind) in kinds.iter_mut().enumerate().filter(|(i, _)| *i != works) {
            let circle = Circle {
                most: [5, 150, usize::MAX][below(3)],
                more: below(3) as u32,
            };
            *kind = [Knows, Silent, Silent, Refuses, Refuses, NoRoute, circle][below(7)];
        }
        let all = [KNOWN, THIRD, STRANGER, "192.168.1.4:53"];
        let servers: Vec<_> = all.into_iter().zip(kinds).collect();
        let latency = [2, 30, 200, 600][below(4)];
        let mut w = some_time_after(&servers, latency);
        let (mut known, mut asked) = (Vec::new(), Vec::new());
        for i in 0..40usize {
            let name = match below(8) {
                0 | 1 => format!("slow{}", below(3)),
                2 => format!("broken{}", below(3)),
                3 => format!("n{i}long"),
                _ => format!("n{i}"),
            };
            let n = w.ask(&name);
            if name.starts_with('n') {
                known.push((i, n));
            }
            let gap = [0, 3, 90, 700, 2_300, 5_000][below(6)];
            asked.push((name, gap));
            w.wait(gap);
        }
        w.wait(5_000);
        known.retain(|(_, n)| w.replies.get(n) != Some(&0));
        if let Some((i, n)) = known.first() {
            wrong.push(format!(
                "{servers:?} {latency} ms: {} lost, n{i} first ({:?}): {:?}",
                known.len(),
                w.replies.get(n),
                &asked[i.saturating_sub(12)..=*i]
            ));
        }
    }
    none(wrong);
}

/// One to five servers of any kind, lookups of anything at any time, and now and
/// then a server that hears nothing for a moment: it always ends.
#[test]
fn whatever_the_servers_are_it_becomes_quiet() {
    it_becomes_quiet(40);
}

#[test]
#[ignore = "about a minute, if built with optimization"]
fn whatever_the_servers_are_it_becomes_quiet_for_longer() {
    it_becomes_quiet(20_000);
}

fn it_becomes_quiet(lists: usize) {
    let mut x = 13_579_024_681u64;
    let mut below = move |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let (mut longest, mut most) = (0, 0);
    for _ in 0..lists {
        let all = [KNOWN, THIRD, STRANGER, "192.168.1.4:53", "192.168.1.5:53"];
        let n = 1 + below(5);
        let mut servers = Vec::new();
        for a in &all[..n] {
            let circle = Circle {
                most: [5, 150, usize::MAX][below(3)],
                more: below(6) as u32,
            };
            let nags = Nags {
                every: [700, 1_000, 2_500][below(3)],
                times: 1 + below(4) as i64,
            };
            let slow = Slow([100, 700, 2_000, 3_900][below(4)]);
            let kind = [
                Knows,
                Silent,
                Refuses,
                NoRoute,
                Cut(None),
                slow,
                circle,
                circle,
                nags,
            ][below(9)];
            servers.push((*a, kind));
        }
        let mut w = World::new(&servers);
        w.round = [1, 40, 300, 700][below(4)];
        for _ in 0..25 {
            if below(8) == 0 {
                w.deaf.insert(addr(all[below(n)]), w.now + 2_000);
            }
            let name = ["slow", "broken", "n", "none"][below(4)];
            w.ask(&format!("{name}{}", below(3)));
            w.wait([0, 3, 90, 400, 1_000, 4_600][below(6)]);
        }
        let mut s = 0;
        while !(w.events.is_empty() && w.s.pending() == 0) {
            w.wait(1_000);
            s += 1;
            assert!(s < 300, "{servers:?} {}", w.round);
        }
        (longest, most) = (longest.max(s), most.max(w.asked.len()));
    }
    println!("all quiet after {longest} s at most, with {most} questions in all at most");
}

/// The servers change while names are looked up, as when a computer changes
/// networks: one that works is found once each silent one before it was given
/// up, and the first in the list is the only one asked soon after it works.
#[test]
fn whatever_changes_one_that_works_is_found_and_the_first_gone_back_to() {
    let mut x = 24_680_135u64;
    let mut below = move |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let (mut wrong, mut longest) = (Vec::new(), 0);
    for _ in 0..100 {
        let n = 2 + below(3);
        let all = [KNOWN, THIRD, STRANGER, "192.168.1.4:53"];
        let servers: Vec<_> = all[..n].iter().map(|a| (*a, Knows)).collect();
        let mut w = World::new(&servers);
        w.latency = [2, 30, 200][below(3)];
        for _ in 0..8 {
            let works = below(n);
            let mut kinds = Vec::new();
            for (i, a) in all[..n].iter().enumerate() {
                let circle = Circle { most: 5, more: 1 };
                let kind = [Knows, Silent, Silent, Refuses, NoRoute, circle][below(6)];
                kinds.push(if i == works { Knows } else { kind });
                w.is(a, kinds[i]);
            }
            w.wait([0, 0, 0, 90_000][below(4)]);
            let start = w.now;
            // Until then each silent one can have its four seconds, one by one.
            let settled = start + UDP_TIMEOUT_MS * (n as i64 - 1) + 1_500;
            let mut known = Vec::new();
            while w.now < settled + 15_000 {
                if below(6) == 0 {
                    w.ask(&format!("slow{}", below(3)));
                } else {
                    let name = format!("x{}", w.lookups);
                    known.push((w.now, w.ask(&name)));
                }
                w.wait([3, 90, 700, 1_600][below(4)]);
            }
            w.wait(5_000);
            known.retain(|(at, n)| *at > settled && w.replies.get(n) != Some(&0));
            if !known.is_empty() {
                let at: Vec<i64> = known.iter().map(|(at, _)| at - start).collect();
                wrong.push(format!("{kinds:?} {} ms: lost at {at:?}", w.latency));
            }
            if kinds[0] == Knows {
                // What of the slow names still goes round.
                let s = w.until_quiet();
                longest = longest.max(s);
                assert!(s < 60, "{kinds:?}");
                for i in 0..3 {
                    w.ask(&format!("then{i}"));
                    w.wait(1_100);
                }
                w.only(KNOWN);
            }
        }
    }
    println!("a circle went on for at most {longest} s");
    none(wrong);
}

/// A name that nobody answers and that comes again each time could go round, so
/// the silent one isn't asked it for a while. No other name is held back, and
/// neither is one that fails with an error, or that is looked up by one alone.
#[test]
fn a_name_that_comes_again_in_vain_is_let_be_for_a_while() {
    let mut w = World::new(&[(KNOWN, Silent)]);
    let twice = |w: &mut World| {
        w.asked.clear();
        let ns = [w.ask("same"), w.ask("same")];
        w.wait(UDP_TIMEOUT_MS + 10);
        let found = ns.iter().filter(|n| w.replies.get(n) == Some(&0)).count();
        (w.asked.len(), found)
    };
    for _ in 0..MAX_ROUNDS {
        assert_eq!(twice(&mut w), (1, 0));
    }
    assert_eq!(twice(&mut w), (0, 0), "not asked");
    // It is back: for another name, and with that for this one.
    w.is(KNOWN, Knows);
    assert_eq!(twice(&mut w), (0, 0));
    assert_eq!(w.lookup("other"), Some(0));
    assert_eq!(twice(&mut w), (1, 2));
    // Or after some time.
    w.is(KNOWN, Silent);
    for _ in 0..MAX_ROUNDS {
        twice(&mut w);
    }
    w.is(KNOWN, Knows);
    w.wait(SHUT_MS);
    assert_eq!(twice(&mut w), (1, 2));
    for name in ["broken", "slow"] {
        for _ in 0..3 * MAX_ROUNDS {
            w.asked.clear();
            w.ask(name);
            w.wait(UDP_TIMEOUT_MS + 10);
            assert_eq!(w.asked.len(), 1);
        }
    }
}

/// The clock goes on between two looks at it. What falls due in between is done,
/// and the caller is told to come back for it at once.
#[test]
fn what_falls_due_between_two_looks_is_not_forgotten() {
    let mut w = World::new(&[(KNOWN, Silent), (STRANGER, Knows)]);
    w.ask("a");
    let due = T0 + PATIENCE_MS + 1;
    assert_eq!(w.s.next_step(due - 1), None);
    for late in [0, 1, 100, 3_000] {
        assert_eq!(w.s.next_step_ms(due + late), Some(due), "{late}");
    }
    let step = w.s.next_step(due + 100);
    assert!(matches!(step, Some(FramedStep::Send { server, .. }) if server == addr(STRANGER)));
    assert_eq!(w.s.next_step(due + 100), None);
    // Now it is the four seconds of the first.
    let due = T0 + UDP_TIMEOUT_MS + 1;
    let of_the_second = T0 + PATIENCE_MS + 1 + 100 + PATIENCE_MS + 1;
    assert_eq!(w.s.next_step_ms(w.now), Some(of_the_second));
    assert_eq!(w.s.next_step(of_the_second), None);
    assert_eq!(w.s.next_step_ms(w.now), Some(due));
}

/// What was sent to the one that works is lost. A lookup made again doesn't
/// share that fate, whatever the others say meanwhile, and wherever it stands.
#[test]
fn what_was_lost_is_found_when_it_is_asked_again() {
    let mut wrong = Vec::new();
    let circle = Circle { most: 150, more: 2 };
    let all = [
        KNOWN,
        THIRD,
        STRANGER,
        "192.168.1.4:53",
        "192.168.1.5:53",
        "192.168.1.6:53",
        "192.168.1.7:53",
        "192.168.1.8:53",
    ];
    for others in [
        vec![],
        vec![Refuses],
        vec![Silent],
        vec![Silent, Silent],
        vec![Fails, Silent],
        vec![circle],
        vec![Silent; 7],
    ] {
        for works in [0, others.len()] {
            let mut kinds = others.clone();
            kinds.insert(works, Knows);
            let servers: Vec<_> = all.into_iter().zip(kinds).collect();
            let at = all[works];
            for gap in [260, 400, 700, 900, 1_000, 1_200, 1_400, 2_500, 3_400, 5_000] {
                for tries in [1, 3] {
                    // (Those that come round count among the four at once, and
                    // after ten seconds in vain it is let be.)
                    if tries > 1 && others.contains(&circle) {
                        continue;
                    }
                    let mut w = World::new(&servers);
                    w.ask("before");
                    w.wait(12_000);
                    // Lost is all but what comes of the last.
                    let until = w.now + (tries - 1) * gap + 250;
                    w.deaf.insert(addr(at), until);
                    for _ in 0..tries {
                        w.ask("n");
                        w.wait(gap);
                    }
                    let (n, asked) = (w.ask("n"), w.now);
                    w.wait(12_000);
                    let took = w.when.get(&n).map(|t| t - asked);
                    let in_time = PATIENCE_MS * works as i64 + 10;
                    let found = w.replies.get(&n) == Some(&0);
                    if !found || took.is_none_or(|t| t > in_time) {
                        let code = w.replies.get(&n);
                        wrong.push(format!("{servers:?} {tries} x {gap} ms: {code:?} {took:?}"));
                    }
                }
            }
        }
    }
    none(wrong);
}

/// Three programs ask for one name, and what is sent for the second is lost. The
/// third comes when the first has its answer, and gets that.
#[test]
fn a_kept_answer_comes_before_a_question_that_may_be_lost() {
    for (servers, second, third) in [
        (vec![(KNOWN, Slow(400))], 300, 500),
        (vec![(KNOWN, Slow(300)), (STRANGER, Silent)], 260, 400),
        (vec![(KNOWN, Silent), (STRANGER, Slow(400))], 800, 950),
    ] {
        let mut w = World::new(&servers);
        w.ask("n");
        w.wait(second);
        for (a, _) in &servers {
            w.deaf.insert(addr(a), w.now + 1);
        }
        w.ask("n");
        w.wait(third - second);
        let n = w.ask("n");
        assert_eq!(w.replies.get(&n), Some(&0), "{servers:?}");
        assert_eq!(w.when.get(&n), Some(&w.now));
        // And so does a fourth, when the second one's time is nearly up.
        w.wait(3_000);
        assert_eq!(w.lookup("n"), Some(0));
    }
}

/// One name asked two to four times at random, by programs that ask once, and
/// what is sent to the servers that know it is lost for a moment. A lookup
/// fails only with a question of its own: the one that it began, or that of a
/// lookup less than `TOGETHER_MS` before it. Never while an answer is held.
#[test]
fn a_lookup_fails_only_with_its_own_question() {
    only_with_its_own_question(1_000);
}

#[test]
#[ignore = "about a minute, if built with optimization"]
fn a_lookup_fails_only_with_its_own_question_for_longer() {
    only_with_its_own_question(1_000_000);
}

fn only_with_its_own_question(cases: usize) {
    let mut x = 11_235_813_213u64;
    let mut below = move |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let (mut wrong, mut lost, mut held) = (Vec::new(), 0, 0);
    for _ in 0..cases {
        let slow = Slow([2, 100, 300, 400, 450, 700, 1_500, 3_000][below(8)]);
        let mut kinds = vec![slow];
        for _ in 0..below(3) {
            let kind = [Silent, Refuses, Fails, NoRoute, Slow(300), Slow(900)][below(6)];
            kinds.insert(below(kinds.len() + 1), kind);
        }
        let all = [KNOWN, THIRD, STRANGER];
        let servers: Vec<_> = all.into_iter().zip(kinds).collect();
        let knows = |(_, k): &&(&str, Kind)| matches!(k, Slow(_));
        let in_time = servers
            .iter()
            .enumerate()
            .filter_map(|(i, (_, k))| match k {
                Slow(ms) => Some(PATIENCE_MS * i as i64 + ms + 10),
                _ => None,
            });
        let in_time = in_time.min().unwrap();
        let mut w = World::new(&servers);
        let tries = 2 + below(3);
        let which = below(tries);
        let (mut asked, mut deaf) = (Vec::new(), 0..0);
        for i in 0..tries {
            if i == which {
                deaf = w.now..w.now + 1 + below(300) as i64;
                for (a, _) in servers.iter().filter(knows) {
                    w.deaf.insert(addr(a), deaf.end);
                }
            }
            let (n, at) = (w.ask("n"), w.now);
            // Another was answered before, and this one or an earlier one came
            // meanwhile: that answer is held for it.
            let is_held = asked.iter().enumerate().any(|(i, (n, _))| {
                let when = w.when.get(n).filter(|when| at - **when <= UDP_TIMEOUT_MS);
                let code = w.replies.get(n) == Some(&0);
                when.is_some_and(|when| {
                    code && asked[i + 1..].iter().any(|(_, at)| at < when) && *when < at
                })
            });
            if is_held {
                held += 1;
                if w.when.get(&n) != Some(&at) {
                    wrong.push(format!(
                        "{servers:?} {asked:?} then {at}, {deaf:?}: not at once"
                    ));
                }
            }
            asked.push((n, at));
            w.wait([below(260), below(1_000), below(4_500)][below(3)] as i64);
        }
        w.wait(9_000);
        for (i, (n, at)) in asked.iter().enumerate() {
            let took = w.when.get(n).map(|t| t - at);
            if w.replies.get(n) == Some(&0) && took.is_some_and(|t| t <= in_time) {
                continue;
            }
            lost += 1;
            // What it shares was sent to those that know it in this time.
            let from = match i {
                0 => *at,
                _ => at - TOGETHER_MS,
            };
            let to = at + PATIENCE_MS * (servers.len() as i64 - 1) + 10;
            if deaf.end <= from || to < deaf.start {
                wrong.push(format!("{servers:?} {asked:?} {deaf:?}: {n} {took:?}"));
            }
        }
    }
    println!("{held} came while an answer was held; {lost} failed or were late");
    assert!(held > 0 && lost > 0);
    none(wrong);
}

/// A name that nobody answers, asked again and again at any time. It fails in
/// the usual time, or a server was let in again meanwhile and had its own; and
/// that is never longer than the time of all of them, one after another.
#[test]
fn a_name_that_nobody_answers_fails_in_its_time() {
    it_fails_in_its_time(150);
}

#[test]
#[ignore = "about a minute, if built with optimization"]
fn a_name_that_nobody_answers_fails_in_its_time_for_longer() {
    it_fails_in_its_time(100_000);
}

fn it_fails_in_its_time(lists: usize) {
    let mut x = 31_415_926_535u64;
    let mut below = move |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let (mut wrong, mut longest, mut let_in) = (Vec::new(), 0, 0);
    for _ in 0..lists {
        let all = [KNOWN, THIRD, STRANGER];
        let mut servers = Vec::new();
        for a in &all[..1 + below(3)] {
            let circle = Circle {
                most: [5, 150, usize::MAX][below(3)],
                more: below(6) as u32,
            };
            let nags = Nags {
                every: 1_000,
                times: 3,
            };
            let kind = [Knows, Slow(700), Silent, Refuses, NoRoute, circle, nags][below(7)];
            servers.push((*a, kind));
        }
        let mut w = World::new(&servers);
        w.round = [1, 300, 700][below(3)];
        let gap = [0, 300, 1_000, 2_000, 4_100][below(5)];
        let more = [1, 400, 2_500][below(3)];
        let mut asked = Vec::new();
        for i in 0..40 {
            asked.push((w.ask("slow"), w.now));
            w.wait(gap + below(more) as i64);
            // (So that one that was silent is well again.)
            if below(10) == 0 {
                w.ask(&format!("n{i}"));
            }
        }
        let n = servers.len() as i64;
        w.wait(n * (UDP_TIMEOUT_MS + 1));
        let usual = UDP_TIMEOUT_MS + PATIENCE_MS * (n - 1) + 10;
        for (n_of, at) in asked {
            let Some(when) = w.when.get(&n_of).copied() else {
                wrong.push(format!("{servers:?}: never"));
                continue;
            };
            longest = longest.max(when - at);
            if when - at > usual {
                let_in += 1;
                if when - at > n * (UDP_TIMEOUT_MS + 1) || !w.was_let_in("slow", at, when) {
                    wrong.push(format!("{servers:?}: {} ms", when - at));
                }
            }
        }
    }
    println!("{longest} ms at most; {let_in} longer than usual");
    none(wrong);
}

/// A name that programs ask for all the time, where a packet is lost now and
/// then: that is no circle, and the name isn't kept from the server.
#[test]
fn a_loss_now_and_then_keeps_no_name_from_a_server() {
    for servers in [
        vec![(KNOWN, Knows)],
        vec![(KNOWN, Silent), (STRANGER, Knows)],
    ] {
        let mut w = World::new(&servers);
        let works = servers[servers.len() - 1].0;
        for i in 0..200 {
            if i % 7 == 0 {
                w.deaf.insert(addr(works), w.now + 100);
            }
            let n = w.ask("n");
            w.wait(1_100);
            assert!(i % 7 == 0 || w.replies.get(&n) == Some(&0), "{i}");
        }
    }
}

/// Programs ask again each second while the only server is away: that is one
/// failure after another only once in four seconds, and when it is back the name
/// is found.
#[test]
fn a_server_that_was_away_is_asked_when_it_is_back() {
    let mut w = World::new(&[(KNOWN, Knows)]);
    w.deaf.insert(addr(KNOWN), w.now + 11_500);
    for _ in 0..12 {
        w.ask("n");
        w.wait(1_000);
    }
    assert_eq!(w.lookup("n"), Some(0));
}

/// A server that cuts its answers, and over TCP nothing comes: a firewall that
/// lets only UDP through. Or one that takes long for an error. A question stays
/// in flight for longer there, and a circle still ends.
#[test]
fn a_circle_beside_one_that_takes_long_ends() {
    let mut longest = 0;
    for slow in [Cut(None), Slow(3_900)] {
        for most in [150, usize::MAX] {
            for more in [0, 2, 5] {
                let circle = Circle { most, more };
                for kinds in [
                    vec![slow, circle],
                    vec![circle, slow],
                    vec![slow, circle, Circle { most: 5, more: 1 }],
                ] {
                    let all = [KNOWN, THIRD, STRANGER];
                    let servers: Vec<_> = all.into_iter().zip(kinds).collect();
                    let mut w = World::new(&servers);
                    w.ask("broken");
                    w.ask("n");
                    w.wait(60_000);
                    let s = 60 + w.until_quiet();
                    assert!(s < 120, "{servers:?}");
                    longest = longest.max(s);
                    let asked = w.asked.len();
                    w.wait(600_000);
                    assert_eq!(w.asked.len(), asked, "{servers:?}");
                }
            }
        }
    }
    println!("all quiet after {longest} s at most");
}

/// An answer to a name that came again is kept for four seconds. If that was a
/// stranger's "no such name", and a better one comes, it is the better one.
#[test]
fn a_kept_answer_is_the_best_there_was() {
    let mut w = World::new(&[(KNOWN, Slow(900)), (STRANGER, Answers)]);
    let ns = [w.ask("private"), w.ask("private")];
    w.wait(600);
    assert!(ns.iter().all(|n| w.replies.get(n) == Some(&3)));
    w.wait(400);
    w.asked.clear();
    assert_eq!(w.lookup("private"), Some(0));
    assert!(w.asked.is_empty());
    w.wait(UDP_TIMEOUT_MS);
    w.ask("private");
    assert!(!w.asked.is_empty());
}

/// Nothing waits for its time where there is no order.
#[test]
fn without_an_order_there_is_no_next_step() {
    let mut w = World::new(&[(KNOWN, Knows), (STRANGER, Knows)]);
    w.s.set_failover(Failover::Stay);
    assert_eq!(w.lookup("broken"), Some(2));
    w.ask("slow");
    assert_eq!(
        (w.s.next_step_ms(w.now), w.s.next_step(w.now)),
        (None, None)
    );
}
