//! [`Failover::InOrder`], against servers of every kind in a time of their
//! own: the session sees exactly what a computer's resolver would.

use crate::failover::{MAX_ALIKE, MAX_FAILED, RETRY_MS, SHUT_MS};
use crate::session::{MAX_PENDING, UDP_TIMEOUT_MS};
use crate::tests::{addr, ask, engine_for, response, rr, PTR_Q};
use crate::*;
use std::collections::BTreeMap;
use std::net::SocketAddr;

const KNOWN: &str = "192.168.1.1:53";
const STRANGER: &str = "192.168.1.2:53";
const THIRD: &str = "192.168.1.3:53";
const T0: i64 = 1_700_000_000_000;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    /// Knows every name, but those that begin with `private`.
    Answers,
    /// The same with those, and a name that begins with `slow` or `broken`
    /// gets no answer or an error, as if its own servers were down. The answer
    /// to one with `long` in it is cut over UDP.
    Knows,
    Silent,
    Refuses,
    /// Nothing can be sent there.
    NoRoute,
    /// Asks the session itself. Refuses when so many wait, and asks as often
    /// again after an error.
    Circle {
        most: usize,
        more: u32,
    },
}
use Kind::*;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Client {
    /// The person's lookup with this number.
    Person(usize),
    /// A round of a [`Circle`] at this server.
    Round(usize),
}

enum Ev {
    /// The server's answer to this message, whose sender it goes back to.
    Answer(SocketAddr, Vec<u8>),
    /// The same over TCP.
    Whole(SocketAddr, Vec<u8>),
    /// A round of a circle arrives.
    Round(usize),
}

/// A lookup that waits at a circle.
struct Round {
    server: SocketAddr,
    question: Vec<u8>,
    more: u32,
    done: bool,
}

struct World {
    s: MessageSession<Client>,
    kinds: BTreeMap<SocketAddr, Kind>,
    now: i64,
    /// How long a server takes for its answer.
    latency: i64,
    events: BTreeMap<(i64, u64), Ev>,
    n: u64,
    /// What each server was asked, by its first label.
    asked: Vec<(SocketAddr, String)>,
    rounds: Vec<Round>,
    replies: BTreeMap<usize, u8>,
    lookups: usize,
}

impl World {
    fn new(servers: &[(&str, Kind)]) -> World {
        let mut s = MessageSession::new(engine_for(FilterConfig::default()), 7);
        s.set_failover(Failover::InOrder);
        s.set_upstreams(servers.iter().map(|(a, _)| addr(a)));
        World {
            s,
            kinds: servers.iter().map(|(a, k)| (addr(a), *k)).collect(),
            now: T0,
            latency: 2,
            events: BTreeMap::new(),
            n: 0,
            asked: Vec::new(),
            rounds: Vec::new(),
            replies: BTreeMap::new(),
            lookups: 0,
        }
    }

    fn is(&mut self, server: &str, kind: Kind) {
        self.kinds.insert(addr(server), kind);
    }

    fn at(&mut self, ms: i64, ev: Ev) {
        self.n += 1;
        self.events.insert((self.now + ms, self.n), ev);
    }

    fn act(&mut self, mut step: MessageStep<Client>) {
        loop {
            match step {
                FramedStep::Reply(r) => {
                    let code = r.message[3] & 0x0f;
                    match r.client {
                        Client::Person(n) => {
                            assert_eq!(self.replies.insert(n, code), None, "answered twice");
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
                    let code = match kind {
                        Silent | NoRoute => None,
                        Refuses => Some(5),
                        Knows if first.starts_with("slow") => None,
                        Knows if first.starts_with("broken") => Some(2),
                        Answers if first.starts_with("private") => Some(3),
                        Answers | Knows => Some(0),
                        Circle { most, more } => {
                            let waiting = self.rounds.iter().filter(|r| !r.done).count();
                            if waiting < most {
                                self.rounds.push(Round {
                                    server,
                                    question: payload.clone(),
                                    more,
                                    done: false,
                                });
                                self.at(1, Ev::Round(self.rounds.len() - 1));
                                None
                            } else {
                                Some(5)
                            }
                        }
                    };
                    if let Some(code) = code {
                        let mut answer = with(&payload, code);
                        if kind == Knows && first.contains("long") {
                            answer[2] |= 0x02;
                        }
                        self.at(self.latency, Ev::Answer(server, answer));
                    }
                    return;
                }
                FramedStep::Nothing(_) => return,
                FramedStep::SendTcp {
                    server, payload, ..
                } => {
                    self.at(2 * self.latency, Ev::Whole(server, with(&payload, 0)));
                    return;
                }
            }
        }
    }

    /// A circle hears what came of its round.
    fn back(&mut self, n: usize, code: u8) {
        let r = &mut self.rounds[n];
        if code != 0 && r.more > 0 {
            r.more -= 1;
            self.at(1, Ev::Round(n));
            return;
        }
        r.done = true;
        let (server, answer) = (r.server, with(&r.question, code));
        self.at(1, Ev::Answer(server, answer));
    }

    fn query(&mut self, client: Client, q: &[u8]) {
        let step = self.s.query(client, q, self.now, true);
        self.act(step);
        self.next_steps();
    }

    fn next_steps(&mut self) {
        while let Some(step) = self.s.next_step(self.now) {
            self.act(step);
        }
    }

    /// So much time passes, with what happens in it.
    fn wait(&mut self, ms: i64) {
        let end = self.now + ms;
        while end - self.now > 1_000 {
            self.pass(self.now + 1_000);
        }
        self.pass(end);
    }

    fn pass(&mut self, end: i64) {
        loop {
            // As the resolver does: something comes, or the session has
            // something to do.
            let due = self.s.next_step_ms(self.now).filter(|at| *at <= end);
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

    fn ask(&mut self, name: &str) -> usize {
        self.lookups += 1;
        self.query(Client::Person(self.lookups), &ask(&format!("{name}.test")));
        self.lookups
    }

    /// Nothing is in flight. After how many seconds, at most a minute.
    fn until_quiet(&mut self) -> usize {
        let mut s = 0;
        while !(self.events.is_empty() && self.s.pending() == 0) && s < 60 {
            self.wait(1_000);
            s += 1;
        }
        s
    }

    /// What the person hears within half a second.
    fn lookup(&mut self, name: &str) -> Option<u8> {
        let n = self.ask(name);
        self.wait(500);
        self.replies.get(&n).copied()
    }

    /// Ten names, each found at once. Who was asked, in how many questions.
    fn ten(&mut self) -> BTreeMap<SocketAddr, usize> {
        self.asked.clear();
        for i in 0..10 {
            assert_eq!(self.lookup(&format!("n{i}")), Some(0), "n{i}");
        }
        let mut n = BTreeMap::new();
        for (server, _) in &self.asked {
            *n.entry(*server).or_default() += 1;
        }
        n
    }

    fn only(&mut self, server: &str) {
        assert_eq!(self.ten(), BTreeMap::from([(addr(server), 10)]));
    }

    /// A name whose lookup nobody answers, as glibc has it: twice, five
    /// seconds each.
    fn slow(&mut self) {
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

#[test]
fn the_known_one_is_asked_again_when_it_is_back() {
    let mut w = World::new(&[(KNOWN, Silent), (STRANGER, Answers)]);
    assert_eq!(w.lookup("a"), None);
    w.wait(4_000);
    // In the first seconds each has a copy at the first; then, at two in a
    // second, every other.
    assert_eq!(w.ten()[&addr(STRANGER)], 10);
    for _ in 0..3 {
        let asked = w.ten();
        assert_eq!((asked[&addr(STRANGER)], asked[&addr(KNOWN)]), (10, 5));
    }
    w.is(KNOWN, Knows);
    w.wait(RETRY_MS);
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
    // One that says nothing isn't waited for long, whether that is known yet
    // or not. (But it is asked: it may be the only one that knows the name.)
    let mut w = World::new(&[(KNOWN, Knows), (STRANGER, Silent)]);
    w.only(KNOWN);
    for _ in 0..3 {
        let n = w.ask("broken");
        w.wait(490);
        assert_eq!(w.replies.get(&n), None);
        w.wait(20);
        assert_eq!(w.replies.get(&n), Some(&2));
        w.wait(4_000);
        w.only(KNOWN);
    }
    // It is back, and knows the name.
    w.is(STRANGER, Answers);
    assert_eq!(w.lookup("broken"), Some(0));
    w.only(KNOWN);
    // Before anybody has answered properly an error isn't believed so soon.
    let mut w = World::new(&[(KNOWN, Refuses), (STRANGER, Silent)]);
    let n = w.ask("a");
    w.wait(3_900);
    assert_eq!(w.replies.get(&n), None);
    w.wait(200);
    assert_eq!(w.replies.get(&n), Some(&5));
    // One that is gone has the lookup too before the error is believed.
    let mut w = World::new(&[(KNOWN, Silent), (STRANGER, Knows), (THIRD, Refuses)]);
    w.ask("a");
    w.wait(4_001);
    w.ask("b");
    w.wait(4_001);
    assert_eq!(w.lookup("c"), Some(0));
    assert_eq!(w.lookup("broken"), None);
    w.wait(10);
    assert_eq!(w.replies.values().last(), Some(&2));
}

#[test]
fn a_known_one_out_of_reach_and_another_silent() {
    let mut w = World::new(&[(KNOWN, NoRoute), (THIRD, Silent), (STRANGER, Answers)]);
    w.ask("a");
    w.wait(4_001);
    w.ten();
    // The silent one is back, though the first still isn't.
    w.is(THIRD, Knows);
    w.wait(RETRY_MS);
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
    w.wait(RETRY_MS);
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
            assert_eq!(w.lookup("broken"), Some(2));
            let there = w.asked.iter().filter(|(s, _)| *s == addr(STRANGER));
            assert!(there.count() <= MAX_ALIKE * (more as usize + 1));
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
            w.wait(20_000);
            assert!(w.events.is_empty(), "it is over");
            assert_eq!(w.s.pending(), 0);
            w.is(KNOWN, Knows);
            w.ask("a");
            w.wait(RETRY_MS);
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
            w.wait(10_000);
            println!("{servers:?} {names:?}: {} asked", w.asked.len());
            assert!(w.events.is_empty() && w.s.pending() == 0, "it is over");
            assert!(w.asked.len() < 10 * MAX_PENDING);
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
        w.wait(10_000);
        assert!(w.events.is_empty() && w.s.pending() == 0);
        println!("{more}: {} rounds", w.asked.len());
        assert!(w.asked.len() < 10 * MAX_PENDING, "{}", w.asked.len());
        w.is(KNOWN, Knows);
        w.ask("a");
        w.wait(5_000);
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

/// What is kept besides of an allowed name goes with the lookup, and never
/// shows.
#[test]
fn nothing_is_kept_or_shown() {
    let mut w = World::new(&[(KNOWN, Silent), (STRANGER, Silent), (THIRD, Refuses)]);
    w.ask("a");
    w.wait(4_001);
    for _ in 0..MAX_PENDING + 10 {
        w.ask("secretmarker");
    }
    let shown = format!("{:?}", w.s);
    assert!(!shown.contains("again: 0") && !shown.contains("failed: 0"));
    assert!(!shown.contains("secretmarker"), "{shown}");
    w.wait(20_000);
    let shown = format!("{:?}", w.s);
    for none in ["pending: {}", "again: 0", "failed: 0"] {
        assert!(shown.contains(none), "{shown}");
    }
}

/// Many errors at once, each kept back for a server that says nothing.
#[test]
fn no_more_is_kept_than_said() {
    let mut w = World::new(&[(KNOWN, Knows), (STRANGER, Silent)]);
    w.only(KNOWN);
    w.replies.clear();
    for i in 0..5 {
        for n in 0..300 {
            w.ask(&format!("broken{i}x{n}"));
        }
        w.wait(700);
    }
    let shown = format!("{:?}", w.s);
    let kept = shown.split("again: ").nth(1).unwrap();
    let kept: usize = kept.split(',').next().unwrap().parse().unwrap();
    assert_eq!(kept, MAX_PENDING);
    assert!(w.replies.len() == 1500 && w.replies.values().all(|c| *c == 2));
    w.wait(5_000);
    w.only(KNOWN);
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
        w.wait(RETRY_MS);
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
/// that fail between the others: nothing is lost but in the first seconds, when
/// each silent server is asked for the first time. (But where the first of all
/// leads back here and never refuses, each name goes round until the table is
/// full, and one now and then is lost.)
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
    let (mut wrong, mut first_leads_back, mut lost) = (Vec::new(), 0, (0, 0));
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
        let all = known.len();
        known.retain(|(_, n)| w.replies.get(n) != Some(&0));
        if matches!(
            servers[0].1,
            Circle {
                most: usize::MAX,
                ..
            }
        ) {
            assert!(known.len() <= 4, "{servers:?} {latency} ms: {known:?}");
            first_leads_back += 1;
            lost = (lost.0 + known.len(), lost.1 + all);
        } else if let Some((i, n)) = known.first() {
            wrong.push(format!(
                "{servers:?} {latency} ms: {} lost, n{i} first ({:?}): {:?}",
                known.len(),
                w.replies.get(n),
                &asked[i.saturating_sub(12)..=*i]
            ));
        }
    }
    println!("{lost:?} names lost in {first_leads_back} lists whose first leads back here");
    none(wrong);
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

/// A name that fails again and again could be a slow circle, so it isn't asked
/// for a while now and then. No other name is held back, and it is asked again
/// after that, and at once where one it hasn't failed at has it.
#[test]
fn a_name_that_fails_again_and_again_is_let_be_for_a_while() {
    let mut w = World::new(&[(KNOWN, Knows)]);
    w.only(KNOWN);
    for _ in 0..MAX_FAILED {
        assert_eq!(w.lookup("broken"), Some(2));
    }
    w.asked.clear();
    assert_eq!(w.lookup("broken"), Some(2));
    assert_eq!(w.asked, [], "not asked");
    w.only(KNOWN);
    w.wait(SHUT_MS);
    w.asked.clear();
    assert_eq!(w.lookup("broken"), Some(2));
    assert_eq!(w.asked.len(), 1);
    // With longer in between, or a proper answer, it is never held back.
    for _ in 0..2 * MAX_FAILED {
        w.wait(SHUT_MS);
        w.asked.clear();
        w.lookup("broken");
        assert_eq!(w.asked.len(), 1);
    }
    // Refused by the first, it is found at the second each time.
    let mut w = World::new(&[(KNOWN, Refuses), (STRANGER, Knows)]);
    for _ in 0..3 * MAX_FAILED {
        assert_eq!(w.lookup("same"), Some(0));
    }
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
