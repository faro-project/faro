//! The properties P1 to P5 of [`failover`](crate::failover), each checked for
//! every list of two and three servers, with every history and every load: no
//! case is picked by hand. A part of it runs with the other tests, all of it
//! with `cargo test -p faro-dnsfilter --lib -- --ignored sweep` (built with
//! optimization: `CARGO_PROFILE_TEST_OPT_LEVEL=2`).

use crate::failover_tests::*;
use crate::session::{MAX_PENDING, UDP_TIMEOUT_MS};
use crate::tests::addr;
use std::collections::BTreeMap;

const PLACES: [&str; 3] = [KNOWN, THIRD, STRANGER];

/// Every behaviour a server can have here.
const KINDS: [Kind; 14] = [
    Knows,
    Slow(100),
    Slow(450),
    Slow(700),
    Slow(1_500),
    Slow(3_000),
    Refuses,
    Fails,
    Silent,
    NoRoute,
    Circle {
        most: usize::MAX,
        more: 0,
    },
    Circle {
        most: usize::MAX,
        more: 2,
    },
    Circle { most: 150, more: 2 },
    Circle { most: 5, more: 1 },
];

/// How long a server takes that has the names.
fn takes(kind: Kind) -> Option<i64> {
    match kind {
        Knows => Some(2),
        Slow(ms) => Some(ms),
        _ => None,
    }
}

fn leads_back(kind: Kind) -> bool {
    matches!(kind, Circle { .. })
}

/// What was looked up before.
#[derive(Clone, Copy, Debug)]
struct History {
    /// So many names a second apart, each with time for its answer.
    answered: usize,
    /// Nothing for so long after them.
    quiet: i64,
    /// Then so many names that nobody answers, and so long after each.
    unanswered: usize,
    then: i64,
}

fn histories() -> Vec<History> {
    let mut all = Vec::new();
    for (answered, quiet) in [(0, 0), (15, 0), (15, 50_000), (15, 61_000), (15, 600_000)] {
        for (unanswered, then) in [(0, 0), (1, 0), (1, 5_000), (2, 0), (2, 5_000)] {
            all.push(History {
                answered,
                quiet,
                unanswered,
                then,
            });
        }
    }
    all
}

/// What is looked up now.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Load {
    One,
    /// Ten names, 20 ms apart.
    Page,
    /// The same, and there is none of them.
    Missing,
    /// The ten that there are, each by two programs.
    Twice,
    /// One name so often at once.
    Same(usize),
    /// One name so often, so many ms apart.
    Again(usize, i64),
    /// Forty of one beside ten others.
    Mixed,
}

const LOADS: [Load; 9] = [
    Load::One,
    Load::Page,
    Load::Missing,
    Load::Twice,
    Load::Same(40),
    Load::Same(100),
    Load::Same(300),
    Load::Again(12, 390),
    Load::Mixed,
];

/// What one run showed, to be added up.
#[derive(Default)]
struct Seen {
    runs: usize,
    lookups: usize,
    /// How long the slowest answer and the slowest circle took.
    answer_ms: i64,
    circle_ms: i64,
    /// The most that one that leads back was asked of one name, and a server
    /// behind the first that is well.
    circle_asked: usize,
    behind: usize,
    wrong: Vec<(&'static str, String)>,
}

impl Seen {
    fn wrong(&mut self, which: &'static str, what: String) {
        self.wrong.push((which, what));
    }

    fn and(mut self, other: Seen) -> Seen {
        self.runs += other.runs;
        self.lookups += other.lookups;
        self.answer_ms = self.answer_ms.max(other.answer_ms);
        self.circle_ms = self.circle_ms.max(other.circle_ms);
        self.circle_asked = self.circle_asked.max(other.circle_asked);
        self.behind = self.behind.max(other.behind);
        self.wrong.extend(other.wrong);
        self
    }

    fn end(self) {
        println!(
            "{} runs, {} lookups; an answer took at most {} ms, a circle {} ms and {} questions; \
             {} at most went behind the one that is well",
            self.runs, self.lookups, self.answer_ms, self.circle_ms, self.circle_asked, self.behind
        );
        let mut by: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
        for (which, what) in &self.wrong {
            by.entry(which).or_default().push(what);
        }
        for (which, all) in &by {
            println!("{which}: {} wrong", all.len());
            let step = all.len().div_ceil(12);
            for what in all.iter().step_by(step) {
                println!("    {what}");
            }
        }
        assert!(by.is_empty());
    }
}

fn one_run(kinds: &[Kind], h: History, load: Load, round: i64, seen: &mut Seen) {
    let servers: Vec<_> = PLACES.into_iter().zip(kinds.iter().copied()).collect();
    let mut w = World::new(&servers);
    w.round = round;
    for i in 0..h.answered {
        w.ask(&format!("w{i}"));
        w.wait(1_000);
    }
    w.wait(h.quiet);
    for i in 0..h.unanswered {
        w.ask(&format!("slow{i}"));
        w.wait(h.then);
    }
    w.asked.clear();
    let case = || format!("{kinds:?} {h:?} {load:?} round {round}");
    let mut asked: Vec<(usize, i64)> = Vec::new();
    let mut lookup = |w: &mut World, name: &str, then: i64| {
        let at = w.now;
        asked.push((w.ask(name), at));
        w.wait(then);
    };
    match load {
        Load::One => lookup(&mut w, "n", 0),
        Load::Page => (0..10).for_each(|i| lookup(&mut w, &format!("n{i}"), 20)),
        Load::Missing => (0..10).for_each(|i| lookup(&mut w, &format!("none{i}"), 20)),
        Load::Twice => (0..20).for_each(|i| lookup(&mut w, &format!("n{}", i / 2), 10)),
        Load::Same(n) => (0..n).for_each(|_| lookup(&mut w, "n", 0)),
        Load::Again(n, gap) => (0..n).for_each(|_| lookup(&mut w, "n", gap)),
        Load::Mixed => (0..40).for_each(|i| {
            lookup(&mut w, "n", 0);
            if i % 4 == 0 {
                lookup(&mut w, &format!("n{i}"), 1);
            }
        }),
    }
    // P5
    if w.s.pending() > MAX_PENDING {
        seen.wrong("P5", case());
    }
    w.wait(UDP_TIMEOUT_MS + 3_000);

    // P1 and P2: whoever knows it, and has half a second's start for each
    // before it.
    let of = |(i, k): (usize, &Kind)| Some(500 * i as i64 + takes(*k)?);
    let in_time = kinds.iter().enumerate().filter_map(of).min();
    let last = UDP_TIMEOUT_MS + 500 * (kinds.len() as i64 - 1);
    // ("No such name" waits for an earlier one that is slow or isn't known to be
    // silent, and for one that leads back until the question is back.)
    let slow_first = kinds.iter().any(|k| takes(*k).is_some_and(|ms| ms > 500));
    let (code, in_time) = match load {
        Load::Missing if h.answered == 0 || h.unanswered > 0 || slow_first => {
            (3, in_time.map(|_| last))
        }
        Load::Missing => (3, in_time.map(|ms| ms + round)),
        _ => (0, in_time),
    };
    let (mut lost, mut late) = (0, 0);
    for (n, at) in &asked {
        let took = w.when.get(n).map(|t| t - at);
        if let (Some(_), Some(took)) = (w.replies.get(n).filter(|c| **c == code), took) {
            seen.answer_ms = seen.answer_ms.max(took);
        }
        match in_time {
            Some(_) if w.replies.get(n) != Some(&code) => lost += 1,
            Some(ms) if took.is_none_or(|t| t > ms + 10) => late += 1,
            // Where nobody has it the client hears so.
            None if took.is_none_or(|t| t > last + 10) => late += 1,
            _ => {}
        }
    }
    if lost > 0 {
        seen.wrong("P1", format!("{lost} of {} lost: {}", asked.len(), case()));
    }
    if late > 0 {
        seen.wrong("P2", format!("{late} of {} late: {}", asked.len(), case()));
    }

    // P3
    if kinds.iter().any(|k| leads_back(*k)) {
        let end = asked.last().map_or(w.now, |(_, at)| *at);
        let mut after = w.now - end;
        while !(w.events.is_empty() && w.s.pending() == 0) && after < 60_000 {
            w.wait(1_000);
            after += 1_000;
        }
        if after > 40_000 {
            seen.wrong("P3", format!("{after} ms: {}", case()));
        }
        seen.circle_ms = seen.circle_ms.max(after);
        let circles = PLACES.iter().zip(kinds).filter(|(_, k)| leads_back(**k));
        for (a, _) in circles {
            let mut of: BTreeMap<&str, usize> = BTreeMap::new();
            for (_, name) in w.asked.iter().filter(|(s, _)| *s == addr(a)) {
                *of.entry(name).or_default() += 1;
            }
            let n = of.into_values().max().unwrap_or_default();
            seen.circle_asked = seen.circle_asked.max(n);
            if n > 50 {
                seen.wrong("P3", format!("{n} questions: {}", case()));
            }
        }
    }

    // P4: the first that is well, if it is quick, is the only one of those from
    // it on that is asked, but for the names of the time in which it is in
    // doubt, which ends with its first answer.
    let well = kinds
        .iter()
        .position(|k| takes(*k).is_some_and(|t| t < 500));
    if let Some(well) = well {
        let ms = takes(kinds[well]).unwrap_or_default();
        for a in &PLACES[well + 1..kinds.len()] {
            let names = w
                .asked
                .iter()
                .filter(|(s, n)| *s == addr(a) && n.starts_with('n'));
            let n = names.count();
            let allowed = match (h.unanswered, load) {
                (0, _) => 0,
                // (Those 20 ms or 1 ms apart that came before its answer.)
                (_, Load::Page | Load::Missing | Load::Twice) => (ms / 20 + 1).min(10) as usize,
                (_, Load::Mixed) => 11,
                // (For more than four seconds, in which a circle can ask for
                // the unanswered name once more: a second time of doubt.)
                (_, Load::Again(..)) if kinds.iter().any(|k| leads_back(*k)) => 2,
                _ => 1,
            };
            seen.behind = seen.behind.max(n);
            if n > allowed {
                seen.wrong("P4", format!("{n}, not {allowed}, at {a}: {}", case()));
            }
        }
        // One more name, and it is as if nothing had been.
        w.ask("then");
        w.wait(1_100);
        w.asked.clear();
        for i in 0..3 {
            w.ask(&format!("last{i}"));
            w.wait(700);
        }
        let last = |(s, n): &(_, String)| {
            n.starts_with("last") && PLACES[well + 1..].iter().any(|a| *s == addr(a))
        };
        if w.asked.iter().any(last) {
            seen.wrong("P4", format!("still behind it: {}", case()));
        }
    }
    seen.runs += 1;
    seen.lookups += asked.len();
}

/// Every list of two and of three. With `every`, only one in so many of all the
/// cases, in turn.
fn sweep(every: usize) {
    let mut lists: Vec<Vec<Kind>> = Vec::new();
    for a in KINDS {
        for b in KINDS {
            lists.push(vec![a, b]);
            lists.extend(KINDS.map(|c| vec![a, b, c]));
        }
    }
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let part = |mine: usize| {
        let (mut n, mut seen) = (0, Seen::default());
        for kinds in &lists {
            for h in histories() {
                for load in LOADS {
                    // One that leads back may take its time.
                    for round in [1, 60, 700] {
                        if round > 1 && !kinds.iter().any(|k| leads_back(*k)) {
                            continue;
                        }
                        n += 1;
                        if n % every == 0 && (n / every) % threads == mine {
                            one_run(kinds, h, load, round, &mut seen);
                        }
                    }
                }
            }
        }
        seen
    };
    let seen = std::thread::scope(|s| {
        let parts: Vec<_> = (0..threads)
            .map(|i| {
                let part = &part;
                s.spawn(move || part(i))
            })
            .collect();
        let parts = parts.into_iter().map(|p| p.join().unwrap());
        parts.fold(Seen::default(), Seen::and)
    });
    seen.end();
}

/// (A number that shares no factor with those of histories and loads, so each
/// comes with each.)
#[test]
fn a_part_of_the_sweep() {
    sweep(499);
}

#[test]
#[ignore = "minutes, if built with optimization"]
fn the_whole_sweep() {
    sweep(1);
}

/// Two that a check of this rule found once. They are in the sweep as well.
#[test]
fn many_of_one_name_and_slow_answers_after_a_quiet_minute() {
    let mut seen = Seen::default();
    let none = History {
        answered: 15,
        quiet: 0,
        unanswered: 0,
        then: 0,
    };
    for first in [Refuses, NoRoute, Silent, Fails] {
        for n in [33, 40, 100, 300] {
            for kinds in [vec![first, Knows], vec![Silent, first, Slow(100)]] {
                one_run(&kinds, none, Load::Same(n), 1, &mut seen);
            }
        }
        let quiet = History {
            quiet: 61_000,
            unanswered: 1,
            then: 5_000,
            ..none
        };
        for slow in [600, 700, 900, 1_500].map(Slow) {
            for kinds in [
                vec![first, slow],
                vec![slow, first],
                vec![Silent, first, slow],
                vec![first, slow, Silent],
            ] {
                one_run(&kinds, quiet, Load::Page, 1, &mut seen);
            }
        }
    }
    seen.end();
}
