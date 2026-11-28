//! The credit rules one by one, then property tests over a simulated
//! device: real time, a boot clock, a wall clock and an instance, with
//! reboots, service restarts from what was saved, and either the wall clock
//! or the instance lying.

use super::*;
use crate::loosening::{Basis, Choices, Direction, PendingState, Rule, Schema};
use proptest::prelude::*;
use std::collections::BTreeMap;

const SEC: u64 = 1000;
const MIN: u64 = 60 * SEC;
const HOUR: u64 = 60 * MIN;
const DAY: u64 = 24 * HOUR;
const T0: i64 = 1_800_000_000_000;

fn ms(v: u64) -> i64 {
    i64::try_from(v).unwrap()
}

fn at(boot: &str, boot_ms: u64, wall_ms: i64) -> Observation {
    Observation {
        boot_id: Some(boot.into()),
        boot_ms,
        wall_ms,
        instance: None,
    }
}

/// `o` just after a response dated `instance_ms` to a request sent at boot
/// time `sent_boot_ms`.
fn heard(mut o: Observation, instance_ms: i64, sent_boot_ms: u64) -> Observation {
    o.instance = Some(InstanceTime {
        instance_ms,
        sent_boot_ms,
    });
    o
}

/// `o` just after an instant response dated `instance_ms`.
fn heard_now(o: Observation, instance_ms: i64) -> Observation {
    let sent = o.boot_ms;
    heard(o, instance_ms, sent)
}

fn credit(now: Now) -> u64 {
    match now {
        Now::Waited { credit_ms, .. } => credit_ms,
        Now::Wall(_) => panic!("a delay clock always gives a waited now"),
    }
}

fn saved(c: &DelayClock) -> DelayClock {
    serde_json::from_str(&serde_json::to_string(c).unwrap()).unwrap()
}

/// A clock that read the boot clock once just before `o`, then `o`: the
/// first observation sets no mark, so `o`'s instance time is the mark.
fn started(o: Observation) -> DelayClock {
    let mut c = DelayClock::new();
    c.observe(&Observation {
        instance: None,
        ..o.clone()
    });
    c.observe(&o);
    c
}

/// The resolution margin every instance gap loses.
const SLACK: u64 = INSTANCE_TIME_RESOLUTION_MS;

#[test]
fn the_first_observation_credits_nothing() {
    let mut c = DelayClock::new();
    assert_eq!(credit(c.observe(&at("b", 5 * HOUR, T0))), 0);
    assert!(!c.is_uncertain());
}

#[test]
fn within_a_boot_the_boot_clock_is_credited_whatever_the_wall_clock_does() {
    let mut c = DelayClock::new();
    c.observe(&at("b", HOUR, T0));
    // The clock set back a day, then forward two.
    assert_eq!(credit(c.observe(&at("b", HOUR + MIN, T0 - ms(DAY)))), MIN);
    assert_eq!(
        credit(c.observe(&at("b", HOUR + 2 * MIN, T0 + ms(2 * DAY)))),
        MIN
    );
    // Sleep counts: the boot clock kept going.
    assert_eq!(
        credit(c.observe(&at("b", 9 * HOUR, T0 + ms(2 * DAY)))),
        9 * HOUR - (HOUR + 2 * MIN)
    );
}

#[test]
fn a_service_restart_in_the_same_boot_loses_nothing() {
    let mut c = DelayClock::new();
    c.observe(&at("b", HOUR, T0));
    c.observe(&at("b", HOUR + MIN, T0 + ms(MIN)));
    let mut c = saved(&c);
    // Down for ten minutes, and the clock moved meanwhile.
    assert_eq!(
        credit(c.observe(&at("b", HOUR + 11 * MIN, T0 - ms(DAY)))),
        10 * MIN
    );
    assert!(!c.is_uncertain());
}

#[test]
fn a_new_boot_credits_nothing_until_the_instance_is_seen() {
    let mut c = started(heard_now(at("b1", HOUR, T0), T0));
    c.observe(&at("b1", 2 * HOUR, T0 + ms(HOUR)));
    // Off for three hours; up for a minute before reaching the instance.
    let now = c.observe(&at("b2", MIN, T0 + ms(5 * HOUR)));
    assert_eq!(
        now,
        Now::Waited {
            wall_ms: T0 + ms(5 * HOUR),
            credit_ms: 0,
            uncertain: true
        }
    );
    assert_eq!(credit(c.observe(&at("b2", 2 * MIN, T0 + ms(6 * HOUR)))), 0);
    // A service restart meanwhile keeps it waiting.
    let mut c = saved(&c);
    assert!(c.is_uncertain());
    assert_eq!(credit(c.observe(&at("b2", 3 * MIN, T0 + ms(7 * HOUR)))), 0);
    // Both clocks agree that 3 h 3 min passed since the last point
    // credited: the instance saw 4 h 3 min since it was last seen, an hour
    // of which was already credited on the boot clock.
    let back = heard_now(
        at("b2", 3 * MIN, T0 + ms(2 * HOUR + 3 * HOUR + 3 * MIN)),
        T0 + ms(4 * HOUR + 3 * MIN),
    );
    assert_eq!(credit(c.observe(&back)), 3 * HOUR + 3 * MIN - SLACK);
    assert!(!c.is_uncertain());
    // Then the new boot's clock as usual.
    assert_eq!(credit(c.observe(&at("b2", 4 * MIN, T0))), MIN);
}

#[test]
fn after_a_restart_the_smaller_gap_is_credited() {
    let start = || started(heard_now(at("b1", HOUR, T0), T0));
    // The wall clock says less than the instance.
    let mut c = start();
    let back = heard_now(at("b2", MIN, T0 + ms(HOUR)), T0 + ms(5 * HOUR));
    assert_eq!(credit(c.observe(&back)), HOUR);
    // The instance says less than the wall clock.
    let mut c = start();
    let back = heard_now(at("b2", MIN, T0 + ms(5 * HOUR)), T0 + ms(HOUR));
    assert_eq!(credit(c.observe(&back)), HOUR - SLACK);
}

#[test]
fn the_member_setting_the_clock_forward_over_a_restart_gains_nothing() {
    let mut c = started(heard_now(at("b1", HOUR, T0), T0));
    // Off for ten minutes, the clock set three days ahead.
    let back = heard_now(at("b2", MIN, T0 + ms(3 * DAY)), T0 + ms(10 * MIN));
    assert_eq!(credit(c.observe(&back)), 10 * MIN - SLACK);
}

#[test]
fn the_instance_alone_cannot_shorten_the_delay() {
    let mut c = started(heard_now(at("b1", HOUR, T0), T0));
    let back = heard_now(at("b2", MIN, T0 + ms(10 * MIN)), T0 + ms(3 * DAY));
    assert_eq!(credit(c.observe(&back)), 10 * MIN);
    // Nor within a boot: its time plays no part there.
    assert_eq!(
        credit(c.observe(&heard_now(at("b2", 2 * MIN, T0), i64::MAX))),
        MIN
    );
}

#[test]
fn the_wall_clock_and_the_instance_lying_together_is_the_known_limit() {
    let mut c = started(heard_now(at("b1", HOUR, T0), T0));
    let back = heard_now(at("b2", MIN, T0 + ms(3 * DAY)), T0 + ms(3 * DAY));
    assert_eq!(credit(c.observe(&back)), 3 * DAY - SLACK);
}

#[test]
fn boot_time_already_credited_counts_against_the_instance_gap() {
    let mut c = started(heard_now(at("b1", HOUR, T0), T0));
    // Two hours on the boot clock, then off; the instance says 2 h 30 min
    // in all, the wall clock (set ahead) much more.
    c.observe(&at("b1", 3 * HOUR, T0 + ms(2 * HOUR)));
    let back = heard_now(at("b2", MIN, T0 + ms(DAY)), T0 + ms(2 * HOUR + 30 * MIN));
    assert_eq!(credit(c.observe(&back)), 30 * MIN - SLACK);
}

#[test]
fn a_slow_response_credits_less() {
    let mut c = DelayClock::new();
    c.observe(&at("b1", HOUR, T0));
    // Sent at 1 h, answered at 1 h 2 min: the instance's time can have been
    // as late as its date plus the two minutes.
    c.observe(&heard(at("b1", HOUR + 2 * MIN, T0 + ms(2 * MIN)), T0, HOUR));
    let back = heard_now(at("b2", MIN, T0 + ms(5 * HOUR)), T0 + ms(5 * HOUR));
    assert_eq!(credit(c.observe(&back)), 5 * HOUR - 2 * MIN - SLACK);
}

#[test]
fn an_instance_time_from_a_request_sent_later_is_ignored() {
    let mut c = DelayClock::new();
    c.observe(&heard_now(at("b1", HOUR, T0), T0));
    c.observe(&at("b2", MIN, T0 + ms(HOUR)));
    // `sent_boot_ms` after the reading: nonsense, so still waiting.
    let odd = heard(at("b2", 2 * MIN, T0 + ms(HOUR)), T0 + ms(HOUR), 3 * MIN);
    assert_eq!(credit(c.observe(&odd)), 0);
    assert!(c.is_uncertain());
}

#[test]
fn a_boot_clock_that_went_backwards_counts_as_a_restart() {
    let mut c = started(heard_now(at("b", 2 * HOUR, T0), T0));
    assert_eq!(credit(c.observe(&at("b", HOUR, T0 + ms(MIN)))), 0);
    assert!(c.is_uncertain());
    // Even back above where it was, the same boot is no longer trusted.
    assert_eq!(credit(c.observe(&at("b", 3 * HOUR, T0 + ms(2 * MIN)))), 0);
    let back = heard_now(at("b", 3 * HOUR, T0 + ms(3 * MIN)), T0 + ms(3 * MIN));
    assert_eq!(credit(c.observe(&back)), 3 * MIN - SLACK);
    assert!(!c.is_uncertain());
}

#[test]
fn an_unreadable_boot_id_counts_as_a_restart() {
    let mut c = started(heard_now(at("b", HOUR, T0), T0));
    let mut o = at("b", HOUR + MIN, T0 + ms(MIN));
    o.boot_id = None;
    assert_eq!(credit(c.observe(&o)), 0);
    assert!(c.is_uncertain());
    // With the instance's time it credits, but stays uncertain: there is no
    // boot to continue.
    let mut o = heard_now(at("b", HOUR + 2 * MIN, T0 + ms(2 * MIN)), T0 + ms(2 * MIN));
    o.boot_id = None;
    assert_eq!(credit(c.observe(&o)), 2 * MIN - SLACK);
    assert!(c.is_uncertain());
    assert_eq!(credit(c.observe(&at("b", HOUR + 3 * MIN, T0))), 0);
}

#[test]
fn a_first_boot_never_in_touch_credits_nothing_across_a_restart() {
    let mut c = DelayClock::new();
    c.observe(&at("b1", HOUR, T0));
    c.observe(&at("b2", MIN, T0 + ms(HOUR)));
    // The instance's time is seen for the first time: there is nothing to
    // measure its gap from.
    let back = heard_now(at("b2", 2 * MIN, T0 + ms(2 * HOUR)), T0 + ms(2 * HOUR));
    assert_eq!(credit(c.observe(&back)), 0);
    assert!(!c.is_uncertain());
}

#[test]
fn credit_is_never_negative() {
    let mut c = DelayClock::new();
    c.observe(&heard_now(at("b1", HOUR, T0), T0));
    let back = heard_now(at("b2", MIN, i64::MIN), i64::MIN);
    assert_eq!(credit(c.observe(&back)), 0);
    let mut c = DelayClock::new();
    c.observe(&heard_now(at("b1", HOUR, i64::MIN), i64::MAX));
    let back = heard_now(at("b2", MIN, i64::MAX), i64::MAX);
    assert_eq!(credit(c.observe(&back)), 0);
}

#[test]
fn it_round_trips_and_refuses_a_newer_version() {
    let mut c = DelayClock::new();
    c.observe(&heard_now(at("b1", HOUR, T0), T0));
    c.observe(&at("b2", MIN, T0));
    assert_eq!(saved(&c), c);
    assert_eq!(
        serde_json::from_str::<DelayClock>(r#"{"version":1}"#).unwrap(),
        DelayClock::new()
    );
    let newer = serde_json::from_str::<DelayClock>(r#"{"version":2}"#);
    assert!(newer.unwrap_err().to_string().contains("newer"));
}

// MARK: The boot clock going back during a request (#334)

/// The seed of #334. The boot clock went back 2087 ms during the clock's
/// first request, which took 2702 ms, so the round trip read 615 ms. Had
/// that set the mark, the restart two days later would have credited 1 ms
/// more than really passed.
#[test]
fn a_boot_clock_going_back_during_the_first_request_credits_no_more_than_real_time() {
    // Booted at T0, sent at once and answered at once (dated T0), read
    // 2702 ms later with the boot clock 2087 ms back.
    let first = T0 + 2702;
    let mut c = DelayClock::new();
    assert_eq!(credit(c.observe(&heard(at("b1", 615, first), T0, 0))), 0);
    assert_eq!(c.mark, None);
    // Off for 49 h 40 min. Sent at boot, answered 14.2 s in, read at
    // 15.286 s, with the wall clock 1 ms ahead.
    let up = first + 178_804_098;
    let read = up + 15_286;
    let back = heard(at("b2", 15_286, read + 1), up + 14_200, 0);
    let got = credit(c.observe(&back));
    assert!(got <= u64::try_from(read - first).unwrap());
    assert_eq!(got, 0);
    // That request sets the first mark, and the clock carries on.
    assert!(c.mark.is_some());
    assert!(!c.is_uncertain());
    assert_eq!(credit(c.observe(&at("b2", 15_286 + MIN, read))), MIN);
}

/// Both seeds of #334 through the simulated device. (The regression file
/// replays them too, as long as the strategies stay as they are.)
#[test]
fn the_seeds_of_334_hold() {
    let ask = |round_trip_ms, made_at| {
        Some(Ask {
            round_trip_ms,
            made_at,
            meanwhile: None,
        })
    };
    let w = || World::new(false, true, 0, 0);
    credit_stays_within_real_time(
        w(),
        vec![
            Act::Reboot(0, NewId::Fresh),
            Act::Observe(ask(2702, 0), Glitch::Backwards(2087)),
            Act::Save,
            Act::Reboot(178_804_098, NewId::Fresh),
            Act::SetWall(1),
            Act::Observe(ask(15_286, 929), Glitch::None),
        ],
    )
    .unwrap();
    credit_stays_within_real_time(
        w(),
        vec![
            Act::Reboot(0, NewId::Unreadable),
            Act::Observe(ask(1079, 0), Glitch::Backwards(1049)),
            Act::Save,
            Act::SetWall(1),
            Act::Unblock(ask(2969, 984), Glitch::None),
        ],
    )
    .unwrap();
}

/// After the first observation, a boot clock that goes back during a
/// request credits that much less too, which makes up for the shorter round
/// trip it gives the mark.
#[test]
fn a_boot_clock_going_back_during_a_later_request_loses_what_it_shortens() {
    let mut c = DelayClock::new();
    c.observe(&at("b1", HOUR, T0));
    // Sent a minute later and answered at once, read 2702 ms after that
    // with the boot clock 2087 ms back: 615 ms on the boot clock.
    let sent = HOUR + MIN;
    let read = T0 + ms(MIN) + 2702;
    let mut total = credit(c.observe(&heard(at("b1", sent + 615, read), T0 + ms(MIN), sent)));
    assert_eq!(total, MIN + 615);
    // Off for a day, back with the wall clock 1 ms ahead.
    let back = read + ms(DAY);
    total += credit(c.observe(&heard_now(at("b2", MIN, back + 1), back)));
    let real = u64::try_from(back - T0).unwrap();
    assert!(total <= real, "credited {total} ms in {real} ms");
}

#[test]
fn a_boot_clock_below_where_it_was_when_the_request_was_sent_counts_as_a_restart() {
    let mut c = started(heard_now(at("b", HOUR, T0), T0));
    // Sent at 1 h 1 min, read at 1 h 0 min 30 s.
    let odd = heard(
        at("b", HOUR + 30 * SEC, T0 + ms(2 * MIN)),
        T0 + ms(MIN),
        HOUR + MIN,
    );
    assert_eq!(credit(c.observe(&odd)), 0);
    assert!(c.is_uncertain());
    // It may have gone back before an observation made meanwhile that
    // didn't see it, so the mark goes: the next instance time credits
    // nothing, and marks again.
    assert_eq!(c.mark, None);
    let next = heard_now(at("b", HOUR + 2 * MIN, T0 + ms(3 * MIN)), T0 + ms(3 * MIN));
    assert_eq!(credit(c.observe(&next)), 0);
    assert!(!c.is_uncertain());
    assert_eq!(
        credit(c.observe(&at("b", HOUR + 3 * MIN, T0 + ms(4 * MIN)))),
        MIN
    );
}

#[test]
fn a_boot_clock_seen_going_back_ignores_that_requests_time() {
    let mut c = started(heard_now(at("b", 2 * HOUR, T0), T0));
    // Below the last point, though not below where it was when the request
    // was sent. That point may have been read while the request was out,
    // so the round trip can't be trusted.
    let odd = heard(at("b", HOUR + MIN, T0 + ms(2 * MIN)), T0 + ms(MIN), HOUR);
    assert_eq!(credit(c.observe(&odd)), 0);
    assert!(c.is_uncertain());
    // The next instance time ends the wait as after any restart, from the
    // same mark.
    let next = heard_now(at("b", HOUR + 3 * MIN, T0 + ms(3 * MIN)), T0 + ms(3 * MIN));
    assert_eq!(credit(c.observe(&next)), 3 * MIN - SLACK);
    assert!(!c.is_uncertain());
}

/// A tick while a request is out doesn't see that the boot clock went
/// back, an unblock is asked for then, and the request's reading sees it.
/// The next restart must not make the lost time up to that unblock.
#[test]
fn an_unblock_asked_while_a_request_is_out_gets_none_of_the_time_lost_before_it() {
    let quick = Some(Ask {
        round_trip_ms: 100,
        made_at: 500,
        meanwhile: None,
    });
    let slow = Some(Ask {
        round_trip_ms: HOUR,
        made_at: 0,
        meanwhile: Some((500, Meanwhile::Unblock)),
    });
    let acts = vec![
        Act::Observe(quick, Glitch::None),
        Act::Observe(quick, Glitch::None),
        Act::Pass(3 * HOUR),
        // Sent 3 h after the last point. The boot clock goes back 2 h as
        // the answer is made, at once. Half an hour in, the unblock's
        // reading is still past the last point; an hour in, the answer's is
        // below where the request was sent.
        Act::Observe(slow, Glitch::Back(When::BeforeTheAnswer, 2 * HOUR)),
        Act::Save,
        Act::Reboot(5 * MIN, NewId::Fresh),
        Act::SetWall(ms(DAY)),
        Act::Observe(quick, Glitch::None),
    ];
    no_unblock_before_its_delay(World::new(false, true, 0, 0), 1, acts).unwrap();
}

/// A boot clock that goes back without the clock seeing it (it reads less
/// past the last point than really passed, as if it ran slow) loses that
/// credit, and the instance makes it up at the next restart. That is right
/// for an unblock asked before, which waited through it, and too much for
/// one asked after, unless the wall clock is honest and bounds it. Only a
/// boot clock that runs slow (or goes back unseen) together with a wall
/// clock that lies gets here; nothing the clock reads tells it apart from a
/// device that was off for longer.
#[test]
fn a_boot_clock_running_slow_unseen_with_the_wall_clock_lying_is_the_known_limit() {
    let mut c = started(heard_now(at("b1", HOUR, T0), T0));
    // Ten hours later the boot clock has gone only one hour on, and the
    // member has set the wall clock to match it. An unblock is asked for
    // at this point.
    assert_eq!(credit(c.observe(&at("b1", 2 * HOUR, T0 + ms(HOUR)))), HOUR);
    // Off for five minutes, back with the wall clock set ahead. The
    // instance's gap less the hour credited makes up the nine hours lost,
    // though the unblock waited five minutes.
    let back = heard_now(at("b2", MIN, T0 + ms(DAY)), T0 + ms(10 * HOUR + 5 * MIN));
    assert_eq!(credit(c.observe(&back)), 9 * HOUR + 5 * MIN - SLACK);
}

// MARK: Properties

#[derive(Debug, Clone, Copy)]
enum Glitch {
    None,
    NoBootId,
    /// Just before the reading (after the answer, in a request), the boot
    /// clock goes back this far, never below 0, whether or not the delay
    /// clock can see it.
    Backwards(u64),
    /// At this point the boot clock goes back this far, never below 0,
    /// whether or not the delay clock can see it. Where it can't (the
    /// reading stays above what it is compared with), this is a boot clock
    /// running slow.
    Back(When, u64),
    /// At this point the boot clock goes back so far that the reading ends
    /// at least this far below what the delay clock compares it with:
    /// within a request, the boot clock when it was sent; before one, or
    /// without one, the last point credited in this boot (nothing without
    /// one).
    Seen(When, u64),
}

/// Where in a request the boot clock goes back. Without a request, each
/// is just before the reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum When {
    BeforeSending,
    BeforeTheAnswer,
    AfterTheAnswer,
}

#[derive(Debug, Clone, Copy)]
enum NewId {
    Fresh,
    /// The new boot reads as the old one.
    Same,
    Unreadable,
}

/// Another observation while a request is out, as in the service: the
/// minute tick, or an unblock (a list fetched meanwhile, without a date).
/// The credit tests take both as observations.
#[derive(Debug, Clone, Copy)]
enum Meanwhile {
    Tick,
    Unblock,
}

/// A request to the instance: its round trip, when within it the instance
/// made its answer, and when another observation happens meanwhile (both
/// in thousandths).
#[derive(Debug, Clone, Copy)]
struct Ask {
    round_trip_ms: u64,
    made_at: u64,
    meanwhile: Option<(u64, Meanwhile)>,
}

/// The simulated device. `t` is real time.
#[derive(Debug, Clone)]
struct World {
    t: i64,
    boot_start: i64,
    boot_id: Option<String>,
    boots: u32,
    wall_off: i64,
    instance_off: i64,
    honest_wall: bool,
    honest_instance: bool,
}

/// What another observation while a request is out does.
type Meantime<'a> = dyn FnMut(&mut World, Meanwhile) -> Result<(), TestCaseError> + 'a;

impl World {
    fn new(honest_wall: bool, honest_instance: bool, wall_off: i64, instance_off: i64) -> World {
        World {
            t: T0,
            boot_start: T0 - ms(HOUR),
            boot_id: Some("boot-0".into()),
            boots: 0,
            wall_off,
            instance_off,
            honest_wall,
            honest_instance,
        }
    }

    fn pass(&mut self, d: u64) {
        self.t += ms(d);
    }

    fn reboot(&mut self, off: u64, id: NewId) {
        self.pass(off);
        self.boot_start = self.t;
        self.boots += 1;
        self.boot_id = match id {
            NewId::Fresh => Some(format!("boot-{}", self.boots)),
            NewId::Same => self.boot_id.clone(),
            NewId::Unreadable => None,
        };
    }

    fn set_wall(&mut self, off: i64) {
        if !self.honest_wall {
            self.wall_off = off;
        }
    }

    fn instance_jumps(&mut self, off: i64) {
        if !self.honest_instance {
            self.instance_off = off;
        }
    }

    fn boot_ms(&self) -> u64 {
        u64::try_from(self.t - self.boot_start).unwrap()
    }

    /// The boot clock goes back as `glitch` says, and counts on from there.
    /// (One low reading followed by the right one would be the clock
    /// jumping forward, which nobody can make it do.) `floor` is what the
    /// delay clock will compare the reading with, `still` ms from now.
    fn go_back(&mut self, glitch: Glitch, floor: Option<u64>, still: u64) {
        let reading = self.boot_ms();
        let to = match glitch {
            Glitch::Backwards(by) | Glitch::Back(_, by) => reading.saturating_sub(by),
            Glitch::Seen(_, by) => {
                let Some(limit) = floor.and_then(|f| f.checked_sub(still)).filter(|l| *l > 0)
                else {
                    return;
                };
                reading.min(limit.saturating_sub(by))
            }
            Glitch::None | Glitch::NoBootId => return,
        };
        self.boot_start = self.t - ms(to);
    }

    /// Reads the clocks, after a request to the instance if `ask`: real
    /// time passes for its round trip, and an honest instance answers with
    /// its time at some moment within it, cut to the second.
    fn observe(&mut self, ask: Option<Ask>, glitch: Glitch) -> Observation {
        self.observe_with(ask, glitch, None, &mut |_, _| Ok(()))
            .unwrap()
    }

    /// [`observe`](Self::observe), where `floor` is the last point the
    /// delay clock credited in this boot, and `meanwhile` makes the other
    /// observation while the request is out.
    fn observe_with(
        &mut self,
        ask: Option<Ask>,
        glitch: Glitch,
        floor: Option<u64>,
        meanwhile: &mut Meantime<'_>,
    ) -> Result<Observation, TestCaseError> {
        let at =
            |when: When| matches!(glitch, Glitch::Back(w, _) | Glitch::Seen(w, _) if w == when);
        let instance = match ask {
            None => {
                if matches!(glitch, Glitch::Back(..) | Glitch::Seen(..)) {
                    self.go_back(glitch, floor, 0);
                }
                None
            }
            Some(a) => {
                if at(When::BeforeSending) {
                    self.go_back(glitch, floor, a.round_trip_ms);
                }
                let sent_boot_ms = self.boot_ms();
                let answer = a.round_trip_ms * a.made_at / 1000;
                let mut events = vec![(answer, None)];
                if let Some((m, what)) = a.meanwhile {
                    events.push((a.round_trip_ms * m / 1000, Some(what)));
                }
                events.sort_by_key(|(offset, what)| (*offset, what.is_none()));
                let (mut done, mut made) = (0, self.t);
                for (offset, what) in events {
                    self.pass(offset - done);
                    done = offset;
                    match what {
                        Some(what) => meanwhile(self, what)?,
                        None => {
                            if at(When::BeforeTheAnswer) {
                                self.go_back(glitch, Some(sent_boot_ms), a.round_trip_ms - answer);
                            }
                            made = self.t;
                        }
                    }
                }
                self.pass(a.round_trip_ms - done);
                if at(When::AfterTheAnswer) {
                    self.go_back(glitch, Some(sent_boot_ms), 0);
                }
                let time = made.saturating_add(self.instance_off);
                Some(InstanceTime {
                    instance_ms: time.div_euclid(1000) * 1000,
                    sent_boot_ms,
                })
            }
        };
        let mut boot_id = self.boot_id.clone();
        match glitch {
            Glitch::NoBootId => boot_id = None,
            Glitch::Backwards(_) => self.go_back(glitch, None, 0),
            Glitch::None | Glitch::Back(..) | Glitch::Seen(..) => {}
        }
        Ok(Observation {
            boot_id,
            boot_ms: self.boot_ms(),
            wall_ms: self.t.saturating_add(self.wall_off),
            instance,
        })
    }
}

/// The last point `clock` credited, when it is in the world's boot: what
/// the next reading is compared with.
fn floor(clock: &DelayClock, w: &World) -> Option<u64> {
    clock
        .last
        .as_ref()
        .filter(|p| p.boot_id.is_some() && p.boot_id == w.boot_id)
        .map(|p| p.boot_ms)
}

#[derive(Debug, Clone)]
enum Act {
    Pass(u64),
    Observe(Option<Ask>, Glitch),
    /// Asks for an unblock (the combined test only; elsewhere an observe).
    Unblock(Option<Ask>, Glitch),
    Save,
    /// The service restarts in the same boot, from what was saved.
    Restart,
    /// The device restarts after being off, from what was saved.
    Reboot(u64, NewId),
    /// The member sets the wall clock (when it lies).
    SetWall(i64),
    /// The instance's clock jumps (when it lies).
    InstanceJumps(i64),
}

fn any_offset() -> impl Strategy<Value = i64> {
    prop_oneof![
        8 => -ms(400 * DAY)..ms(400 * DAY),
        1 => Just(i64::MIN / 2),
        1 => Just(i64::MAX / 2),
    ]
}

fn any_ask() -> impl Strategy<Value = Option<Ask>> {
    prop_oneof![
        1 => Just(None),
        1 => (0u64..=30 * SEC, 0u64..=1000).prop_map(|(round_trip_ms, made_at)| Some(Ask {
            round_trip_ms,
            made_at,
            meanwhile: None,
        })),
    ]
}

fn any_glitch() -> impl Strategy<Value = Glitch> {
    prop_oneof![
        8 => Just(Glitch::None),
        1 => Just(Glitch::NoBootId),
        1 => (1u64..=DAY).prop_map(Glitch::Backwards),
    ]
}

fn any_act() -> impl Strategy<Value = Act> {
    prop_oneof![
        4 => prop_oneof![0u64..=10 * MIN, 0u64..=3 * DAY].prop_map(Act::Pass),
        5 => (any_ask(), any_glitch()).prop_map(|(a, g)| Act::Observe(a, g)),
        3 => any_ask().prop_map(|a| Act::Unblock(a, Glitch::None)),
        2 => Just(Act::Save),
        1 => Just(Act::Restart),
        2 => (
            0u64..=3 * DAY,
            prop_oneof![
                3 => Just(NewId::Fresh),
                1 => Just(NewId::Same),
                1 => Just(NewId::Unreadable),
            ]
        )
            .prop_map(|(off, id)| Act::Reboot(off, id)),
        2 => any_offset().prop_map(Act::SetWall),
        2 => any_offset().prop_map(Act::InstanceJumps),
    ]
}

/// A request that may have another observation while it is out.
fn any_overlapping_ask() -> impl Strategy<Value = Option<Ask>> {
    let meanwhile = prop_oneof![Just(Meanwhile::Tick), Just(Meanwhile::Unblock)];
    prop_oneof![
        1 => Just(None),
        2 => (
            0u64..=30 * SEC,
            0u64..=1000,
            proptest::option::of((0u64..=1000, meanwhile)),
        )
            .prop_map(|(round_trip_ms, made_at, meanwhile)| Some(Ask {
                round_trip_ms,
                made_at,
                meanwhile,
            })),
    ]
}

/// Which backward boot clocks a test runs into.
#[derive(Debug, Clone, Copy)]
enum Glitches {
    /// Anywhere in a request, by any amount, seen by the delay clock or
    /// not.
    Any,
    /// Anywhere in a request, by any amount, always seen.
    Seen,
}

fn any_glitch_anywhere(which: Glitches) -> BoxedStrategy<Glitch> {
    let when = || {
        prop_oneof![
            Just(When::BeforeSending),
            Just(When::BeforeTheAnswer),
            Just(When::AfterTheAnswer),
        ]
    };
    // Round trips are up to 30 s, so small amounts matter as much as large.
    let by = || prop_oneof![1u64..=30 * SEC, 1u64..=DAY];
    match which {
        Glitches::Any => prop_oneof![
            6 => Just(Glitch::None),
            1 => Just(Glitch::NoBootId),
            2 => (when(), by()).prop_map(|(w, by)| Glitch::Back(w, by)),
            2 => (when(), by()).prop_map(|(w, by)| Glitch::Seen(w, by)),
        ]
        .boxed(),
        Glitches::Seen => prop_oneof![
            6 => Just(Glitch::None),
            1 => Just(Glitch::NoBootId),
            3 => (when(), by()).prop_map(|(w, by)| Glitch::Seen(w, by)),
        ]
        .boxed(),
    }
}

/// [`any_act`], with the boot clock going back at any point of a request
/// (unblocks too), and requests overlapping other observations if
/// `overlap`.
fn any_act_anywhere(which: Glitches, overlap: bool) -> impl Strategy<Value = Act> {
    let ask = move || {
        if overlap {
            any_overlapping_ask().boxed()
        } else {
            any_ask().boxed()
        }
    };
    prop_oneof![
        4 => prop_oneof![0u64..=10 * MIN, 0u64..=3 * DAY].prop_map(Act::Pass),
        5 => (ask(), any_glitch_anywhere(which)).prop_map(|(a, g)| Act::Observe(a, g)),
        3 => (ask(), any_glitch_anywhere(which)).prop_map(|(a, g)| Act::Unblock(a, g)),
        2 => Just(Act::Save),
        1 => Just(Act::Restart),
        2 => (
            0u64..=3 * DAY,
            prop_oneof![
                3 => Just(NewId::Fresh),
                1 => Just(NewId::Same),
                1 => Just(NewId::Unreadable),
            ]
        )
            .prop_map(|(off, id)| Act::Reboot(off, id)),
        2 => any_offset().prop_map(Act::SetWall),
        2 => any_offset().prop_map(Act::InstanceJumps),
    ]
}

/// Runs `acts` and checks that the credit kept (what a saved state holds)
/// never exceeds the real time since the first observation.
fn credit_stays_within_real_time(mut w: World, acts: Vec<Act>) -> Result<(), TestCaseError> {
    struct Run {
        clock: DelayClock,
        total: u64,
        first: Option<i64>,
    }
    impl Run {
        fn observe(&mut self, w: &World, o: &Observation) -> Result<(), TestCaseError> {
            self.total = self.total.saturating_add(credit(self.clock.observe(o)));
            let since = w.t - *self.first.get_or_insert(w.t);
            prop_assert!(
                i128::from(self.total) <= i128::from(since),
                "credited {} ms in {since} ms",
                self.total
            );
            Ok(())
        }
    }
    let mut r = Run {
        clock: DelayClock::new(),
        total: 0,
        first: None,
    };
    let mut kept = (DelayClock::new(), 0u64);
    for act in acts {
        match act {
            Act::Pass(d) => w.pass(d),
            Act::Observe(ask, glitch) | Act::Unblock(ask, glitch) => {
                let floor = floor(&r.clock, &w);
                let o = w.observe_with(ask, glitch, floor, &mut |w, _| {
                    let o = w.observe(None, Glitch::None);
                    r.observe(w, &o)
                })?;
                r.observe(&w, &o)?;
            }
            Act::Save => kept = (saved(&r.clock), r.total),
            Act::Restart => (r.clock, r.total) = kept.clone(),
            Act::Reboot(off, id) => {
                w.reboot(off, id);
                (r.clock, r.total) = kept.clone();
            }
            Act::SetWall(off) => w.set_wall(off),
            Act::InstanceJumps(off) => w.instance_jumps(off),
        }
    }
    Ok(())
}

const SITE: &str = "block.site";

fn schema() -> Schema {
    Schema::new(
        "block.delay_hours",
        vec![Rule::names(SITE, Direction::Tighten)],
    )
}

/// The site the `n`th unblock asks for.
fn site(n: usize) -> String {
    format!("s{n}.example")
}

/// The delay clock and the pending state together, as the service keeps
/// them.
#[derive(Clone)]
struct Device {
    clock: DelayClock,
    pending: PendingState,
    settings: Choices,
    /// Waiting change id to the real time it was asked for.
    asked: BTreeMap<String, i64>,
}

impl Device {
    fn tick(&mut self, o: &Observation, ids: &mut u64) {
        let now = self.clock.observe(o);
        self.pending
            .apply_due_at(&mut self.settings, now, &mut || next_id(ids));
    }

    /// Asks for an unblock of the `n`th site at real time `t`.
    fn unblock(&mut self, o: &Observation, t: i64, n: &mut usize, ids: &mut u64) {
        let now = self.clock.observe(o);
        let mut draft = self.settings.clone();
        if let Some(set) = draft.sets.get_mut(SITE) {
            set.remove(&site(*n));
        }
        *n += 1;
        let r = self.pending.submit_at(
            &schema(),
            Basis::InForce,
            &draft,
            &mut self.settings,
            now,
            &mut || next_id(ids),
        );
        for item in r.waiting {
            self.asked.insert(item.id, t);
        }
    }

    /// Whatever no longer waits has applied (nothing here cancels): each
    /// must have waited its delay of real time by `t`.
    fn check(&mut self, t: i64, delay_ms: i64) -> Result<(), TestCaseError> {
        let waiting: Vec<&str> = self.pending.items.iter().map(|i| i.id.as_str()).collect();
        let applied: Vec<(String, i64)> = self
            .asked
            .iter()
            .filter(|(id, _)| !waiting.contains(&id.as_str()))
            .map(|(id, t)| (id.clone(), *t))
            .collect();
        for (id, asked_at) in applied {
            prop_assert!(
                t - asked_at >= delay_ms,
                "{id} applied after {} ms of a {delay_ms} ms delay",
                t - asked_at
            );
            self.asked.remove(&id);
        }
        Ok(())
    }
}

fn next_id(ids: &mut u64) -> String {
    *ids += 1;
    format!("id{ids}")
}

/// Where only the instance is honest, the boot clock goes back only where
/// the delay clock sees it, and the step that saw it is saved (the service
/// saves after every step); and a reboot never repeats the boot id. A boot
/// clock that goes back unseen, one whose sighting a restart loses, and a
/// new boot read as the old one (its clock above where the old one stopped,
/// by less than really passed) are no different from a boot clock that runs
/// slow. With the wall clock lying, that is the known limit for an unblock
/// asked after it:
/// `a_boot_clock_running_slow_unseen_with_the_wall_clock_lying_is_the_known_limit`.
fn seen(glitch: Glitch) -> Glitch {
    match glitch {
        Glitch::Backwards(by) => Glitch::Seen(When::AfterTheAnswer, by),
        Glitch::Back(when, by) => Glitch::Seen(when, by),
        g => g,
    }
}

/// A device with the delay clock and the pending state together, as the
/// service keeps them: every unblock asked for is tracked by the real time
/// it was asked at, and none may apply before its delay has really passed.
/// Where the wall clock lies, the boot clock goes back only as [`seen`]
/// says.
fn no_unblock_before_its_delay(
    mut w: World,
    delay_hours: u32,
    acts: Vec<Act>,
) -> Result<(), TestCaseError> {
    // An act asks for at most two unblocks (one while a request is out).
    let sites: Vec<String> = (0..2 * acts.len()).map(site).collect();
    let mut d = Device {
        clock: DelayClock::new(),
        pending: PendingState::new(),
        settings: Choices::new(delay_hours).with_set(SITE, sites.iter().cloned()),
        asked: BTreeMap::new(),
    };
    let mut kept = d.clone();
    let delay_ms = i64::from(delay_hours) * ms(HOUR);
    let mut n = 0;
    let mut ids = 0u64;
    for act in acts {
        match act {
            Act::Pass(t) => w.pass(t),
            Act::Observe(ask, glitch) | Act::Unblock(ask, glitch) => {
                let glitch = if w.honest_wall { glitch } else { seen(glitch) };
                let floor = floor(&d.clock, &w);
                let o = w.observe_with(ask, glitch, floor, &mut |w, what| {
                    let o = w.observe(None, Glitch::None);
                    match what {
                        Meanwhile::Tick => d.tick(&o, &mut ids),
                        Meanwhile::Unblock => d.unblock(&o, w.t, &mut n, &mut ids),
                    }
                    d.check(w.t, delay_ms)
                })?;
                match act {
                    Act::Unblock(..) => d.unblock(&o, w.t, &mut n, &mut ids),
                    _ => d.tick(&o, &mut ids),
                }
                if matches!(glitch, Glitch::Seen(..)) && !w.honest_wall {
                    kept = d.clone();
                }
            }
            Act::Save => kept = d.clone(),
            Act::Restart => d = kept.clone(),
            Act::Reboot(off, id) => {
                let id = match id {
                    NewId::Same if !w.honest_wall => NewId::Fresh,
                    id => id,
                };
                w.reboot(off, id);
                d = kept.clone();
            }
            Act::SetWall(off) => w.set_wall(off),
            Act::InstanceJumps(off) => w.instance_jumps(off),
        }
        d.check(w.t, delay_ms)?;
    }
    Ok(())
}

fn any_world(honest_wall: bool) -> impl Strategy<Value = World> {
    (any_offset(), any_offset()).prop_map(move |(wall, instance)| {
        // An honest clock may still be off by a constant: it only has to
        // keep time.
        World::new(
            honest_wall,
            !honest_wall,
            wall.clamp(-ms(DAY), ms(DAY)),
            instance.clamp(-ms(DAY), ms(DAY)),
        )
    })
}

/// A world where the wall clock or the instance lies, and acts for it
/// with the boot clock going back anywhere in a request: seen by the delay
/// clock or not when the wall clock is honest, or when `unseen`; otherwise
/// only where it can be seen. (A boot clock that runs slow unseen while the
/// wall clock lies is the known limit for an unblock asked after it:
/// `a_boot_clock_running_slow_unseen_with_the_wall_clock_lying_is_the_known_limit`.)
fn any_world_and_acts(overlap: bool, unseen: bool) -> impl Strategy<Value = (World, Vec<Act>)> {
    any::<bool>().prop_flat_map(move |honest_wall| {
        let which = if honest_wall || unseen {
            Glitches::Any
        } else {
            Glitches::Seen
        };
        (
            any_world(honest_wall),
            proptest::collection::vec(any_act_anywhere(which, overlap), 1..60),
        )
    })
}

/// 512 cases each, or `PROPTEST_CASES` for a longer search.
fn config() -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|c| c.parse().ok())
        .unwrap_or(512);
    ProptestConfig::with_cases(cases)
}

proptest! {
    #![proptest_config(config())]

    /// With an honest wall clock, whatever the instance says: the credit
    /// never exceeds the real time that passed, through reboots, service
    /// restarts from the last save, repeated or unreadable boot ids and
    /// boot clocks read backwards.
    #[test]
    fn credit_never_exceeds_real_time_when_the_wall_clock_is_honest(
        w in any_world(true),
        acts in proptest::collection::vec(any_act(), 1..60),
    ) {
        credit_stays_within_real_time(w, acts)?;
    }

    /// The same with an honest instance, whatever the wall clock says.
    #[test]
    fn credit_never_exceeds_real_time_when_the_instance_is_honest(
        w in any_world(false),
        acts in proptest::collection::vec(any_act(), 1..60),
    ) {
        credit_stays_within_real_time(w, acts)?;
    }

    /// Through the pending state as the service would drive it: no unblock
    /// applies before its delay of real time has passed since it was asked
    /// for, whichever one of the wall clock and the instance lies.
    #[test]
    fn no_unblock_applies_before_its_delay_has_really_passed(
        honest_wall in any::<bool>(),
        delay_hours in 1u32..=3,
        w_wall in any_world(true),
        w_instance in any_world(false),
        acts in proptest::collection::vec(any_act(), 1..60),
    ) {
        let w = if honest_wall { w_wall } else { w_instance };
        no_unblock_before_its_delay(w, delay_hours, acts)?;
    }

    /// Whichever one of the wall clock and the instance lies, with the boot
    /// clock going back before a request is sent, before the answer is
    /// made or after it, by any amount, seen or not: the credit never
    /// exceeds the real time that passed.
    #[test]
    fn credit_never_exceeds_real_time_wherever_the_boot_clock_goes_back(
        (w, acts) in any_world_and_acts(false, true),
    ) {
        credit_stays_within_real_time(w, acts)?;
    }

    /// The same with requests overlapping other observations, as the
    /// service's heartbeat overlaps its tick.
    #[test]
    fn credit_never_exceeds_real_time_with_requests_overlapping(
        (w, acts) in any_world_and_acts(true, false),
    ) {
        credit_stays_within_real_time(w, acts)?;
    }

    /// Through the pending state, with the boot clock going back anywhere
    /// in a request, unblocks asked for during and just after one, and
    /// requests overlapping other observations: no unblock applies before
    /// its delay has really passed.
    #[test]
    fn no_unblock_applies_early_wherever_the_boot_clock_goes_back(
        delay_hours in 1u32..=3,
        (w, acts) in any_world_and_acts(true, false),
    ) {
        no_unblock_before_its_delay(w, delay_hours, acts)?;
    }
}

/// With every clock honest and the device online, a restart loses only the
/// instance's slack, and an unblock waits about its delay.
#[test]
fn honest_clocks_lose_little() {
    let mut w = World::new(true, true, 0, 0);
    let ask = Some(Ask {
        round_trip_ms: 200,
        made_at: 500,
        meanwhile: None,
    });
    let mut clock = DelayClock::new();
    let mut total = credit(clock.observe(&w.observe(ask, Glitch::None)));
    let start = w.t;
    for _ in 0..3 {
        for _ in 0..10 {
            w.pass(MIN);
            total += credit(clock.observe(&w.observe(ask, Glitch::None)));
        }
        clock = saved(&clock);
        w.reboot(HOUR, NewId::Fresh);
        w.pass(MIN);
        total += credit(clock.observe(&w.observe(None, Glitch::None)));
        total += credit(clock.observe(&w.observe(ask, Glitch::None)));
    }
    let real = u64::try_from(w.t - start).unwrap();
    assert!(total <= real);
    // Each restart loses less than a round trip and two of the date's
    // seconds (the latest the earlier date can have been, and the earliest
    // the later one).
    assert!(
        real - total < 3 * (200 + 2 * SLACK),
        "lost {} ms",
        real - total
    );
}
