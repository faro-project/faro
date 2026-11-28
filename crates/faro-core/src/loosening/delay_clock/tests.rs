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
    let mut c = DelayClock::new();
    c.observe(&heard_now(at("b1", HOUR, T0), T0));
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
    let start = |c: &mut DelayClock| {
        c.observe(&heard_now(at("b1", HOUR, T0), T0));
    };
    // The wall clock says less than the instance.
    let mut c = DelayClock::new();
    start(&mut c);
    let back = heard_now(at("b2", MIN, T0 + ms(HOUR)), T0 + ms(5 * HOUR));
    assert_eq!(credit(c.observe(&back)), HOUR);
    // The instance says less than the wall clock.
    let mut c = DelayClock::new();
    start(&mut c);
    let back = heard_now(at("b2", MIN, T0 + ms(5 * HOUR)), T0 + ms(HOUR));
    assert_eq!(credit(c.observe(&back)), HOUR - SLACK);
}

#[test]
fn the_member_setting_the_clock_forward_over_a_restart_gains_nothing() {
    let mut c = DelayClock::new();
    c.observe(&heard_now(at("b1", HOUR, T0), T0));
    // Off for ten minutes, the clock set three days ahead.
    let back = heard_now(at("b2", MIN, T0 + ms(3 * DAY)), T0 + ms(10 * MIN));
    assert_eq!(credit(c.observe(&back)), 10 * MIN - SLACK);
}

#[test]
fn the_instance_alone_cannot_shorten_the_delay() {
    let mut c = DelayClock::new();
    c.observe(&heard_now(at("b1", HOUR, T0), T0));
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
    let mut c = DelayClock::new();
    c.observe(&heard_now(at("b1", HOUR, T0), T0));
    let back = heard_now(at("b2", MIN, T0 + ms(3 * DAY)), T0 + ms(3 * DAY));
    assert_eq!(credit(c.observe(&back)), 3 * DAY - SLACK);
}

#[test]
fn boot_time_already_credited_counts_against_the_instance_gap() {
    let mut c = DelayClock::new();
    c.observe(&heard_now(at("b1", HOUR, T0), T0));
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
    let mut c = DelayClock::new();
    c.observe(&heard_now(at("b", 2 * HOUR, T0), T0));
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
    let mut c = DelayClock::new();
    c.observe(&heard_now(at("b", HOUR, T0), T0));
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

// MARK: Properties

#[derive(Debug, Clone, Copy)]
enum Glitch {
    None,
    NoBootId,
    Backwards(u64),
}

#[derive(Debug, Clone, Copy)]
enum NewId {
    Fresh,
    /// The new boot reads as the old one.
    Same,
    Unreadable,
}

/// A request to the instance: its round trip, and when within it the
/// instance made its answer (in thousandths).
#[derive(Debug, Clone, Copy)]
struct Ask {
    round_trip_ms: u64,
    made_at: u64,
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

    /// Reads the clocks, after a request to the instance if `ask`: real
    /// time passes for its round trip, and an honest instance answers with
    /// its time at some moment within it, cut to the second.
    fn observe(&mut self, ask: Option<Ask>, glitch: Glitch) -> Observation {
        let instance = ask.map(|a| {
            let sent_boot_ms = self.boot_ms();
            let made = self.t + ms(a.round_trip_ms * a.made_at / 1000);
            self.pass(a.round_trip_ms);
            let time = made.saturating_add(self.instance_off);
            InstanceTime {
                instance_ms: time.div_euclid(1000) * 1000,
                sent_boot_ms,
            }
        });
        let mut boot_id = self.boot_id.clone();
        match glitch {
            Glitch::None => {}
            Glitch::NoBootId => boot_id = None,
            // The boot clock goes back and counts on from there. (One low
            // reading followed by the right one would be the clock jumping
            // forward, which nobody can make it do.)
            Glitch::Backwards(by) => self.boot_start = self.t.min(self.boot_start + ms(by)),
        }
        Observation {
            boot_id,
            boot_ms: self.boot_ms(),
            wall_ms: self.t.saturating_add(self.wall_off),
            instance,
        }
    }
}

#[derive(Debug, Clone)]
enum Act {
    Pass(u64),
    Observe(Option<Ask>, Glitch),
    /// Asks for an unblock (the combined test only; elsewhere an observe).
    Unblock(Option<Ask>),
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
        3 => any_ask().prop_map(Act::Unblock),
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
    let mut clock = DelayClock::new();
    let mut total = 0u64;
    let mut kept = (DelayClock::new(), 0u64);
    let mut first: Option<i64> = None;
    for act in acts {
        match act {
            Act::Pass(d) => w.pass(d),
            Act::Observe(..) | Act::Unblock(..) => {
                let (ask, glitch) = match act {
                    Act::Observe(a, g) => (a, g),
                    Act::Unblock(a) => (a, Glitch::None),
                    _ => unreachable!(),
                };
                let o = w.observe(ask, glitch);
                let c = credit(clock.observe(&o));
                total = total.saturating_add(c);
                let since = w.t - *first.get_or_insert(w.t);
                prop_assert!(
                    i128::from(total) <= i128::from(since),
                    "credited {total} ms in {since} ms"
                );
            }
            Act::Save => kept = (saved(&clock), total),
            Act::Restart => (clock, total) = kept.clone(),
            Act::Reboot(off, id) => {
                w.reboot(off, id);
                (clock, total) = kept.clone();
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

/// A device with the delay clock and the pending state together, as the
/// service keeps them: every unblock asked for is tracked by the real time
/// it was asked at, and none may apply before its delay has really passed.
fn no_unblock_before_its_delay(
    mut w: World,
    delay_hours: u32,
    acts: Vec<Act>,
) -> Result<(), TestCaseError> {
    #[derive(Clone)]
    struct Device {
        clock: DelayClock,
        pending: PendingState,
        settings: Choices,
        /// Waiting change id to the real time it was asked for.
        asked: BTreeMap<String, i64>,
    }
    let schema = schema();
    let sites: Vec<String> = (0..acts.len()).map(site).collect();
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
    let mut new_id = move || {
        ids += 1;
        format!("id{ids}")
    };
    for act in acts {
        match act {
            Act::Pass(t) => w.pass(t),
            Act::Observe(ask, glitch) => {
                let now = d.clock.observe(&w.observe(ask, glitch));
                d.pending.apply_due_at(&mut d.settings, now, &mut new_id);
            }
            Act::Unblock(ask) => {
                let now = d.clock.observe(&w.observe(ask, Glitch::None));
                let mut draft = d.settings.clone();
                if let Some(set) = draft.sets.get_mut(SITE) {
                    set.remove(&site(n));
                }
                n += 1;
                let r = d.pending.submit_at(
                    &schema,
                    Basis::InForce,
                    &draft,
                    &mut d.settings,
                    now,
                    &mut new_id,
                );
                for item in r.waiting {
                    d.asked.insert(item.id, w.t);
                }
            }
            Act::Save => kept = d.clone(),
            Act::Restart => d = kept.clone(),
            Act::Reboot(off, id) => {
                w.reboot(off, id);
                d = kept.clone();
            }
            Act::SetWall(off) => w.set_wall(off),
            Act::InstanceJumps(off) => w.instance_jumps(off),
        }
        // Whatever no longer waits has applied (nothing here cancels).
        let waiting: Vec<&str> = d.pending.items.iter().map(|i| i.id.as_str()).collect();
        let applied: Vec<(String, i64)> = d
            .asked
            .iter()
            .filter(|(id, _)| !waiting.contains(&id.as_str()))
            .map(|(id, t)| (id.clone(), *t))
            .collect();
        for (id, asked_at) in applied {
            prop_assert!(
                w.t - asked_at >= delay_ms,
                "{id} applied after {} ms of a {delay_ms} ms delay",
                w.t - asked_at
            );
            d.asked.remove(&id);
        }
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

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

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
}

/// With every clock honest and the device online, a restart loses only the
/// instance's slack, and an unblock waits about its delay.
#[test]
fn honest_clocks_lose_little() {
    let mut w = World::new(true, true, 0, 0);
    let ask = Some(Ask {
        round_trip_ms: 200,
        made_at: 500,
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
