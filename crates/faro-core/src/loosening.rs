//! The unblock delay: tightenings apply at once, loosenings wait
//! (BLOCKING.md §4 principles 3 and 4, §5, §7; IOS.md §9).
//!
//! Shared by every platform that blocks. It does no I/O: every function
//! takes the time and makes new ids through a closure, and the caller keeps
//! the [`Choices`] in force and the [`PendingState`] (both serde types),
//! saving them together after each call.
//!
//! The pieces:
//!
//! * A [`Schema`] says how each setting is compared and announced: a list
//!   of [`Rule`]s, one per key, each with the direction an addition goes,
//!   plus the key the delay is announced under. The keys are plain strings,
//!   so the desktop's `block.*` keys and the iPhone's `ios.*` keys use the
//!   same code.
//! * [`Choices`] are the settings themselves: sets of names, on/off
//!   switches, limits and the delay.
//! * [`Diff::between`] turns two `Choices` into the `(key, old, new)`
//!   changes allies see, split into what blocks more and what blocks less.
//! * [`PendingState`] is the state machine: [`submit`](PendingState::submit)
//!   applies tightenings and makes loosenings wait,
//!   [`apply_due`](PendingState::apply_due) applies what is due, and
//!   [`cancel`](PendingState::cancel) cancels what isn't. Each step leaves
//!   [`EventRequest`]s, the `settings_change` events to sign and send, in
//!   an outbox that several processes can share
//!   ([`claim_events`](PendingState::claim_events)).
//! * A [`DelayClock`] ([`delay_clock`]) measures the delay on a clock the
//!   member can't set, for computers and Android.
//!
//! # Two clocks
//!
//! Each step runs at a [`Now`], which says which clock decides what is due:
//!
//! * **The wall clock** ([`Now::Wall`]; `submit`, `apply_due` and `cancel`
//!   take it as `now_ms`): a loosening applies at its `takes_effect_at`.
//!   The iPhone keeps this until Phase C (IOS.md §9).
//! * **Time waited** ([`Now::Waited`], from [`DelayClock::observe`];
//!   [`submit_at`](PendingState::submit_at),
//!   [`apply_due_at`](PendingState::apply_due_at),
//!   [`cancel_at`](PendingState::cancel_at)): each waiting change keeps
//!   `waited_ms`, each step adds the time credited since the last, and a
//!   change applies when `waited_ms` reaches its delay (BLOCKING.md §7
//!   "Clock"). The wall clock only dates the events. The request event's
//!   `takes_effect_at` is the estimate when it was asked for, and the
//!   applied event carries the time it really applied. How the service
//!   observes, saves and feeds in the instance's time is in [`delay_clock`].
//!
//! A change keeps the clock it was asked for under.
//!
//! What it guarantees:
//!
//! * On the wall clock, a loosening never applies before its
//!   `takes_effect_at` by the device clock. Setting the clock back keeps it
//!   waiting. On the waited clock, it never applies before its delay has
//!   really passed, unless the wall clock and the instance's time both lie
//!   in the same direction.
//! * The delay is the one in force *before* the change, so shortening the
//!   delay is itself a loosening that waits out the old delay.
//! * A delay of 0 applies at once and is still announced.
//! * Every loosening is announced when it is asked for and again when it
//!   applies or is cancelled. A cancel at or after `takes_effect_at` is too
//!   late: what is due is applied first, on every call that changes the
//!   settings.

use faro_proto::body::{EventBody, SettingChange};
use faro_proto::Urgency;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub mod delay_clock;

pub use delay_clock::{DelayClock, InstanceTime, Observation};

/// The most entries a `settings_change` carries (`faro-mobile`'s
/// `MAX_SETTING_CHANGES` is defined from it). Longer lists are split over
/// several events.
pub const MAX_CHANGES_PER_EVENT: usize = 32;

/// The longest delay, in hours (BLOCKING.md §5, IOS.md §9). Longer values
/// are held to it.
pub const MAX_DELAY_HOURS: u32 = 72;

/// How long a claim on an event holds before another process may take it.
pub const CLAIM_LEASE_MS: i64 = 2 * 60 * 1000;

/// Which way a change goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Blocks more: applies at once.
    Tighten,
    /// Blocks less: waits for the delay.
    Loosen,
}

impl Direction {
    fn reverse(self) -> Direction {
        match self {
            Direction::Tighten => Direction::Loosen,
            Direction::Loosen => Direction::Tighten,
        }
    }
}

/// How one setting is compared and announced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// The key it is announced under, and where it is kept in
    /// [`Choices`]. For [`RuleKind::Flags`] it is the prefix of each
    /// name's key.
    pub key: String,
    pub kind: RuleKind,
}

/// The shapes a setting can have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleKind {
    /// A set of names, one change per name under the one key: `new` is the
    /// name when it was added, `old` when it was removed (`block.site`,
    /// `block.allowed`, `ios.site`).
    Names { added: Direction },
    /// A set of names, one key per name (`<key><name>`), with the value
    /// `present` when the name is in the set and `absent` when it isn't
    /// (`block.category.<name>`, `ios.category.<name>`: `blocked` or
    /// `allowed`).
    Flags {
        added: Direction,
        present: String,
        absent: String,
    },
    /// A set of opaque names announced only as a count, one change for
    /// what was added and one for what was removed (`ios.apps`). Which
    /// names is never announced.
    Count { added: Direction },
    /// On or off, `on` blocking more (`ios.explicit_media`).
    Toggle,
    /// A limit where a lower number blocks more and no limit (`off`) blocks
    /// least (`ios.app_rating`).
    Limit,
}

impl Rule {
    pub fn names(key: impl Into<String>, added: Direction) -> Rule {
        Rule {
            key: key.into(),
            kind: RuleKind::Names { added },
        }
    }

    pub fn flags(
        prefix: impl Into<String>,
        added: Direction,
        present: impl Into<String>,
        absent: impl Into<String>,
    ) -> Rule {
        Rule {
            key: prefix.into(),
            kind: RuleKind::Flags {
                added,
                present: present.into(),
                absent: absent.into(),
            },
        }
    }

    pub fn count(key: impl Into<String>, added: Direction) -> Rule {
        Rule {
            key: key.into(),
            kind: RuleKind::Count { added },
        }
    }

    pub fn toggle(key: impl Into<String>) -> Rule {
        Rule {
            key: key.into(),
            kind: RuleKind::Toggle,
        }
    }

    pub fn limit(key: impl Into<String>) -> Rule {
        Rule {
            key: key.into(),
            kind: RuleKind::Limit,
        }
    }
}

/// Every setting a platform compares, and the key the delay is announced
/// under (`block.delay_hours`, `ios.delay_hours`). Settings that no rule
/// names are never compared. The order of the rules is the order of the
/// changes, and the delay comes last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schema {
    pub rules: Vec<Rule>,
    pub delay_key: String,
}

impl Schema {
    pub fn new(delay_key: impl Into<String>, rules: Vec<Rule>) -> Schema {
        Schema {
            rules,
            delay_key: delay_key.into(),
        }
    }
}

/// The member's choices, as the state machine sees them. Each field of a
/// [`Rule`] is kept under its key: a missing set is empty, a missing
/// switch is off and a missing limit is no limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Choices {
    /// How long a loosening waits, in hours. Held to
    /// `0..=`[`MAX_DELAY_HOURS`] when read.
    pub delay_hours: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sets: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub toggles: BTreeMap<String, bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub limits: BTreeMap<String, u32>,
    /// Counts up each time the state machine changes the choices, so a
    /// reader can tell a newer copy from an older one (the iPhone's tunnel
    /// does). Never compared.
    #[serde(default)]
    pub generation: u64,
}

static EMPTY: BTreeSet<String> = BTreeSet::new();

impl Choices {
    /// No names, every switch off, no limits.
    pub fn new(delay_hours: u32) -> Choices {
        Choices {
            delay_hours,
            sets: BTreeMap::new(),
            toggles: BTreeMap::new(),
            limits: BTreeMap::new(),
            generation: 0,
        }
    }

    pub fn with_set<I, S>(mut self, key: impl Into<String>, names: I) -> Choices
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let names: BTreeSet<String> = names.into_iter().map(Into::into).collect();
        let key = key.into();
        if names.is_empty() {
            self.sets.remove(&key);
        } else {
            self.sets.insert(key, names);
        }
        self
    }

    pub fn with_toggle(mut self, key: impl Into<String>, on: bool) -> Choices {
        self.toggles.insert(key.into(), on);
        self
    }

    pub fn with_limit(mut self, key: impl Into<String>, limit: Option<u32>) -> Choices {
        let key = key.into();
        match limit {
            Some(l) => self.limits.insert(key, l),
            None => self.limits.remove(&key),
        };
        self
    }

    /// The delay, held to `0..=`[`MAX_DELAY_HOURS`].
    pub fn delay_hours(&self) -> u32 {
        self.delay_hours.min(MAX_DELAY_HOURS)
    }

    /// The delay in seconds.
    pub fn delay_secs(&self) -> u64 {
        u64::from(self.delay_hours()) * 3600
    }

    pub fn set(&self, key: &str) -> &BTreeSet<String> {
        self.sets.get(key).unwrap_or(&EMPTY)
    }

    pub fn toggle(&self, key: &str) -> bool {
        self.toggles.get(key).copied().unwrap_or(false)
    }

    pub fn limit(&self, key: &str) -> Option<u32> {
        self.limits.get(key).copied()
    }

    /// Applies `op`. Adding what is there, or removing what isn't, changes
    /// nothing, so applying an op twice is harmless.
    pub fn apply(&mut self, op: &Op) {
        match op {
            Op::Add { key, names } => {
                if !names.is_empty() {
                    self.sets
                        .entry(key.clone())
                        .or_default()
                        .extend(names.iter().cloned());
                }
            }
            Op::Remove { key, names } => {
                if let Some(set) = self.sets.get_mut(key) {
                    set.retain(|n| !names.contains(n));
                    if set.is_empty() {
                        self.sets.remove(key);
                    }
                }
            }
            Op::Toggle { key, on } => {
                self.toggles.insert(key.clone(), *on);
            }
            Op::Limit { key, limit } => {
                match limit {
                    Some(l) => self.limits.insert(key.clone(), *l),
                    None => self.limits.remove(key),
                };
            }
            Op::Delay { hours } => self.delay_hours = (*hours).min(MAX_DELAY_HOURS),
        }
    }
}

/// What a change does to [`Choices`], kept with a waiting loosening so it
/// can be applied later, to whatever the choices are by then.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    Add {
        key: String,
        names: BTreeSet<String>,
    },
    Remove {
        key: String,
        names: BTreeSet<String>,
    },
    Toggle {
        key: String,
        on: bool,
    },
    Limit {
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    Delay {
        hours: u32,
    },
}

impl Op {
    /// Whether the two touch the same thing: the same switch, limit or
    /// delay, or a set with a name in common.
    pub fn overlaps(&self, other: &Op) -> bool {
        fn names(op: &Op) -> Option<(&str, &BTreeSet<String>)> {
            match op {
                Op::Add { key, names } | Op::Remove { key, names } => Some((key, names)),
                _ => None,
            }
        }
        match (self, other) {
            (Op::Toggle { key: a, .. }, Op::Toggle { key: b, .. })
            | (Op::Limit { key: a, .. }, Op::Limit { key: b, .. }) => a == b,
            (Op::Delay { .. }, Op::Delay { .. }) => true,
            _ => match (names(self), names(other)) {
                (Some((a, x)), Some((b, y))) => a == b && !x.is_disjoint(y),
                _ => false,
            },
        }
    }
}

/// One entry of a `settings_change`: the key, the value before and after,
/// and the op that does it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new: Option<String>,
    pub op: Op,
}

impl Change {
    /// What allies see: the key and the values, never the op.
    pub fn setting_change(&self) -> SettingChange {
        SettingChange {
            key: self.key.clone(),
            old: self.old.clone(),
            new: self.new.clone(),
        }
    }
}

/// What changing the choices from one state to another means: what blocks
/// more and applies at once, and what blocks less and waits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    pub tightening: Vec<Change>,
    pub loosening: Vec<Change>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.tightening.is_empty() && self.loosening.is_empty()
    }

    fn push(&mut self, dir: Direction, change: Change) {
        match dir {
            Direction::Tighten => self.tightening.push(change),
            Direction::Loosen => self.loosening.push(change),
        }
    }

    /// The changes from `old` to `new`, rule by rule and name by name in
    /// order, the delay last. Where one set both gains and loses names, the
    /// gains come first, so a count's `old` after a gain is the count with
    /// the gain.
    pub fn between(schema: &Schema, old: &Choices, new: &Choices) -> Diff {
        let mut diff = Diff::default();
        for rule in &schema.rules {
            let key = &rule.key;
            match &rule.kind {
                RuleKind::Names { added } => {
                    let (b, a) = (old.set(key), new.set(key));
                    for n in a.difference(b) {
                        diff.push(
                            *added,
                            Change {
                                key: key.clone(),
                                old: None,
                                new: Some(n.clone()),
                                op: Op::Add {
                                    key: key.clone(),
                                    names: BTreeSet::from([n.clone()]),
                                },
                            },
                        );
                    }
                    for n in b.difference(a) {
                        diff.push(
                            added.reverse(),
                            Change {
                                key: key.clone(),
                                old: Some(n.clone()),
                                new: None,
                                op: Op::Remove {
                                    key: key.clone(),
                                    names: BTreeSet::from([n.clone()]),
                                },
                            },
                        );
                    }
                }
                RuleKind::Flags {
                    added,
                    present,
                    absent,
                } => {
                    let (b, a) = (old.set(key), new.set(key));
                    for n in a.difference(b) {
                        diff.push(
                            *added,
                            Change {
                                key: format!("{key}{n}"),
                                old: Some(absent.clone()),
                                new: Some(present.clone()),
                                op: Op::Add {
                                    key: key.clone(),
                                    names: BTreeSet::from([n.clone()]),
                                },
                            },
                        );
                    }
                    for n in b.difference(a) {
                        diff.push(
                            added.reverse(),
                            Change {
                                key: format!("{key}{n}"),
                                old: Some(present.clone()),
                                new: Some(absent.clone()),
                                op: Op::Remove {
                                    key: key.clone(),
                                    names: BTreeSet::from([n.clone()]),
                                },
                            },
                        );
                    }
                }
                RuleKind::Count { added } => {
                    let (b, a) = (old.set(key), new.set(key));
                    let gained: BTreeSet<String> = a.difference(b).cloned().collect();
                    let lost: BTreeSet<String> = b.difference(a).cloned().collect();
                    let middle = b.len() + gained.len();
                    if !gained.is_empty() {
                        diff.push(
                            *added,
                            Change {
                                key: key.clone(),
                                old: Some(b.len().to_string()),
                                new: Some(middle.to_string()),
                                op: Op::Add {
                                    key: key.clone(),
                                    names: gained,
                                },
                            },
                        );
                    }
                    if !lost.is_empty() {
                        diff.push(
                            added.reverse(),
                            Change {
                                key: key.clone(),
                                old: Some(middle.to_string()),
                                new: Some(a.len().to_string()),
                                op: Op::Remove {
                                    key: key.clone(),
                                    names: lost,
                                },
                            },
                        );
                    }
                }
                RuleKind::Toggle => {
                    let (b, a) = (old.toggle(key), new.toggle(key));
                    if b != a {
                        let word = |on: bool| if on { "on" } else { "off" }.to_string();
                        diff.push(
                            if a {
                                Direction::Tighten
                            } else {
                                Direction::Loosen
                            },
                            Change {
                                key: key.clone(),
                                old: Some(word(b)),
                                new: Some(word(a)),
                                op: Op::Toggle {
                                    key: key.clone(),
                                    on: a,
                                },
                            },
                        );
                    }
                }
                RuleKind::Limit => {
                    let (b, a) = (old.limit(key), new.limit(key));
                    if b != a {
                        let word =
                            |l: Option<u32>| l.map_or_else(|| "off".into(), |l| l.to_string());
                        let tighter = a.unwrap_or(u32::MAX) < b.unwrap_or(u32::MAX)
                            || (b.is_none() && a.is_some());
                        diff.push(
                            if tighter {
                                Direction::Tighten
                            } else {
                                Direction::Loosen
                            },
                            Change {
                                key: key.clone(),
                                old: Some(word(b)),
                                new: Some(word(a)),
                                op: Op::Limit {
                                    key: key.clone(),
                                    limit: a,
                                },
                            },
                        );
                    }
                }
            }
        }
        // The delay: a shorter wait is a loosening.
        let (d0, d1) = (old.delay_hours(), new.delay_hours());
        if d0 != d1 {
            diff.push(
                if d1 > d0 {
                    Direction::Tighten
                } else {
                    Direction::Loosen
                },
                Change {
                    key: schema.delay_key.clone(),
                    old: Some(d0.to_string()),
                    new: Some(d1.to_string()),
                    op: Op::Delay { hours: d1 },
                },
            );
        }
        diff
    }
}

/// Splits changes into groups a `settings_change` can carry.
pub fn chunks(changes: &[Change]) -> impl Iterator<Item = &[Change]> {
    changes.chunks(MAX_CHANGES_PER_EVENT)
}

/// A loosening that waits: what the member asked for, and when it takes
/// effect. Times are Unix ms by the device's wall clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingChange {
    pub id: String,
    pub requested_at_ms: i64,
    /// On the wall clock, when it applies. On the waited clock, only the
    /// estimate made when it was asked for (`requested_at_ms` plus the
    /// delay), which the request event carries.
    pub takes_effect_at_ms: i64,
    /// The delay in force when it was asked for, in seconds.
    pub delay_secs: u64,
    /// At most [`MAX_CHANGES_PER_EVENT`].
    pub changes: Vec<Change>,
    /// How long it has waited, in ms, when it is on the waited clock
    /// ([`Now::Waited`]; computers and Android, BLOCKING.md §7): it applies
    /// when this reaches the delay, whatever the wall clock says. `None` on
    /// the wall clock ([`Now::Wall`]; the iPhone until Phase C): it applies
    /// at `takes_effect_at_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waited_ms: Option<u64>,
    /// Asked for while the [`DelayClock`] waited for the instance's time
    /// after a restart. The credit that ends that wait covers time from
    /// before it was asked for, so it gets none of it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asked_while_uncertain: bool,
}

impl PendingChange {
    /// The delay in ms.
    pub fn delay_ms(&self) -> u64 {
        self.delay_secs.saturating_mul(1000)
    }

    /// Whether its time has come at wall time `wall_ms`. On the waited
    /// clock the wall time plays no part.
    pub fn is_due(&self, wall_ms: i64) -> bool {
        match self.waited_ms {
            Some(waited) => waited >= self.delay_ms(),
            None => self.takes_effect_at_ms <= wall_ms,
        }
    }

    /// How much longer it waits, in ms, for the screen: on the waited
    /// clock the delay less the time waited, on the wall clock the time
    /// until `takes_effect_at_ms`. 0 when it is due.
    pub fn remaining_ms(&self, wall_ms: i64) -> u64 {
        match self.waited_ms {
            Some(waited) => self.delay_ms().saturating_sub(waited),
            None => u64::try_from(
                i128::from(self.takes_effect_at_ms)
                    .saturating_sub(i128::from(wall_ms))
                    .max(0),
            )
            .unwrap_or(u64::MAX),
        }
    }
}

/// The time a step of [`PendingState`] runs at, and which clock decides
/// what is due (BLOCKING.md §7 "Clock").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Now {
    /// The wall clock, Unix ms (the iPhone until Phase C, IOS.md §9): a
    /// waiting change applies once this reaches its `takes_effect_at_ms`.
    /// Setting the clock back keeps it waiting; setting it forward is for
    /// the clock-skew checks to catch.
    Wall(i64),
    /// Time waited (computers and Android), as [`DelayClock::observe`]
    /// returns it. `credit_ms` is added to every change already waiting,
    /// and a change applies once its `waited_ms` reaches its delay.
    /// `wall_ms` only dates the events, so setting the clock either way
    /// changes nothing. `uncertain` is [`DelayClock::is_uncertain`]: a
    /// change asked for then gets none of the credit that ends the wait.
    Waited {
        wall_ms: i64,
        credit_ms: u64,
        uncertain: bool,
    },
}

impl Now {
    /// The wall time the events carry.
    pub fn wall_ms(self) -> i64 {
        match self {
            Now::Wall(ms) | Now::Waited { wall_ms: ms, .. } => ms,
        }
    }

    /// What a change asked for at this moment starts with: `None` on the
    /// wall clock, `Some(0)` on the waited clock.
    fn start(self) -> (Option<u64>, bool) {
        match self {
            Now::Wall(_) => (None, false),
            Now::Waited { uncertain, .. } => (Some(0), uncertain),
        }
    }
}

/// Which step of the delay an [`EventRequest`] announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestKind {
    /// A tightening, applied at once, or a device's first choices taken up
    /// at once ([`PendingState::adopt_at`]). No pending fields.
    Tightened,
    /// A loosening was asked for and waits.
    LoosenRequested,
    /// A loosening took effect: at its time, or at once with a delay of 0.
    LoosenApplied,
    /// A waiting loosening was cancelled, by the member or by a later
    /// change to the same setting.
    LoosenCancelled,
}

/// A `settings_change` event to sign and send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRequest {
    pub id: String,
    pub kind: RequestKind,
    /// 1 to [`MAX_CHANGES_PER_EVENT`] entries.
    pub changes: Vec<SettingChange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub takes_effect_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancelled_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_secs: Option<u64>,
    /// When a process took this to send it. A claim older than
    /// [`CLAIM_LEASE_MS`] is ignored, so a process that died holding one
    /// doesn't strand the event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_at_ms: Option<i64>,
}

impl EventRequest {
    /// The event body: a `settings_change` with the pending fields.
    pub fn body(&self) -> EventBody {
        EventBody::SettingsChange {
            changes: self.changes.clone(),
            requested_at: self.requested_at_ms,
            takes_effect_at: self.takes_effect_at_ms,
            cancelled_at: self.cancelled_at_ms,
            delay_secs: self.delay_secs,
        }
    }

    /// Whether this is the event that tells allies an unblock was asked
    /// for: a [`RequestKind::LoosenRequested`], or a loosening applied at
    /// once because the delay is 0 (which asks and applies in one event).
    pub fn announces_request(&self) -> bool {
        match self.kind {
            RequestKind::LoosenRequested => true,
            RequestKind::LoosenApplied => self.delay_secs == Some(0),
            RequestKind::Tightened | RequestKind::LoosenCancelled => false,
        }
    }

    /// The urgency BLOCKING.md §12 proposes (P1, awaiting the maintainer's
    /// sign-off): [`Urgency::Urgent`] for the event that announces an
    /// unblock asked for ([`announces_request`](Self::announces_request)),
    /// [`Urgency::Normal`] for every other. Guidance only: the caller
    /// chooses the header's urgency.
    pub fn suggested_urgency(&self) -> Urgency {
        if self.announces_request() {
            Urgency::Urgent
        } else {
            Urgency::Normal
        }
    }
}

/// What [`PendingState::cancel`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelResult {
    Cancelled,
    /// Its time had come, so it applied before the cancel could.
    AlreadyApplied,
    NotFound,
}

/// What [`PendingState::submit`] did, for the screen to say.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubmitResult {
    /// Tightenings, applied now.
    pub applied_now: Vec<Change>,
    /// Loosenings that wait, as one or more pending changes.
    pub waiting: Vec<PendingChange>,
    /// Loosenings applied now because the delay is 0.
    pub loosened_now: Vec<Change>,
    /// Waiting loosenings dropped because the draft changed the same thing
    /// again (or, on [`Basis::Intended`], no longer asks for them).
    pub superseded: Vec<Change>,
}

impl SubmitResult {
    pub fn is_empty(&self) -> bool {
        self.applied_now.is_empty()
            && self.waiting.is_empty()
            && self.loosened_now.is_empty()
            && self.superseded.is_empty()
    }
}

/// What a draft given to [`PendingState::submit`] is relative to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// The member edited the choices in force (the iPhone's Choices
    /// screen). A waiting loosening the draft leaves alone keeps waiting;
    /// asking for something else on the same setting cancels it. Cancelling
    /// is [`PendingState::cancel`].
    InForce,
    /// The draft is the whole state the member wants, waiting loosenings
    /// included (a block list, BLOCKING.md §7). A waiting loosening the
    /// draft no longer asks for (the site is back) is cancelled:
    /// cancelling is re-adding.
    Intended,
}

/// The state's format. A reader that sees a higher number refuses it
/// rather than guessing (deserializing fails).
pub const STATE_VERSION: u32 = 1;

/// The pending-change state machine: waiting loosenings and the events
/// waiting to be sent. Every function takes the time and the ids it needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawState")]
pub struct PendingState {
    pub version: u32,
    pub items: Vec<PendingChange>,
    pub events: Vec<EventRequest>,
}

#[derive(Deserialize)]
struct RawState {
    version: u32,
    #[serde(default)]
    items: Vec<PendingChange>,
    #[serde(default)]
    events: Vec<EventRequest>,
}

/// A saved state this version can't read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("pending state version {0} is newer than {STATE_VERSION}")]
pub struct NewerVersion(pub u32);

impl TryFrom<RawState> for PendingState {
    type Error = NewerVersion;
    fn try_from(r: RawState) -> Result<Self, Self::Error> {
        if r.version > STATE_VERSION {
            return Err(NewerVersion(r.version));
        }
        Ok(PendingState {
            version: r.version,
            items: r.items,
            events: r.events,
        })
    }
}

impl Default for PendingState {
    fn default() -> Self {
        PendingState {
            version: STATE_VERSION,
            items: Vec::new(),
            events: Vec::new(),
        }
    }
}

impl PendingState {
    pub fn new() -> PendingState {
        PendingState::default()
    }

    /// The member's wish: the choices should become `draft`. What is due is
    /// applied first. Tightening applies at once; loosening waits for the
    /// delay in force now, before this draft (0 means it applies at once,
    /// still as an event allies see). A waiting loosening that the draft
    /// changes in another way is cancelled, with an event; on
    /// [`Basis::Intended`] so is one the draft no longer asks for. Asking
    /// again for what is already waiting does nothing.
    ///
    /// On the wall clock: [`submit_at`](Self::submit_at) with
    /// [`Now::Wall`].
    pub fn submit(
        &mut self,
        schema: &Schema,
        basis: Basis,
        draft: &Choices,
        settings: &mut Choices,
        now_ms: i64,
        new_id: &mut impl FnMut() -> String,
    ) -> SubmitResult {
        self.submit_at(schema, basis, draft, settings, Now::Wall(now_ms), new_id)
    }

    /// [`submit`](Self::submit) on either clock. On [`Now::Waited`] the
    /// credit goes to what was already waiting, first, and a new loosening
    /// starts at `waited_ms` 0.
    pub fn submit_at(
        &mut self,
        schema: &Schema,
        basis: Basis,
        draft: &Choices,
        settings: &mut Choices,
        now: Now,
        new_id: &mut impl FnMut() -> String,
    ) -> SubmitResult {
        let mut result = SubmitResult::default();
        let now_ms = now.wall_ms();
        self.credit(now);
        self.apply_due_now(settings, now_ms, new_id);
        let delay_secs = settings.delay_secs();
        let mut diff = Diff::between(schema, settings, draft);

        // What the draft says about the state once everything waiting has
        // applied. Waiting loosenings never overlap one another, so the
        // order they are applied in doesn't matter.
        let mut touched: Vec<Op> = Vec::new();
        if basis == Basis::Intended {
            let mut intended = settings.clone();
            for c in self.items.iter().flat_map(|i| &i.changes) {
                intended.apply(&c.op);
            }
            let d = Diff::between(schema, &intended, draft);
            touched.extend(d.tightening.into_iter().chain(d.loosening).map(|c| c.op));
        }

        // What is already waiting, and not being cancelled, stays: asking
        // for it again does nothing.
        let staying: Vec<&Op> = self
            .items
            .iter()
            .flat_map(|i| &i.changes)
            .map(|c| &c.op)
            .filter(|w| !touched.iter().any(|t| t.overlaps(w)))
            .collect();
        diff.loosening.retain(|c| !staying.contains(&&c.op));
        touched.extend(
            diff.tightening
                .iter()
                .chain(&diff.loosening)
                .map(|c| c.op.clone()),
        );

        // Asking for something else on the same setting cancels it.
        let mut dropped_from: Vec<(PendingChange, Vec<Change>)> = Vec::new();
        for item in &mut self.items {
            let (hit, kept): (Vec<Change>, Vec<Change>) = std::mem::take(&mut item.changes)
                .into_iter()
                .partition(|w| touched.iter().any(|t| t.overlaps(&w.op)));
            item.changes = kept;
            if !hit.is_empty() {
                dropped_from.push((item.clone(), hit));
            }
        }
        self.items.retain(|i| !i.changes.is_empty());
        for (item, changes) in dropped_from {
            for chunk in chunks(&changes) {
                self.events.push(EventRequest {
                    id: new_id(),
                    kind: RequestKind::LoosenCancelled,
                    changes: chunk.iter().map(Change::setting_change).collect(),
                    requested_at_ms: Some(item.requested_at_ms),
                    takes_effect_at_ms: Some(item.takes_effect_at_ms),
                    cancelled_at_ms: Some(now_ms),
                    delay_secs: Some(item.delay_secs),
                    claimed_at_ms: None,
                });
            }
            result.superseded.extend(changes);
        }

        let mut changed = false;
        for chunk in chunks(&diff.tightening) {
            for c in chunk {
                settings.apply(&c.op);
            }
            self.events.push(EventRequest {
                id: new_id(),
                kind: RequestKind::Tightened,
                changes: chunk.iter().map(Change::setting_change).collect(),
                requested_at_ms: None,
                takes_effect_at_ms: None,
                cancelled_at_ms: None,
                delay_secs: None,
                claimed_at_ms: None,
            });
            result.applied_now.extend_from_slice(chunk);
            changed = true;
        }
        for chunk in chunks(&diff.loosening) {
            if delay_secs == 0 {
                for c in chunk {
                    settings.apply(&c.op);
                }
                self.events.push(EventRequest {
                    id: new_id(),
                    kind: RequestKind::LoosenApplied,
                    changes: chunk.iter().map(Change::setting_change).collect(),
                    requested_at_ms: Some(now_ms),
                    takes_effect_at_ms: Some(now_ms),
                    cancelled_at_ms: None,
                    delay_secs: Some(0),
                    claimed_at_ms: None,
                });
                result.loosened_now.extend_from_slice(chunk);
                changed = true;
            } else {
                let takes_effect_at_ms =
                    now_ms.saturating_add(i64::try_from(delay_secs * 1000).unwrap_or(i64::MAX));
                let item = PendingChange {
                    id: new_id(),
                    requested_at_ms: now_ms,
                    takes_effect_at_ms,
                    delay_secs,
                    changes: chunk.to_vec(),
                    waited_ms: now.start().0,
                    asked_while_uncertain: now.start().1,
                };
                self.events.push(EventRequest {
                    id: new_id(),
                    kind: RequestKind::LoosenRequested,
                    changes: chunk.iter().map(Change::setting_change).collect(),
                    requested_at_ms: Some(now_ms),
                    takes_effect_at_ms: Some(takes_effect_at_ms),
                    cancelled_at_ms: None,
                    delay_secs: Some(delay_secs),
                    claimed_at_ms: None,
                });
                self.items.push(item.clone());
                result.waiting.push(item);
            }
        }
        if changed {
            settings.generation += 1;
        }
        result
    }

    /// Takes up a device's first choices: every change applies at once and
    /// is announced as [`RequestKind::Tightened`] (no pending fields,
    /// normal urgency), loosenings included, because nothing can block less
    /// than nothing. Only for choices that block nothing and have nothing
    /// waiting; deciding that is the caller's (a device with no block list,
    /// [`BlockState`](crate::blocklist::BlockState)). Anything else goes
    /// through [`submit_at`](Self::submit_at).
    pub fn adopt_at(
        &mut self,
        schema: &Schema,
        draft: &Choices,
        settings: &mut Choices,
        now: Now,
        new_id: &mut impl FnMut() -> String,
    ) -> SubmitResult {
        let mut result = SubmitResult::default();
        self.credit(now);
        self.apply_due_now(settings, now.wall_ms(), new_id);
        let diff = Diff::between(schema, settings, draft);
        let all: Vec<Change> = diff.tightening.into_iter().chain(diff.loosening).collect();
        for chunk in chunks(&all) {
            for c in chunk {
                settings.apply(&c.op);
            }
            self.events.push(EventRequest {
                id: new_id(),
                kind: RequestKind::Tightened,
                changes: chunk.iter().map(Change::setting_change).collect(),
                requested_at_ms: None,
                takes_effect_at_ms: None,
                cancelled_at_ms: None,
                delay_secs: None,
                claimed_at_ms: None,
            });
            result.applied_now.extend_from_slice(chunk);
        }
        if !all.is_empty() {
            settings.generation += 1;
        }
        result
    }

    /// Applies every loosening whose time has come: at `takes_effect_at_ms`
    /// exactly, or later. A clock set back leaves them waiting. Returns
    /// whether the choices changed. Calling it again right away does
    /// nothing, so every process can call it.
    ///
    /// On the wall clock: [`apply_due_at`](Self::apply_due_at) with
    /// [`Now::Wall`].
    pub fn apply_due(
        &mut self,
        settings: &mut Choices,
        now_ms: i64,
        new_id: &mut impl FnMut() -> String,
    ) -> bool {
        self.apply_due_at(settings, Now::Wall(now_ms), new_id)
    }

    /// [`apply_due`](Self::apply_due) on either clock. On [`Now::Waited`]
    /// the credit is added first, and what has waited its delay applies.
    /// Only one process may credit a device's waiting changes (the
    /// service), or the same time would count twice.
    pub fn apply_due_at(
        &mut self,
        settings: &mut Choices,
        now: Now,
        new_id: &mut impl FnMut() -> String,
    ) -> bool {
        self.credit(now);
        self.apply_due_now(settings, now.wall_ms(), new_id)
    }

    /// Adds the credit of a [`Now::Waited`] to every change waiting on the
    /// waited clock, except one asked for while the clock was uncertain:
    /// the first credit once it isn't covers time from before that change,
    /// so the change skips it.
    fn credit(&mut self, now: Now) {
        let Now::Waited {
            credit_ms,
            uncertain,
            ..
        } = now
        else {
            return;
        };
        for item in &mut self.items {
            let Some(waited) = &mut item.waited_ms else {
                continue;
            };
            if item.asked_while_uncertain {
                item.asked_while_uncertain = uncertain;
            } else {
                *waited = waited.saturating_add(credit_ms);
            }
        }
    }

    /// Applies what is due, crediting nothing. A change on the wall clock
    /// is announced with the `takes_effect_at_ms` it was asked for, one on
    /// the waited clock with the time it really applied (BLOCKING.md §7).
    fn apply_due_now(
        &mut self,
        settings: &mut Choices,
        now_ms: i64,
        new_id: &mut impl FnMut() -> String,
    ) -> bool {
        let (mut due, waiting): (Vec<PendingChange>, Vec<PendingChange>) =
            std::mem::take(&mut self.items)
                .into_iter()
                .partition(|i| i.is_due(now_ms));
        self.items = waiting;
        if due.is_empty() {
            return false;
        }
        due.sort_by(|a, b| (a.takes_effect_at_ms, &a.id).cmp(&(b.takes_effect_at_ms, &b.id)));
        for item in due {
            for c in &item.changes {
                settings.apply(&c.op);
            }
            self.events.push(EventRequest {
                id: new_id(),
                kind: RequestKind::LoosenApplied,
                changes: item.changes.iter().map(Change::setting_change).collect(),
                requested_at_ms: Some(item.requested_at_ms),
                takes_effect_at_ms: Some(if item.waited_ms.is_some() {
                    now_ms
                } else {
                    item.takes_effect_at_ms
                }),
                cancelled_at_ms: None,
                delay_secs: Some(item.delay_secs),
                claimed_at_ms: None,
            });
        }
        settings.generation += 1;
        true
    }

    /// Cancels a waiting loosening, if its time hasn't come. One that is
    /// due is applied first, so cancelling can't undo a change after the
    /// fact: it reports [`CancelResult::AlreadyApplied`].
    ///
    /// On the wall clock: [`cancel_at`](Self::cancel_at) with
    /// [`Now::Wall`].
    pub fn cancel(
        &mut self,
        id: &str,
        settings: &mut Choices,
        now_ms: i64,
        new_id: &mut impl FnMut() -> String,
    ) -> CancelResult {
        self.cancel_at(id, settings, Now::Wall(now_ms), new_id)
    }

    /// [`cancel`](Self::cancel) on either clock. On [`Now::Waited`] the
    /// credit is added first, so a change that has now waited its delay is
    /// [`CancelResult::AlreadyApplied`].
    pub fn cancel_at(
        &mut self,
        id: &str,
        settings: &mut Choices,
        now: Now,
        new_id: &mut impl FnMut() -> String,
    ) -> CancelResult {
        let now_ms = now.wall_ms();
        self.credit(now);
        let was_due = self
            .items
            .iter()
            .find(|i| i.id == id)
            .is_some_and(|i| i.is_due(now_ms));
        self.apply_due_now(settings, now_ms, new_id);
        let Some(i) = self.items.iter().position(|i| i.id == id) else {
            return if was_due {
                CancelResult::AlreadyApplied
            } else {
                CancelResult::NotFound
            };
        };
        let item = self.items.remove(i);
        self.events.push(EventRequest {
            id: new_id(),
            kind: RequestKind::LoosenCancelled,
            changes: item.changes.iter().map(Change::setting_change).collect(),
            requested_at_ms: Some(item.requested_at_ms),
            takes_effect_at_ms: Some(item.takes_effect_at_ms),
            cancelled_at_ms: Some(now_ms),
            delay_secs: Some(item.delay_secs),
            claimed_at_ms: None,
        });
        CancelResult::Cancelled
    }

    /// Takes the events no one else is sending, marking them claimed. A
    /// claim from the future (the clock went back) doesn't hold.
    pub fn claim_events(&mut self, now_ms: i64) -> Vec<EventRequest> {
        let mut out = Vec::new();
        for e in &mut self.events {
            if let Some(at) = e.claimed_at_ms {
                if now_ms >= at && now_ms.saturating_sub(at) < CLAIM_LEASE_MS {
                    continue;
                }
            }
            e.claimed_at_ms = Some(now_ms);
            out.push(e.clone());
        }
        out
    }

    /// Drops events that were sent.
    pub fn complete(&mut self, ids: &BTreeSet<String>) {
        self.events.retain(|e| !ids.contains(&e.id));
    }

    /// Lets go of claims after a failed send, so the next process retries.
    pub fn release(&mut self, ids: &BTreeSet<String>) {
        for e in &mut self.events {
            if ids.contains(&e.id) {
                e.claimed_at_ms = None;
            }
        }
    }
}

#[cfg(test)]
mod tests;
