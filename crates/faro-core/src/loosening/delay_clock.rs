//! The clock the unblock delay runs on, on computers and Android
//! (BLOCKING.md §4 principle 3, §7 "Clock").
//!
//! A [`DelayClock`] turns readings of the device's clocks into *credit*:
//! milliseconds of waiting that really passed. [`DelayClock::observe`]
//! returns it as a [`Now::Waited`] for the next step of the
//! [`PendingState`](super::PendingState), which adds it to every waiting
//! change. A change applies when what it has waited reaches its delay, so
//! setting the wall clock either way changes nothing. It does no I/O: the
//! caller reads the clocks (`faro_platform::BootClock` for the boot clock)
//! and keeps the `DelayClock` (a serde type).
//!
//! # How time is credited
//!
//! * **Within one boot,** the increase in the boot clock: a clock the member
//!   can't set, which keeps counting during sleep (`mach_continuous_time` on
//!   a Mac, `QueryInterruptTime` on Windows, `SystemClock.elapsedRealtime`
//!   on Android). A service restart within the same boot loses nothing.
//! * **After a new boot, or anything uncertain** (an unreadable boot id, a
//!   boot clock that went backwards): nothing, until the first observation
//!   that carries the instance's time. That one is credited, once, the
//!   smaller of the wall-clock gap and the instance's gap, less what was
//!   already credited since the instance's time was last seen. Both gaps run
//!   from the last point credited, which after a restart is the last one
//!   saved. Never less than 0.
//!
//! So the member (through the wall clock) can't make an unblock sooner
//! alone, and neither can the instance (through its `Date` header). Credit
//! is only inflated when both lie in the same direction. A device that
//! restarts while offline waits longer than the delay, never shorter.
//!
//! The instance's time is a range, not a point: the header says the second
//! the response was made, some time between sending the request and reading
//! the response. A gap is measured from the latest the earlier time can have
//! been ([`InstanceTime::sent_boot_ms`] and
//! [`INSTANCE_TIME_RESOLUTION_MS`]) to the earliest the later one can, so a
//! slow response credits less, never more.
//!
//! That round trip is measured on the boot clock, and a boot clock that
//! goes back during the request makes it shorter than the real one (#334):
//!
//! * **Seen going back**, below where it was when the request was sent, or
//!   (while certain) below the last point: the instance's time is ignored
//!   and it counts as a restart. Below where it was when sent, the mark
//!   goes too, since it may have gone back before an observation made
//!   meanwhile that didn't see it: the next restart would make the lost
//!   time up to an unblock asked then.
//! * **Unseen**, it also credits that much less than really passed, which
//!   makes up for the shorter round trip. Except at the first observation,
//!   where credit starts and nothing earlier makes up for it: so the first
//!   observation sets no mark, and the first comes from a later request.
//!
//! Each boot clock counts from zero at boot, so a boot id that wrongly
//! repeats across a reboot credits less at that reboot: the new boot's
//! clock is below where the old one stopped (which counts as a restart), or
//! above it by less than the time that really passed.
//!
//! What it can't see: a boot clock that goes back unseen, one whose
//! sighting a restart from the last save loses, and a new boot whose
//! repeated id hides it are no different from a boot clock that runs slow.
//! It credits less than really passed, and the next restart makes that up
//! from the instance's gap, which is right for an unblock asked before and
//! too much for one asked after. An honest wall clock bounds it, so only a
//! boot clock running slow (or a repeated boot id) together with a lying
//! wall clock can shorten an unblock, by as much as the boot clock lost.
//!
//! # Using it (the service, #316)
//!
//! * **One clock per device, in one process.** Only the service observes
//!   and credits; two processes crediting would count the same time twice.
//! * **Save it with what it credited.** Keep the `DelayClock`, the
//!   [`PendingState`](super::PendingState) and the
//!   [`Choices`](super::Choices) in one file, written at once. If they must
//!   be separate files, write the clock first: a clock saved ahead of the
//!   state loses credit after a crash, one saved behind it would give the
//!   same time twice. Save at least every minute, and after every step that
//!   changes something.
//! * **Observe right before every step,** and pass the [`Now`] it returns to
//!   exactly one of `submit_at`, `apply_due_at` or `cancel_at`. Never reuse
//!   one, never drop one (with nothing else to do, give it to
//!   `apply_due_at`), and never step with an old one: a change asked for
//!   with a stale `Now` would later be credited time from before it was
//!   asked for. The tick that applies what is due is an observation too, at
//!   least once a minute.
//! * **Feed it the instance's time.** Before sending a request to the
//!   instance, read the boot clock; after reading the response, observe with
//!   [`Observation::instance`] set to the response's `Date` header (or
//!   `server_time_ms` from a heartbeat) and that earlier reading as
//!   [`InstanceTime::sent_boot_ms`]. Do it before acting on what the
//!   response carries, so a list received just after a restart is asked for
//!   after the restart's credit. A response without a usable date is
//!   observed without one.
//! * **Show the wait.** [`DelayClock::is_uncertain`] is true while a restart
//!   waits for the instance's time: the screen can say the unblock is paused
//!   until the device reaches its instance. `PendingChange::remaining_ms`
//!   says how long is left.
//!
//! On Android (#322) the Kotlin side reads the boot clock as
//! `SystemClock.elapsedRealtime()` (counts deep sleep) and the boot id as
//! `Settings.Global.BOOT_COUNT`, and hands both to the core.

use super::Now;
use serde::{Deserialize, Serialize};

/// How coarse the instance's time may be: an HTTP `Date` header is in whole
/// seconds, cut down.
pub const INSTANCE_TIME_RESOLUTION_MS: u64 = 1000;

/// The format of a saved [`DelayClock`]. A reader that sees a higher number
/// refuses it rather than guessing (deserializing fails).
pub const DELAY_CLOCK_VERSION: u32 = 1;

/// One reading of the device's clocks, all taken at the same moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// Which boot `boot_ms` counts from. `None` when it can't be read,
    /// which counts as a restart.
    pub boot_id: Option<String>,
    /// The boot clock, in ms since boot, counting sleep.
    pub boot_ms: u64,
    /// The wall clock, Unix ms.
    pub wall_ms: i64,
    /// The instance's time, when this reading was taken just after a
    /// response from it.
    pub instance: Option<InstanceTime>,
}

/// The instance's time, from a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstanceTime {
    /// Unix ms: the `Date` header (or a heartbeat's `server_time_ms`).
    pub instance_ms: i64,
    /// The boot clock read just before the request was sent, in the same
    /// boot as the observation. Later than the observation's `boot_ms`, the
    /// boot clock went back during the request: the instance's time is
    /// ignored, and it counts as a restart.
    pub sent_boot_ms: u64,
}

/// The last point time was credited up to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Point {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_id: Option<String>,
    boot_ms: u64,
    wall_ms: i64,
}

impl Point {
    fn of(obs: &Observation) -> Point {
        Point {
            boot_id: obs.boot_id.clone(),
            boot_ms: obs.boot_ms,
            wall_ms: obs.wall_ms,
        }
    }
}

/// The last time the instance's time was seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Mark {
    /// The latest the instance's time can have been at that observation:
    /// its time plus the round trip plus the header's resolution.
    latest_ms: i64,
    /// Everything credited since.
    credited_since_ms: u64,
}

/// Turns observations of the device's clocks into credited waiting time.
/// See the [module docs](self).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawDelayClock")]
pub struct DelayClock {
    version: u32,
    /// `None` until the first observation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last: Option<Point>,
    /// After a restart or anything uncertain: nothing is credited until an
    /// observation carries the instance's time.
    #[serde(default)]
    uncertain: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mark: Option<Mark>,
}

#[derive(Deserialize)]
struct RawDelayClock {
    version: u32,
    #[serde(default)]
    last: Option<Point>,
    #[serde(default)]
    uncertain: bool,
    #[serde(default)]
    mark: Option<Mark>,
}

/// A saved clock this version can't read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("delay clock version {0} is newer than {DELAY_CLOCK_VERSION}")]
pub struct NewerClockVersion(pub u32);

impl TryFrom<RawDelayClock> for DelayClock {
    type Error = NewerClockVersion;
    fn try_from(r: RawDelayClock) -> Result<Self, Self::Error> {
        if r.version > DELAY_CLOCK_VERSION {
            return Err(NewerClockVersion(r.version));
        }
        Ok(DelayClock {
            version: r.version,
            last: r.last,
            uncertain: r.uncertain,
            mark: r.mark,
        })
    }
}

impl Default for DelayClock {
    fn default() -> Self {
        DelayClock {
            version: DELAY_CLOCK_VERSION,
            last: None,
            uncertain: false,
            mark: None,
        }
    }
}

impl DelayClock {
    /// A clock that has seen nothing: its first observation credits 0.
    pub fn new() -> DelayClock {
        DelayClock::default()
    }

    /// Whether it is waiting for the instance's time after a restart, or
    /// something uncertain, and crediting nothing until then.
    pub fn is_uncertain(&self) -> bool {
        self.uncertain
    }

    /// Credits the time since the last observation, by the rules in the
    /// [module docs](self), and returns it as the [`Now`] for the next step
    /// of the pending state.
    pub fn observe(&mut self, obs: &Observation) -> Now {
        let same_boot = |last: &Point| obs.boot_id.is_some() && obs.boot_id == last.boot_id;
        // The instance's time, and the request's round trip on the boot
        // clock (`None` when the clock reads less than when it was sent).
        let heard = obs
            .instance
            .map(|i| (i.instance_ms, obs.boot_ms.checked_sub(i.sent_boot_ms)));
        // The boot clock seen going back at this observation: below where
        // it was when the request was sent, or, while certain, below the
        // last point in this boot (which may have been read while the
        // request was out). Either way it may have gone back during the
        // request, and then the round trip it measured is shorter than the
        // real one: the instance's time is ignored, and like any boot clock
        // that went back it counts as a restart.
        let back_since_sent = matches!(heard, Some((_, None)));
        let went_back = back_since_sent
            || self.last.as_ref().is_some_and(|last| {
                !self.uncertain && same_boot(last) && obs.boot_ms < last.boot_ms
            });
        let instance = heard
            .and_then(|(instance_ms, round_trip)| Some((instance_ms, round_trip?)))
            .filter(|_| !went_back);
        if back_since_sent {
            // It went back at some moment since the request was sent, which
            // may be before an observation made meanwhile that didn't see
            // it. The time it lost is missing from what the mark has seen
            // credited, so the next restart would make it up, also to an
            // unblock asked at that observation, which didn't wait through
            // it. The mark goes; the next request sets a new one.
            self.mark = None;
        }
        let credit = match self.last.clone() {
            None => {
                self.last = Some(Point::of(obs));
                self.uncertain = obs.boot_id.is_none() || went_back;
                // Credit counts from this moment, and nothing bounds how
                // long ago the instance's time was: the round trip on the
                // boot clock is shorter than the real one if the clock went
                // back during it, and no earlier credit on that clock makes
                // up for it. So no mark yet; the first comes from a later
                // request.
                return self.waited(obs, 0);
            }
            Some(last)
                if !self.uncertain
                    && !went_back
                    && same_boot(&last)
                    && obs.boot_ms >= last.boot_ms =>
            {
                self.last = Some(Point::of(obs));
                obs.boot_ms - last.boot_ms
            }
            Some(last) => {
                self.uncertain = true;
                match instance {
                    None => 0,
                    Some((instance_ms, _)) => {
                        let credit = self.restart_credit(&last, obs.wall_ms, instance_ms);
                        self.last = Some(Point::of(obs));
                        self.uncertain = obs.boot_id.is_none();
                        credit
                    }
                }
            }
        };
        if let Some(mark) = &mut self.mark {
            mark.credited_since_ms = mark.credited_since_ms.saturating_add(credit);
        }
        if let Some((instance_ms, round_trip)) = instance {
            let latest = i128::from(instance_ms)
                + i128::from(round_trip)
                + i128::from(INSTANCE_TIME_RESOLUTION_MS);
            self.mark = Some(Mark {
                latest_ms: i64::try_from(latest).unwrap_or(i64::MAX),
                credited_since_ms: 0,
            });
        }
        self.waited(obs, credit)
    }

    fn waited(&self, obs: &Observation, credit_ms: u64) -> Now {
        Now::Waited {
            wall_ms: obs.wall_ms,
            credit_ms,
            uncertain: self.uncertain,
        }
    }

    /// What a restart credits once the instance's time is back: the smaller
    /// of the wall-clock gap since `last` and the instance's gap since its
    /// mark less what was credited since, never below 0. Nothing without a
    /// mark.
    fn restart_credit(&self, last: &Point, wall_ms: i64, instance_ms: i64) -> u64 {
        let Some(mark) = &self.mark else {
            return 0;
        };
        let wall_gap = i128::from(wall_ms) - i128::from(last.wall_ms);
        let instance_gap = i128::from(instance_ms)
            - i128::from(mark.latest_ms)
            - i128::from(mark.credited_since_ms);
        u64::try_from(wall_gap.min(instance_gap).max(0)).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests;
