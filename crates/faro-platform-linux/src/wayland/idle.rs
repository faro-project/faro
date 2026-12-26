//! From a compositor's "idle" and "in use again" to how long nobody has
//! touched the computer.
//!
//! A compositor says that a seat has been idle for the time asked for, and
//! says so once. Counting on from there would trust it to say when that
//! ends, and KWin 5.27 doesn't always: while a window holds an idle
//! inhibitor (a video player does), a notification that is already idle
//! hears of no input (`IdleDetector::activity` in its source). Any program
//! can open such a window ten seconds after the last key press, and the idle
//! time would grow for ever.
//!
//! So each "idle" is followed by a new question ([`IdleRule::due`]). One
//! that isn't answered in time means input, or an inhibitor, or a compositor
//! that hangs, and the idle time is not known any more.
//!
//! This bounds the fault, and doesn't close it. An answer may come up to
//! [`GRACE`] late, and KWin counts anew when an inhibitor goes: one that is
//! there for less than that at the start of a question hides the input made
//! meanwhile, if nobody touches anything in the ten seconds after it. The
//! idle time of an unlocked session only makes captures rarer.

use std::time::{Duration, Instant};

/// The idle time asked for, each time. Below it the idle time is 0.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// How much later than [`TIMEOUT`] the answer may come.
pub const GRACE: Duration = Duration::from_secs(5);

/// What the answers add up to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdleRule {
    timeout: Duration,
    grace: Duration,
    /// Nobody has touched anything since.
    since: Option<Instant>,
    /// When the question that is open was asked.
    asked: Option<Instant>,
}

impl IdleRule {
    pub fn new(timeout: Duration, grace: Duration) -> IdleRule {
        IdleRule {
            timeout,
            grace,
            since: None,
            asked: None,
        }
    }

    /// Whether to ask the compositor to say when the seat has been idle for
    /// the timeout. The caller asks, and then this is false until the answer.
    pub fn due(&mut self, now: Instant) -> bool {
        let due = self.asked.is_none();
        if due {
            self.asked = Some(now);
        }
        due
    }

    /// The question that is open was answered: idle for the timeout.
    pub fn idled(&mut self, now: Instant) {
        self.since = self
            .since(now)
            .or_else(|| now.checked_sub(self.timeout))
            .or(Some(now));
        self.asked = None;
    }

    /// Any notification says there was input.
    pub fn resumed(&mut self) {
        self.since = None;
    }

    fn since(&self, now: Instant) -> Option<Instant> {
        let late = self
            .asked
            .is_some_and(|at| now.saturating_duration_since(at) > self.timeout + self.grace);
        self.since.filter(|_| !late)
    }

    /// How long the seat has been idle.
    pub fn idle(&self, now: Instant) -> Duration {
        self.since(now)
            .map_or(Duration::ZERO, |s| now.saturating_duration_since(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    #[test]
    fn idle_time_grows_from_the_last_input() {
        let t = Instant::now();
        let mut r = IdleRule::new(TIMEOUT, GRACE);
        assert!(r.due(t));
        assert!(!r.due(t), "one question at a time");
        // Input until second 20: the compositor starts its count again.
        assert_eq!(r.idle(t + secs(25)), secs(0));
        r.idled(t + secs(30));
        assert_eq!(r.idle(t + secs(30)), secs(10));
        assert_eq!(r.idle(t + secs(35)), secs(15));
        // Each answer is followed by the next question.
        for s in (30..600).step_by(10) {
            assert!(r.due(t + secs(s)));
            r.idled(t + secs(s + 10));
        }
        assert_eq!(r.idle(t + secs(600)), secs(580));
        r.resumed();
        assert_eq!(r.idle(t + secs(600)), secs(0));
        r.idled(t + secs(700));
        assert_eq!(r.idle(t + secs(700)), secs(10));
    }

    #[test]
    fn an_idle_time_nobody_repeats_is_forgotten() {
        let t = Instant::now();
        let mut r = IdleRule::new(TIMEOUT, GRACE);
        r.due(t);
        r.idled(t + secs(10));
        r.due(t + secs(10));
        assert_eq!(r.idle(t + secs(25)), secs(25));
        // An inhibitor keeps the second answer back, and the input after it.
        assert_eq!(r.idle(t + secs(26)), secs(0));
        // It is gone, and nobody was there for ten seconds.
        r.idled(t + secs(500));
        assert_eq!(r.idle(t + secs(500)), secs(10));
    }
}
