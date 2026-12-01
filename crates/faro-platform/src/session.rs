//! Turning successive session observations into [`SessionChange`] edges.
//!
//! The macOS and Windows agents poll the session's lock, display and sleep
//! state every tick rather than subscribing to notifications (see each
//! crate's `session` module for why and for how they read it). This is the
//! part they share: what one observation holds, and which changes two
//! observations mean.
//!
//! System sleep is inferred from two clocks, one that counts while the
//! machine sleeps and one that doesn't. Their difference is the total time
//! asleep since boot ([`SessionSnapshot::slept`]); if it grew by at least
//! [`SLEEP_DETECTION_THRESHOLD`] between two polls, the machine slept in
//! between.

use std::time::Duration;

use crate::SessionChange;

/// Growth in accumulated sleep time between polls that counts as a system
/// sleep. The two clocks are not read atomically and may tick at different
/// resolutions, so tiny differences are noise; real sleeps last seconds at
/// least.
pub const SLEEP_DETECTION_THRESHOLD: Duration = Duration::from_secs(2);

/// One observation of the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionSnapshot {
    pub locked: bool,
    pub display_asleep: bool,
    /// Total time the system has spent asleep since boot.
    pub slept: Duration,
}

/// Changes between two snapshots, in the order they most plausibly happened.
///
/// "Going down" edges (`Locked`, `DisplaySleep`) come first, then a system
/// sleep/wake pair if one happened in between, then "coming up" edges
/// (`Unlocked`, `DisplayWake`). This matches the usual sequence of a
/// computer that locks and dims before sleeping and unlocks after waking.
/// A transition that reverts entirely between two snapshots (lock and
/// unlock within one poll) is not reported.
pub fn diff(prev: &SessionSnapshot, next: &SessionSnapshot) -> Vec<SessionChange> {
    let mut out = Vec::new();
    if !prev.locked && next.locked {
        out.push(SessionChange::Locked);
    }
    if !prev.display_asleep && next.display_asleep {
        out.push(SessionChange::DisplaySleep);
    }
    if next.slept.saturating_sub(prev.slept) >= SLEEP_DETECTION_THRESHOLD {
        out.push(SessionChange::SystemSleep);
        out.push(SessionChange::SystemWake);
    }
    if prev.locked && !next.locked {
        out.push(SessionChange::Unlocked);
    }
    if prev.display_asleep && !next.display_asleep {
        out.push(SessionChange::DisplayWake);
    }
    out
}

/// The last snapshot, so each change is reported once.
#[derive(Debug, Clone)]
pub struct SessionWatch {
    last: SessionSnapshot,
}

impl SessionWatch {
    /// Start from `baseline`, so the first [`Self::observe`] reports only
    /// what changed after it.
    pub fn new(baseline: SessionSnapshot) -> Self {
        SessionWatch { last: baseline }
    }

    /// The changes since the last snapshot; `next` becomes the baseline.
    pub fn observe(&mut self, next: SessionSnapshot) -> Vec<SessionChange> {
        let changes = diff(&self.last, &next);
        self.last = next;
        changes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SessionChange::*;

    fn snap(locked: bool, display_asleep: bool, slept_s: u64) -> SessionSnapshot {
        SessionSnapshot {
            locked,
            display_asleep,
            slept: Duration::from_secs(slept_s),
        }
    }

    #[test]
    fn no_change_no_events() {
        let s = snap(false, false, 10);
        assert!(diff(&s, &s).is_empty());
        let l = snap(true, true, 10);
        assert!(diff(&l, &l).is_empty());
    }

    #[test]
    fn single_edges() {
        assert_eq!(
            diff(&snap(false, false, 0), &snap(true, false, 0)),
            vec![Locked]
        );
        assert_eq!(
            diff(&snap(true, false, 0), &snap(false, false, 0)),
            vec![Unlocked]
        );
        assert_eq!(
            diff(&snap(false, false, 0), &snap(false, true, 0)),
            vec![DisplaySleep]
        );
        assert_eq!(
            diff(&snap(false, true, 0), &snap(false, false, 0)),
            vec![DisplayWake]
        );
    }

    #[test]
    fn sleep_gap_orders_down_then_sleep_then_up() {
        // Unlocked and awake → (slept 1h) → locked, display awake again.
        assert_eq!(
            diff(&snap(false, false, 5), &snap(true, false, 3605)),
            vec![Locked, SystemSleep, SystemWake]
        );
        // Locked with display off → (slept) → unlocked and awake.
        assert_eq!(
            diff(&snap(true, true, 0), &snap(false, false, 600)),
            vec![SystemSleep, SystemWake, Unlocked, DisplayWake]
        );
    }

    #[test]
    fn sleep_threshold_filters_clock_noise() {
        let a = SessionSnapshot {
            locked: false,
            display_asleep: false,
            slept: Duration::from_millis(1000),
        };
        let mut b = a;
        b.slept = Duration::from_millis(2999);
        assert!(diff(&a, &b).is_empty());
        b.slept = Duration::from_millis(3000);
        assert_eq!(diff(&a, &b), vec![SystemSleep, SystemWake]);
        assert!(diff(&snap(false, false, 1), &snap(false, false, 2)).is_empty());
    }

    #[test]
    fn sleep_clock_going_backwards_is_ignored() {
        // Should never happen, but must not underflow or emit events.
        assert!(diff(&snap(false, false, 100), &snap(false, false, 0)).is_empty());
    }

    #[test]
    fn observe_is_edge_triggered() {
        let mut w = SessionWatch::new(snap(false, false, 0));
        assert_eq!(w.observe(snap(true, false, 0)), vec![Locked]);
        assert!(w.observe(snap(true, false, 0)).is_empty(), "once");
        assert_eq!(w.observe(snap(false, false, 0)), vec![Unlocked]);
    }
}
