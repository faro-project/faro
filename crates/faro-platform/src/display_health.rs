//! Displays that keep failing to capture while the others work
//! (ARCHITECTURE.md §3.7, `capture_failing`).
//!
//! A capture of several displays succeeds when at least one display gives
//! a frame: frames from the working displays are more useful than a
//! blanket failure caused by one flaky monitor. But then a display whose
//! capture fails every time would never be seen by anyone, and the service
//! would count every capture as a success. So the platform's capture
//! records each partial round here, and its tamper source reports a
//! display that has failed [`DISPLAY_FAIL_AFTER`] captures in a row as
//! `capture_failing` for one display, which allies can tell from the whole
//! screen being lost.
//!
//! Capture and tamper are separate objects in an `AgentPlatform`, so the
//! platform creates one [`DisplayHealth`] and hands a clone to each.
//!
//! It also says when that is over: when every display it reported gives
//! frames again or is gone ([`DisplayHealth::take_restored`]). Where the
//! platform can't tell which displays there are, none counts as gone
//! ([`Round::partial`]), and where it knows them only by their order, one
//! can't be taken for another ([`Round::by_order`]). A new agent
//! doesn't know what the one before it reported, so the first time it sees
//! that nothing is wrong it says so too. The service passes that on only
//! where allies were told of one.
//!
//! The macOS, Windows and Linux platforms all use this.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use faro_proto::body::TamperSignal;

/// Consecutive captures a display may fail, while others succeed, before
/// it is reported as failing.
pub const DISPLAY_FAIL_AFTER: u32 = 3;

#[derive(Debug, Default)]
struct HealthState {
    /// Consecutive failed captures per display.
    failing: HashMap<u32, u32>,
    /// Displays already reported, until they capture again or go away.
    reported: HashSet<u32>,
    /// Something was said, or is about to be: that a display fails, or that
    /// none does.
    spoke: bool,
    /// Every reported display is back, and that hasn't been said yet.
    back: bool,
    /// The most displays a round has had since one of them was reported, or
    /// is about to be; else those of the last round. See [`Round::by_order`].
    most: usize,
}

/// One round of captures in which at least one display captured.
#[derive(Debug, Clone, Copy, Default)]
pub struct Round<'a> {
    /// The displays that gave a frame.
    pub ok: &'a [u32],
    /// The displays that should have, and didn't.
    pub failed: &'a [u32],
    /// Displays that are there and weren't asked (switched off): what was
    /// known of them stands.
    pub unasked: &'a [u32],
    /// There may be displays that this round knows nothing of. So it can't
    /// say that all is well, and a display in none of the lists may still be
    /// there: what was known of it stands, as if it were in `unasked`.
    pub partial: bool,
    /// The ids are only the displays' places in some list, which can be
    /// another one in a later round: display 1 may then be what display 2
    /// was. So the picture of one says nothing about a reported one. What
    /// was reported is over, all of it at once, when every display of a
    /// round gives a frame; if the round is `partial`, only when there are
    /// at least as many as there were at any time since the report.
    pub by_order: bool,
}

/// Shared between a platform's capture (writer) and its tamper source
/// (reader). Edge-triggered: a display is reported once, and again only
/// after it has captured successfully.
#[derive(Debug, Clone, Default)]
pub struct DisplayHealth(Arc<Mutex<HealthState>>);

impl DisplayHealth {
    /// One round in which at least one display captured. `ok` and `failed`
    /// are display ids; displays in neither (unplugged) are forgotten.
    pub fn record(&self, ok: &[u32], failed: &[u32]) {
        self.record_round(Round {
            ok,
            failed,
            ..Round::default()
        });
    }

    /// [`Self::record`] for a platform that can say more about the round.
    pub fn record_round(&self, round: Round<'_>) {
        let Round {
            ok,
            failed,
            unasked,
            partial,
            by_order,
        } = round;
        if ok.is_empty() {
            // Nothing captured at all: that is an error the caller already
            // reports; it says nothing about one display.
            return;
        }
        let mut st = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let named = |id: &u32| ok.contains(id) || failed.contains(id) || unasked.contains(id);
        let gone = |id: &u32| !partial && !named(id);
        let was_reported = !st.reported.is_empty();
        let off = was_reported || st.failing.values().any(|n| *n >= DISPLAY_FAIL_AFTER);
        let asked = ok.len() + failed.len() + unasked.len();
        st.most = if off { st.most.max(asked) } else { asked };
        st.failing.retain(|id, _| !gone(id));
        for id in ok {
            st.failing.remove(id);
        }
        if by_order {
            if ok.len() == asked && (!partial || asked >= st.most) {
                st.reported.clear();
            }
        } else {
            st.reported.retain(|id| !gone(id) && !ok.contains(id));
        }
        for id in failed {
            let n = st.failing.entry(*id).or_insert(0);
            *n = n.saturating_add(1);
        }
        let all_well = st.failing.is_empty() && unasked.is_empty() && !partial;
        if st.reported.is_empty() && (was_reported || !st.spoke && all_well) {
            st.back = true;
            st.spoke = true;
        }
    }

    /// Displays that have just reached [`DISPLAY_FAIL_AFTER`] consecutive
    /// failures, as `(display id, failures in a row)`, once each.
    pub fn take_edges(&self) -> Vec<(u32, u32)> {
        let mut st = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<(u32, u32)> = st
            .failing
            .iter()
            .filter(|(id, n)| **n >= DISPLAY_FAIL_AFTER && !st.reported.contains(id))
            .map(|(id, n)| (*id, *n))
            .collect();
        out.sort_unstable();
        for (id, _) in &out {
            st.reported.insert(*id);
            st.spoke = true;
            // Another one is failing now: not all is well after all.
            st.back = false;
        }
        out
    }

    /// [`Self::take_edges`] as the signals an agent sends: `capture_failing`
    /// for one display. Which one is not said (PROTOCOL.md §3.3).
    pub fn take_signals(&self) -> Vec<TamperSignal> {
        self.take_edges()
            .into_iter()
            .map(|(_, consecutive_failures)| TamperSignal::CaptureFailing {
                consecutive_failures,
                one_display: true,
            })
            .collect()
    }

    /// The end of what [`Self::take_signals`] gave, once: every display that
    /// was reported gives frames again or is gone. One of several coming
    /// back is not said, since allies aren't told how many there are. Call it
    /// after `take_signals`.
    pub fn take_restored(&self) -> Vec<TamperSignal> {
        let mut st = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if std::mem::take(&mut st.back) {
            vec![TamperSignal::CaptureFailing {
                consecutive_failures: 0,
                one_display: true,
            }]
        } else {
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_display_that_keeps_failing_is_reported_once() {
        let h = DisplayHealth::default();
        for _ in 0..DISPLAY_FAIL_AFTER - 1 {
            h.record(&[1], &[2]);
        }
        assert!(h.take_edges().is_empty(), "not yet");
        h.record(&[1], &[2]);
        assert_eq!(h.take_edges(), vec![(2, DISPLAY_FAIL_AFTER)]);
        h.record(&[1], &[2]);
        assert!(h.take_edges().is_empty(), "edge-triggered");
        h.record(&[1, 2], &[]);
        for _ in 0..DISPLAY_FAIL_AFTER {
            h.record(&[1], &[2]);
        }
        assert_eq!(h.take_edges().len(), 1, "re-armed after a success");
    }

    #[test]
    fn failures_must_be_consecutive_and_total_failure_is_not_counted() {
        let h = DisplayHealth::default();
        h.record(&[1], &[2]);
        h.record(&[1], &[2]);
        h.record(&[1, 2], &[]);
        h.record(&[1], &[2]);
        assert!(h.take_edges().is_empty());
        for _ in 0..10 {
            h.record(&[], &[1, 2]);
        }
        assert!(h.take_edges().is_empty());
        // An unplugged display is forgotten.
        h.record(&[1], &[2]);
        h.record(&[1], &[]);
        h.record(&[1], &[2]);
        assert!(h.take_edges().is_empty());
    }

    /// Capture rounds, and whether what came of them is "off" or "back on".
    fn told(h: &DisplayHealth, rounds: u32, ok: &[u32], failed: &[u32]) -> (usize, usize) {
        for _ in 0..rounds {
            h.record(ok, failed);
        }
        let off = h.take_signals().len();
        (off, h.take_restored().len())
    }

    #[test]
    fn a_reported_display_that_is_back_or_gone_is_said_once() {
        for (ok, how) in [(&[1, 2][..], "gives frames"), (&[1][..], "unplugged")] {
            let h = DisplayHealth::default();
            assert_eq!(told(&h, DISPLAY_FAIL_AFTER, &[1], &[2]), (1, 0));
            assert_eq!(told(&h, 5, &[1], &[2]), (0, 0));
            assert_eq!(told(&h, 1, ok, &[]), (0, 1), "{how}");
            assert_eq!(told(&h, 5, ok, &[]), (0, 0));
            assert_eq!(told(&h, DISPLAY_FAIL_AFTER, &[1], &[2]), (1, 0));
            assert_eq!(told(&h, 1, ok, &[]), (0, 1));
        }
    }

    #[test]
    fn back_only_when_all_of_them_are() {
        let h = DisplayHealth::default();
        assert_eq!(told(&h, DISPLAY_FAIL_AFTER, &[1], &[2, 3]), (2, 0));
        assert_eq!(told(&h, 1, &[1, 2], &[3]), (0, 0));
        assert_eq!(told(&h, 1, &[1, 2, 3], &[]), (0, 1));
        // Back, and off again before anyone asked: the last word is "off".
        assert_eq!(told(&h, DISPLAY_FAIL_AFTER, &[1], &[2]), (1, 0));
        h.record(&[1, 2], &[]);
        assert_eq!(told(&h, DISPLAY_FAIL_AFTER, &[1], &[3]), (1, 0));
    }

    #[test]
    fn a_new_agent_says_once_that_nothing_is_wrong() {
        let h = DisplayHealth::default();
        // Not while a display fails, nor when not all is known.
        assert_eq!(told(&h, 1, &[1], &[2]), (0, 0));
        h.record_round(Round {
            ok: &[1],
            partial: true,
            ..Round::default()
        });
        h.record_round(Round {
            ok: &[1],
            unasked: &[2],
            ..Round::default()
        });
        assert_eq!(h.take_restored(), []);
        assert_eq!(told(&h, 1, &[1, 2], &[]), (0, 1));
        assert_eq!(told(&h, 5, &[1, 2], &[]), (0, 0));
    }

    #[test]
    fn a_display_that_is_switched_off_stays_as_it_was() {
        let h = DisplayHealth::default();
        assert_eq!(told(&h, DISPLAY_FAIL_AFTER, &[1], &[2]), (1, 0));
        let dark = Round {
            ok: &[1],
            unasked: &[2],
            ..Round::default()
        };
        h.record_round(dark);
        assert_eq!((h.take_signals(), h.take_restored()), (vec![], vec![]));
        assert_eq!(told(&h, 5, &[1], &[2]), (0, 0), "still the same report");
        assert_eq!(told(&h, 1, &[1, 2], &[]), (0, 1));
    }

    #[test]
    fn a_display_the_round_may_not_know_of_is_neither_gone_nor_back() {
        let partial = |ok, failed| Round {
            ok,
            failed,
            partial: true,
            ..Round::default()
        };
        let known = Round {
            ok: &[1],
            ..Round::default()
        };
        // It is over when the display gives a frame, or when all displays
        // are known and it isn't one of them.
        for over in [partial(&[1, 2], &[]), known] {
            let h = DisplayHealth::default();
            for _ in 0..DISPLAY_FAIL_AFTER {
                h.record_round(partial(&[1], &[2]));
            }
            assert_eq!(h.take_signals().len(), 1);
            h.record_round(partial(&[1], &[]));
            assert_eq!((h.take_signals(), h.take_restored()), (vec![], vec![]));
            h.record_round(over);
            assert_eq!(h.take_restored().len(), 1, "{over:?}");
        }
    }

    #[test]
    fn displays_known_by_their_order_are_back_only_all_together() {
        let round = |ok, failed, partial| Round {
            ok,
            failed,
            partial,
            by_order: true,
            ..Round::default()
        };
        let reported = || {
            let h = DisplayHealth::default();
            for _ in 0..DISPLAY_FAIL_AFTER {
                h.record_round(round(&[2], &[1], true));
            }
            assert_eq!(h.take_signals().len(), 1);
            h
        };
        let back = |h: &DisplayHealth, r| {
            h.record_round(r);
            h.take_restored().len()
        };
        let h = reported();
        // The other one, now first; then both, in the other order.
        assert_eq!(back(&h, round(&[1], &[], true)), 0);
        assert_eq!(back(&h, round(&[1], &[2], true)), 0);
        assert_eq!(back(&h, round(&[1, 2], &[], true)), 1);
        // A third came meanwhile: two are no longer all of them.
        let h = reported();
        assert_eq!(back(&h, round(&[1, 2], &[3], true)), 0);
        assert_eq!(back(&h, round(&[1, 2], &[], true)), 0);
        assert_eq!(back(&h, round(&[1, 2, 3], &[], true)), 1);
        // How many there were before the report doesn't count.
        let h = DisplayHealth::default();
        h.record_round(round(&[1, 2, 3], &[], true));
        for _ in 0..DISPLAY_FAIL_AFTER {
            h.record_round(round(&[2], &[1], true));
        }
        assert_eq!(h.take_signals().len(), 1);
        assert_eq!(back(&h, round(&[1, 2], &[], true)), 1);
        // The other one alone in the round before the report is taken: that
        // there were two is not forgotten.
        let h = DisplayHealth::default();
        for _ in 0..DISPLAY_FAIL_AFTER {
            h.record_round(round(&[1], &[2], true));
        }
        h.record_round(round(&[1], &[], true));
        assert_eq!(h.take_signals().len(), 1);
        assert_eq!(back(&h, round(&[1], &[], true)), 0);
        // Where the round knows of all there are, fewer will do.
        let h = reported();
        assert_eq!(back(&h, round(&[1], &[7], false)), 0);
        assert_eq!(back(&h, round(&[1], &[], false)), 1);
    }

    #[test]
    fn clones_share_the_state() {
        let capture = DisplayHealth::default();
        let tamper = capture.clone();
        for _ in 0..DISPLAY_FAIL_AFTER {
            capture.record(&[1], &[7]);
        }
        assert_eq!(
            tamper.take_signals(),
            vec![TamperSignal::CaptureFailing {
                consecutive_failures: DISPLAY_FAIL_AFTER,
                one_display: true,
            }]
        );
    }
}
