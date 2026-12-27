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
        if ok.is_empty() {
            // Nothing captured at all: that is an error the caller already
            // reports; it says nothing about one display.
            return;
        }
        let mut st = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let gone = |id: &u32| !ok.contains(id) && !failed.contains(id);
        st.failing.retain(|id, _| !gone(id));
        st.reported.retain(|id| !gone(id));
        for id in ok {
            st.failing.remove(id);
            st.reported.remove(id);
        }
        for id in failed {
            let n = st.failing.entry(*id).or_insert(0);
            *n = n.saturating_add(1);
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
