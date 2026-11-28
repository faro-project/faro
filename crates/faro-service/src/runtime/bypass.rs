//! The bypass check (docs/BLOCKING.md §11, §18 D5): the two layers watching
//! each other. Layer 2 (the block screen) sees the front tab on a blocked
//! host. If layer 1 (the DNS filter) did not block a lookup for that host,
//! or a parent of it, in the last five minutes, something reached the
//! browser around the filter: its own secure DNS, a cached name, a proxy.
//! That is a `FilterBypassed` signal, which is urgent, so the check is
//! strict about false alarms (spike K8):
//!
//! * **Only when layer 1 is known to be running** ([`set_layer1_running`]),
//!   and not for [`SETTLE_MS`] after it started or came back. A layer that
//!   is off is reported as `filter_off`; one cause, one signal
//!   (ARCHITECTURE.md §3.7), so this check stays quiet then.
//! * **Not in the [`SETTLE_MS`] after a list change.** A browser may still
//!   hold a name it resolved before the new list, and the new list may not
//!   have reached layer 1's resolver cache yet.
//! * **A short grace ([`GRACE_MS`])** for layer 1's report to arrive: the
//!   lookup comes before the address bar changes, but the two reports travel
//!   different ways.
//! * **Once per host per hour** ([`RERAISE_MS`]).
//!
//! The check is pure: it takes times from the caller (a monotonic clock, in
//! milliseconds) and returns what to raise. It holds hosts, in memory only,
//! for at most five minutes (an hour for the hosts already raised, to not
//! raise them again), and never writes them anywhere. The signal itself
//! names no site (`TamperSignal::FilterBypassed` has no fields); the host is
//! returned only so the caller can log it at debug level.
//!
//! The inputs, and who feeds them:
//!
//! | Input | Fed by |
//! |---|---|
//! | [`BypassCheck::layer2_saw_blocked`] | the block screen's decision ([`super::screen`]), on every `Browser` from an agent whose host is blocked |
//! | [`BypassCheck::layer1_blocked`] | **not connected yet**: the resolver of #317 (and #318) must call it for every lookup it blocks |
//! | [`BypassCheck::set_layer1_running`] | **not connected yet**: the same, from its filter-on/off state |
//! | [`BypassCheck::list_changed`] | the effective filter changing ([`super::screen`]) |
//!
//! Until `set_layer1_running(true)` is called, [`BypassCheck::poll`] never
//! raises anything.
//!
//! [`set_layer1_running`]: BypassCheck::set_layer1_running

use std::collections::{HashMap, VecDeque};

/// A blocked host layer 2 saw must have a layer 1 block this recent.
pub const LAYER1_WINDOW_MS: u64 = 5 * 60 * 1000;
/// Quiet time after a list change, and after layer 1 starts or returns.
pub const SETTLE_MS: u64 = 2 * 60 * 1000;
/// How long to wait for layer 1's report after layer 2 sees a host.
pub const GRACE_MS: u64 = 10 * 1000;
/// The same host is not raised again for this long.
pub const RERAISE_MS: u64 = 60 * 60 * 1000;

/// Most layer 1 blocks, pending hosts and raised hosts remembered. Past
/// them the oldest layer 1 blocks and raised hosts are forgotten, and new
/// pending hosts are refused, so a flood can't grow memory. (A forgotten
/// layer 1 block can only make a bypass look likelier, so the caps are far
/// above what a person browsing produces.)
const MAX_LAYER1: usize = 4096;
const MAX_PENDING: usize = 64;
const MAX_RAISED: usize = 1024;

/// A host layer 2 saw blocked that layer 1 did not. The caller raises
/// `TamperSignal::FilterBypassed`; the host is for debug logs only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bypass {
    pub host: String,
}

#[derive(Debug, Clone)]
struct Pending {
    host: String,
    seen: u64,
    /// Whether the check was armed when layer 2 saw it.
    armed: bool,
}

/// See the module docs.
#[derive(Debug, Default)]
pub struct BypassCheck {
    /// Layer 1 is running. `false` until it says so.
    running: bool,
    /// When it last became running.
    running_since: Option<u64>,
    /// Blocked lookups, oldest first: `(when, name)`.
    layer1: VecDeque<(u64, String)>,
    list_changed: Option<u64>,
    pending: Vec<Pending>,
    raised: HashMap<String, u64>,
}

/// Lowercase and without the root dot, as the filter names things.
fn norm(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// Whether a blocked lookup for `name` accounts for the browser being on
/// `host`: the same name, or a parent of it.
fn covers(name: &str, host: &str) -> bool {
    host == name
        || host
            .strip_suffix(name)
            .is_some_and(|rest| rest.ends_with('.'))
}

impl BypassCheck {
    pub fn new() -> Self {
        Self::default()
    }

    /// Layer 1 (the DNS filter) is running now, or is not. A start counts
    /// as a quiet period like a list change. Calling it with the state it
    /// already has changes nothing.
    pub fn set_layer1_running(&mut self, running: bool, now: u64) {
        if running && !self.running {
            self.running_since = Some(now);
        }
        if !running {
            self.running_since = None;
        }
        self.running = running;
    }

    /// Layer 1 blocked a lookup for `name` at `now`.
    pub fn layer1_blocked(&mut self, name: &str, now: u64) {
        let name = norm(name);
        if name.is_empty() {
            return;
        }
        // Keep it ordered by time, and bounded.
        if self.layer1.back().is_some_and(|(t, _)| *t > now) {
            // A clock that went back; the entry is placed by its own time.
            let pos = self.layer1.partition_point(|(t, _)| *t <= now);
            self.layer1.insert(pos, (now, name));
        } else {
            self.layer1.push_back((now, name));
        }
        while self.layer1.len() > MAX_LAYER1 {
            self.layer1.pop_front();
        }
    }

    /// The effective block list changed at `now`.
    pub fn list_changed(&mut self, now: u64) {
        self.list_changed = Some(now);
    }

    /// Layer 2 saw the front tab on blocked host `host` at `now`. Called as
    /// often as the agent reports it; the same host is looked at once.
    pub fn layer2_saw_blocked(&mut self, host: &str, now: u64) {
        let host = norm(host);
        if host.is_empty() || self.pending.iter().any(|p| p.host == host) {
            return;
        }
        if self
            .raised
            .get(&host)
            .is_some_and(|at| now.saturating_sub(*at) < RERAISE_MS)
        {
            return;
        }
        if self.pending.len() >= MAX_PENDING {
            return;
        }
        let armed = self.running
            && self
                .running_since
                .is_some_and(|s| now.saturating_sub(s) >= SETTLE_MS);
        self.pending.push(Pending {
            host,
            seen: now,
            armed,
        });
    }

    /// Decide about the hosts whose grace has passed. Call it every few
    /// seconds; it returns the bypasses to raise (each host at most once an
    /// hour).
    pub fn poll(&mut self, now: u64) -> Vec<Bypass> {
        let mut out = Vec::new();
        let mut keep = Vec::new();
        for p in std::mem::take(&mut self.pending) {
            if now.saturating_sub(p.seen) < GRACE_MS {
                keep.push(p);
                continue;
            }
            if self.is_bypass(&p, now) {
                self.raised.insert(p.host.clone(), now);
                out.push(Bypass { host: p.host });
            }
        }
        self.pending = keep;
        self.prune(now);
        out
    }

    fn is_bypass(&self, p: &Pending, now: u64) -> bool {
        if !p.armed || !self.running {
            return false;
        }
        // A list change just before or just after: not a bypass.
        if let Some(c) = self.list_changed {
            if c <= now && c.saturating_add(SETTLE_MS) > p.seen {
                return false;
            }
        }
        let from = p.seen.saturating_sub(LAYER1_WINDOW_MS);
        !self
            .layer1
            .iter()
            .any(|(t, name)| *t >= from && *t <= now && covers(name, &p.host))
    }

    fn prune(&mut self, now: u64) {
        // A pending host may need lookups from 5 minutes before it was seen.
        let oldest_needed = self
            .pending
            .iter()
            .map(|p| p.seen)
            .min()
            .unwrap_or(now)
            .min(now)
            .saturating_sub(LAYER1_WINDOW_MS);
        while self.layer1.front().is_some_and(|(t, _)| *t < oldest_needed) {
            self.layer1.pop_front();
        }
        self.raised
            .retain(|_, at| now.saturating_sub(*at) < RERAISE_MS);
        if self.raised.len() > MAX_RAISED {
            let mut by_age: Vec<_> = self.raised.iter().map(|(h, t)| (*t, h.clone())).collect();
            by_age.sort();
            for (_, h) in by_age.into_iter().take(self.raised.len() - MAX_RAISED) {
                self.raised.remove(&h);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 10_000_000;
    const MIN: u64 = 60_000;

    /// Layer 1 running for long enough to be trusted.
    fn armed() -> BypassCheck {
        let mut c = BypassCheck::new();
        c.set_layer1_running(true, T0 - 10 * MIN);
        c
    }

    fn raised(c: &mut BypassCheck, now: u64) -> Vec<String> {
        c.poll(now).into_iter().map(|b| b.host).collect()
    }

    #[test]
    fn a_blocked_host_layer_1_never_blocked_is_a_bypass() {
        let mut c = armed();
        c.layer2_saw_blocked("example.com", T0);
        assert!(raised(&mut c, T0 + GRACE_MS - 1).is_empty(), "grace first");
        assert_eq!(raised(&mut c, T0 + GRACE_MS), vec!["example.com"]);
    }

    #[test]
    fn a_layer_1_block_within_five_minutes_clears_it() {
        let mut c = armed();
        c.layer1_blocked("example.com", T0 - 4 * MIN);
        c.layer2_saw_blocked("example.com", T0);
        assert!(raised(&mut c, T0 + MIN).is_empty());
    }

    #[test]
    fn a_layer_1_block_older_than_five_minutes_does_not() {
        let mut c = armed();
        c.layer1_blocked("example.com", T0 - 6 * MIN);
        c.layer2_saw_blocked("example.com", T0);
        assert_eq!(raised(&mut c, T0 + MIN), vec!["example.com"]);
    }

    #[test]
    fn layer_1_may_report_just_after_layer_2() {
        let mut c = armed();
        c.layer2_saw_blocked("example.com", T0);
        c.layer1_blocked("example.com", T0 + 3_000);
        assert!(raised(&mut c, T0 + MIN).is_empty());
    }

    #[test]
    fn a_parent_covers_its_subdomains_but_not_the_other_way_round() {
        let mut c = armed();
        c.layer1_blocked("example.com", T0 - MIN);
        c.layer2_saw_blocked("www.shop.example.com", T0);
        assert!(raised(&mut c, T0 + MIN).is_empty());

        let mut c = armed();
        c.layer1_blocked("www.example.com", T0 - MIN);
        c.layer2_saw_blocked("example.com", T0);
        assert_eq!(raised(&mut c, T0 + MIN), vec!["example.com"]);
    }

    #[test]
    fn a_name_only_ending_the_same_is_not_a_parent() {
        let mut c = armed();
        c.layer1_blocked("ample.com", T0 - MIN);
        c.layer2_saw_blocked("example.com", T0);
        assert_eq!(raised(&mut c, T0 + MIN), vec!["example.com"]);
    }

    #[test]
    fn case_and_the_root_dot_do_not_matter() {
        let mut c = armed();
        c.layer1_blocked("Example.COM.", T0 - MIN);
        c.layer2_saw_blocked("WWW.example.com", T0);
        assert!(raised(&mut c, T0 + MIN).is_empty());
    }

    #[test]
    fn the_two_minutes_after_a_list_change_are_quiet() {
        let mut c = armed();
        c.list_changed(T0 - MIN);
        c.layer2_saw_blocked("example.com", T0);
        assert!(raised(&mut c, T0 + MIN).is_empty());
        // A site seen well after the quiet period is checked.
        c.layer2_saw_blocked("other.example", T0 + 3 * MIN);
        assert_eq!(raised(&mut c, T0 + 4 * MIN), vec!["other.example"]);
    }

    #[test]
    fn a_list_change_right_after_the_sighting_is_quiet_too() {
        let mut c = armed();
        c.layer2_saw_blocked("example.com", T0);
        c.list_changed(T0 + 5_000);
        assert!(raised(&mut c, T0 + MIN).is_empty());
    }

    #[test]
    fn an_old_list_change_does_not_matter() {
        let mut c = armed();
        c.list_changed(T0 - 3 * MIN);
        c.layer2_saw_blocked("example.com", T0);
        assert_eq!(raised(&mut c, T0 + MIN), vec!["example.com"]);
    }

    #[test]
    fn nothing_is_raised_until_layer_1_says_it_is_running() {
        let mut c = BypassCheck::new();
        c.layer2_saw_blocked("example.com", T0);
        assert!(raised(&mut c, T0 + MIN).is_empty());
    }

    #[test]
    fn nothing_is_raised_while_layer_1_is_off() {
        let mut c = armed();
        c.set_layer1_running(false, T0 - 5_000);
        c.layer2_saw_blocked("example.com", T0);
        assert!(raised(&mut c, T0 + MIN).is_empty());
    }

    #[test]
    fn layer_1_going_off_before_the_decision_silences_it() {
        let mut c = armed();
        c.layer2_saw_blocked("example.com", T0);
        c.set_layer1_running(false, T0 + 1_000);
        assert!(raised(&mut c, T0 + MIN).is_empty());
    }

    #[test]
    fn a_layer_1_that_just_started_is_given_time_to_settle() {
        let mut c = BypassCheck::new();
        c.set_layer1_running(true, T0 - MIN);
        c.layer2_saw_blocked("example.com", T0);
        assert!(raised(&mut c, T0 + MIN).is_empty());
        // After it has been up for two minutes it counts.
        c.layer2_saw_blocked("example.com", T0 + 2 * MIN);
        assert_eq!(raised(&mut c, T0 + 3 * MIN), vec!["example.com"]);
    }

    #[test]
    fn saying_running_twice_does_not_restart_the_settling() {
        let mut c = BypassCheck::new();
        c.set_layer1_running(true, T0 - 10 * MIN);
        c.set_layer1_running(true, T0 - MIN);
        c.layer2_saw_blocked("example.com", T0);
        assert_eq!(raised(&mut c, T0 + MIN), vec!["example.com"]);
    }

    #[test]
    fn the_same_host_is_not_raised_again_within_an_hour() {
        let mut c = armed();
        c.layer2_saw_blocked("example.com", T0);
        assert_eq!(raised(&mut c, T0 + MIN).len(), 1);
        // The agent keeps reporting it.
        for i in 1..50 {
            c.layer2_saw_blocked("example.com", T0 + MIN + i * 1_000);
            assert!(raised(&mut c, T0 + 2 * MIN + i * 1_000).is_empty());
        }
        c.layer2_saw_blocked("example.com", T0 + 59 * MIN);
        assert!(raised(&mut c, T0 + 59 * MIN + MIN / 2).is_empty());
        // An hour after the raise it can be raised again.
        c.layer2_saw_blocked("example.com", T0 + 62 * MIN);
        assert_eq!(raised(&mut c, T0 + 63 * MIN), vec!["example.com"]);
    }

    #[test]
    fn different_hosts_are_raised_separately() {
        let mut c = armed();
        c.layer2_saw_blocked("a.example", T0);
        c.layer2_saw_blocked("b.example", T0 + 1_000);
        let mut got = raised(&mut c, T0 + MIN);
        got.sort();
        assert_eq!(got, vec!["a.example", "b.example"]);
    }

    #[test]
    fn a_host_seen_again_while_pending_is_one_check() {
        let mut c = armed();
        for i in 0..20 {
            c.layer2_saw_blocked("example.com", T0 + i * 500);
        }
        assert_eq!(raised(&mut c, T0 + MIN).len(), 1);
    }

    #[test]
    fn memory_is_bounded() {
        let mut c = armed();
        for i in 0..(MAX_LAYER1 as u64 * 2) {
            c.layer1_blocked(&format!("h{i}.example"), T0 + i);
        }
        assert!(c.layer1.len() <= MAX_LAYER1);
        for i in 0..(MAX_PENDING as u64 * 3) {
            c.layer2_saw_blocked(&format!("p{i}.example"), T0 + i);
        }
        assert!(c.pending.len() <= MAX_PENDING);
        let _ = c.poll(T0 + 10 * MIN);
        assert!(c.raised.len() <= MAX_RAISED);
        // Old layer 1 entries go once nothing needs them.
        let _ = c.poll(T0 + 20 * MIN);
        assert!(c.layer1.is_empty());
    }

    #[test]
    fn a_clock_that_goes_back_does_not_panic_or_raise() {
        let mut c = armed();
        c.layer1_blocked("example.com", T0);
        c.layer1_blocked("other.example", T0 - 5 * MIN);
        c.layer2_saw_blocked("example.com", T0 - MIN);
        assert!(raised(&mut c, T0 - MIN).is_empty());
        assert!(raised(&mut c, T0 + MIN).is_empty());
    }
}
