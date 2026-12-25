//! How far an agent's word that its session is locked is believed.
//!
//! Capture pauses on that word, so it must not pause for a screen that is
//! in use. What gives a false lock away is input: a locked screen is one
//! nobody types at. The agent reports the idle time with the lock, at every
//! change and at least once a minute (`resend_interval`), so in a **real**
//! lock each report shows an idle time as long as the lock itself. Time
//! that no report covers in that way is *unproven*. Past
//! [`unproven_max_ms`] of it the lock is not believed and capture goes on.
//!
//! * **An unlock forgives nothing.** Otherwise a lock let go for a second
//!   every ten minutes would pause capture for good. What was unproven stays
//!   on the account, and awake, unlocked time pays it off at one part in
//!   [`FORGIVEN_PER`]: a false lock can hide at most a fifth of the time.
//! * **Real idle time clears it:** the session was idle for the idle
//!   threshold (5 minutes).
//! * **A real lock costs nothing that matters.** Up to a minute of it is
//!   unproven when it ends (since the last report), and is forgiven after
//!   four minutes of use. Even on a full account it is believed again with
//!   the first report that shows nobody has touched anything since it began.
//! * **Where the agent can't tell the idle time** it says 0, and every lock
//!   is unproven from its start: believed for [`unproven_max_ms`], and less
//!   if there were others before it.
//!
//! No clocks here: the core passes in the awake time that went by.

/// Awake, unlocked time that forgives one part of unproven lock.
pub(super) const FORGIVEN_PER: u64 = 4;
/// How far the idle time may lag behind the lock in a report that proves it:
/// a hand on the mouse after the lock began, an idle time that is only known
/// after ten seconds, two clocks read apart.
const LAG_MS: u64 = 15_000;

/// How much unproven time is believed: twice the idle threshold and a
/// minute, at least ten minutes.
pub(super) fn unproven_max_ms(idle_threshold_secs: u64) -> u64 {
    idle_threshold_secs
        .saturating_mul(2_000)
        .saturating_add(60_000)
        .max(600_000)
}

/// The account of one session's locks.
#[derive(Debug, Clone, Default)]
pub(super) struct LockClaim {
    claimed: bool,
    /// Awake time this claim has lasted.
    held_ms: u64,
    /// The part of it no report has shown to be free of input.
    unproven_ms: u64,
    /// The last report showed no input since the claim began.
    proven: bool,
    /// The last report showed an idle session.
    idle: bool,
    /// Unproven time of earlier claims that is not forgiven yet.
    owed_ms: u64,
}

impl LockClaim {
    fn claim(&mut self, locked: bool) {
        if locked == self.claimed {
            return;
        }
        self.claimed = locked;
        self.owed_ms = self.owed_ms.saturating_add(self.unproven_ms);
        self.held_ms = 0;
        self.unproven_ms = 0;
        self.proven = false;
    }

    /// The agent says the session was just locked or unlocked. Unlocking
    /// takes input.
    pub fn changed(&mut self, locked: bool) {
        self.claim(locked);
        if !locked {
            self.idle = false;
        }
    }

    /// The agent says how the session is.
    pub fn report(&mut self, locked: bool, idle_secs: u64, idle_threshold_secs: u64) {
        self.claim(locked);
        let idle_ms = idle_secs.saturating_mul(1_000);
        self.idle = idle_secs >= idle_threshold_secs;
        if self.idle {
            self.owed_ms = 0;
            self.unproven_ms = 0;
        }
        if locked {
            let kept_pace = idle_ms.saturating_add(LAG_MS) >= self.held_ms;
            // A lock a few seconds old proves nothing yet.
            self.proven = kept_pace && self.held_ms >= LAG_MS && idle_ms >= LAG_MS;
            if kept_pace {
                self.unproven_ms = self.unproven_ms.min(self.held_ms.saturating_sub(idle_ms));
            }
        }
    }

    /// `awake_ms` went by.
    pub fn pass(&mut self, awake_ms: u64) {
        if !self.claimed {
            self.owed_ms = self.owed_ms.saturating_sub(awake_ms / FORGIVEN_PER);
            return;
        }
        self.held_ms = self.held_ms.saturating_add(awake_ms);
        if !self.idle {
            self.unproven_ms = self.unproven_ms.saturating_add(awake_ms);
        }
    }

    /// Whether the session counts as locked.
    pub fn believed(&self, idle_threshold_secs: u64) -> bool {
        self.claimed
            && (self.idle
                || self.proven
                || self.unproven_ms() <= unproven_max_ms(idle_threshold_secs))
    }

    pub fn claimed(&self) -> bool {
        self.claimed
    }

    /// Unproven time that is not forgiven, for the log.
    pub fn unproven_ms(&self) -> u64 {
        self.owed_ms.saturating_add(self.unproven_ms)
    }

    /// The agent is gone, or another one speaks for the same session: it
    /// starts unlocked, and the account stays.
    pub fn agent_left(&mut self) {
        self.changed(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const THRESHOLD: u64 = 300;
    const MINUTE: u64 = 60_000;

    /// An agent as real ones are: a report at each change and each minute.
    #[derive(Default)]
    struct Agent {
        claim: LockClaim,
        since_report: u64,
        idle_ms: u64,
        /// Time locked and believed, and locked in all.
        believed_ms: u64,
        locked_ms: u64,
    }

    impl Agent {
        fn report(&mut self, locked: bool) {
            self.since_report = 0;
            self.claim.report(locked, self.idle_ms / 1_000, THRESHOLD);
        }

        fn lock(&mut self, locked: bool) {
            self.claim.changed(locked);
            self.report(locked);
        }

        /// `ms` go by, with or without input.
        fn live(&mut self, ms: u64, input: bool) {
            for _ in 0..ms / 1_000 {
                self.idle_ms = if input { 0 } else { self.idle_ms + 1_000 };
                self.claim.pass(1_000);
                self.since_report += 1_000;
                if self.since_report >= MINUTE {
                    self.report(self.claim.claimed());
                }
                if self.claim.claimed() {
                    self.locked_ms += 1_000;
                    if self.claim.believed(THRESHOLD) {
                        self.believed_ms += 1_000;
                    }
                }
            }
        }
    }

    #[test]
    fn a_lock_in_use_is_believed_for_eleven_minutes() {
        let mut a = Agent::default();
        a.lock(true);
        a.live(11 * MINUTE, true);
        assert!(a.claim.believed(THRESHOLD));
        a.live(1_000, true);
        assert!(!a.claim.believed(THRESHOLD));
        a.live(600 * MINUTE, true);
        assert!(!a.claim.believed(THRESHOLD));
        // Nobody there for five minutes: a lock after all.
        a.live(6 * MINUTE, false);
        assert!(a.claim.believed(THRESHOLD));
        assert_eq!(a.claim.unproven_ms(), 0);
    }

    #[test]
    fn letting_go_of_a_lock_for_a_moment_forgives_nothing() {
        for (locked, unlocked) in [(10 * MINUTE, 1_000), (MINUTE, 2_000), (5_000, 1_000)] {
            let mut a = Agent::default();
            while a.locked_ms < 10 * 60 * MINUTE {
                a.lock(true);
                a.live(locked, true);
                a.lock(false);
                a.live(unlocked, true);
            }
            let part = a.believed_ms as f64 / a.locked_ms as f64;
            assert!(part < 0.1, "{locked} on, {unlocked} off: {part} believed");
        }
        // However the time is divided, at most a fifth is hidden.
        let mut a = Agent::default();
        let mut all = 0;
        while all < 100 * 60 * MINUTE {
            a.lock(true);
            a.live(10 * MINUTE, true);
            a.lock(false);
            a.live(10 * MINUTE, true);
            all += 20 * MINUTE;
        }
        let hidden = a.believed_ms as f64 / all as f64;
        assert!(hidden < 0.21, "{hidden} hidden");
    }

    #[test]
    fn ordinary_locks_are_always_believed() {
        // Away for between seconds and hours, twenty times a day and more,
        // with five minutes of work in between.
        for away in [20_000, MINUTE, 4 * MINUTE, 9 * MINUTE, 90 * MINUTE] {
            let mut a = Agent::default();
            for _ in 0..40 {
                a.live(5 * MINUTE, true);
                a.lock(true);
                a.live(away, false);
                a.lock(false);
            }
            assert_eq!(a.believed_ms, a.locked_ms, "{away} ms away");
        }
    }

    /// Someone brushes the mouse of a locked computer now and then.
    #[test]
    fn a_touch_during_a_lock_is_no_use() {
        let mut a = Agent::default();
        a.lock(true);
        for _ in 0..50 {
            a.live(8 * MINUTE, false);
            a.live(2_000, true);
        }
        assert_eq!(a.believed_ms, a.locked_ms);
    }

    #[test]
    fn a_real_lock_on_a_full_account_is_believed_within_a_minute() {
        let mut a = Agent::default();
        a.lock(true);
        a.live(60 * MINUTE, true);
        a.lock(false);
        a.live(MINUTE, true);
        a.lock(true);
        assert!(!a.claim.believed(THRESHOLD));
        a.live(MINUTE, false);
        assert!(a.claim.believed(THRESHOLD));
        // And not once someone works behind it.
        a.live(MINUTE, true);
        assert!(!a.claim.believed(THRESHOLD));
    }

    #[test]
    fn an_agent_that_starts_again_owes_what_it_owed() {
        let mut a = Agent::default();
        a.lock(true);
        a.live(12 * MINUTE, true);
        a.claim.agent_left();
        assert!(!a.claim.believed(THRESHOLD));
        a.lock(true);
        assert!(!a.claim.believed(THRESHOLD));
    }
}
