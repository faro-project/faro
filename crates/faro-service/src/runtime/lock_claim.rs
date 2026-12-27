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
//!   [`FORGIVEN_PER`].
//! * **Real idle time clears it:** the session was idle for the idle
//!   threshold (5 minutes).
//! * **A real lock costs nothing that matters.** Up to a minute of it is
//!   unproven when it ends (since the last report), and is forgiven after
//!   four minutes of use. Even on a full account it is believed again with
//!   the first report that shows nobody has touched anything since it began.
//! * **That last belief is limited too.** The report speaks of the time
//!   before it, and is believed for the time until the next. A script could
//!   take a new lock at each short pause of its owner's, have a report find
//!   it untouched, and be believed for the rest of every minute. So time
//!   believed on a full account that turns out unproven is counted, and
//!   after [`TRUST_MAX_MS`] only real idle time helps, or an account paid
//!   off in full.
//!
//! **What a false lock can hide,** then: of the time someone types or moves
//! the mouse, about 17 minutes once and a quarter as long as the session is
//! unlocked, which is a fifth of the time in the long run. Each real pause
//! of 5 minutes clears the account, the last belief's too, and so allows
//! about 17 minutes again. Time without any input is another matter: someone
//! who only watches a screen that says it is locked can't be told from
//! nobody.
//!
//! * **The agent is told** whether a lock is believed ([`LockClaim::news`],
//!   `ServiceMsg::LockBelieved`). It keeps the app in front back behind a
//!   lock, and must give it with the pictures of one that isn't believed.
//!   After an unlock the last word holds until there is a lock again and it
//!   is judged. No picture is asked for behind one that is believed, so the
//!   agent never hears "believed" on its way to a picture; if it did so when
//!   enough was forgiven, that could fall into the two seconds in which it
//!   hasn't told of a new lock yet.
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

/// How long, in all, a full account is overlooked for a report that shows an
/// untouched lock, when the time after the report then isn't.
const TRUST_MAX_MS: u64 = 5 * 60_000;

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
    /// The part of `unproven_ms` that was believed for `proven` alone.
    trust_ms: u64,
    /// The same of earlier claims.
    trust_spent_ms: u64,
}

impl LockClaim {
    fn claim(&mut self, locked: bool) {
        if locked == self.claimed {
            return;
        }
        self.claimed = locked;
        self.owed_ms = self.owed_ms.saturating_add(self.unproven_ms);
        self.trust_spent_ms = self.trust_spent_ms.saturating_add(self.trust_ms);
        self.held_ms = 0;
        self.unproven_ms = 0;
        self.trust_ms = 0;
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
            self.trust_ms = 0;
            self.trust_spent_ms = 0;
        }
        if locked {
            let kept_pace = idle_ms.saturating_add(LAG_MS) >= self.held_ms;
            // A lock a few seconds old proves nothing yet.
            self.proven = kept_pace && self.held_ms >= LAG_MS && idle_ms >= LAG_MS;
            if kept_pace {
                self.unproven_ms = self.unproven_ms.min(self.held_ms.saturating_sub(idle_ms));
                self.trust_ms = self.trust_ms.min(self.unproven_ms);
            }
        }
    }

    /// `awake_ms` went by.
    pub fn pass(&mut self, awake_ms: u64, idle_threshold_secs: u64) {
        if !self.claimed {
            self.owed_ms = self.owed_ms.saturating_sub(awake_ms / FORGIVEN_PER);
            if self.owed_ms == 0 {
                self.trust_spent_ms = 0;
            }
            return;
        }
        self.held_ms = self.held_ms.saturating_add(awake_ms);
        if !self.idle {
            self.unproven_ms = self.unproven_ms.saturating_add(awake_ms);
            if self.full(idle_threshold_secs) && self.trusted() {
                self.trust_ms = self.trust_ms.saturating_add(awake_ms);
            }
        }
    }

    /// More is unproven than is believed.
    fn full(&self, idle_threshold_secs: u64) -> bool {
        self.unproven_ms() > unproven_max_ms(idle_threshold_secs)
    }

    /// The last report is enough for belief, whatever the account says.
    /// Earlier claims decide: a real lock isn't dropped between two reports
    /// because it used up what was left.
    fn trusted(&self) -> bool {
        self.proven && self.trust_spent_ms < TRUST_MAX_MS && self.trust_ms <= TRUST_MAX_MS
    }

    /// Whether the session counts as locked.
    pub fn believed(&self, idle_threshold_secs: u64) -> bool {
        self.claimed && self.believes_a_lock(idle_threshold_secs)
    }

    /// Whether this lock is believed, or, while there is none, one that began
    /// now would be.
    fn believes_a_lock(&self, idle_threshold_secs: u64) -> bool {
        self.idle || self.trusted() || !self.full(idle_threshold_secs)
    }

    /// What the agent is to be told of that, if it was last told `told`
    /// (`None`: nothing yet).
    pub fn news(&self, told: Option<bool>, idle_threshold_secs: u64) -> Option<bool> {
        let believed = self.believes_a_lock(idle_threshold_secs);
        (told.is_none() || self.claimed && told != Some(believed)).then_some(believed)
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
    use faro_core::scheduler::{Decision, Scheduler, SchedulerConfig, SessionSnapshot, Trigger};
    use faro_platform::LockBelief;
    use faro_proto::body::Rating;
    use rand::{rngs::StdRng, Rng as _, SeedableRng as _};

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
        /// Time with input behind a lock that was believed.
        hidden_ms: u64,
    }

    impl Agent {
        fn report(&mut self, locked: bool) {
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
                self.claim.pass(1_000, THRESHOLD);
                self.since_report += 1_000;
                // Counted from the last one of these, not from a change.
                if self.since_report >= MINUTE {
                    self.since_report = 0;
                    self.report(self.claim.claimed());
                }
                if self.claim.claimed() {
                    self.locked_ms += 1_000;
                    if self.claim.believed(THRESHOLD) {
                        self.believed_ms += 1_000;
                        self.hidden_ms += if input { 1_000 } else { 0 };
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
        // Let go for as long as it was held: a fifth of the time is hidden.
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

    /// A script that lets go of the lock and takes it again whenever its
    /// owner stops for a moment, so that a report finds a fresh lock with
    /// nobody touching anything, and that for ten hours.
    #[test]
    fn short_pauses_do_not_keep_a_false_lock_alive() {
        for quiet in [16_000, 18_000, 20_000, 25_000, 45_000, 2 * MINUTE] {
            // Where in the pause the report falls.
            for phase in (0..60_000).step_by(7_000) {
                for busy in [15_000, MINUTE - quiet % MINUTE, 3 * MINUTE] {
                    let mut a = Agent::default();
                    a.live(phase, true);
                    a.lock(true);
                    a.live(20 * MINUTE, true);
                    let (mut all, mut open) = (0, 0);
                    while all < 600 * MINUTE {
                        a.lock(false);
                        a.live(2_000, false);
                        a.lock(true);
                        a.live(quiet - 2_000, false);
                        a.live(busy, true);
                        all += quiet + busy;
                        open += 2_000;
                    }
                    let most = unproven_max_ms(THRESHOLD) + 7 * MINUTE + open / FORGIVEN_PER;
                    assert!(
                        a.hidden_ms <= most,
                        "{quiet} quiet, {busy} busy, {phase}: {} of {all} hidden",
                        a.hidden_ms
                    );
                }
            }
        }
    }

    /// The bound of the module's description, for locks and pauses of any
    /// length and order. No pause is long enough to clear the account.
    #[test]
    fn whatever_the_pattern_a_false_lock_hides_no_more_than_said() {
        for seed in 0..300_u64 {
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut random = |below: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x % below
            };
            // From mostly unlocked to nearly always locked, and as many
            // paces of life.
            let (lock_share, longest) = (1 + seed % 10, [20, 60, 150, 280][seed as usize / 10 % 4]);
            let mut a = Agent::default();
            let mut open = 0;
            for _ in 0..600 {
                let locked = random(10) < lock_share;
                if locked != a.claim.claimed() || random(2) == 0 {
                    a.lock(false);
                    a.lock(locked);
                }
                let (quiet, busy) = ((1 + random(longest)) * 1_000, (1 + random(90)) * 1_000);
                a.live(quiet, false);
                a.live(busy, true);
                open += if locked { 0 } else { quiet + busy };
                let most = unproven_max_ms(THRESHOLD) + 7 * MINUTE + open / FORGIVEN_PER;
                assert!(a.hidden_ms <= most, "seed {seed}: {} hidden", a.hidden_ms);
            }
        }
    }

    /// Each real pause starts all of it again: the eleven minutes, the last
    /// belief and the minute until the next report.
    #[test]
    fn a_real_pause_allows_a_false_lock_the_same_again() {
        const CYCLES: u64 = 20;
        let mut worst = 0;
        for quiet in [16_000, 18_000, 25_000, 45_000] {
            for busy in [35_000, 42_000, MINUTE, 90_000] {
                for toggles in [0, 10, 30] {
                    let mut a = Agent::default();
                    let mut open = 0;
                    for _ in 0..CYCLES {
                        a.lock(false);
                        a.lock(true);
                        a.live(6 * MINUTE, false);
                        a.live(12 * MINUTE, true);
                        for _ in 0..toggles {
                            a.lock(false);
                            a.live(2_000, false);
                            a.lock(true);
                            a.live(quiet - 2_000, false);
                            a.live(busy, true);
                            open += 2_000;
                        }
                    }
                    let most = CYCLES * (unproven_max_ms(THRESHOLD) + 7 * MINUTE);
                    assert!(
                        a.hidden_ms <= most + open / FORGIVEN_PER,
                        "{quiet} quiet, {busy} busy, {toggles}: {} hidden",
                        a.hidden_ms
                    );
                    worst = worst.max(a.hidden_ms / CYCLES);
                }
            }
        }
        // So the description may not promise less.
        assert!(worst > 16 * MINUTE, "{worst} hidden for each pause");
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
    fn a_real_lock_on_a_full_account_is_believed_with_the_next_report_that_counts() {
        // Wherever in the lock the minute's report falls.
        let mut longest = 0;
        for phase in 0..60 {
            let mut a = Agent::default();
            a.lock(true);
            a.live(60 * MINUTE, true);
            a.lock(false);
            a.live(MINUTE + phase * 1_000, true);
            a.lock(true);
            assert!(!a.claim.believed(THRESHOLD));
            let mut took = 0;
            while !a.claim.believed(THRESHOLD) {
                a.live(1_000, false);
                took += 1_000;
                assert!(took < 5 * MINUTE, "{phase}: not believed");
            }
            longest = longest.max(took);
            // And not once someone works behind it.
            a.live(MINUTE, true);
            assert!(!a.claim.believed(THRESHOLD));
        }
        // One in the first 15 seconds proves nothing, and the next comes a
        // minute later (docs/LINUX.md §7.1).
        assert_eq!(longest, MINUTE + LAG_MS - 1_000);
    }

    /// After too many locks that weren't, only real idle time makes the next
    /// one believed, and then all is as before.
    #[test]
    fn a_real_lock_after_many_false_ones_is_believed_once_idle() {
        let mut a = Agent::default();
        a.lock(true);
        a.live(20 * MINUTE, true);
        for _ in 0..20 {
            a.lock(false);
            a.lock(true);
            a.live(MINUTE, false);
            a.live(MINUTE, true);
        }
        a.lock(false);
        a.lock(true);
        a.live(4 * MINUTE, false);
        assert!(!a.claim.believed(THRESHOLD));
        a.live(2 * MINUTE, false);
        assert!(a.claim.believed(THRESHOLD));
        a.lock(false);
        a.live(MINUTE, true);
        a.lock(true);
        assert!(a.claim.believed(THRESHOLD));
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

    /// How many pictures come without the app in front, for a script that
    /// goes on taking the lock and letting go of it while someone works: the
    /// real account and the real scheduler, with an agent that reads the lock
    /// every two seconds, tells the service of it a second later, keeps the
    /// app back behind a lock that is believed, and looks again before a
    /// picture that would come without one (faro-agent's `run.rs`).
    #[derive(Clone, Default)]
    struct Script {
        mean_secs: u32,
        /// How long after one of the agent's reads the first lock begins.
        phase_ms: u64,
        /// It sees a picture being taken behind its lock, and keeps the lock
        /// for so long then.
        keep_ms: Option<u64>,
        /// The time without a lock after a picture that came later than ten
        /// seconds into one.
        rest_ms: Option<u64>,
        /// How long its first lock lasts, if not as long as the others.
        first_ms: Option<u64>,
    }

    #[derive(Debug, Default)]
    struct Pictures {
        all: u32,
        /// While the agent took the session for locked.
        behind: u32,
        without_app: u32,
    }

    impl Script {
        /// Twenty hours of it. `next` gives how long the next lock (`true`)
        /// or time without one lasts.
        fn run(&self, mut next: impl FnMut(&mut StdRng, bool) -> u64) -> Pictures {
            const STEP: u64 = 100;
            let mut random = StdRng::seed_from_u64(self.phase_ms);
            let config = SchedulerConfig {
                mean_secs: self.mean_secs,
                ..SchedulerConfig::default()
            };
            let mut scheduler =
                Scheduler::new(config, StdRng::seed_from_u64(!self.phase_ms)).unwrap();
            let mut claim = LockClaim::default();
            let agent_s = LockBelief::default();
            let (mut locked, mut kept, mut late) = (false, false, false);
            let (mut toggle, mut since) = (self.phase_ms, 0);
            // The lock as the agent read it, and what it last told.
            let (mut read, mut told, mut named) = (false, false, true);
            let mut look = true;
            let mut seen = Pictures::default();
            for now in (0..20 * 60 * MINUTE).step_by(STEP as usize) {
                if now >= toggle {
                    locked = !locked;
                    (kept, since) = (false, now);
                    toggle = now + next(&mut random, locked);
                    if let Some(first) = self.first_ms.filter(|_| now < MINUTE && locked) {
                        toggle = now + first;
                    }
                    if let Some(rest) = self.rest_ms.filter(|_| !locked && late) {
                        toggle = now + rest;
                    }
                    late = false;
                }
                if now % 2_000 == 0 {
                    read = locked;
                }
                look |= now % 2_000 == 1_000;
                let picture = if now % 1_000 == 500 {
                    claim.pass(1_000, THRESHOLD);
                    if let Some(news) = claim.news(Some(agent_s.believed()), THRESHOLD) {
                        look |= agent_s.service_said(news);
                    }
                    let session = SessionSnapshot {
                        locked: claim.believed(THRESHOLD),
                        ..SessionSnapshot::default()
                    };
                    matches!(scheduler.on_tick(now, &session), Decision::CaptureNow(_))
                } else {
                    false
                };
                look |= picture && !named;
                if std::mem::take(&mut look) {
                    if read != told {
                        claim.changed(read);
                    }
                    if read != told || now % MINUTE == 1_000 {
                        claim.report(read, 0, THRESHOLD);
                    }
                    told = read;
                    let names = !(read && agent_s.believed());
                    if names != named {
                        scheduler.on_trigger(now, Trigger::ForegroundAppChanged);
                    }
                    named = names;
                }
                if picture {
                    seen.all += 1;
                    seen.behind += u32::from(read);
                    seen.without_app += u32::from(!named);
                    scheduler.on_result(now, Rating::Clean, false);
                    if locked {
                        late |= now - since > 10_000;
                        if let Some(keep) = self.keep_ms.filter(|_| !kept) {
                            (toggle, kept) = (now + keep, true);
                        }
                    }
                }
            }
            seen
        }

        /// How many pictures were taken behind its locks.
        fn hides_no_app(self, what: &str, mut next: impl FnMut(&mut StdRng, bool) -> u64) -> u32 {
            let mut behind = 0;
            for mean_secs in [60, 300] {
                for phase_ms in [300, 900, 1_500] {
                    let script = Script {
                        mean_secs,
                        phase_ms,
                        ..self.clone()
                    };
                    let seen = script.run(&mut next);
                    let line = format!("{what}, one every {mean_secs} s: {seen:?}");
                    println!("{line}");
                    assert!(seen.all > 200 && seen.without_app == 0, "{line}");
                    behind += seen.behind;
                }
            }
            behind
        }
    }

    #[test]
    fn no_rhythm_of_lock_and_unlock_takes_the_app_from_a_picture() {
        let mut behind = 0;
        for (on, off) in [
            (3, 2),
            (9, 11),
            (10, 10),
            (11, 9),
            (12, 12),
            (12, 1),
            (30, 30),
            (50, 90),
            (60, 60),
            (88, 88),
            (90, 90),
            (92, 92),
            (92, 116),
            (92, 300),
            (110, 110),
            (300, 1_200),
            (600, 600),
        ] {
            let what = format!("{on} s locked and {off} s not");
            behind += Script::default()
                .hides_no_app(&what, |_, locked| 1_000 * if locked { on } else { off });
        }
        for (low, high) in [(2, 20), (8, 16), (11, 60), (60, 120), (2, 300)] {
            let what = format!("{low} to {high} s each");
            behind += Script::default().hides_no_app(&what, |random, _| {
                random.gen_range(low * 1_000..high * 1_000)
            });
        }
        assert!(behind > 1_000, "{behind}");
    }

    /// One that uses the account up and then keeps it at its limit, so that
    /// the service changes its mind again and again.
    #[test]
    fn nor_does_a_script_at_the_limit_of_the_account() {
        let mut behind = 0;
        for on in [3, 10, 20, 60] {
            for first in [640, 655, 670] {
                for more in [0, 1] {
                    let off = 4 * on + more;
                    let what = format!("{first} s, then {on} s locked and {off} s not");
                    let limit = Script {
                        first_ms: Some(first * 1_000),
                        ..Script::default()
                    };
                    behind += limit
                        .hides_no_app(&what, |_, locked| 1_000 * if locked { on } else { off });
                }
            }
        }
        assert!(behind > 1_000, "{behind}");
    }

    /// One that sees each picture being taken, and goes by it.
    #[test]
    fn nor_does_a_script_that_sees_the_pictures() {
        let mut behind = 0;
        for (on, off) in [(9, 9), (9, 92), (93, 93)] {
            for rest_ms in [None, Some(16 * MINUTE)] {
                let what = format!("{on} s locked, 92 after a picture, {off} s not, {rest_ms:?}");
                let watching = Script {
                    keep_ms: Some(92_000),
                    rest_ms,
                    ..Script::default()
                };
                behind +=
                    watching.hides_no_app(&what, |_, locked| 1_000 * if locked { on } else { off });
            }
        }
        assert!(behind > 1_000, "{behind}");
    }
}
