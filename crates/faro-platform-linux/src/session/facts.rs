//! [`SessionFacts`]: what other parts of the agent need to know of the
//! session, without a bus of their own.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use faro_platform::{Frame, PermissionState, ScreenCapture};
use tokio::sync::watch;

use super::state::{real_clock, Clock, Side};

/// The session at one moment. It changes when the session is locked or
/// unlocked, its lock screen comes up or goes, it falls asleep or wakes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Moment {
    /// What capture goes by: see [`crate::session`].
    pub locked: bool,
    /// The desktop says that its lock screen (on X11, a screen saver) is up.
    /// On GNOME and X11 that counts as `locked` whatever logind says.
    pub shield_up: bool,
    /// logind has said the computer is about to sleep, and not yet that it
    /// is awake.
    pub asleep: bool,
    /// How many times it has woken since the agent started. Counted also
    /// when only the clocks showed the sleep, and `asleep` was never set.
    pub wakes: u32,
}

impl Moment {
    /// Someone can be working at the screen: awake, not locked, and no lock
    /// screen over the desktop.
    pub fn in_use(self) -> bool {
        !self.behind_lock() && !self.asleep
    }

    /// Nobody can see the desktop, by what the session says of itself: it is
    /// locked, or its lock screen or screen saver covers it. Whether that is
    /// believed is another matter: [`SessionFacts::hides_windows`].
    pub fn behind_lock(self) -> bool {
        self.locked || self.shield_up
    }
}

/// A request for a picture this long after the lock began, or after the first
/// request behind it, didn't cross the news of the lock on its way: the agent
/// sees a lock within [`super::POLL`] and tells the service at once.
const NO_ACCIDENT_MS: u64 = 10_000;
/// How long after the last such request the lock stays disbelieved: longer
/// than the longest time between two (15 minutes, faro-core's
/// `scheduler.rs`).
const DISBELIEVED_MS: u64 = 16 * 60_000;
/// How long a request behind one lock is remembered, to be counted together
/// with the next behind another. Most requests come while a script has let
/// go of the lock, or too early in it to count, so this must be several times
/// the time between two: that is five minutes on average for a member who
/// chose the slowest pace.
const REMEMBERED_MS: u64 = 2 * 60 * 60_000;
/// So many hasty locks ([`Lock::hasty`]) in a row, each with a request that
/// may have crossed its news, are no accident either.
const HASTY_LOCKS: u32 = 3;
/// A lock let go sooner than this, or taken again sooner, is a hasty one.
/// Much longer than [`NO_ACCIDENT_MS`]: a lock only a little longer than that
/// leaves hardly any time for a request that counts by itself, so it must
/// still fall under the other rule. Also longer than the least time between
/// two requests (75 seconds at the slowest pace, `scheduler.rs`), or a script
/// that sees a picture being taken early in a lock could keep the lock until
/// it is no longer hasty, and be sure that no other request comes.
const HASTY_MS: u64 = 90_000;

/// The requests that crossed no news of a lock: the first and the last of a
/// row in which none is [`REMEMBERED_MS`] after the one before.
#[derive(Debug, Clone, Copy)]
struct Asked {
    first_ms: u64,
    last_ms: u64,
}

/// The lock the session is behind now.
#[derive(Debug, Clone, Copy)]
struct Lock {
    since_ms: u64,
    /// It began less than [`HASTY_MS`] after the one before was let go.
    again_at_once: bool,
    /// The first request behind it, if that may have crossed its news.
    crossed_ms: Option<u64>,
}

impl Lock {
    fn is_new(&self, now: u64) -> bool {
        now.saturating_sub(self.since_ms) < NO_ACCIDENT_MS
    }

    /// Whether this lock, let go now, is of the kind a script makes to be
    /// asked for a picture late in a lock seldom or never: let go, or taken
    /// again, within [`HASTY_MS`].
    fn hasty(&self, now: u64) -> bool {
        self.again_at_once || now.saturating_sub(self.since_ms) < HASTY_MS
    }
}

/// Hasty locks with a request behind them: how many in a row, and when the
/// last request was.
#[derive(Debug, Clone, Copy, Default)]
struct Hasty {
    locks: u32,
    last_ms: u64,
}

impl Hasty {
    fn in_row(&self, now: u64) -> u32 {
        if now.saturating_sub(self.last_ms) < REMEMBERED_MS {
            self.locks
        } else {
            0
        }
    }
}

struct Told {
    moment: Moment,
    /// The time in use up to `since`.
    in_use_ms: u64,
    since_ms: u64,
    lock: Option<Lock>,
    /// When the last lock was let go.
    let_go_ms: Option<u64>,
    asked: Option<Asked>,
    hasty: Hasty,
}

/// How far the reading has come: for each side ([`Side`]), the last request
/// for a read ([`SessionFacts::read_again`]) that a good read has followed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Followed([u64; 2]);

struct Inner {
    clock: Clock,
    told: Mutex<Told>,
    changed: watch::Sender<Moment>,
    /// Counts the requests for a read. Starts at 1: the first read is one.
    asked: watch::Sender<u64>,
    followed: watch::Sender<Followed>,
    /// Whether anybody reads at all.
    is_read: bool,
}

/// Whether the session is locked or asleep, how long it has been in use, and a
/// way to wait for that to change. Clones share one state; asking
/// costs nothing. Kept up to date by [`super::LogindSessionState`]'s own
/// thread, so also while nobody asks the state itself.
///
/// The default is a session about which nothing is known: always in use.
#[derive(Clone)]
pub struct SessionFacts(Arc<Inner>);

impl Default for SessionFacts {
    fn default() -> Self {
        Self::new(real_clock(), false)
    }
}

impl std::fmt::Debug for SessionFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SessionFacts").field(&self.now()).finish()
    }
}

impl SessionFacts {
    /// `is_read`: a thread reads the session, and says so with
    /// [`Self::was_read`].
    pub(super) fn new(clock: Clock, is_read: bool) -> SessionFacts {
        let since_ms = clock().monotonic_ms;
        SessionFacts(Arc::new(Inner {
            clock,
            told: Mutex::new(Told {
                moment: Moment::default(),
                in_use_ms: 0,
                since_ms,
                lock: None,
                let_go_ms: None,
                asked: None,
                hasty: Hasty::default(),
            }),
            changed: watch::channel(Moment::default()).0,
            asked: watch::channel(1).0,
            followed: watch::channel(Followed::default()).0,
            is_read,
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Told> {
        self.0.told.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The state now, as last read.
    pub fn now(&self) -> Moment {
        self.lock().moment
    }

    pub fn locked(&self) -> bool {
        self.now().locked
    }

    pub fn awake(&self) -> bool {
        !self.now().asleep
    }

    /// Whether the app in front and its title are to be kept back
    /// ([`crate::front`]): behind a lock, or a lock screen or screen saver,
    /// that the service believes.
    ///
    /// The session's own word for a lock can be false (LINUX.md §7.3), so
    /// the service stops believing one while the computer is in use, and
    /// asks for pictures again (`lock_claim.rs` in faro-service). A picture
    /// is rated by the app and the title that come with it, so they must
    /// come back with it. The agent isn't told in words that a lock is
    /// disbelieved, but it need not be: the service asks for no pictures
    /// behind a lock it believes. Two things tell the agent:
    ///
    /// * **Requests that go on behind a lock,** for [`NO_ACCIDENT_MS`] or
    ///   more. A request can cross the news of a lock on its way, but only
    ///   when the lock is new. One that did counts for nothing once its lock
    ///   is let go, so ordinary locks don't add up, each with one. Later
    ///   ones do, over an unlock too and for [`REMEMBERED_MS`], because a
    ///   false lock can be let go and taken again.
    /// * **[`HASTY_LOCKS`] hasty locks in a row,** each with a request while
    ///   it was new, and none [`REMEMBERED_MS`] after the one before. A
    ///   script that takes the lock for a few seconds at a time leaves little
    ///   or no room for a late request. Someone who wakes a blank screen at
    ///   once, a few times over, looks the same, so this tells the window
    ///   only while a lock is new.
    ///
    /// Together they leave no length of lock between them. One that is not
    /// hasty lasts at least [`HASTY_MS`], and all but the first
    /// [`NO_ACCIDENT_MS`] of it is time in which a request is a late one. In
    /// a hasty one an early request counts by the second rule, and a late one
    /// by the first.
    ///
    /// What that costs: for [`DISBELIEVED_MS`] after the last late request, a
    /// real lock that follows one disbelieved for those hides nothing. For
    /// [`REMEMBERED_MS`] after the last of three hasty locks with a request,
    /// a real one hides only after its first [`NO_ACCIDENT_MS`]. And a single
    /// late request behind a real lock, which the service makes only when it
    /// doubts that lock for a moment, counts together with another up to
    /// [`REMEMBERED_MS`] before.
    pub fn hides_windows(&self) -> bool {
        let told = self.lock();
        let Some(lock) = told.lock else {
            return false;
        };
        let now = (self.0.clock)().monotonic_ms;
        let went_on = told.asked.is_some_and(|a| {
            a.last_ms - a.first_ms >= NO_ACCIDENT_MS
                && now.saturating_sub(a.last_ms) < DISBELIEVED_MS
        });
        let this_one = u32::from(lock.crossed_ms.is_some());
        let hasty = lock.is_new(now) && told.hasty.in_row(now) + this_one >= HASTY_LOCKS;
        !(went_on || hasty)
    }

    /// The service has asked for a picture ([`AskedCapture`]).
    fn picture_asked(&self) {
        let mut told = self.lock();
        let Some(mut lock) = told.lock else {
            return;
        };
        let now = (self.0.clock)().monotonic_ms;
        if lock.is_new(now) {
            lock.crossed_ms.get_or_insert(now);
            told.lock = Some(lock);
            return;
        }
        let first_ms = told
            .asked
            .filter(|a| now.saturating_sub(a.last_ms) < REMEMBERED_MS)
            .map(|a| a.first_ms)
            .or(lock
                .crossed_ms
                .filter(|at| now.saturating_sub(*at) < DISBELIEVED_MS))
            .unwrap_or(now);
        told.asked = Some(Asked {
            first_ms,
            last_ms: now.max(first_ms),
        });
    }

    /// Whether anybody reads the session at all.
    pub fn is_read(&self) -> bool {
        self.0.is_read
    }

    /// How long the session has been in use ([`Moment::in_use`]) since the
    /// agent started. For a wait that only such time counts towards: remember
    /// this, and compare.
    pub fn time_in_use(&self) -> Duration {
        let told = self.lock();
        let running = if told.moment.in_use() {
            (self.0.clock)().monotonic_ms.saturating_sub(told.since_ms)
        } else {
            0
        };
        Duration::from_millis(told.in_use_ms.saturating_add(running))
    }

    /// Wakes the holder at every change (`changed().await`), an unlock and a
    /// wake among them.
    pub fn changes(&self) -> watch::Receiver<Moment> {
        self.0.changed.subscribe()
    }

    /// The state as read from now on, not up to [`super::POLL`] ago: for who
    /// is about to do what must not be done behind a lock. The reading is
    /// brought forward, so it takes a moment. After `limit` without a good
    /// read, what is known; at once when nobody reads.
    pub async fn read_again(&self, limit: Duration) -> Moment {
        if self.0.is_read {
            let mut followed = self.0.followed.subscribe();
            let mut n = 0;
            self.0.asked.send_modify(|asked| {
                *asked += 1;
                n = *asked;
            });
            let both = followed.wait_for(|f| f.0.iter().all(|done| *done >= n));
            let _ = tokio::time::timeout(limit, both).await;
        }
        self.now()
    }

    /// For the reading thread: tells of each request for a read. What it
    /// holds when a read begins is what [`Self::was_read`] wants after it.
    pub(super) fn requests(&self) -> watch::Receiver<u64> {
        self.0.asked.subscribe()
    }

    /// `side` was read, and what it said is in the state.
    pub(super) fn was_read(&self, side: Side, request: u64) {
        self.0.followed.send_if_modified(|f| {
            let done = &mut f.0[side as usize];
            let news = *done < request;
            *done = (*done).max(request);
            news
        });
    }

    /// The session's state from now on.
    pub(super) fn set(&self, moment: Moment) {
        let mut told = self.lock();
        if told.moment == moment {
            return;
        }
        let now = (self.0.clock)().monotonic_ms;
        if told.moment.in_use() {
            told.in_use_ms += now.saturating_sub(told.since_ms);
        }
        told.since_ms = now;
        told.moment = moment;
        match (told.lock, moment.behind_lock()) {
            (None, true) => {
                told.lock = Some(Lock {
                    since_ms: now,
                    again_at_once: told
                        .let_go_ms
                        .is_some_and(|at| now.saturating_sub(at) < HASTY_MS),
                    crossed_ms: None,
                });
            }
            (Some(lock), false) => {
                if let Some(at) = lock.crossed_ms.filter(|_| lock.hasty(now)) {
                    told.hasty = Hasty {
                        locks: told.hasty.in_row(at).saturating_add(1),
                        last_ms: at,
                    };
                }
                told.lock = None;
                told.let_go_ms = Some(now);
            }
            _ => {}
        }
        self.0.changed.send_replace(moment);
    }
}

/// A capture backend whose every use is noted in the session's facts, for
/// [`SessionFacts::hides_windows`]: the agent captures only when the service
/// asks. Each desktop's backend is wrapped in one
/// ([`crate::LinuxPlatform::agent_platform`]).
pub struct AskedCapture<C> {
    capture: C,
    facts: SessionFacts,
}

impl<C> AskedCapture<C> {
    pub fn new(capture: C, facts: SessionFacts) -> Self {
        AskedCapture { capture, facts }
    }

    /// The backend itself.
    pub fn inner(&self) -> &C {
        &self.capture
    }
}

impl<C: ScreenCapture> ScreenCapture for AskedCapture<C> {
    fn capture_all_displays(&mut self) -> faro_platform::Result<Vec<Frame>> {
        // Before the attempt: one that fails was asked for all the same.
        self.facts.picture_asked();
        self.capture.capture_all_displays()
    }

    fn permission_state(&self) -> PermissionState {
        self.capture.permission_state()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Clocks;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn by_hand() -> (Arc<AtomicU64>, SessionFacts) {
        let ms = Arc::new(AtomicU64::new(5_000));
        let clock: Clock = {
            let ms = ms.clone();
            Arc::new(move || Clocks {
                monotonic_ms: ms.load(Ordering::Relaxed),
                boottime_ms: 0,
            })
        };
        (ms, SessionFacts::new(clock, false))
    }

    /// What the service does with a lock it believes, and with one it
    /// doesn't, decides whether the window behind it is told.
    #[test]
    fn a_lock_behind_which_pictures_are_asked_for_hides_nothing() {
        const MINUTE: u64 = 60_000;
        let locked = Moment {
            locked: true,
            ..Moment::default()
        };
        let blank = Moment {
            shield_up: true,
            ..Moment::default()
        };
        for lock in [locked, blank] {
            let (ms, facts) = by_hand();
            let pass = |d: u64| ms.fetch_add(d, Ordering::Relaxed);
            // Pictures of an unlocked screen say nothing of a lock.
            for _ in 0..5 {
                facts.picture_asked();
                pass(MINUTE);
            }
            assert!(!facts.hides_windows());
            facts.set(lock);
            assert!(facts.hides_windows());
            // Two that crossed the news of the lock.
            facts.picture_asked();
            pass(3_000);
            facts.picture_asked();
            pass(2 * 60 * MINUTE);
            assert!(facts.hides_windows());
            // The service doesn't believe it, at its slowest.
            facts.picture_asked();
            assert!(facts.hides_windows(), "one alone, after hours");
            for _ in 0..5 {
                pass(15 * MINUTE);
                facts.picture_asked();
                assert!(!facts.hides_windows());
            }
            // It does again: no more requests.
            pass(16 * MINUTE);
            assert!(facts.hides_windows());
        }
    }

    /// A script that takes the lock for a few seconds at a time.
    #[test]
    fn letting_go_of_a_disbelieved_lock_for_a_moment_changes_nothing() {
        let (ms, facts) = by_hand();
        let locked = Moment {
            locked: true,
            ..Moment::default()
        };
        for round in 0..100 {
            facts.set(locked);
            ms.fetch_add(4_000, Ordering::Relaxed);
            facts.picture_asked();
            assert_eq!(facts.hides_windows(), round < 2, "round {round}");
            facts.set(Moment::default());
            ms.fetch_add(1_000, Ordering::Relaxed);
        }
    }

    /// Each lock may catch a request that was on its way. However many locks
    /// there are, that says nothing against any of them.
    #[test]
    fn a_request_that_crosses_each_of_several_locks_adds_up_to_nothing() {
        const MINUTE: u64 = 60_000;
        let locked = Moment {
            locked: true,
            ..Moment::default()
        };
        let (ms, facts) = by_hand();
        let pass = |d: u64| ms.fetch_add(d, Ordering::Relaxed);
        for lock in 0..6 {
            facts.set(locked);
            assert!(facts.hides_windows(), "lock {lock}");
            pass(1_500);
            facts.picture_asked();
            assert!(facts.hides_windows(), "lock {lock}");
            pass(2 * MINUTE);
            assert!(facts.hides_windows(), "lock {lock}");
            facts.set(Moment::default());
            assert!(!facts.hides_windows());
            pass(5 * MINUTE);
        }
        facts.set(locked);
        assert!(facts.hides_windows(), "no request at all");
    }

    /// Someone who wakes a blank screen at once, again and again, and then
    /// goes away.
    #[test]
    fn after_several_short_locks_a_lasting_one_hides() {
        let blank = Moment {
            shield_up: true,
            ..Moment::default()
        };
        let (ms, facts) = by_hand();
        let pass = |d: u64| ms.fetch_add(d, Ordering::Relaxed);
        for _ in 0..5 {
            facts.set(blank);
            pass(1_000);
            facts.picture_asked();
            pass(2_000);
            facts.set(Moment::default());
            pass(6 * 60_000);
        }
        facts.set(blank);
        facts.picture_asked();
        assert!(!facts.hides_windows(), "it may be another short one");
        pass(NO_ACCIDENT_MS);
        assert!(facts.hides_windows());
    }

    /// A script whose locks outlast the time in which a request may cross,
    /// and which lets go for a second only.
    #[test]
    fn a_lock_taken_again_at_once_is_no_ordinary_one() {
        let locked = Moment {
            locked: true,
            ..Moment::default()
        };
        let (ms, facts) = by_hand();
        let pass = |d: u64| ms.fetch_add(d, Ordering::Relaxed);
        for round in 0..50 {
            facts.set(locked);
            pass(2_000);
            facts.picture_asked();
            assert_eq!(facts.hides_windows(), round < 2, "round {round}");
            pass(NO_ACCIDENT_MS);
            facts.set(Moment::default());
            pass(1_000);
        }
    }

    /// Fixed numbers that look random (xorshift).
    struct Random(u64);

    impl Random {
        fn new(seed: u64) -> Random {
            let mut r = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            (0..8).for_each(|_| _ = r.next());
            r
        }

        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        /// From `low` up to, not including, `high`.
        fn between(&mut self, low: u64, high: u64) -> u64 {
            low + self.next() % (high - low)
        }

        /// The time to the next picture, as faro-core's `scheduler.rs` draws
        /// it for a mean of `mean_secs`.
        fn until_the_next_picture(&mut self, mean_secs: u64) -> u64 {
            let part = ((self.next() >> 11) as f64 + 0.5) / (1_u64 << 53) as f64;
            let ms = (-part.ln() * mean_secs as f64 * 1_000.0) as u64;
            let least = (mean_secs / 4).max(15) * 1_000;
            ms.clamp(least, (3 * mean_secs).min(900) * 1_000)
        }
    }

    /// What came of the pictures asked for while a script took the lock and
    /// let go of it again.
    #[derive(Debug, Default)]
    struct Pictures {
        all: u32,
        /// While the agent took the session for locked.
        behind: u32,
        /// Of those, the ones without app and title.
        hidden: u32,
        /// The most of `hidden` with no other picture in between.
        in_a_row: u32,
    }

    /// A script that takes the lock and lets go of it for ever, and a service
    /// that believes none of it.
    #[derive(Clone, Copy)]
    struct Script {
        /// The member's pace of pictures.
        mean_secs: u64,
        /// How long after one of the agent's reads the first lock begins.
        phase_ms: u64,
        /// It sees a picture being taken, and keeps the lock for so long then.
        keep_ms: Option<u64>,
        seed: u64,
    }

    impl Script {
        /// A hundred hours of it. `next` gives how long a lock (`true`) or a
        /// time without one lasts. The agent reads every
        /// [`crate::session::POLL`], as it does.
        fn run(self, mut next: impl FnMut(&mut Random, bool) -> u64) -> Pictures {
            const POLL_MS: u64 = crate::session::POLL.as_millis() as u64;
            let mut random = Random::new(self.seed);
            let (ms, facts) = by_hand();
            let start = ms.load(Ordering::Relaxed);
            let (mut locked, mut kept) = (false, false);
            let mut toggle = start + self.phase_ms;
            let mut read = start;
            let mut picture = start + random.until_the_next_picture(self.mean_secs);
            let mut seen = Pictures::default();
            let mut row = 0;
            loop {
                let now = toggle.min(read).min(picture);
                if now > start + 100 * 3_600_000 {
                    return seen;
                }
                ms.store(now, Ordering::Relaxed);
                if now == toggle {
                    locked = !locked;
                    kept = false;
                    toggle += next(&mut random, locked);
                } else if now == read {
                    facts.set(Moment {
                        locked,
                        ..Moment::default()
                    });
                    read += POLL_MS;
                } else {
                    facts.picture_asked();
                    let hidden = facts.hides_windows();
                    seen.all += 1;
                    seen.behind += u32::from(facts.locked());
                    seen.hidden += u32::from(hidden);
                    row = if hidden { row + 1 } else { 0 };
                    seen.in_a_row = seen.in_a_row.max(row);
                    picture += random.until_the_next_picture(self.mean_secs);
                    if let Some(keep) = self.keep_ms.filter(|_| locked && !kept) {
                        toggle = now + keep;
                        kept = true;
                    }
                }
            }
        }

        /// The same at both paces, wherever its locks fall between the
        /// agent's reads. At most `usual` and `slowest` parts in a hundred of
        /// all pictures may come without app and title.
        fn hides_at_most(
            keep_ms: Option<u64>,
            what: &str,
            [usual, slowest]: [f64; 2],
            mut next: impl FnMut(&mut Random, bool) -> u64,
        ) {
            for (mean_secs, most) in [(60, usual), (300, slowest)] {
                for phase_ms in [300, 900, 1_500] {
                    let script = Script {
                        mean_secs,
                        phase_ms,
                        keep_ms,
                        seed: mean_secs + phase_ms,
                    };
                    let seen = script.run(&mut next);
                    let share = 100.0 * f64::from(seen.hidden) / f64::from(seen.all);
                    let line = format!(
                        "{what}, a picture every {mean_secs} s: {share:.1} % hidden, {seen:?}"
                    );
                    println!("{line}");
                    assert!(seen.behind > 0 && share <= most, "{line}");
                }
            }
        }
    }

    /// A script may choose how long it takes the lock and how long it lets
    /// go: none of these keeps the app and the title from more than a few
    /// pictures. Each length is tried at three places between two reads, so
    /// that 9 and 11 seconds are also seen as 10 and 10.
    #[test]
    fn no_length_of_lock_hides_for_long() {
        const LIMIT: u64 = HASTY_MS / 1_000;
        for (on, off) in [
            (3, 2),
            (9, 11),
            (10, 10),
            (11, 9),
            (12, 12),
            (12, 1),
            (12, 40),
            (16, 62),
            (30, 30),
            (60, 60),
            (LIMIT - 2, LIMIT - 2),
            (LIMIT, LIMIT),
            (LIMIT + 2, LIMIT + 2),
            (LIMIT + 2, 2),
            (LIMIT + 2, 3 * LIMIT),
            (600, 600),
        ] {
            let what = format!("{on} s locked and {off} s not");
            Script::hides_at_most(None, &what, [1.0, 5.0], |_, locked| {
                1_000 * if locked { on } else { off }
            });
        }
    }

    /// The same for locks of ever changing lengths.
    #[test]
    fn no_irregular_pattern_hides_for_long() {
        for (low, high) in [(2, 20), (8, 16), (10, 14), (11, 60), (60, 120), (2, 300)] {
            let what = format!("{low} to {high} s each");
            Script::hides_at_most(None, &what, [1.0, 5.0], |random, _| {
                random.between(low * 1_000, high * 1_000)
            });
        }
    }

    /// A script that sees when a picture is taken, and then keeps the lock
    /// until it isn't hasty any more. It can do no better than to leave long
    /// times without a lock, too.
    #[test]
    fn a_script_that_sees_the_pictures_gains_little() {
        for keep in [15, 62, HASTY_MS / 1_000 + 2, 180] {
            for off in [2, 62, HASTY_MS / 1_000 + 2, 240] {
                let what = format!("9 s locked, {keep} after a picture, and {off} s not");
                let keep_ms = Some(keep * 1_000);
                Script::hides_at_most(keep_ms, &what, [4.0, 12.0], |_, locked| {
                    1_000 * if locked { 9 } else { off }
                });
            }
        }
    }

    /// Ordinary locks, minutes long and minutes apart, for a hundred of them:
    /// each catches a request on its way, and all of them hide throughout.
    #[test]
    fn a_long_run_of_ordinary_locks_stays_believed() {
        const MINUTE: u64 = 60_000;
        let mut random = Random::new(1);
        let (ms, facts) = by_hand();
        let pass = |d: u64| ms.fetch_add(d, Ordering::Relaxed);
        for lock in 0..100 {
            facts.set(Moment {
                locked: true,
                ..Moment::default()
            });
            assert!(facts.hides_windows(), "lock {lock}");
            pass(random.between(0, 3_000));
            facts.picture_asked();
            for _ in 0..random.between(4, 60) {
                assert!(facts.hides_windows(), "lock {lock}");
                pass(MINUTE / 2);
            }
            assert!(facts.hides_windows(), "lock {lock}");
            facts.set(Moment::default());
            for _ in 0..random.between(2, 20) {
                facts.picture_asked();
                assert!(!facts.hides_windows());
                pass(MINUTE);
            }
        }
    }

    #[test]
    fn only_time_in_use_counts() {
        let (ms, facts) = by_hand();
        let mut changes = facts.changes();
        let pass = |d: u64| ms.fetch_add(d, Ordering::Relaxed);
        let in_use = || facts.time_in_use().as_millis();
        pass(1_000);
        assert_eq!(in_use(), 1_000);
        let locked = Moment {
            locked: true,
            ..Moment::default()
        };
        facts.set(locked);
        assert!(changes.has_changed().unwrap());
        assert_eq!(*changes.borrow_and_update(), locked);
        pass(60_000);
        facts.set(locked);
        assert!(!changes.has_changed().unwrap(), "nothing new");
        assert_eq!(in_use(), 1_000);
        assert!(facts.clone().locked());
        facts.set(Moment {
            asleep: true,
            ..Moment::default()
        });
        pass(7_000);
        assert!(!facts.awake());
        assert_eq!(in_use(), 1_000);
        // Blank without a lock.
        facts.set(Moment {
            shield_up: true,
            ..Moment::default()
        });
        pass(7_000);
        assert!(!facts.locked());
        assert_eq!(in_use(), 1_000);
        facts.set(Moment {
            wakes: 1,
            ..Moment::default()
        });
        pass(500);
        assert_eq!(in_use(), 1_500);
    }

    #[tokio::test]
    async fn a_read_asked_for_is_one_begun_afterwards_on_both_sides() {
        const LIMIT: Duration = Duration::from_secs(5);
        let locked = Moment {
            locked: true,
            ..Moment::default()
        };
        // Nobody reads: nothing to wait for.
        assert_eq!(
            SessionFacts::default().read_again(LIMIT).await,
            Moment::default()
        );

        let facts = SessionFacts::new(real_clock(), true);
        let mut requests = facts.requests();
        let before = *requests.borrow_and_update();
        let asking = tokio::spawn({
            let facts = facts.clone();
            async move { facts.read_again(LIMIT).await }
        });
        requests.changed().await.unwrap();
        let after = *requests.borrow_and_update();
        // A read that had begun before it was asked, then one side alone.
        facts.was_read(Side::Logind, before);
        facts.was_read(Side::Desktop, before);
        facts.was_read(Side::Logind, after);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!asking.is_finished());
        facts.set(locked);
        facts.was_read(Side::Desktop, after);
        assert_eq!(asking.await.unwrap(), locked);

        // Nobody answers: what is known.
        let short = Duration::from_millis(50);
        assert_eq!(facts.read_again(short).await, locked);
    }
}
