//! [`SessionFacts`]: what other parts of the agent need to know of the
//! session, without a bus of their own.

use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use faro_platform::LockBelief;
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

struct Told {
    moment: Moment,
    /// The time in use up to `since`.
    in_use_ms: u64,
    since_ms: u64,
}

/// How far the reading has come: for each side ([`Side`]), the last request
/// for a read ([`SessionFacts::read_again`]) that a good read has followed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Followed([u64; 2]);

struct Inner {
    clock: Clock,
    told: Mutex<Told>,
    /// What the service says of the session's locks; it believes them if
    /// nobody says ([`SessionFacts::believed_as`]).
    believes: OnceLock<LockBelief>,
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
            }),
            believes: OnceLock::new(),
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

    /// The service's word for whether it believes this session's locks. Only
    /// the first call counts.
    pub fn believed_as(&self, belief: LockBelief) {
        let _ = self.0.believes.set(belief);
    }

    /// Whether the app in front and its title are to be kept back
    /// ([`crate::front`]): behind a lock, or a lock screen or screen saver,
    /// that the service believes.
    ///
    /// The session's own word for a lock can be false (LINUX.md §7.3), so
    /// the service stops believing one while the computer is in use, and
    /// asks for pictures again (`lock_claim.rs` in faro-service). A picture
    /// is rated by the app and the title that come with it, so they must
    /// come back with it. The service says so itself ([`LockBelief`]),
    /// before the first such picture. The agent once worked it out from the
    /// requests for pictures it got behind a lock. That can't be done: a
    /// script chooses when to let go of its lock and take it again, and with
    /// each rule tried there was a rhythm that hid the app from a good part
    /// of the pictures, or a real lock that hid nothing.
    ///
    /// The answer can change while a lock lasts, so ask at every read.
    pub fn hides_windows(&self) -> bool {
        self.now().behind_lock() && self.0.believes.get().is_none_or(LockBelief::believed)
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
        self.0.changed.send_replace(moment);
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

    /// Behind a lock, a lock screen or a screen saver the window is kept
    /// back, unless the service says that it doesn't believe the lock. How
    /// often the lock is taken and let go, and what is captured meanwhile,
    /// changes nothing.
    #[test]
    fn only_a_lock_the_service_believes_hides_the_window() {
        let locked = Moment {
            locked: true,
            ..Moment::default()
        };
        let blank = Moment {
            shield_up: true,
            ..Moment::default()
        };
        let (_, facts) = by_hand();
        facts.set(locked);
        assert!(facts.hides_windows(), "nobody says otherwise");
        let service = LockBelief::default();
        facts.believed_as(service.clone());
        for lock in [locked, blank] {
            for believed in [true, false, true] {
                service.service_said(believed);
                for _ in 0..3 {
                    facts.set(lock);
                    assert_eq!(facts.hides_windows(), believed);
                    facts.set(Moment::default());
                    assert!(!facts.hides_windows());
                }
            }
            // It changes its mind while the lock lasts.
            facts.set(lock);
            service.service_said(false);
            assert!(!facts.hides_windows());
            service.service_said(true);
            assert!(facts.hides_windows());
            facts.set(Moment::default());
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
