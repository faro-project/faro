//! [`SessionFacts`]: what other parts of the agent need to know of the
//! session, without a bus of their own.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::watch;

use super::state::{real_clock, Clock};

/// The session at one moment. It changes when the session is locked or
/// unlocked, falls asleep or wakes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Moment {
    pub locked: bool,
    /// logind has said the computer is about to sleep, and not yet that it
    /// is awake.
    pub asleep: bool,
    /// How many times it has woken since the agent started. Counted also
    /// when only the clocks showed the sleep, and `asleep` was never set.
    pub wakes: u32,
}

impl Moment {
    /// Someone can be at the screen.
    fn in_use(self) -> bool {
        !self.locked && !self.asleep
    }
}

struct Told {
    moment: Moment,
    /// Awake and unlocked time up to `since`.
    unlocked_ms: u64,
    since_ms: u64,
}

struct Inner {
    clock: Clock,
    told: Mutex<Told>,
    changed: watch::Sender<Moment>,
}

/// Whether the session is locked or asleep, how long it has been neither,
/// and a way to wait for that to change. Clones share one state; asking
/// costs nothing. Kept up to date by [`super::LogindSessionState`]'s own
/// thread, so also while nobody asks the state itself.
///
/// The default is a session about which nothing is known: never locked,
/// never asleep.
#[derive(Clone)]
pub struct SessionFacts(Arc<Inner>);

impl Default for SessionFacts {
    fn default() -> Self {
        Self::new(real_clock())
    }
}

impl std::fmt::Debug for SessionFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SessionFacts").field(&self.now()).finish()
    }
}

impl SessionFacts {
    pub(super) fn new(clock: Clock) -> SessionFacts {
        let since_ms = clock().monotonic_ms;
        SessionFacts(Arc::new(Inner {
            clock,
            told: Mutex::new(Told {
                moment: Moment::default(),
                unlocked_ms: 0,
                since_ms,
            }),
            changed: watch::channel(Moment::default()).0,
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

    /// How long the session has been awake and unlocked since the agent
    /// started. For a wait that only such time counts towards: remember
    /// this, and compare.
    pub fn unlocked_time(&self) -> Duration {
        let told = self.lock();
        let running = if told.moment.in_use() {
            (self.0.clock)().monotonic_ms.saturating_sub(told.since_ms)
        } else {
            0
        };
        Duration::from_millis(told.unlocked_ms.saturating_add(running))
    }

    /// Wakes the holder at every change (`changed().await`), an unlock and a
    /// wake among them.
    pub fn changes(&self) -> watch::Receiver<Moment> {
        self.0.changed.subscribe()
    }

    /// The session's state from now on.
    pub(super) fn set(&self, moment: Moment) {
        let mut told = self.lock();
        if told.moment == moment {
            return;
        }
        let now = (self.0.clock)().monotonic_ms;
        if told.moment.in_use() {
            told.unlocked_ms += now.saturating_sub(told.since_ms);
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

    #[test]
    fn only_awake_and_unlocked_time_counts() {
        let ms = Arc::new(AtomicU64::new(5_000));
        let facts = SessionFacts::new({
            let ms = ms.clone();
            Arc::new(move || Clocks {
                monotonic_ms: ms.load(Ordering::Relaxed),
                boottime_ms: 0,
            })
        });
        let mut changes = facts.changes();
        let pass = |d: u64| ms.fetch_add(d, Ordering::Relaxed);
        let unlocked = || facts.unlocked_time().as_millis();
        pass(1_000);
        assert_eq!(unlocked(), 1_000);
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
        assert_eq!(unlocked(), 1_000);
        assert!(facts.clone().locked());
        facts.set(Moment {
            asleep: true,
            ..Moment::default()
        });
        pass(7_000);
        assert!(!facts.awake());
        assert_eq!(unlocked(), 1_000);
        facts.set(Moment {
            wakes: 1,
            ..Moment::default()
        });
        pass(500);
        assert_eq!(unlocked(), 1_500);
    }
}
