//! The agent's session state (LINUX.md §7.3, task T10): idle, locked,
//! display off and sleep, for `faro_platform::SessionState`.
//!
//! | What | Read from |
//! |---|---|
//! | **Locked** | logind's `LockedHint` for the agent's own session (`XDG_SESSION_ID`, which the service set), confirmed by the desktop |
//! | **Idle** | Mutter's `IdleMonitor` on GNOME; KWin over Wayland on KDE ([`crate::wayland`]); elsewhere logind's `IdleHint` and `IdleSinceHintMonotonic`, where the desktop sets them. On X11 the server's own idle time is read instead ([`crate::x11::session`]) |
//! | **Display off** | Mutter's `DisplayConfig` (`PowerSaveMode`) on GNOME; KWin's screens on KDE ([`crate::wayland`]); DPMS on X11 |
//! | **Sleep** | logind's `PrepareForSleep` signal, and the two clocks (`CLOCK_BOOTTIME` minus `CLOCK_MONOTONIC` is the time spent suspended) |
//!
//! **A hint is a claim, not a fact.** logind lets the owner of a session
//! set its `LockedHint` and `IdleHint`, so one command of the member's makes
//! logind say "locked" while they work. So:
//!
//! * "Locked" counts only while the desktop agrees, where it can be asked:
//!   the shell on GNOME, KWin on KDE, the desktop's screen saver on X11.
//!   GNOME Shell without a lock screen (it has none without GDM) says no.
//!   When the hint says locked and the desktop says it isn't, the session is
//!   not locked, and the log says so once. When nobody can be asked, the
//!   hint is kept.
//! * GNOME raises its lock screen, without a lock, also when it blanks the
//!   screen of a session that doesn't lock by itself, or not yet, and logind
//!   hears nothing. That counts as locked: the lock screen covers the desktop
//!   until the first key press, and GNOME ends the screen share under it and
//!   allows none, so every capture would fail. The word is the shell's own,
//!   not one that a program of the member's can put in its place. What bounds
//!   it is what bounds every lock: the service stops believing one that is
//!   never idle.
//! * **The app in front and its title** are kept back behind a lock
//!   ([`crate::front`]), but not behind one the service doesn't believe: when
//!   it goes on asking for pictures all the same, the window is told again
//!   ([`SessionFacts::hides_windows`]). So a false lock hides both for a
//!   little longer than it stops the captures: from the first one or two
//!   pictures behind it. One that is let go and taken again all the time
//!   hides them from the first two or three, and after that from one now and
//!   then: fewer than 1 picture in 100 at the usual pace of one a minute, up
//!   to about 4 in 100 at the slowest, one every five minutes. A script that
//!   sees when a picture is taken can do somewhat better (LINUX.md §7.1).
//! * An idle time that only `IdleHint` vouches for is 0 while the session is
//!   locked, because the service believes a lock for as long as the session
//!   is idle. On GNOME and KDE the hint is never used for idle time.
//!
//! **Who is asked.** Not a well-known name, which another program may hold:
//! Mutter lets anybody take `org.gnome.Mutter.IdleMonitor` and
//! `org.gnome.Mutter.DisplayConfig` from it, and the shell
//! `org.gnome.Shell`. The agent finds the bus
//! connection of the system's own GNOME Shell or KWin (§5.4) and asks that
//! connection, for as long as it lasts. If there is none, idle is 0 and the
//! display is on.
//!
//! **On X11** any screen saver of the desktop's that says it is up is taken
//! for a lock ([`SCREEN_SAVERS`]), whatever the hint says, because some
//! lockers don't tell logind. It must run a file of root's, and is never
//! started by asking. A screen saver that is up without a lock counts too;
//! the first key press ends it. xscreensaver and i3lock may have no such
//! name on the bus: then only the hint is left. On X11 none of this is a
//! guarantee: a script run by the system's Python is a file of root's, too
//! (§5.4). What bounds a false lock there is the service, which stops
//! believing one that is never idle.
//!
//! **Never stale.** A thread of its own reads logind and the desktop every
//! [`POLL`], each independently, over connections it keeps; a read that takes
//! longer than [`ROUND_LIMIT`] or fails in any part changes nothing. After
//! [`STALE_AFTER`] without a good read, what that side said is forgotten: not
//! locked, idle 0, display on, which is what capture goes on under. The
//! trait's calls only look at the last values and never wait on a bus.
//!
//! **Sleep once.** `PrepareForSleep(true)` is `SystemSleep` at once, before
//! the computer sleeps; `(false)` is `SystemWake`. The clocks show the same
//! sleep afterwards and add nothing. They are what is left when the signal
//! doesn't come, and then report both together after the wake
//! ([`SleepRule`]). Faro doesn't delay the sleep (no inhibitor).
//!
//! Run on headless GNOME Shell 46 and KWin 5.27 (spike L8, LINUX.md §19).

use std::time::Duration;

use faro_platform::session::{SessionSnapshot, SessionWatch, SLEEP_DETECTION_THRESHOLD};
use faro_platform::SessionChange;

use crate::wayland::Seen;

#[cfg(target_os = "linux")]
mod buses;
#[cfg(target_os = "linux")]
mod facts;
#[cfg(target_os = "linux")]
mod state;

#[cfg(target_os = "linux")]
pub use facts::{AskedCapture, Moment, SessionFacts};
#[cfg(target_os = "linux")]
pub use state::{Clock, Desktop, LogindSessionState, Observed, Options, ScreenSavers};

/// How often the buses are read.
pub const POLL: Duration = Duration::from_secs(2);
/// How long one read of logind, or of the desktop, may take.
pub const ROUND_LIMIT: Duration = Duration::from_secs(2);
/// How long the last good read counts when none follows.
pub const STALE_AFTER: Duration = Duration::from_secs(30);

/// The screen savers asked on X11: bus name (also the interface) and object.
/// `org.freedesktop.ScreenSaver` is Plasma's on X11, and light-locker's.
pub const SCREEN_SAVERS: &[(&str, &str)] = &[
    (
        "org.freedesktop.ScreenSaver",
        "/org/freedesktop/ScreenSaver",
    ),
    ("org.xfce.ScreenSaver", "/org/xfce/ScreenSaver"),
    ("org.cinnamon.ScreenSaver", "/org/cinnamon/ScreenSaver"),
    ("org.mate.ScreenSaver", "/org/mate/ScreenSaver"),
];

/// The two clocks, read together (ms).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Clocks {
    /// `CLOCK_BOOTTIME`: counts while the computer is suspended.
    pub boottime_ms: u64,
    /// `CLOCK_MONOTONIC`: doesn't.
    pub monotonic_ms: u64,
}

impl Clocks {
    /// Time spent suspended since boot.
    pub fn slept(self) -> Duration {
        Duration::from_millis(self.boottime_ms.saturating_sub(self.monotonic_ms))
    }
}

/// Who says how long nobody has touched the keyboard or mouse.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IdleSource {
    /// Nobody: idle is 0, so capture isn't skipped on a guess.
    #[default]
    Nobody,
    /// Mutter, from the system's own GNOME Shell.
    Mutter,
    /// The X server.
    XServer,
    /// The compositor, over `ext_idle_notifier_v1` ([`crate::wayland`]).
    IdleNotify,
    /// KWin, over its older `org_kde_kwin_idle`.
    KwinIdle,
    /// logind's `IdleHint`, which the member can set.
    LogindHint,
}

/// What logind said of the session, in one answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hints {
    /// `LockedHint`.
    pub locked: bool,
    /// `IdleHint`.
    pub idle: bool,
    /// `IdleSinceHintMonotonic`, in µs; 0 when unset.
    pub idle_since_us: u64,
}

/// What the desktop said, in one round.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Word {
    /// Whether its lock screen or screen saver is up. `None`: nobody to ask.
    pub lock: Option<bool>,
    /// Milliseconds without input.
    pub idle_ms: Option<u64>,
    pub display_off: bool,
}

/// How the two are weighed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    pub stale_after: Duration,
    /// logind's hint may stand in for the idle time.
    pub idle_from_hint: bool,
    /// The desktop's word is enough for a lock (GNOME, X11).
    pub lock_without_hint: bool,
}

/// The last good reads, each with when it was made (`CLOCK_MONOTONIC`, ms).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Readings {
    pub logind: Option<(Hints, u64)>,
    pub desktop: Option<(Word, u64)>,
    /// What the Wayland compositor says itself, as of now: it forgets what
    /// is old. `None`: it isn't asked.
    pub compositor: Option<Seen>,
}

/// The session's state, as far as it can be known.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Judged {
    pub locked: bool,
    /// The desktop says its lock screen is up, whatever logind says.
    pub shield_up: bool,
    pub idle_secs: u64,
    pub idle_source: IdleSource,
    pub display_off: bool,
    /// logind says locked and the desktop says it isn't.
    pub contradicted: bool,
}

fn fresh<T: Copy>(read: Option<(T, u64)>, now_ms: u64, stale_after: Duration) -> Option<(T, u64)> {
    read.filter(|(_, at)| u128::from(now_ms.saturating_sub(*at)) < stale_after.as_millis())
}

/// Weigh the last reads at `now_ms` (`CLOCK_MONOTONIC`). See the module docs.
pub fn judge(read: &Readings, now_ms: u64, rules: Rules) -> Judged {
    let hints = fresh(read.logind, now_ms, rules.stale_after).map(|(h, _)| h);
    let desktop = fresh(read.desktop, now_ms, rules.stale_after);
    let word = desktop.map(|(w, _)| w).unwrap_or_default();
    let hint = hints.is_some_and(|h| h.locked);
    let locked = match word.lock {
        Some(up) => up && (hint || rules.lock_without_hint),
        None => hint,
    };
    let seen = read.compositor.unwrap_or_default();
    let (idle_ms, idle_source) = match (desktop, hints) {
        // Nothing has been touched since it was read, as far as is known.
        (Some((w, at)), _) if w.idle_ms.is_some() => (
            w.idle_ms
                .unwrap_or(0)
                .saturating_add(now_ms.saturating_sub(at)),
            IdleSource::Mutter,
        ),
        _ if seen.idle.is_some() => seen.idle.unwrap_or_default(),
        (_, Some(h)) if rules.idle_from_hint && h.idle && h.idle_since_us > 0 && !locked => (
            now_ms.saturating_sub(h.idle_since_us / 1000),
            IdleSource::LogindHint,
        ),
        _ => (0, IdleSource::Nobody),
    };
    Judged {
        locked,
        shield_up: word.lock == Some(true),
        idle_secs: idle_ms / 1000,
        idle_source,
        display_off: word.display_off || seen.display_off,
        contradicted: hint && word.lock == Some(false),
    }
}

/// Turns logind's `PrepareForSleep` and the two clocks into one
/// `SystemSleep` and one `SystemWake` for each sleep.
#[derive(Debug, Clone)]
pub struct SleepRule {
    /// The time spent suspended that is accounted for.
    slept: Duration,
    /// logind said the computer is about to sleep, and when
    /// (`CLOCK_MONOTONIC`, which stands still during the sleep).
    falling_asleep: Option<u64>,
    /// When the clocks alone showed a sleep.
    seen_by_clocks: Option<u64>,
    /// How many sleeps have ended.
    wakes: u32,
    edges: Vec<SessionChange>,
}

/// logind says "about to sleep", waits at most five seconds (its default)
/// for programs that asked for time, and says "awake" also when the sleep
/// failed. Awake this long after the first, the second was missed.
const LONGEST_FALLING_ASLEEP_MS: u64 = 60_000;
/// Signals this soon after the clocks showed a sleep belong to it: the
/// computer slept before the agent got to read them.
const LATE_SIGNALS_MS: u64 = 10_000;

impl SleepRule {
    pub fn new(now: Clocks) -> SleepRule {
        SleepRule {
            slept: now.slept(),
            falling_asleep: None,
            seen_by_clocks: None,
            wakes: 0,
            edges: Vec::new(),
        }
    }

    /// Between "about to sleep" and "awake".
    pub fn asleep(&self) -> bool {
        self.falling_asleep.is_some()
    }

    pub fn wakes(&self) -> u32 {
        self.wakes
    }

    fn wake(&mut self) {
        self.falling_asleep = None;
        self.wakes = self.wakes.wrapping_add(1);
        self.edges.push(SessionChange::SystemWake);
    }

    /// Look at the clocks.
    pub fn look(&mut self, now: Clocks) {
        let slept = now.slept();
        let grown = slept.saturating_sub(self.slept) >= SLEEP_DETECTION_THRESHOLD;
        // Never down: clocks read earlier, or a hair apart, would show the
        // same sleep again.
        self.slept = self.slept.max(slept);
        match self.falling_asleep {
            // The sleep logind spoke of.
            Some(_) if grown => {}
            Some(at) if now.monotonic_ms.saturating_sub(at) >= LONGEST_FALLING_ASLEEP_MS => {
                #[cfg(target_os = "linux")]
                tracing::warn!("logind never said that the computer is awake again");
                self.wake();
            }
            Some(_) => {}
            None if grown => {
                self.seen_by_clocks = Some(now.monotonic_ms);
                self.edges.push(SessionChange::SystemSleep);
                self.wake();
            }
            None => {}
        }
    }

    /// logind's `PrepareForSleep(start)`.
    pub fn prepare(&mut self, start: bool, now: Clocks) {
        self.look(now);
        if !start {
            if self.asleep() {
                self.wake();
            }
            return;
        }
        let late = self
            .seen_by_clocks
            .is_some_and(|at| now.monotonic_ms.saturating_sub(at) < LATE_SIGNALS_MS);
        if !late && !self.asleep() {
            self.falling_asleep = Some(now.monotonic_ms);
            self.edges.push(SessionChange::SystemSleep);
        }
    }

    pub fn take(&mut self) -> Vec<SessionChange> {
        std::mem::take(&mut self.edges)
    }
}

/// Session changes, each reported once: lock and display from two looks at
/// them, sleep from a [`SleepRule`].
#[derive(Debug, Clone)]
pub struct Edges(SessionWatch);

impl Default for Edges {
    fn default() -> Self {
        Edges(SessionWatch::new(Self::snapshot(false, false)))
    }
}

impl Edges {
    fn snapshot(locked: bool, display_asleep: bool) -> SessionSnapshot {
        SessionSnapshot {
            locked,
            display_asleep,
            // The clocks are the sleep rule's.
            slept: Duration::ZERO,
        }
    }

    /// The changes since the last call, in the order they most plausibly
    /// happened: lock and display off, then `sleep`, then display on and
    /// unlock.
    pub fn observe(
        &mut self,
        locked: bool,
        display_asleep: bool,
        sleep: Vec<SessionChange>,
    ) -> Vec<SessionChange> {
        let (mut all, up): (Vec<_>, Vec<_>) = self
            .0
            .observe(Self::snapshot(locked, display_asleep))
            .into_iter()
            .partition(|c| matches!(c, SessionChange::Locked | SessionChange::DisplaySleep));
        all.extend(sleep);
        all.extend(up);
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SessionChange::*;

    const GNOME: Rules = Rules {
        stale_after: STALE_AFTER,
        idle_from_hint: false,
        lock_without_hint: true,
    };
    const KDE: Rules = Rules {
        lock_without_hint: false,
        ..GNOME
    };
    const OTHER: Rules = Rules {
        idle_from_hint: true,
        ..KDE
    };
    const X11: Rules = Rules {
        lock_without_hint: true,
        ..OTHER
    };

    fn hints(locked: bool) -> Hints {
        Hints {
            locked,
            ..Hints::default()
        }
    }

    fn says(lock: Option<bool>) -> Word {
        Word {
            lock,
            ..Word::default()
        }
    }

    fn at(hints: Hints, word: Word, read_ms: u64) -> Readings {
        Readings {
            logind: Some((hints, read_ms)),
            desktop: Some((word, read_ms)),
            compositor: None,
        }
    }

    #[test]
    fn a_lock_needs_the_hint_and_the_desktop_where_it_can_be_asked() {
        let locked = |hint, lock, rules| judge(&at(hints(hint), says(lock), 0), 0, rules).locked;
        for rules in [GNOME, KDE, OTHER] {
            assert!(locked(true, Some(true), rules));
            assert!(!locked(true, Some(false), rules));
            assert!(locked(true, None, rules), "nobody to ask: the hint");
            assert!(!locked(false, None, rules));
        }
        for rules in [KDE, OTHER] {
            let j = judge(&at(hints(false), says(Some(true)), 0), 0, rules);
            assert!(!j.locked && j.shield_up);
        }
        // GNOME's lock screen can be up without a lock, over a blank screen.
        assert!(locked(false, Some(true), GNOME));
        assert!(locked(false, Some(true), X11), "a locker of its own");
        assert!(!locked(true, Some(false), X11));
        assert!(locked(true, None, X11));
        let j = judge(&at(hints(true), says(Some(false)), 0), 0, GNOME);
        assert!(j.contradicted);
        assert!(!judge(&at(hints(true), says(None), 0), 0, GNOME).contradicted);
    }

    #[test]
    fn idle_is_mutters_and_the_hint_never_supports_a_lock() {
        let idle_hint = |locked| Hints {
            locked,
            idle: true,
            idle_since_us: 40_000_000,
        };
        let mutter = Word {
            lock: Some(true),
            idle_ms: Some(30_000),
            ..Word::default()
        };
        // Mutter's count grows from when it was read.
        let j = judge(&at(idle_hint(true), mutter, 100_000), 105_000, GNOME);
        assert_eq!((j.idle_secs, j.idle_source), (35, IdleSource::Mutter));
        // On GNOME nobody else is asked.
        let j = judge(&at(idle_hint(false), says(None), 100_000), 100_000, GNOME);
        assert_eq!((j.idle_secs, j.idle_source), (0, IdleSource::Nobody));
        // Elsewhere the hint counts, but not under a lock.
        let j = judge(&at(idle_hint(false), says(None), 100_000), 100_000, OTHER);
        assert_eq!((j.idle_secs, j.idle_source), (60, IdleSource::LogindHint));
        let j = judge(&at(idle_hint(true), says(None), 100_000), 100_000, OTHER);
        assert_eq!((j.locked, j.idle_secs), (true, 0));
        let not_idle = Hints {
            idle: false,
            ..idle_hint(false)
        };
        let j = judge(&at(not_idle, says(None), 100_000), 100_000, OTHER);
        assert_eq!(j.idle_secs, 0);
        assert_eq!(judge(&Readings::default(), 9, OTHER), Judged::default());
    }

    #[test]
    fn the_compositor_tells_the_idle_time_under_a_lock_too() {
        let idle_hint = Hints {
            locked: true,
            idle: true,
            idle_since_us: 1,
        };
        let mut read = at(idle_hint, says(Some(true)), 100_000);
        read.compositor = Some(Seen {
            idle: Some((400_000, IdleSource::IdleNotify)),
            display_off: true,
        });
        let j = judge(&read, 101_000, GNOME);
        assert_eq!((j.idle_secs, j.idle_source), (400, IdleSource::IdleNotify));
        assert!(j.locked && j.display_off);
        // Nobody there to say: in use, and on.
        read.compositor = Some(Seen::default());
        let j = judge(&read, 101_000, GNOME);
        assert_eq!((j.idle_secs, j.idle_source), (0, IdleSource::Nobody));
        assert!(j.locked && !j.display_off);
    }

    #[test]
    fn what_was_read_long_ago_is_forgotten_side_by_side() {
        let word = Word {
            lock: Some(true),
            idle_ms: Some(1_000),
            display_off: true,
        };
        let mut read = at(hints(true), word, 10_000);
        let j = judge(&read, 39_999, GNOME);
        assert_eq!((j.locked, j.idle_secs, j.display_off), (true, 30, true));
        assert_eq!(judge(&read, 40_000, GNOME), Judged::default());
        // The desktop hangs: the hint is what is left, and idle is 0.
        read.logind = Some((hints(true), 40_000));
        let j = judge(&read, 40_000, GNOME);
        assert_eq!((j.locked, j.idle_secs, j.display_off), (true, 0, false));
        // logind hangs: no lock where it takes both, but the desktop's idle
        // time.
        let mut read = at(hints(true), word, 10_000);
        read.desktop = Some((word, 40_000));
        for (rules, locked) in [(KDE, false), (GNOME, true)] {
            let j = judge(&read, 40_000, rules);
            assert_eq!((j.locked, j.idle_secs, j.display_off), (locked, 1, true));
        }
    }

    /// The clocks after `awake` ms awake and `asleep` ms asleep.
    fn clocks(awake: u64, asleep: u64) -> Clocks {
        Clocks {
            monotonic_ms: awake,
            boottime_ms: awake + asleep,
        }
    }

    #[test]
    fn sleep_is_the_difference_of_the_clocks() {
        assert_eq!(clocks(4_000, 6_000).slept(), Duration::from_secs(6));
        // Read in the other order, monotonic can be a hair ahead.
        let c = Clocks {
            monotonic_ms: 4_001,
            boottime_ms: 4_000,
        };
        assert_eq!(c.slept(), Duration::ZERO);
    }

    #[test]
    fn a_sleep_logind_announced_is_reported_once() {
        let mut r = SleepRule::new(clocks(1_000, 0));
        r.prepare(true, clocks(2_000, 0));
        assert_eq!(r.take(), vec![SystemSleep], "before it sleeps");
        assert!(r.asleep());
        // Awake again; the clocks are looked at before the signal is read.
        r.look(clocks(3_000, 3_600_000));
        assert!(r.take().is_empty());
        r.prepare(false, clocks(3_100, 3_600_000));
        assert_eq!(r.take(), vec![SystemWake]);
        assert!(!r.asleep());
        assert_eq!(r.wakes(), 1);
        r.look(clocks(60_000, 3_600_000));
        assert!(r.take().is_empty());
        // The other order: the signal first, then the clocks.
        r.prepare(true, clocks(61_000, 3_600_000));
        r.prepare(false, clocks(62_000, 7_200_000));
        r.look(clocks(63_000, 7_200_000));
        assert_eq!(r.take(), vec![SystemSleep, SystemWake]);
    }

    #[test]
    fn a_sleep_only_the_clocks_show_is_reported_once_too() {
        let mut r = SleepRule::new(clocks(1_000, 5_000));
        r.look(clocks(2_000, 65_000));
        assert_eq!(r.take(), vec![SystemSleep, SystemWake]);
        r.look(clocks(3_000, 65_000));
        assert!(r.take().is_empty());
        // Both signals come late, for the sleep already reported.
        r.prepare(true, clocks(3_100, 65_000));
        r.prepare(false, clocks(3_200, 65_000));
        assert!(r.take().is_empty());
        assert_eq!(r.wakes(), 1);
        // Slept before it could read "about to sleep", which it reads first.
        r.prepare(true, clocks(100_000, 200_000));
        r.prepare(false, clocks(100_001, 200_000));
        assert_eq!(r.take(), vec![SystemSleep, SystemWake]);
    }

    #[test]
    fn clocks_read_before_a_sleep_do_not_show_it_again() {
        let mut r = SleepRule::new(clocks(1_000, 0));
        r.look(clocks(2_000, 60_000));
        r.look(clocks(1_999, 0));
        r.look(clocks(2_001, 60_000));
        assert_eq!(r.take(), vec![SystemSleep, SystemWake]);
        // The next one is seen all the same.
        r.look(clocks(3_000, 70_000));
        assert_eq!(r.take(), vec![SystemSleep, SystemWake]);
    }

    #[test]
    fn a_sleep_that_never_came_ends() {
        let mut r = SleepRule::new(clocks(0, 0));
        r.prepare(true, clocks(0, 0));
        r.prepare(true, clocks(1_000, 0));
        assert_eq!(r.take(), vec![SystemSleep]);
        // "Awake" was missed.
        r.look(clocks(59_999, 0));
        assert!(r.asleep());
        r.look(clocks(60_000, 0));
        assert_eq!(r.take(), vec![SystemWake]);
        r.prepare(false, clocks(61_000, 0));
        assert!(r.take().is_empty());
    }

    #[test]
    fn changes_come_in_the_order_they_happen() {
        let mut e = Edges::default();
        assert_eq!(
            e.observe(true, true, vec![SystemSleep]),
            vec![Locked, DisplaySleep, SystemSleep]
        );
        assert!(e.observe(true, true, Vec::new()).is_empty());
        assert_eq!(
            e.observe(false, false, vec![SystemWake]),
            vec![SystemWake, Unlocked, DisplayWake]
        );
    }
}
