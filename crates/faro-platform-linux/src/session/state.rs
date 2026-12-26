//! [`LogindSessionState`]: the thread that reads, what it read, and the
//! trait's answers from it.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use faro_platform::{SessionChange, SessionState};

use super::facts::{Moment, SessionFacts};
use super::{
    buses, judge, Clocks, Edges, Hints, Judged, Readings, Rules, SleepRule, Word, POLL,
    ROUND_LIMIT, STALE_AFTER,
};
use crate::boot_clock::{boottime_ms, monotonic_ms};
use crate::front::Worker;
use crate::wayland::Watch;

/// Reads the two clocks. The kernel's, except in tests.
pub type Clock = Arc<dyn Fn() -> Clocks + Send + Sync>;

pub(super) fn real_clock() -> Clock {
    Arc::new(|| Clocks {
        boottime_ms: boottime_ms().unwrap_or(0),
        monotonic_ms: monotonic_ms().unwrap_or(0),
    })
}

/// Who on the session bus is asked about the lock screen (and, on GNOME,
/// idle time and the display).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Desktop {
    /// Nobody: logind's hints alone.
    Unknown,
    /// GNOME Shell on Wayland, running one of these files.
    Gnome(Vec<PathBuf>),
    /// KWin on Wayland, running one of these files.
    Kwin(Vec<PathBuf>),
    /// Any desktop on X11: GNOME Shell where one of these files runs, else
    /// the desktop's screen saver. Not asked for idle time or the display,
    /// which the X server knows.
    X11 {
        shell: Vec<PathBuf>,
        savers: ScreenSavers,
    },
}

/// Which programs are believed to be a screen saver ([`super::SCREEN_SAVERS`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScreenSavers {
    /// One that runs a file of root's below `/usr`.
    SystemFiles,
    /// One that runs one of these files (tests).
    Programs(Vec<PathBuf>),
}

impl Desktop {
    pub fn gnome() -> Desktop {
        Desktop::Gnome(
            crate::gnome::SHELL_PROGRAMS
                .iter()
                .map(Into::into)
                .collect(),
        )
    }

    pub fn kwin() -> Desktop {
        Desktop::Kwin(crate::kde::KWIN_PROGRAMS.iter().map(Into::into).collect())
    }

    pub fn x11() -> Desktop {
        Desktop::X11 {
            shell: crate::gnome::SHELL_PROGRAMS
                .iter()
                .map(Into::into)
                .collect(),
            savers: ScreenSavers::SystemFiles,
        }
    }
}

/// How the state is read. [`Options::new`] is what the agent uses; tests
/// change the buses, the waits and the clock.
#[derive(Clone)]
pub struct Options {
    pub desktop: Desktop,
    /// The bus logind is on; the system bus when `None`.
    pub system_address: Option<String>,
    /// The desktop's; the session bus when `None`.
    pub session_address: Option<String>,
    /// See [`POLL`].
    pub poll: Duration,
    /// See [`ROUND_LIMIT`].
    pub round_limit: Duration,
    /// See [`STALE_AFTER`].
    pub stale_after: Duration,
    pub clock: Clock,
    /// Where the idle time and the display are read when the desktop's bus
    /// doesn't tell: KWin's Wayland connection.
    pub compositor: Option<Watch>,
}

impl Options {
    pub fn new(desktop: Desktop) -> Options {
        Options {
            desktop,
            system_address: None,
            session_address: None,
            poll: POLL,
            round_limit: ROUND_LIMIT,
            stale_after: STALE_AFTER,
            clock: real_clock(),
            compositor: None,
        }
    }

    fn rules(&self) -> Rules {
        Rules {
            stale_after: self.stale_after,
            idle_from_hint: !matches!(self.desktop, Desktop::Gnome(_) | Desktop::Kwin(_)),
            lock_without_hint: matches!(self.desktop, Desktop::Gnome(_) | Desktop::X11 { .. }),
        }
    }
}

struct Inside {
    read: Readings,
    sleep: SleepRule,
    /// logind and the desktop have been silent too long, and the log says so.
    silent: [bool; 2],
    /// Since when the desktop contradicts the hint, and whether that is in
    /// the log.
    contradicted: Option<(u64, bool)>,
}

/// What was read, shared by the thread and the state.
pub(super) struct Board {
    clock: Clock,
    rules: Rules,
    /// How long a contradiction lasts before it is logged. The two sides are
    /// read one after the other, so for a moment they differ at every lock.
    settled_after: Duration,
    started_ms: u64,
    compositor: Option<Watch>,
    inside: Mutex<Inside>,
    pub(super) facts: SessionFacts,
}

/// The two sides that are asked.
#[derive(Debug, Clone, Copy)]
pub(super) enum Side {
    Logind,
    Desktop,
}

impl Board {
    /// `is_read`: a thread is about to read into it.
    fn new(options: &Options, is_read: bool) -> Board {
        let now = (options.clock)();
        Board {
            clock: options.clock.clone(),
            rules: options.rules(),
            settled_after: options.poll * 3,
            started_ms: now.monotonic_ms,
            compositor: options.compositor.clone(),
            inside: Mutex::new(Inside {
                read: Readings::default(),
                sleep: SleepRule::new(now),
                silent: [false; 2],
                contradicted: None,
            }),
            facts: SessionFacts::new(options.clock.clone(), is_read),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inside> {
        self.inside.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What was read, and the clocks, read while nobody else can change it:
    /// two threads look, and one that read the clocks before a sleep must
    /// not be heard after one that read them later.
    fn now(&self) -> (MutexGuard<'_, Inside>, Clocks) {
        let inside = self.lock();
        let now = (self.clock)();
        (inside, now)
    }

    /// What logind said to the read that began with `request`
    /// ([`SessionFacts::requests`]).
    pub(super) fn hints(&self, h: Hints, request: u64) {
        let (mut inside, now) = self.now();
        inside.read.logind = Some((h, now.monotonic_ms));
        self.settle(&mut inside, now);
        self.facts.was_read(Side::Logind, request);
    }

    /// The same of the desktop.
    pub(super) fn word(&self, w: Word, request: u64) {
        let (mut inside, now) = self.now();
        inside.read.desktop = Some((w, now.monotonic_ms));
        self.settle(&mut inside, now);
        self.facts.was_read(Side::Desktop, request);
    }

    /// logind's `PrepareForSleep(start)`.
    pub(super) fn prepare_for_sleep(&self, start: bool) {
        let (mut inside, now) = self.now();
        inside.sleep.prepare(start, now);
        self.settle(&mut inside, now);
    }

    /// Nothing new was read: time alone changes the state, too.
    pub(super) fn tick(&self) {
        let (mut inside, now) = self.now();
        self.settle(&mut inside, now);
    }

    /// Whether `side` has given no good read for so long that what it said
    /// is forgotten.
    pub(super) fn is_silent(&self, side: Side) -> bool {
        self.lock().silent[side as usize]
    }

    /// Everything that follows from what was read: the state, the facts, and
    /// what the log is told once.
    fn settle(&self, inside: &mut Inside, now: Clocks) -> Judged {
        inside.sleep.look(now);
        let ms = now.monotonic_ms;
        inside.read.compositor = self.compositor.as_ref().map(Watch::seen);
        let judged = judge(&inside.read, ms, self.rules);

        let last = [
            inside.read.logind.map(|(_, at)| at),
            inside.read.desktop.map(|(_, at)| at),
        ];
        let what = [
            "logind's lock and idle hints",
            "the desktop's lock, idle time and display",
        ];
        for i in 0..2 {
            let age = ms.saturating_sub(last[i].unwrap_or(self.started_ms));
            let silent = u128::from(age) >= self.rules.stale_after.as_millis();
            if silent && !inside.silent[i] {
                tracing::warn!(
                    seconds = age / 1000,
                    "{} can't be read: taken as not locked, not idle, display on",
                    what[i]
                );
            } else if !silent && inside.silent[i] {
                tracing::info!("{} can be read again", what[i]);
            }
            inside.silent[i] = silent;
        }

        inside.contradicted = match inside.contradicted {
            _ if !judged.contradicted => None,
            None => Some((ms, false)),
            Some((since, false))
                if u128::from(ms.saturating_sub(since)) >= self.settled_after.as_millis() =>
            {
                tracing::warn!(
                    "logind's hint says the session is locked, and the desktop says it isn't: \
                     taken as not locked"
                );
                Some((since, true))
            }
            other => other,
        };

        self.facts.set(Moment {
            locked: judged.locked,
            shield_up: judged.shield_up,
            asleep: inside.sleep.asleep(),
            wakes: inside.sleep.wakes(),
        });
        judged
    }
}

/// Everything that is known now, for the session probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observed {
    /// The state the agent goes by.
    pub judged: Judged,
    /// The last good reads, however old.
    pub read: Readings,
    pub asleep: bool,
    pub clocks: Clocks,
}

/// `faro_platform::SessionState` from logind and the desktop (see
/// [`crate::session`]). The thread stops when the value is dropped.
pub struct LogindSessionState {
    board: Arc<Board>,
    edges: Edges,
    _worker: Option<Arc<Worker>>,
}

impl LogindSessionState {
    /// Watch logind session `session_id` (`XDG_SESSION_ID`). `None` when it
    /// isn't a logind session id. The first values are there a moment later.
    pub fn start(session_id: &str, options: Options) -> Option<Self> {
        if !crate::logind::valid_session_id(session_id) {
            return None;
        }
        let board = Arc::new(Board::new(&options, true));
        let worker = Worker::start("faro-session-state", {
            let (board, id) = (board.clone(), session_id.to_owned());
            move |stopped| buses::follow(board, id, options, stopped)
        });
        Some(LogindSessionState {
            board,
            edges: Edges::default(),
            _worker: Some(worker),
        })
    }

    /// Without a logind session: never locked, never idle. Sleep is still
    /// seen, from the clocks.
    pub fn clocks_only() -> Self {
        LogindSessionState {
            board: Arc::new(Board::new(&Options::new(Desktop::Unknown), false)),
            edges: Edges::default(),
            _worker: None,
        }
    }

    /// What other parts of the agent may ask, for as long as they like.
    pub fn facts(&self) -> SessionFacts {
        self.board.facts.clone()
    }

    pub fn observed(&self) -> Observed {
        let (mut inside, clocks) = self.board.now();
        let judged = self.board.settle(&mut inside, clocks);
        Observed {
            judged,
            read: inside.read,
            asleep: inside.sleep.asleep(),
            clocks,
        }
    }

    /// [`SessionState::poll_changes`] for a session whose display is watched
    /// by the caller (X11).
    pub(crate) fn changes_with_display(&mut self, asleep: bool) -> Vec<SessionChange> {
        let (locked, sleep) = self.look();
        self.edges.observe(locked.locked, asleep, sleep)
    }

    fn look(&self) -> (Judged, Vec<SessionChange>) {
        let (mut inside, now) = self.board.now();
        let judged = self.board.settle(&mut inside, now);
        (judged, inside.sleep.take())
    }
}

impl SessionState for LogindSessionState {
    fn idle_secs(&self) -> u64 {
        self.observed().judged.idle_secs
    }

    fn is_locked(&self) -> bool {
        self.observed().judged.locked
    }

    fn display_asleep(&self) -> bool {
        self.observed().judged.display_off
    }

    fn poll_changes(&mut self) -> Vec<SessionChange> {
        let (now, sleep) = self.look();
        self.edges.observe(now.locked, now.display_off, sleep)
    }
}
