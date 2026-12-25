//! The tool for spikes L8, L13 and L16 (LINUX.md §18): what the agent knows
//! of the session it runs in, each time it changes.
//!
//! ```text
//! cargo run -p faro-platform-linux --example session_probe -- [options]
//!   --for SECS         stop after this long (default: until Ctrl+C)
//!   --interval SECS    seconds between looks (default 0.5)
//!   --session ID       logind's session id (default: XDG_SESSION_ID)
//!   --idle-step SECS   print the idle time when it has grown by this much
//!                      (default 10); it is always printed when it falls
//!   --sessions         print logind's sessions instead, once
//! ```
//!
//! Run it as yourself, in a terminal of the desktop. A line looks like
//!
//! ```text
//!   12.5s  locked=true hint=true desktop=true idle=31s (Mutter) display=off asleep=false slept=0s
//! ```
//!
//! * `locked`: what the agent goes by. `hint`: logind's `LockedHint`.
//!   `desktop`: whether the desktop's lock screen or screen saver is up,
//!   from the system's own program; `-` when there is nobody to ask, `?`
//!   before the first answer.
//! * `idle`: seconds without input, and who says so.
//! * `slept`: time suspended since the start of the computer, from the two
//!   clocks.
//! * A line with `->` is a change as the agent reports it.
//!
//! What to try: lock and unlock the screen, let it lock by itself, let the
//! display go dark, suspend for ten minutes (L13; note the boot id printed
//! first, and run it again after a hibernation), switch to another user and
//! log in over the network (L16, with `--sessions`). And what must change
//! nothing: `busctl call org.freedesktop.login1
//! /org/freedesktop/login1/session/auto org.freedesktop.login1.Session
//! SetLockedHint b true` while the screen isn't locked.
//!
//! `--sessions` prints for each session its id, type, class, state, seat,
//! whether it is at the screen and remote, and whether it would get an
//! agent; no account names. A desktop started from a text console is found
//! by what runs in it, which only root may look for: run it with sudo for
//! those.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(e) = probe::run() {
        eprintln!("session_probe: {e}");
        std::process::exit(2);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("session_probe only runs on Linux");
}

#[cfg(target_os = "linux")]
mod probe {
    use std::time::{Duration, Instant};

    use faro_platform::{SessionChange, SessionState};
    use faro_platform_linux::desktop::{Desktop as Kind, SessionKind, SessionType};
    use faro_platform_linux::logind::{wants_agent, LogindSession, Search, Watcher};
    use faro_platform_linux::session::{
        Desktop, IdleSource, LogindSessionState, Observed, Options,
    };
    use faro_platform_linux::wayland;
    use faro_platform_linux::x11::{Display, X11Session};

    /// The session's state, as the agent has it in this kind of session.
    enum State {
        X11(X11Session),
        Wayland(LogindSessionState),
    }

    impl State {
        fn observed(&self) -> Observed {
            match self {
                State::X11(s) => s.observed(),
                State::Wayland(s) => s.observed(),
            }
        }

        fn idle(&self) -> (u64, IdleSource) {
            match self {
                State::X11(s) => s.idle(),
                State::Wayland(s) => {
                    let j = s.observed().judged;
                    (j.idle_secs, j.idle_source)
                }
            }
        }

        fn state(&mut self) -> &mut dyn SessionState {
            match self {
                State::X11(s) => s,
                State::Wayland(s) => s,
            }
        }

        fn line(&mut self) -> Line {
            let o = self.observed();
            let (idle_secs, source) = self.idle();
            let desktop = o.read.desktop.map(|(w, _)| w.lock);
            Line {
                locked: o.judged.locked,
                hint: o
                    .read
                    .logind
                    .map_or("?".into(), |(h, _)| h.locked.to_string()),
                desktop: match desktop {
                    None => "?".into(),
                    Some(None) => "-".into(),
                    Some(Some(up)) => up.to_string(),
                },
                idle_secs,
                source,
                display_off: self.state().display_asleep(),
                asleep: o.asleep,
                slept_secs: o.clocks.slept().as_secs(),
            }
        }
    }

    #[derive(Clone, PartialEq, Eq)]
    struct Line {
        locked: bool,
        hint: String,
        desktop: String,
        idle_secs: u64,
        source: IdleSource,
        display_off: bool,
        asleep: bool,
        slept_secs: u64,
    }

    impl Line {
        /// Whether `next` is news, with an idle time that only grew worth a
        /// line every `step` seconds.
        fn differs(&self, next: &Line, step: u64) -> bool {
            let idle = next.idle_secs < self.idle_secs || next.idle_secs >= self.idle_secs + step;
            idle || Line {
                idle_secs: self.idle_secs,
                ..next.clone()
            } != *self
        }
    }

    impl std::fmt::Display for Line {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "locked={} hint={} desktop={} idle={}s ({:?}) display={} asleep={} slept={}s",
                self.locked,
                self.hint,
                self.desktop,
                self.idle_secs,
                self.source,
                if self.display_off { "off" } else { "on" },
                self.asleep,
                self.slept_secs
            )
        }
    }

    pub fn run() -> Result<(), String> {
        let mut limit = None;
        let mut interval = Duration::from_millis(500);
        let mut step = 10u64;
        let mut session = std::env::var("XDG_SESSION_ID").ok();
        let mut list = false;
        let mut it = std::env::args().skip(1);
        while let Some(flag) = it.next() {
            let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
            let seconds = |v: String| {
                v.parse()
                    .ok()
                    .and_then(|s| Duration::try_from_secs_f64(s).ok())
                    .ok_or_else(|| format!("{v} is no number of seconds"))
            };
            match flag.as_str() {
                "--for" => limit = Some(seconds(value()?)?),
                "--interval" => interval = seconds(value()?)?,
                "--idle-step" => step = seconds(value()?)?.as_secs().max(1),
                "--session" => session = Some(value()?),
                "--sessions" => list = true,
                other => return Err(format!("unknown option {other} (see the file's head)")),
            }
        }
        if list {
            return sessions();
        }
        watch(session.as_deref(), limit, interval, step)
    }

    fn watch(
        session: Option<&str>,
        limit: Option<Duration>,
        interval: Duration,
        step: u64,
    ) -> Result<(), String> {
        let session = session.ok_or("no XDG_SESSION_ID: give --session (see --sessions)")?;
        let kind = SessionKind::from_env()
            .ok_or("XDG_SESSION_TYPE is not x11 or wayland: run this in a desktop session")?;
        println!(
            "session {session}, {kind}, boot id {}",
            faro_platform_linux::boot_clock::boot_id().unwrap_or_else(|| "unknown".into())
        );
        let mut state = match (kind.kind, &kind.desktop) {
            (SessionType::X11, _) => State::X11(X11Session::new(Display::new(None), Some(session))),
            (SessionType::Wayland, desktop) => {
                let (desktop, compositor) = match desktop {
                    Kind::Gnome => (Desktop::gnome(), None),
                    Kind::Kde => {
                        let watch = wayland::Watch::start(wayland::Options::new());
                        (Desktop::kwin(), Some(watch))
                    }
                    _ => (Desktop::Unknown, None),
                };
                let options = Options {
                    compositor,
                    ..Options::new(desktop)
                };
                State::Wayland(
                    LogindSessionState::start(session, options)
                        .ok_or("that is no logind session id")?,
                )
            }
        };
        let started = Instant::now();
        let mut last: Option<Line> = None;
        while limit.is_none_or(|l| started.elapsed() < l) {
            let changes: Vec<SessionChange> = state.state().poll_changes();
            let line = state.line();
            let at = started.elapsed().as_secs_f32();
            if last.as_ref().is_none_or(|l| l.differs(&line, step)) {
                println!("{at:7.1}s  {line}");
                last = Some(line);
            }
            for c in changes {
                println!("{at:7.1}s  -> {c:?}");
            }
            std::thread::sleep(interval);
        }
        Ok(())
    }

    /// logind's sessions, once each has been looked into.
    fn sessions() -> Result<(), String> {
        let watcher = Watcher::spawn().map_err(|e| format!("cannot ask logind: {e}"))?;
        let until = Instant::now() + Duration::from_secs(20);
        let list: Vec<LogindSession> = loop {
            let list = watcher.sessions();
            let done = list
                .as_ref()
                .is_some_and(|l| l.iter().all(|s| s.search != Search::Waiting));
            if done || Instant::now() > until {
                break list.ok_or("logind doesn't answer")?;
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        for s in &list {
            let or_dash = |v: &str| if v.is_empty() { "-" } else { v }.to_owned();
            let agent = match (wants_agent(s), s.search) {
                (true, _) => "yes",
                (false, Search::Waiting) => "not known yet",
                (false, Search::CutShort) => "not known (could not look into it)",
                (false, _) if s.uid == 0 => "no (root's)",
                (false, _) => "no",
            };
            println!(
                "{}  type={} class={} state={} active={} remote={} seat={} agent={agent}",
                s.id,
                s.kind,
                s.class,
                s.state,
                s.active,
                s.remote,
                or_dash(&s.seat),
            );
        }
        println!("{} sessions", list.len());
        Ok(())
    }
}
