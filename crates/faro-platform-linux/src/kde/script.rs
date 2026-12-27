//! What is made of the words of Faro's KWin script beside the app in front
//! ([`super::front`]): that it is kept from running, and that KWin keeps
//! windows out of captures (docs/LINUX.md §8.1).
//!
//! # The script is off
//!
//! Any program of the member's can unload the script, and Faro loads it
//! again after [`super::front::SILENCE`]. Once is no news; again and again
//! keeps the app in front unknown. [`ScriptRule`] says so, as
//! `permission_revoked` for [`PERMISSION`], when in ten minutes of the
//! session's use
//!
//! * the script fell silent [`ENDINGS`] times, or
//! * no app was known for more than [`UNKNOWN`] because the script didn't
//!   run, with KWin there and answering all the while,
//!
//! and that it is over once the script has run for ten minutes without either.
//! A KWin that leaves the bus or doesn't answer isn't the script's doing: it
//! starts the count of unknown time again. Nor is it the end of anything:
//! while no script speaks, nothing is said to be back.
//!
//! # Windows kept out of captures
//!
//! From Plasma 6.6 on a member can hide a window from captures with its
//! menu, a window rule or a button in its frame. What is reported, and when,
//! is as on the other computers ([`faro_platform::hidden_windows`]); the
//! script gives the list ([`hidden_windows`]). KWin 6.6 leaves such a window
//! out of screen shares only, 6.7 out of screenshots too
//! ([`Version::hides_from_screenshots`]).

use std::collections::VecDeque;
use std::time::Duration;

use faro_platform::hidden_windows::HiddenArea;

use super::front::{focus, Focus};

/// The name in the service's `permission_revoked` (docs/LINUX.md §8.1).
pub const PERMISSION: &str = "kwin_script";

/// What the rule looks back over, and how long all must be well before it
/// says so.
pub const WINDOW: Duration = Duration::from_secs(10 * 60);
/// This many silences in [`WINDOW`] are somebody's doing.
pub const ENDINGS: usize = 3;
/// And so is no app known for longer than this in it.
pub const UNKNOWN: Duration = Duration::from_secs(2 * 60);

/// The rule's times, for tests to shorten.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub window: Duration,
    pub endings: usize,
    pub unknown: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            window: WINDOW,
            endings: ENDINGS,
            unknown: UNKNOWN,
        }
    }
}

/// What the rule has to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    /// The script is kept from running.
    Off,
    /// It has run undisturbed.
    BackOn,
}

/// See the module docs. Every time is one of the session's use
/// ([`crate::session::SessionFacts::time_in_use`]), which stands still
/// behind a lock and asleep.
#[derive(Debug)]
pub struct ScriptRule {
    limits: Limits,
    /// When the script fell silent.
    endings: VecDeque<Duration>,
    /// When it didn't run, from and to.
    unknown: VecDeque<(Duration, Duration)>,
    /// Since when it doesn't run now.
    since: Option<Duration>,
    /// Since when the script has run undisturbed. `None`: it doesn't, or
    /// KWin isn't there to run it.
    quiet_since: Option<Duration>,
    /// What was said last. An agent that starts also says `BackOn` once, for
    /// what an earlier one said.
    said: Option<Said>,
}

impl ScriptRule {
    pub fn new(limits: Limits) -> ScriptRule {
        ScriptRule {
            limits,
            endings: VecDeque::new(),
            unknown: VecDeque::new(),
            since: None,
            quiet_since: None,
            said: None,
        }
    }

    /// KWin is there to run the script, and it doesn't run yet.
    pub fn starts(&mut self, now: Duration) {
        self.since.get_or_insert(now);
    }

    /// The script speaks.
    pub fn speaks(&mut self, now: Duration) {
        if let Some(since) = self.since.take() {
            if now > since {
                self.unknown.push_back((since, now));
                self.quiet_since = None;
            }
        }
        self.quiet_since.get_or_insert(now);
    }

    /// The script fell silent, and KWin answers.
    pub fn silent(&mut self, now: Duration) {
        self.endings.push_back(now);
        self.quiet_since = None;
        self.starts(now);
    }

    /// KWin left, or doesn't answer.
    pub fn no_kwin(&mut self) {
        self.since = None;
        self.unknown.clear();
        self.quiet_since = None;
    }

    /// What there is to say at `now`.
    pub fn look(&mut self, now: Duration) -> Option<Said> {
        let from = now.saturating_sub(self.limits.window);
        self.endings.retain(|at| *at >= from && now >= *at);
        self.unknown.retain(|(_, to)| *to > from);
        let unknown: Duration = self
            .unknown
            .iter()
            .copied()
            .chain(self.since.map(|s| (s, now)))
            .map(|(a, b)| b.saturating_sub(a.max(from)))
            .sum();
        let off = self.endings.len() >= self.limits.endings || unknown > self.limits.unknown;
        let quiet = self
            .quiet_since
            .filter(|_| self.since.is_none())
            .is_some_and(|since| now.saturating_sub(since) >= self.limits.window);
        let say = if off {
            Said::Off
        } else if quiet {
            Said::BackOn
        } else {
            return None;
        };
        (self.said.replace(say) != Some(say)).then_some(say)
    }
}

/// KWin's version, as far as it matters here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32);

impl Version {
    /// From KWin's `supportInformation`. (0, 0) when it doesn't say.
    pub fn of(support: &str) -> Version {
        let read = || {
            let line = support
                .lines()
                .find_map(|l| l.trim().strip_prefix("KWin version:"))?;
            let mut numbers = line.trim().split('.');
            let major = numbers.next()?.parse().ok()?;
            Some(Version(major, numbers.next()?.parse().ok()?))
        };
        read().unwrap_or_default()
    }

    /// From 6.4 on KWin asks Xwayland for the process of an X11 window; in
    /// 6.3 it still takes the window's word. (Read in the sources of 6.3.4
    /// and 6.4.5.)
    pub fn knows_x11_processes(self) -> bool {
        self >= Version(6, 4)
    }

    /// Whether a window hidden from captures is left out of `ScreenShot2`'s
    /// pictures too, and not only out of screen shares. (Read in the sources
    /// of 6.6.7 and 6.7.5.)
    pub fn hides_from_screenshots(self) -> bool {
        self >= Version(6, 7)
    }
}

/// Which process the script's word on a window names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Process {
    /// It is this one; 0 when nobody knows.
    Known(u32),
    /// Xwayland knows it, by this window.
    OfWindow(u32),
}

impl Process {
    /// `pid` as KWin told it, `x11` as the script did: empty for a Wayland
    /// window, else the X window's number or that there is one.
    pub fn told(pid: &str, x11: &str, kwin: Version) -> Process {
        match x11.parse::<u32>() {
            Ok(window) if window != 0 => Process::OfWindow(window),
            // The window's own word, which could name any program.
            _ if !x11.is_empty() && !kwin.knows_x11_processes() => Process::Known(0),
            _ => Process::Known(pid.parse().unwrap_or(0)),
        }
    }
}

/// One window KWin keeps out of captures.
#[derive(Debug, Clone, PartialEq)]
pub struct HiddenWindow {
    /// Without a title or a process.
    pub focus: Focus,
    pub process: Process,
    pub area: HiddenArea,
}

/// The most windows taken from the script at once: what it sends.
const MAX_HIDDEN: usize = 64;

/// The script's list of windows kept out of captures: a line for each, with
/// the class, the desktop file's name, the process, [`Process::told`]'s
/// `x11`, the width and the height. A line that isn't like that is left out.
pub fn hidden_windows(list: &str, kwin: Version) -> Vec<HiddenWindow> {
    let window = |line: &str| {
        let [class, desktop, pid, x11, width, height] =
            <[&str; 6]>::try_from(line.split('\t').collect::<Vec<_>>()).ok()?;
        let side = |s: &str| s.parse::<u32>().ok().map(f64::from);
        Some(HiddenWindow {
            focus: focus(class.to_owned(), desktop, String::new(), 0),
            process: Process::told(pid, x11, kwin),
            area: HiddenArea::of(side(width)?, side(height)?),
        })
    };
    list.lines().take(MAX_HIDDEN).filter_map(window).collect()
}

#[cfg(target_os = "linux")]
pub use backend::ScriptTamper;
#[cfg(target_os = "linux")]
pub(super) use backend::Tamper;

#[cfg(target_os = "linux")]
mod backend {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};

    use faro_platform::hidden_windows::{
        apps_with_enough_area, HiddenApp, HiddenWindowTracker, Reading,
    };
    use faro_platform::{TamperSignal, TamperSignals};

    use super::*;
    use crate::front::{Program, Worker};
    use crate::session::SessionFacts;
    use crate::xdg::apps::DesktopFiles;

    struct State {
        rule: ScriptRule,
        kwin: Version,
        /// The hidden windows and their processes, and when they were told.
        hidden: Option<(Instant, Vec<(HiddenWindow, u32)>)>,
    }

    /// What the script's worker notes down for the tamper half.
    #[derive(Clone)]
    pub(crate) struct Tamper {
        state: Arc<Mutex<State>>,
        facts: SessionFacts,
    }

    impl Tamper {
        pub(crate) fn new(limits: Limits, facts: SessionFacts) -> Tamper {
            Tamper {
                state: Arc::new(Mutex::new(State {
                    rule: ScriptRule::new(limits),
                    kwin: Version::default(),
                    hidden: None,
                })),
                facts,
            }
        }

        fn lock(&self) -> MutexGuard<'_, State> {
            self.state.lock().unwrap_or_else(PoisonError::into_inner)
        }

        pub(crate) fn kwin(&self, version: Version) {
            self.lock().kwin = version;
        }

        pub(crate) fn version(&self) -> Version {
            self.lock().kwin
        }

        pub(crate) fn starts(&self) {
            let now = self.facts.time_in_use();
            self.lock().rule.starts(now);
        }

        pub(crate) fn speaks(&self) {
            let now = self.facts.time_in_use();
            self.lock().rule.speaks(now);
        }

        /// The script fell silent. While nobody could use the session, that
        /// is not somebody's doing.
        pub(crate) fn silent(&self) {
            let now = self.facts.time_in_use();
            let mut state = self.lock();
            if self.facts.now().in_use() {
                state.rule.silent(now);
            } else {
                state.rule.starts(now);
            }
        }

        pub(crate) fn no_kwin(&self) {
            self.lock().rule.no_kwin();
        }

        /// `None`: nobody says.
        pub(crate) fn hidden(&self, windows: Option<Vec<(HiddenWindow, u32)>>) {
            self.lock().hidden = windows.map(|w| (Instant::now(), w));
        }
    }

    /// `permission_revoked` for the script, and `window_hidden_from_capture`.
    pub struct ScriptTamper {
        noted: Tamper,
        tracker: HiddenWindowTracker,
        desktop_files: DesktopFiles,
        /// Captures come from a screen share, not from `ScreenShot2`.
        shared: Arc<AtomicBool>,
        /// How long the script's list counts.
        fresh: Duration,
        /// `BackOn`, not taken yet.
        back: bool,
        _worker: Arc<Worker>,
    }

    impl ScriptTamper {
        pub(crate) fn new(
            noted: Tamper,
            desktop_files: DesktopFiles,
            shared: Arc<AtomicBool>,
            fresh: Duration,
            worker: Arc<Worker>,
        ) -> ScriptTamper {
            ScriptTamper {
                noted,
                tracker: HiddenWindowTracker::new(),
                desktop_files,
                shared,
                fresh,
                back: false,
                _worker: worker,
            }
        }

        fn hidden(&mut self) -> Vec<TamperSignal> {
            // Behind a lock nothing of it could be seen.
            if self.noted.facts.hides_windows() {
                return Vec::new();
            }
            let windows = {
                let state = self.noted.lock();
                if !state.kwin.hides_from_screenshots() && !self.shared.load(Ordering::Relaxed) {
                    return Vec::new();
                }
                match &state.hidden {
                    Some((at, windows)) if at.elapsed() < self.fresh => windows.clone(),
                    // Nobody says; that is no word that there are none.
                    _ => return Vec::new(),
                }
            };
            let apps = self.desktop_files.apps();
            let apps = apps_with_enough_area(
                windows
                    .into_iter()
                    .filter_map(|(w, pid)| Some((hidden_app(&w.focus, pid, &apps)?, w.area))),
            );
            self.tracker.observe(&Reading::Hidden(apps))
        }
    }

    /// The app a hidden window belongs to: known by the program it runs, so
    /// that no other can hide behind its report, and called what the app in
    /// front would be called.
    fn hidden_app(focus: &Focus, pid: u32, apps: &crate::xdg::apps::Apps) -> Option<HiddenApp> {
        let program = (pid != 0).then(|| Program::of(pid)).flatten();
        let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
        let app = focus.app(program.as_ref(), apps)?;
        let name = match app.name {
            // The window chose the name, the program didn't choose its own.
            Some(name) if !name.eq_ignore_ascii_case(&app.id) => format!("{name} ({})", app.id),
            Some(name) => name,
            None => app.id.clone(),
        };
        Some(HiddenApp {
            key: match path {
                Some(path) => format!("file:{}", path.display()),
                None if pid != 0 => format!("process:{pid}"),
                None => format!("window:{}", app.id),
            },
            name: faro_platform::hidden_windows::app_label(&name),
        })
    }

    impl TamperSignals for ScriptTamper {
        fn poll(&mut self) -> Vec<TamperSignal> {
            let mut signals = self.hidden();
            let now = self.noted.facts.time_in_use();
            match self.noted.lock().rule.look(now) {
                Some(Said::Off) => {
                    tracing::warn!("Faro's KWin script is kept from running");
                    self.back = false;
                    signals.push(revoked());
                }
                Some(Said::BackOn) => self.back = true,
                None => {}
            }
            signals
        }

        fn poll_restored(&mut self) -> Vec<TamperSignal> {
            std::mem::take(&mut self.back)
                .then(revoked)
                .into_iter()
                .collect()
        }
    }

    fn revoked() -> TamperSignal {
        TamperSignal::PermissionRevoked {
            permission: PERMISSION.into(),
            never_granted: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    fn rule() -> ScriptRule {
        ScriptRule::new(Limits::default())
    }

    #[test]
    fn a_script_unloaded_again_and_again_is_off() {
        let mut r = rule();
        r.starts(s(0));
        r.speaks(s(1));
        assert_eq!(r.look(s(1)), None);
        for (at, said) in [(60, None), (120, None), (180, Some(Said::Off))] {
            r.silent(s(at));
            r.speaks(s(at + 1));
            assert_eq!(r.look(s(at + 1)), said, "{at}");
        }
        // Said once, also while it goes on.
        r.silent(s(240));
        r.speaks(s(241));
        assert_eq!(r.look(s(241)), None);
        // Fewer than three in ten minutes, but not quiet.
        assert_eq!(r.look(s(840)), None);
        assert_eq!(r.look(s(841)), Some(Said::BackOn));
        assert_eq!(r.look(s(5000)), None);
    }

    #[test]
    fn a_script_unloaded_once_is_no_news() {
        let mut r = rule();
        for round in 0..20 {
            // Twice in ten minutes, for hours.
            r.silent(s(round * 301));
            r.speaks(s(round * 301 + 2));
            assert_eq!(r.look(s(round * 301 + 2)), None, "{round}");
        }
    }

    #[test]
    fn a_script_that_never_runs_is_off_after_two_minutes() {
        let mut r = rule();
        r.starts(s(10));
        // Each try starts anew; the time goes on.
        r.starts(s(60));
        assert_eq!(r.look(s(130)), None);
        assert_eq!(r.look(s(131)), Some(Said::Off));
        assert_eq!(r.look(s(3000)), None);
        r.speaks(s(3000));
        assert_eq!(r.look(s(3599)), None);
        assert_eq!(r.look(s(3600)), Some(Said::BackOn));
        // In pieces that add up.
        for n in 0..3 {
            r.starts(s(4000 + n * 60));
            r.speaks(s(4041 + n * 60));
        }
        assert_eq!(r.look(s(4170)), Some(Said::Off));
    }

    #[test]
    fn a_kwin_that_is_gone_is_not_the_scripts_doing() {
        let mut r = rule();
        for n in 0..20 {
            r.starts(s(n * 100));
            assert_eq!(r.look(s(n * 100 + 99)), None, "{n}");
            r.no_kwin();
        }
    }

    #[test]
    fn nothing_is_back_on_while_no_script_runs() {
        let mut r = rule();
        r.starts(s(0));
        r.speaks(s(1));
        for at in [60, 120, 180] {
            r.silent(s(at));
            r.speaks(s(at + 1));
        }
        assert_eq!(r.look(s(181)), Some(Said::Off));
        // KWin goes, isn't believed, or doesn't answer, for hours.
        for at in (190..10_000).step_by(60) {
            r.no_kwin();
            assert_eq!(r.look(s(at)), None, "{at}");
        }
        // One comes, and the ten minutes start when its script speaks.
        r.starts(s(10_000));
        assert_eq!(r.look(s(10_000)), None);
        r.speaks(s(10_001));
        assert_eq!(r.look(s(10_600)), None);
        assert_eq!(r.look(s(10_601)), Some(Said::BackOn));
    }

    #[test]
    fn a_new_agent_without_a_kwin_says_nothing() {
        let mut r = rule();
        for at in (0..10_000).step_by(60) {
            r.no_kwin();
            assert_eq!(r.look(s(at)), None, "{at}");
        }
    }

    /// Stopped and running again behind a lock, where the time stands still.
    #[test]
    fn a_lock_does_not_start_the_ten_minutes_again() {
        let mut r = rule();
        r.starts(s(0));
        r.speaks(s(1));
        r.starts(s(500));
        assert_eq!(r.look(s(500)), None);
        r.speaks(s(500));
        assert_eq!(r.look(s(601)), Some(Said::BackOn));
    }

    #[test]
    fn a_new_agent_says_once_that_it_is_well() {
        let mut r = rule();
        r.starts(s(0));
        r.speaks(s(1));
        assert_eq!(r.look(s(599)), None);
        assert_eq!(r.look(s(601)), Some(Said::BackOn));
        assert_eq!(r.look(s(1300)), None);
    }

    #[test]
    fn versions() {
        let v = |t: &str| Version::of(t);
        assert_eq!(
            v("Version\n=====\nKWin version: 6.7.5\nQt\n"),
            Version(6, 7)
        );
        assert_eq!(v("KWin version: 5.27.11"), Version(5, 27));
        for bad in [
            "",
            "KWin version: ",
            "KWin version: six.one",
            "KWin version: 6",
        ] {
            assert_eq!(v(bad), Version(0, 0), "{bad:?}");
        }
        assert!(Version(6, 7).hides_from_screenshots() && Version(7, 0).hides_from_screenshots());
        assert!(!Version(6, 6).hides_from_screenshots());
        assert!(!Version(6, 3).knows_x11_processes() && Version(6, 4).knows_x11_processes());
        assert!(!Version(5, 27).knows_x11_processes());
    }

    #[test]
    fn an_x11_windows_own_word_for_its_process_is_not_taken() {
        use Process::{Known, OfWindow};
        let old = Version(5, 27);
        assert_eq!(Process::told("812", "", old), Known(812));
        assert_eq!(Process::told("812", "4194311", old), OfWindow(4_194_311));
        assert_eq!(Process::told("812", "x11", Version(6, 3)), Known(0));
        assert_eq!(Process::told("812", "x11", Version(0, 0)), Known(0));
        assert_eq!(Process::told("812", "x11", Version(6, 4)), Known(812));
        for pid in ["", "-1", "many", "99999999999"] {
            assert_eq!(Process::told(pid, "", old), Known(0), "{pid}");
        }
    }

    #[test]
    fn the_list_of_hidden_windows() {
        let kwin = Version(6, 7);
        let list = "mpv\torg.example.Player\t812\t\t1280\t720\n\
                    xterm\t\t813\tx11\t300\t20\n\
                    short\t\t1\n\
                    bad\t\t1\t\t-5\t10\n";
        let got = hidden_windows(list, kwin);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].focus.app_id, "org.example.Player");
        assert_eq!(got[0].process, Process::Known(812));
        assert_eq!(got[0].area, HiddenArea::of(1280.0, 720.0));
        assert_eq!(got[1].process, Process::Known(813));
        assert!(hidden_windows("", kwin).is_empty());
        assert_eq!(
            hidden_windows(&"a\t\t1\t\t9\t9\n".repeat(500), kwin).len(),
            64
        );
    }
}
