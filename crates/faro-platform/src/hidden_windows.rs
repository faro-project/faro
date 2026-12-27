//! The rules for windows kept out of screen capture, shared by the desktop
//! platforms (ARCHITECTURE.md §3.7, `window_hidden_from_capture`).
//!
//! An app can keep a window out of every capture (`NSWindow.sharingType =
//! .none` on macOS, `SetWindowDisplayAffinity` on Windows). On KDE the person
//! at the computer can do it to any window, from its menu. Captures, Faro's
//! included, then show whatever is behind it, so a viewer that did this
//! would be rated clean while showing anything. Each OS crate reads its own
//! window list and looks up who signed each owner; what counts, and when a
//! count becomes a signal, is decided here, the same way on every desktop:
//!
//! * **Which windows count.** Thin strips, under [`MIN_STRIP_SIDE`] on
//!   their shorter side (toolbars, menus, call controls, the four borders
//!   some screen-sharing tools draw), count only once an app has
//!   [`MIN_STRIPS`] of them or more, so a viewer can't get around the check
//!   by cutting itself into strips ([`HiddenArea`]).
//! * **Which apps.** An app's hidden windows (over all its processes) must
//!   add up to [`MIN_HIDDEN_AREA`] ([`apps_with_enough_area`]). Apps are
//!   told apart by a key the OS crate derives from the code signature where
//!   there is one, so an app can't hide behind another app's report, and
//!   the signal names the app and who signed it.
//! * **When.** An app is reported once it has hidden windows for
//!   [`FIRE_AFTER_POLLS`] polls in a row, again every [`REPORT_AGAIN_AFTER`]
//!   while it goes on, and as new after [`REARM_AFTER`] without a hidden
//!   window ([`HiddenWindowTracker`]). A reading the OS can't vouch for
//!   ([`Reading::Unreliable`], macOS without Screen Recording) is believed
//!   once every reading has been unreliable for [`TRUST_UNRELIABLE_AFTER`].
//!
//! Sizes are in the OS's window coordinates: points on macOS and KDE, the
//! agent's pixels on Windows.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::TamperSignal;

/// Hidden windows thinner than this on their shorter side are strips.
pub const MIN_STRIP_SIDE: f64 = 64.0;
/// Strips count once an app has this many: more than the four sides of a
/// border around a shared screen.
pub const MIN_STRIPS: usize = 5;
/// Total hidden area at which an app is reported (200 × 200).
pub const MIN_HIDDEN_AREA: f64 = 200.0 * 200.0;
/// Polls in a row an app must hide windows before it is reported, so a
/// window that flashes past during a transition doesn't count.
pub const FIRE_AFTER_POLLS: u32 = 2;
/// Time without a hidden window after which an app is forgotten, and
/// reported again as new.
pub const REARM_AFTER: Duration = Duration::from_secs(5 * 60);
/// While an app keeps hiding windows, it is reported again this often.
pub const REPORT_AGAIN_AFTER: Duration = Duration::from_secs(60 * 60);
/// How long every reading may be unreliable before it is believed.
pub const TRUST_UNRELIABLE_AFTER: Duration = Duration::from_secs(5 * 60);
/// Longest app name the signal carries, in characters.
pub const MAX_APP_LABEL: usize = 64;

/// Control characters removed, trimmed, at most [`MAX_APP_LABEL`]
/// characters.
pub fn app_label(name: &str) -> String {
    let cut: String = name
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(MAX_APP_LABEL)
        .collect();
    cut.trim_end().to_owned()
}

/// [`app_label`], or `None` when nothing is left of it.
pub fn non_empty_label(s: Option<&str>) -> Option<String> {
    s.map(app_label).filter(|s| !s.is_empty())
}

/// An app with enough hidden window area this poll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenApp {
    /// Stable identity, chosen by the OS crate: the code signature where
    /// there is one, else the executable path, else the pid. Never a name
    /// or id the app chooses itself.
    pub key: String,
    /// What the signal says: the app's name and who signed it.
    pub name: String,
}

/// One poll's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading {
    /// The window list can't be trusted this poll. The apps are what it
    /// would mean if it could.
    Unreliable(Vec<HiddenApp>),
    /// Apps hiding windows, front to back (possibly none).
    Hidden(Vec<HiddenApp>),
}

/// Hidden area of one process or app: whole windows, and strips.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct HiddenArea {
    windows: f64,
    strips: f64,
    strip_count: usize,
}

impl HiddenArea {
    /// One hidden window of this size.
    pub fn of(width: f64, height: f64) -> HiddenArea {
        let area = width.max(0.0) * height.max(0.0);
        if width.min(height) < MIN_STRIP_SIDE {
            HiddenArea {
                strips: area,
                strip_count: 1,
                ..HiddenArea::default()
            }
        } else {
            HiddenArea {
                windows: area,
                ..HiddenArea::default()
            }
        }
    }

    pub fn add(&mut self, other: HiddenArea) {
        self.windows += other.windows;
        self.strips += other.strips;
        self.strip_count += other.strip_count;
    }

    /// What counts towards [`MIN_HIDDEN_AREA`] (see module docs).
    pub fn counted(&self) -> f64 {
        if self.strip_count >= MIN_STRIPS {
            self.windows + self.strips
        } else {
            self.windows
        }
    }
}

/// Add up the areas of each app (entries with the same key: several
/// processes of one app) and keep the apps whose counted area reaches
/// [`MIN_HIDDEN_AREA`], in order of first appearance.
pub fn apps_with_enough_area(
    per_process: impl IntoIterator<Item = (HiddenApp, HiddenArea)>,
) -> Vec<HiddenApp> {
    let mut per_app: Vec<(HiddenApp, HiddenArea)> = Vec::new();
    for (app, area) in per_process {
        match per_app.iter_mut().find(|(a, _)| a.key == app.key) {
            Some(entry) => entry.1.add(area),
            None => per_app.push((app, area)),
        }
    }
    per_app
        .into_iter()
        .filter(|(_, area)| area.counted() >= MIN_HIDDEN_AREA)
        .map(|(app, _)| app)
        .collect()
}

#[derive(Debug)]
struct AppState {
    /// Polls in a row with a hidden window.
    seen: u32,
    last_seen: Instant,
    reported_at: Option<Instant>,
}

/// Turns readings into signals (see module docs): reported once an app has
/// hidden windows for [`FIRE_AFTER_POLLS`] polls, again every
/// [`REPORT_AGAIN_AFTER`] while it goes on, and forgotten after
/// [`REARM_AFTER`] without a hidden window.
#[derive(Debug, Default)]
pub struct HiddenWindowTracker {
    apps: HashMap<String, AppState>,
    /// Since when every reading has been unreliable.
    unreliable_since: Option<Instant>,
}

impl HiddenWindowTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether an unreliable reading taken at `now` would be believed, so
    /// it is worth resolving its apps.
    pub fn trusts_unreliable_at(&self, now: Instant) -> bool {
        self.unreliable_since
            .is_some_and(|since| now.saturating_duration_since(since) >= TRUST_UNRELIABLE_AFTER)
    }

    /// Feed one poll's reading, taken now.
    pub fn observe(&mut self, reading: &Reading) -> Vec<TamperSignal> {
        self.observe_at(reading, Instant::now())
    }

    /// Feed one poll's reading, taken at `now`. An unreliable reading
    /// changes nothing, unless every reading has been unreliable for
    /// [`TRUST_UNRELIABLE_AFTER`]: then it is taken as it is.
    pub fn observe_at(&mut self, reading: &Reading, now: Instant) -> Vec<TamperSignal> {
        let apps = match reading {
            Reading::Hidden(apps) => {
                self.unreliable_since = None;
                apps
            }
            Reading::Unreliable(apps) => {
                let since = *self.unreliable_since.get_or_insert(now);
                if now.saturating_duration_since(since) < TRUST_UNRELIABLE_AFTER {
                    return Vec::new();
                }
                apps
            }
        };
        let mut out = Vec::new();
        for app in apps {
            let s = self.apps.entry(app.key.clone()).or_insert(AppState {
                seen: 0,
                last_seen: now,
                reported_at: None,
            });
            s.seen = s.seen.saturating_add(1);
            s.last_seen = now;
            let due = s
                .reported_at
                .is_none_or(|at| now.saturating_duration_since(at) >= REPORT_AGAIN_AFTER);
            if s.seen >= FIRE_AFTER_POLLS && due {
                s.reported_at = Some(now);
                out.push(TamperSignal::WindowHiddenFromCapture {
                    app: app.name.clone(),
                });
            }
        }
        self.apps.retain(|key, s| {
            if apps.iter().any(|a| &a.key == key) {
                return true;
            }
            s.seen = 0;
            s.reported_at.is_some() && now.saturating_duration_since(s.last_seen) < REARM_AFTER
        });
        out
    }
}

/// macOS's own programs that keep windows out of captures: exact
/// executable path and the code-signing identifier it must have. The
/// macOS crate allows one only while the running process is an Apple
/// platform binary with that identifier (ARCHITECTURE.md §3.7). Never a
/// path prefix, never a name. The list lives here so its shape is tested on
/// every OS.
pub const MACOS_OS_PROGRAMS: &[(&str, &str)] = &[
    // The lock screen and login window.
    (
        "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow",
        "com.apple.loginwindow",
    ),
    // Administrator password and Touch ID prompts from the Security
    // framework.
    (
        "/System/Library/Frameworks/Security.framework/Versions/A/MachServices/SecurityAgent.bundle/Contents/MacOS/SecurityAgent",
        "com.apple.SecurityAgent",
    ),
    // The Touch ID / Apple Watch prompt of LocalAuthentication (the
    // `coreauthd` daemon itself has no windows).
    (
        "/System/Library/PrivateFrameworks/LocalAuthenticationUI.framework/Versions/A/XPCServices/LocalAuthenticationRemoteService.xpc/Contents/MacOS/LocalAuthenticationRemoteService",
        "com.apple.LocalAuthenticationRemoteService",
    ),
    // The screenshot and screen recording toolbar.
    (
        "/System/Library/CoreServices/screencaptureui.app/Contents/MacOS/screencaptureui",
        "com.apple.screencaptureui",
    ),
    // Stage Manager and window tiling. It owns windows on every Mac that
    // runs macOS 13 or later and keeps them out of captures. The path and
    // identifier come from the maintainer's report of the notice naming
    // "WindowManager (signed by Apple)", and from the bundle's usual layout;
    // not confirmed on a real Mac (see the report in the commit).
    (
        "/System/Library/CoreServices/WindowManager.app/Contents/MacOS/WindowManager",
        "com.apple.WindowManager",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_os_programs_are_exact_system_paths() {
        let mut seen = std::collections::HashSet::new();
        for (path, id) in MACOS_OS_PROGRAMS {
            assert!(
                path.starts_with("/System/Library/") && !path.contains(".."),
                "{path}"
            );
            assert!(!path.ends_with('/') && !path.contains("//"), "{path}");
            assert!(id.starts_with("com.apple."), "{id}");
            assert!(seen.insert(*path), "{path} is listed twice");
        }
    }

    #[test]
    fn macos_os_programs_include_window_manager_but_no_interpreter() {
        let has = |p: &str| MACOS_OS_PROGRAMS.iter().any(|(l, _)| *l == p);
        assert!(has(
            "/System/Library/CoreServices/WindowManager.app/Contents/MacOS/WindowManager"
        ));
        for (path, _) in MACOS_OS_PROGRAMS {
            for bad in [
                "osascript",
                "Script Editor",
                "Shortcuts",
                "ruby",
                "python",
                "Wish",
                "tclsh",
            ] {
                assert!(!path.contains(bad), "{path}");
            }
        }
    }

    fn app(key: &str) -> HiddenApp {
        HiddenApp {
            key: key.into(),
            name: key.into(),
        }
    }

    #[test]
    fn strips_count_only_in_numbers() {
        let border = |n| (0..n).map(|_| (app("V"), HiddenArea::of(2000.0, 40.0)));
        assert!(apps_with_enough_area(border(4)).is_empty(), "a border");
        assert_eq!(apps_with_enough_area(border(5)), [app("V")]);
        assert_eq!(
            apps_with_enough_area([(app("V"), HiddenArea::of(200.0, 200.0))]),
            [app("V")]
        );
        assert!(apps_with_enough_area([(app("V"), HiddenArea::of(199.0, 200.0))]).is_empty());
    }

    #[test]
    fn processes_of_one_app_add_up() {
        let half = HiddenArea::of(200.0, 100.0);
        assert_eq!(
            apps_with_enough_area([(app("V"), half), (app("W"), half), (app("V"), half)]),
            [app("V")]
        );
    }

    #[test]
    fn labels_are_cleaned() {
        assert_eq!(app_label("  Viewer\u{7}\n "), "Viewer");
        assert_eq!(app_label(&"x".repeat(100)).chars().count(), MAX_APP_LABEL);
        assert_eq!(non_empty_label(Some(" \n")), None);
        assert_eq!(non_empty_label(None), None);
    }

    fn hidden(names: &[&str]) -> Reading {
        Reading::Hidden(names.iter().map(|n| app(n)).collect())
    }

    fn signal(app: &str) -> TamperSignal {
        TamperSignal::WindowHiddenFromCapture { app: app.into() }
    }

    #[test]
    fn reported_once_after_two_polls() {
        let mut t = HiddenWindowTracker::new();
        assert!(
            t.observe(&hidden(&["V"])).is_empty(),
            "one poll is not enough"
        );
        assert_eq!(t.observe(&hidden(&["V"])), [signal("V")]);
        for _ in 0..100 {
            assert!(t.observe(&hidden(&["V"])).is_empty(), "not every poll");
        }
    }

    #[test]
    fn a_flash_never_fires() {
        let mut t = HiddenWindowTracker::new();
        for _ in 0..10 {
            assert!(t.observe(&hidden(&["V"])).is_empty());
            assert!(t.observe(&hidden(&[])).is_empty());
        }
    }

    const POLL: Duration = Duration::from_secs(2);

    #[test]
    fn rearms_only_after_a_long_absence() {
        let mut t = HiddenWindowTracker::new();
        let mut now = Instant::now();
        let mut poll = |t: &mut HiddenWindowTracker, r: &Reading| {
            now += POLL;
            t.observe_at(r, now)
        };
        poll(&mut t, &hidden(&["V"]));
        assert_eq!(poll(&mut t, &hidden(&["V"])), [signal("V")]);
        let quiet = (REARM_AFTER.as_secs() / POLL.as_secs()) as usize;
        for _ in 0..quiet - 2 {
            assert!(poll(&mut t, &hidden(&[])).is_empty());
        }
        // Back before the re-arm: still silent.
        poll(&mut t, &hidden(&["V"]));
        assert!(poll(&mut t, &hidden(&["V"])).is_empty());
        for _ in 0..quiet {
            assert!(poll(&mut t, &hidden(&[])).is_empty());
        }
        poll(&mut t, &hidden(&["V"]));
        assert_eq!(poll(&mut t, &hidden(&["V"])), [signal("V")]);
    }

    /// Regression (#209): an app that kept a window hidden at least once
    /// every five minutes was never reported again in that agent run.
    #[test]
    fn reported_again_while_it_goes_on() {
        let mut t = HiddenWindowTracker::new();
        let start = Instant::now();
        t.observe_at(&hidden(&["V"]), start);
        assert_eq!(t.observe_at(&hidden(&["V"]), start + POLL), [signal("V")]);
        // On and off, never quiet long enough to re-arm.
        let mut at = start + POLL;
        let mut reports = 0;
        while at < start + REPORT_AGAIN_AFTER * 3 + REARM_AFTER {
            at += REARM_AFTER / 2;
            t.observe_at(&hidden(&[]), at);
            at += POLL;
            t.observe_at(&hidden(&["V"]), at);
            at += POLL;
            reports += t.observe_at(&hidden(&["V"]), at).len();
        }
        assert_eq!(reports, 3, "once an hour");
    }

    #[test]
    fn unreliable_readings_change_nothing_at_first() {
        let mut t = HiddenWindowTracker::new();
        let now = Instant::now();
        t.observe_at(&hidden(&["V"]), now);
        let unreliable = Reading::Unreliable(vec![app("V")]);
        assert!(t.observe_at(&unreliable, now + POLL).is_empty());
        assert!(!t.trusts_unreliable_at(now + POLL * 2));
        assert_eq!(t.observe_at(&hidden(&["V"]), now + POLL * 2), [signal("V")]);
    }

    /// Regression (#209): when every window always read "not shared", the
    /// reading was skipped on every poll and nothing was ever reported.
    #[test]
    fn unreliable_for_long_enough_is_believed() {
        let mut t = HiddenWindowTracker::new();
        let start = Instant::now();
        let both = |names: &[&str]| Reading::Unreliable(names.iter().map(|n| app(n)).collect());
        let mut at = start;
        while at < start + TRUST_UNRELIABLE_AFTER {
            assert!(!t.trusts_unreliable_at(at));
            assert!(t.observe_at(&both(&["A", "B"]), at).is_empty());
            at += POLL;
        }
        assert!(t.trusts_unreliable_at(at));
        t.observe_at(&both(&["A", "B"]), at);
        assert_eq!(
            t.observe_at(&both(&["A", "B"]), at + POLL),
            [signal("A"), signal("B")]
        );
        // One reliable reading starts the wait again.
        t.observe_at(&hidden(&[]), at + POLL * 2);
        assert!(!t.trusts_unreliable_at(at + POLL * 3));
    }

    #[test]
    fn apps_are_tracked_separately() {
        let mut t = HiddenWindowTracker::new();
        t.observe(&hidden(&["A"]));
        assert_eq!(t.observe(&hidden(&["A", "B"])), [signal("A")]);
        assert_eq!(t.observe(&hidden(&["B"])), [signal("B")]);
    }
}
