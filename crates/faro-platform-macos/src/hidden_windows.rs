//! Windows that hide themselves from screen capture (ARCHITECTURE.md §3.7).
//!
//! An app can exclude a window from capture (`NSWindow.sharingType =
//! .none`). Captures, Faro's included, then show whatever is behind that
//! window, so a viewer that did this would be rated clean while showing
//! anything. The window server reports each window's state in the window
//! list (`CGWindowListCopyWindowInfo`, `kCGWindowSharingState`, where `0`
//! is `kCGWindowSharingNone`). When a large window of an app hides itself,
//! the agent raises `window_hidden_from_capture`, a tamper signal naming the
//! app.
//!
//! # What is read, and what is never read
//!
//! For every on-screen window: owner pid, owner name, layer, alpha, size and
//! sharing state. For the owner of a hidden window: its bundle id, display
//! name, executable path and code signature (signing identifier, Team ID,
//! the Developer ID certificate's organization). Never the window's title
//! (`kCGWindowName`) or anything drawn in it. The signal carries the app's
//! display name and who signed it ([`hidden_app`]).
//!
//! # When the reading counts
//!
//! A process without Screen Recording permission reads `0` for every
//! window but its own (checked on macOS 27: its own windows read their real
//! state, the menu bar reads `1`, every other window reads `0`). So:
//!
//! * nothing is read while Screen Recording is missing (the permission
//!   itself is reported by `PermissionRevoked`);
//! * a poll in which normal windows of two or more other apps all read `0`
//!   is unreliable ([`looks_unreliable`], [`Reading::Unreliable`]). With
//!   the permission, ordinary windows read `1`; a permission that has just
//!   been granted to a running process can still read `0` until it
//!   restarts. Such polls are skipped, but not for ever: once every poll
//!   has been unreliable for [`TRUST_UNRELIABLE_AFTER`] (while the
//!   permission reads granted, since nothing is read otherwise), the
//!   readings are taken as they are and the apps reported. Someone running
//!   two apps whose every window is hidden, with no other window on
//!   screen, is reported then, as is an agent stuck with a stale grant.
//!
//! # Which windows count
//!
//! A hidden window counts when it is on screen and not fully transparent.
//! Thin strips, under [`MIN_STRIP_SIDE`] points on their shorter side
//! (toolbars, menus, call controls, the four borders some screen-sharing
//! tools draw), count only once an app has [`MIN_STRIPS`] of them or
//! more, so a viewer can't get around the check by cutting itself into
//! strips. An app is reported when its counting hidden windows add up to
//! [`MIN_HIDDEN_AREA`] (200 × 200 points), on any window layer, for
//! [`FIRE_AFTER_POLLS`] polls in a row. It is reported again every
//! [`REPORT_AGAIN_AFTER`] while it goes on, and after it has had no
//! hidden window for [`REARM_AFTER`], as if it were new.
//!
//! # Which app
//!
//! An app's name and bundle id are its own to choose, so neither
//! identifies it. Apps are told apart by their code signature where they
//! have one (Team ID and signing identifier, or Apple's own), else by
//! executable path, and the signal says who signed the app next to its
//! name: "Viewer (signed by Example Inc.)", "Viewer (team ABCDE12345)",
//! "Viewer (signed by Apple)" or "Viewer (unsigned)" ([`Signer`]). So an
//! app can call itself "1Password", but it can't sign itself as
//! 1Password's developer, and it can't hide behind another app's report.
//!
//! # What is allowed
//!
//! Only a short list of macOS's own programs, each named by its exact
//! executable path ([`OS_PROGRAMS`]: the lock screen, the password prompt,
//! the Touch ID prompt, the screenshot toolbar), and only when the running
//! process is also an Apple platform binary whose code-signing identifier
//! is the one listed ([`live`'s `is_platform_binary`]: the kernel's
//! `CS_PLATFORM_BINARY` flag plus a Security.framework check of
//! `anchor apple and identifier "…"` against the live process). Being under
//! `/System` is not enough: Apple ships interpreters there (the Ruby, Tcl
//! and Tk frameworks, `osascript`, Script Editor, Shortcuts, WebKit
//! helpers) that run the member's own code, and any such program could
//! hide a window. Each hides its windows only if code the member wrote
//! tells it to, so none is on the list. Faro's own process is skipped.
//!
//! The list is the minimum found by inspection of a stock macOS 27 install,
//! not by watching which processes hold capture-excluded windows (reading
//! other apps' windows needs Screen Recording, and the lock screen and
//! password prompts are hard to provoke from a test). A program that is
//! missing from it is reported by name rather than hidden, which allies
//! can judge; add one when a real case turns up.
//!
//! No third-party app is allowed. Password managers, DRM video players and
//! screen-sharing tools may hide windows; one large enough to count is
//! reported with the app's name so allies can judge. A third-party allowlist
//! would have to check each app's code signature (team id), since a bundle
//! id can be copied by anyone.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use faro_platform::TamperSignal;

/// `kCGWindowSharingNone`.
pub const SHARING_NONE: i64 = 0;
/// Hidden windows thinner than this (points) are strips.
pub const MIN_STRIP_SIDE: f64 = 64.0;
/// Strips count once an app has this many: more than the four sides of a
/// border around a shared screen.
pub const MIN_STRIPS: usize = 5;
/// Total hidden area (square points) at which an app is reported.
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

/// Normal application windows live on layer 0.
const NORMAL_WINDOW_LAYER: i64 = 0;

/// macOS's own programs that keep windows out of captures: exact
/// executable path and the code-signing identifier it must have.
pub const OS_PROGRAMS: &[(&str, &str)] = &[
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
];

/// One on-screen window, as the window list describes it. No title.
#[derive(Debug, Clone, PartialEq)]
pub struct WindowInfo {
    pub pid: i32,
    pub layer: i64,
    pub sharing: i64,
    pub alpha: f64,
    pub width: f64,
    pub height: f64,
    /// `kCGWindowOwnerName`: the owning app's name.
    pub owner_name: Option<String>,
}

/// Who signed the process that owns a hidden window, as Security.framework
/// verified it against the running code.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Signer {
    /// Apple's own code (`anchor apple`).
    Apple,
    /// A Developer ID Application certificate, which names the developer.
    DeveloperId { team: String, organization: String },
    /// Another certificate with a Team ID (the Mac App Store, a
    /// development certificate).
    Team(String),
    /// Ad hoc, unsigned, or a signature that doesn't check out: nothing
    /// vouches for the app's name.
    #[default]
    Unsigned,
}

/// The process that owns a hidden window.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Process {
    pub bundle_id: Option<String>,
    pub exe_path: Option<String>,
    /// Display name (`localizedName`).
    pub name: Option<String>,
    /// The running process is an Apple platform binary with the
    /// code-signing identifier [`OS_PROGRAMS`] lists for its path (only
    /// checked for processes at a listed path).
    pub platform_verified: bool,
    pub signer: Signer,
    /// The signing identifier, when [`Process::signer`] is not
    /// [`Signer::Unsigned`].
    pub signing_id: Option<String>,
}

/// An app with enough hidden window area this poll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenApp {
    /// Stable identity: the code signature's Team ID and identifier (or
    /// Apple's), else the executable path, else the pid. Never the bundle
    /// id, which any app can claim.
    pub key: String,
    /// What the signal says: the app's name and who signed it.
    pub name: String,
}

/// One poll's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading {
    /// The window list can't be trusted this poll (see module docs). The
    /// apps are what it would mean if it could.
    Unreliable(Vec<HiddenApp>),
    /// Apps hiding windows, front to back (possibly none).
    Hidden(Vec<HiddenApp>),
}

/// On screen and drawn at all.
fn shown(w: &WindowInfo) -> bool {
    w.pid > 0 && w.alpha > 0.0 && w.width > 0.0 && w.height > 0.0
}

fn is_strip(w: &WindowInfo) -> bool {
    w.width.min(w.height) < MIN_STRIP_SIDE
}

fn visible(w: &WindowInfo) -> bool {
    shown(w) && !is_strip(w)
}

/// Whether normal windows of two or more other processes all read "not
/// shared", which is what a reader without Screen Recording sees.
pub fn looks_unreliable(windows: &[WindowInfo], own_pid: i32) -> bool {
    let mut pids: Vec<i32> = Vec::new();
    for w in windows {
        if w.layer != NORMAL_WINDOW_LAYER || w.pid == own_pid || !visible(w) {
            continue;
        }
        if w.sharing != SHARING_NONE {
            return false;
        }
        if !pids.contains(&w.pid) {
            pids.push(w.pid);
        }
    }
    pids.len() >= 2
}

/// Whether `p` is one of macOS's own programs that may keep windows out of
/// captures (see module docs): at a listed path, exactly, and verified as
/// an Apple platform binary.
pub fn is_allowed_os_process(p: &Process) -> bool {
    p.platform_verified
        && p.exe_path
            .as_deref()
            .is_some_and(|path| OS_PROGRAMS.iter().any(|(listed, _)| *listed == path))
}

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

fn non_empty(s: Option<&str>) -> Option<String> {
    s.map(app_label).filter(|s| !s.is_empty())
}

/// The app's identity and what the signal calls it (see module docs).
pub fn hidden_app(pid: i32, p: &Process, owner_name: Option<&str>) -> HiddenApp {
    let signed_id = p.signing_id.as_deref().filter(|id| !id.is_empty());
    let key = match (&p.signer, signed_id) {
        (Signer::Apple, Some(id)) => format!("apple:{id}"),
        (Signer::DeveloperId { team, .. } | Signer::Team(team), Some(id)) => {
            format!("team:{team}:{id}")
        }
        _ => p
            .exe_path
            .as_deref()
            .filter(|e| !e.is_empty())
            .map_or_else(|| format!("pid:{pid}"), |e| format!("path:{e}")),
    };
    let exe_name = p
        .exe_path
        .as_deref()
        .and_then(|e| e.rsplit('/').next())
        .filter(|s| !s.is_empty());
    let name = non_empty(p.name.as_deref())
        .or_else(|| non_empty(owner_name))
        .or_else(|| non_empty(p.bundle_id.as_deref()))
        .or_else(|| non_empty(exe_name))
        .unwrap_or_else(|| "An unnamed app".to_owned());
    let by = match &p.signer {
        Signer::Apple => "signed by Apple".to_owned(),
        Signer::DeveloperId { organization, .. } => match non_empty(Some(organization)) {
            Some(org) => format!("signed by {org}"),
            None => "signed by an unnamed developer".to_owned(),
        },
        Signer::Team(team) => format!("team {}", app_label(team)),
        Signer::Unsigned => "unsigned".to_owned(),
    };
    HiddenApp {
        key,
        name: format!("{name} ({by})"),
    }
}

/// Hidden area of one pid or app: whole windows, and strips.
#[derive(Debug, Clone, Copy, Default)]
struct Area {
    windows: f64,
    strips: f64,
    strip_count: usize,
}

impl Area {
    fn add(&mut self, other: Area) {
        self.windows += other.windows;
        self.strips += other.strips;
        self.strip_count += other.strip_count;
    }

    /// What counts towards [`MIN_HIDDEN_AREA`] (see module docs).
    fn counted(&self) -> f64 {
        if self.strip_count >= MIN_STRIPS {
            self.windows + self.strips
        } else {
            self.windows
        }
    }

    fn of(w: &WindowInfo) -> Area {
        let area = w.width * w.height;
        if is_strip(w) {
            Area {
                strips: area,
                strip_count: 1,
                ..Area::default()
            }
        } else {
            Area {
                windows: area,
                ..Area::default()
            }
        }
    }
}

/// Apps hiding enough window area in `windows` (front to back), skipping
/// `own_pid` and macOS's own processes. `resolve` is only called for pids
/// that own a hidden window.
pub fn read(windows: &[WindowInfo], own_pid: i32, resolve: impl FnMut(i32) -> Process) -> Reading {
    read_lazily(windows, own_pid, resolve, true)
}

/// [`read`], but an unreliable reading resolves no process and lists no
/// app unless `resolve_if_unreliable`: in that state every window reads
/// hidden, and resolving every app's signature on every poll would be
/// wasted until the tracker would believe it
/// ([`HiddenWindowTracker::trusts_unreliable_at`]).
pub fn read_lazily(
    windows: &[WindowInfo],
    own_pid: i32,
    mut resolve: impl FnMut(i32) -> Process,
    resolve_if_unreliable: bool,
) -> Reading {
    let unreliable = looks_unreliable(windows, own_pid);
    if unreliable && !resolve_if_unreliable {
        return Reading::Unreliable(Vec::new());
    }
    // Hidden area per pid, in front-to-back order of first appearance.
    let mut per_pid: Vec<(i32, Area, Option<&str>)> = Vec::new();
    for w in windows {
        if w.sharing != SHARING_NONE || w.pid == own_pid || !shown(w) {
            continue;
        }
        let area = Area::of(w);
        match per_pid.iter_mut().find(|(pid, _, _)| *pid == w.pid) {
            Some(entry) => entry.1.add(area),
            None => per_pid.push((w.pid, area, w.owner_name.as_deref())),
        }
    }
    // Several processes of one app (one signature, or one executable) add
    // up.
    let mut per_app: Vec<(HiddenApp, Area)> = Vec::new();
    for (pid, area, owner_name) in per_pid {
        let p = resolve(pid);
        if is_allowed_os_process(&p) {
            continue;
        }
        let app = hidden_app(pid, &p, owner_name);
        match per_app.iter_mut().find(|(a, _)| a.key == app.key) {
            Some(entry) => entry.1.add(area),
            None => per_app.push((app, area)),
        }
    }
    let apps = per_app
        .into_iter()
        .filter(|(_, area)| area.counted() >= MIN_HIDDEN_AREA)
        .map(|(app, _)| app)
        .collect();
    if unreliable {
        Reading::Unreliable(apps)
    } else {
        Reading::Hidden(apps)
    }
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
    /// it is worth resolving its apps ([`read_lazily`]).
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

pub use live::{on_screen_windows, read_now, resolve_process, signer};

mod live {
    use super::*;
    use crate::cf;
    use objc2::rc::autoreleasepool;
    use objc2_app_kit::NSRunningApplication;
    use objc2_core_foundation::CFDictionary;
    use objc2_core_graphics::{
        kCGNullWindowID, kCGWindowAlpha, kCGWindowBounds, kCGWindowLayer, kCGWindowOwnerName,
        kCGWindowOwnerPID, kCGWindowSharingState, CGWindowListCopyWindowInfo, CGWindowListOption,
    };

    /// Every on-screen window, front to back. Titles are not read.
    pub fn on_screen_windows() -> Vec<WindowInfo> {
        let options =
            CGWindowListOption::OptionOnScreenOnly | CGWindowListOption::ExcludeDesktopElements;
        let Some(list) = CGWindowListCopyWindowInfo(options, kCGNullWindowID) else {
            return Vec::new();
        };
        // SAFETY: the key constants are immutable framework statics.
        let keys = unsafe {
            [
                kCGWindowOwnerPID,
                kCGWindowLayer,
                kCGWindowSharingState,
                kCGWindowAlpha,
                kCGWindowBounds,
                kCGWindowOwnerName,
            ]
        };
        let [pid_k, layer_k, sharing_k, alpha_k, bounds_k, owner_k] = keys.map(|k| k.to_string());
        cf::as_type_array(&list)
            .iter()
            .filter_map(|item| {
                let d = item.downcast::<CFDictionary>().ok()?;
                let d = cf::as_plist_dict(&d);
                let bounds = cf::get_dict(d, &bounds_k)?;
                let bounds = cf::as_plist_dict(&bounds);
                Some(WindowInfo {
                    pid: i32::try_from(cf::get_i64(d, &pid_k)?).ok()?,
                    layer: cf::get_i64(d, &layer_k)?,
                    // A window without the key is treated as shared.
                    sharing: cf::get_i64(d, &sharing_k).unwrap_or(1),
                    alpha: cf::get_f64(d, &alpha_k).unwrap_or(1.0),
                    width: cf::get_f64(bounds, "Width")?,
                    height: cf::get_f64(bounds, "Height")?,
                    owner_name: cf::get_string(d, &owner_k),
                })
            })
            .collect()
    }

    fn exe_path(pid: i32) -> Option<String> {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: `buf` is a writable buffer of the size passed.
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        let n = usize::try_from(n)
            .ok()
            .filter(|&n| n > 0 && n <= buf.len())?;
        buf.truncate(n);
        String::from_utf8(buf).ok()
    }

    /// Whether `pid` is a platform binary (kernel flag) whose code
    /// satisfies `anchor apple and identifier "<identifier>"` (checked by
    /// Security.framework against the live process, so a copy of the file
    /// elsewhere, or a process that merely claims the bundle id, fails).
    pub fn is_platform_binary(pid: i32, identifier: &str) -> bool {
        use crate::codesign::{flags::CS_PLATFORM_BINARY, kernel_status, Guest, Requirement};
        if kernel_status(pid).is_none_or(|s| s & CS_PLATFORM_BINARY == 0) {
            return false;
        }
        if identifier.contains(['"', '\\']) {
            return false;
        }
        let Ok(req) = Requirement::parse(&format!("anchor apple and identifier \"{identifier}\""))
        else {
            return false;
        };
        Guest::by_pid(pid).is_ok_and(|g| g.check(Some(&req)).is_ok())
    }

    /// Who signed the running process `pid`, and its signing identifier,
    /// checked against the running code ([`crate::codesign::Guest::check`]);
    /// anything that doesn't check out is [`Signer::Unsigned`].
    pub fn signer(pid: i32) -> (Signer, Option<String>) {
        use crate::codesign::{flags, Guest, Requirement};
        let unsigned = (Signer::Unsigned, None);
        let Ok(guest) = Guest::by_pid(pid) else {
            return unsigned;
        };
        if guest.check(None).is_err() {
            return unsigned;
        }
        let Ok(info) = guest.signing_info() else {
            return unsigned;
        };
        if info.dynamic_status & flags::CS_VALID == 0 || info.static_flags & flags::CS_ADHOC != 0 {
            return unsigned;
        }
        let Some(id) = info.identifier.clone().filter(|id| !id.is_empty()) else {
            return unsigned;
        };
        let apple =
            Requirement::parse("anchor apple").is_ok_and(|req| guest.check(Some(&req)).is_ok());
        let signer = match (apple, info.team_id.clone().filter(|t| !t.is_empty())) {
            (true, _) => Signer::Apple,
            (false, Some(team)) => match info.developer_id_organization() {
                Some(organization) => Signer::DeveloperId { team, organization },
                None => Signer::Team(team),
            },
            (false, None) => return unsigned,
        };
        (signer, Some(id))
    }

    /// Bundle id, display name and executable path of `pid`, who signed
    /// it, and whether it is a verified Apple platform binary (only checked
    /// at a listed path). Must run in an autorelease pool.
    pub fn resolve_process(pid: i32) -> Process {
        let app = NSRunningApplication::runningApplicationWithProcessIdentifier(pid);
        let exe_path = exe_path(pid);
        let platform_verified = exe_path.as_deref().is_some_and(|path| {
            OS_PROGRAMS
                .iter()
                .find(|(listed, _)| *listed == path)
                .is_some_and(|(_, id)| is_platform_binary(pid, id))
        });
        let (signer, signing_id) = signer(pid);
        Process {
            platform_verified,
            signer,
            signing_id,
            bundle_id: app
                .as_ref()
                .and_then(|a| a.bundleIdentifier())
                .map(|s| s.to_string()),
            name: app
                .as_ref()
                .and_then(|a| a.localizedName())
                .map(|s| s.to_string()),
            exe_path,
        }
    }

    /// One live reading, skipping this process's own windows. The caller
    /// checks Screen Recording first (see module docs). An unreliable
    /// reading lists its apps only if `resolve_if_unreliable`
    /// ([`read_lazily`]).
    pub fn read_now(resolve_if_unreliable: bool) -> Reading {
        let own = std::process::id() as i32;
        autoreleasepool(|_| {
            read_lazily(
                &on_screen_windows(),
                own,
                resolve_process,
                resolve_if_unreliable,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: i32 = 1;

    fn win(pid: i32, sharing: i64, w: f64, h: f64) -> WindowInfo {
        WindowInfo {
            pid,
            layer: 0,
            sharing,
            alpha: 1.0,
            width: w,
            height: h,
            owner_name: Some(format!("Owner {pid}")),
        }
    }

    fn third_party(pid: i32) -> Process {
        Process {
            bundle_id: Some(format!("com.example.app{pid}")),
            exe_path: Some(format!(
                "/Applications/App{pid}.app/Contents/MacOS/App{pid}"
            )),
            name: Some(format!("App {pid}")),
            ..Process::default()
        }
    }

    fn os(bundle: &str, path: &str) -> Process {
        Process {
            bundle_id: Some(bundle.into()),
            exe_path: Some(path.into()),
            name: Some("System thing".into()),
            platform_verified: true,
            ..Process::default()
        }
    }

    fn names(r: &Reading) -> Vec<String> {
        match r {
            Reading::Hidden(a) => a.iter().map(|a| a.name.clone()).collect(),
            Reading::Unreliable(_) => panic!("unexpected unreliable reading"),
        }
    }

    #[test]
    fn large_hidden_window_of_an_app_is_found() {
        let ws = [win(10, 1, 800.0, 600.0), win(20, 0, 800.0, 600.0)];
        assert_eq!(names(&read(&ws, ME, third_party)), ["App 20 (unsigned)"]);
    }

    #[test]
    fn shared_windows_strips_and_transparent_windows_dont_count() {
        let mut clear = win(30, 0, 800.0, 600.0);
        clear.alpha = 0.0;
        let ws = [
            win(10, 1, 800.0, 600.0),
            win(20, 2, 800.0, 600.0),
            // A 1000 x 50 toolbar: thin strip.
            win(40, 0, 1000.0, 50.0),
            clear,
            // Too small in total: 150 x 150.
            win(50, 0, 150.0, 150.0),
        ];
        assert_eq!(names(&read(&ws, ME, third_party)), Vec::<String>::new());
    }

    #[test]
    fn small_hidden_windows_add_up() {
        // Four 150 x 150 tiles: 90 000 square points.
        let ws = [
            win(10, 1, 800.0, 600.0),
            win(20, 0, 150.0, 150.0),
            win(20, 0, 150.0, 150.0),
            win(20, 0, 150.0, 150.0),
            win(20, 0, 150.0, 150.0),
        ];
        assert_eq!(names(&read(&ws, ME, third_party)), ["App 20 (unsigned)"]);
    }

    #[test]
    fn processes_of_one_app_add_up() {
        let ws = [
            win(10, 1, 800.0, 600.0),
            win(20, 0, 150.0, 150.0),
            win(21, 0, 150.0, 150.0),
        ];
        let same = |_| third_party(20);
        assert_eq!(names(&read(&ws, ME, same)), ["App 20 (unsigned)"]);
    }

    #[test]
    fn floating_layers_count() {
        let mut panel = win(20, 0, 800.0, 600.0);
        panel.layer = 3;
        let ws = [win(10, 1, 800.0, 600.0), panel];
        assert_eq!(names(&read(&ws, ME, third_party)), ["App 20 (unsigned)"]);
    }

    #[test]
    fn own_windows_are_skipped() {
        let ws = [win(10, 1, 800.0, 600.0), win(ME, 0, 800.0, 600.0)];
        assert_eq!(names(&read(&ws, ME, third_party)), Vec::<String>::new());
    }

    #[test]
    fn resolve_is_only_called_for_hidden_owners() {
        let ws = [
            win(10, 1, 800.0, 600.0),
            win(20, 0, 800.0, 600.0),
            win(20, 0, 800.0, 600.0),
        ];
        let mut asked = Vec::new();
        let _ = read(&ws, ME, |pid| {
            asked.push(pid);
            third_party(pid)
        });
        assert_eq!(asked, [20]);
    }

    #[test]
    fn everything_unshared_is_unreliable() {
        // What a reader without Screen Recording sees.
        let ws = [
            win(10, 0, 800.0, 600.0),
            win(20, 0, 800.0, 600.0),
            win(ME, 1, 300.0, 200.0),
        ];
        assert!(looks_unreliable(&ws, ME));
        let Reading::Unreliable(apps) = read(&ws, ME, third_party) else {
            panic!("reliable");
        };
        let apps: Vec<_> = apps.into_iter().map(|a| a.name).collect();
        assert_eq!(apps, ["App 10 (unsigned)", "App 20 (unsigned)"]);
        // Read lazily, nothing is resolved.
        let reading = read_lazily(&ws, ME, |_| panic!("resolved"), false);
        assert_eq!(reading, Reading::Unreliable(Vec::new()));
    }

    /// Regression (#209): strips never counted, so a viewer cut into
    /// strips under 64 points was never reported.
    #[test]
    fn many_strips_add_up_but_a_border_does_not() {
        let strips =
            |pid, n| -> Vec<WindowInfo> { (0..n).map(|_| win(pid, 0, 1600.0, 60.0)).collect() };
        let mut ws = vec![win(10, 1, 800.0, 600.0)];
        ws.extend(strips(20, MIN_STRIPS));
        assert_eq!(names(&read(&ws, ME, third_party)), ["App 20 (unsigned)"]);
        // The four sides of a thick border around a shared screen.
        let border = [
            win(30, 0, 1710.0, 12.0),
            win(30, 0, 1710.0, 12.0),
            win(30, 0, 12.0, 1100.0),
            win(30, 0, 12.0, 1100.0),
        ];
        assert!(border.iter().map(|w| w.width * w.height).sum::<f64>() > MIN_HIDDEN_AREA);
        let mut ws = vec![win(10, 1, 800.0, 600.0)];
        ws.extend(border);
        assert_eq!(names(&read(&ws, ME, third_party)), Vec::<String>::new());
        // Strips add to a window too, once there are enough of them.
        let mut ws = vec![win(10, 1, 800.0, 600.0), win(40, 0, 150.0, 150.0)];
        ws.extend((0..MIN_STRIPS).map(|_| win(40, 0, 100.0, 40.0)));
        assert_eq!(names(&read(&ws, ME, third_party)), ["App 40 (unsigned)"]);
    }

    #[test]
    fn one_app_alone_hiding_everything_is_still_reported() {
        // The plain way around Faro: a full-screen hidden viewer and
        // nothing else on screen.
        let mut menu_bar = win(5, 1, 1710.0, 34.0);
        menu_bar.layer = 24;
        let ws = [
            menu_bar,
            win(20, 0, 1710.0, 1000.0),
            win(20, 0, 400.0, 300.0),
        ];
        assert_eq!(names(&read(&ws, ME, third_party)), ["App 20 (unsigned)"]);
    }

    #[test]
    fn listed_os_programs_are_allowed() {
        for (path, id) in OS_PROGRAMS {
            let p = os(id, path);
            assert!(is_allowed_os_process(&p), "{p:?}");
        }
        let ws = [win(10, 1, 800.0, 600.0), win(20, 0, 800.0, 600.0)];
        let (path, id) = OS_PROGRAMS[0];
        let lock = |_| os(id, path);
        assert_eq!(names(&read(&ws, ME, lock)), Vec::<String>::new());
    }

    #[test]
    fn a_listed_path_without_platform_proof_is_refused() {
        for (path, id) in OS_PROGRAMS {
            let mut p = os(id, path);
            p.platform_verified = false;
            assert!(!is_allowed_os_process(&p), "{p:?}");
        }
    }

    #[test]
    fn apple_shipped_interpreters_and_other_system_paths_are_refused() {
        for path in [
            // Frameworks that carry interpreters.
            "/System/Library/Frameworks/Ruby.framework/Versions/2.6/usr/bin/ruby",
            "/System/Library/Frameworks/Tcl.framework/Versions/8.5/tclsh8.5",
            "/System/Library/Frameworks/Tk.framework/Versions/8.5/Resources/Wish.app/Contents/MacOS/Wish",
            "/System/Library/Frameworks/Python.framework/Versions/2.7/bin/python2.7",
            "/System/Library/Frameworks/Python.framework/Versions/Current/Resources/Python.app/Contents/MacOS/Python",
            "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc",
            "/System/Library/Frameworks/OSAKit.framework/Versions/A/XPCServices/OSAKitUIHelper.xpc/Contents/MacOS/OSAKitUIHelper",
            "/System/Library/CoreServices/Applications/Directory Utility.app/Contents/MacOS/Directory Utility",
            "/System/Applications/Utilities/Script Editor.app/Contents/MacOS/Script Editor",
            "/System/Applications/Automator.app/Contents/MacOS/Automator",
            "/System/Applications/Shortcuts.app/Contents/MacOS/Shortcuts",
            "/System/Library/CoreServices/Applications/Wish.app/Contents/MacOS/Wish",
            "/System/Library/PrivateFrameworks/WorkflowKit.framework/XPCServices/runner",
            "/System/Library/CoreServices/System Events.app/Contents/MacOS/System Events",
            // Browsers (Safari lives in a system cryptex).
            "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari",
            "/System/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari",
            // Outside the allowed folders, or not exact.
            "/usr/bin/osascript",
            "/usr/bin/ruby",
            "/usr/bin/python3",
            "/usr/libexec/some-helper",
            "/usr/local/libexec/x",
            "/System/Volumes/Data/Users/alex/x",
            "/System/../Users/alex/x",
            "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow/../x",
            "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow2",
            "/Users/alex/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow",
            "/Applications/Viewer.app/Contents/MacOS/Viewer",
        ] {
            // Even carrying every claim a process can make about itself.
            let p = os("com.apple.loginwindow", path);
            assert!(!is_allowed_os_process(&p), "{p:?}");
            let p = os("", path);
            assert!(!is_allowed_os_process(&p), "{p:?}");
        }
        assert!(!is_allowed_os_process(&Process::default()));
        let mut no_path = os("com.apple.loginwindow", "");
        no_path.exe_path = None;
        assert!(!is_allowed_os_process(&no_path));
    }

    #[test]
    fn the_list_is_exact_system_paths() {
        for (path, id) in OS_PROGRAMS {
            assert!(
                path.starts_with("/System/") && !path.contains(".."),
                "{path}"
            );
            assert!(id.starts_with("com.apple."), "{id}");
        }
    }

    /// Needs a logged-in session (loginwindow runs in every one, including
    /// the GUI CI runners); skipped when `pgrep` finds none.
    #[test]
    fn live_platform_check_accepts_loginwindow_and_refuses_the_rest() {
        let out = std::process::Command::new("/usr/bin/pgrep")
            .args(["-x", "loginwindow"])
            .output();
        let pid = out.ok().and_then(|o| {
            String::from_utf8(o.stdout)
                .ok()?
                .lines()
                .next()?
                .trim()
                .parse::<i32>()
                .ok()
        });
        if let Some(pid) = pid {
            let (path, id) = OS_PROGRAMS[0];
            assert!(live::is_platform_binary(pid, id));
            assert!(!live::is_platform_binary(pid, "com.apple.screencaptureui"));
            assert_eq!(live::resolve_process(pid).exe_path.as_deref(), Some(path));
        }
        // This test process is not an Apple program.
        let me = std::process::id() as i32;
        assert!(!live::is_platform_binary(me, "com.apple.loginwindow"));
        assert!(!live::resolve_process(me).platform_verified);
    }

    #[test]
    fn names_fall_back_and_are_cleaned() {
        let p = Process {
            bundle_id: Some("org.example.v".into()),
            exe_path: None,
            name: Some("  Viewer\u{7}\n".into()),
            ..Process::default()
        };
        assert_eq!(hidden_app(9, &p, None).name, "Viewer (unsigned)");
        // A bundle id is the app's own claim: never the identity.
        assert_eq!(hidden_app(9, &p, None).key, "pid:9");
        let p = Process {
            bundle_id: None,
            exe_path: Some("/Users/a/bin/viewer".into()),
            name: None,
            ..Process::default()
        };
        assert_eq!(hidden_app(9, &p, Some("")).name, "viewer (unsigned)");
        assert_eq!(hidden_app(9, &p, None).key, "path:/Users/a/bin/viewer");
        let a = hidden_app(9, &Process::default(), None);
        assert_eq!(
            (a.key.as_str(), a.name.as_str()),
            ("pid:9", "An unnamed app (unsigned)")
        );
        assert_eq!(app_label(&"x".repeat(200)).chars().count(), MAX_APP_LABEL);
    }

    fn signed(name: &str, bundle_id: &str, signer: Signer, id: &str) -> Process {
        Process {
            bundle_id: Some(bundle_id.into()),
            exe_path: Some(format!("/Applications/{name}.app/Contents/MacOS/{name}")),
            name: Some(name.into()),
            signer,
            signing_id: Some(id.into()),
            ..Process::default()
        }
    }

    /// Regression (#209): an app named itself, and was tracked by its
    /// bundle id, so it could pass as another product and share its report.
    #[test]
    fn apps_are_named_and_told_apart_by_signature() {
        let dev = |team: &str, org: &str| Signer::DeveloperId {
            team: team.into(),
            organization: org.into(),
        };
        let real = signed(
            "1Password",
            "com.1password.1password",
            dev("2BUA8C4S2C", "AgileBits Inc."),
            "com.1password.1password",
        );
        let copy = signed("1Password", "com.1password.1password", Signer::Unsigned, "");
        let other_team = signed(
            "1Password",
            "com.1password.1password",
            Signer::Team("ZZZZZZZZZZ".into()),
            "com.1password.1password",
        );
        let a = hidden_app(5, &real, None);
        assert_eq!(a.name, "1Password (signed by AgileBits Inc.)");
        assert_eq!(a.key, "team:2BUA8C4S2C:com.1password.1password");
        let b = hidden_app(6, &copy, None);
        assert_eq!(b.name, "1Password (unsigned)");
        assert_eq!(
            b.key,
            "path:/Applications/1Password.app/Contents/MacOS/1Password"
        );
        let c = hidden_app(7, &other_team, None);
        assert_eq!(c.name, "1Password (team ZZZZZZZZZZ)");
        assert_ne!(c.key, a.key);
        let apple = signed(
            "Script Editor",
            "com.apple.ScriptEditor2",
            Signer::Apple,
            "com.apple.ScriptEditor2",
        );
        assert_eq!(
            hidden_app(8, &apple, None).name,
            "Script Editor (signed by Apple)"
        );
        assert_eq!(
            hidden_app(8, &apple, None).key,
            "apple:com.apple.ScriptEditor2"
        );
        // A copy hiding windows next to the real app is its own report.
        let ws = [
            win(10, 1, 800.0, 600.0),
            win(5, 0, 800.0, 600.0),
            win(6, 0, 800.0, 600.0),
        ];
        let resolve = |pid| if pid == 5 { real.clone() } else { copy.clone() };
        assert_eq!(
            names(&read(&ws, ME, resolve)),
            [
                "1Password (signed by AgileBits Inc.)",
                "1Password (unsigned)"
            ]
        );
    }

    /// The live signer of a running program: this test binary is signed
    /// ad hoc at most, so it is unsigned; loginwindow is Apple's.
    #[test]
    fn live_signers() {
        assert_eq!(
            live::signer(std::process::id() as i32),
            (Signer::Unsigned, None)
        );
        assert_eq!(live::signer(i32::MAX), (Signer::Unsigned, None));
        let out = std::process::Command::new("/usr/bin/pgrep")
            .args(["-x", "loginwindow"])
            .output();
        let pid = out.ok().and_then(|o| {
            String::from_utf8(o.stdout)
                .ok()?
                .lines()
                .next()?
                .trim()
                .parse::<i32>()
                .ok()
        });
        if let Some(pid) = pid {
            assert_eq!(
                live::signer(pid),
                (Signer::Apple, Some("com.apple.loginwindow".into()))
            );
        }
    }

    fn hidden(names: &[&str]) -> Reading {
        Reading::Hidden(
            names
                .iter()
                .map(|n| HiddenApp {
                    key: n.to_string(),
                    name: n.to_string(),
                })
                .collect(),
        )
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
        let unreliable = Reading::Unreliable(vec![HiddenApp {
            key: "V".into(),
            name: "V".into(),
        }]);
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
        let both = |names: &[&str]| {
            Reading::Unreliable(
                names
                    .iter()
                    .map(|n| HiddenApp {
                        key: n.to_string(),
                        name: n.to_string(),
                    })
                    .collect(),
            )
        };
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
