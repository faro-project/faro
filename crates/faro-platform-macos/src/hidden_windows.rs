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

pub use faro_platform::hidden_windows::{
    app_label, HiddenApp, HiddenWindowTracker, Reading, FIRE_AFTER_POLLS, MAX_APP_LABEL,
    MIN_HIDDEN_AREA, MIN_STRIPS, MIN_STRIP_SIDE, REARM_AFTER, REPORT_AGAIN_AFTER,
    TRUST_UNRELIABLE_AFTER,
};
use faro_platform::hidden_windows::{
    apps_with_enough_area, non_empty_label as non_empty, HiddenArea,
};

/// `kCGWindowSharingNone`.
pub const SHARING_NONE: i64 = 0;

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
    let mut per_pid: Vec<(i32, HiddenArea, Option<&str>)> = Vec::new();
    for w in windows {
        if w.sharing != SHARING_NONE || w.pid == own_pid || !shown(w) {
            continue;
        }
        let area = HiddenArea::of(w.width, w.height);
        match per_pid.iter_mut().find(|(pid, _, _)| *pid == w.pid) {
            Some(entry) => entry.1.add(area),
            None => per_pid.push((w.pid, area, w.owner_name.as_deref())),
        }
    }
    // Several processes of one app (one signature, or one executable) add
    // up.
    let apps = apps_with_enough_area(per_pid.into_iter().filter_map(|(pid, area, owner_name)| {
        let p = resolve(pid);
        (!is_allowed_os_process(&p)).then(|| (hidden_app(pid, &p, owner_name), area))
    }));
    if unreliable {
        Reading::Unreliable(apps)
    } else {
        Reading::Hidden(apps)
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
    // The tracker's tests are in `faro_platform::hidden_windows`.
}
