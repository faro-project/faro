//! The backend for sway and other Wayland desktops
//! (`faro_platform_linux::wlroots`) against a stand-in compositor: both
//! protocols, turned screens, screens that fail, go dark or go away while
//! they are asked for, the windows, and a desktop that offers nothing. The
//! real sway and labwc are tried in the rig (rigs/sway.sh; docs/LINUX.md
//! §19).
#![cfg(target_os = "linux")]

mod common;

use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use common::dbus::{portal_helper, wait_until, Bus};
use common::pixel;
use common::wayland::wlr::{self, Shot, SIZE};
use common::wayland::{FakeCompositor, Offers, Screen};
use faro_platform::screen_cast::NO_WAY_TO_SHARE;
use faro_platform::{
    ForegroundInfo as _, Frame, PermissionState, RestoreTokens, ScreenCapture as _, TamperSignal,
    TamperSignals as _, DISPLAY_FAIL_AFTER,
};
use faro_platform_linux::desktop::MAX_DESKTOP_LEN;
use faro_platform_linux::portal::{self, proto::position_id};
use faro_platform_linux::session::SessionFacts;
use faro_platform_linux::wlroots::client::{Link, Options as Connection};
use faro_platform_linux::wlroots::{
    agent_capture, Compositor, Options, WlrootsCapture, WlrootsTamper,
};
use faro_platform_linux::xdg::apps::DesktopFiles;

const RED: [u8; 4] = [255, 0, 0, 255];
const GREEN: [u8; 4] = [0, 255, 0, 255];
const BLUE: [u8; 4] = [0, 0, 255, 255];
const WHITE: [u8; 4] = [255, 255, 255, 255];

struct Desk {
    dir: tempfile::TempDir,
    compositor: Option<FakeCompositor>,
}

impl Desk {
    fn new(wlr: wlr::Offers, screens: Vec<Screen>) -> Desk {
        let mut desk = Desk {
            dir: tempfile::tempdir().expect("a temporary directory"),
            compositor: None,
        };
        desk.start(wlr, screens);
        desk
    }

    fn start(&mut self, wlr: wlr::Offers, screens: Vec<Screen>) {
        let offers = Offers {
            kde_idle: false,
            dpms: false,
            screens,
            wlr,
            ..Offers::default()
        };
        // The one before goes first.
        self.compositor = None;
        self.compositor = Some(FakeCompositor::start(&self.socket(), offers));
    }

    fn socket(&self) -> PathBuf {
        self.dir.path().join("wayland-1")
    }

    fn fake(&self) -> &FakeCompositor {
        self.compositor.as_ref().expect("a compositor")
    }

    fn options(&self) -> Connection {
        Connection {
            socket: Some(self.socket()),
            programs: Some(vec![std::env::current_exe().expect("this program")]),
            runtime_dir: Some(self.dir.path().into()),
            idle_timeout: Duration::from_millis(250),
            retry: Duration::from_millis(50),
            ..Connection::new()
        }
    }

    fn connect(&self) -> Compositor {
        Compositor::connect(self.options())
    }
}

/// The capture, with a portal nobody should need.
fn capture(compositor: &Compositor) -> (WlrootsCapture, WlrootsTamper) {
    capture_within(Duration::from_millis(700), compositor)
}

/// The same, where no picture is meant to be late and many are asked for.
fn capture_within(limit: Duration, compositor: &Compositor) -> (WlrootsCapture, WlrootsTamper) {
    let portal = Box::new(|| panic!("the portal is asked"));
    let options = Options {
        picture_limit: limit,
        ..Options::new("wayland/river".into(), portal)
    };
    capture_as(compositor, options)
}

fn capture_as(compositor: &Compositor, options: Options) -> (WlrootsCapture, WlrootsTamper) {
    let tokens = RestoreTokens::new();
    tokens.service_said(None);
    agent_capture(compositor.clone(), tokens, options)
}

fn capture_with(
    compositor: &Compositor,
    portal: impl Fn() -> portal::Options + Send + 'static,
) -> (WlrootsCapture, WlrootsTamper) {
    let options = Options {
        picture_limit: Duration::from_millis(700),
        ..Options::new("wayland/river".into(), Box::new(portal))
    };
    capture_as(compositor, options)
}

fn two() -> Vec<Screen> {
    vec![Screen::new("DP-1", (0, 0)), Screen::new("DP-2", (320, 0))]
}

fn ids(frames: &[Frame]) -> Vec<u32> {
    frames.iter().map(Frame::display_id).collect()
}

fn assert_upright(f: &Frame, transform: u32) {
    let (w, h) = SIZE;
    assert_eq!((f.width(), f.height()), (w, h), "transform {transform}");
    let corners = [(5, 5), (w - 5, 5), (5, h - 5), (w - 5, h - 5)];
    let colours = corners.map(|(x, y)| pixel(f, x, y));
    assert_eq!(colours, [RED, GREEN, BLUE, WHITE], "transform {transform}");
}

#[test]
fn every_screen_is_upright_whichever_way_it_comes() {
    let ways = [
        wlr::Offers::sway(),
        // Older ones don't say when they have named every format.
        wlr::Offers {
            screencopy: Some(1),
            ..wlr::Offers::sway()
        },
        wlr::Offers {
            bottom_up: true,
            ..wlr::Offers::sway()
        },
        wlr::Offers {
            image_copy: true,
            ..wlr::Offers::sway()
        },
        wlr::Offers {
            image_copy: true,
            screencopy: None,
            ..wlr::Offers::sway()
        },
    ];
    for way in ways {
        let screens = (0..8)
            .map(|t| Screen {
                transform: t,
                ..Screen::new("DP-1", (t as i32 * 400, 7))
            })
            .collect();
        let desk = Desk::new(way, screens);
        let (mut capture, mut tamper) = capture_within(Duration::from_secs(20), &desk.connect());
        for _ in 0..2 {
            let frames = capture.capture_all_displays().expect("pictures");
            let want: Vec<u32> = (0..8).map(|t| position_id((t * 400, 7))).collect();
            assert_eq!(ids(&frames), want);
            for (t, f) in frames.iter().enumerate() {
                assert_upright(f, t as u32);
            }
        }
        assert_eq!(desk.fake().shots(), 16, "one picture of each, each time");
        assert_eq!(tamper.poll(), []);
        assert_eq!(capture.permission_state(), PermissionState::NotRequired);
    }
}

fn failing(n: u32) -> TamperSignal {
    TamperSignal::CaptureFailing {
        consecutive_failures: n,
        one_display: true,
    }
}

#[test]
fn a_screen_that_fails_is_reported_as_one_monitor() {
    for image_copy in [false, true] {
        for how in [
            Shot::Fails,
            Shot::Silent,
            Shot::Sized(0, 200),
            Shot::Sized(40_000, 200),
        ] {
            let way = wlr::Offers {
                image_copy,
                ..wlr::Offers::sway()
            };
            let desk = Desk::new(way, two());
            let (mut capture, mut tamper) = capture(&desk.connect());
            assert_eq!(capture.capture_all_displays().expect("both").len(), 2);
            let _ = tamper.poll_restored();
            desk.fake().shot(1, how);
            for n in 1..=DISPLAY_FAIL_AFTER {
                assert_eq!(tamper.poll(), [], "{how:?}, before round {n}");
                let started = Instant::now();
                let frames = capture.capture_all_displays().expect("the other");
                assert_eq!(ids(&frames), [position_id((0, 0))]);
                assert!(started.elapsed() < Duration::from_millis(1_500), "{how:?}");
            }
            assert_eq!(tamper.poll(), [failing(DISPLAY_FAIL_AFTER)], "{how:?}");
            desk.fake().shot(1, Shot::Good);
            wait_until("both again", || {
                capture.capture_all_displays().is_ok_and(|f| f.len() == 2)
            });
            assert_eq!(tamper.poll_restored().len(), 1, "{how:?}");
        }
    }
}

#[test]
fn a_dark_screen_is_neither_captured_nor_failed() {
    let desk = Desk::new(wlr::Offers::sway(), two());
    let compositor = desk.connect();
    let watch = compositor.watch();
    let (mut capture, mut tamper) = capture(&compositor);
    // It goes dark at the moment it is asked for, and stays so.
    desk.fake().shot(1, Shot::GoesDark);
    for _ in 0..DISPLAY_FAIL_AFTER + 1 {
        let frames = capture.capture_all_displays().expect("the other");
        assert_eq!(ids(&frames), [position_id((0, 0))]);
    }
    assert_eq!(
        desk.fake().shots(),
        DISPLAY_FAIL_AFTER + 2,
        "asked for once"
    );
    assert_eq!(tamper.poll(), []);
    assert!(!watch.seen().display_off);

    desk.fake().power(0, false);
    wait_until("the display is off", || watch.seen().display_off);
    let why = capture.capture_all_displays().unwrap_err().to_string();
    assert!(why.contains("every screen is off"), "{why}");
    desk.fake().shot(1, Shot::Good);
    for screen in [0, 1] {
        desk.fake().power(screen, true);
    }
    wait_until("the display is on", || {
        !watch.seen().display_off && watch.dark_screens().is_empty()
    });
    assert_eq!(capture.capture_all_displays().expect("both").len(), 2);
    assert_eq!(tamper.poll(), []);
}

#[test]
fn a_screen_that_cannot_be_switched_off_is_on() {
    let screens = vec![Screen {
        supported: false,
        ..Screen::new("DP-1", (0, 0))
    }];
    let desk = Desk::new(wlr::Offers::sway(), screens);
    let compositor = desk.connect();
    let (mut capture, _tamper) = capture(&compositor);
    assert_eq!(capture.capture_all_displays().expect("it").len(), 1);
    assert!(!compositor.watch().seen().display_off);
}

#[test]
fn a_screen_unplugged_while_it_is_asked_for_is_no_failure() {
    let desk = Desk::new(wlr::Offers::sway(), two());
    let (mut capture, mut tamper) = capture(&desk.connect());
    desk.fake().shot(1, Shot::Unplugged);
    for _ in 0..DISPLAY_FAIL_AFTER + 1 {
        let started = Instant::now();
        let frames = capture.capture_all_displays().expect("the other");
        assert_eq!(ids(&frames), [position_id((0, 0))]);
        // Nobody waits for it either.
        assert!(started.elapsed() < Duration::from_millis(500));
    }
    assert_eq!(tamper.poll(), []);
}

/// The failure comes first, and why a moment later.
#[test]
fn a_failure_waits_to_hear_whether_the_screen_has_gone() {
    for image_copy in [false, true] {
        for (how, dark) in [
            (Shot::FailsThenDark, vec![position_id((320, 0))]),
            (Shot::FailsThenUnplugged, vec![]),
            // One that has only failed has.
            (Shot::Fails, vec![]),
        ] {
            let way = wlr::Offers {
                image_copy,
                ..wlr::Offers::sway()
            };
            let desk = Desk::new(way, two());
            let compositor = desk.connect();
            assert!(matches!(
                compositor.link(Duration::from_secs(5)),
                Link::Up(Some(_))
            ));
            desk.fake().shot(1, how);
            let until = Instant::now() + Duration::from_secs(3);
            let all = compositor.pictures(until).expect("an answer");
            assert_eq!(all.taken.len(), 1, "{how:?}");
            assert_eq!(all.dark, dark, "{how:?}");
            let failed: Vec<u32> = all.failed.iter().map(|(id, _)| *id).collect();
            let want = match how {
                Shot::Fails => vec![position_id((320, 0))],
                _ => vec![],
            };
            assert_eq!(failed, want, "{how:?}");
        }
    }
}

#[test]
fn idle_time_comes_over_the_same_connection() {
    let desk = Desk::new(wlr::Offers::sway(), two());
    let watch = desk.connect().watch();
    let idle = || watch.seen().idle.map_or(0, |(ms, _)| ms);
    wait_until("idle", || idle() > 700);
    desk.fake().input();
    wait_until("in use", || idle() == 0);
}

/// The compositor stops, and another takes its place.
#[test]
fn a_compositor_that_goes_is_a_failed_capture_and_no_dialog() {
    let mut desk = Desk::new(wlr::Offers::sway(), two());
    let compositor = desk.connect();
    let (mut capture, mut tamper) = capture(&compositor);
    assert!(capture.capture_all_displays().is_ok());
    desk.compositor = None;
    wait_until("no connection", || {
        matches!(compositor.link(Duration::ZERO), Link::None(_))
    });
    let why = capture.capture_all_displays().unwrap_err().to_string();
    assert!(why.contains("wayland/river"), "{why}");
    assert!(!compositor.watch().seen().display_off, "that isn't known");
    desk.start(wlr::Offers::sway(), two());
    wait_until("pictures again", || capture.capture_all_displays().is_ok());
    assert_eq!(tamper.poll(), []);

    // One that hangs costs a capture its time, and no more.
    desk.fake().hang(true);
    let started = Instant::now();
    assert!(capture.capture_all_displays().is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
    desk.fake().hang(false);
    wait_until("pictures again", || capture.capture_all_displays().is_ok());
}

/// Any program can make such a socket. (With the agent's own rule, for a
/// program in a member's folder: rigs/sway.sh, `trusted`.)
#[test]
fn a_program_that_is_not_the_compositor_is_not_asked() {
    let desk = Desk::new(wlr::Offers::sway(), two());
    let options = Connection {
        programs: Some(vec!["/usr/bin/sway".into()]),
        ..desk.options()
    };
    let compositor = Compositor::connect(options);
    let (mut capture, mut tamper) = capture(&compositor);
    let why = capture.capture_all_displays().unwrap_err().to_string();
    assert!(why.contains("not one of the system's"), "{why}");
    assert!(!why.contains(NO_WAY_TO_SHARE), "{why}");
    assert_eq!(desk.fake().shots(), 0);
    assert_eq!(tamper.poll(), []);
}

/// A compositor without either protocol, on a desktop without a portal. The
/// captures that fail until it is reported say so in the words that the
/// service leaves to that report.
#[test]
fn a_desktop_with_no_way_at_all_is_named_once() {
    let Some(bus) = Bus::start() else { return };
    for no_memory in [false, true] {
        let nothing = wlr::Offers {
            screencopy: no_memory.then_some(3),
            shm: !no_memory,
            ..wlr::Offers::sway()
        };
        let mut desk = Desk::new(nothing, two());
        let compositor = desk.connect();
        let address = bus.address.clone();
        let (mut capture, mut tamper) = capture_with(&compositor, move || portal::Options {
            bus_address: Some(address.clone()),
            helper: portal_helper(),
            desktop: "river".into(),
            portal_optional: true,
            no_screen_cast_after: Duration::from_millis(500),
            capture_retries_after: Duration::from_millis(100),
            ..portal::Options::default()
        });
        let mut signals = Vec::new();
        let mut said_so = false;
        wait_until("the desktop is reported", || {
            let why = capture.capture_all_displays().unwrap_err().to_string();
            assert!(why.contains("wayland/river"), "{why}");
            let words = why.find(NO_WAY_TO_SHARE);
            // Only until the portal has been asked for the first time.
            let not_yet = why.contains("has not been shared yet");
            assert!(words.is_some() || (not_yet && !said_so), "{why}");
            if let Some(at) = words {
                said_so = true;
                // The agent sends 256 bytes of it, behind these words, and a
                // desktop's name can be this long.
                let name = MAX_DESKTOP_LEN - "river".len();
                let end = "capture failed: ".len() + name + at + NO_WAY_TO_SHARE.len();
                assert!(end <= 256, "{end}: {why}");
            }
            assert!(capture.uses_portal());
            signals.extend(tamper.poll());
            !signals.is_empty()
        });
        assert!(said_so);
        let desktop = "river".to_owned();
        assert_eq!(signals, [TamperSignal::UnsupportedDesktop { desktop }]);
        // What it doesn't capture is still watched.
        assert!(compositor.watch().seen().idle.is_some());

        // A new version of the compositor has one.
        desk.start(wlr::Offers::sway(), two());
        wait_until("pictures", || capture.capture_all_displays().is_ok());
        assert!(!capture.uses_portal());
        assert_eq!(tamper.poll(), []);
    }
}

/// Not a test: the helper the portal's half starts, this program again.
#[test]
#[ignore = "the portal's helper process, started by the tests"]
fn portal_share_helper() {
    let _ = portal::helper::run();
}

/// sway's own socket, where the agent looks for it.
fn sway_socket(desk: &Desk) -> UnixListener {
    // SAFETY: no preconditions.
    let uid = unsafe { libc::getuid() };
    let name = format!("sway-ipc.{uid}.{}.sock", std::process::id());
    UnixListener::bind(desk.dir.path().join(name)).expect("a socket")
}

/// Whether `client` asked for the tree.
fn asks(client: &mut UnixStream) -> bool {
    let mut request = [0u8; 14];
    if client.read_exact(&mut request).is_err() {
        return false;
    }
    assert_eq!(&request, b"i3-ipc\0\0\0\0\x04\0\0\0");
    true
}

/// `focused` has the keyboard. The agent may have stopped waiting.
fn answer(client: &mut UnixStream, focused: &str) {
    let tree = format!(r#"{{"nodes":[{focused}]}}"#);
    let mut answer = b"i3-ipc".to_vec();
    answer.extend((tree.len() as u32).to_ne_bytes());
    answer.extend(4u32.to_ne_bytes());
    answer.extend(tree.as_bytes());
    let _ = client.write_all(&answer);
}

/// A sway that answers at once: `focused` has the keyboard.
fn fake_sway(desk: &Desk, focused: impl Fn() -> String + Send + 'static) {
    let listener = sway_socket(desk);
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let Ok(mut client) = client else { return };
            if asks(&mut client) {
                answer(&mut client, &focused());
            }
        }
    });
}

#[test]
fn the_window_in_front_goes_by_its_program_where_sway_says_whose_it_is() {
    let desk = Desk::new(wlr::Offers::sway(), two());
    let me = std::process::id();
    let front = std::sync::Arc::new(std::sync::Mutex::new(("a", "one".to_owned())));
    fake_sway(&desk, {
        let front = front.clone();
        move || {
            let (app, title) = front.lock().unwrap().clone();
            format!(r#"{{"focused":true,"pid":{me},"app_id":"{app}","name":"{title}"}}"#)
        }
    });
    let compositor = desk.connect();
    let window = compositor
        .foreground(SessionFacts::default(), DesktopFiles::in_dirs([]))
        .expect("a connection");
    compositor.link(Duration::from_secs(5));
    let app = || window.active_app().map(|a| a.id);
    assert_eq!(app(), None);
    let one = desk.fake().open_window("a", "one");
    wait_until("the window", || app().is_some());
    let program = app().expect("an app");
    assert!(program.starts_with("wlroots_fake"), "{program}");
    assert_eq!(window.pid(), Some(me));
    assert_eq!(window.window_title().as_deref(), Some("one"));

    // sway still says the window before: it is asked again, and until then
    // nothing new is told.
    let two = desk.fake().open_window("b", "two");
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(window.window_title().as_deref(), Some("one"));
    *front.lock().unwrap() = ("b", "two".into());
    wait_until("the other", || {
        window.window_title().as_deref() == Some("two")
    });
    assert_eq!(window.pid(), Some(me));

    // It never says this one: then the app id is all there is.
    let three = desk.fake().open_window("c", "three");
    wait_until("the third", || app().as_deref() == Some("c"));
    assert_eq!(window.pid(), None);
    assert!(window.browser().is_none());

    desk.fake().retitle(three, "3");
    wait_until("its title", || {
        window.window_title().as_deref() == Some("3")
    });
    // It didn't have to stay so: sway is asked again when the title changes,
    *front.lock().unwrap() = ("c", "a page".into());
    desk.fake().retitle(three, "a page");
    wait_until("the third's process", || window.pid() == Some(me));
    assert_eq!(app().as_deref(), Some(program.as_str()));

    // and when the window comes to the front again.
    let four = desk.fake().open_window("d", "four");
    wait_until("the fourth", || app().as_deref() == Some("d"));
    assert_eq!(window.pid(), None);
    // Back to one whose process is known.
    desk.fake().focus(Some(one));
    wait_until("the first", || {
        window.window_title().as_deref() == Some("one")
    });
    assert_eq!(window.pid(), Some(me));
    *front.lock().unwrap() = ("d", "four".into());
    desk.fake().focus(Some(four));
    wait_until("the fourth's process", || {
        window.window_title().as_deref() == Some("four") && window.pid() == Some(me)
    });
    desk.fake().close_window(four);
    desk.fake().focus(Some(one));
    wait_until("the first again", || {
        window.window_title().as_deref() == Some("one")
    });
    desk.fake().close_window(one);
    wait_until("none", || app().is_none());
    desk.fake().close_window(two);
    desk.fake().close_window(three);
    assert_eq!(window.window_title(), None);
}

/// The window in front changes while sway is still asked about the one
/// before, and both answers come together, the older one last. It must not
/// cover the newer one: nobody would ask again, and the agent would go on
/// naming the app before for as long as this window stays in front.
#[test]
fn a_late_answer_about_the_window_before_does_not_cover_the_one_in_front() {
    let desk = Desk::new(wlr::Offers::sway(), two());
    let sway = sway_socket(&desk);
    let me = std::process::id();
    let compositor = desk.connect();
    let window = compositor
        .foreground(SessionFacts::default(), DesktopFiles::in_dirs([]))
        .expect("a connection");
    compositor.link(Duration::from_secs(5));
    let next = || {
        let (mut client, _) = sway.accept().expect("a client");
        asks(&mut client);
        client
    };
    // Whether they are heard in one turn is up to the scheduler.
    for round in 0..100 {
        let title = format!("page {round}");
        let before = desk.fake().open_window("a", "before");
        let mut older = next();
        let front = desk.fake().open_window("b", &title);
        let mut newer = next();
        let focused = format!(r#"{{"focused":true,"pid":{me},"app_id":"b","name":"{title}"}}"#);
        answer(&mut newer, &focused);
        answer(&mut older, &focused);
        wait_until("the window in front", || {
            window.window_title().as_deref() == Some(title.as_str())
        });
        desk.fake().close_window(before);
        desk.fake().close_window(front);
    }
}

/// A program that is killed is gone a moment before its window is. The
/// window doesn't go by its own word in that moment, which can be another
/// app's name.
#[test]
fn a_window_whose_program_has_just_ended_keeps_its_name() {
    let desk = Desk::new(wlr::Offers::sway(), two());
    let front = std::sync::Arc::new(std::sync::Mutex::new((0, "")));
    fake_sway(&desk, {
        let front = front.clone();
        move || {
            let (pid, title) = *front.lock().unwrap();
            format!(r#"{{"focused":true,"pid":{pid},"app_id":"firefox","name":"{title}"}}"#)
        }
    });
    let compositor = desk.connect();
    let window = compositor
        .foreground(SessionFacts::default(), DesktopFiles::in_dirs([]))
        .expect("a connection");
    compositor.link(Duration::from_secs(5));
    // Whether or not anybody asked for the app while the program ran.
    for (title, asked) in [("one", true), ("two", false)] {
        let mut program = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("sleep");
        *front.lock().unwrap() = (program.id(), title);
        let shown = desk.fake().open_window("firefox", title);
        wait_until("the window", || window.pid() == Some(program.id()));
        let app = || window.active_app().map(|a| a.id);
        if asked {
            assert_eq!(app().as_deref(), Some("sleep"));
        }
        program.kill().expect("killed");
        program.wait().expect("gone");
        assert_eq!(app().as_deref(), Some("sleep"), "{title}");
        desk.fake().close_window(shown);
        wait_until("none", || app().is_none());
    }
}

#[test]
fn elsewhere_an_app_goes_by_its_id() {
    let desk = Desk::new(wlr::Offers::sway(), two());
    let compositor = desk.connect();
    let window = compositor
        .foreground(SessionFacts::default(), DesktopFiles::in_dirs([]))
        .expect("a connection");
    compositor.link(Duration::from_secs(5));
    desk.fake().open_window("org.example.Diary", "Dear diary");
    wait_until("the window", || window.active_app().is_some());
    let app = window.active_app().expect("an app");
    assert_eq!(app.id, "org.example.diary");
    assert_eq!(app.name.as_deref(), Some("org.example.Diary"));
    assert_eq!(window.window_title().as_deref(), Some("Dear diary"));
    // Nothing says which process it is, so no browser is looked for.
    assert_eq!(window.pid(), None);
}
