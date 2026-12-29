//! The X11 backend against a real X server (LINUX.md §17 "X11 for real, on
//! Xvfb"): each test starts a private Xvfb, draws on it with a connection
//! of its own, and reads it back through the backend.
//!
//! One test needs a window manager that draws the screen itself: Xfce's, or
//! another through `FARO_TEST_WM` (docs/DEVELOPMENT.md).
//!
//! What Xvfb can't show stays untested here: real monitors, a turned or
//! scaled one, and NVIDIA's driver (spike L14).
#![cfg(target_os = "linux")]

mod common;

use std::time::{Duration, Instant};

use common::lock::Lock;
use common::{app_window, atom, fill, pixel, rgb24, set_active, sync, Xvfb};
use faro_platform::{
    DisplayHealth, ForegroundInfo, PermissionState, PlatformError, ScreenCapture, SessionChange,
    SessionState, TamperSignal, TamperSignals, DISPLAY_FAIL_AFTER,
};
use faro_platform_linux::x11::monitors::MAX_MONITORS;
use faro_platform_linux::x11::{Display, X11Capture, X11Foreground, X11Session, X11Tamper};
use faro_platform_linux::xdg::apps::DesktopFiles;
use x11rb::connection::{Connection, RequestConnection};
use x11rb::protocol::composite::{ConnectionExt as _, Redirect};
use x11rb::protocol::dpms::{ConnectionExt as _, DPMSMode};
use x11rb::protocol::randr::{ConnectionExt as _, ModeInfo, MonitorInfo, Rotation, SetConfig};
use x11rb::protocol::xproto::{
    AtomEnum, ChangeWindowAttributesAux, ConnectionExt as _, CreateWindowAux, PropMode, WindowClass,
};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;

const RED: [u8; 4] = [200, 30, 40, 255];
const BLUE: [u8; 4] = [10, 60, 220, 255];

/// A 1600×900 screen, its left 1000 columns red and the rest blue.
fn two_colours() -> Option<(Xvfb, RustConnection, u32)> {
    let server = Xvfb::start("1600x900x24")?;
    let (conn, root) = server.connect();
    fill(
        &conn,
        root,
        (0, 0, 1000, 900),
        rgb24(RED[0], RED[1], RED[2]),
    );
    fill(
        &conn,
        root,
        (1000, 0, 600, 900),
        rgb24(BLUE[0], BLUE[1], BLUE[2]),
    );
    Some((server, conn, root))
}

fn display(server: &Xvfb) -> Display {
    Display::new(Some(server.display.clone()))
}

#[test]
fn the_screen_is_captured_at_its_final_size_from_shared_memory() {
    let Some((server, _conn, _root)) = two_colours() else {
        return;
    };
    let mut capture = X11Capture::new(display(&server));
    assert_eq!(capture.permission_state(), PermissionState::NotRequired);
    let frames = capture.capture_all_displays().expect("capture");
    assert!(capture.used_shared_memory(), "Xvfb has MIT-SHM 1.2");
    assert_eq!(frames.len(), 1, "Xvfb lists its one screen as one monitor");
    let f = &frames[0];
    assert_eq!((f.width(), f.height()), (768, 432));
    assert_ne!(f.display_id(), 0, "the monitor's name atom");
    // 1000 of 1600 columns are red: 480 of 768.
    assert_eq!(pixel(f, 0, 0), RED);
    assert_eq!(pixel(f, 478, 431), RED);
    assert_eq!(pixel(f, 481, 0), BLUE);
    assert_eq!(pixel(f, 767, 431), BLUE);

    // A picture that changed is seen at the next capture, not the one
    // before.
    let (conn, root) = server.connect();
    fill(
        &conn,
        root,
        (0, 0, 1600, 900),
        rgb24(BLUE[0], BLUE[1], BLUE[2]),
    );
    let again = capture.capture_all_displays().expect("second capture");
    assert_eq!(pixel(&again[0], 0, 0), BLUE);
    assert_eq!(
        again[0].display_id(),
        f.display_id(),
        "a monitor keeps its id"
    );
}

#[test]
fn without_shared_memory_the_same_picture_comes_over_the_connection() {
    let Some((server, _conn, _root)) = two_colours() else {
        return;
    };
    let mut shared = X11Capture::new(display(&server));
    let mut plain = X11Capture::new(display(&server)).without_shared_memory();
    let a = shared.capture_all_displays().expect("shared memory");
    let b = plain.capture_all_displays().expect("GetImage");
    assert!(!plain.used_shared_memory());
    assert_eq!(a.len(), b.len());
    assert_eq!((a[0].width(), a[0].height()), (b[0].width(), b[0].height()));
    assert!(a[0].pixels() == b[0].pixels(), "the two paths disagree");
}

/// A monitor of the client's own making.
fn define(conn: &RustConnection, root: u32, name: &str, rect: (i16, i16, u16, u16), out: Vec<u32>) {
    let monitor = MonitorInfo {
        name: atom(conn, name),
        primary: false,
        automatic: false,
        x: rect.0,
        y: rect.1,
        width: rect.2,
        height: rect.3,
        width_in_millimeters: 300,
        height_in_millimeters: 200,
        outputs: out,
    };
    conn.randr_set_monitor(root, monitor)
        .expect("send")
        .check()
        .expect("the monitor is defined");
}

/// `xrandr --setmonitor`, which any program of the member's can do: the
/// output goes to a monitor of ten by ten pixels, and the server's own for
/// the whole screen goes away.
#[test]
fn a_redefined_monitor_takes_nothing_out_of_the_picture() {
    let Some((server, conn, root)) = two_colours() else {
        return;
    };
    let mut capture = X11Capture::new(display(&server));
    let whole = capture.capture_all_displays().expect("capture");
    let output = conn
        .randr_get_screen_resources_current(root)
        .unwrap()
        .reply()
        .unwrap()
        .outputs[0];
    let listed = || {
        let r = conn
            .randr_get_monitors(root, true)
            .unwrap()
            .reply()
            .unwrap();
        r.monitors
            .iter()
            .map(|m| (m.width, m.height))
            .collect::<Vec<_>>()
    };
    assert_eq!(listed(), [(1600, 900)]);

    define(&conn, root, "FARO-TINY", (0, 0, 10, 10), vec![output]);
    assert_eq!(listed(), [(10, 10)], "the server lists nothing else");
    let frames = capture.capture_all_displays().expect("capture");
    assert_eq!(frames.len(), 1);
    assert_eq!((frames[0].width(), frames[0].height()), (768, 432));
    assert!(frames[0].pixels() == whole[0].pixels(), "the same picture");
    let id = frames[0].display_id();
    assert_ne!(id, 0);

    // Cut in thin strips, more of them than are ever captured: still one
    // whole picture.
    for i in 0..30 {
        let name = format!("FARO-STRIP-{i}");
        define(&conn, root, &name, (0, i * 30, 1600, 30), vec![]);
    }
    let frames = capture.capture_all_displays().expect("capture");
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].display_id(), id, "it keeps its id");
    assert!(frames[0].pixels() == whole[0].pixels());
}

/// The screen itself becomes 1000 by 900; the root window stays as it is.
fn narrow_the_screen(conn: &RustConnection, root: u32) {
    let r = conn
        .randr_get_screen_resources_current(root)
        .unwrap()
        .reply()
        .unwrap();
    let mode = ModeInfo {
        width: 1000,
        height: 900,
        name_len: 4,
        ..ModeInfo::default()
    };
    let mode = conn
        .randr_create_mode(root, mode, b"FARO")
        .unwrap()
        .reply()
        .expect("a mode")
        .mode;
    conn.randr_add_output_mode(r.outputs[0], mode)
        .unwrap()
        .check()
        .unwrap();
    let now = conn
        .randr_get_screen_resources_current(root)
        .unwrap()
        .reply()
        .unwrap();
    let set = conn
        .randr_set_crtc_config(
            r.crtcs[0],
            x11rb::CURRENT_TIME,
            now.config_timestamp,
            0,
            0,
            mode,
            Rotation::ROTATE0,
            &r.outputs,
        )
        .unwrap()
        .reply()
        .expect("the mode is set");
    assert_eq!(set.status, SetConfig::SUCCESS);
}

/// More than the CRTC shows is on the root window: a monitor someone sees
/// through VNC, say.
#[test]
fn a_monitor_beside_the_screen_is_a_frame_of_its_own() {
    let Some((server, conn, root)) = two_colours() else {
        return;
    };
    narrow_the_screen(&conn, root);
    define(&conn, root, "FARO-BESIDE", (1000, 0, 600, 900), vec![]);

    let mut capture = X11Capture::new(display(&server));
    let frames = capture.capture_all_displays().expect("capture");
    assert_eq!(frames.len(), 2);
    let (screen, beside) = (&frames[0], &frames[1]);
    assert_eq!(beside.display_id(), atom(&conn, "FARO-BESIDE"));
    // 1000×900 and 600×900, each to at most 768 on its longest side.
    assert_eq!((screen.width(), screen.height()), (768, 691));
    assert_eq!((beside.width(), beside.height()), (512, 768));
    assert_eq!(pixel(screen, 0, 0), RED);
    assert_eq!(pixel(screen, 767, 690), RED);
    assert_eq!(pixel(beside, 0, 0), BLUE);
    assert_eq!(pixel(beside, 511, 767), BLUE);
}

/// More monitors than are ever captured: one is lost, the others are seen,
/// and allies are told of one monitor. It goes, and that is over.
#[test]
fn a_monitor_that_is_lost_is_reported_and_so_is_its_end() {
    let Some((server, conn, root)) = two_colours() else {
        return;
    };
    narrow_the_screen(&conn, root);
    let health = DisplayHealth::default();
    let mut capture = X11Capture::new(display(&server)).with_health(health.clone());
    let mut tamper = X11Tamper::new(health);
    let one = |consecutive_failures| TamperSignal::CaptureFailing {
        consecutive_failures,
        one_display: true,
    };
    let mut rounds = |n: u32| -> usize {
        (0..n)
            .map(|_| capture.capture_all_displays().expect("capture").len())
            .last()
            .unwrap()
    };
    // The agent before this one may have lost one.
    assert_eq!(rounds(1), 1);
    assert_eq!(
        (tamper.poll(), tamper.poll_restored()),
        (vec![], vec![one(0)])
    );

    let strips: Vec<String> = (0..MAX_MONITORS).map(|i| format!("FARO-{i}")).collect();
    for (i, name) in strips.iter().enumerate() {
        define(&conn, root, name, (1000, i as i16 * 50, 600, 50), vec![]);
    }
    for _ in 0..2 {
        assert_eq!(rounds(DISPLAY_FAIL_AFTER - 1), MAX_MONITORS);
        assert_eq!((tamper.poll(), tamper.poll_restored()), (vec![], vec![]));
        rounds(1);
        assert_eq!(tamper.poll(), [one(DISPLAY_FAIL_AFTER)]);
        rounds(5);
        assert_eq!((tamper.poll(), tamper.poll_restored()), (vec![], vec![]));

        let last = atom(&conn, &strips[MAX_MONITORS - 1]);
        conn.randr_delete_monitor(root, last)
            .unwrap()
            .check()
            .unwrap();
        assert_eq!(rounds(1), MAX_MONITORS);
        assert_eq!(
            (tamper.poll(), tamper.poll_restored()),
            (vec![], vec![one(0)])
        );
        let rect = (1000, (MAX_MONITORS as i16 - 1) * 50, 600, 50);
        define(&conn, root, &strips[MAX_MONITORS - 1], rect, vec![]);
    }
}

/// A window manager on a session bus of its own, stopped with everything it
/// started when dropped.
struct WindowManager(std::process::Child, #[allow(dead_code)] tempfile::TempDir);

impl WindowManager {
    /// The shell command in `FARO_TEST_WM`, or Xfce's. `None` when that
    /// isn't installed and this isn't CI.
    fn start(display: &str) -> Option<WindowManager> {
        use std::os::unix::process::CommandExt as _;
        let given = std::env::var("FARO_TEST_WM").ok();
        let command = given
            .as_deref()
            .unwrap_or("exec xfwm4 --compositor=on --vblank=off");
        let there = |program: &str| {
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
                .any(|d| d.join(program).is_file())
        };
        if given.is_none() && !(there("xfwm4") && there("dbus-run-session")) {
            assert!(
                std::env::var_os("CI").is_none(),
                "xfwm4 is not installed, and this test must run in CI"
            );
            eprintln!("skipped: xfwm4 or dbus-run-session is not installed (apt install xfwm4)");
            return None;
        }
        let home = tempfile::tempdir().expect("a directory");
        let mut cmd = std::process::Command::new("dbus-run-session");
        cmd.args(["--", "sh", "-c", command])
            .env("DISPLAY", display)
            .env("HOME", home.path())
            .env("XDG_RUNTIME_DIR", home.path())
            .env_remove("WAYLAND_DISPLAY")
            .stdin(std::process::Stdio::null())
            .process_group(0);
        if std::env::var_os("FARO_TEST_WM_LOG").is_none() {
            cmd.stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
        }
        common::only_its_own_files(&mut cmd);
        Some(WindowManager(cmd.spawn().expect("started"), home))
    }
}

impl Drop for WindowManager {
    fn drop(&mut self) {
        // SAFETY: the group this value's own child was started as the
        // leader of; the child is not yet waited for.
        unsafe { libc::kill(-(self.0.id() as libc::pid_t), libc::SIGKILL) };
        let _ = self.0.wait();
    }
}

/// A desktop whose window manager composes the screen: every window is drawn
/// into memory of its own, and the window manager draws the root window
/// from those. What a person sees is still what the root window gives.
#[test]
fn a_composited_desktop_is_captured_as_it_looks() {
    let Some(server) = Xvfb::start("1600x900x24") else {
        return;
    };
    let Some(wm) = WindowManager::start(&server.display) else {
        return;
    };
    let (conn, root) = server.connect();
    let wait = |what: &str, done: &mut dyn FnMut() -> bool| {
        let until = Instant::now() + Duration::from_secs(40);
        while !done() {
            assert!(Instant::now() < until, "never: {what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let manager = atom(&conn, "_NET_WM_CM_S0");
    wait("a compositing manager", &mut || {
        let owner = conn.get_selection_owner(manager).unwrap().reply().unwrap();
        owner.owner != 0
    });
    // The windows are really drawn elsewhere: only one client may do that
    // to a root window's children, and it isn't this one.
    conn.composite_query_version(0, 4).unwrap().reply().unwrap();
    wait("the windows are redirected", &mut || {
        let mine = conn
            .composite_redirect_subwindows(root, Redirect::MANUAL)
            .unwrap()
            .check();
        if mine.is_ok() {
            conn.composite_unredirect_subwindows(root, Redirect::MANUAL)
                .unwrap()
                .check()
                .unwrap();
        }
        mine.is_err()
    });

    let mut capture = X11Capture::new(display(&server));
    // The share of the picture in `colour`, to one in 255: a compositor may
    // round.
    let mut share = |colour: [u8; 4]| {
        let frames = capture.capture_all_displays().expect("capture");
        assert_eq!(frames.len(), 1);
        let near = |p: &[u8]| p.iter().zip(colour).all(|(a, b)| a.abs_diff(b) <= 1);
        let pixels = frames[0].pixels().as_chunks::<4>().0;
        let all = pixels.len() as f64;
        100.0 * pixels.iter().filter(|p| near(*p)).count() as f64 / all
    };
    let open = |(w, h): (u16, u16), colour: [u8; 4], state: Option<&str>| {
        let window = conn.generate_id().unwrap();
        let aux = CreateWindowAux::new().background_pixel(rgb24(colour[0], colour[1], colour[2]));
        conn.create_window(
            x11rb::COPY_DEPTH_FROM_PARENT,
            window,
            root,
            200,
            100,
            w,
            h,
            0,
            WindowClass::INPUT_OUTPUT,
            x11rb::COPY_FROM_PARENT,
            &aux,
        )
        .unwrap();
        if let Some(state) = state {
            let (name, value) = (atom(&conn, "_NET_WM_STATE"), atom(&conn, state));
            conn.change_property32(PropMode::REPLACE, window, name, AtomEnum::ATOM, &[value])
                .unwrap();
        }
        conn.map_window(window).unwrap();
        sync(&conn);
        window
    };

    // A window of 800 by 450: a quarter of the screen.
    open((800, 450), RED, None);
    let mut seen = 0.0;
    wait("the first window shows", &mut || {
        seen = share(RED);
        (24.0..26.5).contains(&seen)
    });
    eprintln!("a window of a quarter of the screen: {seen:.1}% of the picture");
    // One over the whole screen, which some window managers then stop
    // composing.
    let film = open((1600, 900), BLUE, Some("_NET_WM_STATE_FULLSCREEN"));
    wait("the full screen shows", &mut || {
        seen = share(BLUE);
        seen > 99.5
    });
    eprintln!("a window over the whole screen: {seen:.1}%");
    // And what it shows next, a moment later.
    let next = [20, 160, 60, 255];
    let colour = ChangeWindowAttributesAux::new().background_pixel(rgb24(20, 160, 60));
    conn.change_window_attributes(film, &colour).unwrap();
    conn.clear_area(false, film, 0, 0, 0, 0).unwrap();
    sync(&conn);
    wait("its next picture shows", &mut || share(next) > 99.5);
    conn.destroy_window(film).unwrap();
    sync(&conn);
    wait("the first window shows again", &mut || share(RED) > 24.0);
    drop(wm);
}

#[test]
fn a_sixteen_bit_screen_is_read_through_its_masks() {
    let Some(server) = Xvfb::start("800x600x16") else {
        return;
    };
    let (conn, root) = server.connect();
    // 5-6-5: full red, and a mid green.
    fill(&conn, root, (0, 0, 400, 600), 0xf800);
    fill(&conn, root, (400, 0, 400, 600), 0x0400);
    let mut capture = X11Capture::new(display(&server));
    let frames = capture.capture_all_displays().expect("capture");
    let f = &frames[0];
    assert_eq!((f.width(), f.height()), (768, 576));
    assert_eq!(pixel(f, 10, 10), [255, 0, 0, 255]);
    assert_eq!(pixel(f, 700, 500), [0, 130, 0, 255]);
}

#[test]
fn a_display_that_is_not_there_fails_every_capture_saying_so() {
    // A display number no server is expected to have; nothing is started.
    let mut capture = X11Capture::new(Display::new(Some(":5987".into())));
    for _ in 0..2 {
        match capture.capture_all_displays() {
            Err(PlatformError::Unavailable(why)) => assert!(why.contains("no X display"), "{why}"),
            other => panic!("{:?}", other.map(|f| f.len())),
        }
    }
    let foreground = X11Foreground::new(Display::new(Some(":5987".into())));
    assert!(foreground.active_app().is_none());
    let session = X11Session::new(Display::new(Some(":5987".into())), None);
    assert_eq!(session.idle_secs(), 0);
    assert!(!session.display_asleep() && !session.is_locked());
}

#[test]
fn a_server_that_went_away_fails_and_its_successor_is_captured() {
    // Not a number the server picks (it takes the lowest free one): between
    // the two servers the other tests' would take it.
    let name = format!(":{}", 1000 + std::process::id() % 10_000);
    let Some(server) = Xvfb::start_on("1600x900x24", &name) else {
        return;
    };
    let mut capture = X11Capture::new(display(&server));
    assert_eq!(capture.capture_all_displays().expect("capture").len(), 1);

    server.stop();
    assert!(
        capture.capture_all_displays().is_err(),
        "no server, no frame"
    );
    assert!(capture.capture_all_displays().is_err(), "and still none");

    // A new server on the same display, with another picture and size.
    let Some(next) = Xvfb::start_on("800x600x24", &name) else {
        return;
    };
    let (conn, root) = next.connect();
    fill(
        &conn,
        root,
        (0, 0, 800, 600),
        rgb24(BLUE[0], BLUE[1], BLUE[2]),
    );
    let frames = capture
        .capture_all_displays()
        .expect("capture after the restart");
    assert_eq!((frames[0].width(), frames[0].height()), (768, 576));
    assert_eq!(pixel(&frames[0], 400, 300), BLUE);
    assert!(
        capture.used_shared_memory(),
        "shared memory on the new server"
    );
}

/// The backend, with the names of no desktop file.
fn foreground(server: &Xvfb) -> X11Foreground {
    X11Foreground::new(display(server)).with_desktop_files(DesktopFiles::in_dirs([]))
}

/// The last is no Tor Browser, whatever it says: its program is this test, not
/// a Firefox. (`front.rs` has the table.)
#[test]
fn a_name_is_the_desktop_files_and_an_id_is_never_the_windows() {
    let Some(server) = Xvfb::start("800x600x24") else {
        return;
    };
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(
        dir.path().join("org.example.Diary.desktop"),
        "[Desktop Entry]\nType=Application\nName=My Diary\nStartupWMClass=Diary-window\n",
    )
    .expect("a desktop file");
    let files = DesktopFiles::in_dirs([dir.path().to_owned()]);
    let foreground = X11Foreground::new(display(&server)).with_desktop_files(files);
    let (conn, root) = server.connect();
    let me = std::env::current_exe().unwrap();
    let me = me.file_name().unwrap().to_string_lossy().into_owned();
    for (class, name) in [
        (&b"main\0Diary-window\0"[..], "My Diary"),
        (b"org.example.Diary\0Something\0", "My Diary"),
        (b"python3\0Python3\0", "My Diary"),
        (b"Navigator\0Tor Browser\0", "Tor Browser"),
    ] {
        let window = app_window(&conn, root, class, Some("x"), None);
        if class.starts_with(b"python") {
            // As GTK 4 does for an app that has an id.
            let (name, utf8) = (
                atom(&conn, "_GTK_APPLICATION_ID"),
                atom(&conn, "UTF8_STRING"),
            );
            conn.change_property8(PropMode::REPLACE, window, name, utf8, b"org.example.Diary")
                .unwrap();
        }
        set_active(&conn, root, window);
        let app = foreground.active_app().expect("an app");
        assert_eq!(
            (app.id.as_str(), app.name.as_deref()),
            (me.as_str(), Some(name))
        );
    }
}

#[test]
fn the_app_and_the_title_are_of_one_window() {
    let Some(server) = Xvfb::start("800x600x24") else {
        return;
    };
    let (conn, root) = server.connect();
    let foreground = foreground(&server);
    let windows = ["One", "Two"].map(|name| {
        let class = format!("{name}\0{name}\0");
        app_window(&conn, root, class.as_bytes(), Some(name), None)
    });
    // Another one comes to the front between the two questions.
    set_active(&conn, root, windows[0]);
    let app = foreground.active_app().expect("an app");
    set_active(&conn, root, windows[1]);
    assert_eq!(foreground.window_title(), app.name);
    // Told once: the next question is about the window in front now.
    assert_eq!(foreground.window_title().as_deref(), Some("Two"));

    // And at any moment, while the front changes all the time.
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            let (conn, root) = server.connect();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                windows.iter().for_each(|w| set_active(&conn, root, *w));
            }
        });
        let pairs: Vec<_> = (0..500)
            .map(|_| (foreground.active_app(), foreground.window_title()))
            .collect();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for (app, title) in pairs {
            assert_eq!(app.expect("an app").name, title);
        }
    });
}

/// A screen locker leaves `_NET_ACTIVE_WINDOW` as it was.
#[test]
fn behind_a_lock_there_is_no_app() {
    let (Some(server), Some(lock)) = (Xvfb::start("800x600x24"), Lock::start()) else {
        return;
    };
    let (conn, root) = server.connect();
    let foreground = foreground(&server).with_facts(lock.facts());
    let window = app_window(&conn, root, b"notes\0Notes\0", Some("Diary"), None);
    set_active(&conn, root, window);
    assert!(foreground.active_app().is_some());
    assert_eq!(foreground.window_title().as_deref(), Some("Diary"));
    lock.set(true);
    assert_eq!(foreground.active_app(), None);
    assert_eq!(foreground.window_title(), None);
    assert_eq!(foreground.window_title(), None, "nor when asked by itself");
    lock.set(false);
    assert!(foreground.active_app().is_some());
    // Locked between the two questions.
    lock.set(true);
    assert_eq!(foreground.window_title(), None);
    lock.set(false);
    assert_eq!(foreground.window_title().as_deref(), Some("Diary"));
    // A false one, once the service doesn't believe it.
    lock.set(true);
    assert_eq!(foreground.active_app(), None);
    lock.is_not_believed();
    assert!(foreground.active_app().is_some());
    assert_eq!(foreground.window_title().as_deref(), Some("Diary"));
}

#[test]
fn the_window_in_front_names_its_program_and_title() {
    let Some(server) = Xvfb::start("800x600x24") else {
        return;
    };
    let (conn, root) = server.connect();
    let foreground = foreground(&server);
    assert_eq!(foreground.active_app(), None, "no window manager has said");
    assert_eq!(foreground.window_title(), None);

    let title = "Budget – März.ods";
    let window = app_window(
        &conn,
        root,
        b"soffice\0Soffice\0",
        Some(title),
        Some(b"old"),
    );
    // A window that exists but isn't in front says nothing.
    assert_eq!(foreground.active_app(), None);
    set_active(&conn, root, window);

    // The window's process is this test: the X server knows which process
    // holds the connection that made the window.
    let me = std::env::current_exe().unwrap();
    let me = me.file_name().unwrap().to_string_lossy().into_owned();
    let app = foreground.active_app().expect("an app in front");
    assert_eq!(app.id, me);
    assert_eq!(app.name.as_deref(), Some("soffice"));
    assert_eq!(foreground.window_title().as_deref(), Some(title));

    // Only the old property, in Latin-1.
    let old = app_window(&conn, root, b"xterm\0XTerm\0", None, Some(b"caf\xe9 ~"));
    set_active(&conn, root, old);
    assert_eq!(
        foreground.active_app().unwrap().name.as_deref(),
        Some("xterm")
    );
    assert_eq!(foreground.window_title().as_deref(), Some("café ~"));

    // A long title is cut, on a character.
    let long = app_window(&conn, root, b"a\0A\0", Some(&"é".repeat(5000)), None);
    set_active(&conn, root, long);
    assert_eq!(foreground.window_title().unwrap().chars().count(), 1024);

    // The window closes while the root still names it.
    conn.destroy_window(long).unwrap();
    sync(&conn);
    assert_eq!(foreground.active_app(), None);
    assert_eq!(foreground.window_title(), None);
    // "No window" is 0.
    set_active(&conn, root, 0);
    assert_eq!(foreground.active_app(), None);
}

#[test]
fn idle_time_is_the_servers_and_input_ends_it() {
    let Some(server) = Xvfb::start("800x600x24") else {
        return;
    };
    let (conn, root) = server.connect();
    let session = X11Session::new(display(&server), None);
    assert!(!session.is_locked(), "no logind session, never locked");

    // Nobody touches a new Xvfb: its idle time grows with the clock.
    let started = Instant::now();
    while session.idle_secs() < 2 {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "idle never grew"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    // A key press and release, as XTEST fakes them.
    let keycode = conn.setup().min_keycode;
    for kind in [
        x11rb::protocol::xproto::KEY_PRESS_EVENT,
        x11rb::protocol::xproto::KEY_RELEASE_EVENT,
    ] {
        conn.xtest_fake_input(kind, keycode, x11rb::CURRENT_TIME, root, 0, 0, 0)
            .unwrap()
            .check()
            .unwrap();
    }
    sync(&conn);
    assert_eq!(session.idle_secs(), 0, "input ends the idle time");
}

#[test]
fn a_display_switched_off_is_seen_and_reported_once() {
    let Some(server) = Xvfb::start("800x600x24") else {
        return;
    };
    let (conn, _root) = server.connect();
    let has_dpms = conn
        .extension_information(x11rb::protocol::dpms::X11_EXTENSION_NAME)
        .unwrap()
        .is_some()
        && conn.dpms_capable().unwrap().reply().unwrap().capable;
    if !has_dpms {
        // Xvfb has no DPMS. Nothing can be switched off, and such a
        // display is never reported as off; the other half of this test
        // needs a server with DPMS (Xorg).
        let mut session = X11Session::new(display(&server), None);
        assert!(!session.display_asleep());
        assert!(session.poll_changes().is_empty());
        eprintln!("this X server has no DPMS: only 'never off' was checked");
        return;
    }
    let mut session = X11Session::new(display(&server), None);
    assert!(!session.display_asleep());
    assert!(session.poll_changes().is_empty());

    conn.dpms_enable().unwrap().check().unwrap();
    conn.dpms_force_level(DPMSMode::OFF)
        .unwrap()
        .check()
        .unwrap();
    sync(&conn);
    assert!(session.display_asleep());
    assert_eq!(session.poll_changes(), vec![SessionChange::DisplaySleep]);
    assert!(session.poll_changes().is_empty(), "once");

    conn.dpms_force_level(DPMSMode::ON)
        .unwrap()
        .check()
        .unwrap();
    sync(&conn);
    assert!(!session.display_asleep());
    assert_eq!(session.poll_changes(), vec![SessionChange::DisplayWake]);
}
