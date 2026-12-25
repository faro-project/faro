//! The X11 backend against a real X server (LINUX.md §17 "X11 for real, on
//! Xvfb"): each test starts a private Xvfb, draws on it with a connection
//! of its own, and reads it back through the backend.
//!
//! What Xvfb can't show stays untested here: a compositing window manager,
//! real monitors at different scales, NVIDIA's driver (spike L14), and a
//! locker that sets logind's hint.
#![cfg(target_os = "linux")]

mod common;

use std::time::{Duration, Instant};

use common::{app_window, atom, fill, pixel, rgb24, set_active, sync, Xvfb};
use faro_platform::{
    ForegroundInfo, PermissionState, PlatformError, ScreenCapture, SessionChange, SessionState,
};
use faro_platform_linux::x11::{Display, X11Capture, X11Foreground, X11Session};
use x11rb::connection::{Connection, RequestConnection};
use x11rb::protocol::dpms::{ConnectionExt as _, DPMSMode};
use x11rb::protocol::randr::{ConnectionExt as _, MonitorInfo};
use x11rb::protocol::xproto::ConnectionExt as _;
use x11rb::protocol::xtest::ConnectionExt as _;

const RED: [u8; 4] = [200, 30, 40, 255];
const BLUE: [u8; 4] = [10, 60, 220, 255];

/// A 1600×900 screen, its left 1000 columns red and the rest blue.
fn two_colours() -> Option<(Xvfb, x11rb::rust_connection::RustConnection, u32)> {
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

#[test]
fn each_monitor_is_a_frame_of_its_own() {
    let Some((server, conn, root)) = two_colours() else {
        return;
    };
    // Two monitors side by side, as RandR 1.5 lets a client define them:
    // the red part and the blue part. The first takes over Xvfb's one
    // output, so the automatic monitor for the whole screen goes away.
    let output = conn
        .randr_get_screen_resources_current(root)
        .unwrap()
        .reply()
        .unwrap()
        .outputs[0];
    let (left, right) = (atom(&conn, "FARO-LEFT"), atom(&conn, "FARO-RIGHT"));
    let monitor = |name, x, width, outputs| MonitorInfo {
        name,
        primary: false,
        automatic: false,
        x,
        y: 0,
        width,
        height: 900,
        width_in_millimeters: 300,
        height_in_millimeters: 200,
        outputs,
    };
    conn.randr_set_monitor(root, monitor(left, 0, 1000, vec![output]))
        .unwrap()
        .check()
        .unwrap();
    conn.randr_set_monitor(root, monitor(right, 1000, 600, vec![]))
        .unwrap()
        .check()
        .unwrap();

    let mut capture = X11Capture::new(display(&server));
    let mut frames = capture.capture_all_displays().expect("capture");
    assert_eq!(frames.len(), 2);
    frames.sort_by_key(|f| f.display_id() != left);
    let (l, r) = (&frames[0], &frames[1]);
    assert_eq!((l.display_id(), r.display_id()), (left, right));
    // 1000×900 and 600×900, each to at most 768 on its longest side.
    assert_eq!((l.width(), l.height()), (768, 691));
    assert_eq!((r.width(), r.height()), (512, 768));
    assert_eq!(pixel(l, 0, 0), RED);
    assert_eq!(pixel(l, 767, 690), RED);
    assert_eq!(pixel(r, 0, 0), BLUE);
    assert_eq!(pixel(r, 511, 767), BLUE);

    // A monitor mirroring part of another is not a second picture.
    let mirror = atom(&conn, "FARO-MIRROR");
    conn.randr_set_monitor(root, monitor(mirror, 0, 500, vec![]))
        .unwrap()
        .check()
        .unwrap();
    let frames = capture.capture_all_displays().expect("capture");
    assert_eq!(frames.len(), 2);
    assert!(frames.iter().all(|f| f.display_id() != mirror));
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

#[test]
fn the_window_in_front_names_its_program_and_title() {
    let Some(server) = Xvfb::start("800x600x24") else {
        return;
    };
    let (conn, root) = server.connect();
    let foreground = X11Foreground::new(display(&server));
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
    assert_eq!(app.name.as_deref(), Some("Soffice"));
    assert_eq!(foreground.window_title().as_deref(), Some(title));

    // Only the old property, in Latin-1.
    let old = app_window(&conn, root, b"xterm\0XTerm\0", None, Some(b"caf\xe9 ~"));
    set_active(&conn, root, old);
    assert_eq!(foreground.window_title().as_deref(), Some("café ~"));
    assert_eq!(
        foreground.active_app().unwrap().name.as_deref(),
        Some("XTerm")
    );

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
