//! Idle time and dark screens from a stand-in compositor
//! (`faro_platform_linux::wayland`), what the session's state makes of them,
//! and what a KDE capture leaves out. The real KWin is tried in the rig
//! (docs/LINUX.md §19).
#![cfg(target_os = "linux")]

mod common;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use common::dbus::{wait_until, Bus};
use common::kwin::{Behaviour, FakeKwin, FakeScreen};
use common::login1::{FakeLogind, Session};
use common::shell::FakeSaver;
use common::wayland::{FakeCompositor, Offers, Screen};
use faro_platform::{ScreenCapture as _, SessionChange, SessionState as _, TamperSignals as _};
use faro_platform_linux::kde;
use faro_platform_linux::kde::helper::Helper;
use faro_platform_linux::session::{Desktop, IdleSource, LogindSessionState};
use faro_platform_linux::wayland::{Options, Watch};

const TIMEOUT: Duration = Duration::from_millis(250);
const GRACE: Duration = Duration::from_millis(500);

fn me() -> Vec<PathBuf> {
    vec![std::env::current_exe().expect("this program")]
}

/// A session bus with KWin's name on it, held by this test, and a place for
/// the socket.
struct Desk {
    bus: Bus,
    kwin: Option<FakeSaver>,
    dir: tempfile::TempDir,
}

impl Desk {
    fn start() -> Option<Desk> {
        let mut desk = Desk {
            bus: Bus::start()?,
            kwin: None,
            dir: tempfile::tempdir().expect("a temporary directory"),
        };
        desk.kwin = Some(desk.kwin());
        Some(desk)
    }

    fn kwin(&self) -> FakeSaver {
        FakeSaver::start(
            &self.bus,
            &["org.kde.KWin"],
            "org.freedesktop.ScreenSaver",
            "/org/freedesktop/ScreenSaver",
        )
    }

    fn compositor(&self, offers: Offers) -> FakeCompositor {
        FakeCompositor::start(&self.dir.path().join("wayland-0"), offers)
    }

    fn options(&self) -> Options {
        Options {
            socket: Some(self.dir.path().join("wayland-0")),
            bus_address: Some(self.bus.address.clone()),
            kwin_programs: me(),
            idle_timeout: TIMEOUT,
            idle_grace: GRACE,
            retry: Duration::from_millis(50),
            ..Options::new()
        }
    }

    fn watch(&self) -> Watch {
        Watch::start(self.options())
    }
}

fn idle_ms(w: &Watch) -> u64 {
    w.seen().idle.map_or(0, |(ms, _)| ms)
}

/// Nobody touches anything, and it shows, for longer than one question
/// lasts.
fn grows(w: &Watch) {
    wait_until("idle", || idle_ms(w) > 1_000);
}

#[test]
fn idle_time_grows_and_input_ends_it() {
    let Some(desk) = Desk::start() else { return };
    for (offers, source, input_only) in [
        (Offers::default(), IdleSource::IdleNotify, false),
        (
            Offers {
                ext_idle: Some(2),
                ..Offers::default()
            },
            IdleSource::IdleNotify,
            true,
        ),
        (
            Offers {
                ext_idle: None,
                ..Offers::default()
            },
            IdleSource::KwinIdle,
            false,
        ),
    ] {
        let compositor = desk.compositor(offers);
        let w = desk.watch();
        let started = Instant::now();
        wait_until("a source", || w.seen().idle.is_some());
        assert_eq!(w.seen().idle.map(|(_, s)| s), Some(source));
        grows(&w);
        assert!(idle_ms(&w) <= started.elapsed().as_millis() as u64 + 100);
        let (asked, about_input) = compositor.asked();
        assert!(asked > 3, "asked {asked} times");
        assert_eq!(about_input, input_only);
        assert!(compositor.open() <= 2, "old questions are taken back");

        compositor.input();
        wait_until("in use", || idle_ms(&w) == 0);
        // Someone is typing.
        let until = Instant::now() + TIMEOUT * 4;
        while Instant::now() < until {
            compositor.input();
            assert_eq!(idle_ms(&w), 0);
            std::thread::sleep(Duration::from_millis(20));
        }
        grows(&w);
    }
}

/// KWin 5.27 tells a notification that is idle of no input while a window
/// keeps the screen on.
#[test]
fn a_window_that_keeps_the_screen_on_hides_no_input() {
    let Some(desk) = Desk::start() else { return };
    let compositor = desk.compositor(Offers::default());
    let w = desk.watch();
    grows(&w);
    compositor.inhibit(true);
    compositor.input();
    wait_until("not idle", || idle_ms(&w) == 0);
    std::thread::sleep((TIMEOUT + GRACE) * 2);
    assert_eq!(idle_ms(&w), 0);
    compositor.inhibit(false);
    grows(&w);

    // Where the compositor counts input alone, a video changes nothing.
    drop(compositor);
    let compositor = desk.compositor(Offers {
        ext_idle: Some(2),
        ..Offers::default()
    });
    compositor.inhibit(true);
    grows(&w);
    compositor.input();
    wait_until("in use", || idle_ms(&w) == 0);
}

#[test]
fn a_compositor_that_tells_nothing_is_in_use_and_on() {
    let Some(desk) = Desk::start() else { return };
    let mut screen = Screen::new("eDP-1", (0, 0));
    screen.mode = 3;
    let compositor = desk.compositor(Offers {
        ext_idle: None,
        kde_idle: false,
        dpms: false,
        screens: vec![screen],
        ..Offers::default()
    });
    let w = desk.watch();
    std::thread::sleep(TIMEOUT * 4);
    assert_eq!(w.seen(), Default::default());
    assert_eq!(compositor.asked().0, 0);
}

#[test]
fn the_display_is_off_when_every_screen_is() {
    let Some(desk) = Desk::start() else { return };
    let compositor = desk.compositor(Offers {
        screens: vec![
            Screen::new("eDP-1", (0, 0)),
            Screen::new("HDMI-A-1", (1920, 0)),
        ],
        ..Offers::default()
    });
    let w = Watch::start(Options {
        forget_after: Duration::from_secs(12),
        ..desk.options()
    });
    wait_until("a source", || w.seen().idle.is_some());
    compositor.switch(1, 3);
    wait_until("one is dark", || w.dark_screens().len() == 1);
    assert_eq!(w.dark_screens()[0].name.as_deref(), Some("HDMI-A-1"));
    assert_eq!(w.dark_screens()[0].position, Some((1920, 0)));
    assert!(!w.seen().display_off);
    compositor.switch(0, 2);
    wait_until("off", || w.seen().display_off);
    compositor.switch(1, 0);
    wait_until("on", || !w.seen().display_off);
    compositor.switch(1, 3);
    wait_until("off", || w.seen().display_off);

    // KWin hangs: its last word doesn't count for ever.
    compositor.hang(true);
    wait_until("idle is forgotten", || idle_ms(&w) == 0);
    let hung = Instant::now();
    while w.seen().display_off {
        assert!(hung.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(50));
    }
    compositor.hang(false);
    wait_until("its word counts again", || w.seen().display_off);
}

#[test]
fn a_compositor_that_starts_again_is_found_and_its_word_is_new() {
    let Some(desk) = Desk::start() else { return };
    let mut dark = Offers::default();
    dark.screens[0].mode = 3;
    let compositor = desk.compositor(dark);
    let w = desk.watch();
    wait_until("off", || w.seen().display_off);
    grows(&w);
    drop(compositor);
    wait_until("nobody says anything", || w.seen() == Default::default());
    assert!(w.dark_screens().is_empty());
    std::thread::sleep(Duration::from_millis(200));
    let compositor = desk.compositor(Offers::default());
    grows(&w);
    assert!(!w.seen().display_off);
    compositor.switch(0, 3);
    wait_until("off", || w.seen().display_off);
}

/// The socket's name is the member's to set: another compositor behind it,
/// where nobody types, would look idle.
#[test]
fn only_the_desktops_own_kwin_is_listened_to() {
    let Some(mut desk) = Desk::start() else {
        return;
    };
    let compositor = desk.compositor(Offers::default());
    let quiet = |w: &Watch| {
        std::thread::sleep(TIMEOUT * 4);
        assert_eq!(w.seen(), Default::default());
        assert_eq!(compositor.asked().0, 0);
    };
    // KWin's name is held by a program that isn't the system's KWin.
    quiet(&Watch::start(Options {
        kwin_programs: vec!["/usr/bin/kwin_wayland".into()],
        ..desk.options()
    }));

    // The system's KWin (this program, a second time) has the name, and
    // another process is at the socket.
    desk.kwin = None;
    let mut kwin = std::process::Command::new(&me()[0]);
    common::die_with_the_test(&mut kwin);
    let mut kwin = kwin
        .args(["--ignored", "--exact", "holds_kwins_name"])
        .env(BUS, &desk.bus.address)
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("this program");
    std::thread::sleep(Duration::from_millis(500));
    quiet(&desk.watch());

    // The process at the socket started KWin, as its wrapper does.
    let w = Watch::start(Options {
        wrappers: me(),
        ..desk.options()
    });
    grows(&w);
    let _ = kwin.kill();
    let _ = kwin.wait();
}

/// Where [`holds_kwins_name`] takes it.
const BUS: &str = "FARO_TEST_BUS";

#[test]
#[ignore = "started by a test"]
fn holds_kwins_name() {
    let Ok(address) = std::env::var(BUS) else {
        return;
    };
    let _kwin = zbus::blocking::connection::Builder::address(address.as_str())
        .and_then(|b| b.name("org.kde.KWin"))
        .and_then(|b| b.build())
        .expect("the name");
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
fn a_locked_plasma_session_is_idle_and_dark() {
    let Some(desk) = Desk::start() else { return };
    let Some(system) = Bus::start() else { return };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let logind = rt.block_on(async {
        let l = FakeLogind::start(&system.address).await;
        // Whatever the member makes logind say of idleness.
        let s = Session::new("c1", 1000, "member", "wayland")
            .with("IdleHint", true)
            .with("IdleSinceHintMonotonic", 1_000_000u64);
        l.already(s);
        l
    });
    let compositor = desk.compositor(Offers::default());
    let mut s = LogindSessionState::start(
        "c1",
        faro_platform_linux::session::Options {
            system_address: Some(system.address.clone()),
            session_address: Some(desk.bus.address.clone()),
            poll: Duration::from_millis(20),
            compositor: Some(desk.watch()),
            ..faro_platform_linux::session::Options::new(Desktop::Kwin(me()))
        },
    )
    .expect("a session id");
    wait_until("both are read", || {
        let r = s.observed().read;
        r.logind.is_some() && r.desktop.is_some()
    });
    assert_eq!(s.idle_secs(), 0, "the hint is not an idle time");
    desk.kwin.as_ref().expect("KWin").set(Some(true));
    rt.block_on(logind.change("c1", &[("LockedHint", true.into())]));
    wait_until("locked", || s.is_locked());
    wait_until("idle", || s.idle_secs() >= 2);
    assert_eq!(s.observed().judged.idle_source, IdleSource::IdleNotify);
    compositor.switch(0, 3);
    wait_until("dark", || s.display_asleep());
    assert_eq!(
        s.poll_changes(),
        vec![SessionChange::Locked, SessionChange::DisplaySleep]
    );
    compositor.switch(0, 0);
    compositor.input();
    wait_until("in use", || s.idle_secs() == 0 && !s.display_asleep());
    assert_eq!(s.poll_changes(), vec![SessionChange::DisplayWake]);
}

#[test]
#[ignore = "started by the KDE tests"]
fn kwin_capture_helper() {
    let _ = kde::helper::run();
}

const RED: [u8; 3] = [200, 0, 0];
const BLUE: [u8; 3] = [0, 0, 200];

#[test]
fn a_dark_screen_is_left_out_of_a_capture_and_is_no_failure() {
    let Some(mut desk) = Desk::start() else {
        return;
    };
    desk.kwin = None;
    let kwin = FakeKwin::start(
        &desk.bus,
        vec![
            FakeScreen::new("eDP-1", (0, 0), (640, 480), RED),
            FakeScreen::new("HDMI-A-1", (640, 0), (320, 240), BLUE),
        ],
    );
    let compositor = desk.compositor(Offers {
        screens: vec![
            Screen::new("eDP-1", (0, 0)),
            Screen::new("HDMI-A-1", (640, 0)),
        ],
        ..Offers::default()
    });
    let watch = desk.watch();
    let (mut c, mut tamper) = kde::agent_capture(
        faro_platform::RestoreTokens::new(),
        kde::Options {
            bus_address: Some(desk.bus.address.clone()),
            kwin_programs: me(),
            helper: Helper {
                program: me().remove(0),
                args: ["--ignored", "--exact", "kwin_capture_helper"]
                    .map(str::to_owned)
                    .to_vec(),
                bus_address: Some(desk.bus.address.clone()),
            },
            picture_limit: Duration::from_millis(1500),
            watch: Some(watch.clone()),
            ..kde::Options::default()
        },
    );
    let mut frames = || c.capture_all_displays().map(|f| f.len());
    assert_eq!(frames().unwrap(), 2);
    // KWin draws nothing on a screen that is off.
    compositor.switch(1, 3);
    kwin.behave(1, Behaviour::Silent);
    wait_until("dark", || watch.dark_screens().len() == 1);
    for _ in 0..faro_platform::DISPLAY_FAIL_AFTER + 1 {
        assert_eq!(frames().unwrap(), 1);
    }
    assert!(tamper.poll().is_empty());
    // It goes dark while a picture of it is asked for.
    compositor.switch(1, 0);
    wait_until("on", || watch.dark_screens().is_empty());
    std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(700));
            compositor.switch(1, 3);
        });
        assert_eq!(frames().unwrap(), 1);
    });
    assert!(tamper.poll().is_empty());
    // Both.
    compositor.switch(0, 3);
    wait_until("dark", || watch.seen().display_off);
    let calls = kwin.with(|s| s.callers.len());
    let e = frames().unwrap_err().to_string();
    assert!(e.contains("every screen is off"), "{e}");
    assert_eq!(kwin.with(|s| s.callers.len()), calls, "none is asked for");
    // On again, and one doesn't answer: that is a failure.
    compositor.switch(0, 0);
    compositor.switch(1, 0);
    wait_until("on", || watch.dark_screens().is_empty());
    for _ in 0..faro_platform::DISPLAY_FAIL_AFTER {
        assert_eq!(frames().unwrap(), 1);
    }
    assert_eq!(tamper.poll().len(), 1);
}
