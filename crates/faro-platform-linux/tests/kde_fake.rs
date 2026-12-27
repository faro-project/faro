//! The KDE backend (`faro_platform_linux::kde`) against a stand-in for
//! KWin, and for the portal it falls back to, on a private session bus.
//! The two helpers are real: this test program, started again
//! ([`kwin_capture_helper`], [`portal_share_helper`]). The real KWin is tried by hand
//! (docs/LINUX.md §19).
#![cfg(target_os = "linux")]

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::dbus::{portal_helper, wait_until, Bus, FakePortal, Monitor, Stranger};
use common::kwin::{Behaviour, FakeKwin, FakeScreen};
use common::pixel;
use faro_platform::{
    Frame, PermissionState, PlatformError, RestoreTokens, ScreenCapture, TamperSignal,
    TamperSignals, DISPLAY_FAIL_AFTER,
};
use faro_platform_linux::kde::allowed::Files;
use faro_platform_linux::kde::helper::Helper;
use faro_platform_linux::kde::proto::{self, Image};
use faro_platform_linux::kde::{agent_capture, KdeCapture, KdeTamper, Options};
use faro_platform_linux::pixels::Scaled;
use faro_platform_linux::portal::{self, FrameReader};
use zeroize::Zeroizing;

const RED: [u8; 3] = [200, 30, 10];
const BLUE: [u8; 3] = [10, 30, 200];
/// The colour of a picture that came through the portal.
const FROM_PORTAL: u8 = 77;

/// Not a test: what the backend under test starts to call KWin. Run any
/// other way it does nothing.
#[test]
#[ignore = "the capture helper's process"]
fn kwin_capture_helper() {
    let _ = faro_platform_linux::kde::helper::run();
}

/// Not a test: what the portal backend starts to talk to the portal.
#[test]
#[ignore = "the screen-share helper's process"]
fn portal_share_helper() {
    let _ = faro_platform_linux::portal::helper::run();
}

/// A reader for the stand-in portal: one plain pixel for each stream.
struct PlainReader(usize);

impl FrameReader for PlainReader {
    fn frames(&self, _wanted: &[bool]) -> Vec<Result<Scaled, String>> {
        (0..self.0)
            .map(|_| {
                Ok(Scaled {
                    width: 1,
                    height: 1,
                    rgba: Zeroizing::new(vec![FROM_PORTAL, 0, 0, 255]),
                })
            })
            .collect()
    }

    fn stalled(&self) -> Vec<bool> {
        vec![false]
    }

    fn ended(&self) -> Option<String> {
        None
    }
}

/// The backend, believing this test program to be KWin (the stand-in
/// runs in it).
fn backend(bus: &Bus, change: impl FnOnce(&mut Options)) -> (KdeCapture, KdeTamper) {
    let me = std::env::current_exe().expect("this program");
    let address: Arc<str> = bus.address.as_str().into();
    let mut options = Options {
        bus_address: Some(bus.address.clone()),
        kwin_programs: vec![me.clone()],
        helper: Helper {
            program: me,
            args: ["--ignored", "--exact", "kwin_capture_helper"]
                .map(str::to_owned)
                .to_vec(),
            bus_address: Some(bus.address.clone()),
        },
        ask_again_after: Duration::from_millis(50),
        portal: Box::new(move || portal::Options {
            bus_address: Some(address.to_string()),
            helper: portal_helper(),
            reader: Box::new(|_, nodes| {
                Ok(Box::new(PlainReader(nodes.len())) as Box<dyn FrameReader>)
            }),
            ..portal::Options::default()
        }),
        ..Options::default()
    };
    change(&mut options);
    let tokens = RestoreTokens::new();
    tokens.service_said(None);
    agent_capture(tokens, options)
}

fn two_screens() -> Vec<FakeScreen> {
    vec![
        FakeScreen::new("eDP-1", (0, 0), (1600, 900), RED),
        FakeScreen::new("HDMI-A-1", (1600, 0), (1280, 1024), BLUE),
    ]
}

const LEFT: Monitor = Monitor {
    node: 40,
    position: (0, 0),
    size: (1600, 900),
};
const RIGHT: Monitor = Monitor {
    node: 41,
    position: (1600, 0),
    size: (1280, 1024),
};

fn portal(bus: &Bus) -> FakePortal {
    FakePortal::start(bus, &[LEFT])
}

const FAILING: TamperSignal = TamperSignal::CaptureFailing {
    consecutive_failures: DISPLAY_FAIL_AFTER,
    one_display: true,
};
const MONITOR_BACK: TamperSignal = TamperSignal::CaptureFailing {
    consecutive_failures: 0,
    one_display: true,
};

fn permission() -> TamperSignal {
    TamperSignal::PermissionRevoked {
        permission: "kwin_screenshot".into(),
        never_granted: false,
    }
}

fn frames(c: &mut KdeCapture) -> Vec<Frame> {
    c.capture_all_displays().expect("a capture")
}

fn came_from_portal(frames: &[Frame]) -> bool {
    frames.len() == 1 && frames[0].pixels() == [FROM_PORTAL, 0, 0, 255]
}

#[test]
fn every_screen_gives_a_frame() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, two_screens());
    let (mut c, mut tamper) = backend(&bus, |_| ());
    let got = frames(&mut c);
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].width(), got[0].height()), (768, 432));
    assert_eq!((got[1].width(), got[1].height()), (768, 614));
    assert_eq!(pixel(&got[0], 100, 200), [200, 30, 10, 255]);
    assert_eq!(pixel(&got[0], 700, 200), [0, 0, 0, 255]);
    assert_eq!(pixel(&got[1], 100, 200), [10, 30, 200, 255]);
    // The ids are the ones the portal would give, and stay.
    let ids: Vec<u32> = got.iter().map(Frame::display_id).collect();
    assert_eq!(
        ids,
        [(0, 0), (1600, 0)].map(portal::proto::position_id).to_vec()
    );
    let again: Vec<u32> = frames(&mut c).iter().map(Frame::display_id).collect();
    assert_eq!(again, ids);
    // The call KWin checks came from another process each time.
    let callers = kwin.with(|s| s.callers.clone());
    assert_eq!(callers.len(), 4);
    assert!(!callers.contains(&std::process::id()));
    assert!(tamper.poll().is_empty());
    assert!(!c.uses_portal());
    assert_eq!(c.permission_state(), PermissionState::NotRequired);
}

#[test]
fn a_screen_that_fails_is_reported_and_never_black() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, two_screens());
    kwin.behave(1, Behaviour::Cancel);
    let (mut c, mut tamper) = backend(&bus, |_| ());
    for _ in 0..DISPLAY_FAIL_AFTER {
        assert!(tamper.poll().is_empty());
        let got = frames(&mut c);
        assert_eq!(got.len(), 1);
        assert_eq!(pixel(&got[0], 100, 200), [200, 30, 10, 255]);
    }
    assert_eq!(tamper.poll(), [FAILING]);
    // KWin lets the agent see the screen, whatever was said before it came.
    assert_eq!(tamper.poll_restored(), [permission()]);
    assert_eq!(tamper.poll_restored(), []);
    // It works again, and then a third screen is plugged in.
    kwin.behave(1, Behaviour::Paint);
    assert_eq!(frames(&mut c).len(), 2);
    assert_eq!(tamper.poll_restored(), [MONITOR_BACK]);
    kwin.with(|s| {
        s.screens
            .push(FakeScreen::new("DP-2", (2880, 0), (800, 600), RED))
    });
    assert_eq!(frames(&mut c).len(), 3);
    assert!(tamper.poll().is_empty());
    assert_eq!(tamper.poll_restored(), []);
}

#[test]
fn a_picture_that_is_not_what_kwin_said_is_a_failed_capture() {
    let Some(bus) = Bus::start() else { return };
    let _portal = portal(&bus);
    let kwin = FakeKwin::start(
        &bus,
        vec![FakeScreen::new("eDP-1", (0, 0), (640, 480), RED)],
    );
    let (mut c, _tamper) = backend(&bus, |_| ());
    let image = |width, height, stride, format| {
        Behaviour::Claim(Image {
            width,
            height,
            stride,
            format,
        })
    };
    for (behaviour, why) in [
        (Behaviour::Short, "ended early"),
        (Behaviour::Long, "not the size"),
        (image(1280, 480, 5120, 5), "ended early"),
        (image(320, 480, 1280, 5), "not the size"),
        (image(640, 480, 640, 5), "shorter than"),
        (image(640, 480, 2560, 3), "format"),
        (image(0, 480, 2560, 5), "no usable size"),
        // Would be 8 GiB: refused before any memory is taken.
        (image(16_384, 16_384, 524_288, 5), "too large"),
    ] {
        kwin.behave(0, behaviour);
        match c.capture_all_displays() {
            Err(PlatformError::Os(e)) => assert!(e.contains(why), "{behaviour:?}: {e}"),
            other => panic!("{behaviour:?}: {other:?}"),
        }
    }
    // Failures like these never bring up the portal's dialog.
    assert!(!c.uses_portal());
    kwin.behave(0, Behaviour::Paint);
    assert_eq!(frames(&mut c).len(), 1);
}

#[test]
fn a_kwin_that_says_nothing_does_not_hang_a_capture() {
    let Some(bus) = Bus::start() else { return };
    let portal = portal(&bus);
    let kwin = FakeKwin::start(&bus, two_screens());
    let (mut c, mut tamper) = backend(&bus, |o| {
        o.picture_limit = Duration::from_millis(1500);
        o.capture_limit = Duration::from_millis(2500);
    });
    for silence in [Behaviour::Silent, Behaviour::Stall] {
        kwin.behave(0, silence);
        kwin.behave(1, silence);
        let started = Instant::now();
        let e = c.capture_all_displays().unwrap_err();
        assert!(matches!(e, PlatformError::Os(_)), "{silence:?}: {e}");
        assert!(e.to_string().contains("in time"), "{silence:?}: {e}");
        // One picture's limit: both are asked for at once.
        let took = started.elapsed();
        assert!(took < Duration::from_millis(2400), "{silence:?}: {took:?}");
    }
    // One silent screen doesn't cost the other its picture.
    kwin.behave(1, Behaviour::Paint);
    let got = frames(&mut c);
    assert_eq!(got.len(), 1);
    assert_eq!(pixel(&got[0], 100, 200), [10, 30, 200, 255]);
    assert!(!c.uses_portal());
    assert_eq!(portal.with(|s| s.dialogs), 0);
    assert!(tamper.poll().is_empty());
}

/// Captures asked for behind the lock leave KWin with requests that wait,
/// and a second monitor on which nothing moves is not drawn after the unlock.
#[test]
fn a_still_screen_is_captured_after_a_lock() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, two_screens());
    let (mut c, mut tamper) = backend(&bus, |o| {
        o.picture_limit = Duration::from_secs(3);
        o.capture_limit = Duration::from_secs(7);
    });
    // Drawn as usual: nothing more is asked for.
    assert_eq!(frames(&mut c).len(), 2);
    assert!(kwin.with(|s| s.areas.is_empty()));
    // Locked.
    kwin.behave(0, Behaviour::Silent);
    kwin.behave(1, Behaviour::Silent);
    assert!(c.capture_all_displays().is_err());
    assert_eq!(kwin.with(|s| s.areas.len()), 2);
    // Unlocked, and the first screen has a clock on it.
    kwin.behave(0, Behaviour::Paint);
    for _ in 0..DISPLAY_FAIL_AFTER {
        kwin.behave(1, Behaviour::Undrawn);
        let got = frames(&mut c);
        assert_eq!(got.len(), 2);
        assert_eq!(pixel(&got[1], 100, 200), [10, 30, 200, 255]);
    }
    assert!(tamper.poll().is_empty());
}

#[test]
fn a_refusal_brings_in_the_portal_and_kwin_takes_over_again() {
    let Some(bus) = Bus::start() else { return };
    let portal = portal(&bus);
    let kwin = FakeKwin::start(&bus, two_screens());
    kwin.with(|s| s.allowed = false);
    let (mut c, _tamper) = backend(&bus, |o| {
        o.kwin_again_every = Duration::from_millis(700);
    });
    // The first capture KWin refuses, asked twice, only fails: no dialog.
    match c.capture_all_displays() {
        Err(PlatformError::Unavailable(e)) => assert!(e.contains("refuses"), "{e}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(kwin.with(|s| s.callers.len()), 2 * 2, "each screen, twice");
    assert!(!c.uses_portal());
    assert_eq!(portal.with(|s| s.shares), 0);
    // The second goes through the portal.
    wait_until("the portal captures", || {
        c.capture_all_displays().is_ok_and(|f| came_from_portal(&f))
    });
    assert!(c.uses_portal());
    assert_eq!(c.permission_state(), PermissionState::Granted);
    // KWin is asked now and then, and while it refuses nothing changes.
    std::thread::sleep(Duration::from_millis(800));
    assert!(came_from_portal(&frames(&mut c)));
    assert_eq!(portal.with(|s| s.shares), 1);
    // The desktop file is there now: KWin's pictures, and no share.
    kwin.with(|s| s.allowed = true);
    assert!(came_from_portal(&frames(&mut c)), "not yet time");
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(frames(&mut c).len(), 2);
    assert!(!c.uses_portal());
    assert_eq!(c.permission_state(), PermissionState::NotRequired);
    // At once: the share's helper is gone, not only told to go.
    assert_eq!(portal.with(|s| s.closed), 1, "the share is closed");
    let helper = portal.with(|s| s.callers[0]);
    assert!(!std::path::Path::new(&format!("/proc/{helper}")).exists());
}

#[test]
fn a_refusal_that_passes_is_asked_again_at_once() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, two_screens());
    kwin.with(|s| s.allowed = false);
    let (mut c, _tamper) = backend(&bus, |o| o.ask_again_after = Duration::from_secs(2));
    std::thread::scope(|s| {
        s.spawn(|| {
            // Both screens are asked for at once.
            wait_until("the first refusals", || kwin.with(|s| s.callers.len()) >= 2);
            kwin.with(|s| s.allowed = true);
        });
        assert_eq!(frames(&mut c).len(), 2);
    });
}

#[test]
fn without_kwins_interface_the_portal_captures() {
    let Some(bus) = Bus::start() else { return };
    let _portal = portal(&bus);
    let _kwin = FakeKwin::without_screenshots(&bus, two_screens());
    let (mut c, _tamper) = backend(&bus, |_| ());
    assert!(c.capture_all_displays().is_err());
    wait_until("the portal captures", || {
        c.capture_all_displays().is_ok_and(|f| came_from_portal(&f))
    });
}

#[test]
fn a_list_of_screens_that_cannot_be_read_is_not_guessed() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, two_screens());
    kwin.with(|s| s.support = Some("KWin Support Information:\n\nOutputs\n=======\n".into()));
    let (mut c, _tamper) = backend(&bus, |_| ());
    match c.capture_all_displays() {
        Err(PlatformError::Unavailable(e)) => assert!(e.contains("list of screens"), "{e}"),
        other => panic!("{other:?}"),
    }
    assert!(kwin.with(|s| s.callers.is_empty()));
}

#[test]
fn a_kwin_that_restarts_is_found_again() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, two_screens());
    let (mut c, _tamper) = backend(&bus, |_| ());
    assert_eq!(frames(&mut c).len(), 2);
    kwin.leave();
    let e = c.capture_all_displays().unwrap_err();
    assert!(e.to_string().contains("isn't on the session bus"), "{e}");
    kwin.come_back();
    assert_eq!(frames(&mut c).len(), 2);
    assert!(!c.uses_portal());
}

#[test]
fn a_program_that_is_not_kwin_is_not_asked() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, two_screens());
    // The stand-in runs in this program, which is not the system's KWin.
    let (mut c, _tamper) = backend(&bus, |o| {
        o.kwin_programs = Options::default().kwin_programs;
    });
    let e = c.capture_all_displays().unwrap_err();
    assert!(e.to_string().contains("not KWin"), "{e}");
    assert!(kwin.with(|s| s.callers.is_empty()));
    // Nor is one that only takes the name.
    kwin.leave();
    let stranger = Stranger::connect(&bus);
    stranger.own_name(proto::BUS_NAME);
    assert!(c.capture_all_displays().is_err());
    drop(stranger);
}

#[test]
fn a_helper_that_does_nothing_is_a_failed_capture() {
    let Some(bus) = Bus::start() else { return };
    let _kwin = FakeKwin::start(&bus, two_screens());
    for program in ["/bin/true", "/nonexistent/faro-agent"] {
        let (mut c, _tamper) = backend(&bus, |o| {
            o.helper.program = program.into();
            o.helper.args.clear();
        });
        let e = c.capture_all_displays().unwrap_err();
        assert!(
            matches!(e, PlatformError::Os(_)) && e.to_string().contains("helper"),
            "{program}: {e}"
        );
        assert!(!c.uses_portal());
    }
}

/// Every monitor unplugged, or switched off and gone from its connector: no
/// fault of KWin's, so nobody is asked to share a screen.
#[test]
fn no_screen_at_all_never_brings_in_the_portal() {
    let Some(bus) = Bus::start() else { return };
    let portal = portal(&bus);
    let kwin = FakeKwin::start(&bus, vec![]);
    let (mut c, mut tamper) = backend(&bus, |_| ());
    for _ in 0..4 {
        match c.capture_all_displays() {
            Err(PlatformError::Os(e)) => assert!(e.contains("no screen is in use"), "{e}"),
            other => panic!("{other:?}"),
        }
    }
    assert!(!c.uses_portal());
    assert_eq!(portal.with(|s| s.shares), 0);
    kwin.with(|s| s.screens = two_screens());
    assert_eq!(frames(&mut c).len(), 2);
    assert!(tamper.poll().is_empty());
}

#[test]
fn a_headset_that_is_listed_is_neither_captured_nor_failing() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, two_screens());
    kwin.behave(1, Behaviour::Headset);
    let (mut c, mut tamper) = backend(&bus, |_| ());
    for _ in 0..DISPLAY_FAIL_AFTER + 1 {
        let got = frames(&mut c);
        assert_eq!(got.len(), 1);
        assert_eq!(pixel(&got[0], 100, 200), [200, 30, 10, 255]);
    }
    // Asked twice each time: it might just have gone.
    assert_eq!(kwin.with(|s| s.callers.len()), 3 * 4);
    assert!(tamper.poll().is_empty());
    assert!(!c.uses_portal());
}

/// Plasma 6 captures only one of the screens that show the same.
#[test]
fn a_mirrored_screen_is_captured_by_the_name_that_works() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(
        &bus,
        vec![
            FakeScreen::new("HDMI-A-1", (0, 0), (1600, 900), BLUE),
            FakeScreen::new("eDP-1", (0, 0), (1600, 900), RED),
        ],
    );
    kwin.behave(0, Behaviour::Headset);
    let (mut c, mut tamper) = backend(&bus, |_| ());
    let got = frames(&mut c);
    assert_eq!(got.len(), 1);
    assert_eq!(pixel(&got[0], 100, 200), [200, 30, 10, 255]);
    assert!(tamper.poll().is_empty());
}

/// The service waits fifteen seconds for all of a capture, so what is slow in
/// it can't be added up.
#[test]
fn one_limit_holds_for_the_whole_capture() {
    let Some(bus) = Bus::start() else { return };
    let mut screens = two_screens();
    for i in 0..3 {
        let place = (2880 + 640 * i, 0);
        screens.push(FakeScreen::new(&format!("DP-{i}"), place, (640, 480), RED));
    }
    let kwin = FakeKwin::start(&bus, screens);
    let (mut c, mut tamper) = backend(&bus, |o| {
        o.picture_limit = Duration::from_millis(1500);
        o.capture_limit = Duration::from_millis(2500);
    });
    // Four of five say nothing. The last is asked as soon as the first.
    for i in 0..4 {
        kwin.behave(i, Behaviour::Silent);
    }
    for _ in 0..DISPLAY_FAIL_AFTER {
        let started = Instant::now();
        assert_eq!(frames(&mut c).len(), 1);
        assert!(started.elapsed() < Duration::from_millis(2500));
    }
    assert_eq!(tamper.poll().len(), 4);
    // With no time left, no screen has been asked, and none has failed.
    for i in 0..4 {
        kwin.behave(i, Behaviour::Paint);
    }
    let (mut c, mut tamper) = backend(&bus, |o| o.capture_limit = Duration::ZERO);
    for _ in 0..DISPLAY_FAIL_AFTER {
        assert!(c.capture_all_displays().is_err());
    }
    assert!(tamper.poll().is_empty());
    assert!(!c.uses_portal());
}

/// A KWin that says nothing while the share works takes no capture away.
#[test]
fn the_share_is_read_before_kwin_is_tried() {
    let Some(bus) = Bus::start() else { return };
    let _portal = portal(&bus);
    let kwin = FakeKwin::start(&bus, two_screens());
    kwin.with(|s| s.allowed = false);
    let (mut c, _tamper) = backend(&bus, |o| {
        o.kwin_again_every = Duration::ZERO;
        o.try_limit = Duration::from_millis(500);
    });
    assert!(c.capture_all_displays().is_err());
    wait_until("the portal captures", || {
        c.capture_all_displays().is_ok_and(|f| came_from_portal(&f))
    });
    kwin.with(|s| s.allowed = true);
    kwin.behave(0, Behaviour::Silent);
    kwin.behave(1, Behaviour::Silent);
    let started = Instant::now();
    assert!(came_from_portal(&frames(&mut c)));
    assert!(started.elapsed() < Duration::from_millis(1500));
}

/// What the portal gives when KWin refuses, compared with KWin's own list.
#[test]
fn a_monitor_left_out_of_the_share_is_reported() {
    let Some(bus) = Bus::start() else { return };
    let portal = portal(&bus);
    // As KDE's portal is before Plasma 6.
    portal.with(|s| s.no_positions = true);
    let kwin = FakeKwin::start(&bus, two_screens());
    kwin.with(|s| s.allowed = false);
    let address: Arc<str> = bus.address.as_str().into();
    let me = std::env::current_exe().expect("this program");
    let (mut c, mut tamper) = backend(&bus, |o| {
        o.portal = Box::new(move || portal::Options {
            bus_address: Some(address.to_string()),
            helper: portal_helper(),
            reader: Box::new(|_, nodes| {
                Ok(Box::new(PlainReader(nodes.len())) as Box<dyn FrameReader>)
            }),
            outputs: portal::Outputs::Kwin(vec![me.clone()]),
            outputs_check_every: Duration::from_millis(100),
            new_monitor_after: Duration::from_secs(600),
            ..portal::Options::default()
        });
    });
    assert!(c.capture_all_displays().is_err());
    wait_until("the portal captures", || {
        c.capture_all_displays().is_ok_and(|f| came_from_portal(&f))
    });
    for _ in 0..DISPLAY_FAIL_AFTER {
        assert!(came_from_portal(&frames(&mut c)));
    }
    let reported = tamper.poll();
    assert!(
        matches!(
            reported[..],
            [TamperSignal::CaptureFailing {
                one_display: true,
                ..
            }]
        ),
        "{reported:?}"
    );
    assert!(!tamper.poll_restored().contains(&MONITOR_BACK));
    // It is unplugged: nothing is left out any more.
    kwin.with(|s| s.screens.pop());
    wait_until("the monitor's report is over", || {
        assert!(came_from_portal(&frames(&mut c)));
        tamper.poll_restored().contains(&MONITOR_BACK)
    });
    // KWin's list can't be had: nothing is said of it.
    kwin.with(|s| s.support = Some("KWin Support Information:\n".into()));
    for _ in 0..DISPLAY_FAIL_AFTER + 1 {
        std::thread::sleep(Duration::from_millis(150));
        assert!(came_from_portal(&frames(&mut c)));
    }
    assert_eq!(tamper.poll(), []);
}

/// A share that shows less is over for allies when KWin takes over again.
#[test]
fn a_report_of_the_shares_ends_when_kwin_captures_all() {
    let Some(bus) = Bus::start() else { return };
    let _portal = FakePortal::start(&bus, &[LEFT, RIGHT]);
    let kwin = FakeKwin::start(&bus, two_screens());
    let (mut c, mut tamper) = backend(&bus, |o| {
        o.kwin_again_every = Duration::from_millis(300);
    });
    assert_eq!(frames(&mut c).len(), 2);
    assert_eq!(tamper.poll_restored(), [MONITOR_BACK, permission()]);
    kwin.with(|s| s.allowed = false);
    assert!(c.capture_all_displays().is_err());
    wait_until("the portal captures", || c.capture_all_displays().is_ok());
    kwin.with(|s| s.allowed = true);
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(frames(&mut c).len(), 2);
    assert!(!c.uses_portal());
    tamper.poll_restored();
    assert_eq!(frames(&mut c).len(), 2);
    assert_eq!(tamper.poll_restored(), [MONITOR_BACK]);
}

/// A package's desktop file in `dir`, and a folder of the member's.
fn desktop_files(dir: &Path) -> Files {
    let at = |name: &str| dir.join(name);
    std::fs::create_dir_all(at("own")).unwrap();
    std::fs::write(at("agent"), "").unwrap();
    let text = format!(
        "[Desktop Entry]\nExec={}\n{}={}\n",
        at("agent").display(),
        proto::RESTRICTED_KEY,
        proto::SHOT_INTERFACE
    );
    std::fs::write(at("faro.desktop"), &text).unwrap();
    Files {
        desktop_file: at("faro.desktop"),
        program: at("agent"),
        members: vec![at("own")],
        system: vec![],
        home: dir.into(),
        limit: Duration::from_secs(60),
    }
}

/// The member's own desktop file stands in the way of Faro's.
#[test]
fn a_permission_the_member_took_away_is_reported() {
    let Some(bus) = Bus::start() else { return };
    let _portal = portal(&bus);
    let kwin = FakeKwin::start(&bus, two_screens());
    kwin.with(|s| s.allowed = false);
    let dir = tempfile::tempdir().expect("a directory");
    let at = |name: &str| dir.path().join(name);
    let files = desktop_files(dir.path());
    let (mut c, mut tamper) = backend(&bus, |o| {
        o.files = files;
        o.kwin_again_every = Duration::ZERO;
    });
    // Refused, for no reason of the member's: as just after an install.
    for _ in 0..3 {
        let _ = c.capture_all_displays();
    }
    assert!(c.uses_portal());
    assert_eq!(tamper.poll(), []);
    std::fs::write(at("own/faro.desktop"), "[Desktop Entry]\nHidden=true\n").unwrap();
    let _ = c.capture_all_displays();
    assert_eq!(tamper.poll(), [permission()]);
    // Once, and not over when the file goes: KWin has to give a picture.
    let _ = c.capture_all_displays();
    std::fs::remove_file(at("own/faro.desktop")).unwrap();
    let _ = c.capture_all_displays();
    assert_eq!(tamper.poll(), []);
    assert!(!tamper.poll_restored().contains(&permission()));
    kwin.with(|s| s.allowed = true);
    assert_eq!(frames(&mut c).len(), 2);
    assert_eq!(tamper.poll_restored(), [permission()]);
    assert_eq!(frames(&mut c).len(), 2);
    assert_eq!(tamper.poll(), []);
}

/// Where the member's folder takes long to read, the captures don't wait,
/// and what is found late is said at the next refusal.
#[test]
fn a_slow_search_of_the_members_files_still_counts() {
    let Some(bus) = Bus::start() else { return };
    let _portal = portal(&bus);
    let kwin = FakeKwin::start(&bus, two_screens());
    kwin.with(|s| s.allowed = false);
    let dir = tempfile::tempdir().expect("a directory");
    let files = desktop_files(dir.path());
    std::fs::write(dir.path().join("own/faro.desktop"), "").unwrap();
    let (mut c, mut tamper) = backend(&bus, |o| {
        o.files = files;
        o.search_limit = Duration::ZERO;
        o.kwin_again_every = Duration::ZERO;
    });
    wait_until("the permission is reported", || {
        let _ = c.capture_all_displays();
        tamper.poll().contains(&permission())
    });
}

/// What such a search found is about the refusal it was begun for: after KWin
/// gave pictures again, a later refusal has reasons of its own.
#[test]
fn a_late_answer_about_an_earlier_refusal_is_dropped() {
    let Some(bus) = Bus::start() else { return };
    let _portal = portal(&bus);
    let kwin = FakeKwin::start(&bus, two_screens());
    kwin.with(|s| s.allowed = false);
    let dir = tempfile::tempdir().expect("a directory");
    let files = desktop_files(dir.path());
    let own = dir.path().join("own/faro.desktop");
    std::fs::write(&own, "").unwrap();
    let (mut c, mut tamper) = backend(&bus, |o| {
        o.files = files;
        o.search_limit = Duration::ZERO;
        o.kwin_again_every = Duration::from_millis(300);
    });
    // One refusal begins the search, and none asks for its answer.
    wait_until("the portal takes over", || {
        let _ = c.capture_all_displays();
        c.uses_portal()
    });
    kwin.with(|s| s.allowed = true);
    wait_until("KWin gives pictures again", || {
        let _ = c.capture_all_displays();
        !c.uses_portal()
    });
    std::fs::remove_file(&own).unwrap();
    tamper.poll();
    kwin.with(|s| s.allowed = false);
    for _ in 0..5 {
        let _ = c.capture_all_displays();
        std::thread::sleep(Duration::from_millis(320));
    }
    assert!(c.uses_portal());
    assert!(!tamper.poll().contains(&permission()));
}
