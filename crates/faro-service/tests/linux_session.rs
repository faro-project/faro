//! The packaged way of running Faro on Linux, for real: the service as
//! root finds a session, starts the agent in it, and the agent sees the
//! desktop. Run by `tests/linux_session.sh`, in a throwaway copy of the
//! computer (docs/DEVELOPMENT.md, "The service in a session"); ignored
//! otherwise.
//!
//! **Real:** `faro-service` and `faro-agent` as a member gets them (not
//! `dev` builds), installed at `/usr/lib/faro`, owned by root; the
//! instance ([`e2e_support::World`], over TCP); the desktop, run by an
//! ordinary account: an X server with a window manager, KWin, or GNOME
//! Shell with its portal, PipeWire and Faro's extension; the kernel's
//! control groups; the D-Bus daemons.
//!
//! **Stand-ins:** logind ([`login1::FakeLogind`]); systemd, of which
//! [`Systemd`] answers the one call the service makes, by doing what
//! systemd does for it: making the scope's control group and moving the
//! agent there; the user's systemd manager (`rigs/user-manager.py`). So
//! this says nothing of the real ones, of the unit's hardening, or of a
//! desktop a person uses; [`systemd`] has the tests with the real ones, run
//! by `tests/systemd_session.sh`. X11's server is a copy of Xvfb that root
//! installed as `Xorg` (`rigs/install.sh` says why that is no way in for a
//! member).
//!
//! A window whose title has one of Faro's words is rated `low`, which is
//! no event of its own: an ally learns of it from the day's report, where
//! this looks. A flag, with the title in it, comes from a browser's address:
//! a real Chromium ([`chromium`]) opens a page of this test's on a site that
//! is on the test's domain list. The image model isn't here.

#![cfg(target_os = "linux")]

#[allow(dead_code)]
mod e2e_support;
#[path = "../../faro-platform-linux/tests/common/login1.rs"]
#[allow(dead_code)]
mod login1;

#[path = "linux_session/systemd.rs"]
mod systemd;

use e2e_support::*;
use faro_proto::body::{EventBody, TamperSignal};
use faro_proto::report::{DailyReport, TamperRecord};
use faro_proto::EventKind;
use futures_util::StreamExt as _;
use login1::{FakeLogind, Session};
use std::fs::File;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

const SERVICE: &str = "/usr/lib/faro/faro-service";
const AGENT: &str = "/usr/lib/faro/faro-agent";
const STATE: &str = "/var/lib/faro";
const CGROUPS: &str = "/sys/fs/cgroup";
const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";
/// How long an agent may take to be started again: the launcher waits up
/// to a minute between tries.
const SOON: Duration = Duration::from_secs(75);
/// The longest time between two captures: three times the mean (here 30 s,
/// the shortest), and three times that when nobody has touched the
/// keyboard for five minutes, as nobody does here.
const NEXT_CAPTURE: Duration = Duration::from_secs(280);
/// A lock that somebody works behind is believed for eleven minutes.
const FALSE_LOCK: Duration = Duration::from_secs(13 * 60);
/// An absence is reported after 90 s; the rest is for noticing it, sealing
/// the event and uploading it.
const ABSENT: Duration = Duration::from_secs(120);
/// A monitor is reported after three captures without it, of which the first
/// may have been on its way.
const FOUR_CAPTURES: Duration = Duration::from_secs(4 * 280);
/// "Back on" waits until what it ends is a minute old.
const BACK_ON: Duration = Duration::from_secs(90);
/// How long logind still lists a session whose desktop is gone, here: more
/// than the ten seconds after which the agent reports that GNOME's
/// extension is off, and the service that an agent left.
const LOGIND_LATE: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, PartialEq, Debug)]
enum Desktop {
    X11,
    Kwin,
    Gnome,
    Sway,
    /// Weston, with the name of another compositor at logind: a Wayland
    /// desktop that Faro has no way to capture.
    Hyprland,
}

impl Desktop {
    /// As allies and `faro-service status` name it.
    fn words(self) -> &'static str {
        match self {
            Desktop::X11 => "X11",
            Desktop::Kwin => "KDE on Wayland",
            Desktop::Gnome => "GNOME on Wayland",
            Desktop::Sway => "sway on Wayland",
            Desktop::Hyprland => "Hyprland on Wayland",
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by tests/linux_session.sh"]
async fn x11() {
    the_service_watches_a_session(Desktop::X11).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by tests/linux_session.sh"]
async fn kwin() {
    the_service_watches_a_session(Desktop::Kwin).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by tests/linux_session.sh"]
async fn gnome() {
    the_service_watches_a_session(Desktop::Gnome).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by tests/linux_session.sh"]
async fn sway() {
    the_service_watches_a_session(Desktop::Sway).await;
}

/// Someone signs in on a text console and types `sway`, as many do. logind
/// calls the session `tty` and names no desktop, and nobody tells the user's
/// manager of the display.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by tests/linux_session.sh"]
async fn sway_console() {
    let mut rig = Rig::here(Desktop::Sway);
    rig.console = true;
    let _bus = rig.start_system_bus();
    let address = format!("unix:path={SYSTEM_BUS}");
    let logind = FakeLogind::start(&address).await;
    let _systemd = Systemd::start(&address).await;
    let w = World::new().await;
    let _clock = keep_time(&w);
    let (mut service, dev) = rig.enroll(&w).await;

    step("someone signs in on a text console and starts sway");
    let mut session = rig.log_in(&logind).await;
    let agent = rig.agent_after(0, SOON).await;
    rig.assert_is_the_accounts(agent);
    until("the status says which", SOON, || rig.status_names_it()).await;

    step("captures come in, and what is in front with them");
    let mut window = rig.as_the_user(&["zenity", "--info", "--title", "xxx films", "--text", "x"]);
    let before = rig.captures();
    until("captures of the window", 3 * NEXT_CAPTURE, || {
        window.assert_runs("zenity");
        rig.captures() >= before + 2
    })
    .await;
    assert_eq!(rig.agent(), Some(agent), "the same agent all along");
    assert_eq!(rig.failures(), 0);

    step("they end sway, and are back at the console");
    window.stop();
    rig.end_desktop(&mut session).await;
    rig.assert_ended_quietly(agent, &w, &dev, &[]).await;
    logind.log_out(&rig.session).await;

    service.stop();
    let mut service = rig.start_service();
    let report = w.report(&dev, SOON).await;
    assert!(report.counts.low >= 1, "the title: {:?}", report.counts);
    let apps = report.top_apps.as_ref().expect("shared");
    assert!(apps.iter().any(|a| a.name == "zenity"), "{apps:?}");
    assert_eq!(kinds(&report, &rig.user), [Desktop::Sway.words()]);
    assert_eq!(w.tampers(&dev).await, []);
    service.stop();
}

/// A desktop Faro can't see: allies are told so, once, and hear nothing of the
/// captures that fail, neither before that is certain nor after. Two that fail
/// are enough to be reported here ([`Rig::enroll`]), and as a rule more than
/// that come first, so this doesn't pass by the order they happen to come in.
/// The next login is to one that it can, which
/// ends it, and the report says which was which.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by tests/linux_session.sh"]
async fn hyprland() {
    let mut rig = Rig::here(Desktop::Hyprland);
    let _bus = rig.start_system_bus();
    let address = format!("unix:path={SYSTEM_BUS}");
    let logind = FakeLogind::start(&address).await;
    let _systemd = Systemd::start(&address).await;
    let w = World::new().await;
    let _clock = keep_time(&w);
    let (mut service, dev) = rig.enroll(&w).await;

    step("someone logs in to a desktop that can't be captured");
    let mut session = rig.log_in(&logind).await;
    let first = rig.agent_after(0, SOON).await;
    rig.assert_is_the_accounts(first);
    let mut told = vec![format!("off: unsupported_desktop Hyprland ({})", rig.user)];
    // The compositor offers no way, and there is no portal, for a minute.
    // The agent's waits between its tries can make that about 100 seconds.
    w.until_told(&dev, &told, 3 * SOON).await;
    println!("   {} captures had failed when it was told", rig.failures());
    until("the status says which", SOON, || rig.status_names_it()).await;

    step("captures go on failing, more than are ever reported, and nothing is added");
    until("captures fail", 7 * NEXT_CAPTURE, || rig.failures() >= 7).await;
    assert_eq!(rig.captures(), 0);
    assert_eq!(rig.agent(), Some(first), "the same agent all along");
    assert_eq!(w.told(&dev).await, told, "one cause, one signal");

    step("they log out, and in to an X11 desktop, which can be seen");
    logind.log_out(&rig.session).await;
    rig.end_desktop(&mut session).await;
    rig.assert_ended_quietly(first, &w, &dev, &told).await;
    (rig.desktop, rig.session) = (Desktop::X11, "c2".into());
    let mut session = rig.log_in(&logind).await;
    rig.agent_after(first, SOON).await;
    told.push(format!("back: unsupported_desktop ({})", rig.user));
    w.until_told(&dev, &told, NEXT_CAPTURE).await;
    until("the status counts it", SOON, || rig.captures() > 0).await;

    service.stop();
    let mut service = rig.start_service();
    let report = w.report(&dev, SOON).await;
    let kinds = kinds(&report, &rig.user);
    assert_eq!(kinds, [Desktop::Hyprland.words(), Desktop::X11.words()]);
    logind.log_out(&rig.session).await;
    rig.end_desktop(&mut session).await;
    service.stop();
}

/// One command of the member's makes logind say "locked" while they work.
/// When the service stops believing it, the captures come back, and with
/// them the app and the title of the window in front, also when the lock is
/// let go and taken again all the time. It is believed for eleven minutes, so
/// this isn't run unless it is asked for.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by tests/linux_session.sh"]
async fn false_lock() {
    let rig = Rig::here(Desktop::X11);
    let _bus = rig.start_system_bus();
    let address = format!("unix:path={SYSTEM_BUS}");
    let logind = FakeLogind::start(&address).await;
    let _systemd = Systemd::start(&address).await;
    let w = World::new().await;
    let _clock = keep_time(&w);
    let (mut service, dev) = rig.enroll(&w).await;
    let _session = rig.log_in(&logind).await;
    let first = rig.agent_after(0, SOON).await;
    let before = rig.captures();
    until("captures rise", NEXT_CAPTURE, || rig.captures() > before).await;

    step("someone goes on moving the mouse behind a lock that isn't one");
    let hand = "import ctypes, itertools, time\n\
                x, t = ctypes.CDLL('libX11.so.6'), ctypes.CDLL('libXtst.so.6')\n\
                x.XOpenDisplay.restype = ctypes.c_void_p\n\
                d = ctypes.c_void_p(x.XOpenDisplay(None))\n\
                for step in itertools.cycle((1, -1)):\n    \
                t.XTestFakeRelativeMotionEvent(d, step, 0, ctypes.c_ulong(0))\n    \
                x.XFlush(d)\n    \
                time.sleep(5)\n";
    let python = rig.python.clone();
    let mut hand = rig.as_the_user(&[&python, "-c", hand]);
    let hint = |locked: bool| [("LockedHint", locked.into())];
    logind.change(&rig.session, &hint(true)).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let paused = rig.captures();
    until("the lock is disbelieved", FALSE_LOCK, || {
        rig.log().contains("a locked screen that is in use")
    })
    .await;
    assert_eq!(rig.captures(), paused, "it was believed until then");

    step("a window opened behind it is in the report");
    let mut window = rig.as_the_user(&["zenity", "--info", "--title", "xxx films", "--text", "x"]);
    // The first may be on its way before the window is there.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let shown = rig.captures();
    until("captures of the window", 2 * NEXT_CAPTURE, || {
        window.assert_runs("zenity");
        hand.assert_runs("the hand on the mouse");
        rig.captures() >= shown + 2
    })
    .await;

    step("the lock is let go for ten seconds and taken again, over and over");
    let rhythm = rig.captures();
    let started = Instant::now();
    let mut locked = true;
    while rig.captures() < rhythm + 6 {
        assert!(started.elapsed() < 4 * NEXT_CAPTURE, "no captures");
        locked = !locked;
        logind.change(&rig.session, &hint(locked)).await;
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    let named = rig.captures() - shown;
    window.stop();
    service.stop();
    logind.change(&rig.session, &hint(false)).await;
    let mut service = rig.start_service();
    rig.agent_after(first, SOON).await;
    let report = w.report(&dev, SOON).await;
    // Not one of them came without the title.
    let low = u64::from(report.counts.low);
    assert!(low >= named, "{named} pictures: {:?}", report.counts);
    let apps = report.top_apps.expect("shared");
    assert!(apps.iter().any(|a| a.name == "zenity"), "{apps:?}");
    service.stop();
}

async fn the_service_watches_a_session(desktop: Desktop) {
    let mut rig = Rig::here(desktop);
    let _bus = rig.start_system_bus();
    let address = format!("unix:path={SYSTEM_BUS}");
    let logind = FakeLogind::start(&address).await;
    let _systemd = Systemd::start(&address).await;
    let w = World::new().await;
    let _clock = keep_time(&w);

    let (mut service, dev) = rig.enroll(&w).await;
    if desktop == Desktop::Gnome {
        step("the service puts the extension where GNOME looks for it");
        until("it is in place", SOON, extension_is_in_place).await;
    }
    step("someone logs in; the service starts an agent in the session");
    let mut session = rig.log_in(&logind).await;
    if desktop == Desktop::Gnome {
        rig.python("act.py", &["share", "60"]).await;
    }
    let first = rig.agent_after(0, SOON).await;
    rig.assert_is_the_accounts(first);
    if desktop == Desktop::Gnome {
        rig.shared().await;
    }

    step("captures come in, and what is in front with them");
    let before = rig.captures();
    until("captures rise", NEXT_CAPTURE, || rig.captures() > before).await;
    let mut window = rig.as_the_user(&["zenity", "--info", "--title", "xxx films", "--text", "x"]);
    let before = rig.captures();
    // The switch to the window is captured, and once more to be sure that
    // one began with it in front.
    until("captures of the window", 2 * NEXT_CAPTURE, || {
        window.assert_runs("zenity");
        rig.captures() >= before + 2
    })
    .await;

    nobody_else_is_let_in(&rig, first).await;
    assert_eq!(w.tampers(&dev).await, [], "nothing to report so far");

    step("the agent is killed; another takes its place");
    signal(first, libc::SIGKILL);
    let second = rig.agent_after(first, SOON).await;
    rig.assert_is_the_accounts(second);
    until("the restart is noted", SOON, || {
        rig.log().contains("agent_restarted")
    })
    .await;
    // It sees the screen again. Until it does, stopping it could lose
    // GNOME's approval, if the desktop takes longer to answer than a stopped
    // agent waits: the portal forgets it when a share is asked for and
    // writes it down again when the share begins (docs/LINUX.md §19, "What
    // was run for logging out").
    let before = rig.captures();
    until("captures rise again", NEXT_CAPTURE, || {
        rig.captures() > before
    })
    .await;

    step("the service is stopped, as systemd stops it; no agent is left");
    service.stop();
    assert!(agents().is_empty(), "the service took its agents with it");
    assert!(pids(&rig.scope()).is_empty(), "nor their helpers");
    window.stop();

    step("it starts again; the screen is shared again with no question");
    let mut service = rig.start_service();
    let third = rig.agent_after(second, SOON).await;
    let before = rig.captures();
    until("captures rise again", NEXT_CAPTURE, || {
        rig.captures() > before
    })
    .await;
    if desktop == Desktop::Gnome {
        rig.python("act.py", &["none", "3"]).await;
    }
    let report = w.report(&dev, SOON).await;
    assert!(report.counts.low >= 1, "the title: {:?}", report.counts);
    let apps = report.top_apps.as_ref().expect("shared");
    assert!(apps.iter().any(|a| a.name == "zenity"), "{apps:?}");
    assert_eq!(report.health.agent_restarts, 1);
    // What the service saw of the computer: nothing but that, perhaps.
    let is_virtual = faro_platform_linux::tamper::running_in_vm();
    let context = &report.health.context;
    assert_eq!(!context.is_empty(), is_virtual, "{context:?}");
    let said = |r: &TamperRecord| (r.signal.clone(), r.account.clone());
    assert!(
        (context.iter().map(said)).all(|r| r == (TamperSignal::VirtualMachine, None)),
        "{context:?}"
    );
    assert_eq!(kinds(&report, &rig.user), [desktop.words()]);
    assert!(rig.status_names_it());
    assert_eq!(w.tampers(&dev).await, [], "stopping is no tamper");

    match chromium() {
        Some(browser) => a_listed_site_is_flagged(&rig, &w, &dev, &browser).await,
        None => eprintln!("no Chromium here: the browser's address isn't tried"),
    }

    step("the service is killed; the next one replaces the agent it left");
    signal(service.pid(), libc::SIGKILL);
    service.0.wait().unwrap();
    let mut service = rig.start_service();
    let fourth = rig.agent_after(third, SOON).await;
    until("the one left is gone", SOON, || agents() == [fourth]).await;
    let before = rig.captures();
    until("captures rise again", NEXT_CAPTURE, || {
        rig.captures() > before
    })
    .await;
    if desktop == Desktop::Gnome {
        rig.python("act.py", &["none", "3"]).await;
    }
    assert_eq!(w.tampers(&dev).await, [], "nor is a crash");

    step("the agent's file can't be run; the allies hear of it");
    run(Command::new("chmod").args(["0644", AGENT]));
    signal(fourth, libc::SIGKILL);
    let mut told = vec![format!("off: unmonitored_user_session {}", rig.user)];
    w.until_told(&dev, &told, ABSENT).await;
    run(Command::new("chmod").args(["0755", AGENT]));
    let fifth = rig.agent_after(fourth, SOON).await;
    let before = rig.captures();
    until("captures rise again", NEXT_CAPTURE, || {
        rig.captures() > before
    })
    .await;

    match desktop {
        Desktop::X11 => a_monitor_is_lost_and_back(&rig, &w, &dev, &mut told).await,
        Desktop::Gnome => the_extension_is_off_and_on(&rig, &w, &dev, &mut told).await,
        // KWin's virtual screens can't be taken away; its script can.
        Desktop::Kwin => {
            the_script_is_kept_from_running(&rig, &w, &dev, &mut told).await;
            the_portal_s_name_is_taken(&rig, &w, &dev, &mut told).await;
        }
        Desktop::Sway => a_screen_is_off_and_on(&rig, &w, &dev, &told).await,
        Desktop::Hyprland => {}
    }

    step("they log out; the agent stops, and nobody is alarmed");
    logind.log_out(&rig.session).await;
    rig.end_desktop(&mut session).await;
    rig.assert_ended_quietly(fifth, &w, &dev, &told).await;

    step("they log in again; the screen is shared with no question");
    rig.session = "c2".into();
    let mut session = rig.log_in(&logind).await;
    let sixth = rig.agent_after(fifth, SOON).await;
    rig.assert_is_the_accounts(sixth);
    let before = rig.captures();
    until("captures rise again", NEXT_CAPTURE, || {
        rig.captures() > before
    })
    .await;
    if desktop == Desktop::Gnome {
        rig.python("act.py", &["none", "3"]).await;
        // It is on in the new session, and the new agent, which knows
        // nothing of the time before, says so.
        told.push(back_on(&rig));
        w.until_told(&dev, &told, SOON).await;
    }

    step("they log out, and the desktop is gone well before logind says so");
    rig.end_desktop(&mut session).await;
    tokio::time::sleep(LOGIND_LATE).await;
    logind.log_out(&rig.session).await;
    // The agent that saw it, or one started in the meantime.
    rig.assert_ended_quietly(sixth, &w, &dev, &told).await;
    service.stop();
}

/// Not another program of the account's, and not a copy of the agent.
async fn nobody_else_is_let_in(rig: &Rig, first: u32) {
    step("nobody else is let in on the agent's socket");
    let (args, environment) = started_with(first);
    let socket = format!("/run/faro/agent.{}.sock", rig.uid);
    let connect = "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); \
                   print('answered' if s.recv(1) else 'closed')";
    let mut other = rig.as_the_user(&[&rig.python, "-c", connect, &socket]);
    let pid = other.pid();
    until("the other program is refused", SOON, || rig.refused(pid)).await;
    other.0.wait().unwrap();
    let said = std::fs::read_to_string(rig.dir.join("log/user.log")).unwrap();
    assert!(!said.contains("answered"), "{said}");
    // The very same program, arguments and environment as the agent's.
    let mut c = Command::new(AGENT);
    c.args(&args[1..]).env_clear().envs(environment);
    let mut copy = Running(rig.own(c, "copy.log").spawn().unwrap());
    let pid = copy.pid();
    until("the copy is refused", SOON, || rig.refused(pid)).await;
    copy.stop();
    assert_eq!(rig.agent(), Some(first), "the real one stayed");
}

/// A program of the member's takes the name of the portal, which the browser
/// may have had started: the member ends that first. The service's looks are a
/// minute apart; it is said once.
async fn the_portal_s_name_is_taken(rig: &Rig, w: &World, dev: &Device, told: &mut Vec<String>) {
    step("a program takes the portal's name; the allies hear of it once");
    let hold = rig.dir.join("hold.py");
    let name = "org.freedesktop.portal.Desktop";
    let take = r#"pkill -f 'libexec/xdg-desktop-portal$'; sleep 1; exec "$@""#;
    let hold = hold.to_str().unwrap();
    let mut holder = rig.as_the_user(&["sh", "-c", take, "sh", &rig.python, hold, "name", name]);
    told.push(format!(
        "off: integrity_failure screen sharing service (not the system's): desktop portal ({})",
        rig.user
    ));
    w.until_told(dev, told, ABSENT).await;
    holder.assert_runs("hold.py");
    tokio::time::sleep(Duration::from_secs(70)).await;
    assert_eq!(w.told(dev).await, *told, "once");
    holder.stop();
}

/// The title of the page [`a_listed_site_is_flagged`] opens. None of its words
/// is one that Faro rates.
const PAGE_TITLE: &str = "An evening page";

/// A Chromium: `FARO_TEST_CHROMIUM`, or one of the usual places.
fn chromium() -> Option<PathBuf> {
    let playwright = std::fs::read_dir("/opt/pw-browsers").into_iter().flatten();
    let playwright = playwright.flatten();
    let named = std::env::var_os("FARO_TEST_CHROMIUM").map(PathBuf::from);
    let usual = ["/usr/bin/google-chrome", "/usr/bin/chromium"].map(PathBuf::from);
    let mut all = (named.into_iter())
        .chain(usual)
        .chain(playwright.map(|e| e.path().join("chrome-linux64/chrome")));
    all.find(|p| p.is_file())
}

/// The agent reads the address of a browser through the accessibility bus,
/// the service finds the site on its list, and the ally reads the flag, with
/// the app, the title and the address, reduced.
async fn a_listed_site_is_flagged(rig: &Rig, w: &World, dev: &Device, browser: &Path) {
    step("a browser shows a site on the domain list; the ally reads which");
    // Port 80 of this copy of the computer, which has a network of its own.
    let listener = std::net::TcpListener::bind("127.0.0.1:80").unwrap();
    std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        for mut s in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let _ = s.read(&mut [0; 4096]);
                let page = format!("<!DOCTYPE html><title>{PAGE_TITLE}</title><p>Hello");
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{page}",
                    page.len()
                );
            });
        }
    });
    let profile = format!("--user-data-dir={}", rig.dir.join("browser").display());
    let mut running = rig.as_the_user(&[
        browser.to_str().unwrap(),
        "--no-first-run",
        "--no-default-browser-check",
        "--no-proxy-server",
        "--password-store=basic",
        "--host-resolver-rules=MAP * 127.0.0.1",
        &profile,
        "http://adult.test/private?q=secret",
    ]);
    let start = Instant::now();
    let flag = loop {
        let found = w.bodies(dev).await.into_iter().find_map(|b| match b {
            EventBody::Flag(f) => Some(f),
            _ => None,
        });
        if let Some(f) = found {
            break f;
        }
        running.assert_runs("the browser");
        assert!(start.elapsed() < 2 * NEXT_CAPTURE, "no flag");
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    assert_eq!(
        flag.rating,
        faro_proto::body::Rating::Medium,
        "{:?}",
        flag.reasons
    );
    let app = flag.app.expect("the app");
    assert!(app.id.contains("chrom"), "{app:?}");
    let title = flag.window_title.expect("the title");
    assert!(title.starts_with(PAGE_TITLE), "{title:?}");
    let url = flag.browser.expect("the browser").url;
    assert_eq!(url.as_deref(), Some("http://adult.test/"));
    assert_eq!(flag.account.as_deref(), Some(rig.user.as_str()));
    eprintln!("flagged after {} s", start.elapsed().as_secs());
    running.stop();
}

/// More monitors than are ever captured (`x11::monitors::MAX_MONITORS`), of
/// which one is so not seen. The screen is made narrower than the root window,
/// and strips of the rest are called monitors.
async fn a_monitor_is_lost_and_back(rig: &Rig, w: &World, dev: &Device, told: &mut Vec<String>) {
    step("one monitor of several can't be seen; the allies hear that it is one");
    let xrandr = |args: &str| {
        let all: Vec<&str> = std::iter::once("xrandr").chain(args.split(' ')).collect();
        let done = rig.as_the_user(&all).0.wait().unwrap();
        assert!(done.success(), "{args}: see user.log");
    };
    xrandr("--newmode FARO 60 1000 1010 1020 1030 720 730 740 750");
    xrandr("--addmode screen FARO");
    xrandr("--fb 1280x720 --output screen --mode FARO");
    for i in 0..16 {
        let y = i * 44;
        xrandr(&format!("--setmonitor FARO-{i} 280/70x40/10+1000+{y} none"));
    }
    told.push(format!("off: capture_failing one_display ({})", rig.user));
    w.until_told(dev, told, FOUR_CAPTURES).await;

    step("it is gone, and all that is there is seen");
    xrandr("--delmonitor FARO-15");
    told.push(format!("back: capture_failing one_display ({})", rig.user));
    w.until_told(dev, told, BACK_ON + NEXT_CAPTURE).await;
}

/// One screen of two is switched off, and then unplugged: the other goes on
/// being seen, and no ally hears of it.
async fn a_screen_is_off_and_on(rig: &Rig, w: &World, dev: &Device, told: &[String]) {
    for (what, command) in [("off", "power off"), ("unplugged", "disable")] {
        step(&format!("one screen of two is {what}: nothing is wrong"));
        let words = format!("swaymsg output HEADLESS-2 {command}");
        let words: Vec<&str> = words.split(' ').collect();
        let done = rig.as_the_user(&words).0.wait().unwrap();
        assert!(done.success(), "{command}: see user.log");
        let (before, failed) = (rig.captures(), rig.failures());
        until("four more captures", FOUR_CAPTURES, || {
            rig.captures() >= before + 4
        })
        .await;
        assert_eq!(rig.failures(), failed);
        assert_eq!(w.told(dev).await, told, "no more than before");
    }
}

/// As `faro-service status` says it.
fn extension_is_in_place() -> bool {
    let out = Command::new(SERVICE).arg("status").output().unwrap();
    String::from_utf8_lossy(&out.stdout).contains("GNOME part:   installed, for GNOME ")
}

/// Off and on again; and off, to be on again in the next session.
async fn the_extension_is_off_and_on(rig: &Rig, w: &World, dev: &Device, told: &mut Vec<String>) {
    let off = format!(
        "off: permission_revoked gnome_shell_extension ({})",
        rig.user
    );
    step("the member turns Faro's extension off; the allies hear of it");
    rig.extension("DisableExtension");
    told.push(off.clone());
    w.until_told(dev, told, SOON).await;
    step("and on, which they hear of too");
    rig.extension("EnableExtension");
    told.push(back_on(rig));
    w.until_told(dev, told, BACK_ON).await;
    step("and off again");
    rig.extension("DisableExtension");
    told.push(off);
    w.until_told(dev, told, SOON).await;
}

/// Unloaded each time it runs. That it is over is said only after ten quiet
/// minutes, which nobody waits for here.
async fn the_script_is_kept_from_running(
    rig: &Rig,
    w: &World,
    dev: &Device,
    told: &mut Vec<String>,
) {
    let script = |method: &str| {
        let method = format!("org.kde.kwin.Scripting.{method}");
        let call = "gdbus call --session --dest org.kde.KWin --object-path /Scripting --method";
        let mut all: Vec<&str> = call.split(' ').collect();
        all.extend([method.as_str(), "faro-window-in-front"]);
        let done = rig.as_the_user(&all).0.wait().unwrap();
        assert!(done.success(), "{method}: see user.log");
    };
    step("the member has KWin unload Faro's script, and it is loaded again");
    for _ in 0..3 {
        script("unloadScript");
        // Longer than it takes to miss the script and load it again.
        tokio::time::sleep(Duration::from_secs(12)).await;
    }
    step("after the third time the allies hear of it");
    told.push(format!(
        "off: permission_revoked kwin_script ({})",
        rig.user
    ));
    w.until_told(dev, told, SOON).await;
}

fn back_on(rig: &Rig) -> String {
    format!(
        "back: permission_revoked gnome_shell_extension ({})",
        rig.user
    )
}

/// The kinds of session the ally reads that `user` was in, in their order.
fn kinds(report: &DailyReport, user: &str) -> Vec<String> {
    let mut kinds: Vec<String> = report
        .timeline
        .iter()
        .filter(|t| t.account.as_deref() == Some(user))
        .filter_map(|t| t.session.as_ref())
        .map(ToString::to_string)
        .collect();
    kinds.dedup();
    kinds
}

// ----- the computer -------------------------------------------------------

/// The session's account, and the places of the sandbox
/// (`rigs/sandbox.sh`).
struct Rig {
    desktop: Desktop,
    /// Its name at logind, which has a new one for each login.
    session: String,
    /// The service is the unit of this computer's systemd ([`systemd`]), and
    /// says what it says to the journal.
    systemd: bool,
    /// The desktop is started from a text console.
    console: bool,
    user: String,
    uid: u32,
    gid: u32,
    rigs: PathBuf,
    /// The session's place for scripts and logs.
    dir: PathBuf,
    python: String,
}

impl Rig {
    fn here(desktop: Desktop) -> Rig {
        let var = |name| {
            std::env::var(name)
                .unwrap_or_else(|_| panic!("{name} is not set: run tests/linux_session.sh"))
        };
        // It is root's, starts daemons at the system's own addresses and
        // writes to /etc.
        assert_eq!(var("FARO_RIG_SANDBOX"), "1", "only in rigs/sandbox.sh");
        let user = var("RIG_USER");
        let gid = run(Command::new("id").args(["-g", &user]));
        let dev_only = "--trust-same-uid-service";
        let help = run(Command::new(AGENT).args(["run", "--help"]));
        assert!(!help.contains(dev_only), "a `dev` build proves nothing");
        Rig {
            desktop,
            session: "c1".into(),
            systemd: false,
            console: false,
            uid: var("RIG_UID").parse().unwrap(),
            gid: gid.trim().parse().unwrap(),
            user,
            rigs: var("RIGS").into(),
            dir: var("R").into(),
            python: var("RIG_PYTHON"),
        }
    }

    /// The service is started, and its computer enrolled and approved.
    async fn enroll(&self, w: &World) -> (Running, Device) {
        step("the installed service waits; the computer is enrolled and approved");
        self.configure();
        let service = self.start_service();
        (service, self.join(w).await)
    }

    /// The service's settings and its domain list, before it starts.
    fn configure(&self) {
        std::fs::create_dir_all("/etc/faro").unwrap();
        // As strict and as quick as the settings may be; and the apps, for the
        // report to say which one the title was in.
        let config = "[network]\nendorsement_poll_secs = 1\nupload_interval_secs = 1\n\
                  heartbeat_secs = 60\n[member_settings]\ncapture_mean_secs = 30\n\
                  urgency = { low = \"none\", medium = \"urgent\", high = \"urgent\" }\n\
                  share_top_apps = true\n";
        // Where none can work, the first two that fail for a reason that
        // counts would be reported.
        let captures = match self.desktop {
            Desktop::Hyprland => "[capture]\ncapture_failure_threshold = 2\n",
            _ => "",
        };
        std::fs::write("/etc/faro/service.toml", format!("{config}{captures}")).unwrap();
        install_a_domain_list();
    }

    /// The computer, whose service runs, is enrolled and approved.
    async fn join(&self, w: &World) -> Device {
        let code = w.t.enroll_code(&w.member_session).await;
        let url = w.gate.url();
        let said = run(Command::new(SERVICE)
            .args(["enroll", "--instance", url.as_str(), "--code", &code])
            .args(["--member-key", &w.member_key_id()])
            .args(["--name", DEVICE_NAME, "--yes", "--no-wait"]));
        assert!(said.contains("Enrolled as device"), "{said}");
        let dev = w.adopt_device(tempfile::tempdir().unwrap(), PathBuf::from(STATE));
        w.endorse(&dev).await;
        until("the device is active", SOON, || self.status().is_some()).await;
        dev
    }

    fn output(&self, name: &str) -> File {
        let path = self.dir.join("log").join(name);
        let mut o = File::options();
        o.create(true).append(true).open(path).unwrap()
    }

    /// `c`, with its output kept, ended when the test is.
    fn kept(&self, mut c: Command, log: &str) -> Command {
        c.stdin(Stdio::null())
            .stdout(self.output(log))
            .stderr(self.output(log));
        // SAFETY: `prctl` is async-signal-safe.
        unsafe {
            c.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                Ok(())
            });
        }
        c
    }

    /// The same, run as the session's user.
    fn own(&self, mut c: Command, log: &str) -> Command {
        c.uid(self.uid).gid(self.gid).current_dir("/");
        self.kept(c, log)
    }

    fn start_system_bus(&self) -> Running {
        let mut c = Command::new("dbus-daemon");
        let config = self.rigs.join("system-bus.conf");
        c.arg("--config-file").arg(config);
        c.args(["--nofork", "--nopidfile"]);
        let bus = Running(self.kept(c, "system-bus.log").spawn().unwrap());
        for _ in 0..100 {
            if Path::new(SYSTEM_BUS).exists() {
                return bus;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("no system bus");
    }

    /// As the unit starts it: root, in the unit's control group.
    fn start_service(&self) -> Running {
        let mut c = Command::new(SERVICE);
        c.arg("run").env("NO_COLOR", "1");
        in_group(&mut c, "system.slice/faro-service.service");
        Running(self.kept(c, "service.log").spawn().unwrap())
    }

    /// Where the agent is put.
    fn scope(&self) -> PathBuf {
        let (uid, session) = (self.uid, &self.session);
        Path::new(CGROUPS).join(format!(
            "user.slice/user-{uid}.slice/faro-agent-{session}.scope"
        ))
    }

    /// The control group of the desktop. A display manager starts an X11
    /// desktop and sway in the session's own, as does a console; GNOME and Plasma have the user manager
    /// start theirs.
    fn desktop_group(&self) -> String {
        let (uid, session) = (self.uid, &self.session);
        let slice = format!("user.slice/user-{uid}.slice");
        match self.desktop {
            Desktop::X11 | Desktop::Sway => format!("{slice}/session-{session}.scope"),
            _ => format!("{slice}/user@{uid}.service/session.slice/desktop.service"),
        }
    }

    /// The desktop goes away, as at a logout: the X server or compositor,
    /// the portal, PipeWire, the session bus, the user's manager.
    async fn end_desktop(&self, session: &mut Running) {
        let group = Path::new(CGROUPS).join(self.desktop_group());
        let running = || -> Vec<String> {
            let name = |p| std::fs::read_to_string(format!("/proc/{p}/comm")).ok();
            let all = pids(&group).into_iter().filter_map(name);
            all.map(|n| n.trim().to_owned()).collect()
        };
        let server = match self.desktop {
            Desktop::X11 => "Xorg",
            Desktop::Kwin => "kwin_wayland",
            Desktop::Gnome => "gnome-shell",
            Desktop::Sway => "sway",
            Desktop::Hyprland => "weston",
        };
        let before = running();
        assert!(before.iter().any(|n| n == server), "{before:?}");
        session.stop();
        let after = running();
        assert!(!after.iter().any(|n| n == server), "{after:?}");
        // What the session bus started ends when it notices that the bus has.
        let start = Instant::now();
        while !running().is_empty() {
            assert!(start.elapsed() < SOON, "still there: {:?}", running());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// The session is over: so is its agent, `last` or a later one, with
    /// its helpers, and the allies hear no more than what they had heard
    /// `before`.
    async fn assert_ended_quietly(&self, last: u32, w: &World, dev: &Device, before: &[String]) {
        until("the agent stops", SOON, || {
            !is_running(last) && agents().is_empty()
        })
        .await;
        until("no session is watched", SOON, || {
            self.status().is_some_and(|s| {
                s["service"]["sessions"]
                    .as_array()
                    .is_some_and(Vec::is_empty)
            })
        })
        .await;
        tokio::time::sleep(ABSENT).await;
        assert_eq!(w.told(dev).await, before, "no more than before");
        let left = pids(&self.scope());
        assert!(left.is_empty(), "the agent's helpers too: {left:?}");
    }

    /// The account's desktop starts (`rigs/session.sh`), and logind says so
    /// at once, before there is a display, as at a real login.
    async fn log_in(&self, logind: &FakeLogind) -> Running {
        // Nothing of an earlier login: logind removes the first at a logout.
        let runtime = format!("/run/user/{}", self.uid);
        let there = self.dir.join("session.env");
        run(Command::new("rm").arg("-rf").arg(&runtime).arg(&there));
        run(Command::new("install")
            .args(["-d", "-m", "700", "-o", &self.uid.to_string()])
            .args(["-g", &self.gid.to_string(), &runtime]));
        run(Command::new("chown")
            .arg("-R")
            .arg(&self.user)
            .arg(&self.dir));
        let (name, kind) = match self.desktop {
            Desktop::X11 => ("xfce", "x11"),
            Desktop::Kwin => ("plasma", "wayland"),
            Desktop::Gnome => ("gnome", "wayland"),
            Desktop::Sway if self.console => ("", "tty"),
            Desktop::Sway => ("sway", "wayland"),
            Desktop::Hyprland => ("Hyprland", "wayland"),
        };
        let mut c = Command::new("setpriv");
        c.args(["--reuid", &self.user, "--regid", &self.gid.to_string()]);
        c.args(["--init-groups", "bash"]);
        c.arg(self.rigs.join("session.sh"));
        c.arg(match self.desktop {
            Desktop::X11 => "xvfb",
            Desktop::Kwin => "kwin",
            Desktop::Gnome => "gnome",
            Desktop::Sway => "sway",
            Desktop::Hyprland => "weston",
        });
        c.args(["sleep", "infinity"]);
        let home = run(Command::new("getent").args(["passwd", &self.user]));
        c.env_clear().envs([
            ("PATH", "/usr/local/bin:/usr/bin:/bin"),
            ("LANG", "C.UTF-8"),
            ("HOME", home.split(':').nth(5).unwrap()),
            ("USER", &self.user),
            ("LOGNAME", &self.user),
            ("SHELL", "/bin/bash"),
            ("R", self.dir.to_str().unwrap()),
            ("RIG_PYTHON", &self.python),
            ("RIG_SESSION", &self.session),
            ("GNOME_MONITORS", "1280x720"),
            ("SWAY_QUIET", if self.console { "1" } else { "0" }),
            ("KWIN_ARGS", "--width 1280 --height 720 --output-count 2"),
        ]);
        in_group(&mut c, &self.desktop_group());
        let session = Running(self.kept(c, "session.log").spawn().unwrap());
        let mut s = Session::new(&self.session, self.uid, &self.user, kind)
            .with("Desktop", name)
            .with("Leader", session.pid());
        if self.desktop == Desktop::X11 {
            s = s.with("Display", ":0");
        }
        logind.log_in(s).await;
        self.desktop_is_up().await;
        session
    }

    /// `rigs/session.sh` has written the session's variables. Otherwise this
    /// says why: what a desktop couldn't do is in its log.
    async fn desktop_is_up(&self) {
        let start = Instant::now();
        while !self.dir.join("session.env").exists() {
            if start.elapsed() >= SOON {
                let log = std::fs::read_to_string(self.dir.join("log/session.log"));
                panic!("no desktop in {SOON:?}: {}", log.unwrap_or_default());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// A program of the session's, in its environment.
    fn as_the_user(&self, command: &[&str]) -> Running {
        let mut c = Command::new("bash");
        c.args(["-c", ". \"$0/session.env\"; exec \"$@\""]);
        c.arg(&self.dir).args(command);
        Running(self.own(c, "user.log").spawn().unwrap())
    }

    /// One of the rigs' scripts, which must do what it is asked.
    async fn python(&self, script: &str, args: &[&str]) {
        let script = self.dir.join(script);
        let mut all = vec![self.python.as_str(), script.to_str().unwrap()];
        all.extend(args);
        let mut p = self.as_the_user(&all);
        let status = tokio::task::spawn_blocking(move || p.0.wait().unwrap()).await;
        assert!(status.unwrap().success(), "{all:?}: see user.log");
    }

    /// The member switches Faro's extension, at the shell itself.
    fn extension(&self, method: &str) {
        let method = format!("org.gnome.Shell.Extensions.{method}");
        let done = self
            .as_the_user(&[
                "gdbus",
                "call",
                "--session",
                "--dest",
                "org.gnome.Shell",
                "--object-path",
                "/org/gnome/Shell",
                "--method",
                &method,
                "faro@faro-project.org",
            ])
            .0
            .wait();
        assert!(done.unwrap().success(), "{method}: see user.log");
    }

    /// `faro-service status` says beside the account which desktop it is.
    fn status_names_it(&self) -> bool {
        let out = Command::new(SERVICE).arg("status").output().unwrap();
        let line = format!("{}: {}, at the screen", self.user, self.desktop.words());
        String::from_utf8_lossy(&out.stdout).contains(&line)
    }

    /// `faro-service status --json`, once the service answers.
    fn status(&self) -> Option<serde_json::Value> {
        let mut c = Command::new(SERVICE);
        let out = c.args(["status", "--json"]).output().unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
        let up = v["service_running"] == true && !v["service"].is_null();
        up.then_some(v)
    }

    fn captures(&self) -> u64 {
        self.status()
            .and_then(|s| s["service"]["health"]["captures"].as_u64())
            .unwrap_or(0)
    }

    /// The dialog's answer has arrived: the service keeps the token. A
    /// capture that was due before that has failed, and rightly.
    async fn shared(&self) {
        let token = format!("{STATE}/accounts/{}/screencast.json", self.uid);
        until("the token is kept", SOON, || Path::new(&token).exists()).await;
    }

    /// Captures that failed.
    fn failures(&self) -> u64 {
        self.status()
            .and_then(|s| s["service"]["health"]["capture_failures"].as_u64())
            .unwrap_or(0)
    }

    fn log(&self) -> String {
        if self.systemd {
            return systemd::journal(&["--output=cat"]);
        }
        std::fs::read_to_string(self.dir.join("log/service.log")).unwrap()
    }

    /// On the agent's socket. The enrollment window's refuses with the same
    /// reason, and a copy of the agent connects to both.
    fn refused(&self, pid: u32) -> bool {
        let why = format!(
            "agent connection refused error=peer rejected: \
             pid {pid} is not an agent the service started"
        );
        self.log().contains(&why)
    }

    /// The agent, when the service has one that is connected.
    fn agent(&self) -> Option<u32> {
        let s = self.status()?;
        let sessions = s["service"]["sessions"].as_array()?;
        let name = format!("logind:{}", self.session);
        let connected =
            |s: &serde_json::Value| s["session"] == *name && s["agent_connected"] == true;
        if !sessions.iter().any(connected) {
            return None;
        }
        match pids(&self.scope()).as_slice() {
            [] => None,
            all => all.iter().copied().find(|p| agents().contains(p)),
        }
    }

    /// The next agent after `old`, connected.
    async fn agent_after(&self, old: u32, wait: Duration) -> u32 {
        let next = || self.agent().filter(|p| *p != old);
        until("an agent is connected", wait, || next().is_some()).await;
        next().expect("it stayed")
    }

    /// It runs as the account, in its scope, and hides from the account.
    fn assert_is_the_accounts(&self, pid: u32) {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let ids = |what: &str, id: u32| format!("{what}:\t{id}\t{id}\t{id}\t{id}\n");
        assert!(status.contains(&ids("Uid", self.uid)), "{status}");
        assert!(status.contains(&ids("Gid", self.gid)), "{status}");
        let groups = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
        // Version 2's; a computer may still have version 1's beside it.
        let group = groups.lines().find(|l| l.starts_with("0::")).unwrap();
        let scope = self.scope();
        let scope = scope.strip_prefix(CGROUPS).unwrap().display();
        assert_eq!(group, format!("0::/{scope}"));
        let launched = format!("pid={pid}");
        let log = self.log();
        let mut started = log
            .lines()
            .filter(|l| l.contains("agent running in a session"));
        assert!(started.any(|l| l.contains(&launched)), "not {pid}");
        let mut c = Command::new("readlink");
        c.arg(format!("/proc/{pid}/exe"))
            .uid(self.uid)
            .gid(self.gid);
        assert!(!c.status().unwrap().success(), "the account can read it");
    }
}

/// A program the test started: asked to stop, then made to.
struct Running(Child);

impl Running {
    fn pid(&self) -> u32 {
        self.0.id()
    }

    /// It could be started, and has not ended since.
    fn assert_runs(&mut self, what: &str) {
        let ended = self.0.try_wait().unwrap();
        assert!(ended.is_none(), "{what} ended ({ended:?}): see user.log");
    }

    fn stop(&mut self) {
        if self.0.try_wait().unwrap().is_some() {
            return;
        }
        signal(self.pid(), libc::SIGTERM);
        for _ in 0..200 {
            if self.0.try_wait().unwrap().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
        panic!("a program did not stop when asked");
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `org.freedesktop.systemd1` on the system bus, for the one call the
/// service makes there.
struct Systemd(tokio::task::JoinHandle<()>);

impl Systemd {
    async fn start(address: &str) -> Systemd {
        let b = zbus::connection::Builder::address(address).unwrap();
        let conn = b.build().await.unwrap();
        let mut calls = zbus::MessageStream::from(&conn);
        conn.request_name("org.freedesktop.systemd1").await.unwrap();
        Systemd(tokio::spawn(async move {
            while let Some(Ok(m)) = calls.next().await {
                let header = m.header();
                match header.member().map(|m| m.as_str()) {
                    Some("StartTransientUnit") => {
                        type Properties = Vec<(String, OwnedValue)>;
                        type More = Vec<(String, Properties)>;
                        let (unit, _mode, p, _): (String, String, Properties, More) = m
                            .body()
                            .deserialize()
                            .expect("StartTransientUnit's arguments");
                        // An agent may have ended before it is moved.
                        if let Err(e) = start_scope(&unit, p) {
                            let name = "org.freedesktop.DBus.Error.Failed";
                            let _ = conn.reply_error(&header, name, &e.to_string()).await;
                            continue;
                        }
                        let job = "/org/freedesktop/systemd1/job/1";
                        let job = OwnedObjectPath::try_from(job).unwrap();
                        let _ = conn.reply(&header, &job).await;
                    }
                    Some(other) if m.message_type() == zbus::message::Type::MethodCall => {
                        let name = "org.freedesktop.DBus.Error.UnknownMethod";
                        let _ = conn.reply_error(&header, name, &other).await;
                    }
                    _ => {}
                }
            }
        }))
    }
}

impl Drop for Systemd {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// `user-1000.slice` is a part of `user.slice`, by its name.
fn start_scope(unit: &str, properties: Vec<(String, OwnedValue)>) -> std::io::Result<()> {
    let mut slice = String::new();
    let mut members: Vec<u32> = Vec::new();
    for (name, value) in properties {
        match name.as_str() {
            "Slice" => slice = value.try_into().unwrap(),
            "PIDs" => members = value.try_into().unwrap(),
            _ => {}
        }
    }
    let above = slice.split('-').next().unwrap();
    let group = Path::new(CGROUPS)
        .join(format!("{above}.slice"))
        .join(&slice)
        .join(unit);
    std::fs::create_dir_all(&group).unwrap();
    for pid in members {
        std::fs::write(group.join("cgroup.procs"), pid.to_string())?;
    }
    Ok(())
}

fn pids(group: &Path) -> Vec<u32> {
    let all = std::fs::read_to_string(group.join("cgroup.procs")).unwrap_or_default();
    all.lines().filter_map(|l| l.parse().ok()).collect()
}

/// The child starts in this control group.
fn in_group(c: &mut Command, group: &str) {
    let dir = Path::new(CGROUPS).join(group);
    std::fs::create_dir_all(&dir).unwrap();
    let procs = File::options()
        .write(true)
        .open(dir.join("cgroup.procs"))
        .unwrap();
    // SAFETY: `write` is async-signal-safe, and the file is open.
    unsafe {
        c.pre_exec(move || std::io::Write::write_all(&mut &procs, b"0"));
    }
}

/// Every agent there is: processes running the installed file with `run`,
/// not its helpers.
fn agents() -> Vec<u32> {
    let mut found = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        let exe = std::fs::read_link(e.path().join("exe")).unwrap_or_default();
        let args = std::fs::read(e.path().join("cmdline")).unwrap_or_default();
        if exe == Path::new(AGENT) && args.split(|b| *b == 0).nth(1) == Some(b"run".as_slice()) {
            found.push(pid);
        }
    }
    found
}

fn is_running(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}/exe")).read_link().is_ok()
}

type Environment = Vec<(String, String)>;

fn started_with(pid: u32) -> (Vec<String>, Environment) {
    let read = |what: &str| -> Vec<String> {
        let all = std::fs::read(format!("/proc/{pid}/{what}")).unwrap();
        let all = String::from_utf8(all).unwrap();
        all.split_terminator('\0').map(str::to_owned).collect()
    };
    let environment = read("environ")
        .iter()
        .filter_map(|v| v.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    (read("cmdline"), environment)
}

fn signal(pid: u32, signal: i32) {
    // SAFETY: a signal to a process this test, or the service it started,
    // started.
    assert_eq!(unsafe { libc::kill(pid as i32, signal) }, 0, "pid {pid}");
}

/// Runs to the end, and must succeed.
fn run(c: &mut Command) -> String {
    let out = c.output().unwrap();
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{c:?}: {said}{why}");
    said
}

async fn until(what: &str, wait: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < wait, "not in {wait:?}: {what}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn step(what: &str) {
    println!("-- {what}");
}

/// Every package has a domain list, and the service reports one that is
/// missing. The real one is downloaded when a package is built; this has
/// one site.
fn install_a_domain_list() {
    use faro_detect::*;
    let dir = Path::new("/usr/share/faro/domains");
    std::fs::create_dir_all(dir).unwrap();
    let mut list = DomainCategorizerBuilder::new();
    list.add_domain("adult.test", Category::Adult).unwrap();
    let bytes = list.build().unwrap().to_bytes();
    let manifest = DomainsManifest {
        format: DOMAINS_MANIFEST_FORMAT.into(),
        notice: "Made by a test.".into(),
        version: "1.0.0".into(),
        bundle: DomainsBundleInfo {
            file: "domains.bin".into(),
            bytes: bytes.len() as u64,
            blake3: blake3::hash(&bytes).to_hex().to_string(),
        },
        domains: 1,
        unapproved_included: false,
        sources: vec![DomainSource {
            name: "test".into(),
            category: Category::Adult,
            format: "domains".into(),
            license: "MIT".into(),
            approved: true,
            origin: "https://example.org/list.txt".into(),
            homepage: None,
            blake3: "0".repeat(64),
            attribution: Some(Attribution {
                author: "A test".into(),
                copyright: vec!["Copyright 2026 a test".into()],
                source_url: "https://example.org/list".into(),
                license_url: "https://example.org/list/LICENSE".into(),
                changes: "None.".into(),
            }),
            lines: 1,
            domains: 1,
            skipped: 0,
        }],
        license_texts: [("MIT".into(), "A test's.".into())].into(),
    };
    std::fs::write(dir.join("domains.bin"), bytes).unwrap();
    let manifest = serde_json::to_vec(&manifest).unwrap();
    std::fs::write(dir.join("domains.manifest.json"), manifest).unwrap();
}

// ----- the instance -------------------------------------------------------

/// The instance's clock stands still but for this: a device this real has
/// the real time.
fn keep_time(w: &World) -> tokio::task::JoinHandle<()> {
    let clock = w.t.clock.clone();
    tokio::spawn(async move {
        loop {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
            clock.set_ms(now.unwrap().as_millis() as i64);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
}

impl World {
    /// What the ally reads: the events of `dev` that reach their feed.
    async fn bodies(&self, dev: &Device) -> Vec<EventBody> {
        let mut events = self.feed_events(&self.ally.session).await;
        events.retain(|e| e.blob_id.is_some());
        events.sort_by_key(|e| e.seq);
        let mut out = Vec::new();
        for e in events {
            let item = self.event_item(&self.ally.session, dev, e.seq).await;
            let body = open_event(&item, dev, e.seq, &self.ally.id, &self.ally.keys.enc);
            let body: EventBody =
                serde_json::from_slice(&body.expect("the ally opens it")).unwrap();
            assert_eq!(
                matches!(body, EventBody::Tamper { .. }),
                e.kind == EventKind::Tamper
            );
            out.push(body);
        }
        out
    }

    async fn tampers(&self, dev: &Device) -> Vec<TamperSignal> {
        let all = self.bodies(dev).await.into_iter();
        all.filter_map(|b| match b {
            EventBody::Tamper { signal, .. } => Some(signal),
            _ => None,
        })
        .collect()
    }

    /// What went off and came back, in a line each, with the account it was
    /// said of.
    async fn told(&self, dev: &Device) -> Vec<String> {
        let mut out = Vec::new();
        for b in self.bodies(dev).await {
            let (what, account) = match b {
                EventBody::Tamper { signal, account } => {
                    let what = format!("off: {}", signal.name());
                    let more = match signal {
                        TamperSignal::PermissionRevoked { permission, .. } => permission,
                        TamperSignal::UnsupportedDesktop { desktop } => desktop,
                        TamperSignal::IntegrityFailure { component } => component,
                        TamperSignal::UnmonitoredUserSession { user } => {
                            // It names the account itself.
                            out.push(format!("{what} {user}"));
                            continue;
                        }
                        TamperSignal::CaptureFailing {
                            one_display: true, ..
                        } => "one_display".to_owned(),
                        _ => String::new(),
                    };
                    (format!("{what} {more}"), account)
                }
                EventBody::Restored {
                    signal,
                    permission,
                    one_display,
                    account,
                } => {
                    let one = one_display.then(|| "one_display".to_owned());
                    let more = permission.or(one).unwrap_or_default();
                    (format!("back: {signal} {more}"), account)
                }
                _ => continue,
            };
            let account = account.unwrap_or_else(|| "no account".to_owned());
            out.push(format!("{} ({account})", what.trim_end()));
        }
        out
    }

    /// Until the ally has been told all of `wanted`, and nothing else.
    async fn until_told(&self, dev: &Device, wanted: &[String], wait: Duration) {
        let start = Instant::now();
        loop {
            let now = self.told(dev).await;
            if now == wanted {
                return;
            }
            let so_far = wanted.starts_with(&now);
            assert!(so_far && start.elapsed() < wait, "{now:?}");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}
