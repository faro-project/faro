//! The screen-cast backend against a stand-in portal on a private session
//! bus (LINUX.md §6.2, §6.5; task T11a): the conversation, the restore
//! token, and what the agent reports when sharing is declined, lost or
//! stopped, and when the helper process that talks to the portal fails.
//! The helper is real: this test program, started again
//! ([`portal_share_helper`]). The monitors' pictures come from a stand-in
//! reader here; `tests/pipewire_stream.rs` tests the real one.

#![cfg(target_os = "linux")]

mod common;

use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::dbus::{
    portal_helper, wait_until, Bus, Dialog, FakeNotifications, FakePortal, Monitor, Stranger,
};
use common::login1::{FakeLogind, Session};
use common::shell::{FakeShell, Impostor, MUTTER_NAMES};
use faro_platform::screen_cast::{ASKING_AFTER_CHANGE, NO_WAY_TO_SHARE};
use faro_platform::{
    Frame, PermissionState, PlatformError, RestoreTokens, ScreenCapture, TamperSignal,
    TamperSignals, DISPLAY_FAIL_AFTER,
};
use faro_platform_linux::pixels::Scaled;
use faro_platform_linux::portal::channel::{self, Channel};
use faro_platform_linux::portal::notice::Notice;
use faro_platform_linux::portal::rules::LostAfter;
use faro_platform_linux::portal::wire::{News, Order};
use faro_platform_linux::portal::{
    agent_capture, proto, FrameReader, Options, Outputs, PortalCapture, PortalTamper,
};
use faro_platform_linux::session::{self, LogindSessionState};
use zeroize::Zeroizing;

const LEFT: Monitor = Monitor {
    node: 41,
    position: (0, 0),
    size: (1920, 1080),
};
const RIGHT: Monitor = Monitor {
    node: 42,
    position: (1920, 0),
    size: (1280, 1024),
};

/// Not a test: what the backend under test starts to talk to the portal.
/// Run any other way it does nothing.
#[test]
#[ignore = "the screen-share helper's process"]
fn portal_share_helper() {
    let _ = faro_platform_linux::portal::helper::run();
}

/// What the stand-in reader does, set by the test.
#[derive(Default)]
struct Reading {
    /// How many readers were opened.
    opened: AtomicU32,
    /// Nodes that give no picture.
    dark: Mutex<Vec<u32>>,
    /// Nodes that only a new share could bring back.
    stalled: Mutex<Vec<u32>>,
    /// Why the readers have ended, if they have.
    ended: Mutex<Option<String>>,
}

struct FakeReader {
    nodes: Vec<u32>,
    reading: Arc<Reading>,
}

impl FrameReader for FakeReader {
    fn frames(&self, wanted: &[bool]) -> Vec<Result<Scaled, String>> {
        let dark = self.reading.dark.lock().unwrap();
        self.nodes
            .iter()
            .zip(wanted)
            .map(|(node, wanted)| {
                if !wanted || dark.contains(node) {
                    return Err("no picture".to_owned());
                }
                // One pixel whose red says which node it is.
                Ok(Scaled {
                    width: 1,
                    height: 1,
                    rgba: Zeroizing::new(vec![*node as u8, 0, 0, 255]),
                })
            })
            .collect()
    }

    fn stalled(&self) -> Vec<bool> {
        let stalled = self.reading.stalled.lock().unwrap();
        self.nodes.iter().map(|n| stalled.contains(n)).collect()
    }

    fn ended(&self) -> Option<String> {
        self.reading.ended.lock().unwrap().clone()
    }
}

struct Backend {
    capture: PortalCapture,
    tamper: PortalTamper,
    tokens: RestoreTokens,
    reading: Arc<Reading>,
}

/// Start the backend on `bus`. `held` is what the service says it holds.
fn backend(bus: &Bus, held: Option<&str>, change: impl FnOnce(&mut Options)) -> Backend {
    let reading = Arc::new(Reading::default());
    let tokens = RestoreTokens::new();
    tokens.service_said(held.map(str::to_owned));
    let mut options = Options {
        bus_address: Some(bus.address.clone()),
        helper: portal_helper(),
        reader: Box::new({
            let reading = reading.clone();
            move |_remote, nodes| {
                reading.opened.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(FakeReader {
                    nodes: nodes.to_vec(),
                    reading: reading.clone(),
                }) as Box<dyn FrameReader>)
            }
        }),
        lost_after: LostAfter {
            unchanged: Duration::from_millis(300),
            ..LostAfter::default()
        },
        ..Options::default()
    };
    change(&mut options);
    let (capture, tamper) = agent_capture(tokens.clone(), options);
    Backend {
        capture,
        tamper,
        tokens,
        reading,
    }
}

impl Backend {
    fn wait_for(&self, state: PermissionState) {
        wait_until(&format!("the permission is {state:?}"), || {
            self.capture.permission_state() == state
        });
    }

    fn frames(&mut self) -> Vec<Frame> {
        self.capture.capture_all_displays().expect("a capture")
    }

    /// Capture until it works, for a share that is on its way.
    fn frames_soon(&mut self) -> Vec<Frame> {
        let mut frames = Vec::new();
        wait_until("a capture works", || {
            match self.capture.capture_all_displays() {
                Ok(f) => {
                    frames = f;
                    true
                }
                Err(_) => false,
            }
        });
        frames
    }
}

fn reds(frames: &[Frame]) -> Vec<u8> {
    frames.iter().map(|f| f.pixels()[0]).collect()
}

#[test]
fn a_program_in_the_portal_s_place_is_asked_nothing() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| _ = s.valid_tokens.insert("held".into()));
    // The stand-in runs this program, which isn't the system's portal.
    let mut b = backend(&bus, Some("held"), |o| {
        o.helper.portal = faro_platform_linux::session_programs::PORTAL
            .iter()
            .map(Into::into)
            .collect();
    });
    wait_until("the capture says why", || {
        matches!(
            b.capture.capture_all_displays(),
            Err(PlatformError::Unavailable(why)) if why.contains("not the system's portal")
        )
    });
    assert_eq!(portal.with(|s| (s.dialogs, s.callers.len())), (0, 0));
    assert!(portal.with(|s| s.valid_tokens.contains("held")));
}

#[test]
fn the_first_share_asks_and_the_token_goes_to_the_service() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT, RIGHT]);
    let mut b = backend(&bus, None, |_| ());
    b.wait_for(PermissionState::Granted);

    let frames = b.frames();
    assert_eq!(reds(&frames), vec![41, 42], "a frame for each monitor");
    let ids: Vec<u32> = frames.iter().map(Frame::display_id).collect();
    assert_ne!(ids[0], ids[1]);
    assert!(ids.iter().all(|id| *id != 0));

    // What was asked for: whole monitors, all of them, no pointer, and to
    // be remembered.
    let selected = portal.with(|s| s.selected.clone());
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].types, Some(proto::SOURCE_MONITOR));
    assert_eq!(selected[0].multiple, Some(true));
    assert_eq!(selected[0].cursor_mode, Some(proto::CURSOR_HIDDEN));
    assert_eq!(selected[0].persist_mode, Some(proto::PERSIST_UNTIL_REVOKED));
    assert_eq!(selected[0].restore_token, None);
    assert_eq!(portal.with(|s| s.dialogs), 1);

    assert_eq!(b.tokens.take_outgoing(), Some(Some("token-1".to_owned())));
    assert!(b.tamper.poll().is_empty());

    // Dropping the backend ends the share.
    drop(b);
    assert_eq!(portal.with(|s| s.closed), 1);
}

#[test]
fn a_held_token_restores_the_share_with_nobody_asked() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| {
        s.valid_tokens.insert("from-last-login".to_owned());
        // If the dialog showed, nobody would answer it.
        s.dialog = Dialog::Wait;
    });
    let mut b = backend(&bus, Some("from-last-login"), |_| ());
    b.wait_for(PermissionState::Granted);
    assert_eq!(reds(&b.frames()), vec![41]);
    assert_eq!(portal.with(|s| s.dialogs), 0);
    assert_eq!(
        portal.with(|s| s.selected[0].restore_token.clone()),
        Some("from-last-login".to_owned())
    );
    // Each restore uses the token up and gives the next.
    assert_eq!(b.tokens.take_outgoing(), Some(Some("token-1".to_owned())));
    assert!(b.tamper.poll().is_empty());
}

#[test]
fn the_same_monitor_has_the_same_id_at_every_share() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT, RIGHT]);
    let mut b = backend(&bus, None, |_| ());
    b.wait_for(PermissionState::Granted);
    let first: Vec<u32> = b.frames().iter().map(Frame::display_id).collect();
    drop(b);

    // Another login: other nodes, the other order.
    portal.with(|s| {
        s.monitors = vec![Monitor { node: 77, ..RIGHT }, Monitor { node: 78, ..LEFT }];
    });
    let mut b = backend(&bus, Some("token-1"), |_| ());
    b.wait_for(PermissionState::Granted);
    let second: Vec<u32> = b.frames().iter().map(Frame::display_id).collect();
    assert_eq!(second, vec![first[1], first[0]]);
}

#[test]
fn a_decline_is_a_denied_permission_and_forgets_the_token() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| s.dialog = Dialog::Decline);
    let mut b = backend(&bus, Some("no-longer-good"), |_| ());
    b.wait_for(PermissionState::Denied);

    match b.capture.capture_all_displays() {
        Err(PlatformError::PermissionDenied(what)) => assert_eq!(what, "screen_cast"),
        other => panic!("expected a denied permission, got {other:?}"),
    }
    assert_eq!(
        b.tokens.take_outgoing(),
        Some(None),
        "the token is forgotten"
    );
    assert_eq!(b.reading.opened.load(Ordering::SeqCst), 0);
    // Declined at once: nothing was "lost".
    assert!(b.tamper.poll().is_empty());
    assert_eq!(portal.with(|s| s.dialogs), 1);
}

#[test]
fn a_dialog_that_comes_back_is_a_lost_token_once() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| s.dialog = Dialog::Wait);
    let mut b = backend(&bus, Some("stale"), |_| ());
    portal.wait_for_dialog();

    let mut signals = Vec::new();
    wait_until("the lost token is reported", || {
        signals.extend(b.tamper.poll());
        !signals.is_empty()
    });
    assert_eq!(signals, vec![TamperSignal::WaylandTokenLost]);
    // Still waiting for the person; nothing more is said, and captures
    // fail without calling it a denied permission.
    std::thread::sleep(Duration::from_millis(500));
    assert!(b.tamper.poll().is_empty());
    assert_eq!(b.capture.permission_state(), PermissionState::NotDetermined);
    assert!(matches!(
        b.capture.capture_all_displays(),
        Err(PlatformError::Unavailable(_))
    ));

    assert_eq!(b.tamper.poll_restored(), []);
    portal.answer(true);
    b.wait_for(PermissionState::Granted);
    assert_eq!(reds(&b.frames()), vec![41]);
    assert_eq!(b.tokens.take_outgoing(), Some(Some("token-1".to_owned())));
    assert!(b.tamper.poll().is_empty());
    assert_eq!(b.tamper.poll_restored(), [TamperSignal::WaylandTokenLost]);
    assert_eq!(b.tamper.poll_restored(), [], "said once");
}

/// The agent before may have reported the share lost: only the service
/// knows. A dialog nobody has answered, and a no, are no share.
#[test]
fn the_first_share_says_that_a_lost_one_is_back() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| s.dialog = Dialog::Wait);
    let mut b = backend(&bus, None, |_| ());
    portal.wait_for_dialog();
    assert_eq!(b.tamper.poll_restored(), []);
    portal.answer(true);
    b.wait_for(PermissionState::Granted);
    assert_eq!(reds(&b.frames()), vec![41]);
    assert_eq!(b.tamper.poll_restored(), [TamperSignal::WaylandTokenLost]);
}

#[test]
fn a_first_dialog_left_waiting_is_not_a_lost_token() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| s.dialog = Dialog::Wait);
    let mut b = backend(&bus, None, |_| ());
    portal.wait_for_dialog();
    std::thread::sleep(Duration::from_millis(700));
    assert!(b.tamper.poll().is_empty());
    portal.answer(false);
    b.wait_for(PermissionState::Denied);
    assert!(b.tamper.poll().is_empty());
}

#[test]
fn only_the_portal_s_answers_count() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| s.dialog = Dialog::Wait);
    let mut b = backend(&bus, None, |_| ());
    portal.wait_for_dialog();

    // Another program on the bus answers the agent's request: "shared",
    // then "declined".
    let request = portal.with(|s| s.last_start_request.clone()).unwrap();
    let stranger = Stranger::connect(&bus);
    stranger.forge_response(&request, 0);
    stranger.forge_response(&request, 1);
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(b.capture.permission_state(), PermissionState::NotDetermined);
    assert_eq!(b.reading.opened.load(Ordering::SeqCst), 0);

    portal.answer(true);
    b.wait_for(PermissionState::Granted);
    assert_eq!(reds(&b.frames()), vec![41]);
}

#[test]
fn the_first_capture_waits_for_a_restore_under_way() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| {
        s.valid_tokens.insert("held".to_owned());
    });
    // The service asks for a capture the moment the agent connects,
    // before the token can have restored the share: no failed capture.
    let mut b = backend(&bus, Some("held"), |_| ());
    assert_eq!(reds(&b.frames()), vec![41]);
    assert_eq!(portal.with(|s| s.dialogs), 0);

    // With no token the dialog shows, and a capture doesn't wait for a
    // person.
    portal.with(|s| s.dialog = Dialog::Wait);
    drop(b);
    let mut b = backend(&bus, None, |_| ());
    portal.wait_for_dialog();
    let started = Instant::now();
    assert!(b.capture.capture_all_displays().is_err());
    assert!(started.elapsed() < Duration::from_secs(1));
}

/// Capture until the tamper source says a display keeps failing.
fn captures_until_failing(b: &mut Backend) -> bool {
    for _ in 0..20 {
        let _ = b.capture.capture_all_displays();
        let signals = b.tamper.poll();
        if signals
            .iter()
            .any(|s| matches!(s, TamperSignal::CaptureFailing { .. }))
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// The backend, asking the stand-in shell (this program) for the monitors.
fn with_outputs(o: &mut Options) {
    o.outputs = Outputs::Mutter(vec![std::env::current_exe().expect("this program")]);
    o.outputs_check_every = Duration::from_millis(200);
}

#[test]
fn a_monitor_left_out_of_the_share_is_a_display_that_fails() {
    let Some(bus) = Bus::start() else { return };
    // Two monitors; the member ticks only the left one in the dialog.
    let shell = FakeShell::start(&bus, false, false);
    shell.with(|s| s.monitors = vec![LEFT.position, RIGHT.position]);
    let _portal = FakePortal::start(&bus, &[LEFT]);
    let mut b = backend(&bus, None, with_outputs);
    // The left one is still captured.
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    assert!(
        captures_until_failing(&mut b),
        "the right monitor is reported"
    );
    assert_eq!(restored(&mut b), [], "it is still left out");
    // It is unplugged: every monitor there is, is captured.
    shell.with(|s| s.monitors = vec![LEFT.position]);
    wait_until("the monitor is no longer missed", || {
        let _ = b.capture.capture_all_displays();
        restored(&mut b) == [monitor_back()]
    });
    assert!(!captures_until_failing(&mut b));
    assert_eq!(restored(&mut b), []);
}

fn monitor_back() -> TamperSignal {
    TamperSignal::CaptureFailing {
        consecutive_failures: 0,
        one_display: true,
    }
}

/// What is said to be over, but for the share itself.
fn restored(b: &mut Backend) -> Vec<TamperSignal> {
    let mut r = b.tamper.poll_restored();
    r.retain(|s| *s != TamperSignal::WaylandTokenLost);
    r
}

#[test]
fn a_share_of_every_monitor_reports_nothing() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, false, false);
    shell.with(|s| s.monitors = vec![LEFT.position, RIGHT.position]);
    let _portal = FakePortal::start(&bus, &[LEFT, RIGHT]);
    let mut b = backend(&bus, None, with_outputs);
    assert_eq!(reds(&b.frames_soon()), vec![41, 42]);
    assert!(!captures_until_failing(&mut b));

    // A monitor plugged in while the share is open is in no stream.
    shell.with(|s| s.monitors.push((3200, 0)));
    std::thread::sleep(Duration::from_millis(400));
    assert!(
        captures_until_failing(&mut b),
        "the new monitor is reported"
    );
}

#[test]
fn monitors_nobody_trusted_lists_are_not_guessed() {
    let Some(bus) = Bus::start() else { return };
    // The layout comes from a program that is not GNOME Shell: ignored,
    // and no monitor is called left out.
    let shell = FakeShell::start(&bus, false, false);
    shell.with(|s| s.monitors = vec![LEFT.position, RIGHT.position]);
    let _portal = FakePortal::start(&bus, &[LEFT]);
    let mut b = backend(&bus, None, |o| {
        o.outputs = Outputs::Mutter(vec!["/usr/bin/gnome-shell".into()]);
    });
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    assert!(!captures_until_failing(&mut b));
    // Nor that one the last agent missed is back.
    assert_eq!(restored(&mut b), []);
}

#[test]
fn a_left_out_monitor_stays_so_when_the_desktop_cannot_be_asked() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, false, false);
    shell.with(|s| s.monitors = vec![LEFT.position, RIGHT.position]);
    let _portal = FakePortal::start(&bus, &[LEFT]);
    let mut b = backend(&bus, None, with_outputs);
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    // Another program takes Mutter's name and lists only the left one.
    // (It runs in this test's process, so its file doesn't give it away.)
    let _thief = Impostor::take(&bus, &MUTTER_NAMES, |s| s.monitors = vec![LEFT.position]);
    std::thread::sleep(LOOKED_AGAIN);
    assert!(
        captures_until_failing(&mut b),
        "the shell is asked, not the name"
    );
    drop(b);
    // The shell itself can't be asked any more.
    let mut b = backend(&bus, None, with_outputs);
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    drop(shell);
    std::thread::sleep(LOOKED_AGAIN);
    assert!(captures_until_failing(&mut b), "the last list stands");
}

/// How often the backend looks, and a little more.
const LOOKED_AGAIN: Duration = Duration::from_millis(1500);

const HOLD_ON: &str = "FARO_TEST_HOLD_THE_SHELLS_NAME_ON";

/// Not a test: the program that [`a_script_takes_the_shells_name`] starts.
#[test]
#[ignore = "another program, which holds org.gnome.Shell"]
fn holds_the_shells_name() {
    let Ok(address) = std::env::var(HOLD_ON) else {
        return;
    };
    let bus = zbus::blocking::connection::Builder::address(address.as_str())
        .and_then(|b| b.build())
        .expect("the bus");
    let flags = zbus::fdo::RequestNameFlags::ReplaceExisting;
    bus.request_name_with_flags("org.gnome.Shell", flags.into())
        .expect("the name");
    std::thread::sleep(Duration::from_secs(60));
}

/// A program that ends with the test.
struct Script(std::process::Child, #[allow(dead_code)] tempfile::TempDir);

impl Drop for Script {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The member runs a program, visibly not GNOME Shell (this one, from
/// another file), that takes `org.gnome.Shell`. GNOME Shell lets it.
fn a_script_takes_the_shells_name(bus: &Bus, shell: &FakeShell) -> Script {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let file = dir.path().join("script");
    std::fs::copy(std::env::current_exe().expect("this program"), &file).expect("a copy");
    let mut command = Command::new(&file);
    common::die_with_the_test(&mut command);
    let child = command
        .args(["--ignored", "--exact", "holds_the_shells_name"])
        .env(HOLD_ON, &bus.address)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the script");
    let script = Script(child, dir);
    wait_until("the name is taken", || !shell.has_its_name());
    script
}

/// GNOME Shell lets any program take `org.gnome.Shell`, and answers on its
/// own connection as before.
#[test]
fn a_monitor_plugged_in_while_the_shells_name_is_taken_is_left_out() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, false, false);
    shell.with(|s| s.monitors = vec![LEFT.position]);
    let _portal = FakePortal::start(&bus, &[LEFT]);
    let mut b = backend(&bus, None, with_outputs);
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    std::thread::sleep(LOOKED_AGAIN);
    let script = a_script_takes_the_shells_name(&bus, &shell);
    shell.with(|s| s.monitors.push(RIGHT.position));
    std::thread::sleep(LOOKED_AGAIN);
    assert!(captures_until_failing(&mut b), "the shell is still asked");
    drop((b, script));

    // A program the agent can't tell from the shell by its file.
    shell.with(|s| s.monitors = vec![LEFT.position]);
    wait_until("the shell has its name back", || shell.has_its_name());
    let mut b = backend(&bus, None, with_outputs);
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    std::thread::sleep(LOOKED_AGAIN);
    let _thief = Impostor::take(&bus, &["org.gnome.Shell"], |s| {
        s.monitors = vec![LEFT.position];
    });
    shell.with(|s| s.monitors.push(RIGHT.position));
    std::thread::sleep(LOOKED_AGAIN);
    assert!(captures_until_failing(&mut b), "the shell is still asked");
}

/// The dialog can stay open for as long as the member likes.
#[test]
fn the_shell_is_known_before_the_dialog_is_answered() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, false, false);
    shell.with(|s| s.monitors = vec![LEFT.position, RIGHT.position]);
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| s.dialog = Dialog::Wait);
    let mut b = backend(&bus, None, with_outputs);
    portal.wait_for_dialog();
    let _script = a_script_takes_the_shells_name(&bus, &shell);
    portal.answer(true);
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    assert!(captures_until_failing(&mut b), "the shell is still asked");
}

/// The one that is remembered is looked up again when it has ended.
#[test]
fn another_shell_is_asked_once_the_first_is_gone() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, false, false);
    shell.with(|s| s.monitors = vec![LEFT.position]);
    let _portal = FakePortal::start(&bus, &[LEFT]);
    let mut b = backend(&bus, None, with_outputs);
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    std::thread::sleep(LOOKED_AGAIN);
    drop(shell);
    let shell = FakeShell::start(&bus, false, false);
    shell.with(|s| s.monitors = vec![LEFT.position, RIGHT.position]);
    std::thread::sleep(LOOKED_AGAIN);
    assert!(captures_until_failing(&mut b), "the new shell is asked");
}

#[test]
fn a_share_the_desktop_stops_is_restored() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    let mut b = backend(&bus, None, |_| ());
    b.wait_for(PermissionState::Granted);
    assert_eq!(reds(&b.frames()), vec![41]);
    assert_eq!(b.tokens.take_outgoing(), Some(Some("token-1".to_owned())));

    // Stop in the desktop's indicator. The dialog would not be answered:
    // the restore has to go by the token.
    portal.with(|s| s.dialog = Dialog::Wait);
    portal.stop_sharing();
    wait_until("the share is made again", || portal.with(|s| s.shares) == 2);
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    assert_eq!(portal.with(|s| s.dialogs), 1, "only the first time");
    assert_eq!(
        portal.with(|s| s.selected[1].restore_token.clone()),
        Some("token-1".to_owned())
    );
    assert_eq!(b.tokens.take_outgoing(), Some(Some("token-2".to_owned())));
    assert_eq!(b.capture.permission_state(), PermissionState::Granted);
    assert!(b.tamper.poll().is_empty());
}

#[test]
fn a_reader_that_ends_makes_the_share_again() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    let mut b = backend(&bus, None, |_| ());
    b.wait_for(PermissionState::Granted);
    assert_eq!(reds(&b.frames()), vec![41]);

    *b.reading.ended.lock().unwrap() = Some("PipeWire went away".to_owned());
    wait_until("the old share is closed", || portal.with(|s| s.closed) == 1);
    *b.reading.ended.lock().unwrap() = None;
    wait_until("the share is made again", || portal.with(|s| s.shares) == 2);
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    assert_eq!(b.reading.opened.load(Ordering::SeqCst), 2);
}

#[test]
fn the_share_is_closed_and_restored_on_purpose_without_losing_captures() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    let mut b = backend(&bus, None, |o| {
        o.restore_check_every = Duration::from_millis(1500);
    });
    b.wait_for(PermissionState::Granted);
    // Capture all the way through two restores: each capture works.
    let mut captures = 0;
    while portal.with(|s| s.shares) < 3 {
        assert_eq!(reds(&b.frames()), vec![41], "capture {captures}");
        captures += 1;
        assert!(captures < 2000, "the share was never restored");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(portal.with(|s| s.dialogs), 1);
    assert_eq!(b.capture.permission_state(), PermissionState::Granted);
    assert!(b.tamper.poll().is_empty());
}

#[test]
fn a_monitor_that_gives_nothing_is_reported_and_the_others_still_captured() {
    let Some(bus) = Bus::start() else { return };
    let _portal = FakePortal::start(&bus, &[LEFT, RIGHT]);
    let mut b = backend(&bus, None, |_| ());
    b.wait_for(PermissionState::Granted);
    b.reading.dark.lock().unwrap().push(42);
    for round in 1..=DISPLAY_FAIL_AFTER {
        assert_eq!(reds(&b.frames()), vec![41]);
        let signals = b.tamper.poll();
        if round < DISPLAY_FAIL_AFTER {
            assert!(signals.is_empty(), "round {round}");
        } else {
            assert_eq!(
                signals,
                vec![TamperSignal::CaptureFailing {
                    consecutive_failures: DISPLAY_FAIL_AFTER,
                    one_display: true,
                }]
            );
        }
    }
    assert_eq!(restored(&mut b), []);
    b.reading.dark.lock().unwrap().clear();
    assert_eq!(reds(&b.frames()), vec![41, 42]);
    assert_eq!(b.tamper.poll(), []);
    assert_eq!(restored(&mut b), [monitor_back()]);
    b.reading.dark.lock().unwrap().push(42);
    // Every monitor dark is a failed capture, not an empty one.
    b.reading.dark.lock().unwrap().push(41);
    assert!(matches!(
        b.capture.capture_all_displays(),
        Err(PlatformError::Os(_))
    ));
}

/// The share ends and the member approves another one, of `monitors`. `seen`
/// are those that give a picture.
fn share_again(portal: &FakePortal, b: &mut Backend, monitors: &[Monitor], seen: &[u8]) {
    portal.with(|s| {
        s.monitors = monitors.to_vec();
        s.valid_tokens.clear();
    });
    let before = b.reading.opened.load(Ordering::SeqCst);
    portal.stop_sharing();
    wait_until("another share", || {
        b.reading.opened.load(Ordering::SeqCst) > before
    });
    assert_eq!(reds(&b.frames_soon()), seen);
}

/// Where the desktop doesn't say which monitors there are (KDE), one that was
/// reported and is in no stream of the next share may still be there.
#[test]
fn a_reported_monitor_left_out_of_the_next_share_is_not_back() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT, RIGHT]);
    let mut b = backend(&bus, None, |_| ());
    b.wait_for(PermissionState::Granted);
    b.reading.dark.lock().unwrap().push(42);
    assert!(captures_until_failing(&mut b));

    b.reading.dark.lock().unwrap().clear();
    share_again(&portal, &mut b, &[LEFT], &[41]);
    assert_eq!(restored(&mut b), []);
    assert!(!captures_until_failing(&mut b), "nor said again");
    assert_eq!(restored(&mut b), []);

    share_again(&portal, &mut b, &[LEFT, RIGHT], &[41, 42]);
    assert_eq!(restored(&mut b), [monitor_back()]);
}

/// Without places a stream has only its number in the answer, and in the next
/// share that number can be another monitor's. That one's picture is not the
/// reported one's.
#[test]
fn another_monitor_with_the_number_of_the_reported_one_does_not_end_the_report() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT, RIGHT]);
    portal.with(|s| s.no_positions = true);
    let mut b = backend(&bus, None, |_| ());
    b.wait_for(PermissionState::Granted);
    b.reading.dark.lock().unwrap().push(41);
    assert!(captures_until_failing(&mut b));

    // Left out, and then there in another order, still without a picture.
    share_again(&portal, &mut b, &[RIGHT], &[42]);
    assert_eq!(restored(&mut b), []);
    share_again(&portal, &mut b, &[RIGHT, LEFT], &[42]);
    assert_eq!(restored(&mut b), []);
    b.reading.dark.lock().unwrap().clear();
    assert_eq!(reds(&b.frames()), [42, 41]);
    assert_eq!(restored(&mut b), [monitor_back()]);
}

#[test]
fn a_portal_that_fails_or_is_missing_is_not_a_denied_permission() {
    let Some(bus) = Bus::start() else { return };
    // Nothing owns the portal's name.
    let mut b = backend(&bus, Some("kept"), |_| ());
    wait_until("the capture says there is no portal", || {
        matches!(
            b.capture.capture_all_displays(),
            Err(PlatformError::Unavailable(why)) if why.contains("no screen-cast portal")
        )
    });
    assert_eq!(b.capture.permission_state(), PermissionState::NotDetermined);
    assert_eq!(b.tokens.take_outgoing(), None, "the token is kept");
    drop(b);

    // A portal that answers "failed".
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| s.dialog = Dialog::Fail);
    let mut b = backend(&bus, Some("kept"), |_| ());
    wait_until("the capture says the portal failed", || {
        matches!(
            b.capture.capture_all_displays(),
            Err(PlatformError::Unavailable(why)) if why.contains("failed")
        )
    });
    assert_eq!(b.capture.permission_state(), PermissionState::NotDetermined);
    assert_eq!(b.tokens.take_outgoing(), None);
    assert!(b.tamper.poll().is_empty());
}

/// The portal is there and this desktop has no screen cast: said once, by
/// name, when it lasts. A portal that isn't there is not that, and only the
/// captures that fail for want of a screen cast say so in the words the
/// service leaves to that report.
#[test]
fn a_desktop_without_a_screen_cast_is_named_once() {
    let Some(bus) = Bus::start() else { return };
    let quick = |o: &mut Options| {
        o.desktop = "gnome".into();
        o.no_screen_cast_after = Duration::from_millis(200);
        o.capture_retries_after = Duration::from_millis(20);
    };
    let mut b = backend(&bus, None, quick);
    let try_for_a_while = |b: &mut Backend| {
        let mut whys = Vec::new();
        for _ in 0..60 {
            whys.push(b.capture.capture_all_displays().unwrap_err().to_string());
            std::thread::sleep(Duration::from_millis(20));
        }
        let left_to_the_report = |why: &String| why.contains(NO_WAY_TO_SHARE);
        let n = whys.iter().filter(|w| left_to_the_report(w)).count();
        (n, whys.len(), b.tamper.poll())
    };
    let (n, _, told) = try_for_a_while(&mut b);
    assert_eq!((n, told), (0, vec![]), "there is no portal at all");
    drop(b);

    let portal = FakePortal::start_without_screen_cast(&bus);
    let mut b = backend(&bus, Some("kept"), quick);
    wait_until("the capture says so", || {
        matches!(
            b.capture.capture_all_displays(),
            Err(PlatformError::Unavailable(why)) if why.contains("has no screen cast")
        )
    });
    let (n, all, told) = try_for_a_while(&mut b);
    assert_eq!(n, all, "each of them says so, before the report and after");
    assert_eq!(
        told,
        [TamperSignal::UnsupportedDesktop {
            desktop: "gnome".into()
        }]
    );
    let (n, all, told) = try_for_a_while(&mut b);
    assert_eq!((n, told), (all, vec![]), "said once");
    assert_eq!(b.capture.permission_state(), PermissionState::NotDetermined);
    assert_eq!(b.tokens.take_outgoing(), None, "the token is kept");
    drop(portal);
}

/// A screen cast that is missing for a moment at login and again much later
/// is missing for two moments: a share that worked in between starts the
/// count over.
#[test]
fn a_screen_cast_missing_now_and_then_is_not_an_unsupported_desktop() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.screen_cast(false);
    portal.with(|s| s.valid_tokens.insert("kept".into()));
    let lasting = Duration::from_secs(3);
    let mut b = backend(&bus, Some("kept"), |o| {
        o.desktop = "gnome".into();
        o.no_screen_cast_after = lasting;
        o.capture_retries_after = Duration::from_millis(20);
    });
    // What is reported in the first `long` that it is missing.
    let missing_for = |b: &mut Backend, long: Duration| {
        fails_with(b, "has no screen cast");
        let since = Instant::now();
        while since.elapsed() < long {
            let _ = b.capture.capture_all_displays();
            std::thread::sleep(Duration::from_millis(20));
        }
        b.tamper.poll()
    };
    assert_eq!(missing_for(&mut b, lasting / 6), []);

    portal.screen_cast(true);
    b.frames_soon();
    std::thread::sleep(lasting);
    b.frames();
    assert_eq!(b.tamper.poll(), []);

    portal.screen_cast(false);
    portal.stop_sharing();
    assert_eq!(missing_for(&mut b, lasting / 3), []);
    // One that stays away is reported, also after a share that worked.
    let mut told = Vec::new();
    wait_until("it is reported", || {
        let _ = b.capture.capture_all_displays();
        told.extend(b.tamper.poll());
        !told.is_empty()
    });
    assert_eq!(
        told,
        [TamperSignal::UnsupportedDesktop {
            desktop: "gnome".into()
        }]
    );
}

#[test]
fn an_old_portal_shares_without_a_token() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| s.version = 3);
    let mut b = backend(&bus, Some("from-a-newer-portal"), |_| ());
    b.wait_for(PermissionState::Granted);
    assert_eq!(reds(&b.frames()), vec![41]);
    let selected = portal.with(|s| s.selected[0].clone());
    assert_eq!(selected.persist_mode, None);
    assert_eq!(selected.restore_token, None);
    // Nothing to keep: the next start asks again.
    assert_eq!(b.tokens.take_outgoing(), Some(None));
}

#[test]
fn the_backend_waits_for_the_service_s_token_before_asking() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| {
        s.valid_tokens.insert("held".to_owned());
        s.dialog = Dialog::Wait;
    });
    let reading = Arc::new(Reading::default());
    let tokens = RestoreTokens::new();
    let (capture, _tamper) = agent_capture(
        tokens.clone(),
        Options {
            bus_address: Some(bus.address.clone()),
            helper: portal_helper(),
            reader: Box::new({
                let reading = reading.clone();
                move |_remote, nodes| {
                    Ok(Box::new(FakeReader {
                        nodes: nodes.to_vec(),
                        reading: reading.clone(),
                    }) as Box<dyn FrameReader>)
                }
            }),
            ..Options::default()
        },
    );
    // The service hasn't said yet: the portal is not asked, however long
    // that takes. There may be no service, or none that is enrolled.
    std::thread::sleep(Duration::from_secs(17));
    assert_eq!(portal.with(|s| s.selected.len()), 0);
    tokens.service_said(Some("held".to_owned()));
    wait_until("the share is restored", || {
        capture.permission_state() == PermissionState::Granted
    });
    assert_eq!(portal.with(|s| s.dialogs), 0);
}

/// The desktop forgets the approval when it is asked with a token, and
/// remembers it again with its answer.
#[test]
fn a_restore_under_way_is_let_finish_when_the_agent_stops() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| {
        s.valid_tokens.insert("held".to_owned());
        s.slow_restore = Duration::from_millis(500);
    });
    let b = backend(&bus, Some("held"), |o| o.lost_after = LostAfter::default());
    wait_until("the desktop is asked", || portal.with(|s| s.shares) == 1);
    let tokens = b.tokens.clone();
    let started = Instant::now();
    drop(b);
    assert!(started.elapsed() < Duration::from_millis(1400));
    assert_eq!(tokens.take_outgoing(), Some(Some("token-1".to_owned())));
}

/// The agent's exit waits a second and a half: whatever part of the restore
/// the stop falls in, it is over before that.
#[test]
fn a_restore_that_comes_to_nothing_ends_a_second_after_the_stop() {
    let Some(bus) = Bus::start() else { return };
    // The desktop is asked half a second after the stop, and never answers.
    let slow = "sleep 0.8; printf '\\001\\005\\000\\000\\000' >&0; exec sleep 60";
    let b = backend(&bus, Some("held"), |o| {
        instead(o, slow);
        o.lost_after = LostAfter::default();
    });
    std::thread::sleep(Duration::from_millis(300));
    let started = Instant::now();
    drop(b);
    let took = started.elapsed();
    assert!(took < Duration::from_millis(1400), "{took:?}");
    assert!(
        took > Duration::from_millis(800),
        "it was let try: {took:?}"
    );
}

#[test]
fn a_share_that_cannot_be_opened_keeps_the_approval() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| s.no_remote = true);
    let mut b = backend(&bus, None, |o| o.capture_retries_after = Duration::ZERO);
    wait_until("the token is kept", || {
        b.tokens.current() == Some(Some("token-1".to_owned()))
    });
    fails_with(&mut b, "OpenPipeWireRemote");
    assert_eq!(b.capture.permission_state(), PermissionState::Granted);
    // It is good for the next try: nobody is asked again.
    portal.with(|s| {
        s.no_remote = false;
        s.dialog = Dialog::Wait;
    });
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    assert_eq!(portal.with(|s| s.dialogs), 1);
    assert!(b.tamper.poll().is_empty());
}

/// Without a token a restore on purpose would bring the dialog back every
/// four hours.
#[test]
fn a_share_without_a_token_is_not_closed_on_purpose() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| s.version = 3);
    let mut b = backend(&bus, None, |o| {
        o.restore_check_every = Duration::from_millis(100);
    });
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(portal.with(|s| (s.shares, s.dialogs, s.closed)), (1, 1, 0));
}

/// Not a test: the portal that a call starts.
#[test]
#[ignore = "the process of a portal that the bus starts"]
fn activatable_portal() {
    FakePortal::serve_the_bus_that_started_it(&[LEFT]);
}

#[test]
fn a_portal_that_is_not_running_is_started() {
    let services = [(proto::BUS_NAME, "activatable_portal")];
    let Some(bus) = Bus::start_with(&services) else {
        return;
    };
    let mut b = backend(&bus, None, |_| ());
    assert_eq!(reds(&b.frames_soon()), vec![41]);
}

/// A capture that is due doesn't wait for the next try's turn.
#[test]
fn a_capture_brings_the_next_try_forward() {
    let Some(bus) = Bus::start() else { return };
    let mut b = backend(&bus, Some("held"), |o| {
        o.capture_retries_after = Duration::from_millis(300);
    });
    // Three failures: the next try is twenty seconds away.
    for _ in 0..3 {
        fails_with(&mut b, "no screen-cast portal");
        std::thread::sleep(Duration::from_millis(500));
    }
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| s.valid_tokens.insert("held".to_owned()));
    assert_eq!(reds(&b.frames()), vec![41]);
}

// ---- A session that is locked ----

/// A GNOME session that can be locked, and what reads it.
struct Desk {
    rt: tokio::runtime::Runtime,
    _system: Bus,
    logind: FakeLogind,
    shell: FakeShell,
    state: LogindSessionState,
}

impl Desk {
    fn start(bus: &Bus, locked: bool) -> Desk {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a runtime");
        let system = Bus::start().expect("a system bus");
        let logind = rt.block_on(async {
            let l = FakeLogind::start(&system.address).await;
            l.already(Session::new("c1", 1000, "member", "wayland").with("LockedHint", locked));
            l
        });
        let shell = FakeShell::start_as(bus, false, |s| {
            s.locked = locked;
            s.monitors = vec![LEFT.position];
            s.gnome_version = Some("46.0".into());
        });
        let me = vec![std::env::current_exe().expect("this program")];
        let options = session::Options {
            system_address: Some(system.address.clone()),
            session_address: Some(bus.address.clone()),
            ..session::Options::new(session::Desktop::Gnome(me))
        };
        let state = LogindSessionState::start("c1", options).expect("a session id");
        Desk {
            rt,
            _system: system,
            logind,
            shell,
            state,
        }
    }

    fn set(&self, locked: bool) {
        self.shell.with(|s| s.locked = locked);
        let hint = [("LockedHint", locked.into())];
        self.rt.block_on(self.logind.change("c1", &hint));
    }

    /// The backend in this session, which is read every two seconds, as the
    /// agent does.
    fn backend(&self, bus: &Bus, held: Option<&str>, change: impl FnOnce(&mut Options)) -> Backend {
        backend(bus, held, |o| {
            o.facts = self.state.facts();
            with_outputs(o);
            change(o);
        })
    }
}

#[test]
fn a_lock_ends_the_share_and_an_unlock_restores_it() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    let desk = Desk::start(&bus, false);
    let mut b = desk.backend(&bus, None, |_| ());
    assert_eq!(reds(&b.frames_soon()), vec![41]);

    // As GNOME does it: the share ends first, and the lock shows a moment
    // later. Asking behind the lock would cost the approval.
    portal.with(|s| s.dialog = Dialog::Wait);
    portal.stop_sharing();
    std::thread::sleep(Duration::from_millis(400));
    desk.set(true);
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(portal.with(|s| s.selected.len()), 1, "nothing is asked");
    // A capture asked for all the same fails at once.
    let started = Instant::now();
    assert!(b.capture.capture_all_displays().is_err());
    assert!(started.elapsed() < Duration::from_millis(500));

    desk.set(false);
    wait_until("the unlock is seen", || !desk.state.facts().locked());
    let unlocked = Instant::now();
    // The first capture waits for the share.
    assert_eq!(reds(&b.frames()), vec![41]);
    assert!(unlocked.elapsed() < Duration::from_secs(1));
    assert_eq!(portal.with(|s| s.dialogs), 1, "only the first time");
    assert!(b.tamper.poll().is_empty());
}

#[test]
fn an_agent_that_starts_behind_a_lock_waits_for_the_unlock() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| {
        s.valid_tokens.insert("held".to_owned());
        s.dialog = Dialog::Wait;
    });
    let desk = Desk::start(&bus, true);
    let mut b = desk.backend(&bus, Some("held"), |_| ());
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(portal.with(|s| s.selected.len()), 0);
    desk.set(false);
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    assert_eq!(portal.with(|s| s.dialogs), 0);
    assert!(b.tamper.poll().is_empty());
}

#[test]
fn a_share_is_not_closed_on_purpose_behind_a_lock() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    let desk = Desk::start(&bus, false);
    let mut b = desk.backend(&bus, None, |o| {
        o.restore_check_every = Duration::from_secs(3);
    });
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    // A desktop whose lock leaves the share open.
    desk.set(true);
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(portal.with(|s| (s.shares, s.closed)), (1, 0));
    desk.set(false);
    wait_until("it is restored on purpose", || {
        portal.with(|s| (s.shares, s.closed)) == (2, 1)
    });
    assert_eq!(portal.with(|s| s.dialogs), 1);
}

/// Nobody can answer a dialog behind a lock.
#[test]
fn a_lost_token_is_not_counted_behind_a_lock() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| s.dialog = Dialog::Wait);
    let desk = Desk::start(&bus, false);
    let mut b = desk.backend(&bus, Some("stale"), |o| {
        o.lost_after.unchanged = Duration::from_secs(5);
    });
    portal.wait_for_dialog();
    desk.set(true);
    std::thread::sleep(Duration::from_secs(7));
    assert!(b.tamper.poll().is_empty());
    desk.set(false);
    let mut signals = Vec::new();
    wait_until("the lost token is reported", || {
        signals.extend(b.tamper.poll());
        !signals.is_empty()
    });
    assert_eq!(signals, vec![TamperSignal::WaylandTokenLost]);
}

// ---- A desktop that changed ----

fn soon(o: &mut Options) {
    with_outputs(o);
    o.lost_after = LostAfter {
        unchanged: Duration::from_millis(300),
        changed: Duration::from_secs(3),
    };
    o.new_monitor_after = Duration::from_millis(500);
}

/// How long until a stale token is reported, by an agent that starts with
/// what an earlier one remembered in `file`.
fn reported_after(bus: &Bus, portal: &FakePortal, file: &std::path::Path) -> Duration {
    portal.with(|s| s.dialog = Dialog::Wait);
    let mut b = backend(bus, Some("stale"), |o| {
        soon(o);
        o.setup_file = Some(file.to_owned());
    });
    portal.wait_for_dialog();
    let asked = Instant::now();
    wait_until("the lost token is reported", || {
        b.tamper.poll() == [TamperSignal::WaylandTokenLost]
    });
    let took = asked.elapsed();
    drop(b);
    portal.with(|s| s.dialog = Dialog::Approve);
    took
}

#[test]
fn a_token_refused_after_a_change_of_the_desktops_has_longer() {
    let Some(bus) = Bus::start() else { return };
    let dir = tempfile::tempdir().expect("a temporary directory");
    let file = dir.path().join("screen-share.json");
    let portal = FakePortal::start(&bus, &[LEFT]);
    let shell = FakeShell::start_as(&bus, false, |s| {
        s.monitors = vec![LEFT.position];
        s.gnome_version = Some("46.0".into());
    });
    let long = Duration::from_secs(3);
    // Nothing is known of an earlier share: no reason to wait.
    assert!(reported_after(&bus, &portal, &file) < long);

    let share = || {
        let mut b = backend(&bus, None, |o| {
            soon(o);
            o.setup_file = Some(file.clone());
        });
        b.frames_soon();
        wait_until("it is remembered", || file.exists());
    };
    share();
    assert!(reported_after(&bus, &portal, &file) < long);
    // Moved in the settings: GNOME knows it again, so that is no reason.
    shell.with(|s| s.monitors = vec![(100, 0)]);
    assert!(reported_after(&bus, &portal, &file) < long);
    shell.with(|s| s.monitors = vec![LEFT.position]);
    for change in [
        &|| shell.with(|s| s.monitors.push(RIGHT.position)),
        // Another screen at the same place, as when a laptop is docked with
        // its lid closed.
        &|| shell.with(|s| s.serials = vec!["of the office"]),
        &|| shell.with(|s| s.gnome_version = Some("46.1".into())),
        &|| portal.with(|s| s.version = 6),
    ] as [&dyn Fn(); 4]
    {
        change();
        assert!(reported_after(&bus, &portal, &file) >= long);
        // Approved in time: nobody is told.
        std::fs::remove_file(&file).expect("what was remembered");
        share();
        assert!(reported_after(&bus, &portal, &file) < long);
    }
}

#[test]
fn an_approval_within_the_time_is_not_reported() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    let shell = FakeShell::start_as(&bus, false, |s| s.monitors = vec![LEFT.position]);
    let mut b = backend(&bus, None, soon);
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    // Docked: another monitor, and the desktop wants to be asked again.
    shell.with(|s| s.monitors.push(RIGHT.position));
    portal.with(|s| {
        s.monitors.push(RIGHT);
        s.valid_tokens.clear();
        s.dialog = Dialog::Wait;
    });
    portal.stop_sharing();
    portal.wait_for_dialog();
    // The service knows by the words that nobody is to hear of it yet.
    fails_with(&mut b, ASKING_AFTER_CHANGE);
    std::thread::sleep(Duration::from_millis(1000));
    portal.answer(true);
    assert_eq!(reds(&b.frames_soon()), vec![41, 42]);
    std::thread::sleep(Duration::from_secs(3));
    let signals = b.tamper.poll();
    assert!(!signals.contains(&TamperSignal::WaylandTokenLost));
}

#[test]
fn captures_say_that_the_member_has_time_only_while_they_have() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    let shell = FakeShell::start_as(&bus, false, |s| s.monitors = vec![LEFT.position]);
    let asked_again = |change: bool| {
        portal.with(|s| s.dialog = Dialog::Approve);
        let mut b = backend(&bus, None, soon);
        assert_eq!(reds(&b.frames_soon()), vec![41]);
        portal.with(|s| {
            s.valid_tokens.clear();
            s.dialog = Dialog::Wait;
        });
        if change {
            shell.with(|s| s.serials = vec!["another"]);
        }
        portal.stop_sharing();
        let mut said = Vec::new();
        wait_until("the lost token is reported", || {
            if let Err(e) = b.capture.capture_all_displays() {
                said.push(e.to_string().contains(ASKING_AFTER_CHANGE));
            }
            b.tamper.poll().contains(&TamperSignal::WaylandTokenLost)
        });
        assert!(b.capture.capture_all_displays().is_err_and(|e| {
            let e = e.to_string();
            e.contains("asking again") && !e.contains(ASKING_AFTER_CHANGE)
        }));
        said.contains(&true)
    };
    assert!(asked_again(true));
    assert!(!asked_again(false), "nothing changed: they count at once");
}

/// What couldn't be told at one share is as it was before.
#[test]
fn a_share_made_while_the_monitors_cannot_be_listed_forgets_none() {
    let Some(bus) = Bus::start() else { return };
    let dir = tempfile::tempdir().expect("a temporary directory");
    let file = dir.path().join("screen-share.json");
    let portal = FakePortal::start(&bus, &[LEFT]);
    let share = || {
        let mut b = backend(&bus, None, |o| {
            soon(o);
            o.setup_file = Some(file.clone());
        });
        b.frames_soon();
        wait_until("it is remembered", || file.exists());
        drop(b);
        std::fs::read_to_string(&file).expect("what is remembered")
    };
    let shell = FakeShell::start_as(&bus, false, |s| {
        s.monitors = vec![LEFT.position];
        s.gnome_version = Some("46.0".into());
    });
    let known = share();
    drop(shell);
    assert_eq!(share(), known);
    portal.with(|s| s.version = 6);
    assert_eq!(share(), known.replace("\"portal\":5", "\"portal\":6"));
}

// ---- Monitors that come and go ----

const OTHER: Monitor = Monitor { node: 43, ..RIGHT };

/// Which monitors are in use: where, and which.
fn in_use(shell: &FakeShell, monitors: &[(Monitor, &'static str)]) {
    shell.with(|s| {
        s.monitors = monitors.iter().map(|m| m.0.position).collect();
        s.serials = monitors.iter().map(|m| m.1).collect();
    });
}

/// A share of `shared`, with `then` in use a moment later. From then on the
/// dialog waits for its answer.
fn shared_then(
    bus: &Bus,
    shared: &[(Monitor, &'static str)],
    then: &[(Monitor, &'static str)],
    change: impl FnOnce(&mut Options),
) -> (FakePortal, FakeShell, Backend) {
    let monitors: Vec<Monitor> = shared.iter().map(|m| m.0).collect();
    let portal = FakePortal::start(bus, &monitors);
    let shell = FakeShell::start_as(bus, false, |_| ());
    in_use(&shell, shared);
    let mut b = backend(bus, None, |o| {
        soon(o);
        change(o);
    });
    let nodes: Vec<u8> = monitors.iter().map(|m| m.node as u8).collect();
    assert_eq!(reds(&b.frames_soon()), nodes);
    assert_eq!(b.tokens.take_outgoing(), Some(Some("token-1".to_owned())));
    portal.with(|s| {
        s.dialog = Dialog::Wait;
        s.monitors = then.iter().map(|m| m.0).collect();
    });
    in_use(&shell, then);
    (portal, shell, b)
}

#[test]
fn a_monitor_that_is_unplugged_is_forgotten_until_it_is_back() {
    let Some(bus) = Bus::start() else { return };
    let (left, right) = ((LEFT, "l"), (RIGHT, "r"));
    let (portal, shell, mut b) = shared_then(&bus, &[left, right], &[left], |o| {
        o.restore_check_every = Duration::from_secs(1);
    });
    // The desktop would not take the token while the monitor is away: the
    // share isn't even closed to see whether it restores.
    let before = portal.with(|s| s.shares);
    wait_until("it is no longer captured", || reds(&b.frames()) == [41]);
    for _ in 0..30 {
        assert_eq!(reds(&b.frames()), [41]);
        assert!(b.tamper.poll().is_empty(), "nothing is wrong");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(portal.with(|s| s.shares) <= before + 1);
    assert_eq!(portal.with(|s| s.dialogs), 1, "nobody is asked");
    in_use(&shell, &[left, right]);
    portal.with(|s| s.monitors = vec![LEFT, RIGHT]);
    wait_until("it is captured again", || {
        reds(&b.frames_soon()) == [41, 42]
    });
    assert_eq!(portal.with(|s| s.dialogs), 1);
}

#[test]
fn a_monitor_plugged_in_is_asked_for_while_the_others_stay_shared() {
    let Some(bus) = Bus::start() else { return };
    let desktop = FakeNotifications::start(&bus);
    let (left, right) = ((LEFT, "l"), (RIGHT, "r"));
    let (portal, _shell, mut b) = shared_then(&bus, &[left], &[left, right], |_| ());
    portal.wait_for_dialog();
    let selected = portal.with(|s| s.selected.last().cloned()).unwrap();
    assert_eq!(selected.restore_token, None, "the token restores the first");
    let (left_out, _) = Notice::LeftOut.words();
    wait_until("they are told", || {
        desktop.headings().last() == Some(&left_out.to_owned())
    });
    // Until it is answered the first share goes on, and the new monitor
    // counts as failing.
    assert_eq!(reds(&b.frames()), [41]);
    assert_eq!(portal.open_sessions(), 2);
    assert!(captures_until_failing(&mut b));
    assert_eq!(b.tokens.take_outgoing(), None);

    portal.answer(true);
    wait_until("both are captured", || reds(&b.frames()) == [41, 42]);
    assert_eq!(b.tokens.take_outgoing(), Some(Some("token-2".to_owned())));
    wait_until("the first share is closed", || portal.open_sessions() == 1);
    wait_until("the notification goes", || {
        !desktop.with(|t| t.closed.is_empty())
    });
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(portal.with(|s| s.dialogs), 2, "nobody is asked again");
    assert_eq!(reds(&b.frames()), [41, 42]);
    assert!(!captures_until_failing(&mut b));
}

#[test]
fn a_question_outlives_the_share_beside_it() {
    let Some(bus) = Bus::start() else { return };
    let (left, right) = ((LEFT, "l"), (RIGHT, "r"));
    let (portal, _shell, mut b) = shared_then(&bus, &[left], &[left, right], |_| ());
    portal.wait_for_dialog();
    // The first share ends alone, as when the desktop locks.
    portal.with(|s| s.monitors = vec![LEFT]);
    *b.reading.ended.lock().unwrap() = Some("a lock".into());
    wait_until("the first is restored", || portal.with(|s| s.shares) >= 2);
    *b.reading.ended.lock().unwrap() = None;
    assert_eq!(reds(&b.frames_soon()), [41]);
    assert_eq!(portal.with(|s| s.dialogs), 2, "one question, still there");
    portal.with(|s| s.monitors = vec![LEFT, RIGHT]);
    portal.answer(true);
    wait_until("both are captured", || reds(&b.frames()) == [41, 42]);
}

#[test]
fn a_yes_to_the_second_share_outlives_the_first_one() {
    let Some(bus) = Bus::start() else { return };
    let (left, right) = ((LEFT, "l"), (RIGHT, "r"));
    let (portal, _shell, mut b) = shared_then(&bus, &[left], &[left, right], |_| ());
    portal.wait_for_dialog();
    let before = portal.with(|s| {
        s.slow_remote = Duration::from_secs(1);
        s.remotes
    });
    portal.answer(true);
    wait_until("the second is being opened", || {
        portal.with(|s| s.remotes) > before
    });
    portal.stop_the_first(1);
    wait_until("both are captured", || reds(&b.frames()) == [41, 42]);
    assert_eq!(b.tokens.take_outgoing(), Some(Some("token-2".to_owned())));
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(reds(&b.frames()), [41, 42]);
    assert_eq!(portal.with(|s| s.dialogs), 2, "nobody is asked again");
    assert_eq!(portal.open_sessions(), 1);
}

#[test]
fn a_yes_counts_before_the_end_of_the_first_share_that_came_along_with_it() {
    let Some(bus) = Bus::start() else { return };
    let (left, right) = ((LEFT, "l"), (RIGHT, "r"));
    let (portal, _shell, mut b) = shared_then(&bus, &[left], &[left, right], |_| ());
    portal.wait_for_dialog();
    let (shares, remotes) = portal.with(|s| (s.shares, s.remotes));
    // The backend looks each second whether the reader has ended, and is held
    // there until both are waiting for it.
    let held = b.reading.ended.lock().unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    portal.answer(true);
    wait_until("the desktop has the yes", || {
        portal.with(|s| s.remotes) > remotes
    });
    portal.stop_the_first(1);
    std::thread::sleep(Duration::from_millis(500));
    drop(held);
    wait_until("both are captured", || reds(&b.frames()) == [41, 42]);
    assert_eq!(b.tokens.take_outgoing(), Some(Some("token-2".to_owned())));
    assert_eq!(
        portal.with(|s| s.shares),
        shares + 1,
        "the first isn't restored"
    );
}

#[test]
fn time_behind_a_lock_does_not_bring_the_next_question_nearer() {
    const AGAIN: [Duration; 1] = [Duration::from_secs(6)];
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    let desk = Desk::start(&bus, false);
    let two = [(LEFT, "l"), (RIGHT, "r")];
    in_use(&desk.shell, &two[..1]);
    let mut b = desk.backend(&bus, None, |o| {
        soon(o);
        o.ask_again_after = &AGAIN;
    });
    assert_eq!(reds(&b.frames_soon()), [41]);
    portal.with(|s| s.dialog = Dialog::Wait);
    in_use(&desk.shell, &two);
    portal.wait_for_dialog();
    portal.answer(false);
    // The stand-in keeps the first share open behind the lock.
    desk.set(true);
    wait_until("the lock is seen", || desk.state.facts().locked());
    std::thread::sleep(Duration::from_secs(8));
    desk.set(false);
    wait_until("the unlock is seen", || !desk.state.facts().locked());
    let unlocked = Instant::now();
    portal.wait_for_dialog();
    let after = unlocked.elapsed();
    assert!(after > Duration::from_secs(2), "asked {after:?} after it");
}

#[test]
fn a_monitor_the_member_will_not_share_costs_the_others_nothing() {
    let Some(bus) = Bus::start() else { return };
    let (left, right) = ((LEFT, "l"), (RIGHT, "r"));
    let (portal, shell, mut b) = shared_then(&bus, &[left], &[left, right], |_| ());
    let stays = |b: &mut Backend| {
        for _ in 0..30 {
            assert_eq!(reds(&b.frames()), [41]);
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(b.capture.permission_state(), PermissionState::Granted);
        assert_eq!(b.tokens.take_outgoing(), None, "the token is kept");
        wait_until("one share is open", || portal.open_sessions() == 1);
    };
    portal.wait_for_dialog();
    portal.answer(false);
    stays(&mut b);
    assert_eq!(portal.with(|s| s.dialogs), 2, "not asked again so soon");

    // The need is over, and a new one begins. This time they agree, and
    // choose the same monitor again.
    in_use(&shell, &[left]);
    std::thread::sleep(Duration::from_secs(2));
    in_use(&shell, &[left, right]);
    portal.with(|s| s.monitors = vec![LEFT]);
    portal.wait_for_dialog();
    portal.answer(true);
    stays(&mut b);
    // The token still brings the first one back.
    portal.stop_sharing();
    wait_until("the first token is used", || {
        portal.with(|s| s.selected.last().unwrap().restore_token.clone())
            == Some("token-1".to_owned())
    });
    assert_eq!(reds(&b.frames_soon()), [41]);
}

#[test]
fn a_second_share_that_is_not_remembered_leaves_the_first_ones_token() {
    let Some(bus) = Bus::start() else { return };
    let (left, right) = ((LEFT, "l"), (RIGHT, "r"));
    let (portal, _shell, mut b) = shared_then(&bus, &[left], &[left, right], |_| ());
    portal.wait_for_dialog();
    portal.with(|s| s.version = 3);
    portal.answer(true);
    wait_until("both are captured", || reds(&b.frames()) == [41, 42]);
    assert_eq!(b.tokens.take_outgoing(), None);
    assert_eq!(b.tokens.current().flatten(), Some("token-1".to_owned()));
}

#[test]
fn a_monitor_in_the_place_of_a_shared_one_is_not_taken_for_it() {
    let Some(bus) = Bus::start() else { return };
    let (left, right, other) = ((LEFT, "l"), (RIGHT, "r"), (OTHER, "o"));
    let (portal, _shell, mut b) = shared_then(&bus, &[left, right], &[left, other], |_| ());
    portal.wait_for_dialog();
    // The last picture of the one that is gone is not handed out.
    assert_eq!(reds(&b.frames()), [41]);
    assert!(captures_until_failing(&mut b));
    portal.answer(true);
    wait_until("the other one is captured", || {
        reds(&b.frames()) == [41, 43]
    });
}

#[test]
fn a_share_none_of_whose_monitors_is_left_is_made_again() {
    let Some(bus) = Bus::start() else { return };
    let (right, other) = ((RIGHT, "r"), (OTHER, "o"));
    let (portal, _shell, mut b) = shared_then(&bus, &[right], &[other], |_| ());
    // GNOME refuses such a token.
    portal.with(|s| s.valid_tokens.clear());
    portal.wait_for_dialog();
    let used = portal.with(|s| s.selected.last().unwrap().restore_token.clone());
    assert_eq!(used, Some("token-1".to_owned()), "the token's rules apply");
    fails_with(&mut b, ASKING_AFTER_CHANGE);
    portal.answer(true);
    assert_eq!(reds(&b.frames_soon()), [43]);
    let signals = b.tamper.poll();
    assert!(!signals.contains(&TamperSignal::WaylandTokenLost));
}

#[test]
fn one_stream_that_stops_has_the_share_made_again_once() {
    let Some(bus) = Bus::start() else { return };
    let (left, right) = ((LEFT, "l"), (RIGHT, "r"));
    let both = [left, right];
    let (portal, _shell, mut b) = shared_then(&bus, &both, &both, |_| ());
    b.reading.dark.lock().unwrap().push(42);
    b.reading.stalled.lock().unwrap().push(42);
    wait_until("the share is made again", || portal.with(|s| s.shares) == 2);
    assert_eq!(b.capture.permission_state(), PermissionState::Granted);
    // It didn't help. The other monitor isn't made to pay for it.
    b.frames_soon();
    for _ in 0..40 {
        assert_eq!(reds(&b.frames()), [41]);
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(portal.with(|s| s.shares), 2);
    assert_eq!(portal.with(|s| s.dialogs), 1);
    assert!(captures_until_failing(&mut b), "it is reported");
}

// ---- What the member is told ----

#[test]
fn the_member_is_told_what_the_dialog_is() {
    let Some(bus) = Bus::start() else { return };
    let desktop = FakeNotifications::start(&bus);
    let portal = FakePortal::start(&bus, &[LEFT]);
    let shell = FakeShell::start_as(&bus, false, |s| s.monitors = vec![LEFT.position]);
    portal.with(|s| s.dialog = Dialog::Wait);
    let mut b = backend(&bus, None, soon);
    portal.wait_for_dialog();
    let (asking, _) = Notice::Asking.words();
    wait_until("they are told", || desktop.headings() == [asking]);
    portal.answer(true);
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    wait_until("it is taken away", || desktop.with(|t| t.closed == [1]));

    // One screen of two is shared: said once, however often it is seen.
    shell.with(|s| s.monitors.push(RIGHT.position));
    let (left_out, _) = Notice::LeftOut.words();
    wait_until("a monitor is left out", || {
        desktop.headings() == [asking, left_out]
    });
    std::thread::sleep(LOOKED_AGAIN);

    // The approval is lost.
    portal.with(|s| s.valid_tokens.clear());
    portal.stop_sharing();
    let (again, _) = Notice::AskingAgain.words();
    wait_until("the desktop asks again", || desktop.headings().len() == 3);
    // In the place of the one before, though that question is still open.
    assert_eq!(desktop.with(|t| t.shown[2].clone()), (again.to_owned(), 2));
}

/// A desktop that can't ask is not announced to be asking.
#[test]
fn the_member_is_told_of_no_dialog_that_does_not_come() {
    let Some(bus) = Bus::start() else { return };
    let desktop = FakeNotifications::start(&bus);
    let mut b = backend(&bus, None, |o| {
        o.capture_retries_after = Duration::from_millis(100);
    });
    for _ in 0..3 {
        fails_with(&mut b, "no screen-cast portal");
        std::thread::sleep(Duration::from_millis(300));
    }
    assert!(desktop.headings().is_empty(), "{:?}", desktop.headings());
    // Once it can, they are.
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| s.dialog = Dialog::Wait);
    let _ = b.capture.capture_all_displays();
    portal.wait_for_dialog();
    let (asking, _) = Notice::Asking.words();
    wait_until("they are told", || desktop.headings() == [asking]);
}

/// The agent has a second and a half to end, and the share is closed in it.
#[test]
fn notifications_that_hang_do_not_hold_up_the_end() {
    let Some(bus) = Bus::start() else { return };
    let desktop = FakeNotifications::start(&bus);
    let portal = FakePortal::start(&bus, &[LEFT]);
    let shell = FakeShell::start_as(&bus, false, |s| {
        s.monitors = vec![LEFT.position, RIGHT.position];
    });
    portal.with(|s| {
        s.valid_tokens.insert("held".to_owned());
        s.dialog = Dialog::Wait;
    });
    let ends_soon = |b: Backend| {
        let started = Instant::now();
        drop(b);
        let took = started.elapsed();
        assert!(took < Duration::from_millis(1000), "{took:?}");
    };
    let (left_out, _) = Notice::LeftOut.words();

    // A monitor is left out from the start.
    desktop.with(|t| t.hangs = true);
    let b = backend(&bus, Some("held"), soon);
    wait_until("they are told", || desktop.headings() == [left_out]);
    ends_soon(b);
    assert_eq!(portal.with(|s| s.closed), 1);

    // It is plugged in later.
    shell.with(|s| {
        s.monitors.pop();
    });
    let mut b = backend(&bus, Some("token-1"), soon);
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    shell.with(|s| s.monitors.push(RIGHT.position));
    wait_until("they are told", || desktop.headings().len() == 2);
    ends_soon(b);
    assert_eq!(portal.with(|s| s.closed), 2);

    // The one about the dialog is being taken away.
    desktop.with(|t| t.hangs = false);
    portal.with(|s| s.dialog = Dialog::Wait);
    let b = backend(&bus, None, soon);
    portal.wait_for_dialog();
    wait_until("they are told", || desktop.headings().len() == 3);
    // Until its number is known.
    std::thread::sleep(Duration::from_millis(100));
    desktop.with(|t| t.hangs = true);
    portal.answer(true);
    wait_until("it is taken away", || desktop.with(|t| t.closed == [3]));
    ends_soon(b);
}

// ---- The helper process ----

/// Whether `pid` still runs (one that has ended and waits to be collected
/// doesn't).
fn runs(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
        s.rsplit(')')
            .next()
            .is_some_and(|rest| !rest.trim_start().starts_with('Z'))
    })
}

fn signal(pid: u32, signal: i32) {
    // SAFETY: a signal to a process of this test's own.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, signal) }, 0);
}

/// Whether every thread of `pid` is stopped: on a busy computer that comes a
/// moment after the signal, one by one.
fn all_stopped(pid: u32) -> bool {
    let tasks = std::fs::read_dir(format!("/proc/{pid}/task")).expect("its threads");
    tasks.flatten().all(|t| {
        std::fs::read_to_string(t.path().join("stat")).is_ok_and(|s| {
            s.rsplit(')')
                .next()
                .is_some_and(|rest| rest.trim_start().starts_with('T'))
        })
    })
}

/// Capture until it fails for the reason a test wants, and return that.
fn fails_with(b: &mut Backend, words: &str) {
    wait_until(&format!("a capture fails with {words:?}"), || {
        matches!(
            b.capture.capture_all_displays(),
            Err(PlatformError::Unavailable(why)) if why.contains(words)
        )
    });
}

/// A program in the helper's place.
fn instead(o: &mut Options, shell_script: &str) {
    o.helper.program = "/bin/sh".into();
    o.helper.args = vec!["-c".into(), shell_script.into()];
}

#[test]
fn the_portal_is_asked_by_another_process_that_ends_with_the_share() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| {
        s.valid_tokens.insert("a-secret-token".to_owned());
    });
    let mut b = backend(&bus, Some("a-secret-token"), |_| ());
    b.wait_for(PermissionState::Granted);
    assert_eq!(reds(&b.frames()), vec![41]);
    let helper = portal.with(|s| s.callers.clone());
    assert_eq!(helper.len(), 1);
    assert_ne!(helper[0], std::process::id());
    assert!(runs(helper[0]));
    // What every program of the member's can read of it: no token, the
    // one it was given nor the one it got.
    for file in ["cmdline", "environ"] {
        let seen = std::fs::read(format!("/proc/{}/{file}", helper[0])).expect(file);
        assert!(!seen.is_empty());
        let seen = String::from_utf8_lossy(&seen);
        assert!(!seen.contains("a-secret-token") && !seen.contains("token-1"));
    }
    drop(b);
    assert!(!runs(helper[0]));
    assert_eq!(portal.with(|s| (s.closed, s.left)), (1, 0));
}

#[test]
fn a_helper_that_cannot_be_started_or_does_nothing_is_a_share_that_failed() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    for (program, words) in [
        ("/nonexistent/faro-agent", "helper can't be started"),
        ("/bin/true", "helper"),
    ] {
        let mut b = backend(&bus, Some("kept"), |o| {
            o.helper.program = program.into();
            o.helper.args.clear();
        });
        fails_with(&mut b, words);
        assert_eq!(b.capture.permission_state(), PermissionState::NotDetermined);
        assert_eq!(b.tokens.take_outgoing(), None, "the token is kept");
        assert!(b.tamper.poll().is_empty());
    }
    assert!(portal.with(|s| s.callers.is_empty()));
}

#[test]
fn a_helper_that_dies_while_the_share_is_open_is_a_share_that_ended() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    let mut b = backend(&bus, None, |_| ());
    b.wait_for(PermissionState::Granted);
    assert_eq!(reds(&b.frames()), vec![41]);
    // Restored by the token: nobody would answer a dialog.
    portal.with(|s| s.dialog = Dialog::Wait);
    signal(portal.with(|s| s.callers[0]), libc::SIGKILL);
    wait_until("the share is made again", || portal.with(|s| s.shares) == 2);
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    assert_eq!(portal.with(|s| s.dialogs), 1, "only the first time");
    assert_eq!(b.capture.permission_state(), PermissionState::Granted);
    assert!(b.tamper.poll().is_empty());
    wait_until("the first session is gone", || portal.open_sessions() == 1);
}

#[test]
fn a_helper_that_says_nonsense_is_a_share_that_failed() {
    let Some(bus) = Bus::start() else { return };
    let long = "head -c 100000 /dev/zero >&0";
    for (script, words) in [
        // Not a message.
        ("printf garbage >&0; exec sleep 60", "makes no sense"),
        // Longer than any message; whether it arrives as one packet or as
        // several is `head`'s business.
        (long, "helper"),
        // The end of a share there never was; a share with no connection
        // to read it from; the dialog twice.
        ("printf '\\004\\001' >&0; exec sleep 60", "out of turn"),
        (
            "printf '\\001\\005\\000\\000\\000' >&0; printf '\\002\\000' >&0; exec sleep 60",
            "out of turn",
        ),
        (
            "printf '\\001\\005\\000\\000\\000' >&0; printf '\\001\\005\\000\\000\\000' >&0; exec sleep 60",
            "out of turn",
        ),
    ] {
        let mut b = backend(&bus, Some("kept"), |o| instead(o, script));
        fails_with(&mut b, words);
        assert_eq!(b.reading.opened.load(Ordering::SeqCst), 0, "{script}");
        assert_eq!(b.capture.permission_state(), PermissionState::NotDetermined);
        assert_eq!(b.tokens.take_outgoing(), None, "{script}");
    }
    // Approved, and then no share.
    let script = "printf '\\001\\005\\000\\000\\000' >&0; printf '\\005\\001\\001\\000t' >&0; \
                  printf '\\002\\000' >&0; exec sleep 60";
    let mut b = backend(&bus, Some("kept"), |o| instead(o, script));
    fails_with(&mut b, "no PipeWire connection");
    assert_eq!(b.reading.opened.load(Ordering::SeqCst), 0);
}

#[test]
fn a_helper_that_never_answers_is_given_up() {
    let Some(bus) = Bus::start() else { return };
    let mut b = backend(&bus, Some("kept"), |o| {
        instead(o, "exec sleep 60");
        o.helper.setup_limit = Duration::from_millis(500);
    });
    // The first capture waits for a restore, as always, and no longer.
    let started = Instant::now();
    fails_with(&mut b, "did not answer in time");
    assert!(started.elapsed() < Duration::from_secs(6));
    assert_eq!(b.capture.permission_state(), PermissionState::NotDetermined);
    assert!(b.tamper.poll().is_empty(), "nobody was asked anything");

    // One that is still within its time doesn't hold up the agent's end.
    let b = backend(&bus, Some("kept"), |o| instead(o, "exec sleep 60"));
    std::thread::sleep(Duration::from_millis(300));
    let started = Instant::now();
    drop(b);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_helper_that_hangs_does_not_hold_up_the_end() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    let mut b = backend(&bus, None, |_| ());
    // Granted is said before the share is open.
    assert_eq!(reds(&b.frames_soon()), vec![41]);
    let helper = portal.with(|s| s.callers[0]);
    signal(helper, libc::SIGSTOP);
    wait_until("each of its threads has stopped", || all_stopped(helper));
    // Captures don't need it.
    assert_eq!(reds(&b.frames()), vec![41]);
    let started = Instant::now();
    drop(b);
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(!runs(helper));
    wait_until("the session is gone", || portal.open_sessions() == 0);
    assert_eq!(portal.with(|s| (s.closed, s.left)), (0, 1));
}

#[test]
fn stopping_while_the_dialog_shows_takes_the_dialog_away() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    portal.with(|s| s.dialog = Dialog::Wait);
    let b = backend(&bus, None, |_| ());
    portal.wait_for_dialog();
    let helper = portal.with(|s| s.callers[0]);
    drop(b);
    assert!(!runs(helper));
    wait_until("the session is gone", || portal.open_sessions() == 0);
}

const AGENT_BUS: &str = "FARO_TEST_AGENT_BUS";
/// What the agent to be killed says when it has its share.
const SHARE_IS_OPEN: &str = "the share is open";

/// Not a test: the agent that
/// `an_agent_that_is_killed_leaves_no_helper_and_no_share` kills.
#[test]
#[ignore = "the process of an agent to be killed"]
fn agent_to_be_killed() {
    let Ok(address) = std::env::var(AGENT_BUS) else {
        return;
    };
    let tokens = RestoreTokens::new();
    tokens.service_said(None);
    let _agent = agent_capture(
        tokens,
        Options {
            bus_address: Some(address),
            helper: portal_helper(),
            reader: Box::new(|_, nodes| {
                // Not `println!`, which the test harness keeps to itself.
                writeln!(std::io::stdout(), "{SHARE_IS_OPEN}").expect("say so");
                Ok(Box::new(FakeReader {
                    nodes: nodes.to_vec(),
                    reading: Arc::default(),
                }) as Box<dyn FrameReader>)
            }),
            ..Options::default()
        },
    );
    std::thread::sleep(Duration::from_secs(60));
}

/// Has a stopped helper run on when a test is over, also one that failed: it
/// then ends by itself, as its channel has.
struct RunsOn(u32);

impl Drop for RunsOn {
    fn drop(&mut self) {
        // SAFETY: a plain call. Mostly there is no such process any more.
        unsafe { libc::kill(self.0 as libc::pid_t, libc::SIGCONT) };
    }
}

/// However the helper hears of it: the kernel closes the dead agent's end of
/// the channel and kills the helper, in no fixed order. When the channel ends
/// first, the helper may get to close an open share itself.
///
/// Each way is also tested alone. A helper that hangs can't act on the end of
/// its channel, so only the kernel's kill (`PR_SET_PDEATHSIG`) ends it: that
/// is here. `a_helper_whose_channel_ends_closes_an_open_share_and_ends` has
/// the channel without the kill.
#[test]
fn an_agent_that_is_killed_leaves_no_helper_and_no_share() {
    let Some(bus) = Bus::start() else { return };
    // With the share open and with the dialog still showing, each with a
    // helper that runs and with one that hangs.
    for (open, hangs) in [(true, false), (false, false), (true, true), (false, true)] {
        let portal = FakePortal::start(&bus, &[LEFT]);
        if !open {
            portal.with(|s| s.dialog = Dialog::Wait);
        }
        let mut command = Command::new(std::env::current_exe().expect("this program"));
        common::die_with_the_test(&mut command);
        let mut agent = command
            .args(["--ignored", "--exact", "agent_to_be_killed"])
            .env(AGENT_BUS, &bus.address)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("an agent");
        let said = BufReader::new(agent.stdout.take().expect("its output"));
        if open {
            // Until the agent has it, the helper would still be making it.
            let mut lines = said.lines().map_while(Result::ok);
            assert!(lines.any(|l| l.contains(SHARE_IS_OPEN)), "no share");
        } else {
            portal.wait_for_dialog();
        }
        let helper = portal.with(|s| s.callers[0]);
        assert_ne!(helper, agent.id());
        assert!(runs(helper));
        let _runs_on = hangs.then(|| RunsOn(helper));
        if hangs {
            signal(helper, libc::SIGSTOP);
            wait_until("each of its threads has stopped", || all_stopped(helper));
        }
        agent.kill().expect("kill the agent");
        agent.wait().expect("the agent's end");
        wait_until("the helper is gone", || !runs(helper));
        wait_until("the session is gone", || portal.open_sessions() == 0);
        let (closed, left) = portal.with(|s| (s.closed, s.left));
        if open && !hangs {
            assert_eq!(closed + left, 1, "it ended once, in one of the two ways");
        } else {
            // A helper that hangs, or still waits for the person, says
            // nothing more to the portal: its leaving ends the session.
            let ended = (closed, left);
            assert_eq!(ended, (0, 1), "open: {open}, hangs: {hangs}");
        }
    }
}

/// The helper ends with its channel, also when nothing kills it, and doesn't
/// leave an open share for the bus to end.
#[test]
fn a_helper_whose_channel_ends_closes_an_open_share_and_ends() {
    let Some(bus) = Bus::start() else { return };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let _inside = rt.enter();
    for open in [true, false] {
        let portal = FakePortal::start(&bus, &[LEFT]);
        if !open {
            portal.with(|s| s.dialog = Dialog::Wait);
        }
        let helper = portal_helper();
        let (ours, theirs) = channel::pair().expect("a channel");
        let ours = Channel::new(ours).expect("the agent's end");
        // Started by hand, so that the end of the channel is all it hears.
        let mut command = Command::new(&helper.program);
        common::die_with_the_test(&mut command);
        let mut running = command
            .args(&helper.args)
            .env("DBUS_SESSION_BUS_ADDRESS", &bus.address)
            .stdin(Stdio::from(theirs))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the helper");
        // It has its own copy.
        drop(command);
        let order = Order::Share {
            token: None,
            portal: helper
                .portal
                .iter()
                .map(|p| p.to_str().expect("a path").to_owned())
                .collect(),
        };
        ours.send(&order.encode(), None).expect("the order");
        if open {
            let shared = async {
                while let Some(packet) = ours.recv().await.expect("the helper's word") {
                    if let Some(News::Shared { .. }) = News::decode(&packet.bytes) {
                        return true;
                    }
                }
                false
            };
            let shared =
                rt.block_on(async { tokio::time::timeout(Duration::from_secs(20), shared).await });
            assert_eq!(shared, Ok(true), "the share opens");
        } else {
            portal.wait_for_dialog();
        }
        drop(ours);
        wait_until("the helper is gone", || {
            running.try_wait().expect("its end").is_some()
        });
        wait_until("the session is gone", || portal.open_sessions() == 0);
        let ended = if open { (1, 0) } else { (0, 1) };
        assert_eq!(portal.with(|s| (s.closed, s.left)), ended, "open: {open}");
    }
}

#[test]
fn a_program_that_is_not_the_agent_gets_nothing_from_the_helper() {
    let Some(bus) = Bus::start() else { return };
    let portal = FakePortal::start(&bus, &[LEFT]);
    let helper = portal_helper();
    let status = Command::new(&helper.program)
        .args(&helper.args)
        .env("DBUS_SESSION_BUS_ADDRESS", &bus.address)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("the helper");
    assert!(status.success(), "the test around it passes");
    assert!(
        portal.with(|s| s.callers.is_empty()),
        "the portal is not asked"
    );
}
