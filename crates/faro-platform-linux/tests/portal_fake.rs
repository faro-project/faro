//! The screen-cast backend against a stand-in portal on a private session
//! bus (LINUX.md §6.2, §6.5; task T11a): the conversation, the restore
//! token, and what the agent reports when sharing is declined, lost or
//! stopped, and when the helper process that talks to the portal fails.
//! The helper is real: this test program, started again
//! ([`portal_share_helper`]). The monitors' pictures come from a stand-in
//! reader here; `tests/pipewire_stream.rs` tests the real one.

#![cfg(target_os = "linux")]

mod common;

use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::dbus::{portal_helper, wait_until, Bus, Dialog, FakePortal, Monitor, Stranger};
use common::shell::{FakeShell, Impostor, MUTTER_NAMES};
use faro_platform::{
    Frame, PermissionState, PlatformError, RestoreTokens, ScreenCapture, TamperSignal,
    TamperSignals, DISPLAY_FAIL_AFTER,
};
use faro_platform_linux::pixels::Scaled;
use faro_platform_linux::portal::{
    agent_capture, proto, FrameReader, Options, Outputs, PortalCapture, PortalTamper,
};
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
    /// Why the readers have ended, if they have.
    ended: Mutex<Option<String>>,
}

struct FakeReader {
    nodes: Vec<u32>,
    reading: Arc<Reading>,
}

impl FrameReader for FakeReader {
    fn frames(&self) -> Vec<Result<Scaled, String>> {
        let dark = self.reading.dark.lock().unwrap();
        self.nodes
            .iter()
            .map(|node| {
                if dark.contains(node) {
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
        token_lost_after: Duration::from_millis(300),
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

    portal.answer(true);
    b.wait_for(PermissionState::Granted);
    assert_eq!(reds(&b.frames()), vec![41]);
    assert_eq!(b.tokens.take_outgoing(), Some(Some("token-1".to_owned())));
    assert!(b.tamper.poll().is_empty());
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
                    consecutive_failures: DISPLAY_FAIL_AFTER
                }]
            );
        }
    }
    // Every monitor dark is a failed capture, not an empty one.
    b.reading.dark.lock().unwrap().push(41);
    assert!(matches!(
        b.capture.capture_all_displays(),
        Err(PlatformError::Os(_))
    ));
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
    // The service hasn't said yet: the portal is not asked.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(portal.with(|s| s.selected.len()), 0);
    tokens.service_said(Some("held".to_owned()));
    wait_until("the share is restored", || {
        capture.permission_state() == PermissionState::Granted
    });
    assert_eq!(portal.with(|s| s.dialogs), 0);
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
            "printf '\\001' >&0; printf '\\002\\000\\000' >&0; exec sleep 60",
            "no PipeWire connection",
        ),
        (
            "printf '\\001' >&0; printf '\\001' >&0; exec sleep 60",
            "out of turn",
        ),
    ] {
        let mut b = backend(&bus, Some("kept"), |o| instead(o, script));
        fails_with(&mut b, words);
        assert_eq!(b.reading.opened.load(Ordering::SeqCst), 0, "{script}");
        assert_eq!(b.capture.permission_state(), PermissionState::NotDetermined);
        assert_eq!(b.tokens.take_outgoing(), None, "{script}");
    }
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
    b.wait_for(PermissionState::Granted);
    let helper = portal.with(|s| s.callers[0]);
    signal(helper, libc::SIGSTOP);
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

#[test]
fn an_agent_that_is_killed_leaves_no_helper_and_no_share() {
    let Some(bus) = Bus::start() else { return };
    // With the share open, and with the dialog still showing.
    for dialog in [Dialog::Approve, Dialog::Wait] {
        let portal = FakePortal::start(&bus, &[LEFT]);
        portal.with(|s| s.dialog = dialog);
        let mut command = Command::new(std::env::current_exe().expect("this program"));
        common::die_with_the_test(&mut command);
        let mut agent = command
            .args(["--ignored", "--exact", "agent_to_be_killed"])
            .env(AGENT_BUS, &bus.address)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an agent");
        wait_until("the agent has asked", || {
            portal.with(|s| s.shares + s.dialogs) > 0
        });
        let helper = portal.with(|s| s.callers[0]);
        assert_ne!(helper, agent.id());
        assert!(runs(helper));
        agent.kill().expect("kill the agent");
        agent.wait().expect("the agent's end");
        wait_until("the helper is gone", || !runs(helper));
        wait_until("the session is gone", || portal.open_sessions() == 0);
        assert_eq!(portal.with(|s| s.closed), 0, "nobody was left to close it");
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
