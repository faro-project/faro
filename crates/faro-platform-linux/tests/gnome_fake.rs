//! The GNOME backend for the app in front (`faro_platform_linux::gnome`)
//! against a stand-in for GNOME Shell with Faro's extension, on a private
//! session bus. The real extension in a real shell is tried by hand
//! (docs/LINUX.md §19).
#![cfg(target_os = "linux")]

mod common;

use std::time::Duration;

use common::dbus::{wait_until, Bus, Stranger};
use common::lock::Lock;
use common::login1::{FakeLogind, Session};
use common::shell::{FakeShell, Impostor};
use faro_platform::{ForegroundInfo, TamperSignal, TamperSignals};
use faro_platform_linux::gnome::{self, agent_foreground, GnomeForeground, GnomeTamper, Options};
use faro_platform_linux::layout::{GNOME_EXTENSION_DIR, SHELL_INTERFACE};
use faro_platform_linux::session::{self, LogindSessionState};
use faro_platform_linux::xdg::apps::DesktopFiles;

const OFF_AFTER: Duration = Duration::from_millis(300);
const SILENT_AFTER: Duration = Duration::from_millis(1500);

/// The backend's settings, with short waits, believing this test program to
/// be GNOME Shell (the stand-in runs in it).
fn options(bus: &Bus) -> Options {
    Options {
        bus_address: Some(bus.lasting_address()),
        shell_programs: vec![std::env::current_exe().expect("this program")],
        off_after: OFF_AFTER,
        silent_after: SILENT_AFTER,
        look_again: Duration::from_millis(200),
        // The stand-in's words, not what this computer has installed.
        desktop_files: DesktopFiles::in_dirs([]),
        ..Options::default()
    }
}

fn backend(bus: &Bus) -> (GnomeForeground, GnomeTamper) {
    agent_foreground(options(bus))
}

fn revoked(permission: &str) -> TamperSignal {
    TamperSignal::PermissionRevoked {
        permission: permission.into(),
        never_granted: false,
    }
}

/// The first signals to come, and none after them.
fn reported(tamper: &mut GnomeTamper) -> Vec<TamperSignal> {
    let mut signals = Vec::new();
    wait_until("something is reported", || {
        signals.extend(tamper.poll());
        !signals.is_empty()
    });
    settle();
    signals.extend(tamper.poll());
    signals
}

/// What is said to be back, once anything is.
fn said_back(tamper: &mut GnomeTamper) -> Vec<TamperSignal> {
    let mut back = Vec::new();
    wait_until("something is back", || {
        back.extend(tamper.poll_restored());
        !back.is_empty()
    });
    back
}

/// What a new agent says once the extension has answered it: the one before
/// it may have reported either.
fn first_word(tamper: &mut GnomeTamper) {
    let both = ["gnome_shell_extension", "gnome_shell_extension_unavailable"];
    assert_eq!(said_back(tamper), both.map(revoked));
}

fn me() -> String {
    let exe = std::env::current_exe().expect("this program");
    exe.file_name().unwrap().to_string_lossy().into_owned()
}

fn title(f: &GnomeForeground) -> Option<String> {
    f.window_title()
}

/// Long enough for a wrong signal to have come if it were going to.
fn settle() {
    std::thread::sleep(OFF_AFTER * 3);
}

#[test]
fn the_window_in_front_is_followed() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, true, true);
    shell.focus(
        "org.gnome.Nautilus",
        "Files",
        "Documents",
        std::process::id(),
    );
    let (front, mut tamper) = backend(&bus);
    wait_until("the first window is known", || title(&front).is_some());
    assert_eq!(title(&front).as_deref(), Some("Documents"));
    let app = front.active_app().expect("an app");
    // The id is the file the window's process runs, not what it says.
    assert_eq!(app.id, me());
    assert_eq!(app.name.as_deref(), Some("Files"));
    // It was on already: nothing asked the shell to switch it on.
    assert_eq!(shell.with(|s| s.enable_calls), 0);

    // Another window, of a process that can't be read: its app id, in small
    // letters.
    shell.focus("org.mozilla.firefox", "", "Example Domain", 0);
    wait_until("the second window is known", || {
        title(&front).as_deref() == Some("Example Domain")
    });
    let app = front.active_app().expect("an app");
    assert_eq!(app.id, "org.mozilla.firefox");
    assert_eq!(app.name.as_deref(), Some("org.mozilla.firefox"));

    // The desktop itself in front: no app, no title.
    shell.focus("", "", "", 0);
    wait_until("no window is in front", || title(&front).is_none());
    assert_eq!(front.active_app(), None);
    assert!(tamper.poll().is_empty());
}

/// The shell normally switches the extension off behind a lock. One that
/// still speaks, or whose last word is still there, is not passed on.
#[test]
fn behind_a_lock_there_is_no_app() {
    let (Some(bus), Some(lock)) = (Bus::start(), Lock::start()) else {
        return;
    };
    let shell = FakeShell::start(&bus, true, true);
    shell.focus("zenity", "", "Shopping list", 0);
    let (front, _tamper) = agent_foreground(Options {
        facts: lock.facts(),
        ..options(&bus)
    });
    wait_until("the window is known", || title(&front).is_some());
    lock.set(true);
    assert_eq!((front.active_app(), title(&front)), (None, None));
    shell.focus("zenity", "", "Another list", 0);
    settle();
    assert_eq!((front.active_app(), title(&front)), (None, None));
    // A false one, once the service doesn't believe it.
    lock.is_not_believed();
    assert_eq!(front.active_app().expect("an app").id, "zenity");
    assert_eq!(title(&front).as_deref(), Some("Another list"));
    lock.set(false);
    assert_eq!(title(&front).as_deref(), Some("Another list"));

    // The app and the title are of one window, also when another comes to
    // the front between the two questions.
    assert_eq!(front.active_app().expect("an app").id, "zenity");
    shell.focus("org.example.Mail", "", "Inbox", 0);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(title(&front).as_deref(), Some("Another list"));
    wait_until("the second window is known", || {
        title(&front).as_deref() == Some("Inbox")
    });
    assert_eq!(front.active_app().expect("an app").id, "org.example.mail");
}

#[test]
fn an_extension_that_is_off_is_switched_on_at_the_start() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, true, false);
    shell.focus("zenity", "", "Shopping list", 0);
    let (front, mut tamper) = backend(&bus);
    wait_until("the window is known", || title(&front).is_some());
    assert_eq!(shell.with(|s| s.enable_calls), 1);
    settle();
    assert!(tamper.poll().is_empty());
}

#[test]
fn turning_it_off_is_reported_once_and_it_is_not_switched_back_on() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, true, true);
    shell.focus("zenity", "", "Shopping list", 0);
    let (front, mut tamper) = backend(&bus);
    wait_until("the window is known", || title(&front).is_some());
    first_word(&mut tamper);

    shell.turn_off();
    wait_until("the window is forgotten", || title(&front).is_none());
    assert_eq!(front.active_app(), None);
    assert_eq!(reported(&mut tamper), [revoked("gnome_shell_extension")]);
    assert_eq!(tamper.poll_restored(), []);
    // The member's choice stands: the agent doesn't switch it back on.
    assert_eq!(shell.with(|s| s.enable_calls), 0);

    // On again, the window is followed again; off again is a new report.
    shell.turn_on();
    wait_until("the window is known again", || title(&front).is_some());
    assert_eq!(said_back(&mut tamper), [revoked("gnome_shell_extension")]);
    settle();
    assert_eq!(tamper.poll_restored(), [], "said once");
    shell.turn_off();
    wait_until("it is reported again", || !tamper.poll().is_empty());
    assert_eq!(tamper.poll_restored(), []);
}

#[test]
fn an_extension_the_shell_has_never_seen_is_not_reported() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, false, false);
    let (front, mut tamper) = backend(&bus);
    settle();
    assert_eq!(title(&front), None);
    assert!(tamper.poll().is_empty());
    assert_eq!(shell.with(|s| s.enable_calls), 0, "nothing to switch on");
    // The shell was still loading its extensions.
    shell.focus("zenity", "", "Shopping list", 0);
    shell.with(|s| s.known = true);
    wait_until("the window is known", || title(&front).is_some());
    assert_eq!(shell.with(|s| s.enable_calls), 1);
}

#[test]
fn a_shell_that_is_still_starting_is_asked_again() {
    for hangs in [false, true] {
        let Some(bus) = Bus::start() else { return };
        let shell = FakeShell::start_as(&bus, false, |s| {
            s.starting = !hangs;
            s.hangs = hangs;
        });
        shell.focus("zenity", "", "Shopping list", 0);
        let (front, mut tamper) = backend(&bus);
        settle();
        assert_eq!(shell.with(|s| s.enable_calls), 0);
        shell.with(|s| {
            s.starting = false;
            s.hangs = false;
        });
        wait_until("the window is known", || title(&front).is_some());
        assert_eq!(shell.with(|s| s.enable_calls), 1);
        assert!(tamper.poll().is_empty());
        // Once in the agent's life: from here on it is the member's choice.
        shell.turn_off();
        assert_eq!(reported(&mut tamper), [revoked("gnome_shell_extension")]);
        assert_eq!(shell.with(|s| s.enable_calls), 1);
    }
}

/// Logind and the shell say that the screen is locked, or the shell alone, as the agent hears it
/// from [`LogindSessionState`].
#[test]
fn a_lock_is_not_the_extension_turned_off() {
    let (Some(bus), Some(system)) = (Bus::start(), Bus::start()) else {
        return;
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let logind = rt.block_on(async {
        let l = FakeLogind::start(&system.address).await;
        l.already(Session::new("c1", 1000, "member", "wayland"));
        l
    });
    let hint = |locked: bool| {
        rt.block_on(logind.change("c1", &[("LockedHint", locked.into())]));
    };
    for enabled_untold in [false, true] {
        let shell = FakeShell::start_as(&bus, true, |s| s.enabled_untold = enabled_untold);
        shell.focus("zenity", "", "Shopping list", 0);
        let me = vec![std::env::current_exe().expect("this program")];
        let state = LogindSessionState::start(
            "c1",
            session::Options {
                system_address: Some(system.address.clone()),
                session_address: Some(bus.address.clone()),
                poll: Duration::from_millis(20),
                ..session::Options::new(session::Desktop::Gnome(me))
            },
        )
        .expect("a session");
        let facts = state.facts();
        let (front, mut tamper) = agent_foreground(Options {
            facts: facts.clone(),
            ..options(&bus)
        });
        wait_until("the window is known", || title(&front).is_some());
        first_word(&mut tamper);
        for _ in 0..2 {
            hint(true);
            shell.lock();
            wait_until("the window is forgotten", || title(&front).is_none());
            wait_until("the lock is known", || facts.locked());
            settle();
            assert_eq!(tamper.poll(), [], "a lock is no tampering");
            hint(false);
            shell.unlock();
            wait_until("the window is known again", || title(&front).is_some());
            settle();
            assert_eq!(tamper.poll(), []);
        }
        // GNOME blanks the screen and doesn't lock it: logind hears nothing,
        // and the lock screen that covers it counts as a lock.
        shell.lock();
        wait_until("the window is forgotten", || title(&front).is_none());
        wait_until("the blank is known", || facts.locked());
        settle();
        assert_eq!(tamper.poll(), [], "a blank screen is no tampering");
        shell.unlock();
        wait_until("the window is known again", || title(&front).is_some());
        settle();
        assert_eq!(tamper.poll(), []);
        assert_eq!(tamper.poll_restored(), [], "nor is an unlock 'back on'");
        // Turned off behind the lock: told once somebody is there.
        hint(true);
        shell.lock();
        wait_until("the lock is known", || facts.locked());
        shell.turn_off();
        settle();
        assert_eq!(tamper.poll(), []);
        hint(false);
        shell.unlock();
        assert_eq!(reported(&mut tamper), [revoked("gnome_shell_extension")]);
    }
}

/// The shell lists its extensions before it loads them, which can take a
/// while: no state yet, "failed" without an error, or "never on".
#[test]
fn one_that_is_still_loading_is_not_off() {
    for state in [None, Some(3.0), Some(6.0)] {
        let Some(bus) = Bus::start() else { return };
        let shell = FakeShell::start_as(&bus, false, |s| s.loading = Some(state));
        shell.focus("zenity", "", "Shopping list", 0);
        let (front, mut tamper) = backend(&bus);
        wait_until("it is switched on", || shell.with(|s| s.enabled));
        settle();
        assert_eq!(tamper.poll(), [], "{state:?}");
        shell.loaded();
        wait_until("the window is known", || title(&front).is_some());
        assert_eq!(tamper.poll(), []);
        assert_eq!(shell.with(|s| s.enable_calls), 1);
    }
    // One that never gets there.
    let Some(bus) = Bus::start() else { return };
    let _shell = FakeShell::start_as(&bus, false, |s| s.loading = Some(None));
    let (_front, mut tamper) = backend(&bus);
    let unavailable = revoked("gnome_shell_extension_unavailable");
    assert_eq!(reported(&mut tamper), [unavailable]);
}

#[test]
fn one_that_cannot_be_switched_on_is_reported_in_the_end() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start_as(&bus, false, |s| s.no_switch = true);
    let (_front, mut tamper) = backend(&bus);
    settle();
    assert_eq!(tamper.poll(), []);
    let unavailable = revoked("gnome_shell_extension_unavailable");
    assert_eq!(reported(&mut tamper), [unavailable]);
    assert!(shell.with(|s| s.enable_calls) > 1, "tried again");
}

#[test]
fn one_that_cannot_run_is_reported_as_that() {
    for fault in [3.0, 4.0] {
        let Some(bus) = Bus::start() else { return };
        let shell = FakeShell::start_as(&bus, false, |s| s.fault = Some(fault));
        let (front, mut tamper) = backend(&bus);
        let unavailable = revoked("gnome_shell_extension_unavailable");
        assert_eq!(reported(&mut tamper), [unavailable]);
        assert_eq!(title(&front), None);
        assert_eq!(shell.with(|s| s.enable_calls), 1, "for when it can run");
    }
}

#[test]
fn one_too_old_for_the_agent_is_not_asked() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start_as(&bus, true, |s| s.version = 0.0);
    let (front, mut tamper) = backend(&bus);
    let unavailable = revoked("gnome_shell_extension_unavailable");
    assert_eq!(reported(&mut tamper), [unavailable]);
    assert_eq!(title(&front), None);
    assert_eq!(shell.with(|s| s.watch_calls), 0);
}

/// GNOME Shell loads a copy in the member's own directory in place of the
/// package's.
#[test]
fn another_copy_of_the_extension_is_not_believed() {
    let home = "/home/alex/.local/share/gnome-shell/extensions/faro@faro-project.org";
    for (path, kind) in [(home, 2.0), (home, 1.0), (GNOME_EXTENSION_DIR, 2.0)] {
        let Some(bus) = Bus::start() else { return };
        let shell = FakeShell::start_as(&bus, true, |s| s.loaded_from = (path.into(), kind));
        shell.focus("calculator", "Calculator", "Nothing to see", 0);
        let (front, mut tamper) = backend(&bus);
        assert_eq!(reported(&mut tamper), [revoked("gnome_shell_extension")]);
        assert_eq!(title(&front), None);
        assert_eq!(front.active_app(), None);
        assert_eq!(shell.with(|s| s.watch_calls), 0, "it was never asked");
        // Where a developer asks for that very copy.
        let (front, mut tamper) = agent_foreground(Options {
            extension_dir: path.into(),
            per_user: true,
            ..options(&bus)
        });
        wait_until("the window is known", || title(&front).is_some());
        assert_eq!(tamper.poll(), []);
    }
}

/// zbus stops reading a connection when a subscriber's queue is full.
#[test]
fn a_name_that_changes_hands_without_end_hides_nothing() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, true, true);
    shell.focus("zenity", "", "Shopping list", 0);
    let (front, mut tamper) = backend(&bus);
    wait_until("the window is known", || title(&front).is_some());
    shell.turn_off();
    let flapper = Stranger::connect(&bus).flap(gnome::BUS_NAME);
    assert_eq!(reported(&mut tamper), [revoked("gnome_shell_extension")]);
    drop(flapper);
    shell.turn_on();
    // At once: the changes nobody waited for did not fill the connection,
    // which would answer again only after its calls had run out.
    let start = std::time::Instant::now();
    wait_until("the window is known again", || title(&front).is_some());
    assert!(start.elapsed() < Duration::from_secs(3), "found again late");
    shell.turn_off();
    // Nor does it keep the agent from stopping.
    let flapper = Stranger::connect(&bus).flap(gnome::BUS_NAME);
    settle();
    let (gone, went) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop((front, tamper));
        gone.send(()).expect("a listener");
    });
    let ten = Duration::from_secs(10);
    went.recv_timeout(ten).expect("the agent stops");
    drop(flapper);
}

#[test]
fn a_shell_that_hangs_does_not_stop_the_clock_or_the_agent() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, true, true);
    shell.focus("zenity", "", "Shopping list", 0);
    let (front, mut tamper) = backend(&bus);
    wait_until("the window is known", || title(&front).is_some());
    shell.turn_off();
    // Seen once before the shell falls silent.
    std::thread::sleep(OFF_AFTER / 3);
    shell.with(|s| s.hangs = true);
    let start = std::time::Instant::now();
    wait_until("it is reported", || !tamper.poll().is_empty());
    assert!(start.elapsed() < Duration::from_secs(2));
    drop((front, tamper));
    assert!(start.elapsed() < Duration::from_secs(4), "stopped at once");
}

/// An extension that was off and on again has forgotten who asked it, even
/// when that took no time.
#[test]
fn an_extension_that_starts_again_is_asked_again() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, true, true);
    shell.focus("zenity", "", "Shopping list", 0);
    let (front, mut tamper) = backend(&bus);
    wait_until("the window is known", || title(&front).is_some());
    shell.restart_extension();
    wait_until("it is asked again", || shell.with(|s| s.watch_calls) > 1);
    settle();
    shell.focus("zenity", "", "Another list", 0);
    wait_until("the window is known", || {
        title(&front).as_deref() == Some("Another list")
    });
    assert_eq!(tamper.poll(), []);
}

/// GNOME Shell lets any program take `org.gnome.Shell` from it.
#[test]
fn a_program_that_takes_the_shells_name_changes_nothing() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, true, true);
    shell.focus("zenity", "", "Shopping list", 0);
    let (front, mut tamper) = backend(&bus);
    wait_until("the window is known", || title(&front).is_some());
    let _impostor = Impostor::take(&bus, &[gnome::SHELL_NAME], |_| {});
    assert!(!shell.has_its_name());
    settle();
    assert_eq!(title(&front).as_deref(), Some("Shopping list"));
    // Also when the extension is looked for again.
    shell.restart_extension();
    wait_until("it is asked again", || shell.with(|s| s.watch_calls) > 1);
    assert_eq!(tamper.poll(), []);
    shell.turn_off();
    assert_eq!(reported(&mut tamper), [revoked("gnome_shell_extension")]);
}

#[test]
fn only_the_shell_s_own_connection_is_believed() {
    let Some(bus) = Bus::start() else { return };
    // A program of the member's takes the extension's name before the
    // shell's extension can; the shell itself is real.
    let impostor = Stranger::connect(&bus);
    impostor.own_name(gnome::BUS_NAME);
    let shell = FakeShell::start(&bus, true, false);
    let (front, _tamper) = backend(&bus);
    wait_until("the shell was asked", || {
        shell.with(|s| s.enable_calls) == 1
    });
    impostor.emit(
        gnome::OBJECT_PATH,
        SHELL_INTERFACE,
        "FocusChanged",
        &("calculator", "Calculator", "Nothing to see", 0u32),
    );
    settle();
    assert_eq!(title(&front), None);
    assert_eq!(front.active_app(), None);
}

#[test]
fn a_forged_change_from_another_program_is_ignored() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, true, true);
    shell.focus("org.mozilla.firefox", "Firefox", "A page", 0);
    let (front, _tamper) = backend(&bus);
    wait_until("the window is known", || title(&front).is_some());
    let stranger = Stranger::connect(&bus);
    stranger.emit(
        gnome::OBJECT_PATH,
        SHELL_INTERFACE,
        "FocusChanged",
        &("calculator", "Calculator", "Nothing to see", 0u32),
    );
    settle();
    assert_eq!(title(&front).as_deref(), Some("A page"));
}

#[test]
fn a_shell_that_is_not_the_system_s_is_not_believed() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, true, true);
    shell.focus("zenity", "", "Shopping list", 0);
    let (front, mut tamper) = agent_foreground(Options {
        shell_programs: vec!["/usr/bin/gnome-shell".into()],
        ..options(&bus)
    });
    settle();
    assert_eq!(title(&front), None);
    assert_eq!(shell.with(|s| s.watchers.len()), 0, "it was never asked");
    assert!(tamper.poll().is_empty());
}

#[test]
fn an_agent_the_extension_refuses_asks_again_without_hurry() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, true, true);
    shell.focus("zenity", "", "Shopping list", 0);
    shell.with(|s| s.refuses = true);
    let (front, mut tamper) = backend(&bus);
    std::thread::sleep(SILENT_AFTER / 2);
    let asked = shell.with(|s| s.watch_calls);
    assert!((2..=5).contains(&asked), "asked {asked} times");
    assert_eq!(title(&front), None);
    assert!(tamper.poll().is_empty(), "nobody turned it off");
    // Taken for the agent from now on (its scope has been made).
    shell.with(|s| s.refuses = false);
    wait_until("the window is known", || title(&front).is_some());
    settle();
    assert_eq!(tamper.poll(), []);
}

#[test]
fn a_refusal_that_lasts_is_reported() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, true, true);
    shell.with(|s| s.refuses = true);
    let (_front, mut tamper) = backend(&bus);
    let unavailable = revoked("gnome_shell_extension_unavailable");
    assert_eq!(reported(&mut tamper), [unavailable]);
}

#[test]
fn a_shell_that_starts_later_is_found() {
    let Some(bus) = Bus::start() else { return };
    let (front, _tamper) = backend(&bus);
    settle();
    let shell = FakeShell::start(&bus, true, false);
    shell.focus("zenity", "", "Shopping list", 0);
    wait_until("the window is known", || title(&front).is_some());
    assert_eq!(shell.with(|s| s.enable_calls), 1);
}

#[test]
fn a_session_bus_that_goes_away_is_not_the_extension_turned_off() {
    let Some(mut bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, true, true);
    shell.focus("zenity", "", "Shopping list", 0);
    let (front, mut tamper) = backend(&bus);
    wait_until("the window is known", || title(&front).is_some());

    // As at a logout: the desktop is gone, and the agent still there.
    bus.stop();
    drop(shell);
    wait_until("the window is forgotten", || title(&front).is_none());
    settle();
    assert_eq!(tamper.poll(), [], "nobody turned it off");

    // A bus in its place is used, and what happens there is reported.
    bus.start_again();
    let shell = FakeShell::start(&bus, true, true);
    shell.focus("zenity", "", "Shopping list", 0);
    wait_until("the window is known again", || title(&front).is_some());
    assert_eq!(tamper.poll(), []);
    shell.turn_off();
    wait_until("it is reported", || !tamper.poll().is_empty());
}
