//! The GNOME backend for the app in front (`faro_platform_linux::gnome`)
//! against a stand-in for GNOME Shell with Faro's extension, on a private
//! session bus. The real extension in a real shell is tried by hand
//! (docs/LINUX.md §19).
#![cfg(target_os = "linux")]

mod common;

use std::time::Duration;

use common::dbus::{wait_until, Bus, Stranger};
use common::shell::FakeShell;
use faro_platform::{ForegroundInfo, TamperSignal, TamperSignals};
use faro_platform_linux::gnome::{self, agent_foreground, GnomeForeground, GnomeTamper, Options};
use faro_platform_linux::layout::SHELL_INTERFACE;

const OFF_AFTER: Duration = Duration::from_millis(300);

/// The backend, believing this test program to be GNOME Shell (the
/// stand-in runs in it).
fn backend(bus: &Bus) -> (GnomeForeground, GnomeTamper) {
    agent_foreground(Options {
        bus_address: Some(bus.address.clone()),
        shell_programs: vec![std::env::current_exe().expect("this program")],
        off_after: OFF_AFTER,
    })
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

    // Another window, of a process that can't be read: its app id.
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

    shell.turn_off();
    wait_until("the window is forgotten", || title(&front).is_none());
    assert_eq!(front.active_app(), None);
    let mut signals = Vec::new();
    wait_until("it is reported", || {
        signals.extend(tamper.poll());
        !signals.is_empty()
    });
    assert_eq!(
        signals,
        vec![TamperSignal::PermissionRevoked {
            permission: "gnome_shell_extension".into(),
            never_granted: false,
        }]
    );
    settle();
    assert!(tamper.poll().is_empty(), "reported once");
    // The member's choice stands: the agent doesn't switch it back on.
    assert_eq!(shell.with(|s| s.enable_calls), 0);

    // On again, the window is followed again; off again is a new report.
    shell.turn_on();
    wait_until("the window is known again", || title(&front).is_some());
    shell.turn_off();
    wait_until("it is reported again", || !tamper.poll().is_empty());
}

#[test]
fn an_extension_the_shell_has_never_seen_is_not_reported() {
    let Some(bus) = Bus::start() else { return };
    let shell = FakeShell::start(&bus, false, false);
    let (front, mut tamper) = backend(&bus);
    wait_until("the shell was asked", || {
        shell.with(|s| s.enable_calls) == 1
    });
    settle();
    assert_eq!(title(&front), None);
    assert!(tamper.poll().is_empty());
    assert_eq!(shell.with(|s| s.enable_calls), 1, "asked once");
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
        bus_address: Some(bus.address.clone()),
        shell_programs: vec!["/usr/bin/gnome-shell".into()],
        off_after: OFF_AFTER,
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
    wait_until("the extension was asked", || {
        shell.with(|s| s.watch_calls) == 1
    });
    settle();
    assert_eq!(shell.with(|s| s.watch_calls), 1, "asked again at once");
    assert_eq!(title(&front), None);
    assert!(tamper.poll().is_empty(), "nobody turned it off");
    // Taken for the agent from now on (its scope has been made).
    shell.with(|s| s.refuses = false);
    wait_until("the window is known", || title(&front).is_some());
    assert_eq!(shell.with(|s| s.watch_calls), 2);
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
    let (front, mut tamper) = agent_foreground(Options {
        bus_address: Some(bus.lasting_address()),
        shell_programs: vec![std::env::current_exe().expect("this program")],
        off_after: OFF_AFTER,
    });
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
