//! The app in front on KDE (`faro_platform_linux::kde::front`) against a
//! stand-in for KWin on a private session bus. The stand-in doesn't run the
//! script, it makes the calls the script would; the script itself is tried
//! by hand in the real KWin (docs/LINUX.md §19).
#![cfg(target_os = "linux")]

mod common;

use std::path::Path;
use std::time::Duration;

use common::dbus::{wait_until, Bus, Stranger};
use common::kwin::FakeKwin;
use common::lock::Lock;
use faro_platform::ForegroundInfo;
use faro_platform_linux::front::FrontWindow;
use faro_platform_linux::kde::front::{
    agent_foreground, Options, AGENT_INTERFACE, AGENT_PATH, SCRIPTING_INTERFACE, SCRIPTING_PATH,
    SCRIPT_NAME,
};
use faro_platform_linux::kde::proto;
use faro_platform_linux::xdg::apps::DesktopFiles;

const SILENCE: Duration = Duration::from_millis(1500);

struct Backend {
    front: FrontWindow,
    /// Where the script's file goes.
    dir: tempfile::TempDir,
}

/// The backend, believing this test program to be KWin (the stand-in runs
/// in it).
fn backend(bus: &Bus, change: impl FnOnce(&mut Options)) -> Backend {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let mut options = Options {
        bus_address: Some(bus.address.clone()),
        kwin_programs: vec![std::env::current_exe().expect("this program")],
        runtime_dir: Some(dir.path().to_owned()),
        silence: SILENCE,
        first_word: Duration::from_millis(500),
        again_after: Duration::from_millis(100),
        // The stand-in's words, not what this computer has installed.
        desktop_files: DesktopFiles::in_dirs([]),
        ..Options::default()
    };
    change(&mut options);
    Backend {
        front: agent_foreground(options),
        dir,
    }
}

impl Backend {
    fn title(&self) -> Option<String> {
        self.front.window_title()
    }

    fn wait_for(&self, title: &str) {
        wait_until(&format!("the title is {title:?}"), || {
            self.title().as_deref() == Some(title)
        });
    }

    fn wait_for_nothing(&self) {
        wait_until("no window is known", || self.title().is_none());
        assert_eq!(self.front.active_app(), None);
    }

    fn files(&self) -> usize {
        std::fs::read_dir(self.dir.path())
            .expect("the directory")
            .count()
    }
}

/// Long enough for something wrong to have happened if it were going to.
fn settle() {
    std::thread::sleep(Duration::from_millis(700));
}

fn me() -> String {
    let exe = std::env::current_exe().expect("this program");
    exe.file_name().unwrap().to_string_lossy().into_owned()
}

#[test]
fn the_window_in_front_is_followed_and_the_script_goes_with_the_agent() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, Vec::new());
    // Known at once, with no change to wait for.
    kwin.front(
        "konsole",
        "org.kde.konsole",
        "~ : bash",
        &std::process::id().to_string(),
    );
    let b = backend(&bus, |_| ());
    b.wait_for("~ : bash");
    let app = b.front.active_app().expect("an app");
    // The id is the file the window's process runs, not what it says.
    assert_eq!(
        (app.id, app.name.as_deref()),
        (me(), Some("org.kde.konsole"))
    );
    wait_until("the script's file is gone", || b.files() == 0);

    kwin.front("konsole", "org.kde.konsole", "~ : vim", "0");
    b.wait_for("~ : vim");
    kwin.front("firefox", "", &"t".repeat(2048), "");
    b.wait_for(&"t".repeat(1024));
    assert_eq!(b.front.active_app().expect("an app").id, "firefox");
    // No window in front.
    kwin.front("", "", "", "");
    b.wait_for_nothing();

    assert_eq!(kwin.loaded(), [SCRIPT_NAME]);
    assert_eq!(kwin.with(|s| s.loads.len()), 1);
    drop(b.front);
    assert!(
        kwin.loaded().is_empty(),
        "unloaded before the agent is gone"
    );
}

#[test]
fn a_script_that_goes_is_loaded_again() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.front("kate", "org.kde.kate", "Diary", "");
    let b = backend(&bus, |_| ());
    b.wait_for("Diary");
    // The member unloads it, and the window changes meanwhile.
    let member = Stranger::connect(&bus);
    member
        .call(
            proto::BUS_NAME,
            SCRIPTING_PATH,
            SCRIPTING_INTERFACE,
            "unloadScript",
            &(SCRIPT_NAME,),
        )
        .expect("unloaded");
    kwin.front("kate", "org.kde.kate", "Letter", "");
    b.wait_for("Letter");
    assert_eq!(kwin.with(|s| s.loads.len()), 2);

    // It is there and says nothing: no app, and not the last one.
    kwin.with(|s| s.mute = true);
    b.wait_for_nothing();
    kwin.with(|s| s.mute = false);
    b.wait_for("Letter");
}

#[test]
fn another_script_under_its_name_is_replaced() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.front("kate", "org.kde.kate", "Diary", "");
    let member = Stranger::connect(&bus);
    let load = |name: &str| {
        member
            .call(
                proto::BUS_NAME,
                SCRIPTING_PATH,
                SCRIPTING_INTERFACE,
                "loadScript",
                &("/dev/null", name),
            )
            .expect("loaded");
        member
            .call(
                proto::BUS_NAME,
                SCRIPTING_PATH,
                SCRIPTING_INTERFACE,
                "start",
                &(),
            )
            .expect("started");
    };
    // One left by an agent that was killed, or put there; and another
    // script after it, so that the new one gets a number that is in use
    // (and its own object is never there to be run).
    load(SCRIPT_NAME);
    load("something-else");
    // KWin still has the old one for a moment.
    kwin.with(|s| s.name_taken = 2);
    let b = backend(&bus, |_| ());
    b.wait_for("Diary");
    assert_eq!(kwin.loaded(), ["something-else", SCRIPT_NAME]);
    assert_eq!(kwin.with(|s| s.unloads), 1);
}

#[test]
fn a_script_that_never_speaks_leaves_no_app_and_is_tried_again() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.front("kate", "org.kde.kate", "Diary", "");
    kwin.with(|s| s.mute = true);
    let b = backend(&bus, |o| o.first_word = Duration::from_millis(100));
    wait_until("it was tried twice", || kwin.with(|s| s.loads.len()) >= 2);
    assert_eq!(b.title(), None);
    assert_eq!(b.front.active_app(), None);
    kwin.with(|s| s.mute = false);
    b.wait_for("Diary");
    wait_until("no file is left", || b.files() == 0);
}

#[test]
fn a_file_that_cannot_be_written_leaves_no_app() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.front("kate", "org.kde.kate", "Diary", "");
    for dir in [None, Some(Path::new("/nonexistent/faro").to_owned())] {
        let b = backend(&bus, |o| o.runtime_dir = dir);
        settle();
        assert_eq!(b.title(), None);
    }
    assert!(kwin.with(|s| s.loads.is_empty()));
}

#[test]
fn only_kwins_own_connection_is_believed() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.front("kate", "org.kde.kate", "Diary", "");
    let b = backend(&bus, |_| ());
    b.wait_for("Diary");
    // The agent's address and the load's number are no secret: a program
    // of the member's can read both from the file or the bus.
    let stranger = Stranger::connect(&bus);
    let names: Vec<String> = stranger
        .call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "ListNames",
            &(),
        )
        .expect("the names")
        .body()
        .deserialize()
        .expect("a list");
    let refused: Vec<String> = names
        .iter()
        .filter(|n| n.starts_with(':') && **n != stranger.address())
        .filter_map(|n| {
            stranger
                .call(
                    n,
                    AGENT_PATH,
                    AGENT_INTERFACE,
                    "WindowInFront",
                    &(
                        "1",
                        "999999",
                        "kcalc",
                        "org.kde.kcalc",
                        "Nothing to see",
                        "",
                    ),
                )
                .err()
        })
        .filter(|e| e.contains("only Faro's own KWin script"))
        .collect();
    assert_eq!(refused.len(), 1, "the agent heard it and refused it");
    settle();
    assert_eq!(b.title().as_deref(), Some("Diary"));
    // The false number didn't make the true ones look old.
    kwin.front("kate", "org.kde.kate", "Letter", "");
    b.wait_for("Letter");
    assert_eq!(kwin.with(|s| s.refused), 0);
}

#[test]
fn a_kwin_that_is_not_the_systems_is_given_no_script() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.front("kate", "org.kde.kate", "Diary", "");
    let b = backend(&bus, |o| {
        o.kwin_programs = Options::default().kwin_programs;
    });
    settle();
    assert_eq!(b.title(), None);
    assert!(kwin.with(|s| s.loads.is_empty()));
    assert_eq!(b.files(), 0);
}

#[test]
fn a_kwin_that_restarts_is_given_the_script_again() {
    let Some(bus) = Bus::start() else { return };
    // The agent is there first.
    let b = backend(&bus, |_| ());
    settle();
    assert_eq!(b.title(), None);
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.front("kate", "org.kde.kate", "Diary", "");
    b.wait_for("Diary");
    // It goes: nothing is in front at once, not only after the silence.
    drop(kwin);
    let started = std::time::Instant::now();
    b.wait_for_nothing();
    assert!(started.elapsed() < SILENCE, "{:?}", started.elapsed());
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.front("dolphin", "org.kde.dolphin", "Home", "");
    b.wait_for("Home");
    assert_eq!(b.front.active_app().expect("an app").id, "org.kde.dolphin");
}

/// KWin's script goes on speaking behind its lock screen (the real one then
/// names the lock screen; here it is a window left in place).
#[test]
fn behind_a_lock_there_is_no_app() {
    let (Some(bus), Some(lock)) = (Bus::start(), Lock::start()) else {
        return;
    };
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.front("kate", "org.kde.kate", "Diary", "");
    let b = backend(&bus, |o| o.facts = lock.facts());
    b.wait_for("Diary");
    lock.set(true);
    assert_eq!((b.front.active_app(), b.title()), (None, None));
    kwin.front("kate", "org.kde.kate", "Letter", "");
    settle();
    assert_eq!((b.front.active_app(), b.title()), (None, None));
    lock.set(false);
    assert_eq!(b.title().as_deref(), Some("Letter"));
    // Locked between the two questions.
    assert!(b.front.active_app().is_some());
    lock.set(true);
    assert_eq!(b.title(), None);
    // A false one, once the service captures behind it.
    lock.is_not_believed();
    assert!(b.front.active_app().is_some());
    assert_eq!(b.title().as_deref(), Some("Letter"));
}
