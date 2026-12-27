//! The app in front on KDE (`faro_platform_linux::kde::front`) against a
//! stand-in for KWin on a private session bus. The stand-in doesn't run the
//! script, it makes the calls the script would. The script itself:
//! `kwin_script.rs`, and by hand in the real KWin (docs/LINUX.md §19).
#![cfg(target_os = "linux")]

mod common;

use std::path::Path;
use std::time::Duration;

use common::dbus::{wait_until, Bus, Stranger};
use common::kwin::FakeKwin;
use common::lock::Lock;
use common::{app_window, Xvfb};
use faro_platform::{ForegroundInfo, TamperSignal, TamperSignals};
use faro_platform_linux::front::FrontWindow;
use faro_platform_linux::kde::front::{
    agent_foreground, Options, ScriptTamper, AGENT_INTERFACE, AGENT_PATH, SCRIPTING_INTERFACE,
    SCRIPTING_PATH, SCRIPT_NAME,
};
use faro_platform_linux::kde::proto;
use faro_platform_linux::kde::script::Limits;
use faro_platform_linux::xdg::apps::DesktopFiles;

const SILENCE: Duration = Duration::from_millis(1500);

struct Backend {
    front: FrontWindow,
    tamper: ScriptTamper,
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
    let (front, tamper) = agent_foreground(options);
    Backend { front, tamper, dir }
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
    drop((b.front, b.tamper));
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
    unload(&Stranger::connect(&bus));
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
    assert!(stranger
        .call(
            &names
                .iter()
                .filter(|n| n.starts_with(':') && **n != stranger.address())
                .find(|n| {
                    let e = stranger.call(
                        n,
                        AGENT_PATH,
                        AGENT_INTERFACE,
                        "WindowsHidden",
                        &("1", "1", ""),
                    );
                    e.is_err_and(|e| e.contains("only Faro's own KWin script"))
                })
                .cloned()
                .expect("the agent refuses a false list too"),
            AGENT_PATH,
            AGENT_INTERFACE,
            "WindowsHidden",
            &("1", "999999", "a\t\t1\t\t900\t900"),
        )
        .is_err());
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
    // A false one, once the service doesn't believe it.
    lock.is_not_believed();
    assert!(b.front.active_app().is_some());
    assert_eq!(b.title().as_deref(), Some("Letter"));
}

fn unload(member: &Stranger) {
    member
        .call(
            proto::BUS_NAME,
            SCRIPTING_PATH,
            SCRIPTING_INTERFACE,
            "unloadScript",
            &(SCRIPT_NAME,),
        )
        .expect("unloaded");
}

fn script_off() -> TamperSignal {
    TamperSignal::PermissionRevoked {
        permission: "kwin_script".into(),
        never_granted: false,
    }
}

/// The rule's ten minutes as six seconds.
const LIMITS: Limits = Limits {
    window: Duration::from_secs(6),
    endings: 3,
    unknown: Duration::from_millis(1200),
};

#[test]
fn a_script_unloaded_again_and_again_is_reported_and_its_end_too() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.front("kate", "org.kde.kate", "Diary", "");
    let mut b = backend(&bus, |o| {
        o.silence = Duration::from_millis(600);
        o.limits = Limits {
            unknown: Duration::from_secs(600),
            ..LIMITS
        };
    });
    let member = Stranger::connect(&bus);
    for n in 1..=3 {
        b.wait_for("Diary");
        assert_eq!(
            (b.tamper.poll(), b.tamper.poll_restored()),
            (vec![], vec![])
        );
        unload(&member);
        let loads = n + 1;
        wait_until("it is loaded again", || {
            kwin.with(|s| s.loads.len()) == loads
        });
    }
    wait_until("the member's doing is reported", || {
        b.tamper.poll() == [script_off()]
    });
    b.wait_for("Diary");
    let mut back = Vec::new();
    wait_until("it is over", || {
        assert_eq!(b.tamper.poll(), [], "once");
        back = b.tamper.poll_restored();
        !back.is_empty()
    });
    assert_eq!(back, [script_off()]);
    assert_eq!(b.tamper.poll_restored(), []);
}

#[test]
fn a_script_that_never_runs_is_reported_but_not_a_kwin_that_is_gone() {
    let Some(bus) = Bus::start() else { return };
    let mut b = backend(&bus, |o| {
        o.first_word = Duration::from_millis(100);
        o.limits = LIMITS;
    });
    // No KWin at all, for longer than the rule allows.
    std::thread::sleep(LIMITS.unknown * 2);
    assert_eq!(b.tamper.poll(), []);
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.front("kate", "org.kde.kate", "Diary", "");
    kwin.with(|s| s.mute = true);
    wait_until("a script that says nothing is reported", || {
        b.tamper.poll() == [script_off()]
    });
}

/// Off, and then KWin goes: nobody knows of a script that runs again.
#[test]
fn a_script_is_not_back_while_there_is_no_kwin() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.front("kate", "org.kde.kate", "Diary", "");
    kwin.with(|s| s.mute = true);
    let mut b = backend(&bus, |o| {
        o.first_word = Duration::from_millis(100);
        o.limits = LIMITS;
    });
    wait_until("a script that says nothing is reported", || {
        b.tamper.poll() == [script_off()]
    });
    drop(kwin);
    let gone = std::time::Instant::now();
    while gone.elapsed() < LIMITS.window + Duration::from_secs(2) {
        assert_eq!(b.tamper.poll(), []);
        assert_eq!(b.tamper.poll_restored(), []);
        std::thread::sleep(Duration::from_millis(100));
    }
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.front("kate", "org.kde.kate", "Diary", "");
    b.wait_for("Diary");
    assert_eq!(b.tamper.poll_restored(), []);
    let mut back = Vec::new();
    wait_until("it is back", || {
        assert_eq!(b.tamper.poll(), []);
        back = b.tamper.poll_restored();
        !back.is_empty()
    });
    assert_eq!(back, [script_off()]);
}

/// Behind a lock nobody needs the app, and nothing of it counts.
#[test]
fn a_script_that_stops_behind_a_lock_is_not_reported() {
    let (Some(bus), Some(lock)) = (Bus::start(), Lock::start()) else {
        return;
    };
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.front("kate", "org.kde.kate", "Diary", "");
    let mut b = backend(&bus, |o| {
        o.facts = lock.facts();
        o.silence = Duration::from_millis(300);
        o.first_word = Duration::from_millis(100);
        o.limits = LIMITS;
    });
    b.wait_for("Diary");
    lock.set(true);
    kwin.with(|s| s.mute = true);
    std::thread::sleep(LIMITS.unknown * 3);
    assert_eq!(b.tamper.poll(), []);
    lock.set(false);
    wait_until("in use, it counts", || b.tamper.poll() == [script_off()]);
}

/// A program that isn't the test's own, for a window to lie about.
struct Other(std::process::Child);

impl Other {
    fn start() -> Other {
        let mut c = std::process::Command::new("sleep");
        c.arg("60");
        common::die_with_the_test(&mut c);
        Other(c.spawn().expect("sleep"))
    }
}

impl Drop for Other {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn an_x11_window_cannot_choose_its_process() {
    let (Some(bus), Some(server)) = (Bus::start(), Xvfb::start("800x600x24")) else {
        return;
    };
    let (x, root) = server.connect();
    let window = app_window(&x, root, b"xterm\0XTerm\0", Some("A shell"), None);
    common::sync(&x);
    let other = Other::start();
    let false_pid = other.0.id().to_string();
    let kwin = FakeKwin::start(&bus, Vec::new());
    let display = server.display.clone();
    let b = backend(&bus, |o| o.display = Some(display));
    // KWin 5: the window's word for its process, and its number.
    kwin.with(|s| s.x11 = window.to_string());
    kwin.front("xterm", "", "A shell", &false_pid);
    b.wait_for("A shell");
    assert_eq!(b.front.pid(), Some(std::process::id()));
    assert_eq!(b.front.active_app().expect("an app").id, me());

    // Without the number, and with one of no program's, the process
    // isn't known.
    for (x11, title) in [("x11", "One"), ("133169153", "Two")] {
        kwin.with(|s| s.x11 = x11.into());
        kwin.front("xterm", "", title, &false_pid);
        b.wait_for(title);
        assert_eq!(b.front.pid(), None);
        assert_eq!(b.front.active_app().expect("an app").id, "xterm");
    }
    // A Wayland window's process comes from its socket.
    kwin.with(|s| s.x11 = String::new());
    kwin.front("sleep", "", "Three", &false_pid);
    b.wait_for("Three");
    assert_eq!(b.front.active_app().expect("an app").id, "sleep");

    // KWin 6.4 has asked Xwayland itself.
    drop(kwin);
    b.wait_for_nothing();
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.with(|s| {
        s.version = "6.4.5".into();
        s.x11 = "x11".into();
    });
    kwin.front("sleep", "", "Four", &false_pid);
    b.wait_for("Four");
    assert_eq!(b.front.pid(), Some(other.0.id()));
}

/// The member can stop Xwayland: the app in front goes on being told.
#[test]
fn an_xwayland_that_hangs_costs_the_process_only() {
    let (Some(bus), Some(server)) = (Bus::start(), Xvfb::start("800x600x24")) else {
        return;
    };
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.with(|s| s.x11 = "4194305".into());
    let display = server.display.clone();
    let b = backend(&bus, |o| o.display = Some(display));
    server.pause();
    for title in ["One", "Two", "Three"] {
        kwin.front("xterm", "", title, "1");
        b.wait_for(title);
        assert_eq!(b.front.pid(), None);
    }
    assert_eq!(kwin.with(|s| s.loads.len()), 1, "the script was heard");
}

#[test]
fn windows_kept_out_of_captures_are_reported() {
    let Some(bus) = Bus::start() else { return };
    let kwin = FakeKwin::start(&bus, Vec::new());
    let pid = std::process::id();
    let list = |w: u32| {
        Some(format!(
            "player\torg.example.Player\t{pid}\t\t{w}\t400\nbar\tbar\t1\t\t900\t40"
        ))
    };
    kwin.with(|s| {
        s.version = "6.6.7".into();
        s.hidden = list(800);
    });
    kwin.front("kate", "org.kde.kate", "Diary", "");
    let shared = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut b = backend(&bus, |o| o.shared = shared.clone());
    b.wait_for("Diary");
    settle();
    let mut polls = || [b.tamper.poll(), b.tamper.poll(), b.tamper.poll()].concat();
    // KWin 6.6 shows the window in its own pictures.
    assert_eq!(polls(), []);
    shared.store(true, std::sync::atomic::Ordering::Relaxed);
    let hidden = TamperSignal::WindowHiddenFromCapture {
        app: format!("org.example.Player ({})", me()),
    };
    // At the second look, once, and not the thin one.
    assert_eq!(b.tamper.poll(), []);
    assert_eq!(b.tamper.poll(), std::slice::from_ref(&hidden));
    assert_eq!(b.tamper.poll(), []);

    // 6.7 keeps it out of those too; a small window doesn't count.
    drop((b, kwin));
    let kwin = FakeKwin::start(&bus, Vec::new());
    kwin.with(|s| {
        s.version = "6.7.5".into();
        s.hidden = list(90);
    });
    kwin.front("kate", "org.kde.kate", "Diary", "");
    let mut b = backend(&bus, |_| ());
    b.wait_for("Diary");
    settle();
    assert_eq!([b.tamper.poll(), b.tamper.poll()].concat(), []);
    kwin.with(|s| s.hidden = list(800));
    kwin.front("kate", "org.kde.kate", "Letter", "");
    b.wait_for("Letter");
    settle();
    assert_eq!([b.tamper.poll(), b.tamper.poll()].concat(), [hidden]);
}
