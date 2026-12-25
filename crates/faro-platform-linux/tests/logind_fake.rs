//! The service's list of logind sessions (`logind.rs`), against a stand-in
//! logind on a private bus (`common/login1.rs`): what is listed, how soon a
//! change is seen, and that trouble with logind or the bus is never taken
//! for "nobody is logged in"; and what becomes of a session logind doesn't call
//! graphical when a display server runs in it. No real logind takes part.
#![cfg(target_os = "linux")]

mod common;

use std::time::{Duration, Instant};

use common::dbus::Bus;
use common::login1::{FakeLogind, Session, Trouble};
use faro_platform_linux::display_server::{DisplayKind, Limits, Proc};
use faro_platform_linux::logind::{
    graphical_sessions, reported_sessions, LogindSession, Search, WatchOptions, Watcher,
};
use zbus::zvariant::Value;

/// Long enough for anything that should happen, on a slow machine.
const SOON: Duration = Duration::from_secs(10);

/// Looks again only when a signal says so (or after a failure).
fn options(bus: &Bus) -> WatchOptions {
    WatchOptions {
        address: Some(bus.lasting_address()),
        relist: Duration::from_secs(600),
        reconnect: Duration::from_millis(50),
        debounce: Duration::from_millis(20),
        timeout: Duration::from_secs(5),
        proc: Proc::default(),
        search_overdue: Duration::from_secs(60),
    }
}

type List = Option<Vec<LogindSession>>;

async fn until(w: &Watcher, what: &str, mut pred: impl FnMut(&List) -> bool) -> List {
    let deadline = Instant::now() + SOON;
    loop {
        let list = w.sessions();
        if pred(&list) {
            return list;
        }
        assert!(Instant::now() < deadline, "never: {what}. Now: {list:?}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The ids in the list, in its order; `None` while it isn't known.
fn ids(list: &List) -> Option<Vec<&str>> {
    Some(list.as_ref()?.iter().map(|s| s.id.as_str()).collect())
}

/// The ids of the sessions that get an agent.
fn agents(list: &List) -> Vec<String> {
    let all = list.as_deref().unwrap_or_default();
    graphical_sessions(all).into_iter().map(|s| s.id).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_are_listed_and_followed() {
    let Some(bus) = Bus::start() else { return };
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(
        Session::new("2", 1000, "alex", "wayland")
            .with("Desktop", "ubuntu")
            .with("LockedHint", true),
    );
    logind.already(
        Session::new("c1", 120, "gdm", "wayland")
            .with("Class", "greeter")
            .in_background(),
    );
    logind.already(Session::new("3", 1000, "alex", "tty").in_background());
    let watcher = Watcher::spawn_with(options(&bus)).unwrap();
    let changes = watcher.changes();
    let list = until(&watcher, "the first listing", Option::is_some).await;
    assert_eq!(ids(&list), Some(vec!["2", "3", "c1"]));
    assert_eq!(
        list.as_ref().unwrap()[0],
        LogindSession {
            id: "2".into(),
            uid: 1000,
            user: "alex".into(),
            kind: "wayland".into(),
            class: "user".into(),
            state: "active".into(),
            active: true,
            desktop: "ubuntu".into(),
            seat: "seat0".into(),
            leader: 4242,
            locked: true,
            ..Default::default()
        }
    );
    assert_eq!(agents(&list), ["2"], "no greeter, no text console");
    assert!(changes.has_changed().unwrap());

    // Someone else logs in while alex stays logged in.
    let bea = Session::new("5", 1001, "bea", "x11").with("Display", ":1");
    logind.log_in(bea).await;
    logind
        .change("2", &[("Active", false.into()), ("State", "online".into())])
        .await;
    until(&watcher, "bea at the screen", |l| {
        agents(l) == ["2", "5"] && !l.as_ref().unwrap()[0].active
    })
    .await;

    // A session whose display server says what it is after it started.
    logind
        .log_in(Session::new("7", 1002, "sam", "tty").in_background())
        .await;
    let list = until(&watcher, "sam's console", |l| {
        l.as_ref().is_some_and(|l| l.len() == 5)
    })
    .await;
    assert_eq!(agents(&list), ["2", "5"]);
    logind.change("7", &[("Type", "wayland".into())]).await;
    until(&watcher, "sam's desktop", |l| agents(l) == ["2", "5", "7"]).await;

    // One session is closing, another is gone.
    logind.change("7", &[("State", "closing".into())]).await;
    logind.log_out("5").await;
    let list = until(&watcher, "only alex", |l| agents(l) == ["2"]).await;
    assert_eq!(ids(&list), Some(vec!["2", "3", "7", "c1"]));
}

/// A session that ends between the listing and the read of its properties
/// is left out, and the others are not.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_ends_while_it_is_read_is_left_out() {
    let Some(bus) = Bus::start() else { return };
    let logind = FakeLogind::start(&bus.address).await;
    for id in ["2", "3", "4"] {
        logind.already(Session::new(id, 1000, "alex", "x11"));
    }
    logind.trouble("3", Some(Trouble::Gone));
    let watcher = Watcher::spawn_with(options(&bus)).unwrap();
    let list = until(&watcher, "a listing", Option::is_some).await;
    assert_eq!(ids(&list), Some(vec!["2", "4"]));
}

/// Any other failure while a session is read is not a shorter list: the
/// launcher would stop that session's agent. The list isn't known until
/// logind answers properly again.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_read_is_never_a_shorter_list() {
    let Some(bus) = Bus::start() else { return };
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(Session::new("2", 1000, "alex", "wayland"));
    logind.already(Session::new("3", 1001, "bea", "x11").in_background());
    let watcher = Watcher::spawn_with(options(&bus)).unwrap();
    until(&watcher, "a listing", Option::is_some).await;
    for trouble in [
        Trouble::Fails("org.freedesktop.DBus.Error.NoReply"),
        Trouble::Fails("org.freedesktop.DBus.Error.AccessDenied"),
        Trouble::Without("Type"),
        Trouble::Without("Class"),
    ] {
        logind.trouble("3", Some(trouble.clone()));
        logind.change("2", &[("IdleHint", true.into())]).await;
        let both_or_unknown = |l: &List| {
            assert!(
                l.is_none() || ids(l) == Some(vec!["2", "3"]),
                "{trouble:?}: {l:?}"
            );
            l.is_none()
        };
        until(&watcher, "not known", both_or_unknown).await;
        // It goes on trying, and goes on not knowing.
        let listings = logind.listings();
        until(&watcher, "more tries", |l| {
            assert_eq!(*l, None, "{trouble:?}");
            logind.listings() > listings + 2
        })
        .await;
        logind.trouble("3", None);
        let list = until(&watcher, "the list again", Option::is_some).await;
        assert_eq!(ids(&list), Some(vec!["2", "3"]), "{trouble:?}");
    }
}

/// A logind that stops answering: the list isn't known after the time
/// limit, and comes back with the answers.
#[tokio::test(flavor = "multi_thread")]
async fn a_logind_that_hangs_is_noticed() {
    let Some(bus) = Bus::start() else { return };
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(Session::new("2", 1000, "alex", "wayland"));
    let watcher = Watcher::spawn_with(WatchOptions {
        timeout: Duration::from_millis(300),
        ..options(&bus)
    })
    .unwrap();
    until(&watcher, "a listing", Option::is_some).await;
    logind.silent(true);
    logind.change("2", &[("LockedHint", true.into())]).await;
    until(&watcher, "not known", Option::is_none).await;
    logind.silent(false);
    let list = until(&watcher, "the list again", Option::is_some).await;
    assert!(list.unwrap()[0].locked);
}

/// The bus goes away (an upgrade restarts it) and another takes its place.
#[tokio::test(flavor = "multi_thread")]
async fn a_bus_that_comes_back_is_found_again() {
    let Some(mut bus) = Bus::start() else { return };
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(Session::new("2", 1000, "alex", "wayland"));
    let watcher = Watcher::spawn_with(options(&bus)).unwrap();
    until(&watcher, "a listing", Option::is_some).await;
    bus.stop();
    drop(logind);
    until(&watcher, "not known", Option::is_none).await;
    bus.start_again();
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(Session::new("2", 1000, "alex", "wayland"));
    until(&watcher, "the list again", |l| ids(l) == Some(vec!["2"])).await;
    // And its signals are followed.
    logind.log_in(Session::new("4", 1001, "bea", "x11")).await;
    until(&watcher, "bea", |l| ids(l) == Some(vec!["2", "4"])).await;
}

/// Any member can have logind send signals as fast as they like
/// (`SetLockedHint` on their own session). The watcher must keep up: more
/// signals than fit its queues (64 each) while it lists used to stop the
/// connection for good, with the last list still served as good. The list
/// stays known all the while: one that went unknown means that the time
/// limit had to rescue a connection that was stuck.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_signals_does_not_stop_the_watcher() {
    let Some(bus) = Bus::start() else { return };
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(Session::new("2", 1000, "alex", "wayland"));
    let watcher = Watcher::spawn_with(options(&bus)).unwrap();
    until(&watcher, "a listing", Option::is_some).await;
    let before = logind.listings();
    for i in 0..500 {
        let locked: Value<'_> = (i % 2 == 0).into();
        logind.change("2", &[("LockedHint", locked)]).await;
        assert!(watcher.sessions().is_some(), "after {i} signals");
    }
    logind.log_in(Session::new("4", 1001, "bea", "x11")).await;
    until(&watcher, "the login after the flood", |l| {
        assert!(l.is_some(), "the connection was stuck and made again");
        ids(l) == Some(vec!["2", "4"])
    })
    .await;
    // One listing answers many signals.
    let listings = logind.listings() - before;
    assert!(listings < 250, "{listings} listings for 501 signals");
}

/// A process in a made-up `/proc`: in this control group, and listening on
/// this display socket.
fn listener(proc: &std::path::Path, pid: u32, group: &str, socket: &str) {
    let dir = proc.join(pid.to_string());
    for d in ["fd", "net"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    std::os::unix::fs::symlink("socket:[7]", dir.join("fd/3")).unwrap();
    let zeros = "0 ".repeat(18);
    for (file, text) in [
        ("stat", format!("{pid} (x) S {zeros}{pid} 1")),
        ("status", "TracerPid:\t0\nUid:\t0\t0\t0\t0\n".into()),
        (
            "net/unix",
            format!("0: 00000002 00000000 00010000 0001 01 7 {socket}\n"),
        ),
        // Last: without it the process isn't looked at.
        ("cgroup", format!("0::{group}\n")),
    ] {
        std::fs::write(dir.join(file), text).unwrap();
    }
}

/// A member signs in on a text console and starts a desktop there, and so
/// does root: logind says nothing about it, and sends no signal. The
/// member's session gets an agent while the desktop runs; root's is listed,
/// without one.
#[tokio::test(flavor = "multi_thread")]
async fn a_desktop_started_from_a_text_console_is_found() {
    let Some(bus) = Bus::start() else { return };
    let proc = tempfile::tempdir().unwrap();
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(Session::new("3", 1000, "alex", "tty"));
    logind.already(Session::new("4", 0, "root", "tty").in_background());
    let watcher = Watcher::spawn_with(WatchOptions {
        relist: Duration::from_millis(30),
        proc: Proc::at(proc.path()),
        ..options(&bus)
    })
    .unwrap();
    let list = until(&watcher, "a listing", Option::is_some).await;
    assert_eq!(reported_sessions(list.as_ref().unwrap()), []);

    let alex = "/user.slice/user-1000.slice/session-3.scope";
    listener(proc.path(), 200, alex, "/run/user/1000/wayland-1");
    let root = "/user.slice/user-0.slice/session-4.scope";
    listener(proc.path(), 300, root, "/tmp/.X11-unix/X1");
    let list = until(&watcher, "both desktops", |l| {
        reported_sessions(l.as_deref().unwrap_or_default()).len() == 2
    })
    .await
    .unwrap();
    let graphical = graphical_sessions(&list);
    assert_eq!(graphical.len(), 1);
    assert_eq!(
        (graphical[0].id.as_str(), graphical[0].kind.as_str()),
        ("3", "wayland")
    );
    let found = graphical[0].display_server.as_ref().unwrap();
    assert_eq!(
        (found.pid, found.kind, found.address.as_str()),
        (200, DisplayKind::Wayland, "/run/user/1000/wayland-1")
    );
    assert_eq!(reported_sessions(&list)[1].user, "root");

    // Back to the console.
    std::fs::remove_dir_all(proc.path().join("200")).unwrap();
    until(&watcher, "no desktop of alex's", |l| {
        l.is_some() && agents(l).is_empty()
    })
    .await;
}

/// The ids of the sessions whose search was cut short.
fn cut_short(list: &List) -> Vec<&str> {
    let all = list.as_deref().unwrap_or_default().iter();
    all.filter(|s| s.search == Search::CutShort)
        .map(|s| s.id.as_str())
        .collect()
}

/// How long looking through a session takes is up to the member, by the
/// files they have open. A new login is seen all the same while a search
/// runs, and a search that doesn't come back is not "nothing there".
#[tokio::test(flavor = "multi_thread")]
async fn a_login_is_seen_while_a_search_runs() {
    let Some(bus) = Bus::start() else { return };
    let proc = tempfile::tempdir().unwrap();
    let alex = "/user.slice/user-1000.slice/session-3.scope";
    listener(proc.path(), 200, alex, "/run/user/1000/wayland-1");
    // Reading this process's file waits until someone writes to it.
    let slow = proc.path().join("300");
    std::fs::create_dir(&slow).unwrap();
    let slow = slow.join("cgroup");
    let made = std::process::Command::new("mkfifo").arg(&slow).status();
    assert!(made.unwrap().success());

    let logind = FakeLogind::start(&bus.address).await;
    logind.already(Session::new("3", 1000, "alex", "tty"));
    let watcher = Watcher::spawn_with(WatchOptions {
        relist: Duration::from_millis(30),
        proc: Proc::at(proc.path()),
        search_overdue: Duration::from_secs(1),
        ..options(&bus)
    })
    .unwrap();
    let list = until(&watcher, "a listing", Option::is_some).await;
    assert_eq!(list.unwrap()[0].search, Search::Waiting);
    let bea = Session::new("5", 1001, "bea", "x11").in_background();
    logind.log_in(bea).await;
    until(&watcher, "bea", |l| agents(l) == ["5"]).await;
    let list = until(&watcher, "alex's search overdue", |l| cut_short(l) == ["3"]).await;
    assert_eq!(reported_sessions(&list.unwrap()).len(), 2);

    // Then it comes back. Later searches don't meet it again.
    let mut writer = std::fs::OpenOptions::new().write(true).open(&slow).unwrap();
    std::fs::remove_dir_all(slow.parent().unwrap()).unwrap();
    std::io::Write::write_all(&mut writer, b"0::/\n").unwrap();
    drop(writer);
    until(&watcher, "alex's desktop", |l| {
        agents(l) == ["3", "5"] && cut_short(l).is_empty()
    })
    .await;
}

/// A member with more open than a search reads is reported for as long as
/// that lasts. A desktop that was found before keeps its agent.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_who_opens_too_much_is_reported() {
    let Some(bus) = Bus::start() else { return };
    let proc = tempfile::tempdir().unwrap();
    let alex = "/user.slice/user-1000.slice/session-3.scope";
    listener(proc.path(), 200, alex, "/run/user/1000/wayland-1");
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(Session::new("3", 1000, "alex", "tty"));
    logind.already(Session::new("4", 1001, "bea", "tty").in_background());
    let watcher = Watcher::spawn_with(WatchOptions {
        relist: Duration::from_millis(30),
        proc: Proc::at(proc.path()).with_limits(Limits {
            entries: 50,
            time: Duration::from_secs(60),
        }),
        ..options(&bus)
    })
    .unwrap();
    until(&watcher, "alex's desktop", |l| agents(l) == ["3"]).await;

    let files = proc.path().join("200/fd");
    for n in 4..100 {
        std::os::unix::fs::symlink("/dev/null", files.join(n.to_string())).unwrap();
    }
    let list = until(&watcher, "too much", |l| {
        assert_eq!(agents(l), ["3"]);
        !cut_short(l).is_empty()
    })
    .await;
    assert_eq!(cut_short(&list), ["3"], "bea's is not alex's doing");

    for n in 4..100 {
        std::fs::remove_file(files.join(n.to_string())).unwrap();
    }
    until(&watcher, "enough", |l| {
        assert_eq!(agents(l), ["3"]);
        cut_short(l).is_empty()
    })
    .await;
}

/// The control groups systemd would have made, made by hand and removed
/// again with everything in them.
struct Groups {
    root: std::path::PathBuf,
    made: Vec<std::path::PathBuf>,
}

impl Groups {
    fn new() -> Groups {
        let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap();
        let root = mounts
            .lines()
            .find_map(|l| {
                let mut f = l.split(' ');
                let (_, path, kind) = (f.next()?, f.next()?, f.next()?);
                (kind == "cgroup2").then(|| path.into())
            })
            .expect("a cgroup2 mount");
        Groups {
            root,
            made: Vec::new(),
        }
    }

    /// Put process `pid` into `path`.
    fn put(&mut self, pid: u32, path: &str) {
        let mut dir = self.root.clone();
        for part in path.trim_start_matches('/').split('/') {
            dir.push(part);
            if !dir.exists() {
                std::fs::create_dir(&dir).expect("make a control group");
                self.made.push(dir.clone());
            }
        }
        std::fs::write(dir.join("cgroup.procs"), pid.to_string()).expect("move the process");
    }
}

impl Drop for Groups {
    fn drop(&mut self) {
        for dir in self.made.iter().rev() {
            for _ in 0..100 {
                if std::fs::remove_dir(dir).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

struct Running(std::process::Child);

impl Drop for Running {
    fn drop(&mut self) {
        // SAFETY: the pid is this value's own child, not yet waited for.
        unsafe { libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM) };
        let _ = self.0.wait();
    }
}

/// Real display servers, in the real `/proc`: `Xvfb` and a headless
/// `weston`, each as `nobody`, in control groups named as systemd names
/// them for a session and for the user's manager. Needs root (for the
/// groups, and because only root may look into another user's processes).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, a writable cgroup2 tree, Xvfb and weston"]
async fn real_display_servers_are_found_in_their_groups() {
    use std::os::unix::process::CommandExt as _;
    const NOBODY: u32 = 65534;
    let Some(bus) = Bus::start() else { return };
    let runtime = tempfile::tempdir().unwrap();
    std::os::unix::fs::chown(runtime.path(), Some(NOBODY), Some(NOBODY)).unwrap();
    let mut groups = Groups::new();
    let mut start = |program: &str, args: &[&str], group: &str| {
        let mut c = std::process::Command::new(program);
        common::die_with_the_test(&mut c);
        c.args(args)
            .env("XDG_RUNTIME_DIR", runtime.path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .uid(NOBODY)
            .gid(NOBODY);
        let child = Running(c.spawn().expect(program));
        groups.put(child.0.id(), group);
        child
    };
    let slice = "/user.slice/user-65534.slice";
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(Session::new("c91", NOBODY, "nobody", "tty"));
    let watcher = Watcher::spawn_with(WatchOptions {
        relist: Duration::from_millis(100),
        ..options(&bus)
    })
    .unwrap();
    let list = until(&watcher, "a listing", Option::is_some).await;
    assert_eq!(agents(&list), Vec::<String>::new());

    let is = |l: &List, pid: u32, kind: &str| {
        graphical_sessions(l.as_deref().unwrap_or_default())
            .first()
            .is_some_and(|s| s.kind == kind && s.display_server.as_ref().unwrap().pid == pid)
    };
    let xvfb = start(
        "Xvfb",
        &[":91", "-nolisten", "tcp"],
        &format!("{slice}/session-c91.scope"),
    );
    let list = until(&watcher, "Xvfb", |l| is(l, xvfb.0.id(), "x11")).await;
    let found = list.unwrap()[0].display_server.clone().unwrap();
    assert_eq!((found.uid, found.address.as_str()), (NOBODY, ":91"));
    drop(xvfb);
    until(&watcher, "the console", |l| {
        l.is_some() && agents(l).is_empty()
    })
    .await;

    let weston = start(
        "weston",
        &[
            "--backend=headless-backend.so",
            "--socket=wayland-91",
            "--idle-time=0",
        ],
        &format!("{slice}/user@65534.service"),
    );
    let list = until(&watcher, "weston", |l| is(l, weston.0.id(), "wayland")).await;
    let found = list.unwrap()[0].display_server.clone().unwrap();
    let socket = runtime.path().join("wayland-91");
    assert_eq!(found.address, socket.display().to_string());
}
