//! The service's look at a session's programs, on a bus and a PipeWire of
//! the test's own (LINUX.md §5.4). Every stand-in is this test program,
//! which isn't the system's anything. The real programs, on real desktops
//! and as root, are `rigs/session-programs.sh`.

#![cfg(target_os = "linux")]

mod common;

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::dbus::Bus;
use common::pw::Daemon;
use faro_platform_linux::session_programs::{
    connect_as, look_at, About, Finding, Look, Note, Role,
};

fn me() -> u32 {
    // SAFETY: no preconditions.
    unsafe { libc::geteuid() }
}

fn in_order() -> Look {
    Look::default()
}

fn not_known(roles: &[Role]) -> Look {
    let programs = || roles.iter().copied().map(About::Program);
    Look {
        notes: programs().map(Note::NotKnown).collect(),
        unknown: programs().collect(),
        ..Look::default()
    }
}

/// Where the bus's socket, called `bus`, is.
fn runtime(bus: &Bus) -> PathBuf {
    let path = bus.address.strip_prefix("unix:path=").expect("a path");
    let path = Path::new(path.split(',').next().unwrap());
    path.parent().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_holds_a_name_of_the_system_s() {
    let Some(bus) = Bus::start() else { return };
    let runtime = runtime(&bus);
    let roles = [
        Role::Bus,
        Role::Portal,
        Role::GnomePortal,
        Role::KdePortal,
        Role::GnomeShell,
        Role::Kwin,
    ];
    let look = async || look_at(&runtime, me(), &roles).await;
    assert_eq!(look().await, in_order());

    let conn = zbus::connection::Builder::address(bus.address.as_str())
        .unwrap()
        .build()
        .await
        .unwrap();
    for role in roles {
        for name in role.bus_names() {
            conn.request_name(*name).await.unwrap();
            let want = Look {
                found: vec![Finding::NotTheSystems(role)],
                ..in_order()
            };
            assert_eq!(look().await, want, "{name}");
            // Another desktop's names are not looked at.
            assert_eq!(look_at(&runtime, me(), &[Role::Bus]).await, in_order());
            conn.release_name(*name).await.unwrap();
        }
    }
    assert_eq!(look().await, in_order());
}

/// The system's bus, started with a configuration of the member's that
/// refuses to say who holds a name.
#[tokio::test(flavor = "multi_thread")]
async fn a_bus_that_refuses_to_say_who_holds_a_name() {
    for method in ["GetConnectionUnixProcessID", "GetNameOwner"] {
        let rule = format!(
            r#"<deny send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus" send_member="{method}"/>"#
        );
        let Some(bus) = Bus::start_ruled(&rule) else {
            return;
        };
        let conn = zbus::connection::Builder::address(bus.address.as_str())
            .unwrap()
            .build()
            .await
            .unwrap();
        conn.request_name("org.kde.KWin").await.unwrap();
        // Of a name that nobody has, only one of them is refused.
        let roles = [Role::Bus, Role::Kwin, Role::Portal];
        let look = look_at(&runtime(&bus), me(), &roles).await;
        let unknown = match method {
            "GetNameOwner" => &roles[..],
            _ => &roles[..2],
        };
        let want = Look {
            found: vec![Finding::BusRefuses],
            unknown: unknown.iter().copied().map(About::Program).collect(),
            ..not_known(&[Role::Bus])
        };
        assert_eq!(look, want, "{method}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sockets_that_somebody_else_answers() {
    let dir = tempfile::tempdir().unwrap();
    let roles = [Role::Bus, Role::PipeWire];
    // Not there: that isn't known.
    assert_eq!(look_at(dir.path(), me(), &roles).await, not_known(&roles));

    // Nobody accepts: nor is that.
    let listeners = ["bus", "pipewire-0"].map(|n| UnixListener::bind(dir.path().join(n)).unwrap());
    assert_eq!(look_at(dir.path(), me(), &roles).await, not_known(&roles));

    // This program does, and keeps the connection or closes it.
    let another = Look {
        found: roles.map(Finding::NotTheSystems).to_vec(),
        ..in_order()
    };
    let (keep, closes) = (Vec::new(), std::sync::atomic::AtomicBool::new(false));
    let shared = std::sync::Arc::new((std::sync::Mutex::new(keep), closes));
    for l in listeners {
        let shared = shared.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                if !shared.1.load(std::sync::atomic::Ordering::SeqCst) {
                    shared.0.lock().unwrap().push(s);
                }
            }
        });
    }
    assert_eq!(look_at(dir.path(), me(), &roles).await, another);
    shared.1.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(look_at(dir.path(), me(), &roles).await, another);
}

/// One program that can't be asked says nothing of the others.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_not_known_is_only_what_was_not_said() {
    let desktop = [
        Role::Bus,
        Role::Portal,
        Role::GnomeShell,
        Role::PipeWire,
        Role::SessionManager,
    ];
    let Some(bus) = Bus::start() else { return };
    let look = look_at(&runtime(&bus), me(), &desktop).await;
    assert_eq!(look, not_known(&[Role::PipeWire]));

    // No bus: one cause for the log, and nothing is known that it would say.
    let nothing = tempfile::tempdir().unwrap();
    let look = look_at(nothing.path(), me(), &desktop).await;
    let mut want = not_known(&[Role::Bus, Role::PipeWire]);
    want.unknown.extend([
        About::Program(Role::Portal),
        About::Program(Role::GnomeShell),
        About::Extension,
    ]);
    assert_eq!(look, want);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_system_s_pipewire() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let look = || look_at(daemon.runtime(), me(), &[Role::PipeWire]);
    assert_eq!(look().await, in_order());
    // Stopped, it accepts nothing.
    daemon.signal(libc::SIGSTOP);
    assert_eq!(look().await, not_known(&[Role::PipeWire]));
    daemon.signal(libc::SIGCONT);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(look().await, in_order());
}

#[test]
fn only_a_socket_of_the_account_s_own_is_connected_to() {
    let dir = tempfile::tempdir().unwrap();
    let to = |name: &str, uid| connect_as(dir.path(), name, uid);
    let _listener = UnixListener::bind(dir.path().join("real")).unwrap();
    std::os::unix::fs::symlink("real", dir.path().join("link")).unwrap();
    std::fs::write(dir.path().join("file"), "").unwrap();
    assert!(to("real", me()).unwrap().is_some());
    assert!(to("nothing", me()).unwrap().is_none());
    for (name, uid) in [("link", me()), ("file", me()), ("real", me() + 1)] {
        assert!(to(name, uid).is_err(), "{name}");
    }
    // Nor is the directory followed.
    let link = dir.path().join("dir");
    std::os::unix::fs::symlink(dir.path(), &link).unwrap();
    assert!(connect_as(&link, "real", me()).is_err());
}
