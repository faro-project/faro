//! What Faro says to systemd-resolved and systemd over D-Bus, and what it
//! makes of the answers: a stand-in on a private bus, files in a folder of
//! the test's own, as an ordinary user. The real ones: `rigs/dns.sh resolved`.
#![cfg(target_os = "linux")]

mod common;

use std::net::IpAddr;
use std::os::unix::fs::{symlink, PermissionsExt as _};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::dbus::Bus;
use common::resolve1::{FakeResolved, Link};
use faro_platform::dns::{DnsSetting, SystemDns as _};
use faro_platform_linux::dns::real::{BusAt, RealOs};
use faro_platform_linux::dns::{InPlace, LinuxSystemDns, LINUX_TARGET, NOT_WHOLE_MARKER};

struct World {
    /// (Before the bus, which it needs to end.)
    resolved: FakeResolved,
    dns: Arc<LinuxSystemDns<RealOs>>,
    dir: tempfile::TempDir,
    bus: Bus,
}

fn ips(s: &str) -> Vec<IpAddr> {
    s.split_whitespace().map(|s| s.parse().unwrap()).collect()
}

fn home() -> Link {
    Link {
        index: 7001,
        servers: vec![[192, 168, 1, 1]],
        domains: vec!["home.example".into()],
        default_route: true,
        over_tls: "no",
        managed: false,
    }
}

impl World {
    async fn new() -> Option<World> {
        let bus = Bus::start()?;
        let dir = tempfile::tempdir().unwrap();
        let at = |p: &str| dir.path().join(p);
        for d in ["etc/systemd", "run/systemd/resolve", "var/lib/faro"] {
            std::fs::create_dir_all(at(d)).unwrap();
        }
        std::fs::write(at("etc/nsswitch.conf"), "hosts: files dns\n").unwrap();
        std::fs::write(
            at("run/systemd/resolve/stub-resolv.conf"),
            "nameserver 127.0.0.53\n",
        )
        .unwrap();
        symlink(
            "../run/systemd/resolve/stub-resolv.conf",
            at("etc/resolv.conf"),
        )
        .unwrap();
        let folder = at("etc/systemd/resolved.conf.d");
        let resolved = FakeResolved::start(&bus.address, folder, vec![home()]).await;
        let os = RealOs::under(dir.path(), BusAt::Address(bus.lasting_address()));
        Some(World {
            resolved,
            dns: LinuxSystemDns::over(os, "/var/lib/faro").into(),
            dir,
            bus,
        })
    }

    async fn set(&self, servers: Option<&str>) -> Result<(), String> {
        let dns = self.dns.clone();
        let setting = DnsSetting {
            id: LINUX_TARGET.into(),
            servers: servers.map(ips),
        };
        let done = tokio::task::spawn_blocking(move || dns.set(&[setting]));
        done.await.unwrap().map_err(|e| e.to_string())
    }

    fn servers(&self) -> Option<Vec<IpAddr>> {
        self.dns.snapshot().unwrap().targets[0].servers.clone()
    }

    fn dropin(&self) -> Option<String> {
        let path = "etc/systemd/resolved.conf.d/zz-faro.conf";
        std::fs::read_to_string(self.dir.path().join(path)).ok()
    }

    /// `systemctl`, and systemd's own socket: it says the same as over the bus.
    fn systemctl(&self) {
        let at = |p: &str| self.dir.path().join(p);
        let script = r#"#!/bin/sh
cd "${0%/usr/bin/systemctl}"
case "$*" in
*show*)
    echo ActiveState=active
    echo InvocationID=$(readlink run/systemd/units/invocation:systemd-resolved.service)
    echo StateChangeTimestampMonotonic=$(cat since) ;;
*restart*)
    echo "$*" >> calls
    [ -e refuses ] && { echo "Operation refused" >&2; exit 4; }
    echo $$ > since
    ln -sfn $$ run/systemd/units/invocation:systemd-resolved.service ;;
esac
"#;
        std::fs::create_dir_all(at("usr/bin")).unwrap();
        std::fs::write(at("run/systemd/private"), "").unwrap();
        std::fs::write(at("since"), self.resolved.state().since.to_string()).unwrap();
        // Written by another process, or one that another test starts meanwhile
        // would hold it open.
        let wrote = std::process::Command::new("/bin/sh")
            .args(["-c", "printf %s \"$1\" > \"$2\" && chmod 755 \"$2\"", "-"])
            .arg(script)
            .arg(at("usr/bin/systemctl"))
            .status()
            .unwrap();
        assert!(wrote.success());
    }
}

const LO: &str = "127.0.0.1 ::1";

#[tokio::test(flavor = "multi_thread")]
async fn it_is_restarted_and_waited_for() {
    let Some(w) = World::new().await else { return };
    assert_eq!(w.servers(), None);
    w.set(Some(LO)).await.unwrap();
    // At once: `set` has waited.
    assert_eq!(w.servers(), Some(ips(LO)));
    assert_eq!(w.resolved.calls(), ["RestartUnit"]);
    let folder = w.dir.path().join("etc/systemd/resolved.conf.d");
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&folder), 0o755);
    assert_eq!(mode(&folder.join("zz-faro.conf")), 0o644);
    w.set(Some(LO)).await.unwrap();
    assert_eq!(w.resolved.calls(), Vec::<String>::new());
    w.dns.flush_cache().unwrap();
    assert_eq!(w.resolved.calls(), ["FlushCaches"]);
    assert_eq!(w.dns.look().unwrap().automatic, ips("192.168.1.1"));
    w.set(None).await.unwrap();
    assert_eq!(w.resolved.calls(), ["RestartUnit"]);
    assert_eq!(w.servers(), None);
    assert!(!folder.exists());
    // One that can read its files again isn't restarted for that, but at the
    // end.
    w.resolved.state().reload = true;
    w.set(Some(LO)).await.unwrap();
    assert_eq!(w.servers(), Some(ips(LO)));
    assert_eq!(w.resolved.calls(), ["ReloadUnit"]);
    w.set(None).await.unwrap();
    assert_eq!(w.resolved.calls(), ["RestartUnit"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn after_too_many_restarts_it_is_started_once_more() {
    let Some(w) = World::new().await else { return };
    w.resolved.state().failing = 1;
    w.set(Some(LO)).await.unwrap();
    assert_eq!(
        w.resolved.calls(),
        ["RestartUnit", "ResetFailedUnit", "StartUnit"]
    );
    assert_eq!(w.servers(), Some(ips(LO)));
    w.set(None).await.unwrap();
    // It stays dead: an error, and Faro's part is undone. The attempt to undo
    // it starts it again.
    w.resolved.calls();
    w.resolved.state().failing = 2;
    let e = w.set(Some(LO)).await.unwrap_err();
    assert!(e.contains("doesn't start"), "{e}");
    assert_eq!(w.dropin(), None);
    assert_eq!(w.servers(), None);
    assert_eq!(w.dns.look().unwrap().automatic, ips("192.168.1.1"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_of_networkds_is_changed_by_networkd() {
    let Some(w) = World::new().await else { return };
    let all = |managed| Link {
        domains: vec!["~.".into(), "home.example".into()],
        managed,
        ..home()
    };
    for (managed, by) in [
        (false, "org.freedesktop.resolve1.Manager SetLinkDomains"),
        (true, "org.freedesktop.network1.Manager SetLinkDomains"),
    ] {
        w.resolved.state().links = vec![all(managed)];
        w.resolved.calls();
        w.set(Some(LO)).await.unwrap();
        assert_eq!(w.servers(), Some(ips(LO)));
        assert_eq!(w.resolved.calls(), ["RestartUnit", by]);
        assert_eq!(w.resolved.state().links[0].domains, ["home.example"]);
        w.set(None).await.unwrap();
        assert_eq!(w.resolved.calls(), [by, "RestartUnit"]);
        assert_eq!(w.resolved.state().links[0].domains, ["~.", "home.example"]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_dns_with_the_clock_that_faro_has() {
    let Some(w) = World::new().await else { return };
    w.set(Some(LO)).await.unwrap();
    let encrypted = || {
        w.resolved.state().links = vec![Link {
            domains: vec!["~.".into()],
            over_tls: "yes",
            ..home()
        }];
    };
    encrypted();
    assert_eq!(w.servers(), Some(vec![NOT_WHOLE_MARKER]));
    w.set(Some(LO)).await.unwrap();
    assert_eq!(w.servers(), Some(ips(LO)));
    encrypted();
    let s = w.dns.snapshot().unwrap();
    assert!(s.encrypted_dns);
    assert_eq!(s.targets[0].servers, Some(ips(LO)));
    w.dns.os().ahead().store(700_000, Ordering::Relaxed);
    assert!(!w.dns.snapshot().unwrap().encrypted_dns);
}

#[tokio::test(flavor = "multi_thread")]
async fn stopped_shut_down_and_without_a_bus() {
    let Some(mut w) = World::new().await else {
        return;
    };
    w.set(Some(LO)).await.unwrap();
    w.resolved.stop().await;
    w.resolved.calls();
    assert_eq!(w.dns.look().unwrap().in_place, InPlace::Whole);
    w.set(Some(LO)).await.unwrap();
    w.dns.flush_cache().unwrap();
    assert_eq!(w.resolved.calls(), Vec::<String>::new(), "not started");
    w.resolved.begin().await;
    assert_eq!(w.servers(), Some(ips(LO)));

    w.resolved.state().stopping = true;
    w.set(None).await.unwrap();
    assert_eq!(w.resolved.calls(), Vec::<String>::new());
    assert_eq!(w.dropin(), None);
    w.resolved.state().stopping = false;
    w.resolved.begin().await;
    w.set(Some(LO)).await.unwrap();
    w.bus.stop();
    w.set(None).await.unwrap();
    assert_eq!(w.dropin(), None);
    assert!(!w.dir.path().join("var/lib/faro/dns-original").exists());
}

/// systemd's own note of the unit says whether it runs, not its socket:
/// systemd 258 starts it for whoever connects.
#[tokio::test(flavor = "multi_thread")]
async fn looking_starts_nothing() {
    let Some(w) = World::new().await else { return };
    let at = |p: &str| w.dir.path().join(p);
    let socket = at("run/systemd/resolve/io.systemd.Resolve");
    let socket = std::os::unix::net::UnixListener::bind(socket).unwrap();
    socket.set_nonblocking(true).unwrap();
    let units = at("run/systemd/units");
    for d in [&units, &at("run/systemd/system")] {
        std::fs::create_dir_all(d).unwrap();
    }
    let note = units.join("invocation:systemd-resolved.service");
    symlink("0123", &note).unwrap();
    w.set(Some(LO)).await.unwrap();
    std::fs::remove_file(&note).unwrap();
    w.resolved.stop().await;
    let look = w.dns.look().unwrap();
    assert!(!look.services.resolved);
    assert_eq!(look.in_place, InPlace::Whole);
    // It starts, and isn't on the bus yet.
    symlink("4567", &note).unwrap();
    let look = w.dns.look().unwrap();
    assert!(look.services.resolved);
    assert_eq!(look.in_place, InPlace::NotWhole, "what did it read?");
    w.resolved.begin().await;
    assert_eq!(w.dns.look().unwrap().in_place, InPlace::Whole);
    let e = socket.accept().unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock, "nobody connected");
    // Where there is no systemd nothing is started by it.
    std::fs::remove_dir(at("run/systemd/system")).unwrap();
    std::fs::remove_file(&note).unwrap();
    assert!(w.dns.look().unwrap().services.resolved);
    assert!(socket.accept().is_ok());
}

/// The kernel's table says whose the socket at `127.0.0.53` is.
#[cfg(target_endian = "little")]
#[tokio::test(flavor = "multi_thread")]
async fn another_program_has_its_address() {
    let Some(w) = World::new().await else { return };
    let net = w.dir.path().join("proc/thread-self/net");
    std::fs::create_dir_all(&net).unwrap();
    let answers = |user: u32| {
        let line = format!("1: 3500007F:0035 00000000:0000 07 0:0 0:0 0 {user} 0 1 2 0 0\n");
        std::fs::write(net.join("udp"), line).unwrap();
    };
    // SAFETY: always works.
    let me = unsafe { libc::getuid() };
    answers(me);
    w.set(Some(LO)).await.unwrap();
    assert_eq!(w.servers(), Some(ips(LO)));
    answers(me + 1);
    assert_eq!(w.servers(), Some(vec![NOT_WHOLE_MARKER]));
    w.resolved.stop().await;
    assert_eq!(w.servers(), Some(vec![NOT_WHOLE_MARKER]));
    w.set(Some(LO)).await.unwrap();
    assert_eq!(w.servers(), Some(ips(LO)));
    let file = w.dir.path().join("etc/resolv.conf");
    assert!(std::fs::read_to_string(&file)
        .unwrap()
        .contains("nameserver 127.0.0.1\n"));
    assert_eq!(w.dns.look().unwrap().automatic, ips("192.168.1.1"));
    w.set(None).await.unwrap();
    assert!(std::fs::symlink_metadata(&file).unwrap().is_symlink());
}

/// It runs, but the bus was restarted, or isn't there yet: whose the socket
/// is is known by its folder. (As root that can't be told here: the folder is
/// the test's own.)
#[cfg(target_endian = "little")]
#[tokio::test(flavor = "multi_thread")]
async fn it_runs_and_is_not_on_the_bus() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let at = |p: &str| w.dir.path().join(p);
    let net = at("proc/thread-self/net");
    for d in [
        "proc/thread-self/net",
        "run/systemd/units",
        "run/systemd/system",
    ] {
        std::fs::create_dir_all(at(d)).unwrap();
    }
    symlink(
        "0",
        at("run/systemd/units/invocation:systemd-resolved.service"),
    )
    .unwrap();
    let answers = |user: u32| {
        let line = format!("1: 3500007F:0035 00000000:0000 07 0:0 0:0 0 {user} 0 1 2 0 0\n");
        std::fs::write(net.join("udp"), line).unwrap();
    };
    // SAFETY: always works.
    let me = unsafe { libc::getuid() };
    answers(me);
    w.set(Some(LO)).await.unwrap();
    w.resolved.loses_the_bus().await;
    w.resolved.calls();
    w.systemctl();
    for bus in [true, false] {
        if !bus {
            w.bus.stop();
        }
        let look = w.dns.look().unwrap();
        assert!(look.services.resolved && !look.heard && look.has_read);
        assert_eq!(look.in_place, InPlace::Whole, "{bus}");
        if me != 0 {
            answers(me + 1);
            assert_eq!(w.servers(), Some(vec![NOT_WHOLE_MARKER]), "{bus}");
            answers(me);
        }
    }
    // The file is put right all the same.
    let file = w.dir.path().join("etc/resolv.conf");
    std::fs::remove_file(&file).unwrap();
    for _ in 0..2 {
        std::fs::write(&file, "nameserver 8.8.8.8\n").unwrap();
        assert_eq!(w.servers(), Some(vec![NOT_WHOLE_MARKER]));
        w.set(Some(LO)).await.unwrap();
        assert_eq!(w.servers(), Some(ips(LO)));
    }
    assert_eq!(w.resolved.calls(), Vec::<String>::new());
}

/// Judged by its files, and told by systemd at its own socket.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_bus_it_is_told_by_systemd_itself() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let at = |p: &str| w.dir.path().join(p);
    for d in ["run/systemd/units", "run/systemd/system"] {
        std::fs::create_dir_all(at(d)).unwrap();
    }
    symlink(
        "0",
        at("run/systemd/units/invocation:systemd-resolved.service"),
    )
    .unwrap();
    w.set(Some(LO)).await.unwrap();
    w.resolved.loses_the_bus().await;
    w.bus.stop();
    w.resolved.calls();
    // Nobody can say that it wasn't told to read its files again.
    assert_eq!(w.servers(), Some(vec![NOT_WHOLE_MARKER]));
    w.systemctl();
    assert_eq!(w.servers(), Some(ips(LO)));

    // Its note of a link that takes every name: this computer's loopback
    // stands for one, the other isn't there.
    let notes = at("run/systemd/resolve/netif");
    std::fs::create_dir_all(&notes).unwrap();
    let note = "SERVERS=10.8.0.1\nDOMAINS=~.\n";
    std::fs::write(notes.join("999999"), note).unwrap();
    assert_eq!(w.servers(), Some(ips(LO)));
    std::fs::write(notes.join("1"), note).unwrap();
    assert_eq!(w.servers(), Some(vec![NOT_WHOLE_MARKER]));
    std::fs::remove_file(notes.join("1")).unwrap();
    assert_eq!(w.servers(), Some(ips(LO)));

    // Its drop-in goes: it must be told, and first nobody can.
    std::fs::remove_file(at("etc/systemd/resolved.conf.d/zz-faro.conf")).unwrap();
    std::fs::remove_file(at("run/systemd/private")).unwrap();
    for _ in 0..2 {
        assert_eq!(w.servers(), Some(vec![NOT_WHOLE_MARKER]));
        let e = w.set(Some(LO)).await.unwrap_err();
        assert!(e.contains("can't be reached"), "{e}");
        assert!(w.dropin().is_some());
    }
    assert_eq!(
        w.servers(),
        Some(vec![NOT_WHOLE_MARKER]),
        "it hasn't read it"
    );
    // Now it can be reached.
    std::fs::write(at("run/systemd/private"), "").unwrap();
    let restarts = || {
        let calls = std::fs::read_to_string(at("calls")).unwrap_or_default();
        calls.lines().count()
    };
    w.set(Some(LO)).await.unwrap();
    assert_eq!((w.servers(), restarts()), (Some(ips(LO)), 1));
    w.set(Some(LO)).await.unwrap();
    assert_eq!(restarts(), 1);
    // Another run, of which nobody knows what it read, and systemd refuses to
    // restart it.
    let run = at("run/systemd/units/invocation:systemd-resolved.service");
    std::fs::remove_file(&run).unwrap();
    symlink("another", &run).unwrap();
    std::fs::write(at("refuses"), "").unwrap();
    assert_eq!(w.servers(), Some(vec![NOT_WHOLE_MARKER]));
    let e = w.set(Some(LO)).await.unwrap_err();
    assert!(e.contains("Operation refused"), "{e}");
    assert_eq!(w.servers(), Some(vec![NOT_WHOLE_MARKER]));
    std::fs::remove_file(at("refuses")).unwrap();
    w.dns.os().ahead().store(30_000, Ordering::Relaxed);
    w.set(Some(LO)).await.unwrap();
    assert_eq!((w.servers(), restarts()), (Some(ips(LO)), 3));
    // Back, and the first pointing, the same way.
    w.set(None).await.unwrap();
    assert_eq!((w.servers(), restarts()), (None, 4));
    w.set(Some(LO)).await.unwrap();
    assert_eq!((w.servers(), restarts()), (Some(ips(LO)), 5));
    assert_eq!(w.resolved.calls(), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn its_signals_are_told_and_again_after_the_bus_came_back() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let seen = Arc::new(AtomicU32::new(0));
    let n = seen.clone();
    let watch = w
        .dns
        .watch(Arc::new(move || {
            n.fetch_add(1, Ordering::SeqCst);
        }))
        .unwrap();
    let count = || seen.load(Ordering::SeqCst);
    let more_than = |before: u32, what: &str| {
        let end = Instant::now() + Duration::from_secs(20);
        while count() <= before {
            assert!(Instant::now() < end, "never: {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(300));
    };
    // Which of its servers it asks just now is no news.
    w.resolved.says("CurrentDNSServer").await;
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(count(), 0);
    w.resolved.says("DNS").await;
    more_than(0, "a server");
    let before = count();
    w.resolved.stop().await;
    more_than(before, "it stopped");
    let before = count();
    let stub = "run/systemd/resolve/stub-resolv.conf";
    std::fs::write(w.dir.path().join(stub), "nameserver 127.0.0.53\nsearch x\n").unwrap();
    more_than(before, "its file");
    let before = count();
    w.bus.stop();
    w.bus.start_again();
    more_than(before, "the bus is back");
    let folder = w.dir.path().join("etc/systemd/resolved.conf.d");
    let again = FakeResolved::start(&w.bus.address, folder, vec![]).await;
    let before = count();
    again.says("DNS").await;
    more_than(before, "a server, on the new bus");
    drop(watch);
}
