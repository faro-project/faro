//! The same with the real systemd-resolved and a real systemd, and with
//! systemd-networkd or (`nm_…`) NetworkManager for the network
//! (`rigs/dns.sh resolved`, `nm-resolved`). What a member does is done with
//! their tools: `resolvectl`, `networkctl`, `nmcli`, `systemctl`.
//!
//! Stand-ins: a VPN is an empty tunnel, a server that speaks DNS over TLS
//! isn't there at all (none is asked).

use super::*;

const FOLDER: &str = "/etc/systemd/resolved.conf.d";
const DROPIN: &str = "/etc/systemd/resolved.conf.d/zz-faro.conf";
const STUB: &str = "../run/systemd/resolve/stub-resolv.conf";
/// A link to the number of its run.
const RUN: &str = "/run/systemd/units/invocation:systemd-resolved.service";
const NETWORK: &str = "/etc/systemd/network/10-eth0.network";
const NM_CONNECTION: &str = "/etc/NetworkManager/system-connections/home.nmconnection";

/// A command that must succeed.
pub(super) fn ok(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).output().unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "{program} {args:?}: {said}\n{}",
        now()
    );
    said
}

pub(super) fn systemctl(what: &str, unit: &str) {
    ok("systemctl", &[what, unit]);
}

/// The member restarts it. systemd doesn't count it among those of Faro's,
/// which with these many would be too many.
fn restart_resolved() {
    systemctl("reset-failed", "systemd-resolved");
    systemctl("restart", "systemd-resolved");
}

/// Without what changes with every lookup and restart.
fn status() -> String {
    let all = ok("resolvectl", &["--no-pager", "status"]);
    let lines = all.lines().filter(|l| !l.contains("Current DNS Server"));
    lines.collect::<Vec<_>>().join("\n")
}

pub(super) fn whole() -> bool {
    LinuxSystemDns::of_this_computer(Path::new(STATE))
        .look()
        .is_ok_and(|l| l.in_place == InPlace::Whole)
}

/// The network's cable, and an address and `server` from networkd.
fn networkd(server: &str) -> Rig {
    let r = cable();
    networkd_says(server);
    systemctl("restart", "systemd-networkd");
    connected(r, server)
}

fn networkd_says(server: &str) {
    write(
        NETWORK,
        &format!(
            "[Match]\nName=eth0\n[Network]\nAddress={HERE}/24\nGateway={FIRST}\nDNS={server}\n\
             Domains=home.example\nLinkLocalAddressing=no\n"
        ),
    );
}

/// The same from NetworkManager.
fn network_manager(server: &str) -> Rig {
    let r = cable();
    write(
        "/etc/NetworkManager/conf.d/11-rig.conf",
        "[device-rig]\nmatch-device=interface-name:eth*\nmanaged=1\n",
    );
    nm_says(server, "home.example;");
    systemctl("restart", "NetworkManager");
    until("NetworkManager", || {
        run("nmcli", &["connection", "up", "home"]).contains("successfully")
    });
    connected(r, server)
}

/// (Not by `nmcli connection modify`: Ubuntu's would call netplan, which isn't
/// here.)
fn nm_says(server: &str, domains: &str) {
    write(
        NM_CONNECTION,
        &format!(
            "[connection]\nid=home\nuuid=11111111-2222-3333-4444-555555555555\ntype=ethernet\n\
             interface-name=eth0\n[ipv4]\nmethod=manual\naddress1={HERE}/24,{FIRST}\ndns={server};\n\
             dns-search={domains}\n[ipv6]\nmethod=disabled\n"
        ),
    );
    let only_roots = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    std::fs::set_permissions(NM_CONNECTION, only_roots).unwrap();
}

fn cable() -> Rig {
    only_in_the_sandbox();
    std::fs::create_dir_all("/etc/systemd/network").unwrap();
    let mut r = Rig::unplugged();
    r.suffix_is_the_networks = true;
    network("eth0", &[FIRST, SECOND], PAGE, &r.log, || {});
    // Ubuntu's own, whatever the packages made of it.
    write(
        "/etc/nsswitch.conf",
        "passwd: files\ngroup: files\nhosts: files mdns4_minimal [NOTFOUND=return] dns\n",
    );
    restart_resolved();
    assert_eq!(std::fs::read_link(RESOLV).unwrap(), Path::new(STUB));
    r
}

fn connected(r: Rig, server: &str) -> Rig {
    until("connected", || {
        ok("resolvectl", &["dns", "eth0"]).contains(server)
            && user(&format!("getent hosts first.{ALLOWED}")).contains(PAGE)
    });
    println!("{}", status());
    r
}

impl Rig {
    fn pointed_with_resolved(&self) -> Faro {
        let f = self.faro();
        f.filter.send(list(&[BLOCKED])).unwrap();
        until("pointed", || f.running() && whole());
        f
    }

    /// Everything as it was, which `before` says.
    fn end_with_resolved(&self, f: Faro, before: &str) {
        self.end(f);
        assert!(!Path::new(DROPIN).exists());
        assert_eq!(status(), before);
        assert_eq!(std::fs::read_link(RESOLV).unwrap(), Path::new(STUB));
    }

    /// The other ways to ask that people have.
    fn filtered_for_all(&self, server: &str) {
        self.filtered(server);
        self.log.lock().unwrap().clear();
        let query = |name: &str| user(&format!("resolvectl --no-pager query {name}"));
        assert!(query(BLOCKED).contains("not found"), "{}", query(BLOCKED));
        assert!(query(ALLOWED).contains(PAGE), "{}", query(ALLOWED));
        let dig = |name: &str| user(&format!("dig +time=3 {name}"));
        assert!(dig(BLOCKED).contains("NXDOMAIN"), "{}", dig(BLOCKED));
        assert!(dig(ALLOWED).contains(PAGE), "{}", dig(ALLOWED));
        // The member's own program that asks over D-Bus, through glibc.
        assert!(!self.asked().iter().any(|a| a.name.ends_with(BLOCKED)));
    }
}

/// What the page says in the real Chrome, as it is installed: secure DNS on
/// automatic.
pub(super) fn chrome(name: &str) -> String {
    user(&format!(
        "d=$(mktemp -d) && HOME=$d timeout 60 google-chrome --headless=new --no-proxy-server \
         --no-first-run --user-data-dir=$d/profile --dump-dom http://{name}/ 2>&1; echo \"ended: $?\"; rm -rf $d"
    ))
}

pub(super) fn in_chrome(r: &Rig) {
    r.log.lock().unwrap().clear();
    let page = chrome(BLOCKED);
    assert!(!page.contains("the page of"), "{page}");
    let why = page.lines().find(|l| l.contains("ERR_NAME_NOT_RESOLVED"));
    let why = why.unwrap_or_else(|| panic!("{page}")).to_owned();
    let name = format!("chrome.{ALLOWED}");
    let page = chrome(&name);
    assert!(page.contains(&format!("the page of {name}")), "{page}");
    assert!(!r.asked().iter().any(|a| a.name.ends_with(BLOCKED)));
    println!("Chrome: refused ({why}), and opened");
}

pub(super) fn dns_changed(f: &Faro) -> usize {
    let said = f.said();
    let reported = said.iter().filter(|s| !s.starts_with("restored"));
    reported.filter(|s| s.contains("DnsChanged")).count()
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn pointed_and_put_back() {
    let r = networkd(FIRST);
    let before = status();
    let folder = Path::new(FOLDER).exists();
    r.unfiltered(FIRST);
    assert!(chrome(BLOCKED).contains("the page of"), "{}", now());
    let f = r.pointed_with_resolved();
    r.filtered_for_all(FIRST);
    in_chrome(&r);
    // Beside resolved's own address (BLOCKING.md, K9).
    let listening = std::fs::read_to_string("/proc/self/net/udp").unwrap();
    for at in ["0100007F:0035", "3500007F:0035"] {
        assert!(listening.contains(at), "{at}: {listening}");
    }
    assert_eq!(std::fs::read_link(RESOLV).unwrap(), Path::new(STUB));
    f.quiet();
    // The rest of the network's names go to its own server.
    r.log.lock().unwrap().clear();
    user("getent hosts printer.home.example");
    let asked = r.asked();
    assert!(
        !asked.is_empty() && asked.iter().all(|a| !a.by_faro),
        "{asked:?}"
    );
    println!("{}", now());
    r.end_with_resolved(f, &before);
    assert_eq!(Path::new(FOLDER).exists(), folder);
    r.unfiltered(FIRST);
}

/// As Fedora has it: glibc asks resolved itself, not by its address.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn through_glibcs_own_module() {
    let r = networkd(FIRST);
    write(
        "/etc/nsswitch.conf",
        "passwd: files\ngroup: files\nhosts: files myhostname resolve [!UNAVAIL=return] dns\n",
    );
    let before = status();
    r.unfiltered(FIRST);
    let f = r.pointed_with_resolved();
    r.filtered_for_all(FIRST);
    f.quiet();
    r.end_with_resolved(f, &before);
    r.unfiltered(FIRST);
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn it_forgets_what_it_had() {
    let r = networkd(FIRST);
    let before = status();
    let times = |name: &str| r.asked().iter().filter(|a| a.name == name).count();
    let found = |name: &str| !user(&format!("getent ahostsv4 {name}")).is_empty();
    let later = format!("later.{ALLOWED}");
    let cached = |name: &str| {
        assert!(found(name));
        let once = times(name);
        assert!(once > 0 && found(name));
        assert_eq!(times(name), once, "resolved has it");
    };
    // Told to forget.
    cached(&later);
    let once = times(&later);
    LinuxSystemDns::of_this_computer(Path::new(STATE))
        .flush_cache()
        .unwrap();
    assert!(found(&later));
    assert_eq!(times(&later), once + 1);
    cached(BLOCKED);
    let f = r.pointed_with_resolved();
    assert!(!found(BLOCKED));
    // It keeps no answers of a server on this computer
    // (`CacheFromLocalhost=`), so none is older than the list.
    assert!(found(&later));
    f.filter.send(list(&[BLOCKED, &later])).unwrap();
    until("refused, too", || !found(&later));
    r.end_with_resolved(f, &before);
    assert!(found(BLOCKED));
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn another_network() {
    let r = networkd(FIRST);
    let f = r.pointed_with_resolved();
    r.filtered(FIRST);
    networkd_says(SECOND);
    ok("networkctl", &["reload"]);
    ok("networkctl", &["reconfigure", "eth0"]);
    until("known", || f.asks() == [ip(SECOND)]);
    until("asked", || {
        user(&format!("getent hosts wait.{ALLOWED}"));
        r.asked()
            .last()
            .is_some_and(|a| a.server == ip(SECOND) && a.by_faro)
    });
    r.filtered(SECOND);
    f.quiet();
    r.end(f);
    r.unfiltered(SECOND);
}

/// A member has the network take every name, with their own tool.
fn a_network_takes_every_name(r: &Rig) {
    let before = status();
    let f = r.pointed_with_resolved();
    let take = || {
        ok("resolvectl", &["domain", "eth0", "home.example", "~."]);
        until("put right", || {
            !ok("resolvectl", &["domain", "eth0"]).contains("~.") && whole()
        });
        r.filtered(FIRST);
    };
    take();
    f.quiet();
    f.later(660_000);
    take();
    f.quiet();
    f.later(60_000);
    take();
    until("reported", || !f.said().is_empty());
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!((f.said().len(), dns_changed(&f)), (1, 1), "{:?}", f.said());
    r.end(f);
    // As the member had it last. (NetworkManager gives resolved its own
    // settings again whenever that starts, whoever starts it.)
    if !Path::new(NM_CONNECTION).exists() {
        assert!(ok("resolvectl", &["domain", "eth0"]).contains("~."));
    }
    ok("resolvectl", &["domain", "eth0", "home.example"]);
    until("as before", || status() == before);
    r.unfiltered(FIRST);
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_network_of_networkds_that_takes_every_name() {
    a_network_takes_every_name(&networkd(FIRST));
}

/// And over TLS, as those do who switch encrypted DNS on for the whole
/// computer.
fn encrypted_dns(r: &Rig) {
    let f = r.pointed_with_resolved();
    let switch_on = || {
        ok("resolvectl", &["dnsovertls", "eth0", "yes"]);
        ok("resolvectl", &["domain", "eth0", "~."]);
    };
    switch_on();
    until("put right", whole);
    r.filtered(FIRST);
    f.quiet();
    f.later(120_000);
    switch_on();
    until("reported", || {
        f.later(1_000);
        !f.said().is_empty()
    });
    std::thread::sleep(Duration::from_secs(3));
    let said = f.said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("Encrypted"), "{said:?}");
    // Switched off again.
    ok("resolvectl", &["domain", "eth0", "home.example"]);
    ok("resolvectl", &["dnsovertls", "eth0", "no"]);
    until("restored", || {
        f.later(60_000);
        f.running() && f.said().iter().any(|s| s.starts_with("restored"))
    });
    println!("{:?}", f.said());
    assert_eq!(dns_changed(&f), 0, "{:?}", f.said());
    r.filtered(FIRST);
    r.end(f);
    r.unfiltered(FIRST);
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn encrypted_dns_once_and_again() {
    encrypted_dns(&networkd(FIRST));
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_file_of_the_members_after_faros() {
    let r = networkd(FIRST);
    let theirs = format!("{FOLDER}/zzz-mine.conf");
    // One that is read before Faro's makes no difference.
    std::fs::create_dir_all(FOLDER).unwrap();
    write(
        &format!("{FOLDER}/dns_servers.conf"),
        &format!("[Resolve]\nDNS={SECOND}\n"),
    );
    restart_resolved();
    let before = status();
    let f = r.pointed_with_resolved();
    assert_eq!(f.asks(), [ip(FIRST), ip(SECOND)]);
    r.filtered(FIRST);
    f.quiet();
    write(&theirs, &format!("[Resolve]\nDNS={SECOND}\n"));
    restart_resolved();
    until("reported", || !f.said().is_empty());
    assert_eq!(dns_changed(&f), 1, "{:?}", f.said());
    // Faro doesn't restart it again and again.
    let since = || {
        ok(
            "systemctl",
            &["show", "-P", "InvocationID", "systemd-resolved"],
        )
    };
    let this = since();
    for _ in 0..5 {
        f.later(60_000);
        std::thread::sleep(Duration::from_secs(1));
    }
    assert_eq!(since(), this);
    // Nobody tells resolved that the file is gone, so Faro does.
    std::fs::remove_file(&theirs).unwrap();
    until("on again", || {
        f.later(60_000);
        f.running() && whole()
    });
    r.filtered(FIRST);
    r.end_with_resolved(f, &before);
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn others_restart_stop_and_start_it() {
    let r = networkd(FIRST);
    let before = status();
    let f = r.pointed_with_resolved();
    systemctl("restart", "systemd-resolved");
    r.filtered(FIRST);
    f.quiet();
    systemctl("stop", "systemd-resolved");
    f.quiet();
    r.log.lock().unwrap().clear();
    for name in [BLOCKED, ALLOWED] {
        assert_eq!(user(&format!("timeout 3 getent hosts {name}")), "");
    }
    assert!(r.asked().is_empty(), "nobody is asked at all");
    assert_eq!(
        run("systemctl", &["is-active", "systemd-resolved"]),
        "inactive\n"
    );
    systemctl("start", "systemd-resolved");
    r.filtered(FIRST);
    f.quiet();
    // Restarted until systemd has had enough, just when Faro ends.
    for _ in 0..4 {
        systemctl("restart", "systemd-resolved");
    }
    r.end_with_resolved(f, &before);
    r.unfiltered(FIRST);
}

/// While resolved is stopped, another program answers at its address, which
/// `resolv.conf` goes on naming. Then resolved is back, and can't listen there.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn another_program_at_its_address() {
    let r = networkd(FIRST);
    let before = status();
    let f = r.pointed_with_resolved();
    r.filtered(FIRST);
    systemctl("stop", "systemd-resolved");
    f.quiet();
    assert!(!faros_file(), "nobody answers there, so it is left alone");
    dns_server(ip("127.0.0.53"), PAGE.parse().unwrap(), r.log.clone());
    assert!(user(&format!("getent hosts {BLOCKED}")).contains(PAGE));
    until("put right", || faros_file() && whole());
    r.filtered(FIRST);
    f.quiet();
    // The member makes it as it was, so back to that program.
    let link_again = || {
        std::fs::remove_file(RESOLV).unwrap();
        std::os::unix::fs::symlink(STUB, RESOLV).unwrap();
    };
    link_again();
    until("reported", || !f.said().is_empty());
    until("put right", || faros_file() && whole());
    assert_eq!((f.said().len(), dns_changed(&f)), (1, 1), "{:?}", f.said());
    systemctl("start", "systemd-resolved");
    link_again();
    until("put right", || faros_file() && whole());
    r.filtered(FIRST);
    r.end_with_resolved(f, &before);
    // It runs, and its address is still the other's.
    assert!(user(&format!("getent hosts {BLOCKED}")).contains(PAGE));
    let f = r.pointed_with_resolved();
    assert!(faros_file());
    r.filtered(FIRST);
    f.quiet();
    r.end_with_resolved(f, &before);
}

/// `/etc/resolv.conf` written by hand as people do it, so through the link
/// into resolved's own file.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_server_written_into_its_file() {
    let r = networkd(FIRST);
    let before = status();
    let f = r.pointed_with_resolved();
    r.filtered(FIRST);
    write(RESOLV, &format!("nameserver {SECOND}\n"));
    assert_eq!(std::fs::read_link(RESOLV).unwrap(), Path::new(STUB));
    r.unfiltered(SECOND);
    until("put right", || faros_file() && whole());
    r.filtered(FIRST);
    f.quiet();
    r.end_with_resolved(f, &before);
    r.unfiltered(FIRST);
    // And before Faro.
    write(RESOLV, &format!("nameserver {SECOND}\n"));
    r.unfiltered(SECOND);
    let f = r.pointed_with_resolved();
    r.filtered(FIRST);
    f.quiet();
    r.end_with_resolved(f, &before);
    r.unfiltered(FIRST);
}

/// systemd-resolved isn't always on the bus while it runs: for a moment at
/// each start, and after a restart of the bus until it is restarted itself.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn it_runs_and_is_not_on_the_bus() {
    let r = networkd(FIRST);
    let before = status();
    // Looks from another process, as fast as they come, at each start of it.
    let f = r.pointed_with_resolved();
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let looks: Vec<_> = (0..3)
            .map(|_| {
                s.spawn(|| {
                    let dns = LinuxSystemDns::of_this_computer(Path::new(STATE));
                    let (mut all, mut wrong) = (0, Vec::new());
                    while !done.load(Ordering::SeqCst) {
                        all += 1;
                        match dns.look() {
                            Ok(l) if l.in_place == InPlace::Whole && !l.address_taken => {}
                            Ok(l) => wrong.push(l.to_string()),
                            Err(e) => wrong.push(e.to_string()),
                        }
                    }
                    (all, wrong)
                })
            })
            .collect();
        // (One look in some thousands meets the worst moment.)
        for _ in 0..60 {
            restart_resolved();
            std::thread::sleep(Duration::from_millis(300));
        }
        done.store(true, Ordering::SeqCst);
        for l in looks {
            let (all, wrong) = l.join().unwrap();
            println!("{all} looks, {} of them wrong", wrong.len());
            assert!(wrong.is_empty(), "{}", wrong[0]);
        }
    });
    f.quiet();

    let link = || std::fs::read_link(RESOLV).is_ok_and(|l| l == Path::new(STUB));
    let deaf = || {
        !run("busctl", &["--system", "--no-legend", "list", "--unique"]).contains("systemd-resolve")
    };
    assert!(!deaf());
    systemctl("restart", "dbus.service");
    f.quiet();
    assert!(deaf(), "or this shows nothing");
    assert!(link() && whole(), "{}", now());
    r.filtered(FIRST);
    // What is written by hand is still seen.
    write(RESOLV, &format!("nameserver {SECOND}\n"));
    until("put right", || faros_file() && whole());
    r.filtered(FIRST);
    f.quiet();
    assert!(deaf());
    replace(RESOLV, &format!("nameserver {SECOND}\n"));
    until("reported", || !f.said().is_empty());
    until("put right again", || faros_file() && whole());
    assert_eq!((f.said().len(), dns_changed(&f)), (1, 1), "{:?}", f.said());
    r.filtered(FIRST);
    // Another network, and this one again: it hears of that from networkd,
    // and Faro reads it in its file.
    for server in [SECOND, FIRST] {
        networkd_says(server);
        systemctl("restart", "systemd-networkd");
        // (Then the one that was written by hand.)
        until("known", || f.asks().first() == Some(&ip(server)));
        until("asked", || {
            user(&format!("getent hosts wait.{ALLOWED}"));
            r.asked()
                .last()
                .is_some_and(|a| a.server == ip(server) && a.by_faro)
        });
        r.filtered(server);
    }
    assert_eq!(f.said().len(), 1, "{:?}", f.said());
    assert!(deaf());
    // The end restarts it, so it is back.
    r.end_with_resolved(f, &before);
    r.unfiltered(FIRST);

    // A start of the computer on which Faro was at work: it is there before
    // the bus, and Faro before both have met.
    let mut first = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "runtime::dns::linux_rig::resolved::to_be_killed"])
        .args(["--ignored", "--nocapture"])
        .spawn()
        .unwrap();
    until("pointed", || Path::new("/run/faro-rig-pointed").exists());
    first.kill().unwrap();
    first.wait().unwrap();
    ok("systemctl", &["stop", "dbus.socket", "dbus.service"]);
    restart_resolved();
    let f = r.faro();
    f.filter.send(list(&[BLOCKED])).unwrap();
    until("running", || f.running());
    f.quiet();
    assert!(link() && whole());
    ok("systemctl", &["start", "dbus.socket", "dbus.service"]);
    f.quiet();
    assert!(link() && whole());
    r.filtered(FIRST);
    restart_resolved();
    f.quiet();
    r.end_with_resolved(f, &before);
    r.unfiltered(FIRST);
}

/// The number of its run. (For a moment at each start there is none.)
fn its_run() -> std::path::PathBuf {
    let mut run = None;
    until("running", || {
        run = std::fs::read_link(RUN).ok();
        run.is_some()
    });
    run.unwrap()
}

/// Without a bus nobody can ask systemd-resolved, and only systemd's own socket
/// is left to have it read a file.
fn without_a_bus(r: &Rig) {
    let before = status();
    let f = r.pointed_with_resolved();
    r.filtered(FIRST);
    let whole_file = std::fs::read(DROPIN).unwrap();
    the_bus("stop");
    f.quiet();
    r.filtered(FIRST);
    // Faro's file goes, and it is started again without it: a real way past
    // Faro. Quietly put right, then reported.
    for again in [false, true] {
        std::fs::remove_file(DROPIN).unwrap();
        let faros_run = its_run();
        restart_resolved();
        let members_run = its_run();
        until("told", || {
            whole() && ![&faros_run, &members_run].contains(&&its_run())
        });
        assert_eq!(std::fs::read(DROPIN).unwrap(), whole_file);
        r.filtered(FIRST);
        if again {
            until("reported", || !f.said().is_empty());
            assert_eq!((f.said().len(), dns_changed(&f)), (1, 1), "{:?}", f.said());
        } else {
            f.quiet();
        }
    }
    let this = its_run();
    // The file is back, word for word, and systemd-resolved began without it.
    std::fs::remove_file(DROPIN).unwrap();
    restart_resolved();
    std::fs::write(DROPIN, &whole_file).unwrap();
    let members_run = its_run();
    until("told", || whole() && its_run() != members_run);
    r.filtered(FIRST);
    assert_ne!(this, its_run());
    let this = its_run();
    f.later(60_000);
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(this, its_run(), "not again for nothing");
    the_bus("start");
    std::thread::sleep(Duration::from_secs(4));
    assert!(whole());
    r.filtered(FIRST);
    assert_eq!(this, its_run());
    r.end_with_resolved(f, &before);
    r.unfiltered(FIRST);

    // The first pointing, and the end, without one.
    the_bus("stop");
    let f = r.pointed_with_resolved();
    r.filtered(FIRST);
    assert_eq!(f.asks(), [ip(FIRST)]);
    f.quiet();
    r.end(f);
    assert!(!Path::new(DROPIN).exists());
    r.unfiltered(FIRST);
    the_bus("start");
    // (Also of what it has kept in its cache.)
    restart_resolved();
    until("as before", || status() == before);
    r.unfiltered(FIRST);
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn its_file_goes_while_there_is_no_bus() {
    without_a_bus(&networkd(FIRST));
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn nm_its_file_goes_while_there_is_no_bus() {
    without_a_bus(&network_manager(FIRST));
}

/// The bus, stopped or started.
fn the_bus(what: &str) {
    ok("systemctl", &[what, "dbus.socket", "dbus.service"]);
}

/// It can be told to read its files without a restart (257 and later).
fn reloads() -> bool {
    let can = ok(
        "systemctl",
        &["show", "-P", "CanReload", "systemd-resolved"],
    );
    can.trim() == "yes"
}

/// This systemd-resolved reads the delegates' files (258 and later).
fn knows_delegates() -> bool {
    std::process::Command::new("busctl")
        .args([
            "call",
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
        ])
        .args(["org.freedesktop.resolve1.Manager", "ListDelegates"])
        .output()
        .unwrap()
        .status
        .success()
}

/// What a member had systemd-resolved read and then took away without a trace
/// among the files: the folder went as well, or the file is a link and what it
/// leads to changed. No file and no time says it, only that another run is
/// under way, or the same was told to read them again.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn settings_that_came_and_went_with_their_folder() {
    let r = networkd(FIRST);
    let f = r.pointed_with_resolved();
    r.filtered(FIRST);
    let reloads = reloads();
    let all = format!("[Delegate]\nDNS={SECOND}\nDomains=~.\n");
    let some = format!("[Delegate]\nDNS={SECOND}\nDomains=~corp.example\n");
    let nothing = "[Resolve]\nDomains=\n";
    let mine = "/etc/mine.conf";
    let link = format!("{FOLDER}/zzz-mine.conf");
    write(mine, "[Resolve]\n");
    std::os::unix::fs::symlink(mine, &link).unwrap();
    restart_resolved();
    f.quiet();
    r.filtered(FIRST);
    let run = "/run/systemd/resolved.conf.d";
    let delegates = "/etc/systemd/dns-delegate.d";
    let dropin = format!("{delegates}/mine.dns-delegate.d");
    for bus in [true, false] {
        if !bus {
            the_bus("stop");
        }
        for (n, files) in [
            vec![(run, "zzz.conf", nothing)],
            vec![(delegates, "mine.dns-delegate", &*all)],
            vec![
                (delegates, "mine.dns-delegate", &*some),
                (&dropin, "zzz.conf", "[Delegate]\nDomains=~.\n"),
            ],
            vec![("", mine, nothing)],
        ]
        .into_iter()
        .enumerate()
        {
            for how in ["restart", "reload"] {
                if how == "reload" && !reloads {
                    continue;
                }
                println!("bus: {bus}, {n}, {how}");
                for (folder, name, text) in &files {
                    if !folder.is_empty() {
                        std::fs::create_dir_all(folder).unwrap();
                    }
                    write(Path::new(folder).join(name).to_str().unwrap(), text);
                }
                systemctl("reset-failed", "systemd-resolved");
                systemctl(how, "systemd-resolved");
                match files[0].0 {
                    "" => write(mine, "[Resolve]\n"),
                    folder => std::fs::remove_dir_all(folder).unwrap(),
                }
                until("put right", || whole() && f.asks() == [ip(FIRST)]);
                assert_eq!(user(&format!("getent hosts {BLOCKED}")), "");
                // Long ago, so that each is the first.
                f.later(700_000);
                f.quiet();
                r.filtered(FIRST);
            }
        }
    }
    let this = its_run();
    f.later(60_000);
    f.quiet();
    assert_eq!(this, its_run(), "not again for nothing");
    std::fs::remove_file(&link).unwrap();
    the_bus("start");
    r.end(f);
    r.unfiltered(FIRST);
}

/// systemd refuses the restart: the one that runs goes on with what it read.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_restart_that_systemd_refuses() {
    let r = networkd(FIRST);
    let f = r.pointed_with_resolved();
    let units = "/run/systemd/system/systemd-resolved.service.d";
    std::fs::create_dir_all(units).unwrap();
    let refuses = format!("{units}/zz-refuses.conf");
    let theirs = format!("{FOLDER}/zzz.conf");
    for bus in [true, false] {
        if !bus {
            the_bus("stop");
        }
        write(&theirs, "[Resolve]\nDomains=\n");
        restart_resolved();
        until("reported", || {
            f.later(1_000);
            f.said().iter().any(|s| s.contains("DnsChanged"))
        });
        write(&refuses, "[Unit]\nRefuseManualStop=yes\n");
        ok("systemctl", &["daemon-reload"]);
        let refused = its_run();
        std::fs::remove_file(&theirs).unwrap();
        if bus && reloads() {
            // That isn't refused, and is enough.
            until("on again", || {
                f.later(100_000);
                whole() && f.running()
            });
            assert_eq!(refused, its_run());
            r.filtered(FIRST);
            std::fs::remove_file(&refuses).unwrap();
            ok("systemctl", &["daemon-reload"]);
            f.said.lock().unwrap().clear();
            continue;
        }
        for _ in 0..8 {
            f.later(100_000);
            std::thread::sleep(Duration::from_secs(1));
            assert!(!whole() && !f.running());
        }
        assert_eq!((f.said().len(), refused), (1, its_run()), "{:?}", f.said());
        assert!(user(&format!("getent hosts {BLOCKED}")).contains(PAGE));
        std::fs::remove_file(&refuses).unwrap();
        ok("systemctl", &["daemon-reload"]);
        until("on again", || {
            f.later(100_000);
            whole() && f.running()
        });
        r.filtered(FIRST);
        assert_eq!(f.said().len(), 2, "{:?}", f.said());
        f.said.lock().unwrap().clear();
    }
    the_bus("start");
    r.end(f);
    r.unfiltered(FIRST);
}

/// A delegate's file that stays, while there is no bus: it counts for a
/// systemd-resolved that reads such files, and for no other.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_delegate_while_there_is_no_bus() {
    let r = networkd(FIRST);
    let f = r.pointed_with_resolved();
    let knows = knows_delegates();
    println!("it knows delegates: {knows}");
    the_bus("stop");
    let folder = "/etc/systemd/dns-delegate.d";
    std::fs::create_dir_all(folder).unwrap();
    write(
        &format!("{folder}/mine.dns-delegate"),
        &format!("[Delegate]\nDNS={SECOND}\nDomains=~.\n"),
    );
    restart_resolved();
    if knows {
        until("reported", || !f.said().is_empty());
        assert_eq!(dns_changed(&f), 1, "{:?}", f.said());
        assert!(!whole());
    } else {
        until("known", whole);
        r.filtered(FIRST);
        assert_eq!(f.asks(), [ip(FIRST)]);
        f.later(700_000);
        f.quiet();
    }
    std::fs::remove_dir_all(folder).unwrap();
    until("put right", whole);
    until("on", || {
        f.later(60_000);
        f.running()
    });
    std::thread::sleep(Duration::from_secs(4));
    r.filtered(FIRST);
    the_bus("start");
    r.end(f);
    r.unfiltered(FIRST);
}

/// What systemd-resolved did last is over, and it can't be asked.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_vpn_ends_while_it_is_not_on_the_bus() {
    let r = networkd(FIRST);
    let before = status();
    let f = r.pointed_with_resolved();
    let _held = tunnel();
    ok("resolvectl", &["domain", "tun0", "~."]);
    // Longer than the keeper needs to have seen it.
    std::thread::sleep(Duration::from_secs(4));
    systemctl("restart", "dbus.service");
    until("reported", || {
        f.later(1_000);
        !f.said().is_empty()
    });
    assert!(
        f.said()[0].contains("Vpn"),
        "it is still there: {:?}",
        f.said()
    );
    let this = its_run();
    ok("ip", &["link", "del", "tun0"]);
    until("on again", || {
        f.later(1_000);
        f.running() && f.said().iter().any(|s| s.starts_with("restored"))
    });
    assert_eq!(f.said().len(), 2, "{:?}", f.said());
    assert_eq!(f.asks(), [ip(FIRST)]);
    r.filtered(FIRST);
    assert_eq!(this, its_run(), "not restarted for it");
    // The network takes every name meanwhile: that needs a restart, and is
    // put right then.
    let network = std::fs::read_to_string(NETWORK).unwrap();
    write(NETWORK, &network.replace("home.example", "home.example ~."));
    systemctl("restart", "systemd-networkd");
    until("put right", || {
        this != its_run() && !run("resolvectl", &["domain", "eth0"]).contains("~.") && whole()
    });
    r.filtered(FIRST);
    assert_eq!(f.said().len(), 2, "{:?}", f.said());
    // It gets it back, and then the member changes it.
    r.end(f);
    assert!(ok("resolvectl", &["domain", "eth0"]).contains("~."));
    write(NETWORK, &network);
    systemctl("restart", "systemd-networkd");
    until("as before", || status() == before);
    r.unfiltered(FIRST);
}

/// Started by the next one, in a process of its own.
#[test]
#[ignore = "started by the_service_is_killed"]
fn to_be_killed() {
    only_in_the_sandbox();
    let r = Rig::unplugged();
    let _f = r.pointed_with_resolved();
    write("/run/faro-rig-pointed", "");
    loop {
        std::thread::park();
    }
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn the_service_is_killed() {
    let r = networkd(FIRST);
    let before = status();
    let mut first = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "runtime::dns::linux_rig::resolved::to_be_killed"])
        .args(["--ignored", "--nocapture"])
        .spawn()
        .unwrap();
    until("pointed", || Path::new("/run/faro-rig-pointed").exists());
    first.kill().unwrap();
    first.wait().unwrap();
    // DNS stays pointed, at nobody: no lookup goes past Faro.
    r.log.lock().unwrap().clear();
    for name in [BLOCKED, ALLOWED] {
        assert_eq!(user(&format!("timeout 3 getent hosts {name}")), "");
    }
    let asked = r.asked();
    let theirs = |a: &Asked| a.name.ends_with(".home.example");
    assert!(asked.iter().all(theirs), "{asked:?}");
    let since = || {
        ok(
            "systemctl",
            &["show", "-P", "InvocationID", "systemd-resolved"],
        )
    };
    let this = since();
    let f = r.pointed_with_resolved();
    r.filtered(FIRST);
    assert_eq!(since(), this, "it knew already");
    f.quiet();
    r.end_with_resolved(f, &before);
    r.unfiltered(FIRST);
}

/// Where `resolv.conf` has the network's servers and not resolved's address.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_resolv_conf_with_the_networks_servers() {
    let r = networkd(FIRST);
    let original = "/run/systemd/resolve/resolv.conf";
    std::fs::remove_file(RESOLV).unwrap();
    std::os::unix::fs::symlink(original, RESOLV).unwrap();
    let before = status();
    r.unfiltered(FIRST);
    let f = r.pointed_with_resolved();
    assert!(faros_file() && Path::new(DROPIN).exists());
    r.filtered_for_all(FIRST);
    let stub = user(&format!("dig +time=3 @127.0.0.53 {BLOCKED}"));
    assert!(stub.contains("NXDOMAIN"), "{stub}");
    f.quiet();
    assert_eq!(f.asks(), [ip(FIRST)]);
    r.end(f);
    assert_eq!(std::fs::read_link(RESOLV).unwrap(), Path::new(original));
    assert_eq!(status(), before);
    r.unfiltered(FIRST);
}

/// A tunnel that takes every name. (Nobody is at its other end.)
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_vpn_that_takes_every_name() {
    let r = networkd(FIRST);
    let f = r.pointed_with_resolved();
    let _held = tunnel();
    // Its own names only: nothing to say.
    ok("resolvectl", &["domain", "tun0", "~corp.example"]);
    r.filtered(FIRST);
    f.quiet();
    ok("resolvectl", &["domain", "tun0", "~."]);
    until("reported", || {
        f.later(1_000);
        !f.said().is_empty()
    });
    assert!(f.said()[0].contains("Vpn"), "{:?}", f.said());
    assert!(
        ok("resolvectl", &["domain", "tun0"]).contains("~."),
        "left alone"
    );
    assert_eq!(f.asks(), [ip("10.8.0.1"), ip(FIRST)]);
    ok("ip", &["link", "del", "tun0"]);
    until("on again", || {
        f.later(60_000);
        f.running() && f.said().iter().any(|s| s.starts_with("restored"))
    });
    assert_eq!(dns_changed(&f), 0, "{:?}", f.said());
    r.filtered(FIRST);
    r.end(f);
    r.unfiltered(FIRST);
}

/// `tun0`, with a server and no names yet. It has a carrier only while
/// somebody holds it.
fn tunnel() -> std::fs::File {
    std::fs::create_dir_all("/dev/net").unwrap();
    ok("mknod", &["-m", "666", "/dev/net/tun", "c", "10", "200"]);
    ok("ip", &["tuntap", "add", "dev", "tun0", "mode", "tun"]);
    let held = hold_tun("tun0");
    ok("ip", &["addr", "add", "10.8.0.2/24", "dev", "tun0"]);
    ok("ip", &["link", "set", "tun0", "up"]);
    ok("resolvectl", &["dns", "tun0", "10.8.0.1"]);
    held
}

pub(super) fn hold_tun(name: &str) -> std::fs::File {
    use std::os::fd::AsRawFd as _;
    let f = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .unwrap();
    let mut wanted = [0u8; 40];
    wanted[..name.len()].copy_from_slice(name.as_bytes());
    // IFF_TUN | IFF_NO_PI
    wanted[16..18].copy_from_slice(&0x1001u16.to_ne_bytes());
    // SAFETY: TUNSETIFF, which reads and writes a `struct ifreq`.
    let set = unsafe { libc::ioctl(f.as_raw_fd(), 0x4004_54ca, wanted.as_mut_ptr()) };
    assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
    f
}

/// systemd 258 and later: a file that gives every name to other servers. With
/// an older one the file does nothing.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_delegate_that_takes_every_name() {
    let r = networkd(FIRST);
    let f = r.pointed_with_resolved();
    let folder = "/etc/systemd/dns-delegate.d";
    std::fs::create_dir_all(folder).unwrap();
    let theirs = format!("{folder}/mine.dns-delegate");
    write(
        &theirs,
        &format!("[Delegate]\nDNS={SECOND}\nDomains=~corp.example\n"),
    );
    restart_resolved();
    r.filtered(FIRST);
    f.quiet();
    write(&theirs, &format!("[Delegate]\nDNS={SECOND}\nDomains=~.\n"));
    restart_resolved();
    let knows = knows_delegates();
    if !knows {
        r.filtered(FIRST);
        f.quiet();
        println!("this systemd-resolved knows no delegates");
    } else {
        until("reported", || !f.said().is_empty());
        assert_eq!(dns_changed(&f), 1, "{:?}", f.said());
    }
    std::fs::remove_file(&theirs).unwrap();
    restart_resolved();
    until("on again", || {
        f.later(60_000);
        f.running() && whole()
    });
    r.filtered(FIRST);
    r.end(f);
    r.unfiltered(FIRST);
}

/// Why the drop-in says what it says of DNSSEC and TLS: tried with a file
/// that is read after it.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn why_dnssec_and_tls_are_off() {
    let r = networkd(FIRST);
    let f = r.pointed_with_resolved();
    let theirs = format!("{FOLDER}/zzz-mine.conf");
    let query = |name: &str| user(&format!("resolvectl --no-pager query {name}"));
    write(&theirs, "[Resolve]\nDNSSEC=yes\n");
    restart_resolved();
    println!("DNSSEC=yes, blocked: {}", query(BLOCKED));
    println!("DNSSEC=yes, allowed: {}", query(ALLOWED));
    assert!(!query(BLOCKED).contains("not found"), "{}", query(BLOCKED));
    // Tried over TLS first, and then without: filtered all the same, and
    // nothing to report.
    write(&theirs, "[Resolve]\nDNSOverTLS=opportunistic\n");
    restart_resolved();
    r.filtered(FIRST);
    assert_eq!(dns_changed(&f), 0, "{:?}", f.said());
    // Over TLS alone nothing is found: a change.
    write(&theirs, "[Resolve]\nDNSOverTLS=yes\n");
    restart_resolved();
    assert_eq!(
        user(&format!("timeout 9 getent hosts strict.{ALLOWED}")),
        ""
    );
    until("reported", || !f.said().is_empty());
    assert_eq!(dns_changed(&f), 1, "{:?}", f.said());
    std::fs::remove_file(&theirs).unwrap();
    restart_resolved();
    r.end(f);
    r.unfiltered(FIRST);
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn nm_pointed_and_put_back() {
    let r = network_manager(FIRST);
    let before = status();
    r.unfiltered(FIRST);
    let f = r.pointed_with_resolved();
    r.filtered_for_all(FIRST);
    in_chrome(&r);
    // The connection comes up again.
    ok("nmcli", &["connection", "up", "home"]);
    r.filtered(FIRST);
    f.quiet();
    r.end_with_resolved(f, &before);
    r.unfiltered(FIRST);
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn nm_another_network() {
    let r = network_manager(FIRST);
    let f = r.pointed_with_resolved();
    nm_says(SECOND, "home.example;");
    ok("nmcli", &["connection", "reload"]);
    ok("nmcli", &["connection", "up", "home"]);
    until("known", || f.asks() == [ip(SECOND)]);
    until("asked", || {
        user(&format!("getent hosts wait.{ALLOWED}"));
        r.asked()
            .last()
            .is_some_and(|a| a.server == ip(SECOND) && a.by_faro)
    });
    r.filtered(SECOND);
    // Unplugged for a while.
    ok("nmcli", &["connection", "down", "home"]);
    f.quiet();
    ok("nmcli", &["connection", "up", "home"]);
    until("back", || {
        !user(&format!("getent hosts back.{ALLOWED}")).is_empty()
    });
    r.filtered(SECOND);
    f.quiet();
    systemctl("restart", "NetworkManager");
    r.filtered(SECOND);
    f.quiet();
    r.end(f);
    r.unfiltered(SECOND);
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn nm_a_network_that_takes_every_name() {
    a_network_takes_every_name(&network_manager(FIRST));
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn nm_encrypted_dns_once_and_again() {
    encrypted_dns(&network_manager(FIRST));
}

/// The member's connection says it itself, so it is there again each time
/// the network comes up.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn nm_a_connection_that_takes_every_name() {
    let r = network_manager(FIRST);
    nm_says(FIRST, "home.example;~.;");
    ok("nmcli", &["connection", "reload"]);
    ok("nmcli", &["connection", "up", "home"]);
    assert!(ok("resolvectl", &["domain", "eth0"]).contains("~."));
    let before = status();
    let f = r.pointed_with_resolved();
    r.filtered(FIRST);
    f.quiet();
    r.end_with_resolved(f, &before);
    r.unfiltered(FIRST);
}

/// systemd-resolved isn't heard any more, and NetworkManager may have to find
/// its way back: nobody changed anything.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn nm_the_bus_is_restarted() {
    let r = network_manager(FIRST);
    let f = r.pointed_with_resolved();
    systemctl("restart", "dbus.service");
    f.quiet();
    f.quiet();
    println!(
        "NetworkManager is {}",
        run("systemctl", &["is-active", "NetworkManager"])
    );
    assert_eq!(std::fs::read_link(RESOLV).unwrap(), Path::new(STUB));
    assert!(whole());
    r.filtered(FIRST);
    restart_resolved();
    f.quiet();
    r.filtered(FIRST);
    r.end(f);
    assert_eq!(std::fs::read_link(RESOLV).unwrap(), Path::new(STUB));
}
