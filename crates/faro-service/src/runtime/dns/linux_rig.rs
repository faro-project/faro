//! Layer 1 joined up on Linux: the real keeper, resolver and
//! `faro_platform_linux::dns`, a network with DNS servers on it, and an
//! ordinary user who looks names up.
//!
//! These tests write `/etc/resolv.conf` and listen on port 53. They run only
//! in the throwaway copy of the computer that `rigs/sandbox.sh` makes, one in
//! each, by `rigs/dns.sh`; anywhere else each fails before it has done
//! anything. (The last one runs in the small computer of `rigs/vm.sh`.)
//!
//! What counts as blocked ([`Rig::filtered`]; a lookup that merely fails
//! proves nothing): the network's servers answer *every* name with the address
//! of a web page and write down what they are asked. Before Faro the blocked
//! name opens that page. With Faro 40 lookups of it are refused, and no server
//! was asked for it, while an allowed name is answered, asked by a socket of
//! this process, which is the resolver's.
//!
//! Stand-ins: whoever writes `resolv.conf` as openresolv, Debian's
//! `resolvconf` or Tailscale is this test, with their words. dhcpcd, dhclient
//! and nscd are the real ones.

use super::*;
use faro_core::clock::ManualClock;
use faro_dnsfilter::FilterConfig;
use faro_platform_linux::dns::{InPlace, LinuxSystemDns, LINUX_TARGET};
use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket};
use std::os::fd::AsFd as _;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Instant;

mod nm;
mod resolved;

#[path = "../../../../faro-platform-linux/tests/common/guard.rs"]
mod guard;
#[path = "../../../../faro-platform-linux/tests/common/net.rs"]
mod net;

const RESOLV: &str = "/etc/resolv.conf";
const STATE: &str = "/var/lib/faro";
const BLOCKED: &str = "blocked.example";
const ALLOWED: &str = "allowed.example";
/// This computer, the network's DNS servers, and the web page.
const HERE: &str = "192.168.77.2";
const FIRST: &str = "192.168.77.1";
const SECOND: &str = "192.168.77.3";
const THIRD: &str = "192.168.77.4";
const PAGE: &str = "192.168.77.80";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Every test's first line: this isn't the computer itself, or it fails.
fn only_in_the_sandbox() {
    if let Err(why) = guard::Place::here().check() {
        panic!("nothing was done; run rigs/dns.sh: {why}");
    }
}

fn until(what: &str, mut is: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(30);
    while !is() {
        assert!(Instant::now() < end, "never: {what}. {}", now());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// How it stands, for a failure.
fn now() -> String {
    let file = std::fs::read_to_string(RESOLV).unwrap_or_else(|e| e.to_string());
    let resolved = if Path::new("/run/systemd/resolve").exists() {
        run("resolvectl", &["--no-pager", "status"])
    } else {
        String::new()
    };
    let nm = if Path::new("/run/NetworkManager").exists() {
        run("busctl", &["introspect", nm::NM, nm::DNS_MANAGER])
    } else {
        String::new()
    };
    format!("resolv.conf:\n{file}\n{resolved}{nm}")
}

fn run(program: &str, args: &[&str]) -> String {
    let out = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{program}: {e}"));
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// What `script` says, run by the ordinary user.
fn user(script: &str) -> String {
    let name = std::env::var("RIG_USER").unwrap();
    assert_ne!(name, "root");
    run("runuser", &["-u", &name, "--", "sh", "-c", script])
}

/// A question that a server was asked.
#[derive(Debug, Clone)]
struct Asked {
    server: IpAddr,
    name: String,
    /// By a socket of this process, so by the resolver.
    by_faro: bool,
}

type Log = Arc<Mutex<Vec<Asked>>>;

/// The network's servers that hear and say nothing now.
static SILENT: Mutex<BTreeSet<IpAddr>> = Mutex::new(BTreeSet::new());
/// Those that refuse whatever they are asked.
static REFUSING: Mutex<BTreeSet<IpAddr>> = Mutex::new(BTreeSet::new());
/// How many milliseconds a server takes for its answer.
static LATENCY: AtomicU32 = AtomicU32::new(0);

/// Whether the UDP socket on this port of this computer (not of the
/// network, whose thread asks) is this process's.
fn ours(port: u16) -> bool {
    // The first thread's network, which is the computer's.
    let table = std::fs::read_to_string("/proc/self/net/udp").unwrap();
    let inodes: BTreeSet<&str> = table
        .lines()
        .skip(1)
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|f| f[1].ends_with(&format!(":{port:04X}")))
        .map(|f| f[9])
        .collect();
    std::fs::read_dir("/proc/self/fd").unwrap().any(|e| {
        std::fs::read_link(e.unwrap().path()).is_ok_and(|to| {
            to.to_str()
                .and_then(|t| t.strip_prefix("socket:[")?.strip_suffix(']'))
                .is_some_and(|i| inodes.contains(i))
        })
    })
}

fn name_in(question: &[u8]) -> (String, usize) {
    let (mut at, mut labels) = (12, Vec::new());
    while question[at] != 0 {
        let n = question[at] as usize;
        labels.push(String::from_utf8_lossy(&question[at + 1..=at + n]).into_owned());
        at += n + 1;
    }
    (labels.join(".").to_lowercase(), at + 1)
}

/// Every name is at `page`, but for those under a network's own suffix:
/// after a refusal glibc looks there too (`blocked.example.home.example`).
fn answer(question: &[u8], page: Ipv4Addr) -> Vec<u8> {
    let (name, end) = name_in(question);
    let nothing = [".home.example", ".cafe.example", ".corp.example"]
        .iter()
        .any(|suffix| name.ends_with(suffix));
    let for_a = !nothing && question[end..end + 2] == [0, 1];
    let mut a = question[..end + 4].to_vec();
    a[2..4].copy_from_slice(&[0x81, if nothing { 0x83 } else { 0x80 }]);
    a[6..12].copy_from_slice(&[0, u8::from(for_a), 0, 0, 0, 0]);
    if for_a {
        a.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        a.extend(page.octets());
    }
    a
}

/// The question with an error for an answer.
fn error(question: &[u8], code: u8) -> Vec<u8> {
    let mut a = question[..name_in(question).1 + 4].to_vec();
    a[2..4].copy_from_slice(&[0x81, 0x80 | code]);
    a[6..12].fill(0);
    a
}

/// Answer names at `at`, on this thread's network, until the process ends.
/// [`FIRST`] says nothing to a name that begins with `slow`, and fails one that
/// begins with `broken`, as for a name whose own servers are down. Nobody says
/// anything to one that begins with `slower`, but who refuses everything. An
/// answer to one that begins with `cut` is cut, and over TCP nothing comes.
fn dns_server(at: IpAddr, page: Ipv4Addr, log: Log) {
    let s = UdpSocket::bind((at, 53)).unwrap();
    let tcp = TcpListener::bind((at, 53)).unwrap();
    std::thread::spawn(move || {
        let all: Vec<_> = tcp.incoming().collect();
        drop(all);
    });
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = s.recv_from(&mut buf) {
            if SILENT.lock().unwrap().contains(&at) {
                continue;
            }
            let name = name_in(&buf[..n]).0;
            let first = at == ip(FIRST);
            let cut = name.starts_with("cut");
            let slow = first && name.starts_with("slow") || name.starts_with("slower");
            let code = if REFUSING.lock().unwrap().contains(&at) {
                5
            } else if first && name.starts_with("broken") {
                2
            } else {
                0
            };
            log.lock().unwrap().push(Asked {
                server: at,
                name,
                by_faro: ours(from.port()),
            });
            if !slow || code == 5 {
                let mut a = match code {
                    0 => answer(&buf[..n], page),
                    code => error(&buf[..n], code),
                };
                a[2] |= u8::from(cut && code == 0) << 1;
                let (s, ms) = (s.try_clone().unwrap(), LATENCY.load(Ordering::Relaxed));
                let send = move || _ = s.send_to(&a, from);
                if ms == 0 {
                    send();
                } else {
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(ms.into()));
                        send();
                    });
                }
            }
        }
    });
}

fn web_page(at: Ipv4Addr) {
    let l = TcpListener::bind((at, 80)).unwrap();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut asked = [0u8; 2048];
            let n = c.read(&mut asked).unwrap_or(0);
            let asked = String::from_utf8_lossy(&asked[..n]).into_owned();
            let host = asked.lines().find_map(|l| l.strip_prefix("Host: "));
            let page = format!("the page of {}\n", host.unwrap_or("nobody"));
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                page.len()
            );
        }
    });
}

/// A cable `near` to another computer: `servers` answer names there, with
/// `page`'s address, and `more` runs there too.
fn network(
    near: &'static str,
    servers: &[&str],
    page: &str,
    log: &Log,
    more: impl FnOnce() + Send + 'static,
) {
    let servers: Vec<IpAddr> = servers.iter().map(|s| ip(s)).collect();
    let page: Ipv4Addr = page.parse().unwrap();
    let log = log.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let (go, gone) = std::sync::mpsc::channel::<()>();
    let (ready, is_ready) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // SAFETY: only this thread moves, and what it starts is there too.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        tx.send(std::fs::File::open("/proc/thread-self/ns/net").unwrap())
            .unwrap();
        gone.recv().unwrap();
        for i in ["lo", "far"] {
            net::up(i).unwrap();
        }
        for a in servers.iter().copied().chain([page.into()]) {
            net::address("far", a, 24).unwrap();
        }
        for s in servers {
            dns_server(s, page, log.clone());
        }
        web_page(page);
        more();
        ready.send(()).unwrap();
        loop {
            std::thread::park();
        }
    });
    let there = rx.recv().unwrap();
    net::cable(near, "far", there.as_fd()).unwrap();
    net::up(near).unwrap();
    go.send(()).unwrap();
    is_ready.recv().unwrap();
}

/// The service's DNS half, as `runtime` starts it.
struct Faro {
    stop: watch::Sender<bool>,
    tasks: tokio::task::JoinSet<()>,
    filter: watch::Sender<EffectiveFilter>,
    said: Arc<Mutex<Vec<String>>>,
    clock: ManualClock,
    /// The backend's own clock goes ahead by this.
    ahead: Arc<std::sync::atomic::AtomicU64>,
    status: watch::Receiver<crate::runtime::status::ServiceStatus>,
}

fn list(block: &[&str]) -> EffectiveFilter {
    EffectiveFilter {
        config: FilterConfig {
            block: block.iter().map(|s| (*s).to_owned()).collect(),
            ..FilterConfig::default()
        },
        list_version: Some(1),
    }
}

struct Rig {
    log: Log,
    rt: tokio::runtime::Runtime,
    asked: std::cell::Cell<u32>,
    /// Names under the network's own suffix go to its server, past Faro, as
    /// systemd-resolved has it.
    suffix_is_the_networks: bool,
}

impl Rig {
    fn new() -> Rig {
        only_in_the_sandbox();
        let rig = Rig::unplugged();
        network("eth0", &[FIRST, SECOND, THIRD], PAGE, &rig.log, || {});
        net::address("eth0", ip(HERE), 24).unwrap();
        net::default_route(ip(FIRST)).unwrap();
        rig
    }

    fn unplugged() -> Rig {
        // What the backend and the keeper say, for a failure.
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_test_writer()
            .with_ansi(false)
            .try_init();
        std::fs::create_dir_all(STATE).unwrap();
        Rig {
            log: Log::default(),
            rt: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .unwrap(),
            asked: 0.into(),
            suffix_is_the_networks: false,
        }
    }

    /// The service starts, with no list yet.
    fn faro(&self) -> Faro {
        let _in = self.rt.enter();
        let system = LinuxSystemDns::of_this_computer(Path::new(STATE));
        let ahead = system.os().ahead();
        let (stop, stop_rx) = watch::channel(false);
        let (filter, filter_rx) = watch::channel(EffectiveFilter::default());
        let (control, mut control_rx) = mpsc::channel(64);
        let (status_tx, status) = crate::runtime::status::StatusTx::new();
        let clock = ManualClock::new(1_800_000_000_000, 0);
        let mut tasks = tokio::task::JoinSet::new();
        spawn(
            DnsParts {
                setup: DnsSetup {
                    listen: RESOLVER_LISTEN.to_vec(),
                    system: Some(Arc::new(system)),
                    firewall: None,
                    upstreams: Vec::new(),
                    check_every: Duration::from_secs(2),
                },
                dir: StateDir::open(STATE).unwrap(),
                clock: Arc::new(clock.clone()),
                filter: filter_rx,
                swaps: Arc::default(),
                control,
                sink: Arc::new(RecordingSink::default()),
                status: status_tx,
            },
            &mut tasks,
            stop_rx,
        );
        let said = Arc::new(Mutex::new(Vec::new()));
        let theirs = said.clone();
        self.rt.spawn(async move {
            while let Some(c) = control_rx.recv().await {
                match c {
                    Control::DnsEvents(bodies, done) => {
                        let _ = done.send(bodies.len());
                    }
                    Control::Tamper(s) => theirs.lock().unwrap().push(format!("{s:?}")),
                    Control::Restored(s) => {
                        theirs.lock().unwrap().push(format!("restored {s:?}"));
                    }
                    _ => {}
                }
            }
        });
        Faro {
            stop,
            tasks,
            filter,
            said,
            clock,
            ahead,
            status,
        }
    }

    /// The service starts and gets a list; the computer is pointed at it.
    fn pointed(&self) -> Faro {
        let f = self.faro();
        f.filter.send(list(&[BLOCKED])).unwrap();
        until("pointed", || f.running() && faros_file());
        f
    }

    fn end(&self, mut f: Faro) {
        f.stop.send(true).unwrap();
        let _in = self.rt.enter();
        let ended = tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(r) = f.tasks.join_next().await {
                r.unwrap();
            }
        });
        self.rt.block_on(ended).expect("it ends");
        assert!(!Path::new(STATE).join("dns-original").exists());
        assert!(!Path::new(STATE).join(crate::state::DNS_STATE_FILE).exists());
    }

    fn asked(&self) -> Vec<Asked> {
        self.log.lock().unwrap().clone()
    }

    /// The blocked name opens its page.
    fn unfiltered(&self, server: &str) {
        self.log.lock().unwrap().clear();
        let page = user(&format!(
            "curl -sS --noproxy '*' --max-time 10 http://{BLOCKED}/"
        ));
        assert_eq!(page, format!("the page of {BLOCKED}\n"), "{}", now());
        let all = self.asked();
        assert!(!all.is_empty());
        for a in all {
            assert_eq!((a.server, a.by_faro), (ip(server), false), "{a:?}");
        }
    }

    /// So many new names, one after another, each found within a second.
    fn quick(&self, names: u32) {
        for _ in 0..names {
            let n = self.asked.get() + 1;
            self.asked.set(n);
            let start = Instant::now();
            let found = user(&format!("timeout 9 getent hosts n{n}.{ALLOWED}"));
            let took = start.elapsed();
            assert!(found.contains(PAGE), "n{n}, {took:?}: {found}\n{}", now());
            assert!(took < Duration::from_secs(1), "n{n}: {took:?}");
        }
    }

    /// The rule in the module's documentation.
    fn filtered(&self, server: &str) {
        self.log.lock().unwrap().clear();
        let found = user(&format!(
            "for i in $(seq 40); do getent hosts {BLOCKED} && echo FOUND; echo $i; done | sort | uniq -c | sort -rn"
        ));
        assert!(!found.contains("FOUND"), "{found}\n{}", now());
        assert_eq!(found.lines().count(), 40, "it was asked 40 times: {found}");
        let page = user(&format!(
            "curl -sS --noproxy '*' --max-time 10 http://{BLOCKED}/"
        ));
        assert!(page.contains("Could not resolve host"), "{page}");
        for a in self.asked() {
            assert!(!a.name.ends_with(BLOCKED), "{a:?}");
            let theirs = self.suffix_is_the_networks && a.name.ends_with(".home.example");
            assert!(a.by_faro || theirs, "{a:?}");
        }
        self.log.lock().unwrap().clear();
        // A name of its own each time, which nothing can have cached.
        let n = self.asked.get() + 1;
        self.asked.set(n);
        let name = format!("n{n}.{ALLOWED}");
        let page = user(&format!(
            "curl -sS --noproxy '*' --max-time 10 http://{name}/"
        ));
        assert_eq!(page, format!("the page of {name}\n"), "{}", now());
        let all = self.asked();
        assert!(!all.is_empty());
        for a in all {
            assert_eq!(
                (a.server, a.by_faro, a.name.as_str()),
                (ip(server), true, name.as_str()),
                "{a:?}"
            );
        }
        println!("filtered: 40 of 40 refused, none asked of the network; {name} asked of {server} by the resolver");
    }
}

impl Faro {
    /// So many milliseconds later, for the keeper and for the backend.
    fn later(&self, ms: u64) {
        self.clock.advance(ms);
        self.ahead.fetch_add(ms, Ordering::Relaxed);
    }

    /// From now on the service's clock runs like any other. Without this it
    /// stands still, and no server is ever given up for its silence.
    fn time_passes(&self) {
        let clock = self.clock.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(100));
            clock.advance(100);
        });
    }

    /// The servers for Faro to ask, in order.
    fn asks(&self) -> Vec<IpAddr> {
        LinuxSystemDns::of_this_computer(Path::new(STATE))
            .look()
            .unwrap()
            .automatic
    }

    fn running(&self) -> bool {
        self.status.borrow().dns.running
    }

    fn said(&self) -> Vec<String> {
        self.said.lock().unwrap().clone()
    }

    fn quiet(&self) {
        // Longer than a notification, the time to settle and a check.
        std::thread::sleep(Duration::from_secs(4));
        assert_eq!(self.said(), Vec::<String>::new());
    }
}

fn faros_file() -> bool {
    std::fs::read_to_string(RESOLV).is_ok_and(|t| t.contains("nameserver 127.0.0.1\n"))
}

/// As a shell script does it: into the file that is there.
fn write(path: &str, text: &str) {
    std::fs::write(path, text).unwrap();
}

/// As a careful program does it. So the keeper can't read half of it, in which
/// case the resolver hears of a new server only at the keeper's next look.
fn replace(path: &str, text: &str) {
    let new = format!("{path}.new");
    std::fs::write(&new, text).unwrap();
    std::fs::rename(new, path).unwrap();
}

fn by(who: &str, server: &str) -> String {
    format!("# Generated by {who}\nsearch home.example\nnameserver {server}\n")
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_file_is_pointed_and_put_back_byte_for_byte() {
    let r = Rig::new();
    let mut original = by("hand", FIRST).into_bytes();
    original.extend(b"# \xff no newline at the end");
    std::fs::write(RESOLV, &original).unwrap();
    r.unfiltered(FIRST);
    // Without a list nothing is touched.
    let f = r.faro();
    until("listening", || UdpSocket::bind("127.0.0.1:53").is_err());
    f.quiet();
    assert_eq!(std::fs::read(RESOLV).unwrap(), original);
    r.unfiltered(FIRST);
    f.filter.send(list(&[BLOCKED])).unwrap();
    until("pointed", || f.running() && faros_file());
    r.filtered(FIRST);
    assert!(now().contains("search home.example\n"));
    // Another process that only looks.
    let look = LinuxSystemDns::of_this_computer(Path::new(STATE))
        .look()
        .unwrap();
    assert_eq!(look.in_place, InPlace::Whole);
    f.quiet();
    r.end(f);
    assert_eq!(std::fs::read(RESOLV).unwrap(), original);
    r.unfiltered(FIRST);
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_link_is_put_back_and_the_file_behind_it_followed() {
    let r = Rig::new();
    let behind = "/run/resolvconf/resolv.conf";
    std::fs::create_dir(Path::new(behind).parent().unwrap()).unwrap();
    write(behind, &by("resolvconf", FIRST));
    std::fs::remove_file(RESOLV).unwrap();
    std::os::unix::fs::symlink("../run/resolvconf/resolv.conf", RESOLV).unwrap();
    r.unfiltered(FIRST);
    let f = r.pointed();
    r.filtered(FIRST);
    // The computer comes to another network: written behind Faro's back.
    replace(behind, &by("resolvconf", SECOND));
    let asks_second = || {
        user(&format!("getent hosts wait.{ALLOWED}"));
        r.asked().last().is_some_and(|a| a.server == ip(SECOND))
    };
    until("the new server", asks_second);
    r.filtered(SECOND);
    f.quiet();
    r.end(f);
    assert_eq!(
        std::fs::read_link(RESOLV).unwrap(),
        Path::new("../run/resolvconf/resolv.conf")
    );
    r.unfiltered(SECOND);
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_new_lease_is_taken_in_quietly() {
    let r = Rig::new();
    write(RESOLV, &by("dhcpcd from eth0.dhcp", FIRST));
    let f = r.pointed();
    // Five leases in a few seconds, each way of writing.
    for (i, server) in [SECOND, FIRST, SECOND, FIRST, SECOND].iter().enumerate() {
        let text = by("dhcpcd from eth0.dhcp", server);
        if i % 2 == 0 {
            write(RESOLV, &text);
        } else {
            replace(RESOLV, &text);
        }
        until("taken in", faros_file);
        r.filtered(server);
    }
    f.quiet();
    r.end(f);
    assert!(std::fs::read_to_string(RESOLV).unwrap() == by("dhcpcd from eth0.dhcp", SECOND));
    r.unfiltered(SECOND);
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn an_edit_by_hand_is_put_right_and_the_second_is_reported() {
    let r = Rig::new();
    // What the edit does without Faro. (With it, how long it does depends on
    // when the keeper looks.)
    write(RESOLV, &format!("nameserver {SECOND}\n"));
    r.unfiltered(SECOND);
    write(RESOLV, &by("hand", FIRST));
    let f = r.pointed();
    let edit = || {
        write(RESOLV, &format!("nameserver {SECOND}\n"));
        until("put right", faros_file);
        // The server it named is known now, behind the one that answers.
        until("known", || f.asks() == [ip(FIRST), ip(SECOND)]);
        r.filtered(FIRST);
    };
    edit();
    f.quiet();
    // Eleven minutes later it is the first again.
    f.clock.advance(660_000);
    edit();
    f.quiet();
    f.clock.advance(60_000);
    edit();
    until("reported", || !f.said().is_empty());
    std::thread::sleep(Duration::from_secs(3));
    let said = f.said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("DnsChanged"), "{said:?}");
    r.end(f);
    assert_eq!(std::fs::read_to_string(RESOLV).unwrap(), by("hand", FIRST));
    r.unfiltered(FIRST);
}

/// At another network, whose program doesn't say who it is.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_new_network_is_asked_when_the_old_server_is_silent() {
    let r = Rig::new();
    write(RESOLV, &by("hand", FIRST));
    let f = r.pointed();
    f.time_passes();
    r.filtered(FIRST);
    SILENT.lock().unwrap().insert(ip(FIRST));
    write(RESOLV, &format!("nameserver {SECOND}\n"));
    until("put right", faros_file);
    let start = Instant::now();
    until("found again", || {
        !user(&format!("getent hosts wait.{ALLOWED}")).is_empty()
    });
    println!("found again after {:?}", start.elapsed());
    // And from then on at once, also after a name that the new server leaves
    // unanswered: once for glibc's two tries with nothing else looked up, and
    // then with other names beside it.
    r.quick(10);
    for i in 0..3 {
        user(&format!("getent hosts slower{i}.{ALLOWED}"));
        r.quick(10);
        let name = format!("slower{i}b.{ALLOWED}");
        let slow = std::thread::spawn(move || user(&format!("getent hosts {name}")));
        while !slow.is_finished() {
            r.quick(1);
            std::thread::sleep(Duration::from_millis(230));
        }
        r.quick(10);
    }
    r.filtered(SECOND);
    f.quiet();
    r.end(f);
}

/// Neither the old network's server nor the first of the new one can be sent
/// anything: no route, and no IPv6. The clock stands still, so nothing here
/// is owed to waiting.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn servers_out_of_reach_stop_no_lookup() {
    only_in_the_sandbox();
    let r = Rig::unplugged();
    network("eth0", &[FIRST, SECOND], PAGE, &r.log, || {});
    net::address("eth0", ip(HERE), 24).unwrap();
    let old = "10.77.0.1";
    let six = "2001:db8::53";
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    assert!(s.send_to(b"", (ip(old), 53)).is_err(), "there is a route");
    write(RESOLV, &format!("nameserver {six}\nnameserver {old}\n"));
    let f = r.pointed();
    assert_eq!(
        user(&format!("getent hosts a.{ALLOWED}")),
        "",
        "nobody there"
    );
    write(RESOLV, &format!("nameserver {six}\nnameserver {FIRST}\n"));
    until("put right", faros_file);
    until("known", || f.asks() == [ip(six), ip(old), ip(FIRST)]);
    until("found", || {
        !user(&format!("getent hosts wait.{ALLOWED}")).is_empty()
    });
    r.quick(10);
    r.filtered(FIRST);
    r.end(f);
}

/// A DNS server on this computer that passes what it is asked on to whoever
/// `resolv.conf` names, so to Faro, as VPN clients have one. Says how often it
/// was asked. It refuses when `most` wait, and asks `again` so often after an
/// error.
fn forwarder_to_faro(at: &str, most: usize, again: u32) -> Arc<AtomicU32> {
    let near = Arc::new(UdpSocket::bind((at, 53)).unwrap());
    let far = Arc::new(UdpSocket::bind("0.0.0.0:0").unwrap());
    let asked = Arc::new(AtomicU32::new(0));
    let waiting = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let (s, up, w, n) = (near.clone(), far.clone(), waiting.clone(), asked.clone());
    std::thread::spawn(move || {
        let mut m = [0u8; 4096];
        while let Ok((len, from)) = s.recv_from(&mut m) {
            let id = n.fetch_add(1, Ordering::Relaxed) as u16;
            let mut waiting = w.lock().unwrap();
            // Nobody waits longer than that.
            waiting.retain(|_, (_, _, since, _): &mut (_, _, Instant, u32)| {
                since.elapsed().as_secs() < if again > 0 { 60 } else { 5 }
            });
            if waiting.len() >= most {
                let _ = s.send_to(&error(&m[..len], 5), from);
                continue;
            }
            waiting.insert(id, (from, [m[0], m[1]], Instant::now(), again));
            drop(waiting);
            m[..2].copy_from_slice(&id.to_be_bytes());
            let _ = up.send_to(&m[..len], "127.0.0.1:53");
        }
    });
    std::thread::spawn(move || {
        let mut m = [0u8; 4096];
        while let Ok(len) = far.recv(&mut m) {
            let id = u16::from_be_bytes([m[0], m[1]]);
            let mut waiting = waiting.lock().unwrap();
            let is_error = ![0, 3].contains(&(m[3] & 15));
            let more = waiting.get(&id).map_or(0, |w| w.3);
            if is_error && more > 0 {
                waiting.entry(id).and_modify(|w| w.3 -= 1);
                let end = name_in(&m[..len]).1 + 4;
                m[2..4].copy_from_slice(&[1, 0]);
                let _ = far.send_to(&m[..end], "127.0.0.1:53");
            } else if let Some((to, theirs, _, _)) = waiting.remove(&id) {
                m[..2].copy_from_slice(&theirs);
                let _ = near.send_to(&m[..len], to);
            }
        }
    });
    asked
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_vpn_that_leads_back_to_faro_stops_no_lookup() {
    let r = Rig::new();
    write(RESOLV, &by("hand", FIRST));
    let f = r.pointed();
    f.time_passes();
    // On an interface of this computer: never asked.
    let own = "10.9.9.9";
    net::address("eth0", ip(own), 24).unwrap();
    let asked = forwarder_to_faro(own, usize::MAX, 0);
    write(RESOLV, &format!("nameserver {own}\n"));
    until("put right", faros_file);
    r.quick(10);
    r.filtered(FIRST);
    assert_eq!(f.asks(), [ip(FIRST)]);
    assert_eq!(asked.load(Ordering::Relaxed), 0);
    // On an address that no interface has, as Tailscale's (Linux takes all of
    // a loopback interface's network for its own): asked only when the known
    // server is silent, and what comes of it ends as soon as that is back.
    net::address("lo", ip("100.100.100.1"), 24).unwrap();
    let hidden = "100.100.100.100";
    let asked = forwarder_to_faro(hidden, usize::MAX, 0);
    replace(RESOLV, &format!("nameserver {hidden}\n"));
    until("put right", faros_file);
    until("known", || f.asks() == [ip(FIRST), ip(hidden)]);
    r.quick(10);
    assert_eq!(asked.load(Ordering::Relaxed), 0);
    SILENT.lock().unwrap().insert(ip(FIRST));
    until("round in a circle", || {
        user(&format!("timeout 6 getent hosts wait.{ALLOWED}"));
        asked.load(Ordering::Relaxed) > 0
    });
    std::thread::sleep(Duration::from_secs(2));
    SILENT.lock().unwrap().clear();
    let start = Instant::now();
    until("found again", || {
        !user(&format!("timeout 6 getent hosts back.{ALLOWED}")).is_empty()
    });
    println!("found again after {:?}", start.elapsed());
    // What the known server was asked in its silence is overdue after four
    // seconds, and that leads to the other once more.
    std::thread::sleep(Duration::from_secs(5));
    until("found for good", || {
        !user(&format!("getent hosts good.{ALLOWED}")).is_empty()
    });
    let rounds = || asked.load(Ordering::Relaxed);
    until("the circle ends", || {
        let before = rounds();
        std::thread::sleep(Duration::from_secs(1));
        rounds() == before
    });
    println!("{} rounds", rounds());
    r.quick(10);
    r.filtered(FIRST);
    r.end(f);
}

/// One name that the network's server doesn't answer, and what an unsigned
/// rewrite named is tried. It is left again, whether it answers or refuses.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn one_slow_name_moves_nobody_for_good() {
    let r = Rig::new();
    write(RESOLV, &by("hand", FIRST));
    let f = r.pointed();
    f.time_passes();
    write(RESOLV, &format!("nameserver {SECOND}\n"));
    until("put right", faros_file);
    until("known", || f.asks() == [ip(FIRST), ip(SECOND)]);
    let second = || r.asked().iter().filter(|a| a.server == ip(SECOND)).count();
    for refuses in [true, false] {
        if refuses {
            REFUSING.lock().unwrap().insert(ip(SECOND));
        } else {
            REFUSING.lock().unwrap().clear();
        }
        r.quick(10);
        assert_eq!(second(), 0, "not while the first answers");
        user(&format!("getent hosts slow{refuses}.{ALLOWED}"));
        assert!(second() > 0, "tried");
        r.log.lock().unwrap().clear();
        r.quick(10);
        println!(
            "refuses: {refuses}. After a slow name 10 of 10 found; it was asked {} times",
            second()
        );
        // The first has answered since, so it is in doubt no more.
        std::thread::sleep(Duration::from_millis(1_100));
        r.quick(1);
        r.filtered(FIRST);
    }
    r.end(f);
}

/// A laptop that has moved: its old router is gone, its old provider's server
/// refuses outsiders, and a program that doesn't say who it is names the new
/// network's, which works. Without Faro each name is found.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_silent_server_and_one_that_refuses_stop_no_lookup() {
    let r = Rig::new();
    write(
        RESOLV,
        &format!("# by hand\nnameserver {FIRST}\nnameserver {SECOND}\n"),
    );
    let f = r.pointed();
    f.time_passes();
    r.quick(3);
    SILENT.lock().unwrap().insert(ip(FIRST));
    REFUSING.lock().unwrap().insert(ip(SECOND));
    write(RESOLV, &format!("nameserver {THIRD}\n"));
    until("put right", faros_file);
    until("known", || f.asks() == [ip(FIRST), ip(SECOND), ip(THIRD)]);
    let start = Instant::now();
    until("found again", || {
        !user(&format!("getent hosts wait.{ALLOWED}")).is_empty()
    });
    println!("found again after {:?}", start.elapsed());
    // Until the silent one has let four seconds pass, it has half a second for
    // each question before the next is asked, and `getent hosts` has two.
    for n in 0.. {
        if start.elapsed() > Duration::from_secs(5) {
            break;
        }
        let one = Instant::now();
        let found = user(&format!("getent hosts soon{n}.{ALLOWED}"));
        let took = one.elapsed();
        println!("{took:?} at first");
        assert!(found.contains(PAGE) && took < Duration::from_secs(2));
    }
    r.quick(10);
    for i in 0..3 {
        user(&format!("getent hosts slower{i}.{ALLOWED}"));
        r.quick(10);
    }
    std::thread::sleep(Duration::from_secs(60));
    r.quick(10);
    r.end(f);
}

/// The first server refuses everybody, and the one that works leaves names
/// unanswered, or is gone for some seconds.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn after_a_server_that_refuses_the_next_is_never_given_up() {
    let r = Rig::new();
    REFUSING.lock().unwrap().insert(ip(FIRST));
    for (i, others) in [vec![SECOND], vec![THIRD, SECOND], vec![SECOND, THIRD]]
        .iter()
        .enumerate()
    {
        SILENT.lock().unwrap().insert(ip(THIRD));
        let all: Vec<&str> = [FIRST].iter().chain(others).copied().collect();
        let lines: String = all.iter().map(|a| format!("nameserver {a}\n")).collect();
        write(RESOLV, &format!("# by hand\n{lines}"));
        let f = r.pointed();
        f.time_passes();
        until("known", || {
            f.asks() == all.iter().map(|a| ip(a)).collect::<Vec<_>>()
        });
        // Until a silent one in between has let four seconds pass, each
        // lookup has half a second there first.
        for n in 0..5 {
            let start = Instant::now();
            let found = user(&format!("getent hosts first{i}{n}.{ALLOWED}"));
            let took = start.elapsed();
            println!("{all:?}: {took:?} at first");
            assert!(found.contains(PAGE) && took < Duration::from_secs(2));
            std::thread::sleep(Duration::from_secs(1));
        }
        r.quick(5);
        for n in 0..3 {
            user(&format!("getent ahosts slower{i}{n}.{ALLOWED}"));
            r.quick(10);
        }
        SILENT.lock().unwrap().insert(ip(SECOND));
        user(&format!("getent hosts away{i}.{ALLOWED}"));
        SILENT.lock().unwrap().remove(&ip(SECOND));
        r.quick(10);
        println!("{all:?}: found all the while");
        r.end(f);
    }
}

/// A page asks for many names at once, and each answer takes its time. The
/// second server is dead, and a name before it that nobody answers was looked up
/// as a browser does it (`getent ahosts`: A and AAAA, twice).
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_page_after_a_slow_name_is_found_at_once() {
    let r = Rig::new();
    write(
        RESOLV,
        &format!("# by hand\nnameserver {FIRST}\nnameserver {SECOND}\n"),
    );
    let f = r.pointed();
    f.time_passes();
    SILENT.lock().unwrap().insert(ip(SECOND));
    LATENCY.store(40, Ordering::Relaxed);
    r.quick(3);
    for round in 0..4 {
        user(&format!("getent ahosts slower{round}.{ALLOWED}"));
        let page: String = (0..12)
            .map(|i| {
                format!(
                    "(s=$(date +%s%N); getent ahosts p{round}x{i}.{ALLOWED} > /dev/null && echo $((($(date +%s%N) - s) / 1000000))) & "
                )
            })
            .collect();
        let took = user(&format!("{page} wait"));
        let mut took: Vec<u32> = took.lines().map(|l| l.trim().parse().unwrap()).collect();
        took.sort_unstable();
        println!("round {round}: 12 names in {took:?} ms");
        assert!(took.len() == 12 && took[11] < 1_000, "{took:?}\n{}", now());
    }
    r.end(f);
}

/// A shell's line: each of `names` at once, by a program that asks once (glibc
/// asks twice by itself, which hides a name that was lost). It says how many
/// milliseconds each took that was found.
fn at_once(names: impl Iterator<Item = String>) -> Vec<u32> {
    let all: String = names
        .map(|name| {
            format!(
                "(s=$(date +%s%N); getent ahostsv4 {name} > /dev/null && echo $((($(date +%s%N) - s) / 1000000))) & "
            )
        })
        .collect();
    let took = user(&format!("export RES_OPTIONS=attempts:1; {all} wait"));
    let mut took: Vec<u32> = took.lines().map(|l| l.trim().parse().unwrap()).collect();
    took.sort_unstable();
    took
}

/// One name looked up by eighty programs at once, as parallel downloads do it,
/// while the first server refuses, says nothing, or can't be reached.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn many_lookups_of_one_name_are_all_found() {
    let r = Rig::new();
    let away = "2001:db8::53";
    LATENCY.store(200, Ordering::Relaxed);
    for (what, first) in [("refuses", FIRST), ("is silent", FIRST), ("is away", away)] {
        REFUSING.lock().unwrap().clear();
        SILENT.lock().unwrap().clear();
        match what {
            "refuses" => _ = REFUSING.lock().unwrap().insert(ip(FIRST)),
            "is silent" => _ = SILENT.lock().unwrap().insert(ip(FIRST)),
            _ => {}
        }
        write(
            RESOLV,
            &format!("# by hand\nnameserver {first}\nnameserver {SECOND}\n"),
        );
        let f = r.pointed();
        f.time_passes();
        until("known", || f.asks() == [ip(first), ip(SECOND)]);
        for round in 0..3 {
            let name = format!("same{}{round}.{ALLOWED}", what.replace(' ', ""));
            r.log.lock().unwrap().clear();
            let took = at_once((0..80).map(|_| name.clone()));
            let asked = r.asked().iter().filter(|a| a.server == ip(SECOND)).count();
            println!(
                "the first {what}: {} of 80 found, in at most {:?} ms; the second was asked {asked} times",
                took.len(),
                took.last()
            );
            assert!(took.len() == 80 && took[79] < 3_000, "{took:?}\n{}", now());
        }
        r.end(f);
    }
}

/// The first server refuses, the second takes its time. Nothing is looked up for
/// a minute, then a name that nobody answers, and then a page's.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn slow_answers_after_a_quiet_minute_are_waited_for() {
    let r = Rig::new();
    REFUSING.lock().unwrap().insert(ip(FIRST));
    write(
        RESOLV,
        &format!("# by hand\nnameserver {FIRST}\nnameserver {SECOND}\n"),
    );
    let f = r.pointed();
    f.time_passes();
    until("known", || f.asks() == [ip(FIRST), ip(SECOND)]);
    for ms in [700, 1_500] {
        LATENCY.store(0, Ordering::Relaxed);
        r.quick(5);
        std::thread::sleep(Duration::from_secs(61));
        let slow = at_once([format!("slower{ms}.{ALLOWED}")].into_iter());
        assert_eq!(slow, Vec::<u32>::new());
        LATENCY.store(ms, Ordering::Relaxed);
        let took = at_once((0..10).map(|i| format!("late{ms}x{i}.{ALLOWED}")));
        println!(
            "answers after {ms} ms: {} of 10 found, in {took:?} ms",
            took.len()
        );
        assert!(
            took.len() == 10 && took[9] < ms + 1_000,
            "{took:?}\n{}",
            now()
        );
    }
    r.end(f);
}

/// What is sent to the server that works is lost for a quarter of a second,
/// while another refuses, or two say nothing, or there is no other. A program
/// that asks again finds the name, whenever that is.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_lost_question_is_asked_again() {
    let r = Rig::new();
    for (what, others) in [
        ("alone", &[][..]),
        ("refuses", &[SECOND]),
        ("silent", &[SECOND, THIRD]),
    ] {
        REFUSING.lock().unwrap().clear();
        SILENT.lock().unwrap().clear();
        match what {
            "refuses" => _ = REFUSING.lock().unwrap().insert(ip(SECOND)),
            _ => SILENT.lock().unwrap().extend(others.iter().map(|a| ip(a))),
        }
        let all = std::iter::once(&FIRST).chain(others);
        let lines: String = all.clone().map(|a| format!("nameserver {a}\n")).collect();
        write(RESOLV, &format!("# by hand\n{lines}"));
        let f = r.pointed();
        f.time_passes();
        let all: Vec<IpAddr> = all.map(|a| ip(a)).collect();
        until("known", || f.asks() == all);
        r.quick(5);
        let lost = |script: &str| {
            SILENT.lock().unwrap().insert(ip(FIRST));
            let back = std::thread::spawn(|| {
                std::thread::sleep(Duration::from_millis(250));
                SILENT.lock().unwrap().remove(&ip(FIRST));
            });
            let start = Instant::now();
            let found = user(script);
            back.join().unwrap();
            (found.contains(PAGE), start.elapsed().as_millis())
        };
        // Another program, after the first one was stopped.
        for ms in [400, 700, 900, 1_200] {
            let secs = f64::from(ms) / 1000.0;
            let look = format!("getent ahostsv4 lost{what}{ms}.{ALLOWED}");
            let (found, took) = lost(&format!(
                "export RES_OPTIONS=attempts:1; timeout {secs} {look}; {look}"
            ));
            println!("{what}: asked again after {ms} ms: {found}, after {took} ms in all");
            assert!(found && took < u128::from(ms + 500_u32));
            r.quick(2);
        }
        // glibc by itself.
        let (found, took) = lost(&format!(
            "RES_OPTIONS='timeout:1 attempts:2' getent ahostsv4 lost{what}.{ALLOWED}"
        ));
        println!("{what}: glibc with timeout:1: {found}, after {took} ms");
        assert!(found && took < 1_500);
        r.end(f);
    }
}

/// Three programs ask for one name while the network's server takes 400 ms for
/// it: at once, after 300 ms and after 500. What is sent for the second is lost,
/// so that one hears an error after four seconds. The third comes when the
/// answer to the first is there, and gets it at once.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn an_answer_that_is_there_comes_before_a_lost_question() {
    let r = Rig::new();
    write(RESOLV, &by("hand", FIRST));
    let f = r.pointed();
    f.time_passes();
    r.quick(3);
    LATENCY.store(400, Ordering::Relaxed);
    for round in 0..3 {
        let name = format!("between{round}.{ALLOWED}");
        r.log.lock().unwrap().clear();
        let (log, of) = (r.log.clone(), name.clone());
        let is_deaf = std::thread::spawn(move || {
            until("asked", || log.lock().unwrap().iter().any(|a| a.name == of));
            std::thread::sleep(Duration::from_millis(200));
            SILENT.lock().unwrap().insert(ip(FIRST));
            std::thread::sleep(Duration::from_millis(220));
            SILENT.lock().unwrap().remove(&ip(FIRST));
        });
        let look = |which: u32| {
            format!(
                "(s=$(date +%s%N); getent ahostsv4 {name} > /dev/null; echo {which} $? $((($(date +%s%N) - s) / 1000000))) &"
            )
        };
        let said = user(&format!(
            "export RES_OPTIONS=attempts:1; {} sleep 0.3; {} sleep 0.2; {} wait",
            look(1),
            look(2),
            look(3)
        ));
        is_deaf.join().unwrap();
        let mut all: Vec<Vec<u32>> = said
            .lines()
            .map(|l| l.split(' ').map(|n| n.parse().unwrap()).collect())
            .collect();
        all.sort();
        println!("round {round}: (which, error, ms) {all:?}");
        let of = |i: usize| (all[i][1] == 0, all[i][2]);
        assert!(of(0).0 && of(0).1 < 1_000);
        assert!(!of(1).0, "it was to be lost");
        assert!(of(2).0 && of(2).1 < 300, "{}", now());
    }
    r.end(f);
}

/// The network's server cuts its answer to a name and can't be reached over
/// TCP, and behind it is a forwarder that leads back to Faro and asks again
/// twice after an error. Each lookup takes ten seconds then; it ends all the
/// same, and other names are found meanwhile.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_circle_ends_where_tcp_is_dead() {
    let r = Rig::new();
    write(RESOLV, &by("hand", FIRST));
    let f = r.pointed();
    f.time_passes();
    net::address("lo", ip("100.100.100.1"), 24).unwrap();
    let hidden = "100.100.100.100";
    let asked = forwarder_to_faro(hidden, 150, 2);
    replace(RESOLV, &format!("nameserver {hidden}\n"));
    until("put right", faros_file);
    until("known", || f.asks() == [ip(FIRST), ip(hidden)]);
    r.quick(3);
    let start = Instant::now();
    assert_eq!(user(&format!("getent ahostsv4 cut.{ALLOWED}")), "");
    // (Longer than a question is kept from a server.)
    let (mut rounds, mut last) = (0, start);
    while last.elapsed() < Duration::from_secs(45) {
        let now = asked.load(Ordering::Relaxed);
        if now != rounds {
            (rounds, last) = (now, Instant::now());
        }
        assert!(
            start.elapsed() < Duration::from_secs(150),
            "{rounds} rounds"
        );
        r.quick(1);
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("over after {:?} and {rounds} rounds", last - start);
    assert!((1..100).contains(&rounds));
    r.end(f);
}

/// A slow name with a forwarder that leads back to Faro and refuses at a limit
/// of its own, as dnsmasq does.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_circle_with_a_limit_of_its_own_ends() {
    let r = Rig::new();
    write(RESOLV, &by("hand", FIRST));
    let f = r.pointed();
    f.time_passes();
    net::address("lo", ip("100.100.100.1"), 24).unwrap();
    let hidden = "100.100.100.100";
    let asked = forwarder_to_faro(hidden, 150, 0);
    replace(RESOLV, &format!("nameserver {hidden}\n"));
    until("put right", faros_file);
    until("known", || f.asks() == [ip(FIRST), ip(hidden)]);
    r.quick(10);
    let rounds = || asked.load(Ordering::Relaxed);
    assert_eq!(rounds(), 0);
    // An error, which goes on to the next server, and no answer at all.
    for name in ["broken", "slow"] {
        let before = rounds();
        user(&format!("getent hosts {name}.{ALLOWED}"));
        println!("{name}: {} rounds", rounds() - before);
        assert!((1..1000).contains(&(rounds() - before)), "{name}");
        r.quick(10);
        std::thread::sleep(Duration::from_millis(1_100));
        r.quick(1);
        r.filtered(FIRST);
        let before = rounds();
        std::thread::sleep(Duration::from_secs(5));
        r.quick(10);
        assert_eq!(rounds(), before, "over");
    }
    r.end(f);
}

/// glibc takes more for an address than people write.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_server_written_as_a_number_is_an_edit_too() {
    let r = Rig::new();
    // 192.168.77.3, each time, and glibc asks there.
    let numbers = ["3232255235", "192.168.19715", "0xC0A84D03"];
    for number in numbers {
        write(RESOLV, &format!("nameserver {number}\n"));
        r.unfiltered(SECOND);
    }
    write(RESOLV, &by("hand", FIRST));
    let f = r.pointed();
    let faros = std::fs::read_to_string(RESOLV).unwrap();
    for (i, number) in numbers.iter().enumerate() {
        write(RESOLV, &format!("nameserver {number}\n{faros}"));
        until("put right", || {
            std::fs::read_to_string(RESOLV).is_ok_and(|t| t == faros)
        });
        r.filtered(FIRST);
        if i == 0 {
            f.quiet();
        }
    }
    let said = f.said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("DnsChanged"), "{said:?}");
    r.end(f);
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn an_unknown_module_for_names_is_reported_once_pointed() {
    let r = Rig::new();
    write(RESOLV, &by("hand", FIRST));
    write(
        "/etc/nsswitch.conf",
        "passwd: files\ngroup: files\nhosts: files tricky dns\n",
    );
    let f = r.faro();
    f.quiet();
    f.filter.send(list(&[BLOCKED])).unwrap();
    until("pointed all the same", faros_file);
    until("reported", || !f.said().is_empty());
    assert!(f.said()[0].contains("DnsChanged"), "{:?}", f.said());
    // (glibc hasn't got that module, and goes on to the next.)
    r.filtered(FIRST);
    // The line is put right: on again, after ten quiet minutes.
    write(
        "/etc/nsswitch.conf",
        "passwd: files\ngroup: files\nhosts: files dns\n",
    );
    std::thread::sleep(Duration::from_secs(4));
    f.clock.advance(660_000);
    until("on again", || f.running());
    r.end(f);
    r.unfiltered(FIRST);
}

/// `set` fails at each thing it writes: the state folder on a disk with room
/// for only so many files, then so many bytes; then `resolv.conf` itself.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_pointing_that_fails_half_way_leaves_nothing() {
    only_in_the_sandbox();
    let r = Rig::unplugged();
    let _in = r.rt.enter();
    let original = by("hand", FIRST);
    write(RESOLV, &original);
    let servers = Some(vec![ip("127.0.0.1")]);
    let set = |servers: Option<Vec<IpAddr>>| {
        LinuxSystemDns::of_this_computer(Path::new(STATE)).set(&[faro_platform::dns::DnsSetting {
            id: LINUX_TARGET.into(),
            servers,
        }])
    };
    let as_it_was = |how: &str| {
        assert_eq!(std::fs::read_to_string(RESOLV).unwrap(), original, "{how}");
        assert_eq!(std::fs::read_dir(STATE).unwrap().count(), 0, "{how}");
        let look = LinuxSystemDns::of_this_computer(Path::new(STATE)).look();
        assert_eq!(look.unwrap().in_place, InPlace::Nothing, "{how}");
    };
    for limit in ["nr_inodes", "nr_blocks"] {
        let mut failed = 0;
        for n in 1.. {
            assert!(n < 20, "{limit}: {failed}");
            let how = format!("{limit}={n}");
            let said = run("mount", &["-t", "tmpfs", "-o", &how, "tmpfs", STATE]);
            assert_eq!(said, "");
            let result = set(servers.clone());
            if let Err(e) = &result {
                println!("{how}: {e}");
                as_it_was(&how);
                failed += 1;
            } else {
                assert!(faros_file());
                set(None).unwrap();
                as_it_was(&how);
            }
            assert_eq!(run("umount", &[STATE]), "");
            if result.is_ok() {
                break;
            }
        }
        assert!(failed >= 2, "{limit}: {failed}");
    }
    // As in a container.
    write("/run/mounted", &original);
    assert_eq!(run("mount", &["--bind", "/run/mounted", RESOLV]), "");
    let e = set(servers.clone()).unwrap_err().to_string();
    assert!(e.contains("mounted"), "{e}");
    as_it_was("mounted on");
    assert_eq!(run("umount", &[RESOLV]), "");
    as_it_was("not any more");
    // `chattr +i`, where the disk in memory can do it.
    let said = run("chattr", &["+i", RESOLV]);
    if said.is_empty() {
        let e = set(servers).unwrap_err().to_string();
        assert!(e.contains("immutable"), "{e}");
        as_it_was("immutable");
        assert_eq!(run("chattr", &["-i", RESOLV]), "");
    } else {
        println!("not tried, an immutable file: {said}");
    }
}

const BACKUP: &str = "/etc/resolv.pre-tailscale-backup.conf";

fn tailscale_up() {
    std::fs::rename(RESOLV, BACKUP).unwrap();
    replace(
        RESOLV,
        "# resolv.conf(5) file generated by tailscale\n# For more info, see https://tailscale.com/s/resolvconf-overwrite\n# DO NOT EDIT THIS FILE BY HAND -- CHANGES WILL BE OVERWRITTEN\n\nnameserver 100.100.100.100\nsearch tail.example\n",
    );
}

fn tailscale_down() {
    std::fs::rename(BACKUP, RESOLV).unwrap();
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn tailscales_own_file_is_a_vpn_and_not_an_edit() {
    let r = Rig::new();
    let original = by("hand", FIRST);
    write(RESOLV, &original);
    let f = r.pointed();
    r.filtered(FIRST);
    tailscale_up();
    // The keeper believes it after five seconds of its clock.
    until("reported", || {
        f.clock.advance(1_000);
        !f.said().is_empty()
    });
    assert!(f.said()[0].contains("Vpn"), "{:?}", f.said());
    assert!(now().contains("generated by tailscale"), "left alone");
    // It ends, and Faro's file is back without Faro.
    tailscale_down();
    assert!(faros_file());
    r.filtered(FIRST);
    until("on again", || {
        f.clock.advance(60_000);
        f.running()
    });
    assert!(
        !f.said().iter().any(|s| s.contains("DnsChanged")),
        "{:?}",
        f.said()
    );
    // It starts again, and Faro ends first.
    tailscale_up();
    std::thread::sleep(Duration::from_secs(4));
    r.end(f);
    assert!(now().contains("generated by tailscale"), "left alone");
    tailscale_down();
    assert_eq!(std::fs::read_to_string(RESOLV).unwrap(), original);
    r.unfiltered(FIRST);
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn a_vpn_through_resolvconf_keeps_the_filter_on() {
    let r = Rig::new();
    write(RESOLV, &by("resolvconf", FIRST));
    let f = r.pointed();
    r.filtered(FIRST);
    network("vpn0", &["10.8.0.1"], "10.8.0.80", &r.log, || {});
    net::address("vpn0", ip("10.8.0.2"), 24).unwrap();
    write(RESOLV, &by("resolvconf", "10.8.0.1"));
    until("taken in", faros_file);
    r.filtered("10.8.0.1");
    write(RESOLV, &by("resolvconf", FIRST));
    until("given back", faros_file);
    r.filtered(FIRST);
    f.quiet();
    r.end(f);
    r.unfiltered(FIRST);
}

/// The real nscd, told by its own configuration not to look at
/// `resolv.conf`: what it forgets, it forgets because Faro says so.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn nscd_forgets_what_it_had() {
    let r = Rig::new();
    write(RESOLV, &by("hand", FIRST));
    write(
        "/etc/nscd.conf",
        "enable-cache hosts yes\npositive-time-to-live hosts 3600\ncheck-files hosts no\nshared hosts no\npersistent hosts no\n",
    );
    std::fs::create_dir_all("/run/nscd").unwrap();
    assert_eq!(run("nscd", &[]), "");
    until("nscd", || Path::new("/run/nscd/socket").exists());
    let times = |name: &str| r.asked().iter().filter(|a| a.name == name).count();
    let found = |name: &str| !user(&format!("getent ahostsv4 {name}")).is_empty();
    let later = format!("later.{ALLOWED}");
    for name in [BLOCKED, &later] {
        assert!(found(name));
        let once = times(name);
        assert!(once > 0 && found(name));
        assert_eq!(times(name), once, "nscd has it");
    }
    let f = r.pointed();
    until("forgotten", || !found(BLOCKED));
    assert!(found(&later));
    // One more site on the list, which nscd has.
    f.filter.send(list(&[BLOCKED, &later])).unwrap();
    until("forgotten, too", || !found(&later));
    r.end(f);
    until("given back", || found(BLOCKED));
}

/// A DHCP server that gives this computer its address and says `dns`.
fn dhcp_server(dns: Arc<Mutex<Ipv4Addr>>) {
    use std::os::fd::AsRawFd as _;
    let s = UdpSocket::bind("0.0.0.0:67").unwrap();
    s.set_broadcast(true).unwrap();
    // No checksum, which a cable in memory leaves unfinished.
    let on: libc::c_int = 1;
    // SAFETY: an option that is a number.
    let set = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NO_CHECK,
            (&raw const on).cast(),
            size_of_val(&on) as libc::socklen_t,
        )
    };
    assert_eq!(set, 0);
    std::thread::spawn(move || {
        let mut m = [0u8; 1500];
        while let Ok((n, _)) = s.recv_from(&mut m) {
            let mut options = &m[240..n];
            let mut kind = 0;
            while let [code @ 1..=254, len, rest @ ..] = options {
                if *code == 53 {
                    kind = rest[0];
                }
                options = &rest[*len as usize..];
            }
            // Discover: an offer; request: yes.
            let answer = match kind {
                1 => 2,
                3 => 5,
                _ => continue,
            };
            let quad = |a: &str| a.parse::<Ipv4Addr>().unwrap().octets();
            let mut a = m[..240].to_vec();
            a[0] = 2;
            a[16..20].copy_from_slice(&quad(HERE));
            a[20..24].copy_from_slice(&quad(FIRST));
            a.extend([53, 1, answer, 54, 4]);
            a.extend(quad(FIRST));
            a.extend([51, 4, 0, 0, 14, 16, 1, 4, 255, 255, 255, 0, 3, 4]);
            a.extend(quad(FIRST));
            a.extend([6, 4]);
            a.extend(dns.lock().unwrap().octets());
            a.extend([15, 12]);
            a.extend(b"home.example");
            a.push(255);
            a.resize(300, 0);
            let _ = s.send_to(&a, "255.255.255.255:68");
        }
    });
}

/// A real DHCP client that writes `resolv.conf` itself: `first` asks for a
/// lease, `again` for another. Three of them, each with other servers, in
/// less than ten minutes.
fn a_real_dhcp_client(words: &str, first: impl Fn(), again: impl Fn()) {
    only_in_the_sandbox();
    let r = Rig::unplugged();
    write(RESOLV, "");
    let dns = Arc::new(Mutex::new(FIRST.parse().unwrap()));
    let theirs = dns.clone();
    network("eth0", &[FIRST, SECOND], PAGE, &r.log, move || {
        net::default_route(ip(HERE)).unwrap();
        dhcp_server(theirs);
    });
    first();
    until("its file", || {
        std::fs::read_to_string(RESOLV).is_ok_and(|t| t.contains(FIRST))
    });
    let original = std::fs::read_to_string(RESOLV).unwrap();
    println!("{original}");
    assert!(original.starts_with(words));
    r.unfiltered(FIRST);
    let f = r.pointed();
    r.filtered(FIRST);
    for server in [SECOND, FIRST, SECOND] {
        *dns.lock().unwrap() = server.parse().unwrap();
        again();
        until("the new server", || {
            user(&format!("getent hosts wait.{ALLOWED}"));
            faros_file()
                && r.asked()
                    .last()
                    .is_some_and(|a| a.server == ip(server) && a.by_faro)
        });
        r.filtered(server);
    }
    f.quiet();
    r.end(f);
    let server = |s: &str| format!("nameserver {s}\n");
    assert_eq!(
        std::fs::read_to_string(RESOLV).unwrap(),
        original.replace(&server(FIRST), &server(SECOND)),
        "the last lease's"
    );
    r.unfiltered(SECOND);
}

#[test]
#[ignore = "run by rigs/dns.sh"]
fn the_real_dhcpcd() {
    let dhcpcd = |args: &[&str]| println!("dhcpcd {args:?}: {}", run("dhcpcd", args));
    a_real_dhcp_client(
        "# Generated by dhcpcd",
        || dhcpcd(&["-4", "--noarp", "eth0"]),
        || dhcpcd(&["-n", "-4", "eth0"]),
    );
    dhcpcd(&["-x", "-4", "eth0"]);
}

/// Debian's and Ubuntu's `dhclient`, whose file has no comment at all. It
/// can't be told to ask again, so it is ended and started, as at another
/// network.
#[test]
#[ignore = "run by rigs/dns.sh"]
fn the_real_dhclient() {
    let dhclient = |args: &[&str]| println!("dhclient {args:?}: {}", run("dhclient", args));
    let start = || dhclient(&["-4", "-v", "eth0"]);
    let stop = || dhclient(&["-4", "-x", "eth0"]);
    a_real_dhcp_client("domain home.example\n", start, || {
        stop();
        start();
    });
    stop();
}

/// In the small computer of `rigs/vm.sh`, whose kernel has IPv6: both of the
/// resolver's addresses are listened on, and each answers.
#[test]
#[ignore = "run by rigs/dns.sh vm"]
fn both_addresses_answer() {
    if let Err(why) = guard::virtual_machine() {
        panic!("nothing was done; run rigs/dns.sh vm: {why}");
    }
    let server = "192.0.2.1";
    let r = Rig::unplugged();
    net::up("lo").unwrap();
    net::address("lo", ip(server), 32).unwrap();
    dns_server(ip(server), PAGE.parse().unwrap(), r.log.clone());
    write(RESOLV, &by("hand", server));
    write("/etc/nsswitch.conf", "hosts: files dns\n");
    let getent = |name: &str| run("getent", &["ahostsv4", name]);
    assert!(getent(BLOCKED).contains(PAGE), "{}", getent(BLOCKED));
    let f = r.pointed();
    assert!(
        now().contains("nameserver 127.0.0.1\nnameserver ::1\n"),
        "{}",
        now()
    );
    let faros = std::fs::read_to_string(RESOLV).unwrap();
    f.quiet();
    // Each alone, as `getent` finds it.
    for only in ["127.0.0.1", "::1"] {
        // (Seen as an edit within a second; long enough for these.)
        let s = UdpSocket::bind(if only == "::1" {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        })
        .unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        for (name, code) in [(BLOCKED, 3), (ALLOWED, 0)] {
            let mut q = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            for l in name.split('.') {
                q.push(l.len() as u8);
                q.extend(l.bytes());
            }
            q.extend([0, 0, 1, 0, 1]);
            s.send_to(&q, (ip(only), 53)).unwrap();
            let mut buf = [0u8; 512];
            let (n, from) = s.recv_from(&mut buf).unwrap();
            assert_eq!((from.ip(), buf[3] & 15), (ip(only), code), "{name}");
            // The same over TCP.
            let mut t = std::net::TcpStream::connect((ip(only), 53)).unwrap();
            t.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
            t.write_all(&q).unwrap();
            let mut len = [0u8; 2];
            t.read_exact(&mut len).unwrap();
            let mut tcp = vec![0u8; u16::from_be_bytes(len) as usize];
            t.read_exact(&mut tcp).unwrap();
            assert_eq!(tcp[3] & 15, code, "{name}");
            println!("{only}, UDP and TCP: {name}: code {code}, {n} bytes");
        }
    }
    replace(RESOLV, &faros.replace("nameserver 127.0.0.1\n", ""));
    assert_eq!(getent(BLOCKED), "", "over [::1] alone");
    assert!(getent(ALLOWED).contains(PAGE), "over [::1] alone");
    println!("getent over [::1] alone: refused, and answered");
    until("put right", faros_file);
    r.end(f);
    assert_eq!(std::fs::read_to_string(RESOLV).unwrap(), by("hand", server));
    assert!(getent(BLOCKED).contains(PAGE));
}
