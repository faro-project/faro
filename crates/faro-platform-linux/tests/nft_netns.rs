//! The encrypted-DNS firewall (`nft`) on the kernel itself: real connections
//! to the addresses and ports that the service will pass, dropped and counted;
//! who can take the table away; and what is left when its process is killed.
//!
//! Needs root that may make a network namespace (in a container it often may
//! not), `unshare` and the `nft` program, else each test says why it is
//! skipped. With `FARO_TEST_ROOT=1` that is a failure instead.
//!
//! **Nothing here touches this computer's own firewall.** Cargo's tests are
//! threads, and `unshare` would move one of them, while a socket opened by
//! another still belonged to the computer's network. So each test starts this
//! program again, for itself alone, with `unshare --net`, and hands in the
//! network it was started from. The second one goes on only if the thread that
//! is about to open the socket has another one ([`guard::own_network`]).
//!
//! `rigs/firewall.sh` runs some of these under the service unit's hardening
//! and beside ufw and firewalld; `rigs/vm.sh` runs them all on other kernels,
//! with IPv6.
#![cfg(target_os = "linux")]

#[path = "common/guard.rs"]
mod guard;
#[path = "common/net.rs"]
mod net;

use std::io::{BufRead as _, BufReader, Read, Write as _};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use faro_dnsfilter::RESOLVER_ADDRS;
use faro_platform::dns::{DnsError, DohFirewall as _, FirewallState, DOH_PORTS};
use faro_platform_linux::netlink::{attribute_bytes, message_bytes, u32_at};
use faro_platform_linux::nft::{NftFirewall, OWNED, UNOWNED};

/// Set in a test's second process.
const INSIDE: &str = "FARO_NFT_INSIDE";

/// How long a test's second process may take, many times what the slowest one
/// needs in a virtual machine without KVM. A test that waits for something
/// that never comes must fail and show what it said, not hold up the job.
const LIMIT: Duration = Duration::from_secs(120);

/// Run `test`, the body of the test called `name`, in a network of its own.
fn in_its_own_network(name: &str, test: impl FnOnce()) {
    if std::env::var_os(INSIDE).is_some() {
        guard::own_network().expect("a network of its own");
        net::up("lo").unwrap();
        test();
        println!("done: {name}");
        return;
    }
    if !guard::allowed(possible()) {
        return;
    }
    let outside = guard::namespace("net").expect("this thread's network");
    let mut child = Command::new("unshare")
        .arg("--net")
        .arg(std::env::current_exe().unwrap())
        .args([
            name,
            "--exact",
            "--include-ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(INSIDE, "1")
        .env(guard::OUTER_NET, outside)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let said = read_all(child.stdout.take().unwrap());
    let complained = read_all(child.stderr.take().unwrap());
    let started = Instant::now();
    let ended = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if started.elapsed() > LIMIT {
            // `unshare` has become the test itself. What that started ends
            // when its input does.
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let (said, complained) = (said.join().unwrap(), complained.join().unwrap());
    let how = match ended {
        Some(status) => status.to_string(),
        None => format!("stopped, not done after {LIMIT:?}"),
    };
    // A name that matches no test would pass too.
    assert!(
        ended.is_some_and(|s| s.success()) && said.contains(&format!("done: {name}")),
        "{how}\n{said}\n{complained}"
    );
    // Why something in it was skipped.
    for line in complained.lines().filter(|l| l.starts_with("skipped")) {
        guard::say(&format!("{name}: {line}"));
    }
}

/// All that comes, read as it comes: a full pipe would stop the other end.
fn read_all(mut from: impl Read + Send + 'static) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut all = Vec::new();
        let _ = from.read_to_end(&mut all);
        String::from_utf8_lossy(&all).into_owned()
    })
}

fn possible() -> Result<(), String> {
    // SAFETY: only a number.
    if unsafe { libc::geteuid() } != 0 {
        return Err("needs root".into());
    }
    for program in ["unshare", "nft"] {
        // Whether it can be started: `nft` fails without nf_tables.
        if Command::new(program).arg("--version").output().is_err() {
            return Err(format!("no {program} program"));
        }
    }
    // Root in a container often may not (it takes CAP_SYS_ADMIN). What is
    // started in the new network is only a program that is there for sure.
    let tried = Command::new("unshare")
        .args(["--net", "unshare", "--version"])
        .output()
        .map_err(|e| e.to_string())?;
    if !tried.status.success() {
        let why = String::from_utf8_lossy(&tried.stderr);
        return Err(format!("no network of its own: {}", why.trim()));
    }
    Ok(())
}

/// Addresses of a family: two that are on the list, and one that isn't.
struct Family {
    listed: [IpAddr; 2],
    other: IpAddr,
}

impl Family {
    fn v4() -> Family {
        Family::of(["1.1.1.1", "9.9.9.9", "192.0.2.7"])
    }

    fn v6() -> Family {
        Family::of(["2606:4700:4700::1111", "2620:fe::fe", "2001:db8::7"])
    }

    fn of(ips: [&str; 3]) -> Family {
        let [a, b, other] = ips.map(|i| i.parse().unwrap());
        assert!(RESOLVER_ADDRS.contains(&a) && RESOLVER_ADDRS.contains(&b));
        assert!(!RESOLVER_ADDRS.contains(&other));
        Family {
            listed: [a, b],
            other,
        }
    }

    fn all(&self) -> [IpAddr; 3] {
        [self.listed[0], self.listed[1], self.other]
    }
}

fn has_ipv6() -> bool {
    guard::allowed(
        UdpSocket::bind("[::1]:0")
            .map(drop)
            .map_err(|e| format!("this kernel has no IPv6 ({e})")),
    )
}

const TRIED: [u16; 3] = [443, 853, 80];

/// Servers for TCP and UDP on every address and port that is tried, in the
/// network of the thread that starts them.
struct Servers(Vec<(SocketAddr, UdpSocket)>, Vec<TcpListener>);

impl Servers {
    fn start(ips: &[IpAddr]) -> Servers {
        let mut servers = Servers(Vec::new(), Vec::new());
        for at in ips
            .iter()
            .flat_map(|ip| TRIED.map(|p| SocketAddr::new(*ip, p)))
        {
            // Never accepted: the kernel answers.
            servers.1.push(TcpListener::bind(at).unwrap());
            let udp = UdpSocket::bind(at).unwrap();
            udp.set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            servers.0.push((at, udp));
        }
        servers
    }

    /// Whether a datagram just sent there has arrived.
    fn arrived(&self, to: SocketAddr) -> bool {
        let (_, udp) = self.0.iter().find(|(at, _)| *at == to).unwrap();
        let mut buffer = [0; 8];
        udp.recv(&mut buffer)
            .is_ok_and(|n| &buffer[..n] == b"hello")
    }
}

fn connects(to: SocketAddr) -> bool {
    TcpStream::connect_timeout(&to, Duration::from_millis(300)).is_ok()
}

fn say_hello(to: SocketAddr) {
    let from: IpAddr = if to.is_ipv4() {
        [0, 0, 0, 0].into()
    } else {
        [0u16; 8].into()
    };
    // The kernel may tell the sender that it was dropped.
    let _ = UdpSocket::bind((from, 0)).unwrap().send_to(b"hello", to);
}

/// Everything gets through.
fn all_open(servers: &Servers) {
    for (to, _) in &servers.0 {
        assert!(connects(*to), "TCP to {to}");
        say_hello(*to);
        assert!(servers.arrived(*to), "UDP to {to}");
    }
}

fn count(firewall: &NftFirewall) -> u64 {
    firewall.dropped().unwrap().expect("the table is in place")
}

/// What goes to a listed address on 443 and 853 is dropped, over TCP and UDP,
/// and each time the count goes up. All else gets through and isn't counted.
fn encrypted_dns_dropped(firewall: &NftFirewall, servers: &Servers) {
    for (to, _) in &servers.0 {
        let listed = RESOLVER_ADDRS.contains(&to.ip()) && DOH_PORTS.contains(&to.port());
        let before = count(firewall);
        assert_eq!(connects(*to), !listed, "TCP to {to}");
        let between = count(firewall);
        assert_eq!(between > before, listed, "TCP to {to} counted");
        say_hello(*to);
        assert_eq!(servers.arrived(*to), !listed, "UDP to {to}");
        assert_eq!(count(firewall) - between, u64::from(listed), "UDP to {to}");
    }
}

fn on_this_computer(family: &Family) -> Servers {
    for ip in family.all() {
        let whole = if ip.is_ipv4() { 32 } else { 128 };
        net::address("lo", ip, whole).unwrap();
    }
    Servers::start(&family.all())
}

fn install(firewall: &NftFirewall) -> String {
    let state = firewall.install(RESOLVER_ADDRS, &DOH_PORTS).unwrap();
    assert_eq!(firewall.dropped().unwrap(), Some(0));
    state.0
}

fn dropped_and_counted(family: &Family) {
    let servers = on_this_computer(family);
    all_open(&servers);
    let firewall = NftFirewall::new();
    assert_eq!(firewall.dropped(), Ok(None));
    assert_eq!(install(&firewall), OWNED);
    encrypted_dns_dropped(&firewall, &servers);
    // Installed again, it counts from the beginning.
    assert!(count(&firewall) > 0);
    assert_eq!(install(&firewall), OWNED);
    encrypted_dns_dropped(&firewall, &servers);
    let state = FirewallState(OWNED.into());
    for state in [Some(&state), None, Some(&state)] {
        firewall.remove(state).unwrap();
        assert_eq!(firewall.dropped(), Ok(None));
    }
    assert_eq!(tables(), "");
    all_open(&servers);
}

#[test]
fn encrypted_dns_is_dropped_and_counted() {
    in_its_own_network("encrypted_dns_is_dropped_and_counted", || {
        dropped_and_counted(&Family::v4());
    });
}

#[test]
fn encrypted_dns_over_ipv6_is_dropped_and_counted() {
    in_its_own_network("encrypted_dns_over_ipv6_is_dropped_and_counted", || {
        if has_ipv6() {
            dropped_and_counted(&Family::v6());
        }
    });
}

/// A thread in a network of its own, that does what it is told to.
struct Elsewhere {
    todo: mpsc::Sender<Box<dyn FnOnce() + Send>>,
    network: OwnedFd,
}

impl Elsewhere {
    fn new() -> Elsewhere {
        let (todo, work) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
        let (tell, hear) = mpsc::channel();
        let here = guard::namespace("net");
        std::thread::spawn(move || {
            // SAFETY: a plain system call; it moves this thread alone.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            assert_ne!(guard::namespace("net"), here);
            net::up("lo").unwrap();
            let network = std::fs::File::open("/proc/thread-self/ns/net").unwrap();
            tell.send(network.into()).unwrap();
            work.iter().for_each(|w| w());
        });
        Elsewhere {
            todo,
            network: hear.recv().unwrap(),
        }
    }

    fn run<T: Send + 'static>(&self, work: impl FnOnce() -> T + Send + 'static) -> T {
        let (tell, hear) = mpsc::channel();
        let work = move || {
            let _ = tell.send(work());
        };
        self.todo.send(Box::new(work)).unwrap();
        hear.recv().expect("it worked")
    }
}

/// client -- this computer -- servers, as with a container or a virtual
/// machine on it.
fn forwarded(family: &Family, client_net: [&str; 2], server_net: [&str; 2], forwarding: &str) {
    let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
    let prefix = if family.other.is_ipv4() { 24 } else { 64 };
    let (client, server) = (Elsewhere::new(), Elsewhere::new());
    for (name, peer, there, [near, far]) in [
        ("to-client", "client", &client, client_net),
        ("to-server", "server", &server, server_net),
    ] {
        net::cable(name, peer, there.network.as_fd()).unwrap();
        net::address(name, ip(near), prefix).unwrap();
        net::up(name).unwrap();
        let (near, far) = (ip(near), ip(far));
        there.run(move || {
            net::address(peer, far, prefix).unwrap();
            net::up(peer).unwrap();
            net::default_route(near).unwrap();
        });
    }
    net::default_route(ip(server_net[1])).unwrap();
    std::fs::write(forwarding, "1").unwrap();
    let all = family.all();
    let servers = server.run(move || {
        for ip in all {
            net::address("server", ip, if ip.is_ipv4() { 32 } else { 128 }).unwrap();
        }
        Servers::start(&all)
    });
    // The cables take a moment to be up.
    let web = SocketAddr::new(family.other, 80);
    assert!(
        (0..50).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            client.run(move || connects(web))
        }),
        "the client reaches the server"
    );

    let firewall = NftFirewall::new();
    for on in [false, true, false] {
        if on {
            install(&firewall);
        } else {
            firewall.remove(None).unwrap();
        }
        for (to, _) in &servers.0 {
            let to = *to;
            let dropped = on && family.listed.contains(&to.ip()) && DOH_PORTS.contains(&to.port());
            let counted = || firewall.dropped().unwrap().unwrap_or(0);
            let before = counted();
            assert_eq!(client.run(move || connects(to)), !dropped, "TCP to {to}");
            let between = counted();
            assert_eq!(between > before, dropped, "TCP to {to} counted");
            client.run(move || say_hello(to));
            assert_eq!(servers.arrived(to), !dropped, "UDP to {to}");
            assert_eq!(counted() - between, u64::from(dropped), "UDP to {to}");
        }
    }
}

#[test]
fn what_containers_send_is_dropped_too() {
    in_its_own_network("what_containers_send_is_dropped_too", || {
        forwarded(
            &Family::v4(),
            ["10.7.1.1", "10.7.1.2"],
            ["10.7.2.1", "10.7.2.2"],
            "/proc/sys/net/ipv4/ip_forward",
        );
    });
}

#[test]
fn what_containers_send_over_ipv6_is_dropped_too() {
    in_its_own_network("what_containers_send_over_ipv6_is_dropped_too", || {
        if has_ipv6() {
            forwarded(
                &Family::v6(),
                ["fd07:1::1", "fd07:1::2"],
                ["fd07:2::1", "fd07:2::2"],
                "/proc/sys/net/ipv6/conf/all/forwarding",
            );
        }
    });
}

/// Run `nft` with one command. Its output, or what it had against it.
fn nft(command: &str) -> Result<String, String> {
    let out = Command::new("nft").arg(command).output().unwrap();
    if out.status.success() {
        Ok(String::from_utf8(out.stdout).unwrap())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

fn tables() -> String {
    nft("list tables").unwrap()
}

/// `nft` can read the table, and it says what the design says.
#[test]
fn nft_lists_the_table_as_it_is_meant() {
    in_its_own_network("nft_lists_the_table_as_it_is_meant", || {
        let ips = ["9.9.9.9", "2620:fe::fe"].map(|i| i.parse().unwrap());
        let firewall = NftFirewall::new();
        firewall.install(&ips, &DOH_PORTS).unwrap();
        let listed = nft("list ruleset").unwrap();
        let lines: Vec<&str> = listed.lines().map(str::trim).collect();
        let mut meant: Vec<String> = [
            "flags owner",
            "counter dropped {",
            "packets 0 bytes 0",
            "set addresses4 {",
            "type ipv4_addr",
            "elements = { 9.9.9.9 }",
            "set addresses6 {",
            "type ipv6_addr",
            "elements = { 2620:fe::fe }",
            "set ports {",
            "type inet_service",
            "elements = { 443, 853 }",
        ]
        .map(String::from)
        .into();
        for hook in ["output", "forward"] {
            meant.push(format!("chain {hook} {{"));
            meant.push(format!(
                "type filter hook {hook} priority filter; policy accept;"
            ));
            for protocol in ["tcp", "udp"] {
                for (ip, n) in [("ip", 4), ("ip6", 6)] {
                    meant.push(format!(
                        "{ip} daddr @addresses{n} {protocol} dport @ports \
                         counter name \"dropped\" drop"
                    ));
                }
            }
        }
        assert!(lines[0].starts_with("table inet faro {"), "{listed}");
        let rest: Vec<&str> = lines[1..]
            .iter()
            .copied()
            .filter(|l| !l.is_empty() && *l != "}")
            .collect();
        assert_eq!(rest, meant, "{listed}");
    });
}

#[test]
fn nobody_else_can_take_an_owned_table_away() {
    in_its_own_network("nobody_else_can_take_an_owned_table_away", || {
        let servers = on_this_computer(&Family::v4());
        let firewall = NftFirewall::new();
        assert_eq!(install(&firewall), OWNED);
        encrypted_dns_dropped(&firewall, &servers);
        let before = count(&firewall);
        for command in [
            "delete table inet faro",
            "flush table inet faro",
            "flush chain inet faro output",
            "flush set inet faro addresses4",
            "delete element inet faro ports { 443 }",
            "insert rule inet faro output accept",
            "add table inet faro { flags dormant; }",
        ] {
            let refused = nft(command).unwrap_err();
            assert!(refused.contains("not permitted"), "{command}: {refused}");
        }
        // This one says that it is done, and leaves the table.
        nft("flush ruleset").unwrap();
        assert_eq!(count(&firewall), before);

        // Another table's accept, before and after Faro's, changes nothing.
        for (name, priority) in [("early", -300), ("late", 300)] {
            nft(&format!(
                "table inet {name} {{ chain o {{ \
                 type filter hook output priority {priority}; policy accept; accept; }}; }}"
            ))
            .unwrap();
        }
        encrypted_dns_dropped(&firewall, &servers);

        // Nor can another socket of this same process.
        let other = NftFirewall::new();
        let refused = other.install(RESOLVER_ADDRS, &DOH_PORTS).unwrap_err();
        assert!(
            matches!(&refused, DnsError::NotPermitted(why) if why.contains("another running program")),
            "{refused:?}"
        );
        // `restore-dns` must not fail over a table that will go by itself.
        other.remove(None).unwrap();
        other.remove(Some(&FirewallState(UNOWNED.into()))).unwrap();
        drop(other);
        encrypted_dns_dropped(&firewall, &servers);

        // Any program may set the count back. The table is as whole as ever.
        nft("reset counters").unwrap();
        assert_eq!(firewall.dropped(), Ok(Some(0)));
        drop(firewall);
        assert!(!tables().contains("faro"));
    });
}

/// A second process, in the same network, that has installed the firewall.
struct Holder(Child);

impl Holder {
    fn start(kind: &str) -> Holder {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["hold_the_table", "--exact", "--ignored", "--nocapture"])
            .env("FARO_NFT_HOLD", kind)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let said = BufReader::new(child.stdout.take().unwrap());
        // It says it once, and then nothing more: a line of the wrong kind
        // must be taken too, or this would wait for ever.
        let holding = said
            .lines()
            .map_while(Result::ok)
            .find_map(|l| Some(l.split_once("holding: ")?.1.to_owned()));
        assert_eq!(holding.as_deref(), Some(kind), "the other process's table");
        Holder(child)
    }

    fn kill(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

#[test]
#[ignore = "the other process of the tests here"]
fn hold_the_table() {
    guard::own_network().expect("a network of its own");
    let firewall = match std::env::var("FARO_NFT_HOLD").as_deref() {
        Ok(OWNED) => NftFirewall::new(),
        _ => NftFirewall::on_an_old_kernel(),
    };
    println!("holding: {}", install(&firewall));
    // Until it is killed, or the test that started it is gone.
    let _ = std::io::stdin().read_line(&mut String::new());
    std::process::exit(1);
}

#[test]
fn the_table_goes_when_its_process_is_killed() {
    in_its_own_network("the_table_goes_when_its_process_is_killed", || {
        let servers = on_this_computer(&Family::v4());
        let holder = Holder::start(OWNED);
        assert!(tables().contains("faro"));
        assert!(!connects("9.9.9.9:443".parse().unwrap()));
        holder.kill();
        assert_eq!(tables(), "");
        all_open(&servers);
        // The service that is started again finds nothing in its way.
        let firewall = NftFirewall::new();
        assert_eq!(firewall.dropped(), Ok(None));
        let old = FirewallState(OWNED.into());
        firewall.remove(Some(&old)).unwrap();
        install(&firewall);
        encrypted_dns_dropped(&firewall, &servers);
    });
}

/// Kernels before 5.12: the same table, that anyone may change.
#[test]
fn a_kernel_without_the_owner_flag() {
    in_its_own_network("a_kernel_without_the_owner_flag", || {
        let servers = on_this_computer(&Family::v4());
        let firewall = NftFirewall::on_an_old_kernel();
        assert_eq!(install(&firewall), UNOWNED);
        assert!(!nft("list table inet faro").unwrap().contains("flags"));
        encrypted_dns_dropped(&firewall, &servers);

        // Whatever is done to it is noticed, and put right.
        for command in [
            "flush ruleset",
            "delete table inet faro",
            "flush table inet faro",
            "flush chain inet faro forward",
            "delete element inet faro addresses4 { 9.9.9.9 }",
            "delete element inet faro ports { 853 }",
            "add element inet faro ports { 80 }",
            "insert rule inet faro output accept",
            "add chain inet faro output { policy drop; }",
            "add table inet faro { flags dormant; }",
        ] {
            nft(command).unwrap_or_else(|e| panic!("{command}: {e}"));
            assert_eq!(firewall.dropped(), Ok(None), "{command}");
            assert_eq!(install(&firewall), UNOWNED, "after {command}");
        }
        encrypted_dns_dropped(&firewall, &servers);
        let before = count(&firewall);
        assert!(before > 0);
        nft("table inet other { chain o { type filter hook output priority 0; }; }").unwrap();
        assert_eq!(count(&firewall), before, "another table is no change");

        // It goes when it is no longer wanted.
        drop(firewall);
        assert_eq!(tables().trim(), "table inet other");

        // A killed process leaves it. The next one takes it away, whether it
        // knows of it or not, and `restore-dns` does.
        for state in [None, Some(FirewallState(UNOWNED.into()))] {
            Holder::start(UNOWNED).kill();
            assert!(tables().contains("faro"));
            let next = NftFirewall::new();
            assert_eq!(next.dropped(), Ok(None), "not what this one installed");
            next.remove(state.as_ref()).unwrap();
            assert!(!tables().contains("faro"));
            next.remove(state.as_ref()).unwrap();
        }
        Holder::start(UNOWNED).kill();
        let next = NftFirewall::new();
        assert_eq!(install(&next), OWNED);
        encrypted_dns_dropped(&next, &servers);
    });
}

/// No nf_tables in the kernel: that is said, and there is nothing to remove,
/// whatever an earlier run on another kernel wrote down.
#[test]
#[ignore = "for rigs/vm.sh, on a kernel without the module: VM_WITHOUT=nf_tables"]
fn a_kernel_without_nftables() {
    in_its_own_network("a_kernel_without_nftables", || {
        let firewall = NftFirewall::new();
        for state in [None, Some(OWNED), Some(UNOWNED)] {
            let state = state.map(|s| FirewallState(s.into()));
            assert_eq!(firewall.remove(state.as_ref()), Ok(()));
        }
        let refused = firewall.install(RESOLVER_ADDRS, &DOH_PORTS).unwrap_err();
        assert!(
            matches!(&refused, DnsError::Unsupported(why) if why.contains("no nftables")),
            "{refused:?}"
        );
        assert_eq!(firewall.dropped(), Ok(None));
        assert_eq!(firewall.remove(None), Ok(()));
    });
}

/// Other programs change their own tables all day (Docker, firewalld). That
/// must not look like a change to this one, nor like a failure.
#[test]
fn a_busy_firewall_is_read_all_the_same() {
    in_its_own_network("a_busy_firewall_is_read_all_the_same", || {
        let firewall = NftFirewall::new();
        install(&firewall);
        std::thread::scope(|s| {
            // In here, so that it is dropped when a check below fails: the
            // scope waits for its threads before it passes that on.
            let (stop, stopped) = mpsc::channel::<()>();
            // `nft` itself, with one change after another.
            s.spawn(move || {
                let mut nft = Command::new("nft")
                    .arg("-i")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()
                    .unwrap();
                let mut to = nft.stdin.take().unwrap();
                while stopped.try_recv() == Err(mpsc::TryRecvError::Empty) {
                    to.write_all(b"add table inet busy\ndelete table inet busy\n")
                        .unwrap();
                }
                drop(to);
                nft.wait().unwrap();
            });
            for n in 0..200 {
                assert_eq!(firewall.dropped(), Ok(Some(0)), "the {n}th time");
            }
            drop(stop);
        });
    });
}

/// The number of the one socket to nf_tables that this process has.
fn firewall_socket() -> RawFd {
    let is_it = |fd: &RawFd| {
        let mut protocol = 0;
        let mut len = std::mem::size_of_val(&protocol) as libc::socklen_t;
        // SAFETY: both point to variables of the sizes they say. Whatever
        // isn't a socket is refused.
        let asked = unsafe {
            libc::getsockopt(
                *fd,
                libc::SOL_SOCKET,
                libc::SO_PROTOCOL,
                (&raw mut protocol).cast(),
                &raw mut len,
            )
        };
        asked == 0 && protocol == libc::NETLINK_NETFILTER
    };
    let open = std::fs::read_dir("/proc/self/fd").unwrap();
    let mut found = open
        .filter_map(|e| e.unwrap().file_name().to_str()?.parse().ok())
        .filter(is_it);
    let fd = found.next().expect("the firewall's socket");
    assert_eq!(found.next(), None, "only one");
    fd
}

/// The kernel can't be asked for a moment, just when the service installs its
/// table again: the one in force stays, and is still known.
#[test]
fn a_replacement_that_fails_leaves_the_table() {
    in_its_own_network("a_replacement_that_fails_leaves_the_table", || {
        let servers = on_this_computer(&Family::v4());
        let firewall = NftFirewall::new();
        assert_eq!(install(&firewall), OWNED);
        encrypted_dns_dropped(&firewall, &servers);
        let before = count(&firewall);
        // Something that nobody can talk to, in the socket's place.
        let socket = firewall_socket();
        let nothing = std::fs::File::open("/dev/null").unwrap();
        // SAFETY: plain system calls on descriptors that are open. The
        // table's owner is the socket, which the copy keeps open.
        let copy = unsafe { libc::dup(socket) };
        assert!(copy >= 0);
        assert_eq!(unsafe { libc::dup2(nothing.as_raw_fd(), socket) }, socket);
        let failed = firewall.install(RESOLVER_ADDRS, &DOH_PORTS);
        assert!(matches!(failed, Err(DnsError::Os(_))), "{failed:?}");
        // SAFETY: as above.
        assert_eq!(unsafe { libc::dup3(copy, socket, libc::O_CLOEXEC) }, socket);
        assert_eq!(unsafe { libc::close(copy) }, 0);
        assert_eq!(firewall.dropped(), Ok(Some(before)));
        encrypted_dns_dropped(&firewall, &servers);
        assert_eq!(install(&firewall), OWNED);
        firewall.remove(None).unwrap();
        assert_eq!(tables(), "");
    });
}

/// One message of a played kernel: its kind, its number counted from the
/// question's, and what it says.
type Said = (u16, u32, Vec<u8>);

/// To "is there a table?": yes, with these flags.
fn a_table(flags: u32) -> Said {
    let flags = attribute_bytes(2, &flags.to_be_bytes());
    (10 << 8, 0, [vec![1, 0, 0, 0], flags].concat())
}

/// A refusal of the message that comes `after` the question's first.
fn refusal(after: u32, code: i32) -> Said {
    let kind = libc::NLMSG_ERROR as u16;
    (kind, after, (-code).to_ne_bytes().to_vec())
}

/// `remove(None)` where the kernel answers one question after another with
/// `answers`. The table was installed on the real one before.
fn removed_when_told(answers: Vec<Said>) -> Result<(), DnsError> {
    let firewall = NftFirewall::new();
    install(&firewall);
    let (ours, kernel) = UnixDatagram::pair().unwrap();
    let limit = Some(Duration::from_secs(5));
    ours.set_read_timeout(limit).unwrap();
    kernel.set_read_timeout(limit).unwrap();
    // SAFETY: both are open. (The table goes with its socket here.)
    assert!(unsafe { libc::dup2(ours.as_raw_fd(), firewall_socket()) } >= 0);
    let played = std::thread::spawn(move || {
        let mut question = [0; 1024];
        for (kind, after, body) in answers {
            kernel.recv(&mut question).unwrap();
            let number = u32_at(&question, 8).unwrap() + after;
            kernel.send(&message_bytes(kind, 0, number, &body)).unwrap();
        }
    });
    let removed = firewall.remove(None);
    played.join().unwrap();
    removed
}

/// The kernel has the table and refuses to delete it, with the word that a
/// kernel without nf_tables has for everything. `restore-dns` must not say
/// that all is well. No kernel is known to do this, so one is played here.
#[test]
fn a_table_that_stays_is_no_success() {
    in_its_own_network("a_table_that_stays_is_no_success", || {
        // The batch's first order is the one that deletes it.
        let removed = removed_when_told(vec![a_table(0), refusal(1, libc::EINVAL)]);
        assert!(
            matches!(&removed, Err(DnsError::Os(why)) if why.contains("still there")),
            "{removed:?}"
        );
    });
}

/// "Not permitted" says that another program owns the table. What counts is
/// what is there after that: the program may have ended in between, as the
/// service does when `restore-dns` is run, and its table with it. The kernel
/// is played, since the real one does this only now and then.
#[test]
fn a_table_that_goes_with_its_owner_is_removed() {
    in_its_own_network("a_table_that_goes_with_its_owner_is_removed", || {
        const OWNER: u32 = 2;
        let removed = |then| removed_when_told(vec![a_table(OWNER), refusal(1, libc::EPERM), then]);
        assert_eq!(removed(refusal(0, libc::ENOENT)), Ok(()), "gone");
        assert_eq!(removed(a_table(OWNER)), Ok(()), "still its owner's");
        // Nobody's, and still there.
        let left = removed(a_table(0));
        assert!(matches!(left, Err(DnsError::NotPermitted(_))), "{left:?}");
    });
}

/// For `rigs/firewall.sh`: real traffic before and after each command that
/// `FARO_NFT_COMMANDS` has, one on a line. Each must succeed.
#[test]
#[ignore = "for rigs/firewall.sh, which starts other firewalls"]
fn beside_another_firewall() {
    guard::own_network().expect("a network of its own");
    let servers = on_this_computer(&Family::v4());
    let firewall = NftFirewall::new();
    assert_eq!(install(&firewall), OWNED);
    encrypted_dns_dropped(&firewall, &servers);
    let commands = std::env::var("FARO_NFT_COMMANDS").expect("the commands");
    for command in commands.lines().map(str::trim).filter(|c| !c.is_empty()) {
        let before = count(&firewall);
        println!("== {command}");
        let ran = Command::new("bash").args(["-c", command]).status().unwrap();
        assert!(ran.success(), "{command}: {ran}");
        assert_eq!(count(&firewall), before, "{command} left the table alone");
        encrypted_dns_dropped(&firewall, &servers);
        println!(
            "   dropped and counted as before: {before} -> {}",
            count(&firewall)
        );
    }
    println!("{}", nft("list tables").unwrap());
}
