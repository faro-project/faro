//! systemd-resolved among them. The real one is in `faro-service`
//! (`runtime/dns/linux_rig.rs`); one on a bus of the test's own is in
//! `tests/dns_resolved.rs`.

use super::*;
use resolved::OverTls;

const FOLDER: &str = "/etc/systemd/resolved.conf.d";
const NOTE: &str = "/var/lib/faro/dns-original/resolved";
const STUB: &str = RESOLVEDS_FILES[0];
const UPLINKS: &str = RESOLVEDS_FILES[1];

fn words(s: &str) -> Vec<Domain> {
    let word = |w: &str| Domain {
        name: w.trim_start_matches('~').into(),
        route_only: w.starts_with('~'),
    };
    s.split_whitespace().map(word).collect()
}

fn network(index: u32, servers: &str, domains: &str) -> Link {
    Link {
        index,
        name: format!("link{index}"),
        servers: ips(servers).into_iter().map(Server::from).collect(),
        domains: words(domains),
        default_route: true,
        ..Link::default()
    }
}

impl World {
    /// Ubuntu's: `resolv.conf` is resolved's, and a home network.
    fn resolved() -> World {
        let w = World::empty();
        w.put(RESOLV_CONF, link("../run/systemd/resolve/stub-resolv.conf"));
        w.put(
            STUB,
            file("nameserver 127.0.0.53\noptions edns0 trust-ad\n"),
        );
        w.put(BOOT_ID, file("first\n"));
        let mut c = w.os.get();
        c.services.resolved = true;
        c.resolved.links = vec![network(2, "192.168.1.1", "home.example")];
        c.resolved.fallback = vec![ips("9.9.9.9")[0].into()];
        c.resolved.user = Some(991);
        c.answering = vec![991];
        c.folders_user = Some(991);
        c.resolved_starts();
        drop(c);
        w
    }

    fn dropin(&self) -> String {
        entry_text(&self.at(RESOLVED_DROPIN).unwrap()).unwrap()
    }

    fn link(&self, change: impl FnOnce(&mut Link)) {
        change(&mut self.os.get().resolved.links[0]);
    }

    fn links_domains(&self) -> Vec<Domain> {
        self.os.get().resolved.links[0].domains.clone()
    }

    fn stops(&self) {
        let mut c = self.os.get();
        c.services.resolved = false;
        c.answering.clear();
    }

    /// It runs, but can't be asked: the bus was restarted, or isn't there yet.
    fn unheard(&self, so: bool) {
        self.os.get().off_the_bus = so;
    }

    /// A blocked name is refused: Faro alone is asked, or a VPN has the word.
    fn filters(&self) -> bool {
        let effect = self.os.get().resolved.effect(&lo());
        matches!(effect, Effect::Faro | Effect::Vpn)
    }

    fn reads(&self) -> u32 {
        self.os.get().reads
    }

    /// The member puts a file in resolved's folder and restarts it.
    fn members_file(&self, name: &str, text: &str) {
        self.put(&format!("{FOLDER}/{name}"), file(text));
        self.os.get().resolved_starts();
    }

    fn gone(&self) {
        assert!(self.at(RESOLVED_DROPIN).is_none());
        self.nothing_kept();
    }
}

#[test]
fn told_once_and_put_back() {
    let w = World::resolved();
    let before = w.os.get().resolved.clone();
    assert_eq!(w.servers(), None);
    assert_eq!(w.automatic(), ips("192.168.1.1"));
    assert!(w.os.get().changed.is_empty() && w.reads() == 0);

    w.point();
    assert_eq!(w.servers(), Some(lo()));
    assert_eq!(w.automatic(), ips("192.168.1.1"), "also while pointed");
    let e = w.at(RESOLVED_DROPIN).unwrap();
    assert_eq!((e.mode, e.uid, e.gid), (0o644, 0, 0));
    assert!(w.os.get().folders.contains(&(FOLDER.into(), 0o755)));
    assert_eq!(
        w.at(RESOLV_CONF),
        Some(link("../run/systemd/resolve/stub-resolv.conf")),
        "leads to resolved already"
    );
    assert_eq!(w.links_domains(), words("home.example"));
    assert_eq!(w.reads(), 1);

    // Again: nothing to do.
    w.os.get().changed.clear();
    w.point();
    assert_eq!((w.reads(), w.os.get().changed.len()), (1, 0));
    // Another process that takes over: neither.
    let w = w.another_process();
    w.point();
    assert_eq!((w.reads(), w.os.get().changed.len()), (1, 0));
    // IPv6 went away.
    w.dns.set(&setting(Some(ips("127.0.0.1")))).unwrap();
    assert_eq!(w.servers(), Some(ips("127.0.0.1")));
    assert_eq!(w.reads(), 2);

    // Another network: its server, and nothing to report.
    w.link(|l| *l = network(2, "10.0.0.1 10.0.0.2", "cafe.example"));
    assert_eq!(w.servers(), Some(ips("127.0.0.1")));
    assert_eq!(w.automatic(), ips("10.0.0.1 10.0.0.2"));
    w.link(|l| *l = network(2, "192.168.1.1", "home.example"));

    w.dns.set(&setting(None)).unwrap();
    w.gone();
    assert!(w.os.get().folders.iter().all(|(p, _)| p != FOLDER));
    assert!(w.os.get().resolved == before);
    let reads = w.reads();
    w.restore();
    assert_eq!(w.reads(), reads, "nothing to put back");
}

#[test]
fn the_members_own_servers_are_kept_and_come_back() {
    let w = World::resolved();
    w.members_file(
        "dns_servers.conf",
        "[Resolve]\nDNS=8.8.8.8\nDomains=~. corp.example\nDNSOverTLS=yes\n",
    );
    let before = w.os.get().resolved.clone();
    assert_eq!(w.automatic(), ips("8.8.8.8 192.168.1.1"));
    w.point();
    // Theirs is read first, so Faro's lists win.
    assert_eq!(w.servers(), Some(lo()));
    assert_eq!(w.os.get().resolved.domains, words("~. corp.example"));
    assert_eq!(w.automatic(), ips("8.8.8.8 192.168.1.1"));
    assert!(w.dropin().contains("# Without Faro: 8.8.8.8\n"));
    // The note is lost: what the drop-in says.
    w.os.get().files.remove(NOTE);
    let w = w.another_process();
    assert_eq!(w.servers(), Some(lo()));
    assert_eq!(w.automatic(), ips("192.168.1.1 8.8.8.8"));
    w.point();
    assert!(w.at(NOTE).is_some());
    w.restore();
    w.gone();
    assert!(w.os.get().resolved == before);
}

#[test]
fn a_network_that_takes_every_name_is_put_right_and_changed_back() {
    let w = World::resolved();
    w.link(|l| l.domains = words("home.example ~."));
    w.point();
    assert_eq!(w.servers(), Some(lo()));
    assert_eq!(w.links_domains(), words("home.example"));
    // Again while pointed: a change.
    w.link(|l| l.domains = words("~."));
    let s = w.snapshot();
    assert_eq!(s.targets[0].servers, marker());
    assert!(!s.encrypted_dns && !s.other_vpn);
    let reads = w.reads();
    w.point();
    assert_eq!(w.servers(), Some(lo()));
    assert_eq!(w.reads(), reads, "resolved reads nothing for that");
    let w = w.another_process();
    w.restore();
    assert_eq!(w.links_domains(), words("~."), "as it was last");

    // Somebody set it since, or the computer started again: left alone.
    for (now, boot, end) in [
        ("cafe.example", "first", "cafe.example"),
        ("home.example", "second", "home.example"),
        ("home.example", "first", "home.example ~."),
    ] {
        w.put(BOOT_ID, file("first\n"));
        w.link(|l| l.domains = words("home.example ~."));
        w.point();
        w.link(|l| l.domains = words(now));
        w.put(BOOT_ID, file(boot));
        w.restore();
        assert_eq!(w.links_domains(), words(end), "{now} {boot}");
    }

    // A file of the member's does so: it stays, and that is said.
    let theirs = "/etc/systemd/dns-delegate.d/mine.dns-delegate";
    w.put(theirs, file("[Delegate]\nDNS=8.8.8.8\nDomains=~.\n"));
    w.os.get().resolved_starts();
    w.point();
    let reads = w.reads();
    w.point();
    assert_eq!((w.servers(), w.reads()), (marker(), reads));
    assert_eq!(w.os.get().resolved.links[1].domains, words("~."));
    w.os.get().files.remove(theirs);
    w.point();
    assert_eq!((w.servers(), w.reads()), (Some(lo()), reads + 1));
    w.restore();

    // It can't be changed: that is seen, and said.
    w.os.get().fixed = true;
    w.point();
    assert_eq!(w.servers(), marker());
    w.restore();
}

#[test]
fn encrypted_dns_is_said_only_if_it_comes_again() {
    let w = World::resolved();
    let encrypted = |w: &World| {
        w.link(|l| {
            l.domains = words("~.");
            l.over_tls = OverTls::Yes;
        });
    };
    w.point();
    encrypted(&w);
    assert_eq!(w.servers(), marker(), "the first time it is a change");
    assert!(!w.snapshot().encrypted_dns);
    w.point();
    assert_eq!(w.servers(), Some(lo()));
    assert!(!w.snapshot().encrypted_dns);
    w.os.get().now = TLS_MEMORY_MS - 1;
    encrypted(&w);
    let s = w.snapshot();
    assert!(s.encrypted_dns);
    assert_eq!(s.targets[0].servers, Some(lo()), "in place, but gone round");
    // As long as it stays, and that long after.
    w.os.get().now = 3 * TLS_MEMORY_MS;
    assert!(!w.snapshot().encrypted_dns, "nobody looked for longer");
    w.point();
    for n in 0..5 {
        encrypted(&w);
        w.os.get().now += TLS_MEMORY_MS / 2;
        assert!(w.snapshot().encrypted_dns, "{n}");
    }
    w.link(|l| l.domains = words(""));
    assert!(!w.snapshot().encrypted_dns);
    w.os.get().now += TLS_MEMORY_MS;
    encrypted(&w);
    assert_eq!(w.servers(), marker(), "forgotten");
    // Faro over TLS is only wrong.
    w.link(|l| l.domains = words(""));
    w.members_file("zzz.conf", "[Resolve]\nDNSOverTLS=yes\n");
    w.point();
    assert_eq!(w.servers(), marker());
    assert!(!w.snapshot().encrypted_dns);
}

#[test]
fn a_vpn_is_said_and_left_alone() {
    let w = World::resolved();
    w.point();
    let vpn = |domains: &str| Link {
        vpn: true,
        ..network(5, "10.8.0.1", domains)
    };
    w.os.get().resolved.links.push(vpn("~corp.example"));
    let s = w.snapshot();
    assert_eq!((s.other_vpn, &s.targets[0].servers), (false, &Some(lo())));
    w.os.get().resolved.links[1] = vpn("~.");
    let s = w.snapshot();
    assert_eq!((s.other_vpn, &s.targets[0].servers), (true, &Some(lo())));
    assert_eq!(s.targets[0].automatic, ips("10.8.0.1 192.168.1.1"));
    w.point();
    assert_eq!(w.os.get().resolved.links[1].domains, words("~."));
    w.os.get().resolved.links.pop();
    assert!(!w.snapshot().other_vpn);
    w.restore();
}

#[test]
fn a_file_that_is_read_after_faros_is_a_change_and_not_restarted_for() {
    let w = World::resolved();
    w.members_file("zzz.conf", "[Resolve]\nDNS=8.8.8.8\n");
    // Also at first: failing would restart it at every try.
    w.point();
    assert_eq!(w.servers(), marker());
    let reads = w.reads();
    for _ in 0..3 {
        w.point();
        assert_eq!(w.servers(), marker());
    }
    assert_eq!(w.reads(), reads);
    // The member takes it away again.
    w.os.get().files.remove(&format!("{FOLDER}/zzz.conf"));
    w.os.get().resolved_starts();
    assert_eq!(w.servers(), Some(lo()));
    // Faro's is taken away, or changed.
    let whole = w.dropin();
    for text in [
        None,
        Some("[Resolve]\nDNS=8.8.8.8\n".to_owned()),
        Some(whole.replace("DNSSEC=no\n", "")),
    ] {
        match text {
            None => drop(w.os.get().files.remove(RESOLVED_DROPIN)),
            Some(t) => w.put(RESOLVED_DROPIN, file(&t)),
        }
        assert_eq!(w.servers(), marker());
        w.point();
        assert_eq!(w.dropin(), whole);
        assert_eq!(w.servers(), Some(lo()));
    }
    // One of the member's that came and went without a restart, which resolved
    // read all the same when somebody restarted it: it is told once more.
    w.members_file("zzz.conf", "[Resolve]\nDNS=8.8.8.8\n");
    w.point();
    assert_eq!(w.servers(), marker());
    w.os.get().files.remove(&format!("{FOLDER}/zzz.conf"));
    assert_eq!(w.servers(), marker());
    let reads = w.reads();
    w.point();
    assert_eq!(w.servers(), Some(lo()));
    w.point();
    assert_eq!(w.reads(), reads + 1);
    w.restore();
    w.gone();
}

#[test]
fn another_program_at_its_address_is_a_change_and_got_round() {
    let stub = || Some(link("../run/systemd/resolve/stub-resolv.conf"));
    // While it is stopped, and while it runs and doesn't listen there.
    for runs in [false, true] {
        let w = World::resolved();
        w.point();
        assert_eq!(w.servers(), Some(lo()));
        if !runs {
            w.stops();
        }
        w.os.get().answering = vec![0];
        let look = w.dns.look().unwrap();
        assert_eq!(look.in_place, InPlace::NotWhole, "{runs}");
        assert!(look.address_taken);
        // `resolv.conf` no longer leads there.
        w.point();
        assert_eq!(conf::parse(&w.text()).servers, lo());
        assert_eq!(w.servers(), Some(lo()), "{runs}");
        assert_eq!(w.automatic(), ips("192.168.1.1"), "{runs}: as it was last");
        let w = w.another_process();
        assert_eq!(w.automatic(), ips("192.168.1.1"), "{runs}: from its file");
        // The link again: that program again.
        w.put(RESOLV_CONF, stub().unwrap());
        assert_eq!(w.servers(), marker(), "{runs}");
        w.point();
        assert_eq!(w.servers(), Some(lo()), "{runs}");
        // It starts, or has its address back.
        let mut c = w.os.get();
        c.services.resolved = true;
        c.answering = vec![991];
        c.resolved_starts();
        drop(c);
        assert_eq!(w.servers(), Some(lo()), "{runs}");
        w.restore();
        w.gone();
        assert_eq!(w.at(RESOLV_CONF), stub());
    }
    // It was so before Faro.
    let w = World::resolved();
    w.os.get().answering = vec![0, 991];
    w.point();
    assert_eq!(w.servers(), Some(lo()));
    assert!(conf::is_faros(&w.text()));
    assert_eq!(w.automatic(), ips("192.168.1.1"));
    w.restore();
    assert_eq!(w.at(RESOLV_CONF), stub());
}

#[test]
fn while_it_is_not_on_the_bus_its_own_socket_is_no_strangers() {
    let w = World::resolved();
    w.point();
    w.unheard(true);
    let look = w.dns.look().unwrap();
    assert!(!look.address_taken);
    assert_eq!(look.in_place, InPlace::Whole);
    assert!(look
        .to_string()
        .contains("known to have read Faro's settings: yes"));
    assert_eq!(w.automatic(), ips("192.168.1.1"), "as it was last");
    // Nor to a process that never heard it, nor while it is only starting.
    let w = w.another_process();
    assert_eq!(w.servers(), Some(lo()));
    assert_eq!(w.automatic(), ips("192.168.1.1"), "from its file");
    w.os.get().services.resolved = false;
    assert_eq!(w.servers(), Some(lo()));
    w.os.get().services.resolved = true;
    // Its folder doesn't say whose it is: that can't be told, so it isn't.
    w.os.get().folders_user = None;
    assert_eq!(w.servers(), Some(lo()));
    w.os.get().folders_user = Some(991);
    // Another's is still seen, and got round.
    w.os.get().answering = vec![0];
    assert_eq!(w.servers(), marker());
    w.point();
    assert!(conf::is_faros(&w.text()));
    assert_eq!(w.servers(), Some(lo()));
    assert_eq!(w.reads(), 1, "not restarted for any of it");
    w.restore();
    w.gone();
    assert!(
        !w.os.get().off_the_bus,
        "restarted, or it would go on asking"
    );
}

#[test]
fn while_it_is_not_on_the_bus_the_files_are_judged_and_put_right() {
    let w = World::resolved();
    let its = w.at(STUB).unwrap();
    w.point();
    w.unheard(true);
    for (n, path) in [STUB, RESOLV_CONF, RESOLV_CONF].into_iter().enumerate() {
        w.put(path, file(HAND));
        assert_eq!(w.servers(), marker(), "{n}");
        w.point();
        assert!(conf::is_faros(&w.text()), "{n}");
        assert_eq!(w.servers(), Some(lo()), "{n}");
        assert_eq!(w.automatic()[0], ips("192.168.1.1")[0], "{n}");
    }
    assert_eq!(w.reads(), 1);
    w.put(STUB, its);
    // Its drop-in: it must be told, and that is a restart.
    w.os.get().files.remove(RESOLVED_DROPIN);
    assert_eq!(w.servers(), marker());
    w.point();
    assert_eq!(w.reads(), 2);
    assert!(!w.os.get().off_the_bus);
    assert_eq!(w.servers(), Some(lo()));
    w.restore();
    w.gone();
    assert!(matches!(w.at(RESOLV_CONF).unwrap().what, What::Link(_)));

    // The same if it is installed while the file is pointed.
    let new = w.at(RESOLV_CONF).unwrap();
    w.write(DHCP);
    w.os.get().services.resolved = false;
    w.point();
    w.put(RESOLV_CONF, new.clone());
    w.os.get().services.resolved = true;
    w.unheard(true);
    assert_eq!(w.servers(), marker());
    w.point();
    assert_eq!(w.servers(), Some(lo()));
    assert_eq!(w.at(RESOLV_CONF), Some(new));
}

/// What systemd-resolved was is known from its files, so the first pointing
/// doesn't wait for the bus.
#[test]
fn a_first_pointing_while_it_is_not_on_the_bus() {
    for no_bus in [false, true] {
        let w = World::resolved();
        w.members_file(
            "dns_servers.conf",
            "[Resolve]\nDNS=8.8.8.8\nDomains=~. corp.example\n",
        );
        w.link(|l| l.domains = words("home.example"));
        let before = w.os.get().resolved.clone();
        w.unheard(true);
        w.os.get().no_bus = no_bus;
        assert_eq!(w.servers(), None);
        assert_eq!(w.automatic(), ips("8.8.8.8 192.168.1.1"));
        w.point();
        assert!(w.filters());
        assert_eq!((w.servers(), w.reads()), (Some(lo()), 1), "{no_bus}");
        assert_eq!(w.os.get().off_the_bus, no_bus);
        assert_eq!(w.automatic(), ips("8.8.8.8 192.168.1.1"));
        assert_eq!(w.os.get().resolved.domains, words("~. corp.example"));
        w.restore();
        w.gone();
        assert!(w.os.get().resolved == before);
    }
    // It can't be told: nothing stays.
    let w = World::resolved();
    w.unheard(true);
    w.os.get().told = Some(Ok(Told::NoWay));
    let e = w.dns.set(&setting(Some(lo()))).unwrap_err();
    assert!(e.to_string().contains("can't be reached"), "{e}");
    assert_eq!(w.servers(), None);
    w.gone();
    // Offline, with its built-in servers in its list or not.
    let w = World::resolved();
    w.os.get().resolved.links.clear();
    w.unheard(true);
    assert_eq!(w.automatic(), ips(""));
    let list = w.os.get().list();
    w.put(UPLINKS, file(&(list + "nameserver 9.9.9.9\n")));
    assert_eq!(w.automatic(), ips("9.9.9.9"));
    w.os.get().offline = true;
    assert_eq!(w.automatic(), ips(""));
}

/// The table in the module's docs, every cell of it: what Faro says is what a
/// lookup of a blocked name would show, and what it does brings that about
/// where anything can. Nobody asks systemd-resolved here but the test.
#[test]
fn every_cell_of_the_table() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Bus {
        Heard,
        /// It runs and has lost the bus.
        Lost,
        /// There is none.
        None,
    }
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum File {
        Whole,
        Changed,
        Gone,
    }
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Links {
        Quiet,
        Vpn,
        TakeAll,
        TakeAllOverTls,
    }
    /// What is known of the run that is under way.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Run {
        /// Faro had it read the drop-in.
        Told,
        /// Somebody restarted it, and it said that it asks Faro.
        Heard,
        /// Somebody restarted it while it couldn't be asked. (It has read it.)
        Unknown,
        /// It began without the drop-in.
        Without,
    }
    let mut cells = 0;
    for bus in [Bus::Heard, Bus::Lost, Bus::None] {
        for dropin in [File::Whole, File::Changed, File::Gone] {
            for run in [Run::Told, Run::Heard, Run::Unknown, Run::Without] {
                for links in [
                    Links::Quiet,
                    Links::Vpn,
                    Links::TakeAll,
                    Links::TakeAllOverTls,
                ] {
                    for how in 0..12 {
                        // The first telling works, fails, or can't be done;
                        // who manages the links; how it is told.
                        let (telling, networkds, reloads) =
                            (how % 3, how / 3 % 2 == 1, how / 6 == 1);
                        cells += 1;
                        let cell = format!("{bus:?} {dropin:?} {run:?} {links:?} {how}");
                        let w = World::resolved();
                        w.os.get().networkds = networkds;
                        w.os.get().reloads = reloads;
                        w.point();
                        let whole = w.at(RESOLVED_DROPIN).unwrap();
                        w.unheard(run == Run::Unknown);
                        match run {
                            Run::Told => {}
                            Run::Heard | Run::Unknown => w.os.get().resolved_starts(),
                            Run::Without => {
                                w.os.get().files.remove(RESOLVED_DROPIN);
                                w.os.get().resolved_starts();
                            }
                        }
                        w.snapshot();
                        let read = run != Run::Without;
                        match dropin {
                            File::Whole if read => {}
                            File::Whole => w.put(RESOLVED_DROPIN, whole),
                            File::Changed => {
                                w.put(RESOLVED_DROPIN, file("[Resolve]\nDNS=8.8.8.8\n"));
                            }
                            File::Gone => drop(w.os.get().files.remove(RESOLVED_DROPIN)),
                        }
                        let vpn = Link {
                            vpn: true,
                            ..network(5, "10.8.0.1", "~.")
                        };
                        match links {
                            Links::Quiet => {}
                            Links::Vpn => w.os.get().resolved.links.push(vpn),
                            Links::TakeAll => w.link(|l| l.domains = words("~.")),
                            Links::TakeAllOverTls => w.link(|l| {
                                l.domains = words("~.");
                                l.over_tls = OverTls::Yes;
                            }),
                        }
                        w.unheard(bus != Bus::Heard);
                        w.os.get().no_bus = bus == Bus::None;

                        let is_vpn = links == Links::Vpn;
                        let fine = matches!(links, Links::Quiet | Links::Vpn);
                        let known = match run {
                            Run::Told | Run::Heard => true,
                            Run::Unknown => bus == Bus::Heard,
                            Run::Without => false,
                        };
                        let pointed = dropin == File::Whole && known && fine;
                        let s = w.snapshot();
                        let says = |s: &DnsSnapshot| s.targets[0].servers.clone();
                        let want = if pointed { Some(lo()) } else { marker() };
                        assert_eq!(says(&s), want, "{cell}");
                        assert!(!pointed || w.filters(), "{cell}");
                        // (Unheard, a file that changed since says nothing.)
                        let sees = known && (bus == Bus::Heard || dropin == File::Whole);
                        assert_eq!(s.other_vpn, is_vpn && sees, "{cell}");
                        assert!(!s.encrypted_dns, "{cell}: put right first");
                        // Another process says the same.
                        let other = LinuxSystemDns::over(w.os.clone(), STATE);
                        assert!(other.snapshot().unwrap() == s, "{cell}");

                        // What is done. A link alone is changed over the bus.
                        let reads = w.reads();
                        let mut to_tell =
                            !(pointed || dropin == File::Whole && known && bus == Bus::Heard);
                        w.os.get().told = match telling {
                            0 => None,
                            1 => Some(Err(io::ErrorKind::TimedOut)),
                            _ => Some(Ok(Told::NoWay)),
                        };
                        let first = w.dns.set(&setting(Some(lo())));
                        let failed = telling != 0 && to_tell;
                        assert_eq!(first.is_err(), failed, "{cell}: {first:?}");
                        if failed {
                            // The drop-in is there again, and it had read the
                            // one before: its own word is that it asks Faro.
                            let its_word = bus == Bus::Heard && read;
                            for n in 0..2 {
                                let yes = w.servers() == Some(lo());
                                // (The link was put right in between.)
                                assert_eq!(yes, its_word && (fine || n > 0), "{cell}");
                                assert!(!yes || w.filters(), "{cell}");
                                let again = w.dns.set(&setting(Some(lo())));
                                assert_eq!(again.is_err(), !its_word, "{cell}");
                            }
                            let tries = w.os.get().tries;
                            let more = !its_word && telling == 2;
                            assert_eq!(tries, if more { 3 } else { 1 }, "{cell}");
                            to_tell = !its_word;
                            w.os.get().now += TELL_AGAIN_MS;
                        }
                        w.os.get().told = None;
                        w.point();
                        assert_eq!(w.reads(), reads + u32::from(to_tell), "{cell}");

                        // Only what is on a link stays where there is no bus.
                        let stays = bus == Bus::None && !fine;
                        let s = w.snapshot();
                        let over_tls = stays && links == Links::TakeAllOverTls;
                        assert_eq!(w.filters(), !stays, "{cell}");
                        assert_eq!(s.encrypted_dns, over_tls, "{cell}");
                        let want = if stays && !over_tls {
                            marker()
                        } else {
                            Some(lo())
                        };
                        assert_eq!(says(&s), want, "{cell}");
                        assert_eq!(s.other_vpn, is_vpn, "{cell}");
                        for _ in 0..3 {
                            w.point();
                        }
                        assert_eq!(w.reads(), reads + u32::from(to_tell), "{cell}: once");
                        // The VPN ends: nothing is remembered of it.
                        w.os.get().resolved.links.retain(|l| !l.vpn);
                        assert!(!w.snapshot().other_vpn, "{cell}");

                        w.restore();
                        w.gone();
                        assert!(w.os.get().resolved.servers.is_empty(), "{cell}");
                    }
                }
            }
        }
    }
    assert_eq!(cells, 1728);
}

/// It doesn't run: nobody is asked, and it reads the drop-in when it starts.
#[test]
fn the_table_while_it_does_not_run() {
    for (gone, before) in [(false, Some(lo())), (true, marker())] {
        let w = World::resolved();
        w.point();
        w.stops();
        if gone {
            w.os.get().files.remove(RESOLVED_DROPIN);
        }
        assert_eq!(w.servers(), before);
        w.point();
        assert_eq!((w.servers(), w.reads()), (Some(lo()), 1), "not started");
        let mut c = w.os.get();
        c.services.resolved = true;
        c.resolved_starts();
        drop(c);
        assert!(w.filters());
        assert_eq!(w.servers(), Some(lo()));
        // It starts and isn't on the bus: it isn't known what it read.
        w.unheard(true);
        w.os.get().resolved_starts();
        assert_eq!(w.servers(), marker());
        w.point();
        assert_eq!((w.servers(), w.reads()), (Some(lo()), 2));
    }
}

/// What the running one has read is told by more than one sign.
#[test]
fn whether_it_has_read_the_file_is_never_guessed() {
    let deaf = || {
        let w = World::resolved();
        w.point();
        w.unheard(true);
        w.os.get().no_bus = true;
        assert_eq!(w.servers(), Some(lo()));
        w
    };
    // Written again word for word: this run may have read another in between.
    let w = deaf();
    let whole = w.at(RESOLVED_DROPIN).unwrap();
    w.put(RESOLVED_DROPIN, file("[Resolve]\n"));
    assert_eq!(w.servers(), marker());
    w.put(RESOLVED_DROPIN, whole.clone());
    assert_eq!(w.servers(), marker());
    w.point();
    assert_eq!((w.servers(), w.reads()), (Some(lo()), 2));

    // A file of the member's after Faro's: read by this run, or gone since,
    // or not read yet.
    let w = deaf();
    w.members_file("zzz.conf", "[Resolve]\nDNSOverTLS=yes\n");
    assert!(!w.filters());
    assert_eq!(w.servers(), marker());
    w.os.get().files.remove(&format!("{FOLDER}/zzz.conf"));
    assert_eq!(w.servers(), marker());
    w.point();
    assert!(w.filters());
    assert_eq!(w.servers(), Some(lo()));
    w.put(
        &format!("{FOLDER}/zzz.conf"),
        file("[Resolve]\nDNS=8.8.8.8\n"),
    );
    assert_eq!(w.servers(), marker());
    let reads = w.reads();
    for _ in 0..3 {
        w.point();
        assert_eq!(w.servers(), marker());
    }
    assert_eq!(w.reads(), reads + 1, "it can't be put right");

    // Told by Faro, and its list says otherwise.
    let w = deaf();
    w.put(UPLINKS, file("nameserver 8.8.8.8\n"));
    w.os.get().notice();
    assert_eq!(w.servers(), marker());

    // Another run than the one that is known; and what is known is written
    // down.
    let w = deaf();
    w.os.get().runs += 1;
    assert_eq!(w.servers(), marker());
    w.os.get().runs -= 1;
    let w = w.another_process();
    assert_eq!(w.servers(), Some(lo()));
    // The same run, told by somebody to read its files again.
    w.os.get().state_since += 1;
    assert_eq!(w.servers(), marker());
    w.os.get().state_since -= 1;
    // Nobody can say whether it was.
    w.os.get().state_fails = true;
    assert_eq!(w.servers(), marker());
    w.os.get().state_fails = false;

    // Looked for between two runs; and a run of which nothing is to be seen.
    for (n, want) in [
        (1, Some(lo())),
        (2, Some(lo())),
        (9, Some(lo())),
        (u32::MAX, marker()),
    ] {
        w.os.get().between_runs = (0, n);
        assert_eq!(w.servers(), want, "{n}");
        w.os.get().between_runs = (0, 0);
    }

    // Told, and it still doesn't list Faro: an error, and not every time a
    // restart.
    let w = deaf();
    w.os.get().lists = Some("nameserver 8.8.8.8\n".into());
    w.os.get().resolved_starts();
    assert_eq!(w.servers(), marker());
    for (n, (after, reads)) in [(0, 2), (1, 2), (20_000, 3), (39_999, 3), (1, 4)]
        .into_iter()
        .enumerate()
    {
        w.os.get().now += after;
        assert!(w.dns.set(&setting(Some(lo()))).is_err());
        assert_eq!(w.reads(), reads, "{n}");
        assert_eq!(w.servers(), marker());
    }
}

const ZZZ: &str = "/run/systemd/resolved.conf.d/zzz.conf";
const DELEGATE: &str = "/etc/systemd/dns-delegate.d/mine.dns-delegate";

/// Settings that systemd-resolved read and that are gone again, with their
/// folder or behind a link, leave nothing among the files. That another run
/// is under way, or that it was told to read them, is what is left.
#[test]
fn settings_that_came_and_went_leave_no_trace() {
    let mine = format!("{FOLDER}/zzz-mine.conf");
    let not_all = "[Resolve]\nDomains=\n";
    let all = "[Delegate]\nDNS=8.8.8.8\nDomains=~.\n";
    let some = "[Delegate]\nDNS=8.8.8.8\nDomains=~corp.example\n";
    let more = format!("{DELEGATE}.d/more.conf");
    for bus in ["heard", "lost", "none"] {
        for (n, files) in [
            vec![(ZZZ, not_all)],
            vec![(DELEGATE, all)],
            vec![(DELEGATE, some), (&*more, "[Delegate]\nDomains=~.\n")],
            vec![("/home/mine", not_all)],
        ]
        .into_iter()
        .enumerate()
        {
            for (restarted, seen) in [(true, false), (true, true), (false, false), (false, true)] {
                let cell = format!("{bus} {n} restarted: {restarted}, seen: {seen}");
                let w = World::resolved();
                w.put("/home/mine", file("[Resolve]\n"));
                w.put(&mine, link("/home/mine"));
                w.point();
                assert_eq!(w.servers(), Some(lo()), "{cell}");
                w.unheard(bus != "heard");
                w.os.get().no_bus = bus == "none";
                let before = w.os.get().files.clone();
                for (path, text) in &files {
                    w.put(path, file(text));
                }
                if restarted {
                    w.os.get().resolved_starts();
                } else {
                    w.os.get().reads_its_files();
                }
                assert!(!w.filters() || n > 0 && n < 3, "{cell}");
                let mut told = 0;
                if seen {
                    assert_eq!(w.servers(), marker(), "{cell}");
                    w.point();
                    w.unheard(bus != "heard");
                    assert_eq!(w.servers(), marker(), "{cell}: read again");
                    told = 1;
                }
                w.os.get().files = before;
                for _ in 0..2 {
                    assert_eq!(w.servers(), marker(), "{cell}");
                }
                w.point();
                w.point();
                assert_eq!((w.servers(), w.reads()), (Some(lo()), 2 + told), "{cell}");
                assert!(w.os.get().resolved.own_is_faros(&lo()), "{cell}");
                w.restore();
            }
        }
    }
}

/// Only another run, or one that systemd saw read its files, has read them.
#[test]
fn a_restart_that_was_none_is_no_restart() {
    for bus in ["heard", "lost", "none"] {
        let w = World::resolved();
        w.point();
        w.unheard(bus != "heard");
        w.os.get().no_bus = bus == "none";
        w.put(ZZZ, file("[Resolve]\nDomains=\n"));
        w.os.get().resolved_starts();
        w.os.get().files.remove(ZZZ);
        w.os.get().lies = true;
        for (n, reads) in [(0, 2), (1, 2), (TELL_AGAIN_MS, 3)] {
            w.os.get().now += n;
            let e = w.dns.set(&setting(Some(lo()))).unwrap_err();
            assert!(e.to_string().contains("wasn't restarted"), "{e}");
            assert_eq!((w.servers(), w.reads()), (marker(), reads), "{bus}");
        }
        w.os.get().lies = false;
        w.os.get().now += 2 * TELL_AGAIN_MS;
        w.point();
        assert_eq!(w.servers(), Some(lo()), "{bus}");
        assert!(w.filters());
        // Its settings change again while it starts: which it read isn't
        // known.
        w.unheard(bus != "heard");
        w.put(ZZZ, file("[Resolve]\nDomains=\n"));
        w.os.get().resolved_starts();
        w.os.get().meanwhile = Some(|c| drop(c.files.remove(ZZZ)));
        assert!(w.dns.set(&setting(Some(lo()))).is_err());
        assert_eq!(w.servers(), marker());
        w.os.get().meanwhile = None;
        w.os.get().now += TELL_AGAIN_MS;
        w.point();
        assert_eq!(w.servers(), Some(lo()), "{bus}");
        assert!(w.filters());
    }
}

/// One that has just started is waited for, once, and not restarted for it.
#[test]
fn one_that_just_started_is_waited_for() {
    let w = World::resolved();
    w.point();
    w.unheard(true);
    w.os.get().comes = true;
    assert_eq!((w.servers(), w.os.get().waits), (Some(lo()), 0), "known");
    w.os.get().resolved_starts();
    assert_eq!((w.servers(), w.os.get().waits), (Some(lo()), 1));
    assert_eq!(w.reads(), 1);
    // What it said is written down.
    w.unheard(true);
    let w = w.another_process();
    assert_eq!((w.servers(), w.os.get().waits), (Some(lo()), 1));
    // It doesn't come.
    w.os.get().comes = false;
    w.os.get().resolved_starts();
    for _ in 0..3 {
        assert_eq!((w.servers(), w.os.get().waits), (marker(), 2), "once");
    }
    w.point();
    assert_eq!((w.servers(), w.reads()), (Some(lo()), 2));
    // Where nothing is Faro's there is nothing to wait for.
    w.restore();
    w.unheard(true);
    assert_eq!((w.servers(), w.os.get().waits), (None, 2));
}

/// Somebody restarts it in the middle of a look, at each point of it and for
/// however long there is no run: no look of a computer where all is well says
/// otherwise, and none says that all is well of a run that isn't known.
#[test]
fn it_is_restarted_during_a_look() {
    for after in 0..8 {
        for gone in 0..8 {
            for comes in [true, false] {
                let cell = format!("{after} {gone} {comes}");
                let w = World::resolved();
                w.point();
                w.unheard(true);
                w.os.get().comes = comes;
                w.os.get().no_bus = !comes;
                w.os.get().restarts = Some(Computer::resolved_starts);
                w.os.get().between_runs = (after, gone);
                let says = w.servers();
                // The look was over before, or it is another run by now.
                let met = w.os.get().restarts.is_none();
                let well = comes || !met;
                assert_eq!(says, if well { Some(lo()) } else { marker() }, "{cell}");
                // (Three questions are asked of a run that is known.)
                assert_eq!(met, after < 3, "{cell}");
                // The next look begins with nothing of that.
                w.os.get().between_runs = (0, 0);
                w.os.get().restarts = None;
                assert_eq!(w.servers(), says, "{cell}");
                assert_eq!(w.reads(), 1, "{cell}");

                // It reads another file then, which goes again.
                let w = World::resolved();
                w.point();
                w.unheard(true);
                w.os.get().no_bus = !comes;
                w.os.get().comes = comes;
                w.os.get().restarts = Some(|c| {
                    c.files.insert(ZZZ.into(), file("[Resolve]\nDomains=\n"));
                    c.resolved_starts();
                    c.files.remove(ZZZ);
                });
                w.os.get().between_runs = (after, gone);
                let says = w.servers();
                let met = w.os.get().restarts.is_none();
                assert_eq!(says, if met { marker() } else { Some(lo()) }, "{cell}");
                assert_eq!(w.filters(), !met, "{cell}");
            }
        }
    }
}

/// Looked at between two runs, and none came for as long as was waited: that
/// isn't held against the next one.
#[test]
fn none_came_and_the_next_one_is_waited_for_all_the_same() {
    let w = World::resolved();
    w.point();
    w.unheard(true);
    w.os.get().between_runs = (0, u32::MAX);
    assert_eq!((w.servers(), w.os.get().waits), (marker(), 1));
    w.os.get().comes = true;
    w.os.get().resolved_starts();
    w.os.get().between_runs = (0, 100);
    assert_eq!((w.servers(), w.os.get().waits), (Some(lo()), 2));
}

/// A systemd-resolved before 258 doesn't read the delegates' files, which it
/// says itself. That holds for its next runs, until the program is another.
#[test]
fn delegates_count_for_one_that_knows_them() {
    const PROGRAM: &str = "/usr/lib/systemd/systemd-resolved";
    let w = World::resolved();
    w.os.get().no_delegates = true;
    w.os.get().reads_its_files();
    w.put(PROGRAM, file("249"));
    w.point();
    w.unheard(true);
    w.os.get().no_bus = true;
    w.put(DELEGATE, file("[Delegate]\nDNS=8.8.8.8\nDomains=~.\n"));
    assert_eq!(w.servers(), Some(lo()));
    assert_eq!(w.automatic(), ips("192.168.1.1"));
    w.os.get().resolved_starts();
    let w = w.another_process();
    w.point();
    assert_eq!((w.servers(), w.reads()), (Some(lo()), 2));
    assert!(w.filters());
    // An update: it may know them, and does.
    w.put(PROGRAM, file("258"));
    w.os.get().no_delegates = false;
    assert_eq!(w.servers(), marker());
    w.point();
    assert_eq!(w.servers(), marker());
    assert!(!w.filters());
    w.os.get().files.remove(DELEGATE);
    w.point();
    assert_eq!(w.servers(), Some(lo()));
    assert!(w.filters());
}

/// On the bus, but it doesn't answer: judged by its files, not an error at
/// every look, of which nobody would hear.
#[test]
fn it_is_on_the_bus_and_does_not_answer() {
    let w = World::resolved();
    w.point();
    w.os.get().silent = true;
    assert_eq!(w.servers(), Some(lo()));
    w.link(|l| l.domains = words("~."));
    assert_eq!(w.servers(), marker());
    w.point();
    assert_eq!((w.reads(), w.servers()), (2, Some(lo())));
    w.restore();
}

#[test]
fn the_networks_are_known_while_it_is_not_on_the_bus() {
    for networkds in [false, true] {
        let w = World::resolved();
        w.os.get().networkds = networkds;
        w.point();
        w.os.get().resolved.links.push(Link {
            vpn: true,
            ..network(5, "10.8.0.1", "~.")
        });
        w.unheard(true);
        assert!(w.snapshot().other_vpn);
        assert_eq!(w.automatic(), ips("10.8.0.1 192.168.1.1"));
        // It ends; then another network; then none, for which the last one
        // is better than nothing.
        w.os.get().resolved.links.pop();
        assert!(!w.snapshot().other_vpn);
        assert_eq!(w.automatic(), ips("192.168.1.1"));
        w.link(|l| *l = network(2, "10.0.0.1", "cafe.example"));
        assert_eq!(w.servers(), Some(lo()));
        assert_eq!(w.automatic(), ips("10.0.0.1"));
        w.os.get().resolved.links.clear();
        assert_eq!(w.automatic(), ips("10.0.0.1"));
        assert_eq!(w.reads(), 1);
    }
}

/// A link that Faro changed gets its `~.` back also if the end finds
/// systemd-resolved off the bus.
#[test]
fn a_link_is_changed_back_once_it_is_on_the_bus_again() {
    let w = World::resolved();
    w.link(|l| l.domains = words("home.example ~."));
    w.point();
    assert_eq!(w.links_domains(), words("home.example"));
    w.unheard(true);
    w.restore();
    assert_eq!(w.links_domains(), words("home.example ~."));
    w.gone();
    // It can't be told to do without Faro: a script that removes the package
    // goes on all the same.
    w.point();
    w.os.get().told = Some(Ok(Told::NoWay));
    w.restore();
    w.gone();
}

#[test]
fn a_server_written_into_its_file_is_a_change() {
    let w = World::resolved();
    let its = w.at(STUB).unwrap();
    for (n, text) in [HAND, "nameserver 127.0.0.53\nnameserver 8.8.8.8\n"]
        .iter()
        .enumerate()
    {
        w.point();
        w.put(STUB, file(text));
        assert_eq!(w.servers(), marker(), "{n}");
        w.point();
        assert!(conf::is_faros(&w.text()));
        assert_eq!(w.servers(), Some(lo()));
        assert_eq!(w.automatic(), ips("192.168.1.1"));
        // resolved writes it again when it is restarted.
        w.put(STUB, its.clone());
        assert_eq!(w.servers(), Some(lo()));
        w.restore();
        assert!(matches!(w.at(RESOLV_CONF).unwrap().what, What::Link(_)));
    }
}

#[test]
fn what_fails_at_first_is_undone_and_later_is_not() {
    let w = World::resolved();
    let before = w.os.get().resolved.clone();
    w.os.get().told = Some(Err(io::ErrorKind::TimedOut));
    assert!(w.dns.set(&setting(Some(lo()))).is_err());
    w.os.get().told = None;
    assert!(w.at(RESOLVED_DROPIN).is_none());
    assert_eq!(w.servers(), None, "or the keeper would never restore it");
    assert!(w.os.get().resolved == before);
    for part in [NOTE, RESOLVED_DROPIN, FOLDER] {
        w.os.get()
            .failing
            .insert(part.into(), io::ErrorKind::StorageFull);
        assert!(w.dns.set(&setting(Some(lo()))).is_err(), "{part}");
        w.os.get().failing.clear();
        w.gone();
        assert_eq!(w.reads(), 0, "{part}: not disturbed for nothing");
    }
    // Later: what is there stays.
    w.point();
    w.os.get().files.remove(RESOLVED_DROPIN);
    w.os.get().resolved_starts();
    w.os.get().told = Some(Err(io::ErrorKind::TimedOut));
    assert!(w.dns.set(&setting(Some(lo()))).is_err());
    assert!(w.at(RESOLVED_DROPIN).is_some());
    // The end fails too: what is needed for the next try is kept.
    assert!(w.dns.set(&setting(None)).is_err());
    assert!(w.at(NOTE).is_some());
    w.os.get().told = None;
    w.restore();
    w.gone();
    assert!(w.os.get().resolved == before);
}

#[test]
fn it_stops_starts_and_the_computer_shuts_down() {
    let w = World::resolved();
    w.point();
    assert_eq!(w.automatic(), ips("192.168.1.1"));
    w.stops();
    let look = w.dns.look().unwrap();
    assert_eq!(look.in_place, InPlace::Whole, "nobody is asked at all");
    assert_eq!(look.automatic, ips("192.168.1.1"), "as it was last");
    w.point();
    assert!(matches!(w.at(RESOLV_CONF).unwrap().what, What::Link(_)));
    w.os.get().services.resolved = true;
    w.os.get().resolved_starts();
    assert_eq!(w.servers(), Some(lo()));

    // At the end of the computer it can't be restarted.
    w.os.get().told = Some(Ok(Told::ShuttingDown));
    w.restore();
    w.gone();
    w.os.get().told = None;
    // Without it.
    w.os.get().resolved_starts();
    w.point();
    w.os.get().services.resolved = false;
    w.restore();
    w.gone();
    // And where nobody can be asked: a script that removes the package.
    w.os.get().services.resolved = true;
    w.point();
    w.os.get().services_fail = true;
    w.dns.set(&setting(None)).unwrap();
    w.gone();
}

#[test]
fn a_resolv_conf_with_the_networks_servers_is_replaced_as_well() {
    let w = World::resolved();
    let original = link("/run/systemd/resolve/resolv.conf");
    w.put(RESOLV_CONF, original.clone());
    assert_eq!(w.automatic(), ips("192.168.1.1"));
    w.point();
    assert_eq!(conf::parse(&w.text()).servers, lo());
    assert!(w.at(RESOLVED_DROPIN).is_some());
    assert_eq!(w.servers(), Some(lo()));
    // resolved now writes Faro's address there. Never an upstream.
    w.put(
        UPLINKS,
        file("nameserver 127.0.0.1\nnameserver ::1\nnameserver 192.168.1.1\n"),
    );
    assert_eq!(w.automatic(), ips("192.168.1.1"));
    // One of the two is taken away.
    let dropin = w.at(RESOLVED_DROPIN).unwrap();
    w.os.get().files.remove(RESOLVED_DROPIN);
    assert_eq!(w.servers(), marker());
    w.point();
    assert_eq!(w.at(RESOLVED_DROPIN), Some(dropin));
    assert_eq!(w.servers(), Some(lo()));
    // The second part fails at first: both undone.
    w.restore();
    assert_eq!(w.at(RESOLV_CONF), Some(original.clone()));
    w.gone();
    w.os.get()
        .failing
        .insert(RESOLV_CONF.into(), io::ErrorKind::ReadOnlyFilesystem);
    assert!(w.dns.set(&setting(Some(lo()))).is_err());
    w.os.get().failing.clear();
    w.gone();
    assert_eq!(w.at(RESOLV_CONF), Some(original));
}

#[test]
fn a_file_of_the_members_beside_resolved() {
    // glibc asks resolved first, others the file.
    let w = World::resolved();
    w.write(HAND);
    w.put(
        NSSWITCH_CONF,
        file("hosts: files resolve [!UNAVAIL=return] dns\n"),
    );
    // resolved has it from the file, too.
    w.os.get().resolved.servers = vec![ips("8.8.8.8")[0].into()];
    assert_eq!(w.automatic(), ips("192.168.1.1 8.8.8.8"));
    w.point();
    assert_eq!(w.servers(), Some(lo()));
    assert_eq!(w.automatic(), ips("192.168.1.1 8.8.8.8"));
    assert!(!w.dropin().contains("8.8.8.8"), "it is read from the file");
    assert!(conf::is_faros(&w.text()));
    w.restore();
    assert_eq!(w.text(), HAND);
}

#[test]
fn it_takes_over_while_the_file_is_pointed() {
    let w = World::resolved();
    w.write(DHCP);
    w.os.get().services.resolved = false;
    w.point();
    assert!(w.at(RESOLVED_DROPIN).is_none());
    // It is installed: resolv.conf becomes a link to it.
    let new = link("../run/systemd/resolve/stub-resolv.conf");
    w.put(RESOLV_CONF, new.clone());
    w.os.get().services.resolved = true;
    assert_eq!(w.servers(), marker());
    w.point();
    assert_eq!(w.servers(), Some(lo()));
    assert_eq!(w.at(RESOLV_CONF), Some(new.clone()), "not replaced");
    assert_eq!(w.automatic(), ips("192.168.1.1"));
    w.restore();
    w.gone();
    assert_eq!(w.at(RESOLV_CONF), Some(new));
    // The other way round: a file in the place of the link.
    let w = World::resolved();
    w.point();
    w.write(HAND);
    assert_eq!(w.servers(), marker());
    w.point();
    assert!(conf::is_faros(&w.text()));
    assert_eq!(w.servers(), Some(lo()));
    w.restore();
    w.gone();
    assert_eq!(w.text(), HAND);
}

#[test]
fn offline_there_is_nobody_to_ask() {
    let w = World::resolved();
    w.os.get().resolved.links.clear();
    w.os.get().offline = true;
    assert_eq!(w.automatic(), ips(""), "so the keeper waits");
    w.os.get().offline = false;
    assert_eq!(w.automatic(), ips("9.9.9.9"));
}
