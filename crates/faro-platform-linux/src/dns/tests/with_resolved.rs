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
        w.put(UPLINKS, file("nameserver 192.168.1.1\n"));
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
    w.os.get().resolved.links.push(Link {
        delegate: true,
        default_route: false,
        ..network(0, "8.8.8.8", "~.")
    });
    w.point();
    assert_eq!(w.servers(), marker());
    assert_eq!(w.os.get().resolved.links[1].domains, words("~."));
    w.os.get().resolved.links.pop();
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
    assert!(look.to_string().contains("isn't on the bus to be asked"));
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

    // A first pointing waits: what it asks would be lost.
    w.unheard(true);
    assert!(w.dns.snapshot().is_err());
    assert!(w.dns.set(&setting(Some(lo()))).is_err());
    w.gone();
    // The same if it is installed while the file is pointed.
    let new = w.at(RESOLV_CONF).unwrap();
    w.write(DHCP);
    w.os.get().services.resolved = false;
    w.point();
    w.put(RESOLV_CONF, new.clone());
    w.os.get().services.resolved = true;
    assert_eq!(w.servers(), marker());
    assert!(w.dns.set(&setting(Some(lo()))).is_err());
    assert_eq!(w.servers(), marker());
    assert!(w.at(RESOLVED_DROPIN).is_none());
    w.unheard(false);
    w.point();
    assert_eq!(w.servers(), Some(lo()));
    assert_eq!(w.at(RESOLV_CONF), Some(new));
}

#[test]
fn what_it_did_last_holds_while_it_is_not_on_the_bus() {
    let w = World::resolved();
    w.point();
    // Not "on again" because nobody can be asked: restarted, it can.
    w.link(|l| l.domains = words("~."));
    assert_eq!(w.servers(), marker());
    w.unheard(true);
    assert_eq!(w.servers(), marker());
    w.point();
    assert_eq!((w.reads(), w.links_domains()), (2, words("")));
    // That was before it was put right.
    w.unheard(true);
    assert_eq!(w.servers(), Some(lo()));
    w.unheard(false);
    w.os.get().resolved.links.push(Link {
        vpn: true,
        ..network(5, "10.8.0.1", "~.")
    });
    assert!(w.snapshot().other_vpn);
    w.unheard(true);
    assert!(w.snapshot().other_vpn);
    assert_eq!(w.automatic(), ips("10.8.0.1 192.168.1.1"));
    // It writes its file all the same when the network is another.
    let its = |s: &str| {
        file(&format!(
            "# This is /run/systemd/resolve/resolv.conf managed by man:systemd-resolved(8).\n\
             nameserver 127.0.0.1\nnameserver ::1\n{s}"
        ))
    };
    w.put(UPLINKS, its("nameserver 10.0.0.1\n"));
    assert_eq!(w.automatic(), ips("10.0.0.1"));
    // (As it is for a moment at a start.)
    w.put(UPLINKS, its(""));
    assert_eq!(w.automatic(), ips("10.8.0.1 192.168.1.1"));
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
