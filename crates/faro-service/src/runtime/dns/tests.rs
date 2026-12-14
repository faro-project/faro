//! The keeper's rules against a fake system DNS and firewall, and the
//! layer-1 log. Nothing here touches the computer's DNS.

use super::keeper::{hosts_override, upstreams, Inputs, Keeper, KeeperParts, SavedDns};
use super::*;
use crate::state::DNS_STATE_FILE;
use faro_detect::{Category, DomainCategorizerBuilder};
use faro_dnsfilter::{Filter, FilterConfig, FilterOptions};
use faro_platform::dns::fake::{FakeFirewall, FakeSystemDns};
use faro_platform::dns::{DnsError, DnsSetting, DnsSnapshot, FirewallState};
use faro_proto::body::{FilterOffCause, TamperSignal};
use std::net::IpAddr;

const MIN: u64 = 60_000;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ours() -> Vec<SocketAddr> {
    vec!["127.0.0.1:53".parse().unwrap(), "[::1]:53".parse().unwrap()]
}

fn lo() -> Vec<IpAddr> {
    vec![ip("127.0.0.1"), ip("::1")]
}

struct World {
    _tmp: tempfile::TempDir,
    dir: StateDir,
    dns: FakeSystemDns,
    fw: FakeFirewall,
    filter: Filter,
}

impl World {
    /// Wi-Fi (DHCP, active, primary) and Ethernet (manual servers, down).
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = StateDir::open(tmp.path().join("state")).unwrap();
        let mut eth = FakeSystemDns::target("eth", &[]);
        eth.servers = Some(vec![ip("192.0.2.53")]);
        eth.active = false;
        let dns = FakeSystemDns::new(DnsSnapshot {
            targets: vec![FakeSystemDns::target("wifi", &["192.168.8.1"]), eth],
            effective: Some(vec![ip("192.168.8.1")]),
            ..Default::default()
        });
        let mut b = DomainCategorizerBuilder::new();
        b.add_domain("porn.test", Category::Adult).unwrap();
        let filter = Filter::with_options(
            b.build().unwrap(),
            &FilterConfig {
                categories: [Category::Adult].into(),
                block: vec!["blocked.example".into()],
                ..Default::default()
            },
            FilterOptions::EXACT,
        )
        .unwrap();
        World {
            _tmp: tmp,
            dir,
            dns,
            fw: FakeFirewall::default(),
            filter,
        }
    }

    fn keeper(&self) -> Keeper {
        Keeper::load(KeeperParts {
            dns: Arc::new(self.dns.clone()),
            firewall: Some(Arc::new(self.fw.clone())),
            dir: self.dir.clone(),
        })
    }

    fn saved(&self) -> Option<SavedDns> {
        self.dir.read_json(DNS_STATE_FILE).unwrap()
    }

    fn servers(&self, id: &str) -> Option<Vec<IpAddr>> {
        let s = self.dns.state();
        s.snapshot
            .targets
            .iter()
            .find(|t| t.id == id)
            .unwrap()
            .servers
            .clone()
    }

    fn set_servers(&self, id: &str, servers: Option<Vec<IpAddr>>) {
        self.dns.change(|s| {
            s.snapshot
                .targets
                .iter_mut()
                .find(|t| t.id == id)
                .unwrap()
                .servers = servers;
        });
    }
}

fn check(k: &mut Keeper, w: &World, list: bool, now_ms: u64) -> keeper::Outputs {
    let bound = ours();
    k.check(&Inputs {
        list,
        bound: Some(&bound),
        filter: Some(&w.filter),
        now_ms,
    })
}

fn filter_off(cause: FilterOffCause) -> TamperSignal {
    TamperSignal::FilterOff { cause }
}

#[test]
fn before_a_list_nothing_is_changed() {
    let w = World::new();
    let mut k = w.keeper();
    let out = check(&mut k, &w, false, 0);
    assert!(out.signals.is_empty());
    assert_eq!(
        out.upstreams,
        Some(vec!["192.168.8.1:53".parse().unwrap()]),
        "the system's own servers are forwarded to"
    );
    assert!(w.dns.state().sets.is_empty());
    assert_eq!(w.dns.state().flushes, 0);
    assert_eq!(w.fw.state().installs, 0);
    assert!(w.saved().is_none());
    // Even with a hosts entry for a blocked name.
    w.dns.state().hosts = Some("203.0.113.9 porn.test\n".into());
    assert!(check(&mut k, &w, false, MIN).signals.is_empty());
}

#[test]
fn the_first_list_points_every_target_at_the_resolver_after_saving_them() {
    let w = World::new();
    let mut k = w.keeper();
    let out = check(&mut k, &w, true, 0);
    assert!(out.signals.is_empty());
    let saved = w.saved().expect("originals saved");
    assert_eq!(
        saved.originals,
        vec![
            DnsSetting {
                id: "wifi".into(),
                servers: None
            },
            DnsSetting {
                id: "eth".into(),
                servers: Some(vec![ip("192.0.2.53")])
            },
        ]
    );
    assert_eq!(saved.resolver, lo());
    assert_eq!(saved.firewall, Some(FirewallState("token-1".into())));
    assert_eq!(w.servers("wifi"), Some(lo()));
    assert_eq!(w.servers("eth"), Some(lo()), "inactive targets too");
    assert_eq!(w.dns.state().flushes, 1);
    let rules = w.fw.state().rules.clone().unwrap();
    assert_eq!(rules.0, faro_dnsfilter::RESOLVER_ADDRS);
    assert_eq!(rules.1, faro_platform::dns::DOH_PORTS);
    // Upstreams stay the system's own (only the active target's).
    assert_eq!(out.upstreams, Some(vec!["192.168.8.1:53".parse().unwrap()]));
    // And in place at the next check.
    let out = check(&mut k, &w, true, MIN);
    assert!(out.signals.is_empty());
    assert_eq!(w.dns.state().sets.len(), 1, "nothing re-applied");
}

#[test]
fn original_manual_servers_are_the_upstreams() {
    let w = World::new();
    w.dns.change(|s| {
        for t in &mut s.snapshot.targets {
            t.active = true;
        }
    });
    let mut k = w.keeper();
    check(&mut k, &w, true, 0);
    let out = check(&mut k, &w, true, MIN);
    assert_eq!(
        out.upstreams,
        Some(vec![
            "192.168.8.1:53".parse().unwrap(),
            "192.0.2.53:53".parse().unwrap()
        ])
    );
    // Never the resolver itself, nor loopback, nor link-local without a scope.
    let snap = DnsSnapshot {
        targets: vec![FakeSystemDns::target(
            "x",
            &["127.0.0.1", "fe80::1", "::1", "2001:db8::1"],
        )],
        ..Default::default()
    };
    assert_eq!(
        upstreams(&snap, &SavedDns::default(), &lo()),
        vec!["[2001:db8::1]:53".parse().unwrap()]
    );
}

#[test]
fn without_upstreams_the_computer_is_not_pointed_at_the_resolver() {
    let w = World::new();
    w.dns.change(|s| {
        s.snapshot
            .targets
            .iter_mut()
            .for_each(|t| t.automatic.clear());
        s.snapshot.targets[1].servers = None;
        s.snapshot.effective = None;
    });
    let mut k = w.keeper();
    let out = check(&mut k, &w, true, 0);
    assert_eq!(out.upstreams, Some(Vec::new()));
    assert!(w.dns.state().sets.is_empty());
    assert!(w.saved().is_none());
}

#[test]
fn a_change_is_reapplied_once_then_reported_once() {
    let w = World::new();
    let mut k = w.keeper();
    check(&mut k, &w, true, 0);
    // Someone sets their own DNS: put back quietly.
    w.set_servers("wifi", Some(vec![ip("8.8.8.8")]));
    let out = check(&mut k, &w, true, MIN);
    assert!(out.signals.is_empty());
    assert_eq!(w.servers("wifi"), Some(lo()));
    // Again within 10 minutes: reported, and still put back.
    w.set_servers("wifi", Some(vec![ip("8.8.8.8")]));
    let out = check(&mut k, &w, true, 5 * MIN);
    assert_eq!(out.signals, vec![filter_off(FilterOffCause::DnsChanged)]);
    assert_eq!(w.servers("wifi"), Some(lo()));
    // And again: one cause, one signal.
    w.set_servers("wifi", None);
    assert!(check(&mut k, &w, true, 6 * MIN).signals.is_empty());
    assert_eq!(w.servers("wifi"), Some(lo()));
    // In place for 10 minutes: seen on, and said so once. A change after
    // that is quiet again.
    let out = check(&mut k, &w, true, 7 * MIN);
    assert!(out.signals.is_empty());
    assert_eq!(out.restored, None, "not in place long enough yet");
    let on = check(&mut k, &w, true, 17 * MIN);
    assert!(on.signals.is_empty());
    assert_eq!(on.restored, Some(FilterOffCause::DnsChanged));
    assert_eq!(check(&mut k, &w, true, 18 * MIN).restored, None);
    w.set_servers("wifi", Some(vec![ip("8.8.8.8")]));
    assert!(check(&mut k, &w, true, 18 * MIN).signals.is_empty());
    // The original is still the one from before Faro.
    assert_eq!(w.saved().unwrap().originals[0].servers, None);
}

#[test]
fn changes_far_apart_are_reapplied_quietly() {
    let w = World::new();
    let mut k = w.keeper();
    check(&mut k, &w, true, 0);
    for i in 1..5u64 {
        w.set_servers("wifi", Some(vec![ip("8.8.8.8")]));
        assert!(
            check(&mut k, &w, true, i * 11 * MIN).signals.is_empty(),
            "change {i}"
        );
    }
}

#[test]
fn a_new_network_service_is_pointed_at_the_resolver_quietly() {
    let w = World::new();
    let mut k = w.keeper();
    check(&mut k, &w, true, 0);
    w.dns.change(|s| {
        s.snapshot
            .targets
            .push(FakeSystemDns::target("usb", &["10.0.0.1"]))
    });
    let out = check(&mut k, &w, true, MIN);
    assert!(out.signals.is_empty());
    assert_eq!(w.servers("usb"), Some(lo()));
    let saved = w.saved().unwrap();
    assert_eq!(saved.originals.len(), 3);
    assert_eq!(
        saved.originals[2],
        DnsSetting {
            id: "usb".into(),
            servers: None
        }
    );
    // A change to it now counts like any other.
    w.set_servers("usb", None);
    assert!(check(&mut k, &w, true, 2 * MIN).signals.is_empty());
    w.set_servers("usb", None);
    assert_eq!(
        check(&mut k, &w, true, 3 * MIN).signals,
        vec![filter_off(FilterOffCause::DnsChanged)]
    );
}

#[test]
fn encrypted_dns_and_other_vpns_are_confirmed_then_reported_once() {
    let w = World::new();
    let mut k = w.keeper();
    check(&mut k, &w, true, 0);
    w.dns.change(|s| s.snapshot.encrypted_dns = true);
    assert!(check(&mut k, &w, true, MIN).signals.is_empty(), "seen once");
    assert_eq!(
        check(&mut k, &w, true, MIN + 6_000).signals,
        vec![filter_off(FilterOffCause::EncryptedDns)]
    );
    assert!(check(&mut k, &w, true, 2 * MIN).signals.is_empty());
    // While it is reported off, a VPN or a change says nothing more.
    w.dns.change(|s| s.snapshot.other_vpn = true);
    let out = check(&mut k, &w, true, 3 * MIN);
    assert!(out.signals.is_empty());
    assert_eq!(out.restored, None, "still off");
    // Seen on again, and said so.
    w.dns.change(|s| {
        s.snapshot.encrypted_dns = false;
        s.snapshot.other_vpn = false;
    });
    let on = check(&mut k, &w, true, 4 * MIN);
    assert!(on.signals.is_empty());
    assert_eq!(on.restored, Some(FilterOffCause::EncryptedDns));
    // Another VPN, now, is reported.
    w.dns.change(|s| s.snapshot.other_vpn = true);
    assert!(check(&mut k, &w, true, 5 * MIN).signals.is_empty());
    assert_eq!(
        check(&mut k, &w, true, 6 * MIN).signals,
        vec![filter_off(FilterOffCause::OtherVpn)]
    );
    // A blip shorter than the confirmation is not.
    w.dns.change(|s| s.snapshot.other_vpn = false);
    check(&mut k, &w, true, 7 * MIN);
    w.dns.change(|s| s.snapshot.encrypted_dns = true);
    check(&mut k, &w, true, 8 * MIN);
    w.dns.change(|s| s.snapshot.encrypted_dns = false);
    assert!(check(&mut k, &w, true, 8 * MIN + 1_000).signals.is_empty());
}

#[test]
fn effective_servers_elsewhere_is_another_vpn() {
    let w = World::new();
    let mut k = w.keeper();
    check(&mut k, &w, true, 0);
    w.dns
        .change(|s| s.snapshot.effective = Some(vec![ip("10.8.0.1")]));
    check(&mut k, &w, true, MIN);
    assert_eq!(
        check(&mut k, &w, true, 2 * MIN).signals,
        vec![filter_off(FilterOffCause::OtherVpn)]
    );
}

#[test]
fn a_resolver_that_cant_listen_puts_the_computer_back_and_is_reported() {
    let w = World::new();
    let mut k = w.keeper();
    check(&mut k, &w, true, 0);
    let token = w.saved().unwrap().firewall;
    let out = k.check(&Inputs {
        list: true,
        bound: None,
        filter: Some(&w.filter),
        now_ms: MIN,
    });
    assert_eq!(out.signals, vec![filter_off(FilterOffCause::ResolverDown)]);
    assert_eq!(w.servers("wifi"), None, "back on DHCP");
    assert_eq!(w.servers("eth"), Some(vec![ip("192.0.2.53")]));
    assert!(w.fw.state().rules.is_none());
    assert_eq!(w.fw.state().removed, vec![token]);
    assert!(w.saved().is_none());
    // Down again: one signal.
    let again = k.check(&Inputs {
        list: true,
        bound: None,
        filter: None,
        now_ms: 2 * MIN,
    });
    assert!(again.signals.is_empty());
    // Listening again: pointed back, and seen on.
    assert!(check(&mut k, &w, true, 3 * MIN).signals.is_empty());
    assert_eq!(w.servers("wifi"), Some(lo()));
    assert!(check(&mut k, &w, true, 4 * MIN).signals.is_empty());
    let down = k.check(&Inputs {
        list: true,
        bound: None,
        filter: None,
        now_ms: 5 * MIN,
    });
    assert_eq!(down.signals, vec![filter_off(FilterOffCause::ResolverDown)]);
}

#[test]
fn restore_puts_back_only_what_still_points_at_the_resolver() {
    let w = World::new();
    let mut k = w.keeper();
    check(&mut k, &w, true, 0);
    // Someone set Ethernet themselves since: theirs is kept.
    w.dns
        .change(|s| s.snapshot.targets[1].servers = Some(vec![ip("9.9.9.9")]));
    let flushes = w.dns.state().flushes;
    k.restore().unwrap();
    assert_eq!(w.servers("wifi"), None);
    assert_eq!(w.servers("eth"), Some(vec![ip("9.9.9.9")]));
    assert!(w.fw.state().rules.is_none());
    assert_eq!(
        w.fw.state().removed,
        vec![Some(FirewallState("token-1".into()))]
    );
    assert_eq!(w.dns.state().flushes, flushes + 1);
    assert!(w.saved().is_none());
    assert!(!k.applied());
}

#[test]
fn a_run_that_crashed_is_picked_up_and_its_originals_kept() {
    let w = World::new();
    {
        let mut k = w.keeper();
        check(&mut k, &w, true, 0);
        // A crash: no restore, no drop.
        std::mem::forget(k);
    }
    assert_eq!(w.servers("wifi"), Some(lo()));
    let mut k = w.keeper();
    assert!(k.applied());
    let out = check(&mut k, &w, true, 0);
    assert!(out.signals.is_empty());
    assert_eq!(w.dns.state().sets.len(), 1, "already in place");
    assert_eq!(out.upstreams, Some(vec!["192.168.8.1:53".parse().unwrap()]));
    // Without a list now (the block list state was lost): put back.
    check(&mut k, &w, false, MIN);
    assert_eq!(w.servers("wifi"), None);
    assert_eq!(w.servers("eth"), Some(vec![ip("192.0.2.53")]));
}

#[test]
fn a_lost_file_takes_loopback_servers_as_automatic() {
    let w = World::new();
    w.set_servers("wifi", Some(lo()));
    let mut k = w.keeper();
    check(&mut k, &w, true, 0);
    assert_eq!(
        w.saved().unwrap().originals[0],
        DnsSetting {
            id: "wifi".into(),
            servers: None
        }
    );
}

#[test]
fn dropping_the_keeper_restores() {
    let w = World::new();
    let mut k = w.keeper();
    check(&mut k, &w, true, 0);
    drop(k);
    assert_eq!(w.servers("wifi"), None);
    assert!(w.saved().is_none());
}

#[test]
fn a_failing_system_changes_nothing_and_reports_nothing() {
    let w = World::new();
    w.dns.state().fail_set = Some(DnsError::NotPermitted("not root".into()));
    let mut k = w.keeper();
    let out = check(&mut k, &w, true, 0);
    assert!(out.signals.is_empty());
    assert!(!k.applied());
    assert!(
        w.fw.state().rules.is_none(),
        "no firewall without the DNS change"
    );
    w.dns.state().fail_set = None;
    w.dns.state().fail_snapshot = Some(DnsError::Os("gone".into()));
    let out = check(&mut k, &w, true, MIN);
    assert_eq!(out, keeper::Outputs::default());
}

#[test]
fn the_cache_is_flushed_on_filter_changes_only_while_pointed_here() {
    let w = World::new();
    let mut k = w.keeper();
    k.filter_changed();
    assert_eq!(w.dns.state().flushes, 0);
    check(&mut k, &w, true, 0);
    let after_apply = w.dns.state().flushes;
    k.filter_changed();
    assert_eq!(w.dns.state().flushes, after_apply + 1);
}

#[test]
fn firewall_drops_are_counted_and_lost_rules_put_back() {
    let w = World::new();
    let mut k = w.keeper();
    check(&mut k, &w, true, 0);
    assert!(check(&mut k, &w, true, MIN).signals.is_empty());
    w.fw.state().dropped = 3;
    assert_eq!(
        check(&mut k, &w, true, 2 * MIN).signals,
        vec![TamperSignal::DohDropped]
    );
    assert!(
        check(&mut k, &w, true, 3 * MIN).signals.is_empty(),
        "no new drops"
    );
    w.fw.state().rules = None;
    assert!(check(&mut k, &w, true, 4 * MIN).signals.is_empty());
    assert_eq!(w.fw.state().installs, 2);
    assert_eq!(
        w.fw.state().removed,
        vec![Some(FirewallState("token-1".into()))]
    );
    assert_eq!(
        w.saved().unwrap().firewall,
        Some(FirewallState("token-2".into()))
    );
}

#[test]
fn hosts_entries_for_blocked_names_are_reported_once_until_gone() {
    let w = World::new();
    let mut k = w.keeper();
    check(&mut k, &w, true, 0);
    w.dns.state().hosts = Some(
        "127.0.0.1 localhost\n0.0.0.0 porn.test # blocks it\n::1 blocked.example\n203.0.113.5 fine.example\n".into(),
    );
    assert!(
        check(&mut k, &w, true, MIN).signals.is_empty(),
        "loopback and 0.0.0.0 block"
    );
    w.dns.state().hosts = Some("203.0.113.5 www.blocked.example\n".into());
    assert_eq!(
        check(&mut k, &w, true, 2 * MIN).signals,
        vec![TamperSignal::HostsOverride]
    );
    assert!(check(&mut k, &w, true, 3 * MIN).signals.is_empty());
    w.dns.state().hosts = Some(String::new());
    check(&mut k, &w, true, 4 * MIN);
    w.dns.state().hosts = Some("2001:db8::5 cdn.porn.test\n".into());
    assert_eq!(
        check(&mut k, &w, true, 5 * MIN).signals,
        vec![TamperSignal::HostsOverride]
    );
}

#[test]
fn hosts_lines_parse() {
    let w = World::new();
    assert!(!hosts_override("", &w.filter));
    assert!(!hosts_override("# 203.0.113.1 porn.test\n", &w.filter));
    assert!(!hosts_override("not-an-ip porn.test\n", &w.filter));
    assert!(hosts_override(
        "203.0.113.1\tother.example  PORN.TEST.\n",
        &w.filter
    ));
    assert!(hosts_override("fe80::1%en0 porn.test\n", &w.filter));
}

#[test]
fn restore_saved_is_what_the_uninstaller_runs() {
    let w = World::new();
    let mut k = w.keeper();
    check(&mut k, &w, true, 0);
    std::mem::forget(k);
    assert!(restore_saved(&w.dir, &w.dns, Some(&w.fw)).unwrap());
    assert_eq!(w.servers("wifi"), None);
    assert_eq!(w.servers("eth"), Some(vec![ip("192.0.2.53")]));
    assert!(w.saved().is_none());
    // Nothing saved: the firewall rules still go.
    assert!(!restore_saved(&w.dir, &w.dns, Some(&w.fw)).unwrap());
    assert_eq!(w.fw.state().removed.last(), Some(&None));
}

#[test]
fn layer_one_runs_only_while_pointed_here_and_not_reported_off() {
    let w = World::new();
    let mut k = w.keeper();
    assert!(!check(&mut k, &w, false, 0).running, "no list");
    assert!(check(&mut k, &w, true, MIN).running, "pointed here");
    assert!(check(&mut k, &w, true, 2 * MIN).running);
    // A quiet re-apply keeps it running; a reported change stops it.
    w.set_servers("wifi", None);
    assert!(check(&mut k, &w, true, 3 * MIN).running);
    w.set_servers("wifi", None);
    let out = check(&mut k, &w, true, 4 * MIN);
    assert_eq!(out.signals, vec![filter_off(FilterOffCause::DnsChanged)]);
    assert!(!out.running, "reported off: no bypass alert on top");
    // The status says why (the menu's words come from it).
    assert_eq!(out.off_cause, Some(FilterOffCause::DnsChanged));
    assert!(!check(&mut k, &w, true, 5 * MIN).running);
    let on = check(&mut k, &w, true, 15 * MIN);
    assert!(on.running, "seen on again");
    assert_eq!(on.off_cause, None);
    let down = k.check(&Inputs {
        list: true,
        bound: None,
        filter: None,
        now_ms: 16 * MIN,
    });
    assert!(!down.running);
    assert_eq!(down.off_cause, Some(FilterOffCause::ResolverDown));
}

#[test]
fn bursts_and_buckets_become_the_iphones_event_bodies() {
    use faro_dnsfilter::{BlockedSummary, HostCount};
    use faro_proto::body::EventBody;
    let mut hosts: Vec<HostCount> = (0..205)
        .map(|i| HostCount {
            host: format!("h{i}.porn.test"),
            category: "adult".into(),
            count: 1,
        })
        .collect();
    hosts.push(HostCount {
        host: "_x.porn.test".into(),
        category: "adult".into(),
        count: 2,
    });
    let bodies = dns_event_bodies(
        Vec::new(),
        vec![BlockedSummary {
            bucket_start: 1_800_000_000_000,
            bucket_secs: 600,
            by_category: [("adult".to_owned(), 207u32)].into_iter().collect(),
            hosts,
            other_hosts: 1,
        }],
    );
    let EventBody::BlockedSummary {
        hosts,
        other_hosts,
        bucket_secs,
        ..
    } = &bodies[0]
    else {
        panic!("not a summary");
    };
    assert_eq!(hosts.len(), 200);
    assert_eq!(*other_hosts, 1 + 5 + 2);
    assert_eq!(*bucket_secs, 600);
    assert_eq!(bodies[0].kind(), faro_proto::EventKind::Capture);
}
