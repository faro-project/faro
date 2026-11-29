//! [`WinSystemDns`] against a fake Windows.

use super::*;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const WIFI: &str = "{11111111-1111-1111-1111-111111111111}";
const ETH: &str = "{22222222-2222-2222-2222-222222222222}";
const VPN: &str = "{33333333-3333-3333-3333-333333333333}";
const LO: &str = "{44444444-4444-4444-4444-444444444444}";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn lo() -> Vec<IpAddr> {
    vec![ip("127.0.0.1"), ip("::1")]
}

#[derive(Default)]
struct State {
    rules: BTreeMap<String, NrptRule>,
    adapters: Vec<Adapter>,
    statics: BTreeMap<(String, Family), String>,
    doh_required: bool,
    hosts: Option<String>,
    log: Vec<String>,
}

/// A computer: NRPT rules, adapters with static servers per family (or
/// DHCP's), and a log of what changed.
#[derive(Clone, Default)]
struct Fake(Arc<Mutex<State>>);

impl Fake {
    fn home() -> Self {
        let f = Fake::default();
        {
            let mut s = f.0.lock().unwrap();
            s.adapters = vec![
                Adapter {
                    guid: ETH.into(),
                    name: "Ethernet".into(),
                    connected: true,
                    ipv4: true,
                    metric: 25,
                    dhcp_servers: vec![ip("10.0.0.1")],
                    ..Default::default()
                },
                Adapter {
                    guid: WIFI.into(),
                    name: "Wi-Fi".into(),
                    connected: true,
                    ipv4: true,
                    ipv6: true,
                    metric: 5,
                    dhcp_servers: vec![ip("192.168.1.1"), ip("fd00::1")],
                    ..Default::default()
                },
                Adapter {
                    guid: LO.into(),
                    name: "Loopback".into(),
                    connected: true,
                    loopback: true,
                    ipv4: true,
                    ipv6: true,
                    servers: vec![ip("9.9.9.9")],
                    ..Default::default()
                },
            ];
            s.statics.insert((ETH.into(), Family::V4), "9.9.9.9".into());
        }
        f.refresh();
        f
    }

    fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.0.lock().unwrap())
    }

    /// Each adapter's servers in use, from its statics or DHCP's.
    fn refresh(&self) {
        self.with(|s| {
            let statics = s.statics.clone();
            for a in s.adapters.iter_mut().filter(|a| !a.loopback) {
                a.servers.clear();
                for (on, f) in [(a.ipv4, Family::V4), (a.ipv6, Family::V6)] {
                    if !on {
                        continue;
                    }
                    let st = nrpt::parse_servers(
                        statics.get(&(a.guid.clone(), f)).map_or("", String::as_str),
                    );
                    if st.is_empty() {
                        a.servers
                            .extend(a.dhcp_servers.iter().filter(|i| Family::of(i) == f));
                    } else {
                        a.servers.extend(st);
                    }
                }
            }
        })
    }

    fn log(&self) -> Vec<String> {
        self.with(|s| std::mem::take(&mut s.log))
    }

    fn statics(&self, guid: &str, f: Family) -> String {
        self.with(|s| {
            s.statics
                .get(&(guid.into(), f))
                .cloned()
                .unwrap_or_default()
        })
    }
}

struct NoWatch;
impl DnsWatch for NoWatch {}

impl DnsOs for Fake {
    fn nrpt_rules(&self) -> io::Result<Vec<NrptRule>> {
        Ok(self.with(|s| s.rules.values().cloned().collect()))
    }
    fn write_nrpt_rule(&self, rule: &NrptRule) -> io::Result<()> {
        self.with(|s| {
            s.log.push(format!("write {} {}", rule.key, rule.servers));
            s.rules.insert(rule.key.clone(), rule.clone());
        });
        Ok(())
    }
    fn delete_nrpt_rule(&self, key: &str) -> io::Result<bool> {
        Ok(self.with(|s| {
            let gone = s.rules.remove(key).is_some();
            if gone {
                s.log.push(format!("delete {key}"));
            }
            gone
        }))
    }
    fn refresh_policy(&self) -> io::Result<()> {
        self.with(|s| s.log.push("refresh".into()));
        Ok(())
    }
    fn adapters(&self) -> io::Result<Vec<Adapter>> {
        Ok(self.with(|s| s.adapters.clone()))
    }
    fn static_servers(&self, guid: &str, family: Family) -> io::Result<String> {
        self.with(|s| {
            if !s.adapters.iter().any(|a| a.guid == guid) {
                return Err(io::Error::from(io::ErrorKind::NotFound));
            }
            Ok(s.statics
                .get(&(guid.into(), family))
                .cloned()
                .unwrap_or_default())
        })
    }
    fn set_static_servers(&self, guid: &str, family: Family, servers: &str) -> io::Result<()> {
        self.with(|s| {
            let tag = if family == Family::V4 { 4 } else { 6 };
            s.log.push(format!("set {guid} {tag} {servers:?}"));
            s.statics.insert((guid.into(), family), servers.into());
        });
        self.refresh();
        Ok(())
    }
    fn doh_required(&self) -> io::Result<bool> {
        Ok(self.with(|s| s.doh_required))
    }
    fn flush_cache(&self) -> io::Result<()> {
        self.with(|s| s.log.push("flush".into()));
        Ok(())
    }
    fn watch(&self, _changed: DnsChanged) -> io::Result<Box<dyn DnsWatch>> {
        Ok(Box::new(NoWatch))
    }
    fn hosts_file(&self) -> io::Result<Option<String>> {
        Ok(self.with(|s| s.hosts.clone()))
    }
}

fn set(id: &str, servers: Option<Vec<IpAddr>>) -> DnsSetting {
    DnsSetting {
        id: id.into(),
        servers,
    }
}

#[test]
fn nrpt_is_one_target() {
    let fake = Fake::home();
    let dns = WinSystemDns::new(fake.clone(), Method::Nrpt);
    let s = dns.snapshot().unwrap();
    assert_eq!(s.targets.len(), 1);
    let t = &s.targets[0];
    assert_eq!(t.id, "nrpt");
    assert_eq!(t.servers, None);
    assert!(t.active);
    // Every connected adapter's servers, the lowest metric first; not loopback's.
    assert_eq!(
        t.automatic,
        [ip("192.168.1.1"), ip("fd00::1"), ip("9.9.9.9")]
    );
    assert_eq!(s.effective, None);
    assert!(!s.encrypted_dns && !s.other_vpn);
}

#[test]
fn nrpt_set_writes_and_deletes_the_rule() {
    let fake = Fake::home();
    let dns = WinSystemDns::new(fake.clone(), Method::Nrpt);
    dns.set(&[set("nrpt", Some(lo()))]).unwrap();
    assert_eq!(fake.log(), ["write FaroWebFilter 127.0.0.1;::1", "refresh"]);
    let s = dns.snapshot().unwrap();
    assert_eq!(s.targets[0].servers, Some(lo()));
    // The adapters are untouched: still the upstreams.
    assert_eq!(fake.statics(ETH, Family::V4), "9.9.9.9");
    assert_eq!(s.targets[0].automatic[0], ip("192.168.1.1"));

    // Setting it again changes nothing (no notification to chase).
    dns.set(&[set("nrpt", Some(lo()))]).unwrap();
    assert!(fake.log().is_empty());

    // Only IPv4 bound: the rule lists what it is given.
    dns.set(&[set("nrpt", Some(vec![ip("127.0.0.1")]))])
        .unwrap();
    assert_eq!(fake.log(), ["write FaroWebFilter 127.0.0.1", "refresh"]);

    dns.set(&[set("nrpt", None)]).unwrap();
    assert_eq!(fake.log(), ["delete FaroWebFilter", "refresh"]);
    assert_eq!(dns.snapshot().unwrap().targets[0].servers, None);
    // Deleting what isn't there is quiet.
    dns.set(&[set("nrpt", None)]).unwrap();
    assert!(fake.log().is_empty());
}

#[test]
fn an_edited_rule_reads_as_changed() {
    let fake = Fake::home();
    let dns = WinSystemDns::new(fake.clone(), Method::Nrpt);
    dns.set(&[set("nrpt", Some(lo()))]).unwrap();

    // Pointed elsewhere: those servers.
    fake.with(|s| s.rules.get_mut(nrpt::FARO_RULE).unwrap().servers = "8.8.8.8".into());
    assert_eq!(
        dns.snapshot().unwrap().targets[0].servers,
        Some(vec![ip("8.8.8.8")])
    );

    // Still loopback, but no longer for every name: the marker, which is
    // loopback (restorable) and not the resolver's (changed).
    fake.with(|s| {
        let r = s.rules.get_mut(nrpt::FARO_RULE).unwrap();
        r.servers = "127.0.0.1;::1".into();
        r.namespaces = vec![".example".into()];
    });
    let servers = dns.snapshot().unwrap().targets[0].servers.clone().unwrap();
    assert_eq!(servers, [EDITED_RULE_MARKER]);
    assert!(EDITED_RULE_MARKER.is_loopback());
    fake.log();
    dns.set(&[set("nrpt", Some(lo()))]).unwrap();
    assert_eq!(fake.log(), ["write FaroWebFilter 127.0.0.1;::1", "refresh"]);
    assert_eq!(dns.snapshot().unwrap().targets[0].servers, Some(lo()));
}

#[test]
fn other_vpn_and_encrypted_dns() {
    let fake = Fake::home();
    let dns = WinSystemDns::new(fake.clone(), Method::Nrpt);
    dns.set(&[set("nrpt", Some(lo()))]).unwrap();
    fake.with(|s| {
        s.rules.insert(
            "{VPN}".into(),
            NrptRule {
                key: "{VPN}".into(),
                namespaces: vec![".".into()],
                servers: "100.100.100.100".into(),
                config_options: nrpt::CONFIG_GENERIC_DNS,
                ..Default::default()
            },
        )
    });
    assert!(dns.snapshot().unwrap().other_vpn);
    // Split DNS for a work domain isn't, but is listed.
    fake.with(|s| s.rules.get_mut("{VPN}").unwrap().namespaces = vec![".corp.example".into()]);
    assert!(!dns.snapshot().unwrap().other_vpn);
    assert_eq!(dns.split_namespaces().unwrap(), [".corp.example"]);

    // A VPN adapter with its own servers: not with NRPT (the rule wins).
    fake.with(|s| {
        s.adapters.push(Adapter {
            guid: VPN.into(),
            connected: true,
            vpn: true,
            ipv4: true,
            servers: vec![ip("10.8.0.1")],
            ..Default::default()
        })
    });
    assert_eq!(
        dns.snapshot().unwrap().other_vpn,
        VPN_ADAPTER_COUNTS_WITH_NRPT
    );

    assert!(!dns.snapshot().unwrap().encrypted_dns);
    fake.with(|s| s.adapters[1].encrypted = true);
    assert_eq!(
        dns.snapshot().unwrap().encrypted_dns,
        ADAPTER_DOH_COUNTS_WITH_NRPT
    );
    fake.with(|s| {
        s.adapters[1].encrypted = false;
        s.adapters[1].connected = false;
        s.doh_required = true;
    });
    assert!(dns.snapshot().unwrap().encrypted_dns);
}

#[test]
fn adapter_dns_is_a_target_per_adapter() {
    let fake = Fake::home();
    let dns = WinSystemDns::new(fake.clone(), Method::AdapterDns);
    let s = dns.snapshot().unwrap();
    let ids: Vec<&str> = s.targets.iter().map(|t| t.id.as_str()).collect();
    // Preferred first; loopback isn't one.
    assert_eq!(ids, [WIFI, ETH]);
    assert_eq!(s.targets[0].servers, None);
    assert_eq!(s.targets[0].automatic, [ip("192.168.1.1"), ip("fd00::1")]);
    assert_eq!(s.targets[1].servers, Some(vec![ip("9.9.9.9")]));
    assert_eq!(s.targets[1].name, "Ethernet");

    dns.set(&[set(WIFI, Some(lo())), set(ETH, Some(lo()))])
        .unwrap();
    assert_eq!(
        fake.log(),
        [
            format!("set {WIFI} 4 \"127.0.0.1\""),
            format!("set {WIFI} 6 \"::1\""),
            format!("set {ETH} 4 \"127.0.0.1\""),
        ]
    );
    let s = dns.snapshot().unwrap();
    assert_eq!(s.targets[0].servers, Some(lo()));
    // An IPv4-only adapter keeps only what it can hold.
    assert_eq!(s.targets[1].servers, Some(vec![ip("127.0.0.1")]));
    // DHCP's servers are still known: the upstreams.
    assert_eq!(s.targets[0].automatic, [ip("192.168.1.1"), ip("fd00::1")]);

    // Again: nothing to change.
    dns.set(&[set(WIFI, Some(lo()))]).unwrap();
    assert!(fake.log().is_empty());

    // Restore: automatic, and the original static servers.
    dns.set(&[
        set(WIFI, None),
        set(&ETH.to_lowercase(), Some(vec![ip("9.9.9.9")])),
    ])
    .unwrap();
    assert_eq!(fake.statics(WIFI, Family::V4), "");
    assert_eq!(fake.statics(WIFI, Family::V6), "");
    assert_eq!(fake.statics(ETH, Family::V4), "9.9.9.9");

    // A gone adapter is skipped.
    dns.set(&[set("{55555555-5555-5555-5555-555555555555}", None)])
        .unwrap();
}

#[test]
fn either_method_restores_the_others_targets() {
    let fake = Fake::home();
    // Saved under NRPT, restored by an adapter-DNS build: the rule is a
    // target, and goes.
    WinSystemDns::new(fake.clone(), Method::Nrpt)
        .set(&[set("nrpt", Some(lo()))])
        .unwrap();
    let adapters = WinSystemDns::new(fake.clone(), Method::AdapterDns);
    let s = adapters.snapshot().unwrap();
    assert!(s
        .targets
        .iter()
        .any(|t| t.id == "nrpt" && t.servers == Some(lo())));
    adapters.set(&[set("nrpt", None)]).unwrap();
    assert!(!adapters
        .snapshot()
        .unwrap()
        .targets
        .iter()
        .any(|t| t.id == "nrpt"));

    // Saved under adapter DNS, restored by an NRPT build.
    adapters.set(&[set(WIFI, Some(lo()))]).unwrap();
    WinSystemDns::new(fake.clone(), Method::Nrpt)
        .set(&[set(WIFI, None)])
        .unwrap();
    assert_eq!(fake.statics(WIFI, Family::V4), "");
}

#[test]
fn flush_hosts_and_errors() {
    let fake = Fake::home();
    fake.with(|s| s.hosts = Some("1.2.3.4 a.example\n".into()));
    let dns = WinSystemDns::new(fake.clone(), Method::Nrpt);
    dns.flush_cache().unwrap();
    assert_eq!(fake.log(), ["flush"]);
    assert_eq!(
        dns.hosts_file().unwrap().as_deref(),
        Some("1.2.3.4 a.example\n")
    );
    let _w = dns.watch(Arc::new(|| {})).unwrap();
    assert!(matches!(
        os_err("x", io::Error::from(io::ErrorKind::PermissionDenied)),
        DnsError::NotPermitted(_)
    ));
    assert!(matches!(
        os_err("x", io::Error::other("y")),
        DnsError::Os(_)
    ));
}

#[test]
fn placeholder_servers() {
    for s in ["fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"] {
        assert!(is_placeholder_server(&ip(s)));
    }
    for s in ["fec0:0:0:ffff::4", "fec0::1", "fd00::1", "168.63.129.16"] {
        assert!(!is_placeholder_server(&ip(s)));
    }
}

#[test]
fn guids_and_dhcpv6() {
    assert_eq!(
        normalize_guid("4d36e972-e325-11ce-bfc1-08002be10318").as_deref(),
        Some("{4D36E972-E325-11CE-BFC1-08002BE10318}")
    );
    assert_eq!(
        normalize_guid("{4d36e972-e325-11ce-bfc1-08002be1031}"),
        None
    );
    assert_eq!(normalize_guid("nrpt"), None);
    let mut b = Vec::new();
    b.extend("fd00::1".parse::<Ipv6Addr>().unwrap().octets());
    b.extend("2001:db8::53".parse::<Ipv6Addr>().unwrap().octets());
    b.push(0);
    assert_eq!(parse_v6_list(&b), [ip("fd00::1"), ip("2001:db8::53")]);
}
