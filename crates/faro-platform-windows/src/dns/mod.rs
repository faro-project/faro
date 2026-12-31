//! Layer 1 on Windows: `faro_platform::dns`'s [`SystemDns`] and
//! [`DohFirewall`] (BLOCKING.md §8, §11).
//!
//! The rules (when to point the computer at the resolver, re-apply, report,
//! restore, and what the originals were) are `faro-service`'s keeper, the
//! same on every OS. This module only reads and writes Windows' settings:
//!
//! | `faro_platform::dns` | Here | Windows API |
//! |---|---|---|
//! | [`DnsTarget`] | [`Method::Nrpt`] (default): one target, [`NRPT_TARGET`]. [`Method::AdapterDns`] (spike K3's fallback): one per adapter, by GUID | NRPT rule [`nrpt::FARO_RULE`]; `Get`/`SetInterfaceDnsSettings` |
//! | [`DnsTarget::automatic`] | NRPT: every connected adapter's servers, by interface metric. Adapters: that adapter's DHCP servers | `GetAdaptersAddresses`; the TCP/IP keys |
//! | [`SystemDns::set`] | `Some(servers)` writes Faro's rule for `.` with them, `None` deletes it; an adapter's static servers per family | registry + `RefreshPolicyEx`; `SetInterfaceDnsSettings` |
//! | [`DnsSnapshot::encrypted_dns`] | DoH required by policy, or on for a connected adapter's servers (Windows 11) | `DoHPolicy`; `GetInterfaceDnsSettings` v3 |
//! | [`DnsSnapshot::other_vpn`] | another NRPT rule sends every name elsewhere | the NRPT key |
//! | [`SystemDns::watch`] | `watch::DnsWatcher` | `RegNotifyChangeKeyValue`, `NotifyIpInterfaceChange` |
//! | [`SystemDns::flush_cache`] | | `DnsFlushResolverCache` |
//! | [`SystemDns::hosts_file`] | [`hosts`] | `DataBasePath`, then the file |
//! | [`DohFirewall`] | `wfp::WfpFirewall` | WFP filters in a dynamic session |
//!
//! [`WinSystemDns`] is plain Rust over [`DnsOs`], tested with a fake on
//! every OS; `win::WinDnsOs` is the real OS. Only `win`, `wfp` and `watch`
//! call Windows.
//!
//! ## NRPT or adapter DNS (spike K3)
//!
//! NRPT adds one rule for the namespace `.` and leaves every adapter alone,
//! so the adapters' servers stay readable and are the upstreams, and
//! restoring is deleting one key. Whether it catches every resolver (the
//! DNS Client, Chrome's and Firefox's own) is spike K3. If not,
//! [`Method::AdapterDns`] sets each adapter's servers instead.
//!
//! [`SystemDns::set`] acts on whatever ids it is given, whichever method
//! is in use, so originals saved under the other method are still put back.
//! With adapter DNS, a Faro rule left from an NRPT run is listed as a
//! target too, so it is restored (deleted) with the rest. The reverse isn't
//! done: an adapter on `127.0.0.1` might be another program's, not a
//! leftover of Faro's.

pub mod hosts;
pub mod nrpt;
#[cfg(windows)]
pub mod watch;
#[cfg(windows)]
pub mod wfp;
#[cfg(windows)]
pub mod win;

use std::io;
use std::net::{IpAddr, Ipv6Addr};

use faro_platform::dns::{
    DnsChanged, DnsError, DnsSetting, DnsSnapshot, DnsTarget, DnsWatch, SystemDns,
};

/// What the firewall drops, the same on Linux.
pub use faro_platform::dns::firewall::{self, FirewallSpec};
pub use nrpt::NrptRule;

/// The NRPT method's one target id.
pub const NRPT_TARGET: &str = "nrpt";

/// Whether a connected VPN adapter with its own servers counts as
/// `other_vpn` while the NRPT rule is in place. The rule's servers should
/// win for every name whatever the adapters say, so it doesn't; spike K3
/// checks VPN clients. With adapter DNS a VPN adapter is a target like any
/// other, and the keeper sees its servers change.
pub const VPN_ADAPTER_COUNTS_WITH_NRPT: bool = false;

/// Whether Windows 11's per-adapter DNS over HTTPS counts as
/// `encrypted_dns` while the NRPT rule is in place. The rule's servers
/// replace the adapters' for every name, so it shouldn't apply; until
/// spike K3 says so it is reported, as BLOCKING.md §8.4 says.
pub const ADAPTER_DOH_COUNTS_WITH_NRPT: bool = true;

/// How the computer is pointed at the resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Method {
    /// One NRPT rule for `.` (BLOCKING.md §8.2). Adapters are untouched.
    #[default]
    Nrpt,
    /// Every adapter's DNS servers (the fallback if spike K3 finds NRPT
    /// misses resolvers).
    AdapterDns,
}

/// An address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(ip: &IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        }
    }
}

/// One network adapter's DNS, as the OS reports it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Adapter {
    /// `{XXXXXXXX-…}`, upper case ([`normalize_guid`]).
    pub guid: String,
    /// The friendly name ("Wi-Fi"), for logs.
    pub name: String,
    /// Up, with an address other than link-local: its servers can be in use.
    pub connected: bool,
    /// The loopback pseudo-interface.
    pub loopback: bool,
    /// An IPv6 transition tunnel (Teredo, 6to4, ISATAP).
    pub transition_tunnel: bool,
    /// Looks like a VPN tunnel (`crate::tamper::is_vpn_adapter`).
    pub vpn: bool,
    pub ipv4: bool,
    pub ipv6: bool,
    /// The interface metric (lower is preferred).
    pub metric: u32,
    /// The servers in use, static or automatic, in order.
    pub servers: Vec<IpAddr>,
    /// The servers DHCP (v4 and v6) handed out, which stay recorded while
    /// static servers are set.
    pub dhcp_servers: Vec<IpAddr>,
    /// DNS over HTTPS is on for one of this adapter's servers.
    pub encrypted: bool,
}

impl Adapter {
    /// Whether this adapter is a target with [`Method::AdapterDns`].
    pub fn managed(&self) -> bool {
        !self.loopback && !self.transition_tunnel
    }
}

/// What the OS does, for [`WinSystemDns`]. `win::WinDnsOs` is the real
/// one; tests use a fake.
pub trait DnsOs: Send + Sync {
    /// Every rule under [`nrpt::POLICY_KEY`]. None (or no key) is empty.
    fn nrpt_rules(&self) -> io::Result<Vec<NrptRule>>;
    /// Create or replace the rule `rule.key`.
    fn write_nrpt_rule(&self, rule: &NrptRule) -> io::Result<()>;
    /// Delete the rule `key`; `Ok(false)` if there was none.
    fn delete_nrpt_rule(&self, key: &str) -> io::Result<bool>;
    /// Make the DNS Client read the NRPT again (a machine policy refresh).
    fn refresh_policy(&self) -> io::Result<()>;
    /// Every adapter.
    fn adapters(&self) -> io::Result<Vec<Adapter>>;
    /// An adapter's static servers for a family, as Windows stores them
    /// (empty: automatic). `NotFound` if the adapter is gone.
    fn static_servers(&self, guid: &str, family: Family) -> io::Result<String>;
    /// Set an adapter's static servers for a family (empty: automatic).
    fn set_static_servers(&self, guid: &str, family: Family, servers: &str) -> io::Result<()>;
    /// Whether policy requires encrypted DNS for every lookup.
    fn doh_required(&self) -> io::Result<bool>;
    /// Empty the DNS Client's cache.
    fn flush_cache(&self) -> io::Result<()>;
    /// Call `changed` on every change, until the result is dropped.
    fn watch(&self, changed: DnsChanged) -> io::Result<Box<dyn DnsWatch>>;
    /// The hosts file's text, `None` if there is none.
    fn hosts_file(&self) -> io::Result<Option<String>>;
}

fn os_err(what: &str, e: io::Error) -> DnsError {
    match e.kind() {
        io::ErrorKind::PermissionDenied => DnsError::NotPermitted(format!("{what}: {e}")),
        io::ErrorKind::Unsupported => DnsError::Unsupported(format!("{what}: {e}")),
        _ => DnsError::Os(format!("{what}: {e}")),
    }
}

/// [`SystemDns`] on Windows, over a [`DnsOs`].
#[derive(Debug)]
pub struct WinSystemDns<O> {
    os: O,
    method: Method,
}

impl<O: DnsOs> WinSystemDns<O> {
    pub fn new(os: O, method: Method) -> Self {
        Self { os, method }
    }

    pub fn method(&self) -> Method {
        self.method
    }

    pub fn os(&self) -> &O {
        &self.os
    }

    /// The namespaces other NRPT rules send to other servers (split DNS,
    /// as a work VPN sets up). Not a way around Faro unless one of them is
    /// blocked, which only the filter can say.
    pub fn split_namespaces(&self) -> Result<Vec<String>, DnsError> {
        Ok(self
            .os
            .nrpt_rules()
            .map_err(|e| os_err("reading the NRPT", e))?
            .into_iter()
            .filter(|r| r.key != nrpt::FARO_RULE && r.redirects_some())
            .flat_map(|r| r.namespaces)
            .collect())
    }

    fn set_rule(&self, servers: Option<&[IpAddr]>) -> Result<(), DnsError> {
        match servers {
            Some(list) => {
                let joined: Vec<String> = list.iter().map(IpAddr::to_string).collect();
                let mut want = NrptRule::faro();
                want.servers = joined.join(";");
                let rules = self
                    .os
                    .nrpt_rules()
                    .map_err(|e| os_err("reading the NRPT", e))?;
                if rules
                    .iter()
                    .any(|r| r.key == want.key && r.same_effect(&want))
                {
                    return Ok(());
                }
                self.os
                    .write_nrpt_rule(&want)
                    .map_err(|e| os_err("writing the NRPT rule", e))?;
                tracing::info!("dns: NRPT rule set");
            }
            None => {
                let gone = self
                    .os
                    .delete_nrpt_rule(nrpt::FARO_RULE)
                    .map_err(|e| os_err("deleting the NRPT rule", e))?;
                if !gone {
                    return Ok(());
                }
                tracing::info!("dns: NRPT rule removed");
            }
        }
        self.os
            .refresh_policy()
            .map_err(|e| os_err("refreshing machine policy", e))
    }

    /// Set one adapter's servers, per family: the given addresses of that
    /// family, or automatic where there are none. A gone adapter is
    /// skipped.
    fn set_adapter(&self, adapter: &Adapter, servers: Option<&[IpAddr]>) -> Result<(), DnsError> {
        for (on, f) in [(adapter.ipv4, Family::V4), (adapter.ipv6, Family::V6)] {
            if !on {
                continue;
            }
            let want: Vec<String> = servers
                .unwrap_or_default()
                .iter()
                .filter(|ip| Family::of(ip) == f)
                .map(IpAddr::to_string)
                .collect();
            let want = want.join(",");
            match self.os.static_servers(&adapter.guid, f) {
                Ok(now) if nrpt::parse_servers(&now) == nrpt::parse_servers(&want) => continue,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                _ => {}
            }
            match self.os.set_static_servers(&adapter.guid, f, &want) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => {
                    return Err(os_err(
                        &format!("setting {}'s DNS servers", adapter.name),
                        e,
                    ))
                }
            }
        }
        Ok(())
    }

    fn adapter_target(&self, a: &Adapter) -> DnsTarget {
        let mut statics: Vec<IpAddr> = Vec::new();
        for (on, f) in [(a.ipv4, Family::V4), (a.ipv6, Family::V6)] {
            if on {
                if let Ok(s) = self.os.static_servers(&a.guid, f) {
                    statics.extend(nrpt::parse_servers(&s));
                }
            }
        }
        DnsTarget {
            id: a.guid.clone(),
            name: a.name.clone(),
            servers: (!statics.is_empty()).then_some(statics),
            automatic: a.dhcp_servers.clone(),
            active: a.connected,
        }
    }
}

/// Stands for "Faro's rule, edited so it no longer covers every name the
/// way Faro wrote it, still pointing at this computer": a loopback address
/// the resolver never listens on. The keeper then sees the target changed
/// (not exactly the resolver's addresses) and writes the rule again, and a
/// restore still deletes it (only loopback addresses).
pub const EDITED_RULE_MARKER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(127, 255, 255, 254));

/// The NRPT target. Its servers: none without Faro's rule; the rule's when
/// it still does what Faro's does (every name, generic servers); when
/// someone edited that, the rule's servers if they aren't loopback (someone
/// else's now), or [`EDITED_RULE_MARKER`].
fn nrpt_target(rules: &[NrptRule], adapters: &[Adapter]) -> DnsTarget {
    let servers = rules.iter().find(|r| r.key == nrpt::FARO_RULE).map(|r| {
        let mut want = NrptRule::faro();
        want.servers = r.servers.clone();
        let listed = nrpt::parse_servers(&r.servers);
        let intact = r.same_effect(&want);
        let elsewhere = !listed.iter().all(IpAddr::is_loopback);
        if !listed.is_empty() && (intact || elsewhere) {
            listed
        } else {
            vec![EDITED_RULE_MARKER]
        }
    });
    DnsTarget {
        id: NRPT_TARGET.to_owned(),
        name: "NRPT rule for every name".to_owned(),
        servers,
        automatic: automatic(adapters),
        active: true,
    }
}

/// Every connected adapter's servers, the preferred adapter (lowest
/// metric) first, without repeats.
pub fn automatic(adapters: &[Adapter]) -> Vec<IpAddr> {
    let mut connected: Vec<&Adapter> = adapters
        .iter()
        .filter(|a| a.connected && !a.loopback)
        .collect();
    connected.sort_by_key(|a| a.metric);
    let mut out: Vec<IpAddr> = Vec::new();
    for ip in connected.iter().flat_map(|a| &a.servers) {
        if !out.contains(ip) {
            out.push(*ip);
        }
    }
    out
}

impl<O: DnsOs> SystemDns for WinSystemDns<O> {
    fn snapshot(&self) -> Result<DnsSnapshot, DnsError> {
        let rules = self
            .os
            .nrpt_rules()
            .map_err(|e| os_err("reading the NRPT", e))?;
        let adapters = self
            .os
            .adapters()
            .map_err(|e| os_err("reading the adapters", e))?;
        let doh_required = self.os.doh_required().unwrap_or_else(|e| {
            tracing::debug!(error = %e, "dns: couldn't read the DoH policy");
            false
        });
        let mut targets = Vec::new();
        match self.method {
            Method::Nrpt => targets.push(nrpt_target(&rules, &adapters)),
            Method::AdapterDns => {
                let mut managed: Vec<&Adapter> = adapters.iter().filter(|a| a.managed()).collect();
                managed.sort_by_key(|a| (!a.connected, a.metric));
                targets.extend(managed.into_iter().map(|a| self.adapter_target(a)));
                // A rule left by an NRPT run, so it is restored too.
                if rules.iter().any(|r| r.key == nrpt::FARO_RULE) {
                    targets.push(nrpt_target(&rules, &adapters));
                }
            }
        }
        let catch_all = rules
            .iter()
            .any(|r| r.key != nrpt::FARO_RULE && r.redirects_everything());
        let vpn_dns = adapters.iter().any(|a| {
            a.connected
                && a.vpn
                && !a.servers.is_empty()
                && !a.servers.iter().all(IpAddr::is_loopback)
        });
        let adapter_doh = match self.method {
            Method::Nrpt => ADAPTER_DOH_COUNTS_WITH_NRPT,
            Method::AdapterDns => true,
        };
        Ok(DnsSnapshot {
            targets,
            effective: None,
            encrypted_dns: doh_required
                || (adapter_doh && adapters.iter().any(|a| a.connected && a.encrypted)),
            other_vpn: catch_all
                || (self.method == Method::Nrpt && VPN_ADAPTER_COUNTS_WITH_NRPT && vpn_dns),
        })
    }

    fn set(&self, settings: &[DnsSetting]) -> Result<(), DnsError> {
        let mut adapters: Option<Vec<Adapter>> = None;
        let mut first_err = None;
        for s in settings {
            let r = if s.id == NRPT_TARGET {
                self.set_rule(s.servers.as_deref())
            } else {
                if adapters.is_none() {
                    adapters = Some(
                        self.os
                            .adapters()
                            .map_err(|e| os_err("reading the adapters", e))?,
                    );
                }
                let id = normalize_guid(&s.id);
                match adapters
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .find(|a| Some(&a.guid) == id.as_ref())
                {
                    Some(a) => self.set_adapter(a, s.servers.as_deref()),
                    // Gone: skipped, as the trait says.
                    None => Ok(()),
                }
            };
            if let Err(e) = r {
                tracing::warn!(target = %s.id, error = %e, "dns: couldn't set a DNS target");
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    fn flush_cache(&self) -> Result<(), DnsError> {
        self.os
            .flush_cache()
            .map_err(|e| os_err("flushing the DNS cache", e))
    }

    fn watch(&self, changed: DnsChanged) -> Result<Box<dyn DnsWatch>, DnsError> {
        self.os
            .watch(changed)
            .map_err(|e| os_err("watching DNS settings", e))
    }

    fn hosts_file(&self) -> Result<Option<String>, DnsError> {
        self.os
            .hosts_file()
            .map_err(|e| os_err("reading the hosts file", e))
    }
}

/// `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` in upper case, from a GUID with
/// or without braces; `None` if it isn't one.
pub fn normalize_guid(s: &str) -> Option<String> {
    let s = s.trim();
    let inner = s
        .strip_prefix('{')
        .and_then(|r| r.strip_suffix('}'))
        .unwrap_or(s);
    let groups: Vec<&str> = inner.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    if groups.len() != 5
        || groups
            .iter()
            .zip(lens)
            .any(|(g, n)| g.len() != n || !g.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(format!("{{{}}}", inner.to_ascii_uppercase()))
}

/// `fec0:0:0:ffff::1` to `::3`: the deprecated site-local addresses
/// Windows lists as an adapter's IPv6 DNS servers when none were
/// configured or supplied (seen on GitHub's runners). Nothing answers
/// there, so they are never upstreams.
pub fn is_placeholder_server(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V6(a) => {
            let s = a.segments();
            s[..7] == [0xfec0, 0, 0, 0xffff, 0, 0, 0] && (1..=3).contains(&s[7])
        }
        IpAddr::V4(_) => false,
    }
}

/// The addresses in a `Dhcpv6DNSServers` registry value: 16 bytes each.
pub fn parse_v6_list(bytes: &[u8]) -> Vec<IpAddr> {
    bytes
        .as_chunks::<16>()
        .0
        .iter()
        .map(|c| IpAddr::V6(Ipv6Addr::from(*c)))
        .collect()
}

#[cfg(test)]
mod tests;
