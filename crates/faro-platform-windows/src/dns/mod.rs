//! Layer 1 on Windows: pointing the computer at Faro's resolver, keeping it
//! there, and the firewall around it (BLOCKING.md §8, §11).
//!
//! These are the Windows building blocks behind the shared system-DNS
//! trait that `faro-platform` defines; the resolver itself and the
//! re-apply-once-then-report logic live in `faro-service`.
//!
//! | Concern | Here | Windows API |
//! |---|---|---|
//! | Point every lookup at `127.0.0.1` / `::1`, remember the originals, restore | [`SystemDns`] over [`DnsOs`] | NRPT rule [`nrpt::FARO_RULE`] (default), or `SetInterfaceDnsSettings` per adapter ([`Method::AdapterDns`], originals in [`backup`]) |
//! | The upstreams (the servers the computer had before Faro) | [`SystemDns::upstreams`] | `GetAdaptersAddresses`; with the adapter fallback, the backup and DHCP's servers |
//! | Still in place? Why not? | [`SystemDns::check`] → [`DnsCheck`] | the NRPT key, adapters' servers, Windows 11 DoH (`GetInterfaceDnsSettings` v3), the DoH policy |
//! | Change notifications | `watch::DnsWatcher` (Windows) | `RegNotifyChangeKeyValue`, `NotifyIpInterfaceChange` |
//! | Flush the cache | [`DnsOs::flush_cache`] | `DnsFlushResolverCache` |
//! | Encrypted-DNS firewall, drop count | [`firewall::FirewallSpec`], `wfp::EncryptedDnsFirewall` (Windows) | WFP filters in a Faro sublayer, dynamic session; drops from WFP net events |
//! | The hosts file | [`hosts`] | `DataBasePath`, then the file |
//! | End-to-end probe | `win::system_lookup` (Windows) | `DnsQuery_W`, bypassing the cache |
//!
//! Everything that decides (what Faro's rule is, whether a rule or an
//! adapter was changed, what the upstreams are, what to restore, the
//! backup format, hosts matching, the filter list) is plain Rust and is
//! tested on every OS against a fake [`DnsOs`]. Only `win`, `wfp` and
//! `watch` call Windows.
//!
//! ## NRPT or adapter DNS (spike K3)
//!
//! [`Method::Nrpt`] (the default) adds one rule for the namespace `.` and
//! leaves every adapter alone, so the adapters' servers stay readable and
//! are the upstreams, and restoring is deleting one key. Whether it
//! catches every resolver (the DNS Client, Chrome's and Firefox's own) is
//! spike K3. If it doesn't, [`Method::AdapterDns`] sets each adapter's
//! servers with `SetInterfaceDnsSettings`, after writing what they were to
//! the backup file. Applying one method undoes the other, so switching is
//! safe in either direction.
//!
//! ## Failure behaviour
//!
//! - Every OS call returns `io::Result`; nothing panics.
//! - [`SystemDns::apply`] changes only what differs, so applying again is
//!   quiet (no change notifications to chase), and the backup is saved
//!   before the first adapter is touched.
//! - [`SystemDns::restore`] removes Faro's rule and puts back every adapter
//!   that is still pointing at Faro, leaving alone any the member has
//!   changed since; it keeps the backup until everything is restored, so a
//!   failed restore can be retried (the MSI's uninstall retries it too).
//! - While the service is down the rule (or the adapter settings) stays,
//!   so lookups fail closed: spike K2 and question O3.

pub mod backup;
pub mod firewall;
pub mod hosts;
pub mod nrpt;
#[cfg(windows)]
pub mod watch;
#[cfg(windows)]
pub mod wfp;
#[cfg(windows)]
pub mod win;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub use backup::AdapterBackup;
pub use firewall::FirewallSpec;
pub use nrpt::NrptRule;

/// How the computer is pointed at the resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Method {
    /// One NRPT rule for `.` (BLOCKING.md §8.2). Adapters are untouched.
    #[default]
    Nrpt,
    /// Every adapter's DNS servers set to the resolver (the fallback if
    /// spike K3 finds NRPT misses resolvers).
    AdapterDns,
}

/// An address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    /// Faro's resolver in this family.
    pub fn resolver(self) -> IpAddr {
        match self {
            Family::V4 => IpAddr::V4(Ipv4Addr::LOCALHOST),
            Family::V6 => IpAddr::V6(Ipv6Addr::LOCALHOST),
        }
    }

    /// The family an address belongs to.
    pub fn of(ip: &IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        }
    }

    /// `4` or `6`, as the backup file writes it.
    pub fn tag(self) -> &'static str {
        match self {
            Family::V4 => "4",
            Family::V6 => "6",
        }
    }

    pub fn from_tag(s: &str) -> Option<Self> {
        match s {
            "4" => Some(Family::V4),
            "6" => Some(Family::V6),
            _ => None,
        }
    }
}

/// One network adapter's DNS, as the OS reports it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Adapter {
    /// `{XXXXXXXX-…}`, upper case ([`backup::normalize_guid`]).
    pub guid: String,
    /// Up, with an address other than link-local: its servers can be in use.
    pub connected: bool,
    /// The loopback pseudo-interface.
    pub loopback: bool,
    /// An IPv6 transition tunnel (Teredo, 6to4, ISATAP): never has DNS of
    /// its own worth setting.
    pub transition_tunnel: bool,
    /// Looks like a VPN tunnel (`crate::tamper::is_vpn_adapter`).
    pub vpn: bool,
    pub ipv4: bool,
    pub ipv6: bool,
    /// The servers in use, static or automatic, in order.
    pub servers: Vec<IpAddr>,
    /// The servers DHCP (v4 and v6) handed out, which stay recorded while
    /// static servers are set.
    pub dhcp_servers: Vec<IpAddr>,
    /// Encrypted DNS (Windows 11's DNS over HTTPS) is on for one of this
    /// adapter's servers.
    pub encrypted: bool,
}

impl Adapter {
    /// Whether Faro sets this adapter's servers with [`Method::AdapterDns`].
    pub fn managed(&self) -> bool {
        !self.loopback && !self.transition_tunnel
    }

    fn families(&self) -> impl Iterator<Item = Family> {
        let (v4, v6) = (self.ipv4, self.ipv6);
        [(v4, Family::V4), (v6, Family::V6)]
            .into_iter()
            .filter_map(|(on, f)| on.then_some(f))
    }
}

/// Why the computer isn't pointed at Faro's resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffReason {
    /// Faro's NRPT rule is gone.
    RuleMissing,
    /// Faro's rule, or an adapter's servers, now say something else.
    Changed,
    /// Another program (a VPN client, DirectAccess) sends lookups
    /// elsewhere: another NRPT rule for every name, or a VPN adapter with
    /// its own servers under the adapter fallback.
    OtherVpn,
    /// Encrypted DNS for the whole computer: the DoH policy requires it, or
    /// Windows 11's DNS over HTTPS is on for an adapter's servers.
    EncryptedDns,
}

impl OffReason {
    /// The `FilterOffCause` this is reported as (BLOCKING.md §11).
    pub fn cause(self) -> &'static str {
        match self {
            OffReason::RuleMissing | OffReason::Changed => "dns_changed",
            OffReason::OtherVpn => "other_vpn",
            OffReason::EncryptedDns => "encrypted_dns",
        }
    }

    /// Whether applying again can fix it. Another NRPT rule or a DoH policy
    /// isn't Faro's to remove.
    pub fn reapply_helps(self) -> bool {
        matches!(self, OffReason::RuleMissing | OffReason::Changed)
    }
}

/// The result of [`SystemDns::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsCheck {
    InPlace,
    Off(OffReason),
}

/// Whether Windows 11's per-adapter DNS over HTTPS counts as "off" while
/// the NRPT rule is in place. The rule's servers (`127.0.0.1`, `::1`)
/// replace the adapters' for every name, so the adapters' DoH settings
/// shouldn't apply; spike K3 confirms that. Until then it is reported, as
/// BLOCKING.md §8.4 says.
pub const ADAPTER_DOH_COUNTS_WITH_NRPT: bool = true;

/// What the OS does, for [`SystemDns`]. `win::WinDnsOs` is the real one;
/// tests use a fake.
pub trait DnsOs {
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
    /// (empty: automatic).
    fn static_servers(&self, guid: &str, family: Family) -> io::Result<String>;
    /// Set an adapter's static servers for a family (empty: automatic).
    fn set_static_servers(&self, guid: &str, family: Family, servers: &str) -> io::Result<()>;
    /// Whether policy requires encrypted DNS for every lookup.
    fn doh_required(&self) -> io::Result<bool>;
    /// Empty the DNS Client's cache.
    fn flush_cache(&self) -> io::Result<()>;
    /// The adapter backup, if there is one.
    fn load_backup(&self) -> io::Result<Option<AdapterBackup>>;
    /// Save the adapter backup (atomically).
    fn save_backup(&self, backup: &AdapterBackup) -> io::Result<()>;
    /// Delete the adapter backup; fine if there is none.
    fn remove_backup(&self) -> io::Result<()>;
}

/// Points Windows at the resolver with one [`Method`], checks it, and
/// restores it.
#[derive(Debug)]
pub struct SystemDns<O> {
    os: O,
    method: Method,
}

impl<O: DnsOs> SystemDns<O> {
    pub fn new(os: O, method: Method) -> Self {
        Self { os, method }
    }

    pub fn method(&self) -> Method {
        self.method
    }

    pub fn os(&self) -> &O {
        &self.os
    }

    /// Point the computer at the resolver, undo the other method if it was
    /// in use, and flush the cache. Changes only what differs.
    pub fn apply(&self) -> io::Result<()> {
        let result = match self.method {
            Method::Nrpt => {
                // The rule first, so lookups never leave Faro in between.
                let rule = self.put_rule();
                let adapters = self.restore_adapters();
                rule.and(adapters)
            }
            Method::AdapterDns => {
                let adapters = self.point_adapters();
                let rule = self.remove_rule().map(|_| ());
                adapters.and(rule)
            }
        };
        self.flush();
        result
    }

    /// Whether the computer is still pointed at the resolver.
    pub fn check(&self) -> io::Result<DnsCheck> {
        let rules = self.os.nrpt_rules()?;
        let adapters = self.os.adapters()?;
        let doh_required = self.os.doh_required().unwrap_or_else(|e| {
            tracing::debug!(error = %e, "dns: couldn't read the DoH policy");
            false
        });
        Ok(assess(self.method, &rules, &adapters, doh_required))
    }

    /// The servers the computer would use without Faro: the resolver's
    /// upstreams. Loopback and unspecified addresses are left out, so the
    /// resolver never forwards to itself.
    pub fn upstreams(&self) -> io::Result<Vec<IpAddr>> {
        let adapters = self.os.adapters()?;
        let backup = match self.method {
            Method::Nrpt => None,
            Method::AdapterDns => self.os.load_backup()?,
        };
        Ok(upstreams(&adapters, backup.as_ref()))
    }

    /// The namespaces other NRPT rules send to other servers (split DNS,
    /// as a work VPN sets up). Not a way around Faro unless one of them is
    /// blocked, which the caller checks against the filter.
    pub fn split_namespaces(&self) -> io::Result<Vec<String>> {
        Ok(self
            .os
            .nrpt_rules()?
            .into_iter()
            .filter(|r| r.key != nrpt::FARO_RULE && r.redirects_some())
            .flat_map(|r| r.namespaces)
            .collect())
    }

    /// Undo everything Faro changed, whichever method was in use: remove
    /// Faro's rule, and put back every adapter in the backup that still
    /// points at the resolver. Then flush the cache.
    pub fn restore(&self) -> io::Result<()> {
        let rule = self.remove_rule().map(|_| ());
        let adapters = self.restore_adapters();
        self.flush();
        rule.and(adapters)
    }

    /// Empty the DNS Client's cache (after every list change).
    pub fn flush_cache(&self) -> io::Result<()> {
        self.os.flush_cache()
    }

    fn flush(&self) {
        if let Err(e) = self.os.flush_cache() {
            tracing::warn!(error = %e, "dns: couldn't flush the DNS cache");
        }
    }

    fn put_rule(&self) -> io::Result<()> {
        let want = NrptRule::faro();
        let intact = self
            .os
            .nrpt_rules()?
            .iter()
            .any(|r| r.key == want.key && r.same_effect(&want));
        if !intact {
            self.os.write_nrpt_rule(&want)?;
            self.os.refresh_policy()?;
            tracing::info!("dns: NRPT rule set");
        }
        Ok(())
    }

    fn remove_rule(&self) -> io::Result<bool> {
        let removed = self.os.delete_nrpt_rule(nrpt::FARO_RULE)?;
        if removed {
            self.os.refresh_policy()?;
            tracing::info!("dns: NRPT rule removed");
        }
        Ok(removed)
    }

    fn point_adapters(&self) -> io::Result<()> {
        let adapters = self.os.adapters()?;
        let mut backup = self.os.load_backup()?.unwrap_or_default();
        let mut recorded = false;
        let mut current = Vec::new();
        for a in adapters.iter().filter(|a| a.managed()) {
            for f in a.families() {
                let servers = match self.os.static_servers(&a.guid, f) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::debug!(adapter = %a.guid, family = f.tag(), error = %e, "dns: can't read an adapter's servers");
                        continue;
                    }
                };
                if backup.get(&a.guid, f).is_none() {
                    // Found pointing at Faro with no backup: an earlier run
                    // set it and its backup is gone. Automatic is the best
                    // guess at the original.
                    let original = if backup::is_resolver_only(&servers) {
                        ""
                    } else {
                        servers.as_str()
                    };
                    if backup.insert(&a.guid, f, original) {
                        recorded = true;
                    } else {
                        tracing::warn!(adapter = %a.guid, "dns: an adapter's servers can't be backed up; leaving it alone");
                        continue;
                    }
                }
                current.push((a, f, servers));
            }
        }
        if recorded {
            // Before anything changes, so a crash can always be undone.
            self.os.save_backup(&backup)?;
        }
        let mut failed = 0;
        for (a, f, servers) in current {
            let want = f.resolver().to_string();
            if nrpt::parse_servers(&servers) == [f.resolver()] {
                continue;
            }
            if let Err(e) = self.os.set_static_servers(&a.guid, f, &want) {
                tracing::warn!(adapter = %a.guid, family = f.tag(), error = %e, "dns: couldn't point an adapter at the resolver");
                if a.connected {
                    failed += 1;
                }
            }
        }
        if failed > 0 {
            return Err(io::Error::other(format!(
                "couldn't point {failed} connected adapter setting(s) at the resolver"
            )));
        }
        Ok(())
    }

    fn restore_adapters(&self) -> io::Result<()> {
        let Some(mut backup) = self.os.load_backup()? else {
            return Ok(());
        };
        let entries: Vec<(String, Family, String)> = backup
            .iter()
            .map(|(g, f, s)| (g.to_owned(), f, s.to_owned()))
            .collect();
        let mut failed = 0;
        for (guid, f, original) in entries {
            match self.os.static_servers(&guid, f) {
                // Still Faro's: put the original back.
                Ok(now) if backup::is_resolver_only(&now) => {
                    match self.os.set_static_servers(&guid, f, &original) {
                        Ok(()) => backup.remove(&guid, f),
                        Err(e) => {
                            tracing::warn!(adapter = %guid, family = f.tag(), error = %e, "dns: couldn't restore an adapter's servers");
                            failed += 1;
                        }
                    }
                }
                // Changed since (by the member, or a VPN client), or the
                // adapter is gone: nothing of Faro's left to undo.
                Ok(_) => backup.remove(&guid, f),
                Err(e) if e.kind() == io::ErrorKind::NotFound => backup.remove(&guid, f),
                Err(e) => {
                    tracing::warn!(adapter = %guid, family = f.tag(), error = %e, "dns: couldn't read an adapter's servers to restore them");
                    failed += 1;
                }
            }
        }
        if failed == 0 {
            self.os.remove_backup()?;
            Ok(())
        } else {
            self.os.save_backup(&backup)?;
            Err(io::Error::other(format!(
                "couldn't restore {failed} adapter setting(s); the backup is kept"
            )))
        }
    }
}

fn is_resolver(ip: &IpAddr) -> bool {
    ip.is_loopback()
}

fn usable_upstream(ip: &IpAddr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified()
}

/// Whether the computer points at the resolver, from what was read.
pub fn assess(
    method: Method,
    rules: &[NrptRule],
    adapters: &[Adapter],
    doh_required: bool,
) -> DnsCheck {
    let foreign_catch_all = rules
        .iter()
        .any(|r| r.key != nrpt::FARO_RULE && r.redirects_everything());
    match method {
        Method::Nrpt => {
            let want = NrptRule::faro();
            match rules.iter().find(|r| r.key == nrpt::FARO_RULE) {
                None => return DnsCheck::Off(OffReason::RuleMissing),
                Some(r) if !r.same_effect(&want) => return DnsCheck::Off(OffReason::Changed),
                Some(_) => {}
            }
        }
        Method::AdapterDns => {
            let off = |a: &&Adapter| {
                a.connected
                    && a.managed()
                    && !a.servers.is_empty()
                    && !a.servers.iter().all(is_resolver)
            };
            let mut changed = adapters.iter().filter(off);
            if let Some(first) = changed.next() {
                let vpn = first.vpn || changed.any(|a| a.vpn);
                return DnsCheck::Off(if vpn {
                    OffReason::OtherVpn
                } else {
                    OffReason::Changed
                });
            }
        }
    }
    if foreign_catch_all {
        return DnsCheck::Off(OffReason::OtherVpn);
    }
    let adapter_doh = match method {
        Method::Nrpt => ADAPTER_DOH_COUNTS_WITH_NRPT,
        Method::AdapterDns => true,
    };
    if doh_required || (adapter_doh && adapters.iter().any(|a| a.connected && a.encrypted)) {
        return DnsCheck::Off(OffReason::EncryptedDns);
    }
    DnsCheck::InPlace
}

/// The upstreams, from the adapters (NRPT leaves them alone) or, for
/// adapters Faro set, from the backup: the original static servers, or
/// DHCP's when they were automatic.
pub fn upstreams(adapters: &[Adapter], backup: Option<&AdapterBackup>) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    let mut push = |ip: IpAddr| {
        if usable_upstream(&ip) && !out.contains(&ip) {
            out.push(ip);
        }
    };
    for a in adapters.iter().filter(|a| a.connected && !a.loopback) {
        let mut from_backup = false;
        if let Some(b) = backup {
            for f in a.families() {
                let Some(original) = b.get(&a.guid, f) else {
                    continue;
                };
                from_backup = true;
                let statics = nrpt::parse_servers(original);
                if statics.is_empty() {
                    for ip in a.dhcp_servers.iter().filter(|ip| Family::of(ip) == f) {
                        push(*ip);
                    }
                } else {
                    statics.into_iter().for_each(&mut push);
                }
            }
        }
        if !from_backup {
            a.servers.iter().copied().for_each(&mut push);
        }
    }
    out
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
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    const WIFI: &str = "{11111111-1111-1111-1111-111111111111}";
    const ETH: &str = "{22222222-2222-2222-2222-222222222222}";
    const VPN: &str = "{33333333-3333-3333-3333-333333333333}";
    const LO: &str = "{44444444-4444-4444-4444-444444444444}";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// A computer: NRPT rules, adapters with static servers per family (or
    /// automatic ones from DHCP), a backup file, and a log of changes.
    #[derive(Default)]
    struct Fake {
        rules: RefCell<BTreeMap<String, NrptRule>>,
        adapters: RefCell<Vec<Adapter>>,
        statics: RefCell<BTreeMap<(String, Family), String>>,
        backup: RefCell<Option<AdapterBackup>>,
        doh_required: bool,
        fail_set: RefCell<Vec<String>>,
        log: RefCell<Vec<String>>,
    }

    impl Fake {
        fn home() -> Self {
            let f = Fake::default();
            f.add(Adapter {
                guid: WIFI.into(),
                connected: true,
                ipv4: true,
                ipv6: true,
                dhcp_servers: vec![ip("192.168.1.1"), ip("fd00::1")],
                ..Default::default()
            });
            f.add(Adapter {
                guid: ETH.into(),
                connected: false,
                ipv4: true,
                ipv6: false,
                ..Default::default()
            });
            f.statics
                .borrow_mut()
                .insert((ETH.into(), Family::V4), "9.9.9.9".into());
            f.add(Adapter {
                guid: LO.into(),
                connected: true,
                loopback: true,
                ipv4: true,
                ipv6: true,
                ..Default::default()
            });
            f.refresh();
            f
        }

        fn add(&self, a: Adapter) {
            self.adapters.borrow_mut().push(a);
        }

        /// Recompute each adapter's servers in use from its statics or DHCP.
        fn refresh(&self) {
            let statics = self.statics.borrow();
            for a in self.adapters.borrow_mut().iter_mut() {
                a.servers.clear();
                for f in [Family::V4, Family::V6] {
                    let on = if f == Family::V4 { a.ipv4 } else { a.ipv6 };
                    if !on {
                        continue;
                    }
                    let s = statics
                        .get(&(a.guid.clone(), f))
                        .cloned()
                        .unwrap_or_default();
                    let st = nrpt::parse_servers(&s);
                    if st.is_empty() {
                        a.servers
                            .extend(a.dhcp_servers.iter().filter(|i| Family::of(i) == f));
                    } else {
                        a.servers.extend(st);
                    }
                }
            }
        }

        fn log(&self) -> Vec<String> {
            self.log.borrow().clone()
        }

        fn clear_log(&self) {
            self.log.borrow_mut().clear();
        }

        fn servers(&self, guid: &str, f: Family) -> String {
            self.statics
                .borrow()
                .get(&(guid.into(), f))
                .cloned()
                .unwrap_or_default()
        }
    }

    impl DnsOs for &Fake {
        fn nrpt_rules(&self) -> io::Result<Vec<NrptRule>> {
            Ok(self.rules.borrow().values().cloned().collect())
        }
        fn write_nrpt_rule(&self, rule: &NrptRule) -> io::Result<()> {
            self.log.borrow_mut().push(format!("write {}", rule.key));
            self.rules
                .borrow_mut()
                .insert(rule.key.clone(), rule.clone());
            Ok(())
        }
        fn delete_nrpt_rule(&self, key: &str) -> io::Result<bool> {
            let gone = self.rules.borrow_mut().remove(key).is_some();
            if gone {
                self.log.borrow_mut().push(format!("delete {key}"));
            }
            Ok(gone)
        }
        fn refresh_policy(&self) -> io::Result<()> {
            self.log.borrow_mut().push("refresh".into());
            Ok(())
        }
        fn adapters(&self) -> io::Result<Vec<Adapter>> {
            Ok(self.adapters.borrow().clone())
        }
        fn static_servers(&self, guid: &str, family: Family) -> io::Result<String> {
            if !self.adapters.borrow().iter().any(|a| a.guid == guid) {
                return Err(io::Error::from(io::ErrorKind::NotFound));
            }
            Ok(self.servers(guid, family))
        }
        fn set_static_servers(&self, guid: &str, family: Family, servers: &str) -> io::Result<()> {
            if self.fail_set.borrow().iter().any(|g| g == guid) {
                return Err(io::Error::other("refused"));
            }
            self.log
                .borrow_mut()
                .push(format!("set {guid} {} {servers:?}", family.tag()));
            self.statics
                .borrow_mut()
                .insert((guid.into(), family), servers.into());
            self.refresh();
            Ok(())
        }
        fn doh_required(&self) -> io::Result<bool> {
            Ok(self.doh_required)
        }
        fn flush_cache(&self) -> io::Result<()> {
            self.log.borrow_mut().push("flush".into());
            Ok(())
        }
        fn load_backup(&self) -> io::Result<Option<AdapterBackup>> {
            Ok(self.backup.borrow().clone())
        }
        fn save_backup(&self, backup: &AdapterBackup) -> io::Result<()> {
            self.log.borrow_mut().push("save backup".into());
            // Through the text format, as the real file is.
            *self.backup.borrow_mut() = AdapterBackup::from_text(&backup.to_text());
            Ok(())
        }
        fn remove_backup(&self) -> io::Result<()> {
            if self.backup.borrow_mut().take().is_some() {
                self.log.borrow_mut().push("remove backup".into());
            }
            Ok(())
        }
    }

    #[test]
    fn nrpt_apply_check_restore() {
        let fake = Fake::home();
        let dns = SystemDns::new(&fake, Method::Nrpt);
        assert_eq!(dns.check().unwrap(), DnsCheck::Off(OffReason::RuleMissing));
        dns.apply().unwrap();
        assert_eq!(fake.log(), ["write FaroWebFilter", "refresh", "flush"]);
        assert_eq!(dns.check().unwrap(), DnsCheck::InPlace);
        // NRPT leaves the adapters alone: they are the upstreams.
        assert_eq!(fake.servers(ETH, Family::V4), "9.9.9.9");
        assert_eq!(dns.upstreams().unwrap(), [ip("192.168.1.1"), ip("fd00::1")]);

        // Applying again changes nothing.
        fake.clear_log();
        dns.apply().unwrap();
        assert_eq!(fake.log(), ["flush"]);

        dns.restore().unwrap();
        assert_eq!(
            fake.log(),
            ["flush", "delete FaroWebFilter", "refresh", "flush"]
        );
        assert!(fake.rules.borrow().is_empty());
    }

    #[test]
    fn nrpt_rule_changed_or_shadowed() {
        let fake = Fake::home();
        let dns = SystemDns::new(&fake, Method::Nrpt);
        dns.apply().unwrap();
        fake.rules
            .borrow_mut()
            .get_mut(nrpt::FARO_RULE)
            .unwrap()
            .servers = "8.8.8.8".into();
        assert_eq!(dns.check().unwrap(), DnsCheck::Off(OffReason::Changed));
        dns.apply().unwrap();
        assert_eq!(dns.check().unwrap(), DnsCheck::InPlace);

        // A VPN client's rule for every name.
        fake.rules.borrow_mut().insert(
            "{VPN}".into(),
            NrptRule {
                key: "{VPN}".into(),
                namespaces: vec![".".into()],
                servers: "100.100.100.100".into(),
                config_options: nrpt::CONFIG_GENERIC_DNS,
                ..Default::default()
            },
        );
        let c = dns.check().unwrap();
        assert_eq!(c, DnsCheck::Off(OffReason::OtherVpn));
        assert_eq!(OffReason::OtherVpn.cause(), "other_vpn");
        assert!(!OffReason::OtherVpn.reapply_helps());

        // Split DNS for a work domain is listed, not reported.
        fake.rules.borrow_mut().get_mut("{VPN}").unwrap().namespaces = vec![".corp.example".into()];
        assert_eq!(dns.check().unwrap(), DnsCheck::InPlace);
        assert_eq!(dns.split_namespaces().unwrap(), [".corp.example"]);
    }

    #[test]
    fn encrypted_dns() {
        let mut fake = Fake::home();
        fake.doh_required = true;
        let dns = SystemDns::new(&fake, Method::Nrpt);
        dns.apply().unwrap();
        assert_eq!(dns.check().unwrap(), DnsCheck::Off(OffReason::EncryptedDns));
        assert_eq!(OffReason::EncryptedDns.cause(), "encrypted_dns");

        let fake = Fake::home();
        let dns = SystemDns::new(&fake, Method::Nrpt);
        dns.apply().unwrap();
        fake.adapters.borrow_mut()[0].encrypted = true;
        assert_eq!(
            dns.check().unwrap(),
            if ADAPTER_DOH_COUNTS_WITH_NRPT {
                DnsCheck::Off(OffReason::EncryptedDns)
            } else {
                DnsCheck::InPlace
            }
        );
        // Not on an adapter that isn't connected.
        fake.adapters.borrow_mut()[0].encrypted = false;
        fake.adapters.borrow_mut()[1].encrypted = true;
        assert_eq!(dns.check().unwrap(), DnsCheck::InPlace);
    }

    #[test]
    fn adapter_apply_check_restore() {
        let fake = Fake::home();
        let dns = SystemDns::new(&fake, Method::AdapterDns);
        assert_eq!(dns.check().unwrap(), DnsCheck::Off(OffReason::Changed));
        dns.apply().unwrap();
        let log = fake.log();
        // The backup is saved before any adapter changes; loopback is left alone.
        assert_eq!(log[0], "save backup");
        assert_eq!(
            log[1..],
            [
                format!("set {WIFI} 4 \"127.0.0.1\""),
                format!("set {WIFI} 6 \"::1\""),
                format!("set {ETH} 4 \"127.0.0.1\""),
                "flush".into(),
            ]
        );
        assert_eq!(dns.check().unwrap(), DnsCheck::InPlace);
        let b = fake.backup.borrow().clone().unwrap();
        assert_eq!(b.get(WIFI, Family::V4), Some(""));
        assert_eq!(b.get(WIFI, Family::V6), Some(""));
        assert_eq!(b.get(ETH, Family::V4), Some("9.9.9.9"));
        assert_eq!(b.get(LO, Family::V4), None);

        // The upstreams come from the backup and DHCP, not the adapters
        // (which now say 127.0.0.1). The disconnected adapter's aren't in use.
        assert_eq!(dns.upstreams().unwrap(), [ip("192.168.1.1"), ip("fd00::1")]);
        fake.adapters.borrow_mut()[1].connected = true;
        assert_eq!(
            dns.upstreams().unwrap(),
            [ip("192.168.1.1"), ip("fd00::1"), ip("9.9.9.9")]
        );

        // Applying again: nothing to change.
        fake.clear_log();
        dns.apply().unwrap();
        assert_eq!(fake.log(), ["flush"]);

        dns.restore().unwrap();
        assert_eq!(fake.servers(WIFI, Family::V4), "");
        assert_eq!(fake.servers(WIFI, Family::V6), "");
        assert_eq!(fake.servers(ETH, Family::V4), "9.9.9.9");
        assert!(fake.backup.borrow().is_none());
        assert_eq!(dns.check().unwrap(), DnsCheck::Off(OffReason::Changed));
    }

    #[test]
    fn adapter_changed_by_hand_or_by_a_vpn() {
        let fake = Fake::home();
        let dns = SystemDns::new(&fake, Method::AdapterDns);
        dns.apply().unwrap();
        (&fake)
            .set_static_servers(WIFI, Family::V4, "1.1.1.1")
            .unwrap();
        assert_eq!(dns.check().unwrap(), DnsCheck::Off(OffReason::Changed));
        dns.apply().unwrap();
        assert_eq!(dns.check().unwrap(), DnsCheck::InPlace);
        // The original is still the one from before Faro, not 1.1.1.1.
        assert_eq!(
            fake.backup.borrow().as_ref().unwrap().get(WIFI, Family::V4),
            Some("")
        );

        // A VPN adapter comes up with its own servers.
        fake.add(Adapter {
            guid: VPN.into(),
            connected: true,
            vpn: true,
            ipv4: true,
            ..Default::default()
        });
        fake.statics
            .borrow_mut()
            .insert((VPN.into(), Family::V4), "10.8.0.1".into());
        fake.refresh();
        assert_eq!(dns.check().unwrap(), DnsCheck::Off(OffReason::OtherVpn));
        // Applying covers the new adapter too, and remembers its servers.
        dns.apply().unwrap();
        assert_eq!(dns.check().unwrap(), DnsCheck::InPlace);
        assert_eq!(
            fake.backup.borrow().as_ref().unwrap().get(VPN, Family::V4),
            Some("10.8.0.1")
        );
        assert!(dns.upstreams().unwrap().contains(&ip("10.8.0.1")));
    }

    #[test]
    fn restore_leaves_later_changes_alone() {
        let fake = Fake::home();
        let dns = SystemDns::new(&fake, Method::AdapterDns);
        dns.apply().unwrap();
        // The member sets their own servers on Wi-Fi after Faro; Ethernet is unplugged for good.
        (&fake)
            .set_static_servers(WIFI, Family::V4, "1.1.1.1")
            .unwrap();
        fake.adapters.borrow_mut().retain(|a| a.guid != ETH);
        fake.clear_log();
        dns.restore().unwrap();
        assert_eq!(fake.servers(WIFI, Family::V4), "1.1.1.1");
        assert_eq!(fake.servers(WIFI, Family::V6), "");
        assert_eq!(
            fake.log(),
            [
                format!("set {WIFI} 6 \"\""),
                "remove backup".into(),
                "flush".into()
            ]
        );
    }

    #[test]
    fn failed_restore_keeps_the_backup() {
        let fake = Fake::home();
        let dns = SystemDns::new(&fake, Method::AdapterDns);
        dns.apply().unwrap();
        fake.fail_set.borrow_mut().push(ETH.into());
        assert!(dns.restore().is_err());
        let b = fake.backup.borrow().clone().unwrap();
        assert_eq!(b.iter().count(), 1);
        assert_eq!(b.get(ETH, Family::V4), Some("9.9.9.9"));
        fake.fail_set.borrow_mut().clear();
        dns.restore().unwrap();
        assert_eq!(fake.servers(ETH, Family::V4), "9.9.9.9");
        assert!(fake.backup.borrow().is_none());
    }

    #[test]
    fn a_failed_adapter_only_fails_apply_if_connected() {
        let fake = Fake::home();
        fake.fail_set.borrow_mut().push(ETH.into());
        let dns = SystemDns::new(&fake, Method::AdapterDns);
        dns.apply().unwrap();
        fake.fail_set.borrow_mut().push(WIFI.into());
        fake.statics.borrow_mut().clear();
        fake.refresh();
        assert!(dns.apply().is_err());
    }

    #[test]
    fn found_pointing_at_faro_without_a_backup() {
        // A crash lost the backup: the original is taken to be automatic.
        let fake = Fake::home();
        fake.statics
            .borrow_mut()
            .insert((WIFI.into(), Family::V4), "127.0.0.1".into());
        fake.refresh();
        let dns = SystemDns::new(&fake, Method::AdapterDns);
        dns.apply().unwrap();
        assert_eq!(
            fake.backup.borrow().as_ref().unwrap().get(WIFI, Family::V4),
            Some("")
        );
        dns.restore().unwrap();
        assert_eq!(fake.servers(WIFI, Family::V4), "");
    }

    #[test]
    fn switching_methods_undoes_the_other() {
        let fake = Fake::home();
        SystemDns::new(&fake, Method::AdapterDns).apply().unwrap();
        let nrpt = SystemDns::new(&fake, Method::Nrpt);
        nrpt.apply().unwrap();
        assert_eq!(nrpt.check().unwrap(), DnsCheck::InPlace);
        assert_eq!(fake.servers(ETH, Family::V4), "9.9.9.9");
        assert_eq!(fake.servers(WIFI, Family::V4), "");
        assert!(fake.backup.borrow().is_none());
        // The rule went in before the adapters were put back.
        let log = fake.log();
        let w = log.iter().position(|l| l == "write FaroWebFilter").unwrap();
        let s = log.iter().rposition(|l| l.starts_with("set ")).unwrap();
        assert!(w < s);

        let adapters = SystemDns::new(&fake, Method::AdapterDns);
        adapters.apply().unwrap();
        assert!(fake.rules.borrow().is_empty());
        assert_eq!(adapters.check().unwrap(), DnsCheck::InPlace);
    }

    #[test]
    fn upstreams_skip_loopback_and_repeats() {
        let a = Adapter {
            guid: WIFI.into(),
            connected: true,
            ipv4: true,
            servers: vec![
                ip("127.0.0.1"),
                ip("0.0.0.0"),
                ip("1.1.1.1"),
                ip("1.1.1.1"),
                ip("::1"),
            ],
            ..Default::default()
        };
        let lo = Adapter {
            guid: LO.into(),
            connected: true,
            loopback: true,
            servers: vec![ip("8.8.8.8")],
            ..Default::default()
        };
        assert_eq!(upstreams(&[a, lo], None), [ip("1.1.1.1")]);
    }

    #[test]
    fn dhcpv6_servers() {
        let mut b = Vec::new();
        b.extend(
            ip("fd00::1")
                .to_string()
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        b.extend("2001:db8::53".parse::<Ipv6Addr>().unwrap().octets());
        b.push(0);
        assert_eq!(parse_v6_list(&b), [ip("fd00::1"), ip("2001:db8::53")]);
        assert!(parse_v6_list(&[]).is_empty());
    }

    #[test]
    fn families() {
        assert_eq!(Family::V4.resolver(), ip("127.0.0.1"));
        assert_eq!(Family::V6.resolver(), ip("::1"));
        assert_eq!(Family::from_tag(Family::V6.tag()), Some(Family::V6));
        assert_eq!(Family::from_tag("x"), None);
        assert!(OffReason::RuleMissing.reapply_helps());
        assert_eq!(OffReason::RuleMissing.cause(), "dns_changed");
    }
}
