//! System DNS and the encrypted-DNS firewall, for a computer's DNS filter
//! (BLOCKING.md §8.2, §8.3). The service's resolver listens on the
//! loopback addresses; these traits point the computer at it, say whether
//! it still is, put things back, and drop encrypted DNS to the well-known
//! resolvers.
//!
//! The logic (when to apply, re-apply, report and restore) is in
//! `faro-service` (`runtime::dns`) and is the same on every OS. An OS crate
//! only reads and writes its settings:
//!
//! | | macOS (`faro_platform_macos::dns`) | Windows (`faro_platform_windows::dns`) | Linux (`faro_platform_linux::dns`, `::nft`) |
//! |---|---|---|---|
//! | [`DnsTarget`] | a network service in `SCPreferences` | the NRPT rule for `.` (one target), or each adapter (fallback, spike K3) | always one, `linux-dns`, whichever program answers lookups |
//! | [`DnsTarget::servers`] | its manual DNS servers | the rule's servers, or the adapter's static ones | the resolver's addresses while pointed, else none |
//! | [`DnsTarget::automatic`] | DHCP's servers, from the dynamic store | the adapters' DNS, in metric order | the network's: those of systemd-resolved's links, or as `/etc/resolv.conf` had them before Faro or has them behind its link |
//! | [`SystemDns::set`] | `SCPreferences` commit and apply | write or delete the NRPT rule, or `SetInterfaceDnsSettings` | a drop-in for systemd-resolved, or `/etc/resolv.conf` replaced; and back (NetworkManager is not built yet) |
//! | [`SystemDns::watch`] | an `SCDynamicStore` notification | `RegNotifyChangeKeyValue` and `NotifyIpInterfaceChange` | inotify on the files' folders, systemd-resolved's D-Bus signals |
//! | [`SystemDns::flush_cache`] | `dscacheutil -flushcache`, `killall -HUP mDNSResponder` | `DnsFlushResolverCache` | systemd-resolved's cache and nscd's, where they run |
//! | [`DohFirewall`] | a `pf` anchor under `com.apple/faro` | WFP filters in a dynamic session | an nftables table that the service owns |
//!
//! The Linux parts exist, and the installed service doesn't use them yet.
//!
//! [`fake`] has in-memory versions for tests. Nothing here may be called
//! with effect outside the installed, root (or `LocalSystem`) service.

pub mod firewall;

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;

/// The ports encrypted DNS uses: DNS over HTTPS (and HTTP/3) on 443, DNS
/// over TLS (and QUIC) on 853. [`DohFirewall::install`] drops TCP and UDP
/// to these on the given addresses.
pub const DOH_PORTS: [u16; 2] = [443, 853];

/// One place the system takes DNS servers from: a network service on a
/// Mac, the NRPT rule or an adapter on Windows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsTarget {
    /// Stable id: the service id, `nrpt`, the adapter GUID.
    pub id: String,
    /// For logs: "Wi-Fi". Not stable, never used to find the target.
    pub name: String,
    /// The servers set on it now. `None`: none set, so the system uses
    /// [`Self::automatic`] (DHCP on a Mac, no NRPT rule on Windows).
    pub servers: Option<Vec<IpAddr>>,
    /// The servers the network supplies, in order. Before Faro these are
    /// what the system used unless `servers` was set, so they are the
    /// resolver's upstreams.
    pub automatic: Vec<IpAddr>,
    /// Up and in use now (it has an address). Only active targets supply
    /// upstreams.
    pub active: bool,
}

/// What the system's DNS looks like now. Targets come in the system's
/// order of preference, the primary one first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsSnapshot {
    pub targets: Vec<DnsTarget>,
    /// The servers the system really sends lookups to now, if the OS says
    /// (`State:/Network/Global/DNS` on a Mac). `None`: it doesn't say.
    pub effective: Option<Vec<IpAddr>>,
    /// Encrypted DNS is on for the whole computer: a DNS configuration
    /// profile or app on a Mac, DoH on an adapter in Windows 11. Lookups
    /// then go around the resolver (`FilterOff { cause: encrypted_dns }`).
    pub encrypted_dns: bool,
    /// Another VPN has taken over DNS for every name, not just its own
    /// domains (`FilterOff { cause: other_vpn }`).
    pub other_vpn: bool,
}

/// A target's servers to set: `None` means none, back to automatic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSetting {
    pub id: String,
    pub servers: Option<Vec<IpAddr>>,
}

/// What the firewall needs to remove its rules later, kept by the service
/// in its state directory so a restart can clean up after a crash: the
/// `pf` enable token on a Mac. Opaque to the service.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallState(pub String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsError {
    /// Not allowed: the caller isn't root (or `LocalSystem`), or the OS
    /// refused the lock.
    #[error("not permitted: {0}")]
    NotPermitted(String),
    /// The OS call failed.
    #[error("{0}")]
    Os(String),
    /// This computer can't do it (no IPv6 loopback, no `pf`).
    #[error("unsupported: {0}")]
    Unsupported(String),
}

/// Called (on any thread) when the system's DNS may have changed. Quick:
/// the service only notes it and checks later.
pub type DnsChanged = Arc<dyn Fn() + Send + Sync>;

/// A running change notification. Dropping it stops the notifications.
pub trait DnsWatch: Send {}

/// The system's DNS settings. Every method may block briefly (a lock on
/// the settings, a short command); the service calls them off its async
/// threads.
pub trait SystemDns: Send + Sync {
    /// Read the settings. Read-only, with one exception: on Linux a network
    /// program (dhcpcd, resolvconf) may itself write the file that points at
    /// Faro, at every new lease. That is nobody's edit. In the process that
    /// pointed the computer, this then takes what it wrote as the new original
    /// and the new [`DnsTarget::automatic`] and points the file again; any
    /// other process only sees that the file isn't whole. Whoever wants to
    /// look and nothing else (`status`, `diagnose`) asks the Linux backend's
    /// own `look`.
    fn snapshot(&self) -> Result<DnsSnapshot, DnsError>;
    /// Set these targets' servers, all at once where the OS allows
    /// (one commit on a Mac). Targets that no longer exist are skipped.
    /// Pointing at the resolver and restoring the originals are both this.
    fn set(&self, settings: &[DnsSetting]) -> Result<(), DnsError>;
    /// Flush the system's DNS cache, so a newly blocked name isn't answered
    /// from it.
    fn flush_cache(&self) -> Result<(), DnsError>;
    /// Call `changed` whenever the settings or the dynamic DNS state change
    /// (another program, a VPN, a new network), until the returned watch
    /// is dropped. The service also checks every minute, so a platform
    /// without notifications may return [`DnsError::Unsupported`].
    fn watch(&self, changed: DnsChanged) -> Result<Box<dyn DnsWatch>, DnsError>;
    /// The hosts file's text (`/etc/hosts`, Windows' `drivers\etc\hosts`),
    /// or `None` if there is none. Read-only.
    fn hosts_file(&self) -> Result<Option<String>, DnsError>;
}

/// Drops TCP and UDP to [`DOH_PORTS`] on the well-known encrypted-DNS
/// resolvers (`faro_dnsfilter::RESOLVER_ADDRS`), so browsers with their own
/// DNS over HTTPS fall back to system DNS (BLOCKING.md §8.3).
pub trait DohFirewall: Send + Sync {
    /// Add the rules (replacing any of Faro's). Returns what
    /// [`Self::remove`] needs later.
    fn install(&self, addrs: &[IpAddr], ports: &[u16]) -> Result<FirewallState, DnsError>;
    /// Remove Faro's rules, with the state an earlier [`Self::install`]
    /// returned, in this run or an earlier one. Removing rules that aren't
    /// there succeeds.
    fn remove(&self, state: Option<&FirewallState>) -> Result<(), DnsError>;
    /// Packets the rules have dropped since they were installed, or `None`
    /// if they are not in place (removed by someone, or the firewall off).
    fn dropped(&self) -> Result<Option<u64>, DnsError>;
}

/// In-memory [`SystemDns`] and [`DohFirewall`] for tests. Each records what
/// was asked of it, and a test changes the "system" behind it.
pub mod fake {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What a [`FakeSystemDns`] holds. Tests read and change it.
    #[derive(Debug, Default)]
    pub struct FakeDnsState {
        pub snapshot: DnsSnapshot,
        pub hosts: Option<String>,
        /// Every [`SystemDns::set`] call, in order.
        pub sets: Vec<Vec<DnsSetting>>,
        pub flushes: u32,
        /// Make the next calls of each kind fail.
        pub fail_set: Option<DnsError>,
        pub fail_snapshot: Option<DnsError>,
        pub watching: u32,
    }

    /// A [`SystemDns`] over a [`FakeDnsState`].
    #[derive(Clone, Default)]
    pub struct FakeSystemDns {
        pub state: Arc<Mutex<FakeDnsState>>,
        watchers: Arc<Mutex<Vec<DnsChanged>>>,
    }

    impl FakeSystemDns {
        pub fn new(snapshot: DnsSnapshot) -> Self {
            let f = FakeSystemDns::default();
            lock(&f.state).snapshot = snapshot;
            f
        }

        pub fn state(&self) -> MutexGuard<'_, FakeDnsState> {
            lock(&self.state)
        }

        /// Change the system as `f` says, then notify the watchers, as the
        /// OS would.
        pub fn change(&self, f: impl FnOnce(&mut FakeDnsState)) {
            f(&mut lock(&self.state));
            self.notify();
        }

        /// Notify the watchers without changing anything.
        pub fn notify(&self) {
            let w: Vec<DnsChanged> = lock(&self.watchers).clone();
            for c in w {
                c();
            }
        }

        /// One target, DHCP-configured, active.
        pub fn target(id: &str, automatic: &[&str]) -> DnsTarget {
            DnsTarget {
                id: id.to_owned(),
                name: id.to_owned(),
                servers: None,
                automatic: automatic.iter().map(|a| a.parse().expect("ip")).collect(),
                active: true,
            }
        }
    }

    struct FakeWatch;
    impl DnsWatch for FakeWatch {}

    impl SystemDns for FakeSystemDns {
        fn snapshot(&self) -> Result<DnsSnapshot, DnsError> {
            let s = lock(&self.state);
            match &s.fail_snapshot {
                Some(e) => Err(e.clone()),
                None => Ok(s.snapshot.clone()),
            }
        }

        fn set(&self, settings: &[DnsSetting]) -> Result<(), DnsError> {
            let mut s = lock(&self.state);
            if let Some(e) = &s.fail_set {
                return Err(e.clone());
            }
            s.sets.push(settings.to_vec());
            for set in settings {
                if let Some(t) = s.snapshot.targets.iter_mut().find(|t| t.id == set.id) {
                    t.servers = set.servers.clone();
                }
            }
            // Like the OS: the effective servers follow the primary target.
            if s.snapshot.effective.is_some() {
                let first = s.snapshot.targets.iter().find(|t| t.active);
                s.snapshot.effective = first.map(|t| match &t.servers {
                    Some(v) => v.clone(),
                    None => t.automatic.clone(),
                });
            }
            Ok(())
        }

        fn flush_cache(&self) -> Result<(), DnsError> {
            lock(&self.state).flushes += 1;
            Ok(())
        }

        fn watch(&self, changed: DnsChanged) -> Result<Box<dyn DnsWatch>, DnsError> {
            lock(&self.watchers).push(changed);
            lock(&self.state).watching += 1;
            Ok(Box::new(FakeWatch))
        }

        fn hosts_file(&self) -> Result<Option<String>, DnsError> {
            Ok(lock(&self.state).hosts.clone())
        }
    }

    /// What a [`FakeFirewall`] holds.
    #[derive(Debug, Default)]
    pub struct FakeFirewallState {
        /// The rules in place: addresses and ports.
        pub rules: Option<(Vec<IpAddr>, Vec<u16>)>,
        pub dropped: u64,
        pub installs: u32,
        /// The states [`DohFirewall::remove`] was given.
        pub removed: Vec<Option<FirewallState>>,
        pub fail_install: Option<DnsError>,
    }

    /// A [`DohFirewall`] over a [`FakeFirewallState`].
    #[derive(Clone, Default)]
    pub struct FakeFirewall {
        pub state: Arc<Mutex<FakeFirewallState>>,
    }

    impl FakeFirewall {
        pub fn state(&self) -> MutexGuard<'_, FakeFirewallState> {
            lock(&self.state)
        }
    }

    impl DohFirewall for FakeFirewall {
        fn install(&self, addrs: &[IpAddr], ports: &[u16]) -> Result<FirewallState, DnsError> {
            let mut s = lock(&self.state);
            if let Some(e) = &s.fail_install {
                return Err(e.clone());
            }
            s.installs += 1;
            s.rules = Some((addrs.to_vec(), ports.to_vec()));
            s.dropped = 0;
            Ok(FirewallState(format!("token-{}", s.installs)))
        }

        fn remove(&self, state: Option<&FirewallState>) -> Result<(), DnsError> {
            let mut s = lock(&self.state);
            s.removed.push(state.cloned());
            s.rules = None;
            Ok(())
        }

        fn dropped(&self) -> Result<Option<u64>, DnsError> {
            let s = lock(&self.state);
            Ok(s.rules.as_ref().map(|_| s.dropped))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::*;
    use super::*;

    #[test]
    fn the_fake_records_and_applies_settings() {
        let dns = FakeSystemDns::new(DnsSnapshot {
            targets: vec![FakeSystemDns::target("wifi", &["192.0.2.1"])],
            effective: Some(vec!["192.0.2.1".parse().unwrap()]),
            ..Default::default()
        });
        let hits = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let h = hits.clone();
        let _w = dns
            .watch(Arc::new(move || {
                h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }))
            .unwrap();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        dns.set(&[DnsSetting {
            id: "wifi".into(),
            servers: Some(vec![lo]),
        }])
        .unwrap();
        let s = dns.snapshot().unwrap();
        assert_eq!(s.targets[0].servers, Some(vec![lo]));
        assert_eq!(s.effective, Some(vec![lo]));
        dns.change(|s| s.snapshot.targets[0].servers = None);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(dns.state().sets.len(), 1);

        let fw = FakeFirewall::default();
        assert_eq!(fw.dropped().unwrap(), None);
        let st = fw.install(&[lo], &DOH_PORTS).unwrap();
        assert_eq!(fw.dropped().unwrap(), Some(0));
        fw.remove(Some(&st)).unwrap();
        assert_eq!(fw.dropped().unwrap(), None);
    }
}
