//! Keeping the computer pointed at the resolver (BLOCKING.md §8.2, §8.3,
//! §11), the same on every OS. The platform's [`SystemDns`] and
//! [`DohFirewall`] only read and write settings.
//!
//! # The rules
//!
//! * **Only with a list and a listening resolver.** While there is no list,
//!   nothing is changed. While the resolver can't listen, the computer is
//!   put back on its own servers (it would otherwise have no DNS, or another
//!   program's) and that is `FilterOff { cause: resolver_down }`.
//! * **Originals first.** Before a target is pointed at the resolver, what
//!   it had is saved in [`DNS_STATE_FILE`]. The first original seen for a
//!   target is kept until it is restored, so re-applying after a change
//!   never saves the resolver, or someone's change, as the original.
//! * **Every target.** Every network service (every adapter, or the one
//!   NRPT rule) is pointed at the resolver, active or not, so a network that
//!   comes up later is already covered. A target that appears later (a new
//!   network service) is pointed at it quietly.
//! * **Re-applied once, then reported.** A target we pointed at the
//!   resolver that no longer points there is put back at once and quietly.
//!   If it happens again within [`DNS_CHANGE_WINDOW`] of the last re-apply,
//!   it is `FilterOff { cause: dns_changed }`, and still put back.
//! * **Encrypted DNS and other VPNs** can't be fixed by re-applying. They
//!   are reported (`encrypted_dns`, `other_vpn`) once the platform has said
//!   so on two checks at least [`OFF_CONFIRM_MS`] apart, so a network
//!   changing over doesn't raise an alert.
//! * **One cause, one signal** (ARCHITECTURE.md §3.7). Once the filter is
//!   reported off, nothing more is reported until it has been seen on
//!   again: for `dns_changed`, in place for [`DNS_CHANGE_WINDOW`] without a
//!   change; for the others, in place at a check.
//! * **The firewall** goes in with the DNS change and out with the restore.
//!   Rules found gone are put back. More drops than at the last check is a
//!   `DohDropped` context signal.
//! * **The hosts file**: a line giving a blocked name an address is a
//!   `HostsOverride` context signal, once until a check finds none. Lines
//!   that give a name a loopback or unspecified address (`0.0.0.0`,
//!   `127.0.0.1`, `::1`) block it, so they are not counted.
//! * **The cache** is flushed whenever the filter changes while the
//!   computer points at the resolver, and when it is first pointed there.

use super::resolver::ResolverState;
use super::Control;
use crate::state::{StateDir, StateError, DNS_STATE_FILE};
use faro_core::clock::Clock;
use faro_dnsfilter::{Filter, RESOLVER_ADDRS};
use faro_ipc::status::DnsReport;
use faro_platform::dns::{
    DnsError, DnsSetting, DnsSnapshot, DnsWatch, DohFirewall, FirewallState, SystemDns, DOH_PORTS,
};
use faro_proto::body::{FilterOffCause, TamperSignal};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch, Notify};

/// A second change within this long of a re-apply is reported
/// (BLOCKING.md §8.2: "reports if it was changed again within 10
/// minutes"). Also how long the DNS must stay in place before a reported
/// change counts as seen on again.
pub const DNS_CHANGE_WINDOW: Duration = Duration::from_secs(600);
/// Encrypted DNS and another VPN are reported only when seen on two
/// checks at least this far apart.
pub const OFF_CONFIRM_MS: u64 = 5_000;
/// After a change notification, wait this long for the system to settle
/// before checking.
const SETTLE: Duration = Duration::from_secs(1);
/// The version of [`SavedDns`].
const SAVED_VERSION: u32 = 1;

/// What [`DNS_STATE_FILE`] holds: what to put back.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedDns {
    pub v: u32,
    /// Each target's servers from before Faro, in the order they were
    /// first pointed at the resolver.
    pub originals: Vec<DnsSetting>,
    /// What the encrypted-DNS firewall needs to remove its rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall: Option<FirewallState>,
    /// The resolver addresses the targets were pointed at, to tell ours
    /// from someone else's at restore.
    #[serde(default)]
    pub resolver: Vec<IpAddr>,
}

impl SavedDns {
    fn original(&self, id: &str) -> Option<&DnsSetting> {
        self.originals.iter().find(|o| o.id == id)
    }
}

/// Whether `servers` is exactly the resolver's addresses, in any order.
fn is_ours(servers: &Option<Vec<IpAddr>>, resolver: &[IpAddr]) -> bool {
    match servers {
        Some(s) if !s.is_empty() && !resolver.is_empty() => {
            let a: BTreeSet<_> = s.iter().collect();
            let b: BTreeSet<_> = resolver.iter().collect();
            a == b
        }
        _ => false,
    }
}

/// Whether a target's servers are the resolver's: `resolver`, or (from a
/// file that doesn't say) only loopback addresses.
fn points_at_resolver(servers: &Option<Vec<IpAddr>>, resolver: &[IpAddr]) -> bool {
    is_ours(servers, resolver)
        || servers
            .as_ref()
            .is_some_and(|v| !v.is_empty() && v.iter().all(IpAddr::is_loopback))
}

/// The servers the system would use without Faro, in order: for each active
/// target, its original servers if it had some set, else what the network
/// supplies. Loopback and the resolver's own addresses are left out, so the
/// resolver never forwards to itself.
pub(crate) fn upstreams(
    snapshot: &DnsSnapshot,
    saved: &SavedDns,
    resolver: &[IpAddr],
) -> Vec<SocketAddr> {
    let mut candidates: Vec<IpAddr> = Vec::new();
    for t in snapshot.targets.iter().filter(|t| t.active) {
        let manual = match saved.original(&t.id) {
            Some(o) => o.servers.clone(),
            None if is_ours(&t.servers, resolver) => None,
            None => t.servers.clone(),
        };
        match manual {
            Some(list) if !list.is_empty() => candidates.extend(list),
            _ => candidates.extend(&t.automatic),
        }
    }
    let usable = |ip: &IpAddr| {
        // A link-local IPv6 server needs its interface, which an `IpAddr`
        // doesn't carry.
        let link_local_v6 = matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local());
        !(ip.is_loopback() || ip.is_unspecified() || link_local_v6 || resolver.contains(ip))
    };
    if !candidates.iter().any(usable) {
        if let Some(e) = &snapshot.effective {
            candidates.extend(e);
        }
    }
    let mut out: Vec<SocketAddr> = Vec::new();
    for ip in candidates.iter().filter(|ip| usable(ip)) {
        let a = SocketAddr::new(*ip, faro_dnsfilter::DNS_PORT);
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

/// Whether a hosts file gives a name the filter blocks an address that
/// isn't loopback or unspecified. Reads the text only; names nothing.
pub(crate) fn hosts_override(hosts: &str, filter: &Filter) -> bool {
    hosts.lines().any(|line| {
        let line = line.split('#').next().unwrap_or_default();
        let mut fields = line.split_whitespace();
        let Some(addr) = fields.next() else {
            return false;
        };
        let ip = addr.split('%').next().unwrap_or(addr);
        let Ok(ip) = ip.parse::<IpAddr>() else {
            return false;
        };
        if ip.is_loopback() || ip.is_unspecified() {
            return false;
        }
        fields.any(|name| filter.decide(name, 1).is_blocked())
    })
}

/// What the keeper needs.
pub(crate) struct KeeperParts {
    pub dns: Arc<dyn SystemDns>,
    pub firewall: Option<Arc<dyn DohFirewall>>,
    pub dir: StateDir,
}

/// One check's inputs.
pub(crate) struct Inputs<'a> {
    /// A list is in force.
    pub list: bool,
    /// The addresses the resolver listens on, or `None` while it can't.
    pub bound: Option<&'a [SocketAddr]>,
    pub filter: Option<&'a Filter>,
    /// The service clock's monotonic time.
    pub now_ms: u64,
}

/// One check's outputs.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Outputs {
    pub signals: Vec<TamperSignal>,
    /// The resolver's upstreams, if the system could be read.
    pub upstreams: Option<Vec<SocketAddr>>,
    /// The computer's lookups go through the resolver now: pointed at it,
    /// and not reported off ([`super::Layer1Sink::running`]).
    pub running: bool,
    /// Why the filter is off, while it has been reported off.
    pub off_cause: Option<FilterOffCause>,
    /// The filter was reported off and has now been seen on again: a
    /// `restored` event (PROTOCOL.md §3.7).
    pub restored: Option<FilterOffCause>,
}

/// The keeper's state between checks. See the module docs.
pub(crate) struct Keeper {
    dns: Arc<dyn SystemDns>,
    firewall: Option<Arc<dyn DohFirewall>>,
    dir: StateDir,
    saved: SavedDns,
    /// The computer points at the resolver (or did when last checked):
    /// [`DNS_STATE_FILE`] has originals.
    applied: bool,
    /// Times of quiet re-applies within [`DNS_CHANGE_WINDOW`].
    reapplied: Vec<u64>,
    /// The filter was reported off, and why. Cleared when seen on.
    off_reported: Option<FilterOffCause>,
    /// Since when the DNS has been in place without a change.
    in_place_since: Option<u64>,
    /// An `encrypted_dns` or `other_vpn` seen once, waiting to be confirmed.
    suspect: Option<(FilterOffCause, u64)>,
    hosts_reported: bool,
    doh_dropped: Option<u64>,
}

impl Keeper {
    /// Read [`DNS_STATE_FILE`]: a run that ended without restoring (a crash)
    /// left the originals there.
    pub fn load(p: KeeperParts) -> Self {
        let saved = match p.dir.read_json::<SavedDns>(DNS_STATE_FILE) {
            Ok(Some(s)) if s.v <= SAVED_VERSION => s,
            Ok(Some(s)) => {
                tracing::error!(
                    v = s.v,
                    "the saved DNS settings are from a newer Faro; keeping them"
                );
                s
            }
            Ok(None) => SavedDns::default(),
            Err(e) => {
                tracing::error!(error = %e, "the saved DNS settings are unreadable; the originals are lost");
                SavedDns::default()
            }
        };
        let applied = !saved.originals.is_empty();
        if applied {
            tracing::warn!(
                targets = saved.originals.len(),
                "the last run didn't restore the computer's DNS; picking up from there"
            );
        }
        Keeper {
            dns: p.dns,
            firewall: p.firewall,
            dir: p.dir,
            saved,
            applied,
            reapplied: Vec::new(),
            off_reported: None,
            in_place_since: None,
            suspect: None,
            hosts_reported: false,
            doh_dropped: None,
        }
    }

    pub fn applied(&self) -> bool {
        self.applied
    }

    pub fn watch(&self, changed: Arc<Notify>) -> Option<Box<dyn DnsWatch>> {
        match self.dns.watch(Arc::new(move || changed.notify_one())) {
            Ok(w) => Some(w),
            Err(e) => {
                tracing::warn!(error = %e, "no notification of DNS changes; checking every minute only");
                None
            }
        }
    }

    fn save(&self) -> Result<(), StateError> {
        self.dir.write_json(DNS_STATE_FILE, &self.saved)
    }

    fn report(&mut self, cause: FilterOffCause, out: &mut Outputs) {
        if self.off_reported.is_none() {
            tracing::warn!(?cause, "the DNS filter is off");
            out.signals.push(TamperSignal::FilterOff { cause });
            self.off_reported = Some(cause);
        }
    }

    /// One check. See the module docs.
    pub fn check(&mut self, inp: &Inputs<'_>) -> Outputs {
        let mut out = self.check_inner(inp);
        out.running = self.applied && self.off_reported.is_none();
        out.off_cause = self.off_reported;
        out
    }

    fn check_inner(&mut self, inp: &Inputs<'_>) -> Outputs {
        let mut out = Outputs::default();
        let snapshot = match self.dns.snapshot() {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "cannot read the system's DNS settings");
                return out;
            }
        };
        let resolver: Vec<IpAddr> = inp
            .bound
            .map(|b| b.iter().map(SocketAddr::ip).collect())
            .unwrap_or_default();
        let want = inp.list && !resolver.is_empty();
        if !want {
            if inp.list {
                self.report(FilterOffCause::ResolverDown, &mut out);
            }
            if self.applied {
                tracing::info!(list = inp.list, "putting the computer's DNS back");
                if let Err(e) = self.restore_with(Some(&snapshot)) {
                    tracing::error!(error = %e, "cannot restore the computer's DNS");
                }
            }
            out.upstreams = Some(upstreams(&snapshot, &self.saved, &resolver));
            return out;
        }

        let not_ours: Vec<&str> = snapshot
            .targets
            .iter()
            .filter(|t| !is_ours(&t.servers, &resolver))
            .map(|t| t.id.as_str())
            .collect();
        let (changed, new): (Vec<&str>, Vec<&str>) = if self.applied {
            not_ours
                .iter()
                .partition(|id| self.saved.original(id).is_some())
        } else {
            // Every target, even one already pointing at a loopback
            // resolver (its original is then lost, and taken as automatic).
            (
                Vec::new(),
                snapshot.targets.iter().map(|t| t.id.as_str()).collect(),
            )
        };
        let first = !self.applied;
        if first && upstreams(&snapshot, &self.saved, &resolver).is_empty() {
            // Nothing to forward to (offline, or servers we can't use):
            // pointing the computer here now would only break its DNS.
            tracing::info!(
                "no upstream DNS servers yet; not pointing the computer at the resolver"
            );
            out.upstreams = Some(Vec::new());
            return out;
        }
        if !new.is_empty() {
            if let Err(e) = self.point(&snapshot, &new, &resolver) {
                tracing::error!(error = %e, "cannot point the computer's DNS at the resolver");
                out.upstreams = Some(upstreams(&snapshot, &self.saved, &resolver));
                return out;
            }
            if first {
                tracing::info!(
                    targets = new.len(),
                    "the computer's DNS points at the resolver"
                );
                self.flush();
                self.in_place_since = Some(inp.now_ms);
            }
        }
        if first {
            if self.applied {
                self.firewall_up();
            }
            // Just pointed there: the snapshot is from before, so judge at
            // the next check.
            if let Some(f) = inp.filter {
                self.hosts_check(f, &mut out);
            }
            out.upstreams = Some(upstreams(&snapshot, &self.saved, &resolver));
            return out;
        }

        // Is it off, and why?
        let window = DNS_CHANGE_WINDOW.as_millis() as u64;
        self.reapplied
            .retain(|t| inp.now_ms.saturating_sub(*t) < window);
        let effective_elsewhere = changed.is_empty()
            && snapshot
                .effective
                .as_ref()
                .and_then(|e| e.first())
                .is_some_and(|ip| !resolver.contains(ip));
        let unfixable = if snapshot.encrypted_dns {
            Some(FilterOffCause::EncryptedDns)
        } else if snapshot.other_vpn || effective_elsewhere {
            Some(FilterOffCause::OtherVpn)
        } else {
            None
        };
        if !changed.is_empty() {
            let again = !self.reapplied.is_empty();
            if again || self.off_reported == Some(FilterOffCause::DnsChanged) {
                self.report(FilterOffCause::DnsChanged, &mut out);
            } else {
                tracing::info!(
                    targets = changed.len(),
                    "the computer's DNS was changed; putting the resolver back"
                );
            }
            if let Err(e) = self.point(&snapshot, &changed, &resolver) {
                tracing::error!(error = %e, "cannot point the computer's DNS back at the resolver");
            } else {
                self.flush();
            }
            self.reapplied.push(inp.now_ms);
            self.in_place_since = None;
        } else if let Some(cause) = unfixable {
            match self.suspect {
                Some((c, since)) if c == cause => {
                    if inp.now_ms.saturating_sub(since) >= OFF_CONFIRM_MS {
                        self.report(cause, &mut out);
                    }
                }
                _ => self.suspect = Some((cause, inp.now_ms)),
            }
            self.in_place_since = None;
        } else {
            self.suspect = None;
            let since = *self.in_place_since.get_or_insert(inp.now_ms);
            let seen_on = match self.off_reported {
                Some(FilterOffCause::DnsChanged) => {
                    inp.now_ms.saturating_sub(since) >= window && self.reapplied.is_empty()
                }
                Some(_) => true,
                None => false,
            };
            if seen_on {
                tracing::info!(was = ?self.off_reported, "the DNS filter is on again");
                out.restored = self.off_reported.take();
            }
        }
        self.firewall_check(&mut out);
        if let Some(f) = inp.filter {
            self.hosts_check(f, &mut out);
        }
        out.upstreams = Some(upstreams(&snapshot, &self.saved, &resolver));
        out
    }

    /// Save the originals of `ids` (unless already saved), then point them
    /// at the resolver.
    fn point(
        &mut self,
        snapshot: &DnsSnapshot,
        ids: &[&str],
        resolver: &[IpAddr],
    ) -> Result<(), DnsError> {
        let mut grew = false;
        for id in ids {
            if self.saved.original(id).is_some() {
                continue;
            }
            let Some(t) = snapshot.targets.iter().find(|t| t.id == *id) else {
                continue;
            };
            // A target already pointing at a loopback resolver (the file
            // was lost) had automatic servers, as far as we can tell.
            let servers = match &t.servers {
                Some(s) if s.iter().all(IpAddr::is_loopback) => None,
                s => s.clone(),
            };
            self.saved.originals.push(DnsSetting {
                id: t.id.clone(),
                servers,
            });
            grew = true;
        }
        if grew || self.saved.resolver != resolver {
            self.saved.v = SAVED_VERSION;
            self.saved.resolver = resolver.to_vec();
            self.save()
                .map_err(|e| DnsError::Os(format!("cannot save the original DNS settings: {e}")))?;
        }
        let settings: Vec<DnsSetting> = ids
            .iter()
            .map(|id| DnsSetting {
                id: (*id).to_owned(),
                servers: Some(resolver.to_vec()),
            })
            .collect();
        self.dns.set(&settings)?;
        self.applied = true;
        Ok(())
    }

    fn flush(&self) {
        if let Err(e) = self.dns.flush_cache() {
            tracing::warn!(error = %e, "cannot flush the DNS cache");
        }
    }

    /// The filter changed: flush the cache, if the computer points at the
    /// resolver.
    pub fn filter_changed(&self) {
        if self.applied {
            self.flush();
        }
    }

    fn firewall_up(&mut self) {
        let Some(fw) = self.firewall.clone() else {
            return;
        };
        // A token from a run that didn't clean up is released first.
        if let Some(old) = self.saved.firewall.take() {
            if let Err(e) = fw.remove(Some(&old)) {
                tracing::warn!(error = %e, "cannot remove the old encrypted-DNS firewall rules");
            }
        }
        match fw.install(RESOLVER_ADDRS, &DOH_PORTS) {
            Ok(state) => {
                self.saved.firewall = Some(state);
                self.doh_dropped = Some(0);
                if let Err(e) = self.save() {
                    tracing::error!(error = %e, "cannot save the firewall's state");
                }
            }
            Err(e) => tracing::error!(error = %e, "cannot add the encrypted-DNS firewall rules"),
        }
    }

    fn firewall_check(&mut self, out: &mut Outputs) {
        let Some(fw) = self.firewall.clone() else {
            return;
        };
        match fw.dropped() {
            Ok(None) => {
                tracing::warn!("the encrypted-DNS firewall rules are gone; adding them again");
                self.firewall_up();
            }
            Ok(Some(n)) => {
                if self.doh_dropped.is_some_and(|before| n > before) {
                    out.signals.push(TamperSignal::DohDropped);
                }
                self.doh_dropped = Some(n);
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot read the encrypted-DNS firewall's counters")
            }
        }
    }

    fn hosts_check(&mut self, filter: &Filter, out: &mut Outputs) {
        let found = match self.dns.hosts_file() {
            Ok(Some(text)) => hosts_override(&text, filter),
            Ok(None) => false,
            Err(e) => {
                tracing::warn!(error = %e, "cannot read the hosts file");
                return;
            }
        };
        if found && !self.hosts_reported {
            out.signals.push(TamperSignal::HostsOverride);
        }
        self.hosts_reported = found;
    }

    /// Put the originals back and remove the firewall rules (a clean stop).
    pub fn restore(&mut self) -> Result<(), DnsError> {
        let snapshot = self.dns.snapshot().ok();
        self.restore_with(snapshot.as_ref())
    }

    fn restore_with(&mut self, snapshot: Option<&DnsSnapshot>) -> Result<(), DnsError> {
        restore(&*self.dns, self.firewall.as_deref(), &self.saved, snapshot)?;
        self.saved = SavedDns::default();
        self.applied = false;
        self.reapplied.clear();
        self.in_place_since = None;
        self.suspect = None;
        self.doh_dropped = None;
        if let Err(e) = self.dir.remove(DNS_STATE_FILE) {
            tracing::warn!(error = %e, "cannot remove the saved DNS settings");
        }
        Ok(())
    }
}

/// Put `saved` back: each target that still points at the resolver (all of
/// them if the system can't be read) gets its original servers, the
/// firewall rules go, and the cache is flushed. A target someone else has
/// set since is left as they set it.
fn restore(
    dns: &dyn SystemDns,
    firewall: Option<&dyn DohFirewall>,
    saved: &SavedDns,
    snapshot: Option<&DnsSnapshot>,
) -> Result<(), DnsError> {
    let settings: Vec<DnsSetting> = saved
        .originals
        .iter()
        .filter(|o| match snapshot {
            None => true,
            Some(s) => s
                .targets
                .iter()
                .any(|t| t.id == o.id && points_at_resolver(&t.servers, &saved.resolver)),
        })
        .cloned()
        .collect();
    if !settings.is_empty() {
        dns.set(&settings)?;
    }
    if let Some(fw) = firewall {
        fw.remove(saved.firewall.as_ref())?;
    }
    if let Err(e) = dns.flush_cache() {
        tracing::warn!(error = %e, "cannot flush the DNS cache");
    }
    tracing::info!(
        targets = settings.len(),
        "the computer's DNS is back on its own servers"
    );
    Ok(())
}

/// `faro-service restore-dns`, for the uninstaller: put back what
/// [`DNS_STATE_FILE`] says and remove it, and remove the firewall rules
/// even without it. Returns whether there was anything to put back. The
/// service must have stopped (the caller holds the state lock).
pub fn restore_saved(
    dir: &StateDir,
    dns: &dyn SystemDns,
    firewall: Option<&dyn DohFirewall>,
) -> Result<bool, DnsError> {
    let saved = match dir.read_json::<SavedDns>(DNS_STATE_FILE) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "the saved DNS settings are unreadable");
            None
        }
    };
    let Some(saved) = saved else {
        if let Some(fw) = firewall {
            fw.remove(None)?;
        }
        return Ok(false);
    };
    let snapshot = dns.snapshot().ok();
    restore(dns, firewall, &saved, snapshot.as_ref())?;
    dir.remove(DNS_STATE_FILE)
        .map_err(|e| DnsError::Os(format!("cannot remove the saved DNS settings: {e}")))?;
    Ok(true)
}

/// What the keeper task talks to.
pub(crate) struct KeeperLinks {
    pub state: watch::Receiver<ResolverState>,
    pub upstreams: watch::Sender<Vec<SocketAddr>>,
    pub control: mpsc::Sender<Control>,
    pub clock: Arc<dyn Clock>,
    pub every: Duration,
    /// Set once the system is restored at stop, so the resolver may go.
    pub released: watch::Sender<bool>,
    /// Layer 2's bypass check, told whether layer 1 is running.
    pub sink: Arc<dyn super::Layer1Sink>,
    /// The service's status: `dns` says whether layer 1 runs, and why not.
    pub status: crate::runtime::status::StatusTx,
}

/// Run `keeper` until `stop`: check on every notification, every
/// `links.every`, and whenever the resolver's state changes; restore at the
/// end.
pub(crate) async fn run(keeper: Keeper, mut links: KeeperLinks, mut stop: watch::Receiver<bool>) {
    let keeper = Arc::new(Mutex::new(keeper));
    let changed = Arc::new(Notify::new());
    let _watch = lock(&keeper).watch(changed.clone());
    let mut ticker = tokio::time::interval(links.every);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // `true`: the signal's condition ended (`Control::Restored`).
    let mut pending: Vec<(bool, TamperSignal)> = Vec::new();
    let mut generation = links.state.borrow().generation;
    let mut running: Option<bool> = None;
    loop {
        enum Wake {
            Stop,
            Tick,
            Notified,
            State,
        }
        let wake = tokio::select! {
            r = stop.wait_for(|s| *s) => {
                drop(r);
                Wake::Stop
            }
            _ = ticker.tick() => Wake::Tick,
            _ = changed.notified() => Wake::Notified,
            r = links.state.changed() => if r.is_err() { Wake::Stop } else { Wake::State },
        };
        let filter_changed = match wake {
            Wake::Stop => break,
            Wake::Tick => false,
            Wake::Notified => {
                tokio::time::sleep(SETTLE).await;
                false
            }
            Wake::State => {
                let g = links.state.borrow().generation;
                std::mem::replace(&mut generation, g) != g
            }
        };
        let state = links.state.borrow().clone();
        if !state.ready {
            continue;
        }
        let now_ms = links.clock.mono_ms();
        let k = keeper.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut k = lock(&k);
            if filter_changed {
                k.filter_changed();
            }
            k.check(&Inputs {
                list: state.list,
                bound: state.bound.as_deref(),
                filter: state.filter.as_deref(),
                now_ms,
            })
        })
        .await
        .unwrap_or_default();
        if running != Some(out.running) {
            running = Some(out.running);
            links.sink.running(out.running);
        }
        publish(&links.status, out.running, out.off_cause);
        if let Some(up) = out.upstreams {
            links.upstreams.send_if_modified(|u| {
                let changed = *u != up;
                *u = up;
                changed
            });
        }
        pending.extend(out.signals.into_iter().map(|s| (false, s)));
        pending.extend(
            out.restored
                .map(|cause| (true, TamperSignal::FilterOff { cause })),
        );
        pending.retain(|(restored, s)| {
            let c = if *restored {
                Control::Restored(s.clone())
            } else {
                Control::Tamper(s.clone())
            };
            match links.control.try_send(c) {
                Ok(()) => false,
                Err(mpsc::error::TrySendError::Full(_)) => true,
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            }
        });
    }
    // Off before the computer is put back, so no bypass is raised for it.
    links.sink.running(false);
    publish(&links.status, false, None);
    let k = keeper.clone();
    let restored = tokio::task::spawn_blocking(move || {
        let mut k = lock(&k);
        if k.applied() {
            k.restore()
        } else {
            Ok(())
        }
    })
    .await;
    match restored {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::error!(error = %e, "cannot restore the computer's DNS at stop"),
        Err(e) => tracing::error!(error = %e, "the DNS restore failed"),
    }
    let _ = links.released.send(true);
}

/// Tell the status whether layer 1 runs and why it is off, waking
/// watchers only when that changed.
fn publish(
    status: &crate::runtime::status::StatusTx,
    running: bool,
    off_cause: Option<FilterOffCause>,
) {
    let now = DnsReport { running, off_cause };
    status.update_if(|s| {
        let changed = s.dns != now;
        s.dns = now;
        changed
    });
}

fn lock(k: &Mutex<Keeper>) -> std::sync::MutexGuard<'_, Keeper> {
    k.lock().unwrap_or_else(|e| e.into_inner())
}

impl Drop for Keeper {
    /// The service is going without a clean stop of the keeper task (an
    /// error before activation, a panic): put the computer back anyway. A
    /// crash or a kill never gets here, and leaves it pointed at the
    /// resolver until the service runs again (fail closed, spike K2).
    fn drop(&mut self) {
        if self.applied {
            if let Err(e) = self.restore() {
                tracing::error!(error = %e, "cannot restore the computer's DNS");
            }
        }
    }
}
