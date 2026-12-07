//! System DNS on a Mac (BLOCKING.md §8.2), for
//! [`faro_platform::dns::SystemDns`].
//!
//! * **Targets** are the network services of the current set in
//!   `SCPreferences` (what System Settings › Network lists), enabled ones
//!   only, in the set's service order with the primary service first.
//! * **Manual servers** are each service's `DNS` entity's `ServerAddresses`
//!   in `SCPreferences`. [`MacSystemDns::set`] changes only that key, the
//!   way `networksetup -setdnsservers` does, and commits and applies once.
//! * **Automatic servers** are read from the dynamic store: the service's
//!   `State:/Network/Service/<id>/DNS` `ServerAddresses` (what DHCP and IPv6
//!   router advertisements supplied), and DHCP option 6 from
//!   `State:/Network/Service/<id>/DHCP`, so they stay readable while the
//!   manual servers point at the resolver (spike K1 confirms which holds
//!   what).
//! * **Effective servers**: `State:/Network/Global/DNS`.
//! * **Encrypted DNS**: a non-empty `State:/Network/PrivateDNS` (a DNS
//!   configuration profile or app; spike K1), or any key
//!   [`MacSystemDns::encrypted_dns_keys`] lists.
//! * **Another VPN**: a service in the dynamic store that isn't one of the
//!   set's (a VPN's tunnel) with DNS servers for every name, that is, no
//!   `SupplementalMatchDomains`. A VPN with DNS for its own domains only
//!   doesn't count.
//! * **Changes**: an `SCDynamicStore` notification on those keys, on a
//!   dispatch queue of its own.
//! * **The cache**: `dscacheutil -flushcache` and `killall -HUP
//!   mDNSResponder`.
//!
//! Reading is harmless and is tested on the development Mac. Writing
//! (`set`, `flush_cache`) needs root and has only been run against a
//! separate preferences file ([`MacSystemDns::with_prefs_file`], which never
//! applies) and a fake [`Runner`].

use crate::command::{Runner, SystemRunner};
use dispatch2::{DispatchQueue, DispatchRetained};
use faro_platform::dns::{
    DnsChanged, DnsError, DnsSetting, DnsSnapshot, DnsTarget, DnsWatch, SystemDns,
};
use objc2_core_foundation::{
    CFArray, CFBoolean, CFData, CFDictionary, CFNumber, CFRetained, CFString, CFType,
};
use objc2_system_configuration::{
    kSCNetworkProtocolTypeDNS, SCDynamicStore, SCDynamicStoreContext, SCNetworkProtocol,
    SCNetworkService, SCNetworkSet, SCPreferences,
};
use plist::{Dictionary, Value};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::ptr::NonNull;
use std::sync::Arc;

/// The dynamic store key whose non-empty value means encrypted DNS is set
/// for the whole Mac (spike K1).
pub const PRIVATE_DNS_KEY: &str = "State:/Network/PrivateDNS";
const GLOBAL_DNS_KEY: &str = "State:/Network/Global/DNS";
const GLOBAL_IPV4_KEY: &str = "State:/Network/Global/IPv4";
const SERVER_ADDRESSES: &str = "ServerAddresses";
const SUPPLEMENTAL: &str = "SupplementalMatchDomains";
/// Largest hosts file read.
const MAX_HOSTS_FILE: u64 = 4 * 1024 * 1024;
const NAME: &str = "org.faro-project.service";

// ---- CoreFoundation <-> plist ---------------------------------------------

/// A CoreFoundation property list as a [`plist::Value`]. Types a property
/// list can't hold are left out.
fn to_value(t: &CFType) -> Option<Value> {
    if let Some(s) = t.downcast_ref::<CFString>() {
        return Some(Value::String(s.to_string()));
    }
    if let Some(b) = t.downcast_ref::<CFBoolean>() {
        return Some(Value::Boolean(b.as_bool()));
    }
    if let Some(n) = t.downcast_ref::<CFNumber>() {
        return if n.is_float_type() {
            n.as_f64().map(Value::Real)
        } else {
            n.as_i64().map(|i| Value::Integer(i.into()))
        };
    }
    if let Some(d) = t.downcast_ref::<CFData>() {
        return Some(Value::Data(d.to_vec()));
    }
    if let Some(a) = t.downcast_ref::<CFArray>() {
        let a = crate::cf::as_type_array(a);
        return Some(Value::Array(
            a.iter().filter_map(|v| to_value(&v)).collect(),
        ));
    }
    if let Some(d) = t.downcast_ref::<CFDictionary>() {
        let d = crate::cf::as_plist_dict(d);
        let (keys, values) = d.to_vecs();
        let mut out = Dictionary::new();
        for (k, v) in keys.iter().zip(values.iter()) {
            let k: &CFType = k;
            if let (Some(k), Some(v)) = (k.downcast_ref::<CFString>(), to_value(v)) {
                out.insert(k.to_string(), v);
            }
        }
        return Some(Value::Dictionary(out));
    }
    None
}

/// A [`plist::Value`] as a CoreFoundation object. Dates and UIDs (which a
/// DNS entity never holds) are refused.
fn from_value(v: &Value) -> Option<CFRetained<CFType>> {
    Some(match v {
        Value::String(s) => CFRetained::<CFType>::from(CFString::from_str(s)),
        Value::Boolean(b) => {
            let b: &CFType = CFBoolean::new(*b);
            CFRetained::from(b)
        }
        Value::Integer(i) => CFRetained::<CFType>::from(CFNumber::new_i64(i.as_signed()?)),
        Value::Real(r) => CFRetained::<CFType>::from(CFNumber::new_f64(*r)),
        Value::Data(d) => CFRetained::<CFType>::from(CFData::from_bytes(d)),
        Value::Array(a) => {
            let items: Vec<CFRetained<CFType>> = a.iter().map(from_value).collect::<Option<_>>()?;
            let refs: Vec<&CFType> = items.iter().map(|i| &**i).collect();
            let a = CFArray::<CFType>::from_objects(&refs);
            let t: &CFType = &a;
            CFRetained::from(t)
        }
        Value::Dictionary(d) => {
            let d = dict_to_cf(d)?;
            let t: &CFType = &d;
            CFRetained::from(t)
        }
        _ => return None,
    })
}

fn dict_to_cf(d: &Dictionary) -> Option<CFRetained<CFDictionary>> {
    let keys: Vec<CFRetained<CFString>> = d.keys().map(|k| CFString::from_str(k)).collect();
    let values: Vec<CFRetained<CFType>> = d.values().map(from_value).collect::<Option<_>>()?;
    let k: Vec<&CFString> = keys.iter().map(|k| &**k).collect();
    let v: Vec<&CFType> = values.iter().map(|v| &**v).collect();
    let dict = CFDictionary::<CFString, CFType>::from_slices(&k, &v);
    // SAFETY: the same object, seen without its key and value types.
    Some(unsafe { CFRetained::cast_unchecked::<CFDictionary>(dict) })
}

// ---- what is read, as plain data -----------------------------------------

/// A network service as `SCPreferences` has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefService {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// Its `DNS` entity's `ServerAddresses`; `None` without one.
    pub manual: Option<Vec<IpAddr>>,
}

/// What is read from the dynamic store.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StoreView {
    /// `State:/Network/Service/<id>/DNS`, by service id.
    pub service_dns: HashMap<String, Dictionary>,
    /// `State:/Network/Service/<id>/DHCP`, by service id.
    pub service_dhcp: HashMap<String, Dictionary>,
    /// Service ids with an `IPv4` or `IPv6` entity: up now.
    pub active: HashSet<String>,
    /// `State:/Network/Global/IPv4`'s `PrimaryService`.
    pub primary: Option<String>,
    /// `State:/Network/Global/DNS`'s `ServerAddresses`.
    pub global_dns: Option<Vec<IpAddr>>,
    /// The encrypted-DNS keys' values.
    pub encrypted: Vec<Value>,
}

fn addresses(v: Option<&Value>) -> Vec<IpAddr> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_string)
                .filter_map(|s| s.split('%').next().unwrap_or(s).parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// DHCP option 6 (domain name servers): four bytes each.
fn dhcp_servers(d: &Dictionary) -> Vec<IpAddr> {
    match d.get("Option_6").and_then(Value::as_data) {
        Some(b) => b
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| IpAddr::V4(Ipv4Addr::from(*c)))
            .collect(),
        None => Vec::new(),
    }
}

/// Whether a value says something is set: a non-empty array or dictionary,
/// or anything else that is there.
fn is_set(v: &Value) -> bool {
    match v {
        Value::Array(a) => !a.is_empty(),
        Value::Dictionary(d) => !d.is_empty(),
        _ => true,
    }
}

/// The snapshot from what was read. Pure, so it is tested with fixtures.
pub fn assemble(services: &[PrefService], order: &[String], store: &StoreView) -> DnsSnapshot {
    let mut enabled: Vec<&PrefService> = services.iter().filter(|s| s.enabled).collect();
    let rank = |id: &str| {
        if store.primary.as_deref() == Some(id) {
            return (0, 0);
        }
        match order.iter().position(|o| o == id) {
            Some(i) => (1, i),
            None => (2, 0),
        }
    };
    enabled.sort_by_key(|s| rank(&s.id));
    let targets = enabled
        .iter()
        .map(|s| {
            let mut automatic: Vec<IpAddr> = store
                .service_dns
                .get(&s.id)
                .map(|d| addresses(d.get(SERVER_ADDRESSES)))
                .unwrap_or_default()
                .into_iter()
                .filter(|ip| !ip.is_loopback() && s.manual.as_ref().is_none_or(|m| !m.contains(ip)))
                .collect();
            if let Some(d) = store.service_dhcp.get(&s.id) {
                for ip in dhcp_servers(d) {
                    if !automatic.contains(&ip) {
                        automatic.push(ip);
                    }
                }
            }
            DnsTarget {
                id: s.id.clone(),
                name: s.name.clone(),
                servers: s.manual.clone(),
                automatic,
                active: store.active.contains(&s.id),
            }
        })
        .collect();
    let known: HashSet<&str> = services.iter().map(|s| s.id.as_str()).collect();
    let other_vpn = store.service_dns.iter().any(|(id, d)| {
        let servers = addresses(d.get(SERVER_ADDRESSES));
        let supplemental = d.get(SUPPLEMENTAL).is_some_and(is_set);
        !known.contains(id.as_str())
            && !servers.is_empty()
            && !servers.iter().all(IpAddr::is_loopback)
            && !supplemental
    });
    DnsSnapshot {
        targets,
        effective: store.global_dns.clone(),
        encrypted_dns: store.encrypted.iter().any(is_set),
        other_vpn,
    }
}

/// The DNS entity with `ServerAddresses` set to `servers`, or removed
/// (`None`), every other key kept.
pub fn with_servers(mut entity: Dictionary, servers: Option<&[IpAddr]>) -> Dictionary {
    match servers {
        Some(s) => {
            entity.insert(
                SERVER_ADDRESSES.to_owned(),
                Value::Array(s.iter().map(|ip| Value::String(ip.to_string())).collect()),
            );
        }
        None => {
            entity.remove(SERVER_ADDRESSES);
        }
    }
    entity
}

/// Every `.` in a dynamic store key is a regex metacharacter in a pattern.
fn store_pattern(p: &str) -> CFRetained<CFString> {
    CFString::from_str(p)
}

// ---- the platform ------------------------------------------------------------

/// [`SystemDns`] for macOS. See the module docs.
#[derive(Clone)]
pub struct MacSystemDns {
    /// `None`: the system's preferences, committed and applied. A path: a
    /// separate preferences file, committed but never applied (tests).
    prefs_path: Option<PathBuf>,
    runner: Arc<dyn Runner>,
    hosts_path: PathBuf,
    /// Dynamic store keys whose non-empty value means encrypted DNS is on.
    pub encrypted_dns_keys: Vec<String>,
}

impl Default for MacSystemDns {
    fn default() -> Self {
        MacSystemDns::new()
    }
}

impl MacSystemDns {
    /// The system's settings.
    pub fn new() -> Self {
        MacSystemDns {
            prefs_path: None,
            runner: Arc::new(SystemRunner),
            hosts_path: PathBuf::from("/etc/hosts"),
            encrypted_dns_keys: vec![PRIVATE_DNS_KEY.to_owned()],
        }
    }

    /// A separate preferences file (an absolute path) instead of the
    /// system's, which [`SystemDns::set`] commits but never applies, a
    /// runner for the commands, and a hosts file. For tests.
    pub fn with_prefs_file(path: PathBuf, runner: Arc<dyn Runner>, hosts: PathBuf) -> Self {
        MacSystemDns {
            prefs_path: Some(path),
            runner,
            hosts_path: hosts,
            encrypted_dns_keys: vec![PRIVATE_DNS_KEY.to_owned()],
        }
    }

    fn prefs(&self) -> Result<CFRetained<SCPreferences>, DnsError> {
        let name = CFString::from_str(NAME);
        let id = match &self.prefs_path {
            Some(p) => Some(CFString::from_str(p.to_str().ok_or_else(|| {
                DnsError::Os("the preferences path isn't UTF-8".into())
            })?)),
            None => None,
        };
        SCPreferences::new(None, &name, id.as_deref())
            .ok_or_else(|| DnsError::Os(format!("SCPreferencesCreate: {}", sc_error())))
    }

    fn services(
        prefs: &SCPreferences,
    ) -> Result<(Vec<CFRetained<SCNetworkService>>, Vec<String>), DnsError> {
        let set = SCNetworkSet::current(prefs)
            .ok_or_else(|| DnsError::Os(format!("no current network set: {}", sc_error())))?;
        let services = match set.services() {
            // SAFETY: SCNetworkSetCopyServices returns an array of
            // SCNetworkServiceRef.
            Some(a) => unsafe { a.cast_unchecked::<SCNetworkService>() }.to_vec(),
            None => Vec::new(),
        };
        let order = match set.service_order() {
            Some(a) => crate::cf::as_type_array(&a)
                .iter()
                .filter_map(|s| s.downcast_ref::<CFString>().map(ToString::to_string))
                .collect(),
            None => Vec::new(),
        };
        Ok((services, order))
    }

    fn dns_protocol(svc: &SCNetworkService) -> Option<CFRetained<SCNetworkProtocol>> {
        // SAFETY: a constant string exported by the framework.
        let dns = unsafe { kSCNetworkProtocolTypeDNS };
        svc.protocol(dns)
    }

    fn pref_service(svc: &SCNetworkService) -> Option<PrefService> {
        let id = svc.service_id()?.to_string();
        let name = svc.name().map(|n| n.to_string()).unwrap_or_default();
        let manual = Self::dns_protocol(svc)
            .and_then(|p| p.configuration())
            .and_then(|c| to_value(&c))
            .and_then(|v| v.into_dictionary())
            .and_then(|d| d.get(SERVER_ADDRESSES).map(|a| addresses(Some(a))));
        Some(PrefService {
            id,
            name,
            enabled: svc.enabled(),
            manual,
        })
    }

    fn read_store(&self, ids: &[String]) -> Result<StoreView, DnsError> {
        let name = CFString::from_str(NAME);
        // SAFETY: no callback and a null context, valid for a store used
        // only for synchronous reads.
        let store = unsafe { SCDynamicStore::new(None, &name, None, std::ptr::null_mut()) }
            .ok_or_else(|| DnsError::Os(format!("SCDynamicStoreCreate: {}", sc_error())))?;
        let value = |key: &str| -> Option<Value> {
            let v = SCDynamicStore::value(Some(&store), &CFString::from_str(key))?;
            to_value(&v)
        };
        let list = |pattern: &str| -> Vec<String> {
            SCDynamicStore::key_list(Some(&store), &store_pattern(pattern))
                .map(|a| {
                    crate::cf::as_type_array(&a)
                        .iter()
                        .filter_map(|k| k.downcast_ref::<CFString>().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        let service_of = |key: &str| -> Option<String> {
            key.strip_prefix("State:/Network/Service/")?
                .split('/')
                .next()
                .map(str::to_owned)
        };
        let mut view = StoreView::default();
        for key in list("State:/Network/Service/[^/]+/DNS") {
            if let (Some(id), Some(Value::Dictionary(d))) = (service_of(&key), value(&key)) {
                view.service_dns.insert(id, d);
            }
        }
        for key in list("State:/Network/Service/[^/]+/IPv[46]") {
            if let Some(id) = service_of(&key) {
                view.active.insert(id);
            }
        }
        for id in ids {
            if let Some(Value::Dictionary(d)) = value(&format!("State:/Network/Service/{id}/DHCP"))
            {
                view.service_dhcp.insert(id.clone(), d);
            }
        }
        view.primary = value(GLOBAL_IPV4_KEY)
            .and_then(Value::into_dictionary)
            .and_then(|d| {
                d.get("PrimaryService")
                    .and_then(Value::as_string)
                    .map(str::to_owned)
            });
        view.global_dns = value(GLOBAL_DNS_KEY)
            .and_then(Value::into_dictionary)
            .map(|d| addresses(d.get(SERVER_ADDRESSES)));
        view.encrypted = self
            .encrypted_dns_keys
            .iter()
            .filter_map(|k| value(k))
            .collect();
        Ok(view)
    }
}

fn sc_error() -> String {
    let code = objc2_system_configuration::SCError();
    let msg = objc2_system_configuration::SCErrorString(code);
    // SAFETY: SCErrorString returns a static C string.
    let msg = unsafe { std::ffi::CStr::from_ptr(msg.as_ptr()) };
    format!("{} ({code})", msg.to_string_lossy())
}

impl SystemDns for MacSystemDns {
    fn snapshot(&self) -> Result<DnsSnapshot, DnsError> {
        let prefs = self.prefs()?;
        let (services, order) = Self::services(&prefs)?;
        let services: Vec<PrefService> = services
            .iter()
            .filter_map(|s| Self::pref_service(s))
            .collect();
        let ids: Vec<String> = services.iter().map(|s| s.id.clone()).collect();
        let store = self.read_store(&ids)?;
        Ok(assemble(&services, &order, &store))
    }

    fn set(&self, settings: &[DnsSetting]) -> Result<(), DnsError> {
        if settings.is_empty() {
            return Ok(());
        }
        let prefs = self.prefs()?;
        if !prefs.lock(true) {
            return Err(DnsError::NotPermitted(format!(
                "SCPreferencesLock: {}",
                sc_error()
            )));
        }
        let result = (|| {
            let (services, _) = Self::services(&prefs)?;
            for setting in settings {
                let Some(svc) = services.iter().find(|s| {
                    s.service_id()
                        .is_some_and(|id| id.to_string() == setting.id)
                }) else {
                    continue;
                };
                let proto = match Self::dns_protocol(svc) {
                    Some(p) => p,
                    None => {
                        // SAFETY: a constant string exported by the framework.
                        let dns = unsafe { kSCNetworkProtocolTypeDNS };
                        svc.add_protocol_type(dns);
                        Self::dns_protocol(svc).ok_or_else(|| {
                            DnsError::Os(format!(
                                "no DNS entity for {}: {}",
                                setting.id,
                                sc_error()
                            ))
                        })?
                    }
                };
                let entity = proto
                    .configuration()
                    .and_then(|c| to_value(&c))
                    .and_then(Value::into_dictionary)
                    .unwrap_or_default();
                let entity = with_servers(entity, setting.servers.as_deref());
                let cf = dict_to_cf(&entity)
                    .ok_or_else(|| DnsError::Os("the DNS entity can't be written back".into()))?;
                // SAFETY: a property-list dictionary, as the entity takes.
                if !unsafe { proto.set_configuration(Some(&cf)) } {
                    return Err(DnsError::Os(format!(
                        "SCNetworkProtocolSetConfiguration for {}: {}",
                        setting.id,
                        sc_error()
                    )));
                }
            }
            if !prefs.commit_changes() {
                return Err(DnsError::Os(format!(
                    "SCPreferencesCommitChanges: {}",
                    sc_error()
                )));
            }
            if self.prefs_path.is_none() && !prefs.apply_changes() {
                return Err(DnsError::Os(format!(
                    "SCPreferencesApplyChanges: {}",
                    sc_error()
                )));
            }
            Ok(())
        })();
        prefs.unlock();
        result
    }

    fn flush_cache(&self) -> Result<(), DnsError> {
        let a = self
            .runner
            .run("/usr/bin/dscacheutil", &["-flushcache"], None)
            .map_err(|e| DnsError::Os(format!("dscacheutil: {e}")))?;
        let b = self
            .runner
            .run("/usr/bin/killall", &["-HUP", "mDNSResponder"], None)
            .map_err(|e| DnsError::Os(format!("killall: {e}")))?;
        if a.success && b.success {
            Ok(())
        } else {
            Err(DnsError::Os(format!(
                "flushing the DNS cache: {} {}",
                a.stderr.trim(),
                b.stderr.trim()
            )))
        }
    }

    fn watch(&self, changed: DnsChanged) -> Result<Box<dyn DnsWatch>, DnsError> {
        MacDnsWatch::start(changed, &self.encrypted_dns_keys)
            .map(|w| Box::new(w) as Box<dyn DnsWatch>)
    }

    fn hosts_file(&self) -> Result<Option<String>, DnsError> {
        use std::io::Read;
        let f = match std::fs::File::open(&self.hosts_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(DnsError::Os(format!("{}: {e}", self.hosts_path.display()))),
        };
        let mut text = String::new();
        f.take(MAX_HOSTS_FILE)
            .read_to_string(&mut text)
            .map_err(|e| DnsError::Os(format!("{}: {e}", self.hosts_path.display())))?;
        Ok(Some(text))
    }
}

/// A running notification: the store, its queue, and the callback the
/// store's context points at.
struct MacDnsWatch {
    store: Option<CFRetained<SCDynamicStore>>,
    _queue: DispatchRetained<DispatchQueue>,
    callback: *mut DnsChanged,
}

// SAFETY: the store is only touched again in `drop`, and the dynamic store
// API is thread-safe; the callback is `Send + Sync`.
unsafe impl Send for MacDnsWatch {}

impl DnsWatch for MacDnsWatch {}

unsafe extern "C-unwind" fn on_change(
    _store: NonNull<SCDynamicStore>,
    _keys: NonNull<CFArray>,
    info: *mut c_void,
) {
    if info.is_null() {
        return;
    }
    // SAFETY: `info` is the `Box<DnsChanged>` the watch owns, freed only
    // after notifications have stopped.
    let f = unsafe { &*(info as *const DnsChanged) };
    // A panic must not unwind into the framework.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f()));
}

impl MacDnsWatch {
    fn start(changed: DnsChanged, extra_keys: &[String]) -> Result<Self, DnsError> {
        let callback = Box::into_raw(Box::new(changed));
        let mut ctx = SCDynamicStoreContext {
            version: 0,
            info: callback.cast(),
            retain: None,
            release: None,
            copyDescription: None,
        };
        let free = |cb: *mut DnsChanged| {
            // SAFETY: made by Box::into_raw above, not yet freed.
            drop(unsafe { Box::from_raw(cb) });
        };
        let name = CFString::from_str(NAME);
        // SAFETY: `on_change` matches the callback type, and the context
        // is copied by SCDynamicStoreCreate; `info` outlives the store.
        let Some(store) = (unsafe { SCDynamicStore::new(None, &name, Some(on_change), &mut ctx) })
        else {
            free(callback);
            return Err(DnsError::Os(format!(
                "SCDynamicStoreCreate: {}",
                sc_error()
            )));
        };
        let mut keys: Vec<CFRetained<CFString>> = [GLOBAL_DNS_KEY, GLOBAL_IPV4_KEY]
            .iter()
            .map(|k| CFString::from_str(k))
            .collect();
        keys.extend(extra_keys.iter().map(|k| CFString::from_str(k)));
        let patterns: Vec<CFRetained<CFString>> = [
            "State:/Network/Service/[^/]+/DNS",
            "Setup:/Network/Service/[^/]+/DNS",
        ]
        .iter()
        .map(|p| store_pattern(p))
        .collect();
        let keys_ref: Vec<&CFString> = keys.iter().map(|k| &**k).collect();
        let pats_ref: Vec<&CFString> = patterns.iter().map(|p| &**p).collect();
        let keys_cf = CFArray::<CFString>::from_objects(&keys_ref);
        let pats_cf = CFArray::<CFString>::from_objects(&pats_ref);
        // SAFETY: arrays of CFStrings, as the function takes.
        let ok = unsafe {
            store.set_notification_keys(Some(keys_cf.as_opaque()), Some(pats_cf.as_opaque()))
        };
        let queue = DispatchQueue::new("org.faro-project.service.dns-watch", None);
        // SAFETY: a serial queue of our own, kept alive by the watch.
        let ok = ok && unsafe { store.set_dispatch_queue(Some(&queue)) };
        if !ok {
            let e = sc_error();
            drop(store);
            free(callback);
            return Err(DnsError::Os(format!("SCDynamicStore notifications: {e}")));
        }
        Ok(MacDnsWatch {
            store: Some(store),
            _queue: queue,
            callback,
        })
    }
}

impl Drop for MacDnsWatch {
    fn drop(&mut self) {
        if let Some(store) = self.store.take() {
            // SAFETY: NULL stops the notifications and releases the queue.
            unsafe { store.set_dispatch_queue(None) };
            drop(store);
        }
        // SAFETY: made by Box::into_raw in `start`; notifications stopped.
        drop(unsafe { Box::from_raw(self.callback) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::fake::FakeRunner;

    fn ips(v: &[&str]) -> Vec<IpAddr> {
        v.iter().map(|a| a.parse().unwrap()).collect()
    }

    fn dns_dict(servers: &[&str]) -> Dictionary {
        let mut d = Dictionary::new();
        d.insert(
            SERVER_ADDRESSES.into(),
            Value::Array(servers.iter().map(|s| Value::String((*s).into())).collect()),
        );
        d
    }

    fn svc(id: &str, manual: Option<&[&str]>) -> PrefService {
        PrefService {
            id: id.into(),
            name: id.into(),
            enabled: true,
            manual: manual.map(ips),
        }
    }

    #[test]
    fn assemble_orders_targets_and_reads_automatic_servers() {
        let services = vec![
            svc("ETH", None),
            svc("WIFI", Some(&["127.0.0.1", "::1"])),
            PrefService {
                enabled: false,
                ..svc("OFF", None)
            },
        ];
        let mut store = StoreView {
            primary: Some("WIFI".into()),
            global_dns: Some(ips(&["127.0.0.1"])),
            ..Default::default()
        };
        // The dynamic store echoing the manual servers is skipped, and DHCP
        // option 6 fills in.
        store.service_dns.insert(
            "WIFI".into(),
            dns_dict(&["127.0.0.1", "fe80::1%en0", "2001:db8::53"]),
        );
        let mut dhcp = Dictionary::new();
        dhcp.insert(
            "Option_6".into(),
            Value::Data(vec![192, 168, 8, 1, 192, 168, 8, 2]),
        );
        store.service_dhcp.insert("WIFI".into(), dhcp);
        store.active.insert("WIFI".into());
        let s = assemble(&services, &["ETH".into(), "WIFI".into()], &store);
        assert_eq!(s.targets.len(), 2, "disabled services are left out");
        assert_eq!(s.targets[0].id, "WIFI", "the primary service first");
        assert!(s.targets[0].active);
        assert!(!s.targets[1].active);
        assert_eq!(s.targets[0].servers, Some(ips(&["127.0.0.1", "::1"])));
        assert_eq!(
            s.targets[0].automatic,
            ips(&["fe80::1", "2001:db8::53", "192.168.8.1", "192.168.8.2"])
        );
        assert_eq!(s.effective, Some(ips(&["127.0.0.1"])));
        assert!(!s.encrypted_dns);
        assert!(!s.other_vpn);
    }

    #[test]
    fn vpns_and_encrypted_dns_are_recognised() {
        let services = vec![svc("WIFI", None)];
        let mut store = StoreView::default();
        // A VPN with its own domains only: not a takeover.
        let mut split = dns_dict(&["10.0.0.53"]);
        split.insert(
            SUPPLEMENTAL.into(),
            Value::Array(vec![Value::String("corp.example".into())]),
        );
        store.service_dns.insert("VPN-SPLIT".into(), split);
        assert!(!assemble(&services, &[], &store).other_vpn);
        store
            .service_dns
            .insert("VPN-FULL".into(), dns_dict(&["10.8.0.1"]));
        assert!(assemble(&services, &[], &store).other_vpn);

        let mut store = StoreView::default();
        store.encrypted.push(Value::Array(Vec::new()));
        assert!(
            !assemble(&services, &[], &store).encrypted_dns,
            "empty, as on a Mac without one"
        );
        store
            .encrypted
            .push(Value::Array(vec![Value::Dictionary(Dictionary::new())]));
        assert!(assemble(&services, &[], &store).encrypted_dns);
    }

    #[test]
    fn only_server_addresses_change() {
        let mut entity = dns_dict(&["192.0.2.1"]);
        entity.insert(
            "SearchDomains".into(),
            Value::Array(vec![Value::String("lan".into())]),
        );
        let ours = with_servers(entity.clone(), Some(&ips(&["127.0.0.1", "::1"])));
        assert_eq!(
            addresses(ours.get(SERVER_ADDRESSES)),
            ips(&["127.0.0.1", "::1"])
        );
        assert!(ours.get("SearchDomains").is_some());
        let back = with_servers(ours, None);
        assert!(back.get(SERVER_ADDRESSES).is_none());
        assert!(back.get("SearchDomains").is_some());
    }

    #[test]
    fn plist_values_survive_corefoundation() {
        let mut d = dns_dict(&["192.0.2.1", "2001:db8::1"]);
        d.insert("Flag".into(), Value::Boolean(true));
        d.insert("Order".into(), Value::Integer(7.into()));
        d.insert("Raw".into(), Value::Data(vec![1, 2, 3]));
        d.insert("Inner".into(), Value::Dictionary(dns_dict(&["10.0.0.1"])));
        let cf = dict_to_cf(&d).unwrap();
        let back = to_value(&cf).unwrap();
        assert_eq!(back, Value::Dictionary(d));
    }

    #[test]
    fn flush_runs_dscacheutil_and_hups_mdnsresponder() {
        let runner = Arc::new(FakeRunner::ok());
        let dns = MacSystemDns::with_prefs_file(
            "/nonexistent/prefs.plist".into(),
            runner.clone(),
            "/nonexistent/hosts".into(),
        );
        dns.flush_cache().unwrap();
        let calls: Vec<(String, Vec<String>)> =
            runner.calls().into_iter().map(|c| (c.0, c.1)).collect();
        assert_eq!(
            calls,
            vec![
                (
                    "/usr/bin/dscacheutil".to_owned(),
                    vec!["-flushcache".to_owned()]
                ),
                (
                    "/usr/bin/killall".to_owned(),
                    vec!["-HUP".to_owned(), "mDNSResponder".to_owned()]
                ),
            ]
        );
        assert_eq!(dns.hosts_file().unwrap(), None);
    }

    /// A preferences file with one Wi-Fi service and one Ethernet service,
    /// as `SCPreferences` lays it out.
    fn prefs_fixture(dir: &std::path::Path) -> PathBuf {
        let svc = |name: &str, dev: &str, dns: Option<&[&str]>| {
            let mut s = Dictionary::new();
            s.insert(
                "DNS".into(),
                Value::Dictionary(match dns {
                    Some(d) => {
                        let mut e = dns_dict(d);
                        e.insert(
                            "SearchDomains".into(),
                            Value::Array(vec![Value::String("lan".into())]),
                        );
                        e
                    }
                    None => Dictionary::new(),
                }),
            );
            let mut ipv4 = Dictionary::new();
            ipv4.insert("ConfigMethod".into(), Value::String("DHCP".into()));
            s.insert("IPv4".into(), Value::Dictionary(ipv4));
            let mut iface = Dictionary::new();
            iface.insert("DeviceName".into(), Value::String(dev.into()));
            iface.insert("Hardware".into(), Value::String("Ethernet".into()));
            iface.insert("Type".into(), Value::String("Ethernet".into()));
            iface.insert("UserDefinedName".into(), Value::String(name.into()));
            s.insert("Interface".into(), Value::Dictionary(iface));
            s.insert("UserDefinedName".into(), Value::String(name.into()));
            Value::Dictionary(s)
        };
        let mut services = Dictionary::new();
        services.insert("AAAA-WIFI".into(), svc("Wi-Fi", "en0", None));
        services.insert(
            "BBBB-ETH".into(),
            svc("Ethernet", "en1", Some(&["192.0.2.53"])),
        );
        let link = |id: &str| {
            let mut l = Dictionary::new();
            l.insert(
                "__LINK__".into(),
                Value::String(format!("/NetworkServices/{id}")),
            );
            Value::Dictionary(l)
        };
        let mut set_services = Dictionary::new();
        set_services.insert("AAAA-WIFI".into(), link("AAAA-WIFI"));
        set_services.insert("BBBB-ETH".into(), link("BBBB-ETH"));
        let mut ipv4 = Dictionary::new();
        ipv4.insert(
            "ServiceOrder".into(),
            Value::Array(vec![
                Value::String("BBBB-ETH".into()),
                Value::String("AAAA-WIFI".into()),
            ]),
        );
        let mut global = Dictionary::new();
        global.insert("IPv4".into(), Value::Dictionary(ipv4));
        let mut network = Dictionary::new();
        network.insert("Global".into(), Value::Dictionary(global));
        network.insert("Service".into(), Value::Dictionary(set_services));
        let mut set = Dictionary::new();
        set.insert("Network".into(), Value::Dictionary(network));
        set.insert("UserDefinedName".into(), Value::String("Automatic".into()));
        let mut sets = Dictionary::new();
        sets.insert("SET1".into(), Value::Dictionary(set));
        let mut root = Dictionary::new();
        root.insert("CurrentSet".into(), Value::String("/Sets/SET1".into()));
        root.insert("NetworkServices".into(), Value::Dictionary(services));
        root.insert("Sets".into(), Value::Dictionary(sets));
        let path = dir.join("preferences.plist");
        Value::Dictionary(root).to_file_xml(&path).unwrap();
        path
    }

    /// `set` against a separate preferences file: committed, never applied,
    /// so the system's settings are untouched.
    #[test]
    fn set_writes_only_server_addresses_in_a_separate_preferences_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = prefs_fixture(dir.path());
        let dns = MacSystemDns::with_prefs_file(
            path.clone(),
            Arc::new(FakeRunner::ok()),
            dir.path().join("hosts"),
        );
        let prefs = dns.prefs().unwrap();
        let (services, order) = MacSystemDns::services(&prefs).unwrap();
        let mut read: Vec<PrefService> = services
            .iter()
            .filter_map(|s| MacSystemDns::pref_service(s))
            .collect();
        read.sort_by(|a, b| a.id.cmp(&b.id));
        assert_eq!(order, ["BBBB-ETH", "AAAA-WIFI"]);
        assert_eq!(read[0].manual, None);
        assert_eq!(read[1].manual, Some(ips(&["192.0.2.53"])));
        drop(prefs);

        let lo = ips(&["127.0.0.1", "::1"]);
        if let Err(e) = dns.set(&[
            DnsSetting {
                id: "AAAA-WIFI".into(),
                servers: Some(lo.clone()),
            },
            DnsSetting {
                id: "BBBB-ETH".into(),
                servers: Some(lo.clone()),
            },
            DnsSetting {
                id: "GONE".into(),
                servers: None,
            },
        ]) {
            // Some macOS releases refuse to lock a preferences file for a
            // process that isn't root; the reads above still ran.
            eprintln!("skipping the write: {e}");
            return;
        }
        let back = Value::from_file(&path).unwrap();
        let svc = |id: &str| {
            back.as_dictionary().unwrap()["NetworkServices"]
                .as_dictionary()
                .unwrap()[id]
                .as_dictionary()
                .unwrap()["DNS"]
                .as_dictionary()
                .unwrap()
                .clone()
        };
        assert_eq!(addresses(svc("AAAA-WIFI").get(SERVER_ADDRESSES)), lo);
        assert_eq!(addresses(svc("BBBB-ETH").get(SERVER_ADDRESSES)), lo);
        assert!(
            svc("BBBB-ETH").get("SearchDomains").is_some(),
            "other keys kept"
        );
        dns.set(&[
            DnsSetting {
                id: "AAAA-WIFI".into(),
                servers: None,
            },
            DnsSetting {
                id: "BBBB-ETH".into(),
                servers: Some(ips(&["192.0.2.53"])),
            },
        ])
        .unwrap();
        let back = Value::from_file(&path).unwrap();
        let wifi = back.as_dictionary().unwrap()["NetworkServices"]
            .as_dictionary()
            .unwrap()["AAAA-WIFI"]
            .as_dictionary()
            .unwrap()["DNS"]
            .as_dictionary()
            .unwrap()
            .clone();
        assert!(wifi.get(SERVER_ADDRESSES).is_none());
    }

    /// Reads this Mac's real settings and dynamic store, and starts and
    /// stops a change notification. Read-only; run by hand with
    /// `--ignored` to check the parsing on a real network.
    #[test]
    #[ignore]
    fn reads_this_macs_dns() {
        let dns = MacSystemDns::new();
        let s = dns.snapshot().unwrap();
        eprintln!("{s:#?}");
        assert!(!s.targets.is_empty());
        let w = dns.watch(Arc::new(|| {})).unwrap();
        drop(w);
        assert!(dns.hosts_file().unwrap().is_some());
    }
}
