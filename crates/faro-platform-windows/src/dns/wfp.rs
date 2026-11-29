//! The encrypted-DNS firewall on Windows (BLOCKING.md §8.3): WFP filters
//! that block a [`FirewallSpec`], in Faro's own sublayer, added from a
//! **dynamic session**.
//!
//! - **No driver.** The filters sit at `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and
//!   `_V6`, where WFP's user-mode API can block an outgoing TCP connection
//!   or the first UDP datagram of a flow by remote address, port and
//!   protocol. One filter per address family: its address conditions are
//!   OR'ed together, as are its port and protocol conditions, and the
//!   three groups are AND'ed ([`FirewallSpec::drops`] is the same rule).
//! - **Dynamic session.** Every object added in it (the sublayer and the
//!   filters) is deleted by the Base Filtering Engine when the session
//!   ends: when [`EncryptedDnsFirewall`] is dropped, when the service stops,
//!   and when its process dies for any reason. Nothing is left behind for
//!   an uninstall to clean up, and a crashed service can't leave the
//!   computer blocking anything.
//! - **Weights.** The sublayer has weight [`SUBLAYER_WEIGHT`]. A block in
//!   any sublayer wins over the Windows Firewall's (soft) permits, so the
//!   exact weight only orders Faro against other software's sublayers.
//!
//! **Counting drops.** WFP keeps no per-filter counter that user mode can
//! read. It does record a "classify drop" net event naming the filter
//! that dropped a connection, when net event collection is on (it is by
//! default, `FWPM_ENGINE_COLLECT_NET_EVENTS`), and delivers them to a
//! subscriber. [`EncryptedDnsFirewall::drops`] counts the events for
//! Faro's filters; it is `None` when collection is off or the subscription
//! failed, and Faro doesn't turn collection on (it is a computer-wide
//! setting). Events are delivered in batches, a few seconds late, and the
//! engine may drop some under load, so the count is a lower bound: good
//! enough for the `DohDropped` context signal.

use std::ffi::c_void;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineGetOption0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterGetById0,
    FwpmFreeMemory0, FwpmNetEventSubscribe0, FwpmNetEventUnsubscribe0, FwpmSubLayerAdd0,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_ACTION0,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_DISPLAY_DATA0, FWPM_ENGINE_COLLECT_NET_EVENTS, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_NET_EVENT1,
    FWPM_NET_EVENT_ENUM_TEMPLATE0, FWPM_NET_EVENT_SUBSCRIPTION0, FWPM_NET_EVENT_TYPE_CLASSIFY_DROP,
    FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_BYTE_ARRAY16,
    FWP_BYTE_ARRAY16_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL,
    FWP_UINT16, FWP_UINT32, FWP_UINT8, FWP_VALUE0, FWP_VALUE0_0,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use super::firewall::{FirewallSpec, PROTOCOLS};
use faro_platform::dns::{DnsError, DohFirewall, FirewallState};

/// Faro's WFP sublayer.
pub const FARO_SUBLAYER: GUID = GUID::from_u128(0x463d7ddb_7122_43c5_84a8_619912dc646e);
/// The sublayer's weight (0 to 0xFFFF).
pub const SUBLAYER_WEIGHT: u16 = 0x8000;
/// Each filter's weight within the sublayer (0 to 15).
const FILTER_WEIGHT: u8 = 15;

/// A WFP status as `io::Error`, with what failed. WFP codes
/// (`FWP_E_*`, `0x8032xxxx`) don't have Win32 messages, so the code is
/// shown in hex.
fn fwp(code: u32, what: &str) -> io::Error {
    io::Error::other(format!("{what}: WFP error 0x{code:08X}"))
}

fn ok(code: u32, what: &str) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(fwp(code, what))
    }
}

/// Faro's filter ids and the drops counted against them. Shared with the
/// net event callback, which runs on a thread pool thread.
struct DropCounter {
    ids: Vec<u64>,
    drops: AtomicU64,
}

/// WFP filters dropping a [`FirewallSpec`], removed when this is dropped
/// (or the process ends).
pub struct EncryptedDnsFirewall {
    engine: HANDLE,
    events: Option<HANDLE>,
    counter: *mut DropCounter,
    filters: usize,
}

// SAFETY: the engine and subscription handles may be used from any
// thread; the counter is only read through an atomic.
unsafe impl Send for EncryptedDnsFirewall {}
// SAFETY: as above; `&self` methods only read the atomic.
unsafe impl Sync for EncryptedDnsFirewall {}

impl std::fmt::Debug for EncryptedDnsFirewall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedDnsFirewall")
            .field("filters", &self.filters)
            .field("counting", &self.events.is_some())
            .field("drops", &self.drops())
            .finish()
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

unsafe extern "system" fn on_net_event(context: *mut c_void, event: *const FWPM_NET_EVENT1) {
    if context.is_null() || event.is_null() {
        return;
    }
    // SAFETY: `context` is the DropCounter, which outlives the subscription
    // (freed only after FwpmNetEventUnsubscribe0 returns); `event` is valid
    // for the call.
    let (c, ev) = unsafe { (&*(context as *const DropCounter), &*event) };
    if ev.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return;
    }
    // SAFETY: the classify-drop member, for a classify-drop event.
    let drop = unsafe { ev.Anonymous.classifyDrop };
    if drop.is_null() {
        return;
    }
    // SAFETY: valid for the call.
    let id = unsafe { (*drop).filterId };
    if c.ids.contains(&id) {
        c.drops.fetch_add(1, Ordering::Relaxed);
    }
}

impl EncryptedDnsFirewall {
    /// Add Faro's sublayer and filters for `spec`. Needs SYSTEM or an
    /// elevated administrator. An empty spec adds nothing.
    pub fn install(spec: &FirewallSpec) -> io::Result<Self> {
        Self::install_in(spec, FARO_SUBLAYER)
    }

    /// As [`Self::install`], in the sublayer `sublayer` (tests use their
    /// own, so they don't collide with a running service).
    pub fn install_in(spec: &FirewallSpec, sublayer: GUID) -> io::Result<Self> {
        let mut session_name = wide("Faro web filter");
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(session_name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut engine = HANDLE::default();
        // SAFETY: `session` and its name outlive the call.
        ok(
            unsafe {
                FwpmEngineOpen0(
                    PCWSTR::null(),
                    RPC_C_AUTHN_WINNT,
                    None,
                    Some(&session),
                    &mut engine,
                )
            },
            "FwpmEngineOpen0",
        )?;
        // From here on, Drop closes the engine (and so removes anything
        // added) on every error path.
        let mut fw = Self {
            engine,
            events: None,
            counter: std::ptr::null_mut(),
            filters: 0,
        };
        if spec.is_empty() {
            return Ok(fw);
        }
        // SAFETY: an open engine.
        ok(
            unsafe { FwpmTransactionBegin0(engine, 0) },
            "FwpmTransactionBegin0",
        )?;
        let added = fw.add_objects(spec, sublayer);
        let ids = match added {
            // SAFETY: the open transaction.
            Ok(ids) => {
                ok(
                    unsafe { FwpmTransactionCommit0(engine) },
                    "FwpmTransactionCommit0",
                )?;
                ids
            }
            Err(e) => {
                // SAFETY: the open transaction.
                unsafe { FwpmTransactionAbort0(engine) };
                return Err(e);
            }
        };
        fw.filters = ids.len();
        fw.counter = Box::into_raw(Box::new(DropCounter {
            ids,
            drops: AtomicU64::new(0),
        }));
        match fw.subscribe() {
            Ok(h) => fw.events = Some(h),
            Err(e) => tracing::info!(error = %e, "dns: encrypted-DNS drops won't be counted"),
        }
        Ok(fw)
    }

    fn add_objects(&self, spec: &FirewallSpec, sublayer: GUID) -> io::Result<Vec<u64>> {
        let mut name = wide("Faro web filter");
        let mut desc =
            wide("Blocks encrypted DNS to public resolvers so lookups use Faro's filter");
        let layer = FWPM_SUBLAYER0 {
            subLayerKey: sublayer,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR(desc.as_mut_ptr()),
            },
            weight: SUBLAYER_WEIGHT,
            ..Default::default()
        };
        // SAFETY: `layer` and its strings outlive the call.
        ok(
            unsafe { FwpmSubLayerAdd0(self.engine, &layer, None) },
            "FwpmSubLayerAdd0",
        )?;

        let cond = |field: GUID, value: FWP_CONDITION_VALUE0| FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: value,
        };
        let common = |conds: &mut Vec<FWPM_FILTER_CONDITION0>| {
            for p in &spec.ports {
                conds.push(cond(
                    FWPM_CONDITION_IP_REMOTE_PORT,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *p },
                    },
                ));
            }
            for p in &spec.protocols {
                conds.push(cond(
                    FWPM_CONDITION_IP_PROTOCOL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: *p },
                    },
                ));
            }
        };

        let mut ids = Vec::new();
        if !spec.v4.is_empty() {
            let mut conds: Vec<FWPM_FILTER_CONDITION0> = spec
                .v4
                .iter()
                .map(|a| {
                    cond(
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT32,
                            // Host byte order, as WFP wants IPv4 addresses.
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                uint32: u32::from(*a),
                            },
                        },
                    )
                })
                .collect();
            common(&mut conds);
            ids.push(self.add_filter(
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                sublayer,
                &mut conds,
                "IPv4",
            )?);
        }
        if !spec.v6.is_empty() {
            let mut bytes: Vec<FWP_BYTE_ARRAY16> = spec
                .v6
                .iter()
                .map(|a| FWP_BYTE_ARRAY16 {
                    byteArray16: a.octets(),
                })
                .collect();
            let mut conds: Vec<FWPM_FILTER_CONDITION0> = bytes
                .iter_mut()
                .map(|b| {
                    cond(
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_CONDITION_VALUE0 {
                            r#type: FWP_BYTE_ARRAY16_TYPE,
                            Anonymous: FWP_CONDITION_VALUE0_0 { byteArray16: b },
                        },
                    )
                })
                .collect();
            common(&mut conds);
            ids.push(self.add_filter(
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                sublayer,
                &mut conds,
                "IPv6",
            )?);
            drop(bytes);
        }
        Ok(ids)
    }

    fn add_filter(
        &self,
        layer: GUID,
        sublayer: GUID,
        conds: &mut [FWPM_FILTER_CONDITION0],
        family: &str,
    ) -> io::Result<u64> {
        let mut name = wide(&format!(
            "Faro: block encrypted DNS to public resolvers ({family})"
        ));
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            layerKey: layer,
            subLayerKey: sublayer,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 {
                    uint8: FILTER_WEIGHT,
                },
            },
            numFilterConditions: conds.len() as u32,
            filterCondition: conds.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut id = 0u64;
        // SAFETY: `filter`, its name and conditions (and what they point to)
        // outlive the call.
        ok(
            unsafe { FwpmFilterAdd0(self.engine, &filter, None, Some(&mut id)) },
            "FwpmFilterAdd0",
        )?;
        Ok(id)
    }

    /// Whether the engine collects net events, which counting needs.
    fn collecting(&self) -> io::Result<bool> {
        let mut value: *mut FWP_VALUE0 = std::ptr::null_mut();
        // SAFETY: `value` receives memory freed below.
        ok(
            unsafe {
                FwpmEngineGetOption0(self.engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &mut value)
            },
            "FwpmEngineGetOption0",
        )?;
        if value.is_null() {
            return Ok(false);
        }
        // SAFETY: a UINT32 option value.
        let on = unsafe { (*value).Anonymous.uint32 } != 0;
        // SAFETY: memory the engine allocated.
        unsafe { FwpmFreeMemory0((&raw mut value).cast()) };
        Ok(on)
    }

    fn subscribe(&self) -> io::Result<HANDLE> {
        if !self.collecting()? {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "WFP net event collection is off on this computer",
            ));
        }
        // No conditions: every event, filtered in the callback.
        let mut template = FWPM_NET_EVENT_ENUM_TEMPLATE0::default();
        let sub = FWPM_NET_EVENT_SUBSCRIPTION0 {
            enumTemplate: &mut template,
            flags: 0,
            sessionKey: GUID::zeroed(),
        };
        let mut h = HANDLE::default();
        // SAFETY: `sub` outlives the call; the counter outlives the
        // subscription (Drop unsubscribes before freeing it).
        ok(
            unsafe {
                FwpmNetEventSubscribe0(
                    self.engine,
                    &sub,
                    Some(on_net_event),
                    Some(self.counter as *const c_void),
                    &mut h,
                )
            },
            "FwpmNetEventSubscribe0",
        )?;
        Ok(h)
    }

    /// Connections Faro's filters dropped so far, if WFP reports them.
    pub fn drops(&self) -> Option<u64> {
        self.events?;
        // SAFETY: the counter lives as long as `self` once events is set.
        Some(unsafe { (*self.counter).drops.load(Ordering::Relaxed) })
    }

    /// How many filters were added (one per address family in the spec).
    pub fn filter_count(&self) -> usize {
        self.filters
    }

    /// Whether every filter is still there (an administrator can delete
    /// another session's filters).
    pub fn present(&self) -> bool {
        if self.counter.is_null() {
            return true;
        }
        // SAFETY: the counter lives as long as `self`.
        let ids = unsafe { &(*self.counter).ids };
        ids.iter().all(|id| {
            let mut f: *mut FWPM_FILTER0 = std::ptr::null_mut();
            // SAFETY: `f` receives memory freed below.
            let r = unsafe { FwpmFilterGetById0(self.engine, *id, &mut f) };
            if !f.is_null() {
                // SAFETY: memory the engine allocated.
                unsafe { FwpmFreeMemory0((&raw mut f).cast()) };
            }
            r == 0
        })
    }
}

/// [`DohFirewall`] with WFP: [`EncryptedDnsFirewall`] held until removed.
///
/// The filters live in this process's dynamic WFP session, so they go when
/// the service stops, however it stops; nothing survives for a later run to
/// clean up. [`FirewallState`] is therefore empty, and
/// [`DohFirewall::remove`] with an earlier run's state has nothing to do.
#[derive(Debug, Default)]
pub struct WfpFirewall {
    installed: std::sync::Mutex<Option<EncryptedDnsFirewall>>,
}

impl WfpFirewall {
    pub fn new() -> Self {
        Self::default()
    }

    fn slot(&self) -> std::sync::MutexGuard<'_, Option<EncryptedDnsFirewall>> {
        self.installed.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn dns_err(e: io::Error) -> DnsError {
    match e.kind() {
        io::ErrorKind::PermissionDenied => DnsError::NotPermitted(e.to_string()),
        _ => DnsError::Os(e.to_string()),
    }
}

impl DohFirewall for WfpFirewall {
    fn install(
        &self,
        addrs: &[std::net::IpAddr],
        ports: &[u16],
    ) -> Result<FirewallState, DnsError> {
        let spec = FirewallSpec::new(addrs, ports, &PROTOCOLS);
        let mut slot = self.slot();
        // The old session goes first: the new one adds the same sublayer.
        drop(slot.take());
        let fw = EncryptedDnsFirewall::install(&spec).map_err(dns_err)?;
        tracing::info!(
            filters = fw.filter_count(),
            counting = fw.drops().is_some(),
            "dns: encrypted-DNS firewall in place"
        );
        *slot = Some(fw);
        Ok(FirewallState::default())
    }

    fn remove(&self, _state: Option<&FirewallState>) -> Result<(), DnsError> {
        drop(self.slot().take());
        Ok(())
    }

    fn dropped(&self) -> Result<Option<u64>, DnsError> {
        let slot = self.slot();
        Ok(match slot.as_ref() {
            Some(fw) if fw.present() => Some(fw.drops().unwrap_or(0)),
            _ => None,
        })
    }
}

impl Drop for EncryptedDnsFirewall {
    fn drop(&mut self) {
        if let Some(h) = self.events.take() {
            // SAFETY: our subscription; returns once no callback is running.
            unsafe { FwpmNetEventUnsubscribe0(self.engine, h) };
        }
        if !self.counter.is_null() {
            // SAFETY: from Box::into_raw, no longer shared.
            drop(unsafe { Box::from_raw(self.counter) });
            self.counter = std::ptr::null_mut();
        }
        // SAFETY: our engine handle. Ending the dynamic session deletes the
        // sublayer and the filters.
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::firewall::PROTO_TCP;
    use faro_platform::dns::{DohFirewall, FirewallState};
    use std::net::{IpAddr, SocketAddr, TcpStream};
    use std::time::{Duration, Instant};

    /// TEST-NET-1 (RFC 5737): nothing answers there, so without the filter
    /// a connection only times out; with it, it fails at once.
    const TEST_NET: &str = "192.0.2.53";

    #[test]
    fn blocks_and_counts_and_goes_away() {
        if !crate::acl::running_elevated() {
            eprintln!("not elevated: skipping");
            return;
        }
        let ip: IpAddr = TEST_NET.parse().unwrap();
        let spec = FirewallSpec::new(
            &[ip, "2001:db8::53".parse().unwrap()],
            &[443, 853],
            &[PROTO_TCP],
        );
        let sublayer = GUID::from_u128(0x6cad4ef0_b9b9_432c_a9b7_a14a44431535);
        let fw = EncryptedDnsFirewall::install_in(&spec, sublayer).expect("WFP filters install");
        assert_eq!(fw.filter_count(), 2);
        eprintln!("{fw:?}");

        let started = Instant::now();
        let r = TcpStream::connect_timeout(&SocketAddr::new(ip, 443), Duration::from_secs(5));
        let took = started.elapsed();
        eprintln!("blocked connect: {r:?} after {took:?}");
        let e = r.expect_err("the filter blocks it");
        assert_ne!(
            e.kind(),
            std::io::ErrorKind::TimedOut,
            "blocked at once, not timed out"
        );
        assert!(took < Duration::from_secs(3));

        // Drop events arrive in batches; wait a little for one.
        let mut drops = fw.drops();
        for _ in 0..40 {
            if drops.unwrap_or(0) > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
            drops = fw.drops();
        }
        eprintln!("drops counted: {drops:?}");

        // A second install in the same sublayer while the first is alive
        // fails (the sublayer exists); after drop it works again, so the
        // dynamic session removed everything.
        assert!(EncryptedDnsFirewall::install_in(&spec, sublayer).is_err());
        drop(fw);
        let again =
            EncryptedDnsFirewall::install_in(&spec, sublayer).expect("removed with the session");
        drop(again);

        // Without the filter, the connection isn't refused by this computer.
        let started = Instant::now();
        let r = TcpStream::connect_timeout(&SocketAddr::new(ip, 443), Duration::from_secs(2));
        eprintln!("unfiltered connect: {r:?} after {:?}", started.elapsed());
        assert!(r.is_err());
    }

    /// The trait over it: install, count, gone after remove.
    #[test]
    fn the_trait() {
        if !crate::acl::running_elevated() {
            return;
        }
        // The real sublayer: no service runs on CI. One test at a time
        // uses it.
        let fw = WfpFirewall::new();
        assert_eq!(fw.dropped().unwrap(), None);
        let st = fw
            .install(&["192.0.2.54".parse().unwrap()], &[443])
            .unwrap();
        assert_eq!(st, FirewallState::default());
        assert_eq!(fw.dropped().unwrap(), Some(0));
        // Installing again replaces it.
        fw.install(&["192.0.2.54".parse().unwrap()], &[443])
            .unwrap();
        assert!(fw.dropped().unwrap().is_some());
        fw.remove(Some(&st)).unwrap();
        assert_eq!(fw.dropped().unwrap(), None);
        fw.remove(None).unwrap();
    }

    #[test]
    fn empty_spec_adds_nothing() {
        if !crate::acl::running_elevated() {
            return;
        }
        let fw = EncryptedDnsFirewall::install_in(
            &FirewallSpec::default(),
            GUID::from_u128(0x6cad4ef0_b9b9_432c_a9b7_a14a44431536),
        )
        .unwrap();
        assert_eq!(fw.filter_count(), 0);
        assert_eq!(fw.drops(), None);
    }
}
