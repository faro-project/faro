//! Change notifications for what keeps Windows pointed at Faro (BLOCKING.md
//! §8.2 "Kept up"), delivered as [`DnsEvent`]s.
//!
//! - **Registry**, with `RegNotifyChangeKeyValue` (names and values,
//!   subtree): the DNS Client's policy key (Faro's NRPT rule, other rules,
//!   the DoH policy), each adapter's TCP/IP settings (IPv4 and IPv6: static
//!   and DHCP servers), and the DNS Client's per-adapter settings (Windows
//!   11's DoH). A key that doesn't exist yet is watched through its nearest
//!   existing parent, and re-opened after every notification, so creating
//!   or deleting the key itself is seen.
//! - **Interfaces**, with `NotifyIpInterfaceChange`: an adapter added,
//!   removed or changed (a VPN coming up, a new Wi-Fi adapter).
//!
//! An event means "something may have changed": the receiver runs the
//! check ([`super::SystemDns::check`]) rather than counting events. They
//! come in bursts (one change can touch several values), and the
//! adapter keys also change when a DHCP lease is renewed. The 60 s check
//! covers anything missed.

use std::ffi::c_void;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::thread::JoinHandle;

use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, WAIT_OBJECT_0};
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
};
use windows::Win32::Networking::WinSock::AF_UNSPEC;
use windows::Win32::System::Registry::{
    RegNotifyChangeKeyValue, KEY_NOTIFY, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
};
use windows::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects, INFINITE};

use super::win::Key;

/// What changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsEvent {
    /// The DNS Client's policy: NRPT rules or the DoH policy.
    Policy,
    /// An adapter's DNS settings (static, DHCP, DoH).
    AdapterSettings,
    /// An adapter came, went or changed.
    Interface,
}

/// The keys watched, under `HKEY_LOCAL_MACHINE`.
pub const WATCHED_KEYS: &[(&str, DnsEvent)] = &[
    (
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        DnsEvent::Policy,
    ),
    (
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
        DnsEvent::AdapterSettings,
    ),
    (
        r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces",
        DnsEvent::AdapterSettings,
    ),
    (
        r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters",
        DnsEvent::AdapterSettings,
    ),
];

type Callback = Arc<dyn Fn(DnsEvent) + Send + Sync>;

fn deliver(cb: &Callback, ev: DnsEvent) {
    // A panic must not unwind into Windows (or end the watch thread).
    if catch_unwind(AssertUnwindSafe(|| cb(ev))).is_err() {
        tracing::error!("dns: a DNS change handler panicked");
    }
}

/// Watches until dropped. The callback runs on the watcher's own thread
/// (registry) and on a system thread pool thread (interfaces); it should
/// hand the event off (a channel send) and return.
pub struct DnsWatcher {
    stop: HANDLE,
    thread: Option<JoinHandle<()>>,
    interfaces: HANDLE,
    context: *mut Callback,
}

// SAFETY: the handles may be used from any thread; the context is only
// read by the notification callback and freed after cancelling it.
unsafe impl Send for DnsWatcher {}

impl std::fmt::Debug for DnsWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsWatcher").finish_non_exhaustive()
    }
}

unsafe extern "system" fn on_interface(
    context: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    if context.is_null() {
        return;
    }
    // SAFETY: the Callback box, alive until CancelMibChangeNotify2 returns.
    let cb = unsafe { &*(context as *const Callback) };
    deliver(cb, DnsEvent::Interface);
}

/// One watched key: its notification event and the open key it is armed on.
struct Watch {
    path: &'static str,
    kind: DnsEvent,
    event: HANDLE,
    key: Option<Key>,
}

impl Watch {
    /// Open the key (or its nearest existing parent) and ask for the next
    /// change. A failure leaves it unarmed; the periodic check covers it.
    fn arm(&mut self) {
        self.key = None;
        let mut path = self.path;
        let key = loop {
            match Key::open(path, KEY_NOTIFY) {
                Ok(k) => break k,
                Err(_) => match path.rsplit_once('\\') {
                    Some((parent, _)) => path = parent,
                    None => {
                        tracing::warn!(key = self.path, "dns: can't watch a registry key");
                        return;
                    }
                },
            }
        };
        // SAFETY: an open key and our event; asynchronous, so it returns
        // at once and signals the event on the next change. The
        // registration lasts while this thread does.
        let err = unsafe {
            RegNotifyChangeKeyValue(
                key.0,
                true,
                REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                Some(self.event),
                true,
            )
        };
        if err != ERROR_SUCCESS {
            tracing::warn!(
                key = path,
                code = err.0,
                "dns: RegNotifyChangeKeyValue failed"
            );
            return;
        }
        self.key = Some(key);
    }
}

fn watch_registry(stop: HANDLE, cb: Callback) {
    let mut watches: Vec<Watch> = Vec::new();
    for (path, kind) in WATCHED_KEYS {
        // SAFETY: an auto-reset, unnamed event, closed below.
        match unsafe { CreateEventW(None, false, false, None) } {
            Ok(event) => watches.push(Watch {
                path,
                kind: *kind,
                event,
                key: None,
            }),
            Err(e) => tracing::warn!(error = %e, "dns: CreateEventW failed"),
        }
    }
    for w in &mut watches {
        w.arm();
    }
    let handles: Vec<HANDLE> = std::iter::once(stop)
        .chain(watches.iter().map(|w| w.event))
        .collect();
    loop {
        // SAFETY: valid event handles.
        let r = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
        let i = r.0.wrapping_sub(WAIT_OBJECT_0.0) as usize;
        if i == 0 || i >= handles.len() {
            break;
        }
        let w = &mut watches[i - 1];
        // Re-arm first, so a change made while the callback runs isn't missed.
        w.arm();
        deliver(&cb, w.kind);
    }
    for w in watches {
        drop(w.key);
        // SAFETY: our event.
        unsafe {
            let _ = CloseHandle(w.event);
        }
    }
}

impl DnsWatcher {
    /// Start watching; `on_event` is called for every change.
    pub fn start(on_event: impl Fn(DnsEvent) + Send + Sync + 'static) -> io::Result<Self> {
        let cb: Callback = Arc::new(on_event);
        // SAFETY: a manual-reset, unnamed event, closed on drop.
        let stop = unsafe { CreateEventW(None, true, false, None) }.map_err(io::Error::from)?;
        let mut w = Self {
            stop,
            thread: None,
            interfaces: HANDLE::default(),
            context: Box::into_raw(Box::new(cb.clone())),
        };
        let mut h = HANDLE::default();
        // SAFETY: the context outlives the registration (Drop cancels it
        // before freeing the context).
        let err = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_interface),
                Some(w.context as *const c_void),
                false,
                &mut h,
            )
        };
        if err == ERROR_SUCCESS {
            w.interfaces = h;
        } else {
            tracing::warn!(code = err.0, "dns: NotifyIpInterfaceChange failed");
        }
        // HANDLE isn't Send; the event lives until the thread is joined.
        let stop_raw = stop.0 as usize;
        let thread = std::thread::Builder::new()
            .name("faro-dns-watch".into())
            .spawn(move || watch_registry(HANDLE(stop_raw as *mut c_void), cb))?;
        w.thread = Some(thread);
        Ok(w)
    }
}

impl Drop for DnsWatcher {
    fn drop(&mut self) {
        if !self.interfaces.is_invalid() {
            // SAFETY: our registration; returns once no callback is running.
            unsafe {
                let _ = CancelMibChangeNotify2(self.interfaces);
            }
        }
        if !self.context.is_null() {
            // SAFETY: from Box::into_raw, no longer referenced.
            drop(unsafe { Box::from_raw(self.context) });
        }
        // SAFETY: our event.
        unsafe {
            let _ = SetEvent(self.stop);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        // SAFETY: our event, no longer waited on.
        unsafe {
            let _ = CloseHandle(self.stop);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::nrpt::NrptRule;
    use crate::dns::win::{delete_nrpt_rule, write_nrpt_rule};
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn starts_and_stops() {
        let w = DnsWatcher::start(|_| {}).unwrap();
        drop(w);
    }

    /// Writing an NRPT rule (for a namespace nothing uses) is seen.
    #[test]
    fn sees_an_nrpt_change() {
        if !crate::acl::running_elevated() {
            eprintln!("not elevated: skipping");
            return;
        }
        let (tx, rx) = mpsc::channel();
        let tx = std::sync::Mutex::new(tx);
        let w = DnsWatcher::start(move |e| {
            let _ = tx.lock().unwrap().send(e);
        })
        .unwrap();
        // Let the thread arm its watches.
        std::thread::sleep(Duration::from_millis(500));
        let key = format!("FaroWatchTest-{}", std::process::id());
        write_nrpt_rule(&NrptRule::resolver_rule(&key, ".faro-watch-test.invalid")).unwrap();
        let mut seen = false;
        while let Ok(e) = rx.recv_timeout(Duration::from_secs(10)) {
            if e == DnsEvent::Policy {
                seen = true;
                break;
            }
        }
        assert!(delete_nrpt_rule(&key).unwrap());
        assert!(seen, "a Policy event for the new rule");
        // And the deletion.
        let mut seen = false;
        while let Ok(e) = rx.recv_timeout(Duration::from_secs(10)) {
            if e == DnsEvent::Policy {
                seen = true;
                break;
            }
        }
        assert!(seen, "a Policy event for the deleted rule");
        // Re-arming doesn't signal itself: once the changes are over, the
        // events stop.
        std::thread::sleep(Duration::from_secs(1));
        while rx.try_recv().is_ok() {}
        std::thread::sleep(Duration::from_secs(2));
        let mut later = 0;
        while let Ok(e) = rx.try_recv() {
            if e != DnsEvent::Interface {
                later += 1;
            }
        }
        eprintln!("registry events in a quiet 2 s: {later}");
        assert!(later < 5, "the watcher keeps waking up ({later} events)");
        drop(w);
    }
}
