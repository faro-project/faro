//! Windows tamper and context signals (ARCHITECTURE.md §3.7), as polled by
//! the session agent.
//!
//! | Observation | Source | Signal |
//! |---|---|---|
//! | Running in a VM | BIOS strings in the registry, CPUID | `VirtualMachine` (context) |
//! | VPN tunnel up | `GetAdaptersAddresses` | `VpnActive` (context) |
//! | A large window excluded from capture | `GetWindowDisplayAffinity` | `WindowHiddenFromCapture { app }` (urgent) |
//!
//! There is no capture permission on Windows, so nothing like macOS's
//! `PermissionRevoked` comes from here. Service-side signals (service
//! stopped, agent killed, files changed, remote desktop) are the service's.
//!
//! Every signal is **edge-triggered**, as in `MacTamper`: reported once when
//! the condition starts, re-armed when it ends. The pure state machines are
//! [`edges`] and the shared [`HiddenWindowTracker`]; [`WinTamper`] feeds them live
//! observations. Context signals start from "not active", so a VPN or VM
//! present at startup is reported once on the first poll of each agent run.
//!
//! # Virtual machines
//!
//! The CPUID "hypervisor present" bit alone can't be used: on Windows 11
//! with virtualization-based security (on by default on many machines) the
//! host itself runs on Hyper-V and sets it. So a machine counts as a VM
//! when its firmware names a virtual platform ([`bios_looks_virtual`]:
//! VMware, VirtualBox, QEMU/KVM, Parallels, Xen, Hyper-V's "Virtual
//! Machine", ...), or CPUID reports a hypervisor that is not Hyper-V, or
//! Hyper-V without the root partition's `CreatePartitions` privilege (a
//! Hyper-V guest; [`cpuid_says_guest`]).
//!
//! # VPN heuristic and its false positives
//!
//! An adapter that is up and has a routable unicast address counts as a
//! VPN when it is a PPP adapter (Windows' built-in IKEv2, SSTP, L2TP and
//! PPTP clients), a tunnel other than the IPv6 transition tunnels (Teredo,
//! ISATAP, 6to4), a "proprietary virtual" adapter (WireGuard, Wintun:
//! Tailscale, NordLynx and others), or an Ethernet adapter whose
//! description names a VPN driver (OpenVPN's TAP, AnyConnect, GlobalProtect,
//! FortiClient, ...). Hyper-V, WSL and Docker virtual switches are plain
//! Ethernet with no such description and don't count. Known false
//! positives, which is why the signal is context-only: zero-trust clients
//! (Cloudflare WARP, Zscaler) and mesh networks used for ordinary remote
//! access.
//!
//! # Windows excluded from capture
//!
//! `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` removes a window from
//! every capture (Faro's shows what is behind it); `WDA_MONITOR` blacks it
//! out. Either keeps its content from Faro. On each poll the agent lists
//! the top-level windows (`EnumWindows`) and reads, for each visible one,
//! its display affinity, owner pid and size: never its title or anything
//! drawn in it. Windows that are minimized or cloaked (on another virtual
//! desktop, or a suspended Store app) aren't on screen and don't count.
//!
//! What counts, and when, is `faro_platform::hidden_windows`, shared with
//! macOS: thin strips (under [`MIN_STRIP_SIDE`] pixels on the shorter
//! side) count only once an app has [`MIN_STRIPS`] of them; an app is
//! reported when its hidden windows add up to [`MIN_HIDDEN_AREA`] for
//! [`FIRE_AFTER_POLLS`] polls in a row, again every [`REPORT_AGAIN_AFTER`]
//! while it goes on, and as new after [`REARM_AFTER`] without one. Sizes
//! are in the agent's coordinate space (DPI-virtualized logical pixels,
//! since the agent's UI thread is not DPI aware), which is close to macOS
//! points.
//!
//! Apps are told apart by who signed them: a valid embedded Authenticode
//! signature's subject (read with cached revocation data only, and kept per
//! executable until it changes) together with the executable's file name,
//! else the executable's path, else the pid. The signal says who signed the
//! app next to its name: "Viewer (signed by Example Inc.)" or "Viewer
//! (unsigned)". An app can call itself anything in its version resource,
//! but it can't sign itself as another publisher.
//!
//! Allowed: Windows' own binaries, an executable directly in
//! `<Windows>\System32` (not a subfolder: `System32\spool\drivers\color`
//! and others are writable by standard users) or directly in one package
//! folder of `<Windows>\SystemApps` (`SystemApps\<package>\x.exe`), which
//! use affinity for some of their own UI (credential prompts, for example).
//! `<Windows>` is read with `GetSystemWindowsDirectoryW`, not from the
//! environment, which a member controls for their own processes. The
//! executable and its folder must also be protected by
//! [`crate::acl::writable_by_others`] (owned by TrustedInstaller or another
//! trusted owner, no write access for others), checked when the owner of a
//! hidden window is looked up ([`Process::os_protected`]). Not allowed even
//! there: hosts that run the member's own code (`rundll32`,
//! `mshta`, script hosts, PowerShell, `cmd`, `conhost`, `dllhost`,
//! `regsvr32`), since any DLL loaded into them can set the affinity. Faro's
//! own process is skipped. No third-party app is allowed: password
//! managers, DRM players and meeting tools that hide windows are reported
//! by name for allies to judge. An administrator could still place a
//! binary in System32; that is the same trust boundary as the rest of
//! Faro's self-protection on Windows.
//!
//! Unlike macOS, a reader needs no permission to see other processes'
//! affinity, so there is no "unreliable reading" case.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

pub use faro_platform::hidden_windows::{
    app_label, HiddenApp, HiddenWindowTracker, Reading, FIRE_AFTER_POLLS, MAX_APP_LABEL,
    MIN_HIDDEN_AREA, MIN_STRIPS, MIN_STRIP_SIDE, REARM_AFTER, REPORT_AGAIN_AFTER,
};
use faro_platform::hidden_windows::{apps_with_enough_area, non_empty_label, HiddenArea};
use faro_platform::{TamperSignal, TamperSignals};
use windows::core::{BOOL, HSTRING, PCWSTR};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, HWND, LPARAM, RECT};
use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::AF_UNSPEC;
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowDisplayAffinity, GetWindowRect, IsIconic, IsWindowVisible,
};

use crate::capture::DisplayHealth;
use crate::foreground::{display_name, file_description, process_image_path, window_pid};

/// `WDA_MONITOR`, `WDA_EXCLUDEFROMCAPTURE`.
pub const AFFINITY_MONITOR: u32 = 0x01;
pub const AFFINITY_EXCLUDE_FROM_CAPTURE: u32 = 0x11;

/// One poll's worth of context observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TamperObservation {
    pub virtual_machine: bool,
    pub vpn: bool,
}

/// Signals implied by moving from `prev` to `next` (rising edges only).
pub fn edges(prev: &TamperObservation, next: &TamperObservation) -> Vec<TamperSignal> {
    let mut out = Vec::new();
    if !prev.virtual_machine && next.virtual_machine {
        out.push(TamperSignal::VirtualMachine);
    }
    if !prev.vpn && next.vpn {
        out.push(TamperSignal::VpnActive);
    }
    out
}

// ---------------------------------------------------------------------------
// Virtual machines
// ---------------------------------------------------------------------------

/// Firmware vendor/product fragments of virtual platforms (lowercase).
const VIRTUAL_FIRMWARE: &[&str] = &[
    "vmware",
    "virtualbox",
    "innotek",
    "qemu",
    "kvm",
    "parallels",
    "xen",
    "bochs",
    "bhyve",
    "virtual machine",
    "amazon ec2",
    "google compute engine",
];

/// Whether the BIOS manufacturer or product name is a virtual platform.
pub fn bios_looks_virtual(manufacturer: &str, product: &str) -> bool {
    let m = manufacturer.to_ascii_lowercase();
    let p = product.to_ascii_lowercase();
    VIRTUAL_FIRMWARE
        .iter()
        .any(|k| m.contains(k) || p.contains(k))
}

fn registry_string(subkey: &str, value: &str) -> Option<String> {
    let (k, v) = (HSTRING::from(subkey), HSTRING::from(value));
    let mut buf = [0u16; 256];
    let mut bytes = std::mem::size_of_val(&buf) as u32;
    // SAFETY: `buf` is valid for `bytes` bytes; the strings are
    // NUL-terminated.
    let err = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(k.as_ptr()),
            PCWSTR(v.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut bytes),
        )
    };
    if err.is_err() {
        return None;
    }
    let n = (bytes as usize / 2).min(buf.len());
    let end = buf[..n].iter().position(|&c| c == 0).unwrap_or(n);
    Some(String::from_utf16_lossy(&buf[..end]))
}

/// `(SystemManufacturer, SystemProductName)` from the SMBIOS copy Windows
/// keeps under `HKLM\HARDWARE\DESCRIPTION\System\BIOS` (readable by users).
pub fn bios_strings() -> (String, String) {
    const KEY: &str = r"HARDWARE\DESCRIPTION\System\BIOS";
    (
        registry_string(KEY, "SystemManufacturer").unwrap_or_default(),
        registry_string(KEY, "SystemProductName").unwrap_or_default(),
    )
}

/// Decide from CPUID values whether we are a guest (see module docs).
/// `leaf1_ecx` is CPUID 1's ECX, `vendor` the 12-byte vendor of leaf
/// 0x40000000, `hv_features_ebx` Hyper-V's leaf 0x40000003 EBX.
pub fn guest_from_cpuid(leaf1_ecx: u32, vendor: &[u8; 12], hv_features_ebx: u32) -> bool {
    let hypervisor = leaf1_ecx & (1 << 31) != 0;
    if !hypervisor {
        return false;
    }
    if vendor == b"Microsoft Hv" {
        // CreatePartitions: only the root partition (the host) has it.
        return hv_features_ebx & 1 == 0;
    }
    true
}

/// CPUID's view (x86 only; `false` elsewhere).
pub fn cpuid_says_guest() -> bool {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        #[cfg(target_arch = "x86")]
        use std::arch::x86::__cpuid;
        #[cfg(target_arch = "x86_64")]
        use std::arch::x86_64::__cpuid;
        #[allow(unused_unsafe)]
        // SAFETY: CPUID is available on every x86 CPU Windows 10 runs on;
        // hypervisor leaves are defined whenever the hypervisor bit is set
        // and are only read then.
        unsafe {
            let l1 = __cpuid(1);
            if l1.ecx & (1 << 31) == 0 {
                return false;
            }
            let v = __cpuid(0x4000_0000);
            let mut vendor = [0u8; 12];
            vendor[..4].copy_from_slice(&v.ebx.to_le_bytes());
            vendor[4..8].copy_from_slice(&v.ecx.to_le_bytes());
            vendor[8..].copy_from_slice(&v.edx.to_le_bytes());
            let features = if v.eax >= 0x4000_0003 {
                __cpuid(0x4000_0003).ebx
            } else {
                0
            };
            guest_from_cpuid(l1.ecx, &vendor, features)
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        false
    }
}

/// Whether this machine is a virtual machine (see module docs).
pub fn running_in_vm() -> bool {
    let (m, p) = bios_strings();
    bios_looks_virtual(&m, &p) || cpuid_says_guest()
}

// ---------------------------------------------------------------------------
// VPN
// ---------------------------------------------------------------------------

/// `IF_TYPE_*` values used by the heuristic.
pub const IF_TYPE_ETHERNET: u32 = 6;
pub const IF_TYPE_PPP: u32 = 23;
pub const IF_TYPE_PROP_VIRTUAL: u32 = 53;
pub const IF_TYPE_TUNNEL: u32 = 131;
/// `TUNNEL_TYPE_*` of the IPv6 transition tunnels Windows keeps around.
pub(crate) const TRANSITION_TUNNELS: &[i32] = &[
    2,  /* 6over4 */
    11, /* 6to4 */
    13, /* ISATAP */
    14, /* Teredo */
];

/// Adapter description fragments of Ethernet-type VPN drivers (lowercase).
const VPN_DRIVERS: &[&str] = &[
    "tap-windows",
    "tap-win32",
    "openvpn",
    "wireguard",
    "wintun",
    "anyconnect",
    "pangp",
    "globalprotect",
    "fortinet",
    "forticlient",
    "juniper",
    "pulse secure",
    "sonicwall",
    "checkpoint",
    "check point",
    "vpn",
];

/// One network adapter, as `GetAdaptersAddresses` describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterInfo {
    pub if_type: u32,
    pub up: bool,
    pub tunnel_type: i32,
    /// The driver's description (not the user-chosen friendly name).
    pub description: String,
    pub addrs: Vec<IpAddr>,
}

fn is_routable(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_loopback() && !v4.is_link_local(),
        IpAddr::V6(v6) => {
            let link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            !v6.is_unspecified() && !v6.is_loopback() && !link_local
        }
    }
}

/// Whether one adapter looks like a VPN tunnel (see module docs).
pub fn is_vpn_adapter(a: &AdapterInfo) -> bool {
    if !a.up || !a.addrs.iter().any(is_routable) {
        return false;
    }
    match a.if_type {
        IF_TYPE_PPP | IF_TYPE_PROP_VIRTUAL => true,
        IF_TYPE_TUNNEL => !TRANSITION_TUNNELS.contains(&a.tunnel_type),
        IF_TYPE_ETHERNET => {
            let d = a.description.to_ascii_lowercase();
            VPN_DRIVERS.iter().any(|k| d.contains(k))
        }
        _ => false,
    }
}

/// Pure VPN heuristic over an adapter snapshot.
pub fn vpn_active(adapters: &[AdapterInfo]) -> bool {
    adapters.iter().any(is_vpn_adapter)
}

/// # Safety
/// `sa` must be null or point to `len` readable bytes of a SOCKADDR.
pub(crate) unsafe fn sockaddr_ip(sa: *const u8, len: usize) -> Option<IpAddr> {
    if sa.is_null() || len < 2 {
        return None;
    }
    // SAFETY: `len` bytes are readable per the contract.
    let bytes = unsafe { std::slice::from_raw_parts(sa, len) };
    let family = u16::from_le_bytes([bytes[0], bytes[1]]);
    match family {
        2 if len >= 8 => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[4], bytes[5], bytes[6], bytes[7],
        ))),
        23 if len >= 24 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&bytes[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

/// Snapshot of every adapter.
pub fn adapters() -> std::io::Result<Vec<AdapterInfo>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    // u64 elements keep the buffer aligned for IP_ADAPTER_ADDRESSES_LH.
    let mut buf: Vec<u64>;
    let mut tries = 0;
    loop {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: `buf` holds `size` bytes, as passed.
        let err = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC.0),
                flags,
                None,
                Some(buf.as_mut_ptr().cast()),
                &mut size,
            )
        };
        if err == 0 {
            break;
        }
        tries += 1;
        if err != ERROR_BUFFER_OVERFLOW.0 || tries > 3 {
            return Err(std::io::Error::from_raw_os_error(err as i32));
        }
    }
    let mut out = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        // SAFETY: a node of the list GetAdaptersAddresses wrote into `buf`,
        // valid while `buf` lives.
        let a = unsafe { &*cur };
        let description = if a.Description.is_null() {
            String::new()
        } else {
            // SAFETY: a NUL-terminated string inside `buf`.
            unsafe { a.Description.to_string() }.unwrap_or_default()
        };
        let mut addrs = Vec::new();
        let mut u = a.FirstUnicastAddress;
        while !u.is_null() {
            // SAFETY: a node of the unicast list inside `buf`.
            let ua = unsafe { &*u };
            // SAFETY: the SOCKET_ADDRESS describes its own length.
            if let Some(ip) = unsafe {
                sockaddr_ip(
                    ua.Address.lpSockaddr as *const u8,
                    usize::try_from(ua.Address.iSockaddrLength).unwrap_or(0),
                )
            } {
                addrs.push(ip);
            }
            u = ua.Next;
        }
        out.push(AdapterInfo {
            if_type: a.IfType,
            up: a.OperStatus == IfOperStatusUp,
            tunnel_type: a.TunnelType.0,
            description,
            addrs,
        });
        cur = a.Next;
    }
    Ok(out)
}

/// Take a live context observation.
pub fn observe() -> TamperObservation {
    TamperObservation {
        virtual_machine: running_in_vm(),
        // If adapters can't be read, keep "no VPN" rather than flapping.
        vpn: adapters().map(|a| vpn_active(&a)).unwrap_or(false),
    }
}

// ---------------------------------------------------------------------------
// Windows excluded from capture
// ---------------------------------------------------------------------------

/// One visible top-level window. No title.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowInfo {
    pub pid: u32,
    /// `GetWindowDisplayAffinity`.
    pub affinity: u32,
    pub width: i32,
    pub height: i32,
}

impl WindowInfo {
    pub fn is_hidden(&self) -> bool {
        self.affinity == AFFINITY_EXCLUDE_FROM_CAPTURE || self.affinity == AFFINITY_MONITOR
    }

    fn counts(&self) -> bool {
        self.pid != 0 && self.width > 0 && self.height > 0
    }
}

/// The process that owns a hidden window.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Process {
    pub exe_path: Option<String>,
    /// Display name (the version resource's `FileDescription`).
    pub name: Option<String>,
    /// The executable and its folder are owned by a trusted owner and not
    /// writable by others ([`crate::acl`]). Only checked for paths that
    /// pass [`os_binary_location`].
    pub os_protected: bool,
    /// The subject of the executable's valid embedded Authenticode
    /// signature (`None`: unsigned, or a signature that doesn't check out).
    pub signer: Option<String>,
}

/// Executables in the system folders that run the member's code.
const RUNS_USER_CODE: &[&str] = &[
    "rundll32.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "powershell.exe",
    "powershell_ise.exe",
    "cmd.exe",
    "conhost.exe",
    "dllhost.exe",
    "regsvr32.exe",
    "msiexec.exe",
    "wmic.exe",
    "forfiles.exe",
    "msbuild.exe",
];

/// Whether `exe` is where Windows' own binaries live, judged by the path
/// alone: directly in `<system_root>\System32`, or directly in one package
/// folder of `<system_root>\SystemApps`, and not a host that runs the
/// member's code. `system_root` is `GetSystemWindowsDirectoryW`.
pub fn os_binary_location(exe: &str, system_root: &str) -> bool {
    let exe = exe.to_ascii_lowercase().replace('/', "\\");
    if exe.contains("\\..\\") || exe.contains("\\.\\") || exe.starts_with("\\\\") {
        return false;
    }
    let root = system_root
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    if root.is_empty() {
        return false;
    }
    let Some(rest) = exe.strip_prefix(&root).and_then(|r| r.strip_prefix('\\')) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('\\').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || p.ends_with([' ', '.']) || p.contains([':', '?', '*']))
    {
        return false;
    }
    let file = match parts.as_slice() {
        ["system32", file] => file,
        ["systemapps", _package, file] => file,
        _ => return false,
    };
    !RUNS_USER_CODE.contains(file)
}

/// Whether `p` is one of Windows' own binaries that may keep windows out of
/// captures (see module docs): in the right place, and protected from
/// standard users.
pub fn is_allowed_os_process(p: &Process, system_root: &str) -> bool {
    p.os_protected
        && p.exe_path
            .as_deref()
            .is_some_and(|e| os_binary_location(e, system_root))
}

/// The app's identity and what the signal calls it (see module docs).
pub fn hidden_app(pid: u32, p: &Process) -> HiddenApp {
    let exe = p.exe_path.as_deref().filter(|e| !e.is_empty());
    let file = exe.and_then(|e| e.rsplit(['\\', '/']).next());
    let signer = p.signer.as_deref().filter(|s| !s.trim().is_empty());
    let key = match (signer, file) {
        (Some(by), Some(file)) => format!("signer:{by}:{}", file.to_ascii_lowercase()),
        _ => exe.map_or_else(
            || format!("pid:{pid}"),
            |e| format!("path:{}", e.to_ascii_lowercase()),
        ),
    };
    let name = non_empty_label(p.name.as_deref())
        .or_else(|| non_empty_label(file))
        .unwrap_or_else(|| "An unnamed app".to_owned());
    let by = match non_empty_label(signer) {
        Some(by) => format!("signed by {by}"),
        None => "unsigned".to_owned(),
    };
    HiddenApp {
        key,
        name: format!("{name} ({by})"),
    }
}

/// Apps hiding enough window area in `windows`, skipping `own_pid` and
/// Windows' own binaries. `resolve` is only called for pids that own a
/// hidden window.
pub fn read(
    windows: &[WindowInfo],
    own_pid: u32,
    system_root: &str,
    mut resolve: impl FnMut(u32) -> Process,
) -> Vec<HiddenApp> {
    let mut per_pid: Vec<(u32, HiddenArea)> = Vec::new();
    for w in windows {
        if !w.is_hidden() || w.pid == own_pid || !w.counts() {
            continue;
        }
        let area = HiddenArea::of(f64::from(w.width), f64::from(w.height));
        match per_pid.iter_mut().find(|(pid, _)| *pid == w.pid) {
            Some(e) => e.1.add(area),
            None => per_pid.push((w.pid, area)),
        }
    }
    // Several processes of one app (one signer and executable name, or one
    // executable) add up.
    apps_with_enough_area(per_pid.into_iter().filter_map(|(pid, area)| {
        let p = resolve(pid);
        (!is_allowed_os_process(&p, system_root)).then(|| (hidden_app(pid, &p), area))
    }))
}

fn is_cloaked(hwnd: HWND) -> bool {
    let mut cloaked = 0u32;
    // SAFETY: a DWORD out-buffer of the size passed.
    unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED,
            (&mut cloaked as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    }
    .is_ok()
        && cloaked != 0
}

/// Read one window, if it is on screen.
pub fn window_info(hwnd: HWND) -> Option<WindowInfo> {
    // SAFETY: plain queries on a window handle; a stale one just fails.
    unsafe {
        if !IsWindowVisible(hwnd).as_bool() || IsIconic(hwnd).as_bool() {
            return None;
        }
    }
    if is_cloaked(hwnd) {
        return None;
    }
    let mut r = RECT::default();
    // SAFETY: valid out-pointer.
    unsafe { GetWindowRect(hwnd, &mut r) }.ok()?;
    let mut affinity = 0u32;
    // SAFETY: valid out-pointer.
    unsafe { GetWindowDisplayAffinity(hwnd, &mut affinity) }.ok()?;
    Some(WindowInfo {
        pid: window_pid(hwnd)?,
        affinity,
        width: r.right.saturating_sub(r.left),
        height: r.bottom.saturating_sub(r.top),
    })
}

unsafe extern "system" fn collect_window(hwnd: HWND, data: LPARAM) -> BOOL {
    // SAFETY: `data` is the `&mut Vec<WindowInfo>` passed by
    // `on_screen_windows`, alive for the duration of EnumWindows.
    let out = unsafe { &mut *(data.0 as *mut Vec<WindowInfo>) };
    if let Some(w) = window_info(hwnd) {
        out.push(w);
    }
    true.into()
}

/// Every visible top-level window, front to back. Titles are not read.
pub fn on_screen_windows() -> Vec<WindowInfo> {
    let mut out: Vec<WindowInfo> = Vec::new();
    // SAFETY: the callback only touches `out` through the LPARAM.
    let _ = unsafe {
        EnumWindows(
            Some(collect_window),
            LPARAM(&mut out as *mut Vec<WindowInfo> as isize),
        )
    };
    out
}

/// Looks up the owners of hidden windows, remembering each executable's
/// signer until the file changes (its size or last-write time), so a window
/// that stays hidden does not cost a signature check on every poll.
#[derive(Debug, Default)]
pub struct ProcessResolver {
    signers: HashMap<String, (u64, u64, Option<String>)>,
}

/// Executables whose signer is remembered at most.
const MAX_REMEMBERED_SIGNERS: usize = 64;

impl ProcessResolver {
    /// The owner of a hidden window.
    pub fn resolve(&mut self, pid: u32) -> Process {
        let Some(path) = process_image_path(pid) else {
            return Process::default();
        };
        let name = display_name(file_description(&path), &path);
        let exe_path = path.to_string_lossy().into_owned();
        // Only a path that could be Windows' own is worth the ACL reads.
        let os_protected =
            os_binary_location(&exe_path, &system_root()) && is_protected_system_file(&path);
        let signer = self.signer(&exe_path, &path);
        Process {
            exe_path: Some(exe_path),
            name,
            os_protected,
            signer,
        }
    }

    fn signer(&mut self, key: &str, path: &Path) -> Option<String> {
        let stamp = std::fs::metadata(path).ok().map(|m| {
            use std::os::windows::fs::MetadataExt;
            (m.file_size(), m.last_write_time())
        });
        let key = key.to_ascii_lowercase();
        if let (Some((size, time)), Some((s, t, signer))) = (stamp, self.signers.get(&key)) {
            if (*s, *t) == (size, time) {
                return signer.clone();
            }
        }
        let signer = crate::authenticode::signer_of_cached(path)
            .ok()
            .map(|s| s.subject);
        if let Some((size, time)) = stamp {
            if self.signers.len() >= MAX_REMEMBERED_SIGNERS {
                self.signers.clear();
            }
            self.signers.insert(key, (size, time, signer.clone()));
        }
        signer
    }
}

/// Look up the owner of a hidden window, without remembering anything.
pub fn resolve_process(pid: u32) -> Process {
    ProcessResolver::default().resolve(pid)
}

/// The file is owned by a trusted owner with no write access for others, and
/// so is its folder (nobody else can rename or replace either). Any error
/// reading either ACL counts as not protected.
fn is_protected_system_file(path: &Path) -> bool {
    let file_ok = crate::acl::writable_by_others(path).is_ok_and(|w| !w);
    let dir_ok = path
        .parent()
        .is_some_and(|d| crate::acl::replaceable_by_others(d).is_ok_and(|w| !w));
    file_ok && dir_ok
}

/// The Windows folder, normally `C:\Windows`, from
/// `GetSystemWindowsDirectoryW` (not `%SystemRoot%`, which the member
/// controls in their own processes). Empty if the call fails, in which case
/// nothing is allowed.
pub fn system_root() -> String {
    let mut buf = [0u16; 260];
    // SAFETY: `buf` is a writable buffer of the length passed.
    let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    if n == 0 || n >= buf.len() {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..n])
}

/// One live reading of hidden-window apps.
pub fn read_now(resolver: &mut ProcessResolver) -> Vec<HiddenApp> {
    read(
        &on_screen_windows(),
        std::process::id(),
        &system_root(),
        |pid| resolver.resolve(pid),
    )
}

// ---------------------------------------------------------------------------
// The trait implementation
// ---------------------------------------------------------------------------

/// [`TamperSignals`] for Windows.
#[derive(Debug, Default)]
pub struct WinTamper {
    last: TamperObservation,
    hidden: HiddenWindowTracker,
    resolver: ProcessResolver,
    /// Written by the capture side; see [`DisplayHealth`].
    displays: DisplayHealth,
}

impl WinTamper {
    /// Context signals start from "not active" (see module docs).
    pub fn new() -> Self {
        Self::default()
    }

    /// Also report displays that keep failing to capture, as recorded by
    /// the [`crate::capture::WinScreenCapture`] sharing `displays`.
    pub fn with_display_health(mut self, displays: DisplayHealth) -> Self {
        self.displays = displays;
        self
    }

    /// Feed an observation and return the signals it triggers.
    pub fn observe(&mut self, next: TamperObservation) -> Vec<TamperSignal> {
        let signals = edges(&self.last, &next);
        self.last = next;
        signals
    }
}

impl TamperSignals for WinTamper {
    fn poll(&mut self) -> Vec<TamperSignal> {
        let mut out = self.observe(observe());
        // Windows are per desktop: read the one that has the input.
        // Any process may read another's affinity, so every reading is
        // reliable.
        let apps = match crate::session::attach_input_desktop() {
            Ok(_guard) => read_now(&mut self.resolver),
            Err(_) => Vec::new(),
        };
        out.extend(self.hidden.observe(&Reading::Hidden(apps)));
        // A display that never captures while the others do (one monitor
        // failing both DXGI and GDI) would otherwise go unnoticed.
        out.extend(self.displays.take_edges().into_iter().map(|(_, n)| {
            TamperSignal::CaptureFailing {
                consecutive_failures: n,
            }
        }));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_signals_rise_only() {
        let mut t = WinTamper::new();
        let on = TamperObservation {
            virtual_machine: true,
            vpn: true,
        };
        assert_eq!(
            t.observe(on),
            vec![TamperSignal::VirtualMachine, TamperSignal::VpnActive]
        );
        assert!(t.observe(on).is_empty(), "not every poll");
        let vpn_down = TamperObservation { vpn: false, ..on };
        assert!(t.observe(vpn_down).is_empty(), "down is silent");
        assert_eq!(t.observe(on), vec![TamperSignal::VpnActive], "re-armed");
        assert!(TamperSignal::VirtualMachine.is_context_only());
    }

    #[test]
    fn firmware_strings() {
        assert!(bios_looks_virtual("VMware, Inc.", "VMware7,1"));
        assert!(bios_looks_virtual("innotek GmbH", "VirtualBox"));
        assert!(bios_looks_virtual("QEMU", "Standard PC (Q35 + ICH9, 2009)"));
        assert!(bios_looks_virtual(
            "Microsoft Corporation",
            "Virtual Machine"
        ));
        assert!(bios_looks_virtual(
            "Parallels Software International Inc.",
            "Parallels ARM Virtual Machine"
        ));
        assert!(!bios_looks_virtual(
            "Microsoft Corporation",
            "Surface Laptop 5"
        ));
        assert!(!bios_looks_virtual("Dell Inc.", "XPS 13 9310"));
        assert!(!bios_looks_virtual("", ""));
    }

    #[test]
    fn cpuid_rules() {
        let hv = 1 << 31;
        assert!(!guest_from_cpuid(0, b"Microsoft Hv", 0), "no hypervisor");
        assert!(guest_from_cpuid(hv, b"VMwareVMware", 0));
        assert!(guest_from_cpuid(hv, b"KVMKVMKVM\0\0\0", 0));
        assert!(guest_from_cpuid(hv, b"Microsoft Hv", 0), "Hyper-V guest");
        assert!(
            !guest_from_cpuid(hv, b"Microsoft Hv", 1),
            "VBS host (root partition)"
        );
    }

    fn adapter(if_type: u32, up: bool, desc: &str, addr: &str) -> AdapterInfo {
        AdapterInfo {
            if_type,
            up,
            tunnel_type: 0,
            description: desc.into(),
            addrs: vec![addr.parse().unwrap()],
        }
    }

    #[test]
    fn vpn_heuristic() {
        let ordinary = vec![
            adapter(
                IF_TYPE_ETHERNET,
                true,
                "Intel(R) Ethernet Connection",
                "192.168.1.20",
            ),
            adapter(71, true, "Intel(R) Wi-Fi 6E AX211 160MHz", "10.0.0.5"),
            adapter(
                IF_TYPE_ETHERNET,
                true,
                "Hyper-V Virtual Ethernet Adapter",
                "172.20.0.1",
            ),
            adapter(24, true, "Software Loopback Interface 1", "127.0.0.1"),
            AdapterInfo {
                tunnel_type: 14,
                ..adapter(
                    IF_TYPE_TUNNEL,
                    true,
                    "Teredo Tunneling Pseudo-Interface",
                    "2001:0:1::1",
                )
            },
        ];
        assert!(!vpn_active(&ordinary));
        for a in [
            adapter(IF_TYPE_PPP, true, "WAN Miniport (IKEv2)", "10.8.0.2"),
            adapter(IF_TYPE_PROP_VIRTUAL, true, "WireGuard Tunnel", "10.64.0.2"),
            adapter(
                IF_TYPE_PROP_VIRTUAL,
                true,
                "Tailscale Tunnel",
                "100.101.102.103",
            ),
            adapter(IF_TYPE_ETHERNET, true, "TAP-Windows Adapter V9", "10.9.0.6"),
            adapter(
                IF_TYPE_ETHERNET,
                true,
                "Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter",
                "10.1.2.3",
            ),
            adapter(IF_TYPE_TUNNEL, true, "IP-HTTPS", "fd00::5"),
        ] {
            assert!(is_vpn_adapter(&a), "{}", a.description);
        }
        assert!(!is_vpn_adapter(&adapter(
            IF_TYPE_PPP,
            false,
            "down",
            "10.8.0.2"
        )));
        assert!(!is_vpn_adapter(&adapter(
            IF_TYPE_PROP_VIRTUAL,
            true,
            "link-local",
            "169.254.3.4"
        )));
        assert!(!is_vpn_adapter(&adapter(
            IF_TYPE_PROP_VIRTUAL,
            true,
            "ll6",
            "fe80::1"
        )));
    }

    #[test]
    fn sockaddr_parsing() {
        let mut v4 = [0u8; 16];
        v4[0] = 2;
        v4[4..8].copy_from_slice(&[10, 1, 2, 3]);
        // SAFETY: a 16-byte buffer.
        assert_eq!(
            unsafe { sockaddr_ip(v4.as_ptr(), 16) },
            Some("10.1.2.3".parse().unwrap())
        );
        let mut v6 = [0u8; 28];
        v6[0] = 23;
        v6[8] = 0xfd;
        v6[23] = 1;
        // SAFETY: a 28-byte buffer.
        assert_eq!(
            unsafe { sockaddr_ip(v6.as_ptr(), 28) },
            Some("fd00::1".parse().unwrap())
        );
        // SAFETY: null is allowed.
        assert_eq!(unsafe { sockaddr_ip(std::ptr::null(), 0) }, None);
    }

    const ROOT: &str = r"C:\Windows";

    fn protected(exe: &str) -> Process {
        Process {
            exe_path: Some(exe.into()),
            name: None,
            os_protected: true,
            signer: None,
        }
    }

    #[test]
    fn os_allowlist() {
        for ok in [
            r"C:\Windows\System32\CredentialUIBroker.exe",
            r"C:\Windows\System32\consent.exe",
            r"c:\windows\system32\CONSENT.EXE",
            r"C:/Windows/System32/consent.exe",
            r"c:\windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\TextInputHost.exe",
        ] {
            assert!(is_allowed_os_process(&protected(ok), ROOT), "{ok}");
        }
        for bad in [
            r"C:\Windows\System32\rundll32.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Windows\explorer.exe",
            r"C:\Windows\System32\..\Temp\x.exe",
            r"C:\Users\sam\System32\x.exe",
            r"C:\Program Files\Viewer\viewer.exe",
            r"\\server\c$\Windows\System32\x.exe",
            // Subfolders of System32 (several are writable by standard
            // users: spool\drivers\color, Tasks, Com\dmp, ...).
            r"C:\Windows\System32\spool\drivers\color\x.exe",
            r"C:\Windows\System32\Tasks\x.exe",
            r"C:\Windows\System32\Com\dmp\x.exe",
            r"C:\Windows\System32\drivers\x.exe",
            r"C:\Windows\System32\config\systemprofile\x.exe",
            // SystemApps: exactly one package folder.
            r"C:\Windows\SystemApps\x.exe",
            r"C:\Windows\SystemApps\Pkg_x\sub\x.exe",
            r"C:\Windows\SystemApps\Pkg_x\sub\deeper\x.exe",
            // Look-alikes and odd names.
            r"C:\Windows\System32.evil\x.exe",
            r"C:\Windows\System32 \x.exe",
            r"C:\Windows\System32\\x.exe",
            r"C:\Windows\System32\x.exe:stream",
            r"C:\Windows\System32",
            r"C:\Windows\System32\",
            r"C:\Windows.old\System32\x.exe",
            r"C:\Windows\SystemApps",
        ] {
            assert!(!is_allowed_os_process(&protected(bad), ROOT), "{bad}");
        }
        // The right place is not enough without the ACL proof.
        let mut p = protected(r"C:\Windows\System32\consent.exe");
        p.os_protected = false;
        assert!(!is_allowed_os_process(&p, ROOT));
        // No root, no allowlist.
        assert!(!is_allowed_os_process(
            &protected(r"C:\Windows\System32\x.exe"),
            ""
        ));
        // A root other than the real one.
        assert!(!is_allowed_os_process(
            &protected(r"C:\Temp\Windows\System32\x.exe"),
            ROOT
        ));
        assert!(!is_allowed_os_process(&Process::default(), ROOT));
    }

    fn win(pid: u32, affinity: u32, w: i32, h: i32) -> WindowInfo {
        WindowInfo {
            pid,
            affinity,
            width: w,
            height: h,
        }
    }

    fn resolver(pid: u32) -> Process {
        let viewer = |exe: &str| Process {
            exe_path: Some(exe.into()),
            name: Some("Viewer".into()),
            os_protected: false,
            signer: Some("Example Inc.".into()),
        };
        match pid {
            10 => viewer(r"C:\Program Files\Viewer\viewer.exe"),
            // The same app, installed for one account.
            11 => viewer(r"C:\Users\sam\AppData\Local\Viewer\VIEWER.exe"),
            20 => Process {
                exe_path: Some(r"C:\Windows\System32\consent.exe".into()),
                name: Some("Consent UI".into()),
                os_protected: true,
                signer: None,
            },
            30 => Process {
                exe_path: Some(r"C:\Tools\nameless.exe".into()),
                name: None,
                os_protected: false,
                signer: None,
            },
            // Calls itself "Viewer", but nobody signed it.
            31 => Process {
                exe_path: Some(r"C:\Tools\viewer.exe".into()),
                name: Some("Viewer".into()),
                os_protected: false,
                signer: None,
            },
            _ => Process::default(),
        }
    }

    #[test]
    fn reading_rules() {
        let ex = AFFINITY_EXCLUDE_FROM_CAPTURE;
        let windows = vec![
            win(10, ex, 300, 200),               // 60 000: counts
            win(20, ex, 800, 600),               // OS process: allowed
            win(30, AFFINITY_MONITOR, 50, 2000), // one strip
            win(40, 0, 1000, 1000),              // not hidden
            win(99, ex, 1000, 1000),             // ourselves
            win(30, ex, 150, 150),               // 22 500: too small alone
        ];
        let apps = read(&windows, 99, ROOT, resolver);
        assert_eq!(
            apps,
            vec![HiddenApp {
                key: "signer:Example Inc.:viewer.exe".into(),
                name: "Viewer (signed by Example Inc.)".into()
            }]
        );
        // Two processes of one app add up; a nameless app uses its file.
        let windows = vec![
            win(10, ex, 150, 150),
            win(11, ex, 150, 150),
            win(30, ex, 210, 210),
        ];
        let apps = read(&windows, 99, ROOT, resolver);
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].name, "Viewer (signed by Example Inc.)");
        assert_eq!(apps[1].name, "nameless.exe (unsigned)");
        assert_eq!(apps[1].key, r"path:c:\tools\nameless.exe");
        // An unsigned look-alike is its own app, and says so.
        let apps = read(
            &[win(10, ex, 300, 300), win(31, ex, 300, 300)],
            99,
            ROOT,
            resolver,
        );
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[1].name, "Viewer (unsigned)");
        // An unresolvable pid still counts, by pid.
        let apps = read(&[win(77, ex, 500, 500)], 99, ROOT, resolver);
        assert_eq!(apps[0].key, "pid:77");
        assert_eq!(apps[0].name, "An unnamed app (unsigned)");
    }

    #[test]
    fn many_strips_add_up_but_a_border_does_not() {
        let ex = AFFINITY_EXCLUDE_FROM_CAPTURE;
        let border: Vec<_> = (0..4).map(|_| win(10, ex, 2000, 40)).collect();
        assert!(read(&border, 99, ROOT, resolver).is_empty());
        let strips: Vec<_> = (0..5).map(|_| win(10, ex, 2000, 40)).collect();
        assert_eq!(read(&strips, 99, ROOT, resolver).len(), 1);
    }

    #[test]
    fn signers_are_remembered_per_executable() {
        let mut r = ProcessResolver::default();
        let exe = std::env::current_exe().unwrap();
        let key = exe.to_string_lossy().into_owned();
        // This test binary is unsigned.
        assert_eq!(r.signer(&key, &exe), None);
        assert_eq!(r.signers.len(), 1);
        assert_eq!(r.signer(&key, &exe), None);
        // A Windows binary with an embedded signature.
        let explorer = std::path::PathBuf::from(system_root()).join("explorer.exe");
        let _ = r.signer(&explorer.to_string_lossy(), &explorer);
        assert!(r.signers.len() <= 2);
    }

    #[test]
    fn live_probes_do_not_panic() {
        let a = adapters().expect("GetAdaptersAddresses works");
        assert!(!a.is_empty(), "loopback is always listed");
        let _ = vpn_active(&a);
        let _ = running_in_vm();
        let _ = read_now(&mut ProcessResolver::default());
        let mut t = WinTamper::new();
        let first = t.poll();
        for s in &first {
            assert!(
                s.is_context_only() || matches!(s, TamperSignal::WindowHiddenFromCapture { .. }),
                "{s:?}"
            );
        }
        let again = t.poll();
        assert!(
            again
                .iter()
                .all(|s| !first.contains(s) || !s.is_context_only()),
            "context signals are edge-triggered"
        );
    }
}
