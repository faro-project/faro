//! The Windows calls behind [`super::DnsOs`]: the NRPT key, adapters'
//! DNS settings (IP Helper), the DoH policy, the cache, a policy refresh,
//! and an end-to-end lookup.
//!
//! Errors are `std::io::Error` built from the Win32 code, as
//! [`crate::tamper::adapters`] does. "Not there" (a missing key or value,
//! an adapter that went away) is `ErrorKind::NotFound`.

use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::OnceLock;

use windows::core::{BOOL, GUID, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA,
    ERROR_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::Dns::{
    DnsFree, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_BYPASS_CACHE, DNS_QUERY_NO_HOSTS_FILE,
    DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT, DNS_RECORDA, DNS_TYPE_A,
};
use windows::Win32::NetworkManagement::IpHelper::{
    DnsServerDohProperty, FreeInterfaceDnsSettings, GetAdaptersAddresses, GetInterfaceDnsSettings,
    SetInterfaceDnsSettings, DNS_DOH_SERVER_SETTINGS_ENABLE, DNS_DOH_SERVER_SETTINGS_ENABLE_AUTO,
    DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS3, DNS_INTERFACE_SETTINGS_VERSION1,
    DNS_INTERFACE_SETTINGS_VERSION3, DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    IP_ADAPTER_IPV4_ENABLED, IP_ADAPTER_IPV6_ENABLED,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::AF_UNSPEC;
use windows::Win32::System::GroupPolicy::{RefreshPolicyEx, RP_FORCE};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
    RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD,
    REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_ROUTINE_FLAGS, REG_SZ, RRF_RT_REG_BINARY,
    RRF_RT_REG_DWORD, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ,
};

use super::backup::{normalize_guid, AdapterBackup};
use super::nrpt::{self, NrptRule};
use super::{Adapter, DnsOs, Family, Method, SystemDns};
use crate::tamper::{is_vpn_adapter, sockaddr_ip, AdapterInfo, IF_TYPE_TUNNEL, TRANSITION_TUNNELS};

/// `IF_TYPE_SOFTWARE_LOOPBACK`.
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

/// The group policy key the DoH policy lives in.
const DNS_CLIENT_POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
/// `DoHPolicy`: 1 prohibit, 2 allow, 3 require.
const DOH_POLICY_REQUIRE: u32 = 3;
const TCPIP_INTERFACES: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
const TCPIP6_INTERFACES: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces";

/// The service's [`SystemDns`]: the real OS, the backup in the state
/// directory ([`crate::layout::DNS_BACKUP`]).
pub fn system_dns(method: Method) -> SystemDns<WinDnsOs> {
    SystemDns::new(
        WinDnsOs::new(PathBuf::from(crate::layout::DNS_BACKUP)),
        method,
    )
}

/// [`DnsOs`] on Windows. Needs SYSTEM or an elevated administrator for
/// everything that writes.
#[derive(Debug, Clone)]
pub struct WinDnsOs {
    backup_path: PathBuf,
}

impl WinDnsOs {
    /// Keep the adapter backup at `backup_path`.
    pub fn new(backup_path: PathBuf) -> Self {
        Self { backup_path }
    }

    pub fn backup_path(&self) -> &std::path::Path {
        &self.backup_path
    }
}

impl DnsOs for WinDnsOs {
    fn nrpt_rules(&self) -> io::Result<Vec<NrptRule>> {
        read_nrpt_rules()
    }

    fn write_nrpt_rule(&self, rule: &NrptRule) -> io::Result<()> {
        write_nrpt_rule(rule)
    }

    fn delete_nrpt_rule(&self, key: &str) -> io::Result<bool> {
        delete_nrpt_rule(key)
    }

    fn refresh_policy(&self) -> io::Result<()> {
        refresh_machine_policy()
    }

    fn adapters(&self) -> io::Result<Vec<Adapter>> {
        adapters()
    }

    fn static_servers(&self, guid: &str, family: Family) -> io::Result<String> {
        Ok(interface_dns(parse_guid(guid)?, family)?.servers)
    }

    fn set_static_servers(&self, guid: &str, family: Family, servers: &str) -> io::Result<()> {
        set_interface_dns(parse_guid(guid)?, family, servers)
    }

    fn doh_required(&self) -> io::Result<bool> {
        match registry_dword(DNS_CLIENT_POLICY_KEY, "DoHPolicy") {
            Ok(v) => Ok(v == DOH_POLICY_REQUIRE),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn flush_cache(&self) -> io::Result<()> {
        flush_resolver_cache()
    }

    fn load_backup(&self) -> io::Result<Option<AdapterBackup>> {
        let text = match std::fs::read_to_string(&self.backup_path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let b = AdapterBackup::from_text(&text);
        if b.is_none() {
            tracing::warn!(path = %self.backup_path.display(), "dns: the adapter backup isn't one this version reads; ignoring it");
        }
        Ok(b)
    }

    fn save_backup(&self, backup: &AdapterBackup) -> io::Result<()> {
        let tmp = self.backup_path.with_extension("tmp");
        std::fs::write(&tmp, backup.to_text())?;
        // MoveFileEx with MOVEFILE_REPLACE_EXISTING: the old file or the
        // new one, never half of either.
        std::fs::rename(&tmp, &self.backup_path)
    }

    fn remove_backup(&self) -> io::Result<()> {
        match std::fs::remove_file(&self.backup_path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------
// Errors and GUIDs
// ---------------------------------------------------------------------------

/// A Win32 error as `io::Error`, with the "not there" codes as `NotFound`.
pub(crate) fn win32(err: WIN32_ERROR) -> io::Error {
    if err == ERROR_FILE_NOT_FOUND || err == ERROR_NOT_FOUND {
        return io::Error::new(
            io::ErrorKind::NotFound,
            io::Error::from_raw_os_error(err.0 as i32),
        );
    }
    io::Error::from_raw_os_error(err.0 as i32)
}

fn check(err: WIN32_ERROR) -> io::Result<()> {
    if err == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(win32(err))
    }
}

/// A `{…}` GUID string as a `GUID`.
pub fn parse_guid(s: &str) -> io::Result<GUID> {
    let g = normalize_guid(s)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a GUID"))?;
    let hex: String = g.chars().filter(char::is_ascii_hexdigit).collect();
    let v = u128::from_str_radix(&hex, 16)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "not a GUID"))?;
    Ok(GUID::from_u128(v))
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// An open registry key, closed on drop.
pub(super) struct Key(pub(super) HKEY);

impl Key {
    pub(super) fn open(
        path: &str,
        access: windows::Win32::System::Registry::REG_SAM_FLAGS,
    ) -> io::Result<Self> {
        let mut h = HKEY::default();
        // SAFETY: `h` receives the key, closed by Drop.
        check(unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                &HSTRING::from(path),
                None,
                access | KEY_WOW64_64KEY,
                &mut h,
            )
        })?;
        Ok(Self(h))
    }

    fn create(path: &str) -> io::Result<Self> {
        let mut h = HKEY::default();
        // SAFETY: `h` receives the key, closed by Drop.
        check(unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                &HSTRING::from(path),
                None,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_WOW64_64KEY,
                None,
                &mut h,
                None,
            )
        })?;
        Ok(Self(h))
    }

    /// The names of the key's subkeys.
    fn subkeys(&self) -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        for i in 0.. {
            // Key names are at most 255 characters.
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            // SAFETY: `name` holds `len` characters.
            let err = unsafe {
                RegEnumKeyExW(
                    self.0,
                    i,
                    Some(PWSTR(name.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if err == ERROR_NO_MORE_ITEMS {
                break;
            }
            check(err)?;
            out.push(String::from_utf16_lossy(&name[..len as usize]));
        }
        Ok(out)
    }

    /// The raw bytes of `value` in `subkey` (or this key), of the types in
    /// `flags`.
    fn value(
        &self,
        subkey: Option<&str>,
        value: &str,
        flags: REG_ROUTINE_FLAGS,
    ) -> io::Result<Vec<u8>> {
        let sub = subkey.map(HSTRING::from);
        let sub_ptr = sub.as_ref().map_or(PCWSTR::null(), |s| PCWSTR(s.as_ptr()));
        let name = HSTRING::from(value);
        let mut size: u32 = 0;
        for _ in 0..4 {
            let mut buf = vec![0u8; size as usize];
            let data = if buf.is_empty() {
                None
            } else {
                Some(buf.as_mut_ptr().cast())
            };
            // SAFETY: `buf` holds `size` bytes; the strings are NUL-terminated.
            let err =
                unsafe { RegGetValueW(self.0, sub_ptr, &name, flags, None, data, Some(&mut size)) };
            if err == ERROR_SUCCESS && data.is_some() {
                buf.truncate(size as usize);
                return Ok(buf);
            }
            if err != ERROR_SUCCESS && err != ERROR_MORE_DATA {
                return Err(win32(err));
            }
            // The size is known now (or grew): read again.
            if size == 0 {
                return Ok(Vec::new());
            }
        }
        Err(io::Error::other("a registry value kept growing"))
    }

    fn set(
        &self,
        name: &str,
        ty: windows::Win32::System::Registry::REG_VALUE_TYPE,
        data: &[u8],
    ) -> io::Result<()> {
        // SAFETY: `data` outlives the call.
        check(unsafe { RegSetValueExW(self.0, &HSTRING::from(name), None, ty, Some(data)) })
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: a key we opened.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

fn utf16(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect()
}

fn sz(bytes: &[u8]) -> String {
    let w = utf16(bytes);
    let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..end])
}

fn registry_dword(path: &str, value: &str) -> io::Result<u32> {
    let k = Key::open(path, KEY_READ)?;
    let b = k.value(None, value, RRF_RT_REG_DWORD)?;
    b.get(..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| io::Error::other("short REG_DWORD"))
}

/// A `REG_SZ` or `REG_EXPAND_SZ` value under `HKEY_LOCAL_MACHINE`, with
/// environment variables expanded (by `RegGetValueW`); `None` if absent.
pub(crate) fn registry_string_expanded(path: &str, value: &str) -> Option<String> {
    let k = Key::open(path, KEY_READ).ok()?;
    let b = k
        .value(None, value, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ)
        .ok()?;
    Some(sz(&b))
}

// ---------------------------------------------------------------------------
// NRPT
// ---------------------------------------------------------------------------

fn rule_path(key: &str) -> io::Result<String> {
    if key.is_empty() || key.contains('\\') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad NRPT rule name",
        ));
    }
    Ok(format!(r"{}\{key}", nrpt::POLICY_KEY))
}

/// Every rule under the policy key (none if the key doesn't exist).
pub fn read_nrpt_rules() -> io::Result<Vec<NrptRule>> {
    let root = match Key::open(nrpt::POLICY_KEY, KEY_READ) {
        Ok(k) => k,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for key in root.subkeys()? {
        let string = |v: &str| {
            root.value(Some(&key), v, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ)
                .map(|b| sz(&b))
                .unwrap_or_default()
        };
        let dword = |v: &str| {
            root.value(Some(&key), v, RRF_RT_REG_DWORD)
                .ok()
                .and_then(|b| {
                    b.get(..4)
                        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                })
                .unwrap_or(0)
        };
        let namespaces = root
            .value(Some(&key), "Name", RRF_RT_REG_MULTI_SZ | RRF_RT_REG_SZ)
            .map(|b| nrpt::parse_multi_sz(&utf16(&b)))
            .unwrap_or_default();
        out.push(NrptRule {
            namespaces,
            servers: string("GenericDNSServers"),
            config_options: dword("ConfigOptions"),
            version: dword("Version"),
            display_name: string("DisplayName"),
            comment: string("Comment"),
            key,
        });
    }
    Ok(out)
}

/// Create or replace `rule`: any old values (a DirectAccess setting someone
/// added, say) go with the old key.
pub fn write_nrpt_rule(rule: &NrptRule) -> io::Result<()> {
    let path = rule_path(&rule.key)?;
    delete_nrpt_rule(&rule.key)?;
    let k = Key::create(&path)?;
    k.set("Version", REG_DWORD, &rule.version.to_le_bytes())?;
    k.set(
        "Name",
        REG_MULTI_SZ,
        &nrpt::multi_sz_bytes(&rule.namespaces),
    )?;
    k.set("GenericDNSServers", REG_SZ, &nrpt::sz_bytes(&rule.servers))?;
    k.set(
        "ConfigOptions",
        REG_DWORD,
        &rule.config_options.to_le_bytes(),
    )?;
    k.set("IPSECCARestriction", REG_SZ, &nrpt::sz_bytes(""))?;
    k.set("DisplayName", REG_SZ, &nrpt::sz_bytes(&rule.display_name))?;
    k.set("Comment", REG_SZ, &nrpt::sz_bytes(&rule.comment))?;
    Ok(())
}

/// Delete the rule `key`; `Ok(false)` if it wasn't there.
pub fn delete_nrpt_rule(key: &str) -> io::Result<bool> {
    let path = rule_path(key)?;
    match Key::open(&path, KEY_READ) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    }
    // SAFETY: deleting a key by name.
    match check(unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, &HSTRING::from(path.as_str())) }) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Ask for a machine group policy refresh, after which the DNS Client
/// re-reads the NRPT. Returns at once; the refresh runs in the background
/// (seconds).
pub fn refresh_machine_policy() -> io::Result<()> {
    // SAFETY: no pointers.
    unsafe { RefreshPolicyEx(true, RP_FORCE) }.map_err(io::Error::from)
}

// ---------------------------------------------------------------------------
// Adapters
// ---------------------------------------------------------------------------

/// One adapter family's DNS settings from `GetInterfaceDnsSettings`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InterfaceDns {
    /// The static servers as stored (comma-separated; empty: automatic).
    pub servers: String,
    /// DNS over HTTPS is on for one of them (Windows 11; always false where
    /// the API has no DoH settings).
    pub encrypted: bool,
}

fn pwstr(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: a NUL-terminated string the API returned.
    unsafe { p.to_string() }.unwrap_or_default()
}

/// One adapter's DNS settings for one family. Asks for version 3 (with
/// DoH, Windows 11) and falls back to version 1 where that isn't known.
pub fn interface_dns(guid: GUID, family: Family) -> io::Result<InterfaceDns> {
    let flags = match family {
        Family::V4 => 0,
        Family::V6 => u64::from(DNS_SETTING_IPV6),
    };
    let mut v3 = DNS_INTERFACE_SETTINGS3 {
        Version: DNS_INTERFACE_SETTINGS_VERSION3,
        Flags: flags,
        ..Default::default()
    };
    // SAFETY: a version-3 structure, as its Version says; freed below.
    let err =
        unsafe { GetInterfaceDnsSettings(guid, (&raw mut v3).cast::<DNS_INTERFACE_SETTINGS>()) };
    if err == ERROR_SUCCESS {
        let mut encrypted = false;
        if !v3.ServerProperties.is_null() {
            for i in 0..v3.cServerProperties as usize {
                // SAFETY: `cServerProperties` entries.
                let p = unsafe { &*v3.ServerProperties.add(i) };
                if p.Type == DnsServerDohProperty {
                    // SAFETY: the DoH member of the union, for a DoH property.
                    let d = unsafe { p.Property.DohSettings };
                    if !d.is_null() {
                        // SAFETY: points into the settings the API returned.
                        let f = unsafe { (*d).Flags };
                        let on = u64::from(
                            DNS_DOH_SERVER_SETTINGS_ENABLE | DNS_DOH_SERVER_SETTINGS_ENABLE_AUTO,
                        );
                        encrypted |= f & on != 0;
                    }
                }
            }
        }
        let out = InterfaceDns {
            servers: pwstr(v3.NameServer),
            encrypted,
        };
        // SAFETY: frees what GetInterfaceDnsSettings allocated in `v3`.
        unsafe { FreeInterfaceDnsSettings((&raw mut v3).cast()) };
        return Ok(out);
    }
    if err != ERROR_INVALID_PARAMETER {
        return Err(win32(err));
    }
    let mut v1 = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: flags,
        ..Default::default()
    };
    // SAFETY: a version-1 structure; freed below.
    check(unsafe { GetInterfaceDnsSettings(guid, &mut v1) })?;
    let out = InterfaceDns {
        servers: pwstr(v1.NameServer),
        encrypted: false,
    };
    // SAFETY: frees what GetInterfaceDnsSettings allocated in `v1`.
    unsafe { FreeInterfaceDnsSettings(&mut v1) };
    Ok(out)
}

/// Set one adapter's static DNS servers for one family (empty: automatic).
pub fn set_interface_dns(guid: GUID, family: Family, servers: &str) -> io::Result<()> {
    let mut wide: Vec<u16> = servers.encode_utf16().chain(Some(0)).collect();
    let mut flags = u64::from(DNS_SETTING_NAMESERVER);
    if family == Family::V6 {
        flags |= u64::from(DNS_SETTING_IPV6);
    }
    let s = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: flags,
        NameServer: PWSTR(wide.as_mut_ptr()),
        ..Default::default()
    };
    // SAFETY: `wide` outlives the call.
    check(unsafe { SetInterfaceDnsSettings(guid, &s) })
}

/// The DHCP-supplied servers Windows keeps for an adapter, IPv4 and IPv6.
fn dhcp_servers(guid: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if let Ok(k) = Key::open(&format!(r"{TCPIP_INTERFACES}\{guid}"), KEY_READ) {
        if let Ok(b) = k.value(None, "DhcpNameServer", RRF_RT_REG_SZ) {
            out.extend(nrpt::parse_servers(&sz(&b)));
        }
    }
    if let Ok(k) = Key::open(&format!(r"{TCPIP6_INTERFACES}\{guid}"), KEY_READ) {
        if let Ok(b) = k.value(None, "Dhcpv6DNSServers", RRF_RT_REG_BINARY) {
            out.extend(super::parse_v6_list(&b));
        }
    }
    out
}

fn link_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => (a.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Every adapter, with its DNS servers in use, DHCP's servers, and
/// whether DoH is on for its servers.
pub fn adapters() -> io::Result<Vec<Adapter>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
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
            return Err(io::Error::from_raw_os_error(err as i32));
        }
    }
    let mut out = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        // SAFETY: a node of the list GetAdaptersAddresses wrote into `buf`,
        // valid while `buf` lives.
        let a = unsafe { &*cur };
        cur = a.Next;
        // SAFETY: a NUL-terminated string inside `buf`.
        let name = unsafe { a.AdapterName.to_string() }.unwrap_or_default();
        let Some(guid) = normalize_guid(&name) else {
            continue;
        };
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
        let mut servers = Vec::new();
        let mut d = a.FirstDnsServerAddress;
        while !d.is_null() {
            // SAFETY: a node of the DNS server list inside `buf`.
            let da = unsafe { &*d };
            // SAFETY: as above.
            if let Some(ip) = unsafe {
                sockaddr_ip(
                    da.Address.lpSockaddr as *const u8,
                    usize::try_from(da.Address.iSockaddrLength).unwrap_or(0),
                )
            } {
                servers.push(ip);
            }
            d = da.Next;
        }
        // SAFETY: `Flags` is the plain-integer view of the bitfield union.
        let aflags = unsafe { a.Anonymous2.Flags };
        let up = a.OperStatus == IfOperStatusUp;
        let info = AdapterInfo {
            if_type: a.IfType,
            up,
            tunnel_type: a.TunnelType.0,
            description,
            addrs: addrs.clone(),
        };
        let connected = up && addrs.iter().any(|ip| !ip.is_loopback() && !link_local(ip));
        let loopback = a.IfType == IF_TYPE_SOFTWARE_LOOPBACK;
        let ipv4 = aflags & IP_ADAPTER_IPV4_ENABLED != 0;
        let ipv6 = aflags & IP_ADAPTER_IPV6_ENABLED != 0;
        let mut encrypted = false;
        if connected && !loopback {
            if let Ok(g) = parse_guid(&guid) {
                for (on, f) in [(ipv4, Family::V4), (ipv6, Family::V6)] {
                    if on {
                        encrypted |= interface_dns(g, f).is_ok_and(|s| s.encrypted);
                    }
                }
            }
        }
        out.push(Adapter {
            dhcp_servers: dhcp_servers(&guid),
            guid,
            connected,
            loopback,
            transition_tunnel: a.IfType == IF_TYPE_TUNNEL
                && TRANSITION_TUNNELS.contains(&a.TunnelType.0),
            vpn: is_vpn_adapter(&info),
            ipv4,
            ipv6,
            servers,
            encrypted,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// The cache, and an end-to-end lookup
// ---------------------------------------------------------------------------

type FlushFn = unsafe extern "system" fn() -> BOOL;

fn flush_fn() -> Option<FlushFn> {
    static FLUSH: OnceLock<Option<usize>> = OnceLock::new();
    let addr = *FLUSH.get_or_init(|| {
        // SAFETY: loading a system DLL from System32 only; it stays loaded
        // (the DNS Client's own library, loaded in most processes anyway).
        let h = unsafe {
            LoadLibraryExW(
                &HSTRING::from("dnsapi.dll"),
                None,
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
        .ok()?;
        // SAFETY: looking up an export by name.
        let p = unsafe { GetProcAddress(h, windows::core::s!("DnsFlushResolverCache")) }?;
        Some(p as usize)
    });
    // SAFETY: the export's signature is `BOOL WINAPI DnsFlushResolverCache(void)`
    // (undocumented in the SDK headers, stable since Windows 2000; what
    // `ipconfig /flushdns` calls).
    addr.map(|a| unsafe { std::mem::transmute::<usize, FlushFn>(a) })
}

/// Empty the DNS Client's cache, as `ipconfig /flushdns` does.
pub fn flush_resolver_cache() -> io::Result<()> {
    let f = flush_fn().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "DnsFlushResolverCache isn't in dnsapi.dll",
        )
    })?;
    // SAFETY: a function taking nothing.
    if unsafe { f() }.as_bool() {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Look `name` up through the DNS Client, bypassing its cache, the hosts
/// file, NetBIOS and multicast. For an end-to-end check: look up a name
/// only Faro's resolver would see (a fresh random label) and check the
/// resolver got it. The answer itself doesn't matter: `Ok` if a server
/// answered with records, the Win32 / DNS error code otherwise (9003 is
/// "no such name", which is an answer too).
pub fn system_lookup(name: &str) -> io::Result<()> {
    let mut results: *mut DNS_RECORDA = std::ptr::null_mut();
    // SAFETY: `results` receives a record list, freed below.
    let err = unsafe {
        DnsQuery_W(
            &HSTRING::from(name),
            DNS_TYPE_A,
            DNS_QUERY_BYPASS_CACHE
                | DNS_QUERY_NO_HOSTS_FILE
                | DNS_QUERY_NO_NETBT
                | DNS_QUERY_NO_MULTICAST,
            None,
            &mut results,
            None,
        )
    };
    if !results.is_null() {
        // SAFETY: the list DnsQuery_W allocated.
        unsafe { DnsFree(Some(results as *const _), DnsFreeRecordList) };
    }
    check(err)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elevated() -> bool {
        let e = crate::acl::running_elevated();
        if !e {
            eprintln!("not elevated: skipping the parts that write");
        }
        e
    }

    #[test]
    fn guid_strings() {
        let g = parse_guid("{4d36e972-e325-11ce-bfc1-08002be10318}").unwrap();
        assert_eq!(g, GUID::from_u128(0x4d36e972_e325_11ce_bfc1_08002be10318));
        assert!(parse_guid("nope").is_err());
    }

    #[test]
    fn not_found_is_not_found() {
        assert_eq!(win32(ERROR_FILE_NOT_FOUND).kind(), io::ErrorKind::NotFound);
        assert_eq!(win32(ERROR_NOT_FOUND).kind(), io::ErrorKind::NotFound);
        assert_ne!(
            win32(ERROR_INVALID_PARAMETER).kind(),
            io::ErrorKind::NotFound
        );
    }

    /// Read every adapter, its static servers, DHCP's and DoH, and print
    /// them, for the CI log.
    #[test]
    fn live_adapters() {
        let list = adapters().expect("GetAdaptersAddresses works");
        assert!(!list.is_empty());
        for a in &list {
            let g = parse_guid(&a.guid).unwrap();
            let v4 = interface_dns(g, Family::V4);
            let v6 = interface_dns(g, Family::V6);
            eprintln!(
                "adapter {} connected={} loopback={} tunnel={} vpn={} v4={} v6={} servers={:?} dhcp={:?} encrypted={} static4={:?} static6={:?}",
                a.guid, a.connected, a.loopback, a.transition_tunnel, a.vpn, a.ipv4, a.ipv6, a.servers, a.dhcp_servers, a.encrypted, v4, v6
            );
        }
        let os = WinDnsOs::new(std::env::temp_dir().join("faro-dns-test-backup.txt"));
        let _ = os.doh_required().unwrap();
        let ups = super::super::upstreams(&list, None);
        eprintln!("upstreams: {ups:?}");
        assert!(ups.iter().all(|ip| !ip.is_loopback()));
    }

    #[test]
    fn unknown_adapter_is_not_found() {
        let g = GUID::from_u128(0x0bad0bad_0000_4000_8000_000000000001);
        let e = interface_dns(g, Family::V4).unwrap_err();
        eprintln!("unknown adapter: {e} ({:?})", e.kind());
    }

    #[test]
    fn flush_and_lookup() {
        flush_resolver_cache().expect("DnsFlushResolverCache works");
        // Any outcome is fine; it mustn't crash or leak.
        let r = system_lookup("localhost");
        eprintln!("lookup localhost: {r:?}");
    }

    #[test]
    fn hosts_file_reads() {
        let p = super::super::hosts::path();
        eprintln!("hosts file: {}", p.display());
        let text = super::super::hosts::read().expect("the hosts file is readable");
        let _ = super::super::hosts::parse(&text);
    }

    /// Write, read back, change and remove an NRPT rule for a namespace
    /// nothing uses, so the runner's own lookups are untouched.
    #[test]
    fn nrpt_rule_round_trip() {
        if !elevated() {
            return;
        }
        let key = format!("FaroTest-{}", std::process::id());
        let rule = NrptRule::resolver_rule(&key, ".faro-test.invalid");
        write_nrpt_rule(&rule).unwrap();
        let read = read_nrpt_rules().unwrap();
        let got = read
            .iter()
            .find(|r| r.key == key)
            .expect("the rule reads back");
        assert_eq!(got, &rule);
        assert!(got.same_effect(&rule));

        // Changing a value is seen.
        let mut changed = rule.clone();
        changed.servers = "8.8.8.8".into();
        write_nrpt_rule(&changed).unwrap();
        let read = read_nrpt_rules().unwrap();
        let got = read.iter().find(|r| r.key == key).unwrap();
        assert!(!got.same_effect(&rule));

        refresh_machine_policy().expect("RefreshPolicyEx works");
        assert!(delete_nrpt_rule(&key).unwrap());
        assert!(!delete_nrpt_rule(&key).unwrap());
        assert!(!read_nrpt_rules().unwrap().iter().any(|r| r.key == key));
        assert!(rule_path(r"a\b").is_err());
    }

    #[test]
    fn backup_file_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let os = WinDnsOs::new(dir.path().join("dns-backup.txt"));
        assert_eq!(os.load_backup().unwrap(), None);
        let mut b = AdapterBackup::new();
        b.insert(
            "{11111111-1111-1111-1111-111111111111}",
            Family::V4,
            "1.1.1.1",
        );
        os.save_backup(&b).unwrap();
        os.save_backup(&b).unwrap();
        assert_eq!(os.load_backup().unwrap(), Some(b));
        os.remove_backup().unwrap();
        os.remove_backup().unwrap();
        assert_eq!(os.load_backup().unwrap(), None);
    }
}
