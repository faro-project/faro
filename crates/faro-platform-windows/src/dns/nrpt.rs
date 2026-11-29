//! The Name Resolution Policy Table rule that points Windows at Faro's
//! resolver (BLOCKING.md §8.2), and reading other rules back.
//!
//! A rule is a subkey of [`POLICY_KEY`] with these values, as
//! `Add-DnsClientNrptRule -GpoName` writes them ([MS-GPNRPT]):
//!
//! | Value | Type | Faro's rule |
//! |---|---|---|
//! | `Name` | `REG_MULTI_SZ` | `.` (every name) |
//! | `GenericDNSServers` | `REG_SZ` | `127.0.0.1;::1` |
//! | `ConfigOptions` | `REG_DWORD` | [`CONFIG_GENERIC_DNS`] |
//! | `Version` | `REG_DWORD` | [`RULE_VERSION`] |
//! | `IPSECCARestriction` | `REG_SZ` | empty |
//! | `DisplayName`, `Comment` | `REG_SZ` | say it is Faro's |
//!
//! Everything here is plain Rust; `super::win` does the registry calls.
//!
//! **Why the policy key.** The DNS Client reads rules from two places: the
//! group policy key ([`POLICY_KEY`]) and a local one
//! (`SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`).
//! When the policy key holds any rule, the local rules are ignored, so a
//! rule there can't be shadowed by a local one. The DNS Client re-reads it
//! on a machine policy refresh (`RefreshPolicyEx`), which `super::win` asks
//! for after every change. On a domain-joined computer a domain policy that
//! manages NRPT could replace the key's contents at its next refresh; the
//! watcher then sees the rule go and the service puts it back once, then
//! reports it (§11).

use std::net::IpAddr;

/// The group policy NRPT key under `HKEY_LOCAL_MACHINE`.
pub const POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

/// The name of Faro's rule: its subkey of [`POLICY_KEY`]. The MSI's
/// uninstall removes the same key (`installers/windows/restore-dns.ps1`).
pub const FARO_RULE: &str = "FaroWebFilter";

/// `ConfigOptions` bit: the rule sends its names to `GenericDNSServers`.
pub const CONFIG_GENERIC_DNS: u32 = 0x8;
/// `ConfigOptions` bit: a DirectAccess rule, whose names go to
/// `DirectAccessDNSServers`.
pub const CONFIG_DIRECT_ACCESS: u32 = 0x4;

/// The rule format Windows writes today.
pub const RULE_VERSION: u32 = 2;

/// The namespace that matches every name.
pub const ANY_NAMESPACE: &str = ".";

/// The resolver's addresses, in the order the rule lists them.
pub const RESOLVER_SERVERS: &str = "127.0.0.1;::1";

/// Shown by `Get-DnsClientNrptPolicy` and the registry editor.
pub const FARO_DISPLAY_NAME: &str = "Faro web filter";
/// The rule's `Comment`.
pub const FARO_COMMENT: &str =
    "Sends every DNS lookup to Faro's filter on this computer. Faro puts it back if it is removed.";

/// One NRPT rule, as read from (or written to) its registry key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NrptRule {
    /// The subkey's name under [`POLICY_KEY`].
    pub key: String,
    /// `Name`: the namespaces the rule applies to (`.` is every name,
    /// `.example.com` a suffix, `host.example.com` one name).
    pub namespaces: Vec<String>,
    /// `GenericDNSServers`, as stored (`;`-separated).
    pub servers: String,
    /// `ConfigOptions`.
    pub config_options: u32,
    /// `Version`.
    pub version: u32,
    /// `DisplayName` (empty if absent).
    pub display_name: String,
    /// `Comment` (empty if absent).
    pub comment: String,
}

impl NrptRule {
    /// Faro's rule: every name to `127.0.0.1` and `::1`.
    pub fn faro() -> Self {
        Self::resolver_rule(FARO_RULE, ANY_NAMESPACE)
    }

    /// A rule named `key` that sends `namespace` to the resolver. Tests use
    /// it with a namespace nothing resolves, so the computer's own lookups
    /// are untouched.
    pub fn resolver_rule(key: &str, namespace: &str) -> Self {
        Self {
            key: key.to_owned(),
            namespaces: vec![namespace.to_owned()],
            servers: RESOLVER_SERVERS.to_owned(),
            config_options: CONFIG_GENERIC_DNS,
            version: RULE_VERSION,
            display_name: FARO_DISPLAY_NAME.to_owned(),
            comment: FARO_COMMENT.to_owned(),
        }
    }

    /// Whether this rule still does what `want` (as written by Faro) does:
    /// the same namespaces, the same servers in any order, and the same
    /// options. The display name, comment and version don't change what
    /// the DNS Client does, so editing them isn't tampering.
    pub fn same_effect(&self, want: &NrptRule) -> bool {
        let mut have_ns = normalized_namespaces(&self.namespaces);
        let mut want_ns = normalized_namespaces(&want.namespaces);
        have_ns.sort();
        want_ns.sort();
        let mut have = parse_servers(&self.servers);
        let mut wanted = parse_servers(&want.servers);
        have.sort();
        have.dedup();
        wanted.sort();
        wanted.dedup();
        have_ns == want_ns && have == wanted && self.config_options == want.config_options
    }

    /// Whether the rule sends every name somewhere other than this
    /// computer: it covers `.`, and sends it to DNS servers (generic or
    /// DirectAccess) that aren't all loopback. A VPN client or a
    /// DirectAccess policy writes rules like this; one that isn't Faro's
    /// takes lookups away from Faro.
    pub fn redirects_everything(&self) -> bool {
        let covers_all = normalized_namespaces(&self.namespaces)
            .iter()
            .any(|n| n == ANY_NAMESPACE);
        if !covers_all {
            return false;
        }
        if self.config_options & CONFIG_DIRECT_ACCESS != 0 {
            return true;
        }
        if self.config_options & CONFIG_GENERIC_DNS == 0 {
            return false;
        }
        let servers = parse_servers(&self.servers);
        servers.is_empty() || !servers.iter().all(IpAddr::is_loopback)
    }

    /// Whether the rule sends some names (not all) to DNS servers other
    /// than this computer's: split DNS, as a work VPN sets up for its own
    /// domains. The names matter only if one is blocked, so the caller
    /// checks [`Self::namespaces`] against the filter.
    pub fn redirects_some(&self) -> bool {
        if self.redirects_everything() {
            return false;
        }
        if self.config_options & (CONFIG_GENERIC_DNS | CONFIG_DIRECT_ACCESS) == 0 {
            return false;
        }
        let servers = parse_servers(&self.servers);
        self.config_options & CONFIG_DIRECT_ACCESS != 0 || !servers.iter().all(IpAddr::is_loopback)
    }
}

/// Namespaces lowercased, without surrounding whitespace, `.` kept as is.
fn normalized_namespaces(ns: &[String]) -> Vec<String> {
    ns.iter()
        .map(|n| n.trim().to_ascii_lowercase())
        .filter(|n| !n.is_empty())
        .collect()
}

/// The addresses in a server list. Windows separates them with `;`, and
/// accepts `,` and spaces; anything that isn't an address is skipped.
pub fn parse_servers(s: &str) -> Vec<IpAddr> {
    s.split([';', ',', ' ', '\t'])
        .filter_map(|t| t.trim().parse::<IpAddr>().ok())
        .collect()
}

/// The strings of a `REG_MULTI_SZ` value (UTF-16, each NUL-terminated, an
/// extra NUL at the end). Tolerates a missing final NUL.
pub fn parse_multi_sz(data: &[u16]) -> Vec<String> {
    data.split(|&c| c == 0)
        .filter(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

/// A `REG_MULTI_SZ` value's bytes for `items`.
pub fn multi_sz_bytes(items: &[String]) -> Vec<u8> {
    let mut out: Vec<u16> = Vec::new();
    for i in items {
        out.extend(i.encode_utf16());
        out.push(0);
    }
    out.push(0);
    out.into_iter().flat_map(u16::to_le_bytes).collect()
}

/// A `REG_SZ` value's bytes for `s`, NUL-terminated.
pub fn sz_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn faros_rule() {
        let r = NrptRule::faro();
        assert_eq!(r.key, "FaroWebFilter");
        assert_eq!(r.namespaces, ["."]);
        assert_eq!(
            parse_servers(&r.servers),
            [
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "::1".parse().unwrap()
            ]
        );
        assert_eq!(r.config_options, CONFIG_GENERIC_DNS);
        assert!(r.same_effect(&NrptRule::faro()));
        // Faro's own rule points at loopback, so it isn't a redirect.
        assert!(!r.redirects_everything());
        assert!(!r.redirects_some());
    }

    #[test]
    fn changes_that_matter() {
        let want = NrptRule::faro();
        let mut r = want.clone();
        r.servers = "::1, 127.0.0.1".into();
        r.display_name = "renamed".into();
        r.comment.clear();
        r.version = 1;
        r.namespaces = vec![" . ".into()];
        assert!(
            r.same_effect(&want),
            "order, separators and labels don't matter"
        );

        let mut r = want.clone();
        r.servers = "127.0.0.1".into();
        assert!(!r.same_effect(&want));
        let mut r = want.clone();
        r.servers = "127.0.0.1;8.8.8.8".into();
        assert!(!r.same_effect(&want));
        let mut r = want.clone();
        r.config_options = 0;
        assert!(!r.same_effect(&want));
        let mut r = want.clone();
        r.namespaces = vec![".example.com".into()];
        assert!(!r.same_effect(&want));
        let mut r = want.clone();
        r.namespaces.push(".corp".into());
        assert!(!r.same_effect(&want));
    }

    #[test]
    fn other_rules() {
        let vpn = NrptRule {
            key: "{5ABE529B-675B-4486-8459-25A634DACC23}".into(),
            namespaces: vec![".".into()],
            servers: "100.100.100.100".into(),
            config_options: CONFIG_GENERIC_DNS,
            ..Default::default()
        };
        assert!(vpn.redirects_everything());
        assert!(!vpn.redirects_some());

        let split = NrptRule {
            namespaces: vec![".corp.example".into()],
            ..vpn.clone()
        };
        assert!(!split.redirects_everything());
        assert!(split.redirects_some());

        let direct_access = NrptRule {
            namespaces: vec![".".into()],
            servers: String::new(),
            config_options: CONFIG_DIRECT_ACCESS,
            ..Default::default()
        };
        assert!(direct_access.redirects_everything());

        // A rule for every name with no servers (DNSSEC settings only, for
        // example) sends nothing anywhere.
        let dnssec_only = NrptRule {
            namespaces: vec![".".into()],
            config_options: 0x2,
            ..Default::default()
        };
        assert!(!dnssec_only.redirects_everything());
        assert!(!dnssec_only.redirects_some());

        // Another loopback rule (a second filter on this computer) isn't a
        // way around Faro.
        let loopback = NrptRule {
            servers: "127.0.0.1".into(),
            ..vpn.clone()
        };
        assert!(!loopback.redirects_everything());
        // Generic DNS with no parseable servers: treat as a redirect, the
        // DNS Client's behaviour there isn't Faro's.
        let empty = NrptRule {
            servers: "nonsense".into(),
            ..vpn
        };
        assert!(empty.redirects_everything());
    }

    #[test]
    fn server_lists() {
        assert_eq!(
            parse_servers("1.1.1.1; 2606:4700:4700::1111,9.9.9.9 x"),
            [
                "1.1.1.1".parse::<IpAddr>().unwrap(),
                "2606:4700:4700::1111".parse().unwrap(),
                "9.9.9.9".parse().unwrap()
            ]
        );
        assert!(parse_servers("").is_empty());
    }

    #[test]
    fn multi_sz_round_trip() {
        let items = vec![".".to_owned(), ".example.com".to_owned()];
        let bytes = multi_sz_bytes(&items);
        let words: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        assert_eq!(words.last(), Some(&0));
        assert_eq!(parse_multi_sz(&words), items);
        // Without the final terminators.
        let short: Vec<u16> = ".".encode_utf16().collect();
        assert_eq!(parse_multi_sz(&short), ["."]);
        assert!(parse_multi_sz(&[0, 0]).is_empty());
        assert_eq!(sz_bytes("a"), [b'a', 0, 0, 0]);
    }
}
