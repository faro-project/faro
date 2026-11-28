//! What each adapter's DNS servers were before the adapter fallback
//! ([`super::Method::AdapterDns`]) pointed them at the resolver, so they can
//! be put back on Leave Faro, a clean stop and uninstall (BLOCKING.md
//! §8.2).
//!
//! It is a small text file in the state directory
//! ([`crate::layout::DNS_BACKUP`]), written before any adapter is changed.
//! The MSI's uninstall reads it too (`installers/windows/restore-dns.ps1`),
//! so the format is fixed:
//!
//! ```text
//! faro-dns-backup 1
//! {4D36E972-E325-11CE-BFC1-08002BE10318}<TAB>4<TAB>192.168.1.1,1.1.1.1
//! {4D36E972-E325-11CE-BFC1-08002BE10318}<TAB>6<TAB>
//! ```
//!
//! One line per adapter and address family (`4` or `6`): the adapter's GUID
//! in braces, then its static servers as `GetInterfaceDnsSettings` returned
//! them. Empty means the servers came from DHCP (or router
//! advertisements), and restoring sets the adapter back to automatic.
//! Lines that don't parse are skipped, by both readers.

use std::collections::BTreeMap;

use super::Family;

/// The first line of the file.
pub const HEADER: &str = "faro-dns-backup 1";

/// Each adapter's original static DNS servers, per address family.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdapterBackup {
    entries: BTreeMap<(String, Family), String>,
}

impl AdapterBackup {
    /// No adapter recorded.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether nothing is recorded.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The original servers of `guid` for `family`, if recorded (empty:
    /// automatic).
    pub fn get(&self, guid: &str, family: Family) -> Option<&str> {
        self.entries
            .get(&(normalize_guid(guid)?, family))
            .map(String::as_str)
    }

    /// Record the original servers of `guid` for `family`. Returns false
    /// (and records nothing) if the GUID or the server list wouldn't
    /// survive the file format.
    pub fn insert(&mut self, guid: &str, family: Family, servers: &str) -> bool {
        let (Some(g), true) = (normalize_guid(guid), valid_servers(servers)) else {
            return false;
        };
        self.entries.insert((g, family), servers.trim().to_owned());
        true
    }

    /// Forget one entry (after it was restored).
    pub fn remove(&mut self, guid: &str, family: Family) {
        if let Some(g) = normalize_guid(guid) {
            self.entries.remove(&(g, family));
        }
    }

    /// Every entry: `(guid, family, original servers)`.
    pub fn iter(&self) -> impl Iterator<Item = (&str, Family, &str)> {
        self.entries
            .iter()
            .map(|((g, f), s)| (g.as_str(), *f, s.as_str()))
    }

    /// The file's contents.
    pub fn to_text(&self) -> String {
        let mut out = String::from(HEADER);
        out.push_str("\r\n");
        for (g, f, s) in self.iter() {
            out.push_str(&format!("{g}\t{}\t{s}\r\n", f.tag()));
        }
        out
    }

    /// Parse the file. `None` if the header is missing (not a backup this
    /// version understands); bad lines are skipped.
    pub fn from_text(text: &str) -> Option<Self> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut lines = text.lines();
        if lines.next()?.trim() != HEADER {
            return None;
        }
        let mut b = Self::new();
        for line in lines {
            let mut parts = line.trim_end_matches('\r').split('\t');
            let (Some(g), Some(f), s) = (parts.next(), parts.next(), parts.next()) else {
                continue;
            };
            if parts.next().is_some() {
                continue;
            }
            let Some(family) = Family::from_tag(f) else {
                continue;
            };
            b.insert(g, family, s.unwrap_or(""));
        }
        Some(b)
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

/// Whether a server list holds only what an address list can: hex digits,
/// `.`, `:`, `%` (a zone), and the separators `,` `;` and space. The MSI's
/// script checks the same, since it hands the addresses to `netsh`.
pub fn valid_servers(s: &str) -> bool {
    s.len() <= 1024
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'%' | b',' | b';' | b' '))
}

/// Whether a static server list is Faro's own (only loopback addresses):
/// an adapter found like that was set by an earlier run whose backup is
/// gone, and its original is taken to be automatic.
pub fn is_resolver_only(servers: &str) -> bool {
    let addrs = super::nrpt::parse_servers(servers);
    !addrs.is_empty() && addrs.iter().all(std::net::IpAddr::is_loopback)
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: &str = "{4d36e972-e325-11ce-bfc1-08002be10318}";

    #[test]
    fn round_trip() {
        let mut b = AdapterBackup::new();
        assert!(b.insert(G, Family::V4, "192.168.1.1,1.1.1.1"));
        assert!(b.insert("8E9B1D56-0000-4000-8000-000000000001", Family::V6, ""));
        assert!(b.insert(G, Family::V6, "fe80::1%12 2001:db8::53"));
        let text = b.to_text();
        assert!(text.starts_with("faro-dns-backup 1\r\n"));
        assert!(text.contains("{4D36E972-E325-11CE-BFC1-08002BE10318}\t4\t192.168.1.1,1.1.1.1\r\n"));
        assert!(text.contains("{8E9B1D56-0000-4000-8000-000000000001}\t6\t\r\n"));
        let back = AdapterBackup::from_text(&text).unwrap();
        assert_eq!(back, b);
        assert_eq!(back.get(G, Family::V4), Some("192.168.1.1,1.1.1.1"));
        assert_eq!(
            back.get("{8e9b1d56-0000-4000-8000-000000000001}", Family::V6),
            Some("")
        );
        assert_eq!(back.get(G, Family::V6), Some("fe80::1%12 2001:db8::53"));
        assert_eq!(back.iter().count(), 3);
    }

    #[test]
    fn refuses_what_the_format_cant_hold() {
        let mut b = AdapterBackup::new();
        assert!(!b.insert("not-a-guid", Family::V4, ""));
        assert!(!b.insert(G, Family::V4, "1.1.1.1\t2.2.2.2"));
        assert!(!b.insert(G, Family::V4, "1.1.1.1\r\n{x}\t4\t"));
        assert!(!b.insert(G, Family::V4, "1.1.1.1; & calc.exe"));
        assert!(b.is_empty());
    }

    #[test]
    fn parsing_is_forgiving_but_strict_about_content() {
        assert_eq!(AdapterBackup::from_text(""), None);
        assert_eq!(AdapterBackup::from_text("something else\r\n"), None);
        let text = format!(
            "\u{feff}{HEADER}\n{G}\t4\t1.1.1.1\nbad line\n{G}\t5\t1.1.1.1\n{G}\t6\t2001:db8::1\textra\nnot-a-guid\t4\t\n{G}\t6"
        );
        let b = AdapterBackup::from_text(&text).unwrap();
        assert_eq!(b.get(G, Family::V4), Some("1.1.1.1"));
        // The extra-field line is skipped; the last, with no server field, means automatic.
        assert_eq!(b.get(G, Family::V6), Some(""));
        assert_eq!(b.iter().count(), 2);
    }

    #[test]
    fn remove_entries() {
        let mut b = AdapterBackup::new();
        b.insert(G, Family::V4, "");
        b.remove(&G.to_ascii_uppercase(), Family::V4);
        assert!(b.is_empty());
    }

    #[test]
    fn guids() {
        assert_eq!(
            normalize_guid("4d36e972-e325-11ce-bfc1-08002be10318").as_deref(),
            Some("{4D36E972-E325-11CE-BFC1-08002BE10318}")
        );
        assert_eq!(
            normalize_guid("{4d36e972-e325-11ce-bfc1-08002be1031}"),
            None
        );
        assert_eq!(normalize_guid("{4d36e972e32511cebfc108002be10318}"), None);
        assert_eq!(
            normalize_guid("{zd36e972-e325-11ce-bfc1-08002be10318}"),
            None
        );
    }

    #[test]
    fn faro_servers() {
        assert!(is_resolver_only("127.0.0.1"));
        assert!(is_resolver_only("::1"));
        assert!(is_resolver_only("127.0.0.1,::1"));
        assert!(!is_resolver_only(""));
        assert!(!is_resolver_only("127.0.0.1,1.1.1.1"));
    }
}
