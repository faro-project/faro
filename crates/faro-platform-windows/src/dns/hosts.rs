//! The hosts-file check (BLOCKING.md §8.4): Windows answers names in its
//! `hosts` file before asking any DNS server, Faro's included, so a line
//! for a blocked name gets around the filter.
//!
//! The file is `hosts` in the directory named by
//! `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\DataBasePath`,
//! `%SystemRoot%\System32\drivers\etc` unless someone moved it, which is
//! itself a way to hide a hosts file, so the path is read from there
//! ([`path`]). Parsing and matching are plain Rust.
//!
//! A line that maps a blocked name to `0.0.0.0` or a loopback address
//! blocks it harder (ad blockers write thousands of those), so each match
//! says whether it is such a sinkhole ([`HostsEntry::is_sinkhole`]); the
//! caller decides whether to report those.

use std::collections::HashSet;
use std::net::IpAddr;

/// A hosts file bigger than this is read only this far. Ad-blocking hosts
/// files run to a few megabytes.
pub const MAX_HOSTS_BYTES: usize = 16 * 1024 * 1024;

/// The default directory, before `%SystemRoot%` is expanded.
pub const DEFAULT_DATABASE_PATH: &str = r"%SystemRoot%\System32\drivers\etc";

/// One name on one line of a hosts file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsEntry {
    /// The address the line gives.
    pub address: IpAddr,
    /// The name, lowercased, without a trailing dot.
    pub name: String,
    /// The line number, from 1.
    pub line: usize,
}

impl HostsEntry {
    /// Whether the line sends the name nowhere: `0.0.0.0`, `::` or a
    /// loopback address. Such a line blocks the name rather than getting
    /// around the filter.
    pub fn is_sinkhole(&self) -> bool {
        self.address.is_unspecified() || self.address.is_loopback()
    }
}

/// An entry for a name the caller asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsMatch {
    pub entry: HostsEntry,
    /// The name it matched: the entry's own name or a parent domain of it.
    pub matched: String,
}

/// The hosts file's text: UTF-8 (with or without a byte-order mark), or
/// UTF-16 with one; anything else is read as UTF-8, replacing what isn't.
pub fn decode(bytes: &[u8]) -> String {
    let bytes = &bytes[..bytes.len().min(MAX_HOSTS_BYTES)];
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    let utf16 = |rest: &[u8], le: bool| {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| {
                if le {
                    u16::from_le_bytes(*c)
                } else {
                    u16::from_be_bytes(*c)
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    };
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16(rest, true);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return utf16(rest, false);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// Every name in a hosts file, as Windows reads it: `#` starts a comment,
/// the first field is an address, the rest are names. Lines whose first
/// field isn't an address are ignored, as Windows ignores them.
pub fn parse(text: &str) -> Vec<HostsEntry> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("");
        let mut fields = line.split_ascii_whitespace();
        let Some(addr) = fields.next() else {
            continue;
        };
        // A zone (fe80::1%12) is allowed after an IPv6 address.
        let Ok(address) = addr.split('%').next().unwrap_or(addr).parse::<IpAddr>() else {
            continue;
        };
        for name in fields {
            let name = normalize(name);
            if !name.is_empty() {
                out.push(HostsEntry {
                    address,
                    name,
                    line: i + 1,
                });
            }
        }
    }
    out
}

/// Lowercase, without a trailing dot.
fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Names to look for, each matching itself and its subdomains.
#[derive(Debug, Clone, Default)]
pub struct NameSet {
    names: HashSet<String>,
}

impl NameSet {
    pub fn new<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self {
            names: names
                .into_iter()
                .map(|n| normalize(n.as_ref()))
                .filter(|n| !n.is_empty())
                .collect(),
        }
    }

    /// The name in the set that `host` is, or is a subdomain of (the
    /// longest such one).
    pub fn matching(&self, host: &str) -> Option<&str> {
        let host = normalize(host);
        let mut rest = host.as_str();
        loop {
            if let Some(n) = self.names.get(rest) {
                return Some(n.as_str());
            }
            let (_, parent) = rest.split_once('.')?;
            rest = parent;
        }
    }
}

/// The entries of `text` for `names` or their subdomains.
pub fn find(text: &str, names: &NameSet) -> Vec<HostsMatch> {
    parse(text)
        .into_iter()
        .filter_map(|entry| {
            let matched = names.matching(&entry.name)?.to_owned();
            Some(HostsMatch { entry, matched })
        })
        .collect()
}

/// The entries of `text` for which `blocked` says yes: for checking against
/// a whole category filter rather than a list of names.
pub fn find_with(text: &str, mut blocked: impl FnMut(&str) -> bool) -> Vec<HostsEntry> {
    parse(text)
        .into_iter()
        .filter(|e| blocked(&e.name))
        .collect()
}

/// The hosts file's path for a `DataBasePath` value (already expanded),
/// or the default directory if there is none.
pub fn path_in(database_path: Option<&str>, system_root: &str) -> std::path::PathBuf {
    match database_path.map(str::trim).filter(|p| !p.is_empty()) {
        Some(dir) => std::path::Path::new(dir).join("hosts"),
        None => std::path::Path::new(system_root)
            .join(r"System32\drivers\etc")
            .join("hosts"),
    }
}

/// Where Windows reads its hosts file from.
#[cfg(windows)]
pub fn path() -> std::path::PathBuf {
    let db = super::win::registry_string_expanded(
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        "DataBasePath",
    );
    path_in(db.as_deref(), &crate::tamper::system_root())
}

/// Read the hosts file (at most [`MAX_HOSTS_BYTES`]).
#[cfg(windows)]
pub fn read() -> std::io::Result<String> {
    use std::io::Read;
    let f = std::fs::File::open(path())?;
    let mut buf = Vec::new();
    f.take(MAX_HOSTS_BYTES as u64).read_to_end(&mut buf)?;
    Ok(decode(&buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "# Copyright (c) 1993-2009 Microsoft Corp.\r\n\
        #\r\n\
        #      102.54.94.97     rhino.acme.com          # source server\r\n\
        # 127.0.0.1       localhost\r\n\
        \r\n\
        93.184.216.34   Blocked.Example.  www.blocked.example # bypass\r\n\
        0.0.0.0 ads.blocked.example\r\n\
        \t::1 cdn.other.example\r\n\
        fe80::1%12 zoned.example\r\n\
        notanaddress blocked.example\r\n\
        10.0.0.1\r\n";

    #[test]
    fn parses_like_windows() {
        let e = parse(SAMPLE);
        let names: Vec<_> = e.iter().map(|e| (e.name.as_str(), e.line)).collect();
        assert_eq!(
            names,
            [
                ("blocked.example", 6),
                ("www.blocked.example", 6),
                ("ads.blocked.example", 7),
                ("cdn.other.example", 8),
                ("zoned.example", 9),
            ]
        );
        assert!(!e[0].is_sinkhole());
        assert!(e[2].is_sinkhole());
        assert!(e[3].is_sinkhole());
    }

    #[test]
    fn matches_names_and_subdomains() {
        let set = NameSet::new(["blocked.example.", "OTHER.example"]);
        let m = find(SAMPLE, &set);
        let got: Vec<_> = m
            .iter()
            .map(|m| {
                (
                    m.entry.name.as_str(),
                    m.matched.as_str(),
                    m.entry.is_sinkhole(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("blocked.example", "blocked.example", false),
                ("www.blocked.example", "blocked.example", false),
                ("ads.blocked.example", "blocked.example", true),
                ("cdn.other.example", "other.example", true),
            ]
        );
        // A name that only ends with the same letters isn't a subdomain.
        let set = NameSet::new(["locked.example"]);
        assert!(find(SAMPLE, &set).is_empty());
        assert!(find(SAMPLE, &NameSet::new(Vec::<String>::new())).is_empty());
        assert_eq!(NameSet::new(["a.b"]).matching("x.y.A.B."), Some("a.b"));
        assert_eq!(NameSet::new(["a.b"]).matching("b"), None);
    }

    #[test]
    fn predicate() {
        let e = find_with(SAMPLE, |n| n.starts_with("www."));
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].name, "www.blocked.example");
    }

    #[test]
    fn encodings() {
        assert_eq!(decode(b"1.2.3.4 a\n"), "1.2.3.4 a\n");
        assert_eq!(decode(b"\xEF\xBB\xBF1.2.3.4 a"), "1.2.3.4 a");
        let le: Vec<u8> = [0xFF, 0xFE]
            .into_iter()
            .chain("1.2.3.4 a".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        assert_eq!(decode(&le), "1.2.3.4 a");
        let be: Vec<u8> = [0xFE, 0xFF]
            .into_iter()
            .chain("1.2.3.4 a".encode_utf16().flat_map(u16::to_be_bytes))
            .collect();
        assert_eq!(decode(&be), "1.2.3.4 a");
        assert_eq!(parse(&decode(b"1.2.3.4 caf\xE9.example")).len(), 1);
    }

    #[test]
    fn paths() {
        assert_eq!(
            path_in(None, r"C:\Windows"),
            std::path::Path::new(r"C:\Windows")
                .join(r"System32\drivers\etc")
                .join("hosts")
        );
        assert_eq!(
            path_in(Some("  "), r"C:\Windows"),
            path_in(None, r"C:\Windows")
        );
        assert_eq!(
            path_in(Some(r"D:\elsewhere"), r"C:\Windows"),
            std::path::Path::new(r"D:\elsewhere").join("hosts")
        );
    }
}
