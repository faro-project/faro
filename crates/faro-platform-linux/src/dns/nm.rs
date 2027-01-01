//! NetworkManager, where it writes `/etc/resolv.conf` itself: what Faro tells
//! it, and what its networks want. Pure, on every OS.
//!
//! NetworkManager writes the file again whenever it likes: at a start, a new
//! host name, a reload. So it gets a drop-in with its "global DNS", which makes
//! Faro's addresses the only ones it writes ([`dropin`]).
//!
//! ## What must hold
//!
//! 1. **The file is the evidence.** The computer counts as pointed by what
//!    `/etc/resolv.conf` names now, never by what NetworkManager says or by the
//!    drop-in alone. What NetworkManager says decides only whether it is told.
//! 2. **If NetworkManager doesn't write Faro's servers, Faro does.** The file is
//!    read again after each telling.
//! 3. **The networks' servers are read from the networks that are connected**,
//!    each time. (NetworkManager's own list, `Configuration`, stands still
//!    while a global DNS is set: seen with 1.36.6, 1.46.0 and 1.54.3.) They are
//!    written down for when it can't be asked.
//! 4. **Nothing of NetworkManager's own doing is a change**: a start, a stop,
//!    another network, and that it takes the file over when it is started
//!    beside a Faro that had the file for itself.
//! 5. **A member's work is one**: the drop-in gone or changed, the file edited,
//!    a file of settings that is read after Faro's.
//!
//! | NetworkManager | Drop-in | `/etc/resolv.conf` | Faro says | and does |
//! |---|---|---|---|---|
//! | writes it | there | Faro's servers alone, by either | pointed | nothing; tells it if it has other servers in mind, once for each of its runs; a new search list goes into the drop-in, and it is told |
//! | writes it | there | Tailscale's | pointed, [`other_vpn`] | nothing |
//! | writes it | there | a network program's (a VPN's script through openresolv) | pointed | that is the original now, its servers are asked first; Faro's version goes back in |
//! | writes it | there | anything else | a change | tells it; if that doesn't do, writes the file |
//! | writes it | gone or changed | any | a change | writes the drop-in, tells it |
//! | writes it | never written: it has only just started | Faro's, or what it wrote over that | pointed | writes the drop-in, tells it |
//! | not on the bus | there | Faro's servers alone | pointed | nothing; it reads the drop-in when it starts |
//! | not on the bus | there | anything else | as above | writes the file |
//! | not on the bus | gone or changed | any | a change; if its whole folder is gone (the package was removed) the drop-in isn't wanted any more | writes it |
//! | on the bus, but leaves the file to others | there | as without NetworkManager | | |
//!
//! [`other_vpn`]: faro_platform::dns::DnsSnapshot::other_vpn
//!
//! `tests::with_nm::every_cell_of_the_table` walks it.
//!
//! Left out: a NetworkManager that is on the bus and doesn't answer. Then
//! nothing can be told (an error, as for every program), and what is in place
//! stays. And one that runs without being on the bus: it ends with the bus.
//!
//! ## What the drop-in takes away
//!
//! With servers for every name (`[global-dns-domain-*]`) NetworkManager leaves
//! out the networks' search lists and options as well, so they go into the
//! drop-in. Seen with all three versions. Sections for single domains have no
//! effect in this way of working.

use super::DnsOs;
use crate::layout::NM_DROPIN;
use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;

/// Its main file, and its folders in the order they are read: the main file
/// comes before the last. The last word on a key counts. A file stands for
/// those of the same name in the folders before it.
const MAIN: &str = "/etc/NetworkManager/NetworkManager.conf";
const FOLDERS: [&str; 3] = [
    "/usr/lib/NetworkManager/conf.d",
    "/run/NetworkManager/conf.d",
    "/etc/NetworkManager/conf.d",
];

/// The DNS of one connected network, for IPv4 or for IPv6.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Network {
    pub vpn: bool,
    /// Of the connection that the computer goes out by.
    pub primary: bool,
    pub v6: bool,
    /// The lower, the earlier. Below zero: nobody after it is asked.
    pub priority: i32,
    pub servers: Vec<IpAddr>,
    pub search: Vec<String>,
    pub options: Vec<String>,
}

/// What NetworkManager says of itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    /// Another one for each of its runs.
    pub run: String,
    /// What its settings say for every name, whatever the networks say; empty
    /// if nothing.
    pub global: Wish,
    pub networks: Vec<Network>,
}

/// What NetworkManager would write without Faro.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wish {
    pub servers: Vec<IpAddr>,
    pub search: Vec<String>,
    pub options: Vec<String>,
}

impl Wish {
    /// The lines of a `resolv.conf` that aren't about servers.
    pub fn kept(&self) -> Vec<String> {
        [("search", &self.search), ("options", &self.options)]
            .into_iter()
            .filter(|(_, words)| !words.is_empty())
            .map(|(key, words)| format!("{key} {}", words.join(" ")))
            .collect()
    }

    /// The opposite of [`Self::kept`]: of a file that is there.
    pub fn of_lines(kept: &[String]) -> Wish {
        let mut all = Wish::default();
        for line in kept {
            let mut words = line.split_whitespace();
            let to = match words.next() {
                // (The last one counts.)
                Some("search" | "domain") => {
                    all.search.clear();
                    &mut all.search
                }
                Some("options") => &mut all.options,
                _ => continue,
            };
            words.for_each(|w| add(to, w));
        }
        all
    }
}

/// What the member's own files say of global DNS. `None`: nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Own {
    pub servers: Option<Vec<IpAddr>>,
    pub search: Option<Vec<String>>,
    pub options: Option<Vec<String>>,
}

/// Once, and only what can stand in a file: some of it comes from whoever runs
/// the network.
fn add(to: &mut Vec<String>, word: &str) {
    let plain = |c: char| c.is_alphanumeric() || ".-_:".contains(c);
    if !word.is_empty() && word.chars().all(plain) && !to.iter().any(|w| w == word) {
        to.push(word.to_owned());
    }
}

/// As NetworkManager puts the networks together.
pub fn wish(own: &Own, networks: &[Network]) -> Wish {
    let mut all = Wish::default();
    let given = |to: &mut Vec<String>, words: &Option<Vec<String>>| {
        words.iter().flatten().for_each(|w| add(to, w));
    };
    given(&mut all.search, &own.search);
    given(&mut all.options, &own.options);
    if let Some(servers) = &own.servers {
        // The networks aren't asked at all.
        all.servers.clone_from(servers);
        return all;
    }
    let says =
        |n: &&Network| !(n.servers.is_empty() && n.search.is_empty() && n.options.is_empty());
    let mut networks: Vec<&Network> = networks.iter().filter(says).collect();
    networks.sort_by_key(|n| (n.priority, !n.vpn, !n.primary, n.v6));
    if let Some(first) = networks.first().map(|n| n.priority) {
        networks.retain(|n| first >= 0 || n.priority == first);
    }
    let asked = || networks.iter().filter(|n| !n.servers.is_empty());
    let trusted = asked().all(|n| n.options.iter().any(|o| o == "trust-ad"));
    for n in &networks {
        for s in &n.servers {
            if !all.servers.contains(s) {
                all.servers.push(*s);
            }
        }
        // (`~` marks those that only say who is asked.)
        let search = n.search.iter().filter(|d| !d.starts_with('~'));
        search.for_each(|d| add(&mut all.search, d));
        for o in &n.options {
            // (`_…` are notes to itself.)
            if !o.starts_with('_') && (o != "trust-ad" || trusted) {
                add(&mut all.options, o);
            }
        }
    }
    all
}

/// Read the member's own files, as NetworkManager does.
pub fn own(os: &dyn DnsOs) -> io::Result<Own> {
    let name = |p: &String| p.rsplit('/').next().unwrap_or_default().to_owned();
    let mut folders = Vec::new();
    for folder in FOLDERS {
        let mut files = os.files_in(folder)?;
        files.retain(|f| f.ends_with(".conf") && !name(f).starts_with('.'));
        files.sort();
        folders.push(files);
    }
    let mut all = Vec::new();
    for (i, files) in folders.iter().enumerate() {
        let later: BTreeSet<String> = folders[i + 1..].iter().flatten().map(name).collect();
        if i + 1 == folders.len() {
            all.push(MAIN.to_owned());
        }
        all.extend(files.iter().filter(|f| !later.contains(&name(f))).cloned());
    }
    let mut own = Own::default();
    for path in all.iter().filter(|p| *p != NM_DROPIN) {
        let entry = os.entry(path)?;
        let text = entry.and_then(|e| super::follow(os, path, &e));
        own.read(&text.unwrap_or_default());
    }
    Ok(own)
}

impl Own {
    fn read(&mut self, text: &str) {
        let mut section = "";
        for line in text.lines().map(str::trim) {
            if let Some(name) = line.strip_prefix('[') {
                section = name.strip_suffix(']').unwrap_or_default();
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let list = value.split([',', ';', ' ']).filter(|w| !w.is_empty());
            let words = || Some(list.clone().map(str::to_owned).collect());
            match (section, key.trim()) {
                ("global-dns", "searches") => self.search = words(),
                ("global-dns", "options") => self.options = words(),
                ("global-dns-domain-*", "servers") => {
                    self.servers = Some(list.filter_map(server).collect());
                }
                _ => {}
            }
        }
    }
}

/// A server as NetworkManager writes it: an address, or since 1.52 also
/// `dns+tls://[2001:db8::1]:853#name`.
pub fn server(word: &str) -> Option<IpAddr> {
    let word = word.split_once("://").map_or(word, |(_, rest)| rest);
    let word = word.split(['#', '%']).next()?;
    let plain = || match word.strip_prefix('[') {
        Some(six) => six.split(']').next()?.parse().ok(),
        None => word.split(':').next()?.parse().ok(),
    };
    word.parse().ok().or_else(plain)
}

/// Faro's drop-in.
pub fn dropin(servers: &[IpAddr], search: &[String], options: &[String]) -> String {
    let servers: Vec<String> = servers.iter().map(IpAddr::to_string).collect();
    let mut text = super::conf::header();
    // (Also empty: what another file says would count else.)
    text += &format!(
        "[global-dns]\nsearches={}\noptions={}\n",
        search.join(","),
        options.join(",")
    );
    text += &format!("[global-dns-domain-*]\nservers={}\n", servers.join(","));
    text
}

/// What the drop-in says, if it is letter for letter what Faro writes.
pub fn read_dropin(text: &str) -> Option<Wish> {
    let mut own = Own::default();
    own.read(text);
    let wish = Wish {
        servers: own.servers?,
        search: own.search?,
        options: own.options?,
    };
    (dropin(&wish.servers, &wish.search, &wish.options) == text).then_some(wish)
}

#[cfg(test)]
mod tests {
    use super::super::conf::addresses;
    use super::*;

    fn words(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    fn network(priority: i32, servers: &str, search: &str, options: &str) -> Network {
        Network {
            priority,
            servers: addresses(servers),
            search: words(search),
            options: words(options),
            ..Network::default()
        }
    }

    #[test]
    fn the_networks_are_put_together_as_networkmanager_does() {
        let cable = network(
            100,
            "192.168.1.1",
            "home.example ~route.example",
            "ndots:2 trust-ad",
        );
        let wifi = Network {
            primary: true,
            ..network(
                100,
                "10.0.0.1 192.168.1.1",
                "cafe.example",
                "_no-add-edns0 rotate",
            )
        };
        let vpn = Network {
            vpn: true,
            ..network(50, "10.8.0.1", "corp.example", "")
        };
        let idle = network(0, "", "", "");
        let all = wish(
            &Own::default(),
            &[cable.clone(), idle, wifi.clone(), vpn.clone()],
        );
        assert_eq!(all.servers, addresses("10.8.0.1 10.0.0.1 192.168.1.1"));
        assert_eq!(
            all.kept(),
            [
                "search corp.example cafe.example home.example",
                "options rotate ndots:2"
            ]
        );
        let alone = Network {
            priority: -5,
            ..vpn
        };
        let all = wish(&Own::default(), &[cable.clone(), alone]);
        assert_eq!(
            (all.servers, all.search),
            (addresses("10.8.0.1"), words("corp.example"))
        );
        let all = wish(&Own::default(), std::slice::from_ref(&cable));
        assert_eq!(all.options, words("ndots:2 trust-ad"));
        // The member's own.
        let own = Own {
            search: Some(words("mine.example")),
            ..Own::default()
        };
        let all = wish(&own, std::slice::from_ref(&cable));
        assert_eq!(all.search, words("mine.example home.example"));
        let own = Own {
            servers: Some(addresses("9.9.9.9")),
            ..own
        };
        let all = wish(&own, &[cable]);
        assert_eq!(
            (all.servers, all.search),
            (addresses("9.9.9.9"), words("mine.example"))
        );
    }

    #[test]
    fn whoever_runs_the_network_writes_no_settings() {
        let mut n = network(100, "1.2.3.4", "a.example,b fine.example a=b", "ndots:1");
        n.search.push("x\n[main]".into());
        let all = wish(&Own::default(), &[n]);
        assert_eq!(all.search, ["fine.example"]);
    }

    #[test]
    fn the_dropin_is_known_again() {
        let servers = addresses("127.0.0.1 ::1");
        for (search, options) in [("", ""), ("a.example b.example", "ndots:2 rotate")] {
            let text = dropin(&servers, &words(search), &words(options));
            let wish = read_dropin(&text).unwrap();
            assert_eq!(wish.servers, servers);
            assert_eq!((wish.search, wish.options), (words(search), words(options)));
            assert!(super::super::conf::is_faros(&text));
            assert_eq!(
                read_dropin(&text.replace("127.0.0.1,", ""))
                    .unwrap()
                    .servers
                    .len(),
                1
            );
            assert_eq!(read_dropin(&format!("{text}[x]\n")), None);
            assert_eq!(read_dropin(&text.replace("# ", "")), None);
        }
    }

    #[test]
    fn servers_in_every_form() {
        for (word, want) in [
            ("1.2.3.4", Some("1.2.3.4")),
            ("2001:db8::1", Some("2001:db8::1")),
            ("fe80::1%eth0", Some("fe80::1")),
            ("dns+tls://1.2.3.4#a.example", Some("1.2.3.4")),
            ("dns+tls://1.2.3.4:853", Some("1.2.3.4")),
            ("dns+udp://[2001:db8::1]:53", Some("2001:db8::1")),
            ("a.example", None),
            ("", None),
        ] {
            assert_eq!(server(word), want.map(|w| w.parse().unwrap()), "{word}");
        }
    }
}
