//! What systemd-resolved asks while it can't be asked itself, from what can be
//! read: because it isn't on the bus, there is no bus, or it doesn't answer.
//! Pure over [`DnsOs`], on every OS.
//!
//! What counts is what the *running* program does, not what its files say now:
//! it reads its settings when it starts (or is told to), and nobody says on
//! the disk that it did. So two things are asked:
//!
//! 1. **Has this run read the settings that are there?** ([`has_read`]) Only if
//!    that is known of this very run and these very settings ([`Reading`]):
//!    because Faro had it read them, or because it said over the bus, while
//!    they were there, that it asks Faro. Of any other run it isn't known. The
//!    times of the files don't tell it: settings can be read and be gone again
//!    with their folder, or a link among them led elsewhere meanwhile. In doubt
//!    the answer is no: that costs a restart, which also brings it back to the
//!    bus. Its own list of the servers it asks
//!    ([`crate::layout::RESOLVEDS_FILES`]), if this run wrote one, must begin
//!    with Faro's besides.
//! 2. **What does it ask?** ([`state`]) Its own servers from the settings. Those
//!    of each network from the two places it has them from itself:
//!    systemd-networkd's notes, and its own notes of what NetworkManager,
//!    `resolvectl` and VPN programs told it, which it keeps for its next start.
//!    Both are called private by systemd. The fields read here are the same in
//!    249, 255 and 259; were they gone, a network that takes every name would
//!    not be seen until systemd-resolved is on the bus again. Delegates count
//!    unless the program is known not to read such files ([`program`]).

use super::conf::{self, Writer};
use super::resolved::{Domain, Link, OverTls, Server, State};
use super::{follow, leads_to, DnsOs, What, MOST_LINKS};
use crate::layout::{RESOLVEDS_FILES, RESOLVED_DROPIN};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;

/// Its main file, read before all others.
const MAIN: &str = "/etc/systemd/resolved.conf";
/// The folders of its drop-ins. A file in one stands for those of the same
/// name in the ones after it.
const FOLDERS: [&str; 4] = [
    "/etc/systemd/resolved.conf.d",
    "/run/systemd/resolved.conf.d",
    "/usr/local/lib/systemd/resolved.conf.d",
    "/usr/lib/systemd/resolved.conf.d",
];
/// The same for its delegates (systemd 258).
const DELEGATES: [&str; 4] = [
    "/etc/systemd/dns-delegate.d",
    "/run/systemd/dns-delegate.d",
    "/usr/local/lib/systemd/dns-delegate.d",
    "/usr/lib/systemd/dns-delegate.d",
];
/// systemd's own note of the unit: a link to the number of this run, made anew
/// before each start of the program and gone when it has stopped.
pub(super) const RUNS: &str = "/run/systemd/units/invocation:systemd-resolved.service";
/// systemd-resolved's program, and what says that it is another one.
const PROGRAM: [&str; 5] = [
    "/usr/lib/systemd/systemd-resolved",
    "/usr/lib/systemd/system/systemd-resolved.service",
    "/etc/systemd/system/systemd-resolved.service",
    "/etc/systemd/system/systemd-resolved.service.d",
    "/run/systemd/system/systemd-resolved.service.d",
];
/// systemd-networkd's notes, one for each link, by its number.
pub(super) const NETWORKDS_LINKS: &str = "/run/systemd/netif/links";
/// systemd-resolved's own, for the links that networkd doesn't manage.
pub(super) const RESOLVEDS_LINKS: &str = "/run/systemd/resolve/netif";

/// In them: the servers, the domains, those that are only for the choice (else
/// marked by `~`), DNS over TLS, asked for names that no domain fits.
const NETWORKDS_KEYS: [&str; 5] = [
    "DNS",
    "DOMAINS",
    "ROUTE_DOMAINS",
    "DNS_OVER_TLS",
    "DNS_DEFAULT_ROUTE",
];
const OWN_KEYS: [&str; 5] = ["SERVERS", "DOMAINS", "", "DNSOVERTLS", "DEFAULT_ROUTE"];

/// One run of systemd-resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// A word of its own for each.
    pub id: String,
    /// When it began or a little earlier, as [`DnsOs::changed_at`] has it.
    pub since: u64,
}

/// Which run read which settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    /// The run, and since when systemd has it as it is: told to read its files
    /// again, by whomever, it goes on as the same run. `None` if that can't be
    /// told.
    pub run: Option<String>,
    /// [`print`] of them.
    pub settings: String,
}

/// What is under way and there at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Now {
    /// The run's own word ([`Run::id`]), also if it can't be told since when
    /// systemd has it so. `None` between two runs.
    pub id: Option<String>,
    pub reading: Reading,
}

/// The files with this ending in `folders`, in the order they are read.
fn files(os: &dyn DnsOs, folders: &[&str], ending: &str) -> io::Result<Vec<String>> {
    let mut by_name = BTreeMap::new();
    for folder in folders.iter().rev() {
        for path in os.files_in(folder)? {
            let name = path.rsplit('/').next().unwrap_or_default();
            if name.ends_with(ending) && !name.starts_with('.') {
                by_name.insert(name.to_owned(), path);
            }
        }
    }
    Ok(by_name.into_values().collect())
}

fn read(os: &dyn DnsOs, path: &str) -> io::Result<String> {
    let entry = os.entry(path)?;
    let text = entry.and_then(|e| follow(os, path, &e));
    Ok(text.unwrap_or_default())
}

/// The keys and values under `[section]`.
fn settings<'a>(text: &'a str, section: &str) -> Vec<(&'a str, &'a str)> {
    let mut inside = false;
    let mut all = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[') {
            inside = name.strip_suffix(']') == Some(section);
        } else if inside && !line.starts_with(['#', ';']) {
            if let Some((key, value)) = line.split_once('=') {
                all.push((key.trim(), value.trim()));
            }
        }
    }
    all
}

/// Which files, links and folders these are and when each of them, and what it
/// leads to, last changed.
fn print(os: &dyn DnsOs, paths: &[String]) -> io::Result<String> {
    let mut all = blake3::Hasher::new();
    for path in paths {
        let mut at = path.clone();
        for _ in 0..MOST_LINKS {
            let changed = os.changed_at(&at)?;
            all.update(format!("{at}\0{changed:?}\0").as_bytes());
            match os.entry(&at) {
                Ok(Some(e)) => match e.what {
                    What::Link(target) => at = leads_to(&at, &target),
                    What::File(_) => break,
                },
                Ok(None) => break,
                Err(e) if e.kind() == io::ErrorKind::IsADirectory => break,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(all.finalize().to_hex()[..32].to_owned())
}

/// The program that is systemd-resolved here. Whether it knows delegates is
/// known only from itself, and holds for its next run if this is the same.
pub fn program(os: &dyn DnsOs) -> io::Result<String> {
    print(os, &PROGRAM.map(str::to_owned))
}

/// The settings that decide what it asks for any name: Faro's drop-in, what is
/// read after it, the delegates. Members' files that are read before Faro's
/// don't count (their folder does).
fn settings_now(os: &dyn DnsOs, delegates: bool) -> io::Result<String> {
    let mut all: Vec<String> = files(os, &FOLDERS, ".conf")?;
    let faros = RESOLVED_DROPIN.rsplit('/').next();
    all.retain(|f| f.rsplit('/').next() >= faros);
    all.extend(FOLDERS.map(str::to_owned));
    if delegates {
        for path in files(os, &DELEGATES, ".dns-delegate")? {
            let folders = dropins_of(&path);
            let folders = folders.each_ref().map(String::as_str);
            all.extend(files(os, &folders, ".conf")?);
            all.extend(folders.map(str::to_owned));
            all.push(path);
        }
        all.extend(DELEGATES.map(str::to_owned));
    }
    print(os, &all)
}

/// The folders of the drop-ins of the delegate at `path`.
fn dropins_of(path: &str) -> [String; 4] {
    let name = path.rsplit('/').next().unwrap_or_default();
    DELEGATES.map(|folder| format!("{folder}/{name}.d"))
}

/// The run that is under way, and the settings that are there. `delegates`: it
/// may know those.
pub fn now(os: &dyn DnsOs, delegates: bool) -> io::Result<Now> {
    let id = || Ok::<_, io::Error>(os.resolveds_run()?.map(|run| run.id));
    let (mut its, mut run) = (None, None);
    // Between two runs there is none for a moment.
    for _ in 0..3 {
        let Some(before) = id()? else { continue };
        // One that can't be told isn't "the same as before".
        let since = os.resolveds_state_since();
        if id()?.as_ref() == Some(&before) {
            run = since.ok().map(|since| match since {
                Some(since) => format!("{before}/{since}"),
                None => before.clone(),
            });
            its = Some(before);
            break;
        }
    }
    let settings = settings_now(os, delegates)?;
    Ok(Now {
        id: its,
        reading: Reading { run, settings },
    })
}

/// Whether the systemd-resolved that runs has read the settings that are there
/// now, Faro's among them. `known`: what is known to have been read. `None` if
/// the run that is under way isn't the one in `now`, of which alone anything is
/// known: look again. That is so when it is restarted between the two
/// questions, which a computer where all is well does too.
pub fn has_read(
    os: &dyn DnsOs,
    faros: &[IpAddr],
    now: &Now,
    known: &[Option<&Reading>],
) -> io::Result<Option<bool>> {
    let Some(run) = os.resolveds_run()? else {
        // Gone: the next one reads them when it starts. Unless that has
        // happened by now.
        return Ok((!os.services()?.resolved).then_some(true));
    };
    if now.id.as_ref() != Some(&run.id) {
        return Ok(None);
    }
    if now.reading.run.is_none() || !known.contains(&Some(&now.reading)) {
        return Ok(Some(false));
    }
    let list = RESOLVEDS_FILES[1];
    // One from before is of another run, or what this one would write is the
    // same: systemd 259 leaves the file then.
    if os.changed_at(list)?.is_none_or(|at| at < run.since) {
        return Ok(Some(true));
    }
    let asked = conf::parse(&read(os, list)?).servers;
    let first = asked.get(..faros.len()).unwrap_or_default();
    Ok(Some(faros.iter().all(|ip| first.contains(ip))))
}

/// What its settings say, without the links: its own servers, and the
/// delegates.
pub fn own(os: &dyn DnsOs, delegates: bool) -> io::Result<State> {
    let mut state = State::default();
    let mut all = vec![MAIN.to_owned()];
    all.extend(files(os, &FOLDERS, ".conf")?);
    for path in all {
        let text = read(os, &path)?;
        for (key, value) in settings(&text, "Resolve") {
            match (key, value) {
                ("DNS", "") => state.servers.clear(),
                ("DNS", v) => state.servers.extend(servers(v)),
                ("FallbackDNS", "") => state.fallback.clear(),
                ("FallbackDNS", v) => state.fallback.extend(servers(v)),
                ("Domains", "") => state.domains.clear(),
                ("Domains", v) => state.domains.extend(domains(v)),
                ("DNSOverTLS", v) => state.over_tls = over_tls(v),
                _ => {}
            }
        }
    }
    if delegates {
        for path in files(os, &DELEGATES, ".dns-delegate")? {
            state.links.push(delegate(os, &path, state.over_tls)?);
        }
    }
    Ok(state)
}

/// What it asks, if it has read its settings.
pub fn state(os: &dyn DnsOs, delegates: bool) -> io::Result<State> {
    let mut state = own(os, delegates)?;
    state.links.splice(0..0, links(os, state.over_tls)?);
    if state.links.iter().any(Link::takes_all) {
        let vpns = os.vpns(&state.links);
        for l in &mut state.links {
            l.vpn = vpns.contains(&l.index);
        }
    }
    // It lists servers that nothing here explains: its built-in ones, which
    // it asks if there are no others.
    let list = read(os, RESOLVEDS_FILES[1])?;
    if Writer::of(&list) == Some(Writer::Resolved) {
        let known = |ip: &IpAddr| {
            let mut all = state.links.iter().flat_map(|l| &l.servers);
            state.servers.iter().any(|s| s.ip == *ip) || all.any(|s| s.ip == *ip)
        };
        let mut others = conf::parse(&list).servers;
        others.retain(|ip| !known(ip));
        state.fallback.extend(others.into_iter().map(Server::from));
    }
    Ok(state)
}

/// The links that it has servers or domains of.
fn links(os: &dyn DnsOs, over_tls_else: OverTls) -> io::Result<Vec<Link>> {
    let number = |path: String| path.rsplit('/').next()?.parse::<u32>().ok();
    let mut numbers: BTreeSet<u32> = BTreeSet::new();
    for folder in [NETWORKDS_LINKS, RESOLVEDS_LINKS] {
        numbers.extend(os.files_in(folder)?.into_iter().filter_map(number));
    }
    let mut all = Vec::new();
    for index in numbers {
        // The note of a link that is gone may be left.
        let Some(name) = os.link_name(index) else {
            continue;
        };
        let networkds = read(os, &format!("{NETWORKDS_LINKS}/{index}"))?;
        let managed = value(&networkds, "ADMIN_STATE")
            .is_some_and(|s| !["pending", "initialized", "unmanaged"].contains(&s));
        let (its, keys) = if managed {
            (networkds, NETWORKDS_KEYS)
        } else {
            (read(os, &format!("{RESOLVEDS_LINKS}/{index}"))?, OWN_KEYS)
        };
        let [servers_, domains_, routes, tls, default_route] =
            keys.map(|key| value(&its, key).unwrap_or_default());
        let mut link = Link {
            index,
            name,
            servers: servers(servers_),
            domains: domains(domains_),
            over_tls: match tls {
                "" => over_tls_else,
                word => over_tls(word),
            },
            ..Link::default()
        };
        link.domains
            .extend(domains(routes).into_iter().map(|d| Domain {
                route_only: true,
                ..d
            }));
        link.default_route = match default_route {
            // As it decides itself.
            "" => !link.domains.iter().any(|d| d.route_only),
            word => word == "yes",
        };
        if !(link.servers.is_empty() && link.domains.is_empty()) {
            all.push(link);
        }
    }
    Ok(all)
}

fn delegate(os: &dyn DnsOs, path: &str, over_tls: OverTls) -> io::Result<Link> {
    let mut its = Link {
        name: path.rsplit('/').next().unwrap_or_default().to_owned(),
        over_tls,
        delegate: true,
        ..Link::default()
    };
    let mut text = read(os, path)?;
    let folders = dropins_of(path);
    for more in files(os, &folders.each_ref().map(String::as_str), ".conf")? {
        text += "\n";
        text += &read(os, &more)?;
    }
    for (key, value) in settings(&text, "Delegate") {
        match (key, value) {
            ("DNS", "") => its.servers.clear(),
            ("DNS", v) => its.servers.extend(servers(v)),
            ("Domains", "") => its.domains.clear(),
            ("Domains", v) => its.domains.extend(domains(v)),
            ("DefaultRoute", v) => its.default_route = matches!(v, "yes" | "true" | "1" | "on"),
            _ => {}
        }
    }
    Ok(its)
}

fn value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let mut lines = text.lines().filter_map(|l| l.split_once('='));
    lines.find(|(k, _)| *k == key).map(|(_, v)| v)
}

/// As systemd reads a yes or no, and one more word.
fn over_tls(word: &str) -> OverTls {
    match word {
        "true" | "1" | "on" | "y" | "t" => OverTls::Yes,
        w => OverTls::of(w),
    }
}

fn domains(words: &str) -> Vec<Domain> {
    let mut all: Vec<Domain> = words.split_whitespace().map(Domain::read).collect();
    for d in &mut all {
        if d.name.len() > 1 {
            d.name = d.name.trim_end_matches('.').to_owned();
        }
    }
    all
}

fn servers(words: &str) -> Vec<Server> {
    words.split_whitespace().filter_map(server).collect()
}

/// `ADDRESS[:PORT][%INTERFACE][#NAME]`, IPv6 with a port in brackets.
fn server(word: &str) -> Option<Server> {
    let word = word.split('#').next()?;
    let plain = |w: &str| w.split('%').next()?.parse::<IpAddr>().ok();
    if let Some(ip) = plain(word) {
        return Some(ip.into());
    }
    let (ip, rest) = match word.strip_prefix('[') {
        Some(w) => {
            let (ip, rest) = w.split_once(']')?;
            (ip, rest.strip_prefix(':')?)
        }
        None => word.split_once(':')?,
    };
    let port: u16 = rest.split('%').next()?.parse().ok()?;
    Some(Server {
        ip: plain(ip)?,
        port: (port != 53).then_some(port),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servers_as_systemd_writes_them() {
        let port = |ip: &str, port| Server {
            ip: ip.parse().unwrap(),
            port,
        };
        let table = [
            ("192.168.1.1", Some(port("192.168.1.1", None))),
            ("192.168.1.1:53", Some(port("192.168.1.1", None))),
            (
                "10.5.5.3:5353#x.example",
                Some(port("10.5.5.3", Some(5353))),
            ),
            ("1.1.1.1#one.example", Some(port("1.1.1.1", None))),
            ("fe80::1%3", Some(port("fe80::1", None))),
            ("fe80::1%eth0#x", Some(port("fe80::1", None))),
            ("[2001:db8::1]:853#x", Some(port("2001:db8::1", Some(853)))),
            ("[fe80::1]:853%eth0", Some(port("fe80::1", Some(853)))),
            ("10.0.0.1:853%eth0", Some(port("10.0.0.1", Some(853)))),
            ("", None),
            ("[::1", None),
            ("1.1.1.1:x", None),
            ("a.name", None),
        ];
        for (word, want) in table {
            assert!(server(word) == want, "{word}");
        }
    }

    #[test]
    fn only_the_section_and_no_comments() {
        let text =
            "DNS=0\n[Other]\nDNS=1\n[Resolve]\n#DNS=2\n;DNS=3\n DNS = 4 \nDNS=\n[Else]\nDNS=5\n";
        assert_eq!(settings(text, "Resolve"), [("DNS", "4"), ("DNS", "")]);
        assert_eq!(value("DNS_OVER_TLS=yes\nDNS=a b\n", "DNS"), Some("a b"));
    }
}
