//! systemd-resolved: what it asks now, whether that is Faro alone, whom Faro
//! asks in turn, and Faro's drop-in. Pure, on every OS; `resolved_bus` talks
//! to it.
//!
//! ## How it chooses
//!
//! resolved has servers of its own (`resolved.conf`: the global ones) and the
//! servers of each link. A name goes to whoever has the longest domain that
//! fits it, and to *all* of those if several have it (`resolved-dns-query.c`).
//! `~.` fits every name. So with Faro's servers as the only global ones, and
//! `~.` with them:
//!
//! * a link that is only a default route is never asked: it has no domain that
//!   fits. Such links are left alone;
//! * a link with `~.` of its own is asked **as well**, and the first answer
//!   counts: some lookups go past Faro. The same for one more global server;
//! * a link's ordinary domains (`corp.example`, of a work VPN or a home
//!   network) fit better than `~.`: those names go to the link's server, past
//!   Faro. That is what they are for, and it isn't reported, as on a Mac.
//!
//! ## The drop-in
//!
//! Lists in several files add up, so each is emptied before it is filled. The
//! files are read in the order of their names, whatever folder they are in.
//! Members' own are called `dns_servers.conf` or the like, so Faro's begins
//! with `zz`: called `90-…` it would be read first and its servers would only
//! be added to.
//!
//! `DNSSEC=no`: Faro's "there is no such name" for a blocked site has no
//! signature, and resolved would call it a failure instead of an answer.
//!
//! ## The note
//!
//! The empty `DNS=` hides the member's own global servers, so what they were
//! is kept, with the links that Faro changed, in [`Note`].

use super::conf;
use super::unheard::Reading;
use std::net::IpAddr;

/// Faro's resolver is asked no more than this many (`faro_dnsfilter`).
pub const MAX_UPSTREAMS: usize = 8;

/// A server, and its port if it isn't the usual one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Server {
    pub ip: IpAddr,
    pub port: Option<u16>,
}

impl From<IpAddr> for Server {
    fn from(ip: IpAddr) -> Self {
        Server { ip, port: None }
    }
}

/// A domain whose names go here. (No `Debug` outside of tests: it may be a
/// workplace's.)
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct Domain {
    /// Without a dot at its end; `.` is every name.
    pub name: String,
    /// `~name`: only for this choice, not added to short names.
    pub route_only: bool,
}

impl Domain {
    pub fn everything() -> Domain {
        Domain {
            name: ".".into(),
            route_only: true,
        }
    }

    /// Its words in a list.
    pub fn read(word: &str) -> Domain {
        let name = word.strip_prefix('~');
        Domain {
            name: name.unwrap_or(word).to_owned(),
            route_only: name.is_some(),
        }
    }

    fn is_everything(&self) -> bool {
        self.name == "." || self.name.is_empty()
    }

    /// As `resolved.conf` has it.
    fn words(&self) -> String {
        format!("{}{}", if self.route_only { "~" } else { "" }, self.name)
    }
}

/// DNS over TLS.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OverTls {
    #[default]
    No,
    /// Tried first, and done without if the server can't.
    Opportunistic,
    Yes,
}

impl OverTls {
    /// resolved's word for it.
    pub fn of(word: &str) -> OverTls {
        match word {
            "yes" => OverTls::Yes,
            "opportunistic" => OverTls::Opportunistic,
            _ => OverTls::No,
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub name: String,
    pub servers: Vec<Server>,
    pub domains: Vec<Domain>,
    pub default_route: bool,
    pub over_tls: OverTls,
    /// A VPN's: a tunnel, or what NetworkManager calls one.
    pub vpn: bool,
    /// No link, but a "delegate" (systemd 258): a file of the member's that
    /// gives some names to servers of its own. Only the file changes it.
    pub delegate: bool,
}

impl Link {
    /// Asked for every name. (One without a server never is.)
    pub fn takes_all(&self) -> bool {
        !self.servers.is_empty() && self.domains.iter().any(Domain::is_everything)
    }

    /// Its domains without `~.`.
    pub fn without_everything(&self) -> Vec<Domain> {
        let mut left = self.domains.clone();
        left.retain(|d| !d.is_everything());
        left
    }
}

/// What resolved asks now. No `Debug`: it holds the network's servers and
/// domains.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct State {
    /// The global ones.
    pub servers: Vec<Server>,
    pub domains: Vec<Domain>,
    pub over_tls: OverTls,
    /// Asked if there is no other server at all.
    pub fallback: Vec<Server>,
    pub links: Vec<Link>,
    /// The user it runs as.
    pub user: Option<u32>,
    /// It said that it doesn't know delegates (before systemd 258).
    pub no_delegates: bool,
}

/// What came of telling resolved to read its files again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Told {
    /// It has read them.
    Yes,
    /// It doesn't run. It reads them when it starts.
    NotRunning,
    /// systemd can't be reached, neither over the bus nor by `systemctl`. If
    /// resolved runs, it goes on with what it read before.
    NoWay,
    /// The computer is shutting down, where nothing can be started.
    ShuttingDown,
}

/// Who is asked for a name that no link has a domain for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Faro alone.
    Faro,
    /// A VPN as well.
    Vpn,
    /// Others as well, over TLS.
    Encrypted,
    /// Others, or Faro in a way that doesn't work.
    Others,
}

impl State {
    /// All of what the drop-in says is in force, and nothing else is global.
    pub fn is_faros(&self, faros: &[IpAddr]) -> bool {
        self.only_faros_servers(faros)
            && self.takes_all()
            // Faro's resolver doesn't speak it. (Opportunistic is only a
            // detour.)
            && self.over_tls != OverTls::Yes
    }

    /// The same, and no file gives every name to another server besides.
    pub fn own_is_faros(&self, faros: &[IpAddr]) -> bool {
        let mut delegates = self.links.iter().filter(|l| l.delegate);
        self.is_faros(faros) && !delegates.any(Link::takes_all)
    }

    fn only_faros_servers(&self, faros: &[IpAddr]) -> bool {
        !faros.is_empty()
            && self.servers.len() == faros.len()
            && faros.iter().all(|ip| self.servers.contains(&(*ip).into()))
    }

    fn takes_all(&self) -> bool {
        self.domains.iter().any(Domain::is_everything)
    }

    /// Links that are asked for every name and are no VPN's.
    pub fn competing(&self) -> impl Iterator<Item = &Link> {
        self.links.iter().filter(|l| l.takes_all() && !l.vpn)
    }

    pub fn effect(&self, faros: &[IpAddr]) -> Effect {
        let global = self.is_faros(faros);
        // Whatever is wrong is wrong over TLS: only that may be reported as
        // such. The rest can be put right first.
        let global_over_tls =
            !global && !self.only_faros_servers(faros) && self.over_tls != OverTls::No;
        let mut competing = self.competing().peekable();
        if !global && !global_over_tls {
            Effect::Others
        } else if global && competing.peek().is_none() {
            if self.links.iter().any(Link::takes_all) {
                Effect::Vpn
            } else {
                Effect::Faro
            }
        } else if competing.all(|l| l.over_tls != OverTls::No) {
            Effect::Encrypted
        } else {
            Effect::Others
        }
    }
}

/// What Faro noted when it told resolved, as lines of plain text.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Note {
    /// The addresses resolved was pointed at.
    pub servers: Vec<IpAddr>,
    /// The global servers there were, and whether they were asked for every
    /// name.
    pub global: Vec<IpAddr>,
    pub global_first: bool,
    /// The global domains that are added to short names. They stay.
    pub search: Vec<String>,
    /// Faro made the folder of the drop-in.
    pub made_folder: bool,
    /// The links whose `~.` Faro took away, since this start of the computer.
    pub links: Vec<Changed>,
    /// Which run of resolved is known to have read the drop-in, and what else
    /// there was then. Nothing while it must still be told.
    pub read: Option<Reading>,
    /// The program that said that it doesn't know delegates
    /// ([`super::unheard::program`]).
    pub no_delegates: Option<String>,
}

/// A link that Faro changed.
#[derive(Clone, PartialEq, Eq)]
pub struct Changed {
    /// The start of the computer it was changed in: no setting outlives it.
    pub boot: String,
    pub index: u32,
    pub name: String,
    pub before: Vec<Domain>,
}

impl Changed {
    /// Nobody has changed it since, so that it can be changed back.
    pub fn still_so(&self, boot: &str, link: &Link) -> bool {
        let mut left = self.before.clone();
        left.retain(|d| !d.is_everything());
        self.boot == boot
            && self.index == link.index
            && self.name == link.name
            && link.domains == left
    }
}

impl Note {
    /// From what resolved asks before it is told. `elsewhere`: servers that it
    /// only has from a `resolv.conf` that others write, which are read there.
    pub fn of(state: &State, faros: &[IpAddr], elsewhere: &[IpAddr]) -> Note {
        let mut global = usable(&state.servers, faros);
        global.retain(|ip| !elsewhere.contains(ip));
        Note {
            servers: faros.to_vec(),
            global_first: !global.is_empty() && state.takes_all(),
            global,
            search: search_of(&state.domains),
            made_folder: false,
            links: Vec::new(),
            read: None,
            no_delegates: None,
        }
    }

    pub fn text(&self) -> String {
        let yes = |b: bool| if b { "yes" } else { "no" };
        let mut text = format!(
            "# What systemd-resolved was before Faro.\nservers={}\nglobal={}\nglobal-first={}\nsearch={}\nmade-folder={}\n",
            conf::words(&self.servers),
            conf::words(&self.global),
            yes(self.global_first),
            self.search.join(" "),
            yes(self.made_folder),
        );
        for l in &self.links {
            let domains: Vec<String> = l.before.iter().map(Domain::words).collect();
            text += &format!(
                "link={} {} {} {}\n",
                l.boot,
                l.index,
                l.name,
                domains.join(" ")
            );
        }
        if let Some(Reading {
            run: Some(run),
            settings,
        }) = &self.read
        {
            text += &format!("read={settings} {run}\n");
        }
        if let Some(program) = &self.no_delegates {
            text += &format!("no-delegates={program}\n");
        }
        text
    }

    /// `None` if it makes no sense.
    pub fn read(text: &str) -> Option<Note> {
        let value = |key: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        };
        let link = |l: &str| {
            let mut words = l.strip_prefix("link=")?.split_whitespace();
            Some(Changed {
                boot: words.next()?.to_owned(),
                index: words.next()?.parse().ok()?,
                name: words.next()?.to_owned(),
                before: words.map(Domain::read).collect(),
            })
        };
        let servers = conf::addresses(value("servers")?);
        (!servers.is_empty()).then(|| Note {
            servers,
            global: value("global").map(conf::addresses).unwrap_or_default(),
            global_first: value("global-first") == Some("yes"),
            search: value("search").map(words).unwrap_or_default(),
            made_folder: value("made-folder") == Some("yes"),
            links: text.lines().filter_map(link).collect(),
            read: value("read").and_then(|v| {
                let (settings, run) = v.split_once(' ')?;
                Some(Reading {
                    run: Some(run.to_owned()),
                    settings: settings.to_owned(),
                })
            }),
            no_delegates: value("no-delegates").map(str::to_owned),
        })
    }

    /// What can still be known from the drop-in if the note is lost.
    pub fn from_dropin(text: &str) -> Note {
        let last = |key: &str| {
            text.lines()
                .rev()
                .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
                .unwrap_or_default()
        };
        let mut servers = conf::addresses(last("DNS"));
        servers.retain(IpAddr::is_loopback);
        Note {
            servers,
            global: conf::network_in(text),
            search: search_of(
                &words(last("Domains"))
                    .iter()
                    .map(|w| Domain::read(w))
                    .collect::<Vec<_>>(),
            ),
            ..Note::default()
        }
    }

    /// The drop-in that goes with it.
    pub fn dropin(&self) -> String {
        let mut text = conf::header();
        text += &conf::network_comment(&self.global);
        let mut domains = vec![Domain::everything().words()];
        domains.extend(self.search.iter().cloned());
        text += &format!(
            "[Resolve]\n\
             DNS=\n\
             DNS={}\n\
             Domains=\n\
             Domains={}\n\
             DNSOverTLS=no\n\
             DNSSEC=no\n",
            conf::words(&self.servers),
            domains.join(" ")
        );
        text
    }
}

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

/// The ones that are added to short names. Only plain ones: they go into a
/// file.
fn search_of(domains: &[Domain]) -> Vec<String> {
    let plain = |n: &str| {
        n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    };
    let all = domains
        .iter()
        .filter(|d| !d.route_only && !d.is_everything() && plain(&d.name));
    all.map(|d| d.name.clone()).collect()
}

/// The ones that can be asked: with another port than the usual one Faro's
/// resolver can't.
fn usable(servers: &[Server], faros: &[IpAddr]) -> Vec<IpAddr> {
    let plain = servers.iter().filter(|s| s.port.is_none());
    conf::usable(&plain.map(|s| s.ip).collect::<Vec<_>>(), faros)
}

/// What else decides whom Faro asks.
#[derive(Default)]
pub struct Around<'a> {
    pub faros: &'a [IpAddr],
    /// The servers of a `resolv.conf` that isn't resolved's.
    pub file: &'a [IpAddr],
    /// This computer's own addresses.
    pub own: &'a [IpAddr],
    /// There is a way out of this computer.
    pub online: bool,
}

/// The servers for Faro to ask, in order: those of the links that resolved
/// would ask for any name, a VPN's first (only it knows its names); the global
/// ones; those of a `resolv.conf` of somebody else's.
///
/// Faro's resolver asks them in this order (`faro_dnsfilter::failover`): one
/// that is silent is passed over until it answers again, and an error goes on
/// to the next. "No such name" is the answer, whoever gives it, so nothing may
/// be in the list that doesn't know every name as well as the others. The
/// servers of a link that is asked for its own domains only, and resolved's
/// public ones for want of any, are given only if there is nothing else; and
/// those last ones not to a computer that is offline, which would then be
/// pointed before it has a network.
pub fn upstreams(state: &State, note: Option<&Note>, around: &Around<'_>) -> Vec<IpAddr> {
    let mut links: Vec<&Link> = state.links.iter().collect();
    links.sort_by_key(|l| (!l.takes_all(), !l.vpn, l.index));
    let of = |any: bool| -> Vec<Server> {
        let asked = |l: &&&Link| l.takes_all() || l.default_route;
        links
            .iter()
            .filter(|l| asked(l) == any)
            .flat_map(|l| l.servers.clone())
            .collect()
    };
    let (global, first) = match note {
        Some(n) => (n.global.clone(), n.global_first),
        None => (usable(&state.servers, around.faros), state.takes_all()),
    };
    let links = usable(&of(true), around.faros);
    let mut all = if first {
        [global, links].concat()
    } else {
        [links, global].concat()
    };
    all.extend(around.file);
    let mut all = conf::usable(&all, around.faros);
    if all.is_empty() {
        all = usable(&of(false), around.faros);
    }
    if all.is_empty() && around.online {
        all = usable(&state.fallback, around.faros);
    }
    // A forwarder here may lead back to Faro.
    if all.iter().any(|ip| !around.own.contains(ip)) {
        all.retain(|ip| !around.own.contains(ip));
    }
    all.truncate(MAX_UPSTREAMS);
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(s: &str) -> Vec<IpAddr> {
        conf::addresses(s)
    }

    fn servers(s: &str) -> Vec<Server> {
        ips(s).into_iter().map(Server::from).collect()
    }

    fn domains(s: &str) -> Vec<Domain> {
        s.split_whitespace().map(Domain::read).collect()
    }

    /// `kind`: letters for d(efault route), v(pn), t(ls), o(pportunistic),
    /// f(ile: a delegate).
    fn link(index: u32, kind: &str, its: &str, its_domains: &str) -> Link {
        Link {
            index,
            name: format!("link{index}"),
            servers: servers(its),
            domains: domains(its_domains),
            default_route: kind.contains('d'),
            vpn: kind.contains('v'),
            delegate: kind.contains('f'),
            over_tls: match kind {
                k if k.contains('t') => OverTls::Yes,
                k if k.contains('o') => OverTls::Opportunistic,
                _ => OverTls::No,
            },
        }
    }

    fn state(global: &str, its_domains: &str, tls: &str, links: &[Link]) -> State {
        State {
            servers: servers(global),
            domains: domains(its_domains),
            over_tls: OverTls::of(tls),
            fallback: servers("9.9.9.9 1.1.1.1"),
            links: links.to_vec(),
            user: None,
            no_delegates: false,
        }
    }

    #[test]
    fn who_is_asked_is_sorted() {
        use Effect::{Encrypted, Faro, Others, Vpn};
        const LO: &str = "127.0.0.1 ::1";
        let lan = || link(2, "d", "192.168.1.1", "home.example");
        let table: &[(&str, State, Effect)] = &[
            (
                "Faro and a home network",
                state(LO, "~.", "no", &[lan()]),
                Faro,
            ),
            (
                "in another order",
                state("::1 127.0.0.1", "~.", "no", &[]),
                Faro,
            ),
            (
                "with search domains",
                state(LO, "~. corp.example", "no", &[]),
                Faro,
            ),
            (
                "opportunistic, which goes round",
                state(LO, "~.", "opportunistic", &[]),
                Faro,
            ),
            (
                "a work VPN with its own domains",
                state(
                    LO,
                    "~.",
                    "no",
                    &[lan(), link(3, "v", "10.0.0.1", "~corp.example")],
                ),
                Faro,
            ),
            (
                "a link for everything without a server",
                state(LO, "~.", "no", &[link(3, "", "", "~.")]),
                Faro,
            ),
            (
                "TLS on a link that isn't asked",
                state(LO, "~.", "no", &[link(2, "dt", "1.1.1.1", "")]),
                Faro,
            ),
            ("not told yet", state("", "", "no", &[lan()]), Others),
            ("one missing", state("127.0.0.1", "~.", "no", &[]), Others),
            ("not for every name", state(LO, "", "no", &[]), Others),
            (
                "one more",
                state("127.0.0.1 ::1 8.8.8.8", "~.", "no", &[]),
                Others,
            ),
            (
                "one twice",
                state("127.0.0.1 ::1 ::1", "~.", "no", &[]),
                Others,
            ),
            ("others", state("8.8.8.8", "~.", "no", &[]), Others),
            (
                "one more, over TLS",
                state("127.0.0.1 ::1 8.8.8.8", "~.", "yes", &[]),
                Encrypted,
            ),
            (
                "others, over TLS",
                state("8.8.8.8", "", "opportunistic", &[]),
                Encrypted,
            ),
            (
                "Faro over TLS, which it can't",
                state(LO, "~.", "yes", &[]),
                Others,
            ),
            (
                "a link for everything",
                state(
                    LO,
                    "~.",
                    "no",
                    &[link(2, "d", "192.168.1.1", "home.example ~.")],
                ),
                Others,
            ),
            (
                "the same over TLS",
                state(LO, "~.", "no", &[link(2, "dt", "1.1.1.1", "~.")]),
                Encrypted,
            ),
            (
                "or tried over TLS",
                state(LO, "~.", "no", &[link(2, "do", "1.1.1.1", "~.")]),
                Encrypted,
            ),
            (
                "one with and one without: the one without can be put right",
                state(
                    LO,
                    "~.",
                    "no",
                    &[link(2, "dt", "1.1.1.1", "~."), link(3, "", "8.8.8.8", "~.")],
                ),
                Others,
            ),
            (
                "a delegate for everything",
                state(LO, "~.", "no", &[link(0, "f", "8.8.8.8", "~.")]),
                Others,
            ),
            (
                "a VPN for everything",
                state(LO, "~.", "no", &[lan(), link(3, "v", "10.0.0.1", "~.")]),
                Vpn,
            ),
            (
                "a VPN over TLS is a VPN",
                state(LO, "~.", "no", &[link(3, "vt", "10.0.0.1", "~.")]),
                Vpn,
            ),
            (
                "a VPN and an ordinary link",
                state(
                    LO,
                    "~.",
                    "no",
                    &[
                        link(2, "d", "1.1.1.1", "~."),
                        link(3, "v", "10.0.0.1", "~."),
                    ],
                ),
                Others,
            ),
            (
                "a VPN, and Faro isn't asked at all",
                state("", "", "no", &[link(3, "v", "10.0.0.1", "~.")]),
                Others,
            ),
        ];
        for (what, state, want) in table {
            assert_eq!(state.effect(&ips(LO)), *want, "{what}");
        }
        // The same address, another program.
        let mut other = state(LO, "~.", "no", &[]);
        other.servers[0].port = Some(5353);
        assert_eq!(other.effect(&ips(LO)), Others);
        assert_eq!(state("", "", "no", &[]).effect(&[]), Others);
    }

    #[test]
    fn whom_faro_asks() {
        const LO: &str = "127.0.0.1 ::1";
        let lan = || link(2, "d", "192.168.1.1 192.168.1.2", "home.example");
        let split = || link(3, "v", "10.0.0.1", "~corp.example");
        let note = |global: &str, first| Note {
            servers: ips(LO),
            global: ips(global),
            global_first: first,
            ..Note::default()
        };
        // What; before Faro or since; the state; a file's; online; the answer.
        type Row = (
            &'static str,
            Option<Note>,
            State,
            &'static str,
            bool,
            &'static str,
        );
        let table: &[Row] = &[
            (
                "a home network",
                None,
                state("", "", "no", &[lan()]),
                "",
                true,
                "192.168.1.1 192.168.1.2",
            ),
            (
                "while pointed",
                Some(note("", false)),
                state(LO, "~.", "no", &[lan()]),
                "",
                true,
                "192.168.1.1 192.168.1.2",
            ),
            (
                "a global server beside it",
                None,
                state("8.8.8.8", "", "no", &[lan()]),
                "",
                true,
                "192.168.1.1 192.168.1.2 8.8.8.8",
            ),
            (
                "while pointed, from the note",
                Some(note("8.8.8.8", false)),
                state(LO, "~.", "no", &[lan()]),
                "",
                true,
                "192.168.1.1 192.168.1.2 8.8.8.8",
            ),
            (
                "one for every name",
                None,
                state("8.8.8.8", "~.", "no", &[lan()]),
                "",
                true,
                "8.8.8.8 192.168.1.1 192.168.1.2",
            ),
            (
                "while pointed",
                Some(note("8.8.8.8", true)),
                state(LO, "~.", "no", &[lan()]),
                "",
                true,
                "8.8.8.8 192.168.1.1 192.168.1.2",
            ),
            (
                "a VPN for its own names isn't asked",
                None,
                state("", "", "no", &[split(), lan()]),
                "",
                true,
                "192.168.1.1 192.168.1.2",
            ),
            (
                "but if there is nothing else",
                None,
                state("", "", "no", &[split()]),
                "",
                true,
                "10.0.0.1",
            ),
            (
                "a VPN for every name comes first",
                None,
                state("", "", "no", &[lan(), link(7, "v", "10.0.0.1", "~.")]),
                "",
                true,
                "10.0.0.1 192.168.1.1 192.168.1.2",
            ),
            (
                "a VPN that is a default route too",
                None,
                state("", "", "no", &[lan(), link(7, "dv", "10.0.0.1", "")]),
                "",
                true,
                "10.0.0.1 192.168.1.1 192.168.1.2",
            ),
            (
                "fallback only without any other",
                None,
                state("", "", "no", &[link(2, "d", "", "")]),
                "",
                true,
                "9.9.9.9 1.1.1.1",
            ),
            (
                "while pointed",
                Some(note("", false)),
                state(LO, "~.", "no", &[]),
                "",
                true,
                "9.9.9.9 1.1.1.1",
            ),
            (
                "not beside a global one",
                None,
                state("8.8.8.8", "", "no", &[]),
                "",
                true,
                "8.8.8.8",
            ),
            (
                "not beside a file's",
                None,
                state("", "", "no", &[]),
                "10.1.1.1",
                true,
                "10.1.1.1",
            ),
            (
                "and not offline",
                None,
                state("", "", "no", &[]),
                "",
                false,
                "",
            ),
            (
                "a file's after the links'",
                None,
                state("", "", "no", &[lan()]),
                "10.1.1.1",
                true,
                "192.168.1.1 192.168.1.2 10.1.1.1",
            ),
            (
                "this computer only without another",
                None,
                state("", "", "no", &[link(2, "d", "10.9.9.9 192.168.1.1", "")]),
                "",
                true,
                "192.168.1.1",
            ),
            (
                "as here",
                None,
                state("", "", "no", &[link(2, "d", "10.9.9.9", "")]),
                "",
                true,
                "10.9.9.9",
            ),
            (
                "no more than eight",
                None,
                state(
                    "",
                    "",
                    "no",
                    &[
                        link(2, "d", "10.1.0.1 10.1.0.2 10.1.0.3 10.1.0.4 10.1.0.5", ""),
                        link(3, "d", "10.1.0.6 10.1.0.7 10.1.0.8 10.1.0.9", ""),
                    ],
                ),
                "",
                true,
                "10.1.0.1 10.1.0.2 10.1.0.3 10.1.0.4 10.1.0.5 10.1.0.6 10.1.0.7 10.1.0.8",
            ),
            (
                "none twice, and never this computer's loopback",
                None,
                state("127.0.0.1 192.168.1.1", "", "no", &[lan()]),
                "",
                true,
                "192.168.1.1 192.168.1.2",
            ),
        ];
        for (what, note, state, file, online, want) in table {
            let around = Around {
                faros: &ips(LO),
                file: &ips(file),
                own: &ips("127.0.0.1 10.9.9.9"),
                online: *online,
            };
            assert_eq!(
                upstreams(state, note.as_ref(), &around),
                ips(want),
                "{what}"
            );
        }
        let mut s = state("", "", "no", &[link(2, "d", "10.1.1.1 10.1.1.2", "")]);
        s.links[0].servers[0].port = Some(5353);
        assert_eq!(upstreams(&s, None, &Around::default()), ips("10.1.1.2"));
    }

    #[test]
    fn the_note_and_the_dropin_are_read_as_written() {
        let before = state("8.8.8.8 10.1.1.1", "~. corp.example ~lab a;b", "yes", &[]);
        let mut n = Note::of(&before, &ips("127.0.0.1 ::1"), &ips("10.1.1.1"));
        assert_eq!(n.global, ips("8.8.8.8"), "10.1.1.1 is read elsewhere");
        assert!(n.global_first);
        assert_eq!(n.search, ["corp.example"]);
        assert!(Note::read(&n.text()).unwrap() == n);
        n.made_folder = true;
        n.links.push(Changed {
            boot: "b00t".into(),
            index: 7,
            name: "wlan0".into(),
            before: domains("home.example ~. ~lab"),
        });
        n.read = Some(Reading {
            run: Some("0123abcd/17".into()),
            settings: "89ef".into(),
        });
        n.no_delegates = Some("4567".into());
        assert!(Note::read(&n.text()).unwrap() == n);
        let text = n.dropin();
        assert!(conf::is_faros(&text));
        assert!(text.ends_with(
            "[Resolve]\nDNS=\nDNS=127.0.0.1 ::1\nDomains=\nDomains=~. corp.example\nDNSOverTLS=no\nDNSSEC=no\n"
        ));
        let again = Note::from_dropin(&text);
        assert_eq!(again.servers, n.servers);
        assert_eq!(again.global, n.global);
        assert_eq!(again.search, n.search);
        assert_eq!(again.dropin(), text);
        for broken in ["", "servers=\n", "global=8.8.8.8\n", "\0"] {
            assert!(Note::read(broken).is_none(), "{broken}");
        }
        // Whether a link can be changed back.
        let c = &n.links[0];
        let mut l = link(7, "d", "192.168.1.1", "home.example ~lab");
        l.name = "wlan0".into();
        assert!(c.still_so("b00t", &l));
        assert!(!c.still_so("another", &l));
        l.domains = domains("cafe.example");
        assert!(!c.still_so("b00t", &l), "somebody set it since");
    }
}
