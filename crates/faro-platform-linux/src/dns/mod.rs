//! Layer 1 on Linux: `faro_platform::dns`'s [`SystemDns`] (BLOCKING.md §10a).
//!
//! The rules (when to point the computer at the resolver, re-apply, report,
//! restore) are `faro-service`'s keeper, the same on every OS. This module
//! only knows how a Linux computer is pointed, whether it still is, and how it
//! was before.
//!
//! | `faro_platform::dns` | Here |
//! |---|---|
//! | [`DnsTarget`] | Always one, [`LINUX_TARGET`], whichever program answers lookups. Were each program a target of its own, a computer whose NetworkManager was removed meanwhile would never be given its DNS back: the keeper restores no target that it can't see |
//! | [`DnsTarget::servers`] | `None` while nothing of Faro's is in place; the resolver's addresses while all of it is, and has effect; [`NOT_WHOLE_MARKER`] for everything between |
//! | [`DnsTarget::automatic`] | The network's own servers, also while pointed at Faro, so a laptop that changes networks gets new upstreams |
//! | [`DnsSnapshot::effective`] | `None`. What takes over is sorted here, into the marker (`dns_changed`) or [`DnsSnapshot::other_vpn`] |
//! | [`SystemDns::set`] | Whatever [`plan`] says is needed. So far that is `/etc/resolv.conf`; systemd-resolved and NetworkManager are [`DnsError::Unsupported`] until they are built |
//! | [`SystemDns::watch`] | `watch`: inotify on the folders of every file that matters |
//! | [`SystemDns::flush_cache`] | `nscd`'s cache, where nscd runs |
//!
//! [`LinuxSystemDns`] is plain Rust over [`DnsOs`], tested with a fake on
//! every OS; `real::RealOs` is the computer.
//!
//! ## Reading never writes, but for one caller
//!
//! [`LinuxSystemDns::look`] only reads. `status`, `diagnose` and
//! `examples/dns_probe.rs` use it, also from another process beside the
//! running service. [`SystemDns::snapshot`] is the same, except in the process
//! that pointed the computer: there it also takes in what a network program
//! wrote (next section). `faro-service restore-dns` is another process and so
//! never points anything again.
//!
//! ## Who writes `/etc/resolv.conf` besides Faro
//!
//! * **A network program at a new lease** (dhcpcd, netctl, openresolv,
//!   Debian's `resolvconf`, `dhclient`): nobody's edit. What it wrote becomes
//!   the new original and the new upstreams, and Faro's version goes back in.
//!   The same for a VPN's script that goes through openresolv or `resolvconf`
//!   (`wg-quick`, OpenVPN): the VPN's servers become the upstreams, the filter
//!   stays on, and when the VPN ends the next rewrite brings the network's
//!   back. More than [`MOST_REWRITES`] in [`REWRITE_WINDOW_MS`] count as a
//!   change like any other.
//! * **Tailscale, when it writes the file itself:** [`DnsSnapshot::other_vpn`],
//!   and its file is left alone. It keeps Faro's file under another name and
//!   forwards to the servers in there, so to Faro; were its address taken as
//!   an upstream, lookups would go round in a circle. When it ends it puts
//!   Faro's file back by itself. If Faro ends first, the *kept* file is what
//!   must be put right.
//! * **Anybody else:** a change, and never the new original. Also a VPN client
//!   that leaves no word of itself. The servers it names are asked all the
//!   same, but only once the ones known until then fail: those may be out of
//!   reach now, and then no name at all would be found. Never before them: what
//!   a stranger names may not work here at all. And never an address of this
//!   computer itself: such a client's forwarder may well ask whoever
//!   `resolv.conf` names, so Faro, and lookups would go round in a circle. (One
//!   whose address no interface has is met by the resolver, which leaves a
//!   server that fails it: `faro_dnsfilter::session`.)
//!
//! They are known by their words in the file. Debian's `dhclient` leaves none;
//! it is known by its lease, which names the same servers.
//!
//! ## Threads
//!
//! `watch`, `restore-dns` and the keeper's `Drop` may be on a Tokio runtime's
//! thread, where D-Bus must not be waited for. Every question over D-Bus is
//! asked on a thread of its own (`bus`), with a limit.

pub mod conf;
pub mod file;
pub mod plan;

#[cfg(target_os = "linux")]
pub mod bus;
#[cfg(target_os = "linux")]
pub mod nscd;
#[cfg(target_os = "linux")]
pub mod real;
#[cfg(target_os = "linux")]
pub mod watch;

use crate::layout::{NM_DROPIN, NSSWITCH_CONF, RESOLVED_DROPIN, RESOLV_CONF};
use conf::Writer;
use faro_platform::dns::{
    DnsChanged, DnsError, DnsSetting, DnsSnapshot, DnsTarget, DnsWatch, SystemDns,
};
use file::{Kept, Pointed, Store};
use plan::{Mechanism, Origin, Services};
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard};

/// The one target's id.
pub const LINUX_TARGET: &str = "linux-dns";

/// Stands for "something of Faro's is in place, but not all of it, or without
/// effect": a loopback address the resolver never listens on. The keeper then
/// sees a change and points the computer again, and a restore still counts it
/// as pointed at Faro. (As Windows' `EDITED_RULE_MARKER`.)
pub const NOT_WHOLE_MARKER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 255, 255, 254));

/// A network program may write `/etc/resolv.conf` this often within
/// [`REWRITE_WINDOW_MS`] before it counts as a change.
pub const MOST_REWRITES: usize = 10;
pub const REWRITE_WINDOW_MS: u64 = 600_000;

/// Where Tailscale keeps the `resolv.conf` it found.
pub const TAILSCALE_BACKUP: &str = "/etc/resolv.pre-tailscale-backup.conf";
/// The files that systemd-resolved and NetworkManager offer for a link.
const RESOLVED_STUB: (&str, &str) = (
    "/run/systemd/resolve/stub-resolv.conf",
    "../run/systemd/resolve/stub-resolv.conf",
);
const NM_FILE: (&str, &str) = (
    "/run/NetworkManager/resolv.conf",
    "../run/NetworkManager/resolv.conf",
);
/// Where dhclient keeps its leases: Debian and Ubuntu, Fedora.
const LEASE_FOLDERS: [&str; 2] = ["/var/lib/dhcp", "/var/lib/dhclient"];
const HOSTS_FILE: &str = "/etc/hosts";
/// As many links one after another are followed.
const MOST_LINKS: usize = 16;

/// What is at a path. Its `Debug` says nothing of the content.
#[derive(Clone, PartialEq, Eq)]
pub enum What {
    File(Vec<u8>),
    /// A link, and its own words for where it leads.
    Link(String),
}

impl std::fmt::Debug for What {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            What::File(bytes) => write!(f, "File({} bytes)", bytes.len()),
            What::Link(target) => write!(f, "Link({target})"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub what: What,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

/// What is watched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Watched {
    /// These files, there or not.
    pub files: BTreeSet<String>,
    /// Everything in these folders, there or not.
    pub folders: BTreeSet<String>,
}

/// Says what to watch, asked again after each change: a link may lead
/// elsewhere now.
pub type WhatToWatch = Box<dyn Fn() -> Watched + Send>;

/// What the computer does, for [`LinuxSystemDns`]. Paths are absolute, with
/// `/` between, and are the computer's own; the real one may put them under
/// another root.
pub trait DnsOs: Send + Sync + 'static {
    /// What is at `path`, a link not followed; `None` if nothing.
    fn entry(&self, path: &str) -> io::Result<Option<Entry>>;
    /// The paths of what is in `folder`; it needn't be there.
    fn files_in(&self, folder: &str) -> io::Result<Vec<String>>;
    /// Put a file or a link at `path` in one step, in place of what is there.
    /// `owner`: user and group, else whoever this is.
    fn put(&self, path: &str, what: &What, mode: u32, owner: Option<(u32, u32)>) -> io::Result<()>;
    /// Remove a file or a link; it needn't be there.
    fn remove(&self, path: &str) -> io::Result<()>;
    /// Make a folder that only root may enter; it may be there.
    fn make_folder(&self, path: &str) -> io::Result<()>;
    /// Remove a folder if it is empty; it needn't be there.
    fn remove_folder(&self, path: &str) -> io::Result<()>;
    /// Which programs answer now. An error if that can't be told, never a
    /// guess.
    fn services(&self) -> io::Result<Services>;
    /// The addresses of this computer's own interfaces.
    fn own_addresses(&self) -> io::Result<Vec<IpAddr>>;
    /// Empty nscd's cache of names, if nscd runs.
    fn flush_nscd(&self) -> io::Result<()>;
    /// Call `changed` on every change, until the result is dropped.
    fn watch(&self, what: WhatToWatch, changed: DnsChanged) -> io::Result<Box<dyn DnsWatch>>;
    /// Time that never goes back.
    fn now_ms(&self) -> u64;
}

fn os_err(what: &str, e: io::Error) -> DnsError {
    match e.kind() {
        io::ErrorKind::PermissionDenied => DnsError::NotPermitted(format!("{what}: {e}")),
        io::ErrorKind::Unsupported => DnsError::Unsupported(format!("{what}: {e}")),
        io::ErrorKind::ResourceBusy => DnsError::Os(format!(
            "{what}: {e} (something is mounted on it, as in a container, so it can't be replaced)"
        )),
        _ => DnsError::Os(format!("{what}: {e}")),
    }
}

/// How much of Faro's is in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InPlace {
    Nothing,
    /// All of it, and lookups go through it.
    Whole,
    /// Some of it, or without effect.
    NotWhole,
}

/// What [`LinuxSystemDns::look`] saw. Holds the network's servers: not for a
/// log.
#[derive(Clone, PartialEq, Eq)]
pub struct Look {
    pub services: Services,
    pub origin: Origin,
    /// Who wrote the `resolv.conf` that is read now, if it says.
    pub writer: Option<Writer>,
    /// What is needed to catch every lookup.
    pub mechanisms: Vec<Mechanism>,
    pub in_place: InPlace,
    /// The servers that `/etc/resolv.conf` names now.
    pub named: Vec<IpAddr>,
    /// The addresses this computer was pointed at.
    pub faros: Vec<IpAddr>,
    /// The network's own servers.
    pub automatic: Vec<IpAddr>,
    /// The modules of the `hosts:` line, and whether Faro can work with them.
    pub modules: Option<Vec<String>>,
    pub modules_acceptable: bool,
    pub other_vpn: bool,
}

/// For a person, and for a report that others read: no address, and no name
/// but those of programs and modules.
impl std::fmt::Display for Look {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let yes = |b: bool| if b { "yes" } else { "no" };
        writeln!(f, "systemd-resolved runs: {}", yes(self.services.resolved))?;
        match &self.services.network_manager {
            None => writeln!(f, "NetworkManager runs: no")?,
            Some(nm) => writeln!(
                f,
                "NetworkManager runs: yes (DNS mode {}, resolv.conf {})",
                nm.mode, nm.rc_manager
            )?,
        }
        let who =
            |w: Option<Writer>| w.map_or("nobody who says so".to_owned(), |w| format!("{w:?}"));
        writeln!(f, "/etc/resolv.conf written by: {}", who(self.writer))?;
        if self.in_place != InPlace::Nothing {
            writeln!(f, "before Faro written by: {}", who(self.origin.writer))?;
        }
        writeln!(f, "it names: {}", self.sorted())?;
        let modules = self.modules.as_ref().map(|m| m.join(" "));
        writeln!(
            f,
            "hosts line: {} ({})",
            modules.as_deref().unwrap_or("none, so glibc's own order"),
            if self.modules_acceptable {
                "all known"
            } else {
                "Faro can't rely on it"
            }
        )?;
        let ways: Vec<&str> = self.mechanisms.iter().map(|m| m.words()).collect();
        writeln!(f, "Faro would use: {}", ways.join(" and "))?;
        writeln!(f, "servers for Faro to ask: {}", self.automatic.len())?;
        writeln!(
            f,
            "pointed at Faro: {}",
            match self.in_place {
                InPlace::Nothing => "no",
                InPlace::Whole => "yes",
                InPlace::NotWhole => "in part, or without effect",
            }
        )?;
        writeln!(f, "a VPN has taken over: {}", yes(self.other_vpn))
    }
}

impl Look {
    /// The servers named now, by whose they are.
    fn sorted(&self) -> String {
        let mut whose: Vec<(&str, usize)> = Vec::new();
        for ip in &self.named {
            let who = if self.faros.contains(ip) {
                "Faro's"
            } else if matches!(ip, IpAddr::V4(a) if a.octets()[..3] == [127, 0, 0] && matches!(a.octets()[3], 53 | 54))
            {
                "systemd-resolved's"
            } else if ip.is_loopback() {
                "another program's on this computer"
            } else {
                "the network's"
            };
            match whose.iter_mut().find(|(w, _)| *w == who) {
                Some((_, n)) => *n += 1,
                None => whose.push((who, 1)),
            }
        }
        if whose.is_empty() {
            return "no server".to_owned();
        }
        let all: Vec<String> = whose.iter().map(|(w, n)| format!("{w} ({n})")).collect();
        all.join(", ")
    }

    fn snapshot(&self) -> DnsSnapshot {
        DnsSnapshot {
            targets: vec![DnsTarget {
                id: LINUX_TARGET.to_owned(),
                name: "the DNS of this computer".to_owned(),
                servers: match self.in_place {
                    InPlace::Nothing => None,
                    InPlace::Whole => Some(self.faros.clone()),
                    InPlace::NotWhole => Some(vec![NOT_WHOLE_MARKER]),
                },
                automatic: self.automatic.clone(),
                active: true,
            }],
            effective: None,
            encrypted_dns: false,
            other_vpn: self.other_vpn,
        }
    }
}

/// Everything that is read before anything is decided.
#[derive(Clone)]
struct Seen {
    /// `/etc/resolv.conf` itself.
    current: Option<Entry>,
    /// What one reads there, links followed.
    text: String,
    writer: Option<Writer>,
    /// [`TAILSCALE_BACKUP`].
    backup: Option<Entry>,
    original: Kept<Option<Entry>>,
    pointed: Kept<Pointed>,
    modules: Option<Vec<String>>,
    /// [`DnsOs::own_addresses`].
    own: Vec<IpAddr>,
}

impl Seen {
    /// `/etc/resolv.conf` is Faro's version, changed or not.
    fn faros_file(&self) -> bool {
        self.writer == Some(Writer::Faro)
    }

    fn faros_backup(&self) -> bool {
        self.backup
            .as_ref()
            .and_then(entry_text)
            .is_some_and(|t| conf::is_faros(&t))
    }

    /// Something of Faro's is on this computer.
    fn engaged(&self) -> bool {
        self.faros_file()
            || self.faros_backup()
            || matches!(self.original, Kept::There(_) | Kept::Broken)
            || matches!(self.pointed, Kept::There(_) | Kept::Broken)
    }

    /// The addresses the computer was pointed at: as noted, else as Faro's
    /// file has them.
    fn faros(&self) -> Vec<IpAddr> {
        if let Some(p) = self.pointed.there() {
            return p.servers.clone();
        }
        let named = conf::parse(&self.text).servers;
        if self.faros_file() && named.iter().all(IpAddr::is_loopback) {
            named
        } else {
            Vec::new()
        }
    }

    /// The servers that a rewrite names which isn't taken in: the one that is
    /// there now, else the last one. None of this computer's own.
    fn since(&self, faros: &[IpAddr]) -> Vec<IpAddr> {
        let unsigned = matches!(
            self.writer,
            None | Some(Writer::NetworkManager | Writer::Resolved)
        );
        if self.engaged() && unsigned {
            let named = self.elsewhere(&conf::parse(&self.text).servers, faros);
            if !named.is_empty() {
                return named;
            }
        }
        self.pointed
            .there()
            .map_or_else(Vec::new, |p| self.elsewhere(&p.since, faros))
    }

    fn elsewhere(&self, servers: &[IpAddr], faros: &[IpAddr]) -> Vec<IpAddr> {
        let mut servers = conf::usable(servers, faros);
        servers.retain(|s| !self.own.contains(s));
        servers
    }

    /// The servers for Faro to ask. See the module docs.
    fn to_ask(&self, origin: &Origin, faros: &[IpAddr]) -> Vec<IpAddr> {
        conf::usable(&[&origin.servers[..], &self.since(faros)].concat(), faros)
    }

    /// The network's servers as last noted, for a computer whose original is
    /// lost.
    fn noted_network(&self) -> Vec<IpAddr> {
        if let Some(p) = self.pointed.there() {
            if !p.network.is_empty() {
                return p.network.clone();
            }
        }
        let backup = self
            .backup
            .as_ref()
            .and_then(entry_text)
            .unwrap_or_default();
        let noted = |t: &str| {
            if conf::is_faros(t) {
                conf::network_in(t)
            } else {
                Vec::new()
            }
        };
        let here = noted(&self.text);
        if here.is_empty() {
            noted(&backup)
        } else {
            here
        }
    }
}

fn entry_text(e: &Entry) -> Option<String> {
    match &e.what {
        What::File(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
        What::Link(_) => None,
    }
}

/// Where a link at `from` that says `target` leads.
fn leads_to(from: &str, target: &str) -> String {
    let start = if target.starts_with('/') {
        ""
    } else {
        from.rsplit_once('/').map_or("", |(folder, _)| folder)
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in start.split('/').chain(target.split('/')) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

#[derive(Debug, Default)]
struct Memory {
    /// This process pointed the computer at Faro.
    pointed_here: bool,
    /// When network programs' rewrites were seen.
    rewrites: Vec<u64>,
}

/// [`SystemDns`] on Linux, over a [`DnsOs`]. See the module docs.
pub struct LinuxSystemDns<O> {
    os: Arc<O>,
    store: Store,
    memory: Mutex<Memory>,
}

impl<O: DnsOs> LinuxSystemDns<O> {
    /// `state`: the service's state folder, a path as in [`DnsOs`].
    pub fn over(os: O, state: &str) -> Self {
        LinuxSystemDns {
            os: Arc::new(os),
            store: Store::new(state),
            memory: Mutex::default(),
        }
    }

    pub fn os(&self) -> &O {
        &self.os
    }

    fn memory(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn read(&self, path: &str) -> Result<Option<Entry>, DnsError> {
        self.os
            .entry(path)
            .map_err(|e| os_err(&format!("reading {path}"), e))
    }

    fn seen(&self) -> Result<Seen, DnsError> {
        let current = self.read(RESOLV_CONF)?;
        let text = current
            .as_ref()
            .and_then(|e| follow(&*self.os, RESOLV_CONF, e))
            .unwrap_or_default();
        let writer = writer_of(current.as_ref(), RESOLV_CONF, &text).or_else(|| {
            let file = matches!(current.as_ref()?.what, What::File(_));
            (file && self.is_dhclients(&text)).then_some(Writer::Dhclient)
        });
        let own = self.os.own_addresses().unwrap_or_else(|e| {
            tracing::warn!(error = %e, "dns: cannot list this computer's own addresses");
            Vec::new()
        });
        Ok(Seen {
            own,
            writer,
            text,
            current,
            backup: self.read(TAILSCALE_BACKUP)?,
            original: self.store.original(&*self.os),
            pointed: self.store.pointed(&*self.os),
            modules: self
                .read(NSSWITCH_CONF)?
                .and_then(|e| follow(&*self.os, NSSWITCH_CONF, &e))
                .and_then(|t| conf::lookup_modules(&t)),
        })
    }

    /// Debian's `dhclient-script` wrote this. One of its files that can't be
    /// read says nothing.
    fn is_dhclients(&self, text: &str) -> bool {
        let leases = |path: &String| {
            let name = path.rsplit('/').next().unwrap_or_default();
            name.starts_with("dhclient") && name.contains(".lease")
        };
        LEASE_FOLDERS
            .iter()
            .flat_map(|folder| self.os.files_in(folder).unwrap_or_default())
            .filter(leases)
            .filter_map(|path| entry_text(&self.os.entry(&path).ok()??))
            .any(|l| conf::is_the_leases(text, &l))
    }

    /// What `/etc/resolv.conf` is without Faro, and its lines that aren't
    /// about servers.
    fn origin(&self, seen: &Seen) -> (Origin, Vec<String>) {
        let in_faros_file = || {
            if seen.faros_file() {
                conf::parse(&seen.text).kept
            } else {
                Vec::new()
            }
        };
        let lost = || {
            let origin = Origin {
                servers: seen.noted_network(),
                ..Origin::default()
            };
            (origin, in_faros_file())
        };
        let entry = if seen.engaged() {
            match &seen.original {
                Kept::There(entry) => entry.as_ref(),
                _ => return lost(),
            }
        } else if seen.writer == Some(Writer::Tailscale) {
            // What it found, not its own address.
            seen.backup.as_ref()
        } else {
            seen.current.as_ref()
        };
        let Some(entry) = entry else {
            return (Origin::default(), Vec::new());
        };
        let text = follow(&*self.os, RESOLV_CONF, entry);
        let text_is_gone = text.is_none();
        let conf = conf::parse(text.as_deref().unwrap_or_default());
        let origin = Origin {
            target: match &entry.what {
                What::Link(t) => Some(leads_to(RESOLV_CONF, t)),
                What::File(_) => None,
            },
            writer: writer_of(
                Some(entry),
                RESOLV_CONF,
                text.as_deref().unwrap_or_default(),
            ),
            // The file behind the link may be gone; the last word on it is
            // better than none.
            servers: match text {
                None => seen.noted_network(),
                Some(_) => conf.servers,
            },
        };
        let kept = if text_is_gone {
            in_faros_file()
        } else {
            conf.kept
        };
        (origin, kept)
    }

    /// Read everything, change nothing.
    pub fn look(&self) -> Result<Look, DnsError> {
        let services = self
            .os
            .services()
            .map_err(|e| os_err("asking which programs do DNS here", e))?;
        self.judge(&self.seen()?, services)
    }

    fn judge(&self, seen: &Seen, services: Services) -> Result<Look, DnsError> {
        let (origin, _) = self.origin(seen);
        let mechanisms = plan::mechanisms(&services, &origin, seen.modules.as_deref());
        let modules_acceptable = conf::modules_acceptable(seen.modules.as_deref());
        let named = conf::parse(&seen.text).servers;
        let faros = seen.faros();
        let tailscales = seen.writer == Some(Writer::Tailscale);
        let in_place = if !seen.engaged() {
            InPlace::Nothing
        } else if !faros.is_empty()
            && modules_acceptable
            && mechanisms == [Mechanism::File]
            && (tailscales || (seen.faros_file() && conf::names_exactly(&seen.text, &faros)))
        {
            InPlace::Whole
        } else {
            InPlace::NotWhole
        };
        Ok(Look {
            automatic: seen.to_ask(&origin, &faros),
            writer: seen.writer,
            other_vpn: tailscales,
            modules: seen.modules.clone(),
            services,
            origin,
            mechanisms,
            in_place,
            named,
            faros,
            modules_acceptable,
        })
    }

    /// In the process that pointed the computer: take in what a network
    /// program wrote over Faro's file, or behind the link that was there
    /// before. Whether something was written.
    fn take_in(&self) -> Result<bool, DnsError> {
        let mut memory = self.memory();
        if !memory.pointed_here {
            return Ok(false);
        }
        let seen = self.seen()?;
        let Some(pointed) = seen.pointed.there() else {
            return Ok(false);
        };
        if seen.writer.is_some_and(Writer::is_network_program) {
            let now = self.os.now_ms();
            memory
                .rewrites
                .retain(|t| now.saturating_sub(*t) < REWRITE_WINDOW_MS);
            memory.rewrites.push(now);
            if memory.rewrites.len() > MOST_REWRITES {
                tracing::warn!(
                    "dns: /etc/resolv.conf is written again and again; counted as a change"
                );
                return Ok(false);
            }
            let addrs = pointed.servers.clone();
            self.write_file(&seen, &addrs, true)?;
            tracing::info!(
                "dns: a network program wrote /etc/resolv.conf; its servers are taken in"
            );
        } else if seen.faros_file()
            && matches!(seen.original.there(), Some(Some(e)) if matches!(e.what, What::Link(_)))
        {
            // The program behind the link never touches Faro's file. Its
            // servers are read there each time; its search list must be
            // brought over.
            let (origin, kept) = self.origin(&seen);
            let now = conf::parse(&seen.text);
            if origin.servers.is_empty()
                || kept == now.kept
                || !conf::names_exactly(&seen.text, &pointed.servers)
            {
                return Ok(false);
            }
            let addrs = pointed.servers.clone();
            self.put_faros(&seen, &addrs, true)?;
        } else {
            return Ok(false);
        }
        // Between the two writes lookups went past Faro.
        if let Err(e) = self.os.flush_nscd() {
            tracing::warn!(error = %e, "dns: cannot empty nscd's cache");
        }
        Ok(true)
    }

    /// Keep what is there (if it is news) and put Faro's version in its
    /// place. `again`: something of Faro's was there before, so go on past a
    /// failing part.
    fn write_file(&self, seen: &Seen, addrs: &[IpAddr], again: bool) -> Result<(), DnsError> {
        let mut first_error = None;
        let mut failed = |e: DnsError| {
            if again {
                first_error.get_or_insert(e);
                Ok(())
            } else {
                Err(e)
            }
        };
        let tailscales = seen.writer == Some(Writer::Tailscale);
        let program = seen.writer.is_some_and(Writer::is_network_program);
        // The original: what is there at the first pointing or by a network
        // program since; what can still be known of a lost one; else the one
        // that is kept.
        let lost;
        let news: Option<Option<&Entry>> = if !seen.engaged() && tailscales {
            if seen.backup.is_none() {
                return Err(DnsError::Os(
                    "a VPN wrote /etc/resolv.conf, and what was there before it isn't known".into(),
                ));
            }
            Some(seen.backup.as_ref())
        } else if !seen.engaged() || program {
            Some(seen.current.as_ref())
        } else if seen.original.there().is_none() {
            lost = self.reconstructed(seen);
            Some(Some(&lost))
        } else {
            None
        };
        let mut after = seen.clone();
        if let Some(entry) = news {
            self.store
                .keep_original(&*self.os, entry)
                .map_err(|e| os_err("keeping the original /etc/resolv.conf", e))
                .or_else(&mut failed)?;
            after.original = Kept::There(entry.cloned());
        }
        let note = Pointed {
            servers: addrs.to_vec(),
            network: conf::usable(&self.origin(&after).0.servers, addrs),
            since: if news.is_some() && program {
                Vec::new()
            } else {
                seen.since(addrs)
            },
        };
        if seen.pointed.there() != Some(&note) {
            self.store
                .keep_pointed(&*self.os, &note)
                .map_err(|e| os_err("noting where DNS points", e))
                .or_else(&mut failed)?;
        }
        // Tailscale's file stays, unless it was there before Faro.
        if !(tailscales && seen.engaged()) {
            self.put_faros(&after, addrs, false).or_else(&mut failed)?;
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Faro's version of the original into `/etc/resolv.conf`, unless it is
    /// there. `refresh`: also if only the other lines differ.
    fn put_faros(&self, seen: &Seen, addrs: &[IpAddr], refresh: bool) -> Result<(), DnsError> {
        if !refresh && seen.faros_file() && conf::names_exactly(&seen.text, addrs) {
            return Ok(());
        }
        let (origin, kept) = self.origin(seen);
        let text = conf::faros_version(
            &conf::plain_version(&kept, &[]),
            addrs,
            &conf::usable(&origin.servers, addrs),
        );
        self.os
            .put(RESOLV_CONF, &What::File(text.into_bytes()), 0o644, None)
            .map_err(|e| os_err("writing /etc/resolv.conf", e))
    }

    /// A `resolv.conf` for a computer whose original is lost: what is still
    /// known of it.
    fn reconstructed(&self, seen: &Seen) -> Entry {
        let (origin, kept) = self.origin(seen);
        Entry {
            what: What::File(conf::plain_version(&kept, &origin.servers).into_bytes()),
            mode: 0o644,
            uid: 0,
            gid: 0,
        }
    }

    fn point(&self, addrs: &[IpAddr]) -> Result<(), DnsError> {
        let seen = self.seen()?;
        let again = seen.engaged();
        let services = self
            .os
            .services()
            .map_err(|e| os_err("asking which programs do DNS here", e))?;
        let look = self.judge(&seen, services)?;
        let unsupported = look
            .mechanisms
            .iter()
            .find(|m| **m != Mechanism::File)
            .map(|m| {
                DnsError::Unsupported(format!(
                    "{} answers lookups here, and Faro can't tell it yet to ask Faro",
                    m.words()
                ))
            });
        let result = match unsupported {
            Some(e) if !again => return Err(e),
            Some(e) => self.write_file(&seen, addrs, again).and(Err(e)),
            None => self.write_file(&seen, addrs, again),
        };
        match &result {
            Ok(()) => self.memory().pointed_here = true,
            // The keeper believes the computer pointed only after a success,
            // and would never restore this half.
            Err(_) if !again => {
                let undone = self.undo().and_then(|()| {
                    // Also the half of a copy that doesn't count as one.
                    self.store
                        .forget(&*self.os)
                        .map_err(|e| os_err("removing it", e))
                });
                if let Err(e) = undone {
                    tracing::error!(error = %e, "dns: cannot undo what was begun");
                }
            }
            Err(_) => {}
        }
        result
    }

    /// Everything of Faro's away, and what was there before back.
    fn undo(&self) -> Result<(), DnsError> {
        let seen = self.seen()?;
        if !seen.engaged() {
            return Ok(());
        }
        let faros = seen.faros();
        // Also without the comment: somebody wrote the rest out again, or
        // Tailscale kept a file that NetworkManager wrote for Faro.
        let only_faros = |text: &str| {
            let named = conf::parse(text).servers;
            !named.is_empty() && named.iter().all(|s| faros.contains(s))
        };
        let mut first_error = None;
        let mut put_back = |path: &str| {
            if let Err(e) = self.put_back(&seen, path) {
                first_error.get_or_insert(e);
            }
        };
        if seen.current.is_none() || seen.faros_file() || only_faros(&seen.text) {
            put_back(RESOLV_CONF);
        } else if !matches!(&seen.original, Kept::There(o) if *o == seen.current) {
            tracing::info!("dns: /etc/resolv.conf isn't Faro's any more; left as it is");
        }
        let backup = seen.backup.as_ref().and_then(entry_text);
        if seen.faros_backup() || backup.is_some_and(|t| only_faros(&t)) {
            put_back(TAILSCALE_BACKUP);
        }
        if let Some(e) = first_error {
            // What was kept is still needed.
            return Err(e);
        }
        *self.memory() = Memory::default();
        self.store
            .forget(&*self.os)
            .map_err(|e| os_err("removing what was kept of the original DNS settings", e))
    }

    fn put_back(&self, seen: &Seen, path: &str) -> Result<(), DnsError> {
        let failed = |e| os_err(&format!("putting {path} back"), e);
        let there = |path: &str| matches!(self.os.entry(path), Ok(Some(_)));
        let leads_somewhere = |e: &Entry| {
            matches!(e.what, What::File(_)) || follow(&*self.os, RESOLV_CONF, e).is_some()
        };
        let original = match &seen.original {
            Kept::There(None) => return self.os.remove(path).map_err(failed),
            Kept::There(Some(e)) => Some(e),
            _ => None,
        };
        let entry = match original {
            Some(e) if leads_somewhere(e) => e.clone(),
            // Lost, or a link whose program is gone. Never Faro's version: the
            // computer would have no DNS.
            _ => {
                let services = self.os.services().unwrap_or_default();
                let link = |(file, words): (&str, &str)| {
                    there(file).then(|| Entry {
                        what: What::Link(words.to_owned()),
                        mode: 0o777,
                        uid: 0,
                        gid: 0,
                    })
                };
                let owners = if services.resolved {
                    link(RESOLVED_STUB)
                } else if services.network_manager.is_some() {
                    link(NM_FILE)
                } else {
                    None
                };
                let known = !seen.noted_network().is_empty();
                match (owners, original) {
                    (Some(link), _) => link,
                    (None, Some(e)) if !known => e.clone(),
                    _ => {
                        if known {
                            tracing::warn!("dns: the original /etc/resolv.conf is lost; the network's last known servers go in");
                        } else {
                            tracing::error!("dns: the original /etc/resolv.conf is lost, and no server is known to put in");
                        }
                        self.reconstructed(seen)
                    }
                }
            }
        };
        self.os
            .put(path, &entry.what, entry.mode, Some((entry.uid, entry.gid)))
            .map_err(failed)
    }
}

/// The text at the end of the links that begin with `entry` at `path`; `None`
/// if they lead nowhere.
fn follow(os: &dyn DnsOs, path: &str, entry: &Entry) -> Option<String> {
    chain(os, path, entry).1
}

/// The files that a link leads over, and the text at the end.
fn chain(os: &dyn DnsOs, path: &str, entry: &Entry) -> (Vec<String>, Option<String>) {
    let mut files = Vec::new();
    let mut at = path.to_owned();
    let mut entry = entry.clone();
    for _ in 0..MOST_LINKS {
        match &entry.what {
            What::File(_) => return (files, entry_text(&entry)),
            What::Link(target) => {
                at = leads_to(&at, target);
                files.push(at.clone());
                match os.entry(&at) {
                    Ok(Some(next)) => entry = next,
                    _ => return (files, None),
                }
            }
        }
    }
    (files, None)
}

fn writer_of(entry: Option<&Entry>, path: &str, text: &str) -> Option<Writer> {
    if let What::Link(target) = &entry?.what {
        if let Some(w) = Writer::of_target(&leads_to(path, target)) {
            return Some(w);
        }
        // A link is never Faro's, whatever it leads to.
        return Writer::of(text).filter(|w| *w != Writer::Faro);
    }
    Writer::of(text)
}

/// Everything whose change may change the answer of [`LinuxSystemDns::look`].
fn what_to_watch(os: &dyn DnsOs, store: &Store) -> Watched {
    let mut files: BTreeSet<String> = [RESOLV_CONF, NSSWITCH_CONF, HOSTS_FILE, TAILSCALE_BACKUP]
        .map(str::to_owned)
        .into();
    let mut lead = |path: &str, entry: Option<&Entry>| {
        if let Some(e) = entry {
            files.extend(chain(os, path, e).0);
        }
    };
    for path in [RESOLV_CONF, NSSWITCH_CONF, HOSTS_FILE] {
        lead(path, os.entry(path).ok().flatten().as_ref());
    }
    if let Kept::There(original) = store.original(os) {
        lead(RESOLV_CONF, original.as_ref());
    }
    let folder = |file: &str| file.rsplit_once('/').map(|(f, _)| f.to_owned());
    Watched {
        files,
        folders: [NM_DROPIN, RESOLVED_DROPIN]
            .into_iter()
            .filter_map(folder)
            .collect(),
    }
}

impl<O: DnsOs> SystemDns for LinuxSystemDns<O> {
    /// As [`LinuxSystemDns::look`]; in the process that pointed the computer
    /// also what the module docs call taking in.
    fn snapshot(&self) -> Result<DnsSnapshot, DnsError> {
        if let Err(e) = self.take_in() {
            tracing::warn!(error = %e, "dns: cannot take in what was written to /etc/resolv.conf");
        }
        Ok(self.look()?.snapshot())
    }

    fn set(&self, settings: &[DnsSetting]) -> Result<(), DnsError> {
        let Some(setting) = settings.iter().rfind(|s| s.id == LINUX_TARGET) else {
            return Ok(());
        };
        let mut addrs = setting.servers.clone().unwrap_or_default();
        if addrs.is_empty() {
            return self.undo();
        }
        // The first that can't be reached stops every lookup (`::1` on a
        // computer without IPv6), so IPv4 first.
        addrs.sort_by_key(IpAddr::is_ipv6);
        self.point(&addrs)
    }

    fn flush_cache(&self) -> Result<(), DnsError> {
        self.os
            .flush_nscd()
            .map_err(|e| os_err("emptying nscd's cache", e))
    }

    fn watch(&self, changed: DnsChanged) -> Result<Box<dyn DnsWatch>, DnsError> {
        let (os, store) = (self.os.clone(), self.store.clone());
        self.os
            .watch(Box::new(move || what_to_watch(&*os, &store)), changed)
            .map_err(|e| os_err("watching the DNS settings", e))
    }

    fn hosts_file(&self) -> Result<Option<String>, DnsError> {
        Ok(self
            .read(HOSTS_FILE)?
            .and_then(|e| follow(&*self.os, HOSTS_FILE, &e)))
    }
}

#[cfg(test)]
mod tests;
