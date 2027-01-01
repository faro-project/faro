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
//! | [`DnsSnapshot::effective`] | `None`. What takes over is sorted here, into the marker (`dns_changed`), [`DnsSnapshot::other_vpn`] or [`DnsSnapshot::encrypted_dns`] |
//! | [`SystemDns::set`] | Whatever [`plan`] says is needed: systemd-resolved ([`resolved`]), `/etc/resolv.conf`, or both. NetworkManager is [`DnsError::Unsupported`] until it is built |
//! | [`SystemDns::watch`] | `watch`: inotify on the folders of every file that matters; `resolved_bus`: what systemd-resolved says over D-Bus |
//! | [`SystemDns::flush_cache`] | systemd-resolved's cache and `nscd`'s, where they run |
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
//!   same, since the ones known until then may be out of reach now, and then no
//!   name at all would be found. But they stand behind those in the list, for
//!   what a stranger names may not work here at all. The resolver keeps to
//!   the order (`faro_dnsfilter::failover` has the rule): a stranger's server
//!   gets the lookups that a known one answered with an error, and all of them
//!   from when a known one left one unanswered (a single slow name is enough)
//!   until that one answers again, which is tried at once and then every
//!   second in which something is looked up. An error from any of them goes on
//!   to every one that hasn't had the lookup. Never an address of this computer itself: such a
//!   client's forwarder may well ask whoever `resolv.conf` names, so Faro, and
//!   lookups would go round in a circle. One whose address no interface has is
//!   asked, and the resolver ends the circle.
//!
//! They are known by their words in the file. Debian's `dhclient` leaves none;
//! it is known by its lease, which names the same servers.
//!
//! ## systemd-resolved
//!
//! A drop-in makes Faro its only server for every name ([`resolved`]), and it
//! is told to read it, which for most versions is a restart: only when the
//! file changed, or resolved doesn't do what the file says and wasn't told by
//! this process since it was started and its files last changed.
//! `/etc/resolv.conf` is left alone where it leads to resolved's own address.
//!
//! What then still takes names away from Faro is sorted by who does it:
//!
//! * a VPN whose link takes every name is [`DnsSnapshot::other_vpn`], and left
//!   alone;
//! * any other link that does is a change. [`SystemDns::set`] takes that away
//!   from the link, and gives it back when Faro ends;
//! * one that does so over TLS is a change as well, the first time. If it is
//!   there again within [`TLS_MEMORY_MS`] of that, it is
//!   [`DnsSnapshot::encrypted_dns`]. (The keeper calls `set` for a change, and
//!   never while DNS is encrypted, so said at once it would never be put
//!   right.)
//! * a file that is read after Faro's can't be put right: a change, over TLS
//!   then encrypted DNS. Also at the first pointing: resolved then has Faro's
//!   file and does something else, and failing would mean to restart it twice
//!   a minute without a word to anybody.
//!
//! While resolved doesn't run, `resolv.conf` leads to it and nobody else
//! answers at its address, nothing at all is looked up, so nothing goes past
//! Faro: with the drop-in there that counts as in place.
//!
//! Its address isn't resolved's own. If another program answers there, while
//! resolved is stopped or beside it ([`listeners`]), or somebody wrote other
//! servers into resolved's own file (as writing to `/etc/resolv.conf` does),
//! that is a change, and `/etc/resolv.conf` itself is replaced as well: then no
//! lookup goes there. Nobody announces a program that begins to listen, so
//! that is seen at the keeper's next check, up to a minute later. Whose
//! program it is, is told by its user: systemd-resolved's own is known from
//! the bus, and from its folder in `/run`, which is there first.
//!
//! It isn't always on the bus while it runs: for a moment at each start, at
//! the start of the computer until the bus is there, and after a restart of
//! the bus until it is restarted itself. None of that is a change. It is then
//! judged by what can be read ([`unheard`]), never by what it did last. The
//! rule is that nothing counts as pointed at Faro but a run of systemd-resolved
//! that is *known* to have read the settings that are there, and nothing as a
//! VPN that may be gone. It is known of a run that Faro had read them, and of
//! one that said on the bus that it asks Faro while exactly these settings were
//! there. Both are written down with the number of the run, the time since
//! when systemd has it in this state (told to read its files again, it is the
//! same run) and a fingerprint of the settings. Of any other run it isn't
//! known, whatever the files look like: what it read may be gone with its
//! folder. That it was told counts only if systemd then has another run or
//! another time, not because it was asked for one.
//!
//! One that isn't known may have started just now, so where there is a bus it
//! is waited for, a few seconds and once. And it may be restarted in the middle
//! of a look: what is known of the run that the look began with says nothing of
//! the next one, neither for nor against it, so the look begins again.
//!
//! | On the bus | Drop-in | Known to have read it | Who takes every name | Faro says | and does |
//! |---|---|---|---|---|---|
//! | yes | there | yes | nobody | pointed | nothing |
//! | yes | there | yes | a VPN | pointed, [`DnsSnapshot::other_vpn`] | nothing |
//! | yes | there | yes | another link | a change; over TLS again soon, [`DnsSnapshot::encrypted_dns`] | takes the name from the link |
//! | yes | there | no: it says what it asks | any | a change | tells it, once for each run and each change of its files; after a failure again |
//! | yes | gone or changed | either | any | a change | writes it and tells it |
//! | no | there | yes | nobody | pointed | nothing |
//! | no | there | yes | a VPN | pointed, `other_vpn` | nothing |
//! | no | there | yes | another link | a change, or `encrypted_dns` | restarts it once: that brings it back to the bus, for the link. Where there is no bus, the link stays as it is, and so does the report |
//! | no | there | no: another run, told by somebody else, other settings, or it can't be told | any | a change | restarts it |
//! | no | gone or changed | either | any | a change | writes it, restarts it |
//! | doesn't run | there | | | pointed: nobody is asked | nothing; it reads it when it starts, and says so on the bus |
//! | doesn't run | gone or changed | | | a change | writes it |
//!
//! Where it can't be told (systemd refuses, or can't be reached), [`SystemDns::set`]
//! fails, what is said stays as it was, and it is tried again: at once if
//! nothing could be done, else after [`TELL_AGAIN_MS`] and then ever later, for
//! each try is a restart. A first pointing goes the same ways. So does a
//! restart during which the settings changed once more, for it isn't known
//! which of them it read. (One case is left: without a bus, a file that comes
//! *and* goes with its folder within the moment of Faro's own restart.)
//! `tests::with_resolved::every_cell_of_the_table` walks it.
//!
//! If somebody makes `resolv.conf` a link to resolved's while Faro's
//! file is there (as installing resolved does), resolved has taken over: the
//! link is the new original.
//!
//! ## Threads
//!
//! `watch`, `restore-dns` and the keeper's `Drop` may be on a Tokio runtime's
//! thread, where D-Bus must not be waited for. Every question over D-Bus is
//! asked on a thread of its own (`bus`), with a limit.

pub mod conf;
pub mod file;
pub mod listeners;
pub mod plan;
pub mod resolved;
pub mod unheard;

#[cfg(target_os = "linux")]
pub mod bus;
#[cfg(target_os = "linux")]
pub mod nscd;
#[cfg(target_os = "linux")]
pub mod real;
#[cfg(target_os = "linux")]
pub mod resolved_bus;
#[cfg(target_os = "linux")]
pub mod systemctl;
#[cfg(target_os = "linux")]
pub mod watch;

use crate::layout::{NM_DROPIN, NSSWITCH_CONF, RESOLVEDS_FILES, RESOLVED_DROPIN, RESOLV_CONF};
use conf::Writer;
use faro_platform::dns::{
    DnsChanged, DnsError, DnsSetting, DnsSnapshot, DnsTarget, DnsWatch, SystemDns,
};
use file::{Kept, Pointed, Store};
use plan::{Mechanism, Origin, Services};
use resolved::{Changed, Domain, Effect, Link, Note, State, Told};
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard};
use unheard::{Reading, Run};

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

/// How long a link's DNS over TLS that was put right is remembered. A little
/// longer than the keeper remembers that it put something right (ten
/// minutes): were this forgotten first, the next time would be the keeper's
/// second change.
pub const TLS_MEMORY_MS: u64 = 660_000;

/// systemd-resolved whose restart failed is left alone for this long, and
/// twice as long after each failure in a row, up to [`MOST_TELL_AGAIN_MS`].
/// (Less than the keeper's minute; but each try is a change by itself, after
/// which the keeper looks again within seconds.)
pub const TELL_AGAIN_MS: u64 = 20_000;
pub const MOST_TELL_AGAIN_MS: u64 = 1_800_000;

/// Where Tailscale keeps the `resolv.conf` it found.
pub const TAILSCALE_BACKUP: &str = "/etc/resolv.pre-tailscale-backup.conf";
/// The files that systemd-resolved and NetworkManager offer for a link.
const RESOLVED_STUB: (&str, &str) = (
    RESOLVEDS_FILES[0],
    "../run/systemd/resolve/stub-resolv.conf",
);
const NM_FILE: (&str, &str) = (
    "/run/NetworkManager/resolv.conf",
    "../run/NetworkManager/resolv.conf",
);
/// Where dhclient keeps its leases: Debian and Ubuntu, Fedora.
const LEASE_FOLDERS: [&str; 2] = ["/var/lib/dhcp", "/var/lib/dhclient"];
const HOSTS_FILE: &str = "/etc/hosts";
/// Another one at each start of the computer.
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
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
    /// Make a folder; it may be there. Whether it was made.
    fn make_folder(&self, path: &str, mode: u32) -> io::Result<bool>;
    /// Remove a folder if it is empty; it needn't be there.
    fn remove_folder(&self, path: &str) -> io::Result<()>;
    /// When the file, link or folder at `path` last changed in any way, by the
    /// computer's clock; `None` if there is none.
    fn changed_at(&self, path: &str) -> io::Result<Option<u64>>;
    /// Which programs answer now. An error if that can't be told, never a
    /// guess.
    fn services(&self) -> io::Result<Services>;
    /// The users whose programs answer lookups at one of these addresses of
    /// this computer.
    fn who_answers(&self, at: &[IpAddr]) -> io::Result<Vec<u32>>;
    /// The user whose folder systemd-resolved's files in `/run` are in, so the
    /// one it runs as; known also while it isn't on the bus.
    fn resolveds_user(&self) -> Option<u32>;
    /// Which run of systemd-resolved is under way; `None` if it doesn't run.
    fn resolveds_run(&self) -> io::Result<Option<Run>>;
    /// Since when systemd has it in its present state, once nothing is being
    /// done to it: told to read its files again it is the same run, but this
    /// is later. `None` where there is no systemd to ask; an error if it can't
    /// be told.
    fn resolveds_state_since(&self) -> io::Result<Option<u64>>;
    /// Wait a few seconds for one that has only just started to come to the
    /// bus. At once `false` if there is no bus.
    fn resolved_comes(&self) -> io::Result<bool>;
    /// The name of the link with this number; `None` if there is no such link.
    fn link_name(&self, index: u32) -> Option<String>;
    /// Those of `links` that are a VPN's, as far as that can be told now.
    fn vpns(&self, links: &[Link]) -> BTreeSet<u32>;
    /// The addresses of this computer's own interfaces.
    fn own_addresses(&self) -> io::Result<Vec<IpAddr>>;
    /// Whether there is a route to everywhere.
    fn has_way_out(&self) -> bool;
    /// What systemd-resolved asks, in its own words; `None` if it isn't on the
    /// bus.
    fn resolved(&self) -> io::Result<Option<State>>;
    /// Have systemd-resolved read its files, and wait until it has. `anew`:
    /// by a restart, so that nothing of what it had stays. Works without a
    /// bus.
    fn resolved_reads_again(&self, anew: bool) -> io::Result<Told>;
    /// Give a link these domains in systemd-resolved, and no others.
    fn set_link_domains(&self, link: u32, domains: &[Domain]) -> io::Result<()>;
    /// Empty the caches of names, systemd-resolved's and nscd's, if they run.
    fn flush_caches(&self) -> io::Result<()>;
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
    /// What systemd-resolved asks, if it matters here and runs: as it says
    /// itself, or else ([`Self::heard`]) by [`unheard`].
    pub resolved: Option<State>,
    pub heard: bool,
    /// It is known to have read the settings that are there. (Of one that is
    /// heard this isn't asked: it says what it asks.)
    pub has_read: bool,
    /// `/etc/resolv.conf` names systemd-resolved's address, and another
    /// program answers there.
    pub address_taken: bool,
    pub other_vpn: bool,
    pub encrypted_dns: bool,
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
        if self.address_taken {
            writeln!(f, "another program answers at systemd-resolved's address")?;
        }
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
        if self.resolved.is_some() && !self.heard && self.in_place != InPlace::Nothing {
            writeln!(
                f,
                "systemd-resolved can't be asked over the bus; known to have read Faro's settings: {}",
                yes(self.has_read)
            )?;
        }
        if let Some(r) = &self.resolved {
            let asked = r.links.iter().filter(|l| !l.servers.is_empty());
            writeln!(
                f,
                "systemd-resolved asks: {} of its own, those of {} networks, of which {} take every name",
                r.servers.len(),
                asked.count(),
                r.links.iter().filter(|l| l.takes_all()).count()
            )?;
            if self.in_place != InPlace::Nothing {
                let who = match r.effect(&self.faros) {
                    _ if !self.has_read => "others, as long as it hasn't read Faro's settings",
                    Effect::Faro => "Faro alone",
                    Effect::Vpn => "a VPN, too",
                    Effect::Encrypted => "others, too, over TLS",
                    Effect::Others => "others, too, or not Faro",
                };
                writeln!(f, "systemd-resolved asks for any name: {who}")?;
            }
        }
        writeln!(f, "a VPN has taken over: {}", yes(self.other_vpn))?;
        writeln!(
            f,
            "encrypted DNS goes past Faro: {}",
            yes(self.encrypted_dns)
        )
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
            encrypted_dns: self.encrypted_dns,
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
    /// [`RESOLVED_DROPIN`], and the note that goes with it.
    dropin: Option<Entry>,
    note: Kept<Note>,
    /// Faro's file was there, and now `/etc/resolv.conf` leads to
    /// systemd-resolved, which runs.
    resolved_took_over: bool,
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

    fn faros_dropin(&self) -> Option<String> {
        let text = self.dropin.as_ref().and_then(entry_text)?;
        conf::is_faros(&text).then_some(text)
    }

    /// What was noted of systemd-resolved, else what the drop-in says.
    fn resolved_note(&self) -> Option<Note> {
        self.note
            .there()
            .cloned()
            .or_else(|| self.faros_dropin().map(|t| Note::from_dropin(&t)))
    }

    /// The drop-in is there as Faro writes it for these addresses.
    fn dropin_is_whole(&self, faros: &[IpAddr]) -> bool {
        self.resolved_note().is_some_and(|n| {
            n.servers == faros && self.faros_dropin().is_some_and(|t| t == n.dropin())
        })
    }

    /// Something of Faro's is on this computer.
    fn engaged(&self) -> bool {
        self.file_engaged()
            || matches!(self.note, Kept::There(_) | Kept::Broken)
            || self.faros_dropin().is_some()
    }

    /// `/etc/resolv.conf` itself is or was replaced.
    fn file_engaged(&self) -> bool {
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
        if let Some(n) = self.note.there() {
            return n.servers.clone();
        }
        let named = conf::parse(&self.text).servers;
        if self.faros_file() && named.iter().all(IpAddr::is_loopback) {
            named
        } else {
            self.resolved_note().unwrap_or_default().servers
        }
    }

    /// The servers that a rewrite names which isn't taken in: the one that is
    /// there now, else the last one. None of this computer's own.
    fn since(&self, faros: &[IpAddr]) -> Vec<IpAddr> {
        let unsigned = matches!(
            self.writer,
            None | Some(Writer::NetworkManager | Writer::Resolved)
        );
        if self.file_engaged() && unsigned {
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

    /// `/etc/resolv.conf` is needed as Faro's, by what is to be caught or
    /// because something else is there in its place.
    fn needs_file(&self, mechanisms: &[Mechanism]) -> bool {
        mechanisms.contains(&Mechanism::File) || (self.file_engaged() && !self.resolved_took_over)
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
    /// systemd-resolved was told by this process, and then it was this run and
    /// these settings.
    resolved_told: Option<Reading>,
    /// It said itself that it asks Faro, when it was this run and these
    /// settings were there, which say the same.
    read: Option<Reading>,
    /// What it said of delegates, if it was heard: as [`Note::no_delegates`].
    no_delegates: Option<Option<String>>,
    /// The run that was waited for and didn't come to the bus.
    waited_for: Option<String>,
    /// It was restarted because it couldn't be asked, and hasn't been heard
    /// since.
    restarted_unheard: bool,
    /// Telling it failed: when it may be tried again, how long that was to
    /// wait, and why.
    telling_failed: Option<(u64, u64, DnsError)>,
    /// When DNS over TLS that took every name was last put right, or tried to.
    tls: Option<u64>,
    /// The servers that were last known while systemd-resolved ran.
    asked: Vec<IpAddr>,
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

    fn seen(&self, services: &Services) -> Result<Seen, DnsError> {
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
        let mut seen = Seen {
            own,
            writer,
            text,
            current,
            dropin: self.read(RESOLVED_DROPIN)?,
            note: self.store.resolved(&*self.os),
            resolved_took_over: false,
            backup: self.read(TAILSCALE_BACKUP)?,
            original: self.store.original(&*self.os),
            pointed: self.store.pointed(&*self.os),
            modules: self
                .read(NSSWITCH_CONF)?
                .and_then(|e| follow(&*self.os, NSSWITCH_CONF, &e))
                .and_then(|t| conf::lookup_modules(&t)),
        };
        let link = matches!(&seen.current, Some(e) if matches!(e.what, What::Link(_)));
        seen.resolved_took_over = services.resolved
            && link
            && seen.writer == Some(Writer::Resolved)
            && seen.file_engaged();
        Ok(seen)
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
        let entry = if seen.file_engaged() && !seen.resolved_took_over {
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
        let services = self.services()?;
        self.judge(&self.seen(&services)?, services)
    }

    fn services(&self) -> Result<Services, DnsError> {
        self.os
            .services()
            .map_err(|e| os_err("asking which programs do DNS here", e))
    }

    /// Whether the systemd-resolved that runs may read delegates: unless it is
    /// the program that said that it doesn't know them.
    fn may_know_delegates(&self, note: Option<&Note>) -> bool {
        let said = self.memory().no_delegates.clone();
        let said = said.unwrap_or_else(|| note.and_then(|n| n.no_delegates.clone()));
        !said.is_some_and(|its| unheard::program(&*self.os).is_ok_and(|p| p == its))
    }

    /// What systemd-resolved asks, whether it said so itself, and whether it
    /// has read its settings. `note`: if there is something of Faro's.
    fn resolved(
        &self,
        faros: &[IpAddr],
        note: Option<&Note>,
    ) -> Result<(State, bool, bool), DnsError> {
        /// It is looked at again so often, if it is restarted meanwhile.
        const MOST_AGAIN: usize = 5;
        let reading = |e| os_err("reading what systemd-resolved asks", e);
        let (mut again, mut waited_for_none) = (0, false);
        loop {
            let delegates = self.may_know_delegates(note);
            // Before its own words: they are of this run or a later one.
            let now = unheard::now(&*self.os, delegates);
            let silent = match self.os.resolved() {
                Ok(Some(state)) => {
                    self.heard(&state, faros, now.ok().map(|n| n.reading), delegates);
                    return Ok((state, true, true));
                }
                Ok(None) => false,
                Err(e) => {
                    tracing::warn!(error = %e, "dns: systemd-resolved doesn't answer; going by its files");
                    true
                }
            };
            let now = now.map_err(reading)?;
            let (read, waited_for) = {
                let memory = self.memory();
                (memory.read.clone(), memory.waited_for.clone())
            };
            let known = [read.as_ref(), note.and_then(|n| n.read.as_ref())];
            // It may only just have started.
            let new = !known.iter().flatten().any(|r| r.run == now.reading.run);
            let waited = match now.id {
                Some(_) => waited_for == now.id,
                // Between two runs. That says nothing of the next time, so it
                // isn't remembered.
                None => waited_for_none,
            };
            if note.is_some() && new && !silent && !waited && again < MOST_AGAIN {
                again += 1;
                let comes = self.os.resolved_comes().unwrap_or_else(|e| {
                    tracing::warn!(error = %e, "dns: can't wait for systemd-resolved");
                    false
                });
                match now.id {
                    _ if comes => {}
                    None => waited_for_none = true,
                    id => self.memory().waited_for = id,
                }
                continue;
            }
            let has_read = unheard::has_read(&*self.os, faros, &now, &known).map_err(reading)?;
            // (It may have taken seconds not to answer: then once more only.)
            let most = if silent { 1 } else { MOST_AGAIN };
            if has_read.is_none() && again < most {
                again += 1;
                continue;
            }
            let state = unheard::state(&*self.os, delegates).map_err(reading)?;
            return Ok((state, false, has_read.unwrap_or(false)));
        }
    }

    /// Remember what it takes to judge it when it can't be asked. `now`: what
    /// was there before it said `state`.
    fn heard(&self, state: &State, faros: &[IpAddr], now: Option<Reading>, delegates: bool) {
        let program = || unheard::program(&*self.os).ok();
        let no_delegates = state.no_delegates.then(program).flatten();
        let read = now.filter(|now| {
            now.run.is_some()
                && state.own_is_faros(faros)
                && delegates == no_delegates.is_none()
                // What it asks is read from its settings later, so they must
                // say the same.
                && (self.memory().read.as_ref() == Some(now)
                    || unheard::own(&*self.os, delegates).is_ok_and(|s| s.own_is_faros(faros)))
        });
        let mut memory = self.memory();
        memory.no_delegates = Some(no_delegates);
        memory.read = read;
        memory.restarted_unheard = false;
    }

    /// In the process that pointed the computer: what systemd-resolved said
    /// goes into the note, for other processes and the next run of this one.
    fn write_down(&self) -> Result<(), DnsError> {
        if !self.memory().pointed_here {
            return Ok(());
        }
        let Kept::There(note) = self.store.resolved(&*self.os) else {
            return Ok(());
        };
        let new = self.with_what_it_said(note.clone());
        if new == note {
            return Ok(());
        }
        self.store
            .keep_resolved(&*self.os, &new)
            .map_err(|e| os_err("noting what systemd-resolved has read", e))
    }

    fn with_what_it_said(&self, mut note: Note) -> Note {
        let memory = self.memory();
        if let Some(read) = &memory.read {
            note.read = Some(read.clone());
        }
        if let Some(said) = &memory.no_delegates {
            note.no_delegates.clone_from(said);
        }
        note
    }

    fn judge(&self, seen: &Seen, services: Services) -> Result<Look, DnsError> {
        let (origin, _) = self.origin(seen);
        let mut mechanisms = plan::mechanisms(&services, &origin, seen.modules.as_deref());
        // While it doesn't run nobody is asked.
        let asleep = !services.resolved
            && origin.is_resolveds_stub()
            && !seen.file_engaged()
            && seen.engaged();
        if asleep {
            mechanisms = vec![Mechanism::Resolved];
        }
        let needs_resolved = mechanisms.contains(&Mechanism::Resolved);
        let named = conf::parse(&seen.text).servers;
        let faros = seen.faros();
        let (mut resolved, mut heard, mut has_read) = (None, false, true);
        if needs_resolved && !asleep {
            let (state, itself, read) = self.resolved(&faros, seen.resolved_note().as_ref())?;
            (resolved, heard, has_read) = (Some(state), itself, read);
        }
        let address_taken =
            needs_resolved && self.address_taken(&named, resolved.as_ref(), &services)?;
        if address_taken {
            let other = plan::for_the_file(&services, &origin);
            if !mechanisms.contains(&other) {
                mechanisms.push(other);
            }
        }
        let modules_acceptable = conf::modules_acceptable(seen.modules.as_deref());
        let tailscales = seen.writer == Some(Writer::Tailscale);
        let file_is_whole = tailscales
            || !seen.needs_file(&mechanisms)
            || (seen.faros_file() && conf::names_exactly(&seen.text, &faros));
        // Never remembered: what was so once may be over.
        let effect = match &resolved {
            Some(_) if !has_read => Effect::Others,
            Some(r) if seen.engaged() => r.effect(&faros),
            // Nobody is asked, or nothing is Faro's.
            _ => Effect::Faro,
        };
        let encrypted_dns = effect == Effect::Encrypted && self.tls_again();
        let in_place = if !seen.engaged() {
            InPlace::Nothing
        } else if !faros.is_empty()
            && modules_acceptable
            && !mechanisms.contains(&Mechanism::NetworkManager)
            && file_is_whole
            && (!needs_resolved || seen.dropin_is_whole(&faros))
            && (matches!(effect, Effect::Faro | Effect::Vpn) || encrypted_dns)
        {
            InPlace::Whole
        } else {
            InPlace::NotWhole
        };
        Ok(Look {
            automatic: self.to_ask(seen, &origin, &faros, resolved.as_ref(), heard),
            writer: seen.writer,
            other_vpn: tailscales || effect == Effect::Vpn,
            encrypted_dns,
            modules: seen.modules.clone(),
            services,
            origin,
            mechanisms,
            in_place,
            named,
            address_taken,
            faros,
            modules_acceptable,
            resolved,
            heard,
            has_read,
        })
    }

    /// Whether `named` has systemd-resolved's address and another program
    /// answers there. `resolved`: `None` if it doesn't run or isn't on the bus.
    fn address_taken(
        &self,
        named: &[IpAddr],
        resolved: Option<&State>,
        services: &Services,
    ) -> Result<bool, DnsError> {
        let mut at = named.to_vec();
        at.retain(|ip| plan::STUBS.contains(ip));
        if at.is_empty() {
            return Ok(false);
        }
        let users = self
            .os
            .who_answers(&at)
            .map_err(|e| os_err("reading who answers at systemd-resolved's address", e))?;
        // After the sockets: who began to listen meanwhile has its folder.
        let its = [resolved.and_then(|r| r.user), self.os.resolveds_user()];
        if services.resolved && its == [None, None] {
            // It may well be its own.
            return Ok(false);
        }
        Ok(users.iter().any(|u| !its.contains(&Some(*u))))
    }

    /// The network's own servers, where systemd-resolved isn't there to say
    /// them. Of one that is stopped they are those it had last.
    fn network(&self, seen: &Seen, origin: &Origin) -> Vec<IpAddr> {
        if !origin.is_resolveds() {
            return origin.servers.clone();
        }
        let faros = seen.faros();
        let mut all = self.memory().asked.clone();
        all.extend(&origin.servers);
        if conf::usable(&all, &faros).is_empty() {
            // Another process knew them. It leaves this file when it stops.
            let its = self.os.entry(RESOLVEDS_FILES[1]).ok().flatten();
            let its = its.as_ref().and_then(entry_text).unwrap_or_default();
            all = conf::parse(&its).servers;
        }
        if conf::usable(&all, &faros).is_empty() {
            all = seen.noted_network();
        }
        all
    }

    /// Whether DNS over TLS that is there now was put right lately. It is
    /// remembered for as long as it stays.
    fn tls_again(&self) -> bool {
        let now = self.os.now_ms();
        let mut memory = self.memory();
        memory.tls = memory
            .tls
            .filter(|t| now.saturating_sub(*t) < TLS_MEMORY_MS)
            .map(|_| now);
        memory.tls.is_some()
    }

    /// The servers for Faro to ask. See the module docs, and
    /// [`resolved::upstreams`].
    fn to_ask(
        &self,
        seen: &Seen,
        origin: &Origin,
        faros: &[IpAddr],
        resolved: Option<&State>,
        heard: bool,
    ) -> Vec<IpAddr> {
        let mut all = match resolved {
            Some(state) => resolved::upstreams(
                state,
                seen.resolved_note().as_ref(),
                &resolved::Around {
                    faros,
                    file: elsewhere(origin),
                    own: &seen.own,
                    online: self.os.has_way_out(),
                },
            ),
            None => self.network(seen, origin),
        };
        if resolved.is_some() && !heard && all.is_empty() && seen.engaged() {
            // Between two networks, or its notes can't be understood: those
            // it had last. (Not its list, where it has its built-in ones.)
            all = if origin.is_resolveds() {
                self.memory().asked.clone()
            } else {
                origin.servers.clone()
            };
            if all.is_empty() {
                all = seen.noted_network();
            }
        } else if resolved.is_some() {
            self.memory().asked.clone_from(&all);
        }
        all.extend(seen.since(faros));
        conf::usable(&all, faros)
    }

    /// In the process that pointed the computer: take in what a network
    /// program wrote over Faro's file, or behind the link that was there
    /// before. Whether something was written.
    fn take_in(&self) -> Result<bool, DnsError> {
        if !self.memory().pointed_here {
            return Ok(false);
        }
        let seen = self.seen(&self.services()?)?;
        let Some(pointed) = seen.pointed.there() else {
            return Ok(false);
        };
        if seen.writer.is_some_and(Writer::is_network_program) {
            let now = self.os.now_ms();
            let mut memory = self.memory();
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
            drop(memory);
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
        if let Err(e) = self.os.flush_caches() {
            tracing::warn!(error = %e, "dns: cannot empty the caches of names");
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
        let program =
            seen.writer.is_some_and(Writer::is_network_program) || seen.resolved_took_over;
        // The original: what is there at the first pointing or by a network
        // program since; what can still be known of a lost one; else the one
        // that is kept.
        let lost;
        let news: Option<Option<&Entry>> = if !seen.file_engaged() && tailscales {
            if seen.backup.is_none() {
                return Err(DnsError::Os(
                    "a VPN wrote /etc/resolv.conf, and what was there before it isn't known".into(),
                ));
            }
            Some(seen.backup.as_ref())
        } else if !seen.file_engaged() || program {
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
            network: conf::usable(&self.network(&after, &self.origin(&after).0), addrs),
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
        if !(tailscales && seen.file_engaged()) {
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
        let services = self.services()?;
        let seen = self.seen(&services)?;
        let again = seen.engaged();
        let look = self.judge(&seen, services)?;
        let nm = Mechanism::NetworkManager;
        let unsupported = look.mechanisms.contains(&nm).then(|| {
            DnsError::Unsupported(format!(
                "{} answers lookups here, and Faro can't tell it yet to ask Faro",
                nm.words()
            ))
        });
        let result = match unsupported {
            Some(e) if !again => return Err(e),
            Some(e) => self.put_parts(&seen, &look, addrs, again).and(Err(e)),
            None => self.put_parts(&seen, &look, addrs, again),
        };
        match &result {
            Ok(()) => self.memory().pointed_here = true,
            // The keeper believes the computer pointed only after a success,
            // and would never restore this half.
            Err(_) if !again => {
                if let Err(e) = self.undo().and_then(|()| self.forget()) {
                    tracing::error!(error = %e, "dns: cannot undo what was begun");
                    // If only systemd-resolved can't be told, nothing more is
                    // needed: Faro's settings are gone, and what is kept would
                    // look like a computer that points at Faro.
                    let gone = |seen: Seen| !seen.faros_file() && seen.faros_dropin().is_none();
                    if self.seen(&Services::default()).is_ok_and(gone) {
                        if let Err(e) = self.forget() {
                            tracing::error!(error = %e, "dns: cannot remove what was kept");
                        }
                    }
                }
            }
            Err(_) => {}
        }
        result
    }

    /// Everything that is needed. `again`: as in [`Self::write_file`].
    fn put_parts(
        &self,
        seen: &Seen,
        look: &Look,
        addrs: &[IpAddr],
        again: bool,
    ) -> Result<(), DnsError> {
        let mut done = Ok(());
        if look.mechanisms.contains(&Mechanism::Resolved) {
            done = self.put_resolved(seen, look, addrs, again);
            if done.is_err() && !again {
                return done;
            }
        }
        let file = if seen.needs_file(&look.mechanisms) {
            self.write_file(seen, addrs, again)
        } else if seen.file_engaged() && done.is_ok() {
            // systemd-resolved has taken over, and is enough.
            self.store
                .forget_file(&*self.os)
                .map_err(|e| os_err("removing what was kept of /etc/resolv.conf", e))
        } else {
            Ok(())
        };
        done.and(file)
    }

    /// The drop-in, with effect, and no other link that takes every name.
    fn put_resolved(
        &self,
        seen: &Seen,
        look: &Look,
        addrs: &[IpAddr],
        again: bool,
    ) -> Result<(), DnsError> {
        let writing = |e| os_err(&format!("writing {RESOLVED_DROPIN}"), e);
        let keep = |note: &Note| {
            self.store
                .keep_resolved(&*self.os, note)
                .map_err(|e| os_err("noting what systemd-resolved was", e))
        };
        let mut note = match (seen.resolved_note(), &look.resolved) {
            (Some(note), _) => note,
            (None, Some(state)) => Note::of(state, addrs, elsewhere(&look.origin)),
            (None, None) => Note::default(),
        };
        let boot = self.boot();
        note.servers = addrs.to_vec();
        note.links.retain(|l| l.boot == boot);
        if look.heard {
            note = self.with_what_it_said(note);
        }
        let folder = folder_of(RESOLVED_DROPIN);
        let made = self.os.make_folder(folder, 0o755).map_err(writing)?;
        note.made_folder |= made;
        let there = seen.dropin.as_ref();
        let text = note.dropin();
        // (It reads the file as a user of its own.)
        let write =
            !there.is_some_and(|e| entry_text(e).as_ref() == Some(&text) && e.mode & 0o004 != 0);
        if write {
            // Before: a crash in between must not look as if it had been told.
            note.read = None;
        }
        if seen.note.there() != Some(&note) {
            keep(&note).inspect_err(|_| {
                if made {
                    let _ = self.os.remove_folder(folder);
                }
            })?;
        }
        if write {
            self.os
                .put(RESOLVED_DROPIN, &What::File(text.into_bytes()), 0o644, None)
                .map_err(writing)?;
            let mut memory = self.memory();
            memory.resolved_told = None;
            memory.read = None;
            memory.telling_failed = None;
        }
        let Some(before) = &look.resolved else {
            // It doesn't run, and reads this when it starts.
            return Ok(());
        };
        let delegates = self.may_know_delegates(Some(&note));
        let its_settings = || {
            unheard::now(&*self.os, delegates)
                .map(|now| now.reading)
                .map_err(|e| os_err("reading systemd-resolved's settings", e))
        };
        let now = its_settings()?;
        // What it asks is right, or was right before some link's was not.
        let known = !write && !look.heard && look.has_read;
        let nothing_to_say = !write
            && if look.heard {
                before.own_is_faros(addrs) || self.memory().resolved_told.as_ref() == Some(&now)
            } else {
                known
                    && (matches!(before.effect(addrs), Effect::Faro | Effect::Vpn)
                        // Only on the bus more could be done, and it didn't
                        // come back to it.
                        || self.memory().restarted_unheard)
            };
        let (state, heard) = if nothing_to_say {
            (before.clone(), look.heard)
        } else {
            if !known {
                self.memory().read = None;
                if note.read.is_some() {
                    note.read = None;
                    keep(&note)?;
                }
            }
            // Only a restart brings it back to the bus.
            if self.tell_resolved(!look.heard)? != Told::Yes {
                return Ok(());
            }
            let after = its_settings()?;
            // Whatever run it is, it began (or read them again) after the
            // settings were what they still are.
            let same = after.settings == now.settings;
            let again = after.run.is_some() && after.run != now.run;
            if same && again {
                note.read = Some(after.clone());
                keep(&note)?;
            }
            let (state, heard, has_read) = self.resolved(addrs, Some(&note))?;
            let wrong = if heard && state.own_is_faros(addrs) {
                None
            } else if !same {
                Some("its settings changed again while systemd-resolved read them")
            } else if !again && after.run.is_some() {
                Some("systemd-resolved wasn't restarted, although systemd says so")
            } else if !heard && !again {
                Some("it can't be told whether systemd-resolved was restarted")
            } else if !heard && !has_read {
                Some(
                    "systemd-resolved was restarted, and still doesn't list Faro among its servers",
                )
            } else {
                None
            };
            if let Some(words) = wrong {
                let e = DnsError::Os(words.into());
                self.telling_failed(&e);
                return Err(e);
            }
            let mut memory = self.memory();
            memory.resolved_told = Some(after);
            memory.restarted_unheard = !heard;
            memory.telling_failed = None;
            drop(memory);
            if heard {
                let new = self.with_what_it_said(note.clone());
                if new != note {
                    note = new;
                    keep(&note)?;
                }
            }
            (state, heard)
        };
        if !state.is_faros(addrs) {
            tracing::warn!("dns: systemd-resolved doesn't do what Faro's file says; another file is read after it");
        }
        if again && state.effect(addrs) == Effect::Encrypted {
            self.memory().tls = Some(self.os.now_ms());
        }
        if !heard {
            // Links are changed over the bus alone. The next look sees them.
            return Ok(());
        }
        for link in state.competing() {
            if link.delegate {
                // The next look sees it, and that is reported.
                tracing::warn!(
                    "dns: a file of systemd-resolved's gives every name to another server"
                );
                continue;
            }
            note.links.retain(|l| l.index != link.index);
            note.links.push(Changed {
                boot: boot.clone(),
                index: link.index,
                name: link.name.clone(),
                before: link.domains.clone(),
            });
            keep(&note)?;
            match self
                .os
                .set_link_domains(link.index, &link.without_everything())
            {
                Ok(()) => {
                    tracing::info!("dns: a network took every name in systemd-resolved; no longer");
                }
                // The next look sees it, and that is reported.
                Err(e) => {
                    tracing::warn!(error = %e, "dns: a network goes on taking every name in systemd-resolved");
                }
            }
        }
        Ok(())
    }

    /// Have systemd-resolved read its files. After a failure not again at once,
    /// see [`TELL_AGAIN_MS`].
    fn tell_resolved(&self, anew: bool) -> Result<Told, DnsError> {
        let now = self.os.now_ms();
        if let Some((then, _, e)) = &self.memory().telling_failed {
            if now < *then {
                return Err(e.clone());
            }
        }
        match self.os.resolved_reads_again(anew) {
            // (Trying costs nothing.)
            Ok(Told::NoWay) => Err(DnsError::Os(
                "systemd-resolved must read its settings again, and systemd can't be reached to have it do so".into(),
            )),
            Ok(told) => Ok(told),
            Err(e) => {
                let e = os_err("having systemd-resolved read its settings", e);
                self.telling_failed(&e);
                Err(e)
            }
        }
    }

    fn telling_failed(&self, e: &DnsError) {
        let mut memory = self.memory();
        let before = memory.telling_failed.take();
        let wait = before.map_or(TELL_AGAIN_MS, |(_, wait, _)| {
            (2 * wait).min(MOST_TELL_AGAIN_MS)
        });
        memory.telling_failed = Some((self.os.now_ms() + wait, wait, e.clone()));
    }

    fn boot(&self) -> String {
        let id = self.os.entry(BOOT_ID).ok().flatten();
        let id = id.as_ref().and_then(entry_text).unwrap_or_default();
        match id.trim() {
            "" => "unknown".to_owned(),
            id => id.to_owned(),
        }
    }

    /// The drop-in away, its folder if Faro made it, and the links' `~.` back.
    /// Works without a bus and without systemd-resolved.
    fn undo_resolved(&self, seen: &Seen) -> Result<(), DnsError> {
        let Some(note) = seen.resolved_note() else {
            return Ok(());
        };
        let removing = |e| os_err(&format!("removing {RESOLVED_DROPIN}"), e);
        let there = seen.faros_dropin().is_some();
        if there {
            self.os.remove(RESOLVED_DROPIN).map_err(removing)?;
        }
        if note.made_folder {
            self.os
                .remove_folder(folder_of(RESOLVED_DROPIN))
                .map_err(removing)?;
        }
        let ask = || {
            self.os.resolved().unwrap_or_else(|e| {
                tracing::warn!(error = %e, "dns: cannot ask systemd-resolved what it does");
                None
            })
        };
        let boot = self.boot();
        let give_back = |state: &State| {
            for link in &state.links {
                let Some(was) = note.links.iter().find(|c| c.still_so(&boot, link)) else {
                    continue;
                };
                if let Err(e) = self.os.set_link_domains(link.index, &was.before) {
                    tracing::warn!(error = %e, "dns: cannot give a network its names back in systemd-resolved");
                }
            }
        };
        let state = ask();
        let heard = state.is_some();
        state.iter().for_each(give_back);
        // (One that failed is started.)
        let still_faros =
            state.is_none_or(|s| s.servers.iter().any(|s| note.servers.contains(&s.ip)));
        if there || still_faros {
            let told = self
                .os
                .resolved_reads_again(true)
                .map_err(|e| os_err("having systemd-resolved read its settings", e))?;
            match told {
                // It is back on the bus.
                Told::Yes if !heard && !note.links.is_empty() => {
                    ask().iter().for_each(give_back);
                }
                Told::NoWay => {
                    tracing::warn!("dns: systemd can't be reached; if systemd-resolved runs, it must be restarted to do without Faro");
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Everything of Faro's away, and what was there before back.
    fn undo(&self) -> Result<(), DnsError> {
        // Also where that can't be told: a script that removes the package.
        let services = self.os.services().unwrap_or_default();
        let seen = self.seen(&services)?;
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
        if !seen.file_engaged() || seen.resolved_took_over {
            // It wasn't changed, or is resolved's.
        } else if seen.current.is_none() || seen.faros_file() || only_faros(&seen.text) {
            put_back(RESOLV_CONF);
        } else if !matches!(&seen.original, Kept::There(o) if *o == seen.current) {
            tracing::info!("dns: /etc/resolv.conf isn't Faro's any more; left as it is");
        }
        let backup = seen.backup.as_ref().and_then(entry_text);
        if seen.faros_backup() || backup.is_some_and(|t| only_faros(&t)) {
            put_back(TAILSCALE_BACKUP);
        }
        // After the file: resolved reads that, too, if it isn't its own.
        if let Err(e) = self.undo_resolved(&seen) {
            first_error.get_or_insert(e);
        }
        if let Some(e) = first_error {
            // What was kept is still needed.
            return Err(e);
        }
        *self.memory() = Memory::default();
        self.forget()
    }

    /// Also the half of a copy that doesn't count as one.
    fn forget(&self) -> Result<(), DnsError> {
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

/// The servers of a `resolv.conf` that systemd-resolved has no part in.
fn elsewhere(origin: &Origin) -> &[IpAddr] {
    if origin.is_resolveds() {
        &[]
    } else {
        &origin.servers
    }
}

fn folder_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("/", |(folder, _)| folder)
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
        .into_iter()
        .chain(RESOLVEDS_FILES)
        // Where there is no bus, only this says that it was restarted.
        .chain([unheard::RUNS])
        .map(str::to_owned)
        .collect();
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
    Watched {
        files,
        folders: [NM_DROPIN, RESOLVED_DROPIN]
            .map(|file| folder_of(file).to_owned())
            .into(),
    }
}

impl<O: DnsOs> SystemDns for LinuxSystemDns<O> {
    /// As [`LinuxSystemDns::look`]; in the process that pointed the computer
    /// also what the module docs call taking in.
    fn snapshot(&self) -> Result<DnsSnapshot, DnsError> {
        if let Err(e) = self.take_in() {
            tracing::warn!(error = %e, "dns: cannot take in what was written to /etc/resolv.conf");
        }
        let look = self.look()?;
        if look.heard {
            if let Err(e) = self.write_down() {
                tracing::warn!(error = %e, "dns: cannot note what systemd-resolved said");
            }
        }
        Ok(look.snapshot())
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
            .flush_caches()
            .map_err(|e| os_err("emptying the caches of names", e))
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
