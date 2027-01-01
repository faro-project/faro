//! Which of the computer's programs must be told, so that every lookup comes
//! to Faro: from who answers lookups there, not from who owns the network.
//! Pure, on every OS.
//!
//! Programs look names up in two ways. Most read `/etc/resolv.conf` and ask
//! what it names; glibc also asks its module `resolve`, if the `hosts:` line of
//! `nsswitch.conf` has it, which talks to systemd-resolved and never reads
//! `resolv.conf`. The two can end in different places, so the answer is a set.
//!
//! NetworkManager comes last although it is on most desktops. Its setting for
//! every network (global DNS) reaches no lookup where it hands DNS over to
//! systemd-resolved, as on Ubuntu and Fedora: seen with 1.46.0 (BLOCKING.md
//! §10a). It is told where it writes the file itself ([`nm_writes`]).

use super::conf::Writer;
use std::net::{IpAddr, Ipv4Addr};

/// A way to point the computer at Faro.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Mechanism {
    /// systemd-resolved's drop-in.
    Resolved,
    /// NetworkManager's drop-in with its global DNS.
    NetworkManager,
    /// `/etc/resolv.conf` itself.
    File,
}

impl Mechanism {
    pub fn words(self) -> &'static str {
        match self {
            Mechanism::Resolved => "systemd-resolved",
            Mechanism::NetworkManager => "NetworkManager",
            Mechanism::File => "/etc/resolv.conf",
        }
    }
}

/// NetworkManager's own word on what it does with DNS (`Mode` and
/// `RcManager` of its `DnsManager`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkManager {
    pub mode: String,
    pub rc_manager: String,
}

/// The programs that run now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Services {
    pub resolved: bool,
    pub network_manager: Option<NetworkManager>,
}

/// What `/etc/resolv.conf` is, or was before Faro's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Origin {
    /// Where it leads, if it is a link: an absolute path.
    pub target: Option<String>,
    pub writer: Option<Writer>,
    /// Every server it names.
    pub servers: Vec<IpAddr>,
}

/// The addresses at which systemd-resolved answers.
pub const STUBS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)),
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 54)),
];

impl Origin {
    /// It names systemd-resolved's own address and nobody else's, whoever
    /// wrote it. A link to resolved's file isn't enough: who writes to
    /// `/etc/resolv.conf` by hand writes into that file.
    pub fn is_resolveds_stub(&self) -> bool {
        let target = self.target.as_deref().unwrap_or_default();
        let its_file = target.ends_with("/systemd/resolve/stub-resolv.conf")
            || target.ends_with("/lib/systemd/resolv.conf");
        self.servers.iter().all(|s| STUBS.contains(s)) && (its_file || !self.servers.is_empty())
    }

    /// systemd-resolved's part: its address, or a file that it writes.
    pub fn is_resolveds(&self) -> bool {
        self.writer == Some(Writer::Resolved) || self.is_resolveds_stub()
    }
}

/// The mechanisms that together catch every lookup.
pub fn mechanisms(
    services: &Services,
    origin: &Origin,
    modules: Option<&[String]>,
) -> Vec<Mechanism> {
    let stub = origin.is_resolveds_stub();
    let module = modules.is_some_and(|m| m.iter().any(|m| m == "resolve"));
    let mut all = Vec::new();
    // Where the file has the servers that resolved asks, those who ask resolved
    // itself (by its address or over D-Bus) would go past Faro without it.
    let uplinks = origin.writer == Some(Writer::Resolved);
    if services.resolved && (stub || module || uplinks) {
        all.push(Mechanism::Resolved);
        if stub {
            return all;
        }
    }
    all.push(for_the_file(services));
    all
}

/// The mechanism that changes what `/etc/resolv.conf` names.
pub fn for_the_file(services: &Services) -> Mechanism {
    if nm_writes(services) {
        Mechanism::NetworkManager
    } else {
        Mechanism::File
    }
}

/// Whether NetworkManager writes `/etc/resolv.conf` itself: with its words for
/// the two ways to do so. With `dnsmasq` in place of `default` it has a resolver
/// of its own; otherwise it leaves the file to another program, or to nobody.
///
/// Also if the file was a link of somebody else's, which it leaves alone: with
/// Faro's file in its place there is no link, and it would write there.
pub fn nm_writes(services: &Services) -> bool {
    services.network_manager.as_ref().is_some_and(|nm| {
        nm.mode == "default" && ["symlink", "file"].contains(&nm.rc_manager.as_str())
    })
}

#[cfg(test)]
mod tests {
    use super::super::conf;
    use super::*;

    /// Which computer; resolved runs; NetworkManager's mode and way of
    /// writing; a link to; the servers named; the hosts line; the answer.
    type Row = (
        &'static str,
        bool,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static [Mechanism],
    );

    #[test]
    fn who_answers_lookups_decides() {
        use Mechanism::{File, NetworkManager as Nm, Resolved};
        const STUB: &str = "/run/systemd/resolve/stub-resolv.conf";
        const UPLINKS: &str = "/run/systemd/resolve/resolv.conf";
        const NMS: &str = "/run/NetworkManager/resolv.conf";
        let table: &[Row] = &[
            (
                "Ubuntu desktop",
                true,
                "systemd-resolved symlink",
                STUB,
                "127.0.0.53",
                "files mdns4_minimal dns",
                &[Resolved],
            ),
            (
                "Fedora workstation",
                true,
                "systemd-resolved symlink",
                STUB,
                "127.0.0.53",
                "files myhostname resolve dns",
                &[Resolved],
            ),
            (
                "Ubuntu server, networkd",
                true,
                "",
                STUB,
                "127.0.0.53",
                "files dns",
                &[Resolved],
            ),
            (
                "Arch, networkd, the stub",
                true,
                "",
                STUB,
                "127.0.0.53",
                "mymachines resolve files dns",
                &[Resolved],
            ),
            (
                "Arch, networkd, the uplinks",
                true,
                "",
                UPLINKS,
                "192.168.1.1",
                "mymachines resolve files dns",
                &[Resolved, File],
            ),
            (
                "the uplinks, no resolve",
                true,
                "",
                UPLINKS,
                "192.168.1.1",
                "files dns",
                &[Resolved, File],
            ),
            (
                "Ubuntu, and a server written into resolved's file",
                true,
                "systemd-resolved symlink",
                STUB,
                "8.8.8.8 127.0.0.53",
                "files mdns4_minimal dns",
                &[Resolved, File],
            ),
            (
                "the stub's address in a plain file",
                true,
                "",
                "",
                "127.0.0.53",
                "files dns",
                &[Resolved],
            ),
            (
                "Arch, NetworkManager alone",
                false,
                "default symlink",
                "",
                "192.168.1.1",
                "mymachines resolve files dns",
                &[Nm],
            ),
            (
                "its file through a link",
                false,
                "default symlink",
                NMS,
                "192.168.1.1",
                "files dns",
                &[Nm],
            ),
            (
                "NetworkManager beside a resolved that glibc asks",
                true,
                "default symlink",
                "",
                "192.168.1.1",
                "resolve files dns",
                &[Resolved, Nm],
            ),
            (
                "NetworkManager told to leave the file",
                false,
                "default unmanaged",
                "",
                "192.168.1.1",
                "files dns",
                &[File],
            ),
            (
                "NetworkManager told to do no DNS",
                false,
                "none unmanaged",
                "",
                "192.168.1.1",
                "files dns",
                &[File],
            ),
            (
                "a link of someone's NetworkManager leaves",
                false,
                "default symlink",
                "/etc/mine",
                "192.168.1.1",
                "files dns",
                &[Nm],
            ),
            (
                "NetworkManager hands over to resolvconf",
                false,
                "default resolvconf",
                "/run/resolvconf/resolv.conf",
                "192.168.1.1",
                "files dns",
                &[File],
            ),
            (
                "NetworkManager with a resolver of its own",
                false,
                "dnsmasq symlink",
                "",
                "127.0.0.1",
                "files dns",
                &[File],
            ),
            (
                "NetworkManager can't change the file",
                false,
                "default immutable",
                "",
                "192.168.1.1",
                "files dns",
                &[File],
            ),
            (
                "Ubuntu's NetworkManager with resolved removed",
                false,
                "systemd-resolved symlink",
                "",
                "192.168.1.1",
                "files dns",
                &[File],
            ),
            (
                "Debian, ifupdown",
                false,
                "",
                "",
                "192.168.1.1",
                "files mdns4_minimal dns",
                &[File],
            ),
            (
                "Debian, resolvconf",
                false,
                "",
                "/run/resolvconf/resolv.conf",
                "192.168.1.1",
                "files dns",
                &[File],
            ),
            (
                "Arch, dhcpcd",
                false,
                "",
                "",
                "192.168.1.1",
                "mymachines resolve files dns",
                &[File],
            ),
            (
                "Arch, dhcpcd, resolved runs for glibc",
                true,
                "",
                "",
                "192.168.1.1",
                "mymachines resolve files dns",
                &[Resolved, File],
            ),
            (
                "a container",
                false,
                "",
                "",
                "192.168.65.7",
                "files dns",
                &[File],
            ),
            (
                "a link to a resolved that is gone",
                false,
                "",
                STUB,
                "",
                "files dns",
                &[File],
            ),
            ("no file at all", false, "", "", "", "files dns", &[File]),
        ];
        for (computer, resolved, nm, target, servers, modules, want) in table {
            let services = Services {
                resolved: *resolved,
                network_manager: nm.split_once(' ').map(|(mode, rc)| NetworkManager {
                    mode: mode.into(),
                    rc_manager: rc.into(),
                }),
            };
            let target = (!target.is_empty()).then(|| (*target).to_owned());
            let origin = Origin {
                writer: target.as_deref().and_then(Writer::of_target),
                target,
                servers: conf::addresses(servers),
            };
            let modules = conf::lookup_modules(&format!("hosts: {modules}")).unwrap();
            assert_eq!(
                &mechanisms(&services, &origin, Some(&modules)),
                want,
                "{computer}"
            );
        }
    }
}
