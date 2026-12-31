//! Linux context signals (ARCHITECTURE.md §3.7, LINUX.md §8.1), looked for
//! by the service about once a minute. On macOS and Windows the agent does
//! this; here root sees all of it and there may be several agents.
//!
//! | Observation | Source | Signal |
//! |---|---|---|
//! | Running in a VM | CPUID, the firmware's strings | `VirtualMachine` |
//! | A VPN carries the traffic | NetworkManager, the kernel's routes | `VpnActive` |
//! | The desktop is used or shown over the network | logind, the servers that run | `RemoteDesktop`, for the account |
//!
//! Every one is **edge-triggered**: reported when it starts, re-armed when it
//! ends ([`Seen`]). All are context: they say how the computer is used, not
//! that something is wrong.
//!
//! # Virtual machines
//!
//! As on Windows ([`faro_platform::vm`]): the firmware names a virtual
//! platform, or the processor reports a hypervisor and this isn't its host
//! (Hyper-V's root partition, Xen's dom0). A container is not a virtual
//! machine.
//!
//! # VPN
//!
//! Any of
//!
//! * NetworkManager has an active connection of the type `vpn` or
//!   `wireguard`, whatever goes through it;
//! * a WireGuard, tun or ppp interface that is up carries most of the
//!   address space ([`carries_most`]): the default route, the two halves of
//!   it that OpenVPN adds, or the pieces a VPN app is left with after it takes
//!   out the local network. Every routing table that a rule leads to counts,
//!   so WireGuard's (`wg-quick`) and Tailscale's own do.
//!
//! A ppp interface is not a VPN while the computer dials in over Ethernet
//! (PPPoE). False positives: a mobile modem that uses ppp, and what the other
//! platforms have (zero-trust clients). Not seen: a VPN inside one browser,
//! and IPsec without an interface that NetworkManager doesn't manage.
//!
//! # Remote desktop
//!
//! * A graphical session that logind calls remote (GNOME's Remote Login).
//! * A server that shows a screen over the network: TigerVNC, x11vnc,
//!   wayvnc, krfb, KRdp, or what xrdp runs in each of its sessions
//!   ([`SERVERS`]). They run only where someone started them.
//! * GNOME's desktop sharing, whose daemon runs either way, while it
//!   listens for connections as the member.
//!
//! These are told by the name of the file that runs, which a member can
//! change; xrdp's and GNOME's own waiting for someone to log in says nothing.
//! Their account is the member's, or none for one that a system account runs.

use std::collections::{BTreeMap, BTreeSet};

/// What was seen at one time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Observation {
    pub virtual_machine: bool,
    /// `None`: it couldn't be told.
    pub vpn: Option<bool>,
    /// `None`: logind doesn't say which sessions there are.
    pub remote: Option<BTreeSet<Remote>>,
}

/// One way the desktop is used from elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Remote {
    /// `None` for one that is no person's.
    pub uid: Option<u32>,
    pub by: By,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum By {
    /// A session, by logind's id.
    Session(String),
    /// A server, by its file name.
    Server(&'static str),
}

/// The servers whose running means that a screen can be seen from elsewhere.
pub const SERVERS: &[&str] = &[
    // TigerVNC, by its own names and Debian's.
    "Xvnc",
    "Xtigervnc",
    "x0vncserver",
    "x0tigervncserver",
    "X0tigervnc",
    "x11vnc",
    "wayvnc",
    "krfb",
    "krdpserver",
    // In every session of xrdp, as its user.
    "xrdp-chansrv",
];
/// GNOME's, which counts while it listens.
pub const GNOME_SERVER: &str = "gnome-remote-desktop-daemon";

/// The server that runs from a file called `name`.
pub fn server(name: &str) -> Option<&'static str> {
    SERVERS.iter().copied().find(|s| *s == name)
}

/// Whether an account is a person's and not the system's: systemd gives
/// services 61184 and up, and what is below 1000 is a distribution's.
pub fn is_a_person(uid: u32) -> bool {
    uid >= 1000 && !(61184..=65535).contains(&uid)
}

/// The network interfaces and routes a VPN is told by.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Network {
    /// Interfaces that are up: their number, and the kernel's word for what
    /// they are (`wireguard`, `tun`, `ppp`; most have none).
    pub links: BTreeMap<u32, String>,
    pub routes: Vec<Route>,
    /// The routing tables that the rules lead to.
    pub tables: BTreeSet<u32>,
    /// It dials in over Ethernet.
    pub pppoe: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub link: u32,
    pub table: u32,
    pub v6: bool,
    /// How many bits of the address it goes by: 0 is the default route.
    pub prefix: u8,
}

/// Whether the interface `link` carries most of the address space: half of
/// IPv4 or more, or as much of IPv6 as is handed out (an eighth).
pub fn carries_most(network: &Network, link: u32) -> bool {
    let share = |v6: bool, table: u32| -> f64 {
        let its = network
            .routes
            .iter()
            .filter(|r| r.link == link && r.v6 == v6 && r.table == table);
        its.map(|r| 0.5f64.powi(i32::from(r.prefix))).sum()
    };
    network
        .tables
        .iter()
        .any(|t| share(false, *t) >= 0.5 || share(true, *t) >= 0.125)
}

/// The interfaces of the kinds that VPNs have.
pub fn tunnels(network: &Network) -> impl Iterator<Item = u32> + '_ {
    let tunnel = |kind: &str| match kind {
        "wireguard" | "tun" => true,
        "ppp" => !network.pppoe,
        _ => false,
    };
    let all = network.links.iter();
    all.filter(move |(_, kind)| tunnel(kind)).map(|(n, _)| *n)
}

/// Whether a tunnel carries the traffic (see module docs).
pub fn vpn_by_routes(network: &Network) -> bool {
    tunnels(network).any(|link| carries_most(network, link))
}

/// Read the kernel's answers about its links (`RTM_NEWLINK`), routes
/// (`RTM_NEWROUTE`) and rules (`RTM_NEWRULE`).
pub fn network(links: &[Vec<u8>], routes: &[Vec<u8>], rules: &[Vec<u8>], pppoe: bool) -> Network {
    use crate::netlink::{attribute, u32_at};
    const IFF_UP: u32 = 1;
    const IFLA_LINKINFO: u16 = 18;
    const IFLA_INFO_KIND: u16 = 1;
    const RTA_OIF: u16 = 4;
    const RTA_TABLE: u16 = 15;
    const RTN_UNICAST: u8 = 1;
    const AF_INET6: u8 = 10;
    // `rtmsg` and `fib_rule_hdr` are both this long.
    const HEADER: usize = 12;

    let link = |m: &Vec<u8>| {
        let up = u32_at(m, 8)? & IFF_UP != 0;
        let kind = attribute(m.get(16..)?, IFLA_LINKINFO)
            .and_then(|i| attribute(i, IFLA_INFO_KIND))
            .map(|k| String::from_utf8_lossy(k).trim_end_matches('\0').to_owned());
        up.then_some((u32_at(m, 4)?, kind.unwrap_or_default()))
    };
    // Tables above 255 are in an attribute only.
    let table = |m: &Vec<u8>| {
        let long = attribute(m.get(HEADER..)?, RTA_TABLE).and_then(|v| u32_at(v, 0));
        Some(long.unwrap_or(u32::from(*m.get(4)?)))
    };
    let route = |m: &Vec<u8>| {
        (*m.get(7)? == RTN_UNICAST).then_some(())?;
        Some(Route {
            link: attribute(m.get(HEADER..)?, RTA_OIF).and_then(|v| u32_at(v, 0))?,
            table: table(m)?,
            v6: m[0] == AF_INET6,
            prefix: m[1],
        })
    };
    Network {
        links: links.iter().filter_map(link).collect(),
        routes: routes.iter().filter_map(route).collect(),
        tables: rules.iter().filter_map(table).collect(),
        pppoe,
    }
}

/// The sockets that listen, by their number in `/proc/<pid>/fd`, from the
/// lines of `/proc/net/tcp` and `tcp6`.
pub fn listening(table: &str) -> impl Iterator<Item = u64> + '_ {
    table.lines().filter_map(|line| {
        let mut fields = line.split_whitespace().skip(3);
        (fields.next()? == "0A").then_some(())?;
        fields.nth(5)?.parse().ok()
    })
}

/// What starts between two looks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edge {
    VirtualMachine,
    Vpn,
    Remote(Remote),
}

/// What has been reported and still goes on.
#[derive(Debug, Default)]
pub struct Seen(Observation);

impl Seen {
    /// What has started since the last look.
    pub fn edges(&mut self, now: Observation) -> Vec<Edge> {
        let before = std::mem::take(&mut self.0);
        let mut out = Vec::new();
        if now.virtual_machine && !before.virtual_machine {
            out.push(Edge::VirtualMachine);
        }
        // Not known: as it was.
        let vpn = now.vpn.or(before.vpn);
        if vpn == Some(true) && before.vpn != Some(true) {
            out.push(Edge::Vpn);
        }
        let before = before.remote.unwrap_or_default();
        let remote = now.remote.unwrap_or_else(|| before.clone());
        out.extend(remote.difference(&before).cloned().map(Edge::Remote));
        self.0 = Observation {
            vpn,
            remote: Some(remote),
            ..now
        };
        out
    }
}

#[cfg(target_os = "linux")]
pub use imp::{
    kernels_network, observe, programs, running_in_vm, vpn_active, vpn_by_network_manager,
    vpns_of_network_manager,
};

#[cfg(target_os = "linux")]
mod imp {
    use super::{
        is_a_person, listening, network, server, vpn_by_routes, By, Network, Observation, Remote,
    };
    use crate::logind::{graphical_sessions, LogindSession};
    use crate::{netlink, procfs};
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::time::Duration;

    /// Look at all of it. `sessions`: logind's, if it says. Run as root.
    pub async fn observe(sessions: Option<&[LogindSession]>) -> Observation {
        let mut remote: BTreeSet<Remote> = graphical_sessions(sessions.unwrap_or_default())
            .into_iter()
            .filter(|s| s.remote)
            .map(|s| Remote {
                uid: Some(s.uid),
                by: By::Session(s.id),
            })
            .collect();
        // Reads a few files for each process there is.
        let found = tokio::task::spawn_blocking(|| (programs(), running_in_vm())).await;
        let (programs, virtual_machine) = found.unwrap_or_default();
        remote.extend(programs);
        Observation {
            virtual_machine,
            vpn: vpn_active().await,
            remote: sessions.map(|_| remote),
        }
    }

    /// Whether this is a virtual machine (see module docs).
    pub fn running_in_vm() -> bool {
        let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
        // Xen's first system is the host, though it runs on the hypervisor.
        if read("/proc/xen/capabilities").contains("control_d") {
            return false;
        }
        let dmi = |f: &str| read(&format!("/sys/class/dmi/id/{f}"));
        faro_platform::vm::bios_looks_virtual(&dmi("sys_vendor"), &dmi("product_name"))
            || faro_platform::vm::cpuid_says_guest()
            // ARM has no CPUID.
            || Path::new("/proc/device-tree/hypervisor").exists()
    }

    /// The servers that run.
    pub fn programs() -> BTreeSet<Remote> {
        let mut out = BTreeSet::new();
        for pid in procfs::all_pids() {
            let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) else {
                continue;
            };
            let name = exe.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let name = procfs::without_deleted(name);
            let gnome = name == super::GNOME_SERVER;
            let Some(by) = server(name).or(gnome.then_some(super::GNOME_SERVER)) else {
                continue;
            };
            let Some(status) = procfs::status(pid) else {
                continue;
            };
            let uid = Some(status.uids[0]).filter(|u| is_a_person(*u));
            if gnome && (uid.is_none() || !listens(pid)) {
                continue;
            }
            out.insert(Remote {
                uid,
                by: By::Server(by),
            });
        }
        out
    }

    /// Whether process `pid` takes connections from the network.
    fn listens(pid: u32) -> bool {
        let mut sockets = BTreeSet::new();
        for table in ["tcp", "tcp6"] {
            // Of the process's own network, which it could have for itself.
            let table = std::fs::read_to_string(format!("/proc/{pid}/net/{table}"));
            sockets.extend(listening(&table.unwrap_or_default()));
        }
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            return false;
        };
        fds.flatten().any(|fd| {
            std::fs::read_link(fd.path()).is_ok_and(|l| {
                let number = l
                    .to_str()
                    .and_then(|l| l.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok());
                number.is_some_and(|n: u64| sockets.contains(&n))
            })
        })
    }

    /// Whether a VPN carries the traffic; `None` when the kernel doesn't
    /// say.
    pub async fn vpn_active() -> Option<bool> {
        let system = zbus::connection::Builder::system();
        let managed = match system {
            Ok(bus) => vpn_by_network_manager(bus).await,
            Err(e) => Err(e),
        };
        // Many computers have no NetworkManager.
        let managed = managed.unwrap_or_else(|e| {
            tracing::debug!(error = %e, "NetworkManager doesn't say whether there is a VPN");
            false
        });
        match kernels_network() {
            _ if managed => Some(true),
            Ok(n) => Some(vpn_by_routes(&n)),
            Err(e) => {
                tracing::debug!(error = %e, "can't read the network's routes");
                None
            }
        }
    }

    /// The interfaces that are up, and the routes.
    pub fn kernels_network() -> std::io::Result<Network> {
        // `ifinfomsg` is the longest of the three headers; a zeroed one asks
        // for every family.
        let ask = |kind, header| {
            let header = vec![0; header];
            netlink::ask(libc::NETLINK_ROUTE, kind, true, &header)
        };
        // A table header, two lines or more with a connection.
        let pppoe = std::fs::read_to_string("/proc/net/pppoe")
            .is_ok_and(|t| t.lines().filter(|l| !l.trim().is_empty()).count() > 1);
        Ok(network(
            &ask(libc::RTM_GETLINK, 16)?,
            &ask(libc::RTM_GETROUTE, 12)?,
            &ask(libc::RTM_GETRULE, 12)?,
            pppoe,
        ))
    }

    /// Whether NetworkManager has a VPN connected. It is asked for the kind
    /// and the state of each connection, not for its name.
    pub async fn vpn_by_network_manager(bus: zbus::connection::Builder<'_>) -> zbus::Result<bool> {
        let ask = async {
            Ok(!vpns_of_network_manager(&bus.build().await?)
                .await?
                .is_empty())
        };
        tokio::time::timeout(Duration::from_secs(5), ask)
            .await
            .unwrap_or_else(|_| Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into()))
    }

    /// The VPNs that NetworkManager has connected, each as the names of the
    /// interfaces it says they use. For one of its plugins (OpenVPN, IPsec)
    /// that is the interface the VPN goes *over*, not its tunnel.
    pub async fn vpns_of_network_manager(
        conn: &zbus::Connection,
    ) -> zbus::Result<Vec<Vec<String>>> {
        const NM: &str = "org.freedesktop.NetworkManager";
        const CONNECTION: &str = "org.freedesktop.NetworkManager.Connection.Active";
        const DEVICE: &str = "org.freedesktop.NetworkManager.Device";
        const ACTIVATED: u32 = 2;
        type Paths = Vec<zbus::zvariant::OwnedObjectPath>;
        let property = async |path: &str, interface: &str, name: &str| {
            let m = conn
                .call_method(
                    Some(NM),
                    path,
                    Some("org.freedesktop.DBus.Properties"),
                    "Get",
                    &(interface, name),
                )
                .await?;
            m.body().deserialize::<zbus::zvariant::OwnedValue>()
        };
        let active = property("/org/freedesktop/NetworkManager", NM, "ActiveConnections");
        let active: Paths = active.await?.try_into()?;
        let mut vpns = Vec::new();
        for path in active {
            // One that has just ended is an error.
            let Ok(kind) = property(&path, CONNECTION, "Type").await else {
                continue;
            };
            if !["vpn", "wireguard"].contains(&String::try_from(kind)?.as_str()) {
                continue;
            }
            let state = property(&path, CONNECTION, "State").await;
            if !state.is_ok_and(|s| u32::try_from(s).is_ok_and(|s| s == ACTIVATED)) {
                continue;
            }
            let mut names = Vec::new();
            let devices = property(&path, CONNECTION, "Devices").await;
            for device in devices
                .ok()
                .and_then(|d| Paths::try_from(d).ok())
                .unwrap_or_default()
            {
                let name = property(&device, DEVICE, "Interface").await;
                names.extend(name.ok().and_then(|n| String::try_from(n).ok()));
            }
            vpns.push(names);
        }
        Ok(vpns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(links: &[(u32, &str)], routes: &[(u32, u32, &str)], tables: &[u32]) -> Network {
        Network {
            links: links.iter().map(|(n, k)| (*n, (*k).to_owned())).collect(),
            routes: routes
                .iter()
                .map(|(link, table, to)| {
                    let (address, prefix) = to.split_once('/').unwrap();
                    Route {
                        link: *link,
                        table: *table,
                        v6: address.contains(':'),
                        prefix: prefix.parse().unwrap(),
                    }
                })
                .collect(),
            tables: tables.iter().copied().collect(),
            pppoe: false,
        }
    }

    #[test]
    fn a_tunnel_that_carries_the_traffic() {
        const LAN: (u32, u32, &str) = (2, 254, "0.0.0.0/0");
        let main = [255, 254, 253];
        let vpn = |kind, routes: &[_], tables: &[u32]| {
            let mut all = vec![LAN];
            all.extend(routes);
            vpn_by_routes(&net(&[(2, ""), (7, kind)], &all, tables))
        };
        assert!(!vpn("wireguard", &[], &main));
        assert!(vpn("wireguard", &[(7, 254, "0.0.0.0/0")], &main));
        // wg-quick and Tailscale: a table of their own.
        let own = [(7, 51820, "0.0.0.0/0")];
        assert!(vpn("wireguard", &own, &[255, 254, 253, 51820]));
        assert!(!vpn("wireguard", &own, &main), "no rule leads there");
        // OpenVPN's halves, and all but the local network.
        assert!(vpn(
            "tun",
            &[(7, 254, "0.0.0.0/1"), (7, 254, "128.0.0.0/1")],
            &main
        ));
        let rest = [
            (7, 254, "0.0.0.0/5"),
            (7, 254, "64.0.0.0/2"),
            (7, 254, "128.0.0.0/2"),
        ];
        assert!(vpn("tun", &rest, &main));
        assert!(vpn("tun", &[(7, 254, "2000::/3")], &main));
        // A company's network, a mesh, a virtual machine's or a container's.
        assert!(!vpn(
            "tun",
            &[(7, 254, "10.0.0.0/8"), (7, 254, "fd00::/8")],
            &main
        ));
        assert!(!vpn("bridge", &[(7, 254, "0.0.0.0/0")], &main));
        // Dialling in.
        let mut dsl = net(&[(7, "ppp")], &[(7, 254, "0.0.0.0/0")], &main);
        assert!(vpn_by_routes(&dsl));
        dsl.pppoe = true;
        assert!(!vpn_by_routes(&dsl));
    }

    #[test]
    fn people() {
        assert!([1000, 1001, 60001, 1_200_000_000]
            .into_iter()
            .all(is_a_person));
        assert!(![0, 116, 61184, 65534].into_iter().any(is_a_person));
    }

    #[test]
    fn listening_sockets() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0D3D 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 41234 1 0000 100 0 0 10 0\n   1: 0100007F:0D3D 0100007F:9999 01 00000000:00000000 00:00000000 00000000  1000        0 41235 1 0000 20 4 30 10 -1\n";
        assert_eq!(listening(table).collect::<Vec<_>>(), [41234]);
        assert_eq!(listening("").count(), 0);
    }

    #[test]
    fn reported_when_it_starts_and_again_after_it_ended() {
        let session = |uid: u32, id: &str| Remote {
            uid: Some(uid),
            by: By::Session(id.into()),
        };
        let mut seen = Seen::default();
        let mut now = Observation {
            virtual_machine: true,
            vpn: Some(true),
            remote: Some([session(1000, "3")].into()),
        };
        let first = [
            Edge::VirtualMachine,
            Edge::Vpn,
            Edge::Remote(session(1000, "3")),
        ];
        assert_eq!(seen.edges(now.clone()), first);
        assert_eq!(seen.edges(now.clone()), []);
        // Not known is no end.
        let remote = now.remote.take();
        now.vpn = None;
        assert_eq!(seen.edges(now.clone()), []);
        (now.vpn, now.remote) = (Some(true), remote);
        assert_eq!(seen.edges(now.clone()), []);
        now.vpn = Some(false);
        now.remote = Some([session(1000, "4")].into());
        assert_eq!(seen.edges(now.clone()), [Edge::Remote(session(1000, "4"))]);
        now.vpn = Some(true);
        assert_eq!(seen.edges(now), [Edge::Vpn]);
    }

    /// The kernel's real answers: this computer has an interface.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_kernel_answers() {
        assert!(vpn_active().await.is_some());
        running_in_vm();
        programs();
    }
}
