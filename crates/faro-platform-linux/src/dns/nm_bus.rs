//! NetworkManager over D-Bus: what its networks want, and having it read its
//! settings again ([`super::nm`] says what for).

use super::bus::{ask, NETWORK_MANAGER};
use super::nm::{server, Network, State, Wish};
use super::resolved_bus::{call, get, is_gone, properties, Dict};
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

const PATH: &str = "/org/freedesktop/NetworkManager";
const ACTIVE: &str = "org.freedesktop.NetworkManager.Connection.Active";
/// Interfaces whose properties matter, and which of them do. (Others change
/// all the time, as the strength of a radio signal.)
pub(super) const MATTER: [(&str, &[&str]); 5] = [
    (
        NETWORK_MANAGER,
        &[
            "ActiveConnections",
            "PrimaryConnection",
            "GlobalDnsConfiguration",
        ],
    ),
    (
        "org.freedesktop.NetworkManager.DnsManager",
        &["Mode", "RcManager", "Configuration"],
    ),
    (ACTIVE, &["Ip4Config", "Ip6Config", "Vpn", "Type"]),
    ("org.freedesktop.NetworkManager.IP4Config", DNS),
    ("org.freedesktop.NetworkManager.IP6Config", DNS),
];
const DNS: &[&str] = &[
    "NameserverData",
    "Nameservers",
    "Domains",
    "Searches",
    "DnsOptions",
    "DnsPriority",
];

/// What it says of itself; `None` if it isn't on the bus.
pub fn state(bus: Option<&str>) -> io::Result<Option<State>> {
    let found = ask(bus, |conn| async move {
        match read_state(&conn).await {
            Ok(s) => Ok(Some(s)),
            Err(e) if is_gone(&e) => Ok(None),
            Err(e) => Err(e),
        }
    })?;
    Ok(found.flatten())
}

async fn read_state(conn: &zbus::Connection) -> zbus::Result<State> {
    let dbus = zbus::fdo::DBusProxy::new(conn).await?;
    // All of it from one run.
    let run = dbus.get_name_owner(NETWORK_MANAGER.try_into()?).await?;
    let run = run.as_str();
    let mut its = properties(conn, run, PATH, NETWORK_MANAGER).await?;
    let mut networks = Vec::new();
    let primary: Option<OwnedObjectPath> = get(&mut its, "PrimaryConnection");
    let active: Vec<OwnedObjectPath> = get(&mut its, "ActiveConnections").unwrap_or_default();
    for path in active {
        let of_connection = match properties(conn, run, path.as_str(), ACTIVE).await {
            Ok(p) => p,
            // It ended just now.
            Err(e) if is_gone(&e) => continue,
            Err(e) => return Err(e),
        };
        let mut connection = of_connection;
        let kind: String = get(&mut connection, "Type").unwrap_or_default();
        let vpn = get(&mut connection, "Vpn").unwrap_or(false) || kind == "wireguard";
        for v6 in [false, true] {
            let n = if v6 { 6 } else { 4 };
            let Some(config) = get::<OwnedObjectPath>(&mut connection, &format!("Ip{n}Config"))
            else {
                continue;
            };
            if config.as_str() == "/" {
                continue;
            }
            let interface = format!("{NETWORK_MANAGER}.IP{n}Config");
            match properties(conn, run, config.as_str(), &interface).await {
                Ok(p) => networks.push(Network {
                    vpn,
                    v6,
                    primary: primary.as_ref() == Some(&path),
                    ..network(p)
                }),
                Err(e) if is_gone(&e) => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(State {
        run: run.to_owned(),
        global: global(&mut its),
        networks,
    })
}

fn network(mut of: Dict) -> Network {
    let named: Vec<HashMap<String, OwnedValue>> =
        get(&mut of, "NameserverData").unwrap_or_default();
    let mut servers: Vec<IpAddr> = named
        .into_iter()
        .filter_map(|mut s| server(&get::<String>(&mut s, "address")?))
        .collect();
    if servers.is_empty() {
        // IPv6 has only this; the same name is for numbers with IPv4, where
        // NetworkManager before 1.14 has nothing else.
        if let Some(value) = of.remove("Nameservers") {
            if let Ok(six) = value
                .try_clone()
                .map_err(drop)
                .and_then(|v| Vec::<Vec<u8>>::try_from(v).map_err(drop))
            {
                let six = six.into_iter().filter_map(|b| <[u8; 16]>::try_from(b).ok());
                servers.extend(six.map(IpAddr::from));
            } else if let Ok(four) = Vec::<u32>::try_from(value) {
                servers.extend(four.into_iter().map(|n| IpAddr::from(n.to_ne_bytes())));
            }
        }
    }
    let mut words = |key| get::<Vec<String>>(&mut of, key).unwrap_or_default();
    let (searches, domains, options) = (words("Searches"), words("Domains"), words("DnsOptions"));
    Network {
        servers,
        search: if searches.is_empty() {
            domains
        } else {
            searches
        },
        options,
        priority: get(&mut of, "DnsPriority").unwrap_or_default(),
        ..Network::default()
    }
}

/// `GlobalDnsConfiguration`, without what it says of single domains.
fn global(its: &mut Dict) -> Wish {
    let mut all: Dict = get(its, "GlobalDnsConfiguration").unwrap_or_default();
    let mut domains: Dict = get(&mut all, "domains").unwrap_or_default();
    let mut every: Dict = get(&mut domains, "*").unwrap_or_default();
    let servers: Vec<String> = get(&mut every, "servers").unwrap_or_default();
    Wish {
        servers: servers.iter().filter_map(|s| server(s)).collect(),
        search: get(&mut all, "searches").unwrap_or_default(),
        options: get(&mut all, "options").unwrap_or_default(),
    }
}

/// Have it read its settings and write `resolv.conf` again; that is done when
/// it answers. `false` if it isn't on the bus.
pub fn read_again(bus: Option<&str>) -> io::Result<bool> {
    /// Its settings, and then the file even if it would be the same.
    const CONF_AND_RESOLV_CONF: u32 = 1 | 2;
    let told = ask(bus, |conn| async move {
        let flags = &(CONF_AND_RESOLV_CONF,);
        match call(
            &conn,
            NETWORK_MANAGER,
            PATH,
            NETWORK_MANAGER,
            "Reload",
            flags,
        )
        .await
        {
            Ok(()) => Ok(true),
            Err(e) if is_gone(&e) => Ok(false),
            Err(e) => Err(e),
        }
    })?;
    Ok(told.unwrap_or(false))
}
