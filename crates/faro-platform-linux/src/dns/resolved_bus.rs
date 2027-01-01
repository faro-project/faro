//! systemd-resolved over D-Bus: what it asks, told to read its files again,
//! told to leave a link's `~.`, and its word when something changes.
//!
//! None of this starts resolved. It is on the bus by a name that systemd would
//! start it for, and a member who stopped it wants it stopped.
//!
//! Where systemd isn't on the bus, `systemctl` tells it ([`super::systemctl`]).

use super::bus::{ask, ask_for, connect, NETWORK_MANAGER, RESOLVED};
use super::nm_bus;
use super::resolved::{Domain, Link, OverTls, Server, State, Told};
use super::systemctl::{self, is_moving, START_LIMIT, UNIT};
use crate::tamper;
use faro_platform::dns::{DnsChanged, DnsWatch};
use futures_util::StreamExt as _;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::thread::JoinHandle;
use std::time::Duration;
use zbus::export::serde::Serialize;
use zbus::proxy::MethodFlags;
use zbus::zvariant::{DynamicDeserialize, DynamicType, OwnedObjectPath, OwnedValue};

const PATH: &str = "/org/freedesktop/resolve1";
const MANAGER: &str = "org.freedesktop.resolve1.Manager";
const LINK: &str = "org.freedesktop.resolve1.Link";
const NETWORKD: &str = "org.freedesktop.network1";
const SYSTEMD: &str = "org.freedesktop.systemd1";
const SYSTEMDS_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMDS_MANAGER: &str = "org.freedesktop.systemd1.Manager";

/// resolved's restart, a second try, and its return to the bus.
const RESTART_LIMIT: Duration = Duration::from_secs(25);
/// Its return to the bus after that.
const BUS_LIMIT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(30);

pub(super) type Dict = HashMap<String, OwnedValue>;
/// The interface, the kind of address, the address, the port, the name in its
/// certificate.
type ServerEx = (i32, i32, Vec<u8>, u16, String);
type LinksServerEx = (i32, Vec<u8>, u16, String);

/// A method called without starting whoever has the name.
pub(super) async fn call<B, R>(
    conn: &zbus::Connection,
    to: &str,
    path: &str,
    interface: &str,
    method: &str,
    body: &B,
) -> zbus::Result<R>
where
    B: Serialize + DynamicType,
    R: for<'d> DynamicDeserialize<'d>,
{
    let proxy: zbus::Proxy<'_> = zbus::proxy::Builder::new(conn)
        .destination(to)?
        .path(path)?
        .interface(interface)?
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await?;
    let answer = proxy
        .call_with_flags(method, MethodFlags::NoAutoStart.into(), body)
        .await?;
    answer.ok_or_else(|| zbus::Error::Failure("no answer".into()))
}

pub(super) async fn properties(
    conn: &zbus::Connection,
    to: &str,
    path: &str,
    interface: &str,
) -> zbus::Result<Dict> {
    const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
    call(conn, to, path, PROPERTIES, "GetAll", &(interface,)).await
}

async fn has_owner(conn: &zbus::Connection, name: &str) -> zbus::Result<bool> {
    let dbus = zbus::fdo::DBusProxy::new(conn).await?;
    Ok(dbus.name_has_owner(name.try_into()?).await?)
}

/// D-Bus' names for "it isn't there (any more)".
pub(super) fn is_gone(e: &zbus::Error) -> bool {
    let named = |name: &str| {
        [
            "org.freedesktop.DBus.Error.ServiceUnknown",
            "org.freedesktop.DBus.Error.NameHasNoOwner",
            "org.freedesktop.DBus.Error.NoReply",
            "org.freedesktop.DBus.Error.UnknownObject",
            "org.freedesktop.resolve1.NoSuchLink",
        ]
        .contains(&name)
    };
    match e {
        zbus::Error::MethodError(name, ..) => named(name.as_str()),
        zbus::Error::FDO(e) => matches!(
            **e,
            zbus::fdo::Error::ServiceUnknown(_)
                | zbus::fdo::Error::NameHasNoOwner(_)
                | zbus::fdo::Error::NoReply(_)
                | zbus::fdo::Error::UnknownObject(_)
        ),
        _ => false,
    }
}

pub(super) fn get<T: TryFrom<OwnedValue>>(from: &mut Dict, key: &str) -> Option<T> {
    from.remove(key).and_then(|v| T::try_from(v).ok())
}

fn address(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from),
        16 => <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from),
        _ => None,
    }
}

fn server(ip: &[u8], port: u16) -> Option<Server> {
    Some(Server {
        ip: address(ip)?,
        port: (!matches!(port, 0 | 53)).then_some(port),
    })
}

/// The manager's servers under `key`, each with the interface it is asked
/// through (0: any), in resolved's order. `…Ex` says the port as well; systemd
/// 245 and older don't have it.
fn servers(from: &mut Dict, key: &str) -> Vec<(u32, Server)> {
    let ex: Option<Vec<ServerEx>> = get(from, &format!("{key}Ex"));
    let all: Vec<_> = match ex {
        Some(all) => all
            .iter()
            .map(|(l, _, ip, p, _)| (*l, server(ip, *p)))
            .collect(),
        None => get::<Vec<(i32, i32, Vec<u8>)>>(from, key)
            .unwrap_or_default()
            .iter()
            .map(|(l, _, ip)| (*l, server(ip, 0)))
            .collect(),
    };
    let known = |(l, s): (i32, Option<Server>)| Some((u32::try_from(l).ok()?, s?));
    all.into_iter().filter_map(known).collect()
}

/// A link's own servers.
fn servers_of_link(from: &mut Dict) -> Vec<Server> {
    let ex: Option<Vec<LinksServerEx>> = get(from, "DNSEx");
    let all: Vec<_> = match ex {
        Some(all) => all.iter().map(|(_, ip, p, _)| server(ip, *p)).collect(),
        None => get::<Vec<(i32, Vec<u8>)>>(from, "DNS")
            .unwrap_or_default()
            .iter()
            .map(|(_, ip)| server(ip, 0))
            .collect(),
    };
    all.into_iter().flatten().collect()
}

/// What resolved asks now; `None` if it doesn't run. `bus`: the bus' address,
/// if it isn't the system's.
pub fn state(bus: Option<&str>) -> io::Result<Option<State>> {
    let found = ask(bus, |conn| async move {
        match read_state(&conn).await {
            Err(e) if is_gone(&e) => Ok(None),
            r => r.map(Some),
        }
    })?;
    Ok(found.flatten())
}

async fn read_state(conn: &zbus::Connection) -> zbus::Result<State> {
    let mut manager = properties(conn, RESOLVED, PATH, MANAGER).await?;
    let user = zbus::fdo::DBusProxy::new(conn)
        .await?
        .get_connection_unix_user(RESOLVED.try_into()?)
        .await?;
    let mut state = State {
        user: Some(user),
        fallback: servers(&mut manager, "FallbackDNS")
            .into_iter()
            .map(|(_, s)| s)
            .collect(),
        ..State::default()
    };
    let word = |d: &mut Dict| OverTls::of(&get::<String>(d, "DNSOverTLS").unwrap_or_default());
    state.over_tls = word(&mut manager);
    let mut links: BTreeMap<u32, Link> = BTreeMap::new();
    // With the interface they are asked through, which isn't always 0 for a
    // global one: Faro's has the loopback's number, `fe80::1%eth0` that of
    // `eth0`. Only the link itself says which are its own.
    let mut global = servers(&mut manager, "DNS");
    for (index, _) in global.iter().filter(|(index, _)| *index != 0) {
        links.entry(*index).or_default();
    }
    let domains: Vec<(i32, String, bool)> = get(&mut manager, "Domains")
        .ok_or_else(|| zbus::Error::Failure("it doesn't say its domains".into()))?;
    for (index, name, route_only) in domains {
        let domain = Domain { name, route_only };
        match u32::try_from(index) {
            Ok(0) => state.domains.push(domain),
            Ok(n) => links.entry(n).or_default().domains.push(domain),
            Err(_) => {}
        }
    }
    for (index, link) in links {
        let its = async {
            let path: OwnedObjectPath =
                call(conn, RESOLVED, PATH, MANAGER, "GetLink", &(index as i32,)).await?;
            properties(conn, RESOLVED, &path, LINK).await
        };
        let mut its = match its.await {
            Ok(its) => its,
            Err(e) if is_gone(&e) => {
                // The link went meanwhile, or resolved itself did.
                if has_owner(conn, RESOLVED).await? {
                    continue;
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        let own = servers_of_link(&mut its);
        global.retain(|(i, s)| *i != index || !own.contains(s));
        if own.is_empty() && link.domains.is_empty() {
            continue;
        }
        state.links.push(Link {
            index,
            servers: own,
            // (It may have gone meanwhile.)
            name: name_of(index).unwrap_or_else(|| "?".into()),
            default_route: get(&mut its, "DefaultRoute").unwrap_or(true),
            over_tls: word(&mut its),
            ..link
        });
    }
    state.servers = global.into_iter().map(|(_, s)| s).collect();
    match delegates(conn, state.over_tls).await? {
        Some(all) => state.links.extend(all),
        None => state.no_delegates = true,
    }
    if !state.links.is_empty() {
        let vpns = vpns(conn, &state.links).await;
        for l in &mut state.links {
            l.vpn = vpns.contains(&l.index);
        }
    }
    Ok(state)
}

/// The delegates, which systemd 258 and later have; `None` from one before.
async fn delegates(conn: &zbus::Connection, over_tls: OverTls) -> zbus::Result<Option<Vec<Link>>> {
    const DELEGATE: &str = "org.freedesktop.resolve1.DnsDelegate";
    let listed = call(conn, RESOLVED, PATH, MANAGER, "ListDelegates", &()).await;
    let listed: Vec<(String, OwnedObjectPath)> = match listed {
        Ok(all) => all,
        Err(zbus::Error::MethodError(name, ..))
            if name.as_str() == "org.freedesktop.DBus.Error.UnknownMethod" =>
        {
            return Ok(None)
        }
        Err(e) => return Err(e),
    };
    let mut all = Vec::new();
    for (name, path) in listed {
        let mut its = match properties(conn, RESOLVED, &path, DELEGATE).await {
            Ok(its) => its,
            // Its file went, and resolved read them again.
            Err(e) if is_gone(&e) && has_owner(conn, RESOLVED).await? => continue,
            Err(e) => return Err(e),
        };
        let servers: Vec<ServerEx> = get(&mut its, "DNS").unwrap_or_default();
        let domains: Vec<(String, bool)> = get(&mut its, "Domains").unwrap_or_default();
        all.push(Link {
            name,
            servers: servers
                .iter()
                .filter_map(|(_, _, ip, port, _)| server(ip, *port))
                .collect(),
            domains: domains
                .into_iter()
                .map(|(name, route_only)| Domain { name, route_only })
                .collect(),
            default_route: get(&mut its, "DefaultRoute").unwrap_or_default(),
            over_tls,
            delegate: true,
            ..Link::default()
        });
    }
    Ok(Some(all))
}

/// Wait until resolved is on the bus, no longer than [`BUS_LIMIT`]; `false` if
/// it doesn't come or there is no bus.
pub fn comes(bus: Option<&str>) -> io::Result<bool> {
    let come = ask_for(2 * BUS_LIMIT, bus, |conn| async move {
        match tokio::time::timeout(BUS_LIMIT, on_the_bus(&conn)).await {
            Ok(r) => r.map(|()| true),
            Err(_) => Ok(false),
        }
    })?;
    Ok(come.unwrap_or(false))
}

async fn on_the_bus(conn: &zbus::Connection) -> zbus::Result<()> {
    while !has_owner(conn, RESOLVED).await? {
        tokio::time::sleep(POLL).await;
    }
    Ok(())
}

/// Since when systemd has resolved as it is now, see
/// [`systemctl::state_since`], which is asked where systemd isn't on the bus.
pub fn state_since(bus: Option<Option<&str>>, root: &Path) -> io::Result<Option<u64>> {
    if let Some(bus) = bus {
        let since = ask_for(2 * START_LIMIT, bus, |conn| async move {
            if !has_owner(&conn, SYSTEMD).await? {
                return Ok(None);
            }
            match systemd::<_, OwnedObjectPath>(&conn, "GetUnit", &(UNIT,)).await {
                Ok(unit) => Ok(Some(settled(&conn, &unit).await?.since)),
                Err(e) if is_no_unit(&e) => Ok(Some(None)),
                Err(e) => Err(e),
            }
        })?;
        if let Some(since) = since.flatten() {
            return Ok(since);
        }
    }
    systemctl::state_since(root)
}

fn is_no_unit(e: &zbus::Error) -> bool {
    matches!(e, zbus::Error::MethodError(name, ..)
        if name.as_str() == "org.freedesktop.systemd1.NoSuchUnit")
}

/// The link's name; `None` if there is no such link.
pub fn name_of(index: u32) -> Option<String> {
    let mut name = [0u8; libc::IF_NAMESIZE];
    // SAFETY: a buffer of the length that the call wants.
    let found = unsafe { libc::if_indextoname(index, name.as_mut_ptr().cast()) };
    (!found.is_null()).then(|| {
        let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
        String::from_utf8_lossy(&name[..end]).into_owned()
    })
}

/// The same for links that resolved didn't name itself. `bus`: `None` if none
/// is to be asked.
pub fn vpns_among(bus: Option<Option<&str>>, links: &[Link]) -> BTreeSet<u32> {
    if let Some(bus) = bus {
        let theirs = links.to_vec();
        let all = ask(bus, |conn| async move { Ok(vpns(&conn, &theirs).await) });
        if let Ok(Some(all)) = all {
            return all;
        }
    }
    tunnels()
}

fn tunnels() -> BTreeSet<u32> {
    match tamper::kernels_network() {
        Ok(n) => tamper::tunnels(&n).collect(),
        Err(e) => {
            tracing::warn!(error = %e, "dns: can't tell which links are a VPN's");
            BTreeSet::new()
        }
    }
}

/// The links that are a VPN's. One that NetworkManager has without a tunnel
/// (IPsec) puts its servers on the link that it goes over.
async fn vpns(conn: &zbus::Connection, links: &[Link]) -> BTreeSet<u32> {
    let mut all = tunnels();
    // Asked only where it makes a difference: for a link that is no tunnel.
    let unknown = |l: &Link| l.takes_all() && !all.contains(&l.index);
    if links.iter().any(unknown) {
        if let Ok(true) = has_owner(conn, NETWORK_MANAGER).await {
            let theirs = tamper::vpns_of_network_manager(conn).await;
            let theirs: Vec<String> = theirs.unwrap_or_default().concat();
            let links = links.iter().filter(|l| theirs.contains(&l.name));
            all.extend(links.map(|l| l.index));
        }
    }
    all
}

/// Have resolved read its files again, and wait until it answers again.
///
/// One that can't be told to (before systemd 257) is restarted, and so is
/// every one if `anew`: told to read again, systemd 259 keeps the domains it
/// had if no file has any now. A lookup made
/// at that moment may take five seconds. systemd counts such restarts, and
/// refuses the next one after too many in a short time, which leaves resolved
/// dead: then the count is forgotten and it is started once more.
///
/// `bus`: `None` if none is to be asked. Without one, or if systemd isn't on
/// it, `systemctl` restarts it. `root`: `/`, or a test's folder.
pub fn read_again(bus: Option<Option<&str>>, root: &Path, anew: bool) -> io::Result<Told> {
    if let Some(bus) = bus {
        let told = ask_for(RESTART_LIMIT, bus, move |conn| async move {
            if !has_owner(&conn, SYSTEMD).await? {
                return Ok(None);
            }
            let told = tell(&conn, anew).await?;
            if told == Told::Yes {
                // Its own word is better than its files. But if it doesn't come
                // to the bus, it has read them all the same.
                if let Ok(r) = tokio::time::timeout(BUS_LIMIT, on_the_bus(&conn)).await {
                    r?;
                }
            }
            Ok(Some(told))
        })?;
        if let Some(told) = told.flatten() {
            return Ok(told);
        }
    }
    systemctl::restart(root)
}

async fn tell(conn: &zbus::Connection, anew: bool) -> zbus::Result<Told> {
    let manager = properties(conn, SYSTEMD, SYSTEMDS_PATH, SYSTEMDS_MANAGER);
    if get::<String>(&mut manager.await?, "SystemState").as_deref() == Some("stopping") {
        return Ok(Told::ShuttingDown);
    }
    let unit: OwnedObjectPath = match systemd(conn, "GetUnit", &(UNIT,)).await {
        Ok(path) => path,
        Err(e) if is_no_unit(&e) => return Ok(Told::NotRunning),
        Err(e) => return Err(e),
    };
    // Somebody else may be starting or stopping it just now.
    let before = settled(conn, &unit).await?;
    let reload = before.can_reload && !anew;
    match before.state.as_str() {
        "active" => {
            let how = if reload { "ReloadUnit" } else { "RestartUnit" };
            let _job: OwnedObjectPath = systemd(conn, how, &(UNIT, "replace")).await?;
        }
        "failed" => start_again(conn).await?,
        _ => return Ok(Told::NotRunning),
    }
    // (It is active only once it has read its files.)
    let mut now = settled(conn, &unit).await?;
    if now.state != "active" {
        tracing::warn!("dns: systemd-resolved didn't come back; starting it once more");
        start_again(conn).await?;
        now = settled(conn, &unit).await?;
        if now.state != "active" {
            return Err(zbus::Error::Failure(format!(
                "systemd-resolved doesn't start (it is {})",
                now.state
            )));
        }
    }
    // (Its job may have been taken back.)
    if !reload && now.run == before.run {
        return Err(zbus::Error::Failure(
            "systemd-resolved wasn't restarted".into(),
        ));
    }
    Ok(Told::Yes)
}

async fn systemd<B, R>(conn: &zbus::Connection, method: &str, body: &B) -> zbus::Result<R>
where
    B: Serialize + DynamicType,
    R: for<'d> DynamicDeserialize<'d>,
{
    call(conn, SYSTEMD, SYSTEMDS_PATH, SYSTEMDS_MANAGER, method, body).await
}

async fn start_again(conn: &zbus::Connection) -> zbus::Result<()> {
    let () = systemd(conn, "ResetFailedUnit", &(UNIT,)).await?;
    let _job: OwnedObjectPath = systemd(conn, "StartUnit", &(UNIT, "replace")).await?;
    Ok(())
}

/// What systemd says of the unit.
struct Unit {
    state: String,
    can_reload: bool,
    /// The number of its run, another one at each start.
    run: Vec<u8>,
    since: Option<u64>,
}

/// The unit once nothing is being done to it, or as it is after
/// [`START_LIMIT`].
async fn settled(conn: &zbus::Connection, unit: &str) -> zbus::Result<Unit> {
    let end = tokio::time::Instant::now() + START_LIMIT;
    loop {
        let mut its = properties(conn, SYSTEMD, unit, "org.freedesktop.systemd1.Unit").await?;
        let job = get::<(u32, OwnedObjectPath)>(&mut its, "Job").is_some_and(|(id, _)| id != 0);
        let state: String = get(&mut its, "ActiveState").unwrap_or_default();
        if !(job || is_moving(&state)) || tokio::time::Instant::now() >= end {
            return Ok(Unit {
                state,
                can_reload: get(&mut its, "CanReload").unwrap_or_default(),
                run: get(&mut its, "InvocationID").unwrap_or_default(),
                since: get(&mut its, "StateChangeTimestampMonotonic"),
            });
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Give the link `index` these domains and no others. resolved refuses for a
/// link that systemd-networkd manages; networkd takes it then.
pub fn set_link_domains(bus: Option<&str>, index: u32, domains: &[Domain]) -> io::Result<()> {
    let domains: Vec<(String, bool)> = domains
        .iter()
        .map(|d| (d.name.clone(), d.route_only))
        .collect();
    ask(bus, move |conn| async move {
        let body = (index as i32, domains);
        const SET: &str = "SetLinkDomains";
        match call(&conn, RESOLVED, PATH, MANAGER, SET, &body).await {
            Err(zbus::Error::MethodError(name, ..))
                if name.as_str() == "org.freedesktop.resolve1.LinkBusy" => {}
            r => return r,
        }
        const NETWORKDS_PATH: &str = "/org/freedesktop/network1";
        const NETWORKDS_MANAGER: &str = "org.freedesktop.network1.Manager";
        let () = call(
            &conn,
            NETWORKD,
            NETWORKDS_PATH,
            NETWORKDS_MANAGER,
            SET,
            &body,
        )
        .await?;
        // It tells resolved by a file, a moment later.
        for _ in 0..50 {
            let mut manager = properties(&conn, RESOLVED, PATH, MANAGER).await?;
            let now: Vec<(i32, String, bool)> = get(&mut manager, "Domains").unwrap_or_default();
            let its = now.into_iter().filter(|d| d.0 == body.0);
            if its.map(|(_, n, r)| (n, r)).eq(body.1.iter().cloned()) {
                break;
            }
            tokio::time::sleep(POLL).await;
        }
        Ok(())
    })
    .map(|_| ())
}

/// Empty its cache. Ok if it doesn't run.
pub fn flush(bus: Option<&str>) -> io::Result<()> {
    ask(bus, |conn| async move {
        match call(&conn, RESOLVED, PATH, MANAGER, "FlushCaches", &()).await {
            Err(e) if is_gone(&e) => Ok(()),
            r => r,
        }
    })
    .map(|_| ())
}

/// Tells when resolved says that its servers changed, when it comes or goes,
/// and when NetworkManager does. (What it doesn't say, a link's domains, is
/// seen by the files it writes then: [`crate::layout::RESOLVEDS_FILES`].)
pub struct BusWatch {
    stop: tokio::sync::watch::Sender<bool>,
    thread: Option<JoinHandle<()>>,
}

impl DnsWatch for BusWatch {}

impl BusWatch {
    /// Listens on the bus at `address`, or the system's. If it can't, or no
    /// longer can, it tries again until it is dropped, and calls when it is
    /// back.
    pub fn start(address: Option<String>, changed: DnsChanged) -> io::Result<BusWatch> {
        let (stop, mut stopped) = tokio::sync::watch::channel(false);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (ready, is_ready) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("faro-dns-signals".into())
            .spawn(move || {
                runtime.block_on(async {
                    tokio::select! {
                        _ = stopped.wait_for(|s| *s) => {}
                        () = listen(address.as_deref(), &ready, &changed) => {}
                    }
                });
            })?;
        // Nothing after this returns is missed, unless the bus is slow.
        let _ = is_ready.recv_timeout(Duration::from_secs(2));
        Ok(BusWatch {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for BusWatch {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(t) = self.thread.take() {
            // Not from within its own call.
            if t.thread().id() != std::thread::current().id() {
                let _ = t.join();
            }
        }
    }
}

async fn listen(
    address: Option<&str>,
    ready: &std::sync::mpsc::SyncSender<()>,
    changed: &DnsChanged,
) {
    const FIRST_WAIT: Duration = Duration::from_millis(500);
    const LONGEST_WAIT: Duration = Duration::from_secs(30);
    let mut wait = FIRST_WAIT;
    let mut again = false;
    loop {
        match signals(address).await {
            Ok((_conn, mut signals)) => {
                let _ = ready.try_send(());
                wait = FIRST_WAIT;
                if again {
                    changed();
                }
                while let Some(m) = signals.next().await {
                    if m.is_ok_and(|m| matters(&m)) {
                        changed();
                    }
                }
                tracing::debug!("dns: the bus is gone; listening again when it is back");
            }
            Err(e) => {
                tracing::debug!(error = %e, "dns: can't listen for changes on the bus");
                let _ = ready.try_send(());
            }
        }
        again = true;
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(LONGEST_WAIT);
    }
}

async fn signals(address: Option<&str>) -> zbus::Result<(zbus::Connection, zbus::MessageStream)> {
    let conn = connect(address).await?;
    let stream = zbus::MessageStream::from(&conn);
    let dbus = zbus::fdo::DBusProxy::new(&conn).await?;
    let properties = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(RESOLVED)?
        .interface("org.freedesktop.DBus.Properties")?
        .member("PropertiesChanged")?
        .build();
    dbus.add_match_rule(properties).await?;
    for (interface, _) in nm_bus::MATTER {
        let properties = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(NETWORK_MANAGER)?
            .interface("org.freedesktop.DBus.Properties")?
            .member("PropertiesChanged")?
            .arg(0, interface)?
            .build();
        dbus.add_match_rule(properties).await?;
    }
    for name in [RESOLVED, NETWORK_MANAGER] {
        let owner = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender("org.freedesktop.DBus")?
            .member("NameOwnerChanged")?
            .arg(0, name)?
            .build();
        dbus.add_match_rule(owner).await?;
    }
    Ok((conn, stream))
}

/// A signal about what lookups depend on. resolved also says which of its
/// servers it asks just now, at every change of its mind.
fn matters(m: &zbus::Message) -> bool {
    let header = m.header();
    match header.member().map(|m| m.as_str()) {
        Some("NameOwnerChanged") => {
            let names = m.body().deserialize::<(String, String, String)>();
            names.is_ok_and(|(name, ..)| name == RESOLVED || name == NETWORK_MANAGER)
        }
        Some("PropertiesChanged") => {
            let body = m.body();
            let Ok((whose, now, others)) =
                body.deserialize::<(&str, HashMap<&str, zbus::zvariant::Value<'_>>, Vec<&str>)>()
            else {
                return true;
            };
            let mut keys = now.keys().chain(&others);
            if let Some((_, matter)) = nm_bus::MATTER.iter().find(|(i, _)| *i == whose) {
                return keys.any(|k| matter.contains(k));
            }
            keys.any(|k| !k.starts_with("CurrentDNSServer") && *k != "LLMNRHostname")
        }
        _ => false,
    }
}
