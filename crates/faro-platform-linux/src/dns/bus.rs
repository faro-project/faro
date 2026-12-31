//! Questions over D-Bus, each on a thread of its own with a limit: who calls
//! may be on a Tokio runtime's thread, which must not wait for another
//! runtime's work.

use super::plan::{NetworkManager, Services};
use std::future::Future;
use std::io;
use std::sync::mpsc;
use std::time::Duration;

/// How long all of one question may take.
pub const LIMIT: Duration = Duration::from_secs(5);

pub const RESOLVED: &str = "org.freedesktop.resolve1";
pub const NETWORK_MANAGER: &str = "org.freedesktop.NetworkManager";

/// Connect to the bus at `address` (`None`: the system's) and let `question`
/// ask on it, for [`LIMIT`]. `Ok(None)` if there is no bus.
pub fn ask<T, F, Fut>(address: Option<&str>, question: F) -> io::Result<Option<T>>
where
    T: Send + 'static,
    F: FnOnce(zbus::Connection) -> Fut + Send + 'static,
    Fut: Future<Output = zbus::Result<T>>,
{
    ask_for(LIMIT, address, question)
}

/// The same, for as long as `limit`.
pub fn ask_for<T, F, Fut>(
    limit: Duration,
    address: Option<&str>,
    question: F,
) -> io::Result<Option<T>>
where
    T: Send + 'static,
    F: FnOnce(zbus::Connection) -> Fut + Send + 'static,
    Fut: Future<Output = zbus::Result<T>>,
{
    let address = address.map(str::to_owned);
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("faro-dns-bus".into())
        .spawn(move || {
            let answer = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .and_then(|rt| {
                    rt.block_on(async {
                        let all = async {
                            match connect(address.as_deref()).await {
                                Ok(c) => question(c).await.map(Some),
                                Err(e) if no_bus(&e) => Ok(None),
                                Err(e) => Err(e),
                            }
                        };
                        match tokio::time::timeout(limit, all).await {
                            Ok(r) => r.map_err(io::Error::other),
                            Err(_) => Err(io::ErrorKind::TimedOut.into()),
                        }
                    })
                });
            let _ = tx.send(answer);
        })?;
    rx.recv_timeout(limit + Duration::from_secs(1))
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

pub(super) async fn connect(address: Option<&str>) -> zbus::Result<zbus::Connection> {
    match address {
        None => zbus::connection::Builder::system()?,
        Some(a) => zbus::connection::Builder::address(a)?,
    }
    .build()
    .await
}

pub(super) fn no_bus(e: &zbus::Error) -> bool {
    matches!(e, zbus::Error::InputOutput(e) | zbus::Error::Connection(e, _)
        if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused))
}

/// Which programs that do DNS are on the bus. None is started by asking.
pub fn services(address: Option<&str>) -> io::Result<Services> {
    let found = ask(address, |conn| async move {
        let dbus = zbus::fdo::DBusProxy::new(&conn).await?;
        let resolved = dbus.name_has_owner(RESOLVED.try_into()?).await?;
        let mut services = Services {
            resolved,
            network_manager: None,
        };
        if dbus.name_has_owner(NETWORK_MANAGER.try_into()?).await? {
            let manager = zbus::Proxy::new(
                &conn,
                NETWORK_MANAGER,
                "/org/freedesktop/NetworkManager/DnsManager",
                "org.freedesktop.NetworkManager.DnsManager",
            )
            .await?;
            services.network_manager = Some(NetworkManager {
                mode: manager.get_property("Mode").await?,
                rc_manager: manager.get_property("RcManager").await?,
            });
        }
        Ok(services)
    })?;
    Ok(found.unwrap_or_default())
}
