//! What the service asks NetworkManager and systemd, answered by stand-ins
//! on a bus of the test's own (LINUX.md §8.1).

#![cfg(target_os = "linux")]

mod common;

use common::dbus::Bus;
use faro_platform_linux::integrity::{loaded_unit_on, LoadedUnit};
use faro_platform_linux::layout;
use faro_platform_linux::tamper::vpn_by_network_manager;
use zbus::connection::Builder;
use zbus::zvariant::{ObjectPath, OwnedObjectPath};

fn on(bus: &Bus) -> Builder<'_> {
    Builder::address(bus.address.as_str()).unwrap()
}

struct Manager(Vec<OwnedObjectPath>);

#[zbus::interface(name = "org.freedesktop.NetworkManager")]
impl Manager {
    #[zbus(property)]
    fn active_connections(&self) -> Vec<OwnedObjectPath> {
        self.0.clone()
    }
}

struct Active(&'static str, u32);

#[zbus::interface(name = "org.freedesktop.NetworkManager.Connection.Active")]
impl Active {
    #[zbus(property, name = "Type")]
    fn kind(&self) -> String {
        self.0.into()
    }
    #[zbus(property)]
    fn state(&self) -> u32 {
        self.1
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vpn_that_network_manager_has_connected() {
    let Some(bus) = Bus::start() else { return };
    assert!(vpn_by_network_manager(on(&bus)).await.is_err(), "nobody");
    for (connections, vpn) in [
        (&[][..], false),
        (&[("802-11-wireless", 2)][..], false),
        // Connecting.
        (&[("802-11-wireless", 2), ("vpn", 1)][..], false),
        (&[("802-11-wireless", 2), ("vpn", 2)][..], true),
        (&[("wireguard", 2)][..], true),
    ] {
        let path = |i: usize| format!("/org/freedesktop/NetworkManager/ActiveConnection/{i}");
        // The last has just ended.
        let paths = (0..=connections.len())
            .map(|i| ObjectPath::try_from(path(i)).unwrap().into())
            .collect();
        let mut manager = on(&bus)
            .name("org.freedesktop.NetworkManager")
            .unwrap()
            .serve_at("/org/freedesktop/NetworkManager", Manager(paths))
            .unwrap();
        for (i, (kind, state)) in connections.iter().enumerate() {
            manager = manager.serve_at(path(i), Active(kind, *state)).unwrap();
        }
        let manager = manager.build().await.unwrap();
        let said = vpn_by_network_manager(on(&bus)).await.unwrap();
        assert_eq!(said, vpn, "{connections:?}");
        manager.close().await.unwrap();
    }
}

const UNIT: &str = "/org/freedesktop/systemd1/unit/faro_2dservice_2eservice";
const DROP_IN: &str = "/run/systemd/system/faro-service.service.d/x.conf";

struct Systemd;

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl Systemd {
    fn get_unit(&self, name: &str) -> zbus::fdo::Result<OwnedObjectPath> {
        if name != layout::UNIT_NAME {
            return Err(zbus::fdo::Error::Failed("no such unit".into()));
        }
        Ok(ObjectPath::try_from(UNIT).unwrap().into())
    }
}

struct Unit;

#[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
impl Unit {
    #[zbus(property)]
    fn fragment_path(&self) -> String {
        layout::UNIT_FILE.into()
    }
    #[zbus(property)]
    fn drop_in_paths(&self) -> Vec<String> {
        vec![DROP_IN.into()]
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_files_systemd_has_for_the_unit() {
    let Some(bus) = Bus::start() else { return };
    assert!(loaded_unit_on(on(&bus)).await.is_err(), "nobody");
    let _systemd = on(&bus)
        .name("org.freedesktop.systemd1")
        .unwrap()
        .serve_at("/org/freedesktop/systemd1", Systemd)
        .unwrap()
        .serve_at(UNIT, Unit)
        .unwrap()
        .build()
        .await
        .unwrap();
    assert_eq!(
        loaded_unit_on(on(&bus)).await.unwrap(),
        LoadedUnit {
            fragment: layout::UNIT_FILE.into(),
            drop_ins: vec![DROP_IN.into()],
        }
    );
}
