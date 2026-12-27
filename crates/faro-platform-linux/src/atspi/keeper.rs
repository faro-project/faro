//! Finds the accessibility bus and keeps its switch: see the module docs of
//! `atspi`, "Switching it on".

use std::time::Duration;

use tokio::sync::watch;
use tokio::time::timeout;
use zbus::zvariant::{OwnedValue, Value};

use super::switch::Switch;
use super::{Launcher, Options};
use crate::front::{owner_of, pause};

const NAME: &str = "org.a11y.Bus";
const PATH: &str = "/org/a11y/bus";
const STATUS: &str = "org.a11y.Status";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// The longest one question to the launcher may take. The first one starts
/// it, and it starts a D-Bus daemon.
const LIMIT: Duration = Duration::from_secs(5);
/// The pause before the session bus is tried again.
const AGAIN: Duration = Duration::from_secs(5);

/// Until told to stop: the accessibility bus's address into `address`, and
/// whether accessibility is on into `is_on`.
pub(super) async fn keep(
    options: &Options,
    address: &watch::Sender<Option<String>>,
    is_on: &watch::Sender<Option<bool>>,
    mut stopped: watch::Receiver<bool>,
) {
    let mut keeper = Keeper {
        options,
        address,
        is_on,
        switch: Switch::default(),
        believed: None,
        said: None,
    };
    loop {
        let why = tokio::select! {
            why = keeper.follow() => why,
            _ = stopped.wait_for(|s| *s) => return,
        };
        tracing::debug!(why, "the session bus, for accessibility");
        keeper.nothing();
        if pause(&mut stopped, AGAIN).await {
            return;
        }
    }
}

struct Keeper<'a> {
    options: &'a Options,
    address: &'a watch::Sender<Option<String>>,
    is_on: &'a watch::Sender<Option<bool>>,
    switch: Switch,
    /// The connection of the launcher that is believed.
    believed: Option<String>,
    /// The last line in the log, so that it is written once.
    said: Option<&'static str>,
}

impl Keeper<'_> {
    /// Nothing is known.
    fn nothing(&mut self) {
        self.believed = None;
        self.address.send_replace(None);
        self.is_on.send_replace(None);
    }

    fn say(&mut self, line: &'static str) {
        if self.said.replace(line) != Some(line) {
            tracing::warn!("{line}");
        }
    }

    /// One connection to the session bus, for as long as it lasts: why it
    /// ended.
    async fn follow(&mut self) -> String {
        let connected = async {
            let conn = match self.options.bus_address.as_deref() {
                None => zbus::connection::Builder::session(),
                Some(a) => zbus::connection::Builder::address(a),
            }?
            .method_timeout(LIMIT)
            .build()
            .await?;
            let bus = zbus::fdo::DBusProxy::new(&conn).await?;
            Ok::<_, zbus::Error>((conn, bus))
        };
        let (conn, bus) = match timeout(LIMIT, connected).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return e.to_string(),
            Err(_) => return "no answer".to_owned(),
        };
        loop {
            if let Err(why) = self.look(&conn, &bus).await {
                return why;
            }
            tokio::time::sleep(self.options.check_every).await;
        }
    }

    /// An error means that the session bus is gone.
    async fn look(
        &mut self,
        conn: &zbus::Connection,
        bus: &zbus::fdo::DBusProxy<'_>,
    ) -> Result<(), String> {
        let mut owner = owner_of(bus, NAME).await?;
        if owner.is_none() {
            // Asking by name has the session bus start it, if it is
            // installed.
            let _ = ask_address(conn, NAME).await;
            owner = owner_of(bus, NAME).await?;
        }
        let Some(owner) = owner.map(|o| o.to_string()) else {
            self.nothing();
            self.say(
                "there is no accessibility bus in this session, so the websites in browsers \
                 aren't known: is at-spi2-core installed?",
            );
            return Ok(());
        };
        if self.believed.as_ref() != Some(&owner) {
            // Another launcher, or one that isn't believed: that one is asked
            // about at every look, since a look can fail, and a launcher that
            // an update replaced on the disk is in order again after the next.
            self.nothing();
            let believe = match self.options.launcher {
                Launcher::System => crate::procfs::runs_system_file,
                Launcher::Which(believe) => believe,
            };
            let name = owner.as_str().try_into().map_err(|_| "a bad name")?;
            if bus
                .get_connection_unix_process_id(name)
                .await
                .is_ok_and(believe)
            {
                self.believed = Some(owner.clone());
            }
        }
        if self.believed.is_none() {
            self.say(
                "org.a11y.Bus is held by a program that is not the system's, so the websites in \
                 browsers aren't known",
            );
            return Ok(());
        }
        let is_on = if let Some(mut on) = is_enabled(conn, &owner).await {
            if self.switch.saw(&owner, on) {
                tracing::info!("switching the session's accessibility on");
                if let Err(e) = enable(conn, &owner).await {
                    tracing::warn!(error = %e, "cannot switch the session's accessibility on");
                }
                on = is_enabled(conn, &owner).await.unwrap_or(false);
                self.switch.saw(&owner, on);
            }
            self.switch.is_on()
        } else {
            None
        };
        // Each time: a new daemon, after the old one died, has another.
        if let Some(a) = ask_address(conn, &owner).await {
            self.said = None;
            self.address.send_if_modified(|was| {
                let is_new = was.as_ref() != Some(&a);
                *was = Some(a);
                is_new
            });
        }
        // After the address: who hears that it is on can read at once.
        let was = self.is_on.send_replace(is_on);
        if was != is_on && is_on.is_some() {
            tracing::info!(on = ?is_on, "the session's accessibility");
        }
        Ok(())
    }
}

async fn ask_address(conn: &zbus::Connection, launcher: &str) -> Option<String> {
    let answer = conn
        .call_method(Some(launcher), PATH, Some(NAME), "GetAddress", &())
        .await
        .ok()?;
    let address: String = answer.body().deserialize().ok()?;
    (!address.is_empty()).then_some(address)
}

async fn is_enabled(conn: &zbus::Connection, launcher: &str) -> Option<bool> {
    let get = &(STATUS, "IsEnabled");
    let answer = conn
        .call_method(Some(launcher), PATH, Some(PROPERTIES), "Get", get)
        .await
        .ok()?;
    let value: OwnedValue = answer.body().deserialize().ok()?;
    bool::try_from(value).ok()
}

async fn enable(conn: &zbus::Connection, launcher: &str) -> zbus::Result<()> {
    let set = &(STATUS, "IsEnabled", Value::from(true));
    conn.call_method(Some(launcher), PATH, Some(PROPERTIES), "Set", set)
        .await
        .map(|_| ())
}
