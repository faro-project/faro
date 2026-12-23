//! A stand-in for GNOME Shell with Faro's extension in it, on a test's
//! private session bus.
//!
//! One connection holds `org.gnome.Shell` and, while the "extension" is
//! on, the extension's name, as the real shell does. It answers
//! `EnableExtension` and `GetExtensionInfo` as the shell would for an
//! extension it knows or has never seen, and `Watch` as the extension
//! does, sending `FocusChanged` to the watcher alone.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use faro_platform_linux::gnome;
use faro_platform_linux::layout::SHELL_INTERFACE;
use zbus::message::Header;
use zbus::zvariant::Value;

use super::dbus::Bus;

#[derive(Default)]
pub struct State {
    /// The shell lists the extension.
    pub known: bool,
    /// `EnableExtension` calls so far.
    pub enable_calls: u32,
    /// `Watch` is refused, as for a caller that isn't the agent.
    pub refuses: bool,
    /// `Watch` calls so far, refused ones too.
    pub watch_calls: u32,
    /// The connections `Watch` answered.
    pub watchers: Vec<String>,
    /// app id, app name, title, pid of the window in front.
    pub focus: (String, String, String, u32),
    /// Where each monitor is in the layout (Mutter's logical monitors).
    pub monitors: Vec<(i32, i32)>,
}

type Shared = Arc<Mutex<State>>;

struct Extensions {
    state: Shared,
}

#[zbus::interface(name = "org.gnome.Shell.Extensions")]
impl Extensions {
    async fn enable_extension(
        &self,
        _uuid: String,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> bool {
        let known = {
            let mut s = self.state.lock().unwrap();
            s.enable_calls += 1;
            s.known
        };
        if known {
            let _ = conn.request_name(gnome::BUS_NAME).await;
        }
        known
    }

    fn get_extension_info(&self, uuid: String) -> HashMap<String, Value<'static>> {
        let mut info = HashMap::new();
        if self.state.lock().unwrap().known {
            info.insert("uuid".to_owned(), Value::from(uuid));
        }
        info
    }
}

type MonitorSpec = (String, String, String, String);
type Properties = HashMap<String, Value<'static>>;
type Mode = (String, i32, i32, f64, f64, Vec<f64>, Properties);
type LogicalMonitor = (i32, i32, f64, u32, bool, Vec<MonitorSpec>, Properties);
type CurrentState = (
    u32,
    Vec<(MonitorSpec, Vec<Mode>, Properties)>,
    Vec<LogicalMonitor>,
    Properties,
);

/// Mutter's monitor layout, which the real shell's process answers for.
struct DisplayConfig {
    state: Shared,
}

#[zbus::interface(name = "org.gnome.Mutter.DisplayConfig")]
impl DisplayConfig {
    fn get_current_state(&self) -> CurrentState {
        let spec = |i: usize| -> MonitorSpec {
            (
                format!("Meta-{i}"),
                "MetaVendor".into(),
                "MetaMonitor".into(),
                format!("0x{i:06x}"),
            )
        };
        let positions = self.state.lock().unwrap().monitors.clone();
        let monitors = (0..positions.len())
            .map(|i| {
                let mode: Mode = (
                    "1920x1080@60".into(),
                    1920,
                    1080,
                    60.0,
                    1.0,
                    vec![1.0],
                    HashMap::new(),
                );
                (spec(i), vec![mode], HashMap::new())
            })
            .collect();
        let logical = positions
            .iter()
            .enumerate()
            .map(|(i, &(x, y))| (x, y, 1.0, 0, i == 0, vec![spec(i)], HashMap::new()))
            .collect();
        (1, monitors, logical, HashMap::new())
    }
}

struct Extension {
    state: Shared,
}

#[zbus::interface(name = "org.faro_project.Shell1")]
impl Extension {
    fn watch(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<(u32, String, String, String, u32)> {
        let mut s = self.state.lock().unwrap();
        s.watch_calls += 1;
        if s.refuses {
            return Err(zbus::fdo::Error::AccessDenied("not the agent".into()));
        }
        if let Some(sender) = header.sender() {
            s.watchers.push(sender.to_string());
        }
        let (id, name, title, pid) = s.focus.clone();
        Ok((gnome::VERSION, id, name, title, pid))
    }
}

pub struct FakeShell {
    rt: tokio::runtime::Runtime,
    conn: zbus::Connection,
    state: Shared,
}

impl FakeShell {
    /// A shell on `bus` that lists the extension (`known`), with it
    /// switched `on` or not.
    pub fn start(bus: &Bus, known: bool, on: bool) -> FakeShell {
        let state: Shared = Arc::new(Mutex::new(State {
            known,
            ..State::default()
        }));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a runtime");
        let conn = rt
            .block_on(async {
                let mut b = zbus::connection::Builder::address(bus.address.as_str())?
                    .serve_at(
                        gnome::SHELL_PATH,
                        Extensions {
                            state: state.clone(),
                        },
                    )?
                    .serve_at(
                        gnome::OBJECT_PATH,
                        Extension {
                            state: state.clone(),
                        },
                    )?
                    .serve_at(
                        "/org/gnome/Mutter/DisplayConfig",
                        DisplayConfig {
                            state: state.clone(),
                        },
                    )?
                    .name("org.gnome.Mutter.DisplayConfig")?
                    .name(gnome::SHELL_NAME)?;
                if on {
                    b = b.name(gnome::BUS_NAME)?;
                }
                b.build().await
            })
            .expect("the stand-in shell");
        FakeShell { rt, conn, state }
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }

    /// Another window comes to the front (or its title changes).
    pub fn focus(&self, app_id: &str, app_name: &str, title: &str, pid: u32) {
        let (state, watchers) = self.with(|s| {
            s.focus = (app_id.into(), app_name.into(), title.into(), pid);
            (s.focus.clone(), s.watchers.clone())
        });
        for watcher in watchers {
            // A watcher that has left the bus is no error.
            let _ = self.rt.block_on(self.conn.emit_signal(
                Some(watcher.as_str()),
                gnome::OBJECT_PATH,
                SHELL_INTERFACE,
                "FocusChanged",
                &state,
            ));
        }
    }

    /// The member turns the extension off.
    pub fn turn_off(&self) {
        self.with(|s| s.watchers.clear());
        self.rt
            .block_on(self.conn.release_name(gnome::BUS_NAME))
            .expect("release the name");
    }

    pub fn turn_on(&self) {
        self.rt
            .block_on(self.conn.request_name(gnome::BUS_NAME))
            .expect("the name");
    }
}
