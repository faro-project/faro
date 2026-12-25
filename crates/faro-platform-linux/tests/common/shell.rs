//! A stand-in for GNOME Shell with Faro's extension in it, on a test's
//! private session bus.
//!
//! One connection holds `org.gnome.Shell` and, while the "extension" is
//! on, the extension's name, as the real shell does. It answers
//! `EnableExtension` and `GetExtensionInfo` as the shell would for an
//! extension it knows or has never seen, and `Watch` as the extension
//! does, sending `FocusChanged` to the watcher alone.
//!
//! It is Mutter, too: the monitors, the display's power saving
//! (`DisplayConfig`), the time without input (`IdleMonitor`) and the lock
//! screen (`org.gnome.ScreenSaver`, on the shell's own connection), under
//! names that any program may take from it, as from Mutter, its own name
//! among them. [`Impostor`] takes them. [`FakeSaver`] is another desktop's screen saver.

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
    /// Milliseconds without input.
    pub idle_ms: u64,
    /// Mutter's `PowerSaveMode`.
    pub power_save: i32,
    /// The lock screen is up.
    pub locked: bool,
    /// There is no lock screen, as without GDM.
    pub no_lock_screen: bool,
    /// Mutter and the lock screen answer nothing, as a shell that hangs.
    pub silent: bool,
    /// How often Mutter was asked for the time without input.
    pub idle_calls: u32,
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

/// Never, while the stand-in is silent.
async fn unless_silent(state: &Shared) {
    if state.lock().unwrap().silent {
        std::future::pending::<()>().await;
    }
}

#[zbus::interface(name = "org.gnome.Mutter.DisplayConfig")]
impl DisplayConfig {
    #[zbus(property)]
    async fn power_save_mode(&self) -> i32 {
        unless_silent(&self.state).await;
        self.state.lock().unwrap().power_save
    }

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

/// Mutter's count of the time without input.
struct IdleMonitor {
    state: Shared,
}

#[zbus::interface(name = "org.gnome.Mutter.IdleMonitor")]
impl IdleMonitor {
    async fn get_idletime(&self) -> u64 {
        unless_silent(&self.state).await;
        let mut s = self.state.lock().unwrap();
        s.idle_calls += 1;
        s.idle_ms
    }
}

/// The lock screen.
struct Shield {
    state: Shared,
}

#[zbus::interface(name = "org.gnome.ScreenSaver")]
impl Shield {
    async fn get_active(&self) -> zbus::fdo::Result<bool> {
        unless_silent(&self.state).await;
        let s = self.state.lock().unwrap();
        if s.no_lock_screen {
            return Err(zbus::fdo::Error::UnknownMethod("no such object".into()));
        }
        Ok(s.locked)
    }
}

/// What is served as Mutter, and may be served by an impostor.
fn mutter<'a>(
    b: zbus::connection::Builder<'a>,
    state: &Shared,
) -> zbus::Result<zbus::connection::Builder<'a>> {
    b.serve_at(
        "/org/gnome/Mutter/DisplayConfig",
        DisplayConfig {
            state: state.clone(),
        },
    )?
    .serve_at(
        "/org/gnome/Mutter/IdleMonitor/Core",
        IdleMonitor {
            state: state.clone(),
        },
    )?
    .serve_at(
        "/org/gnome/ScreenSaver",
        Shield {
            state: state.clone(),
        },
    )
}

/// Mutter's names, which it lets any program take.
pub const MUTTER_NAMES: [&str; 2] = [
    "org.gnome.Mutter.DisplayConfig",
    "org.gnome.Mutter.IdleMonitor",
];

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
                let conn = mutter(
                    zbus::connection::Builder::address(bus.address.as_str())?,
                    &state,
                )?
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
                .build()
                .await?;
                for name in [gnome::SHELL_NAME].into_iter().chain(MUTTER_NAMES) {
                    let flag = zbus::fdo::RequestNameFlags::AllowReplacement;
                    conn.request_name_with_flags(name, flag.into()).await?;
                }
                if on {
                    conn.request_name(gnome::BUS_NAME).await?;
                }
                Ok::<_, zbus::Error>(conn)
            })
            .expect("the stand-in shell");
        FakeShell { rt, conn, state }
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }

    /// Whether this shell, and nobody else, has the name `org.gnome.Shell`.
    pub fn has_its_name(&self) -> bool {
        self.rt.block_on(async {
            let bus = zbus::fdo::DBusProxy::new(&self.conn).await.expect("a bus");
            let name = gnome::SHELL_NAME.try_into().expect("a name");
            let owner = bus.get_name_owner(name).await.ok();
            owner.as_ref().map(|o| o.as_str()) == self.conn.unique_name().map(|n| n.as_str())
        })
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

/// The shell ends: it leaves the bus.
impl Drop for FakeShell {
    fn drop(&mut self) {
        let _ = self.rt.block_on(self.conn.clone().close());
    }
}

/// Another program that is Mutter to whoever asks for it by name.
pub struct Impostor {
    _rt: tokio::runtime::Runtime,
    _conn: zbus::Connection,
}

impl Impostor {
    /// Take `names`, and answer as `f` sets it up.
    pub fn take(bus: &Bus, names: &[&str], f: impl FnOnce(&mut State)) -> Impostor {
        let mut state = State::default();
        f(&mut state);
        let state: Shared = Arc::new(Mutex::new(state));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a runtime");
        let conn = rt
            .block_on(async {
                let b = zbus::connection::Builder::address(bus.address.as_str())?;
                let conn = mutter(b, &state)?.build().await?;
                for name in names {
                    // An error unless the name is had at once.
                    let flags = zbus::fdo::RequestNameFlags::ReplaceExisting
                        | zbus::fdo::RequestNameFlags::DoNotQueue;
                    conn.request_name_with_flags(*name, flags).await?;
                }
                Ok::<_, zbus::Error>(conn)
            })
            .expect("the names");
        Impostor {
            _rt: rt,
            _conn: conn,
        }
    }
}

/// The screen saver of a desktop on X11, or KWin's lock screen: it answers
/// `GetActive`, and nothing at all while `None`.
pub struct FakeSaver {
    rt: tokio::runtime::Runtime,
    conn: zbus::Connection,
    up: Arc<Mutex<Option<bool>>>,
}

impl FakeSaver {
    /// Holding `names`, with the interface `interface` at `path`.
    pub fn start(bus: &Bus, names: &[&str], interface: &str, path: &str) -> FakeSaver {
        use futures_util::StreamExt as _;
        let up = Arc::new(Mutex::new(Some(false)));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a runtime");
        let conn = rt
            .block_on(async {
                let conn = zbus::connection::Builder::address(bus.address.as_str())?
                    .build()
                    .await?;
                let mut calls = zbus::MessageStream::from(&conn);
                let (interface, path) = (interface.to_owned(), path.to_owned());
                tokio::spawn({
                    let (conn, up) = (conn.clone(), up.clone());
                    async move {
                        while let Some(Ok(m)) = calls.next().await {
                            let h = m.header();
                            if m.message_type() != zbus::message::Type::MethodCall {
                                continue;
                            }
                            let ours = h.path().is_some_and(|p| p.as_str() == path)
                                && h.interface().is_some_and(|i| i.as_str() == interface)
                                && h.member().is_some_and(|m| m.as_str() == "GetActive");
                            let up = *up.lock().unwrap();
                            let _ = match up {
                                _ if !ours => {
                                    let no = "org.freedesktop.DBus.Error.UnknownMethod";
                                    conn.reply_error(&h, no, &"no").await
                                }
                                Some(up) => conn.reply(&h, &(up,)).await,
                                None => continue,
                            };
                        }
                    }
                });
                for name in names {
                    conn.request_name(*name).await?;
                }
                Ok::<_, zbus::Error>(conn)
            })
            .expect("the screen saver");
        FakeSaver { rt, conn, up }
    }

    pub fn set(&self, up: Option<bool>) {
        *self.up.lock().unwrap() = up;
    }
}

/// It leaves the bus.
impl Drop for FakeSaver {
    fn drop(&mut self) {
        let _ = self.rt.block_on(self.conn.clone().close());
    }
}
