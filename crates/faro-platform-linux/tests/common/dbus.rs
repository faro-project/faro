//! A private session bus for a test, and a stand-in for the screen-cast
//! portal on it.
//!
//! The bus is a `dbus-daemon` with a configuration of the test's own (no
//! service files of the computer's, so a call starts nothing but what the
//! test says: [`Bus::start_with`]), in a
//! temporary directory, stopped when the value is dropped. Without
//! `dbus-daemon` installed the tests are skipped with a message, except in
//! CI (`CI` set), where that is a failure.
//!
//! [`FakePortal`] owns `org.freedesktop.portal.Desktop` and answers as the
//! real one does, as far as the agent can tell: a request object for each
//! call, a `Response` signal for each request, restore tokens that work
//! once, a "dialog" the test answers, a session that ends when the
//! program that opened it leaves the bus.
//!
//! [`FakeNotifications`] is the desktop's notifications.
//!
//! The backend talks to it through its real helper process: the test
//! program itself, started again ([`portal_helper`]).

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use faro_platform_linux::portal::helper::Helper;
use faro_platform_linux::portal::proto;
use futures_util::StreamExt as _;
use zbus::message::Header;
use zbus::zvariant::{Array, OwnedObjectPath, OwnedValue, Signature, StructureBuilder, Value};

pub struct Bus {
    child: Child,
    pub address: String,
    dir: tempfile::TempDir,
}

impl Bus {
    /// `None` when `dbus-daemon` isn't installed and this isn't CI.
    pub fn start() -> Option<Bus> {
        Self::start_with(&[])
    }

    /// The same, where a call to each of these names starts a program: this
    /// one, to run the ignored test called so.
    pub fn start_with(activatable: &[(&str, &str)]) -> Option<Bus> {
        Self::start_as(activatable, "")
    }

    /// The same, with these rules after its own, as a member can write into
    /// a configuration of theirs.
    pub fn start_ruled(rules: &str) -> Option<Bus> {
        Self::start_as(&[], rules)
    }

    fn start_as(activatable: &[(&str, &str)], rules: &str) -> Option<Bus> {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let me = std::env::current_exe().expect("this program");
        std::fs::create_dir(dir.path().join("services")).expect("the services");
        for (name, test) in activatable {
            std::fs::write(
                dir.path().join("services").join(format!("{name}.service")),
                format!(
                    // The daemon's own output is a pipe nobody reads any more.
                    "[D-BUS Service]\nName={name}\n\
                     Exec=/bin/sh -c \"exec '{}' --ignored --exact {test} >/dev/null 2>&1\"\n",
                    me.display()
                ),
            )
            .expect("a service file");
        }
        let socket = dir.path().join("bus");
        std::fs::write(
            dir.path().join("bus.conf"),
            format!(
                r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={}</listen>
  <servicedir>{}</servicedir>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
    {rules}
  </policy>
</busconfig>
"#,
                socket.display(),
                dir.path().join("services").display()
            ),
        )
        .expect("the bus configuration");
        let (child, address) = Self::daemon(dir.path())?;
        Some(Bus {
            child,
            address,
            dir,
        })
    }

    fn daemon(dir: &std::path::Path) -> Option<(Child, String)> {
        let mut command = Command::new("dbus-daemon");
        super::die_with_the_test(&mut command);
        let spawned = command
            .arg(format!("--config-file={}", dir.join("bus.conf").display()))
            .args(["--nofork", "--nopidfile", "--print-address=1"])
            // Cargo's, for the test program, and the computer's: the service
            // looks at both.
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("XDG_RUNTIME_DIR")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                assert!(
                    std::env::var_os("CI").is_none(),
                    "dbus-daemon is not installed, and the D-Bus tests must run in CI"
                );
                eprintln!("skipped: dbus-daemon is not installed (apt install dbus-daemon)");
                return None;
            }
            Err(e) => panic!("cannot start dbus-daemon: {e}"),
        };
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("piped stdout"))
            .read_line(&mut line)
            .expect("the bus address");
        let address = line.trim().to_owned();
        assert!(
            address.starts_with("unix:"),
            "dbus-daemon did not start (it wrote {line:?})"
        );
        Some((child, address))
    }

    /// The bus goes away, with every connection to it.
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// A new, empty bus where [`Self::stop`] left none. Its address has
    /// the same path (and another id at the end).
    pub fn start_again(&mut self) {
        let (child, address) = Self::daemon(self.dir.path()).expect("dbus-daemon");
        self.child = child;
        self.address = address;
    }

    /// The address without the id of this one daemon, so that it is good
    /// for the next one too.
    pub fn lasting_address(&self) -> String {
        format!("unix:path={}", self.dir.path().join("bus").display())
    }
}

impl AsRef<str> for Bus {
    fn as_ref(&self) -> &str {
        &self.address
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The backend's helper, for a test program that has the ignored test
/// `portal_share_helper`, which only runs
/// [`faro_platform_linux::portal::helper::run`].
pub fn portal_helper() -> Helper {
    Helper {
        program: std::env::current_exe().expect("this program"),
        args: ["--ignored", "--exact", "portal_share_helper"]
            .map(str::to_owned)
            .to_vec(),
        // The stand-in for the portal is this program too.
        portal: vec![std::env::current_exe().expect("this program")],
        ..Helper::default()
    }
}

/// What the stand-in does when it would show its dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialog {
    /// The person shares at once.
    Approve,
    /// The person declines at once.
    Decline,
    /// Nobody answers until the test does ([`FakePortal::answer`]).
    Wait,
    /// The portal answers "2": it failed.
    Fail,
}

/// One monitor the stand-in shares.
#[derive(Debug, Clone, Copy)]
pub struct Monitor {
    pub node: u32,
    pub position: (i32, i32),
    pub size: (i32, i32),
}

/// What one `SelectSources` asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selected {
    pub types: Option<u32>,
    pub multiple: Option<bool>,
    pub cursor_mode: Option<u32>,
    pub persist_mode: Option<u32>,
    pub restore_token: Option<String>,
}

pub struct State {
    pub version: u32,
    pub monitors: Vec<Monitor>,
    /// The streams come without the monitors' places, as KDE's portal
    /// gives them on Plasma 5.
    pub no_positions: bool,
    pub dialog: Dialog,
    /// `OpenPipeWireRemote` fails.
    pub no_remote: bool,
    /// `OpenPipeWireRemote` answers this much later.
    pub slow_remote: Duration,
    /// How often it was asked.
    pub remotes: u32,
    /// `Start` with a token answers this much later.
    pub slow_restore: Duration,
    /// The tokens that restore without a dialog. Each works once.
    pub valid_tokens: HashSet<String>,
    pub selected: Vec<Selected>,
    /// How many times the dialog was shown.
    pub dialogs: u32,
    /// How many shares were started.
    pub shares: u32,
    /// How many sessions the agent closed.
    pub closed: u32,
    /// How many ended because the program that opened them left the bus.
    pub left: u32,
    /// The process that opened each session, in order.
    pub callers: Vec<u32>,
    /// The request path of the last `Start`.
    pub last_start_request: Option<String>,
    issued: u32,
    waiting: Option<Waiting>,
    /// The open sessions: who opened each, and its path.
    sessions: Vec<(String, String)>,
    by_session: HashMap<String, Selected>,
}

struct Waiting {
    caller: String,
    request: String,
}

type Shared = Arc<Mutex<State>>;

struct ScreenCast {
    state: Shared,
}

struct Session {
    state: Shared,
    path: String,
}

fn text(options: &HashMap<String, OwnedValue>, key: &str) -> Option<String> {
    match &**options.get(key)? {
        Value::Str(s) => Some(s.as_str().to_owned()),
        _ => None,
    }
}

fn number(options: &HashMap<String, OwnedValue>, key: &str) -> Option<u32> {
    match &**options.get(key)? {
        Value::U32(n) => Some(*n),
        _ => None,
    }
}

fn caller(header: &Header<'_>) -> String {
    header.sender().expect("a sender").as_str().to_owned()
}

fn request_of(header: &Header<'_>, options: &HashMap<String, OwnedValue>) -> String {
    let token = text(options, "handle_token").expect("a handle_token");
    proto::request_path(&caller(header), &token).expect("a request path")
}

async fn respond(
    conn: &zbus::Connection,
    to: &str,
    request: &str,
    code: u32,
    results: HashMap<&str, Value<'_>>,
) {
    conn.emit_signal(
        Some(to),
        request,
        proto::REQUEST,
        "Response",
        &(code, results),
    )
    .await
    .expect("emit Response");
}

/// The results of a `Start` that shares: the monitors, and a new token if
/// the interface has them.
fn share_results(state: &mut State) -> HashMap<&'static str, Value<'static>> {
    state.shares += 1;
    let signature = Signature::from_str("(ua{sv})").expect("signature");
    let mut streams = Array::new(&signature);
    for m in &state.monitors {
        let mut props: HashMap<&str, Value<'_>> = HashMap::new();
        if !state.no_positions {
            props.insert("position", Value::from(m.position));
        }
        props.insert("size", Value::from(m.size));
        props.insert("source_type", Value::from(proto::SOURCE_MONITOR));
        let entry = StructureBuilder::new()
            .add_field(m.node)
            .add_field(props)
            .build()
            .expect("a stream");
        streams.append(Value::Structure(entry)).expect("append");
    }
    let mut results = HashMap::new();
    results.insert("streams", Value::Array(streams));
    if state.version >= proto::VERSION_WITH_RESTORE {
        state.issued += 1;
        let token = format!("token-{}", state.issued);
        state.valid_tokens.insert(token.clone());
        results.insert("restore_token", Value::from(token));
    }
    results
}

#[zbus::interface(name = "org.freedesktop.portal.ScreenCast")]
impl ScreenCast {
    #[zbus(property, name = "version")]
    fn version(&self) -> u32 {
        self.state.lock().unwrap().version
    }

    #[zbus(property)]
    fn available_source_types(&self) -> u32 {
        1 | 2
    }

    #[zbus(property)]
    fn available_cursor_modes(&self) -> u32 {
        1 | 2 | 4
    }

    async fn create_session(
        &self,
        options: HashMap<String, OwnedValue>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let who = caller(&header);
        let request = request_of(&header, &options);
        let pid = zbus::fdo::DBusProxy::new(conn)
            .await?
            .get_connection_unix_process_id(who.as_str().try_into().expect("a bus name"))
            .await?;
        self.state.lock().unwrap().callers.push(pid);
        let token = text(&options, "session_handle_token").expect("a session token");
        let session = proto::session_path(&who, &token).expect("a session path");
        conn.object_server()
            .at(
                session.as_str(),
                Session {
                    state: self.state.clone(),
                    path: session.clone(),
                },
            )
            .await
            .expect("the session object");
        self.state
            .lock()
            .unwrap()
            .sessions
            .push((who.clone(), session.clone()));
        // Before the call returns: an answer this early is only seen by a
        // caller that subscribed first.
        let mut results = HashMap::new();
        results.insert("session_handle", Value::from(session));
        respond(conn, &who, &request, 0, results).await;
        Ok(OwnedObjectPath::try_from(request).expect("a path"))
    }

    async fn select_sources(
        &self,
        session: OwnedObjectPath,
        options: HashMap<String, OwnedValue>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let request = request_of(&header, &options);
        let selected = Selected {
            types: number(&options, "types"),
            multiple: match options.get("multiple").map(|v| &**v) {
                Some(Value::Bool(b)) => Some(*b),
                _ => None,
            },
            cursor_mode: number(&options, "cursor_mode"),
            persist_mode: number(&options, "persist_mode"),
            restore_token: text(&options, "restore_token"),
        };
        {
            let mut state = self.state.lock().unwrap();
            state.selected.push(selected.clone());
            state
                .by_session
                .insert(session.as_str().to_owned(), selected);
        }
        let conn = conn.clone();
        let who = caller(&header);
        let path = request.clone();
        tokio::spawn(async move {
            respond(&conn, &who, &path, 0, HashMap::new()).await;
        });
        Ok(OwnedObjectPath::try_from(request).expect("a path"))
    }

    async fn start(
        &self,
        session: OwnedObjectPath,
        _parent_window: String,
        options: HashMap<String, OwnedValue>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let request = request_of(&header, &options);
        let who = caller(&header);
        let mut late = Duration::ZERO;
        let answer = {
            let mut state = self.state.lock().unwrap();
            state.last_start_request = Some(request.clone());
            let token = state
                .by_session
                .get(session.as_str())
                .and_then(|s| s.restore_token.clone());
            let restores = token.is_some_and(|t| state.valid_tokens.remove(&t));
            if restores {
                late = state.slow_restore;
                Some((0, share_results(&mut state)))
            } else {
                // Whatever token there was is no good now.
                state.dialogs += 1;
                match state.dialog {
                    Dialog::Approve => Some((0, share_results(&mut state))),
                    Dialog::Decline => Some((1, HashMap::new())),
                    Dialog::Fail => Some((2, HashMap::new())),
                    Dialog::Wait => {
                        state.waiting = Some(Waiting {
                            caller: who.clone(),
                            request: request.clone(),
                        });
                        None
                    }
                }
            }
        };
        if let Some((code, results)) = answer {
            let conn = conn.clone();
            let path = request.clone();
            tokio::spawn(async move {
                tokio::time::sleep(late).await;
                respond(&conn, &who, &path, code, results).await;
            });
        }
        Ok(OwnedObjectPath::try_from(request).expect("a path"))
    }

    #[zbus(name = "OpenPipeWireRemote")]
    async fn open_pipewire_remote(
        &self,
        _session: OwnedObjectPath,
        _options: HashMap<String, OwnedValue>,
    ) -> zbus::fdo::Result<zbus::zvariant::OwnedFd> {
        let late = {
            let mut state = self.state.lock().unwrap();
            state.remotes += 1;
            if state.no_remote {
                return Err(zbus::fdo::Error::Failed("PipeWire isn't there".into()));
            }
            state.slow_remote
        };
        tokio::time::sleep(late).await;
        // Something to hand over; the tests' reader doesn't use it.
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().expect("a socket pair");
        Ok(std::os::fd::OwnedFd::from(ours).into())
    }
}

#[zbus::interface(name = "org.freedesktop.portal.Session")]
impl Session {
    async fn close(&self) {
        let mut state = self.state.lock().unwrap();
        let before = state.sessions.len();
        state.sessions.retain(|(_, path)| *path != self.path);
        if state.sessions.len() < before {
            state.closed += 1;
        }
    }
}

/// End the sessions of every program that leaves the bus, as the real
/// portal does.
async fn forget_who_leaves(conn: &zbus::Connection, state: Shared) {
    let bus = zbus::fdo::DBusProxy::new(conn).await.expect("the bus");
    let mut changes = bus
        .receive_name_owner_changed()
        .await
        .expect("name changes");
    tokio::spawn(async move {
        while let Some(change) = changes.next().await {
            let Ok(change) = change.args() else { continue };
            if change.new_owner().is_some() {
                continue;
            }
            let mut state = state.lock().unwrap();
            let before = state.sessions.len();
            state
                .sessions
                .retain(|(who, _)| who != change.name().as_str());
            state.left += (before - state.sessions.len()) as u32;
        }
    });
}

pub struct FakePortal {
    rt: tokio::runtime::Runtime,
    conn: zbus::Connection,
    pub state: Shared,
}

impl FakePortal {
    /// Own the portal's name on `bus`, sharing `monitors`.
    pub fn start(bus: impl AsRef<str>, monitors: &[Monitor]) -> FakePortal {
        let state: Shared = Arc::new(Mutex::new(State {
            version: 5,
            monitors: monitors.to_vec(),
            no_positions: false,
            dialog: Dialog::Approve,
            no_remote: false,
            slow_remote: Duration::ZERO,
            remotes: 0,
            slow_restore: Duration::ZERO,
            valid_tokens: HashSet::new(),
            selected: Vec::new(),
            dialogs: 0,
            shares: 0,
            closed: 0,
            left: 0,
            callers: Vec::new(),
            last_start_request: None,
            issued: 0,
            waiting: None,
            sessions: Vec::new(),
            by_session: HashMap::new(),
        }));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a runtime");
        let conn = rt
            .block_on(async {
                zbus::connection::Builder::address(bus.as_ref())?
                    .serve_at(
                        proto::OBJECT_PATH,
                        ScreenCast {
                            state: state.clone(),
                        },
                    )?
                    .name(proto::BUS_NAME)?
                    .build()
                    .await
            })
            .expect("the stand-in portal");
        rt.block_on(forget_who_leaves(&conn, state.clone()));
        FakePortal { rt, conn, state }
    }

    /// A portal on a desktop that has no backend for the screen cast: it has
    /// the name, and not the interface.
    pub fn start_without_screen_cast(bus: impl AsRef<str>) -> FakePortal {
        let portal = FakePortal::start(bus, &[]);
        portal.screen_cast(false);
        portal
    }

    /// Give the portal its screen cast, or take it away: the portal stays,
    /// and so do the sessions it has.
    pub fn screen_cast(&self, on: bool) {
        let server = self.conn.object_server();
        if on {
            let state = self.state.clone();
            let added = self
                .rt
                .block_on(server.at(proto::OBJECT_PATH, ScreenCast { state }))
                .expect("the portal's object");
            assert!(added, "the portal has a screen cast already");
        } else {
            // One that isn't there is an error. What a removal returns is
            // whether the object went too, and it stays for as long as there
            // are sessions beneath it.
            let _object_went = self
                .rt
                .block_on(server.remove::<ScreenCast, _>(proto::OBJECT_PATH))
                .expect("the portal has a screen cast to take away");
        }
    }

    /// Not a test's own portal, but one that its bus started
    /// ([`Bus::start_with`]): share `monitors` until the bus goes away.
    pub fn serve_the_bus_that_started_it(monitors: &[Monitor]) {
        let Ok(address) = std::env::var("DBUS_STARTER_ADDRESS") else {
            return;
        };
        let portal = FakePortal::start(&address, monitors);
        let gone = async {
            while let Ok(bus) = zbus::fdo::DBusProxy::new(&portal.conn).await {
                if bus.get_id().await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        portal.rt.block_on(gone);
    }

    /// How many sessions are open.
    pub fn open_sessions(&self) -> usize {
        self.with(|s| s.sessions.len())
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }

    /// Wait until the dialog is showing (a `Start` nobody has answered).
    pub fn wait_for_dialog(&self) {
        wait_until("the dialog shows", || self.with(|s| s.waiting.is_some()));
    }

    /// Answer the dialog that is showing: share, or decline.
    pub fn answer(&self, share: bool) {
        let (waiting, code, results) = self.with(|s| {
            let waiting = s.waiting.take().expect("a dialog is showing");
            if share {
                (waiting, 0, share_results(s))
            } else {
                (waiting, 1, HashMap::new())
            }
        });
        self.rt.block_on(respond(
            &self.conn,
            &waiting.caller,
            &waiting.request,
            code,
            results,
        ));
    }

    /// End every open share, as Stop in the desktop's indicator does.
    pub fn stop_sharing(&self) {
        self.stop_the_first(usize::MAX);
    }

    /// End the oldest open shares, up to so many.
    pub fn stop_the_first(&self, many: usize) {
        let sessions: Vec<_> = self.with(|s| {
            let many = many.min(s.sessions.len());
            s.sessions.drain(..many).collect()
        });
        for (who, path) in sessions {
            let details: HashMap<&str, Value<'_>> = HashMap::new();
            self.rt
                .block_on(self.conn.emit_signal(
                    Some(who.as_str()),
                    path.as_str(),
                    proto::SESSION,
                    "Closed",
                    &(details,),
                ))
                .expect("emit Closed");
        }
    }
}

/// The desktop's notifications.
#[derive(Default)]
pub struct Told {
    /// The heading of each, in order, and which one it replaced.
    pub shown: Vec<(String, u32)>,
    pub closed: Vec<u32>,
    /// What comes is noted, and never answered.
    pub hangs: bool,
}

struct Notifications(Arc<Mutex<Told>>);

#[zbus::interface(name = "org.freedesktop.Notifications")]
impl Notifications {
    #[allow(clippy::too_many_arguments)]
    async fn notify(
        &self,
        _app: String,
        replaces: u32,
        _icon: String,
        heading: String,
        _text: String,
        _actions: Vec<String>,
        _hints: HashMap<String, OwnedValue>,
        _expires: i32,
    ) -> u32 {
        let (id, hangs) = {
            let mut told = self.0.lock().unwrap();
            told.shown.push((heading, replaces));
            (told.shown.len() as u32, told.hangs)
        };
        if hangs {
            std::future::pending::<()>().await;
        }
        id
    }

    async fn close_notification(&self, id: u32) {
        let hangs = {
            let mut told = self.0.lock().unwrap();
            told.closed.push(id);
            told.hangs
        };
        if hangs {
            std::future::pending::<()>().await;
        }
    }
}

pub struct FakeNotifications {
    _rt: tokio::runtime::Runtime,
    _conn: zbus::Connection,
    told: Arc<Mutex<Told>>,
}

impl FakeNotifications {
    pub fn start(bus: &Bus) -> FakeNotifications {
        let told = Arc::new(Mutex::new(Told::default()));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a runtime");
        let conn = rt
            .block_on(async {
                zbus::connection::Builder::address(bus.address.as_str())?
                    .serve_at(
                        "/org/freedesktop/Notifications",
                        Notifications(told.clone()),
                    )?
                    .name("org.freedesktop.Notifications")?
                    .build()
                    .await
            })
            .expect("the notifications");
        FakeNotifications {
            _rt: rt,
            _conn: conn,
            told,
        }
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut Told) -> R) -> R {
        f(&mut self.told.lock().unwrap())
    }

    pub fn headings(&self) -> Vec<String> {
        self.with(|t| t.shown.iter().map(|(h, _)| h.clone()).collect())
    }
}

/// A second program on the bus, which is not the portal.
pub struct Stranger {
    rt: tokio::runtime::Runtime,
    conn: zbus::Connection,
}

impl Stranger {
    pub fn connect(bus: &Bus) -> Stranger {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let conn = rt
            .block_on(async {
                zbus::connection::Builder::address(bus.address.as_str())?
                    .build()
                    .await
            })
            .expect("a connection");
        Stranger { rt, conn }
    }

    /// Take `name` on the bus.
    pub fn own_name(&self, name: &str) {
        self.rt
            .block_on(self.conn.request_name(name.to_owned()))
            .expect("the name");
    }

    /// Take and give up `name` as fast as the bus lets it, on a thread of its
    /// own, until the answer is dropped.
    pub fn flap(self, name: &str) -> Flapper {
        let name = name.to_owned();
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let stop = stop.clone();
            move || {
                let call = |method: &'static str| {
                    zbus::Message::method_call("/org/freedesktop/DBus", method)?
                        .destination("org.freedesktop.DBus")?
                        .interface("org.freedesktop.DBus")?
                        .with_flags(zbus::message::Flags::NoReplyExpected)
                };
                // No answer is waited for, but for one now and then: the bus
                // drops who fills its queue.
                self.rt.block_on(async {
                    while !stop.load(Ordering::Relaxed) {
                        for _ in 0..50 {
                            let take = call("RequestName")?.build(&(name.as_str(), 0u32))?;
                            self.conn.send(&take).await?;
                            let give = call("ReleaseName")?.build(&(name.as_str(),))?;
                            self.conn.send(&give).await?;
                        }
                        zbus::fdo::DBusProxy::new(&self.conn)
                            .await?
                            .get_id()
                            .await?;
                    }
                    Ok::<_, zbus::Error>(())
                })
            }
        });
        Flapper {
            stop,
            thread: Some(thread),
        }
    }

    /// Send a signal to everyone.
    pub fn emit<B>(&self, path: &str, interface: &str, member: &str, body: &B)
    where
        B: zbus::export::serde::Serialize + zbus::zvariant::DynamicType,
    {
        self.rt
            .block_on(
                self.conn
                    .emit_signal(None::<&str>, path, interface, member, body),
            )
            .expect("emit");
    }

    /// Its own address on the bus.
    pub fn address(&self) -> String {
        self.conn.unique_name().expect("a name").to_string()
    }

    /// Call a method of `to`'s. The answer's error, if it is one.
    pub fn call<B>(
        &self,
        to: &str,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
    ) -> Result<zbus::Message, String>
    where
        B: zbus::export::serde::Serialize + zbus::zvariant::DynamicType,
    {
        self.rt
            .block_on(
                self.conn
                    .call_method(Some(to), path, Some(interface), method, body),
            )
            .map_err(|e| e.to_string())
    }

    /// Send a `Response` for `request` to everyone, as if the portal had.
    pub fn forge_response(&self, request: &str, code: u32) {
        let results: HashMap<&str, Value<'_>> = HashMap::new();
        self.rt
            .block_on(self.conn.emit_signal(
                None::<&str>,
                request,
                proto::REQUEST,
                "Response",
                &(code, results),
            ))
            .expect("emit");
    }
}

/// See [`Stranger::flap`].
pub struct Flapper {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<zbus::Result<()>>>,
}

impl Drop for Flapper {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let ended = self.thread.take().expect("a thread").join();
        if !std::thread::panicking() {
            ended.expect("the thread").expect("it went on to the end");
        }
    }
}

/// Poll `done` until it holds, for at most ten seconds.
pub fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}
