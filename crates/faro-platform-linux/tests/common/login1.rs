//! A stand-in for logind (`org.freedesktop.login1`) on a private bus
//! ([`super::dbus::Bus`]).
//!
//! It answers what Faro asks of logind: `ListSessions` and `GetSession` on
//! the manager, and `Get` and `GetAll` of a session's properties. A session
//! is a set of properties the test chooses ([`Session`]), and each change
//! is announced with the signal logind sends for it.
//!
//! Method calls are answered by hand rather than through zbus's object
//! server, so that a test can also have it do what a real one does on a bad
//! day: say a listed session is gone ([`Trouble::Gone`]), fail a read
//! ([`Trouble::Fails`]), leave out a property ([`Trouble::Without`]), or
//! not answer at all ([`FakeLogind::silent`]).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use futures_util::StreamExt as _;
use zbus::message::{Message, Type};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

const NAME: &str = "org.freedesktop.login1";
const PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const UNKNOWN_OBJECT: &str = "org.freedesktop.DBus.Error.UnknownObject";

/// One session: who it belongs to, where it is, and its properties by
/// logind's names.
#[derive(Debug, Clone)]
pub struct Session {
    pub id: String,
    pub uid: u32,
    pub user: String,
    /// `seat0`, or empty for none.
    pub seat: String,
    pub properties: BTreeMap<String, OwnedValue>,
}

impl Session {
    /// An active, local session on `seat0`, of class `user` and this type.
    pub fn new(id: &str, uid: u32, user: &str, kind: &str) -> Session {
        let s = Session {
            id: id.into(),
            uid,
            user: user.into(),
            seat: "seat0".into(),
            properties: BTreeMap::new(),
        };
        s.with("Id", id)
            .with("Name", user)
            .with("Type", kind)
            .with("Class", "user")
            .with("State", "active")
            .with("Active", true)
            .with("Remote", false)
            .with("Desktop", "")
            .with("Display", "")
            .with("Leader", 4242u32)
            .with("LockedHint", false)
            .with("IdleHint", false)
            .with("IdleSinceHintMonotonic", 0u64)
    }

    #[must_use]
    pub fn with<'a>(mut self, property: &str, value: impl Into<Value<'a>>) -> Session {
        self.properties.insert(property.into(), owned(value));
        self
    }

    /// Without a seat, as a session over the network is.
    #[must_use]
    pub fn remote(mut self) -> Session {
        self.seat = String::new();
        self.with("Remote", true)
    }

    /// Switched away from: another session is at the screen.
    #[must_use]
    pub fn in_background(self) -> Session {
        self.with("State", "online").with("Active", false)
    }

    fn path(&self) -> OwnedObjectPath {
        session_path(&self.id)
    }
}

fn owned<'a>(value: impl Into<Value<'a>>) -> OwnedValue {
    value.into().try_to_owned().expect("a value")
}

/// The object path of a session (logind escapes a leading digit; so does
/// this, though nobody should rely on it).
fn session_path(id: &str) -> OwnedObjectPath {
    let mut name = String::new();
    for (i, c) in id.chars().enumerate() {
        if i == 0 && c.is_ascii_digit() {
            name.push_str(&format!("_{:02x}", c as u32));
        } else {
            name.push(c);
        }
    }
    OwnedObjectPath::try_from(format!("{PATH}/session/{name}")).expect("a session path")
}

/// What goes wrong when a session is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trouble {
    /// It is listed, and gone when it is asked for.
    Gone,
    /// The read fails with this D-Bus error.
    Fails(&'static str),
    /// This property is missing.
    Without(&'static str),
}

#[derive(Default)]
struct State {
    sessions: BTreeMap<String, Session>,
    trouble: HashMap<String, Trouble>,
    silent: bool,
    listings: u32,
}

pub struct FakeLogind {
    conn: zbus::Connection,
    state: Arc<Mutex<State>>,
    task: tokio::task::JoinHandle<()>,
}

impl FakeLogind {
    pub async fn start(address: &str) -> FakeLogind {
        let conn = zbus::connection::Builder::address(address)
            .expect("the address")
            .build()
            .await
            .expect("connect to the private bus");
        let state: Arc<Mutex<State>> = Arc::default();
        let mut calls = zbus::MessageStream::from(&conn);
        conn.request_name(NAME).await.expect("logind's name");
        let task = {
            let (conn, state) = (conn.clone(), state.clone());
            tokio::spawn(async move {
                while let Some(Ok(m)) = calls.next().await {
                    if m.message_type() == Type::MethodCall {
                        answer(&conn, &state, &m).await;
                    }
                }
            })
        };
        FakeLogind { conn, state, task }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// A session starts. Nothing is announced: for the sessions that were
    /// there before anyone listened.
    pub fn already(&self, s: Session) {
        self.state().sessions.insert(s.id.clone(), s);
    }

    /// A session starts (`SessionNew`).
    pub async fn log_in(&self, s: Session) {
        let body = (s.id.clone(), s.path());
        self.already(s);
        self.signal(PATH, MANAGER, "SessionNew", &body).await;
    }

    /// A session ends (`SessionRemoved`).
    pub async fn log_out(&self, id: &str) {
        self.state().sessions.remove(id).expect("a session");
        self.signal(PATH, MANAGER, "SessionRemoved", &(id, session_path(id)))
            .await;
    }

    /// Properties of a session change (one `PropertiesChanged`).
    pub async fn change(&self, id: &str, properties: &[(&str, Value<'_>)]) {
        let mut changed: HashMap<&str, OwnedValue> = HashMap::new();
        {
            let mut state = self.state();
            let s = state.sessions.get_mut(id).expect("a session");
            for (k, v) in properties {
                let v = v.try_to_owned().expect("a value");
                s.properties
                    .insert((*k).into(), v.try_clone().expect("a value"));
                changed.insert(*k, v);
            }
        }
        let path = session_path(id);
        let body = (SESSION, changed, Vec::<String>::new());
        self.signal(path.as_str(), PROPERTIES, "PropertiesChanged", &body)
            .await;
    }

    async fn signal<B>(&self, path: &str, interface: &str, name: &str, body: &B)
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        self.conn
            .emit_signal(None::<&str>, path, interface, name, body)
            .await
            .expect("emit a signal");
    }

    /// The computer is about to sleep (`true`), or awake again.
    pub async fn prepare_for_sleep(&self, start: bool) {
        self.signal(PATH, MANAGER, "PrepareForSleep", &(start,))
            .await;
    }

    /// What goes wrong when session `id` is read from now on, if anything.
    pub fn trouble(&self, id: &str, what: Option<Trouble>) {
        match what {
            Some(t) => self.state().trouble.insert(id.into(), t),
            None => self.state().trouble.remove(id),
        };
    }

    /// Answer nothing (`true`), as a logind that hangs.
    pub fn silent(&self, silent: bool) {
        self.state().silent = silent;
    }

    /// How often the sessions were listed.
    pub fn listings(&self) -> u32 {
        self.state().listings
    }
}

impl Drop for FakeLogind {
    fn drop(&mut self) {
        self.task.abort();
    }
}

type Failure = (String, String);

fn fail<T>(name: &str, text: impl Into<String>) -> Result<T, Failure> {
    Err((name.into(), text.into()))
}

async fn answer(conn: &zbus::Connection, state: &Mutex<State>, m: &Message) {
    let header = m.header();
    let (Some(path), Some(member)) = (header.path(), header.member()) else {
        return;
    };
    let interface = header.interface().map(|i| i.as_str()).unwrap_or_default();
    if state.lock().unwrap().silent {
        return;
    }
    // A caller that has left meanwhile is no matter.
    let _ = match (interface, member.as_str()) {
        (MANAGER, "ListSessions") => {
            let list: Vec<_> = {
                let mut state = state.lock().unwrap();
                state.listings += 1;
                let rows = state.sessions.values();
                rows.map(|s| {
                    let path = s.path();
                    (s.id.clone(), s.uid, s.user.clone(), s.seat.clone(), path)
                })
                .collect()
            };
            conn.reply(&header, &(list,)).await
        }
        (MANAGER, "GetSession") => {
            let id: String = m.body().deserialize().expect("a session id");
            let path = {
                let state = state.lock().unwrap();
                state.sessions.get(&id).map(Session::path)
            };
            match path {
                Some(p) => conn.reply(&header, &(p,)).await,
                None => {
                    let text = format!("No session '{id}' known");
                    conn.reply_error(&header, "org.freedesktop.login1.NoSuchSession", &text)
                        .await
                }
            }
        }
        (PROPERTIES, "GetAll") => match properties(state, path.as_str()) {
            Ok(p) => conn.reply(&header, &(p,)).await,
            Err((name, text)) => conn.reply_error(&header, name.as_str(), &text).await,
        },
        (PROPERTIES, "Get") => {
            let (_, name): (String, String) = m.body().deserialize().expect("a property");
            let value = properties(state, path.as_str()).and_then(|mut p| match p.remove(&name) {
                Some(v) => Ok(v),
                None => fail("org.freedesktop.DBus.Error.UnknownProperty", name),
            });
            match value {
                Ok(v) => conn.reply(&header, &(v,)).await,
                Err((name, text)) => conn.reply_error(&header, name.as_str(), &text).await,
            }
        }
        (_, other) => {
            let name = "org.freedesktop.DBus.Error.UnknownMethod";
            conn.reply_error(&header, name, &other).await
        }
    };
}

/// The properties of the session at `path`, or the error its read gives.
fn properties(state: &Mutex<State>, path: &str) -> Result<HashMap<String, OwnedValue>, Failure> {
    let state = state.lock().unwrap();
    let Some(s) = state.sessions.values().find(|s| s.path().as_str() == path) else {
        return fail(UNKNOWN_OBJECT, format!("Unknown object '{path}'."));
    };
    let mut p: HashMap<String, OwnedValue> = s
        .properties
        .iter()
        .map(|(k, v)| (k.clone(), v.try_clone().expect("a value")))
        .collect();
    match state.trouble.get(&s.id) {
        None => {}
        Some(Trouble::Gone) => return fail(UNKNOWN_OBJECT, format!("Unknown object '{path}'.")),
        Some(Trouble::Fails(name)) => return fail(name, "as the test asked"),
        Some(Trouble::Without(name)) => {
            p.remove(*name);
        }
    }
    Ok(p)
}
