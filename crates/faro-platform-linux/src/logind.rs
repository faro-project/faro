//! The graphical sessions logind knows, read over D-Bus
//! (`org.freedesktop.login1`), never from `/run/systemd/sessions/`, whose
//! files say "This is private data. Do not parse." (LINUX.md §5.2).
//!
//! Every graphical session of class `user` gets its own agent, so the
//! service's session id is per logind session: `logind:<id>` (logind ids
//! are digits, or `c` and digits). A user with a session at the screen and
//! one over GNOME Remote Login has two.
//!
//! **Which sessions** ([`wants_agent`]): type `x11` or `wayland`, class
//! `user` (not a greeter or lock screen), not `closing` (the user logged
//! out and only lingering processes remain), not root's (GDM and SDDM
//! refuse root logins by default; whether to monitor one is open, LINUX.md
//! §21).
//!
//! **Watching** ([`Watcher`], Linux only): a thread of its own holds a
//! system-bus connection, lists the sessions, and lists them again at once
//! on every `SessionNew`, `SessionRemoved` and session `PropertiesChanged`
//! logind sends, and every few seconds in case a signal was missed. Callers
//! read the last good list without waiting on the bus.
//!
//! Two rules keep that list honest, because the launcher and the core act
//! on it at once (a session missing from it has its agent stopped):
//!
//! * **All or nothing.** Only a session logind says it no longer has is
//!   left out. Any other failure, a missing answer included, fails the
//!   whole listing: the list becomes `None` ("not known", never "nobody is
//!   logged in") and the connection is made anew.
//! * **Signals are always read.** `zbus` reads a connection with one task,
//!   which waits when a subscriber's queue (64 messages) is full. Then
//!   replies are not read either. Any member can make logind send signals
//!   quickly (their own session's `SetLockedHint`), so a task of its own
//!   takes them off the queues and only notes that there was one.

/// One logind session, with the properties Faro reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogindSession {
    /// logind's session id (`2`, `c1`).
    pub id: String,
    pub uid: u32,
    /// The account's short name.
    pub user: String,
    /// `x11`, `wayland`, `tty`, `unspecified`.
    pub kind: String,
    /// `user`, `greeter`, `lock-screen`, `background`.
    pub class: String,
    /// `online`, `active`, `closing`.
    pub state: String,
    /// At the screen on its seat.
    pub active: bool,
    /// Over the network (GNOME Remote Login, xrdp).
    pub remote: bool,
    /// The desktop the display manager started (`gnome`, `KDE`, `ubuntu`).
    pub desktop: String,
    /// The X display (`:0`), also set for Xwayland sessions on some setups.
    pub display: String,
    /// The seat (`seat0`), empty for a session without one.
    pub seat: String,
    /// The session's leader process (the display manager's helper).
    pub leader: u32,
    /// `LockedHint`, where the desktop sets it (LINUX.md §7.3).
    pub locked: bool,
}

impl LogindSession {
    /// The service's session id for this session.
    pub fn service_id(&self) -> String {
        format!("logind:{}", self.id)
    }

    /// The account name to label events with (§3.6), or `uid:<uid>`.
    pub fn account(&self) -> String {
        if self.user.trim().is_empty() {
            format!("uid:{}", self.uid)
        } else {
            self.user.clone()
        }
    }
}

/// Whether a logind session id is one Faro accepts: what logind makes
/// (ASCII letters and digits), so that `logind:<id>` is a valid IPC session
/// id and a path component.
pub fn valid_session_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 32 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Parses the service's session id (`logind:<id>`) back to logind's.
pub fn parse_service_id(s: &str) -> Option<&str> {
    s.strip_prefix("logind:").filter(|id| valid_session_id(id))
}

/// Whether a session gets an agent. See the module docs.
///
/// Spike L16 (not run): logind lists every graphical session, including
/// one behind a user switch and a remote one (GNOME Remote Login, xrdp),
/// with the right `Type`, `Class`, `Active` and `Remote`. A remote session
/// gets an agent like a local one; what capture works there is L16's
/// other question.
pub fn wants_agent(s: &LogindSession) -> bool {
    matches!(s.kind.as_str(), "x11" | "wayland")
        && s.class == "user"
        && s.state != "closing"
        && s.uid != 0
        && valid_session_id(&s.id)
}

/// The sessions that get an agent, ordered by id so the list is stable.
pub fn graphical_sessions(all: &[LogindSession]) -> Vec<LogindSession> {
    let mut out: Vec<LogindSession> = all.iter().filter(|s| wants_agent(s)).cloned().collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

#[cfg(target_os = "linux")]
pub use imp::{list_sessions, WatchOptions, Watcher};

#[cfg(target_os = "linux")]
mod imp {
    use super::LogindSession;
    use futures_util::StreamExt as _;
    use std::collections::HashMap;
    use std::future::Future;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;
    use tokio::sync::{watch, Notify};
    use zbus::zvariant::{OwnedObjectPath, OwnedValue};

    const LOGIND: &str = "org.freedesktop.login1";
    const LOGIND_PATH: &str = "/org/freedesktop/login1";
    const MANAGER_INTERFACE: &str = "org.freedesktop.login1.Manager";
    const SESSION_INTERFACE: &str = "org.freedesktop.login1.Session";
    const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";

    /// Where a [`Watcher`] finds logind and how often it looks. The default
    /// is what the service uses; tests shorten it.
    #[derive(Debug, Clone)]
    pub struct WatchOptions {
        /// The bus logind is on; the system bus when `None`.
        pub address: Option<String>,
        /// How often the list is read again when no signal says it changed.
        pub relist: Duration,
        /// After a failure, how long before connecting again.
        pub reconnect: Duration,
        /// Signals in a burst (a login sends several) are answered by one
        /// listing after this pause.
        pub debounce: Duration,
        /// How long connecting, or one listing, may take. After that the
        /// list counts as not known.
        pub timeout: Duration,
    }

    impl Default for WatchOptions {
        fn default() -> Self {
            WatchOptions {
                address: None,
                relist: Duration::from_secs(5),
                reconnect: Duration::from_secs(5),
                debounce: Duration::from_millis(200),
                timeout: Duration::from_secs(5),
            }
        }
    }

    /// `(id, uid, user, seat, object path)`, as `ListSessions` gives it.
    type Listed = (String, u32, String, String, OwnedObjectPath);

    /// Every session logind has, with its properties. A session that ends
    /// between the listing and the property read is left out; any other
    /// failure is an error, never a shorter list.
    pub async fn list_sessions(conn: &zbus::Connection) -> zbus::Result<Vec<LogindSession>> {
        let reply = conn
            .call_method(
                Some(LOGIND),
                LOGIND_PATH,
                Some(MANAGER_INTERFACE),
                "ListSessions",
                &(),
            )
            .await?;
        let listed: Vec<Listed> = reply.body().deserialize()?;
        let mut out = Vec::new();
        for (id, uid, user, seat, path) in listed {
            let read = conn
                .call_method(
                    Some(LOGIND),
                    &path,
                    Some(PROPERTIES_INTERFACE),
                    "GetAll",
                    &(SESSION_INTERFACE,),
                )
                .await;
            let reply = match read {
                Ok(r) => r,
                Err(e) if session_ended(&e) => {
                    tracing::debug!(session = %id, error = %e, "a session ended while being read");
                    continue;
                }
                Err(e) => return Err(e),
            };
            let properties: HashMap<String, OwnedValue> = reply.body().deserialize()?;
            out.push(from_properties(id, uid, user, seat, &properties)?);
        }
        Ok(out)
    }

    /// Whether logind says it has no such session (any more).
    fn session_ended(e: &zbus::Error) -> bool {
        matches!(e, zbus::Error::MethodError(name, _, _) if matches!(
            name.as_str(),
            "org.freedesktop.DBus.Error.UnknownObject" | "org.freedesktop.login1.NoSuchSession"
        ))
    }

    fn from_properties(
        id: String,
        uid: u32,
        user: String,
        seat: String,
        p: &HashMap<String, OwnedValue>,
    ) -> zbus::Result<LogindSession> {
        let s = |k: &str| {
            p.get(k)
                .and_then(|v| String::try_from(v.try_clone().ok()?).ok())
        };
        let b = |k: &str| {
            p.get(k)
                .and_then(|v| bool::try_from(v).ok())
                .unwrap_or(false)
        };
        let u = |k: &str| p.get(k).and_then(|v| u32::try_from(v).ok()).unwrap_or(0);
        // Whether the session is monitored rests on these: without them
        // it isn't known.
        let required = |k: &str| {
            s(k).ok_or_else(|| zbus::Error::Failure(format!("logind gave no {k} for session {id}")))
        };
        Ok(LogindSession {
            kind: required("Type")?,
            class: required("Class")?,
            state: s("State").unwrap_or_default(),
            active: b("Active"),
            remote: b("Remote"),
            desktop: s("Desktop").unwrap_or_default(),
            display: s("Display").unwrap_or_default(),
            leader: u("Leader"),
            locked: b("LockedHint"),
            seat,
            id,
            uid,
            user,
        })
    }

    /// The last good session list, kept up to date by a thread of its own.
    /// See the module docs.
    #[derive(Clone)]
    pub struct Watcher {
        last: Arc<Mutex<Option<Vec<LogindSession>>>>,
        changes: watch::Receiver<u64>,
    }

    impl Watcher {
        /// Start watching the system's logind. The first list arrives
        /// shortly after; until then [`Watcher::sessions`] is `None`.
        pub fn spawn() -> std::io::Result<Watcher> {
            Self::spawn_with(WatchOptions::default())
        }

        /// As [`Watcher::spawn`], with these options. It watches until the
        /// last clone and every [`Watcher::changes`] is dropped.
        pub fn spawn_with(options: WatchOptions) -> std::io::Result<Watcher> {
            let last: Arc<Mutex<Option<Vec<LogindSession>>>> = Arc::default();
            let (tx, changes) = watch::channel(0u64);
            let shared = last.clone();
            std::thread::Builder::new()
                .name("faro-logind".into())
                .spawn(move || {
                    let rt = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt,
                        Err(e) => {
                            tracing::error!(error = %e, "cannot start the logind watcher");
                            return;
                        }
                    };
                    rt.block_on(async {
                        tokio::select! {
                            _ = watch_forever(&options, &shared, &tx) => {}
                            _ = tx.closed() => {}
                        }
                    });
                })?;
            Ok(Watcher { last, changes })
        }

        /// Every session logind had at the last good listing, or `None`
        /// if none has succeeded yet or the last one failed.
        pub fn sessions(&self) -> Option<Vec<LogindSession>> {
            self.last
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        /// Changes each time a listing differs from the one before.
        pub fn changes(&self) -> watch::Receiver<u64> {
            self.changes.clone()
        }
    }

    async fn watch_forever(
        options: &WatchOptions,
        last: &Mutex<Option<Vec<LogindSession>>>,
        tx: &watch::Sender<u64>,
    ) {
        loop {
            let Err(e) = watch_once(options, last, tx).await;
            tracing::warn!(error = %e, "cannot read logind's sessions; connecting again");
            // Not knowing is not "nobody is logged in": callers keep their
            // last good list while this is `None`.
            *last.lock().unwrap_or_else(PoisonError::into_inner) = None;
            tokio::time::sleep(options.reconnect).await;
        }
    }

    /// `work`, or an error once it has taken `limit`.
    async fn within<T>(
        limit: Duration,
        work: impl Future<Output = zbus::Result<T>>,
    ) -> zbus::Result<T> {
        tokio::time::timeout(limit, work)
            .await
            .unwrap_or_else(|_| Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into()))
    }

    /// A connection to logind's bus with every signal the list depends on:
    /// all of the manager's (`SessionNew`, `SessionRemoved`, ...) and every
    /// change of a session's properties.
    async fn connect(
        options: &WatchOptions,
    ) -> zbus::Result<(zbus::Connection, [zbus::MessageStream; 2])> {
        let conn = match &options.address {
            Some(a) => zbus::connection::Builder::address(a.as_str())?,
            None => zbus::connection::Builder::system()?,
        }
        .method_timeout(options.timeout)
        .build()
        .await?;
        let manager = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(LOGIND)?
            .interface(MANAGER_INTERFACE)?
            .build();
        let properties = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(LOGIND)?
            .interface(PROPERTIES_INTERFACE)?
            .member("PropertiesChanged")?
            .add_arg(SESSION_INTERFACE)?
            .build();
        let signals = [
            zbus::MessageStream::for_match_rule(manager, &conn, None).await?,
            zbus::MessageStream::for_match_rule(properties, &conn, None).await?,
        ];
        Ok((conn, signals))
    }

    /// Take every signal off its queue as it comes and note in `news` that
    /// there was one. Returns when the bus is gone.
    async fn drain([mut a, mut b]: [zbus::MessageStream; 2], news: Arc<Notify>) {
        loop {
            let signal = tokio::select! {
                m = a.next() => m,
                m = b.next() => m,
            };
            match signal {
                Some(Ok(_)) => news.notify_one(),
                Some(Err(_)) | None => return,
            }
        }
    }

    /// Stops the task when dropped.
    struct Task(tokio::task::JoinHandle<()>);

    impl Drop for Task {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    async fn watch_once(
        options: &WatchOptions,
        last: &Mutex<Option<Vec<LogindSession>>>,
        tx: &watch::Sender<u64>,
    ) -> zbus::Result<std::convert::Infallible> {
        let (conn, signals) = within(options.timeout, connect(options)).await?;
        let news = Arc::new(Notify::new());
        let mut draining = Task(tokio::spawn(drain(signals, news.clone())));
        loop {
            let list = within(options.timeout, list_sessions(&conn)).await?;
            let changed = {
                let mut l = last.lock().unwrap_or_else(PoisonError::into_inner);
                let changed = l.as_ref() != Some(&list);
                *l = Some(list);
                changed
            };
            if changed {
                tx.send_modify(|n| *n = n.wrapping_add(1));
            }
            tokio::select! {
                // Also one that came during the listing: it may have come
                // after what the listing read.
                _ = news.notified() => tokio::time::sleep(options.debounce).await,
                _ = &mut draining.0 => {
                    return Err(zbus::Error::Failure("the bus closed the connection".into()));
                }
                _ = tokio::time::sleep(options.relist) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(
        id: &str,
        uid: u32,
        user: &str,
        kind: &str,
        class: &str,
        state: &str,
    ) -> LogindSession {
        LogindSession {
            id: id.into(),
            uid,
            user: user.into(),
            kind: kind.into(),
            class: class.into(),
            state: state.into(),
            active: state == "active",
            ..Default::default()
        }
    }

    /// The rules the file-parsing code had, now per session rather than
    /// grouped by uid.
    #[test]
    fn graphical_user_sessions_each_get_an_agent() {
        let all = [
            session("2", 1000, "alex", "wayland", "user", "active"),
            session("3", 1000, "alex", "tty", "user", "online"),
            session("c1", 1000, "alex", "x11", "user", "online"),
            session("4", 1001, "guest", "x11", "user", "online"),
            session("c2", 120, "gdm", "wayland", "greeter", "online"),
            session("5", 1002, "sam", "x11", "user", "closing"),
            session("6", 0, "root", "x11", "user", "active"),
            session("7", 1003, "kim", "mir", "user", "active"),
            session("../8", 1004, "eve", "x11", "user", "active"),
        ];
        let got = graphical_sessions(&all);
        let ids: Vec<_> = got.iter().map(LogindSession::service_id).collect();
        // Both of alex's graphical sessions: one agent per session.
        assert_eq!(ids, ["logind:2", "logind:4", "logind:c1"]);
        assert!(got[0].active && !got[1].active);
        assert_eq!(got[1].account(), "guest");
    }

    #[test]
    fn service_ids_round_trip_and_reject_odd_ids() {
        assert_eq!(parse_service_id("logind:c12"), Some("c12"));
        assert_eq!(parse_service_id("logind:"), None);
        assert_eq!(parse_service_id("logind:1/2"), None);
        assert_eq!(parse_service_id("uid:1000"), None);
        assert_eq!(
            session("", 1000, "", "x11", "user", "online").account(),
            "uid:1000"
        );
    }
}
