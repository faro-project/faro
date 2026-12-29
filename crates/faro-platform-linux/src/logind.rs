//! The graphical sessions logind knows, read over D-Bus
//! (`org.freedesktop.login1`), never from `/run/systemd/sessions/`, whose
//! files say "This is private data. Do not parse." (LINUX.md §5.2).
//!
//! Every graphical session of class `user` gets its own agent, so the
//! service's session id is per logind session: `logind:<id>` (logind ids
//! are digits, or `c` and digits). A user with a session at the screen and
//! one over GNOME Remote Login has two.
//!
//! **Which sessions.** logind says a session's type and class, and that is
//! enough for the usual one: type `x11` or `wayland`, class `user`, not
//! root's. It gets an agent ([`wants_agent`]). But logind only repeats what
//! the login program said, so a session on a seat with any other type or
//! class, and every session of root's, is looked into ([`needs_a_look`]):
//! if a display server runs in it ([`crate::display_server`]), someone has a
//! desktop there, whatever it is called.
//!
//! | A session | with a display server | without |
//! |---|---|---|
//! | from a text console (`startx`, `sway`), or of an odd type or class | an agent, for the kind that was found | nothing: a text console is a known gap |
//! | root's | no agent, but listed ([`must_be_reported`]), so that `unmonitored_user_session` is raised | nothing |
//!
//! Never: a greeter or lock screen (except one that belongs to a person's
//! account: nobody's login screen runs as them), and a session that is
//! `closing` (the user logged out and only lingering processes remain). A
//! session without a seat goes by logind's word alone.
//!
//! GNOME and Plasma may run their compositor in the user's own systemd
//! manager, which all of the user's sessions share. Such a display server is
//! put down to a session only when no ordinary graphical session of the same
//! user explains it ([`attach_display_servers`]).
//!
//! **The list never waits for that search.** How long it takes depends on how
//! many files the member's own programs have open, so it runs on a thread of
//! its own, one search at a time. A list is published as soon as logind has
//! answered, with what the last search found, and again when a search finds
//! something else. [`LogindSession::search`] says how it went. A session with
//! more open than the search reads, or whose search doesn't come back, is
//! never taken for one with nothing in it ([`Search::CutShort`]): allies are
//! told that the session isn't monitored, whether or not an agent answers
//! there, since the desktop in use may be another than the one that was found.
//!
//! **Watching** ([`Watcher`], Linux only): a thread of its own holds a
//! system-bus connection, lists the sessions, and lists them again at once
//! on every `SessionNew`, `SessionRemoved` and session `PropertiesChanged`
//! logind sends, and every few seconds in case a signal was missed. Callers
//! read the last good list without waiting on the bus.
//!
//! Two more rules keep that list honest, because the launcher and the core act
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

use crate::display_server::{DisplayServer, Finding, Home};
use std::collections::BTreeMap;

/// How the search for a display server in a session went.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Search {
    /// logind's word is enough, or the session has ended.
    #[default]
    NotNeeded,
    /// It hasn't been searched yet: a new session, for a moment.
    Waiting,
    /// [`LogindSession::display_server`] is what there is.
    Done,
    /// Not all of it could be looked through: there may be more than
    /// [`LogindSession::display_server`] says.
    CutShort,
}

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
    /// The display server found running in it, for a session logind's
    /// words don't settle ([`needs_a_look`]). `None` for the usual
    /// graphical session, where nobody looked.
    pub display_server: Option<DisplayServer>,
    pub search: Search,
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

/// logind's words are enough: an ordinary user's graphical session.
///
/// Spike L16: logind lists every graphical session, also one behind a user
/// switch (seen with systemd 255), and a remote one (GNOME Remote Login,
/// xrdp; not run), with the right `Type`, `Class`, `Active` and `Remote`. A
/// remote session gets an agent like a local one; what capture works there
/// is L16's other question.
fn plainly_graphical(s: &LogindSession) -> bool {
    matches!(s.kind.as_str(), "x11" | "wayland") && s.class == "user" && s.uid != 0
}

/// Whether `uid` is a person's account, not a system one and not one of
/// systemd's temporary ones (61184 to 65519, or GDM's 60578 to 60705 for its
/// login screens). 1000 is where every supported distribution starts;
/// systemd's managed homes end at 60513, and accounts from a directory are
/// far above.
fn is_a_person(uid: u32) -> bool {
    matches!(uid, 1000..=60513 | 65536..)
}

fn has_ended(s: &LogindSession) -> bool {
    s.state == "closing" || !valid_session_id(&s.id)
}

/// Whether only what runs in the session tells if it is graphical. See the
/// module docs.
pub fn needs_a_look(s: &LogindSession) -> bool {
    let login_screen = matches!(s.class.as_str(), "greeter" | "lock-screen");
    !has_ended(s)
        && !s.seat.is_empty()
        && !plainly_graphical(s)
        && (!login_screen || is_a_person(s.uid))
}

/// Whether a session gets an agent. See the module docs.
pub fn wants_agent(s: &LogindSession) -> bool {
    !has_ended(s) && s.uid != 0 && (plainly_graphical(s) || s.display_server.is_some())
}

/// Whether someone has a desktop in the session, or may have, so that allies
/// are told if no agent answers there: every session that gets an agent,
/// root's, and one that couldn't be searched to the end.
pub fn must_be_reported(s: &LogindSession) -> bool {
    wants_agent(s)
        || (!has_ended(s) && (s.display_server.is_some() || s.search == Search::CutShort))
}

/// The sessions `keep` picks, ordered by id so the list is stable, each with
/// the type of the display server found in it.
fn pick(all: &[LogindSession], keep: fn(&LogindSession) -> bool) -> Vec<LogindSession> {
    let mut out: Vec<LogindSession> = all.iter().filter(|s| keep(s)).cloned().collect();
    for s in &mut out {
        if let Some(d) = &s.display_server {
            s.kind = d.kind.session_type().to_owned();
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// The sessions that get an agent. `kind` is `x11` or `wayland` for each,
/// also where logind says something else.
pub fn graphical_sessions(all: &[LogindSession]) -> Vec<LogindSession> {
    pick(all, wants_agent)
}

/// The sessions that must have an agent or be reported
/// ([`must_be_reported`]): [`graphical_sessions`], root's and those that
/// couldn't be searched.
pub fn reported_sessions(all: &[LogindSession]) -> Vec<LogindSession> {
    pick(all, must_be_reported)
}

/// Put what was found down to the sessions it belongs to: each display
/// server, and each search that was cut short. A session whose control group
/// isn't in `found` hasn't been searched yet.
///
/// What is in a session's own control group is that session's. What is in
/// the user's systemd manager could be any of theirs: an ordinary graphical
/// session explains it; otherwise it goes to one of those that
/// [`needs_a_look`] and has no display server of its own: the one it was put
/// down to in `before` (the last list), so that switching between two text
/// consoles doesn't move it, else the one at the screen, else the first.
pub fn attach_display_servers(
    all: &mut [LogindSession],
    found: &BTreeMap<Home, Finding>,
    before: &[LogindSession],
) {
    for s in all.iter_mut().filter(|s| needs_a_look(s)) {
        let finding = found.get(&home(s));
        s.display_server = finding.and_then(|f| f.server.clone());
        s.search = match finding {
            None => Search::Waiting,
            Some(f) if f.cut_short => Search::CutShort,
            Some(_) => Search::Done,
        };
    }
    for (home, finding) in found {
        let Home::Manager { uid } = home else {
            continue;
        };
        if (finding.server.is_none() && !finding.cut_short)
            || all
                .iter()
                .any(|s| s.uid == *uid && plainly_graphical(s) && !has_ended(s))
        {
            continue;
        }
        let had_it = |s: &LogindSession| {
            let Some(server) = &finding.server else {
                return false;
            };
            before.iter().any(|b| {
                b.id == s.id
                    && b.display_server
                        .as_ref()
                        .is_some_and(|d| (d.pid, d.started) == (server.pid, server.started))
            })
        };
        let theirs = all.iter_mut().filter(|s| s.uid == *uid && needs_a_look(s));
        let Some(s) = theirs.min_by_key(|s| (s.display_server.is_some(), !had_it(s), !s.active))
        else {
            continue;
        };
        if s.display_server.is_none() {
            s.display_server.clone_from(&finding.server);
        }
        if finding.cut_short {
            s.search = Search::CutShort;
        }
    }
}

/// The session's own control group.
fn home(s: &LogindSession) -> Home {
    Home::Session {
        uid: s.uid,
        id: s.id.clone(),
    }
}

#[cfg(target_os = "linux")]
pub use imp::{list_sessions, WatchOptions, Watcher};

#[cfg(target_os = "linux")]
mod imp {
    use super::{attach_display_servers, needs_a_look, LogindSession, Search};
    use crate::display_server::{Finding, Home, Proc};
    use futures_util::StreamExt as _;
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::future::Future;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;
    use tokio::sync::{watch, Notify};
    use tokio::task::JoinHandle;
    use tokio::time::Instant;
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
        /// Where to look for display servers: `/proc`.
        pub proc: Proc,
        /// A search for display servers that takes longer than this counts
        /// as cut short in every session, until it comes back.
        pub search_overdue: Duration,
    }

    impl Default for WatchOptions {
        fn default() -> Self {
            WatchOptions {
                address: None,
                relist: Duration::from_secs(5),
                reconnect: Duration::from_secs(5),
                debounce: Duration::from_millis(200),
                timeout: Duration::from_secs(5),
                proc: Proc::default(),
                search_overdue: Duration::from_secs(60),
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
            display_server: None,
            search: Search::NotNeeded,
        })
    }

    type Findings = BTreeMap<Home, Finding>;

    /// The search for display servers, on a thread of its own so that no
    /// list waits for it (see the module docs), and what the last one found.
    #[derive(Default)]
    struct Searching {
        found: Findings,
        /// The sessions as last published.
        before: Vec<LogindSession>,
        running: Option<Running>,
        /// Where to look next, and from when on that may start.
        next: Option<BTreeSet<Home>>,
        not_before: Option<Instant>,
    }

    struct Running {
        started: Instant,
        homes: BTreeSet<Home>,
        work: JoinHandle<Findings>,
    }

    impl Searching {
        /// Look into those of `list` that [`needs_a_look`], once the
        /// search that runs now is done.
        fn ask(&mut self, list: &[LogindSession]) {
            let homes: BTreeSet<Home> = list
                .iter()
                .filter(|s| needs_a_look(s))
                .flat_map(|s| [super::home(s), Home::Manager { uid: s.uid }])
                .collect();
            self.found.retain(|home, _| homes.contains(home));
            self.next = (!homes.is_empty()).then_some(homes);
        }

        /// Start the search that was asked for when it may, and return when
        /// one has come back. Can be dropped and called again at any time.
        async fn come_back(&mut self, proc: &Proc) {
            /// The longest pause between two searches.
            const LONGEST_REST: Duration = Duration::from_secs(10);
            if self.running.is_none() {
                if self.next.is_none() {
                    return std::future::pending().await;
                }
                if let Some(t) = self.not_before {
                    tokio::time::sleep_until(t).await;
                }
                let homes = self.next.take().unwrap_or_default();
                let (there, known, proc) = (homes.clone(), self.found.clone(), proc.clone());
                self.running = Some(Running {
                    started: Instant::now(),
                    homes,
                    work: tokio::task::spawn_blocking(move || look_into(&there, &known, &proc)),
                });
            }
            let Some(running) = &mut self.running else {
                return;
            };
            match (&mut running.work).await {
                Ok(found) => self.found = found,
                Err(e) => {
                    tracing::error!(error = %e, "the search for display servers failed");
                    for home in std::mem::take(&mut running.homes) {
                        self.found.entry(home).or_default().cut_short = true;
                    }
                }
            }
            // A member who makes the search long must not keep a processor
            // busy with it.
            let rest = (running.started.elapsed() * 4).min(LONGEST_REST);
            self.not_before = Some(Instant::now() + rest);
            self.running = None;
        }

        /// Add what the last search found to `list`.
        fn attach(&mut self, list: &mut [LogindSession], overdue: Duration) {
            attach_display_servers(list, &self.found, &self.before);
            // One that is done isn't overdue: its answer waits to be taken,
            // which nobody does while the bus is away.
            if matches!(&self.running, Some(r) if r.started.elapsed() > overdue && !r.work.is_finished())
            {
                for s in list.iter_mut().filter(|s| needs_a_look(s)) {
                    s.search = Search::CutShort;
                }
            }
            for s in list.iter().filter(|s| s.search == Search::CutShort) {
                let known = self.before.iter().find(|b| b.id == s.id);
                if known.is_none_or(|b| b.search != Search::CutShort) {
                    tracing::warn!(session = %s.id, "a session could not be searched for a display server to the end; it counts as not monitored");
                }
            }
            self.before = list.to_vec();
        }
    }

    /// Look for display servers in `homes`. `known` is what the last search
    /// found.
    fn look_into(homes: &BTreeSet<Home>, known: &Findings, proc: &Proc) -> Findings {
        let mut found = proc.display_servers(homes);
        for (home, finding) in &mut found {
            // One that was there and still runs is still there, though this
            // look missed its socket or didn't get as far: the launcher
            // stops the agent of a session that is no longer graphical.
            if finding.server.is_some() && !finding.cut_short {
                continue;
            }
            let before = known.get(home).and_then(|f| f.server.as_ref());
            if let Some(d) = before.filter(|d| proc.still_runs(d, home)) {
                finding.server = Some(d.clone());
            }
        }
        found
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

        /// Changes each time the list differs from the one before.
        pub fn changes(&self) -> watch::Receiver<u64> {
            self.changes.clone()
        }
    }

    async fn watch_forever(
        options: &WatchOptions,
        last: &Mutex<Option<Vec<LogindSession>>>,
        tx: &watch::Sender<u64>,
    ) {
        let mut searching = Searching::default();
        loop {
            let Err(e) = watch_once(options, last, tx, &mut searching).await;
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
        searching: &mut Searching,
    ) -> zbus::Result<std::convert::Infallible> {
        let (conn, signals) = within(options.timeout, connect(options)).await?;
        let news = Arc::new(Notify::new());
        let mut draining = Task(tokio::spawn(drain(signals, news.clone())));
        loop {
            let listed = within(options.timeout, list_sessions(&conn)).await?;
            searching.ask(&listed);
            let relist = Instant::now() + options.relist;
            loop {
                let mut list = listed.clone();
                searching.attach(&mut list, options.search_overdue);
                publish(list, last, tx);
                tokio::select! {
                    // Also one that came during the listing: it may have
                    // come after what the listing read.
                    _ = news.notified() => {
                        tokio::time::sleep(options.debounce).await;
                        break;
                    }
                    _ = &mut draining.0 => {
                        let why = "the bus closed the connection";
                        return Err(zbus::Error::Failure(why.into()));
                    }
                    _ = tokio::time::sleep_until(relist) => break,
                    // The same sessions, and perhaps more known about them.
                    _ = searching.come_back(&options.proc) => {}
                }
            }
        }
    }

    fn publish(
        list: Vec<LogindSession>,
        last: &Mutex<Option<Vec<LogindSession>>>,
        tx: &watch::Sender<u64>,
    ) {
        let changed = {
            let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
            let changed = last.as_ref() != Some(&list);
            *last = Some(list);
            changed
        };
        if changed {
            tx.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// While the bus is away nobody takes a search's answer. One that
        /// has it ready by the time the bus is back isn't overdue, however
        /// long ago it began.
        #[tokio::test]
        async fn a_search_that_is_done_is_never_overdue() {
            let mut list = [LogindSession {
                id: "3".into(),
                uid: 1000,
                kind: "tty".into(),
                class: "user".into(),
                state: "online".into(),
                seat: "seat0".into(),
                ..Default::default()
            }];
            let (finish, wait) = std::sync::mpsc::channel::<()>();
            let mut searching = Searching {
                running: Some(Running {
                    started: Instant::now(),
                    homes: BTreeSet::new(),
                    work: tokio::task::spawn_blocking(move || {
                        let _ = wait.recv();
                        Findings::new()
                    }),
                }),
                ..Default::default()
            };
            searching.attach(&mut list, Duration::ZERO);
            assert_eq!(list[0].search, Search::CutShort);

            drop(finish);
            while !matches!(&searching.running, Some(r) if r.work.is_finished()) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            searching.attach(&mut list, Duration::ZERO);
            assert_eq!(list[0].search, Search::Waiting);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display_server::DisplayKind;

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

    fn on_seat(mut s: LogindSession) -> LogindSession {
        s.seat = "seat0".into();
        s
    }

    fn server(pid: u32, kind: DisplayKind) -> DisplayServer {
        DisplayServer {
            pid,
            uid: 1000,
            started: u64::from(pid),
            kind,
            address: ":1".into(),
        }
    }

    fn found(server: DisplayServer) -> Finding {
        Finding {
            server: Some(server),
            cut_short: false,
        }
    }

    /// Which sessions are looked into, and what each becomes when a display
    /// server is found there.
    #[test]
    fn sessions_logind_does_not_call_graphical() {
        let tty = session("3", 1000, "alex", "tty", "user", "active");
        assert!(!needs_a_look(&tty), "no seat: over SSH");
        // (session, looked into, gets an agent, is reported)
        for (s, look, agent, report) in [
            (tty, true, true, true),
            (
                session("3", 1000, "alex", "wayland", "user", "active"),
                false,
                true,
                true,
            ),
            // Odd words for a member's own desktop.
            (
                session("3", 1000, "alex", "mir", "user", "online"),
                true,
                true,
                true,
            ),
            (
                session("3", 1000, "alex", "x11", "background", "online"),
                true,
                true,
                true,
            ),
            (
                session("3", 1000, "alex", "wayland", "greeter", "active"),
                true,
                true,
                true,
            ),
            (
                session("3", 1000, "alex", "tty", "user", "closing"),
                false,
                false,
                false,
            ),
            // Root's: never an agent.
            (
                session("3", 0, "root", "tty", "user", "active"),
                true,
                false,
                true,
            ),
            (
                session("3", 0, "root", "x11", "user-early", "active"),
                true,
                false,
                true,
            ),
            // Real login screens: GDM's, its newer temporary accounts', SDDM's.
            (
                session("c1", 120, "gdm", "wayland", "greeter", "active"),
                false,
                false,
                false,
            ),
            (
                session("c1", 60578, "gdm-greeter", "wayland", "greeter", "active"),
                false,
                false,
                false,
            ),
            (
                session("c1", 989, "sddm", "x11", "lock-screen", "active"),
                false,
                false,
                false,
            ),
        ] {
            let mut all = [on_seat(s)];
            assert_eq!(needs_a_look(&all[0]), look, "{all:?}");
            if look {
                assert!(!must_be_reported(&all[0]), "nothing found: {all:?}");
            }
            let found = BTreeMap::from([(home(&all[0]), found(server(77, DisplayKind::X11)))]);
            attach_display_servers(&mut all, &found, &[]);
            assert_eq!(all[0].display_server.is_some(), look, "{all:?}");
            assert_eq!(
                graphical_sessions(&all).len(),
                usize::from(agent),
                "{all:?}"
            );
            assert_eq!(
                reported_sessions(&all).len(),
                usize::from(report),
                "{all:?}"
            );
            if look && agent {
                assert_eq!(graphical_sessions(&all)[0].kind, "x11");
            }
        }
    }

    /// A compositor in the user's systemd manager belongs to one of the
    /// user's sessions, and stays with it.
    #[test]
    fn a_compositor_in_the_users_manager_goes_to_one_session() {
        let found = BTreeMap::from([(
            Home::Manager { uid: 1000 },
            found(server(77, DisplayKind::Wayland)),
        )]);
        let with = |all: &[LogindSession]| -> Vec<String> {
            let mut ids = Vec::new();
            for s in all {
                if s.display_server.is_some() {
                    ids.push(s.id.clone());
                }
            }
            ids
        };
        let mut all = [
            on_seat(session("3", 1000, "alex", "tty", "user", "online")),
            on_seat(session("4", 1000, "alex", "tty", "user", "active")),
            on_seat(session("5", 1001, "bea", "tty", "user", "online")),
        ];
        attach_display_servers(&mut all, &found, &[]);
        assert_eq!(with(&all), ["4"], "the one at the screen");
        assert_eq!(graphical_sessions(&all)[0].kind, "wayland");
        // alex goes to the other console.
        let before = all.clone();
        for s in &mut all {
            s.active = s.id == "3";
            s.display_server = None;
        }
        attach_display_servers(&mut all, &found, &before);
        assert_eq!(with(&all), ["4"], "still the same");
        // An ordinary graphical session explains it.
        let mut all = [
            on_seat(session("2", 1000, "alex", "wayland", "user", "online")),
            on_seat(session("4", 1000, "alex", "tty", "user", "active")),
        ];
        attach_display_servers(&mut all, &found, &[]);
        assert_eq!(with(&all), Vec::<String>::new());
    }

    /// A session that couldn't be searched is not one with nothing in it.
    #[test]
    fn a_search_cut_short_is_reported() {
        let cut = |server: Option<DisplayServer>| Finding {
            server,
            cut_short: true,
        };
        let tty = |id: &str, active: bool| {
            let state = if active { "active" } else { "online" };
            on_seat(session(id, 1000, "alex", "tty", "user", state))
        };
        let how = |all: &[LogindSession]| -> Vec<Search> { all.iter().map(|s| s.search).collect() };
        let manager = Home::Manager { uid: 1000 };

        // Not searched yet: nothing is said about it.
        let mut all = [tty("3", true)];
        attach_display_servers(&mut all, &BTreeMap::new(), &[]);
        assert_eq!(how(&all), [Search::Waiting]);
        assert_eq!(reported_sessions(&all), []);

        // Nothing found, cut short: reported, and no agent to start.
        let nothing = BTreeMap::from([(home(&all[0]), cut(None))]);
        attach_display_servers(&mut all, &nothing, &[]);
        assert_eq!(how(&all), [Search::CutShort]);
        assert_eq!(graphical_sessions(&all), []);
        assert_eq!(reported_sessions(&all).len(), 1);

        // One found, but perhaps not the one in use: an agent, all the same.
        let one = cut(Some(server(77, DisplayKind::X11)));
        let one = BTreeMap::from([(home(&all[0]), one)]);
        attach_display_servers(&mut all, &one, &[]);
        assert_eq!(how(&all), [Search::CutShort]);
        assert_eq!(graphical_sessions(&all).len(), 1);

        // In the user's manager: the session at the screen answers for it,
        // unless an ordinary graphical session does.
        let done = |s: &LogindSession| (home(s), Finding::default());
        let mut all = [tty("3", false), tty("4", true)];
        let mut found = BTreeMap::from([done(&all[0]), done(&all[1]), (manager, cut(None))]);
        attach_display_servers(&mut all, &found, &[]);
        assert_eq!(how(&all), [Search::Done, Search::CutShort]);
        let ordinary = on_seat(session("2", 1000, "alex", "x11", "user", "online"));
        let mut all = [ordinary, tty("4", true)];
        found.insert(home(&all[1]), Finding::default());
        attach_display_servers(&mut all, &found, &[]);
        assert_eq!(how(&all), [Search::NotNeeded, Search::Done]);
    }
}
