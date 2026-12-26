//! The questions themselves: logind on the system bus, the desktop on the
//! session bus, each on its own, again and again.

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::StreamExt as _;
use tokio::sync::watch;
use tokio::time::timeout;
use zbus::export::serde::Serialize;
use zbus::names::OwnedUniqueName;
use zbus::zvariant::{DynamicType, OwnedObjectPath, OwnedValue, Type};
use zbus::{MatchRule, Message, MessageStream};

use super::state::{Board, Desktop, Options, ScreenSavers, Side};
use super::{Hints, Word, SCREEN_SAVERS};
use crate::front::{owner_of, pause};
use crate::{gnome, kde, procfs};

const LOGIND: &str = "org.freedesktop.login1";
const LOGIND_PATH: &str = "/org/freedesktop/login1";
const LOGIND_MANAGER: &str = "org.freedesktop.login1.Manager";
const LOGIND_SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const IDLE_MONITOR: &str = "org.gnome.Mutter.IdleMonitor";
const IDLE_MONITOR_PATH: &str = "/org/gnome/Mutter/IdleMonitor/Core";
const GNOME_SAVER: &str = "org.gnome.ScreenSaver";
const GNOME_SAVER_PATH: &str = "/org/gnome/ScreenSaver";

/// Ask until told to stop.
pub(super) async fn follow(
    board: Arc<Board>,
    session: String,
    options: Options,
    stopped: watch::Receiver<bool>,
) {
    tokio::join!(
        follow_logind(&board, &session, &options, stopped.clone()),
        follow_desktop(&board, &options, stopped),
    );
}

/// A connection that is kept until it fails.
struct Link {
    address: Option<String>,
    system: bool,
    conn: Option<zbus::Connection>,
}

impl Link {
    async fn get(&mut self) -> Result<zbus::Connection, String> {
        if let Some(c) = &self.conn {
            return Ok(c.clone());
        }
        let builder = match (self.address.as_deref(), self.system) {
            (Some(a), _) => zbus::connection::Builder::address(a),
            (None, true) => zbus::connection::Builder::system(),
            (None, false) => zbus::connection::Builder::session(),
        };
        let conn = match builder {
            Ok(b) => b.build().await,
            Err(e) => Err(e),
        }
        .map_err(|e| format!("cannot connect to the bus: {e}"))?;
        self.conn = Some(conn.clone());
        Ok(conn)
    }
}

/// What came of asking a program something.
enum Answer {
    Reply(Message),
    /// It has no such object, interface or method.
    Missing,
    /// It failed.
    Refused(String),
    /// Nobody has that address (any more).
    Gone,
}

/// Call a method. An error: the bus itself failed.
async fn call<B>(
    conn: &zbus::Connection,
    to: &str,
    path: &str,
    interface: &str,
    method: &str,
    body: &B,
) -> Result<Answer, String>
where
    B: Serialize + DynamicType + Sync,
{
    match conn
        .call_method(Some(to), path, Some(interface), method, body)
        .await
    {
        Ok(m) => Ok(Answer::Reply(m)),
        Err(zbus::Error::MethodError(name, _, _)) => Ok(match name.as_str() {
            gone if gnome::no_such_connection(gone) => Answer::Gone,
            "org.freedesktop.DBus.Error.UnknownMethod"
            | "org.freedesktop.DBus.Error.UnknownObject"
            | "org.freedesktop.DBus.Error.UnknownInterface" => Answer::Missing,
            other => Answer::Refused(format!("{method}: {other}")),
        }),
        Err(e) => Err(format!("{method}: {e}")),
    }
}

fn read<T>(m: &Message, what: &str) -> Result<T, String>
where
    T: for<'a> zbus::export::serde::Deserialize<'a> + Type,
{
    m.body().deserialize().map_err(|e| format!("{what}: {e}"))
}

// ---- logind ---------------------------------------------------------------

async fn follow_logind(
    board: &Board,
    session: &str,
    options: &Options,
    mut stopped: watch::Receiver<bool>,
) {
    let mut link = Link {
        address: options.system_address.clone(),
        system: true,
        conn: None,
    };
    let mut forged = Seldom::default();
    // Goes with the connection.
    let mut sleeps: Option<MessageStream> = None;
    let mut requests = board.facts.requests();
    while !*stopped.borrow() {
        let request = *requests.borrow_and_update();
        let round = async {
            if link.conn.is_none() {
                sleeps = None;
            }
            let conn = link.get().await?;
            if sleeps.is_none() {
                sleeps = Some(sleep_signals(&conn).await?);
            }
            ask_logind(&conn, session).await
        };
        let answer = tokio::select! {
            r = timeout(options.round_limit, round) => r,
            _ = stopped.wait_for(|s| *s) => return,
        };
        match answer {
            Ok(Ok(Ok(hints))) => board.hints(hints, request),
            Ok(Ok(Err(why))) => tracing::debug!(%why, "logind doesn't say"),
            // The connection failed: a new one next time.
            Ok(Err(why)) => {
                tracing::debug!(%why, "cannot ask logind");
                link.conn = None;
            }
            // It may be the connection. But one that is given up can't
            // always be had again (a bus allows an account only so many).
            Err(_) => {
                tracing::debug!("logind doesn't answer");
                if board.is_silent(Side::Logind) {
                    link.conn = None;
                }
            }
        }
        board.tick();

        let rest = tokio::time::sleep(options.poll);
        tokio::pin!(rest);
        loop {
            let signal = async {
                match sleeps.as_mut() {
                    Some(s) => s.next().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = &mut rest => break,
                Ok(()) = requests.changed() => break,
                _ = stopped.wait_for(|s| *s) => return,
                m = signal => match m {
                    Some(Ok(m)) => {
                        if let Some(conn) = &link.conn {
                            sleep_signal(board, conn, &m, options.round_limit, &mut forged).await;
                        }
                    }
                    // The connection is gone.
                    _ => {
                        sleeps = None;
                        link.conn = None;
                    }
                },
            }
        }
    }
}

async fn sleep_signals(conn: &zbus::Connection) -> Result<MessageStream, String> {
    let rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(LOGIND)
        .and_then(|b| b.path(LOGIND_PATH))
        .and_then(|b| b.interface(LOGIND_MANAGER))
        .and_then(|b| b.member("PrepareForSleep"))
        .map_err(|e| format!("match rule: {e}"))?
        .build();
    MessageStream::for_match_rule(rule, conn, None)
        .await
        .map_err(|e| format!("subscribing: {e}"))
}

/// Keeps a line that any program can cause from filling the log.
#[derive(Default)]
struct Seldom(Option<Instant>);

impl Seldom {
    const EVERY: Duration = Duration::from_secs(600);

    /// Whether to log it at `now`.
    fn say(&mut self, now: Instant) -> bool {
        let due = self.0.is_none_or(|at| now - at >= Self::EVERY);
        if due {
            self.0 = Some(now);
        }
        due
    }
}

/// A `PrepareForSleep`, if logind sent it: any program may send a signal to
/// one connection, and the match rule's sender doesn't keep that out.
async fn sleep_signal(
    board: &Board,
    conn: &zbus::Connection,
    m: &Message,
    limit: Duration,
    forged: &mut Seldom,
) {
    let Ok(start) = m.body().deserialize::<bool>() else {
        return;
    };
    let owner = async {
        let bus = zbus::fdo::DBusProxy::new(conn).await.ok()?;
        owner_of(&bus, LOGIND).await.ok().flatten()
    };
    let owner = timeout(limit, owner).await.ok().flatten();
    if owner.is_none()
        || owner.as_ref().map(|o| o.as_str()) != m.header().sender().map(|s| s.as_str())
    {
        if forged.say(Instant::now()) {
            tracing::warn!("a PrepareForSleep that logind didn't send (more are not logged)");
        }
        return;
    }
    tracing::debug!(start, "logind: PrepareForSleep");
    board.prepare_for_sleep(start);
}

/// The session's hints, all of them or none. The outer error: the bus.
async fn ask_logind(
    conn: &zbus::Connection,
    session: &str,
) -> Result<Result<Hints, String>, String> {
    let reply = |answer: Answer| match answer {
        Answer::Reply(m) => Ok(m),
        Answer::Missing => Err("logind has no such object or method".to_owned()),
        Answer::Refused(why) => Err(why),
        Answer::Gone => Err("logind is not on the bus".to_owned()),
    };
    let found = call(
        conn,
        LOGIND,
        LOGIND_PATH,
        LOGIND_MANAGER,
        "GetSession",
        &(session,),
    )
    .await?;
    let path = match reply(found).and_then(|m| read::<OwnedObjectPath>(&m, "GetSession")) {
        Ok(p) => p,
        Err(why) => return Ok(Err(why)),
    };
    let all = call(
        conn,
        LOGIND,
        path.as_str(),
        PROPERTIES,
        "GetAll",
        &(LOGIND_SESSION,),
    )
    .await?;
    Ok(reply(all).and_then(|m| {
        let all: std::collections::HashMap<String, OwnedValue> = read(&m, "GetAll")?;
        let get = |name: &str| {
            all.get(name)
                .ok_or_else(|| format!("the session has no {name}"))
        };
        Ok(Hints {
            locked: bool::try_from(get("LockedHint")?).map_err(|e| format!("LockedHint: {e}"))?,
            idle: bool::try_from(get("IdleHint")?).map_err(|e| format!("IdleHint: {e}"))?,
            idle_since_us: u64::try_from(get("IdleSinceHintMonotonic")?)
                .map_err(|e| format!("IdleSinceHintMonotonic: {e}"))?,
        })
    }))
}

// ---- the desktop ----------------------------------------------------------

async fn follow_desktop(board: &Board, options: &Options, mut stopped: watch::Receiver<bool>) {
    let mut asker = Asker {
        link: Link {
            address: options.session_address.clone(),
            system: false,
            conn: None,
        },
        desktop: &options.desktop,
        limit: options.round_limit,
        compositor: None,
        nobody: None,
    };
    let mut requests = board.facts.requests();
    if options.desktop == Desktop::Unknown {
        // Nobody to ask is an answer, and it doesn't change.
        while !*stopped.borrow() {
            board.word(Word::default(), *requests.borrow_and_update());
            if rest(&mut stopped, &mut requests, options.poll).await {
                return;
            }
        }
    }
    while !*stopped.borrow() {
        let request = *requests.borrow_and_update();
        let answer = tokio::select! {
            r = timeout(options.round_limit, asker.ask()) => r,
            _ = stopped.wait_for(|s| *s) => return,
        };
        match answer {
            Ok(Ok(Some(word))) => board.word(word, request),
            Ok(Ok(None)) => tracing::debug!("a screen saver doesn't answer"),
            Ok(Err(why)) => {
                tracing::debug!(%why, "cannot ask the desktop");
                asker.drop_link();
            }
            Err(_) => {
                tracing::debug!("the desktop doesn't answer");
                // Only a dead connection is given up. A compositor that
                // hangs is still the one to ask: a member can stop its
                // process while another program holds its name.
                if board.is_silent(Side::Desktop) && !asker.bus_answers().await {
                    asker.drop_link();
                }
            }
        }
        board.tick();
        if rest(&mut stopped, &mut requests, options.poll).await {
            return;
        }
    }
}

/// Until the next read: `poll` from now, or sooner when one is asked for.
/// `true` when told to stop.
async fn rest(
    stopped: &mut watch::Receiver<bool>,
    requests: &mut watch::Receiver<u64>,
    poll: Duration,
) -> bool {
    tokio::select! {
        stop = pause(stopped, poll) => stop,
        Ok(()) = requests.changed() => false,
    }
}

/// Asks the desktop, and remembers whom.
struct Asker<'a> {
    link: Link,
    desktop: &'a Desktop,
    limit: Duration,
    /// The connection of the system's own compositor. Once found it is asked
    /// for as long as it is there: a program that takes its name afterwards
    /// changes nothing.
    compositor: Option<OwnedUniqueName>,
    /// Why there is none, as the log knows it.
    nobody: Option<String>,
}

impl Asker<'_> {
    fn drop_link(&mut self) {
        self.link.conn = None;
        // The address belongs to that bus.
        self.compositor = None;
    }

    async fn bus_answers(&self) -> bool {
        match &self.link.conn {
            Some(c) => matches!(timeout(self.limit, gnome::bus_answers(c)).await, Ok(Ok(()))),
            None => false,
        }
    }

    /// One round; `None` when it came to nothing. An error: the bus failed.
    async fn ask(&mut self) -> Result<Option<Word>, String> {
        let conn = self.link.get().await?;
        // Twice at most: a compositor that was replaced is looked up again.
        for _ in 0..2 {
            let Some(to) = self.find(&conn).await? else {
                break;
            };
            let word = |lock| Word {
                lock,
                ..Word::default()
            };
            let (name, path) = match self.desktop {
                Desktop::Unknown => return Ok(Some(Word::default())),
                Desktop::Gnome(_) => match ask_gnome(&conn, &to).await? {
                    Some(w) => return Ok(Some(w)),
                    None => {
                        self.compositor = None;
                        continue;
                    }
                },
                Desktop::Kwin(_) => SCREEN_SAVERS[0],
                Desktop::X11 { .. } => (GNOME_SAVER, GNOME_SAVER_PATH),
            };
            match saver(&conn, &to, path, name).await? {
                Saver::Up(up) => return Ok(Some(word(Some(up)))),
                Saver::Gone => self.compositor = None,
                // GNOME without GDM, where a screen saver of another
                // desktop can stand in (X11).
                Saver::Missing | Saver::Failed => break,
            }
        }
        if let Desktop::X11 { savers, .. } = self.desktop {
            let lock = ask_savers(&conn, savers, self.limit / 4).await?;
            return Ok(lock.map(|lock| Word {
                lock,
                ..Word::default()
            }));
        }
        Ok(Some(Word::default()))
    }

    async fn find(&mut self, conn: &zbus::Connection) -> Result<Option<OwnedUniqueName>, String> {
        if self.compositor.is_some() {
            return Ok(self.compositor.clone());
        }
        let found = match self.desktop {
            Desktop::Gnome(programs)
            | Desktop::X11 {
                shell: programs, ..
            } => gnome::shell(conn, programs).await,
            Desktop::Kwin(programs) => kde::client::find(conn, programs)
                .await
                .map_err(|e| e.to_string()),
            Desktop::Unknown => Err(String::new()),
        };
        match found {
            Ok(owner) => {
                self.nobody = None;
                self.compositor = Some(owner);
            }
            Err(why) => {
                // A dead connection also says of every name that nobody has
                // it. The bus itself answers while there is one.
                gnome::bus_answers(conn).await?;
                if self.nobody.as_ref() != Some(&why) {
                    // Usual on X11, and while a desktop starts or ends.
                    if why.contains("held by") {
                        tracing::warn!(%why, "nobody to ask for the lock screen");
                    } else {
                        tracing::debug!(%why, "nobody to ask for the lock screen");
                    }
                }
                self.nobody = Some(why);
            }
        }
        Ok(self.compositor.clone())
    }
}

/// What a program says of its lock screen or screen saver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Saver {
    Up(bool),
    /// It has none.
    Missing,
    /// It failed to say.
    Failed,
    /// The program is gone.
    Gone,
}

async fn saver(
    conn: &zbus::Connection,
    to: &str,
    path: &str,
    interface: &str,
) -> Result<Saver, String> {
    Ok(
        match call(conn, to, path, interface, "GetActive", &()).await? {
            Answer::Reply(m) => m
                .body()
                .deserialize::<bool>()
                .map_or(Saver::Failed, Saver::Up),
            Answer::Missing => Saver::Missing,
            Answer::Refused(why) => {
                tracing::debug!(%why, interface, "no word on the lock screen");
                Saver::Failed
            }
            Answer::Gone => Saver::Gone,
        },
    )
}

/// Everything GNOME Shell knows. `None`: it is gone.
async fn ask_gnome(conn: &zbus::Connection, shell: &str) -> Result<Option<Word>, String> {
    let idle_ms = match call(
        conn,
        shell,
        IDLE_MONITOR_PATH,
        IDLE_MONITOR,
        "GetIdletime",
        &(),
    )
    .await?
    {
        Answer::Reply(m) => m.body().deserialize::<u64>().ok(),
        Answer::Missing | Answer::Refused(_) => None,
        Answer::Gone => return Ok(None),
    };
    let mode = match call(
        conn,
        shell,
        gnome::DISPLAY_CONFIG_PATH,
        PROPERTIES,
        "Get",
        &(gnome::DISPLAY_CONFIG, "PowerSaveMode"),
    )
    .await?
    {
        Answer::Reply(m) => m
            .body()
            .deserialize::<OwnedValue>()
            .ok()
            .and_then(|v| i32::try_from(&v).ok()),
        Answer::Missing | Answer::Refused(_) => None,
        Answer::Gone => return Ok(None),
    };
    let lock = match saver(conn, shell, GNOME_SAVER_PATH, GNOME_SAVER).await? {
        Saver::Up(up) => Some(up),
        // Without GDM the shell has no lock screen, and on Wayland nobody
        // else can lock it: whatever the hint says, it isn't locked.
        Saver::Missing => Some(false),
        Saver::Failed => None,
        Saver::Gone => return Ok(None),
    };
    Ok(Some(Word {
        lock,
        idle_ms,
        display_off: mode.is_some_and(display_off),
    }))
}

/// Mutter's `PowerSaveMode`: 0 is on, 1 standby, 2 suspend, 3 off, and -1 a
/// display that has none of them.
fn display_off(mode: i32) -> bool {
    mode > 0
}

/// Whether a screen saver of an X11 desktop is up: one of them says so; all
/// that answer say no; none answers. The outer `None`: one that is there says
/// nothing in `limit`, and no other is up, so nothing is known.
async fn ask_savers(
    conn: &zbus::Connection,
    believed: &ScreenSavers,
    limit: Duration,
) -> Result<Option<Option<bool>>, String> {
    let bus = zbus::fdo::DBusProxy::new(conn)
        .await
        .map_err(|e| format!("session bus: {e}"))?;
    let (mut lock, mut late) = (None, false);
    for &(name, path) in SCREEN_SAVERS {
        // Asking who has the name starts nobody, and nor does a call to a
        // connection's own address.
        let Ok(Some(owner)) = owner_of(&bus, name).await else {
            continue;
        };
        let known = match believed {
            ScreenSavers::SystemFiles => runs(&bus, &owner, procfs::runs_system_file).await,
            ScreenSavers::Programs(p) => {
                runs(&bus, &owner, |pid| {
                    p.iter().any(|p| procfs::runs_file(pid, p))
                })
                .await
            }
        };
        if !known {
            tracing::trace!(name, "held by a program that is not the system's");
            continue;
        }
        match timeout(limit, saver(conn, &owner, path, name)).await {
            Ok(Ok(Saver::Up(true))) => return Ok(Some(Some(true))),
            Ok(Ok(Saver::Up(false))) => lock = Some(false),
            Ok(Ok(_)) => {}
            Ok(Err(why)) => return Err(why),
            Err(_) => late = true,
        }
    }
    Ok(if late { None } else { Some(lock) })
}

async fn runs(
    bus: &zbus::fdo::DBusProxy<'_>,
    owner: &OwnedUniqueName,
    is: impl Fn(u32) -> bool,
) -> bool {
    bus.get_connection_unix_process_id(owner.clone().into())
        .await
        .is_ok_and(is)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_anyone_can_cause_is_logged_seldom() {
        let (mut seldom, t0) = (Seldom::default(), Instant::now());
        assert!(seldom.say(t0));
        assert!(!seldom.say(t0));
        assert!(!seldom.say(t0 + Seldom::EVERY - Duration::from_millis(1)));
        assert!(seldom.say(t0 + Seldom::EVERY));
    }

    #[test]
    fn a_display_without_power_saving_is_on() {
        assert!(!display_off(-1));
        assert!(!display_off(0));
        for mode in 1..=3 {
            assert!(display_off(mode));
        }
    }
}
