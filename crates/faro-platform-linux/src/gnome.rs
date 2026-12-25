//! The app in front on GNOME's Wayland session, from Faro's GNOME Shell
//! extension (docs/LINUX.md §7.1, task T14b).
//!
//! On Wayland GNOME tells no ordinary program which window has the focus.
//! Faro's extension (`installers/linux/gnome-shell-extension`), which runs
//! inside GNOME Shell, tells the agent: the window's app id, the app's
//! name, the window's title and its process.
//!
//! * **Who is believed.** The extension's bus name is believed only while
//!   it is held by the very connection that holds `org.gnome.Shell`, and
//!   that connection's process runs the system's GNOME Shell
//!   ([`SHELL_PROGRAMS`], §5.4). An extension lives in the shell's process
//!   and uses its connection, so a program of the member's that takes the
//!   name is told apart. Changes are taken from that connection only.
//! * **Who the extension answers.** Only an agent the service started, so
//!   that window titles don't become readable by every program in the
//!   session. It can't look at which file the agent runs, because the
//!   agent hides that (`PR_SET_DUMPABLE`, §5.3 rule 3) and GNOME Shell runs
//!   as the member. It looks at the agent's control group, where only root
//!   can put a process ([`crate::procfs::is_agent_group`]), and that the
//!   caller hides itself, which the helpers the agent starts in the same
//!   group don't. An agent started by hand is refused ([`REFUSED`]); the
//!   agent says so in its log and asks again every few seconds.
//! * **Switched on by the agent** when the agent starts and when the shell
//!   does (`EnableExtension`). Not switched back on each time it goes off:
//!   the member may turn it off, and that is reported.
//! * **Off is reported.** The extension gone for [`OFF_AFTER`], after it
//!   was on in this run or while the shell knows it, is
//!   `permission_revoked` with [`PERMISSION`], once for each time it goes
//!   off. A shell that has never heard of the extension (not installed,
//!   or installed since the member logged in, which GNOME only sees at the
//!   next login) is not reported: nothing was turned off. Nor is a session
//!   bus that is gone: at a logout the desktop can end well before logind
//!   says that the session has, and nobody can be asked. The time without a
//!   bus doesn't count, and a new bus is looked for. (Where someone ended
//!   the bus on purpose, GNOME Shell ends with it, and captures fail.)
//! * **The app** is named as on X11: its id is the file its process runs
//!   (`/proc/<pid>/exe`), which the window can't choose, else the app id
//!   the window gave; its name is the desktop's name for the app, else
//!   that app id.
//! * **Titles are sensitive** and never logged here.
//!
//! # Not done
//!
//! * "Back on" is not reported: the agent has no message for it, so the
//!   ally's notice stays until the next revoked permission of this name
//!   is cleared some other way.
//! * Being refused is only logged. It isn't the member turning the
//!   extension off; it can happen where `/proc` is mounted with `hidepid`,
//!   which hides the agent's control group too.
//! * A program that holds the extension's name without being the shell is
//!   logged, not reported (§8.3, task T18).
//! * The table of system programs the package is to carry
//!   (`sessions.toml`, §5.4) isn't read: [`SHELL_PROGRAMS`] is built in.
//! * The browser's address (§7.2) and the block screen.
//! * Run on GNOME Shell 46 only, headless (docs/LINUX.md §19).

use std::time::{Duration, Instant};

use faro_platform::TamperSignal;

pub use crate::front::Focus;

/// The extension's name on the session bus.
pub const BUS_NAME: &str = "org.faro-project.Shell";
/// The extension's object.
pub const OBJECT_PATH: &str = "/org/faro_project/Shell";
/// The newest version of the extension's interface this agent knows. An
/// extension that says a newer one is still used: it only adds.
pub const VERSION: u32 = 1;
/// GNOME Shell's own name and object, and the interface that switches
/// extensions on.
pub const SHELL_NAME: &str = "org.gnome.Shell";
pub const SHELL_PATH: &str = "/org/gnome/Shell";
pub const SHELL_EXTENSIONS: &str = "org.gnome.Shell.Extensions";
/// The files GNOME Shell runs from on the distributions Faro supports.
pub const SHELL_PROGRAMS: &[&str] = &["/usr/bin/gnome-shell"];
/// The error the extension answers a caller with that is not an agent the
/// service started.
pub const REFUSED: &str = "org.freedesktop.DBus.Error.AccessDenied";
/// The `permission` of the `permission_revoked` signal.
pub const PERMISSION: &str = "gnome_shell_extension";
/// How long the extension must be off before it is reported: longer than
/// the shell takes to load it at login.
pub const OFF_AFTER: Duration = Duration::from_secs(10);

/// When the extension being off is reported (module docs).
#[derive(Debug)]
pub struct OffRule {
    after: Duration,
    /// It answered at some point in this run.
    was_on: bool,
    off_since: Option<Instant>,
    reported: bool,
}

impl OffRule {
    pub fn new(after: Duration) -> Self {
        OffRule {
            after,
            was_on: false,
            off_since: None,
            reported: false,
        }
    }

    /// The extension answers.
    pub fn on(&mut self) {
        self.was_on = true;
        self.off_since = None;
        self.reported = false;
    }

    /// There is no bus to ask on: neither on nor off.
    pub fn unknown(&mut self) {
        self.off_since = None;
    }

    /// The extension doesn't answer at `now`. `known`: the shell lists it.
    /// The signal to send, if it is time.
    pub fn off(&mut self, now: Instant, known: bool) -> Option<TamperSignal> {
        if !(self.was_on || known) {
            // Never there: nothing was turned off.
            self.off_since = None;
            return None;
        }
        let since = *self.off_since.get_or_insert(now);
        if self.reported || now.duration_since(since) < self.after {
            return None;
        }
        self.reported = true;
        Some(TamperSignal::PermissionRevoked {
            permission: PERMISSION.into(),
            never_granted: false,
        })
    }
}

#[cfg(target_os = "linux")]
pub use backend::{agent_foreground, GnomeForeground, GnomeTamper, Options};
#[cfg(target_os = "linux")]
pub(crate) use backend::{
    bus_answers, no_such_connection, shell, Monitors, DISPLAY_CONFIG, DISPLAY_CONFIG_PATH,
};

#[cfg(target_os = "linux")]
mod backend {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

    use faro_platform::TamperSignals;
    use futures_util::StreamExt;
    use tokio::sync::watch;
    use zbus::names::{BusName, OwnedUniqueName};
    use zbus::zvariant::OwnedValue;
    use zbus::{MatchRule, MessageStream};

    use super::*;
    use crate::front::{name_changes, owner_of, pause, FrontWindow, Latest, Worker};
    use crate::layout::{GNOME_EXTENSION_UUID, SHELL_INTERFACE};

    /// How the backend is set up. [`Default`] is what the agent uses.
    pub struct Options {
        /// A bus to use in place of the session bus (tests).
        pub bus_address: Option<String>,
        /// The files GNOME Shell may run from.
        pub shell_programs: Vec<PathBuf>,
        pub off_after: Duration,
    }

    impl Default for Options {
        fn default() -> Self {
            Options {
                bus_address: None,
                shell_programs: SHELL_PROGRAMS.iter().map(PathBuf::from).collect(),
                off_after: OFF_AFTER,
            }
        }
    }

    /// How long the worker waits before it looks again when nothing tells
    /// it of a change (no bus, no shell).
    const LOOK_AGAIN: Duration = Duration::from_secs(5);
    /// How often the off rule is looked at while the extension is off.
    const OFF_TICK: Duration = Duration::from_secs(1);
    const CALL_TIMEOUT: Duration = Duration::from_secs(5);

    /// The signals the agent hasn't taken yet.
    type Signals = Arc<Mutex<Vec<TamperSignal>>>;

    fn lock(signals: &Signals) -> MutexGuard<'_, Vec<TamperSignal>> {
        signals.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// [`faro_platform::ForegroundInfo`] for GNOME on Wayland.
    pub type GnomeForeground = FrontWindow;

    /// `permission_revoked` when the extension is off.
    pub struct GnomeTamper {
        signals: Signals,
        _worker: Arc<Worker>,
    }

    /// Start following the window in front. The worker stops when both
    /// halves are dropped.
    pub fn agent_foreground(options: Options) -> (GnomeForeground, GnomeTamper) {
        let latest = Latest::default();
        let signals = Signals::default();
        let worker = Worker::start("faro-gnome-shell", {
            let (latest, signals) = (latest.clone(), signals.clone());
            move |stopped| work(latest, signals, options, stopped)
        });
        (
            FrontWindow::new(latest, worker.clone()),
            GnomeTamper {
                signals,
                _worker: worker,
            },
        )
    }

    impl TamperSignals for GnomeTamper {
        fn poll(&mut self) -> Vec<TamperSignal> {
            std::mem::take(&mut lock(&self.signals))
        }
    }

    async fn work(
        latest: Latest,
        signals: Signals,
        options: Options,
        mut stopped: watch::Receiver<bool>,
    ) {
        let mut rule = OffRule::new(options.off_after);
        while !*stopped.borrow() {
            if let Err(why) = follow(&latest, &signals, &options, &mut rule, &mut stopped).await {
                tracing::debug!(%why, "GNOME Shell extension: not following");
                rule.unknown();
            }
            latest.set(None);
            if pause(&mut stopped, LOOK_AGAIN).await {
                break;
            }
        }
    }

    /// Whether the bus connection `owner` belongs to a process that runs
    /// one of `programs`.
    async fn runs_one_of(
        bus: &zbus::fdo::DBusProxy<'_>,
        owner: &OwnedUniqueName,
        programs: &[PathBuf],
    ) -> bool {
        let Ok(pid) = bus
            .get_connection_unix_process_id(BusName::from(owner.clone()))
            .await
        else {
            return false;
        };
        std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| programs.contains(&exe))
    }

    async fn shell_call<B>(
        conn: &zbus::Connection,
        method: &str,
        body: &B,
    ) -> Result<zbus::Message, String>
    where
        B: zbus::export::serde::Serialize + zbus::zvariant::DynamicType + Sync,
    {
        let call = conn.call_method(
            Some(SHELL_NAME),
            SHELL_PATH,
            Some(SHELL_EXTENSIONS),
            method,
            body,
        );
        match tokio::time::timeout(CALL_TIMEOUT, call).await {
            Ok(Ok(m)) => Ok(m),
            Ok(Err(e)) => Err(format!("{method}: {e}")),
            Err(_) => Err(format!("{method}: no answer")),
        }
    }

    /// The bus connection that is the system's own GNOME Shell: it holds
    /// `org.gnome.Shell`, and its process runs one of `shell_programs`.
    /// Mutter runs in that process and answers on that connection, so its
    /// interfaces are called there and not at their well-known names, which
    /// Mutter lets any program take from it.
    pub(crate) async fn shell(
        conn: &zbus::Connection,
        shell_programs: &[PathBuf],
    ) -> Result<OwnedUniqueName, String> {
        let bus = zbus::fdo::DBusProxy::new(conn)
            .await
            .map_err(|e| format!("session bus: {e}"))?;
        let owner = owner_of(&bus, SHELL_NAME)
            .await
            .ok_or_else(|| format!("nothing owns {SHELL_NAME}"))?;
        if !runs_one_of(&bus, &owner, shell_programs).await {
            return Err(format!(
                "{SHELL_NAME} is held by a program that is not GNOME Shell"
            ));
        }
        Ok(owner)
    }

    /// Mutter's name for the monitor layout.
    pub(crate) const DISPLAY_CONFIG: &str = "org.gnome.Mutter.DisplayConfig";
    pub(crate) const DISPLAY_CONFIG_PATH: &str = "/org/gnome/Mutter/DisplayConfig";

    type MonitorSpec = (String, String, String, String);
    type Properties = std::collections::HashMap<String, OwnedValue>;
    type Mode = (String, i32, i32, f64, f64, Vec<f64>, Properties);
    type LogicalMonitor = (i32, i32, f64, u32, bool, Vec<MonitorSpec>, Properties);
    /// `GetCurrentState`'s answer: a serial, the monitors with their
    /// modes, the logical monitors (the layout), properties.
    type CurrentState = (
        u32,
        Vec<(MonitorSpec, Vec<Mode>, Properties)>,
        Vec<LogicalMonitor>,
        Properties,
    );

    /// Asks the system's own GNOME Shell where the session's monitors are,
    /// and remembers which connection that is ([`shell`]). Once found it is
    /// asked for as long as it is there: a program that takes
    /// `org.gnome.Shell` afterwards, which the shell allows, changes
    /// nothing.
    pub(crate) struct Monitors {
        bus_address: Option<String>,
        shell_programs: Vec<PathBuf>,
        conn: Option<zbus::Connection>,
        /// The shell's address on `conn`'s bus.
        shell: Option<OwnedUniqueName>,
    }

    /// Why [`Monitors`] got no answer.
    enum NotAsked {
        /// The shell that was remembered has left the bus.
        Gone,
        /// The bus failed.
        Bus(String),
        Other(String),
    }

    impl Monitors {
        pub(crate) fn new(bus_address: Option<String>, shell_programs: Vec<PathBuf>) -> Self {
            Monitors {
                bus_address,
                shell_programs,
                conn: None,
                shell: None,
            }
        }

        /// Where each monitor is in GNOME's layout, in the coordinates the
        /// screen-cast portal uses for its streams; mirrored monitors are
        /// one entry. A caller that gives up waiting loses nothing: the
        /// shell stays the one that is asked.
        pub(crate) async fn positions(&mut self) -> Result<Vec<(i32, i32)>, String> {
            // Twice at most: a bus or a shell that was replaced since the
            // last question is looked up again.
            let mut again = true;
            loop {
                match self.ask().await {
                    Ok(positions) => return Ok(positions),
                    Err(NotAsked::Gone) if again => self.shell = None,
                    Err(NotAsked::Bus(_)) if again => {
                        self.conn = None;
                        self.shell = None;
                    }
                    Err(NotAsked::Gone) => return Err("GNOME Shell is gone".into()),
                    Err(NotAsked::Bus(why) | NotAsked::Other(why)) => return Err(why),
                }
                again = false;
            }
        }

        async fn ask(&mut self) -> Result<Vec<(i32, i32)>, NotAsked> {
            let conn = match &self.conn {
                Some(c) => c.clone(),
                None => {
                    let builder = match self.bus_address.as_deref() {
                        None => zbus::connection::Builder::session(),
                        Some(a) => zbus::connection::Builder::address(a),
                    };
                    let conn = match builder {
                        Ok(b) => b.build().await,
                        Err(e) => Err(e),
                    }
                    .map_err(|e| NotAsked::Bus(format!("session bus: {e}")))?;
                    self.conn.insert(conn).clone()
                }
            };
            let to = match &self.shell {
                Some(s) => s.clone(),
                None => match shell(&conn, &self.shell_programs).await {
                    Ok(s) => self.shell.insert(s).clone(),
                    Err(why) => {
                        // A dead connection also says of every name that
                        // nobody has it. The bus itself answers while there
                        // is one.
                        bus_answers(&conn).await.map_err(NotAsked::Bus)?;
                        return Err(NotAsked::Other(why));
                    }
                },
            };
            let answer = conn
                .call_method(
                    Some(to.as_str()),
                    DISPLAY_CONFIG_PATH,
                    Some(DISPLAY_CONFIG),
                    "GetCurrentState",
                    &(),
                )
                .await
                .map_err(|e| match &e {
                    zbus::Error::MethodError(name, _, _) if no_such_connection(name) => {
                        NotAsked::Gone
                    }
                    zbus::Error::MethodError(..) => {
                        NotAsked::Other(format!("GetCurrentState: {e}"))
                    }
                    _ => NotAsked::Bus(format!("GetCurrentState: {e}")),
                })?;
            let (_serial, _monitors, logical, _properties): CurrentState = answer
                .body()
                .deserialize()
                .map_err(|e| NotAsked::Other(format!("GetCurrentState: {e}")))?;
            Ok(logical.into_iter().map(|m| (m.0, m.1)).collect())
        }
    }

    /// Whether an error from a call to a connection's own address says that
    /// the connection has left the bus.
    pub(crate) fn no_such_connection(error: &str) -> bool {
        matches!(
            error,
            "org.freedesktop.DBus.Error.ServiceUnknown"
                | "org.freedesktop.DBus.Error.NameHasNoOwner"
                // The bus's answer when the program leaves before it answers.
                | "org.freedesktop.DBus.Error.NoReply"
        )
    }

    /// Ask the bus itself something: an error when the connection is dead.
    pub(crate) async fn bus_answers(conn: &zbus::Connection) -> Result<(), String> {
        let ask = async { zbus::fdo::DBusProxy::new(conn).await?.get_id().await };
        match ask.await {
            Ok(_) => Ok(()),
            Err(e) => Err(format!("session bus: {e}")),
        }
    }

    /// Ask the shell to switch the extension on. Whether the shell knows
    /// the extension at all.
    async fn switch_on(conn: &zbus::Connection) -> bool {
        match shell_call(conn, "EnableExtension", &(GNOME_EXTENSION_UUID,)).await {
            Ok(m) => {
                let on = m.body().deserialize::<bool>().unwrap_or(false);
                tracing::debug!(on, "asked GNOME Shell to switch Faro's extension on");
            }
            Err(why) => tracing::debug!(%why, "cannot switch Faro's extension on"),
        }
        // An extension the shell hasn't seen has no information.
        shell_call(conn, "GetExtensionInfo", &(GNOME_EXTENSION_UUID,))
            .await
            .ok()
            .and_then(|m| {
                m.body()
                    .deserialize::<std::collections::HashMap<String, OwnedValue>>()
                    .ok()
            })
            .is_some_and(|info| !info.is_empty())
    }

    /// What waiting for a change of a name came to: an error once the bus is
    /// gone. A dead connection ends every wait at once, and says of every
    /// name that nobody has it.
    fn changed(msg: Option<zbus::Result<zbus::Message>>) -> Result<(), String> {
        match msg {
            Some(Ok(_)) => Ok(()),
            Some(Err(e)) => Err(format!("the session bus is gone: {e}")),
            None => Err("the session bus is gone".into()),
        }
    }

    /// One connection to the session bus, for as long as it lasts: an error
    /// once it is gone.
    async fn follow(
        latest: &Latest,
        signals: &Signals,
        options: &Options,
        rule: &mut OffRule,
        stopped: &mut watch::Receiver<bool>,
    ) -> Result<(), String> {
        let builder = match options.bus_address.as_deref() {
            None => zbus::connection::Builder::session(),
            Some(a) => zbus::connection::Builder::address(a),
        }
        .map_err(|e| format!("session bus: {e}"))?;
        let conn = builder
            .build()
            .await
            .map_err(|e| format!("session bus: {e}"))?;
        let bus = zbus::fdo::DBusProxy::new(&conn)
            .await
            .map_err(|e| format!("session bus: {e}"))?;
        let subscribe = |rule| MessageStream::for_match_rule(rule, &conn, Some(8));
        let mut shell_changes = subscribe(name_changes(SHELL_NAME)?)
            .await
            .map_err(|e| format!("subscribing: {e}"))?;
        let mut name_changes_ = subscribe(name_changes(BUS_NAME)?)
            .await
            .map_err(|e| format!("subscribing: {e}"))?;

        // The shell the extension was last switched on in.
        let mut asked: Option<OwnedUniqueName> = None;
        let mut known = false;
        // Whether the log says already that the extension refuses.
        let mut refused = false;
        loop {
            if *stopped.borrow() {
                return Ok(());
            }
            // Which connection is the shell, and is it the system's?
            let shell = match owner_of(&bus, SHELL_NAME).await {
                Some(s) if runs_one_of(&bus, &s, &options.shell_programs).await => Some(s),
                Some(_) => {
                    tracing::warn!("org.gnome.Shell is held by a program that is not GNOME Shell");
                    None
                }
                None => None,
            };
            let holder = owner_of(&bus, BUS_NAME).await;
            let on = match (&shell, &holder) {
                (Some(s), Some(h)) if s == h => true,
                (_, Some(_)) => {
                    tracing::warn!(
                        "the extension's bus name is held by a program that is not GNOME Shell"
                    );
                    false
                }
                _ => false,
            };
            if on {
                // It is on in this shell: if it goes off from here on,
                // someone turned it off, and it is not switched back on.
                asked.clone_from(&shell);
                let shell = shell.as_ref().map_or("", |s| s.as_str()).to_owned();
                let ended = watch_focus(
                    &conn,
                    &shell,
                    latest,
                    rule,
                    stopped,
                    &mut [&mut shell_changes, &mut name_changes_],
                )
                .await;
                latest.set(None);
                match ended {
                    Ok(true) => return Ok(()),
                    Ok(false) => {
                        refused = false;
                        continue;
                    }
                    Err(NotFollowed::Refused) if !refused => {
                        refused = true;
                        tracing::warn!(
                            "Faro's GNOME Shell extension refuses this agent: it answers only one \
                             the service started, in a systemd scope of its own; asking again"
                        );
                    }
                    Err(NotFollowed::Refused) => {}
                    Err(NotFollowed::Failed(why)) => {
                        tracing::debug!(%why, "GNOME Shell extension: not answering");
                    }
                }
                // It is there and doesn't answer: not asked again at once,
                // which would keep the shell busy.
                tokio::select! {
                    msg = shell_changes.next() => changed(msg)?,
                    msg = name_changes_.next() => changed(msg)?,
                    () = tokio::time::sleep(LOOK_AGAIN) => {}
                    _ = stopped.wait_for(|s| *s) => return Ok(()),
                }
                continue;
            }
            // Off. Switch it on once for each shell.
            if let Some(s) = &shell {
                if asked.as_ref() != Some(s) {
                    asked = Some(s.clone());
                    known = switch_on(&conn).await;
                    continue;
                }
            } else {
                known = false;
            }
            if let Some(signal) = rule.off(Instant::now(), known) {
                tracing::warn!("Faro's GNOME Shell extension is off");
                lock(signals).push(signal);
            }
            tokio::select! {
                msg = shell_changes.next() => changed(msg)?,
                msg = name_changes_.next() => changed(msg)?,
                () = tokio::time::sleep(OFF_TICK) => {}
                _ = stopped.wait_for(|s| *s) => return Ok(()),
            }
        }
    }

    /// Why [`watch_focus`] didn't get to follow.
    enum NotFollowed {
        /// The extension doesn't take this process for the agent.
        Refused,
        Failed(String),
    }

    impl From<String> for NotFollowed {
        fn from(why: String) -> Self {
            NotFollowed::Failed(why)
        }
    }

    /// Follow the window in front until the extension or the shell leaves
    /// the bus (`Ok(false)`) or the backend is stopped (`Ok(true)`).
    async fn watch_focus(
        conn: &zbus::Connection,
        shell: &str,
        latest: &Latest,
        rule: &mut OffRule,
        stopped: &mut watch::Receiver<bool>,
        changes: &mut [&mut MessageStream; 2],
    ) -> Result<bool, NotFollowed> {
        // Changes are taken from the shell's own connection only, and
        // subscribed to before asking, so none is missed.
        let focus_rule = MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(shell.to_owned())
            .and_then(|b| b.path(OBJECT_PATH))
            .and_then(|b| b.interface(SHELL_INTERFACE))
            .and_then(|b| b.member("FocusChanged"))
            .map_err(|e| format!("match rule: {e}"))?
            .build();
        let mut focus_changes = MessageStream::for_match_rule(focus_rule, conn, Some(16))
            .await
            .map_err(|e| format!("subscribing: {e}"))?;
        let call = conn.call_method(
            Some(shell),
            OBJECT_PATH,
            Some(SHELL_INTERFACE),
            "Watch",
            &(),
        );
        let answer = match tokio::time::timeout(CALL_TIMEOUT, call).await {
            Ok(Ok(m)) => m,
            Ok(Err(zbus::Error::MethodError(name, _, _))) if name.as_str() == REFUSED => {
                return Err(NotFollowed::Refused)
            }
            Ok(Err(e)) => return Err(format!("Watch: {e}").into()),
            Err(_) => return Err("Watch: no answer".to_owned().into()),
        };
        let (version, app_id, app_name, title, pid): (u32, String, String, String, u32) = answer
            .body()
            .deserialize()
            .map_err(|e| format!("Watch: {e}"))?;
        tracing::info!(
            version,
            "following the window in front through Faro's GNOME Shell extension"
        );
        rule.on();
        latest.set(Some(Focus {
            app_id,
            app_name,
            title,
            pid,
        }));
        let [shell_changes, name_changes] = changes;
        loop {
            tokio::select! {
                msg = focus_changes.next() => {
                    let Some(Ok(msg)) = msg else { return Ok(false) };
                    let Ok((app_id, app_name, title, pid)) =
                        msg.body().deserialize::<(String, String, String, u32)>()
                    else {
                        continue;
                    };
                    latest.set(Some(Focus { app_id, app_name, title, pid }));
                }
                msg = shell_changes.next() => {
                    if !still_held_by(msg, shell) {
                        return Ok(false);
                    }
                }
                msg = name_changes.next() => {
                    if !still_held_by(msg, shell) {
                        return Ok(false);
                    }
                }
                _ = stopped.wait_for(|s| *s) => return Ok(true),
            }
        }
    }

    /// Whether a `NameOwnerChanged` leaves the name with `shell`. The one
    /// that gave the shell the name can arrive after the agent has
    /// already found it there.
    fn still_held_by(msg: Option<zbus::Result<zbus::Message>>, shell: &str) -> bool {
        let Some(Ok(msg)) = msg else { return false };
        msg.body()
            .deserialize::<(String, String, String)>()
            .is_ok_and(|(_name, _old, new)| new == shell)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_is_reported_once_after_a_while_and_again_after_it_was_on() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut rule = OffRule::new(s(10));
        rule.on();
        assert_eq!(rule.off(t0, false), None);
        assert_eq!(rule.off(t0 + s(9), false), None);
        assert!(matches!(
            rule.off(t0 + s(10), false),
            Some(TamperSignal::PermissionRevoked { permission, never_granted: false })
                if permission == PERMISSION
        ));
        assert_eq!(rule.off(t0 + s(60), false), None);
        rule.on();
        assert_eq!(rule.off(t0 + s(70), false), None);
        assert!(rule.off(t0 + s(80), false).is_some());
    }

    #[test]
    fn the_time_without_a_bus_does_not_count() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut rule = OffRule::new(s(10));
        rule.on();
        assert_eq!(rule.off(t0, true), None);
        rule.unknown();
        assert_eq!(rule.off(t0 + s(60), true), None);
        assert_eq!(rule.off(t0 + s(69), true), None);
        assert!(rule.off(t0 + s(70), true).is_some());
        // Reported already: a new bus is no reason to say it again.
        rule.unknown();
        assert_eq!(rule.off(t0 + s(90), true), None);
        assert_eq!(rule.off(t0 + s(120), true), None);
    }

    #[test]
    fn an_extension_the_shell_never_saw_is_not_reported() {
        let t0 = Instant::now();
        let mut rule = OffRule::new(Duration::from_secs(10));
        assert_eq!(rule.off(t0, false), None);
        assert_eq!(rule.off(t0 + Duration::from_secs(600), false), None);
        // Known to the shell and off: turned off before the agent started.
        assert_eq!(rule.off(t0 + Duration::from_secs(600), true), None);
        assert!(rule.off(t0 + Duration::from_secs(610), true).is_some());
    }
}
