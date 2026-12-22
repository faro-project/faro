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
//! * **Switched on by the agent** when the agent starts and when the shell
//!   does (`EnableExtension`). Not switched back on each time it goes off:
//!   the member may turn it off, and that is reported.
//! * **Off is reported.** The extension gone for [`OFF_AFTER`], after it
//!   was on in this run or while the shell knows it, is
//!   `permission_revoked` with [`PERMISSION`], once for each time it goes
//!   off. A shell that has never heard of the extension (not installed,
//!   or installed since the member logged in, which GNOME only sees at the
//!   next login) is not reported: nothing was turned off.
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
//! * A program that holds the extension's name without being the shell is
//!   logged, not reported (§8.3, task T18).
//! * The table of system programs the package is to carry
//!   (`sessions.toml`, §5.4) isn't read: [`SHELL_PROGRAMS`] is built in.
//! * The browser's address (§7.2) and the block screen.
//! * Run on GNOME Shell 46 only, headless (docs/LINUX.md §19).

use std::time::{Duration, Instant};

use faro_platform::{AppInfo, TamperSignal};

use crate::x11::props::{clean, MAX_APP_CHARS, MAX_TITLE_CHARS};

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
/// The `permission` of the `permission_revoked` signal.
pub const PERMISSION: &str = "gnome_shell_extension";
/// How long the extension must be off before it is reported: longer than
/// the shell takes to load it at login.
pub const OFF_AFTER: Duration = Duration::from_secs(10);

/// What the extension says about the window in front.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Focus {
    pub app_id: String,
    pub app_name: String,
    pub title: String,
    pub pid: u32,
}

/// Never the title.
impl std::fmt::Debug for Focus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Focus")
            .field("app_id", &self.app_id)
            .field("pid", &self.pid)
            .finish_non_exhaustive()
    }
}

impl Focus {
    /// Whether any window has the focus.
    pub fn is_window(&self) -> bool {
        !self.app_id.is_empty() || !self.title.is_empty() || self.pid != 0
    }

    /// The app, given the name of the file its process runs (`None` when
    /// it couldn't be read).
    pub fn app(&self, exe: Option<&str>) -> Option<AppInfo> {
        let app_id = clean(&self.app_id, MAX_APP_CHARS);
        let app_name = clean(&self.app_name, MAX_APP_CHARS);
        let id = exe
            .filter(|e| !e.is_empty())
            .map(str::to_owned)
            .or_else(|| (!app_id.is_empty()).then(|| app_id.clone()))?;
        let name = [app_name, app_id].into_iter().find(|n| !n.is_empty());
        Some(AppInfo { id, name })
    }

    /// The window's title, cleaned and cut as on the other agents.
    pub fn window_title(&self) -> Option<String> {
        let t = clean(&self.title, MAX_TITLE_CHARS);
        (!t.is_empty()).then_some(t)
    }
}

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
pub(crate) use backend::monitor_positions;
#[cfg(target_os = "linux")]
pub use backend::{agent_foreground, GnomeForeground, GnomeTamper, Options};

#[cfg(target_os = "linux")]
mod backend {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, PoisonError};

    use faro_platform::{ForegroundInfo, TamperSignals};
    use futures_util::StreamExt;
    use tokio::sync::watch;
    use zbus::names::{BusName, OwnedUniqueName};
    use zbus::zvariant::OwnedValue;
    use zbus::{MatchRule, MessageStream};

    use super::*;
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

    #[derive(Default)]
    struct State {
        /// The window in front; `None` while the extension isn't answering.
        focus: Option<Focus>,
        signals: Vec<TamperSignal>,
    }

    #[derive(Default)]
    struct Shared(Mutex<State>);

    impl Shared {
        fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
            f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
        }
    }

    struct Running {
        stop: watch::Sender<bool>,
        thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    }

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.stop.send(true);
            let thread = self
                .thread
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(t) = thread {
                let _ = t.join();
            }
        }
    }

    /// [`ForegroundInfo`] for GNOME on Wayland.
    pub struct GnomeForeground {
        shared: Arc<Shared>,
        _running: Arc<Running>,
    }

    /// `permission_revoked` when the extension is off.
    pub struct GnomeTamper {
        shared: Arc<Shared>,
        _running: Arc<Running>,
    }

    /// Start following the window in front. The worker stops when both
    /// halves are dropped.
    pub fn agent_foreground(options: Options) -> (GnomeForeground, GnomeTamper) {
        let shared = Arc::new(Shared::default());
        let (stop, stopped) = watch::channel(false);
        let thread = std::thread::Builder::new()
            .name("faro-gnome-shell".into())
            .spawn({
                let shared = shared.clone();
                move || worker(&shared, &options, stopped)
            })
            .map_err(|e| tracing::error!(error = %e, "cannot start the GNOME Shell thread"))
            .ok();
        let running = Arc::new(Running {
            stop,
            thread: Mutex::new(thread),
        });
        (
            GnomeForeground {
                shared: shared.clone(),
                _running: running.clone(),
            },
            GnomeTamper {
                shared,
                _running: running,
            },
        )
    }

    /// The name of the file `pid` runs.
    fn program(pid: u32) -> Option<String> {
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        crate::x11::props::exe_name(&exe)
    }

    impl ForegroundInfo for GnomeForeground {
        fn active_app(&self) -> Option<AppInfo> {
            let focus = self.shared.with(|s| s.focus.clone())?;
            if !focus.is_window() {
                return None;
            }
            let exe = (focus.pid != 0).then(|| program(focus.pid)).flatten();
            focus.app(exe.as_deref())
        }

        fn window_title(&self) -> Option<String> {
            self.shared
                .with(|s| s.focus.as_ref().and_then(Focus::window_title))
        }
    }

    impl TamperSignals for GnomeTamper {
        fn poll(&mut self) -> Vec<TamperSignal> {
            self.shared.with(|s| std::mem::take(&mut s.signals))
        }
    }

    fn worker(shared: &Arc<Shared>, options: &Options, mut stopped: watch::Receiver<bool>) {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                tracing::error!(error = %e, "cannot start the GNOME Shell runtime");
                return;
            }
        };
        rt.block_on(async {
            let mut rule = OffRule::new(options.off_after);
            while !*stopped.borrow() {
                if let Err(why) = follow(shared, options, &mut rule, &mut stopped).await {
                    tracing::debug!(%why, "GNOME Shell extension: not following");
                }
                shared.with(|s| s.focus = None);
                if pause(&mut stopped, LOOK_AGAIN).await {
                    break;
                }
            }
        });
    }

    /// Sleeps `d`; true when the backend is being stopped.
    async fn pause(stopped: &mut watch::Receiver<bool>, d: Duration) -> bool {
        let stop = tokio::select! {
            () = tokio::time::sleep(d) => false,
            _ = stopped.wait_for(|s| *s) => true,
        };
        stop || *stopped.borrow()
    }

    fn name_changes(name: &str) -> Result<MatchRule<'static>, String> {
        Ok(MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender("org.freedesktop.DBus")
            .and_then(|b| b.interface("org.freedesktop.DBus"))
            .and_then(|b| b.member("NameOwnerChanged"))
            .and_then(|b| b.arg(0, name.to_owned()))
            .map_err(|e| format!("match rule: {e}"))?
            .build())
    }

    async fn owner_of(bus: &zbus::fdo::DBusProxy<'_>, name: &str) -> Option<OwnedUniqueName> {
        bus.get_name_owner(BusName::try_from(name).ok()?).await.ok()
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

    /// Mutter's name for the monitor layout (it runs inside GNOME Shell).
    const DISPLAY_CONFIG: &str = "org.gnome.Mutter.DisplayConfig";
    const DISPLAY_CONFIG_PATH: &str = "/org/gnome/Mutter/DisplayConfig";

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

    /// Where each of the session's monitors is in GNOME's layout, in the
    /// coordinates the screen-cast portal uses for its streams; mirrored
    /// monitors are one entry. Asked of Mutter, which is believed only
    /// when its name is held by a process that runs one of
    /// `shell_programs` (LINUX.md §5.4).
    pub(crate) async fn monitor_positions(
        conn: &zbus::Connection,
        shell_programs: &[PathBuf],
    ) -> Result<Vec<(i32, i32)>, String> {
        let bus = zbus::fdo::DBusProxy::new(conn)
            .await
            .map_err(|e| format!("session bus: {e}"))?;
        let owner = owner_of(&bus, DISPLAY_CONFIG)
            .await
            .ok_or_else(|| format!("nothing owns {DISPLAY_CONFIG}"))?;
        if !runs_one_of(&bus, &owner, shell_programs).await {
            return Err(format!(
                "{DISPLAY_CONFIG} is held by a program that is not GNOME Shell"
            ));
        }
        let call = conn.call_method(
            Some(owner.as_str()),
            DISPLAY_CONFIG_PATH,
            Some(DISPLAY_CONFIG),
            "GetCurrentState",
            &(),
        );
        let answer = match tokio::time::timeout(CALL_TIMEOUT, call).await {
            Ok(Ok(m)) => m,
            Ok(Err(e)) => return Err(format!("GetCurrentState: {e}")),
            Err(_) => return Err("GetCurrentState: no answer".into()),
        };
        let (_serial, _monitors, logical, _properties): CurrentState = answer
            .body()
            .deserialize()
            .map_err(|e| format!("GetCurrentState: {e}"))?;
        Ok(logical.into_iter().map(|m| (m.0, m.1)).collect())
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

    /// One connection to the session bus, for as long as it lasts.
    async fn follow(
        shared: &Arc<Shared>,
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
                    shared,
                    rule,
                    stopped,
                    &mut [&mut shell_changes, &mut name_changes_],
                )
                .await;
                shared.with(|s| s.focus = None);
                match ended {
                    Ok(true) => return Ok(()),
                    Ok(false) => {}
                    Err(why) => tracing::debug!(%why, "GNOME Shell extension: stopped answering"),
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
                shared.with(|s| s.signals.push(signal));
            }
            tokio::select! {
                _ = shell_changes.next() => {}
                _ = name_changes_.next() => {}
                () = tokio::time::sleep(OFF_TICK) => {}
                _ = stopped.wait_for(|s| *s) => return Ok(()),
            }
        }
    }

    /// Follow the window in front until the extension or the shell leaves
    /// the bus (`Ok(false)`) or the backend is stopped (`Ok(true)`).
    async fn watch_focus(
        conn: &zbus::Connection,
        shell: &str,
        shared: &Arc<Shared>,
        rule: &mut OffRule,
        stopped: &mut watch::Receiver<bool>,
        changes: &mut [&mut MessageStream; 2],
    ) -> Result<bool, String> {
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
            Ok(Err(e)) => return Err(format!("Watch: {e}")),
            Err(_) => return Err("Watch: no answer".into()),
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
        shared.with(|s| {
            s.focus = Some(Focus {
                app_id,
                app_name,
                title,
                pid,
            });
        });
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
                    shared.with(|s| s.focus = Some(Focus { app_id, app_name, title, pid }));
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

    fn focus(app_id: &str, app_name: &str, title: &str, pid: u32) -> Focus {
        Focus {
            app_id: app_id.into(),
            app_name: app_name.into(),
            title: title.into(),
            pid,
        }
    }

    #[test]
    fn the_app_is_its_program_and_the_desktop_s_name_for_it() {
        let f = focus("org.gnome.Nautilus", "Files", "Documents", 41);
        let app = f.app(Some("nautilus")).unwrap();
        assert_eq!(
            (app.id.as_str(), app.name.as_deref()),
            ("nautilus", Some("Files"))
        );
        // No desktop file: the app id the window gave.
        let f = focus("zenity", "", "Shopping list", 41);
        let app = f.app(Some("zenity")).unwrap();
        assert_eq!(app.name.as_deref(), Some("zenity"));
        // A process that can't be read: the app id stands in.
        let app = focus("org.gnome.Nautilus", "Files", "", 0)
            .app(None)
            .unwrap();
        assert_eq!(app.id, "org.gnome.Nautilus");
        // A window that says nothing about itself is no app.
        assert_eq!(focus("", "", "Untitled", 0).app(None), None);
    }

    #[test]
    fn texts_are_cleaned_and_cut() {
        let f = focus("a\nb", "", &"t".repeat(5000), 1);
        assert_eq!(f.app(None).unwrap().id, "a b");
        assert_eq!(f.window_title().unwrap().chars().count(), MAX_TITLE_CHARS);
        assert_eq!(focus("x", "", " \t ", 1).window_title(), None);
        assert!(!focus("", "", "", 0).is_window());
    }

    #[test]
    fn a_title_is_never_in_the_debug_text() {
        let text = format!("{:?}", focus("app", "App", "a private title", 7));
        assert!(!text.contains("private"), "{text}");
    }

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
