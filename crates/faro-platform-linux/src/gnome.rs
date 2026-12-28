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
//! * **Only Faro's own copy.** GNOME Shell looks in the member's
//!   `~/.local/share/gnome-shell/extensions` first, and a folder there with
//!   the extension's name is loaded in place of the packaged one. It would
//!   run in the shell and say what it likes. So each time the extension is
//!   found, the shell is asked where it loaded it from
//!   (`GetExtensionInfo`): anything but the package's directory, as a
//!   system extension, is not believed and is reported as off.
//! * **Switched on by the agent once,** when the shell first says that it
//!   knows the extension (`EnableExtension`). A shell that is still starting
//!   answers nothing, or knows nothing yet, and is asked again. Not
//!   switched back on when it goes off: the member may turn it off, and
//!   that is reported.
//! * **What is reported** ([`OffRule`]). Turned off, or not Faro's copy, for
//!   [`OFF_AFTER`]: `permission_revoked` with [`PERMISSION`]. There and
//!   unable to run (this GNOME isn't on its list, it failed, or it is older
//!   than [`MIN_VERSION`]) for as long, or silent for [`SILENT_AFTER`]
//!   (refusing the agent, not loaded yet, or impossible to switch on): the
//!   same signal with [`UNAVAILABLE`], which blames nobody. Each once, until
//!   the extension answers again.
//! * **"Back on"** ([`OffRule::take_back`]), for what was reported, when the
//!   extension answers again. A new agent says it of both the first time that
//!   the extension answers it: the agent before it may have reported either,
//!   and only the service knows. The service tells allies only of what they
//!   were told is off. A lock is neither off nor on again.
//! * **A lock or a blank screen is not "off".** GNOME Shell switches
//!   extensions like this one off while its lock screen is up, and on again
//!   after. It is up behind a lock, and also when GNOME blanks the screen
//!   without locking it: automatic locking is off, or waits a while. The time
//!   counts only while the session is in use ([`Moment::in_use`]), and starts
//!   again after, unless the shell says outright that the extension is
//!   switched off (`enabled`, which GNOME 42 lacks and 46 has).
//! * **Slow to load is not "off".** The shell lists its extensions before it
//!   loads any, and says of one it hasn't loaded only where it is
//!   ([`Info::loading`]). At the first login on a new GNOME it asks
//!   extensions.gnome.org for updates in between, which takes a minute
//!   when nobody answers.
//!
//!   [`Moment::in_use`]: crate::session::Moment::in_use
//! * **Not reported:** an extension the shell has never heard of (not
//!   installed, or installed since the member logged in, which GNOME only
//!   sees at the next login): the log says so. Nor a session bus that is
//!   gone, or a bus with no GNOME Shell on it: at a logout the desktop can
//!   end well before logind says that the session has, and nobody can be
//!   asked. Where someone ended them on purpose, captures fail.
//! * **The shell is found once** and asked at its own address on the bus. A
//!   program that takes the name `org.gnome.Shell` later, which the shell
//!   allows, changes nothing.
//! * **The app** is named as on X11: its id is the file its process runs
//!   (`/proc/<pid>/exe`), which the window can't choose, else the app id
//!   the window gave; its name is the desktop's name for the app, else
//!   that app id.
//! * **Titles are sensitive** and never logged here.
//!
//! # Not done
//!
//! * The member is told nothing but in the agent's log, for there is no
//!   status window on Linux yet: that they must log out and in (a shell
//!   that doesn't know the extension yet, or that runs an older version than
//!   the one installed since) is there only.
//! * The block screen. (The browser's address is [`crate::atspi`]'s.)
//! * Which versions of GNOME Shell it was run on: docs/LINUX.md §19.

use std::path::Path;
use std::time::Duration;

use faro_platform::TamperSignal;

pub use crate::front::Focus;
use crate::layout::GNOME_EXTENSION_DIR;

/// The extension's name on the session bus.
pub const BUS_NAME: &str = "org.faro-project.Shell";
/// The extension's object.
pub const OBJECT_PATH: &str = "/org/faro_project/Shell";
/// The extension's version when this agent was built, which its
/// `metadata.json` and its `Watch` give. It goes up with every change to the
/// extension; LINUX.md §7.1 has the rule for what a change may do.
pub const VERSION: u32 = 1;
/// The oldest version this agent can work with. A newer one than
/// [`VERSION`] is always used: an extension only gains methods.
pub const MIN_VERSION: u32 = 1;
/// GNOME Shell's own name and object, and the interface that switches
/// extensions on.
pub const SHELL_NAME: &str = "org.gnome.Shell";
pub const SHELL_PATH: &str = "/org/gnome/Shell";
pub const SHELL_EXTENSIONS: &str = "org.gnome.Shell.Extensions";
/// The files GNOME Shell runs from on the distributions Faro supports.
pub const SHELL_PROGRAMS: &[&str] = crate::session_programs::GNOME_SHELL;
/// The error the extension answers a caller with that is not an agent the
/// service started.
pub const REFUSED: &str = "org.freedesktop.DBus.Error.AccessDenied";
/// The `permission` of the `permission_revoked` signal when the extension
/// was turned off.
pub const PERMISSION: &str = "gnome_shell_extension";
/// The same when it can't run, or doesn't answer the agent.
pub const UNAVAILABLE: &str = "gnome_shell_extension_unavailable";
/// How long the extension must be off before it is reported: longer than
/// the shell takes to load it at login.
pub const OFF_AFTER: Duration = Duration::from_secs(10);
/// How long it must be silent: longer than it takes to put a new agent in its
/// control group, or to load an extension, however busy the computer.
pub const SILENT_AFTER: Duration = Duration::from_secs(5 * 60);

/// What the agent sees of the extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sight {
    /// It answers.
    On,
    /// It isn't there. `certain`: the shell says it is switched off, or runs
    /// another in its place; a lock screen can't be the reason.
    Off { certain: bool },
    /// It can't run in this shell.
    CannotRun,
    /// The shell has it, and it says nothing to this agent: it refuses, isn't
    /// loaded yet, or can't be switched on.
    Silent,
    /// Nobody can be asked, or the shell doesn't know it.
    Unknown,
}

/// When what is seen is reported (module docs).
#[derive(Debug)]
pub struct OffRule {
    off_after: Duration,
    silent_after: Duration,
    /// Since when it has been so, on the caller's clock.
    off: Option<Duration>,
    cannot_run: Option<Duration>,
    silent: Option<Duration>,
    told_off: bool,
    told_unavailable: bool,
    /// It has answered, and nothing was reported since.
    known_on: bool,
    /// The permissions that are back, until they are taken.
    back: Vec<&'static str>,
}

impl OffRule {
    pub fn new(off_after: Duration, silent_after: Duration) -> Self {
        OffRule {
            off_after,
            silent_after,
            off: None,
            cannot_run: None,
            silent: None,
            told_off: false,
            told_unavailable: false,
            known_on: false,
            back: Vec::new(),
        }
    }

    /// What has been reported, or may have been by an agent before this one,
    /// and is over: once each.
    pub fn take_back(&mut self) -> Vec<TamperSignal> {
        std::mem::take(&mut self.back)
            .into_iter()
            .map(revoked)
            .collect()
    }

    /// The signal to send, if it is time. `at` is a clock that runs only
    /// while the session is in use, and `in_use` whether it is.
    pub fn look(&mut self, at: Duration, in_use: bool, sight: Sight) -> Option<TamperSignal> {
        let (since, after, told, permission) = match sight {
            Sight::On => {
                let mut back = std::mem::take(&mut self.back);
                for (told, permission) in [
                    (self.told_off, PERMISSION),
                    (self.told_unavailable, UNAVAILABLE),
                ] {
                    if (told || !self.known_on) && !back.contains(&permission) {
                        back.push(permission);
                    }
                }
                *self = OffRule {
                    known_on: true,
                    back,
                    ..OffRule::new(self.off_after, self.silent_after)
                };
                return None;
            }
            Sight::Unknown => {
                self.off = None;
                self.cannot_run = None;
                self.silent = None;
                return None;
            }
            // The lock screen's doing, for all anyone knows. A silence goes
            // on counting after it.
            Sight::Off { certain: false } if !in_use => {
                self.off = None;
                return None;
            }
            Sight::Off { .. } => {
                self.cannot_run = None;
                (
                    &mut self.off,
                    self.off_after,
                    &mut self.told_off,
                    PERMISSION,
                )
            }
            Sight::CannotRun => {
                self.off = None;
                let told = &mut self.told_unavailable;
                (&mut self.cannot_run, self.off_after, told, UNAVAILABLE)
            }
            Sight::Silent => {
                self.off = None;
                self.cannot_run = None;
                let told = &mut self.told_unavailable;
                (&mut self.silent, self.silent_after, told, UNAVAILABLE)
            }
        };
        let since = *since.get_or_insert(at);
        if at.saturating_sub(since) < after {
            return None;
        }
        let told = std::mem::replace(told, true);
        if sight != Sight::Silent {
            // Longer than a lock screen takes to go: another state, and a
            // silence after it is a new one.
            self.silent = None;
        }
        if told {
            return None;
        }
        // Off again before "back on" was taken.
        self.back.retain(|p| *p != permission);
        Some(revoked(permission))
    }
}

fn revoked(permission: &str) -> TamperSignal {
    TamperSignal::PermissionRevoked {
        permission: permission.into(),
        never_granted: false,
    }
}

/// What GNOME Shell says of the extension (`GetExtensionInfo`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Info {
    /// 3: it failed. 4: it doesn't list this GNOME. 6: it was never on in
    /// this session. (GNOME 42 to 51.) `None`: the shell hasn't got to it.
    pub state: Option<f64>,
    /// What it failed with. Empty where nothing went wrong.
    pub error: Option<String>,
    /// Whether it is switched on, which stays so behind a lock. GNOME 42
    /// doesn't say.
    pub enabled: Option<bool>,
    /// Where it was loaded from.
    pub path: String,
    /// 1: from the system's directories. 2: from the member's.
    pub kind: Option<f64>,
    /// Its `metadata.json`'s, as the shell read it at login.
    pub version: Option<f64>,
}

/// What [`Info`] comes to, whether or not the extension has its bus name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Not the package's.
    AnotherCopy,
    /// Older than [`MIN_VERSION`].
    TooOld,
    /// It doesn't list this GNOME.
    OutOfDate,
    Failed,
    /// The shell has yet to load it, or is at it.
    Loading,
    SwitchedOff,
    /// Nothing against it.
    Fine,
}

impl Info {
    /// Whether the shell has yet to load it. It gives no state before it
    /// starts, and one of these while it does: "failed" with no error, or
    /// "never on" of one that is switched on.
    pub fn loading(&self) -> bool {
        match self.state {
            None => true,
            Some(3.0) => self.error.as_deref() == Some(""),
            Some(6.0) => self.enabled == Some(true),
            _ => false,
        }
    }

    /// `dir`: where the package has the extension; `per_user`: take one of
    /// the member's own directories for it (development).
    pub fn standing(&self, dir: &Path, per_user: bool) -> Standing {
        let system = self.kind == Some(1.0);
        if Path::new(&self.path) != dir || !(system || per_user) {
            Standing::AnotherCopy
        } else if self.state == Some(4.0) {
            Standing::OutOfDate
        } else if self.version.unwrap_or(0.0) < f64::from(MIN_VERSION) {
            Standing::TooOld
        } else if self.loading() {
            Standing::Loading
        } else if self.state == Some(3.0) {
            Standing::Failed
        } else if self.enabled == Some(false) {
            Standing::SwitchedOff
        } else {
            Standing::Fine
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) use backend::runs_another_copy;
#[cfg(target_os = "linux")]
pub use backend::{agent_foreground, GnomeForeground, GnomeTamper, Options};
#[cfg(target_os = "linux")]
pub(crate) use backend::{
    bus_answers, hash_of, no_such_connection, shell, Layout, Monitors, DISPLAY_CONFIG,
    DISPLAY_CONFIG_PATH,
};

#[cfg(target_os = "linux")]
mod backend {
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::time::Instant;

    use faro_platform::TamperSignals;
    use futures_util::StreamExt;
    use tokio::sync::watch;
    use zbus::names::{BusName, OwnedUniqueName};
    use zbus::zvariant::OwnedValue;
    use zbus::{MatchRule, MessageStream};

    use super::*;
    use crate::front::{name_changes, owner_of, pause, FrontWindow, Latest, Worker};
    use crate::layout::{GNOME_EXTENSION_UUID, SHELL_INTERFACE};
    use crate::portal::proto::Output;
    use crate::session::SessionFacts;
    use crate::xdg::apps::DesktopFiles;

    /// How the backend is set up. [`Default`] is what the agent uses, with
    /// the session's own `facts`.
    pub struct Options {
        /// A bus to use in place of the session bus (tests).
        pub bus_address: Option<String>,
        /// The files GNOME Shell may run from.
        pub shell_programs: Vec<PathBuf>,
        /// Where the extension must have been loaded from.
        pub extension_dir: PathBuf,
        /// `extension_dir` may be one of the member's own (development).
        pub per_user: bool,
        /// Whether the session is in use.
        pub facts: SessionFacts,
        /// Where an app's name comes from.
        pub desktop_files: DesktopFiles,
        pub off_after: Duration,
        pub silent_after: Duration,
        /// How long the worker waits before it looks again when nothing
        /// tells it of a change.
        pub look_again: Duration,
        /// For how long a shell is asked at that pace about an extension it
        /// doesn't know; then once in this time.
        pub starting: Duration,
    }

    impl Default for Options {
        fn default() -> Self {
            Options {
                bus_address: None,
                shell_programs: SHELL_PROGRAMS.iter().map(PathBuf::from).collect(),
                extension_dir: GNOME_EXTENSION_DIR.into(),
                per_user: false,
                facts: SessionFacts::default(),
                desktop_files: DesktopFiles::default(),
                off_after: OFF_AFTER,
                silent_after: SILENT_AFTER,
                look_again: Duration::from_secs(5),
                starting: Duration::from_secs(60),
            }
        }
    }

    /// The shell's own answers: it can be busy.
    const CALL_TIMEOUT: Duration = Duration::from_secs(5);
    /// The bus's: without one it is taken for dead.
    const BUS_TIMEOUT: Duration = Duration::from_secs(10);
    /// After a name changed hands. A program that takes and drops one
    /// without end costs ten looks a second.
    const SETTLE: Duration = Duration::from_millis(100);

    /// What the agent hasn't taken yet.
    #[derive(Default)]
    struct Untaken {
        off: Vec<TamperSignal>,
        /// Over since, and later than what is in `off`.
        back: Vec<TamperSignal>,
    }

    type Signals = Arc<Mutex<Untaken>>;

    fn lock(signals: &Signals) -> MutexGuard<'_, Untaken> {
        signals.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// [`faro_platform::ForegroundInfo`] for GNOME on Wayland.
    pub type GnomeForeground = FrontWindow;

    /// `permission_revoked` when the extension is off or can't run, and when
    /// that is over.
    pub struct GnomeTamper {
        signals: Signals,
        _worker: Arc<Worker>,
    }

    /// Start following the window in front. The worker stops when both
    /// halves are dropped.
    pub fn agent_foreground(options: Options) -> (GnomeForeground, GnomeTamper) {
        let latest = Latest::default();
        let signals = Signals::default();
        let (facts, desktop_files) = (options.facts.clone(), options.desktop_files.clone());
        let worker = Worker::start("faro-gnome-shell", {
            let (latest, signals) = (latest.clone(), signals.clone());
            move |stopped| work(latest, signals, options, stopped)
        });
        (
            FrontWindow::new(latest, facts, desktop_files, worker.clone()),
            GnomeTamper {
                signals,
                _worker: worker,
            },
        )
    }

    impl TamperSignals for GnomeTamper {
        fn poll(&mut self) -> Vec<TamperSignal> {
            std::mem::take(&mut lock(&self.signals).off)
        }

        fn poll_restored(&mut self) -> Vec<TamperSignal> {
            std::mem::take(&mut lock(&self.signals).back)
        }
    }

    async fn work(
        latest: Latest,
        signals: Signals,
        options: Options,
        mut stopped: watch::Receiver<bool>,
    ) {
        let mut rule = OffRule::new(options.off_after, options.silent_after);
        let mut switched_on = false;
        while !*stopped.borrow() {
            // Whatever is being waited for in there, a stop ends it.
            let why = tokio::select! {
                why = follow(&latest, &signals, &options, &mut rule, &mut switched_on) => why,
                _ = stopped.wait_for(|s| *s) => break,
            };
            tracing::debug!(%why, "GNOME Shell extension: not following");
            rule.look(Duration::ZERO, true, Sight::Unknown);
            latest.set(None);
            if pause(&mut stopped, options.look_again).await {
                break;
            }
        }
        latest.set(None);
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
        matches!(crate::procfs::installed_program(pid), Ok(Some(p)) if programs.contains(&p))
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
            .await?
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

    /// The session's monitors in use, as GNOME lists them.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub(crate) struct Layout {
        /// Each part of the desktop that a monitor shows, in the coordinates
        /// the screen-cast portal uses for its streams.
        pub outputs: Vec<Output>,
    }

    /// FNV-1a of what GNOME's portal knows a monitor by when it restores a
    /// share: maker, model and serial number (`vendor:product:serial` in
    /// xdg-desktop-portal-gnome 46), not the socket it is plugged into nor
    /// its place. A number that stays the same from one version of Faro to
    /// the next, and names no hardware in the file it is kept in.
    fn identity((_, vendor, product, serial): &MonitorSpec) -> u64 {
        hash_of([vendor, product, serial])
    }

    /// FNV-1a of some words.
    pub(crate) fn hash_of<const N: usize>(words: [&String; N]) -> u64 {
        let of = |hash: u64, byte: u8| (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        words.into_iter().fold(0xcbf2_9ce4_8422_2325, |hash, part| {
            of(part.bytes().fold(hash, of), 0)
        })
    }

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

        /// The monitors now. A caller that gives up waiting loses nothing:
        /// the shell stays the one that is asked.
        pub(crate) async fn layout(&mut self) -> Result<Layout, String> {
            // Twice at most: a bus or a shell that was replaced since the
            // last question is looked up again.
            let mut again = true;
            loop {
                match self.ask().await {
                    Ok(layout) => return Ok(layout),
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

        async fn ask(&mut self) -> Result<Layout, NotAsked> {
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
            Ok(Layout {
                outputs: logical
                    .iter()
                    .map(|m| Output {
                        position: (m.0, m.1),
                        size: None,
                        monitors: m.5.iter().map(identity).collect(),
                    })
                    .collect(),
            })
        }

        /// The version of the shell that [`Self::layout`] last asked, as
        /// it gives it ("46.0"). `None` when it doesn't say.
        pub(crate) async fn shell_version(&self) -> Option<String> {
            let (conn, shell) = (self.conn.as_ref()?, self.shell.as_ref()?);
            let answer = conn
                .call_method(
                    Some(shell.as_str()),
                    SHELL_PATH,
                    Some("org.freedesktop.DBus.Properties"),
                    "Get",
                    &(SHELL_NAME, "ShellVersion"),
                )
                .await
                .ok()?;
            let version: OwnedValue = answer.body().deserialize().ok()?;
            String::try_from(version).ok()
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

    /// What a call to the shell came to.
    enum Reply {
        Answer(zbus::Message),
        /// An error, or silence: as from a shell that is still starting.
        None(String),
    }

    /// One of the shell's own methods, called at its address on the bus. An
    /// error: the bus is gone.
    async fn shell_call(
        conn: &zbus::Connection,
        shell: &OwnedUniqueName,
        method: &str,
    ) -> Result<Reply, String> {
        let uuid = (GNOME_EXTENSION_UUID,);
        let call = conn.call_method(
            Some(shell.as_str()),
            SHELL_PATH,
            Some(SHELL_EXTENSIONS),
            method,
            &uuid,
        );
        match tokio::time::timeout(CALL_TIMEOUT, call).await {
            Ok(Ok(m)) => Ok(Reply::Answer(m)),
            Ok(Err(e @ zbus::Error::MethodError(..))) => Ok(Reply::None(format!("{method}: {e}"))),
            Ok(Err(e)) => Err(format!("{method}: {e}")),
            Err(_) => Ok(Reply::None(format!("{method}: no answer"))),
        }
    }

    /// Whether the GNOME Shell at `shell` runs a copy of Faro's extension that
    /// isn't the package's, for the service ([`crate::session_programs`]).
    /// Not when the shell doesn't know one. An error: it doesn't say.
    pub(crate) async fn runs_another_copy(
        conn: &zbus::Connection,
        shell: &OwnedUniqueName,
    ) -> Result<bool, String> {
        match shell_call(conn, shell, "GetExtensionInfo").await? {
            Reply::Answer(m) => Ok(info(&m).is_some_and(|i| {
                i.standing(Path::new(GNOME_EXTENSION_DIR), false) == Standing::AnotherCopy
            })),
            Reply::None(why) => Err(why),
        }
    }

    /// `GetExtensionInfo`'s answer; `None` for an extension the shell doesn't
    /// know, of which it says nothing.
    fn info(answer: &zbus::Message) -> Option<Info> {
        let map: HashMap<String, OwnedValue> = answer.body().deserialize().ok()?;
        if map.is_empty() {
            return None;
        }
        let number = |key: &str| map.get(key).and_then(|v| f64::try_from(v).ok());
        let text = |key: &str| {
            let text = <&str>::try_from(map.get(key)?).ok()?;
            Some(text.to_owned())
        };
        Some(Info {
            state: number("state"),
            error: text("error"),
            enabled: map.get("enabled").and_then(|v| bool::try_from(v).ok()),
            path: text("path").unwrap_or_default(),
            kind: number("type"),
            version: number("version"),
        })
    }

    /// The version of the extension that is installed now. A shell keeps the
    /// one it loaded at login.
    fn installed_version(dir: &Path) -> Option<f64> {
        let text = std::fs::read_to_string(dir.join("metadata.json")).ok()?;
        let metadata: serde_json::Value = serde_json::from_str(&text).ok()?;
        metadata.get("version")?.as_f64()
    }

    /// Take every word on a name off the connection at once, and leave a
    /// note that there was one. zbus stops reading a connection, replies and
    /// all, when one subscriber's queue is full, and the member's programs
    /// can fill this one. Ends when the bus is gone.
    async fn drain(mut changes: MessageStream, note: watch::Sender<()>) -> String {
        while let Some(Ok(_)) = changes.next().await {
            note.send_replace(());
        }
        "the session bus is gone".into()
    }

    /// What was seen last.
    struct Seen {
        sight: Cell<Sight>,
        /// It was [`Sight::On`] since the clock last looked, however briefly.
        answered: Cell<bool>,
    }

    impl Seen {
        fn set(&self, sight: Sight) {
            self.sight.set(sight);
            if sight == Sight::On {
                self.answered.set(true);
            }
        }
    }

    /// Holds what is seen against the clock, whatever the rest is waiting
    /// for.
    async fn keep_time(
        seen: &Seen,
        rule: &mut OffRule,
        signals: &Signals,
        options: &Options,
    ) -> String {
        let tick = (options.off_after / 10).min(Duration::from_secs(1));
        loop {
            let in_use = options.facts.now().in_use();
            let at = options.facts.time_in_use();
            if seen.answered.take() {
                rule.look(at, in_use, Sight::On);
            }
            if let Some(s) = rule.look(at, in_use, seen.sight.get()) {
                if let TamperSignal::PermissionRevoked { permission, .. } = &s {
                    tracing::warn!(%permission, "Faro's GNOME Shell extension: reported");
                }
                let mut signals = lock(signals);
                signals.back.retain(|back| *back != s);
                signals.off.push(s);
            }
            let back = rule.take_back();
            if !back.is_empty() {
                lock(signals).back.extend(back);
            }
            tokio::time::sleep(tick).await;
        }
    }

    /// One connection to the session bus, for as long as it lasts: why it
    /// ended.
    async fn follow(
        latest: &Latest,
        signals: &Signals,
        options: &Options,
        rule: &mut OffRule,
        switched_on: &mut bool,
    ) -> String {
        let seen = Seen {
            sight: Cell::new(Sight::Unknown),
            answered: Cell::new(false),
        };
        let connected = async {
            let conn = match options.bus_address.as_deref() {
                None => zbus::connection::Builder::session(),
                Some(a) => zbus::connection::Builder::address(a),
            }?
            .method_timeout(BUS_TIMEOUT)
            .build()
            .await?;
            let bus = zbus::fdo::DBusProxy::new(&conn).await?;
            Ok::<_, zbus::Error>((conn, bus))
        };
        let (conn, bus) = match connected.await {
            Ok(c) => c,
            Err(e) => return format!("session bus: {e}"),
        };
        let changes_of = async |name| {
            MessageStream::for_match_rule(name_changes(name)?, &conn, Some(8))
                .await
                .map_err(|e| format!("subscribing: {e}"))
        };
        let (shells, names) = match (changes_of(SHELL_NAME).await, changes_of(BUS_NAME).await) {
            (Ok(s), Ok(n)) => (s, n),
            (Err(why), _) | (_, Err(why)) => return why,
        };
        let (note_shell, shell_changed) = watch::channel(());
        let (note_name, name_changed) = watch::channel(());
        let follower = Follower {
            conn: &conn,
            bus,
            latest,
            options,
            seen: &seen,
            switched_on,
            shell: None,
            said: Vec::new(),
            shell_changed,
            name_changed,
        };
        tokio::select! {
            why = drain(shells, note_shell) => why,
            why = drain(names, note_name) => why,
            why = keep_time(&seen, rule, signals, options) => why,
            why = follower.run() => why,
        }
    }

    /// The GNOME Shell that was found.
    struct Shell {
        address: OwnedUniqueName,
        found: Instant,
        /// The extension has answered from it.
        was_on: bool,
    }

    /// What the log has been told, each once until the extension answers.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Note {
        NotTheShell,
        NotTheExtension,
        NotKnown,
        Not(Standing),
        Refused,
        /// Said once for good: every unlock finds the same extension.
        OlderThanInstalled,
    }

    impl Note {
        fn warning(self) -> &'static str {
            match self {
                Note::NotTheShell => "org.gnome.Shell is held by a program that is not GNOME Shell",
                Note::NotTheExtension => {
                    "the extension's bus name is held by a program that is not GNOME Shell"
                }
                Note::NotKnown => {
                    "GNOME Shell doesn't know Faro's extension: it isn't installed, or was \
                     installed since the last login; log out and in for GNOME to find it. Until \
                     then no app or window title is known"
                }
                Note::Not(Standing::AnotherCopy) => {
                    "GNOME Shell runs another copy of Faro's extension than the installed one, \
                     such as one in the home directory; it is not believed"
                }
                Note::Not(Standing::OutOfDate) => {
                    "Faro's GNOME Shell extension can't run: it doesn't list this version of GNOME"
                }
                Note::Not(Standing::TooOld) => {
                    "GNOME Shell runs a version of Faro's extension that is too old for this \
                     agent; log out and in to load the installed one"
                }
                Note::Not(Standing::Failed) => {
                    "Faro's GNOME Shell extension failed; GNOME Shell's log says why"
                }
                Note::Not(Standing::Loading) => {
                    "GNOME Shell knows Faro's extension and still hasn't loaded it; asking again"
                }
                Note::Not(Standing::SwitchedOff | Standing::Fine) => {
                    "Faro's GNOME Shell extension is off"
                }
                Note::Refused => {
                    "Faro's GNOME Shell extension doesn't answer this agent: it answers only one \
                     the service started, in a systemd scope of its own, and can't tell where \
                     /proc is mounted with hidepid; asking again"
                }
                Note::OlderThanInstalled => {
                    "GNOME Shell still runs an older version of Faro's extension than the \
                     installed one; log out and in to load that"
                }
            }
        }
    }

    /// What to do after a look.
    enum Next {
        Again,
        /// Unless a name changes hands before.
        After(Duration),
    }

    struct Follower<'a> {
        conn: &'a zbus::Connection,
        bus: zbus::fdo::DBusProxy<'a>,
        latest: &'a Latest,
        options: &'a Options,
        seen: &'a Seen,
        /// The agent has switched the extension on, or found it on: from
        /// there it is the member's choice.
        switched_on: &'a mut bool,
        shell: Option<Shell>,
        said: Vec<Note>,
        /// `org.gnome.Shell` changed hands.
        shell_changed: watch::Receiver<()>,
        /// The extension's name did.
        name_changed: watch::Receiver<()>,
    }

    impl Follower<'_> {
        /// Until the bus is gone.
        async fn run(mut self) -> String {
            loop {
                // Before looking, so that a change since is not missed.
                self.shell_changed.mark_unchanged();
                self.name_changed.mark_unchanged();
                match self.look().await {
                    Err(why) => return why,
                    Ok(Next::Again) => {}
                    Ok(Next::After(pause)) => {
                        tokio::select! {
                            _ = self.shell_changed.changed() => {}
                            _ = self.name_changed.changed() => {}
                            () = tokio::time::sleep(pause) => continue,
                        }
                        tokio::time::sleep(SETTLE).await;
                    }
                }
            }
        }

        fn say(&mut self, note: Note) {
            if !self.said.contains(&note) {
                self.said.push(note);
                tracing::warn!("{}", note.warning());
            }
        }

        /// The shell's address: the one found before for as long as it is on
        /// the bus, whoever has its name by now.
        async fn find_shell(&mut self) -> Result<Option<OwnedUniqueName>, String> {
            if let Some(s) = &self.shell {
                let there = self.bus.name_has_owner(BusName::from(s.address.clone()));
                if there.await.map_err(|e| format!("session bus: {e}"))? {
                    return Ok(Some(s.address.clone()));
                }
                self.shell = None;
            }
            self.seen.set(Sight::Unknown);
            let Some(address) = owner_of(&self.bus, SHELL_NAME).await? else {
                return Ok(None);
            };
            if !runs_one_of(&self.bus, &address, &self.options.shell_programs).await {
                self.say(Note::NotTheShell);
                return Ok(None);
            }
            self.shell = Some(Shell {
                address: address.clone(),
                found: Instant::now(),
                was_on: false,
            });
            Ok(Some(address))
        }

        /// See how things are, and follow the window in front while the
        /// extension is there. An error: the bus is gone.
        async fn look(&mut self) -> Result<Next, String> {
            let again = Next::After(self.options.look_again);
            let Some(shell) = self.find_shell().await? else {
                return Ok(again);
            };
            let holder = owner_of(&self.bus, BUS_NAME).await?;
            let held = holder.as_ref() == Some(&shell);
            if holder.is_some() && !held {
                self.say(Note::NotTheExtension);
            }
            let (found, was_on) = self
                .shell
                .as_ref()
                .map_or((Instant::now(), false), |s| (s.found, s.was_on));
            let answer = match shell_call(self.conn, &shell, "GetExtensionInfo").await? {
                Reply::Answer(m) => info(&m),
                Reply::None(why) => {
                    tracing::debug!(%why, "GNOME Shell doesn't say how the extension is");
                    // What was seen before stands, but for an extension
                    // that is visibly gone.
                    if !held && self.seen.sight.get() == Sight::On {
                        self.seen.set(Sight::Off { certain: false });
                    }
                    return Ok(again);
                }
            };
            let Some(info) = answer else {
                if was_on {
                    self.seen.set(Sight::Off { certain: false });
                    return Ok(again);
                }
                self.seen.set(Sight::Unknown);
                if found.elapsed() < self.options.starting {
                    return Ok(again);
                }
                self.say(Note::NotKnown);
                return Ok(Next::After(self.options.starting));
            };
            let standing = info.standing(&self.options.extension_dir, self.options.per_user);
            if standing == Standing::AnotherCopy {
                self.say(Note::Not(standing));
                self.seen.set(Sight::Off { certain: true });
                return Ok(again);
            }
            if held && standing != Standing::TooOld {
                *self.switched_on = true;
                return self.follow_focus(&shell, &info).await;
            }
            if !*self.switched_on {
                // Also one that can't run: it is on once it can.
                match shell_call(self.conn, &shell, "EnableExtension").await? {
                    Reply::Answer(m) if m.body().deserialize::<bool>().unwrap_or(false) => {
                        tracing::debug!("switched Faro's GNOME Shell extension on");
                        *self.switched_on = true;
                        return Ok(Next::After(SETTLE));
                    }
                    Reply::Answer(_) => {}
                    Reply::None(why) => {
                        tracing::debug!(%why, "cannot switch Faro's GNOME Shell extension on");
                    }
                }
                // The member did nothing. Nor does the agent know anything.
                self.seen.set(Sight::Silent);
                return Ok(again);
            }
            self.seen.set(match standing {
                Standing::OutOfDate | Standing::TooOld | Standing::Failed => Sight::CannotRun,
                Standing::Loading => Sight::Silent,
                Standing::SwitchedOff | Standing::AnotherCopy => Sight::Off { certain: true },
                Standing::Fine => Sight::Off { certain: false },
            });
            match standing {
                // As behind the lock screen, and at every login.
                Standing::Fine => {}
                Standing::Loading if found.elapsed() < self.options.starting => {}
                _ => self.say(Note::Not(standing)),
            }
            Ok(again)
        }

        /// The extension is there: follow the window in front until its name
        /// changes hands.
        async fn follow_focus(
            &mut self,
            shell: &OwnedUniqueName,
            info: &Info,
        ) -> Result<Next, String> {
            let ended = self.watch_focus(shell, info).await;
            self.latest.set(None);
            match ended {
                Ok(()) => return Ok(Next::Again),
                Err(NotFollowed::Bus(why)) => return Err(why),
                Err(NotFollowed::Refused) => self.say(Note::Refused),
                Err(NotFollowed::Failed(why)) => {
                    tracing::debug!(%why, "GNOME Shell extension: not answering");
                }
            }
            self.seen.set(Sight::Silent);
            // Not asked again at once, which would keep the shell busy.
            Ok(Next::After(self.options.look_again))
        }

        async fn watch_focus(
            &mut self,
            shell: &OwnedUniqueName,
            info: &Info,
        ) -> Result<(), NotFollowed> {
            // Changes are taken from the shell's own connection only, and
            // subscribed to before asking, so none is missed.
            let focus_rule = MatchRule::builder()
                .msg_type(zbus::message::Type::Signal)
                .sender(shell.as_str().to_owned())
                .and_then(|b| b.path(OBJECT_PATH))
                .and_then(|b| b.interface(SHELL_INTERFACE))
                .and_then(|b| b.member("FocusChanged"))
                .map_err(|e| NotFollowed::Failed(format!("match rule: {e}")))?
                .build();
            let mut focus_changes = MessageStream::for_match_rule(focus_rule, self.conn, Some(16))
                .await
                .map_err(|e| NotFollowed::Bus(format!("subscribing: {e}")))?;
            let call = self.conn.call_method(
                Some(shell.as_str()),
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
                Ok(Err(e @ zbus::Error::MethodError(..))) => {
                    return Err(NotFollowed::Failed(format!("Watch: {e}")))
                }
                Ok(Err(e)) => return Err(NotFollowed::Bus(format!("Watch: {e}"))),
                Err(_) => return Err(NotFollowed::Failed("Watch: no answer".into())),
            };
            let (version, app_id, app_name, title, pid): (u32, String, String, String, u32) =
                answer
                    .body()
                    .deserialize()
                    .map_err(|e| NotFollowed::Failed(format!("Watch: {e}")))?;
            tracing::info!(
                version,
                "following the window in front through Faro's GNOME Shell extension"
            );
            self.seen.set(Sight::On);
            if let Some(s) = &mut self.shell {
                s.was_on = true;
            }
            self.said.retain(|n| *n == Note::OlderThanInstalled);
            if installed_version(&self.options.extension_dir) > info.version {
                self.say(Note::OlderThanInstalled);
            }
            self.latest.set(Some(Focus {
                app_id,
                app_name,
                title,
                pid,
                ..Focus::default()
            }));
            loop {
                tokio::select! {
                    msg = focus_changes.next() => {
                        let Some(Ok(msg)) = msg else {
                            return Err(NotFollowed::Bus("the session bus is gone".into()));
                        };
                        let Ok((app_id, app_name, title, pid)) =
                            msg.body().deserialize::<(String, String, String, u32)>()
                        else {
                            continue;
                        };
                        self.latest.set(Some(Focus { app_id, app_name, title, pid, ..Focus::default() }));
                    }
                    // Also one that is back with the shell by now: an
                    // extension that was off and on has forgotten who asked.
                    _ = self.name_changed.changed() => return Ok(()),
                }
            }
        }
    }

    /// Why [`Follower::watch_focus`] didn't get to follow.
    enum NotFollowed {
        /// The extension doesn't take this process for the agent.
        Refused,
        Failed(String),
        /// The bus is gone.
        Bus(String),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFF: Sight = Sight::Off { certain: false };
    const SWITCHED_OFF: Sight = Sight::Off { certain: true };

    fn s(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    /// A rule, and what it says at a second: the permission it reports.
    struct Case(OffRule);

    impl Case {
        fn new() -> Case {
            Case(OffRule::new(OFF_AFTER, SILENT_AFTER))
        }

        fn at(&mut self, secs: u64, in_use: bool, sight: Sight) -> Option<String> {
            let signal = self.0.look(s(secs), in_use, sight)?;
            let TamperSignal::PermissionRevoked {
                permission,
                never_granted: false,
            } = signal
            else {
                panic!("{signal:?}");
            };
            Some(permission)
        }
    }

    #[test]
    fn off_is_reported_once_after_a_while_and_again_after_it_was_on() {
        let mut rule = Case::new();
        assert_eq!(rule.at(0, true, Sight::On), None);
        assert_eq!(rule.at(1, true, OFF), None);
        assert_eq!(rule.at(10, true, OFF), None);
        assert_eq!(rule.at(11, true, OFF).as_deref(), Some(PERMISSION));
        assert_eq!(rule.at(60, true, OFF), None);
        assert_eq!(rule.at(61, true, Sight::On), None);
        assert_eq!(rule.at(62, true, OFF), None);
        assert_eq!(rule.at(72, true, OFF).as_deref(), Some(PERMISSION));
    }

    /// The permissions that are said to be back.
    fn back(rule: &mut Case) -> Vec<String> {
        let permission = |s| match s {
            TamperSignal::PermissionRevoked { permission, .. } => permission,
            other => panic!("{other:?}"),
        };
        rule.0.take_back().into_iter().map(permission).collect()
    }

    #[test]
    fn what_was_reported_is_said_to_be_back_once() {
        let mut rule = Case::new();
        // A new agent doesn't know what the one before it reported.
        assert_eq!(rule.at(0, true, Sight::On), None);
        assert_eq!(back(&mut rule), [PERMISSION, UNAVAILABLE]);
        rule.at(1, true, Sight::On);
        assert_eq!(back(&mut rule), [""; 0]);
        // Gone too shortly to be reported.
        rule.at(2, true, OFF);
        rule.at(5, true, Sight::On);
        assert_eq!(back(&mut rule), [""; 0]);
        for (sight, permission) in [
            (OFF, PERMISSION),
            (SWITCHED_OFF, PERMISSION),
            (Sight::CannotRun, UNAVAILABLE),
        ] {
            rule.at(10, true, sight);
            assert_eq!(rule.at(20, true, sight).as_deref(), Some(permission));
            assert_eq!(back(&mut rule), [""; 0]);
            rule.at(21, true, Sight::On);
            rule.at(22, true, Sight::On);
            assert_eq!(back(&mut rule), [permission], "{sight:?}");
        }
        // On, and off for long, before anyone took the "on".
        rule.at(30, true, OFF);
        assert!(rule.at(40, true, OFF).is_some());
        rule.at(41, true, Sight::On);
        rule.at(42, true, OFF);
        assert!(rule.at(52, true, OFF).is_some());
        assert_eq!(back(&mut rule), [""; 0]);
    }

    #[test]
    fn a_lock_is_neither_off_nor_back_on() {
        let mut rule = Case::new();
        rule.at(0, true, Sight::On);
        rule.0.take_back();
        // Shut off a moment before the lock is known, for an hour.
        assert_eq!(rule.at(1, true, OFF), None);
        for _ in 0..3600 {
            assert_eq!(rule.at(2, false, OFF), None);
        }
        assert_eq!(rule.at(3, true, OFF), None);
        rule.at(4, true, Sight::On);
        assert_eq!(back(&mut rule), [""; 0]);
    }

    #[test]
    fn a_lock_is_not_the_extension_turned_off() {
        let mut rule = Case::new();
        // The extension goes a moment before the agent knows of the lock.
        assert_eq!(rule.at(0, true, OFF), None);
        assert_eq!(rule.at(2, true, OFF), None);
        // The clock stands still behind the lock.
        assert_eq!(rule.at(3, false, OFF), None);
        // And starts again after it.
        assert_eq!(rule.at(3, true, OFF), None);
        assert_eq!(rule.at(12, true, OFF), None);
        assert_eq!(rule.at(13, true, OFF).as_deref(), Some(PERMISSION));
    }

    #[test]
    fn short_locks_do_not_hide_one_that_is_switched_off() {
        let mut rule = Case::new();
        let mut told = None;
        for secs in 0..12 {
            assert_eq!(told, None);
            told = rule.at(secs, secs % 4 != 3, SWITCHED_OFF);
            if secs == 10 {
                break;
            }
        }
        assert_eq!(told.as_deref(), Some(PERMISSION));
    }

    #[test]
    fn one_that_cannot_run_is_not_said_to_be_turned_off() {
        let mut rule = Case::new();
        assert_eq!(rule.at(0, true, Sight::CannotRun), None);
        assert_eq!(
            rule.at(10, true, Sight::CannotRun).as_deref(),
            Some(UNAVAILABLE)
        );
        assert_eq!(rule.at(90, true, Sight::CannotRun), None);
        // Then the member does turn it off.
        assert_eq!(rule.at(91, true, SWITCHED_OFF), None);
        assert_eq!(
            rule.at(101, true, SWITCHED_OFF).as_deref(),
            Some(PERMISSION)
        );
        assert_eq!(rule.at(200, true, Sight::CannotRun), None, "said already");
    }

    #[test]
    fn a_silence_is_reported_after_minutes_through_locks() {
        let mut rule = Case::new();
        assert_eq!(rule.at(0, true, Sight::Silent), None);
        assert_eq!(rule.at(200, true, Sight::Silent), None);
        assert_eq!(rule.at(200, false, OFF), None);
        assert_eq!(rule.at(201, true, OFF), None);
        assert_eq!(rule.at(203, true, Sight::Silent), None);
        assert_eq!(
            rule.at(300, true, Sight::Silent).as_deref(),
            Some(UNAVAILABLE)
        );
    }

    #[test]
    fn a_silence_after_another_state_is_a_new_one() {
        for between in [SWITCHED_OFF, OFF, Sight::CannotRun] {
            let mut rule = Case::new();
            assert_eq!(rule.at(0, true, Sight::Silent), None);
            assert_eq!(rule.at(1, true, between), None);
            assert!(rule.at(400, true, between).is_some());
            rule.0.told_unavailable = false;
            assert_eq!(rule.at(401, true, Sight::Silent), None);
            assert_eq!(rule.at(700, true, Sight::Silent), None);
            assert!(rule.at(701, true, Sight::Silent).is_some());
        }
    }

    #[test]
    fn the_time_with_nobody_to_ask_does_not_count() {
        let mut rule = Case::new();
        assert_eq!(rule.at(0, true, OFF), None);
        assert_eq!(rule.at(5, true, Sight::Unknown), None);
        assert_eq!(rule.at(60, true, OFF), None);
        assert_eq!(rule.at(69, true, OFF), None);
        assert!(rule.at(70, true, OFF).is_some());
        // Reported already: a new bus is no reason to say it again.
        assert_eq!(rule.at(80, true, Sight::Unknown), None);
        assert_eq!(rule.at(90, true, OFF), None);
        assert_eq!(rule.at(120, true, OFF), None);
    }

    #[test]
    fn what_the_shell_says_of_the_extension() {
        let dir = Path::new(GNOME_EXTENSION_DIR);
        let on = Info {
            state: Some(1.0),
            error: Some(String::new()),
            enabled: Some(true),
            path: GNOME_EXTENSION_DIR.into(),
            kind: Some(1.0),
            version: Some(VERSION.into()),
        };
        let stands = |change: &dyn Fn(&mut Info)| {
            let mut i = on.clone();
            change(&mut i);
            i.standing(dir, false)
        };
        assert_eq!(stands(&|_| {}), Standing::Fine);
        // GNOME 42 has no `enabled`; a newer one behind a lock.
        assert_eq!(stands(&|i| i.enabled = None), Standing::Fine);
        assert_eq!(stands(&|i| i.state = Some(2.0)), Standing::Fine);
        assert_eq!(stands(&|i| i.enabled = Some(false)), Standing::SwitchedOff);
        let failed = |error: Option<&str>| {
            stands(&|i| (i.state, i.error) = (Some(3.0), error.map(Into::into)))
        };
        assert_eq!(failed(Some("SyntaxError")), Standing::Failed);
        assert_eq!(failed(None), Standing::Failed);
        // Listed, not loaded; being loaded; being switched on the first time.
        assert_eq!(stands(&|i| i.state = None), Standing::Loading);
        assert_eq!(failed(Some("")), Standing::Loading);
        assert_eq!(stands(&|i| i.state = Some(6.0)), Standing::Loading);
        let never_on = |enabled| stands(&|i| (i.state, i.enabled) = (Some(6.0), enabled));
        assert_eq!(never_on(Some(false)), Standing::SwitchedOff);
        assert_eq!(never_on(None), Standing::Fine);
        assert_eq!(stands(&|i| i.state = Some(4.0)), Standing::OutOfDate);
        assert_eq!(stands(&|i| i.version = None), Standing::TooOld);
        assert_eq!(stands(&|i| i.version = Some(900.0)), Standing::Fine);
        // Whatever else it says of itself.
        let home = "/home/alex/.local/share/gnome-shell/extensions/faro@faro-project.org";
        assert_eq!(stands(&|i| i.path = home.into()), Standing::AnotherCopy);
        assert_eq!(stands(&|i| i.kind = Some(2.0)), Standing::AnotherCopy);
        assert_eq!(Info::default().standing(dir, false), Standing::AnotherCopy);
        let own = Info {
            path: home.into(),
            kind: Some(2.0),
            ..on.clone()
        };
        assert_eq!(own.standing(Path::new(home), true), Standing::Fine);
        assert_eq!(own.standing(Path::new(home), false), Standing::AnotherCopy);
    }
}
