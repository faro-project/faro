//! The system's own programs that a session is seen through, and the look
//! the service takes at them (LINUX.md §4 principle 4, §5.4).
//!
//! Part of the way from the screen to Faro runs as the member: the session
//! bus, the screen-cast portal and the desktop's backend of it, PipeWire, and
//! GNOME Shell or KWin. A member can end any of them and put a program of
//! their own in its place, or start the real one with code of theirs in it.
//! [`Role::files`] is the one table of what each has to be; the agent goes by
//! it too (`gnome`, `kde`, `portal`, `pipewire`), as well as an ordinary
//! user can tell. The service is the one that can be sure: root may read
//! every process.
//!
//! The table is built in. A file the package carries (`sessions.toml` in an
//! earlier design) would be a second thing to protect and to keep in step
//! with this code, for a list that changes with a release of a distribution.
//! A distribution that has one of the programs elsewhere raises no alarm:
//! root's file of the right name passes the service's look
//! ([`Role::is_system_s`]). The agent needs the path, and says that the
//! screen can't be captured.
//!
//! # The look ([`look`])
//!
//! About once a minute, for each account with an agent on Wayland (and the
//! bus alone on X11, where everything else is open to every program anyway):
//!
//! * **The sockets.** It connects to the session bus and to PipeWire at
//!   `/run/user/<uid>`, as the user, following no link of theirs, and asks
//!   the kernel which socket is at the other end. A process that runs the
//!   system's program must hold that one. Who made the listening socket says
//!   less: with systemd it is the user's manager, whatever answers.
//! * **The names.** It asks the bus which process holds the names of the
//!   portal, its backend, the shell, Faro's extension and KWin. Nothing is
//!   started by asking. The system's bus answers this for everybody, unless
//!   the member started it with rules of their own that forbid it: that is
//!   reported too ([`Finding::BusRefuses`]).
//! * **Each program found** must run the installed file, or the one an update
//!   replaced ([`crate::procfs::installed_program`]); nobody but root may be
//!   able to change it; nobody may be debugging it; and it must not have been
//!   started with a variable that makes it load code or settings from where a
//!   member can write, or use another PipeWire ([`VARIABLES`]). Values that
//!   lead only to root's files are logged and not reported: graphics drivers
//!   and some distributions set them.
//! * **sway** has no name on the bus. Every one of the account's that runs
//!   the system's file is looked at, as is PipeWire's session manager.
//! * **The extension.** GNOME Shell says where it loaded Faro's extension
//!   from. A copy in the member's own directory wins over the package's.
//!
//! The bus is the member's, so every wait has an end and what it sends has a
//! limit. What couldn't be asked is not known, and is neither reported nor
//! taken for an all-clear, but only of what it is about ([`Look::unknown`]):
//! a PipeWire that doesn't answer leaves the portal's answer as good as it
//! was. That goes for a socket that isn't there, too: there is an agent in
//! the session, so there is a desktop.
//! It is noted for the log ([`Note`]), as is what is unusual but in order.
//!
//! # What it doesn't prove
//!
//! It is a look, not a guarantee. Code that was loaded can take its variable
//! out of `environ`. A program can take a name on the bus and then turn
//! into the real one, or hand its end of a socket to a real one that
//! isn't in use. The real programs also read settings and plugins from the
//! member's home that have no variable, and GNOME Shell runs any extension
//! the member installs. One who does something for less than a minute can be
//! missed.

use crate::desktop::{Desktop, SessionKind, SessionType};
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

/// What a program is to the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// The session bus.
    Bus,
    /// `xdg-desktop-portal`.
    Portal,
    /// The part of the portal that is GNOME's.
    GnomePortal,
    /// The part of the portal that is KDE's.
    KdePortal,
    GnomeShell,
    Kwin,
    /// sway. It has no name on the bus; the service has looked at who listens
    /// on the session's display before it started the agent
    /// ([`crate::session_display`]).
    Sway,
    PipeWire,
    /// What links PipeWire's streams.
    SessionManager,
}

/// GNOME Shell. On X11 too, where it is asked for its lock screen; the
/// other screen savers asked there ([`crate::session::SCREEN_SAVERS`]) are
/// too many to list and need only be a file of root's.
pub const GNOME_SHELL: &[&str] = &["/usr/bin/gnome-shell"];
/// KWin on Wayland.
pub const KWIN: &[&str] = &["/usr/bin/kwin_wayland"];
/// What starts KWin, and holds its Wayland socket.
pub const KWIN_WRAPPER: &[&str] = &["/usr/bin/kwin_wayland_wrapper"];
/// The portal: Ubuntu and Fedora, then Arch.
pub const PORTAL: &[&str] = &[
    "/usr/libexec/xdg-desktop-portal",
    "/usr/lib/xdg-desktop-portal",
];

impl Role {
    /// The files that are it. Seen on Ubuntu 24.04; those of Fedora and Arch
    /// come from their packages' file lists and are **unverified**.
    pub fn files(self) -> &'static [&'static str] {
        match self {
            // Ubuntu; Fedora and Arch have dbus-broker.
            Role::Bus => &["/usr/bin/dbus-daemon", "/usr/bin/dbus-broker"],
            Role::Portal => PORTAL,
            Role::GnomePortal => &[
                "/usr/libexec/xdg-desktop-portal-gnome",
                "/usr/lib/xdg-desktop-portal-gnome",
            ],
            Role::KdePortal => &[
                "/usr/lib/x86_64-linux-gnu/libexec/xdg-desktop-portal-kde",
                "/usr/lib/aarch64-linux-gnu/libexec/xdg-desktop-portal-kde",
                "/usr/libexec/xdg-desktop-portal-kde",
                "/usr/lib/xdg-desktop-portal-kde",
            ],
            Role::GnomeShell => GNOME_SHELL,
            Role::Kwin => KWIN,
            Role::Sway => &["/usr/bin/sway"],
            Role::PipeWire => &["/usr/bin/pipewire"],
            // The second is what Ubuntu 22.04 has.
            Role::SessionManager => &["/usr/bin/wireplumber", "/usr/bin/pipewire-media-session"],
        }
    }

    /// The names on the session bus that only it may hold.
    pub fn bus_names(self) -> &'static [&'static str] {
        match self {
            Role::Portal => &["org.freedesktop.portal.Desktop"],
            Role::GnomePortal => &["org.freedesktop.impl.portal.desktop.gnome"],
            Role::KdePortal => &["org.freedesktop.impl.portal.desktop.kde"],
            Role::GnomeShell => &[crate::gnome::SHELL_NAME, crate::gnome::BUS_NAME],
            Role::Kwin => &[crate::kde::proto::BUS_NAME],
            Role::Bus | Role::Sway | Role::PipeWire | Role::SessionManager => &[],
        }
    }

    /// As allies read it.
    pub fn words(self) -> &'static str {
        match self {
            Role::Bus => "D-Bus",
            Role::Portal => "desktop portal",
            Role::GnomePortal => "GNOME's desktop portal",
            Role::KdePortal => "KDE's desktop portal",
            Role::GnomeShell => "GNOME Shell",
            Role::Kwin => "KWin",
            Role::Sway => "sway",
            Role::PipeWire => "PipeWire",
            Role::SessionManager => "PipeWire's session manager",
        }
    }

    /// Whether `program`, which only root can change, is it: a file of the
    /// table, or one of the same name where Faro doesn't know the
    /// distribution to have it.
    pub fn is_system_s(self, program: &Path) -> bool {
        let name = program.file_name();
        name.is_some()
            && self
                .files()
                .iter()
                .any(|f| Path::new(f).file_name() == name)
    }

    /// Those a session of this kind is seen through.
    pub fn of(kind: &SessionKind) -> &'static [Role] {
        use Role::*;
        match (kind.kind, &kind.desktop) {
            (SessionType::Wayland, Desktop::Gnome) => &[
                Bus,
                Portal,
                GnomePortal,
                GnomeShell,
                PipeWire,
                SessionManager,
            ],
            (SessionType::Wayland, Desktop::Kde) => {
                &[Bus, Portal, KdePortal, Kwin, PipeWire, SessionManager]
            }
            // Its screens are read from it alone.
            (SessionType::Wayland, Desktop::Sway) => &[Bus, Sway],
            // Other desktops have programs of their own under some of these
            // names (Budgie and elementary take GNOME Shell's), and what is
            // read there doesn't come through them.
            _ => &[Bus],
        }
    }
}

/// One thing that is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Finding {
    /// Another program than the system's has its place.
    NotTheSystems(Role),
    /// It was started with this variable, which leads somewhere a member
    /// can write.
    StartedWith(Role, &'static str),
    Debugged(Role),
    /// GNOME Shell runs a copy of Faro's extension that isn't the package's.
    AnotherExtension,
    /// The bus won't say which program holds a name.
    BusRefuses,
}

/// What a [`Finding`] is about, and what a look may not get to see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum About {
    /// A program. The bus's own ([`Role::Bus`]) is also who holds the names.
    Program(Role),
    /// Where GNOME Shell loaded Faro's extension from.
    Extension,
}

impl About {
    fn words(self) -> &'static str {
        match self {
            About::Program(r) => r.words(),
            About::Extension => "Faro's extension in GNOME Shell",
        }
    }
}

impl Finding {
    pub fn about(self) -> About {
        match self {
            Finding::NotTheSystems(r) | Finding::StartedWith(r, _) | Finding::Debugged(r) => {
                About::Program(r)
            }
            Finding::AnotherExtension => About::Extension,
            Finding::BusRefuses => About::Program(Role::Bus),
        }
    }

    /// The `integrity_failure` component (LINUX.md §8.2).
    pub fn component(self) -> String {
        const WHAT: &str = "screen sharing service";
        match self {
            Finding::NotTheSystems(r) => format!("{WHAT} (not the system's): {}", r.words()),
            Finding::StartedWith(r, v) => format!("{WHAT} (started with {v}): {}", r.words()),
            Finding::Debugged(r) => format!("{WHAT} (being debugged): {}", r.words()),
            Finding::BusRefuses => {
                format!("{WHAT} (won't say who provides it): {}", Role::Bus.words())
            }
            Finding::AnotherExtension => "GNOME Shell extension (not Faro's copy)".to_owned(),
        }
    }
}

/// How the value of a variable is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reads {
    /// Libraries to load. One without a `/` is looked for in the system's
    /// places (and in `LD_LIBRARY_PATH`, which is judged by itself).
    Libraries,
    /// Directories to look in.
    Directories,
    /// The runtime directory: it must be the session's.
    Runtime,
    /// Which PipeWire to talk to: it must be the session's.
    Remote,
}

/// The variables that make a program load code or settings from elsewhere,
/// or take another PipeWire for the session's.
const VARIABLES: &[(&str, Reads)] = &[
    ("LD_PRELOAD", Reads::Libraries),
    ("LD_AUDIT", Reads::Libraries),
    ("LD_LIBRARY_PATH", Reads::Directories),
    ("PIPEWIRE_MODULE_DIR", Reads::Directories),
    ("SPA_PLUGIN_DIR", Reads::Directories),
    ("PIPEWIRE_CONFIG_DIR", Reads::Directories),
    ("PIPEWIRE_RUNTIME_DIR", Reads::Runtime),
    ("XDG_RUNTIME_DIR", Reads::Runtime),
    ("PIPEWIRE_REMOTE", Reads::Remote),
];

/// Where a process was started from, as far as its variables go.
#[derive(Debug, Clone)]
pub struct Place {
    /// The account's runtime directory, `/run/user/<uid>`.
    pub runtime: PathBuf,
    /// Its working directory: what an empty or relative entry means.
    pub cwd: PathBuf,
    /// The directory of its program: what `$ORIGIN` means.
    pub origin: PathBuf,
}

/// The variables of `environ` (the bytes of `/proc/<pid>/environ`) that lead
/// where others than root can write, and those that are set and lead only to
/// root's files. `roots`: whether root alone decides what is at a path.
pub fn variables(
    environ: &[u8],
    place: &Place,
    roots: impl Fn(&Path) -> bool,
) -> (Vec<&'static str>, Vec<&'static str>) {
    let (mut wrong, mut fine) = (Vec::new(), Vec::new());
    for entry in environ.split(|b| *b == 0) {
        // A path that isn't UTF-8 comes out as another one, which no
        // directory of root's leads to unless the whole of it is there.
        let entry = String::from_utf8_lossy(entry);
        let Some((name, value)) = entry.split_once('=') else {
            continue;
        };
        let Some((name, reads)) = VARIABLES.iter().find(|(n, _)| *n == name) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        let (ok, said) = match reads {
            Reads::Libraries => (
                value
                    .split([':', ' '])
                    .filter(|l| l.contains('/'))
                    .all(|l| leads_to_roots(l, place, &roots)),
                true,
            ),
            Reads::Directories => (
                value
                    .split([':', ';'])
                    .all(|d| leads_to_roots(d, place, &roots)),
                true,
            ),
            Reads::Runtime => (Path::new(value) == place.runtime, false),
            Reads::Remote => (
                value
                    .split([',', '[', ']', ' '])
                    .all(|r| own_remote(r, place)),
                false,
            ),
        };
        // Set twice, one of them counts: which one isn't known.
        let list = if ok { &mut fine } else { &mut wrong };
        if (!ok || said) && !list.contains(name) {
            list.push(*name);
        }
    }
    (wrong, fine)
}

fn own_remote(remote: &str, place: &Place) -> bool {
    let name = Path::new(remote);
    let name = name.strip_prefix(&place.runtime).unwrap_or(name);
    ["", "pipewire-0", "pipewire-0-manager"].contains(&name.to_str().unwrap_or("?"))
}

fn leads_to_roots(entry: &str, place: &Place, roots: impl Fn(&Path) -> bool) -> bool {
    let mut entry = entry.to_owned();
    if entry.contains('$') {
        if entry.contains("..") {
            return false;
        }
        // What the loader puts there. The two that are names of system
        // directories only have to stay below what is before them.
        for (token, value) in [
            ("ORIGIN", place.origin.to_string_lossy().as_ref()),
            ("LIB", "lib"),
            ("PLATFORM", "x86_64"),
        ] {
            entry = entry
                .replace(&format!("${{{token}}}"), value)
                .replace(&format!("${token}"), value);
        }
    }
    roots(&place.cwd.join(entry))
}

/// What is worth a line in the log and no report.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Note {
    /// It was started with these variables, which lead to root's files only.
    StartedWith(Role, Vec<&'static str>),
    /// Root's program of the right name, at a path that isn't in the table.
    Elsewhere(Role, PathBuf),
    /// It couldn't be looked at.
    NotKnown(About),
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Note::StartedWith(r, v) => write!(
                f,
                "{} was started with {}, which leads to root's files only",
                r.words(),
                v.join(" and ")
            ),
            Note::Elsewhere(r, p) => {
                write!(f, "{} is {p:?}, which isn't in Faro's table", r.words())
            }
            Note::NotKnown(a) => write!(f, "{} couldn't be looked at", a.words()),
        }
    }
}

/// What one look came to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Look {
    pub found: Vec<Finding>,
    pub notes: BTreeSet<Note>,
    /// What couldn't be asked. Anything else that isn't in `found` is in
    /// order. `notes` has the cause: a bus that says nothing leaves
    /// everything unknown that it would have said.
    pub unknown: BTreeSet<About>,
}

#[cfg(target_os = "linux")]
pub use imp::{connect_as, look, look_at};

#[cfg(target_os = "linux")]
mod imp {
    use super::{variables, About, Finding, Look, Note, Place, Role};
    use crate::gnome;
    use crate::integrity::others_can_change;
    use crate::{launch, netlink, procfs};
    use std::collections::BTreeSet;
    use std::io::{self, Read as _};
    use std::os::fd::{AsFd as _, AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use zbus::names::{BusName, OwnedUniqueName};

    /// How long the conversation with one account's bus may take, and how
    /// long one call.
    const LIMIT: Duration = Duration::from_secs(10);
    const CALL_LIMIT: Duration = Duration::from_secs(3);
    /// How long a program may take to accept a connection.
    const ACCEPT_LIMIT: Duration = Duration::from_secs(2);
    /// As much as is read of a process's variables. The kernel lets one start
    /// with six megabytes of them, when its stack may grow large enough.
    const ENVIRON_LIMIT: u64 = 8 * 1024 * 1024;

    /// Look at `roles` in the session of account `uid`. Run as root.
    pub async fn look(uid: u32, roles: &[Role]) -> Look {
        look_at(&PathBuf::from(format!("/run/user/{uid}")), uid, roles).await
    }

    /// As [`look`], with the account's runtime directory (tests).
    pub async fn look_at(runtime: &Path, uid: u32, roles: &[Role]) -> Look {
        let mut found = BTreeSet::new();
        let mut notes = BTreeSet::new();
        // Why may be the member's words, so only what is noted at the usual
        // level.
        let mut not_known = |what: About, why: &str| {
            let note = Note::NotKnown(what);
            tracing::debug!(uid, %note, ?why, "a look at a session's programs");
            notes.insert(note);
        };
        // What the bus has to say, until it has.
        let mut unsaid = BTreeSet::new();
        const NO_SOCKET: &str = "there is no socket";
        let mut programs = Vec::new();
        if roles.contains(&Role::Bus) {
            unsaid.insert(About::Program(Role::Bus));
            for role in roles.iter().filter(|r| !r.bus_names().is_empty()) {
                unsaid.insert(About::Program(*role));
            }
            if roles.contains(&Role::GnomeShell) {
                unsaid.insert(About::Extension);
            }
            let asked = tokio::time::timeout(LIMIT, async {
                let Some(bus) = connect_as(runtime, "bus", uid).map_err(|e| e.to_string())? else {
                    return Err(NO_SOCKET.to_owned());
                };
                ask(bus, uid, roles, &mut programs, &mut found, &mut unsaid).await
            })
            .await;
            match asked {
                Ok(Ok(None)) => {}
                Ok(Ok(Some(why))) => not_known(About::Extension, &why),
                // What it did say is looked at all the same.
                Ok(Err(why)) => not_known(About::Program(Role::Bus), &why),
                Err(_) => not_known(About::Program(Role::Bus), "no answer in time"),
            }
        }
        if roles.contains(&Role::PipeWire) {
            match connect_as(runtime, "pipewire-0", uid) {
                Ok(None) => not_known(About::Program(Role::PipeWire), NO_SOCKET),
                Ok(Some(socket)) => match holder(Role::PipeWire, &socket).await {
                    Ok(Some(pid)) => programs.push((Role::PipeWire, pid)),
                    Ok(None) => _ = found.insert(Finding::NotTheSystems(Role::PipeWire)),
                    Err(e) => not_known(About::Program(Role::PipeWire), &e.to_string()),
                },
                Err(e) => not_known(About::Program(Role::PipeWire), &e.to_string()),
            }
        }
        if roles.contains(&Role::Sway) {
            // Any of the account's that runs the system's file. One of the
            // member's own making isn't the session's: that was looked at when
            // the agent was started, and a sway may run in a sway's window.
            for pid in procfs::all_pids() {
                let its = procfs::status(pid).is_some_and(|s| s.uids[0] == uid)
                    && runs_a_file_of(pid, Role::Sway)
                    && procfs::installed_program(pid)
                        .is_ok_and(|p| p.is_some_and(|p| others_can_change(&p).is_none()));
                if its {
                    programs.push((Role::Sway, pid));
                }
            }
        }
        if roles.contains(&Role::SessionManager) {
            // It has no name anywhere, and what it can do is only to link
            // streams, which the agent watches: whoever runs its file.
            for pid in procfs::all_pids() {
                let its = procfs::status(pid).is_some_and(|s| s.uids[0] == uid)
                    && runs_a_file_of(pid, Role::SessionManager);
                if its {
                    programs.push((Role::SessionManager, pid));
                }
            }
        }
        for (role, pid) in programs {
            inspect(role, pid, runtime, &mut found, &mut notes);
        }
        let noted = notes.iter().filter_map(|n| match n {
            Note::NotKnown(what) => Some(*what),
            _ => None,
        });
        Look {
            found: found.into_iter().collect(),
            unknown: unsaid.into_iter().chain(noted).collect(),
            notes,
        }
    }

    /// Everything the session bus can say: `names` gets which process holds
    /// each name, and `unsaid` loses what it did say. What it gives back is
    /// why GNOME Shell didn't answer; an error is why the bus didn't.
    async fn ask(
        bus: UnixStream,
        uid: u32,
        roles: &[Role],
        names: &mut Vec<(Role, u32)>,
        found: &mut BTreeSet<Finding>,
        unsaid: &mut BTreeSet<About>,
    ) -> Result<Option<String>, String> {
        match holder(Role::Bus, &bus).await.map_err(|e| e.to_string())? {
            Some(pid) => names.push((Role::Bus, pid)),
            None => {
                found.insert(Finding::NotTheSystems(Role::Bus));
                unsaid.remove(&About::Program(Role::Bus));
                // Nothing it says is worth asking.
                return Ok(None);
            }
        }
        let bus = tokio::net::UnixStream::from_std(bus).map_err(|e| e.to_string())?;
        launch::limited(bus, launch::MANAGER_READ_LIMIT, async |ours| {
            let conn = zbus::connection::Builder::unix_stream(ours)
                .user_id(uid)
                .method_timeout(CALL_LIMIT)
                .build()
                .await?;
            let bus = zbus::fdo::DBusProxy::new(&conn).await?;
            // The first thing it didn't say; the rest is asked all the same.
            let mut refused = None;
            let mut shell_silent = None;
            for &role in roles {
                let mut said = true;
                for &name in role.bus_names() {
                    let (owner, pid) = match who_holds(&bus, name).await {
                        Ok(Some(it)) => it,
                        Ok(None) => continue,
                        Err(e) => {
                            if is_refusal(&e) {
                                found.insert(Finding::BusRefuses);
                            }
                            refused.get_or_insert(e.into());
                            said = false;
                            continue;
                        }
                    };
                    names.push((role, pid));
                    if name == gnome::SHELL_NAME && runs_a_file_of(pid, role) {
                        match gnome::runs_another_copy(&conn, &owner).await {
                            Ok(false) => {}
                            Ok(true) => _ = found.insert(Finding::AnotherExtension),
                            Err(e) => shell_silent = Some(e),
                        }
                    }
                }
                if said && role != Role::Bus {
                    unsaid.remove(&About::Program(role));
                }
                // Without the system's shell nothing runs it.
                if said && role == Role::GnomeShell && shell_silent.is_none() {
                    unsaid.remove(&About::Extension);
                }
            }
            match refused {
                Some(e) => Err(e),
                None => {
                    unsaid.remove(&About::Program(Role::Bus));
                    Ok(shell_silent)
                }
            }
        })
        .await
        .map_err(|e| e.to_string())
    }

    /// The connection that holds `name` and its process. `None` when nobody
    /// does, or it left the bus since.
    async fn who_holds(
        bus: &zbus::fdo::DBusProxy<'_>,
        name: &'static str,
    ) -> Result<Option<(OwnedUniqueName, u32)>, zbus::fdo::Error> {
        let said = async {
            let name = BusName::try_from(name).map_err(zbus::Error::from)?;
            let owner = bus.get_name_owner(name).await?;
            let pid = bus.get_connection_unix_process_id(owner.clone().into());
            let pid = pid.await?;
            Ok((owner, pid))
        };
        match said.await {
            Ok(it) => Ok(Some(it)),
            Err(zbus::fdo::Error::NameHasNoOwner(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Whether this answer comes only from a bus that was set up so: it
    /// forbids the question, or connects programs in a way that tells it
    /// nothing of them (over TCP), which the session's own never do.
    fn is_refusal(e: &zbus::fdo::Error) -> bool {
        use zbus::fdo::Error::*;
        matches!(e, AccessDenied(_) | UnixProcessIdUnknown(_))
    }

    /// Whether process `pid` runs a file called as one of `role`'s.
    fn runs_a_file_of(pid: u32, role: Role) -> bool {
        std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| {
            exe.to_str()
                .is_some_and(|exe| role.is_system_s(Path::new(procfs::without_deleted(exe))))
        })
    }

    /// The process that runs one of `role`'s files and holds the other end
    /// of `socket`. `Ok(None)`: another program does, or did and closed it,
    /// which the system's don't. An error: nobody has accepted the
    /// connection, or the kernel doesn't say.
    async fn holder(role: Role, socket: &UnixStream) -> io::Result<Option<u32>> {
        let mut peer = 0;
        for wait in 0..=20 {
            if wait > 0 {
                tokio::time::sleep(ACCEPT_LIMIT / 20).await;
            }
            peer = netlink::unix_peer(socket.as_fd())?;
            if peer != 0 {
                break;
            }
            if hung_up(socket) {
                return Ok(None);
            }
        }
        if peer == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let peer = PathBuf::from(format!("socket:[{peer}]"));
        // Only the system's own are searched: how many files the member's
        // other programs have open is theirs to choose.
        let holds = |pid: &u32| {
            runs_a_file_of(*pid, role)
                && std::fs::read_dir(format!("/proc/{pid}/fd")).is_ok_and(|fds| {
                    fds.flatten()
                        .any(|fd| std::fs::read_link(fd.path()).is_ok_and(|l| l == peer))
                })
        };
        Ok(procfs::all_pids().into_iter().find(holds))
    }

    /// Whether the other end is closed.
    fn hung_up(socket: &UnixStream) -> bool {
        let mut poll = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        // SAFETY: one valid entry, and no wait.
        unsafe { libc::poll(&raw mut poll, 1, 0) == 1 && poll.revents & libc::POLLHUP != 0 }
    }

    /// What is wrong with process `pid` as the session's `role`. Nothing of
    /// one that has ended.
    fn inspect(
        role: Role,
        pid: u32,
        runtime: &Path,
        found: &mut BTreeSet<Finding>,
        notes: &mut BTreeSet<Note>,
    ) {
        let Some(started) = procfs::start_time(pid) else {
            return;
        };
        let (mut wrong, mut noted) = (Vec::new(), Vec::new());
        let program = match procfs::installed_program(pid) {
            Ok(p) => p,
            // It is ending.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => {
                tracing::warn!(role = role.words(), error = %e, "can't see which file a session program runs");
                notes.insert(Note::NotKnown(About::Program(role)));
                return;
            }
        };
        match program {
            Some(p) if role.is_system_s(&p) && others_can_change(&p).is_none() => {
                if !role.files().iter().any(|f| Path::new(f) == p) {
                    noted.push(Note::Elsewhere(role, p.clone()));
                }
                match its_variables(pid, &p, runtime) {
                    Ok((set, fine)) => {
                        wrong.extend(set.into_iter().map(|v| Finding::StartedWith(role, v)));
                        if !fine.is_empty() {
                            noted.push(Note::StartedWith(role, fine));
                        }
                    }
                    Err(e) => {
                        tracing::debug!(role = role.words(), error = %e, "can't read a session program's variables");
                        noted.push(Note::NotKnown(About::Program(role)));
                    }
                }
                if procfs::tracer(pid).is_some() {
                    wrong.push(Finding::Debugged(role));
                }
            }
            _ => wrong.push(Finding::NotTheSystems(role)),
        }
        // All of it was about that process.
        if procfs::start_time(pid) == Some(started) {
            found.extend(wrong);
            notes.extend(noted);
        }
    }

    fn its_variables(
        pid: u32,
        program: &Path,
        runtime: &Path,
    ) -> io::Result<(Vec<&'static str>, Vec<&'static str>)> {
        let mut environ = Vec::new();
        std::fs::File::open(format!("/proc/{pid}/environ"))?
            .take(ENVIRON_LIMIT)
            .read_to_end(&mut environ)?;
        let place = Place {
            runtime: runtime.to_owned(),
            cwd: std::fs::read_link(format!("/proc/{pid}/cwd")).unwrap_or_else(|_| "/".into()),
            origin: program.parent().unwrap_or(Path::new("/")).to_owned(),
        };
        let roots = |p: &Path| others_can_change(p).is_none();
        Ok(variables(&environ, &place, roots))
    }

    /// Connect to the socket `name` in `runtime`, as account `uid`: a session
    /// bus admits nobody else, root included. `None`: there is none.
    ///
    /// Both are the member's to change, so no link is followed, and the
    /// socket must be theirs. It never waits: a socket that nobody accepts
    /// from can be full.
    pub fn connect_as(runtime: &Path, name: &str, uid: u32) -> io::Result<Option<UnixStream>> {
        let open = |path: &Path, flags| {
            let mut o = std::fs::OpenOptions::new();
            o.read(true)
                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | flags);
            match o.open(path) {
                Ok(f) => Ok(Some(f)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        };
        let refused = |why: &str| io::Error::new(io::ErrorKind::PermissionDenied, why.to_owned());
        let Some(dir) = open(runtime, libc::O_DIRECTORY)? else {
            return Ok(None);
        };
        let at = format!("/proc/self/fd/{}/{name}", dir.as_raw_fd());
        let Some(file) = open(Path::new(&at), 0)? else {
            return Ok(None);
        };
        let is = file.metadata()?;
        if !is.file_type().is_socket() || is.uid() != uid {
            return Err(refused("not a socket of the account's"));
        }
        let target = format!("/proc/self/fd/{}", file.as_raw_fd());
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        if me == uid {
            return connect(&target).map(Some);
        }
        // The kernel tells the other side who connected. A thread of its own
        // is that account for the moment: the C library would change every
        // thread, the system call changes the one that makes it. The real and
        // the saved uid stay root's, so the member can't touch it.
        let become_user = move || {
            let become_it = |euid: u32| {
                let keep: libc::c_long = -1;
                // SAFETY: a plain system call with integer arguments.
                let rc = unsafe {
                    libc::syscall(libc::SYS_setresuid, keep, libc::c_long::from(euid), keep)
                };
                if rc == 0 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                }
            };
            become_it(uid)?;
            let connected = connect(&target);
            become_it(me)?;
            connected.map(Some)
        };
        std::thread::Builder::new()
            .name("faro-as-user".into())
            .spawn(become_user)?
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("the thread ended")))
    }

    /// Connect without waiting; the stream doesn't wait either.
    fn connect(path: &str) -> io::Result<UnixStream> {
        // SAFETY: a plain system call with integer arguments.
        let raw = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just opened, and nothing else owns it.
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: an all-zero address is a valid one to fill.
        let mut to: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        to.sun_family = libc::AF_UNIX as libc::sa_family_t;
        if path.len() >= to.sun_path.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        for (to, from) in to.sun_path.iter_mut().zip(path.bytes()) {
            *to = from as libc::c_char;
        }
        // SAFETY: `to` is a whole address, its path ends in a zero.
        let rc = unsafe {
            libc::connect(
                socket.as_raw_fd(),
                (&raw const to).cast(),
                std::mem::size_of_val(&to) as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(socket.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(t: &str, d: &str) -> SessionKind {
        SessionKind::from_vars(Some(t), Some(d)).unwrap()
    }

    #[test]
    fn each_desktop_has_its_own() {
        let of = |t, d| Role::of(&kind(t, d));
        assert!(of("wayland", "ubuntu:GNOME").contains(&Role::GnomeShell));
        assert!(!of("wayland", "GNOME").contains(&Role::Kwin));
        assert!(of("wayland", "KDE").contains(&Role::KdePortal));
        // KWin on X11 is another program with the same name on the bus.
        for d in ["KDE", "Budgie:GNOME", "XFCE"] {
            assert_eq!(of("x11", d), [Role::Bus], "{d}");
        }
        assert_eq!(of("wayland", "sway"), [Role::Bus, Role::Sway]);
        // Best effort, whatever they are.
        assert_eq!(of("wayland", "Hyprland"), [Role::Bus]);
    }

    #[test]
    fn the_table_is_of_whole_paths_below_usr() {
        use Role::*;
        for r in [
            Bus,
            Portal,
            GnomePortal,
            KdePortal,
            GnomeShell,
            Kwin,
            Sway,
            PipeWire,
            SessionManager,
        ] {
            assert!(!r.files().is_empty());
            for f in r.files() {
                assert!(f.starts_with("/usr/"), "{f}");
                assert!(r.is_system_s(Path::new(f)), "{f}");
            }
            assert!(!r.is_system_s(Path::new("/usr/bin/python3.12")), "{r:?}");
            assert!(!r.is_system_s(Path::new("/")), "{r:?}");
        }
        assert!(Role::Portal.is_system_s(Path::new("/usr/lib64/xdg-desktop-portal")));
        assert!(!Role::Portal.is_system_s(Path::new("/usr/libexec/xdg-desktop-portal-gtk")));
    }

    #[test]
    fn components() {
        for (finding, want) in [
            (
                Finding::NotTheSystems(Role::PipeWire),
                "screen sharing service (not the system's): PipeWire",
            ),
            (
                Finding::StartedWith(Role::Kwin, "LD_PRELOAD"),
                "screen sharing service (started with LD_PRELOAD): KWin",
            ),
            (
                Finding::Debugged(Role::GnomeShell),
                "screen sharing service (being debugged): GNOME Shell",
            ),
            (
                Finding::AnotherExtension,
                "GNOME Shell extension (not Faro's copy)",
            ),
        ] {
            assert_eq!(finding.component(), want);
        }
    }

    /// Everything outside /home and /run is root's here.
    fn read(environ: &str) -> (Vec<&'static str>, Vec<&'static str>) {
        let place = Place {
            runtime: "/run/user/1000".into(),
            cwd: "/home/alex".into(),
            origin: "/usr/bin".into(),
        };
        variables(environ.replace('\n', "\0").as_bytes(), &place, |p| {
            !p.starts_with("/home") && !p.starts_with("/run")
        })
    }

    #[test]
    fn variables_that_lead_to_the_member_s_files() {
        for bad in [
            "LD_PRELOAD=/home/alex/x.so",
            "LD_PRELOAD=/usr/lib/a.so /home/alex/x.so",
            "LD_PRELOAD=/usr/lib/a.so:./x.so",
            "LD_AUDIT=/home/alex/x.so",
            "LD_LIBRARY_PATH=/opt/driver:/home/alex/lib",
            // An empty entry is the working directory.
            "LD_LIBRARY_PATH=/opt/driver:",
            "LD_LIBRARY_PATH=lib",
            "LD_LIBRARY_PATH=/home/alex/$LIB",
            "LD_PRELOAD=/usr/$LIB/../../../home/alex/x.so",
            "PIPEWIRE_MODULE_DIR=/home/alex/modules",
            "SPA_PLUGIN_DIR=/home/alex/spa",
            "PIPEWIRE_CONFIG_DIR=/home/alex/pw",
            "PIPEWIRE_RUNTIME_DIR=/run/user/1000/mine",
            "PIPEWIRE_REMOTE=/run/user/1000/mine/pipewire-0",
            "PIPEWIRE_REMOTE=mine",
            "XDG_RUNTIME_DIR=/home/alex/run",
        ] {
            let name = bad.split('=').next().unwrap();
            assert_eq!(
                read(&format!("HOME=/home/alex\n{bad}\nA=b\n")).0,
                [name],
                "{bad}"
            );
        }
        // Set twice.
        let twice = "LD_PRELOAD=/usr/lib/a.so\nLD_PRELOAD=/home/alex/x.so";
        assert_eq!(read(twice), (vec!["LD_PRELOAD"], vec!["LD_PRELOAD"]));
    }

    #[test]
    fn variables_that_lead_to_root_s_files_are_only_noted() {
        for (fine, noted) in [
            ("LD_PRELOAD=libgamemodeauto.so.0", true),
            ("LD_PRELOAD=/usr/$LIB/libx.so:${ORIGIN}/y.so", true),
            ("LD_LIBRARY_PATH=/opt/driver:/usr/lib/nvidia", true),
            ("SPA_PLUGIN_DIR=/usr/lib/spa-0.2", true),
            ("LD_PRELOAD=", false),
            ("XDG_RUNTIME_DIR=/run/user/1000", false),
            ("PIPEWIRE_RUNTIME_DIR=/run/user/1000/", false),
            ("PIPEWIRE_REMOTE=[pipewire-0-manager,pipewire-0]", false),
            ("PIPEWIRE_REMOTE=/run/user/1000/pipewire-0", false),
            ("PATH=/home/alex/bin", false),
            ("MY_LD_PRELOAD=/home/alex/x.so", false),
            ("LD_PRELOAD", false),
        ] {
            let name: Vec<_> = noted
                .then(|| fine.split('=').next().unwrap())
                .into_iter()
                .collect();
            assert_eq!(read(fine), (vec![], name), "{fine}");
        }
    }
}
