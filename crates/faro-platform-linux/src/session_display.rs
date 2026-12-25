//! Which display a session's agent is started on, and whose it is
//! (LINUX.md §5.2 step 2, §4 principle 2).
//!
//! An agent on the wrong display captures the wrong thing and nobody
//! notices: every capture works. A member can bring that about, because the
//! usual place to find a display's address is the environment of their own
//! systemd manager, which they can change (`systemctl --user
//! set-environment DISPLAY=:9`, with an empty `Xvfb :9` of their own). So the
//! service takes an address only as a hint, goes to the socket itself, asks
//! the kernel which process is behind it (`SO_PEERCRED`), and starts no
//! agent unless that process is **this session's display server**. A session
//! left without an agent is reported (`unmonitored_user_session`).
//!
//! **Where the address comes from** ([`find_display`]), in this order:
//!
//! | Session | |
//! |---|---|
//! | A desktop started from a text console | the display server that was found there ([`crate::display_server`]), nothing else |
//! | X11 | logind's `Display`; without one, the X server found in the session's control group; then the manager's `DISPLAY` |
//! | Wayland | the compositor found in the session's control group; then the manager's `WAYLAND_DISPLAY` |
//!
//! **What an X server must be** ([`check_x_server`]): the system's own
//! program (the file is root's, and is called `Xorg`), not one that draws
//! to no screen (`Xvfb`, `Xephyr`, `Xvnc`, Xwayland), except in a session
//! that isn't at a seat, whose screen is such a server. And it must belong
//! to the session, in one of three ways ([`Owned`]):
//!
//! * it runs in the session's control group, or comes from the session's
//!   leader process (GDM; `startx`; SDDM with a rootless server);
//! * the display manager started it as root next to the session (SDDM and
//!   LightDM): its real uid is 0, it isn't in any user's part of the control
//!   groups, and its parent is also an ancestor of the session's leader. A
//!   member can't make such a process.
//!
//! **What a compositor must be** ([`check_compositor`]): a system program too
//! (the file is root's; which one it is isn't asked, as there are many), run
//! by the account in the session's control group, or in the account's systemd
//! manager, where GNOME and Plasma put theirs. The manager is shared by all
//! of the account's sessions, so the launcher sorts out which session has it
//! (`faro-service`'s `source::linux_agents`).
//!
//! **Which desktop** ([`choose_desktop`]) decides how the agent captures, so
//! that isn't left to the manager's `XDG_CURRENT_DESKTOP` either: logind's
//! `Desktop` first, then the program that is really listening.
//!
//! **Not checked, or not known:**
//!
//! * Which process each display manager makes the X server's parent is from
//!   their source and documentation. No real one has been run with this.
//! * A member can start the real `Xorg` with a driver that draws to memory
//!   (`dummy`) from inside the session's own control group. It passes. The
//!   agent only goes there if logind names it, or if logind names none and
//!   it is the likelier of the two servers in the session (the one with the
//!   graphics card open comes first).
//! * Any system program passes as a compositor: a headless one, or an
//!   interpreter (`python3`) with a script of the member's that listens at
//!   such a socket.
//! * A file counts as the system's by its owner and mode, and its name is
//!   believed if root alone could mount it there. Whether a member can have
//!   a disk of their own mounted by the system that holds such a file,
//!   called `Xorg`, was not looked into. Where the kernel lets people make
//!   hard links to files of others (`fs.protected_hardlinks=0`;
//!   distributions set 1), a link to `Xvfb` called `Xorg` would pass.
//! * The check is made when the agent starts. An X server that dies ends the
//!   session; an agent that connects again is not checked again.

use crate::agent_env::{check_var, local_display_number, runtime_dir, AgentSession, FileFacts};
use crate::desktop::Desktop;
use crate::display_server::{DisplayKind, DisplayServer, Home};
use std::path::{Path, PathBuf};

/// The process behind a display socket, as far as the rules care.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerProcess {
    pub pid: u32,
    /// The account that started it (its real uid).
    pub uid: u32,
    /// The file it runs, if that is a file of root's nobody else can change
    /// and its name can be believed. A member can give a program any name in
    /// a mount namespace of their own, and start it from outside too. So
    /// both the process and the mount its file is on must be where only root
    /// can mount things, and the service must see the same file under the
    /// name, unless an update has replaced it.
    pub program: Option<PathBuf>,
    /// Where its control group puts it.
    pub home: Option<Home>,
    /// It comes from the session's leader.
    pub under_leader: bool,
    /// Its parent, not the system's first process, is also an ancestor of
    /// the session's leader.
    pub beside_leader: bool,
    /// An X server's `-auth` file: the cookies it accepts.
    pub auth_file: Option<String>,
}

/// How a display server belongs to a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owned {
    /// It runs in the session.
    Session,
    /// The display manager started it next to the session.
    DisplayManager,
    /// It runs in the account's systemd manager, so it may be that of
    /// another session of the account.
    Account,
}

/// Why no agent can be started on the session's display. None of the texts
/// holds the display's name, which can be the member's own words.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DisplayProblem {
    #[error("the session's display isn't published yet")]
    NotPublished,
    #[error("the session's display is published, and its Xauthority file isn't yet")]
    NoXauthority,
    #[error("the session's display can't be used: {0}")]
    BadAddress(crate::agent_env::EnvRefusal),
    #[error("nothing answers at the session's display: {0}")]
    NoAnswer(String),
    #[error("the display server in the session was started by another account")]
    AnotherAccount,
    #[error("the display is that of another session of this account")]
    AnotherSession,
    #[error("the display named for the session belongs to a process outside it")]
    NotTheSessions,
    #[error(
        "the display named for the session is not an X server of the system's that shows a screen"
    )]
    NotASystemServer,
    #[error("the compositor on the session's display is not a system program")]
    NotASystemCompositor,
}

/// The programs that may be a session's X server, by file name.
#[derive(Debug, Clone)]
pub struct XServers {
    /// In a session at a seat.
    pub at_a_seat: Vec<String>,
    /// Besides those, in one that isn't (over the network).
    pub remote: Vec<String>,
}

impl Default for XServers {
    fn default() -> Self {
        let names = |n: &[&str]| n.iter().map(|n| (*n).to_owned()).collect();
        XServers {
            // `/usr/lib/xorg/Xorg` (Debian, Ubuntu), `/usr/libexec/Xorg`
            // (Fedora), `/usr/lib/Xorg` (Arch).
            at_a_seat: names(&["Xorg"]),
            remote: names(&["Xvnc", "Xtigervnc", "Xvfb", "Xephyr"]),
        }
    }
}

/// How `server` belongs to the session, if it is an X server that may.
/// See the module docs.
pub fn check_x_server(
    server: &ServerProcess,
    s: &AgentSession,
    programs: &XServers,
) -> Result<Owned, DisplayProblem> {
    let owned = match &server.home {
        Some(Home::Session { uid, id }) if (*uid, id) == (s.uid, &s.session_id) => Owned::Session,
        Some(Home::Session { uid, .. }) if *uid == s.uid => {
            return Err(DisplayProblem::AnotherSession)
        }
        None if server.uid == 0 && server.beside_leader => Owned::DisplayManager,
        Some(Home::Manager { .. }) | None if server.under_leader => Owned::Session,
        _ => return Err(DisplayProblem::NotTheSessions),
    };
    if server.uid != s.uid && server.uid != 0 {
        return Err(DisplayProblem::AnotherAccount);
    }
    let name = server.program.as_deref().and_then(Path::file_name);
    let known = name.and_then(|n| n.to_str()).is_some_and(|n| {
        let is = |list: &[String]| list.iter().any(|p| p == n);
        is(&programs.at_a_seat) || (s.remote && is(&programs.remote))
    });
    if known {
        Ok(owned)
    } else {
        Err(DisplayProblem::NotASystemServer)
    }
}

/// How `server` belongs to the session, if it is a compositor that may.
pub fn check_compositor(server: &ServerProcess, s: &AgentSession) -> Result<Owned, DisplayProblem> {
    if server.uid != s.uid {
        return Err(DisplayProblem::AnotherAccount);
    }
    let owned = match &server.home {
        Some(Home::Session { uid, id }) if (*uid, id) == (s.uid, &s.session_id) => Owned::Session,
        Some(Home::Session { uid, .. }) if *uid == s.uid => {
            return Err(DisplayProblem::AnotherSession)
        }
        _ if server.under_leader => Owned::Session,
        Some(Home::Manager { uid }) if *uid == s.uid => Owned::Account,
        _ => return Err(DisplayProblem::NotTheSessions),
    };
    if server.program.is_none() {
        return Err(DisplayProblem::NotASystemCompositor);
    }
    Ok(owned)
}

/// What finding a session's display needs to know about the computer, so it
/// can be tested without one.
pub trait DisplayFacts: FileFacts {
    /// Connect to a display's socket and see who listens there. An error
    /// says why nobody does.
    fn server(&self, socket: &Path, s: &AgentSession) -> Result<ServerProcess, String>;
    /// The display server running in the session's own control group.
    fn in_session(&self, s: &AgentSession) -> Option<DisplayServer>;
}

/// The display an agent can be started on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDisplay {
    pub kind: DisplayKind,
    /// `DISPLAY` or `WAYLAND_DISPLAY`.
    pub value: String,
    /// Its socket: the same for two sessions that would share it.
    pub socket: PathBuf,
    pub server: ServerProcess,
    pub owned: Owned,
    pub xauthority: Option<String>,
    /// The account's manager names another display.
    pub manager_differs: bool,
}

/// The value of `name` in the manager's environment (`KEY=value` strings).
pub(crate) fn var<'a>(manager: &'a [String], name: &str) -> Option<&'a str> {
    manager
        .iter()
        .find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='))
}

/// The socket of a display whose name passed [`check_var`].
fn socket_of(kind: DisplayKind, value: &str, uid: u32) -> Option<PathBuf> {
    match kind {
        DisplayKind::X11 => {
            local_display_number(value).map(|n| format!("/tmp/.X11-unix/X{n}").into())
        }
        DisplayKind::Wayland if value.starts_with('/') => Some(value.into()),
        DisplayKind::Wayland => Some(runtime_dir(uid).join(value)),
    }
}

/// Find the session's display and check that it is the session's. See the
/// module docs.
///
/// `wait_for_xauthority`: an X11 display that only logind names, with no
/// Xauthority file in sight, is an error: the desktop may be about to
/// publish both. Without it the agent goes by `~/.Xauthority`, which some
/// display managers use.
pub fn find_display(
    s: &AgentSession,
    manager: &[String],
    facts: &dyn DisplayFacts,
    programs: &XServers,
    wait_for_xauthority: bool,
) -> Result<SessionDisplay, DisplayProblem> {
    let (kind, name) = match s.kind.as_str() {
        "x11" => (DisplayKind::X11, "DISPLAY"),
        "wayland" => (DisplayKind::Wayland, "WAYLAND_DISPLAY"),
        _ => return Err(DisplayProblem::NotPublished),
    };
    let managers = var(manager, name).filter(|v| !v.is_empty());
    let mut candidates: Vec<String> = Vec::new();
    if let Some(found) = &s.found {
        if found.uid != s.uid {
            // `sudo startx`: the account's agent couldn't reach it.
            return Err(DisplayProblem::AnotherAccount);
        }
        candidates.push(found.address.clone());
    } else if kind == DisplayKind::X11 && !s.display.is_empty() {
        candidates.push(s.display.clone());
    } else {
        let own = facts.in_session(s).filter(|d| d.kind == kind);
        candidates.extend(own.map(|d| d.address));
        candidates.extend(managers.map(str::to_owned));
    }
    // Why the likeliest one won't do.
    let mut problem = None;
    for value in candidates {
        let display = usable(kind, name, &value, s, facts, programs);
        let mut display = match display {
            Ok(d) => d,
            Err(e) => {
                problem.get_or_insert(e);
                continue;
            }
        };
        let theirs = managers.and_then(|m| socket_of(kind, m, s.uid));
        display.manager_differs = managers.is_some() && theirs.as_ref() != Some(&display.socket);
        if kind == DisplayKind::X11 {
            // The file the desktop published for this display, or the one
            // the server itself was started with.
            let published = var(manager, "XAUTHORITY").filter(|_| !display.manager_differs);
            display.xauthority = [published, display.server.auth_file.as_deref()]
                .into_iter()
                .flatten()
                .find_map(|f| check_var("XAUTHORITY", f, s, facts).ok());
            if wait_for_xauthority
                && display.xauthority.is_none()
                && managers.is_none()
                && s.found.is_none()
            {
                return Err(DisplayProblem::NoXauthority);
            }
        }
        return Ok(display);
    }
    Err(problem.unwrap_or(DisplayProblem::NotPublished))
}

fn usable(
    kind: DisplayKind,
    name: &'static str,
    value: &str,
    s: &AgentSession,
    facts: &dyn DisplayFacts,
    programs: &XServers,
) -> Result<SessionDisplay, DisplayProblem> {
    let value = check_var(name, value, s, facts).map_err(DisplayProblem::BadAddress)?;
    let socket = socket_of(kind, &value, s.uid).ok_or(DisplayProblem::NotPublished)?;
    let server = facts.server(&socket, s).map_err(DisplayProblem::NoAnswer)?;
    let owned = match kind {
        DisplayKind::X11 => check_x_server(&server, s, programs)?,
        DisplayKind::Wayland => check_compositor(&server, s)?,
    };
    Ok(SessionDisplay {
        kind,
        value,
        socket,
        server,
        owned,
        xauthority: None,
        manager_differs: false,
    })
}

/// The desktop a compositor of the system's belongs to.
pub fn desktop_of_program(program: &Path) -> Option<Desktop> {
    match program.file_name()?.to_str()? {
        "gnome-shell" => Some(Desktop::Gnome),
        // The wrapper opens the socket for KWin and keeps it when KWin
        // crashes.
        "kwin_wayland" | "kwin_wayland_wrapper" => Some(Desktop::Kde),
        "sway" => Some(Desktop::Sway),
        _ => None,
    }
}

/// The desktop logind's `Desktop` names, if it is one Faro knows. Display
/// managers give logind either the desktop's name (`KDE`) or that of the
/// session's file in `/usr/share/wayland-sessions` (`ubuntu`,
/// `plasmawayland`).
pub fn desktop_of_logind(name: &str) -> Option<Desktop> {
    match Desktop::parse(name) {
        Desktop::Other(_) => {}
        known => return Some(known),
    }
    match name.to_ascii_lowercase().as_str() {
        "ubuntu"
        | "ubuntu-xorg"
        | "ubuntu-wayland"
        | "gnome-xorg"
        | "gnome-wayland"
        | "gnome-classic"
        | "gnome-classic-xorg"
        | "gnome-classic-wayland" => Some(Desktop::Gnome),
        "plasmawayland" | "plasmax11" | "plasma-wayland" | "plasma-x11" | "kde-plasma" => {
            Some(Desktop::Kde)
        }
        _ => None,
    }
}

/// The agent's `XDG_CURRENT_DESKTOP`, and a line for the log when the
/// sources don't agree. logind's word comes first, then the compositor that
/// is running, then a name of logind's that Faro doesn't know, and only then
/// the account's own systemd manager, whose value the member can change.
pub fn choose_desktop(
    logind: &str,
    program: Option<&Path>,
    manager: Option<&str>,
) -> (Option<String>, Option<&'static str>) {
    let running = program.and_then(desktop_of_program);
    let named = desktop_of_logind(logind);
    let canonical = |d: &Desktop| match d {
        Desktop::Gnome => "GNOME".to_owned(),
        Desktop::Kde => "KDE".to_owned(),
        Desktop::Sway => "sway".to_owned(),
        Desktop::Other(s) => s.clone(),
    };
    let chosen = match (&named, &running) {
        (Some(n), _) => Some(canonical(n)),
        (None, Some(r)) => Some(canonical(r)),
        (None, None) if !logind.trim().is_empty() => Some(logind.trim().to_owned()),
        (None, None) => manager.map(str::to_owned),
    };
    let differs = |d: &Desktop| {
        chosen
            .as_deref()
            .is_some_and(|c| desktop_of_logind(c).as_ref() != Some(d))
    };
    let note = if running.as_ref().is_some_and(differs) {
        Some("the compositor on the session's display is not the desktop logind names")
    } else if manager
        .and_then(desktop_of_logind)
        .as_ref()
        .is_some_and(differs)
    {
        Some("the account's systemd manager names another desktop than the session's")
    } else {
        None
    };
    (chosen, note)
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{AgentSession, DisplayFacts, DisplayServer, ServerProcess};
    use crate::display_server::{home_of, Home, Proc};
    use crate::launch::RealFiles;
    use crate::{integrity, procfs};
    use std::collections::BTreeSet;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};

    impl DisplayFacts for RealFiles {
        fn server(&self, socket: &Path, s: &AgentSession) -> Result<ServerProcess, String> {
            let pid = listener(socket).map_err(|e| e.to_string())?;
            process(pid, s.leader).ok_or_else(|| "its process has ended".into())
        }

        fn in_session(&self, s: &AgentSession) -> Option<DisplayServer> {
            let home = Home::Session {
                uid: s.uid,
                id: s.session_id.clone(),
            };
            let found = Proc::default().display_servers(&BTreeSet::from([home.clone()]));
            found.get(&home)?.server.clone()
        }
    }

    /// The process that listens at a Unix socket. It connects and closes
    /// again, and never waits: a listener whose queue is full is an error.
    pub fn listener(socket: &Path) -> io::Result<u32> {
        // SAFETY: a plain system call with integer arguments.
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just opened, and nothing else owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: an all-zero sockaddr_un is a valid value.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let path = socket.as_os_str().as_bytes();
        // One zero stays at the end.
        if path.len() >= addr.sun_path.len() {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        for (to, from) in addr.sun_path.iter_mut().zip(path) {
            *to = *from as libc::c_char;
        }
        let size = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
        // SAFETY: `addr` is a valid address of `size` bytes.
        if unsafe { libc::connect(fd.as_raw_fd(), (&raw const addr).cast(), size) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `cred` is a writable ucred and `len` is its size.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        u32::try_from(cred.pid)
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| io::Error::other("the kernel names no process for it"))
    }

    fn process(pid: u32, leader: u32) -> Option<ServerProcess> {
        let status = procfs::status(pid)?;
        let home = home_of(&procfs::cgroup(pid)?);
        let args = procfs::cmdline(pid).unwrap_or_default();
        Some(ServerProcess {
            pid,
            uid: status.uids[0],
            program: system_program(pid),
            home,
            under_leader: leader > 1 && procfs::descends_from(pid, leader),
            beside_leader: leader > 1
                && status.ppid > 1
                && procfs::descends_from(leader, status.ppid),
            auth_file: procfs::option_value(&args, "-auth").map(str::to_owned),
        })
    }

    /// See [`ServerProcess::program`]. A file that an update has since
    /// replaced still counts, under the name it had: nothing is there to
    /// compare it with. The comparison alone wouldn't do for the others
    /// either, since what is under the name can be the member's link to the
    /// same file.
    fn system_program(pid: u32) -> Option<PathBuf> {
        // Opened once, so that all of this is about one file.
        let exe = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(format!("/proc/{pid}/exe"))
            .ok()?;
        let file = exe.metadata().ok()?;
        if integrity::mode_problem(file.uid(), file.mode()).is_some()
            || !procfs::in_roots_mounts(pid, &exe)
        {
            return None;
        }
        let link = std::fs::read_link(format!("/proc/self/fd/{}", exe.as_raw_fd())).ok()?;
        let link = link.to_str()?;
        let name = Path::new(procfs::without_deleted(link));
        let replaced = name.as_os_str().len() < link.len();
        let same = std::fs::metadata(name)
            .is_ok_and(|seen| (seen.dev(), seen.ino()) == (file.dev(), file.ino()));
        (same || replaced).then(|| name.to_owned())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_listener_is_named_and_never_waited_for() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("s");
            assert!(listener(&path).is_err());
            let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
            assert_eq!(listener(&path).unwrap(), std::process::id());
            // Nobody accepts: once the queue is full it says so at once.
            // SAFETY: `l` is an open listening socket.
            unsafe { libc::listen(l.as_raw_fd(), 0) };
            let waiting: Vec<_> = (0..3).map(|_| listener(&path)).collect();
            assert!(waiting.iter().any(Result::is_err), "{waiting:?}");
        }
    }
}

#[cfg(target_os = "linux")]
pub use imp::listener;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn session(kind: &str) -> AgentSession {
        AgentSession {
            session_id: "2".into(),
            uid: 1000,
            user: "alex".into(),
            home: "/home/alex".into(),
            kind: kind.into(),
            ..Default::default()
        }
    }

    fn in_session(id: &str) -> Option<Home> {
        Some(Home::Session {
            uid: 1000,
            id: id.into(),
        })
    }

    fn program(path: &str) -> Option<PathBuf> {
        Some(path.into())
    }

    /// GDM's Xorg, in the session's scope.
    fn xorg() -> ServerProcess {
        ServerProcess {
            pid: 50,
            uid: 1000,
            program: program("/usr/lib/xorg/Xorg"),
            home: in_session("2"),
            under_leader: true,
            ..Default::default()
        }
    }

    #[test]
    fn whose_x_server() {
        use DisplayProblem as P;
        let s = session("x11");
        let remote = AgentSession {
            remote: true,
            ..s.clone()
        };
        let with = |f: &dyn Fn(&mut ServerProcess)| {
            let mut p = xorg();
            f(&mut p);
            p
        };
        // What the display manager starts as root next to the session.
        let beside = with(&|p| {
            p.uid = 0;
            p.home = None;
            p.under_leader = false;
            p.beside_leader = true;
        });
        for (what, server, s, want) in [
            ("GDM", xorg(), &s, Ok(Owned::Session)),
            ("SDDM", beside.clone(), &s, Ok(Owned::DisplayManager)),
            (
                "root's in the session (a setuid Xorg's effective uid doesn't count)",
                with(&|p| p.uid = 0),
                &s,
                Ok(Owned::Session),
            ),
            (
                "under the leader, in no user's group",
                with(&|p| p.home = None),
                &s,
                Ok(Owned::Session),
            ),
            (
                "a member's process that looks like SDDM's",
                ServerProcess {
                    uid: 1000,
                    ..beside.clone()
                },
                &s,
                Err(P::NotTheSessions),
            ),
            (
                "root's, from elsewhere",
                ServerProcess {
                    beside_leader: false,
                    ..beside
                },
                &s,
                Err(P::NotTheSessions),
            ),
            (
                "started from a desktop's terminal",
                with(&|p| {
                    p.home = Some(Home::Manager { uid: 1000 });
                    p.under_leader = false;
                }),
                &s,
                Err(P::NotTheSessions),
            ),
            (
                "another session's",
                with(&|p| p.home = in_session("3")),
                &s,
                Err(P::AnotherSession),
            ),
            (
                "another account's session",
                with(&|p| {
                    p.home = Some(Home::Session {
                        uid: 1001,
                        id: "2".into(),
                    });
                }),
                &s,
                Err(P::NotTheSessions),
            ),
            (
                "Xvfb",
                with(&|p| p.program = program("/usr/bin/Xvfb")),
                &s,
                Err(P::NotASystemServer),
            ),
            (
                "Xwayland",
                with(&|p| p.program = program("/usr/bin/Xwayland")),
                &remote,
                Err(P::NotASystemServer),
            ),
            (
                "a program of the member's",
                with(&|p| p.program = None),
                &s,
                Err(P::NotASystemServer),
            ),
            (
                "a proxy of the system's",
                with(&|p| p.program = program("/usr/bin/socat")),
                &s,
                Err(P::NotASystemServer),
            ),
            (
                "Xvnc, over the network",
                with(&|p| p.program = program("/usr/bin/Xvnc")),
                &remote,
                Ok(Owned::Session),
            ),
        ] {
            assert_eq!(
                check_x_server(&server, s, &XServers::default()),
                want,
                "{what}"
            );
        }
    }

    #[test]
    fn whose_compositor() {
        let s = session("wayland");
        let shell = |home: Option<Home>, uid| ServerProcess {
            uid,
            home,
            program: program("/usr/bin/gnome-shell"),
            ..Default::default()
        };
        let own = |home: Option<Home>| ServerProcess {
            program: None,
            ..shell(home, 1000)
        };
        let manager = |uid| Some(Home::Manager { uid });
        for (server, want) in [
            (shell(in_session("2"), 1000), Ok(Owned::Session)),
            (shell(manager(1000), 1000), Ok(Owned::Account)),
            // A program of the member's, wherever it runs.
            (
                own(in_session("2")),
                Err(DisplayProblem::NotASystemCompositor),
            ),
            (
                own(manager(1000)),
                Err(DisplayProblem::NotASystemCompositor),
            ),
            (
                shell(in_session("3"), 1000),
                Err(DisplayProblem::AnotherSession),
            ),
            (
                shell(manager(1001), 1000),
                Err(DisplayProblem::NotTheSessions),
            ),
            (shell(None, 1000), Err(DisplayProblem::NotTheSessions)),
            (
                shell(in_session("2"), 0),
                Err(DisplayProblem::AnotherAccount),
            ),
        ] {
            assert_eq!(check_compositor(&server, &s), want, "{server:?}");
        }
    }

    /// The sockets and files there are, and who listens.
    #[derive(Default)]
    struct Fake {
        servers: HashMap<PathBuf, ServerProcess>,
        files: HashMap<PathBuf, u32>,
        own: Option<DisplayServer>,
    }

    impl FileFacts for Fake {
        fn socket_owner(&self, path: &Path) -> Option<(u32, bool)> {
            self.servers.get(path).map(|p| (p.uid, true))
        }
        fn file_owner(&self, path: &Path) -> Option<(u32, bool)> {
            self.files.get(path).map(|o| (*o, true))
        }
    }

    impl DisplayFacts for Fake {
        fn server(&self, socket: &Path, _: &AgentSession) -> Result<ServerProcess, String> {
            self.servers.get(socket).cloned().ok_or("refused".into())
        }
        fn in_session(&self, _: &AgentSession) -> Option<DisplayServer> {
            self.own.clone()
        }
    }

    fn found(address: &str, kind: DisplayKind) -> DisplayServer {
        DisplayServer {
            pid: 50,
            uid: 1000,
            started: 1,
            kind,
            address: address.into(),
        }
    }

    fn vars(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn find(s: &AgentSession, m: &[&str], f: &Fake) -> Result<SessionDisplay, DisplayProblem> {
        find_display(s, &vars(m), f, &XServers::default(), true)
    }

    /// The attack: an empty X server of the member's, named in their
    /// systemd manager.
    #[test]
    fn a_display_of_the_members_own_is_never_used() {
        let mut f = Fake::default();
        f.files.insert("/run/user/1000/xauth".into(), 1000);
        f.servers.insert("/tmp/.X11-unix/X0".into(), xorg());
        let theirs = ServerProcess {
            program: program("/usr/bin/Xvfb"),
            home: Some(Home::Manager { uid: 1000 }),
            under_leader: false,
            ..xorg()
        };
        f.servers.insert("/tmp/.X11-unix/X9".into(), theirs);
        let m = ["DISPLAY=:9", "XAUTHORITY=/run/user/1000/xauth"];

        // logind names the real one.
        let mut s = session("x11");
        s.display = ":0".into();
        let d = find(&s, &m, &f).unwrap();
        assert_eq!((d.value.as_str(), d.manager_differs), (":0", true));
        assert_eq!(d.xauthority, None, "that file is for :9");

        // It names none: the one in the session is used.
        s.display.clear();
        f.own = Some(found(":0", DisplayKind::X11));
        assert_eq!(find(&s, &m, &f).unwrap().value, ":0");

        // There is none: no agent.
        f.own = None;
        assert_eq!(find(&s, &m, &f), Err(DisplayProblem::NotTheSessions));
        // The honest one is found that way too.
        let d = find(&s, &["DISPLAY=:0.0", "XAUTHORITY=/run/user/1000/xauth"], &f).unwrap();
        assert_eq!((d.value.as_str(), d.manager_differs), (":0.0", false));
        assert_eq!(d.xauthority.as_deref(), Some("/run/user/1000/xauth"));
    }

    #[test]
    fn the_xauthority_file_is_waited_for() {
        let mut f = Fake::default();
        f.servers.insert("/tmp/.X11-unix/X0".into(), xorg());
        let mut s = session("x11");
        s.display = ":0".into();
        assert_eq!(find(&s, &[], &f), Err(DisplayProblem::NoXauthority));
        // Long enough: it may be ~/.Xauthority.
        let d = find_display(&s, &[], &f, &XServers::default(), false).unwrap();
        assert_eq!(d.xauthority, None);
        // The desktop has published its display, without a file.
        assert_eq!(find(&s, &["DISPLAY=:0"], &f).unwrap().xauthority, None);
        // The server was started with one the member can read.
        let server = f.servers.get_mut(Path::new("/tmp/.X11-unix/X0")).unwrap();
        server.auth_file = Some("/run/user/1000/gdm/Xauthority".into());
        assert_eq!(find(&s, &[], &f), Err(DisplayProblem::NoXauthority));
        f.files.insert("/run/user/1000/gdm/Xauthority".into(), 1000);
        let d = find(&s, &[], &f).unwrap();
        assert_eq!(
            d.xauthority.as_deref(),
            Some("/run/user/1000/gdm/Xauthority")
        );
    }

    /// `startx` and `sway` from a text console: what was found there, and
    /// not what the manager says.
    #[test]
    fn a_desktop_from_a_text_console() {
        let mut f = Fake::default();
        f.servers.insert("/tmp/.X11-unix/X1".into(), xorg());
        let sway = ServerProcess {
            program: program("/usr/bin/sway"),
            ..xorg()
        };
        f.servers.insert("/run/user/1000/wayland-1".into(), sway);
        let mut s = session("x11");
        s.found = Some(found(":1", DisplayKind::X11));
        let d = find(&s, &["DISPLAY=:9"], &f).unwrap();
        assert_eq!((d.value.as_str(), d.owned), (":1", Owned::Session));
        // `sudo startx`.
        s.found.as_mut().unwrap().uid = 0;
        assert_eq!(find(&s, &[], &f), Err(DisplayProblem::AnotherAccount));

        let mut s = session("wayland");
        s.found = Some(found("/run/user/1000/wayland-1", DisplayKind::Wayland));
        assert_eq!(find(&s, &[], &f).unwrap().value, "/run/user/1000/wayland-1");
        // An address that isn't in the member's runtime directory.
        s.found.as_mut().unwrap().address = "/tmp/wayland-1".into();
        assert!(matches!(
            find(&s, &[], &f),
            Err(DisplayProblem::BadAddress(_))
        ));
    }

    /// Two Wayland sessions of one account: the manager has the display of
    /// the one that logged in last.
    #[test]
    fn a_wayland_session_uses_its_own_compositor() {
        let mut f = Fake::default();
        let kwin = |id| ServerProcess {
            program: program("/usr/bin/kwin_wayland"),
            home: in_session(id),
            under_leader: false,
            ..xorg()
        };
        f.servers
            .insert("/run/user/1000/wayland-0".into(), kwin("2"));
        f.servers
            .insert("/run/user/1000/wayland-1".into(), kwin("5"));
        let s = session("wayland");
        let m = ["WAYLAND_DISPLAY=wayland-1"];
        assert_eq!(find(&s, &m, &f), Err(DisplayProblem::AnotherSession));
        f.own = Some(found("/run/user/1000/wayland-0", DisplayKind::Wayland));
        let d = find(&s, &m, &f).unwrap();
        assert_eq!(d.socket, Path::new("/run/user/1000/wayland-0"));
        assert!(d.manager_differs);
        assert_eq!(
            find(&s, &[], &Fake::default()),
            Err(DisplayProblem::NotPublished)
        );
    }

    #[test]
    fn which_desktop() {
        let shell = Some(Path::new("/usr/bin/gnome-shell"));
        let kwin = Some(Path::new("/usr/bin/kwin_wayland_wrapper"));
        for (logind, program, manager, want, noted) in [
            // The attack: the manager says KDE on GNOME.
            ("gnome", shell, Some("KDE"), Some("GNOME"), true),
            ("ubuntu", None, Some("KDE"), Some("GNOME"), true),
            ("", shell, Some("KDE"), Some("GNOME"), true),
            ("ubuntu", shell, Some("ubuntu:GNOME"), Some("GNOME"), false),
            ("KDE", kwin, Some("KDE"), Some("KDE"), false),
            ("plasmawayland", kwin, None, Some("KDE"), false),
            // A compositor started inside the desktop.
            ("gnome", kwin, None, Some("GNOME"), true),
            // Desktops Faro doesn't know.
            ("Hyprland", None, None, Some("Hyprland"), false),
            ("xfce", None, Some("XFCE"), Some("xfce"), false),
            ("ubuntu-mate", None, None, Some("ubuntu-mate"), false),
            // Only the manager says anything.
            ("", None, Some("KDE"), Some("KDE"), false),
            ("", None, None, None, false),
        ] {
            let (got, note) = choose_desktop(logind, program, manager);
            assert_eq!(
                (got.as_deref(), note.is_some()),
                (want, noted),
                "{logind:?} {program:?} {manager:?}"
            );
        }
    }
}
