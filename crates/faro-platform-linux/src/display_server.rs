//! A display server running in a login session that logind doesn't call
//! graphical (LINUX.md §9).
//!
//! logind takes a session's type and class from the login program. Someone
//! who signs in on a text console (Ctrl+Alt+F3) and runs `startx`, `sway` or
//! `startplasma-wayland` has a whole desktop in a session of type `tty`, and
//! a login program that reads the member's own settings
//! (`~/.pam_environment`) lets them name any type and class. So for the
//! sessions logind's words don't settle, [`crate::logind`] asks here what is
//! really running in them.
//!
//! **What counts:** a process that listens on a Wayland socket (named
//! `wayland-…`, as libwayland names them) or an X socket (`…/.X11-unix/X…`).
//! Both show in `/proc/<pid>/net/unix`, and the process that holds one in
//! its `/proc/<pid>/fd`. A program that only shows windows is connected to
//! such a socket and doesn't listen.
//!
//! **Where it is looked for** ([`Home`]), by the control group systemd puts
//! each process in, which its user can't leave:
//!
//! * the session's own, `session-<id>.scope`. Any owner counts there: an X
//!   server may run as root for its user, and `sudo startx` is still a
//!   desktop in this session;
//! * the user's own systemd manager, `user@<uid>.service`, which has the
//!   compositor when GNOME or Plasma starts it as a user service, also from
//!   a text console. That group is shared by all of the user's sessions, so
//!   which one it belongs to is worked out in [`crate::logind`].
//!
//! **Which one**, where there are several: one that has the graphics card
//! open before one that doesn't (`Xvfb`, a compositor inside a window), then
//! the one that started first: a nested server starts inside the outer one,
//! and Xwayland is started by its compositor.
//!
//! **How long it may take.** What there is to read is the member's to choose:
//! a process can hold hundreds of thousands of open files, and there can be
//! many. So each account's part of the search ends after so many entries or
//! so much time ([`Limits`]), far more than a desktop ever needs, and what
//! was cut short says so ([`Finding::cut_short`]): it never counts as
//! "nothing there". The limit is per account, so that one member's files
//! don't use up the search of another's session. A network namespace without
//! a single display socket is not searched further.
//!
//! **Limits.** A compositor told to use a socket name of another kind
//! (`weston --socket=x`), or a program that draws on the console with no
//! display server at all, isn't found. Nor is a program that listens and then
//! moves to another network namespace (`unshare(CLONE_NEWNET)`): the kernel
//! lists its socket only in the namespace it was made in, and only the one the
//! process is in now is read. No display server does that by itself. Reading
//! another user's `/proc/<pid>/fd` takes root, which the service is.

/// The kind of display server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisplayKind {
    X11,
    Wayland,
}

impl DisplayKind {
    /// As logind's `Type` and `XDG_SESSION_TYPE` say it.
    pub fn session_type(self) -> &'static str {
        match self {
            DisplayKind::X11 => "x11",
            DisplayKind::Wayland => "wayland",
        }
    }
}

/// A display server that was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayServer {
    pub pid: u32,
    /// The account it was started by (its real uid): not always the
    /// session's (`sudo startx`), whose agent then can't reach it.
    pub uid: u32,
    /// When it started, in clock ticks since boot: with the pid, this one
    /// process and not a later one with the same number.
    pub started: u64,
    pub kind: DisplayKind,
    /// What a client would connect to: the socket's whole path for Wayland
    /// (`/run/user/1000/wayland-1`), the display for X (`:1`). It comes from
    /// the member's own process, so it is checked before anything uses it
    /// (`agent_env::check_var`).
    pub address: String,
}

/// What a search found in one [`Home`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Finding {
    pub server: Option<DisplayServer>,
    /// The search reached its [`Limits`] before it had seen everything
    /// here: there may be a display server, or another one than `server`.
    pub cut_short: bool,
}

/// How much is read for one account in one search.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Open files, processes and lines of the kernel's lists of sockets.
    /// Reading one takes about a microsecond (three and a half in a debug
    /// build).
    pub entries: u32,
    pub time: std::time::Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            entries: 500_000,
            time: std::time::Duration::from_secs(5),
        }
    }
}

/// Where a process runs, as far as sessions go.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Home {
    /// logind session `id` of account `uid`.
    Session { uid: u32, id: String },
    /// The systemd manager of account `uid`, outside any one session.
    Manager { uid: u32 },
}

impl Home {
    /// The account whose processes are here.
    pub fn uid(&self) -> u32 {
        match self {
            Home::Session { uid, .. } | Home::Manager { uid } => *uid,
        }
    }
}

/// Where the process is whose `/proc/<pid>/cgroup` says `text`. The whole
/// path from the top must be systemd's own: below `user@<uid>.service` the
/// member can make groups of any name.
pub fn home_of(text: &str) -> Option<Home> {
    text.lines()
        .filter_map(|l| {
            // The unified hierarchy, or systemd's own where there is none.
            l.strip_prefix("0::")
                .or_else(|| l.split_once(":name=systemd:").map(|(_, path)| path))
        })
        .find_map(|path| {
            let mut parts = path.strip_prefix("/user.slice/user-")?.split('/');
            let uid: u32 = parts.next()?.strip_suffix(".slice")?.parse().ok()?;
            let unit = parts.next()?;
            if unit == format!("user@{uid}.service") {
                return Some(Home::Manager { uid });
            }
            let id = unit.strip_prefix("session-")?.strip_suffix(".scope")?;
            crate::logind::valid_session_id(id).then(|| Home::Session { uid, id: id.into() })
        })
}

/// The Wayland or X socket someone listens on that a line of
/// `/proc/net/unix` names, if it does: its inode, its kind and its address
/// ([`DisplayServer::address`]).
pub fn display_socket(line: &str) -> Option<(u64, DisplayKind, String)> {
    /// `__SO_ACCEPTCON`: the socket is listening.
    const LISTENING: u32 = 0x1_0000;
    // Num: RefCount Protocol Flags Type St Inode Path
    let mut fields = line.split_ascii_whitespace();
    let flags = u32::from_str_radix(fields.nth(3)?, 16).ok()?;
    let inode = fields.nth(2)?.parse().ok()?;
    let path = fields.next()?;
    if flags & LISTENING == 0 {
        return None;
    }
    // `@`: in the abstract namespace, where X servers listen too.
    let (dir, name) = path.trim_start_matches('@').rsplit_once('/')?;
    let number = name.strip_prefix('X').unwrap_or_default();
    if dir.ends_with("/.X11-unix")
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
    {
        return Some((inode, DisplayKind::X11, format!(":{number}")));
    }
    name.starts_with("wayland-")
        .then(|| (inode, DisplayKind::Wayland, path.to_owned()))
}

/// When a process started, in clock ticks since boot, from its
/// `/proc/<pid>/stat`.
pub fn start_time(stat: &str) -> Option<u64> {
    // The name in brackets may hold anything, brackets and spaces too.
    let (_, rest) = stat.rsplit_once(')')?;
    // Field 22; the first here is field 3.
    rest.split_ascii_whitespace().nth(19)?.parse().ok()
}

/// One process with a display socket.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    server: DisplayServer,
    /// It has the graphics card or the framebuffer open.
    has_card: bool,
}

/// See the module docs, "Which one".
fn choose(candidates: Vec<Candidate>) -> Option<DisplayServer> {
    candidates
        .into_iter()
        .min_by_key(|c| (!c.has_card, c.server.started, c.server.pid))
        .map(|c| c.server)
}

#[cfg(target_os = "linux")]
pub use imp::Proc;

#[cfg(target_os = "linux")]
mod imp {
    use super::{
        choose, display_socket, home_of, start_time, Candidate, DisplayKind, DisplayServer,
        Finding, Home, Limits,
    };
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::io::BufRead as _;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;
    use std::time::Instant;

    /// The `/proc` to look through: the real one, or a test's.
    #[derive(Debug, Clone)]
    pub struct Proc {
        root: PathBuf,
        limits: Limits,
    }

    impl Default for Proc {
        fn default() -> Self {
            Proc::at("/proc")
        }
    }

    type Sockets = HashMap<u64, (DisplayKind, String)>;

    /// What may still be read for one account.
    struct Budget {
        entries: u32,
        until: Instant,
        spent: bool,
    }

    impl Budget {
        fn new(limits: &Limits) -> Budget {
            Budget {
                entries: limits.entries,
                until: Instant::now() + limits.time,
                spent: false,
            }
        }

        /// Whether one more entry may be read. Once not, never again.
        fn take(&mut self) -> bool {
            self.spent |= self.entries == 0 || Instant::now() >= self.until;
            self.entries = self.entries.saturating_sub(1);
            !self.spent
        }
    }

    impl Proc {
        pub fn at(root: impl Into<PathBuf>) -> Proc {
            Proc {
                root: root.into(),
                limits: Limits::default(),
            }
        }

        #[must_use]
        pub fn with_limits(mut self, limits: Limits) -> Proc {
            self.limits = limits;
            self
        }

        /// Whether `server` still runs in `home`.
        pub fn still_runs(&self, server: &DisplayServer, home: &Home) -> bool {
            let dir = self.root.join(server.pid.to_string());
            started(&dir) == Some(server.started)
                && std::fs::read_to_string(dir.join("cgroup"))
                    .is_ok_and(|t| home_of(&t).as_ref() == Some(home))
        }

        /// What is in each of `homes`, all of which are in the answer. The
        /// kernel's list of sockets is not a snapshot, so one can be missed
        /// while others come and go; [`Proc::still_runs`] settles it for
        /// one that was found before.
        ///
        /// This may take as long as the [`Limits`] allow for each account:
        /// not for a thread something else waits on.
        pub fn display_servers(&self, homes: &BTreeSet<Home>) -> BTreeMap<Home, Finding> {
            let mut out: BTreeMap<Home, Finding> = homes
                .iter()
                .map(|h| (h.clone(), Finding::default()))
                .collect();
            if homes.is_empty() {
                return out;
            }
            // Who is where, first: one small file for each process on the
            // computer.
            let mut processes: BTreeMap<&Home, Vec<(u32, PathBuf)>> = BTreeMap::new();
            let Ok(entries) = std::fs::read_dir(&self.root) else {
                // Nothing could be looked at.
                for f in out.values_mut() {
                    f.cut_short = true;
                }
                return out;
            };
            for entry in entries.flatten() {
                let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
                    continue;
                };
                let dir = entry.path();
                let home = std::fs::read_to_string(dir.join("cgroup"))
                    .ok()
                    .and_then(|t| home_of(&t));
                if let Some(home) = home.as_ref().and_then(|h| homes.get(h)) {
                    processes.entry(home).or_default().push((pid, dir));
                }
            }
            // Sockets are listed per network namespace, and a member can
            // make one of their own: each is read once.
            let mut by_namespace: HashMap<PathBuf, Rc<Sockets>> = HashMap::new();
            // One account after the other, so that each has its own time;
            // its sessions before its manager.
            let mut processes: Vec<_> = processes.into_iter().collect();
            processes.sort_by_key(|(home, _)| home.uid());
            let mut budgets: HashMap<u32, Budget> = HashMap::new();
            for (home, processes) in processes {
                let budget = budgets
                    .entry(home.uid())
                    .or_insert_with(|| Budget::new(&self.limits));
                let mut candidates = Vec::new();
                for (pid, dir) in processes {
                    if !budget.take() {
                        break;
                    }
                    // A process that ends meanwhile is not a display server.
                    candidates.extend(candidate(pid, &dir, &mut by_namespace, budget));
                }
                let finding = Finding {
                    server: choose(candidates),
                    cut_short: budget.spent,
                };
                out.insert(home.clone(), finding);
            }
            out
        }
    }

    /// The display sockets someone listens on in the network namespace of
    /// the process at `dir`. `None` if it ended.
    fn sockets_near(
        dir: &Path,
        by_namespace: &mut HashMap<PathBuf, Rc<Sockets>>,
        budget: &mut Budget,
    ) -> Option<Rc<Sockets>> {
        let namespace = std::fs::read_link(dir.join("ns/net")).unwrap_or_else(|_| dir.to_owned());
        if let Some(s) = by_namespace.get(&namespace) {
            return Some(s.clone());
        }
        // A process that ended just now must not stand for its whole
        // namespace.
        let mut file = std::io::BufReader::new(std::fs::File::open(dir.join("net/unix")).ok()?);
        let mut sockets = Sockets::new();
        let mut line = Vec::new();
        loop {
            line.clear();
            if file.read_until(b'\n', &mut line).ok()? == 0 {
                break;
            }
            if !budget.take() {
                // What was read is used; the next account reads it again.
                return Some(Rc::new(sockets));
            }
            // Bytes: a socket's path can be anything.
            if let Some((i, k, a)) = display_socket(&String::from_utf8_lossy(&line)) {
                sockets.insert(i, (k, a));
            }
        }
        let sockets = Rc::new(sockets);
        by_namespace.insert(namespace, sockets.clone());
        Some(sockets)
    }

    fn started(dir: &Path) -> Option<u64> {
        let stat = std::fs::read(dir.join("stat")).ok()?;
        start_time(&String::from_utf8_lossy(&stat))
    }

    fn candidate(
        pid: u32,
        dir: &Path,
        by_namespace: &mut HashMap<PathBuf, Rc<Sockets>>,
        budget: &mut Budget,
    ) -> Option<Candidate> {
        let sockets = sockets_near(dir, by_namespace, budget)?;
        if sockets.is_empty() {
            return None;
        }
        let mut inodes = Vec::new();
        let mut has_card = false;
        for fd in std::fs::read_dir(dir.join("fd")).ok()?.flatten() {
            if !budget.take() {
                break;
            }
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let Some(target) = target.to_str() else {
                continue;
            };
            if let Some(inode) = target
                .strip_prefix("socket:[")
                .and_then(|t| t.strip_suffix(']')?.parse::<u64>().ok())
                .filter(|i| sockets.contains_key(i))
            {
                // One socket can be open any number of times.
                if inodes.last() != Some(&inode) {
                    inodes.push(inode);
                }
            }
            // Not `renderD…`, which every program that draws may open.
            has_card |= target.starts_with("/dev/dri/card") || target.starts_with("/dev/fb");
        }
        let mut held: Vec<&(DisplayKind, String)> =
            inodes.iter().filter_map(|i| sockets.get(i)).collect();
        // A compositor holds the X socket it starts Xwayland for, too.
        held.sort_by_key(|(kind, address)| (*kind != DisplayKind::Wayland, address.clone()));
        let (kind, address) = held.first()?;
        let status = std::fs::read_to_string(dir.join("status")).ok()?;
        Some(Candidate {
            server: DisplayServer {
                pid,
                uid: crate::procfs::parse_status(&status)?.uids[0],
                started: started(dir)?,
                kind: *kind,
                address: address.clone(),
            },
            has_card,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_a_process_runs() {
        let session = |uid, id: &str| Some(Home::Session { uid, id: id.into() });
        for (text, want) in [
            (
                "0::/user.slice/user-1000.slice/session-3.scope\n",
                session(1000, "3"),
            ),
            // A group systemd or the session made below it.
            (
                "0::/user.slice/user-1000.slice/session-c2.scope/x\n",
                session(1000, "c2"),
            ),
            // Without a unified hierarchy, and with both.
            (
                "9:name=systemd:/user.slice/user-0.slice/session-4.scope\n8:pids:/user.slice\n0::/\n",
                session(0, "4"),
            ),
            (
                "0::/user.slice/user-1000.slice/user@1000.service/session.slice/plasma-kwin_wayland.service\n",
                Some(Home::Manager { uid: 1000 }),
            ),
            // The member's own group, named as another session.
            (
                "0::/user.slice/user-1000.slice/user@1000.service/session-9.scope\n",
                Some(Home::Manager { uid: 1000 }),
            ),
            ("0::/x/user.slice/user-1000.slice/session-3.scope\n", None),
            ("0::/user.slice/user-1000.slice/faro-agent-3.scope\n", None),
            ("0::/user.slice/user-1000.slice/user@1001.service\n", None),
            ("0::/user.slice/user-1000.slice/session-../3.scope\n", None),
            ("0::/system.slice/gdm.service\n", None),
            ("0::/\n", None),
            ("", None),
        ] {
            assert_eq!(home_of(text), want, "{text}");
        }
    }

    #[test]
    fn listening_display_sockets() {
        let text = "\
Num       RefCount Protocol Flags    Type St Inode Path
0000000000000000: 00000002 00000000 00010000 0001 01 101 /run/user/1000/wayland-1
0000000000000000: 00000002 00000000 00010000 0001 01 102 @/tmp/.X11-unix/X0
0000000000000000: 00000002 00000000 00010000 0001 01 103 /tmp/.X11-unix/X12
0000000000000000: 00000003 00000000 00000000 0001 03 104 /run/user/1000/wayland-1
0000000000000000: 00000003 00000000 00000000 0001 03 105 @/tmp/.X11-unix/X0
0000000000000000: 00000003 00000000 00000000 0001 03 106
0000000000000000: 00000002 00000000 00010000 0001 01 107 /run/user/1000/pipewire-0
0000000000000000: 00000002 00000000 00010000 0001 01 108 /tmp/.X11-unix/Xa
0000000000000000: 00000002 00000000 00010000 0001 01 109 /home/alex/X0
0000000000000000: 00000002 00000000 00010000 0001 01 110 wayland-0
nonsense
";
        let got: Vec<_> = text.lines().filter_map(display_socket).collect();
        let want = [
            (101, DisplayKind::Wayland, "/run/user/1000/wayland-1"),
            (102, DisplayKind::X11, ":0"),
            (103, DisplayKind::X11, ":12"),
        ]
        .map(|(i, k, a)| (i, k, a.to_owned()));
        assert_eq!(got, want);
    }

    #[test]
    fn start_times() {
        let stat = "4242 (a) b (c) S 1 4242 4242 0 -1 4194560 1 0 0 0 5 6 0 0 20 0 1 0 98765 1 1";
        assert_eq!(start_time(stat), Some(98765));
        assert_eq!(start_time("4242 (x) S 1"), None);
        assert_eq!(start_time(""), None);
    }
}

/// The search, over a made-up `/proc`.
#[cfg(all(test, target_os = "linux"))]
mod proc_tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    const SESSION: &str = "/user.slice/user-1000.slice/session-3.scope";
    const MANAGER: &str = "/user.slice/user-1000.slice/user@1000.service/session.slice/x.service";

    struct Fake {
        dir: tempfile::TempDir,
        /// `/proc/net/unix` of the namespace every process is in.
        sockets: String,
    }

    impl Fake {
        /// These sockets are listened on: `(inode, path)`.
        fn new(listening: &[(u64, &str)]) -> Fake {
            Fake {
                dir: tempfile::tempdir().unwrap(),
                sockets: unix(listening),
            }
        }

        /// A process of uid `uid` in `group`, started at `pid` ticks, with
        /// these open files.
        fn process(&self, pid: u32, uid: u32, group: &str, files: &[&str]) {
            let dir = self.dir.path().join(pid.to_string());
            self.process_in(&dir, pid, uid, group, files);
            symlink("net:[1]", dir.join("ns/net")).unwrap();
            std::fs::write(dir.join("net/unix"), &self.sockets).unwrap();
        }

        fn process_in(&self, dir: &Path, pid: u32, uid: u32, group: &str, files: &[&str]) {
            for d in ["fd", "ns", "net"] {
                std::fs::create_dir_all(dir.join(d)).unwrap();
            }
            for (n, f) in files.iter().enumerate() {
                symlink(f, dir.join("fd").join(n.to_string())).unwrap();
            }
            let write = |name: &str, text: String| std::fs::write(dir.join(name), text).unwrap();
            write("cgroup", format!("0::{group}\n"));
            // As a program started through a setuid file: root in effect.
            write(
                "status",
                format!("Name:\tx\nTracerPid:\t0\nUid:\t{uid}\t0\t0\t0\n"),
            );
            let zeros = "0 ".repeat(18);
            write("stat", format!("{pid} (x y) S {zeros}{pid} 1\n"));
        }

        fn found(&self) -> Vec<(Home, DisplayServer)> {
            let homes = BTreeSet::from([
                Home::Session {
                    uid: 1000,
                    id: "3".into(),
                },
                Home::Manager { uid: 1000 },
            ]);
            Proc::at(self.dir.path())
                .display_servers(&homes)
                .into_iter()
                .filter_map(|(home, f)| {
                    assert!(!f.cut_short);
                    Some((home, f.server?))
                })
                .collect()
        }

        /// What was found in session 3: `(pid, uid, kind, address)`.
        fn in_session(&self) -> Option<(u32, u32, DisplayKind, String)> {
            self.found().into_iter().find_map(|(home, s)| {
                matches!(home, Home::Session { .. }).then_some((s.pid, s.uid, s.kind, s.address))
            })
        }
    }

    #[test]
    fn a_known_server_is_recognised() {
        let f = Fake::new(&[(7, "/run/user/1000/wayland-1")]);
        f.process(110, 1000, SESSION, &["socket:[7]"]);
        let (home, server) = f.found().remove(0);
        let proc = Proc::at(f.dir.path());
        assert!(proc.still_runs(&server, &home));
        assert!(!proc.still_runs(&server, &Home::Manager { uid: 1000 }));
        let later = DisplayServer {
            started: server.started + 1,
            ..server.clone()
        };
        assert!(!proc.still_runs(&later, &home));
        std::fs::remove_dir_all(f.dir.path().join("110")).unwrap();
        assert!(!proc.still_runs(&server, &home));
    }

    fn unix(listening: &[(u64, &str)]) -> String {
        listening
            .iter()
            .map(|(i, p)| format!("0: 00000002 00000000 00010000 0001 01 {i} {p}\n"))
            .collect()
    }

    /// The shell, and a client with a window: nothing listens.
    #[test]
    fn a_text_console_has_none() {
        let f = Fake::new(&[(7, "/run/user/1000/wayland-1")]);
        f.process(100, 1000, SESSION, &["/dev/tty3"]);
        f.process(101, 1000, SESSION, &["socket:[8]", "/dev/dri/card0"]);
        // Someone else's compositor, elsewhere.
        f.process(
            102,
            1001,
            "/user.slice/user-1001.slice/session-4.scope",
            &["socket:[7]"],
        );
        assert_eq!(f.found(), []);
    }

    /// sway holds its Wayland socket and the X sockets it starts Xwayland
    /// for, and Xwayland inherits those.
    #[test]
    fn a_compositor_started_from_the_console() {
        let f = Fake::new(&[
            (7, "/run/user/1000/wayland-1"),
            (8, "/tmp/.X11-unix/X0"),
            (9, "@/tmp/.X11-unix/X0"),
        ]);
        f.process(100, 1000, SESSION, &["/dev/tty3"]);
        let sway = ["socket:[9]", "socket:[8]", "socket:[7]", "/dev/dri/card0"];
        f.process(110, 1000, SESSION, &sway);
        f.process(120, 1000, SESSION, &["socket:[8]", "socket:[9]"]);
        let want = (
            110,
            1000,
            DisplayKind::Wayland,
            "/run/user/1000/wayland-1".to_owned(),
        );
        assert_eq!(f.in_session(), Some(want));
    }

    /// `startx`, with a compositor in one of its windows.
    #[test]
    fn an_x_server_started_from_the_console() {
        let f = Fake::new(&[(7, "/run/user/1000/wayland-0"), (8, "/tmp/.X11-unix/X1")]);
        f.process(110, 1000, SESSION, &["socket:[8]", "/dev/dri/card0"]);
        f.process(120, 1000, SESSION, &["socket:[7]", "/dev/dri/renderD128"]);
        let want = (110, 1000, DisplayKind::X11, ":1".to_owned());
        assert_eq!(f.in_session(), Some(want));
        // `sudo startx`: root's server, in alex's session all the same.
        let f = Fake::new(&[(8, "/tmp/.X11-unix/X1")]);
        f.process(110, 0, SESSION, &["socket:[8]", "/dev/dri/card0"]);
        let want = (110, 0, DisplayKind::X11, ":1".to_owned());
        assert_eq!(f.in_session(), Some(want));
    }

    /// An `Xvfb` started first doesn't stand in for the desktop on the
    /// screen.
    #[test]
    fn the_one_with_the_graphics_card_comes_first() {
        let f = Fake::new(&[(7, "/run/user/1000/wayland-1"), (8, "/tmp/.X11-unix/X9")]);
        f.process(105, 1000, SESSION, &["socket:[8]"]);
        assert_eq!(f.in_session().unwrap().0, 105);
        f.process(110, 1000, SESSION, &["socket:[7]", "/dev/dri/card1"]);
        assert_eq!(f.in_session().unwrap().0, 110);
    }

    /// Plasma's compositor as a service of the user's systemd manager.
    #[test]
    fn a_compositor_in_the_users_manager() {
        let f = Fake::new(&[(7, "/run/user/1000/wayland-0")]);
        f.process(110, 1000, MANAGER, &["socket:[7]", "/dev/dri/card0"]);
        let found = f.found();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, Home::Manager { uid: 1000 });
        assert_eq!(found[0].1.pid, 110);
    }

    /// A compositor in a network namespace of its own (`unshare -Urn`)
    /// isn't in the service's `/proc/net/unix`. (One that moves there after
    /// it began to listen isn't found: the module docs, "Limits".)
    #[test]
    fn a_compositor_started_in_a_namespace_of_its_own() {
        let f = Fake::new(&[]);
        f.process(100, 1000, SESSION, &["socket:[5]"]);
        let dir = f.dir.path().join("110");
        f.process_in(&dir, 110, 1000, SESSION, &["socket:[7]"]);
        symlink("net:[2]", dir.join("ns/net")).unwrap();
        let sockets = unix(&[(7, "/run/user/1000/wayland-1")]);
        std::fs::write(dir.join("net/unix"), sockets).unwrap();
        assert_eq!(f.in_session().unwrap().0, 110);
    }

    /// A member who opens more than the search will read: the session isn't
    /// one with nothing in it, and other accounts' are searched as ever.
    #[test]
    fn what_was_cut_short_says_so() {
        let f = Fake::new(&[(7, "/run/user/1000/wayland-1"), (8, "/tmp/.X11-unix/X2")]);
        f.process(100, 1000, SESSION, &["/dev/null"; 60]);
        f.process(110, 1000, SESSION, &["socket:[7]"]);
        let theirs = "/user.slice/user-1001.slice/session-4.scope";
        f.process(120, 1001, theirs, &["socket:[8]"]);
        let home = |uid, id: &str| Home::Session { uid, id: id.into() };
        let homes = BTreeSet::from([
            home(1000, "3"),
            Home::Manager { uid: 1000 },
            home(1001, "4"),
        ]);
        let hour = std::time::Duration::from_secs(3600);
        let look = |entries, time| {
            Proc::at(f.dir.path())
                .with_limits(Limits { entries, time })
                .display_servers(&homes)
        };
        let found = look(1000, hour);
        assert_eq!(found[&home(1000, "3")].server.as_ref().unwrap().pid, 110);
        assert!(found.values().all(|f| !f.cut_short));

        let found = look(50, hour);
        assert!(found[&home(1000, "3")].cut_short);
        let other = &found[&home(1001, "4")];
        assert_eq!(other.server.as_ref().unwrap().pid, 120);
        assert!(!other.cut_short);

        let found = look(1000, std::time::Duration::ZERO);
        assert!(found[&home(1000, "3")].cut_short && found[&home(1001, "4")].cut_short);
    }
}
