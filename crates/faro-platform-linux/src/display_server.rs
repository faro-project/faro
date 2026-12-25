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
//! **Limits.** A compositor told to use a socket name of another kind
//! (`weston --socket=x`), or a program that draws on the console with no
//! display server at all, isn't found. Reading another user's `/proc/<pid>/fd`
//! takes root, which the service is.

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

/// Where a process runs, as far as sessions go.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Home {
    /// logind session `id` of account `uid`.
    Session { uid: u32, id: String },
    /// The systemd manager of account `uid`, outside any one session.
    Manager { uid: u32 },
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

/// The Wayland and X sockets someone listens on in `/proc/net/unix`: each
/// with its inode, its kind and its address ([`DisplayServer::address`]).
pub fn display_sockets(text: &str) -> Vec<(u64, DisplayKind, String)> {
    /// `__SO_ACCEPTCON`: the socket is listening.
    const LISTENING: u32 = 0x1_0000;
    text.lines()
        .filter_map(|l| {
            // Num: RefCount Protocol Flags Type St Inode Path
            let mut fields = l.split_ascii_whitespace();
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
        })
        .collect()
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
        choose, display_sockets, home_of, start_time, Candidate, DisplayKind, DisplayServer, Home,
    };
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::path::{Path, PathBuf};
    use std::rc::Rc;

    /// The `/proc` to look through: the real one, or a test's.
    #[derive(Debug, Clone)]
    pub struct Proc(PathBuf);

    impl Default for Proc {
        fn default() -> Self {
            Proc("/proc".into())
        }
    }

    type Sockets = HashMap<u64, (DisplayKind, String)>;

    impl Proc {
        pub fn at(root: impl Into<PathBuf>) -> Proc {
            Proc(root.into())
        }

        /// Whether `server` still runs in `home`.
        pub fn still_runs(&self, server: &DisplayServer, home: &Home) -> bool {
            let dir = self.0.join(server.pid.to_string());
            started(&dir) == Some(server.started)
                && std::fs::read_to_string(dir.join("cgroup"))
                    .is_ok_and(|t| home_of(&t).as_ref() == Some(home))
        }

        /// The display server in each of `homes` that has one. The kernel's
        /// list of sockets is not a snapshot, so one can be missed while
        /// others come and go; [`Proc::still_runs`] settles it for one that
        /// was found before.
        pub fn display_servers(&self, homes: &BTreeSet<Home>) -> BTreeMap<Home, DisplayServer> {
            let mut found: BTreeMap<Home, Vec<Candidate>> = BTreeMap::new();
            if homes.is_empty() {
                return BTreeMap::new();
            }
            // Sockets are listed per network namespace, and a member can
            // make one of their own: each is read once.
            let mut by_namespace: HashMap<PathBuf, Rc<Sockets>> = HashMap::new();
            let Ok(entries) = std::fs::read_dir(&self.0) else {
                return BTreeMap::new();
            };
            for entry in entries.flatten() {
                let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
                    continue;
                };
                let dir = entry.path();
                let home = std::fs::read_to_string(dir.join("cgroup"))
                    .ok()
                    .and_then(|t| home_of(&t))
                    .filter(|h| homes.contains(h));
                let Some(home) = home else { continue };
                // A process that ends meanwhile is not a display server.
                if let Some(c) = candidate(pid, &dir, &mut by_namespace) {
                    found.entry(home).or_default().push(c);
                }
            }
            found
                .into_iter()
                .filter_map(|(home, c)| Some((home, choose(c)?)))
                .collect()
        }
    }

    fn started(dir: &Path) -> Option<u64> {
        let stat = std::fs::read(dir.join("stat")).ok()?;
        start_time(&String::from_utf8_lossy(&stat))
    }

    fn candidate(
        pid: u32,
        dir: &Path,
        by_namespace: &mut HashMap<PathBuf, Rc<Sockets>>,
    ) -> Option<Candidate> {
        let mut inodes = Vec::new();
        let mut has_card = false;
        for fd in std::fs::read_dir(dir.join("fd")).ok()?.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let Some(target) = target.to_str() else {
                continue;
            };
            if let Some(inode) = target
                .strip_prefix("socket:[")
                .and_then(|t| t.strip_suffix(']')?.parse::<u64>().ok())
            {
                inodes.push(inode);
            }
            // Not `renderD…`, which every program that draws may open.
            has_card |= target.starts_with("/dev/dri/card") || target.starts_with("/dev/fb");
        }
        if inodes.is_empty() {
            return None;
        }
        let namespace = std::fs::read_link(dir.join("ns/net")).unwrap_or_else(|_| dir.to_owned());
        let sockets = match by_namespace.get(&namespace) {
            Some(s) => s.clone(),
            None => {
                // Bytes: a socket's path can be anything. A process that
                // ended just now must not stand for its whole namespace.
                let text = std::fs::read(dir.join("net/unix")).ok()?;
                let list = display_sockets(&String::from_utf8_lossy(&text));
                let sockets = list.into_iter().map(|(i, k, a)| (i, (k, a))).collect();
                let sockets: Rc<Sockets> = Rc::new(sockets);
                by_namespace.insert(namespace, sockets.clone());
                sockets
            }
        };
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
        let got = display_sockets(text);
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
    /// isn't in the service's `/proc/net/unix`.
    #[test]
    fn a_namespace_of_its_own_hides_nothing() {
        let f = Fake::new(&[]);
        f.process(100, 1000, SESSION, &["socket:[5]"]);
        let dir = f.dir.path().join("110");
        f.process_in(&dir, 110, 1000, SESSION, &["socket:[7]"]);
        symlink("net:[2]", dir.join("ns/net")).unwrap();
        let sockets = unix(&[(7, "/run/user/1000/wayland-1")]);
        std::fs::write(dir.join("net/unix"), sockets).unwrap();
        assert_eq!(f.in_session().unwrap().0, 110);
    }
}
