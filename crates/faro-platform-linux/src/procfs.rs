//! What the service reads about a process from `/proc` (LINUX.md §5.3):
//! its tracer, its accounts, the file it runs and its arguments. The
//! parsing is here, on every OS; the reading is Linux only.

/// The fields of `/proc/<pid>/status` that matter here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcStatus {
    /// `TracerPid`: the pid of a process tracing this one, 0 for none.
    pub tracer_pid: u32,
    /// Real, effective, saved and filesystem uid.
    pub uids: [u32; 4],
    /// `PPid`: the parent, 0 if it isn't given.
    pub ppid: u32,
}

/// Parse `/proc/<pid>/status`. `None` if a field is missing or malformed:
/// the caller treats an unreadable status as a failed check.
pub fn parse_status(text: &str) -> Option<ProcStatus> {
    let mut tracer = None;
    let mut uids = None;
    let mut ppid = 0;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k {
            "TracerPid" => tracer = v.trim().parse().ok(),
            "PPid" => ppid = v.trim().parse().unwrap_or(0),
            "Uid" => {
                let ids: Vec<u32> = v
                    .split_whitespace()
                    .map(str::parse)
                    .collect::<Result<_, _>>()
                    .ok()?;
                uids = <[u32; 4]>::try_from(ids).ok();
            }
            _ => {}
        }
    }
    Some(ProcStatus {
        tracer_pid: tracer?,
        uids: uids?,
        ppid,
    })
}

/// `/proc/<pid>/cmdline` as arguments (NUL-separated).
pub fn parse_cmdline(raw: &[u8]) -> Vec<String> {
    raw.split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect()
}

/// The `--session` an agent's arguments name, if any.
pub fn session_argument(args: &[String]) -> Option<&str> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--session" {
            return it.next().map(String::as_str);
        }
        if let Some(v) = a.strip_prefix("--session=") {
            return Some(v);
        }
    }
    None
}

/// The pid a pidfd refers to, from `/proc/self/fdinfo/<fd>` (`Pid:`):
/// `-1` once the process has been reaped.
pub fn parse_fdinfo_pid(text: &str) -> Option<i64> {
    text.lines()
        .find_map(|l| l.strip_prefix("Pid:"))
        .and_then(|v| v.trim().parse().ok())
}

/// The mount an open file is on, from `/proc/self/fdinfo/<fd>` (`mnt_id:`).
pub fn parse_fdinfo_mount(text: &str) -> Option<u32> {
    text.lines()
        .find_map(|l| l.strip_prefix("mnt_id:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Whether `/proc/<pid>/mountinfo` lists the mount `id`: the first field of
/// a line. The paths in it need not be UTF-8.
pub fn lists_mount(mountinfo: &[u8], id: u32) -> bool {
    let id = id.to_string();
    mountinfo
        .split(|b| *b == b'\n')
        .any(|l| l.split(|b| *b == b' ').next() == Some(id.as_bytes()))
}

/// Whether `/proc/<pid>/cgroup` says `text` for a process in the agent scope
/// the service made for session `session` of account `uid`. The whole path
/// must match: below `user@<uid>.service` the member can make groups of any
/// name.
pub fn in_agent_scope(text: &str, uid: u32, session: &str) -> bool {
    let scope = AGENT_SCOPE_GROUP
        .replace("{uid}", &uid.to_string())
        .replace("{session}", session);
    systemd_groups(text).any(|path| path == scope)
}

/// The control groups systemd manages that `/proc/<pid>/cgroup` names: the
/// unified hierarchy's, and systemd's own where there is none.
pub fn systemd_groups(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter_map(|l| {
        l.strip_prefix("0::")
            .or_else(|| l.split_once(":name=systemd:").map(|(_, path)| path))
    })
}

/// The file `/proc/<pid>/exe` names, without what the kernel adds when the
/// file is no longer there (an update replaced it).
pub fn without_deleted(exe: &str) -> &str {
    exe.strip_suffix(" (deleted)").unwrap_or(exe)
}

/// The value of an option of an X server's command line (`-auth FILE`).
pub fn option_value<'a>(args: &'a [String], option: &str) -> Option<&'a str> {
    let at = args.iter().position(|a| a == option)?;
    args.get(at + 1).map(String::as_str)
}

/// The transient scope the service puts a session's agent in. A logind
/// session id is letters and digits only, so nothing in it is escaped.
pub fn agent_scope_name(session: &str) -> String {
    format!("faro-agent-{session}.scope")
}

/// The control group of [`agent_scope_name`]'s scope, for the account
/// `{uid}` and the session `{session}`, as `/proc/<pid>/cgroup` names it.
/// It belongs to root and lies outside `user@<uid>.service`, the part of
/// the tree that is the member's own to arrange.
pub const AGENT_SCOPE_GROUP: &str = "/user.slice/user-{uid}.slice/faro-agent-{session}.scope";
/// The service's own control group. An agent is in it until systemd has
/// made its scope, and stays there if systemd can't
/// (`launch::move_to_scope`).
pub const SERVICE_GROUP: &str = "/system.slice/faro-service.service";

/// Whether `/proc/<pid>/cgroup` says `text` for an agent the service
/// started for account `uid`: a place only root can put a process in.
///
/// Faro's GNOME Shell extension knows the agent by this (LINUX.md §7.1).
/// It runs its own copy, `isAgentGroup`; `tests/gnome_extension.rs` holds
/// the two together. The whole path must match, because the member can
/// make groups of any name below `user@<uid>.service`. Only the unified
/// (cgroup v2) line counts.
pub fn is_agent_group(text: &str, uid: u32) -> bool {
    let Some(path) = text.split('\n').find_map(|l| l.strip_prefix("0::")) else {
        return false;
    };
    if path == SERVICE_GROUP {
        return true;
    }
    let scope = AGENT_SCOPE_GROUP.replace("{uid}", &uid.to_string());
    scope
        .split_once("{session}")
        .and_then(|(before, after)| path.strip_prefix(before)?.strip_suffix(after))
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()))
}

#[cfg(target_os = "linux")]
pub use imp::*;

#[cfg(target_os = "linux")]
mod imp {
    use super::{
        lists_mount, parse_cmdline, parse_fdinfo_mount, parse_status, without_deleted, ProcStatus,
    };
    use crate::integrity::mode_problem;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::File;
    use std::io::Read as _;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt as _};
    use std::path::{Path, PathBuf};

    /// `/proc/<pid>/status`, parsed.
    pub fn status(pid: u32) -> Option<ProcStatus> {
        parse_status(&std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?)
    }

    /// `/proc/<pid>/cmdline`, split.
    pub fn cmdline(pid: u32) -> Option<Vec<String>> {
        Some(parse_cmdline(
            &std::fs::read(format!("/proc/{pid}/cmdline")).ok()?,
        ))
    }

    /// `/proc/<pid>/cgroup`.
    pub fn cgroup(pid: u32) -> Option<String> {
        std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()
    }

    /// Whether process `pid` runs the very file at `program`: the same
    /// device and inode, read through `/proc/<pid>/exe`, which names the
    /// file the kernel mapped, even if it was since renamed or deleted.
    pub fn runs_file(pid: u32, program: &Path) -> bool {
        let (Ok(exe), Ok(file)) = (
            std::fs::metadata(format!("/proc/{pid}/exe")),
            std::fs::metadata(program),
        ) else {
            return false;
        };
        exe.dev() == file.dev() && exe.ino() == file.ino()
    }

    /// As [`runs_file`], or it runs the file that was at `program` before an
    /// update replaced it.
    pub fn runs_installed(pid: u32, program: &Path) -> bool {
        runs_file(pid, program)
            || std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| {
                let exe = exe.to_string_lossy();
                let name = without_deleted(&exe);
                name.len() < exe.len() && Path::new(name) == program
            })
    }

    /// Which installed program process `pid` runs, by its name: how the agent
    /// tells the desktop's own programs (LINUX.md §5.4). `Ok(None)`: a file
    /// that can't be put down to that name.
    ///
    /// * The file under that name here must be the very one that runs. In a
    ///   mount namespace of their own a member can put any file at any name.
    /// * A package update replaces the file of a program that goes on running,
    ///   and the kernel then says `NAME (deleted)`. Nothing is left to compare
    ///   with, so the file must be root's, writable by nobody else, on a mount
    ///   that root made ([`in_roots_mounts`]), and what the name stands for
    ///   now must be root's too.
    ///
    /// An error where this process may not see the file (`PermissionDenied`),
    /// or the process is gone.
    pub fn installed_program(pid: u32) -> std::io::Result<Option<PathBuf>> {
        // Opened once, so that all of this is about one file.
        let exe = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(format!("/proc/{pid}/exe"))?;
        let file = exe.metadata()?;
        let link = std::fs::read_link(format!("/proc/self/fd/{}", exe.as_raw_fd()))?;
        let Some(link) = link.to_str() else {
            return Ok(None);
        };
        let here = |name: &str| std::fs::metadata(name).ok();
        let same = here(link).is_some_and(|f| (f.dev(), f.ino()) == (file.dev(), file.ino()));
        if same {
            return Ok(Some(link.into()));
        }
        let name = without_deleted(link);
        let roots = |f: &std::fs::Metadata| mode_problem(f.uid(), f.mode()).is_none();
        let replaced = name.len() < link.len()
            && roots(&file)
            && here(name).as_ref().is_some_and(roots)
            && in_roots_mounts(pid, &exe);
        Ok(replaced.then(|| name.into()))
    }

    /// Whether process `pid` runs a program of the system's, as an ordinary
    /// user can tell: a file of root's below `/usr` that nobody else may
    /// write to, and the one this process finds there itself. (In a mount
    /// namespace of their own a member can put any file at any name, and a
    /// filesystem of theirs can call it root's.) Not for a program that
    /// hides itself: that is `false`.
    pub fn runs_system_file(pid: u32) -> bool {
        let proc = format!("/proc/{pid}/exe");
        let (Ok(path), Ok(exe)) = (std::fs::read_link(&proc), std::fs::metadata(&proc)) else {
            return false;
        };
        path.starts_with("/usr")
            && exe.uid() == 0
            && exe.mode() & 0o022 == 0
            && std::fs::symlink_metadata(&path)
                .is_ok_and(|f| (f.dev(), f.ino()) == (exe.dev(), exe.ino()))
    }

    /// Whether only root can have arranged where `program`, the file process
    /// `pid` runs, is mounted: the process's mount namespace belongs to the
    /// service's own user namespace, and the file's mount is in it.
    ///
    /// A mount namespace that an ordinary user makes (`unshare -Urm`) belongs
    /// to a user namespace of theirs, while one that systemd makes for a
    /// service (`PrivateTmp=`) doesn't. Asking about the process alone isn't
    /// enough: one outside can run a file in there, through
    /// `/proc/<pid of one inside>/root`.
    pub fn in_roots_mounts(pid: u32, program: &File) -> bool {
        let Ok(info) =
            std::fs::read_to_string(format!("/proc/self/fdinfo/{}", program.as_raw_fd()))
        else {
            return false;
        };
        // An open `mountinfo` stays with the namespace the process was in,
        // and nobody comes back to root's from one of their own. So if it is
        // in root's after this, the table is root's.
        let Ok(mut table) = File::open(format!("/proc/{pid}/mountinfo")) else {
            return false;
        };
        if !in_roots_namespace(pid) {
            return false;
        }
        let mut mounts = Vec::new();
        table.read_to_end(&mut mounts).is_ok()
            && parse_fdinfo_mount(&info).is_some_and(|id| lists_mount(&mounts, id))
    }

    /// Whether the mount namespace of process `pid` belongs to the service's
    /// own user namespace.
    fn in_roots_namespace(pid: u32) -> bool {
        // `_IO(0xb7, 0x1)`, Linux 4.9: the user namespace that owns this one.
        const NS_GET_USERNS: u32 = 0xb701;
        let Ok(mounts) = File::open(format!("/proc/{pid}/ns/mnt")) else {
            return false;
        };
        // SAFETY: `mounts` is open, and this request takes no argument.
        let fd = unsafe { libc::ioctl(mounts.as_raw_fd(), NS_GET_USERNS as _) };
        if fd < 0 {
            return false;
        }
        // SAFETY: just opened, and nothing else owns it.
        let owner = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        match (owner.metadata(), std::fs::metadata("/proc/self/ns/user")) {
            (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
            _ => false,
        }
    }

    /// When a process started, in clock ticks since boot.
    pub fn start_time(pid: u32) -> Option<u64> {
        let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
        crate::display_server::start_time(&String::from_utf8_lossy(&stat))
    }

    /// Whether process `pid` is `ancestor` or comes from it.
    pub fn descends_from(pid: u32, ancestor: u32) -> bool {
        ancestors(pid).any(|p| p == ancestor)
    }

    /// `pid`, its parent, its parent's parent, and so on.
    pub fn ancestors(pid: u32) -> impl Iterator<Item = u32> {
        // Pids can be reused while this reads, so it could go in a circle.
        std::iter::successors(Some(pid), |p| status(*p).map(|s| s.ppid))
            .take_while(|p| *p != 0)
            .take(64)
    }

    /// Every process that comes from `pid`, without `pid`.
    pub fn descendants(pid: u32) -> Vec<u32> {
        let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for p in all_pids() {
            if let Some(s) = status(p) {
                children.entry(s.ppid).or_default().push(p);
            }
        }
        let mut found = BTreeSet::new();
        let mut next = vec![pid];
        while let Some(p) = next.pop() {
            for c in children.remove(&p).unwrap_or_default() {
                if found.insert(c) {
                    next.push(c);
                }
            }
        }
        found.remove(&pid);
        found.into_iter().collect()
    }

    /// The pid of a program tracing process `pid`, if there is one. Every
    /// thread is looked at: one can be traced alone, and then only its own
    /// status says so.
    pub fn tracer(pid: u32) -> Option<u32> {
        let of = |file: String| {
            let s = parse_status(&std::fs::read_to_string(file).ok()?)?;
            (s.tracer_pid != 0).then_some(s.tracer_pid)
        };
        of(format!("/proc/{pid}/status")).or_else(|| {
            std::fs::read_dir(format!("/proc/{pid}/task"))
                .ok()?
                .flatten()
                .find_map(|t| of(format!("{}/status", t.path().display())))
        })
    }

    /// Every process id in `/proc`.
    pub fn all_pids() -> Vec<u32> {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse().ok())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "Name:\tfaro-agent\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t4242\nPid:\t4242\nPPid:\t1\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";

    #[test]
    fn status_gives_the_tracer_and_the_uids() {
        assert_eq!(
            parse_status(STATUS),
            Some(ProcStatus {
                tracer_pid: 0,
                uids: [1000; 4],
                ppid: 1,
            })
        );
        let traced = STATUS.replace("TracerPid:\t0", "TracerPid:\t777");
        assert_eq!(parse_status(&traced).unwrap().tracer_pid, 777);
        assert_eq!(parse_status("Name:\tx\n"), None);
        assert_eq!(
            parse_status(&STATUS.replace("1000\t1000\t1000\t1000", "1000 x")),
            None
        );
    }

    #[test]
    fn arguments_and_sessions() {
        let args = parse_cmdline(b"/usr/lib/faro/faro-agent\0run\0--session\0logind:2\0");
        assert_eq!(args.len(), 4);
        assert_eq!(session_argument(&args), Some("logind:2"));
        assert_eq!(
            session_argument(&parse_cmdline(b"faro-agent\0run\0--session=logind:c3\0")),
            Some("logind:c3")
        );
        assert_eq!(session_argument(&parse_cmdline(b"faro-agent\0run\0")), None);
        assert_eq!(
            parse_fdinfo_pid("pos:\t0\nflags:\t02000002\nPid:\t4242\n"),
            Some(4242)
        );
        assert_eq!(parse_fdinfo_pid("Pid:\t-1\n"), Some(-1));
        assert_eq!(parse_fdinfo_pid("pos:\t0\n"), None);
    }

    #[test]
    fn mounts() {
        let info = "pos:\t0\nflags:\t012100000\nmnt_id:\t23\nino:\t23\n";
        assert_eq!(parse_fdinfo_mount(info), Some(23));
        assert_eq!(parse_fdinfo_mount("pos:\t0\n"), None);
        let table = b"23 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                      231 23 0:5 /24 /\xff rw - tmpfs 45 rw\n";
        for (id, want) in [
            (23, true),
            (231, true),
            (1, false),
            (24, false),
            (45, false),
        ] {
            assert_eq!(lists_mount(table, id), want, "{id}");
        }
    }

    #[test]
    fn the_agent_group_is_where_the_scope_is_made() {
        for session in ["2", "c1"] {
            assert_eq!(
                AGENT_SCOPE_GROUP
                    .replace("{uid}", "1000")
                    .replace("{session}", session),
                format!("/user.slice/user-1000.slice/{}", agent_scope_name(session))
            );
        }
        assert_eq!(
            SERVICE_GROUP,
            format!("/system.slice/{}", crate::layout::UNIT_NAME)
        );
        // `tests/gnome_extension.rs` has the full table of cases.
        assert!(is_agent_group(
            "0::/user.slice/user-1000.slice/faro-agent-2.scope\n",
            1000
        ));
        assert!(!is_agent_group("", 1000));
    }

    #[test]
    fn scopes() {
        for (text, want) in [
            ("0::/user.slice/user-1000.slice/faro-agent-2.scope\n", true),
            // No unified hierarchy, and both.
            (
                "1:name=systemd:/user.slice/user-1000.slice/faro-agent-2.scope\n0::/\n",
                true,
            ),
            (
                "0::/user.slice/user-1000.slice/faro-agent-22.scope\n",
                false,
            ),
            ("0::/user.slice/user-1001.slice/faro-agent-2.scope\n", false),
            // The member's own group of that name.
            (
                "0::/user.slice/user-1000.slice/user@1000.service/faro-agent-2.scope\n",
                false,
            ),
            ("0::/system.slice/faro-service.service\n", false),
        ] {
            assert_eq!(in_agent_scope(text, 1000, "2"), want, "{text}");
        }
    }

    #[test]
    fn a_file_that_was_replaced_and_an_option() {
        assert_eq!(without_deleted("/usr/lib/x (deleted)"), "/usr/lib/x");
        assert_eq!(without_deleted("/usr/lib/x"), "/usr/lib/x");
        let args = parse_cmdline(b"/usr/lib/xorg/Xorg\0vt2\0-auth\0/run/x\0-auth");
        assert_eq!(option_value(&args, "-auth"), Some("/run/x"));
        assert_eq!(option_value(&args, "vt3"), None);
        assert_eq!(option_value(&args[3..], "-auth"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_program_of_the_systems_and_a_copy_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("sleep");
        std::fs::copy("/usr/bin/sleep", &copy).unwrap();
        for (program, want) in [
            (std::path::Path::new("/usr/bin/sleep"), true),
            (&copy, false),
        ] {
            let mut child = std::process::Command::new(program)
                .arg("60")
                .spawn()
                .unwrap();
            assert_eq!(runs_system_file(child.id()), want, "{program:?}");
            child.kill().unwrap();
            child.wait().unwrap();
            assert!(!runs_system_file(child.id()), "gone");
        }
    }

    /// Whose name a running program goes by, before and after its file is
    /// replaced, and in a mount namespace of the member's own.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_program_by_the_name_it_was_installed_under() {
        use std::process::{Child, Command};
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("sleep");
        let install = || {
            let new = dir.path().join("new");
            std::fs::copy("/usr/bin/sleep", &new).unwrap();
            std::fs::rename(&new, &program).unwrap();
        };
        let end = |mut c: Child| {
            c.kill().unwrap();
            c.wait().unwrap();
            assert!(installed_program(c.id()).is_err(), "gone");
        };
        install();
        let running = Command::new(&program).arg("60").spawn().unwrap();
        let name = |c: &Child| installed_program(c.id()).unwrap();
        assert_eq!(name(&running).as_deref(), Some(program.as_path()));
        std::fs::remove_file(&program).unwrap();
        assert_eq!(name(&running), None, "nothing has that name now");
        install();
        // SAFETY: always succeeds, and touches nothing.
        let root = unsafe { libc::geteuid() } == 0;
        let believed = root.then(|| program.clone());
        assert_eq!(name(&running), believed, "a member's file proves nothing");
        end(running);

        // Another file under the same name, where this process can't see it.
        let script = "mount -t tmpfs none \"$1\" && cp /usr/bin/sleep \"$1\" && \
                      echo up && exec \"$1/sleep\" 60";
        let mut inside = Command::new("unshare")
            .args(["-Urm", "sh", "-c", script, "sh"])
            .arg(dir.path())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut up = [0; 3];
        let mut said = inside.stdout.take().unwrap();
        if std::io::Read::read_exact(&mut said, &mut up).is_err() {
            eprintln!("skipped: no namespaces of one's own here");
            inside.wait().unwrap();
            return;
        }
        // Until it is `sleep`, and no longer the shell.
        let comm = format!("/proc/{}/comm", inside.id());
        while std::fs::read_to_string(&comm).unwrap() != "sleep\n" {
            std::thread::yield_now();
        }
        let link = std::fs::read_link(format!("/proc/{}/exe", inside.id())).unwrap();
        assert_eq!(link, program);
        assert_eq!(name(&inside), None);
        end(inside);
    }

    /// This process, a child of it, and a thread.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_and_its_family() {
        let me = std::process::id();
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        assert!(descendants(me).contains(&child.id()));
        assert!(!descendants(child.id()).contains(&me));
        assert!(descends_from(child.id(), me));
        assert!(!descends_from(me, child.id()));
        assert!(start_time(child.id()) >= start_time(me));
        assert_eq!(tracer(child.id()), None);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(start_time(child.id()), None);
    }
}
