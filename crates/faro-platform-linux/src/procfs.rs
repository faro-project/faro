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
}

/// Parse `/proc/<pid>/status`. `None` if a field is missing or malformed:
/// the caller treats an unreadable status as a failed check.
pub fn parse_status(text: &str) -> Option<ProcStatus> {
    let mut tracer = None;
    let mut uids = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k {
            "TracerPid" => tracer = v.trim().parse().ok(),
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

/// Whether a scope unit's cgroup path (`/proc/<pid>/cgroup`, the cgroup v2
/// line `0::/user.slice/user-1000.slice/faro-agent-2.scope`) is the agent
/// scope of logind session `session`.
pub fn in_agent_scope(cgroup: &str, session: &str) -> bool {
    let scope = format!("/{}", agent_scope_name(session));
    cgroup
        .lines()
        .filter_map(|l| l.strip_prefix("0::"))
        .any(|p| p.trim_end() == scope || p.trim_end().ends_with(&scope))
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
    use super::{parse_cmdline, parse_status, ProcStatus};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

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
                uids: [1000; 4]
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
        let cg = "0::/user.slice/user-1000.slice/faro-agent-2.scope\n";
        assert!(in_agent_scope(cg, "2"));
        assert!(!in_agent_scope(cg, "c2"));
        assert!(!in_agent_scope(
            "0::/user.slice/user-1000.slice/faro-agent-22.scope\n",
            "2"
        ));
        assert!(!in_agent_scope(
            "0::/system.slice/faro-service.service\n",
            "2"
        ));
    }
}
