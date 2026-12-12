//! Starting an agent in a graphical session, as its user (LINUX.md §5.2).
//!
//! The service forks, drops to the user (`setgroups`, `setresgid`,
//! `setresuid`), sets the environment it chose ([`crate::agent_env`]) and
//! nothing else, and runs the installed agent with `run --session
//! logind:<id>`. It then asks systemd to move the process into a scope of
//! its own in the user's slice (`faro-agent-<session>.scope` in
//! `user-<uid>.slice`), so the agent outlives a service restart and is
//! counted against the user.
//!
//! It keeps a **pidfd** for each agent, and stays its parent: the agent is
//! reaped only after the service has forgotten its pid, so the pid the IPC
//! source admits can never be a recycled one (LINUX.md §5.3 rule 1).
//!
//! Spike L4 (not run): whether the screen-cast portal accepts a session
//! from a process placed like this, and which application it names. The
//! code assumes it does (the design's expectation); if not, LINUX.md §18
//! names the fallback.

use crate::agent_env::FileFacts;
use std::collections::BTreeMap;
use std::ffi::{CString, OsString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// The account an agent runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserInfo {
    pub uid: u32,
    pub gid: u32,
    pub name: String,
    pub home: PathBuf,
    /// Supplementary groups, as `initgroups` would set them.
    pub groups: Vec<u32>,
}

/// Look up an account by uid (`getpwuid_r`, `getgrouplist`).
pub fn user_info(uid: u32) -> io::Result<UserInfo> {
    let mut buf = vec![0u8; 16 * 1024];
    // SAFETY: an all-zero passwd is a valid value for getpwuid_r to fill.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `pwd`, `buf` and `result` are valid and writable; `buf` holds
    // the strings `pwd` points into and outlives every use of them below.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    if result.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no account has uid {uid}"),
        ));
    }
    // SAFETY: getpwuid_r succeeded, so these are NUL-terminated strings in
    // `buf`.
    let (name, home) = unsafe {
        (
            std::ffi::CStr::from_ptr(pwd.pw_name).to_bytes().to_vec(),
            std::ffi::CStr::from_ptr(pwd.pw_dir).to_bytes().to_vec(),
        )
    };
    let name = String::from_utf8(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "account name is not UTF-8"))?;
    let home = PathBuf::from(<OsString as std::os::unix::ffi::OsStringExt>::from_vec(
        home,
    ));
    let groups = group_list(&name, pwd.pw_gid)?;
    Ok(UserInfo {
        uid,
        gid: pwd.pw_gid,
        name,
        home,
        groups,
    })
}

fn group_list(name: &str, gid: u32) -> io::Result<Vec<u32>> {
    let cname = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "account name holds a NUL"))?;
    let mut n: libc::c_int = 64;
    loop {
        let mut groups = vec![0 as libc::gid_t; usize::try_from(n).unwrap_or(64)];
        let mut count = n;
        // SAFETY: `groups` has room for `count` entries; getgrouplist
        // writes at most that many and updates `count`.
        let rc =
            unsafe { libc::getgrouplist(cname.as_ptr(), gid, groups.as_mut_ptr(), &mut count) };
        if rc >= 0 {
            groups.truncate(usize::try_from(count).unwrap_or(0));
            return Ok(groups);
        }
        if count <= n || count > 65_536 {
            return Err(io::Error::other("cannot list the account's groups"));
        }
        n = count;
    }
}

/// Real file facts for [`crate::agent_env`]'s checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct RealFiles;

impl FileFacts for RealFiles {
    fn socket_owner(&self, path: &Path) -> Option<(u32, bool)> {
        let m = std::fs::symlink_metadata(path).ok()?;
        Some((m.uid(), m.file_type().is_socket()))
    }

    fn file_owner(&self, path: &Path) -> Option<(u32, bool)> {
        let m = std::fs::symlink_metadata(path).ok()?;
        Some((m.uid(), m.file_type().is_file()))
    }
}

/// How to start one session's agent.
#[derive(Debug, Clone)]
pub struct AgentCommand {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub user: UserInfo,
    /// The whole environment (see [`crate::agent_env::agent_environment`]).
    pub env: BTreeMap<String, String>,
}

/// A started agent: the child (the service is its parent and reaps it)
/// and a pidfd for it.
#[derive(Debug)]
pub struct SpawnedAgent {
    pub child: Child,
    pub pidfd: OwnedFd,
    pub pid: u32,
}

/// Start the agent as its user. See the module docs.
pub fn spawn(cmd: &AgentCommand) -> io::Result<SpawnedAgent> {
    if cmd.user.uid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the agent never runs as root",
        ));
    }
    let uid = cmd.user.uid;
    let gid = cmd.user.gid;
    let groups: Vec<libc::gid_t> = cmd.user.groups.clone();
    let mut c = Command::new(&cmd.program);
    c.args(&cmd.args)
        .env_clear()
        .envs(&cmd.env)
        .current_dir(&cmd.user.home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: the closure runs in the child between fork and exec and
    // calls only async-signal-safe functions (setsid, umask, setgroups,
    // setresgid, setresuid), with memory allocated before the fork.
    unsafe {
        c.pre_exec(move || {
            // Its own session: not in the service's process group, and no
            // controlling terminal.
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            libc::umask(0o077);
            if libc::setgroups(groups.len(), groups.as_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setresgid(gid, gid, gid) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setresuid(uid, uid, uid) != 0 {
                return Err(io::Error::last_os_error());
            }
            // Root can't be got back.
            if libc::setuid(0) == 0 {
                return Err(io::Error::from_raw_os_error(libc::EPERM));
            }
            Ok(())
        });
    }
    let child = c.spawn()?;
    let pid = child.id();
    // The child is ours and not reaped, so its pid names it until we wait
    // for it: the pidfd can't refer to another process.
    let pidfd = match pidfd_open(pid) {
        Ok(fd) => fd,
        Err(e) => {
            let mut child = child;
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    Ok(SpawnedAgent { child, pidfd, pid })
}

/// `pidfd_open(2)` (Linux 5.3 and later).
pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    let pid = libc::pid_t::try_from(pid).map_err(|_| io::Error::from_raw_os_error(libc::ESRCH))?;
    // SAFETY: a plain system call with integer arguments.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = libc::c_int::try_from(fd).map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?;
    // SAFETY: the kernel just gave us this descriptor and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Send `signal` to the process a pidfd names (`pidfd_send_signal(2)`).
pub fn pidfd_signal(pidfd: &OwnedFd, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: a plain system call; `pidfd` is an open pidfd.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Wait up to `timeout` for the process a pidfd names to exit (the pidfd
/// becomes readable). Doesn't reap it.
pub fn pidfd_wait(pidfd: &OwnedFd, timeout: Duration) -> bool {
    let mut p = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: one valid pollfd.
    let rc = unsafe { libc::poll(&mut p, 1, ms) };
    rc > 0 && p.revents & (libc::POLLIN | libc::POLLHUP) != 0
}

/// Stop a process the service doesn't hold a child for (an agent left from
/// before a service restart): `SIGTERM` through a pidfd, then `SIGKILL`
/// after `grace`. Opening the pidfd first means a pid recycled meanwhile
/// can't be signalled.
pub fn stop_pid(pid: u32, grace: Duration) -> io::Result<()> {
    let fd = pidfd_open(pid)?;
    pidfd_signal(&fd, libc::SIGTERM)?;
    if !pidfd_wait(&fd, grace) {
        pidfd_signal(&fd, libc::SIGKILL)?;
    }
    Ok(())
}

/// Agents of `session` (uid `uid`) the service didn't start in this run:
/// processes of that user running `program` that name the session in
/// their arguments or sit in its agent scope (LINUX.md §5.2 step 5: never
/// adopted, always replaced). Other copies a user runs are left alone:
/// the IPC source refuses them anyway.
pub fn find_session_agents(program: &Path, uid: u32, session: &str) -> Vec<u32> {
    use crate::procfs;
    let named = format!("logind:{session}");
    procfs::all_pids()
        .into_iter()
        .filter(|&pid| {
            procfs::status(pid).is_some_and(|s| s.uids[0] == uid || s.uids[1] == uid)
                && procfs::runs_file(pid, program)
                && (procfs::cmdline(pid)
                    .is_some_and(|a| procfs::session_argument(&a) == Some(named.as_str()))
                    || procfs::cgroup(pid).is_some_and(|c| procfs::in_agent_scope(&c, session)))
        })
        .collect()
}

/// Move `pid` into a transient scope of its own in the user's slice
/// (`StartTransientUnit`), so it is the user's and outlives a restart of
/// the service. A failure leaves it in the service's cgroup, where it still
/// runs; the caller logs it.
pub async fn move_to_scope(pid: u32, uid: u32, session: &str) -> zbus::Result<()> {
    use zbus::zvariant::Value;
    let conn = zbus::Connection::system().await?;
    let name = crate::procfs::agent_scope_name(session);
    let slice = format!("user-{uid}.slice");
    let description = format!("Faro agent for session {session}");
    let props: Vec<(&str, Value<'_>)> = vec![
        ("PIDs", Value::from(vec![pid])),
        ("Slice", Value::from(slice.as_str())),
        ("Description", Value::from(description.as_str())),
        ("CollectMode", Value::from("inactive-or-failed")),
    ];
    let aux: Vec<(&str, Vec<(&str, Value<'_>)>)> = Vec::new();
    conn.call_method(
        Some("org.freedesktop.systemd1"),
        "/org/freedesktop/systemd1",
        Some("org.freedesktop.systemd1.Manager"),
        "StartTransientUnit",
        &(name.as_str(), "fail", props, aux),
    )
    .await?;
    Ok(())
}

/// The user's systemd manager environment (`KEY=value` strings), read as
/// root from the manager's private socket `/run/user/<uid>/systemd/private`.
///
/// Spike L5 (not run): GNOME and KDE put `WAYLAND_DISPLAY`, `DISPLAY`,
/// `XAUTHORITY` and `XDG_CURRENT_DESKTOP` there at login; systemd's
/// private manager socket admits root as well as the user (its peer check
/// allows uid 0). The socket must belong to the user, so a file someone
/// else put there is never asked.
pub async fn manager_environment(uid: u32) -> zbus::Result<Vec<String>> {
    let path = format!("/run/user/{uid}/systemd/private");
    match RealFiles.socket_owner(Path::new(&path)) {
        Some((owner, true)) if owner == uid => {}
        _ => {
            return Err(zbus::Error::Failure(
                "the user's systemd manager socket is missing or not theirs".into(),
            ))
        }
    }
    let conn = zbus::connection::Builder::address(format!("unix:path={path}").as_str())?
        .p2p()
        .build()
        .await?;
    let reply = conn
        .call_method(
            Some("org.freedesktop.systemd1"),
            "/org/freedesktop/systemd1",
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &("org.freedesktop.systemd1.Manager", "Environment"),
        )
        .await?;
    let value: zbus::zvariant::OwnedValue = reply.body().deserialize()?;
    Ok(Vec::<String>::try_from(value)?)
}
