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
//!
//! **Nothing here waits for long.** The user's systemd manager is the
//! user's: they can put a socket in its place that accepts and never
//! answers. Both conversations over D-Bus end after [`DBUS_LIMIT`], and no
//! more than [`MANAGER_READ_LIMIT`] is read from the user's.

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
        // Not the home directory: one that is missing, or that root can't
        // enter (NFS), would keep the agent from starting.
        .current_dir("/")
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
    // Nothing the root service has open reaches the member's process.
    crate::child::inherit_only(&mut c, []);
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

/// Stop everything [`find_session_agents`] finds: `SIGTERM` through a
/// pidfd, then `SIGKILL` for what is left after `grace` (for all of them
/// together). It looks again until nothing is found, a few times at most: a
/// process can start another while it is being stopped. Returns the pids it
/// stopped, and whether any is left.
pub fn stop_session_agents(
    program: &Path,
    uid: u32,
    session: &str,
    grace: Duration,
) -> (Vec<u32>, bool) {
    let mut stopped = Vec::new();
    for _ in 0..3 {
        // A pid that was recycled since the search isn't one of them: it is
        // looked at again once its pidfd is held.
        let found: Vec<(u32, OwnedFd)> = find_session_agents(program, uid, session)
            .into_iter()
            .filter_map(|pid| Some((pid, pidfd_open(pid).ok()?)))
            .filter(|(pid, _)| is_session_agent(*pid, program, uid, session))
            .collect();
        if found.is_empty() {
            return (stopped, false);
        }
        for (pid, fd) in &found {
            stopped.push(*pid);
            let _ = pidfd_signal(fd, libc::SIGTERM);
        }
        let until = std::time::Instant::now() + grace;
        for (_, fd) in &found {
            let left = until.saturating_duration_since(std::time::Instant::now());
            if !pidfd_wait(fd, left) {
                let _ = pidfd_signal(fd, libc::SIGKILL);
                pidfd_wait(fd, Duration::from_secs(1));
            }
        }
    }
    let left = !find_session_agents(program, uid, session).is_empty();
    (stopped, left)
}

/// What is left in `session` (uid `uid`) of agents the service doesn't hold
/// (LINUX.md §5.2 step 5: never adopted, always replaced). See
/// [`is_session_agent`]. Not to be called while the session's agent runs.
pub fn find_session_agents(program: &Path, uid: u32, session: &str) -> Vec<u32> {
    crate::procfs::all_pids()
        .into_iter()
        .filter(|&pid| is_session_agent(pid, program, uid, session))
        .collect()
}

/// Whether a process of that user is in the session's agent scope, whatever
/// it runs (only root can put one there: it is an agent or an agent's
/// helper), or runs `program`, or the file an update has since replaced at
/// that path, and names the session in its arguments. Other copies a user
/// runs are left alone: the IPC source refuses them anyway.
fn is_session_agent(pid: u32, program: &Path, uid: u32, session: &str) -> bool {
    use crate::procfs;
    procfs::status(pid).is_some_and(|s| s.uids[0] == uid || s.uids[1] == uid)
        && (procfs::cgroup(pid).is_some_and(|c| procfs::in_agent_scope(&c, uid, session))
            || (procfs::cmdline(pid).is_some_and(|a| {
                procfs::session_argument(&a) == Some(&format!("logind:{session}"))
            }) && procfs::runs_installed(pid, program)))
}

/// The agent and its helpers: what is in its scope, and what it started,
/// which can be elsewhere if the agent was moved after it.
pub fn agent_processes(agent: u32, uid: u32, session: &str) -> Vec<u32> {
    use crate::procfs;
    let mut all = procfs::descendants(agent);
    all.push(agent);
    all.extend(
        procfs::all_pids().into_iter().filter(|p| {
            procfs::cgroup(*p).is_some_and(|c| procfs::in_agent_scope(&c, uid, session))
        }),
    );
    all.sort_unstable();
    all.dedup();
    all
}

/// How long a conversation with a systemd manager may take, connecting
/// included.
pub const DBUS_LIMIT: Duration = Duration::from_secs(5);

/// How much is read from the user's systemd manager. An environment is a few
/// kilobytes; the kernel lets a program start with two megabytes at most.
pub const MANAGER_READ_LIMIT: u64 = 4 * 1024 * 1024;

async fn within<T>(work: impl std::future::Future<Output = zbus::Result<T>>) -> zbus::Result<T> {
    tokio::time::timeout(DBUS_LIMIT, work)
        .await
        .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut).into()))
}

/// Move `pid`, and what it has started, into a transient scope of its own in
/// the user's slice (`StartTransientUnit`), so it is the user's and outlives
/// a restart of the service. A failure leaves it in the service's cgroup,
/// where it still runs; the caller logs it and tries again. Success means
/// that systemd took the job: `/proc/<pid>/cgroup` says when it is done.
pub async fn move_to_scope(pid: u32, uid: u32, session: &str) -> zbus::Result<()> {
    use zbus::zvariant::Value;
    let name = crate::procfs::agent_scope_name(session);
    let slice = format!("user-{uid}.slice");
    let description = format!("Faro agent for session {session}");
    let mut pids = vec![pid];
    pids.extend(crate::procfs::descendants(pid));
    let props: Vec<(&str, Value<'_>)> = vec![
        ("PIDs", Value::from(pids)),
        ("Slice", Value::from(slice.as_str())),
        ("Description", Value::from(description.as_str())),
        ("CollectMode", Value::from("inactive-or-failed")),
    ];
    let aux: Vec<(&str, Vec<(&str, Value<'_>)>)> = Vec::new();
    within(async {
        let conn = zbus::Connection::system().await?;
        conn.call_method(
            Some("org.freedesktop.systemd1"),
            "/org/freedesktop/systemd1",
            Some("org.freedesktop.systemd1.Manager"),
            "StartTransientUnit",
            &(name.as_str(), "fail", props, aux),
        )
        .await?;
        Ok(())
    })
    .await
}

/// The user's systemd manager environment (`KEY=value` strings), read as
/// root from the manager's private socket `/run/user/<uid>/systemd/private`.
///
/// GNOME and KDE put `WAYLAND_DISPLAY`, `DISPLAY`, `XAUTHORITY` and
/// `XDG_CURRENT_DESKTOP` there at login (spike L5); systemd's private
/// manager socket admits root as well as the user. The socket must belong to
/// the user, so a file someone else put there is never asked.
pub async fn manager_environment(uid: u32) -> zbus::Result<Vec<String>> {
    let path = format!("/run/user/{uid}/systemd/private");
    manager_environment_at(Path::new(&path), uid).await
}

/// As [`manager_environment`], from the manager that listens at `path`.
///
/// The one call is made by hand and not on a `zbus::Connection`: on this
/// socket, where there is no bus, systemd names itself
/// `org.freedesktop.systemd1` as the sender. That is no unique name, and
/// zbus (5.19) panics in its reading task over such a message, so the answer
/// never came. Seen with systemd 255 (LINUX.md §19).
pub async fn manager_environment_at(path: &Path, uid: u32) -> zbus::Result<Vec<String>> {
    match RealFiles.socket_owner(path) {
        Some((owner, true)) if owner == uid => {}
        _ => {
            return Err(zbus::Error::Failure(
                "the user's systemd manager socket is missing or not theirs".into(),
            ))
        }
    }
    within(async {
        let mut theirs = tokio::net::UnixStream::connect(path).await?;
        ask_for_environment(&mut theirs).await
    })
    .await
}

/// How long the user's systemd manager has for an answer before it is asked
/// once more.
const ASK_AGAIN_AFTER: Duration = Duration::from_millis(200);

async fn ask_for_environment(theirs: &mut tokio::net::UnixStream) -> zbus::Result<Vec<String>> {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    let (from, mut to) = theirs.split();
    let mut from = BufReader::new(from.take(MANAGER_READ_LIMIT));
    // Who we are, in the way of D-Bus: the uid's digits, in hexadecimal. The
    // kernel tells the other side the same.
    // SAFETY: no preconditions.
    let me = unsafe { libc::geteuid() }.to_string();
    let me: String = me.bytes().map(|b| format!("{b:02x}")).collect();
    to.write_all(format!("\0AUTH EXTERNAL {me}\r\n").as_bytes())
        .await?;
    let mut said = Vec::new();
    from.read_until(b'\n', &mut said).await?;
    if !said.starts_with(b"OK ") {
        return Err(zbus::Error::Failure("it lets nobody in".into()));
    }
    let call = zbus::Message::method_call("/org/freedesktop/systemd1", "Get")?
        .interface("org.freedesktop.DBus.Properties")?
        .build(&("org.freedesktop.systemd1.Manager", "Environment"))?;
    to.write_all(b"BEGIN\r\n").await?;
    // systemd leaves a call that it reads together with `BEGIN` lying until
    // more comes (seen with 255). So it is asked again until it answers.
    let ask = async {
        loop {
            to.write_all(call.data()).await?;
            tokio::time::sleep(ASK_AGAIN_AFTER).await;
        }
    };
    let hear = async {
        loop {
            if let Some(environment) = answer(&next_message(&mut from).await?)? {
                return Ok(environment);
            }
        }
    };
    tokio::select! {
        environment = hear => environment,
        failed = ask => failed,
    }
}

/// The next message, whole. Its header's size is known after 16 bytes.
async fn next_message(from: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt as _;
    let mut start = [0; 16];
    from.read_exact(&mut start).await?;
    let (_, size) = message_sizes(&start)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "not a D-Bus message"))?;
    let mut message = start.to_vec();
    // Not made room for in advance: the size is their word.
    from.take(size - 16).read_to_end(&mut message).await?;
    if message.len() as u64 != size {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(message)
}

/// Where the body begins, and where the message ends, by its first 16 bytes.
fn message_sizes(start: &[u8]) -> Option<(u64, u64)> {
    let number = |at: usize| -> Option<u64> {
        let bytes: [u8; 4] = start.get(at..at + 4)?.try_into().ok()?;
        Some(u64::from(match start[0] {
            b'l' => u32::from_le_bytes(bytes),
            b'B' => u32::from_be_bytes(bytes),
            _ => return None,
        }))
    };
    let body = (16 + number(12)?).next_multiple_of(8);
    Some((body, body + number(4)?))
}

/// `message`'s environment, if it is the answer; there was only one call. A
/// signal is passed over.
fn answer(message: &[u8]) -> zbus::Result<Option<Vec<String>>> {
    use zbus::zvariant::{serialized, Endian, OwnedValue, BE, LE};
    const RETURN: u8 = 2;
    const ERROR: u8 = 3;
    match message[1] {
        RETURN => {}
        ERROR => return Err(zbus::Error::Failure("it refuses to say".into())),
        _ => return Ok(None),
    }
    let endian: Endian = if message[0] == b'l' { LE } else { BE };
    let body = message_sizes(message)
        .and_then(|(body, _)| message.get(usize::try_from(body).ok()?..))
        .ok_or(zbus::Error::InvalidField)?;
    let body = serialized::Data::new(body, serialized::Context::new_dbus(endian, 0));
    let (value, _): (OwnedValue, _) = body.deserialize()?;
    Ok(Some(Vec::<String>::try_from(value)?))
}

/// Talk to `theirs`, a program of the member's, through a stream that brings
/// no more than `limit` bytes from it. zbus takes messages of up to 128
/// megabytes, so what comes in reaches it through a pair of sockets that
/// carries only so much.
pub(crate) async fn limited<T>(
    theirs: tokio::net::UnixStream,
    limit: u64,
    ask: impl AsyncFnOnce(tokio::net::UnixStream) -> zbus::Result<T>,
) -> zbus::Result<T> {
    let (mut theirs, mut to_theirs) = theirs.into_split();
    let (ours, end) = tokio::net::UnixStream::pair()?;
    let (mut from_zbus, mut to_zbus) = end.into_split();
    let relay = async {
        use tokio::io::{copy, AsyncReadExt as _, AsyncWriteExt as _};
        let mut answers = (&mut theirs).take(limit);
        let up = copy(&mut from_zbus, &mut to_theirs);
        let down = async {
            let _ = copy(&mut answers, &mut to_zbus).await;
            to_zbus.shutdown().await
        };
        let _ = tokio::join!(up, down);
        // Never the first to be done: zbus says what went wrong.
        std::future::pending::<()>().await;
    };
    tokio::select! {
        r = ask(ours) => r,
        () = relay => Err(zbus::Error::Failure("the connection ended".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn my_uid() -> u32 {
        // SAFETY: no preconditions.
        unsafe { libc::geteuid() }
    }

    /// The user's manager socket is the user's to replace.
    #[tokio::test]
    async fn a_manager_that_never_answers_is_given_up() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private");
        let _listening = UnixListener::bind(&path).unwrap();
        let started = std::time::Instant::now();
        let e = manager_environment_at(&path, my_uid()).await.unwrap_err();
        assert!(e.to_string().contains("timed out"), "{e}");
        let took = started.elapsed();
        assert!(took >= DBUS_LIMIT && took < DBUS_LIMIT * 3, "{took:?}");
        // Another account's is never asked.
        assert!(manager_environment_at(&path, my_uid() + 1).await.is_err());
    }

    /// A stand-in manager on the other end of the real connection.
    async fn manager(l: tokio::net::UnixListener, value: String) {
        let (theirs, _) = l.accept().await.unwrap();
        let (ours, stream) = tokio::net::UnixStream::pair().unwrap();
        tokio::join!(as_systemd_reads(theirs, ours), answers(stream, value));
    }

    /// What comes along with `BEGIN` waits for the next that comes.
    async fn as_systemd_reads(theirs: tokio::net::UnixStream, ours: tokio::net::UnixStream) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut from, mut to) = theirs.into_split();
        let (mut answers, mut asked) = ours.into_split();
        let there = async {
            let mut held = Vec::new();
            loop {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let mut read = vec![0; 4096];
                let n = from.read(&mut read).await.unwrap_or(0);
                held.extend_from_slice(&read[..n]);
                if n == 0 || !read.starts_with(b"BEGIN") {
                    let _ = asked.write_all(&std::mem::take(&mut held)).await;
                }
                if n == 0 {
                    break;
                }
            }
        };
        tokio::join!(there, async {
            let _ = tokio::io::copy(&mut answers, &mut to).await;
        });
    }

    async fn answers(stream: tokio::net::UnixStream, value: String) {
        use futures_util::StreamExt as _;
        let conn = zbus::connection::Builder::unix_stream(stream)
            .server(zbus::Guid::generate())
            .unwrap()
            .p2p()
            .build()
            .await
            .unwrap();
        let mut calls = zbus::MessageStream::from(&conn);
        while let Some(Ok(m)) = calls.next().await {
            // Something else first, which isn't the answer.
            conn.emit_signal(None::<&str>, "/x", "org.example.X", "Changed", &())
                .await
                .unwrap();
            let v = zbus::zvariant::Value::from(vec![format!("DISPLAY={value}")]);
            let answer = zbus::Message::method_return(&m.header()).unwrap();
            // As systemd names itself here.
            let me = zbus::names::UniqueName::from_static_str_unchecked("org.freedesktop.systemd1");
            let answer = answer.sender(me).unwrap().build(&(v,)).unwrap();
            let _ = conn.send(&answer).await;
        }
    }

    #[tokio::test]
    async fn the_environment_is_read_up_to_a_limit() {
        let dir = tempfile::tempdir().unwrap();
        for (size, ok) in [(10, true), (MANAGER_READ_LIMIT as usize + 1, false)] {
            let path = dir.path().join(size.to_string());
            let l = tokio::net::UnixListener::bind(&path).unwrap();
            let task = tokio::spawn(manager(l, "x".repeat(size)));
            let got = manager_environment_at(&path, my_uid()).await;
            assert_eq!(got.is_ok(), ok, "{size}");
            if let Ok(vars) = got {
                assert_eq!(vars, ["DISPLAY=xxxxxxxxxx"]);
            }
            task.abort();
        }
    }
}
