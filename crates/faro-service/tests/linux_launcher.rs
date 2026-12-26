//! The launcher of the session agents (`source/linux_agents.rs`) for real:
//! processes started as another account, control groups, X servers.
//!
//! **These tests need root,** and are skipped without it (as in CI): they
//! make a throwaway account, start programs as it, and make the control
//! groups systemd would (`user.slice/user-<uid>.slice/session-<id>.scope`).
//! What they stand in for:
//!
//! * logind: `FakeLogind` on a private bus;
//! * the agent: a small C program ([`AGENT`]) that writes down how it was
//!   started, starts a helper and waits;
//! * the session's X server: `Xvfb`, which the launcher is told to accept
//!   ([`Rig::launcher`]); by default it isn't;
//! * systemd: a function that moves the agent into its scope by hand, or
//!   fails, or never answers.
//!
//! No display manager and no systemd take part.
#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "../../faro-platform-linux/tests/common/dbus.rs"]
mod dbus;
#[allow(dead_code)]
#[path = "../../faro-platform-linux/tests/common/login1.rs"]
mod login1;

use std::collections::BTreeMap;
use std::ffi::CString;
use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::{chown, PermissionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dbus::Bus;
use faro_platform_linux::logind::{WatchOptions, Watcher};
use faro_platform_linux::session_display::XServers;
use faro_platform_linux::{launch, procfs};
use faro_service::linux::{launched, take_replaced};
use faro_service::source::linux_agents::{
    AgentLauncher, LauncherEvent, ManagerSource, ScopeMover, Timing, AGENT_TRACED, HELPER_TRACED,
};
use login1::{FakeLogind, Session};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Long enough for anything that should happen, on a slow machine.
const SOON: Duration = Duration::from_secs(20);
/// Long enough for a restart that should not happen (they take 0.1 s).
const A_WHILE: Duration = Duration::from_millis(1500);

/// The stand-in agent. It leaves its arguments and its environment in
/// `$HOME/agent.<pid>`, one a line.
const AGENT: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv, char **env) {
    char tmp[512], name[512];
    snprintf(tmp, sizeof tmp, "%s/.agent.%d", getenv("HOME"), getpid());
    snprintf(name, sizeof name, "%s/agent.%d", getenv("HOME"), getpid());
    int helper = fork();
    if (helper == 0) for (;;) pause();
    FILE *f = fopen(tmp, "w");
    if (!f) return 1;
    fprintf(f, "HELPER=%d\n", helper);
    for (int i = 1; i < argc; i++) fprintf(f, "ARG%d=%s\n", i, argv[i]);
    for (; *env; env++) fprintf(f, "%s\n", *env);
    fclose(f);
    rename(tmp, name);
    for (;;) pause();
}
"#;

/// A debugger: attaches to the process named, says so, and stays.
const DEBUGGER: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/ptrace.h>
int main(int argc, char **argv) {
    if (ptrace(PTRACE_SEIZE, atoi(argv[1]), 0, 0)) { perror("ptrace"); return 1; }
    puts("attached");
    fflush(stdout);
    for (;;) pause();
}
"#;

/// Listens at the socket named, as a compositor does, and stays.
const COMPOSITOR: &str = r#"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
int main(int argc, char **argv) {
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    strncpy(a.sun_path, argv[1], sizeof a.sun_path - 1);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 100)) { perror("socket"); return 1; }
    puts("listening");
    fflush(stdout);
    for (;;) pause();
}
"#;

/// The dbus tests' way to leave no daemon behind (`tests/common/mod.rs`).
pub fn die_with_the_test(command: &mut Command) {
    // SAFETY: `prctl` is async-signal-safe.
    unsafe {
        command.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
}

fn run(program: &str, args: &[&str]) -> bool {
    let mut c = Command::new(program);
    c.args(args).stdout(Stdio::null()).stderr(Stdio::null());
    c.status().is_ok_and(|s| s.success())
}

fn compile(source: &str, to: &Path) {
    let c = to.with_extension("c");
    std::fs::write(&c, source).unwrap();
    let to = to.to_str().unwrap();
    assert!(run("cc", &["-o", to, c.to_str().unwrap()]), "cc");
}

/// A child that is stopped and collected.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        // Asked first: an X server then takes its socket and lock away.
        // SAFETY: a signal to a child that has not been collected.
        unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        for _ in 0..100 {
            if !matches!(self.0.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One throwaway account with its control groups, home and stand-in agent,
/// and logind. One at a time: the launcher's records are the process's.
struct Rig {
    _one: tokio::sync::MutexGuard<'static, ()>,
    user: launch::UserInfo,
    dir: tempfile::TempDir,
    /// The slice of the account, in the unified hierarchy.
    slice: PathBuf,
    bus: Bus,
    logind: FakeLogind,
}

impl Rig {
    async fn new() -> Option<Rig> {
        static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        // SAFETY: no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: this test needs root");
            return None;
        }
        let unified = ["/sys/fs/cgroup/unified", "/sys/fs/cgroup"]
            .map(PathBuf::from)
            .into_iter()
            .find(|d| d.join("cgroup.procs").exists() && d.join("cgroup.controllers").exists());
        let Some(unified) = unified else {
            eprintln!("skipped: no unified control groups here");
            return None;
        };
        if !run(
            "sh",
            &[
                "-c",
                "command -v Xvfb && command -v cc && command -v useradd",
            ],
        ) {
            eprintln!("skipped: this test needs Xvfb, cc and useradd");
            return None;
        }
        let one = ONE.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let name = format!("faro-test-{}", std::process::id());
        assert!(run("useradd", &["-M", "-d", home.to_str().unwrap(), &name]));
        let c = CString::new(name).unwrap();
        // SAFETY: a valid string; the answer is read at once.
        let uid = unsafe { (*libc::getpwnam(c.as_ptr())).pw_uid };
        let user = launch::user_info(uid).unwrap();
        chown(&home, Some(uid), Some(user.gid)).unwrap();
        compile(AGENT, &dir.path().join("faro-agent"));
        let slice = unified.join(format!("user.slice/user-{uid}.slice"));
        std::fs::create_dir_all(&slice).unwrap();
        let bus = Bus::start().unwrap();
        let logind = FakeLogind::start(&bus.address).await;
        Some(Rig {
            _one: one,
            user,
            dir,
            slice,
            bus,
            logind,
        })
    }

    fn program(&self) -> PathBuf {
        self.dir.path().join("faro-agent")
    }

    fn session(&self, id: &str) -> Session {
        // The rig's X servers are this test's children, and no session's
        // leader is: only their control groups say whose they are.
        Session::new(id, self.user.uid, &self.user.name, "x11").with("Leader", 0u32)
    }

    /// `program` as the account, in the control group `group` of its slice.
    fn start(&self, group: &str, program: &Path, args: &[&str], stdout: Stdio) -> Running {
        let group = self.slice.join(group);
        std::fs::create_dir_all(&group).unwrap();
        let procs = CString::new(group.join("cgroup.procs").to_str().unwrap()).unwrap();
        let (uid, gid) = (self.user.uid, self.user.gid);
        let mut c = Command::new(program);
        c.args(args)
            .env("HOME", &self.user.home)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(Stdio::null());
        // SAFETY: system calls only, on what was made before the fork.
        unsafe {
            c.pre_exec(move || {
                let fd = libc::open(procs.as_ptr(), libc::O_WRONLY);
                if libc::write(fd, c"0".as_ptr().cast(), 1) != 1
                    || libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setresgid(gid, gid, gid) != 0
                    || libc::setresuid(uid, uid, uid) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Running(c.spawn().unwrap())
    }

    /// An X server of the account's in `group`, and its display.
    fn xvfb(&self, group: &str, more: &[&str]) -> (Running, String) {
        self.xvfb_by(group, &["/usr/bin/Xvfb"], more)
    }

    /// As [`Self::xvfb`], started by `command`.
    fn xvfb_by(&self, group: &str, command: &[&str], more: &[&str]) -> (Running, String) {
        let mut args = command[1..].to_vec();
        args.extend(["-displayfd", "1", "-screen", "0", "320x240x24"]);
        args.extend(["-nolisten", "tcp"].iter().chain(more));
        let mut x = self.start(group, Path::new(command[0]), &args, Stdio::piped());
        let mut line = String::new();
        BufReader::new(x.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let n: u32 = line.trim().parse().expect("Xvfb's display number");
        (x, format!(":{n}"))
    }

    /// The account's `$XDG_RUNTIME_DIR`.
    fn runtime(&self) -> PathBuf {
        let dir = PathBuf::from(format!("/run/user/{}", self.user.uid));
        std::fs::create_dir_all(&dir).unwrap();
        chown(&dir, Some(self.user.uid), Some(self.user.gid)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    /// `program` ([`COMPOSITOR`]) listening at `name` in the account's
    /// systemd manager, where GNOME and Plasma have theirs.
    fn compositor(&self, program: &Path, name: &str) -> Running {
        let socket = self.runtime().join(name);
        let group = format!("user@{}.service/session.slice", self.user.uid);
        let args = [socket.to_str().unwrap()];
        let mut c = self.start(&group, program, &args, Stdio::piped());
        let mut line = String::new();
        BufReader::new(c.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "listening\n");
        c
    }

    fn launcher(&self) -> AgentLauncher {
        let watcher = Watcher::spawn_with(WatchOptions {
            address: Some(self.bus.address.clone()),
            relist: Duration::from_millis(500),
            debounce: Duration::from_millis(20),
            ..WatchOptions::default()
        })
        .unwrap();
        let ms = Duration::from_millis;
        let mut l = AgentLauncher::new("/run/x/agent.sock".into(), Some(watcher));
        l.program = self.program();
        l.manager = manager(&[]);
        l.scope = self.systemd();
        l.x_servers = XServers {
            at_a_seat: vec!["Xvfb".into()],
            remote: vec![],
        };
        l.timing = Timing {
            relist: ms(200),
            retry: (ms(50), ms(200)),
            healthy_after: SOON,
            display_retry: ms(200),
            stop_grace: ms(500),
            tracer_every: ms(200),
            scope: (ms(50), ms(100)),
        };
        l
    }

    /// Moves the agent as systemd does.
    fn systemd(&self) -> ScopeMover {
        let slice = self.slice.clone();
        Arc::new(move |pid, _, id| {
            let slice = slice.clone();
            Box::pin(async move {
                let scope = slice.join(format!("faro-agent-{id}.scope"));
                std::fs::create_dir_all(&scope).unwrap();
                let put = |p: u32| std::fs::write(scope.join("cgroup.procs"), p.to_string());
                // The agent first: what it starts from then on is there too.
                put(pid).map_err(|e| e.to_string())?;
                procfs::descendants(pid)
                    .into_iter()
                    .try_for_each(put)
                    .map_err(|e| e.to_string())
            })
        })
    }

    fn in_scope(&self, pid: u32, id: &str) -> bool {
        procfs::cgroup(pid).is_some_and(|c| procfs::in_agent_scope(&c, self.user.uid, id))
    }

    /// The agent of session `id`, once there is one other than `not`, and
    /// what it wrote down.
    async fn agent(&self, id: &str, not: u32) -> (u32, BTreeMap<String, String>) {
        let mut found = None;
        eventually(&format!("an agent in session {id}"), || {
            let Some(a) = launched().get(id).copied().filter(|a| a.pid != not) else {
                return false;
            };
            assert_eq!(a.uid, self.user.uid);
            let file = self.user.home.join(format!("agent.{}", a.pid));
            found = std::fs::read_to_string(file).ok().map(|t| (a.pid, t));
            found.is_some()
        })
        .await;
        let (pid, text) = found.unwrap();
        let vars = text.lines().filter_map(|l| l.split_once('='));
        (pid, vars.map(|(k, v)| (k.into(), v.into())).collect())
    }

    /// No agent for a while.
    async fn no_agent(&self, id: &str) {
        let until = Instant::now() + A_WHILE;
        while Instant::now() < until {
            assert_eq!(launched().get(id), None, "session {id}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let uid = self.user.uid;
        for _ in 0..100 {
            let mine = |p: &u32| procfs::status(*p).is_some_and(|s| s.uids[0] == uid);
            let left: Vec<u32> = procfs::all_pids().into_iter().filter(mine).collect();
            // Those that have ended wait for their parent, this test.
            if left
                .iter()
                .all(|p| procfs::cmdline(*p).unwrap_or_default().is_empty())
            {
                break;
            }
            for p in left {
                // SAFETY: a signal to a process of the throwaway account.
                unsafe { libc::kill(p as i32, libc::SIGKILL) };
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(50));
        let slice = self.slice.to_str().unwrap();
        run(
            "find",
            &[slice, "-depth", "-type", "d", "-exec", "rmdir", "{}", ";"],
        );
        let _ = std::fs::remove_dir(self.slice.parent().unwrap());
        let _ = std::fs::remove_dir_all(format!("/run/user/{uid}"));
        run("userdel", &["-f", &self.user.name]);
    }
}

fn manager(vars: &[&str]) -> ManagerSource {
    let vars: Vec<String> = vars.iter().map(|v| (*v).to_owned()).collect();
    Arc::new(move |_| {
        let vars = vars.clone();
        Box::pin(async move { Ok(vars) })
    })
}

/// The launcher's task, stopped when dropped.
struct Launching(JoinHandle<()>, mpsc::Receiver<LauncherEvent>);

fn launch(l: AgentLauncher) -> Launching {
    let (tx, rx) = mpsc::channel(16);
    Launching(tokio::spawn(l.run(tx)), rx)
}

impl Drop for Launching {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn eventually(what: &str, mut yes: impl FnMut() -> bool) {
    let until = Instant::now() + SOON;
    while !yes() {
        assert!(Instant::now() < until, "never: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn kill(pid: u32) {
    // SAFETY: a signal to a process this test had started.
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGKILL) }, 0);
}

fn runs(pid: u32) -> bool {
    procfs::cmdline(pid).is_some_and(|c| !c.is_empty())
}

/// The Linux agent's id for Tor Browser is the one the default rule makes a
/// finding of. Needs no root: it is here because this crate knows both sides.
#[test]
fn tor_browser_on_linux_has_the_id_the_default_rule_knows() {
    let rules = faro_detect::context::ContextConfig::default().app_rules;
    let rule = rules
        .iter()
        .find(|r| r.app_id == faro_platform_linux::front::TOR_BROWSER)
        .expect("a rule");
    assert_eq!(rule.category, "anonymizing_browser");
}

/// A killed agent is started again, and so is its helper; systemd that never
/// answers keeps neither from happening; the agent goes with its session.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_is_kept_running_while_systemd_hangs() {
    let Some(rig) = Rig::new().await else { return };
    let (_x, display) = rig.xvfb("session-2.scope", &[]);
    rig.logind
        .already(rig.session("2").with("Display", display.as_str()));
    let mut l = rig.launcher();
    let recorded = Arc::new(AtomicU32::new(0));
    let r = recorded.clone();
    l.scope = Arc::new(move |pid, _, id| {
        // It may connect from now on: it must be known by now.
        if launched().get(&id).is_some_and(|a| a.pid == pid) {
            r.fetch_add(1, Ordering::Relaxed);
        }
        Box::pin(std::future::pending())
    });
    let _running = launch(l);
    let (first, seen) = rig.agent("2", 0).await;
    assert_eq!(seen["ARG1"], "run");
    assert_eq!(seen["ARG5"], "logind:2");
    assert_eq!(seen["DISPLAY"], display);
    assert_eq!(seen["XDG_SESSION_TYPE"], "x11");
    assert_eq!(seen["HOME"], rig.user.home.to_str().unwrap());
    assert!(!seen.contains_key("CARGO_MANIFEST_DIR"), "{seen:?}");
    assert_eq!(
        procfs::status(first).unwrap().uids,
        [rig.user.uid; 4],
        "it runs as the account"
    );
    kill(first);
    let (second, _) = rig.agent("2", first).await;
    assert_eq!(recorded.load(Ordering::Relaxed), 2);

    rig.logind.log_out("2").await;
    eventually("the agent goes with its session", || !runs(second)).await;
    assert_eq!(launched().get("2"), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_scope_is_asked_for_until_the_agent_is_in_it() {
    let Some(rig) = Rig::new().await else { return };
    let (_x, display) = rig.xvfb("session-2.scope", &[]);
    rig.logind
        .already(rig.session("2").with("Display", display.as_str()));
    let mut l = rig.launcher();
    let asked = Arc::new(AtomicU32::new(0));
    let (n, systemd) = (asked.clone(), rig.systemd());
    l.scope = Arc::new(
        move |pid, uid, id| match n.fetch_add(1, Ordering::Relaxed) {
            0 => Box::pin(async { Err("the unit exists already".into()) }),
            // systemd took the job and nothing came of it.
            1 => Box::pin(async { Ok(()) }),
            _ => systemd(pid, uid, id),
        },
    );
    let _running = launch(l);
    let (pid, _) = rig.agent("2", 0).await;
    eventually("the scope", || rig.in_scope(pid, "2")).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(asked.load(Ordering::Relaxed), 3, "and no more after that");
    assert_eq!(launched()["2"].pid, pid);
}

/// The member puts a socket in place of their systemd manager's that never
/// answers. logind's word is enough for an X11 session.
#[tokio::test(flavor = "multi_thread")]
async fn a_manager_that_hangs_only_costs_time() {
    let Some(rig) = Rig::new().await else { return };
    let (_x, display) = rig.xvfb("session-2.scope", &[]);
    let path = rig.user.home.join("private");
    let _silent = std::os::unix::net::UnixListener::bind(&path).unwrap();
    chown(&path, Some(rig.user.uid), None).unwrap();
    rig.logind
        .already(rig.session("2").with("Display", display.as_str()));
    let mut l = rig.launcher();
    let asked = Arc::new(AtomicU32::new(0));
    let n = asked.clone();
    l.manager = Arc::new(move |uid| {
        n.fetch_add(1, Ordering::Relaxed);
        let path = path.clone();
        Box::pin(async move {
            let read = launch::manager_environment_at(&path, uid).await;
            read.map_err(|e| e.to_string())
        })
    });
    // Goes by ~/.Xauthority at once, not after four tries of 5 s.
    let auth = rig.user.home.join("auth");
    std::fs::write(&auth, "").unwrap();
    chown(&auth, Some(rig.user.uid), None).unwrap();
    let (_x2, display2) = rig.xvfb("session-3.scope", &["-auth", auth.to_str().unwrap()]);
    rig.logind
        .already(rig.session("3").with("Display", display2.as_str()));
    let _running = launch(l);
    let began = Instant::now();
    let (_, seen) = rig.agent("3", 0).await;
    let took = began.elapsed();
    assert!(took >= launch::DBUS_LIMIT && took < SOON, "{took:?}");
    assert_eq!(seen["XAUTHORITY"], auth.to_str().unwrap());
    // Session 2 is still trying. Its end cuts the wait short: the next one
    // of that name starts from the beginning.
    let before = asked.load(Ordering::Relaxed);
    rig.logind.log_out("2").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    rig.logind
        .log_in(rig.session("2").with("Display", display.as_str()))
        .await;
    let began = Instant::now();
    eventually("asked again", || asked.load(Ordering::Relaxed) > before).await;
    assert!(began.elapsed() < Duration::from_secs(4));
}

/// The account's agent and its helper, each with a debugger attached.
#[tokio::test(flavor = "multi_thread")]
async fn a_debugger_is_reported_with_the_account() {
    let Some(rig) = Rig::new().await else { return };
    let debugger = rig.dir.path().join("debugger");
    compile(DEBUGGER, &debugger);
    let (_x, display) = rig.xvfb("session-2.scope", &[]);
    rig.logind
        .already(rig.session("2").with("Display", display.as_str()));
    let mut running = launch(rig.launcher());
    let (pid, seen) = rig.agent("2", 0).await;
    let helper: u32 = seen["HELPER"].parse().unwrap();
    eventually("the scope", || rig.in_scope(helper, "2")).await;
    for (traced, component) in [(helper, HELPER_TRACED), (pid, AGENT_TRACED)] {
        assert!(running.1.try_recv().is_err());
        let mut c = Command::new(&debugger);
        c.arg(traced.to_string()).stdout(Stdio::piped());
        let mut d = Running(c.spawn().unwrap());
        let mut line = String::new();
        BufReader::new(d.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "attached\n");
        let event = tokio::time::timeout(SOON, running.1.recv()).await.unwrap();
        assert_eq!(
            event,
            Some(LauncherEvent::Traced {
                session: "2".into(),
                account: rig.user.name.clone(),
                component,
            })
        );
        // Once for as long as it stays.
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(running.1.try_recv().is_err());
        drop(d);
    }
}

/// The service was killed, its agent lives on, and an update has replaced
/// the program.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_left_of_an_older_agent_is_stopped() {
    let Some(rig) = Rig::new().await else { return };
    let (_x, display) = rig.xvfb("session-2.scope", &[]);
    let args = |id: &'static str| ["run", "--session", id];
    // Not in its scope: known by its file and its arguments.
    let old = rig.start("other", &rig.program(), &args("logind:2"), Stdio::null());
    let another = rig.start("other", &rig.program(), &args("logind:9"), Stdio::null());
    // A helper that outlived its agent, in the scope.
    let helper = rig.start(
        "faro-agent-2.scope",
        Path::new("/bin/sleep"),
        &["600"],
        Stdio::null(),
    );
    eventually("the old agents", || {
        let there = |r: &Running| rig.user.home.join(format!("agent.{}", r.0.id())).exists();
        there(&old) && there(&another)
    })
    .await;
    let new = rig.dir.path().join("new");
    std::fs::copy(rig.program(), &new).unwrap();
    std::fs::rename(&new, rig.program()).unwrap();
    let exe = std::fs::read_link(format!("/proc/{}/exe", old.0.id())).unwrap();
    assert!(exe.to_str().unwrap().ends_with("faro-agent (deleted)"));

    rig.logind
        .already(rig.session("2").with("Display", display.as_str()));
    let _running = launch(rig.launcher());
    let (pid, _) = rig.agent("2", 0).await;
    assert!(!runs(old.0.id()) && !runs(helper.0.id()));
    assert!(runs(another.0.id()), "another session's");
    assert!(procfs::runs_file(pid, &rig.program()));
    // Before every start, not only the first: the helper of an agent that
    // was killed.
    eventually("the scope", || rig.in_scope(pid, "2")).await;
    let left = procfs::descendants(pid);
    assert_eq!(left.len(), 1);
    kill(pid);
    rig.agent("2", pid).await;
    assert!(!runs(left[0]));
}

#[tokio::test(flavor = "multi_thread")]
async fn no_agent_is_started_while_the_service_stops() {
    let Some(rig) = Rig::new().await else { return };
    let (_x, display) = rig.xvfb("session-2.scope", &[]);
    rig.logind
        .already(rig.session("2").with("Display", display.as_str()));
    let l = rig.launcher();
    let stopping = l.stopping.clone();
    let _running = launch(l);
    let (pid, _) = rig.agent("2", 0).await;
    stopping.stop();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(runs(pid), "that is the IPC source's to do");
    assert_eq!(launched()["2"].pid, pid);
    kill(pid);
    eventually("the agent has ended", || launched().is_empty()).await;
    rig.logind
        .log_in(rig.session("3").with("Display", display.as_str()))
        .await;
    rig.no_agent("2").await;
    rig.no_agent("3").await;
}

/// The member points the service at an empty X server of their own and kills
/// the agent.
#[tokio::test(flavor = "multi_thread")]
async fn the_members_own_x_server_is_refused() {
    let Some(rig) = Rig::new().await else { return };
    let (own, display) = rig.xvfb("session-2.scope", &[]);
    let (_theirs, empty) = rig.xvfb("user@.service", &[]);
    let set = |l: &mut AgentLauncher| l.manager = manager(&[&format!("DISPLAY={empty}")]);
    rig.logind
        .already(rig.session("2").with("Display", display.as_str()));
    let mut l = rig.launcher();
    set(&mut l);
    let running = launch(l);
    let (pid, seen) = rig.agent("2", 0).await;
    assert_eq!(seen["DISPLAY"], display, "logind's");
    kill(pid);
    let (pid, seen) = rig.agent("2", pid).await;
    assert_eq!(seen["DISPLAY"], display);
    // logind names none any more: the one that runs in the session.
    rig.logind.change("2", &[("Display", "".into())]).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    kill(pid);
    let (pid, seen) = rig.agent("2", pid).await;
    assert_eq!(seen["DISPLAY"], display);
    // And without that one, none.
    drop(own);
    kill(pid);
    eventually("the agent has ended", || launched().is_empty()).await;
    rig.no_agent("2").await;
    drop(running);

    // An Xvfb isn't a session's X server at all, unless a test says so.
    let (_own, display) = rig.xvfb("session-3.scope", &[]);
    rig.logind
        .log_in(rig.session("3").with("Display", display.as_str()))
        .await;
    let mut l = rig.launcher();
    l.x_servers = XServers::default();
    let _running = launch(l);
    rig.no_agent("3").await;
}

/// Two sessions of one account, each with its own X server; the account has
/// one systemd manager, which names the one that logged in last.
#[tokio::test(flavor = "multi_thread")]
async fn two_sessions_of_one_account_have_two_displays() {
    let Some(rig) = Rig::new().await else { return };
    let (_a, first) = rig.xvfb("session-2.scope", &[]);
    let (_b, second) = rig.xvfb("session-5.scope", &[]);
    rig.logind.already(rig.session("2"));
    rig.logind.already(rig.session("5"));
    let mut l = rig.launcher();
    l.manager = manager(&[&format!("DISPLAY={second}")]);
    let _running = launch(l);
    assert_eq!(rig.agent("2", 0).await.1["DISPLAY"], first);
    assert_eq!(rig.agent("5", 0).await.1["DISPLAY"], second);

    // A third that only has the second's: no agent, so it is reported.
    rig.logind.log_in(rig.session("7")).await;
    rig.logind
        .log_in(rig.session("8").with("Display", second.as_str()))
        .await;
    rig.no_agent("7").await;
    rig.no_agent("8").await;
}

/// logind learns about the display after the session has begun, and the
/// display changes while the agent runs.
#[tokio::test(flavor = "multi_thread")]
async fn the_session_is_read_again_at_every_start() {
    let Some(rig) = Rig::new().await else { return };
    let (_a, first) = rig.xvfb("session-2.scope/a", &[]);
    rig.logind.already(
        rig.session("2")
            .with("Desktop", "KDE")
            .with("Type", "wayland"),
    );
    let _running = launch(rig.launcher());
    rig.no_agent("2").await;
    let began = Instant::now();
    rig.logind
        .change(
            "2",
            &[("Type", "x11".into()), ("Display", first.as_str().into())],
        )
        .await;
    let (pid, seen) = rig.agent("2", 0).await;
    assert_eq!(
        (&seen["DISPLAY"], seen["XDG_CURRENT_DESKTOP"].as_str()),
        (&first, "KDE")
    );
    assert!(began.elapsed() < Duration::from_secs(5));

    let (_b, second) = rig.xvfb("session-2.scope/b", &[]);
    rig.logind
        .change("2", &[("Display", second.as_str().into())])
        .await;
    let (pid, seen) = rig.agent("2", pid).await;
    assert_eq!(seen["DISPLAY"], second);
    rig.logind.change("2", &[("Desktop", "gnome".into())]).await;
    let (_, seen) = rig.agent("2", pid).await;
    assert_eq!(seen["XDG_CURRENT_DESKTOP"], "GNOME");
}

/// The desktop publishes its Xauthority file after logind has the display.
#[tokio::test(flavor = "multi_thread")]
async fn the_xauthority_file_is_waited_for() {
    let Some(rig) = Rig::new().await else { return };
    let (_x, display) = rig.xvfb("session-2.scope", &[]);
    let auth = rig.user.home.join("xauth_abc");
    std::fs::write(&auth, "").unwrap();
    chown(&auth, Some(rig.user.uid), None).unwrap();
    let vars = vec![
        format!("DISPLAY={display}"),
        format!("XAUTHORITY={}", auth.display()),
    ];
    let asked = Arc::new(Mutex::new(0));
    let mut l = rig.launcher();
    let n = asked.clone();
    l.manager = Arc::new(move |_| {
        let mut n = n.lock().unwrap();
        *n += 1;
        let vars = if *n > 2 { vars.clone() } else { vec![] };
        Box::pin(async move { Ok(vars) })
    });
    rig.logind
        .already(rig.session("2").with("Display", display.as_str()));
    let running = launch(l);
    let (pid, seen) = rig.agent("2", 0).await;
    assert_eq!(seen["XAUTHORITY"], auth.to_str().unwrap());
    assert_eq!(*asked.lock().unwrap(), 3);
    drop(running);
    kill(pid);

    // A display manager that uses ~/.Xauthority: nothing is ever published.
    // It is waited for once, and not again when the agent is killed.
    let asked = Arc::new(AtomicU32::new(0));
    let n = asked.clone();
    let mut l = rig.launcher();
    l.manager = Arc::new(move |_| {
        n.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Ok(vec![]) })
    });
    let _running = launch(l);
    let (pid, seen) = rig.agent("2", pid).await;
    assert!(!seen.contains_key("XAUTHORITY"));
    let before = asked.load(Ordering::Relaxed);
    assert!(before > 2, "{before}");
    kill(pid);
    rig.agent("2", pid).await;
    assert_eq!(asked.load(Ordering::Relaxed), before + 1);
}

/// `startx` on a text console: logind calls the session `tty` and knows no
/// display, and the systemd manager names an empty one.
#[tokio::test(flavor = "multi_thread")]
async fn a_desktop_from_a_text_console_gets_an_agent() {
    let Some(rig) = Rig::new().await else { return };
    let auth = rig.user.home.join(".serverauth.1");
    std::fs::write(&auth, "").unwrap();
    chown(&auth, Some(rig.user.uid), None).unwrap();
    let (_x, display) = rig.xvfb("session-2.scope", &["-auth", auth.to_str().unwrap()]);
    let (_empty, empty) = rig.xvfb("user@.service", &[]);
    rig.logind.already(rig.session("2").with("Type", "tty"));
    let mut l = rig.launcher();
    l.manager = manager(&[&format!("DISPLAY={empty}")]);
    let _running = launch(l);
    let (_, seen) = rig.agent("2", 0).await;
    assert_eq!(seen["DISPLAY"], display);
    assert_eq!(seen["XDG_SESSION_TYPE"], "x11");
    assert_eq!(seen["XAUTHORITY"], auth.to_str().unwrap());
}

/// A compositor is a system program too. The member's own program listens
/// where their systemd manager says the desktop does.
#[tokio::test(flavor = "multi_thread")]
async fn the_members_own_compositor_is_refused() {
    let Some(rig) = Rig::new().await else { return };
    let systems = rig.dir.path().join("compositor");
    compile(COMPOSITOR, &systems);
    let own = rig.user.home.join("compositor");
    std::fs::copy(&systems, &own).unwrap();
    chown(&own, Some(rig.user.uid), Some(rig.user.gid)).unwrap();
    let _own = rig.compositor(&own, "wayland-9");
    let _systems = rig.compositor(&systems, "wayland-0");
    let wayland = |id| {
        let s = rig.session(id).with("Type", "wayland");
        s.with("Desktop", "gnome")
    };
    let mut l = rig.launcher();
    l.manager = manager(&["WAYLAND_DISPLAY=wayland-9"]);
    rig.logind.already(wayland("2"));
    let running = launch(l);
    rig.no_agent("2").await;
    drop(running);
    // The same program as a file of root's.
    let mut l = rig.launcher();
    l.manager = manager(&["WAYLAND_DISPLAY=wayland-0"]);
    let _running = launch(l);
    let (_, seen) = rig.agent("2", 0).await;
    assert_eq!(seen["WAYLAND_DISPLAY"], "wayland-0");
}

/// logind's `Display` is an X11 session's. In a Wayland one it says nothing
/// about the display the agent is on.
#[tokio::test(flavor = "multi_thread")]
async fn a_wayland_agent_stays_when_an_x11_display_is_named() {
    let Some(rig) = Rig::new().await else { return };
    let program = rig.dir.path().join("compositor");
    compile(COMPOSITOR, &program);
    let _c = rig.compositor(&program, "wayland-0");
    let s = rig.session("2").with("Type", "wayland");
    rig.logind.already(s.with("Desktop", "gnome"));
    let mut l = rig.launcher();
    l.manager = manager(&["WAYLAND_DISPLAY=wayland-0"]);
    let _running = launch(l);
    let (pid, _) = rig.agent("2", 0).await;
    for display in [":5", ":6", ""] {
        rig.logind.change("2", &[("Display", display.into())]).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(launched()["2"].pid, pid, "{display:?}");
    }
    // The change was seen: another one does replace it.
    rig.logind.change("2", &[("Desktop", "KDE".into())]).await;
    rig.agent("2", pid).await;
}

/// The name of a running program's file is the member's to choose in a mount
/// namespace of their own, " (deleted)" at its end included.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_from_the_members_own_mounts_is_not_believed() {
    let Some(rig) = Rig::new().await else { return };
    let mut l = rig.launcher();
    l.x_servers = XServers::default();
    // First the real thing: an update replaced the file of an `Xorg` that
    // runs on.
    let xorg = rig.dir.path().join("Xorg");
    std::fs::copy("/usr/bin/Xvfb", &xorg).unwrap();
    let (real, display) = rig.xvfb_by("session-2.scope", &[xorg.to_str().unwrap()], &[]);
    std::fs::remove_file(&xorg).unwrap();
    rig.logind.already(rig.session("2"));
    let running = launch(l.clone());
    let (pid, seen) = rig.agent("2", 0).await;
    assert_eq!(seen["DISPLAY"], display);
    drop(running);
    kill(pid);
    drop(real);

    let mut probe = Command::new("runuser");
    probe.args(["-u", &rig.user.name, "--", "unshare", "-Urm", "true"]);
    if !probe.output().is_ok_and(|o| o.status.success()) {
        eprintln!("half skipped: an ordinary user can't make namespaces here");
        return;
    }
    // `Xvfb` called `name` in the directory `at`, seen only in a mount
    // namespace of the member's own, where `then` runs.
    let mounted = |at: &str, name: &str, then: &str| {
        format!(
            "mount -t tmpfs t '{at}' && touch '{at}/{name}' && \
             mount --bind /usr/bin/Xvfb '{at}/{name}' && {then}"
        )
    };
    let unshare = ["/usr/bin/unshare", "-Urm", "sh", "-c"];

    // The whole server runs in there. The last one's name leads the service
    // to the same file by a link.
    let linked = rig.user.home.join("linked");
    std::fs::create_dir(&linked).unwrap();
    std::os::unix::fs::symlink("/usr/bin/Xvfb", linked.join("Xorg")).unwrap();
    let linked = linked.to_str().unwrap();
    for (session, at, name) in [
        ("3", "/mnt", "Xorg"),
        ("4", "/mnt", "Xorg (deleted)"),
        ("5", linked, "Xorg"),
    ] {
        let script = mounted(at, name, &format!("exec '{at}/{name}' \"$@\""));
        let command = [&unshare[..], &[&script, "sh"]].concat();
        refused(&rig, &l, session, &command, &Path::new(at).join(name)).await;
    }

    // Only the mount is in there: the server is started from outside.
    for (session, at, name) in [
        ("6", "/mnt", "Xorg"),
        ("7", "/mnt", "Xorg (deleted)"),
        ("8", linked, "Xorg"),
    ] {
        let script = mounted(at, name, "echo ready && exec sleep 600");
        let args = [&unshare[1..], &[&script]].concat();
        let group = format!("session-{session}.scope");
        let mut holder = rig.start(&group, Path::new(unshare[0]), &args, Stdio::piped());
        let mut line = String::new();
        BufReader::new(holder.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "ready\n");
        let command = format!("/proc/{}/root{at}/{name}", holder.0.id());
        refused(&rig, &l, session, &[&command], &Path::new(at).join(name)).await;
    }
}

/// No agent is started on the X server `command` starts, whose file the
/// kernel calls `exe`.
async fn refused(rig: &Rig, l: &AgentLauncher, session: &str, command: &[&str], exe: &Path) {
    let (x, _) = rig.xvfb_by(&format!("session-{session}.scope"), command, &[]);
    let link = std::fs::read_link(format!("/proc/{}/exe", x.0.id())).unwrap();
    assert_eq!(link, exe);
    rig.logind.log_in(rig.session(session)).await;
    let _running = launch(l.clone());
    rig.no_agent(session).await;
}

/// The IPC source is told that the service replaced an agent, so that nobody
/// is told that it was killed. Not without end: each change leaves the
/// session without an agent for a moment.
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_agent_is_not_a_killed_one() {
    let Some(rig) = Rig::new().await else { return };
    let (_x, display) = rig.xvfb("session-2.scope", &[]);
    rig.logind
        .already(rig.session("2").with("Display", display.as_str()));
    let _running = launch(rig.launcher());
    let (mut pid, _) = rig.agent("2", 0).await;
    let desktops = ["KDE", "gnome", "KDE", "gnome", "KDE"];
    for (n, desktop) in desktops.into_iter().enumerate() {
        rig.logind.change("2", &[("Desktop", desktop.into())]).await;
        let (next, _) = rig.agent("2", pid).await;
        assert_eq!(take_replaced("logind:2", Some(pid)), n < 3, "{n}");
        pid = next;
    }
    // One that somebody killed never was.
    kill(pid);
    rig.agent("2", pid).await;
    assert!(!take_replaced("logind:2", Some(pid)));
}
