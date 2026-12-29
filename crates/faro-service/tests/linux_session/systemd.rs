//! The same with nothing in the place of systemd and logind: the package,
//! installed by dpkg into a computer that systemd runs, its unit as it is,
//! the session one that logind opened through PAM, with the account's own
//! systemd manager and bus. Run by `tests/systemd_session.sh`, either under
//! a systemd that `rigs/systemd.sh` boots in a sandbox, or on a computer
//! that is thrown away afterwards (a CI runner).
//!
//! What only this shows, beside the tests it is a part of:
//!
//! * the control group systemd gives an agent is the one that Faro's GNOME
//!   extension takes for an agent's ([`procfs::is_agent_group`]);
//! * the agent and its helpers work under what the unit's hardening leaves
//!   them, since they are the service's children and keep it;
//! * `systemctl restart`, `stop`, and systemd's own restart after a crash;
//! * logind's sessions: two accounts taking turns at the screen, an X server
//!   started in a text console's session, a logout;
//! * the modes of the directories systemd makes, and the journal;
//! * removing the package from a computer where all of it runs.
//!
//! **Still not a desktop a person uses:** no display manager, no login
//! screen, no graphics card. The session is opened by a unit with
//! `PAMName=login`, the X server is Xvfb under another name, and GNOME Shell
//! and KWin are started without the rest of their desktops.

use super::*;
use faro_platform_linux::procfs;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

const UNIT: &str = "faro-service.service";
/// systemd waits this long before it starts the service again (the unit's
/// `RestartSec`), and then the agent has to be started and connect.
const RESTARTED: Duration = Duration::from_secs(10 + 75);

#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by tests/systemd_session.sh"]
async fn x11() {
    let (mut rig, w, dev, _clock) = installed(Desktop::X11).await;
    let login = log_in(&mut rig, How::Graphical).await;
    let first = watched(&rig).await;
    captures_of_a_window(&rig, 0).await;
    nobody_else_is_let_in(&rig, first).await;
    the_account_can_t_look_into(&rig, first);
    assert_eq!(w.tampers(&dev).await, [], "nothing to report so far");

    let third = restarted_stopped_and_crashed(&rig, first).await;
    assert_eq!(w.tampers(&dev).await, [], "stopping is no tamper");
    let mut told = Vec::new();
    let fourth = an_agent_that_is_traced(&rig, third, &w, &dev, &mut told).await;
    let fifth = an_agent_file_others_may_write(&rig, fourth, &w, &dev, &mut told).await;

    let other = two_accounts_take_turns(&rig, &login, fifth).await;
    let report = w.report(&dev, SOON).await;
    assert_eq!(kinds(&report, &rig.user), [Desktop::X11.words()]);
    let apps = report.top_apps.as_ref().expect("shared");
    assert!(apps.iter().any(|a| a.name == "zenity"), "{apps:?}");

    step("they log out");
    log_out(&rig, login).await;
    rig.assert_ended_quietly(fifth, &w, &dev, &told).await;
    // A service that ends seals a report of what it saw.
    systemctl(&["restart", UNIT]);
    let of_both = |r: &DailyReport| !kinds(r, &other).is_empty();
    let report = w.report_with(&dev, SOON, of_both).await;
    for user in [&rig.user, &other] {
        assert_eq!(kinds(&report, user), [Desktop::X11.words()]);
    }

    step("they sign in on a text console and start an X server there");
    let login = log_in(&mut rig, How::Console).await;
    let sixth = watched(&rig).await;
    assert_ne!(sixth, fifth);
    let before = rig.captures();
    until("captures", 2 * NEXT_CAPTURE, || rig.captures() > before).await;
    assert_eq!(w.told(&dev).await, told, "no more than before");
    removed(&rig, &w).await;
    login.stop();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by tests/systemd_session.sh"]
async fn gnome() {
    let (mut rig, w, dev, _clock) = installed(Desktop::Gnome).await;
    until("the extension is in place", SOON, extension_is_in_place).await;
    wayland(&mut rig, &w, &dev).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by tests/systemd_session.sh"]
async fn kwin() {
    let (mut rig, w, dev, _clock) = installed(Desktop::Kwin).await;
    wayland(&mut rig, &w, &dev).await;
}

/// The desktops where the agent has helpers, and where the desktop looks at
/// who asks: the share, KWin's captures and its script, and GNOME's
/// extension, which goes by the agent's control group.
async fn wayland(rig: &mut Rig, w: &World, dev: &Device) {
    let login = log_in(rig, How::Graphical).await;
    if rig.desktop == Desktop::Gnome {
        rig.python("act.py", &["share", "60"]).await;
    }
    let first = watched(rig).await;
    let mut failed = 0;
    if rig.desktop == Desktop::Gnome {
        rig.shared().await;
        failed = rig.failures();
        println!("   {failed} captures were due before the dialog was answered");
    }
    captures_of_a_window(rig, failed).await;
    let helpers: Vec<u32> = (pids(&rig.scope()).into_iter())
        .filter(|p| *p != first)
        .collect();
    println!("   the agent has {} helpers", helpers.len());
    // The one that holds GNOME's share stays; KWin's lives for one picture.
    assert!(rig.desktop != Desktop::Gnome || !helpers.is_empty());
    for p in helpers {
        assert_is_hardened(p);
    }

    let second = restarted_stopped_and_crashed(rig, first).await;
    if rig.desktop == Desktop::Gnome {
        rig.python("act.py", &["none", "3"]).await;
    }
    let report = w.report(dev, SOON).await;
    // The app and the title come from the extension, or from KWin's script.
    let apps = report.top_apps.as_ref().expect("shared");
    assert!(apps.iter().any(|a| a.name == "zenity"), "{apps:?}");
    assert!(report.counts.low >= 1, "the title: {:?}", report.counts);
    assert_eq!(kinds(&report, &rig.user), [rig.desktop.words()]);
    // A desktop that the service finds to be the system's own.
    tokio::time::sleep(Duration::from_secs(70)).await;
    assert_eq!(w.told(dev).await, Vec::<String>::new());

    step("they log out");
    log_out(rig, login).await;
    rig.assert_ended_quietly(second, w, dev, &[]).await;

    step("they log in again");
    let login = log_in(rig, How::Graphical).await;
    let third = watched(rig).await;
    assert_ne!(third, second);
    let before = rig.captures();
    until("captures", 2 * NEXT_CAPTURE, || rig.captures() > before).await;
    if rig.desktop == Desktop::Gnome {
        rig.python("act.py", &["none", "3"]).await;
    }
    removed(rig, w).await;
    login.stop();
}

// ----- the steps ----------------------------------------------------------

/// The package is there and its unit runs (`tests/systemd_session.sh`
/// installed it); the computer is enrolled.
async fn installed(desktop: Desktop) -> (Rig, World, Device, tokio::task::JoinHandle<()>) {
    let mut rig = Rig::here(desktop);
    rig.systemd = true;
    let first = std::fs::read_to_string("/proc/1/comm").unwrap();
    assert_eq!(first.trim(), "systemd", "systemd runs this computer");

    step("the package was installed: its unit is enabled and runs");
    assert_eq!(systemctl(&["is-enabled", UNIT]), "enabled");
    assert_eq!(systemctl(&["is-active", UNIT]), "active");
    until("it waits to be enrolled", SOON, || times_it_waited() > 0).await;
    assert_is(STATE, 0, 0o700);
    assert_is("/run/faro", 0, 0o755);

    step("the computer is enrolled and approved");
    let w = World::new().await;
    let clock = keep_time(&w);
    rig.configure();
    let before = times_it_waited();
    systemctl(&["restart", UNIT]);
    until("it waits to be enrolled", SOON, || {
        times_it_waited() > before
    })
    .await;
    let dev = rig.join(&w).await;

    step("the journal has what the service says, with how much it matters");
    let said = journal(&["--output=json"]);
    let ours: Vec<serde_json::Value> = (said.lines())
        .map(|l| serde_json::from_str(l).unwrap())
        .filter(|l: &serde_json::Value| l["_COMM"] == "faro-service")
        .collect();
    let levels: Vec<&str> = (ours.iter().filter_map(|l| l["PRIORITY"].as_str())).collect();
    println!("   {} lines, priorities {levels:?}", ours.len());
    assert!(levels.contains(&"6"), "{levels:?}");
    assert!(ours.iter().all(|l| l["_SYSTEMD_UNIT"] == UNIT));
    (rig, w, dev, clock)
}

/// The session's agent is connected; it is the account's, where it belongs
/// and as it should be.
async fn watched(rig: &Rig) -> u32 {
    let agent = rig.agent_after(0, SOON).await;
    until("it is in its scope", SOON, || {
        pids(&rig.scope()).contains(&agent)
    })
    .await;
    rig.assert_is_the_accounts(agent);
    let group = std::fs::read_to_string(format!("/proc/{agent}/cgroup")).unwrap();
    let line = group.lines().find(|l| l.starts_with("0::")).unwrap();
    println!("   the agent is in {line}");
    assert!(procfs::is_agent_group(&group, rig.uid), "{group}");
    assert_is_hardened(agent);
    let socket = format!("/run/faro/agent.{}.sock", rig.uid);
    assert_is(&socket, rig.uid, 0o600);
    let meta = std::fs::symlink_metadata(&socket).unwrap();
    assert!(meta.file_type().is_socket());
    until("the status says which", SOON, || rig.status_names_it()).await;
    agent
}

/// What the unit takes from the service, the agent doesn't have either: the
/// mounts and the filters stay with a process through `exec`.
fn assert_is_hardened(pid: u32) {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let field = |name: &str| {
        let l = status.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        l.trim().to_owned()
    };
    assert_eq!(field("Seccomp:"), "2", "{status}");
    let service = systemctl(&["show", "--property=MainPID", "--value", UNIT]);
    let mounts = |p: &str| std::fs::read_link(format!("/proc/{p}/ns/mnt")).unwrap();
    assert_eq!(mounts(&pid.to_string()), mounts(&service));
    assert_ne!(mounts(&pid.to_string()), mounts("1"));
    println!(
        "   process {pid}: {} filters, its own mounts, no new privileges {}",
        field("Seccomp_filters:"),
        field("NoNewPrivs:")
    );
}

/// `failed`: how many captures have failed so far, as they do while nobody has
/// answered GNOME's dialog.
async fn captures_of_a_window(rig: &Rig, failed: u64) {
    step("captures come in, and what is in front with them");
    let mut window = rig.as_the_user(&["zenity", "--info", "--title", "xxx films", "--text", "x"]);
    let before = rig.captures();
    until("captures of the window", 3 * NEXT_CAPTURE, || {
        window.assert_runs("zenity");
        rig.captures() >= before + 2
    })
    .await;
    window.stop();
    assert_eq!(rig.failures(), failed, "no capture failed");
}

/// The agent hides from its own account (§5.3 rule 3).
fn the_account_can_t_look_into(rig: &Rig, agent: u32) {
    step("the account can't trace its agent, nor read its environment");
    let attach = "import ctypes, errno, sys\n\
                  c = ctypes.CDLL(None, use_errno=True)\n\
                  assert c.ptrace(16, int(sys.argv[1]), 0, 0) == -1, 'attached'\n\
                  assert ctypes.get_errno() == errno.EPERM, ctypes.get_errno()\n\
                  try: open(f'/proc/{sys.argv[1]}/environ').read()\n\
                  except PermissionError: sys.exit(0)\n\
                  sys.exit('it can be read')\n";
    let pid = agent.to_string();
    let mut p = rig.as_the_user(&[&rig.python, "-c", attach, &pid]);
    assert!(p.0.wait().unwrap().success(), "see user.log");
}

/// `systemctl restart`, `stop` and `start`, and a crash. Returns the agent
/// that runs in the end.
async fn restarted_stopped_and_crashed(rig: &Rig, first: u32) -> u32 {
    step("systemctl restart: another agent takes the place of the first");
    systemctl(&["restart", UNIT]);
    let second = rig.agent_after(first, SOON).await;
    until("one agent", SOON, || agents() == [second]).await;
    assert_eq!(watched(rig).await, second);

    step("systemctl stop: no agent is left");
    systemctl(&["stop", UNIT]);
    assert!(agents().is_empty(), "{:?}", agents());
    let left = systemctl(&["list-units", "--plain", "--no-legend", "faro-agent-*"]);
    assert_eq!(left, "", "nor a scope");
    assert!(pids(&rig.scope()).is_empty(), "nor a helper");
    assert_is("/run/faro", 0, 0o755);

    step("systemctl start: there is one again, and it sees the screen");
    systemctl(&["start", UNIT]);
    let third = rig.agent_after(second, SOON).await;
    let before = rig.captures();
    until("captures", 2 * NEXT_CAPTURE, || rig.captures() > before).await;

    step("the service crashes: systemd starts it again, and the agent is replaced");
    systemctl(&["kill", "--kill-whom=main", "--signal=KILL", UNIT]);
    let fourth = rig.agent_after(third, RESTARTED).await;
    until("one agent", SOON, || agents() == [fourth]).await;
    let before = rig.captures();
    until("captures", 2 * NEXT_CAPTURE, || rig.captures() > before).await;
    assert_eq!(watched(rig).await, fourth);
    fourth
}

/// Only root can trace the agent at all. The next one is traced from its
/// first moment on, before it connects.
async fn an_agent_that_is_traced(
    rig: &Rig,
    old: u32,
    w: &World,
    dev: &Device,
    told: &mut Vec<String>,
) -> u32 {
    step("an agent that somebody traces is refused");
    let mut c = Command::new(&rig.python);
    c.arg(rig.rigs.join("trace_agents.py")).arg(AGENT);
    let mut tracer = Running(rig.kept(c, "tracer.log").spawn().unwrap());
    let ready = || {
        let said = std::fs::read_to_string(rig.dir.join("log/tracer.log"));
        said.is_ok_and(|s| s.contains(&format!("tracing {old}")))
    };
    until("the tracer has the agent", SOON, ready).await;
    signal(old, libc::SIGKILL);
    let why = format!("is being traced by pid {}", tracer.pid());
    until("it is refused", SOON, || rig.log().contains(&why)).await;
    tracer.stop();
    let next = rig.agent_after(old, SOON).await;
    let before = rig.captures();
    until("captures", 2 * NEXT_CAPTURE, || rig.captures() > before).await;
    // The service looks once a minute whether an agent that it has is
    // traced; it may have looked in that moment, or not.
    let traced = format!(
        "off: integrity_failure agent (being debugged) ({})",
        rig.user
    );
    *told = w.told(dev).await;
    assert!(told.iter().all(|t| *t == traced), "{told:?}");
    next
}

async fn an_agent_file_others_may_write(
    rig: &Rig,
    old: u32,
    w: &World,
    dev: &Device,
    told: &mut Vec<String>,
) -> u32 {
    step("an agent is refused whose file others may write");
    run(Command::new("chmod").args(["0757", AGENT]));
    signal(old, libc::SIGKILL);
    let refused = "agent connection refused error=peer rejected: /usr/lib/faro/faro-agent: ";
    until("it is refused", SOON, || rig.log().contains(refused)).await;
    let start = Instant::now();
    // Every minute the service looks at its files.
    let found = loop {
        let new = w.told(dev).await.split_off(told.len());
        if let Some(found) = new.into_iter().next() {
            break found;
        }
        assert!(start.elapsed() < ABSENT, "nobody was told");
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    run(Command::new("chmod").args(["0755", AGENT]));
    println!("   the ally reads: {found}");
    assert!(
        found.starts_with("off: integrity_failure program files: ") && found.contains(AGENT),
        "{found}"
    );
    told.push(found);
    let next = rig.agent_after(old, SOON).await;
    let before = rig.captures();
    until("captures", 2 * NEXT_CAPTURE, || rig.captures() > before).await;
    assert_eq!(w.told(dev).await, *told);
    next
}

/// A second account logs in while the first stays, as with "Switch User".
/// Returns its name.
async fn two_accounts_take_turns(rig: &Rig, login: &Login, first: u32) -> String {
    step("another account logs in too: two agents, and its session is the one at the screen");
    let name = "faro-rig-two";
    // Not under /home, which is the computer's own in the sandbox too: a run
    // that is killed would leave a home there that the next account can't use.
    let home = "/run/faro-rig-two-home";
    let args = ["--create-home", "--home-dir", home, "--shell", "/bin/bash"];
    run(Command::new("useradd").args(args).arg(name));
    let id = |what: &str| -> u32 {
        let said = run(Command::new("id").args([what, name]));
        said.trim().parse().unwrap()
    };
    let dir = rig.dir.with_file_name("faro-rig-two");
    std::fs::create_dir_all(dir.join("log")).unwrap();
    run(Command::new("chown").args(["-R", name]).arg(&dir));
    let mut two = Rig {
        desktop: Desktop::X11,
        session: String::new(),
        systemd: true,
        console: false,
        user: name.to_owned(),
        uid: id("-u"),
        gid: id("-g"),
        rigs: rig.rigs.clone(),
        dir,
        python: rig.python.clone(),
    };
    let second_login = log_in(&mut two, How::Second).await;
    let second = watched(&two).await;
    assert_eq!(rig.agent(), Some(first), "the other's agent stayed");
    assert!(!rig.status_names_it(), "that one isn't at the screen");
    let before = two.captures();
    until("captures", 2 * NEXT_CAPTURE, || two.captures() > before).await;

    step("and back to the first");
    run(Command::new("loginctl").args(["activate", &login.session]));
    until("it is at the screen", SOON, || rig.status_names_it()).await;
    assert!(!two.status_names_it());
    assert_eq!((rig.agent(), two.agent()), (Some(first), Some(second)));
    let before = rig.captures();
    until("captures", 2 * NEXT_CAPTURE, || rig.captures() > before).await;

    step("the second logs out; its agent alone ends");
    log_out(&two, second_login).await;
    until("its agent ends", SOON, || agents() == [first]).await;
    assert!(pids(&two.scope()).is_empty());
    two.user
}

/// `apt purge faro`, with everything running.
async fn removed(rig: &Rig, w: &World) {
    step("the package is purged while an agent runs");
    assert_eq!(agents().len(), 1);
    let home = run(Command::new("getent").args(["passwd", &rig.user]));
    let home = PathBuf::from(home.split(':').nth(5).unwrap());
    let log = home.join(".local/state/faro/faro-agent.log");
    assert!(log.exists(), "the agent keeps a log");
    // What is asked for before it is gone.
    std::fs::copy(&log, rig.dir.join("log/faro-agent.log")).unwrap();
    println!("{}", run(Command::new("dpkg").args(["--purge", "faro"])));
    assert!(agents().is_empty(), "{:?}", agents());
    assert!(pids(&rig.scope()).is_empty(), "nor a helper");
    let state = Command::new("systemctl").args(["is-active", UNIT]).output();
    assert_eq!(state.unwrap().stdout, b"inactive\n");
    let units = systemctl(&[
        "list-units",
        "--all",
        "--plain",
        "--no-legend",
        "faro-agent-*",
    ]);
    assert_eq!(units, "", "no scope");
    for path in [
        "/usr/lib/faro",
        "/usr/bin/faro-service",
        "/usr/share/faro",
        STATE,
        "/etc/faro",
        "/run/faro",
        "/usr/lib/systemd/system/faro-service.service",
        "/etc/systemd/system/multi-user.target.wants/faro-service.service",
        "/usr/share/gnome-shell/extensions/faro@faro-project.org",
        "/usr/share/polkit-1/actions/org.faro-project.policy",
        "/usr/share/applications/org.faro-project.Faro.desktop",
    ] {
        assert!(std::fs::symlink_metadata(path).is_err(), "{path} is left");
    }
    assert!(!log.exists(), "the agent's log is left");
    let events = w.feed_events(&w.ally.session).await;
    let goodbyes = events
        .iter()
        .filter(|e| e.kind == EventKind::Goodbye)
        .count();
    assert_eq!(goodbyes, 1, "the allies are told");
}

// ----- systemd and logind -------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum How {
    /// As a display manager opens it.
    Graphical,
    /// The same, for another account that is there at the same time.
    Second,
    /// `login` on a text console, and then `startx`.
    Console,
}

/// A session that logind opened for a unit of the test's.
struct Login {
    unit: String,
    session: String,
}

impl Login {
    fn stop(&self) {
        systemctl(&["stop", &self.unit]);
    }
}

/// The account logs in, and its desktop starts (`rigs/session.sh`).
async fn log_in(rig: &mut Rig, how: How) -> Login {
    static LOGINS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let n = LOGINS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let unit = format!("faro-rig-login-{n}.service");
    let there = rig.dir.join("session.env");
    let _ = std::fs::remove_file(&there);
    for f in std::fs::read_dir(&rig.rigs).unwrap().flatten() {
        if f.path().extension().is_some_and(|e| e == "py") {
            std::fs::copy(f.path(), rig.dir.join(f.file_name())).unwrap();
        }
    }
    run(Command::new("chown").args(["-R", &rig.user]).arg(&rig.dir));
    let (name, program) = match rig.desktop {
        Desktop::X11 => ("xfce", "xvfb"),
        Desktop::Kwin => ("KDE", "kwin"),
        Desktop::Gnome => ("gnome", "gnome"),
        other => panic!("{other:?} isn't tried here"),
    };
    let kind = match (how, rig.desktop) {
        (How::Console, _) => "tty",
        (_, Desktop::X11) => "x11",
        _ => "wayland",
    };
    let mut c = Command::new("systemd-run");
    c.args(["--quiet", "--collect", "--unit", &unit]);
    let log = rig.dir.join("log/session.log");
    for p in [
        "PAMName=login".to_owned(),
        format!("User={}", rig.user),
        format!("StandardOutput=append:{}", log.display()),
        format!("StandardError=append:{}", log.display()),
        "TimeoutStopSec=30".to_owned(),
    ] {
        c.arg("--property").arg(p);
    }
    let mut set = |k: &str, v: &str| {
        c.arg(format!("--setenv={k}={v}"));
    };
    set("XDG_SESSION_CLASS", "user");
    set("XDG_SESSION_TYPE", kind);
    set("XDG_SEAT", "seat0");
    if how != How::Console {
        set("XDG_SESSION_DESKTOP", name);
    }
    // Where there are virtual terminals, a session at the seat has one.
    if Path::new("/dev/tty0").exists() {
        set("XDG_VTNR", if how == How::Second { "8" } else { "7" });
    }
    set("PATH", "/usr/local/bin:/usr/bin:/bin");
    set("LANG", "C.UTF-8");
    set("R", rig.dir.to_str().unwrap());
    set("RIG_SYSTEMD", "1");
    set("RIG_PYTHON", &rig.python);
    set("RIG_DISPLAY", if how == How::Second { ":1" } else { ":0" });
    set("GNOME_MONITORS", "1280x720");
    set("KWIN_ARGS", "--width 1280 --height 720 --output-count 2");
    c.arg("bash").arg(rig.rigs.join("session.sh"));
    c.args([program, "sleep", "infinity"]);
    run(&mut c);
    rig.desktop_is_up().await;

    // `export -p`: declare -x XDG_SESSION_ID="3"
    let all = std::fs::read_to_string(&there).unwrap();
    let id = (all.lines())
        .find_map(|l| {
            l.strip_prefix("declare -x XDG_SESSION_ID=\"")?
                .strip_suffix('"')
        })
        .expect("pam_systemd gave the session a name");
    rig.session = id.to_owned();
    let p = "--property";
    let said = run(Command::new("loginctl")
        .args(["show-session", id, p, "Type", p, "Class", p, "Seat"])
        .args([p, "Active", p, "Desktop", p, "User", p, "VTNr"]));
    println!("   logind: {}", said.trim().replace('\n', " "));
    assert!(said.contains(&format!("Type={kind}\n")), "{said}");
    assert!(said.contains(&format!("User={}\n", rig.uid)), "{said}");
    let session = id.to_owned();
    run(Command::new("loginctl").args(["activate", &session]));
    Login { unit, session }
}

/// The desktop is told to end, as a display manager does it; logind closes
/// the session once nothing of it is left.
async fn log_out(rig: &Rig, login: Login) {
    login.stop();
    until("logind has closed the session", SOON, || {
        let mut c = Command::new("loginctl");
        let shown = c.args(["show-session", &login.session]).output().unwrap();
        !shown.status.success()
    })
    .await;
    let scope = Path::new(CGROUPS).join(format!(
        "user.slice/user-{}.slice/session-{}.scope",
        rig.uid, login.session
    ));
    assert!(pids(&scope).is_empty(), "something of it is left");
}

/// What it says, without the line's end.
fn systemctl(args: &[&str]) -> String {
    run(Command::new("systemctl").args(args)).trim().to_owned()
}

/// The unit's part of the journal.
pub(super) fn journal(args: &[&str]) -> String {
    let mut c = Command::new("journalctl");
    run(c.args(["--no-pager", "--quiet", "--unit", UNIT]).args(args))
}

/// How often the service has said that it waits for `faro-service enroll`:
/// once for each start. Not `/run/faro/enroll.sock`: that is there only for a
/// start's first moments, and not at all when logind has answered by then,
/// since from then on each account with a session has a socket of its own.
fn times_it_waited() -> usize {
    let said = journal(&["--output=cat"]);
    let it_waits = |l: &&str| l.contains("waiting for `faro-service enroll`");
    said.lines().filter(it_waits).count()
}

fn assert_is(path: &str, owner: u32, mode: u32) {
    let m = std::fs::symlink_metadata(path).unwrap();
    assert_eq!((m.uid(), m.mode() & 0o7777), (owner, mode), "{path}");
}
