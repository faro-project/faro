//! The session's state (`faro_platform_linux::session`) against stand-ins
//! for logind, GNOME Shell, KWin's lock screen and screen savers, on private
//! buses; and the agent's real loop, from logind's word to what the service
//! hears. Real shells are tried in the rigs (docs/LINUX.md §19).
//!
//! The waits are short, but the clocks run unless a test stops them.
#![cfg(target_os = "linux")]

mod common;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::dbus::{wait_until, Bus};
use common::login1::{FakeLogind, Session, Trouble};
use common::shell::{FakeSaver, FakeShell, Impostor, MUTTER_NAMES};
use faro_platform::{SessionChange, SessionState};
use faro_platform_linux::session::{
    Clocks, Desktop, IdleSource, LogindSessionState, Options, ScreenSavers,
};

const POLL: Duration = Duration::from_millis(20);
const LIMIT: Duration = Duration::from_millis(300);
const STALE: Duration = Duration::from_millis(1500);

fn me() -> Vec<PathBuf> {
    vec![std::env::current_exe().expect("this program")]
}

fn gnome() -> Desktop {
    Desktop::Gnome(me())
}

/// A KWin on `c`'s session bus with its lock screen up, for tests in which
/// logind's word matters: on KDE a lock needs both.
fn locked_kwin(c: &Computer) -> FakeSaver {
    let name = "org.freedesktop.ScreenSaver";
    let kwin = FakeSaver::start(
        &c.session,
        &["org.kde.KWin", name],
        name,
        "/org/freedesktop/ScreenSaver",
    );
    kwin.set(Some(true));
    kwin
}

/// A bus each for the system and the session, and a stand-in logind with
/// session `c1`.
struct Computer {
    rt: tokio::runtime::Runtime,
    system: Bus,
    session: Bus,
    logind: Option<FakeLogind>,
}

impl Computer {
    fn start() -> Option<Computer> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a runtime");
        let mut computer = Computer {
            rt,
            system: Bus::start()?,
            session: Bus::start()?,
            logind: None,
        };
        computer.start_logind(false);
        Some(computer)
    }

    fn start_logind(&mut self, locked: bool) {
        let logind = self.rt.block_on(async {
            let l = FakeLogind::start(&self.system.address).await;
            l.already(Session::new("c1", 1000, "member", "wayland").with("LockedHint", locked));
            l
        });
        self.logind = Some(logind);
    }

    fn logind(&self) -> &FakeLogind {
        self.logind.as_ref().expect("a logind")
    }

    /// Set the hint that anybody in the session may set.
    fn hint(&self, locked: bool) {
        let hint = [("LockedHint", locked.into())];
        self.rt.block_on(self.logind().change("c1", &hint));
    }

    fn prepare_for_sleep(&self, start: bool) {
        self.rt.block_on(self.logind().prepare_for_sleep(start));
    }

    fn options(&self, desktop: Desktop) -> Options {
        Options {
            system_address: Some(self.system.lasting_address()),
            session_address: Some(self.session.lasting_address()),
            poll: POLL,
            round_limit: LIMIT,
            stale_after: STALE,
            ..Options::new(desktop)
        }
    }

    fn state(&self, desktop: Desktop) -> LogindSessionState {
        LogindSessionState::start("c1", self.options(desktop)).expect("a session id")
    }
}

/// Long enough for a wrong answer to have come if it were going to.
fn settle() {
    std::thread::sleep(POLL * 10);
}

/// Until both sides have been read.
fn read(s: &LogindSessionState) {
    wait_until("logind and the desktop are read", || {
        let read = s.observed().read;
        read.logind.is_some() && read.desktop.is_some()
    });
}

/// Every change until `done`, and for a moment after it.
fn changes(s: &mut LogindSessionState, n: usize) -> Vec<SessionChange> {
    let mut all = Vec::new();
    wait_until("the changes come", || {
        all.extend(s.poll_changes());
        all.len() >= n
    });
    settle();
    all.extend(s.poll_changes());
    all
}

#[test]
fn lock_idle_and_display_are_seen_and_reported_once() {
    let Some(c) = Computer::start() else { return };
    let shell = FakeShell::start(&c.session, false, false);
    shell.with(|s| s.idle_ms = 90_000);
    let mut s = c.state(gnome());
    let facts = s.facts();
    read(&s);
    assert!(s.idle_secs() >= 90);
    assert_eq!(s.observed().judged.idle_source, IdleSource::Mutter);
    assert!(!s.is_locked() && !s.display_asleep());
    assert!(s.poll_changes().is_empty());

    let mut told = facts.changes();
    shell.with(|s| s.locked = true);
    c.hint(true);
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Locked]);
    assert!(s.is_locked() && facts.locked());
    assert!(told.has_changed().unwrap() && told.borrow_and_update().locked);
    let before = facts.time_in_use();
    settle();
    assert_eq!(facts.time_in_use(), before, "a locked session's time");

    // The display goes off, as it does some time after a lock.
    shell.with(|s| s.power_save = 3);
    assert_eq!(changes(&mut s, 1), vec![SessionChange::DisplaySleep]);
    assert!(s.display_asleep());
    shell.with(|s| {
        s.power_save = 0;
        s.idle_ms = 0;
    });
    assert_eq!(changes(&mut s, 1), vec![SessionChange::DisplayWake]);

    shell.with(|s| s.locked = false);
    c.hint(false);
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Unlocked]);
    assert!(!s.is_locked() && !facts.locked());
    assert!(s.idle_secs() < 5);
    // -1: a display that can't save power is on.
    shell.with(|s| s.power_save = -1);
    settle();
    assert!(s.poll_changes().is_empty());
}

/// GNOME ends the screen share under its lock screen, locked or not. Were
/// this no lock, the service would go on asking for captures, and count
/// each one that fails.
#[test]
fn gnomes_lock_screen_over_a_blank_screen_is_a_lock() {
    let Some(c) = Computer::start() else { return };
    let shell = FakeShell::start(&c.session, false, false);
    // A display that can't save power stays on.
    shell.with(|s| s.power_save = -1);
    let mut s = c.state(gnome());
    read(&s);
    shell.with(|s| s.locked = true);
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Locked]);
    assert!(s.is_locked() && !s.display_asleep());
    shell.with(|s| s.locked = false);
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Unlocked]);
}

#[test]
fn a_session_that_was_locked_before_the_agent_started() {
    let Some(mut c) = Computer::start() else {
        return;
    };
    drop(c.logind.take());
    c.start_logind(true);
    let shell = FakeShell::start(&c.session, false, false);
    shell.with(|s| s.locked = true);
    let mut s = c.state(gnome());
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Locked]);
}

#[test]
fn a_hint_the_desktop_contradicts_is_no_lock() {
    let Some(c) = Computer::start() else { return };
    let shell = FakeShell::start(&c.session, false, false);
    let mut s = c.state(gnome());
    read(&s);
    // One command of the member's.
    c.hint(true);
    wait_until("the hint is read", || s.observed().judged.contradicted);
    settle();
    assert!(!s.is_locked());
    assert!(s.poll_changes().is_empty());
    // They lock the screen after all.
    shell.with(|s| s.locked = true);
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Locked]);
}

/// GNOME Shell without GDM, where nothing can lock the screen.
#[test]
fn a_shell_without_a_lock_screen_is_never_locked() {
    let Some(c) = Computer::start() else { return };
    let shell = FakeShell::start(&c.session, false, false);
    shell.with(|s| s.no_lock_screen = true);
    let s = c.state(gnome());
    read(&s);
    c.hint(true);
    wait_until("the hint is read", || s.observed().judged.contradicted);
    assert!(!s.is_locked());
}

#[test]
fn an_idle_hint_supports_no_lock() {
    let Some(c) = Computer::start() else { return };
    // A desktop nobody can be asked on: both hints are the member's to set.
    let s = c.state(Desktop::Unknown);
    read(&s);
    c.rt.block_on(c.logind().change(
        "c1",
        &[
            ("IdleHint", true.into()),
            ("IdleSinceHintMonotonic", 1_000_000u64.into()),
        ],
    ));
    wait_until("the hint is read", || s.idle_secs() > 0);
    assert_eq!(s.observed().judged.idle_source, IdleSource::LogindHint);
    c.hint(true);
    wait_until("the lock is read", || s.is_locked());
    assert_eq!(s.idle_secs(), 0);
    assert_eq!(s.observed().judged.idle_source, IdleSource::Nobody);
}

/// Mutter lets any program take its names.
#[test]
fn a_program_that_takes_mutters_names_changes_nothing() {
    let Some(c) = Computer::start() else { return };
    let shell = FakeShell::start(&c.session, false, false);
    // It runs in this test's process, so only the connection tells it from
    // the shell.
    let _thief = Impostor::take(&c.session, &MUTTER_NAMES, |s| {
        s.idle_ms = 86_400_000;
        s.power_save = 3;
        s.locked = true;
    });
    let s = c.state(gnome());
    read(&s);
    c.hint(true);
    wait_until("the hint is read", || s.observed().judged.contradicted);
    assert!(s.idle_secs() < 5, "Mutter's own count");
    assert!(!s.display_asleep() && !s.is_locked());
    assert!(shell.with(|s| s.idle_calls) > 0);
}

/// GNOME Shell lets any program take its own name, too. A member can also
/// make it hang (stop its process) for as long as they like.
#[test]
fn a_shell_whose_name_was_taken_is_still_the_one_asked() {
    let Some(c) = Computer::start() else { return };
    let shell = FakeShell::start(&c.session, false, false);
    let s = c.state(gnome());
    read(&s);
    let _thief = Impostor::take(&c.session, &["org.gnome.Shell"], |s| {
        s.idle_ms = 86_400_000;
        s.power_save = 3;
        s.locked = true;
    });
    c.hint(true);
    wait_until("the hint is read", || s.observed().judged.contradicted);
    assert!(s.idle_secs() < 5 && !s.display_asleep() && !s.is_locked());

    shell.with(|s| s.silent = true);
    std::thread::sleep(STALE * 2);
    assert!(s.idle_secs() < 5 && !s.display_asleep());
    shell.with(|s| s.silent = false);
    wait_until("the shell answers", || s.observed().judged.contradicted);
    assert!(s.idle_secs() < 5 && !s.display_asleep() && !s.is_locked());
}

#[test]
fn a_shell_that_is_not_the_systems_is_not_asked() {
    let Some(c) = Computer::start() else { return };
    let shell = FakeShell::start(&c.session, false, false);
    shell.with(|s| {
        s.idle_ms = 86_400_000;
        s.power_save = 3;
    });
    let s = c.state(Desktop::Gnome(vec!["/usr/bin/gnome-shell".into()]));
    read(&s);
    settle();
    assert_eq!(s.idle_secs(), 0);
    assert!(!s.display_asleep());
    assert_eq!(shell.with(|s| s.idle_calls), 0);
    // Nobody to confirm it: the hint is kept.
    c.hint(true);
    wait_until("the hint counts", || s.is_locked());
}

#[test]
fn a_failed_read_is_no_unlock_and_is_forgotten_in_the_end() {
    let Some(c) = Computer::start() else { return };
    let _kwin = locked_kwin(&c);
    c.hint(true);
    let mut s = c.state(Desktop::Kwin(me()));
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Locked]);

    for trouble in [
        Trouble::Without("LockedHint"),
        Trouble::Without("IdleHint"),
        Trouble::Fails("org.freedesktop.DBus.Error.Failed"),
    ] {
        c.logind().trouble("c1", Some(trouble));
        std::thread::sleep(STALE / 4);
        assert!(s.is_locked());
        assert!(s.poll_changes().is_empty());
    }
    // It lasts. The desktop answers all along, and that is no lock alone.
    wait_until("the lock is forgotten", || !s.is_locked());
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Unlocked]);
    c.logind().trouble("c1", None);
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Locked]);
}

#[test]
fn logind_and_the_shell_hang_apart() {
    let Some(c) = Computer::start() else { return };
    let shell = FakeShell::start(&c.session, false, false);
    shell.with(|s| {
        s.locked = true;
        s.idle_ms = 60_000;
        s.power_save = 3;
    });
    c.hint(true);
    let s = c.state(gnome());
    wait_until("locked", || s.is_locked() && s.display_asleep());

    // The shell hangs: its idle time doesn't grow for ever.
    shell.with(|s| s.silent = true);
    settle();
    assert!(s.idle_secs() >= 60);
    wait_until("the shell's word is forgotten", || s.idle_secs() == 0);
    assert!(!s.display_asleep());
    assert!(s.is_locked(), "logind answers, and nobody contradicts it");
    // It comes back.
    shell.with(|s| s.silent = false);
    wait_until("the shell answers", || s.idle_secs() >= 60);

    // logind hangs: the shell is read all along.
    c.logind().silent(true);
    std::thread::sleep(STALE * 2);
    assert!(s.idle_secs() >= 60 && s.display_asleep());
    assert!(s.is_locked(), "on GNOME the shell's word is enough");
    shell.with(|s| s.locked = false);
    wait_until("the unlock is seen", || !s.is_locked());
}

#[test]
fn a_logind_that_goes_while_locked_and_comes_back() {
    let Some(mut c) = Computer::start() else {
        return;
    };
    let _kwin = locked_kwin(&c);
    c.hint(true);
    let mut s = c.state(Desktop::Kwin(me()));
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Locked]);
    drop(c.logind.take());
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Unlocked]);
    c.start_logind(true);
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Locked]);

    // The whole system bus, and with it the connection that was kept.
    c.system.stop();
    drop(c.logind.take());
    settle();
    assert!(s.is_locked(), "for a moment nothing changes");
    c.system.start_again();
    c.start_logind(false);
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Unlocked]);
    // The signal is followed on the new connection, too.
    c.prepare_for_sleep(true);
    assert_eq!(changes(&mut s, 1), vec![SessionChange::SystemSleep]);
}

#[test]
fn a_shell_and_a_session_bus_that_come_back() {
    let Some(mut c) = Computer::start() else {
        return;
    };
    let shell = FakeShell::start(&c.session, false, false);
    shell.with(|s| s.idle_ms = 60_000);
    let s = c.state(gnome());
    wait_until("Mutter is read", || s.idle_secs() >= 60);
    drop(shell);
    wait_until("no shell, no idle time", || s.idle_secs() == 0);
    let shell = FakeShell::start(&c.session, false, false);
    shell.with(|s| s.idle_ms = 120_000);
    wait_until("the new shell is read", || s.idle_secs() >= 120);

    c.session.stop();
    drop(shell);
    wait_until("its word is forgotten", || s.idle_secs() == 0);
    c.session.start_again();
    let shell = FakeShell::start(&c.session, false, false);
    shell.with(|s| s.idle_ms = 180_000);
    wait_until("the new bus is found", || s.idle_secs() >= 180);
}

#[test]
fn kwins_lock_screen_confirms_the_hint() {
    let Some(c) = Computer::start() else { return };
    let (name, path) = (
        "org.freedesktop.ScreenSaver",
        "/org/freedesktop/ScreenSaver",
    );
    let kwin = FakeSaver::start(&c.session, &["org.kde.KWin"], name, path);
    let s = c.state(Desktop::Kwin(me()));
    read(&s);
    // The screen saver's own name is another program's.
    let other = FakeSaver::start(&c.session, &[name], name, path);
    other.set(Some(true));
    c.hint(true);
    wait_until("the hint is read", || s.observed().judged.contradicted);
    assert!(!s.is_locked());
    kwin.set(Some(true));
    wait_until("locked", || s.is_locked());
}

#[test]
fn on_x11_a_screen_saver_that_logind_never_hears_of_is_a_lock() {
    let Some(c) = Computer::start() else { return };
    let x11 = |savers| Desktop::X11 {
        shell: vec!["/usr/bin/gnome-shell".into()],
        savers,
    };
    let (name, path) = ("org.xfce.ScreenSaver", "/org/xfce/ScreenSaver");
    let saver = FakeSaver::start(&c.session, &[name], name, path);
    let mut s = c.state(x11(ScreenSavers::Programs(me())));
    read(&s);
    // Something else on the same desktop, that is not up.
    let (name, path) = (
        "org.freedesktop.ScreenSaver",
        "/org/freedesktop/ScreenSaver",
    );
    let quiet = FakeSaver::start(&c.session, &[name], name, path);
    settle();
    assert!(s.poll_changes().is_empty());
    saver.set(Some(true));
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Locked]);

    // One that hangs isn't one that says no.
    saver.set(None);
    settle();
    assert!(s.is_locked());
    saver.set(Some(false));
    assert_eq!(changes(&mut s, 1), vec![SessionChange::Unlocked]);

    // The hint alone, with everyone who answers saying no.
    c.hint(true);
    wait_until("the hint is read", || s.observed().judged.contradicted);
    assert!(!s.is_locked());
    // With nobody to ask, the hint is all there is.
    drop((saver, quiet));
    wait_until("the hint counts", || s.is_locked());

    // A program of the member's (this one) is not believed.
    let quiet = FakeSaver::start(&c.session, &[name], name, path);
    let s = c.state(x11(ScreenSavers::Programs(vec!["/usr/bin/true".into()])));
    quiet.set(Some(false));
    read(&s);
    settle();
    assert!(s.is_locked() && !s.observed().judged.contradicted);
}

/// Clocks the test moves: (awake, asleep) ms.
fn hand_clock() -> Option<(Arc<[AtomicU64; 2]>, Options, Computer)> {
    let clock: Arc<[AtomicU64; 2]> = Arc::new([AtomicU64::new(1_000_000), AtomicU64::new(0)]);
    let c = Computer::start()?;
    let mut options = c.options(Desktop::Unknown);
    options.clock = Arc::new({
        let clock = clock.clone();
        move || {
            let monotonic_ms = clock[0].load(Ordering::SeqCst);
            Clocks {
                monotonic_ms,
                boottime_ms: monotonic_ms + clock[1].load(Ordering::SeqCst),
            }
        }
    });
    Some((clock, options, c))
}

#[test]
fn a_sleep_is_reported_before_it_and_only_once() {
    let Some((clock, options, c)) = hand_clock() else {
        return;
    };
    let mut s = LogindSessionState::start("c1", options).expect("a state");
    let facts = s.facts();
    read(&s);
    c.prepare_for_sleep(true);
    assert_eq!(changes(&mut s, 1), vec![SessionChange::SystemSleep]);
    assert!(!facts.awake());
    // An hour later. The clocks are looked at before logind speaks.
    clock[1].fetch_add(3_600_000, Ordering::SeqCst);
    settle();
    assert!(s.poll_changes().is_empty());
    let mut told = facts.changes();
    c.prepare_for_sleep(false);
    assert_eq!(changes(&mut s, 1), vec![SessionChange::SystemWake]);
    assert!(facts.awake());
    assert!(told.has_changed().unwrap());
    assert_eq!(told.borrow_and_update().wakes, 1);

    // One logind says nothing of: both together, afterwards, once.
    clock[1].fetch_add(60_000, Ordering::SeqCst);
    assert_eq!(
        changes(&mut s, 2),
        vec![SessionChange::SystemSleep, SessionChange::SystemWake]
    );
    assert_eq!(facts.now().wakes, 2);
}

#[test]
fn a_prepare_for_sleep_that_logind_did_not_send() {
    let Some(c) = Computer::start() else { return };
    let mut s = c.state(Desktop::Unknown);
    read(&s);
    // To everyone, which the bus itself keeps from those who asked for
    // logind's; and to each connection, which it doesn't.
    c.rt.block_on(async {
        let stranger = zbus::connection::Builder::address(c.system.address.as_str())?
            .build()
            .await?;
        let bus = zbus::fdo::DBusProxy::new(&stranger).await?;
        let mut to: Vec<Option<String>> = vec![None];
        for name in bus.list_names().await? {
            if name.starts_with(':') {
                to.push(Some(name.to_string()));
            }
        }
        assert!(to.len() > 3, "the state's connection is there");
        for to in to {
            stranger
                .emit_signal(
                    to.as_deref(),
                    "/org/freedesktop/login1",
                    "org.freedesktop.login1.Manager",
                    "PrepareForSleep",
                    &(true,),
                )
                .await?;
        }
        Ok::<_, zbus::Error>(())
    })
    .expect("the signals");
    settle();
    assert!(s.poll_changes().is_empty());
}

#[test]
fn without_a_bus_nothing_is_known_and_dropping_it_is_quick() {
    let Some(mut c) = Computer::start() else {
        return;
    };
    c.logind().silent(true);
    c.session.stop();
    let s = c.state(gnome());
    settle();
    assert!(!s.is_locked() && !s.display_asleep());
    assert_eq!(s.idle_secs(), 0);
    let started = Instant::now();
    drop(s);
    assert!(started.elapsed() < LIMIT, "it stops at once");
    assert!(LogindSessionState::start("../1", Options::new(Desktop::Unknown)).is_none());
}

/// The agent's real loop: what the service is told.
mod agent {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use faro_agent::{Agent, AgentConfig, Backoff, ServiceTrust};
    use faro_ipc::{
        accept_agent, AgentMsg, AllowSameUser, IpcServer, ServiceConnection, WireSessionChange,
        HELLO_TIMEOUT,
    };
    use faro_platform::AgentPlatform;
    use faro_platform_linux::unavailable::{NoCapture, NoForeground, NoTamper};

    const WAIT: Duration = Duration::from_secs(10);

    /// The next message about the session: a change, or its state.
    async fn told(service: &mut ServiceConnection<faro_ipc::ServerStream>) -> AgentMsg {
        let until = tokio::time::Instant::now() + WAIT;
        loop {
            let left = until.saturating_duration_since(tokio::time::Instant::now());
            let m = service
                .recv_timeout(left, "word of the session")
                .await
                .expect("the agent's message");
            if matches!(m, AgentMsg::Session { .. } | AgentMsg::SessionChanged(_)) {
                return m;
            }
        }
    }

    #[test]
    fn the_service_hears_of_the_lock() {
        let Some(c) = Computer::start() else { return };
        let shell = FakeShell::start(&c.session, false, false);
        shell.with(|s| s.idle_ms = 7_000);
        let state = c.state(gnome());
        read(&state);
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let path = dir.path().join("agent.sock");
        c.rt.block_on(async {
            let ipc = IpcServer::bind(&path, AllowSameUser).expect("bind");
            let mut cfg = AgentConfig::new(&path);
            cfg.service_trust = ServiceTrust::SameUid;
            cfg.session = "logind:c1".into();
            cfg.user = "member".into();
            cfg.poll_interval = Duration::from_millis(20);
            cfg.backoff = Backoff {
                initial: Duration::from_millis(20),
                max: Duration::from_millis(200),
            };
            let platform = AgentPlatform {
                capture: Box::new(NoCapture::new("not in this test")),
                foreground: Box::new(NoForeground),
                session: Box::new(state),
                tamper: Box::new(NoTamper),
            };
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let agent = tokio::spawn(Agent::new(cfg, platform).run(async move {
                let _ = stopped.await;
            }));
            let mut service = tokio::time::timeout(WAIT, ipc.accept())
                .await
                .expect("the agent connects")
                .expect("accept");
            accept_agent(&mut service, HELLO_TIMEOUT)
                .await
                .expect("handshake");
            let AgentMsg::Session {
                idle_secs, locked, ..
            } = told(&mut service).await
            else {
                panic!("a change before the state");
            };
            assert_eq!((idle_secs, locked), (7, false));

            shell.with(|s| s.locked = true);
            c.logind()
                .change("c1", &[("LockedHint", true.into())])
                .await;
            let first = told(&mut service).await;
            assert_eq!(first, AgentMsg::SessionChanged(WireSessionChange::Locked));
            let AgentMsg::Session { locked, .. } = told(&mut service).await else {
                panic!("a second change");
            };
            assert!(locked, "Session{{locked: true}}");
            stop.send(()).expect("the agent is running");
            tokio::time::timeout(WAIT, agent)
                .await
                .expect("the agent stops")
                .expect("no panic")
                .expect("a clean exit");
        });
    }
}
