//! The real session agent (`faro_agent::Agent` on the synthetic platform)
//! against the service's real IPC source (`IpcFrameSource` on a Unix
//! socket), inside a running `Service` talking to the real instance.
//!
//! The other suites drive the service through `InProcessFrameSource`, which
//! cannot catch IPC-level bugs; these tests cover what only the IPC path
//! does: answering captures across the answer window, refusing a second
//! connection, classifying agent departures by whether the session ended
//! (not by what the agent says), and monitoring every account: one agent
//! per session, captures following the session at the screen, and urgent
//! tamper for a session whose agent never connects. Sessions are modelled
//! with `IpcFrameSource::with_sessions`, since a test can neither create
//! accounts nor log a real user out; every modelled session belongs to the
//! test's own uid and is told apart by its id, as two accounts' sessions
//! would be.

#![cfg(any(unix, windows))]

// Shared with tests/e2e.rs; not every helper is used here.
#[allow(dead_code)]
mod e2e_support;

use clap::Parser;
use e2e_support::*;
use faro_agent::{Agent, AgentConfig, ExitReason, ServiceTrust};
use faro_ipc::{hello, AgentHello, IpcClient};
use faro_proto::api::DeviceState;
use faro_proto::body::{EventBody, TamperSignal};
use faro_proto::{EventKind, Urgency};
use faro_service::runtime::{ABSENCE_RERAISE_MS, ABSENT_IN_WINDOW_MS, AGENT_ABSENT_MS};
use faro_service::source::ipc::IpcFrameSource;
use faro_service::source::sessions::{Place, SessionEntry};
use faro_service::{AgentSpawn, Phase};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// The account the test runs as: the uid, or the user's SID on Windows.
fn own_account() -> faro_ipc::AccountId {
    faro_ipc::current_account().unwrap()
}

/// Root (LocalSystem on Windows): a real, not a development, service.
fn privileged() -> bool {
    faro_service::source::sessions::is_privileged()
}

/// The sessions the IPC source sees.
#[derive(Clone, Default)]
struct Logins(Arc<Mutex<Vec<SessionEntry>>>);

impl Logins {
    /// `alex` logged in at the screen.
    fn alex() -> Logins {
        let l = Logins::default();
        l.log_in("alex", true);
        l
    }
    fn log_in(&self, account: &str, active: bool) {
        self.0.lock().unwrap().push(SessionEntry {
            id: session_of(account),
            uid: own_account(),
            account: account.into(),
            active,
            obscured: false,
            kind: None,
            place: Place::Anywhere,
        });
    }
    fn log_out(&self, account: &str) {
        let id = session_of(account);
        self.0.lock().unwrap().retain(|s| s.id != id);
    }
    /// Fast user switching: `account` comes to the screen.
    fn switch_to(&self, account: &str) {
        let id = session_of(account);
        for s in self.0.lock().unwrap().iter_mut() {
            s.active = s.id == id;
        }
    }
}

/// The capture-answer window of the test source.
const CAPTURE_WINDOW: Duration = Duration::from_secs(2);

fn session_of(account: &str) -> String {
    format!("session-{account}")
}

fn ipc_source(socket: &Path, logins: &Logins) -> IpcFrameSource {
    let l = logins.0.clone();
    IpcFrameSource::new(socket, [])
        .with_ping(Duration::from_millis(100), Duration::from_secs(10))
        .with_sessions(Arc::new(move || Some(l.lock().unwrap().clone())))
        // A short capture-answer window so the test can wait past it, but
        // long enough for a loaded CI machine to answer within it; the
        // session-end grace and session re-check as in production, scaled.
        .with_timings(
            CAPTURE_WINDOW,
            Duration::from_millis(500),
            Duration::from_millis(20),
        )
}

/// The notices one agent was asked to show.
#[derive(Clone, Default)]
struct Notices(Arc<Mutex<Vec<String>>>);

impl Notices {
    fn all(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

/// A running real agent.
struct RealAgent {
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<ExitReason, faro_agent::AgentError>>,
}

impl RealAgent {
    /// The agent in `account`'s session.
    fn start(dev: &Device, socket: &Path, account: &str) -> RealAgent {
        Self::start_noting(dev, socket, account, Notices::default())
    }

    /// As [`start`](Self::start), recording the notices it is asked to show.
    fn start_noting(dev: &Device, socket: &Path, account: &str, notices: Notices) -> RealAgent {
        let mut cfg = AgentConfig::new(socket);
        cfg.session = session_of(account);
        // The test service runs as our own uid, not root.
        cfg.service_trust = ServiceTrust::SameUid;
        cfg.poll_interval = Duration::from_millis(50);
        cfg.backoff = faro_agent::Backoff {
            initial: Duration::from_millis(20),
            max: Duration::from_millis(200),
        };
        let seen = notices.0.clone();
        let agent = Agent::new(cfg, dev.script.platform()).with_notice_sink(
            move |title: &str, body: &str| {
                seen.lock().unwrap().push(format!("{title}\n{body}"));
            },
        );
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(agent.run(async move {
            let _ = rx.await;
        }));
        RealAgent {
            stop: Some(tx),
            task,
        }
    }

    /// SIGTERM-style stop: the agent says `Goodbye` and exits.
    async fn stop(mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        let r = tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .expect("agent stops in time")
            .expect("agent task");
        assert!(matches!(r, Ok(ExitReason::Stopped)), "{r:?}");
    }
}

struct Setup {
    w: World,
    dev: Device,
    logins: Logins,
    socket: PathBuf,
    _sock_dir: tempfile::TempDir,
}

/// An endorsed, running device whose capture side is the IPC source, with
/// `logins` as its sessions; no agent connected yet.
async fn setup_with(logins: Logins, classifier: Box<dyn faro_detect::Classifier>) -> Setup {
    setup_source(logins, classifier, |src, _| src).await
}

/// As [`setup_with`], with `tweak` applied to the source.
async fn setup_source(
    logins: Logins,
    classifier: Box<dyn faro_detect::Classifier>,
    tweak: impl FnOnce(IpcFrameSource, &Device) -> IpcFrameSource,
) -> Setup {
    let w = World::new().await;
    let mut dev = w.enroll_device().await;
    // Private, whatever the umask: the socket checks refuse a group-writable
    // directory, and tempfile leaves the mode to the umask (002 on many Linux
    // accounts).
    #[cfg(unix)]
    let sock_dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .expect("socket dir");
    #[cfg(windows)]
    let sock_dir = tempfile::tempdir().expect("socket dir");
    #[cfg(unix)]
    let socket = sock_dir.path().join("agent.sock");
    // A pipe name, unique per test.
    #[cfg(windows)]
    let socket = PathBuf::from(format!(
        r"\\.\pipe\faro-test-{}\agent",
        sock_dir.path().file_name().unwrap().to_string_lossy()
    ));
    let source = tweak(ipc_source(&socket, &logins), &dev);
    dev.start_with(classifier, Box::new(source));
    dev.wait("awaiting endorsement", |s| {
        s.phase == Phase::AwaitingEndorsement
    })
    .await;
    w.endorse(&dev).await;
    dev.wait("running with boot sealed", |s| {
        s.phase == Phase::Running && s.last_seq.is_some()
    })
    .await;
    Setup {
        w,
        dev,
        logins,
        socket,
        _sock_dir: sock_dir,
    }
}

async fn setup() -> Setup {
    setup_with(Logins::alex(), quiet_classifier()).await
}

/// Decrypt `dev`'s event `seq` as the ally.
async fn ally_body(w: &World, dev: &Device, seq: u64) -> EventBody {
    let item = w.event_item(&w.ally.session, dev, seq).await;
    serde_json::from_slice(
        &open_event(&item, dev, seq, &w.ally.id, &w.ally.keys.enc).expect("ally opens it"),
    )
    .expect("EventBody")
}

/// Move the device clock forward by `ms` in 500 ms steps (the core counts
/// awake time per tick, capped at 5 s, so steps must stay small), stopping
/// early once `pred` holds. Returns the last status.
async fn advance(
    dev: &Device,
    ms: u64,
    mut pred: impl FnMut(&faro_service::ServiceStatus) -> bool,
) -> faro_service::ServiceStatus {
    let mut driven = 0;
    loop {
        let st = dev.status();
        if pred(&st) || driven >= ms {
            return st;
        }
        dev.clock.advance(500);
        driven += 500;
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
}

/// The kinds of every event of `dev` the instance stored, in `seq` order
/// (the feed hides `none`-urgency kinds such as `agent_restarted`).
async fn kinds(w: &World, dev: &Device) -> Vec<String> {
    use sqlx::Row;
    dev.upload_all().await;
    sqlx::query("SELECT kind FROM events WHERE device_id = $1 ORDER BY seq")
        .bind(dev.enrollment.device_id.as_str())
        .fetch_all(w.t.state.db().pool())
        .await
        .expect("query events")
        .iter()
        .map(|r| r.try_get::<String, _>("kind").expect("kind column"))
        .collect()
}

/// Captures through the real agent are not later counted as failures; a
/// second connection is refused without disturbing the agent; an agent
/// that leaves while its user is still logged in is an unexpected
/// departure, and staying away raises an urgent tamper event; when it comes
/// back, `agent_restarted` is logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_agent_capture_impostor_and_silent_stop() {
    let Setup {
        w,
        mut dev,
        logins: _logins,
        socket,
        _sock_dir,
    } = setup().await;
    let agent = RealAgent::start(&dev, &socket, "alex");
    dev.wait("agent connected", |s| s.agent_connected).await;

    // A capture through the real agent, then well past the answer window.
    dev.drive_until("a capture", |s| s.captures >= 1).await;
    tokio::time::sleep(CAPTURE_WINDOW + Duration::from_millis(800)).await;
    let st = dev.status();
    assert_eq!(
        st.capture_failures, 0,
        "an answered capture is not a failure: {st:?}"
    );

    // An impostor running as the same user, claiming the connected agent's
    // own session (a listed one, so only the one-agent-per-session check
    // can refuse it), gets no Welcome, and the real agent stays connected.
    let mut impostor = IpcClient::connect(&socket).await.expect("connect");
    let r = hello(
        &mut impostor,
        AgentHello::new("impostor", session_of("alex"), "me"),
        Duration::from_secs(5),
    )
    .await;
    assert!(r.is_err(), "impostor refused");
    drop(impostor);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let st = dev.status();
    assert!(st.agent_connected, "{st:?}");
    assert_eq!(st.tamper_events, 0);

    // `launchctl bootout` / `pkill`: the agent says Goodbye and exits while
    // its user is still logged in.
    agent.stop().await;
    dev.wait("agent gone", |s| !s.agent_connected).await;
    dev.handle().heartbeat_now();
    dev.wait("heartbeat no longer active", |s| {
        s.last_heartbeat_state == Some(DeviceState::Idle)
    })
    .await;
    let st = advance(&dev, AGENT_ABSENT_MS * 2, |s| s.tamper_events >= 1).await;
    let st = if st.tamper_events >= 1 {
        st
    } else {
        dev.wait("missing-agent tamper", |s| s.tamper_events >= 1)
            .await
    };
    assert!(st.agent_missing, "{st:?}");
    assert_eq!(st.tamper_events, 1);
    assert!(
        st.captures >= 1 && st.last_seq.is_some(),
        "boot and the tamper event were committed"
    );
    assert_eq!(st.unmonitored_accounts, ["alex"]);
    let seq = dev.upload_all().await;
    let ev = w.feed_event(&w.ally.session, &dev, seq).await;
    assert_eq!(ev.kind, EventKind::Tamper);
    assert_eq!(ev.urgency, Urgency::Urgent);
    match ally_body(&w, &dev, seq).await {
        EventBody::Tamper {
            signal: TamperSignal::UnmonitoredUserSession { user },
            account,
        } => {
            assert_eq!(user, "alex");
            assert_eq!(account.as_deref(), Some("alex"));
        }
        other => panic!("{other:?}"),
    }

    // The agent comes back (launchd relaunch): a restart is logged.
    let committed = dev.status().events_committed;
    let agent = RealAgent::start(&dev, &socket, "alex");
    let st = dev
        .wait("agent reconnected and restart logged", |s| {
            s.agent_connected && s.events_committed > committed
        })
        .await;
    assert!(!st.agent_missing);
    let k = kinds(&w, &dev).await;
    assert_eq!(
        k.last().map(String::as_str),
        Some(EventKind::AgentRestarted.as_str()),
        "{k:?}"
    );

    agent.stop().await;
    dev.shutdown().await;
}

/// Logging out ends the session: the agent leaving then is expected, and
/// no agent at the login window is not tamper.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_leaving_at_logout_is_not_tamper() {
    let Setup {
        w,
        mut dev,
        logins,
        socket,
        _sock_dir,
    } = setup().await;
    let agent = RealAgent::start(&dev, &socket, "alex");
    dev.wait("agent connected", |s| s.agent_connected).await;
    dev.drive_until("a capture", |s| s.captures >= 1).await;

    agent.stop().await;
    logins.log_out("alex");
    dev.wait("agent gone", |s| !s.agent_connected).await;
    // Let the source classify the departure and report no sessions.
    tokio::time::sleep(Duration::from_millis(800)).await;
    // Longer than the absence threshold of device time.
    advance(&dev, AGENT_ABSENT_MS + 10_000, |s| s.tamper_events > 0).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let st = dev.status();
    assert_eq!(st.tamper_events, 0, "{st:?}");
    assert!(!st.agent_missing, "{st:?}");
    let k = kinds(&w, &dev).await;
    assert_eq!(k, ["boot"], "nothing but the boot event: {k:?}");
    dev.shutdown().await;
}

/// The `account` labels of `dev`'s flag events, oldest first, as the ally
/// decrypts them.
async fn flag_accounts(w: &World, dev: &Device) -> Vec<Option<String>> {
    let last = dev.upload_all().await;
    let mut out = Vec::new();
    for ev in w.feed_events(&w.ally.session).await {
        if ev.kind != EventKind::Flag {
            continue;
        }
        match ally_body(w, dev, ev.seq).await {
            EventBody::Flag(f) => out.push(f.account),
            other => panic!("{other:?}"),
        }
    }
    assert!(last > 0);
    out
}

/// Two accounts logged in at once (fast user switching), each with its own
/// agent: both are told they are monitored, captures go to the account at
/// the screen (and, here, to the other, whose agent reports it is in use
/// too), flags say which account they came from, and switching users
/// is neither a disconnect nor tamper.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_account_has_an_agent_and_capture_follows_the_screen() {
    let logins = Logins::alex();
    logins.log_in("guest", false);
    let Setup {
        w,
        mut dev,
        logins,
        socket,
        _sock_dir,
    } = setup_with(logins, explicit_classifier()).await;
    let (alex_notices, guest_notices) = (Notices::default(), Notices::default());
    let alex = RealAgent::start_noting(&dev, &socket, "alex", alex_notices.clone());
    let guest = RealAgent::start_noting(&dev, &socket, "guest", guest_notices.clone());
    let st = dev
        .wait("both agents connected", |s| {
            s.agents == 2 && s.capture_account.as_deref() == Some("alex")
        })
        .await;
    assert_eq!(st.sessions, 2);
    // The status lists both sessions, with alex's as the capture target.
    // The list is published in steps, so wait for the settled state rather
    // than asserting on the first list with both agents in it.
    let list = dev
        .wait("both sessions in the status, alex's the target", |s| {
            s.session_list.iter().filter(|x| x.agent_connected).count() == 2
                && s.session_list
                    .iter()
                    .any(|x| x.account == "alex" && x.capture_target)
        })
        .await
        .session_list;
    let by = |a: &str| list.iter().find(|x| x.account == a).unwrap().clone();
    let (a, g) = (by("alex"), by("guest"));
    assert!(
        a.at_screen && a.capture_target && a.agent_version.is_some(),
        "{a:?}"
    );
    assert!(
        !g.at_screen && !g.capture_target && g.agent_connected,
        "{g:?}"
    );

    // Both test agents report the same busy session, so both are in use and
    // both are captured (DSK-4), and each flag names its own account.
    dev.drive_until("a flag", |s| s.flags >= 1).await;
    let accounts = flag_accounts(&w, &dev).await;
    assert!(
        accounts
            .iter()
            .all(|a| matches!(a.as_deref(), Some("alex" | "guest"))),
        "{accounts:?}"
    );

    // Switch to the guest account: its agent captures now, and alex's agent
    // stays connected in the background.
    logins.switch_to("guest");
    dev.wait("capturing the guest session", |s| {
        s.capture_account.as_deref() == Some("guest") && s.agents == 2
    })
    .await;
    let flags = dev.status().flags;
    dev.drive_until("a flag from guest", |s| s.flags > flags)
        .await;
    let accounts = flag_accounts(&w, &dev).await;
    assert!(accounts.contains(&Some("alex".to_owned())), "{accounts:?}");
    assert!(accounts.contains(&Some("guest".to_owned())), "{accounts:?}");

    let st = dev.status();
    assert_eq!(st.tamper_events, 0, "switching users is not tamper: {st:?}");
    assert!(!st.agent_missing);
    let k = kinds(&w, &dev).await;
    assert!(
        !k.iter().any(|k| k == EventKind::AgentRestarted.as_str()),
        "{k:?}"
    );

    // Each session got the login notice once, naming the instance.
    for (who, n) in [("alex", &alex_notices), ("guest", &guest_notices)] {
        let all = n.all();
        assert_eq!(all.len(), 1, "{who}: {all:?}");
        assert!(
            all[0].starts_with("This computer is monitored by Faro"),
            "{all:?}"
        );
        assert!(all[0].contains("Every account on this computer"), "{all:?}");
    }

    alex.stop().await;
    guest.stop().await;
    dev.shutdown().await;
}

/// A new account logs in and its agent never connects: after the absence
/// threshold that is urgent tamper naming the account, even though another
/// account is being monitored at the screen. Switching to it stops capture
/// (there is nothing to capture with), and once its agent connects the
/// device is fully monitored again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_whose_agent_never_connects_is_tamper() {
    let Setup {
        w,
        mut dev,
        logins,
        socket,
        _sock_dir,
    } = setup().await;
    let alex = RealAgent::start(&dev, &socket, "alex");
    dev.wait("alex's agent connected", |s| s.agent_connected)
        .await;
    dev.drive_until("a capture", |s| s.captures >= 1).await;

    // A new account appears (created after install), in the background.
    logins.log_in("newbie", false);
    dev.wait("the new session is listed", |s| s.sessions == 2)
        .await;
    let st = advance(&dev, AGENT_ABSENT_MS * 2, |s| s.tamper_events >= 1).await;
    let st = if st.tamper_events >= 1 {
        st
    } else {
        dev.wait("unmonitored-session tamper", |s| s.tamper_events >= 1)
            .await
    };
    assert_eq!(st.unmonitored_accounts, ["newbie"], "{st:?}");
    assert!(st.agent_connected, "alex is still monitored: {st:?}");
    assert_eq!(st.capture_account.as_deref(), Some("alex"));
    let seq = dev.upload_all().await;
    let ev = w.feed_event(&w.ally.session, &dev, seq).await;
    assert_eq!((ev.kind, ev.urgency), (EventKind::Tamper, Urgency::Urgent));
    match ally_body(&w, &dev, seq).await {
        EventBody::Tamper {
            signal: TamperSignal::UnmonitoredUserSession { user },
            account,
        } => {
            assert_eq!(user, "newbie");
            assert_eq!(account.as_deref(), Some("newbie"));
        }
        other => panic!("{other:?}"),
    }

    // Switching to it: nothing can capture, and heartbeats stop saying
    // `active`.
    logins.switch_to("newbie");
    dev.wait("no capture target", |s| !s.agent_connected).await;
    let st = dev
        .wait("the status says why", |s| {
            s.capture.state == faro_ipc::status::CaptureState::NoAgent
        })
        .await;
    assert_eq!(st.capture.target_account, None);
    let newbie = st
        .session_list
        .iter()
        .find(|x| x.account == "newbie")
        .unwrap();
    assert!(newbie.at_screen && !newbie.agent_connected && newbie.unmonitored);
    dev.handle().heartbeat_now();
    dev.wait("heartbeat no longer active", |s| {
        s.last_heartbeat_state == Some(DeviceState::Idle)
    })
    .await;

    // Its agent finally connects: monitored again, and the alarm clears.
    let newbie = RealAgent::start(&dev, &socket, "newbie");
    let st = dev
        .wait("capturing the new account", |s| {
            s.capture_account.as_deref() == Some("newbie") && s.agents == 2
        })
        .await;
    assert!(
        !st.agent_missing && st.unmonitored_accounts.is_empty(),
        "{st:?}"
    );
    assert_eq!(st.tamper_events, 1, "reported once: {st:?}");

    alex.stop().await;
    newbie.stop().await;
    dev.shutdown().await;
}

/// Regression: `--spawn-agent` launched `faro-agent --socket <path>`, which
/// the agent's CLI rejects (it needs the `run` subcommand), so the dev agent
/// crash-looped forever.
#[test]
fn spawn_agent_arguments_parse_with_the_agent_cli() {
    let spec = AgentSpawn::new("/usr/local/bin/faro-agent", "/tmp/faro-test/agent.sock");
    let argv = std::iter::once("faro-agent".to_owned()).chain(spec.resolved_args());
    let cli = faro_agent::cli::Cli::try_parse_from(argv).expect("faro-agent accepts them");
    // Windows also has `open-url`; elsewhere `Run` is the only command.
    #[allow(irrefutable_let_patterns)]
    let faro_agent::cli::Command::Run(args) = cli.command
    else {
        panic!("parsed as another command");
    };
    assert_eq!(args.socket, PathBuf::from("/tmp/faro-test/agent.sock"));
    if !privileged() {
        assert!(
            args.trust_same_uid_service,
            "a user-run dev service must be trusted"
        );
    }
}

/// Regression: the agent reported idle crossings at 60 s while the service
/// pauses capture (and heartbeats `idle`) at the scheduler's threshold, so
/// the crossing that matters arrived only with the periodic resend.
#[test]
fn agent_idle_threshold_matches_the_scheduler() {
    let agent = AgentConfig::new("/tmp/x.sock").idle_threshold.as_secs();
    let scheduler = faro_core::SchedulerConfig::default().idle_threshold_secs;
    assert_eq!(agent, scheduler);
}

/// Move the device clock forward by `ms` in `step` steps, letting the
/// service tick (every 10 ms) between them, until `pred` holds. Returns
/// the last status.
async fn advance_in(
    dev: &Device,
    ms: u64,
    step: u64,
    mut pred: impl FnMut(&faro_service::ServiceStatus) -> bool,
) -> faro_service::ServiceStatus {
    let mut driven = 0;
    loop {
        let st = dev.status();
        if pred(&st) || driven >= ms {
            return st;
        }
        dev.clock.advance(step);
        driven += step;
        tokio::time::sleep(Duration::from_millis(12)).await;
    }
}

/// The tamper signals of `dev`'s events, as the ally decrypts them.
async fn tamper_signals(w: &World, dev: &Device) -> Vec<TamperSignal> {
    let last = dev.upload_all().await;
    assert!(last > 0);
    let mut out = Vec::new();
    for ev in w.feed_events(&w.ally.session).await {
        if ev.kind != EventKind::Tamper {
            continue;
        }
        if let EventBody::Tamper { signal, .. } = ally_body(w, dev, ev.seq).await {
            out.push(signal);
        }
    }
    out
}

/// #192: the moment of a capture is the schedule's, not the agent's. An
/// agent that holds its captures for 20 s (stopped with `SIGSTOP`, say,
/// while the screen is changed) answers promptly enough for the answer
/// window, but the captures were taken 20 s after the request: each is a
/// failed capture. Answering every third one on time does not reset the
/// count: failures among the last attempts are `capture_failing`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_that_holds_its_captures_is_capture_failing() {
    // The agent below stamps its captures with the device clock, so the
    // source reads request times from it too.
    let Setup {
        w,
        mut dev,
        logins: _logins,
        socket,
        _sock_dir,
    } = setup_source(Logins::alex(), quiet_classifier(), |src, dev| {
        src.with_clock(Arc::new(dev.clock.clone()))
    })
    .await;
    let mut agent = {
        let mut tries = 0;
        loop {
            let mut c = IpcClient::connect(&socket).await.expect("connect");
            match hello(
                &mut c,
                AgentHello::new(env!("CARGO_PKG_VERSION"), session_of("alex"), "alex"),
                Duration::from_secs(5),
            )
            .await
            {
                Ok(_) => break c,
                Err(e) if tries > 50 => panic!("handshake: {e}"),
                Err(_) => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    };
    dev.wait("agent connected", |s| s.agent_connected).await;
    let clock = dev.clock.clone();
    let held = tokio::spawn(async move {
        let mut answered = 0u32;
        let mut asked = 0u32;
        loop {
            let Ok(m) = agent.recv().await else {
                return answered;
            };
            match m {
                faro_ipc::ServiceMsg::Ping { nonce } => {
                    if agent
                        .send(&faro_ipc::AgentMsg::Pong { nonce })
                        .await
                        .is_err()
                    {
                        return answered;
                    }
                }
                faro_ipc::ServiceMsg::CaptureNow { .. } => {
                    asked += 1;
                    if !asked.is_multiple_of(3) {
                        // Held for 20 s, then captured and sent at once.
                        clock.advance(20_000);
                    }
                    let frame = faro_ipc::WireFrame::new(
                        4,
                        4,
                        faro_ipc::WirePixelFormat::Rgba8,
                        0,
                        vec![7u8; 64],
                    )
                    .unwrap();
                    let msg = faro_ipc::AgentMsg::Frames {
                        captured_at_mono_ms: faro_core::clock::Clock::mono_ms(&clock),
                        frames: vec![frame],
                    };
                    if agent.send(&msg).await.is_err() {
                        return answered;
                    }
                    answered += 1;
                }
                _ => {}
            }
        }
    });

    let st = advance_in(&dev, 3_600_000, 500, |s| s.tamper_events >= 1).await;
    assert!(st.tamper_events >= 1, "no tamper: {st:?}");
    assert!(st.captures >= 1, "the prompt ones were accepted: {st:?}");
    assert!(st.capture_failures >= 5, "{st:?}");
    assert!(
        st.capture_failures >= 2 * st.captures,
        "only the held ones failed: {st:?}"
    );
    // The agent holds each capture for 20 s of the shared clock, but
    // `advance_in` keeps moving that clock while a request is on its way,
    // so on a slow runner the service can measure 20.5 s and say 21.
    let held_secs = st
        .capture
        .last_failure
        .as_ref()
        .and_then(|f| f.reason.strip_prefix("capture taken "))
        .and_then(|r| r.strip_suffix(" s after the request"))
        .and_then(|n| n.parse::<u64>().ok());
    assert!(held_secs.is_some_and(|s| (20..=25).contains(&s)), "{st:?}");
    let signals = tamper_signals(&w, &dev).await;
    assert!(
        matches!(signals.as_slice(), [TamperSignal::CaptureFailing { consecutive_failures, one_display: false }] if *consecutive_failures >= 5),
        "{signals:?}"
    );
    held.abort();
    dev.shutdown().await;
}

/// #193: absences add up. An agent stopped for just under the absence
/// limit, again and again (too rarely for the kill-loop signal), leaves
/// its session unmonitored a good part of the time: once its absences
/// within the hour pass the windowed limit, that is
/// `unmonitored_user_session`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_short_absences_add_up() {
    let Setup {
        w,
        mut dev,
        logins: _logins,
        socket,
        _sock_dir,
    } = setup().await;
    let away = AGENT_ABSENT_MS - 10_000;
    let mut agent = RealAgent::start(&dev, &socket, "alex");
    dev.wait("agent connected", |s| s.agent_connected).await;
    let mut absences: u64 = 0;
    loop {
        agent.stop().await;
        dev.wait("agent gone", |s| !s.agent_connected).await;
        // Let the source report the session as without its agent.
        tokio::time::sleep(Duration::from_millis(800)).await;
        absences += 1;
        let st = advance(&dev, away, |s| !s.unmonitored_accounts.is_empty()).await;
        agent = RealAgent::start(&dev, &socket, "alex");
        dev.wait("agent back", |s| s.agent_connected).await;
        if !st.unmonitored_accounts.is_empty() {
            break;
        }
        assert!(
            absences * away < ABSENT_IN_WINDOW_MS + away,
            "no tamper after {absences} absences: {st:?}"
        );
        // Connected long enough that the departures stay below the
        // kill-loop threshold (3 in 10 minutes).
        advance(&dev, 250_000, |_| false).await;
    }
    assert_eq!(absences, 3, "caught during the third absence");
    // More than ten minutes of device time ran ahead of the instance's
    // clock here, which the device reports as clock manipulation (see
    // e2e_support); that is the test's doing, not the agent's.
    let mut signals = tamper_signals(&w, &dev).await;
    signals.retain(|s| !matches!(s, TamperSignal::ClockManipulation { .. }));
    // Scheduled captures fail while the agent is stopped; how many fall in
    // each absence depends on the runner's speed (a slow Intel runner gets
    // five in a row). That is its own signal, not what this test is about.
    signals.retain(|s| !matches!(s, TamperSignal::CaptureFailing { .. }));
    assert!(
        matches!(signals.as_slice(), [TamperSignal::UnmonitoredUserSession { user }] if user == "alex"),
        "only the unmonitored session, not a kill loop: {signals:?}"
    );
    agent.stop().await;
    dev.shutdown().await;
}

/// #193: while a reported absence lasts, it is reported again every
/// [`ABSENCE_RERAISE_MS`] of awake time, not once for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lasting_absence_is_raised_again() {
    let Setup {
        w,
        mut dev,
        logins: _logins,
        socket,
        _sock_dir,
    } = setup().await;
    let agent = RealAgent::start(&dev, &socket, "alex");
    dev.wait("agent connected", |s| s.agent_connected).await;
    agent.stop().await;
    dev.wait("agent gone", |s| !s.agent_connected).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    let st = advance_in(&dev, AGENT_ABSENT_MS * 2, 2_000, |s| s.tamper_events >= 1).await;
    assert_eq!(st.tamper_events, 1, "{st:?}");
    // At most two hours, stopping at the second raise: the service counts
    // at most MAX_TICK_GAP_MS of awake time per tick, so on a slow runner
    // whose ticks fall behind the steps it counts less than is driven.
    let st = advance_in(&dev, ABSENCE_RERAISE_MS * 2, 2_000, |s| {
        s.tamper_events >= 2
    })
    .await;
    assert_eq!(st.tamper_events, 2, "raised again: {st:?}");
    let signals = tamper_signals(&w, &dev).await;
    assert_eq!(signals.len(), 2, "{signals:?}");
    assert!(signals
        .iter()
        .all(|s| matches!(s, TamperSignal::UnmonitoredUserSession { user } if user == "alex")));
    dev.shutdown().await;
}

/// The reach-out answers an agent was told.
type Answers = Arc<Mutex<Vec<faro_agent::reach_out::Answer>>>;

struct AnswerSink(Answers);

impl faro_agent::NoticeSink for AnswerSink {
    fn show(&mut self, _title: &str, _body: &str) {}

    fn reach_out_result(&mut self, answer: faro_agent::reach_out::Answer) {
        self.0.lock().unwrap().push(answer);
    }
}

/// "Reach out to my allies…" end to end: the real agent asks once, the
/// service sends it to the real instance once, the ally gets the urgent
/// mail, and the agent is told how many allies were.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reach_out_from_the_menu_reaches_the_ally() {
    use faro_agent::reach_out::Answer;
    use faro_ipc::WireReachOutOutcome;
    let Setup {
        w,
        mut dev,
        logins: _logins,
        socket,
        _sock_dir,
    } = setup().await;
    let mut cfg = AgentConfig::new(&socket);
    cfg.session = session_of("alex");
    cfg.service_trust = ServiceTrust::SameUid;
    cfg.poll_interval = Duration::from_millis(50);
    let (ask, requests) = tokio::sync::mpsc::channel(1);
    let answers: Answers = Arc::default();
    let agent = Agent::new(cfg, dev.script.platform())
        .with_notice_sink(AnswerSink(answers.clone()))
        .with_reach_out_requests(requests);
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(agent.run(async move {
        let _ = stopped.await;
    }));
    dev.wait("agent connected", |s| s.agent_connected).await;

    ask.send(()).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let told = loop {
        let got = answers.lock().unwrap().clone();
        if !got.is_empty() {
            break got;
        }
        assert!(tokio::time::Instant::now() < deadline, "no answer");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(
        told,
        vec![Answer::Outcome(WireReachOutOutcome::Sent { recipients: 1 })]
    );
    let mail = |w: &World| {
        w.t.mail_to(ALLY_EMAIL)
            .into_iter()
            .filter(|m| m.subject.contains("is reaching out"))
            .count()
    };
    // Sent once: one urgent mail to the ally, however long we wait.
    w.t.notify_now().await;
    assert_eq!(mail(&w), 1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.t.notify_now().await;
    assert_eq!(mail(&w), 1);

    let _ = stop.send(());
    let exit = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("agent stops in time")
        .expect("agent task");
    assert!(matches!(exit, Ok(ExitReason::Stopped)), "{exit:?}");
    dev.shutdown().await;
}

/// The monthly notice (§12): an account last told 31 days ago is told
/// again while someone is at the screen, once, with a count of allies and
/// no ally's name, and the time is saved so a restart doesn't repeat it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_gets_the_monthly_notice_once() {
    let Setup {
        w: _w,
        mut dev,
        logins,
        socket,
        _sock_dir,
    } = setup().await;
    dev.shutdown().await;
    let file = dev.state_dir.join("notices.json");
    let last = faro_core::clock::Clock::wall_ms(&dev.clock) - 31 * 24 * 3_600_000;
    dev.dir
        .write_json(
            "notices.json",
            &serde_json::json!({ "accounts": { "alex": last } }),
        )
        .expect("notices.json");
    dev.start_with(quiet_classifier(), Box::new(ipc_source(&socket, &logins)));
    dev.wait("running again", |s| s.phase == Phase::Running)
        .await;

    let notices = Notices::default();
    let alex = RealAgent::start_noting(&dev, &socket, "alex", notices.clone());
    dev.wait("alex's agent is the capture target", |s| {
        s.agents == 1 && s.capture_account.as_deref() == Some("alex")
    })
    .await;
    // The service looks for a due notice once a minute.
    advance(&dev, 300_000, |_| notices.all().len() >= 2).await;
    let all = notices.all();
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(
        all[0].starts_with("This computer is monitored by Faro"),
        "the sign-in notice came first: {all:?}"
    );
    let monthly = &all[1];
    assert!(
        monthly.starts_with("This computer is still monitored by Faro"),
        "{monthly}"
    );
    assert!(monthly.contains("their 1 ally"), "{monthly}");
    assert!(monthly.contains("safety code"), "{monthly}");
    assert!(!monthly.contains(ALLY_EMAIL), "{monthly}");

    // Not again within the month.
    advance(&dev, 180_000, |_| false).await;
    assert_eq!(notices.all().len(), 2);
    let saved = std::fs::read_to_string(&file).expect("notices.json");
    assert!(saved.contains("alex"), "{saved}");
    assert!(!saved.contains(&last.to_string()), "{saved}");

    alex.stop().await;
    dev.shutdown().await;
}

/// What the launcher sees about one account's agent (a debugger, on Linux)
/// reaches the ally with that account's name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_launchers_tamper_report_names_the_account() {
    let Setup { w, dev, .. } = setup().await;
    let component = || "agent (being debugged)".to_owned();
    let signal = TamperSignal::IntegrityFailure {
        component: component(),
    };
    let signals = dev.signals.as_ref().unwrap();
    assert!(signals.tamper_in(signal, Some("alex".into())));
    dev.wait("the tamper event", |s| s.tamper_events >= 1).await;
    let seq = dev.upload_all().await;
    match ally_body(&w, &dev, seq).await {
        EventBody::Tamper {
            signal: TamperSignal::IntegrityFailure { component: c },
            account,
        } => {
            assert_eq!(c, component());
            assert_eq!(account.as_deref(), Some("alex"));
        }
        other => panic!("{other:?}"),
    }
}
