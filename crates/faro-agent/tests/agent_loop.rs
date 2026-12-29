//! Drives the agent's real loop against an in-test service: a `faro-ipc`
//! server on a Unix socket in a private tempdir (a uniquely named pipe on
//! Windows), with the synthetic platform standing in for the screen.
#![cfg(any(unix, windows))]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use faro_agent::{Agent, AgentConfig, AgentError, Backoff, ExitReason, ServiceTrust};
use faro_ipc::{
    accept_agent, AgentMsg, AllowSameUser, CaptureReason, IpcError, IpcServer, ServiceConnection,
    ServiceMsg, ShutdownReason, WirePermissionState, WirePixelFormat, WireSessionChange,
    HELLO_TIMEOUT,
};
use faro_platform::synthetic::{Scene, Script};
use faro_platform::{
    AgentPlatform, AppInfo, BrowserContext, ForegroundInfo, LockBelief, PermissionState,
    SessionChange, TamperSignal,
};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// Long enough for anything that should happen, on a slow machine; only a
/// test that fails waits it out. The largest captures here take about a
/// second of processor time in an unoptimised build (the synthetic screen
/// draws and shrinks every display), and several tests capture at once: 5 s
/// was too short on a busy Intel Mac runner in CI.
const WAIT: Duration = Duration::from_secs(20);

type Conn = ServiceConnection<faro_ipc::ServerStream>;

/// A private (0700) tempdir with a short path: macOS caps socket paths at
/// 104 bytes and `faro-ipc` refuses group/world-writable directories.
fn private_dir() -> tempfile::TempDir {
    let d = tempfile::tempdir().expect("tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    d
}

/// The agent endpoint for a test: `agent.sock` in the tempdir, or on
/// Windows a pipe named after it (unique per test).
fn agent_endpoint(dir: &tempfile::TempDir) -> PathBuf {
    #[cfg(unix)]
    {
        dir.path().join("agent.sock")
    }
    #[cfg(windows)]
    {
        let unique = dir.path().file_name().unwrap().to_string_lossy();
        PathBuf::from(format!(r"\\.\pipe\faro-agent-test-{unique}\agent"))
    }
}

fn config(path: &Path) -> AgentConfig {
    let mut c = AgentConfig::new(path);
    c.service_trust = ServiceTrust::SameUid;
    c.session = "uid:test".into();
    c.user = "member".into();
    c.poll_interval = Duration::from_millis(20);
    c.backoff = Backoff {
        initial: Duration::from_millis(20),
        max: Duration::from_millis(200),
    };
    c.send_timeout = WAIT;
    c
}

type Notices = Arc<Mutex<Vec<(String, String)>>>;

struct Harness {
    _dir: tempfile::TempDir,
    path: PathBuf,
    script: Script,
    notices: Notices,
    stop: Option<oneshot::Sender<()>>,
    agent: JoinHandle<Result<ExitReason, AgentError>>,
}

impl Harness {
    /// Bind a server first (so the agent's first attempt can succeed), then
    /// start the agent with `trust`.
    async fn start_with(script: Script, trust: ServiceTrust) -> (Harness, IpcServer) {
        let dir = private_dir();
        let path = agent_endpoint(&dir);
        let server = IpcServer::bind(&path, AllowSameUser).expect("bind");
        let mut cfg = config(&path);
        cfg.service_trust = trust;
        let notices: Notices = Arc::default();
        let sink = notices.clone();
        let agent =
            Agent::new(cfg, script.platform()).with_notice_sink(move |title: &str, body: &str| {
                sink.lock()
                    .unwrap()
                    .push((title.to_owned(), body.to_owned()));
            });
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let agent = tokio::spawn(agent.run(async move {
            let _ = stop_rx.await;
        }));
        (
            Harness {
                _dir: dir,
                path,
                script,
                notices,
                stop: Some(stop_tx),
                agent,
            },
            server,
        )
    }

    async fn start(script: Script) -> (Harness, IpcServer) {
        Self::start_with(script, ServiceTrust::SameUid).await
    }

    /// Stop the agent and wait for it.
    async fn exit_after_stop(mut self) -> Result<ExitReason, AgentError> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        self.exit().await
    }

    async fn exit(self) -> Result<ExitReason, AgentError> {
        tokio::time::timeout(WAIT, self.agent)
            .await
            .expect("agent exits in time")
            .expect("agent task did not panic")
    }
}

/// Accept one connection and run the service side of the handshake.
async fn accept(server: &IpcServer) -> (Conn, faro_ipc::AgentHello) {
    let mut conn = tokio::time::timeout(WAIT, server.accept())
        .await
        .expect("agent connects in time")
        .expect("accept");
    let hello = accept_agent(&mut conn, HELLO_TIMEOUT)
        .await
        .expect("handshake");
    (conn, hello)
}

/// Receive until `want` matches, returning everything seen before it and
/// the match itself.
async fn recv_until(
    conn: &mut Conn,
    mut want: impl FnMut(&AgentMsg) -> bool,
) -> (Vec<AgentMsg>, AgentMsg) {
    let mut before = Vec::new();
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let msg = conn
            .recv_timeout(left, "expected agent message")
            .await
            .unwrap_or_else(|e| panic!("waiting for message: {e}; saw {before:?}"));
        if want(&msg) {
            return (before, msg);
        }
        before.push(msg);
    }
}

fn is_frames(m: &AgentMsg) -> bool {
    matches!(m, AgentMsg::Frames { .. })
}

#[tokio::test]
async fn handshake_then_initial_state() {
    let (h, server) = Harness::start(Script::new()).await;
    let (mut conn, hello) = accept(&server).await;
    assert_eq!(hello.protocol_version, faro_ipc::PROTOCOL_VERSION);
    assert_eq!(hello.agent_version, faro_agent::AGENT_VERSION);
    assert_eq!(hello.pid, std::process::id());
    assert_eq!(hello.session, "uid:test");
    assert_eq!(hello.user, "member");

    // Right after the handshake the full state arrives, unprompted.
    let (_, perm) = recv_until(&mut conn, |m| matches!(m, AgentMsg::Permission { .. })).await;
    assert_eq!(
        perm,
        AgentMsg::Permission {
            screen: WirePermissionState::Granted,
            accessibility: None,
        }
    );
    let (_, session) = recv_until(&mut conn, |m| matches!(m, AgentMsg::Session { .. })).await;
    assert_eq!(
        session,
        AgentMsg::Session {
            idle_secs: 0,
            locked: false,
            display_asleep: false,
        }
    );
    let (_, fg) = recv_until(&mut conn, |m| matches!(m, AgentMsg::Foreground { .. })).await;
    assert_eq!(
        fg,
        AgentMsg::Foreground {
            app: Some(AppInfo {
                id: "com.example.editor".into(),
                name: Some("Editor".into()),
            }),
            title: Some("Untitled".into()),
        }
    );
    // No capture without a request: the service owns the schedule.
    tokio::time::sleep(Duration::from_millis(150)).await;
    while let Ok(m) = conn.recv_timeout(Duration::from_millis(10), "drain").await {
        assert!(!is_frames(&m), "agent captured without being asked");
    }
    drop(h);
}

#[tokio::test]
async fn capture_now_sends_downscaled_frames() {
    let script = Script::new();
    script.with(|s| {
        s.width = 1920;
        s.height = 1080;
        s.displays = 2;
        s.scene = Scene::Pattern(7);
    });
    let (_h, server) = Harness::start(script).await;
    let (mut conn, _) = accept(&server).await;

    conn.send(&ServiceMsg::CaptureNow {
        reason: CaptureReason::Startup,
    })
    .await
    .unwrap();
    let (_, msg) = recv_until(&mut conn, is_frames).await;
    let AgentMsg::Frames {
        captured_at_mono_ms,
        frames,
    } = msg
    else {
        unreachable!()
    };
    assert!(captured_at_mono_ms > 0);
    assert_eq!(frames.len(), 2);
    for (i, f) in frames.iter().enumerate() {
        assert_eq!((f.width(), f.height()), (768, 432));
        assert_eq!(f.display_id(), i as u32);
        assert_eq!(f.format(), WirePixelFormat::Rgba8);
        assert_eq!(f.pixels().len(), 768 * 432 * 4);
        f.check().unwrap();
    }
}

#[tokio::test]
async fn many_displays_are_batched_with_one_timestamp() {
    let script = Script::new();
    script.with(|s| s.displays = faro_ipc::MAX_FRAMES_PER_MESSAGE as u32 + 1);
    let (_h, server) = Harness::start(script).await;
    let (mut conn, _) = accept(&server).await;

    conn.send(&ServiceMsg::CaptureNow {
        reason: CaptureReason::Scheduled,
    })
    .await
    .unwrap();
    let (_, first) = recv_until(&mut conn, is_frames).await;
    let (_, second) = recv_until(&mut conn, is_frames).await;
    let (
        AgentMsg::Frames {
            captured_at_mono_ms: t1,
            frames: f1,
        },
        AgentMsg::Frames {
            captured_at_mono_ms: t2,
            frames: f2,
        },
    ) = (first, second)
    else {
        unreachable!()
    };
    assert_eq!(t1, t2, "batches of one capture share the timestamp");
    assert_eq!(f1.len(), faro_ipc::MAX_FRAMES_PER_MESSAGE);
    assert_eq!(f2.len(), 1);
    // 1280x800 synthetic displays come out at 768x480.
    assert_eq!((f2[0].width(), f2[0].height()), (768, 480));
}

#[tokio::test]
async fn permission_revocation_reports_and_keeps_running() {
    let (h, server) = Harness::start(Script::new()).await;
    let (mut conn, _) = accept(&server).await;
    recv_until(&mut conn, |m| matches!(m, AgentMsg::Foreground { .. })).await;

    h.script.with(|s| s.permission = PermissionState::Denied);
    conn.send(&ServiceMsg::CaptureNow {
        reason: CaptureReason::Scheduled,
    })
    .await
    .unwrap();
    let (before, failed) =
        recv_until(&mut conn, |m| matches!(m, AgentMsg::CaptureFailed { .. })).await;
    assert!(
        before.contains(&AgentMsg::Permission {
            screen: WirePermissionState::Denied,
            accessibility: None,
        }),
        "Permission(Denied) must precede CaptureFailed; saw {before:?}"
    );
    assert!(!before.iter().any(is_frames));
    let AgentMsg::CaptureFailed { reason } = failed else {
        unreachable!()
    };
    assert!(reason.contains("permission"), "reason: {reason}");

    // Still alive and answering.
    conn.send(&ServiceMsg::Ping { nonce: 41 }).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::Pong { nonce: 41 }).await;

    // Re-granting is reported by the next poll, and captures work again.
    h.script.with(|s| s.permission = PermissionState::Granted);
    recv_until(&mut conn, |m| {
        *m == AgentMsg::Permission {
            screen: WirePermissionState::Granted,
            accessibility: None,
        }
    })
    .await;
    conn.send(&ServiceMsg::CaptureNow {
        reason: CaptureReason::Scheduled,
    })
    .await
    .unwrap();
    recv_until(&mut conn, is_frames).await;
}

/// The person at the screen is told Screen Recording is off once, not on
/// every poll or capture, and again when it goes off after a capture
/// worked in between.
#[tokio::test]
async fn screen_recording_off_is_shown_once_per_change() {
    let screen_off = || {
        (
            faro_agent::SCREEN_RECORDING_OFF.title.to_owned(),
            faro_agent::SCREEN_RECORDING_OFF.body.to_owned(),
        )
    };
    let script = Script::new();
    script.with(|s| s.permission = PermissionState::Denied);
    let (h, server) = Harness::start(script).await;
    let (mut conn, _) = accept(&server).await;
    for _ in 0..2 {
        conn.send(&ServiceMsg::CaptureNow {
            reason: CaptureReason::Scheduled,
        })
        .await
        .unwrap();
        recv_until(&mut conn, |m| matches!(m, AgentMsg::CaptureFailed { .. })).await;
    }
    // Several polls later (a Pong proves everything before it was handled).
    tokio::time::sleep(Duration::from_millis(100)).await;
    conn.send(&ServiceMsg::Ping { nonce: 1 }).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::Pong { nonce: 1 }).await;
    assert_eq!(*h.notices.lock().unwrap(), vec![screen_off()]);

    h.script.with(|s| s.permission = PermissionState::Granted);
    conn.send(&ServiceMsg::CaptureNow {
        reason: CaptureReason::Scheduled,
    })
    .await
    .unwrap();
    recv_until(&mut conn, is_frames).await;
    h.script.with(|s| s.permission = PermissionState::Denied);
    recv_until(&mut conn, |m| {
        *m == AgentMsg::Permission {
            screen: WirePermissionState::Denied,
            accessibility: None,
        }
    })
    .await;
    conn.send(&ServiceMsg::Ping { nonce: 2 }).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::Pong { nonce: 2 }).await;
    assert_eq!(*h.notices.lock().unwrap(), vec![screen_off(), screen_off()]);
}

#[tokio::test]
async fn os_capture_failure_is_reported() {
    let (h, server) = Harness::start(Script::new()).await;
    let (mut conn, _) = accept(&server).await;
    h.script.with(|s| s.fail_capture = true);
    conn.send(&ServiceMsg::CaptureNow {
        reason: CaptureReason::Burst,
    })
    .await
    .unwrap();
    let (before, _) = recv_until(&mut conn, |m| matches!(m, AgentMsg::CaptureFailed { .. })).await;
    assert!(!before.iter().any(is_frames));
}

#[tokio::test]
async fn ping_gets_pong() {
    let (_h, server) = Harness::start(Script::new()).await;
    let (mut conn, _) = accept(&server).await;
    // The service-side helper sends Ping and waits for the matching Pong.
    let rtt = faro_ipc::ping(&mut conn, WAIT, |_| {}).await.expect("pong");
    assert!(rtt < WAIT);
    conn.send(&ServiceMsg::Ping { nonce: u64::MAX })
        .await
        .unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::Pong { nonce: u64::MAX }).await;
}

#[tokio::test]
async fn state_changes_and_tamper_are_forwarded() {
    let (h, server) = Harness::start(Script::new()).await;
    let (mut conn, _) = accept(&server).await;
    recv_until(&mut conn, |m| matches!(m, AgentMsg::Foreground { .. })).await;

    h.script.with(|s| {
        s.app = Some(AppInfo {
            id: "org.example.browser".into(),
            name: None,
        });
        s.title = Some("A page".into());
    });
    recv_until(&mut conn, |m| {
        *m == AgentMsg::Foreground {
            app: Some(AppInfo {
                id: "org.example.browser".into(),
                name: None,
            }),
            title: Some("A page".into()),
        }
    })
    .await;

    h.script.with(|s| {
        s.locked = true;
        s.changes.push(SessionChange::Locked);
        s.tamper.push(TamperSignal::RemoteDesktop);
    });
    recv_until(&mut conn, |m| {
        *m == AgentMsg::SessionChanged(WireSessionChange::Locked)
    })
    .await;
    recv_until(&mut conn, |m| {
        *m == AgentMsg::Tamper(TamperSignal::RemoteDesktop)
    })
    .await;
    recv_until(&mut conn, |m| {
        matches!(m, AgentMsg::Session { locked: true, .. })
    })
    .await;

    // Crossing the idle threshold is a change too.
    h.script.with(|s| {
        s.locked = false;
        s.idle_secs = 3600;
    });
    recv_until(&mut conn, |m| {
        matches!(
            m,
            AgentMsg::Session {
                idle_secs: 3600,
                locked: false,
                ..
            }
        )
    })
    .await;
}

#[tokio::test]
async fn browser_tab_follows_the_foreground() {
    let (h, server) = Harness::start(Script::new()).await;
    let (mut conn, _) = accept(&server).await;
    // No browser: the first report clears whatever the service held, and
    // comes after the foreground.
    let (_, fg) = recv_until(&mut conn, |m| {
        matches!(m, AgentMsg::Foreground { .. } | AgentMsg::Browser(_))
    })
    .await;
    assert!(matches!(fg, AgentMsg::Foreground { .. }));
    recv_until(&mut conn, |m| {
        *m == AgentMsg::Browser(BrowserContext::default())
    })
    .await;

    let tab = BrowserContext {
        url: Some("https://example.test/".into()),
        title: None,
        incognito: false,
    };
    h.script.with(|s| {
        s.app = Some(AppInfo {
            id: "com.apple.Safari".into(),
            name: None,
        });
        s.browser = Some(tab.clone());
    });
    let (_, fg) = recv_until(&mut conn, |m| {
        matches!(m, AgentMsg::Foreground { app: Some(a), .. } if a.id == "com.apple.Safari")
            || matches!(m, AgentMsg::Browser(b) if b.url.is_some())
    })
    .await;
    assert!(
        matches!(fg, AgentMsg::Foreground { .. }),
        "the app comes before its tab"
    );
    recv_until(&mut conn, |m| *m == AgentMsg::Browser(tab.clone())).await;

    // Leaving the browser clears the tab.
    h.script.with(|s| s.browser = None);
    recv_until(&mut conn, |m| {
        *m == AgentMsg::Browser(BrowserContext::default())
    })
    .await;
}

/// A window hidden from capture goes to the service and the person at the
/// screen is told which app it is.
#[tokio::test]
async fn hidden_window_is_forwarded_and_shown() {
    let (h, server) = Harness::start(Script::new()).await;
    let (mut conn, _) = accept(&server).await;
    let signal = TamperSignal::WindowHiddenFromCapture {
        app: "Viewer".into(),
    };
    h.script.with(|s| s.tamper.push(signal.clone()));
    recv_until(&mut conn, |m| *m == AgentMsg::Tamper(signal.clone())).await;
    let notices = h.notices.lock().unwrap().clone();
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0], faro_agent::window_hidden_notice("Viewer"));
    assert!(notices[0].1.contains("\u{201c}Viewer\u{201d}"));
}

#[tokio::test]
async fn show_notice_reaches_the_sink() {
    let (h, server) = Harness::start(Script::new()).await;
    let (mut conn, _) = accept(&server).await;
    conn.send(&ServiceMsg::ShowNotice {
        title: "Faro is running".into(),
        body: "Your allies: Bob.".into(),
    })
    .await
    .unwrap();
    // A Pong after the notice proves the notice was handled first.
    conn.send(&ServiceMsg::Ping { nonce: 1 }).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::Pong { nonce: 1 }).await;
    assert_eq!(
        *h.notices.lock().unwrap(),
        vec![("Faro is running".to_owned(), "Your allies: Bob.".to_owned())]
    );
}

#[tokio::test]
async fn shutdown_exits_cleanly_with_goodbye() {
    let (h, server) = Harness::start(Script::new()).await;
    let (mut conn, _) = accept(&server).await;
    conn.send(&ServiceMsg::Shutdown {
        reason: ShutdownReason::SessionEnded,
    })
    .await
    .unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::Goodbye).await;
    let exit = h.exit().await.expect("clean exit");
    assert_eq!(exit, ExitReason::Shutdown(ShutdownReason::SessionEnded));
    // And it does not come back.
    assert!(
        tokio::time::timeout(Duration::from_millis(300), server.accept())
            .await
            .is_err(),
        "agent reconnected after Shutdown"
    );
}

#[tokio::test]
async fn stop_says_goodbye() {
    let (mut h, server) = Harness::start(Script::new()).await;
    let (mut conn, _) = accept(&server).await;
    // Stop once the agent is serving (it has sent its initial state). A stop
    // that lands mid-handshake abandons the connection without Goodbye.
    recv_until(&mut conn, |m| matches!(m, AgentMsg::Foreground { .. })).await;
    let _ = h.stop.take().unwrap().send(());
    recv_until(&mut conn, |m| *m == AgentMsg::Goodbye).await;
    assert_eq!(h.exit().await.unwrap(), ExitReason::Stopped);
}

#[tokio::test]
async fn stop_while_disconnected() {
    let (mut h, server) = Harness::start(Script::new()).await;
    drop(server); // nothing to connect to
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = h.stop.take().unwrap().send(());
    assert_eq!(h.exit().await.unwrap(), ExitReason::Stopped);
}

#[tokio::test]
async fn shutdown_during_handshake_is_obeyed() {
    let (h, server) = Harness::start(Script::new()).await;
    let mut conn = tokio::time::timeout(WAIT, server.accept())
        .await
        .unwrap()
        .unwrap();
    let hello = conn.recv_timeout(WAIT, "Hello").await.unwrap();
    assert!(matches!(hello, AgentMsg::Hello { .. }));
    conn.send(&ServiceMsg::Shutdown {
        reason: ShutdownReason::Superseded,
    })
    .await
    .unwrap();
    assert_eq!(
        h.exit().await.unwrap(),
        ExitReason::Shutdown(ShutdownReason::Superseded)
    );
}

#[tokio::test]
async fn reconnects_after_service_restart_and_delivers_queued_signals() {
    let (h, server) = Harness::start(Script::new()).await;
    let (mut conn, _) = accept(&server).await;
    recv_until(&mut conn, |m| matches!(m, AgentMsg::Foreground { .. })).await;

    // The service goes away (socket removed, connection closed).
    #[cfg(unix)]
    let path = server.path().to_path_buf();
    drop(conn);
    drop(server);
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Things happen while nobody is listening.
    h.script.with(|s| {
        s.changes.push(SessionChange::DisplaySleep);
        s.tamper.push(TamperSignal::PermissionRevoked {
            permission: "screen_recording".into(),
            never_granted: false,
        });
        s.restored.push(TamperSignal::WaylandTokenLost);
    });
    // Let a few failed reconnects (and polls) go by.
    tokio::time::sleep(Duration::from_millis(300)).await;
    #[cfg(unix)]
    assert!(!path.exists());

    let server = IpcServer::bind(&h.path, AllowSameUser).expect("rebind");
    let (mut conn, hello) = accept(&server).await;
    assert_eq!(hello.pid, std::process::id());
    recv_until(&mut conn, |m| {
        *m == AgentMsg::SessionChanged(WireSessionChange::DisplaySleep)
    })
    .await;
    recv_until(&mut conn, |m| {
        *m == AgentMsg::Tamper(TamperSignal::PermissionRevoked {
            permission: "screen_recording".into(),
            never_granted: false,
        })
    })
    .await;
    // What ended comes behind what began.
    recv_until(&mut conn, |m| {
        *m == AgentMsg::Restored(TamperSignal::WaylandTokenLost)
    })
    .await;
    // Full state is resent to the new service, and capture works.
    recv_until(&mut conn, |m| matches!(m, AgentMsg::Permission { .. })).await;
    conn.send(&ServiceMsg::CaptureNow {
        reason: CaptureReason::Startup,
    })
    .await
    .unwrap();
    recv_until(&mut conn, is_frames).await;
}

#[tokio::test]
async fn agent_started_before_service_connects_when_it_appears() {
    let dir = private_dir();
    let path = agent_endpoint(&dir);
    let script = Script::new();
    let agent = Agent::new(config(&path), script.platform());
    let task = tokio::spawn(agent.run(std::future::pending::<()>()));
    tokio::time::sleep(Duration::from_millis(150)).await;
    let server = IpcServer::bind(&path, AllowSameUser).unwrap();
    let (mut conn, _) = accept(&server).await;
    faro_ipc::ping(&mut conn, WAIT, |_| {}).await.unwrap();
    task.abort();
}

/// In production the agent requires a root listener; a same-uid process on
/// the socket path must not even receive `Hello`, let alone frames.
#[tokio::test]
async fn refuses_a_non_root_service_in_production_mode() {
    // On Windows the test server is never LocalSystem.
    // SAFETY: no preconditions.
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: running as root, so the test server *is* root");
        return;
    }
    let (_h, server) = Harness::start_with(Script::new(), ServiceTrust::Root).await;
    for _ in 0..2 {
        let mut conn = tokio::time::timeout(WAIT, server.accept())
            .await
            .unwrap()
            .unwrap();
        let r = conn.recv_timeout(WAIT, "Hello").await;
        assert!(
            matches!(r, Err(IpcError::Closed)),
            "impostor service received {r:?}"
        );
    }
}

type Statuses = Arc<Mutex<Vec<faro_agent::status_menu::Seen>>>;

/// Records what the status menu would show.
struct StatusSink(Statuses);

impl faro_agent::NoticeSink for StatusSink {
    fn show(&mut self, _title: &str, _body: &str) {}

    fn status(&mut self, seen: &faro_agent::status_menu::Seen) {
        self.0.lock().unwrap().push(seen.clone());
    }
}

/// Wait until the latest status matches.
async fn status_until(statuses: &Statuses, want: impl Fn(&faro_agent::status_menu::Seen) -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if statuses.lock().unwrap().last().is_some_and(&want) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "statuses: {:?}",
            statuses.lock().unwrap()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A stand-in for the service's enroll socket that answers every `Status`
/// with "enrolled, waiting for approval".
fn fake_enroll_socket(agent_socket: &Path) -> JoinHandle<()> {
    use faro_ipc::{EnrollRequest, EnrollResponse, EnrollStatus};
    let path = faro_ipc::enroll_socket_path(agent_socket, None);
    let server = IpcServer::bind(&path, AllowSameUser).expect("bind enroll");
    tokio::spawn(async move {
        loop {
            let Ok(mut conn) = server.accept_typed::<EnrollResponse, EnrollRequest>().await else {
                continue;
            };
            if let Ok(EnrollRequest::Status) = conn.recv().await {
                let _ = conn
                    .send(&EnrollResponse::Status(EnrollStatus {
                        enrolled: true,
                        instance_name: Some("Sam's Faro".into()),
                        instance_url: Some("https://faro.example.org/".into()),
                        endorsed: false,
                        link_proof_sent: false,
                    }))
                    .await;
            }
        }
    })
}

/// The status menu hears the enroll socket while the service's agent
/// socket isn't there, then the service's own `Status` once connected, and
/// each change only once. Nothing the agent sends back depends on it.
#[tokio::test]
async fn the_status_menu_follows_the_service() {
    use faro_agent::status_menu::{Enrollment, Seen};
    use faro_ipc::status::CaptureState;
    let dir = private_dir();
    let path = agent_endpoint(&dir);
    let enroll = fake_enroll_socket(&path);
    let statuses: Statuses = Arc::default();
    let script = Script::new();
    let agent =
        Agent::new(config(&path), script.platform()).with_notice_sink(StatusSink(statuses.clone()));
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let agent = tokio::spawn(agent.run(async move {
        let _ = stop_rx.await;
    }));

    // No agent socket yet: the computer waits for its member's approval.
    status_until(&statuses, |s| {
        matches!(s, Seen::NotConnected(Enrollment::AwaitingApproval { name, .. }) if name == "Sam's Faro")
    })
    .await;
    // Asked again on every retry, but told only once.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(statuses.lock().unwrap().len(), 1, "{statuses:?}");

    // The service starts and sends its view.
    let server = IpcServer::bind(&path, AllowSameUser).expect("bind");
    let (mut conn, _) = accept(&server).await;
    let status = faro_ipc::MemberStatus {
        instance_name: "Sam's Faro".into(),
        capture: Some(CaptureState::Active),
        ..faro_ipc::MemberStatus::default()
    };
    for _ in 0..2 {
        conn.send(&ServiceMsg::Status(status.clone()))
            .await
            .unwrap();
    }
    conn.send(&ServiceMsg::Ping { nonce: 9 }).await.unwrap();
    let (before, _) = recv_until(&mut conn, |m| *m == AgentMsg::Pong { nonce: 9 }).await;
    // The agent answers nothing to a status.
    assert!(
        before
            .iter()
            .all(|m| !matches!(m, AgentMsg::Pong { .. } | AgentMsg::Goodbye)),
        "{before:?}"
    );
    status_until(&statuses, |s| *s == Seen::Connected(status.clone())).await;
    assert_eq!(statuses.lock().unwrap().len(), 2, "{statuses:?}");

    // The service goes away: back to what the enroll socket says.
    drop(conn);
    drop(server);
    status_until(&statuses, |s| matches!(s, Seen::NotConnected(_))).await;

    let _ = stop_tx.send(());
    let exit = tokio::time::timeout(WAIT, agent).await.unwrap().unwrap();
    assert!(matches!(exit, Ok(ExitReason::Stopped)), "{exit:?}");
    enroll.abort();
}

type Answers = Arc<Mutex<Vec<faro_agent::reach_out::Answer>>>;

/// Records the reach-out answers the person would be told.
struct AnswerSink(Answers);

impl faro_agent::NoticeSink for AnswerSink {
    fn show(&mut self, _title: &str, _body: &str) {}

    fn reach_out_result(&mut self, answer: faro_agent::reach_out::Answer) {
        self.0.lock().unwrap().push(answer);
    }
}

/// An agent whose UI can ask it to reach out: the requests' sender, the
/// answers it was told, and the stop switch.
struct Reaching {
    ask: tokio::sync::mpsc::Sender<()>,
    answers: Answers,
    stop: Option<oneshot::Sender<()>>,
    agent: JoinHandle<Result<ExitReason, AgentError>>,
}

impl Reaching {
    fn start(cfg: AgentConfig) -> Reaching {
        let (ask, requests) = tokio::sync::mpsc::channel(1);
        let answers: Answers = Arc::default();
        let agent = Agent::new(cfg, Script::new().platform())
            .with_notice_sink(AnswerSink(answers.clone()))
            .with_reach_out_requests(requests);
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let agent = tokio::spawn(agent.run(async move {
            let _ = stop_rx.await;
        }));
        Reaching {
            ask,
            answers,
            stop: Some(stop_tx),
            agent,
        }
    }

    /// Wait until `n` answers were told, and return them.
    async fn answers(&self, n: usize) -> Vec<faro_agent::reach_out::Answer> {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let got = self.answers.lock().unwrap().clone();
            if got.len() >= n {
                return got;
            }
            assert!(tokio::time::Instant::now() < deadline, "answers: {got:?}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn stop(mut self) {
        let _ = self.stop.take().unwrap().send(());
        let exit = tokio::time::timeout(WAIT, self.agent)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(exit, Ok(ExitReason::Stopped)), "{exit:?}");
    }
}

/// Nothing but pings and state reports for `d`: no `ReachOut` among them.
async fn no_reach_out_for(conn: &mut Conn, d: Duration) {
    let deadline = tokio::time::Instant::now() + d;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return;
        }
        if let Ok(m) = conn.recv_timeout(left, "anything").await {
            assert_ne!(m, AgentMsg::ReachOut, "sent again");
        }
    }
}

/// One confirmed tap, one `ReachOut`: another tap before the answer sends
/// nothing, and the service's answer is what the person is told.
#[tokio::test]
async fn a_reach_out_is_asked_for_once_and_its_answer_told() {
    use faro_agent::reach_out::Answer;
    use faro_ipc::WireReachOutOutcome as O;
    let dir = private_dir();
    let path = agent_endpoint(&dir);
    let server = IpcServer::bind(&path, AllowSameUser).expect("bind");
    let r = Reaching::start(config(&path));
    let (mut conn, _) = accept(&server).await;

    r.ask.send(()).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::ReachOut).await;
    r.ask.send(()).await.unwrap();
    no_reach_out_for(&mut conn, Duration::from_millis(300)).await;
    assert!(r.answers.lock().unwrap().is_empty());

    conn.send(&ServiceMsg::ReachOutResult(O::Sent { recipients: 2 }))
        .await
        .unwrap();
    assert_eq!(
        r.answers(1).await,
        vec![Answer::Outcome(O::Sent { recipients: 2 })]
    );
    // An answer nobody waits for is not told.
    conn.send(&ServiceMsg::ReachOutResult(O::TooMany))
        .await
        .unwrap();
    conn.send(&ServiceMsg::Ping { nonce: 3 }).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::Pong { nonce: 3 }).await;
    assert_eq!(r.answers.lock().unwrap().len(), 1);
    // Answered, so the next tap goes out.
    r.ask.send(()).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::ReachOut).await;
    conn.send(&ServiceMsg::ReachOutResult(O::NoAllies))
        .await
        .unwrap();
    assert_eq!(
        r.answers(2).await,
        vec![
            Answer::Outcome(O::Sent { recipients: 2 }),
            Answer::Outcome(O::NoAllies)
        ]
    );
    r.stop().await;
}

/// A connection lost before the answer is `Lost` (it may have been sent),
/// never "nothing was sent"; asked while not connected, it is
/// `Unreachable` (nothing could be).
#[tokio::test]
async fn a_lost_service_is_never_told_as_nothing_sent() {
    use faro_agent::reach_out::Answer;
    use faro_ipc::WireReachOutOutcome as O;
    let dir = private_dir();
    let path = agent_endpoint(&dir);
    let server = IpcServer::bind(&path, AllowSameUser).expect("bind");
    let r = Reaching::start(config(&path));
    let (mut conn, _) = accept(&server).await;

    r.ask.send(()).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::ReachOut).await;
    drop(conn);
    drop(server);
    assert_eq!(r.answers(1).await, vec![Answer::Lost]);

    // Not connected now (the agent retries with backoff).
    r.ask.send(()).await.unwrap();
    assert_eq!(
        r.answers(2).await,
        vec![Answer::Lost, Answer::Outcome(O::Unreachable)]
    );
    r.stop().await;
}

/// A service that never answers: after `reach_out_wait` the person is told
/// it can't be known, and a late answer isn't told on top.
#[tokio::test]
async fn an_answer_that_never_comes_is_lost() {
    use faro_agent::reach_out::Answer;
    use faro_ipc::WireReachOutOutcome as O;
    let dir = private_dir();
    let path = agent_endpoint(&dir);
    let server = IpcServer::bind(&path, AllowSameUser).expect("bind");
    let mut cfg = config(&path);
    cfg.reach_out_wait = Duration::from_millis(300);
    let r = Reaching::start(cfg);
    let (mut conn, _) = accept(&server).await;

    r.ask.send(()).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::ReachOut).await;
    assert_eq!(r.answers(1).await, vec![Answer::Lost]);
    conn.send(&ServiceMsg::ReachOutResult(O::Sent { recipients: 1 }))
        .await
        .unwrap();
    conn.send(&ServiceMsg::Ping { nonce: 5 }).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::Pong { nonce: 5 }).await;
    assert_eq!(r.answers.lock().unwrap().clone(), vec![Answer::Lost]);
    r.stop().await;
}

// ---- the block screen ------------------------------------------------------

use faro_platform::synthetic::SyntheticBlockScreen;
use faro_platform::{BrowserWindow, ScreenRect};

fn tab(host: &str) -> BrowserContext {
    BrowserContext {
        url: Some(format!("https://{host}/")),
        title: None,
        incognito: false,
    }
}

fn window(x: f64) -> BrowserWindow {
    BrowserWindow {
        pid: 42,
        handle: 0,
        frame: ScreenRect::new(x, 30.0, 800.0, 600.0),
    }
}

fn blocked(host: &str) -> ServiceMsg {
    ServiceMsg::Blocked {
        host: host.into(),
        category: "member_list".into(),
    }
}

/// How long these agents give a tab to go back before closing it.
const GO_BACK_WAIT: Duration = Duration::from_millis(100);

/// A tab of `host` on `path`.
fn page(host: &str, path: &str) -> BrowserContext {
    BrowserContext {
        url: Some(format!("https://{host}/{path}")),
        title: None,
        incognito: false,
    }
}

/// An agent with a recording block screen, a slow full poll and the given
/// fast poll, in front of `host`.
async fn start_blocking(
    fast: Option<Duration>,
    host: &str,
) -> (Harness, IpcServer, SyntheticBlockScreen) {
    start_blocking_with(fast, host, |_: &str, _: &str| {}).await
}

/// [`start_blocking`], telling `sink` what the person should be told.
async fn start_blocking_with(
    fast: Option<Duration>,
    host: &str,
    sink: impl faro_agent::NoticeSink + 'static,
) -> (Harness, IpcServer, SyntheticBlockScreen) {
    start_blocking_tuned(host, |cfg| cfg.browser_poll_interval = fast, sink).await
}

/// [`start_blocking_with`], with `tune` changing the agent's settings.
async fn start_blocking_tuned(
    host: &str,
    tune: impl FnOnce(&mut AgentConfig),
    sink: impl faro_agent::NoticeSink + 'static,
) -> (Harness, IpcServer, SyntheticBlockScreen) {
    let script = Script::new();
    script.with(|s| {
        s.app = Some(AppInfo {
            id: "com.apple.Safari".into(),
            name: None,
        });
        s.browser = Some(tab(host));
        s.browser_window = Some(window(100.0));
    });
    let dir = private_dir();
    let path = agent_endpoint(&dir);
    let server = IpcServer::bind(&path, AllowSameUser).expect("bind");
    let mut cfg = config(&path);
    cfg.poll_interval = Duration::from_secs(3600);
    cfg.go_back_wait = GO_BACK_WAIT;
    tune(&mut cfg);
    let screen = SyntheticBlockScreen::default();
    let agent = Agent::new(cfg, script.platform())
        .with_block_screen(screen.clone())
        .with_notice_sink(sink);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let agent = tokio::spawn(agent.run(async move {
        let _ = stop_rx.await;
    }));
    (
        Harness {
            _dir: dir,
            path,
            script,
            notices: Arc::default(),
            stop: Some(stop_tx),
            agent,
        },
        server,
        screen,
    )
}

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !ok() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A tab another app opened on a blocked site has nothing to go back to:
/// Go back leaves it where it was, so the agent closes it. Each press gets
/// one try.
#[tokio::test]
async fn go_back_closes_a_tab_that_stays_where_it_was() {
    let (h, server, screen) =
        start_blocking(Some(Duration::from_millis(10)), "blocked.example").await;
    let (mut conn, _) = accept(&server).await;
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;
    // Covered and left alone: nothing closes a tab but the button.
    tokio::time::sleep(GO_BACK_WAIT * 3).await;
    assert_eq!(screen.log().closed, vec![]);

    let pressed = tokio::time::Instant::now();
    screen.press_go_back(1);
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenWentBack).await;
    until("the tab to be closed", || !screen.log().closed.is_empty()).await;
    assert!(
        pressed.elapsed() >= GO_BACK_WAIT,
        "the tab gets its time to go back first"
    );
    assert_eq!(screen.log().closed, vec![window(100.0)]);

    // The shortcut didn't take (the script's tab is still there): it is
    // not sent over and over, and the next press tries once more.
    tokio::time::sleep(GO_BACK_WAIT * 3).await;
    assert_eq!(screen.log().closed.len(), 1, "one try for one press");
    screen.press_go_back(2);
    until("the second try", || screen.log().closed.len() == 2).await;
    tokio::time::sleep(GO_BACK_WAIT * 3).await;
    assert_eq!(screen.log().closed.len(), 2, "pressing twice is one try");
    drop(conn);
    let _ = h.exit_after_stop().await;
}

/// A tab that did go back is never closed: not one that went to another
/// page of the blocked site, and not one that left it.
#[tokio::test]
async fn go_back_leaves_a_tab_that_moved() {
    let (h, server, screen) =
        start_blocking(Some(Duration::from_millis(10)), "blocked.example").await;
    let (mut conn, _) = accept(&server).await;
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;

    // Back to an earlier page of the same site, before the agent looks
    // again: still covered, and still there.
    screen.press_go_back(1);
    h.script
        .with(|s| s.browser = Some(page("blocked.example", "earlier")));
    recv_until(&mut conn, |m| {
        *m == AgentMsg::Browser(page("blocked.example", "earlier"))
    })
    .await;
    tokio::time::sleep(GO_BACK_WAIT * 3).await;
    assert_eq!(screen.log().closed, vec![]);
    assert!(screen.log().shown.is_some(), "the site is still blocked");

    // Back off the site.
    screen.press_go_back(1);
    h.script.with(|s| s.browser = Some(tab("fine.example")));
    until("the screen to go", || screen.log().shown.is_none()).await;
    tokio::time::sleep(GO_BACK_WAIT * 3).await;
    assert_eq!(screen.log().closed, vec![]);

    drop(conn);
    let _ = h.exit_after_stop().await;
}

/// Pressed, then another app in front before the tab was looked at again:
/// coming back to the same tab later closes nothing.
#[tokio::test]
async fn go_back_is_forgotten_once_another_app_is_in_front() {
    let (h, server, screen) = start_blocking_tuned(
        "blocked.example",
        |cfg| {
            // The full poll is what sees the browser come back in front.
            cfg.poll_interval = Duration::from_millis(20);
            cfg.browser_poll_interval = Some(Duration::from_millis(10));
        },
        |_: &str, _: &str| {},
    )
    .await;
    let (mut conn, _) = accept(&server).await;
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;

    screen.press_go_back(1);
    let browser = h.script.with(|s| {
        s.browser = None;
        s.app.replace(AppInfo {
            id: "com.apple.TextEdit".into(),
            name: None,
        })
    });
    until("the screen to go", || screen.log().shown.is_none()).await;
    tokio::time::sleep(GO_BACK_WAIT * 3).await;
    h.script.with(|s| {
        s.app = browser;
        s.browser = Some(tab("blocked.example"));
    });
    until("the screen to come back", || screen.log().shown.is_some()).await;
    tokio::time::sleep(GO_BACK_WAIT * 3).await;
    assert_eq!(screen.log().closed, vec![]);
    drop(conn);
    let _ = h.exit_after_stop().await;
}

/// The screen covers the window while the service says the host is blocked,
/// follows it, counts what happened, and goes when the tab moves on.
#[tokio::test]
async fn the_block_screen_covers_follows_and_goes() {
    let (h, server, screen) =
        start_blocking(Some(Duration::from_millis(10)), "blocked.example").await;
    let (mut conn, _) = accept(&server).await;
    recv_until(&mut conn, |m| {
        *m == AgentMsg::Browser(tab("blocked.example"))
    })
    .await;
    assert_eq!(screen.log().shown, None, "nothing until the service says");

    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;
    assert_eq!(
        screen.log().shown,
        Some(("blocked.example".into(), window(100.0))),
        "it covers the browser window"
    );

    // The window moves: the screen follows, without another `Shown`.
    h.script.with(|s| s.browser_window = Some(window(300.0)));
    until("the screen to follow the window", || {
        screen.log().shown.map(|(_, w)| w) == Some(window(300.0))
    })
    .await;
    assert_eq!(screen.log().times_shown, 1);

    // Go back is counted once per press.
    screen.press_go_back(1);
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenWentBack).await;

    // The tab moves on: the screen goes at once, before `Unblocked`.
    h.script.with(|s| s.browser = Some(tab("fine.example")));
    until("the screen to go", || screen.log().shown.is_none()).await;
    recv_until(&mut conn, |m| *m == AgentMsg::Browser(tab("fine.example"))).await;

    // Back on the blocked host: the service says so again, and it is shown
    // (and counted) again.
    h.script.with(|s| s.browser = Some(tab("blocked.example")));
    recv_until(&mut conn, |m| {
        *m == AgentMsg::Browser(tab("blocked.example"))
    })
    .await;
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;
    assert_eq!(screen.log().times_shown, 2);

    conn.send(&ServiceMsg::Unblocked).await.unwrap();
    until("the screen to go on Unblocked", || {
        screen.log().shown.is_none()
    })
    .await;
    drop(conn);
    let _ = h.exit_after_stop().await;
}

/// Counts the times the person is asked whether to reach out.
struct AskSink(Arc<std::sync::atomic::AtomicU32>);

impl faro_agent::NoticeSink for AskSink {
    fn show(&mut self, _title: &str, _body: &str) {}

    fn ask_reach_out(&mut self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Reach out on the block screen asks the person, as the status menu's item
/// does, and tells the service nothing by itself: sending is the question's
/// answer. Two presses before the question shows ask once.
#[tokio::test]
async fn reach_out_on_the_block_screen_asks_the_person() {
    let asked = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let (h, server, screen) = start_blocking_with(
        Some(Duration::from_millis(10)),
        "blocked.example",
        AskSink(asked.clone()),
    )
    .await;
    let (mut conn, _) = accept(&server).await;
    recv_until(&mut conn, |m| {
        *m == AgentMsg::Browser(tab("blocked.example"))
    })
    .await;
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;

    screen.press_reach_out();
    screen.press_reach_out();
    until("the person to be asked", || {
        asked.load(std::sync::atomic::Ordering::SeqCst) == 1
    })
    .await;
    // A ping round trip: the agent has been through its loop since, and sent
    // nothing about the press.
    conn.send(&ServiceMsg::Ping { nonce: 7 }).await.unwrap();
    let (before, _) = recv_until(&mut conn, |m| *m == AgentMsg::Pong { nonce: 7 }).await;
    assert!(
        before
            .iter()
            .all(|m| !matches!(m, AgentMsg::BlockScreenWentBack)),
        "{before:?}"
    );
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    drop(conn);
    let _ = h.exit_after_stop().await;
}

/// The screen is never drawn for a host other than the one the service
/// named, nor without a browser window to cover.
#[tokio::test]
async fn the_block_screen_needs_the_named_host_and_a_window() {
    let (h, server, screen) = start_blocking(Some(Duration::from_millis(10)), "fine.example").await;
    let (mut conn, _) = accept(&server).await;
    recv_until(&mut conn, |m| *m == AgentMsg::Browser(tab("fine.example"))).await;
    // The service names another host than the front tab's.
    conn.send(&blocked("blocked.example")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(screen.log().times_shown, 0);

    // The tab gets there, but no window can be found.
    h.script.with(|s| {
        s.browser = Some(tab("blocked.example"));
        s.browser_window = None;
    });
    recv_until(&mut conn, |m| {
        *m == AgentMsg::Browser(tab("blocked.example"))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(screen.log().times_shown, 0, "no window, no screen");

    h.script.with(|s| s.browser_window = Some(window(0.0)));
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;
    drop(conn);
    let _ = h.exit_after_stop().await;
}

/// A sample that read the same tab but not the window's frame (a busy
/// browser) leaves the screen where it was: it doesn't come down and go
/// back up, and isn't counted again.
#[tokio::test]
async fn a_sample_without_the_window_leaves_the_block_screen_up() {
    let (h, server, screen) =
        start_blocking(Some(Duration::from_millis(10)), "blocked.example").await;
    let (mut conn, _) = accept(&server).await;
    recv_until(&mut conn, |m| {
        *m == AgentMsg::Browser(tab("blocked.example"))
    })
    .await;
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;

    h.script.with(|s| s.browser_window = None);
    // Many samples at the 10 ms poll.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let log = screen.log();
    assert_eq!(
        log.shown,
        Some(("blocked.example".into(), window(100.0))),
        "still over the window it last saw"
    );
    assert_eq!(log.times_shown, 1);

    // The frame is back, somewhere else: the screen follows.
    h.script.with(|s| s.browser_window = Some(window(300.0)));
    until("the screen to follow the window", || {
        screen.log().shown.map(|(_, w)| w) == Some(window(300.0))
    })
    .await;
    assert_eq!(screen.log().times_shown, 1);

    // Another tab without a frame is not the tab that was covered.
    h.script.with(|s| {
        s.browser = Some(tab("fine.example"));
        s.browser_window = None;
    });
    until("the screen to go", || screen.log().shown.is_none()).await;
    drop(conn);
    let _ = h.exit_after_stop().await;
}

/// A lost service takes the screen away: nothing says the site is still
/// blocked.
#[tokio::test]
async fn losing_the_service_removes_the_block_screen() {
    let (h, server, screen) =
        start_blocking(Some(Duration::from_millis(10)), "blocked.example").await;
    let (mut conn, _) = accept(&server).await;
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;
    drop(conn);
    until("the screen to go", || screen.log().shown.is_none()).await;
    let _ = h.exit_after_stop().await;
}

/// The address bar is read at the fast rate while a browser is in front,
/// and only at the slow one with the switch off (spike K5).
#[tokio::test]
async fn the_address_bar_is_read_fast_while_a_browser_is_in_front() {
    // The first full observation is at once; after it the full poll is an
    // hour away, so only the probe can notice the next change.
    let (h, server, _screen) = start_blocking(Some(Duration::from_millis(10)), "a.example").await;
    let (mut conn, _) = accept(&server).await;
    recv_until(&mut conn, |m| *m == AgentMsg::Browser(tab("a.example"))).await;
    h.script.with(|s| s.browser = Some(tab("b.example")));
    recv_until(&mut conn, |m| *m == AgentMsg::Browser(tab("b.example"))).await;
    drop(conn);
    let _ = h.exit_after_stop().await;

    let (h, server, _screen) = start_blocking(None, "a.example").await;
    let (mut conn, _) = accept(&server).await;
    recv_until(&mut conn, |m| *m == AgentMsg::Browser(tab("a.example"))).await;
    h.script.with(|s| s.browser = Some(tab("b.example")));
    let seen = tokio::time::timeout(
        Duration::from_millis(300),
        recv_until(&mut conn, |m| *m == AgentMsg::Browser(tab("b.example"))),
    )
    .await;
    assert!(
        seen.is_err(),
        "with the fast poll off it waits for the slow one"
    );
    drop(conn);
    let _ = h.exit_after_stop().await;
}

// ---- the member's words on the block screen (docs/BLOCKING.md §9.1) --------

use faro_platform::{Chosen, Words};
use faro_proto::screen::ArtSet;

fn block_words(passage: &str, reference: &str, source: &str, art: &str) -> ServiceMsg {
    ServiceMsg::BlockWords {
        passage: passage.into(),
        reference: reference.into(),
        source: source.into(),
        art: art.into(),
    }
}

const PASSAGE: &str = "No temptation has seized you except what is common to man.";

/// Whether `caption` is one of `set`'s pictures (the day may turn while the
/// test runs, so not which one).
fn in_set(set: ArtSet, caption: &str) -> bool {
    faro_art::set(set).iter().any(|w| w.caption() == caption)
}

/// The words that arrive before a block are on the block screen, with the
/// day's picture of the chosen set.
#[tokio::test]
async fn the_members_words_and_picture_are_on_the_block_screen() {
    let (h, server, screen) =
        start_blocking(Some(Duration::from_millis(10)), "blocked.example").await;
    let (mut conn, _) = accept(&server).await;
    conn.send(&block_words(
        PASSAGE,
        "1 Corinthians 10:13",
        "BSB",
        "engravings_no_christ",
    ))
    .await
    .unwrap();
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;

    let chosen = screen.log().chosen;
    assert_eq!(
        chosen.words,
        Words::new(PASSAGE, "1 Corinthians 10:13", "BSB")
    );
    let art = chosen.art.expect("a picture");
    assert!(in_set(ArtSet::EngravingsNoChrist, &art.caption), "{art:?}");
    let work = faro_art::works()
        .iter()
        .find(|w| w.caption() == art.caption)
        .unwrap();
    assert!(!work.depicts_christ);
    assert_eq!(art.alt, work.alt);
    assert_eq!(art.jpeg, work.jpeg);
    drop(conn);
    let _ = h.exit_after_stop().await;
}

/// Words cleared by the service are gone from a screen that is up, and
/// from the next one.
#[tokio::test]
async fn cleared_words_leave_the_plain_block_screen() {
    let (h, server, screen) =
        start_blocking(Some(Duration::from_millis(10)), "blocked.example").await;
    let (mut conn, _) = accept(&server).await;
    conn.send(&block_words(PASSAGE, "", "", "engravings"))
        .await
        .unwrap();
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;
    assert!(screen.log().chosen.words.is_some());

    conn.send(&block_words("", "", "", "none")).await.unwrap();
    until("the words to go from the screen that is up", || {
        screen.log().chosen.is_empty()
    })
    .await;

    conn.send(&ServiceMsg::Unblocked).await.unwrap();
    until("the screen to go", || screen.log().shown.is_none()).await;
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;
    assert_eq!(screen.log().chosen, Chosen::default());
    drop(conn);
    let _ = h.exit_after_stop().await;
}

/// An art set this agent doesn't know is no picture; the words still show.
/// And a reference with no passage is no words.
#[tokio::test]
async fn an_unknown_art_set_is_no_picture_but_the_words_stay() {
    let (h, server, screen) =
        start_blocking(Some(Duration::from_millis(10)), "blocked.example").await;
    let (mut conn, _) = accept(&server).await;
    conn.send(&block_words(
        "Words of my own & nobody else's.",
        "",
        "",
        "icons_2",
    ))
    .await
    .unwrap();
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;
    let chosen = screen.log().chosen;
    assert_eq!(chosen.art, None);
    assert_eq!(
        chosen.words.map(|w| w.passage),
        Some("Words of my own & nobody else's.".to_owned())
    );

    conn.send(&block_words("", "Psalm 46:10", "BSB", "engravings"))
        .await
        .unwrap();
    until("a picture with no words", || {
        let c = screen.log().chosen;
        c.words.is_none() && c.art.is_some()
    })
    .await;
    drop(conn);
    let _ = h.exit_after_stop().await;
}

/// Before any words, and after the service is lost, there are none: the
/// service sends them again after each `Welcome`.
#[tokio::test]
async fn words_last_for_the_connection_only() {
    let (h, server, screen) =
        start_blocking(Some(Duration::from_millis(10)), "blocked.example").await;
    let (mut conn, _) = accept(&server).await;
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;
    assert!(screen.log().chosen.is_empty(), "none before any arrive");
    conn.send(&block_words(PASSAGE, "", "", "none"))
        .await
        .unwrap();
    until("the words to arrive", || {
        screen.log().chosen.words.is_some()
    })
    .await;
    drop(conn);

    let (mut conn, _) = accept(&server).await;
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;
    assert!(screen.log().chosen.is_empty(), "{:?}", screen.log().chosen);
    drop(conn);
    let _ = h.exit_after_stop().await;
}

/// `BlockWords` that break the rules of a block screen's words are refused
/// by the codec like any invalid message from the service: the agent drops
/// the connection, draws nothing of them, and connects again.
#[tokio::test]
async fn invalid_words_are_never_drawn() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (h, server, screen) =
        start_blocking(Some(Duration::from_millis(10)), "blocked.example").await;
    let (mut conn, _) = accept(&server).await;
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;

    // `BlockWords { passage: "a\nb", reference: "", source: "", art:
    // "none" }`, written by hand: the service's codec won't send it.
    let payload = [9u8, 3, b'a', b'\n', b'b', 0, 0, 4, b'n', b'o', b'n', b'e'];
    let mut frame = b"FARO".to_vec();
    frame.extend_from_slice(&faro_ipc::PROTOCOL_VERSION.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    let mut raw = conn.into_inner();
    raw.write_all(&frame).await.unwrap();
    // The agent hangs up: the rest of what it sent, then the end.
    let mut rest = Vec::new();
    tokio::time::timeout(WAIT, raw.read_to_end(&mut rest))
        .await
        .expect("the agent closes the connection")
        .ok();
    until("the screen to go", || screen.log().shown.is_none()).await;
    assert!(screen.log().chosen.words.is_none());

    let (mut conn, _) = accept(&server).await;
    conn.send(&blocked("blocked.example")).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::BlockScreenShown).await;
    assert!(screen.log().chosen.is_empty());
    drop(conn);
    let _ = h.exit_after_stop().await;
}

/// The screen-cast restore token (Linux, docs/LINUX.md §6.5): the loop
/// carries the service's token to the capture backend's cell and the
/// backend's new one back, and keeps one it could not send for the next
/// connection.
#[tokio::test]
async fn the_screen_cast_token_is_carried_both_ways() {
    let dir = private_dir();
    let path = agent_endpoint(&dir);
    let server = IpcServer::bind(&path, AllowSameUser).expect("bind");
    let tokens = faro_platform::RestoreTokens::new();
    let agent =
        Agent::new(config(&path), Script::new().platform()).with_screen_cast_tokens(tokens.clone());
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let agent = tokio::spawn(agent.run(async move {
        let _ = stop_rx.await;
    }));

    let (mut conn, _) = accept(&server).await;
    assert_eq!(
        tokens.current(),
        None,
        "nothing known before the service says"
    );
    conn.send(&ServiceMsg::ScreenCastToken {
        token: Some("token-1".into()),
    })
    .await
    .unwrap();
    // The backend sees it within a poll or two.
    let deadline = tokio::time::Instant::now() + WAIT;
    while tokens.current().is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "token never arrived"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(tokens.current(), Some(Some("token-1".into())));

    // The desktop gave the backend a new one: the service hears, once.
    tokens.replace(Some("token-2".into()));
    let (before, _) = recv_until(&mut conn, |m| {
        *m == AgentMsg::ScreenCastToken {
            token: Some("token-2".into()),
        }
    })
    .await;
    assert!(!before
        .iter()
        .any(|m| matches!(m, AgentMsg::ScreenCastToken { .. })));

    // The service goes away; the token changes meanwhile.
    drop(conn);
    drop(server);
    tokio::time::sleep(Duration::from_millis(100)).await;
    tokens.replace(Some("token-3".into()));
    tokio::time::sleep(Duration::from_millis(100)).await;

    // The next service still holds the old one and says so; the agent's
    // newer one wins and is sent.
    let server = IpcServer::bind(&path, AllowSameUser).expect("rebind");
    let (mut conn, _) = accept(&server).await;
    conn.send(&ServiceMsg::ScreenCastToken {
        token: Some("token-2".into()),
    })
    .await
    .unwrap();
    recv_until(&mut conn, |m| {
        *m == AgentMsg::ScreenCastToken {
            token: Some("token-3".into()),
        }
    })
    .await;
    assert_eq!(tokens.current(), Some(Some("token-3".into())));

    // A token the service would refuse is dropped, not sent: the
    // connection stays up.
    tokens.replace(Some("bad\ntoken".into()));
    tokens.replace(None);
    recv_until(&mut conn, |m| {
        *m == AgentMsg::ScreenCastToken { token: None }
    })
    .await;

    let _ = stop_tx.send(());
    recv_until(&mut conn, |m| matches!(m, AgentMsg::Goodbye)).await;
    assert_eq!(
        tokio::time::timeout(WAIT, agent)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        ExitReason::Stopped
    );
}

/// An agent whose capture has no token (every platform but a Linux portal
/// session) ignores the service's.
#[tokio::test]
async fn a_screen_cast_token_nobody_needs_is_ignored() {
    let (h, server) = Harness::start(Script::new()).await;
    let (mut conn, _) = accept(&server).await;
    conn.send(&ServiceMsg::ScreenCastToken {
        token: Some("token".into()),
    })
    .await
    .unwrap();
    conn.send(&ServiceMsg::Ping { nonce: 7 }).await.unwrap();
    recv_until(&mut conn, |m| *m == AgentMsg::Pong { nonce: 7 }).await;
    assert_eq!(h.exit_after_stop().await.unwrap(), ExitReason::Stopped);
}

/// A platform that keeps the app back behind a lock that is believed, as
/// Linux's does. It takes a while to answer, and by what was so when it was
/// asked.
struct KeptBack(Script, LockBelief);

impl ForegroundInfo for KeptBack {
    fn active_app(&self) -> Option<AppInfo> {
        let hidden = self.0.with(|s| s.locked) && self.1.believed();
        std::thread::sleep(Duration::from_millis(200));
        self.0.with(|s| s.app.clone()).filter(|_| !hidden)
    }

    fn window_title(&self) -> Option<String> {
        None
    }
}

/// The apps the agent names until the next picture, that one included.
async fn named_until_frames(conn: &mut Conn) -> Vec<bool> {
    let (before, _) = recv_until(conn, is_frames).await;
    before
        .iter()
        .filter_map(|m| match m {
            AgentMsg::Foreground { app, .. } => Some(app.is_some()),
            _ => None,
        })
        .collect()
}

/// The service rates a picture with the last app it was told (Linux,
/// docs/LINUX.md §7.1). So the app comes before the picture when a lock is no
/// longer believed or was let go, without waiting for the next poll.
#[tokio::test]
async fn a_picture_never_comes_before_the_app_it_needs() {
    let dir = private_dir();
    let path = agent_endpoint(&dir);
    let server = IpcServer::bind(&path, AllowSameUser).expect("bind");
    let (script, belief) = (Script::new(), LockBelief::default());
    script.with(|s| s.locked = true);
    let mut cfg = config(&path);
    // Only what the loop does of its own accord.
    cfg.poll_interval = Duration::from_secs(3_600);
    let platform = AgentPlatform {
        foreground: Box::new(KeptBack(script.clone(), belief.clone())),
        ..script.platform()
    };
    let agent = Agent::new(cfg, platform).with_lock_belief(belief.clone());
    let (stop, stopped) = oneshot::channel::<()>();
    let agent = tokio::spawn(agent.run(async move {
        let _ = stopped.await;
    }));
    let capture = ServiceMsg::CaptureNow {
        reason: CaptureReason::Scheduled,
    };
    let believed = |believed| ServiceMsg::LockBelieved { believed };

    // Told while the first look is still under way: that one is not enough.
    let (mut conn, _) = accept(&server).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    conn.send(&believed(false)).await.unwrap();
    conn.send(&capture).await.unwrap();
    assert_eq!(named_until_frames(&mut conn).await, [false, true]);
    // There is an app: no other look is needed.
    conn.send(&capture).await.unwrap();
    assert_eq!(named_until_frames(&mut conn).await, [false; 0]);
    // Believed again: kept back at once.
    conn.send(&believed(true)).await.unwrap();
    let foreground = |m: &AgentMsg| matches!(m, AgentMsg::Foreground { app: None, .. });
    recv_until(&mut conn, foreground).await;
    // Let go since the last look.
    script.with(|s| s.locked = false);
    conn.send(&capture).await.unwrap();
    assert_eq!(named_until_frames(&mut conn).await, [true]);

    // Another connection starts with a lock that is believed.
    conn.send(&believed(false)).await.unwrap();
    conn.send(&capture).await.unwrap();
    named_until_frames(&mut conn).await;
    assert!(!belief.believed());
    drop(conn);
    script.with(|s| s.locked = true);
    let (mut conn, _) = accept(&server).await;
    recv_until(&mut conn, foreground).await;
    assert!(belief.believed());

    let _ = stop.send(());
    recv_until(&mut conn, |m| matches!(m, AgentMsg::Goodbye)).await;
    agent.await.unwrap().unwrap();
}
