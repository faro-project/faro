//! The agent's real loop on an X11 session: `faro_agent::Agent` with the
//! X11 backend, a private Xvfb for its screen, and a stand-in service on a
//! `faro-ipc` socket. What the service would get is checked: the frames of
//! a capture it asked for, and the app in front with its title.
//!
//! The service that starts the agent, its peer check and logind are not
//! part of this (they need root and systemd).
#![cfg(target_os = "linux")]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use common::lock::Lock;
use common::{app_window, fill, rgb24, set_active, Xvfb};
use faro_agent::{Agent, AgentConfig, Backoff, ExitReason, ServiceTrust};
use faro_ipc::{
    accept_agent, AgentMsg, AllowSameUser, CaptureReason, IpcServer, ServiceConnection, ServiceMsg,
    WirePermissionState, WirePixelFormat, HELLO_TIMEOUT,
};
use faro_platform::AgentPlatform;
use faro_platform_linux::x11::{self, Display, X11Session};

const WAIT: Duration = Duration::from_secs(10);

type Conn = ServiceConnection<faro_ipc::ServerStream>;

async fn recv_until(conn: &mut Conn, mut want: impl FnMut(&AgentMsg) -> bool) -> AgentMsg {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let msg = conn
            .recv_timeout(left, "expected agent message")
            .await
            .expect("the agent's message");
        if want(&msg) {
            return msg;
        }
    }
}

type Running = tokio::task::JoinHandle<Result<ExitReason, faro_agent::AgentError>>;

/// The agent with `platform`, connected to a stand-in service.
async fn start(platform: AgentPlatform) -> (Conn, tokio::sync::oneshot::Sender<()>, Running) {
    // A private directory for the socket, as `faro-ipc` insists.
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let path = dir.path().join("agent.sock");
    let ipc = IpcServer::bind(&path, AllowSameUser).expect("bind");

    let mut cfg = AgentConfig::new(&path);
    cfg.service_trust = ServiceTrust::SameUid;
    cfg.session = "logind:test".into();
    cfg.user = "member".into();
    cfg.poll_interval = Duration::from_millis(20);
    cfg.backoff = Backoff {
        initial: Duration::from_millis(20),
        max: Duration::from_millis(200),
    };
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let agent = tokio::spawn(Agent::new(cfg, platform).run(async move {
        let _ = stop_rx.await;
    }));

    let mut service = tokio::time::timeout(WAIT, ipc.accept())
        .await
        .expect("the agent connects")
        .expect("accept");
    accept_agent(&mut service, HELLO_TIMEOUT)
        .await
        .expect("handshake");
    (service, stop_tx, agent)
}

async fn next_foreground(service: &mut Conn) -> (Option<String>, Option<String>) {
    let m = recv_until(service, |m| matches!(m, AgentMsg::Foreground { .. })).await;
    let AgentMsg::Foreground { app, title } = m else {
        unreachable!()
    };
    (app.and_then(|a| a.name), title)
}

/// Ask for a picture, and wait until it is there.
async fn capture(service: &mut Conn) {
    let ask = ServiceMsg::CaptureNow {
        reason: CaptureReason::Scheduled,
    };
    service.send(&ask).await.expect("ask for a capture");
    recv_until(service, |m| matches!(m, AgentMsg::Frames { .. })).await;
}

/// One command makes logind say "locked" while the member works. The service
/// stops believing that in the end and asks for pictures again (its
/// `lock_claim.rs`); the app and the title must come back with them.
#[test]
fn a_lock_the_service_does_not_believe_hides_no_app() {
    let (Some(server), Some(lock)) = (Xvfb::start("800x600x24"), Lock::start()) else {
        return;
    };
    let (conn, root) = server.connect();
    let window = app_window(&conn, root, b"notes\0Notes\0", Some("Shopping list"), None);
    set_active(&conn, root, window);
    let display = Display::new(Some(server.display.clone()));
    let session = X11Session::with(display.clone(), Some("c1"), lock.options());
    let platform = x11::agent_platform_with(display, session);
    let window = (Some("notes".into()), Some("Shopping list".into()));

    let rt = tokio::runtime::Runtime::new().expect("a runtime");
    rt.block_on(async {
        let (mut service, stop, agent) = start(platform).await;
        assert_eq!(next_foreground(&mut service).await, window);
        tokio::task::block_in_place(|| lock.set(true));
        assert_eq!(next_foreground(&mut service).await, (None, None));
        capture(&mut service).await;
        lock.pass(Duration::from_secs(10));
        capture(&mut service).await;
        assert_eq!(next_foreground(&mut service).await, window);
        stop.send(()).expect("the agent is running");
        agent.await.expect("no panic").expect("a clean exit");
    });
}

#[tokio::test]
async fn the_service_gets_the_x11_screen_and_the_app_in_front() {
    let Some(server) = Xvfb::start("1920x1080x24") else {
        return;
    };
    let (conn, root) = server.connect();
    // Top half one colour, bottom half another; and an app in front.
    fill(&conn, root, (0, 0, 1920, 540), rgb24(250, 240, 230));
    fill(&conn, root, (0, 540, 1920, 540), rgb24(20, 30, 40));
    let window = app_window(&conn, root, b"notes\0Notes\0", Some("Shopping list"), None);
    set_active(&conn, root, window);

    let platform = x11::agent_platform(Display::new(Some(server.display.clone())), None);
    let (mut service, stop_tx, agent) = start(platform).await;

    // X11 asks for no permission, and says so.
    let permission = recv_until(&mut service, |m| matches!(m, AgentMsg::Permission { .. })).await;
    assert_eq!(
        permission,
        AgentMsg::Permission {
            screen: WirePermissionState::NotRequired,
            accessibility: None,
        }
    );
    let foreground = recv_until(&mut service, |m| matches!(m, AgentMsg::Foreground { .. })).await;
    let AgentMsg::Foreground { app, title } = foreground else {
        unreachable!()
    };
    assert_eq!(app.expect("an app").name.as_deref(), Some("notes"));
    assert_eq!(title.as_deref(), Some("Shopping list"));

    service
        .send(&ServiceMsg::CaptureNow {
            reason: CaptureReason::Startup,
        })
        .await
        .expect("ask for a capture");
    let frames = recv_until(&mut service, |m| matches!(m, AgentMsg::Frames { .. })).await;
    let AgentMsg::Frames { frames, .. } = frames else {
        unreachable!()
    };
    assert_eq!(frames.len(), 1);
    let f = &frames[0];
    f.check().expect("a frame the service accepts");
    assert_eq!((f.width(), f.height()), (768, 432));
    assert_eq!(f.format(), WirePixelFormat::Rgba8);
    let at = |x: usize, y: usize| {
        let o = (y * 768 + x) * 4;
        [f.pixels()[o], f.pixels()[o + 1], f.pixels()[o + 2]]
    };
    assert_eq!(at(384, 100), [250, 240, 230]);
    assert_eq!(at(384, 400), [20, 30, 40]);

    stop_tx.send(()).expect("the agent is running");
    let exit = tokio::time::timeout(WAIT, agent)
        .await
        .expect("the agent stops")
        .expect("no panic")
        .expect("a clean exit");
    assert_eq!(exit, ExitReason::Stopped);
}
