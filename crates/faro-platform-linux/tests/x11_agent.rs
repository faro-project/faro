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
use faro_platform::{AgentPlatform, LockBelief};
use faro_platform_linux::atspi::{self, Addresses};
use faro_platform_linux::session::SessionFacts;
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
async fn start(
    platform: AgentPlatform,
    belief: LockBelief,
) -> (Conn, tokio::sync::oneshot::Sender<()>, Running) {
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
    let agent = tokio::spawn(
        Agent::new(cfg, platform)
            .with_lock_belief(belief)
            .run(async move {
                let _ = stop_rx.await;
            }),
    );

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

/// Wait until the agent says that nothing is in front. A look that was under
/// way when that became so may still have read the app before it, and the
/// title after: the agent tells that first, and then looks again.
async fn hidden(service: &mut Conn) {
    recv_until(service, |m| {
        let AgentMsg::Foreground { app, title } = m else {
            return false;
        };
        app.is_none() && title.is_none()
    })
    .await;
}

/// Ask for a picture. What the agent said of the front window before it,
/// last of all.
async fn named_with_a_picture(service: &mut Conn) -> Option<(Option<String>, Option<String>)> {
    let ask = ServiceMsg::CaptureNow {
        reason: CaptureReason::Scheduled,
    };
    service.send(&ask).await.expect("ask for a capture");
    let mut named = None;
    recv_until(service, |m| {
        if let AgentMsg::Foreground { app, title } = m {
            named = Some((app.clone().and_then(|a| a.name), title.clone()));
        }
        matches!(m, AgentMsg::Frames { .. })
    })
    .await;
    named
}

/// One command makes logind say "locked" while the member works. The service
/// stops believing that in the end and asks for pictures again (its
/// `lock_claim.rs`), and says so first; the app and the title must come back
/// with the first of them.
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
    let belief = LockBelief::default();
    session.facts().believed_as(belief.clone());
    let platform = x11::agent_platform_with(display, session, &Addresses::default());
    let window = (Some("notes".into()), Some("Shopping list".into()));

    let rt = tokio::runtime::Runtime::new().expect("a runtime");
    rt.block_on(async {
        let (mut service, stop, agent) = start(platform, belief).await;
        assert_eq!(next_foreground(&mut service).await, window);
        tokio::task::block_in_place(|| lock.set(true));
        hidden(&mut service).await;
        // A picture asked for as the news of the lock was on its way.
        assert_eq!(named_with_a_picture(&mut service).await, None);
        let not_believed = ServiceMsg::LockBelieved { believed: false };
        service.send(&not_believed).await.expect("say so");
        assert_eq!(named_with_a_picture(&mut service).await, Some(window));
        // Let go and taken again: still named.
        for locked in [false, true] {
            tokio::task::block_in_place(|| lock.set(locked));
            assert_eq!(named_with_a_picture(&mut service).await, None);
        }
        // It is believed again.
        let believed = ServiceMsg::LockBelieved { believed: true };
        service.send(&believed).await.expect("say so");
        hidden(&mut service).await;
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

    let belief = LockBelief::default();
    let display = Display::new(Some(server.display.clone()));
    // Started already, on a bus that isn't there: the test must not switch
    // on the accessibility of whoever runs it.
    let addresses = Addresses::default();
    addresses.start(atspi::Options {
        bus_address: Some("unix:path=/nonexistent/bus".to_owned()),
        ..atspi::Options::new(SessionFacts::default())
    });
    let platform = x11::agent_platform(display, None, belief.clone(), &addresses);
    let (mut service, stop_tx, agent) = start(platform, belief).await;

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
