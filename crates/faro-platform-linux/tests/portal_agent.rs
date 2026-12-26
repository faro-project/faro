//! The agent's real loop in a portal session: `faro_agent::Agent` with the
//! screen-cast backend, its real helper process with the real portal
//! client, and the real PipeWire
//! reader. Only the desktop is stood in for: a portal on a private session
//! bus that answers as GNOME's does, and a monitor stream on a private
//! PipeWire. What a stand-in service on a `faro-ipc` socket would get is
//! checked: a failed capture while the dialog waits, the restore token
//! once the person shares, the permission, the monitor's picture, and the
//! app in front with its title (from a stand-in for GNOME Shell with
//! Faro's extension).
//!
//! The service that starts the agent and keeps the token is not part of
//! this (`faro-service` tests its side); nor is a real desktop.
#![cfg(target_os = "linux")]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use common::dbus::{portal_helper, Bus, Dialog, FakePortal};
use common::pw::{Daemon, Picture};
use common::shell::FakeShell;
use faro_agent::{Agent, AgentConfig, Backoff, ExitReason, ServiceTrust};
use faro_ipc::{
    accept_agent, AgentMsg, AllowSameUser, CaptureReason, IpcServer, ServiceConnection, ServiceMsg,
    WirePermissionState, WirePixelFormat, HELLO_TIMEOUT,
};
use faro_platform::{AgentPlatform, RestoreTokens, TamperSignal};
use faro_platform_linux::gnome::{agent_foreground, Options as GnomeOptions};
use faro_platform_linux::pipewire::Reader;
use faro_platform_linux::portal::rules::LostAfter;
use faro_platform_linux::portal::{agent_capture, FrameReader, Options};
use faro_platform_linux::unavailable::NoSession;

/// Not a test: what the backend starts to talk to the portal.
#[test]
#[ignore = "the screen-share helper's process"]
fn portal_share_helper() {
    let _ = faro_platform_linux::portal::helper::run();
}

const WAIT: Duration = Duration::from_secs(15);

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

async fn capture(service: &mut Conn) {
    service
        .send(&ServiceMsg::CaptureNow {
            reason: CaptureReason::Startup,
        })
        .await
        .expect("ask for a capture");
}

#[test]
fn the_service_gets_the_token_and_the_shared_screen() {
    let Some(bus) = Bus::start() else { return };
    let Some(pipewire) = Daemon::start() else {
        return;
    };
    // A 1600x900 monitor: light on top, dark below.
    let monitor = common::pw::Monitor::start(
        &pipewire,
        Picture::bgrx(1600, 900),
        Box::new(|_, y| {
            if y < 450 {
                [230, 240, 250, 0]
            } else {
                [40, 30, 20, 0]
            }
        }),
    );
    let portal = FakePortal::start(
        &bus,
        &[common::dbus::Monitor {
            node: monitor.node,
            position: (0, 0),
            size: (1600, 900),
        }],
    );
    // The dialog waits for the test, as it would for a person.
    portal.with(|s| s.dialog = Dialog::Wait);

    // The stand-ins have runtimes of their own, so the agent's is made
    // here and not by `#[tokio::test]`.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    // GNOME Shell with Faro's extension on, and a window in front.
    let shell = FakeShell::start(&bus, true, true);
    shell.focus("org.gnome.TextEditor", "Text Editor", "Draft", 0);
    runtime.block_on(agent_and_service(&bus, &pipewire, &portal, &shell));
    assert_eq!(portal.with(|s| s.closed), 1, "the share is closed");
}

async fn agent_and_service(bus: &Bus, pipewire: &Daemon, portal: &FakePortal, shell: &FakeShell) {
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
    let tokens = RestoreTokens::new();
    let (screen, tamper) = agent_capture(
        tokens.clone(),
        Options {
            bus_address: Some(bus.address.clone()),
            helper: portal_helper(),
            // The stand-in portal has no PipeWire of its own to hand
            // over: the reader connects to the test's.
            reader: Box::new({
                let remote = std::sync::Mutex::new(Vec::new());
                let first = pipewire.connect();
                remote.lock().unwrap().push(first);
                move |_from_portal, nodes| {
                    let fd = remote.lock().unwrap().pop().ok_or("one share only")?;
                    Reader::open(fd, nodes).map(|r| Box::new(r) as Box<dyn FrameReader>)
                }
            }),
            lost_after: LostAfter {
                unchanged: Duration::from_millis(300),
                ..LostAfter::default()
            },
            ..Options::default()
        },
    );
    let (front, _extension_off) = agent_foreground(GnomeOptions {
        bus_address: Some(bus.address.clone()),
        shell_programs: vec![std::env::current_exe().expect("this program")],
        ..GnomeOptions::default()
    });
    let platform = AgentPlatform {
        capture: Box::new(screen),
        foreground: Box::new(front),
        session: Box::new(NoSession),
        tamper: Box::new(tamper),
    };
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let agent = tokio::spawn(
        Agent::new(cfg, platform)
            .with_screen_cast_tokens(tokens)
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

    // The service holds a token from an earlier login, which the desktop
    // no longer honours: the dialog comes back.
    service
        .send(&ServiceMsg::ScreenCastToken {
            token: Some("from-before-the-update".into()),
        })
        .await
        .expect("say which token is held");
    tokio::task::block_in_place(|| portal.wait_for_dialog());
    assert_eq!(
        portal.with(|s| s.selected[0].restore_token.clone()),
        Some("from-before-the-update".to_owned())
    );

    // While it waits: the lost token is reported, and a capture fails
    // without being called a denied permission.
    let lost = recv_until(&mut service, |m| matches!(m, AgentMsg::Tamper(_))).await;
    assert_eq!(lost, AgentMsg::Tamper(TamperSignal::WaylandTokenLost));
    capture(&mut service).await;
    let failed = recv_until(&mut service, |m| {
        matches!(m, AgentMsg::CaptureFailed { .. } | AgentMsg::Frames { .. })
    })
    .await;
    let AgentMsg::CaptureFailed { reason } = failed else {
        panic!("a capture worked before the screen was shared");
    };
    assert!(!reason.contains("permission denied"), "{reason}");

    // The person shares. The service hears the new token and that the
    // permission is granted, in whichever order.
    tokio::task::block_in_place(|| portal.answer(true));
    let (mut token, mut granted) = (None, false);
    while token.is_none() || !granted {
        match recv_until(&mut service, |m| {
            matches!(
                m,
                AgentMsg::ScreenCastToken { .. } | AgentMsg::Permission { .. }
            )
        })
        .await
        {
            AgentMsg::ScreenCastToken { token: t } => token = Some(t),
            AgentMsg::Permission { screen, .. } => {
                assert_ne!(screen, WirePermissionState::Denied);
                granted |= screen == WirePermissionState::Granted;
            }
            _ => unreachable!(),
        }
    }
    assert_eq!(token, Some(Some("token-1".to_owned())));

    // Captures work from here on. (The first may come a moment before
    // the stream's first picture.)
    let deadline = tokio::time::Instant::now() + WAIT;
    let frames = loop {
        capture(&mut service).await;
        let got = recv_until(&mut service, |m| {
            matches!(m, AgentMsg::CaptureFailed { .. } | AgentMsg::Frames { .. })
        })
        .await;
        if let AgentMsg::Frames { frames, .. } = got {
            break frames;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no capture: {got:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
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

    // Another window comes to the front: the service hears which app,
    // and its title.
    tokio::task::block_in_place(|| shell.focus("zenity", "", "Shopping list", 0));
    let front = recv_until(
        &mut service,
        |m| matches!(m, AgentMsg::Foreground { title: Some(t), .. } if t == "Shopping list"),
    )
    .await;
    let AgentMsg::Foreground { app, .. } = front else {
        unreachable!()
    };
    assert_eq!(app.expect("an app").id, "zenity");

    stop_tx.send(()).expect("the agent is running");
    let exit = tokio::time::timeout(WAIT, agent)
        .await
        .expect("the agent stops")
        .expect("no panic")
        .expect("a clean exit");
    assert_eq!(exit, ExitReason::Stopped);
}
