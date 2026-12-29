//! A stand-in for the service, to try the real agent in a desktop by hand
//! (rigs/lib-agent.sh, docs/DEVELOPMENT.md "The rigs").
//!
//! It listens at `$STANDIN_DIR/agent.sock`, takes the first agent of its own
//! user, asks for a capture every two seconds, `$STANDIN_ROUNDS` times (8),
//! and prints what comes back: each frame's size and average colour, never
//! its pixels. The agent must be a `dev` build started with
//! `--trust-same-uid-service`. It keeps the screen share's token in
//! `$STANDIN_DIR/token` as the service would, so a second run restores the
//! share. Titles are printed: use it with windows of your own making.

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use faro_ipc::{accept_agent, AgentMsg, AllowSameUser, CaptureReason, IpcServer, ServiceMsg};
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::Duration;

    let dir = std::path::PathBuf::from(std::env::var_os("STANDIN_DIR").ok_or("set STANDIN_DIR")?);
    let rounds: u32 = match std::env::var("STANDIN_ROUNDS") {
        Ok(n) => n.parse()?,
        Err(_) => 8,
    };
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let (socket, kept) = (dir.join("agent.sock"), dir.join("token"));
    let _ = std::fs::remove_file(&socket);
    let token = std::fs::read_to_string(&kept)
        .ok()
        .filter(|t| !t.is_empty());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let ipc = IpcServer::bind(&socket, AllowSameUser)?;
        println!("standin: listening; token held: {}", token.is_some());
        let mut agent = ipc.accept().await?;
        accept_agent(&mut agent, faro_ipc::HELLO_TIMEOUT).await?;
        println!("standin: agent connected");
        agent.send(&ServiceMsg::ScreenCastToken { token }).await?;
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        let mut asked = 0;
        loop {
            let msg = tokio::select! {
                _ = tick.tick() => {
                    if asked == rounds {
                        break;
                    }
                    asked += 1;
                    let reason = CaptureReason::Startup;
                    agent.send(&ServiceMsg::CaptureNow { reason }).await?;
                    continue;
                }
                m = agent.recv_timeout(Duration::from_secs(60), "agent message") => m?,
            };
            match msg {
                AgentMsg::Frames { frames, .. } => {
                    for f in &frames {
                        f.check()?;
                        let n = (f.pixels().len() / 4).max(1) as u64;
                        let mut sum = [0u64; 3];
                        for p in f.pixels().as_chunks::<4>().0 {
                            for (s, v) in sum.iter_mut().zip(p) {
                                *s += u64::from(*v);
                            }
                        }
                        let (w, h, on) = (f.width(), f.height(), f.display_id());
                        let average = sum.map(|s| s / n);
                        println!("standin: frame {w}x{h} display {on:#x} average {average:?}");
                    }
                }
                AgentMsg::ScreenCastToken { token } => {
                    println!("standin: the agent sent a token: {}", token.is_some());
                    match token {
                        Some(t) => std::fs::write(&kept, t)?,
                        None => drop(std::fs::remove_file(&kept)),
                    }
                }
                AgentMsg::CaptureFailed { reason } => println!("standin: capture failed: {reason}"),
                AgentMsg::Permission { screen, .. } => println!("standin: permission {screen:?}"),
                AgentMsg::Tamper(t) => println!("standin: tamper {t:?}"),
                AgentMsg::Restored(t) => println!("standin: over {t:?}"),
                AgentMsg::Foreground { app, title } => {
                    println!("standin: in front: {app:?}, title {title:?}");
                }
                AgentMsg::SessionChanged(c) => println!("standin: session changed: {c:?}"),
                AgentMsg::Session {
                    locked,
                    display_asleep,
                    ..
                } => println!("standin: session locked={locked} display_asleep={display_asleep}"),
                other => println!("standin: {}", other.kind()),
            }
        }
        println!("standin: done");
        Ok(())
    })
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("standin_service only runs on Linux");
}
