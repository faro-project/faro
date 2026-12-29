//! Spike L14's tool (LINUX.md §18): what the agent would see in an X11
//! session, on a real desktop.
//!
//! Prints, for each round: the frames a capture gives (which monitor, the
//! size after downscaling, how long the capture took, how much of the
//! picture isn't black), whether shared memory was used, the app in front,
//! the idle time, and whether the display is off. It **never writes pixels
//! anywhere**: frames are measured and dropped, which wipes them. The
//! window's title is printed only with `--titles`.
//!
//! ```text
//! cargo run -p faro-platform-linux --example x11_probe -- [options]
//!   --display NAME     the X display (default: $DISPLAY)
//!   --repeat N         rounds (default 1)
//!   --interval SECS    seconds between rounds (default 2)
//!   --no-shm           capture with plain GetImage, as on a remote display
//!   --titles           also print the window title in front
//!   --lock-not-believed   as when the service doesn't believe a lock
//! ```
//!
//! What to try (L14): two monitors at different scales; NVIDIA's own
//! driver; GNOME on Xorg, KDE's X11 session and Xfce for the app in front;
//! `xset dpms force off` for the display; a locked screen; unplugging a
//! monitor between rounds. Run it in a Wayland session too: it should
//! refuse, saying the display is Xwayland.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(e) = probe::run() {
        eprintln!("x11_probe: {e}");
        std::process::exit(2);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("x11_probe only runs on Linux");
}

#[cfg(target_os = "linux")]
mod probe {
    use std::time::{Duration, Instant};

    use faro_platform::{ForegroundInfo, LockBelief, ScreenCapture, SessionState, TamperSignals};
    use faro_platform_linux::x11::{Display, X11Capture, X11Foreground, X11Session, X11Tamper};
    use faro_platform_linux::SessionKind;

    struct Args {
        display: Option<String>,
        repeat: u32,
        interval: Duration,
        shm: bool,
        titles: bool,
        believe: bool,
    }

    fn parse_args() -> Result<Args, String> {
        let mut a = Args {
            display: None,
            repeat: 1,
            interval: Duration::from_secs(2),
            shm: true,
            titles: false,
            believe: true,
        };
        let mut it = std::env::args().skip(1);
        while let Some(flag) = it.next() {
            let mut value = |name: &str| it.next().ok_or_else(|| format!("{name} needs a value"));
            match flag.as_str() {
                "--display" => a.display = Some(value("--display")?),
                "--repeat" => {
                    a.repeat = value("--repeat")?
                        .parse()
                        .map_err(|_| "--repeat needs a number".to_owned())?
                }
                "--interval" => {
                    let secs: f64 = value("--interval")?
                        .parse()
                        .map_err(|_| "--interval needs seconds".to_owned())?;
                    a.interval = Duration::try_from_secs_f64(secs)
                        .map_err(|_| "--interval needs seconds".to_owned())?;
                }
                "--no-shm" => a.shm = false,
                "--titles" => a.titles = true,
                "--lock-not-believed" => a.believe = false,
                other => return Err(format!("unknown option {other}")),
            }
        }
        Ok(a)
    }

    /// The share of a frame's pixels that aren't black: a capture that
    /// "worked" but shows nothing reads 0%.
    fn lit(frame: &faro_platform::Frame) -> f64 {
        let px = frame.pixels().as_chunks::<4>().0;
        let total = px.len().max(1);
        let lit = px
            .iter()
            .filter(|p| p[0] != 0 || p[1] != 0 || p[2] != 0)
            .count();
        100.0 * lit as f64 / total as f64
    }

    pub fn run() -> Result<(), String> {
        let args = parse_args()?;
        match SessionKind::from_env() {
            Some(k) => println!(
                "session: {k} (the agent would use {:?})",
                k.capture_backend()
            ),
            None => println!("session: no XDG_SESSION_TYPE in the environment"),
        }
        let display = Display::new(args.display.clone());
        let health = faro_platform::DisplayHealth::default();
        let mut capture = X11Capture::new(display.clone()).with_health(health.clone());
        if !args.shm {
            capture = capture.without_shared_memory();
        }
        let logind = std::env::var("XDG_SESSION_ID").ok();
        let mut session = X11Session::new(display.clone(), logind.as_deref());
        // In the agent, the service says this.
        let belief = LockBelief::default();
        belief.service_said(args.believe);
        session.facts().believed_as(belief);
        let foreground = X11Foreground::new(display).with_facts(session.facts());
        let mut tamper = X11Tamper::new(health);

        for round in 0..args.repeat {
            if round > 0 {
                std::thread::sleep(args.interval);
            }
            println!("round {}:", round + 1);
            let started = Instant::now();
            match capture.capture_all_displays() {
                Ok(frames) => {
                    println!(
                        "  capture: {} frame(s) in {:.1} ms, shared memory: {}",
                        frames.len(),
                        started.elapsed().as_secs_f64() * 1000.0,
                        capture.used_shared_memory()
                    );
                    for f in &frames {
                        println!(
                            "    display {:#x}: {}x{}, {:.0}% not black",
                            f.display_id(),
                            f.width(),
                            f.height(),
                            lit(f)
                        );
                    }
                }
                Err(e) => println!("  capture FAILED: {e}"),
            }
            match foreground.active_app() {
                Some(app) => println!(
                    "  in front: {} ({})",
                    app.id,
                    app.name.as_deref().unwrap_or("no name")
                ),
                None => println!("  in front: nothing reported"),
            }
            if args.titles {
                println!("  title: {:?}", foreground.window_title());
            }
            println!(
                "  idle: {} s, locked: {}, display off: {}",
                session.idle_secs(),
                session.is_locked(),
                session.display_asleep()
            );
            let changes = session.poll_changes();
            if !changes.is_empty() {
                println!("  session changes: {changes:?}");
            }
            let signals = tamper.poll();
            if !signals.is_empty() {
                println!("  tamper: {signals:?}");
            }
        }
        Ok(())
    }
}
