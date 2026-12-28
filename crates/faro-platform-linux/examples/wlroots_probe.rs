//! What the agent would see in a sway session, or on any other Wayland
//! desktop that is neither GNOME nor KDE (LINUX.md §6.4): the screens, the
//! app in front, whether the session is idle and its screens dark.
//!
//! It is put together as the agent is, from the session type and desktop in
//! its environment, and hides its process as the agent does. For each round
//! it prints the frames (which screen, the size after downscaling, how much
//! isn't black, and the average colour of each quarter, which tells a
//! picture that lies on its side), then what the session says. It **never
//! writes pixels anywhere**: frames are measured and dropped, which wipes
//! them.
//!
//! ```text
//! cargo run -p faro-platform-linux --example wlroots_probe -- [options]
//!   --repeat N         rounds (default 3)
//!   --interval SECS    seconds between rounds (default 2)
//!   --front SECS       capture nothing; for this long, print the app in front
//!                      each time it changes, and the length of its window's
//!                      title
//!   --titles           with --front: the title too
//!   --sites            with --front: the address of a browser in front. This
//!                      switches the session's accessibility on.
//! ```
//!
//! What to try: sway on a real computer; screens at mixed scales, one on its
//! side, one switched off (`swaymsg output NAME power off`) and on again with
//! nothing moving on it, which must bring its picture back; one plugged in or
//! out; a locked screen (`swaylock`), which logind mostly isn't told of;
//! Hyprland, COSMIC, niri and river, where nobody has run this yet: which way
//! it takes is in the log (`RUST_LOG`-like: always on here), and where that is
//! the portal, that desktop's own dialog shows.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use faro_platform_linux::portal;
    if std::env::args().nth(1).as_deref() == Some(portal::helper::SUBCOMMAND) {
        return portal::helper::run();
    }
    match probe::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wlroots_probe: {e}");
            std::process::ExitCode::from(2)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("wlroots_probe only runs on Linux");
}

#[cfg(target_os = "linux")]
#[path = "measure/mod.rs"]
mod measure;

#[cfg(target_os = "linux")]
mod probe {
    use crate::measure::measure;
    use std::time::{Duration, Instant};

    use faro_platform::{AgentPlatform, LockBelief, RestoreTokens};
    use faro_platform_linux::{atspi, integrity, LinuxPlatform, SessionKind};

    struct Args {
        repeat: u32,
        interval: Duration,
        front: Option<Duration>,
        titles: bool,
        sites: bool,
    }

    fn parse_args() -> Result<Args, String> {
        let mut a = Args {
            repeat: 3,
            interval: Duration::from_secs(2),
            front: None,
            titles: false,
            sites: false,
        };
        let mut it = std::env::args().skip(1);
        while let Some(flag) = it.next() {
            let mut seconds = || {
                let text = it.next().unwrap_or_default();
                let s = text.parse().ok();
                s.and_then(|s| Duration::try_from_secs_f64(s).ok())
                    .ok_or_else(|| format!("{flag} needs seconds"))
            };
            match flag.as_str() {
                "--repeat" => {
                    let n = it.next().and_then(|n| n.parse().ok());
                    a.repeat = n.ok_or("--repeat needs a number")?;
                }
                "--interval" => a.interval = seconds()?,
                "--front" => a.front = Some(seconds()?),
                "--titles" => a.titles = true,
                "--sites" => a.sites = true,
                other => return Err(format!("unknown option {other}")),
            }
        }
        Ok(a)
    }

    fn follow_front(p: &AgentPlatform, args: &Args, how_long: Duration) {
        let started = Instant::now();
        let mut last = None;
        while started.elapsed() < how_long {
            let app = p.foreground.active_app();
            let title = p.foreground.window_title();
            let site = args.sites.then(|| p.foreground.browser()?.url).flatten();
            let now = (app, title, site);
            if last.as_ref() != Some(&now) {
                let at = started.elapsed().as_secs_f64();
                let (app, title, site) = &now;
                match app {
                    Some(app) => println!(
                        "{at:7.2} s: app {} ({}), title of {} characters",
                        app.id,
                        app.name.as_deref().unwrap_or("no name"),
                        title.as_ref().map_or(0, |t| t.chars().count()),
                    ),
                    None => println!("{at:7.2} s: no app in front"),
                }
                if args.titles {
                    println!("           title: {}", title.as_deref().unwrap_or("(none)"));
                }
                if let Some(site) = site {
                    println!("           site: {site}");
                }
                last = Some(now);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn run() -> Result<(), String> {
        let args = parse_args()?;
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_max_level(tracing::Level::DEBUG)
            .init();
        integrity::forbid_dumping().map_err(|e| format!("hiding this process: {e}"))?;
        let kind = SessionKind::from_env().ok_or("no XDG_SESSION_TYPE in the environment")?;
        println!("session: {kind} ({:?})", kind.capture_backend());
        let tokens = RestoreTokens::new();
        // Nothing is kept between runs: a portal's dialog comes each time.
        tokens.service_said(None);
        let addresses = atspi::Addresses::default();
        let belief = LockBelief::default();
        let mut p = LinuxPlatform::agent_platform(Some(&kind), &tokens, &belief, &addresses);
        if let Some(how_long) = args.front {
            follow_front(&p, &args, how_long);
            return Ok(());
        }
        for round in 0..args.repeat {
            if round > 0 {
                std::thread::sleep(args.interval);
            }
            println!("round {}:", round + 1);
            let started = Instant::now();
            let result = p.capture.capture_all_displays();
            let took = started.elapsed().as_secs_f64() * 1000.0;
            match result {
                Ok(frames) => {
                    println!("  capture: {} frame(s) in {took:.1} ms", frames.len());
                    for f in &frames {
                        let (lit, quarters) = measure(f);
                        println!(
                            "    display {:#010x}: {}x{}, {lit:.0}% not black, quarters {quarters:?}",
                            f.display_id(),
                            f.width(),
                            f.height(),
                        );
                    }
                }
                Err(e) => println!("  capture FAILED after {took:.1} ms: {e}"),
            }
            println!(
                "  idle {} s, display off: {}, locked: {}, permission: {:?}",
                p.session.idle_secs(),
                p.session.display_asleep(),
                p.session.is_locked(),
                p.capture.permission_state()
            );
            for (what, signals) in [
                ("tamper", p.tamper.poll()),
                ("restored", p.tamper.poll_restored()),
            ] {
                if !signals.is_empty() {
                    println!("  {what}: {signals:?}");
                }
            }
        }
        Ok(())
    }
}
