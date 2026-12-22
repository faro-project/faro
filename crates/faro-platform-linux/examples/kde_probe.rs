//! The tool for spike L3 (LINUX.md §18): what the agent would capture in
//! a KDE Plasma session on Wayland, through KWin's `ScreenShot2`.
//!
//! It does what the agent does: hides its process as the agent does,
//! starts itself again as the capture helper for each picture, and goes
//! over to the screen-cast portal when KWin can't be asked. For each
//! round it prints the frames (which screen, the size after downscaling,
//! how much of the picture isn't black and its average colour), how long
//! the capture took, and whether it came from KWin or the portal. It
//! **never writes pixels anywhere**: frames are measured and dropped,
//! which wipes them.
//!
//! KWin allows only a program that an installed desktop file names. For
//! this probe, as root, with the path it was built at:
//!
//! ```text
//! cat > /usr/share/applications/faro-kde-probe.desktop <<END
//! [Desktop Entry]
//! Type=Application
//! Name=Faro KDE probe
//! Exec=/path/to/faro/target/debug/examples/kde_probe
//! NoDisplay=true
//! X-KDE-DBUS-Restricted-Interfaces=org.kde.KWin.ScreenShot2
//! END
//! ```
//!
//! Remove it when done: any program in the session can then use the probe
//! to see the screen.
//!
//! ```text
//! cargo run -p faro-platform-linux --example kde_probe -- [options]
//!   --repeat N         rounds (default 3)
//!   --interval SECS    seconds between rounds (default 2)
//!   --bus ADDRESS      a session bus other than the session's own
//! ```
//!
//! What to try (L3): with the desktop file and without it; every monitor,
//! at mixed scales, rotated, mirrored, one plugged in or out between
//! rounds; whether anything shows on the screen at a capture; a locked
//! screen, and one that has gone dark. Without the desktop file the first
//! round fails and the second goes to the portal, which on Ubuntu 24.04
//! refuses an ordinary user's agent, and so this probe (LINUX.md §19).

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use faro_platform_linux::kde::helper;
    if std::env::args().nth(1).as_deref() == Some(helper::SUBCOMMAND) {
        return helper::run();
    }
    match probe::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kde_probe: {e}");
            std::process::ExitCode::from(2)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("kde_probe only runs on Linux");
}

#[cfg(target_os = "linux")]
mod probe {
    use std::time::{Duration, Instant};

    use faro_platform::{Frame, RestoreTokens, ScreenCapture, TamperSignals};
    use faro_platform_linux::kde::{agent_capture, Options};
    use faro_platform_linux::{integrity, portal, SessionKind};

    struct Args {
        repeat: u32,
        interval: Duration,
        bus: Option<String>,
    }

    fn parse_args() -> Result<Args, String> {
        let mut a = Args {
            repeat: 3,
            interval: Duration::from_secs(2),
            bus: None,
        };
        let mut it = std::env::args().skip(1);
        while let Some(flag) = it.next() {
            let mut value = |name: &str| it.next().ok_or_else(|| format!("{name} needs a value"));
            match flag.as_str() {
                "--repeat" => {
                    a.repeat = value("--repeat")?
                        .parse()
                        .map_err(|_| "--repeat needs a number".to_owned())?
                }
                "--interval" => {
                    a.interval = value("--interval")?
                        .parse::<f64>()
                        .ok()
                        .and_then(|s| Duration::try_from_secs_f64(s).ok())
                        .ok_or("--interval needs seconds")?
                }
                "--bus" => a.bus = Some(value("--bus")?),
                other => return Err(format!("unknown option {other}")),
            }
        }
        Ok(a)
    }

    /// The share of a frame's pixels that aren't black, and its average
    /// colour: enough to tell a real picture from an empty one.
    fn measure(frame: &Frame) -> (f64, [u64; 3]) {
        let (mut lit, mut total, mut sum) = (0u64, 0u64, [0u64; 3]);
        for p in frame.pixels().chunks_exact(4) {
            total += 1;
            lit += u64::from(p[..3] != [0, 0, 0]);
            for (s, c) in sum.iter_mut().zip(p) {
                *s += u64::from(*c);
            }
        }
        let total = total.max(1);
        (100.0 * lit as f64 / total as f64, sum.map(|s| s / total))
    }

    pub fn run() -> Result<(), String> {
        let args = parse_args()?;
        integrity::forbid_dumping().map_err(|e| format!("hiding this process: {e}"))?;
        match SessionKind::from_env() {
            Some(k) => println!(
                "session: {k} (the agent would use {:?})",
                k.capture_backend()
            ),
            None => println!("session: no XDG_SESSION_TYPE in the environment"),
        }
        let mut options = Options::default();
        options.helper.bus_address.clone_from(&args.bus);
        options.bus_address.clone_from(&args.bus);
        let bus = args.bus.clone();
        options.portal = Box::new(move || portal::Options {
            bus_address: bus.clone(),
            ..portal::Options::default()
        });
        let tokens = RestoreTokens::new();
        // Nothing is kept between runs: the portal's dialog comes each time.
        tokens.service_said(None);
        let (mut capture, mut tamper) = agent_capture(tokens, options);

        for round in 0..args.repeat {
            if round > 0 {
                std::thread::sleep(args.interval);
            }
            println!("round {}:", round + 1);
            let started = Instant::now();
            let result = capture.capture_all_displays();
            let took = started.elapsed().as_secs_f64() * 1000.0;
            let from = if capture.uses_portal() {
                "the portal"
            } else {
                "KWin"
            };
            match result {
                Ok(frames) => {
                    println!(
                        "  capture: {} frame(s) from {from} in {took:.1} ms",
                        frames.len()
                    );
                    for f in &frames {
                        let (lit, [r, g, b]) = measure(f);
                        println!(
                            "    display {:#010x}: {}x{}, {lit:.0}% not black, average colour rgb({r}, {g}, {b})",
                            f.display_id(),
                            f.width(),
                            f.height(),
                        );
                    }
                }
                Err(e) => println!("  capture FAILED after {took:.1} ms (asking {from}): {e}"),
            }
            println!("  permission: {:?}", capture.permission_state());
            let signals = tamper.poll();
            if !signals.is_empty() {
                println!("  tamper: {signals:?}");
            }
        }
        Ok(())
    }
}
