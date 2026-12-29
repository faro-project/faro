//! The tool for spikes L3 and L7 (LINUX.md §18): what the agent would
//! capture in a KDE Plasma session on Wayland, through KWin's
//! `ScreenShot2`, and (`--front`) which app it would say is in front,
//! through its KWin script.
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
//!   --kwin-again SECS  how often KWin is tried while the portal is in use
//!                      (default: ten minutes, as the agent does)
//!   --front SECS       capture nothing; for this long, print the app in
//!                      front each time it changes, and the length of its
//!                      window's title, and what the agent would report
//!   --look-back SECS   with --front: what a KWin script that is kept from
//!                      running is judged by, in place of ten minutes
//!   --titles           with --front: print the title itself
//! ```
//!
//! `--front` needs no desktop file: KWin lets every program load a script.
//!
//! What to try (L3): with the desktop file and without it; every monitor,
//! at mixed scales, rotated, mirrored, one plugged in or out between
//! rounds; whether anything shows on the screen at a capture; a locked
//! screen, and one that has gone dark. Without the desktop file the first
//! round fails and the second goes to the portal, whose dialog shows.
//!
//! What to try (L7): Plasma 5.24 and 6; windows under Xwayland, Flatpak
//! and Snap apps, the panel, the desktop itself, no window; a title that
//! changes; KWin restarted (`kwin_wayland --replace`); the script unloaded
//! by hand, after which it should be back within about ten seconds:
//!
//! ```text
//! gdbus call --session --dest org.kde.KWin --object-path /Scripting \
//!   --method org.kde.kwin.Scripting.unloadScript faro-window-in-front
//! ```

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use faro_platform_linux::{kde, portal};
    match std::env::args().nth(1).as_deref() {
        Some(kde::helper::SUBCOMMAND) => return kde::helper::run(),
        Some(portal::helper::SUBCOMMAND) => return portal::helper::run(),
        _ => {}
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

    use faro_platform::{ForegroundInfo, Frame, RestoreTokens, ScreenCapture, TamperSignals};
    use faro_platform_linux::kde::script::Limits;
    use faro_platform_linux::kde::{agent_capture, front, Options, KWIN_PROGRAMS};
    use faro_platform_linux::session::{self, LogindSessionState};
    use faro_platform_linux::{integrity, portal, SessionKind};

    struct Args {
        repeat: u32,
        interval: Duration,
        bus: Option<String>,
        front: Option<Duration>,
        titles: bool,
        kwin_again: Option<Duration>,
        look_back: Option<Duration>,
    }

    fn parse_args() -> Result<Args, String> {
        let mut a = Args {
            repeat: 3,
            interval: Duration::from_secs(2),
            bus: None,
            front: None,
            titles: false,
            kwin_again: None,
            look_back: None,
        };
        let seconds = |text: String, name: &str| {
            text.parse::<f64>()
                .ok()
                .and_then(|s| Duration::try_from_secs_f64(s).ok())
                .ok_or_else(|| format!("{name} needs seconds"))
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
                "--interval" => a.interval = seconds(value("--interval")?, "--interval")?,
                "--front" => a.front = Some(seconds(value("--front")?, "--front")?),
                "--titles" => a.titles = true,
                "--kwin-again" => {
                    a.kwin_again = Some(seconds(value("--kwin-again")?, "--kwin-again")?)
                }
                "--look-back" => a.look_back = Some(seconds(value("--look-back")?, "--look-back")?),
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
        for p in frame.pixels().as_chunks::<4>().0 {
            total += 1;
            lit += u64::from(p[..3] != [0, 0, 0]);
            for (s, c) in sum.iter_mut().zip(p) {
                *s += u64::from(*c);
            }
        }
        let total = total.max(1);
        (100.0 * lit as f64 / total as f64, sum.map(|s| s / total))
    }

    /// What the agent would report, and what is over.
    fn say_tamper(tamper: &mut dyn TamperSignals) {
        for (what, signals) in [
            ("tamper", tamper.poll()),
            ("restored", tamper.poll_restored()),
        ] {
            if !signals.is_empty() {
                println!("  {what}: {signals:?}");
            }
        }
    }

    /// What the agent would say is in front, each time it changes.
    fn follow_front(args: &Args, how_long: Duration) {
        // As the agent does: no app behind a lock.
        let session = std::env::var("XDG_SESSION_ID").ok().and_then(|id| {
            LogindSessionState::start(&id, session::Options::new(session::Desktop::kwin()))
        });
        let (window, mut tamper) = front::agent_foreground(front::Options {
            bus_address: args.bus.clone(),
            facts: session.as_ref().map(|s| s.facts()).unwrap_or_default(),
            limits: args
                .look_back
                .map_or_else(Limits::default, |window| Limits {
                    window,
                    unknown: window / 5,
                    ..Limits::default()
                }),
            ..front::Options::default()
        });
        let started = Instant::now();
        let mut last = None;
        let mut polled = started;
        while started.elapsed() < how_long {
            let now = (window.active_app(), window.window_title(), window.pid());
            if last.as_ref() != Some(&now) {
                let at = started.elapsed().as_secs_f64();
                let (app, title, pid) = &now;
                match app {
                    Some(app) => println!(
                        "{at:7.2} s: app {} ({}), process {}, title of {} characters",
                        app.id,
                        app.name.as_deref().unwrap_or("no name"),
                        pid.map_or("unknown".to_owned(), |p| p.to_string()),
                        title.as_ref().map_or(0, |t| t.chars().count()),
                    ),
                    None => println!("{at:7.2} s: no app in front, or KWin's script is silent"),
                }
                if args.titles {
                    println!("           title: {}", title.as_deref().unwrap_or("(none)"));
                }
                last = Some(now);
            }
            // As often as the agent does.
            if polled.elapsed() >= Duration::from_secs(2) {
                polled = Instant::now();
                say_tamper(&mut tamper);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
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
        if let Some(how_long) = args.front {
            follow_front(&args, how_long);
            return Ok(());
        }
        let mut options = Options::default();
        options.helper.bus_address.clone_from(&args.bus);
        options.bus_address.clone_from(&args.bus);
        // The desktop file this probe needs names the probe.
        options.files.program = std::env::current_exe().map_err(|e| e.to_string())?;
        if let Some(every) = args.kwin_again {
            options.kwin_again_every = every;
        }
        let bus = args.bus.clone();
        options.portal = Box::new(move || portal::Options {
            bus_address: bus.clone(),
            outputs: portal::Outputs::Kwin(KWIN_PROGRAMS.iter().map(Into::into).collect()),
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
            say_tamper(&mut tamper);
        }
        Ok(())
    }
}
