//! The tool for spikes L1, L4 and L15 (LINUX.md §18): what the agent
//! would see through the screen-cast portal, on a real Wayland desktop.
//!
//! It shares the screen exactly as the agent does (every monitor, no
//! pointer, remembered; hidden from the member's other programs, with the
//! conversation with the portal in a helper process), keeps the share open, and prints for each round
//! the frames a capture gives (which monitor, the size after downscaling,
//! how long the capture took, how much of the picture isn't black and its
//! average colour), the permission state, and the tamper signals. It
//! **never writes pixels anywhere**: frames are measured and dropped,
//! which wipes them.
//!
//! The service keeps the restore token for the agent; here a file does
//! (`--token-file`), so a second run shows whether the desktop restores
//! the share without asking. The token is never printed. Whoever has it
//! can be shown the screen without the dialog, so the file is made
//! readable by its owner only: delete it when done.
//!
//! ```text
//! cargo run -p faro-platform-linux --example portal_probe -- [options]
//!   --token-file PATH  keep the restore token here between runs
//!   --repeat N         rounds (default 3)
//!   --interval SECS    seconds between rounds (default 2)
//!   --wait SECS        how long to wait for the dialog to be answered
//!                      (default 120)
//!   --bus ADDRESS      a session bus other than the session's own
//! ```
//!
//! What to try:
//! * **L1.** Run it, share, run it again: no dialog the second time? Then
//!   again after logging out and in, after a reboot, after docking or
//!   plugging in a monitor, after a desktop update. A dialog that comes
//!   back prints `tamper: [WaylandTokenLost]`. The probe doesn't know of
//!   a lock: locking the screen while it runs loses GNOME's approval
//!   (`rigs/gnome-share.sh` tries the agent, which waits).
//! * **L4.** Leave it running (`--repeat 600 --interval 60`) and watch the
//!   desktop's "screen is being shared" indicator and this process's CPU
//!   and memory. Press Stop in the indicator: the share should come back
//!   by itself within seconds, with no dialog.
//! * **L15.** Mixed scales, a rotated monitor, HDR, a monitor left out of
//!   the dialog (nothing here notices that one yet).
//! * Decline the dialog: `permission: Denied`, and the capture fails with
//!   "permission denied: screen_cast".

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use faro_platform_linux::portal::helper;
    if std::env::args().nth(1).as_deref() == Some(helper::SUBCOMMAND) {
        return helper::run();
    }
    match probe::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("portal_probe: {e}");
            std::process::ExitCode::from(2)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("portal_probe only runs on Linux");
}

#[cfg(target_os = "linux")]
mod probe {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use faro_platform::{PermissionState, RestoreTokens, ScreenCapture, TamperSignals};
    use faro_platform_linux::portal::{agent_capture, Options};
    use faro_platform_linux::{integrity, SessionKind};

    struct Args {
        token_file: Option<PathBuf>,
        repeat: u32,
        interval: Duration,
        wait: Duration,
        bus: Option<String>,
    }

    fn seconds(name: &str, value: &str) -> Result<Duration, String> {
        value
            .parse::<f64>()
            .ok()
            .and_then(|s| Duration::try_from_secs_f64(s).ok())
            .ok_or_else(|| format!("{name} needs seconds"))
    }

    fn parse_args() -> Result<Args, String> {
        let mut a = Args {
            token_file: None,
            repeat: 3,
            interval: Duration::from_secs(2),
            wait: Duration::from_secs(120),
            bus: None,
        };
        let mut it = std::env::args().skip(1);
        while let Some(flag) = it.next() {
            let mut value = |name: &str| it.next().ok_or_else(|| format!("{name} needs a value"));
            match flag.as_str() {
                "--token-file" => a.token_file = Some(value("--token-file")?.into()),
                "--repeat" => {
                    a.repeat = value("--repeat")?
                        .parse()
                        .map_err(|_| "--repeat needs a number".to_owned())?
                }
                "--interval" => a.interval = seconds("--interval", &value("--interval")?)?,
                "--wait" => a.wait = seconds("--wait", &value("--wait")?)?,
                "--bus" => a.bus = Some(value("--bus")?),
                other => return Err(format!("unknown option {other}")),
            }
        }
        Ok(a)
    }

    /// The share of a frame's pixels that aren't black, and its average
    /// colour: enough to tell a real picture from an empty one.
    fn measure(frame: &faro_platform::Frame) -> (f64, [u8; 3]) {
        let mut lit = 0u64;
        let mut sum = [0u64; 3];
        let mut total = 0u64;
        for p in frame.pixels().chunks_exact(4) {
            total += 1;
            if p[0] != 0 || p[1] != 0 || p[2] != 0 {
                lit += 1;
            }
            for (s, c) in sum.iter_mut().zip(p) {
                *s += u64::from(*c);
            }
        }
        let total = total.max(1);
        (
            100.0 * lit as f64 / total as f64,
            sum.map(|s| (s / total) as u8),
        )
    }

    fn read_token(path: &PathBuf) -> Option<String> {
        let text = std::fs::read_to_string(path).ok()?;
        let token = text.trim();
        (!token.is_empty()).then(|| token.to_owned())
    }

    fn keep_token(path: &PathBuf, token: Option<&str>) -> std::io::Result<()> {
        match token {
            None => match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
            Some(t) => {
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(path)?;
                file.write_all(t.as_bytes())
            }
        }
    }

    /// Print what the backend left to tell: a new token, signals.
    fn report(
        tokens: &RestoreTokens,
        tamper: &mut impl TamperSignals,
        token_file: Option<&PathBuf>,
    ) {
        if let Some(change) = tokens.take_outgoing() {
            match (&change, token_file) {
                (Some(_), Some(path)) => {
                    println!("  a new restore token (kept in {})", path.display())
                }
                (Some(_), None) => println!("  a new restore token (not kept: no --token-file)"),
                (None, _) => println!("  no restore token: the desktop will ask again next time"),
            }
            if let Some(path) = token_file {
                if let Err(e) = keep_token(path, change.as_deref()) {
                    println!("  could not write {}: {e}", path.display());
                }
            }
        }
        let signals = tamper.poll();
        if !signals.is_empty() {
            println!("  tamper: {signals:?}");
        }
    }

    pub fn run() -> Result<(), String> {
        let args = parse_args()?;
        // As the agent does first: an ordinary user's portal sees a hidden
        // process differently (LINUX.md §6.5).
        integrity::forbid_dumping().map_err(|e| format!("cannot hide this process: {e}"))?;
        match SessionKind::from_env() {
            Some(k) => println!(
                "session: {k} (the agent would use {:?})",
                k.capture_backend()
            ),
            None => println!("session: no XDG_SESSION_TYPE in the environment"),
        }
        let held = args.token_file.as_ref().and_then(read_token);
        println!(
            "restore token: {}",
            if held.is_some() {
                "held from an earlier run"
            } else {
                "none: the desktop should ask"
            }
        );
        let tokens = RestoreTokens::new();
        tokens.service_said(held);
        let (mut capture, mut tamper) = agent_capture(
            tokens.clone(),
            Options {
                bus_address: args.bus.clone(),
                ..Options::default()
            },
        );

        // Wait for the first answer: shared, or declined.
        let asked = Instant::now();
        let mut said_waiting = false;
        loop {
            match capture.permission_state() {
                PermissionState::Granted => {
                    println!("shared after {:.1} s", asked.elapsed().as_secs_f64());
                    break;
                }
                PermissionState::Denied => {
                    println!("declined after {:.1} s", asked.elapsed().as_secs_f64());
                    break;
                }
                _ => {}
            }
            report(&tokens, &mut tamper, args.token_file.as_ref());
            if asked.elapsed() > Duration::from_secs(2)
                && !std::mem::replace(&mut said_waiting, true)
            {
                match capture.capture_all_displays() {
                    Err(e) => println!("waiting ({e})"),
                    Ok(_) => println!("waiting"),
                }
            }
            if asked.elapsed() > args.wait {
                return Err(match capture.capture_all_displays() {
                    Err(e) => format!("not shared after {:?}: {e}", args.wait),
                    Ok(_) => format!("not shared after {:?}", args.wait),
                });
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        report(&tokens, &mut tamper, args.token_file.as_ref());

        for round in 0..args.repeat {
            if round > 0 {
                std::thread::sleep(args.interval);
            }
            println!(
                "round {} (permission: {:?}):",
                round + 1,
                capture.permission_state()
            );
            let started = Instant::now();
            match capture.capture_all_displays() {
                Ok(frames) => {
                    println!(
                        "  capture: {} frame(s) in {:.1} ms",
                        frames.len(),
                        started.elapsed().as_secs_f64() * 1000.0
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
                Err(e) => println!("  capture FAILED: {e}"),
            }
            report(&tokens, &mut tamper, args.token_file.as_ref());
        }
        Ok(())
    }
}
