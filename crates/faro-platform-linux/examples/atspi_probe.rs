//! The tool for spike L9 (LINUX.md §18): whether the agent can read the
//! address of the browser in front, and how long it takes.
//!
//! It does what the agent does: hides its process, finds the window in front
//! as this session's desktop tells it, switches the session's accessibility
//! on, and reads the browser's address from the accessibility bus. One line
//! for each look:
//!
//! ```text
//!   3.0s  chrome                 found (Page) in 14 ms
//!   3.5s  chrome                 nothing (Nothing) in 11 ms
//!   4.0s  org.kde.kate           not a browser
//! ```
//!
//! `Page` is the page's own address, `Address` the address field's text,
//! `Held` the last address of a browser that didn't answer in time. **Which
//! site it is is only printed with `--sites`.** At the end: how many looks,
//! how many found an address, and the median and longest time.
//!
//! ```text
//! cargo run -p faro-platform-linux --example atspi_probe -- [options]
//!   --for SECS         how long to look (default 60)
//!   --interval SECS    between looks (default 0.5, as the agent does while
//!                      a browser is in front)
//!   --sites            print the reduced address too
//!   --log              also print what the agent would log about it
//! ```
//!
//! On GNOME's Wayland session Faro's extension must be on, and answers only
//! an agent the service started: see `gnome_probe`.
//!
//! What to try (L9), for each browser and packaging (deb, rpm, Snap,
//! Flatpak), on X11 and Wayland: a browser started before and after the
//! probe; another tab, a new tab, a page typed in and opened, a click in the
//! address bar, a private window, a second window, a page that keeps the
//! browser busy; how much more CPU the browser takes with accessibility on;
//! and `gsettings set org.gnome.desktop.interface toolkit-accessibility
//! false`, after which the probe should say that it is off.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(e) = probe::run() {
        eprintln!("atspi_probe: {e}");
        std::process::exit(2);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("atspi_probe only runs on Linux");
}

#[cfg(target_os = "linux")]
mod probe {
    use std::io::Write as _;
    use std::time::{Duration, Instant};

    use faro_platform::{ForegroundInfo, TamperSignals};
    use faro_platform_linux::atspi::{Addresses, Options};
    use faro_platform_linux::session::SessionFacts;
    use faro_platform_linux::{gnome, integrity, kde, x11, CaptureBackend, SessionKind};

    /// The window in front, as the agent would ask for it here.
    fn foreground(addresses: &Addresses) -> Result<Box<dyn ForegroundInfo>, String> {
        let kind = SessionKind::from_env().ok_or("XDG_SESSION_TYPE is not set")?;
        let reads = addresses.clone();
        Ok(match kind.capture_backend() {
            CaptureBackend::X11 => {
                Box::new(x11::X11Foreground::new(x11::Display::new(None)).with_addresses(reads))
            }
            CaptureBackend::Portal => {
                let front = gnome::agent_foreground(gnome::Options::default()).0;
                Box::new(front.with_addresses(reads))
            }
            CaptureBackend::KwinScreenShot => {
                let front = kde::front::agent_foreground(kde::front::Options::default()).0;
                Box::new(front.with_addresses(reads))
            }
            other => {
                return Err(format!(
                    "no app in front in a session of this kind: {other:?}"
                ))
            }
        })
    }

    pub fn run() -> Result<(), String> {
        let (mut length, mut interval) = (Duration::from_secs(60), Duration::from_millis(500));
        let (mut sites, mut log) = (false, false);
        let mut it = std::env::args().skip(1);
        while let Some(flag) = it.next() {
            let mut seconds = || {
                it.next()
                    .and_then(|s| s.parse::<f64>().ok())
                    .and_then(|s| Duration::try_from_secs_f64(s).ok())
                    .ok_or_else(|| format!("{flag} needs seconds"))
            };
            match flag.as_str() {
                "--for" => length = seconds()?,
                "--interval" => interval = seconds()?,
                "--sites" => sites = true,
                "--log" => log = true,
                other => return Err(format!("unknown option {other}")),
            }
        }
        if log {
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_writer(std::io::stderr)
                .init();
        }
        integrity::forbid_dumping().map_err(|e| format!("cannot hide this process: {e}"))?;
        println!("pid {}, hidden as the agent is", std::process::id());

        let addresses = Addresses::default();
        addresses.start(Options::new(SessionFacts::default()));
        let front = foreground(&addresses)?;
        let mut tamper = addresses.tamper();
        let started = Instant::now();
        let (mut was_on, mut looks, mut found) = (None, 0u32, 0u32);
        let mut took: Vec<Duration> = Vec::new();
        while started.elapsed() < length {
            let at = started.elapsed().as_secs_f64();
            let on = addresses.switched_on();
            if on != was_on {
                println!("{at:5.1}s  accessibility: {on:?}");
                was_on = on;
            }
            let app = front
                .active_app()
                .map_or_else(|| "nothing".to_owned(), |a| a.id);
            let read = front.browser().and_then(|b| b.url);
            match addresses.looked() {
                None => println!("{at:5.1}s  {app:<22} not a browser"),
                Some(l) => {
                    looks += 1;
                    found += u32::from(read.is_some());
                    took.push(l.took);
                    let what = if read.is_some() { "found" } else { "nothing" };
                    let site = read.filter(|_| sites).unwrap_or_default();
                    let unreadable = if l.readable == Some(false) {
                        ", can't be read"
                    } else {
                        ""
                    };
                    println!(
                        "{at:5.1}s  {app:<22} {what} ({:?}{unreadable}) in {} ms  {site}",
                        l.source,
                        l.took.as_millis()
                    );
                }
            }
            for signal in tamper.poll() {
                println!("{at:5.1}s  the agent would report {}", signal.name());
            }
            let _ = std::io::stdout().flush();
            std::thread::sleep(interval);
        }
        took.sort_unstable();
        println!(
            "{looks} looks at a browser, {found} with an address; median {} ms, longest {} ms",
            took.get(took.len() / 2).map_or(0, Duration::as_millis),
            took.last().map_or(0, Duration::as_millis)
        );
        Ok(())
    }
}
