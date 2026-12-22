//! Spike L6's tool (LINUX.md §18): the app in front as the agent sees it
//! on GNOME's Wayland session, through Faro's GNOME Shell extension.
//!
//! Prints, for each round: whether the extension answers, the app in front
//! (its id and name), how long its window's title is, and any tamper
//! signal (`permission_revoked` when the extension is off). The title
//! itself is printed only with `--titles`.
//!
//! ```text
//! cargo run -p faro-platform-linux --example gnome_probe -- [options]
//!   --repeat N         rounds (default 5)
//!   --interval SECS    seconds between rounds (default 2)
//!   --titles           also print the window title in front
//!   --shell PATH       the file GNOME Shell runs from (default /usr/bin/gnome-shell)
//! ```
//!
//! The extension answers only the installed agent. To try this probe, the
//! copy of the extension under test must name the probe's own file in its
//! `AGENT_PROGRAMS` (the probe prints that path).
//!
//! What to try (L6): install the extension system-wide and see whether the
//! shell knows it before logging out; GNOME 42 (`legacy/`) and 45 or later
//! (`esm/`); switch it off in the Extensions app, and with its master
//! switch, and watch for `permission_revoked`; an app under Flatpak and
//! one under Xwayland in front.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(e) = probe::run() {
        eprintln!("gnome_probe: {e}");
        std::process::exit(2);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("gnome_probe only runs on Linux");
}

#[cfg(target_os = "linux")]
mod probe {
    use std::time::Duration;

    use faro_platform::{ForegroundInfo, TamperSignals};
    use faro_platform_linux::gnome::{agent_foreground, Options};

    pub fn run() -> Result<(), String> {
        let mut repeat = 5u32;
        let mut interval = Duration::from_secs(2);
        let mut titles = false;
        let mut options = Options::default();
        let mut it = std::env::args().skip(1);
        while let Some(flag) = it.next() {
            let mut value = |name: &str| it.next().ok_or_else(|| format!("{name} needs a value"));
            match flag.as_str() {
                "--repeat" => {
                    repeat = value("--repeat")?
                        .parse()
                        .map_err(|_| "--repeat needs a number".to_owned())?;
                }
                "--interval" => {
                    let secs: f64 = value("--interval")?
                        .parse()
                        .map_err(|_| "--interval needs seconds".to_owned())?;
                    interval = Duration::try_from_secs_f64(secs)
                        .map_err(|_| "--interval needs seconds".to_owned())?;
                }
                "--titles" => titles = true,
                "--shell" => options.shell_programs = vec![value("--shell")?.into()],
                other => return Err(format!("unknown option {other}")),
            }
        }
        if let Ok(me) = std::env::current_exe() {
            println!("this probe: {}", me.display());
        }
        let (front, mut tamper) = agent_foreground(options);
        for round in 1..=repeat {
            std::thread::sleep(interval);
            let title = front.window_title();
            match front.active_app() {
                Some(app) => println!(
                    "round {round}: app {} ({}), title of {} characters",
                    app.id,
                    app.name.as_deref().unwrap_or("no name"),
                    title.as_ref().map_or(0, |t| t.chars().count()),
                ),
                None => {
                    println!("round {round}: no app in front, or the extension is not answering")
                }
            }
            if titles {
                println!("  title: {}", title.as_deref().unwrap_or("(none)"));
            }
            for signal in tamper.poll() {
                println!("  tamper signal: {signal:?}");
            }
        }
        Ok(())
    }
}
