//! Spike L6's tool (LINUX.md §18): the app in front as the agent sees it
//! on GNOME's Wayland session, through Faro's GNOME Shell extension.
//!
//! Prints, for each round: whether the extension answers, the app in front
//! (its id and name), how long its window's title is, and any tamper
//! signal (`permission_revoked` when the extension is off or can't run). The title
//! itself is printed only with `--titles`.
//!
//! ```text
//! cargo run -p faro-platform-linux --example gnome_probe -- [options]
//!   --repeat N         rounds (default 5)
//!   --interval SECS    seconds between rounds (default 2)
//!   --titles           also print the window title in front
//!   --shell PATH       the file GNOME Shell runs from (default /usr/bin/gnome-shell)
//!   --silent-after SECS    report an extension that refuses this probe, or
//!                      isn't loaded, after this long (default 300)
//!   --log              also print what the agent would log about it
//!   --extension DIR    believe the copy of the extension that the shell loaded
//!                      from DIR, also a directory of your own: a development
//!                      copy (default: the installed one alone)
//! ```
//!
//! A lock, or a blank screen, switches the extension off, which is not reported: the probe reads
//! the session `XDG_SESSION_ID` names, as the agent does.
//!
//! The extension answers only an agent the service started: a process that
//! hides itself, as this probe does first, and that is in a control group
//! where only root can put one (LINUX.md §7.1). Until then it refuses, and
//! the probe asks again every five seconds. So start it with a high
//! `--repeat`, and do as root what the service does for an agent, with the
//! pid the probe prints:
//!
//! ```text
//! sudo busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
//!   org.freedesktop.systemd1.Manager StartTransientUnit 'ssa(sv)a(sa(sv))' \
//!   faro-agent-probe.scope fail 2 PIDs au 1 PID Slice s user-UID.slice 0
//! ```
//!
//! (That call was run under systemd 255 with another program, which it moved
//! into the scope. In the rigs, which have no systemd, root makes the control
//! group by hand, docs/DEVELOPMENT.md. `installers/linux/tester-kit/faro-kit`
//! makes the call for a tester.)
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
    use faro_platform_linux::session::{self, LogindSessionState};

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
                "--silent-after" => {
                    let secs = value("--silent-after")?.parse();
                    let secs = secs.map_err(|_| "--silent-after needs seconds".to_owned())?;
                    options.silent_after = Duration::from_secs(secs);
                }
                "--log" => tracing_subscriber::fmt()
                    .with_env_filter("faro_platform_linux=debug")
                    .init(),
                "--extension" => {
                    options.extension_dir = value("--extension")?.into();
                    options.per_user = true;
                }
                other => return Err(format!("unknown option {other}")),
            }
        }
        // As the agent does: the extension answers nobody who doesn't.
        faro_platform_linux::integrity::forbid_dumping()
            .map_err(|e| format!("cannot hide this process: {e}"))?;
        let pid = std::process::id();
        let group = faro_platform_linux::procfs::cgroup(pid).unwrap_or_default();
        let unified = group.lines().find_map(|l| l.strip_prefix("0::"));
        println!(
            "this probe: pid {pid}, control group {}",
            unified.unwrap_or("unknown")
        );
        let session = std::env::var("XDG_SESSION_ID").ok().and_then(|id| {
            LogindSessionState::start(&id, session::Options::new(session::Desktop::gnome()))
        });
        if let Some(s) = &session {
            options.facts = s.facts();
        }
        let (front, mut tamper) = agent_foreground(options);
        for round in 1..=repeat {
            std::thread::sleep(interval);
            // In the agent's order: the title belongs to the app then.
            let app = front.active_app();
            let title = front.window_title();
            match app {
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
            for signal in tamper.poll_restored() {
                if let faro_platform::TamperSignal::PermissionRevoked { permission, .. } = signal {
                    println!("  back on: {permission}");
                }
            }
        }
        Ok(())
    }
}
