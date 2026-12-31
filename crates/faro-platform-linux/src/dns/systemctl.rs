//! systemd-resolved restarted where systemd can't be told over the bus.
//!
//! systemd answers root at a socket of its own as well, bus or no bus, but
//! only its own programs are meant to speak to it, in a D-Bus that names its
//! sender in a way D-Bus doesn't allow (zbus refuses it). `systemctl` is the
//! one that always fits the systemd that runs.

use super::resolved::Told;
use crate::child::inherit_only;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const UNIT: &str = "systemd-resolved.service";
/// One start of it. (systemd's own limit is a minute and a half.)
pub const START_LIMIT: Duration = Duration::from_secs(10);
/// An answer that nothing must be done for.
const ANSWER_LIMIT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(20);

/// Where systemd answers root.
const SYSTEMDS_SOCKET: &str = "run/systemd/private";
/// The last is NixOS's.
const PROGRAMS: [&str; 3] = [
    "usr/bin/systemctl",
    "bin/systemctl",
    "run/current-system/sw/bin/systemctl",
];

/// Restart systemd-resolved if it runs, and wait until it has read its files.
/// As over the bus (`resolved_bus::read_again`): one that systemd gave up is
/// started once more, one that was stopped stays so, and one that goes on as
/// it was, because systemd refuses to restart it, is an error. `root`: `/`, or a test's
/// folder.
pub fn restart(root: &Path) -> io::Result<Told> {
    let Some(systemctl) = reachable(root) else {
        return Ok(Told::NoWay);
    };
    // (It says so, and ends as if it had failed, for all but `running`.)
    if systemctl.say(&["is-system-running"], ANSWER_LIMIT)?.words == "stopping" {
        return Ok(Told::ShuttingDown);
    }
    let before = systemctl.settled()?;
    let mut refused = String::new();
    match before.state.as_str() {
        // Not `restart`: it may be stopped just now.
        "active" => refused = systemctl.say(&["try-restart", UNIT], START_LIMIT)?.errors,
        "failed" => {}
        _ => return Ok(Told::NotRunning),
    }
    let mut unit = systemctl.settled()?;
    if unit.state == "failed" {
        tracing::warn!("dns: systemd-resolved didn't come back; starting it once more");
        systemctl.say(&["reset-failed", UNIT], ANSWER_LIMIT)?;
        systemctl.say(&["start", UNIT], START_LIMIT)?;
        unit = systemctl.settled()?;
    }
    match unit.state.as_str() {
        // The one that ran before goes on with what it read.
        "active" if unit.run == before.run => Err(io::Error::other(format!(
            "systemd-resolved wasn't restarted: {refused}"
        ))),
        "active" => Ok(Told::Yes),
        "inactive" => Ok(Told::NotRunning),
        state => Err(io::Error::other(format!(
            "systemd-resolved doesn't start (it is {state})"
        ))),
    }
}

/// Since when systemd-resolved is in the state it is in now, once nothing is
/// being done to it, by systemd's clock that never goes back. `None` where
/// systemd can't be reached.
pub fn state_since(root: &Path) -> io::Result<Option<u64>> {
    let Some(systemctl) = reachable(root) else {
        return Ok(None);
    };
    Ok(systemctl.settled()?.since)
}

fn reachable(root: &Path) -> Option<Systemctl> {
    let program = PROGRAMS.iter().map(|p| root.join(p)).find(|p| p.exists())?;
    let there = root.join(SYSTEMDS_SOCKET).exists();
    there.then_some(Systemctl(program))
}

/// What systemd says of the unit.
#[derive(Default)]
struct Unit {
    state: String,
    /// The number of its run, another one at each start.
    run: String,
    since: Option<u64>,
}

/// Something is being done to a unit in this state.
pub fn is_moving(state: &str) -> bool {
    matches!(
        state,
        "activating" | "deactivating" | "reloading" | "refreshing"
    )
}

struct Systemctl(PathBuf);

struct Said {
    words: String,
    errors: String,
}

impl Systemctl {
    /// The unit once nothing is being done to it, or as it is after
    /// [`START_LIMIT`].
    fn settled(&self) -> io::Result<Unit> {
        const WHAT: &str = "--property=ActiveState,InvocationID,StateChangeTimestampMonotonic";
        let end = Instant::now() + START_LIMIT;
        loop {
            let said = self.say(&["show", WHAT, UNIT], ANSWER_LIMIT)?;
            let mut unit = Unit::default();
            for (key, value) in said.words.lines().filter_map(|l| l.split_once('=')) {
                match key {
                    "ActiveState" => unit.state = value.to_owned(),
                    "InvocationID" => unit.run = value.to_owned(),
                    "StateChangeTimestampMonotonic" => unit.since = value.parse().ok(),
                    _ => {}
                }
            }
            if unit.state.is_empty() {
                return Err(io::Error::other(format!(
                    "systemctl doesn't say how systemd-resolved is: {}",
                    said.errors
                )));
            }
            if !is_moving(&unit.state) || Instant::now() >= end {
                return Ok(unit);
            }
            std::thread::sleep(POLL);
        }
    }

    /// Run it and wait for its end. Both its outputs are a line or two, which a
    /// pipe holds.
    fn say(&self, args: &[&str], limit: Duration) -> io::Result<Said> {
        let mut command = Command::new(&self.0);
        command
            .arg("--no-ask-password")
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        inherit_only(&mut command, []);
        let mut child = command.spawn()?;
        let end = Instant::now() + limit;
        while child.try_wait()?.is_none() {
            if Instant::now() >= end {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("systemctl {} doesn't end", args[0]),
                ));
            }
            std::thread::sleep(POLL);
        }
        let mut said = [String::new(), String::new()];
        if let (Some(mut out), Some(mut err)) = (child.stdout.take(), child.stderr.take()) {
            out.read_to_string(&mut said[0])?;
            err.read_to_string(&mut said[1])?;
        }
        let [words, errors] = said.map(|s| s.trim().to_owned());
        Ok(Said { words, errors })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A computer whose `systemctl` is `script`: it finds the arguments in
    /// `$*`, and may keep something in the folder it starts in.
    fn computer(script: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for d in ["usr/bin", "run/systemd"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        // Written by another process: one that another test starts at this
        // moment would hold it open, and then it can't be run.
        let text = format!(
            "#!/bin/sh\ncd \"${{0%/usr/bin/systemctl}}\"\necho \"$*\" >> calls\ncase \"$*\" in\n{script}\nesac\n"
        );
        let wrote = Command::new("/bin/sh")
            .args(["-c", "printf %s \"$1\" > \"$2\" && chmod 755 \"$2\"", "-"])
            .arg(text)
            .arg(root.join("usr/bin/systemctl"))
            .status()
            .unwrap();
        assert!(wrote.success());
        std::fs::write(root.join(SYSTEMDS_SOCKET), "").unwrap();
        dir
    }

    fn calls(dir: &tempfile::TempDir) -> Vec<String> {
        let all = std::fs::read_to_string(dir.path().join("calls")).unwrap_or_default();
        let all = all.lines().filter_map(|l| {
            let l = l.strip_prefix("--no-ask-password ").unwrap();
            let what = l.split(' ').next().unwrap();
            (!["show", "is-system-running"].contains(&what)).then(|| l.to_owned())
        });
        all.collect()
    }

    #[test]
    fn it_is_restarted_by_the_word_of_systemctl() {
        const FINE: &str = "*show*) echo ActiveState=$(cat state 2>/dev/null || echo active)
            echo InvocationID=$(cat number 2>/dev/null)
            echo StateChangeTimestampMonotonic=17 ;;\n";
        let restarted = || vec![format!("try-restart {UNIT}")];
        let again = || vec![format!("reset-failed {UNIT}"), format!("start {UNIT}")];

        let c = computer(&format!(
            "*is-system-running) echo degraded; exit 1 ;;\n{FINE}*try-restart*) echo 1 > number ;;"
        ));
        assert_eq!(restart(c.path()).unwrap(), Told::Yes);
        assert_eq!(calls(&c), restarted());
        // Too many restarts.
        let c = computer(&format!(
            "{FINE}*try-restart*) echo failed > state; exit 1 ;;\n*start*) echo active > state; echo 1 > number ;;"
        ));
        assert_eq!(restart(c.path()).unwrap(), Told::Yes);
        assert_eq!(calls(&c), [restarted(), again()].concat());
        assert_eq!(state_since(c.path()).unwrap(), Some(17));
        // systemd refuses: the one that runs has read nothing.
        let c = computer(&format!(
            "{FINE}*try-restart*) echo 'Operation refused' >&2; exit 4 ;;"
        ));
        let e = restart(c.path()).unwrap_err();
        assert!(
            e.to_string().ends_with("restarted: Operation refused"),
            "{e}"
        );
        assert_eq!(calls(&c), restarted());
        // It doesn't start at all.
        let c = computer("*show*) echo ActiveState=failed ;;");
        let e = restart(c.path()).unwrap_err();
        assert!(e.to_string().contains("it is failed"), "{e}");
        assert_eq!(calls(&c), again());
        // It is being stopped.
        let c = computer(&format!("{FINE}*try-restart*) echo inactive > state ;;"));
        assert_eq!(restart(c.path()).unwrap(), Told::NotRunning);

        for (script, told) in [
            (
                "*is-system-running) echo stopping; exit 1 ;;",
                Told::ShuttingDown,
            ),
            ("*show*) echo ActiveState=inactive ;;", Told::NotRunning),
        ] {
            let c = computer(script);
            assert_eq!(restart(c.path()).unwrap(), told);
            assert!(calls(&c).is_empty());
        }
        let c = computer("*) echo 'Failed to connect' >&2; exit 1 ;;");
        let e = restart(c.path()).unwrap_err();
        assert!(e.to_string().ends_with("Failed to connect"), "{e}");
        // Not systemd's computer.
        std::fs::remove_file(c.path().join(SYSTEMDS_SOCKET)).unwrap();
        assert_eq!(restart(c.path()).unwrap(), Told::NoWay);
        assert_eq!(state_since(c.path()).unwrap(), None);
        assert_eq!(restart(Path::new("/nonexistent")).unwrap(), Told::NoWay);
    }

    #[test]
    fn one_that_never_ends_is_ended() {
        let c = computer("*) exec sleep 60 ;;");
        let systemctl = Systemctl(c.path().join("usr/bin/systemctl"));
        let start = Instant::now();
        let e = systemctl.say(&["show"], Duration::from_millis(200));
        let e = e.err().expect("too late");
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(20));
    }
}
