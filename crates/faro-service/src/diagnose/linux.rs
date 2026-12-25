//! What `diagnose` adds on Linux (LINUX.md §11): the unit's state and its
//! last journal lines, the package's name and version with the portal's
//! and PipeWire's, the kernel and the distribution, and the graphical
//! sessions with their type and desktop. The report goes to the invoking
//! account's Desktop as `xdg-user-dirs` names it, else its home.
//!
//! Commands run with a cleared environment and fixed paths. Nothing here
//! prints account names, window titles or addresses on purpose; whatever
//! a command prints still goes through the report's redactor.

use super::{Member, WriteError};
use faro_platform_linux::layout;
use faro_platform_linux::logind::{LogindSession, Search};
use faro_platform_linux::pkgfile::PackageFormat;
use std::fmt::Write as _;
use std::path::PathBuf;

/// Journal lines of the unit in the report.
const JOURNAL_LINES: &str = "300";

/// `$ program args`, then what it printed and how it exited.
fn command(program: &str, args: &[&str]) -> String {
    let mut o = format!("$ {program} {}\n", args.join(" "));
    let out = std::process::Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_PAGER", "")
        .env("SYSTEMD_COLORS", "0")
        .stdin(std::process::Stdio::null())
        .output();
    match out {
        Ok(out) => {
            o.push_str(&String::from_utf8_lossy(&out.stdout));
            o.push_str(&String::from_utf8_lossy(&out.stderr));
            if !out.status.success() {
                let _ = writeln!(o, "({})", out.status);
            }
        }
        Err(e) => {
            let _ = writeln!(o, "(could not run it: {e})");
        }
    }
    o
}

/// The distribution, the kernel and disk space (`system.txt`).
pub fn system(o: &mut String) {
    let _ = writeln!(o);
    match std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
    {
        Ok(text) => {
            for key in ["PRETTY_NAME", "ID", "VERSION_ID", "VARIANT_ID"] {
                if let Some(v) = faro_platform_linux::xdg::os_release_value(&text, key) {
                    let _ = writeln!(o, "{key}: {v}");
                }
            }
        }
        Err(e) => {
            let _ = writeln!(o, "os-release: {e}");
        }
    }
    for (label, path) in [
        ("Kernel", "/proc/sys/kernel/osrelease"),
        ("Boot", "/proc/sys/kernel/random/boot_id"),
    ] {
        let v = std::fs::read_to_string(path).unwrap_or_else(|e| format!("unknown ({e})"));
        let _ = writeln!(o, "{label}: {}", v.trim());
    }
    let _ = writeln!(o, "Architecture: {}", std::env::consts::ARCH);
    let _ = writeln!(o);
    o.push_str(&command("/usr/bin/df", &["-h", "/", "/var/lib"]));
}

/// The unit, its journal and the graphical sessions (`service.txt`).
pub fn service_text() -> String {
    let mut o = command(
        "/usr/bin/systemctl",
        &["status", "--no-pager", "--lines=0", layout::UNIT_NAME],
    );
    o.push('\n');
    o.push_str(&command(
        "/usr/bin/systemctl",
        &["show", "--no-pager", "--property=ActiveState,SubState,Result,NRestarts,ExecMainStartTimestamp,ExecMainStatus,DropInPaths,FragmentPath", layout::UNIT_NAME],
    ));
    o.push('\n');
    o.push_str(&command(
        "/usr/bin/journalctl",
        &[
            "--no-pager",
            "--output=short-iso",
            "--unit",
            layout::UNIT_NAME,
            "--lines",
            JOURNAL_LINES,
        ],
    ));
    o.push('\n');
    o.push_str(&sessions());
    o
}

/// The graphical sessions as logind lists them: id, type, class, state,
/// seat, desktop, whether it is remote and whether it gets an agent. Not the
/// account (the status names the accounts that have agents) and not the
/// seat's devices.
fn sessions() -> String {
    let mut o = String::from("Graphical sessions (logind):\n");
    let Some(watcher) = crate::linux::logind() else {
        o.push_str("  (cannot reach logind)\n");
        return o;
    };
    // The watcher lists once at start, and then looks into the sessions
    // logind doesn't call graphical; give it a moment.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut list = watcher.sessions();
    let settled = |l: &Option<Vec<LogindSession>>| {
        l.as_ref()
            .is_some_and(|l| l.iter().all(|s| s.search != Search::Waiting))
    };
    while !settled(&list) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(100));
        list = watcher.sessions();
    }
    match list {
        None => o.push_str("  (logind didn't answer)\n"),
        Some(all) => {
            let mut any = false;
            for s in faro_platform_linux::logind::reported_sessions(&all) {
                any = true;
                let _ = writeln!(
                    o,
                    "  {}  type={} class={} state={} active={} seat={} remote={} locked={} desktop={} agent={}{}",
                    s.service_id(),
                    s.kind,
                    s.class,
                    s.state,
                    s.active,
                    if s.seat.is_empty() { "-" } else { &s.seat },
                    s.remote,
                    s.locked,
                    if s.desktop.is_empty() {
                        "-"
                    } else {
                        s.desktop.as_str()
                    },
                    if faro_platform_linux::logind::wants_agent(&s) {
                        "expected"
                    } else if s.uid == 0 {
                        "never (root's)"
                    } else {
                        "none"
                    },
                    // The type is then what was found, not logind's.
                    match (s.search, s.display_server.is_some()) {
                        (Search::CutShort, _) => {
                            " (too much is open in it to look through; reported)"
                        }
                        (_, true) => " (found by its display server)",
                        (_, false) => "",
                    }
                );
            }
            if !any {
                o.push_str("  (none)\n");
            }
        }
    }
    o
}

/// The installed package and the desktop pieces Faro uses (`package.txt`).
pub fn package() -> String {
    const NAMES: [&str; 4] = ["faro", "xdg-desktop-portal", "pipewire", "systemd"];
    let format = faro_platform_linux::install_cmd::installed_format(layout::SERVICE_PROGRAM);
    let mut o = match format {
        Some(f) => format!("Installed from: {} ({})\n\n", f.platform(), f.extension()),
        None => {
            "Installed from: no package database owns the service (copied by hand?)\n\n".to_owned()
        }
    };
    let names = NAMES.to_vec();
    match format {
        Some(PackageFormat::Deb) => {
            let mut args = vec!["-W", "-f", "${Package} ${Version} ${db:Status-Abbrev}\\n"];
            args.extend(&names);
            o.push_str(&command("/usr/bin/dpkg-query", &args));
        }
        Some(PackageFormat::Rpm) => {
            let mut args = vec!["-q"];
            args.extend(&names);
            o.push_str(&command("/usr/bin/rpm", &args));
            o.push_str(&command("/usr/bin/rpm", &["-V", "faro"]));
        }
        Some(PackageFormat::Pacman) => {
            let mut args = vec!["-Q"];
            args.extend(&names);
            o.push_str(&command("/usr/bin/pacman", &args));
            o.push_str(&command("/usr/bin/pacman", &["-Qkk", "faro"]));
        }
        None => {}
    }
    if let Some(PackageFormat::Deb) = format {
        o.push_str(&command("/usr/bin/dpkg", &["--verify", "faro"]));
    }
    o.push('\n');
    o.push_str(&command("/usr/bin/pipewire", &["--version"]));
    o
}

/// The account's Desktop folder (`xdg-user-dirs`), else its home. The
/// settings file is in the account's home, which it controls: it is read
/// only as a small regular file the account owns, without following a
/// link, and the folder it names must be one the account owns, below its
/// home.
pub fn desktop_folder(member: &Member) -> Result<PathBuf, WriteError> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let named = (|| {
        let path = member.home.join(".config/user-dirs.dirs");
        let f = super::open_no_follow(&path).ok()?;
        let m = f.metadata().ok()?;
        if !m.is_file() || m.uid() != member.uid || m.len() > 64 * 1024 {
            return None;
        }
        let mut text = String::new();
        f.take(64 * 1024).read_to_string(&mut text).ok()?;
        faro_platform_linux::xdg::desktop_dir(&text, &member.home)
    })();
    let owned_dir = |d: &PathBuf| {
        std::fs::symlink_metadata(d).is_ok_and(|m| m.is_dir() && m.uid() == member.uid)
    };
    if let Some(d) = named.filter(owned_dir) {
        return Ok(d);
    }
    let home = member.home.clone();
    if owned_dir(&home) {
        return Ok(home);
    }
    Err(WriteError::Folder(format!(
        "{} has no Desktop folder or home it owns; choose a folder with --output",
        member.name
    )))
}
