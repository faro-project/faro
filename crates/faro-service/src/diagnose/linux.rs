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
use faro_platform_linux::logind::{reported_sessions, wants_agent, LogindSession, Search};
use faro_platform_linux::pkgfile::PackageFormat;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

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

/// How long the report waits for logind's list.
const LIST_WAIT: Duration = Duration::from_secs(3);

/// How long it waits, in all, for the search for display servers. One
/// account's part of a search may take five seconds
/// (`display_server::Limits`), and the accounts are searched one after the
/// other. What isn't back by then is in the report as not known.
const SEARCH_WAIT: Duration = Duration::from_secs(20);

/// The graphical sessions as logind lists them. See [`session_lines`].
fn sessions() -> String {
    let Some(watcher) = crate::linux::logind() else {
        return format!("{SESSIONS_TITLE}  (cannot reach logind)\n");
    };
    // The watcher lists once at start, and then looks into the sessions
    // logind doesn't call graphical.
    let start = Instant::now();
    loop {
        let list = watcher.sessions();
        let wait = match &list {
            None => LIST_WAIT,
            Some(l) if l.iter().any(|s| s.search == Search::Waiting) => SEARCH_WAIT,
            Some(_) => Duration::ZERO,
        };
        if start.elapsed() >= wait {
            return session_lines(list.as_deref());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

const SESSIONS_TITLE: &str = "Graphical sessions (logind):\n";

/// A line for each graphical session, and for each that may be one because
/// the search in it isn't done: id, type, class, state, seat, desktop,
/// whether it is remote and whether it gets an agent. Not the account (the
/// status names the accounts that have agents) and not the seat's devices.
/// `None`: logind's list isn't known.
fn session_lines(all: Option<&[LogindSession]>) -> String {
    let mut o = String::from(SESSIONS_TITLE);
    let Some(all) = all else {
        o.push_str("  (logind didn't answer)\n");
        return o;
    };
    let mut shown = reported_sessions(all);
    let waiting = all.iter().filter(|s| s.search == Search::Waiting);
    for s in waiting {
        if shown.iter().all(|r| r.id != s.id) {
            shown.push(s.clone());
        }
    }
    if shown.is_empty() {
        o.push_str("  (none)\n");
    }
    for s in shown {
        let or_dash = |v: &str| if v.is_empty() { "-" } else { v }.to_owned();
        let agent = if wants_agent(&s) {
            "expected"
        } else if s.uid == 0 {
            "never (root's)"
        } else if s.search == Search::Waiting {
            "not known"
        } else {
            "none"
        };
        // With a display server, the type is what was found, not logind's.
        let search = match (s.search, s.display_server.is_some()) {
            (Search::CutShort, _) => " (too much is open in it to look through; reported)",
            (Search::Waiting, _) => {
                " (still being searched for a display server: it may be graphical)"
            }
            (_, true) => " (found by its display server)",
            (_, false) => "",
        };
        let _ = writeln!(
            o,
            "  {}  type={} class={} state={} active={} seat={} remote={} locked={} desktop={} agent={agent}{search}",
            s.service_id(),
            s.kind,
            s.class,
            s.state,
            s.active,
            or_dash(&s.seat),
            s.remote,
            s.locked,
            or_dash(&s.desktop),
        );
    }
    o
}

/// The installed package and the desktop pieces Faro uses (`package.txt`).
pub fn package() -> String {
    const NAMES: [&str; 4] = ["faro", "xdg-desktop-portal", "pipewire", "systemd"];
    let format = faro_platform_linux::install_cmd::installed_format(layout::SERVICE_PROGRAM);
    let mut o = match &format {
        Ok(Some(f)) => format!("Installed from: {} ({})\n\n", f.platform(), f.extension()),
        Ok(None) => {
            "Installed from: no package database owns the service (copied by hand?)\n\n".to_owned()
        }
        Err(e) => format!("Installed from: not known: {e}\n\n"),
    };
    let names = NAMES.to_vec();
    let format = format.ok().flatten();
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

#[cfg(test)]
mod tests {
    use super::*;
    use faro_platform_linux::display_server::{DisplayKind, DisplayServer};

    fn console(id: &str, uid: u32, search: Search) -> LogindSession {
        LogindSession {
            id: id.into(),
            uid,
            kind: "tty".into(),
            class: "user".into(),
            state: "online".into(),
            seat: "seat0".into(),
            search,
            ..Default::default()
        }
    }

    /// The line of session `id`.
    fn line<'a>(text: &'a str, id: &str) -> &'a str {
        let start = format!("  logind:{id}  ");
        let mut lines = text.lines().filter(|l| l.starts_with(&start));
        let line = lines.next().unwrap_or_else(|| panic!("no {id} in {text}"));
        assert_eq!(lines.next(), None);
        line
    }

    /// "(none)" is said only when it is known: a session whose search isn't
    /// back is one that may be graphical.
    #[test]
    fn a_session_still_being_searched_is_not_none() {
        let none = format!("{SESSIONS_TITLE}  (none)\n");
        assert_eq!(session_lines(Some(&[])), none);
        let text_console = console("3", 1000, Search::Done);
        assert_eq!(
            session_lines(Some(std::slice::from_ref(&text_console))),
            none
        );
        assert!(session_lines(None).contains("didn't answer"));

        let mut found = console("6", 1002, Search::Waiting);
        found.display_server = Some(DisplayServer {
            pid: 77,
            uid: 1002,
            started: 1,
            kind: DisplayKind::X11,
            address: ":1".into(),
        });
        let all = [
            text_console,
            console("4", 1001, Search::Waiting),
            console("5", 0, Search::Waiting),
            found,
            console("7", 1003, Search::CutShort),
        ];
        let text = session_lines(Some(&all));
        assert!(
            !text.contains("(none)") && !text.contains("logind:3 "),
            "{text}"
        );
        let searching = "(still being searched for a display server: it may be graphical)";
        assert!(line(&text, "4").ends_with(&format!("agent=not known {searching}")));
        assert!(line(&text, "5").ends_with(&format!("agent=never (root's) {searching}")));
        assert!(line(&text, "6").contains("type=x11"));
        assert!(line(&text, "6").ends_with(&format!("agent=expected {searching}")));
        assert!(line(&text, "7").contains("agent=none (too much is open"));
    }
}
