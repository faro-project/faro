//! How the service installs a verified update package (LINUX.md §12.1):
//! the distribution's own tool, on the extracted package file, in a
//! one-shot transient unit `faro-update.service` started with
//! `systemd-run`, so the package's own scripts can stop and restart
//! `faro-service` without killing the install (the macOS update job does
//! the same). And how the service knows which format it was installed
//! from: the package database that owns its program.
//!
//! Spike L19 (not run): the tools' behaviour with `unattended-upgrades`
//! holding the lock, with a package hold, and pacman's with a failing
//! `pre_remove`. A database that is busy is found before the install
//! ([`busy_lock_files`]) and counts as "try again later", not as a failed
//! install.

use crate::pkgfile::PackageFormat;

/// The transient unit the install runs in.
pub const UPDATE_UNIT: &str = "faro-update";

/// The distribution tool's command line for `package` (an absolute path
/// whose name ends in the format's extension).
pub fn tool_command(format: PackageFormat, package: &str) -> Vec<String> {
    let v = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let mut c = match format {
        // Dependencies resolve from the distribution; configuration files
        // the administrator changed are kept.
        PackageFormat::Deb => v(&[
            "/usr/bin/apt-get",
            "install",
            "-y",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
        ]),
        PackageFormat::Rpm => v(&["/usr/bin/dnf", "install", "-y"]),
        PackageFormat::Pacman => v(&["/usr/bin/pacman", "-U", "--noconfirm", "--needed"]),
    };
    c.push(package.to_owned());
    c
}

/// `systemd-run` and its arguments to run `tool` as the one-shot unit,
/// its output appended to `log`.
pub fn systemd_run_command(tool: &[String], log: &str) -> Vec<String> {
    let mut c: Vec<String> = [
        "/usr/bin/systemd-run",
        &format!("--unit={UPDATE_UNIT}"),
        "--description=Faro update",
        "--service-type=oneshot",
        "--collect",
        "--no-block",
        "--property=TimeoutStartSec=30min",
        &format!("--property=StandardOutput=append:{log}"),
        &format!("--property=StandardError=append:{log}"),
        "--setenv=DEBIAN_FRONTEND=noninteractive",
        "--setenv=LC_ALL=C",
        "--",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    c.extend(tool.iter().cloned());
    c
}

/// Lock files whose presence or holder means the database is in use.
pub fn busy_lock_files(format: PackageFormat) -> &'static [&'static str] {
    match format {
        // Held (fcntl) by apt and dpkg while they run.
        PackageFormat::Deb => &["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"],
        // dnf waits for rpm's own lock by itself.
        PackageFormat::Rpm => &[],
        // Exists while pacman runs.
        PackageFormat::Pacman => &["/var/lib/pacman/db.lck"],
    }
}

/// Whether dpkg's file list of the `faro` package (`/var/lib/dpkg/info/
/// faro.list`) names `program`.
pub fn dpkg_list_owns(list: &str, program: &str) -> bool {
    list.lines().any(|l| l.trim_end() == program)
}

/// Whether a pacman local database entry (`/var/lib/pacman/local/<dir>/`)
/// is the `faro` package: `faro-<version>-<rel>`, the version starting
/// with a digit (so `faro-extras-1.0-1` is not it).
pub fn pacman_entry_is_faro(dir: &str) -> bool {
    dir.strip_prefix("faro-")
        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}

/// Whether a pacman `files` list names `program` (relative, `%FILES%`).
pub fn pacman_files_own(files: &str, program: &str) -> bool {
    let rel = program.trim_start_matches('/');
    files.lines().any(|l| l.trim_end() == rel)
}

/// Which format Faro was installed from: the package database that owns
/// `program` (LINUX.md §12.1). dpkg and pacman are read from their files;
/// rpm's database is asked with `rpm -qf`. `None` when none owns it (a
/// build copied by hand): such a service doesn't update itself.
#[cfg(target_os = "linux")]
pub fn installed_format(program: &str) -> Option<PackageFormat> {
    if std::fs::read_to_string("/var/lib/dpkg/info/faro.list")
        .is_ok_and(|l| dpkg_list_owns(&l, program))
    {
        return Some(PackageFormat::Deb);
    }
    if let Ok(entries) = std::fs::read_dir("/var/lib/pacman/local") {
        for e in entries.flatten() {
            let name = e.file_name();
            if name.to_str().is_some_and(pacman_entry_is_faro)
                && std::fs::read_to_string(e.path().join("files"))
                    .is_ok_and(|f| pacman_files_own(&f, program))
            {
                return Some(PackageFormat::Pacman);
            }
        }
    }
    let mut rpm = std::process::Command::new("/usr/bin/rpm");
    rpm.args(["-qf", "--queryformat", "%{NAME}", program])
        .env_clear()
        .env("LC_ALL", "C");
    let name = answer_within(&mut rpm, RPM_LIMIT)?;
    (name == crate::pkgfile::PACKAGE_NAME.as_bytes()).then_some(PackageFormat::Rpm)
}

/// How long rpm may take to say who owns a file. It can wait for its
/// database without end.
#[cfg(target_os = "linux")]
const RPM_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// What a program that says little prints. `None` when it can't be run,
/// fails, or isn't done in time, and then it is killed.
#[cfg(target_os = "linux")]
fn answer_within(
    command: &mut std::process::Command,
    limit: std::time::Duration,
) -> Option<Vec<u8>> {
    use std::io::Read as _;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let until = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut said = Vec::new();
                let out = child.stdout.take()?.take(4096).read_to_end(&mut said);
                return (status.success() && out.is_ok()).then_some(said);
            }
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                tracing::warn!("a program took too long to answer and was stopped");
                let _ = child.kill();
                // One that is stuck in the kernel doesn't end at once.
                std::thread::spawn(move || child.wait());
                return None;
            }
        }
    }
}

/// Whether the package database is in use (another install, an
/// `unattended-upgrades` run): then the install waits for the next check,
/// which isn't a failed install. dpkg's locks are `fcntl` locks on files
/// that always exist, so the lock is asked for, not the file; pacman's is
/// the file itself.
#[cfg(target_os = "linux")]
pub fn database_busy(format: PackageFormat) -> bool {
    busy_lock_files(format).iter().any(|path| match format {
        PackageFormat::Pacman => std::path::Path::new(path).exists(),
        _ => fcntl_locked(path),
    })
}

/// Whether another process holds a POSIX record lock on `path`.
#[cfg(target_os = "linux")]
fn fcntl_locked(path: &str) -> bool {
    use std::os::fd::AsRawFd;
    let Ok(f) = std::fs::File::open(path) else {
        return false;
    };
    // SAFETY: an all-zero flock is a valid value; the fields are set below.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as libc::c_short;
    lock.l_whence = libc::SEEK_SET as libc::c_short;
    // SAFETY: `f` is an open descriptor and `lock` a valid flock that
    // F_GETLK fills in; nothing is locked.
    let r = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETLK, &mut lock) };
    r == 0 && lock.l_type != libc::F_UNLCK as libc::c_short
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn a_program_that_does_not_answer_is_not_waited_for() {
        use std::time::{Duration, Instant};
        let sh = |script: &str, limit| {
            let mut sh = std::process::Command::new("/bin/sh");
            answer_within(sh.args(["-c", script]), Duration::from_secs(limit))
        };
        assert_eq!(sh("printf faro", 60).as_deref(), Some(&b"faro"[..]));
        assert_eq!(sh("printf faro; exit 1", 60), None);
        let began = Instant::now();
        assert_eq!(sh("exec sleep 60", 1), None);
        assert!(began.elapsed() < Duration::from_secs(30));
        let mut none = std::process::Command::new("/nonexistent/rpm");
        assert_eq!(answer_within(&mut none, Duration::from_secs(1)), None);
    }

    #[test]
    fn tool_commands_end_with_the_package() {
        for f in [
            PackageFormat::Deb,
            PackageFormat::Rpm,
            PackageFormat::Pacman,
        ] {
            let c = tool_command(f, "/var/lib/faro/updates/faro-1.0.0.x");
            assert_eq!(c.last().unwrap(), "/var/lib/faro/updates/faro-1.0.0.x");
            assert!(c[0].starts_with("/usr/bin/"));
        }
        let run = systemd_run_command(&tool_command(PackageFormat::Rpm, "/p.rpm"), "/l.log");
        assert_eq!(run[0], "/usr/bin/systemd-run");
        assert!(run.contains(&"--unit=faro-update".to_owned()));
        assert!(run.contains(&"--property=StandardError=append:/l.log".to_owned()));
        let dash = run.iter().position(|a| a == "--").unwrap();
        assert_eq!(
            &run[dash + 1..],
            ["/usr/bin/dnf", "install", "-y", "/p.rpm"]
        );
    }

    #[test]
    fn package_databases_are_read() {
        let list = "/.\n/usr\n/usr/lib/faro/faro-service\n/usr/lib/faro/faro-agent\n";
        assert!(dpkg_list_owns(list, "/usr/lib/faro/faro-service"));
        assert!(!dpkg_list_owns(list, "/usr/lib/faro/faro-uninstall"));
        assert!(pacman_entry_is_faro("faro-0.7.0_beta.1-1"));
        assert!(!pacman_entry_is_faro("faro-extras-1.0-1"));
        assert!(!pacman_entry_is_faro("faroo-1.0-1"));
        let files = "%FILES%\nusr/\nusr/lib/faro/faro-service\n";
        assert!(pacman_files_own(files, "/usr/lib/faro/faro-service"));
        assert!(!pacman_files_own(files, "/usr/lib/faro/faro-agent"));
    }
}
