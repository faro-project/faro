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
/// rpm's database is asked with `rpm -qf`. `Ok(None)` when none owns it (a
/// build copied by hand): such a service doesn't update itself. An error
/// when rpm doesn't say, as while another program has its database locked:
/// that is no answer, so ask again later.
#[cfg(target_os = "linux")]
pub fn installed_format(program: &str) -> std::io::Result<Option<PackageFormat>> {
    if std::fs::read_to_string("/var/lib/dpkg/info/faro.list")
        .is_ok_and(|l| dpkg_list_owns(&l, program))
    {
        return Ok(Some(PackageFormat::Deb));
    }
    if let Ok(entries) = std::fs::read_dir("/var/lib/pacman/local") {
        for e in entries.flatten() {
            let name = e.file_name();
            if name.to_str().is_some_and(pacman_entry_is_faro)
                && std::fs::read_to_string(e.path().join("files"))
                    .is_ok_and(|f| pacman_files_own(&f, program))
            {
                return Ok(Some(PackageFormat::Pacman));
            }
        }
    }
    let mut rpm = std::process::Command::new("/usr/bin/rpm");
    rpm.args(["-qf", "--queryformat", "%{NAME}", program])
        .env_clear()
        .env("LC_ALL", "C");
    let ours = match answer_within(&mut rpm, RPM_LIMIT) {
        Ok(said) => rpm_says_faro(&said)?,
        // No rpm on this computer.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    Ok(ours.then_some(PackageFormat::Rpm))
}

/// Whether what `rpm -qf` printed names Faro's package. It fails both when
/// no package has the file and when it can't read its database, and prints
/// "not owned by any package" for either; only the second is an error too.
#[cfg(target_os = "linux")]
fn rpm_says_faro(said: &std::process::Output) -> std::io::Result<bool> {
    if said.status.success() {
        return Ok(said.stdout == crate::pkgfile::PACKAGE_NAME.as_bytes());
    }
    if said.status.code().is_some() && said.stderr.is_empty() {
        return Ok(false);
    }
    Err(std::io::Error::other(
        "rpm can't say which package a file is from",
    ))
}

/// How long rpm may take to say who owns a file. It can wait for its
/// database without end.
#[cfg(target_os = "linux")]
const RPM_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// What a program that says little prints, and how it ends. One that isn't
/// done in time is killed: [`std::io::ErrorKind::TimedOut`].
#[cfg(target_os = "linux")]
fn answer_within(
    command: &mut std::process::Command,
    limit: std::time::Duration,
) -> std::io::Result<std::process::Output> {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let until = Instant::now() + limit;
    while child.try_wait()?.is_none() {
        if Instant::now() >= until {
            let _ = child.kill();
            // One that is stuck in the kernel doesn't end at once.
            std::thread::spawn(move || child.wait());
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "{} didn't answer in {} seconds",
                    command.get_program().to_string_lossy(),
                    limit.as_secs()
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output()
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
    fn sh(script: &str, limit: u64) -> std::io::Result<std::process::Output> {
        let mut sh = std::process::Command::new("/bin/sh");
        answer_within(
            sh.args(["-c", script]),
            std::time::Duration::from_secs(limit),
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_program_that_does_not_answer_is_not_waited_for() {
        use std::io::ErrorKind;
        use std::time::{Duration, Instant};
        assert_eq!(sh("printf faro", 60).unwrap().stdout, b"faro");
        let began = Instant::now();
        let e = sh("exec sleep 60", 1).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TimedOut);
        assert_eq!(e.to_string(), "/bin/sh didn't answer in 1 seconds");
        assert!(began.elapsed() < Duration::from_secs(30));
        let mut none = std::process::Command::new("/nonexistent/rpm");
        let e = answer_within(&mut none, Duration::from_secs(1)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotFound);
    }

    /// What rpm 4.18 prints in each case.
    #[cfg(target_os = "linux")]
    #[test]
    fn rpm_that_cannot_say_is_not_a_no() {
        let says = |script| rpm_says_faro(&sh(script, 60).unwrap());
        assert!(says("printf faro").unwrap());
        assert!(!says("printf other").unwrap());
        let nobody = "echo 'file /x is not owned by any package'; exit 1";
        assert!(!says(nobody).unwrap());
        let broken = format!("echo 'error: cannot open Packages database' >&2; {nobody}");
        assert!(says(&broken).is_err());
        assert!(says("kill -9 $$").is_err());
    }

    /// By hand, with the computer's own rpm: which format `FARO_PROGRAM` was
    /// installed from.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs rpm and a file to ask about"]
    fn asked_of_this_computer() {
        let program = std::env::var("FARO_PROGRAM").unwrap();
        println!("{:?}", installed_format(&program));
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
