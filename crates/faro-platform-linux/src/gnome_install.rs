//! Faro's GNOME Shell extension, put where GNOME Shell looks for it
//! (docs/LINUX.md §7.1, §13.4).
//!
//! The extension exists twice, because GNOME 45 changed how extensions are
//! loaded, and GNOME looks for it in one directory
//! ([`layout::GNOME_EXTENSION_DIR`]). So the packages install both copies
//! where GNOME doesn't look ([`layout::GNOME_EXTENSION_SOURCE`]), and the
//! service, which is root, puts the one for this computer's GNOME in place:
//! at its start, and in its look of every minute when GNOME Shell's program
//! or the packaged copies changed. One mechanism serves the three package
//! formats, and follows an upgrade of the distribution (Ubuntu 22.04 to
//! 24.04 is GNOME 42 to 46) and a GNOME installed after Faro.
//!
//! * **Outside the package database.** dpkg, rpm and pacman don't know the
//!   directory. The packages' removal script deletes it
//!   (`installers/linux/scripts/postremove`).
//! * **GNOME sees it at the next login,** as with any new extension.
//! * **Whole or not at all.** The new copy is written beside the extensions'
//!   directory and exchanged for the old one in one step, so GNOME never
//!   finds half of it.
//! * **Then it is watched.** A copy that this service put there, or found in
//!   order, and that is no longer what the package has, is an
//!   `integrity_failure` (§8.1). It is put right at the service's next
//!   start, not at once: the report needs a second look to find it. A
//!   service that starts can't tell a changed copy from an older version's,
//!   so it replaces either without a report: a change made just before a
//!   restart of the service is only in its log.
//! * **Where `/usr` can't be written** (an image-based system, a read-only
//!   mount) it can't be put in place. The service's log says so once, and
//!   `faro-service status` always; that isn't tampering, and allies aren't
//!   told. The app in front then isn't known on GNOME's Wayland session.
//! * **No GNOME Shell, or one older than 42:** nothing is done.
//!
//! Which copy fits which GNOME ([`Variant::of`]) and how the version is read
//! ([`release`]) is pure and tested everywhere.

/// One of the two copies of the extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    /// An ES module: GNOME 45 and later.
    Esm,
    /// GNOME 42 to 44.
    Legacy,
}

impl Variant {
    /// The copy for a GNOME release, or `None` for one too old for either.
    /// A release newer than any the extension lists gets the newer copy:
    /// GNOME then says itself that it is out of date, and so do we (§7.1).
    pub fn of(release: u32) -> Option<Variant> {
        match release {
            0..=41 => None,
            42..=44 => Some(Variant::Legacy),
            _ => Some(Variant::Esm),
        }
    }

    /// Its directory below [`crate::layout::GNOME_EXTENSION_SOURCE`].
    pub fn dir(self) -> &'static str {
        match self {
            Variant::Esm => "esm",
            Variant::Legacy => "legacy",
        }
    }
}

/// The release in what `gnome-shell --version` prints (`GNOME Shell 46.0`,
/// `GNOME Shell 47.beta`). The releases before 40 were 3.38 and so on.
pub fn release(said: &str) -> Option<u32> {
    let number = said.trim().strip_prefix("GNOME Shell ")?;
    let digits = number.split(|c: char| !c.is_ascii_digit()).next()?;
    digits.parse().ok()
}

#[cfg(target_os = "linux")]
pub use imp::*;

#[cfg(target_os = "linux")]
mod imp {
    use super::{release, Variant};
    use crate::{integrity, layout, session_programs};
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::io::{self, ErrorKind, Read};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::Duration;

    /// No file of the extension's is near this.
    const MAX_FILE: u64 = 1024 * 1024;
    /// How long GNOME Shell may take to say its version.
    const VERSION_LIMIT: Duration = Duration::from_secs(10);
    /// Where a new copy is made, beside the directory GNOME looks through.
    const NEW: &str = "/usr/share/gnome-shell/.faro-extension.new";

    /// What is in a copy: a file's contents by its name. `None` for what
    /// isn't an ordinary file of the package's owner and mode.
    type Files = BTreeMap<OsString, Option<Vec<u8>>>;

    /// What tells that a program file is another one.
    type Stamp = (u64, u64, u64, i64, i64);

    /// The extension on this computer, as the service keeps it.
    pub struct Extension {
        root: PathBuf,
        ask: fn(&Path) -> io::Result<String>,
        /// GNOME Shell's program, and the release it said it is.
        shell: Option<(Stamp, u32)>,
        /// What was put in place, or found there in order.
        placed: Option<(Variant, Files)>,
        /// What the log has already.
        said: Option<String>,
    }

    /// What is to be done, by what is there.
    enum Wanted {
        /// No GNOME Shell, or no packaged copy.
        Nothing,
        /// GNOME of this release is older than the extension.
        TooOld(u32),
        This(u32, Variant, Files),
    }

    impl Default for Extension {
        fn default() -> Self {
            Self::below(Path::new("/"), said_by)
        }
    }

    impl Extension {
        /// With another directory for `/`, and another way to ask a GNOME
        /// Shell for its version (tests).
        pub fn below(root: &Path, ask: fn(&Path) -> io::Result<String>) -> Self {
            Extension {
                root: root.to_owned(),
                ask,
                shell: None,
                placed: None,
                said: None,
            }
        }

        fn at(&self, path: &str) -> PathBuf {
            self.root.join(path.trim_start_matches('/'))
        }

        /// Put the right copy in place where it isn't yet, and give what
        /// somebody changed since, as `integrity_failure` components. Needs
        /// root.
        pub fn look(&mut self) -> Vec<String> {
            let (trouble, tamper) = match self.keep() {
                Ok(tamper) => (None, tamper),
                Err(e) => (Some(e.to_string()), Vec::new()),
            };
            if trouble != self.said {
                if let Some(why) = &trouble {
                    tracing::error!(error = %why, "Faro's GNOME Shell extension can't be put in place, so the app in front isn't known on GNOME's Wayland session");
                }
                self.said = trouble;
            }
            tamper
        }

        fn keep(&mut self) -> io::Result<Vec<String>> {
            let Wanted::This(release, variant, packaged) = self.wanted()? else {
                return Ok(Vec::new());
            };
            let dir = self.at(layout::GNOME_EXTENSION_DIR);
            let there = files(&dir, true)?;
            if self
                .placed
                .as_ref()
                .is_some_and(|(v, f)| (*v, f) == (variant, &packaged))
            {
                return Ok(differences(&packaged, there.as_ref()));
            }
            if there.as_ref() != Some(&packaged) {
                self.place(&dir, &packaged)?;
                tracing::info!(
                    gnome = release,
                    copy = variant.dir(),
                    "put Faro's GNOME Shell extension in place; GNOME loads it at the next login"
                );
            }
            self.placed = Some((variant, packaged));
            Ok(Vec::new())
        }

        /// How the extension stands, for `faro-service status`; `None` where
        /// there is nothing to say. Changes nothing.
        pub fn status(&mut self) -> Option<String> {
            let (release, packaged) = match self.wanted() {
                Ok(Wanted::Nothing) => return None,
                Ok(Wanted::TooOld(release)) => {
                    return Some(format!("none for GNOME {release}, which is too old"))
                }
                Ok(Wanted::This(release, _, packaged)) => (release, packaged),
                Err(e) => return Some(format!("not known: {e}")),
            };
            let dir = self.at(layout::GNOME_EXTENSION_DIR);
            Some(match files(&dir, true) {
                Ok(Some(there)) if there == packaged => format!("installed, for GNOME {release}"),
                Err(e) => format!("not known: {e}"),
                // Something is there: another version's copy, or a changed
                // one. Which of the two isn't known here.
                Ok(_) if std::fs::symlink_metadata(&dir).is_ok() => {
                    let what = format!(
                        "what is installed is not the packaged copy for GNOME {release} \
                         (changed, or of another version)"
                    );
                    match writable(&dir) {
                        Err(e) => format!("{what}, and can't be replaced: {e}"),
                        Ok(()) => format!(
                            "{what}; the service replaces it when it starts, and the packaged \
                             one is loaded at the login after that"
                        ),
                    }
                }
                Ok(_) => match writable(&dir) {
                    Err(e) => format!("not installed: {e}"),
                    Ok(()) => "not installed yet; the service does it when it starts, and it is \
                         loaded at the login after that"
                        .to_owned(),
                },
            })
        }

        fn wanted(&mut self) -> io::Result<Wanted> {
            let Some(release) = self.release()? else {
                return Ok(Wanted::Nothing);
            };
            let Some(variant) = Variant::of(release) else {
                return Ok(Wanted::TooOld(release));
            };
            let source = self.at(layout::GNOME_EXTENSION_SOURCE).join(variant.dir());
            // Missing packaged files are `integrity`'s to report.
            Ok(match files(&source, false)? {
                Some(packaged) if !packaged.is_empty() => Wanted::This(release, variant, packaged),
                _ => Wanted::Nothing,
            })
        }

        /// Which GNOME this computer has. It is asked again when the
        /// program's file is another one.
        fn release(&mut self) -> io::Result<Option<u32>> {
            for path in session_programs::GNOME_SHELL {
                let program = self.at(path);
                let m = match std::fs::metadata(&program) {
                    Ok(m) => m,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => return Err(about(&program, e)),
                };
                let stamp = (m.dev(), m.ino(), m.size(), m.ctime(), m.ctime_nsec());
                if let Some((_, known)) = self.shell.filter(|(s, _)| *s == stamp) {
                    return Ok(Some(known));
                }
                let said = (self.ask)(&program).and_then(|said| {
                    release(&said).ok_or_else(|| {
                        io::Error::other(format!("{} doesn't say its version", program.display()))
                    })
                });
                let release = match (said, self.shell) {
                    (Ok(release), _) => release,
                    // In the middle of an upgrade it may not run. The next
                    // look asks again.
                    (Err(e), Some((_, before))) => {
                        tracing::debug!(error = %e, "GNOME Shell's version isn't known now");
                        return Ok(Some(before));
                    }
                    (Err(e), None) => return Err(e),
                };
                self.shell = Some((stamp, release));
                return Ok(Some(release));
            }
            Ok(None)
        }

        fn place(&self, dir: &Path, packaged: &Files) -> io::Result<()> {
            let new = self.at(NEW);
            discard(&new).map_err(|e| about(&new, e))?;
            let place = || -> io::Result<()> {
                let parent = dir.parent().unwrap_or(dir);
                // GNOME needn't have made it. Its own directory has to be
                // there, or there is no GNOME to do this for.
                if !parent.exists() {
                    std::fs::DirBuilder::new().mode(0o755).create(parent)?;
                    std::fs::set_permissions(parent, PermissionsExt::from_mode(0o755))?;
                }
                std::fs::DirBuilder::new().mode(0o700).create(&new)?;
                for (name, contents) in packaged {
                    let Some(contents) = contents else { continue };
                    let path = new.join(name);
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&path)?;
                    io::Write::write_all(&mut file, contents)?;
                    file.set_permissions(PermissionsExt::from_mode(0o644))?;
                    file.sync_all()?;
                }
                std::fs::set_permissions(&new, PermissionsExt::from_mode(0o755))?;
                swap(&new, dir)
            };
            let done = place().map_err(|e| about(dir, e));
            // The old copy, or what was made of the new one.
            let _ = discard(&new);
            done
        }
    }

    fn about(path: &Path, e: io::Error) -> io::Error {
        io::Error::new(e.kind(), format!("{}: {e}", path.display()))
    }

    /// What `program --version` prints.
    fn said_by(program: &Path) -> io::Result<String> {
        // Root doesn't run what others can change.
        if let Some(why) = integrity::others_can_change(program) {
            return Err(io::Error::other(why));
        }
        let mut c = Command::new(program);
        c.arg("--version")
            .env_clear()
            .env("LC_ALL", "C")
            .current_dir("/");
        let out = crate::install_cmd::answer_within(&mut c, VERSION_LIMIT)?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "{} --version failed ({})",
                program.display(),
                out.status
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// The files in the directory `dir`; `None` when it isn't there, or is a
    /// link or no directory. `exact`: owner and modes have to be the
    /// package's too.
    fn files(dir: &Path, exact: bool) -> io::Result<Option<Files>> {
        let ours = |m: &std::fs::Metadata, mode: u32| {
            !exact || (m.uid() == owner() && m.mode() & 0o7777 == mode)
        };
        match std::fs::symlink_metadata(dir) {
            Ok(m) if m.is_dir() && ours(&m, 0o755) => {}
            Ok(_) => return Ok(None),
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return Ok(None)
            }
            Err(e) => return Err(about(dir, e)),
        }
        let mut out = Files::new();
        for entry in std::fs::read_dir(dir).map_err(|e| about(dir, e))? {
            let entry = entry.map_err(|e| about(dir, e))?;
            let path = entry.path();
            let read = || -> io::Result<Option<Vec<u8>>> {
                let m = std::fs::symlink_metadata(&path)?;
                if !m.is_file() || !ours(&m, 0o644) || m.len() > MAX_FILE {
                    return Ok(None);
                }
                let mut contents = Vec::new();
                std::fs::File::open(&path)?
                    .take(MAX_FILE + 1)
                    .read_to_end(&mut contents)?;
                Ok(Some(contents))
            };
            match read() {
                Ok(contents) => out.insert(entry.file_name(), contents),
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(about(&path, e)),
            };
        }
        Ok(Some(out))
    }

    /// Whose the files are: root's. In a test, whoever runs it.
    fn owner() -> u32 {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() }
    }

    /// What of the packaged files isn't there, or is another.
    fn differences(packaged: &Files, there: Option<&Files>) -> Vec<String> {
        let dir = Path::new(layout::GNOME_EXTENSION_DIR);
        let Some(there) = there else {
            return vec![format!(
                "program files: {} is missing or was changed",
                dir.display()
            )];
        };
        let mut out = Vec::new();
        for (name, contents) in packaged {
            let what = match there.get(name) {
                None => "is missing",
                Some(now) if now != contents => "is not the packaged one",
                Some(_) => continue,
            };
            out.push(format!(
                "program files: {} {what}",
                dir.join(name).display()
            ));
        }
        for name in there.keys().filter(|n| !packaged.contains_key(*n)) {
            let path = dir.join(name);
            out.push(format!("program files: {} is not Faro's", path.display()));
        }
        out
    }

    /// Whether a directory could be made at `dir`.
    fn writable(dir: &Path) -> io::Result<()> {
        let there = dir.ancestors().skip(1).find(|p| p.exists());
        let there = there.unwrap_or(Path::new("/"));
        let path = std::ffi::CString::new(there.as_os_str().as_bytes())?;
        // SAFETY: a NUL-terminated path.
        if unsafe { libc::access(path.as_ptr(), libc::W_OK) } == 0 {
            Ok(())
        } else {
            Err(about(there, io::Error::last_os_error()))
        }
    }

    /// Remove whatever is at `path`, not following a link.
    fn discard(path: &Path) -> io::Result<()> {
        let removed = match std::fs::symlink_metadata(path) {
            Ok(m) if m.is_dir() => std::fs::remove_dir_all(path),
            Ok(_) => std::fs::remove_file(path),
            Err(e) => Err(e),
        };
        match removed {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Put `new` at `to`; what was there is at `new` then.
    fn swap(new: &Path, to: &Path) -> io::Result<()> {
        if std::fs::symlink_metadata(to).is_err() {
            return std::fs::rename(new, to);
        }
        let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes());
        let (a, b) = (c(new)?, c(to)?);
        // SAFETY: two NUL-terminated paths.
        let done = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                a.as_ptr(),
                libc::AT_FDCWD,
                b.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        };
        if done == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        // A file system that can't exchange (some network and stacked ones):
        // in two steps.
        if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) {
            discard(to)?;
            return std::fs::rename(new, to);
        }
        Err(e)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::symlink;

        const PROGRAM: &str = "/usr/bin/gnome-shell";
        const DIR: &str = layout::GNOME_EXTENSION_DIR;

        struct Computer(tempfile::TempDir, Extension);

        impl Computer {
            /// With both packaged copies and a GNOME.
            fn new(gnome: &str) -> Computer {
                let tmp = tempfile::tempdir().unwrap();
                let ask = |p: &Path| std::fs::read_to_string(p);
                let extension = Extension::below(tmp.path(), ask);
                let c = Computer(tmp, extension);
                for copy in ["esm", "legacy"] {
                    for file in ["extension.js", "metadata.json"] {
                        c.write(&source(copy, file), &format!("{copy} {file}"));
                    }
                }
                c.gnome(gnome);
                c
            }

            fn at(&self, path: &str) -> PathBuf {
                self.1.at(path)
            }

            fn write(&self, path: &str, text: &str) {
                let path = self.at(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                let _ = std::fs::remove_file(&path);
                std::fs::write(&path, text).unwrap();
                std::fs::set_permissions(&path, PermissionsExt::from_mode(0o644)).unwrap();
            }

            fn gnome(&self, version: &str) {
                std::fs::create_dir_all(self.at("/usr/share/gnome-shell")).unwrap();
                self.write(PROGRAM, version);
            }

            fn has(&self) -> String {
                std::fs::read_to_string(self.at(DIR).join("extension.js")).unwrap()
            }

            fn look(&mut self) -> Vec<String> {
                let found = self.1.look();
                assert!(!self.at(NEW).exists(), "nothing is left behind");
                found
            }
        }

        fn source(copy: &str, file: &str) -> String {
            format!("{}/{copy}/{file}", layout::GNOME_EXTENSION_SOURCE)
        }

        #[test]
        fn the_copy_for_this_gnome_and_for_the_next_one() {
            let mut c = Computer::new("GNOME Shell 42.9\n");
            assert!(c.1.status().unwrap().starts_with("not installed yet"));
            assert_eq!(c.look(), [""; 0]);
            assert_eq!(c.has(), "legacy extension.js");
            let mode = |p: PathBuf| std::fs::metadata(p).unwrap().mode() & 0o7777;
            assert_eq!(mode(c.at(DIR)), 0o755);
            assert_eq!(mode(c.at(DIR).parent().unwrap().to_owned()), 0o755);
            assert_eq!(mode(c.at(DIR).join("extension.js")), 0o644);
            assert_eq!(mode(c.at(DIR).join("metadata.json")), 0o644);
            assert_eq!(c.1.status().unwrap(), "installed, for GNOME 42");
            // The distribution is upgraded while the service runs.
            c.gnome("GNOME Shell 46.0\n");
            let status = c.1.status().unwrap();
            assert!(status.contains("not the packaged copy for GNOME 46"));
            assert_eq!(c.look(), [""; 0]);
            assert_eq!(c.has(), "esm extension.js");
            // Half way through one GNOME Shell doesn't run: as it was.
            c.gnome("error while loading shared libraries");
            assert_eq!(c.look(), [""; 0]);
            assert_eq!(c.has(), "esm extension.js");
            assert!(c.1.said.is_none());
            c.gnome("GNOME Shell 44.1");
            assert_eq!(c.look(), [""; 0]);
            assert_eq!(c.has(), "legacy extension.js");
            // A service that starts then has no answer to go by.
            c.gnome("error while loading shared libraries");
            c.1 = Extension::below(c.0.path(), c.1.ask);
            assert_eq!(c.look(), [""; 0]);
            assert!(c.1.said.is_some());
            assert_eq!(c.has(), "legacy extension.js");
        }

        #[test]
        fn an_update_of_faro_is_no_tampering() {
            let mut c = Computer::new("GNOME Shell 46.0");
            c.look();
            // The package's new files are there, and the old service still
            // runs.
            c.write(&source("esm", "extension.js"), "newer");
            assert_eq!(c.look(), [""; 0]);
            assert_eq!(c.has(), "newer");
        }

        #[test]
        fn what_somebody_changed_is_found_and_put_right_at_the_next_start() {
            let mut c = Computer::new("GNOME Shell 46.0");
            c.look();
            let here = |file: &str, what: &str| format!("program files: {DIR}/{file} {what}");
            c.write(&format!("{DIR}/extension.js"), "another");
            c.write(&format!("{DIR}/more.js"), "more");
            let mode = PermissionsExt::from_mode(0o600);
            std::fs::set_permissions(c.at(DIR).join("metadata.json"), mode).unwrap();
            let want = [
                here("extension.js", "is not the packaged one"),
                here("metadata.json", "is not the packaged one"),
                here("more.js", "is not Faro's"),
            ];
            assert_eq!(c.look(), want);
            assert_eq!(c.look(), want, "also at the second look");
            let changed = "what is installed is not the packaged copy for GNOME 46 (changed";
            assert!(c.1.status().unwrap().starts_with(changed));
            std::fs::remove_dir_all(c.at(DIR)).unwrap();
            assert!(c.1.status().unwrap().starts_with("not installed yet"));
            let gone = format!("program files: {DIR} is missing or was changed");
            assert_eq!(c.look(), [gone.as_str()]);
            symlink("/tmp", c.at(DIR)).unwrap();
            assert!(c.1.status().unwrap().starts_with(changed));
            assert_eq!(c.look(), [gone]);
            // The next service, over the link.
            c.1 = Extension::below(c.0.path(), c.1.ask);
            assert_eq!(c.look(), [""; 0]);
            assert!(std::fs::symlink_metadata(c.at(DIR)).unwrap().is_dir());
            assert_eq!(c.has(), "esm extension.js");
        }

        #[test]
        fn nothing_is_done_without_gnome_or_a_package() {
            let mut c = Computer::new("GNOME Shell 3.38.5");
            assert_eq!(c.look(), [""; 0]);
            assert!(!c.at(DIR).exists());
            assert_eq!(c.1.status().unwrap(), "none for GNOME 3, which is too old");
            std::fs::remove_file(c.at(PROGRAM)).unwrap();
            assert_eq!(c.look(), [""; 0]);
            assert_eq!(c.1.status(), None);
            c.gnome("GNOME Shell 46.0");
            std::fs::remove_dir_all(c.at(layout::GNOME_EXTENSION_SOURCE)).unwrap();
            assert_eq!(c.look(), [""; 0]);
            assert!(!c.at(DIR).exists());
            assert_eq!(c.1.status(), None);
        }

        /// Not as root, whom no mode stops.
        #[test]
        fn a_place_that_cannot_be_written_is_said() {
            if owner() == 0 {
                eprintln!("skipped: root can write everywhere");
                return;
            }
            let mut c = Computer::new("GNOME Shell 46.0");
            let share = c.at("/usr/share/gnome-shell");
            std::fs::set_permissions(&share, PermissionsExt::from_mode(0o555)).unwrap();
            assert_eq!(c.look(), [""; 0], "which is no tampering");
            assert!(c.1.said.as_ref().unwrap().contains("ermission denied"));
            let status = c.1.status().unwrap();
            assert!(status.starts_with("not installed: "), "{status}");
            std::fs::set_permissions(&share, PermissionsExt::from_mode(0o755)).unwrap();
            assert_eq!(c.look(), [""; 0]);
            assert_eq!(c.has(), "esm extension.js");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn which_copy_a_gnome_gets() {
        for (said, want) in [
            ("GNOME Shell 42.9\n", Some(Variant::Legacy)),
            ("GNOME Shell 43.9", Some(Variant::Legacy)),
            ("GNOME Shell 44.0", Some(Variant::Legacy)),
            ("GNOME Shell 45.rc", Some(Variant::Esm)),
            ("GNOME Shell 46.0", Some(Variant::Esm)),
            ("GNOME Shell 51.1", Some(Variant::Esm)),
            ("GNOME Shell 99", Some(Variant::Esm)),
            ("GNOME Shell 41.4", None),
            ("GNOME Shell 3.38.4", None),
        ] {
            let release = release(said).unwrap();
            assert_eq!(Variant::of(release), want, "{said}");
        }
        for said in ["", "GNOME Shell", "GNOME Shell x", "mutter 46.0"] {
            assert_eq!(release(said), None, "{said}");
        }
    }

    /// The two copies' own lists say the same.
    #[test]
    fn each_copy_lists_the_releases_it_is_for() {
        let installers = concat!(env!("CARGO_MANIFEST_DIR"), "/../../installers/linux");
        for variant in [Variant::Esm, Variant::Legacy] {
            let path = format!(
                "{installers}/gnome-shell-extension/{}/metadata.json",
                variant.dir()
            );
            let metadata: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            for r in metadata["shell-version"].as_array().unwrap() {
                let r = r.as_str().unwrap().parse().unwrap();
                assert_eq!(Variant::of(r), Some(variant), "GNOME {r}");
            }
        }
    }
}
