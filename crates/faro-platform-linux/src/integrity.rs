//! Who can change Faro's files (LINUX.md §5.3 rule 2, §8.1
//! `integrity_failure`).
//!
//! Every program and data file the package installs, and every directory
//! above it up to `/`, must be owned by root and writable by nobody else:
//! otherwise someone other than root could swap the agent the service
//! trusts, or the model it checks frames with. A drop-in that changes
//! `faro-service.service` is reported too, since it can change how the
//! service runs.
//!
//! The rule ([`mode_problem`]) is pure and tested everywhere; the walking
//! is Linux only.

/// What is wrong with one path's owner and mode, or `None`.
///
/// Group or world write is allowed only with the sticky bit on a
/// directory (`/tmp`), which is never on Faro's paths anyway, so it is
/// refused here too.
pub fn mode_problem(owner: u32, mode: u32) -> Option<String> {
    if owner != 0 {
        return Some(format!("owned by uid {owner}, not root"));
    }
    if mode & 0o022 != 0 {
        return Some(format!(
            "mode {:o} lets others than root change it",
            mode & 0o7777
        ));
    }
    None
}

/// The paths the service checks (LINUX.md §8.1), most important first.
pub fn checked_paths() -> Vec<&'static str> {
    use crate::layout as l;
    vec![
        l::AGENT_PROGRAM,
        l::SERVICE_PROGRAM,
        l::UNINSTALL_PROGRAM,
        l::PROGRAM_DIR,
        l::UPDATE_ROOT,
        l::DATA_DIR,
        l::UNIT_FILE,
        l::POLKIT_POLICY,
        l::GNOME_EXTENSION_DIR,
        l::DESKTOP_FILE,
    ]
}

#[cfg(target_os = "linux")]
pub use imp::*;

#[cfg(target_os = "linux")]
mod imp {
    use super::{checked_paths, mode_problem};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    /// The first problem with `path` or a directory above it, as an
    /// `integrity_failure` component's detail, or `None`. A path that
    /// doesn't exist is not this check's business (the package may not
    /// ship it on this distribution); the caller decides about the agent.
    pub fn path_tamper(path: &Path) -> Option<String> {
        let mut p = Some(path);
        while let Some(cur) = p {
            match std::fs::symlink_metadata(cur) {
                Ok(m) => {
                    if m.file_type().is_symlink() {
                        // `/lib` → `/usr/lib` on merged-/usr systems is
                        // root's; a link elsewhere is checked by what it
                        // points to, which `metadata` follows.
                        if let Ok(t) = std::fs::metadata(cur) {
                            if let Some(why) = mode_problem(t.uid(), t.mode()) {
                                return Some(format!("{}: {why}", cur.display()));
                            }
                        }
                        if let Some(why) = mode_problem(m.uid(), 0) {
                            return Some(format!("{}: {why}", cur.display()));
                        }
                    } else if let Some(why) = mode_problem(m.uid(), m.mode()) {
                        return Some(format!("{}: {why}", cur.display()));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && cur == path => return None,
                Err(e) => return Some(format!("{}: cannot be read ({e})", cur.display())),
            }
            p = cur.parent();
        }
        None
    }

    /// The agent's file: it must exist, and only root may change it.
    pub fn program_tamper(program: &Path) -> Option<String> {
        if !program.is_file() {
            return Some(format!("{} is missing", program.display()));
        }
        path_tamper(program)
    }

    /// Every problem with Faro's installed files and the unit's drop-ins,
    /// as `integrity_failure` components. Run as root, every minute.
    pub fn installed_files_tamper() -> Vec<String> {
        let mut out: Vec<String> = checked_paths()
            .into_iter()
            .filter_map(|p| path_tamper(Path::new(p)))
            .map(|why| format!("program files: {why}"))
            .collect();
        for dir in crate::layout::UNIT_DROPIN_DIRS {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for e in entries.flatten() {
                    out.push(format!(
                        "service settings: a drop-in changes {} ({})",
                        crate::layout::UNIT_NAME,
                        e.path().display()
                    ));
                }
            }
        }
        out
    }

    /// The agent's first act (LINUX.md §5.3 rule 3): nobody but root may
    /// attach a debugger to it or read or write its memory through
    /// `/proc/<pid>/mem`, whose files then belong to root.
    pub fn forbid_dumping() -> std::io::Result<()> {
        // SAFETY: prctl with integer arguments.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_root_may_change_faros_files() {
        assert_eq!(mode_problem(0, 0o100755), None);
        assert_eq!(mode_problem(0, 0o40755), None);
        assert!(mode_problem(1000, 0o100755).unwrap().contains("uid 1000"));
        assert!(mode_problem(0, 0o100775).unwrap().contains("775"));
        assert!(mode_problem(0, 0o41777).is_some());
        assert!(checked_paths().contains(&crate::layout::AGENT_PROGRAM));
    }
}
