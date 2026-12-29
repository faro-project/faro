//! Who can change Faro's files (LINUX.md §5.3 rule 2, §8.1
//! `integrity_failure`).
//!
//! Every program and data file the package installs ([`checked_paths`], and
//! everything below its directories), and every directory above it up to
//! `/`, must be owned by root and writable by nobody else: otherwise someone
//! other than root could swap the agent the service trusts, or the model it
//! checks frames with. The files that Faro can't do without
//! ([`REQUIRED`]) must be there, where a package installed them.
//!
//! What changes how the service runs is reported too: a unit in the place of
//! the package's, and drop-ins ([`crate::layout::UNIT_OVERRIDE_DIRS`]). Two
//! looks find them, because each sees what the other can't: systemd says
//! which files it goes by now, wherever they are ([`loaded_unit`]), and the
//! directories show what it will go by once it reads them again. The second
//! is all there is when systemd doesn't answer.
//!
//! All of this takes root to do, or a fault in a package. It is a second
//! line of defence.
//!
//! The rule ([`mode_problem`]) is pure and tested everywhere; the walking
//! is Linux only.

use std::path::{Path, PathBuf};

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

/// The paths the service checks (LINUX.md §8.1), most important first. All
/// that is below a directory is checked with it.
pub fn checked_paths() -> Vec<&'static str> {
    use crate::layout as l;
    vec![
        l::AGENT_PROGRAM,
        l::SERVICE_PROGRAM,
        l::UNINSTALL_PROGRAM,
        l::PROGRAM_DIR,
        l::SERVICE_LINK,
        l::PIPEWIRE_CLIENT_CONF,
        l::UPDATE_ROOT,
        l::MODEL_MANIFEST,
        l::DOMAINS_MANIFEST,
        l::DATA_DIR,
        l::UNIT_FILE,
        l::CONFIG_FILE,
        l::POLKIT_POLICY,
        l::GNOME_EXTENSION_DIR,
        l::DESKTOP_FILE,
    ]
}

/// The files that must be there on an installed Faro. Not the GNOME Shell
/// extension where GNOME looks for it, which isn't on every computer and is
/// [`crate::gnome_install`]'s to watch, nor the model and the lists,
/// which the service reports itself when it can't load them.
pub const REQUIRED: &[&str] = &[
    crate::layout::AGENT_PROGRAM,
    crate::layout::UNIT_FILE,
    crate::layout::DESKTOP_FILE,
    crate::layout::POLKIT_POLICY,
    crate::layout::PIPEWIRE_CLIENT_CONF,
    "/usr/share/faro/gnome-shell-extension/esm/extension.js",
    "/usr/share/faro/gnome-shell-extension/esm/metadata.json",
    "/usr/share/faro/gnome-shell-extension/legacy/extension.js",
    "/usr/share/faro/gnome-shell-extension/legacy/metadata.json",
];

/// What systemd goes by for Faro's unit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadedUnit {
    /// `FragmentPath`: empty for a unit whose file is gone.
    pub fragment: PathBuf,
    /// `DropInPaths`.
    pub drop_ins: Vec<PathBuf>,
}

/// Whether a drop-in at `path` is one a distribution gives every service.
fn is_the_distributions(path: &Path) -> bool {
    use crate::layout::{ALL_SERVICES_DROPIN_DIR, UNIT_DIR};
    // systemd names it by `/lib` where that is a link.
    [UNIT_DIR, "/lib/systemd/system"]
        .iter()
        .any(|d| path.starts_with(Path::new(d).join(ALL_SERVICES_DROPIN_DIR)))
}

fn drop_in(path: &Path) -> String {
    format!(
        "service settings: a drop-in changes {} ({})",
        crate::layout::UNIT_NAME,
        path.display()
    )
}

fn other_unit(path: &Path) -> String {
    format!(
        "service settings: another {} is in the place of the package's ({})",
        crate::layout::UNIT_NAME,
        path.display()
    )
}

#[cfg(target_os = "linux")]
pub use imp::*;

#[cfg(target_os = "linux")]
mod imp {
    use super::{
        checked_paths, drop_in, is_the_distributions, mode_problem, other_unit, LoadedUnit,
        REQUIRED,
    };
    use crate::layout;
    use std::ffi::OsString;
    use std::io::{self, ErrorKind};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Component, Path, PathBuf};
    use std::time::Duration;

    /// Go to `path` from `root` step by step, following links as the kernel
    /// does. The first step that others than root can change, or `None`.
    /// Where the path ends early, what is there is root's, and only root can
    /// make the rest.
    fn walk(root: &Path, path: &Path) -> Option<String> {
        let parts = |p: &Path| -> Vec<OsString> {
            let steps = p.components().rev().filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_owned()),
                Component::ParentDir => Some("..".into()),
                _ => None,
            });
            steps.collect()
        };
        let mut here = root.to_owned();
        let mut left = parts(path);
        let mut links = 0;
        let judge = |at: &Path, owner, mode| {
            mode_problem(owner, mode).map(|why| format!("{}: {why}", at.display()))
        };
        let unreadable =
            |at: &Path, e: io::Error| Some(format!("{}: cannot be read ({e})", at.display()));
        match std::fs::metadata(&here) {
            Ok(m) => {
                if let Some(why) = judge(&here, m.uid(), m.mode()) {
                    return Some(why);
                }
            }
            Err(e) => return unreadable(&here, e),
        }
        while let Some(part) = left.pop() {
            if part == ".." {
                if here != root {
                    here.pop();
                }
                continue;
            }
            let next = here.join(&part);
            let m = match std::fs::symlink_metadata(&next) {
                Ok(m) => m,
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                    return None
                }
                Err(e) => return unreadable(&next, e),
            };
            if !m.file_type().is_symlink() {
                if let Some(why) = judge(&next, m.uid(), m.mode()) {
                    return Some(why);
                }
                here = next;
                continue;
            }
            // A link has no mode of its own; who owns it could be anyone's
            // to replace only with its directory, which was judged.
            if let Some(why) = judge(&next, m.uid(), 0) {
                return Some(why);
            }
            links += 1;
            let to = match std::fs::read_link(&next) {
                Ok(_) if links > 40 => return unreadable(&next, ErrorKind::InvalidInput.into()),
                Ok(to) => to,
                Err(e) => return unreadable(&next, e),
            };
            if to.is_absolute() {
                here = root.to_owned();
            }
            left.extend(parts(&to));
        }
        None
    }

    /// The first step on the way to `path` that others than root can change,
    /// and why; `None` when root alone decides what is there, also where
    /// nothing is.
    pub fn others_can_change(path: &Path) -> Option<String> {
        walk(Path::new("/"), path)
    }

    /// The first problem with `path` or a directory above it, as an
    /// `integrity_failure` component's detail, or `None`. A path that
    /// doesn't exist is not this check's business (the package may not
    /// ship it on this distribution); [`REQUIRED`] is.
    pub fn path_tamper(path: &Path) -> Option<String> {
        others_can_change(path)
    }

    /// The agent's file: it must exist, and only root may change it.
    pub fn program_tamper(program: &Path) -> Option<String> {
        if !program.is_file() {
            return Some(format!("{} is missing", program.display()));
        }
        path_tamper(program)
    }

    /// Every problem with Faro's installed files and the unit's settings,
    /// as `integrity_failure` components. Run as root, every minute.
    ///
    /// `packaged`: a package installed Faro, so its files have to be there.
    /// `unit`: what systemd says, if it does.
    pub fn installed_files_tamper(packaged: bool, unit: Option<&LoadedUnit>) -> Vec<String> {
        tamper_below(Path::new("/"), packaged, unit)
    }

    /// As [`installed_files_tamper`], with another directory for `/` (tests).
    pub fn tamper_below(root: &Path, packaged: bool, unit: Option<&LoadedUnit>) -> Vec<String> {
        let at = |path: &Path| root.join(path.strip_prefix("/").unwrap_or(path));
        let mut out: Vec<String> = Vec::new();
        let mut add = |c: String| {
            if !out.contains(&c) {
                out.push(c);
            }
        };
        for path in checked_paths().into_iter().map(Path::new) {
            if let Some(why) = walk(root, path) {
                add(format!("program files: {why}"));
            }
            for why in below(&at(path), 0) {
                add(format!("program files: {why}"));
            }
        }
        for path in REQUIRED {
            if packaged && !at(Path::new(path)).exists() {
                add(format!("program files: {path} is missing"));
            }
        }
        for dir in layout::UNIT_OVERRIDE_DIRS.iter().chain([&layout::UNIT_DIR]) {
            let dir = Path::new(dir);
            let unit = dir.join(layout::UNIT_NAME);
            if dir != Path::new(layout::UNIT_DIR) && at(&unit).symlink_metadata().is_ok() {
                add(other_unit(&unit));
            }
            for name in layout::UNIT_DROPIN_DIRS {
                let Ok(entries) = std::fs::read_dir(at(&dir.join(name))) else {
                    continue;
                };
                for e in entries.flatten() {
                    let path = dir.join(name).join(e.file_name());
                    if !is_the_distributions(&path) {
                        add(drop_in(&path));
                    }
                }
            }
        }
        if let Some(unit) = unit {
            let whole = |p: &Path| std::fs::canonicalize(at(p)).ok();
            let packages = Path::new(layout::UNIT_FILE);
            // Its file may be named by another way to the same directory.
            let its = unit.fragment == packages || whole(&unit.fragment) == whole(packages);
            if !unit.fragment.as_os_str().is_empty() && !its {
                add(other_unit(&unit.fragment));
            }
            for path in unit.drop_ins.iter().filter(|p| !is_the_distributions(p)) {
                add(drop_in(path));
            }
        }
        out
    }

    /// What is wrong with anything below the directory `dir`. No link is
    /// followed.
    fn below(dir: &Path, depth: u32) -> Vec<String> {
        let is_dir = std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir());
        let entries = match std::fs::read_dir(dir) {
            // The package's directories are three deep at most.
            Ok(e) if is_dir && depth < 8 => e,
            _ => return Vec::new(),
        };
        let mut out = Vec::new();
        for path in entries.flatten().map(|e| e.path()) {
            if let Ok(m) = std::fs::symlink_metadata(&path) {
                let mode = if m.file_type().is_symlink() {
                    0
                } else {
                    m.mode()
                };
                match mode_problem(m.uid(), mode) {
                    Some(why) => out.push(format!("{}: {why}", path.display())),
                    None => out.extend(below(&path, depth + 1)),
                }
            }
        }
        out
    }

    /// What systemd goes by for Faro's unit; an error when it doesn't say,
    /// or knows no such unit.
    pub async fn loaded_unit() -> zbus::Result<LoadedUnit> {
        loaded_unit_on(zbus::connection::Builder::system()?).await
    }

    /// As [`loaded_unit`], on another bus (tests).
    pub async fn loaded_unit_on(bus: zbus::connection::Builder<'_>) -> zbus::Result<LoadedUnit> {
        const SYSTEMD: &str = "org.freedesktop.systemd1";
        let ask = async {
            let conn = bus.build().await?;
            let unit = conn
                .call_method(
                    Some(SYSTEMD),
                    "/org/freedesktop/systemd1",
                    Some("org.freedesktop.systemd1.Manager"),
                    "GetUnit",
                    &(layout::UNIT_NAME,),
                )
                .await?;
            let unit: zbus::zvariant::OwnedObjectPath = unit.body().deserialize()?;
            let property = async |name: &str| -> zbus::Result<zbus::zvariant::OwnedValue> {
                let value = conn
                    .call_method(
                        Some(SYSTEMD),
                        &unit,
                        Some("org.freedesktop.DBus.Properties"),
                        "Get",
                        &("org.freedesktop.systemd1.Unit", name),
                    )
                    .await?;
                value.body().deserialize()
            };
            let fragment = String::try_from(property("FragmentPath").await?)?;
            let drop_ins = Vec::<String>::try_from(property("DropInPaths").await?)?;
            Ok(LoadedUnit {
                fragment: fragment.into(),
                drop_ins: drop_ins.into_iter().map(PathBuf::from).collect(),
            })
        };
        tokio::time::timeout(Duration::from_secs(5), ask)
            .await
            .unwrap_or_else(|_| Err(io::Error::from(ErrorKind::TimedOut).into()))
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

    /// Everything the packages install is checked, and everything required is
    /// installed by them.
    #[test]
    fn the_packages_files_are_the_checked_ones() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let nfpm = manifest.join("../../installers/linux/nfpm.yaml.in");
        let nfpm = std::fs::read_to_string(nfpm).unwrap();
        let installed: Vec<&str> = nfpm
            .lines()
            .filter_map(|l| l.trim().strip_prefix("dst:"))
            .map(|d| d.trim().trim_matches('"'))
            .collect();
        assert!(installed.len() >= 9, "{installed:?}");
        let checked = checked_paths();
        for path in &installed {
            // The directories above a checked path are checked with it.
            let above = |c: &&str| Path::new(c).starts_with(path);
            assert!(
                checked
                    .iter()
                    .any(|c| Path::new(path).starts_with(c) || above(c)),
                "{path} is installed and not checked"
            );
        }
        for path in REQUIRED {
            assert!(
                checked.iter().any(|c| Path::new(path).starts_with(c)),
                "{path} is required and not checked"
            );
            assert!(
                installed.iter().any(|i| Path::new(path).starts_with(i)),
                "{path} is required and not installed"
            );
        }
    }

    #[test]
    fn a_distribution_s_drop_ins_for_every_service() {
        for (path, theirs) in [
            (
                "/usr/lib/systemd/system/service.d/10-timeout-abort.conf",
                true,
            ),
            ("/lib/systemd/system/service.d/x.conf", true),
            ("/etc/systemd/system/service.d/x.conf", false),
            (
                "/usr/lib/systemd/system/faro-service.service.d/x.conf",
                false,
            ),
        ] {
            assert_eq!(is_the_distributions(Path::new(path)), theirs, "{path}");
        }
    }
}

/// On a tree of files of the test's own. Only root can make files of root's:
/// skipped without it.
#[cfg(all(test, target_os = "linux"))]
mod tree_tests {
    use super::*;
    use crate::layout as l;
    use std::os::unix::fs::{chown, symlink, PermissionsExt};

    fn mode(mode: u32) -> std::fs::Permissions {
        PermissionsExt::from_mode(mode)
    }

    struct Tree(tempfile::TempDir);

    impl Tree {
        /// An installed Faro in order.
        fn new() -> Option<Tree> {
            // SAFETY: geteuid has no preconditions.
            if unsafe { libc::geteuid() } != 0 {
                eprintln!("skipped: needs root");
                return None;
            }
            let t = Tree(tempfile::tempdir().unwrap());
            std::fs::set_permissions(t.0.path(), mode(0o755)).unwrap();
            for f in checked_paths() {
                if ![
                    l::PROGRAM_DIR,
                    l::DATA_DIR,
                    l::GNOME_EXTENSION_DIR,
                    l::SERVICE_LINK,
                ]
                .contains(&f)
                {
                    t.write(f);
                }
            }
            for f in REQUIRED {
                t.write(f);
            }
            t.write(&format!("{}/extension.js", l::GNOME_EXTENSION_DIR));
            t.write("/usr/lib/systemd/system/service.d/10-timeout-abort.conf");
            std::fs::create_dir_all(t.at("/usr/bin")).unwrap();
            symlink(l::SERVICE_PROGRAM, t.at(l::SERVICE_LINK)).unwrap();
            assert_eq!(t.found(), [""; 0]);
            Some(t)
        }

        fn at(&self, path: &str) -> PathBuf {
            self.0.path().join(path.trim_start_matches('/'))
        }

        fn write(&self, path: &str) {
            let path = self.at(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "x").unwrap();
            std::fs::set_permissions(&path, mode(0o644)).unwrap();
        }

        /// The findings, without the tree's own place in them.
        fn with(&self, packaged: bool, unit: Option<&LoadedUnit>) -> Vec<String> {
            let root = self.0.path().to_str().unwrap();
            let found = tamper_below(self.0.path(), packaged, unit).into_iter();
            found.map(|f| f.replace(root, "")).collect()
        }

        fn found(&self) -> Vec<String> {
            self.with(true, None)
        }
    }

    #[test]
    fn files_others_can_change() {
        let Some(t) = Tree::new() else { return };
        chown(t.at(l::DESKTOP_FILE), Some(1000), None).unwrap();
        let own = |f: &str| format!("program files: {f}: owned by uid 1000, not root");
        assert_eq!(t.found(), [own(l::DESKTOP_FILE)]);
        chown(t.at(l::DESKTOP_FILE), Some(0), None).unwrap();

        // A file nobody listed, below a directory that is.
        for f in [
            "/usr/share/faro/models/opennsfw/model.onnx",
            "/usr/share/gnome-shell/extensions/faro@faro-project.org/extension.js",
        ] {
            t.write(f);
            chown(t.at(f), Some(1000), None).unwrap();
            assert_eq!(t.found(), [own(f)]);
            chown(t.at(f), Some(0), None).unwrap();
        }

        // A directory above.
        let share = t.at("/usr/share");
        std::fs::set_permissions(&share, mode(0o775)).unwrap();
        let why = "program files: /usr/share: mode 775 lets others than root change it";
        assert_eq!(t.found(), [why]);
        std::fs::set_permissions(&share, mode(0o755)).unwrap();
        assert_eq!(t.found(), [""; 0]);
    }

    #[test]
    fn links() {
        let Some(t) = Tree::new() else { return };
        // To a file of the member's, and by a link of theirs.
        t.write("/home/alex/agent");
        chown(t.at("/home/alex"), Some(1000), None).unwrap();
        std::fs::remove_file(t.at(l::AGENT_PROGRAM)).unwrap();
        symlink("/home/alex/agent", t.at(l::AGENT_PROGRAM)).unwrap();
        let want = "program files: /home/alex: owned by uid 1000, not root";
        assert_eq!(t.with(false, None), [want]);
        std::fs::remove_file(t.at(l::AGENT_PROGRAM)).unwrap();
        symlink("../../../home/alex/../alex/agent", t.at(l::AGENT_PROGRAM)).unwrap();
        assert_eq!(t.found(), [want]);
        // One that leads to itself.
        std::fs::remove_file(t.at(l::AGENT_PROGRAM)).unwrap();
        symlink("faro-agent", t.at(l::AGENT_PROGRAM)).unwrap();
        assert!(t.found()[0].contains("cannot be read"), "{:?}", t.found());
    }

    #[test]
    fn what_a_package_installed_has_to_be_there() {
        let Some(t) = Tree::new() else { return };
        for f in REQUIRED {
            std::fs::remove_file(t.at(f)).unwrap();
            assert_eq!(t.found(), [format!("program files: {f} is missing")]);
            // A copy put there by hand may not have it.
            assert_eq!(t.with(false, None), [""; 0]);
            t.write(f);
        }
        // Not on every computer.
        std::fs::remove_dir_all(t.at(l::GNOME_EXTENSION_DIR)).unwrap();
        assert_eq!(t.found(), [""; 0]);
    }

    #[test]
    fn what_changes_the_unit() {
        let Some(t) = Tree::new() else { return };
        for dir in [
            "/etc/systemd/system/faro-service.service.d",
            "/etc/systemd/system/faro-.service.d",
            "/etc/systemd/system/service.d",
            "/etc/systemd/system.control/faro-service.service.d",
            "/run/systemd/system/faro-service.service.d",
            "/usr/lib/systemd/system/faro-service.service.d",
        ] {
            let file = format!("{dir}/50-x.conf");
            t.write(&file);
            assert_eq!(t.found(), [drop_in(Path::new(&file))]);
            std::fs::remove_dir_all(t.at(dir)).unwrap();
        }
        // Another unit, and a mask, whose link leads nowhere here.
        for dir in ["/etc/systemd/system", "/run/systemd/system"] {
            let unit = format!("{dir}/faro-service.service");
            t.write(&unit);
            assert_eq!(t.found(), [other_unit(Path::new(&unit))]);
            std::fs::remove_file(t.at(&unit)).unwrap();
            symlink("/dev/null", t.at(&unit)).unwrap();
            assert_eq!(t.found(), [other_unit(Path::new(&unit))]);
            std::fs::remove_file(t.at(&unit)).unwrap();
        }
        assert_eq!(t.found(), [""; 0]);
    }

    #[test]
    fn what_systemd_says_of_the_unit() {
        let Some(t) = Tree::new() else { return };
        let mut unit = LoadedUnit {
            fragment: l::UNIT_FILE.into(),
            drop_ins: vec!["/usr/lib/systemd/system/service.d/10-timeout-abort.conf".into()],
        };
        assert_eq!(t.with(true, Some(&unit)), [""; 0]);
        // By another name of the same directory.
        symlink("usr/lib", t.at("/lib")).unwrap();
        unit.fragment = "/lib/systemd/system/faro-service.service".into();
        assert_eq!(t.with(true, Some(&unit)), [""; 0]);
        // Files that are gone, or somewhere nobody looked.
        unit.fragment = "/opt/faro-service.service".into();
        unit.drop_ins.push("/opt/x.conf".into());
        assert_eq!(
            t.with(true, Some(&unit)),
            [
                other_unit(Path::new("/opt/faro-service.service")),
                drop_in(Path::new("/opt/x.conf"))
            ]
        );
        // The same drop-in found by both is one.
        let file = "/etc/systemd/system/faro-service.service.d/x.conf";
        t.write(file);
        unit = LoadedUnit {
            fragment: l::UNIT_FILE.into(),
            drop_ins: vec![file.into()],
        };
        assert_eq!(t.with(true, Some(&unit)), [drop_in(Path::new(file))]);
    }
}
