//! The binary integrity check (ARCHITECTURE.md §3.7, PARITY.md §7.1): the
//! service looks at its own program files.
//!
//! * [`writable_program_files`] is the Windows rule: who may write. The
//!   tree under `/Library/Faro` (the service, `Faro Agent.app`, the model
//!   and the domain list), the two launchd plists and every folder above
//!   them up to `/Library` must be owned by root, have no write bit for
//!   group or other, have no access-control entry that lets anyone else
//!   write, and not be a symbolic link. It looks three folders deep and at
//!   most [`MAX_ENTRIES`] entries, like the Windows check.
//! * [`signature_failures`] is the macOS addition: what the files are. The
//!   service and the agent app are checked with `SecStaticCodeCheckValidity`
//!   ([`StaticCode`]) against a code requirement, so a signed program whose
//!   contents changed fails. This reads every file of the app bundle, so
//!   the caller runs it hourly, not every minute.
//!
//! Both only describe what they found, as the text the service reports
//! (`program files: <path> can be changed by other accounts`, `program
//! files: <path> does not match its signature`); `faro-service` decides
//! when to look and when to report (`program_files`). Neither reads file
//! contents beyond the signature check, and neither follows a symbolic
//! link.
//!
//! The check that the package receipt lists every file (PARITY.md §7.1,
//! check 3) is not built: it needs a spike on a real Mac first.

use std::collections::BTreeSet;
use std::ffi::{c_int, c_void, CString};
use std::fs::Metadata;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::codesign::{Requirement, StaticCode};
use crate::service::pkg_layout;

/// Where the package installs the programs.
pub const PROGRAM_DIR: &str = "/Library/Faro";

/// The folder the check of parents stops at: it and everything below the
/// program folder, but nothing above, which belongs to the system.
const STOP_AT: &str = "/Library";

/// How deep the tree walk goes, and how many entries it looks at (the
/// Windows check's limits).
const MAX_DEPTH: usize = 3;
pub const MAX_ENTRIES: usize = 500;

/// The programs whose signature is checked, as a path under
/// [`PROGRAM_DIR`] and the identifier each is signed with
/// (`installers/macos/build-pkg.sh`).
pub const SIGNED_PROGRAMS: &[(&str, &str)] = &[
    ("bin/faro-service", "org.faro-project.service"),
    ("Faro Agent.app", pkg_layout::AGENT_BUNDLE_ID),
];

/// Whether this is the installed service: running as root, from a
/// machine that has Faro's program folder.
pub fn installed() -> bool {
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    root && Path::new(PROGRAM_DIR).is_dir()
}

/// Whether Faro's program folder is there at all (root or not).
pub fn has_program_dir() -> bool {
    Path::new(PROGRAM_DIR).is_dir()
}

/// The paths that other accounts can change, as the text after `program
/// files: ` (relative to [`PROGRAM_DIR`] inside it, absolute outside). Empty
/// if all is well, or if this is not an installed service.
pub fn writable_program_files() -> Vec<String> {
    if !installed() {
        return Vec::new();
    }
    writable_under(
        Path::new(PROGRAM_DIR),
        &[
            Path::new(pkg_layout::DAEMON_PLIST),
            Path::new(pkg_layout::AGENT_PLIST),
        ],
        Path::new(STOP_AT),
        0,
    )
}

/// [`writable_program_files`] for any `root`, with `extra` files and the
/// folders above each of `root` and `extra` up to `stop_at` (inclusive)
/// checked as well. `owner` is the user id that must own everything
/// (0, but a test can't be root).
pub fn writable_under(root: &Path, extra: &[&Path], stop_at: &Path, owner: u32) -> Vec<String> {
    let mut bad: BTreeSet<PathBuf> = BTreeSet::new();
    let mut checked: BTreeSet<PathBuf> = BTreeSet::new();
    let mut check = |p: &Path, bad: &mut BTreeSet<PathBuf>| {
        if checked.insert(p.to_path_buf()) && can_be_changed(p, owner) == Some(true) {
            bad.insert(p.to_path_buf());
        }
    };
    // What is above.
    for start in std::iter::once(root).chain(extra.iter().copied()) {
        for dir in start.ancestors() {
            if dir.starts_with(stop_at) {
                check(dir, &mut bad);
            }
        }
    }
    for p in extra {
        check(p, &mut bad);
    }
    // The tree, breadth first and in name order, so the entry limit cuts at
    // the same place every time.
    let mut level = vec![root.to_path_buf()];
    let mut seen = 0usize;
    'walk: for depth in 0..=MAX_DEPTH {
        let mut next = Vec::new();
        for dir in &level {
            // A link is reported by `check`, never followed.
            if std::fs::symlink_metadata(dir).is_ok_and(|m| !m.is_dir()) {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            paths.sort();
            for p in paths {
                seen += 1;
                if seen > MAX_ENTRIES {
                    break 'walk;
                }
                check(&p, &mut bad);
                if depth < MAX_DEPTH {
                    next.push(p);
                }
            }
        }
        level = next;
    }
    bad.iter().map(|p| shown(root, p)).collect()
}

/// `p` relative to `root` (`.` for `root` itself), or absolute outside it.
fn shown(root: &Path, p: &Path) -> String {
    match p.strip_prefix(root) {
        Ok(r) if r.as_os_str().is_empty() => ".".to_owned(),
        Ok(r) => r.display().to_string(),
        Err(_) => p.display().to_string(),
    }
}

/// Whether anyone but `owner` could change `path` or what it names: a link,
/// another owner, a write bit for group or other, or an access-control
/// entry that allows a write. `None`: it is not there (or can't be read),
/// which is not this check's finding.
fn can_be_changed(path: &Path, owner: u32) -> Option<bool> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some(mode_lets_others_change(&meta, owner) || acl_allows_a_write(path))
}

fn mode_lets_others_change(meta: &Metadata, owner: u32) -> bool {
    meta.file_type().is_symlink() || meta.uid() != owner || meta.mode() & 0o022 != 0
}

// ---- access-control lists ---------------------------------------------

type Acl = *mut c_void;
type AclEntry = *mut c_void;
type AclPermset = *mut c_void;

extern "C" {
    fn acl_get_link_np(path: *const libc::c_char, acl_type: c_int) -> Acl;
    fn acl_get_entry(acl: Acl, entry_id: c_int, entry: *mut AclEntry) -> c_int;
    fn acl_get_tag_type(entry: AclEntry, tag: *mut c_int) -> c_int;
    fn acl_get_permset(entry: AclEntry, permset: *mut AclPermset) -> c_int;
    fn acl_get_perm_np(permset: AclPermset, perm: c_int) -> c_int;
    fn acl_free(object: *mut c_void) -> c_int;
}

/// `ACL_TYPE_EXTENDED`, `ACL_FIRST_ENTRY`, `ACL_NEXT_ENTRY` and
/// `ACL_EXTENDED_ALLOW` (`<sys/acl.h>`).
const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
const ACL_FIRST_ENTRY: c_int = 0;
const ACL_NEXT_ENTRY: c_int = -1;
const ACL_EXTENDED_ALLOW: c_int = 1;

/// The permissions that change something (`<sys/acl.h>`): write data (add a
/// file), delete, append data (add a subfolder), delete a child, write
/// attributes, write extended attributes, write security, change owner.
const WRITE_PERMS: [c_int; 8] = [
    1 << 2,
    1 << 4,
    1 << 5,
    1 << 6,
    1 << 8,
    1 << 10,
    1 << 12,
    1 << 13,
];

/// Whether `path` has an access-control entry that *allows* a write. A
/// denying entry (macOS puts `everyone deny delete` on some system folders)
/// only narrows access, so it is not a finding.
fn acl_allows_a_write(path: &Path) -> bool {
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c` is a NUL-terminated path. The result is an ACL we free, or
    // null when there is none (or it can't be read).
    let acl = unsafe { acl_get_link_np(c.as_ptr(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        return false;
    }
    let mut found = false;
    let mut id = ACL_FIRST_ENTRY;
    loop {
        let mut entry: AclEntry = std::ptr::null_mut();
        // SAFETY: `acl` is a valid ACL and `entry` a valid out-pointer.
        if unsafe { acl_get_entry(acl, id, &mut entry) } != 0 {
            break;
        }
        id = ACL_NEXT_ENTRY;
        let mut tag: c_int = 0;
        let mut perms: AclPermset = std::ptr::null_mut();
        // SAFETY: `entry` came from `acl_get_entry` on a live ACL; the
        // out-pointers are valid, and the permission set belongs to `entry`.
        let allows = unsafe {
            acl_get_tag_type(entry, &mut tag) == 0
                && tag == ACL_EXTENDED_ALLOW
                && acl_get_permset(entry, &mut perms) == 0
                && WRITE_PERMS.iter().any(|&p| acl_get_perm_np(perms, p) == 1)
        };
        if allows {
            found = true;
            break;
        }
    }
    // SAFETY: `acl` was returned by `acl_get_link_np` and is not used again.
    unsafe { acl_free(acl) };
    found
}

// ---- signatures --------------------------------------------------------

/// The programs of the installed package whose signature no longer
/// matches, as the text after `program files: ` (relative to
/// [`PROGRAM_DIR`]). `requirement_for` gives the code requirement a program
/// with a given identifier must satisfy (the one that guards the agent's
/// connection, `ipc.agent_requirement`, with that identifier put in), or
/// `None` to check only that the signature is intact and valid, which a
/// caller should not rely on for a build that has no signer.
///
/// A program that is not there is not reported (the agent or the service
/// not running is a signal of its own). One that is there but can't be
/// opened as code, or whose requirement can't be parsed, is.
pub fn signature_failures(requirement_for: impl Fn(&str) -> Option<String>) -> Vec<String> {
    SIGNED_PROGRAMS
        .iter()
        .filter(|(rel, id)| {
            !signature_matches(
                &Path::new(PROGRAM_DIR).join(rel),
                requirement_for(id).as_deref(),
            )
        })
        .map(|(rel, _)| (*rel).to_owned())
        .collect()
}

fn signature_matches(path: &Path, requirement: Option<&str>) -> bool {
    if std::fs::symlink_metadata(path).is_err() {
        return true;
    }
    let req = match requirement.map(Requirement::parse) {
        None => None,
        Some(Ok(r)) => Some(r),
        Some(Err(_)) => return false,
    };
    StaticCode::at_path(path)
        .and_then(|code| code.check(req.as_ref()))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn me() -> u32 {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() }
    }

    fn mode(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A file (parents are made 0755) with this mode.
    fn make(dir: &Path, name: &str, file_mode: u32) -> PathBuf {
        let p = dir.join(name);
        let mut parent = p.parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&parent).unwrap();
        while parent.starts_with(dir) {
            mode(&parent, 0o755);
            if !parent.pop() {
                break;
            }
        }
        std::fs::write(&p, b"x").unwrap();
        mode(&p, file_mode);
        p
    }

    fn tree() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("Faro");
        make(&root, "bin/faro-service", 0o755);
        make(&root, "Faro Agent.app/Contents/MacOS/faro-agent", 0o755);
        make(&root, "update-root.json", 0o644);
        (t, root)
    }

    fn run(root: &Path, extra: &[&Path]) -> Vec<String> {
        writable_under(root, extra, root.parent().unwrap(), me())
    }

    #[test]
    fn a_clean_tree_has_nothing_to_report() {
        let (_t, root) = tree();
        assert_eq!(run(&root, &[]), Vec::<String>::new());
    }

    #[test]
    fn a_group_or_other_write_bit_is_reported() {
        let (_t, root) = tree();
        let f = root.join("bin/faro-service");
        mode(&f, 0o775);
        assert_eq!(run(&root, &[]), ["bin/faro-service"]);
        mode(&f, 0o757);
        assert_eq!(run(&root, &[]), ["bin/faro-service"]);
        mode(&f, 0o755);
        assert!(run(&root, &[]).is_empty());
    }

    #[test]
    fn a_deep_file_and_the_root_are_reported() {
        let (_t, root) = tree();
        let f = root.join("Faro Agent.app/Contents/MacOS/faro-agent");
        mode(&f, 0o666);
        mode(&root, 0o777);
        assert_eq!(
            run(&root, &[]),
            [".", "Faro Agent.app/Contents/MacOS/faro-agent"]
        );
    }

    #[test]
    fn a_wrong_owner_is_reported() {
        let (_t, root) = tree();
        let bad = writable_under(&root, &[], root.parent().unwrap(), me() + 1);
        assert!(bad.contains(&".".to_owned()), "{bad:?}");
        assert!(bad.contains(&"bin/faro-service".to_owned()), "{bad:?}");
    }

    #[test]
    fn a_symbolic_link_is_reported_and_not_followed() {
        let (t, root) = tree();
        let elsewhere = t.path().join("elsewhere");
        make(&elsewhere, "inner", 0o777);
        symlink(&elsewhere, root.join("link")).unwrap();
        symlink(root.join("update-root.json"), root.join("bin/other")).unwrap();
        assert_eq!(run(&root, &[]), ["bin/other", "link"]);
    }

    #[test]
    fn what_is_above_and_the_extra_files_are_checked() {
        let (t, root) = tree();
        let plist = make(&t.path().join("Agents"), "agent.plist", 0o644);
        let plists = plist.parent().unwrap().to_path_buf();
        assert!(run(&root, &[&plist]).is_empty());
        mode(&plists, 0o775);
        assert_eq!(run(&root, &[&plist]), [plists.display().to_string()]);
        mode(&plists, 0o755);
        mode(&plist, 0o666);
        assert_eq!(run(&root, &[&plist]), [plist.display().to_string()]);
        // A missing extra file is not a finding.
        let missing = plists.join("nothing.plist");
        mode(&plist, 0o644);
        assert!(run(&root, &[&missing]).is_empty());
        // The folder the check stops at is looked at; its parent is not.
        mode(t.path(), 0o777);
        assert_eq!(run(&root, &[&plist]), [t.path().display().to_string()]);
    }

    #[test]
    fn an_entry_that_allows_a_write_is_reported_and_a_deny_is_not() {
        let (_t, root) = tree();
        let f = root.join("update-root.json");
        let chmod = |rule: &str| {
            let ok = std::process::Command::new("/bin/chmod")
                .args(["+a", rule])
                .arg(&f)
                .status()
                .unwrap()
                .success();
            assert!(ok, "chmod +a {rule}");
        };
        chmod("everyone deny delete");
        assert!(run(&root, &[]).is_empty());
        chmod("everyone allow read");
        assert!(run(&root, &[]).is_empty());
        chmod("everyone allow write");
        assert_eq!(run(&root, &[]), ["update-root.json"]);
    }

    #[test]
    fn the_entry_limit_is_kept() {
        let (_t, root) = tree();
        for i in 0..MAX_ENTRIES + 20 {
            make(&root, &format!("many/f{i:04}"), 0o755);
        }
        let last = root.join(format!("many/f{:04}", MAX_ENTRIES + 19));
        mode(&last, 0o777);
        // Past the limit: not looked at, as on Windows.
        assert!(run(&root, &[]).is_empty());
    }

    #[test]
    fn this_machine_is_not_an_installed_service() {
        // The test runner is not root with /Library/Faro in place.
        if !has_program_dir() {
            assert!(!installed());
            assert!(writable_program_files().is_empty());
        }
    }

    #[test]
    fn a_missing_program_is_not_a_signature_failure() {
        assert!(signature_matches(
            Path::new("/nonexistent/faro-test"),
            Some("anchor apple")
        ));
    }
}
