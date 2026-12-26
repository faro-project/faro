//! Two decisions of the KDE backend, apart from what they are made about:
//! whether the process behind KWin's name is the system's KWin, and when
//! the screen-cast portal takes KWin's place.

use std::path::{Path, PathBuf};
use std::time::Duration;

/// What `/proc` says about the process that holds a bus name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Process {
    /// The installed program it runs, when the agent may see it
    /// (`procfs::installed_program`): empty when it is another file than
    /// the one installed under its name.
    pub exe: Option<PathBuf>,
    /// The agent was refused `exe` (not: the process is gone).
    pub exe_hidden: bool,
    /// Its name (`comm`), which it can change.
    pub comm: String,
    /// `status`.
    pub status: String,
    /// `uid_map`.
    pub uid_map: String,
}

/// The kernel keeps this many bytes of a program's name.
const COMM_LEN: usize = 15;

/// The capabilities a process holds (`CapPrm`).
fn permitted(status: &str) -> Option<u64> {
    let hex = status.lines().find_map(|l| l.strip_prefix("CapPrm:"))?;
    u64::from_str_radix(hex.trim(), 16).ok()
}

/// Whether the process sees users as the computer does: not in a user
/// namespace, where anyone can hold every capability over nothing.
fn first_user_namespace(uid_map: &str) -> bool {
    uid_map.split_whitespace().eq(["0", "0", "4294967295"])
}

/// Whether `process` runs one of `programs` (LINUX.md §5.4).
///
/// The file it runs decides, where the agent can see it. With KWin it
/// usually can't: distributions give `kwin_wayland` a file capability
/// (`cap_sys_resource` on Ubuntu 24.04), and the kernel shows an ordinary
/// user nothing of a process that gained one, not even which file it
/// runs. But then the capability itself says who it is. Only root can put
/// one on a file, so a process of an ordinary user that holds one, in the
/// computer's own user namespace, runs a file root chose; and its name is
/// the program's. A program the member wrote and named `kwin_wayland`
/// either shows its file or holds no capability.
pub fn is_program(process: &Process, programs: &[PathBuf]) -> bool {
    if let Some(exe) = &process.exe {
        return programs.contains(exe);
    }
    process.exe_hidden
        && programs.iter().any(|p| comm_is(&process.comm, p))
        && permitted(&process.status).is_some_and(|c| c != 0)
        && first_user_namespace(&process.uid_map)
}

fn comm_is(comm: &str, program: &Path) -> bool {
    let Some(name) = program.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let cut = &name.as_bytes()[..name.len().min(COMM_LEN)];
    comm.trim_end_matches('\n').as_bytes() == cut
}

/// How long a round waits before it asks KWin a second time after a
/// refusal. KWin reads the installed desktop files from a cache that it
/// looks at again only now and then, so the first call after an install
/// can be refused and the next allowed (seen on 5.27).
pub const ASK_AGAIN_AFTER: Duration = Duration::from_secs(2);
/// How many captures in a row KWin must turn down (each asked twice)
/// before the portal is used. The portal shows the member a dialog, so it
/// isn't opened over a KWin that is just starting.
pub const FALL_BACK_AFTER: u32 = 2;
/// How often KWin is tried again while the portal is in use.
pub const KWIN_AGAIN_EVERY: Duration = Duration::from_secs(10 * 60);

/// When the portal takes over: after [`FALL_BACK_AFTER`] captures KWin
/// could not be asked for, with no picture from it in between. A capture
/// that merely failed (no answer in time, a bad picture) neither counts
/// nor resets the count: a locked screen or one that is off makes KWin
/// answer late or not at all, and a dialog wouldn't help that.
#[derive(Debug, Clone, Default)]
pub struct Fallback {
    turned_down: u32,
}

impl Fallback {
    /// KWin gave a picture.
    pub fn captured(&mut self) {
        self.turned_down = 0;
    }

    /// KWin couldn't be asked. Whether it is time for the portal.
    pub fn unusable(&mut self) -> bool {
        self.turned_down += 1;
        self.turned_down >= FALL_BACK_AFTER
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = "         0          0 4294967295\n";

    fn programs() -> Vec<PathBuf> {
        vec!["/usr/bin/kwin_wayland".into()]
    }

    /// As an ordinary user sees KWin 5.27.11 with a file capability.
    fn kwin() -> Process {
        Process {
            exe: None,
            exe_hidden: true,
            comm: "kwin_wayland\n".into(),
            status: "Name:\tkwin_wayland\nCapInh:\t0000000000000000\n\
                     CapPrm:\t0000000001000000\nCapEff:\t0000000001000000\n"
                .into(),
            uid_map: FIRST.into(),
        }
    }

    #[test]
    fn the_file_it_runs_decides_where_it_shows() {
        let shown = |exe: &str| Process {
            exe: Some(exe.into()),
            exe_hidden: false,
            ..kwin()
        };
        assert!(is_program(&shown("/usr/bin/kwin_wayland"), &programs()));
        // The name and capability don't outweigh another file.
        assert!(!is_program(
            &shown("/home/member/kwin_wayland"),
            &programs()
        ));
        assert!(!is_program(&shown(""), &programs()));
    }

    #[test]
    fn a_hidden_file_needs_a_capability_only_root_can_give() {
        assert!(is_program(&kwin(), &programs()));
        // A program that hides itself holds none.
        let hiding = Process {
            status: kwin()
                .status
                .replace("0000000001000000", "0000000000000000"),
            ..kwin()
        };
        assert!(!is_program(&hiding, &programs()));
        // One in a user namespace of its own can hold all of them.
        let namespaced = Process {
            uid_map: "      1000       1000          1\n".into(),
            ..kwin()
        };
        assert!(!is_program(&namespaced, &programs()));
        // Another of the system's programs with a capability.
        let ping = Process {
            comm: "ping\n".into(),
            ..kwin()
        };
        assert!(!is_program(&ping, &programs()));
        // Gone, or unreadable for some other reason.
        let gone = Process {
            exe_hidden: false,
            ..kwin()
        };
        assert!(!is_program(&gone, &programs()));
        assert!(!is_program(&Process::default(), &programs()));
        let unknown = Process {
            status: "Name:\tkwin_wayland\n".into(),
            ..kwin()
        };
        assert!(!is_program(&unknown, &programs()));
    }

    #[test]
    fn long_names_are_compared_as_the_kernel_cuts_them() {
        let long = Path::new("/usr/bin/kwin_wayland_wrapper");
        assert!(comm_is("kwin_wayland_wr\n", long));
        assert!(!comm_is("kwin_wayland\n", long));
    }

    #[test]
    fn the_portal_waits_for_a_second_refusal() {
        let mut f = Fallback::default();
        assert!(!f.unusable());
        assert!(f.unusable());
        let mut f = Fallback::default();
        assert!(!f.unusable());
        f.captured();
        assert!(!f.unusable());
        assert!(f.unusable());
    }
}
