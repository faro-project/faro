//! Whether a test may touch what it is about to touch.
//!
//! This computer's own DNS and firewall are one call away from the code that
//! some tests run as root, and everything else on the computer needs them.
//! Two checks, each to be made before anything else a test does:
//!
//! * [`sandboxed`], for whatever writes DNS settings, binds port 53, starts
//!   a network program or talks to the system bus: only in the throwaway
//!   copy of the computer that `rigs/sandbox.sh` makes. `rigs/guard.sh` is
//!   the same for scripts, and says why each condition is there; keep the
//!   two alike.
//! * [`own_network`], for the tests of nftables and nothing else: only in
//!   another network namespace than the one the test was started in.
//!
//! Both look at the thread that asks (`/proc/thread-self`): `unshare` moves
//! one thread, and `/proc/self/ns/net` goes on naming the first thread's
//! network. Whatever is opened afterwards must be opened on this thread too,
//! or on one it started.
//!
//! `faro-service`'s tests take this file in by its path.

#![allow(dead_code)] // each test file uses its own part

use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;

/// The network namespace a test was started in, for the child it made with
/// one of its own.
pub const OUTER_NET: &str = "FARO_TEST_OUTER_NET";

/// What is known of a place.
#[derive(Debug, Clone, Default)]
pub struct Place {
    /// `FARO_RIG_SANDBOX`.
    pub sandbox: Option<String>,
    /// The network, the mounts and `/etc/resolv.conf`: outside, and here.
    pub net: (Option<String>, Option<String>),
    pub mounts: (Option<String>, Option<String>),
    pub resolv: (Option<String>, Option<String>),
    /// `/proc/self/mountinfo`.
    pub mountinfo: String,
}

impl Place {
    pub fn here() -> Place {
        let var = |name| std::env::var(name).ok();
        Place {
            sandbox: var("FARO_RIG_SANDBOX"),
            net: (var("FARO_RIG_OUTER_NET"), namespace("net")),
            mounts: (var("FARO_RIG_OUTER_MNT"), namespace("mnt")),
            resolv: (
                var("FARO_RIG_OUTER_RESOLV"),
                std::fs::symlink_metadata("/etc/resolv.conf")
                    .ok()
                    .map(|m| format!("{}:{}", m.dev(), m.ino())),
            ),
            mountinfo: std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default(),
        }
    }

    /// Whether it is `rigs/sandbox.sh`'s copy of the computer, and if not,
    /// why not.
    pub fn check(&self) -> Result<(), String> {
        if self.sandbox.as_deref() != Some("1") {
            return Err("FARO_RIG_SANDBOX isn't set".into());
        }
        differs("the network", &self.net)?;
        differs("the set of mounts", &self.mounts)?;
        // The last mount at /etc is the one that is seen.
        let etc = self
            .mountinfo
            .lines()
            .rfind(|l| l.split(' ').nth(4) == Some("/etc"))
            .and_then(|l| l.split(" - ").nth(1)?.split(' ').next());
        if !matches!(etc, Some("overlay" | "tmpfs")) {
            return Err("/etc isn't a copy".into());
        }
        differs("/etc/resolv.conf", &self.resolv)
    }
}

fn differs(what: &str, (outside, here): &(Option<String>, Option<String>)) -> Result<(), String> {
    let known = |v: &Option<String>| v.clone().filter(|v| !v.is_empty());
    match (known(outside), known(here)) {
        (None, _) => Err(format!("nothing says what {what} is outside")),
        (_, None) => Err(format!("{what} can't be read here")),
        (Some(a), Some(b)) if a == b => Err(format!("{what} is the computer's own")),
        _ => Ok(()),
    }
}

/// This thread's namespace of a kind (`net`, `mnt`), as `net:[4026531833]`.
pub fn namespace(kind: &str) -> Option<String> {
    let link = std::fs::read_link(format!("/proc/thread-self/ns/{kind}")).ok()?;
    Some(link.to_str()?.to_owned())
}

/// Whether this is the sandbox. Where it isn't, says so, and the test must
/// return having done nothing.
///
/// # Panics
///
/// Where it isn't and `FARO_TEST_ROOT=1` says that these tests are to run.
#[must_use]
pub fn sandboxed() -> bool {
    allowed(Place::here().check())
}

/// Whether this is the small computer that `rigs/vm.sh` makes, which has a
/// kernel, a network and files of its own: the only other place for what
/// [`sandboxed`] is asked about. Its kernel was started with a word for this,
/// which nothing on a running computer can add.
pub fn virtual_machine() -> Result<(), String> {
    let line = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
    if line.split_whitespace().any(|w| w == "faro_rig_vm") {
        Ok(())
    } else {
        Err("this isn't the computer that rigs/vm.sh makes".into())
    }
}

/// Whether this thread has a network of its own: another one than
/// [`OUTER_NET`] names. An error where it hasn't, or where nothing says.
pub fn own_network() -> Result<(), String> {
    differs(
        "the network",
        &(std::env::var(OUTER_NET).ok(), namespace("net")),
    )
}

/// `check`'s answer as "go on" or "skipped, and why".
///
/// # Panics
///
/// On an error, if `FARO_TEST_ROOT=1`: a job that is there to run these tests
/// must not pass by skipping them.
#[must_use]
pub fn allowed(check: Result<(), String>) -> bool {
    match check {
        Ok(()) => true,
        Err(why) => {
            assert!(
                std::env::var_os("FARO_TEST_ROOT").is_none_or(|v| v != "1"),
                "FARO_TEST_ROOT=1, but this test can't run: {why}"
            );
            say(&format!("skipped, nothing was done: {why}"));
            false
        }
    }
}

/// Tell whoever runs the tests. What `eprintln!` says in a test that passes
/// is shown only with `--nocapture`, and a skipped test passes.
pub fn say(line: &str) {
    // In one piece, so that nothing of another test's comes in between.
    let _ = std::io::stderr().write_all(format!("{line}\n").as_bytes());
}
