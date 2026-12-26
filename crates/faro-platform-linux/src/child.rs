//! A helper process of the agent's (`kde::helper`, `portal::helper`):
//! stopped and collected when dropped, and what it said about a failure of
//! its own passed on to the agent's log.
//!
//! A helper answers the agent through its own channel, errors included. Its
//! standard error has what it couldn't say there: that it panicked, or that
//! the loader could not start it. Nobody reads that while it runs, so it
//! must not say much; both helpers say nothing in ordinary use.

use std::io::Read as _;
use std::os::fd::{AsRawFd as _, RawFd};
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::process::{Child, Command, ExitStatus, Stdio};

/// Have `command`'s program start with none of this process's open files
/// but its standard three and `keep`.
///
/// Rust opens every file close-on-exec, but not everything in the process
/// is Rust's: a descriptor that arrives over D-Bus is not, and for a moment
/// neither is one a library is about to mark. A helper is not hidden the
/// way the agent is (`docs/LINUX.md` §5.3), and the agent runs as the
/// member while the service that starts it is root, so nothing may reach
/// either by being left open. A stray end of a pipe also keeps the pipe
/// from ever ending for whoever reads it.
///
/// Before Linux 5.11 there is no `close_range` with this flag, and the
/// program starts with what it would have had.
pub(crate) fn inherit_only<const N: usize>(command: &mut Command, keep: [RawFd; N]) {
    // SAFETY: between fork and exec only `close_range` and `fcntl` run,
    // which are async-signal-safe, with nothing allocated.
    unsafe {
        command.pre_exec(move || {
            // Marks, doesn't close: the pipe on which the standard library
            // reports a failed exec is among them and must stay open.
            libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            );
            for fd in keep {
                if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

/// The most that is logged of a helper's standard error.
const LAST_WORDS: usize = 2048;

/// See the [module docs](self).
pub(crate) struct Running {
    child: Child,
    name: &'static str,
}

impl Running {
    /// Start `command`, with its standard error kept for the log.
    pub(crate) fn start(command: &mut Command, name: &'static str) -> std::io::Result<Running> {
        let child = command.stderr(Stdio::piped()).spawn()?;
        Ok(Running { child, name })
    }

    /// Stop it. What there is to log: its standard error, and how it ended
    /// if that was neither well nor by the kill here.
    fn end(&mut self) -> Option<(String, Option<ExitStatus>)> {
        let _ = self.child.kill();
        let status = self.child.wait().ok();
        let mut said = vec![0; LAST_WORDS];
        let n = self.child.stderr.take().map_or(0, |mut e| {
            // It has ended. A process of its own could still hold the other
            // end, so this never waits.
            // SAFETY: plain calls on a descriptor `e` owns.
            unsafe {
                let flags = libc::fcntl(e.as_raw_fd(), libc::F_GETFL);
                libc::fcntl(e.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            e.read(&mut said).unwrap_or(0)
        });
        let said = String::from_utf8_lossy(&said[..n]).trim().to_owned();
        let badly = status.filter(|s| s.signal().is_some_and(|n| n != libc::SIGKILL));
        (!said.is_empty() || badly.is_some()).then_some((said, badly))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some((said, status)) = self.end() {
            let status = status.map(|s| s.to_string());
            tracing::warn!(helper = self.name, status, said, "a helper process failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn last_words(script: &str) -> Option<(String, Option<i32>)> {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", script]).stdout(Stdio::piped());
        let mut r = Running::start(&mut c, "test").unwrap();
        // Until it has ended, or closed its output.
        let mut out = r.child.stdout.take().unwrap();
        out.read_to_end(&mut Vec::new()).unwrap();
        if !script.contains("sleep") {
            r.child.wait().unwrap();
        }
        r.end().map(|(said, s)| (said, s.and_then(|s| s.signal())))
    }

    /// What a shell started by `command` finds open besides its standard
    /// three, with `/proc/self/fd` itself left out.
    fn open_in_a_child(mut command: Command) -> Vec<RawFd> {
        let out = command
            .args([
                "-c",
                "for f in /proc/self/fd/*; do [ -e $f ] && echo ${f##*/}; done",
            ])
            .output()
            .unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|l| l.parse().unwrap())
            .filter(|fd| *fd > 2)
            .collect()
    }

    #[test]
    fn a_child_gets_only_what_it_is_handed() {
        // Two descriptors as a library that isn't Rust's leaves them:
        // inherited by whatever starts next.
        let (stray, handed) = std::io::pipe().unwrap();
        for fd in [stray.as_raw_fd(), handed.as_raw_fd()] {
            // SAFETY: a plain call on a descriptor that is open.
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
        }
        // The test would say nothing if they were not inherited at all.
        let found = open_in_a_child(Command::new("/bin/sh"));
        assert!(found.contains(&stray.as_raw_fd()) && found.contains(&handed.as_raw_fd()));

        let mut none = Command::new("/bin/sh");
        inherit_only(&mut none, []);
        assert_eq!(open_in_a_child(none), Vec::<RawFd>::new());

        let mut one = Command::new("/bin/sh");
        inherit_only(&mut one, [handed.as_raw_fd()]);
        assert_eq!(open_in_a_child(one), vec![handed.as_raw_fd()]);
    }

    #[test]
    fn what_a_helper_said_last() {
        assert_eq!(last_words("exit 0"), None);
        // Its answer to the agent says what went wrong.
        assert_eq!(last_words("exit 1"), None);
        assert_eq!(
            last_words("echo no library >&2; exit 127"),
            Some(("no library".into(), None))
        );
        assert_eq!(last_words("kill -SEGV $$"), Some((String::new(), Some(11))));
        // Stopped by the agent, with something left that holds the pipe.
        assert_eq!(last_words("exec >&-; sleep 600"), None);
        let long = last_words("head -c 9999 /dev/zero | tr '\\0' x >&2").unwrap();
        assert_eq!(long.0.len(), LAST_WORDS);
    }
}
