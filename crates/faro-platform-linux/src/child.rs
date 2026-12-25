//! A helper process of the agent's (`kde::helper`, `portal::helper`):
//! stopped and collected when dropped, and what it said about a failure of
//! its own passed on to the agent's log.
//!
//! A helper answers the agent through its own channel, errors included. Its
//! standard error has what it couldn't say there: that it panicked, or that
//! the loader could not start it. Nobody reads that while it runs, so it
//! must not say much; both helpers say nothing in ordinary use.

use std::io::Read as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Child, Command, ExitStatus, Stdio};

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
