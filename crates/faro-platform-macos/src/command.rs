//! Running the system's command-line tools (`pfctl`, `dscacheutil`,
//! `killall`) behind a trait, so what [`crate::pf`] and [`crate::dns`] ask
//! of them is tested with a fake and never run with effect in a test.

use std::io::{self, Write};
use std::process::{Command, Stdio};

/// What a command printed, and how it ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CmdOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs a program by absolute path, with arguments and optional standard
/// input. Never through a shell.
pub trait Runner: Send + Sync {
    fn run(&self, program: &str, args: &[&str], stdin: Option<&[u8]>) -> io::Result<CmdOutput>;
}

/// The real [`Runner`]: `std::process::Command`, with an empty environment
/// apart from `PATH=/usr/bin:/bin:/usr/sbin:/sbin`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&self, program: &str, args: &[&str], stdin: Option<&[u8]>) -> io::Result<CmdOutput> {
        if !program.starts_with('/') {
            return Err(io::Error::other("programs are run by absolute path only"));
        }
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(input)?;
        }
        let out = child.wait_with_output()?;
        Ok(CmdOutput {
            success: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// A [`Runner`] for tests: records every call and answers from a script.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::sync::Mutex;

    type Answer = Box<dyn Fn(&str, &[&str], Option<&[u8]>) -> CmdOutput + Send + Sync>;
    /// One call: the program, its arguments and its standard input.
    pub(crate) type Call = (String, Vec<String>, Option<String>);

    pub(crate) struct FakeRunner {
        pub calls: Mutex<Vec<Call>>,
        answer: Answer,
    }

    impl FakeRunner {
        pub(crate) fn new(
            answer: impl Fn(&str, &[&str], Option<&[u8]>) -> CmdOutput + Send + Sync + 'static,
        ) -> Self {
            FakeRunner {
                calls: Mutex::new(Vec::new()),
                answer: Box::new(answer),
            }
        }

        pub(crate) fn ok() -> Self {
            FakeRunner::new(|_, _, _| CmdOutput {
                success: true,
                ..Default::default()
            })
        }

        pub(crate) fn calls(&self) -> Vec<Call> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Runner for FakeRunner {
        fn run(&self, program: &str, args: &[&str], stdin: Option<&[u8]>) -> io::Result<CmdOutput> {
            self.calls.lock().unwrap().push((
                program.to_owned(),
                args.iter().map(|a| (*a).to_owned()).collect(),
                stdin.map(|s| String::from_utf8_lossy(s).into_owned()),
            ));
            Ok((self.answer)(program, args, stdin))
        }
    }
}
