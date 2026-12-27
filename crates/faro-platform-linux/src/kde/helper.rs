//! The capture helper: a short-lived process that makes the one call KWin
//! checks its caller for.
//!
//! # Why a process of its own
//!
//! KWin lets a program capture when an installed desktop file names it,
//! and finds out which program is calling from `/proc/<pid>/exe` of the
//! calling process. The agent forbids exactly that look: its first act is
//! `prctl(PR_SET_DUMPABLE, 0)` (LINUX.md §5.3 rule 3), so that no program
//! of the member's can attach a debugger to it, and the kernel then hides
//! `exe` from every ordinary program too. KWin runs as the member. A call
//! from the agent itself is refused, whatever is installed (tried on KWin
//! 5.27.11 as an ordinary user; as root, who may read every `exe`, it
//! works, which hides the problem).
//!
//! Making the agent readable for the length of a call would let a waiting
//! program open its memory for good. So the agent starts its own program
//! again for each picture (`faro-agent kwin-capture`), which doesn't
//! forbid the look: KWin finds the same file, and allows it.
//!
//! # What it can do, and what the member can do to it
//!
//! It holds nothing of the agent's: no socket to the service, no token,
//! no picture. It gets two file descriptors, one to answer on and one it
//! passes on to KWin; the pixels go from KWin to the agent, and the
//! helper can't read them back. It lives for one call, and
//! a second one for a few pixels, thrown away, when KWin has to be made to
//! draw the screen first.
//!
//! The member can attach a debugger to it, and so could put another
//! picture in the pipe. That is a way to deceive Faro which the member
//! has already without it: the session bus and KWin run as them (§5.4).
//! Any program in the session can also run the helper to be given a
//! picture of the screen, as it can run KDE's own screenshot program,
//! Spectacle, which has the same permission.

use std::io::Write as _;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use faro_platform::MAX_FRAME_SIDE;
use tokio::io::AsyncReadExt as _;
use tokio::net::unix::pipe;
use zeroize::Zeroizing;

use super::client;
use super::proto::{self, KwinError, Screen, MAX_ANSWER};
use crate::child::Running;
use crate::pixels::Scaled;
use crate::procfs::without_deleted;

/// The hidden subcommand of `faro-agent` that is the helper.
pub const SUBCOMMAND: &str = "kwin-capture";

/// What the agent tells the helper, in its environment.
const KWIN: &str = "FARO_KWIN_CONNECTION";
const SCREEN: &str = "FARO_KWIN_SCREEN";
/// Where the screen is: x, y, width and height, with commas.
const PLACE: &str = "FARO_KWIN_PLACE";
const ANSWER_FD: &str = "FARO_KWIN_ANSWER_FD";
const PIXELS_FD: &str = "FARO_KWIN_PIXELS_FD";
const LIMIT_MS: &str = "FARO_KWIN_LIMIT_MS";

/// How the helper is started.
#[derive(Debug, Clone)]
pub struct Helper {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// A bus to use in place of the session bus (tests).
    pub bus_address: Option<String>,
}

/// This program, as the kernel names it.
const THIS_PROGRAM: &str = "/proc/self/exe";

/// The file to start in place of [`THIS_PROGRAM`], which `link` says is at a
/// name: that name, when the file there is another one now (`NAME (deleted)`).
/// An update replaces the agent's file while the agent runs. A helper started
/// from the old file would be `NAME (deleted)` for KWin as well, which no
/// desktop file names.
fn after_an_update(link: &str) -> Option<PathBuf> {
    let name = without_deleted(link);
    (name.len() < link.len()).then(|| name.into())
}

impl Default for Helper {
    /// This program again: KWin must find the file its desktop file names.
    fn default() -> Self {
        Helper {
            program: THIS_PROGRAM.into(),
            args: vec![SUBCOMMAND.into()],
            bus_address: None,
        }
    }
}

impl Helper {
    /// The file to run. An error when this program's is gone: the package was
    /// removed, or is being replaced this moment. That is a failed capture,
    /// and no reason to ask the member for the screen.
    fn file(&self) -> std::io::Result<PathBuf> {
        if self.program.as_os_str() != THIS_PROGRAM {
            return Ok(self.program.clone());
        }
        let link = std::fs::read_link(THIS_PROGRAM)?;
        match link.to_str().and_then(after_an_update) {
            Some(new) => std::fs::metadata(&new).map(|_| new),
            None => Ok(self.program.clone()),
        }
    }

    fn start(
        &self,
        kwin: &str,
        screen: &Screen,
        limit: Duration,
        answer: &OwnedFd,
        pixels: &OwnedFd,
    ) -> std::io::Result<Running> {
        let keep = [answer.as_raw_fd(), pixels.as_raw_fd()];
        let mut command = Command::new(self.file()?);
        command
            .args(&self.args)
            .env(KWIN, kwin)
            .env(SCREEN, &screen.name)
            .env(PLACE, encode_place(screen))
            .env(ANSWER_FD, keep[0].to_string())
            .env(PIXELS_FD, keep[1].to_string())
            .env(LIMIT_MS, limit.as_millis().to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        if let Some(a) = &self.bus_address {
            command.env("DBUS_SESSION_BUS_ADDRESS", a);
        }
        // The two ends it writes to, and nothing else of the agent's.
        crate::child::inherit_only(&mut command, keep);
        Running::start(&mut command, "the KWin capture helper")
    }

    /// A picture of `screen` from the KWin at bus connection `kwin`, at a
    /// frame's final size, within `limit` in all.
    pub async fn capture(
        &self,
        kwin: &str,
        screen: &Screen,
        limit: Duration,
    ) -> Result<Scaled, KwinError> {
        let os = |e: std::io::Error| KwinError::Failed(format!("the capture helper: {e}"));
        let (answer, answer_end) = std::io::pipe().map_err(os)?;
        let (pixels, pixels_end) = std::io::pipe().map_err(os)?;
        let (answer_end, pixels_end) = (OwnedFd::from(answer_end), OwnedFd::from(pixels_end));
        let running = self
            .start(kwin, screen, limit, &answer_end, &pixels_end)
            .map_err(os)?;
        // Only the helper and KWin hold the writing ends from here on, so
        // the pipes end when they are done.
        drop((answer_end, pixels_end));
        let answer = pipe::Receiver::from_owned_fd(answer.into()).map_err(os)?;
        let pixels = pipe::Receiver::from_owned_fd(pixels.into()).map_err(os)?;
        let result = tokio::time::timeout(limit, receive(answer, pixels)).await;
        drop(running);
        result.unwrap_or_else(|_| Err(KwinError::Failed("no picture in time".into())))
    }
}

/// The helper's answer, then as many bytes as it promises, and no more.
async fn receive(answer: pipe::Receiver, mut pixels: pipe::Receiver) -> Result<Scaled, KwinError> {
    let os = |e: std::io::Error| KwinError::Failed(format!("reading KWin's picture: {e}"));
    let mut line = String::new();
    // An answer that isn't text reads as no answer.
    let _ = answer
        .take(MAX_ANSWER as u64)
        .read_to_string(&mut line)
        .await;
    let image = proto::decode_answer(&line)?;
    let bytes = image.bytes().map_err(|e| KwinError::Failed(e.into()))?;
    // Made at its full size at once: a buffer that grew would leave
    // copies of the screen behind. Wiped when dropped.
    let mut data = Zeroizing::new(vec![0u8; bytes]);
    let mut read = 0;
    while read < bytes {
        match pixels.read(&mut data[read..]).await.map_err(os)? {
            0 => return Err(KwinError::Failed("KWin's picture ended early".into())),
            n => read += n,
        }
    }
    let mut more = Zeroizing::new([0u8; 1]);
    if pixels.read(&mut more[..]).await.map_err(os)? != 0 {
        return Err(KwinError::Failed(
            "KWin's picture is not the size KWin said".into(),
        ));
    }
    image
        .read(&data, MAX_FRAME_SIDE)
        .map_err(|e| KwinError::Failed(e.into()))
}

fn encode_place(screen: &Screen) -> String {
    let ((x, y), (width, height)) = (screen.position, screen.size);
    format!("{x},{y},{width},{height}")
}

fn decode_place(text: &str) -> Option<((i32, i32), (i32, i32))> {
    let numbers: Result<Vec<i32>, _> = text.split(',').map(str::parse).collect();
    match numbers.ok()?[..] {
        [x, y, width, height] => Some(((x, y), (width, height))),
        _ => None,
    }
}

/// The descriptor the agent named in `var`, taken over by this process.
fn inherited(var: &str) -> Option<OwnedFd> {
    let fd: RawFd = std::env::var(var).ok()?.parse().ok()?;
    // SAFETY: `fcntl` with a number: it fails on one that isn't open.
    if fd <= 2 || unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return None;
    }
    // SAFETY: open (above), and nothing else in this process, which has
    // only just started, owns a descriptor it was handed at its start.
    Some(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The helper itself: `faro-agent kwin-capture`. Does nothing unless the
/// agent started it.
pub fn run() -> ExitCode {
    let place = std::env::var(PLACE).ok().and_then(|p| decode_place(&p));
    let (Ok(kwin), Ok(name), Some((position, size))) =
        (std::env::var(KWIN), std::env::var(SCREEN), place)
    else {
        eprintln!("this command is for the agent's own use");
        return ExitCode::FAILURE;
    };
    let screen = Screen {
        name,
        position,
        size,
        also: Vec::new(),
    };
    let (Some(answer), Some(pixels)) = (inherited(ANSWER_FD), inherited(PIXELS_FD)) else {
        return ExitCode::FAILURE;
    };
    let limit = std::env::var(LIMIT_MS)
        .ok()
        .and_then(|ms| ms.parse().ok())
        .map_or(Duration::from_secs(5), Duration::from_millis)
        .min(Duration::from_secs(30));
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| KwinError::Failed(e.to_string()))
        .and_then(|rt| {
            rt.block_on(async {
                let conn = tokio::time::timeout(limit, client::connect(None))
                    .await
                    .map_err(|_| KwinError::Failed("no session bus in time".into()))??;
                client::capture_screen(&conn, &kwin, &screen, pixels.as_fd(), limit).await
            })
        });
    let line = proto::encode_answer(&result);
    match std::fs::File::from(answer).write_all(line.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_updated_program_is_started_from_its_new_file() {
        let agent = "/usr/lib/faro/faro-agent";
        assert_eq!(after_an_update(agent), None);
        assert_eq!(
            after_an_update(&format!("{agent} (deleted)")),
            Some(agent.into())
        );
        // The file as it is: nothing of it is looked up twice.
        assert_eq!(
            Helper::default().file().unwrap(),
            PathBuf::from(THIS_PROGRAM)
        );
    }
}
