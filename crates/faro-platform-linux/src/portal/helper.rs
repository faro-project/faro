//! The screen-share helper: a process that holds the conversation with
//! the desktop's portal for the agent, for as long as one share is open.
//!
//! # Why a process of its own
//!
//! The portal looks at who calls it: it opens `/proc/<pid>/root` of the
//! calling process to see whether that is a sandboxed app. The agent
//! forbids exactly that look: its first act is
//! `prctl(PR_SET_DUMPABLE, 0)` (LINUX.md §5.3 rule 3), so that no program
//! of the member's can attach a debugger to it, and the kernel then hides
//! those files from every ordinary program too. The portal runs as the
//! member. It refuses the agent's `CreateSession`: "Portal operation not
//! allowed: Unable to open /proc/<pid>/root" (xdg-desktop-portal 1.18.4,
//! as an ordinary user; as root, who may open every such file, it works,
//! which hides the problem).
//!
//! Making the agent readable for the length of a call would let a waiting
//! program open its memory for good. So the agent starts its own program
//! again (`faro-agent portal-share`), which doesn't forbid the look, as
//! it does for KWin ([`crate::kde::helper`]). KWin's helper lives for one
//! picture. This one has to stay: the portal closes a share when the
//! program that asked for it leaves the bus.
//!
//! # What it holds, and what stays in the agent
//!
//! It holds its connection to the session bus and the portal's session,
//! and for a moment the restore token and the PipeWire connection it
//! passes on. It has no socket to the service and never sees a picture:
//! the agent reads PipeWire itself. Everything that is decided is decided
//! in the agent ([`super::rules`]), which also does the timing.
//!
//! One helper is one share. It is started for each try, and ends with it.
//!
//! * **The channel** is a socket pair ([`super::channel`]), the helper's
//!   end of it as standard input. The token travels only there: never in
//!   the arguments or the environment, which every program of the
//!   member's can read. Nothing is logged by the helper; what goes wrong
//!   is told to the agent.
//! * **It ends with the agent.** The kernel kills it when the agent's
//!   thread that started it is gone (`PR_SET_PDEATHSIG`), and it ends by
//!   itself when the channel does. Either way the portal sees its caller
//!   leave, and closes the share.
//! * **The agent waits for nothing it doesn't limit:** the helper has to
//!   be at the point where a person may be asked within
//!   [`SETUP_LIMIT`], and gone [`CLOSE_LIMIT`] after it is told to close,
//!   or it is killed. Only the answer to the desktop's dialog has no
//!   limit, as it is a person's.
//!
//! # What the member can do to it
//!
//! It doesn't hide itself, so the member can attach a debugger to it.
//! They could then
//!
//! * **give the agent another PipeWire connection, or other streams,** and
//!   so another picture. They can do that without the helper: the bus,
//!   the portal and PipeWire all run as them (§5.4). The agent's own
//!   checks are made on what arrives, not on who sent it: whose process
//!   is behind a PipeWire connection is the connection's own property
//!   (`SO_PEERCRED`), so §5.4's check of it (task T18) works on one that
//!   came through here;
//! * **read the restore token.** The portal also writes it to its
//!   permission store in the member's home, where every program of theirs
//!   can read it, and one that gives it to the portal is shown the screen
//!   with no dialog (tried on GNOME 46). So keeping it out of the helper's
//!   arguments keeps it from nobody who looks for it; it only isn't given
//!   away a second time;
//! * **stop it or kill it,** which ends the share. They can do that to the
//!   portal. The agent makes the share again, and the captures missed
//!   count as failed;
//! * **not** get at the service: the helper has no socket to it, and the
//!   service takes the agent's word only from the process it started
//!   (§5.3 rule 1), which runs the same file but is another process.
//!
//! # What another program gets by starting it
//!
//! Nothing it doesn't have. The helper works only for the program that
//! made its standard input, and has only the token that program gives it.
//! Without one the desktop shows its dialog, as it would for that program
//! itself; the portal knows neither of them by a name (they are not
//! installed apps to it).

use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::Duration;

use super::channel::{self, Channel, Packet};
use super::client::Portal;
use super::proto::Stream;
use super::rules::PortalError;
use super::wire::{News, Order};

/// The hidden subcommand of `faro-agent` that is the helper.
pub const SUBCOMMAND: &str = "portal-share";

/// The name the helper runs under, as the agent does.
const NAME: &str = "faro-agent";

/// How long the helper may take to call `Start`. Longer than the portal's
/// own limits on the two requests before it.
pub const SETUP_LIMIT: Duration = Duration::from_secs(75);

/// How long the helper may take to close the share when told to: the
/// agent's exit waits for it (`faro-agent` waits 1.5 seconds in all).
pub const CLOSE_LIMIT: Duration = Duration::from_secs(1);

/// How long the helper waits for the portal to close the session. Less
/// than [`CLOSE_LIMIT`]; the session ends with the helper anyway.
const SESSION_CLOSE_LIMIT: Duration = Duration::from_millis(700);

/// How long a started helper waits to be told what to do.
const ORDER_LIMIT: Duration = Duration::from_secs(10);

/// How the helper is started.
#[derive(Debug, Clone)]
pub struct Helper {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// See [`SETUP_LIMIT`].
    pub setup_limit: Duration,
}

impl Default for Helper {
    /// This program again.
    fn default() -> Self {
        Helper {
            program: "/proc/self/exe".into(),
            args: vec![SUBCOMMAND.into()],
            setup_limit: SETUP_LIMIT,
        }
    }
}

/// A started helper, stopped and collected when dropped.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// An open share, held by a helper. Dropping it kills the helper, which
/// ends the share.
pub struct Share {
    /// The monitors shared, as the portal listed them.
    pub streams: Vec<Stream>,
    /// The restore token for next time, if the desktop will remember.
    pub token: Option<String>,
    /// The PipeWire connection the streams are read from. Taken by the
    /// reader.
    pub remote: Option<OwnedFd>,
    channel: Channel,
    _running: Running,
}

impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Share")
            .field("streams", &self.streams)
            .field("token", &self.token.is_some())
            .finish_non_exhaustive()
    }
}

fn failed(what: impl std::fmt::Display) -> PortalError {
    PortalError::Failed(format!("the screen-share helper {what}"))
}

/// The helper's next word. An error when it is gone, or says what it
/// can't mean.
async fn news(channel: &Channel) -> Result<(News, Option<OwnedFd>), PortalError> {
    match channel.recv().await {
        Ok(Some(Packet { bytes, fd })) => match News::decode(&bytes) {
            Some(n) => Ok((n, fd)),
            None => Err(failed("said something that makes no sense")),
        },
        Ok(None) => Err(failed("stopped")),
        Err(e) => Err(failed(format_args!("can't be heard: {e}"))),
    }
}

impl Helper {
    /// Start it on `bus` (in place of the session bus), with `channel` as
    /// its standard input.
    fn start(&self, bus: Option<&str>, channel: OwnedFd) -> std::io::Result<Running> {
        let agent = std::process::id();
        let mut command = Command::new(&self.program);
        command
            // What a list of processes shows: started through `/proc`, it
            // would be called `exe`.
            .arg0(NAME)
            .args(&self.args)
            .stdin(Stdio::from(channel))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(a) = bus {
            command.env("DBUS_SESSION_BUS_ADDRESS", a);
        }
        // SAFETY: between fork and exec only `prctl` and `getppid` run,
        // which are async-signal-safe.
        unsafe {
            command.pre_exec(move || {
                // Of this process, so it survives the exec: the kernel
                // kills it when the thread that forked it ends.
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // It had ended already.
                if u32::try_from(libc::getppid()) != Ok(agent) {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
        command.spawn().map(Running)
    }

    /// Share every monitor. With `token` the desktop restores the earlier
    /// grant without asking, if it still can; otherwise, or without one,
    /// it shows its dialog and this waits for the person, for as long as
    /// it takes. `unanswered` runs once when there has been no answer for
    /// `nudge_after` since the desktop was asked (the dialog is showing).
    ///
    /// Must be called on a thread that lives as long as the share: the
    /// helper dies with it.
    pub async fn share(
        &self,
        bus: Option<&str>,
        token: Option<&str>,
        nudge_after: Duration,
        unanswered: impl FnOnce(),
    ) -> Result<Share, PortalError> {
        let os = |e: std::io::Error| failed(format_args!("can't be started: {e}"));
        let (ours, theirs) = channel::pair().map_err(os)?;
        let channel = Channel::new(ours).map_err(os)?;
        // Only the helper has its end from here on: when it ends, so does
        // the channel.
        let running = self.start(bus, theirs).map_err(os)?;
        let order = Order::Share {
            token: token.map(str::to_owned),
        };
        // A helper that is gone already says so at the next read.
        let _ = channel.send(&order.encode(), None);

        match tokio::time::timeout(self.setup_limit, news(&channel)).await {
            Err(_) => return Err(failed("did not answer in time")),
            Ok(Err(e)) => return Err(e),
            Ok(Ok((News::Asking, _))) => {}
            Ok(Ok((News::NotShared(e), _))) => return Err(e),
            Ok(Ok(_)) => return Err(failed("spoke out of turn")),
        }
        let answer = {
            let answer = news(&channel);
            tokio::pin!(answer);
            tokio::select! {
                a = &mut answer => a,
                () = tokio::time::sleep(nudge_after) => {
                    unanswered();
                    answer.await
                }
            }
        };
        match answer? {
            (News::Shared { streams, token }, Some(remote)) => {
                if !channel::is_unix_socket(remote.as_fd(), libc::SOCK_STREAM) {
                    return Err(failed("gave something that is not a PipeWire connection"));
                }
                Ok(Share {
                    streams,
                    token,
                    remote: Some(remote),
                    channel,
                    _running: running,
                })
            }
            (News::Shared { .. }, None) => Err(failed("gave no PipeWire connection")),
            (News::NotShared(e), _) => Err(e),
            _ => Err(failed("spoke out of turn")),
        }
    }
}

impl Share {
    /// Returns when the share is over, saying why: the person pressed Stop
    /// in the desktop's indicator, the portal left the bus, the helper is
    /// gone. Dropping the future loses nothing.
    pub async fn ended(&self) -> String {
        match news(&self.channel).await {
            Ok((News::Ended(why), _)) => why.to_string(),
            Ok(_) => failed("spoke out of turn").to_string(),
            Err(e) => e.to_string(),
        }
    }

    /// End the share. Returns when the helper is gone, at most
    /// [`CLOSE_LIMIT`] later.
    pub async fn close(self) {
        if self.channel.send(&Order::Close.encode(), None).is_ok() {
            let gone = async { while let Ok(Some(_)) = self.channel.recv().await {} };
            let _ = tokio::time::timeout(CLOSE_LIMIT, gone).await;
        }
    }
}

/// The helper itself: `faro-agent portal-share`. Does nothing unless the
/// agent started it.
pub fn run() -> ExitCode {
    let Some(end) = channel::from_stdin() else {
        eprintln!("this command is for the agent's own use");
        return ExitCode::FAILURE;
    };
    // The token is in this process's memory for a moment: no core file.
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: a limit set from a valid value, and a name from a string
    // that ends in a zero.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        libc::prctl(libc::PR_SET_NAME, c"faro-agent".as_ptr());
    }
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::FAILURE;
    };
    let done = rt.block_on(async { serve(&Channel::new(end).ok()?).await });
    match done {
        Some(()) => ExitCode::SUCCESS,
        None => ExitCode::FAILURE,
    }
}

/// One share, from the agent's order to its end. `None` when the agent
/// went away or said what it can't mean.
async fn serve(agent: &Channel) -> Option<()> {
    let order = tokio::time::timeout(ORDER_LIMIT, agent.recv()).await;
    let Order::Share { token } = Order::decode(&order.ok()?.ok()??.bytes)? else {
        return None;
    };
    let say =
        |news: News, fd: Option<&OwnedFd>| agent.send(&news.encode(), fd.map(|fd| fd.as_fd())).ok();
    let share = async {
        let portal = Portal::connect(None).await?;
        let share = portal
            .share(token.as_deref(), || {
                let _ = say(News::Asking, None);
            })
            .await?;
        Ok::<_, PortalError>((portal, share))
    };
    let shared = tokio::select! {
        s = share => s,
        // The agent says nothing while it waits: it is gone. So is the
        // bus connection at the end of this process, and with it the
        // dialog.
        _ = agent.recv() => return None,
    };
    let (portal, mut share) = match shared {
        Ok(s) => s,
        Err(e) => return say(News::NotShared(e), None),
    };
    let news = News::Shared {
        streams: std::mem::take(&mut share.streams),
        token: share.token.take(),
    };
    let told = say(news, share.remote.take().as_ref());
    let result = if told.is_none() {
        None
    } else {
        tokio::select! {
            why = portal.ended(&mut share) => say(News::Ended(why), None),
            order = agent.recv() => match order.ok().flatten().map(|p| Order::decode(&p.bytes)) {
                Some(Some(Order::Close)) => Some(()),
                _ => None,
            },
        }
    };
    let _ = tokio::time::timeout(SESSION_CLOSE_LIMIT, portal.close(share)).await;
    result
}
