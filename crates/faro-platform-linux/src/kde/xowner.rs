//! Which process an X11 window under Xwayland belongs to (docs/LINUX.md
//! §7.1).
//!
//! KWin 5.27 tells the process of an X11 window by `_NET_WM_PID`, which the
//! app writes itself: a false number would give it another program's name,
//! and a true one counts inside the app's own sandbox. Xwayland took the
//! process from the client's socket and tells it to any client of its own
//! ([`crate::x11::foreground`] reads it the same way), so it is asked, on
//! `$DISPLAY`.
//!
//! Xwayland runs as the member, who can stop it (`SIGSTOP`) and leave a
//! question unanswered for good. So a thread of its own asks, and an answer
//! that doesn't come in time is a process that isn't known.

use std::sync::mpsc;
use std::time::Duration;

use tokio::sync::oneshot;

use crate::x11::foreground::owner_pid;
use crate::x11::Display;

/// How long Xwayland may take to answer.
const LIMIT: Duration = Duration::from_millis(500);
/// How long the connection is kept with nothing to ask: Xwayland can end
/// itself when nobody uses it.
const IDLE: Duration = Duration::from_secs(60);

type Question = (u32, oneshot::Sender<Option<u32>>);

/// Asks Xwayland. Clones share the thread, which ends with the last.
#[derive(Clone)]
pub(super) struct Owners(Option<mpsc::SyncSender<Question>>);

impl Owners {
    /// Ask the X server on `display` (`None`: `$DISPLAY`), which is
    /// connected to when there is something to ask.
    pub(super) fn new(display: Option<String>) -> Owners {
        let (ask, asked) = mpsc::sync_channel::<Question>(4);
        let answer = move || {
            let mut x = Display::new(display.clone());
            loop {
                match asked.recv_timeout(IDLE) {
                    Ok((window, to)) => {
                        // Nobody waits any more: don't make the next wait too.
                        if to.is_closed() {
                            continue;
                        }
                        let _ = to.send(x.with(|x| owner_pid(x, window)).ok().flatten());
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => x = Display::new(display.clone()),
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                }
            }
        };
        let started = std::thread::Builder::new()
            .name("faro-xwayland".into())
            .spawn(answer);
        if let Err(e) = &started {
            tracing::error!(error = %e, "cannot start a thread to ask Xwayland");
        }
        Owners(started.is_ok().then_some(ask))
    }

    /// The process of X window `window`; `None` when Xwayland doesn't say.
    pub(super) async fn of(&self, window: u32) -> Option<u32> {
        let (to, answer) = oneshot::channel();
        // Full: it hangs.
        self.0.as_ref()?.try_send((window, to)).ok()?;
        tokio::time::timeout(LIMIT, answer).await.ok()?.ok()?
    }
}
