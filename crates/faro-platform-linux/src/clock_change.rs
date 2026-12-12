//! Telling the service the moment the wall clock is set (LINUX.md §8.1
//! `clock_manipulation`), as `SERVICE_CONTROL_TIMECHANGE` does on Windows.
//!
//! A `timerfd` on `CLOCK_REALTIME`, armed for an absolute time far in the
//! future with `TFD_TIMER_CANCEL_ON_SET`, never fires on its own; when
//! anyone sets the clock (`clock_settime`, `settimeofday`, NTP stepping
//! it), the kernel cancels it and its read fails with `ECANCELED`. The
//! service then compares the wall clock with `CLOCK_BOOTTIME`, which
//! nobody can set, as it does on its periodic check.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use tokio::io::unix::AsyncFd;

/// Wall clock changes. See the module docs.
pub struct ClockChanges {
    fd: AsyncFd<OwnedFd>,
}

impl ClockChanges {
    /// Arm the timer. Needs a tokio runtime with I/O enabled.
    pub fn new() -> io::Result<ClockChanges> {
        // SAFETY: a plain system call with integer arguments.
        let raw = unsafe {
            libc::timerfd_create(libc::CLOCK_REALTIME, libc::TFD_NONBLOCK | libc::TFD_CLOEXEC)
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the kernel just gave us this descriptor and nothing else
        // owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        arm(&fd)?;
        // SAFETY: `fd` is an open timerfd the `AsyncFd` owns from here on;
        // nothing closes or replaces it while the `AsyncFd` lives.
        let fd = unsafe { AsyncFd::register(fd) }?;
        Ok(ClockChanges { fd })
    }

    /// Wait for the next time the wall clock is set.
    pub async fn changed(&mut self) -> io::Result<()> {
        loop {
            let mut guard = self.fd.readable().await?;
            let mut buf = [0u8; 8];
            // SAFETY: `buf` is 8 writable bytes, what a timerfd read takes.
            let n = unsafe {
                libc::read(
                    self.fd.get_ref().as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            if n >= 0 {
                // It expired, which an arming in 2100 doesn't; arm again.
                arm(self.fd.get_ref())?;
                continue;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ECANCELED) => {
                    arm(self.fd.get_ref())?;
                    return Ok(());
                }
                Some(libc::EAGAIN) => {
                    guard.clear_ready();
                    continue;
                }
                _ => return Err(err),
            }
        }
    }
}

/// Arm the timer for 2100-01-01, absolute, cancelled when the clock is set.
fn arm(fd: &OwnedFd) -> io::Result<()> {
    let spec = libc::itimerspec {
        it_interval: libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        it_value: libc::timespec {
            tv_sec: 4_102_444_800,
            tv_nsec: 0,
        },
    };
    // SAFETY: `spec` is a valid itimerspec; the old value isn't asked for.
    let rc = unsafe {
        libc::timerfd_settime(
            fd.as_raw_fd(),
            libc::TFD_TIMER_ABSTIME | libc::TFD_TIMER_CANCEL_ON_SET,
            &spec,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
