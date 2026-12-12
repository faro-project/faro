//! The boot clock the unblock delay runs on within one boot (BLOCKING.md §7
//! "Clock"; `faro_core::loosening::DelayClock`), on a Mac and on an iPhone.
//! One copy for both: the Mac's service takes it through
//! `faro_platform_macos::MacBootClock`, the iPhone's core (`faro-mobile`)
//! directly, because `faro-platform-macos` is AppKit and can't be linked on
//! iOS.
//!
//! * **The clock** is `mach_continuous_time`: Mach ticks since boot that
//!   keep counting while the device sleeps, converted to ms with
//!   `mach_timebase_info`. Not `mach_absolute_time`, and not Rust's
//!   `Instant` (which is built on it): both stop during sleep, so a night
//!   with the lid closed (or the phone locked) would not count towards an
//!   unblock.
//! * **The boot id** is `kern.bootsessionuuid`, a UUID the kernel makes once
//!   per boot. Unlike `kern.boottime` it doesn't move when the wall clock is
//!   set. Read on every call; when it can't be read the reading has no id,
//!   which the delay clock counts as a restart. Whether an iPhone app or its
//!   packet tunnel may read it from inside the sandbox is not confirmed on a
//!   device (docs/IOS.md §17): if it can't, every reading counts as a
//!   restart, and the delay is credited only as far as the wall clock and
//!   the instance's time agree, never sooner.

use crate::{BootClock, BootClockReading};

/// `mach_timebase_info_data_t`. Declared here rather than taken from
/// `libc`, which deprecates its Mach bindings in favour of the `mach2`
/// crate; two functions don't warrant a new dependency.
#[repr(C)]
struct TimebaseInfo {
    numer: u32,
    denom: u32,
}

extern "C" {
    /// Mach ticks since boot, sleep included (macOS 10.12+, iOS 10+; libSystem).
    fn mach_continuous_time() -> u64;
    /// The ratio from Mach ticks to nanoseconds. Returns `KERN_SUCCESS` (0).
    fn mach_timebase_info(info: *mut TimebaseInfo) -> libc::c_int;
}

/// What a boot id starts with, so an id from one OS is never taken for
/// another's. The Mac's stays `macos-`, as it was before this code was
/// shared, so no Mac sees a new boot when it updates.
#[cfg(target_os = "macos")]
const BOOT_ID_PREFIX: &str = "macos-";
#[cfg(target_os = "ios")]
const BOOT_ID_PREFIX: &str = "ios-";

/// The Apple boot clock: `mach_continuous_time` and `kern.bootsessionuuid`.
#[derive(Debug, Clone, Copy)]
pub struct AppleBootClock {
    /// Ticks to nanoseconds: `ticks * numer / denom`.
    numer: u32,
    denom: u32,
}

impl Default for AppleBootClock {
    fn default() -> Self {
        Self::new()
    }
}

impl AppleBootClock {
    pub fn new() -> AppleBootClock {
        let mut info = TimebaseInfo { numer: 0, denom: 0 };
        // SAFETY: `info` is a valid, writable `mach_timebase_info_data_t`,
        // the only thing the call writes.
        let rc = unsafe { mach_timebase_info(&mut info) };
        if rc != 0 || info.numer == 0 || info.denom == 0 {
            // Never seen in practice. 1/1 is Intel's timebase; on Apple
            // silicon (125/3) it would read slow, so crediting less.
            return AppleBootClock { numer: 1, denom: 1 };
        }
        AppleBootClock {
            numer: info.numer,
            denom: info.denom,
        }
    }

    /// Milliseconds since boot, sleep included.
    pub fn boot_ms(&self) -> u64 {
        // SAFETY: no arguments, no preconditions.
        let ticks = unsafe { mach_continuous_time() };
        let nanos = u128::from(ticks) * u128::from(self.numer) / u128::from(self.denom);
        u64::try_from(nanos / 1_000_000).unwrap_or(u64::MAX)
    }
}

/// `kern.bootsessionuuid`, with the OS's prefix, or `None` when it can't be
/// read.
pub fn boot_session_uuid() -> Option<String> {
    let mut buf = [0u8; 64];
    let mut len: libc::size_t = buf.len();
    // SAFETY: the name is NUL-terminated, `buf` is writable for `len` bytes,
    // and sysctlbyname writes at most `len` bytes and updates `len`. No new
    // value is set.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len > buf.len() {
        return None;
    }
    let s = std::str::from_utf8(&buf[..len]).ok()?;
    let s = s.trim_end_matches('\0').trim();
    (!s.is_empty()).then(|| format!("{BOOT_ID_PREFIX}{s}"))
}

impl BootClock for AppleBootClock {
    fn read(&self) -> BootClockReading {
        let boot_id = boot_session_uuid();
        BootClockReading {
            boot_id,
            boot_ms: self.boot_ms(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_boot_id_is_a_uuid_and_stays_put() {
        let a = AppleBootClock::new().read();
        let id = a.boot_id.clone().expect("kern.bootsessionuuid");
        let uuid = id.strip_prefix(BOOT_ID_PREFIX).unwrap();
        assert_eq!(uuid.len(), 36, "{uuid}");
        assert_eq!(uuid.matches('-').count(), 4, "{uuid}");
        assert_eq!(AppleBootClock::new().read().boot_id, a.boot_id);
    }

    #[test]
    fn the_clock_counts_from_boot_and_never_goes_back() {
        let c = AppleBootClock::new();
        let a = c.boot_ms();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let b = c.boot_ms();
        assert!(b >= a + 45, "{a} then {b}");
        assert!(b - a < 5_000, "{a} then {b}");
        // It agrees with the kernel's count since boot, which includes
        // sleep too (`CLOCK_MONOTONIC_RAW` is `mach_continuous_time`).
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid, writable timespec.
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut ts) },
            0
        );
        let raw_ms = u64::try_from(ts.tv_sec).unwrap() * 1000
            + u64::try_from(ts.tv_nsec).unwrap() / 1_000_000;
        let ours = c.boot_ms();
        assert!(raw_ms.abs_diff(ours) < 1000, "{raw_ms} vs {ours}");
    }
}
