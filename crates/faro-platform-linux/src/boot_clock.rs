//! The boot clock the unblock delay runs on within one boot (BLOCKING.md §7
//! "Clock"; `faro_core::loosening::DelayClock`; LINUX.md §8.5).
//!
//! * **The clock** is `CLOCK_BOOTTIME`: nanoseconds since boot that keep
//!   counting while the computer is suspended, and that nobody can set
//!   (`clock_settime` refuses it). Not `CLOCK_MONOTONIC`, and not Rust's
//!   `Instant` (which is built on it): both stop during suspend, so a night
//!   with the lid closed would not count towards an unblock.
//! * **The boot id** is `/proc/sys/kernel/random/boot_id`, a random UUID the
//!   kernel makes once per boot. Read on every call, before the clock; when
//!   it can't be read the reading has no id, which the delay clock counts
//!   as a restart.
//!
//! Spike L13 (not run): that `CLOCK_BOOTTIME` counts both s2idle and deep
//! suspend on real laptops. The kernel documents it for every suspend the
//! kernel itself performs; hibernation is a fresh boot from the kernel's
//! point of view only when the image isn't resumed, and then the boot id
//! changes too. If L13 finds a kind of sleep the clock misses, that sleep
//! must count as a restart (LINUX.md §18).

/// Where the kernel publishes this boot's id.
pub const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// The boot id as Faro records it (`linux-<uuid>`), or `None` if `text`
/// isn't the kernel's lower-case UUID. The prefix keeps ids from different
/// systems apart in the state file, as `macos-` does on a Mac.
pub fn parse_boot_id(text: &str) -> Option<String> {
    let s = text.trim();
    let well_formed = s.len() == 36
        && s.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_digit() || ('a'..='f').contains(&c),
        });
    well_formed.then(|| format!("linux-{s}"))
}

#[cfg(target_os = "linux")]
pub use imp::{boot_id, boottime_ms, monotonic_ms, LinuxBootClock};

#[cfg(target_os = "linux")]
mod imp {
    use super::{parse_boot_id, BOOT_ID_PATH};
    use faro_platform::{BootClock, BootClockReading};

    /// The Linux boot clock: `CLOCK_BOOTTIME` and the kernel's boot id.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct LinuxBootClock;

    impl LinuxBootClock {
        pub fn new() -> LinuxBootClock {
            LinuxBootClock
        }

        /// Milliseconds since boot, suspend included. 0 if the clock can't
        /// be read, which only crediting less can follow from.
        pub fn boot_ms(&self) -> u64 {
            boottime_ms().unwrap_or(0)
        }
    }

    /// `CLOCK_BOOTTIME` in milliseconds.
    pub fn boottime_ms() -> Option<u64> {
        clock_ms(libc::CLOCK_BOOTTIME)
    }

    /// `CLOCK_MONOTONIC` in milliseconds: since boot, suspend excluded.
    /// Boot time minus this is the time spent suspended
    /// (`faro_platform::session::SessionSnapshot::slept`).
    pub fn monotonic_ms() -> Option<u64> {
        clock_ms(libc::CLOCK_MONOTONIC)
    }

    fn clock_ms(clock: libc::clockid_t) -> Option<u64> {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid, writable timespec, the only thing the
        // call writes.
        if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
            return None;
        }
        let secs = u64::try_from(ts.tv_sec).ok()?;
        let nanos = u64::try_from(ts.tv_nsec).ok()?;
        Some(secs.saturating_mul(1000).saturating_add(nanos / 1_000_000))
    }

    /// This boot's id, or `None` when it can't be read.
    pub fn boot_id() -> Option<String> {
        parse_boot_id(&std::fs::read_to_string(BOOT_ID_PATH).ok()?)
    }

    impl BootClock for LinuxBootClock {
        fn read(&self) -> BootClockReading {
            let boot_id = boot_id();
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
        fn the_boot_id_is_read_and_stays_put() {
            let a = LinuxBootClock::new().read();
            assert!(a
                .boot_id
                .as_deref()
                .is_some_and(|i| i.starts_with("linux-")));
            assert_eq!(LinuxBootClock::new().read().boot_id, a.boot_id);
        }

        #[test]
        fn the_clock_counts_from_boot_and_includes_the_monotonic_time() {
            let c = LinuxBootClock::new();
            let a = c.boot_ms();
            std::thread::sleep(std::time::Duration::from_millis(50));
            let b = c.boot_ms();
            assert!(b >= a + 45, "{a} then {b}");
            assert!(b - a < 5_000, "{a} then {b}");
            // Boot time is monotonic time plus the time suspended.
            let mono = monotonic_ms().unwrap();
            assert!(c.boot_ms() + 1 >= mono);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_ids_are_the_kernels_uuid() {
        assert_eq!(
            parse_boot_id("0f6c1b9e-8f7a-4c1e-9d3b-2a5e6f7a8b9c\n").as_deref(),
            Some("linux-0f6c1b9e-8f7a-4c1e-9d3b-2a5e6f7a8b9c")
        );
        for bad in [
            "",
            "\n",
            "0f6c1b9e8f7a4c1e9d3b2a5e6f7a8b9c",
            "0F6C1B9E-8F7A-4C1E-9D3B-2A5E6F7A8B9C",
            "0f6c1b9e-8f7a-4c1e-9d3b-2a5e6f7a8b9",
            "0f6c1b9e-8f7a-4c1e-9d3b-2a5e6f7a8b9cc",
            "0f6c1b9e_8f7a-4c1e-9d3b-2a5e6f7a8b9c",
            "zf6c1b9e-8f7a-4c1e-9d3b-2a5e6f7a8b9c",
        ] {
            assert_eq!(parse_boot_id(bad), None, "{bad:?}");
        }
    }
}
