//! The boot clock the unblock delay runs on within one boot (BLOCKING.md §7
//! "Clock"; `faro_core::loosening::DelayClock`).
//!
//! * **The clock** is `QueryInterruptTime`: 100 ns units since boot that
//!   keep counting while the computer sleeps or hibernates. Not
//!   `QueryUnbiasedInterruptTime`, which leaves sleep out, so a night asleep
//!   would not count towards an unblock.
//! * **The boot id** is made once per process, from the process id and the
//!   interrupt time when it was first read, so **every service start counts
//!   as a possible restart.** A restart is then credited once the service
//!   reaches its instance, by the smaller of the wall clock's and the
//!   instance's gaps. Restarts within a boot are rare (updates), and a
//!   service that restarts offline waits longer, never shorter.
//!
//! Windows has no documented boot id that is independent of the wall
//! clock:
//!
//! * The boot time (`GetSystemTimeAsFileTime` less the interrupt time, or
//!   WMI's `LastBootUpTime`) moves when the wall clock is set.
//! * `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory
//!   Management\PrefetchParameters\BootId` is an undocumented counter, and
//!   with Fast Startup a "shutdown" is a hibernation that may not count as a
//!   boot.
//! * `NtQuerySystemInformation(SystemBootEnvironmentInformation)` is
//!   undocumented, and its `BootIdentifier` names the boot entry, not the
//!   boot.
//!
//! The id needs no randomness: two processes never read the same interrupt
//! time with the same process id within a boot. Across boots an id could in
//! principle repeat, which can only credit less: the interrupt time counts
//! from zero at boot, so the new boot's clock is below where the old one
//! stopped (a restart) or above it by less than the time that passed.

use faro_platform::{BootClock, BootClockReading};
use std::sync::OnceLock;
use windows::Win32::System::Threading::GetCurrentProcessId;
use windows::Win32::System::WindowsProgramming::QueryInterruptTime;

/// The interrupt time, in 100 ns units since boot.
fn interrupt_time() -> u64 {
    // SAFETY: no arguments; the call only writes its own out-value.
    unsafe { QueryInterruptTime() }
}

/// This process's boot id: the same for every [`WinBootClock`] in it.
fn process_boot_id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| {
        // SAFETY: no arguments, cannot fail.
        let pid = unsafe { GetCurrentProcessId() };
        format!("windows-process-{pid}-{}", interrupt_time())
    })
}

/// The Windows boot clock: `QueryInterruptTime`, with a boot id per process.
#[derive(Debug, Clone, Copy, Default)]
pub struct WinBootClock;

impl WinBootClock {
    pub fn new() -> WinBootClock {
        process_boot_id();
        WinBootClock
    }

    /// Milliseconds since boot, sleep and hibernation included.
    pub fn boot_ms(&self) -> u64 {
        interrupt_time() / 10_000
    }
}

impl BootClock for WinBootClock {
    fn read(&self) -> BootClockReading {
        let boot_id = Some(process_boot_id().to_owned());
        BootClockReading {
            boot_id,
            boot_ms: self.boot_ms(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::SystemInformation::GetTickCount64;

    #[test]
    fn one_id_per_process() {
        let a = WinBootClock::new().read();
        let b = WinBootClock::new().read();
        assert_eq!(a.boot_id, b.boot_id);
        assert!(a.boot_id.unwrap().starts_with("windows-process-"));
    }

    #[test]
    fn the_clock_counts_from_boot_and_never_goes_back() {
        let c = WinBootClock::new();
        let a = c.boot_ms();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let b = c.boot_ms();
        assert!(b >= a + 30, "{a} then {b}");
        assert!(b - a < 5_000, "{a} then {b}");
        // `GetTickCount64` also counts from boot with sleep included.
        // SAFETY: no arguments, cannot fail.
        let ticks = unsafe { GetTickCount64() };
        assert!(ticks.abs_diff(c.boot_ms()) < 1_000, "{ticks} vs {b}");
    }
}
