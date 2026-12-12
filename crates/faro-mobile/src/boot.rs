//! The boot clock the web block list's unblock delay runs on
//! (`crate::block`; docs/BLOCKING.md §7 "Clock").
//!
//! On the iPhone it is the Mac's: `mach_continuous_time` and
//! `kern.bootsessionuuid` (`faro_platform::apple_boot_clock`), one copy
//! for both. Both are the same for every process of the phone, so the app
//! and the tunnel read one clock. If the sandbox doesn't let the boot id be
//! read (not confirmed on a device, docs/IOS.md §17), every reading counts
//! as a restart: the delay is then credited only when the instance's time
//! is seen (each heartbeat), as far as the wall clock agrees. Slower to
//! show, never sooner.
//!
//! Elsewhere (the tests on a computer, which pass their own clock) the
//! platform's clock has no boot id, with the same meaning.

use faro_platform::BootClock;
use std::sync::Arc;

/// The boot clock of the platform this core runs on.
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub fn platform_boot_clock() -> Arc<dyn BootClock> {
    Arc::new(faro_platform::apple_boot_clock::AppleBootClock::new())
}

/// The boot clock of the platform this core runs on: none of its own, so
/// every reading counts as a restart (module docs).
#[cfg(not(any(target_os = "ios", target_os = "macos")))]
pub fn platform_boot_clock() -> Arc<dyn BootClock> {
    Arc::new(NoBootId(std::time::Instant::now()))
}

/// Milliseconds since this clock was made, with no boot id.
#[cfg(not(any(target_os = "ios", target_os = "macos")))]
#[derive(Debug)]
struct NoBootId(std::time::Instant);

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
impl BootClock for NoBootId {
    fn read(&self) -> faro_platform::BootClockReading {
        faro_platform::BootClockReading {
            boot_id: None,
            boot_ms: u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }
}
