//! The boot clock the unblock delay runs on within one boot (BLOCKING.md §7
//! "Clock"; `faro_core::loosening::DelayClock`): `mach_continuous_time` and
//! `kern.bootsessionuuid`.
//!
//! The code, and its tests, live in `faro_platform::apple_boot_clock`, so
//! the iPhone's core (`faro-mobile`, which can't link this AppKit crate)
//! uses the same clock. This module keeps the Mac's names.

pub use faro_platform::apple_boot_clock::{boot_session_uuid, AppleBootClock as MacBootClock};
