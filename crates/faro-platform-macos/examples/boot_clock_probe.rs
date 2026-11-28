//! Prints what the boot clock reads (`faro_platform_macos::boot_clock`):
//! the boot id, the time since boot with sleep (`mach_continuous_time`)
//! and, to compare, without it (`mach_absolute_time`) and the boot time the
//! wall clock gives (`kern.boottime`).
//!
//! ```sh
//! cargo run -p faro-platform-macos --example boot_clock_probe
//! ```
//!
//! On a Mac that has slept since boot, the first is ahead of the second by
//! the time it slept. The wall clock less `boot_ms` should match
//! `kern.boottime`, unless the wall clock was set since boot.

#[cfg(target_os = "macos")]
fn main() {
    use faro_platform::BootClock;
    use faro_platform_macos::MacBootClock;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[repr(C)]
    struct TimebaseInfo {
        numer: u32,
        denom: u32,
    }
    extern "C" {
        fn mach_timebase_info(info: *mut TimebaseInfo) -> libc::c_int;
        fn mach_absolute_time() -> u64;
    }

    let reading = MacBootClock::new().read();
    let mut tb = TimebaseInfo { numer: 1, denom: 1 };
    // SAFETY: `tb` is valid and writable; `mach_absolute_time` takes
    // nothing.
    let awake_ticks = unsafe {
        mach_timebase_info(&mut tb);
        mach_absolute_time()
    };
    let awake_ms = u64::try_from(
        u128::from(awake_ticks) * u128::from(tb.numer) / u128::from(tb.denom.max(1)) / 1_000_000,
    )
    .unwrap_or(u64::MAX);
    let wall_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    let boot_ms = i64::try_from(reading.boot_ms).unwrap_or(i64::MAX);

    println!("boot id:                 {:?}", reading.boot_id);
    println!("since boot (asleep too): {}", fmt(reading.boot_ms));
    println!("since boot (awake only): {}", fmt(awake_ms));
    println!(
        "slept since boot:        {}",
        fmt(reading.boot_ms.saturating_sub(awake_ms))
    );
    println!(
        "wall clock - boot_ms:    {} ms since the epoch",
        wall_ms - boot_ms
    );
    match kern_boottime_ms() {
        Some(b) => println!("kern.boottime:           {b} ms since the epoch"),
        None => println!("kern.boottime:           unreadable"),
    }
}

#[cfg(target_os = "macos")]
fn kern_boottime_ms() -> Option<i64> {
    let mut tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let mut len = std::mem::size_of::<libc::timeval>();
    // SAFETY: the name is NUL-terminated and `tv`/`len` describe a valid,
    // correctly sized out-buffer.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.boottime".as_ptr(),
            (&mut tv as *mut libc::timeval).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0).then(|| tv.tv_sec * 1000 + i64::from(tv.tv_usec) / 1000)
}

#[cfg(target_os = "macos")]
fn fmt(ms: u64) -> String {
    let s = ms / 1000;
    format!(
        "{}d {:02}h {:02}m {:02}.{:03}s",
        s / 86_400,
        s / 3600 % 24,
        s / 60 % 60,
        s % 60,
        ms % 1000
    )
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("boot_clock_probe runs on macOS only");
}
