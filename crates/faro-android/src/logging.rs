//! `tracing` to logcat (tag `faro`) and to the core's own log file
//! (`<data_dir>/logs/faro-core.log`, [`faro_platform::corelog`]), on Android
//! only; on other targets the caller (a test) installs its own subscriber.
//!
//! The file is there for the problem report (PARITY.md §5): an app cannot
//! read logcat back. It holds the same lines, each with a UTC time in
//! front.
//!
//! What is logged is what faro-service and this crate log: states,
//! counters and error messages. Nothing logs pixels, browser addresses or
//! window titles (`SourceEvent`'s and `BrowserTab`'s `Debug` leave them
//! out, and Android gives no titles).

use std::path::Path;

/// The newest part of the core's log file, for the problem report: at most
/// `max_bytes`, oldest line first. `None` when nothing has been written.
pub fn read_log(data_dir: &Path, max_bytes: u64) -> Option<String> {
    faro_platform::corelog::read(data_dir, max_bytes)
}

/// Install the subscriber once per process (later calls do nothing).
/// `RUST_LOG`-style filtering isn't available in an app, so the level is
/// `info`. A log file that cannot be opened leaves logcat alone working.
pub fn init(data_dir: &Path) {
    #[cfg(not(target_os = "android"))]
    let _ = data_dir;
    #[cfg(target_os = "android")]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            if let Ok(file) = faro_platform::corelog::open(data_dir) {
                let _ = logcat::FILE.set(std::sync::Mutex::new(file));
            }
            let _ = tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::new("info"))
                .with_ansi(false)
                .without_time()
                .with_target(true)
                .with_writer(logcat::Logcat)
                .try_init();
        });
    }
}

#[cfg(target_os = "android")]
mod logcat {
    use std::ffi::CString;
    use std::io::{self, Write as _};
    use std::os::raw::{c_char, c_int};
    use std::sync::{Mutex, OnceLock};

    use faro_platform::logfile::RotatingFile;

    /// The core's log file, when it could be opened.
    pub static FILE: OnceLock<Mutex<RotatingFile>> = OnceLock::new();

    /// `ANDROID_LOG_INFO` (android/log.h). The level is in the text, so
    /// every line goes out at one priority.
    const ANDROID_LOG_INFO: c_int = 4;

    #[link(name = "log")]
    extern "C" {
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    /// One `tracing` event per writer, written as one logcat line.
    pub struct Logcat;

    pub struct Line(Vec<u8>);

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Logcat {
        type Writer = Line;
        fn make_writer(&'a self) -> Line {
            Line(Vec::with_capacity(256))
        }
    }

    impl io::Write for Line {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for Line {
        fn drop(&mut self) {
            let mut text = std::mem::take(&mut self.0);
            text.retain(|&b| b != 0);
            while text.last() == Some(&b'\n') {
                text.pop();
            }
            if let Some(file) = FILE.get() {
                let secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs() as i64);
                let mut record = faro_platform::corelog::stamp(secs).into_bytes();
                record.push(b' ');
                record.extend_from_slice(&text);
                record.push(b'\n');
                // One `write_all` per line, so the file never ends in half
                // a line. A failed write is dropped: there is nowhere to
                // report it.
                if let Ok(mut f) = file.lock() {
                    let _ = f.write_all(&record);
                }
            }
            let Ok(text) = CString::new(text) else { return };
            // SAFETY: both pointers are valid NUL-terminated strings for the
            // duration of the call; liblog copies them.
            unsafe {
                __android_log_write(ANDROID_LOG_INFO, c"faro".as_ptr(), text.as_ptr());
            }
        }
    }
}
