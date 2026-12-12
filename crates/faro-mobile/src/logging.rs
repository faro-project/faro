//! The core's own log file on the iPhone (PARITY.md §5, RPT-3).
//!
//! The iPhone's core had no `tracing` subscriber. [`init`] gives each
//! process one that writes `info` lines, each with a UTC time in front, to
//! a rotating file in the app group's private storage
//! ([`faro_platform::corelog`], the same file Android keeps). The app and
//! the packet tunnel both write, so each process has its own directory,
//! `<data_dir>/processes/<name>/logs/faro-core.log`, and two processes
//! never append to one file. The app group is kept out of backups by the
//! Swift side (`AppGroup.prepare`), which this directory lies in.
//!
//! What is logged is what this crate and the crates under it log: states,
//! counters and error messages, never an address, a host, a title or text
//! from a screen (`faro-platform/tests/log_privacy.rs`). The report builder
//! redacts what it reads back from here as well.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use faro_platform::corelog;
use faro_platform::logfile::RotatingFile;

/// The directory under the data directory that holds one folder per
/// process.
const PROCESSES: &str = "processes";

/// The processes that write a log, and so the names [`init`] accepts.
pub const PROCESS_NAMES: &[&str] = &["app", "tunnel"];

/// `<data_dir>/processes/<process>`: the folder [`corelog`] keeps its
/// `logs/` in for one process.
fn process_dir(data_dir: &Path, process: &str) -> PathBuf {
    data_dir.join(PROCESSES).join(process)
}

/// Where a process's log is (a test and the report look here).
pub fn log_path(data_dir: &Path, process: &str) -> PathBuf {
    corelog::path(&process_dir(data_dir, process))
}

/// The newest part of every process's log, for the problem report: at most
/// `max_bytes` from each, one section per process with a line naming it,
/// oldest line first within it. `None` when nothing has been written.
pub fn read_log(data_dir: &Path, max_bytes: u64) -> Option<String> {
    let mut out = String::new();
    for process in PROCESS_NAMES {
        if let Some(text) = corelog::read(&process_dir(data_dir, process), max_bytes) {
            out.push_str(&format!("---- {process} ----\n"));
            out.push_str(&text);
            if !text.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Install the subscriber once per process (later calls do nothing), for
/// the process called `process` (`app` or `tunnel`). `RUST_LOG`-style
/// filtering isn't available in an app, so the level is `info`. A log file
/// that cannot be opened leaves the core working without a log.
pub fn init(data_dir: &Path, process: &str) -> bool {
    static ONCE: std::sync::Once = std::sync::Once::new();
    if !PROCESS_NAMES.contains(&process) {
        return false;
    }
    let mut installed = false;
    ONCE.call_once(|| {
        let Ok(file) = corelog::open(&process_dir(data_dir, process)) else {
            return;
        };
        installed = tracing::subscriber::set_global_default(subscriber(file)).is_ok();
    });
    installed
}

/// Start this process's log (`process` is `app` or `tunnel`), in the core's
/// data directory. Call it once, before opening the core; later calls and
/// unknown names do nothing. Returns whether a log is now being written.
#[uniffi::export]
pub fn init_logging(data_dir: String, process: String) -> bool {
    init(Path::new(&data_dir), &process)
}

/// The `info` subscriber that writes to `file`.
fn subscriber(file: RotatingFile) -> impl tracing::Subscriber + Send + Sync {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("info"))
        .with_ansi(false)
        .without_time()
        .with_target(true)
        .with_writer(FileWriter(Arc::new(Mutex::new(file))))
        .finish()
}

/// One `tracing` event per writer, written to the file as one line.
#[derive(Clone)]
struct FileWriter(Arc<Mutex<RotatingFile>>);

struct Line {
    text: Vec<u8>,
    file: Arc<Mutex<RotatingFile>>,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for FileWriter {
    type Writer = Line;
    fn make_writer(&'a self) -> Line {
        Line {
            text: Vec::with_capacity(256),
            file: self.0.clone(),
        }
    }
}

impl io::Write for Line {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.text.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        let mut text = std::mem::take(&mut self.text);
        while text.last() == Some(&b'\n') {
            text.pop();
        }
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let mut record = corelog::stamp(secs).into_bytes();
        record.push(b' ');
        record.extend_from_slice(&text);
        record.push(b'\n');
        // One `write_all` per line, so the file never ends in half a line.
        // A failed write is dropped: there is nowhere to report it.
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let _ = f.write_all(&record);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_lines_reach_the_file_with_a_time_and_debug_does_not() {
        let d = tempfile::tempdir().unwrap();
        let file = corelog::open(&process_dir(d.path(), "app")).unwrap();
        tracing::subscriber::with_default(subscriber(file), || {
            tracing::info!(count = 3, "uploaded");
            tracing::debug!("not written");
            tracing::warn!("slow");
        });
        let text = std::fs::read_to_string(log_path(d.path(), "app")).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(lines[0].ends_with("uploaded count=3"), "{text}");
        assert!(
            lines[1].ends_with("WARN faro_mobile::logging::tests: slow"),
            "{text}"
        );
        let stamp = lines[0].split(' ').next().unwrap();
        assert_eq!(stamp.len(), "2026-12-12T15:54:16Z".len());
        assert!(stamp.ends_with('Z'));
    }

    #[test]
    fn the_report_reads_each_process_under_its_name() {
        let d = tempfile::tempdir().unwrap();
        assert!(read_log(d.path(), 1024).is_none());
        for (p, line) in [("app", "from the app"), ("tunnel", "from the tunnel")] {
            let mut f = corelog::open(&process_dir(d.path(), p)).unwrap();
            f.write_all(format!("{line}\n").as_bytes()).unwrap();
        }
        assert_eq!(
            read_log(d.path(), 1024).unwrap(),
            "---- app ----\nfrom the app\n---- tunnel ----\nfrom the tunnel\n"
        );
    }

    #[test]
    fn only_known_processes_get_a_folder() {
        let d = tempfile::tempdir().unwrap();
        assert!(!init(d.path(), "../escape"));
        assert!(!d.path().join(PROCESSES).exists());
    }
}
