//! The problem report a phone makes (PARITY.md §6).
//!
//! One builder for Android and the iPhone, matching what
//! `faro-service diagnose` makes on a computer: a few plain-text files,
//! each run through the [`Redactor`] and shown to the member exactly as
//! it will be written, in a zip named `faro-report-YYYYMMDD-HHMMSSZ.zip`.
//!
//! The app (Kotlin or Swift) gathers the facts as text and hands them
//! here. Nothing reaches the zip any other way: [`ReportFile`] has no
//! constructor outside this module, so every file was redacted.
//!
//! # What a report must never hold
//!
//! Keys, tokens, links and codes; the outbox, events, reports and
//! thumbnails; the block list and the phone's own choices; names and
//! email addresses of the member, allies and the device; the apps
//! installed; any site visited or blocked. The redactor removes web
//! addresses, email addresses, host names (but the instance's), IP
//! addresses, the names it is told are private, and the values of fields
//! with private names. What the app passes in should not contain those
//! in the first place: the redactor is the second line, not the first.

use crate::redact::Redactor;
use crate::zipw;
use std::fmt::Write as _;
use std::io;

/// The most text taken from any one input: its last 8 MiB.
pub const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;

/// The lines of the core's log a report holds: its last 2,000.
pub const LOG_LINES: usize = 2000;

/// Which phone the report is from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phone {
    Android,
    Iphone,
}

impl Phone {
    fn name(self) -> &'static str {
        match self {
            Phone::Android => "Android phone",
            Phone::Iphone => "iPhone",
        }
    }
}

/// What the app gathered, as text. Each field is one file of the report.
#[derive(Debug, Clone, Default)]
pub struct Facts<'a> {
    /// The app's version, for the README.
    pub app_version: &'a str,
    /// The instance's host name: the one host the report keeps.
    pub instance_host: Option<&'a str>,
    /// Names to remove wherever they appear as a word: the device's name
    /// and anything host-like.
    pub private_hosts: &'a [&'a str],
    /// Names to remove wherever they appear as a word: the member's and
    /// allies' names.
    pub private_people: &'a [&'a str],
    /// What the status screen shows (`status.txt`).
    pub status: &'a str,
    /// The permissions and settings Faro depends on (`permissions.txt`).
    pub permissions: &'a str,
    /// The system's version, the phone's model identifier, storage,
    /// battery saver, the kind of network (`system.txt`).
    pub system: &'a str,
    /// The kind and time of each queued or recent tamper signal
    /// (`tamper.txt`).
    pub tamper: &'a str,
    /// Blocking's state, once blocking is on the phone (`blocking.txt`):
    /// the list version, counts, waiting unblocks. Never a site.
    pub blocking: Option<&'a str>,
    /// The core's own log (`logs/faro-core.log`); its last
    /// [`LOG_LINES`] lines are kept.
    pub core_log: Option<&'a str>,
}

/// One file in a report. Its text is redacted when it is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportFile {
    /// Its path in the report (`logs/faro-core.log`).
    pub name: String,
    /// What it is, for the member.
    pub about: String,
    text: String,
}

impl ReportFile {
    fn text(name: &str, about: &str, raw: &str, r: &Redactor) -> Self {
        ReportFile {
            name: name.to_owned(),
            about: about.to_owned(),
            text: r.text(tail_bytes(raw)),
        }
    }

    fn log(name: &str, about: &str, raw: &str, r: &Redactor) -> Self {
        ReportFile {
            name: name.to_owned(),
            about: about.to_owned(),
            text: r.log(tail_lines(tail_bytes(raw), LOG_LINES)),
        }
    }

    /// The redacted text, exactly as it is written.
    pub fn contents(&self) -> &str {
        &self.text
    }
}

/// A problem report: a folder of text files, not yet written anywhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The folder's (and the zip's) name: `faro-report-20261125-101500Z`.
    pub name: String,
    /// The instance's host name, the one host the report keeps.
    pub instance_host: Option<String>,
    pub files: Vec<ReportFile>,
    /// When it was made, ms since the epoch (the zip's file times).
    pub made_ms: i64,
}

/// Build the report from `facts` at `now_ms`. Nothing is written.
pub fn build(phone: Phone, facts: &Facts<'_>, now_ms: i64) -> Report {
    // A person's name goes whole and in its parts: a log line may hold
    // only a first name.
    let mut people: Vec<&str> = facts.private_people.to_vec();
    for name in facts.private_people {
        people.extend(name.split_whitespace());
    }
    let r = Redactor::new(facts.instance_host).with_local_names(facts.private_hosts, &people);
    let host = facts
        .instance_host
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty());
    let mut files = vec![
        ReportFile::text(
            "README.txt",
            "What this report is",
            &readme(phone, facts.app_version, now_ms, host.as_deref()),
            &r,
        ),
        ReportFile::text(
            "status.txt",
            "What Faro's status screen shows",
            facts.status,
            &r,
        ),
        ReportFile::text(
            "permissions.txt",
            "The permissions and settings Faro depends on",
            facts.permissions,
            &r,
        ),
        ReportFile::text(
            "system.txt",
            "The system's version, the phone's model, storage and network",
            facts.system,
            &r,
        ),
        ReportFile::text(
            "tamper.txt",
            "The kind and time of recent tamper signals",
            facts.tamper,
            &r,
        ),
    ];
    if let Some(b) = facts.blocking {
        files.push(ReportFile::text(
            "blocking.txt",
            "Website blocking: the list's version and counts, never a site",
            b,
            &r,
        ));
    }
    if let Some(log) = facts.core_log {
        files.push(ReportFile::log(
            "logs/faro-core.log",
            "The end of Faro's own log",
            log,
            &r,
        ));
    }
    Report {
        name: format!("faro-report-{}", compact_utc(now_ms)),
        instance_host: host,
        files,
        made_ms: now_ms,
    }
}

impl Report {
    /// The file named `name`.
    pub fn file(&self, name: &str) -> Option<&ReportFile> {
        self.files.iter().find(|f| f.name == name)
    }

    /// What the member sees before anything is written: each file, its
    /// size and what it is, and what was taken out.
    pub fn summary(&self) -> String {
        let mut o = String::new();
        let width = self.files.iter().map(|f| f.name.len()).max().unwrap_or(0);
        for f in &self.files {
            let _ = writeln!(
                o,
                "  {:width$}  {:>7}  {}",
                f.name,
                size(f.text.len()),
                f.about
            );
        }
        let _ = writeln!(o);
        let _ = writeln!(o, "{}", taken_out(self.instance_host.as_deref()));
        o
    }

    /// Everything in the report, file after file ("Show everything").
    pub fn full_text(&self) -> String {
        let mut o = String::new();
        for f in &self.files {
            let _ = writeln!(o, "===== {} ({}) =====", f.name, f.about);
            o.push_str(&f.text);
            if !f.text.ends_with('\n') {
                o.push('\n');
            }
            o.push('\n');
        }
        o
    }

    /// The zip's file name.
    pub fn zip_name(&self) -> String {
        format!("{}.zip", self.name)
    }

    /// The zip: one folder, named as the report, holding the files.
    pub fn zip(&self) -> io::Result<Vec<u8>> {
        let names: Vec<String> = self
            .files
            .iter()
            .map(|f| format!("{}/{}", self.name, f.name))
            .collect();
        let entries: Vec<zipw::Entry<'_>> = self
            .files
            .iter()
            .zip(&names)
            .map(|(f, name)| zipw::Entry {
                name,
                data: f.text.as_bytes(),
            })
            .collect();
        zipw::stored_zip(&entries, zipw::dos_datetime(self.made_ms))
    }
}

fn readme(phone: Phone, app_version: &str, now_ms: i64, instance_host: Option<&str>) -> String {
    format!(
        "A Faro problem report, made in the Faro app ({app_version}) on an {} at {} UTC.\n\
         \n\
         It holds what helps find out why Faro isn't working on this phone: what Faro is \
         doing, its permissions, the system's version, recent tamper signals and the last \
         {LOG_LINES} lines of Faro's own log. Every file is plain text; read any of them \
         before you send it. Faro sends this report nowhere: you choose where it goes.\n\
         \n\
         {}\n",
        phone.name(),
        iso_utc(now_ms),
        taken_out(instance_host),
    )
}

fn taken_out(instance_host: Option<&str>) -> String {
    let keep = instance_host.map_or_else(String::new, |h| format!(" (except your instance, {h})"));
    format!(
        "Taken out of every file: web addresses, email addresses, host names and IP \
         addresses{keep}, your name, your allies' names and this phone's name, app names and \
         other private values in the log, and other libraries' debug output. Never in the \
         report: keys, tokens, enrollment links and codes, the outbox (events and reports), \
         thumbnails, the block list, your own blocking choices, or any site."
    )
}

fn size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else {
        format!("{} KB", bytes.div_ceil(1024))
    }
}

/// The last [`MAX_FILE_BYTES`] of `s`, cut at a line start where there is
/// one, else at a character boundary.
fn tail_bytes(s: &str) -> &str {
    if s.len() <= MAX_FILE_BYTES {
        return s;
    }
    let mut at = s.len() - MAX_FILE_BYTES;
    while !s.is_char_boundary(at) {
        at += 1;
    }
    let tail = &s[at..];
    match tail.find('\n') {
        Some(i) if i + 1 < tail.len() => &tail[i + 1..],
        _ => tail,
    }
}

/// The last `n` lines of `s`.
fn tail_lines(s: &str, n: usize) -> &str {
    let body = s.strip_suffix('\n').unwrap_or(s);
    let mut seen = 0;
    for (i, b) in body.bytes().enumerate().rev() {
        if b == b'\n' {
            seen += 1;
            if seen == n {
                return &s[i + 1..];
            }
        }
    }
    s
}

fn utc_parts(ms: i64) -> (i64, u32, u32, i64, i64, i64) {
    let secs = ms.div_euclid(1000);
    let (y, mo, d) = zipw::civil(secs.div_euclid(86_400));
    let t = secs.rem_euclid(86_400);
    (y, mo, d, t / 3600, t / 60 % 60, t % 60)
}

/// `2026-11-25 10:15:00`.
fn iso_utc(ms: i64) -> String {
    let (y, mo, d, h, mi, s) = utc_parts(ms);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

/// `20261125-101500Z`.
fn compact_utc(ms: i64) -> String {
    let (y, mo, d, h, mi, s) = utc_parts(ms);
    format!("{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_795_601_700_000;

    /// Facts with something private planted in every file.
    fn planted() -> Report {
        let facts = Facts {
            app_version: "0.7.0-beta.1",
            instance_host: Some("faro.example.org"),
            private_hosts: &["Sams-Pixel"],
            private_people: &["Samuel Rivera", "Jordan Castillo"],
            status: "Enrolled with https://faro.example.org/ as Sams-Pixel\n\
                     Member: Samuel Rivera <sam@mail.example>\n\
                     device_token=tok_live_4f9a2c7e11 seq 412\n\
                     Last upload 2026-11-25 10:10:00\n",
            permissions: "Accessibility service: on\nDevice admin: on\nPrivate DNS: off\n",
            system: "Android 16 (API 36)\nModel: GP4BC\nNetwork: Wi-Fi\nLocal address 192.168.1.23\n",
            tamper: "2026-11-25 09:00:00 hidden_window app=com.private.browser\n\
                     2026-11-25 09:30:00 permission_revoked accessibility_service\n",
            blocking: Some(
                "List version 4, 12 sites, 2 categories\n\
                 1 unblock waiting, due 2026-11-26 09:00:00 for casino.example\n",
            ),
            core_log: Some(
                "2026-11-25T10:00:00.000Z  INFO faro_core::outbox: sealed seq=411\n\
                 2026-11-25T10:00:01.000Z DEBUG hyper::client: connecting to 203.0.113.9:443\n\
                 2026-11-25T10:00:02.000Z  INFO faro_android::notice: shown to Jordan Castillo\n\
                 2026-11-25T10:00:02.500Z  INFO faro_android::ui: greeting for Samuel\n\
                 2026-11-25T10:00:03.000Z  WARN faro_core::blocking: lookup url=https://casino.example/play\n\
                 2026-11-25T10:00:04.000Z  INFO faro_core::keys: device_key=9f86d081884c7d659a2feaa0c55ad015\n",
            ),
        };
        build(Phone::Android, &facts, NOW)
    }

    #[test]
    fn nothing_private_survives_in_any_file_or_in_the_zip() {
        let report = planted();
        let zip = report.zip().unwrap();
        let mut all = report.full_text();
        all.push_str(&report.summary());
        for (name, data) in zipw::read_stored(&zip).unwrap() {
            all.push_str(&name);
            all.push_str(&String::from_utf8(data).unwrap());
        }
        for private in [
            "Sams-Pixel",
            "Samuel",
            "Rivera",
            "Jordan",
            "Castillo",
            "sam@mail.example",
            "mail.example",
            "tok_live_4f9a2c7e11",
            "192.168.1.23",
            "203.0.113.9",
            "com.private.browser",
            "casino.example",
            "9f86d081884c7d659a2feaa0c55ad015",
        ] {
            assert!(
                !all.to_lowercase().contains(&private.to_lowercase()),
                "{private} survived:\n{all}"
            );
        }
        // What helps is still there.
        assert!(all.contains("faro.example.org"), "the instance stays");
        assert!(all.contains("seq 412"));
        assert!(all.contains("permission_revoked accessibility_service"));
        assert!(all.contains("List version 4, 12 sites, 2 categories"));
        assert!(all.contains("sealed seq=411"));
    }

    #[test]
    fn the_files_and_names_match_the_computers_report() {
        let report = planted();
        assert_eq!(report.name, "faro-report-20261125-101500Z");
        assert_eq!(report.zip_name(), "faro-report-20261125-101500Z.zip");
        let names: Vec<&str> = report.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "README.txt",
                "status.txt",
                "permissions.txt",
                "system.txt",
                "tamper.txt",
                "blocking.txt",
                "logs/faro-core.log"
            ]
        );
        let zip = report.zip().unwrap();
        let entries = zipw::read_stored(&zip).unwrap();
        assert_eq!(entries.len(), 7);
        assert_eq!(
            entries[0].0, "faro-report-20261125-101500Z/README.txt",
            "one folder, as on a computer"
        );
        // What the member reads is what is written.
        for (f, (_, data)) in report.files.iter().zip(&entries) {
            assert_eq!(f.contents().as_bytes(), data.as_slice());
        }
        let readme = report.file("README.txt").unwrap().contents();
        assert!(readme.contains("Android phone"));
        assert!(readme.contains("2026-11-25 10:15:00 UTC"));
        assert!(readme.contains("except your instance, faro.example.org"));
    }

    #[test]
    fn blocking_and_the_log_are_left_out_when_there_are_none() {
        let report = build(Phone::Iphone, &Facts::default(), NOW);
        let names: Vec<&str> = report.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "README.txt",
                "status.txt",
                "permissions.txt",
                "system.txt",
                "tamper.txt"
            ]
        );
        assert!(report
            .file("README.txt")
            .unwrap()
            .contents()
            .contains("an iPhone"));
        assert!(report.summary().contains("README.txt"));
    }

    #[test]
    fn a_long_log_keeps_its_last_lines() {
        let mut log = String::new();
        for i in 0..(LOG_LINES + 500) {
            let _ = writeln!(log, "2026-11-25T10:00:00.000Z  INFO faro_core::x: line {i}");
        }
        let facts = Facts {
            core_log: Some(&log),
            ..Facts::default()
        };
        let report = build(Phone::Android, &facts, NOW);
        let text = report.file("logs/faro-core.log").unwrap().contents();
        assert_eq!(text.lines().count(), LOG_LINES);
        assert!(text.contains(&format!("line {}", LOG_LINES + 499)));
        assert!(!text.contains("line 499\n"));
        assert_eq!(tail_lines("a\nb\nc\n", 2), "b\nc\n");
        assert_eq!(tail_lines("a\nb\nc", 2), "b\nc");
        assert_eq!(tail_lines("a\n", 5), "a\n");
        assert_eq!(tail_lines("", 5), "");
    }

    #[test]
    fn an_oversized_input_is_cut_to_its_end_at_a_line() {
        let line = "x".repeat(1023) + "\n";
        let big = line.repeat(MAX_FILE_BYTES / 1024 + 10);
        let tail = tail_bytes(&big);
        assert!(tail.len() <= MAX_FILE_BYTES);
        assert!(tail.len() > MAX_FILE_BYTES - 2048);
        assert!(
            tail.starts_with('x') && tail.len().is_multiple_of(1024),
            "whole lines"
        );
        // A multi-byte character at the cut is not split.
        let odd = "é".repeat(MAX_FILE_BYTES);
        assert!(tail_bytes(&odd).len() <= MAX_FILE_BYTES);
    }
}
