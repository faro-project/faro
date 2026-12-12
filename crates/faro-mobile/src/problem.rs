//! The problem report (PARITY.md §5, RPT-5): [`FaroCore::problem_report`].
//!
//! The app gathers what only it can read (Screen Time authorization, the
//! VPN configuration, the markers' ages, the system's facts), the core adds
//! its own status and its log files, and `faro_platform::report` redacts
//! every file and builds the folder and the zip. Nothing is written or
//! sent here: the app shows the summary, and writes the zip only when the
//! member chooses to share it.

use faro_platform::report;

use crate::core::FaroCore;
use crate::error::FaroError;
use crate::logging;

/// What the app gathers for a problem report: text the core cannot see.
/// Each becomes one file. None may hold a site, an app's name or a window
/// title; the core redacts them all the same.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ReportFacts {
    /// The app's version.
    pub app_version: String,
    /// What the status screen shows now, and when the phone last uploaded
    /// and last sent a heartbeat.
    pub status: String,
    /// Screen Time authorization, the VPN configuration and On Demand, the
    /// ages of the tunnel's and the monitor's markers, the notification
    /// permission.
    pub permissions: String,
    /// The system's version, the phone's model identifier (not its name),
    /// free storage, low power mode, the kind of network.
    pub system: String,
    /// The kind and time of each queued or recent tamper signal, never an
    /// app; empty if none.
    pub tamper: String,
    /// Blocking's state once the phone has the web list: the version, the
    /// counts and the unblocks waiting, never a site. `None` before.
    pub blocking: Option<String>,
    /// Names to remove wherever they appear: the member's, as the app
    /// knows it. The core adds the phone's and the allies' names itself.
    pub private_people: Vec<String>,
}

/// A problem report, built and redacted but not written anywhere. The app
/// shows `summary` (and `full_text` on request) and writes `zip` to the
/// temporary directory only when the member chooses to share it.
#[derive(Clone, uniffi::Record)]
pub struct ProblemReport {
    /// The zip's file name (`faro-report-….zip`).
    pub file_name: String,
    /// Each file, its size and what it is, and what was taken out.
    pub summary: String,
    /// Everything in the report, file after file.
    pub full_text: String,
    /// The zip itself.
    pub zip: Vec<u8>,
}

impl std::fmt::Debug for ProblemReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProblemReport")
            .field("file_name", &self.file_name)
            .field("zip_len", &self.zip.len())
            .finish_non_exhaustive()
    }
}

#[uniffi::export]
impl FaroCore {
    /// Build a problem report from what the app gathered and what the core
    /// knows: its own status and its own log. Everything is redacted here;
    /// only the instance's host name is kept. Works enrolled or not.
    pub fn problem_report(&self, facts: ReportFacts) -> Result<ProblemReport, FaroError> {
        let enrollment = self.enrollment_record().ok();
        let host = enrollment.as_ref().and_then(|e| {
            url::Url::parse(&e.instance_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
        });
        let mut hosts: Vec<String> = Vec::new();
        hosts.extend(enrollment.as_ref().map(|e| e.device_name.clone()));
        // The allies' names, as the member signed them (the monthly notice
        // shows them, so the phone knows them; a report must not).
        let mut people = facts.private_people.clone();
        if let Ok(info) = self.allies() {
            people.extend(info.allies.into_iter().filter_map(|a| a.name));
        }
        let host_refs: Vec<&str> = hosts.iter().map(String::as_str).collect();
        let people_refs: Vec<&str> = people.iter().map(String::as_str).collect();
        let log = logging::read_log(&self.dir, report::MAX_FILE_BYTES as u64);
        let status = self.status_text(&facts.status);
        let tamper = if facts.tamper.trim().is_empty() {
            "none\n"
        } else {
            &facts.tamper
        };
        let built = report::build(
            report::Phone::Iphone,
            &report::Facts {
                app_version: &facts.app_version,
                instance_host: host.as_deref(),
                private_hosts: &host_refs,
                private_people: &people_refs,
                status: &status,
                permissions: &facts.permissions,
                system: &facts.system,
                tamper,
                blocking: facts.blocking.as_deref(),
                core_log: log.as_deref(),
            },
            self.clock.wall_ms(),
        );
        let zip = built
            .zip()
            .map_err(|e| FaroError::storage(format!("couldn't build the report: {e}")))?;
        Ok(ProblemReport {
            file_name: built.zip_name(),
            summary: built.summary(),
            full_text: built.full_text(),
            zip,
        })
    }
}

impl FaroCore {
    /// The core's view first, then the screen's: they should agree, and a
    /// report where they don't says so. Counters and versions only.
    fn status_text(&self, screen: &str) -> String {
        let core = match self.status() {
            Ok(s) => format!(
                "core {}\n  enrolled: {}\n  approved: {}\n  chain next seq: {}\n  events waiting to be sent: {}\n  \
                 recipient manifest version: {}\n  leaving: {}\n  manifest refused: {}\n  \
                 cleared without keys: {}\n  domain list: {}\n",
                env!("CARGO_PKG_VERSION"),
                s.enrolled,
                s.approved,
                s.next_seq,
                s.pending_events,
                s.manifest_version
                    .map_or_else(|| "none".to_owned(), |v| v.to_string()),
                s.leaving,
                s.manifest_warning.is_some(),
                s.cleared_without_keys,
                self.installed_domains_version()
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "packaged".to_owned()),
            ),
            Err(e) => format!(
                "core {}\n  status unavailable: {e}\n",
                env!("CARGO_PKG_VERSION")
            ),
        };
        format!("{core}\nscreen:\n{screen}\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::MemoryKeyStore;
    use std::io::Write as _;

    fn facts() -> ReportFacts {
        ReportFacts {
            app_version: "0.1.0".into(),
            status: "Faro is on\nlast upload: 4 minutes ago".into(),
            permissions: "screen time: approved\nvpn: connected".into(),
            system: "iOS 26.1\nmodel: iPhone17,1".into(),
            tamper: String::new(),
            blocking: None,
            private_people: vec!["Pat Example".into()],
        }
    }

    #[test]
    fn a_report_is_built_before_enrolling_and_keeps_no_name() {
        let d = tempfile::tempdir().unwrap();
        let core = FaroCore::new(
            d.path().to_string_lossy().into_owned(),
            MemoryKeyStore::new(),
        )
        .unwrap();
        let mut f = faro_platform::corelog::open(&d.path().join("processes").join("app")).unwrap();
        f.write_all(
            b"2026-12-12T10:00:00Z INFO faro_mobile: uploaded; Pat Example visited https://example.org/x\n",
        )
        .unwrap();
        let r = core.problem_report(facts()).unwrap();
        assert!(r.file_name.starts_with("faro-report-") && r.file_name.ends_with(".zip"));
        assert!(r.summary.contains("logs/faro-core.log"));
        assert!(r.full_text.contains("last upload: 4 minutes ago"));
        assert!(r.full_text.contains("enrolled: false"));
        assert!(r.full_text.contains("---- app ----"));
        assert!(!r.full_text.contains("Pat Example"), "{}", r.full_text);
        assert!(!r.full_text.contains("example.org"), "{}", r.full_text);
        assert_eq!(&r.zip[..2], b"PK");
    }
}
