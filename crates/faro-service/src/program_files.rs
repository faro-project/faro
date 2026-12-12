//! Watching Faro's own program files (ARCHITECTURE.md §3.7, "Binary or model
//! integrity failure"; PARITY.md §7.1).
//!
//! The installed service looks every minute (`EVERY`) at who may write its
//! program files, and on macOS every hour at whether the service and the
//! agent app still match their code signature. What it finds goes to the
//! core as `IntegrityFailure`, an urgent tamper signal:
//!
//! * `program files: <path> can be changed by other accounts`
//! * `program files: <path> does not match its signature`
//!
//! Each is reported once per process. The looking is the platform's
//! ([`Inspector`]: `faro_platform_windows::acl` on Windows,
//! `faro_platform_macos::integrity` on macOS); the schedule and the
//! reporting are here, the same on both.
//!
//! **A signature failure is reported only when two checks in a row find
//! it**, one minute apart. The update job installs a package over these
//! files, and a check in the middle of that would be a false urgent alert.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use faro_proto::body::TamperSignal;

use crate::ServiceSignals;

/// How often the program files are looked at.
pub const EVERY: Duration = Duration::from_secs(60);

/// The signature check is the expensive one (it reads the whole agent app),
/// so it runs on every this-many'th look: once an hour, and at start.
const SIGNATURE_EVERY: u64 = 60;

/// What the platform can tell about the program files.
pub trait Inspector: Send + Sync + 'static {
    /// The paths other accounts can change, as the text between `program
    /// files: ` and ` can be changed by other accounts`. Empty off the
    /// installed service.
    fn writable(&self) -> Vec<String>;

    /// The paths whose signature no longer matches, or `None` if this
    /// platform or build does not check signatures.
    fn signatures(&self) -> Option<Vec<String>>;
}

/// One service's schedule and what it has already reported.
pub struct Watch<I> {
    inspector: Arc<I>,
    looks: u64,
    reported: BTreeSet<String>,
    /// Signature failures the last check found that no earlier check had.
    suspects: BTreeSet<String>,
    /// Look at the signatures again at the next look, to confirm.
    recheck: bool,
}

impl<I: Inspector> Watch<I> {
    pub fn new(inspector: I) -> Self {
        Watch {
            inspector: Arc::new(inspector),
            looks: 0,
            reported: BTreeSet::new(),
            suspects: BTreeSet::new(),
            recheck: false,
        }
    }

    /// Look every [`EVERY`] and report to `signals`, until the task ends.
    pub async fn run_forever(mut self, signals: ServiceSignals) {
        let mut every = tokio::time::interval(EVERY);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            self.look(&signals).await;
        }
    }

    /// One look, and the report of what is new.
    pub async fn look(&mut self, signals: &ServiceSignals) {
        let with_signatures = self.signatures_due();
        self.looks += 1;
        let inspector = self.inspector.clone();
        let (writable, signatures) = tokio::task::spawn_blocking(move || {
            (
                inspector.writable(),
                with_signatures.then(|| inspector.signatures()).flatten(),
            )
        })
        .await
        .unwrap_or_default();
        for component in self.offer(writable, signatures) {
            tracing::error!(finding = %component, "a Faro program file failed its check");
            // Remembered once the core has taken it (it keeps it until it
            // commits); a full channel means it is offered again.
            if signals.tamper(TamperSignal::IntegrityFailure {
                component: component.clone(),
            }) {
                self.reported.insert(component);
            }
        }
    }

    /// The next look checks signatures: the first, every hour, and again
    /// to confirm a failure.
    fn signatures_due(&self) -> bool {
        self.recheck || self.looks.is_multiple_of(SIGNATURE_EVERY)
    }

    /// The components to report after one look: `writable` as found, and
    /// `signatures` if they were checked. Not the ones already reported.
    fn offer(&mut self, writable: Vec<String>, signatures: Option<Vec<String>>) -> Vec<String> {
        let mut out: Vec<String> = writable
            .into_iter()
            .map(|p| format!("program files: {p} can be changed by other accounts"))
            .collect();
        if let Some(failed) = signatures {
            let failed: BTreeSet<String> = failed.into_iter().collect();
            let confirmed = failed.intersection(&self.suspects).cloned();
            out.extend(
                confirmed.map(|p| format!("program files: {p} does not match its signature")),
            );
            self.suspects = failed.difference(&self.suspects).cloned().collect();
            self.recheck = !self.suspects.is_empty();
        }
        out.retain(|c| !self.reported.contains(c));
        out
    }
}

/// The requirement the program with `identifier` must satisfy, from the
/// agent's (`ipc.agent_requirement`): that text names the agent's
/// identifier (`installers/macos/build-pkg.sh`), and every other program of
/// the package is signed with its own, by the same certificate. Text with no
/// such clause is used as it is.
pub fn requirement_for(agent_requirement: &str, identifier: &str) -> String {
    agent_requirement.replace(
        "identifier \"org.faro-project.agent\"",
        &format!("identifier \"{identifier}\""),
    )
}

/// macOS: the programs in `/Library/Faro` and what signs them.
#[cfg(target_os = "macos")]
pub struct MacInspector {
    requirement: Option<String>,
}

#[cfg(target_os = "macos")]
impl MacInspector {
    /// `requirement` is `ipc.agent_requirement` in effect. Without one (a
    /// development build) signatures are not checked.
    pub fn new(requirement: Option<String>) -> Self {
        MacInspector { requirement }
    }
}

#[cfg(target_os = "macos")]
impl Inspector for MacInspector {
    fn writable(&self) -> Vec<String> {
        faro_platform_macos::integrity::writable_program_files()
    }

    fn signatures(&self) -> Option<Vec<String>> {
        let requirement = self.requirement.as_deref()?;
        if !faro_platform_macos::integrity::installed() {
            return Some(Vec::new());
        }
        Some(faro_platform_macos::integrity::signature_failures(|id| {
            Some(requirement_for(requirement, id))
        }))
    }
}

/// What `status` says about the check on this computer, if there is
/// anything to check.
pub fn status_text(config: &crate::Config) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        if !faro_platform_macos::integrity::has_program_dir() {
            return None;
        }
        let signed = config.ipc.effective_agent_requirement().is_some();
        Some(if signed {
            "who may write is checked every minute, signatures every hour".to_owned()
        } else {
            "who may write is checked every minute; signatures are not checked (no signer \
             requirement: a development build)"
                .to_owned()
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = config;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Nothing;
    impl Inspector for Nothing {
        fn writable(&self) -> Vec<String> {
            Vec::new()
        }
        fn signatures(&self) -> Option<Vec<String>> {
            None
        }
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_writable_path_is_offered_until_it_is_reported() {
        let mut w = Watch::new(Nothing);
        let got = w.offer(s(&["bin/faro-service"]), None);
        assert_eq!(
            got,
            s(&["program files: bin/faro-service can be changed by other accounts"])
        );
        // Offered again until the core takes it.
        assert_eq!(w.offer(s(&["bin/faro-service"]), None), got);
        w.reported.insert(got[0].clone());
        assert!(w.offer(s(&["bin/faro-service"]), None).is_empty());
    }

    #[test]
    fn a_signature_failure_needs_two_checks_in_a_row() {
        let mut w = Watch::new(Nothing);
        assert!(w.offer(Vec::new(), Some(s(&["Faro Agent.app"]))).is_empty());
        assert!(w.recheck, "the next look checks again");
        let got = w.offer(Vec::new(), Some(s(&["Faro Agent.app"])));
        assert_eq!(
            got,
            s(&["program files: Faro Agent.app does not match its signature"])
        );
        assert!(!w.recheck);
    }

    #[test]
    fn a_failure_that_went_away_is_forgotten() {
        let mut w = Watch::new(Nothing);
        assert!(w
            .offer(Vec::new(), Some(s(&["bin/faro-service"])))
            .is_empty());
        assert!(w.offer(Vec::new(), Some(Vec::new())).is_empty());
        assert!(!w.recheck);
        // A later failure starts over.
        assert!(w
            .offer(Vec::new(), Some(s(&["bin/faro-service"])))
            .is_empty());
        assert!(w.recheck);
    }

    #[test]
    fn each_failure_is_confirmed_on_its_own() {
        let mut w = Watch::new(Nothing);
        assert!(w.offer(Vec::new(), Some(s(&["a"]))).is_empty());
        let got = w.offer(Vec::new(), Some(s(&["a", "b"])));
        assert_eq!(got, s(&["program files: a does not match its signature"]));
        assert!(w.recheck, "b still needs its second look");
        w.reported.insert(got[0].clone());
        let got = w.offer(Vec::new(), Some(s(&["a", "b"])));
        assert_eq!(got, s(&["program files: b does not match its signature"]));
    }

    #[test]
    fn an_unchecked_look_changes_nothing() {
        let mut w = Watch::new(Nothing);
        assert!(w.offer(Vec::new(), Some(s(&["a"]))).is_empty());
        assert!(w.offer(s(&["x"]), None).len() == 1);
        assert!(w.recheck);
        assert_eq!(w.suspects.len(), 1);
    }

    #[test]
    fn the_signatures_are_looked_at_on_the_first_look_and_each_hour() {
        let mut w = Watch::new(Nothing);
        assert!(w.signatures_due());
        w.looks = 1;
        assert!(!w.signatures_due());
        w.looks = SIGNATURE_EVERY;
        assert!(w.signatures_due());
        w.looks = 5;
        w.recheck = true;
        assert!(w.signatures_due());
    }

    #[test]
    fn the_agent_requirement_is_made_for_each_program() {
        let text = "anchor apple generic and identifier \"org.faro-project.agent\" and certificate leaf[subject.OU] = \"ABCDE12345\"";
        assert_eq!(
            requirement_for(text, "org.faro-project.service"),
            "anchor apple generic and identifier \"org.faro-project.service\" and certificate leaf[subject.OU] = \"ABCDE12345\""
        );
        assert_eq!(requirement_for(text, "org.faro-project.agent"), text);
        assert_eq!(requirement_for("anchor apple", "x"), "anchor apple");
    }
}
