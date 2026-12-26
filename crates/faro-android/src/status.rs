//! The words of the status screen and the notification: what Faro is
//! doing, and what to do when something is wrong. The phone's version of
//! the desktop status menu (`faro_agent::status_menu`), from the same
//! [`MemberStatus`] view of the runtime's status. Pure functions, so the
//! text is tested here. State only: nothing here changes monitoring.

use crate::types::AndroidStatus;
use faro_ipc::status::{clock_skew_words, instance_words as instance, CaptureState, ServicePhase};
use faro_ipc::{MemberStatus, WirePermissionState};

pub use faro_ipc::status::FAILING_AFTER;

/// What the app knows about the device and its runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seen {
    NotEnrolled,
    /// Enrolled, the member hasn't approved it yet.
    AwaitingApproval {
        instance_name: String,
        /// Enrolling sent a link proof: the web app can approve the phone
        /// without a comparison.
        link_proof_sent: bool,
    },
    /// The instance retired the phone: the member removed it in the web
    /// app or refused it, or the account was deleted. Its enrollment is
    /// cleared, so it shows as not enrolled and can be enrolled again.
    Removed,
    /// The member left Faro on purpose (`leave`): the enrollment is
    /// cleared.
    Left,
    /// The Keystore key that protected this phone's keys is gone (a reset,
    /// a restore onto another phone): the keys can't be opened, so the
    /// enrollment is cleared and the phone enrolls again.
    KeysLost,
    /// Approved, but the runtime isn't running: `error` if starting it
    /// failed.
    NotRunning {
        error: Option<String>,
    },
    /// The running runtime's view.
    Running(MemberStatus),
}

fn status(
    headline: &str,
    detail: Option<String>,
    enrolled: bool,
    active: bool,
    problem: Option<&str>,
) -> AndroidStatus {
    AndroidStatus {
        headline: headline.to_owned(),
        detail,
        enrolled,
        active,
        paused_until_ms: None,
        problem: problem.map(str::to_owned),
        clock_warning: None,
    }
}

/// What [`AndroidStatus::clock_warning`] says when this phone's clock is
/// `skew_ms` off the instance's (`phone - instance`,
/// `faro_client::client::device_clock_skew`). The phone keeps working: the
/// core stamps its requests with the instance's time.
pub fn clock_warning(skew_ms: i64, instance_name: &str) -> String {
    format!(
        "This phone's clock is {}. Faro allows for it when it talks to {}, but your allies \
         will see that the clock is wrong, and other apps may go wrong too. In the phone's \
         settings, open Date & time, switch on the automatic date and time, and check \
         that the time zone is yours.",
        clock_skew_words(skew_ms),
        instance(instance_name)
    )
}

/// The status for `seen`.
pub fn android_status(seen: &Seen) -> AndroidStatus {
    match seen {
        Seen::NotEnrolled => status(
            "Not enrolled",
            Some(
                "Faro monitors nothing on this phone yet. Create an enrollment code on the \
                 Computers page of your Faro web app, then open the link on this phone."
                    .into(),
            ),
            false,
            false,
            None,
        ),
        Seen::AwaitingApproval {
            instance_name,
            link_proof_sent: true,
        } => status(
            "Waiting for approval in the web app",
            Some(format!(
                "This phone is enrolled with {}. If the Faro page you made the link on is still \
                 open, it approves this phone by itself within a few seconds. Otherwise, open the \
                 Computers page of the web app and choose Approve. If it asks for a fingerprint, \
                 compare it with the one this phone showed. Monitoring starts once the phone is \
                 approved.",
                instance(instance_name)
            )),
            true,
            false,
            None,
        ),
        Seen::AwaitingApproval {
            instance_name,
            link_proof_sent: false,
        } => status(
            "Waiting for approval in the web app",
            Some(format!(
                "This phone is enrolled with {}. Open the Computers page of the web app, \
                 check that it shows the same key fingerprint this phone showed, and approve the phone. \
                 Monitoring starts then.",
                instance(instance_name)
            )),
            true,
            false,
            None,
        ),
        Seen::Removed => status(
            "This phone was removed",
            Some(
                "It was removed or not approved in the web app, so Faro sends nothing \
                 more from it. To monitor it again, create a new enrollment code on the \
                 Computers page and enroll it."
                    .into(),
            ),
            false,
            false,
            Some("removed"),
        ),
        Seen::Left => status(
            "You left Faro",
            Some(
                "Faro no longer monitors this phone, and your allies were told. You can \
                 uninstall the app now, or enroll the phone again with a new code."
                    .into(),
            ),
            false,
            false,
            Some("left"),
        ),
        Seen::KeysLost => status(
            "Faro lost this phone's keys",
            Some(
                "The key that protected them is gone, which happens after a reset or when a \
                 phone's data is restored. Faro can't monitor this phone until you enroll it \
                 again with a new code from the Computers page of your web app. Your allies see \
                 that this phone stopped checking in, and then a new phone."
                    .into(),
            ),
            false,
            false,
            Some("keys_lost"),
        ),
        Seen::NotRunning { error: Some(e) } => status(
            "Faro couldn't start",
            Some(format!(
                "{e}. Faro tries again when the app restarts. If this lasts, tell whoever \
                 runs your instance."
            )),
            true,
            true,
            Some("start_failed"),
        ),
        Seen::NotRunning { error: None } => status("Starting\u{2026}", None, true, true, None),
        Seen::Running(m) => running(m),
    }
}

fn running(m: &MemberStatus) -> AndroidStatus {
    let name = instance(&m.instance_name);
    if m.phase == ServicePhase::AwaitingEndorsement {
        return android_status(&Seen::AwaitingApproval {
            instance_name: m.instance_name.clone(),
            // Not in this view: the words that are right either way.
            link_proof_sent: false,
        });
    }
    let on = |headline: &str, detail: Option<String>, problem: Option<&str>| {
        status(headline, detail, true, true, problem)
    };
    if matches!(m.phase, ServicePhase::ShuttingDown | ServicePhase::Stopped)
        || m.capture == Some(CaptureState::Stopped)
    {
        on("Faro is stopping", None, None)
    } else if m.identity_mismatch {
        on(
            &format!("Faro stopped sending to {name}"),
            Some(format!(
                "{name} doesn't have the identity this phone was enrolled with, so Faro \
                 sends it nothing. Your allies will see that this phone stopped checking in. \
                 Tell your instance's operator."
            )),
            Some("identity_mismatch"),
        )
    } else if m.screen_recording == Some(WirePermissionState::Denied) {
        on(
            "Accessibility is off",
            Some(
                "Faro can't see the screen, and your allies are told. Open Settings \
                 \u{2192} Accessibility \u{2192} Faro and switch it on."
                    .into(),
            ),
            Some("accessibility_off"),
        )
    } else if m.captures_failing() {
        on(
            "Faro can't take screenshots",
            Some(
                "Screenshots keep failing on this phone, and your allies are told if this \
                 goes on. Restart the phone. If it still says so, tell your instance's \
                 operator."
                    .into(),
            ),
            Some("capture_failing"),
        )
    } else if m.unreachable_since_ms.is_some() {
        on(
            &format!("Can't reach {name}"),
            Some(format!(
                "Check that this phone is online. Faro keeps monitoring and keeps what it \
                 records on this phone, encrypted, and sends it once {name} answers. If this \
                 lasts, your allies see that this phone stopped checking in."
            )),
            Some("unreachable"),
        )
    } else if m.capture == Some(CaptureState::Paused) {
        let detail = if m.paused_until_ms.is_some() {
            "Monitoring is paused, and your allies were told. It starts again by itself."
        } else {
            "Monitoring is paused, and your allies were told."
        };
        AndroidStatus {
            paused_until_ms: m.paused_until_ms,
            ..on("Paused", Some(detail.into()), None)
        }
    } else if m.capture == Some(CaptureState::NotStarted) || m.phase == ServicePhase::Starting {
        on("Starting\u{2026}", None, None)
    } else {
        on("Monitoring", None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn monitoring() -> MemberStatus {
        MemberStatus {
            phase: ServicePhase::Running,
            instance_name: "Home".into(),
            capture: Some(CaptureState::Active),
            screen_recording: Some(WirePermissionState::Granted),
            ..MemberStatus::default()
        }
    }

    #[test]
    fn states() {
        let s = android_status(&Seen::Running(monitoring()));
        assert_eq!(s.headline, "Monitoring");
        assert!(s.enrolled && s.active && s.problem.is_none());

        let s = android_status(&Seen::Running(MemberStatus {
            screen_recording: Some(WirePermissionState::Denied),
            ..monitoring()
        }));
        assert_eq!(s.problem.as_deref(), Some("accessibility_off"));

        let s = android_status(&Seen::Running(MemberStatus {
            consecutive_failures: FAILING_AFTER,
            ..monitoring()
        }));
        assert_eq!(s.problem.as_deref(), Some("capture_failing"));

        let s = android_status(&Seen::Running(MemberStatus {
            unreachable_since_ms: Some(1),
            ..monitoring()
        }));
        assert_eq!(s.problem.as_deref(), Some("unreachable"));
        assert!(s.headline.contains("Home"));

        let s = android_status(&Seen::Running(MemberStatus {
            capture: Some(CaptureState::Paused),
            paused_until_ms: Some(42),
            ..monitoring()
        }));
        assert_eq!(
            (s.headline.as_str(), s.paused_until_ms),
            ("Paused", Some(42))
        );

        let s = android_status(&Seen::Running(MemberStatus {
            phase: ServicePhase::AwaitingEndorsement,
            ..monitoring()
        }));
        assert!(s.enrolled && !s.active);

        let awaiting = |link_proof_sent| {
            let s = android_status(&Seen::AwaitingApproval {
                instance_name: "Home".into(),
                link_proof_sent,
            });
            assert_eq!(s.headline, "Waiting for approval in the web app");
            assert!(s.enrolled && !s.active && s.problem.is_none());
            s.detail.unwrap()
        };
        assert!(awaiting(false).contains("the same key fingerprint"));
        let d = awaiting(true);
        assert!(
            d.contains("by itself") && d.contains("choose Approve"),
            "{d}"
        );
        assert!(!d.contains("check that"), "{d}");

        let s = android_status(&Seen::NotEnrolled);
        assert!(!s.enrolled && !s.active);
        let s = android_status(&Seen::Removed);
        assert_eq!(s.problem.as_deref(), Some("removed"));
        // Not enrolled any more: the app offers to enroll it again.
        assert!(!s.enrolled && !s.active);
        let s = android_status(&Seen::Left);
        assert_eq!(s.problem.as_deref(), Some("left"));
        assert!(!s.enrolled && !s.active);
        let s = android_status(&Seen::NotRunning { error: None });
        assert!(s.active && s.problem.is_none());
        assert!(s.clock_warning.is_none());
    }

    #[test]
    fn a_wrong_clock_says_how_far_which_way_and_what_to_do() {
        assert_eq!(
            clock_warning(-20 * 60_000, "Home"),
            "This phone's clock is about 20 minutes slow. Faro allows for it when it talks to \
             \u{201c}Home\u{201d}, but your allies will see that the clock is wrong, and other \
             apps may go wrong too. In the phone's settings, open Date & time, switch on the \
             automatic date and time, and check that the time zone is yours."
        );
        assert!(clock_warning(3 * 3_600_000, "").starts_with(
            "This phone's clock is about 3 hours fast. Faro allows for it when it talks to \
             your Faro instance,"
        ));
    }
}
