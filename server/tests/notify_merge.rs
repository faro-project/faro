//! Merged urgent alerts (docs/BLOCKING.md §12, "One email for several
//! devices"): the first urgent alert goes out at once, further urgent ones
//! within [`URGENT_MERGE_WINDOW_MS`] of that email go out together as one
//! email naming each device, and tamper-class alerts are never held.

mod common;

use axum::http::StatusCode;
use common::*;
use faro_proto::{EventKind, Urgency, UserId};
use faro_server::notify::URGENT_MERGE_WINDOW_MS as WINDOW;

const SAM: &str = "sam@example.org";

/// The words a notification must never contain.
fn assert_content_free(text: &str) {
    for leak in [
        "secret", "flag", "tamper", "url", "goodbye", "settings", "block",
    ] {
        assert!(
            !text.to_lowercase().contains(leak),
            "notification leaks {leak:?}: {text}"
        );
    }
}

/// Sam with an endorsed device named after each of `names`.
async fn sam_with_devices(t: &TestApp, names: &[&str]) -> (UserId, Vec<TestDevice>) {
    let (member, session) = t.sign_in(SAM).await;
    let keys = t.create_member_keys(&member, &session).await;
    let mut devices = Vec::new();
    for name in names {
        let code = t.enroll_code(&session).await;
        let dev = t.enroll_as(&code, &keys.enc, "macos", name).await;
        assert_eq!(
            t.endorse(&dev, &keys, &session).await.status,
            StatusCode::OK
        );
        devices.push(dev);
    }
    (member, devices)
}

async fn urgent(t: &TestApp, dev: &mut TestDevice, kind: EventKind) {
    let ev = dev.next_event(kind, Urgency::Urgent);
    assert_eq!(t.post_events(dev, &[ev]).await.status, StatusCode::OK);
}

fn merging() -> impl FnOnce(&mut faro_server::config::Config) {
    |c| c.device_limits.email_interval_secs = 60
}

#[tokio::test]
async fn the_first_urgent_alert_is_immediate_and_follow_ups_merge() {
    let t = TestApp::with_config(merging()).await;
    let (_member, mut devs) = sam_with_devices(&t, &["Mac-A", "Mac-B", "Mac-C"]).await;
    t.mailer.clear();

    // The first goes at once, as it always did.
    urgent(&t, &mut devs[0], EventKind::Flag).await;
    t.notify_now().await;
    let mails = t.alert_mail_to(SAM);
    assert_eq!(mails.len(), 1, "{mails:?}");
    assert_eq!(mails[0].subject, "Urgent: new alert for sam");
    assert!(mails[0].text.contains("on Mac-A"));

    // Two more devices announce within the window: held.
    t.clock.advance_ms(30_000);
    urgent(&t, &mut devs[1], EventKind::Flag).await;
    t.notify_now().await;
    t.clock.advance_ms(30_000);
    urgent(&t, &mut devs[2], EventKind::Flag).await;
    t.notify_now().await;
    assert_eq!(t.mail_to(SAM).len(), 1, "follow-ups wait for the window");

    // When the window that the first email opened ends, they go together.
    t.clock.advance_ms(WINDOW - 60_000 + 1_000);
    t.notify_now().await;
    let mails = t.mail_to(SAM);
    assert_eq!(mails.len(), 2, "{mails:?}");
    assert_eq!(mails[1].subject, "Urgent: 2 new alerts for sam");
    assert!(mails[1].text.contains("Mac-B") && mails[1].text.contains("Mac-C"));
    assert!(!mails[1].text.contains("Mac-A"));
    // The merged email adds no content: only names and counts.
    assert_content_free(&mails[1].subject);
    assert_content_free(
        &mails[1]
            .text
            .replace("Faro notifications never contain details.", ""),
    );
    let pending = count(
        &t.state,
        "SELECT COUNT(*) FROM notifications WHERE status = 'pending' AND mode = 'immediate'",
    )
    .await;
    assert_eq!(pending, 0);
}

#[tokio::test]
async fn lone_urgent_alerts_are_not_delayed() {
    let t = TestApp::with_config(merging()).await;
    let (_member, mut devs) = sam_with_devices(&t, &["Mac-A", "Mac-B"]).await;
    t.mailer.clear();
    urgent(&t, &mut devs[0], EventKind::Flag).await;
    t.notify_now().await;
    assert_eq!(t.alert_mail_to(SAM).len(), 1);
    // Well after the window: immediate again, with the single wording.
    t.clock.advance_ms(WINDOW + 5_000);
    urgent(&t, &mut devs[1], EventKind::Flag).await;
    t.notify_now().await;
    let mails = t.alert_mail_to(SAM);
    assert_eq!(mails.len(), 2, "{mails:?}");
    assert_eq!(mails[1].subject, "Urgent: new alert for sam");
    assert!(mails[1].text.contains("on Mac-B"), "{}", mails[1].text);
}

#[tokio::test]
async fn tamper_class_alerts_are_never_held_and_do_not_open_a_window() {
    let t = TestApp::with_config(merging()).await;
    let (_member, mut devs) = sam_with_devices(&t, &["Mac-A", "Mac-B", "Mac-C"]).await;
    t.mailer.clear();

    // A tamper alert goes out at once ...
    urgent(&t, &mut devs[0], EventKind::Tamper).await;
    t.notify_now().await;
    assert_eq!(t.alert_mail_to(SAM).len(), 1);
    // ... and does not hold the next ordinary urgent alert, which is a first.
    t.clock.advance_ms(61_000);
    urgent(&t, &mut devs[1], EventKind::Flag).await;
    t.notify_now().await;
    let mails = t.alert_mail_to(SAM);
    assert_eq!(mails.len(), 2, "{mails:?}");
    assert!(mails[1].text.contains("on Mac-B"));

    // A flag follow-up is held, but a tamper alert arriving meanwhile is not,
    // and does not carry the held alert with it.
    t.clock.advance_ms(1_000);
    urgent(&t, &mut devs[2], EventKind::Flag).await;
    t.notify_now().await;
    assert_eq!(t.mail_to(SAM).len(), 2);
    t.clock.advance_ms(60_000);
    urgent(&t, &mut devs[0], EventKind::Tamper).await;
    t.notify_now().await;
    let mails = t.mail_to(SAM);
    assert_eq!(mails.len(), 3, "{mails:?}");
    assert!(mails[2].text.contains("on Mac-A"), "{}", mails[2].text);
    assert!(!mails[2].text.contains("Mac-C"));

    // The held flag goes once its window is over.
    t.clock.advance_ms(WINDOW);
    t.notify_now().await;
    let mails = t.mail_to(SAM);
    assert_eq!(mails.len(), 4, "{mails:?}");
    assert!(mails[3].text.contains("on Mac-C"), "{}", mails[3].text);
}

#[tokio::test]
async fn merging_is_off_when_combining_is_off() {
    // email_interval_secs = 0 (the tests' default): one email per alert, at once.
    let t = TestApp::new().await;
    let (_member, mut devs) = sam_with_devices(&t, &["Mac-A", "Mac-B"]).await;
    t.mailer.clear();
    urgent(&t, &mut devs[0], EventKind::Flag).await;
    t.notify_now().await;
    urgent(&t, &mut devs[1], EventKind::Flag).await;
    t.notify_now().await;
    assert_eq!(t.alert_mail_to(SAM).len(), 2);
}
