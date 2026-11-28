//! Merged urgent alerts (docs/BLOCKING.md §12, "One email for several
//! devices"): urgent alerts for one member within
//! [`URGENT_MERGE_WINDOW_MS`] go out as one email naming each device, and
//! tamper-class alerts are never held or merged.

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
async fn urgent_alerts_within_the_window_go_out_as_one_email_naming_each_device() {
    let t = TestApp::with_config(merging()).await;
    let (_member, mut devs) = sam_with_devices(&t, &["Mac-A", "Mac-B", "Mac-C"]).await;
    t.mailer.clear();

    // Three devices announce the same change within 90 seconds.
    urgent(&t, &mut devs[0], EventKind::Flag).await;
    t.notify_now().await;
    t.clock.advance_ms(30_000);
    urgent(&t, &mut devs[1], EventKind::Flag).await;
    t.notify_now().await;
    t.clock.advance_ms(60_000);
    urgent(&t, &mut devs[2], EventKind::Flag).await;
    t.notify_now().await;
    assert!(
        t.mail_to(SAM).is_empty(),
        "nothing goes out before the oldest has waited the window"
    );

    // Once the oldest has waited the whole window, all three go together.
    t.clock.advance_ms(WINDOW - 90_000 + 1_000);
    t.notify_now().await;
    let mails = t.mail_to(SAM);
    assert_eq!(mails.len(), 1, "{mails:?}");
    assert_eq!(mails[0].subject, "Urgent: 3 new alerts for sam");
    for name in ["Mac-A", "Mac-B", "Mac-C"] {
        assert!(mails[0].text.contains(name), "{}", mails[0].text);
    }
    // The merged email adds no content: only names and counts.
    assert_content_free(&mails[0].subject);
    assert_content_free(
        &mails[0]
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
async fn an_alert_after_the_window_starts_the_next_one_and_a_lone_alert_keeps_its_wording() {
    let t = TestApp::with_config(merging()).await;
    let (_member, mut devs) = sam_with_devices(&t, &["Mac-A", "Mac-B"]).await;
    t.mailer.clear();

    urgent(&t, &mut devs[0], EventKind::Flag).await;
    t.notify_now().await;
    // A second one just after the first window closes is not folded in.
    t.clock.advance_ms(WINDOW + 5_000);
    urgent(&t, &mut devs[1], EventKind::Flag).await;
    t.notify_now().await;
    let mails = t.alert_mail_to(SAM);
    assert_eq!(mails.len(), 1, "{mails:?}");
    assert_eq!(mails[0].subject, "Urgent: new alert for sam");
    assert!(mails[0].text.contains("on Mac-A"), "{}", mails[0].text);
    assert!(!mails[0].text.contains("Mac-B"));

    // The second waits for its own window, then goes alone.
    t.clock.advance_ms(WINDOW + 1_000);
    t.notify_now().await;
    let mails = t.alert_mail_to(SAM);
    assert_eq!(mails.len(), 2, "{mails:?}");
    assert!(mails[1].text.contains("on Mac-B"), "{}", mails[1].text);
}

#[tokio::test]
async fn tamper_class_alerts_are_never_held_or_merged() {
    let t = TestApp::with_config(merging()).await;
    let (_member, mut devs) = sam_with_devices(&t, &["Mac-A", "Mac-B"]).await;
    t.mailer.clear();

    // An ordinary urgent alert is held for others to join ...
    urgent(&t, &mut devs[0], EventKind::Flag).await;
    t.notify_now().await;
    assert!(t.mail_to(SAM).is_empty());
    // ... but a tamper alert arriving meanwhile goes out in the same pass,
    // on its own, without waiting and without the held alert.
    t.clock.advance_ms(5_000);
    urgent(&t, &mut devs[1], EventKind::Tamper).await;
    t.notify_now().await;
    let mails = t.alert_mail_to(SAM);
    assert_eq!(mails.len(), 1, "{mails:?}");
    assert_eq!(mails[0].subject, "Urgent: new alert for sam");
    assert!(mails[0].text.contains("on Mac-B"), "{}", mails[0].text);
    assert!(!mails[0].text.contains("Mac-A"));

    // The held alert still goes out once its window has passed.
    t.clock.advance_ms(WINDOW);
    t.notify_now().await;
    let mails = t.alert_mail_to(SAM);
    assert_eq!(mails.len(), 2, "{mails:?}");
    assert!(mails[1].text.contains("on Mac-A"), "{}", mails[1].text);
}

#[tokio::test]
async fn merging_is_off_when_combining_is_off() {
    // email_interval_secs = 0 (the tests' default): one email per alert, at once.
    let t = TestApp::new().await;
    let (_member, mut devs) = sam_with_devices(&t, &["Mac-A", "Mac-B"]).await;
    t.mailer.clear();
    urgent(&t, &mut devs[0], EventKind::Flag).await;
    urgent(&t, &mut devs[1], EventKind::Flag).await;
    t.notify_now().await;
    assert_eq!(t.alert_mail_to(SAM).len(), 2);
}
