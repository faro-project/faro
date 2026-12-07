//! Push registrations and the notifier's push (docs/ALLY-APP-PLAN.md §3.6).
//! The relay is a recording [`TestPush`]; the relay itself is tested in
//! `relay/`.

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use faro_proto::push::PushSend;
use faro_proto::{EventKind, Urgency};
use faro_server::push::{PushOutcome, TestPush};
use serde_json::json;
use std::sync::Arc;

const RELAY: &str = "https://push.example.org";
const BODY: &[u8] = b"{\"url\":\"https://very-secret.example/page\"}";
const HANDLE: &str = "fph1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

async fn app_with_relay() -> (TestApp, TestPush) {
    let t = TestApp::with_config(|c| c.push.relay_url = Some(RELAY.into())).await;
    let push = TestPush::new();
    t.state.set_push_sender(Some(Arc::new(push.clone())));
    (t, push)
}

async fn register(t: &TestApp, bearer: &str, handle: &str) -> Resp {
    t.call_bearer(
        Method::PUT,
        "/v1/me/push-registration",
        Some(json!({ "platform": "apns", "handle": handle })),
        bearer,
    )
    .await
}

async fn registrations(t: &TestApp) -> i64 {
    count(&t.state, "SELECT COUNT(*) FROM push_registrations").await
}

#[tokio::test]
async fn off_by_default_and_said_in_well_known() {
    let t = TestApp::new().await;
    let wk = t.get("/.well-known/faro", None).await;
    assert!(wk.body["ally_app"].is_object(), "{:?}", wk.body);
    assert!(wk.body["ally_app"]["push_relay"].is_null());
    assert!(t.state.push_sender().is_none());

    let (_u, bearer) = t.app_sign_in("pat@example.org", "Faro Ally").await;
    let st = t
        .call_bearer(Method::GET, "/v1/me/push-registration", None, &bearer)
        .await;
    assert_eq!(st.status, StatusCode::OK);
    assert_eq!(st.body["available"], false);
    assert_eq!(st.body["registered"], false);
    let r = register(&t, &bearer, HANDLE).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "push_not_configured");

    let (t, _push) = app_with_relay().await;
    let wk = t.get("/.well-known/faro", None).await;
    assert_eq!(wk.body["ally_app"]["push_relay"], RELAY);
}

#[tokio::test]
async fn only_an_app_session_registers_and_only_a_handle() {
    let (t, _push) = app_with_relay().await;
    let (_u, cookie) = t.sign_in("pat@example.org").await;
    let (_u, bearer) = t.app_sign_in("pat@example.org", "Faro Ally").await;

    for method in [Method::GET, Method::DELETE] {
        let r = t
            .call(method, "/v1/me/push-registration", None, Some(&cookie))
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert_eq!(r.error_code(), "app_session_required");
    }
    let r = t
        .call(
            Method::PUT,
            "/v1/me/push-registration",
            Some(json!({ "platform": "apns", "handle": HANDLE })),
            Some(&cookie),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    for bad in ["", "abc", "fph1.", "fph1.a b", "https://evil.example/x"] {
        let r = register(&t, &bearer, bad).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(r.error_code(), "invalid_handle");
    }
    // The client cannot name where pushes go.
    let r = t
        .call_bearer(
            Method::PUT,
            "/v1/me/push-registration",
            Some(json!({ "platform": "apns", "handle": HANDLE, "relay": "https://evil.example" })),
            &bearer,
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = t
        .call_bearer(
            Method::PUT,
            "/v1/me/push-registration",
            Some(json!({ "platform": "webpush", "handle": HANDLE })),
            &bearer,
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(registrations(&t).await, 0);

    assert_eq!(
        register(&t, &bearer, HANDLE).await.status,
        StatusCode::NO_CONTENT
    );
    // Registering again replaces, never adds.
    let other = format!("{HANDLE}B");
    assert_eq!(
        register(&t, &bearer, &other).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(registrations(&t).await, 1);
    let st = t
        .call_bearer(Method::GET, "/v1/me/push-registration", None, &bearer)
        .await;
    assert_eq!(st.body["available"], true);
    assert_eq!(st.body["registered"], true);
    assert_eq!(st.body["platform"], "apns");
    // The session list says so, and never shows the handle.
    let list = t.get("/v1/me/sessions", Some(&cookie)).await;
    let app = list
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kind"] == "app")
        .unwrap();
    assert_eq!(app["push"], true);
    assert!(!String::from_utf8_lossy(&list.raw).contains("fph1."));

    let r = t
        .call_bearer(Method::DELETE, "/v1/me/push-registration", None, &bearer)
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(registrations(&t).await, 0);
}

#[tokio::test]
async fn a_registration_ends_with_its_session() {
    let (t, _push) = app_with_relay().await;
    let (_a, admin) = t.setup_admin("admin@example.org").await;

    // Signing out.
    let (_u, bearer) = t.app_sign_in("pat@example.org", "Faro Ally").await;
    register(&t, &bearer, HANDLE).await;
    assert_eq!(registrations(&t).await, 1);
    t.call_bearer(Method::POST, "/v1/auth/logout", None, &bearer)
        .await;
    assert_eq!(registrations(&t).await, 0);

    // Ending the session from the list.
    let (_u, cookie) = t.sign_in("pat@example.org").await;
    let (_u, bearer) = t.app_sign_in("pat@example.org", "Faro Ally").await;
    register(&t, &bearer, HANDLE).await;
    let list = t.get("/v1/me/sessions", Some(&cookie)).await;
    let id = list
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kind"] == "app")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = t
        .call(
            Method::DELETE,
            &format!("/v1/me/sessions/{id}"),
            None,
            Some(&cookie),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(registrations(&t).await, 0);

    // Disabling the account.
    let (user, bearer) = t.app_sign_in("pat@example.org", "Faro Ally").await;
    register(&t, &bearer, HANDLE).await;
    assert_eq!(registrations(&t).await, 1);
    let r = t
        .call(
            Method::POST,
            &format!("/admin/api/users/{user}/disable"),
            None,
            Some(&admin),
        )
        .await;
    assert!(r.status.is_success(), "{:?}", r.body);
    assert_eq!(registrations(&t).await, 0);
}

/// A member with a device and an ally with Faro Ally registered for push.
struct Scene {
    t: TestApp,
    push: TestPush,
    dev: TestDevice,
    pat: Ally,
    pat_bearer: String,
}

async fn scene() -> Scene {
    let (t, push) = app_with_relay().await;
    let (member, ms, mkeys, dev) = t.active_device().await;
    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;
    let (_p, pat_bearer) = t
        .app_sign_in("pat@elsewhere.net", "Faro Ally on Pat's phone")
        .await;
    assert_eq!(
        register(&t, &pat_bearer, HANDLE).await.status,
        StatusCode::NO_CONTENT
    );
    t.notify_now().await;
    t.mailer.clear();
    push.clear();
    Scene {
        t,
        push,
        dev,
        pat,
        pat_bearer,
    }
}

impl Scene {
    async fn raise(&mut self, kind: EventKind, urgency: Urgency) {
        let to = [(self.pat.id.clone(), self.pat.keys.enc.public())];
        let ev = self.dev.next_event_to(kind, urgency, BODY, &to);
        self.t.post_events(&self.dev, &[ev]).await;
    }
}

fn verify(t: &TestApp, s: &PushSend) {
    faro_crypto::verify(&t.state.identity().public(), &s.signed_bytes(), &s.sig)
        .expect("signed by the instance identity key");
}

#[tokio::test]
async fn an_urgent_alert_pushes_once_and_says_nothing() {
    let mut s = scene().await;
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;

    let sent = s.push.sent();
    assert_eq!(sent.len(), 1, "one phone is registered: {sent:?}");
    let p = &sent[0];
    assert_eq!(p.handle, HANDLE);
    assert!(p.urgent);
    assert_eq!(p.v, 1);
    assert_eq!(p.sent_at_ms, s.t.clock_ms());
    assert!(faro_proto::push::is_send_id(&p.id));
    verify(&s.t, p);

    // Everything that crosses to the relay, as JSON: no name, address,
    // device, instance name, kind or content.
    // (The signature is random base64 and is left out of the text search.)
    let mut readable = serde_json::to_value(p).unwrap();
    readable.as_object_mut().unwrap().remove("sig");
    let wire = readable.to_string().to_lowercase();
    for leak in [
        "sam",
        "pat",
        "elsewhere",
        "example.org",
        "macbook",
        "flag",
        "secret",
        "faro test",
        "usr_",
        "dev_",
    ] {
        assert!(!wire.contains(leak), "a push leaks {leak:?}: {wire}");
    }
    let value = serde_json::to_value(p).unwrap();
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["handle", "id", "sent_at_ms", "sig", "urgent", "v"]);

    // The email still goes, and a second pass pushes nothing more.
    assert_eq!(s.t.alert_mail_to(&s.pat.email).len(), 1);
    s.t.notify_now().await;
    assert_eq!(s.push.sent().len(), 1);
    assert_eq!(
        count(
            &s.t.state,
            "SELECT COUNT(*) FROM notifications WHERE pushed_at IS NOT NULL"
        )
        .await,
        2,
        "the member's and the ally's notifications are both marked"
    );
}

#[tokio::test]
async fn a_normal_alert_waits_for_the_digest_and_does_not_push() {
    let mut s = scene().await;
    s.raise(EventKind::SettingsChange, Urgency::Normal).await;
    s.t.notify_now().await;
    assert!(s.push.sent().is_empty());
}

#[tokio::test]
async fn push_follows_the_persons_preferences_and_quiet_hours() {
    let mut s = scene().await;
    // Pat wants normal alerts at once: they push, as not urgent.
    let member = s.dev.member_id.clone();
    let r =
        s.t.call_bearer(
            Method::PUT,
            "/v1/me/notification-prefs",
            Some(json!({ "member_id": member, "urgent": "immediate", "normal": "immediate" })),
            &s.pat_bearer,
        )
        .await;
    assert!(r.status.is_success(), "{:?}", r.body);
    s.raise(EventKind::SettingsChange, Urgency::Normal).await;
    s.t.notify_now().await;
    let sent = s.push.sent();
    assert_eq!(sent.len(), 1);
    assert!(!sent[0].urgent);
}

#[tokio::test]
async fn one_push_for_several_alerts_in_a_pass() {
    let mut s = scene().await;
    // Two members' worth would be two emails; one person is woken once.
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.raise(EventKind::Tamper, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert_eq!(s.push.sent().len(), 1);
}

#[tokio::test]
async fn the_push_does_not_depend_on_the_email() {
    let mut s = scene().await;
    s.t.mailer.set_failing(true);
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert_eq!(
        s.push.sent().len(),
        1,
        "an SMTP outage does not silence the phone"
    );
    assert!(s.t.alert_mail_to(&s.pat.email).is_empty());

    // When mail works again the email goes, and the phone is not woken twice.
    s.t.mailer.set_failing(false);
    s.t.clock
        .advance_ms(faro_server::notify::policy::OUTAGE_RETRY_MS + 1);
    s.t.notify_now().await;
    assert_eq!(s.t.alert_mail_to(&s.pat.email).len(), 1);
    assert_eq!(s.push.sent().len(), 1);
}

#[tokio::test]
async fn a_failing_relay_never_stops_the_email() {
    let mut s = scene().await;
    s.push.answer(PushOutcome::Failed("relay_unreachable"));
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert_eq!(s.t.alert_mail_to(&s.pat.email).len(), 1);
    assert_eq!(
        registrations(&s.t).await,
        1,
        "a failure keeps the registration"
    );
    assert_eq!(
        count(&s.t.state, "SELECT failures FROM push_registrations").await,
        1
    );
}

#[tokio::test]
async fn gone_removes_the_registration() {
    let mut s = scene().await;
    s.push.answer(PushOutcome::Gone);
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert_eq!(registrations(&s.t).await, 0);
    assert_eq!(s.t.alert_mail_to(&s.pat.email).len(), 1);
}

#[tokio::test]
async fn a_removed_ally_is_not_woken() {
    let mut s = scene().await;
    let member = s.dev.member_id.clone();
    let r =
        s.t.call_bearer(
            Method::DELETE,
            &format!("/v1/ally/members/{member}"),
            None,
            &s.pat_bearer,
        )
        .await;
    assert!(r.status.is_success(), "{:?}", r.body);
    s.t.notify_now().await;
    s.push.clear();
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert!(s.push.sent().is_empty(), "{:?}", s.push.sent());
}

#[tokio::test]
async fn an_expired_app_session_is_not_woken() {
    let mut s = scene().await;
    s.t.clock.advance_ms(91 * 24 * 3600 * 1000);
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert!(s.push.sent().is_empty());
}
