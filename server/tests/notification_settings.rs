//! One notification default, exceptions, one set of quiet hours, and push
//! as a choice of its own (ARCHITECTURE.md §5.4): what the notifier does
//! with them, and `GET|PUT /v1/me/notification-settings`. The relay is a
//! recording [`TestPush`].

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use faro_proto::{EventKind, Urgency, UserId};
use faro_server::notify::policy::{MAX_TAMPER_QUIET_HOLD_MS, PUSH_MIN_INTERVAL_MS};
use faro_server::push::TestPush;
use serde_json::{json, Value};
use std::sync::Arc;

const RELAY: &str = "https://push.example.org";
const BODY: &[u8] = b"{\"url\":\"https://very-secret.example/page\"}";
const HANDLE: &str = "fph1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const MIN: i64 = 60_000;

/// A member, Sam, with a device, and an ally, Pat, with Faro Ally on a
/// phone registered for push.
struct Scene {
    t: TestApp,
    push: TestPush,
    dev: TestDevice,
    sam: UserId,
    sam_s: String,
    sam_keys: MemberKeys,
    pat: Ally,
    pat_bearer: String,
}

async fn scene_with(relay: bool) -> Scene {
    let t = TestApp::with_config(|c| {
        if relay {
            c.push.relay_url = Some(RELAY.into());
        }
    })
    .await;
    let push = TestPush::new();
    if relay {
        t.state.set_push_sender(Some(Arc::new(push.clone())));
    }
    let (sam, sam_s, sam_keys, dev) = t.active_device().await;
    let pat = t
        .link_ally(&sam, &sam_keys, &sam_s, "pat@elsewhere.net")
        .await;
    let (_p, pat_bearer) = t
        .app_sign_in("pat@elsewhere.net", "Faro Ally on Pat's phone")
        .await;
    if relay {
        let r = t
            .call_bearer(
                Method::PUT,
                "/v1/me/push-registration",
                Some(json!({ "platform": "apns", "handle": HANDLE })),
                &pat_bearer,
            )
            .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    }
    t.notify_now().await;
    t.mailer.clear();
    push.clear();
    Scene {
        t,
        push,
        dev,
        sam,
        sam_s,
        sam_keys,
        pat,
        pat_bearer,
    }
}

async fn scene() -> Scene {
    scene_with(true).await
}

impl Scene {
    async fn raise(&mut self, kind: EventKind, urgency: Urgency) {
        let to = [(self.pat.id.clone(), self.pat.keys.enc.public())];
        let ev = self.dev.next_event_to(kind, urgency, BODY, &to);
        self.t.post_events(&self.dev, &[ev]).await;
    }

    /// `PUT /v1/me/notification-settings` as Pat, in a browser.
    async fn put(&self, body: Value) -> Resp {
        self.t
            .call(
                Method::PUT,
                "/v1/me/notification-settings",
                Some(body),
                Some(&self.pat.session),
            )
            .await
    }

    async fn put_ok(&self, body: Value) -> Value {
        let r = self.put(body).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        r.body
    }

    fn pat_alerts(&self) -> usize {
        self.t.alert_mail_to(&self.pat.email).len()
    }

    fn pushes(&self) -> usize {
        self.push.sent().len()
    }

    /// Quiet hours for Pat from now for `minutes`, in UTC.
    async fn quiet_for(&self, minutes: i64) {
        let now_min = (self.t.clock_ms() / MIN).rem_euclid(1440);
        let end = (now_min + minutes).rem_euclid(1440);
        self.put_ok(json!({
            "quiet_hours": {"start_min": now_min, "end_min": end, "tz_offset_min": 0}
        }))
        .await;
    }
}

fn choice(email: &str, push: bool) -> Value {
    json!({ "email": email, "push": push })
}

// ---- What a push choice means ---------------------------------------------

#[tokio::test]
async fn push_on_with_an_immediate_email_wakes_the_phone_with_the_email() {
    // The built-in default for urgent: right away, and push.
    let mut s = scene().await;
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert_eq!(s.pat_alerts(), 1);
    assert_eq!(s.pushes(), 1);
    assert!(s.push.sent()[0].urgent);
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 1, "once");
}

#[tokio::test]
async fn push_on_with_the_digest_wakes_the_phone_at_once_and_the_digest_still_comes() {
    let mut s = scene().await;
    s.put_ok(json!({ "default": { "normal": { "push": true } } }))
        .await;
    s.raise(EventKind::Flag, Urgency::Normal).await;
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 1, "woken promptly");
    assert!(!s.push.sent()[0].urgent);
    assert_eq!(s.pat_alerts(), 0, "no immediate email");
    s.t.digest_now().await;
    let d = s.t.digests_to(&s.pat.email);
    assert_eq!(d.len(), 1);
    assert!(d[0].text.contains("1 alert"), "{}", d[0].text);
    assert_eq!(s.pushes(), 1, "the digest does not push again");
}

#[tokio::test]
async fn push_on_with_email_off_wakes_the_phone_and_sends_no_email() {
    let mut s = scene().await;
    s.put_ok(json!({ "default": { "normal": choice("off", true) } }))
        .await;
    s.raise(EventKind::Flag, Urgency::Normal).await;
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 1);
    s.t.digest_now().await;
    assert!(s.t.mail_to(&s.pat.email).is_empty());
}

#[tokio::test]
async fn push_off_never_wakes_the_phone_whatever_the_email_does() {
    let mut s = scene().await;
    s.put_ok(json!({ "default": {
        "urgent": choice("immediate", false),
        "normal": choice("digest", false),
    } }))
    .await;
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.raise(EventKind::Flag, Urgency::Normal).await;
    s.t.notify_now().await;
    assert_eq!(s.pat_alerts(), 1, "the urgent email still goes");
    s.t.digest_now().await;
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 0);
}

#[tokio::test]
async fn quiet_hours_hold_a_push_as_they_hold_an_email() {
    let mut s = scene().await;
    s.put_ok(json!({ "default": { "normal": { "push": true } } }))
        .await;
    s.quiet_for(60).await;
    s.raise(EventKind::Flag, Urgency::Normal).await;
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 0);
    assert_eq!(s.pat_alerts(), 0);
    s.t.clock.advance_ms(30 * MIN);
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 0, "still quiet");
    s.t.clock.advance_ms(31 * MIN);
    s.t.notify_now().await;
    assert_eq!(s.pat_alerts(), 1, "the urgent email after quiet hours");
    // One wake for both: the urgent one rides its email, the normal one
    // goes on its own, and within the limit it waits.
    s.t.clock.advance_ms(PUSH_MIN_INTERVAL_MS);
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 2, "{:?}", s.push.sent());
    assert!(s.push.sent()[0].urgent);
    assert!(!s.push.sent()[1].urgent);
}

#[tokio::test]
async fn quiet_hours_hold_a_tamper_push_twelve_hours_at_most() {
    let mut s = scene().await;
    s.put_ok(json!({ "default": { "urgent": choice("off", true) } }))
        .await;
    // Quiet for 23 hours 59 minutes.
    s.quiet_for(1439).await;
    s.raise(EventKind::Tamper, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 0);
    s.t.clock.advance_ms(MAX_TAMPER_QUIET_HOLD_MS - MIN);
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 0);
    s.t.clock.advance_ms(2 * MIN);
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 1, "the cap");
    assert!(s.push.sent()[0].urgent);
    // And its email, off, is in the digest.
    s.t.digest_now().await;
    assert_eq!(s.t.digests_to(&s.pat.email).len(), 1);
}

#[tokio::test]
async fn a_burst_of_alerts_is_not_a_burst_of_pushes() {
    let mut s = scene().await;
    s.put_ok(json!({ "default": { "normal": choice("digest", true) } }))
        .await;
    // Ten alerts, a few seconds apart.
    for _ in 0..10 {
        s.raise(EventKind::Flag, Urgency::Normal).await;
        s.t.notify_now().await;
        s.t.clock.advance_ms(5_000);
    }
    assert_eq!(s.pushes(), 1, "one wake for the first");
    // The rest wait for the end of the interval and go as one.
    s.t.clock.advance_ms(PUSH_MIN_INTERVAL_MS);
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 2);
    s.t.clock.advance_ms(PUSH_MIN_INTERVAL_MS);
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 2, "nothing is owed any more");
    assert_eq!(
        count(
            &s.t.state,
            "SELECT COUNT(*) FROM notifications WHERE push_due_at IS NOT NULL"
        )
        .await,
        0
    );
}

#[tokio::test]
async fn a_push_that_rode_an_email_counts_toward_the_limit() {
    let mut s = scene().await;
    s.put_ok(json!({ "default": { "normal": choice("digest", true) } }))
        .await;
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 1);
    s.raise(EventKind::Flag, Urgency::Normal).await;
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 1, "held: the phone was just woken");
    s.t.clock.advance_ms(PUSH_MIN_INTERVAL_MS);
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 2);
}

#[tokio::test]
async fn without_a_relay_no_push_is_owed() {
    let mut s = scene_with(false).await;
    s.put_ok(json!({ "default": { "normal": choice("off", true) } }))
        .await;
    s.raise(EventKind::Flag, Urgency::Normal).await;
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert_eq!(
        count(
            &s.t.state,
            "SELECT COUNT(*) FROM notifications WHERE push_due_at IS NOT NULL"
        )
        .await,
        0
    );
}

// ---- Default and exception -------------------------------------------------

#[tokio::test]
async fn an_exception_replaces_the_default_for_that_person_only() {
    let mut s = scene().await;
    // Pat's default: urgent emails right away, no push.
    s.put_ok(json!({ "default": { "urgent": { "push": false } } }))
        .await;
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert_eq!((s.pat_alerts(), s.pushes()), (1, 0));

    // An exception for Sam: urgent in the digest, and push.
    let sam = s.sam.as_str().to_owned();
    let body = s
        .put_ok(json!({ "exceptions": { &sam: { "urgent": choice("digest", true) } } }))
        .await;
    assert_eq!(body["exceptions"][0]["member_id"], sam.as_str());
    assert_eq!(body["exceptions"][0]["urgent"]["email"], "digest");
    // The rest of the exception starts from the default.
    assert_eq!(body["exceptions"][0]["normal"]["email"], "digest");
    assert_eq!(body["exceptions"][0]["normal"]["push"], false);
    s.t.clock.advance_ms(10 * MIN);
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert_eq!((s.pat_alerts(), s.pushes()), (1, 1));

    // Sam's own default is untouched: Pat's choices are Pat's.
    assert_eq!(s.t.alert_mail_to("sam@example.org").len(), 2);

    // Removing the exception: Sam follows the default again.
    let body = s.put_ok(json!({ "exceptions": { &sam: null } })).await;
    assert!(body["exceptions"].as_array().unwrap().is_empty());
    s.t.clock.advance_ms(10 * MIN);
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert_eq!((s.pat_alerts(), s.pushes()), (2, 1));
}

#[tokio::test]
async fn a_change_to_the_default_reaches_everyone_without_an_exception() {
    let mut s = scene().await;
    s.put_ok(json!({ "default": { "urgent": choice("digest", false) } }))
        .await;
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert_eq!((s.pat_alerts(), s.pushes()), (0, 0));
    s.t.digest_now().await;
    assert_eq!(s.t.digests_to(&s.pat.email).len(), 1);
}

// ---- Tamper -----------------------------------------------------------------

#[tokio::test]
async fn tamper_alerts_always_arrive_by_email_whatever_is_chosen() {
    for (default, exception) in [
        (choice("off", true), None),
        (choice("off", false), None),
        (choice("immediate", true), Some(choice("off", true))),
        (choice("immediate", true), Some(choice("off", false))),
    ] {
        let mut s = scene().await;
        let sam = s.sam.as_str().to_owned();
        let all = |c: &Value| json!({ "urgent": c, "normal": c, "none": c });
        let mut body = json!({ "default": all(&default) });
        if let Some(e) = &exception {
            body["exceptions"] = json!({ &sam: all(e) });
        }
        s.put_ok(body).await;
        let pushes_wanted = exception.as_ref().unwrap_or(&default)["push"] == true;
        s.raise(EventKind::Tamper, Urgency::None).await;
        s.raise(EventKind::Goodbye, Urgency::Urgent).await;
        s.t.notify_now().await;
        assert_eq!(s.pat_alerts(), 0, "nothing immediate");
        assert_eq!(s.pushes(), usize::from(pushes_wanted));
        s.t.digest_now().await;
        let d = s.t.digests_to(&s.pat.email);
        assert_eq!(d.len(), 1, "{default} {exception:?}");
        assert!(d[0].text.contains("2 urgent alerts"), "{}", d[0].text);
    }
}

#[tokio::test]
async fn a_tamper_alert_still_reaches_an_ally_whose_link_ended() {
    let mut s = scene().await;
    s.put_ok(json!({ "default": { "urgent": choice("digest", true) } }))
        .await;
    s.quiet_for(60).await;
    s.raise(EventKind::Tamper, Urgency::Urgent).await;
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    s.t.clock.advance_ms(1000);
    let r =
        s.t.remove_ally(&s.sam, &s.sam_keys, &s.sam_s, &s.pat.id)
            .await;
    assert!(r.status.is_success(), "{:?}", r.body);
    s.t.clock.advance_ms(61 * MIN);
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 1, "woken for the tamper alert, not the flag");
    s.t.digest_now().await;
    let d = s.t.digests_to(&s.pat.email);
    assert_eq!(d.len(), 1);
    assert!(
        d[0].text.contains("from while you were their ally"),
        "{}",
        d[0].text
    );
}

#[tokio::test]
async fn a_removed_ally_is_not_woken_for_what_was_queued() {
    let mut s = scene().await;
    s.put_ok(json!({ "default": { "normal": choice("off", true) } }))
        .await;
    s.quiet_for(60).await;
    s.raise(EventKind::Flag, Urgency::Normal).await;
    s.t.notify_now().await;
    let r =
        s.t.call_bearer(
            Method::DELETE,
            &format!("/v1/ally/members/{}", s.sam),
            None,
            &s.pat_bearer,
        )
        .await;
    assert!(r.status.is_success(), "{:?}", r.body);
    s.t.clock.advance_ms(61 * MIN);
    s.t.notify_now().await;
    assert_eq!(s.pushes(), 0);
}

// ---- What is not an alert keeps its rules --------------------------------

#[tokio::test]
async fn reports_still_notify_no_one_by_default() {
    let s = scene().await;
    s.t.upload_report(&s.dev).await;
    s.t.notify_now().await;
    s.t.digest_now().await;
    assert!(s.t.mail_to(&s.pat.email).is_empty());
    assert_eq!(s.pushes(), 0);
}

#[tokio::test]
async fn a_reach_out_sent_right_away_still_wakes_the_phone() {
    let s = scene().await;
    // Pat switches push off for every alert. A reach out is not an alert:
    // it keeps its own choice, and wakes the phone when it is emailed
    // right away, as it did.
    s.put_ok(json!({ "default": {
        "urgent": { "push": false }, "normal": { "push": false }
    } }))
    .await;
    let r =
        s.t.device_post(&s.dev, "/v1/devices/self/reach-out", &json!({}))
            .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    s.t.notify_now().await;
    let reach: Vec<_> =
        s.t.mail_to(&s.pat.email)
            .into_iter()
            .filter(|m| m.subject.contains("reaching out"))
            .collect();
    assert_eq!(reach.len(), 1);
    assert_eq!(s.pushes(), 1);
}

// ---- The endpoint ------------------------------------------------------------

#[tokio::test]
async fn the_whole_picture_in_one_call() {
    let s = scene().await;
    let r =
        s.t.get("/v1/me/notification-settings", Some(&s.pat.session))
            .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let b = &r.body;
    assert_eq!(b["default"]["urgent"], choice("immediate", true));
    assert_eq!(b["default"]["normal"], choice("digest", false));
    assert_eq!(b["default"]["none"], choice("off", false));
    assert!(b["quiet_hours"].is_null());
    assert!(b["exceptions"].as_array().unwrap().is_empty());
    assert_eq!(b["tamper_minimum"], "digest");
    // Pat first, then Sam.
    let people = b["people"].as_array().unwrap();
    assert_eq!(people.len(), 2);
    assert_eq!(people[0]["id"], s.pat.id.as_str());
    assert_eq!(people[0]["you"], true);
    assert_eq!(people[1]["id"], s.sam.as_str());
    assert_eq!(people[1]["display_name"], "sam");
    assert_eq!(people[1]["you"], false);
    // Pat's phone, as the browser sees it, and as the phone does.
    assert_eq!(b["push"]["available"], true);
    let phones = b["push"]["phones"].as_array().unwrap();
    assert_eq!(phones.len(), 1);
    assert_eq!(phones[0]["label"], "Faro Ally on Pat's phone");
    assert_eq!(phones[0]["platform"], "apns");
    assert_eq!(phones[0]["this_session"], false);
    assert!(phones[0]["since_ms"].as_i64().unwrap() > 0);
    let r =
        s.t.call_bearer(
            Method::GET,
            "/v1/me/notification-settings",
            None,
            &s.pat_bearer,
        )
        .await;
    assert_eq!(r.body["push"]["phones"][0]["this_session"], true);
    // Without a relay there is no push.
    let t = scene_with(false).await;
    let r =
        t.t.get("/v1/me/notification-settings", Some(&t.pat.session))
            .await;
    assert_eq!(r.body["push"]["available"], false);
    assert!(r.body["push"]["phones"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn saving_is_patch_style_and_quiet_hours_are_one_set() {
    let s = scene().await;
    let b = s
        .put_ok(json!({
            "default": { "normal": { "email": "immediate" } },
            "quiet_hours": {"start_min": 1320, "end_min": 420, "tz_offset_min": -360,
                            "time_zone": "America/Chicago"}
        }))
        .await;
    assert_eq!(b["default"]["normal"], choice("immediate", false));
    assert_eq!(b["default"]["urgent"], choice("immediate", true), "kept");
    assert_eq!(b["quiet_hours"]["time_zone"], "America/Chicago");
    // Leaving quiet hours out keeps them; null clears them.
    let b = s
        .put_ok(json!({ "default": { "none": { "push": true } } }))
        .await;
    assert_eq!(b["quiet_hours"]["start_min"], 1320);
    assert_eq!(b["default"]["normal"]["email"], "immediate");
    let b = s.put_ok(json!({ "quiet_hours": null })).await;
    assert!(b["quiet_hours"].is_null());
    // The older endpoint sees the same one set, for any member.
    s.put_ok(json!({ "quiet_hours": {"start_min": 60, "end_min": 120, "tz_offset_min": 0} }))
        .await;
    for member in [s.sam.as_str(), s.pat.id.as_str()] {
        let r =
            s.t.get(
                &format!("/v1/me/notification-prefs?member_id={member}"),
                Some(&s.pat.session),
            )
            .await;
        assert_eq!(r.body["quiet_hours"]["start_min"], 60, "{member}");
    }
}

#[tokio::test]
async fn exceptions_only_for_yourself_and_people_you_have_a_live_link_to() {
    let s = scene().await;
    // Someone else entirely: the same 404 as nobody.
    let (stranger, _) = s.t.sign_in("lee@example.org").await;
    for id in [stranger.as_str(), "usr_nobody", "not an id"] {
        let r = s
            .put(json!({ "exceptions": { id: { "urgent": choice("off", false) } } }))
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{id}: {:?}", r.body);
    }
    // Nothing was stored, even the valid part of a refused request.
    let r = s
        .put(json!({
            "default": { "urgent": choice("off", false) },
            "exceptions": { stranger.as_str(): null }
        }))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r =
        s.t.get("/v1/me/notification-settings", Some(&s.pat.session))
            .await;
    assert_eq!(r.body["default"]["urgent"], choice("immediate", true));
    // Yourself and Sam are fine.
    let b = s
        .put_ok(json!({ "exceptions": {
            s.pat.id.as_str(): { "none": choice("digest", false) },
            s.sam.as_str(): { "urgent": { "push": false } },
        } }))
        .await;
    assert_eq!(b["exceptions"].as_array().unwrap().len(), 2);
    // Once Pat is no longer Sam's ally, Sam's exception is hidden and
    // can't be changed.
    let r =
        s.t.call_bearer(
            Method::DELETE,
            &format!("/v1/ally/members/{}", s.sam),
            None,
            &s.pat_bearer,
        )
        .await;
    assert!(r.status.is_success(), "{:?}", r.body);
    let r =
        s.t.get("/v1/me/notification-settings", Some(&s.pat.session))
            .await;
    assert_eq!(r.body["people"].as_array().unwrap().len(), 1);
    assert_eq!(r.body["exceptions"].as_array().unwrap().len(), 1);
    let r = s
        .put(json!({ "exceptions": { s.sam.as_str(): null } }))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn bad_requests_are_refused() {
    let s = scene().await;
    for (body, code) in [
        (
            json!({ "default": { "urgent": { "email": "never" } } }),
            None,
        ),
        (json!({ "default": { "urgent": { "sms": true } } }), None),
        (json!({ "colour": "blue" }), None),
        (
            json!({ "quiet_hours": {"start_min": 1440, "end_min": 0, "tz_offset_min": 0} }),
            Some("invalid_quiet_hours"),
        ),
        (
            json!({ "quiet_hours": {"start_min": 0, "end_min": 60, "tz_offset_min": 0,
                                    "time_zone": "Mars/Olympus_Mons"} }),
            Some("invalid_quiet_hours"),
        ),
    ] {
        let r = s.put(body.clone()).await;
        assert!(r.status.is_client_error(), "{body}: {:?}", r.body);
        if let Some(code) = code {
            assert_eq!(r.error_code(), code, "{body}");
        }
    }
    let many: serde_json::Map<String, Value> = (0..201)
        .map(|i| (format!("usr_{i:024}"), Value::Null))
        .collect();
    let r = s.put(json!({ "exceptions": many })).await;
    assert_eq!(r.error_code(), "too_many_exceptions");
    // Signed out: no.
    let r =
        s.t.call(Method::GET, "/v1/me/notification-settings", None, None)
            .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

// ---- The older endpoint ------------------------------------------------------

#[tokio::test]
async fn the_older_endpoint_reads_and_writes_an_exception() {
    let mut s = scene().await;
    let sam = s.sam.as_str().to_owned();
    // What applies now: the default.
    s.put_ok(json!({ "default": { "normal": choice("off", true) } }))
        .await;
    let r =
        s.t.get(
            &format!("/v1/me/notification-prefs?member_id={sam}"),
            Some(&s.pat.session),
        )
        .await;
    assert_eq!(r.body["normal"], "off");
    assert_eq!(r.body["urgent"], "immediate");
    assert_eq!(r.body["tamper_minimum"], "digest");

    // A PUT naming urgencies makes an exception; push follows "right
    // away", as the older pages promise; urgencies left out keep theirs.
    let r =
        s.t.call(
            Method::PUT,
            "/v1/me/notification-prefs",
            Some(json!({ "member_id": sam, "urgent": "digest" })),
            Some(&s.pat.session),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["urgent"], "digest");
    assert_eq!(r.body["normal"], "off");
    let b =
        s.t.get("/v1/me/notification-settings", Some(&s.pat.session))
            .await
            .body;
    assert_eq!(b["exceptions"][0]["urgent"], choice("digest", false));
    assert_eq!(b["exceptions"][0]["normal"], choice("off", true), "kept");
    s.raise(EventKind::Flag, Urgency::Urgent).await;
    s.t.notify_now().await;
    assert_eq!((s.pat_alerts(), s.pushes()), (0, 0));

    // Saving what the default says removes the exception.
    let r =
        s.t.call(
            Method::PUT,
            "/v1/me/notification-prefs",
            Some(json!({ "member_id": sam, "urgent": "immediate" })),
            Some(&s.pat.session),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let b =
        s.t.get("/v1/me/notification-settings", Some(&s.pat.session))
            .await
            .body;
    assert!(b["exceptions"].as_array().unwrap().is_empty(), "{b}");
}
