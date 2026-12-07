//! `GET /v1/ally/summary` (docs/ALLY-APP-PLAN.md §3.5).

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use faro_proto::{EventKind, Urgency};

const BODY: &[u8] = b"{\"blurred\":true}";

#[tokio::test]
async fn counts_what_is_new_for_the_member_and_their_ally_only() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, mut dev) = t.active_device().await;
    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;
    let (_eve, eve_s) = t.sign_in("eve@example.org").await;
    let since = t.clock_ms();
    t.clock.advance_ms(1000);

    let to = [(pat.id.clone(), pat.keys.enc.public())];
    let evs = [
        dev.next_event_to(EventKind::Flag, Urgency::Urgent, BODY, &to),
        dev.next_event_to(EventKind::SettingsChange, Urgency::Normal, BODY, &to),
        dev.next_event_to(EventKind::Flag, Urgency::Urgent, BODY, &to),
        // Urgency `none` is not in the feed, so not here either.
        dev.next_event_to(EventKind::Capture, Urgency::None, BODY, &to),
    ];
    t.post_events(&dev, &evs).await;

    let path = format!("/v1/ally/summary?since_ms={since}");
    let r = t.get(&path, Some(&pat.session)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let members = r.body["members"].as_array().unwrap();
    assert_eq!(
        members.len(),
        1,
        "an ally-only account has no feed of its own"
    );
    let m = &members[0];
    assert_eq!(m["member_id"], member.as_str());
    assert_eq!(m["display_name"], "sam");
    assert_eq!(m["is_self"], false);
    assert_eq!(m["urgent"], 2);
    assert_eq!(m["normal"], 1);
    assert_eq!(m["capped"], false);
    assert_eq!(m["newest_urgent"]["device_name"], "Sam's MacBook");
    assert!(m["newest_ms"].as_i64().unwrap() > since);
    assert_eq!(r.body["now_ms"], t.clock_ms());

    // The member sees their own.
    let r = t.get(&path, Some(&ms)).await;
    let members = r.body["members"].as_array().unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0]["is_self"], true);
    assert_eq!(members[0]["urgent"], 2);

    // A stranger sees nobody, and no session sees nothing.
    let r = t.get(&path, Some(&eve_s)).await;
    assert_eq!(r.status, StatusCode::OK);
    let members = r.body["members"].as_array().unwrap();
    assert!(
        members.iter().all(|m| m["member_id"] != member.as_str()),
        "{members:?}"
    );
    assert_eq!(t.get(&path, None).await.status, StatusCode::UNAUTHORIZED);

    // Nothing is new after now.
    let r = t
        .get(
            &format!("/v1/ally/summary?since_ms={}", t.clock_ms()),
            Some(&pat.session),
        )
        .await;
    let m = &r.body["members"][0];
    assert_eq!(m["urgent"], 0);
    assert_eq!(m["normal"], 0);
    assert!(m["newest_ms"].is_null());
    assert!(m["newest_urgent"].is_null());
}

#[tokio::test]
async fn agrees_with_the_feed_and_works_for_an_app_session() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, mut dev) = t.active_device().await;
    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;
    let (_p, bearer) = t
        .app_sign_in("pat@elsewhere.net", "Faro Ally on Pat's phone")
        .await;
    let since = t.clock_ms();
    t.clock.advance_ms(1000);
    let to = [(pat.id.clone(), pat.keys.enc.public())];
    let evs: Vec<_> = (0..5)
        .map(|i| {
            let (k, u) = if i % 2 == 0 {
                (EventKind::Flag, Urgency::Urgent)
            } else {
                (EventKind::Paused, Urgency::Normal)
            };
            dev.next_event_to(k, u, BODY, &to)
        })
        .collect();
    t.post_events(&dev, &evs).await;

    let s = t
        .call_bearer(
            Method::GET,
            &format!("/v1/ally/summary?since_ms={since}"),
            None,
            &bearer,
        )
        .await;
    assert_eq!(s.status, StatusCode::OK, "{:?}", s.body);
    let feed = t
        .get(
            &format!("/v1/ally/feed?member_id={member}&since_ms={since}"),
            Some(&pat.session),
        )
        .await;
    let items = feed.body["items"].as_array().unwrap();
    let count = |u: &str| items.iter().filter(|i| i["urgency"] == u).count();
    let m = &s.body["members"][0];
    assert_eq!(m["urgent"], count("urgent"));
    assert_eq!(m["normal"], count("normal"));
    assert_eq!(m["urgent"], 3);
}

#[tokio::test]
async fn a_removed_ally_is_answered_for_nobody() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, mut dev) = t.active_device().await;
    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;
    let to = [(pat.id.clone(), pat.keys.enc.public())];
    let ev = dev.next_event_to(EventKind::Flag, Urgency::Urgent, BODY, &to);
    t.post_events(&dev, &[ev]).await;
    let r = t
        .call(
            Method::DELETE,
            &format!("/v1/ally/members/{member}"),
            None,
            Some(&pat.session),
        )
        .await;
    assert!(r.status.is_success(), "{:?}", r.body);
    let r = t
        .get("/v1/ally/summary?since_ms=0", Some(&pat.session))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["members"].as_array().unwrap().len(), 0);
}
