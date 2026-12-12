//! A member's notes on their own activity: resolved (theirs alone) and a
//! signed explanation their allies read with the item.

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use faro_crypto::{open_group_message, seal_group_message, verify_group_message};
use faro_proto::group::{GroupMessage, GroupMessageKind, MessageRecipient, SealedGroupMessage};
use faro_proto::{EventKind, Hash32, Urgency, UserId};
use serde_json::{json, Value};

fn explanation(
    t: &TestApp,
    author: &UserId,
    keys: &MemberKeys,
    item_key: &str,
    to: &[(&UserId, &MemberKeys)],
    text: &str,
) -> SealedGroupMessage {
    let mut recipients: Vec<MessageRecipient> = to
        .iter()
        .map(|(id, k)| MessageRecipient {
            user_id: (*id).clone(),
            enc_pubkey: k.enc.public(),
        })
        .collect();
    recipients.sort_by(|a, b| a.user_id.cmp(&b.user_id));
    let m = GroupMessage {
        instance_id: t.instance_id(),
        group_id: None,
        item_id: hex::encode(faro_crypto::random_bytes::<16>()),
        kind: GroupMessageKind::Explanation,
        author_id: author.clone(),
        issued_at_ms: t.clock_ms(),
        recipients,
        body_hash: Hash32::ZERO,
        epoch: None,
        parent_id: Some(item_key.to_owned()),
    };
    let body = format!("{{\"text\":{}}}", serde_json::to_string(text).unwrap());
    seal_group_message(&keys.sign, &keys.enc.public(), m, Some(body.as_bytes())).unwrap()
}

async fn put_note(t: &TestApp, s: &str, body: Value) -> Resp {
    t.call(Method::PUT, "/v1/me/feed-notes", Some(body), Some(s))
        .await
}

async fn notes(t: &TestApp, s: &str, member: &UserId) -> Value {
    let r = t
        .get(
            &format!("/v1/ally/feed?member_id={}", member.as_str()),
            Some(s),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    r.body["notes"].clone()
}

#[tokio::test]
async fn resolving_is_private_and_explanations_reach_allies() {
    let t = TestApp::new().await;
    let (sam, sam_s, sam_k, mut dev) = t.active_device().await;
    let jo = t.link_ally(&sam, &sam_k, &sam_s, "jo@example.org").await;
    let e0 = dev.next_event(EventKind::Capture, Urgency::Normal);
    let e1 = dev.next_event(EventKind::Capture, Urgency::Normal);
    let r = t.post_events(&dev, &[e0.clone(), e1.clone()]).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let k0 = format!("e:{}:{}", dev.id.as_str(), e0.header.seq);
    let k1 = format!("e:{}:{}", dev.id.as_str(), e1.header.seq);

    // An explanation goes to the member's allies.
    let r = t
        .get("/v1/me/message-recipients?for=explanation", Some(&sam_s))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let ids: Vec<&str> = r.body["recipients"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["user_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [jo.id.as_str()]);

    // Resolve one with an explanation, the other without.
    let ex = explanation(
        &t,
        &sam,
        &sam_k,
        &k0,
        &[(&jo.id, &jo.keys)],
        "A medical site for class.",
    );
    let r = put_note(
        &t,
        &sam_s,
        json!({ "item_key": k0, "resolved": true, "explanation": ex }),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let r = put_note(&t, &sam_s, json!({ "item_key": k1, "resolved": true })).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);

    // The member sees both resolved, and the explanation.
    let mine = notes(&t, &sam_s, &sam).await;
    assert!(mine[&k0]["resolved_at_ms"].is_i64());
    assert!(mine[&k0]["explanation"].is_object());
    assert!(mine[&k1]["resolved_at_ms"].is_i64());
    assert!(mine[&k1]["explanation"].is_null());

    // The ally never learns what was resolved, only reads the explanation.
    let theirs = notes(&t, &jo.session, &sam).await;
    assert!(theirs[&k0]["resolved_at_ms"].is_null(), "{theirs}");
    assert!(theirs[&k1].is_null(), "{theirs}");
    let sealed: SealedGroupMessage =
        serde_json::from_value(theirs[&k0]["explanation"].clone()).unwrap();
    verify_group_message(&sam_k.sign.public(), &sealed).expect("signed by the member");
    assert_eq!(sealed.message.body.parent_id.as_deref(), Some(k0.as_str()));
    let pt = open_group_message(&sealed, &jo.id, &jo.keys.enc)
        .unwrap()
        .unwrap();
    let v: Value = serde_json::from_slice(&pt).unwrap();
    assert_eq!(v["text"], "A medical site for class.");

    // Unresolving and removing the explanation.
    let r = put_note(
        &t,
        &sam_s,
        json!({ "item_key": k0, "resolved": false, "remove_explanation": true }),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    assert!(notes(&t, &sam_s, &sam).await[&k0].is_null());
    assert!(notes(&t, &jo.session, &sam).await[&k0].is_null());
}

#[tokio::test]
async fn notes_are_refused_unless_they_are_the_members_own_and_match() {
    let t = TestApp::new().await;
    let (sam, sam_s, sam_k, mut dev) = t.active_device().await;
    let jo = t.link_ally(&sam, &sam_k, &sam_s, "jo@example.org").await;
    let e0 = dev.next_event(EventKind::Capture, Urgency::Normal);
    t.post_events(&dev, std::slice::from_ref(&e0)).await;
    let k0 = format!("e:{}:{}", dev.id.as_str(), e0.header.seq);

    // Not an item key, an item that doesn't exist, someone else's item.
    let r = put_note(&t, &sam_s, json!({ "item_key": "nope", "resolved": true })).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let missing = format!("e:{}:999", dev.id.as_str());
    let r = put_note(&t, &sam_s, json!({ "item_key": missing, "resolved": true })).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = put_note(&t, &jo.session, json!({ "item_key": k0, "resolved": true })).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // Someone who isn't an ally can't mark the member's items, and an ally
    // can't explain them.
    let (kay, kay_s) = t.sign_in("kay@example.org").await;
    let _ = kay;
    let r = put_note(
        &t,
        &kay_s,
        json!({ "member_id": sam.as_str(), "item_key": k0, "resolved": true }),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = put_note(
        &t,
        &jo.session,
        json!({ "member_id": sam.as_str(), "item_key": k0, "remove_explanation": true }),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);

    // An explanation about another item, or sealed to someone who isn't an ally.
    let other = format!("a:{}", "0".repeat(32));
    let ex = explanation(&t, &sam, &sam_k, &other, &[(&jo.id, &jo.keys)], "x");
    let r = put_note(&t, &sam_s, json!({ "item_key": k0, "explanation": ex })).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
    let (kim, kim_s) = t.sign_in("kim@example.org").await;
    let kim_k = t.keys_of(&kim, &kim_s).await;
    let ex = explanation(&t, &sam, &sam_k, &k0, &[(&kim, &kim_k)], "x");
    let r = put_note(&t, &sam_s, json!({ "item_key": k0, "explanation": ex })).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
    // Signed with another key.
    let mut ex = explanation(&t, &sam, &kim_k, &k0, &[(&jo.id, &jo.keys)], "x");
    ex.message.body.author_id = sam.clone();
    let r = put_note(&t, &sam_s, json!({ "item_key": k0, "explanation": ex })).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
    assert!(notes(&t, &sam_s, &sam).await[&k0].is_null());
}

#[tokio::test]
async fn an_ally_resolves_a_members_item_for_themself_alone() {
    let t = TestApp::new().await;
    let (sam, sam_s, sam_k, mut dev) = t.active_device().await;
    let jo = t.link_ally(&sam, &sam_k, &sam_s, "jo@example.org").await;
    let ana = t.link_ally(&sam, &sam_k, &sam_s, "ana@example.org").await;
    let e0 = dev.next_event(EventKind::Capture, Urgency::Normal);
    t.post_events(&dev, std::slice::from_ref(&e0)).await;
    let k0 = format!("e:{}:{}", dev.id.as_str(), e0.header.seq);

    let mark = |on: bool| json!({ "member_id": sam.as_str(), "item_key": k0, "resolved": on });
    let r = put_note(&t, &jo.session, mark(true)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    // Twice is the same as once.
    let r = put_note(&t, &jo.session, mark(true)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);

    // Only the ally who marked it is told: not the member, not another ally.
    assert!(notes(&t, &jo.session, &sam).await[&k0]["resolved_at_ms"].is_i64());
    assert!(notes(&t, &sam_s, &sam).await[&k0].is_null());
    assert!(notes(&t, &ana.session, &sam).await[&k0].is_null());

    // The member's own mark is separate from the ally's.
    let r = put_note(&t, &sam_s, json!({ "item_key": k0, "resolved": true })).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let r = put_note(&t, &jo.session, mark(false)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    assert!(notes(&t, &jo.session, &sam).await[&k0].is_null());
    assert!(notes(&t, &sam_s, &sam).await[&k0]["resolved_at_ms"].is_i64());
}
