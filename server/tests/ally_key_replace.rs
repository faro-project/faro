//! An ally who lost their key replaces it (`POST /v1/me/ally-key/replace`):
//! every approval ends, each member is told and approves the new key again,
//! and nothing is shared with the new key before that.

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use faro_crypto::{EncryptionKeypair, SigningKey};
use faro_proto::api::{FeedItem, MemberKeysResponse};
use faro_proto::encoding::b64_encode;
use faro_proto::{EventKind, Urgency, UserId};
use faro_server::api::feed::FeedResponse;
use serde_json::json;

const SECRET: &[u8] = b"{\"reason\":\"a very private flagged moment\"}";
const MIN: i64 = 60 * 1000;
const DAY: i64 = 24 * 60 * MIN;

async fn replace(t: &TestApp, session: &str, keys: &AllyKeys) -> Resp {
    t.post("/v1/me/ally-key/replace", keys.upload_body(), Some(session))
        .await
}

async fn directory(t: &TestApp, dev: &TestDevice) -> MemberKeysResponse {
    let r = t
        .device_call(
            dev,
            Method::GET,
            &format!("/v1/members/{}/keys", dev.member_id),
            b"",
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    serde_json::from_value(r.body).unwrap()
}

async fn newest_event_blob(t: &TestApp, member: &UserId, session: &str) -> String {
    let r = t.feed(member, session).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let f: FeedResponse = serde_json::from_value(r.body).unwrap();
    let id = f
        .items
        .iter()
        .rev()
        .find_map(|e| match &e.item {
            FeedItem::Event { blob_id, .. } => blob_id.clone(),
            _ => None,
        })
        .expect("an event with a body");
    format!("/v1/blobs/{id}")
}

#[tokio::test]
async fn a_replaced_key_is_approved_again_by_each_member() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, mut dev) = t.active_device().await;
    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;
    let lee = t.link_ally(&member, &mkeys, &ms, "lee@elsewhere.net").await;
    let old = [(pat.id.clone(), pat.keys.enc.public())];

    let ev = dev.next_event_to(EventKind::Flag, Urgency::Urgent, SECRET, &old);
    t.post_events(&dev, &[ev]).await;
    let before = newest_event_blob(&t, &member, &ms).await;
    assert_eq!(
        t.get(&before, Some(&pat.session)).await.status,
        StatusCode::OK
    );
    t.mailer.clear();

    // pat lost the key and makes a new one.
    t.clock.advance_ms(1);
    let new = AllyKeys::generate();
    let r = replace(&t, &pat.session, &new).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["enc_pubkey"], json!(new.enc.public()));
    assert_eq!(r.body["to_reapprove"], json!([member]));

    // pat's own copy is the new key; the old one can't be fetched again.
    let k = t.get("/v1/me/ally-key", Some(&pat.session)).await;
    assert_eq!(k.body["enc_pubkey"], json!(new.enc.public()));
    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM ally_keys WHERE user_id = $1 AND revoked_at IS NOT NULL
               AND wrapped_privkey = '{}'",
            pat.id.as_str()
        )
        .await,
        1
    );

    // Nothing is shared with the new key: pat is no longer an active ally.
    assert_eq!(
        t.feed(&member, &pat.session).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.get(&before, Some(&pat.session)).await.status,
        StatusCode::NOT_FOUND
    );
    let d = directory(&t, &dev).await;
    let listed: Vec<&UserId> = d.allies.iter().map(|a| &a.body.ally_id).collect();
    assert_eq!(listed, vec![&lee.id], "only lee is handed to devices");

    // The member, and the other ally, are told by an alert nobody can
    // switch off; the member and pat by a notice each.
    let alerts = t.alerts(&member).await;
    let a = alerts.iter().find(|a| a.kind == "ally_removed").unwrap();
    assert_eq!(
        a.detail.as_deref(),
        Some(format!("rekeyed:{}", pat.id).as_str())
    );
    let notice = wait_for_mail(&t, "sam@example.org", "compare the new safety code").await;
    assert!(notice.subject.contains("replaced their ally key"));
    let own = wait_for_mail(&t, &pat.email, "If this wasn't you").await;
    assert!(own.subject.contains("was replaced"));
    t.notify_now().await;
    assert!(
        !t.alert_mail_to(&lee.email).is_empty(),
        "the other ally is told"
    );

    // The member sees a link waiting for approval, marked as a replaced
    // key, with the new key to compare; the stored manifest still lists
    // the old one.
    let l = t.get("/v1/me/allies", Some(&ms)).await;
    let link = l.body["allies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["ally_id"] == json!(pat.id))
        .unwrap();
    assert_eq!(link["state"], "pending");
    assert_eq!(link["ally_enc_pubkey"], json!(new.enc.public()));
    assert_eq!(link["rekeyed_at_ms"], json!(t.clock_ms()));
    assert_eq!(l.body["manifest"]["needs_update"], true);
    assert_eq!(l.body["manifest"]["departed"], json!([pat.id]));
    let mine = t.get("/v1/ally/members", Some(&pat.session)).await;
    assert_eq!(mine.body[0]["state"], "pending");
    assert_eq!(mine.body[0]["rekeyed_at_ms"], json!(t.clock_ms()));

    // Approving the old key again is refused, and so is approving while
    // the manifest still lists it.
    let latest = t.latest_manifest(&member, &ms).await.unwrap();
    let e = t.ally_endorsement(&member, &mkeys, &pat.id, pat.keys.enc.public());
    let m = mkeys.next_manifest(&latest, |_| {});
    let r = t.approve_with(&ms, &pat.id, &e, &m).await;
    assert_eq!(r.error_code(), "endorsement_mismatch");
    let e = t.ally_endorsement(&member, &mkeys, &pat.id, new.enc.public());
    let m = mkeys.next_manifest(&latest, |a| {
        a.retain(|(id, _)| id != &pat.id);
        a.push((pat.id.clone(), new.enc.public()));
    });
    let r = t.approve_with(&ms, &pat.id, &e, &m).await;
    assert_eq!(r.error_code(), "ally_already_in_manifest");

    // The member drops the old key from the manifest, then approves the
    // new one.
    let dropped = mkeys.next_manifest(&latest, |a| a.retain(|(id, _)| id != &pat.id));
    assert_eq!(
        t.put_manifest(&ms, &dropped).await.status,
        StatusCode::CREATED
    );
    let r = t
        .approve(&member, &mkeys, &ms, &pat.id, new.enc.public())
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let d = directory(&t, &dev).await;
    let pat_key = d
        .allies
        .iter()
        .find(|a| a.body.ally_id == pat.id)
        .map(|a| a.body.ally_enc_pubkey);
    assert_eq!(pat_key, Some(new.enc.public()));
    let l = t.get("/v1/me/allies", Some(&ms)).await;
    assert_eq!(l.body["manifest"]["needs_update"], false);

    // What devices seal to the new key, pat reads with it.
    t.clock.advance_ms(1);
    let to_new = [(pat.id.clone(), new.enc.public())];
    let ev = dev.next_event_to(EventKind::Flag, Urgency::Urgent, SECRET, &to_new);
    t.post_events(&dev, &[ev]).await;
    let after = newest_event_blob(&t, &member, &pat.session).await;
    let r = t.get(&after, Some(&pat.session)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let item: faro_proto::EncryptedItem = serde_json::from_value(r.body).unwrap();
    let new_id = faro_proto::keys::key_id(new.enc.public().as_bytes());
    assert!(item
        .envelopes
        .iter()
        .any(|e| e.recipient == pat.id && e.key_id == new_id));
    // What was sealed to the lost key is still there, and still closed to
    // the new one.
    let r = t.get(&before, Some(&pat.session)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let item: faro_proto::EncryptedItem = serde_json::from_value(r.body).unwrap();
    assert!(!item.envelopes.iter().any(|e| e.key_id == new_id));
}

#[tokio::test]
async fn every_member_is_asked_again_and_pending_links_stay_as_they_were() {
    let t = TestApp::new().await;
    let (sam, sam_s) = t.sign_in("sam@example.org").await;
    let sam_keys = t.create_member_keys(&sam, &sam_s).await;
    let (kim, kim_s) = t.sign_in("kim@example.org").await;
    let kim_keys = t.create_member_keys(&kim, &kim_s).await;
    let (ash, ash_s) = t.sign_in("ash@example.org").await;
    let _ash_keys = t.create_member_keys(&ash, &ash_s).await;

    // pat is an approved ally of sam and kim, and waiting on ash.
    let pat = t
        .link_ally(&sam, &sam_keys, &sam_s, "pat@elsewhere.net")
        .await;
    let token = t.invite(&kim_s, &pat.email).await;
    let r = t.accept(&token, &pat.session, &pat.keys).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let r = t
        .approve(&kim, &kim_keys, &kim_s, &pat.id, pat.keys.enc.public())
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let token = t.invite(&ash_s, &pat.email).await;
    let r = t.accept(&token, &pat.session, &pat.keys).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);

    t.clock.advance_ms(1);
    let new = AllyKeys::generate();
    let r = replace(&t, &pat.session, &new).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let mut asked: Vec<UserId> = serde_json::from_value(r.body["to_reapprove"].clone()).unwrap();
    asked.sort();
    let mut want = vec![sam.clone(), kim.clone()];
    want.sort();
    assert_eq!(asked, want);

    for (member, session, rekeyed) in [
        (&sam, &sam_s, true),
        (&kim, &kim_s, true),
        (&ash, &ash_s, false),
    ] {
        let l = t.get("/v1/me/allies", Some(session)).await;
        let link = &l.body["allies"][0];
        assert_eq!(link["state"], "pending", "{member}");
        assert_eq!(link["ally_enc_pubkey"], json!(new.enc.public()));
        assert_eq!(link.get("rekeyed_at_ms").is_some(), rekeyed, "{member}");
        let n = t
            .alerts(member)
            .await
            .iter()
            .filter(|a| a.kind == "ally_removed")
            .count();
        assert_eq!(n, usize::from(rekeyed), "{member}");
    }
    // ash approves the new key like any first approval.
    let ash_keys = _ash_keys;
    let r = t
        .approve(&ash, &ash_keys, &ash_s, &pat.id, new.enc.public())
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

#[tokio::test]
async fn replacing_needs_a_key_a_fresh_sign_in_and_a_day_between() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, _dev) = t.active_device().await;

    // Nobody without a key has one to replace, and it is never a way to
    // make a first key.
    let (_, nobody_s) = t.sign_in("nobody@example.org").await;
    let r = replace(&t, &nobody_s, &AllyKeys::generate()).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::CONFLICT, "ally_key_required")
    );
    let r = t.post("/v1/me/ally-key/replace", json!({}), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;

    // The same key, a weak key, and something that isn't a wrapped key.
    let r = replace(&t, &pat.session, &pat.keys).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::BAD_REQUEST, "ally_key_unchanged")
    );
    let mut weak = AllyKeys::generate().upload_body();
    weak["enc_pubkey"] = json!(b64_encode(&[0u8; 32]));
    let r = t
        .post("/v1/me/ally-key/replace", weak, Some(&pat.session))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
    let mut bad = AllyKeys::generate().upload_body();
    bad["wrapped_privkey"] = json!("not an object");
    let r = t
        .post("/v1/me/ally-key/replace", bad, Some(&pat.session))
        .await;
    assert_eq!(r.error_code(), "invalid_wrapped_key");

    // A session older than ten minutes must sign in again.
    t.clock.advance_ms(10 * MIN + 1);
    let r = replace(&t, &pat.session, &AllyKeys::generate()).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::FORBIDDEN, "reauth_required")
    );
    let l = t.get("/v1/me/allies", Some(&ms)).await;
    assert_eq!(l.body["allies"][0]["state"], "active", "nothing changed");

    let (_, fresh) = t.sign_in(&pat.email).await;
    let second = AllyKeys::generate();
    let r = replace(&t, &fresh, &second).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    // Once a day: a second replacement can't be used to keep alerting
    // members. Nothing was approved in between, so nobody is told again.
    let third = AllyKeys::generate();
    let r = replace(&t, &fresh, &third).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::CONFLICT, "ally_key_replaced_recently")
    );
    t.clock.advance_ms(DAY);
    let (_, later) = t.sign_in(&pat.email).await;
    let r = replace(&t, &later, &third).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["to_reapprove"], json!([]));
    let n = t
        .alerts(&member)
        .await
        .iter()
        .filter(|a| a.kind == "ally_removed")
        .count();
    assert_eq!(n, 1);
    let k = t.get("/v1/me/ally-key", Some(&later)).await;
    assert_eq!(k.body["enc_pubkey"], json!(third.enc.public()));

    // Someone on the way out can't.
    let r = t
        .call(
            Method::DELETE,
            "/v1/me",
            Some(json!({ "confirm_email": pat.email })),
            Some(&later),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
    t.clock.advance_ms(DAY);
    let (_, last) = t.sign_in(&pat.email).await;
    let r = replace(&t, &last, &AllyKeys::generate()).await;
    assert_ne!(r.status, StatusCode::OK, "{:?}", r.body);
}

#[tokio::test]
async fn a_group_signing_key_goes_with_the_key_it_was_sealed_to() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, _dev) = t.active_device().await;
    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;
    let sign_key_for = |enc: &EncryptionKeypair| {
        let sk = SigningKey::generate();
        json!({
            "sign_pubkey": sk.public(),
            "enc_pubkey": enc.public(),
            "sealed_seed": b64_encode(
                &faro_crypto::seal_to(&enc.public(), sk.to_bytes().as_slice()).unwrap(),
            ),
        })
    };
    let r = t
        .call(
            Method::PUT,
            "/v1/me/group-sign-key",
            Some(sign_key_for(&pat.keys.enc)),
            Some(&pat.session),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);

    let new = AllyKeys::generate();
    let r = replace(&t, &pat.session, &new).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = t.get("/v1/me/group-sign-key", Some(&pat.session)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // A new one, sealed to the new key, takes its place.
    let r = t
        .call(
            Method::PUT,
            "/v1/me/group-sign-key",
            Some(sign_key_for(&new.enc)),
            Some(&pat.session),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
}
