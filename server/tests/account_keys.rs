//! Endorsements of other people's keys (PROTOCOL.md §15.4), key transfers
//! between a person's own devices (§15.8), and `409 keys_required` wherever
//! the caller's keys are needed (§15.2): every refusal, in order.

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use faro_proto::api::REQUEST_MAX_SKEW_MS;
use faro_proto::encoding::b64_encode;
use faro_proto::keys::PersonEndorsement;
use faro_proto::{InstanceId, UserId};
use serde_json::{json, Value};

const MIN: i64 = 60 * 1000;
const HOUR: i64 = 60 * MIN;

fn endorsement(
    t: &TestApp,
    keys: &MemberKeys,
    signer: &UserId,
    subject: &UserId,
    subject_keys: &MemberKeys,
    at: i64,
) -> faro_proto::keys::Signed<PersonEndorsement> {
    keys.sign.endorse(PersonEndorsement {
        instance_id: t.instance_id(),
        signer_id: signer.clone(),
        subject_id: subject.clone(),
        subject_sign_pubkey: subject_keys.sign.public(),
        endorsed_at_ms: at,
    })
}

async fn del_endorsement(t: &TestApp, session: &str, id: &str) -> Resp {
    t.call(
        Method::DELETE,
        &format!("/v1/me/endorsements/{id}"),
        None,
        Some(session),
    )
    .await
}

async fn mine(t: &TestApp, session: &str) -> Vec<Value> {
    let r = t.get("/v1/me/endorsements", Some(session)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    r.body["endorsements"].as_array().unwrap().clone()
}

#[tokio::test]
async fn endorsements_are_checked_and_served_to_the_signer_only() {
    let t = TestApp::new().await;
    let (sam, ss) = t.sign_in("sam@example.org").await;
    let sk = t.create_member_keys(&sam, &ss).await;
    let pat = t.link_ally(&sam, &sk, &ss, "pat@elsewhere.net").await;
    let pk = &pat.keys;
    let now = t.clock_ms();

    // Structure first: an endorsement of oneself, then one naming another
    // instance, signer or subject than the path.
    let r = t
        .put_endorsement(
            &pat.session,
            &pat.id,
            &endorsement(&t, pk, &pat.id, &pat.id, pk, now),
        )
        .await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::BAD_REQUEST, "invalid_endorsement")
    );
    let good = endorsement(&t, pk, &pat.id, &sam, &sk, now);
    let mut other_instance = good.body.clone();
    other_instance.instance_id = InstanceId::new("inst_other");
    let mut other_signer = good.body.clone();
    other_signer.signer_id = sam.clone();
    other_signer.subject_id = pat.id.clone();
    let mut other_subject = good.body.clone();
    other_subject.subject_id = UserId::new("usr_someoneelse");
    for body in [other_instance, other_signer, other_subject] {
        let r = t
            .put_endorsement(&pat.session, &sam, &pk.sign.endorse(body))
            .await;
        assert_eq!(
            (r.status, r.error_code()),
            (StatusCode::BAD_REQUEST, "endorsement_mismatch")
        );
    }
    let r = t
        .call(
            Method::PUT,
            &format!("/v1/me/endorsements/{sam}"),
            Some(json!({"subject_id": sam})),
            Some(&pat.session),
        )
        .await;
    assert_eq!(r.error_code(), "invalid_json");
    // Dated in the future, past the allowed skew.
    let r = t
        .put_endorsement(
            &pat.session,
            &sam,
            &endorsement(&t, pk, &pat.id, &sam, &sk, now + REQUEST_MAX_SKEW_MS + 1),
        )
        .await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::BAD_REQUEST, "clock_skew")
    );
    // Someone pat shares no link or group with: the same 404 as nobody.
    let (kim, ks) = t.sign_in("kim@example.org").await;
    let kk = t.create_keys(&kim, &ks).await;
    let r = t
        .put_endorsement(
            &pat.session,
            &kim,
            &endorsement(&t, pk, &pat.id, &kim, &kk, now),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = t
        .call(
            Method::PUT,
            "/v1/me/endorsements/not-an-id",
            Some(serde_json::to_value(&good).unwrap()),
            Some(&pat.session),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // Not sam's current signing key (as after sam replaced their keys).
    let r = t
        .put_endorsement(
            &pat.session,
            &sam,
            &endorsement(&t, pk, &pat.id, &sam, &kk, now),
        )
        .await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::CONFLICT, "subject_key_mismatch")
    );
    // Signed by a key that isn't pat's, or over a tampered body.
    let r = t
        .put_endorsement(
            &pat.session,
            &sam,
            &endorsement(&t, &kk, &pat.id, &sam, &sk, now),
        )
        .await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::BAD_REQUEST, "bad_endorsement_signature")
    );
    let mut tampered = good.clone();
    tampered.body.endorsed_at_ms -= 1;
    assert_eq!(
        t.put_endorsement(&pat.session, &sam, &tampered)
            .await
            .error_code(),
        "bad_endorsement_signature"
    );
    assert!(mine(&t, &pat.session).await.is_empty(), "nothing stored");

    // Stored, and answered as stored. The same one again is a no-op.
    let r = t.put_endorsement(&pat.session, &sam, &good).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body, serde_json::to_value(&good).unwrap());
    assert_eq!(
        t.put_endorsement(&pat.session, &sam, &good).await.status,
        StatusCode::OK
    );
    assert_eq!(
        mine(&t, &pat.session).await,
        vec![serde_json::to_value(&good).unwrap()]
    );
    // Served to the signer only: sam sees their own (of pat, stored when
    // approving), never pat's of sam; kim sees nothing.
    let sams = mine(&t, &ss).await;
    assert_eq!(sams.len(), 1);
    assert_eq!(sams[0]["subject_id"], pat.id.as_str());
    assert!(mine(&t, &ks).await.is_empty());
    assert_eq!(
        t.get("/v1/me/endorsements", None).await.status,
        StatusCode::UNAUTHORIZED
    );

    // A newer one replaces it; an older one is refused.
    t.clock.advance_ms(5);
    let newer = endorsement(&t, pk, &pat.id, &sam, &sk, t.clock_ms());
    assert_eq!(
        t.put_endorsement(&pat.session, &sam, &newer).await.status,
        StatusCode::OK
    );
    assert_eq!(
        mine(&t, &pat.session).await,
        vec![serde_json::to_value(&newer).unwrap()]
    );
    let r = t.put_endorsement(&pat.session, &sam, &good).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::CONFLICT, "stale_endorsement")
    );
    assert_eq!(
        mine(&t, &pat.session).await,
        vec![serde_json::to_value(&newer).unwrap()]
    );

    // Deleting: 204, then 404.
    assert_eq!(
        del_endorsement(&t, &pat.session, sam.as_str()).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        del_endorsement(&t, &pat.session, sam.as_str()).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        del_endorsement(&t, &pat.session, "not-an-id").await.status,
        StatusCode::NOT_FOUND
    );
    assert!(mine(&t, &pat.session).await.is_empty());
    assert_eq!(mine(&t, &ss).await.len(), 1, "sam's own is untouched");

    // Without keys of one's own (here revoked under the instance), nothing
    // can be endorsed.
    sqlx::query("UPDATE account_keys SET revoked_at = 1 WHERE user_id = $1")
        .bind(pat.id.as_str())
        .execute(t.state.db().pool())
        .await
        .unwrap();
    let r = t
        .put_endorsement(
            &pat.session,
            &sam,
            &endorsement(&t, pk, &pat.id, &sam, &sk, t.clock_ms()),
        )
        .await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::CONFLICT, "keys_required")
    );
}

#[tokio::test]
async fn people_in_a_group_can_endorse_each_other_while_both_are_in_it() {
    let t = TestApp::new().await;
    let (f, fs) = t.sign_in("fac@example.org").await;
    let fk = t.create_keys(&f, &fs).await;
    let (p, ps) = t.sign_in("pat@example.org").await;
    let pk = t.create_keys(&p, &ps).await;
    let e = endorsement(&t, &pk, &p, &f, &fk, t.clock_ms());
    assert_eq!(
        t.put_endorsement(&ps, &f, &e).await.status,
        StatusCode::NOT_FOUND
    );

    let r = t
        .post("/v1/groups", json!({ "name": "Tuesday" }), Some(&fs))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let gid = r.body["id"].as_str().unwrap().to_owned();
    let r = t
        .post(
            &format!("/v1/groups/{gid}/invites"),
            json!({ "emails": ["pat@example.org"] }),
            Some(&fs),
        )
        .await;
    let token = token_from_email(r.body["invites"][0]["invite_url"].as_str().unwrap()).unwrap();
    let r = t
        .post(
            &format!("/v1/group-invites/{token}/accept"),
            json!({}),
            Some(&ps),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(t.put_endorsement(&ps, &f, &e).await.status, StatusCode::OK);

    // Once pat has left, they share nothing.
    let r = t
        .call(
            Method::DELETE,
            &format!("/v1/groups/{gid}/me"),
            None,
            Some(&ps),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    t.clock.advance_ms(1);
    let e = endorsement(&t, &pk, &p, &f, &fk, t.clock_ms());
    assert_eq!(
        t.put_endorsement(&ps, &f, &e).await.status,
        StatusCode::NOT_FOUND
    );
}

async fn put_transfer(t: &TestApp, session: &str, id: &str, body: Value) -> Resp {
    t.call(
        Method::PUT,
        &format!("/v1/me/key-transfers/{id}"),
        Some(body),
        Some(session),
    )
    .await
}

async fn get_transfer(t: &TestApp, session: &str, id: &str) -> Resp {
    t.get(&format!("/v1/me/key-transfers/{id}"), Some(session))
        .await
}

fn transfer(bytes: usize) -> Value {
    json!({ "sealed": b64_encode(&vec![7u8; bytes]) })
}

fn transfer_id(n: u8) -> String {
    format!("{n:02x}").repeat(16)
}

#[tokio::test]
async fn key_transfers_are_kept_five_minutes_served_once_and_limited() {
    let t = TestApp::new().await;
    let (sam, ss, _keys, dev) = t.active_device().await;
    let a = transfer_id(1);

    // Cheap checks first, before anything about the account: the id, then
    // the size.
    let (nobody, nobody_s) = t.sign_in("nobody@example.org").await;
    for bad in [
        "short".to_owned(),
        "AB".repeat(16),
        format!("{a}0"),
        "g".repeat(32),
    ] {
        let r = put_transfer(&t, &nobody_s, &bad, transfer(10)).await;
        assert_eq!(
            (r.status, r.error_code()),
            (StatusCode::BAD_REQUEST, "invalid_key_transfer_id"),
            "{bad}"
        );
        assert_eq!(
            get_transfer(&t, &ss, &bad).await.status,
            StatusCode::NOT_FOUND
        );
    }
    for size in [0, 513] {
        let r = put_transfer(&t, &nobody_s, &a, transfer(size)).await;
        assert_eq!(
            (r.status, r.error_code()),
            (StatusCode::BAD_REQUEST, "invalid_key_transfer"),
            "{size}"
        );
    }
    let r = put_transfer(&t, &nobody_s, &a, json!({})).await;
    assert_eq!(r.error_code(), "invalid_json");
    // Nothing to send without keys.
    let r = put_transfer(&t, &nobody_s, &a, transfer(10)).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::CONFLICT, "keys_required")
    );
    let _ = nobody;
    let r = t
        .call(
            Method::PUT,
            &format!("/v1/me/key-transfers/{a}"),
            Some(transfer(10)),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // Nothing waits yet.
    assert_eq!(
        get_transfer(&t, &ss, &a).await.status,
        StatusCode::NOT_FOUND
    );
    // 512 bytes is allowed; the person is emailed at once.
    t.mailer.clear();
    let t0 = t.clock_ms();
    let r = put_transfer(&t, &ss, &a, transfer(512)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(r.body["id"], a);
    assert_eq!(r.body["expires_at_ms"], t0 + 5 * MIN);
    let mail = wait_for_mail(&t, "sam@example.org", "sent your keys").await;
    assert!(mail
        .subject
        .contains("Your keys were sent to another device"));

    // One waiting at a time.
    let r = put_transfer(&t, &ss, &transfer_id(2), transfer(10)).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::CONFLICT, "key_transfer_waiting")
    );
    // Only a session of the same account is served it: not another
    // account, and not one of sam's devices.
    let (pat, ps) = t.sign_in("pat@example.org").await;
    t.create_keys(&pat, &ps).await;
    assert_eq!(
        get_transfer(&t, &ps, &a).await.status,
        StatusCode::NOT_FOUND
    );
    let r = t
        .device_call(&dev, Method::GET, &format!("/v1/me/key-transfers/{a}"), b"")
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{:?}", r.body);
    // Another account's own transfer is its own business.
    assert_eq!(
        put_transfer(&t, &ps, &transfer_id(2), transfer(10))
            .await
            .status,
        StatusCode::CREATED
    );

    // Served once, and forgotten as it is served.
    let r = get_transfer(&t, &ss, &a).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body, transfer(512));
    assert_eq!(
        get_transfer(&t, &ss, &a).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM key_transfers WHERE user_id = $1 AND sealed IS NOT NULL",
            sam.as_str()
        )
        .await,
        0
    );
    // An id is used once.
    let r = put_transfer(&t, &ss, &a, transfer(10)).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::CONFLICT, "key_transfer_exists")
    );

    // Kept five minutes: then it is gone, and another may wait.
    let b = transfer_id(3);
    assert_eq!(
        put_transfer(&t, &ss, &b, transfer(10)).await.status,
        StatusCode::CREATED
    );
    t.clock.advance_ms(5 * MIN);
    assert_eq!(
        get_transfer(&t, &ss, &b).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM key_transfers WHERE user_id = $1 AND sealed IS NOT NULL",
            sam.as_str()
        )
        .await,
        0,
        "an expired transfer is cleared when it is asked for"
    );

    // Ten an hour: two so far, eight more, then 429 until the first is an
    // hour old.
    for n in 4..12 {
        let id = transfer_id(n);
        assert_eq!(
            put_transfer(&t, &ss, &id, transfer(10)).await.status,
            StatusCode::CREATED
        );
        assert_eq!(get_transfer(&t, &ss, &id).await.status, StatusCode::OK);
    }
    let r = put_transfer(&t, &ss, &transfer_id(12), transfer(10)).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.error_code(), "rate_limited");
    let wait = (t0 + HOUR - t.clock_ms() + 999) / 1000;
    assert_eq!(r.headers["retry-after"], wait.to_string().as_str());
    t.clock.advance_ms(HOUR - 5 * MIN);
    let (_, ss) = t.sign_in("sam@example.org").await;
    assert_eq!(
        put_transfer(&t, &ss, &transfer_id(12), transfer(10))
            .await
            .status,
        StatusCode::CREATED
    );

    // The rows (ids and times, nothing secret) are swept after an hour.
    let rows = "SELECT COUNT(*) FROM key_transfers WHERE user_id = $1";
    assert_eq!(count_with(&t.state, rows, sam.as_str()).await, 11);
    t.clock.advance_ms(1);
    faro_server::retention::run_once(&t.state).await.unwrap();
    assert_eq!(
        count_with(&t.state, rows, sam.as_str()).await,
        9,
        "the first two, an hour old, are gone"
    );
    t.clock.advance_ms(2 * HOUR);
    faro_server::retention::run_once(&t.state).await.unwrap();
    assert_eq!(count_with(&t.state, rows, sam.as_str()).await, 0);
}

#[tokio::test]
async fn keys_are_required_wherever_the_callers_keys_are_needed() {
    let t = TestApp::new().await;
    let (sam, ss) = t.sign_in("sam@example.org").await;
    let me = t.get("/v1/me", Some(&ss)).await;
    assert_eq!(me.body["has_keys"], false, "{:?}", me.body);

    // A listed group to ask to join, run by someone with keys.
    let (f, fs) = t.sign_in("fac@example.org").await;
    t.create_keys(&f, &fs).await;
    let r = t
        .post("/v1/groups", json!({ "name": "Tuesday" }), Some(&fs))
        .await;
    let gid = r.body["id"].as_str().unwrap().to_owned();
    let r = t
        .call(
            Method::PATCH,
            &format!("/v1/groups/{gid}"),
            Some(json!({ "listed": true })),
            Some(&fs),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    let other = MemberKeys::generate(&t.instance_id(), &sam, t.clock_ms());
    let manifest = other.manifest(&t.instance_id(), &sam, 1, &[], t.clock_ms());
    let cases: Vec<(Method, String, Value)> = vec![
        (Method::POST, "/v1/groups".into(), json!({ "name": "Mine" })),
        (
            Method::POST,
            format!("/v1/groups/{gid}/join-requests"),
            json!({}),
        ),
        (
            Method::POST,
            "/v1/me/invites".into(),
            json!({ "email": "pat@elsewhere.net" }),
        ),
        (Method::POST, "/v1/me/enroll-codes".into(), json!({})),
        (
            Method::PUT,
            "/v1/me/recipient-manifest".into(),
            serde_json::to_value(&manifest).unwrap(),
        ),
        (Method::POST, "/v1/me/keys/replace".into(), other.put_body()),
        (
            Method::PUT,
            format!("/v1/me/key-transfers/{}", transfer_id(1)),
            transfer(10),
        ),
    ];
    for (method, path, body) in cases {
        let r = t.call(method.clone(), &path, Some(body), Some(&ss)).await;
        assert_eq!(
            (r.status, r.error_code()),
            (StatusCode::CONFLICT, "keys_required"),
            "{method} {path}: {:?}",
            r.body
        );
    }
    // Nothing was made along the way.
    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM group_join_requests WHERE user_id = $1",
            sam.as_str()
        )
        .await,
        0
    );

    // With keys, the same calls go through.
    t.create_keys(&sam, &ss).await;
    let me = t.get("/v1/me", Some(&ss)).await;
    assert_eq!(me.body["has_keys"], true);
    let r = t
        .post(
            &format!("/v1/groups/{gid}/join-requests"),
            json!({}),
            Some(&ss),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let r = t
        .post("/v1/groups", json!({ "name": "Mine" }), Some(&ss))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);

    // A member whose keys are gone can't approve an ally.
    let sk = t.keys_of(&sam, &ss).await;
    let m1 = sk.manifest(&t.instance_id(), &sam, 1, &[], t.clock_ms());
    assert_eq!(t.put_manifest(&ss, &m1).await.status, StatusCode::CREATED);
    let token = t.invite(&ss, "pat@elsewhere.net").await;
    let (pat, ps) = t.sign_in("pat@elsewhere.net").await;
    let pk = t.create_keys(&pat, &ps).await;
    assert_eq!(t.accept(&token, &ps).await.status, StatusCode::CREATED);
    sqlx::query("UPDATE account_keys SET revoked_at = 1 WHERE user_id = $1")
        .bind(sam.as_str())
        .execute(t.state.db().pool())
        .await
        .unwrap();
    let r = t.approve(&sam, &sk, &ss, &pat, &pk.public()).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::CONFLICT, "keys_required")
    );
    let _ = f;
}
