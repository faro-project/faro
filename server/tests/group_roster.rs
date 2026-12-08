//! The group roster log, snapshots and epoch keys (docs/GROUPS.md §10.3,
//! §10.5, §19 "Phase C"): what the instance accepts and serves, and that it
//! stops serving a departed participant at once. Everyone's keys in a group
//! are their account keys (PROTOCOL.md §15.6).

mod common;

use axum::http::{Method, StatusCode};
use common::roster::{entry, sealed_for};
use common::*;
use faro_crypto::roster::{new_epoch, open_epoch_key};
use faro_crypto::{EncryptionKeypair, SigningKey};
use faro_proto::encoding::b64_decode;
use faro_proto::keys::{AccountPublicKeys, Signed};
use faro_proto::roster::{RosterChange, RosterEntry, RosterState};
use faro_proto::{Hash32, UserId};
use serde_json::{json, Value};

struct Person {
    id: UserId,
    s: String,
    email: String,
}

async fn person(t: &TestApp, name: &str) -> Person {
    let email = format!("{name}@example.org");
    let (id, s) = t.sign_in(&email).await;
    Person { id, s, email }
}

async fn group_by(t: &TestApp, f: &Person) -> String {
    let r = t
        .post("/v1/groups", json!({ "name": "Tuesday" }), Some(&f.s))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    r.body["id"].as_str().unwrap().to_owned()
}

async fn join(t: &TestApp, by: &Person, gid: &str, p: &Person) {
    let r = t
        .post(
            &format!("/v1/groups/{gid}/invites"),
            json!({ "emails": [p.email] }),
            Some(&by.s),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    wait_for_mail(t, &p.email, "/group-invite#token=").await;
    let token = token_from_email(r.body["invites"][0]["invite_url"].as_str().unwrap()).unwrap();
    let a = t
        .post(
            &format!("/v1/group-invites/{token}/accept"),
            json!({}),
            Some(&p.s),
        )
        .await;
    assert_eq!(a.status, StatusCode::CREATED, "{:?}", a.body);
}

/// `by` invites `p`, who tries to accept: the token and the answer.
async fn try_join(t: &TestApp, by: &Person, gid: &str, p: &Person) -> (String, Resp) {
    let r = t
        .post(
            &format!("/v1/groups/{gid}/invites"),
            json!({ "emails": [p.email] }),
            Some(&by.s),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let token = token_from_email(r.body["invites"][0]["invite_url"].as_str().unwrap()).unwrap();
    let a = t
        .post(
            &format!("/v1/group-invites/{token}/accept"),
            json!({}),
            Some(&p.s),
        )
        .await;
    (token, a)
}

/// The roster as `as_`'s client sees it (`common::roster::roster`).
async fn roster(t: &TestApp, gid: &str, as_: &Person) -> RosterState {
    common::roster::roster(t, gid, &as_.s).await
}

async fn pending(t: &TestApp, gid: &str, as_: &Person) -> Value {
    common::roster::pending(t, gid, &as_.s).await
}

async fn post_entry(
    t: &TestApp,
    gid: &str,
    by: &Person,
    e: &Signed<RosterEntry>,
    keys: Vec<Value>,
) -> Resp {
    t.post(
        &format!("/v1/groups/{gid}/roster"),
        json!({ "entry": e, "epoch_keys": keys }),
        Some(&by.s),
    )
    .await
}

/// What `f`'s client does on opening the group
/// (`common::roster::sign_pending`).
async fn sign_pending(t: &TestApp, gid: &str, f: &Person, sk: &SigningKey) -> Vec<(u64, [u8; 32])> {
    common::roster::sign_pending(t, gid, (&f.id, &f.s), sk).await
}

async fn my_epoch_key(t: &TestApp, gid: &str, p: &Person, epoch: Option<u64>) -> Resp {
    let path = match epoch {
        Some(n) => format!("/v1/groups/{gid}/epoch-key?epoch={n}"),
        None => format!("/v1/groups/{gid}/epoch-key"),
    };
    t.get(&path, Some(&p.s)).await
}

#[tokio::test]
async fn genesis_join_leave_and_epoch_keys() {
    let t = TestApp::new().await;
    let f = person(&t, "fac").await;
    let fk = t.create_member_keys(&f.id, &f.s).await;
    let gid = group_by(&t, &f).await;

    // Before the first entry: the creator's join is pending.
    let p = pending(&t, &gid, &f).await;
    assert!(p["head"].is_null());
    assert_eq!(p["changes"].as_array().unwrap().len(), 1);
    assert_eq!(p["changes"][0]["kind"], "join");
    assert_eq!(p["changes"][0]["role"], "facilitator");

    let keys = sign_pending(&t, &gid, &f, &fk.sign).await;
    assert_eq!(keys.len(), 1);
    let state = roster(&t, &gid, &f).await;
    assert_eq!(state.next_seq, 1);
    assert_eq!(state.epoch, 1);

    // The facilitator's epoch key opens against the signed commitment.
    let r = my_epoch_key(&t, &gid, &f, None).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let sealed = b64_decode(r.body["sealed_key"].as_str().unwrap()).unwrap();
    let k = open_epoch_key(
        &fk.enc,
        &sealed,
        &t.instance_id(),
        &gid,
        1,
        &state.epoch_key_check,
    )
    .unwrap();
    assert_eq!(*k, keys[0].1);

    // Someone with no keys can't join (PROTOCOL.md §15.2): everyone in a
    // roster has a signing key. Once they make their account keys, their
    // join is pending with those keys, served together for the
    // facilitator's browser to check, and signing it rotates.
    let a = person(&t, "ally").await;
    let (token, r) = try_join(&t, &f, &gid, &a).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.body);
    assert_eq!(r.error_code(), "keys_required");
    // The invitation isn't used up by the refusal.
    let a_keys = t.create_keys(&a.id, &a.s).await;
    let r = t
        .post(
            &format!("/v1/group-invites/{token}/accept"),
            json!({}),
            Some(&a.s),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let p = pending(&t, &gid, &f).await;
    assert!(p["waiting_for_keys"].as_array().unwrap().is_empty());
    assert_eq!(p["changes"][0]["kind"], "join");
    assert_eq!(p["changes"][0]["sign_pubkey"], json!(a_keys.sign.public()));
    assert_eq!(p["changes"][0]["enc_pubkey"], json!(a_keys.enc.public()));
    assert_eq!(p["bindings"].as_object().unwrap().len(), 1);
    let served = AccountPublicKeys {
        sign_pubkey: serde_json::from_value(p["changes"][0]["sign_pubkey"].clone()).unwrap(),
        enc_pubkey: serde_json::from_value(p["changes"][0]["enc_pubkey"].clone()).unwrap(),
        enc_binding: serde_json::from_value(p["bindings"][a.id.as_str()].clone()).unwrap(),
    };
    assert_eq!(served, a_keys.public());
    faro_crypto::verify_account_keys(&t.instance_id(), &a.id, &served).unwrap();
    assert_eq!(
        p["posting_paused"], false,
        "a pending join doesn't pause posting"
    );
    let keys = sign_pending(&t, &gid, &f, &fk.sign).await;
    assert_eq!(keys[0].0, 2);
    let state = roster(&t, &gid, &a).await;
    assert_eq!(state.members.len(), 2);

    // The joiner gets the new epoch only.
    let r = my_epoch_key(&t, &gid, &a, None).await;
    assert_eq!(r.body["epoch"], 2);
    let sealed = b64_decode(r.body["sealed_key"].as_str().unwrap()).unwrap();
    open_epoch_key(
        &a_keys.enc,
        &sealed,
        &t.instance_id(),
        &gid,
        2,
        &state.epoch_key_check,
    )
    .unwrap();
    assert_eq!(
        my_epoch_key(&t, &gid, &a, Some(1)).await.status,
        StatusCode::NOT_FOUND
    );

    // They leave: at once, nothing in the group is served to them, before
    // any facilitator has signed anything.
    let r = t
        .call(
            Method::DELETE,
            &format!("/v1/groups/{gid}/me"),
            None,
            Some(&a.s),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    for path in [
        format!("/v1/groups/{gid}/roster"),
        format!("/v1/groups/{gid}/roster/pending"),
        format!("/v1/groups/{gid}/epoch-key"),
        format!("/v1/groups/{gid}/epoch-key?epoch=2"),
    ] {
        assert_eq!(
            t.get(&path, Some(&a.s)).await.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    let p = pending(&t, &gid, &f).await;
    assert_eq!(p["posting_paused"], true);
    assert_eq!(p["changes"][0]["kind"], "leave");

    // A rotation that still seals to them is refused.
    let state = roster(&t, &gid, &f).await;
    let (e, key) = entry(&t, &state, &f.id, vec![]);
    let e = RosterEntry {
        epoch: Some(new_epoch(&t.instance_id(), &gid, 3).1),
        ..e
    };
    assert!(key.is_none());
    let signed = fk.sign.endorse(e);
    let r = post_entry(&t, &gid, &f, &signed, sealed_for(&state, &signed, &[1; 32])).await;
    assert_eq!(r.error_code(), "roster_still_lists_departed");

    let keys = sign_pending(&t, &gid, &f, &fk.sign).await;
    assert_eq!(keys[0].0, 3);
    let state = roster(&t, &gid, &f).await;
    assert_eq!(state.members.len(), 1);
    assert_eq!(pending(&t, &gid, &f).await["posting_paused"], false);
}

#[tokio::test]
async fn the_instance_refuses_bad_entries() {
    let t = TestApp::new().await;
    let f = person(&t, "fac").await;
    let fk = t.create_member_keys(&f.id, &f.s).await;
    let gid = group_by(&t, &f).await;
    let m = person(&t, "member").await;
    let mk = t.create_member_keys(&m.id, &m.s).await;
    join(&t, &f, &gid, &m).await;
    sign_pending(&t, &gid, &f, &fk.sign).await;
    let state = roster(&t, &gid, &f).await;
    assert_eq!(state.members.len(), 2);

    // A participant can't post, even a well-signed entry.
    let (e, _) = entry(
        &t,
        &state,
        &m.id,
        vec![RosterChange::Role {
            user_id: m.id.clone(),
            role: faro_proto::roster::GroupRole::Facilitator,
        }],
    );
    let r = post_entry(&t, &gid, &m, &mk.sign.endorse(e), vec![]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // A join or key change without a signing key: refused before anything
    // else (PROTOCOL.md §15.6).
    let (e, _) = entry(
        &t,
        &state,
        &f.id,
        vec![RosterChange::Keys {
            user_id: m.id.clone(),
            enc_pubkey: mk.enc.public(),
            sign_pubkey: None,
        }],
    );
    let r = post_entry(&t, &gid, &f, &fk.sign.endorse(e), vec![]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
    assert_eq!(r.error_code(), "invalid_roster_entry");

    // Keys other than the account's: refused.
    let (e, key) = entry(
        &t,
        &state,
        &f.id,
        vec![RosterChange::Keys {
            user_id: m.id.clone(),
            enc_pubkey: EncryptionKeypair::generate().public(),
            sign_pubkey: Some(mk.sign.public()),
        }],
    );
    let signed = fk.sign.endorse(e);
    let sealed = key
        .map(|k| sealed_for(&state, &signed, &k))
        .unwrap_or_default();
    let r = post_entry(&t, &gid, &f, &signed, sealed).await;
    assert_eq!(r.error_code(), "roster_keys_mismatch", "{:?}", r.body);

    // Adding a reader the group doesn't have (as a compromised client or
    // instance would): refused.
    let evil = EncryptionKeypair::generate();
    let add = vec![RosterChange::Join {
        user_id: UserId::new("usr_evil"),
        role: faro_proto::roster::GroupRole::Participant,
        enc_pubkey: evil.public(),
        sign_pubkey: Some(SigningKey::generate().public()),
    }];
    let (e, key) = entry(&t, &state, &f.id, add);
    let signed = fk.sign.endorse(e);
    let r = post_entry(
        &t,
        &gid,
        &f,
        &signed,
        sealed_for(&state, &signed, &key.unwrap()),
    )
    .await;
    assert_eq!(r.error_code(), "roster_not_participant");

    // A forged signature, a fork and a rollback.
    let role = vec![RosterChange::Role {
        user_id: m.id.clone(),
        role: faro_proto::roster::GroupRole::Facilitator,
    }];
    let (e, _) = entry(&t, &state, &f.id, role.clone());
    let r = post_entry(&t, &gid, &f, &mk.sign.endorse(e.clone()), vec![]).await;
    assert_eq!(r.error_code(), "invalid_roster_entry");
    let forked = RosterEntry {
        prev_hash: Hash32::ZERO,
        ..e.clone()
    };
    let r = post_entry(&t, &gid, &f, &fk.sign.endorse(forked), vec![]).await;
    assert_eq!(r.error_code(), "roster_conflict");
    let old = RosterEntry {
        seq: 0,
        ..e.clone()
    };
    let r = post_entry(&t, &gid, &f, &fk.sign.endorse(old), vec![]).await;
    assert_eq!(r.error_code(), "roster_conflict");
    // A role the group doesn't have.
    let r = post_entry(&t, &gid, &f, &fk.sign.endorse(e), vec![]).await;
    assert_eq!(r.error_code(), "roster_keys_mismatch");

    // A rotation must seal to everyone.
    let (e, key) = entry(&t, &state, &f.id, vec![]);
    assert!(key.is_none());
    let e = RosterEntry {
        epoch: Some(new_epoch(&t.instance_id(), &gid, state.epoch + 1).1),
        ..e
    };
    let signed = fk.sign.endorse(e);
    let mut sealed = sealed_for(&state, &signed, &[2; 32]);
    sealed.pop();
    let r = post_entry(&t, &gid, &f, &signed, sealed).await;
    assert_eq!(r.error_code(), "invalid_epoch_keys");
    let r = post_entry(&t, &gid, &f, &signed, sealed_for(&state, &signed, &[2; 32])).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    // The same entry again is a conflict.
    let r = post_entry(&t, &gid, &f, &signed, sealed_for(&state, &signed, &[2; 32])).await;
    assert_eq!(r.error_code(), "roster_conflict");
}

#[tokio::test]
async fn snapshots_and_facilitators_sign_with_their_account_keys() {
    let t = TestApp::new().await;
    let f = person(&t, "fac").await;
    let fk = t.create_member_keys(&f.id, &f.s).await;
    let gid = group_by(&t, &f).await;
    // Someone who is not a member: their account keys sign as well.
    let a = person(&t, "ally").await;
    let a_keys = t.create_keys(&a.id, &a.s).await;
    join(&t, &f, &gid, &a).await;
    sign_pending(&t, &gid, &f, &fk.sign).await;

    // A snapshot at the head.
    let state = roster(&t, &gid, &f).await;
    let snap = fk
        .sign
        .endorse(state.snapshot(t.clock_ms(), f.id.clone()).unwrap());
    let r = t
        .post(
            &format!("/v1/groups/{gid}/roster/snapshot"),
            serde_json::to_value(&snap).unwrap(),
            Some(&f.s),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let r = t
        .get(&format!("/v1/groups/{gid}/roster/snapshot"), Some(&a.s))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let back: Signed<faro_proto::roster::RosterSnapshot> =
        serde_json::from_value(r.body.clone()).unwrap();
    assert_eq!(faro_crypto::roster::verify_snapshot(&back).unwrap(), state);
    assert_eq!(roster_page(&t, &gid, &a).await["latest_snapshot_seq"], 0);
    // One that isn't the head's roster is refused.
    let mut wrong = state.snapshot(t.clock_ms(), f.id.clone()).unwrap();
    wrong.members.retain(|m| m.user_id == f.id);
    let r = t
        .post(
            &format!("/v1/groups/{gid}/roster/snapshot"),
            serde_json::to_value(fk.sign.endorse(wrong)).unwrap(),
            Some(&f.s),
        )
        .await;
    assert_eq!(r.error_code(), "roster_conflict");

    // They become a facilitator (offered, then accepted). Nothing is made
    // for it: their signing key is in the roster since they joined, so the
    // only change is the role.
    let r = t
        .call(
            Method::PUT,
            &format!("/v1/groups/{gid}/participants/{}/role", a.id),
            Some(json!({ "facilitator": true })),
            Some(&f.s),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = t
        .post(
            &format!("/v1/groups/{gid}/facilitator-offer/accept"),
            json!({}),
            Some(&a.s),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let p = pending(&t, &gid, &f).await;
    assert_eq!(p["changes"].as_array().unwrap().len(), 1);
    assert_eq!(p["changes"][0]["kind"], "role");
    assert!(p["bindings"].as_object().unwrap().is_empty());
    sign_pending(&t, &gid, &f, &fk.sign).await;
    let state = roster(&t, &gid, &a).await;
    assert!(state.is_facilitator(&a.id));
    assert_eq!(
        state.member(&a.id).unwrap().sign_pubkey,
        Some(a_keys.sign.public())
    );

    // Now the ally-only facilitator can sign: the original one leaves
    // (after stepping down is impossible as the last one, they are not).
    let r = t
        .call(
            Method::DELETE,
            &format!("/v1/groups/{gid}/me"),
            None,
            Some(&f.s),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let a_as_f = Person {
        id: a.id.clone(),
        s: a.s.clone(),
        email: a.email.clone(),
    };
    let keys = sign_pending(&t, &gid, &a_as_f, &a_keys.sign).await;
    assert_eq!(keys.len(), 1);
    let state = roster(&t, &gid, &a).await;
    assert_eq!(state.members.len(), 1);

    // Version 1's routes for keys of people without member keys are gone
    // (PROTOCOL.md §15.2, "Retired").
    for (method, path) in [
        (Method::PUT, "/v1/me/ally-key"),
        (Method::GET, "/v1/me/ally-key"),
        (Method::GET, "/v1/me/group-sign-key"),
        (Method::PUT, "/v1/me/group-sign-key"),
    ] {
        let r = t
            .call(method.clone(), path, Some(json!({})), Some(&a.s))
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
}

async fn roster_page(t: &TestApp, gid: &str, p: &Person) -> Value {
    t.get(&format!("/v1/groups/{gid}/roster"), Some(&p.s))
        .await
        .body
}
