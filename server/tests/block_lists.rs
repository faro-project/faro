//! Block lists and device inbox keys (docs/BLOCKING.md §6): who may write and
//! read, the version chain and its race, sizes, the inbox key signature, the
//! heartbeat hint and what deletion removes.

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use faro_crypto::{seal_block_list, EncryptionKeypair, Recipient};
use faro_proto::api::{DeviceState, HeartbeatResponse};
use faro_proto::block::{
    device_recipient, BlockList, DeviceInboxKey, SealedBlockList, DEFAULT_BLOCK_DELAY_SECS,
};
use faro_proto::{EncPublicKey, Hash32, UserId};
use faro_server::deletion;
use serde_json::{json, Value};

const SAM: &str = "sam@example.org";
const PUT_KEY: &str = "/v1/devices/self/inbox-key";
const DEVICE_LIST: &str = "/v1/devices/self/block-list";
const MY_LIST: &str = "/v1/me/block-list";
const HOLD: i64 = 7 * 24 * 3600 * 1000;

/// A sealed list as the browser would upload it: signed by the member key,
/// sealed to the member's own key.
fn sealed(
    t: &TestApp,
    member: &UserId,
    keys: &MemberKeys,
    version: u64,
    prev: Hash32,
) -> SealedBlockList {
    let list = keys.sign.endorse(BlockList {
        instance_id: t.instance_id(),
        member_id: member.clone(),
        version,
        prev_hash: prev,
        issued_at_ms: t.clock_ms(),
        delay_secs: DEFAULT_BLOCK_DELAY_SECS,
        categories: vec!["adult".into()],
        sites: vec!["example.com".into()],
        allowed: vec![],
    });
    seal_block_list(
        &list,
        &[Recipient {
            user_id: member.clone(),
            pubkey: keys.enc.public(),
        }],
    )
    .expect("seal")
}

async fn put_list(t: &TestApp, s: &str, l: &SealedBlockList) -> Resp {
    t.call(
        Method::PUT,
        MY_LIST,
        Some(serde_json::to_value(l).unwrap()),
        Some(s),
    )
    .await
}

fn inbox_key(
    t: &TestApp,
    d: &TestDevice,
    created_at_ms: i64,
) -> faro_proto::keys::Signed<DeviceInboxKey> {
    d.key.endorse(DeviceInboxKey {
        instance_id: t.instance_id(),
        member_id: d.member_id.clone(),
        device_id: d.id.clone(),
        inbox_pubkey: EncryptionKeypair::generate().public(),
        created_at_ms,
    })
}

async fn put_key(t: &TestApp, d: &TestDevice, k: &impl serde::Serialize) -> Resp {
    let body = serde_json::to_vec(k).unwrap();
    t.device_call(d, Method::PUT, PUT_KEY, &body).await
}

async fn device_list(t: &TestApp, d: &TestDevice) -> Resp {
    t.device_call(d, Method::GET, DEVICE_LIST, b"").await
}

/// A second member with an endorsed device.
async fn other_member(t: &TestApp) -> (UserId, String, MemberKeys, TestDevice) {
    let (id, s) = t.sign_in("kim@example.org").await;
    let keys = t.create_member_keys(&id, &s).await;
    let code = t.enroll_code(&s).await;
    let dev = t.enroll(&code, &keys.enc).await;
    assert_eq!(t.endorse(&dev, &keys, &s).await.status, StatusCode::OK);
    (id, s, keys, dev)
}

#[tokio::test]
async fn the_chain_is_exactly_latest_plus_one_with_a_matching_prev_hash() {
    let t = TestApp::new().await;
    let (m, s, keys, _dev) = t.active_device().await;
    assert_eq!(t.get(MY_LIST, Some(&s)).await.status, StatusCode::NOT_FOUND);

    // Version 1 follows the zero hash; anything else is refused.
    let v1 = sealed(&t, &m, &keys, 1, Hash32::ZERO);
    let r = put_list(&t, &s, &v1).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(r.body["version"], 1);
    let got = t.get(MY_LIST, Some(&s)).await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(
        serde_json::from_value::<SealedBlockList>(got.body).unwrap(),
        v1
    );

    // Replay of the current version, a skipped version, a rollback to 0.
    for v in [1, 3, 0] {
        let mut l = sealed(&t, &m, &keys, 2, v1.hash);
        l.version = v;
        if v == 1 {
            l.prev_hash = Hash32::ZERO;
        }
        let r = put_list(&t, &s, &l).await;
        assert!(
            matches!(
                r.error_code(),
                "block_list_version_mismatch" | "invalid_block_list"
            ),
            "v{v}: {:?}",
            r.body
        );
        assert_ne!(r.status, StatusCode::CREATED);
    }
    // The right version with a wrong prev_hash.
    let r = put_list(&t, &s, &sealed(&t, &m, &keys, 2, Hash32([7; 32]))).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "block_list_prev_mismatch");
    // Version 1 again, even with the zero hash, is a replay.
    let r = put_list(&t, &s, &sealed(&t, &m, &keys, 1, Hash32::ZERO)).await;
    assert_eq!(r.error_code(), "block_list_version_mismatch");

    let v2 = sealed(&t, &m, &keys, 2, v1.hash);
    assert_eq!(put_list(&t, &s, &v2).await.status, StatusCode::CREATED);
    let got = t.get(MY_LIST, Some(&s)).await;
    assert_eq!(got.body["version"], 2);
    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM block_lists WHERE member_id = $1",
            m.as_str()
        )
        .await,
        2
    );
}

#[tokio::test]
async fn two_uploads_of_one_version_race_and_exactly_one_wins() {
    let t = TestApp::new().await;
    let (m, s, keys, _dev) = t.active_device().await;
    let a = sealed(&t, &m, &keys, 1, Hash32::ZERO);
    let b = sealed(&t, &m, &keys, 1, Hash32::ZERO);
    assert_ne!(a.hash, Hash32::ZERO);
    let (ra, rb) = tokio::join!(put_list(&t, &s, &a), put_list(&t, &s, &b));
    let mut codes = [ra.status, rb.status];
    codes.sort();
    assert_eq!(codes, [StatusCode::CREATED, StatusCode::CONFLICT]);
    let loser = if ra.status == StatusCode::CONFLICT {
        &ra
    } else {
        &rb
    };
    assert!(matches!(
        loser.error_code(),
        "block_list_version_mismatch" | "block_list_prev_mismatch"
    ));
    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM block_lists WHERE member_id = $1",
            m.as_str()
        )
        .await,
        1
    );
}

#[tokio::test]
async fn bad_structure_and_oversize_uploads_are_refused_and_store_nothing() {
    let t = TestApp::new().await;
    let (m, s, keys, _dev) = t.active_device().await;

    // No envelopes.
    let mut l = sealed(&t, &m, &keys, 1, Hash32::ZERO);
    l.item.envelopes.clear();
    let r = put_list(&t, &s, &l).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.error_code(), "invalid_block_list");
    // Version 1 must not name a previous list.
    let l = sealed(&t, &m, &keys, 1, Hash32::ZERO);
    let mut bad = l.clone();
    bad.prev_hash = Hash32([1; 32]);
    assert_eq!(
        put_list(&t, &s, &bad).await.error_code(),
        "invalid_block_list"
    );
    // Not JSON of the right shape.
    let r = t
        .call(Method::PUT, MY_LIST, Some(json!({"version": 1})), Some(&s))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // More than the limit is refused before parsing: 413.
    let big = "A".repeat(faro_proto::block::MAX_BLOCK_LIST_FETCH_BYTES + 1);
    let r = t
        .call(
            Method::PUT,
            MY_LIST,
            Some(json!({ "version": 1, "padding": big })),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    // A ciphertext over its own limit, inside the body limit: 400.
    let mut l = sealed(&t, &m, &keys, 1, Hash32::ZERO);
    l.item.ciphertext = vec![0; faro_proto::block::MAX_BLOCK_LIST_CIPHERTEXT + 1];
    let r = put_list(&t, &s, &l).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
    assert_eq!(r.error_code(), "invalid_block_list");

    assert_eq!(count(&t.state, "SELECT COUNT(*) FROM block_lists").await, 0);
}

#[tokio::test]
async fn only_the_member_writes_and_reads_their_own_list() {
    let t = TestApp::new().await;
    let (m, s, keys, dev) = t.active_device().await;
    let (_k, ks, _kk, kim_dev) = other_member(&t).await;
    let (_admin, admin_s) = t.setup_admin("root@example.org").await;
    let l = sealed(&t, &m, &keys, 1, Hash32::ZERO);

    // Not signed in: no read, no write.
    assert_eq!(
        t.call(
            Method::PUT,
            MY_LIST,
            Some(serde_json::to_value(&l).unwrap()),
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(t.get(MY_LIST, None).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(put_list(&t, &s, &l).await.status, StatusCode::CREATED);

    // Everyone else gets the 404 a member without a list gets: another
    // member, an instance admin, and another member's device.
    assert_eq!(
        t.get(MY_LIST, Some(&ks)).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.get(MY_LIST, Some(&admin_s)).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        device_list(&t, &kim_dev).await.status,
        StatusCode::NOT_FOUND
    );
    // No route reads a list by member id.
    let path = format!("/v1/members/{m}/block-list");
    assert_eq!(
        t.get(&path, Some(&admin_s)).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(t.get(&path, Some(&s)).await.status, StatusCode::NOT_FOUND);

    // The member's own endorsed device reads it, and only with its credentials.
    let r = device_list(&t, &dev).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        serde_json::from_value::<SealedBlockList>(r.body).unwrap(),
        l
    );
    assert_eq!(
        t.get(DEVICE_LIST, Some(&s)).await.status,
        StatusCode::UNAUTHORIZED
    );
    let bad = dev.request_as(
        "x".repeat(43).as_str(),
        &dev.id,
        &dev.key,
        Method::GET,
        DEVICE_LIST,
        b"",
        t.clock_ms(),
    );
    assert_eq!(t.send(bad).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_device_waiting_for_endorsement_gets_no_list_and_no_hint() {
    let t = TestApp::new().await;
    let (m, s, keys, active) = t.active_device().await;
    let l = sealed(&t, &m, &keys, 1, Hash32::ZERO);
    assert_eq!(put_list(&t, &s, &l).await.status, StatusCode::CREATED);
    let code = t.enroll_code(&s).await;
    let pending = t.enroll(&code, &keys.enc).await;

    let r = device_list(&t, &pending).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.error_code(), "device_pending_endorsement");
    let hb = t.heartbeat(&pending, DeviceState::Active).await;
    assert_eq!(hb.status, StatusCode::OK);
    assert!(hb.body.get("block_list_version").is_none(), "{:?}", hb.body);
    // The endorsed device is told.
    let hb: HeartbeatResponse =
        serde_json::from_value(t.heartbeat(&active, DeviceState::Active).await.body).unwrap();
    assert_eq!(hb.block_list_version, Some(1));
}

#[tokio::test]
async fn heartbeats_carry_the_latest_version() {
    let t = TestApp::new().await;
    let (m, s, keys, dev) = t.active_device().await;
    let hb = |r: Resp| serde_json::from_value::<HeartbeatResponse>(r.body).unwrap();
    let r = t.heartbeat(&dev, DeviceState::Active).await;
    assert!(r.body.get("block_list_version").is_none());
    assert_eq!(hb(r).block_list_version, None);

    let v1 = sealed(&t, &m, &keys, 1, Hash32::ZERO);
    put_list(&t, &s, &v1).await;
    let r = t.heartbeat(&dev, DeviceState::Active).await;
    assert_eq!(hb(r).block_list_version, Some(1));
    put_list(&t, &s, &sealed(&t, &m, &keys, 2, v1.hash)).await;
    let r = t.heartbeat(&dev, DeviceState::Active).await;
    assert_eq!(hb(r).block_list_version, Some(2));

    // Another member's device hears nothing about Sam's list.
    let (_k, _ks, _kk, kim_dev) = other_member(&t).await;
    let r = t.heartbeat(&kim_dev, DeviceState::Active).await;
    assert!(r.body.get("block_list_version").is_none());
}

#[tokio::test]
async fn old_versions_are_pruned() {
    let t = TestApp::new().await;
    let (m, s, keys, _dev) = t.active_device().await;
    let mut prev = Hash32::ZERO;
    for v in 1..=12u64 {
        let l = sealed(&t, &m, &keys, v, prev);
        assert_eq!(put_list(&t, &s, &l).await.status, StatusCode::CREATED);
        prev = l.hash;
    }
    let kept = count_with(
        &t.state,
        "SELECT COUNT(*) FROM block_lists WHERE member_id = $1",
        m.as_str(),
    )
    .await;
    assert_eq!(kept, faro_server::db::repo::block_lists::KEPT_VERSIONS);
    assert_eq!(t.get(MY_LIST, Some(&s)).await.body["version"], 12);
}

fn devices_of(r: &Resp) -> Vec<Value> {
    r.body.as_array().expect("device list").clone()
}

#[tokio::test]
async fn a_device_publishes_its_inbox_key_and_only_its_member_sees_it() {
    let t = TestApp::new().await;
    let (_m, s, _keys, dev) = t.active_device().await;
    let (_k, ks, _kk, _kim_dev) = other_member(&t).await;
    let (_admin, admin_s) = t.setup_admin("root@example.org").await;

    // Nothing yet.
    let list = devices_of(&t.get("/v1/me/devices", Some(&s)).await);
    assert!(list[0].get("inbox_key").is_none());

    let k = inbox_key(&t, &dev, 10);
    let r = put_key(&t, &dev, &k).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let list = devices_of(&t.get("/v1/me/devices", Some(&s)).await);
    assert_eq!(list.len(), 1);
    let got: faro_proto::keys::Signed<DeviceInboxKey> =
        serde_json::from_value(list[0]["inbox_key"].clone()).unwrap();
    assert_eq!(got, k);

    // Another member's list and an admin's list show none of it.
    for other in [&ks, &admin_s] {
        let r = t.get("/v1/me/devices", Some(other)).await;
        assert!(!r.raw.windows(8).any(|w| w == b"inbox_ke"), "{:?}", r.body);
    }

    // Replacing it with a newer one works; an older one doesn't come back.
    let k2 = inbox_key(&t, &dev, 20);
    assert_eq!(put_key(&t, &dev, &k2).await.status, StatusCode::NO_CONTENT);
    let r = put_key(&t, &dev, &k).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "stale_inbox_key");
    // The same one again is harmless.
    assert_eq!(put_key(&t, &dev, &k2).await.status, StatusCode::NO_CONTENT);
    let list = devices_of(&t.get("/v1/me/devices", Some(&s)).await);
    let got: faro_proto::keys::Signed<DeviceInboxKey> =
        serde_json::from_value(list[0]["inbox_key"].clone()).unwrap();
    assert_eq!(got, k2);
    assert_eq!(
        count(&t.state, "SELECT COUNT(*) FROM device_inbox_keys").await,
        1
    );
}

#[tokio::test]
async fn a_pending_device_may_publish_its_key_before_approval() {
    let t = TestApp::new().await;
    let (_m, s, keys, _active) = t.active_device().await;
    let code = t.enroll_code(&s).await;
    let pending = t.enroll(&code, &keys.enc).await;
    let r = put_key(&t, &pending, &inbox_key(&t, &pending, 1)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let list = devices_of(&t.get("/v1/me/devices", Some(&s)).await);
    assert_eq!(
        list.iter().filter(|d| d.get("inbox_key").is_some()).count(),
        1
    );
}

#[tokio::test]
async fn inbox_keys_are_checked_against_the_device_and_its_signature() {
    let t = TestApp::new().await;
    let (m, _s, _keys, dev) = t.active_device().await;
    let good = inbox_key(&t, &dev, 5);
    let mut rejected = 0;
    let mut check = |r: Resp, code: &str| {
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{code}: {:?}", r.body);
        assert_eq!(r.error_code(), code);
        rejected += 1;
    };

    // Signed by another key.
    let forged = faro_crypto::SigningKey::generate().endorse(good.body.clone());
    check(put_key(&t, &dev, &forged).await, "bad_inbox_key_signature");
    // A tampered key under the right signature.
    let mut tampered = good.clone();
    tampered.body.inbox_pubkey = EncryptionKeypair::generate().public();
    check(
        put_key(&t, &dev, &tampered).await,
        "bad_inbox_key_signature",
    );
    // Another device, member or instance, correctly signed.
    for body in [
        DeviceInboxKey {
            device_id: faro_proto::DeviceId::new("dev_someoneelse"),
            ..good.body.clone()
        },
        DeviceInboxKey {
            member_id: UserId::new("usr_someoneelse"),
            ..good.body.clone()
        },
        DeviceInboxKey {
            instance_id: faro_proto::InstanceId::new("inst_other"),
            ..good.body.clone()
        },
    ] {
        check(
            put_key(&t, &dev, &dev.key.endorse(body)).await,
            "inbox_key_mismatch",
        );
    }
    // A malformed id fails structure first.
    let bad_id = dev.key.endorse(DeviceInboxKey {
        member_id: UserId::new("nope"),
        ..good.body.clone()
    });
    check(put_key(&t, &dev, &bad_id).await, "invalid_inbox_key");
    // A key anyone could open.
    let weak = dev.key.endorse(DeviceInboxKey {
        inbox_pubkey: EncPublicKey([0; 32]),
        ..good.body.clone()
    });
    check(put_key(&t, &dev, &weak).await, "weak_inbox_key");
    assert_eq!(rejected, 7);
    assert_eq!(
        count(&t.state, "SELECT COUNT(*) FROM device_inbox_keys").await,
        0
    );

    // Oversize: refused before parsing.
    let body = vec![b' '; 2 * 1024];
    let r = t.device_call(&dev, Method::PUT, PUT_KEY, &body).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    // No device credentials, or a session instead of a device.
    let r = t
        .call(
            Method::PUT,
            PUT_KEY,
            Some(serde_json::to_value(&good).unwrap()),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Another member's device can't publish a key for this member's device.
    let (_k, _ks, _kk, kim_dev) = other_member(&t).await;
    let r = put_key(&t, &kim_dev, &good).await;
    assert_eq!(r.error_code(), "inbox_key_mismatch");
    let _ = m;
    assert_eq!(
        count(&t.state, "SELECT COUNT(*) FROM device_inbox_keys").await,
        0
    );
}

#[tokio::test]
async fn removing_a_device_deletes_its_inbox_key() {
    let t = TestApp::new().await;
    let (_m, s, keys, dev) = t.active_device().await;
    let code = t.enroll_code(&s).await;
    let second = t.enroll(&code, &keys.enc).await;
    t.endorse(&second, &keys, &s).await;
    put_key(&t, &dev, &inbox_key(&t, &dev, 1)).await;
    put_key(&t, &second, &inbox_key(&t, &second, 1)).await;
    assert_eq!(
        count(&t.state, "SELECT COUNT(*) FROM device_inbox_keys").await,
        2
    );
    let r = t
        .call(
            Method::DELETE,
            &format!("/v1/me/devices/{}", second.id),
            None,
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM device_inbox_keys WHERE device_id = $1",
            second.id.as_str()
        )
        .await,
        0
    );
    assert_eq!(
        count(&t.state, "SELECT COUNT(*) FROM device_inbox_keys").await,
        1
    );
}

#[tokio::test]
async fn deleting_the_account_removes_lists_and_inbox_keys() {
    let t = TestApp::new().await;
    let (m, s, keys, dev) = t.active_device().await;
    let (k, _ks, kim_keys, kim_dev) = other_member(&t).await;
    put_key(&t, &dev, &inbox_key(&t, &dev, 1)).await;
    put_list(&t, &s, &sealed(&t, &m, &keys, 1, Hash32::ZERO)).await;
    put_key(&t, &kim_dev, &inbox_key(&t, &kim_dev, 1)).await;
    let _ = (k, kim_keys);

    let r = t
        .call(
            Method::DELETE,
            "/v1/me",
            Some(json!({ "confirm_email": SAM })),
            Some(&s),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
    t.notify_now().await;
    t.digest_now().await;
    t.clock.advance_ms(HOLD);
    assert_eq!(deletion::run_once(&t.state).await.unwrap().purged, 1);

    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM block_lists WHERE member_id = $1",
            m.as_str()
        )
        .await,
        0
    );
    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM device_inbox_keys WHERE member_id = $1",
            m.as_str()
        )
        .await,
        0
    );
    // Kim's key is untouched.
    assert_eq!(
        count(&t.state, "SELECT COUNT(*) FROM device_inbox_keys").await,
        1
    );
}

#[test]
fn device_recipients_are_device_ids() {
    // The sealing contract the web app and devices share (PROTOCOL.md §12).
    let d = faro_proto::DeviceId::new("dev_abc");
    assert_eq!(device_recipient(&d).as_str(), "dev_abc");
}

async fn heartbeat_applied(t: &TestApp, d: &TestDevice, applied: Option<u64>) -> Resp {
    let hb = d.key.sign_heartbeat(faro_proto::api::Heartbeat {
        instance_id: t.instance_id(),
        device_id: d.id.clone(),
        ts_ms: t.clock_ms(),
        mono_ms: 1,
        boot_id: "boot-1".into(),
        state: DeviceState::Active,
        last_seq: None,
        last_hash: None,
        block_list_applied: applied,
    });
    t.device_post(d, "/v1/heartbeat", &hb).await
}

#[tokio::test]
async fn the_applied_version_is_stored_and_shown_to_the_member_and_allies() {
    let t = TestApp::new().await;
    let (m, s, keys, dev) = t.active_device().await;
    let pat = t.link_ally(&m, &keys, &s, "pat@elsewhere.net").await;

    // No list and nothing reported: neither field, and no ally block.
    let d = devices_of(&t.get("/v1/me/devices", Some(&s)).await);
    assert!(d[0].get("block_list_applied").is_none());
    assert!(d[0].get("block_list_version").is_none());
    assert!(t
        .feed(&m, &pat.session)
        .await
        .body
        .get("block_lists")
        .is_none());

    let v1 = sealed(&t, &m, &keys, 1, Hash32::ZERO);
    put_list(&t, &s, &v1).await;
    let v2 = sealed(&t, &m, &keys, 2, v1.hash);
    put_list(&t, &s, &v2).await;

    // A heartbeat that doesn't carry it stores nothing.
    assert_eq!(
        heartbeat_applied(&t, &dev, None).await.status,
        StatusCode::OK
    );
    let d = devices_of(&t.get("/v1/me/devices", Some(&s)).await);
    assert!(d[0].get("block_list_applied").is_none());
    assert_eq!(d[0]["block_list_version"], 2);

    // It is stored, a higher one replaces it, a lower or absent one doesn't.
    for (sent, want) in [(Some(1), 1), (Some(2), 2), (Some(1), 2), (None, 2)] {
        let r = heartbeat_applied(&t, &dev, sent).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let d = devices_of(&t.get("/v1/me/devices", Some(&s)).await);
        assert_eq!(d[0]["block_list_applied"], want, "after {sent:?}");
        assert_eq!(d[0]["block_list_version"], 2);
    }

    // An ally sees the same in the feed.
    let f = t.feed(&m, &pat.session).await;
    assert_eq!(f.status, StatusCode::OK);
    let b = &f.body["block_lists"];
    assert_eq!(b["latest_version"], 2);
    assert_eq!(b["devices"][0]["device_id"], dev.id.as_str());
    assert_eq!(b["devices"][0]["name"], "Sam's MacBook");
    assert_eq!(b["devices"][0]["applied_version"], 2);
    // And so does the member.
    assert_eq!(
        t.feed(&m, &s).await.body["block_lists"]["latest_version"],
        2
    );

    // A newer list leaves the device behind: the lag warning's inputs.
    put_list(&t, &s, &sealed(&t, &m, &keys, 3, v2.hash)).await;
    let f = t.feed(&m, &pat.session).await;
    assert_eq!(f.body["block_lists"]["latest_version"], 3);
    assert_eq!(f.body["block_lists"]["devices"][0]["applied_version"], 2);

    // Someone who isn't the member or an ally gets no feed at all.
    let (_k, ks, _kk, _kd) = other_member(&t).await;
    assert_eq!(t.feed(&m, &ks).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_iphone_is_not_listed_as_behind_the_web_list() {
    // An iPhone keeps its own list until #323, so it never reports one; in
    // the ally's lag warning it would read "has not reported a block list
    // yet" for ever.
    let t = TestApp::new().await;
    let (m, s, keys, mac) = t.active_device().await;
    let pat = t.link_ally(&m, &keys, &s, "pat@elsewhere.net").await;
    let code = t.enroll_code(&s).await;
    let phone = t.enroll_as(&code, &keys.enc, "ios", "Sam's iPhone").await;
    let r = t.endorse(&phone, &keys, &s).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    put_list(&t, &s, &sealed(&t, &m, &keys, 1, Hash32::ZERO)).await;

    let f = t.feed(&m, &pat.session).await;
    assert_eq!(f.status, StatusCode::OK);
    let listed: Vec<&str> = f.body["block_lists"]["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .map(|d| d["device_id"].as_str().expect("id"))
        .collect();
    assert_eq!(listed, [mac.id.as_str()]);
}
