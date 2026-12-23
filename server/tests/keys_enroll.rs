//! Account keys (PROTOCOL.md §4.3), the key directory, enrollment
//! codes and device endorsement, including the boundaries an instance admin
//! must not be able to cross (§12).

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use faro_crypto::SigningKey;
use faro_proto::api::{DeviceState, Heartbeat, MemberKeysResponse, MyKeys};
use faro_proto::keys::{DeviceEndorsement, KeyRewrap, MemberEncKeyBinding};
use faro_proto::{EventKind, Urgency, UserId};
use serde_json::json;

#[tokio::test]
async fn account_keys_reject_a_bad_binding_signature() {
    let t = TestApp::new().await;
    let (member, s) = t.sign_in("sam@example.org").await;
    let keys = MemberKeys::generate(&t.instance_id(), &member, t.clock_ms());

    // Signed by a different key than the one being registered.
    let mut body = keys.put_body();
    body["sign_pubkey"] = json!(SigningKey::generate().public());
    let r = t
        .call(Method::PUT, "/v1/me/keys", Some(body), Some(&s))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.error_code(), "bad_binding_signature");

    // Signature tampered.
    let mut body = keys.put_body();
    let mut b = keys.binding.clone();
    b.body.endorsed_at_ms += 1;
    body["enc_binding"] = serde_json::to_value(&b).unwrap();
    let r = t
        .call(Method::PUT, "/v1/me/keys", Some(body), Some(&s))
        .await;
    assert_eq!(r.error_code(), "bad_binding_signature");

    // Correctly signed, but naming someone else / another instance.
    for (inst, mem) in [
        (t.instance_id(), UserId::new("usr_someoneelse")),
        (faro_proto::InstanceId::new("inst_other"), member.clone()),
    ] {
        let bad = keys.sign.endorse(MemberEncKeyBinding {
            instance_id: inst,
            member_id: mem,
            member_enc_pubkey: keys.enc.public(),
            endorsed_at_ms: 1,
        });
        let mut body = keys.put_body();
        body["enc_binding"] = serde_json::to_value(&bad).unwrap();
        let r = t
            .call(Method::PUT, "/v1/me/keys", Some(body), Some(&s))
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.error_code(), "binding_mismatch");
    }

    // A binding of another encryption key than the one uploaded.
    let mut body = keys.put_body();
    body["enc_pubkey"] = json!(faro_crypto::EncryptionKeypair::generate().public());
    let r = t
        .call(Method::PUT, "/v1/me/keys", Some(body), Some(&s))
        .await;
    assert_eq!(r.error_code(), "binding_mismatch");

    // Unusable keys are refused before anything is stored.
    let mut weak = [0u8; 32];
    weak[0] = 1; // the Ed25519 identity point (small order)
    let mut body = keys.put_body();
    body["sign_pubkey"] = json!(faro_proto::SignPublicKey(weak));
    let r = t
        .call(Method::PUT, "/v1/me/keys", Some(body), Some(&s))
        .await;
    assert_eq!(r.error_code(), "invalid_sign_pubkey");
    let weak_enc = keys.sign.endorse(MemberEncKeyBinding {
        instance_id: t.instance_id(),
        member_id: member.clone(),
        member_enc_pubkey: faro_proto::EncPublicKey([0; 32]),
        endorsed_at_ms: 1,
    });
    let mut body = keys.put_body();
    body["enc_pubkey"] = json!(faro_proto::EncPublicKey([0; 32]));
    body["enc_binding"] = serde_json::to_value(&weak_enc).unwrap();
    let r = t
        .call(Method::PUT, "/v1/me/keys", Some(body), Some(&s))
        .await;
    assert_eq!(r.error_code(), "invalid_enc_pubkey");

    // The wrapped copies are opaque, but must be a JSON object of at most
    // 16 KiB (PROTOCOL.md §4.3).
    for bad in [
        json!("plaintext-seed?"),
        json!([1, 2, 3]),
        json!({ "v": 2, "padding": "x".repeat(16 * 1024) }),
    ] {
        let mut body = keys.put_body();
        body["wrapped_keys"] = bad;
        let r = t
            .call(Method::PUT, "/v1/me/keys", Some(body), Some(&s))
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.error_code(), "invalid_wrapped_keys");
    }
    // Version 1's fields are not version 2's.
    let mut body = keys.put_body();
    body.as_object_mut().unwrap().remove("wrapped_keys");
    body["wrapped_sign_key"] = json!({});
    let r = t
        .call(Method::PUT, "/v1/me/keys", Some(body), Some(&s))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Nothing was stored by any of the failures.
    assert_eq!(
        t.get("/v1/me/keys", Some(&s)).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn account_keys_roundtrip_and_cannot_be_overwritten() {
    let t = TestApp::new().await;
    let (member, s) = t.sign_in("sam@example.org").await;
    assert_eq!(t.get("/v1/me", Some(&s)).await.body["has_keys"], false);
    let body = MemberKeys::generate(&t.instance_id(), &member, t.clock_ms());
    let r = t
        .call(Method::PUT, "/v1/me/keys", Some(body.put_body()), Some(&s))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let keys = body;

    let r = t.get("/v1/me/keys", Some(&s)).await;
    assert_eq!(r.status, StatusCode::OK);
    let mine: MyKeys = serde_json::from_value(r.body.clone()).unwrap();
    assert_eq!(mine.sign_pubkey, keys.sign.public());
    assert_eq!(mine.enc_pubkey, keys.enc.public());
    assert_eq!(mine.enc_binding, keys.binding);
    // The wrapped copies come back intact and still open client-side, to
    // exactly the stored keys.
    let wrapped: faro_crypto::WrappedKeys = serde_json::from_value(mine.wrapped_keys).unwrap();
    let opened = wrapped
        .open_with_passphrase(TEST_PASSPHRASE, &t.instance_id(), &member, &keys.public())
        .unwrap();
    assert_eq!(opened.sign_pubkey(), keys.sign.public());
    assert_eq!(t.get("/v1/me", Some(&s)).await.body["has_keys"], true);

    let other = MemberKeys::generate(&t.instance_id(), &member, t.clock_ms());
    let r = t
        .call(Method::PUT, "/v1/me/keys", Some(other.put_body()), Some(&s))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "keys_exist");
    assert_eq!(
        t.get("/v1/me/keys", Some(&s)).await.body["sign_pubkey"],
        json!(keys.sign.public())
    );

    // Someone else's keys can't be registered again under another account
    // (which would need their seed to bind them anyway).
    let (pat, pat_s) = t.sign_in("pat@example.org").await;
    let copy = MemberKeys::from_seed(
        faro_crypto::AccountSeed::from_bytes(keys.seed.as_bytes()),
        &t.instance_id(),
        &pat,
        t.clock_ms(),
    );
    let r = t
        .call(
            Method::PUT,
            "/v1/me/keys",
            Some(copy.put_body()),
            Some(&pat_s),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.body);
    assert_eq!(r.error_code(), "key_in_use");

    // An account that isn't a member makes keys the same way.
    sqlx::query("UPDATE users SET is_member = 0 WHERE id = $1")
        .bind(pat.as_str())
        .execute(t.state.db().pool())
        .await
        .unwrap();
    t.create_keys(&pat, &pat_s).await;
}

#[tokio::test]
async fn account_keys_require_a_session() {
    let t = TestApp::new().await;
    let keys = MemberKeys::generate(&t.instance_id(), &UserId::new("usr_x"), 0);
    let r = t
        .call(Method::PUT, "/v1/me/keys", Some(keys.put_body()), None)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn enroll_codes_need_member_keys_and_are_single_use() {
    let t = TestApp::new().await;
    let (member, s) = t.sign_in("sam@example.org").await;
    let r = t.post("/v1/me/enroll-codes", json!({}), Some(&s)).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "keys_required");

    // Keys alone are not enough: a device bootstraps from (and its
    // endorsement anchors to) the member's recipient manifest.
    let keys = t.create_member_keys_only(&member, &s).await;
    let r = t.post("/v1/me/enroll-codes", json!({}), Some(&s)).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "recipient_manifest_required");
    let m = keys.manifest(&t.instance_id(), &member, 1, &[], t.clock_ms());
    assert_eq!(t.put_manifest(&s, &m).await.status, StatusCode::CREATED);

    let r = t.post("/v1/me/enroll-codes", json!({}), Some(&s)).await;
    assert_eq!(r.status, StatusCode::CREATED);
    let code = r.body["code"].as_str().unwrap().to_owned();
    assert_eq!(code.len(), 9);
    assert!(r.body["enroll_url"]
        .as_str()
        .unwrap()
        .starts_with("faro://enroll?i=http%3A%2F%2Flocalhost%3A8080&c="));

    // Typed sloppily (lowercase, no hyphen) still works: Crockford rules.
    let sloppy = code.replace('-', "").to_ascii_lowercase();
    let dev = t.enroll(&sloppy, &keys.enc).await;
    assert_eq!(dev.member_id, member);

    // Used codes are dead.
    let r = t
        .post(
            "/v1/devices/enroll",
            json!({"enroll_code": code, "sign_pubkey": SigningKey::generate().public(),
                   "platform": "macos", "device_name": "Second", "client_version": "0.1.0"}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.error_code(), "invalid_enroll_code");
}

#[tokio::test]
async fn enroll_codes_expire_after_10_minutes() {
    let t = TestApp::new().await;
    let (member, s) = t.sign_in("sam@example.org").await;
    t.create_member_keys(&member, &s).await;
    let code = t.enroll_code(&s).await;
    t.clock.advance_ms(10 * 60 * 1000 + 1);
    let r = t
        .post(
            "/v1/devices/enroll",
            json!({"enroll_code": code, "sign_pubkey": SigningKey::generate().public(),
                   "platform": "windows", "device_name": "PC", "client_version": "0.1.0"}),
            None,
        )
        .await;
    assert_eq!(r.error_code(), "invalid_enroll_code");
}

#[tokio::test]
async fn enrollment_validates_input_without_burning_the_code() {
    let t = TestApp::new().await;
    let (member, s) = t.sign_in("sam@example.org").await;
    let keys = t.create_member_keys(&member, &s).await;
    let code = t.enroll_code(&s).await;
    let mut weak = [0u8; 32];
    weak[0] = 1; // small-order point
    for (field, value, err) in [
        ("device_name", json!(""), "invalid_device_name"),
        ("client_version", json!("1 0"), "invalid_client_version"),
        (
            "sign_pubkey",
            json!(faro_proto::SignPublicKey(weak)),
            "invalid_sign_pubkey",
        ),
    ] {
        let mut body = json!({"enroll_code": code, "sign_pubkey": SigningKey::generate().public(),
                              "platform": "linux", "device_name": "Box", "client_version": "0.1.0"});
        body[field] = value;
        let r = t.post("/v1/devices/enroll", body, None).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{field}");
        assert_eq!(r.error_code(), err);
    }
    // The code still works.
    let dev = t.enroll(&code, &keys.enc).await;

    // Re-enrolling the same device key with a new code is refused.
    let code2 = t.enroll_code(&s).await;
    let r = t
        .post(
            "/v1/devices/enroll",
            json!({"enroll_code": code2, "sign_pubkey": dev.key.public(),
                   "platform": "linux", "device_name": "Box", "client_version": "0.1.0"}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "device_key_in_use");
}

/// PROTOCOL.md §5.3: the instance keeps a waiting device's link proof and
/// serves it, as it came, to the device's owner only.
#[tokio::test]
async fn a_link_proof_is_served_to_the_devices_owner_only() {
    let t = TestApp::new().await;
    let (member, s) = t.sign_in("sam@example.org").await;
    let keys = t.create_member_keys(&member, &s).await;
    let (pat, pat_s) = t.sign_in("pat@example.org").await;
    t.create_member_keys(&pat, &pat_s).await;

    let secret = faro_crypto::make_link_secret(
        &keys.seed,
        faro_crypto::LinkPurpose::Enroll,
        &t.instance_id(),
        &member,
        t.clock_ms() + 600_000,
        t.clock_ms(),
    )
    .unwrap();
    let key = SigningKey::generate();
    let proof = secret.enroll_proof(&t.instance_id(), &key.public());
    let code = t.enroll_code(&s).await;
    let r = t
        .post(
            "/v1/devices/enroll",
            json!({"enroll_code": code, "sign_pubkey": key.public(), "platform": "macos",
                   "device_name": "With a proof", "client_version": "0.1.0",
                   "link_proof": proof}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert!(r.body.get("link_proof").is_none());
    let id = faro_proto::DeviceId::new(r.body["device_id"].as_str().unwrap());
    let dev = TestDevice::new(
        key,
        serde_json::from_value(r.body).unwrap(),
        t.instance_id(),
        keys.enc.public(),
    );

    // The owner gets exactly what the device sent, and it still verifies.
    let list = t.get("/v1/me/devices", Some(&s)).await;
    assert_eq!(list.body[0]["link_proof"], json!(proof));
    assert_eq!(
        faro_crypto::verify_enroll_proof(
            &keys.seed,
            &t.instance_id(),
            &member,
            &dev.key.public(),
            &serde_json::from_value(list.body[0]["link_proof"].clone()).unwrap(),
            t.clock_ms(),
        ),
        faro_crypto::LinkProofStatus::Valid
    );
    // It has done its work once the device is approved, and it goes.
    let stored = "SELECT COUNT(*) FROM devices WHERE link_proof IS NOT NULL";
    assert_eq!(count(&t.state, stored).await, 1);
    assert_eq!(t.endorse(&dev, &keys, &s).await.status, StatusCode::OK);
    let list = t.get("/v1/me/devices", Some(&s)).await;
    assert_eq!(list.body[0]["status"], "active");
    assert!(list.body[0].get("link_proof").is_none());
    assert_eq!(count(&t.state, stored).await, 0);

    // The same when the member turns a waiting device away.
    let code = t.enroll_code(&s).await;
    let r = t
        .post(
            "/v1/devices/enroll",
            json!({"enroll_code": code, "sign_pubkey": SigningKey::generate().public(),
                   "platform": "macos", "device_name": "Turned away", "client_version": "0.1.0",
                   "link_proof": proof}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(count(&t.state, stored).await, 1);
    let path = format!("/v1/me/devices/{}", r.body["device_id"].as_str().unwrap());
    let r = t.call(Method::DELETE, &path, None, Some(&s)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    assert_eq!(count(&t.state, stored).await, 0);

    // Nobody else: not another member, not the device itself.
    let r = t.get("/v1/me/devices", Some(&pat_s)).await;
    assert_eq!(r.body, json!([]));
    let me = t
        .device_call(&dev, Method::GET, "/v1/devices/self", b"")
        .await;
    assert_eq!(me.status, StatusCode::OK);
    assert!(!me.body.to_string().contains("link_proof"));
    assert_eq!(me.body["device_id"], json!(id));
}

/// Without a proof (an older device, or a link that carried no secret)
/// nothing changes. A malformed one is refused with the request, and doesn't
/// use the code up.
#[tokio::test]
async fn enrollment_without_a_link_proof_and_with_a_malformed_one() {
    let t = TestApp::new().await;
    let (member, s) = t.sign_in("sam@example.org").await;
    let keys = t.create_member_keys(&member, &s).await;
    let code = t.enroll_code(&s).await;
    let b64 = |n: usize| faro_proto::encoding::b64_encode(&vec![7; n]);
    for bad in [
        json!("a string"),
        json!({"nonce": b64(15), "expires_at_ms": 5, "tag": b64(32)}),
        json!({"nonce": b64(16), "expires_at_ms": 5, "tag": b64(33)}),
        json!({"nonce": b64(16), "expires_at_ms": "5", "tag": b64(32)}),
        json!({"nonce": b64(16), "tag": b64(32)}),
    ] {
        let r = t
            .post(
                "/v1/devices/enroll",
                json!({"enroll_code": code, "sign_pubkey": SigningKey::generate().public(),
                       "platform": "macos", "device_name": "Mac", "client_version": "0.1.0",
                       "link_proof": bad}),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(t.get("/v1/me/devices", Some(&s)).await.body, json!([]));

    let dev = t.enroll(&code, &keys.enc).await;
    let list = t.get("/v1/me/devices", Some(&s)).await;
    assert_eq!(list.body[0]["device_id"], json!(dev.id));
    assert!(list.body[0].get("link_proof").is_none());
    assert_eq!(t.endorse(&dev, &keys, &s).await.status, StatusCode::OK);
}

#[tokio::test]
async fn an_iphone_enrolls_and_is_listed_as_ios() {
    let t = TestApp::new().await;
    let (member, s) = t.sign_in("sam@example.org").await;
    let keys = t.create_member_keys(&member, &s).await;
    let code = t.enroll_code(&s).await;
    let key = SigningKey::generate();
    let r = t
        .post(
            "/v1/devices/enroll",
            json!({"enroll_code": code, "sign_pubkey": key.public(),
                   "platform": "ios", "device_name": "iPhone-X", "client_version": "0.1.0"}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let list = t.get("/v1/me/devices", Some(&s)).await;
    assert_eq!(list.body[0]["platform"], "ios");
    assert_eq!(list.body[0]["name"], "iPhone-X");
    assert_eq!(list.body[0]["status"], "pending_endorsement");

    // An unknown platform is still refused.
    let code = t.enroll_code(&s).await;
    let r = t
        .post(
            "/v1/devices/enroll",
            json!({"enroll_code": code, "sign_pubkey": SigningKey::generate().public(),
                   "platform": "plan9", "device_name": "Box", "client_version": "0.1.0"}),
            None,
        )
        .await;
    assert!(r.status.is_client_error(), "{:?}", r.body);
    let _ = keys;
}

#[tokio::test]
async fn an_android_phone_enrolls_and_is_listed_as_android() {
    let t = TestApp::new().await;
    let (member, s) = t.sign_in("sam@example.org").await;
    let keys = t.create_member_keys(&member, &s).await;
    let code = t.enroll_code(&s).await;
    let key = SigningKey::generate();
    let r = t
        .post(
            "/v1/devices/enroll",
            json!({"enroll_code": code, "sign_pubkey": key.public(),
                   "platform": "android", "device_name": "Pixel-8", "client_version": "0.1.0-beta.1"}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let list = t.get("/v1/me/devices", Some(&s)).await;
    assert_eq!(list.body[0]["platform"], "android");
    assert_eq!(list.body[0]["name"], "Pixel-8");
    assert_eq!(list.body[0]["status"], "pending_endorsement");
    let _ = keys;
}

#[tokio::test]
async fn enroll_then_endorse() {
    let t = TestApp::new().await;
    let (member, s) = t.sign_in("sam@example.org").await;
    let keys = t.create_member_keys(&member, &s).await;
    let code = t.enroll_code(&s).await;
    let mut dev = t.enroll(&code, &keys.enc).await;
    assert_eq!(dev.member_id, member);

    // The member sees the pending device with its key fingerprint.
    let list = t.get("/v1/me/devices", Some(&s)).await;
    assert_eq!(list.body[0]["status"], "pending_endorsement");
    assert_eq!(
        list.body[0]["key_id"],
        faro_proto::keys::key_id(dev.key.public().as_bytes())
    );

    // A pending device may heartbeat, fetch its status and fetch keys...
    let hb = dev.key.sign_heartbeat(Heartbeat {
        instance_id: t.instance_id(),
        device_id: dev.id.clone(),
        ts_ms: t.clock_ms(),
        mono_ms: 5,
        boot_id: "boot-1".into(),
        state: DeviceState::Active,
        last_seq: None,
        last_hash: None,
        block_list_applied: None,
    });
    assert_eq!(
        t.device_post(&dev, "/v1/heartbeat", &hb).await.status,
        StatusCode::OK
    );
    let me = t
        .device_call(&dev, Method::GET, "/v1/devices/self", b"")
        .await;
    assert_eq!(me.body["status"], "pending_endorsement");
    let k = t
        .device_call(
            &dev,
            Method::GET,
            &format!("/v1/members/{member}/keys"),
            b"",
        )
        .await;
    assert_eq!(k.status, StatusCode::OK);
    // ...but not put anything into the accountability record.
    let ev = dev.next_event(EventKind::Boot, Urgency::None);
    let r = t.post_events(&dev, &[ev]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.error_code(), "device_pending_endorsement");

    // Endorsement for the wrong key is refused.
    let anchor = t
        .latest_manifest(&member, &s)
        .await
        .unwrap()
        .body
        .reference();
    let wrong = keys.sign.endorse(DeviceEndorsement {
        instance_id: t.instance_id(),
        member_id: member.clone(),
        device_id: dev.id.clone(),
        device_sign_pubkey: SigningKey::generate().public(),
        endorsed_at_ms: 1,
        min_manifest: anchor,
    });
    let r = t
        .post(
            &format!("/v1/devices/{}/endorse", dev.id),
            serde_json::to_value(wrong).unwrap(),
            Some(&s),
        )
        .await;
    assert_eq!(r.error_code(), "endorsement_mismatch");

    // Right content, wrong signer (e.g. the instance trying to vouch).
    let forged = SigningKey::generate().endorse(DeviceEndorsement {
        instance_id: t.instance_id(),
        member_id: member.clone(),
        device_id: dev.id.clone(),
        device_sign_pubkey: dev.key.public(),
        endorsed_at_ms: 1,
        min_manifest: anchor,
    });
    let r = t
        .post(
            &format!("/v1/devices/{}/endorse", dev.id),
            serde_json::to_value(forged).unwrap(),
            Some(&s),
        )
        .await;
    assert_eq!(r.error_code(), "bad_endorsement_signature");

    let r = t.endorse(&dev, &keys, &s).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["status"], "active");
    let r = t.endorse(&dev, &keys, &s).await;
    assert_eq!(r.error_code(), "already_endorsed");

    // The device can now fetch and verify its endorsement.
    let me = t
        .device_call(&dev, Method::GET, "/v1/devices/self", b"")
        .await;
    assert_eq!(me.body["status"], "active");
    let e: faro_proto::keys::Signed<DeviceEndorsement> =
        serde_json::from_value(me.body["endorsement"].clone()).unwrap();
    faro_crypto::verify_signed(&keys.sign.public(), &e).unwrap();
    // ... including the bootstrap anchor it needs before its first manifest.
    assert_eq!(e.body.min_manifest, anchor);
    assert_eq!(me.body["min_manifest"], json!(anchor));

    let ev = dev.next_event(EventKind::Boot, Urgency::None);
    assert_eq!(t.post_events(&dev, &[ev]).await.status, StatusCode::OK);
}

#[tokio::test]
async fn key_directory_serves_the_member_binding() {
    let t = TestApp::new().await;
    let (member, s, keys, dev) = t.active_device().await;
    let r = t
        .device_call(
            &dev,
            Method::GET,
            &format!("/v1/members/{member}/keys"),
            b"",
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let mk: MemberKeysResponse = serde_json::from_value(r.body).unwrap();
    assert_eq!(mk.member_sign_pubkey, keys.sign.public());
    faro_crypto::verify_signed(&mk.member_sign_pubkey, &mk.member_enc_key).unwrap();
    assert_eq!(mk.member_enc_key.body.member_enc_pubkey, keys.enc.public());
    // The member can read their own directory too.
    let r = t.get(&format!("/v1/members/{member}/keys"), Some(&s)).await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn an_admin_cannot_endorse_or_read_another_members_devices_and_keys() {
    let t = TestApp::new().await;
    let (_admin, admin_s) = t.setup_admin("admin@example.org").await;
    // The admin is also a member with their own keys.
    let admin_keys = {
        let id = UserId::new(
            t.get("/v1/me", Some(&admin_s)).await.body["user"]["id"]
                .as_str()
                .unwrap(),
        );
        t.create_member_keys(&id, &admin_s).await
    };

    let (member, s) = t.sign_in("sam@example.org").await;
    let keys = t.create_member_keys(&member, &s).await;
    let code = t.enroll_code(&s).await;
    let dev = t.enroll(&code, &keys.enc).await;

    // Endorsing someone else's device: indistinguishable from a missing one,
    // whether signed with the admin's key or with anything else.
    let e = admin_keys.sign.endorse(DeviceEndorsement {
        instance_id: t.instance_id(),
        member_id: member.clone(),
        device_id: dev.id.clone(),
        device_sign_pubkey: dev.key.public(),
        endorsed_at_ms: 1,
        min_manifest: t
            .latest_manifest(&member, &s)
            .await
            .unwrap()
            .body
            .reference(),
    });
    let r = t
        .post(
            &format!("/v1/devices/{}/endorse", dev.id),
            serde_json::to_value(&e).unwrap(),
            Some(&admin_s),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // The device is still pending.
    assert_eq!(
        t.get("/v1/me/devices", Some(&s)).await.body[0]["status"],
        "pending_endorsement"
    );

    // Reading the member's key directory or listing their devices: nothing.
    let r = t
        .get(&format!("/v1/members/{member}/keys"), Some(&admin_s))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = t.get("/v1/me/devices", Some(&admin_s)).await;
    assert_eq!(r.body, json!([]));

    // An admin's enroll code enrolls devices for the admin only.
    let admin_code = t.enroll_code(&admin_s).await;
    let admin_dev = t.enroll(&admin_code, &admin_keys.enc).await;
    assert_ne!(admin_dev.member_id, member);

    // Another member's device cannot read this member's keys either.
    let r = t
        .device_call(
            &admin_dev,
            Method::GET,
            &format!("/v1/members/{member}/keys"),
            b"",
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn too_many_outstanding_codes_are_refused() {
    let t = TestApp::new().await;
    let (member, s) = t.sign_in("sam@example.org").await;
    t.create_member_keys(&member, &s).await;
    for _ in 0..5 {
        t.enroll_code(&s).await;
    }
    let r = t.post("/v1/me/enroll-codes", json!({}), Some(&s)).await;
    assert_eq!(r.error_code(), "too_many_codes");
    t.clock.advance_ms(10 * 60 * 1000 + 1);
    t.enroll_code(&s).await;
}

/// A signed `PUT /v1/me/keys/wrapped` body: new copies of `keys`' seed,
/// with `pass` as the passphrase, signed by `signer`.
fn rewrap_body(
    t: &TestApp,
    member: &UserId,
    keys: &MemberKeys,
    signer: &SigningKey,
    pass: &str,
    issued_at_ms: i64,
) -> serde_json::Value {
    let code = faro_crypto::generate_recovery_code();
    let w = faro_crypto::WrappedKeys::wrap(
        &keys.seed,
        &code,
        Some(pass),
        faro_crypto::KdfParams::insecure_for_tests(),
    )
    .unwrap();
    let rewrap = KeyRewrap {
        instance_id: t.instance_id(),
        account_id: member.clone(),
        sign_pubkey: keys.sign.public(),
        issued_at_ms,
        wrapped_keys: w.to_json(),
    };
    serde_json::to_value(signer.endorse(rewrap)).unwrap()
}

#[tokio::test]
async fn accounts_can_rewrap_their_keys_with_a_signed_request() {
    let t = TestApp::new().await;
    let (member, s) = t.sign_in("sam@example.org").await;
    let keys = t.create_keys(&member, &s).await;
    t.clock.advance_ms(1_000);
    let now = t.clock_ms();

    let put = |body| t.call(Method::PUT, "/v1/me/keys/wrapped", Some(body), Some(&s));

    let r = put(rewrap_body(&t, &member, &keys, &keys.sign, "new pass", now)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["updated_at_ms"], now);
    let stored: MyKeys = serde_json::from_value(t.get("/v1/me/keys", Some(&s)).await.body).unwrap();
    let w: faro_crypto::WrappedKeys = serde_json::from_value(stored.wrapped_keys).unwrap();
    w.open_with_passphrase("new pass", &t.instance_id(), &member, &keys.public())
        .unwrap();
    assert!(w
        .open_with_passphrase(TEST_PASSPHRASE, &t.instance_id(), &member, &keys.public())
        .is_err());
    // The public keys and their binding are untouched.
    assert_eq!(stored.sign_pubkey, keys.sign.public());
    assert_eq!(stored.enc_binding, keys.binding);

    // Replaying it, or an older request, can't restore an old passphrase.
    let r = put(rewrap_body(&t, &member, &keys, &keys.sign, "new pass", now)).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "stale_request");
    let r = put(rewrap_body(&t, &member, &keys, &keys.sign, "old", now - 10)).await;
    assert_eq!(r.error_code(), "stale_request");

    // Too far from the server's clock, either way.
    for at in [now + 10 * 60_000, now - 10 * 60_000] {
        let r = put(rewrap_body(&t, &member, &keys, &keys.sign, "x", at)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.error_code(), "stale_request");
    }

    // A session alone (any other key) can't do it.
    let other = SigningKey::generate();
    let r = put(rewrap_body(&t, &member, &keys, &other, "x", now + 1)).await;
    assert_eq!(r.error_code(), "bad_rewrap_signature");
    // Nor can another key that names itself.
    let mut body = rewrap_body(&t, &member, &keys, &other, "x", now + 1);
    body["sign_pubkey"] = json!(other.public());
    let r = put(body).await;
    assert_eq!(r.error_code(), "bad_rewrap_signature");

    // Changing a signed field breaks the signature.
    let mut body = rewrap_body(&t, &member, &keys, &keys.sign, "x", now + 2);
    body["wrapped_keys"] = json!("{}");
    let r = put(body).await;
    assert_eq!(r.error_code(), "bad_rewrap_signature");

    // Naming another account or instance is refused before anything else.
    let mut body = rewrap_body(&t, &member, &keys, &keys.sign, "x", now + 3);
    body["account_id"] = json!("usr_someoneelse");
    let r = put(body).await;
    assert_eq!(r.error_code(), "rewrap_mismatch");
    let mut body = rewrap_body(&t, &member, &keys, &keys.sign, "x", now + 3);
    body["instance_id"] = json!("inst_other");
    let r = put(body).await;
    assert_eq!(r.error_code(), "rewrap_mismatch");

    // The wrapped copies must be a JSON object of at most 16 KiB, even
    // when properly signed.
    for text in [
        "\"just a string\"".to_owned(),
        "not json".to_owned(),
        serde_json::to_string(&json!({ "v": 2, "pad": "x".repeat(16 * 1024) })).unwrap(),
    ] {
        let rewrap = KeyRewrap {
            instance_id: t.instance_id(),
            account_id: member.clone(),
            sign_pubkey: keys.sign.public(),
            issued_at_ms: now + 4,
            wrapped_keys: text,
        };
        let r = put(serde_json::to_value(keys.sign.endorse(rewrap)).unwrap()).await;
        assert_eq!(r.error_code(), "invalid_wrapped_keys");
    }

    // An account without keys has nothing to rewrap.
    let (pat, pat_s) = t.sign_in("pat@example.org").await;
    let pat_keys = MemberKeys::generate(&t.instance_id(), &pat, now);
    let r = t
        .call(
            Method::PUT,
            "/v1/me/keys/wrapped",
            Some(rewrap_body(&t, &pat, &pat_keys, &pat_keys.sign, "x", now)),
            Some(&pat_s),
        )
        .await;
    assert_eq!(r.error_code(), "keys_required");
}
