//! The relay's routes, driven in-process (docs/ALLY-APP-PLAN.md §4).

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use faro_proto::push::{
    fixed_text, HandleResponse, PushEnvironment, PushPlatform, HANDLE_TTL_MS, MAX_TOKEN_LEN,
    SEND_MAX_SKEW_MS,
};
use faro_push_relay::config::LimitsConfig;
use faro_push_relay::handle::{HandleBody, HandleKey, HandleKeys};
use faro_push_relay::sender::SendError;
use std::net::SocketAddr;

#[tokio::test]
async fn happy_path_apns_and_fcm() {
    let r = relay();
    let inst = Instance::new();

    // The app asks for a handle.
    let req = inst.handle_request(PushPlatform::Apns, APNS_TOKEN);
    let a = call(
        &r.app,
        post_json("/v1/handles", &serde_json::to_value(&req).unwrap()),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK);
    let resp: HandleResponse = serde_json::from_value(a.json.clone()).unwrap();
    assert!(resp.handle.starts_with("fph1."));
    assert_eq!(resp.expires_at_ms, T0 + HANDLE_TTL_MS);
    assert!(!resp.handle.contains(APNS_TOKEN));

    // The instance sends with it.
    let id = send_id();
    let a = push(&r.app, &inst.send(&resp.handle, &id, T0, true)).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.json);
    assert_eq!(a.json, serde_json::json!({ "status": "sent" }));
    let sent = r.apns.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].target.platform, PushPlatform::Apns);
    assert_eq!(sent[0].target.environment, PushEnvironment::Production);
    assert_eq!(sent[0].target.token, APNS_TOKEN);
    assert!(sent[0].urgent);
    assert_eq!(sent[0].collapse_id, id);
    assert!(r.fcm.sent().is_empty());

    // Android, not urgent, sandbox ignored.
    let mut req = inst.handle_request(PushPlatform::Fcm, FCM_TOKEN);
    req.environment = PushEnvironment::Sandbox;
    let h = get_handle(&r.app, &req).await;
    let a = push(&r.app, &inst.send(&h, &send_id(), T0 - 1000, false)).await;
    assert_eq!(a.status, StatusCode::OK);
    let sent = r.fcm.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].target.token, FCM_TOKEN);
    assert!(!sent[0].urgent);
}

#[tokio::test]
async fn healthz_and_security_headers() {
    let r = relay();
    let a = call(
        &r.app,
        Request::get("/healthz").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK);
    for (name, value) in [
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        ("cache-control", "no-store"),
        ("strict-transport-security", "max-age=31536000"),
    ] {
        assert_eq!(a.headers[name], value, "{name}");
    }
    assert!(a.headers["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("default-src 'none'"));
    assert!(a.headers.get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn json_404_and_405() {
    let r = relay();
    let a = call(
        &r.app,
        Request::get("/nope?token=x").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(a.status, StatusCode::NOT_FOUND);
    assert_eq!(a.error(), "not_found");
    assert_eq!(a.headers["x-content-type-options"], "nosniff");
    let a = call(
        &r.app,
        Request::get("/v1/push").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(a.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(a.error(), "method_not_allowed");
    // A preflight gets no CORS answer.
    let a = call(
        &r.app,
        Request::options("/v1/push")
            .header("origin", "https://evil.example")
            .header("access-control-request-method", "POST")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(a.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(a.headers.get("access-control-allow-origin").is_none());
}

// ---------------------------------------------------------------------------
// POST /v1/handles
// ---------------------------------------------------------------------------

#[tokio::test]
async fn handle_requests_are_checked() {
    let r = relay();
    let inst = Instance::new();
    let mut bad = Vec::new();
    for (platform, token) in [
        (PushPlatform::Apns, String::new()),
        (PushPlatform::Apns, "not hex".to_owned()),
        (PushPlatform::Apns, "zz".repeat(32)),
        (PushPlatform::Fcm, "a b".to_owned()),
        (PushPlatform::Fcm, "tab\there".to_owned()),
        (PushPlatform::Fcm, "a".repeat(MAX_TOKEN_LEN + 1)),
    ] {
        bad.push(serde_json::to_value(inst.handle_request(platform, &token)).unwrap());
    }
    let good = serde_json::to_value(inst.handle_request(PushPlatform::Fcm, FCM_TOKEN)).unwrap();
    let mut extra = good.clone();
    extra["text"] = "hello".into();
    bad.push(extra);
    let mut weak_key = good.clone();
    let mut id = [0u8; 32];
    id[0] = 1;
    weak_key["instance_key"] = faro_proto::SignPublicKey(id).to_b64().into();
    bad.push(weak_key);
    let mut wrong_platform = good.clone();
    wrong_platform["platform"] = "webpush".into();
    bad.push(wrong_platform);
    for b in bad {
        let a = call(&r.app, post_json("/v1/handles", &b)).await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{b}");
        assert_eq!(a.error(), "bad_request");
    }
    let a = call(&r.app, post_raw("/v1/handles", b"{".to_vec())).await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST);
    // The longest token is fine.
    let long = inst.handle_request(PushPlatform::Fcm, &"a".repeat(MAX_TOKEN_LEN));
    get_handle(&r.app, &long).await;
    // An oversized body.
    let a = call(&r.app, post_raw("/v1/handles", vec![b' '; 17 * 1024])).await;
    assert_eq!(a.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn a_platform_without_keys_is_not_configured() {
    let r = relay_with(Options {
        apns: false,
        ..Options::default()
    });
    let inst = Instance::new();
    let req = inst.handle_request(PushPlatform::Apns, APNS_TOKEN);
    let a = call(
        &r.app,
        post_json("/v1/handles", &serde_json::to_value(&req).unwrap()),
    )
    .await;
    assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(a.error(), "not_configured");
}

#[tokio::test]
async fn handles_are_limited_per_address() {
    let r = relay();
    let inst = Instance::new();
    let body = serde_json::to_vec(&inst.handle_request(PushPlatform::Fcm, FCM_TOKEN)).unwrap();
    let one: SocketAddr = ([198, 51, 100, 1], 1).into();
    let other: SocketAddr = ([198, 51, 100, 2], 1).into();
    for _ in 0..30 {
        let a = call(&r.app, post_from("/v1/handles", body.clone(), one)).await;
        assert_eq!(a.status, StatusCode::OK);
    }
    let a = call(&r.app, post_from("/v1/handles", body.clone(), one)).await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(a.error(), "rate_limited");
    assert_eq!(a.headers["retry-after"], "120");
    // Malformed requests count too.
    let a = call(&r.app, post_from("/v1/handles", b"{".to_vec(), one)).await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS);
    // Another address is unaffected; an hour later the first is too.
    let a = call(&r.app, post_from("/v1/handles", body.clone(), other)).await;
    assert_eq!(a.status, StatusCode::OK);
    r.clock.advance(3_600_000);
    let a = call(&r.app, post_from("/v1/handles", body, one)).await;
    assert_eq!(a.status, StatusCode::OK);
}

#[tokio::test]
async fn behind_a_proxy_the_forwarded_address_is_limited() {
    let r = relay_with(Options {
        behind_proxy: true,
        limits: LimitsConfig {
            handles_per_hour_per_address: 1,
            ..LimitsConfig::default()
        },
        ..Options::default()
    });
    let inst = Instance::new();
    let body = serde_json::to_vec(&inst.handle_request(PushPlatform::Fcm, FCM_TOKEN)).unwrap();
    let proxy: SocketAddr = ([127, 0, 0, 1], 1).into();
    let with_xff = |xff: &str| {
        let mut req = post_from("/v1/handles", body.clone(), proxy);
        req.headers_mut()
            .insert("x-forwarded-for", xff.parse().unwrap());
        req
    };
    assert_eq!(
        call(&r.app, with_xff("198.51.100.1")).await.status,
        StatusCode::OK
    );
    // The client can't pick a fresh bucket with its own header entry.
    assert_eq!(
        call(&r.app, with_xff("10.9.9.9, 198.51.100.1"))
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        call(&r.app, with_xff("198.51.100.2")).await.status,
        StatusCode::OK
    );
}

// ---------------------------------------------------------------------------
// POST /v1/push: every row of plan §4.3's answer table
// ---------------------------------------------------------------------------

#[tokio::test]
async fn malformed_sends_are_400() {
    let r = relay();
    let inst = Instance::new();
    let h = get_handle(&r.app, &inst.handle_request(PushPlatform::Fcm, FCM_TOKEN)).await;
    let good = serde_json::to_value(inst.send(&h, &send_id(), T0, false)).unwrap();

    let mut cases: Vec<serde_json::Value> = Vec::new();
    let mut v2 = good.clone();
    v2["v"] = 2.into();
    cases.push(v2);
    let mut upper_id = good.clone();
    upper_id["id"] = "A".repeat(32).into();
    cases.push(upper_id);
    let mut short_id = good.clone();
    short_id["id"] = "abc".into();
    cases.push(short_id);
    let mut not_handle = good.clone();
    not_handle["handle"] = "fph2.abc".into();
    cases.push(not_handle);
    let mut extra = good.clone();
    extra["text"] = "Your friend visited a bad site".into();
    cases.push(extra);
    let mut no_sig = good.clone();
    no_sig.as_object_mut().unwrap().remove("sig");
    cases.push(no_sig);
    // A handle-shaped string the relay never sealed.
    let mut garbage = inst.send(
        "fph1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        &send_id(),
        T0,
        false,
    );
    garbage.sig = inst.key.sign_raw(&garbage.signed_bytes());
    cases.push(serde_json::to_value(garbage).unwrap());
    for c in cases {
        let a = call(&r.app, post_json("/v1/push", &c)).await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{c}");
        assert_eq!(a.error(), "bad_request");
    }
    let a = call(&r.app, post_raw("/v1/push", b"not json".to_vec())).await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST);
    assert!(r.fcm.sent().is_empty());
}

#[tokio::test]
async fn an_unknown_key_id_or_a_tampered_handle_is_400() {
    let r = relay();
    let inst = Instance::new();
    // Sealed by a relay with another key.
    let other = relay_with(Options {
        keys: vec![HandleKey::new(9, [0x99; 32])],
        ..Options::default()
    });
    let foreign = get_handle(
        &other.app,
        &inst.handle_request(PushPlatform::Fcm, FCM_TOKEN),
    )
    .await;
    let a = push(&r.app, &inst.send(&foreign, &send_id(), T0, false)).await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST);
    // Tampered: flip one character in the middle.
    let h = get_handle(&r.app, &inst.handle_request(PushPlatform::Fcm, FCM_TOKEN)).await;
    let mut chars: Vec<char> = h.chars().collect();
    let mid = chars.len() / 2;
    chars[mid] = if chars[mid] == 'A' { 'B' } else { 'A' };
    let tampered: String = chars.into_iter().collect();
    let a = push(&r.app, &inst.send(&tampered, &send_id(), T0, false)).await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn another_instances_signature_is_403() {
    let r = relay();
    let a_inst = Instance::new();
    let b_inst = Instance::new();
    let h = get_handle(
        &r.app,
        &a_inst.handle_request(PushPlatform::Apns, APNS_TOKEN),
    )
    .await;
    // B holds A's handle (say, copied from A's database) and signs with its own key.
    let a = push(&r.app, &b_inst.send(&h, &send_id(), T0, true)).await;
    assert_eq!(a.status, StatusCode::FORBIDDEN);
    assert_eq!(a.error(), "bad_signature");
    // A signature over different fields doesn't carry over.
    let mut s = a_inst.send(&h, &send_id(), T0, false);
    s.urgent = true;
    let a = push(&r.app, &s).await;
    assert_eq!(a.status, StatusCode::FORBIDDEN);
    assert!(r.apns.sent().is_empty());
    // A itself is fine.
    let a = push(&r.app, &a_inst.send(&h, &send_id(), T0, true)).await;
    assert_eq!(a.status, StatusCode::OK);
}

#[tokio::test]
async fn sends_outside_the_skew_window_are_refused() {
    let r = relay();
    let inst = Instance::new();
    let h = get_handle(&r.app, &inst.handle_request(PushPlatform::Fcm, FCM_TOKEN)).await;
    // At the edge: fine.
    for at in [T0 - SEND_MAX_SKEW_MS, T0 + SEND_MAX_SKEW_MS] {
        let a = push(&r.app, &inst.send(&h, &send_id(), at, false)).await;
        assert_eq!(a.status, StatusCode::OK);
    }
    // A millisecond past either edge: refused.
    for at in [
        T0 - SEND_MAX_SKEW_MS - 1,
        T0 + SEND_MAX_SKEW_MS + 1,
        i64::MIN,
        i64::MAX,
    ] {
        let a = push(&r.app, &inst.send(&h, &send_id(), at, false)).await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{at}");
        assert_eq!(a.error(), "bad_request");
    }
    // A replay of a good send, six minutes later.
    let s = inst.send(&h, &send_id(), T0, true);
    assert_eq!(push(&r.app, &s).await.status, StatusCode::OK);
    r.clock.advance(6 * 60 * 1000);
    assert_eq!(push(&r.app, &s).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.fcm.sent().len(), 3);
}

#[tokio::test]
async fn a_replay_inside_the_window_collapses() {
    // Plan §4.3: a replayed send carries the same id, so the phone's
    // notification is replaced rather than added to.
    let r = relay();
    let inst = Instance::new();
    let h = get_handle(&r.app, &inst.handle_request(PushPlatform::Fcm, FCM_TOKEN)).await;
    let s = inst.send(&h, &send_id(), T0, true);
    assert_eq!(push(&r.app, &s).await.status, StatusCode::OK);
    assert_eq!(push(&r.app, &s).await.status, StatusCode::OK);
    let sent = r.fcm.sent();
    assert_eq!(sent[0].collapse_id, sent[1].collapse_id);
}

#[tokio::test]
async fn an_expired_handle_is_410() {
    let r = relay();
    let inst = Instance::new();
    let h = get_handle(&r.app, &inst.handle_request(PushPlatform::Fcm, FCM_TOKEN)).await;
    let expires = T0 + HANDLE_TTL_MS;
    r.clock.set(expires - 1);
    let a = push(&r.app, &inst.send(&h, &send_id(), expires - 1, false)).await;
    assert_eq!(a.status, StatusCode::OK);
    r.clock.set(expires);
    let a = push(&r.app, &inst.send(&h, &send_id(), expires, false)).await;
    assert_eq!(a.status, StatusCode::GONE);
    assert_eq!(a.error(), "gone");
    // Someone else holding the expired handle learns only that it isn't theirs.
    let a = push(
        &r.app,
        &Instance::new().send(&h, &send_id(), expires, false),
    )
    .await;
    assert_eq!(a.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn upstream_outcomes_map_to_the_plan() {
    let r = relay();
    let inst = Instance::new();
    let h = get_handle(&r.app, &inst.handle_request(PushPlatform::Apns, APNS_TOKEN)).await;
    for (outcome, status, code) in [
        (Err(SendError::Gone), StatusCode::GONE, "gone"),
        (
            Err(SendError::Upstream("apns_5xx")),
            StatusCode::BAD_GATEWAY,
            "upstream",
        ),
        (
            Err(SendError::NotConfigured),
            StatusCode::SERVICE_UNAVAILABLE,
            "not_configured",
        ),
    ] {
        r.apns.answer(outcome);
        let a = push(&r.app, &inst.send(&h, &send_id(), T0, false)).await;
        assert_eq!(a.status, status);
        assert_eq!(a.error(), code);
    }
}

#[tokio::test]
async fn a_send_for_an_unconfigured_platform_is_503() {
    // Handles made while FCM was configured; the relay restarted without it.
    let keys = || vec![HandleKey::new(1, [0x11; 32])];
    let before = relay_with(Options {
        keys: keys(),
        ..Options::default()
    });
    let inst = Instance::new();
    let h = get_handle(
        &before.app,
        &inst.handle_request(PushPlatform::Fcm, FCM_TOKEN),
    )
    .await;
    let after = relay_with(Options {
        keys: keys(),
        fcm: false,
        ..Options::default()
    });
    let a = push(&after.app, &inst.send(&h, &send_id(), T0, false)).await;
    assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(a.error(), "not_configured");
}

#[tokio::test]
async fn key_rotation_keeps_old_handles_working() {
    let inst = Instance::new();
    let old = relay_with(Options {
        keys: vec![HandleKey::new(1, [0x11; 32])],
        ..Options::default()
    });
    let old_handle = get_handle(&old.app, &inst.handle_request(PushPlatform::Fcm, FCM_TOKEN)).await;
    let rotated = relay_with(Options {
        keys: vec![HandleKey::new(2, [0x22; 32]), HandleKey::new(1, [0x11; 32])],
        ..Options::default()
    });
    let a = push(&rotated.app, &inst.send(&old_handle, &send_id(), T0, false)).await;
    assert_eq!(a.status, StatusCode::OK);
    let new_handle = get_handle(
        &rotated.app,
        &inst.handle_request(PushPlatform::Fcm, FCM_TOKEN),
    )
    .await;
    let a = push(&old.app, &inst.send(&new_handle, &send_id(), T0, false)).await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_body_over_64_kib_is_refused() {
    let r = relay();
    let a = call(&r.app, post_raw("/v1/push", vec![b' '; 64 * 1024 + 1])).await;
    assert_eq!(a.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(a.error(), "payload_too_large");
}

// ---------------------------------------------------------------------------
// Rate limits
// ---------------------------------------------------------------------------

#[tokio::test]
async fn six_a_minute_per_phone() {
    let r = relay();
    let inst = Instance::new();
    let h1 = get_handle(&r.app, &inst.handle_request(PushPlatform::Fcm, FCM_TOKEN)).await;
    let h2 = get_handle(
        &r.app,
        &inst.handle_request(PushPlatform::Fcm, "other-phone"),
    )
    .await;
    for _ in 0..6 {
        assert_eq!(
            push(&r.app, &inst.send(&h1, &send_id(), T0, false))
                .await
                .status,
            StatusCode::OK
        );
    }
    let a = push(&r.app, &inst.send(&h1, &send_id(), T0, false)).await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(a.error(), "rate_limited");
    assert_eq!(a.headers["retry-after"], "10");
    // Another handle of the same instance is unaffected.
    assert_eq!(
        push(&r.app, &inst.send(&h2, &send_id(), T0, false))
            .await
            .status,
        StatusCode::OK
    );
    // Ten seconds later, one more.
    r.clock.advance(10_000);
    let now = T0 + 10_000;
    assert_eq!(
        push(&r.app, &inst.send(&h1, &send_id(), now, false))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        push(&r.app, &inst.send(&h1, &send_id(), now, false))
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(r.fcm.sent().len(), 8);
}

/// The budget is the phone's. A second handle for the same push address,
/// even one bound to another instance's key, doesn't bring a new one.
#[tokio::test]
async fn more_handles_for_a_phone_share_its_budget() {
    let r = relay();
    let a = Instance::new();
    let b = Instance::new();
    let ha = get_handle(&r.app, &a.handle_request(PushPlatform::Fcm, FCM_TOKEN)).await;
    let ha2 = get_handle(&r.app, &a.handle_request(PushPlatform::Fcm, FCM_TOKEN)).await;
    let hb = get_handle(&r.app, &b.handle_request(PushPlatform::Fcm, FCM_TOKEN)).await;
    assert_ne!(ha, ha2);
    for (inst, h) in [
        (&a, &ha),
        (&a, &ha2),
        (&b, &hb),
        (&a, &ha),
        (&a, &ha2),
        (&b, &hb),
    ] {
        assert_eq!(
            push(&r.app, &inst.send(h, &send_id(), T0, false))
                .await
                .status,
            StatusCode::OK
        );
    }
    for (inst, h) in [(&a, &ha), (&a, &ha2), (&b, &hb)] {
        assert_eq!(
            push(&r.app, &inst.send(h, &send_id(), T0, false))
                .await
                .status,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    assert_eq!(r.fcm.sent().len(), 6);
}

#[tokio::test]
async fn per_instance_limit() {
    let r = relay_with(Options {
        limits: LimitsConfig {
            push_per_minute_per_instance: 10,
            ..LimitsConfig::default()
        },
        ..Options::default()
    });
    let inst = Instance::new();
    let other = Instance::new();
    let mut handles = Vec::new();
    for i in 0..4 {
        handles.push(
            get_handle(
                &r.app,
                &inst.handle_request(PushPlatform::Fcm, &format!("phone-{i}")),
            )
            .await,
        );
    }
    let mut ok = 0;
    for h in handles.iter().cycle().take(12) {
        if push(&r.app, &inst.send(h, &send_id(), T0, false))
            .await
            .status
            == StatusCode::OK
        {
            ok += 1;
        }
    }
    assert_eq!(ok, 10);
    // Another instance has its own budget.
    let oh = get_handle(&r.app, &other.handle_request(PushPlatform::Fcm, "phone-0")).await;
    assert_eq!(
        push(&r.app, &other.send(&oh, &send_id(), T0, false))
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn an_unsigned_flood_does_not_spend_the_instances_budget() {
    let r = relay();
    let inst = Instance::new();
    let attacker = Instance::new();
    let h = get_handle(&r.app, &inst.handle_request(PushPlatform::Fcm, FCM_TOKEN)).await;
    // An attacker who has the handle but not the key, from many addresses.
    for i in 0..50u8 {
        let s = attacker.send(&h, &send_id(), T0, true);
        let a = call(
            &r.app,
            post_from(
                "/v1/push",
                serde_json::to_vec(&s).unwrap(),
                ([198, 18, 0, i], 1).into(),
            ),
        )
        .await;
        assert_eq!(a.status, StatusCode::FORBIDDEN);
    }
    // The real instance still has all six.
    for _ in 0..6 {
        assert_eq!(
            push(&r.app, &inst.send(&h, &send_id(), T0, false))
                .await
                .status,
            StatusCode::OK
        );
    }
}

#[tokio::test]
async fn unauthenticated_work_is_capped_per_address() {
    let r = relay_with(Options {
        limits: LimitsConfig {
            push_per_minute_per_address: 5,
            ..LimitsConfig::default()
        },
        ..Options::default()
    });
    for _ in 0..5 {
        let a = call(&r.app, post_raw("/v1/push", b"{}".to_vec())).await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST);
    }
    let a = call(&r.app, post_raw("/v1/push", b"{}".to_vec())).await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS);
    // Another address is not.
    let a = call(
        &r.app,
        post_from("/v1/push", b"{}".to_vec(), ([198, 51, 100, 9], 1).into()),
    )
    .await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_fixed_sentences() {
    // Plan §4.4, pinned: changing them is a decision, not a refactor.
    assert_eq!(
        fixed_text(true),
        ("Faro", "New urgent alert. Open Faro Ally to view.")
    );
    assert_eq!(
        fixed_text(false),
        ("Faro", "Something new. Open Faro Ally to view.")
    );
}

#[test]
fn a_handle_body_round_trips_through_the_route() {
    // The handle a route issues is one HandleKeys opens, with the right body.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let r = relay();
        let inst = Instance::new();
        let h = get_handle(&r.app, &inst.handle_request(PushPlatform::Apns, APNS_TOKEN)).await;
        let keys = HandleKeys::new(vec![HandleKey::new(1, [0x11; 32])]).unwrap();
        let body: HandleBody = keys.open(&h).unwrap();
        assert_eq!(body.token, APNS_TOKEN);
        assert_eq!(body.instance_key, inst.key.public());
        assert_eq!(body.issued_at_ms, T0);
        assert_eq!(body.platform, PushPlatform::Apns);
    });
}
