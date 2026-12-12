//! Member-signed device names (PROTOCOL.md §5, `DeviceName`): the member
//! stores one with `PUT /v1/me/devices/{id}/name`, their device list returns
//! it, and the feed serves it to allies with the device's items.

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use faro_crypto::verify_signed;
use faro_proto::keys::{DeviceName, Signed};
use faro_proto::{EventKind, Urgency};
use faro_server::api::feed::FeedResponse;
use serde_json::Value;

const FLAG: &[u8] = b"{\"type\":\"flag\"}";

fn signed(keys: &MemberKeys, name: DeviceName) -> Value {
    let sig = keys.sign.sign(&name);
    serde_json::to_value(Signed { body: name, sig }).unwrap()
}

async fn put(t: &TestApp, device: &str, body: Value, session: &str) -> Resp {
    t.call(
        Method::PUT,
        &format!("/v1/me/devices/{device}/name"),
        Some(body),
        Some(session),
    )
    .await
}

#[tokio::test]
async fn a_signed_name_is_stored_listed_and_served_to_allies() {
    let t = TestApp::new().await;
    let (member, session, mkeys, mut dev) = t.active_device().await;
    let pat = t
        .link_ally(&member, &mkeys, &session, "pat@elsewhere.net")
        .await;
    let name = |name: &str, at: i64| DeviceName {
        instance_id: t.instance_id(),
        member_id: member.clone(),
        device_id: dev.id.clone(),
        name: name.into(),
        named_at_ms: at,
    };

    let r = put(
        &t,
        dev.id.as_str(),
        signed(&mkeys, name("Sam's Mac", 10)),
        &session,
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);

    // The member's device list carries it.
    let r = t.get("/v1/me/devices", Some(&session)).await;
    assert_eq!(r.status, StatusCode::OK);
    let listed = r.body.as_array().unwrap()[0]["signed_name"].clone();
    assert_eq!(listed["name"], "Sam's Mac");

    // Not older or the same age as the one stored.
    let r = put(
        &t,
        dev.id.as_str(),
        signed(&mkeys, name("Old name", 10)),
        &session,
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.body);
    let r = put(
        &t,
        dev.id.as_str(),
        signed(&mkeys, name("Sam's MacBook", 11)),
        &session,
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);

    // The ally's feed has it for the device whose items it shows, signed
    // by the member.
    let e = dev.next_event_to(
        EventKind::Flag,
        Urgency::Urgent,
        FLAG,
        &[(pat.id.clone(), pat.keys.enc.public())],
    );
    let r = t.post_events(&dev, &[e]).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = t.feed(&member, &pat.session).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let f: FeedResponse = serde_json::from_value(r.body).unwrap();
    let n = &f.device_names[dev.id.as_str()];
    verify_signed(&mkeys.sign.public(), n).unwrap();
    assert_eq!(n.body.name, "Sam's MacBook");
}

#[tokio::test]
async fn only_a_valid_name_signed_by_the_member_for_their_device_is_kept() {
    let t = TestApp::new().await;
    let (member, session, mkeys, dev) = t.active_device().await;
    let ok = DeviceName {
        instance_id: t.instance_id(),
        member_id: member.clone(),
        device_id: dev.id.clone(),
        name: "Sam's Mac".into(),
        named_at_ms: 10,
    };

    // Signed by another key.
    let other = t.sign_in("other@example.org").await;
    let okeys = t.create_member_keys(&other.0, &other.1).await;
    let r = put(&t, dev.id.as_str(), signed(&okeys, ok.clone()), &session).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
    assert_eq!(r.body["error"], "bad_device_name_signature", "{:?}", r.body);

    // Naming another device than the one in the path.
    let wrong = DeviceName {
        device_id: faro_proto::DeviceId::new("dev_somethingelse1"),
        ..ok.clone()
    };
    let r = put(&t, dev.id.as_str(), signed(&mkeys, wrong), &session).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);

    // Names a reader would refuse.
    for bad in ["", " padded", "tab\there", &"x".repeat(65)] {
        let n = DeviceName {
            name: bad.into(),
            ..ok.clone()
        };
        let r = put(&t, dev.id.as_str(), signed(&mkeys, n), &session).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad:?}: {:?}", r.body);
    }

    // Someone else can't name the member's device, even with a name signed
    // by the member: it looks missing to them.
    let r = put(&t, dev.id.as_str(), signed(&mkeys, ok.clone()), &other.1).await;
    assert_ne!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);

    // Nothing was stored.
    let r = t.get("/v1/me/devices", Some(&session)).await;
    assert!(r.body.as_array().unwrap()[0].get("signed_name").is_none());
}
