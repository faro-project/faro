//! Time zones: the instance's (set by an admin) and a person's own, which
//! their devices' report days and the web's times follow.

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use faro_proto::api::DeviceState;
use serde_json::json;

#[tokio::test]
async fn devices_follow_the_persons_zone_else_the_instances() {
    let t = TestApp::new().await;
    let (_admin, admin_s) = t.setup_admin("admin@example.org").await;
    let (_member, session, _keys, dev) = t.active_device().await;

    // A new instance runs on UTC.
    let me = t.get("/v1/me", Some(&session)).await;
    assert_eq!(me.body["time_zone"], "UTC");
    assert_eq!(me.body["own_time_zone"], serde_json::Value::Null);
    assert_eq!(me.body["instance_time_zone"], "UTC");
    let r = t.heartbeat(&dev, DeviceState::Active).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["report_time_zone"], "UTC");

    // The admin moves the instance: everyone without their own zone follows.
    let r = t
        .call(
            Method::PATCH,
            "/admin/api/settings",
            Some(json!({ "time_zone": "America/Chicago" })),
            Some(&admin_s),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["time_zone"], "America/Chicago");
    let r = t.heartbeat(&dev, DeviceState::Active).await;
    assert_eq!(r.body["report_time_zone"], "America/Chicago");

    // The person picks their own.
    let r = t
        .call(
            Method::PATCH,
            "/v1/me",
            Some(json!({ "time_zone": "Europe/Berlin" })),
            Some(&session),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["time_zone"], "Europe/Berlin");
    assert_eq!(r.body["own_time_zone"], "Europe/Berlin");
    assert_eq!(r.body["instance_time_zone"], "America/Chicago");
    let r = t.heartbeat(&dev, DeviceState::Active).await;
    assert_eq!(r.body["report_time_zone"], "Europe/Berlin");

    // An empty zone follows the instance again.
    let r = t
        .call(
            Method::PATCH,
            "/v1/me",
            Some(json!({ "time_zone": "" })),
            Some(&session),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["time_zone"], "America/Chicago");
    assert_eq!(r.body["own_time_zone"], serde_json::Value::Null);
    let r = t.heartbeat(&dev, DeviceState::Active).await;
    assert_eq!(r.body["report_time_zone"], "America/Chicago");
}

#[tokio::test]
async fn unknown_zones_are_refused() {
    let t = TestApp::new().await;
    let (_admin, admin_s) = t.setup_admin("admin@example.org").await;
    for bad in ["Mars/Olympus_Mons", "not a zone", &"x".repeat(80)] {
        let r = t
            .call(
                Method::PATCH,
                "/v1/me",
                Some(json!({ "time_zone": bad })),
                Some(&admin_s),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(r.error_code(), "invalid_time_zone", "{bad}");

        let r = t
            .call(
                Method::PATCH,
                "/admin/api/settings",
                Some(json!({ "time_zone": bad })),
                Some(&admin_s),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let me = t.get("/v1/me", Some(&admin_s)).await;
    assert_eq!(me.body["time_zone"], "UTC");
}
