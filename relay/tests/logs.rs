//! What the relay logs (docs/ALLY-APP-PLAN.md §4.5): the route, the status
//! and a short code. Never a token, a handle, an instance key or a body.
//!
//! Every event at every level, from every crate (axum, hyper, reqwest, the
//! relay), goes to a buffer, through one request of each kind and a send
//! through the real APNs and FCM senders to fake servers.

mod common;

use axum::http::StatusCode;
use common::*;
use faro_proto::push::PushPlatform;
use faro_push_relay::config::LimitsConfig;
use faro_push_relay::handle::{HandleKey, HandleKeys};
use faro_push_relay::sender::SendError;
use faro_push_relay::{app, AppState, RelayParts};
use std::io::Write;
use std::sync::{Arc, Mutex};
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Write for Buffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Buffer {
    type Writer = Buffer;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl Buffer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

fn assert_clean(log: &str, secrets: &[&str]) {
    for s in secrets {
        assert!(!s.is_empty());
        assert!(!log.contains(s), "the log contains {s:?}:\n{log}");
    }
}

#[tokio::test]
async fn nothing_secret_is_logged() {
    let buf = Buffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let r = relay();
    let inst = Instance::new();
    let key_b64 = inst.key.public().to_b64();

    // A handle, a good send, a bad signature, an expired-looking skew, a
    // 410 and a 502 from the platform, a malformed body.
    let h = get_handle(&r.app, &inst.handle_request(PushPlatform::Fcm, FCM_TOKEN)).await;
    let ha = get_handle(&r.app, &inst.handle_request(PushPlatform::Apns, APNS_TOKEN)).await;
    let id = send_id();
    let send = inst.send(&h, &id, T0, true);
    assert_eq!(push(&r.app, &send).await.status, StatusCode::OK);
    assert_eq!(
        push(&r.app, &Instance::new().send(&h, &send_id(), T0, true))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        push(&r.app, &inst.send(&h, &send_id(), T0 - 3_600_000, true))
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    r.apns.answer(Err(SendError::Gone));
    assert_eq!(
        push(&r.app, &inst.send(&ha, &send_id(), T0, false))
            .await
            .status,
        StatusCode::GONE
    );
    r.apns.answer(Err(SendError::Upstream("apns_5xx")));
    assert_eq!(
        push(&r.app, &inst.send(&ha, &send_id(), T0, false))
            .await
            .status,
        StatusCode::BAD_GATEWAY
    );
    let body = serde_json::to_vec(&send).unwrap();
    let mut broken = body.clone();
    broken.push(b'x');
    assert_eq!(
        call(&r.app, post_raw("/v1/push", broken)).await.status,
        StatusCode::BAD_REQUEST
    );

    let log = buf.text();
    // The log says something useful ...
    assert!(log.contains(r#"route="/v1/push""#), "{log}");
    assert!(log.contains(r#"route="/v1/handles""#), "{log}");
    assert!(
        log.contains("status=403") && log.contains(r#"code="bad_signature""#),
        "{log}"
    );
    assert!(log.contains(r#"code="clock_skew""#), "{log}");
    assert!(log.contains(r#"code="token_gone""#), "{log}");
    assert!(log.contains(r#"code="sent""#), "{log}");
    // ... and nothing secret.
    let sig = serde_json::to_value(&send).unwrap()["sig"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_clean(
        &log,
        &[
            FCM_TOKEN,
            "SECRET",
            APNS_TOKEN,
            &h,
            &h[5..40],
            &ha,
            &key_b64,
            &sig,
            &id,
            &String::from_utf8_lossy(&body),
        ],
    );
}

#[tokio::test]
async fn real_senders_log_nothing_secret_either() {
    // The APNs and FCM senders against fake servers that fail, so the
    // upstream error paths log too, with reqwest and hyper at TRACE.
    let buf = Buffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // A fake upstream that answers 500 with a body echoing nothing.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let fake = axum::Router::new().fallback(|| async {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"reason":"InternalServerError"}"#,
        )
    });
    tokio::spawn(async move { axum::serve(listener, fake).await.unwrap() });

    let rng = ring::rand::SystemRandom::new();
    let der = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &rng,
    )
    .unwrap();
    use base64::Engine;
    let key_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(der.as_ref())
    );
    let clock = TestClock::new(T0);
    let apns = faro_push_relay::apns::ApnsSender::new(
        faro_push_relay::apns::ApnsSettings {
            team_id: "TEAM123456".into(),
            key_id: "KEY1234567".into(),
            topic: "org.faro-project.ally".into(),
            production_url: base.clone(),
            sandbox_url: base.clone(),
        },
        &key_pem,
        clock.clone(),
    )
    .unwrap();
    let account = faro_push_relay::fcm::ServiceAccount::from_json(
        &serde_json::json!({
            "project_id": "faro-ally-test",
            "private_key": FCM_TEST_ONLY_KEY,
            "client_email": "relay@faro-ally-test.iam.gserviceaccount.com",
        })
        .to_string(),
    )
    .unwrap();
    let fcm = faro_push_relay::fcm::FcmSender::new(
        &account,
        faro_push_relay::fcm::FcmUrls {
            token_url: Some(format!("{base}/token")),
            send_url: Some(format!("{base}/send")),
        },
        clock.clone(),
    )
    .unwrap();
    let state = AppState::new(RelayParts {
        handle_keys: HandleKeys::new(vec![HandleKey::new(1, [3; 32])]).unwrap(),
        apns: Some(Arc::new(apns)),
        fcm: Some(Arc::new(fcm)),
        limits: LimitsConfig::default(),
        behind_proxy: false,
        clock,
    });
    let relay = app(state);
    let inst = Instance::new();
    let ha = get_handle(&relay, &inst.handle_request(PushPlatform::Apns, APNS_TOKEN)).await;
    let hf = get_handle(&relay, &inst.handle_request(PushPlatform::Fcm, FCM_TOKEN)).await;
    let a = push(&relay, &inst.send(&ha, &send_id(), T0, true)).await;
    assert_eq!(a.status, StatusCode::BAD_GATEWAY);
    let a = push(&relay, &inst.send(&hf, &send_id(), T0, true)).await;
    assert_eq!(a.status, StatusCode::BAD_GATEWAY);

    let log = buf.text();
    assert!(log.contains("APNs refused a send"), "{log}");
    assert!(
        log.contains("Google refused the relay an access token"),
        "{log}"
    );
    assert_clean(
        &log,
        &[
            APNS_TOKEN,
            FCM_TOKEN,
            "SECRET",
            &ha,
            &hf,
            &inst.key.public().to_b64(),
        ],
    );
    // No JWT or key material either.
    assert!(!log.contains("eyJ"), "{log}");
    assert!(!log.contains("PRIVATE KEY"), "{log}");
}
