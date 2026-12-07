//! Shared by the relay's integration tests.
#![allow(dead_code)]

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, Response, StatusCode};
use axum::Router;
use faro_crypto::SigningKey;
use faro_proto::push::{HandleRequest, PushEnvironment, PushPlatform, PushSend};
use faro_push_relay::config::LimitsConfig;
use faro_push_relay::handle::{HandleKey, HandleKeys};
use faro_push_relay::sender::{RecordingSender, Sender};
use faro_push_relay::{app, AppState, Clock, RelayParts};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use tower::ServiceExt;

/// A throwaway RSA key for the fake Google token endpoint. It belongs to
/// no Google account. ring can't generate RSA keys, hence a file.
pub const FCM_TEST_ONLY_KEY: &str = include_str!("../data/fcm-test-only-key.pem");

/// 2026-12-07T00:00:00Z.
pub const T0: i64 = 1_796_601_600_000;

pub const APNS_TOKEN: &str = "00fc13adff785122b4ad28809a3420982341241421348097878e577c991de8f0";
pub const FCM_TOKEN: &str = "fcm-SECRET-token:APA91bHun4MxP5egoKMwt2KZFBaFUH";

/// A clock the test moves.
#[derive(Debug)]
pub struct TestClock(pub AtomicI64);

impl TestClock {
    pub fn new(ms: i64) -> Arc<Self> {
        Arc::new(TestClock(AtomicI64::new(ms)))
    }
    pub fn set(&self, ms: i64) {
        self.0.store(ms, Ordering::SeqCst);
    }
    pub fn advance(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

pub struct Relay {
    pub app: Router,
    pub state: AppState,
    pub clock: Arc<TestClock>,
    pub apns: Arc<RecordingSender>,
    pub fcm: Arc<RecordingSender>,
}

pub struct Options {
    pub keys: Vec<HandleKey>,
    pub apns: bool,
    pub fcm: bool,
    pub limits: LimitsConfig,
    pub behind_proxy: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            keys: vec![HandleKey::new(1, [0x11; 32])],
            apns: true,
            fcm: true,
            limits: LimitsConfig::default(),
            behind_proxy: false,
        }
    }
}

pub fn relay() -> Relay {
    relay_with(Options::default())
}

pub fn relay_with(o: Options) -> Relay {
    let clock = TestClock::new(T0);
    let apns = Arc::new(RecordingSender::new());
    let fcm = Arc::new(RecordingSender::new());
    let state = AppState::new(RelayParts {
        handle_keys: HandleKeys::new(o.keys).unwrap(),
        apns: o.apns.then(|| apns.clone() as Arc<dyn Sender>),
        fcm: o.fcm.then(|| fcm.clone() as Arc<dyn Sender>),
        limits: o.limits,
        behind_proxy: o.behind_proxy,
        clock: clock.clone(),
    });
    Relay {
        app: app(state.clone()),
        state,
        clock,
        apns,
        fcm,
    }
}

pub struct Answer {
    pub status: StatusCode,
    pub headers: axum::http::HeaderMap,
    pub json: serde_json::Value,
}

impl Answer {
    pub fn error(&self) -> &str {
        self.json["error"].as_str().unwrap_or("")
    }
}

pub async fn read(resp: Response<Body>) -> Answer {
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    Answer {
        status,
        headers,
        json,
    }
}

/// Every request gets a peer address, as the real listener gives it.
pub const PEER: ([u8; 4], u16) = ([203, 0, 113, 7], 40000);

pub async fn call(app: &Router, req: Request<Body>) -> Answer {
    read(app.clone().oneshot(req).await.unwrap()).await
}

pub fn post_json(path: &str, body: &serde_json::Value) -> Request<Body> {
    post_raw(path, body.to_string().into_bytes())
}

pub fn post_raw(path: &str, body: Vec<u8>) -> Request<Body> {
    post_from(path, body, SocketAddr::from(PEER))
}

pub fn post_from(path: &str, body: Vec<u8>, peer: SocketAddr) -> Request<Body> {
    let mut r = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    r.extensions_mut().insert(ConnectInfo(peer));
    r
}

pub struct Instance {
    pub key: SigningKey,
}

impl Instance {
    pub fn new() -> Self {
        Instance {
            key: SigningKey::generate(),
        }
    }

    pub fn handle_request(&self, platform: PushPlatform, token: &str) -> HandleRequest {
        HandleRequest {
            platform,
            token: token.to_owned(),
            environment: PushEnvironment::Production,
            instance_key: self.key.public(),
        }
    }

    /// A signed send.
    pub fn send(&self, handle: &str, id: &str, sent_at_ms: i64, urgent: bool) -> PushSend {
        let bytes = PushSend::signing_bytes(handle, id, sent_at_ms, urgent);
        PushSend {
            v: 1,
            handle: handle.to_owned(),
            id: id.to_owned(),
            sent_at_ms,
            urgent,
            sig: self.key.sign_raw(&bytes),
        }
    }
}

static IDS: AtomicU64 = AtomicU64::new(1);

/// A fresh send id.
pub fn send_id() -> String {
    format!("{:032x}", IDS.fetch_add(1, Ordering::SeqCst))
}

/// Ask `relay` for a handle, as the app does.
pub async fn get_handle(app: &Router, req: &HandleRequest) -> String {
    let a = call(
        app,
        post_json("/v1/handles", &serde_json::to_value(req).unwrap()),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.json);
    a.json["handle"].as_str().unwrap().to_owned()
}

pub async fn push(app: &Router, send: &PushSend) -> Answer {
    call(
        app,
        post_json("/v1/push", &serde_json::to_value(send).unwrap()),
    )
    .await
}
