//! The APNs and FCM senders end to end, against fake Apple and Google
//! servers on 127.0.0.1 (plain HTTP/1.1; the HTTP/2-only client is for
//! `https` bases). These check what the relay sends and how it reads the
//! answers. They do not show that real Apple or Google servers accept it.

mod common;

use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use common::*;
use faro_proto::push::{fixed_text, PushEnvironment, PushPlatform};
use faro_push_relay::apns::{ApnsSender, ApnsSettings, JWT_REFRESH_SECS};
use faro_push_relay::config::LimitsConfig;
use faro_push_relay::fcm::{FcmSender, FcmUrls, ServiceAccount, SCOPE};
use faro_push_relay::handle::{HandleKey, HandleKeys};
use faro_push_relay::sender::{SendError, Sender, Target};
use faro_push_relay::{app, AppState, RelayParts};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, RsaKeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_2048_8192_SHA256,
};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn pem(der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let lines: Vec<String> = body
        .as_bytes()
        .chunks(64)
        .map(|c| String::from_utf8(c.to_vec()).unwrap())
        .collect();
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        lines.join("\n")
    )
}

/// A fresh P-256 key: its PEM and its public key.
fn p256() -> (String, Vec<u8>) {
    let rng = SystemRandom::new();
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.as_ref(), &rng).unwrap();
    (pem(der.as_ref()), pair.public_key().as_ref().to_vec())
}

fn rsa_public() -> Vec<u8> {
    let b64: String = FCM_TEST_ONLY_KEY
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let der = STANDARD.decode(b64).unwrap();
    RsaKeyPair::from_pkcs8(&der)
        .unwrap()
        .public()
        .as_ref()
        .to_vec()
}

/// Split a JWT, check its signature with `verify`, return header and claims.
fn open_jwt(
    jwt: &str,
    verify: impl Fn(&[u8], &[u8]) -> bool,
) -> (serde_json::Value, serde_json::Value) {
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "a JWT has three parts");
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    let sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    let input = format!("{}.{}", parts[0], parts[1]);
    assert!(
        verify(input.as_bytes(), &sig),
        "the JWT's signature verifies"
    );
    (header, claims)
}

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

#[derive(Debug, Clone)]
struct Seen {
    path: String,
    headers: HashMap<String, String>,
    body: serde_json::Value,
}

#[derive(Clone, Default)]
struct Fake {
    seen: Arc<Mutex<Vec<Seen>>>,
    /// Answers to give, in order; then 200.
    answers: Arc<Mutex<VecDeque<(u16, String)>>>,
    tokens_issued: Arc<Mutex<Vec<serde_json::Value>>>,
}

impl Fake {
    fn queue(&self, status: u16, body: &str) {
        self.answers
            .lock()
            .unwrap()
            .push_back((status, body.to_owned()));
    }
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
    fn record(
        &self,
        path: String,
        headers: &HeaderMap,
        body: serde_json::Value,
    ) -> (StatusCode, String) {
        let headers = headers
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
            .collect();
        self.seen.lock().unwrap().push(Seen {
            path,
            headers,
            body,
        });
        match self.answers.lock().unwrap().pop_front() {
            Some((s, b)) => (StatusCode::from_u16(s).unwrap(), b),
            None => (StatusCode::OK, String::new()),
        }
    }
}

// ---------------------------------------------------------------------------
// APNs
// ---------------------------------------------------------------------------

async fn fake_apns(fake: Fake) -> String {
    async fn device(
        State(f): State<Fake>,
        Path((env, token)): Path<(String, String)>,
        headers: HeaderMap,
        body: Json<serde_json::Value>,
    ) -> (StatusCode, String) {
        f.record(format!("/{env}/3/device/{token}"), &headers, body.0)
    }
    serve(
        Router::new()
            .route("/{env}/3/device/{token}", post(device))
            .with_state(fake),
    )
    .await
}

struct Apns {
    sender: Arc<ApnsSender>,
    fake: Fake,
    public: Vec<u8>,
    clock: Arc<TestClock>,
}

async fn apns() -> Apns {
    let fake = Fake::default();
    let base = fake_apns(fake.clone()).await;
    let (key_pem, public) = p256();
    let clock = TestClock::new(T0);
    let sender = ApnsSender::new(
        ApnsSettings {
            team_id: "TEAM123456".into(),
            key_id: "KEY1234567".into(),
            topic: "org.faro-project.ally".into(),
            production_url: format!("{base}/prod"),
            sandbox_url: format!("{base}/sandbox/"),
        },
        &key_pem,
        clock.clone(),
    )
    .unwrap();
    Apns {
        sender: Arc::new(sender),
        fake,
        public,
        clock,
    }
}

fn apns_target(env: PushEnvironment) -> Target {
    Target {
        platform: PushPlatform::Apns,
        environment: env,
        token: APNS_TOKEN.into(),
    }
}

#[tokio::test]
async fn apns_request_is_what_apple_documents() {
    let a = apns().await;
    let id = send_id();
    a.sender
        .send(&apns_target(PushEnvironment::Production), true, &id)
        .await
        .unwrap();
    let seen = a.fake.seen();
    assert_eq!(seen.len(), 1);
    let s = &seen[0];
    assert_eq!(s.path, format!("/prod/3/device/{APNS_TOKEN}"));
    assert_eq!(s.headers["apns-topic"], "org.faro-project.ally");
    assert_eq!(s.headers["apns-push-type"], "alert");
    assert_eq!(s.headers["apns-priority"], "10");
    assert_eq!(s.headers["apns-collapse-id"], id);
    let t0_secs = T0 / 1000;
    assert_eq!(
        s.headers["apns-expiration"],
        (t0_secs + 24 * 3600).to_string()
    );
    let (title, body) = fixed_text(true);
    assert_eq!(
        s.body,
        serde_json::json!({ "aps": { "alert": { "title": title, "body": body }, "sound": "default" } })
    );

    // The JWT: ES256, kid, iss, iat, and a signature the key's public half verifies.
    let auth = &s.headers["authorization"];
    let jwt = auth.strip_prefix("bearer ").expect("bearer <jwt>");
    let (header, claims) = open_jwt(jwt, |input, sig| {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &a.public)
            .verify(input, sig)
            .is_ok()
    });
    assert_eq!(
        header,
        serde_json::json!({ "alg": "ES256", "kid": "KEY1234567" })
    );
    assert_eq!(
        claims,
        serde_json::json!({ "iss": "TEAM123456", "iat": t0_secs })
    );

    // Not urgent: an hour. Sandbox goes to the sandbox base.
    a.sender
        .send(&apns_target(PushEnvironment::Sandbox), false, &send_id())
        .await
        .unwrap();
    let s = &a.fake.seen()[1];
    assert_eq!(s.path, format!("/sandbox/3/device/{APNS_TOKEN}"));
    assert_eq!(s.headers["apns-expiration"], (t0_secs + 3600).to_string());
    let (_, body) = fixed_text(false);
    assert_eq!(s.body["aps"]["alert"]["body"], body);
}

#[tokio::test]
async fn apns_jwt_is_reused_then_remade_after_50_minutes() {
    let a = apns().await;
    let t = apns_target(PushEnvironment::Production);
    a.sender.send(&t, false, &send_id()).await.unwrap();
    a.clock.advance((JWT_REFRESH_SECS - 1) * 1000);
    a.sender.send(&t, false, &send_id()).await.unwrap();
    a.clock.advance(1000);
    a.sender.send(&t, false, &send_id()).await.unwrap();
    let seen = a.fake.seen();
    let auth: Vec<&String> = seen.iter().map(|s| &s.headers["authorization"]).collect();
    assert_eq!(auth[0], auth[1]);
    assert_ne!(auth[1], auth[2]);
}

#[tokio::test]
async fn apns_expired_provider_token_is_remade_once() {
    let a = apns().await;
    let t = apns_target(PushEnvironment::Production);
    a.fake.queue(403, r#"{"reason":"ExpiredProviderToken"}"#);
    a.sender.send(&t, false, &send_id()).await.unwrap();
    let seen = a.fake.seen();
    assert_eq!(seen.len(), 2);
    assert_ne!(
        seen[0].headers["authorization"],
        seen[1].headers["authorization"]
    );
    // Twice in a row: one retry only, then upstream.
    a.fake.queue(403, r#"{"reason":"ExpiredProviderToken"}"#);
    a.fake.queue(403, r#"{"reason":"ExpiredProviderToken"}"#);
    assert_eq!(
        a.sender.send(&t, false, &send_id()).await,
        Err(SendError::Upstream("apns_403"))
    );
    assert_eq!(a.fake.seen().len(), 4);
}

#[tokio::test]
async fn apns_answers() {
    let a = apns().await;
    let t = apns_target(PushEnvironment::Production);
    for (status, body, want) in [
        (
            410,
            r#"{"reason":"Unregistered","timestamp":1}"#,
            Err(SendError::Gone),
        ),
        (410, r#"{"reason":"ExpiredToken"}"#, Err(SendError::Gone)),
        (400, r#"{"reason":"BadDeviceToken"}"#, Err(SendError::Gone)),
        (
            400,
            r#"{"reason":"DeviceTokenNotForTopic"}"#,
            Err(SendError::Upstream("apns_topic")),
        ),
        (
            400,
            r#"{"reason":"BadCollapseId"}"#,
            Err(SendError::Upstream("apns_400")),
        ),
        (
            403,
            r#"{"reason":"InvalidProviderToken"}"#,
            Err(SendError::Upstream("apns_403")),
        ),
        (
            429,
            r#"{"reason":"TooManyRequests"}"#,
            Err(SendError::Upstream("apns_429")),
        ),
        (500, "", Err(SendError::Upstream("apns_5xx"))),
        (
            503,
            r#"{"reason":"Shutdown"}"#,
            Err(SendError::Upstream("apns_5xx")),
        ),
    ] {
        a.fake.queue(status, body);
        assert_eq!(
            a.sender.send(&t, false, &send_id()).await,
            want,
            "{status} {body}"
        );
    }
}

#[tokio::test]
async fn apns_unreachable_is_upstream() {
    let (key_pem, _) = p256();
    // A port nothing listens on.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = format!("http://{}", l.local_addr().unwrap());
    drop(l);
    let sender = ApnsSender::new(
        ApnsSettings {
            team_id: "T".into(),
            key_id: "K".into(),
            topic: "org.faro-project.ally".into(),
            production_url: dead.clone(),
            sandbox_url: dead,
        },
        &key_pem,
        TestClock::new(T0),
    )
    .unwrap();
    assert_eq!(
        sender
            .send(&apns_target(PushEnvironment::Production), false, &send_id())
            .await,
        Err(SendError::Upstream("apns_unreachable"))
    );
}

/// The whole path: app → relay → fake Apple, and Apple's 410 back to the instance.
#[tokio::test]
async fn relay_to_fake_apple_end_to_end() {
    let a = apns().await;
    let state = AppState::new(RelayParts {
        handle_keys: HandleKeys::new(vec![HandleKey::new(1, [5; 32])]).unwrap(),
        apns: Some(a.sender.clone()),
        fcm: None,
        limits: LimitsConfig::default(),
        behind_proxy: false,
        clock: a.clock.clone(),
    });
    let relay = app(state);
    let inst = Instance::new();
    let h = get_handle(&relay, &inst.handle_request(PushPlatform::Apns, APNS_TOKEN)).await;
    let id = send_id();
    let r = push(&relay, &inst.send(&h, &id, T0, true)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let seen = a.fake.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].path, format!("/prod/3/device/{APNS_TOKEN}"));
    assert_eq!(seen[0].headers["apns-collapse-id"], id);

    a.fake.queue(410, r#"{"reason":"Unregistered"}"#);
    let r = push(&relay, &inst.send(&h, &send_id(), T0, true)).await;
    assert_eq!(r.status, StatusCode::GONE);
    a.fake.queue(500, "");
    let r = push(&relay, &inst.send(&h, &send_id(), T0, true)).await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
    assert_eq!(r.error(), "upstream");
}

// ---------------------------------------------------------------------------
// FCM
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize)]
struct TokenForm {
    grant_type: String,
    assertion: String,
}

async fn fake_google(fake: Fake, rsa_public: Vec<u8>) -> String {
    let public = Arc::new(rsa_public);
    let token_fake = fake.clone();
    let token = move |Form(form): Form<TokenForm>| {
        let public = public.clone();
        let f = token_fake.clone();
        async move {
            assert_eq!(
                form.grant_type,
                "urn:ietf:params:oauth:grant-type:jwt-bearer"
            );
            let (header, claims) = open_jwt(&form.assertion, |input, sig| {
                UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public.as_slice())
                    .verify(input, sig)
                    .is_ok()
            });
            assert_eq!(header["alg"], "RS256");
            assert_eq!(header["typ"], "JWT");
            assert_eq!(header["kid"], "test-key-id");
            let mut issued = f.tokens_issued.lock().unwrap();
            issued.push(claims.clone());
            let n = issued.len();
            Json(serde_json::json!({
                "access_token": format!("access-{n}"),
                "expires_in": 3599,
                "token_type": "Bearer",
            }))
        }
    };
    async fn send(
        State(f): State<Fake>,
        Path(project): Path<String>,
        headers: HeaderMap,
        body: Json<serde_json::Value>,
    ) -> (StatusCode, String) {
        f.record(format!("/v1/projects/{project}"), &headers, body.0)
    }
    serve(
        Router::new()
            .route("/token", post(token))
            .route("/v1/projects/{project}", post(send))
            .with_state(fake),
    )
    .await
}

struct Fcm {
    sender: Arc<FcmSender>,
    fake: Fake,
    base: String,
    clock: Arc<TestClock>,
}

async fn fcm() -> Fcm {
    let fake = Fake::default();
    let base = fake_google(fake.clone(), rsa_public()).await;
    let account = ServiceAccount::from_json(
        &serde_json::json!({
            "type": "service_account",
            "project_id": "faro-ally-test",
            "private_key_id": "test-key-id",
            "private_key": FCM_TEST_ONLY_KEY,
            "client_email": "relay@faro-ally-test.iam.gserviceaccount.com",
            "token_uri": "https://oauth2.googleapis.com/token",
        })
        .to_string(),
    )
    .unwrap();
    let clock = TestClock::new(T0);
    let sender = FcmSender::new(
        &account,
        FcmUrls {
            token_url: Some(format!("{base}/token")),
            send_url: Some(format!("{base}/v1/projects/faro-ally-test")),
        },
        clock.clone(),
    )
    .unwrap();
    Fcm {
        sender: Arc::new(sender),
        fake,
        base,
        clock,
    }
}

fn fcm_target() -> Target {
    Target {
        platform: PushPlatform::Fcm,
        environment: PushEnvironment::Production,
        token: FCM_TOKEN.into(),
    }
}

#[tokio::test]
async fn fcm_request_is_what_google_documents() {
    let f = fcm().await;
    let id = send_id();
    f.sender.send(&fcm_target(), true, &id).await.unwrap();

    let issued = f.fake.tokens_issued.lock().unwrap().clone();
    assert_eq!(issued.len(), 1);
    let c = &issued[0];
    let iat = T0 / 1000;
    assert_eq!(c["iss"], "relay@faro-ally-test.iam.gserviceaccount.com");
    assert_eq!(c["scope"], SCOPE);
    assert_eq!(c["aud"], format!("{}/token", f.base));
    assert_eq!(c["iat"], iat);
    assert_eq!(c["exp"], iat + 3600);

    let seen = f.fake.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].path, "/v1/projects/faro-ally-test");
    assert_eq!(seen[0].headers["authorization"], "Bearer access-1");
    let (title, body) = fixed_text(true);
    assert_eq!(
        seen[0].body,
        serde_json::json!({
            "message": {
                "token": FCM_TOKEN,
                "notification": { "title": title, "body": body },
                "android": {
                    "priority": "HIGH",
                    "collapse_key": id,
                    "ttl": "86400s",
                    "notification": { "channel_id": "urgent", "tag": id },
                },
            }
        })
    );
}

#[tokio::test]
async fn fcm_channel_follows_urgency_and_the_tag_is_the_send_id() {
    let f = fcm().await;
    let (urgent_id, other_id) = (send_id(), send_id());
    f.sender
        .send(&fcm_target(), true, &urgent_id)
        .await
        .unwrap();
    f.sender
        .send(&fcm_target(), false, &other_id)
        .await
        .unwrap();
    let seen = f.fake.seen();
    let notification = |i: usize| seen[i].body["message"]["android"]["notification"].clone();
    assert_eq!(
        notification(0),
        serde_json::json!({ "channel_id": "urgent", "tag": urgent_id })
    );
    assert_eq!(
        notification(1),
        serde_json::json!({ "channel_id": "other", "tag": other_id })
    );
}

#[tokio::test]
async fn fcm_access_token_is_cached_until_near_expiry() {
    let f = fcm().await;
    let t = fcm_target();
    f.sender.send(&t, false, &send_id()).await.unwrap();
    // 3599 s, used until five minutes before: 3299 s.
    f.clock.advance(3_298_000);
    f.sender.send(&t, false, &send_id()).await.unwrap();
    f.clock.advance(1000);
    f.sender.send(&t, false, &send_id()).await.unwrap();
    let seen = f.fake.seen();
    assert_eq!(seen[0].headers["authorization"], "Bearer access-1");
    assert_eq!(seen[1].headers["authorization"], "Bearer access-1");
    assert_eq!(seen[2].headers["authorization"], "Bearer access-2");
}

#[tokio::test]
async fn fcm_401_fetches_a_new_token_once() {
    let f = fcm().await;
    let t = fcm_target();
    f.fake
        .queue(401, r#"{"error":{"code":401,"status":"UNAUTHENTICATED"}}"#);
    f.sender.send(&t, false, &send_id()).await.unwrap();
    let seen = f.fake.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].headers["authorization"], "Bearer access-2");
    f.fake.queue(401, "{}");
    f.fake.queue(401, "{}");
    assert_eq!(
        f.sender.send(&t, false, &send_id()).await,
        Err(SendError::Upstream("fcm_401"))
    );
}

#[tokio::test]
async fn fcm_answers() {
    let f = fcm().await;
    let t = fcm_target();
    let unregistered = r#"{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}]}}"#;
    let bad_token = r#"{"error":{"code":400,"message":"The registration token is not a valid FCM registration token","status":"INVALID_ARGUMENT","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"INVALID_ARGUMENT"}]}}"#;
    let bad_other = r#"{"error":{"code":400,"message":"Invalid value at 'message.android.ttl'","status":"INVALID_ARGUMENT"}}"#;
    let wrong_project = r#"{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND"}}"#;
    for (status, body, want) in [
        (404, unregistered, Err(SendError::Gone)),
        (400, bad_token, Err(SendError::Gone)),
        (400, bad_other, Err(SendError::Upstream("fcm_400"))),
        (404, wrong_project, Err(SendError::Upstream("fcm_404"))),
        (429, "{}", Err(SendError::Upstream("fcm_429"))),
        (503, "{}", Err(SendError::Upstream("fcm_5xx"))),
    ] {
        f.fake.queue(status, body);
        assert_eq!(
            f.sender.send(&t, false, &send_id()).await,
            want,
            "{status} {body}"
        );
    }
}

#[tokio::test]
async fn relay_to_fake_google_end_to_end() {
    let f = fcm().await;
    let state = AppState::new(RelayParts {
        handle_keys: HandleKeys::new(vec![HandleKey::new(1, [6; 32])]).unwrap(),
        apns: None,
        fcm: Some(f.sender.clone()),
        limits: LimitsConfig::default(),
        behind_proxy: false,
        clock: f.clock.clone(),
    });
    let relay = app(state);
    let inst = Instance::new();
    let h = get_handle(&relay, &inst.handle_request(PushPlatform::Fcm, FCM_TOKEN)).await;
    let r = push(&relay, &inst.send(&h, &send_id(), T0, false)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(f.fake.seen()[0].body["message"]["token"], FCM_TOKEN);
    // iPhones: not configured on this relay.
    let a = call(
        &relay,
        post_json(
            "/v1/handles",
            &serde_json::to_value(inst.handle_request(PushPlatform::Apns, APNS_TOKEN)).unwrap(),
        ),
    )
    .await;
    assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE);
}
