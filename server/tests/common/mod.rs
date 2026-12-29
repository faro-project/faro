//! Shared harness for the in-process integration tests.
//!
//! Builds the real router through [`faro_server::bootstrap::open`] (SQLite in
//! a temp dir, local-disk blobs, [`TestMailer`], [`ManualClock`]) and drives
//! it with `tower::ServiceExt::oneshot`. Devices are simulated with real
//! faro-crypto keys: every event is genuinely signed, hash-chained and
//! encrypted to the member's key.

#![allow(dead_code)] // Not every test binary uses every helper.

use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use faro_crypto::{
    seal_item, AccountSeed, ChainHead, EncryptionKeypair, KdfParams, Recipient, SigningKey,
    WrappedKeys,
};
use faro_proto::api::{
    auth_headers, request_signing_bytes, EnrollResponse, SignedRecipientManifest,
};
use faro_proto::keys::{
    AccountPublicKeys, DeviceEndorsement, KeyRewrap, ManifestAlly, ManifestRef,
    MemberEncKeyBinding, PersonEndorsement, RecipientManifest, Signed, MANIFEST_FORMAT,
};
use faro_proto::{
    DeviceId, EncPublicKey, EventHeader, EventKind, Hash32, InstanceId, SignPublicKey, SignedEvent,
    Urgency, UserId, EVENT_HEADER_VERSION,
};
use faro_server::clock::ManualClock;
use faro_server::config::{Config, RegistrationMode};
use faro_server::mailer::TestMailer;
use faro_server::AppState;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

pub mod roster;
pub mod served;

pub const COOKIE: &str = "faro_session";

pub struct TestApp {
    pub app: Router,
    pub state: AppState,
    pub mailer: TestMailer,
    pub clock: ManualClock,
    pub dir: tempfile::TempDir,
    /// The account keys [`TestApp::create_keys`] made, by account, so a
    /// helper that needs someone's keys (an ally being linked who is also
    /// a member) uses the ones they have.
    pub made_keys: std::sync::Mutex<std::collections::HashMap<UserId, MemberKeys>>,
}

/// A config suitable for tests: dev mode, open registration for
/// `example.org`, generous rate limits (one test checks limiting explicitly).
pub fn test_config(dir: &std::path::Path) -> Config {
    let mut c = Config {
        data_dir: dir.join("data"),
        dev: true,
        ..Config::default()
    };
    c.registration.mode = RegistrationMode::Open;
    c.registration.allowed_email_domains = vec!["example.org".into()];
    c.rate_limit.unauthenticated_per_minute = 10_000;
    c.rate_limit.magic_links_per_email_per_hour = 10_000;
    // One email per alert unless a test asks for coalescing.
    c.device_limits.email_interval_secs = 0;
    c.validate().expect("test config validates");
    c
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
    pub raw: Vec<u8>,
}

impl Resp {
    pub fn error_code(&self) -> &str {
        self.body["error"].as_str().unwrap_or("")
    }
}

impl TestApp {
    pub async fn new() -> Self {
        Self::with_config(|_| {}).await
    }

    pub async fn with_config(tweak: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cfg = test_config(dir.path());
        tweak(&mut cfg);
        cfg.validate().expect("tweaked config validates");
        let mailer = TestMailer::new();
        let clock = ManualClock::starting_now();
        let state =
            faro_server::bootstrap::open(cfg, Arc::new(mailer.clone()), Arc::new(clock.clone()))
                .await
                .expect("bootstrap");
        let app = faro_server::router::build(state.clone());
        TestApp {
            app,
            state,
            mailer,
            clock,
            dir,
            made_keys: Default::default(),
        }
    }

    pub fn instance_id(&self) -> InstanceId {
        self.state.instance_id().clone()
    }

    pub async fn send(&self, req: Request<Body>) -> Resp {
        let resp = self.app.clone().oneshot(req).await.expect("infallible");
        let status = resp.status();
        let headers = resp.headers().clone();
        let raw = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body")
            .to_vec();
        let body = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        Resp {
            status,
            headers,
            body,
            raw,
        }
    }

    /// A JSON (or bodyless) request, optionally with a session cookie.
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        session: Option<&str>,
    ) -> Resp {
        let mut b = Request::builder().method(method).uri(path);
        if let Some(s) = session {
            b = b.header(header::COOKIE, format!("{COOKIE}={s}"));
        }
        let body = match body {
            Some(v) => {
                b = b.header(header::CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(&v).expect("json"))
            }
            None => Body::empty(),
        };
        self.send(b.body(body).expect("request")).await
    }

    pub async fn get(&self, path: &str, session: Option<&str>) -> Resp {
        self.call(Method::GET, path, None, session).await
    }

    pub async fn post(&self, path: &str, body: Value, session: Option<&str>) -> Resp {
        self.call(Method::POST, path, Some(body), session).await
    }

    /// Mint a setup token and create the first admin. Returns the session.
    pub async fn setup_admin(&self, email: &str) -> (UserId, String) {
        let token = faro_server::bootstrap::issue_setup_token(&self.state)
            .await
            .expect("db")
            .expect("no admin yet");
        let r = self
            .post(
                "/v1/setup",
                json!({"setup_token": token.as_str(), "email": email, "display_name": "Admin"}),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        let cookie = session_from(&r.headers).expect("setup sets a session cookie");
        (
            UserId::new(r.body["user"]["id"].as_str().expect("id")),
            cookie,
        )
    }

    /// Request a magic link and return the token from the emailed URL.
    pub async fn magic_link_token(&self, email: &str) -> String {
        let before = self.mailer.sent().len();
        let r = self
            .post("/v1/auth/magic-link", json!({ "email": email }), None)
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
        self.sign_in_token_after(before, email).await
    }

    /// The token of the newest sign-in link emailed to `email` since
    /// `before` messages had been sent. Sending is asynchronous, and notices
    /// that earlier requests caused go out on their own tasks: one to the
    /// same address can land before, between or after, so only a message
    /// that holds a sign-in link counts.
    async fn sign_in_token_after(&self, before: usize, email: &str) -> String {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let sent = self.mailer.sent();
            let new = sent.get(before..).unwrap_or_default();
            if let Some(token) = new
                .iter()
                .rev()
                .filter(|m| m.to == email && m.text.contains("/auth/verify#token="))
                .find_map(|m| token_from_email(&m.text))
            {
                return token;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no sign-in link emailed to {email}; sent since it was asked for: {:?}",
                new.iter().map(|m| (&m.to, &m.subject)).collect::<Vec<_>>()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Sign in (creating the account under open registration).
    pub async fn sign_in(&self, email: &str) -> (UserId, String) {
        let token = self.magic_link_token(email).await;
        let r = self
            .post(
                "/v1/auth/magic-link/verify",
                json!({ "token": token }),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let cookie = session_from(&r.headers).expect("cookie");
        (
            UserId::new(r.body["user"]["id"].as_str().expect("id")),
            cookie,
        )
    }

    /// A JSON (or bodyless) request with an app's bearer token.
    pub async fn call_bearer(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        token: &str,
    ) -> Resp {
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        let body = match body {
            Some(v) => {
                b = b.header(header::CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(&v).expect("json"))
            }
            None => Body::empty(),
        };
        self.send(b.body(body).expect("request")).await
    }

    /// Ask for a sign-in link as Faro Ally does. Returns the emailed token
    /// and the verifier the app keeps.
    pub async fn app_link(&self, email: &str, label: &str) -> (String, String) {
        let verifier = faro_server::tokens::new_token().as_str().to_owned();
        let before = self.mailer.sent().len();
        let r = self
            .post(
                "/v1/auth/app/start",
                json!({
                    "email": email,
                    "challenge": faro_server::api::auth::app_challenge(&verifier),
                    "label": label,
                }),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
        (self.sign_in_token_after(before, email).await, verifier)
    }

    /// Sign in as Faro Ally does (creating the account under open
    /// registration). Returns the app session's bearer token.
    pub async fn app_sign_in(&self, email: &str, label: &str) -> (UserId, String) {
        let (token, verifier) = self.app_link(email, label).await;
        let r = self
            .post(
                "/v1/auth/app/finish",
                json!({ "token": token, "verifier": verifier }),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        (
            UserId::new(r.body["user"]["id"].as_str().expect("id")),
            r.body["session_token"].as_str().expect("token").to_owned(),
        )
    }

    /// Make account keys, upload them, and store the first (empty)
    /// recipient manifest, as a member's browser does at setup.
    pub async fn create_member_keys(&self, member: &UserId, session: &str) -> MemberKeys {
        let keys = self.create_keys(member, session).await;
        let m = keys.manifest(&self.instance_id(), member, 1, &[], self.clock_ms());
        let r = self.put_manifest(session, &m).await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        keys
    }

    /// Make account keys and upload them (`PUT /v1/me/keys`), without a
    /// recipient manifest: what every account does before anything that
    /// needs keys.
    pub async fn create_keys(&self, account: &UserId, session: &str) -> MemberKeys {
        let keys = MemberKeys::generate(&self.instance_id(), account, self.clock_ms());
        let r = self
            .call(
                Method::PUT,
                "/v1/me/keys",
                Some(keys.put_body()),
                Some(session),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        self.made_keys
            .lock()
            .unwrap()
            .insert(account.clone(), keys.clone());
        keys
    }

    /// The keys [`TestApp::create_keys`] made for `account`, or new ones.
    pub async fn keys_of(&self, account: &UserId, session: &str) -> MemberKeys {
        let made = self.made_keys.lock().unwrap().get(account).cloned();
        match made {
            Some(k) => k,
            None => self.create_keys(account, session).await,
        }
    }

    /// Record `keys` as `account`'s (after it replaced its keys).
    pub fn remember_keys(&self, account: &UserId, keys: &MemberKeys) {
        self.made_keys
            .lock()
            .unwrap()
            .insert(account.clone(), keys.clone());
    }

    /// [`TestApp::create_keys`], under the name version 1's tests used.
    pub async fn create_member_keys_only(&self, member: &UserId, session: &str) -> MemberKeys {
        self.create_keys(member, session).await
    }

    /// `signer` (holding `keys`) endorses `subject`'s signing key, as their
    /// client does when the safety codes match (PROTOCOL.md §5.2).
    pub fn person_endorsement(
        &self,
        signer: &UserId,
        keys: &MemberKeys,
        subject: &UserId,
        subject_sign: SignPublicKey,
    ) -> Signed<PersonEndorsement> {
        keys.sign.endorse(PersonEndorsement {
            instance_id: self.instance_id(),
            signer_id: signer.clone(),
            subject_id: subject.clone(),
            subject_sign_pubkey: subject_sign,
            endorsed_at_ms: self.clock_ms(),
        })
    }

    /// `PUT /v1/me/endorsements/{subject}`.
    pub async fn put_endorsement(
        &self,
        session: &str,
        subject: &UserId,
        e: &Signed<PersonEndorsement>,
    ) -> Resp {
        self.call(
            Method::PUT,
            &format!("/v1/me/endorsements/{subject}"),
            Some(serde_json::to_value(e).expect("json")),
            Some(session),
        )
        .await
    }

    pub fn clock_ms(&self) -> i64 {
        use faro_server::clock::Clock;
        self.clock.now_ms()
    }

    pub async fn enroll_code(&self, session: &str) -> String {
        let r = self
            .post("/v1/me/enroll-codes", json!({}), Some(session))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        r.body["code"].as_str().expect("code").to_owned()
    }

    /// Enroll a fresh device with `code` (device stays pending).
    pub async fn enroll(&self, code: &str, member_enc: &EncryptionKeypair) -> TestDevice {
        self.enroll_as(code, member_enc, "macos", "Sam's MacBook")
            .await
    }

    /// Enroll a fresh device of any platform (device stays pending).
    pub async fn enroll_as(
        &self,
        code: &str,
        member_enc: &EncryptionKeypair,
        platform: &str,
        name: &str,
    ) -> TestDevice {
        let key = SigningKey::generate();
        let r = self
            .post(
                "/v1/devices/enroll",
                json!({
                    "enroll_code": code,
                    "sign_pubkey": key.public(),
                    "platform": platform,
                    "device_name": name,
                    "client_version": "0.1.0",
                }),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        let er: EnrollResponse = serde_json::from_value(r.body).expect("EnrollResponse");
        TestDevice::new(key, er, self.instance_id(), member_enc.public())
    }

    /// Endorse `dev`, anchored to the member's current manifest.
    pub async fn endorse(&self, dev: &TestDevice, member: &MemberKeys, session: &str) -> Resp {
        let min_manifest = self
            .latest_manifest(&dev.member_id, session)
            .await
            .expect("member has a manifest")
            .body
            .reference();
        self.endorse_anchored(dev, member, session, min_manifest)
            .await
    }

    /// Endorse `dev` with an explicit `min_manifest`.
    pub async fn endorse_anchored(
        &self,
        dev: &TestDevice,
        member: &MemberKeys,
        session: &str,
        min_manifest: ManifestRef,
    ) -> Resp {
        let e = member.sign.endorse(DeviceEndorsement {
            instance_id: self.instance_id(),
            member_id: dev.member_id.clone(),
            device_id: dev.id.clone(),
            device_sign_pubkey: dev.key.public(),
            endorsed_at_ms: self.clock_ms(),
            min_manifest,
        });
        self.post(
            &format!("/v1/devices/{}/endorse", dev.id),
            serde_json::to_value(e).expect("json"),
            Some(session),
        )
        .await
    }

    /// Admin + member keys + an active device, the common starting point.
    pub async fn active_device(&self) -> (UserId, String, MemberKeys, TestDevice) {
        let (member, session) = self.sign_in("sam@example.org").await;
        let keys = self.create_member_keys(&member, &session).await;
        let code = self.enroll_code(&session).await;
        let dev = self.enroll(&code, &keys.enc).await;
        let r = self.endorse(&dev, &keys, &session).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        (member, session, keys, dev)
    }

    /// Send a device-signed request (`ts` defaults to now).
    pub async fn device_call(
        &self,
        dev: &TestDevice,
        method: Method,
        path: &str,
        body: &[u8],
    ) -> Resp {
        let req = dev.request(method, path, body, self.clock_ms());
        self.send(req).await
    }

    pub async fn device_post<T: serde::Serialize>(
        &self,
        dev: &TestDevice,
        path: &str,
        v: &T,
    ) -> Resp {
        let bytes = serde_json::to_vec(v).expect("json");
        self.device_call(dev, Method::POST, path, &bytes).await
    }

    pub async fn post_events(&self, dev: &TestDevice, events: &[SignedEvent]) -> Resp {
        self.device_post(dev, "/v1/events:batch", &json!({ "events": events }))
            .await
    }

    pub async fn alerts(&self, member: &UserId) -> Vec<faro_server::db::repo::alerts::AlertRow> {
        faro_server::db::repo::alerts::list_for_member(self.state.db().pool(), member)
            .await
            .expect("alerts")
    }
}

/// Extract the session value from a `Set-Cookie` header.
pub fn session_from(h: &HeaderMap) -> Option<String> {
    h.get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| {
            let first = c.split(';').next()?;
            let (k, v) = first.split_once('=')?;
            (k.trim() == COOKIE).then(|| v.trim().to_owned())
        })
}

pub fn token_from_email(text: &str) -> Option<String> {
    let start = text.find("#token=")? + "#token=".len();
    let rest = &text[start..];
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .unwrap_or(rest.len());
    Some(rest[..end].to_owned())
}

/// A person's account keys (PROTOCOL.md §4.3), made from a seed as the
/// browser does. Every account has one set, whatever it does; the name is
/// version 1's.
pub struct MemberKeys {
    pub seed: AccountSeed,
    pub sign: SigningKey,
    pub enc: EncryptionKeypair,
    pub binding: Signed<MemberEncKeyBinding>,
}

/// One ally of a recipient manifest: id, signing key, encryption key.
pub type ManifestEntry = (UserId, SignPublicKey, EncPublicKey);

/// The name [`MemberKeys::manifest`] signs for an ally.
pub fn ally_name(id: &UserId) -> String {
    format!("Ally {id}")
}

/// The passphrase [`MemberKeys::put_body`] wraps the seed under.
pub const TEST_PASSPHRASE: &str = "pass phrase";

impl Clone for MemberKeys {
    fn clone(&self) -> Self {
        let seed = AccountSeed::from_bytes(self.seed.as_bytes());
        MemberKeys {
            sign: seed.signing_key(),
            enc: seed.encryption_keypair(),
            seed,
            binding: self.binding.clone(),
        }
    }
}

impl MemberKeys {
    pub fn generate(instance: &InstanceId, account: &UserId, now_ms: i64) -> Self {
        Self::from_seed(AccountSeed::generate(), instance, account, now_ms)
    }

    pub fn from_seed(
        seed: AccountSeed,
        instance: &InstanceId,
        account: &UserId,
        now_ms: i64,
    ) -> Self {
        let sign = seed.signing_key();
        let enc = seed.encryption_keypair();
        let binding = sign.endorse(MemberEncKeyBinding {
            instance_id: instance.clone(),
            member_id: account.clone(),
            member_enc_pubkey: enc.public(),
            endorsed_at_ms: now_ms,
        });
        MemberKeys {
            seed,
            sign,
            enc,
            binding,
        }
    }

    /// The three public fields, as the instance serves them to others.
    pub fn public(&self) -> AccountPublicKeys {
        AccountPublicKeys {
            sign_pubkey: self.sign.public(),
            enc_pubkey: self.enc.public(),
            enc_binding: self.binding.clone(),
        }
    }

    /// This person as an ally of a manifest.
    pub fn entry(&self, id: &UserId) -> ManifestEntry {
        (id.clone(), self.sign.public(), self.enc.public())
    }

    /// Sign a format 4 recipient manifest (allies are sorted here, as a
    /// browser must), each ally named [`ally_name`]. `version` above 1
    /// needs [`MemberKeys::manifest_after`] instead, for its `prev_hash`.
    pub fn manifest(
        &self,
        instance: &InstanceId,
        member: &UserId,
        version: u64,
        allies: &[ManifestEntry],
        issued_at_ms: i64,
    ) -> SignedRecipientManifest {
        self.manifest_with(instance, member, version, None, allies, issued_at_ms)
    }

    /// The version after `prev`, naming it, with these allies.
    pub fn manifest_after(
        &self,
        prev: &SignedRecipientManifest,
        allies: &[ManifestEntry],
        issued_at_ms: i64,
    ) -> SignedRecipientManifest {
        self.manifest_with(
            &prev.body.instance_id,
            &prev.body.member_id,
            prev.body.version + 1,
            Some(prev.body.hash()),
            allies,
            issued_at_ms,
        )
    }

    /// A format 4 manifest with every field given.
    pub fn manifest_with(
        &self,
        instance: &InstanceId,
        member: &UserId,
        version: u64,
        prev_hash: Option<Hash32>,
        allies: &[ManifestEntry],
        issued_at_ms: i64,
    ) -> SignedRecipientManifest {
        let mut allies: Vec<ManifestAlly> = allies
            .iter()
            .map(|(id, s, e)| ManifestAlly {
                ally_id: id.clone(),
                sign_pubkey: *s,
                enc_pubkey: *e,
                name: ally_name(id),
            })
            .collect();
        allies.sort_by(|a, b| a.ally_id.cmp(&b.ally_id));
        self.sign.endorse(RecipientManifest {
            format: MANIFEST_FORMAT,
            instance_id: instance.clone(),
            member_id: member.clone(),
            version,
            prev_hash,
            issued_at_ms,
            member_enc_pubkey: self.enc.public(),
            allies,
        })
    }

    /// The manifest after `latest`: same allies, edited by `f`, next version.
    pub fn next_manifest(
        &self,
        latest: &SignedRecipientManifest,
        f: impl FnOnce(&mut Vec<ManifestEntry>),
    ) -> SignedRecipientManifest {
        let mut allies: Vec<ManifestEntry> = latest
            .body
            .allies
            .iter()
            .map(|a| (a.ally_id.clone(), a.sign_pubkey, a.enc_pubkey))
            .collect();
        f(&mut allies);
        self.manifest_after(latest, &allies, latest.body.issued_at_ms + 1)
    }

    /// The seed's wrapped copies: a recovery code and [`TEST_PASSPHRASE`].
    pub fn wrapped_keys(&self) -> WrappedKeys {
        let code = faro_crypto::generate_recovery_code();
        WrappedKeys::wrap(
            &self.seed,
            &code,
            Some(TEST_PASSPHRASE),
            KdfParams::insecure_for_tests(),
        )
        .expect("wrap")
    }

    /// `PUT /v1/me/keys` (and `POST /v1/me/keys/replace`) body.
    pub fn put_body(&self) -> Value {
        json!({
            "sign_pubkey": self.sign.public(),
            "enc_pubkey": self.enc.public(),
            "enc_binding": self.binding,
            "wrapped_keys": serde_json::to_value(self.wrapped_keys()).expect("json"),
        })
    }

    /// A signed `KeyRewrap` (PROTOCOL.md §4.3) of `wrapped_keys` (JSON
    /// text), for `PUT /v1/me/keys/wrapped`.
    pub fn rewrap(
        &self,
        instance: &InstanceId,
        account: &UserId,
        wrapped_keys: &str,
        issued_at_ms: i64,
    ) -> Signed<KeyRewrap> {
        self.sign.endorse(KeyRewrap {
            instance_id: instance.clone(),
            account_id: account.clone(),
            sign_pubkey: self.sign.public(),
            issued_at_ms,
            wrapped_keys: wrapped_keys.to_owned(),
        })
    }
}

/// A simulated device: real key, real token, real hash chain.
pub struct TestDevice {
    pub key: SigningKey,
    pub id: DeviceId,
    pub token: String,
    pub member_id: UserId,
    pub instance_id: InstanceId,
    pub member_enc: faro_proto::EncPublicKey,
    pub head: ChainHead,
}

impl TestDevice {
    pub fn new(
        key: SigningKey,
        er: EnrollResponse,
        instance_id: InstanceId,
        member_enc: faro_proto::EncPublicKey,
    ) -> Self {
        TestDevice {
            head: ChainHead::genesis(&instance_id, &er.device_id),
            key,
            id: er.device_id,
            token: er.device_token,
            member_id: er.member_id,
            instance_id,
            member_enc,
        }
    }

    /// Build a request authenticated as this device.
    pub fn request(&self, method: Method, path: &str, body: &[u8], ts_ms: i64) -> Request<Body> {
        self.request_as(&self.token, &self.id, &self.key, method, path, body, ts_ms)
    }

    /// Build a request with arbitrary credentials (for adversarial tests).
    #[allow(clippy::too_many_arguments)]
    pub fn request_as(
        &self,
        token: &str,
        claimed: &DeviceId,
        key: &SigningKey,
        method: Method,
        path: &str,
        body: &[u8],
        ts_ms: i64,
    ) -> Request<Body> {
        let sig = key.sign_raw(&request_signing_bytes(
            method.as_str(),
            path,
            claimed,
            ts_ms,
            body,
        ));
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(auth_headers::DEVICE, claimed.as_str())
            .header(auth_headers::TIMESTAMP, ts_ms.to_string())
            .header(auth_headers::SIGNATURE, sig.to_b64());
        if !body.is_empty() {
            b = b.header(header::CONTENT_TYPE, "application/json");
        }
        b.body(Body::from(body.to_vec())).expect("request")
    }

    /// The next event in this device's chain, with a body encrypted to the
    /// member. Advances the local head.
    pub fn next_event(&mut self, kind: EventKind, urgency: Urgency) -> SignedEvent {
        let ev = self.event_at(self.head, kind, urgency, b"{\"blurred\":true}");
        self.head.advance(&ev.header);
        ev
    }

    /// Build (without advancing) an event linked to an arbitrary head.
    pub fn event_at(
        &self,
        head: ChainHead,
        kind: EventKind,
        urgency: Urgency,
        plaintext: &[u8],
    ) -> SignedEvent {
        let mut header = EventHeader {
            v: EVENT_HEADER_VERSION,
            instance_id: self.instance_id.clone(),
            device_id: self.id.clone(),
            seq: head.next_seq,
            prev_hash: head.prev_hash,
            ts_ms: 1_800_000_000_000 + i64::try_from(head.next_seq).unwrap_or(0),
            mono_ms: head.next_seq * 1000,
            boot_id: "boot-1".into(),
            kind,
            urgency,
            body_hash: Hash32::ZERO,
            body_len: 0,
        };
        let body = seal_item(
            plaintext,
            &header.body_aad(),
            &[Recipient {
                user_id: self.member_id.clone(),
                pubkey: self.member_enc,
            }],
        )
        .expect("seal");
        header.body_hash = body.body_hash();
        header.body_len = body.ciphertext.len() as u64;
        let sig = self.key.sign(&header);
        SignedEvent {
            header,
            sig,
            body: Some(body),
        }
    }
}

/// Fetch a stored event row's (urgency, effective_urgency, header_json, blob_id).
pub async fn stored_event(
    state: &AppState,
    dev: &DeviceId,
    seq: i64,
) -> Option<(String, String, String, Option<String>)> {
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT urgency, effective_urgency, header_json, blob_id FROM events
         WHERE device_id = $1 AND seq = $2",
    )
    .bind(dev.as_str())
    .bind(seq)
    .fetch_optional(state.db().pool())
    .await
    .expect("query")?;
    Some((
        row.try_get("urgency").expect("col"),
        row.try_get("effective_urgency").expect("col"),
        row.try_get("header_json").expect("col"),
        row.try_get("blob_id").expect("col"),
    ))
}

pub async fn count(state: &AppState, sql: &'static str) -> i64 {
    use sqlx::Row;
    sqlx::query(sql)
        .fetch_one(state.db().pool())
        .await
        .expect("count")
        .try_get::<i64, _>(0)
        .expect("col")
}

/// [`count`] with one bound text parameter (`$1`).
pub async fn count_with(state: &AppState, sql: &'static str, arg: &str) -> i64 {
    use sqlx::Row;
    sqlx::query(sql)
        .bind(arg)
        .fetch_one(state.db().pool())
        .await
        .expect("count")
        .try_get::<i64, _>(0)
        .expect("col")
}

// ----- Stage B helpers: allies, heartbeats, workers -------------------------

/// A linked ally as seen by tests, with their account keys.
pub struct Ally {
    pub id: UserId,
    pub session: String,
    pub keys: MemberKeys,
    pub email: String,
}

/// Poll the outbox for an email to `to` whose text contains `needle`.
pub async fn wait_for_mail(t: &TestApp, to: &str, needle: &str) -> faro_server::mailer::Email {
    wait_for_mail_after(t, 0, to, needle).await
}

/// [`wait_for_mail`], passing over the first `before` messages.
async fn wait_for_mail_after(
    t: &TestApp,
    before: usize,
    to: &str,
    needle: &str,
) -> faro_server::mailer::Email {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(m) = t
            .mailer
            .sent()
            .into_iter()
            .skip(before)
            .rev()
            .find(|m| m.to == to && m.text.contains(needle))
        {
            return m;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no email to {to} containing {needle:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

impl TestApp {
    /// Invite `email` as an ally of the session's member; returns the token
    /// taken from the emailed link.
    pub async fn invite(&self, member_session: &str, email: &str) -> String {
        let r = self
            .post(
                "/v1/me/invites",
                json!({ "email": email }),
                Some(member_session),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        let url = r.body["invite_url"].as_str().expect("invite_url");
        let token = token_from_email(url).expect("invite token");
        // The same link is emailed (asynchronously).
        wait_for_mail(self, email, &format!("/invite#token={token}")).await;
        token
    }

    /// Accept an invite as the signed-in `session` (`{}`: the ally's keys
    /// are their account keys).
    pub async fn accept(&self, token: &str, session: &str) -> Resp {
        self.post(
            &format!("/v1/invites/{token}/accept"),
            json!({}),
            Some(session),
        )
        .await
    }

    /// The member endorses the ally's signing key, signs the next manifest
    /// (current allies plus this one, with both of the ally's keys), and
    /// approves.
    pub async fn approve(
        &self,
        member: &UserId,
        member_keys: &MemberKeys,
        member_session: &str,
        ally: &UserId,
        ally_keys: &AccountPublicKeys,
    ) -> Resp {
        let e = self.person_endorsement(member, member_keys, ally, ally_keys.sign_pubkey);
        let entry = (ally.clone(), ally_keys.sign_pubkey, ally_keys.enc_pubkey);
        let manifest = match self.latest_manifest(member, member_session).await {
            Some(latest) => member_keys.next_manifest(&latest, |a| a.push(entry)),
            None => member_keys.manifest(&self.instance_id(), member, 1, &[entry], self.clock_ms()),
        };
        self.approve_with(member_session, ally, &e, &manifest).await
    }

    /// The member's endorsement of the ally, as approving signs it.
    pub fn ally_endorsement(
        &self,
        member: &UserId,
        member_keys: &MemberKeys,
        ally: &UserId,
        ally_sign: SignPublicKey,
    ) -> Signed<PersonEndorsement> {
        self.person_endorsement(member, member_keys, ally, ally_sign)
    }

    /// `POST …/approve` with an explicit endorsement and manifest.
    pub async fn approve_with<E: serde::Serialize>(
        &self,
        member_session: &str,
        ally: &UserId,
        endorsement: &E,
        manifest: &SignedRecipientManifest,
    ) -> Resp {
        self.post(
            &format!("/v1/me/allies/{ally}/approve"),
            json!({ "endorsement": endorsement, "manifest": manifest }),
            Some(member_session),
        )
        .await
    }

    /// The member removes `ally`, signing the manifest without them.
    pub async fn remove_ally(
        &self,
        member: &UserId,
        member_keys: &MemberKeys,
        member_session: &str,
        ally: &UserId,
    ) -> Resp {
        let latest = self
            .latest_manifest(member, member_session)
            .await
            .expect("member has a manifest");
        let m = member_keys.next_manifest(&latest, |a| a.retain(|(id, _, _)| id != ally));
        self.call(
            Method::DELETE,
            &format!("/v1/me/allies/{ally}"),
            Some(json!({ "manifest": m })),
            Some(member_session),
        )
        .await
    }

    /// `PUT /v1/me/recipient-manifest`.
    pub async fn put_manifest(&self, session: &str, m: &SignedRecipientManifest) -> Resp {
        self.call(
            Method::PUT,
            "/v1/me/recipient-manifest",
            Some(serde_json::to_value(m).expect("json")),
            Some(session),
        )
        .await
    }

    /// The member's latest manifest as served to `session` (None on 404).
    pub async fn latest_manifest(
        &self,
        member: &UserId,
        session: &str,
    ) -> Option<SignedRecipientManifest> {
        let r = self
            .get(
                &format!("/v1/members/{member}/recipient-manifest"),
                Some(session),
            )
            .await;
        match r.status {
            StatusCode::OK => Some(serde_json::from_value(r.body).expect("manifest")),
            StatusCode::NOT_FOUND => None,
            s => panic!("unexpected {s}: {:?}", r.body),
        }
    }

    /// Invite → sign in → make keys (unless the account has them) →
    /// accept → approve. The ally ends up active, and the notices that
    /// accepting and approving send have arrived: they go out on their own
    /// tasks, so a test that clears or counts the mail next would otherwise
    /// race with them.
    pub async fn link_ally(
        &self,
        member: &UserId,
        member_keys: &MemberKeys,
        member_session: &str,
        email: &str,
    ) -> Ally {
        let token = self.invite(member_session, email).await;
        let (id, session) = self.sign_in(email).await;
        let keys = self.keys_of(&id, &session).await;
        let before = self.mailer.sent().len();
        let r = self.accept(&token, &session).await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        let r = self
            .approve(member, member_keys, member_session, &id, &keys.public())
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let me = self.get("/v1/me", Some(member_session)).await;
        let member_email = me.body["user"]["email"].as_str().expect("email");
        wait_for_mail_after(self, before, member_email, "accepted your invitation").await;
        wait_for_mail_after(self, before, email, "approved you as their ally").await;
        Ally {
            id,
            session,
            keys,
            email: email.to_owned(),
        }
    }

    /// Send a signed heartbeat stamped with the current clock.
    /// A heartbeat naming the device's own head, as an honest client does
    /// (`faro_client::uplink::heartbeat`).
    pub async fn heartbeat(&self, dev: &TestDevice, state: faro_proto::api::DeviceState) -> Resp {
        let (last_seq, last_hash) = match dev.head.next_seq {
            0 => (None, None),
            n => (Some(n - 1), Some(dev.head.prev_hash)),
        };
        self.heartbeat_claiming(dev, state, last_seq, last_hash)
            .await
    }

    /// An `Active` heartbeat claiming whatever chain position the test wants
    /// (a device that is behind, or one that claims a head it does not hold).
    pub async fn heartbeat_at(
        &self,
        dev: &TestDevice,
        last_seq: Option<u64>,
        last_hash: Option<faro_proto::Hash32>,
    ) -> Resp {
        self.heartbeat_claiming(
            dev,
            faro_proto::api::DeviceState::Active,
            last_seq,
            last_hash,
        )
        .await
    }

    async fn heartbeat_claiming(
        &self,
        dev: &TestDevice,
        state: faro_proto::api::DeviceState,
        last_seq: Option<u64>,
        last_hash: Option<faro_proto::Hash32>,
    ) -> Resp {
        let hb = dev.key.sign_heartbeat(faro_proto::api::Heartbeat {
            instance_id: self.instance_id(),
            device_id: dev.id.clone(),
            ts_ms: self.clock_ms(),
            mono_ms: 1,
            boot_id: "boot-1".into(),
            state,
            last_seq,
            last_hash,
            block_list_applied: None,
        });
        self.device_post(dev, "/v1/heartbeat", &hb).await
    }

    /// Feed page for `member` as `session`.
    pub async fn feed(&self, member: &UserId, session: &str) -> Resp {
        self.get(&format!("/v1/ally/feed?member_id={member}"), Some(session))
            .await
    }

    /// A signed daily report for 24 hours of 2027, sealed to `member`, covering
    /// events 0 to 10. Not uploaded: tests post it, or change it first.
    pub fn report(
        &self,
        dev: &TestDevice,
        member: &faro_proto::UserId,
        keys: &MemberKeys,
    ) -> faro_proto::report::ReportUpload {
        use faro_proto::report::{ReportHeader, ReportUpload};
        let mut header = ReportHeader {
            v: 1,
            instance_id: self.instance_id(),
            member_id: member.clone(),
            device_id: dev.id.clone(),
            period_start_ms: 1_800_000_000_000,
            period_end_ms: 1_800_000_000_000 + 24 * 3600 * 1000,
            first_seq: Some(0),
            last_seq: Some(10),
            body_hash: faro_proto::Hash32::ZERO,
            body_len: 0,
        };
        let body = faro_crypto::seal_item(
            b"{\"daily\":\"report\"}",
            &header.body_aad(),
            &[faro_crypto::Recipient {
                user_id: member.clone(),
                pubkey: keys.enc.public(),
            }],
        )
        .unwrap();
        header.body_hash = body.body_hash();
        header.body_len = body.ciphertext.len() as u64;
        ReportUpload {
            sig: dev.key.sign(&header),
            header,
            body,
        }
    }

    /// Upload a small report for the last hour from `dev`, sealed to its
    /// member, and check it was stored.
    pub async fn upload_report(&self, dev: &TestDevice) {
        use faro_proto::report::{ReportHeader, ReportUpload};
        let body = faro_crypto::seal_item(
            b"report",
            b"aad",
            &[faro_crypto::Recipient {
                user_id: dev.member_id.clone(),
                pubkey: dev.member_enc,
            }],
        )
        .unwrap();
        let now = self.clock_ms();
        let header = ReportHeader {
            v: 1,
            instance_id: self.instance_id(),
            member_id: dev.member_id.clone(),
            device_id: dev.id.clone(),
            period_start_ms: now - 3600 * 1000,
            period_end_ms: now,
            first_seq: None,
            last_seq: None,
            body_hash: body.body_hash(),
            body_len: body.ciphertext.len() as u64,
        };
        let sig = dev.key.sign(&header);
        let r = self
            .device_post(dev, "/v1/reports", &ReportUpload { header, sig, body })
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    }

    /// Run the notifier's fan-out, immediate sender and push sender once.
    pub async fn notify_now(&self) {
        faro_server::notify::dispatch(&self.state)
            .await
            .expect("dispatch");
        faro_server::notify::send_immediate(&self.state)
            .await
            .expect("send");
        faro_server::notify::send_pushes(&self.state)
            .await
            .expect("push");
    }

    /// Let an hour pass, then run fan-out and the digest sender once.
    pub async fn digest_now(&self) -> faro_server::notify::SendSummary {
        faro_server::notify::dispatch(&self.state)
            .await
            .expect("dispatch");
        self.clock
            .advance_ms(i64::try_from(faro_server::notify::DIGEST_INTERVAL_SECS).unwrap() * 1000);
        faro_server::notify::dispatch(&self.state)
            .await
            .expect("dispatch");
        faro_server::notify::send_digests(&self.state)
            .await
            .expect("digest")
    }

    /// Immediate alert emails sent to `to`, oldest first.
    pub fn alert_mail_to(&self, to: &str) -> Vec<faro_server::mailer::Email> {
        self.mail_to(to)
            .into_iter()
            .filter(|m| m.subject.contains("alert for"))
            .collect()
    }

    /// Digest emails sent to `to`, oldest first.
    pub fn digests_to(&self, to: &str) -> Vec<faro_server::mailer::Email> {
        self.mail_to(to)
            .into_iter()
            .filter(|m| m.subject.contains(" digest: "))
            .collect()
    }

    /// Emails sent to `to`, oldest first.
    pub fn mail_to(&self, to: &str) -> Vec<faro_server::mailer::Email> {
        self.mailer
            .sent()
            .into_iter()
            .filter(|m| m.to == to)
            .collect()
    }
}

impl TestDevice {
    /// The next event, encrypted to the member **and** `extra` recipients
    /// (as a real device does after fetching the key directory).
    pub fn next_event_to(
        &mut self,
        kind: EventKind,
        urgency: Urgency,
        plaintext: &[u8],
        extra: &[(UserId, faro_proto::EncPublicKey)],
    ) -> SignedEvent {
        let head = self.head;
        let mut header = EventHeader {
            v: EVENT_HEADER_VERSION,
            instance_id: self.instance_id.clone(),
            device_id: self.id.clone(),
            seq: head.next_seq,
            prev_hash: head.prev_hash,
            ts_ms: 1_800_000_000_000 + i64::try_from(head.next_seq).unwrap_or(0),
            mono_ms: head.next_seq * 1000,
            boot_id: "boot-1".into(),
            kind,
            urgency,
            body_hash: Hash32::ZERO,
            body_len: 0,
        };
        let mut recipients = vec![Recipient {
            user_id: self.member_id.clone(),
            pubkey: self.member_enc,
        }];
        recipients.extend(extra.iter().map(|(u, k)| Recipient {
            user_id: u.clone(),
            pubkey: *k,
        }));
        let body = seal_item(plaintext, &header.body_aad(), &recipients).expect("seal");
        header.body_hash = body.body_hash();
        header.body_len = body.ciphertext.len() as u64;
        let sig = self.key.sign(&header);
        self.head.advance(&header);
        SignedEvent {
            header,
            sig,
            body: Some(body),
        }
    }
}
