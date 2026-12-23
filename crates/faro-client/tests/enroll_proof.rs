//! The link proof `register` sends (PROTOCOL.md §5.3), from the link's text
//! to what the member's client verifies, against a stub instance that keeps
//! the request it got.

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use faro_client::client::{ClientOptions, InstanceClient};
use faro_client::enroll::{discover, register, EnrollError, Enrollment, Registration};
use faro_client::link::{parse_enroll_link, EnrollLink};
use faro_core::ManualClock;
use faro_crypto::{
    make_link_secret, verify_enroll_proof, AccountSeed, LinkProofStatus, LinkPurpose, SigningKey,
};
use faro_proto::api::{EnrollRequest, EnrollResponse, Platform, WellKnown, PROTOCOL_VERSION};
use faro_proto::{DeviceId, InstanceId, SignPublicKey, UserId};
use std::sync::{Arc, Mutex};

const NOW_MS: i64 = 1_800_000_000_000;

struct Stub {
    base: String,
    instance: InstanceId,
    member: UserId,
    seed: AccountSeed,
    /// The body of the last enroll request.
    got: Arc<Mutex<Option<serde_json::Value>>>,
}

type Shared = (
    WellKnown,
    EnrollResponse,
    Arc<Mutex<Option<serde_json::Value>>>,
);

impl Stub {
    async fn start() -> Stub {
        let seed = AccountSeed::generate();
        let instance = InstanceId::new("inst_stub");
        let member = UserId::new("usr_member");
        let got = Arc::new(Mutex::new(None));
        let state: Shared = (
            WellKnown {
                instance_id: instance.clone(),
                name: "Stub".into(),
                identity_pubkey: SigningKey::generate().public(),
                server_version: "0".into(),
                min_client_version: "0".into(),
                protocol: PROTOCOL_VERSION,
                ally_app: None,
            },
            EnrollResponse {
                instance_id: instance.clone(),
                device_id: DeviceId::new("dev_stub"),
                device_token: "t".repeat(32),
                member_id: member.clone(),
                member_sign_pubkey: seed.signing_key().public(),
            },
            got.clone(),
        );
        let app = Router::new()
            .route(
                "/.well-known/faro",
                get(async |State(s): State<Shared>| Json(s.0)),
            )
            .route(
                "/v1/devices/enroll",
                post(
                    async |State(s): State<Shared>, Json(body): Json<serde_json::Value>| {
                        *s.2.lock().unwrap() = Some(body);
                        Json(s.1)
                    },
                ),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Stub {
            base,
            instance,
            member,
            seed,
            got,
        }
    }

    fn link(&self, secret: Option<&str>) -> EnrollLink {
        let s = secret.map(|s| format!("&s={s}")).unwrap_or_default();
        parse_enroll_link(&format!(
            "faro://enroll?i={}&c=ABCD-1234{s}",
            self.base.trim_end_matches('/')
        ))
        .unwrap()
    }

    /// The secret the member's browser puts into a link.
    fn secret(&self) -> String {
        make_link_secret(
            &self.seed,
            LinkPurpose::Enroll,
            &self.instance,
            &self.member,
            NOW_MS + 600_000,
            NOW_MS,
        )
        .unwrap()
        .to_text()
        .to_string()
    }

    /// Enroll as every client does, and return the record and what was sent.
    async fn enroll(
        &self,
        link: &EnrollLink,
        device: SignPublicKey,
    ) -> (Enrollment, serde_json::Value) {
        let client = InstanceClient::new(
            link.instance.clone(),
            Arc::new(ManualClock::new(NOW_MS, 0)),
            &ClientOptions::default(),
        )
        .unwrap();
        let info = discover(&client).await.unwrap();
        let e = register(
            &client,
            &info,
            &Registration {
                code: &link.code,
                device_pubkey: device,
                platform: Platform::Linux,
                device_name: "Laptop",
                client_version: "0",
                member_key: link.member_key.as_deref(),
                link_secret: link.link_secret.as_ref(),
                now_ms: NOW_MS,
            },
        )
        .await
        .unwrap();
        let sent = self.got.lock().unwrap().take().expect("a request");
        (e, sent)
    }

    fn verify(
        &self,
        seed: &AccountSeed,
        key: &SignPublicKey,
        req: &EnrollRequest,
    ) -> LinkProofStatus {
        verify_enroll_proof(
            seed,
            &self.instance,
            &self.member,
            key,
            req.link_proof.as_ref().expect("a proof"),
            NOW_MS + 60_000,
        )
    }
}

#[tokio::test]
async fn a_link_with_a_secret_sends_a_proof_of_this_devices_key() {
    let stub = Stub::start().await;
    let secret = stub.secret();
    let device = SigningKey::generate().public();
    let (enrollment, sent) = stub.enroll(&stub.link(Some(&secret)), device).await;

    let req: EnrollRequest = serde_json::from_value(sent.clone()).unwrap();
    assert_eq!(req.sign_pubkey, device);
    assert_eq!(
        stub.verify(&stub.seed, &device, &req),
        LinkProofStatus::Valid
    );
    // A key the instance put in the device's place, and another member.
    let other = SigningKey::generate().public();
    assert_eq!(
        stub.verify(&stub.seed, &other, &req),
        LinkProofStatus::Invalid
    );
    assert_eq!(
        stub.verify(&AccountSeed::generate(), &device, &req),
        LinkProofStatus::Invalid
    );

    // The record says a proof was sent. The secret is neither sent nor kept
    // (its last characters are all key; the first are the public nonce).
    assert!(enrollment.link_proof_sent);
    let kept = serde_json::to_string(&enrollment).unwrap();
    for text in [kept, format!("{enrollment:?}"), sent.to_string()] {
        assert!(!text.contains(&secret[32..]), "{text}");
    }
}

#[tokio::test]
async fn a_link_without_a_usable_secret_sends_no_proof() {
    let stub = Stub::start().await;
    let cut = stub.secret()[..60].to_owned();
    for secret in [None, Some(cut.as_str())] {
        let link = stub.link(secret);
        let (enrollment, sent) = stub.enroll(&link, SigningKey::generate().public()).await;
        assert!(sent.get("link_proof").is_none(), "{sent}");
        assert!(!enrollment.link_proof_sent);
    }
}

/// A record written before link proofs has no `link_proof_sent`.
#[tokio::test]
async fn an_older_record_reads_as_without_a_proof() {
    let stub = Stub::start().await;
    let (e, _) = stub
        .enroll(&stub.link(None), SigningKey::generate().public())
        .await;
    let mut v = serde_json::to_value(&e).unwrap();
    v.as_object_mut()
        .unwrap()
        .remove("link_proof_sent")
        .unwrap();
    assert_eq!(serde_json::from_value::<Enrollment>(v).unwrap(), e);
}

/// A refused code can mean that somebody else used the link first, so what
/// the person reads says where to look.
#[tokio::test]
async fn a_refused_code_says_to_look_for_an_unknown_device() {
    let s = Stub::start().await;
    let refusing = Router::new()
        .route(
            "/v1/devices/enroll",
            post(async || {
                let body = serde_json::json!({
                    "error": "invalid_enroll_code", "message": "authentication failed"
                });
                (axum::http::StatusCode::UNAUTHORIZED, Json(body))
            }),
        )
        .into_make_service();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, refusing).await.unwrap() });

    let client = |base: &str| {
        InstanceClient::new(
            base.parse().unwrap(),
            Arc::new(ManualClock::new(NOW_MS, 0)),
            &ClientOptions::default(),
        )
        .unwrap()
    };
    let info = discover(&client(&s.base)).await.unwrap();
    let link = s.link(None);
    let e = register(
        &client(&base),
        &info,
        &Registration {
            code: &link.code,
            device_pubkey: SigningKey::generate().public(),
            platform: Platform::Linux,
            device_name: "Laptop",
            client_version: "0",
            member_key: None,
            link_secret: None,
            now_ms: NOW_MS,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(e, EnrollError::CodeRefused), "{e:?}");
    let words = e.to_string();
    assert!(
        words.contains("Open Computers in the Faro web app and remove any device"),
        "{words}"
    );
}
