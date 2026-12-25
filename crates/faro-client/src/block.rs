//! The device's side of the block list (docs/BLOCKING.md §6, PROTOCOL.md
//! §12): publishing its inbox key and fetching the sealed list.
//!
//! Nothing fetched here is trusted. The list is read within
//! [`MAX_BLOCK_LIST_FETCH_BYTES`] before it is parsed, and the caller opens
//! and verifies it against the pinned member key and its checkpoint
//! (`faro_core::blocklist`). Each answer carries the instance's `Date`
//! header, which the unblock delay's clock takes as the instance's time
//! (`faro_core::loosening::InstanceTime`).

use crate::client::{ClientError, InstanceClient};
use crate::enroll::Enrollment;
use faro_crypto::{EncryptionKeypair, SigningKey};
use faro_proto::api::{DeviceInboxKeyUpload, DEVICE_BLOCK_LIST_PATH, DEVICE_INBOX_KEY_PATH};
use faro_proto::block::{DeviceInboxKey, SealedBlockList, MAX_BLOCK_LIST_FETCH_BYTES};
use reqwest::{Method, StatusCode};

/// Response cap for `PUT /v1/devices/self/inbox-key` (a 204, or an error).
const INBOX_KEY_RESPONSE_LIMIT: usize = 4 * 1024;

/// A value from the instance with the time its answer was dated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dated<T> {
    pub value: T,
    /// The answer's `Date` header, Unix ms (whole seconds), if usable.
    pub date_ms: Option<i64>,
}

/// This device's inbox key for `inbox`, signed with its device key
/// (BLOCKING.md §6.1). A browser seals to it only if it verifies under the
/// `device_sign_pubkey` the member endorsed.
pub fn inbox_key(
    enrollment: &Enrollment,
    device_key: &SigningKey,
    inbox: &EncryptionKeypair,
    created_at_ms: i64,
) -> DeviceInboxKeyUpload {
    device_key.endorse(DeviceInboxKey {
        instance_id: enrollment.instance_id.clone(),
        member_id: enrollment.member_id.clone(),
        device_id: enrollment.device_id.clone(),
        inbox_pubkey: inbox.public(),
        created_at_ms,
    })
}

impl InstanceClient {
    /// `PUT /v1/devices/self/inbox-key`. A pending device may send it too.
    /// Returns the answer's date. The instance refuses a key older than the
    /// one it holds (`409 stale_inbox_key`, [`is_stale_inbox_key`]).
    pub async fn put_inbox_key(
        &self,
        key: &DeviceInboxKeyUpload,
    ) -> Result<Option<i64>, ClientError> {
        let body = serde_json::to_vec(key).map_err(ClientError::Encode)?;
        let a = self
            .exchange(
                Method::PUT,
                DEVICE_INBOX_KEY_PATH,
                Some(body),
                true,
                INBOX_KEY_RESPONSE_LIMIT,
            )
            .await?;
        Ok(a.date_ms)
    }

    /// `GET /v1/devices/self/block-list`: the latest sealed list, or `None`
    /// when the member has none (`404`). Read within
    /// [`MAX_BLOCK_LIST_FETCH_BYTES`] before parsing. A pending device gets
    /// `403 device_pending_endorsement`.
    pub async fn device_block_list(&self) -> Result<Option<Dated<SealedBlockList>>, ClientError> {
        let a = match self
            .exchange(
                Method::GET,
                DEVICE_BLOCK_LIST_PATH,
                None,
                true,
                MAX_BLOCK_LIST_FETCH_BYTES,
            )
            .await
        {
            Ok(a) => a,
            Err(ClientError::Api { status, .. }) if status == StatusCode::NOT_FOUND => {
                return Ok(None)
            }
            Err(e) => return Err(e),
        };
        let value = serde_json::from_slice(&a.body).map_err(ClientError::Json)?;
        Ok(Some(Dated {
            value,
            date_ms: a.date_ms,
        }))
    }
}

/// The instance holds a newer inbox key for this device than the one sent.
pub fn is_stale_inbox_key(e: &ClientError) -> bool {
    matches!(e, ClientError::Api { status, code, .. }
        if *status == StatusCode::CONFLICT && code == "stale_inbox_key")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{ClientOptions, DeviceCredentials};
    use axum::http::{header, HeaderMap};
    use axum::routing::{get, put};
    use axum::Router;
    use faro_core::ManualClock;
    use faro_proto::{DeviceId, InstanceId, SignPublicKey, UserId};
    use std::sync::{Arc, Mutex};

    const DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";
    const DATE_MS: i64 = 784_111_777_000;

    async fn serve(app: Router) -> url::Url {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        url::Url::parse(&format!("http://{addr}/")).unwrap()
    }

    fn client(base: url::Url) -> InstanceClient {
        InstanceClient::new(
            base,
            Arc::new(ManualClock::new(DATE_MS, 0)),
            &ClientOptions::default(),
        )
        .unwrap()
        .with_device(DeviceCredentials::new(
            DeviceId::new("dev_d"),
            "token",
            Arc::new(SigningKey::generate()),
        ))
    }

    fn dated(body: impl Into<axum::body::Body>) -> axum::response::Response {
        axum::response::Response::builder()
            .header(header::DATE, DATE)
            .body(body.into())
            .unwrap()
    }

    fn enrollment(key: &SigningKey) -> Enrollment {
        Enrollment {
            instance_url: "https://a.example/".into(),
            instance_id: InstanceId::new("inst_a"),
            instance_name: "A".into(),
            instance_identity_pubkey: SignPublicKey([1; 32]),
            device_id: DeviceId::new("dev_d"),
            device_token: "t".into(),
            member_id: UserId::new("usr_m"),
            member_sign_pubkey: key.public(),
            device_name: "Laptop".into(),
            enrolled_at_ms: 1,
            link_proof_sent: false,
        }
    }

    #[test]
    fn the_inbox_key_is_signed_by_the_device_key() {
        let device = SigningKey::generate();
        let inbox = EncryptionKeypair::generate();
        let k = inbox_key(&enrollment(&device), &device, &inbox, 5);
        assert_eq!(k.body.inbox_pubkey, inbox.public());
        assert_eq!(k.body.device_id.as_str(), "dev_d");
        assert_eq!(k.body.created_at_ms, 5);
        faro_crypto::verify_signed(&device.public(), &k).unwrap();
    }

    /// A request's headers and body.
    type Seen = (HeaderMap, Vec<u8>);

    #[tokio::test]
    async fn the_inbox_key_is_put_signed_and_the_date_comes_back() {
        let seen: Arc<Mutex<Option<Seen>>> = Arc::default();
        let s = seen.clone();
        let app = Router::new().route(
            DEVICE_INBOX_KEY_PATH,
            put(move |h: HeaderMap, body: axum::body::Bytes| {
                let s = s.clone();
                async move {
                    *s.lock().unwrap() = Some((h, body.to_vec()));
                    axum::response::Response::builder()
                        .status(204)
                        .header(header::DATE, DATE)
                        .body(axum::body::Body::empty())
                        .unwrap()
                }
            }),
        );
        let c = client(serve(app).await);
        let device = SigningKey::generate();
        let k = inbox_key(
            &enrollment(&device),
            &device,
            &EncryptionKeypair::generate(),
            5,
        );
        assert_eq!(c.put_inbox_key(&k).await.unwrap(), Some(DATE_MS));
        let (h, body) = seen.lock().unwrap().take().unwrap();
        assert!(h.contains_key("authorization"));
        let sent: DeviceInboxKeyUpload = serde_json::from_slice(&body).unwrap();
        assert_eq!(sent, k);
    }

    #[tokio::test]
    async fn a_stale_key_is_told_apart() {
        let app = Router::new().route(
            DEVICE_INBOX_KEY_PATH,
            put(|| async {
                (
                    StatusCode::CONFLICT,
                    axum::Json(serde_json::json!({"error": "stale_inbox_key", "message": "m"})),
                )
            }),
        );
        let c = client(serve(app).await);
        let device = SigningKey::generate();
        let k = inbox_key(
            &enrollment(&device),
            &device,
            &EncryptionKeypair::generate(),
            5,
        );
        let e = c.put_inbox_key(&k).await.unwrap_err();
        assert!(is_stale_inbox_key(&e), "{e}");
    }

    #[tokio::test]
    async fn no_list_is_none_and_a_pending_device_is_refused() {
        let app = Router::new().route(
            DEVICE_BLOCK_LIST_PATH,
            get(|| async { (StatusCode::NOT_FOUND, "{}") }),
        );
        assert_eq!(
            client(serve(app).await).device_block_list().await.unwrap(),
            None
        );
        let app = Router::new().route(
            DEVICE_BLOCK_LIST_PATH,
            get(|| async {
                (
                    StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({
                        "error": "device_pending_endorsement", "message": "m"
                    })),
                )
            }),
        );
        let e = client(serve(app).await)
            .device_block_list()
            .await
            .unwrap_err();
        assert!(e.is_pending_endorsement());
    }

    fn sealed() -> SealedBlockList {
        use faro_proto::block::BlockList;
        let member = SigningKey::generate();
        faro_crypto::seal_block_list(
            &member.endorse(BlockList {
                instance_id: InstanceId::new("inst_a"),
                member_id: UserId::new("usr_m"),
                version: 1,
                prev_hash: faro_proto::Hash32::ZERO,
                issued_at_ms: 1,
                delay_secs: 3600,
                categories: vec![],
                sites: vec!["example.com".into()],
                allowed: vec![],
            }),
            &[faro_crypto::Recipient {
                user_id: faro_proto::block::device_recipient(&DeviceId::new("dev_d")),
                pubkey: EncryptionKeypair::generate().public(),
            }],
        )
        .unwrap()
    }

    #[tokio::test]
    async fn the_list_comes_back_with_its_date() {
        let s = sealed();
        let json = serde_json::to_vec(&s).unwrap();
        let app = Router::new().route(
            DEVICE_BLOCK_LIST_PATH,
            get(move || {
                let json = json.clone();
                async move { dated(json) }
            }),
        );
        let got = client(serve(app).await)
            .device_block_list()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.value, s);
        assert_eq!(got.date_ms, Some(DATE_MS));
    }

    /// A body over the cap is refused before it is parsed, whether the
    /// instance says how long it is or streams it.
    #[tokio::test]
    async fn an_oversize_list_is_refused() {
        let big = vec![b' '; MAX_BLOCK_LIST_FETCH_BYTES + 1];
        let declared = big.clone();
        let app = Router::new().route(
            DEVICE_BLOCK_LIST_PATH,
            get(move || {
                let b = declared.clone();
                async move { dated(b) }
            }),
        );
        let e = client(serve(app).await)
            .device_block_list()
            .await
            .unwrap_err();
        assert!(
            matches!(e, ClientError::TooLarge { limit } if limit == MAX_BLOCK_LIST_FETCH_BYTES)
        );

        // Streamed, with no length: the running total is checked.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut sock, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let head =
                format!("HTTP/1.1 200 OK\r\nDate: {DATE}\r\nTransfer-Encoding: chunked\r\n\r\n");
            if sock.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            for c in big.chunks(64 * 1024) {
                let chunk = format!("{:x}\r\n", c.len());
                if sock.write_all(chunk.as_bytes()).await.is_err()
                    || sock.write_all(c).await.is_err()
                    || sock.write_all(b"\r\n").await.is_err()
                {
                    return;
                }
            }
            let _ = sock.write_all(b"0\r\n\r\n").await;
        });
        let base = url::Url::parse(&format!("http://{addr}/")).unwrap();
        let e = client(base).device_block_list().await.unwrap_err();
        assert!(matches!(e, ClientError::TooLarge { .. }), "{e}");
    }
}
