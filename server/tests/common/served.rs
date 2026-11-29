//! The instance served over TCP, for the phone cores' end-to-end tests
//! (`faro-mobile` and `faro-android`, whose `tests/support` compile this
//! harness in with `#[path]`).
//!
//! The real `faro-server` application, built by [`TestApp`], listens on
//! 127.0.0.1 so a core's real reqwest client, request signing and response
//! caps are exercised. The member and the ally are simulated with
//! faro-crypto: [`World`] holds an admin, a member with keys and an
//! approved ally (manifest v1 with the member only, then v2 with the ally).
//! Each crate's support module adds what is its platform's own (the device
//! name it enrolls with, and an `endorse` that checks it).

use super::{Ally, MemberKeys, TestApp};
use axum::http::StatusCode;
use faro_proto::api::{FeedItem, SignedRecipientManifest};
use faro_proto::body::EventBody;
use faro_proto::keys::{DeviceEndorsement, ManifestRef};
use faro_proto::{body_aad, DeviceId, EncryptedItem, EventKind, SignPublicKey, Urgency, UserId};
use std::net::SocketAddr;

pub const ADMIN_EMAIL: &str = "admin@example.org";
pub const MEMBER_EMAIL: &str = "sam@example.org";
pub const ALLY_EMAIL: &str = "alex@example.org";

/// The instance with an admin, a member with keys and an approved ally.
pub struct World {
    pub t: TestApp,
    pub addr: SocketAddr,
    /// The path the instance is served under (`""` at the root).
    pub prefix: &'static str,
    pub member: UserId,
    pub member_session: String,
    pub member_keys: MemberKeys,
    pub ally: Ally,
}

impl World {
    pub async fn new() -> World {
        Self::build(|_| {}, "", "127.0.0.1:0").await
    }

    pub async fn with_config(tweak: impl FnOnce(&mut faro_server::config::Config)) -> World {
        Self::build(tweak, "", "127.0.0.1:0").await
    }

    /// The instance served under `prefix` (such as `/faro`), as behind a
    /// proxy that strips it: the server's router sees `/v1/...`.
    pub async fn with_prefix(prefix: &'static str) -> World {
        Self::build(|_| {}, prefix, "127.0.0.1:0").await
    }

    /// The same instance on a chosen address (the Android emulator harness
    /// uses a fixed port that `adb reverse` forwards).
    pub async fn listening_on(bind: &str) -> World {
        Self::build(|_| {}, "", bind).await
    }

    async fn build(
        tweak: impl FnOnce(&mut faro_server::config::Config),
        prefix: &'static str,
        bind: &str,
    ) -> World {
        let t = TestApp::with_config(tweak).await;
        let listener = tokio::net::TcpListener::bind(bind).await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let mut app = faro_server::router::build(t.state.clone());
        if !prefix.is_empty() {
            app = axum::Router::new().nest(prefix, app);
        }
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .expect("server");
        });
        let _ = t.setup_admin(ADMIN_EMAIL).await;
        let (member, member_session) = t.sign_in(MEMBER_EMAIL).await;
        let member_keys = t.create_member_keys(&member, &member_session).await;
        let ally = t
            .link_ally(&member, &member_keys, &member_session, ALLY_EMAIL)
            .await;
        World {
            t,
            addr,
            prefix,
            member,
            member_session,
            member_keys,
            ally,
        }
    }

    pub fn url(&self) -> String {
        format!("http://{}{}/", self.addr, self.prefix)
    }

    /// The member key fingerprint the member's browser puts in the link.
    pub fn member_key_id(&self) -> String {
        faro_proto::keys::key_id(self.member_keys.sign.public().as_bytes())
    }

    /// A fresh enrollment link, with `m` when `member_key` is set.
    pub async fn link(&self, member_key: Option<&str>) -> String {
        let code = self.t.enroll_code(&self.member_session).await;
        let i = url_encode(&self.url());
        match member_key {
            Some(m) => format!("faro://enroll?i={i}&c={code}&m={m}"),
            None => format!("faro://enroll?i={i}&c={code}"),
        }
    }

    pub async fn manifest(&self) -> SignedRecipientManifest {
        self.t
            .latest_manifest(&self.member, &self.member_session)
            .await
            .expect("member has a manifest")
    }

    /// The member's browser approves the pending device `device_id`: it
    /// checks the platform and the key fingerprint the device shows (and
    /// its name, when `name` is set), and signs an endorsement anchored to
    /// the current manifest.
    pub async fn endorse_as(
        &self,
        device_id: &str,
        fingerprint: &str,
        platform: &str,
        name: Option<&str>,
    ) -> ManifestRef {
        let r = self
            .t
            .get("/v1/me/devices", Some(&self.member_session))
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let listed = r
            .body
            .as_array()
            .expect("device list")
            .iter()
            .find(|d| d["device_id"] == device_id)
            .expect("the device is listed")
            .clone();
        assert_eq!(listed["status"], "pending_endorsement");
        if let Some(name) = name {
            assert_eq!(listed["name"], name);
        }
        assert_eq!(listed["platform"], platform);
        assert_eq!(listed["key_id"], fingerprint);
        let device_key: SignPublicKey =
            serde_json::from_value(listed["sign_pubkey"].clone()).expect("sign_pubkey");
        let min_manifest = self.manifest().await.body.reference();
        let e = self.member_keys.sign.endorse(DeviceEndorsement {
            instance_id: self.t.instance_id(),
            member_id: self.member.clone(),
            device_id: DeviceId::new(device_id),
            device_sign_pubkey: device_key,
            endorsed_at_ms: self.t.clock_ms(),
            min_manifest,
        });
        let r = self
            .t
            .post(
                &format!("/v1/devices/{device_id}/endorse"),
                serde_json::to_value(e).expect("endorsement json"),
                Some(&self.member_session),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        min_manifest
    }

    /// The member removes the ally, signing the next manifest without them.
    pub async fn remove_ally(&self) -> SignedRecipientManifest {
        let r = self
            .t
            .remove_ally(
                &self.member,
                &self.member_keys,
                &self.member_session,
                &self.ally.id,
            )
            .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
        self.manifest().await
    }

    /// The events of `device_id` the member's feed shows, opened with the
    /// member's key as the web app does: `(seq, kind, effective urgency,
    /// body)`.
    pub async fn events(&self, device_id: &str) -> Vec<(u64, EventKind, Urgency, EventBody)> {
        let r = self.t.feed(&self.member, &self.member_session).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let page: faro_server::api::feed::FeedResponse =
            serde_json::from_value(r.body).expect("feed page");
        let mut out = Vec::new();
        for e in page.items {
            let FeedItem::Event {
                device_id: d,
                seq,
                kind,
                urgency,
                blob_id,
                ..
            } = e.item
            else {
                continue;
            };
            if d.as_str() != device_id {
                continue;
            }
            let Some(blob) = blob_id else { continue };
            let r = self
                .t
                .get(&format!("/v1/blobs/{blob}"), Some(&self.member_session))
                .await;
            assert_eq!(r.status, StatusCode::OK);
            let item: EncryptedItem = serde_json::from_slice(&r.raw).expect("an EncryptedItem");
            let aad = body_aad(&self.t.instance_id(), &d, seq);
            let pt = faro_crypto::open_item(&item, &aad, &self.member, &self.member_keys.enc)
                .expect("the member can open it");
            let body: EventBody = serde_json::from_slice(&pt).expect("an event body");
            out.push((seq, kind, urgency, body));
        }
        out.sort_by_key(|e| e.0);
        out
    }

    /// Every `seq` the instance stored for `device_id`, ascending.
    pub async fn stored_seqs(&self, device_id: &str) -> Vec<i64> {
        use sqlx::Row;
        sqlx::query("SELECT seq FROM events WHERE device_id = $1 ORDER BY seq")
            .bind(device_id)
            .fetch_all(self.t.state.db().pool())
            .await
            .expect("query events")
            .iter()
            .map(|r| r.try_get::<i64, _>("seq").expect("seq column"))
            .collect()
    }

    /// Every event the instance stored for `device_id`, as `(seq, kind)`
    /// from its plaintext header, ascending (the feed shows only events of
    /// at least normal urgency).
    pub async fn stored_kinds(&self, device_id: &str) -> Vec<(i64, String)> {
        sqlx::query_as("SELECT seq, kind FROM events WHERE device_id = $1 ORDER BY seq")
            .bind(device_id)
            .fetch_all(self.t.state.db().pool())
            .await
            .expect("query events")
    }

    /// Alert kinds raised for the member.
    pub async fn alert_kinds(&self) -> Vec<String> {
        self.t
            .alerts(&self.member)
            .await
            .into_iter()
            .map(|a| a.kind)
            .collect()
    }
}

/// `s` percent-encoded for a query value: everything but the unreserved
/// characters.
fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}
