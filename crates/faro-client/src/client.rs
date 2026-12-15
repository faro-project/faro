//! HTTP client for the device's instance API (ARCHITECTURE.md §4.5).
//!
//! * **Authentication.** Every device call carries the bearer token *and*
//!   an Ed25519 request signature from [`faro_core::request::sign_request`]
//!   over the method, the path and query relative to the instance's base
//!   URL (so an instance served under a path prefix behind a proxy that
//!   strips it verifies what was signed), the exact body bytes and a
//!   timestamp (PROTOCOL.md §6).
//! * **The instance is untrusted.** Every response body is read with a hard
//!   per-endpoint cap *before* parsing (the recipient manifest at 64 KiB,
//!   PROTOCOL.md §5.1), redirects are never followed (a redirect would carry
//!   the token to another origin and break the path signature), and nothing
//!   parsed here is trusted until the caller verifies its signatures.
//! * **Identity check.** [`InstanceClient::check_identity`] re-fetches
//!   `/.well-known/faro` and requires the instance id and identity key
//!   recorded at enrollment. Nothing the instance sends is signed with that
//!   key, so this is a comparison, not proof: it notices an instance that was
//!   re-installed or replaced by someone who didn't copy the old document,
//!   but whoever controls the host name (TLS authenticates only that) can
//!   serve the old values. What protects the member's data is that the
//!   device trusts only what the member's key signed.
//! * **Clock.** Requests are stamped with the device wall clock corrected by
//!   the offset observed in the instance's `Date` header when that offset is
//!   large. The instance's ±5 minute window is replay protection, not a
//!   judgement of the device; a member who sets the clock wrong must not be
//!   able to stop uploads that way. A device call the instance refuses for
//!   its timestamp (`401 clock_skew`, which it answers before it does
//!   anything else) is sent once more when that very answer taught a new
//!   offset, so a wrong clock costs one request, not the call. Clock
//!   manipulation itself is detected and reported separately (`ClockGuard`,
//!   heartbeats); [`device_clock_skew`] says when the person should be told
//!   too.

use crate::enroll::Enrollment;
use faro_core::clock::{Clock, ClockGuardConfig};
use faro_core::request::sign_request;
use faro_crypto::SigningKey;
use faro_proto::api::{
    ApiError, EnrollRequest, EnrollResponse, EventsBatchRequest, EventsBatchResponse,
    HeartbeatResponse, SignedHeartbeat, SignedRecipientManifest, WellKnown, WELL_KNOWN_PATH,
};
use faro_proto::keys::{DeviceEndorsement, ManifestRef, Signed};
use faro_proto::report::ReportUpload;
use faro_proto::{DeviceId, InstanceId, SignPublicKey, UserId};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

/// Response size caps, per endpoint.
pub mod limits {
    pub const WELL_KNOWN: usize = 16 * 1024;
    pub const ENROLL: usize = 16 * 1024;
    pub const DEVICE_SELF: usize = 64 * 1024;
    /// PROTOCOL.md §5.1 "Fetch limits".
    pub const MANIFEST: usize = 64 * 1024;
    /// Up to 500 per-event results.
    pub const EVENTS_BATCH: usize = 256 * 1024;
    pub const HEARTBEAT: usize = 4 * 1024;
    pub const REPORT: usize = 16 * 1024;
    pub const ERROR_BODY: usize = 16 * 1024;
}

/// Clock offsets smaller than this are left uncorrected (`Date` has 1 s
/// resolution and the instance allows 5 minutes).
const CORRECT_OFFSET_ABOVE_MS: i64 = 60_000;

/// How far this device's clock is off the instance's (`device - instance`,
/// ms: positive when the device is ahead), given the offset a client
/// learned ([`InstanceClient::clock_offset_ms`], `instance - device`), when
/// it is far enough off for the person to be told: beyond
/// `faro_core::ClockGuard`'s threshold, the same one at which the device's
/// allies are told the clock is wrong. `None` otherwise, and while nothing
/// was learned. Requests are corrected well below it.
pub fn device_clock_skew(offset_ms: i64) -> Option<i64> {
    let skew = offset_ms.saturating_neg();
    (skew.unsigned_abs()
        > ClockGuardConfig::default()
            .server_threshold_ms
            .unsigned_abs())
    .then_some(skew)
}

/// Longest error code / message echoed from the instance into logs.
const MAX_ECHO: usize = 200;

/// The longest `Retry-After` honoured; a longer one is cut to this, so an
/// instance cannot stop uploads for days with one answer.
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("could not build the HTTP client: {0}")]
    Build(String),
    #[error("cannot read CA file {path}: {reason}")]
    CaFile { path: String, reason: String },
    /// The request didn't get an answer: no network, no route, a timeout,
    /// or a TLS handshake that failed ([`Self::is_certificate`]).
    #[error("{}", crate::tls::describe_transport(.0))]
    Transport(#[source] reqwest::Error),
    #[error("instance returned HTTP {status} ({code}): {message}")]
    Api {
        status: StatusCode,
        code: String,
        message: String,
        /// The answer's `Retry-After`, if it had a usable one (at most
        /// [`MAX_RETRY_AFTER`]).
        retry_after: Option<Duration>,
    },
    #[error("instance response is larger than the {limit}-byte limit")]
    TooLarge { limit: usize },
    #[error("instance response is not valid JSON for this endpoint: {0}")]
    Json(#[source] serde_json::Error),
    #[error("cannot serialize request: {0}")]
    Encode(#[source] serde_json::Error),
    #[error("invalid URL: {0}")]
    Url(String),
    #[error("this call needs device credentials (the device is not enrolled)")]
    NoCredentials,
    #[error("instance identity changed: expected {expected_id} with key {expected_key}, got {got_id} with key {got_key}")]
    IdentityChanged {
        expected_id: InstanceId,
        expected_key: String,
        got_id: InstanceId,
        got_key: String,
    },
}

/// Why the instance no longer accepts a device (see
/// [`ClientError::retired`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retired {
    /// Its member removed it in the web app.
    DeviceRemoved,
    /// The account it reported to was deleted.
    AccountDeleted,
}

/// What a failed call means to the person using the phone: the one
/// classification the iOS and Android cores both map their errors from
/// (see [`ClientError::failure`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The instance retired this device ([`ClientError::retired`]). Final.
    Retired,
    /// The member hasn't approved this device yet.
    NotApproved,
    /// The instance's identity isn't the one this device enrolled with.
    IdentityChanged,
    /// The instance answered, but its TLS certificate couldn't be verified
    /// ([`ClientError::is_certificate`]). The operator fixes it, not the
    /// phone's network.
    Certificate,
    /// Couldn't reach the instance, or it failed; try again later.
    Network,
    /// The instance refused, or isn't a Faro instance this client can use.
    Instance,
}

impl ClientError {
    /// What this error means to the person, checked in this order: retired,
    /// not approved, a changed identity, a certificate, a transient or
    /// transport failure, and anything else the instance's refusal.
    pub fn failure(&self) -> Failure {
        if self.retired().is_some() {
            Failure::Retired
        } else if self.is_pending_endorsement() {
            Failure::NotApproved
        } else if matches!(self, ClientError::IdentityChanged { .. }) {
            Failure::IdentityChanged
        } else if self.is_certificate() {
            Failure::Certificate
        } else if self.is_transient() || matches!(self, ClientError::Transport(_)) {
            Failure::Network
        } else {
            Failure::Instance
        }
    }

    /// Worth retrying later with backoff (network trouble, overload, server
    /// errors, clock skew that a `Date` header can fix).
    pub fn is_transient(&self) -> bool {
        match self {
            ClientError::Transport(_) => true,
            ClientError::Api { status, code, .. } => {
                status.is_server_error()
                    || *status == StatusCode::TOO_MANY_REQUESTS
                    || *status == StatusCode::REQUEST_TIMEOUT
                    || code == "clock_skew"
            }
            _ => false,
        }
    }

    /// The instance's TLS certificate couldn't be verified (an unknown
    /// issuer, an expired certificate, another host's name). Still a
    /// [`Self::is_transient`] transport error, since a renewed certificate
    /// fixes it, but worth saying apart from "no network".
    pub fn is_certificate(&self) -> bool {
        matches!(self, ClientError::Transport(e) if crate::tls::is_certificate_error(e))
    }

    /// The instance refused a device call for its timestamp
    /// (`401 clock_skew`, PROTOCOL.md §6): nothing was done.
    pub fn is_clock_skew(&self) -> bool {
        matches!(self, ClientError::Api { status, code, .. }
            if *status == StatusCode::UNAUTHORIZED && code == "clock_skew")
    }

    /// The device is still waiting for its member's endorsement.
    pub fn is_pending_endorsement(&self) -> bool {
        matches!(self, ClientError::Api { status, code, .. }
            if *status == StatusCode::FORBIDDEN && code == "device_pending_endorsement")
    }

    /// The instance retired this device for good, and its allies were told
    /// when that happened: the member removed it (`403 device_removed`), or
    /// the account it reported to was deleted (`403 account_deleted`).
    pub fn retired(&self) -> Option<Retired> {
        match self {
            ClientError::Api { status, code, .. } if *status == StatusCode::FORBIDDEN => {
                match code.as_str() {
                    "device_removed" => Some(Retired::DeviceRemoved),
                    "account_deleted" => Some(Retired::AccountDeleted),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// How long the instance asked us to wait (`Retry-After` on an error
    /// answer, typically `429`).
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            ClientError::Api { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    pub fn status(&self) -> Option<StatusCode> {
        match self {
            ClientError::Api { status, .. } => Some(*status),
            ClientError::Transport(e) => e.status(),
            _ => None,
        }
    }
}

/// How the HTTP client is built.
#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub timeout: Duration,
    /// Extra PEM CA certificates to trust.
    pub ca_file: Option<std::path::PathBuf>,
    /// The product named in the `User-Agent` header, before the version.
    pub product: &'static str,
}

impl Default for ClientOptions {
    fn default() -> Self {
        ClientOptions {
            timeout: Duration::from_secs(30),
            ca_file: None,
            product: "faro-service",
        }
    }
}

impl ClientOptions {
    /// `product/version`, the `User-Agent` of every request.
    pub fn user_agent(&self) -> String {
        format!("{}/{}", self.product, env!("CARGO_PKG_VERSION"))
    }
}

/// Token + key used to authenticate device calls.
pub struct DeviceCredentials {
    pub device_id: DeviceId,
    token: Zeroizing<String>,
    key: Arc<SigningKey>,
}

impl DeviceCredentials {
    pub fn new(device_id: DeviceId, token: &str, key: Arc<SigningKey>) -> Self {
        DeviceCredentials {
            device_id,
            token: Zeroizing::new(token.to_owned()),
            key,
        }
    }

    pub fn from_enrollment(e: &Enrollment, key: Arc<SigningKey>) -> Self {
        Self::new(e.device_id.clone(), &e.device_token, key)
    }
}

impl fmt::Debug for DeviceCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceCredentials")
            .field("device_id", &self.device_id)
            .field("token", &"<redacted>")
            .field("key", &self.key)
            .finish()
    }
}

/// `GET /v1/devices/self`, mirrored from the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSelf {
    pub device_id: DeviceId,
    pub member_id: UserId,
    /// `pending_endorsement`, `active` or `removed`.
    pub status: String,
    pub endorsement: Option<Signed<DeviceEndorsement>>,
    /// Convenience copy; never used, the anchor comes from the *verified*
    /// endorsement.
    pub min_manifest: Option<ManifestRef>,
    pub acked_through: Option<u64>,
}

/// `POST /v1/reports` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportAccepted {
    pub report_id: String,
    pub duplicate: bool,
}

/// The instance API client. Cheap to clone.
#[derive(Clone)]
pub struct InstanceClient {
    http: reqwest::Client,
    base: Url,
    clock: Arc<dyn Clock>,
    device: Option<Arc<DeviceCredentials>>,
    offset_ms: Arc<AtomicI64>,
}

impl fmt::Debug for InstanceClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstanceClient")
            .field("base", &self.base.as_str())
            .field("device", &self.device.as_ref().map(|d| &d.device_id))
            .finish_non_exhaustive()
    }
}

impl InstanceClient {
    /// `base` must already be validated ([`crate::link::parse_instance_url`]).
    pub fn new(
        base: Url,
        clock: Arc<dyn Clock>,
        opts: &ClientOptions,
    ) -> Result<Self, ClientError> {
        let http = crate::tls::builder(&base, opts)?
            .timeout(opts.timeout)
            .build()
            .map_err(|e| ClientError::Build(e.to_string()))?;
        Ok(InstanceClient {
            http,
            base,
            clock,
            device: None,
            offset_ms: Arc::new(AtomicI64::new(0)),
        })
    }

    /// Attach device credentials for authenticated calls.
    pub fn with_device(mut self, creds: DeviceCredentials) -> Self {
        self.device = Some(Arc::new(creds));
        self
    }

    /// Keep the clock offset in `cell`, shared with every client given the
    /// same one. A platform that makes a client per call (the iOS core)
    /// passes one cell to all of them, so what an answer's `Date` header
    /// taught is not forgotten by the next call's client.
    pub fn with_shared_clock_offset(mut self, cell: Arc<AtomicI64>) -> Self {
        self.offset_ms = cell;
        self
    }

    pub fn base_url(&self) -> &Url {
        &self.base
    }

    /// Wall-clock offset (`instance - device`, ms) applied to request
    /// timestamps; 0 unless the device clock is far off.
    pub fn clock_offset_ms(&self) -> i64 {
        self.offset_ms.load(Ordering::Relaxed)
    }

    /// How far this device's clock is off the instance's, when the person
    /// should be told ([`device_clock_skew`]).
    pub fn device_clock_skew(&self) -> Option<i64> {
        device_clock_skew(self.clock_offset_ms())
    }

    /// The device wall clock corrected by [`Self::clock_offset_ms`].
    pub fn corrected_wall_ms(&self) -> i64 {
        self.clock.wall_ms().saturating_add(self.clock_offset_ms())
    }

    fn url(&self, path: &str) -> Result<Url, ClientError> {
        // `path` is a fixed API path starting with '/'; join it under the
        // base path so instances served under a prefix work.
        let rel = path.trim_start_matches('/');
        self.base
            .join(rel)
            .map_err(|e| ClientError::Url(e.to_string()))
    }

    /// One request. `authed` signs it with the device credentials.
    pub(crate) async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        authed: bool,
        limit: usize,
    ) -> Result<T, ClientError> {
        let answer = self.exchange(method, path, body, authed, limit).await?;
        serde_json::from_slice(&answer.body).map_err(ClientError::Json)
    }

    /// One request, returning the raw body of a successful answer (at most
    /// `limit` bytes) with its status and `Date` header. An error status is
    /// a [`ClientError::Api`].
    pub(crate) async fn exchange(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        authed: bool,
        limit: usize,
    ) -> Result<Answer, ClientError> {
        let mut body = body.unwrap_or_default();
        let mut again = authed;
        let resp = loop {
            // A copy only while a second send may follow.
            let this = if again {
                body.clone()
            } else {
                std::mem::take(&mut body)
            };
            let resp = self
                .request(method.clone(), path, this, authed)?
                .send()
                .await
                .map_err(ClientError::Transport)?;
            let learned = self.observe_date(response_date_ms(&resp));
            if resp.status().is_success() {
                break resp;
            }
            let e = self.api_error(resp).await;
            // Refused for the timestamp before anything was done, and the
            // answer taught the offset that fixes it: once more, stamped
            // right. Never twice, so a broken `Date` can't loop.
            if again && learned && e.is_clock_skew() {
                again = false;
                tracing::info!("the instance refused the device clock; sending again, corrected");
                continue;
            }
            return Err(e);
        };
        let date_ms = response_date_ms(&resp);
        let status = resp.status();
        let body = read_limited(resp, limit).await?;
        Ok(Answer {
            status,
            body,
            date_ms,
        })
    }

    /// A request for `path` carrying `body`; `authed` signs it with the
    /// device credentials.
    pub(crate) fn request(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
        authed: bool,
    ) -> Result<reqwest::RequestBuilder, ClientError> {
        let url = self.url(path)?;
        let mut req = self.http.request(method.clone(), url.clone());
        if !body.is_empty() || method == Method::POST || method == Method::PUT {
            req = req.header(reqwest::header::CONTENT_TYPE, "application/json");
        }
        if authed {
            let creds = self.device.as_ref().ok_or(ClientError::NoCredentials)?;
            let path_and_query = signed_path_and_query(&self.base, &url);
            let headers = sign_request(
                &creds.key,
                &creds.device_id,
                method.as_str(),
                &path_and_query,
                &body,
                self.corrected_wall_ms(),
            );
            for (name, value) in headers {
                req = req.header(name, value);
            }
            req = req.bearer_auth(creds.token.as_str());
        }
        Ok(req.body(body))
    }

    /// The [`ClientError::Api`] for an answer with an error status.
    pub(crate) async fn api_error(&self, resp: reqwest::Response) -> ClientError {
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| parse_retry_after(v, self.clock.wall_ms()));
        let raw = read_limited(resp, limits::ERROR_BODY)
            .await
            .unwrap_or_default();
        let (code, message) = match serde_json::from_slice::<ApiError>(&raw) {
            Ok(e) => (truncate(e.error), truncate(e.message)),
            Err(_) => ("http_error".to_owned(), String::new()),
        };
        ClientError::Api {
            status,
            code,
            message,
            retry_after,
        }
    }

    /// Learn the offset from an answer's `Date`. Returns whether it changed.
    pub(crate) fn observe_date(&self, date_ms: Option<i64>) -> bool {
        let Some(server_ms) = date_ms else {
            return false;
        };
        let offset = server_ms.saturating_sub(self.clock.wall_ms());
        let applied = if offset.abs() > CORRECT_OFFSET_ABOVE_MS {
            offset
        } else {
            0
        };
        let prev = self.offset_ms.swap(applied, Ordering::Relaxed);
        if prev == 0 && applied != 0 {
            tracing::warn!(
                offset_ms = applied,
                "device clock differs from the instance's; correcting request timestamps"
            );
        }
        prev != applied
    }

    fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>, ClientError> {
        serde_json::to_vec(v).map_err(ClientError::Encode)
    }

    /// `GET /.well-known/faro` (unauthenticated).
    pub async fn well_known(&self) -> Result<WellKnown, ClientError> {
        self.call(
            Method::GET,
            WELL_KNOWN_PATH,
            None,
            false,
            limits::WELL_KNOWN,
        )
        .await
    }

    /// Fetch `/.well-known/faro` and require the pinned identity.
    pub async fn check_identity(
        &self,
        instance_id: &InstanceId,
        identity_pubkey: &SignPublicKey,
    ) -> Result<WellKnown, ClientError> {
        let wk = self.well_known().await?;
        if &wk.instance_id != instance_id || &wk.identity_pubkey != identity_pubkey {
            return Err(ClientError::IdentityChanged {
                expected_id: instance_id.clone(),
                expected_key: identity_pubkey.to_b64(),
                got_id: InstanceId::new(truncate(wk.instance_id.into_string())),
                got_key: wk.identity_pubkey.to_b64(),
            });
        }
        Ok(wk)
    }

    /// `POST /v1/devices/enroll` (unauthenticated; the code is the credential).
    pub async fn enroll(&self, req: &EnrollRequest) -> Result<EnrollResponse, ClientError> {
        let body = Self::encode(req)?;
        self.call(
            Method::POST,
            "/v1/devices/enroll",
            Some(body),
            false,
            limits::ENROLL,
        )
        .await
    }

    /// `GET /v1/devices/self`.
    pub async fn device_self(&self) -> Result<DeviceSelf, ClientError> {
        self.call(
            Method::GET,
            "/v1/devices/self",
            None,
            true,
            limits::DEVICE_SELF,
        )
        .await
    }

    /// `GET /v1/members/{id}/recipient-manifest`, capped at 64 KiB.
    pub async fn recipient_manifest(
        &self,
        member: &UserId,
    ) -> Result<SignedRecipientManifest, ClientError> {
        if !member.is_well_formed() {
            return Err(ClientError::Url("malformed member id".into()));
        }
        let path = format!("/v1/members/{}/recipient-manifest", member.as_str());
        self.call(Method::GET, &path, None, true, limits::MANIFEST)
            .await
    }

    /// `POST /v1/events:batch`.
    pub async fn post_events(
        &self,
        batch: &EventsBatchRequest,
    ) -> Result<EventsBatchResponse, ClientError> {
        let body = Self::encode(batch)?;
        self.call(
            Method::POST,
            "/v1/events:batch",
            Some(body),
            true,
            limits::EVENTS_BATCH,
        )
        .await
    }

    /// `POST /v1/heartbeat`.
    pub async fn heartbeat(&self, hb: &SignedHeartbeat) -> Result<HeartbeatResponse, ClientError> {
        let body = Self::encode(hb)?;
        self.call(
            Method::POST,
            "/v1/heartbeat",
            Some(body),
            true,
            limits::HEARTBEAT,
        )
        .await
    }

    /// `POST /v1/reports`.
    pub async fn post_report(&self, up: &ReportUpload) -> Result<ReportAccepted, ClientError> {
        let body = Self::encode(up)?;
        self.call(
            Method::POST,
            "/v1/reports",
            Some(body),
            true,
            limits::REPORT,
        )
        .await
    }
}

/// A successful answer, read within its limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answer {
    pub status: StatusCode,
    pub body: Vec<u8>,
    /// The `Date` header, Unix ms, if it had a usable one.
    pub date_ms: Option<i64>,
}

/// The path and query a device request signs (PROTOCOL.md §6): `url`'s,
/// relative to the instance's base URL. For `https://host/faro/` that is
/// `/v1/heartbeat`, the path the instance's router sees behind a proxy
/// that serves it under `/faro`; at the root it is the whole path, so the
/// bytes signed for an instance without a prefix are unchanged (#205).
fn signed_path_and_query(base: &Url, url: &Url) -> String {
    let prefix = base.path().trim_end_matches('/');
    let path = url
        .path()
        .strip_prefix(prefix)
        .filter(|p| p.starts_with('/'))
        .unwrap_or(url.path());
    match url.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_owned(),
    }
}

/// The answer's `Date` header as Unix ms: the instance's time, cut to the
/// second (`faro_core::loosening::InstanceTime`).
pub(crate) fn response_date_ms(resp: &reqwest::Response) -> Option<i64> {
    let date = resp
        .headers()
        .get(reqwest::header::DATE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| httpdate::parse_http_date(s).ok())?;
    let d = date.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Read a response body, refusing anything over `limit` bytes. The
/// `Content-Length` is checked first, then the running total per chunk, so
/// a hostile or broken instance can't make the service buffer more.
async fn read_limited(mut resp: reqwest::Response, limit: usize) -> Result<Vec<u8>, ClientError> {
    if resp.content_length().is_some_and(|n| n > limit as u64) {
        return Err(ClientError::TooLarge { limit });
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(ClientError::Transport)? {
        if out.len() + chunk.len() > limit {
            return Err(ClientError::TooLarge { limit });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn truncate(mut s: String) -> String {
    if s.len() > MAX_ECHO {
        let mut cut = MAX_ECHO;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s.retain(|c| !c.is_control());
    s
}

/// Read extra trusted CA certificates (DER) from a PEM file of at most
/// 1 MiB.
pub fn load_ca_file(
    path: &Path,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, ClientError> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let err = |reason: String| ClientError::CaFile {
        path: path.display().to_string(),
        reason,
    };
    let meta = std::fs::metadata(path).map_err(|e| err(e.to_string()))?;
    if meta.len() > 1024 * 1024 {
        return Err(err("larger than 1 MiB".into()));
    }
    let pem = std::fs::read(path).map_err(|e| err(e.to_string()))?;
    // The parser reqwest's `Certificate::from_pem_bundle` uses.
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| err("invalid certificate encoding".into()))?;
    if certs.is_empty() {
        return Err(err("no certificates found".into()));
    }
    Ok(certs)
}

/// A `Retry-After` value (delta-seconds or an HTTP date, RFC 9110 §10.2.3)
/// as a wait from `now_ms`, at most [`MAX_RETRY_AFTER`].
fn parse_retry_after(v: &str, now_ms: i64) -> Option<Duration> {
    let v = v.trim();
    let wait = if let Ok(secs) = v.parse::<u64>() {
        Duration::from_secs(secs)
    } else {
        let at = httpdate::parse_http_date(v).ok()?;
        let at_ms = at.duration_since(std::time::UNIX_EPOCH).ok()?.as_millis();
        let now_ms = u128::try_from(now_ms).unwrap_or(0);
        Duration::from_millis(u64::try_from(at_ms.saturating_sub(now_ms)).unwrap_or(u64::MAX))
    };
    Some(wait.min(MAX_RETRY_AFTER))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_parses_seconds_and_dates() {
        assert_eq!(parse_retry_after(" 7 ", 0), Some(Duration::from_secs(7)));
        assert_eq!(parse_retry_after("999999", 0), Some(MAX_RETRY_AFTER));
        // 1994-11-06T08:49:37Z, 30 s after `now`.
        let now = 784_111_747_000;
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:49:37 GMT", now),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:49:37 GMT", now + 60_000),
            Some(Duration::ZERO)
        );
        assert_eq!(parse_retry_after("soon", 0), None);
    }

    #[test]
    fn transient_classification() {
        let api = |status: u16, code: &str| ClientError::Api {
            status: StatusCode::from_u16(status).unwrap(),
            code: code.into(),
            message: String::new(),
            retry_after: None,
        };
        assert!(api(503, "x").is_transient());
        assert!(api(429, "rate_limited").is_transient());
        assert!(api(401, "clock_skew").is_transient());
        assert!(!api(401, "unauthorized").is_transient());
        assert!(!api(400, "bad").is_transient());
        assert!(api(403, "device_pending_endorsement").is_pending_endorsement());
        assert_eq!(
            api(403, "device_removed").retired(),
            Some(Retired::DeviceRemoved)
        );
        assert_eq!(
            api(403, "account_deleted").retired(),
            Some(Retired::AccountDeleted)
        );
        assert!(!api(403, "account_deleted").is_transient());
        assert_eq!(api(401, "unauthorized").retired(), None);
        assert_eq!(api(400, "account_deleted").retired(), None);
        assert!(!ClientError::TooLarge { limit: 1 }.is_transient());

        assert_eq!(api(403, "device_removed").failure(), Failure::Retired);
        assert_eq!(api(403, "account_deleted").failure(), Failure::Retired);
        assert_eq!(
            api(403, "device_pending_endorsement").failure(),
            Failure::NotApproved
        );
        assert_eq!(api(503, "x").failure(), Failure::Network);
        assert_eq!(api(401, "clock_skew").failure(), Failure::Network);
        assert_eq!(api(401, "unauthorized").failure(), Failure::Instance);
        assert_eq!(
            ClientError::TooLarge { limit: 1 }.failure(),
            Failure::Instance
        );
        let changed = ClientError::IdentityChanged {
            expected_id: InstanceId::from_random(&[1; 16]),
            expected_key: "a".into(),
            got_id: InstanceId::from_random(&[2; 16]),
            got_key: "b".into(),
        };
        assert_eq!(changed.failure(), Failure::IdentityChanged);
        // Certificate and Network for transport errors: tls.rs's tests.
    }

    #[test]
    fn echo_is_bounded_and_printable() {
        let s = truncate(format!("a\nb{}", "é".repeat(500)));
        assert!(s.len() <= MAX_ECHO);
        assert!(!s.contains('\n'));
    }

    #[test]
    fn joins_under_base_path() {
        let c = InstanceClient::new(
            crate::link::parse_instance_url("https://h.example/faro").unwrap(),
            Arc::new(faro_core::ManualClock::new(0, 0)),
            &ClientOptions::default(),
        )
        .unwrap();
        assert_eq!(
            c.url("/v1/events:batch").unwrap().as_str(),
            "https://h.example/faro/v1/events:batch"
        );
        assert_eq!(
            c.url(WELL_KNOWN_PATH).unwrap().as_str(),
            "https://h.example/faro/.well-known/faro"
        );
    }

    /// The signed path is relative to the base URL (#205), and the whole
    /// path at the root, as it always was.
    #[test]
    fn signs_the_path_under_the_base() {
        let signed = |base: &str, path: &str| {
            let base = crate::link::parse_instance_url(base).unwrap();
            let url = base.join(path.trim_start_matches('/')).unwrap();
            signed_path_and_query(&base, &url)
        };
        assert_eq!(
            signed("https://h.example/faro", "/v1/heartbeat"),
            "/v1/heartbeat"
        );
        assert_eq!(
            signed("https://h.example/a/b/", "/v1/devices/self/block-list?v=3"),
            "/v1/devices/self/block-list?v=3"
        );
        assert_eq!(
            signed("https://h.example", "/v1/events:batch"),
            "/v1/events:batch"
        );
        assert_eq!(
            signed("https://h.example/", "/v1/members/usr_a/keys?x=1"),
            "/v1/members/usr_a/keys?x=1"
        );
        // A base path that is only a prefix of a segment is not stripped.
        let base = crate::link::parse_instance_url("https://h.example/faro").unwrap();
        let other = Url::parse("https://h.example/faroish/v1/heartbeat").unwrap();
        assert_eq!(
            signed_path_and_query(&base, &other),
            "/faroish/v1/heartbeat"
        );
    }
}
