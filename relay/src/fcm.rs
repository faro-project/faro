//! Firebase Cloud Messaging, HTTP v1 API.
//!
//! Checked against Google's "FCM HTTP v1 API" reference (`projects.messages`,
//! `ErrorCode`) and "Using OAuth 2.0 for Server to Server Applications"
//! (December 2026):
//!
//! - `POST https://fcm.googleapis.com/v1/projects/{project_id}/messages:send`
//!   with `Authorization: Bearer <access token>`.
//! - The access token comes from the service account's `token_uri`: an
//!   RS256 JWT (`{alg: RS256, typ: JWT, kid}`; claims `iss` = the account's
//!   email, `scope`, `aud` = the token URI, `iat`, `exp` at most an hour
//!   later) sent as `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`
//!   and `assertion`. The answer's `expires_in` says how long it works; the
//!   relay uses it until five minutes before that.
//! - `404` with error code `UNREGISTERED`, and `400 INVALID_ARGUMENT` about
//!   the token, mean the token won't work again: [`SendError::Gone`]. A
//!   `404` without `UNREGISTERED` (a wrong project id, say) is the relay's
//!   problem, not the phone's, and is `Upstream`, so a misconfigured relay
//!   can't make every instance delete every registration.
//! - A `401` makes the relay fetch a new access token and try once more.

use crate::apns::{loggable, read_capped};
use crate::jwt::{KeyError, Rs256Key};
use crate::sender::{BoxFuture, SendError, Sender, Target};
use crate::state::Clock;
use faro_proto::push::fixed_text;
use reqwest::StatusCode;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

pub const SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
pub const DEFAULT_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// Android keeps trying for an hour, or a day when urgent, like APNs.
const TTL: &str = "3600s";
const URGENT_TTL: &str = "86400s";
/// The notification channels Faro Ally's Android app creates at start
/// ("Urgent alerts" and "Other news", `apps/ally/plugins/push`), so a person
/// can silence one. Fixed values: the relay never takes a channel from a
/// request, and an id the app doesn't have is shown on Android's default
/// channel.
const CHANNEL_URGENT: &str = "urgent";
const CHANNEL_OTHER: &str = "other";
/// An access token is used until this long before Google says it expires.
const TOKEN_MARGIN_MS: i64 = 5 * 60 * 1000;
/// Never cache an access token for less than this.
const MIN_TOKEN_LIFE_MS: i64 = 60 * 1000;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn secret<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    Ok(Zeroizing::new(String::deserialize(d)?))
}

/// The fields of a Google service account JSON file the relay reads.
#[derive(Deserialize)]
pub struct ServiceAccount {
    pub project_id: String,
    pub client_email: String,
    #[serde(deserialize_with = "secret")]
    pub private_key: Zeroizing<String>,
    #[serde(default)]
    pub private_key_id: Option<String>,
    #[serde(default)]
    pub token_uri: Option<String>,
}

impl std::fmt::Debug for ServiceAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceAccount")
            .field("project_id", &self.project_id)
            .field("client_email", &self.client_email)
            .field("private_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FcmError {
    #[error(
        "the service account file is not valid JSON with project_id, client_email and private_key"
    )]
    BadServiceAccount,
    #[error("project_id {0:?} is not a Firebase project id")]
    BadProjectId(String),
    #[error("service account key: {0}")]
    Key(#[from] KeyError),
    #[error("cannot build the HTTP client: {0}")]
    Client(String),
}

impl ServiceAccount {
    pub fn from_json(text: &str) -> Result<Self, FcmError> {
        let sa: ServiceAccount =
            serde_json::from_str(text).map_err(|_| FcmError::BadServiceAccount)?;
        if sa.project_id.is_empty()
            || !sa
                .project_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(FcmError::BadProjectId(sa.project_id));
        }
        if sa.client_email.is_empty() {
            return Err(FcmError::BadServiceAccount);
        }
        Ok(sa)
    }
}

/// Where the relay sends, besides the account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FcmUrls {
    /// Overrides the account's `token_uri`.
    pub token_url: Option<String>,
    /// Overrides `https://fcm.googleapis.com/v1/projects/{id}/messages:send`.
    pub send_url: Option<String>,
}

struct AccessToken {
    value: Zeroizing<String>,
    good_until_ms: i64,
}

pub struct FcmSender {
    key: Rs256Key,
    client_email: String,
    key_id: Option<String>,
    token_url: String,
    send_url: String,
    client: reqwest::Client,
    clock: Arc<dyn Clock>,
    token: tokio::sync::Mutex<Option<AccessToken>>,
}

impl std::fmt::Debug for FcmSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FcmSender")
            .field("client_email", &self.client_email)
            .field("token_url", &self.token_url)
            .field("send_url", &self.send_url)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct TokenAnswer {
    #[serde(deserialize_with = "secret")]
    access_token: Zeroizing<String>,
    expires_in: i64,
}

impl FcmSender {
    pub fn new(
        account: &ServiceAccount,
        urls: FcmUrls,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, FcmError> {
        let key = Rs256Key::from_pem(&account.private_key)?;
        let token_url = urls
            .token_url
            .or_else(|| account.token_uri.clone())
            .unwrap_or_else(|| DEFAULT_TOKEN_URL.to_owned());
        let send_url = urls.send_url.unwrap_or_else(|| {
            format!(
                "https://fcm.googleapis.com/v1/projects/{}/messages:send",
                account.project_id
            )
        });
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("faro-push-relay/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| FcmError::Client(e.to_string()))?;
        Ok(FcmSender {
            key,
            client_email: account.client_email.clone(),
            key_id: account.private_key_id.clone(),
            token_url,
            send_url,
            client,
            clock,
            token: tokio::sync::Mutex::new(None),
        })
    }

    pub fn token_url(&self) -> &str {
        &self.token_url
    }

    pub fn send_url(&self) -> &str {
        &self.send_url
    }

    /// An access token, fetched again when the cached one is near its end
    /// or `fresh` is set.
    async fn access_token(&self, fresh: bool) -> Result<Zeroizing<String>, SendError> {
        let mut cache = self.token.lock().await;
        let now = self.clock.now_ms();
        if let Some(t) = cache.as_ref() {
            if !fresh && now < t.good_until_ms {
                return Ok(t.value.clone());
            }
        }
        let iat = now.div_euclid(1000);
        let mut header = serde_json::json!({ "alg": "RS256", "typ": "JWT" });
        if let Some(kid) = &self.key_id {
            header["kid"] = kid.clone().into();
        }
        let claims = serde_json::json!({
            "iss": self.client_email,
            "scope": SCOPE,
            "aud": self.token_url,
            "iat": iat,
            "exp": iat + 3600,
        });
        let assertion = Zeroizing::new(
            self.key
                .token(&header, &claims)
                .map_err(|_| SendError::Upstream("fcm_jwt_sign"))?,
        );
        let resp = self
            .client
            .post(&self.token_url)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await
            .map_err(|e| {
                tracing::warn!(
                    timeout = e.is_timeout(),
                    connect = e.is_connect(),
                    "Google's token endpoint could not be reached"
                );
                SendError::Upstream("fcm_token_unreachable")
            })?;
        let status = resp.status();
        let body = Zeroizing::new(read_capped(resp).await);
        if !status.is_success() {
            let error = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("error")?.as_str().map(str::to_owned));
            tracing::warn!(
                status = status.as_u16(),
                error = %loggable(error.as_deref()),
                "Google refused the relay an access token"
            );
            return Err(SendError::Upstream("fcm_token_refused"));
        }
        let answer: TokenAnswer =
            serde_json::from_slice(&body).map_err(|_| SendError::Upstream("fcm_token_bad"))?;
        let life_ms = answer
            .expires_in
            .saturating_mul(1000)
            .saturating_sub(TOKEN_MARGIN_MS)
            .max(MIN_TOKEN_LIFE_MS);
        let value = answer.access_token;
        *cache = Some(AccessToken {
            value: value.clone(),
            good_until_ms: now.saturating_add(life_ms),
        });
        Ok(value)
    }

    async fn post_once(
        &self,
        target: &Target,
        urgent: bool,
        collapse_id: &str,
        access_token: &str,
    ) -> Result<(StatusCode, Vec<u8>), SendError> {
        let (title, body) = fixed_text(urgent);
        let message = serde_json::json!({
            "message": {
                "token": target.token,
                "notification": { "title": title, "body": body },
                "android": {
                    "priority": "HIGH",
                    "collapse_key": collapse_id,
                    "ttl": if urgent { URGENT_TTL } else { TTL },
                    // `collapse_key` only collapses messages not yet
                    // delivered; the `tag` makes a replayed send replace
                    // the notification already shown (ALLY-APP.md §6.4.3).
                    "notification": {
                        "channel_id": if urgent { CHANNEL_URGENT } else { CHANNEL_OTHER },
                        "tag": collapse_id,
                    },
                },
            }
        });
        let resp = self
            .client
            .post(&self.send_url)
            .bearer_auth(access_token)
            .json(&message)
            .send()
            .await
            .map_err(|e| {
                tracing::warn!(
                    timeout = e.is_timeout(),
                    connect = e.is_connect(),
                    "FCM could not be reached"
                );
                SendError::Upstream("fcm_unreachable")
            })?;
        let status = resp.status();
        if status.is_success() {
            return Ok((status, Vec::new()));
        }
        Ok((status, read_capped(resp).await))
    }
}

/// The parts of a Google error answer the relay looks at.
#[derive(Debug, Default, PartialEq, Eq)]
struct GoogleError {
    /// `error.status`, e.g. `INVALID_ARGUMENT`.
    status: Option<String>,
    /// `errorCode` of the `FcmError` detail, e.g. `UNREGISTERED`.
    fcm_code: Option<String>,
    /// Whether a `BadRequest` field violation, or the message, is about the
    /// token.
    about_token: bool,
}

fn parse_error(body: &[u8]) -> GoogleError {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return GoogleError::default();
    };
    let err = &v["error"];
    let mut out = GoogleError {
        status: err["status"].as_str().map(str::to_owned),
        ..GoogleError::default()
    };
    if err["message"]
        .as_str()
        .is_some_and(|m| m.to_ascii_lowercase().contains("registration token"))
    {
        out.about_token = true;
    }
    for d in err["details"].as_array().into_iter().flatten() {
        if let Some(code) = d["errorCode"].as_str() {
            out.fcm_code = Some(code.to_owned());
        }
        for fv in d["fieldViolations"].as_array().into_iter().flatten() {
            if fv["field"].as_str() == Some("message.token") {
                out.about_token = true;
            }
        }
    }
    out
}

fn classify(status: StatusCode, err: &GoogleError) -> Result<(), SendError> {
    let code = err.fcm_code.as_deref().or(err.status.as_deref());
    match status.as_u16() {
        200..=299 => Ok(()),
        404 if err.fcm_code.as_deref() == Some("UNREGISTERED") => Err(SendError::Gone),
        400 if code == Some("INVALID_ARGUMENT") && err.about_token => Err(SendError::Gone),
        400 => Err(SendError::Upstream("fcm_400")),
        401 => Err(SendError::Upstream("fcm_401")),
        403 => Err(SendError::Upstream("fcm_403")),
        404 => Err(SendError::Upstream("fcm_404")),
        429 => Err(SendError::Upstream("fcm_429")),
        500..=599 => Err(SendError::Upstream("fcm_5xx")),
        _ => Err(SendError::Upstream("fcm_other")),
    }
}

impl Sender for FcmSender {
    fn send<'a>(
        &'a self,
        target: &'a Target,
        urgent: bool,
        collapse_id: &'a str,
    ) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(async move {
            let mut fresh = false;
            loop {
                let token = self.access_token(fresh).await?;
                let (status, body) = self.post_once(target, urgent, collapse_id, &token).await?;
                if status == StatusCode::UNAUTHORIZED && !fresh {
                    fresh = true;
                    continue;
                }
                let err = parse_error(&body);
                let outcome = classify(status, &err);
                if let Err(SendError::Upstream(code)) = outcome {
                    tracing::warn!(
                        status = status.as_u16(),
                        reason = %loggable(err.fcm_code.as_deref().or(err.status.as_deref())),
                        code,
                        "FCM refused a send"
                    );
                }
                return outcome;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u16) -> StatusCode {
        StatusCode::from_u16(n).unwrap()
    }

    #[test]
    fn unregistered_is_gone() {
        let body = br#"{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}]}}"#;
        assert_eq!(classify(s(404), &parse_error(body)), Err(SendError::Gone));
    }

    #[test]
    fn a_404_without_unregistered_is_the_relays_problem() {
        let body = br#"{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND"}}"#;
        assert_eq!(
            classify(s(404), &parse_error(body)),
            Err(SendError::Upstream("fcm_404"))
        );
        assert_eq!(
            classify(s(404), &parse_error(b"<html>")),
            Err(SendError::Upstream("fcm_404"))
        );
    }

    #[test]
    fn invalid_token_is_gone_but_other_invalid_arguments_are_not() {
        let token = br#"{"error":{"code":400,"message":"The registration token is not a valid FCM registration token","status":"INVALID_ARGUMENT","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"INVALID_ARGUMENT"},{"@type":"type.googleapis.com/google.rpc.BadRequest","fieldViolations":[{"field":"message.token","description":"Invalid registration token"}]}]}}"#;
        assert_eq!(classify(s(400), &parse_error(token)), Err(SendError::Gone));
        let by_field = br#"{"error":{"code":400,"message":"Invalid value","status":"INVALID_ARGUMENT","details":[{"@type":"type.googleapis.com/google.rpc.BadRequest","fieldViolations":[{"field":"message.token"}]}]}}"#;
        assert_eq!(
            classify(s(400), &parse_error(by_field)),
            Err(SendError::Gone)
        );
        let ttl = br#"{"error":{"code":400,"message":"Invalid value at 'message.android.ttl'","status":"INVALID_ARGUMENT","details":[{"@type":"type.googleapis.com/google.rpc.BadRequest","fieldViolations":[{"field":"message.android.ttl"}]}]}}"#;
        assert_eq!(
            classify(s(400), &parse_error(ttl)),
            Err(SendError::Upstream("fcm_400"))
        );
    }

    #[test]
    fn sender_mismatch_is_not_gone() {
        // A relay pointed at the wrong Firebase project gets this for every
        // phone; deleting every registration would be the wrong answer.
        let body = br#"{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"errorCode":"SENDER_ID_MISMATCH"}]}}"#;
        assert_eq!(
            classify(s(403), &parse_error(body)),
            Err(SendError::Upstream("fcm_403"))
        );
    }

    #[test]
    fn service_account_rules() {
        assert!(ServiceAccount::from_json("{}").is_err());
        let bad_project = r#"{"project_id":"x/../y","client_email":"a@b","private_key":"k"}"#;
        assert!(matches!(
            ServiceAccount::from_json(bad_project),
            Err(FcmError::BadProjectId(_))
        ));
        let ok = r#"{"type":"service_account","project_id":"faro-ally-1","client_email":"a@b","private_key":"SECRETKEY","private_key_id":"abc"}"#;
        let sa = ServiceAccount::from_json(ok).unwrap();
        assert!(!format!("{sa:?}").contains("SECRET"));
    }
}
