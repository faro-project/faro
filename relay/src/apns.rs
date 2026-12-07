//! Apple Push Notification service, token-based (HTTP/2 provider API).
//!
//! Checked against Apple's "Sending notification requests to APNs",
//! "Establishing a token-based connection to APNs" and "Handling
//! notification responses from APNs" (December 2026):
//!
//! - `POST {base}/3/device/{token}` over HTTP/2 and TLS 1.2 or later, to
//!   `api.push.apple.com` or `api.sandbox.push.apple.com`.
//! - Headers: `authorization: bearer <JWT>`, `apns-topic` (the bundle id),
//!   `apns-push-type: alert`, `apns-priority: 10`, `apns-collapse-id` (at
//!   most 64 bytes; a send id is 32) and `apns-expiration` (Unix seconds).
//! - The JWT: header `{alg: ES256, kid}`, claims `{iss: team id, iat}`,
//!   signed with the `.p8` key. APNs refuses one whose `iat` is more than an
//!   hour old (`403 ExpiredProviderToken`) and one made again more than once
//!   every 20 minutes (`429 TooManyProviderTokenUpdates`). The relay makes
//!   a new one every 50 minutes.
//! - `410` (`Unregistered`, `ExpiredToken`) and `400 BadDeviceToken` mean
//!   the token won't work again: [`SendError::Gone`].
//! - `400 DeviceTokenNotForTopic` is **not** "gone". It is what every send
//!   answers when the relay's own `topic` is wrong, and "gone" makes an
//!   instance delete the registration: one bad setting here would turn
//!   push off for every iPhone on every instance.
//!
//! Only `https` bases get HTTP/2 without a fallback (ALPN offers `h2`
//! alone). A plain `http` base, which the tests' fake APNs uses, is spoken
//! to over HTTP/1.1.

use crate::jwt::{Es256Key, KeyError};
use crate::sender::{BoxFuture, SendError, Sender, Target};
use crate::state::Clock;
use faro_proto::push::{fixed_text, PushEnvironment};
use reqwest::StatusCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const PRODUCTION_URL: &str = "https://api.push.apple.com";
pub const SANDBOX_URL: &str = "https://api.sandbox.push.apple.com";
pub const DEFAULT_TOPIC: &str = "org.faro-project.ally";

/// A JWT is made again once it is this old (APNs: at least 20 minutes,
/// less than 60).
pub const JWT_REFRESH_SECS: i64 = 50 * 60;
/// How long APNs keeps trying to deliver: an hour, or a day when urgent.
pub const EXPIRATION_SECS: i64 = 3600;
pub const URGENT_EXPIRATION_SECS: i64 = 24 * 3600;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The most of an answer's body the relay reads.
const MAX_ANSWER_BYTES: usize = 8 * 1024;

/// What the relay needs to reach APNs, besides the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApnsSettings {
    pub team_id: String,
    pub key_id: String,
    pub topic: String,
    pub production_url: String,
    pub sandbox_url: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ApnsError {
    #[error("APNs key: {0}")]
    Key(#[from] KeyError),
    #[error("cannot build the HTTP client: {0}")]
    Client(String),
}

struct CachedJwt {
    token: String,
    made_at_secs: i64,
}

pub struct ApnsSender {
    settings: ApnsSettings,
    key: Es256Key,
    /// For `https` bases: HTTP/2 only.
    h2: reqwest::Client,
    /// For `http` bases (tests).
    plain: reqwest::Client,
    clock: Arc<dyn Clock>,
    jwt: Mutex<Option<CachedJwt>>,
}

impl std::fmt::Debug for ApnsSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApnsSender")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

fn client(h2_only: bool) -> Result<reqwest::Client, ApnsError> {
    let mut b = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("faro-push-relay/", env!("CARGO_PKG_VERSION")));
    if h2_only {
        b = b.http2_prior_knowledge();
    }
    b.build().map_err(|e| ApnsError::Client(e.to_string()))
}

impl ApnsSender {
    /// `key_pem` is the `.p8` file's text.
    pub fn new(
        settings: ApnsSettings,
        key_pem: &str,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ApnsError> {
        Ok(ApnsSender {
            key: Es256Key::from_pem(key_pem)?,
            settings,
            h2: client(true)?,
            plain: client(false)?,
            clock,
            jwt: Mutex::new(None),
        })
    }

    fn now_secs(&self) -> i64 {
        self.clock.now_ms().div_euclid(1000)
    }

    /// The current JWT, made again when it is [`JWT_REFRESH_SECS`] old or
    /// `fresh` is set.
    fn jwt(&self, fresh: bool) -> Result<String, SendError> {
        let now = self.now_secs();
        let mut cache = self
            .jwt
            .lock()
            .map_err(|_| SendError::Upstream("apns_jwt_lock"))?;
        if let Some(c) = cache.as_ref() {
            let age = now.saturating_sub(c.made_at_secs);
            if !fresh && (0..JWT_REFRESH_SECS).contains(&age) {
                return Ok(c.token.clone());
            }
        }
        let token = self
            .key
            .token(
                &serde_json::json!({ "alg": "ES256", "kid": self.settings.key_id }),
                &serde_json::json!({ "iss": self.settings.team_id, "iat": now }),
            )
            .map_err(|_| SendError::Upstream("apns_jwt_sign"))?;
        *cache = Some(CachedJwt {
            token: token.clone(),
            made_at_secs: now,
        });
        Ok(token)
    }

    fn base(&self, env: PushEnvironment) -> &str {
        let b = match env {
            PushEnvironment::Production => &self.settings.production_url,
            PushEnvironment::Sandbox => &self.settings.sandbox_url,
        };
        b.trim_end_matches('/')
    }

    async fn post_once(
        &self,
        target: &Target,
        urgent: bool,
        collapse_id: &str,
        jwt: &str,
    ) -> Result<(StatusCode, Option<String>), SendError> {
        let base = self.base(target.environment);
        let client = if base.starts_with("https://") {
            &self.h2
        } else {
            &self.plain
        };
        let (title, body) = fixed_text(urgent);
        let expires = self.now_secs().saturating_add(if urgent {
            URGENT_EXPIRATION_SECS
        } else {
            EXPIRATION_SECS
        });
        let payload = serde_json::json!({
            "aps": {
                "alert": { "title": title, "body": body },
                "sound": "default",
            }
        });
        // The token is hex (checked when the handle was made), so it is
        // safe in a path.
        let resp = client
            .post(format!("{base}/3/device/{}", target.token))
            .header("authorization", format!("bearer {jwt}"))
            .header("apns-topic", &self.settings.topic)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-collapse-id", collapse_id)
            .header("apns-expiration", expires.to_string())
            .json(&payload)
            .send()
            .await
            .map_err(|e| {
                // reqwest's error text includes the URL, and so the token:
                // only its kind is logged.
                tracing::warn!(
                    timeout = e.is_timeout(),
                    connect = e.is_connect(),
                    "APNs could not be reached"
                );
                SendError::Upstream("apns_unreachable")
            })?;
        let status = resp.status();
        if status.is_success() {
            return Ok((status, None));
        }
        let body = read_capped(resp).await;
        let reason = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("reason")?.as_str().map(str::to_owned));
        Ok((status, reason))
    }
}

/// Up to [`MAX_ANSWER_BYTES`] of an answer's body.
pub(crate) async fn read_capped(mut resp: reqwest::Response) -> Vec<u8> {
    let mut out = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let room = MAX_ANSWER_BYTES.saturating_sub(out.len());
        out.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if out.len() >= MAX_ANSWER_BYTES {
            break;
        }
    }
    out
}

/// An upstream reason for the log: Apple's codes are short words; anything
/// else is cut down so a strange answer can't fill the log.
pub(crate) fn loggable(reason: Option<&str>) -> String {
    let s: String = reason
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(48)
        .collect();
    if s.is_empty() {
        "-".to_owned()
    } else {
        s
    }
}

/// What an APNs answer means for the instance.
fn classify(status: StatusCode, reason: Option<&str>) -> Result<(), SendError> {
    match (status.as_u16(), reason) {
        (200..=299, _) => Ok(()),
        (410, _) => Err(SendError::Gone),
        (400, Some("BadDeviceToken" | "Unregistered")) => Err(SendError::Gone),
        (400, Some("DeviceTokenNotForTopic")) => Err(SendError::Upstream("apns_topic")),
        (400, _) => Err(SendError::Upstream("apns_400")),
        (403, _) => Err(SendError::Upstream("apns_403")),
        (429, _) => Err(SendError::Upstream("apns_429")),
        (500..=599, _) => Err(SendError::Upstream("apns_5xx")),
        _ => Err(SendError::Upstream("apns_other")),
    }
}

impl Sender for ApnsSender {
    fn send<'a>(
        &'a self,
        target: &'a Target,
        urgent: bool,
        collapse_id: &'a str,
    ) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(async move {
            let mut fresh = false;
            loop {
                let jwt = self.jwt(fresh)?;
                let (status, reason) = self.post_once(target, urgent, collapse_id, &jwt).await?;
                let reason = reason.as_deref();
                if status == StatusCode::FORBIDDEN
                    && reason == Some("ExpiredProviderToken")
                    && !fresh
                {
                    fresh = true;
                    continue;
                }
                let outcome = classify(status, reason);
                if let Err(SendError::Upstream(code)) = outcome {
                    tracing::warn!(
                        status = status.as_u16(),
                        reason = %loggable(reason),
                        code,
                        "APNs refused a send"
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

    #[test]
    fn answers() {
        let s = |n| StatusCode::from_u16(n).unwrap();
        assert_eq!(classify(s(200), None), Ok(()));
        assert_eq!(classify(s(410), Some("Unregistered")), Err(SendError::Gone));
        assert_eq!(classify(s(410), Some("ExpiredToken")), Err(SendError::Gone));
        assert_eq!(
            classify(s(400), Some("BadDeviceToken")),
            Err(SendError::Gone)
        );
        assert_eq!(
            classify(s(400), Some("DeviceTokenNotForTopic")),
            Err(SendError::Upstream("apns_topic"))
        );
        assert_eq!(
            classify(s(400), Some("BadCollapseId")),
            Err(SendError::Upstream("apns_400"))
        );
        // A wrong path is the relay's fault, not the phone's.
        assert_eq!(
            classify(s(404), Some("BadPath")),
            Err(SendError::Upstream("apns_other"))
        );
        assert_eq!(
            classify(s(403), Some("InvalidProviderToken")),
            Err(SendError::Upstream("apns_403"))
        );
        assert_eq!(
            classify(s(429), Some("TooManyRequests")),
            Err(SendError::Upstream("apns_429"))
        );
        assert_eq!(
            classify(s(503), Some("Shutdown")),
            Err(SendError::Upstream("apns_5xx"))
        );
    }

    #[test]
    fn loggable_reasons() {
        assert_eq!(loggable(Some("BadDeviceToken")), "BadDeviceToken");
        assert_eq!(loggable(None), "-");
        assert_eq!(loggable(Some("a b\nc")), "abc");
        assert_eq!(loggable(Some(&"x".repeat(500))).len(), 48);
    }
}
