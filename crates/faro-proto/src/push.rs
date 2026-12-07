//! Wire types of the push relay (docs/ALLY-APP-PLAN.md §4).
//!
//! Three parties use them: the Faro Ally app asks the relay for a
//! **handle** ([`HandleRequest`]), gives it to its instance, and the
//! instance asks the relay to wake the phone with a **send** ([`PushSend`])
//! signed by the instance identity key.
//!
//! A send carries no words. The relay shows one of two fixed sentences,
//! picked by [`PushSend::urgent`], so nothing an instance knows about a
//! person can pass through the relay or the phone maker's push service.

use crate::encoding::Canonical;
use crate::{SignPublicKey, Signature};
use serde::{Deserialize, Serialize};

/// `POST` here, on the relay, to get a handle.
pub const HANDLES_PATH: &str = "/v1/handles";
/// `POST` here, on the relay, to send.
pub const PUSH_PATH: &str = "/v1/push";

/// Every handle starts with this.
pub const HANDLE_PREFIX: &str = "fph1.";
/// AAD of the sealed handle body.
pub const HANDLE_AAD: &[u8] = b"faro/push-handle/v1";
/// Longest handle an instance stores or a relay opens.
pub const MAX_HANDLE_LEN: usize = 2048;
/// Longest push address (an APNs or FCM token) the relay seals.
pub const MAX_TOKEN_LEN: usize = 512;
/// How long a handle works after the relay issued it.
pub const HANDLE_TTL_MS: i64 = 60 * 24 * 3600 * 1000;
/// The app asks for a new handle once its own is this old.
pub const HANDLE_REFRESH_AFTER_MS: i64 = 7 * 24 * 3600 * 1000;
/// A send whose `sent_at_ms` is further than this from the relay's clock is
/// refused.
pub const SEND_MAX_SKEW_MS: i64 = 5 * 60 * 1000;
/// The only [`PushSend::v`] there is.
pub const SEND_VERSION: u16 = 1;

/// Which push service a phone uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PushPlatform {
    /// Apple Push Notification service (iPhone).
    Apns,
    /// Firebase Cloud Messaging (Android).
    Fcm,
}

impl PushPlatform {
    pub fn as_str(self) -> &'static str {
        match self {
            PushPlatform::Apns => "apns",
            PushPlatform::Fcm => "fcm",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "apns" => Some(PushPlatform::Apns),
            "fcm" => Some(PushPlatform::Fcm),
            _ => None,
        }
    }
}

/// Which of Apple's two push services issued a token. A development build
/// gets `sandbox` tokens. Ignored for FCM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PushEnvironment {
    #[default]
    Production,
    Sandbox,
}

/// `POST /v1/handles`, from the app to the relay.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandleRequest {
    pub platform: PushPlatform,
    /// The phone's push address, as the system gave it to the app.
    pub token: String,
    #[serde(default)]
    pub environment: PushEnvironment,
    /// The identity key of the one instance that may send with the handle:
    /// the key the app pinned when the account was added.
    pub instance_key: SignPublicKey,
}

impl std::fmt::Debug for HandleRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandleRequest")
            .field("platform", &self.platform)
            .field("environment", &self.environment)
            .finish_non_exhaustive()
    }
}

/// The relay's answer to [`HandleRequest`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandleResponse {
    /// Opaque to everyone but the relay. Starts with [`HANDLE_PREFIX`].
    pub handle: String,
    pub expires_at_ms: i64,
}

impl std::fmt::Debug for HandleResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandleResponse")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

/// Whether `s` could be a handle: the prefix, then base64url, within
/// [`MAX_HANDLE_LEN`]. Says nothing about whether a relay would open it.
pub fn is_handle_shaped(s: &str) -> bool {
    s.len() <= MAX_HANDLE_LEN
        && s.strip_prefix(HANDLE_PREFIX).is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Whether `s` is a send id: 32 lowercase hex characters.
pub fn is_send_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `POST /v1/push`, from an instance to the relay: wake the phone behind
/// `handle`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushSend {
    /// [`SEND_VERSION`].
    pub v: u16,
    pub handle: String,
    /// 32 lowercase hex characters, fresh for each send. The relay uses it
    /// as the collapse id, so a replayed send replaces the notification it
    /// copies instead of adding one.
    pub id: String,
    /// The instance's clock (Unix ms).
    pub sent_at_ms: i64,
    /// Picks which of the relay's two sentences the phone shows.
    pub urgent: bool,
    /// The instance identity key's signature over [`PushSend::signing_bytes`].
    pub sig: Signature,
}

impl std::fmt::Debug for PushSend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushSend")
            .field("v", &self.v)
            .field("id", &self.id)
            .field("sent_at_ms", &self.sent_at_ms)
            .field("urgent", &self.urgent)
            .finish_non_exhaustive()
    }
}

impl PushSend {
    /// The canonical bytes an instance signs for a send
    /// (`faro/push-send/v1`). The version is in the tag.
    pub fn signing_bytes(handle: &str, id: &str, sent_at_ms: i64, urgent: bool) -> Vec<u8> {
        Canonical::new("faro/push-send/v1")
            .str(handle)
            .str(id)
            .i64(sent_at_ms)
            .u16(u16::from(urgent))
            .finish()
    }

    /// The bytes this send's `sig` must cover.
    pub fn signed_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(&self.handle, &self.id, self.sent_at_ms, self.urgent)
    }
}

/// The relay's answer to an accepted [`PushSend`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushSent {
    /// `"sent"`.
    pub status: String,
}

/// The relay's error body, the instance's own shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayError {
    pub error: String,
    #[serde(default)]
    pub message: String,
}

/// What the phone shows for a send. The words live here so the relay, the
/// docs and the tests agree; an instance cannot change them.
pub fn fixed_text(urgent: bool) -> (&'static str, &'static str) {
    if urgent {
        ("Faro", "New urgent alert. Open Faro Ally to view.")
    } else {
        ("Faro", "Something new. Open Faro Ally to view.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_bytes_bind_every_field() {
        let a = PushSend::signing_bytes("fph1.abc", &"0".repeat(32), 5, true);
        assert!(a.starts_with(b"faro/push-send/v1\0"));
        assert_ne!(
            a,
            PushSend::signing_bytes("fph1.abd", &"0".repeat(32), 5, true)
        );
        assert_ne!(
            a,
            PushSend::signing_bytes("fph1.abc", &"1".repeat(32), 5, true)
        );
        assert_ne!(
            a,
            PushSend::signing_bytes("fph1.abc", &"0".repeat(32), 6, true)
        );
        assert_ne!(
            a,
            PushSend::signing_bytes("fph1.abc", &"0".repeat(32), 5, false)
        );
    }

    #[test]
    fn exact_bytes() {
        // Pinned: tag, NUL, then length-prefixed strings, an i64 and a u16.
        let b = PushSend::signing_bytes("h", "i", 1, true);
        let mut want = b"faro/push-send/v1\0".to_vec();
        want.extend_from_slice(&[0, 0, 0, 1, b'h', 0, 0, 0, 1, b'i']);
        want.extend_from_slice(&1i64.to_be_bytes());
        want.extend_from_slice(&[0, 1]);
        assert_eq!(b, want);
    }

    #[test]
    fn shapes() {
        assert!(is_handle_shaped("fph1.AbC-_9"));
        for bad in ["", "fph1.", "fph2.abc", "fph1.a b", "fph1.a/b", "abc"] {
            assert!(!is_handle_shaped(bad), "{bad}");
        }
        assert!(!is_handle_shaped(&format!(
            "fph1.{}",
            "a".repeat(MAX_HANDLE_LEN)
        )));
        assert!(is_send_id(&"a1".repeat(16)));
        assert!(!is_send_id(&"A1".repeat(16)));
        assert!(!is_send_id("abc"));
    }

    #[test]
    fn debug_hides_secrets() {
        let r = HandleRequest {
            platform: PushPlatform::Apns,
            token: "SECRETTOKEN".into(),
            environment: PushEnvironment::Production,
            instance_key: SignPublicKey([1; 32]),
        };
        assert!(!format!("{r:?}").contains("SECRET"));
        let s = PushSend {
            v: 1,
            handle: "fph1.SECRET".into(),
            id: "0".repeat(32),
            sent_at_ms: 1,
            urgent: false,
            sig: Signature([0; 64]),
        };
        assert!(!format!("{s:?}").contains("SECRET"));
    }

    #[test]
    fn unknown_fields_are_refused() {
        let s = PushSend {
            v: 1,
            handle: "fph1.a".into(),
            id: "0".repeat(32),
            sent_at_ms: 1,
            urgent: true,
            sig: Signature([0; 64]),
        };
        let mut j = serde_json::to_value(&s).unwrap();
        assert_eq!(serde_json::from_value::<PushSend>(j.clone()).unwrap(), s);
        j["text"] = "hello".into();
        assert!(serde_json::from_value::<PushSend>(j).is_err());
    }
}
