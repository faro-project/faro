//! Handles (docs/ALLY-APP-PLAN.md §4.2).
//!
//! ```text
//! handle = "fph1." + base64url(key_id ‖ nonce(24) ‖ XChaCha20-Poly1305(K, nonce, body, aad))
//! body   = JSON { platform, environment, token, instance_key, issued_at_ms }
//! aad    = "faro/push-handle/v1"
//! ```
//!
//! Only the relay can open a handle. The first key in the list seals; any
//! key in it opens, so a new key can be put first while handles sealed under
//! the old one keep working until they expire.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use faro_proto::push::{
    is_handle_shaped, PushEnvironment, PushPlatform, HANDLE_AAD, HANDLE_PREFIX, HANDLE_TTL_MS,
    MAX_HANDLE_LEN, MAX_TOKEN_LEN,
};
use faro_proto::SignPublicKey;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// Key id, nonce and tag: a handle's bytes beyond the body.
const OVERHEAD: usize = 1 + NONCE_LEN + TAG_LEN;

/// One handle key: a one-byte id and 32 secret bytes.
pub struct HandleKey {
    id: u8,
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for HandleKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandleKey")
            .field("id", &self.id)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl HandleKey {
    pub fn new(id: u8, key: [u8; 32]) -> Self {
        HandleKey {
            id,
            key: Zeroizing::new(key),
        }
    }

    /// A key from its base64url text, as `gen-key` prints it.
    pub fn from_b64(id: u8, text: &str) -> Option<Self> {
        let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(text.trim()).ok()?);
        let key: [u8; 32] = bytes.as_slice().try_into().ok()?;
        Some(HandleKey::new(id, key))
    }

    /// A fresh random key, as base64url.
    pub fn generate_b64() -> Result<Zeroizing<String>, HandleError> {
        let mut key = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(key.as_mut())
            .map_err(|_| HandleError::Random)?;
        Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(key.as_ref())))
    }

    pub fn id(&self) -> u8 {
        self.id
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(self.key.as_ref().into())
    }
}

/// What a handle holds.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandleBody {
    pub platform: PushPlatform,
    pub environment: PushEnvironment,
    pub token: String,
    pub instance_key: SignPublicKey,
    pub issued_at_ms: i64,
}

impl std::fmt::Debug for HandleBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandleBody")
            .field("platform", &self.platform)
            .field("environment", &self.environment)
            .field("issued_at_ms", &self.issued_at_ms)
            .finish_non_exhaustive()
    }
}

impl HandleBody {
    pub fn expires_at_ms(&self) -> i64 {
        self.issued_at_ms.saturating_add(HANDLE_TTL_MS)
    }

    /// Whether the handle has stopped working at `now_ms`: from its
    /// `expires_at_ms` on.
    pub fn is_expired(&self, now_ms: i64) -> bool {
        now_ms >= self.expires_at_ms()
    }
}

/// Why a token was refused. The reason is a short code for the log; none
/// of them repeat the token.
pub fn check_token(platform: PushPlatform, token: &str) -> Result<(), &'static str> {
    if token.is_empty() {
        return Err("token_empty");
    }
    if token.len() > MAX_TOKEN_LEN {
        return Err("token_too_long");
    }
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("token_not_printable");
    }
    if platform == PushPlatform::Apns && !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("token_not_hex");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HandleError {
    #[error("no handle key is configured")]
    NoKeys,
    #[error("two handle keys have the id {0}")]
    DuplicateId(u8),
    #[error("the system's random number generator failed")]
    Random,
    #[error("refused token: {0}")]
    BadToken(&'static str),
    #[error("the handle would be longer than {MAX_HANDLE_LEN} characters")]
    TooLong,
    #[error("encryption failed")]
    Seal,
}

/// Why a handle didn't open. Each is a distinct internal error; the HTTP
/// answer for all but [`OpenError::Expired`] is the same `400 bad_request`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    #[error("not a handle")]
    Malformed,
    #[error("sealed under a key this relay doesn't have")]
    UnknownKey,
    #[error("the handle didn't decrypt")]
    Aead,
    #[error("the handle's body is not valid")]
    BadBody,
    #[error("the handle has expired")]
    Expired,
}

impl OpenError {
    /// A short code for the log.
    pub fn code(self) -> &'static str {
        match self {
            OpenError::Malformed => "handle_malformed",
            OpenError::UnknownKey => "handle_unknown_key",
            OpenError::Aead => "handle_aead",
            OpenError::BadBody => "handle_bad_body",
            OpenError::Expired => "handle_expired",
        }
    }
}

/// The relay's handle keys. The first one seals.
pub struct HandleKeys {
    keys: Vec<HandleKey>,
    rng: SystemRandom,
}

impl std::fmt::Debug for HandleKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.keys.iter().map(|k| k.id))
            .finish()
    }
}

impl HandleKeys {
    pub fn new(keys: Vec<HandleKey>) -> Result<Self, HandleError> {
        if keys.is_empty() {
            return Err(HandleError::NoKeys);
        }
        for (i, k) in keys.iter().enumerate() {
            if keys[..i].iter().any(|o| o.id == k.id) {
                return Err(HandleError::DuplicateId(k.id));
            }
        }
        Ok(HandleKeys {
            keys,
            rng: SystemRandom::new(),
        })
    }

    /// The id of the key that seals.
    pub fn sealing_id(&self) -> Option<u8> {
        self.keys.first().map(|k| k.id)
    }

    /// Seal `body` under the first key.
    pub fn seal(&self, body: &HandleBody) -> Result<String, HandleError> {
        check_token(body.platform, &body.token).map_err(HandleError::BadToken)?;
        let json = Zeroizing::new(serde_json::to_vec(body).map_err(|_| HandleError::Seal)?);
        self.seal_bytes(&json)
    }

    fn seal_bytes(&self, json: &[u8]) -> Result<String, HandleError> {
        let key = self.keys.first().ok_or(HandleError::NoKeys)?;
        let mut nonce = [0u8; NONCE_LEN];
        self.rng.fill(&mut nonce).map_err(|_| HandleError::Random)?;
        let sealed = key
            .cipher()
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: json,
                    aad: HANDLE_AAD,
                },
            )
            .map_err(|_| HandleError::Seal)?;
        let mut raw = Vec::with_capacity(1 + NONCE_LEN + sealed.len());
        raw.push(key.id);
        raw.extend_from_slice(&nonce);
        raw.extend_from_slice(&sealed);
        let handle = format!("{HANDLE_PREFIX}{}", URL_SAFE_NO_PAD.encode(&raw));
        if handle.len() > MAX_HANDLE_LEN {
            return Err(HandleError::TooLong);
        }
        Ok(handle)
    }

    /// Open a handle without looking at its age. Use [`HandleKeys::open_fresh`]
    /// unless something has to happen between opening and the age check.
    pub fn open(&self, handle: &str) -> Result<HandleBody, OpenError> {
        if !is_handle_shaped(handle) {
            return Err(OpenError::Malformed);
        }
        let rest = handle
            .strip_prefix(HANDLE_PREFIX)
            .ok_or(OpenError::Malformed)?;
        let raw = URL_SAFE_NO_PAD
            .decode(rest)
            .map_err(|_| OpenError::Malformed)?;
        if raw.len() < OVERHEAD {
            return Err(OpenError::Malformed);
        }
        let (id, rest) = raw.split_at(1);
        let (nonce, sealed) = rest.split_at(NONCE_LEN);
        let key = self
            .keys
            .iter()
            .find(|k| k.id == id[0])
            .ok_or(OpenError::UnknownKey)?;
        let json = Zeroizing::new(
            key.cipher()
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: sealed,
                        aad: HANDLE_AAD,
                    },
                )
                .map_err(|_| OpenError::Aead)?,
        );
        let body: HandleBody = serde_json::from_slice(&json).map_err(|_| OpenError::BadBody)?;
        check_token(body.platform, &body.token).map_err(|_| OpenError::BadBody)?;
        Ok(body)
    }

    /// Open a handle that has not expired at `now_ms`.
    pub fn open_fresh(&self, handle: &str, now_ms: i64) -> Result<HandleBody, OpenError> {
        let body = self.open(handle)?;
        if body.is_expired(now_ms) {
            return Err(OpenError::Expired);
        }
        Ok(body)
    }

    /// Seal any bytes as a handle body, unchecked, so tests can make
    /// handles whose body the relay would never write.
    #[doc(hidden)]
    pub fn seal_unchecked_for_tests(&self, json: &[u8]) -> Result<String, HandleError> {
        self.seal_bytes(json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(ids: &[(u8, u8)]) -> HandleKeys {
        HandleKeys::new(
            ids.iter()
                .map(|&(id, fill)| HandleKey::new(id, [fill; 32]))
                .collect(),
        )
        .unwrap()
    }

    fn body(token: &str) -> HandleBody {
        HandleBody {
            platform: PushPlatform::Fcm,
            environment: PushEnvironment::Production,
            token: token.into(),
            instance_key: SignPublicKey([9; 32]),
            issued_at_ms: 1_000,
        }
    }

    #[test]
    fn round_trip() {
        let k = keys(&[(1, 1)]);
        let b = body("fcm:token-1");
        let h = k.seal(&b).unwrap();
        assert!(h.starts_with(HANDLE_PREFIX));
        assert!(is_handle_shaped(&h));
        assert_eq!(k.open(&h).unwrap(), b);
        // A fresh nonce each time.
        assert_ne!(k.seal(&b).unwrap(), h);
        // The token is not in the handle in any form.
        assert!(!h.contains("token-1"));
    }

    #[test]
    fn tampering_is_refused() {
        let k = keys(&[(1, 1)]);
        let h = k.seal(&body("abc")).unwrap();
        let raw = URL_SAFE_NO_PAD.decode(&h[HANDLE_PREFIX.len()..]).unwrap();
        // Every byte after the key id: nonce, ciphertext, tag.
        for i in 1..raw.len() {
            let mut bad = raw.clone();
            bad[i] ^= 0x01;
            let bad = format!("{HANDLE_PREFIX}{}", URL_SAFE_NO_PAD.encode(&bad));
            assert_eq!(k.open(&bad), Err(OpenError::Aead), "byte {i}");
        }
        // Cut short.
        let short = format!(
            "{HANDLE_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(&raw[..OVERHEAD - 1])
        );
        assert_eq!(k.open(&short), Err(OpenError::Malformed));
        let truncated = format!(
            "{HANDLE_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(&raw[..raw.len() - 1])
        );
        assert_eq!(k.open(&truncated), Err(OpenError::Aead));
        for bad in ["", "fph1.", "fph2.AAAA", "fph1.a+b", "fph1.A"] {
            assert_eq!(k.open(bad), Err(OpenError::Malformed), "{bad:?}");
        }
    }

    #[test]
    fn the_aad_is_bound() {
        let k = keys(&[(1, 1)]);
        let key = HandleKey::new(1, [1; 32]);
        let json = serde_json::to_vec(&body("abc")).unwrap();
        let nonce = [3u8; NONCE_LEN];
        let sealed = key
            .cipher()
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &json,
                    aad: b"something else",
                },
            )
            .unwrap();
        let mut raw = vec![1u8];
        raw.extend_from_slice(&nonce);
        raw.extend_from_slice(&sealed);
        let h = format!("{HANDLE_PREFIX}{}", URL_SAFE_NO_PAD.encode(&raw));
        assert_eq!(k.open(&h), Err(OpenError::Aead));
    }

    #[test]
    fn wrong_key() {
        let a = keys(&[(1, 1)]);
        let same_id_other_key = keys(&[(1, 2)]);
        let other_id = keys(&[(2, 1)]);
        let h = a.seal(&body("abc")).unwrap();
        assert_eq!(same_id_other_key.open(&h), Err(OpenError::Aead));
        assert_eq!(other_id.open(&h), Err(OpenError::UnknownKey));
    }

    #[test]
    fn key_rotation() {
        let old = keys(&[(1, 1)]);
        let old_handle = old.seal(&body("abc")).unwrap();
        // The new key goes first; the old one stays in the list.
        let rotated = keys(&[(2, 2), (1, 1)]);
        assert_eq!(rotated.sealing_id(), Some(2));
        assert_eq!(rotated.open(&old_handle).unwrap(), body("abc"));
        let new_handle = rotated.seal(&body("abc")).unwrap();
        let raw = URL_SAFE_NO_PAD
            .decode(&new_handle[HANDLE_PREFIX.len()..])
            .unwrap();
        assert_eq!(raw[0], 2);
        assert_eq!(old.open(&new_handle), Err(OpenError::UnknownKey));
        // Once the old key is dropped, its handles stop opening.
        let only_new = keys(&[(2, 2)]);
        assert_eq!(only_new.open(&old_handle), Err(OpenError::UnknownKey));
        assert!(only_new.open(&new_handle).is_ok());
    }

    #[test]
    fn key_list_rules() {
        assert_eq!(HandleKeys::new(vec![]).unwrap_err(), HandleError::NoKeys);
        assert_eq!(
            HandleKeys::new(vec![HandleKey::new(4, [1; 32]), HandleKey::new(4, [2; 32])])
                .unwrap_err(),
            HandleError::DuplicateId(4)
        );
    }

    #[test]
    fn expiry_boundary() {
        let k = keys(&[(1, 1)]);
        let b = body("abc");
        let h = k.seal(&b).unwrap();
        let expires = b.issued_at_ms + HANDLE_TTL_MS;
        assert_eq!(b.expires_at_ms(), expires);
        assert!(k.open_fresh(&h, expires - 1).is_ok());
        assert_eq!(k.open_fresh(&h, expires), Err(OpenError::Expired));
        assert_eq!(k.open_fresh(&h, i64::MAX), Err(OpenError::Expired));
        // open() alone ignores age.
        assert!(k.open(&h).is_ok());
    }

    #[test]
    fn token_rules() {
        let k = keys(&[(1, 1)]);
        let too_long = "a".repeat(MAX_TOKEN_LEN + 1);
        assert_eq!(
            k.seal(&body(&too_long)),
            Err(HandleError::BadToken("token_too_long"))
        );
        assert_eq!(k.seal(&body("")), Err(HandleError::BadToken("token_empty")));
        assert_eq!(
            k.seal(&body("a b")),
            Err(HandleError::BadToken("token_not_printable"))
        );
        assert_eq!(
            k.seal(&body("é")),
            Err(HandleError::BadToken("token_not_printable"))
        );
        let mut apns = body("zz");
        apns.platform = PushPlatform::Apns;
        assert_eq!(k.seal(&apns), Err(HandleError::BadToken("token_not_hex")));
        apns.token = "00fcAB".into();
        assert!(k.seal(&apns).is_ok());
    }

    #[test]
    fn the_longest_token_fits() {
        // The worst case for length: every character escaped in the JSON.
        let k = keys(&[(1, 1)]);
        let worst = "\"".repeat(MAX_TOKEN_LEN);
        let h = k.seal(&body(&worst)).unwrap();
        assert!(h.len() <= MAX_HANDLE_LEN, "{}", h.len());
        assert_eq!(k.open(&h).unwrap().token, worst);
    }

    #[test]
    fn a_body_the_relay_never_writes_is_refused() {
        let k = keys(&[(1, 1)]);
        let h = k.seal_unchecked_for_tests(b"not json").unwrap();
        assert_eq!(k.open(&h), Err(OpenError::BadBody));
        let mut j = serde_json::to_value(body("abc")).unwrap();
        j["extra"] = 1.into();
        let h = k
            .seal_unchecked_for_tests(&serde_json::to_vec(&j).unwrap())
            .unwrap();
        assert_eq!(k.open(&h), Err(OpenError::BadBody));
        let mut j = serde_json::to_value(body("abc")).unwrap();
        j["token"] = "a b".into();
        let h = k
            .seal_unchecked_for_tests(&serde_json::to_vec(&j).unwrap())
            .unwrap();
        assert_eq!(k.open(&h), Err(OpenError::BadBody));
    }

    #[test]
    fn debug_hides_secrets() {
        let k = HandleKey::new(1, [0xAB; 32]);
        let s = format!("{k:?}");
        assert!(!s.contains("171") && !s.to_lowercase().contains("ab, "));
        assert!(s.contains("redacted"));
        let b = body("SECRETTOKEN");
        assert!(!format!("{b:?}").contains("SECRET"));
        let ks = keys(&[(1, 0xAB)]);
        assert_eq!(format!("{ks:?}"), "[1]");
    }

    #[test]
    fn generated_keys_load() {
        let text = HandleKey::generate_b64().unwrap();
        let k = HandleKey::from_b64(3, &text).unwrap();
        assert_eq!(k.id(), 3);
        assert!(HandleKey::from_b64(3, "short").is_none());
        assert_ne!(*HandleKey::generate_b64().unwrap(), *text);
    }
}
