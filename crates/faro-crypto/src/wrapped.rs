//! Wrapped copies of an account seed (PROTOCOL.md §15.3, §15.9): what the
//! instance stores as `wrapped_keys`, opaque to it.
//!
//! ```json
//! { "v": 2,
//!   "recovery":   WrappedSecret,
//!   "passphrase": WrappedSecret,
//!   "passkeys":   [ PasskeyCopy ] }
//! ```
//!
//! Each [`WrappedSecret`] is §4.3's, unchanged, holding the 32-byte seed.
//! `recovery` is always there; `passphrase` and `passkeys` are optional.
//! After opening any copy the client checks the seed against the stored
//! public keys ([`AccountKeys::open`]), which the `open_with_*` helpers do.

use crate::passphrase::normalize_recovery_code;
use crate::{
    passphrase_bytes, unwrap_secret, wrap_secret, AccountKeys, AccountSeed, CryptoError, KdfParams,
    WrappedSecret,
};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use faro_proto::api::MAX_WRAPPED_KEYS_BYTES;
use faro_proto::encoding::{b64, Canonical};
use faro_proto::keys::AccountPublicKeys;
use faro_proto::{InstanceId, Nonce24, UserId};
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

/// `wrapped_keys.v`.
pub const WRAPPED_KEYS_VERSION: u16 = 2;
/// Most passkey copies one account keeps.
pub const MAX_PASSKEY_COPIES: usize = 8;
/// Longest passkey copy label, in characters (Unicode scalar values).
pub const MAX_PASSKEY_LABEL_CHARS: usize = 64;
/// Longest WebAuthn credential id (WebAuthn Level 3 §4: at most 1023 bytes).
pub const MAX_CREDENTIAL_ID_BYTES: usize = 1023;
/// The `BLAKE3-derive-key` context that turns a PRF output into a passkey
/// copy's key.
pub const PASSKEY_COPY_KEY_CONTEXT: &str = "faro passkey copy v1";
const TAG_PASSKEY_COPY: &str = "faro/passkey-copy/v1";
/// A passkey copy's ciphertext: the 32-byte seed and a 16-byte tag.
const PASSKEY_CIPHERTEXT_LEN: usize = AccountSeed::LEN + 16;

/// An account's `wrapped_keys`: its seed, locked once for each way of
/// opening it. Readers ignore fields they don't know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedKeys {
    /// [`WRAPPED_KEYS_VERSION`].
    pub v: u16,
    /// The seed under the recovery code, in its canonical form. Always
    /// there: a document without it doesn't parse.
    pub recovery: WrappedSecret,
    /// The seed under the passphrase (its NFC form, [`passphrase_bytes`]).
    /// Left out only where the person has another copy they can open on
    /// that device: Faro Ally's device copy or a passkey copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<WrappedSecret>,
    /// At most [`MAX_PASSKEY_COPIES`]. Left out when empty; `null` reads as
    /// empty.
    #[serde(
        default,
        deserialize_with = "null_as_empty",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub passkeys: Vec<PasskeyCopy>,
}

fn null_as_empty<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<PasskeyCopy>, D::Error> {
    Ok(Option::<Vec<PasskeyCopy>>::deserialize(d)?.unwrap_or_default())
}

impl WrappedKeys {
    /// Wrap `seed` under a recovery code, which must be in its canonical
    /// form (as [`crate::generate_recovery_code`] makes it), and under a
    /// passphrase if there is one. Each copy has its own salt and nonce.
    pub fn wrap(
        seed: &AccountSeed,
        recovery_code: &str,
        passphrase: Option<&str>,
        params: KdfParams,
    ) -> Result<Self, CryptoError> {
        match normalize_recovery_code(recovery_code) {
            Some(c) if c.as_str() == recovery_code => {}
            _ => {
                return Err(CryptoError::Invalid(
                    "a recovery code is wrapped in its canonical form".into(),
                ))
            }
        }
        let recovery = wrap_secret(seed.as_bytes(), recovery_code.as_bytes(), params)?;
        let passphrase = passphrase
            .map(|p| wrap_secret(seed.as_bytes(), &passphrase_bytes(p), params))
            .transpose()?;
        Ok(WrappedKeys {
            v: WRAPPED_KEYS_VERSION,
            recovery,
            passphrase,
            passkeys: Vec::new(),
        })
    }

    /// The rules a reader checks before opening anything: the version, and
    /// at most [`MAX_PASSKEY_COPIES`] well-formed passkey copies.
    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.v != WRAPPED_KEYS_VERSION {
            return Err(CryptoError::Unsupported(format!(
                "wrapped keys v{}",
                self.v
            )));
        }
        if self.passkeys.len() > MAX_PASSKEY_COPIES {
            return Err(CryptoError::Invalid(format!(
                "more than {MAX_PASSKEY_COPIES} passkey copies"
            )));
        }
        self.passkeys.iter().try_for_each(PasskeyCopy::validate)
    }

    /// Read `wrapped_keys` from its JSON text: at most
    /// [`MAX_WRAPPED_KEYS_BYTES`], then parsed, then [`Self::validate`]d.
    /// A client checks the exact text it is about to sign into a
    /// `KeyRewrap` this way, and opens its copies from what this returns.
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        if text.len() > MAX_WRAPPED_KEYS_BYTES {
            return Err(CryptoError::Invalid("wrapped keys too large".into()));
        }
        let w: Self = serde_json::from_str(text)
            .map_err(|e| CryptoError::Invalid(format!("wrapped keys: {e}")))?;
        w.validate()?;
        Ok(w)
    }

    /// The JSON text to upload (and sign, in a `KeyRewrap`).
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("wrapped keys serialize")
    }

    /// Open the recovery copy with a typed recovery code (normalized as in
    /// PROTOCOL.md §4.3) and check the seed against the stored keys.
    pub fn open_with_recovery_code(
        &self,
        typed: &str,
        instance: &InstanceId,
        account: &UserId,
        stored: &AccountPublicKeys,
    ) -> Result<AccountKeys, CryptoError> {
        self.validate()?;
        let code = normalize_recovery_code(typed)
            .ok_or_else(|| CryptoError::Invalid("not a recovery code".into()))?;
        let seed = unwrap_secret(&self.recovery, code.as_bytes())?;
        AccountKeys::open(AccountSeed::from_slice(&seed)?, instance, account, stored)
    }

    /// Open the passphrase copy with a typed passphrase (under its NFC
    /// form) and check the seed against the stored keys. There is no
    /// as-typed fallback: no version 2 copy was wrapped before the NFC rule.
    pub fn open_with_passphrase(
        &self,
        passphrase: &str,
        instance: &InstanceId,
        account: &UserId,
        stored: &AccountPublicKeys,
    ) -> Result<AccountKeys, CryptoError> {
        self.validate()?;
        let w = self
            .passphrase
            .as_ref()
            .ok_or_else(|| CryptoError::Invalid("these keys have no passphrase copy".into()))?;
        let seed = unwrap_secret(w, &passphrase_bytes(passphrase))?;
        AccountKeys::open(AccountSeed::from_slice(&seed)?, instance, account, stored)
    }

    /// The passkey copy for the credential an authenticator answered with.
    pub fn passkey(&self, credential_id: &[u8]) -> Option<&PasskeyCopy> {
        self.passkeys
            .iter()
            .find(|p| p.credential_id == credential_id)
    }
}

/// A copy of the seed under a passkey's PRF output (PROTOCOL.md §15.9).
///
/// The browser makes the WebAuthn requests; this is the reference for what
/// it does with the 32-byte `prf.results.first` (`out`):
/// `key = BLAKE3-derive-key("faro passkey copy v1", out)` and
/// `ciphertext = XChaCha20-Poly1305(key, nonce, seed, aad)` with
/// [`passkey_copy_aad`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCopy {
    /// The WebAuthn credential id, 1 to [`MAX_CREDENTIAL_ID_BYTES`] bytes.
    #[serde(with = "b64")]
    pub credential_id: Vec<u8>,
    /// The PRF salt (`prf.evalByCredential[credential_id].first`), 32 bytes.
    #[serde(with = "b64")]
    pub prf_salt: Vec<u8>,
    pub nonce: Nonce24,
    #[serde(with = "b64")]
    pub ciphertext: Vec<u8>,
    /// What the person called it, at most [`MAX_PASSKEY_LABEL_CHARS`].
    pub label: String,
    pub added_at_ms: i64,
}

/// `Canonical("faro/passkey-copy/v1").str(instance_id).str(account_id)
/// .bytes(credential_id)`: a copy opens only for its instance, account and
/// credential.
pub fn passkey_copy_aad(instance: &InstanceId, account: &UserId, credential_id: &[u8]) -> Vec<u8> {
    Canonical::new(TAG_PASSKEY_COPY)
        .str(instance.as_str())
        .str(account.as_str())
        .bytes(credential_id)
        .finish()
}

fn passkey_cipher(prf_output: &[u8; 32]) -> Result<XChaCha20Poly1305, CryptoError> {
    let key = Zeroizing::new(blake3::derive_key(PASSKEY_COPY_KEY_CONTEXT, prf_output));
    XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| CryptoError::Encrypt)
}

impl PasskeyCopy {
    /// Lengths and the label, before any key work.
    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.credential_id.is_empty() || self.credential_id.len() > MAX_CREDENTIAL_ID_BYTES {
            return Err(CryptoError::Invalid("passkey credential id length".into()));
        }
        if self.prf_salt.len() != 32 {
            return Err(CryptoError::Invalid("a PRF salt is 32 bytes".into()));
        }
        if self.ciphertext.len() != PASSKEY_CIPHERTEXT_LEN {
            return Err(CryptoError::Invalid("passkey copy length".into()));
        }
        if self.label.chars().count() > MAX_PASSKEY_LABEL_CHARS {
            return Err(CryptoError::Invalid("passkey copy label too long".into()));
        }
        Ok(())
    }

    /// Lock `seed` under a PRF output, with a random nonce. `prf_salt` is
    /// the salt the PRF output was asked for with.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        seed: &AccountSeed,
        prf_output: &[u8; 32],
        instance: &InstanceId,
        account: &UserId,
        credential_id: Vec<u8>,
        prf_salt: [u8; 32],
        label: String,
        added_at_ms: i64,
    ) -> Result<Self, CryptoError> {
        let mut copy = PasskeyCopy {
            credential_id,
            prf_salt: prf_salt.to_vec(),
            nonce: Nonce24(crate::random_bytes::<24>()),
            ciphertext: vec![0; PASSKEY_CIPHERTEXT_LEN],
            label,
            added_at_ms,
        };
        copy.validate()?;
        copy.ciphertext = passkey_cipher(prf_output)?
            .encrypt(
                XNonce::from_slice(copy.nonce.as_bytes()),
                Payload {
                    msg: seed.as_bytes(),
                    aad: &passkey_copy_aad(instance, account, &copy.credential_id),
                },
            )
            .map_err(|_| CryptoError::Encrypt)?;
        Ok(copy)
    }

    /// Open the copy with the PRF output its credential gave. The seed is
    /// not yet checked: [`Self::open_checked`] does that.
    pub fn open(
        &self,
        prf_output: &[u8; 32],
        instance: &InstanceId,
        account: &UserId,
    ) -> Result<AccountSeed, CryptoError> {
        self.validate()?;
        let seed = passkey_cipher(prf_output)?
            .decrypt(
                XNonce::from_slice(self.nonce.as_bytes()),
                Payload {
                    msg: &self.ciphertext,
                    aad: &passkey_copy_aad(instance, account, &self.credential_id),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::Decrypt)?;
        AccountSeed::from_slice(&seed)
    }

    /// [`Self::open`], then check the seed against the stored keys.
    pub fn open_checked(
        &self,
        prf_output: &[u8; 32],
        instance: &InstanceId,
        account: &UserId,
        stored: &AccountPublicKeys,
    ) -> Result<AccountKeys, CryptoError> {
        let seed = self.open(prf_output, instance, account)?;
        AccountKeys::open(seed, instance, account, stored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generate_recovery_code;

    fn inst() -> InstanceId {
        InstanceId::new("inst_a")
    }

    fn me() -> UserId {
        UserId::new("usr_a")
    }

    fn cheap() -> KdfParams {
        KdfParams::insecure_for_tests()
    }

    struct Setup {
        keys: AccountKeys,
        stored: AccountPublicKeys,
        code: Zeroizing<String>,
    }

    fn setup() -> Setup {
        let keys = AccountKeys::generate();
        let stored = keys.public_keys(inst(), me(), 1);
        Setup {
            keys,
            stored,
            code: generate_recovery_code(),
        }
    }

    #[test]
    fn both_copies_open_to_the_stored_keys() {
        let s = setup();
        let w = WrappedKeys::wrap(s.keys.seed(), &s.code, Some("cafe\u{301}"), cheap()).unwrap();
        let text = w.to_json();
        let back = WrappedKeys::parse(&text).unwrap();
        assert_eq!(back, w);
        let typed = s.code.to_lowercase().replace('-', " ");
        let k = back
            .open_with_recovery_code(&typed, &inst(), &me(), &s.stored)
            .unwrap();
        assert_eq!(k.seed().as_bytes(), s.keys.seed().as_bytes());
        // The passphrase opens in either Unicode form.
        for p in ["cafe\u{301}", "caf\u{e9}"] {
            let k = back
                .open_with_passphrase(p, &inst(), &me(), &s.stored)
                .unwrap();
            assert_eq!(k.sign_pubkey(), s.keys.sign_pubkey());
        }
        assert_eq!(
            back.open_with_passphrase("wrong", &inst(), &me(), &s.stored)
                .unwrap_err(),
            CryptoError::Decrypt
        );
        let other = generate_recovery_code();
        assert_eq!(
            back.open_with_recovery_code(&other, &inst(), &me(), &s.stored)
                .unwrap_err(),
            CryptoError::Decrypt
        );
        assert!(matches!(
            back.open_with_recovery_code("not a code", &inst(), &me(), &s.stored),
            Err(CryptoError::Invalid(_))
        ));
        // Both copies are the plain WrappedSecret of §4.3.
        assert_eq!(
            &**unwrap_secret(&w.recovery, s.code.as_bytes()).unwrap(),
            s.keys.seed().as_bytes()
        );
    }

    #[test]
    fn a_copy_of_other_keys_is_refused() {
        // An instance that swaps in a copy of its own seed (with the right
        // code, which it can't know, or not) can't substitute other keys.
        let s = setup();
        let theirs = AccountSeed::generate();
        let w = WrappedKeys::wrap(&theirs, &s.code, Some("pw"), cheap()).unwrap();
        assert_eq!(
            w.open_with_recovery_code(&s.code, &inst(), &me(), &s.stored)
                .unwrap_err(),
            CryptoError::KeyMismatch
        );
        assert_eq!(
            w.open_with_passphrase("pw", &inst(), &me(), &s.stored)
                .unwrap_err(),
            CryptoError::KeyMismatch
        );
        // A copy holding something other than 32 bytes.
        let mut short = w.clone();
        short.recovery = wrap_secret(&[1; 31], s.code.as_bytes(), cheap()).unwrap();
        assert!(matches!(
            short.open_with_recovery_code(&s.code, &inst(), &me(), &s.stored),
            Err(CryptoError::Invalid(_))
        ));
    }

    #[test]
    fn shape_rules() {
        let s = setup();
        let w = WrappedKeys::wrap(s.keys.seed(), &s.code, None, cheap()).unwrap();
        let v = serde_json::to_value(&w).unwrap();
        assert_eq!(v["v"], 2);
        assert!(v.get("passphrase").is_none() && v.get("passkeys").is_none());
        assert!(matches!(
            w.open_with_passphrase("x", &inst(), &me(), &s.stored),
            Err(CryptoError::Invalid(_))
        ));

        // Unknown fields are ignored, and null reads as absent.
        let mut extra = v.clone();
        extra["future"] = serde_json::json!({"x": 1});
        extra["passphrase"] = serde_json::Value::Null;
        extra["passkeys"] = serde_json::Value::Null;
        assert_eq!(WrappedKeys::parse(&extra.to_string()).unwrap(), w);
        // `recovery` is required.
        let mut none = v.clone();
        none.as_object_mut().unwrap().remove("recovery");
        assert!(WrappedKeys::parse(&none.to_string()).is_err());
        // Another version.
        let mut v1 = v.clone();
        v1["v"] = 1.into();
        assert!(matches!(
            WrappedKeys::parse(&v1.to_string()),
            Err(CryptoError::Unsupported(_))
        ));
        assert!(matches!(
            WrappedKeys::parse("[]"),
            Err(CryptoError::Invalid(_))
        ));
        // Too large to read.
        let mut big = v.clone();
        big["pad"] = "x".repeat(MAX_WRAPPED_KEYS_BYTES).into();
        assert!(matches!(
            WrappedKeys::parse(&big.to_string()),
            Err(CryptoError::Invalid(_))
        ));
        // A recovery code is wrapped only in its canonical form.
        assert!(matches!(
            WrappedKeys::wrap(s.keys.seed(), &s.code.to_lowercase(), None, cheap()),
            Err(CryptoError::Invalid(_))
        ));
        assert!(WrappedKeys::wrap(s.keys.seed(), "ABCD", None, cheap()).is_err());
    }

    fn passkey(s: &Setup, out: &[u8; 32], id: u8) -> PasskeyCopy {
        PasskeyCopy::seal(
            s.keys.seed(),
            out,
            &inst(),
            &me(),
            vec![id; 16],
            [id; 32],
            format!("Key {id}"),
            5,
        )
        .unwrap()
    }

    #[test]
    fn passkey_copies_open_only_for_their_output_and_context() {
        let s = setup();
        let out = [0x42; 32];
        let copy = passkey(&s, &out, 1);
        assert_eq!(copy.ciphertext.len(), 48);
        let k = copy.open_checked(&out, &inst(), &me(), &s.stored).unwrap();
        assert_eq!(k.seed().as_bytes(), s.keys.seed().as_bytes());
        // The construction, by hand.
        let key = blake3::derive_key("faro passkey copy v1", &out);
        let aad = Canonical::new("faro/passkey-copy/v1")
            .str("inst_a")
            .str("usr_a")
            .bytes(&[1; 16])
            .finish();
        assert_eq!(passkey_copy_aad(&inst(), &me(), &[1; 16]), aad);
        let seed = XChaCha20Poly1305::new_from_slice(&key)
            .unwrap()
            .decrypt(
                XNonce::from_slice(copy.nonce.as_bytes()),
                Payload {
                    msg: &copy.ciphertext,
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(seed, s.keys.seed().as_bytes());

        assert_eq!(
            copy.open(&[0x43; 32], &inst(), &me()).unwrap_err(),
            CryptoError::Decrypt
        );
        assert_eq!(
            copy.open(&out, &InstanceId::new("inst_b"), &me())
                .unwrap_err(),
            CryptoError::Decrypt
        );
        assert_eq!(
            copy.open(&out, &inst(), &UserId::new("usr_b")).unwrap_err(),
            CryptoError::Decrypt
        );
        // Moved to another credential.
        let mut moved = copy.clone();
        moved.credential_id = vec![2; 16];
        assert_eq!(
            moved.open(&out, &inst(), &me()).unwrap_err(),
            CryptoError::Decrypt
        );
        let mut tampered = copy.clone();
        tampered.ciphertext[0] ^= 1;
        assert_eq!(
            tampered.open(&out, &inst(), &me()).unwrap_err(),
            CryptoError::Decrypt
        );
        // A copy of another seed fails the check against the stored keys.
        let other = setup();
        let theirs = passkey(&other, &out, 1);
        assert_eq!(
            theirs
                .open_checked(&out, &inst(), &me(), &s.stored)
                .unwrap_err(),
            CryptoError::KeyMismatch
        );
    }

    #[test]
    fn passkey_copy_rules() {
        let s = setup();
        let out = [1; 32];
        let good = passkey(&s, &out, 1);
        assert_eq!(good.validate(), Ok(()));
        let bad = [
            PasskeyCopy {
                credential_id: vec![],
                ..good.clone()
            },
            PasskeyCopy {
                credential_id: vec![1; MAX_CREDENTIAL_ID_BYTES + 1],
                ..good.clone()
            },
            PasskeyCopy {
                prf_salt: vec![1; 31],
                ..good.clone()
            },
            PasskeyCopy {
                ciphertext: vec![1; 47],
                ..good.clone()
            },
            PasskeyCopy {
                label: "é".repeat(MAX_PASSKEY_LABEL_CHARS + 1),
                ..good.clone()
            },
        ];
        for b in &bad {
            assert!(
                matches!(b.validate(), Err(CryptoError::Invalid(_))),
                "{b:?}"
            );
            assert!(b.open(&out, &inst(), &me()).is_err());
        }
        let longest = PasskeyCopy {
            label: "é".repeat(MAX_PASSKEY_LABEL_CHARS),
            credential_id: vec![1; MAX_CREDENTIAL_ID_BYTES],
            ..good.clone()
        };
        assert_eq!(longest.validate(), Ok(()));
        assert!(PasskeyCopy::seal(
            s.keys.seed(),
            &out,
            &inst(),
            &me(),
            vec![],
            [0; 32],
            String::new(),
            0
        )
        .is_err());

        // In wrapped keys: at most eight, each checked, found by credential.
        let mut w = WrappedKeys::wrap(s.keys.seed(), &s.code, None, cheap()).unwrap();
        w.passkeys = (1..=8).map(|i| passkey(&s, &out, i)).collect();
        let back = WrappedKeys::parse(&w.to_json()).unwrap();
        assert_eq!(back.passkey(&[3; 16]), Some(&w.passkeys[2]));
        assert_eq!(back.passkey(&[9; 16]), None);
        let v = serde_json::to_value(&back).unwrap();
        assert_eq!(v["passkeys"][0]["label"], "Key 1");
        for f in [
            "credential_id",
            "prf_salt",
            "nonce",
            "ciphertext",
            "label",
            "added_at_ms",
        ] {
            assert!(v["passkeys"][0].get(f).is_some(), "{f}");
        }
        w.passkeys.push(passkey(&s, &out, 9));
        assert!(matches!(
            WrappedKeys::parse(&w.to_json()),
            Err(CryptoError::Invalid(_))
        ));
        w.passkeys.truncate(1);
        w.passkeys[0].prf_salt = vec![];
        assert!(WrappedKeys::parse(&w.to_json()).is_err());
    }
}
