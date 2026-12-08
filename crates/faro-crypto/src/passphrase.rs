//! Passphrase and recovery-code wrapping of secrets (PROTOCOL.md §4.3).
//!
//! An account's seed is wrapped in the client under the recovery code and,
//! optionally, a passphrase, and uploaded as `wrapped_keys`
//! ([`crate::WrappedKeys`], §15.3), so the person can unlock it on several
//! devices. Each copy is a [`WrappedSecret`], which the server stores
//! opaquely.
//!
//! Argon2id with `p = 1` matches libsodium's `crypto_pwhash_ALG_ARGON2ID13`,
//! so the browser (the web app's port, `web/src/lib/crypto/passphrase.ts`)
//! and Rust derive identical keys.
//!
//! [`wrap_secret`] and [`unwrap_secret`] take the passphrase as bytes. A
//! passphrase a person typed is wrapped under its UTF-8 in Unicode NFC
//! ([`passphrase_bytes`]), so the same text typed on another platform,
//! which may send it decomposed, still opens it (PROTOCOL.md §4.3).
//! [`unwrap_with_passphrase`] also tries the text exactly as given, for
//! copies wrapped before that rule.

use crate::CryptoError;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use faro_proto::encoding::b64;
use serde::{Deserialize, Serialize};
use unicode_normalization::{is_nfc, UnicodeNormalization};
use zeroize::Zeroizing;

const WRAP_AAD: &[u8] = b"faro/wrapped-secret/v1";

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_cost_kib: u32,
    /// Iterations.
    pub t_cost: u32,
    /// Lanes. Must be 1 for libsodium compatibility.
    pub p_cost: u32,
}

impl Default for KdfParams {
    /// 64 MiB, 3 passes — libsodium's `MODERATE`-ish and usable in a browser.
    fn default() -> Self {
        KdfParams {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl KdfParams {
    /// Cheap parameters for unit tests only.
    pub fn insecure_for_tests() -> Self {
        KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        }
    }

    /// Reject parameters that libsodium cannot reproduce (`p != 1`) or that
    /// are absurd, so a malformed or hostile blob cannot make the client burn
    /// unbounded memory/CPU.
    fn validate(&self) -> Result<(), CryptoError> {
        if self.p_cost != 1 {
            return Err(CryptoError::Unsupported("argon2id p_cost must be 1".into()));
        }
        if self.m_cost_kib < 8
            || self.m_cost_kib > 4 * 1024 * 1024
            || self.t_cost == 0
            || self.t_cost > 64
        {
            return Err(CryptoError::Unsupported(
                "argon2id parameters out of range".into(),
            ));
        }
        Ok(())
    }
}

/// A secret encrypted under a passphrase-derived key. JSON-serializable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedSecret {
    pub v: u16,
    /// Always `"argon2id13"`.
    pub kdf: String,
    pub params: KdfParams,
    #[serde(with = "b64")]
    pub salt: Vec<u8>,
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "b64")]
    pub ciphertext: Vec<u8>,
}

fn derive(
    passphrase: &[u8],
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    params.validate()?;
    let p = argon2::Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| CryptoError::Kdf)?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p);
    let mut out = Zeroizing::new([0u8; 32]);
    a.hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|_| CryptoError::Kdf)?;
    Ok(out)
}

/// Wrap `secret` under `passphrase`.
pub fn wrap_secret(
    secret: &[u8],
    passphrase: &[u8],
    params: KdfParams,
) -> Result<WrappedSecret, CryptoError> {
    // libsodium's crypto_pwhash salt is 16 bytes.
    let salt = crate::random_bytes::<16>();
    let nonce = crate::random_bytes::<24>();
    let key = derive(passphrase, &salt, params)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| CryptoError::Encrypt)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: secret,
                aad: WRAP_AAD,
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;
    Ok(WrappedSecret {
        v: 1,
        kdf: "argon2id13".into(),
        params,
        salt: salt.to_vec(),
        nonce: nonce.to_vec(),
        ciphertext,
    })
}

/// Unwrap a [`WrappedSecret`]. Wrong passphrase and corrupted data are
/// indistinguishable (`CryptoError::Decrypt`).
pub fn unwrap_secret(
    w: &WrappedSecret,
    passphrase: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if w.v != 1 || w.kdf != "argon2id13" {
        return Err(CryptoError::Unsupported(format!(
            "wrapped secret v{} {}",
            w.v, w.kdf
        )));
    }
    if w.salt.len() != 16 || w.nonce.len() != 24 {
        return Err(CryptoError::Decrypt);
    }
    let key = derive(passphrase, &w.salt, w.params)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| CryptoError::Decrypt)?;
    cipher
        .decrypt(
            XNonce::from_slice(&w.nonce),
            Payload {
                msg: &w.ciphertext,
                aad: WRAP_AAD,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Decrypt)
}

/// The bytes a typed passphrase is wrapped under: its UTF-8 in Unicode NFC
/// (canonical composition, not NFKC: compatibility characters such as
/// full-width letters stay as typed). The web app's `passphraseBytes` does
/// the same; `tests/data/web-vectors.json` checks that the two agree.
pub fn passphrase_bytes(passphrase: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(passphrase.nfc().collect::<String>().into_bytes())
}

/// Unwrap with a typed passphrase: first its NFC form ([`passphrase_bytes`]),
/// then, if the text is not already NFC, its bytes exactly as given, which
/// is how a copy wrapped before normalization was made. The flag is true
/// when only the second opened it: the caller should wrap that copy again
/// (under the NFC form) so the passphrase also works when typed in NFC.
pub fn unwrap_with_passphrase(
    w: &WrappedSecret,
    passphrase: &str,
) -> Result<(Zeroizing<Vec<u8>>, bool), CryptoError> {
    match unwrap_secret(w, &passphrase_bytes(passphrase)) {
        Err(CryptoError::Decrypt) if !is_nfc(passphrase) => {
            unwrap_secret(w, passphrase.as_bytes()).map(|s| (s, true))
        }
        r => r.map(|s| (s, false)),
    }
}

use faro_proto::crockford::ALPHABET as CROCKFORD;

/// Generate a human-transcribable recovery code: 160 random bits as 32
/// Crockford-base32 characters in 8 groups of 4, e.g. `7K2M-…`.
pub fn generate_recovery_code() -> Zeroizing<String> {
    let bytes = Zeroizing::new(crate::random_bytes::<20>());
    let mut out = String::with_capacity(39);
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut n = 0;
    for &b in bytes.iter() {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            if n > 0 && n % 4 == 0 {
                out.push('-');
            }
            out.push(CROCKFORD[((acc >> bits) & 31) as usize] as char);
            n += 1;
        }
    }
    Zeroizing::new(out)
}

/// Whitespace as JavaScript's `\s` matches it (ECMAScript WhiteSpace and
/// LineTerminator), so a code is read here as the web app's
/// `normalizeRecoveryCode` reads it.
fn js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

/// A typed recovery code in its canonical form (PROTOCOL.md §4.3), or
/// `None` if it can't be one: upper case, spaces and dashes ignored, `I`
/// and `L` read as `1` and `O` as `0`, then 32 Crockford characters joined
/// in groups of 4 by `-`. The canonical form is what the code wraps under.
pub fn normalize_recovery_code(input: &str) -> Option<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(39));
    let mut n = 0;
    for c in input.chars().flat_map(char::to_uppercase) {
        let c = match c {
            c if c == '-' || js_space(c) => continue,
            'I' | 'L' => '1',
            'O' => '0',
            c => c,
        };
        if !c.is_ascii() || !CROCKFORD.contains(&(c as u8)) || n == 32 {
            return None;
        }
        if n > 0 && n % 4 == 0 {
            out.push('-');
        }
        out.push(c);
        n += 1;
    }
    (n == 32).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_unwrap() {
        let w = wrap_secret(
            b"0123456789abcdef0123456789abcdef",
            b"correct horse",
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
        let json = serde_json::to_string(&w).unwrap();
        let w2: WrappedSecret = serde_json::from_str(&json).unwrap();
        assert_eq!(
            &**unwrap_secret(&w2, b"correct horse").unwrap(),
            b"0123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            unwrap_secret(&w2, b"wrong").unwrap_err(),
            CryptoError::Decrypt
        );
    }

    #[test]
    fn passphrases_are_wrapped_under_nfc() {
        let p = KdfParams::insecure_for_tests();
        // "é" composed (as most keyboards send it) and decomposed (as some
        // paste or input methods do).
        let (nfc, nfd) = ("caf\u{e9} au lait", "cafe\u{301} au lait");
        assert_eq!(&**passphrase_bytes(nfd), nfc.as_bytes());
        let w = wrap_secret(b"secret", &passphrase_bytes(nfd), p).unwrap();
        for typed in [nfc, nfd] {
            let (s, legacy) = unwrap_with_passphrase(&w, typed).unwrap();
            assert_eq!(&**s, b"secret");
            assert!(!legacy);
        }
        // Compatibility forms are not folded.
        assert_eq!(&**passphrase_bytes("\u{ff21}"), "\u{ff21}".as_bytes());
    }

    #[test]
    fn a_copy_wrapped_before_normalization_still_opens() {
        let p = KdfParams::insecure_for_tests();
        let nfd = "cafe\u{301} au lait";
        let old = wrap_secret(b"secret", nfd.as_bytes(), p).unwrap();
        let (s, legacy) = unwrap_with_passphrase(&old, nfd).unwrap();
        assert_eq!(&**s, b"secret");
        assert!(legacy, "opened by the as-typed fallback");
        // The fallback can't help text typed in another form than the old
        // copy's: that is what wrapping it again fixes.
        assert_eq!(
            unwrap_with_passphrase(&old, "caf\u{e9} au lait").unwrap_err(),
            CryptoError::Decrypt
        );
        assert_eq!(
            unwrap_with_passphrase(&old, "wrong").unwrap_err(),
            CryptoError::Decrypt
        );
    }

    #[test]
    fn rejects_bad_params() {
        let mut w = wrap_secret(b"x", b"p", KdfParams::insecure_for_tests()).unwrap();
        w.params.p_cost = 4;
        assert!(matches!(
            unwrap_secret(&w, b"p"),
            Err(CryptoError::Unsupported(_))
        ));
    }

    #[test]
    fn recovery_code_shape() {
        let c = generate_recovery_code();
        assert_eq!(c.len(), 39);
        assert_eq!(c.split('-').count(), 8);
        assert!(c
            .chars()
            .all(|ch| ch == '-' || CROCKFORD.contains(&(ch as u8))));
        assert_ne!(*c, *generate_recovery_code());
    }

    #[test]
    fn recovery_codes_are_normalized_as_the_web_app_does() {
        let n = |s: &str| normalize_recovery_code(s).map(|c| c.to_string());
        let c = generate_recovery_code();
        assert_eq!(n(&c), Some(c.to_string()));
        let typed = c.to_lowercase().replace('-', " ");
        assert_eq!(n(&typed), Some(c.to_string()));
        assert_eq!(
            n("oooo-iiii-llll-0000-0000-0000-0000-0000").as_deref(),
            Some("0000-1111-1111-0000-0000-0000-0000-0000")
        );
        assert_eq!(
            n("\u{feff}abcd\u{3000}efgh\tjkmn\npqrs-tvwx yz01 2345 6789 ").as_deref(),
            Some("ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-6789")
        );
        for bad in [
            "too short",
            "",
            "UUUU-0000-0000-0000-0000-0000-0000-0000",
            "0000-0000-0000-0000-0000-0000-0000-00000",
            "0000-0000-0000-0000-0000-0000-0000-000",
            "0000_0000-0000-0000-0000-0000-0000-0000",
            "Å000-0000-0000-0000-0000-0000-0000-0000",
        ] {
            assert_eq!(normalize_recovery_code(bad), None, "{bad:?}");
        }
    }
}
