//! Unlocking keys with a fingerprint or face on Android (docs/ALLY-APP.md
//! §9.3, "On Android"), with nothing of Android in it.
//!
//! The account's seed is sealed in an envelope:
//!
//! ```text
//! "FAN1" | IV (12 bytes) | AES-256-GCM box
//! ```
//!
//! The box is made and opened by an AES-256 key in the Android Keystore,
//! one per account (alias `bio.<account>`), that needs a Class 3 ("strong")
//! fingerprint or face for every use, has no screen-lock fallback, and is
//! made useless for good when a fingerprint or face is enrolled or they are
//! all removed. The Keystore uses it only after `BiometricPrompt` has
//! checked the person, through a `CryptoObject` holding the cipher. The
//! associated data is the context the core gives, so an envelope opens only
//! for the instance, account and person it was made for.
//!
//! The Keystore and the prompt are the [`Keystore`] trait: the shell's
//! plugin (`apps/ally/plugins/keystore`) implements it in Kotlin, the tests
//! with a fake. This module is the envelope, the words the prompt shows,
//! and what each of the plugin's answers means for the core, so that all of
//! it is tested where the Kotlin can't run.

use crate::types::{BioAvailability, BioDevice, BioError, BioMethod, Biometrics};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"FAN1";
/// What Android's Keystore makes for AES-GCM: a 12-byte IV and a 16-byte tag.
pub const IV_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// How the plugin refused: Tauri's rejection, as the Kotlin half made it.
/// `code` is one of `cancelled`, `invalidated`, `unavailable`, `failed` or
/// `prompt`; for `prompt`, `message` is `BiometricPrompt`'s error code.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rejection {
    pub code: Option<String>,
    pub message: Option<String>,
}

impl Rejection {
    pub fn new(code: &str, message: &str) -> Self {
        Rejection {
            code: Some(code.to_owned()),
            message: Some(message.to_owned()),
        }
    }
}

/// What `BiometricPrompt` shows. Android's prompt carries the app's words
/// (unlike Windows Hello's), so they are chosen here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub title: String,
    pub subtitle: String,
    pub description: String,
    /// The prompt's one button: with only a strong biometric allowed, the
    /// system shows no "use your PIN" and needs a button of the app's own.
    pub cancel: String,
}

/// What the prompt says when the person turns the unlock on. The Keystore
/// key needs a check for every use, encrypting too, so this asks once.
pub fn seal_prompt() -> Prompt {
    Prompt {
        title: "Unlock your keys with your fingerprint or face".into(),
        subtitle: "Faro Ally".into(),
        description: "Faro Ally keeps a copy of your keys on this device that only your fingerprint or face opens. Confirm it's you to turn this on.".into(),
        cancel: "Cancel".into(),
    }
}

/// What the prompt says when it opens the copy, from the core's reason
/// ("unlock your keys"), as a title.
pub fn open_prompt(reason: &str) -> Prompt {
    let mut c = reason.chars();
    let title = match c.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), c.as_str()),
        None => "Unlock your keys".into(),
    };
    Prompt {
        title,
        subtitle: "Faro Ally".into(),
        description: String::new(),
        cancel: "Cancel".into(),
    }
}

/// The Android Keystore and `BiometricPrompt`, through the shell's plugin.
///
/// Every method may wait for Android's UI thread: none may be called on it
/// (a Tauri command that isn't `async` runs there). `delete` may be called
/// while the core holds its lock, so it must not wait at all.
pub trait Keystore: Send + Sync {
    /// `BiometricManager.canAuthenticate(BIOMETRIC_STRONG)`, as a word:
    /// `ready`, `not_set_up` or `unavailable`. Asks the person nothing.
    fn status(&self) -> Result<String, Rejection>;
    /// Make the account's key anew (any earlier one is deleted), ask for the
    /// fingerprint or face, and encrypt `secret` with `aad`. Answers the IV
    /// the Keystore chose and the box (ciphertext and tag).
    fn seal(
        &self,
        account: &str,
        secret: &[u8],
        aad: &[u8],
        prompt: &Prompt,
    ) -> Result<(Vec<u8>, Vec<u8>), Rejection>;
    /// Ask for the fingerprint or face and decrypt `boxed` with the
    /// account's key.
    fn open(
        &self,
        account: &str,
        iv: &[u8],
        boxed: &[u8],
        aad: &[u8],
        prompt: &Prompt,
    ) -> Result<Zeroizing<Vec<u8>>, Rejection>;
    /// Delete the account's key, without waiting for the answer.
    fn delete(&self, account: &str);
}

/// `BiometricPrompt`'s error codes (`BiometricPrompt.BIOMETRIC_ERROR_*`).
mod prompt_error {
    pub const HW_UNAVAILABLE: i32 = 1;
    pub const TIMEOUT: i32 = 3;
    pub const CANCELED: i32 = 5;
    pub const LOCKOUT: i32 = 7;
    pub const LOCKOUT_PERMANENT: i32 = 9;
    pub const USER_CANCELED: i32 = 10;
    pub const NO_BIOMETRICS: i32 = 11;
    pub const HW_NOT_PRESENT: i32 = 12;
    pub const NEGATIVE_BUTTON: i32 = 13;
    pub const NO_DEVICE_CREDENTIAL: i32 = 14;
    pub const SECURITY_UPDATE_REQUIRED: i32 = 15;
}

/// What a refusal of the plugin means for the core.
pub fn error_of(r: &Rejection) -> BioError {
    use prompt_error::*;
    let message = r.message.as_deref().unwrap_or("");
    match r.code.as_deref() {
        Some("cancelled") => BioError::Cancelled,
        // The key is gone or can't decrypt this copy: it never will.
        Some("invalidated") => BioError::Invalidated,
        Some("unavailable") => BioError::Unavailable,
        Some("prompt") => match message.trim().parse::<i32>() {
            // The person said no, let it time out, or the app left the
            // front (Android cancels the prompt then).
            Ok(USER_CANCELED | NEGATIVE_BUTTON | CANCELED | TIMEOUT) => BioError::Cancelled,
            // Locked out after too many tries, or no sensor to use now. The
            // copy is still good: nothing is deleted.
            Ok(
                HW_UNAVAILABLE
                | LOCKOUT
                | LOCKOUT_PERMANENT
                | NO_BIOMETRICS
                | HW_NOT_PRESENT
                | NO_DEVICE_CREDENTIAL
                | SECURITY_UPDATE_REQUIRED,
            ) => BioError::Unavailable,
            Ok(other) => BioError::Failed(format!("prompt {other}")),
            Err(_) => BioError::Failed("prompt".into()),
        },
        Some(code) => BioError::Failed(if message.is_empty() {
            code.to_owned()
        } else {
            format!("{code}: {message}")
        }),
        None => BioError::Failed(if message.is_empty() {
            "keystore".into()
        } else {
            message.to_owned()
        }),
    }
}

/// What `status` answers, as the core's words.
pub fn device_of(answer: Result<String, Rejection>) -> BioDevice {
    let available = match answer.as_deref() {
        Ok("ready") => BioAvailability::Ready,
        Ok("not_set_up") => BioAvailability::NotSetUp,
        _ => BioAvailability::Unavailable,
    };
    BioDevice {
        available,
        method: (available != BioAvailability::Unavailable).then_some(BioMethod::AndroidBiometric),
    }
}

/// The envelope's parts, if `sealed` is one.
fn parts(sealed: &[u8]) -> Option<(&[u8], &[u8])> {
    if sealed.len() < MAGIC.len() + IV_LEN + TAG_LEN || &sealed[..MAGIC.len()] != MAGIC {
        return None;
    }
    let body = &sealed[MAGIC.len()..];
    Some(body.split_at(IV_LEN))
}

/// The Android Keystore, asked through `BiometricPrompt`, as the core's
/// [`Biometrics`].
pub struct KeystoreBiometrics<K: Keystore>(pub K);

impl<K: Keystore> Biometrics for KeystoreBiometrics<K> {
    fn device(&self) -> BioDevice {
        device_of(self.0.status())
    }

    /// Asks the person once: the key needs a check to encrypt too.
    fn seal(&self, account: &str, secret: &[u8], context: &[u8]) -> Result<Vec<u8>, BioError> {
        let sealed = self
            .0
            .seal(account, secret, context, &seal_prompt())
            .map_err(|r| error_of(&r))
            .and_then(|(iv, boxed)| {
                if iv.len() != IV_LEN || boxed.len() != secret.len() + TAG_LEN {
                    return Err(BioError::Failed("keystore answer".into()));
                }
                let mut out = Vec::with_capacity(MAGIC.len() + IV_LEN + boxed.len());
                out.extend_from_slice(MAGIC);
                out.extend_from_slice(&iv);
                out.extend_from_slice(&boxed);
                Ok(out)
            });
        if sealed.is_err() {
            // The key was made anew, with no copy behind it: of no use.
            self.0.delete(account);
        }
        sealed
    }

    fn open(
        &self,
        account: &str,
        sealed: &[u8],
        context: &[u8],
        reason: &str,
    ) -> Result<Zeroizing<Vec<u8>>, BioError> {
        // Refused before the person is asked anything.
        let (iv, boxed) = parts(sealed).ok_or_else(|| BioError::Failed("envelope".into()))?;
        self.0
            .open(account, iv, boxed, context, &open_prompt(reason))
            .map_err(|r| error_of(&r))
    }

    fn discard(&self, account: &str) {
        self.0.delete(account);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// A stand-in for the Keystore: an AEAD key per account, made anew by
    /// `seal`, and a person who answers as told.
    #[derive(Default)]
    struct Fake {
        keys: Mutex<BTreeMap<String, [u8; 32]>>,
        answer: Mutex<Option<Rejection>>,
        status: Mutex<Option<Result<String, Rejection>>>,
        asked: Mutex<Vec<Prompt>>,
        deleted: Mutex<Vec<String>>,
        /// Answer `seal` with an IV of this length instead.
        bad_iv: Mutex<Option<usize>>,
    }

    impl Fake {
        fn cipher(&self, account: &str) -> Option<ChaCha20Poly1305> {
            let keys = self.keys.lock().unwrap();
            keys.get(account)
                .map(|k| ChaCha20Poly1305::new(Key::from_slice(k)))
        }

        /// A fingerprint was enrolled: every key is useless now.
        fn enrol(&self) {
            self.keys.lock().unwrap().clear();
        }
    }

    impl Keystore for Fake {
        fn status(&self) -> Result<String, Rejection> {
            self.status
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| Ok("ready".into()))
        }

        fn seal(
            &self,
            account: &str,
            secret: &[u8],
            aad: &[u8],
            prompt: &Prompt,
        ) -> Result<(Vec<u8>, Vec<u8>), Rejection> {
            let mut key = [0u8; 32];
            getrandom::getrandom(&mut key).unwrap();
            self.keys.lock().unwrap().insert(account.into(), key);
            self.asked.lock().unwrap().push(prompt.clone());
            if let Some(r) = self.answer.lock().unwrap().clone() {
                return Err(r);
            }
            let mut iv = [0u8; IV_LEN];
            getrandom::getrandom(&mut iv).unwrap();
            let boxed = self
                .cipher(account)
                .unwrap()
                .encrypt(Nonce::from_slice(&iv), Payload { msg: secret, aad })
                .unwrap();
            let iv_len = self.bad_iv.lock().unwrap().unwrap_or(IV_LEN);
            Ok((iv[..iv_len.min(IV_LEN)].to_vec(), boxed))
        }

        fn open(
            &self,
            account: &str,
            iv: &[u8],
            boxed: &[u8],
            aad: &[u8],
            prompt: &Prompt,
        ) -> Result<Zeroizing<Vec<u8>>, Rejection> {
            // Cipher.init comes before the prompt: a key that is gone or
            // invalidated is known without asking.
            let cipher = self.cipher(account).ok_or_else(|| {
                Rejection::new("invalidated", "KeyPermanentlyInvalidatedException")
            })?;
            self.asked.lock().unwrap().push(prompt.clone());
            if let Some(r) = self.answer.lock().unwrap().clone() {
                return Err(r);
            }
            cipher
                .decrypt(Nonce::from_slice(iv), Payload { msg: boxed, aad })
                .map(Zeroizing::new)
                .map_err(|_| Rejection::new("invalidated", "AEADBadTagException"))
        }

        fn delete(&self, account: &str) {
            self.keys.lock().unwrap().remove(account);
            self.deleted.lock().unwrap().push(account.into());
        }
    }

    const CONTEXT: &[u8] = b"faro-ally biometric unlock v2\ninst_1\nacct_1\nuser_1";

    fn bio() -> KeystoreBiometrics<Fake> {
        KeystoreBiometrics(Fake::default())
    }

    #[test]
    fn what_is_sealed_opens_and_each_asks_once() {
        let b = bio();
        let seed = [9u8; 32];
        let sealed = b.seal("acct_1", &seed, CONTEXT).unwrap();
        assert!(sealed.starts_with(b"FAN1"));
        assert_eq!(sealed.len(), 4 + 12 + 32 + 16);
        assert!(!sealed.windows(16).any(|w| w == [9u8; 16]));
        assert_eq!(b.0.asked.lock().unwrap().len(), 1);
        assert_eq!(b.0.asked.lock().unwrap()[0], seal_prompt());

        let opened = b
            .open("acct_1", &sealed, CONTEXT, "unlock your keys")
            .unwrap();
        assert_eq!(&*opened, &seed);
        let asked = b.0.asked.lock().unwrap();
        assert_eq!(asked.len(), 2);
        assert_eq!(asked[1].title, "Unlock your keys");
        assert_eq!(asked[1].cancel, "Cancel");
    }

    #[test]
    fn sealing_again_makes_the_earlier_copy_useless() {
        let b = bio();
        let first = b.seal("acct_1", &[1u8; 32], CONTEXT).unwrap();
        b.seal("acct_1", &[2u8; 32], CONTEXT).unwrap();
        assert_eq!(
            b.open("acct_1", &first, CONTEXT, "unlock your keys")
                .unwrap_err(),
            BioError::Invalidated
        );
    }

    #[test]
    fn another_context_or_a_changed_byte_does_not_open() {
        let b = bio();
        let sealed = b.seal("acct_1", &[1u8; 32], CONTEXT).unwrap();
        let other = b"faro-ally biometric unlock v2\ninst_1\nacct_1\nuser_2";
        assert_eq!(
            b.open("acct_1", &sealed, other, "r").unwrap_err(),
            BioError::Invalidated
        );
        for i in 4..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert_eq!(
                b.open("acct_1", &bad, CONTEXT, "r").unwrap_err(),
                BioError::Invalidated,
                "byte {i}"
            );
        }
    }

    #[test]
    fn a_new_fingerprint_makes_the_copy_useless_without_asking() {
        let b = bio();
        let sealed = b.seal("acct_1", &[1u8; 32], CONTEXT).unwrap();
        b.0.enrol();
        let asked = b.0.asked.lock().unwrap().len();
        assert_eq!(
            b.open("acct_1", &sealed, CONTEXT, "r").unwrap_err(),
            BioError::Invalidated
        );
        assert_eq!(b.0.asked.lock().unwrap().len(), asked);
    }

    #[test]
    fn what_is_not_an_envelope_is_refused_before_asking() {
        let b = bio();
        let mut short = b.seal("acct_1", &[1u8; 32], CONTEXT).unwrap();
        short.truncate(4 + 12 + 15);
        let mut windows = b.seal("acct_1", &[1u8; 32], CONTEXT).unwrap();
        windows[..4].copy_from_slice(b"FAW1");
        let asked = b.0.asked.lock().unwrap().len();
        for bad in [&b""[..], b"FAN1", &short, &windows] {
            assert!(matches!(
                b.open("acct_1", bad, CONTEXT, "r"),
                Err(BioError::Failed(_))
            ));
        }
        assert_eq!(b.0.asked.lock().unwrap().len(), asked);
    }

    #[test]
    fn a_failed_seal_deletes_the_new_key() {
        let b = bio();
        *b.0.answer.lock().unwrap() = Some(Rejection::new("prompt", "10"));
        assert_eq!(
            b.seal("acct_1", &[1u8; 32], CONTEXT).unwrap_err(),
            BioError::Cancelled
        );
        assert_eq!(*b.0.deleted.lock().unwrap(), vec!["acct_1".to_owned()]);
        assert!(b.0.keys.lock().unwrap().is_empty());

        // An answer of the wrong shape is no copy either.
        *b.0.answer.lock().unwrap() = None;
        *b.0.bad_iv.lock().unwrap() = Some(8);
        assert!(matches!(
            b.seal("acct_1", &[1u8; 32], CONTEXT),
            Err(BioError::Failed(_))
        ));
        assert_eq!(b.0.deleted.lock().unwrap().len(), 2);
    }

    #[test]
    fn discarding_deletes_the_key() {
        let b = bio();
        let sealed = b.seal("acct_1", &[1u8; 32], CONTEXT).unwrap();
        b.discard("acct_1");
        assert_eq!(
            b.open("acct_1", &sealed, CONTEXT, "r").unwrap_err(),
            BioError::Invalidated
        );
    }

    #[test]
    fn the_device_is_called_by_androids_name() {
        let b = bio();
        assert_eq!(
            b.device(),
            BioDevice {
                available: BioAvailability::Ready,
                method: Some(BioMethod::AndroidBiometric)
            }
        );
        *b.0.status.lock().unwrap() = Some(Ok("not_set_up".into()));
        assert_eq!(b.device().available, BioAvailability::NotSetUp);
        assert_eq!(b.device().method, Some(BioMethod::AndroidBiometric));
        for nothing in [
            Ok("unavailable".to_owned()),
            Ok("something new".to_owned()),
            Err(Rejection::new("failed", "Plugin not initialized")),
        ] {
            *b.0.status.lock().unwrap() = Some(nothing);
            assert_eq!(
                b.device(),
                BioDevice {
                    available: BioAvailability::Unavailable,
                    method: None
                }
            );
        }
    }

    #[test]
    fn what_each_refusal_means() {
        let r = |c: &str, m: &str| error_of(&Rejection::new(c, m));
        assert_eq!(r("cancelled", ""), BioError::Cancelled);
        assert_eq!(
            r("invalidated", "AEADBadTagException"),
            BioError::Invalidated
        );
        assert_eq!(r("unavailable", ""), BioError::Unavailable);
        // The prompt's own codes.
        for cancelled in ["3", "5", "10", "13"] {
            assert_eq!(r("prompt", cancelled), BioError::Cancelled, "{cancelled}");
        }
        for unavailable in ["1", "7", "9", "11", "12", "14", "15"] {
            assert_eq!(
                r("prompt", unavailable),
                BioError::Unavailable,
                "{unavailable}"
            );
        }
        for failed in ["2", "4", "8", "99", "", "ten"] {
            assert!(
                matches!(r("prompt", failed), BioError::Failed(_)),
                "{failed}"
            );
        }
        // Never Invalidated unless the plugin says so: that deletes the copy.
        assert_eq!(
            r("failed", "KeyStoreException"),
            BioError::Failed("failed: KeyStoreException".into())
        );
        assert_eq!(
            error_of(&Rejection {
                code: None,
                message: Some("Plugin keystore not initialized".into())
            }),
            BioError::Failed("Plugin keystore not initialized".into())
        );
        assert!(matches!(
            error_of(&Rejection::default()),
            BioError::Failed(_)
        ));
    }

    #[test]
    fn the_prompts_words() {
        assert_eq!(open_prompt("unlock your keys").title, "Unlock your keys");
        assert_eq!(open_prompt("").title, "Unlock your keys");
        let s = seal_prompt();
        assert!(s.description.contains("fingerprint or face"));
        assert!(!s.cancel.is_empty());
    }
}
