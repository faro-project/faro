//! The envelope that Windows Hello opens (docs/ALLY-APP.md §9.3, "On
//! Windows"): `"FAW1" | challenge (32 random bytes) | nonce (12 bytes) |
//! ChaCha20-Poly1305 box`.
//!
//! A Hello key only signs: it neither decrypts nor agrees a key. But an RSA
//! PKCS#1 v1.5 signature is deterministic, so the signature over
//! `"faro-ally windows-hello v1" | challenge` is a secret only that key can
//! make, and only after Windows Hello has checked the person. The box's key
//! is HKDF-SHA256 over that signature, with the challenge as salt and the
//! context as info; the context is also the box's associated data, so an
//! envelope opens only for the instance, account and person it was made for.
//!
//! This module is the format and nothing of Windows: the signing is a
//! [`HelloSigner`], which the shell implements with Windows Hello
//! (`apps/ally/src-tauri/src/hello.rs`) and the tests with a fake. A signer
//! that doesn't give the same signature for the same challenge is no
//! signer, and [`seal`] refuses it.

use crate::types::BioError;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"FAW1";
const CHALLENGE_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// What the signature is over, ahead of the challenge. Its own words, so a
/// signature made for anything else is never a key here.
const SIGNED_PREFIX: &[u8] = b"faro-ally windows-hello v1";

/// Something that signs with a key only the person can use: Windows Hello's.
pub trait HelloSigner {
    /// Sign `message`, asking the person if the system needs to. The same
    /// key and message must give the same bytes every time.
    fn sign(&self, message: &[u8]) -> Result<Zeroizing<Vec<u8>>, BioError>;
}

fn signed_message(challenge: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIGNED_PREFIX.len() + challenge.len());
    m.extend_from_slice(SIGNED_PREFIX);
    m.extend_from_slice(challenge);
    m
}

fn cipher(
    signature: &[u8],
    challenge: &[u8],
    context: &[u8],
) -> Result<ChaCha20Poly1305, BioError> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(challenge), signature)
        .expand(context, key.as_mut())
        .map_err(|_| BioError::Failed("key".into()))?;
    Ok(ChaCha20Poly1305::new(Key::from_slice(key.as_ref())))
}

fn random<const N: usize>() -> Result<[u8; N], BioError> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|_| BioError::Failed("random".into()))?;
    Ok(b)
}

/// Seal `secret` for `context` with `signer`.
///
/// The signer is asked twice, for the same challenge, and the two
/// signatures must be equal: if they aren't, what was sealed could never be
/// opened, and that is better found out now than when the person needs the
/// keys. An unequal pair is [`BioError::Unavailable`].
pub fn seal(signer: &dyn HelloSigner, secret: &[u8], context: &[u8]) -> Result<Vec<u8>, BioError> {
    let challenge: [u8; CHALLENGE_LEN] = random()?;
    let nonce: [u8; NONCE_LEN] = random()?;
    let message = signed_message(&challenge);
    let signature = signer.sign(&message)?;
    let again = signer.sign(&message)?;
    if *signature != *again {
        return Err(BioError::Unavailable);
    }
    let boxed = cipher(&signature, &challenge, context)?
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: secret,
                aad: context,
            },
        )
        .map_err(|_| BioError::Failed("seal".into()))?;
    let mut out = Vec::with_capacity(MAGIC.len() + CHALLENGE_LEN + NONCE_LEN + boxed.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&challenge);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&boxed);
    Ok(out)
}

/// Open an envelope made by [`seal`] for the same `context`.
///
/// Errors: whatever the signer says (the person cancelled, the key is gone);
/// [`BioError::Invalidated`] if the envelope can't be opened for this
/// context with this key (another account's, or the Hello key was made
/// anew), which can never change; [`BioError::Failed`] if it isn't an
/// envelope at all.
pub fn open(
    signer: &dyn HelloSigner,
    sealed: &[u8],
    context: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BioError> {
    let header = MAGIC.len() + CHALLENGE_LEN + NONCE_LEN;
    if sealed.len() < header + TAG_LEN || &sealed[..MAGIC.len()] != MAGIC {
        return Err(BioError::Failed("envelope".into()));
    }
    let challenge = &sealed[MAGIC.len()..MAGIC.len() + CHALLENGE_LEN];
    let nonce = &sealed[MAGIC.len() + CHALLENGE_LEN..header];
    let signature = signer.sign(&signed_message(challenge))?;
    cipher(&signature, challenge, context)?
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &sealed[header..],
                aad: context,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| BioError::Invalidated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A key that signs deterministically: BLAKE3 keyed by a secret.
    struct Fake {
        key: [u8; 32],
        asked: AtomicUsize,
        answer: Result<(), BioError>,
    }

    impl Fake {
        fn new(fill: u8) -> Self {
            Fake {
                key: [fill; 32],
                asked: AtomicUsize::new(0),
                answer: Ok(()),
            }
        }
    }

    impl HelloSigner for Fake {
        fn sign(&self, message: &[u8]) -> Result<Zeroizing<Vec<u8>>, BioError> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.answer.clone()?;
            // 256 bytes, as an RSA 2048 signature is.
            let mut out = vec![0u8; 256];
            blake3::Hasher::new_keyed(&self.key)
                .update(message)
                .finalize_xof()
                .fill(&mut out);
            Ok(Zeroizing::new(out))
        }
    }

    /// A signer whose signatures differ every time (a randomised padding).
    struct Random;

    impl HelloSigner for Random {
        fn sign(&self, _message: &[u8]) -> Result<Zeroizing<Vec<u8>>, BioError> {
            Ok(Zeroizing::new(random::<64>()?.to_vec()))
        }
    }

    const CONTEXT: &[u8] = b"faro-ally biometric unlock v2\ninst_1\nacct_1\nuser_1";

    #[test]
    fn what_is_sealed_opens() {
        let hello = Fake::new(1);
        let seed = [9u8; 32];
        let sealed = seal(&hello, &seed, CONTEXT).unwrap();
        assert!(sealed.starts_with(b"FAW1"));
        assert_eq!(sealed.len(), 4 + 32 + 12 + 32 + 16);
        // The seed isn't in it.
        assert!(!sealed.windows(16).any(|w| w == [9u8; 16]));
        assert_eq!(&*open(&hello, &sealed, CONTEXT).unwrap(), &seed);
        // Sealing twice differs (a fresh challenge and nonce each time).
        assert_ne!(sealed, seal(&hello, &seed, CONTEXT).unwrap());
    }

    #[test]
    fn sealing_asks_twice_and_opening_once() {
        let hello = Fake::new(1);
        let sealed = seal(&hello, &[1u8; 32], CONTEXT).unwrap();
        assert_eq!(hello.asked.load(Ordering::SeqCst), 2);
        open(&hello, &sealed, CONTEXT).unwrap();
        assert_eq!(hello.asked.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn another_context_does_not_open_it() {
        let hello = Fake::new(1);
        let sealed = seal(&hello, &[1u8; 32], CONTEXT).unwrap();
        let other = b"faro-ally biometric unlock v2\ninst_1\nacct_2\nuser_1";
        assert_eq!(
            open(&hello, &sealed, other).unwrap_err(),
            BioError::Invalidated
        );
    }

    #[test]
    fn another_key_does_not_open_it() {
        // Hello's key was made anew: its signatures are other ones.
        let sealed = seal(&Fake::new(1), &[1u8; 32], CONTEXT).unwrap();
        assert_eq!(
            open(&Fake::new(2), &sealed, CONTEXT).unwrap_err(),
            BioError::Invalidated
        );
    }

    #[test]
    fn a_changed_envelope_does_not_open() {
        let hello = Fake::new(1);
        let sealed = seal(&hello, &[1u8; 32], CONTEXT).unwrap();
        // Any one byte, anywhere after the magic: the challenge, the nonce
        // or the box.
        for i in 4..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert_eq!(
                open(&hello, &bad, CONTEXT).unwrap_err(),
                BioError::Invalidated,
                "byte {i}"
            );
        }
    }

    #[test]
    fn what_is_not_an_envelope_is_refused_before_asking() {
        let hello = Fake::new(1);
        for bad in [
            &b""[..],
            b"FAW1",
            b"FAB1xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        ] {
            assert!(matches!(
                open(&hello, bad, CONTEXT),
                Err(BioError::Failed(_))
            ));
        }
        let mut short = seal(&hello, &[1u8; 32], CONTEXT).unwrap();
        short.truncate(4 + 32 + 12 + 15);
        let asked = hello.asked.load(Ordering::SeqCst);
        assert!(matches!(
            open(&hello, &short, CONTEXT),
            Err(BioError::Failed(_))
        ));
        assert_eq!(hello.asked.load(Ordering::SeqCst), asked);
    }

    #[test]
    fn what_the_person_or_the_system_says_comes_through() {
        let mut hello = Fake::new(1);
        let sealed = seal(&hello, &[1u8; 32], CONTEXT).unwrap();
        for e in [
            BioError::Cancelled,
            BioError::Invalidated,
            BioError::Unavailable,
        ] {
            hello.answer = Err(e.clone());
            assert_eq!(open(&hello, &sealed, CONTEXT).unwrap_err(), e);
            assert_eq!(seal(&hello, &[1u8; 32], CONTEXT).unwrap_err(), e);
        }
    }

    #[test]
    fn a_signature_that_changes_is_no_key() {
        assert_eq!(
            seal(&Random, &[1u8; 32], CONTEXT).unwrap_err(),
            BioError::Unavailable
        );
    }

    #[test]
    fn the_signed_message_is_the_prefix_and_the_challenge() {
        let m = signed_message(&[7u8; 32]);
        assert!(m.starts_with(b"faro-ally windows-hello v1"));
        assert_eq!(m.len(), 26 + 32);
        assert!(m.ends_with(&[7u8; 32]));
    }
}
