//! Touch ID and Face ID for the core's biometric unlock (docs/ALLY-APP.md
//! §9.3): the Rust side of swift/Sources/FaroAllyBio.
//!
//! Only on a Mac or an iPhone, and only in a build that keeps its secrets
//! in the keychain: what is sealed here is stored there (lib.rs). Elsewhere
//! the core is given no [`Biometrics`] and the pages never offer it.

use faro_ally::{BioAvailability, BioDevice, BioError, BioMethod, Biometrics};
use std::ffi::{c_char, CString};
use zeroize::Zeroizing;

// Bio.swift. The codes are its `Code`.
extern "C" {
    fn faro_bio_status() -> i32;
    fn faro_bio_seal(
        secret: *const u8,
        secret_len: isize,
        context: *const u8,
        context_len: isize,
        out: *mut u8,
        capacity: isize,
        written: *mut isize,
    ) -> i32;
    fn faro_bio_open(
        sealed: *const u8,
        sealed_len: isize,
        context: *const u8,
        context_len: isize,
        reason: *const c_char,
        out: *mut u8,
        capacity: isize,
        written: *mut isize,
    ) -> i32;
}

const OK: i32 = 0;
const UNAVAILABLE: i32 = 1;
const CANCELLED: i32 = 2;
const INVALIDATED: i32 = 3;

/// More than an envelope adds to what it holds: the enclave's key blob
/// (under 1 KiB), a public key, a nonce and a tag.
const ENVELOPE_ROOM: usize = 4096;

fn error(code: i32) -> BioError {
    match code {
        UNAVAILABLE => BioError::Unavailable,
        CANCELLED => BioError::Cancelled,
        INVALIDATED => BioError::Invalidated,
        other => BioError::Failed(format!("code {other}")),
    }
}

/// What `faro_bio_status` answers, as the core's words.
fn device(status: i32) -> BioDevice {
    let method = match (status >> 8) & 0xff {
        1 => Some(BioMethod::TouchId),
        2 => Some(BioMethod::FaceId),
        3 => Some(BioMethod::OpticId),
        _ => None,
    };
    let available = match (status & 0xff, method) {
        (_, None) => BioAvailability::Unavailable,
        (2, _) => BioAvailability::Ready,
        (1, _) => BioAvailability::NotSetUp,
        _ => BioAvailability::Unavailable,
    };
    BioDevice {
        available,
        method: method.filter(|_| available != BioAvailability::Unavailable),
    }
}

/// How the system words the question. A Mac writes "Faro Ally is trying to
/// …" around the reason; an iPhone shows the reason alone, as a sentence.
fn reason(core: &str) -> String {
    if cfg!(target_os = "ios") {
        let mut c = core.chars();
        match c.next() {
            Some(first) => format!("{}{}.", first.to_uppercase(), c.as_str()),
            None => String::new(),
        }
    } else {
        core.to_owned()
    }
}

/// The device's Secure Enclave, asked through Touch ID or Face ID.
pub struct Enclave;

impl Biometrics for Enclave {
    fn device(&self) -> BioDevice {
        // SAFETY: takes nothing and returns a number.
        device(unsafe { faro_bio_status() })
    }

    fn seal(&self, _account: &str, secret: &[u8], context: &[u8]) -> Result<Vec<u8>, BioError> {
        let mut out = vec![0u8; secret.len() + ENVELOPE_ROOM];
        let mut written: isize = 0;
        // SAFETY: each pointer is to a live slice of the length given with
        // it, `out` is writable for `capacity` bytes, and the function
        // writes at most that many and says how many in `written`.
        let code = unsafe {
            faro_bio_seal(
                secret.as_ptr(),
                secret.len() as isize,
                context.as_ptr(),
                context.len() as isize,
                out.as_mut_ptr(),
                out.len() as isize,
                &mut written,
            )
        };
        if code != OK {
            return Err(error(code));
        }
        let written = usize::try_from(written)
            .ok()
            .filter(|w| *w <= out.len())
            .ok_or_else(|| BioError::Failed("length".into()))?;
        out.truncate(written);
        Ok(out)
    }

    fn open(
        &self,
        _account: &str,
        sealed: &[u8],
        context: &[u8],
        why: &str,
    ) -> Result<Zeroizing<Vec<u8>>, BioError> {
        let why = CString::new(reason(why)).map_err(|_| BioError::Failed("reason".into()))?;
        // What comes out is shorter than what went in.
        let mut out = Zeroizing::new(vec![0u8; sealed.len()]);
        let mut written: isize = 0;
        // SAFETY: as in `seal`; `why` is a C string that outlives the call.
        let code = unsafe {
            faro_bio_open(
                sealed.as_ptr(),
                sealed.len() as isize,
                context.as_ptr(),
                context.len() as isize,
                why.as_ptr(),
                out.as_mut_ptr(),
                out.len() as isize,
                &mut written,
            )
        };
        if code != OK {
            return Err(error(code));
        }
        let written = usize::try_from(written)
            .ok()
            .filter(|w| *w <= out.len())
            .ok_or_else(|| BioError::Failed("length".into()))?;
        // Shortened in place: the bytes past the end are already zero.
        out.truncate(written);
        Ok(out)
    }

    /// The enclave key is inside the sealed copy: nothing else to delete.
    fn discard(&self, _account: &str) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_status_word() {
        let d = device(2 | 1 << 8);
        assert_eq!(d.available, BioAvailability::Ready);
        assert_eq!(d.method, Some(BioMethod::TouchId));
        let d = device(1 | 2 << 8);
        assert_eq!(d.available, BioAvailability::NotSetUp);
        assert_eq!(d.method, Some(BioMethod::FaceId));
        assert_eq!(device(2 | 3 << 8).method, Some(BioMethod::OpticId));
        for nothing in [0, 2, 1 << 8, 2 | 9 << 8, 7 | 1 << 8] {
            let d = device(nothing);
            assert_eq!(d.available, BioAvailability::Unavailable, "{nothing}");
            assert_eq!(d.method, None, "{nothing}");
        }
    }

    #[test]
    fn the_codes() {
        assert_eq!(error(1), BioError::Unavailable);
        assert_eq!(error(2), BioError::Cancelled);
        assert_eq!(error(3), BioError::Invalidated);
        assert!(matches!(error(4), BioError::Failed(_)));
        assert!(matches!(error(5), BioError::Failed(_)));
        assert!(matches!(error(-1), BioError::Failed(_)));
    }

    /// The real enclave seals without asking anyone, and what it makes is
    /// not the secret. (Opening asks for a fingerprint, so a person tries
    /// that in the app.)
    #[test]
    fn the_enclave_seals_without_asking() {
        let e = Enclave;
        if e.device().available != BioAvailability::Ready {
            eprintln!("no enclave with a fingerprint enrolled here: skipped");
            return;
        }
        let secret = [7u8; 64];
        let sealed = e.seal("acct_test", &secret, b"a context").unwrap();
        assert!(sealed.starts_with(b"FAB1"));
        assert!(!sealed.windows(16).any(|w| w == [7u8; 16]));
        assert_ne!(sealed, e.seal("acct_test", &secret, b"a context").unwrap());
    }
}
