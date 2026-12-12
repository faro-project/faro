//! Windows Hello for the core's biometric unlock (docs/ALLY-APP.md §9.3,
//! "On Windows"): the Windows side of `faro_ally::envelope`.
//!
//! A Hello key signs and does nothing else, so the envelope's key is made
//! from a signature that only that key can give, and only after Windows
//! Hello has checked the person: a face, a fingerprint or the Hello PIN.
//! Each account has one RSA key, `org.faro-project.ally/<account>`, kept by
//! Windows Hello in the PC's TPM. Only a build that keeps its secrets in
//! Credential Manager offers this (lib.rs): the sealed copy is kept there.
//!
//! What this has not been run against is a real PC: whether the signature
//! is deterministic (the envelope checks that when it seals), whether
//! another program running as the person can make the same key sign (W7),
//! and what attestation says on PCs without a network (W4). ALLY-APP.md
//! §17.1 lists the checks.

use faro_ally::envelope::{self, HelloSigner};
use faro_ally::{BioAvailability, BioDevice, BioError, BioMethod, Biometrics};
use windows::core::{Array, HSTRING};
use windows::Security::Credentials::{
    KeyCredential, KeyCredentialAttestationStatus, KeyCredentialCreationOption,
    KeyCredentialManager, KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Win32::System::TpmBaseServices::{
    Tbsi_GetDeviceInfo, TBS_SUCCESS, TPM_DEVICE_INFO, TPM_VERSION_20,
};
use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};
use zeroize::Zeroizing;

/// The name Windows Hello knows an account's key by.
fn key_name(account: &str) -> HSTRING {
    HSTRING::from(format!("org.faro-project.ally/{account}"))
}

/// Windows' runtime must be started on each thread that calls it. The
/// commands run on threads the async runtime owns, which may never have
/// been. A thread that is already set up another way answers with an
/// error that doesn't matter here.
fn start_runtime() {
    thread_local! {
        static STARTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    STARTED.with(|started| {
        if !started.get() {
            // SAFETY: no arguments but the mode; safe to call again.
            let _ = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
            started.set(true);
        }
    });
}

fn failed(e: windows::core::Error) -> BioError {
    // The system's own code, never anything about the account.
    BioError::Failed(format!("{:#x}", e.code().0))
}

/// What Windows Hello's answer to a key request means for the core.
fn status_error(status: KeyCredentialStatus) -> BioError {
    match status {
        // The key is gone: Hello was reset or removed, or the TPM cleared.
        // The copy can never be opened again.
        KeyCredentialStatus::NotFound => BioError::Invalidated,
        KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => {
            BioError::Cancelled
        }
        KeyCredentialStatus::SecurityDeviceLocked => BioError::Unavailable,
        other => BioError::Failed(format!("hello status {}", other.0)),
    }
}

/// Whether the PC has a TPM 2.0, which Windows Hello keeps the key in
/// (decided: a PC without one is not offered the unlock).
fn has_tpm() -> bool {
    let mut info = TPM_DEVICE_INFO::default();
    // SAFETY: `info` is a writable `TPM_DEVICE_INFO` of the size given.
    let result = unsafe {
        Tbsi_GetDeviceInfo(
            std::mem::size_of::<TPM_DEVICE_INFO>() as u32,
            std::ptr::from_mut(&mut info).cast(),
        )
    };
    result == TBS_SUCCESS && info.tpmVersion == TPM_VERSION_20
}

/// An account's Hello key, as a signer for the envelope.
struct HelloKey<'a> {
    account: &'a str,
}

impl HelloSigner for HelloKey<'_> {
    fn sign(&self, message: &[u8]) -> Result<Zeroizing<Vec<u8>>, BioError> {
        start_runtime();
        let opened = KeyCredentialManager::OpenAsync(&key_name(self.account))
            .and_then(|op| op.join())
            .map_err(failed)?;
        let status = opened.Status().map_err(failed)?;
        if status != KeyCredentialStatus::Success {
            return Err(status_error(status));
        }
        let credential: KeyCredential = opened.Credential().map_err(failed)?;
        let data = CryptographicBuffer::CreateFromByteArray(message).map_err(failed)?;
        // Windows Hello asks the person here.
        let signed = credential
            .RequestSignAsync(&data)
            .and_then(|op| op.join())
            .map_err(failed)?;
        let status = signed.Status().map_err(failed)?;
        if status != KeyCredentialStatus::Success {
            return Err(status_error(status));
        }
        let buffer = signed.Result().map_err(failed)?;
        let mut bytes = Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&buffer, &mut bytes).map_err(failed)?;
        let signature = Zeroizing::new(bytes.to_vec());
        // The copy Windows made for us is a secret too.
        bytes.iter_mut().for_each(|b| *b = 0);
        Ok(signature)
    }
}

/// Windows Hello, asked through the account's key.
pub struct Hello;

impl Hello {
    /// Make the account's key, replacing any earlier one (so any earlier
    /// copy stops opening), and confirm Windows keeps it in hardware.
    fn make_key(account: &str) -> Result<(), BioError> {
        start_runtime();
        let made = KeyCredentialManager::RequestCreateAsync(
            &key_name(account),
            KeyCredentialCreationOption::ReplaceExisting,
        )
        .and_then(|op| op.join())
        .map_err(failed)?;
        let status = made.Status().map_err(failed)?;
        if status != KeyCredentialStatus::Success {
            return Err(status_error(status));
        }
        let credential = made.Credential().map_err(failed)?;
        // Windows Hello can keep a key in software when the TPM can't be
        // used. Software has no limit on PIN guesses for someone with the
        // disk, so such a key is refused: attestation is Windows' own
        // statement that the key is in the TPM.
        let attested = credential
            .GetAttestationAsync()
            .and_then(|op| op.join())
            .map_err(failed)?;
        match attested.Status().map_err(failed)? {
            KeyCredentialAttestationStatus::Success => Ok(()),
            KeyCredentialAttestationStatus::NotSupported => Err(BioError::Unavailable),
            other => Err(BioError::Failed(format!("attestation {}", other.0))),
        }
    }
}

impl Biometrics for Hello {
    fn device(&self) -> BioDevice {
        start_runtime();
        let nothing = BioDevice {
            available: BioAvailability::Unavailable,
            method: None,
        };
        if !has_tpm() {
            return nothing;
        }
        // False when Windows Hello isn't set up (no PIN, face or
        // fingerprint) or the policy forbids it.
        match KeyCredentialManager::IsSupportedAsync().and_then(|op| op.join()) {
            Ok(true) => BioDevice {
                available: BioAvailability::Ready,
                method: Some(BioMethod::WindowsHello),
            },
            Ok(false) => BioDevice {
                available: BioAvailability::NotSetUp,
                method: Some(BioMethod::WindowsHello),
            },
            Err(_) => nothing,
        }
    }

    fn seal(&self, account: &str, secret: &[u8], context: &[u8]) -> Result<Vec<u8>, BioError> {
        Self::make_key(account)?;
        let sealed = envelope::seal(&HelloKey { account }, secret, context);
        if sealed.is_err() {
            // A key with no copy behind it is of no use to anyone.
            self.discard(account);
        }
        sealed
    }

    fn open(
        &self,
        account: &str,
        sealed: &[u8],
        context: &[u8],
        // Windows Hello's prompt can't carry the app's words.
        _reason: &str,
    ) -> Result<Zeroizing<Vec<u8>>, BioError> {
        envelope::open(&HelloKey { account }, sealed, context)
    }

    fn discard(&self, account: &str) {
        start_runtime();
        let _ = KeyCredentialManager::DeleteAsync(&key_name(account)).and_then(|op| op.join());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_has_the_apps_name_and_the_account() {
        assert_eq!(
            key_name("acct_abc").to_string(),
            "org.faro-project.ally/acct_abc"
        );
    }

    #[test]
    fn hellos_answers_mean_what_the_core_needs() {
        assert_eq!(
            status_error(KeyCredentialStatus::NotFound),
            BioError::Invalidated
        );
        for cancelled in [
            KeyCredentialStatus::UserCanceled,
            KeyCredentialStatus::UserPrefersPassword,
        ] {
            assert_eq!(status_error(cancelled), BioError::Cancelled);
        }
        assert_eq!(
            status_error(KeyCredentialStatus::SecurityDeviceLocked),
            BioError::Unavailable
        );
        for other in [
            KeyCredentialStatus::UnknownError,
            KeyCredentialStatus::CredentialAlreadyExists,
        ] {
            assert!(matches!(status_error(other), BioError::Failed(_)));
        }
    }

    /// Windows' own answer on whatever PC runs the tests: it must come
    /// back, not hang or crash. Asks the person nothing.
    #[test]
    fn the_device_answers_without_asking() {
        let d = Hello.device();
        match d.available {
            BioAvailability::Unavailable => assert_eq!(d.method, None),
            _ => assert_eq!(d.method, Some(BioMethod::WindowsHello)),
        }
    }
}
