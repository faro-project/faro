//! A backup restored onto another phone (docs/IOS.md §10.2): the database
//! comes back, the Keychain items (`ThisDeviceOnly`) don't. The enrollment
//! is cleared, so the phone can enroll as a new device, instead of a phone
//! that looks set up but can't record, send, re-enroll or leave.

mod support;

use faro_mobile::{FaroError, GoodbyeOutcome, KeyStore, KeyStoreError, MemoryKeyStore};
use std::sync::Arc;
use support::{approve, approved_phone, blocking, core_at, Phone, World};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_phone_without_its_keys_enrolls_again() {
    let w = World::new().await;
    let old = Phone::new();
    let (core, old_device) = approved_phone(&w, &old).await;
    let c = core.clone();
    blocking(move || {
        c.record_tamper(faro_mobile::Tamper::SettingsCleared)
            .unwrap();
        c.record_protection_sample(Some(true), true).unwrap();
    })
    .await;
    drop(core);

    // The new phone: the same app group, an empty key store.
    let restored = core_at(&old.dir, MemoryKeyStore::new());
    let c = restored.clone();
    let s = blocking(move || c.status().unwrap()).await;
    assert!(!s.enrolled && !s.approved, "{s:?}");
    assert!(s.cleared_without_keys);
    assert_eq!(s.pending_events, 0);
    let c = restored.clone();
    assert!(matches!(
        blocking(move || c.goodbye(1)).await,
        Ok(GoodbyeOutcome::NotEnrolled)
    ));
    let c = restored.clone();
    assert!(matches!(
        blocking(move || c.upload_pending()).await,
        Err(FaroError::NotEnrolled)
    ));

    // It enrolls as a new device, and records and uploads from there.
    let (restored, new_device) = approve(&w, restored).await;
    assert_ne!(new_device, old_device);
    let c = restored.clone();
    let (s, up) = blocking(move || {
        c.record_tamper(faro_mobile::Tamper::SettingsCleared)
            .unwrap();
        (c.status().unwrap(), c.upload_pending().unwrap())
    })
    .await;
    assert!(s.enrolled && s.approved && !s.cleared_without_keys, "{s:?}");
    assert_eq!(s.next_seq, 1, "a new chain");
    assert_eq!(up.pending_events, 0, "{:?}", up.warnings);
    assert_eq!(w.stored_seqs(&new_device).await, [0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enroll_clears_a_keyless_enrollment_too() {
    let w = World::new().await;
    let old = Phone::new();
    let (core, _) = approved_phone(&w, &old).await;
    drop(core);
    // Straight to enrolling, without a status call first.
    let (restored, _) = approve(&w, core_at(&old.dir, MemoryKeyStore::new())).await;
    let c = restored.clone();
    assert!(blocking(move || c.status().unwrap()).await.approved);
}

/// A key store that is locked, as the Keychain is before the first unlock.
struct Locked;

impl KeyStore for Locked {
    fn load(&self, _: String) -> Result<Option<Vec<u8>>, KeyStoreError> {
        Err(KeyStoreError::Locked {
            message: "before first unlock".into(),
        })
    }
    fn store(&self, _: String, _: Vec<u8>) -> Result<(), KeyStoreError> {
        self.load(String::new()).map(|_| ())
    }
    fn delete(&self, _: String) -> Result<(), KeyStoreError> {
        self.load(String::new()).map(|_| ())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_locked_key_store_or_leave_faro_clears_nothing() {
    let w = World::new().await;
    let phone = Phone::new();
    let (core, _) = approved_phone(&w, &phone).await;

    // Locked: no answer, so the enrollment stands.
    let locked = core_at(&phone.dir, Arc::new(Locked));
    let s = blocking(move || locked.status().unwrap()).await;
    assert!(s.enrolled && s.approved && !s.cleared_without_keys);

    // Leave Faro deletes the keys on purpose: still enrolled, and left.
    let c = core.clone();
    let out = blocking(move || c.goodbye(10).unwrap()).await;
    assert!(matches!(out, GoodbyeOutcome::Delivered { .. }), "{out:?}");
    let c = core.clone();
    let s = blocking(move || c.status().unwrap()).await;
    assert!(s.enrolled && s.leaving && s.goodbye_delivered, "{s:?}");
    assert!(!s.cleared_without_keys);
}
