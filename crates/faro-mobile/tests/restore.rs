//! A backup restored onto another phone (docs/IOS.md §10.2): the database
//! comes back, the Keychain items (`ThisDeviceOnly`) don't. The enrollment
//! is cleared, so the phone can enroll as a new device, instead of a phone
//! that looks set up but can't record, send, re-enroll or leave.

mod support;

use faro_mobile::{
    FaroError, GoodbyeOutcome, HeartbeatState, KeyStore, KeyStoreError, MemoryKeyStore, Tamper,
};
use faro_proto::body::{EventBody, TamperSignal};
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

/// Copy the app group `from` (closed: no core open on it) to `to`.
fn copy_group(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            copy_group(&path, &to.join(entry.file_name()));
        } else {
            std::fs::copy(&path, to.join(entry.file_name())).unwrap();
        }
    }
}

/// The same phone put back to an older copy of its app group, keys and all
/// (#202): the instance already holds the seqs it would sign again. The
/// event it records before reaching the instance is refused as a rewrite,
/// and then the chain moves past the instance's head: the phone says why
/// with an urgent `integrity_failure`, which the instance takes after a
/// one-seq gap, and writes the refused `tamper` event's signal again after
/// it (it used to be dropped, and allies never heard it). Everything after
/// links on. Before #202, every event until the old head caught up was
/// refused and dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_put_back_to_an_older_copy_moves_past_the_instance() {
    let w = World::new().await;
    let phone = Phone::new();
    let (core, device) = approved_phone(&w, &phone).await;
    let c = core.clone();
    let up = blocking(move || {
        c.record_tamper(Tamper::SettingsCleared).unwrap();
        c.upload_pending().unwrap()
    })
    .await;
    assert_eq!(up.pending_events, 0, "{:?}", up.warnings);
    drop(core);
    let backup = tempfile::tempdir().unwrap();
    copy_group(&phone.dir, backup.path());
    let backed_up = w.stored_seqs(&device).await;

    // After the backup: three more, all delivered.
    let c = phone.core();
    blocking(move || {
        for _ in 0..3 {
            c.record_tamper(Tamper::SettingsCleared).unwrap();
        }
        assert_eq!(c.upload_pending().unwrap().pending_events, 0);
    })
    .await;
    let held = w.stored_seqs(&device).await;
    assert_eq!(held.len(), backed_up.len() + 3);
    let top = *held.last().unwrap() as u64;

    // Restored.
    std::fs::remove_dir_all(&phone.dir).unwrap();
    copy_group(backup.path(), &phone.dir);
    let c = phone.core();
    let (stranded, up, s) = blocking(move || {
        let stranded = c.record_tamper(Tamper::ScreenTimeRevoked).unwrap();
        let up = c.upload_pending().unwrap();
        (stranded, up, c.status().unwrap())
    })
    .await;
    assert_eq!(stranded, *backed_up.last().unwrap() as u64 + 1);
    assert_eq!(up.pending_events, 0, "{:?}", up.warnings);
    assert!(
        up.warnings
            .iter()
            .any(|w| w.contains("conflicting_rewrite")),
        "{:?}",
        up.warnings
    );
    assert!(
        up.warnings
            .iter()
            .any(|w| w.contains(&format!("up to {top}; skipped to {}", top + 2))),
        "{:?}",
        up.warnings
    );
    // Why the chain skipped, then what the refused event said, once.
    let mut expected = held.clone();
    expected.extend([top as i64 + 2, top as i64 + 3]);
    assert_eq!(w.stored_seqs(&device).await, expected);
    assert_eq!(s.next_seq, top + 4);
    assert!(w.alert_kinds().await.iter().any(|k| k == "chain_gap"));
    let revoked: Vec<u64> = w
        .events(&device)
        .await
        .into_iter()
        .filter(|(_, _, _, body)| {
            matches!(
                body,
                EventBody::Tamper {
                    signal: TamperSignal::ScreenTimeRevoked,
                    ..
                }
            )
        })
        .map(|(seq, ..)| seq)
        .collect();
    assert_eq!(revoked, [top + 3], "written again past the instance's head");

    // From here on the chain links on, and a heartbeat moves nothing.
    let c = phone.core();
    let (seq, up, hb) = blocking(move || {
        let seq = c.record_tamper(Tamper::SettingsCleared).unwrap();
        let up = c.upload_pending().unwrap();
        (seq, up, c.heartbeat(HeartbeatState::Active).unwrap())
    })
    .await;
    assert_eq!(seq, top + 4);
    assert!(up.warnings.is_empty(), "{:?}", up.warnings);
    assert_eq!(hb.acked_through, Some(top + 4));
    // Nothing is written a second time.
    assert_eq!(w.stored_seqs(&device).await.len(), expected.len() + 1);
}

/// Put back to an older copy, the phone's first contact is a heartbeat:
/// the chain moves past the instance's head before anything is signed at
/// a seq the instance holds, so nothing is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_heartbeat_moves_a_restored_phone_past_the_instance() {
    let w = World::new().await;
    let phone = Phone::new();
    let (core, device) = approved_phone(&w, &phone).await;
    drop(core);
    let backup = tempfile::tempdir().unwrap();
    copy_group(&phone.dir, backup.path());
    let c = phone.core();
    blocking(move || {
        for _ in 0..2 {
            c.record_tamper(Tamper::SettingsCleared).unwrap();
        }
        assert_eq!(c.upload_pending().unwrap().pending_events, 0);
    })
    .await;
    let held = w.stored_seqs(&device).await;
    let top = *held.last().unwrap() as u64;

    std::fs::remove_dir_all(&phone.dir).unwrap();
    copy_group(backup.path(), &phone.dir);
    let c = phone.core();
    let (hb, up) = blocking(move || {
        let hb = c.heartbeat(HeartbeatState::Active).unwrap();
        (hb, c.upload_pending().unwrap())
    })
    .await;
    assert_eq!(hb.acked_through, Some(top));
    assert_eq!(up.pending_events, 0);
    assert!(up.warnings.is_empty(), "nothing refused: {:?}", up.warnings);
    let mut expected = held.clone();
    expected.push(top as i64 + 2);
    assert_eq!(w.stored_seqs(&device).await, expected);
}
