//! The phone's keys wrapped by the Android Keystore (docs/ANDROID.md §10,
//! AND-6), against the real instance: the device key and the inbox key are
//! not on disk in the clear; a Keystore that fails now changes nothing; and
//! a Keystore key that is gone makes the phone enroll again.

mod support;

use faro_android::{ApprovalState, FaroAndroid};
use std::sync::Arc;
use support::{blocking, explicit, phone_core, FakePhone, World, DEVICE_NAME};

const MAGIC: &[u8] = b"FARO-WRAPPED-1\n";

async fn enroll_and_approve(w: &World, core: &Arc<FaroAndroid>) -> String {
    let link = w.link(Some(&w.member_key_id())).await;
    let c = core.clone();
    let enrolled = blocking(move || {
        c.preview_enrollment(link.clone())?;
        c.enroll(link, DEVICE_NAME.into())
    })
    .await
    .expect("enrolled");
    w.endorse(&enrolled.device_id, &enrolled.device_fingerprint)
        .await;
    let c = core.clone();
    assert_eq!(
        blocking(move || c.poll_approval()).await.unwrap(),
        ApprovalState::Active
    );
    enrolled.device_id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_are_wrapped_a_failing_keystore_changes_nothing_and_a_lost_one_means_enrolling_again(
) {
    support::init_logging();
    let w = World::new().await;
    let tmp = tempfile::tempdir().unwrap();
    let phone = FakePhone::new();
    let core = phone_core(tmp.path(), phone.clone(), Some(explicit));
    enroll_and_approve(&w, &core).await;
    core.start().unwrap();
    // The inbox key is made once the runtime runs.
    let state = core.state_dir().to_owned();
    support::eventually("the inbox key", async || {
        state.join("inbox.key").exists().then_some(())
    })
    .await;
    core.stop();

    // Neither key is in the clear: both start with the wrapped marker, and
    // the XOR the fake Keystore applies is the only thing between them and
    // the bytes (a real one is AES-GCM).
    for name in ["device.key", "inbox.key"] {
        let bytes = std::fs::read(state.join(name)).unwrap();
        assert!(bytes.starts_with(MAGIC), "{name} is not wrapped");
        assert_eq!(bytes.len(), MAGIC.len() + 32, "{name}");
    }

    // A Keystore that fails now: the phone stays enrolled, nothing is cleared.
    phone.with(|s| s.keystore_failing = true);
    let again = phone_core(tmp.path(), phone.clone(), Some(explicit));
    assert!(again.status().enrolled, "{:?}", again.status());
    drop(again);
    assert!(state.join("device.key").exists());

    // A Keystore key that is gone: the phone has lost its keys. It is not
    // enrolled any more, says why, and holds no key file.
    phone.with(|s| {
        s.keystore_failing = false;
        s.keystore_gone = true;
    });
    // The first core has finished with the state folder (it holds its lock
    // until its runtime has stopped).
    drop(core);
    let lost = support::eventually("the lost keys are noticed", async || {
        let c = phone_core(tmp.path(), phone.clone(), Some(explicit));
        (!c.status().enrolled).then_some(c)
    })
    .await;
    let s = lost.status();
    assert!(!s.enrolled && !s.active, "{s:?}");
    assert_eq!(s.problem.as_deref(), Some("keys_lost"), "{s:?}");
    assert_eq!(s.headline, "Faro lost this phone's keys");
    assert!(!state.join("device.key").exists());
    assert!(!state.join("inbox.key").exists());
    assert!(!state.join("enrollment.json").exists());

    // The Keystore makes a new key, and the phone enrolls again.
    phone.with(|s| s.keystore_gone = false);
    let device = enroll_and_approve(&w, &lost).await;
    assert!(lost.status().active);
    assert!(std::fs::read(state.join("device.key"))
        .unwrap()
        .starts_with(MAGIC));
    assert!(!device.is_empty());
}

/// Clearing an enrollment waits until the outbox is closed, on every
/// platform: an SQLite call can't be cancelled, so one of a core that is
/// already gone can still have the database open. A connection of the test's
/// that holds the write lock keeps such a call going here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enrollment_is_not_cleared_while_its_outbox_is_open() {
    support::init_logging();
    let w = World::new().await;
    let tmp = tempfile::tempdir().unwrap();
    let phone = FakePhone::new();
    let core = phone_core(tmp.path(), phone.clone(), Some(explicit));
    let first = enroll_and_approve(&w, &core).await;
    core.start().unwrap();
    support::eventually("the runtime", async || {
        (!w.stored_kinds(&first).await.is_empty()).then_some(())
    })
    .await;
    let state = core.state_dir().to_owned();
    let outbox = state.join("outbox.sqlite3");

    let other = rusqlite::Connection::open(&outbox).unwrap();
    other
        .busy_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    // The shutdown event waits for the lock, for up to five seconds, and the
    // core is dropped meanwhile.
    core.stop();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    drop(core);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    phone.with(|s| s.keystore_gone = true);
    let c = phone_core(tmp.path(), phone.clone(), Some(explicit));
    assert!(c.status().enrolled, "cleared under an open outbox");
    assert!(outbox.exists() && state.join("device.key").exists());
    drop(c);

    // Closed, it is cleared whole, and the next enrollment has its own.
    other.execute_batch("ROLLBACK").unwrap();
    drop(other);
    let lost = support::eventually("the lost keys are noticed", async || {
        let c = phone_core(tmp.path(), phone.clone(), Some(explicit));
        (!c.status().enrolled).then_some(c)
    })
    .await;
    let mut left: Vec<_> = std::fs::read_dir(&state)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, ["retired.json", "service.lock"]);
    phone.with(|s| s.keystore_gone = false);
    assert_ne!(enroll_and_approve(&w, &lost).await, first);
}

/// Clearing was cut short (the app was killed, or a file couldn't be
/// removed), so the old outbox and endorsement are still there: the next
/// enrollment discards them instead of being refused by the outbox for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_earlier_enrollment_left_does_not_stop_the_next() {
    support::init_logging();
    let w = World::new().await;
    let tmp = tempfile::tempdir().unwrap();
    let phone = FakePhone::new();
    let core = phone_core(tmp.path(), phone.clone(), Some(explicit));
    let first = enroll_and_approve(&w, &core).await;
    let state = core.state_dir().to_owned();
    std::fs::remove_file(state.join("enrollment.json")).unwrap();
    assert!(state.join("outbox.sqlite3").exists() && state.join("endorsement.json").exists());

    let again = enroll_and_approve(&w, &core).await;
    assert_ne!(again, first);
    assert!(core.status().active);

    // The next start does it too, for a phone that isn't enrolled again.
    std::fs::remove_file(state.join("enrollment.json")).unwrap();
    drop(core);
    let core = phone_core(tmp.path(), phone, Some(explicit));
    assert!(!core.status().enrolled);
    assert!(!state.join("outbox.sqlite3").exists() && !state.join("device.key").exists());
}
