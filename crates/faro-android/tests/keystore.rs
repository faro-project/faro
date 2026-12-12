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
