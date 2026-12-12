//! Where the secrets are kept on Linux: the choice is made at the first
//! start, written to `accounts.json`, and changed only when the person
//! moves the secrets (docs/ALLY-APP.md §9.6).

mod support;

use faro_ally::{
    AppInfo, Core, CoreOptions, FileSecrets, Keyring, KeyringError, PlacedSecrets, SecretPlace,
    SecretStore,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use support::Recorder;
use zeroize::Zeroizing;

#[derive(Default)]
struct FakeKeyring {
    items: Mutex<BTreeMap<String, String>>,
    running: AtomicBool,
}

/// The core owns its store, so the test keeps a handle on the same fake.
struct Handle(Arc<FakeKeyring>);

impl Keyring for Handle {
    fn available(&self) -> bool {
        self.0.running.load(Ordering::SeqCst)
    }
    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, KeyringError> {
        if !self.available() {
            return Err(KeyringError::Absent);
        }
        Ok(self
            .0
            .items
            .lock()
            .unwrap()
            .get(key)
            .map(|v| Zeroizing::new(v.clone())))
    }
    fn set(&self, key: &str, value: &str) -> Result<(), KeyringError> {
        if !self.available() {
            return Err(KeyringError::Absent);
        }
        self.0
            .items
            .lock()
            .unwrap()
            .insert(key.to_owned(), value.to_owned());
        Ok(())
    }
    fn delete(&self, key: &str) -> Result<(), KeyringError> {
        self.0.items.lock().unwrap().remove(key);
        Ok(())
    }
    fn clear(&self) -> Result<(), KeyringError> {
        self.0.items.lock().unwrap().clear();
        Ok(())
    }
}

fn open(dir: &std::path::Path, keyring: &Arc<FakeKeyring>) -> Core {
    let secrets = PlacedSecrets::new(
        Handle(keyring.clone()),
        FileSecrets::new(dir.join("secrets.json")),
    );
    Core::open(CoreOptions {
        data_dir: dir.to_owned(),
        secrets: Arc::new(secrets),
        info: AppInfo {
            version: "0.0.0-test".into(),
            platform: "linux".into(),
            mobile: false,
            dev: true,
        },
        label: support::LABEL.into(),
        relay_url: None,
        push_tokens: None,
        biometrics: None,
        events: Arc::new(Recorder::default()),
        clock: Arc::new(support::now_ms),
    })
    .expect("core opens")
}

#[test]
fn no_keyring_means_a_file_until_one_appears_and_the_person_moves_the_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("data");
    let keyring = Arc::new(FakeKeyring::default());

    // The first start, with no keyring running: a file, and it is recorded.
    let core = open(&dir, &keyring);
    let status = core.secrets_status();
    assert_eq!(status.place, SecretPlace::File);
    assert!(!status.keyring_offered);
    let json = std::fs::read_to_string(dir.join("accounts.json")).unwrap();
    assert!(json.contains("\"secrets\": \"file\""), "{json}");
    drop(core);

    // A keyring starts later. The choice does not change by itself.
    keyring.running.store(true, Ordering::SeqCst);
    let core = open(&dir, &keyring);
    let status = core.secrets_status();
    assert_eq!(status.place, SecretPlace::File);
    assert!(status.keyring_offered);

    // The person accepts.
    let status = core.secrets_move_to_keyring().unwrap();
    assert_eq!(status.place, SecretPlace::Keyring);
    assert!(!status.keyring_offered);
    let json = std::fs::read_to_string(dir.join("accounts.json")).unwrap();
    assert!(json.contains("\"secrets\": \"keyring\""), "{json}");
    drop(core);

    // The next start keeps it, even if the keyring is gone for now.
    keyring.running.store(false, Ordering::SeqCst);
    let core = open(&dir, &keyring);
    assert_eq!(core.secrets_status().place, SecretPlace::Keyring);
}
