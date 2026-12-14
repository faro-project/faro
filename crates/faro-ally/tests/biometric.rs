//! Unlocking keys with a fingerprint or face (docs/ALLY-APP.md §9.3): the
//! sealed copy the core keeps, who it opens for, and when it is deleted.

mod support;

use faro_ally::{BioAvailability, BioDevice, BioError, BioMethod};
use faro_proto::encoding::{b64_decode, b64_encode};
use std::sync::atomic::Ordering;
use support::*;

const MEMBER_EMAIL: &str = "sam@example.org";

/// What the pages hand over: an unlocked key's secret bytes.
fn key(fill: u8) -> String {
    b64_encode(&[fill; 32])
}

fn bio_keys(app: &App) -> Vec<String> {
    let mut keys: Vec<String> = app
        .secrets
        .keys()
        .into_iter()
        .filter(|k| k.starts_with("bio:"))
        .collect();
    keys.sort();
    keys
}

#[tokio::test]
async fn a_key_is_kept_sealed_and_opens_for_the_person() {
    let inst = instance(None).await;
    let app = App::desktop();
    let bio = app.bio.clone().unwrap();
    let core = app.core();
    let id = signed_in(&core, &inst).await;

    let s = core.bio_status(&id).unwrap();
    assert_eq!(s.available, BioAvailability::Ready);
    assert_eq!(s.method, Some(BioMethod::TouchId));
    assert!(!s.enabled);
    assert_eq!(core.bio_unlock(&id).unwrap_err().code, "bio_not_enabled");
    assert_eq!(bio.asked.load(Ordering::SeqCst), 0);

    let s = core.bio_enable(&id, &key(7)).unwrap();
    assert!(s.enabled);
    // One copy for the account: an account has one key set.
    assert!(core.bio_status(&id).unwrap().enabled);
    assert_eq!(bio_keys(&app), vec![format!("bio:{id}")]);
    // Turning it on asked nothing: the person had just typed the passphrase.
    assert_eq!(bio.asked.load(Ordering::SeqCst), 0);

    // What is kept is not the key, in the secret store or on disk.
    let kept = app.secrets.keys();
    let plain = key(7);
    for k in &kept {
        let v = faro_ally::SecretStore::get(&*app.secrets, k)
            .unwrap()
            .unwrap();
        assert!(!v.contains(&plain), "{k}");
        if k.starts_with("bio:") {
            let sealed = b64_decode(&v).unwrap();
            assert!(!sealed.windows(32).any(|w| w == [7u8; 32]));
        }
    }
    assert!(!app.everything_on_disk().contains(&plain));
    // The list of accounts records only that there is a copy.
    assert!(app.accounts_json().contains("\"bio_copy\": true"));

    let got = core.bio_unlock(&id).unwrap();
    assert_eq!(got.secret, key(7));
    assert_eq!(bio.asked.load(Ordering::SeqCst), 1);
    assert_eq!(bio.reasons.lock().unwrap()[0], "unlock your keys");
    // The secret never shows in a debug print.
    assert!(!format!("{got:?}").contains(&key(7)));

    // The next run of the app still has it, and still asks.
    drop(core);
    let core = app.core();
    assert!(core.bio_status(&id).unwrap().enabled);
    assert_eq!(core.bio_unlock(&id).unwrap().secret, key(7));
    assert_eq!(bio.asked.load(Ordering::SeqCst), 2);

    // Turning it on again replaces the copy.
    core.bio_enable(&id, &key(9)).unwrap();
    assert_eq!(core.bio_unlock(&id).unwrap().secret, key(9));

    // Turning it off deletes the copy.
    let s = core.bio_disable(&id).unwrap();
    assert!(!s.enabled);
    assert!(bio_keys(&app).is_empty());
    assert!(app.accounts_json().contains("\"bio_copy\": false"));
    assert_eq!(core.bio_unlock(&id).unwrap_err().code, "bio_not_enabled");
    // Turning off what is already off is fine.
    assert!(!core.bio_disable(&id).unwrap().enabled);
}

#[tokio::test]
async fn a_cancelled_check_keeps_the_copy_and_a_dead_one_deletes_it() {
    let inst = instance(None).await;
    let app = App::desktop();
    let bio = app.bio.clone().unwrap();
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    core.bio_enable(&id, &key(1)).unwrap();

    // The person pressed Cancel.
    *bio.answer.lock().unwrap() = Err(BioError::Cancelled);
    assert_eq!(core.bio_unlock(&id).unwrap_err().code, "bio_cancelled");
    assert!(core.bio_status(&id).unwrap().enabled);

    // The sensor is locked out for now.
    *bio.answer.lock().unwrap() = Err(BioError::Unavailable);
    assert_eq!(core.bio_unlock(&id).unwrap_err().code, "bio_unavailable");
    assert!(core.bio_status(&id).unwrap().enabled);

    // Something went wrong that says nothing about the copy.
    *bio.answer.lock().unwrap() = Err(BioError::Failed("-1".into()));
    assert_eq!(core.bio_unlock(&id).unwrap_err().code, "bio_failed");
    assert_eq!(bio_keys(&app).len(), 1);

    // A fingerprint was added or removed: the device's key is gone for
    // good, and so is this copy.
    *bio.answer.lock().unwrap() = Err(BioError::Invalidated);
    assert_eq!(core.bio_unlock(&id).unwrap_err().code, "bio_invalidated");
    assert!(!core.bio_status(&id).unwrap().enabled);
    assert!(bio_keys(&app).is_empty());
    *bio.answer.lock().unwrap() = Ok(());
    assert_eq!(core.bio_unlock(&id).unwrap_err().code, "bio_not_enabled");
}

#[tokio::test]
async fn a_copy_opens_only_for_what_it_was_sealed_for() {
    let inst = instance(None).await;
    let app = App::desktop();
    let bio = app.bio.clone().unwrap();
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    core.bio_enable(&id, &key(1)).unwrap();

    // Someone who can write to the secret store puts a copy sealed for
    // another account there. The device refuses it, and it is deleted.
    let other =
        faro_ally::Biometrics::seal(&*bio, "acct_x", &[1u8; 32], b"another account").unwrap();
    faro_ally::SecretStore::set(&*app.secrets, &format!("bio:{id}"), &b64_encode(&other)).unwrap();
    assert_eq!(core.bio_unlock(&id).unwrap_err().code, "bio_invalidated");
    assert!(!core.bio_status(&id).unwrap().enabled);

    // A copy that was lost, or isn't one: there is none.
    core.bio_enable(&id, &key(1)).unwrap();
    faro_ally::SecretStore::set(&*app.secrets, &format!("bio:{id}"), "not base64 !").unwrap();
    assert_eq!(core.bio_unlock(&id).unwrap_err().code, "bio_not_enabled");
    assert!(!core.bio_status(&id).unwrap().enabled);
    assert!(bio_keys(&app).is_empty());
}

/// An older version kept a copy of each of a person's two keys, under a name
/// for each. They hold keys that no longer exist and can never be opened, so
/// the first run of this version deletes them, recorded or not.
#[tokio::test]
async fn copies_kept_under_the_old_per_kind_names_are_deleted() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    core.bio_enable(&id, &key(1)).unwrap();
    drop(core);

    // The file as the old version wrote it, and its copies in the keychain
    // (one the record lost, as can happen).
    let json = app
        .accounts_json()
        .replace("\"bio_copy\": true", "\"bio\": [\"member\"]");
    assert!(json.contains("\"bio\": [\"member\"]"), "{json}");
    std::fs::write(app.dir.join("accounts.json"), json).unwrap();
    let secrets = &*app.secrets;
    faro_ally::SecretStore::delete(secrets, &format!("bio:{id}")).unwrap();
    for kind in ["member", "ally"] {
        faro_ally::SecretStore::set(secrets, &format!("bio:{id}:{kind}"), "c2VhbGVk").unwrap();
    }
    assert_eq!(bio_keys(&app).len(), 2);

    let core = app.core();
    assert!(bio_keys(&app).is_empty(), "{:?}", app.secrets.keys());
    // Other secrets stay: the session is still there.
    assert!(app.secrets.keys().iter().any(|k| k.starts_with("token:")));
    assert!(!core.bio_status(&id).unwrap().enabled);
    assert_eq!(core.bio_unlock(&id).unwrap_err().code, "bio_not_enabled");
    // The file no longer carries the old field, so this runs once.
    assert!(!app.accounts_json().contains("\"bio\""));
    // And a new copy works as usual.
    core.bio_enable(&id, &key(5)).unwrap();
    assert_eq!(core.bio_unlock(&id).unwrap().secret, key(5));
}

#[tokio::test]
async fn only_a_key_from_a_signed_in_account_is_kept() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let probe = core.instance_probe(&inst.url).await.unwrap();
    let account = core
        .account_add(&inst.url, &probe.instance_id)
        .await
        .unwrap();
    assert_eq!(
        core.bio_enable(&account.id, &key(1)).unwrap_err().code,
        "not_signed_in"
    );
    assert_eq!(
        core.bio_unlock(&account.id).unwrap_err().code,
        "not_signed_in"
    );
    assert!(!core.bio_status(&account.id).unwrap().enabled);
    assert_eq!(
        core.bio_status("acct_nobody").unwrap_err().code,
        "no_such_account"
    );

    let id = signed_in(&core, &inst).await;
    for secret in [
        String::new(),
        "not base64 !".to_owned(),
        // Not a seed: too short, too long (the old 64-byte member keys).
        b64_encode(&[1u8; 31]),
        b64_encode(&[1u8; 33]),
        b64_encode(&[1u8; 64]),
    ] {
        assert_eq!(
            core.bio_enable(&id, &secret).unwrap_err().code,
            "invalid_key",
            "{secret}"
        );
    }
    assert!(bio_keys(&app).is_empty());
}

#[tokio::test]
async fn signing_out_removing_or_losing_the_session_deletes_the_copies() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;

    // Signing out.
    core.bio_enable(&id, &key(1)).unwrap();
    assert_eq!(bio_keys(&app).len(), 1);
    core.account_sign_out(&id).await.unwrap();
    assert!(app.secrets.keys().is_empty());
    assert!(!core.bio_status(&id).unwrap().enabled);

    // Signing in again doesn't bring them back.
    core.signin_start(&id, ALLY_EMAIL).await.unwrap();
    let token = inst.mailed_token(ALLY_EMAIL).await;
    core.signin_finish(&inst.pasted(&token)).await.unwrap();
    assert!(!core.bio_status(&id).unwrap().enabled);
    assert_eq!(core.bio_unlock(&id).unwrap_err().code, "bio_not_enabled");

    // The session is ended from a browser.
    core.bio_enable(&id, &key(2)).unwrap();
    let list = inst.t.get("/v1/me/sessions", Some(&inst.pat.session)).await;
    let sid = list
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["kind"] == "app")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = inst
        .t
        .call(
            axum::http::Method::DELETE,
            &format!("/v1/me/sessions/{sid}"),
            None,
            Some(&inst.pat.session),
        )
        .await;
    assert_eq!(r.status.as_u16(), 204);
    let r = core.api(&id, "GET", "/v1/me", None, None).await.unwrap();
    assert_eq!(r.status, 401);
    assert!(app.secrets.keys().is_empty());
    assert!(!core.bio_status(&id).unwrap().enabled);

    // Removing the account.
    core.signin_start(&id, ALLY_EMAIL).await.unwrap();
    let token = inst.mailed_token(ALLY_EMAIL).await;
    core.signin_finish(&inst.pasted(&token)).await.unwrap();
    core.bio_enable(&id, &key(2)).unwrap();
    core.account_remove(&id).await.unwrap();
    assert!(app.secrets.keys().is_empty());

    // Each time the copy went, the device key behind it was told to go too
    // (on Windows and Android it lives outside the copy).
    let bio = app.bio.as_ref().unwrap();
    assert_eq!(
        bio.discarded
            .lock()
            .unwrap()
            .iter()
            .filter(|a| **a == id)
            .count(),
        3
    );
}

#[tokio::test]
async fn the_same_person_signing_in_again_keeps_the_copy_and_someone_else_does_not() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    core.bio_enable(&id, &key(2)).unwrap();

    // Pat confirms it's them (to delete the account, say).
    core.signin_start(&id, ALLY_EMAIL).await.unwrap();
    let token = inst.mailed_token(ALLY_EMAIL).await;
    core.signin_finish(&inst.pasted(&token)).await.unwrap();
    assert_eq!(core.bio_unlock(&id).unwrap().secret, key(2));

    // Sam signs in to the same account in the app. Pat's key isn't Sam's
    // to unlock with Sam's finger.
    core.signin_start(&id, MEMBER_EMAIL).await.unwrap();
    let token = inst.mailed_token(MEMBER_EMAIL).await;
    let a = core.signin_finish(&inst.pasted(&token)).await.unwrap();
    assert_eq!(a.user.as_ref().unwrap().id, inst.member.as_str());
    assert!(bio_keys(&app).is_empty());
    assert!(!core.bio_status(&id).unwrap().enabled);
    assert_eq!(core.bio_unlock(&id).unwrap_err().code, "bio_not_enabled");
}

#[tokio::test]
async fn a_device_without_a_sensor_offers_nothing() {
    let inst = instance(None).await;

    // No secure hardware, or a build that keeps secrets in a file.
    let mut app = App::desktop();
    app.bio = None;
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    let s = core.bio_status(&id).unwrap();
    assert_eq!(s.available, BioAvailability::Unavailable);
    assert_eq!(s.method, None);
    assert!(!s.enabled);
    assert_eq!(
        core.bio_enable(&id, &key(1)).unwrap_err().code,
        "bio_unavailable"
    );
    assert!(bio_keys(&app).is_empty());

    // A sensor with no fingerprint enrolled: nothing to turn on yet.
    let app = App::desktop();
    let bio = app.bio.clone().unwrap();
    *bio.device.lock().unwrap() = BioDevice {
        available: BioAvailability::NotSetUp,
        method: Some(BioMethod::TouchId),
    };
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    assert_eq!(
        core.bio_status(&id).unwrap().available,
        BioAvailability::NotSetUp
    );
    assert_eq!(
        core.bio_enable(&id, &key(1)).unwrap_err().code,
        "bio_unavailable"
    );
    assert!(bio_keys(&app).is_empty());
}

// -- Android: the Keystore key behind `BiometricPrompt` ------------------------

mod android {
    use super::*;
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
    use faro_ally::android_bio::{Keystore, KeystoreBiometrics, Prompt, Rejection};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    /// The Keystore and the person at the prompt: a key per account that
    /// `seal` makes anew, and an answer given to every question.
    #[derive(Default)]
    pub struct Phone {
        keys: Mutex<BTreeMap<String, [u8; 32]>>,
        pub answer: Mutex<Option<Rejection>>,
        pub asked: Mutex<Vec<String>>,
        pub deleted: Mutex<Vec<String>>,
    }

    impl Phone {
        /// Another fingerprint is enrolled: Android invalidates every key
        /// that asked for it.
        pub fn enrol(&self) {
            self.keys.lock().unwrap().clear();
        }

        fn cipher(&self, account: &str) -> Option<ChaCha20Poly1305> {
            self.keys
                .lock()
                .unwrap()
                .get(account)
                .map(|k| ChaCha20Poly1305::new(Key::from_slice(k)))
        }
    }

    /// The phone, shared between the core and the test.
    pub struct Shared(Arc<Phone>);

    impl std::ops::Deref for Shared {
        type Target = Phone;
        fn deref(&self) -> &Phone {
            &self.0
        }
    }

    impl Keystore for Shared {
        fn status(&self) -> Result<String, Rejection> {
            Ok("ready".into())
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
            self.asked.lock().unwrap().push(prompt.title.clone());
            if let Some(r) = self.answer.lock().unwrap().clone() {
                return Err(r);
            }
            let iv = [3u8; 12];
            let boxed = self
                .cipher(account)
                .unwrap()
                .encrypt(Nonce::from_slice(&iv), Payload { msg: secret, aad })
                .unwrap();
            Ok((iv.to_vec(), boxed))
        }

        fn open(
            &self,
            account: &str,
            iv: &[u8],
            boxed: &[u8],
            aad: &[u8],
            prompt: &Prompt,
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, Rejection> {
            let cipher = self.cipher(account).ok_or_else(|| {
                Rejection::new("invalidated", "KeyPermanentlyInvalidatedException")
            })?;
            self.asked.lock().unwrap().push(prompt.title.clone());
            if let Some(r) = self.answer.lock().unwrap().clone() {
                return Err(r);
            }
            cipher
                .decrypt(Nonce::from_slice(iv), Payload { msg: boxed, aad })
                .map(zeroize::Zeroizing::new)
                .map_err(|_| Rejection::new("invalidated", "AEADBadTagException"))
        }

        fn delete(&self, account: &str) {
            self.keys.lock().unwrap().remove(account);
            self.deleted.lock().unwrap().push(account.into());
        }
    }

    fn android_app() -> (App, Arc<Phone>) {
        let phone = Arc::new(Phone::default());
        let mut app = App::desktop();
        app.bio = None;
        app.device_bio = Some(Arc::new(KeystoreBiometrics(Shared(phone.clone()))));
        (app, phone)
    }

    #[tokio::test]
    async fn turning_it_on_asks_once_and_each_unlock_asks_again() {
        let inst = instance(None).await;
        let (app, phone) = android_app();
        let core = app.core();
        let id = signed_in(&core, &inst).await;

        let s = core.bio_status(&id).unwrap();
        assert_eq!(s.available, BioAvailability::Ready);
        assert_eq!(s.method, Some(BioMethod::AndroidBiometric));

        assert!(core.bio_enable(&id, &key(7)).unwrap().enabled);
        assert_eq!(phone.asked.lock().unwrap().len(), 1);
        let kept = faro_ally::SecretStore::get(&*app.secrets, &format!("bio:{id}"))
            .unwrap()
            .unwrap();
        let sealed = b64_decode(&kept).unwrap();
        assert!(sealed.starts_with(b"FAN1"));
        assert!(!sealed.windows(32).any(|w| w == [7u8; 32]));

        assert_eq!(core.bio_unlock(&id).unwrap().secret, key(7));
        assert_eq!(core.bio_unlock(&id).unwrap().secret, key(7));
        let asked = phone.asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 3);
        assert_eq!(asked[1], "Unlock your keys");
    }

    #[tokio::test]
    async fn saying_no_when_turning_it_on_keeps_nothing() {
        let inst = instance(None).await;
        let (app, phone) = android_app();
        let core = app.core();
        let id = signed_in(&core, &inst).await;

        // The person pressed Cancel on the prompt (USER_CANCELED).
        *phone.answer.lock().unwrap() = Some(Rejection::new("prompt", "10"));
        assert_eq!(
            core.bio_enable(&id, &key(1)).unwrap_err().code,
            "bio_cancelled"
        );
        assert!(bio_keys(&app).is_empty());
        assert!(!core.bio_status(&id).unwrap().enabled);
        // The key made for it went too.
        assert_eq!(*phone.deleted.lock().unwrap(), vec![id.clone()]);

        // Locked out after too many tries: not now, and nothing kept.
        *phone.answer.lock().unwrap() = Some(Rejection::new("prompt", "7"));
        assert_eq!(
            core.bio_enable(&id, &key(1)).unwrap_err().code,
            "bio_unavailable"
        );
        assert!(bio_keys(&app).is_empty());
    }

    #[tokio::test]
    async fn a_new_fingerprint_deletes_the_copy_and_asks_for_the_passphrase() {
        let inst = instance(None).await;
        let (app, phone) = android_app();
        let core = app.core();
        let id = signed_in(&core, &inst).await;
        core.bio_enable(&id, &key(4)).unwrap();

        // Cancelling the unlock keeps the copy.
        *phone.answer.lock().unwrap() = Some(Rejection::new("prompt", "13"));
        assert_eq!(core.bio_unlock(&id).unwrap_err().code, "bio_cancelled");
        assert!(core.bio_status(&id).unwrap().enabled);
        *phone.answer.lock().unwrap() = None;

        phone.enrol();
        let asked = phone.asked.lock().unwrap().len();
        assert_eq!(core.bio_unlock(&id).unwrap_err().code, "bio_invalidated");
        // Known before the prompt: the person wasn't asked for nothing.
        assert_eq!(phone.asked.lock().unwrap().len(), asked);
        assert!(bio_keys(&app).is_empty());
        assert!(!core.bio_status(&id).unwrap().enabled);
        assert!(phone.deleted.lock().unwrap().contains(&id));

        // Turning it on again works with a new key.
        core.bio_enable(&id, &key(5)).unwrap();
        assert_eq!(core.bio_unlock(&id).unwrap().secret, key(5));

        // Turning it off deletes the key as well as the copy.
        let before = phone.deleted.lock().unwrap().len();
        core.bio_disable(&id).unwrap();
        assert_eq!(phone.deleted.lock().unwrap().len(), before + 1);
        assert!(bio_keys(&app).is_empty());
    }
}
