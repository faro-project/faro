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

    let s = core.bio_status(&id, "ally").unwrap();
    assert_eq!(s.available, BioAvailability::Ready);
    assert_eq!(s.method, Some(BioMethod::TouchId));
    assert!(!s.enabled);
    assert_eq!(
        core.bio_unlock(&id, "ally").unwrap_err().code,
        "bio_not_enabled"
    );
    assert_eq!(bio.asked.load(Ordering::SeqCst), 0);

    let s = core.bio_enable(&id, "ally", &key(7)).unwrap();
    assert!(s.enabled);
    // Each key is its own choice.
    assert!(!core.bio_status(&id, "member").unwrap().enabled);
    assert_eq!(bio_keys(&app), vec![format!("bio:{id}:ally")]);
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
    assert!(app.accounts_json().contains("\"bio\""));

    let got = core.bio_unlock(&id, "ally").unwrap();
    assert_eq!(got.secret, key(7));
    assert_eq!(bio.asked.load(Ordering::SeqCst), 1);
    assert_eq!(bio.reasons.lock().unwrap()[0], "unlock your keys");
    // The secret never shows in a debug print.
    assert!(!format!("{got:?}").contains(&key(7)));

    // The next run of the app still has it, and still asks.
    drop(core);
    let core = app.core();
    assert!(core.bio_status(&id, "ally").unwrap().enabled);
    assert_eq!(core.bio_unlock(&id, "ally").unwrap().secret, key(7));
    assert_eq!(bio.asked.load(Ordering::SeqCst), 2);

    // Turning it on again replaces the copy.
    core.bio_enable(&id, "ally", &key(9)).unwrap();
    assert_eq!(core.bio_unlock(&id, "ally").unwrap().secret, key(9));

    // Turning it off deletes the copy.
    let s = core.bio_disable(&id, "ally").unwrap();
    assert!(!s.enabled);
    assert!(bio_keys(&app).is_empty());
    assert!(!app.accounts_json().contains("\"ally\""));
    assert_eq!(
        core.bio_unlock(&id, "ally").unwrap_err().code,
        "bio_not_enabled"
    );
    // Turning off what is already off is fine.
    assert!(!core.bio_disable(&id, "ally").unwrap().enabled);
}

#[tokio::test]
async fn a_cancelled_check_keeps_the_copy_and_a_dead_one_deletes_it() {
    let inst = instance(None).await;
    let app = App::desktop();
    let bio = app.bio.clone().unwrap();
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    core.bio_enable(&id, "member", &key(1)).unwrap();
    core.bio_enable(&id, "ally", &key(2)).unwrap();

    // The person pressed Cancel.
    *bio.answer.lock().unwrap() = Err(BioError::Cancelled);
    assert_eq!(
        core.bio_unlock(&id, "member").unwrap_err().code,
        "bio_cancelled"
    );
    assert!(core.bio_status(&id, "member").unwrap().enabled);

    // The sensor is locked out for now.
    *bio.answer.lock().unwrap() = Err(BioError::Unavailable);
    assert_eq!(
        core.bio_unlock(&id, "member").unwrap_err().code,
        "bio_unavailable"
    );
    assert!(core.bio_status(&id, "member").unwrap().enabled);

    // Something went wrong that says nothing about the copy.
    *bio.answer.lock().unwrap() = Err(BioError::Failed("-1".into()));
    assert_eq!(
        core.bio_unlock(&id, "member").unwrap_err().code,
        "bio_failed"
    );
    assert_eq!(bio_keys(&app).len(), 2);

    // A fingerprint was added or removed: the device's key is gone for
    // good, and so is this copy. The other key's copy is its own.
    *bio.answer.lock().unwrap() = Err(BioError::Invalidated);
    assert_eq!(
        core.bio_unlock(&id, "member").unwrap_err().code,
        "bio_invalidated"
    );
    assert!(!core.bio_status(&id, "member").unwrap().enabled);
    assert_eq!(bio_keys(&app), vec![format!("bio:{id}:ally")]);
    *bio.answer.lock().unwrap() = Ok(());
    assert_eq!(
        core.bio_unlock(&id, "member").unwrap_err().code,
        "bio_not_enabled"
    );
    assert_eq!(core.bio_unlock(&id, "ally").unwrap().secret, key(2));
}

#[tokio::test]
async fn a_copy_opens_only_for_what_it_was_sealed_for() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    core.bio_enable(&id, "member", &key(1)).unwrap();
    core.bio_enable(&id, "ally", &key(2)).unwrap();

    // Someone who can write to the secret store puts the member copy where
    // the ally one goes. The device refuses it, and it is deleted.
    let member = faro_ally::SecretStore::get(&*app.secrets, &format!("bio:{id}:member"))
        .unwrap()
        .unwrap();
    faro_ally::SecretStore::set(&*app.secrets, &format!("bio:{id}:ally"), &member).unwrap();
    assert_eq!(
        core.bio_unlock(&id, "ally").unwrap_err().code,
        "bio_invalidated"
    );
    assert!(!core.bio_status(&id, "ally").unwrap().enabled);
    assert_eq!(core.bio_unlock(&id, "member").unwrap().secret, key(1));

    // A copy that was lost, or isn't one: there is none.
    faro_ally::SecretStore::set(&*app.secrets, &format!("bio:{id}:member"), "not base64 !")
        .unwrap();
    assert_eq!(
        core.bio_unlock(&id, "member").unwrap_err().code,
        "bio_not_enabled"
    );
    assert!(!core.bio_status(&id, "member").unwrap().enabled);
    assert!(bio_keys(&app).is_empty());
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
        core.bio_enable(&account.id, "ally", &key(1))
            .unwrap_err()
            .code,
        "not_signed_in"
    );
    assert_eq!(
        core.bio_unlock(&account.id, "ally").unwrap_err().code,
        "not_signed_in"
    );
    assert!(!core.bio_status(&account.id, "ally").unwrap().enabled);
    assert_eq!(
        core.bio_status("acct_nobody", "ally").unwrap_err().code,
        "no_such_account"
    );

    let id = signed_in(&core, &inst).await;
    for (kind, secret) in [
        ("device", key(1)),
        ("", key(1)),
        ("ally", String::new()),
        ("ally", "not base64 !".to_owned()),
        // More than any key the pages hold.
        ("ally", b64_encode(&[1u8; 257])),
    ] {
        assert_eq!(
            core.bio_enable(&id, kind, &secret).unwrap_err().code,
            "invalid_key",
            "{kind} {secret}"
        );
    }
    assert_eq!(
        core.bio_status(&id, "device").unwrap_err().code,
        "invalid_key"
    );
    assert!(bio_keys(&app).is_empty());
}

#[tokio::test]
async fn signing_out_removing_or_losing_the_session_deletes_the_copies() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;

    // Signing out.
    core.bio_enable(&id, "member", &key(1)).unwrap();
    core.bio_enable(&id, "ally", &key(2)).unwrap();
    assert_eq!(bio_keys(&app).len(), 2);
    core.account_sign_out(&id).await.unwrap();
    assert!(app.secrets.keys().is_empty());
    assert!(!core.bio_status(&id, "ally").unwrap().enabled);

    // Signing in again doesn't bring them back.
    core.signin_start(&id, ALLY_EMAIL).await.unwrap();
    let token = inst.mailed_token(ALLY_EMAIL).await;
    core.signin_finish(&inst.pasted(&token)).await.unwrap();
    assert!(!core.bio_status(&id, "ally").unwrap().enabled);
    assert_eq!(
        core.bio_unlock(&id, "ally").unwrap_err().code,
        "bio_not_enabled"
    );

    // The session is ended from a browser.
    core.bio_enable(&id, "ally", &key(2)).unwrap();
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
    assert!(!core.bio_status(&id, "ally").unwrap().enabled);

    // Removing the account.
    core.signin_start(&id, ALLY_EMAIL).await.unwrap();
    let token = inst.mailed_token(ALLY_EMAIL).await;
    core.signin_finish(&inst.pasted(&token)).await.unwrap();
    core.bio_enable(&id, "ally", &key(2)).unwrap();
    core.account_remove(&id).await.unwrap();
    assert!(app.secrets.keys().is_empty());
}

#[tokio::test]
async fn the_same_person_signing_in_again_keeps_the_copy_and_someone_else_does_not() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    core.bio_enable(&id, "ally", &key(2)).unwrap();

    // Pat confirms it's them (to delete the account, say).
    core.signin_start(&id, ALLY_EMAIL).await.unwrap();
    let token = inst.mailed_token(ALLY_EMAIL).await;
    core.signin_finish(&inst.pasted(&token)).await.unwrap();
    assert_eq!(core.bio_unlock(&id, "ally").unwrap().secret, key(2));

    // Sam signs in to the same account in the app. Pat's key isn't Sam's
    // to unlock with Sam's finger.
    core.signin_start(&id, MEMBER_EMAIL).await.unwrap();
    let token = inst.mailed_token(MEMBER_EMAIL).await;
    let a = core.signin_finish(&inst.pasted(&token)).await.unwrap();
    assert_eq!(a.user.as_ref().unwrap().id, inst.member.as_str());
    assert!(bio_keys(&app).is_empty());
    assert!(!core.bio_status(&id, "ally").unwrap().enabled);
    assert_eq!(
        core.bio_unlock(&id, "ally").unwrap_err().code,
        "bio_not_enabled"
    );
}

#[tokio::test]
async fn a_device_without_a_sensor_offers_nothing() {
    let inst = instance(None).await;

    // No secure hardware, or a build that keeps secrets in a file.
    let mut app = App::desktop();
    app.bio = None;
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    let s = core.bio_status(&id, "ally").unwrap();
    assert_eq!(s.available, BioAvailability::Unavailable);
    assert_eq!(s.method, None);
    assert!(!s.enabled);
    assert_eq!(
        core.bio_enable(&id, "ally", &key(1)).unwrap_err().code,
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
        core.bio_status(&id, "ally").unwrap().available,
        BioAvailability::NotSetUp
    );
    assert_eq!(
        core.bio_enable(&id, "ally", &key(1)).unwrap_err().code,
        "bio_unavailable"
    );
    assert!(bio_keys(&app).is_empty());
}
