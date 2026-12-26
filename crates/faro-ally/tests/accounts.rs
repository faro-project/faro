//! Adding an instance, signing in, the pages' requests and store, and what
//! happens when the instance stops being the one that was added.

mod support;

use faro_ally::{Event, PendingLink, Problem, PushState};
use std::sync::atomic::Ordering;
use support::*;

#[tokio::test]
async fn add_an_instance_and_sign_in_with_the_pasted_link() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    assert_eq!(core.accounts_list().accounts.len(), 0);

    let probe = core.instance_probe(&inst.url).await.unwrap();
    assert_eq!(probe.instance_url, inst.url);
    assert_eq!(probe.instance_id, inst.t.instance_id().as_str());
    assert!(probe.supported);
    assert!(!probe.push_relay);
    // Probing changes nothing.
    assert_eq!(core.accounts_list().accounts.len(), 0);

    // The person confirmed one instance; the address now answers as another.
    let e = core
        .account_add(&inst.url, "inst_someone_else")
        .await
        .unwrap_err();
    assert_eq!(e.code, "instance_changed");

    let account = core
        .account_add(&inst.url, &probe.instance_id)
        .await
        .unwrap();
    assert!(account.id.starts_with("acct_") && account.id.len() == 21);
    assert!(!account.signed_in);
    assert_eq!(account.push, PushState::Unavailable);
    assert_eq!(
        core.accounts_list().active.as_deref(),
        Some(account.id.as_str())
    );
    // Adding it again answers with the same account.
    let again = core
        .account_add(&inst.url, &probe.instance_id)
        .await
        .unwrap();
    assert_eq!(again.id, account.id);
    assert_eq!(core.accounts_list().accounts.len(), 1);

    // Signed out: only what anyone may read.
    let e = core
        .api(&account.id, "GET", "/v1/me", None, None)
        .await
        .unwrap_err();
    assert_eq!(e.code, "not_signed_in");
    let wk = core
        .api(&account.id, "GET", "/.well-known/faro", None, None)
        .await
        .unwrap();
    assert_eq!(wk.status, 200);

    let pending = core.signin_start(&account.id, ALLY_EMAIL).await.unwrap();
    assert_eq!(pending.email, ALLY_EMAIL);
    assert_eq!(core.signin_pending(), vec![pending]);
    let token = inst.mailed_token(ALLY_EMAIL).await;
    // The email says an app asked, and never repeats the app's own label.
    let mail = inst.t.mailer.sent().last().unwrap().text.clone();
    assert!(mail.contains("Faro Ally app"), "{mail}");
    assert!(!mail.contains("Pat's Mac"), "{mail}");

    let a = core.signin_finish(&inst.pasted(&token)).await.unwrap();
    assert!(a.signed_in);
    assert_eq!(a.user.as_ref().unwrap().email, ALLY_EMAIL);
    assert_eq!(a.user.as_ref().unwrap().id, inst.pat.id.as_str());
    assert!(core.signin_pending().is_empty());

    // The instance has one app session, with the app's label.
    assert_eq!(inst.app_sessions().await, 1);
    assert_eq!(
        server::count_with(
            &inst.t.state,
            "SELECT COUNT(*) FROM sessions WHERE kind = 'app' AND label = $1",
            LABEL
        )
        .await,
        1
    );

    // The pages' requests carry the session without ever seeing it.
    let me = core
        .api(&account.id, "GET", "/v1/me", None, None)
        .await
        .unwrap();
    assert_eq!(me.status, 200);
    let me: serde_json::Value = serde_json::from_str(&me.body).unwrap();
    assert_eq!(me["user"]["email"], ALLY_EMAIL);

    // The token is in the keychain and nowhere on disk; the verifier is gone.
    let keys = app.secrets.keys();
    assert_eq!(keys, vec![format!("token:{}", account.id)]);
    let session = faro_ally::SecretStore::get(&*app.secrets, &keys[0])
        .unwrap()
        .unwrap();
    assert!(!app.everything_on_disk().contains(session.as_str()));
    assert!(!format!("{:?}", core.accounts_list()).contains(session.as_str()));

    // A second run of the app is still signed in.
    drop(core);
    let core = app.core();
    let list = core.accounts_list();
    assert!(list.accounts[0].signed_in);
    let me = core
        .api(&account.id, "GET", "/v1/me", None, None)
        .await
        .unwrap();
    assert_eq!(me.status, 200);
}

#[tokio::test]
async fn the_open_faro_ally_link_finishes_the_sign_in() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let probe = core.instance_probe(&inst.url).await.unwrap();
    let account = core
        .account_add(&inst.url, &probe.instance_id)
        .await
        .unwrap();
    core.signin_start(&account.id, ALLY_EMAIL).await.unwrap();
    let token = inst.mailed_token(ALLY_EMAIL).await;

    // Opened in a browser, the link says an app asked and stays unused.
    let r = inst
        .t
        .post(
            "/v1/auth/magic-link/verify",
            serde_json::json!({ "token": token }),
            None,
        )
        .await;
    assert_eq!(r.status.as_u16(), 409);
    assert_eq!(r.body["error"], "app_sign_in");

    app.events.clear();
    core.handle_link(&inst.deep_link(&token)).await;
    assert!(app.events.all().contains(&Event::SigninFinished {
        account: account.id.clone()
    }));
    assert!(core.accounts_list().accounts[0].signed_in);

    // The same link again: nothing is waiting for it.
    app.events.clear();
    core.handle_link(&inst.deep_link(&token)).await;
    assert!(matches!(
        app.events.all().as_slice(),
        [Event::SigninFailed(e)] if e.code == "no_pending_sign_in"
    ));
}

#[tokio::test]
async fn a_link_only_works_for_a_sign_in_this_app_started() {
    let inst = instance(None).await;
    let other = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let probe = core.instance_probe(&inst.url).await.unwrap();
    let account = core
        .account_add(&inst.url, &probe.instance_id)
        .await
        .unwrap();

    // Another app (or an attacker) asked for a link for Pat's address.
    let (stolen, _their_verifier) = inst.t.app_link(ALLY_EMAIL, "Somebody's app").await;
    let before = inst.seen.requests.load(Ordering::SeqCst);
    // This app isn't waiting for anything: the token is sent nowhere.
    let e = core.signin_finish(&inst.pasted(&stolen)).await.unwrap_err();
    assert_eq!(e.code, "no_pending_sign_in");
    assert_eq!(inst.seen.requests.load(Ordering::SeqCst), before);

    // Now it is waiting, but for its own link. The other one fails, and
    // stays usable by the app that did ask.
    core.signin_start(&account.id, ALLY_EMAIL).await.unwrap();
    let mine = inst.mailed_token(ALLY_EMAIL).await;
    assert_ne!(mine, stolen);
    let e = core.signin_finish(&inst.pasted(&stolen)).await.unwrap_err();
    assert_eq!(e.code, "invalid_or_expired_link");
    assert!(!core.accounts_list().accounts[0].signed_in);

    // A link to some other instance.
    let e = core.signin_finish(&other.pasted(&mine)).await.unwrap_err();
    assert_eq!(e.code, "wrong_instance");

    // Things that aren't sign-in links at all.
    for junk in ["", "hello", "https://evil.example/auth/verify#token=abc"] {
        let e = core.signin_finish(junk).await.unwrap_err();
        assert!(
            matches!(e.code, "invalid_or_expired_link" | "wrong_instance"),
            "{junk}: {}",
            e.code
        );
    }

    // Fifteen minutes on, the app has stopped waiting.
    app.advance(15 * 60 * 1000 + 1);
    assert!(core.signin_pending().is_empty());
    let e = core.signin_finish(&inst.pasted(&mine)).await.unwrap_err();
    assert_eq!(e.code, "no_pending_sign_in");

    // Cancelling forgets the verifier.
    core.signin_start(&account.id, ALLY_EMAIL).await.unwrap();
    assert_eq!(app.secrets.keys().len(), 1);
    core.signin_cancel(&account.id).unwrap();
    assert!(app.secrets.keys().is_empty());
    assert!(core.signin_pending().is_empty());
}

#[tokio::test]
async fn the_pages_reach_only_what_they_are_allowed() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;

    let before = inst.seen.requests.load(Ordering::SeqCst);
    for (method, path) in [
        ("GET", "/admin/api/settings"),
        ("POST", "/v1/auth/logout"),
        ("POST", "/v1/auth/magic-link"),
        ("POST", "/v1/setup"),
        ("GET", "/v1/me/../../admin/api/settings"),
        ("GET", "/v1/me/%2e%2e/%2e%2e/admin/api/settings"),
        ("PUT", "/v1/me/push-registration"),
        ("GET", "//evil.example/v1/me"),
        ("GET", "https://evil.example/v1/me"),
        ("TRACE", "/v1/me"),
    ] {
        let e = core.api(&id, method, path, None, None).await.unwrap_err();
        assert_eq!(e.code, "path_not_allowed", "{method} {path}");
        // (`api_bytes` is always a GET, so the last row's path is fine there.)
        if path != "/v1/me" {
            let e = core.api_bytes(&id, path, None).await.unwrap_err();
            assert_eq!(e.code, "path_not_allowed", "{path}");
        }
    }
    // None of it left the app.
    assert_eq!(inst.seen.requests.load(Ordering::SeqCst), before);

    // A member approving their own computer is a person's request, not a
    // device's: it reaches the instance, which answers for itself (this
    // account isn't a member, and there is no such computer).
    let r = core
        .api(
            &id,
            "POST",
            "/v1/devices/dev_0000000000000000/endorse",
            Some("{}".to_owned()),
            None,
        )
        .await
        .unwrap();
    assert!((400..500).contains(&r.status), "{}", r.status);
    assert_eq!(inst.seen.requests.load(Ordering::SeqCst), before + 1);

    let e = core
        .api("acct_0000000000000000", "GET", "/v1/me", None, None)
        .await;
    assert_eq!(e.unwrap_err().code, "no_such_account");

    // An answer over the cap the page asked for is refused, not truncated.
    let e = core
        .api(&id, "GET", "/v1/me", None, Some(10))
        .await
        .unwrap_err();
    assert_eq!(e.code, "too_large");

    // The instance's own errors come back as they are.
    let r = core
        .api(&id, "GET", "/v1/members/usr_nobody/keys", None, None)
        .await
        .unwrap();
    assert!(r.status == 404 || r.status == 403, "{}", r.status);

    // Bytes: the feed of someone Pat supports, read as bytes.
    let b = core
        .api_bytes(
            &id,
            &format!("/v1/ally/feed?member_id={}", inst.member),
            None,
        )
        .await
        .unwrap();
    assert_eq!(b.status, 200);
    assert!(b.content_type.unwrap().starts_with("application/json"));
    assert!(!b.body_b64.is_empty());

    // An app session is never an admin, whatever the page asks.
    let r = core
        .api(&id, "POST", "/v1/me", Some("{}".into()), None)
        .await
        .unwrap();
    assert_ne!(r.status, 200);
}

/// Deleting an account needs a sign-in within the last ten minutes
/// (ARCHITECTURE.md §12). In the app, "Confirm it's you" is the app's own
/// sign-in again, for the account that is already signed in.
#[tokio::test]
async fn signing_in_again_confirms_it_is_you_so_the_account_can_be_deleted() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    assert_eq!(inst.app_sessions().await, 1);
    let confirm = serde_json::json!({ "confirm_email": ALLY_EMAIL }).to_string();

    // Eleven minutes on, the sign-in is too old to delete the account with.
    inst.t.clock.advance_ms(11 * 60 * 1000);
    app.advance(11 * 60 * 1000);
    let r = core
        .api(&id, "DELETE", "/v1/me", Some(confirm.clone()), None)
        .await
        .unwrap();
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(r.body.contains("reauth_required"), "{}", r.body);

    // The pages can't ask for a browser's sign-in link.
    let e = core
        .api(&id, "POST", "/v1/auth/magic-link", None, None)
        .await
        .unwrap_err();
    assert_eq!(e.code, "path_not_allowed");

    // Pat signs in again, in the same account.
    core.signin_start(&id, ALLY_EMAIL).await.unwrap();
    let token = inst.mailed_token(ALLY_EMAIL).await;
    let a = core.signin_finish(&inst.pasted(&token)).await.unwrap();
    assert_eq!(a.id, id);
    assert!(a.signed_in);
    assert_eq!(core.accounts_list().accounts.len(), 1);
    // The session it replaced was ended, not left in Pat's list.
    assert_eq!(inst.app_sessions().await, 1);
    assert_eq!(app.secrets.keys().len(), 1);

    let r = core
        .api(&id, "DELETE", "/v1/me", Some(confirm), None)
        .await
        .unwrap();
    assert_eq!(r.status, 202, "{}", r.body);
    let me = core.api(&id, "GET", "/v1/me", None, None).await.unwrap();
    assert_eq!(me.status, 200);
    assert!(me.body.contains("purge_after_ms"), "{}", me.body);
}

#[tokio::test]
async fn a_session_ended_elsewhere_signs_the_app_out() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;

    // Pat ends the app's session from a browser.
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

    app.events.clear();
    let r = core.api(&id, "GET", "/v1/me", None, None).await.unwrap();
    assert_eq!(r.status, 401);
    let a = &core.accounts_list().accounts[0];
    assert!(!a.signed_in);
    assert!(app.secrets.keys().is_empty());
    assert!(app
        .events
        .all()
        .iter()
        .any(|e| matches!(e, Event::AccountsChanged(_))));
    // The account is still in the list, to sign in to again.
    assert_eq!(a.user.as_ref().unwrap().email, ALLY_EMAIL);
}

#[tokio::test]
async fn signing_out_and_removing() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &inst).await;
    core.store_set(&id, "k", Some("v")).unwrap();
    assert_eq!(inst.app_sessions().await, 1);

    core.account_sign_out(&id).await.unwrap();
    assert_eq!(inst.app_sessions().await, 0);
    assert!(app.secrets.keys().is_empty());
    let a = &core.accounts_list().accounts[0];
    assert!(!a.signed_in);
    // The store stays: the verified marks are the person's, not the session's.
    assert_eq!(core.store_load(&id).unwrap().get("k").unwrap(), "v");

    // Sign in again, then remove the account altogether.
    core.signin_start(&id, ALLY_EMAIL).await.unwrap();
    let token = inst.mailed_token(ALLY_EMAIL).await;
    core.signin_finish(&inst.pasted(&token)).await.unwrap();
    assert_eq!(inst.app_sessions().await, 1);
    core.account_remove(&id).await.unwrap();
    assert_eq!(inst.app_sessions().await, 0);
    assert!(app.secrets.keys().is_empty());
    assert!(core.accounts_list().accounts.is_empty());
    assert_eq!(core.accounts_list().active, None);
    assert!(!app.dir.join("store").join(format!("{id}.json")).exists());
    assert_eq!(core.store_load(&id).unwrap_err().code, "no_such_account");
}

#[tokio::test]
async fn an_instance_that_is_no_longer_the_same_gets_nothing() {
    let real = instance(None).await;
    let impostor = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let id = signed_in(&core, &real).await;
    drop(core);

    // The address now leads somewhere else (a reinstalled server, a taken
    // name): same address in the app's list, a different identity behind it.
    let moved = app.accounts_json().replace(&real.url, &impostor.url);
    std::fs::write(app.dir.join("accounts.json"), moved).unwrap();
    let core = app.core();

    let with_bearer = impostor.seen.with_bearer.load(Ordering::SeqCst);
    app.events.clear();
    let summaries = core.summary_refresh().await;
    assert!(summaries.iter().all(|s| !s.ok));
    let a = core.accounts_list().accounts[0].clone();
    assert_eq!(a.problem, Some(Problem::IdentityChanged));
    // It was asked who it is, and was never shown the session token.
    assert_eq!(
        impostor.seen.with_bearer.load(Ordering::SeqCst),
        with_bearer
    );

    // From here on the core refuses everything for the account.
    let before = impostor.seen.requests.load(Ordering::SeqCst);
    for e in [
        core.api(&id, "GET", "/v1/me", None, None)
            .await
            .unwrap_err(),
        core.api(&id, "GET", "/.well-known/faro", None, None)
            .await
            .unwrap_err(),
        core.signin_start(&id, ALLY_EMAIL).await.unwrap_err(),
        core.push_enable(&id).await.unwrap_err(),
    ] {
        assert_eq!(e.code, "identity_changed");
    }
    assert!(core.summary_refresh().await.iter().all(|s| !s.ok));
    assert_eq!(impostor.seen.requests.load(Ordering::SeqCst), before);

    // It survives a restart, and removing the account tells the impostor
    // nothing (no sign-out request with the token).
    drop(core);
    let core = app.core();
    assert_eq!(
        core.accounts_list().accounts[0].problem,
        Some(Problem::IdentityChanged)
    );
    core.account_remove(&id).await.unwrap();
    assert_eq!(
        impostor.seen.with_bearer.load(Ordering::SeqCst),
        with_bearer
    );
    assert!(app.secrets.keys().is_empty());
    // The real instance's session is untouched (it ends by its own expiry,
    // or from the list on the web).
    assert_eq!(real.app_sessions().await, 1);
}

#[tokio::test]
async fn the_store_is_per_account_and_limited() {
    let a = instance(None).await;
    let b = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let ida = signed_in(&core, &a).await;
    let pb = core.instance_probe(&b.url).await.unwrap();
    let idb = core.account_add(&b.url, &pb.instance_id).await.unwrap().id;
    assert_ne!(ida, idb);

    assert!(core.store_load(&ida).unwrap().is_empty());
    core.store_set(&ida, "faro.verified", Some("{\"a\":1}"))
        .unwrap();
    core.store_set(&ida, "other", Some("x")).unwrap();
    core.store_set(&idb, "faro.verified", Some("{\"b\":2}"))
        .unwrap();
    core.store_set(&ida, "other", None).unwrap();
    core.store_set(&ida, "never-there", None).unwrap();

    // Kept apart, and kept across a restart.
    drop(core);
    let core = app.core();
    let sa = core.store_load(&ida).unwrap();
    assert_eq!(sa.len(), 1);
    assert_eq!(sa["faro.verified"], "{\"a\":1}");
    assert_eq!(core.store_load(&idb).unwrap()["faro.verified"], "{\"b\":2}");

    assert_eq!(
        core.store_set(&ida, "", Some("x")).unwrap_err().code,
        "invalid_key"
    );
    assert_eq!(
        core.store_set(&ida, &"k".repeat(257), Some("x"))
            .unwrap_err()
            .code,
        "invalid_key"
    );
    assert_eq!(
        core.store_set(&ida, "big", Some(&"x".repeat(1024 * 1024 + 1)))
            .unwrap_err()
            .code,
        "too_large"
    );
    // An account id is never a path.
    for bad in ["../accounts", "acct_../../x", ""] {
        assert_eq!(core.store_load(bad).unwrap_err().code, "no_such_account");
        assert_eq!(
            core.store_set(bad, "k", Some("v")).unwrap_err().code,
            "no_such_account"
        );
    }

    // Switching accounts.
    core.account_select(&idb).unwrap();
    assert_eq!(core.accounts_list().active.as_deref(), Some(idb.as_str()));
    assert_eq!(
        core.account_select("acct_nope").unwrap_err().code,
        "no_such_account"
    );
}

#[tokio::test]
async fn a_release_build_only_talks_https() {
    let inst = instance(None).await;
    let mut app = App::desktop();
    app.dev = false;
    let core = app.core();
    let e = core.instance_probe(&inst.url).await.unwrap_err();
    assert_eq!(e.code, "not_https");
    let e = core
        .instance_probe("http://faro.example.org")
        .await
        .unwrap_err();
    assert_eq!(e.code, "not_https");
    for bad in [
        "",
        "ftp://x.example",
        "https://u:p@x.example",
        "https://x.example/?q=1",
    ] {
        let e = core.instance_probe(bad).await.unwrap_err();
        assert_eq!(e.code, "invalid_url", "{bad}");
    }
    // A bare name means https. (Nothing listens there: unreachable.)
    let e = core.instance_probe("127.0.0.1:1").await.unwrap_err();
    assert_eq!(e.code, "unreachable");
}

#[tokio::test]
async fn an_invitation_link_waits_for_the_pages() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();
    let token = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";
    let i: String = url::form_urlencoded::byte_serialize(inst.url.as_bytes()).collect();
    let link = format!("faro-ally://invite?i={i}#token={token}");

    // An instance the app doesn't know: the pages add it first.
    core.handle_link(&link).await;
    assert!(app.events.all().contains(&Event::LinkReceived));
    assert_eq!(
        core.take_pending_link(),
        Some(PendingLink::Invite {
            account: None,
            instance_url: inst.url.clone(),
            token: token.into(),
            own: None
        })
    );
    // Offered once while the instance is unknown.
    assert_eq!(core.take_pending_link(), None);
    // The link added nothing by itself.
    assert!(core.accounts_list().accounts.is_empty());

    // Once the person has added the instance, the invitation comes back
    // with its account, once.
    let id = signed_in(&core, &inst).await;
    let with_account = Some(PendingLink::Invite {
        account: Some(id),
        instance_url: inst.url.clone(),
        token: token.into(),
        own: None,
    });
    assert_eq!(core.take_pending_link(), with_account);
    assert_eq!(core.take_pending_link(), None);

    // A link to an instance the app already has is returned at once.
    core.handle_link(&link).await;
    assert_eq!(core.take_pending_link(), with_account);
    assert_eq!(core.take_pending_link(), None);

    // What a member's own link adds comes along (PROTOCOL.md §5.3).
    let (s, m) = ("aB-_9".repeat(15), token);
    core.handle_link(&format!("{link}&s={s}&m={m}")).await;
    let Some(PendingLink::Invite { own: Some(own), .. }) = core.take_pending_link() else {
        panic!("no private part");
    };
    assert_eq!((own.s, own.m), (s, m.to_owned()));

    // An unanswered invitation isn't kept for ever.
    let other = instance(None).await;
    let i2: String = url::form_urlencoded::byte_serialize(other.url.as_bytes()).collect();
    core.handle_link(&format!("faro-ally://invite?i={i2}#token={token}"))
        .await;
    assert!(core.take_pending_link().is_some());
    app.advance(31 * 60 * 1000);
    signed_in(&core, &other).await;
    assert_eq!(core.take_pending_link(), None);

    // A link the app doesn't understand says so without repeating it.
    app.events.clear();
    core.handle_link("faro-ally://signin?i=https%3A%2F%2Fx.example&t=SECRETSECRETSECRETSECRET")
        .await;
    let all = format!("{:?}", app.events.all());
    assert!(all.contains("invalid_link"), "{all}");
    assert!(!all.contains("SECRET"), "{all}");
}

/// An address that serves `inst`'s discovery document with another
/// `protocol` number.
async fn claiming_protocol(inst: &Instance, protocol: u64) -> String {
    let mut doc = inst.t.get("/.well-known/faro", None).await.body;
    doc["protocol"] = protocol.into();
    let app = axum::Router::new().route(
        "/.well-known/faro",
        axum::routing::get(move || {
            let doc = doc.clone();
            async move { axum::Json(doc) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test]
async fn an_instance_that_does_not_speak_protocol_2_is_not_added() {
    let inst = instance(None).await;
    let app = App::desktop();
    let core = app.core();

    let probe = core.instance_probe(&inst.url).await.unwrap();
    assert_eq!(probe.protocol, 2);

    // The probe reports what the instance says, for the pages to refuse.
    let old = claiming_protocol(&inst, 1).await;
    let probe = core.instance_probe(&old).await.unwrap();
    assert_eq!(probe.protocol, 1);
    // The core refuses it too, whatever the pages did.
    let e = core
        .account_add(&old, &probe.instance_id)
        .await
        .unwrap_err();
    assert_eq!(e.code, "instance_too_old");
    let newer = claiming_protocol(&inst, 3).await;
    let e = core
        .account_add(&newer, &probe.instance_id)
        .await
        .unwrap_err();
    assert_eq!(e.code, "app_too_old");
    assert_eq!(core.accounts_list().accounts.len(), 0);
}

/// The keychain outlives the app on Apple devices: a first start, with no
/// `accounts.json`, deletes whatever the store holds from an earlier
/// install. A start with the file leaves the store alone.
#[test]
fn a_first_start_clears_the_secret_store() {
    use faro_ally::SecretStore;
    let app = App::desktop();
    app.secrets.set("token:acct_old", "t").unwrap();
    app.secrets.set("bio:acct_old", "b").unwrap();

    let core = app.core();
    assert!(app.secrets.keys().is_empty());
    assert!(core.accounts_list().accounts.is_empty());

    // Once the app has an `accounts.json`, a later start keeps its secrets.
    app.secrets.set("token:acct_new", "t").unwrap();
    std::fs::create_dir_all(&app.dir).unwrap();
    std::fs::write(app.dir.join("accounts.json"), br#"{"v":1,"accounts":[]}"#).unwrap();
    let _again = app.core();
    assert_eq!(app.secrets.keys(), vec!["token:acct_new".to_string()]);
}
