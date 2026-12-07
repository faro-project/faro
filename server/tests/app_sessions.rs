//! Signing in from Faro Ally, app sessions and the session list
//! (docs/ALLY-APP-PLAN.md §3.2 to §3.4).

mod common;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use common::*;
use faro_server::auth::session::{APP_SESSION_TTL_MS, SESSION_TTL_MS};
use serde_json::json;

const LABEL: &str = "Faro Ally on Sam's Mac";

#[tokio::test]
async fn an_app_signs_in_with_the_link_and_its_verifier() {
    let t = TestApp::new().await;
    let (user, token) = t.app_sign_in("sam@example.org", LABEL).await;

    let me = t.call_bearer(Method::GET, "/v1/me", None, &token).await;
    assert_eq!(me.status, StatusCode::OK, "{:?}", me.body);
    assert_eq!(me.body["user"]["id"], user.as_str());

    // The email says the app asked, and never carries the label: anyone can
    // ask for a link to any address.
    let mail = t.mail_to("sam@example.org");
    let m = mail.last().unwrap();
    assert!(
        m.text.contains("asked for by the Faro Ally app"),
        "{}",
        m.text
    );
    assert!(!m.text.contains(LABEL));
    assert!(!m.subject.contains(LABEL));
}

#[tokio::test]
async fn start_answers_the_same_for_an_unknown_address() {
    let t = TestApp::with_config(|c| {
        c.registration.mode = faro_server::config::RegistrationMode::Closed;
    })
    .await;
    let r = t
        .post(
            "/v1/auth/app/start",
            json!({"email": "nobody@example.org", "challenge": "a".repeat(64), "label": LABEL}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    assert_eq!(r.body["status"], "if_account_exists_email_sent");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(t.mail_to("nobody@example.org").is_empty());
}

#[tokio::test]
async fn start_refuses_a_malformed_challenge_or_label() {
    let t = TestApp::new().await;
    for (challenge, label, code) in [
        ("abc".to_owned(), LABEL.to_owned(), "invalid_challenge"),
        ("A".repeat(64), LABEL.to_owned(), "invalid_challenge"),
        ("a".repeat(64), String::new(), "invalid_label"),
        ("a".repeat(64), "x".repeat(65), "invalid_label"),
        (
            "a".repeat(64),
            "Sam\u{202E}evil".to_owned(),
            "invalid_label",
        ),
    ] {
        let r = t
            .post(
                "/v1/auth/app/start",
                json!({"email": "sam@example.org", "challenge": challenge, "label": label}),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
        assert_eq!(r.error_code(), code);
    }
}

#[tokio::test]
async fn a_browser_is_told_the_link_is_the_apps_and_does_not_use_it_up() {
    let t = TestApp::new().await;
    let (token, verifier) = t.app_link("sam@example.org", LABEL).await;

    for _ in 0..2 {
        let r = t
            .post(
                "/v1/auth/magic-link/verify",
                json!({ "token": token }),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.body);
        assert_eq!(r.error_code(), "app_sign_in");
        assert_eq!(r.body["label"], LABEL);
        assert!(session_from(&r.headers).is_none(), "no cookie is set");
    }
    // The app can still finish.
    let r = t
        .post(
            "/v1/auth/app/finish",
            json!({ "token": token, "verifier": verifier }),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

#[tokio::test]
async fn the_wrong_verifier_gets_nothing_and_leaves_the_link_usable() {
    let t = TestApp::new().await;
    let (token, verifier) = t.app_link("sam@example.org", LABEL).await;
    let other = faro_server::tokens::new_token().as_str().to_owned();

    let r = t
        .post(
            "/v1/auth/app/finish",
            json!({ "token": token, "verifier": other }),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.error_code(), "invalid_or_expired_link");
    assert!(r.body.get("session_token").is_none());

    let r = t
        .post(
            "/v1/auth/app/finish",
            json!({ "token": token, "verifier": verifier }),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    // Once.
    let r = t
        .post(
            "/v1/auth/app/finish",
            json!({ "token": token, "verifier": verifier }),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_browsers_link_cannot_be_finished_by_an_app() {
    let t = TestApp::new().await;
    let token = t.magic_link_token("sam@example.org").await;
    let verifier = faro_server::tokens::new_token().as_str().to_owned();
    let r = t
        .post(
            "/v1/auth/app/finish",
            json!({ "token": token, "verifier": verifier }),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // And the browser can still use it.
    let r = t
        .post(
            "/v1/auth/magic-link/verify",
            json!({ "token": token }),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

#[tokio::test]
async fn an_expired_link_cannot_be_finished() {
    let t = TestApp::new().await;
    let (token, verifier) = t.app_link("sam@example.org", LABEL).await;
    t.clock.advance_ms(16 * 60 * 1000);
    let r = t
        .post(
            "/v1/auth/app/finish",
            json!({ "token": token, "verifier": verifier }),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_token_of_one_kind_never_works_as_the_other() {
    let t = TestApp::new().await;
    let (_u, cookie) = t.sign_in("sam@example.org").await;
    let (_u, bearer) = t.app_sign_in("sam@example.org", LABEL).await;

    // An app token in the cookie, and a cookie value as a bearer token.
    assert_eq!(
        t.get("/v1/me", Some(&bearer)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        t.call_bearer(Method::GET, "/v1/me", None, &cookie)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    // A request with a refused bearer token is not rescued by a good cookie.
    let req = Request::builder()
        .uri("/v1/me")
        .header(header::AUTHORIZATION, format!("Bearer {cookie}"))
        .header(header::COOKIE, format!("{COOKIE}={cookie}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(t.send(req).await.status, StatusCode::UNAUTHORIZED);
    let req = Request::builder()
        .uri("/v1/me")
        .header(header::AUTHORIZATION, "Basic abc")
        .header(header::COOKIE, format!("{COOKIE}={cookie}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(t.send(req).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_app_session_cannot_use_the_admin_console() {
    let t = TestApp::new().await;
    let (_a, admin_cookie) = t.setup_admin("admin@example.org").await;
    let (_a, admin_app) = t.app_sign_in("admin@example.org", LABEL).await;

    assert_eq!(
        t.get("/admin/api/overview", Some(&admin_cookie))
            .await
            .status,
        StatusCode::OK
    );
    for (method, path) in [
        (Method::GET, "/admin/api/overview"),
        (Method::GET, "/admin/api/users"),
        (Method::GET, "/admin/api/settings"),
        (Method::GET, "/admin/api/branding"),
        (Method::GET, "/admin/api/log"),
        (Method::GET, "/admin/api/groups"),
    ] {
        let r = t.call_bearer(method, path, None, &admin_app).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(r.error_code(), "app_session", "{path}");
    }
    let r = t
        .call_bearer(
            Method::PATCH,
            "/admin/api/settings",
            Some(json!({})),
            &admin_app,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.error_code(), "app_session");
}

#[tokio::test]
async fn an_app_session_lasts_from_its_last_use_and_a_browsers_does_not() {
    let t = TestApp::new().await;
    let (_u, cookie) = t.sign_in("sam@example.org").await;
    let (_u, bearer) = t.app_sign_in("sam@example.org", LABEL).await;
    let day = 24 * 3600 * 1000;

    // Used every 20 days for 100: the app session is still good, the
    // browser's ended at 30.
    for _ in 0..5 {
        t.clock.advance_ms(20 * day);
        let r = t.call_bearer(Method::GET, "/v1/me", None, &bearer).await;
        assert_eq!(r.status, StatusCode::OK);
    }
    assert!(100 * day > APP_SESSION_TTL_MS && APP_SESSION_TTL_MS > SESSION_TTL_MS);
    assert_eq!(
        t.get("/v1/me", Some(&cookie)).await.status,
        StatusCode::UNAUTHORIZED
    );

    // Left alone for 91 days, it ends.
    t.clock.advance_ms(91 * day);
    assert_eq!(
        t.call_bearer(Method::GET, "/v1/me", None, &bearer)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn logout_ends_an_app_session() {
    let t = TestApp::new().await;
    let (_u, bearer) = t.app_sign_in("sam@example.org", LABEL).await;
    let r = t
        .call_bearer(Method::POST, "/v1/auth/logout", None, &bearer)
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        t.call_bearer(Method::GET, "/v1/me", None, &bearer)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn sessions_are_listed_and_ended_by_their_owner_only() {
    let t = TestApp::new().await;
    let (_u, cookie) = t.sign_in("sam@example.org").await;
    let (_u, bearer) = t.app_sign_in("sam@example.org", LABEL).await;
    let (_o, other) = t.sign_in("pat@example.org").await;

    let list = t.get("/v1/me/sessions", Some(&cookie)).await;
    assert_eq!(list.status, StatusCode::OK, "{:?}", list.body);
    let rows = list.body.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let app = rows.iter().find(|r| r["kind"] == "app").unwrap();
    let browser = rows.iter().find(|r| r["kind"] == "browser").unwrap();
    assert_eq!(app["label"], LABEL);
    assert_eq!(app["current"], false);
    assert_eq!(app["push"], false);
    assert_eq!(browser["current"], true);
    assert!(browser["label"].is_null());
    let app_id = app["id"].as_str().unwrap().to_owned();
    assert_eq!(app_id.len(), 24);
    // The id is not the token, and nothing in the list is.
    let text = String::from_utf8(list.raw.clone()).unwrap();
    assert!(!text.contains(&bearer) && !text.contains(&cookie));

    // The app sees the same list, with itself as current.
    let from_app = t
        .call_bearer(Method::GET, "/v1/me/sessions", None, &bearer)
        .await;
    let rows = from_app.body.as_array().unwrap();
    assert!(rows
        .iter()
        .any(|r| r["kind"] == "app" && r["current"] == true));

    // Someone else can neither see it nor end it.
    let theirs = t.get("/v1/me/sessions", Some(&other)).await;
    assert_eq!(theirs.body.as_array().unwrap().len(), 1);
    let path = format!("/v1/me/sessions/{app_id}");
    let r = t.call(Method::DELETE, &path, None, Some(&other)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    for bad in ["x", "../../admin", &"g".repeat(24), &"a".repeat(23)] {
        let r = t
            .call(
                Method::DELETE,
                &format!("/v1/me/sessions/{bad}"),
                None,
                Some(&cookie),
            )
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{bad}");
    }
    assert_eq!(
        t.call_bearer(Method::GET, "/v1/me", None, &bearer)
            .await
            .status,
        StatusCode::OK
    );

    // Its owner ends it from the browser.
    let r = t.call(Method::DELETE, &path, None, Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        t.call_bearer(Method::GET, "/v1/me", None, &bearer)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(t.get("/v1/me", Some(&cookie)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn disabling_an_account_ends_its_app_sessions() {
    let t = TestApp::new().await;
    let (_a, admin) = t.setup_admin("admin@example.org").await;
    let (user, bearer) = t.app_sign_in("sam@example.org", LABEL).await;
    let r = t
        .call(
            Method::POST,
            &format!("/admin/api/users/{user}/disable"),
            None,
            Some(&admin),
        )
        .await;
    assert!(r.status.is_success(), "{:?}", r.body);
    assert_eq!(
        t.call_bearer(Method::GET, "/v1/me", None, &bearer)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_bearer_request_needs_no_same_origin_proof() {
    // csrf.rs looks only at requests that carry the cookie. An app's
    // request has none, and a browser cannot attach a bearer token to a
    // cross-site request without a CORS preflight this server never
    // approves.
    let t = TestApp::new().await;
    let (_u, bearer) = t.app_sign_in("sam@example.org", LABEL).await;
    let req = Request::builder()
        .method(Method::PATCH)
        .uri("/v1/me")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"display_name":"Sam"}"#))
        .unwrap();
    let r = t.send(req).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["user"]["display_name"], "Sam");
}

#[tokio::test]
async fn a_member_reads_their_key_directory_from_the_app() {
    // `DeviceOrSession` used to treat any `Authorization` header as a
    // device's.
    let t = TestApp::new().await;
    let (user, cookie) = t.sign_in("sam@example.org").await;
    t.create_member_keys(&user, &cookie).await;
    let (_u, bearer) = t.app_sign_in("sam@example.org", LABEL).await;
    let r = t
        .call_bearer(
            Method::GET,
            &format!("/v1/members/{user}/keys"),
            None,
            &bearer,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}
