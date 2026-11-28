//! One-tap Reach out from the phone (docs/IOS.md, PROTOCOL.md §11.5), with
//! the real instance.

mod support;

use faro_mobile::{FaroError, ReachOutResult};
use support::{approved_phone, blocking, Phone, World};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_tap_tells_the_allies_and_the_fourth_in_an_hour_is_refused() {
    let w = World::new().await;
    let phone = Phone::new();
    let (core, _) = approved_phone(&w, &phone).await;

    let c = core.clone();
    let first = blocking(move || c.reach_out().unwrap()).await;
    assert_eq!(first, ReachOutResult::Sent { recipients: 1 });

    // The ally sees it, without content (the web app's unsigned kind).
    let r = w.t.get("/v1/me/reach-outs", Some(&w.ally.session)).await;
    let incoming = r.body["incoming"].as_array().expect("incoming");
    assert_eq!(incoming.len(), 1, "{:?}", r.body);
    assert_eq!(incoming[0]["signed"], false);

    for _ in 0..2 {
        let c = core.clone();
        let again = blocking(move || c.reach_out().unwrap()).await;
        assert_eq!(again, ReachOutResult::Sent { recipients: 1 });
    }
    let c = core.clone();
    let fourth = blocking(move || c.reach_out().unwrap()).await;
    assert_eq!(fourth, ReachOutResult::TooMany);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_allies_there_is_nobody_to_tell() {
    let w = World::new().await;
    let phone = Phone::new();
    let (core, _) = approved_phone(&w, &phone).await;
    w.remove_ally().await;
    let c = core.clone();
    let out = blocking(move || c.reach_out().unwrap()).await;
    assert_eq!(out, ReachOutResult::NoAllies);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_instance_is_said_so_and_nothing_is_retried() {
    let w = World::new().await;
    let phone = Phone::new();
    let (core, _) = approved_phone(&w, &phone).await;
    // The status carries the web link, `/?reach-out` on the instance.
    let c = core.clone();
    let status = blocking(move || c.status().unwrap()).await;
    let url = status.reach_out_web_url.expect("link");
    assert!(url.ends_with("/?reach-out"), "{url}");
    assert!(
        url.starts_with(&w.url().trim_end_matches('/').to_owned()),
        "{url}"
    );

    set_instance_url(&phone, "http://127.0.0.1:1/");
    let c = core.clone();
    let out = blocking(move || c.reach_out()).await;
    assert!(matches!(out, Ok(ReachOutResult::Unreachable)), "{out:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn before_enrollment_and_after_leaving_there_is_no_reaching_out() {
    let w = World::new().await;
    let phone = Phone::new();
    let core = phone.core();
    let c = core.clone();
    let (status, out) = blocking(move || (c.status().unwrap(), c.reach_out())).await;
    assert_eq!(status.reach_out_web_url, None);
    assert!(out.is_err(), "{out:?}");

    let (core, _) = support::approve(&w, core).await;
    let c = core.clone();
    let out = blocking(move || {
        c.goodbye(10).unwrap();
        c.reach_out()
    })
    .await;
    assert!(matches!(out, Err(FaroError::Left)), "{out:?}");
}

/// Point the stored enrollment at `url`, as if the instance went away.
fn set_instance_url(phone: &Phone, url: &str) {
    let db = rusqlite::Connection::open(phone.dir.join(faro_core::outbox::OUTBOX_FILE)).unwrap();
    let raw: String = db
        .query_row(
            "SELECT value FROM mobile_state WHERE key = 'enrollment'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    v["instance_url"] = url.into();
    db.execute(
        "UPDATE mobile_state SET value = ?1 WHERE key = 'enrollment'",
        [v.to_string()],
    )
    .unwrap();
}
