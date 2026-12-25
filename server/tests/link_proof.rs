//! Invitations the member sends themself, and the ally's link proof
//! (PROTOCOL.md §5.3): what is emailed and what isn't, who may store a proof
//! and when, who is served it, and when it goes. The instance can't check a
//! proof, so these tests check one as the member's client does.

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use faro_crypto::{make_link_secret, verify_invite_proof, LinkProofStatus, LinkPurpose};
use faro_proto::api::LinkProof;
use faro_proto::UserId;
use serde_json::{json, Value};

const WEEK: i64 = 7 * 24 * 3600 * 1000;

/// Time for a detached email to have been sent, if one was going to be.
async fn settle() {
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
}

async fn put_proof(t: &TestApp, member: &UserId, body: Value, session: Option<&str>) -> Resp {
    t.call(
        Method::PUT,
        &format!("/v1/ally/members/{member}/link-proof"),
        Some(body),
        session,
    )
    .await
}

/// `ally`'s entry in the member's list.
async fn entry(t: &TestApp, session: &str, ally: &UserId) -> Value {
    let r = t.get("/v1/me/allies", Some(session)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    r.body["allies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["ally_id"] == ally.as_str())
        .unwrap_or_else(|| panic!("no {ally} in {}", r.body))
        .clone()
}

/// A shape the instance takes; `n` tells two apart.
fn shaped(n: u8) -> Value {
    json!({
        "nonce": faro_proto::encoding::b64_encode(&[n; 16]),
        "expires_at_ms": 5,
        "tag": faro_proto::encoding::b64_encode(&[n; 32]),
    })
}

/// Someone who accepted `ms`'s invitation and waits.
async fn waiting(t: &TestApp, ms: &str, email: &str) -> (UserId, String, MemberKeys) {
    let token = t.invite(ms, email).await;
    let (id, s) = t.sign_in(email).await;
    let keys = t.create_keys(&id, &s).await;
    assert_eq!(t.accept(&token, &s).await.status, StatusCode::CREATED);
    (id, s, keys)
}

async fn stored_proofs(t: &TestApp) -> i64 {
    count(
        &t.state,
        "SELECT COUNT(*) FROM ally_links WHERE link_proof_json IS NOT NULL",
    )
    .await
}

#[tokio::test]
async fn an_invitation_the_member_sends_is_not_emailed_and_still_works() {
    let t = TestApp::new().await;
    let (member, ms, _mkeys, _dev) = t.active_device().await;
    let email = "pat@elsewhere.net";
    let make = || {
        t.post(
            "/v1/me/invites",
            json!({ "email": email, "send_email": false }),
            Some(&ms),
        )
    };
    let first = make().await;
    assert_eq!(first.status, StatusCode::CREATED, "{:?}", first.body);
    assert_eq!(first.body["emailed"], false);
    let url = first.body["invite_url"].as_str().unwrap().to_owned();
    let first = token_from_email(&url).unwrap();
    // The link the browser adds to: one token and nothing else.
    assert!(url.ends_with(&format!("/invite#token={first}")), "{url}");
    settle().await;
    assert!(t.mail_to(email).is_empty(), "nothing is emailed");

    // Inviting the same address again makes another link. The first keeps
    // working, and once one is used the other is no way in.
    let second = make().await;
    assert_eq!(second.status, StatusCode::CREATED, "{:?}", second.body);
    let second = token_from_email(second.body["invite_url"].as_str().unwrap()).unwrap();
    assert_ne!(first, second);
    settle().await;
    assert!(t.mail_to(email).is_empty());
    for token in [&first, &second] {
        let r = t.get(&format!("/v1/invites/{token}"), None).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body["email"], email);
    }

    // Still bound to the address, and it still lets the address sign in.
    let (_, eve_s) = t.sign_in("eve@example.org").await;
    assert_eq!(
        t.accept(&second, &eve_s).await.error_code(),
        "invite_email_mismatch"
    );
    let (pat, pat_s) = t.sign_in(email).await;
    t.create_keys(&pat, &pat_s).await;
    t.mailer.clear();
    let r = t.accept(&second, &pat_s).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(r.body["member_id"], member.as_str());
    assert_eq!(
        t.accept(&first, &pat_s).await.error_code(),
        "already_linked"
    );
    assert_eq!(make().await.error_code(), "already_linked");

    // The member's notice is true however they were invited.
    let m = wait_for_mail(&t, "sam@example.org", "accepted your invitation").await;
    assert!(m.text.contains("Open Faro to approve"), "{}", m.text);
    assert!(
        m.text.contains("whether you have a safety code to compare"),
        "{}",
        m.text
    );
}

#[tokio::test]
async fn the_invitation_is_emailed_unless_the_member_says_not_to() {
    let t = TestApp::new().await;
    let (_member, ms, _mkeys, _dev) = t.active_device().await;
    for (email, body) in [
        ("a@elsewhere.net", json!({ "email": "a@elsewhere.net" })),
        (
            "b@elsewhere.net",
            json!({ "email": "b@elsewhere.net", "send_email": true }),
        ),
    ] {
        let r = t.post("/v1/me/invites", body, Some(&ms)).await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        assert_eq!(r.body["emailed"], true);
        // The emailed link is the answer's: no secret, no key.
        let url = r.body["invite_url"].as_str().unwrap();
        let m = wait_for_mail(&t, email, url).await;
        assert!(!m.text.contains("&s=") && !m.text.contains("&m="));
    }
}

#[tokio::test]
async fn the_member_can_check_the_proof_the_ally_stored() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, _dev) = t.active_device().await;
    let (pat, pat_s, pkeys) = waiting(&t, &ms, "pat@elsewhere.net").await;
    assert!(entry(&t, &ms, &pat).await.get("link_proof").is_none());

    let inst = t.instance_id();
    let now = t.clock_ms();
    let seed = &mkeys.seed;
    // For the address as the member typed it; the instance serves its own form.
    let purpose = LinkPurpose::Invite {
        email: " Pat@Elsewhere.net",
    };
    let secret = make_link_secret(seed, purpose, &inst, &member, now + WEEK, now).unwrap();
    let proof = secret.invite_proof(&inst, &member, &pat, &pkeys.sign.public());
    let r = put_proof(&t, &member, json!(proof), Some(&pat_s)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);

    // Served as it was sent, next to the key it names. Storing it approved
    // nothing.
    let e = entry(&t, &ms, &pat).await;
    assert_eq!(e["state"], "pending");
    let served: LinkProof = serde_json::from_value(e["link_proof"].clone()).unwrap();
    assert_eq!(served, proof);
    let check = |keys: &MemberKeys| {
        verify_invite_proof(
            seed,
            &inst,
            &member,
            &pat,
            e["email"].as_str().unwrap(),
            &keys.sign.public(),
            &served,
            now,
        )
    };
    assert_eq!(check(&pkeys), LinkProofStatus::Valid);
    assert_eq!(check(&mkeys), LinkProofStatus::Invalid);
    assert_eq!(t.feed(&member, &pat_s).await.status, StatusCode::NOT_FOUND);

    // Approving works as always, and the proof goes with it.
    let r = t.approve(&member, &mkeys, &ms, &pat, &pkeys.public()).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let e = entry(&t, &ms, &pat).await;
    assert_eq!(e["state"], "active");
    assert!(e.get("link_proof").is_none());
    assert_eq!(stored_proofs(&t).await, 0);
    let r = put_proof(&t, &member, json!(proof), Some(&pat_s)).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "not_pending");
    assert_eq!(stored_proofs(&t).await, 0);
}

#[tokio::test]
async fn only_the_waiting_ally_writes_a_proof_and_only_the_member_reads_it() {
    let t = TestApp::new().await;
    let (member, ms, _mkeys, _dev) = t.active_device().await;
    let (pat, pat_s, _) = waiting(&t, &ms, "pat@elsewhere.net").await;
    let (lee, lee_s, _) = waiting(&t, &ms, "lee@elsewhere.net").await;
    let (_, eve_s) = t.sign_in("eve@example.org").await;

    // No session, a stranger, the member themself, and members who don't
    // exist: refused, and nothing is stored.
    let r = put_proof(&t, &member, shaped(1), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    for s in [&eve_s, &ms] {
        let r = put_proof(&t, &member, shaped(1), Some(s)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{:?}", r.body);
    }
    for id in ["usr_nobody", "nonsense"] {
        let r = put_proof(&t, &UserId::new(id), shaped(1), Some(&pat_s)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
    }
    assert_eq!(stored_proofs(&t).await, 0);

    // pat's goes on pat's link alone, and can be replaced while it waits.
    for n in [1, 2] {
        let r = put_proof(&t, &member, shaped(n), Some(&pat_s)).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
        assert_eq!(entry(&t, &ms, &pat).await["link_proof"], shaped(n));
        assert!(entry(&t, &ms, &lee).await.get("link_proof").is_none());
        assert_eq!(stored_proofs(&t).await, 1);
    }

    // The ally's own list doesn't have it, nor anyone else's view.
    for (path, s) in [
        ("/v1/ally/members".to_owned(), &pat_s),
        ("/v1/ally/members".to_owned(), &lee_s),
        ("/v1/me/allies".to_owned(), &eve_s),
        (format!("/v1/members/{member}/keys"), &pat_s),
    ] {
        let r = t.get(&path, Some(s)).await;
        let text = String::from_utf8_lossy(&r.raw).into_owned();
        assert!(!text.contains("link_proof"), "{path}: {text}");
        assert!(!text.contains(shaped(2)["tag"].as_str().unwrap()));
    }
}

#[tokio::test]
async fn a_proof_must_have_the_right_shape() {
    let t = TestApp::new().await;
    let (member, ms, _mkeys, _dev) = t.active_device().await;
    let (pat, pat_s, _) = waiting(&t, &ms, "pat@elsewhere.net").await;
    let with = |k: &str, v: Value| {
        let mut p = shaped(1);
        p[k] = v;
        p
    };
    for bad in [
        json!({}),
        with("nonce", json!("AAAA")),
        with("nonce", json!("A".repeat(43))),
        with("tag", json!("A".repeat(22))),
        with("tag", json!("!".repeat(43))),
        with("tag", Value::Null),
        with("expires_at_ms", json!("5")),
        with("expires_at_ms", json!(0)),
        with("expires_at_ms", json!(-1)),
        with("expires_at_ms", json!(1_i64 << 53)),
    ] {
        let r = put_proof(&t, &member, bad.clone(), Some(&pat_s)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert!(entry(&t, &ms, &pat).await.get("link_proof").is_none());
    // Anything else in the body isn't kept.
    let r = put_proof(&t, &member, with("note", json!("x")), Some(&pat_s)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    assert_eq!(entry(&t, &ms, &pat).await["link_proof"], shaped(1));
}

#[tokio::test]
async fn a_proof_does_not_outlive_its_link() {
    let t = TestApp::new().await;
    let (member, ms, _mkeys, _dev) = t.active_device().await;
    let (pat, pat_s, _) = waiting(&t, &ms, "pat@elsewhere.net").await;
    // Declined by the member, and left by the ally.
    for who in ["member", "ally"] {
        let r = put_proof(&t, &member, shaped(1), Some(&pat_s)).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
        let (path, s) = match who {
            "member" => (format!("/v1/me/allies/{pat}"), &ms),
            _ => (format!("/v1/ally/members/{member}"), &pat_s),
        };
        let r = t.call(Method::DELETE, &path, None, Some(s)).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
        assert_eq!(stored_proofs(&t).await, 0, "ended by the {who}");
        let r = put_proof(&t, &member, shaped(1), Some(&pat_s)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        // Invited and accepted again: a new link, with no proof.
        let token = t.invite(&ms, "pat@elsewhere.net").await;
        assert_eq!(t.accept(&token, &pat_s).await.status, StatusCode::CREATED);
        assert!(entry(&t, &ms, &pat).await.get("link_proof").is_none());
    }
}

#[tokio::test]
async fn replacing_keys_drops_the_proof_on_either_side() {
    for by_member in [false, true] {
        let t = TestApp::new().await;
        let (member, ms, mkeys, _dev) = t.active_device().await;
        // One waits; one is approved, whose link starts again as pending.
        let (pat, pat_s, _) = waiting(&t, &ms, "pat@elsewhere.net").await;
        let r = put_proof(&t, &member, shaped(1), Some(&pat_s)).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT);
        let lee = t.link_ally(&member, &mkeys, &ms, "lee@elsewhere.net").await;

        let replacing = |id: UserId, s: String| {
            let t = &t;
            async move {
                let new = MemberKeys::generate(&t.instance_id(), &id, t.clock_ms());
                let r = t
                    .post("/v1/me/keys/replace", new.put_body(), Some(&s))
                    .await;
                assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
            }
        };
        if by_member {
            replacing(member.clone(), ms.clone()).await;
        } else {
            replacing(pat.clone(), pat_s.clone()).await;
            replacing(lee.id.clone(), lee.session.clone()).await;
        }
        assert_eq!(stored_proofs(&t).await, 0, "by_member: {by_member}");
        let e = entry(&t, &ms, &pat).await;
        assert_eq!(e["state"], "pending");
        assert!(e.get("link_proof").is_none());

        // The link that took the place of the approved one has none, and
        // takes none: no invitation led to it.
        let e = entry(&t, &ms, &lee.id).await;
        assert_eq!(e["state"], "pending");
        assert!(e["rekeyed_at_ms"].is_i64());
        assert!(e.get("link_proof").is_none());
        let r = put_proof(&t, &member, shaped(2), Some(&lee.session)).await;
        assert_eq!(r.status, StatusCode::CONFLICT);
        assert_eq!(r.error_code(), "not_pending");
        assert_eq!(stored_proofs(&t).await, 0);
    }
}
