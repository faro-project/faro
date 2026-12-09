//! Replacing lost keys (`POST /v1/me/keys/replace`, PROTOCOL.md §4.3), for
//! an ally, for a member and for someone in a group: every numbered step,
//! the emails, the limits and the refusals. Nothing carries over, and
//! nothing is shared with the new keys until a person approves them.

mod common;

use axum::http::{Method, StatusCode};
use common::roster::{pending, roster, sign_pending};
use common::*;
use faro_crypto::roster::open_epoch_key;
use faro_crypto::{seal_block_list, Recipient};
use faro_proto::api::FeedItem;
use faro_proto::block::{BlockList, DEFAULT_BLOCK_DELAY_SECS};
use faro_proto::encoding::{b64_decode, b64_encode};
use faro_proto::keys::{AccountPublicKeys, MemberEncKeyBinding};
use faro_proto::{EventKind, Hash32, Urgency, UserId};
use faro_server::api::feed::FeedResponse;
use serde_json::{json, Value};

const SECRET: &[u8] = b"{\"reason\":\"a very private flagged moment\"}";
const MIN: i64 = 60 * 1000;
const DAY: i64 = 24 * 60 * MIN;

async fn replace(t: &TestApp, session: &str, keys: &MemberKeys) -> Resp {
    t.post("/v1/me/keys/replace", keys.put_body(), Some(session))
        .await
}

fn new_keys(t: &TestApp, account: &UserId) -> MemberKeys {
    MemberKeys::generate(&t.instance_id(), account, t.clock_ms())
}

async fn newest_event_blob(t: &TestApp, member: &UserId, session: &str) -> String {
    let r = t.feed(member, session).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let f: FeedResponse = serde_json::from_value(r.body).unwrap();
    let id = f
        .items
        .iter()
        .rev()
        .find_map(|e| match &e.item {
            FeedItem::Event { blob_id, .. } => blob_id.clone(),
            _ => None,
        })
        .expect("an event with a body");
    format!("/v1/blobs/{id}")
}

/// The entry for `id` in a list of links (`key` is `ally_id` or
/// `member_id`).
fn link<'a>(list: &'a Value, key: &str, id: &UserId) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|l| l[key] == id.as_str())
        .unwrap_or_else(|| panic!("no link with {id} in {list}"))
}

/// The subjects of `session`'s endorsements, sorted.
async fn endorsed(t: &TestApp, session: &str) -> Vec<String> {
    let r = t.get("/v1/me/endorsements", Some(session)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let mut v: Vec<String> = r.body["endorsements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["subject_id"].as_str().unwrap().to_owned())
        .collect();
    v.sort();
    v
}

fn alerts_with(alerts: &[faro_server::db::repo::alerts::AlertRow], kind: &str) -> Vec<String> {
    alerts
        .iter()
        .filter(|a| a.kind == kind)
        .map(|a| a.detail.clone().unwrap_or_default())
        .collect()
}

#[tokio::test]
async fn an_ally_who_replaces_their_keys_is_approved_again() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, mut dev) = t.active_device().await;
    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;
    let lee = t.link_ally(&member, &mkeys, &ms, "lee@elsewhere.net").await;
    // pat compared codes with the member too.
    let e = t.person_endorsement(&pat.id, &pat.keys, &member, mkeys.sign.public());
    let r = t.put_endorsement(&pat.session, &member, &e).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let mut both = vec![lee.id.to_string(), pat.id.to_string()];
    both.sort();
    assert_eq!(endorsed(&t, &ms).await, both);

    let old = [(pat.id.clone(), pat.keys.enc.public())];
    let ev = dev.next_event_to(EventKind::Flag, Urgency::Urgent, SECRET, &old);
    t.post_events(&dev, &[ev]).await;
    let before = newest_event_blob(&t, &member, &ms).await;
    assert_eq!(
        t.get(&before, Some(&pat.session)).await.status,
        StatusCode::OK
    );
    t.mailer.clear();

    // pat lost their keys and makes new ones.
    t.clock.advance_ms(1);
    let new = new_keys(&t, &pat.id);
    let r = replace(&t, &pat.session, &new).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["sign_pubkey"], json!(new.sign.public()));
    assert_eq!(r.body["enc_pubkey"], json!(new.enc.public()));
    assert_eq!(r.body["to_reapprove"], json!([member]));
    t.remember_keys(&pat.id, &new);

    // 1. The new keys are pat's; the old ones are revoked and their wrapped
    //    copies dropped.
    let k = t.get("/v1/me/keys", Some(&pat.session)).await;
    assert_eq!(k.body["sign_pubkey"], json!(new.sign.public()));
    assert_eq!(k.body["enc_pubkey"], json!(new.enc.public()));
    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM account_keys WHERE user_id = $1 AND revoked_at IS NOT NULL
               AND wrapped_keys = '{}'",
            pat.id.as_str()
        )
        .await,
        1
    );
    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM account_keys WHERE user_id = $1 AND revoked_at IS NULL",
            pat.id.as_str()
        )
        .await,
        1
    );

    // 2. The link ended: nothing is shared with the new keys.
    assert_eq!(
        t.feed(&member, &pat.session).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.get(&before, Some(&pat.session)).await.status,
        StatusCode::NOT_FOUND
    );
    // The member, and the other ally, are told by an alert nobody can
    // switch off; the member and pat by a notice each.
    let alerts = t.alerts(&member).await;
    assert_eq!(
        alerts_with(&alerts, "ally_removed"),
        vec![format!("rekeyed:{}", pat.id)]
    );
    let notice = wait_for_mail(&t, "sam@example.org", "compare the new safety code").await;
    assert!(
        notice.subject.contains("pat replaced their keys"),
        "{notice:?}"
    );
    assert!(notice.text.contains("approve them again"));
    let own = wait_for_mail(&t, &pat.email, "If this wasn't you").await;
    assert!(own.subject.contains("were replaced"), "{own:?}");
    assert!(own.text.contains("asked to approve again"));
    assert!(!own.text.contains("device(s)"), "pat had no devices");
    t.notify_now().await;
    assert!(
        !t.alert_mail_to(&lee.email).is_empty(),
        "the other ally is told"
    );

    // The member sees a link waiting for approval, marked as replaced keys,
    // with the new keys to compare; the stored manifest still lists the old
    // ones (only the member signs it).
    let l = t.get("/v1/me/allies", Some(&ms)).await;
    let pl = link(&l.body["allies"], "ally_id", &pat.id);
    assert_eq!(pl["state"], "pending");
    assert_eq!(pl["ally_keys"], json!(new.public()));
    assert_eq!(pl["rekeyed_at_ms"], json!(t.clock_ms()));
    assert_eq!(
        link(&l.body["allies"], "ally_id", &lee.id)["state"],
        "active"
    );
    assert_eq!(l.body["manifest"]["needs_update"], true);
    assert_eq!(l.body["manifest"]["departed"], json!([pat.id]));
    let latest = t.latest_manifest(&member, &ms).await.unwrap();
    let listed = latest
        .body
        .allies
        .iter()
        .find(|a| a.ally_id == pat.id)
        .unwrap();
    assert_eq!(listed.sign_pubkey, pat.keys.sign.public());
    let mine = t.get("/v1/ally/members", Some(&pat.session)).await;
    assert_eq!(mine.body[0]["state"], "pending");
    assert_eq!(mine.body[0]["rekeyed_at_ms"], json!(t.clock_ms()));
    assert_eq!(mine.body[0]["member_keys"], json!(mkeys.public()));

    // 3. pat had no devices; the member's device was not touched.
    assert!(alerts_with(&alerts, "device_removed").is_empty());
    let me = t
        .device_call(&dev, Method::GET, "/v1/devices/self", b"")
        .await;
    assert_eq!(me.body["status"], "active");

    // 4. The endorsements pat made and those made of pat's old key are
    //    gone; the member's endorsement of lee stays.
    assert_eq!(endorsed(&t, &ms).await, vec![lee.id.to_string()]);
    assert!(endorsed(&t, &pat.session).await.is_empty());
    // An endorsement of the old key is refused now.
    let stale = t.person_endorsement(&member, &mkeys, &pat.id, pat.keys.sign.public());
    let r = t.put_endorsement(&ms, &pat.id, &stale).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "subject_key_mismatch");

    // Approving the old keys again is refused, and so is approving while
    // the manifest still lists them.
    let r = t
        .approve(&member, &mkeys, &ms, &pat.id, &pat.keys.public())
        .await;
    assert_eq!(r.error_code(), "endorsement_mismatch");
    let e = t.ally_endorsement(&member, &mkeys, &pat.id, new.sign.public());
    let m = mkeys.next_manifest(&latest, |a| {
        a.retain(|(id, _, _)| id != &pat.id);
        a.push(new.entry(&pat.id));
    });
    let r = t.approve_with(&ms, &pat.id, &e, &m).await;
    assert_eq!(r.error_code(), "ally_already_in_manifest");

    // The member drops the old keys from the manifest, then approves the
    // new ones.
    let dropped = mkeys.next_manifest(&latest, |a| a.retain(|(id, _, _)| id != &pat.id));
    assert_eq!(
        t.put_manifest(&ms, &dropped).await.status,
        StatusCode::CREATED
    );
    let r = t
        .approve(&member, &mkeys, &ms, &pat.id, &new.public())
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let latest = t.latest_manifest(&member, &ms).await.unwrap();
    let listed = latest
        .body
        .allies
        .iter()
        .find(|a| a.ally_id == pat.id)
        .unwrap();
    assert_eq!(
        (listed.sign_pubkey, listed.enc_pubkey),
        (new.sign.public(), new.enc.public())
    );
    let l = t.get("/v1/me/allies", Some(&ms)).await;
    assert_eq!(l.body["manifest"]["needs_update"], false);

    // What devices seal to the new key, pat reads with it.
    t.clock.advance_ms(1);
    let to_new = [(pat.id.clone(), new.enc.public())];
    let ev = dev.next_event_to(EventKind::Flag, Urgency::Urgent, SECRET, &to_new);
    t.post_events(&dev, &[ev]).await;
    let after = newest_event_blob(&t, &member, &pat.session).await;
    let r = t.get(&after, Some(&pat.session)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let item: faro_proto::EncryptedItem = serde_json::from_value(r.body).unwrap();
    let new_id = faro_proto::keys::key_id(new.enc.public().as_bytes());
    assert!(item
        .envelopes
        .iter()
        .any(|e| e.recipient == pat.id && e.key_id == new_id));
    // What was sealed to the lost key is still there, and still closed to
    // the new one.
    let r = t.get(&before, Some(&pat.session)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let item: faro_proto::EncryptedItem = serde_json::from_value(r.body).unwrap();
    assert!(!item.envelopes.iter().any(|e| e.key_id == new_id));
}

#[tokio::test]
async fn every_member_is_asked_again_and_pending_links_stay_as_they_were() {
    let t = TestApp::new().await;
    let (sam, sam_s) = t.sign_in("sam@example.org").await;
    let sam_keys = t.create_member_keys(&sam, &sam_s).await;
    let (kim, kim_s) = t.sign_in("kim@example.org").await;
    let kim_keys = t.create_member_keys(&kim, &kim_s).await;
    let (ash, ash_s) = t.sign_in("ash@example.org").await;
    let ash_keys = t.create_member_keys(&ash, &ash_s).await;

    // pat is an approved ally of sam and kim, and waiting on ash.
    let pat = t
        .link_ally(&sam, &sam_keys, &sam_s, "pat@elsewhere.net")
        .await;
    let token = t.invite(&kim_s, &pat.email).await;
    let r = t.accept(&token, &pat.session).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let r = t
        .approve(&kim, &kim_keys, &kim_s, &pat.id, &pat.keys.public())
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let token = t.invite(&ash_s, &pat.email).await;
    let r = t.accept(&token, &pat.session).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    t.mailer.clear();

    t.clock.advance_ms(1);
    let new = new_keys(&t, &pat.id);
    let r = replace(&t, &pat.session, &new).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let mut asked: Vec<UserId> = serde_json::from_value(r.body["to_reapprove"].clone()).unwrap();
    asked.sort();
    let mut want = vec![sam.clone(), kim.clone()];
    want.sort();
    assert_eq!(asked, want);

    for (member, session, email, rekeyed) in [
        (&sam, &sam_s, "sam@example.org", true),
        (&kim, &kim_s, "kim@example.org", true),
        (&ash, &ash_s, "ash@example.org", false),
    ] {
        let l = t.get("/v1/me/allies", Some(session)).await;
        let link = &l.body["allies"][0];
        assert_eq!(link["state"], "pending", "{member}");
        assert_eq!(link["ally_keys"], json!(new.public()));
        assert_eq!(link.get("rekeyed_at_ms").is_some(), rekeyed, "{member}");
        let n = alerts_with(&t.alerts(member).await, "ally_removed").len();
        assert_eq!(n, usize::from(rekeyed), "{member}");
        if rekeyed {
            wait_for_mail(&t, email, "compare the new safety code").await;
        }
    }
    // ash, whose link never ended, is not emailed.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(t
        .mail_to("ash@example.org")
        .iter()
        .all(|m| !m.text.contains("replaced")));
    // ash approves the new keys like any first approval.
    let r = t
        .approve(&ash, &ash_keys, &ash_s, &pat.id, &new.public())
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

/// A member's replacement ends the link with every ally at once. Their feed
/// gets one entry for it, not one for each ally, and each ally is told once,
/// by a notice nobody else receives.
#[tokio::test]
async fn a_member_with_several_allies_gets_one_feed_entry_for_a_replacement() {
    let t = TestApp::new().await;
    let (sam, ss) = t.sign_in("sam@example.org").await;
    let sam_keys = t.create_member_keys(&sam, &ss).await;
    let pat = t.link_ally(&sam, &sam_keys, &ss, "pat@elsewhere.net").await;
    let jo = t.link_ally(&sam, &sam_keys, &ss, "jo@elsewhere.net").await;
    let kit = t.link_ally(&sam, &sam_keys, &ss, "kit@elsewhere.net").await;
    t.digest_now().await;
    t.mailer.clear();

    let (_, ss) = t.sign_in("sam@example.org").await;
    let new = new_keys(&t, &sam);
    let r = replace(&t, &ss, &new).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["to_reapprove"].as_array().unwrap().len(), 3);

    // One entry in sam's feed for all three.
    let rekeyed = vec![format!("rekeyed:{sam}")];
    assert_eq!(alerts_with(&t.alerts(&sam).await, "ally_removed"), rekeyed);
    let feed = t.feed(&sam, &ss).await;
    assert_eq!(feed.status, StatusCode::OK, "{:?}", feed.body);
    let entries: Vec<&Value> = feed.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == "ally_removed" && i["detail"] == json!(rekeyed[0]))
        .collect();
    assert_eq!(entries.len(), 1, "{:?}", feed.body);

    // Each ally is told once through the alert pipeline, and only about
    // their own link: nobody is told about the other two.
    t.digest_now().await;
    for ally in [&pat, &jo, &kit] {
        let d = t.digests_to(&ally.email);
        assert_eq!(d.len(), 1, "{}: {d:?}", ally.email);
        assert_eq!(
            d[0].text.matches("sam replaced their keys").count(),
            1,
            "{}",
            d[0].text
        );
        assert!(!d[0].text.contains("no longer an ally"), "{}", d[0].text);
    }
    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM notifications n JOIN alerts a ON a.id = n.alert_id
             WHERE a.member_id = $1 AND a.kind = 'ally_removed' AND a.detail LIKE 'rekeyed:%'
               AND n.recipient_id = a.member_id",
            sam.as_str()
        )
        .await,
        1,
        "sam is notified of one alert, not one for each ally"
    );
}

#[tokio::test]
async fn a_member_who_replaces_their_keys_starts_again() {
    let t = TestApp::new().await;
    let (sam, ss, sam_keys, dev) = t.active_device().await;
    // A second device, still waiting for endorsement.
    let code = t.enroll_code(&ss).await;
    let waiting = t.enroll(&code, &sam_keys.enc).await;
    // A block list.
    let list = sam_keys.sign.endorse(BlockList {
        instance_id: t.instance_id(),
        member_id: sam.clone(),
        version: 1,
        prev_hash: Hash32::ZERO,
        issued_at_ms: t.clock_ms(),
        delay_secs: DEFAULT_BLOCK_DELAY_SECS,
        categories: vec!["adult".into()],
        sites: vec![],
        allowed: vec![],
    });
    let sealed = seal_block_list(
        &list,
        &[Recipient {
            user_id: sam.clone(),
            pubkey: sam_keys.enc.public(),
        }],
    )
    .unwrap();
    let r = t
        .call(
            Method::PUT,
            "/v1/me/block-list",
            Some(serde_json::to_value(&sealed).unwrap()),
            Some(&ss),
        )
        .await;
    assert!(r.status.is_success(), "{:?}", r.body);
    // pat is sam's ally; sam is kim's ally, next to lee; ash is waiting on
    // sam's approval.
    let pat = t.link_ally(&sam, &sam_keys, &ss, "pat@elsewhere.net").await;
    let (kim, ks) = t.sign_in("kim@example.org").await;
    let kim_keys = t.create_member_keys(&kim, &ks).await;
    t.link_ally(&kim, &kim_keys, &ks, "sam@example.org").await;
    let lee = t.link_ally(&kim, &kim_keys, &ks, "lee@elsewhere.net").await;
    let token = t.invite(&ss, "ash@elsewhere.net").await;
    let (ash, ash_s) = t.sign_in("ash@elsewhere.net").await;
    t.create_keys(&ash, &ash_s).await;
    assert_eq!(t.accept(&token, &ash_s).await.status, StatusCode::CREATED);
    // pat compared codes with sam too.
    let e = t.person_endorsement(&pat.id, &pat.keys, &sam, sam_keys.sign.public());
    assert_eq!(
        t.put_endorsement(&pat.session, &sam, &e).await.status,
        StatusCode::OK
    );
    assert_eq!(endorsed(&t, &ss).await, vec![pat.id.to_string()]);
    let mut kims = vec![lee.id.to_string(), sam.to_string()];
    kims.sort();
    assert_eq!(endorsed(&t, &ks).await, kims);
    t.mailer.clear();

    t.clock.advance_ms(1);
    let new = new_keys(&t, &sam);
    let r = replace(&t, &ss, &new).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let mut asked: Vec<UserId> = serde_json::from_value(r.body["to_reapprove"].clone()).unwrap();
    asked.sort();
    let mut want = vec![pat.id.clone(), kim.clone()];
    want.sort();
    assert_eq!(asked, want);
    t.remember_keys(&sam, &new);
    let now = t.clock_ms();

    // 1. The new keys are sam's.
    let k = t.get("/v1/me/keys", Some(&ss)).await;
    assert_eq!(k.body["sign_pubkey"], json!(new.sign.public()));

    // 2. Both active links end and wait again, in either direction; the
    //    pending one with ash stays as it was.
    let mine = t.get("/v1/me/allies", Some(&ss)).await;
    let pl = link(&mine.body["allies"], "ally_id", &pat.id);
    assert_eq!(pl["state"], "pending");
    assert_eq!(pl["rekeyed_at_ms"], json!(now));
    assert_eq!(pl["ally_keys"], json!(pat.keys.public()));
    let al = link(&mine.body["allies"], "ally_id", &ash);
    assert_eq!(al["state"], "pending");
    assert!(al.get("rekeyed_at_ms").is_none());
    let sup = t.get("/v1/ally/members", Some(&ss)).await;
    let kl = link(&sup.body, "member_id", &kim);
    assert_eq!(kl["state"], "pending");
    assert_eq!(kl["rekeyed_at_ms"], json!(now));
    assert_eq!(kl["member_keys"], json!(kim_keys.public()));
    let theirs = t.get("/v1/me/allies", Some(&ks)).await;
    let sl = link(&theirs.body["allies"], "ally_id", &sam);
    assert_eq!(sl["state"], "pending");
    assert_eq!(sl["ally_keys"], json!(new.public()));
    assert_eq!(
        link(&theirs.body["allies"], "ally_id", &lee.id)["state"],
        "active"
    );
    let pats = t.get("/v1/ally/members", Some(&pat.session)).await;
    let ml = link(&pats.body, "member_id", &sam);
    assert_eq!(ml["state"], "pending");
    assert_eq!(ml["member_keys"], json!(new.public()));
    assert_eq!(
        t.feed(&sam, &pat.session).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(t.feed(&kim, &ss).await.status, StatusCode::NOT_FOUND);
    let rekeyed = vec![format!("rekeyed:{sam}")];
    let sam_alerts = t.alerts(&sam).await;
    assert_eq!(alerts_with(&sam_alerts, "ally_removed"), rekeyed);
    assert_eq!(alerts_with(&t.alerts(&kim).await, "ally_removed"), rekeyed);

    // 3. Both devices are removed; the active one raised `device_removed`.
    assert_eq!(
        alerts_with(&sam_alerts, "device_removed"),
        vec!["keys_replaced".to_owned()]
    );
    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM devices WHERE owner_user_id = $1 AND status <> 'removed'",
            sam.as_str()
        )
        .await,
        0
    );
    for d in [&dev, &waiting] {
        let r = t.device_call(d, Method::GET, "/v1/devices/self", b"").await;
        assert_ne!(r.status, StatusCode::OK, "{:?}", r.body);
    }

    // 4. sam's manifests, block lists and endorsements are deleted, and so
    //    are those others made of sam's old key; kim's of lee stays.
    assert!(t.latest_manifest(&sam, &ss).await.is_none());
    for sql in [
        "SELECT COUNT(*) FROM member_manifests WHERE member_id = $1",
        "SELECT COUNT(*) FROM block_lists WHERE member_id = $1",
    ] {
        assert_eq!(count_with(&t.state, sql, sam.as_str()).await, 0, "{sql}");
    }
    assert!(endorsed(&t, &ss).await.is_empty());
    assert!(endorsed(&t, &pat.session).await.is_empty());
    assert_eq!(endorsed(&t, &ks).await, vec![lee.id.to_string()]);

    // The emails: sam's own, and one to each person whose link ended.
    let own = wait_for_mail(&t, "sam@example.org", "If this wasn't you").await;
    assert!(own.subject.contains("were replaced"), "{own:?}");
    assert!(
        own.text.contains("2 device(s) were removed"),
        "{}",
        own.text
    );
    let to_kim = wait_for_mail(&t, "kim@example.org", "until you approve them again").await;
    assert!(to_kim.subject.contains("sam replaced their keys"));
    wait_for_mail(&t, &pat.email, "until sam approves you again").await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(t
        .mail_to("ash@elsewhere.net")
        .iter()
        .all(|m| !m.text.contains("replaced")));
    // The alert reaches pat too, and says what happened: sam didn't remove
    // them, and a pending link waits.
    t.mailer.clear();
    t.digest_now().await;
    let to_pat = t.digests_to(&pat.email);
    assert_eq!(to_pat.len(), 1, "{to_pat:?}");
    assert!(
        to_pat[0].text.contains("sam replaced their keys"),
        "{}",
        to_pat[0].text
    );
    assert!(!to_pat[0].text.contains("no longer an ally"));

    // From here it is the ordinary path: a new list at version 1, each
    // device enrolled again, each approval again.
    let v1 = new.manifest(&t.instance_id(), &sam, 1, &[], t.clock_ms());
    assert_eq!(t.put_manifest(&ss, &v1).await.status, StatusCode::CREATED);
    let code = t.enroll_code(&ss).await;
    let again = t.enroll(&code, &new.enc).await;
    assert_eq!(t.endorse(&again, &new, &ss).await.status, StatusCode::OK);
    let r = t
        .approve(&sam, &new, &ss, &pat.id, &pat.keys.public())
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    // kim's manifest still lists sam's old keys: kim drops them first.
    let latest = t.latest_manifest(&kim, &ks).await.unwrap();
    let e = t.ally_endorsement(&kim, &kim_keys, &sam, new.sign.public());
    let swapped = kim_keys.next_manifest(&latest, |a| {
        a.retain(|(id, _, _)| id != &sam);
        a.push(new.entry(&sam));
    });
    let r = t.approve_with(&ks, &sam, &e, &swapped).await;
    assert_eq!(r.error_code(), "ally_already_in_manifest");
    let dropped = kim_keys.next_manifest(&latest, |a| a.retain(|(id, _, _)| id != &sam));
    assert_eq!(
        t.put_manifest(&ks, &dropped).await.status,
        StatusCode::CREATED
    );
    let r = t.approve(&kim, &kim_keys, &ks, &sam, &new.public()).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

#[tokio::test]
async fn someone_in_a_group_keeps_their_place_and_posting_pauses() {
    let t = TestApp::new().await;
    let (f, fs) = t.sign_in("fac@example.org").await;
    let fk = t.create_keys(&f, &fs).await;
    let r = t
        .post("/v1/groups", json!({ "name": "Tuesday" }), Some(&fs))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let gid = r.body["id"].as_str().unwrap().to_owned();
    sign_pending(&t, &gid, (&f, &fs), &fk.sign).await;
    let (p, ps) = t.sign_in("pat@example.org").await;
    t.create_keys(&p, &ps).await;
    let r = t
        .post(
            &format!("/v1/groups/{gid}/invites"),
            json!({ "emails": ["pat@example.org"] }),
            Some(&fs),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let token = token_from_email(r.body["invites"][0]["invite_url"].as_str().unwrap()).unwrap();
    let r = t
        .post(
            &format!("/v1/group-invites/{token}/accept"),
            json!({}),
            Some(&ps),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    sign_pending(&t, &gid, (&f, &fs), &fk.sign).await;
    assert_eq!(pending(&t, &gid, &fs).await["posting_paused"], false);

    t.clock.advance_ms(1);
    let new = new_keys(&t, &p);
    let r = replace(&t, &ps, &new).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["to_reapprove"], json!([]));

    // 5. pat is still in the group. Their roster entry waits for a `keys`
    //    change that a facilitator signs, with the new keys served together
    //    for the facilitator's browser to check, and whole-group posting
    //    pauses until then.
    let r = t.get(&format!("/v1/groups/{gid}"), Some(&ps)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let pend = pending(&t, &gid, &fs).await;
    assert_eq!(pend["changes"].as_array().unwrap().len(), 1, "{pend}");
    let c = &pend["changes"][0];
    assert_eq!(c["kind"], "keys");
    assert_eq!(c["user_id"], p.as_str());
    assert_eq!(c["sign_pubkey"], json!(new.sign.public()));
    assert_eq!(c["enc_pubkey"], json!(new.enc.public()));
    assert_eq!(pend["bindings"].as_object().unwrap().len(), 1);
    let served = AccountPublicKeys {
        sign_pubkey: serde_json::from_value(c["sign_pubkey"].clone()).unwrap(),
        enc_pubkey: serde_json::from_value(c["enc_pubkey"].clone()).unwrap(),
        enc_binding: serde_json::from_value(pend["bindings"][p.as_str()].clone()).unwrap(),
    };
    assert_eq!(served, new.public());
    faro_crypto::verify_account_keys(&t.instance_id(), &p, &served).unwrap();
    assert_eq!(pend["posting_paused"], true);

    // Once signed, the roster carries the new keys, posting resumes, and the
    // new epoch key opens with the new encryption key.
    sign_pending(&t, &gid, (&f, &fs), &fk.sign).await;
    let state = roster(&t, &gid, &ps).await;
    let entry = &state.members[&p];
    assert_eq!(entry.enc_pubkey, new.enc.public());
    assert_eq!(entry.sign_pubkey, Some(new.sign.public()));
    assert_eq!(pending(&t, &gid, &fs).await["posting_paused"], false);
    let r = t
        .get(&format!("/v1/groups/{gid}/epoch-key"), Some(&ps))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let sealed = b64_decode(r.body["sealed_key"].as_str().unwrap()).unwrap();
    open_epoch_key(
        &new.enc,
        &sealed,
        &t.instance_id(),
        &gid,
        state.epoch,
        &state.epoch_key_check,
    )
    .unwrap();
}

#[tokio::test]
async fn replacing_needs_keys_a_fresh_sign_in_and_a_day_between() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, _dev) = t.active_device().await;

    // Nobody without keys has any to replace, and it is never a way to
    // make the first ones.
    let (nobody, nobody_s) = t.sign_in("nobody@example.org").await;
    let r = replace(&t, &nobody_s, &new_keys(&t, &nobody)).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::CONFLICT, "keys_required")
    );
    assert_eq!(
        t.get("/v1/me/keys", Some(&nobody_s)).await.status,
        StatusCode::NOT_FOUND
    );
    let r = t.post("/v1/me/keys/replace", json!({}), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Version 1's route is gone.
    let r = t
        .post(
            "/v1/me/ally-key/replace",
            new_keys(&t, &nobody).put_body(),
            Some(&nobody_s),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;
    let lee = t.link_ally(&member, &mkeys, &ms, "lee@elsewhere.net").await;
    let pat_live = pat.keys.sign.public();

    // The same keys, or either one of them, can't be the new ones.
    let r = replace(&t, &pat.session, &pat.keys).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::BAD_REQUEST, "keys_unchanged")
    );
    let fresh = new_keys(&t, &pat.id);
    let binding = fresh.sign.endorse(MemberEncKeyBinding {
        instance_id: t.instance_id(),
        member_id: pat.id.clone(),
        member_enc_pubkey: pat.keys.enc.public(),
        endorsed_at_ms: t.clock_ms(),
    });
    let mut same_enc = fresh.put_body();
    same_enc["enc_pubkey"] = json!(pat.keys.enc.public());
    same_enc["enc_binding"] = json!(binding);
    let r = t
        .post("/v1/me/keys/replace", same_enc, Some(&pat.session))
        .await;
    assert_eq!(r.error_code(), "keys_unchanged", "{:?}", r.body);

    // The same checks as a first upload: a weak key, a binding that names
    // someone else or is not signed by the new key, and wrapped copies that
    // are not an object or too large.
    let mut weak = fresh.put_body();
    weak["enc_pubkey"] = json!(b64_encode(&[0u8; 32]));
    let mut other_binding = fresh.put_body();
    other_binding["enc_binding"] = json!(new_keys(&t, &lee.id).binding);
    let mut unsigned = fresh.put_body();
    unsigned["enc_binding"]["sig"] = json!(pat.keys.binding.sig);
    let mut text = fresh.put_body();
    text["wrapped_keys"] = json!("not an object");
    let mut big = fresh.put_body();
    big["wrapped_keys"]["pad"] = json!("x".repeat(17 * 1024));
    for (body, code) in [
        (weak, "invalid_enc_pubkey"),
        (other_binding, "binding_mismatch"),
        (unsigned, "bad_binding_signature"),
        (text, "invalid_wrapped_keys"),
        (big, "invalid_wrapped_keys"),
    ] {
        let r = t
            .post("/v1/me/keys/replace", body, Some(&pat.session))
            .await;
        assert_eq!(
            (r.status, r.error_code()),
            (StatusCode::BAD_REQUEST, code),
            "{:?}",
            r.body
        );
    }
    // Keys someone else registered: refused, and the whole transaction
    // (the revocation included) rolls back.
    let lees = MemberKeys::from_seed(
        faro_crypto::AccountSeed::from_bytes(lee.keys.seed.as_bytes()),
        &t.instance_id(),
        &pat.id,
        t.clock_ms(),
    );
    let r = replace(&t, &pat.session, &lees).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::CONFLICT, "key_in_use")
    );
    assert_eq!(unchanged(&t, &ms, &pat.id).await, pat_live);

    // A session older than ten minutes must sign in again.
    t.clock.advance_ms(10 * MIN + 1);
    let r = replace(&t, &pat.session, &fresh).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::FORBIDDEN, "reauth_required")
    );
    assert_eq!(unchanged(&t, &ms, &pat.id).await, pat_live);

    let (_, signed_in) = t.sign_in(&pat.email).await;
    let r = replace(&t, &signed_in, &fresh).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    // Once a day: a second replacement can't be used to keep alerting
    // members. Nothing was approved in between, so nobody is told again.
    let third = new_keys(&t, &pat.id);
    let r = replace(&t, &signed_in, &third).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::CONFLICT, "keys_replaced_recently")
    );
    t.clock.advance_ms(DAY - 1);
    let (_, later) = t.sign_in(&pat.email).await;
    let r = replace(&t, &later, &third).await;
    assert_eq!(r.error_code(), "keys_replaced_recently");
    t.clock.advance_ms(1);
    let r = replace(&t, &later, &third).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["to_reapprove"], json!([]));
    assert_eq!(
        alerts_with(&t.alerts(&member).await, "ally_removed").len(),
        1
    );
    let k = t.get("/v1/me/keys", Some(&later)).await;
    assert_eq!(k.body["sign_pubkey"], json!(third.sign.public()));
    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM account_keys WHERE user_id = $1",
            pat.id.as_str()
        )
        .await,
        3,
        "revoked keys are kept"
    );

    // Someone on the way out can't.
    let r = t
        .call(
            Method::DELETE,
            "/v1/me",
            Some(json!({ "confirm_email": pat.email })),
            Some(&later),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
    t.clock.advance_ms(DAY);
    let (_, last) = t.sign_in(&pat.email).await;
    let r = replace(&t, &last, &new_keys(&t, &pat.id)).await;
    assert_eq!(
        (r.status, r.error_code()),
        (StatusCode::CONFLICT, "account_deleting"),
        "{:?}",
        r.body
    );
}

/// Check that `ally`'s link with the member is still active, and answer
/// the ally's live signing key as the database has it.
async fn unchanged(t: &TestApp, member_s: &str, ally: &UserId) -> faro_proto::SignPublicKey {
    let l = t.get("/v1/me/allies", Some(member_s)).await;
    assert_eq!(
        link(&l.body["allies"], "ally_id", ally)["state"],
        "active",
        "nothing changed"
    );
    faro_server::db::repo::account_keys::sign_pubkey(t.state.db().pool(), ally)
        .await
        .unwrap()
        .expect("live keys")
}
