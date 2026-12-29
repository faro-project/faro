//! Ally invites, links, the key directory, the feed and blob access, end to
//! end with real keys: invite → accept → approve → device encrypts to the
//! ally → ally reads the feed and decrypts the blob.

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use faro_proto::api::{FeedItem, MemberKeysResponse, SignedRecipientManifest, REQUEST_MAX_SKEW_MS};
use faro_proto::keys::{AccountPublicKeys, PersonEndorsement};
use faro_proto::{EncryptedItem, EventKind, InstanceId, Urgency, UserId};
use faro_server::api::feed::FeedResponse;
use faro_server::config::RegistrationMode;
use serde_json::json;

const SECRET: &[u8] = b"{\"reason\":\"a very private flagged moment\"}";

async fn directory(t: &TestApp, dev: &TestDevice) -> MemberKeysResponse {
    let r = t
        .device_call(
            dev,
            Method::GET,
            &format!("/v1/members/{}/keys", dev.member_id),
            b"",
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    serde_json::from_value(r.body).unwrap()
}

/// The manifest as the member's device fetches it.
async fn manifest_for(t: &TestApp, dev: &TestDevice) -> SignedRecipientManifest {
    let r = t
        .device_call(
            dev,
            Method::GET,
            &format!("/v1/members/{}/recipient-manifest", dev.member_id),
            b"",
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    serde_json::from_value(r.body).unwrap()
}

fn feed_of(r: &Resp) -> FeedResponse {
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    serde_json::from_value(r.body.clone()).unwrap()
}

#[tokio::test]
async fn full_flow_invite_accept_approve_encrypt_read_decrypt() {
    let t = TestApp::new().await; // open registration for example.org only
    let (member, ms, mkeys, mut dev) = t.active_device().await;

    // 1. Invite an ally whose domain could not self-register.
    let email = "pat@elsewhere.net";
    let token = t.invite(&ms, email).await;
    let info = t.get(&format!("/v1/invites/{token}"), None).await;
    assert_eq!(info.status, StatusCode::OK, "{:?}", info.body);
    assert_eq!(info.body["inviter_display_name"], "sam");
    assert_eq!(info.body["instance_name"], "Faro");
    assert_eq!(info.body["email"], email);

    // 2. The invite lets that address sign in; the account is ally-only.
    let (ally, ally_s) = t.sign_in(email).await;
    let me = t.get("/v1/me", Some(&ally_s)).await;
    assert_eq!(me.body["user"]["roles"]["ally"], true);
    assert_eq!(me.body["user"]["roles"]["member"], false);

    // 3. Accepting needs account keys, and refusing does not use up the
    //    invite. With keys made, the link is pending and not yet in the
    //    manifest devices encrypt to.
    let r = t.accept(&token, &ally_s).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "keys_required");
    let akeys = t.create_keys(&ally, &ally_s).await;
    let r = t.accept(&token, &ally_s).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(r.body["member_id"], member.as_str());
    assert_eq!(r.body["state"], "pending");
    wait_for_mail(&t, "sam@example.org", "accepted your invitation").await;
    let allies = t.get("/v1/me/allies", Some(&ms)).await;
    assert_eq!(allies.status, StatusCode::OK);
    let a = &allies.body["allies"][0];
    assert_eq!(a["state"], "pending");
    assert_eq!(a["ally_id"], ally.as_str());
    // Each side is served the other's three public keys together, and
    // checks the binding before using them.
    assert_eq!(a["ally_keys"], json!(akeys.public()));
    let theirs: AccountPublicKeys = serde_json::from_value(a["ally_keys"].clone()).unwrap();
    faro_crypto::verify_account_keys(&t.instance_id(), &ally, &theirs).unwrap();
    let mine = t.get("/v1/ally/members", Some(&ally_s)).await;
    assert_eq!(mine.body[0]["state"], "pending");
    assert_eq!(mine.body[0]["member_keys"], json!(mkeys.public()));
    let members: AccountPublicKeys =
        serde_json::from_value(mine.body[0]["member_keys"].clone()).unwrap();
    faro_crypto::verify_account_keys(&t.instance_id(), &member, &members).unwrap();
    // Both compute the same safety code, over the two signing keys.
    assert_eq!(
        faro_proto::keys::safety_code(&mkeys.sign.public(), &theirs.sign_pubkey),
        faro_proto::keys::safety_code(&akeys.sign.public(), &members.sign_pubkey),
    );
    assert!(manifest_for(&t, &dev).await.body.allies.is_empty());
    // A pending ally has no feed access yet.
    assert_eq!(t.feed(&member, &ally_s).await.status, StatusCode::NOT_FOUND);

    // 4. Approve: the next recipient manifest (stored atomically with the
    //    activation) lists the ally with both their keys, and the member's
    //    endorsement of the ally is kept for the member alone.
    let r = t
        .approve(&member, &mkeys, &ms, &ally, &akeys.public())
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["manifest"]["version"], 2);
    let m = manifest_for(&t, &dev).await;
    faro_crypto::verify_signed(&mkeys.sign.public(), &m).unwrap();
    assert_eq!(m.body.version, 2);
    assert_eq!(m.body.allies.len(), 1);
    assert_eq!(m.body.allies[0].ally_id, ally);
    assert_eq!(m.body.allies[0].enc_pubkey, akeys.enc.public());
    assert_eq!(m.body.allies[0].sign_pubkey, akeys.sign.public());
    assert_eq!(m.body.member_enc_pubkey, mkeys.enc.public());
    let dir = directory(&t, &dev).await;
    assert_eq!(dir.member_sign_pubkey, mkeys.sign.public());
    let e = t.get("/v1/me/endorsements", Some(&ms)).await;
    assert_eq!(e.body["endorsements"].as_array().unwrap().len(), 1);
    assert_eq!(e.body["endorsements"][0]["subject_id"], ally.as_str());
    assert_eq!(
        e.body["endorsements"][0]["subject_sign_pubkey"],
        json!(akeys.sign.public())
    );
    let e = t.get("/v1/me/endorsements", Some(&ally_s)).await;
    assert_eq!(
        e.body["endorsements"],
        json!([]),
        "served to the signer only"
    );

    // 5. The device encrypts an urgent flag to member + the manifest allies.
    let ev = dev.next_event_to(
        EventKind::Flag,
        Urgency::Urgent,
        SECRET,
        &[(ally.clone(), m.body.allies[0].enc_pubkey)],
    );
    let r = t.post_events(&dev, std::slice::from_ref(&ev)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    // A clean capture (urgency none) stays out of the feed.
    let clean = dev.next_event(EventKind::Capture, Urgency::None);
    t.post_events(&dev, &[clean]).await;

    // 6. The ally's feed shows the flag, metadata only (next to the
    //    `ally_added` alert about their own approval).
    let f = feed_of(&t.feed(&member, &ally_s).await);
    let events: Vec<_> = f
        .items
        .iter()
        .filter(|e| matches!(e.item, FeedItem::Event { .. }))
        .collect();
    assert_eq!(events.len(), 1, "{:?}", f.items);
    assert!(f.items.iter().any(|e| matches!(
        &e.item,
        FeedItem::Alert { kind, detail, .. }
            if kind.as_str() == "ally_added"
                && detail.as_deref() == Some(format!("added:{ally}").as_str())
    )));
    let FeedItem::Event {
        seq,
        kind,
        urgency,
        blob_id,
        ..
    } = &events[0].item
    else {
        unreachable!()
    };
    assert_eq!(
        (*seq, *kind, *urgency),
        (0, EventKind::Flag, Urgency::Urgent)
    );
    let blob_id = blob_id.clone().expect("event has a body");
    // The member sees exactly the same feed.
    assert_eq!(feed_of(&t.feed(&member, &ms).await).items, f.items);

    // 7. The ally downloads the ciphertext and decrypts it locally.
    let b = t.get(&format!("/v1/blobs/{blob_id}"), Some(&ally_s)).await;
    assert_eq!(b.status, StatusCode::OK);
    assert_eq!(b.headers["content-type"], "application/json");
    assert!(!String::from_utf8_lossy(&b.raw).contains("private"));
    let item: EncryptedItem = serde_json::from_slice(&b.raw).unwrap();
    let pt = faro_crypto::open_item(&item, &ev.header.body_aad(), &ally, &akeys.enc).unwrap();
    assert_eq!(pt.as_slice(), SECRET);

    // 8. Nobody else gets the feed or the blob: not a stranger, not the
    //    admin, not even with the right id.
    let (_, eve_s) = t.sign_in("eve@example.org").await;
    assert_eq!(t.feed(&member, &eve_s).await.status, StatusCode::NOT_FOUND);
    let r = t.get(&format!("/v1/blobs/{blob_id}"), Some(&eve_s)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let missing = t
        .get(&format!("/v1/blobs/{}", "0".repeat(32)), Some(&eve_s))
        .await;
    assert_eq!(missing.body, r.body, "denial looks exactly like absence");
    let r = t.get(&format!("/v1/blobs/{blob_id}"), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn removing_an_ally_revokes_access_and_tells_them() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, mut dev) = t.active_device().await;
    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;
    let lee = t.link_ally(&member, &mkeys, &ms, "lee@elsewhere.net").await;
    let ev = dev.next_event_to(
        EventKind::Flag,
        Urgency::Urgent,
        SECRET,
        &[
            (pat.id.clone(), pat.keys.enc.public()),
            (lee.id.clone(), lee.keys.enc.public()),
        ],
    );
    t.post_events(&dev, &[ev]).await;
    let f = feed_of(&t.feed(&member, &pat.session).await);
    let blob_id = f
        .items
        .iter()
        .find_map(|e| match &e.item {
            FeedItem::Event { blob_id, .. } => Some(blob_id.clone()),
            _ => None,
        })
        .expect("the flag is in the feed");
    let blob = format!("/v1/blobs/{}", blob_id.clone().unwrap());
    assert_eq!(
        t.get(&blob, Some(&pat.session)).await.status,
        StatusCode::OK
    );

    // Removing an approved ally needs the next manifest without them.
    let r = t
        .call(
            Method::DELETE,
            &format!("/v1/me/allies/{}", pat.id),
            None,
            Some(&ms),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.error_code(), "manifest_required");
    let r = t.remove_ally(&member, &mkeys, &ms, &pat.id).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    // Access ends at once, although pat was an envelope recipient.
    assert_eq!(
        t.feed(&member, &pat.session).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.get(&blob, Some(&pat.session)).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.get(&blob, Some(&lee.session)).await.status,
        StatusCode::OK
    );
    // Devices stop encrypting to pat: the manifest stored with the removal
    // lists lee only.
    let m = manifest_for(&t, &dev).await;
    assert_eq!(m.body.version, 4);
    assert_eq!(
        m.body.allies.iter().map(|a| &a.ally_id).collect::<Vec<_>>(),
        vec![&lee.id]
    );

    // The removal is a normal alert in the feed of everyone still entitled.
    let f = feed_of(&t.feed(&member, &lee.session).await);
    let removed = f
        .items
        .iter()
        .find_map(|e| match &e.item {
            FeedItem::Alert {
                kind,
                urgency,
                detail,
                ..
            } if kind.as_str() == "ally_removed" => Some((*urgency, detail.clone())),
            _ => None,
        })
        .expect("ally_removed in the feed");
    assert_eq!(removed.0, Urgency::Normal);
    assert_eq!(
        removed.1.as_deref(),
        Some(format!("removed:{}", pat.id).as_str())
    );

    // Notifications: normal → digest. The removed ally is told although no
    // longer an ally; the remaining ally and the member are told too.
    t.mailer.clear();
    t.digest_now().await;
    let to_pat = t.digests_to(&pat.email);
    assert_eq!(to_pat.len(), 1, "{to_pat:?}");
    assert!(to_pat[0].text.contains("You are no longer an ally for sam"));
    assert!(!to_pat[0].text.contains("private"));
    // pat's earlier (undelivered) urgent item about sam was dropped, so the
    // digest names nothing but the removal.
    assert!(!to_pat[0].text.contains("urgent"));
    assert_eq!(t.digests_to(&lee.email).len(), 1);
    assert_eq!(t.digests_to("sam@example.org").len(), 1);
    // The member cannot remove the same ally twice.
    let r = t.remove_ally(&member, &mkeys, &ms, &pat.id).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(
        manifest_for(&t, &dev).await.body.version,
        4,
        "nothing stored"
    );
}

#[tokio::test]
async fn an_ally_can_leave_and_the_member_is_told() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, _dev) = t.active_device().await;
    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;
    let r = t
        .call(
            Method::DELETE,
            &format!("/v1/ally/members/{member}"),
            None,
            Some(&pat.session),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        t.feed(&member, &pat.session).await.status,
        StatusCode::NOT_FOUND
    );
    let alerts = t.alerts(&member).await;
    let a = alerts.iter().find(|a| a.kind == "ally_removed").unwrap();
    assert_eq!(
        a.detail.as_deref(),
        Some(format!("left:{}", pat.id).as_str())
    );
    // The member is told that devices keep encrypting to pat until they
    // sign a manifest without them.
    let notice = wait_for_mail(&t, "sam@example.org", "keep encrypting new items to them").await;
    assert!(notice.subject.contains("is no longer your ally"));
    t.mailer.clear();
    t.digest_now().await;
    assert_eq!(t.digests_to("sam@example.org").len(), 1);
    assert!(
        t.digests_to(&pat.email).is_empty(),
        "the leaver is not re-told"
    );
    // The ally list says the manifest needs updating.
    let l = t.get("/v1/me/allies", Some(&ms)).await;
    assert_eq!(l.body["allies"], json!([]));
    assert_eq!(l.body["manifest"]["needs_update"], true);
    assert_eq!(l.body["manifest"]["departed"], json!([pat.id]));
    assert_eq!(l.body["manifest"]["current"]["version"], 2);
    // The stored manifest still lists pat (only the member can sign), but
    // pat's access is gone regardless.
    let latest = t.latest_manifest(&member, &ms).await.unwrap();
    assert_eq!(latest.body.allies[0].ally_id, pat.id);
    // The member signs the update; the warning clears.
    let next = mkeys.next_manifest(&latest, |a| a.clear());
    assert_eq!(t.put_manifest(&ms, &next).await.status, StatusCode::CREATED);
    let l = t.get("/v1/me/allies", Some(&ms)).await;
    assert_eq!(l.body["manifest"]["needs_update"], false);
    assert_eq!(l.body["manifest"]["departed"], json!([]));
    // Re-inviting works.
    let token = t.invite(&ms, &pat.email).await;
    let r = t.accept(&token, &pat.session).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
}

/// The blob of the newest event in `member`'s feed, as the member sees it.
async fn newest_event_blob(t: &TestApp, member: &UserId, session: &str) -> String {
    let f = feed_of(&t.feed(member, session).await);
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

#[tokio::test]
async fn re_approved_ally_cannot_read_items_sealed_while_they_were_not_an_ally() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, mut dev) = t.active_device().await;
    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;
    let to_pat = [(pat.id.clone(), pat.keys.enc.public())];

    // Sealed to pat while pat is an ally: readable.
    let ev = dev.next_event_to(EventKind::Flag, Urgency::Urgent, SECRET, &to_pat);
    t.post_events(&dev, &[ev]).await;
    let during = newest_event_blob(&t, &member, &ms).await;
    assert_eq!(
        t.get(&during, Some(&pat.session)).await.status,
        StatusCode::OK
    );
    // Not sealed to pat: never readable, active link or not.
    let ev = dev.next_event_to(EventKind::Flag, Urgency::Urgent, SECRET, &[]);
    t.post_events(&dev, &[ev]).await;
    let not_sealed = newest_event_blob(&t, &member, &ms).await;
    assert_eq!(
        t.get(&not_sealed, Some(&pat.session)).await.status,
        StatusCode::NOT_FOUND
    );

    // pat leaves; the device has not seen a new manifest yet and keeps
    // sealing to pat (PROTOCOL §5.1: removal is forward-only).
    t.clock.advance_ms(1);
    let r = t
        .call(
            Method::DELETE,
            &format!("/v1/ally/members/{member}"),
            None,
            Some(&pat.session),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    t.clock.advance_ms(1);
    let ev = dev.next_event_to(EventKind::Flag, Urgency::Urgent, SECRET, &to_pat);
    t.post_events(&dev, &[ev]).await;
    let gap = newest_event_blob(&t, &member, &ms).await;
    assert_eq!(
        t.get(&gap, Some(&pat.session)).await.status,
        StatusCode::NOT_FOUND
    );

    // Three weeks later the member drops pat from the manifest, re-invites
    // and approves them again.
    t.clock.advance_ms(21 * 24 * 3600 * 1000);
    let latest = t.latest_manifest(&member, &ms).await.unwrap();
    let next = mkeys.next_manifest(&latest, |a| a.clear());
    assert_eq!(t.put_manifest(&ms, &next).await.status, StatusCode::CREATED);
    let token = t.invite(&ms, &pat.email).await;
    let r = t.accept(&token, &pat.session).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let r = t
        .approve(&member, &mkeys, &ms, &pat.id, &pat.keys.public())
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    // The item sealed during the gap stays closed to pat; the one from the
    // earlier link (which pat could already decrypt) is readable again.
    assert_eq!(
        t.get(&gap, Some(&pat.session)).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.get(&during, Some(&pat.session)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        t.get(&not_sealed, Some(&pat.session)).await.status,
        StatusCode::NOT_FOUND
    );
    // New items sealed to pat are readable.
    t.clock.advance_ms(1);
    let ev = dev.next_event_to(EventKind::Flag, Urgency::Urgent, SECRET, &to_pat);
    t.post_events(&dev, &[ev]).await;
    let after = newest_event_blob(&t, &member, &ms).await;
    assert_eq!(
        t.get(&after, Some(&pat.session)).await.status,
        StatusCode::OK
    );
    // The member reads everything.
    for b in [&during, &not_sealed, &gap, &after] {
        assert_eq!(t.get(b, Some(&ms)).await.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn approval_must_be_signed_by_the_member_over_the_stored_key() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, dev) = t.active_device().await;
    let token = t.invite(&ms, "pat@elsewhere.net").await;
    let (ally, ally_s) = t.sign_in("pat@elsewhere.net").await;
    let akeys = t.create_keys(&ally, &ally_s).await;
    assert_eq!(t.accept(&token, &ally_s).await.status, StatusCode::CREATED);
    let first = manifest_for(&t, &dev).await;
    let good_manifest = mkeys.manifest_after(&first, &[akeys.entry(&ally)], t.clock_ms());
    let endorse = |signer: &UserId, keys: &MemberKeys, subject: &UserId, key| {
        keys.sign.endorse(PersonEndorsement {
            instance_id: t.instance_id(),
            signer_id: signer.clone(),
            subject_id: subject.clone(),
            subject_sign_pubkey: key,
            endorsed_at_ms: t.clock_ms(),
        })
    };

    // Keys the instance (or anyone) swapped in: not the stored keys.
    let other = MemberKeys::generate(&t.instance_id(), &ally, t.clock_ms());
    let r = t
        .approve(&member, &mkeys, &ms, &ally, &other.public())
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.error_code(), "endorsement_mismatch");

    // Signed by a key that is not the member's.
    let forger = MemberKeys::generate(&t.instance_id(), &member, t.clock_ms());
    let e = endorse(&member, &forger, &ally, akeys.sign.public());
    let r = t.approve_with(&ms, &ally, &e, &good_manifest).await;
    assert_eq!(r.error_code(), "bad_endorsement_signature");

    // A correctly signed endorsement with a tampered body.
    let mut e = endorse(&member, &mkeys, &ally, akeys.sign.public());
    e.body.endorsed_at_ms += 1;
    let r = t.approve_with(&ms, &ally, &e, &good_manifest).await;
    assert_eq!(r.error_code(), "bad_endorsement_signature");
    // A bare endorsement (no manifest) is refused, and so is version 1's
    // endorsement of the ally's encryption key.
    let e = endorse(&member, &mkeys, &ally, akeys.sign.public());
    let path = format!("/v1/me/allies/{ally}/approve");
    let r = t
        .post(&path, serde_json::to_value(&e).unwrap(), Some(&ms))
        .await;
    assert_eq!(r.error_code(), "invalid_json");
    let v1 = json!({
        "endorsement": {
            "instance_id": t.instance_id(),
            "member_id": member,
            "ally_id": ally,
            "ally_enc_pubkey": akeys.enc.public(),
            "endorsed_at_ms": 1,
            "sig": e.sig,
        },
        "manifest": good_manifest,
    });
    let r = t.post(&path, v1, Some(&ms)).await;
    assert_eq!(r.error_code(), "invalid_json");

    // Naming another instance, signer, subject or signing key.
    for (i, signer, subject, key) in [
        (
            InstanceId::new("inst_other"),
            member.clone(),
            ally.clone(),
            akeys.sign.public(),
        ),
        (
            t.instance_id(),
            UserId::new("usr_someoneelse"),
            ally.clone(),
            akeys.sign.public(),
        ),
        (
            t.instance_id(),
            member.clone(),
            UserId::new("usr_someoneelse"),
            akeys.sign.public(),
        ),
        (
            t.instance_id(),
            member.clone(),
            ally.clone(),
            other.sign.public(),
        ),
    ] {
        let e = mkeys.sign.endorse(PersonEndorsement {
            instance_id: i,
            signer_id: signer,
            subject_id: subject,
            subject_sign_pubkey: key,
            endorsed_at_ms: t.clock_ms(),
        });
        let r = t.approve_with(&ms, &ally, &e, &good_manifest).await;
        assert_eq!(r.error_code(), "endorsement_mismatch");
    }

    // The manifest must list the ally with both of their stored keys.
    let e = endorse(&member, &mkeys, &ally, akeys.sign.public());
    for entry in [
        (ally.clone(), akeys.sign.public(), other.enc.public()),
        (ally.clone(), other.sign.public(), akeys.enc.public()),
    ] {
        let wrong = mkeys.manifest_after(&first, &[entry], t.clock_ms());
        let r = t.approve_with(&ms, &ally, &e, &wrong).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.error_code(), "manifest_set_mismatch");
    }
    // Nothing above activated the link, stored a manifest or stored an
    // endorsement.
    assert!(manifest_for(&t, &dev).await.body.allies.is_empty());
    assert_eq!(manifest_for(&t, &dev).await.body.version, 1);
    let mine = t.get("/v1/me/endorsements", Some(&ms)).await;
    assert_eq!(mine.body["endorsements"], json!([]));

    // Another member cannot approve this link (it is not theirs).
    let (other_m, other_s) = t.sign_in("alex@example.org").await;
    let other_keys = t.create_member_keys(&other_m, &other_s).await;
    let r = t
        .approve(&other_m, &other_keys, &other_s, &ally, &akeys.public())
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // An ally whose keys are gone cannot be approved.
    let token = t.invite(&ms, "lee@elsewhere.net").await;
    let (lee, lee_s) = t.sign_in("lee@elsewhere.net").await;
    let lee_keys = t.create_keys(&lee, &lee_s).await;
    assert_eq!(t.accept(&token, &lee_s).await.status, StatusCode::CREATED);
    sqlx::query("UPDATE account_keys SET revoked_at = 1 WHERE user_id = $1")
        .bind(lee.as_str())
        .execute(t.state.db().pool())
        .await
        .unwrap();
    let r = t
        .approve(&member, &mkeys, &ms, &lee, &lee_keys.public())
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "ally_has_no_keys");

    // The real approval works exactly once.
    let r = t
        .approve(&member, &mkeys, &ms, &ally, &akeys.public())
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = t
        .approve(&member, &mkeys, &ms, &ally, &akeys.public())
        .await;
    assert_eq!(r.error_code(), "already_active");
}

#[tokio::test]
async fn admins_cannot_create_links_or_approve_for_anyone() {
    let t = TestApp::new().await;
    let (_admin, admin_s) = t.setup_admin("admin@example.org").await;
    let (member, ms, mkeys, dev) = t.active_device().await;
    let token = t.invite(&ms, "pat@elsewhere.net").await;
    let (ally, ally_s) = t.sign_in("pat@elsewhere.net").await;
    let akeys = t.create_keys(&ally, &ally_s).await;
    t.accept(&token, &ally_s).await;

    // The admin's own approve call only ever concerns the admin's own links.
    let admin_keys = t.create_member_keys(&_admin, &admin_s).await;
    let r = t
        .approve(&member, &admin_keys, &admin_s, &ally, &akeys.public())
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // An admin can't read the member's ally list, feed or blobs.
    assert!(t.get("/v1/me/allies", Some(&admin_s)).await.body["allies"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(
        t.feed(&member, &admin_s).await.status,
        StatusCode::NOT_FOUND
    );
    // An admin can't accept an invite addressed to someone else.
    let token2 = t.invite(&ms, "lee@elsewhere.net").await;
    let r = t.accept(&token2, &admin_s).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.error_code(), "invite_email_mismatch");
    assert!(manifest_for(&t, &dev).await.body.allies.is_empty());

    // An admin without the member role cannot invite at all.
    let t2 = TestApp::new().await;
    let (_a, s2) = t2.setup_admin("admin@example.org").await;
    sqlx::query("UPDATE users SET is_member = 0")
        .execute(t2.state.db().pool())
        .await
        .unwrap();
    let r = t2
        .post(
            "/v1/me/invites",
            json!({"email": "x@example.org"}),
            Some(&s2),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let _ = mkeys;
}

#[tokio::test]
async fn invite_rules_and_adversarial_accepts() {
    let t = TestApp::new().await;
    let (member, ms, _mkeys, _dev) = t.active_device().await;

    // Garbage, unknown and self invites.
    let r = t
        .post(
            "/v1/me/invites",
            json!({"email": "sam@example.org"}),
            Some(&ms),
        )
        .await;
    assert_eq!(r.error_code(), "cannot_invite_self");
    let r = t
        .post(
            "/v1/me/invites",
            json!({"email": "not-an-email"}),
            Some(&ms),
        )
        .await;
    assert_eq!(r.error_code(), "invalid_email");
    for bad in ["short", &"A".repeat(43)] {
        assert_eq!(
            t.get(&format!("/v1/invites/{bad}"), None).await.status,
            StatusCode::NOT_FOUND
        );
    }

    let token = t.invite(&ms, "pat@elsewhere.net").await;
    // The token is stored hashed only.
    assert_eq!(
        count_with(
            &t.state,
            "SELECT COUNT(*) FROM invites WHERE token_hash = $1",
            &token
        )
        .await,
        0
    );
    let (ally, ally_s) = t.sign_in("pat@elsewhere.net").await;
    let accept_path = format!("/v1/invites/{token}/accept");

    // Version 1's body (a key in the accept) is refused, and so is
    // accepting without account keys; neither uses up the invite.
    let v1_keys = MemberKeys::generate(&t.instance_id(), &ally, t.clock_ms());
    let r = t
        .post(
            &accept_path,
            json!({"enc_pubkey": v1_keys.enc.public(), "wrapped_privkey": {}}),
            Some(&ally_s),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.error_code(), "invalid_json");
    let r = t.accept(&token, &ally_s).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "keys_required");
    // Accept needs a session.
    let r = t.post(&accept_path, json!({}), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let keys = t.create_keys(&ally, &ally_s).await;
    assert_eq!(t.accept(&token, &ally_s).await.status, StatusCode::CREATED);
    // Single use.
    assert_eq!(
        t.accept(&token, &ally_s).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.get(&format!("/v1/invites/{token}"), None).await.status,
        StatusCode::NOT_FOUND
    );
    // An existing link blocks a second invite.
    let r = t
        .post(
            "/v1/me/invites",
            json!({"email": "pat@elsewhere.net"}),
            Some(&ms),
        )
        .await;
    assert_eq!(r.error_code(), "already_linked");

    // One set of keys for each account: a second member's link uses the
    // same keys.
    let (m2, s2) = t.sign_in("alex@example.org").await;
    t.create_member_keys(&m2, &s2).await;
    let token2 = t.invite(&s2, "pat@elsewhere.net").await;
    assert_eq!(t.accept(&token2, &ally_s).await.status, StatusCode::CREATED);
    let k = t.get("/v1/me/keys", Some(&ally_s)).await;
    assert_eq!(k.body["sign_pubkey"], json!(keys.sign.public()));
    for session in [&ms, &s2] {
        let l = t.get("/v1/me/allies", Some(session)).await;
        assert_eq!(l.body["allies"][0]["ally_keys"], json!(keys.public()));
    }
    let members = t.get("/v1/ally/members", Some(&ally_s)).await;
    assert_eq!(members.body.as_array().unwrap().len(), 2);
    let _ = member;
}

#[tokio::test]
async fn invites_expire_after_seven_days() {
    let t = TestApp::new().await;
    let (_m, ms, _k, _d) = t.active_device().await;
    let token = t.invite(&ms, "pat@elsewhere.net").await;
    t.clock
        .advance_ms(faro_server::api::invites::INVITE_TTL_MS + 1);
    assert_eq!(
        t.get(&format!("/v1/invites/{token}"), None).await.status,
        StatusCode::NOT_FOUND
    );
    // And no longer lets the address create an account.
    t.post(
        "/v1/auth/magic-link",
        json!({"email": "pat@elsewhere.net"}),
        None,
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(!t
        .mailer
        .sent()
        .iter()
        .any(|m| m.to == "pat@elsewhere.net" && m.text.contains("/auth/verify")));
}

#[tokio::test]
async fn invite_only_mode_admits_invited_addresses_only() {
    let t = TestApp::with_config(|c| {
        c.registration.mode = RegistrationMode::InviteOnly;
        c.registration.allowed_email_domains.clear();
    })
    .await;
    let (admin, admin_s) = t.setup_admin("admin@example.org").await;
    let keys = t.create_member_keys(&admin, &admin_s).await;
    // Uninvited: no sign-in email.
    t.post(
        "/v1/auth/magic-link",
        json!({"email": "pat@elsewhere.net"}),
        None,
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(t.mail_to("pat@elsewhere.net").is_empty());
    // Invited: in.
    let pat = t
        .link_ally(&admin, &keys, &admin_s, "pat@elsewhere.net")
        .await;
    let me = t.get("/v1/me", Some(&pat.session)).await;
    assert_eq!(me.body["user"]["roles"]["ally"], true);

    // Admin member invite: the invitee becomes a member by signing in.
    let r = t
        .post(
            "/admin/api/invites",
            json!({"email": "newmember@example.org"}),
            Some(&admin_s),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    wait_for_mail(&t, "newmember@example.org", "/invite#token=").await;
    let (_nm, nms) = t.sign_in("newmember@example.org").await;
    let me = t.get("/v1/me", Some(&nms)).await;
    assert_eq!(me.body["user"]["roles"]["member"], true);
    assert_eq!(me.body["user"]["roles"]["admin"], false);
}

/// An ally who is still signed in never signs in again, so a member
/// invitation sent to them afterwards is redeemed from that session.
#[tokio::test]
async fn a_signed_in_ally_joins_as_a_member_from_the_invitation() {
    let t = TestApp::with_config(|c| {
        c.registration.mode = RegistrationMode::InviteOnly;
        c.registration.allowed_email_domains.clear();
    })
    .await;
    let (admin, admin_s) = t.setup_admin("admin@example.org").await;
    let keys = t.create_member_keys(&admin, &admin_s).await;
    let pat = t
        .link_ally(&admin, &keys, &admin_s, "pat@elsewhere.net")
        .await;
    let me = t.get("/v1/me", Some(&pat.session)).await;
    assert_eq!(me.body["user"]["roles"]["member"], false);

    let r = t
        .post(
            "/admin/api/invites",
            json!({"email": "pat@elsewhere.net"}),
            Some(&admin_s),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let token = token_from_email(r.body["invite_url"].as_str().unwrap()).unwrap();
    let join = format!("/v1/invites/{token}/join");

    // It needs a session, for the invited address.
    assert_eq!(
        t.post(&join, json!({}), None).await.status,
        StatusCode::UNAUTHORIZED
    );
    let ally_token = t.invite(&admin_s, "sam@elsewhere.net").await;
    let (_sam, sam_s) = t.sign_in("sam@elsewhere.net").await;
    let r = t.post(&join, json!({}), Some(&sam_s)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.error_code(), "invite_email_mismatch");
    // The ally route doesn't take it, nor this one an ally invitation.
    assert_eq!(
        t.accept(&token, &pat.session).await.status,
        StatusCode::NOT_FOUND
    );
    let r = t
        .post(
            &format!("/v1/invites/{ally_token}/join"),
            json!({}),
            Some(&sam_s),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let r = t.post(&join, json!({}), Some(&pat.session)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["user"]["roles"]["member"], true);
    assert_eq!(r.body["user"]["roles"]["ally"], true);
    let me = t.get("/v1/me", Some(&pat.session)).await;
    assert_eq!(me.body["user"]["roles"]["member"], true);
    // Single use.
    assert_eq!(
        t.post(&join, json!({}), Some(&pat.session)).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn an_invitation_from_a_disabled_inviter_does_not_open_registration() {
    let t = TestApp::with_config(|c| {
        c.registration.mode = RegistrationMode::InviteOnly;
        c.registration.allowed_email_domains.clear();
    })
    .await;
    let (_admin, admin_s) = t.setup_admin("admin@example.org").await;
    let r = t
        .post(
            "/admin/api/invites",
            json!({"email": "sam@example.org"}),
            Some(&admin_s),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    wait_for_mail(&t, "sam@example.org", "/invite#token=").await;
    let (sam, sam_s) = t.sign_in("sam@example.org").await;
    let invite = || {
        t.post(
            "/v1/me/invites",
            json!({"email": "pat@elsewhere.net"}),
            Some(&sam_s),
        )
    };
    // Inviting needs account keys.
    let r = invite().await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "keys_required");
    t.create_keys(&sam, &sam_s).await;
    let r = invite().await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let token = r.body["invite_url"]
        .as_str()
        .unwrap()
        .rsplit('=')
        .next()
        .unwrap()
        .to_owned();
    assert_eq!(
        t.get(&format!("/v1/invites/{token}"), None).await.status,
        StatusCode::OK
    );
    let r = t
        .post(
            &format!("/admin/api/users/{sam}/disable"),
            json!({}),
            Some(&admin_s),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    // The invitation no longer lets the address register, or be looked up.
    wait_for_mail(&t, "pat@elsewhere.net", "/invite#token=").await;
    t.mailer.clear();
    t.post(
        "/v1/auth/magic-link",
        json!({"email": "pat@elsewhere.net"}),
        None,
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(t.mail_to("pat@elsewhere.net").is_empty());
    assert_eq!(
        t.get(&format!("/v1/invites/{token}"), None).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn closed_mode_invites_do_not_create_accounts() {
    let t = TestApp::with_config(|c| {
        c.registration.mode = RegistrationMode::Closed;
    })
    .await;
    let (admin, admin_s) = t.setup_admin("admin@example.org").await;
    t.create_member_keys(&admin, &admin_s).await;
    t.invite(&admin_s, "pat@elsewhere.net").await;
    t.post(
        "/v1/auth/magic-link",
        json!({"email": "pat@elsewhere.net"}),
        None,
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(!t
        .mail_to("pat@elsewhere.net")
        .iter()
        .any(|m| m.text.contains("/auth/verify")));
}

#[tokio::test]
async fn feed_pages_never_skip_items_sharing_a_millisecond() {
    let t = TestApp::new().await;
    let (member, ms, _k, mut dev) = t.active_device().await;
    // The manual clock does not move: all 25 events share one receive time.
    let evs: Vec<_> = (0..25)
        .map(|_| dev.next_event(EventKind::SettingsChange, Urgency::Normal))
        .collect();
    t.post_events(&dev, &evs).await;
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10 {
        let path = match &cursor {
            Some(c) => format!("/v1/ally/feed?member_id={member}&limit=7&cursor={c}"),
            None => format!("/v1/ally/feed?member_id={member}&limit=7"),
        };
        let f = feed_of(&t.get(&path, Some(&ms)).await);
        for e in &f.items {
            if let FeedItem::Event { seq, .. } = e.item {
                seen.push(seq);
            }
        }
        cursor = f.next_cursor.clone();
        if !f.has_more {
            break;
        }
    }
    assert_eq!(seen, (0..25).collect::<Vec<u64>>());
    // Polling with the last cursor returns nothing new.
    let f = feed_of(
        &t.get(
            &format!(
                "/v1/ally/feed?member_id={member}&cursor={}",
                cursor.unwrap()
            ),
            Some(&ms),
        )
        .await,
    );
    assert!(f.items.is_empty());
    let r = t
        .get(
            &format!("/v1/ally/feed?member_id={member}&cursor=junk"),
            Some(&ms),
        )
        .await;
    assert_eq!(r.error_code(), "invalid_cursor");
    // since_ms filters by receive time.
    let f = feed_of(
        &t.get(
            &format!("/v1/ally/feed?member_id={member}&since_ms={}", t.clock_ms()),
            Some(&ms),
        )
        .await,
    );
    assert!(f.items.is_empty());
}

/// Newest first (#225): a reader that stops paging early must have the
/// newest items, not the oldest, and `since_ms` bounds every page.
#[tokio::test]
async fn feed_pages_newest_first_down_to_since_ms() {
    let t = TestApp::new().await;
    let (member, ms, _k, mut dev) = t.active_device().await;
    // Three batches at three receive times, 9 events each, so pages of 4
    // cut through batches that share a millisecond.
    let mut times = Vec::new();
    for _ in 0..3 {
        t.clock.advance_ms(1000);
        times.push(t.clock_ms());
        let evs: Vec<_> = (0..9)
            .map(|_| dev.next_event(EventKind::SettingsChange, Urgency::Normal))
            .collect();
        t.post_events(&dev, &evs).await;
    }
    let read = |since: i64| {
        let t = &t;
        let member = &member;
        let ms = &ms;
        async move {
            let mut seen = Vec::new();
            let mut cursor: Option<String> = None;
            for _ in 0..20 {
                let mut path =
                    format!("/v1/ally/feed?member_id={member}&limit=4&order=desc&since_ms={since}");
                if let Some(c) = &cursor {
                    path.push_str(&format!("&cursor={c}"));
                }
                let f = feed_of(&t.get(&path, Some(ms)).await);
                for e in &f.items {
                    if let FeedItem::Event { seq, .. } = e.item {
                        seen.push((e.received_at_ms, seq));
                    }
                }
                cursor = f.next_cursor.clone();
                if !f.has_more {
                    break;
                }
            }
            seen
        }
    };
    let all = read(0).await;
    // The first page is the newest batch; nothing is skipped or repeated.
    assert_eq!(
        all.iter().map(|(_, s)| *s).collect::<Vec<u64>>(),
        (0..27).rev().collect::<Vec<u64>>()
    );
    assert!(all[..4].iter().all(|(at, _)| *at == times[2]));
    // `since_ms` is exclusive and applies to every page, not just the first.
    let recent = read(times[0]).await;
    assert_eq!(
        recent.iter().map(|(_, s)| *s).collect::<Vec<u64>>(),
        (9..27).rev().collect::<Vec<u64>>()
    );
    // An unknown order is refused.
    let r = t
        .get(
            &format!("/v1/ally/feed?member_id={member}&order=up"),
            Some(&ms),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_feed_says_what_each_device_is_to_those_who_can_read_it() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, mut mac) = t.active_device().await;
    let code = t.enroll_code(&ms).await;
    let mut phone = t.enroll_as(&code, &mkeys.enc, "ios", "iPhone-X").await;
    assert_eq!(t.endorse(&phone, &mkeys, &ms).await.status, StatusCode::OK);
    let code = t.enroll_code(&ms).await;
    let mut laptop = t.enroll_as(&code, &mkeys.enc, "linux", "Laptop-X").await;
    assert_eq!(t.endorse(&laptop, &mkeys, &ms).await.status, StatusCode::OK);
    // A device that never sends anything stays out of the map.
    let code = t.enroll_code(&ms).await;
    let quiet = t.enroll_as(&code, &mkeys.enc, "windows", "Desk").await;
    assert_eq!(t.endorse(&quiet, &mkeys, &ms).await.status, StatusCode::OK);

    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;
    let bye = phone.next_event(EventKind::Goodbye, Urgency::Urgent);
    let flag = mac.next_event(EventKind::SettingsChange, Urgency::Normal);
    t.post_events(&phone, &[bye]).await;
    t.post_events(&mac, &[flag]).await;
    let tamper = laptop.next_event(EventKind::Tamper, Urgency::Urgent);
    t.post_events(&laptop, &[tamper]).await;

    let want = |f: &FeedResponse| {
        let mut m = std::collections::BTreeMap::new();
        m.insert(phone.id.to_string(), faro_proto::api::Platform::Ios);
        m.insert(mac.id.to_string(), faro_proto::api::Platform::Macos);
        m.insert(laptop.id.to_string(), faro_proto::api::Platform::Linux);
        assert_eq!(f.device_platforms, m);
        // Its alert is in the feed as any other device's.
        assert!(f.items.iter().any(|e| matches!(
            &e.item,
            FeedItem::Event { device_id, kind: EventKind::Tamper, .. } if *device_id == laptop.id
        )));
    };
    // The ally and the member both get it.
    want(&feed_of(&t.feed(&member, &pat.session).await));
    want(&feed_of(&t.feed(&member, &ms).await));

    // Someone who is not an ally gets a 404, and so no map.
    let (_stranger, ss) = t.sign_in("stranger@example.org").await;
    let r = t.feed(&member, &ss).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{:?}", r.body);
    assert!(r.body.get("device_platforms").is_none());
    // Neither does a removed ally.
    let r = t.remove_ally(&member, &mkeys, &ms, &pat.id).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let r = t.feed(&member, &pat.session).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{:?}", r.body);
    assert!(r.body.get("device_platforms").is_none());
}

#[tokio::test]
async fn an_allys_rewrap_changes_nothing_the_member_sees() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, mut dev) = t.active_device().await;
    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;
    let to_pat = [(pat.id.clone(), pat.keys.enc.public())];
    let ev = dev.next_event_to(EventKind::Flag, Urgency::Urgent, SECRET, &to_pat);
    t.post_events(&dev, std::slice::from_ref(&ev)).await;
    let before_blob = newest_event_blob(&t, &member, &ms).await;
    let before_key = t.get("/v1/me/keys", Some(&pat.session)).await;
    let before_allies = t.get("/v1/me/allies", Some(&ms)).await;
    let before_manifest = manifest_for(&t, &dev).await;
    t.notify_now().await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let mails = t.mailer.sent().len();
    let alerts = t.alerts(&member).await.len();

    let put = |body: &faro_proto::keys::Signed<faro_proto::keys::KeyRewrap>| {
        t.call(
            Method::PUT,
            "/v1/me/keys/wrapped",
            Some(serde_json::to_value(body).unwrap()),
            Some(&pat.session),
        )
    };
    let new = pat.keys.wrapped_keys().to_json();

    // A session alone can't do it: the request is signed by the account key.
    let forger = MemberKeys::generate(&t.instance_id(), &pat.id, t.clock_ms());
    let mut forged = forger.rewrap(&t.instance_id(), &pat.id, &new, t.clock_ms());
    forged.body.sign_pubkey = pat.keys.sign.public();
    let r = put(&forged).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.error_code(), "bad_rewrap_signature");
    // Too far from the server's clock.
    let old = pat.keys.rewrap(
        &t.instance_id(),
        &pat.id,
        &new,
        t.clock_ms() - REQUEST_MAX_SKEW_MS - 1,
    );
    assert_eq!(put(&old).await.error_code(), "stale_request");

    // The real thing: stored as given, the keys themselves untouched.
    t.clock.advance_ms(1_000);
    let r = put(&pat
        .keys
        .rewrap(&t.instance_id(), &pat.id, &new, t.clock_ms()))
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let k = t.get("/v1/me/keys", Some(&pat.session)).await;
    assert_eq!(
        k.body["wrapped_keys"],
        serde_json::from_str::<serde_json::Value>(&new).unwrap()
    );
    assert_ne!(k.body["wrapped_keys"], before_key.body["wrapped_keys"]);
    for f in ["sign_pubkey", "enc_pubkey", "enc_binding"] {
        assert_eq!(k.body[f], before_key.body[f], "{f}");
    }
    let w: faro_crypto::WrappedKeys =
        serde_json::from_value(k.body["wrapped_keys"].clone()).unwrap();
    w.open_with_passphrase(
        TEST_PASSPHRASE,
        &t.instance_id(),
        &pat.id,
        &pat.keys.public(),
    )
    .expect("the new copy opens to the same keys");

    // An older signed request can't be replayed to restore the old copy.
    let replay = pat.keys.rewrap(
        &t.instance_id(),
        &pat.id,
        &pat.keys.wrapped_keys().to_json(),
        t.clock_ms() - 1,
    );
    let r = put(&replay).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error_code(), "stale_request");

    // Nobody is told, and nothing the member sees changed: the same keys,
    // so the same safety code, and the same manifest for devices.
    t.notify_now().await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(t.mailer.sent().len(), mails, "{:?}", t.mailer.sent());
    assert_eq!(t.alerts(&member).await.len(), alerts);
    assert_eq!(
        t.get("/v1/me/allies", Some(&ms)).await.body,
        before_allies.body
    );
    assert_eq!(manifest_for(&t, &dev).await, before_manifest);

    // pat still reads what was sealed before, and what is sealed after.
    t.clock.advance_ms(1);
    let ev2 = dev.next_event_to(EventKind::Flag, Urgency::Urgent, SECRET, &to_pat);
    t.post_events(&dev, std::slice::from_ref(&ev2)).await;
    let after_blob = newest_event_blob(&t, &member, &ms).await;
    for (blob, ev) in [(&before_blob, &ev), (&after_blob, &ev2)] {
        let b = t.get(blob, Some(&pat.session)).await;
        assert_eq!(b.status, StatusCode::OK);
        let item: EncryptedItem = serde_json::from_slice(&b.raw).unwrap();
        let pt =
            faro_crypto::open_item(&item, &ev.header.body_aad(), &pat.id, &pat.keys.enc).unwrap();
        assert_eq!(pt.as_slice(), SECRET);
    }
}

/// Version 1's ally-key routes are gone: an ally's keys are account keys.
#[tokio::test]
async fn the_ally_key_routes_are_retired() {
    let t = TestApp::new().await;
    let (member, ms, mkeys, _dev) = t.active_device().await;
    let pat = t.link_ally(&member, &mkeys, &ms, "pat@elsewhere.net").await;
    for (method, path) in [
        (Method::GET, "/v1/me/ally-key"),
        (Method::PUT, "/v1/me/ally-key"),
        (Method::POST, "/v1/me/ally-key/challenge"),
        (Method::PUT, "/v1/me/ally-key/wrapped"),
    ] {
        let r = t
            .call(method.clone(), path, Some(json!({})), Some(&pat.session))
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    // Re-wrapping needs a session.
    let body = pat
        .keys
        .rewrap(&t.instance_id(), &pat.id, "{}", t.clock_ms());
    let r = t
        .call(
            Method::PUT,
            "/v1/me/keys/wrapped",
            Some(serde_json::to_value(&body).unwrap()),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}
