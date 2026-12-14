//! End to end, website blocking (docs/BLOCKING.md §6, §7, §12): the real
//! instance, the real service, and the member's browser played with
//! faro-crypto. The device publishes its inbox key, the member saves a list
//! sealed to it, the device fetches and applies it, reports the version in
//! its heartbeats, and makes an unblock wait, announced `urgent`.
//!
//! See `e2e_support` for how the pieces are wired.

// Shared with tests/e2e.rs; not every helper is used here.
#[allow(dead_code)]
mod e2e_support;

use axum::http::{Method, StatusCode};
use e2e_support::*;
use faro_crypto::{seal_block_list_with_screen, verify_signed, Recipient};
use faro_proto::block::{device_recipient, BlockList, DeviceInboxKey, SealedBlockList};
use faro_proto::keys::Signed;
use faro_proto::screen::BlockScreen;
use faro_proto::{EncPublicKey, EventKind, Hash32, SignPublicKey, Urgency};
use std::time::Duration;

/// The member's browser: the device's inbox key from the device list,
/// checked against the device key the instance lists for it.
async fn inbox_key(w: &World, dev: &Device) -> EncPublicKey {
    let r = w.t.get("/v1/me/devices", Some(&w.member_session)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let d = r
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device_id"] == dev.enrollment.device_id.as_str())
        .unwrap()
        .clone();
    let device_key: SignPublicKey = serde_json::from_value(d["sign_pubkey"].clone()).unwrap();
    let k: Signed<DeviceInboxKey> =
        serde_json::from_value(d["inbox_key"].clone()).expect("the device published its inbox key");
    verify_signed(&device_key, &k).expect("signed by the device key");
    k.body.inbox_pubkey
}

/// The member saves the list after `prev`, sealed to the device and to
/// themselves.
async fn save(
    w: &World,
    dev: &Device,
    key: &EncPublicKey,
    prev: Option<&SealedBlockList>,
    sites: &[&str],
) -> SealedBlockList {
    save_with_words(w, dev, key, prev, sites, None).await
}

/// [`save`], with the member's block screen of `words` (a passage, and the
/// engravings) when there are some, as the web app seals it (PROTOCOL.md
/// §12.6).
async fn save_with_words(
    w: &World,
    dev: &Device,
    key: &EncPublicKey,
    prev: Option<&SealedBlockList>,
    sites: &[&str],
    words: Option<&str>,
) -> SealedBlockList {
    let (version, prev_hash) = prev.map_or((1, Hash32::ZERO), |p| (p.version + 1, p.hash));
    let list = w.member_keys.sign.endorse(BlockList {
        instance_id: w.t.instance_id(),
        member_id: w.member.clone(),
        version,
        prev_hash,
        issued_at_ms: w.t.clock_ms(),
        delay_secs: 24 * 3600,
        categories: vec!["gambling".into()],
        sites: sites.iter().map(|s| s.to_string()).collect(),
        allowed: vec![],
    });
    let screen = words.map(|passage| {
        w.member_keys.sign.endorse(BlockScreen {
            instance_id: list.body.instance_id.clone(),
            member_id: list.body.member_id.clone(),
            list_version: list.body.version,
            list_hash: list.body.hash(),
            passage: passage.into(),
            reference: "1 Corinthians 10:13".into(),
            source: "BSB".into(),
            art: "engravings".into(),
        })
    });
    let sealed = seal_block_list_with_screen(
        &list,
        screen.as_ref(),
        &[
            Recipient {
                user_id: device_recipient(&dev.enrollment.device_id),
                pubkey: *key,
            },
            Recipient {
                user_id: w.member.clone(),
                pubkey: w.member_keys.enc.public(),
            },
        ],
    )
    .unwrap();
    let r =
        w.t.call(
            Method::PUT,
            "/v1/me/block-list",
            Some(serde_json::to_value(&sealed).unwrap()),
            Some(&w.member_session),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    sealed
}

/// Send heartbeats until `pred` holds.
async fn heartbeat_until(
    dev: &Device,
    what: &str,
    mut pred: impl FnMut(&faro_service::ServiceStatus) -> bool,
) {
    for _ in 0..150 {
        if pred(&dev.status()) {
            return;
        }
        dev.handle().heartbeat_now();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no {what}: {:?}", dev.status().blocking);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_list_reaches_the_device_and_an_unblock_waits_announced_urgent() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    dev.wait("inbox key published", |s| s.blocking.inbox_key_published)
        .await;
    assert_eq!(dev.status().blocking.list_version, None);
    let key = inbox_key(&w, &dev).await;
    let filter = dev.handle().filter();
    assert!(filter.borrow().config.block.is_empty());

    // Version 1 blocks at once.
    let v1 = save(&w, &dev, &key, None, &["blocked.example", "later.example"]).await;
    heartbeat_until(&dev, "list 1", |s| s.blocking.list_version == Some(1)).await;
    let f = filter.borrow().clone();
    assert_eq!(f.list_version, Some(1));
    assert!(f.config.block.iter().any(|s| s == "later.example"));

    // The next heartbeat says so, and the instance records it.
    let mut recorded = false;
    for _ in 0..100 {
        dev.handle().heartbeat_now();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let r = w.t.get("/v1/me/devices", Some(&w.member_session)).await;
        let d = r
            .body
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["device_id"] == dev.enrollment.device_id.as_str())
            .unwrap()
            .clone();
        if d["block_list_applied"] == 1 {
            recorded = true;
            break;
        }
    }
    assert!(recorded, "the instance never saw block_list_applied");

    // Version 2 unblocks later.example: it waits the day, still blocked.
    save(&w, &dev, &key, Some(&v1), &["blocked.example"]).await;
    heartbeat_until(&dev, "the unblock waiting", |s| {
        s.blocking.list_version == Some(2) && s.blocking.waiting.len() == 1
    })
    .await;
    assert!(filter
        .borrow()
        .config
        .block
        .iter()
        .any(|s| s == "later.example"));
    let waiting = dev.status().blocking.waiting[0];
    assert!(waiting.remaining_ms <= 24 * 3_600_000);

    // Allies see the tightening (normal) and the request (urgent).
    let mut settings = Vec::new();
    for _ in 0..100 {
        dev.upload_all().await;
        settings = w
            .feed_events(&w.member_session)
            .await
            .into_iter()
            .filter(|e| {
                e.device_id == dev.enrollment.device_id && e.kind == EventKind::SettingsChange
            })
            .map(|e| e.urgency)
            .collect::<Vec<_>>();
        if settings.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(settings.contains(&Urgency::Normal), "{settings:?}");
    assert!(settings.contains(&Urgency::Urgent), "{settings:?}");

    // A day on the boot clock (the computer asleep, say): it applies.
    dev.boot.advance(24 * 3_600_000);
    let mut rx = filter.clone();
    tokio::time::timeout(
        Duration::from_secs(30),
        rx.wait_for(|f| !f.config.block.iter().any(|s| s == "later.example")),
    )
    .await
    .expect("the unblock applied")
    .unwrap();
    // The status is published after the filter, so wait for it.
    dev.wait("the unblock left the waiting list", |s| {
        s.blocking.waiting.is_empty()
    })
    .await;
    dev.shutdown().await;
}

/// How many `settings_change` events allies see from `dev`.
async fn settings_changes(w: &World, dev: &Device) -> usize {
    w.feed_events(&w.member_session)
        .await
        .into_iter()
        .filter(|e| e.device_id == dev.enrollment.device_id && e.kind == EventKind::SettingsChange)
        .count()
}

/// The member's words reach the runtime with the list they were signed
/// for, for the block screen (BLOCKING.md §9.1): there after a list with a
/// screen, gone after one without. They change nothing that is reported:
/// no `settings_change`, and nothing in the status.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_member_s_words_follow_the_list_and_tell_nobody() {
    let w = World::new().await;
    let mut dev = w.active_device(quiet_classifier()).await;
    dev.wait("inbox key published", |s| s.blocking.inbox_key_published)
        .await;
    let key = inbox_key(&w, &dev).await;
    let words = dev.handle().block_words();
    assert_eq!(*words.borrow(), None);

    const PASSAGE: &str = "No temptation has overtaken you except what is common to man.";
    let v1 = save_with_words(&w, &dev, &key, None, &["blocked.example"], Some(PASSAGE)).await;
    heartbeat_until(&dev, "list 1", |s| s.blocking.list_version == Some(1)).await;
    let mut rx = words.clone();
    let got = tokio::time::timeout(Duration::from_secs(10), rx.wait_for(Option::is_some))
        .await
        .expect("the words")
        .unwrap()
        .clone()
        .unwrap();
    assert_eq!(got.passage, PASSAGE);
    assert_eq!(got.reference, "1 Corinthians 10:13");
    assert_eq!(got.source, "BSB");
    assert_eq!(got.art, "engravings");
    let status = format!("{:?}", dev.status());
    assert!(!status.contains("temptation"), "the status names the words");

    // Only the words change: no settings_change beyond list 1's.
    let mut first = 0;
    for _ in 0..100 {
        dev.upload_all().await;
        first = settings_changes(&w, &dev).await;
        if first > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(first > 0, "list 1 announced");
    let v2 = save_with_words(
        &w,
        &dev,
        &key,
        Some(&v1),
        &["blocked.example"],
        Some("Be still."),
    )
    .await;
    heartbeat_until(&dev, "list 2", |s| s.blocking.list_version == Some(2)).await;
    let got = tokio::time::timeout(
        Duration::from_secs(10),
        rx.wait_for(|w| w.as_ref().is_some_and(|w| w.passage == "Be still.")),
    )
    .await
    .expect("the new words")
    .unwrap()
    .clone();
    assert!(got.is_some());
    assert!(dev.status().blocking.waiting.is_empty());
    dev.upload_all().await;
    assert_eq!(
        settings_changes(&w, &dev).await,
        first,
        "a words-only list was announced"
    );

    // A list without a screen: none.
    save(&w, &dev, &key, Some(&v2), &["blocked.example"]).await;
    heartbeat_until(&dev, "list 3", |s| s.blocking.list_version == Some(3)).await;
    tokio::time::timeout(Duration::from_secs(10), rx.wait_for(Option::is_none))
        .await
        .expect("the words gone")
        .unwrap();
    dev.shutdown().await;
}

/// A saved list reaches the device in seconds: the instance hints on the
/// device's live connection, and the service sends its heartbeat at once
/// instead of after `heartbeat_interval` (five minutes here).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saved_list_arrives_without_waiting_for_a_heartbeat() {
    let w = World::new().await;
    let dev = w.active_device(quiet_classifier()).await;
    dev.wait("inbox key published", |s| s.blocking.inbox_key_published)
        .await;
    let key = inbox_key(&w, &dev).await;
    let v1 = save(&w, &dev, &key, None, &["blocked.example"]).await;
    heartbeat_until(&dev, "list 1", |s| s.blocking.list_version == Some(1)).await;

    // No more pokes from here: only the hint can bring version 2.
    let _v2 = save(
        &w,
        &dev,
        &key,
        Some(&v1),
        &["blocked.example", "more.example"],
    )
    .await;
    for _ in 0..100 {
        if dev.status().blocking.list_version == Some(2) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("list 2 not applied: {:?}", dev.status().blocking);
}

/// Android keeps the live connection open only while the screen is on
/// (`ServiceBuilder::live_while`). With the screen off a saved list waits
/// for the next heartbeat (five minutes here, so not within this test);
/// the screen coming on fetches it at once, and with the screen on the
/// next one arrives in seconds, as on a computer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_fetches_the_list_when_its_screen_comes_on() {
    let w = World::new().await;
    let (screen, screen_rx) = tokio::sync::watch::channel(true);
    let mut dev = w.enroll_device().await;
    dev.live_while = Some(screen_rx);
    dev.start(quiet_classifier());
    dev.wait("awaiting endorsement", |s| {
        s.phase == faro_service::Phase::AwaitingEndorsement
    })
    .await;
    w.endorse(&dev).await;
    dev.wait("running with boot sealed", |s| {
        s.phase == faro_service::Phase::Running && s.manifest.is_some() && s.last_seq.is_some()
    })
    .await;
    dev.wait("inbox key published", |s| s.blocking.inbox_key_published)
        .await;
    let key = inbox_key(&w, &dev).await;
    let v1 = save(&w, &dev, &key, None, &["blocked.example"]).await;
    heartbeat_until(&dev, "list 1", |s| s.blocking.list_version == Some(1)).await;
    // Its events are sent, so nothing that follows is their doing.
    dev.upload_all().await;

    // The screen goes off. `heartbeat_until` asked for a heartbeat every
    // 100 ms, and the last of those may still be on its way on a slow
    // machine: wait until none has been sent for two seconds, or it would
    // fetch the next list and prove nothing about the connection.
    screen.send(false).unwrap();
    let mut sent = dev.status().heartbeats_sent;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let now = dev.status().heartbeats_sent;
        if now == sent {
            break;
        }
        sent = now;
    }
    // The member saves version 2. No hint reaches the phone, and nothing
    // else asks for a heartbeat.
    let v2 = save(
        &w,
        &dev,
        &key,
        Some(&v1),
        &["blocked.example", "more.example"],
    )
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        dev.status().heartbeats_sent,
        sent,
        "a heartbeat with the screen off"
    );
    assert_eq!(
        dev.status().blocking.list_version,
        Some(1),
        "fetched with the screen off"
    );

    // The screen comes on: version 2 at once.
    screen.send(true).unwrap();
    for _ in 0..100 {
        if dev.status().blocking.list_version == Some(2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(dev.status().blocking.list_version, Some(2), "not on waking");

    // With the screen on, version 3 comes by the hint.
    save(&w, &dev, &key, Some(&v2), &["more.example"]).await;
    for _ in 0..100 {
        if dev.status().blocking.list_version == Some(3) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("list 3 not applied: {:?}", dev.status().blocking);
}
