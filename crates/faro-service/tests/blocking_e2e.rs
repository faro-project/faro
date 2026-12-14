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
use faro_crypto::{seal_block_list, verify_signed, Recipient};
use faro_proto::block::{device_recipient, BlockList, DeviceInboxKey, SealedBlockList};
use faro_proto::keys::Signed;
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
    let sealed = seal_block_list(
        &list,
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

    // The screen goes off; the member saves version 2. No hint reaches the
    // phone, and nothing else asks for a heartbeat.
    screen.send(false).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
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
