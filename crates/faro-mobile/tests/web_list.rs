//! The member's web block list on the iPhone (IOS-2; docs/IOS.md §9 "The
//! web list joins the Choices"; docs/BLOCKING.md §6, §7), against the real
//! instance: the phone publishes its inbox key, the member's browser saves
//! a list sealed to it, the phone fetches it when a heartbeat names it,
//! checks it and applies it. A tightening applies at once; a loosening
//! waits out the delay on the boot clock, across a restart of the process;
//! a list the instance forged or rolled back is refused and changes
//! nothing. The boot clock is a hand-driven one shared by the "processes",
//! as the phone's is.

mod support;

use axum::http::{Method, StatusCode};
use faro_core::Clock;
use faro_crypto::{seal_block_list, Recipient, SigningKey};
use faro_dnsfilter::FilterConfig;
use faro_mobile::{FaroCore, HeartbeatState, WebListStatus};
use faro_platform::synthetic::ManualBootClock;
use faro_proto::block::{device_recipient, BlockList, DeviceInboxKey, SealedBlockList};
use faro_proto::body::EventBody;
use faro_proto::keys::Signed;
use faro_proto::{DeviceId, EncPublicKey, EventKind, Hash32, Urgency};
use std::sync::Arc;
use support::{approve, blocking, Phone, World};

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;

/// One process's core on `phone`, on the phone's boot clock.
fn core_on(phone: &Phone, boot: &ManualBootClock) -> Arc<FaroCore> {
    FaroCore::with_boot_clock(
        phone.dir.clone(),
        phone.keys.clone(),
        Arc::new(faro_core::SystemClock::new()) as Arc<dyn Clock>,
        faro_client::ClientOptions {
            product: "faro-ios-test",
            ..faro_client::ClientOptions::default()
        },
        Arc::new(boot.clone()),
    )
    .expect("core opens")
}

/// The phone's inbox key, as the member's browser reads it from the device
/// list.
async fn inbox_key(w: &World, device_id: &str) -> Option<EncPublicKey> {
    let r = w.t.get("/v1/me/devices", Some(&w.member_session)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let d = r
        .body
        .as_array()?
        .iter()
        .find(|d| d["device_id"] == device_id)?
        .clone();
    let k: Signed<DeviceInboxKey> = serde_json::from_value(d["inbox_key"].clone()).ok()?;
    Some(k.body.inbox_pubkey)
}

/// The version the instance last heard the phone apply.
async fn applied_on_the_instance(w: &World, device_id: &str) -> Option<u64> {
    let r = w.t.get("/v1/me/devices", Some(&w.member_session)).await;
    let d = r
        .body
        .as_array()?
        .iter()
        .find(|d| d["device_id"] == device_id)?
        .clone();
    d["block_list_applied"].as_u64()
}

/// The list after `prev` (or the first), signed by `signer`, sealed to the
/// phone and to the member, and saved on the instance as the member's
/// browser saves it. The instance can't open it, so it stores whatever is
/// signed by whoever.
async fn save_signed_by(
    w: &World,
    signer: &SigningKey,
    device_id: &str,
    key: &EncPublicKey,
    prev: Option<&SealedBlockList>,
    sites: &[&str],
) -> SealedBlockList {
    let (version, prev_hash) = prev.map_or((1, Hash32::ZERO), |p| (p.version + 1, p.hash));
    let mut sites: Vec<String> = sites.iter().map(|s| s.to_string()).collect();
    sites.sort();
    let list = signer.endorse(BlockList {
        instance_id: w.t.instance_id(),
        member_id: w.member.clone(),
        version,
        prev_hash,
        issued_at_ms: w.t.clock_ms(),
        delay_secs: 24 * 3600,
        categories: vec!["gambling".into()],
        sites,
        allowed: vec![],
    });
    let sealed = seal_block_list(
        &list,
        &[
            Recipient {
                user_id: device_recipient(&DeviceId::new(device_id)),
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

async fn save(
    w: &World,
    device_id: &str,
    key: &EncPublicKey,
    prev: Option<&SealedBlockList>,
    sites: &[&str],
) -> SealedBlockList {
    save_signed_by(w, &w.member_keys.sign, device_id, key, prev, sites).await
}

/// What the tunnel would do after a heartbeat round: the heartbeat (which
/// names the latest version), then the sync, then the upload.
async fn heartbeat_and_sync(core: &Arc<FaroCore>) -> WebListStatus {
    let c = core.clone();
    blocking(move || {
        c.heartbeat(HeartbeatState::Active).expect("heartbeat");
        let s = c.sync_web_list(false).expect("sync");
        c.upload_pending().expect("upload");
        s
    })
    .await
}

fn sites(core: &FaroCore) -> Vec<String> {
    let f: FilterConfig = serde_json::from_str(&core.web_filter().unwrap().config_json).unwrap();
    let mut s = f.block;
    s.sort();
    s
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// The `settings_change` events allies see: `(urgency, requested_at,
/// takes_effect_at, changed keys)`.
async fn settings_changes(
    w: &World,
    device_id: &str,
) -> Vec<(Urgency, Option<i64>, Option<i64>, Vec<String>)> {
    w.events(device_id)
        .await
        .into_iter()
        .filter(|e| e.1 == EventKind::SettingsChange)
        .filter_map(|(_, _, urgency, body)| match body {
            EventBody::SettingsChange {
                changes,
                requested_at,
                takes_effect_at,
                ..
            } => Some((
                urgency,
                requested_at,
                takes_effect_at,
                changes.into_iter().map(|c| c.key).collect(),
            )),
            _ => None,
        })
        .collect()
}

/// An approved phone that synced once (publishing its inbox key), and the
/// key as the browser reads it.
async fn ready_phone(
    w: &World,
    phone: &Phone,
    boot: &ManualBootClock,
) -> (Arc<FaroCore>, String, EncPublicKey) {
    let (core, device_id) = approve(w, core_on(phone, boot)).await;
    let c = core.clone();
    let s = blocking(move || c.sync_web_list(true)).await.expect("sync");
    assert!(s.inbox_key_published, "{s:?}");
    assert_eq!(s.list_version, None);
    let key = inbox_key(w, &device_id).await.expect("the inbox key");
    (core, device_id, key)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_applies_a_tightening_at_once_and_a_loosening_after_the_delay_across_a_restart() {
    let w = World::new().await;
    let phone = Phone::new();
    let boot = ManualBootClock::new(HOUR);
    let (core, device_id, key) = ready_phone(&w, &phone, &boot).await;
    assert!(sites(&core).is_empty());

    // Version 1 arrives and applies.
    let v1 = save(&w, &device_id, &key, None, &["a.example", "b.example"]).await;
    let s = heartbeat_and_sync(&core).await;
    assert_eq!(s.latest_version, Some(1));
    assert_eq!(s.list_version, Some(1));
    assert_eq!(s.categories, strs(&["gambling"]));
    assert_eq!(s.delay_hours, 24);
    assert_eq!(sites(&core), strs(&["a.example", "b.example"]));

    // A tightening applies at once.
    let v2 = save(
        &w,
        &device_id,
        &key,
        Some(&v1),
        &["a.example", "b.example", "c.example"],
    )
    .await;
    let s = heartbeat_and_sync(&core).await;
    assert_eq!(s.list_version, Some(2));
    assert!(s.waiting.is_empty());
    assert_eq!(sites(&core), strs(&["a.example", "b.example", "c.example"]));

    // A loosening waits, and allies hear of it at once, urgently.
    save(&w, &device_id, &key, Some(&v2), &["a.example", "c.example"]).await;
    let s = heartbeat_and_sync(&core).await;
    assert_eq!(s.list_version, Some(3));
    assert_eq!(s.waiting.len(), 1);
    assert_eq!(s.waiting[0].delay_secs, 24 * 3600);
    assert_eq!(sites(&core), strs(&["a.example", "b.example", "c.example"]));
    let events = settings_changes(&w, &device_id).await;
    assert_eq!(events.len(), 3, "{events:?}");
    assert!(events[..2]
        .iter()
        .all(|e| e.0 == Urgency::Normal && e.1.is_none()));
    let asked = &events[2];
    assert_eq!(asked.0, Urgency::Urgent);
    assert!(asked.1.is_some() && asked.2.is_some(), "{asked:?}");
    assert_eq!(asked.3, strs(&["block.site"]));

    // The process ends; another starts in the same boot. Most of the day
    // passes on the boot clock: still waiting.
    drop(core);
    let core = core_on(&phone, &boot);
    boot.advance(DAY - HOUR);
    let c = core.clone();
    let s = blocking(move || c.web_list_tick()).await.unwrap();
    assert_eq!(s.list_version, Some(3));
    assert_eq!(s.waiting.len(), 1);
    assert!(!s.clock_paused);
    assert_eq!(sites(&core), strs(&["a.example", "b.example", "c.example"]));

    // The day is up.
    boot.advance(HOUR);
    let c = core.clone();
    let s = blocking(move || {
        let s = c.web_list_tick().unwrap();
        c.upload_pending().unwrap();
        s
    })
    .await;
    assert!(s.waiting.is_empty(), "{s:?}");
    assert_eq!(sites(&core), strs(&["a.example", "c.example"]));
    let events = settings_changes(&w, &device_id).await;
    assert_eq!(events.len(), 4, "{events:?}");
    assert_eq!(events[3].3, strs(&["block.site"]));

    // The heartbeat tells the instance which version is in force.
    let s = heartbeat_and_sync(&core).await;
    assert_eq!(s.list_version, Some(3));
    assert_eq!(applied_on_the_instance(&w, &device_id).await, Some(3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_the_instance_signed_is_refused_and_nothing_changes() {
    let w = World::new().await;
    let phone = Phone::new();
    let boot = ManualBootClock::new(HOUR);
    let (core, device_id, key) = ready_phone(&w, &phone, &boot).await;
    let v1 = save(&w, &device_id, &key, None, &["a.example", "b.example"]).await;
    heartbeat_and_sync(&core).await;
    assert_eq!(sites(&core), strs(&["a.example", "b.example"]));
    let before = settings_changes(&w, &device_id).await.len();

    // A list that unblocks everything, signed with a key that isn't the
    // member's, sealed to the phone, and served as the next version.
    let forger = SigningKey::generate();
    save_signed_by(&w, &forger, &device_id, &key, Some(&v1), &[]).await;
    let s = heartbeat_and_sync(&core).await;
    assert_eq!(s.latest_version, Some(2));
    assert_eq!(s.list_version, Some(1));
    assert!(s.waiting.is_empty());
    assert_eq!(
        s.warning.as_deref(),
        Some("the block list is not signed by the pinned member key")
    );
    assert_eq!(sites(&core), strs(&["a.example", "b.example"]));
    assert_eq!(settings_changes(&w, &device_id).await.len(), before);
    assert_eq!(applied_on_the_instance(&w, &device_id).await, Some(1));

    // Fetched again on the next sync with `force` (the app's launch), and
    // refused again.
    let c = core.clone();
    let s = blocking(move || c.sync_web_list(true)).await.unwrap();
    assert_eq!(s.list_version, Some(1));
    assert!(s.warning.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rolled_back_list_is_refused_and_nothing_changes() {
    let w = World::new().await;
    let phone = Phone::new();
    let boot = ManualBootClock::new(HOUR);
    let (core, device_id, key) = ready_phone(&w, &phone, &boot).await;
    let v1 = save(&w, &device_id, &key, None, &["a.example"]).await;
    heartbeat_and_sync(&core).await;
    save(&w, &device_id, &key, Some(&v1), &["a.example", "b.example"]).await;
    let s = heartbeat_and_sync(&core).await;
    assert_eq!(s.list_version, Some(2));

    // The instance drops version 2 and serves version 1 again, which
    // blocks less.
    sqlx::query("DELETE FROM block_lists WHERE member_id = $1 AND version = 2")
        .bind(w.member.as_str())
        .execute(w.t.state.db().pool())
        .await
        .unwrap();
    let c = core.clone();
    let s = blocking(move || c.sync_web_list(true)).await.unwrap();
    assert_eq!(s.list_version, Some(2));
    assert!(
        s.warning.as_deref().is_some_and(|w| w.contains("rollback")),
        "{s:?}"
    );
    assert_eq!(sites(&core), strs(&["a.example", "b.example"]));
    assert!(s.waiting.is_empty());
}
