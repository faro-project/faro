//! The shared block list on the phone (docs/BLOCKING.md §7, §10; ANDROID.md
//! AND-1), against the real instance: the member's browser saves a list
//! sealed to the phone's inbox key, the runtime applies it, and Kotlin sees
//! it through `block_filter` and its listener. A tightening applies at once;
//! a loosening waits for the delay, which runs on the boot clock Kotlin
//! reads (`AndroidPlatform::boot_clock`), so the member can't shorten it by
//! setting the date.

mod support;

use axum::http::{Method, StatusCode};
use faro_android::{attribution, BlockFilter, FaroAndroid, FilterListener};
use faro_crypto::{seal_block_list_with_screen, Recipient};
use faro_proto::block::{device_recipient, BlockList, DeviceInboxKey, SealedBlockList};
use faro_proto::keys::Signed;
use faro_proto::screen::{ArtSet, BlockScreen};
use faro_proto::{DeviceId, EncPublicKey, Hash32};
use std::sync::{Arc, Mutex};
use support::{blocking, eventually, explicit, phone_core, FakePhone, World, DEVICE_NAME};

const HOUR_MS: u64 = 3_600_000;

/// Collects what the listener is told.
#[derive(Default)]
struct Heard(Mutex<Vec<BlockFilter>>);

impl FilterListener for Heard {
    fn filter_changed(&self, filter: BlockFilter) {
        self.0.lock().unwrap().push(filter);
    }
}

/// The phone's inbox key, as the member's browser reads it from the device list.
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

/// The member saves the list after `prev`, sealed to the phone and to themselves.
async fn save(
    w: &World,
    device_id: &str,
    key: &EncPublicKey,
    prev: Option<&SealedBlockList>,
    sites: &[&str],
) -> SealedBlockList {
    save_with_screen(w, device_id, key, prev, sites, None).await
}

/// [`save`], with the member's block screen: `(passage, art)`.
async fn save_with_screen(
    w: &World,
    device_id: &str,
    key: &EncPublicKey,
    prev: Option<&SealedBlockList>,
    sites: &[&str],
    screen: Option<(&str, &str)>,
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
    let screen = screen.map(|(passage, art)| {
        w.member_keys.sign.endorse(BlockScreen {
            instance_id: list.body.instance_id.clone(),
            member_id: list.body.member_id.clone(),
            list_version: list.body.version,
            list_hash: list.body.hash(),
            passage: passage.into(),
            reference: "1 Corinthians 10:13".into(),
            source: "BSB".into(),
            art: art.into(),
        })
    });
    let sealed = seal_block_list_with_screen(
        &list,
        screen.as_ref(),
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

async fn enrolled_and_started(
    w: &World,
    dir: &std::path::Path,
    phone: Arc<FakePhone>,
) -> (Arc<FaroAndroid>, String) {
    let core = phone_core(dir, phone, Some(explicit));
    let link = w.link(Some(&w.member_key_id())).await;
    let c = core.clone();
    let enrolled = blocking(move || {
        c.preview_enrollment(link.clone())?;
        c.enroll(link, DEVICE_NAME.into())
    })
    .await
    .expect("enrolled");
    w.endorse(&enrolled.device_id, &enrolled.device_fingerprint)
        .await;
    let c = core.clone();
    blocking(move || c.poll_approval()).await.unwrap();
    core.start().unwrap();
    (core, enrolled.device_id)
}

async fn filter_where(
    core: &Arc<FaroAndroid>,
    what: &str,
    pred: impl Fn(&BlockFilter) -> bool,
) -> BlockFilter {
    eventually(what, async || {
        let f = core.block_filter();
        pred(&f).then_some(f)
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_arrives_a_tightening_applies_at_once_and_a_loosening_waits_on_the_boot_clock() {
    support::init_logging();
    let w = World::new().await;
    let tmp = tempfile::tempdir().unwrap();
    let phone = FakePhone::new();
    let (core, device_id) = enrolled_and_started(&w, tmp.path(), phone.clone()).await;
    let heard = Arc::new(Heard::default());
    core.set_filter_listener(Some(heard.clone()));
    assert_eq!(core.block_filter().list_version, None);
    assert!(core.block_filter().sites.is_empty());

    let key = eventually("the phone's inbox key", async || {
        inbox_key(&w, &device_id).await
    })
    .await;

    // Version 1 blocks at once, and the listener is told.
    let v1 = save(
        &w,
        &device_id,
        &key,
        None,
        &["blocked.example", "later.example"],
    )
    .await;
    let f = filter_where(&core, "list 1", |f| f.list_version == Some(1)).await;
    assert_eq!(f.sites, vec!["blocked.example", "later.example"]);
    assert_eq!(f.categories, vec!["gambling"]);
    eventually("the listener told of list 1", async || {
        let h = heard.0.lock().unwrap();
        h.iter().any(|f| f.list_version == Some(1)).then_some(())
    })
    .await;

    // A tightening applies at once.
    let v2 = save(
        &w,
        &device_id,
        &key,
        Some(&v1),
        &["blocked.example", "later.example", "tighter.example"],
    )
    .await;
    let f = filter_where(&core, "list 2", |f| f.list_version == Some(2)).await;
    assert!(f.sites.iter().any(|s| s == "tighter.example"), "{f:?}");

    // A loosening waits: later.example stays blocked, and the runtime
    // says one unblock is waiting.
    save(
        &w,
        &device_id,
        &key,
        Some(&v2),
        &["blocked.example", "tighter.example"],
    )
    .await;
    eventually("the unblock waiting", async || {
        let waiting = core.service_status()?.blocking.waiting.len();
        (waiting == 1).then_some(())
    })
    .await;
    assert!(core
        .block_filter()
        .sites
        .iter()
        .any(|s| s == "later.example"));

    // A day on the boot clock Kotlin reads (the same boot count), and it applies.
    phone.with(|s| s.boot_ms += 24 * HOUR_MS);
    let f = filter_where(&core, "the unblock applied", |f| {
        !f.sites.iter().any(|s| s == "later.example")
    })
    .await;
    assert_eq!(f.sites, vec!["blocked.example", "tighter.example"]);
    eventually("the listener told of the unblock", async || {
        let h = heard.0.lock().unwrap();
        h.iter()
            .any(|f| !f.sites.iter().any(|s| s == "later.example") && f.list_version == Some(3))
            .then_some(())
    })
    .await;

    core.set_filter_listener(None);
    core.stop();
}

/// The live connection is open only while the screen is on (BLOCKING.md
/// §6.3): with it off a saved list waits for the next heartbeat (five
/// minutes, so not within this test), and the screen coming on fetches it
/// at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_saved_while_the_screen_is_off_arrives_when_it_comes_on() {
    support::init_logging();
    let w = World::new().await;
    let tmp = tempfile::tempdir().unwrap();
    let phone = FakePhone::new();
    let (core, device_id) = enrolled_and_started(&w, tmp.path(), phone.clone()).await;
    let key = eventually("the phone's inbox key", async || {
        inbox_key(&w, &device_id).await
    })
    .await;
    let v1 = save(&w, &device_id, &key, None, &["blocked.example"]).await;
    filter_where(&core, "list 1", |f| f.list_version == Some(1)).await;

    core.session_changed(faro_android::SessionEvent::DisplaySleep);
    core.session_changed(faro_android::SessionEvent::Locked);
    // The screen going off is itself a change of state, and the runtime
    // sends a heartbeat for it. Wait for that one to be answered before
    // saving, or it would fetch the new list and prove nothing about the
    // connection.
    eventually("the heartbeat for the locked screen", async || {
        let state = core.service_status()?.last_heartbeat_state;
        (state == Some(faro_proto::api::DeviceState::Locked)).then_some(())
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    save(
        &w,
        &device_id,
        &key,
        Some(&v1),
        &["blocked.example", "more.example"],
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert_eq!(
        core.block_filter().list_version,
        Some(1),
        "fetched with the screen off"
    );

    core.session_changed(faro_android::SessionEvent::DisplayWake);
    let f = filter_where(&core, "list 2 on waking", |f| f.list_version == Some(2)).await;
    assert!(f.sites.iter().any(|s| s == "more.example"), "{f:?}");
}

/// The member's words and the day's picture reach the block screen with
/// the list they were signed for (BLOCKING.md §9.1), and go with the next
/// list that has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_block_screen_gets_the_member_s_words_and_the_day_s_picture() {
    support::init_logging();
    let w = World::new().await;
    let tmp = tempfile::tempdir().unwrap();
    let phone = FakePhone::new();
    let (core, device_id) = enrolled_and_started(&w, tmp.path(), phone.clone()).await;
    let now = 1_800_000_000_000;
    assert!(core.block_screen_words(now).is_none());
    let key = eventually("the phone's inbox key", async || {
        inbox_key(&w, &device_id).await
    })
    .await;

    let v1 = save_with_screen(
        &w,
        &device_id,
        &key,
        None,
        &["blocked.example"],
        Some(("Be still, and know.", "engravings_no_christ")),
    )
    .await;
    filter_where(&core, "list 1", |f| f.list_version == Some(1)).await;
    let words = eventually("the words", async || core.block_screen_words(now)).await;
    assert_eq!(words.passage, "Be still, and know.");
    assert_eq!(words.attribution, "1 Corinthians 10:13 · BSB");
    let p = words.picture.expect("a picture");
    let day = faro_art::work_for_day(ArtSet::EngravingsNoChrist, faro_art::day_of(now)).unwrap();
    assert!(!day.depicts_christ);
    assert_eq!(p.jpeg, day.jpeg);
    assert_eq!(p.caption, day.caption());
    assert_eq!(p.alt, day.alt);
    assert_eq!((p.width, p.height), (720, 960));
    // The next day, the next picture of the set.
    let next = core
        .block_screen_words(now + 86_400_000)
        .unwrap()
        .picture
        .unwrap();
    assert_ne!(next.jpeg, p.jpeg);
    // `Debug` never prints the words.
    let debug = format!("{:?}", core.block_screen_words(now).unwrap());
    assert!(!debug.contains("Be still"), "{debug}");

    // Words without art: no picture.
    let v2 = save_with_screen(
        &w,
        &device_id,
        &key,
        Some(&v1),
        &["blocked.example"],
        Some(("Watch and pray.", "none")),
    )
    .await;
    filter_where(&core, "list 2", |f| f.list_version == Some(2)).await;
    let words = eventually("the new words", async || {
        core.block_screen_words(now)
            .filter(|w| w.passage == "Watch and pray.")
    })
    .await;
    assert!(words.picture.is_none());

    // A list without a screen: the plain block screen.
    save(&w, &device_id, &key, Some(&v2), &["blocked.example"]).await;
    filter_where(&core, "list 3", |f| f.list_version == Some(3)).await;
    eventually("no words", async || {
        core.block_screen_words(now).is_none().then_some(())
    })
    .await;
    core.stop();
}

#[test]
fn the_attribution_joins_what_there_is() {
    assert_eq!(attribution("Psalm 46:10", "BSB"), "Psalm 46:10 · BSB");
    assert_eq!(attribution("Psalm 46:10", ""), "Psalm 46:10");
    assert_eq!(attribution("", "BSB"), "BSB");
    assert_eq!(attribution("", ""), "");
}
