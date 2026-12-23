//! The web block list's steps without the network: a list as the instance
//! would serve it goes through the step a fetch takes
//! (`FaroCore::receive_web_list`), on a hand-driven wall clock and boot
//! clock, with the instance's time passed in by hand. The path through the
//! real instance is `tests/web_list.rs`.

use super::*;
use crate::keys::{KeyStore, MemoryKeyStore, DEVICE_KEY, DEVICE_TOKEN};
use crate::store::ENROLLMENT;
use faro_core::loosening::{EventRequest, RequestKind};
use faro_core::{Clock, ManualClock};
use faro_crypto::{seal_block_list, seal_block_list_with_screen, Recipient};
use faro_detect::{DomainCategorizer, DomainCategorizerBuilder};
use faro_dnsfilter::{Filter, Verdict};
use faro_platform::synthetic::ManualBootClock;
use faro_platform::BootClock;
use faro_proto::block::{device_recipient, BlockList};
use faro_proto::keys::Signed;
use faro_proto::screen::BlockScreen;
use faro_proto::{DeviceId, Hash32, InstanceId, SignPublicKey, UserId};
use std::path::{Path, PathBuf};

const MIN: u64 = 60_000;
const HOUR: u64 = 60 * MIN;
const DAY: u64 = 24 * HOUR;
const T0: i64 = 1_800_000_000_000;

fn ms(v: u64) -> i64 {
    i64::try_from(v).unwrap()
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn enrollment(member: &SigningKey) -> Enrollment {
    Enrollment {
        instance_url: "https://faro.example/".into(),
        instance_id: InstanceId::new("inst_a"),
        instance_name: "A".into(),
        instance_identity_pubkey: SignPublicKey([1; 32]),
        device_id: DeviceId::new("dev_phone"),
        device_token: String::new(),
        member_id: UserId::new("usr_m"),
        member_sign_pubkey: member.public(),
        device_name: "iPhone".into(),
        enrolled_at_ms: T0,
        link_proof_sent: false,
    }
}

fn open(
    dir: &Path,
    keys: &Arc<dyn KeyStore>,
    clock: &Arc<ManualClock>,
    boot: &ManualBootClock,
) -> Arc<FaroCore> {
    FaroCore::with_boot_clock(
        dir.to_owned(),
        keys.clone(),
        clock.clone() as Arc<dyn Clock>,
        faro_client::ClientOptions::default(),
        Arc::new(boot.clone()),
    )
    .unwrap()
}

/// A phone enrolled with an instance that is nothing but the times passed
/// in. Not approved, so nothing is recorded in the chain: the events stay
/// in the state, where the tests read them.
struct Rig {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    keys: Arc<dyn KeyStore>,
    clock: Arc<ManualClock>,
    boot: ManualBootClock,
    member: SigningKey,
    e: Enrollment,
    core: Arc<FaroCore>,
    /// The instance's clock, moved by hand.
    instance_ms: i64,
}

impl Rig {
    fn new() -> Rig {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("group");
        let keys: Arc<dyn KeyStore> = MemoryKeyStore::new();
        let clock = Arc::new(ManualClock::new(T0, 0));
        let boot = ManualBootClock::new(HOUR);
        let member = SigningKey::generate();
        let e = enrollment(&member);
        let core = open(&dir, &keys, &clock, &boot);
        lock(&core.store).put(ENROLLMENT, &e).unwrap();
        keys.store(
            DEVICE_KEY.into(),
            SigningKey::generate().to_bytes().to_vec(),
        )
        .unwrap();
        keys.store(DEVICE_TOKEN.into(), b"token".to_vec()).unwrap();
        Rig {
            _tmp: tmp,
            dir,
            keys,
            clock,
            boot,
            member,
            e,
            core,
            instance_ms: T0,
        }
    }

    /// The app or the tunnel started again on the same phone, in the same
    /// boot: a new core on the same files, key store and clocks.
    fn restart_process(&mut self) {
        self.core = open(&self.dir, &self.keys, &self.clock, &self.boot);
    }

    fn pins(&self) -> Pins {
        pins(&self.e)
    }

    fn inbox(&self) -> EncryptionKeypair {
        keys::inbox_key(self.keys.as_ref()).unwrap()
    }

    /// `ms` pass for everyone: the phone's wall clock, its boot clock and
    /// the instance's clock.
    fn pass(&mut self, ms: u64) {
        self.clock.advance(ms);
        self.boot.advance(ms);
        self.instance_ms += super::tests::ms(ms);
    }

    /// The instance's time, as an answer read now carries it.
    fn instance_now(&self) -> InstanceTime {
        InstanceTime {
            instance_ms: self.instance_ms,
            sent_boot_ms: self.boot.read().boot_ms,
        }
    }

    fn body(&self, version: u64, prev: Hash32, sites: &[&str], delay_secs: u32) -> BlockList {
        let mut sites = strs(sites);
        sites.sort();
        BlockList {
            instance_id: self.e.instance_id.clone(),
            member_id: self.e.member_id.clone(),
            version,
            prev_hash: prev,
            issued_at_ms: self.clock.wall_ms(),
            delay_secs,
            categories: strs(&["gambling"]),
            sites,
            allowed: vec![],
        }
    }

    fn seal_signed(&self, signed: &Signed<BlockList>) -> SealedBlockList {
        seal_block_list(
            signed,
            &[Recipient {
                user_id: device_recipient(&self.e.device_id),
                pubkey: self.inbox().public(),
            }],
        )
        .unwrap()
    }

    /// The member's list after `prev` (or the first), with a day's delay.
    fn next(&self, prev: Option<&SealedBlockList>, sites: &[&str]) -> SealedBlockList {
        self.next_with_delay(prev, sites, 24 * 3600)
    }

    fn next_with_delay(
        &self,
        prev: Option<&SealedBlockList>,
        sites: &[&str],
        delay_secs: u32,
    ) -> SealedBlockList {
        let (v, h) = prev.map_or((1, Hash32::ZERO), |p| (p.version + 1, p.hash));
        self.seal_signed(&self.member.endorse(self.body(v, h, sites, delay_secs)))
    }

    /// The member's list after `prev`, with their block screen of
    /// `passage` (and the engravings).
    fn next_with_screen(
        &self,
        prev: Option<&SealedBlockList>,
        sites: &[&str],
        passage: &str,
        reference: &str,
    ) -> SealedBlockList {
        let (v, h) = prev.map_or((1, Hash32::ZERO), |p| (p.version + 1, p.hash));
        let body = self.body(v, h, sites, 24 * 3600);
        let screen = self.member.endorse(BlockScreen {
            instance_id: body.instance_id.clone(),
            member_id: body.member_id.clone(),
            list_version: body.version,
            list_hash: body.hash(),
            passage: passage.into(),
            reference: reference.into(),
            source: "BSB".into(),
            art: "engravings".into(),
        });
        seal_block_list_with_screen(
            &self.member.endorse(body),
            Some(&screen),
            &[Recipient {
                user_id: device_recipient(&self.e.device_id),
                pubkey: self.inbox().public(),
            }],
        )
        .unwrap()
    }

    /// The instance serves `sealed`, answering now.
    fn serve(&self, sealed: &SealedBlockList) -> Result<Accepted, BlockListRefusal> {
        self.core
            .receive_web_list(
                &self.pins(),
                &self.inbox(),
                sealed,
                Some(self.instance_now()),
            )
            .unwrap()
    }

    /// The minute's step (`web_list_tick` without recording the events, so
    /// they stay where the tests read them).
    fn tick(&self) -> bool {
        self.core.web_step(&self.pins(), None).unwrap()
    }

    /// A heartbeat answered now, naming `latest`.
    fn heartbeat(&self, latest: Option<u64>) {
        let sent = self.boot.read().boot_ms;
        self.core
            .web_list_after_heartbeat(&self.e, sent, self.instance_ms, latest);
    }

    fn filter(&self) -> FilterConfig {
        serde_json::from_str(&self.core.web_filter().unwrap().config_json).unwrap()
    }

    fn sites(&self) -> Vec<String> {
        let mut s = self.filter().block;
        s.sort();
        s
    }

    fn status(&self) -> WebListStatus {
        self.core.web_list_status().unwrap()
    }

    /// The events waiting in the state, oldest first.
    fn events(&self) -> Vec<EventRequest> {
        self.core
            .with_web_state(&self.pins(), |s| s.pending().events.clone())
            .unwrap()
    }

    fn kinds(&self) -> Vec<RequestKind> {
        self.events().iter().map(|e| e.kind).collect()
    }

    fn meta(&self) -> BlockMeta {
        self.core.update_meta(|m| m.clone()).unwrap()
    }

    /// What a refusal must leave as it was.
    fn saved(
        &self,
    ) -> (
        FilterConfig,
        Option<u64>,
        Vec<WebUnblock>,
        Vec<EventRequest>,
    ) {
        let s = self.status();
        (self.filter(), s.list_version, s.waiting, self.events())
    }
}

// MARK: A list arrives

#[test]
fn before_any_list_nothing_is_blocked() {
    let r = Rig::new();
    let f = r.core.web_filter().unwrap();
    assert_eq!(f.list_version, None);
    assert_eq!(r.filter(), FilterConfig::default());
    assert!(!r.tick());
    let s = r.status();
    assert_eq!(s.list_version, None);
    assert_eq!(s.delay_hours, 0);
    assert!(s.waiting.is_empty());
    assert!(!s.inbox_key_published);
    assert_eq!(s.warning, None);
    assert_eq!(
        s.web_page_url.as_deref(),
        Some("https://faro.example/blocking")
    );
    assert_eq!(r.core.web_list_applied(), None);
}

#[test]
fn a_list_arrives_and_applies_at_once() {
    let r = Rig::new();
    let v1 = r.next(None, &["a.example", "b.example"]);
    assert!(matches!(
        r.serve(&v1),
        Ok(Accepted::Advanced { list, .. }) if list.version == 1
    ));
    assert_eq!(r.sites(), strs(&["a.example", "b.example"]));
    assert_eq!(
        r.filter().categories,
        [Category::Gambling].into_iter().collect()
    );
    assert_eq!(r.filter().instance_host, None);
    assert_eq!(r.core.web_filter().unwrap().list_version, Some(1));
    assert_eq!(r.core.web_list_applied(), Some(1));
    let s = r.status();
    assert_eq!(s.list_version, Some(1));
    assert_eq!(s.sites, 2);
    assert_eq!(s.allowed, 0);
    assert_eq!(s.categories, strs(&["gambling"]));
    assert_eq!(s.delay_hours, 24);
    assert!(s.waiting.is_empty());
    assert!(!s.clock_paused);
    // Allies hear of it as a tightening, at normal urgency.
    assert_eq!(r.kinds(), vec![RequestKind::Tightened]);
    assert!(!r.events()[0].announces_request());
    // The very same list again changes nothing.
    assert_eq!(r.serve(&v1), Ok(Accepted::Unchanged));
    assert_eq!(r.events().len(), 1);
}

#[test]
fn a_tightening_applies_at_once() {
    let mut r = Rig::new();
    let v1 = r.next(None, &["a.example"]);
    r.serve(&v1).unwrap();
    r.pass(HOUR);
    let v2 = r.next(Some(&v1), &["a.example", "c.example"]);
    r.serve(&v2).unwrap();
    assert_eq!(r.sites(), strs(&["a.example", "c.example"]));
    assert!(r.status().waiting.is_empty());
    assert_eq!(r.status().list_version, Some(2));
    assert_eq!(
        r.kinds(),
        vec![RequestKind::Tightened, RequestKind::Tightened]
    );
}

// MARK: A loosening waits

#[test]
fn a_loosening_waits_the_delay_on_the_boot_clock_whatever_the_date_says() {
    let r = Rig::new();
    let v1 = r.next(None, &["a.example", "b.example"]);
    r.serve(&v1).unwrap();
    let v2 = r.next(Some(&v1), &["a.example"]);
    r.serve(&v2).unwrap();
    // Still blocked; one unblock waits, announced as asked for (urgent).
    assert_eq!(r.sites(), strs(&["a.example", "b.example"]));
    let s = r.status();
    assert_eq!(s.list_version, Some(2), "the checkpoint moves at once");
    assert_eq!(s.waiting.len(), 1);
    let w = &s.waiting[0];
    assert_eq!(w.delay_secs, 24 * 3600);
    assert_eq!(w.remaining_ms, DAY);
    assert_eq!(w.requested_at_ms, T0);
    assert_eq!(
        w.changes,
        vec![SettingChangeRecord {
            key: setting::SITE.into(),
            old_value: Some("b.example".into()),
            new_value: None,
        }]
    );
    let asked = r.events().into_iter().find(|e| e.announces_request());
    assert_eq!(
        asked.map(|e| e.suggested_urgency()),
        Some(faro_proto::Urgency::Urgent)
    );

    // Setting the date two days ahead changes nothing.
    r.clock.jump_wall(ms(2 * DAY));
    assert!(!r.tick());
    assert_eq!(r.sites(), strs(&["a.example", "b.example"]));
    assert_eq!(r.status().waiting[0].remaining_ms, DAY);

    // Most of a day on the boot clock: still waiting.
    r.boot.advance(DAY - MIN);
    assert!(!r.tick());
    assert_eq!(r.sites(), strs(&["a.example", "b.example"]));
    assert_eq!(r.status().waiting[0].remaining_ms, MIN);

    // The day is up.
    r.boot.advance(MIN);
    assert!(r.tick());
    assert_eq!(r.sites(), strs(&["a.example"]));
    assert!(r.status().waiting.is_empty());
    assert_eq!(r.kinds().last(), Some(&RequestKind::LoosenApplied));
}

#[test]
fn a_delay_under_a_day_in_a_saved_list_is_read_as_a_day() {
    let mut r = Rig::new();
    let v1 = r.next_with_delay(None, &["a.example", "b.example"], 0);
    r.serve(&v1).unwrap();
    assert_eq!(r.status().delay_hours, 24);
    let v2 = r.next_with_delay(Some(&v1), &["a.example"], 3600);
    r.serve(&v2).unwrap();
    let s = r.status();
    assert_eq!(s.delay_hours, 24);
    assert_eq!(s.waiting[0].delay_secs, 24 * 3600);
    r.pass(HOUR);
    r.tick();
    assert_eq!(
        r.sites(),
        strs(&["a.example", "b.example"]),
        "an hour is not enough"
    );
    r.pass(DAY - HOUR);
    r.tick();
    assert_eq!(r.sites(), strs(&["a.example"]));
}

#[test]
fn putting_a_waiting_site_back_cancels_its_unblock() {
    let mut r = Rig::new();
    let v1 = r.next(None, &["a.example", "b.example"]);
    r.serve(&v1).unwrap();
    let v2 = r.next(Some(&v1), &["a.example"]);
    r.serve(&v2).unwrap();
    r.pass(HOUR);
    let v3 = r.next(Some(&v2), &["a.example", "b.example"]);
    r.serve(&v3).unwrap();
    assert!(r.status().waiting.is_empty());
    assert!(r.kinds().contains(&RequestKind::LoosenCancelled));
    r.pass(2 * DAY);
    r.tick();
    assert_eq!(r.sites(), strs(&["a.example", "b.example"]));
}

#[test]
fn a_loosening_waits_across_a_restart_of_the_app_or_the_tunnel() {
    let mut r = Rig::new();
    let v1 = r.next(None, &["a.example", "b.example"]);
    r.serve(&v1).unwrap();
    let v2 = r.next(Some(&v1), &["a.example"]);
    r.serve(&v2).unwrap();
    r.pass(10 * HOUR);
    r.tick();

    // The process ends and another starts in the same boot: nothing is
    // lost and nothing is gained.
    r.restart_process();
    assert_eq!(r.sites(), strs(&["a.example", "b.example"]));
    let s = r.status();
    assert_eq!(s.list_version, Some(2));
    assert_eq!(s.waiting.len(), 1);
    assert_eq!(s.waiting[0].remaining_ms, 14 * HOUR);
    assert!(!s.clock_paused);
    r.pass(14 * HOUR - MIN);
    r.tick();
    assert_eq!(r.sites(), strs(&["a.example", "b.example"]));
    r.pass(MIN);
    r.tick();
    assert_eq!(r.sites(), strs(&["a.example"]));
}

#[test]
fn after_a_reboot_the_wait_pauses_until_the_instance_agrees_time_passed() {
    let mut r = Rig::new();
    let v1 = r.next(None, &["a.example", "b.example"]);
    r.serve(&v1).unwrap();
    let v2 = r.next(Some(&v1), &["a.example"]);
    r.serve(&v2).unwrap();
    r.pass(HOUR);
    r.heartbeat(Some(2));
    assert_eq!(r.status().waiting[0].remaining_ms, DAY - HOUR);

    // The phone restarts. While it is off the member sets the date a
    // week on; the instance's clock and the phone's own both move an hour.
    r.boot.reboot(Some("boot-1".into()), 10 * MIN);
    r.restart_process();
    r.clock.jump_wall(ms(7 * DAY));
    r.clock.advance(HOUR);
    r.instance_ms += ms(HOUR);
    assert!(!r.tick());
    let s = r.status();
    assert!(s.clock_paused, "paused until the instance is reached");
    assert_eq!(r.sites(), strs(&["a.example", "b.example"]));

    // The instance is reached: only the hour both clocks agree on counts.
    r.heartbeat(Some(2));
    let s = r.status();
    assert!(!s.clock_paused);
    assert_eq!(
        s.waiting.len(),
        1,
        "the week the date claims is not credited"
    );
    assert!(
        s.waiting[0].remaining_ms >= DAY - 2 * HOUR,
        "{:?}",
        s.waiting
    );
    assert_eq!(r.sites(), strs(&["a.example", "b.example"]));

    // The rest of the day really passes, and it applies.
    r.pass(DAY);
    r.tick();
    assert_eq!(r.sites(), strs(&["a.example"]));
}

#[test]
fn without_a_boot_id_nothing_is_credited_beyond_what_the_instance_saw() {
    let mut r = Rig::new();
    let v1 = r.next(None, &["a.example", "b.example"]);
    r.serve(&v1).unwrap();
    let v2 = r.next(Some(&v1), &["a.example"]);
    r.serve(&v2).unwrap();
    // The boot id can't be read (the sandbox refuses it): every reading
    // may follow a restart. Two days on the boot clock and three on the
    // date, but the instance saw none of it.
    r.boot.reboot(None, 2 * DAY);
    r.clock.jump_wall(ms(3 * DAY));
    r.tick();
    r.heartbeat(Some(2));
    assert_eq!(r.sites(), strs(&["a.example", "b.example"]));
    assert!(r.status().waiting[0].remaining_ms > DAY - MIN);
    // A day the instance and the date agree on (and a minute: the
    // instance's time is a range, and only its sure part counts).
    r.pass(DAY + MIN);
    r.heartbeat(Some(2));
    assert_eq!(r.sites(), strs(&["a.example"]));
}

// MARK: Refused lists change nothing

#[test]
fn a_list_signed_by_another_key_is_refused_and_nothing_changes() {
    let mut r = Rig::new();
    let v1 = r.next(None, &["a.example", "b.example"]);
    r.serve(&v1).unwrap();
    let before = r.saved();
    r.pass(HOUR);
    // The instance (or anyone without the member key) signs a list that
    // unblocks everything at once.
    let forged = r.seal_signed(&SigningKey::generate().endorse(r.body(2, v1.hash, &[], 0)));
    assert_eq!(r.serve(&forged), Err(BlockListRefusal::BadSignature));
    assert_eq!(r.saved(), before);
    let s = r.status();
    assert_eq!(
        s.warning.as_deref(),
        Some("the block list is not signed by the pinned member key")
    );
    assert_eq!(s.warning_at_ms, Some(r.clock.wall_ms()));
    assert_eq!(r.meta().refused.map(|x| x.version), Some(2));
    // The member's own next list is still taken, and clears the warning.
    let v2 = r.next(Some(&v1), &["a.example", "b.example", "c.example"]);
    r.serve(&v2).unwrap();
    assert_eq!(r.status().warning, None);
    assert_eq!(r.status().list_version, Some(2));
}

#[test]
fn a_list_changed_after_it_was_signed_is_refused() {
    let mut r = Rig::new();
    let v1 = r.next(None, &["a.example", "b.example"]);
    r.serve(&v1).unwrap();
    let before = r.saved();
    r.pass(HOUR);
    let mut signed = r
        .member
        .endorse(r.body(2, v1.hash, &["a.example", "b.example"], 24 * 3600));
    signed.body.sites.clear();
    assert_eq!(
        r.serve(&r.seal_signed(&signed)),
        Err(BlockListRefusal::BadSignature)
    );
    assert_eq!(r.saved(), before);
}

#[test]
fn a_list_for_another_member_or_instance_is_refused() {
    let r = Rig::new();
    let mut body = r.body(1, Hash32::ZERO, &["a.example"], 24 * 3600);
    body.member_id = UserId::new("usr_other");
    let refused = r
        .serve(&r.seal_signed(&r.member.endorse(body)))
        .unwrap_err();
    assert!(
        matches!(
            refused,
            BlockListRefusal::Invalid(_) | BlockListRefusal::NotSealedToThisDevice
        ),
        "{refused:?}"
    );
    let mut body = r.body(1, Hash32::ZERO, &["a.example"], 24 * 3600);
    body.instance_id = InstanceId::new("inst_b");
    assert!(r.serve(&r.seal_signed(&r.member.endorse(body))).is_err());
    assert_eq!(r.status().list_version, None);
    assert_eq!(r.filter(), FilterConfig::default());
}

#[test]
fn a_rolled_back_version_is_refused() {
    let mut r = Rig::new();
    let v1 = r.next(None, &["a.example"]);
    r.serve(&v1).unwrap();
    r.pass(HOUR);
    let v2 = r.next(Some(&v1), &["a.example", "b.example"]);
    r.serve(&v2).unwrap();
    let before = r.saved();
    r.pass(HOUR);
    // The instance serves version 1 again, which blocks less.
    assert_eq!(
        r.serve(&v1),
        Err(BlockListRefusal::Rollback {
            have: v2.reference(),
            got: v1.reference(),
        })
    );
    assert_eq!(r.saved(), before);
    assert_eq!(r.meta().refused.map(|x| x.version), Some(1));
    assert_eq!(r.core.web_list_applied(), Some(2));
    // Another version 2: an equivocation.
    let other2 = r.next(Some(&v1), &["a.example"]);
    assert!(matches!(
        r.serve(&other2),
        Err(BlockListRefusal::Equivocation { version: 2, .. })
    ));
    assert_eq!(r.saved(), before);
    // A version 3 built on that other version 2: a fork.
    let fork3 = r.next(Some(&other2), &[]);
    assert!(matches!(
        r.serve(&fork3),
        Err(BlockListRefusal::Fork { version: 3, .. })
    ));
    assert_eq!(r.saved(), before);
    // A process that starts again still has version 2.
    let mut r = r;
    r.restart_process();
    assert_eq!(r.saved(), before);
}

#[test]
fn a_list_not_sealed_to_this_phone_is_refused_and_the_key_published_again() {
    let r = Rig::new();
    let signed = r
        .member
        .endorse(r.body(1, Hash32::ZERO, &["a.example"], 24 * 3600));
    let sealed = seal_block_list(
        &signed,
        &[Recipient {
            user_id: device_recipient(&r.e.device_id),
            pubkey: EncryptionKeypair::generate().public(),
        }],
    )
    .unwrap();
    let doc = inbox_key(&r.e, &SigningKey::generate(), &r.inbox(), T0);
    r.core
        .update_meta(|m| m.published = Some(doc.clone()))
        .unwrap();
    assert_eq!(
        r.serve(&sealed),
        Err(BlockListRefusal::NotSealedToThisDevice)
    );
    assert_eq!(
        r.meta().published,
        None,
        "it is published again at the next sync"
    );
    assert_eq!(r.status().list_version, None);
}

#[test]
fn a_refusal_still_credits_the_time_it_observed() {
    let mut r = Rig::new();
    let v1 = r.next(None, &["a.example", "b.example"]);
    r.serve(&v1).unwrap();
    let v2 = r.next(Some(&v1), &["a.example"]);
    r.serve(&v2).unwrap();
    r.pass(DAY);
    // The answer that carries a refused list is still an observation.
    assert!(r.serve(&v1).is_err());
    assert_eq!(r.sites(), strs(&["a.example"]));
}

// MARK: Fetching

fn meta(latest: Option<u64>, refused: Option<(u64, i64)>) -> BlockMeta {
    BlockMeta {
        latest,
        refused: refused.map(|(version, at_ms)| Refused {
            version,
            at_ms,
            reason: String::new(),
        }),
        ..BlockMeta::default()
    }
}

#[test]
fn a_list_is_fetched_when_the_instance_names_a_newer_one() {
    let now = T0;
    assert!(!wants_fetch(&meta(None, None), None, now), "none named");
    assert!(wants_fetch(&meta(Some(1), None), None, now));
    assert!(wants_fetch(&meta(Some(3), None), Some(2), now));
    assert!(!wants_fetch(&meta(Some(2), None), Some(2), now));
    assert!(
        !wants_fetch(&meta(Some(1), None), Some(2), now),
        "an older one is never fetched"
    );
}

#[test]
fn a_refused_version_is_fetched_again_only_after_an_hour() {
    let now = T0;
    assert!(!wants_fetch(
        &meta(Some(3), Some((3, now - ms(MIN)))),
        Some(2),
        now
    ));
    assert!(
        wants_fetch(&meta(Some(4), Some((3, now - ms(MIN)))), Some(2), now),
        "a newer one at once"
    );
    assert!(wants_fetch(
        &meta(Some(3), Some((3, now - REFUSED_RETRY_MS))),
        Some(2),
        now
    ));
    assert!(
        wants_fetch(&meta(Some(3), Some((3, now + ms(DAY)))), Some(2), now),
        "a clock set back doesn't hold it off"
    );
}

#[test]
fn a_heartbeat_keeps_the_version_the_instance_names() {
    let r = Rig::new();
    r.heartbeat(Some(4));
    assert_eq!(r.status().latest_version, Some(4));
    assert_eq!(r.meta().latest, Some(4));
    r.heartbeat(None);
    assert_eq!(r.status().latest_version, None);
}

#[test]
fn a_meta_record_that_cant_be_read_is_an_empty_one() {
    let r = Rig::new();
    lock(&r.core.store)
        .transaction(|c| store::put_in(c, BLOCK_META, &[1, 2, 3]))
        .unwrap();
    assert_eq!(r.meta(), BlockMeta::default());
    r.heartbeat(Some(1));
    assert_eq!(r.meta().latest, Some(1));
}

// MARK: The inbox key

#[test]
fn the_inbox_key_is_made_once_and_signed_for_this_enrollment() {
    let r = Rig::new();
    let a = r.inbox();
    assert_eq!(r.inbox().public(), a.public(), "stored, not made again");
    let device = r.core.device_key().unwrap();
    let doc = r.core.inbox_doc(&r.e, &device, &a).unwrap();
    verify_signed(&device.public(), &doc).unwrap();
    assert_eq!(doc.body.inbox_pubkey, a.public());
    assert_eq!(doc.body.device_id, r.e.device_id);
    assert_eq!(doc.body.member_id, r.e.member_id);
    assert_eq!(doc.body.instance_id, r.e.instance_id);
    assert_eq!(doc.body.created_at_ms, T0);
    // Stored: the same document again.
    assert_eq!(r.core.inbox_doc(&r.e, &device, &a).unwrap(), doc);
    // An unusable stored key is replaced, and the new one is signed later
    // than the old, though the clock didn't move, so the instance takes it.
    r.keys
        .store(crate::keys::INBOX_KEY.into(), vec![7; 5])
        .unwrap();
    let c = r.inbox();
    assert_ne!(c.public(), a.public());
    let doc2 = r.core.inbox_doc(&r.e, &device, &c).unwrap();
    assert_eq!(doc2.body.inbox_pubkey, c.public());
    assert!(doc2.body.created_at_ms > doc.body.created_at_ms);
}

#[test]
fn the_inbox_key_is_published_once_the_instance_took_this_document() {
    let r = Rig::new();
    let device = r.core.device_key().unwrap();
    r.core.with_web_state(&r.pins(), |_| ()).unwrap();
    let doc = r.core.inbox_doc(&r.e, &device, &r.inbox()).unwrap();
    assert!(!r.status().inbox_key_published);
    r.core
        .update_meta(|m| m.published = Some(doc.clone()))
        .unwrap();
    assert!(r.status().inbox_key_published);
    // A stale key: the warning says so, with no site in it.
    r.core
        .update_meta(|m| {
            m.published = None;
            m.stale_key_at_ms = Some(T0);
        })
        .unwrap();
    let s = r.status();
    assert!(!s.inbox_key_published);
    assert_eq!(s.warning_at_ms, Some(T0));
    assert!(s.warning.unwrap().contains("newer inbox key"));
}

// MARK: Losing the state is reported

/// Runs a step, and returns the integrity failures waiting to be recorded.
fn integrity_after_a_step(r: &Rig) -> Vec<String> {
    r.core.with_web_state(&r.pins(), |_| ()).unwrap();
    r.meta().integrity
}

#[test]
fn a_state_that_cant_be_read_is_reported_and_starts_over() {
    let r = Rig::new();
    let v1 = r.next(None, &["a.example"]);
    r.serve(&v1).unwrap();
    lock(&r.core.store)
        .transaction(|c| store::put_in(c, BLOCK_STATE, &"not a state"))
        .unwrap();
    assert!(matches!(
        r.core.web_filter(),
        Err(FaroError::Integrity { .. })
    ));
    assert_eq!(r.core.web_list_applied(), None);
    assert_eq!(integrity_after_a_step(&r), strs(&[STATE_UNREADABLE]));
    assert_eq!(r.status().list_version, None);
    assert_eq!(r.filter(), FilterConfig::default());
    // Noted once.
    assert_eq!(integrity_after_a_step(&r), strs(&[STATE_UNREADABLE]));
}

#[test]
fn a_state_whose_list_doesnt_verify_is_reported() {
    let r = Rig::new();
    // A state another member key signed, put in place of this phone's.
    let other = Rig::new();
    let v1 = other.next(None, &["x.example"]);
    other.serve(&v1).unwrap();
    let raw = lock(&other.core.store)
        .get_raw(BLOCK_STATE)
        .unwrap()
        .unwrap();
    let state: BlockState = serde_json::from_str(&raw).unwrap();
    lock(&r.core.store)
        .transaction(|c| store::put_in(c, BLOCK_STATE, &state))
        .unwrap();
    assert!(matches!(
        r.core.web_filter(),
        Err(FaroError::Integrity { .. })
    ));
    assert_eq!(integrity_after_a_step(&r), strs(&[STATE_UNVERIFIED]));
    assert_eq!(r.filter(), FilterConfig::default());
}

#[test]
fn a_state_removed_beside_a_signed_inbox_key_is_reported() {
    let r = Rig::new();
    let device = r.core.device_key().unwrap();
    // As `sync_web_list` does: the state first, then the signed key.
    assert!(integrity_after_a_step(&r).is_empty());
    r.core.inbox_doc(&r.e, &device, &r.inbox()).unwrap();
    assert!(integrity_after_a_step(&r).is_empty());
    lock(&r.core.store).remove(BLOCK_STATE).unwrap();
    assert_eq!(integrity_after_a_step(&r), strs(&[STATE_MISSING]));
    // Once: the state is back.
    r.core.update_meta(|m| m.integrity.clear()).unwrap();
    assert!(integrity_after_a_step(&r).is_empty());
}

#[test]
fn without_an_enrollment_there_is_no_web_list() {
    let r = Rig::new();
    lock(&r.core.store).remove(ENROLLMENT).unwrap();
    assert_eq!(r.core.web_filter().unwrap().list_version, None);
    assert!(matches!(
        r.core.web_list_status(),
        Err(FaroError::NotEnrolled)
    ));
    assert!(matches!(
        r.core.web_list_tick(),
        Err(FaroError::NotEnrolled)
    ));
}

// MARK: The tunnel's filter: the union

fn categorizer() -> DomainCategorizer {
    let mut b = DomainCategorizerBuilder::new();
    b.add_domain("porn.test", Category::Adult).unwrap();
    b.add_domain("casino.test", Category::Gambling).unwrap();
    b.add_domain("work-casino.test", Category::Gambling)
        .unwrap();
    b.add_domain("gore.test", Category::Violence).unwrap();
    b.add_domain("web.archive.test", Category::Workarounds)
        .unwrap();
    b.build().unwrap()
}

fn config(categories: &[&str], block: &[&str], allow: &[&str]) -> String {
    serde_json::json!({ "categories": categories, "block": block, "allow": allow }).to_string()
}

fn union(phone: Option<String>, web: Option<String>) -> Filter {
    let json = union_filter_config(phone, web).unwrap();
    let c: FilterConfig = serde_json::from_str(&json).unwrap();
    Filter::new(categorizer(), &c).unwrap()
}

fn blocked(f: &Filter, name: &str) -> bool {
    !matches!(f.decide(name, 1), Verdict::Allow)
}

#[test]
fn the_union_blocks_both_lists_sites_and_categories() {
    let f = union(
        Some(config(&["violence"], &["phone.example"], &[])),
        Some(config(&["gambling"], &["web.example"], &[])),
    );
    for name in [
        "phone.example",
        "www.web.example",
        "gore.test",
        "casino.test",
        "porn.test",
    ] {
        assert!(blocked(&f, name), "{name}");
    }
    assert!(!blocked(&f, "fine.example"));
}

/// The web list's `workarounds` reaches the tunnel's filter, and blocks web
/// archives only while one of the lists names it (the iPhone's `adult`
/// default doesn't bring it).
#[test]
fn the_web_lists_workarounds_reach_the_filter() {
    let off = union(
        Some(config(&[], &[], &[])),
        Some(config(&["adult"], &[], &[])),
    );
    assert!(!blocked(&off, "web.archive.test"));
    let on = union(
        Some(config(&[], &[], &[])),
        Some(config(&["adult", "workarounds"], &[], &[])),
    );
    assert!(blocked(&on, "web.archive.test"));
    assert!(blocked(&on, "porn.test"));
}

#[test]
fn a_site_on_both_lists_is_blocked_while_either_has_it() {
    // The web list unblocked it (it waited and applied); the phone still
    // has it.
    let f = union(
        Some(config(&[], &["both.example"], &[])),
        Some(config(&[], &[], &[])),
    );
    assert!(blocked(&f, "both.example"));
    // The phone unblocked it; the web list still has it.
    let f = union(
        Some(config(&[], &[], &[])),
        Some(config(&[], &["both.example"], &[])),
    );
    assert!(blocked(&f, "both.example"));
    // Both have it: once in the list.
    let json = union_filter_config(
        Some(config(&[], &["both.example"], &[])),
        Some(config(&[], &["both.example"], &[])),
    )
    .unwrap();
    let c: FilterConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(c.block, strs(&["both.example"]));
}

#[test]
fn the_web_lists_allowed_sites_lift_categories_but_not_blocked_sites() {
    let f = union(
        Some(config(&["gambling"], &["work-casino.test"], &[])),
        Some(config(&[], &[], &["work-casino.test", "casino.test"])),
    );
    // A site the phone blocks stays blocked though the web list allows it.
    assert!(blocked(&f, "work-casino.test"));
    // A web allowance lifts a category, the phone's included.
    assert!(!blocked(&f, "casino.test"));
}

#[test]
fn the_phones_own_allowed_sites_dont_reach_the_filter() {
    let f = union(
        Some(config(&[], &[], &["casino.test", "porn.test"])),
        Some(config(&["gambling"], &[], &[])),
    );
    assert!(blocked(&f, "casino.test"), "the web list's category holds");
    assert!(blocked(&f, "porn.test"), "adult is always blocked here");
}

#[test]
fn either_side_may_be_missing_but_not_malformed() {
    let f = union(None, None);
    assert!(blocked(&f, "porn.test"));
    assert!(!blocked(&f, "casino.test"));
    let only_phone = union(
        Some(config(&["gambling"], &["p.example"], &["casino.test"])),
        None,
    );
    assert!(blocked(&only_phone, "p.example"));
    assert!(blocked(&only_phone, "casino.test"));
    assert!(matches!(
        union_filter_config(Some("{".into()), None),
        Err(FaroError::InvalidArgument { .. })
    ));
    assert!(matches!(
        union_filter_config(None, Some("{\"block\": 5}".into())),
        Err(FaroError::InvalidArgument { .. })
    ));
}

#[test]
fn the_union_keeps_the_web_lists_sites_at_the_filters_limit() {
    let phone: Vec<String> = (0..MAX_LIST_ENTRIES)
        .map(|i| format!("p{i}.example"))
        .collect();
    let phone = serde_json::json!({ "block": phone }).to_string();
    let json = union_filter_config(Some(phone), Some(config(&[], &["web.example"], &[]))).unwrap();
    let c: FilterConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(c.block.len(), MAX_LIST_ENTRIES);
    assert_eq!(c.block[0], "web.example");
    assert!(Filter::new(categorizer(), &c).is_ok());
}

#[test]
fn the_web_filter_in_force_is_the_unions_input() {
    let mut r = Rig::new();
    let v1 = r.next(None, &["web.example", "gone.example"]);
    r.serve(&v1).unwrap();
    let v2 = r.next(Some(&v1), &["web.example"]);
    r.serve(&v2).unwrap();
    let f = union(
        Some(config(&[], &["phone.example"], &[])),
        Some(r.core.web_filter().unwrap().config_json),
    );
    assert!(blocked(&f, "web.example"));
    assert!(blocked(&f, "phone.example"));
    assert!(blocked(&f, "casino.test"), "the list's gambling category");
    assert!(blocked(&f, "gone.example"), "its unblock still waits");
    r.pass(DAY);
    r.tick();
    let f = union(None, Some(r.core.web_filter().unwrap().config_json));
    assert!(!blocked(&f, "gone.example"));
}

// MARK: The member's words on the shield

#[test]
fn the_shield_shows_the_passage_and_its_attribution_when_it_fits() {
    assert_eq!(
        shield_text("Be still, and know.", "Psalm 46:10", "BSB").as_deref(),
        Some("Be still, and know.\nPsalm 46:10 · BSB")
    );
    assert_eq!(
        shield_text("Words of my own.", "", "").as_deref(),
        Some("Words of my own.")
    );
    assert_eq!(
        shield_text("Be still.", "", "BSB").as_deref(),
        Some("Be still.\nBSB")
    );
    // Exactly at the limit, passage and attribution together.
    let att = "Psalm 46:10 · BSB";
    let p = "a".repeat(SHIELD_WORDS_MAX_CHARS - att.chars().count());
    assert_eq!(
        shield_text(&p, "Psalm 46:10", "BSB"),
        Some(format!("{p}\n{att}"))
    );
}

#[test]
fn a_passage_too_long_for_a_shield_shows_its_reference_alone() {
    let long = "a".repeat(SHIELD_WORDS_MAX_CHARS);
    assert_eq!(
        shield_text(&long, "1 Corinthians 10:13", "BSB").as_deref(),
        Some("1 Corinthians 10:13")
    );
    // Words of the member's own, too long and with no reference: nothing,
    // rather than their words cut short.
    assert_eq!(shield_text(&long, "", "BSB"), None);
    // Only a picture: a shield shows none.
    assert_eq!(shield_text("", "Psalm 46:10", "BSB"), None);
}

#[test]
fn the_shield_words_follow_the_list_in_force() {
    let mut r = Rig::new();
    assert_eq!(r.core.shield_words().unwrap(), None);
    let v1 = r.next_with_screen(None, &["a.example"], "Be still, and know.", "Psalm 46:10");
    r.serve(&v1).unwrap();
    let w = r.core.shield_words().unwrap().expect("words");
    assert_eq!(w.passage, "Be still, and know.");
    assert_eq!(w.text, "Be still, and know.\nPsalm 46:10 · BSB");
    assert!(!format!("{w:?}").contains("Be still"));
    // Read by another process (the tunnel, the app) from the saved state.
    r.restart_process();
    assert_eq!(r.core.shield_words().unwrap(), Some(w.clone()));

    // A list that changes only the words: no event, nothing waits.
    let before = r.events().len();
    let long = "No temptation has seized you except what is common to man. And God is \
                faithful; He will not let you be tempted beyond what you can bear. But when \
                you are tempted, He will also provide a way out.";
    let v2 = r.next_with_screen(Some(&v1), &["a.example"], long, "1 Corinthians 10:13");
    r.serve(&v2).unwrap();
    assert_eq!(r.events().len(), before);
    assert!(r.status().waiting.is_empty());
    let w = r.core.shield_words().unwrap().expect("words");
    assert_eq!(w.passage, long);
    assert_eq!(w.text, "1 Corinthians 10:13");

    // A list without words: none.
    let v3 = r.next(Some(&v2), &["a.example"]);
    r.serve(&v3).unwrap();
    assert_eq!(r.core.shield_words().unwrap(), None);
}
