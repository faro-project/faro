//! The checkpoint rules, applying lists on the waited clock, and restarts.

use super::*;
use crate::loosening::{InstanceTime, RequestKind};
use faro_crypto::{seal_block_list, Recipient, SigningKey};
use faro_proto::Urgency;

const SEC: u64 = 1000;
const MIN: u64 = 60 * SEC;
const HOUR: u64 = 60 * MIN;
const T0: i64 = 1_800_000_000_000;

fn ms(v: u64) -> i64 {
    i64::try_from(v).unwrap()
}

/// A member, this device's inbox key, and a counter for ids.
struct Fx {
    member: SigningKey,
    inbox: EncryptionKeypair,
    pins: Pins,
    next: u64,
}

impl Fx {
    fn new() -> Fx {
        let member = SigningKey::generate();
        Fx {
            pins: Pins {
                instance_id: InstanceId::new("inst_a"),
                member_id: UserId::new("usr_m"),
                member_sign_pubkey: member.public(),
                device_id: DeviceId::new("dev_d"),
            },
            member,
            inbox: EncryptionKeypair::generate(),
            next: 0,
        }
    }

    fn body(
        &self,
        version: u64,
        prev: Hash32,
        sites: &[&str],
        allowed: &[&str],
        delay_secs: u32,
    ) -> BlockList {
        BlockList {
            instance_id: self.pins.instance_id.clone(),
            member_id: self.pins.member_id.clone(),
            version,
            prev_hash: prev,
            issued_at_ms: T0,
            delay_secs,
            categories: vec!["adult".into()],
            sites: sites.iter().map(|s| s.to_string()).collect(),
            allowed: allowed.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn seal_as(&self, signer: &SigningKey, body: BlockList, to: &DeviceId) -> SealedBlockList {
        seal_block_list(
            &signer.endorse(body),
            &[Recipient {
                user_id: device_recipient(to),
                pubkey: self.inbox.public(),
            }],
        )
        .unwrap()
    }

    fn seal(&self, body: BlockList) -> SealedBlockList {
        self.seal_as(&self.member, body, &self.pins.device_id)
    }

    /// The list after `prev` (or the first).
    fn next_list(
        &self,
        prev: Option<&SealedBlockList>,
        sites: &[&str],
        allowed: &[&str],
        delay_secs: u32,
    ) -> SealedBlockList {
        let (v, h) = prev.map_or((1, Hash32::ZERO), |p| (p.version + 1, p.hash));
        self.seal(self.body(v, h, sites, allowed, delay_secs))
    }

    fn accept(
        &mut self,
        s: &mut BlockState,
        obs: &Observation,
        sealed: &SealedBlockList,
    ) -> Result<Accepted, BlockListRefusal> {
        let Fx {
            pins, inbox, next, ..
        } = self;
        s.accept_sealed(obs, sealed, pins, inbox, &mut || {
            *next += 1;
            format!("id{next}")
        })
    }

    fn tick(&mut self, s: &mut BlockState, obs: &Observation) -> bool {
        let mut n = self.next;
        let r = s.tick(obs, &mut || {
            n += 1;
            format!("id{n}")
        });
        self.next = n;
        r
    }
}

fn at(boot: &str, boot_ms: u64, wall_ms: i64) -> Observation {
    Observation {
        boot_id: Some(boot.into()),
        boot_ms,
        wall_ms,
        instance: None,
    }
}

fn heard(mut o: Observation, instance_ms: i64) -> Observation {
    o.instance = Some(InstanceTime {
        instance_ms,
        sent_boot_ms: o.boot_ms,
    });
    o
}

fn sites(s: &BlockState) -> Vec<&str> {
    s.choices()
        .set(setting::SITE)
        .iter()
        .map(String::as_str)
        .collect()
}

fn kinds(s: &BlockState) -> Vec<RequestKind> {
    s.pending().events.iter().map(|e| e.kind).collect()
}

/// A crash and a restart from what was saved.
fn reload(s: &BlockState) -> BlockState {
    let mut s: BlockState = serde_json::from_str(&serde_json::to_string(s).unwrap()).unwrap();
    s.release_all();
    s
}

#[test]
fn the_delay_rounds_up_to_whole_hours_from_24_to_72() {
    // Under the minimum (a list saved when 0 was allowed): a day.
    assert_eq!(delay_hours(0), 24);
    assert_eq!(delay_hours(1), 24);
    assert_eq!(delay_hours(3600), 24);
    assert_eq!(delay_hours(24 * 3600), 24);
    assert_eq!(delay_hours(24 * 3600 + 1), 25);
    assert_eq!(delay_hours(72 * 3600), 72);
    assert_eq!(delay_hours(u32::MAX), 72);
}

#[test]
fn a_list_saved_with_no_wait_still_waits_a_day() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    // A device with no list has no delay: the first list applies at once,
    // allowed site and all.
    let v1 = fx.next_list(None, &["a.com"], &["ok.example"], 0);
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    assert_eq!(sites(&s), vec!["a.com"]);
    assert!(s.choices().set(setting::ALLOWED).contains("ok.example"));
    assert_eq!(s.choices().delay_hours(), 24);
    // Its delay of 0 is held to a day.
    let v2 = fx.next_list(Some(&v1), &[], &["ok.example"], 0);
    fx.accept(&mut s, &at("b", SEC, T0), &v2).unwrap();
    assert_eq!(sites(&s), vec!["a.com"]);
    assert_eq!(s.waiting(T0)[0].remaining_ms, 24 * HOUR);
    assert!(!fx.tick(&mut s, &at("b", 24 * HOUR, T0)));
    assert!(fx.tick(&mut s, &at("b", 24 * HOUR + SEC, T0)));
    assert!(sites(&s).is_empty());
}

#[test]
fn a_first_list_applies_at_once_and_becomes_the_checkpoint() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    assert_eq!(s.applied_version(), None);
    let v1 = fx.next_list(None, &["example.com"], &[], 24 * 3600);
    let r = fx.accept(&mut s, &at("b", HOUR, T0), &v1).unwrap();
    assert!(matches!(r, Accepted::Advanced { list, .. } if list == v1.reference()));
    assert_eq!(s.checkpoint(), Some(v1.reference()));
    assert_eq!(s.applied_version(), Some(1));
    assert_eq!(sites(&s), vec!["example.com"]);
    assert_eq!(s.choices().delay_hours(), 24);
    // One tightening event (the site, the category, the delay), normal.
    assert_eq!(kinds(&s), vec![RequestKind::Tightened]);
    assert_eq!(s.pending().events[0].suggested_urgency(), Urgency::Normal);
    // The very same list again changes nothing.
    assert_eq!(
        fx.accept(&mut s, &at("b", HOUR + MIN, T0), &v1).unwrap(),
        Accepted::Unchanged
    );
    assert_eq!(s.pending().events.len(), 1);
}

/// A device that has just been added (or has just started blocking) takes
/// up the member's list. It blocked nothing before, so nothing in the list
/// blocks less, an allowed site included: no unblock is asked for, nothing
/// is urgent, and nothing says when it was "asked for".
#[test]
fn a_new_device_taking_up_a_list_with_an_allowed_site_loosens_nothing() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let v1 = fx.next_list(None, &["youtube.com"], &["accounts.youtube.com"], 24 * 3600);
    let r = fx.accept(&mut s, &at("b", HOUR, T0), &v1).unwrap();
    let Accepted::Advanced { result, .. } = r else {
        panic!("not advanced: {r:?}");
    };
    // All of it is in force at once.
    assert_eq!(sites(&s), vec!["youtube.com"]);
    assert!(s
        .choices()
        .set(setting::ALLOWED)
        .contains("accounts.youtube.com"));
    assert!(result.waiting.is_empty() && result.loosened_now.is_empty());
    assert!(s.waiting(T0).is_empty());
    // Announced as applied, with no pending fields, and never urgent.
    assert!(!s.pending().events.is_empty());
    for e in &s.pending().events {
        assert_eq!(e.kind, RequestKind::Tightened, "{e:?}");
        assert_eq!(e.suggested_urgency(), Urgency::Normal, "{e:?}");
        assert!(!e.announces_request(), "{e:?}");
        assert_eq!(e.requested_at_ms, None, "{e:?}");
        assert_eq!(e.takes_effect_at_ms, None, "{e:?}");
        assert_eq!(e.delay_secs, None, "{e:?}");
    }
    let announced: Vec<_> = s
        .pending()
        .events
        .iter()
        .flat_map(|e| &e.changes)
        .map(|c| (c.key.as_str(), c.new.as_deref()))
        .collect();
    assert!(announced.contains(&(setting::ALLOWED, Some("accounts.youtube.com"))));
    assert!(announced.contains(&(setting::SITE, Some("youtube.com"))));

    // The next list that allows another site is a real loosening: it waits.
    let v2 = fx.next_list(
        Some(&v1),
        &["youtube.com"],
        &["accounts.youtube.com", "music.youtube.com"],
        24 * 3600,
    );
    fx.accept(&mut s, &at("b", 2 * HOUR, T0), &v2).unwrap();
    assert_eq!(s.waiting(T0).len(), 1);
    let asked = s.pending().events.last().unwrap();
    assert_eq!(asked.kind, RequestKind::LoosenRequested);
    assert_eq!(asked.suggested_urgency(), Urgency::Urgent);
}

/// Taking up a list at once is only for a device that enforces nothing and
/// has nothing waiting. A device that has a list never gets it, whatever
/// it is sent: a list from before its checkpoint is refused, and the next
/// one is judged against what it enforces.
#[test]
fn only_a_device_with_no_list_takes_one_up_at_once() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    // A first list that blocks nothing at all (only the delay).
    let v1 = fx.body(1, Hash32::ZERO, &[], &[], 24 * 3600);
    let v1 = fx.seal(BlockList {
        categories: vec![],
        ..v1
    });
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    assert_eq!(s.checkpoint(), Some(v1.reference()));
    // It still holds a list, so an allowed site waits.
    let v2 = fx.next_list(Some(&v1), &[], &["ok.example"], 24 * 3600);
    fx.accept(&mut s, &at("b", SEC, T0), &v2).unwrap();
    assert!(s.choices().set(setting::ALLOWED).is_empty());
    assert_eq!(s.waiting(T0).len(), 1);
    assert_eq!(
        s.pending().events.last().unwrap().kind,
        RequestKind::LoosenRequested
    );
}

#[test]
fn a_rollback_is_refused() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let v1 = fx.next_list(None, &["a.com"], &[], 3600);
    let v2 = fx.next_list(Some(&v1), &["a.com", "b.com"], &[], 3600);
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    fx.accept(&mut s, &at("b", SEC, T0), &v2).unwrap();
    let before = s.clone();
    let err = fx.accept(&mut s, &at("b", 2 * SEC, T0), &v1).unwrap_err();
    assert_eq!(
        err,
        BlockListRefusal::Rollback {
            have: v2.reference(),
            got: v1.reference()
        }
    );
    // Nothing changed but the clock: b.com stays blocked.
    assert_eq!(s.checkpoint(), before.checkpoint());
    assert_eq!(s.choices(), before.choices());
    assert_eq!(s.pending().events, before.pending().events);
    // Another list at the checkpoint's version is refused too.
    let other = fx.seal(fx.body(2, v1.hash, &[], &[], 3600));
    assert!(matches!(
        fx.accept(&mut s, &at("b", 3 * SEC, T0), &other),
        Err(BlockListRefusal::Equivocation { version: 2, .. })
    ));
    assert_eq!(sites(&s), vec!["a.com", "b.com"]);
}

#[test]
fn a_fork_is_refused() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let v1 = fx.next_list(None, &["a.com"], &[], 3600);
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    // Version 2, built on some other version 1 (one without a.com).
    let other_v1 = fx.next_list(None, &[], &[], 3600);
    let fork = fx.next_list(Some(&other_v1), &[], &[], 3600);
    assert_eq!(fork.version, 2);
    assert_eq!(
        fx.accept(&mut s, &at("b", SEC, T0), &fork).unwrap_err(),
        BlockListRefusal::Fork {
            version: 2,
            have: v1.hash,
            got_prev: other_v1.hash
        }
    );
    assert_eq!(s.checkpoint(), Some(v1.reference()));
    assert!(s.pending().items.is_empty(), "no unblock was asked for");
    // Further ahead the link can't be checked, so it is taken.
    let v2 = fx.next_list(Some(&fork), &["a.com"], &[], 3600);
    assert!(fx.accept(&mut s, &at("b", 2 * SEC, T0), &v2).is_ok());
}

#[test]
fn a_list_for_another_member_or_device_is_refused() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    // Sealed to another device's id (with this device's key, even).
    let other_dev = fx.seal_as(
        &fx.member,
        fx.body(1, Hash32::ZERO, &[], &[], 0),
        &DeviceId::new("dev_e"),
    );
    assert_eq!(
        fx.accept(&mut s, &at("b", 0, T0), &other_dev).unwrap_err(),
        BlockListRefusal::NotSealedToThisDevice
    );
    // Sealed to this device's id under another key.
    let mut other_key = fx.next_list(None, &[], &[], 0);
    other_key.item = seal_block_list(
        &fx.member.endorse(fx.body(1, Hash32::ZERO, &[], &[], 0)),
        &[Recipient {
            user_id: device_recipient(&fx.pins.device_id),
            pubkey: EncryptionKeypair::generate().public(),
        }],
    )
    .unwrap()
    .item;
    assert_eq!(
        fx.accept(&mut s, &at("b", SEC, T0), &other_key)
            .unwrap_err(),
        BlockListRefusal::NotSealedToThisDevice
    );
    // Another member's list, signed by the pinned key: still refused.
    let mut body = fx.body(1, Hash32::ZERO, &[], &[], 0);
    body.member_id = UserId::new("usr_n");
    let other_member = fx.seal(body);
    assert!(matches!(
        fx.accept(&mut s, &at("b", 2 * SEC, T0), &other_member),
        Err(BlockListRefusal::NotSealedToThisDevice | BlockListRefusal::Invalid(_))
    ));
    // Another instance's.
    let mut body = fx.body(1, Hash32::ZERO, &[], &[], 0);
    body.instance_id = InstanceId::new("inst_b");
    assert!(fx
        .accept(&mut s, &at("b", 3 * SEC, T0), &fx.seal(body))
        .is_err());
    assert_eq!(s.checkpoint(), None);
}

#[test]
fn a_bad_signature_is_refused() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let forged = fx.seal_as(
        &SigningKey::generate(),
        fx.body(1, Hash32::ZERO, &[], &[], 0),
        &fx.pins.device_id.clone(),
    );
    assert_eq!(
        fx.accept(&mut s, &at("b", 0, T0), &forged).unwrap_err(),
        BlockListRefusal::BadSignature
    );
    assert_eq!(s.checkpoint(), None);
    // A stored list that no longer verifies is caught at load.
    let v1 = fx.next_list(None, &["a.com"], &[], 0);
    fx.accept(&mut s, &at("b", SEC, T0), &v1).unwrap();
    assert_eq!(s.verify(&fx.pins), Ok(()));
    let mut edited = s.clone();
    edited.list.as_mut().unwrap().body.sites.clear();
    assert_eq!(edited.verify(&fx.pins), Err(BlockListRefusal::BadSignature));
    let mut other = fx.pins.clone();
    other.member_sign_pubkey = SigningKey::generate().public();
    assert_eq!(s.verify(&other), Err(BlockListRefusal::BadSignature));
}

#[test]
fn an_unblock_waits_on_the_waited_clock_across_a_restart() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let v1 = fx.next_list(None, &["a.com", "b.com"], &[], 24 * 3600);
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    // Unblock b.com: it waits the day in force.
    let v2 = fx.next_list(Some(&v1), &["a.com"], &[], 24 * 3600);
    let r = fx
        .accept(&mut s, &heard(at("b", MIN, T0), T0), &v2)
        .unwrap();
    let Accepted::Advanced { result, .. } = r else {
        panic!("advanced")
    };
    assert_eq!(result.waiting.len(), 1);
    assert_eq!(sites(&s), vec!["a.com", "b.com"]);
    let request = s.pending().events.last().unwrap().clone();
    assert_eq!(request.kind, RequestKind::LoosenRequested);
    assert_eq!(request.suggested_urgency(), Urgency::Urgent);
    assert_eq!(s.waiting(T0)[0].remaining_ms, 24 * HOUR);

    // 30 minutes on the boot clock, with the wall clock set two days on.
    assert!(!fx.tick(&mut s, &at("b", 31 * MIN, T0 + ms(48 * HOUR))));
    assert_eq!(s.waiting(0)[0].remaining_ms, 24 * HOUR - 30 * MIN);

    // The computer restarts: a new boot, 10 minutes later by every clock.
    let mut s = reload(&s);
    let wall = T0 + ms(40 * MIN);
    assert!(!fx.tick(&mut s, &at("c", 5 * SEC, wall)));
    assert!(s.is_uncertain(), "paused until it reaches its instance");
    assert_eq!(s.waiting(0)[0].remaining_ms, 24 * HOUR - 30 * MIN);
    // Wall clock set forward a week while uncertain: nothing.
    assert!(!fx.tick(&mut s, &at("c", 6 * SEC, wall + ms(168 * HOUR))));
    assert_eq!(sites(&s), vec!["a.com", "b.com"]);
    // The instance says 40 minutes passed since the request: the restart
    // credits at most the gap both clocks agree on.
    fx.tick(&mut s, &heard(at("c", 7 * SEC, wall), T0 + ms(40 * MIN)));
    assert!(!s.is_uncertain());
    let left = s.waiting(0)[0].remaining_ms;
    assert!(left > 0 && left <= 24 * HOUR - 30 * MIN, "{left}");
    assert_eq!(sites(&s), vec!["a.com", "b.com"]);

    // Once the boot clock has made up the rest, it applies, once.
    assert!(fx.tick(&mut s, &at("c", 7 * SEC + left, wall)));
    assert_eq!(sites(&s), vec!["a.com"]);
    let applied = s.pending().events.last().unwrap();
    assert_eq!(applied.kind, RequestKind::LoosenApplied);
    assert_eq!(applied.suggested_urgency(), Urgency::Normal);
    assert!(s.pending().items.is_empty());
    assert!(!fx.tick(&mut s, &at("c", 8 * SEC + left, wall)));
}

#[test]
fn re_adding_a_site_cancels_its_unblock() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let v1 = fx.next_list(None, &["a.com"], &[], 24 * 3600);
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    let v2 = fx.next_list(Some(&v1), &[], &[], 24 * 3600);
    fx.accept(&mut s, &at("b", SEC, T0), &v2).unwrap();
    assert_eq!(s.pending().items.len(), 1);
    // A later list puts it back: the unblock is cancelled and announced.
    let v3 = fx.next_list(Some(&v2), &["a.com"], &[], 24 * 3600);
    fx.accept(&mut s, &at("b", HOUR, T0 + ms(HOUR)), &v3)
        .unwrap();
    assert!(s.pending().items.is_empty());
    let cancel = s.pending().events.last().unwrap();
    assert_eq!(cancel.kind, RequestKind::LoosenCancelled);
    assert_eq!(cancel.cancelled_at_ms, Some(T0 + ms(HOUR)));
    assert_eq!(cancel.suggested_urgency(), Urgency::Normal);
    assert_eq!(
        kinds(&s),
        vec![
            RequestKind::Tightened,
            RequestKind::LoosenRequested,
            RequestKind::LoosenCancelled
        ]
    );
    // Nothing applies after the time passes.
    assert!(!fx.tick(&mut s, &at("b", 30 * HOUR, T0)));
    assert_eq!(sites(&s), vec!["a.com"]);
}

#[test]
fn allowing_a_site_and_shortening_the_delay_wait_too() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let v1 = fx.next_list(None, &[], &[], 25 * 3600);
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    // 24.5 h rounds up to 25: no change to the delay at all.
    let v2 = fx.next_list(Some(&v1), &[], &["work.example"], 24 * 3600 + 1800);
    fx.accept(&mut s, &at("b", SEC, T0), &v2).unwrap();
    assert_eq!(s.choices().delay_hours(), 25);
    assert_eq!(s.pending().items.len(), 1);
    assert!(s.choices().set(setting::ALLOWED).is_empty());
    assert!(!fx.tick(&mut s, &at("b", 25 * HOUR, T0)));
    assert!(fx.tick(&mut s, &at("b", 25 * HOUR + SEC, T0)));
    assert!(s.choices().set(setting::ALLOWED).contains("work.example"));
}

/// The service saves after every step. A crash before a save loses the
/// step (and its credit) but no event, and applies nothing early; a crash
/// after it, before the events reached the outbox, leaves them to send.
#[test]
fn a_crash_between_steps_loses_no_event_and_applies_nothing_early() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let v1 = fx.next_list(None, &["a.com"], &[], 24 * 3600);
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    let saved = reload(&s);

    // Unblock a.com, claim the events, crash before saving: the next run
    // has the old state, fetches the list again and asks again.
    let v2 = fx.next_list(Some(&v1), &[], &[], 24 * 3600);
    fx.accept(&mut s, &at("b", SEC, T0), &v2).unwrap();
    s.claim_events(T0);
    let mut s = saved;
    assert_eq!(s.checkpoint(), Some(v1.reference()));
    // (Fetched from the instance: its time is seen.)
    fx.accept(&mut s, &heard(at("b", 2 * SEC, T0), T0), &v2)
        .unwrap();

    // Saved this time, with the events claimed for the outbox; crash
    // before they were committed and marked complete.
    let claimed = s.claim_events(T0);
    assert_eq!(
        claimed.iter().map(|e| e.kind).collect::<Vec<_>>(),
        vec![RequestKind::Tightened, RequestKind::LoosenRequested]
    );
    let mut s = reload(&s);
    let again = s.claim_events(T0);
    assert_eq!(again.len(), 2, "nothing claimed before the crash is lost");
    assert_eq!(
        again.iter().map(|e| &e.id).collect::<Vec<_>>(),
        claimed.iter().map(|e| &e.id).collect::<Vec<_>>()
    );
    s.complete(&again.iter().map(|e| e.id.clone()).collect());
    assert!(!s.has_events());

    // Crash and restart repeatedly with the wall clock racing ahead: the
    // unblock never applies before a day has really passed.
    let mut real = 2 * SEC;
    for boot in 0..10 {
        real += 5 * MIN;
        s = reload(&s);
        let id = format!("boot{boot}");
        let wall = T0 + ms(real) + ms(boot * 24 * HOUR);
        fx.tick(&mut s, &at(&id, SEC, wall));
        assert_eq!(sites(&s), vec!["a.com"], "applied early after {real} ms");
    }
    // The device reaches its instance: the restarts credit only what the
    // instance agrees on.
    fx.tick(
        &mut s,
        &heard(at("boot9", 2 * SEC, T0 + ms(real)), T0 + ms(real)),
    );
    assert_eq!(sites(&s), vec!["a.com"], "{real} ms is under the day");
    let left = s.waiting(0)[0].remaining_ms;
    assert!(left >= 24 * HOUR - real, "{left}");
    assert!(
        left < 24 * HOUR - real + 2 * SEC,
        "the restarts were credited: {left}"
    );
    assert!(fx.tick(&mut s, &at("boot9", 2 * SEC + left, T0)));
    assert!(sites(&s).is_empty());
    // Every loosening asked for was announced when asked for and applied.
    let k = kinds(&s);
    assert_eq!(k, vec![RequestKind::LoosenApplied]);
}

#[test]
fn a_newer_state_version_is_refused() {
    let mut v = serde_json::to_value(BlockState::new()).unwrap();
    v["version"] = (BLOCK_STATE_VERSION + 1).into();
    assert!(serde_json::from_value::<BlockState>(v).is_err());
}
