//! The checkpoint rules, applying lists on the waited clock, and restarts.

use super::*;
use crate::loosening::{InstanceTime, RequestKind};
use faro_crypto::{seal_block_list, seal_block_list_with_screen, Recipient, SigningKey};
use faro_proto::screen::{ART_ENGRAVINGS, ART_NONE};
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

    /// A block screen for `list`, signed by `signer`.
    fn screen_by(
        &self,
        signer: &SigningKey,
        list: &BlockList,
        passage: &str,
        art: &str,
    ) -> Signed<BlockScreen> {
        signer.endorse(BlockScreen {
            instance_id: list.instance_id.clone(),
            member_id: list.member_id.clone(),
            list_version: list.version,
            list_hash: list.hash(),
            passage: passage.into(),
            reference: "1 Corinthians 10:13".into(),
            source: "BSB".into(),
            art: art.into(),
        })
    }

    /// `body`, sealed with the member's screen of `passage`.
    fn seal_with_screen(&self, body: BlockList, passage: &str) -> SealedBlockList {
        let screen = self.screen_by(&self.member, &body, passage, ART_ENGRAVINGS);
        self.seal_with(body, &screen)
    }

    fn seal_with(&self, body: BlockList, screen: &Signed<BlockScreen>) -> SealedBlockList {
        seal_block_list_with_screen(
            &self.member.endorse(body),
            Some(screen),
            &[Recipient {
                user_id: device_recipient(&self.pins.device_id),
                pubkey: self.inbox.public(),
            }],
        )
        .unwrap()
    }

    /// The list after `prev`, with a screen of `passage`.
    fn next_with_screen(
        &self,
        prev: Option<&SealedBlockList>,
        sites: &[&str],
        delay_secs: u32,
        passage: &str,
    ) -> SealedBlockList {
        let (v, h) = prev.map_or((1, Hash32::ZERO), |p| (p.version + 1, p.hash));
        self.seal_with_screen(self.body(v, h, sites, &[], delay_secs), passage)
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
    assert_eq!(
        s.clone().verify(&other),
        Err(BlockListRefusal::BadSignature)
    );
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

fn passage(s: &BlockState) -> Option<&str> {
    s.screen().map(|w| w.passage.as_str())
}

/// The member's words travel with the list they were signed for: kept with
/// it across a restart, replaced by the next list's, or by none.
#[test]
fn a_screen_is_kept_with_its_list_and_goes_with_the_next() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    assert_eq!(s.screen(), None);
    let v1 = fx.next_with_screen(None, &["a.com"], 24 * 3600, "Be still.");
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    assert_eq!(passage(&s), Some("Be still."));
    let w = s.screen().unwrap();
    assert_eq!(
        (w.reference.as_str(), w.source.as_str()),
        ("1 Corinthians 10:13", "BSB")
    );
    assert_eq!(w.list(), v1.reference());

    // Saved and loaded: still there, and it still verifies.
    let mut loaded = reload(&s);
    loaded.verify(&fx.pins).unwrap();
    assert_eq!(passage(&loaded), Some("Be still."));

    // The next list came without one: none.
    let v2 = fx.next_list(Some(&v1), &["a.com"], &[], 24 * 3600);
    fx.accept(&mut s, &at("b", SEC, T0), &v2).unwrap();
    assert_eq!(s.screen(), None);

    // And the one after with other words: those.
    let v3 = fx.next_with_screen(Some(&v2), &["a.com"], 24 * 3600, "Watch and pray.");
    fx.accept(&mut s, &at("b", 2 * SEC, T0), &v3).unwrap();
    assert_eq!(passage(&s), Some("Watch and pray."));
}

/// A refused list changes nothing, its screen included.
#[test]
fn a_refused_list_leaves_the_screen_alone() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let v1 = fx.next_with_screen(None, &["a.com"], 3600, "First words.");
    let v2 = fx.next_with_screen(Some(&v1), &["a.com"], 3600, "Second words.");
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    fx.accept(&mut s, &at("b", SEC, T0), &v2).unwrap();
    assert_eq!(passage(&s), Some("Second words."));
    // A rollback carrying its own (valid, member-signed) screen.
    assert!(fx.accept(&mut s, &at("b", 2 * SEC, T0), &v1).is_err());
    assert_eq!(passage(&s), Some("Second words."));
    // A fork with a screen.
    let other_v2 = fx.next_list(Some(&v1), &[], &[], 3600);
    let fork = fx.next_with_screen(Some(&other_v2), &[], 3600, "Forked words.");
    let mut fork_at_3 = fork.clone();
    fork_at_3.version = 3;
    assert!(fx.accept(&mut s, &at("b", 3 * SEC, T0), &fork).is_err());
    assert!(fx
        .accept(&mut s, &at("b", 4 * SEC, T0), &fork_at_3)
        .is_err());
    assert_eq!(passage(&s), Some("Second words."));
    // A list signed by another key, with a screen signed by the member.
    let body = fx.body(3, v2.hash, &[], &[], 3600);
    let forged = seal_block_list_with_screen(
        &SigningKey::generate().endorse(body.clone()),
        Some(&fx.screen_by(&fx.member, &body, "Forged.", ART_NONE)),
        &[Recipient {
            user_id: device_recipient(&fx.pins.device_id),
            pubkey: fx.inbox.public(),
        }],
    )
    .unwrap();
    assert_eq!(
        fx.accept(&mut s, &at("b", 5 * SEC, T0), &forged)
            .unwrap_err(),
        BlockListRefusal::BadSignature
    );
    assert_eq!(passage(&s), Some("Second words."));
}

/// A screen that isn't the member's is no screen, and the list is taken
/// all the same.
#[test]
fn a_screen_signed_by_another_key_is_none_and_the_list_still_applies() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let body = fx.body(1, Hash32::ZERO, &["a.com"], &[], 3600);
    let screen = fx.screen_by(
        &SigningKey::generate(),
        &body,
        "Not theirs.",
        ART_ENGRAVINGS,
    );
    let v1 = fx.seal_with(body, &screen);
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    assert_eq!(s.checkpoint(), Some(v1.reference()));
    assert_eq!(sites(&s), vec!["a.com"]);
    assert_eq!(s.screen(), None);
}

/// A screen with nothing to show (no words, and no picture this build
/// knows) reads as none.
#[test]
fn an_empty_screen_reads_as_none() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let body = fx.body(1, Hash32::ZERO, &[], &[], 3600);
    let empty = fx.screen_by(&fx.member, &body, "", ART_NONE);
    fx.accept(&mut s, &at("b", 0, T0), &fx.seal_with(body, &empty))
        .unwrap();
    assert_eq!(s.screen(), None);
    // A set from a newer web app and no words: nothing this build can show.
    let body = fx.body(2, s.checkpoint().unwrap().hash, &[], &[], 3600);
    let future = fx.screen_by(&fx.member, &body, "", "watercolours");
    fx.accept(&mut s, &at("b", SEC, T0), &fx.seal_with(body, &future))
        .unwrap();
    assert_eq!(s.screen(), None);
    // Art alone is something to show.
    let body = fx.body(3, s.checkpoint().unwrap().hash, &[], &[], 3600);
    let art = fx.screen_by(&fx.member, &body, "", ART_ENGRAVINGS);
    fx.accept(&mut s, &at("b", 2 * SEC, T0), &fx.seal_with(body, &art))
        .unwrap();
    assert_eq!(s.screen().map(|w| w.art.as_str()), Some(ART_ENGRAVINGS));
}

/// Changing only the words is a new list version with the same contents
/// (PROTOCOL.md §12.6). It must do exactly what a re-issue with the same
/// contents does today, which is nothing: no event, nothing tightened or
/// loosened, and a waiting unblock keeps its request time, its wait so far
/// and its time to apply.
#[test]
fn a_list_that_changes_only_the_screen_changes_nothing_else() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let v1 = fx.next_with_screen(None, &["a.com", "b.com"], 24 * 3600, "First words.");
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    // Unblock b.com: it waits a day.
    let v2 = fx.next_with_screen(Some(&v1), &["a.com"], 24 * 3600, "First words.");
    fx.accept(&mut s, &heard(at("b", MIN, T0), T0), &v2)
        .unwrap();
    // Six hours of waiting, and the events half sent: one claimed.
    fx.tick(&mut s, &at("b", MIN + 6 * HOUR, T0 + ms(6 * HOUR)));
    let claimed: BTreeSet<String> = s
        .claim_events(T0 + ms(6 * HOUR))
        .into_iter()
        .take(1)
        .map(|e| e.id)
        .collect();
    s.complete(&claimed);
    let before = s.clone();
    assert_eq!(before.waiting(T0 + ms(6 * HOUR))[0].remaining_ms, 18 * HOUR);
    let wall = T0 + ms(6 * HOUR + MIN);

    // Version 3: the same contents, other words.
    let v3 = fx.next_with_screen(Some(&v2), &["a.com"], 24 * 3600, "Other words.");
    // The same contents re-issued without a screen, on a copy of the
    // device: what such a list does today.
    let plain = fx.next_list(Some(&v2), &["a.com"], &[], 24 * 3600);
    let mut today = s.clone();
    let obs = at("b", 2 * MIN + 6 * HOUR, wall);
    let r_plain = fx.accept(&mut today, &obs, &plain).unwrap();
    let r = fx.accept(&mut s, &obs, &v3).unwrap();
    assert_eq!(passage(&s), Some("Other words."));
    assert_eq!(today.screen(), None);

    // It did what the plain re-issue does, and that is nothing.
    let (
        Accepted::Advanced { result, .. },
        Accepted::Advanced {
            result: plain_r, ..
        },
    ) = (&r, &r_plain)
    else {
        panic!("both advance: {r:?} {r_plain:?}");
    };
    assert_eq!(result, plain_r);
    assert!(result.is_empty(), "{result:?}");
    assert_eq!(s.pending(), today.pending());
    assert_eq!(s.choices(), today.choices());
    // Nothing new to send; the waiting unblock is the same one, asked for at
    // the same time, with the same wait behind it.
    assert_eq!(s.pending().events, before.pending().events);
    assert_eq!(s.pending().items.len(), 1);
    let (now_item, then_item) = (&s.pending().items[0], &before.pending().items[0]);
    assert_eq!(now_item.id, then_item.id);
    assert_eq!(now_item.requested_at_ms, then_item.requested_at_ms);
    assert_eq!(now_item.delay_secs, then_item.delay_secs);
    assert_eq!(now_item.changes, then_item.changes);
    assert_eq!(s.choices(), before.choices());
    assert_eq!(s.waiting(wall)[0].remaining_ms, 18 * HOUR - MIN);

    // It applies when it would have, not a minute sooner or later.
    assert!(!fx.tick(&mut s, &at("b", MIN + 24 * HOUR - SEC, wall)));
    assert_eq!(sites(&s), vec!["a.com", "b.com"]);
    assert!(fx.tick(&mut s, &at("b", MIN + 24 * HOUR, wall)));
    assert_eq!(sites(&s), vec!["a.com"]);
    assert_eq!(passage(&s), Some("Other words."));
}

/// The saved file is never trusted for a screen: one that was edited, moved
/// from another list or can't be read is dropped at load, and the list,
/// the waiting unblocks and their waits are kept.
#[test]
fn a_stored_screen_that_does_not_verify_is_dropped_at_load() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let v1 = fx.next_with_screen(None, &["a.com", "b.com"], 24 * 3600, "Be still.");
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    let v2 = fx.next_with_screen(Some(&v1), &["a.com"], 24 * 3600, "Be still.");
    fx.accept(&mut s, &at("b", SEC, T0), &v2).unwrap();
    let good = serde_json::to_value(&s).unwrap();

    let load = |v: serde_json::Value| -> BlockState {
        let mut l: BlockState = serde_json::from_value(v).unwrap();
        l.verify(&fx.pins).unwrap();
        l
    };
    let kept = |l: &BlockState| {
        assert_eq!(l.checkpoint(), s.checkpoint());
        assert_eq!(l.pending(), s.pending());
        assert_eq!(l.choices(), s.choices());
    };

    // Edited words.
    let mut v = good.clone();
    v["screen"]["passage"] = "Words the member never chose.".into();
    let l = load(v);
    assert_eq!(l.screen(), None);
    kept(&l);

    // The screen of version 1 beside list 2: signed by the member, but not
    // for this list.
    let mut v = good.clone();
    v["screen"] = serde_json::to_value(fx.screen_by(
        &fx.member,
        &fx.body(1, Hash32::ZERO, &["a.com", "b.com"], &[], 24 * 3600),
        "Be still.",
        ART_ENGRAVINGS,
    ))
    .unwrap();
    let l = load(v);
    assert_eq!(l.screen(), None);
    kept(&l);

    // Not a screen at all: the state still loads.
    let mut v = good.clone();
    v["screen"] = 42.into();
    let l = load(v);
    assert_eq!(l.screen(), None);
    kept(&l);

    // A screen with no list.
    let mut v = serde_json::to_value(BlockState::new()).unwrap();
    v["screen"] = good["screen"].clone();
    assert_eq!(load(v).screen(), None);

    // Untouched: kept.
    let l = load(good);
    assert_eq!(passage(&l), Some("Be still."));
}

/// The saved state keeps format 1: a file from a build before screens
/// loads, and members a build doesn't know are ignored, so a build before
/// screens reads a file with one (and drops it when it next saves).
#[test]
fn old_and_new_saved_states_read_both_ways() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let v1 = fx.next_with_screen(None, &["a.com"], 24 * 3600, "Be still.");
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    let new = serde_json::to_value(&s).unwrap();
    assert_eq!(new["version"], 1);
    assert!(new.get("screen").is_some());

    // A file written before screens: no `screen` member.
    let mut old = new.clone();
    old.as_object_mut().unwrap().remove("screen");
    let mut l: BlockState = serde_json::from_value(old).unwrap();
    l.verify(&fx.pins).unwrap();
    assert_eq!(l.checkpoint(), s.checkpoint());
    assert_eq!(l.screen(), None);

    // What a build before screens reads: its own fields, the same rule for
    // members it doesn't know (serde's default, which `RawBlockState`
    // keeps: it doesn't deny unknown fields).
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct BeforeScreens {
        version: u32,
        clock: DelayClock,
        pending: PendingState,
        choices: Choices,
        #[serde(default)]
        list: Option<Signed<BlockList>>,
    }
    let before: BeforeScreens = serde_json::from_value(new.clone()).unwrap();
    assert_eq!(before.list.unwrap().body.reference(), v1.reference());
    // And this build ignores a member it doesn't know in turn.
    let mut later = new;
    later["something_later"] = serde_json::json!({"x": 1});
    let l: BlockState = serde_json::from_value(later).unwrap();
    assert_eq!(passage(&l), Some("Be still."));
}

/// The very same list served again gives its screen to a state that has
/// none (one saved by a build before screens), and changes nothing else.
#[test]
fn the_same_list_again_gives_its_screen_to_a_state_without_one() {
    let mut fx = Fx::new();
    let mut s = BlockState::new();
    let v1 = fx.next_with_screen(None, &["a.com"], 24 * 3600, "Be still.");
    fx.accept(&mut s, &at("b", 0, T0), &v1).unwrap();
    let mut v = serde_json::to_value(&s).unwrap();
    v.as_object_mut().unwrap().remove("screen");
    let mut s: BlockState = serde_json::from_value(v).unwrap();
    let before = s.clone();
    assert_eq!(
        fx.accept(&mut s, &at("b", SEC, T0), &v1).unwrap(),
        Accepted::Unchanged
    );
    assert_eq!(passage(&s), Some("Be still."));
    assert_eq!(s.pending(), before.pending());
    assert_eq!(s.choices(), before.choices());
}
