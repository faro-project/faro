//! The FaroKit cases (`apps/ios/FaroKit/Tests/FaroKitTests/ChoicesTests.swift`)
//! one for one, in the same order and under the same names, so the iPhone
//! can move onto this module (#323) knowing it behaves the same. Then the
//! block list's cases (BLOCKING.md §5, §7) and property tests for the clock
//! and cancelling.

use super::*;
use proptest::prelude::*;

const HOUR: i64 = 3600 * 1000;
const T0: i64 = 1_800_000_000_000;
const NONE: [&str; 0] = [];

/// Ids `id1`, `id2`, … as FaroKit's tests make them.
fn ids() -> impl FnMut() -> String {
    let mut n = 0;
    move || {
        n += 1;
        format!("id{n}")
    }
}

fn kinds(p: &PendingState) -> Vec<RequestKind> {
    p.events.iter().map(|e| e.kind).collect()
}

fn names<'a>(c: &'a Choices, key: &str) -> Vec<&'a str> {
    c.set(key).iter().map(String::as_str).collect()
}

fn keys(changes: &[Change]) -> BTreeSet<&str> {
    changes.iter().map(|c| c.key.as_str()).collect()
}

// The iPhone's settings (`FaroSettings`, `IosSettingKey`) as a schema.

const CAT: &str = "ios.category.";
const SITE: &str = "ios.site";
const APPS: &str = "ios.apps";
const APP_CATS: &str = "ios.app_categories";
const WEB_DOMAINS: &str = "ios.web_domains";
const WEB_DOMAIN_CATS: &str = "ios.web_domain_categories";
const EXPLICIT: &str = "ios.explicit_media";
const REMOVAL: &str = "ios.app_removal_protection";
const AUTO_TIME: &str = "ios.automatic_time";
const RATING: &str = "ios.app_rating";
const DELAY: &str = "ios.delay_hours";
/// `allowedDomains`: kept, but no rule names it.
const IOS_ALLOWED: &str = "ios.allowed";

fn ios_schema() -> Schema {
    use Direction::Tighten;
    Schema::new(
        DELAY,
        vec![
            Rule::flags(CAT, Tighten, "blocked", "allowed"),
            Rule::names(SITE, Tighten),
            Rule::count(APPS, Tighten),
            Rule::count(APP_CATS, Tighten),
            Rule::count(WEB_DOMAINS, Tighten),
            Rule::count(WEB_DOMAIN_CATS, Tighten),
            Rule::toggle(EXPLICIT),
            Rule::toggle(REMOVAL),
            Rule::toggle(AUTO_TIME),
            Rule::limit(RATING),
        ],
    )
}

/// `FaroSettings.default`: the three protections on, a 24-hour delay.
fn ios_default() -> Choices {
    Choices::new(24)
        .with_toggle(EXPLICIT, true)
        .with_toggle(REMOVAL, true)
        .with_toggle(AUTO_TIME, true)
}

/// `FaroSettings.loosenDelayHours` is a Swift `Int`: below 0 reads as 0.
fn hours(h: i64) -> u32 {
    u32::try_from(h.max(0)).unwrap_or(u32::MAX)
}

/// `FaroSettings.effectiveRating`: a number rounds up to the next rating,
/// and 1000 ("all") is no limit.
fn rating(r: Option<i64>) -> Option<u32> {
    let r = r?;
    let valid = [0, 4, 9, 12, 17, 1000].into_iter().find(|v| *v >= r)?;
    (valid < 1000).then_some(valid as u32)
}

/// `FaroSettings(blockedCategories: ["gambling"], loosenDelayHours: delay)`.
fn base(delay: i64) -> Choices {
    Choices {
        delay_hours: hours(delay),
        ..ios_default().with_set(CAT, ["gambling"])
    }
}

fn submit(
    p: &mut PendingState,
    draft: &Choices,
    s: &mut Choices,
    now: i64,
    id: &mut impl FnMut() -> String,
) -> SubmitResult {
    p.submit(&ios_schema(), Basis::InForce, draft, s, now, id)
}

// MARK: Which way a change goes

#[test]
fn blocking_more_is_tightening() {
    let new = Choices {
        delay_hours: 48,
        ..ios_default()
            .with_set(CAT, ["gambling"])
            .with_set(SITE, ["a.example"])
            .with_set(APPS, ["t1", "t2"])
            .with_limit(RATING, rating(Some(12)))
    };
    let d = Diff::between(&ios_schema(), &ios_default(), &new);
    assert!(d.loosening.is_empty());
    assert_eq!(
        keys(&d.tightening),
        BTreeSet::from(["ios.category.gambling", SITE, APPS, RATING, DELAY])
    );
    let apps = d.tightening.iter().find(|c| c.key == APPS).unwrap();
    assert_eq!(apps.old.as_deref(), Some("0"));
    assert_eq!(apps.new.as_deref(), Some("2"));
}

#[test]
fn blocking_less_is_loosening() {
    let old = ios_default()
        .with_set(CAT, ["gambling"])
        .with_set(SITE, ["a.example"])
        .with_set(APPS, ["t1", "t2"])
        .with_limit(RATING, rating(Some(12)));
    let new = Choices {
        delay_hours: 0,
        ..ios_default()
            .with_set(APPS, ["t1"])
            .with_toggle(EXPLICIT, false)
    };
    let d = Diff::between(&ios_schema(), &old, &new);
    assert!(d.tightening.is_empty());
    assert_eq!(
        keys(&d.loosening),
        BTreeSet::from(["ios.category.gambling", SITE, APPS, RATING, EXPLICIT, DELAY])
    );
    let site = d.loosening.iter().find(|c| c.key == SITE).unwrap();
    assert_eq!(site.old.as_deref(), Some("a.example"));
    assert_eq!(site.new, None);
    let r = d.loosening.iter().find(|c| c.key == RATING).unwrap();
    assert_eq!(r.old.as_deref(), Some("12"));
    assert_eq!(r.new.as_deref(), Some("off"));
}

#[test]
fn rating_directions() {
    let dir = |a: Option<i64>, b: Option<i64>| {
        let d = Diff::between(
            &ios_schema(),
            &Choices::new(24).with_limit(RATING, rating(a)),
            &Choices::new(24).with_limit(RATING, rating(b)),
        );
        if !d.tightening.is_empty() {
            "tighten"
        } else if !d.loosening.is_empty() {
            "loosen"
        } else {
            "same"
        }
    };
    assert_eq!(dir(None, Some(17)), "tighten");
    assert_eq!(dir(Some(17), Some(12)), "tighten");
    assert_eq!(dir(Some(12), Some(17)), "loosen");
    assert_eq!(dir(Some(4), None), "loosen");
    // "All" (1000) and off are the same thing.
    assert_eq!(dir(None, Some(1000)), "same");
    // A number between ratings rounds up, as the plan does.
    assert_eq!(dir(Some(10), Some(12)), "same");
}

#[test]
fn shortening_the_delay_is_a_loosening() {
    let s = ios_schema();
    let d = Diff::between(&s, &base(24), &base(12));
    let k: Vec<&str> = d.loosening.iter().map(|c| c.key.as_str()).collect();
    assert_eq!(k, vec![DELAY]);
    assert_eq!(d.loosening[0].old.as_deref(), Some("24"));
    assert_eq!(d.loosening[0].new.as_deref(), Some("12"));
    assert!(Diff::between(&s, &base(24), &base(72)).loosening.is_empty());
    // Out of range values are held to 0...72.
    assert!(Diff::between(&s, &base(72), &base(500)).is_empty());
    assert_eq!(base(-3).delay_secs(), 0);
    assert_eq!(base(500).delay_secs(), 72 * 3600);
}

#[test]
fn swapping_an_app_is_both_and_the_counts_chain() {
    let old = ios_default().with_set(APPS, ["a", "b"]);
    let new = ios_default().with_set(APPS, ["a", "c"]);
    let d = Diff::between(&ios_schema(), &old, &new);
    let pairs = |v: &[Change]| -> Vec<[Option<String>; 2]> {
        v.iter().map(|c| [c.old.clone(), c.new.clone()]).collect()
    };
    let s = |x: &str| Some(x.to_string());
    assert_eq!(pairs(&d.tightening), vec![[s("2"), s("3")]]);
    assert_eq!(pairs(&d.loosening), vec![[s("3"), s("2")]]);
}

#[test]
fn nothing_changed_is_empty() {
    assert!(Diff::between(&ios_schema(), &base(24), &base(24)).is_empty());
    // The generation and the allow list aren't choices.
    let mut b = base(24).with_set(IOS_ALLOWED, ["x.example"]);
    b.generation = 9;
    assert!(Diff::between(&ios_schema(), &base(24), &b).is_empty());
}

#[test]
fn chunks_stay_within_what_an_event_carries() {
    let new = ios_default().with_set(SITE, (0..70).map(|i| format!("site{i}.example")));
    let d = Diff::between(&ios_schema(), &ios_default(), &new);
    let sizes: Vec<usize> = chunks(&d.tightening).map(<[Change]>::len).collect();
    assert_eq!(sizes, vec![32, 32, 6]);
}

#[test]
fn every_key_fits_the_core_limits() {
    // faro-mobile: keys of 1-64 of [A-Za-z0-9_.-], values at most 512 bytes.
    let new = ios_default()
        .with_set(CAT, ["gambling", "violence", "proxy_vpn"])
        .with_set(SITE, ["a.example"])
        .with_set(APPS, ["x"])
        .with_set(APP_CATS, ["x"])
        .with_set(WEB_DOMAINS, ["x"])
        .with_set(WEB_DOMAIN_CATS, ["x"]);
    for c in Diff::between(&ios_schema(), &ios_default(), &new).tightening {
        assert!(c.key.len() <= 64);
        assert!(c
            .key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)));
        assert!(c.key.starts_with("ios."));
    }
}

// MARK: Submitting

#[test]
fn tightening_applies_at_once_and_is_one_event() {
    let mut id = ids();
    let mut s = ios_default();
    let mut p = PendingState::new();
    let draft = s.clone().with_set(CAT, ["gambling"]);
    let r = submit(&mut p, &draft, &mut s, T0, &mut id);
    assert_eq!(names(&s, CAT), vec!["gambling"]);
    assert_eq!(s.generation, 1);
    assert!(p.items.is_empty());
    assert_eq!(r.applied_now.len(), 1);
    assert_eq!(kinds(&p), vec![RequestKind::Tightened]);
    assert_eq!(p.events[0].takes_effect_at_ms, None);
}

#[test]
fn loosening_waits_for_the_delay() {
    let mut id = ids();
    let mut s = base(24);
    let mut p = PendingState::new();
    let draft = s.clone().with_set(CAT, NONE);
    let r = submit(&mut p, &draft, &mut s, T0, &mut id);
    // Nothing changed yet, and the request is on the way out.
    assert_eq!(names(&s, CAT), vec!["gambling"]);
    assert_eq!(s.generation, 0);
    assert_eq!(r.waiting.len(), 1);
    assert_eq!(p.items[0].takes_effect_at_ms, T0 + 24 * HOUR);
    assert_eq!(p.items[0].delay_secs, 86_400);
    let e = &p.events[0];
    assert_eq!(e.kind, RequestKind::LoosenRequested);
    assert_eq!(e.requested_at_ms, Some(T0));
    assert_eq!(e.takes_effect_at_ms, Some(T0 + 24 * HOUR));
    assert_eq!(e.delay_secs, Some(86_400));
    assert_eq!(e.changes[0].key, "ios.category.gambling");
    assert_eq!(e.changes[0].old.as_deref(), Some("blocked"));
    assert_eq!(e.changes[0].new.as_deref(), Some("allowed"));
}

#[test]
fn mixed_save_tightens_now_and_waits_on_the_rest() {
    let mut id = ids();
    let mut s = base(24);
    let mut p = PendingState::new();
    let draft = s
        .clone()
        .with_set(CAT, NONE)
        .with_set(SITE, ["new.example"]);
    submit(&mut p, &draft, &mut s, T0, &mut id);
    assert_eq!(names(&s, SITE), vec!["new.example"]);
    assert_eq!(names(&s, CAT), vec!["gambling"]);
    assert_eq!(
        kinds(&p),
        vec![RequestKind::Tightened, RequestKind::LoosenRequested]
    );
}

#[test]
fn zero_delay_loosens_at_once_but_stays_loud() {
    let mut id = ids();
    let mut s = base(0);
    let mut p = PendingState::new();
    let draft = s.clone().with_set(CAT, NONE);
    let r = submit(&mut p, &draft, &mut s, T0, &mut id);
    assert!(names(&s, CAT).is_empty());
    assert_eq!(r.loosened_now.len(), 1);
    assert!(p.items.is_empty());
    assert_eq!(kinds(&p), vec![RequestKind::LoosenApplied]);
    assert_eq!(p.events[0].requested_at_ms, Some(T0));
    assert_eq!(p.events[0].takes_effect_at_ms, Some(T0));
    assert_eq!(p.events[0].delay_secs, Some(0));
}

#[test]
fn shortening_the_delay_waits_out_the_old_delay() {
    let mut id = ids();
    let mut s = base(24);
    let mut p = PendingState::new();
    let draft = Choices {
        delay_hours: 0,
        ..s.clone()
    };
    submit(&mut p, &draft, &mut s, T0, &mut id);
    assert_eq!(s.delay_hours(), 24);
    assert_eq!(p.items[0].takes_effect_at_ms, T0 + 24 * HOUR);
    // Until it applies, a loosening still waits the full day.
    let draft2 = s.clone().with_set(CAT, NONE);
    submit(&mut p, &draft2, &mut s, T0 + HOUR, &mut id);
    assert_eq!(p.items.last().unwrap().takes_effect_at_ms, T0 + 25 * HOUR);
    p.apply_due(&mut s, T0 + 24 * HOUR, &mut id);
    assert_eq!(s.delay_hours(), 0);
}

#[test]
fn asking_again_for_the_same_loosening_does_nothing() {
    let mut id = ids();
    let mut s = base(24);
    let mut p = PendingState::new();
    let draft = s.clone().with_set(CAT, NONE);
    submit(&mut p, &draft, &mut s, T0, &mut id);
    let r = submit(&mut p, &draft, &mut s, T0 + HOUR, &mut id);
    assert!(r.is_empty());
    assert_eq!(p.items.len(), 1);
    assert_eq!(p.items[0].takes_effect_at_ms, T0 + 24 * HOUR);
    assert_eq!(p.events.len(), 1);
}

#[test]
fn changing_the_same_setting_again_drops_the_waiting_one() {
    let mut id = ids();
    let mut s = Choices::new(24).with_limit(RATING, rating(Some(12)));
    let mut p = PendingState::new();
    let draft = s.clone().with_limit(RATING, None);
    submit(&mut p, &draft, &mut s, T0, &mut id);
    // The member thinks again and tightens it further instead.
    let draft2 = s.clone().with_limit(RATING, rating(Some(9)));
    let r = submit(&mut p, &draft2, &mut s, T0 + HOUR, &mut id);
    assert_eq!(r.superseded.len(), 1);
    assert!(p.items.is_empty());
    assert_eq!(s.limit(RATING), Some(9));
    assert_eq!(
        kinds(&p),
        vec![
            RequestKind::LoosenRequested,
            RequestKind::LoosenCancelled,
            RequestKind::Tightened
        ]
    );
    // Later, nothing is left to apply.
    assert!(!p.apply_due(&mut s, T0 + 48 * HOUR, &mut id));
    assert_eq!(s.limit(RATING), Some(9));
}

#[test]
fn another_site_does_not_drop_the_waiting_one() {
    let mut id = ids();
    let mut s = Choices::new(24).with_set(SITE, ["a.example", "b.example"]);
    let mut p = PendingState::new();
    let draft = s.clone().with_set(SITE, ["b.example"]);
    submit(&mut p, &draft, &mut s, T0, &mut id);
    let draft2 = s
        .clone()
        .with_set(SITE, ["a.example", "b.example", "c.example"]);
    submit(&mut p, &draft2, &mut s, T0 + HOUR, &mut id);
    assert_eq!(p.items.len(), 1, "removing a.example still waits");
    assert_eq!(names(&s, SITE), vec!["a.example", "b.example", "c.example"]);
}

// MARK: The clock

fn waiting_gambling(id: &mut impl FnMut() -> String) -> (Choices, PendingState) {
    let mut s = base(24);
    let mut p = PendingState::new();
    let draft = s.clone().with_set(CAT, NONE);
    submit(&mut p, &draft, &mut s, T0, id);
    (s, p)
}

#[test]
fn applies_at_exactly_the_time_not_before() {
    let mut id = ids();
    let (mut s, mut p) = waiting_gambling(&mut id);
    assert!(!p.apply_due(&mut s, T0 + 24 * HOUR - 1, &mut id));
    assert_eq!(names(&s, CAT), vec!["gambling"]);
    assert!(p.apply_due(&mut s, T0 + 24 * HOUR, &mut id));
    assert!(names(&s, CAT).is_empty());
    assert_eq!(s.generation, 1);
    assert!(p.items.is_empty());
    let applied = p.events.last().unwrap();
    assert_eq!(applied.kind, RequestKind::LoosenApplied);
    assert_eq!(applied.requested_at_ms, Some(T0));
    assert_eq!(applied.takes_effect_at_ms, Some(T0 + 24 * HOUR));
}

#[test]
fn a_clock_set_back_keeps_it_waiting() {
    let mut id = ids();
    let (mut s, mut p) = waiting_gambling(&mut id);
    assert!(!p.apply_due(&mut s, T0 - 5 * HOUR, &mut id));
    assert!(!p.apply_due(&mut s, 0, &mut id));
    assert!(!p.apply_due(&mut s, -1, &mut id));
    assert_eq!(p.items.len(), 1);
    // Back to the real time, it still applies at its time.
    assert!(p.apply_due(&mut s, T0 + 24 * HOUR, &mut id));
}

#[test]
fn applies_when_the_clock_is_long_past() {
    // A phone that was off for a week.
    let mut id = ids();
    let (mut s, mut p) = waiting_gambling(&mut id);
    assert!(p.apply_due(&mut s, T0 + 7 * 24 * HOUR, &mut id));
    assert!(names(&s, CAT).is_empty());
}

#[test]
fn applying_twice_is_harmless_and_sends_one_event() {
    let mut id = ids();
    let (mut s, mut p) = waiting_gambling(&mut id);
    assert!(p.apply_due(&mut s, T0 + 25 * HOUR, &mut id));
    assert!(!p.apply_due(&mut s, T0 + 26 * HOUR, &mut id));
    let applied = p
        .events
        .iter()
        .filter(|e| e.kind == RequestKind::LoosenApplied)
        .count();
    assert_eq!(applied, 1);
    assert_eq!(s.generation, 1);
}

#[test]
fn several_due_together_apply_in_order() {
    let mut id = ids();
    let mut s = Choices::new(24)
        .with_set(SITE, ["a.example", "b.example"])
        .with_limit(RATING, rating(Some(9)));
    let mut p = PendingState::new();
    let d1 = s.clone().with_set(SITE, ["b.example"]);
    submit(&mut p, &d1, &mut s, T0, &mut id);
    let d2 = s.clone().with_limit(RATING, None);
    submit(&mut p, &d2, &mut s, T0 + HOUR, &mut id);
    assert!(p.apply_due(&mut s, T0 + 30 * HOUR, &mut id));
    assert_eq!(names(&s, SITE), vec!["b.example"]);
    assert_eq!(s.limit(RATING), None);
    let order: Vec<&str> = p
        .events
        .iter()
        .filter(|e| e.kind == RequestKind::LoosenApplied)
        .map(|e| e.changes[0].key.as_str())
        .collect();
    assert_eq!(order, vec![SITE, RATING]);
    assert_eq!(s.generation, 1, "one save, however many were due");
}

#[test]
fn a_pending_loosening_applies_to_what_the_settings_are_by_then() {
    let mut id = ids();
    let mut s = Choices::new(24).with_set(SITE, ["a.example"]);
    let mut p = PendingState::new();
    let d1 = s.clone().with_set(SITE, NONE);
    submit(&mut p, &d1, &mut s, T0, &mut id);
    // Meanwhile the member blocks gambling.
    let d2 = s.clone().with_set(CAT, ["gambling"]);
    submit(&mut p, &d2, &mut s, T0 + HOUR, &mut id);
    assert!(p.apply_due(&mut s, T0 + 24 * HOUR, &mut id));
    assert!(names(&s, SITE).is_empty());
    assert_eq!(names(&s, CAT), vec!["gambling"], "later choices survive");
}

// MARK: Cancelling

#[test]
fn cancel_before_its_time_keeps_the_setting() {
    let mut id = ids();
    let (mut s, mut p) = waiting_gambling(&mut id);
    let pid = p.items[0].id.clone();
    assert_eq!(
        p.cancel(&pid, &mut s, T0 + HOUR, &mut id),
        CancelResult::Cancelled
    );
    assert!(p.items.is_empty());
    let e = p.events.last().unwrap();
    assert_eq!(e.kind, RequestKind::LoosenCancelled);
    assert_eq!(e.cancelled_at_ms, Some(T0 + HOUR));
    assert_eq!(e.requested_at_ms, Some(T0));
    assert_eq!(e.takes_effect_at_ms, Some(T0 + 24 * HOUR));
    assert!(!p.apply_due(&mut s, T0 + 48 * HOUR, &mut id));
    assert_eq!(names(&s, CAT), vec!["gambling"]);
}

#[test]
fn cancel_at_exactly_its_time_is_too_late() {
    let mut id = ids();
    let (mut s, mut p) = waiting_gambling(&mut id);
    let pid = p.items[0].id.clone();
    assert_eq!(
        p.cancel(&pid, &mut s, T0 + 24 * HOUR, &mut id),
        CancelResult::AlreadyApplied
    );
    assert!(names(&s, CAT).is_empty());
    assert_eq!(
        p.cancel(&pid, &mut s, T0 + 25 * HOUR, &mut id),
        CancelResult::NotFound
    );
}

#[test]
fn cancel_one_millisecond_before_still_works() {
    let mut id = ids();
    let (mut s, mut p) = waiting_gambling(&mut id);
    let pid = p.items[0].id.clone();
    assert_eq!(
        p.cancel(&pid, &mut s, T0 + 24 * HOUR - 1, &mut id),
        CancelResult::Cancelled
    );
}

#[test]
fn cancel_with_a_clock_set_back() {
    let mut id = ids();
    let (mut s, mut p) = waiting_gambling(&mut id);
    let pid = p.items[0].id.clone();
    assert_eq!(p.cancel(&pid, &mut s, 0, &mut id), CancelResult::Cancelled);
}

// MARK: Sending events

fn event_ids(e: &[EventRequest]) -> BTreeSet<String> {
    e.iter().map(|e| e.id.clone()).collect()
}

#[test]
fn claims_are_exclusive_until_the_lease_runs_out() {
    let mut id = ids();
    let (_, mut p) = waiting_gambling(&mut id);
    assert_eq!(p.claim_events(T0).len(), 1);
    // Another process looks while the first is sending.
    assert!(p.claim_events(T0 + 1000).is_empty());
    // It died: after the lease the event is up for grabs again.
    assert_eq!(p.claim_events(T0 + CLAIM_LEASE_MS).len(), 1);
    // A clock set back doesn't hide it forever either.
    assert_eq!(p.claim_events(T0 - 1).len(), 1);
}

#[test]
fn complete_and_release() {
    let mut id = ids();
    let (_, mut p) = waiting_gambling(&mut id);
    let e = p.claim_events(T0);
    p.release(&event_ids(&e));
    assert_eq!(p.claim_events(T0 + 1).len(), 1);
    p.complete(&event_ids(&e));
    assert!(p.events.is_empty());
    assert!(p.claim_events(T0 + 2).is_empty());
}

#[test]
fn state_round_trips_through_json() {
    let mut id = ids();
    let (s, mut p) = waiting_gambling(&mut id);
    p.claim_events(T0);
    let json = serde_json::to_string(&p).unwrap();
    assert_eq!(serde_json::from_str::<PendingState>(&json).unwrap(), p);
    let json = serde_json::to_string(&s).unwrap();
    assert_eq!(serde_json::from_str::<Choices>(&json).unwrap(), s);
}

// The parts of `ChoicesStoreTests` that are the state machine's. The
// store's file, lock and filter file are the platform's and stay there.

/// Each process loads the saved state, acts and saves it.
fn in_process<T>(
    saved: &mut (String, String),
    f: impl FnOnce(&mut Choices, &mut PendingState) -> T,
) -> T {
    let mut s: Choices = serde_json::from_str(&saved.0).unwrap();
    let mut p: PendingState = serde_json::from_str(&saved.1).unwrap();
    let out = f(&mut s, &mut p);
    *saved = (
        serde_json::to_string(&s).unwrap(),
        serde_json::to_string(&p).unwrap(),
    );
    out
}

fn saved(s: &Choices) -> (String, String) {
    (
        serde_json::to_string(s).unwrap(),
        serde_json::to_string(&PendingState::new()).unwrap(),
    )
}

#[test]
fn the_monitor_applies_and_the_app_sends_the_event() {
    let mut id = ids();
    let mut store = saved(&Choices::new(24).with_set(CAT, ["gambling"]));
    in_process(&mut store, |s, p| {
        submit(p, &Choices::new(24), s, T0, &mut id);
    });
    // The request goes out when the app has the core.
    let sent = in_process(&mut store, |_, p| p.claim_events(T0));
    assert_eq!(
        sent.iter().map(|e| e.kind).collect::<Vec<_>>(),
        vec![RequestKind::LoosenRequested]
    );
    in_process(&mut store, |_, p| p.complete(&event_ids(&sent)));

    // A day later the monitor, another process.
    assert!(!in_process(&mut store, |s, p| p.apply_due(
        s,
        T0 + 23 * HOUR,
        &mut id
    )));
    let applied = in_process(&mut store, |s, p| {
        p.apply_due(s, T0 + 24 * HOUR, &mut id).then(|| s.clone())
    });
    assert!(names(&applied.unwrap(), CAT).is_empty());

    // The tunnel (or the app) turns the request into the event.
    let events = in_process(&mut store, |_, p| p.claim_events(T0 + 25 * HOUR));
    assert_eq!(
        events.iter().map(|e| e.kind).collect::<Vec<_>>(),
        vec![RequestKind::LoosenApplied]
    );
    assert!(
        in_process(&mut store, |_, p| p.claim_events(T0 + 25 * HOUR)).is_empty(),
        "claimed, so the other one waits"
    );
    in_process(&mut store, |_, p| p.complete(&event_ids(&events)));
    assert!(in_process(&mut store, |_, p| p.events.is_empty()));
}

#[test]
fn cancel_through_the_store() {
    let mut id = ids();
    let mut store = saved(&Choices::new(24).with_set(CAT, ["gambling"]));
    in_process(&mut store, |s, p| {
        submit(p, &Choices::new(24), s, T0, &mut id);
    });
    let pid = in_process(&mut store, |_, p| p.items[0].id.clone());
    assert_eq!(
        in_process(&mut store, |s, p| p.cancel(&pid, s, T0 + HOUR, &mut id)),
        CancelResult::Cancelled
    );
    assert!(!in_process(&mut store, |s, p| p.apply_due(
        s,
        T0 + 48 * HOUR,
        &mut id
    )));
    assert_eq!(in_process(&mut store, |s, _| names(s, CAT).len()), 1);
}

#[test]
fn two_processes_never_apply_the_same_loosening_twice() {
    // The store's lock makes the calls one after another; this is what
    // each of them then does.
    let mut id = ids();
    let mut store = saved(&Choices::new(1).with_set(CAT, ["gambling"]));
    in_process(&mut store, |s, p| {
        submit(p, &Choices::new(1), s, T0, &mut id);
    });
    let applied = (0..8)
        .filter(|_| in_process(&mut store, |s, p| p.apply_due(s, T0 + 2 * HOUR, &mut id)))
        .count();
    assert_eq!(applied, 1);
    in_process(&mut store, |s, p| {
        let n = p
            .events
            .iter()
            .filter(|e| e.kind == RequestKind::LoosenApplied)
            .count();
        assert_eq!(n, 1);
        assert_eq!(s.generation, 1);
    });
}

#[test]
fn a_newer_pending_file_is_not_overwritten() {
    let err = serde_json::from_str::<PendingState>(r#"{"version":99,"items":[],"events":[]}"#)
        .unwrap_err();
    assert!(err.to_string().contains("newer"), "{err}");
    let ok: PendingState = serde_json::from_str(r#"{"version":1}"#).unwrap();
    assert_eq!(ok, PendingState::new());
}

// MARK: The block list (BLOCKING.md §5, §7)

const B_SITE: &str = "block.site";
const B_CAT: &str = "block.category.";
const B_ALLOWED: &str = "block.allowed";
const B_DELAY: &str = "block.delay_hours";

fn block_schema() -> Schema {
    Schema::new(
        B_DELAY,
        vec![
            Rule::names(B_SITE, Direction::Tighten),
            Rule::flags(B_CAT, Direction::Tighten, "blocked", "allowed"),
            Rule::names(B_ALLOWED, Direction::Loosen),
        ],
    )
}

fn list(sites: &[&str], cats: &[&str], allowed: &[&str], delay: u32) -> Choices {
    Choices::new(delay)
        .with_set(B_SITE, sites.iter().copied())
        .with_set(B_CAT, cats.iter().copied())
        .with_set(B_ALLOWED, allowed.iter().copied())
}

fn changes(v: &[Change]) -> Vec<(&str, Option<&str>, Option<&str>)> {
    v.iter()
        .map(|c| (c.key.as_str(), c.old.as_deref(), c.new.as_deref()))
        .collect()
}

#[test]
fn what_counts_as_loosening() {
    let schema = block_schema();
    let old = list(&["a.example"], &["gambling"], &["work.example"], 24);
    // Removing a site, turning a category off, adding an allowed site and
    // shortening the delay.
    let new = list(&[], &[], &["work.example", "news.example"], 12);
    let d = Diff::between(&schema, &old, &new);
    assert!(d.tightening.is_empty());
    assert_eq!(
        changes(&d.loosening),
        vec![
            (B_SITE, Some("a.example"), None),
            ("block.category.gambling", Some("blocked"), Some("allowed")),
            (B_ALLOWED, None, Some("news.example")),
            (B_DELAY, Some("24"), Some("12")),
        ]
    );
    // And the other way round, every one is a tightening.
    let d = Diff::between(&schema, &new, &old);
    assert!(d.loosening.is_empty());
    assert_eq!(
        changes(&d.tightening),
        vec![
            (B_SITE, None, Some("a.example")),
            ("block.category.gambling", Some("allowed"), Some("blocked")),
            (B_ALLOWED, Some("news.example"), None),
            (B_DELAY, Some("12"), Some("24")),
        ]
    );
}

#[test]
fn adding_an_allowed_site_waits() {
    let mut id = ids();
    let schema = block_schema();
    let mut s = list(&[], &["adult"], &[], 24);
    let mut p = PendingState::new();
    let draft = list(&[], &["adult"], &["work.example"], 24);
    let r = p.submit(&schema, Basis::Intended, &draft, &mut s, T0, &mut id);
    assert_eq!(r.waiting.len(), 1);
    assert!(s.set(B_ALLOWED).is_empty());
    assert_eq!(kinds(&p), vec![RequestKind::LoosenRequested]);
    assert!(p.apply_due(&mut s, T0 + 24 * HOUR, &mut id));
    assert_eq!(names(&s, B_ALLOWED), vec!["work.example"]);
    // Removing it again blocks more, at once.
    let draft = list(&[], &["adult"], &[], 24);
    p.submit(
        &schema,
        Basis::Intended,
        &draft,
        &mut s,
        T0 + 25 * HOUR,
        &mut id,
    );
    assert!(s.set(B_ALLOWED).is_empty());
    assert_eq!(p.events.last().unwrap().kind, RequestKind::Tightened);
}

#[test]
fn a_later_list_that_restores_a_site_cancels_its_unblock() {
    let mut id = ids();
    let schema = block_schema();
    let mut s = list(&["a.example", "b.example"], &[], &[], 24);
    let mut p = PendingState::new();
    // Version 4 unblocks a.example.
    let v4 = list(&["b.example"], &[], &[], 24);
    p.submit(&schema, Basis::Intended, &v4, &mut s, T0, &mut id);
    assert_eq!(p.items.len(), 1);
    // Version 5 changes something else: the unblock still waits.
    let v5 = list(&["b.example", "c.example"], &[], &[], 24);
    let r = p.submit(&schema, Basis::Intended, &v5, &mut s, T0 + HOUR, &mut id);
    assert!(r.superseded.is_empty());
    assert_eq!(p.items.len(), 1);
    assert_eq!(p.items[0].takes_effect_at_ms, T0 + 24 * HOUR);
    // Version 6 puts a.example back: cancelling is re-adding.
    let v6 = list(&["a.example", "b.example", "c.example"], &[], &[], 24);
    let r = p.submit(
        &schema,
        Basis::Intended,
        &v6,
        &mut s,
        T0 + 2 * HOUR,
        &mut id,
    );
    assert_eq!(
        changes(&r.superseded),
        vec![(B_SITE, Some("a.example"), None)]
    );
    assert!(p.items.is_empty());
    let e = p.events.last().unwrap();
    assert_eq!(e.kind, RequestKind::LoosenCancelled);
    assert_eq!(e.cancelled_at_ms, Some(T0 + 2 * HOUR));
    assert_eq!(e.requested_at_ms, Some(T0));
    assert_eq!(e.takes_effect_at_ms, Some(T0 + 24 * HOUR));
    assert_eq!(
        kinds(&p),
        vec![
            RequestKind::LoosenRequested,
            RequestKind::Tightened,
            RequestKind::LoosenCancelled
        ],
        "re-adding a site still blocked sends only the cancel"
    );
    assert!(!p.apply_due(&mut s, T0 + 48 * HOUR, &mut id));
    assert_eq!(
        names(&s, B_SITE),
        vec!["a.example", "b.example", "c.example"]
    );
}

#[test]
fn a_list_after_the_time_is_too_late_to_cancel() {
    let mut id = ids();
    let schema = block_schema();
    let mut s = list(&["a.example"], &[], &[], 24);
    let mut p = PendingState::new();
    p.submit(
        &schema,
        Basis::Intended,
        &list(&[], &[], &[], 24),
        &mut s,
        T0,
        &mut id,
    );
    let back = list(&["a.example"], &[], &[], 24);
    p.submit(
        &schema,
        Basis::Intended,
        &back,
        &mut s,
        T0 + 24 * HOUR,
        &mut id,
    );
    // It applied first, so putting it back is a new tightening.
    assert_eq!(
        kinds(&p),
        vec![
            RequestKind::LoosenRequested,
            RequestKind::LoosenApplied,
            RequestKind::Tightened
        ]
    );
    assert_eq!(names(&s, B_SITE), vec!["a.example"]);
}

#[test]
fn a_list_that_lengthens_the_delay_back_cancels_the_shortening() {
    let mut id = ids();
    let schema = block_schema();
    let mut s = list(&[], &[], &[], 24);
    let mut p = PendingState::new();
    p.submit(
        &schema,
        Basis::Intended,
        &list(&[], &[], &[], 0),
        &mut s,
        T0,
        &mut id,
    );
    // While the shortening waits, an unblock still waits the full day.
    p.submit(
        &schema,
        Basis::Intended,
        &list(&[], &[], &["x.example"], 0),
        &mut s,
        T0 + HOUR,
        &mut id,
    );
    assert_eq!(p.items.len(), 2);
    assert_eq!(p.items[1].takes_effect_at_ms, T0 + 25 * HOUR);
    // Asking for 24 hours again cancels the shortening, not the unblock.
    let r = p.submit(
        &schema,
        Basis::Intended,
        &list(&[], &[], &["x.example"], 24),
        &mut s,
        T0 + 2 * HOUR,
        &mut id,
    );
    assert_eq!(
        changes(&r.superseded),
        vec![(B_DELAY, Some("24"), Some("0"))]
    );
    assert_eq!(p.items.len(), 1);
    assert_eq!(s.delay_hours(), 24);
}

#[test]
fn bodies_carry_the_pending_fields_and_the_kind_says_which_is_urgent() {
    let mut id = ids();
    let schema = block_schema();
    let mut s = list(&["a.example"], &[], &[], 24);
    let mut p = PendingState::new();
    p.submit(
        &schema,
        Basis::Intended,
        &list(&["b.example"], &[], &[], 24),
        &mut s,
        T0,
        &mut id,
    );
    p.apply_due(&mut s, T0 + 24 * HOUR, &mut id);
    let urgency: Vec<(RequestKind, Urgency)> = p
        .events
        .iter()
        .map(|e| (e.kind, e.suggested_urgency()))
        .collect();
    assert_eq!(
        urgency,
        vec![
            (RequestKind::Tightened, Urgency::Normal),
            (RequestKind::LoosenRequested, Urgency::Urgent),
            (RequestKind::LoosenApplied, Urgency::Normal),
        ]
    );
    assert_eq!(
        p.events[0].body(),
        EventBody::settings_change(vec![SettingChange {
            key: B_SITE.into(),
            old: None,
            new: Some("b.example".into()),
        }])
    );
    assert_eq!(
        p.events[1].body(),
        EventBody::SettingsChange {
            changes: vec![SettingChange {
                key: B_SITE.into(),
                old: Some("a.example".into()),
                new: None,
            }],
            requested_at: Some(T0),
            takes_effect_at: Some(T0 + 24 * HOUR),
            cancelled_at: None,
            delay_secs: Some(86_400),
        }
    );
    // With no delay, the one event that asks and applies is the urgent one.
    let mut s = list(&["a.example"], &[], &[], 0);
    let mut p = PendingState::new();
    p.submit(
        &schema,
        Basis::Intended,
        &list(&[], &[], &[], 0),
        &mut s,
        T0,
        &mut id,
    );
    assert_eq!(kinds(&p), vec![RequestKind::LoosenApplied]);
    assert!(p.events[0].announces_request());
    assert_eq!(p.events[0].suggested_urgency(), Urgency::Urgent);
}

#[test]
fn ops_overlap_only_on_the_same_thing() {
    let add = |k: &str, n: &[&str]| Op::Add {
        key: k.into(),
        names: n.iter().map(|s| s.to_string()).collect(),
    };
    let remove = |k: &str, n: &[&str]| Op::Remove {
        key: k.into(),
        names: n.iter().map(|s| s.to_string()).collect(),
    };
    assert!(add(B_SITE, &["a"]).overlaps(&remove(B_SITE, &["a", "b"])));
    assert!(!add(B_SITE, &["a"]).overlaps(&remove(B_SITE, &["b"])));
    assert!(!add(B_SITE, &["a"]).overlaps(&add(B_ALLOWED, &["a"])));
    assert!(Op::Delay { hours: 1 }.overlaps(&Op::Delay { hours: 2 }));
    assert!(!Op::Delay { hours: 1 }.overlaps(&add(B_SITE, &["a"])));
    let t = |k: &str| Op::Toggle {
        key: k.into(),
        on: true,
    };
    assert!(t("x").overlaps(&t("x")) && !t("x").overlaps(&t("y")));
}

// MARK: Properties

const SITES: [&str; 4] = ["a.example", "b.example", "c.example", "d.example"];
const CATS: [&str; 2] = ["adult", "gambling"];
const ALLOWED: [&str; 2] = ["work.example", "news.example"];
const DELAYS: [u32; 4] = [0, 1, 24, 72];

fn pick<'a>(all: &[&'a str], mask: u8) -> Vec<&'a str> {
    all.iter()
        .enumerate()
        .filter(|(i, _)| mask & (1 << i) != 0)
        .map(|(_, s)| *s)
        .collect()
}

fn any_list() -> impl Strategy<Value = Choices> {
    (0u8..16, 0u8..4, 0u8..4, 0usize..4).prop_map(|(s, c, a, d)| {
        list(
            &pick(&SITES, s),
            &pick(&CATS, c),
            &pick(&ALLOWED, a),
            DELAYS[d],
        )
    })
}

/// A time near `T0`, the clock going back as often as forward, and now and
/// then a clock reset to the epoch.
fn any_time() -> impl Strategy<Value = i64> {
    prop_oneof![
        8 => (-48 * HOUR..200 * HOUR).prop_map(|d| T0 + d),
        1 => Just(0i64),
        1 => Just(-1i64),
    ]
}

#[derive(Debug, Clone)]
enum Step {
    Submit(bool, Choices),
    ApplyDue,
    Cancel(usize),
    Claim,
}

fn any_step() -> impl Strategy<Value = (Step, i64)> {
    let step = prop_oneof![
        4 => (any::<bool>(), any_list()).prop_map(|(i, c)| Step::Submit(i, c)),
        2 => Just(Step::ApplyDue),
        2 => (0usize..4).prop_map(Step::Cancel),
        1 => Just(Step::Claim),
    ];
    (step, any_time())
}

/// One waiting loosening's change, as its request announced it.
type Announced = (i64, i64, SettingChange);

fn announced(e: &EventRequest) -> impl Iterator<Item = Announced> + '_ {
    let at = (e.requested_at_ms.unwrap(), e.takes_effect_at_ms.unwrap());
    e.changes.iter().map(move |c| (at.0, at.1, c.clone()))
}

/// Every way `after` blocks less than `before` is in an applied event.
fn loosened_aloud(
    schema: &Schema,
    before: &Choices,
    after: &Choices,
    events: &[EventRequest],
) -> Result<(), TestCaseError> {
    for c in Diff::between(schema, before, after).loosening {
        let said = events.iter().any(|e| {
            e.kind == RequestKind::LoosenApplied && e.changes.contains(&c.setting_change())
        });
        prop_assert!(said, "{:?} loosened silently", c);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Whatever the steps and however the clock moves: nothing blocks less
    /// unless an applied event in the same step says so, at or after its
    /// time; nothing waits that is due; each request waits exactly the
    /// delay that was in force before it; every event fits; and every
    /// loosening asked for ends exactly once, applied or cancelled.
    #[test]
    fn the_clock_and_the_announcements(
        start in any_list(),
        steps in proptest::collection::vec(any_step(), 1..30),
    ) {
        let schema = block_schema();
        let mut id = ids();
        let mut s = start;
        let mut p = PendingState::new();
        let mut requested: Vec<Announced> = Vec::new();
        let mut ended: Vec<Announced> = Vec::new();
        for (step, now) in steps {
            let before = s.clone();
            let seen = p.events.len();
            // The delay in force once what is due has applied.
            let delay = {
                let (mut s2, mut p2) = (s.clone(), p.clone());
                p2.apply_due(&mut s2, now, &mut ids());
                s2.delay_secs()
            };
            let mut applied_due = true;
            match &step {
                Step::Submit(intended, draft) => {
                    let basis = if *intended { Basis::Intended } else { Basis::InForce };
                    // `submit` applies what is due first. Doing that here
                    // too (a no-op for `submit` then) checks the two parts
                    // apart: a due shortening of the delay followed by a
                    // longer delay asked for is two changes, not one.
                    p.apply_due(&mut s, now, &mut id);
                    loosened_aloud(&schema, &before, &s, &p.events[seen..])?;
                    let (mid, mid_seen) = (s.clone(), p.events.len());
                    p.submit(&schema, basis, draft, &mut s, now, &mut id);
                    loosened_aloud(&schema, &mid, &s, &p.events[mid_seen..])?;
                    if *intended {
                        // The list is what will be enforced once nothing waits.
                        let mut end = s.clone();
                        for c in p.items.iter().flat_map(|i| &i.changes) {
                            end.apply(&c.op);
                        }
                        prop_assert!(Diff::between(&schema, &end, draft).is_empty());
                    }
                }
                Step::ApplyDue => {
                    p.apply_due(&mut s, now, &mut id);
                }
                Step::Cancel(i) => {
                    if let Some(item) = p.items.get(*i).cloned() {
                        let r = p.cancel(&item.id, &mut s, now, &mut id);
                        prop_assert_eq!(
                            r,
                            if now < item.takes_effect_at_ms {
                                CancelResult::Cancelled
                            } else {
                                CancelResult::AlreadyApplied
                            }
                        );
                    } else {
                        applied_due = false;
                    }
                }
                Step::Claim => {
                    p.claim_events(now);
                    applied_due = false;
                }
            }
            let new_events = &p.events[seen..];
            for e in new_events {
                prop_assert!((1..=MAX_CHANGES_PER_EVENT).contains(&e.changes.len()));
                match e.kind {
                    RequestKind::LoosenRequested => {
                        prop_assert_eq!(e.requested_at_ms, Some(now));
                        prop_assert_eq!(e.delay_secs, Some(delay));
                        prop_assert!(delay > 0);
                        prop_assert_eq!(
                            e.takes_effect_at_ms,
                            Some(now + i64::try_from(delay).unwrap() * 1000)
                        );
                        requested.extend(announced(e));
                    }
                    RequestKind::LoosenApplied => {
                        prop_assert!(e.takes_effect_at_ms.unwrap() <= now);
                        if e.delay_secs != Some(0) {
                            ended.extend(announced(e));
                        }
                    }
                    RequestKind::LoosenCancelled => {
                        prop_assert_eq!(e.cancelled_at_ms, Some(now));
                        prop_assert!(now < e.takes_effect_at_ms.unwrap());
                        ended.extend(announced(e));
                    }
                    RequestKind::Tightened => {}
                }
            }
            if !matches!(step, Step::Submit(..)) {
                loosened_aloud(&schema, &before, &s, new_events)?;
            }
            if applied_due {
                for item in &p.items {
                    prop_assert!(item.takes_effect_at_ms > now, "a due change still waits");
                }
            }
            // Waiting loosenings never touch the same thing twice.
            let ops: Vec<&Op> = p.items.iter().flat_map(|i| &i.changes).map(|c| &c.op).collect();
            for (i, a) in ops.iter().enumerate() {
                for b in &ops[i + 1..] {
                    prop_assert!(!a.overlaps(b));
                }
            }
        }
        // Far enough ahead, everything has applied.
        let seen = p.events.len();
        p.apply_due(&mut s, i64::MAX, &mut id);
        prop_assert!(p.items.is_empty());
        for e in &p.events[seen..] {
            ended.extend(announced(e));
        }
        let key = |a: &Announced| (a.0, a.1, a.2.key.clone(), a.2.old.clone(), a.2.new.clone());
        requested.sort_by_key(key);
        ended.sort_by_key(key);
        prop_assert_eq!(requested, ended);
    }

    /// A cancel before the time always wins, whatever the clock did in
    /// between, and nothing brings the change back later.
    #[test]
    fn a_cancel_before_the_time_always_wins(
        delay in 1u32..=72,
        meanwhile in proptest::collection::vec(any_time(), 0..10),
        early in 1i64..=72 * HOUR,
        clock_back in any::<bool>(),
        later in proptest::collection::vec(any_time(), 0..5),
    ) {
        let schema = block_schema();
        let mut id = ids();
        let mut s = list(&["a.example"], &["adult"], &[], delay);
        let mut p = PendingState::new();
        p.submit(&schema, Basis::InForce, &list(&[], &[], &["work.example"], delay), &mut s, T0, &mut id);
        let due = T0 + i64::from(delay) * HOUR;
        for t in meanwhile.into_iter().filter(|t| *t < due) {
            prop_assert!(!p.apply_due(&mut s, t, &mut id));
        }
        let at = if clock_back { T0 - early } else { due - early.min(due - T0) };
        let ids_now: Vec<String> = p.items.iter().map(|i| i.id.clone()).collect();
        prop_assert_eq!(ids_now.len(), 1);
        prop_assert_eq!(p.cancel(&ids_now[0], &mut s, at, &mut id), CancelResult::Cancelled);
        for t in later.into_iter().chain([i64::MAX]) {
            p.apply_due(&mut s, t, &mut id);
        }
        prop_assert_eq!(s, list(&["a.example"], &["adult"], &[], delay));
    }

    /// At or after the time, a cancel is too late, and the change has
    /// applied.
    #[test]
    fn a_cancel_at_or_after_the_time_is_too_late(delay in 0u32..=72, late in 0i64..=400 * HOUR) {
        let schema = block_schema();
        let mut id = ids();
        let mut s = list(&["a.example"], &[], &[], delay);
        let mut p = PendingState::new();
        let r = p.submit(&schema, Basis::Intended, &list(&[], &[], &[], delay), &mut s, T0, &mut id);
        let Some(item) = r.waiting.first() else {
            // A delay of 0: applied at once.
            prop_assert_eq!(delay, 0);
            prop_assert!(s.set(B_SITE).is_empty());
            return Ok(());
        };
        let at = item.takes_effect_at_ms + late;
        prop_assert_eq!(p.cancel(&item.id, &mut s, at, &mut id), CancelResult::AlreadyApplied);
        prop_assert!(s.set(B_SITE).is_empty());
    }

    /// Before its time, no clock reading applies a loosening; at its time
    /// any later reading does, once.
    #[test]
    fn no_loosening_before_its_time(
        delay in 1u32..=72,
        times in proptest::collection::vec(prop_oneof![any_time(), any::<i64>()], 1..20),
    ) {
        let schema = block_schema();
        let mut id = ids();
        let mut s = list(&[], &["gambling"], &[], delay);
        let mut p = PendingState::new();
        p.submit(&schema, Basis::InForce, &list(&[], &[], &[], delay), &mut s, T0, &mut id);
        let due = T0 + i64::from(delay) * HOUR;
        let mut applied = false;
        for t in times {
            let changed = p.apply_due(&mut s, t, &mut id);
            prop_assert_eq!(changed, !applied && t >= due);
            applied |= changed;
            prop_assert_eq!(s.set(B_CAT).is_empty(), applied);
        }
    }
}

// MARK: The waited clock (BLOCKING.md §7 "Clock")

fn waited(wall_ms: i64, credit_ms: i64) -> Now {
    Now::Waited {
        wall_ms,
        credit_ms: u64::try_from(credit_ms).unwrap(),
        uncertain: false,
    }
}

/// A 24-hour delay and `a.example` unblocked on the waited clock at `T0`.
fn waiting_on_the_waited_clock(id: &mut impl FnMut() -> String) -> (Choices, PendingState) {
    let schema = block_schema();
    let mut s = list(&["a.example"], &[], &[], 24);
    let mut p = PendingState::new();
    let r = p.submit_at(
        &schema,
        Basis::Intended,
        &list(&[], &[], &[], 24),
        &mut s,
        waited(T0, 0),
        id,
    );
    assert_eq!(r.waiting.len(), 1);
    assert_eq!(r.waiting[0].waited_ms, Some(0));
    (s, p)
}

#[test]
fn on_the_waited_clock_it_applies_when_it_has_waited_its_delay() {
    let mut id = ids();
    let (mut s, mut p) = waiting_on_the_waited_clock(&mut id);
    for _ in 0..23 {
        assert!(!p.apply_due_at(&mut s, waited(T0, HOUR), &mut id));
    }
    assert_eq!(p.items[0].waited_ms, Some(23 * 3_600_000));
    assert!(!p.apply_due_at(&mut s, waited(T0, HOUR - 1), &mut id));
    assert!(p.apply_due_at(&mut s, waited(T0, 1), &mut id));
    assert!(s.set(B_SITE).is_empty());
    assert!(p.items.is_empty());
}

/// The case in #326: on the wall clock, setting the clock back a day,
/// asking, and putting it right applies at once. On the waited clock it
/// waits the whole delay.
#[test]
fn setting_the_clock_back_to_ask_skips_the_delay_only_on_the_wall_clock() {
    let schema = block_schema();
    let draft = list(&[], &[], &[], 24);
    let mut id = ids();

    let mut s = list(&["a.example"], &[], &[], 24);
    let mut p = PendingState::new();
    p.submit(
        &schema,
        Basis::Intended,
        &draft,
        &mut s,
        T0 - 24 * HOUR,
        &mut id,
    );
    assert!(p.apply_due(&mut s, T0, &mut id));

    let mut s = list(&["a.example"], &[], &[], 24);
    let mut p = PendingState::new();
    let back = waited(T0 - 24 * HOUR, 0);
    p.submit_at(&schema, Basis::Intended, &draft, &mut s, back, &mut id);
    assert!(!p.apply_due_at(&mut s, waited(T0, 1000), &mut id));
    assert!(!p.apply_due_at(&mut s, waited(i64::MAX, 0), &mut id));
    assert_eq!(names(&s, B_SITE), ["a.example"]);
}

#[test]
fn on_the_waited_clock_the_events_carry_the_estimate_and_the_time_it_applied() {
    let mut id = ids();
    let (mut s, mut p) = waiting_on_the_waited_clock(&mut id);
    let asked = p.events[0].clone();
    assert_eq!(asked.kind, RequestKind::LoosenRequested);
    assert_eq!(asked.requested_at_ms, Some(T0));
    assert_eq!(asked.takes_effect_at_ms, Some(T0 + 24 * HOUR));
    // The device was off for a while: it applies later than estimated.
    let late = T0 + 30 * HOUR;
    assert!(p.apply_due_at(&mut s, waited(late, 24 * HOUR), &mut id));
    let applied = p.events.last().unwrap();
    assert_eq!(applied.kind, RequestKind::LoosenApplied);
    assert_eq!(applied.requested_at_ms, Some(T0));
    assert_eq!(applied.takes_effect_at_ms, Some(late));
    assert_eq!(applied.delay_secs, Some(24 * 3600));
}

#[test]
fn credit_goes_only_to_what_was_already_waiting() {
    let schema = block_schema();
    let mut id = ids();
    let (mut s, mut p) = waiting_on_the_waited_clock(&mut id);
    s = s.with_set(B_CAT, ["adult"]);
    // Ten hours credited as a second unblock is asked for.
    p.submit_at(
        &schema,
        Basis::Intended,
        &list(&[], &[], &[], 24),
        &mut s,
        waited(T0, 10 * HOUR),
        &mut id,
    );
    let waited_ms: Vec<Option<u64>> = p.items.iter().map(|i| i.waited_ms).collect();
    assert_eq!(waited_ms, [Some(10 * 3_600_000), Some(0)]);
    assert!(p.apply_due_at(&mut s, waited(T0, 14 * HOUR), &mut id));
    assert!(s.set(B_SITE).is_empty());
    assert_eq!(names(&s, B_CAT), ["adult"]);
}

#[test]
fn on_the_waited_clock_a_cancel_before_the_delay_wins_and_after_is_too_late() {
    let mut id = ids();
    let (mut s, mut p) = waiting_on_the_waited_clock(&mut id);
    let item = p.items[0].id.clone();
    // The wall clock far ahead changes nothing.
    let ahead = waited(i64::MAX, 24 * HOUR - 1);
    assert_eq!(
        p.cancel_at(&item, &mut s, ahead, &mut id),
        CancelResult::Cancelled
    );
    assert_eq!(names(&s, B_SITE), ["a.example"]);
    assert_eq!(p.events.last().unwrap().cancelled_at_ms, Some(i64::MAX));

    let (mut s, mut p) = waiting_on_the_waited_clock(&mut id);
    let item = p.items[0].id.clone();
    // The credit that comes with the cancel counts first.
    let behind = waited(T0 - 48 * HOUR, 24 * HOUR);
    assert_eq!(
        p.cancel_at(&item, &mut s, behind, &mut id),
        CancelResult::AlreadyApplied
    );
    assert!(s.set(B_SITE).is_empty());
}

#[test]
fn a_change_asked_for_while_the_clock_is_uncertain_skips_the_credit_that_ends_it() {
    let schema = block_schema();
    let mut id = ids();
    let (mut s, mut p) = waiting_on_the_waited_clock(&mut id);
    s = s.with_set(B_CAT, ["adult"]);
    // After a restart, before the instance's time is seen.
    let uncertain = Now::Waited {
        wall_ms: T0,
        credit_ms: 0,
        uncertain: true,
    };
    let draft = list(&[], &[], &[], 24);
    p.submit_at(&schema, Basis::Intended, &draft, &mut s, uncertain, &mut id);
    assert!(p.items[1].asked_while_uncertain);
    // The restart's credit covers time from before the second was asked
    // for: only the first gets it.
    assert!(p.apply_due_at(&mut s, waited(T0, 24 * HOUR), &mut id));
    assert!(s.set(B_SITE).is_empty());
    assert_eq!(p.items.len(), 1);
    assert_eq!(p.items[0].waited_ms, Some(0));
    assert!(!p.items[0].asked_while_uncertain);
    // From then on it is credited as usual.
    assert!(p.apply_due_at(&mut s, waited(T0, 24 * HOUR), &mut id));
    assert!(s.set(B_CAT).is_empty());
}

#[test]
fn wall_clock_steps_leave_a_waited_change_alone_and_the_reverse() {
    let mut id = ids();
    let (mut s, mut p) = waiting_on_the_waited_clock(&mut id);
    assert!(!p.apply_due(&mut s, i64::MAX, &mut id));
    assert_eq!(p.items[0].waited_ms, Some(0));

    let (mut s, mut p) = waiting_gambling(&mut id);
    assert!(!p.apply_due_at(&mut s, waited(T0, 1000 * HOUR), &mut id));
    assert!(p.apply_due_at(&mut s, waited(T0 + 24 * HOUR, 0), &mut id));
}

#[test]
fn remaining_time_on_either_clock() {
    let mut id = ids();
    let (_, mut p) = waiting_on_the_waited_clock(&mut id);
    p.credit(waited(0, 4 * HOUR));
    assert_eq!(p.items[0].remaining_ms(i64::MIN), 20 * 3_600_000);
    let (_, p) = waiting_gambling(&mut id);
    assert_eq!(p.items[0].remaining_ms(T0), 24 * 3_600_000);
    assert_eq!(p.items[0].remaining_ms(i64::MAX), 0);
    let until_due = i128::from(T0 + 24 * HOUR) - i128::from(i64::MIN);
    assert_eq!(i128::from(p.items[0].remaining_ms(i64::MIN)), until_due);
}

#[test]
fn a_waited_state_round_trips_and_a_wall_clock_state_is_unchanged() {
    let mut id = ids();
    let (_, p) = waiting_on_the_waited_clock(&mut id);
    let json = serde_json::to_string(&p).unwrap();
    assert!(json.contains(r#""waited_ms":0"#));
    assert!(!json.contains("asked_while_uncertain"));
    assert_eq!(serde_json::from_str::<PendingState>(&json).unwrap(), p);
    // A state saved before the waited clock existed is on the wall clock.
    let (_, p) = waiting_gambling(&mut id);
    let json = serde_json::to_string(&p).unwrap();
    assert!(!json.contains("waited_ms"));
    let read: PendingState = serde_json::from_str(&json).unwrap();
    assert_eq!(read.items[0].waited_ms, None);
}

proptest! {
    /// On the waited clock no wall-clock reading matters: a loosening
    /// applies exactly when the credit since it was asked for reaches its
    /// delay, once, and its event carries the time it applied.
    #[test]
    fn on_the_waited_clock_only_the_credit_counts(
        delay in 1u32..=72,
        steps in proptest::collection::vec(
            (prop_oneof![any_time(), any::<i64>()], 0i64..=30 * HOUR),
            1..30,
        ),
    ) {
        let schema = block_schema();
        let mut id = ids();
        let mut s = list(&[], &["gambling"], &[], delay);
        let mut p = PendingState::new();
        let draft = list(&[], &[], &[], delay);
        p.submit_at(&schema, Basis::InForce, &draft, &mut s, waited(T0, 0), &mut id);
        let delay_ms = i64::from(delay) * HOUR;
        let (mut total, mut applied) = (0i64, false);
        for (wall, credit) in steps {
            total += credit;
            let changed = p.apply_due_at(&mut s, waited(wall, credit), &mut id);
            prop_assert_eq!(changed, !applied && total >= delay_ms);
            applied |= changed;
            prop_assert_eq!(s.set(B_CAT).is_empty(), applied);
            if changed {
                prop_assert_eq!(p.events.last().unwrap().takes_effect_at_ms, Some(wall));
            }
        }
    }
}
