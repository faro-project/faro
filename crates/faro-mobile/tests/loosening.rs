//! The iPhone's own unblock delay through `faro_mobile::loosening`
//! (IOS-1): the cases of `ChoicesTests.swift` at the level Swift calls,
//! which is the saved text, plus a pending file as the old Swift code wrote
//! it (`fixtures/pending-v1.json`, in `JSONEncoder`'s `sortedKeys` and
//! `prettyPrinted` form, with `nil` fields left out).

use faro_mobile::loosening::*;

const HOUR: i64 = 3_600_000;
const T0: i64 = 1_800_000_000_000;
const V1: &str = include_str!("fixtures/pending-v1.json");

/// `FaroSettings(blockedCategories: ["gambling"], loosenDelayHours: delay)`,
/// as Swift writes it.
fn settings(delay: i64) -> String {
    serde_json::json!({
        "version": 1,
        "extraBlockedDomains": ["a.example"],
        "allowedDomains": ["ok.example"],
        "denyAppRemoval": true,
        "denyExplicitContent": true,
        "requireAutomaticDateAndTime": true,
        "maximumAppRating": 12,
        "blockedCategories": ["gambling"],
        "shieldApps": ["t1", "t2"],
        "shieldAppCategories": [],
        "shieldWebDomains": [],
        "shieldWebDomainCategories": [],
        "loosenDelayHours": delay,
        "generation": 4
    })
    .to_string()
}

fn edit(json: &str, f: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut v: serde_json::Value = serde_json::from_str(json).unwrap();
    f(&mut v);
    v.to_string()
}

fn get(json: &str, key: &str) -> serde_json::Value {
    serde_json::from_str::<serde_json::Value>(json).unwrap()[key].clone()
}

fn kinds(pending_json: &str) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_str(pending_json).unwrap();
    v["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn blocking_more_applies_at_once_as_one_event() {
    let draft = edit(&settings(24), |v| {
        v["blockedCategories"] = serde_json::json!(["gambling", "violence"]);
        v["maximumAppRating"] = serde_json::json!(9);
    });
    let out = ios_submit(settings(24), String::new(), draft, T0).unwrap();
    assert!(out.state.settings_changed);
    assert_eq!(
        (out.applied_now, out.loosened_now, out.superseded),
        (2, 0, 0)
    );
    assert!(out.waiting.is_empty());
    assert_eq!(
        get(&out.state.settings_json, "blockedCategories"),
        serde_json::json!(["gambling", "violence"])
    );
    assert_eq!(get(&out.state.settings_json, "maximumAppRating"), 9);
    assert_eq!(get(&out.state.settings_json, "generation"), 5);
    assert_eq!(kinds(&out.state.pending_json), ["tightened"]);
}

#[test]
fn blocking_less_waits_for_the_delay_and_applies_at_the_exact_time() {
    let draft = edit(&settings(24), |v| {
        v["blockedCategories"] = serde_json::json!([])
    });
    let out = ios_submit(settings(24), String::new(), draft, T0).unwrap();
    assert!(!out.state.settings_changed);
    assert_eq!(out.state.settings_json, settings(24), "nothing written yet");
    assert_eq!(out.waiting.len(), 1);
    let w = &out.waiting[0];
    assert_eq!(w.takes_effect_at_ms, T0 + 24 * HOUR);
    assert_eq!(w.delay_secs, 24 * 3600);
    assert_eq!(w.changes[0].key, "ios.category.gambling");
    assert_eq!(kinds(&out.state.pending_json), ["loosen_requested"]);
    let pending = out.state.pending_json;

    // A minute early, and with the clock set back: still waiting.
    for now in [T0 + 24 * HOUR - 1, T0 - 10 * HOUR] {
        let s = ios_apply_due(settings(24), pending.clone(), now).unwrap();
        assert!(!s.settings_changed);
        assert_eq!(ios_waiting(s.pending_json, now).unwrap().len(), 1);
    }
    // At the time: applied, once, whoever calls.
    let s = ios_apply_due(settings(24), pending, T0 + 24 * HOUR).unwrap();
    assert!(s.settings_changed);
    assert_eq!(
        get(&s.settings_json, "blockedCategories"),
        serde_json::json!([])
    );
    assert_eq!(
        kinds(&s.pending_json),
        ["loosen_requested", "loosen_applied"]
    );
    let again = ios_apply_due(s.settings_json, s.pending_json.clone(), T0 + 25 * HOUR).unwrap();
    assert!(!again.settings_changed);
    assert_eq!(again.pending_json, s.pending_json);
}

#[test]
fn a_saved_zero_delay_waits_a_day() {
    let draft = edit(&settings(0), |v| {
        v["blockedCategories"] = serde_json::json!([])
    });
    let out = ios_submit(settings(0), String::new(), draft, T0).unwrap();
    assert_eq!(out.loosened_now, 0);
    assert_eq!(out.waiting[0].delay_secs, 24 * 3600);
}

#[test]
fn shortening_the_delay_waits_out_the_old_one_and_lengthening_is_at_once() {
    let shorter = edit(&settings(48), |v| {
        v["loosenDelayHours"] = serde_json::json!(24)
    });
    let out = ios_submit(settings(48), String::new(), shorter, T0).unwrap();
    assert_eq!(out.waiting[0].delay_secs, 48 * 3600);
    assert_eq!(out.waiting[0].changes[0].key, "ios.delay_hours");
    assert_eq!(get(&out.state.settings_json, "loosenDelayHours"), 48);

    let longer = edit(&settings(24), |v| {
        v["loosenDelayHours"] = serde_json::json!(72)
    });
    let out = ios_submit(settings(24), String::new(), longer, T0).unwrap();
    assert_eq!(out.applied_now, 1);
    assert_eq!(get(&out.state.settings_json, "loosenDelayHours"), 72);
}

#[test]
fn a_swap_of_apps_is_both_and_only_counts_are_announced() {
    let draft = edit(&settings(24), |v| {
        v["shieldApps"] = serde_json::json!(["t2", "t3"])
    });
    let out = ios_submit(settings(24), String::new(), draft, T0).unwrap();
    assert_eq!((out.applied_now, out.waiting.len()), (1, 1));
    let c = &out.waiting[0].changes[0];
    assert_eq!(
        (
            c.key.as_str(),
            c.old_value.as_deref(),
            c.new_value.as_deref()
        ),
        ("ios.apps", Some("3"), Some("2"))
    );
    let all: serde_json::Value = serde_json::from_str(&out.state.pending_json).unwrap();
    assert!(
        !all["events"].to_string().contains("t1"),
        "no app token in events"
    );
    let events = ios_claim_events(out.state.pending_json, T0).unwrap().events;
    for e in events {
        assert!(e.changes.iter().all(|c| !format!("{c:?}").contains("t3")));
    }
}

#[test]
fn the_same_ask_twice_does_nothing_and_another_ask_on_it_replaces_it() {
    let shorter = |h: i64| {
        edit(&settings(48), |v| {
            v["loosenDelayHours"] = serde_json::json!(h)
        })
    };
    let first = ios_submit(settings(48), String::new(), shorter(24), T0).unwrap();
    let again = ios_submit(
        first.state.settings_json.clone(),
        first.state.pending_json.clone(),
        shorter(24),
        T0 + HOUR,
    )
    .unwrap();
    assert!(again.waiting.is_empty() && again.superseded == 0);
    assert_eq!(
        ios_waiting(again.state.pending_json.clone(), T0)
            .unwrap()
            .len(),
        1
    );
    // Asking for another delay: the waiting one is dropped, with an event.
    let other = ios_submit(
        again.state.settings_json,
        again.state.pending_json,
        shorter(36),
        T0 + 2 * HOUR,
    )
    .unwrap();
    assert_eq!((other.superseded, other.waiting.len()), (1, 1));
    assert_eq!(
        kinds(&other.state.pending_json),
        ["loosen_requested", "loosen_cancelled", "loosen_requested"]
    );
    let w = ios_waiting(other.state.pending_json, T0).unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].changes[0].new_value.as_deref(), Some("36"));
}

#[test]
fn cancelling_before_the_time_keeps_the_setting_and_at_the_time_is_too_late() {
    let draft = edit(&settings(24), |v| {
        v["blockedCategories"] = serde_json::json!([])
    });
    let out = ios_submit(settings(24), String::new(), draft, T0).unwrap();
    let id = out.waiting[0].id.clone();

    let c = ios_cancel(
        out.state.settings_json.clone(),
        out.state.pending_json.clone(),
        id.clone(),
        T0 + 24 * HOUR - 1,
    )
    .unwrap();
    assert_eq!(c.result, CancelKind::Cancelled);
    assert_eq!(
        get(&c.state.settings_json, "blockedCategories"),
        serde_json::json!(["gambling"])
    );

    let late = ios_cancel(
        out.state.settings_json,
        out.state.pending_json,
        id,
        T0 + 24 * HOUR,
    )
    .unwrap();
    assert_eq!(late.result, CancelKind::AlreadyApplied);
    assert_eq!(
        get(&late.state.settings_json, "blockedCategories"),
        serde_json::json!([])
    );
    let gone = ios_cancel(
        late.state.settings_json,
        late.state.pending_json,
        "nope".into(),
        T0,
    )
    .unwrap();
    assert_eq!(gone.result, CancelKind::NotFound);
}

#[test]
fn events_are_claimed_once_until_the_lease_runs_out_then_completed_or_released() {
    let draft = edit(&settings(24), |v| {
        v["blockedCategories"] = serde_json::json!([])
    });
    let out = ios_submit(settings(24), String::new(), draft, T0).unwrap();
    let a = ios_claim_events(out.state.pending_json, T0).unwrap();
    assert_eq!(a.events.len(), 1);
    let e = &a.events[0];
    let p = e.pending.unwrap();
    assert_eq!(
        p.announces_request,
        Some(true),
        "an unblock asked for is urgent"
    );
    assert_eq!(p.takes_effect_at_ms, Some(T0 + 24 * HOUR));
    assert_eq!(e.changes[0].new_value.as_deref(), Some("allowed"));

    let b = ios_claim_events(a.pending_json.clone(), T0 + 1000).unwrap();
    assert!(b.events.is_empty(), "claimed by another process");
    let c = ios_claim_events(a.pending_json.clone(), T0 + 3 * 60 * 1000).unwrap();
    assert_eq!(c.events.len(), 1, "the lease ran out");

    let released = ios_release_events(c.pending_json.clone(), vec![e.id.clone()], T0).unwrap();
    assert_eq!(ios_claim_events(released, T0 + 1).unwrap().events.len(), 1);
    let done = ios_complete_events(c.pending_json, vec![e.id.clone()], T0).unwrap();
    assert!(ios_claim_events(done, T0 + 1).unwrap().events.is_empty());
}

#[test]
fn a_tightening_event_carries_no_pending_fields() {
    let draft = edit(&settings(24), |v| {
        v["denyExplicitContent"] = serde_json::json!(true)
    });
    let off = edit(&settings(24), |v| {
        v["denyExplicitContent"] = serde_json::json!(false)
    });
    let out = ios_submit(off, String::new(), draft, T0).unwrap();
    let e = &ios_claim_events(out.state.pending_json, T0).unwrap().events[0];
    assert!(e.pending.is_none());
    assert_eq!(e.changes[0].key, "ios.explicit_media");
}

#[test]
fn what_the_core_does_not_know_stays_in_the_settings_file() {
    let s = edit(&settings(24), |v| {
        v["somethingNew"] = serde_json::json!({"a": 1})
    });
    let draft = edit(&s, |v| {
        v["blockedCategories"] = serde_json::json!(["gambling", "violence"])
    });
    let out = ios_submit(s, String::new(), draft, T0).unwrap();
    assert_eq!(
        get(&out.state.settings_json, "somethingNew"),
        serde_json::json!({"a": 1})
    );
    assert_eq!(get(&out.state.settings_json, "version"), 1);
    assert_eq!(
        get(&out.state.settings_json, "allowedDomains"),
        serde_json::json!(["ok.example"])
    );
}

#[test]
fn a_settings_file_from_before_the_choices_existed_reads_as_nothing_extra() {
    let old = r#"{"version":1,"denyAppRemoval":true}"#.to_owned();
    let draft = edit(&old, |v| {
        v["blockedCategories"] = serde_json::json!(["gambling"])
    });
    let out = ios_submit(old, String::new(), draft, T0).unwrap();
    assert_eq!(out.applied_now, 1);
    assert_eq!(get(&out.state.settings_json, "loosenDelayHours"), 24);
}

#[test]
fn a_newer_settings_file_is_refused() {
    let newer = edit(&settings(24), |v| v["version"] = serde_json::json!(2));
    assert!(ios_apply_due(newer, String::new(), T0).is_err());
}

// MARK: The file the old Swift code wrote

#[test]
fn an_old_pending_file_is_recognised_and_migrated_with_its_times() {
    assert!(ios_pending_is_old_format(V1.to_owned()));
    assert!(!ios_pending_is_old_format(String::new()));

    let s = ios_apply_due(settings(24), V1.to_owned(), T0 + HOUR).unwrap();
    assert_eq!(
        s.migration,
        Some(Migration {
            kept: 2,
            cancelled: 0,
            lost: 0
        })
    );
    assert!(!ios_pending_is_old_format(s.pending_json.clone()));
    assert!(!s.settings_changed, "nothing is due an hour in");
    let waiting = ios_waiting(s.pending_json.clone(), T0).unwrap();
    assert_eq!(
        waiting
            .iter()
            .map(|w| (w.id.as_str(), w.takes_effect_at_ms, w.delay_secs))
            .collect::<Vec<_>>(),
        [
            ("p1", 1_800_086_400_000, 86_400),
            ("p2", 1_800_172_900_000, 172_800)
        ]
    );
    // Both events still wait to be sent, so allies still hear of them.
    assert_eq!(kinds(&s.pending_json), ["loosen_requested", "tightened"]);
    // A migrated file migrates no more.
    let again = ios_apply_due(s.settings_json, s.pending_json, T0 + 2 * HOUR).unwrap();
    assert_eq!(again.migration, None);
}

#[test]
fn a_change_already_due_applies_at_the_first_check_to_the_settings_by_then() {
    let s = ios_apply_due(settings(24), V1.to_owned(), T0 + 24 * HOUR).unwrap();
    assert!(s.settings_changed);
    assert_eq!(
        get(&s.settings_json, "extraBlockedDomains"),
        serde_json::json!([])
    );
    // p2 (48 hours) is still waiting.
    assert_eq!(
        get(&s.settings_json, "blockedCategories"),
        serde_json::json!(["gambling"])
    );
    assert_eq!(get(&s.settings_json, "maximumAppRating"), 12);
    let w = ios_waiting(s.pending_json.clone(), T0).unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].id, "p2");
    let applied = kinds(&s.pending_json);
    assert_eq!(applied, ["loosen_requested", "tightened", "loosen_applied"]);

    // Later, p2 applies too: both changes of it.
    let s = ios_apply_due(s.settings_json, s.pending_json, T0 + 49 * HOUR).unwrap();
    assert_eq!(
        get(&s.settings_json, "blockedCategories"),
        serde_json::json!([])
    );
    assert!(get(&s.settings_json, "maximumAppRating").is_null());
}

#[test]
fn a_change_that_cannot_be_converted_is_cancelled_with_an_event() {
    let broken = edit(V1, |v| {
        v["items"][0]["changes"][0]["op"]["field"] = serde_json::json!("somethingElse");
    });
    let s = ios_apply_due(settings(24), broken, T0 + 24 * HOUR).unwrap();
    assert_eq!(
        s.migration,
        Some(Migration {
            kept: 1,
            cancelled: 1,
            lost: 0
        })
    );
    // p1 is gone and did not apply; the site stays blocked.
    assert_eq!(
        get(&s.settings_json, "extraBlockedDomains"),
        serde_json::json!(["a.example"])
    );
    let w = ios_waiting(s.pending_json.clone(), T0).unwrap();
    assert_eq!(w.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(), ["p2"]);
    let events = ios_claim_events(s.pending_json, T0 + 24 * HOUR)
        .unwrap()
        .events;
    let cancelled: Vec<_> = events
        .iter()
        .filter(|e| {
            e.pending
                .is_some_and(|p| p.cancelled_at_ms == Some(T0 + 24 * HOUR))
        })
        .collect();
    assert_eq!(cancelled.len(), 1);
    assert_eq!(
        cancelled[0].changes[0].old_value.as_deref(),
        Some("a.example")
    );
}

#[test]
fn an_entry_that_cannot_even_be_read_is_counted_not_trusted() {
    let broken = edit(V1, |v| {
        v["items"][1] = serde_json::json!({"nonsense": true});
    });
    let s = ios_apply_due(settings(24), broken, T0).unwrap();
    assert_eq!(
        s.migration,
        Some(Migration {
            kept: 1,
            cancelled: 0,
            lost: 1
        })
    );
}

#[test]
fn a_newer_pending_file_is_refused_rather_than_overwritten() {
    let newer = r#"{"version":2,"items":[],"events":[]}"#.to_owned();
    assert!(ios_apply_due(settings(24), newer, T0).is_err());
}

#[test]
fn the_preview_says_which_way_each_change_goes_and_saves_nothing() {
    let draft = edit(&settings(24), |v| {
        v["blockedCategories"] = serde_json::json!([]);
        v["extraBlockedDomains"] = serde_json::json!(["a.example", "b.example"]);
        v["loosenDelayHours"] = serde_json::json!(30);
    });
    let d = ios_diff(settings(24), draft).unwrap();
    let keys = |l: &[faro_mobile::SettingChangeRecord]| -> Vec<String> {
        l.iter().map(|c| c.key.clone()).collect()
    };
    assert_eq!(keys(&d.tightening), ["ios.site", "ios.delay_hours"]);
    assert_eq!(keys(&d.loosening), ["ios.category.gambling"]);
    assert!(ios_diff(settings(24), settings(24))
        .unwrap()
        .tightening
        .is_empty());
}
