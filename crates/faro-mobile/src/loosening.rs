//! The iPhone's own unblock delay on the shared state machine
//! (`faro_core::loosening`, docs/IOS.md §9, IOS-1).
//!
//! Everything here is pure over the saved state, as strings: Swift keeps
//! the files (`settings.json`, `pending.json`) and the `flock` that guards
//! them, reads them under the lock, calls one of these functions with the
//! text and the time, and writes back what it returns. Nothing here touches
//! a file, a clock or the database, so the app, the tunnel and the tests
//! all get the same answer.
//!
//! * **The settings** are Swift's `FaroSettings` as JSON (camelCase keys).
//!   [`IosSettings`] reads them into the core's `Choices` under the `ios.*`
//!   keys of [`ios_schema`], and writes the result of a step back into the
//!   same text, leaving every field it doesn't know as it was.
//! * **The pending state** is `faro_core::loosening::PendingState` as JSON.
//!   The wall clock decides what is due, as before (docs/IOS.md §9: the
//!   iPhone's boot clock is not designed).
//! * **A file the old Swift code wrote** (`PendingState` in
//!   `PendingChanges.swift`) is read by every step as well, and returned in
//!   the new format with a [`Migration`] that says what it did
//!   (docs/IOS.md §9, "Delays already waiting"). What can't be converted is
//!   cancelled, with a `cancelled` event: a failure blocks and never
//!   unblocks.
//!
//! The monitor extension can't link the core, so it no longer applies a due
//! change: the app or the tunnel calls [`ios_apply_due`], and the monitor
//! re-applies the Screen Time store from the settings file.

use std::collections::BTreeSet;

use faro_core::loosening::{
    Basis, CancelResult, Change, Choices, Diff, Direction, EventRequest, Op, PendingChange,
    PendingState, RequestKind, Rule, Schema, MAX_CHANGES_PER_EVENT,
};
use faro_proto::body::SettingChange;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::FaroError;
use crate::types::{PendingLoosening, SettingChangeRecord};

// The keys of an iPhone `settings_change` (`IosSettingKey` in
// `Choices.swift`, `web/src/lib/feed/ios-settings.ts`).
pub const CATEGORY: &str = "ios.category.";
pub const SITE: &str = "ios.site";
pub const APPS: &str = "ios.apps";
pub const APP_CATEGORIES: &str = "ios.app_categories";
pub const WEB_DOMAINS: &str = "ios.web_domains";
pub const WEB_DOMAIN_CATEGORIES: &str = "ios.web_domain_categories";
pub const EXPLICIT_MEDIA: &str = "ios.explicit_media";
pub const APP_REMOVAL: &str = "ios.app_removal_protection";
pub const AUTOMATIC_TIME: &str = "ios.automatic_time";
pub const APP_RATING: &str = "ios.app_rating";
pub const DELAY_HOURS: &str = "ios.delay_hours";
/// `allowedDomains`: kept in the choices, but no rule compares it (a later
/// step, BLOCKING.md §5).
const ALLOWED: &str = "ios.allowed";

/// `FaroSettings.minLoosenDelayHours` and `maxLoosenDelayHours`.
const MIN_DELAY: i64 = 24;
const MAX_DELAY: i64 = 72;

/// The ratings the App Store setting takes (`ScreenTimePlan.validRatings`).
const RATINGS: [i64; 6] = [0, 4, 9, 12, 17, 1000];

/// The iPhone's settings as a schema: how each is compared and announced.
/// Blocking more applies at once; blocking less waits.
pub fn ios_schema() -> Schema {
    use Direction::Tighten;
    Schema::new(
        DELAY_HOURS,
        vec![
            Rule::flags(CATEGORY, Tighten, "blocked", "allowed"),
            Rule::names(SITE, Tighten),
            Rule::count(APPS, Tighten),
            Rule::count(APP_CATEGORIES, Tighten),
            Rule::count(WEB_DOMAINS, Tighten),
            Rule::count(WEB_DOMAIN_CATEGORIES, Tighten),
            Rule::toggle(EXPLICIT_MEDIA),
            Rule::toggle(APP_REMOVAL),
            Rule::toggle(AUTOMATIC_TIME),
            Rule::limit(APP_RATING),
        ],
    )
}

fn yes() -> bool {
    true
}

fn day() -> i64 {
    MIN_DELAY
}

/// `FaroSettings` as Swift writes it. A file from before the choices
/// existed reads as "nothing extra", as in Swift (`init(from:)`). Fields
/// this build doesn't know are kept in `rest` and written back unchanged.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IosSettings {
    #[serde(default)]
    extra_blocked_domains: Vec<String>,
    #[serde(default)]
    allowed_domains: Vec<String>,
    #[serde(default = "yes")]
    deny_app_removal: bool,
    #[serde(default = "yes")]
    deny_explicit_content: bool,
    #[serde(default = "yes")]
    require_automatic_date_and_time: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maximum_app_rating: Option<i64>,
    #[serde(default)]
    blocked_categories: Vec<String>,
    #[serde(default)]
    shield_apps: Vec<String>,
    #[serde(default)]
    shield_app_categories: Vec<String>,
    #[serde(default)]
    shield_web_domains: Vec<String>,
    #[serde(default)]
    shield_web_domain_categories: Vec<String>,
    #[serde(default = "day")]
    loosen_delay_hours: i64,
    #[serde(default)]
    generation: i64,
    #[serde(flatten)]
    rest: Map<String, Value>,
}

/// `FaroSettings.effectiveRating`: a number rounds up to the next rating,
/// and 1000 ("all") is no limit.
fn effective_rating(r: Option<i64>) -> Option<u32> {
    let r = r?;
    let valid = RATINGS.into_iter().find(|v| *v >= r)?;
    (valid < 1000).then_some(valid as u32)
}

impl IosSettings {
    pub fn parse(json: &str) -> Result<IosSettings, FaroError> {
        let s: IosSettings = serde_json::from_str(json)
            .map_err(|e| FaroError::invalid(format!("the settings can't be read: {e}")))?;
        match s.rest.get("version").and_then(Value::as_i64) {
            Some(v) if v > 1 => Err(FaroError::invalid(
                "the settings were written by a newer Faro",
            )),
            _ => Ok(s),
        }
    }

    pub fn to_json(&self) -> String {
        // Swift reads it back with a `Codable` decoder: key order is
        // irrelevant, `version` stays in `rest`.
        serde_json::to_string_pretty(self).expect("settings serialize")
    }

    /// The settings in force as the state machine sees them.
    pub fn choices(&self) -> Choices {
        let hours = self.loosen_delay_hours.clamp(MIN_DELAY, MAX_DELAY) as u32;
        let mut c = Choices::new(hours)
            .with_set(CATEGORY, self.blocked_categories.iter().cloned())
            .with_set(SITE, self.extra_blocked_domains.iter().cloned())
            .with_set(APPS, self.shield_apps.iter().cloned())
            .with_set(APP_CATEGORIES, self.shield_app_categories.iter().cloned())
            .with_set(WEB_DOMAINS, self.shield_web_domains.iter().cloned())
            .with_set(
                WEB_DOMAIN_CATEGORIES,
                self.shield_web_domain_categories.iter().cloned(),
            )
            .with_set(ALLOWED, self.allowed_domains.iter().cloned())
            .with_toggle(EXPLICIT_MEDIA, self.deny_explicit_content)
            .with_toggle(APP_REMOVAL, self.deny_app_removal)
            .with_toggle(AUTOMATIC_TIME, self.require_automatic_date_and_time)
            .with_limit(APP_RATING, effective_rating(self.maximum_app_rating));
        c.generation = self.generation.max(0) as u64;
        c
    }

    /// Writes what a step did to the choices back into the settings.
    /// A field that already means the same is left as it is.
    pub fn set_choices(&mut self, c: &Choices) {
        fn sync(list: &mut Vec<String>, set: &BTreeSet<String>) {
            if list.iter().cloned().collect::<BTreeSet<_>>() != *set {
                *list = set.iter().cloned().collect();
            }
        }
        sync(&mut self.blocked_categories, c.set(CATEGORY));
        sync(&mut self.extra_blocked_domains, c.set(SITE));
        sync(&mut self.shield_apps, c.set(APPS));
        sync(&mut self.shield_app_categories, c.set(APP_CATEGORIES));
        sync(&mut self.shield_web_domains, c.set(WEB_DOMAINS));
        sync(
            &mut self.shield_web_domain_categories,
            c.set(WEB_DOMAIN_CATEGORIES),
        );
        self.deny_explicit_content = c.toggle(EXPLICIT_MEDIA);
        self.deny_app_removal = c.toggle(APP_REMOVAL);
        self.require_automatic_date_and_time = c.toggle(AUTOMATIC_TIME);
        let limit = c.limit(APP_RATING);
        if effective_rating(self.maximum_app_rating) != limit {
            self.maximum_app_rating = limit.map(i64::from);
        }
        self.loosen_delay_hours = i64::from(c.delay_hours()).clamp(MIN_DELAY, MAX_DELAY);
        self.generation = i64::try_from(c.generation).unwrap_or(i64::MAX);
    }
}

// MARK: The old Swift state

/// Why part of an old `pending.json` could not be kept.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Migrated {
    kept: u32,
    cancelled: u32,
    lost: u32,
}

/// The op the old Swift code kept (`SettingOp`) as the core's.
fn op_from_v1(op: &Value) -> Option<Op> {
    let field = op.get("field")?.as_str()?;
    let list = |k: &str| -> BTreeSet<String> {
        op.get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let value = op.get("value").and_then(Value::as_str);
    let set = |key: &str| -> Option<Op> {
        let (add, remove) = (list("add"), list("remove"));
        match (add.is_empty(), remove.is_empty()) {
            (false, true) => Some(Op::Add {
                key: key.into(),
                names: add,
            }),
            (true, false) => Some(Op::Remove {
                key: key.into(),
                names: remove,
            }),
            _ => None,
        }
    };
    let toggle = |key: &str| -> Option<Op> {
        Some(Op::Toggle {
            key: key.into(),
            on: match value? {
                "on" => true,
                "off" => false,
                _ => return None,
            },
        })
    };
    match field {
        "blockedCategories" => set(CATEGORY),
        "extraBlockedDomains" => set(SITE),
        "shieldApps" => set(APPS),
        "shieldAppCategories" => set(APP_CATEGORIES),
        "shieldWebDomains" => set(WEB_DOMAINS),
        "shieldWebDomainCategories" => set(WEB_DOMAIN_CATEGORIES),
        "explicitMedia" => toggle(EXPLICIT_MEDIA),
        "appRemoval" => toggle(APP_REMOVAL),
        "automaticTime" => toggle(AUTOMATIC_TIME),
        "appRating" => Some(Op::Limit {
            key: APP_RATING.into(),
            limit: match value? {
                "off" => None,
                n => Some(n.parse().ok()?),
            },
        }),
        "delayHours" => Some(Op::Delay {
            hours: value?.parse::<u32>().ok()?,
        }),
        _ => None,
    }
}

fn opt_str(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_owned)
}

/// What allies see of a change: its key and values.
fn setting_change_v1(c: &Value) -> Option<SettingChange> {
    Some(SettingChange {
        key: c.get("key")?.as_str()?.to_owned(),
        old: opt_str(c, "old"),
        new: opt_str(c, "new"),
    })
}

fn change_v1(c: &Value) -> Option<Change> {
    let s = setting_change_v1(c)?;
    Some(Change {
        key: s.key,
        old: s.old,
        new: s.new,
        op: op_from_v1(c.get("op")?)?,
    })
}

fn ms(v: &Value, k: &str) -> Option<i64> {
    v.get(k).and_then(Value::as_i64)
}

/// A legacy `PendingState`: the old Swift file, which has `field` where
/// the core's ops have `op`.
fn is_v1(v: &Value) -> bool {
    let changes = |list: &str| {
        v.get(list)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .flat_map(|x| {
                x.get("changes")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
            })
            .collect::<Vec<_>>()
    };
    changes("items")
        .into_iter()
        .chain(changes("events"))
        .any(|c| c.get("op").is_some_and(|op| op.get("field").is_some()))
}

/// The old Swift pending state as the core's, keeping every time, delay
/// and change it can. An item it can't convert is cancelled with an event
/// (so allies hear), or counted as lost if not even that can be made.
fn import_v1(
    v: &Value,
    now_ms: i64,
    new_id: &mut impl FnMut() -> String,
) -> (PendingState, Migrated) {
    let mut state = PendingState::new();
    let mut m = Migrated::default();
    let empty = Vec::new();
    for item in v.get("items").and_then(Value::as_array).unwrap_or(&empty) {
        let changes: Option<Vec<Change>> = item
            .get("changes")
            .and_then(Value::as_array)
            .and_then(|a| a.iter().map(change_v1).collect());
        let parsed = (|| {
            let id = opt_str(item, "id")?;
            let requested = ms(item, "requestedAtMs")?;
            let takes = ms(item, "takesEffectAtMs")?;
            let delay = u64::try_from(ms(item, "delaySecs")?).ok()?;
            Some((id, requested, takes, delay))
        })();
        let converted = changes
            .as_ref()
            .filter(|c| !c.is_empty() && c.len() <= MAX_CHANGES_PER_EVENT)
            .cloned();
        match (parsed, converted) {
            (Some((id, requested_at_ms, takes_effect_at_ms, delay_secs)), Some(changes)) => {
                state.items.push(PendingChange {
                    id,
                    requested_at_ms,
                    takes_effect_at_ms,
                    delay_secs,
                    changes,
                    waited_ms: None,
                    asked_while_uncertain: false,
                });
                m.kept += 1;
            }
            (parsed, _) => {
                // Cancelled, so it blocks: say what can be said.
                let said: Option<Vec<SettingChange>> = item
                    .get("changes")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(setting_change_v1).collect())
                    .filter(|c: &Vec<SettingChange>| {
                        !c.is_empty() && c.len() <= MAX_CHANGES_PER_EVENT
                    });
                match said {
                    Some(changes) => {
                        let (requested, takes, delay) = parsed
                            .map(|(_, r, t, d)| (Some(r), Some(t), Some(d)))
                            .unwrap_or((
                                ms(item, "requestedAtMs"),
                                ms(item, "takesEffectAtMs"),
                                None,
                            ));
                        state.events.push(EventRequest {
                            id: new_id(),
                            kind: RequestKind::LoosenCancelled,
                            changes,
                            requested_at_ms: requested,
                            takes_effect_at_ms: takes,
                            cancelled_at_ms: Some(now_ms),
                            delay_secs: delay,
                            claimed_at_ms: None,
                        });
                        m.cancelled += 1;
                    }
                    None => m.lost += 1,
                }
            }
        }
    }
    for e in v.get("events").and_then(Value::as_array).unwrap_or(&empty) {
        let kind = match e.get("kind").and_then(Value::as_str) {
            Some("tightened") => RequestKind::Tightened,
            Some("loosenRequested") => RequestKind::LoosenRequested,
            Some("loosenApplied") => RequestKind::LoosenApplied,
            Some("loosenCancelled") => RequestKind::LoosenCancelled,
            _ => {
                m.lost += 1;
                continue;
            }
        };
        let changes: Option<Vec<SettingChange>> = e
            .get("changes")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(setting_change_v1).collect::<Option<Vec<_>>>())
            .unwrap_or(None)
            .filter(|c| !c.is_empty() && c.len() <= MAX_CHANGES_PER_EVENT);
        let (Some(id), Some(changes)) = (opt_str(e, "id"), changes) else {
            m.lost += 1;
            continue;
        };
        state.events.push(EventRequest {
            id,
            kind,
            changes,
            requested_at_ms: ms(e, "requestedAtMs"),
            takes_effect_at_ms: ms(e, "takesEffectAtMs"),
            cancelled_at_ms: ms(e, "cancelledAtMs"),
            delay_secs: ms(e, "delaySecs").and_then(|d| u64::try_from(d).ok()),
            // A claim from the old build is let go: the new build's lease
            // starts when it takes the event.
            claimed_at_ms: None,
        });
    }
    (state, m)
}

/// The saved pending state, in the core's format, with what migrating an
/// old file did, if it was one. An empty text is no state.
fn load_pending(
    text: &str,
    now_ms: i64,
    new_id: &mut impl FnMut() -> String,
) -> Result<(PendingState, Option<Migration>), FaroError> {
    if text.trim().is_empty() {
        return Ok((PendingState::new(), None));
    }
    let value: Value = serde_json::from_str(text)
        .map_err(|e| FaroError::invalid(format!("the pending changes can't be read: {e}")))?;
    if is_v1(&value) {
        let (state, m) = import_v1(&value, now_ms, new_id);
        return Ok((
            state,
            Some(Migration {
                kept: m.kept,
                cancelled: m.cancelled,
                lost: m.lost,
            }),
        ));
    }
    let state: PendingState = serde_json::from_value(value)
        .map_err(|e| FaroError::invalid(format!("the pending changes can't be read: {e}")))?;
    Ok((state, None))
}

fn dump(state: &PendingState) -> String {
    serde_json::to_string_pretty(state).expect("pending state serializes")
}

/// A fresh id for a pending change or an event.
pub(crate) fn random_id() -> String {
    hex::encode(faro_crypto::random_bytes::<16>())
}

// MARK: What Swift sees

/// What migrating an old `pending.json` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct Migration {
    /// Waiting changes carried over, with their times.
    pub kept: u32,
    /// Waiting changes that could not be converted: cancelled, with an
    /// event to the allies. The member has to ask for them again.
    pub cancelled: u32,
    /// Entries that could not be read at all, so nothing was said of them.
    pub lost: u32,
}

/// The saved state after a step.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LooseningState {
    /// The settings file's new text (`FaroSettings` as JSON).
    pub settings_json: String,
    /// The pending file's new text, always in the core's format.
    pub pending_json: String,
    /// The settings in force changed: write them to the settings file, the
    /// tunnel's copy and the Screen Time store.
    pub settings_changed: bool,
    /// Set when the pending text was an old Swift file.
    pub migration: Option<Migration>,
}

/// A loosening that waits, for the screen.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WaitingLoosening {
    pub id: String,
    pub requested_at_ms: i64,
    pub takes_effect_at_ms: i64,
    pub delay_secs: u64,
    /// Each change's key and values, as allies see them.
    pub changes: Vec<SettingChangeRecord>,
}

impl WaitingLoosening {
    fn from_item(i: &PendingChange) -> Self {
        WaitingLoosening {
            id: i.id.clone(),
            requested_at_ms: i.requested_at_ms,
            takes_effect_at_ms: i.takes_effect_at_ms,
            delay_secs: i.delay_secs,
            changes: i.changes.iter().map(record).collect(),
        }
    }
}

fn record(c: &Change) -> SettingChangeRecord {
    SettingChangeRecord {
        key: c.key.clone(),
        old_value: c.old.clone(),
        new_value: c.new.clone(),
    }
}

/// What a save did, for the screen to say.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SubmitOutcome {
    pub state: LooseningState,
    /// How many changes block more and applied now.
    pub applied_now: u32,
    /// Loosenings that took effect at once (a delay of 0).
    pub loosened_now: u32,
    /// Waiting loosenings dropped because the same thing was changed again.
    pub superseded: u32,
    /// Loosenings that now wait.
    pub waiting: Vec<WaitingLoosening>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CancelKind {
    Cancelled,
    /// Its time had come, so it applied before the cancel could.
    AlreadyApplied,
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CancelOutcome {
    pub state: LooseningState,
    pub result: CancelKind,
}

/// A `settings_change` event to record: the arguments of
/// [`crate::FaroCore::record_settings_change`], and the id to complete or
/// release it by.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LooseningEvent {
    pub id: String,
    pub changes: Vec<SettingChangeRecord>,
    pub pending: Option<PendingLoosening>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ClaimOutcome {
    pub pending_json: String,
    pub migration: Option<Migration>,
    /// Oldest first. Empty when another process holds them.
    pub events: Vec<LooseningEvent>,
}

impl LooseningEvent {
    pub(crate) fn from_request(e: &EventRequest) -> Self {
        let pending = (e.kind != RequestKind::Tightened).then(|| PendingLoosening {
            requested_at_ms: e.requested_at_ms,
            takes_effect_at_ms: e.takes_effect_at_ms,
            cancelled_at_ms: e.cancelled_at_ms,
            delay_secs: e.delay_secs,
            announces_request: Some(e.announces_request()),
        });
        LooseningEvent {
            id: e.id.clone(),
            changes: e
                .changes
                .iter()
                .map(|c| SettingChangeRecord {
                    key: c.key.clone(),
                    old_value: c.old.clone(),
                    new_value: c.new.clone(),
                })
                .collect(),
            pending,
        }
    }
}

// MARK: The steps

/// Runs `step` on the settings in force and the pending state, and returns
/// the new texts.
fn run<T, I: FnMut() -> String>(
    settings_json: &str,
    pending_json: &str,
    now_ms: i64,
    new_id: &mut I,
    step: impl FnOnce(&mut PendingState, &mut Choices, &mut I) -> T,
) -> Result<(T, LooseningState), FaroError> {
    let mut settings = IosSettings::parse(settings_json)?;
    let (mut pending, migration) = load_pending(pending_json, now_ms, new_id)?;
    let before = settings.choices();
    let mut choices = before.clone();
    let out = step(&mut pending, &mut choices, new_id);
    let changed = choices != before;
    if changed {
        settings.set_choices(&choices);
    }
    Ok((
        out,
        LooseningState {
            settings_json: if changed {
                settings.to_json()
            } else {
                settings_json.to_owned()
            },
            pending_json: dump(&pending),
            settings_changed: changed,
            migration,
        },
    ))
}

pub(crate) fn submit_with(
    settings_json: &str,
    pending_json: &str,
    draft_json: &str,
    now_ms: i64,
    new_id: &mut impl FnMut() -> String,
) -> Result<SubmitOutcome, FaroError> {
    let draft = IosSettings::parse(draft_json)?.choices();
    let (result, state) = run(settings_json, pending_json, now_ms, new_id, |p, c, id| {
        p.submit(&ios_schema(), Basis::InForce, &draft, c, now_ms, id)
    })?;
    Ok(SubmitOutcome {
        state,
        applied_now: result.applied_now.len() as u32,
        loosened_now: result.loosened_now.len() as u32,
        superseded: result.superseded.len() as u32,
        waiting: result
            .waiting
            .iter()
            .map(WaitingLoosening::from_item)
            .collect(),
    })
}

/// The member saved their choices: `draft_json` is the settings they want.
/// What blocks more applies now; what blocks less waits for the delay in
/// force. Whatever was due is applied first.
#[uniffi::export]
pub fn ios_submit(
    settings_json: String,
    pending_json: String,
    draft_json: String,
    now_ms: i64,
) -> Result<SubmitOutcome, FaroError> {
    submit_with(
        &settings_json,
        &pending_json,
        &draft_json,
        now_ms,
        &mut random_id,
    )
}

/// What saving a draft would do, before it is saved.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DiffPreview {
    /// Blocks more: applies at once.
    pub tightening: Vec<SettingChangeRecord>,
    /// Blocks less: waits for the delay.
    pub loosening: Vec<SettingChangeRecord>,
}

/// The changes from the settings in force to `draft_json`, for the
/// Choices screen's list of what saving would do. Nothing is saved.
#[uniffi::export]
pub fn ios_diff(settings_json: String, draft_json: String) -> Result<DiffPreview, FaroError> {
    let old = IosSettings::parse(&settings_json)?.choices();
    let new = IosSettings::parse(&draft_json)?.choices();
    let d = Diff::between(&ios_schema(), &old, &new);
    Ok(DiffPreview {
        tightening: d.tightening.iter().map(record).collect(),
        loosening: d.loosening.iter().map(record).collect(),
    })
}

/// Applies every loosening whose time has come. Safe to call from every
/// process every time: when nothing is due, `settings_changed` is false.
#[uniffi::export]
pub fn ios_apply_due(
    settings_json: String,
    pending_json: String,
    now_ms: i64,
) -> Result<LooseningState, FaroError> {
    run(
        &settings_json,
        &pending_json,
        now_ms,
        &mut random_id,
        |p, c, id| p.apply_due(c, now_ms, id),
    )
    .map(|(_, s)| s)
}

/// Cancels a waiting loosening, if its time hasn't come.
#[uniffi::export]
pub fn ios_cancel(
    settings_json: String,
    pending_json: String,
    id: String,
    now_ms: i64,
) -> Result<CancelOutcome, FaroError> {
    let (result, state) = run(
        &settings_json,
        &pending_json,
        now_ms,
        &mut random_id,
        |p, c, new_id| p.cancel(&id, c, now_ms, new_id),
    )?;
    Ok(CancelOutcome {
        state,
        result: match result {
            CancelResult::Cancelled => CancelKind::Cancelled,
            CancelResult::AlreadyApplied => CancelKind::AlreadyApplied,
            CancelResult::NotFound => CancelKind::NotFound,
        },
    })
}

/// The loosenings that wait, soonest first, for the Choices screen.
#[uniffi::export]
pub fn ios_waiting(pending_json: String, now_ms: i64) -> Result<Vec<WaitingLoosening>, FaroError> {
    let (state, _) = load_pending(&pending_json, now_ms, &mut random_id)?;
    let mut items: Vec<&PendingChange> = state.items.iter().collect();
    items.sort_by_key(|i| (i.takes_effect_at_ms, i.id.clone()));
    Ok(items.into_iter().map(WaitingLoosening::from_item).collect())
}

/// Whether `pending_json` is a file the old Swift code wrote, so the
/// caller can keep it as `pending.json.v1` before saving the new one.
#[uniffi::export]
pub fn ios_pending_is_old_format(pending_json: String) -> bool {
    serde_json::from_str::<Value>(&pending_json).is_ok_and(|v| is_v1(&v))
}

/// Takes the events nobody else is sending, marking them claimed. Record
/// each with [`crate::FaroCore::record_settings_change`], then complete it,
/// or release it if it can be tried again.
#[uniffi::export]
pub fn ios_claim_events(pending_json: String, now_ms: i64) -> Result<ClaimOutcome, FaroError> {
    let (mut state, migration) = load_pending(&pending_json, now_ms, &mut random_id)?;
    let events = state.claim_events(now_ms);
    Ok(ClaimOutcome {
        pending_json: dump(&state),
        migration,
        events: events.iter().map(LooseningEvent::from_request).collect(),
    })
}

/// Drops events that were recorded.
#[uniffi::export]
pub fn ios_complete_events(
    pending_json: String,
    ids: Vec<String>,
    now_ms: i64,
) -> Result<String, FaroError> {
    let (mut state, _) = load_pending(&pending_json, now_ms, &mut random_id)?;
    state.complete(&ids.into_iter().collect());
    Ok(dump(&state))
}

/// Lets go of claims after a failed record, so the next process retries.
#[uniffi::export]
pub fn ios_release_events(
    pending_json: String,
    ids: Vec<String>,
    now_ms: i64,
) -> Result<String, FaroError> {
    let (mut state, _) = load_pending(&pending_json, now_ms, &mut random_id)?;
    state.release(&ids.into_iter().collect());
    Ok(dump(&state))
}
