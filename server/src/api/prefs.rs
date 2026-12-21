//! Notification settings (§5.4) and a member's own retention choice (§8).
//!
//! `GET|PUT /v1/me/notification-settings`: everything about how the caller
//! hears about people, for any signed-in session. A **default** (per
//! urgency an email mode, `immediate` / `digest` / `off`, and a push
//! switch), **one set of quiet hours**, and an **exception** for any one
//! person they hear about (themself, or a member they have a live link
//! to), which replaces the default for alerts about that person. The reply
//! also lists those people, so a page needs no second call, and which of
//! the caller's phones have push on. `off` may be stored for any urgency,
//! but tamper-class alerts are still delivered in the digest
//! ([`crate::notify::policy::delivery`]), whatever push does; the reply
//! says so (`tamper_minimum`). Turning push on for a phone stays with that
//! phone's own app session (`/v1/me/push-registration`).
//!
//! `GET|PUT /v1/me/notification-prefs?member_id=…`: the older view of one
//! member, kept for pages bundled in older Faro Ally apps. `GET` gives the
//! email modes that apply to that member now (their exception, else the
//! default) and the caller's one set of quiet hours. `PUT` changes the
//! exception for that member, starting from what applies: each urgency it
//! names takes that email mode, with push on exactly when it is
//! `immediate` (what those pages promise); urgencies it leaves out keep
//! their choice. If the result is the default, the exception is removed.
//! Its `quiet_hours` sets the caller's one set, for everyone: those pages
//! show the one set and send it back as they found it.
//!
//! `GET|PUT /v1/me/retention`: a member may shorten (never lengthen) how
//! long their data is kept, within [`crate::retention::MIN_MEMBER_DAYS`].
//! Shortening any window raises a normal-urgency `member_settings_changed`
//! alert, so allies learn that less history will be kept, just as they
//! learn about a device's `settings_change`.

use super::ApiJson;
use crate::auth::session::SessionUser;
use crate::config::RetentionConfig;
use crate::db::repo::alerts::{self, AlertSource, NewAlert};
use crate::db::repo::{allies, notifications, push};
use crate::error::{AppError, AppResult};
use crate::notify::policy::{Choice, Choices, Mode, QuietHours};
use crate::retention::{self, RetentionOverride};
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::Json;
use faro_proto::api::ServerAlertKind;
use faro_proto::push::PushPlatform;
use faro_proto::{Urgency, UserId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Deserialize)]
pub struct PrefsQuery {
    pub member_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationPrefs {
    pub member_id: UserId,
    pub urgent: Mode,
    pub normal: Mode,
    pub none: Mode,
    pub quiet_hours: Option<QuietHours>,
    /// Tamper alerts (uninstall, permission revoked, chain gap, missed
    /// check-in, invalid signature, ally removed) are never dropped: with
    /// `off` they still arrive in the digest.
    pub tamper_minimum: Mode,
}

/// Patch-style: a field left out keeps its stored value. For
/// `quiet_hours`, `null` clears them and leaving it out keeps them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutPrefs {
    pub member_id: String,
    pub urgent: Option<Mode>,
    pub normal: Option<Mode>,
    pub none: Option<Mode>,
    /// `None`: left out; `Some(None)`: `null`.
    #[serde(default, deserialize_with = "present")]
    pub quiet_hours: Option<Option<QuietHours>>,
}

/// A field that is present (even as `null`) is `Some`.
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// The caller may choose how they hear about `member`: themself, or a
/// member they have a live link to. Anyone else is a 404.
async fn authorize(state: &AppState, caller: &UserId, member: &str) -> AppResult<UserId> {
    let member = UserId::new(member);
    if !member.is_well_formed() {
        return Err(AppError::NotFound);
    }
    if *caller == member
        || allies::live_state(state.db().pool(), &member, caller)
            .await?
            .is_some()
    {
        Ok(member)
    } else {
        Err(AppError::NotFound)
    }
}

fn check_quiet(q: Option<&Option<QuietHours>>) -> AppResult<()> {
    if let Some(Some(q)) = q {
        if !q.is_valid() {
            return Err(AppError::bad_request(
                "invalid_quiet_hours",
                "quiet hours need minutes in 0..1440, an offset within ±14 hours, and a time zone name this server knows (such as America/Chicago) if one is given",
            ));
        }
    }
    Ok(())
}

async fn current(state: &AppState, user: &UserId, member: UserId) -> AppResult<NotificationPrefs> {
    let pool = state.db().pool();
    let c = notifications::choices_for(pool, user, &member).await?;
    Ok(NotificationPrefs {
        urgent: c.urgent.email,
        normal: c.normal.email,
        none: c.none.email,
        quiet_hours: notifications::get_quiet(pool, user).await?,
        tamper_minimum: Mode::Digest,
        member_id: member,
    })
}

/// `GET /v1/me/notification-prefs?member_id=`
pub async fn get_prefs(
    State(state): State<AppState>,
    s: SessionUser,
    Query(q): Query<PrefsQuery>,
) -> AppResult<Json<NotificationPrefs>> {
    let member = authorize(&state, &s.user.id, &q.member_id).await?;
    Ok(Json(current(&state, &s.user.id, member).await?))
}

/// `PUT /v1/me/notification-prefs` (module docs).
pub async fn put_prefs(
    State(state): State<AppState>,
    s: SessionUser,
    ApiJson(req): ApiJson<PutPrefs>,
) -> AppResult<Json<NotificationPrefs>> {
    let me = &s.user.id;
    let member = authorize(&state, me, &req.member_id).await?;
    check_quiet(req.quiet_hours.as_ref())?;
    let mut tx = state.db().begin_write().await?;
    let default = notifications::get_default(&mut *tx, me).await?;
    let mut c = notifications::choices_for(&mut *tx, me, &member).await?;
    for (u, email) in [
        (Urgency::Urgent, req.urgent),
        (Urgency::Normal, req.normal),
        (Urgency::None, req.none),
    ] {
        if let Some(email) = email {
            c.set(
                u,
                Choice {
                    email,
                    push: email == Mode::Immediate,
                },
            );
        }
    }
    if c == default {
        notifications::delete_exception(&mut *tx, me, &member).await?;
    } else {
        notifications::put_exception(&mut tx, me, &member, &c).await?;
    }
    if let Some(q) = &req.quiet_hours {
        notifications::put_quiet(&mut *tx, me, q.as_ref()).await?;
    }
    tx.commit().await?;
    Ok(Json(current(&state, me, member).await?))
}

/// Someone the caller hears about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Person {
    pub id: UserId,
    pub display_name: String,
    /// The caller themself.
    pub you: bool,
}

/// An exception: how the caller hears about one person instead of the
/// default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exception {
    pub member_id: UserId,
    pub urgent: Choice,
    pub normal: Choice,
    pub none: Choice,
}

/// One of the caller's phones with push on: a Faro Ally app session with
/// a push registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Phone {
    /// The app's own name for itself ("Faro Ally on Sam's phone"), as in
    /// `GET /v1/me/sessions`. Shown, never trusted.
    pub label: Option<String>,
    pub platform: PushPlatform,
    /// When push was turned on for it.
    pub since_ms: i64,
    /// The session making this request.
    pub this_session: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushView {
    /// The instance has a push relay.
    pub available: bool,
    pub phones: Vec<Phone>,
}

/// `GET /v1/me/notification-settings`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationSettings {
    pub default: Choices,
    pub quiet_hours: Option<QuietHours>,
    /// For people in `people` only, in that order.
    pub exceptions: Vec<Exception>,
    /// The caller first, then each member they have a live link to.
    pub people: Vec<Person>,
    /// The least a tamper-class alert gets, whatever is chosen: the digest.
    pub tamper_minimum: Mode,
    pub push: PushView,
}

/// A change to one urgency: a field left out keeps its value.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChoicePatch {
    pub email: Option<Mode>,
    pub push: Option<bool>,
}

/// A change to a default or an exception: an urgency left out keeps its
/// choice.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChoicesPatch {
    pub urgent: Option<ChoicePatch>,
    pub normal: Option<ChoicePatch>,
    pub none: Option<ChoicePatch>,
}

impl ChoicesPatch {
    fn apply(&self, mut c: Choices) -> Choices {
        for (u, p) in [
            (Urgency::Urgent, self.urgent),
            (Urgency::Normal, self.normal),
            (Urgency::None, self.none),
        ] {
            let Some(p) = p else { continue };
            let mut choice = c.get(u);
            if let Some(email) = p.email {
                choice.email = email;
            }
            if let Some(push) = p.push {
                choice.push = push;
            }
            c.set(u, choice);
        }
        c
    }
}

/// Patch-style, like `PUT /v1/me/notification-prefs`: what is left out
/// keeps its value. `quiet_hours: null` clears them. In `exceptions`, a
/// member id mapped to `null` removes that exception (they follow the
/// default again); mapped to a change, it changes their exception, or
/// makes one starting from the default (after this request's change to
/// it).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutSettings {
    #[serde(default)]
    pub default: Option<ChoicesPatch>,
    /// `None`: left out; `Some(None)`: `null`.
    #[serde(default, deserialize_with = "present")]
    pub quiet_hours: Option<Option<QuietHours>>,
    #[serde(default)]
    pub exceptions: BTreeMap<String, Option<ChoicesPatch>>,
}

/// Most exceptions one `PUT` may change.
pub const MAX_EXCEPTION_CHANGES: usize = 200;

async fn settings(state: &AppState, s: &SessionUser) -> AppResult<NotificationSettings> {
    let pool = state.db().pool();
    let me = &s.user.id;
    let mut people = vec![Person {
        id: me.clone(),
        display_name: s.user.display_name.clone(),
        you: true,
    }];
    for l in allies::list_for_ally(pool, me).await? {
        if !people.iter().any(|p| p.id == l.member_id) {
            people.push(Person {
                id: l.member_id,
                display_name: l.other_display_name,
                you: false,
            });
        }
    }
    let stored = notifications::exceptions_of(pool, me).await?;
    let exceptions = people
        .iter()
        .filter_map(|p| {
            let (_, c) = stored.iter().find(|(m, _)| *m == p.id)?;
            Some(Exception {
                member_id: p.id.clone(),
                urgent: c.urgent,
                normal: c.normal,
                none: c.none,
            })
        })
        .collect();
    let phones = push::phones_of(pool, me, state.now_ms())
        .await?
        .into_iter()
        .map(|p| Phone {
            this_session: p.session_hash == s.session_hash,
            label: p.label,
            platform: p.platform,
            since_ms: p.created_at_ms,
        })
        .collect();
    Ok(NotificationSettings {
        default: notifications::get_default(pool, me).await?,
        quiet_hours: notifications::get_quiet(pool, me).await?,
        exceptions,
        people,
        tamper_minimum: Mode::Digest,
        push: PushView {
            available: state.config().push.relay_url.is_some(),
            phones,
        },
    })
}

/// `GET /v1/me/notification-settings`
pub async fn get_settings(
    State(state): State<AppState>,
    s: SessionUser,
) -> AppResult<Json<NotificationSettings>> {
    Ok(Json(settings(&state, &s).await?))
}

/// `PUT /v1/me/notification-settings` (module docs). All of it is checked
/// before anything is stored, and stored in one transaction.
pub async fn put_settings(
    State(state): State<AppState>,
    s: SessionUser,
    ApiJson(req): ApiJson<PutSettings>,
) -> AppResult<Json<NotificationSettings>> {
    let me = &s.user.id;
    check_quiet(req.quiet_hours.as_ref())?;
    if req.exceptions.len() > MAX_EXCEPTION_CHANGES {
        return Err(AppError::bad_request(
            "too_many_exceptions",
            "change at most 200 exceptions at a time",
        ));
    }
    let mut members = Vec::with_capacity(req.exceptions.len());
    for (id, change) in &req.exceptions {
        members.push((authorize(&state, me, id).await?, *change));
    }
    let mut tx = state.db().begin_write().await?;
    let mut default = notifications::get_default(&mut *tx, me).await?;
    if let Some(p) = &req.default {
        default = p.apply(default);
        notifications::put_default(&mut tx, me, &default).await?;
    }
    if let Some(q) = &req.quiet_hours {
        notifications::put_quiet(&mut *tx, me, q.as_ref()).await?;
    }
    let stored = notifications::exceptions_of(&mut *tx, me).await?;
    for (member, change) in members {
        match change {
            None => notifications::delete_exception(&mut *tx, me, &member).await?,
            Some(p) => {
                let base = stored
                    .iter()
                    .find(|(m, _)| *m == member)
                    .map_or(default, |(_, c)| *c);
                notifications::put_exception(&mut tx, me, &member, &p.apply(base)).await?;
            }
        }
    }
    tx.commit().await?;
    Ok(Json(settings(&state, &s).await?))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionView {
    /// The instance's windows (the maximum).
    pub instance: RetentionConfig,
    /// What the member chose (already clamped).
    pub chosen: RetentionOverride,
    /// What applies to the member's data.
    pub effective: RetentionConfig,
    /// The shortest window a member may choose.
    pub min_days: u32,
}

async fn retention_view(state: &AppState, member: &UserId) -> AppResult<RetentionView> {
    let instance = state.settings().retention;
    let chosen = retention::get_override(state, member).await?;
    Ok(RetentionView {
        effective: retention::effective(&instance, &chosen),
        instance,
        chosen,
        min_days: retention::MIN_MEMBER_DAYS,
    })
}

/// `GET /v1/me/retention`
pub async fn get_retention(
    State(state): State<AppState>,
    s: SessionUser,
) -> AppResult<Json<RetentionView>> {
    s.require_member()?;
    Ok(Json(retention_view(&state, &s.user.id).await?))
}

/// `PUT /v1/me/retention`: values are clamped into the allowed range and
/// stored clamped, so the response shows what will actually apply.
pub async fn put_retention(
    State(state): State<AppState>,
    s: SessionUser,
    ApiJson(req): ApiJson<RetentionOverride>,
) -> AppResult<Json<RetentionView>> {
    s.require_member()?;
    let instance = state.settings().retention;
    let eff = retention::effective(&instance, &req);
    let clamped = RetentionOverride {
        event_header_days: req.event_header_days.map(|_| eff.event_header_days),
        blob_days: req.blob_days.map(|_| eff.blob_days),
        alert_days: req.alert_days.map(|_| eff.alert_days),
    };
    let now = state.now_ms();
    let mut tx = state.db().begin_write().await?;
    let before = retention::effective(
        &instance,
        &retention::load_override(&mut *tx, &s.user.id).await?,
    );
    // A changed window applies to data received from now on only.
    let since = retention::load_since(&mut *tx, &s.user.id)
        .await?
        .after_change(&before, &eff, now);
    retention::store_override(&mut *tx, &s.user.id, &clamped, &since, now).await?;
    let shorter = retention::shortened(&before, &eff);
    if !shorter.is_empty() {
        let kind = ServerAlertKind::MemberSettingsChanged;
        alerts::insert(
            &mut *tx,
            &NewAlert {
                member_id: &s.user.id,
                device_id: None,
                source: AlertSource::Server,
                kind: kind.as_str(),
                urgency: kind.urgency(),
                event_seq: None,
                // Which windows got shorter: setting names, never content.
                detail: Some(format!("retention_shortened:{}", shorter.join(","))),
                dedupe_key: None,
                now_ms: now,
            },
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(retention_view(&state, &s.user.id).await?))
}
