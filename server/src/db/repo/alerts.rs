//! `alerts`: things allies may need to be told about.
//!
//! Rows are written by ingest (stage A) and fanned out to `notifications` by
//! the stage-B notifier, which picks up rows with `dispatched_at IS NULL`.
//! `detail` is a short machine code (e.g. `"missing 3..=7"`), never content.

use crate::tokens::new_hex_id;
use faro_proto::{DeviceId, Urgency, UserId};
use sqlx::{Any, Executor};

/// Who raised the alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertSource {
    /// Mirrors an uploaded event; `kind` is an `EventKind`.
    Device,
    /// Raised by the instance; `kind` is a `ServerAlertKind`.
    Server,
}

impl AlertSource {
    pub fn as_str(self) -> &'static str {
        match self {
            AlertSource::Device => "device",
            AlertSource::Server => "server",
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewAlert<'a> {
    pub member_id: &'a UserId,
    pub device_id: Option<&'a DeviceId>,
    pub source: AlertSource,
    pub kind: &'a str,
    pub urgency: Urgency,
    pub event_seq: Option<i64>,
    pub detail: Option<String>,
    /// Alerts with the same key are recorded once. Used so a device retrying
    /// the same bad upload does not page its allies every minute.
    pub dedupe_key: Option<String>,
    pub now_ms: i64,
}

/// Insert an alert. Returns false if an alert with the same dedupe key exists.
pub async fn insert<'e>(
    e: impl Executor<'e, Database = Any>,
    a: &NewAlert<'_>,
) -> Result<bool, sqlx::Error> {
    insert_with_extra_recipient(e, a, None).await
}

/// Like [`insert`], with one recipient beyond the member and their current
/// allies: the ally who was just removed must be told although they are no
/// longer an ally (§3.7).
pub async fn insert_with_extra_recipient<'e>(
    e: impl Executor<'e, Database = Any>,
    a: &NewAlert<'_>,
    extra_recipient: Option<&UserId>,
) -> Result<bool, sqlx::Error> {
    insert_routed(e, a, extra_recipient, None, None).await
}

/// An alert that only tells `recipient`: it is in no feed, and neither the
/// member nor their other allies are notified of it. Used when one act ends
/// several links at once (a member replacing their keys, PROTOCOL.md §4.3):
/// each ally is told through one of these, and the member's feed gets one
/// ordinary alert for all of them.
pub async fn insert_for_recipient_only<'e>(
    e: impl Executor<'e, Database = Any>,
    a: &NewAlert<'_>,
    recipient: &UserId,
) -> Result<bool, sqlx::Error> {
    insert_row(e, a, Some(recipient), None, None, true).await
}

/// The most general insert: `extra_recipient` is told in addition to the
/// member and their active allies; `skip_recipient` is an ally who is *not*
/// told through this alert (the ally just added, who gets their own notice).
/// The member themself is never skipped (see [`crate::notify`]). `about` is
/// the account the alert concerns when that is not the member (the ally
/// whose account was disabled); notifications name them.
pub async fn insert_routed<'e>(
    e: impl Executor<'e, Database = Any>,
    a: &NewAlert<'_>,
    extra_recipient: Option<&UserId>,
    skip_recipient: Option<&UserId>,
    about: Option<&UserId>,
) -> Result<bool, sqlx::Error> {
    insert_row(e, a, extra_recipient, skip_recipient, about, false).await
}

async fn insert_row<'e>(
    e: impl Executor<'e, Database = Any>,
    a: &NewAlert<'_>,
    extra_recipient: Option<&UserId>,
    skip_recipient: Option<&UserId>,
    about: Option<&UserId>,
    extra_only: bool,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query(
        "INSERT INTO alerts (id, member_id, device_id, source, kind, urgency, event_seq, detail,
                             dedupe_key, created_at, extra_recipient_id, skip_recipient_id,
                             about_user_id, extra_only)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         ON CONFLICT (dedupe_key) DO NOTHING",
    )
    .bind(new_hex_id())
    .bind(a.member_id.as_str())
    .bind(a.device_id.map(|d| d.as_str().to_owned()))
    .bind(a.source.as_str())
    .bind(a.kind)
    .bind(a.urgency.as_str())
    .bind(a.event_seq)
    .bind(a.detail.clone())
    .bind(a.dedupe_key.clone())
    .bind(a.now_ms)
    .bind(extra_recipient.map(|u| u.as_str().to_owned()))
    .bind(skip_recipient.map(|u| u.as_str().to_owned()))
    .bind(about.map(|u| u.as_str().to_owned()))
    .bind(i64::from(extra_only))
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Whether an alert with this dedupe key exists.
pub async fn exists(e: &mut sqlx::AnyConnection, dedupe_key: &str) -> Result<bool, sqlx::Error> {
    let id: Option<String> = sqlx::query_scalar("SELECT id FROM alerts WHERE dedupe_key = $1")
        .bind(dedupe_key)
        .fetch_optional(e)
        .await?;
    Ok(id.is_some())
}

/// Count a repeat on the alert with this dedupe key: `repeat_count` goes up
/// and `detail` becomes `{base_detail};folded={n}`. Returns whether the
/// alert exists.
pub async fn bump_repeat<'e>(
    e: impl Executor<'e, Database = Any>,
    dedupe_key: &str,
    base_detail: &str,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query(
        "UPDATE alerts
         SET repeat_count = repeat_count + 1,
             detail = CAST($2 AS TEXT) || ';folded=' || CAST(repeat_count + 1 AS TEXT)
         WHERE dedupe_key = $1",
    )
    .bind(dedupe_key)
    .bind(base_detail)
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// A compact view of an alert row (used by tests and, later, the feed).
/// [`list_for_member`] lists the alerts a feed can show: not the ones that
/// only tell one recipient ([`insert_for_recipient_only`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertRow {
    pub member_id: String,
    pub device_id: Option<String>,
    pub source: String,
    pub kind: String,
    pub urgency: String,
    pub event_seq: Option<i64>,
    pub detail: Option<String>,
    pub created_at_ms: i64,
}

pub async fn list_for_member<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
) -> Result<Vec<AlertRow>, sqlx::Error> {
    use sqlx::Row;
    let rows = sqlx::query(
        "SELECT member_id, device_id, source, kind, urgency, event_seq, detail, created_at
         FROM alerts WHERE member_id = $1 AND extra_only = 0 ORDER BY created_at, id",
    )
    .bind(member.as_str())
    .fetch_all(e)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(AlertRow {
                member_id: r.try_get("member_id")?,
                device_id: r.try_get("device_id")?,
                source: r.try_get("source")?,
                kind: r.try_get("kind")?,
                urgency: r.try_get("urgency")?,
                event_seq: r.try_get("event_seq")?,
                detail: r.try_get("detail")?,
                created_at_ms: r.try_get("created_at")?,
            })
        })
        .collect()
}

/// An alert that has not yet been fanned out to notifications.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndispatchedAlert {
    pub id: String,
    pub member_id: UserId,
    pub device_id: Option<DeviceId>,
    pub source: String,
    pub kind: String,
    pub urgency: Urgency,
    pub extra_recipient: Option<UserId>,
    pub skip_recipient: Option<UserId>,
    /// Only `extra_recipient` is told ([`insert_for_recipient_only`]).
    pub extra_only: bool,
    pub created_at_ms: i64,
}

pub async fn undispatched<'e>(
    e: impl Executor<'e, Database = Any>,
    limit: i64,
) -> Result<Vec<UndispatchedAlert>, sqlx::Error> {
    use sqlx::Row;
    let rows = sqlx::query(
        "SELECT id, member_id, device_id, source, kind, urgency, extra_recipient_id,
                skip_recipient_id, extra_only, created_at FROM alerts
         WHERE dispatched_at IS NULL
         ORDER BY ROW_NUMBER() OVER (PARTITION BY member_id ORDER BY created_at, id),
                  created_at, id
         LIMIT $1",
    )
    .bind(limit)
    .fetch_all(e)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(UndispatchedAlert {
                id: r.try_get("id")?,
                member_id: UserId::new(r.try_get::<String, _>("member_id")?),
                device_id: r
                    .try_get::<Option<String>, _>("device_id")?
                    .map(DeviceId::new),
                source: r.try_get("source")?,
                kind: r.try_get("kind")?,
                urgency: super::parse_col(r, "urgency", Urgency::parse)?,
                extra_recipient: r
                    .try_get::<Option<String>, _>("extra_recipient_id")?
                    .map(UserId::new),
                skip_recipient: r
                    .try_get::<Option<String>, _>("skip_recipient_id")?
                    .map(UserId::new),
                extra_only: r.try_get::<i64, _>("extra_only")? != 0,
                created_at_ms: r.try_get("created_at")?,
            })
        })
        .collect()
}

pub async fn mark_dispatched<'e>(
    e: impl Executor<'e, Database = Any>,
    id: &str,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE alerts SET dispatched_at = $1 WHERE id = $2")
        .bind(now_ms)
        .bind(id)
        .execute(e)
        .await?;
    Ok(())
}
