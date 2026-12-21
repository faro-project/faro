//! `notifications` and `notification_prefs` (§5.4).
//!
//! A notification row records that one recipient should be (or, with status
//! `suppressed`, chose not to be) told about one alert, report or
//! [`admin_log`](super::admin_log) entry. Delivery state: `pending` → `sent`, or after [`crate::notify::policy::MAX_ATTEMPTS`]
//! failures `failed`. `last_error` holds a short machine code only (never a
//! server response, which could echo addresses).

use super::admin_log::{Action, Via};
use super::{parse_col, parse_opt_col};
use crate::notify::policy::{Choice, Choices, Mode, QuietHours};
use crate::tokens::new_hex_id;
use faro_proto::{DeviceId, Urgency, UserId};
use sqlx::{Any, Executor, Row};

/// What a notification is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Alert(String),
    Report(String),
    /// An admin log entry: a role change, told to the person and every
    /// other admin ([`crate::roles`]).
    AdminLog(String),
    /// A content-free notice about a group ([`super::group_notices`]).
    GroupNotice(String),
}

pub struct NewNotification<'a> {
    pub target: &'a Target,
    pub recipient: &'a UserId,
    pub urgency: Urgency,
    /// `None` records a suppressed (`off`) notification.
    pub mode: Option<Mode>,
    pub due_at_ms: i64,
    pub now_ms: i64,
    /// A push is owed from this time on: with the email if it is immediate,
    /// on its own otherwise. `None`: no push.
    pub push_due_at_ms: Option<i64>,
}

/// Insert unless this recipient already has a row for this target.
pub async fn insert<'e>(
    e: impl Executor<'e, Database = Any>,
    n: &NewNotification<'_>,
) -> Result<bool, sqlx::Error> {
    let (alert_id, report_id, log_id, group_notice_id) = match n.target {
        Target::Alert(a) => (Some(a.clone()), None, None, None),
        Target::Report(r) => (None, Some(r.clone()), None, None),
        Target::AdminLog(l) => (None, None, Some(l.clone()), None),
        Target::GroupNotice(g) => (None, None, None, Some(g.clone())),
    };
    let (status, mode) = match n.mode {
        None | Some(Mode::Off) => ("suppressed", Mode::Immediate),
        Some(m) => ("pending", m),
    };
    let r = sqlx::query(
        "INSERT INTO notifications (id, alert_id, report_id, admin_log_id, group_notice_id,
                                    recipient_id, channel, urgency, status, attempts,
                                    created_at, mode, due_at, next_attempt_at, push_due_at)
         VALUES ($1, $2, $3, $4, $11, $5, 'email', $6, $7, 0, $8, $9, $10, $10, $12)
         ON CONFLICT DO NOTHING",
    )
    .bind(new_hex_id())
    .bind(alert_id)
    .bind(report_id)
    .bind(log_id)
    .bind(n.recipient.as_str())
    .bind(n.urgency.as_str())
    .bind(status)
    .bind(n.now_ms)
    .bind(mode.as_str())
    .bind(n.due_at_ms)
    .bind(group_notice_id)
    .bind(n.push_due_at_ms)
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// A pending notification that is due, with everything needed to word it.
#[derive(Debug, Clone)]
pub struct DueNotification {
    pub id: String,
    pub recipient_id: UserId,
    pub recipient_email: String,
    /// The recipient's account is disabled: do not send.
    pub recipient_disabled: bool,
    /// The recipient is still entitled to hear about this member (they are
    /// the member, an active ally, or the alert's extra recipient). An ally
    /// removed after the row was queued is not. Always true for an admin
    /// log entry: its recipients were chosen when it was written.
    pub entitled: bool,
    /// The recipient was an active ally of the member when the alert was
    /// raised (whether or not they still are). A tamper-class alert raised
    /// then is still delivered after the link ends (#236).
    pub raised_while_ally: bool,
    /// The member, or for an admin log entry the account it is about.
    pub member_id: UserId,
    pub member_name: String,
    pub device_id: Option<DeviceId>,
    pub device_name: Option<String>,
    pub urgency: Urgency,
    pub attempts: i64,
    /// When the notification was queued.
    pub created_at_ms: i64,
    /// `Some((source, kind))` for alerts, `None` for reports.
    pub alert: Option<(String, String)>,
    /// This recipient is the alert's extra recipient (the removed ally).
    pub to_extra_recipient: bool,
    /// Display name of the account the alert is about, when that is not the
    /// member (the ally whose account was disabled or re-enabled).
    pub about_name: Option<String>,
    /// The alert's `detail` code (account-status emails take dates from it).
    pub alert_detail: Option<String>,
    /// When the alert was raised.
    pub alert_created_at_ms: Option<i64>,
    /// `Some` for an admin log entry.
    pub admin_log: Option<AdminLogNotice>,
    /// `Some` for a notice about a group.
    pub group_notice: Option<GroupNoticeInfo>,
    /// The push for this notification already went out ([`crate::push`]).
    pub pushed: bool,
    /// A push is still owed for it (`push_due_at`).
    pub push_owed: bool,
}

/// What a notification about a group needs to word it: never the group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupNoticeInfo {
    pub kind: String,
    /// A daily summary rather than one notice per change.
    pub summary: bool,
    /// The display name of the person who caused it, for the notices that
    /// name them (proposals); `None` once their account is deleted.
    pub actor_name: Option<String>,
    /// A meeting reminder's time (see `group_notices.detail`).
    pub detail: Option<String>,
}

/// What a notification about an admin log entry needs to word it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminLogNotice {
    pub action: Action,
    pub via: Via,
    /// The email address of the account it is about.
    pub user_email: String,
    /// The admin who did it, if any and not deleted since.
    pub actor_id: Option<UserId>,
    pub actor_name: Option<String>,
    /// What changed (`settings_changed` only).
    pub detail: Option<String>,
}

/// When `recipient` was last sent an immediate alert or report email about
/// `member`, if ever.
pub async fn last_immediate_sent<'e>(
    e: impl Executor<'e, Database = Any>,
    recipient: &UserId,
    member: &UserId,
) -> Result<Option<i64>, sqlx::Error> {
    let t: Option<i64> = sqlx::query_scalar(
        "SELECT MAX(n.sent_at) FROM notifications n
         LEFT JOIN alerts a ON a.id = n.alert_id
         LEFT JOIN reports rp ON rp.id = n.report_id
         WHERE n.recipient_id = $1 AND n.status = 'sent' AND n.mode = 'immediate'
           AND COALESCE(a.member_id, rp.member_id) = $2
           AND (a.extra_recipient_id IS NULL OR a.extra_recipient_id <> n.recipient_id)
           AND NOT (a.source = 'server' AND a.kind IN (
                'account_disabled', 'account_enabled', 'ally_disabled', 'ally_enabled',
                'account_deleted', 'ally_deleted', 'account_deletion_cancelled'))",
    )
    .bind(recipient.as_str())
    .bind(member.as_str())
    .fetch_one(e)
    .await?;
    Ok(t)
}

/// The `(alert source, kind, sent_at)` of every urgent alert email sent to
/// `recipient` about `member` at or after `since`.
pub async fn urgent_sent_since<'e>(
    e: impl Executor<'e, Database = Any>,
    recipient: &UserId,
    member: &UserId,
    since: i64,
) -> Result<Vec<(String, String, i64)>, sqlx::Error> {
    sqlx::query(
        "SELECT a.source AS source, a.kind AS kind, n.sent_at AS sent_at
         FROM notifications n JOIN alerts a ON a.id = n.alert_id
         WHERE n.recipient_id = $1 AND a.member_id = $2 AND n.status = 'sent'
           AND n.mode = 'immediate' AND n.urgency = 'urgent' AND n.sent_at >= $3",
    )
    .bind(recipient.as_str())
    .bind(member.as_str())
    .bind(since)
    .fetch_all(e)
    .await?
    .iter()
    .map(|r| {
        Ok((
            r.try_get("source")?,
            r.try_get("kind")?,
            r.try_get("sent_at")?,
        ))
    })
    .collect()
}

/// What [`due`] found.
#[derive(Debug, Default)]
pub struct DueBatch {
    pub rows: Vec<DueNotification>,
    /// Ids of due rows that could not be read (a value this binary doesn't
    /// know, after a downgrade). They are left to the caller, so one such
    /// row can't stop every other notification.
    pub unreadable: Vec<String>,
}

/// The columns and joins [`due`] and [`push_due`] read a due notification
/// with ([`due_row`]).
macro_rules! due_select {
    () => {
        "SELECT n.id, n.recipient_id, n.urgency, n.attempts, n.created_at, n.pushed_at,
                n.push_due_at,
                r.email AS recipient_email, r.disabled AS recipient_disabled,
                COALESCE(a.member_id, rp.member_id, al.user_id, gn.recipient_id) AS member_id,
                COALESCE(a.device_id, rp.device_id) AS device_id,
                a.source AS alert_source, a.kind AS alert_kind,
                a.detail AS alert_detail, a.created_at AS alert_created_at,
                a.extra_recipient_id,
                ROW_NUMBER() OVER (
                    PARTITION BY COALESCE(a.member_id, rp.member_id, al.user_id, gn.recipient_id)
                    ORDER BY n.created_at, n.id) AS rn,
                m.display_name AS member_name, m.email AS member_email, d.name AS device_name,
                ab.display_name AS about_name,
                al.action AS log_action, al.detail AS log_detail, al.via AS log_via, al.actor_id AS log_actor_id,
                act.display_name AS log_actor_name,
                gn.kind AS group_kind, gn.summary AS group_summary, gn.detail AS group_detail,
                gna.display_name AS group_actor_name,
                CASE WHEN n.admin_log_id IS NOT NULL
                       OR n.group_notice_id IS NOT NULL
                       OR n.recipient_id = COALESCE(a.member_id, rp.member_id)
                       OR n.recipient_id = a.extra_recipient_id
                       OR EXISTS (SELECT 1 FROM ally_links l
                                  WHERE l.member_id = COALESCE(a.member_id, rp.member_id)
                                    AND l.ally_id = n.recipient_id AND l.state = 'active')
                     THEN 1 ELSE 0 END AS entitled,
                CASE WHEN EXISTS (SELECT 1 FROM ally_links l
                                  WHERE l.member_id = a.member_id
                                    AND l.ally_id = n.recipient_id
                                    AND l.activated_at IS NOT NULL
                                    AND l.activated_at <= a.created_at
                                    AND (l.state = 'active' OR l.removed_at > a.created_at))
                     THEN 1 ELSE 0 END AS raised_while_ally
         FROM notifications n
         JOIN users r ON r.id = n.recipient_id
         LEFT JOIN alerts a ON a.id = n.alert_id
         LEFT JOIN reports rp ON rp.id = n.report_id
         LEFT JOIN admin_log al ON al.id = n.admin_log_id
         LEFT JOIN group_notices gn ON gn.id = n.group_notice_id
         LEFT JOIN users gna ON gna.id = gn.actor_id
         JOIN users m ON m.id = COALESCE(a.member_id, rp.member_id, al.user_id, gn.recipient_id)
         LEFT JOIN devices d ON d.id = COALESCE(a.device_id, rp.device_id)
         LEFT JOIN users ab ON ab.id = a.about_user_id
         LEFT JOIN users act ON act.id = al.actor_id
"
    };
}

/// Due pending notifications of one mode, **round-robin by member**: every
/// member's oldest row comes before any member's second, so one member's
/// flood cannot starve the others. Oldest first within a member.
pub async fn due<'e>(
    e: impl Executor<'e, Database = Any>,
    mode: Mode,
    now_ms: i64,
    limit: i64,
) -> Result<DueBatch, sqlx::Error> {
    let rows = sqlx::query(concat!(
        due_select!(),
        " WHERE n.status = 'pending' AND n.mode = $1 AND n.due_at <= $2
           AND n.next_attempt_at <= $2
         ORDER BY rn, n.created_at, n.id
         LIMIT $3"
    ))
    .bind(mode.as_str())
    .bind(now_ms)
    .bind(limit)
    .fetch_all(e)
    .await?;
    read_batch(&rows)
}

/// Notifications whose push is due and rides no email: their email is in
/// the digest, was switched off, or has gone. A pending immediate email
/// carries its own push ([`crate::notify::send_immediate`]). Round-robin by
/// member, as [`due`].
pub async fn push_due<'e>(
    e: impl Executor<'e, Database = Any>,
    now_ms: i64,
    limit: i64,
) -> Result<DueBatch, sqlx::Error> {
    let rows = sqlx::query(concat!(
        due_select!(),
        " WHERE n.push_due_at IS NOT NULL AND n.push_due_at <= $1 AND n.pushed_at IS NULL
           AND NOT (n.status = 'pending' AND n.mode = 'immediate')
         ORDER BY rn, n.created_at, n.id
         LIMIT $2"
    ))
    .bind(now_ms)
    .bind(limit)
    .fetch_all(e)
    .await?;
    read_batch(&rows)
}

fn read_batch(rows: &[sqlx::any::AnyRow]) -> Result<DueBatch, sqlx::Error> {
    let mut batch = DueBatch::default();
    for r in rows {
        match due_row(r) {
            Ok(n) => batch.rows.push(n),
            Err(e) => {
                let id: String = r.try_get("id")?;
                tracing::warn!(notification = %id, error = %e, "unreadable notification row");
                batch.unreadable.push(id);
            }
        }
    }
    Ok(batch)
}

fn due_row(r: &sqlx::any::AnyRow) -> Result<DueNotification, sqlx::Error> {
    let recipient_id = UserId::new(r.try_get::<String, _>("recipient_id")?);
    let extra: Option<String> = r.try_get("extra_recipient_id")?;
    let source: Option<String> = r.try_get("alert_source")?;
    let kind: Option<String> = r.try_get("alert_kind")?;
    let admin_log = match parse_opt_col(r, "log_action", Action::parse)? {
        None => None,
        Some(action) => Some(AdminLogNotice {
            action,
            via: parse_col(r, "log_via", Via::parse)?,
            user_email: r.try_get("member_email")?,
            actor_id: r
                .try_get::<Option<String>, _>("log_actor_id")?
                .map(UserId::new),
            actor_name: r.try_get("log_actor_name")?,
            detail: r.try_get("log_detail")?,
        }),
    };
    Ok(DueNotification {
        id: r.try_get("id")?,
        to_extra_recipient: extra.as_deref() == Some(recipient_id.as_str()),
        recipient_id,
        recipient_email: r.try_get("recipient_email")?,
        recipient_disabled: r.try_get::<i64, _>("recipient_disabled")? != 0,
        entitled: r.try_get::<i64, _>("entitled")? != 0,
        raised_while_ally: r.try_get::<i64, _>("raised_while_ally")? != 0,
        member_id: UserId::new(r.try_get::<String, _>("member_id")?),
        member_name: r.try_get("member_name")?,
        device_id: r
            .try_get::<Option<String>, _>("device_id")?
            .map(DeviceId::new),
        device_name: r.try_get("device_name")?,
        urgency: parse_col(r, "urgency", Urgency::parse)?,
        attempts: r.try_get("attempts")?,
        created_at_ms: r.try_get("created_at")?,
        alert: source.zip(kind),
        about_name: r.try_get("about_name")?,
        alert_detail: r.try_get("alert_detail")?,
        alert_created_at_ms: r.try_get("alert_created_at")?,
        admin_log,
        pushed: r.try_get::<Option<i64>, _>("pushed_at")?.is_some(),
        push_owed: r.try_get::<Option<i64>, _>("push_due_at")?.is_some(),
        group_notice: r
            .try_get::<Option<String>, _>("group_kind")?
            .map(|kind| {
                Ok::<_, sqlx::Error>(GroupNoticeInfo {
                    kind,
                    summary: r.try_get::<Option<i64>, _>("group_summary")?.unwrap_or(0) != 0,
                    actor_name: r.try_get("group_actor_name")?,
                    detail: r.try_get("group_detail")?,
                })
            })
            .transpose()?,
    })
}

pub async fn mark_sent<'e>(
    e: impl Executor<'e, Database = Any>,
    id: &str,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE notifications SET status = 'sent', sent_at = $1, attempts = attempts + 1,
                                  last_error = NULL, push_due_at = NULL
         WHERE id = $2 AND status = 'pending'",
    )
    .bind(now_ms)
    .bind(id)
    .execute(e)
    .await?;
    Ok(())
}

/// Record a failed attempt: schedule a retry at `next_attempt_at_ms`, or
/// give up (`failed`) when `give_up`.
pub async fn mark_attempt_failed<'e>(
    e: impl Executor<'e, Database = Any>,
    id: &str,
    error_code: &str,
    next_attempt_at_ms: i64,
    give_up: bool,
) -> Result<(), sqlx::Error> {
    let sql = if give_up {
        "UPDATE notifications SET attempts = attempts + 1, last_error = $1,
                                  next_attempt_at = $2, status = 'failed'
         WHERE id = $3 AND status = 'pending'"
    } else {
        "UPDATE notifications SET attempts = attempts + 1, last_error = $1,
                                  next_attempt_at = $2
         WHERE id = $3 AND status = 'pending'"
    };
    sqlx::query(sql)
        .bind(error_code)
        .bind(next_attempt_at_ms)
        .bind(id)
        .execute(e)
        .await?;
    Ok(())
}

/// Postpone a pending notification after a failure that was not its fault
/// (the instance's mail setup failed): records the code, leaves `attempts`
/// alone.
pub async fn postpone<'e>(
    e: impl Executor<'e, Database = Any>,
    id: &str,
    error_code: &str,
    next_attempt_at_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE notifications SET last_error = $1, next_attempt_at = $2
         WHERE id = $3 AND status = 'pending'",
    )
    .bind(error_code)
    .bind(next_attempt_at_ms)
    .bind(id)
    .execute(e)
    .await?;
    Ok(())
}

/// Push a pending notification's due time out (quiet hours).
pub async fn defer<'e>(
    e: impl Executor<'e, Database = Any>,
    id: &str,
    due_at_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE notifications SET due_at = $1 WHERE id = $2 AND status = 'pending'")
        .bind(due_at_ms)
        .bind(id)
        .execute(e)
        .await?;
    Ok(())
}

/// Drop a notification that must not be sent: its email, and any push it
/// still owes.
pub async fn suppress<'e>(
    e: impl Executor<'e, Database = Any>,
    id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE notifications
         SET status = CASE WHEN status = 'pending' THEN 'suppressed' ELSE status END,
             push_due_at = NULL
         WHERE id = $1",
    )
    .bind(id)
    .execute(e)
    .await?;
    Ok(())
}

/// Drop the push a notification still owes, and nothing else: its email
/// is left to the email's own rules.
pub async fn drop_push<'e>(
    e: impl Executor<'e, Database = Any>,
    id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE notifications SET push_due_at = NULL WHERE id = $1")
        .bind(id)
        .execute(e)
        .await?;
    Ok(())
}

/// Hold a push that rides no email until `at_ms` (quiet hours, or the
/// limit on pushes).
pub async fn defer_push<'e>(
    e: impl Executor<'e, Database = Any>,
    id: &str,
    at_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE notifications SET push_due_at = $1 WHERE id = $2 AND push_due_at IS NOT NULL",
    )
    .bind(at_ms)
    .bind(id)
    .execute(e)
    .await?;
    Ok(())
}

/// When `recipient` was last sent a push, if at or after `since_ms`.
pub async fn last_pushed<'e>(
    e: impl Executor<'e, Database = Any>,
    recipient: &UserId,
    since_ms: i64,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT MAX(pushed_at) FROM notifications WHERE recipient_id = $1 AND pushed_at >= $2",
    )
    .bind(recipient.as_str())
    .bind(since_ms)
    .fetch_one(e)
    .await
}

/// A pending notification about one member (see [`pending_about_member`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAbout {
    pub id: String,
    /// `Some((source, kind))` for an alert, `None` for a report.
    pub alert: Option<(String, String)>,
    pub urgency: Urgency,
}

/// `recipient`'s pending notifications about `member`'s alerts and reports,
/// and those that still owe a push, except the notice telling them about
/// their removal itself. When an ally's link ends,
/// [`crate::notify::link_ended`] suppresses those it shouldn't send any
/// more.
pub async fn pending_about_member<'e>(
    e: impl Executor<'e, Database = Any>,
    recipient: &UserId,
    member: &UserId,
) -> Result<Vec<PendingAbout>, sqlx::Error> {
    sqlx::query(
        "SELECT n.id, n.urgency, a.source AS alert_source, a.kind AS alert_kind
         FROM notifications n
         LEFT JOIN alerts a ON a.id = n.alert_id
         LEFT JOIN reports rp ON rp.id = n.report_id
         WHERE n.recipient_id = $1 AND (n.status = 'pending' OR n.push_due_at IS NOT NULL)
           AND ((a.member_id = $2
                 AND (a.extra_recipient_id IS NULL OR a.extra_recipient_id <> $1))
                OR rp.member_id = $2)",
    )
    .bind(recipient.as_str())
    .bind(member.as_str())
    .fetch_all(e)
    .await?
    .iter()
    .map(|r| {
        let source: Option<String> = r.try_get("alert_source")?;
        let kind: Option<String> = r.try_get("alert_kind")?;
        Ok(PendingAbout {
            id: r.try_get("id")?,
            alert: source.zip(kind),
            urgency: parse_col(r, "urgency", Urgency::parse)?,
        })
    })
    .collect()
}

/// Delivery failure counts for the admin overview (counts only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeliveryCounts {
    /// Gave up after the maximum number of attempts.
    pub failed: i64,
    /// Pending after at least one failed attempt.
    pub retrying: i64,
    pub pending: i64,
    pub sent: i64,
}

pub async fn delivery_counts<'e>(
    e: impl Executor<'e, Database = Any>,
) -> Result<DeliveryCounts, sqlx::Error> {
    let r = sqlx::query(
        "SELECT
            COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0) AS failed,
            COALESCE(SUM(CASE WHEN status = 'pending' AND attempts > 0 THEN 1 ELSE 0 END), 0)
                AS retrying,
            COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0) AS pending,
            COALESCE(SUM(CASE WHEN status = 'sent' THEN 1 ELSE 0 END), 0) AS sent
         FROM notifications",
    )
    .fetch_one(e)
    .await?;
    Ok(DeliveryCounts {
        failed: r.try_get("failed")?,
        retrying: r.try_get("retrying")?,
        pending: r.try_get("pending")?,
        sent: r.try_get("sent")?,
    })
}

/// A person's stored default, per urgency; the built-in choice where
/// nothing is stored.
pub async fn get_default<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
) -> Result<Choices, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT urgency, email_mode, push FROM notification_defaults WHERE user_id = $1",
    )
    .bind(user.as_str())
    .fetch_all(e)
    .await?;
    let mut c = Choices::builtin();
    for r in &rows {
        let (u, choice) = choice_row(r)?;
        c.set(u, choice);
    }
    Ok(c)
}

fn choice_row(r: &sqlx::any::AnyRow) -> Result<(Urgency, Choice), sqlx::Error> {
    Ok((
        parse_col(r, "urgency", Urgency::parse)?,
        Choice {
            email: parse_col(r, "email_mode", Mode::parse)?,
            push: r.try_get::<i64, _>("push")? != 0,
        },
    ))
}

/// Every exception `user` has, by member, in member id order. An exception
/// is stored with all three urgencies; a missing row (which nothing writes)
/// would take the built-in choice.
pub async fn exceptions_of<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
) -> Result<Vec<(UserId, Choices)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT member_id, urgency, email_mode, push FROM notification_exceptions
         WHERE user_id = $1 ORDER BY member_id",
    )
    .bind(user.as_str())
    .fetch_all(e)
    .await?;
    let mut out: Vec<(UserId, Choices)> = Vec::new();
    for r in &rows {
        let member = UserId::new(r.try_get::<String, _>("member_id")?);
        let (u, choice) = choice_row(r)?;
        match out.last_mut() {
            Some((m, c)) if *m == member => c.set(u, choice),
            _ => {
                let mut c = Choices::builtin();
                c.set(u, choice);
                out.push((member, c));
            }
        }
    }
    Ok(out)
}

/// What applies to `user` hearing about `member`: their exception for
/// `member` if they have one, else their default. One query.
pub async fn choices_for<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
    member: &UserId,
) -> Result<Choices, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT 1 AS exception, urgency, email_mode, push FROM notification_exceptions
         WHERE user_id = $1 AND member_id = $2
         UNION ALL
         SELECT 0 AS exception, urgency, email_mode, push FROM notification_defaults
         WHERE user_id = $1",
    )
    .bind(user.as_str())
    .bind(member.as_str())
    .fetch_all(e)
    .await?;
    let mut default = Choices::builtin();
    let mut exception: Option<Choices> = None;
    for r in &rows {
        let (u, choice) = choice_row(r)?;
        if r.try_get::<i64, _>("exception")? != 0 {
            exception
                .get_or_insert_with(Choices::builtin)
                .set(u, choice);
        } else {
            default.set(u, choice);
        }
    }
    Ok(crate::notify::policy::resolve(default, exception))
}

/// A person's quiet hours, if they set any. They hold emails and pushes
/// about everyone alike.
pub async fn get_quiet<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
) -> Result<Option<QuietHours>, sqlx::Error> {
    let Some(r) = sqlx::query(
        "SELECT start_min, end_min, tz_offset_min, tz_name FROM notification_quiet_hours
         WHERE user_id = $1",
    )
    .bind(user.as_str())
    .fetch_optional(e)
    .await?
    else {
        return Ok(None);
    };
    let q = QuietHours {
        start_min: u16::try_from(r.try_get::<i64, _>("start_min")?).unwrap_or(0),
        end_min: u16::try_from(r.try_get::<i64, _>("end_min")?).unwrap_or(0),
        tz_offset_min: i16::try_from(r.try_get::<i64, _>("tz_offset_min")?).unwrap_or(0),
        time_zone: r.try_get("tz_name")?,
    };
    // Stored values were validated on write; anything else is corruption
    // and is ignored rather than mis-scheduling mail.
    Ok(q.is_valid().then_some(q))
}

/// Replace a person's default (all three urgencies).
pub async fn put_default(
    conn: &mut sqlx::AnyConnection,
    user: &UserId,
    c: &Choices,
) -> Result<(), sqlx::Error> {
    for u in [Urgency::Urgent, Urgency::Normal, Urgency::None] {
        let choice = c.get(u);
        sqlx::query(
            "INSERT INTO notification_defaults (user_id, urgency, email_mode, push)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (user_id, urgency) DO UPDATE SET
                email_mode = excluded.email_mode, push = excluded.push",
        )
        .bind(user.as_str())
        .bind(u.as_str())
        .bind(choice.email.as_str())
        .bind(i64::from(choice.push))
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Create or replace `user`'s exception for `member` (all three urgencies).
pub async fn put_exception(
    conn: &mut sqlx::AnyConnection,
    user: &UserId,
    member: &UserId,
    c: &Choices,
) -> Result<(), sqlx::Error> {
    for u in [Urgency::Urgent, Urgency::Normal, Urgency::None] {
        let choice = c.get(u);
        sqlx::query(
            "INSERT INTO notification_exceptions (user_id, member_id, urgency, email_mode, push)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (user_id, member_id, urgency) DO UPDATE SET
                email_mode = excluded.email_mode, push = excluded.push",
        )
        .bind(user.as_str())
        .bind(member.as_str())
        .bind(u.as_str())
        .bind(choice.email.as_str())
        .bind(i64::from(choice.push))
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Remove `user`'s exception for `member`: they follow the default again.
pub async fn delete_exception<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
    member: &UserId,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM notification_exceptions WHERE user_id = $1 AND member_id = $2")
        .bind(user.as_str())
        .bind(member.as_str())
        .execute(e)
        .await?;
    Ok(())
}

/// Set or clear a person's quiet hours.
pub async fn put_quiet<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
    quiet: Option<&QuietHours>,
) -> Result<(), sqlx::Error> {
    match quiet {
        None => {
            sqlx::query("DELETE FROM notification_quiet_hours WHERE user_id = $1")
                .bind(user.as_str())
                .execute(e)
                .await?;
        }
        Some(q) => {
            sqlx::query(
                "INSERT INTO notification_quiet_hours
                     (user_id, start_min, end_min, tz_offset_min, tz_name)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (user_id) DO UPDATE SET
                    start_min = excluded.start_min, end_min = excluded.end_min,
                    tz_offset_min = excluded.tz_offset_min, tz_name = excluded.tz_name",
            )
            .bind(user.as_str())
            .bind(i64::from(q.start_min))
            .bind(i64::from(q.end_min))
            .bind(i64::from(q.tz_offset_min))
            .bind(q.time_zone.clone())
            .execute(e)
            .await?;
        }
    }
    Ok(())
}
