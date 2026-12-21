//! `push_registrations`: where to wake Faro Ally on a phone
//! (docs/ALLY-APP-PLAN.md §3.6).
//!
//! One row per app session, deleted with it (`ON DELETE CASCADE`). The
//! `handle` is sealed by the push relay: the instance stores it and hands it
//! back, and can read nothing from it.

use super::parse_col;
use faro_proto::push::PushPlatform;
use faro_proto::UserId;
use sqlx::{Any, Executor, Row};

/// Create or replace the registration of one app session.
pub async fn upsert<'e>(
    e: impl Executor<'e, Database = Any>,
    session_hash: &str,
    user: &UserId,
    platform: PushPlatform,
    handle: &str,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO push_registrations
             (session_hash, user_id, platform, handle, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $5)
         ON CONFLICT (session_hash) DO UPDATE
            SET platform = excluded.platform, handle = excluded.handle,
                updated_at = excluded.updated_at, failures = 0",
    )
    .bind(session_hash)
    .bind(user.as_str())
    .bind(platform.as_str())
    .bind(handle)
    .bind(now_ms)
    .execute(e)
    .await?;
    Ok(())
}

/// The platform of a session's registration, if it has one.
pub async fn platform_of<'e>(
    e: impl Executor<'e, Database = Any>,
    session_hash: &str,
) -> Result<Option<PushPlatform>, sqlx::Error> {
    sqlx::query("SELECT platform FROM push_registrations WHERE session_hash = $1")
        .bind(session_hash)
        .fetch_optional(e)
        .await?
        .map(|r| parse_col(&r, "platform", PushPlatform::parse))
        .transpose()
}

/// Remove a session's registration. True if there was one.
pub async fn delete<'e>(
    e: impl Executor<'e, Database = Any>,
    session_hash: &str,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query("DELETE FROM push_registrations WHERE session_hash = $1")
        .bind(session_hash)
        .execute(e)
        .await?;
    Ok(r.rows_affected() == 1)
}

/// A phone with push on, as its owner sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Phone {
    pub session_hash: String,
    /// The app's own name for itself (`sessions.label`).
    pub label: Option<String>,
    pub platform: PushPlatform,
    /// When push was turned on (a registration replaced for the same
    /// session keeps its time).
    pub created_at_ms: i64,
}

/// The registrations of a person's live app sessions, oldest first.
pub async fn phones_of<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
    now_ms: i64,
) -> Result<Vec<Phone>, sqlx::Error> {
    sqlx::query(
        "SELECT p.session_hash, p.platform, p.created_at, s.label
         FROM push_registrations p
         JOIN sessions s ON s.id_hash = p.session_hash
         WHERE p.user_id = $1 AND s.expires_at > $2 AND s.kind = 'app'
         ORDER BY p.created_at, p.session_hash",
    )
    .bind(user.as_str())
    .bind(now_ms)
    .fetch_all(e)
    .await?
    .iter()
    .map(|r| {
        Ok(Phone {
            session_hash: r.try_get("session_hash")?,
            label: r.try_get("label")?,
            platform: parse_col(r, "platform", PushPlatform::parse)?,
            created_at_ms: r.try_get("created_at")?,
        })
    })
    .collect()
}

/// A registration to send to.
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    pub session_hash: String,
    pub handle: String,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Target { .. }")
    }
}

/// The registrations of a person's live app sessions: unexpired, and the
/// account not disabled.
pub async fn live_for_user<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
    now_ms: i64,
) -> Result<Vec<Target>, sqlx::Error> {
    sqlx::query(
        "SELECT p.session_hash, p.handle
         FROM push_registrations p
         JOIN sessions s ON s.id_hash = p.session_hash
         JOIN users u ON u.id = p.user_id
         WHERE p.user_id = $1 AND s.expires_at > $2 AND s.kind = 'app' AND u.disabled = 0
         ORDER BY p.created_at, p.session_hash",
    )
    .bind(user.as_str())
    .bind(now_ms)
    .fetch_all(e)
    .await?
    .iter()
    .map(|r| {
        Ok(Target {
            session_hash: r.try_get("session_hash")?,
            handle: r.try_get("handle")?,
        })
    })
    .collect()
}

pub async fn mark_sent<'e>(
    e: impl Executor<'e, Database = Any>,
    session_hash: &str,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE push_registrations SET last_sent_at = $1, failures = 0 WHERE session_hash = $2",
    )
    .bind(now_ms)
    .bind(session_hash)
    .execute(e)
    .await?;
    Ok(())
}

pub async fn mark_failed<'e>(
    e: impl Executor<'e, Database = Any>,
    session_hash: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE push_registrations SET failures = failures + 1 WHERE session_hash = $1")
        .bind(session_hash)
        .execute(e)
        .await?;
    Ok(())
}

/// Record that the push for these notifications went out (or was tried).
pub async fn mark_notification_pushed<'e>(
    e: impl Executor<'e, Database = Any>,
    notification_id: &str,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE notifications SET pushed_at = $1, push_due_at = NULL
         WHERE id = $2 AND pushed_at IS NULL",
    )
    .bind(now_ms)
    .bind(notification_id)
    .execute(e)
    .await?;
    Ok(())
}
