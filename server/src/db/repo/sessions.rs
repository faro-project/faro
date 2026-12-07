//! `sessions`: a browser's sessions (a cookie) and an app's (a bearer
//! token), keyed by the keyed hash of the secret.

use super::parse_col;
use super::users::{self, User};
use sqlx::{Any, Executor, Row};

/// What holds a session. The two are never accepted in each other's place
/// ([`crate::auth::session`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionKind {
    /// A cookie in a browser.
    Browser,
    /// A bearer token held by Faro Ally.
    App,
}

impl SessionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionKind::Browser => "browser",
            SessionKind::App => "app",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "browser" => Some(SessionKind::Browser),
            "app" => Some(SessionKind::App),
            _ => None,
        }
    }
}

/// Length of a session's public id: a prefix of its keyed hash
/// ([`list_for_user`]).
pub const PUBLIC_ID_LEN: usize = 24;

pub async fn insert<'e>(
    e: impl Executor<'e, Database = Any>,
    id_hash: &str,
    user_id: &faro_proto::UserId,
    kind: SessionKind,
    label: Option<&str>,
    now_ms: i64,
    expires_at_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO sessions (id_hash, user_id, created_at, expires_at, last_seen_at, kind, label)
         VALUES ($1, $2, $3, $4, $3, $5, $6)",
    )
    .bind(id_hash)
    .bind(user_id.as_str())
    .bind(now_ms)
    .bind(expires_at_ms)
    .bind(kind.as_str())
    .bind(label)
    .execute(e)
    .await?;
    Ok(())
}

/// A live session's user, plus when the session was created and last
/// touched.
pub struct LiveSession {
    pub user: User,
    /// When the person signed in (deleting an account needs a recent one).
    pub created_at_ms: i64,
    pub last_seen_at_ms: i64,
    pub kind: SessionKind,
}

/// Look up an unexpired session whose user is not disabled. A person whose
/// account is being deleted can still sign in: they may cancel during the
/// hold (§12).
pub async fn lookup<'e>(
    e: impl Executor<'e, Database = Any>,
    id_hash: &str,
    now_ms: i64,
) -> Result<Option<LiveSession>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT u.id, u.email, u.display_name, u.is_admin, u.is_member, u.is_ally,
                u.disabled, u.created_at, u.deletion_requested_at, u.deletion_purge_after,
                u.deletion_started_at, u.deletion_by_admin, s.created_at AS session_created_at, s.last_seen_at,
                s.kind AS session_kind
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.id_hash = $1 AND s.expires_at > $2 AND u.disabled = 0",
    )
    .bind(id_hash)
    .bind(now_ms)
    .fetch_optional(e)
    .await?;
    match row {
        None => Ok(None),
        Some(r) => Ok(Some(LiveSession {
            user: users::from_row(&r)?,
            created_at_ms: r.try_get("session_created_at")?,
            last_seen_at_ms: r.try_get("last_seen_at")?,
            kind: parse_col(&r, "session_kind", SessionKind::parse)?,
        })),
    }
}

/// Record that the session was used. `extend_to_ms` also moves its expiry
/// (an app session lasts from its last use; a browser's is fixed).
pub async fn touch<'e>(
    e: impl Executor<'e, Database = Any>,
    id_hash: &str,
    now_ms: i64,
    extend_to_ms: Option<i64>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE sessions SET last_seen_at = $1, expires_at = COALESCE($3, expires_at)
         WHERE id_hash = $2",
    )
    .bind(now_ms)
    .bind(id_hash)
    .bind(extend_to_ms)
    .execute(e)
    .await?;
    Ok(())
}

/// One of a person's sessions, as they see it listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedSession {
    pub id_hash: String,
    pub kind: SessionKind,
    pub label: Option<String>,
    pub created_at_ms: i64,
    pub last_seen_at_ms: i64,
    /// A push registration hangs off this session.
    pub push: bool,
}

/// A person's unexpired sessions, most recently used first.
pub async fn list_for_user<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &faro_proto::UserId,
    now_ms: i64,
) -> Result<Vec<ListedSession>, sqlx::Error> {
    sqlx::query(
        "SELECT s.id_hash, s.kind, s.label, s.created_at, s.last_seen_at,
                CASE WHEN p.session_hash IS NULL THEN 0 ELSE 1 END AS push
         FROM sessions s LEFT JOIN push_registrations p ON p.session_hash = s.id_hash
         WHERE s.user_id = $1 AND s.expires_at > $2
         ORDER BY s.last_seen_at DESC, s.id_hash",
    )
    .bind(user.as_str())
    .bind(now_ms)
    .fetch_all(e)
    .await?
    .iter()
    .map(|r| {
        Ok(ListedSession {
            id_hash: r.try_get("id_hash")?,
            kind: parse_col(r, "kind", SessionKind::parse)?,
            label: r.try_get("label")?,
            created_at_ms: r.try_get("created_at")?,
            last_seen_at_ms: r.try_get("last_seen_at")?,
            push: r.try_get::<i64, _>("push")? != 0,
        })
    })
    .collect()
}

pub async fn delete<'e>(
    e: impl Executor<'e, Database = Any>,
    id_hash: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM sessions WHERE id_hash = $1")
        .bind(id_hash)
        .execute(e)
        .await?;
    Ok(())
}

/// End every session of a user except `keep` (they asked for their account
/// to be deleted from that one).
pub async fn delete_others_for_user<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &faro_proto::UserId,
    keep: &str,
) -> Result<u64, sqlx::Error> {
    let r = sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND id_hash <> $2")
        .bind(user.as_str())
        .bind(keep)
        .execute(e)
        .await?;
    Ok(r.rows_affected())
}

/// End every session of a user (their account was disabled).
pub async fn delete_for_user<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &faro_proto::UserId,
) -> Result<u64, sqlx::Error> {
    let r = sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user.as_str())
        .execute(e)
        .await?;
    Ok(r.rows_affected())
}
