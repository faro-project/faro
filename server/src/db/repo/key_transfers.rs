//! `key_transfers` (PROTOCOL.md §15.8): a seed sealed from one of a
//! person's devices to another. The rules are in
//! [`crate::api::key_transfers`].
//!
//! `sealed` is the only thing worth keeping secret, and it goes as soon as
//! it is served or expires ([`take`], [`clear_expired`]). The row's id and
//! times stay an hour, for the hourly limit ([`created_since`]); the
//! retention worker deletes them after ([`sweep`]).

use sqlx::{Any, Executor, Row};

use faro_proto::UserId;

/// Forget the sealed contents of every transfer that expired by `now_ms`.
pub async fn clear_expired<'e>(
    e: impl Executor<'e, Database = Any>,
    now_ms: i64,
) -> Result<u64, sqlx::Error> {
    let r = sqlx::query(
        "UPDATE key_transfers SET sealed = NULL WHERE sealed IS NOT NULL AND expires_at <= $1",
    )
    .bind(now_ms)
    .execute(e)
    .await?;
    Ok(r.rows_affected())
}

/// Whether `user` has a transfer waiting (stored, not served, not expired).
pub async fn has_waiting<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
    now_ms: i64,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "SELECT 1 AS x FROM key_transfers
         WHERE user_id = $1 AND sealed IS NOT NULL AND expires_at > $2",
    )
    .bind(user.as_str())
    .bind(now_ms)
    .fetch_optional(e)
    .await?
    .is_some())
}

/// The creation times of `user`'s transfers stored since `since_ms`,
/// oldest first.
pub async fn created_since<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
    since_ms: i64,
) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query(
        "SELECT created_at FROM key_transfers WHERE user_id = $1 AND created_at > $2
         ORDER BY created_at",
    )
    .bind(user.as_str())
    .bind(since_ms)
    .fetch_all(e)
    .await?
    .iter()
    .map(|r| r.try_get("created_at"))
    .collect()
}

/// Store a transfer. An id `user` already used surfaces as a unique
/// violation, and so does a second waiting one.
pub async fn insert<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
    id: &str,
    sealed_b64: &str,
    now_ms: i64,
    expires_at_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO key_transfers (user_id, id, sealed, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(user.as_str())
    .bind(id)
    .bind(sealed_b64)
    .bind(now_ms)
    .bind(expires_at_ms)
    .execute(e)
    .await?;
    Ok(())
}

/// `user`'s transfer `id`, if it is waiting: its sealed contents.
pub async fn waiting<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
    id: &str,
    now_ms: i64,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query(
        "SELECT sealed FROM key_transfers
         WHERE user_id = $1 AND id = $2 AND sealed IS NOT NULL AND expires_at > $3",
    )
    .bind(user.as_str())
    .bind(id)
    .bind(now_ms)
    .fetch_optional(e)
    .await?
    .map(|r| r.try_get("sealed"))
    .transpose()
}

/// Mark `user`'s waiting transfer `id` served and forget its contents.
/// False if it was not waiting (served already, or expired).
pub async fn take<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
    id: &str,
    now_ms: i64,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query(
        "UPDATE key_transfers SET sealed = NULL, served_at = $1
         WHERE user_id = $2 AND id = $3 AND sealed IS NOT NULL AND expires_at > $1",
    )
    .bind(now_ms)
    .bind(user.as_str())
    .bind(id)
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Retention: delete every transfer made before `before_ms` (an hour ago:
/// they no longer count toward the limit, and all have expired).
pub async fn sweep<'e>(
    e: impl Executor<'e, Database = Any>,
    before_ms: i64,
) -> Result<u64, sqlx::Error> {
    let r = sqlx::query("DELETE FROM key_transfers WHERE created_at < $1")
        .bind(before_ms)
        .execute(e)
        .await?;
    Ok(r.rows_affected())
}
