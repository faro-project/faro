//! `block_lists`: every [`SealedBlockList`] a member uploaded (docs/BLOCKING.md
//! §6.2). The latest version is the one devices and the member are served.
//!
//! The instance stores ciphertext. It reads only the cleartext `version`,
//! `prev_hash` and `hash` columns. The rules for what may be inserted live in
//! [`crate::api::block_lists`]; this module only stores and loads.

use super::parse_col;
use crate::db::{to_i64, to_u64};
use faro_proto::block::{BlockListRef, SealedBlockList};
use faro_proto::{EncryptedItem, Hash32, UserId};
use sqlx::{Any, Executor, Row};

/// Versions kept per member. Older ones are deleted when a new one is stored:
/// devices only ever fetch the latest, and a list can be 2 MiB, so unbounded
/// history would let one member fill the disk.
pub const KEPT_VERSIONS: i64 = 8;

/// The member's latest stored list.
pub async fn latest<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
) -> Result<Option<SealedBlockList>, sqlx::Error> {
    let Some(r) = sqlx::query(
        "SELECT version, prev_hash, hash, ciphertext FROM block_lists
         WHERE member_id = $1 ORDER BY version DESC LIMIT 1",
    )
    .bind(member.as_str())
    .fetch_optional(e)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(SealedBlockList {
        version: to_u64(r.try_get("version")?)?,
        prev_hash: parse_col(&r, "prev_hash", Hash32::from_prefixed_hex)?,
        hash: parse_col(&r, "hash", Hash32::from_prefixed_hex)?,
        item: parse_col(&r, "ciphertext", |s| {
            serde_json::from_str::<EncryptedItem>(s).ok()
        })?,
    }))
}

/// Just the version and hash of the latest list (what an upload is checked
/// against, and what a heartbeat reports).
pub async fn latest_ref<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
) -> Result<Option<BlockListRef>, sqlx::Error> {
    let Some(r) = sqlx::query(
        "SELECT version, hash FROM block_lists WHERE member_id = $1
         ORDER BY version DESC LIMIT 1",
    )
    .bind(member.as_str())
    .fetch_optional(e)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(BlockListRef {
        version: to_u64(r.try_get("version")?)?,
        hash: parse_col(&r, "hash", Hash32::from_prefixed_hex)?,
    }))
}

/// Store a new version. Two concurrent inserts of the same version for one
/// member surface as a unique violation (primary key).
pub async fn insert<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
    l: &SealedBlockList,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    let version = to_i64(l.version)
        .ok_or_else(|| sqlx::Error::Encode("block list version overflow".into()))?;
    let json = serde_json::to_string(&l.item).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    sqlx::query(
        "INSERT INTO block_lists (member_id, version, prev_hash, hash, ciphertext, received_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(member.as_str())
    .bind(version)
    .bind(l.prev_hash.to_prefixed_hex())
    .bind(l.hash.to_prefixed_hex())
    .bind(json)
    .bind(now_ms)
    .execute(e)
    .await?;
    Ok(())
}

/// Delete every version of `member`'s list: what replacing their keys does
/// (PROTOCOL.md §15.7 step 4). The old signing key signed them.
pub async fn delete_all<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
) -> Result<u64, sqlx::Error> {
    let r = sqlx::query("DELETE FROM block_lists WHERE member_id = $1")
        .bind(member.as_str())
        .execute(e)
        .await?;
    Ok(r.rows_affected())
}

/// Delete all but the newest [`KEPT_VERSIONS`] versions of `member`'s list.
pub async fn prune<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
    newest: u64,
) -> Result<(), sqlx::Error> {
    let Some(newest) = to_i64(newest) else {
        return Ok(());
    };
    sqlx::query("DELETE FROM block_lists WHERE member_id = $1 AND version <= $2")
        .bind(member.as_str())
        .bind(newest - KEPT_VERSIONS)
        .execute(e)
        .await?;
    Ok(())
}
