//! `device_inbox_keys`: the signed X25519 key each device reads block lists
//! with (docs/BLOCKING.md §6.1). One row per device.

use crate::db::repo::parse_col;
use faro_proto::block::DeviceInboxKey;
use faro_proto::keys::Signed;
use faro_proto::{DeviceId, UserId};
use sqlx::{Any, Executor, Row};
use std::collections::HashMap;

/// The stored key of a device.
pub async fn get<'e>(
    e: impl Executor<'e, Database = Any>,
    device: &DeviceId,
) -> Result<Option<Signed<DeviceInboxKey>>, sqlx::Error> {
    let Some(r) = sqlx::query("SELECT inbox_key_json FROM device_inbox_keys WHERE device_id = $1")
        .bind(device.as_str())
        .fetch_optional(e)
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(parse_col(&r, "inbox_key_json", |s| {
        serde_json::from_str(s).ok()
    })?))
}

/// Store or replace a device's key.
pub async fn put<'e>(
    e: impl Executor<'e, Database = Any>,
    key: &Signed<DeviceInboxKey>,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    let json = serde_json::to_string(key).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    sqlx::query(
        "INSERT INTO device_inbox_keys (device_id, member_id, inbox_key_json, created_at, received_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (device_id) DO UPDATE SET
             inbox_key_json = excluded.inbox_key_json,
             created_at = excluded.created_at,
             received_at = excluded.received_at",
    )
    .bind(key.body.device_id.as_str())
    .bind(key.body.member_id.as_str())
    .bind(json)
    .bind(key.body.created_at_ms)
    .bind(now_ms)
    .execute(e)
    .await?;
    Ok(())
}

/// The keys of all of a member's devices, by device id.
pub async fn for_owner<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
) -> Result<HashMap<DeviceId, Signed<DeviceInboxKey>>, sqlx::Error> {
    sqlx::query("SELECT device_id, inbox_key_json FROM device_inbox_keys WHERE member_id = $1")
        .bind(member.as_str())
        .fetch_all(e)
        .await?
        .iter()
        .map(|r| {
            let id = DeviceId::new(r.try_get::<String, _>("device_id")?);
            let key = parse_col(r, "inbox_key_json", |s| serde_json::from_str(s).ok())?;
            Ok((id, key))
        })
        .collect()
}

/// Forget a device's key (the device was removed).
pub async fn delete<'e>(
    e: impl Executor<'e, Database = Any>,
    device: &DeviceId,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM device_inbox_keys WHERE device_id = $1")
        .bind(device.as_str())
        .execute(e)
        .await?;
    Ok(())
}
