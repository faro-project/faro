//! Key transfers: a person's seed sealed by one of their unlocked devices to
//! another of their devices (PROTOCOL.md §15.8).
//!
//! * `PUT /v1/me/key-transfers/{id}` with `{sealed}` (base64): stores a
//!   transfer and answers `201 {id, expires_at_ms}`. `id` is 32 lowercase hex
//!   digits (`400 invalid_key_transfer_id`); `sealed` is 1 to 512 bytes
//!   (`400 invalid_key_transfer`). The caller needs account keys
//!   (`409 keys_required`): there is nothing to send without them. At most
//!   one transfer of an account waits at a time
//!   (`409 key_transfer_waiting`), at most 10 are stored in an hour
//!   (`429 rate_limited` with `Retry-After`), and an id is used once
//!   (`409 key_transfer_exists`). The person is emailed at once, so a
//!   transfer they didn't start doesn't go unnoticed.
//! * `GET /v1/me/key-transfers/{id}`: the waiting transfer, `{sealed}`,
//!   once. Its contents are forgotten as they are served. Anything else
//!   (malformed, unknown, served already, expired, another account's) is
//!   `404`, and the receiving device keeps asking until it answers.
//!
//! Both routes take a session of the account (a browser's cookie or Faro
//! Ally's token), never a device key: a transfer is served only to the
//! account that stored it.
//!
//! A transfer is kept [`KEY_TRANSFER_TTL_MS`] (5 minutes). Its sealed
//! contents are cleared when it is served, and once expired at the next
//! `PUT` or `GET` of any transfer or retention run; the row (id and times,
//! nothing secret) stays an hour, for the hourly limit, and then the
//! retention worker deletes it ([`crate::retention`]).
//!
//! The instance can't open a transfer: it is sealed to a one-use key whose
//! public half travels only in a URL fragment, from one of the person's
//! screens to the other.

use super::keys::require_keys;
use super::ApiJson;
use crate::auth::session::SessionUser;
use crate::db::repo::{is_unique_violation, key_transfers};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use faro_proto::api::{
    is_well_formed_key_transfer_id, KeyTransfer, KEY_TRANSFERS_PER_HOUR, KEY_TRANSFER_TTL_MS,
    MAX_KEY_TRANSFER_BYTES,
};
use faro_proto::encoding::{b64_decode, b64_encode};
use serde::{Deserialize, Serialize};

const HOUR_MS: i64 = 60 * 60 * 1000;

/// `PUT /v1/me/key-transfers/{id}` answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyTransferStored {
    pub id: String,
    pub expires_at_ms: i64,
}

/// `PUT /v1/me/key-transfers/{id}`
pub async fn put(
    State(state): State<AppState>,
    Path(id): Path<String>,
    s: SessionUser,
    ApiJson(t): ApiJson<KeyTransfer>,
) -> AppResult<(StatusCode, Json<KeyTransferStored>)> {
    if !is_well_formed_key_transfer_id(&id) {
        return Err(AppError::bad_request(
            "invalid_key_transfer_id",
            "a key transfer id is 32 lowercase hex digits",
        ));
    }
    if t.sealed.is_empty() || t.sealed.len() > MAX_KEY_TRANSFER_BYTES {
        return Err(AppError::bad_request(
            "invalid_key_transfer",
            "a key transfer is 1 to 512 bytes",
        ));
    }
    let me = &s.user.id;
    require_keys(state.db().pool(), me).await?;
    let now = state.now_ms();
    let expires_at_ms = now + KEY_TRANSFER_TTL_MS;

    let mut tx = state.db().begin_write().await?;
    key_transfers::clear_expired(&mut *tx, now).await?;
    if key_transfers::has_waiting(&mut *tx, me, now).await? {
        return Err(AppError::conflict(
            "key_transfer_waiting",
            "another transfer of your keys is waiting to be received; wait five minutes or \
             receive it first",
        ));
    }
    let recent = key_transfers::created_since(&mut *tx, me, now - HOUR_MS).await?;
    if recent.len() >= KEY_TRANSFERS_PER_HOUR as usize {
        let oldest = recent.first().copied().unwrap_or(now);
        let wait_ms = (oldest + HOUR_MS - now).max(1000);
        return Err(AppError::TooManyRequests {
            retry_after_secs: u64::try_from((wait_ms + 999) / 1000).unwrap_or(3600),
        });
    }
    match key_transfers::insert(
        &mut *tx,
        me,
        &id,
        &b64_encode(&t.sealed),
        now,
        expires_at_ms,
    )
    .await
    {
        Ok(()) => {}
        Err(e) if is_unique_violation(&e) => {
            return Err(AppError::conflict(
                "key_transfer_exists",
                "this transfer was already sent: start again on the other device",
            ))
        }
        Err(e) => return Err(e.into()),
    }
    tx.commit().await?;
    tracing::info!(user = %me, "key transfer stored");
    let instance = &state.config().instance.name;
    crate::notify::send_notice(
        &state,
        me,
        format!("Your keys were sent to another device on {instance}"),
        format!(
            "One of your devices just sent your keys on {instance} to another of your devices, \
             to unlock Faro there. If this wasn't you, sign in, change how you sign in, and \
             replace your keys."
        ),
    );
    Ok((
        StatusCode::CREATED,
        Json(KeyTransferStored { id, expires_at_ms }),
    ))
}

/// `GET /v1/me/key-transfers/{id}`
pub async fn get(
    State(state): State<AppState>,
    Path(id): Path<String>,
    s: SessionUser,
) -> AppResult<Json<KeyTransfer>> {
    if !is_well_formed_key_transfer_id(&id) {
        return Err(AppError::NotFound);
    }
    let me = &s.user.id;
    let now = state.now_ms();
    let mut tx = state.db().begin_write().await?;
    // Expired contents go now, not only at the next upload or sweep.
    key_transfers::clear_expired(&mut *tx, now).await?;
    let sealed = match key_transfers::waiting(&mut *tx, me, &id, now).await? {
        Some(sealed) if key_transfers::take(&mut *tx, me, &id, now).await? => Some(sealed),
        _ => None,
    };
    tx.commit().await?;
    let Some(sealed) = sealed else {
        return Err(AppError::NotFound);
    };
    let sealed = b64_decode(&sealed).map_err(|_| AppError::internal("stored key transfer"))?;
    Ok(Json(KeyTransfer { sealed }))
}
