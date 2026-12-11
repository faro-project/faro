//! Block lists and device inbox keys (docs/BLOCKING.md §6, PROTOCOL.md §12).
//!
//! * `PUT /v1/devices/self/inbox-key` (signed device request): a device
//!   publishes the X25519 key it reads block lists with, signed by its own
//!   key. The member's device list returns it
//!   ([`crate::api::devices::DeviceSummary::inbox_key`]).
//! * `PUT /v1/me/block-list` (member session): the next sealed version.
//! * `GET /v1/me/block-list` (member session) and
//!   `GET /v1/devices/self/block-list` (the member's active device): the
//!   latest sealed version, 404 if there is none.
//!
//! ## What the instance enforces
//!
//! The list is sealed to the devices' inbox keys and the member's own key, so
//! the instance can't open it and doesn't try. Readers verify the member's
//! signature and the chain themselves. The instance checks only what it can
//! see, so a bad upload is refused with a clear error instead of leaving
//! devices on an older version:
//!
//! 1. structure ([`SealedBlockList::validate`]): the link at version 1,
//!    algorithm, 1 to 64 envelopes, ciphertext size;
//! 2. `version` is exactly the latest stored version + 1 (1 for the first),
//!    and `prev_hash` is the latest stored row's `hash` (zero for the first);
//! 3. two concurrent uploads of one version: the loser gets the same
//!    `block_list_version_mismatch` as a stale one.
//!
//! **Who may read.** A member reads and writes only their own list, and a
//! device reads only its own member's. Everyone else, **instance admins
//! included**, gets the 404 a member without a list gets.

use super::BlockListJson;
use crate::auth::session::SessionUser;
use crate::db::repo::{block_lists, device_inbox_keys, is_unique_violation};
use crate::device_auth::DeviceRequest;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use faro_proto::api::DeviceInboxKeyUpload;
use faro_proto::block::{BlockListRef, SealedBlockList};

fn version_mismatch(expected: u64, got: u64) -> AppError {
    AppError::conflict(
        "block_list_version_mismatch",
        format!("the next block list must be version {expected}, not {got}"),
    )
}

/// `PUT /v1/me/block-list`
pub async fn put_my_list(
    State(state): State<AppState>,
    s: SessionUser,
    BlockListJson(list): BlockListJson<SealedBlockList>,
) -> AppResult<(StatusCode, Json<BlockListRef>)> {
    s.require_member()?;
    s.require_not_being_deleted()?;
    list.validate()
        .map_err(|e| AppError::bad_request("invalid_block_list", e.to_string()))?;
    let mut tx = state.db().begin_write().await?;
    let latest = block_lists::latest_ref(&mut *tx, &s.user.id).await?;
    let (expected, prev) = match &latest {
        Some(l) => (
            l.version.checked_add(1).ok_or_else(|| {
                AppError::conflict("block_list_version_exhausted", "no further versions")
            })?,
            l.hash,
        ),
        None => (1, faro_proto::Hash32([0; 32])),
    };
    if list.version != expected {
        return Err(version_mismatch(expected, list.version));
    }
    if list.prev_hash != prev {
        return Err(AppError::conflict(
            "block_list_prev_mismatch",
            "the block list must follow your latest one (prev_hash)",
        ));
    }
    match block_lists::insert(&mut *tx, &s.user.id, &list, state.now_ms()).await {
        Ok(()) => {}
        Err(e) if is_unique_violation(&e) => return Err(version_mismatch(expected, list.version)),
        Err(e) => return Err(e.into()),
    }
    block_lists::prune(&mut *tx, &s.user.id, list.version).await?;
    tx.commit().await?;
    state.live().publish(crate::live::Hint::BlockList {
        member: s.user.id.clone(),
    });
    tracing::info!(member = %s.user.id, version = list.version, "block list stored");
    Ok((StatusCode::CREATED, Json(list.reference())))
}

/// `GET /v1/me/block-list`
pub async fn get_my_list(
    State(state): State<AppState>,
    s: SessionUser,
) -> AppResult<Json<SealedBlockList>> {
    s.require_member()?;
    let latest = block_lists::latest(state.db().pool(), &s.user.id)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(latest))
}

/// `GET /v1/devices/self/block-list`
///
/// An endorsed device of the member who owns the list. A device still
/// waiting for endorsement gets `403 device_pending_endorsement`: the list is
/// not sealed to it yet, and the member approves it first (§6.4).
pub async fn get_device_list(
    State(state): State<AppState>,
    DeviceRequest(d): DeviceRequest,
) -> AppResult<Json<SealedBlockList>> {
    if !d.is_active() {
        return Err(AppError::Forbidden("device_pending_endorsement"));
    }
    let latest = block_lists::latest(state.db().pool(), &d.row().owner_user_id)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(latest))
}

/// `PUT /v1/devices/self/inbox-key` (a pending device may publish: the member
/// seals to it when approving it, §6.4).
pub async fn put_inbox_key(
    State(state): State<AppState>,
    crate::device_auth::SignedJson { device, body }: crate::device_auth::SignedJson<
        DeviceInboxKeyUpload,
    >,
) -> AppResult<StatusCode> {
    let k = &body.body;
    k.validate()
        .map_err(|e| AppError::bad_request("invalid_inbox_key", e.to_string()))?;
    let row = device.row();
    if &k.instance_id != state.instance_id()
        || k.member_id != row.owner_user_id
        || &k.device_id != device.id()
    {
        return Err(AppError::bad_request(
            "inbox_key_mismatch",
            "the inbox key must name this instance, your member and this device",
        ));
    }
    faro_crypto::verify_signed(&row.sign_pubkey, &body).map_err(|_| {
        AppError::bad_request(
            "bad_inbox_key_signature",
            "the inbox key is not signed by this device's key",
        )
    })?;
    faro_crypto::validate_enc_pubkey(&k.inbox_pubkey).map_err(|_| {
        AppError::bad_request(
            "weak_inbox_key",
            "the inbox key is an unusable (small-order) key",
        )
    })?;
    let mut tx = state.db().begin_write().await?;
    // A replaced key is never replaced by an older one: a captured upload
    // can't roll the device back.
    if let Some(old) = device_inbox_keys::get(&mut *tx, device.id()).await? {
        if k.created_at_ms < old.body.created_at_ms {
            return Err(AppError::conflict(
                "stale_inbox_key",
                "a newer inbox key is already stored",
            ));
        }
    }
    device_inbox_keys::put(&mut *tx, &body, state.now_ms()).await?;
    tx.commit().await?;
    tracing::info!(device = %device.id(), "device inbox key stored");
    Ok(StatusCode::NO_CONTENT)
}
