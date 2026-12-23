//! Device enrollment and endorsement (§3.8, §5.2 step 3, §7 "Member").
//!
//! 1. The member (signed in, account keys **and** a first recipient
//!    manifest stored; `409 keys_required` without keys) creates a one-time code: `POST /v1/me/enroll-codes` →
//!    `XXXX-XXXX`, valid 10 minutes.
//! 2. The device generates its Ed25519 key and calls `POST /v1/devices/enroll`
//!    with the code. It receives a device token and the member's signing key
//!    (which it pins). The device is `pending_endorsement`. If its
//!    enrollment link carried a secret, it sends a [`LinkProof`] too
//!    (PROTOCOL.md §5.3), which is stored and served to the member as it
//!    came: only the member's browser can check it.
//! 3. The member's browser lists the pending device (`GET /v1/me/devices`),
//!    and checks the device's link proof against its key. Without a valid
//!    one, the member compares the key fingerprint with the one the device
//!    shows. Then the browser signs a [`DeviceEndorsement`] with the member's
//!    account signing key:
//!    `POST /v1/devices/{id}/endorse`. The device becomes `active`.
//!    The endorsement's `min_manifest` must be the member's latest recipient
//!    manifest ([`ManifestRef`]) at that moment: it is the bootstrap anchor
//!    that stops an instance from starting a new device on an older,
//!    pre-removal manifest (PROTOCOL.md §5.1 "Bootstrapping"). The device
//!    reads it back from `GET /v1/devices/self`.
//!
//! Only the device's owner can endorse it. An instance admin cannot enroll or
//! endorse devices for anyone else (§12): codes are bound to the member who
//! created them, and endorsement requires the member's own signing key and
//! session.

use super::ApiJson;
use crate::auth::session::SessionUser;
use crate::db::repo::alerts::{self, AlertSource, NewAlert};
use crate::db::repo::devices::{self, DeviceRow, DeviceStatus};
use crate::db::repo::liveness as liveness_repo;
use crate::db::repo::{
    account_keys, block_lists, device_inbox_keys, enroll_codes, is_unique_violation, manifests,
};
use crate::device_auth::DeviceRequest;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::tokens::{new_enroll_code, new_token, normalize_enroll_code, TokenPurpose};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use faro_crypto::random_bytes;
use faro_proto::api::{EnrollRequest, EnrollResponse, LinkProof, Platform, ServerAlertKind};
use faro_proto::block::DeviceInboxKey;
use faro_proto::keys::{key_id, DeviceEndorsement, DeviceName, ManifestRef, Signed};
use faro_proto::{DeviceId, SignPublicKey, UserId};
use serde::{Deserialize, Serialize};

/// Enroll codes expire after 10 minutes.
pub const ENROLL_CODE_TTL_MS: i64 = 10 * 60 * 1000;
/// Unused, unexpired codes a member may hold at once.
pub const MAX_OUTSTANDING_CODES: i64 = 5;

#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollCodeResponse {
    /// `XXXX-XXXX`, shown to the member once.
    pub code: String,
    pub expires_at_ms: i64,
    /// `faro://enroll?i=<instance url>&c=<code>` for a link or QR code.
    pub enroll_url: String,
}

/// `POST /v1/me/enroll-codes`
pub async fn create_enroll_code(
    State(state): State<AppState>,
    s: SessionUser,
) -> AppResult<(StatusCode, Json<EnrollCodeResponse>)> {
    s.require_member()?;
    s.require_not_being_deleted()?;
    let pool = state.db().pool();
    // Without account keys nothing could endorse the device.
    super::keys::require_keys(pool, &s.user.id).await?;
    if manifests::latest(pool, &s.user.id).await?.is_none() {
        // A device needs a manifest to bootstrap from, and its endorsement
        // must anchor to one (PROTOCOL.md §5.1).
        return Err(AppError::conflict(
            "recipient_manifest_required",
            "sign your first recipient manifest before enrolling a device",
        ));
    }
    let now = state.now_ms();
    if enroll_codes::count_outstanding(pool, &s.user.id, now).await? >= MAX_OUTSTANDING_CODES {
        return Err(AppError::conflict(
            "too_many_codes",
            "too many unused enrollment codes; wait for them to expire",
        ));
    }
    let code = new_enroll_code();
    let normalized = normalize_enroll_code(&code)
        .ok_or_else(|| AppError::internal("generated enroll code failed to normalize"))?;
    let expires_at_ms = now + ENROLL_CODE_TTL_MS;
    enroll_codes::insert(
        pool,
        &state.hasher().hash(TokenPurpose::EnrollCode, &normalized),
        &s.user.id,
        now,
        expires_at_ms,
    )
    .await?;
    let enroll_url = format!(
        "faro://enroll?i={}&c={}",
        super::url_encode(&state.config().public_url),
        code
    );
    Ok((
        StatusCode::CREATED,
        Json(EnrollCodeResponse {
            code,
            expires_at_ms,
            enroll_url,
        }),
    ))
}

fn valid_device_name(s: &str) -> bool {
    let n = s.chars().count();
    (1..=64).contains(&n)
        && !s.chars().any(char::is_control)
        && !crate::auth::has_hidden_chars(s)
        && s.trim() == s
}

fn valid_client_version(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

/// `POST /v1/devices/enroll` (unauthenticated; rate-limited).
pub async fn enroll(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<EnrollRequest>,
) -> AppResult<(StatusCode, Json<EnrollResponse>)> {
    if !valid_device_name(&req.device_name) {
        return Err(AppError::bad_request(
            "invalid_device_name",
            "device name must be 1-64 printable characters",
        ));
    }
    if !valid_client_version(&req.client_version) {
        return Err(AppError::bad_request(
            "invalid_client_version",
            "client_version is malformed",
        ));
    }
    if faro_crypto::validate_sign_pubkey(&req.sign_pubkey).is_err() {
        return Err(AppError::bad_request(
            "invalid_sign_pubkey",
            "sign_pubkey is not a usable Ed25519 key",
        ));
    }
    // Malformed, unknown, used and expired codes are indistinguishable.
    let code = normalize_enroll_code(&req.enroll_code)
        .ok_or(AppError::AuthFailed("invalid_enroll_code"))?;
    let code_hash = state.hasher().hash(TokenPurpose::EnrollCode, &code);
    let now = state.now_ms();

    let mut tx = state.db().begin_write().await?;
    let member = enroll_codes::consume(&mut tx, &code_hash, now)
        .await?
        .ok_or(AppError::AuthFailed("invalid_enroll_code"))?;
    // A code made before its member asked for their account to be deleted
    // can't add a computer the purge would then have to stop (the code
    // stays unused: this transaction is rolled back).
    if crate::db::repo::users::is_being_deleted(&mut *tx, &member).await? {
        return Err(AppError::conflict(
            "account_deleting",
            "the member's account is being deleted",
        ));
    }
    let member_sign_pubkey = account_keys::sign_pubkey(&mut *tx, &member)
        .await?
        .ok_or_else(super::keys::keys_required)?;
    if devices::sign_pubkey_in_use(&mut *tx, &req.sign_pubkey).await? {
        return Err(AppError::conflict(
            "device_key_in_use",
            "this device key is already enrolled",
        ));
    }
    let link_proof = req
        .link_proof
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| AppError::internal("cannot serialize link proof"))?;
    let device_id = DeviceId::from_random(&random_bytes::<16>());
    let token = new_token();
    let insert = devices::insert(
        &mut *tx,
        &devices::NewDevice {
            id: &device_id,
            owner_user_id: &member,
            platform: req.platform,
            name: &req.device_name,
            client_version: &req.client_version,
            sign_pubkey: &req.sign_pubkey,
            token_hash: &state.hasher().hash(TokenPurpose::Device, &token),
            link_proof,
            now_ms: now,
        },
    )
    .await;
    match insert {
        Ok(()) => {}
        Err(e) if is_unique_violation(&e) => {
            return Err(AppError::conflict(
                "device_key_in_use",
                "this device key is already enrolled",
            ))
        }
        Err(e) => return Err(e.into()),
    }
    enroll_codes::link_device(&mut *tx, &code_hash, &device_id).await?;
    tx.commit().await?;
    tracing::info!(device = %device_id, member = %member, "device enrolled; awaiting endorsement");

    Ok((
        StatusCode::CREATED,
        Json(EnrollResponse {
            instance_id: state.instance_id().clone(),
            device_id,
            device_token: token.as_str().to_owned(),
            member_id: member,
            member_sign_pubkey,
        }),
    ))
}

/// A device as shown to its owner.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub device_id: DeviceId,
    pub name: String,
    pub platform: Platform,
    pub status: String,
    pub sign_pubkey: SignPublicKey,
    /// The key's fingerprint. A member whose browser has no valid link proof
    /// for the device compares it with the one the device displays before
    /// endorsing, so the instance cannot slip in its own device key.
    pub key_id: String,
    pub enrolled_at_ms: i64,
    pub last_seen_at_ms: Option<i64>,
    /// The device's signed inbox key (docs/BLOCKING.md §6.1), once it has
    /// published one. Only `GET /v1/me/devices` fills it, for the member who
    /// owns the device. Browsers verify it against the device's endorsement
    /// before sealing to it (`faro_crypto::verify_inbox_key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbox_key: Option<Signed<DeviceInboxKey>>,
    /// The highest block list version this device has reported applying in
    /// its heartbeats (absent until it reports one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_list_applied: Option<u64>,
    /// The member's latest block list version, the same on every device
    /// (absent when there is no list): the lag warning compares the two.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_list_version: Option<u64>,
    /// The member-signed name (PROTOCOL.md §5, `DeviceName`) once the
    /// member's web app has signed one. Only `GET /v1/me/devices` fills it:
    /// the web app signs the name again when this is absent, doesn't verify
    /// under the member's current key, or names something else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_name: Option<Signed<DeviceName>>,
    /// While the device waits: the link proof it sent when it enrolled
    /// (PROTOCOL.md §5.3), absent when it sent none. Only `GET /v1/me/devices` fills it, and the
    /// instance vouches for nothing in it: the member's browser checks it
    /// against `sign_pubkey` before approving without a comparison.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_proof: Option<LinkProof>,
}

impl From<&DeviceRow> for DeviceSummary {
    fn from(d: &DeviceRow) -> Self {
        DeviceSummary {
            inbox_key: None,
            signed_name: None,
            link_proof: None,
            block_list_applied: d.block_list_applied,
            block_list_version: None,
            device_id: d.id.clone(),
            name: d.name.clone(),
            platform: d.platform,
            status: d.status.as_str().to_owned(),
            sign_pubkey: d.sign_pubkey,
            key_id: key_id(d.sign_pubkey.as_bytes()),
            enrolled_at_ms: d.enrolled_at_ms,
            last_seen_at_ms: d.last_seen_at_ms,
        }
    }
}

/// `GET /v1/me/devices`
pub async fn list_my_devices(
    State(state): State<AppState>,
    s: SessionUser,
) -> AppResult<Json<Vec<DeviceSummary>>> {
    let rows = devices::list_for_owner(state.db().pool(), &s.user.id).await?;
    // The member's own devices only: the query is by the session's user.
    let mut keys = device_inbox_keys::for_owner(state.db().pool(), &s.user.id).await?;
    let latest = block_lists::latest_ref(state.db().pool(), &s.user.id)
        .await?
        .map(|l| l.version);
    let mut names: std::collections::HashMap<DeviceId, Signed<DeviceName>> =
        devices::name_sigs_for_owner(state.db().pool(), &s.user.id)
            .await?
            .into_iter()
            .filter_map(|(id, json)| Some((id, serde_json::from_str(&json).ok()?)))
            .collect();
    Ok(Json(
        rows.iter()
            .map(|d| DeviceSummary {
                inbox_key: keys.remove(&d.id),
                signed_name: names.remove(&d.id),
                link_proof: d
                    .link_proof
                    .as_deref()
                    .and_then(|json| serde_json::from_str(json).ok()),
                block_list_version: latest,
                ..DeviceSummary::from(d)
            })
            .collect(),
    ))
}

/// `DELETE /v1/me/devices/{id}`: the member retires one of their devices (a
/// lost laptop, a replaced one, a pending enrollment they don't recognise).
///
/// The device's token and key stop authenticating at once, it drops out of
/// the device list and the liveness monitor, and any open missed-check-in
/// episode is closed. Retiring an **active** device stops its monitoring,
/// so it is never silent: an urgent, tamper-class `device_removed` alert
/// goes to the member and their allies in the same transaction. A pending
/// device was never monitored and is removed quietly.
pub async fn remove_device(
    State(state): State<AppState>,
    Path(id): Path<String>,
    s: SessionUser,
) -> AppResult<StatusCode> {
    s.require_member()?;
    let id = DeviceId::new(id);
    if !id.is_well_formed() {
        return Err(AppError::NotFound);
    }
    let now = state.now_ms();
    let mut tx = state.db().begin_write().await?;
    // Someone else's device is indistinguishable from a missing one.
    let device = devices::by_id(&mut *tx, &id)
        .await?
        .filter(|d| d.owner_user_id == s.user.id && d.status != DeviceStatus::Removed)
        .ok_or(AppError::NotFound)?;
    if !devices::remove(&mut *tx, &id, &s.user.id, now).await? {
        return Err(AppError::NotFound);
    }
    liveness_repo::close_open_episode(&mut tx, &id, now).await?;
    // A retired device is no longer sealed to.
    device_inbox_keys::delete(&mut *tx, &id).await?;
    if device.status == DeviceStatus::Active {
        let kind = ServerAlertKind::DeviceRemoved;
        alerts::insert(
            &mut *tx,
            &NewAlert {
                member_id: &s.user.id,
                device_id: Some(&id),
                source: AlertSource::Server,
                kind: kind.as_str(),
                urgency: kind.urgency(),
                event_seq: None,
                detail: Some("removed_by_member".to_owned()),
                dedupe_key: Some(format!("devremoved:{id}")),
                now_ms: now,
            },
        )
        .await?;
    }
    tx.commit().await?;
    state.live().feed(&s.user.id);
    tracing::info!(device = %id, "device removed by its member");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EndorseResponse {
    pub device_id: DeviceId,
    pub status: String,
}

/// `POST /v1/devices/{id}/endorse`
pub async fn endorse(
    State(state): State<AppState>,
    Path(id): Path<String>,
    s: SessionUser,
    ApiJson(req): ApiJson<Signed<DeviceEndorsement>>,
) -> AppResult<Json<EndorseResponse>> {
    s.require_member()?;
    s.require_not_being_deleted()?;
    let id = DeviceId::new(id);
    if !id.is_well_formed() {
        return Err(AppError::NotFound);
    }
    let now = state.now_ms();
    let mut tx = state.db().begin_write().await?;
    super::account::refuse_if_being_deleted(&mut *tx, &s.user.id).await?;
    // Someone else's device is indistinguishable from a missing one.
    let device = devices::by_id(&mut *tx, &id)
        .await?
        .filter(|d| d.owner_user_id == s.user.id)
        .ok_or(AppError::NotFound)?;
    match device.status {
        DeviceStatus::PendingEndorsement => {}
        DeviceStatus::Active => {
            return Err(AppError::conflict(
                "already_endorsed",
                "device is already active",
            ))
        }
        DeviceStatus::Removed => return Err(AppError::NotFound),
    }
    let e = &req.body;
    if &e.instance_id != state.instance_id()
        || e.member_id != s.user.id
        || e.device_id != device.id
        || e.device_sign_pubkey != device.sign_pubkey
    {
        return Err(AppError::bad_request(
            "endorsement_mismatch",
            "the endorsement must name this instance, your account, this device and its key",
        ));
    }
    let member_key = account_keys::sign_pubkey(&mut *tx, &s.user.id)
        .await?
        .ok_or_else(super::keys::keys_required)?;
    faro_crypto::verify_signed(&member_key, &req).map_err(|_| {
        AppError::bad_request(
            "bad_endorsement_signature",
            "endorsement is not signed by your account key",
        )
    })?;
    // The anchor must be the manifest that is current *now*, read in the
    // same write transaction that activates the device: an older one would
    // let the instance bootstrap the device below a removal, and a version
    // the instance does not hold could never be satisfied.
    let current = manifests::latest(&mut *tx, &s.user.id)
        .await?
        .map(|m| m.reference)
        .ok_or_else(|| {
            AppError::conflict(
                "recipient_manifest_required",
                "sign your first recipient manifest before endorsing a device",
            )
        })?;
    if e.min_manifest != current {
        return Err(AppError::conflict(
            "stale_min_manifest",
            format!(
                "min_manifest must be your current recipient manifest (version {})",
                current.version
            ),
        ));
    }
    let json = serde_json::to_string(&req)
        .map_err(|_| AppError::internal("cannot serialize endorsement"))?;
    if !devices::activate(&mut *tx, &device.id, &s.user.id, &json, now).await? {
        return Err(AppError::conflict(
            "already_endorsed",
            "device is no longer pending",
        ));
    }
    tx.commit().await?;
    tracing::info!(device = %device.id, "device endorsed");
    Ok(Json(EndorseResponse {
        device_id: device.id,
        status: DeviceStatus::Active.as_str().to_owned(),
    }))
}

/// `PUT /v1/me/devices/{id}/name`: the member's signed name for one of their
/// devices (PROTOCOL.md §5, `DeviceName`), which an ally's feed names the
/// device by. It must name this instance, the member and the device, be a
/// name a reader may show, verify under the member's account key, and be
/// newer than the one stored. The device's own `name` is left as it
/// enrolled.
pub async fn put_device_name(
    State(state): State<AppState>,
    Path(id): Path<String>,
    s: SessionUser,
    ApiJson(req): ApiJson<Signed<DeviceName>>,
) -> AppResult<StatusCode> {
    s.require_member()?;
    s.require_not_being_deleted()?;
    let id = DeviceId::new(id);
    if !id.is_well_formed() {
        return Err(AppError::NotFound);
    }
    let n = &req.body;
    if &n.instance_id != state.instance_id() || n.member_id != s.user.id || n.device_id != id {
        return Err(AppError::bad_request(
            "device_name_mismatch",
            "the name must name this instance, your account and this device",
        ));
    }
    if !n.name_is_valid() {
        return Err(AppError::bad_request(
            "invalid_device_name",
            "a device name is 1 to 64 characters, with no control characters or surrounding spaces",
        ));
    }
    let mut tx = state.db().begin_write().await?;
    super::account::refuse_if_being_deleted(&mut *tx, &s.user.id).await?;
    // Someone else's device is indistinguishable from a missing one.
    let device = devices::by_id(&mut *tx, &id)
        .await?
        .filter(|d| d.owner_user_id == s.user.id && d.status != DeviceStatus::Removed)
        .ok_or(AppError::NotFound)?;
    let member_key = account_keys::sign_pubkey(&mut *tx, &s.user.id)
        .await?
        .ok_or_else(super::keys::keys_required)?;
    faro_crypto::verify_signed(&member_key, &req).map_err(|_| {
        AppError::bad_request(
            "bad_device_name_signature",
            "the name is not signed by your account key",
        )
    })?;
    let stored = devices::name_sigs_for_owner(&mut *tx, &s.user.id)
        .await?
        .into_iter()
        .find(|(d, _)| *d == device.id)
        .and_then(|(_, json)| serde_json::from_str::<Signed<DeviceName>>(&json).ok());
    if let Some(old) = stored {
        if old.body.named_at_ms >= n.named_at_ms {
            return Err(AppError::conflict(
                "stale_device_name",
                "a newer name is already stored for this device",
            ));
        }
    }
    let json =
        serde_json::to_string(&req).map_err(|_| AppError::internal("cannot serialize name"))?;
    if !devices::set_name_sig(&mut *tx, &device.id, &s.user.id, &json).await? {
        return Err(AppError::NotFound);
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/devices/self` response.
#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceSelf {
    pub device_id: DeviceId,
    pub member_id: UserId,
    pub status: String,
    /// The member's endorsement once active. The device verifies it against
    /// the member's signing key it pinned at enrollment.
    pub endorsement: Option<Signed<DeviceEndorsement>>,
    /// The endorsement's bootstrap anchor, for convenience: a device must
    /// take it from the *verified* `endorsement`, never from this field.
    pub min_manifest: Option<ManifestRef>,
    pub acked_through: Option<u64>,
}

/// `GET /v1/devices/self` (device auth; pending allowed): lets a freshly
/// enrolled device poll until the member has endorsed it, then read the
/// stored endorsement (and with it the `min_manifest` anchor it needs before
/// accepting its first recipient manifest).
pub async fn device_self(DeviceRequest(d): DeviceRequest) -> AppResult<Json<DeviceSelf>> {
    let row = d.row();
    let endorsement: Option<Signed<DeviceEndorsement>> = row
        .member_sig
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| AppError::internal("stored endorsement does not parse"))?;
    Ok(Json(DeviceSelf {
        device_id: row.id.clone(),
        member_id: row.owner_user_id.clone(),
        status: row.status.as_str().to_owned(),
        min_manifest: endorsement.as_ref().map(|e| e.body.min_manifest),
        endorsement,
        acked_through: row.last_seq,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_names() {
        assert!(valid_device_name("Sam's MacBook Pro"));
        assert!(!valid_device_name(""));
        assert!(!valid_device_name(" padded "));
        assert!(!valid_device_name("tab\there"));
        assert!(!valid_device_name("Mac\u{202E}Book"));
        assert!(!valid_device_name(&"x".repeat(65)));
    }

    #[test]
    fn client_versions() {
        assert!(valid_client_version("0.1.0"));
        assert!(valid_client_version("1.2.3-beta.1+abc"));
        assert!(!valid_client_version(""));
        assert!(!valid_client_version("1.0 beta"));
        assert!(!valid_client_version(&"1".repeat(33)));
    }
}
