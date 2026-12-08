//! A person's endorsements of other people's signing keys (PROTOCOL.md
//! §15.4).
//!
//! When two people compare their safety code and it matches, each client
//! signs a `PersonEndorsement` of the other's signing key and stores it here:
//!
//! * `PUT /v1/me/endorsements/{user_id}`: the caller's signed endorsement of
//!   that person. One is kept for each subject; a newer one replaces it, the
//!   same one again is a no-op, and an older one (or another made at the same
//!   millisecond) is `409 stale_endorsement`. Answers the stored endorsement.
//! * `GET /v1/me/endorsements`: the caller's own, `{endorsements: [...]}`.
//!   Nobody else is served them, the subject included, and no admin view
//!   shows them.
//! * `DELETE /v1/me/endorsements/{user_id}`: `204`, or `404` if there was
//!   none.
//!
//! The instance checks only what keeps junk out (§15.4), in this order,
//! cheapest first:
//!
//! 1. the body is well formed (`400 invalid_endorsement`) and names this
//!    instance, the caller as signer and the person in the path as subject
//!    (`400 endorsement_mismatch`);
//! 2. it was not made in the future (`400 clock_skew`: one dated ahead
//!    could never be replaced by the newer one the person makes later);
//! 3. the two share an ally link in any state, either way, or a group
//!    (`404` otherwise, the same as for nobody);
//! 4. the caller has account keys (`409 keys_required`), and the subject's
//!    current signing key is `subject_sign_pubkey` (`409
//!    subject_key_mismatch`: they replaced their keys since the code was
//!    shown);
//! 5. the signature verifies under the caller's signing key
//!    (`400 bad_endorsement_signature`).
//!
//! No client relies on these checks: a client trusts an endorsement only
//! after verifying it under its own unlocked key (`faro_crypto::person_status`).
//! Approving an ally (`POST /v1/me/allies/{ally_id}/approve`) stores the
//! member's endorsement of the ally here too. Replacing keys deletes every
//! endorsement the account made and every one made of it (§15.7 step 4), and
//! so does deleting the account.

use super::keys::keys_required;
use super::ApiJson;
use crate::auth::session::SessionUser;
use crate::db::repo::account_keys;
use crate::db::repo::endorsements::{self, Upserted};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use faro_proto::api::{MyEndorsements, PersonEndorsementUpload, REQUEST_MAX_SKEW_MS};

/// `PUT /v1/me/endorsements/{user_id}`
pub async fn put(
    State(state): State<AppState>,
    Path(subject): Path<String>,
    s: SessionUser,
    ApiJson(e): ApiJson<PersonEndorsementUpload>,
) -> AppResult<Json<PersonEndorsementUpload>> {
    s.require_not_being_deleted()?;
    let subject = super::parse_user(subject)?;
    let me = &s.user.id;
    let b = &e.body;
    if b.validate().is_err() {
        return Err(AppError::bad_request(
            "invalid_endorsement",
            "the endorsement is malformed or names its signer as subject",
        ));
    }
    if &b.instance_id != state.instance_id() || &b.signer_id != me || b.subject_id != subject {
        return Err(AppError::bad_request(
            "endorsement_mismatch",
            "the endorsement must name this instance, you as signer and this person",
        ));
    }
    let now = state.now_ms();
    if b.endorsed_at_ms > now.saturating_add(REQUEST_MAX_SKEW_MS) {
        return Err(AppError::bad_request(
            "clock_skew",
            "the endorsement is dated in the future: check this device's clock",
        ));
    }

    let mut tx = state.db().begin_write().await?;
    if !endorsements::related(&mut *tx, me, &subject).await? {
        return Err(AppError::NotFound);
    }
    let my_key = account_keys::sign_pubkey(&mut *tx, me)
        .await?
        .ok_or_else(keys_required)?;
    if account_keys::sign_pubkey(&mut *tx, &subject).await? != Some(b.subject_sign_pubkey) {
        return Err(AppError::conflict(
            "subject_key_mismatch",
            "this person's keys are not the ones you compared: they may have replaced them",
        ));
    }
    faro_crypto::verify_signed(&my_key, &e).map_err(|_| {
        AppError::bad_request(
            "bad_endorsement_signature",
            "the endorsement is not signed by your account key",
        )
    })?;
    match endorsements::upsert(&mut tx, &e, now).await? {
        Upserted::Inserted | Upserted::Replaced | Upserted::Unchanged => {}
        Upserted::Older => {
            return Err(AppError::conflict(
                "stale_endorsement",
                "you already stored a newer endorsement of this person",
            ))
        }
    }
    tx.commit().await?;
    Ok(Json(e))
}

/// `GET /v1/me/endorsements`
pub async fn list_mine(
    State(state): State<AppState>,
    s: SessionUser,
) -> AppResult<Json<MyEndorsements>> {
    let endorsements = endorsements::by_signer(state.db().pool(), &s.user.id).await?;
    Ok(Json(MyEndorsements { endorsements }))
}

/// `DELETE /v1/me/endorsements/{user_id}`
pub async fn delete(
    State(state): State<AppState>,
    Path(subject): Path<String>,
    s: SessionUser,
) -> AppResult<StatusCode> {
    let subject = super::parse_user(subject)?;
    if endorsements::delete(state.db().pool(), &s.user.id, &subject).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound)
    }
}
