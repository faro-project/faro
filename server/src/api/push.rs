//! `/v1/me/push-registration`: Faro Ally tells the instance how to wake it
//! (docs/ALLY-APP-PLAN.md §3.6).
//!
//! **App sessions only.** The registration belongs to the session that
//! makes it and is deleted with it, so signing the app out, ending its
//! session from the list, or disabling the account stops the pushes.
//!
//! **The client names no URL.** The instance sends only to the relay in its
//! own configuration. What the app hands over is a handle that relay
//! sealed, which the instance stores and cannot read.

use super::ApiJson;
use crate::auth::session::{SessionKind, SessionUser};
use crate::db::repo::push;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use faro_proto::push::{is_handle_shaped, PushPlatform};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushStatus {
    /// The instance uses a push relay.
    pub available: bool,
    /// This session has a registration.
    pub registered: bool,
    pub platform: Option<PushPlatform>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutRegistration {
    pub platform: PushPlatform,
    /// As the relay returned it to the app.
    pub handle: String,
}

impl std::fmt::Debug for PutRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PutRegistration { .. }")
    }
}

fn require_app(s: &SessionUser) -> AppResult<()> {
    if s.kind == SessionKind::App {
        Ok(())
    } else {
        Err(AppError::Forbidden("app_session_required"))
    }
}

/// `GET /v1/me/push-registration`
pub async fn get(State(state): State<AppState>, s: SessionUser) -> AppResult<Json<PushStatus>> {
    require_app(&s)?;
    let platform = push::platform_of(state.db().pool(), &s.session_hash).await?;
    Ok(Json(PushStatus {
        available: state.config().push.relay_url.is_some(),
        registered: platform.is_some(),
        platform,
    }))
}

/// `PUT /v1/me/push-registration`: create or replace this session's.
pub async fn put(
    State(state): State<AppState>,
    s: SessionUser,
    ApiJson(req): ApiJson<PutRegistration>,
) -> AppResult<StatusCode> {
    require_app(&s)?;
    if state.config().push.relay_url.is_none() {
        return Err(AppError::conflict(
            "push_not_configured",
            "this instance does not send push notifications",
        ));
    }
    if !is_handle_shaped(&req.handle) {
        return Err(AppError::bad_request("invalid_handle", "not a push handle"));
    }
    push::upsert(
        state.db().pool(),
        &s.session_hash,
        &s.user.id,
        req.platform,
        &req.handle,
        state.now_ms(),
    )
    .await?;
    tracing::info!(user = %s.user.id, platform = req.platform.as_str(), "push registered");
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/me/push-registration`: always succeeds.
pub async fn delete(State(state): State<AppState>, s: SessionUser) -> AppResult<StatusCode> {
    require_app(&s)?;
    if push::delete(state.db().pool(), &s.session_hash).await? {
        tracing::info!(user = %s.user.id, "push registration removed");
    }
    Ok(StatusCode::NO_CONTENT)
}
