//! Where a person is signed in: `GET /v1/me/sessions` and
//! `DELETE /v1/me/sessions/{id}` (docs/ALLY-APP-PLAN.md §3.4).
//!
//! A person sees their own sessions only, browser and app alike, and can
//! end any of them. An app session can sit on a phone or a laptop for
//! months, so the list is how a lost device is signed out.
//!
//! A session's public `id` is the first [`PUBLIC_ID_LEN`] characters of its
//! stored keyed hash. It identifies a row to its owner and is useless to
//! anyone else: it is not the token, and the hash cannot be turned back into
//! one.

use crate::auth::session::{SessionKind, SessionUser};
use crate::db::repo::sessions::{self, PUBLIC_ID_LEN};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

/// One row of `GET /v1/me/sessions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: String,
    pub kind: SessionKind,
    /// An app's own name for itself. Shown as the app's word, never trusted.
    pub label: Option<String>,
    pub created_at_ms: i64,
    /// Refreshed at most hourly.
    pub last_seen_at_ms: i64,
    /// The session making this request.
    pub current: bool,
    /// The instance wakes this app with push notifications.
    pub push: bool,
}

fn public_id(id_hash: &str) -> &str {
    id_hash.get(..PUBLIC_ID_LEN).unwrap_or(id_hash)
}

/// `GET /v1/me/sessions`
pub async fn list(
    State(state): State<AppState>,
    s: SessionUser,
) -> AppResult<Json<Vec<SessionInfo>>> {
    let rows = sessions::list_for_user(state.db().pool(), &s.user.id, state.now_ms()).await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| SessionInfo {
                id: public_id(&r.id_hash).to_owned(),
                current: r.id_hash == s.session_hash,
                kind: r.kind,
                label: r.label,
                created_at_ms: r.created_at_ms,
                last_seen_at_ms: r.last_seen_at_ms,
                push: r.push,
            })
            .collect(),
    ))
}

/// `DELETE /v1/me/sessions/{id}`: sign that browser or app out. Ending the
/// session making the request is allowed.
pub async fn end(
    State(state): State<AppState>,
    Path(id): Path<String>,
    s: SessionUser,
) -> AppResult<StatusCode> {
    if id.len() != PUBLIC_ID_LEN || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(AppError::NotFound);
    }
    // The caller's own rows only: an id of someone else's session is the
    // same 404 as one nobody has.
    let rows = sessions::list_for_user(state.db().pool(), &s.user.id, state.now_ms()).await?;
    let Some(row) = rows.iter().find(|r| public_id(&r.id_hash) == id) else {
        return Err(AppError::NotFound);
    };
    sessions::delete(state.db().pool(), &row.id_hash).await?;
    tracing::info!(user = %s.user.id, kind = row.kind.as_str(), "session ended from the list");
    Ok(StatusCode::NO_CONTENT)
}
