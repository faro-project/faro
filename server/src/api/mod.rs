//! HTTP handlers, one module per area of §4.5.

pub mod account;
pub mod admin;
pub mod allies;
pub mod auth;
pub mod block_lists;
pub mod branding;
pub mod devices;
pub mod endorsements;
pub mod events;
pub mod feed;
pub mod feed_notes;
pub mod group_listing;
pub mod group_posts;
pub mod group_roster;
pub mod group_sharing;
pub mod groups;
pub mod heartbeat;
pub mod invites;
pub mod key_transfers;
pub mod keys;
pub mod live;
pub mod manifests;
pub mod prefs;
pub mod privacy;
pub mod proposals;
pub mod push;
pub mod reach_outs;
pub mod reports;
pub mod sessions;
pub mod setup;
pub mod summary;
pub mod well_known;

use crate::error::AppError;
use crate::state::AppState;
use axum::extract::{FromRequest, Request};
use axum::http::header;
use serde::de::DeserializeOwned;

/// A user id from a request path or body. One that isn't well formed is
/// [`AppError::NotFound`], the same answer as for an id nobody has, so a
/// malformed id tells the caller nothing more.
pub(crate) fn parse_user(id: impl Into<String>) -> Result<faro_proto::UserId, AppError> {
    let id = faro_proto::UserId::new(id);
    if id.is_well_formed() {
        Ok(id)
    } else {
        Err(AppError::NotFound)
    }
}

/// Body limit for ordinary browser/API JSON requests.
pub const JSON_MAX_BYTES: usize = 64 * 1024;

/// JSON body extractor with our error format and size limit.
///
/// Requires `Content-Type: application/json`. Beyond correctness this is a
/// CSRF defence for cookie-authenticated endpoints: a cross-site HTML form can
/// only send form/text content types, and a cross-site `fetch` with JSON
/// triggers a CORS preflight that this server never approves.
#[derive(Debug)]
pub struct ApiJson<T>(pub T);

fn is_json(req: &Request) -> bool {
    req.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
}

fn expected_json() -> AppError {
    AppError::bad_request("expected_json", "Content-Type must be application/json")
}

fn parse_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, AppError> {
    serde_json::from_slice(bytes).map_err(|e| AppError::bad_request("invalid_json", e.to_string()))
}

impl<T: DeserializeOwned> FromRequest<AppState> for ApiJson<T> {
    type Rejection = AppError;

    async fn from_request(req: Request, _state: &AppState) -> Result<Self, AppError> {
        if !is_json(&req) {
            return Err(expected_json());
        }
        let bytes = axum::body::to_bytes(req.into_body(), JSON_MAX_BYTES)
            .await
            .map_err(|_| AppError::PayloadTooLarge)?;
        parse_json(&bytes).map(ApiJson)
    }
}

/// Body limit for group roster uploads: an entry with an epoch key sealed to
/// each participant, or a snapshot (clients refuse snapshots above 8 MiB).
pub const ROSTER_JSON_MAX_BYTES: usize = faro_proto::roster::MAX_ROSTER_SNAPSHOT_BYTES;

/// [`ApiJson`] with the larger [`ROSTER_JSON_MAX_BYTES`] limit.
#[derive(Debug)]
pub struct RosterJson<T>(pub T);

impl<T: DeserializeOwned> FromRequest<AppState> for RosterJson<T> {
    type Rejection = AppError;

    async fn from_request(req: Request, _state: &AppState) -> Result<Self, AppError> {
        if !is_json(&req) {
            return Err(expected_json());
        }
        let bytes = axum::body::to_bytes(req.into_body(), ROSTER_JSON_MAX_BYTES)
            .await
            .map_err(|_| AppError::PayloadTooLarge)?;
        parse_json(&bytes).map(RosterJson)
    }
}

/// [`ApiJson`] with the larger limit of a sealed block list
/// ([`faro_proto::block::MAX_BLOCK_LIST_FETCH_BYTES`]).
#[derive(Debug)]
pub struct BlockListJson<T>(pub T);

impl<T: DeserializeOwned> FromRequest<AppState> for BlockListJson<T> {
    type Rejection = AppError;

    async fn from_request(req: Request, _state: &AppState) -> Result<Self, AppError> {
        if !is_json(&req) {
            return Err(expected_json());
        }
        let bytes = axum::body::to_bytes(
            req.into_body(),
            faro_proto::block::MAX_BLOCK_LIST_FETCH_BYTES,
        )
        .await
        .map_err(|_| AppError::PayloadTooLarge)?;
        parse_json(&bytes).map(BlockListJson)
    }
}

/// Like [`ApiJson`], for endpoints whose body is optional (`DELETE`): an
/// empty body is `None`; a non-empty one must be `application/json` and
/// parse, exactly as for [`ApiJson`].
#[derive(Debug)]
pub struct OptionalApiJson<T>(pub Option<T>);

impl<T: DeserializeOwned> FromRequest<AppState> for OptionalApiJson<T> {
    type Rejection = AppError;

    async fn from_request(req: Request, _state: &AppState) -> Result<Self, AppError> {
        let json = is_json(&req);
        let bytes = axum::body::to_bytes(req.into_body(), JSON_MAX_BYTES)
            .await
            .map_err(|_| AppError::PayloadTooLarge)?;
        if bytes.is_empty() {
            return Ok(OptionalApiJson(None));
        }
        if !json {
            return Err(expected_json());
        }
        parse_json(&bytes).map(|v| OptionalApiJson(Some(v)))
    }
}

/// Percent-encode a string for use as a URL query value (RFC 3986 unreserved
/// characters pass through).
pub(crate) fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_malformed_user_id_is_not_found() {
        let good = faro_proto::UserId::new("usr_abc-1_x");
        assert_eq!(parse_user(good.as_str()).ok(), Some(good.clone()));
        assert_eq!(parse_user(good.as_str().to_owned()).ok(), Some(good));
        for bad in ["", "usr_", "dev_abc", "usr_a b", "usr_../x"] {
            assert!(matches!(parse_user(bad), Err(AppError::NotFound)), "{bad}");
        }
    }

    #[test]
    fn url_encode_reserved() {
        assert_eq!(
            super::url_encode("https://faro.example.org/x?y"),
            "https%3A%2F%2Ffaro.example.org%2Fx%3Fy"
        );
    }
}
