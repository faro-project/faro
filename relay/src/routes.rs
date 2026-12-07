//! The relay's routes (docs/ALLY-APP-PLAN.md §4.1, §4.3) and the layers
//! every answer passes through.
//!
//! **Logs.** One line per request: method, matched route template, status
//! and a short code ([`LogCode`]). Never a raw URI, a header, a body, a
//! token, a handle or an instance key.
//!
//! **Order of checks for a send.** Everything before the signature check is
//! paid for by the sender's network address alone, so it is capped per
//! address. The per-handle and per-instance budgets are spent only once the
//! signature verifies, so a flood of unsigned or wrongly signed sends can't
//! use up a real instance's budget.

use crate::error::{ApiError, LogCode};
use crate::handle::{check_token, HandleBody, OpenError};
use crate::limits::{client_ip, client_key, Limit};
use crate::sender::{SendError, Target};
use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequest, MatchedPath, Request, State};
use axum::http::{header, HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use faro_proto::push::{
    is_handle_shaped, is_send_id, HandleRequest, HandleResponse, PushSend, PushSent, HANDLES_PATH,
    PUSH_PATH, SEND_MAX_SKEW_MS, SEND_VERSION,
};
use std::net::SocketAddr;
use std::time::Duration;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::RequestBodyTimeoutLayer;

/// Largest `POST /v1/push` body.
pub const MAX_PUSH_BODY: usize = 64 * 1024;
/// Largest `POST /v1/handles` body. A real one is under 1 KiB.
pub const MAX_HANDLE_BODY: usize = 16 * 1024;
/// A body that sends nothing for this long fails.
pub const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Nothing here is a page.
pub const API_CSP: &str =
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
pub const HSTS: &str = "max-age=31536000";

/// The whole relay: routes plus the layers.
pub fn app(state: AppState) -> Router {
    Router::new()
        .route(
            HANDLES_PATH,
            post(issue_handle).layer(DefaultBodyLimit::max(MAX_HANDLE_BODY)),
        )
        .route(
            PUSH_PATH,
            post(push).layer(DefaultBodyLimit::max(MAX_PUSH_BODY)),
        )
        .route("/healthz", get(healthz))
        .fallback(|| async { ApiError::NotFound })
        .method_not_allowed_fallback(|| async { ApiError::MethodNotAllowed })
        .layer(axum::middleware::from_fn(log_request))
        .layer(set_default(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(set_default(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(set_default(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(API_CSP),
        ))
        .layer(set_default(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(set_default(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(set_default(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(HSTS),
        ))
        .layer(RequestBodyTimeoutLayer::new(BODY_IDLE_TIMEOUT))
        .with_state(state)
}

fn set_default(name: HeaderName, value: HeaderValue) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::if_not_present(name, value)
}

/// The one log line per request.
async fn log_request(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_else(|| "<unmatched>".to_owned());
    let resp = next.run(req).await;
    let status = resp.status().as_u16();
    let code = resp
        .extensions()
        .get::<LogCode>()
        .map(|c| c.0)
        .unwrap_or("-");
    if resp.status().is_server_error() {
        tracing::warn!(%method, route, status, code, "request");
    } else {
        tracing::info!(%method, route, status, code, "request");
    }
    resp
}

async fn healthz() -> Response {
    let mut r = Json(serde_json::json!({ "status": "ok" })).into_response();
    r.extensions_mut().insert(LogCode("ok"));
    r
}

/// The rate-limit key of the request's network address.
fn address_key(state: &AppState, req: &Request) -> String {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    client_ip(req.headers(), peer, state.behind_proxy())
        .map(client_key)
        .unwrap_or_else(|| "unknown".to_owned())
}

fn limited(log: &'static str) -> impl FnOnce(u64) -> ApiError {
    move |retry_after_secs| ApiError::RateLimited {
        log,
        retry_after_secs,
    }
}

/// The body, within the route's [`DefaultBodyLimit`].
async fn read_body(req: Request) -> Result<Bytes, ApiError> {
    Bytes::from_request(req, &()).await.map_err(|r| {
        if r.status() == axum::http::StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::PayloadTooLarge
        } else {
            ApiError::bad("body_unreadable", "the request body couldn't be read")
        }
    })
}

fn ok_with_code<T: serde::Serialize>(body: T, code: &'static str) -> Response {
    let mut r = Json(body).into_response();
    r.extensions_mut().insert(LogCode(code));
    r
}

/// `POST /v1/handles`, from the app.
async fn issue_handle(State(state): State<AppState>, req: Request) -> Result<Response, ApiError> {
    let now = state.now_ms();
    let addr = address_key(&state, &req);
    state
        .limiter()
        .check_client(
            &format!("handles:{addr}"),
            Limit::per_hour(state.limits().handles_per_hour_per_address),
            now,
        )
        .map_err(limited("handles_per_address"))?;
    let body = read_body(req).await?;
    let hr: HandleRequest = serde_json::from_slice(&body)
        .map_err(|_| ApiError::bad("bad_json", "the body is not a handle request"))?;
    check_token(hr.platform, &hr.token)
        .map_err(|log| ApiError::bad(log, "the push address is not valid for its platform"))?;
    faro_crypto::validate_sign_pubkey(&hr.instance_key)
        .map_err(|_| ApiError::bad("bad_instance_key", "instance_key is not a valid key"))?;
    if state.sender(hr.platform).is_none() {
        return Err(ApiError::NotConfigured);
    }
    let sealed = HandleBody {
        platform: hr.platform,
        environment: hr.environment,
        token: hr.token,
        instance_key: hr.instance_key,
        issued_at_ms: now,
    };
    let handle = state
        .handle_keys()
        .seal(&sealed)
        .map_err(|_| ApiError::Internal("seal_failed"))?;
    Ok(ok_with_code(
        HandleResponse {
            handle,
            expires_at_ms: sealed.expires_at_ms(),
        },
        "issued",
    ))
}

/// `POST /v1/push`, from an instance.
async fn push(State(state): State<AppState>, req: Request) -> Result<Response, ApiError> {
    let addr = address_key(&state, &req);
    let limits = *state.limits();
    state
        .limiter()
        .check_client(
            &format!("push:{addr}"),
            Limit::per_minute(limits.push_per_minute_per_address),
            state.now_ms(),
        )
        .map_err(limited("push_per_address"))?;

    // Unauthenticated: the shape, then the handle, then the signature.
    let body = read_body(req).await?;
    let send: PushSend = serde_json::from_slice(&body)
        .map_err(|_| ApiError::bad("bad_json", "the body is not a send"))?;
    if send.v != SEND_VERSION {
        return Err(ApiError::bad("bad_version", "unknown send version"));
    }
    if !is_send_id(&send.id) {
        return Err(ApiError::bad(
            "bad_id",
            "id must be 32 lowercase hex characters",
        ));
    }
    if !is_handle_shaped(&send.handle) {
        return Err(ApiError::bad(
            "bad_handle",
            "the relay can't open this handle",
        ));
    }
    let opened = state
        .handle_keys()
        .open(&send.handle)
        .map_err(|e: OpenError| ApiError::bad(e.code(), "the relay can't open this handle"))?;
    faro_crypto::verify(&opened.instance_key, &send.signed_bytes(), &send.sig)
        .map_err(|_| ApiError::BadSignature)?;

    // Signed by the handle's instance from here on.
    let now = state.now_ms();
    if send.sent_at_ms.abs_diff(now) > SEND_MAX_SKEW_MS.unsigned_abs() {
        return Err(ApiError::bad(
            "clock_skew",
            "sent_at_ms is more than 5 minutes from the relay's clock",
        ));
    }
    if opened.is_expired(now) {
        return Err(ApiError::Gone(OpenError::Expired.code()));
    }
    let Some(sender) = state.sender(opened.platform) else {
        return Err(ApiError::NotConfigured);
    };
    // Per phone, not per handle: anyone who knows a phone's push address
    // can ask for more handles for it, and each would otherwise bring its
    // own budget.
    let mut phone = blake3::Hasher::new();
    phone.update(opened.platform.as_str().as_bytes());
    phone.update(&[
        0,
        u8::from(opened.environment == faro_proto::push::PushEnvironment::Sandbox),
        0,
    ]);
    phone.update(opened.token.as_bytes());
    let handle_key = format!("phone:{}", phone.finalize().to_hex());
    state
        .limiter()
        .check_sender(
            &handle_key,
            Limit::per_minute(limits.push_per_minute_per_handle),
            now,
        )
        .map_err(limited("push_per_handle"))?;
    state
        .limiter()
        .check_sender(
            &format!("instance:{}", opened.instance_key.to_b64()),
            Limit::per_minute(limits.push_per_minute_per_instance),
            now,
        )
        .map_err(limited("push_per_instance"))?;

    let target = Target {
        platform: opened.platform,
        environment: opened.environment,
        token: opened.token,
    };
    match sender.send(&target, send.urgent, &send.id).await {
        Ok(()) => Ok(ok_with_code(
            PushSent {
                status: "sent".to_owned(),
            },
            "sent",
        )),
        Err(SendError::Gone) => Err(ApiError::Gone("token_gone")),
        Err(SendError::Upstream(code)) => Err(ApiError::Upstream(code)),
        Err(SendError::NotConfigured) => Err(ApiError::NotConfigured),
    }
}
