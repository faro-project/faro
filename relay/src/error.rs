//! The relay's error answers (docs/ALLY-APP-PLAN.md §4.3).
//!
//! Every error body is a [`faro_proto::push::RelayError`]
//! (`{"error": "<code>", "message": "…"}`), the instance's own shape. The
//! messages are fixed strings: nothing a request sent is ever echoed back.
//!
//! Each answer also carries a [`LogCode`] in its response extensions: a
//! short code that says which check failed, for the one log line per
//! request ([`crate::routes`]). The wire `error` is coarser on purpose: the
//! instance only needs to know what to do.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use faro_proto::push::RelayError;

/// The short code logged for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogCode(pub &'static str);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApiError {
    /// `400 bad_request`. `log` names the check; `message` is fixed text.
    #[error("bad request: {log}")]
    BadRequest {
        log: &'static str,
        message: &'static str,
    },
    /// `403 bad_signature`: not this instance's handle.
    #[error("bad signature")]
    BadSignature,
    /// `410 gone`: the handle expired, or the phone no longer has the app.
    #[error("gone: {0}")]
    Gone(&'static str),
    /// `413 payload_too_large`.
    #[error("payload too large")]
    PayloadTooLarge,
    /// `429 rate_limited`.
    #[error("rate limited: {log}")]
    RateLimited {
        log: &'static str,
        retry_after_secs: u64,
    },
    /// `502 upstream`: Apple or Google failed.
    #[error("upstream: {0}")]
    Upstream(&'static str),
    /// `503 not_configured`: this relay has no key for the platform.
    #[error("not configured")]
    NotConfigured,
    #[error("not found")]
    NotFound,
    #[error("method not allowed")]
    MethodNotAllowed,
    /// `500 internal`.
    #[error("internal: {0}")]
    Internal(&'static str),
}

impl ApiError {
    pub fn bad(log: &'static str, message: &'static str) -> Self {
        ApiError::BadRequest { log, message }
    }

    pub fn status(&self) -> StatusCode {
        match self {
            ApiError::BadRequest { .. } => StatusCode::BAD_REQUEST,
            ApiError::BadSignature => StatusCode::FORBIDDEN,
            ApiError::Gone(_) => StatusCode::GONE,
            ApiError::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            ApiError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            ApiError::Upstream(_) => StatusCode::BAD_GATEWAY,
            ApiError::NotConfigured => StatusCode::SERVICE_UNAVAILABLE,
            ApiError::NotFound => StatusCode::NOT_FOUND,
            ApiError::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            ApiError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// `(wire code, fixed message, log code)`.
    fn parts(&self) -> (&'static str, &'static str, &'static str) {
        match self {
            ApiError::BadRequest { log, message } => ("bad_request", message, log),
            ApiError::BadSignature => (
                "bad_signature",
                "the signature doesn't match this handle's instance",
                "bad_signature",
            ),
            ApiError::Gone(log) => (
                "gone",
                "this handle no longer works: delete the registration",
                log,
            ),
            ApiError::PayloadTooLarge => (
                "payload_too_large",
                "request body too large",
                "payload_too_large",
            ),
            ApiError::RateLimited { log, .. } => {
                ("rate_limited", "too many requests; slow down", log)
            }
            ApiError::Upstream(log) => ("upstream", "the push service failed", log),
            ApiError::NotConfigured => (
                "not_configured",
                "this relay can't send to that platform",
                "not_configured",
            ),
            ApiError::NotFound => ("not_found", "not found", "not_found"),
            ApiError::MethodNotAllowed => (
                "method_not_allowed",
                "method not allowed for this path",
                "method_not_allowed",
            ),
            ApiError::Internal(log) => ("internal", "internal error", log),
        }
    }

    /// The wire body.
    pub fn body(&self) -> RelayError {
        let (error, message, _) = self.parts();
        RelayError {
            error: error.to_owned(),
            message: message.to_owned(),
        }
    }

    pub fn log_code(&self) -> &'static str {
        self.parts().2
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = (self.status(), Json(self.body())).into_response();
        if let ApiError::RateLimited {
            retry_after_secs, ..
        } = self
        {
            if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, v);
            }
        }
        resp.extensions_mut().insert(LogCode(self.log_code()));
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_match_the_plan() {
        let cases = [
            (ApiError::bad("x", "m"), 400, "bad_request"),
            (ApiError::BadSignature, 403, "bad_signature"),
            (ApiError::Gone("x"), 410, "gone"),
            (
                ApiError::RateLimited {
                    log: "x",
                    retry_after_secs: 3,
                },
                429,
                "rate_limited",
            ),
            (ApiError::Upstream("x"), 502, "upstream"),
            (ApiError::NotConfigured, 503, "not_configured"),
        ];
        for (e, status, code) in cases {
            assert_eq!(e.status().as_u16(), status);
            assert_eq!(e.body().error, code);
        }
    }

    #[test]
    fn rate_limit_sets_retry_after_and_log_code() {
        let r = ApiError::RateLimited {
            log: "per_handle",
            retry_after_secs: 7,
        }
        .into_response();
        assert_eq!(r.headers()[header::RETRY_AFTER], "7");
        assert_eq!(
            r.extensions().get::<LogCode>(),
            Some(&LogCode("per_handle"))
        );
    }
}
