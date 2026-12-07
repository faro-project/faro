//! Sessions: a browser's cookie, and an app's bearer token.
//!
//! **An app session** (Faro Ally, docs/ALLY-APP-PLAN.md §3.3) is the same
//! thing on the server, a random 256-bit token stored as a keyed hash, sent
//! as `Authorization: Bearer`. The two kinds are never accepted in each
//! other's place: a bearer token must be an `app` session and a cookie a
//! `browser` one, so a token taken from one can't be replayed as the other.
//! A request with an `Authorization` header is judged by that header alone.
//! An app session can do what a browser session can, except use the admin
//! console ([`SessionUser::require_admin`]).
//!
//! Cookies:
//!
//! * The cookie value is a random 256-bit token; only its keyed hash is
//!   stored, so a database leak cannot be replayed as live sessions.
//! * `HttpOnly` (no script access), `SameSite=Strict` (no cross-site sends:
//!   the main CSRF defence), `Secure` and the `__Host-` prefix unless `--dev`.
//! * State-changing endpoints additionally require a JSON body
//!   ([`crate::api::ApiJson`]), which a cross-site form cannot produce
//!   without a CORS preflight that we never approve, and a request that
//!   carries the cookie must be provably same-origin ([`crate::csrf`]), which
//!   also covers the routes that take no body.

pub use crate::db::repo::sessions::SessionKind;
use crate::db::repo::{sessions, users::User};
use crate::error::AppError;
use crate::state::AppState;
use crate::tokens::{is_token_shaped, new_token, TokenPurpose};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue};

/// A browser session's lifetime, from sign-in.
pub const SESSION_TTL_MS: i64 = 30 * 24 * 3600 * 1000;

/// An app session's lifetime, from its last use.
pub const APP_SESSION_TTL_MS: i64 = 90 * 24 * 3600 * 1000;

/// `last_seen_at` is refreshed at most this often, to avoid a write per request.
const TOUCH_INTERVAL_MS: i64 = 3600 * 1000;

const COOKIE_SECURE: &str = "__Host-faro_session";
const COOKIE_DEV: &str = "faro_session";

pub fn cookie_name(state: &AppState) -> &'static str {
    if state.config().secure_cookies() {
        COOKIE_SECURE
    } else {
        COOKIE_DEV
    }
}

fn cookie_attrs(state: &AppState) -> &'static str {
    if state.config().secure_cookies() {
        "; Path=/; HttpOnly; Secure; SameSite=Strict"
    } else {
        "; Path=/; HttpOnly; SameSite=Strict"
    }
}

/// Find a cookie by name in the request's `Cookie` headers.
pub fn read_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.trim())
}

/// Create a session for `user` and return the `Set-Cookie` header value.
pub async fn create(state: &AppState, user: &User) -> Result<HeaderValue, AppError> {
    let token = new_token();
    let now = state.now_ms();
    sessions::insert(
        state.db().pool(),
        &state.hasher().hash(TokenPurpose::Session, &token),
        &user.id,
        SessionKind::Browser,
        None,
        now,
        now + SESSION_TTL_MS,
    )
    .await?;
    let cookie = format!(
        "{}={}{}; Max-Age={}",
        cookie_name(state),
        token.as_str(),
        cookie_attrs(state),
        SESSION_TTL_MS / 1000
    );
    HeaderValue::from_str(&cookie).map_err(|_| AppError::internal("unencodable cookie"))
}

/// Create an app session for `user` and return its bearer token. The token
/// is shown to the app once and never stored here.
pub async fn create_app(
    state: &AppState,
    user: &User,
    label: &str,
) -> Result<faro_crypto::Zeroizing<String>, AppError> {
    let token = new_token();
    let now = state.now_ms();
    sessions::insert(
        state.db().pool(),
        &state.hasher().hash(TokenPurpose::Session, &token),
        &user.id,
        SessionKind::App,
        Some(label),
        now,
        now + APP_SESSION_TTL_MS,
    )
    .await?;
    Ok(token)
}

/// The token of an `Authorization: Bearer` header, if the request has one.
/// `Some(None)`: the header is there but is not a bearer token.
fn bearer(headers: &HeaderMap) -> Option<Option<&str>> {
    let v = headers.get(header::AUTHORIZATION)?;
    Some(v.to_str().ok().and_then(|v| {
        let (scheme, token) = v.split_once(' ')?;
        scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
    }))
}

/// `Set-Cookie` value that removes the session cookie.
pub fn clear_cookie(state: &AppState) -> HeaderValue {
    let cookie = format!(
        "{}=deleted{}; Max-Age=0",
        cookie_name(state),
        cookie_attrs(state)
    );
    HeaderValue::from_str(&cookie).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// The signed-in person, from a browser's cookie or an app's bearer token.
/// Extracting it fails with 401 if there is no valid session.
#[derive(Debug, Clone)]
pub struct SessionUser {
    pub user: User,
    /// Whether a browser or an app holds the session.
    pub kind: SessionKind,
    /// Keyed hash of the session id (for logout).
    pub session_hash: String,
    /// When this session was created, i.e. when the person signed in.
    pub session_started_at_ms: i64,
}

impl SessionUser {
    /// Members are the people being held accountable: only they hold member
    /// keys and enroll devices.
    pub fn require_member(&self) -> Result<(), AppError> {
        if self.user.roles.member {
            Ok(())
        } else {
            Err(AppError::Forbidden("not_a_member"))
        }
    }

    /// Refuse actions that would start something the pending deletion of
    /// this account would then have to undo (§12): inviting, enrolling or
    /// approving. Everything else keeps working during the hold, so a
    /// cancelled deletion leaves no gap.
    pub fn require_not_being_deleted(&self) -> Result<(), AppError> {
        if self.user.deletion.is_some() {
            Err(account_being_deleted())
        } else {
            Ok(())
        }
    }

    /// Instance admins configure the instance and see aggregate metadata.
    /// The role grants nothing over any member's keys, devices, allies or
    /// content (§4.3, §12).
    ///
    /// The admin console is for a browser: an app session is refused even
    /// when the person is an admin, so a token held on a phone or a laptop
    /// for months can't configure the instance.
    pub fn require_admin(&self) -> Result<(), AppError> {
        if self.kind == SessionKind::App {
            return Err(AppError::Forbidden("app_session"));
        }
        if self.user.roles.admin {
            Ok(())
        } else {
            Err(AppError::Forbidden("not_an_admin"))
        }
    }
}

impl SessionUser {
    /// Check again, on `e` (inside the write's own transaction), that the
    /// caller is still an enabled admin (#240). The session was resolved
    /// before the request body was read, so an admin disabled or demoted
    /// while a request was parked could otherwise still finish it. Every
    /// admin write calls this after [`SessionUser::require_admin`].
    pub async fn recheck_admin<'e>(
        &self,
        e: impl sqlx::Executor<'e, Database = sqlx::Any>,
    ) -> Result<(), AppError> {
        match crate::db::repo::users::by_id(e, &self.user.id).await? {
            Some(u) if u.roles.admin && !u.disabled => Ok(()),
            Some(u) if u.disabled => Err(AppError::Unauthorized),
            Some(_) => Err(AppError::Forbidden("not_an_admin")),
            None => Err(AppError::Unauthorized),
        }
    }
}

/// `409 account_deleting`: the caller's account is being deleted.
pub fn account_being_deleted() -> AppError {
    AppError::conflict(
        "account_deleting",
        "your account is being deleted; cancel the deletion first",
    )
}

/// Resolve the session (if any) from request headers.
pub async fn from_headers(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<SessionUser>, AppError> {
    // A request that names a bearer token is judged by it alone, so a
    // cookie can never stand in for a token that was refused.
    let (token, want) = match bearer(headers) {
        Some(Some(token)) => (token, SessionKind::App),
        Some(None) => return Ok(None),
        None => match read_cookie(headers, cookie_name(state)) {
            Some(token) => (token, SessionKind::Browser),
            None => return Ok(None),
        },
    };
    if !is_token_shaped(token) {
        return Ok(None);
    }
    let hash = state.hasher().hash(TokenPurpose::Session, token);
    let now = state.now_ms();
    let Some(live) = sessions::lookup(state.db().pool(), &hash, now).await? else {
        return Ok(None);
    };
    if live.kind != want {
        return Ok(None);
    }
    if now - live.last_seen_at_ms > TOUCH_INTERVAL_MS {
        let extend = (live.kind == SessionKind::App).then(|| now + APP_SESSION_TTL_MS);
        sessions::touch(state.db().pool(), &hash, now, extend).await?;
    }
    Ok(Some(SessionUser {
        user: live.user,
        kind: live.kind,
        session_hash: hash,
        session_started_at_ms: live.created_at_ms,
    }))
}

impl FromRequestParts<AppState> for SessionUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, AppError> {
        from_headers(state, &parts.headers)
            .await?
            .ok_or(AppError::Unauthorized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_cookie_among_many() {
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            "a=1; faro_session=abc ; b=2".parse().unwrap(),
        );
        h.append(header::COOKIE, "c=3".parse().unwrap());
        assert_eq!(read_cookie(&h, "faro_session"), Some("abc"));
        assert_eq!(read_cookie(&h, "c"), Some("3"));
        assert_eq!(read_cookie(&h, "faro"), None);
        assert_eq!(read_cookie(&HeaderMap::new(), "a"), None);
    }

    #[test]
    fn reads_a_bearer_token() {
        let h = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::AUTHORIZATION, v.parse().unwrap());
            h
        };
        assert_eq!(bearer(&HeaderMap::new()), None);
        assert_eq!(bearer(&h("Bearer abc")), Some(Some("abc")));
        assert_eq!(bearer(&h("bearer  abc ")), Some(Some("abc")));
        // Present but not a bearer token: the request has no session, and
        // the cookie is not tried.
        assert_eq!(bearer(&h("Basic abc")), Some(None));
        assert_eq!(bearer(&h("Bearer")), Some(None));
    }
}
