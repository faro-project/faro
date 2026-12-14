//! Email magic-link sign-in, logout and `GET /v1/me`.
//!
//! The magic-link request endpoint returns the **same response whether or not
//! an account exists**, and the email is sent from a background task, so
//! neither the body nor (to first order) the timing reveals who has an
//! account. The link puts the token in the URL *fragment*
//! (`/auth/verify#token=…`): fragments are never sent to servers, so the
//! token cannot leak via access logs or `Referer` when the web app loads; the
//! app then POSTs it to `/v1/auth/magic-link/verify`.
//!
//! **Signing in from Faro Ally** (docs/ALLY-APP-PLAN.md §3.2) uses the same
//! emailed link. The app asks with the hash of a random verifier it keeps
//! ([`app_start`]), and trades the link's token plus that verifier for a
//! bearer session ([`app_finish`]). So the link signs in the app that asked
//! and nothing else: someone who asks for a link to another person's
//! address gets nothing (the token goes to that person's mailbox), and a
//! program that intercepts the link has no verifier. A browser that opens
//! such a link is told it is the app's ([`verify_link`], `app_sign_in`) and
//! is not signed in.

use super::ApiJson;
use crate::auth::{normalize_display_name, normalize_email, session};
use crate::config::RegistrationMode;
use crate::db::repo::auth_tokens::AppLink;
use crate::db::repo::invites::{self, InviteKind};
use crate::db::repo::{account_keys, auth_tokens, sessions, users};
use crate::error::{AppError, AppResult};
use crate::mailer::Email;
use crate::ratelimit::Limit;
use crate::state::AppState;
use crate::tokens::{is_token_shaped, new_token, TokenPurpose};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use faro_crypto::random_bytes;
use faro_proto::UserId;
use serde::{Deserialize, Serialize};

/// Magic links expire after 15 minutes.
pub const MAGIC_LINK_TTL_MS: i64 = 15 * 60 * 1000;

#[derive(Debug, Deserialize)]
pub struct MagicLinkRequest {
    pub email: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MagicLinkResponse {
    pub status: String,
}

fn accepted() -> (StatusCode, Json<MagicLinkResponse>) {
    (
        StatusCode::ACCEPTED,
        Json(MagicLinkResponse {
            status: "if_account_exists_email_sent".to_owned(),
        }),
    )
}

/// `POST /v1/auth/magic-link`
pub async fn request_link(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<MagicLinkRequest>,
) -> AppResult<(StatusCode, Json<MagicLinkResponse>)> {
    send_link(&state, &req.email, None).await
}

/// `POST /v1/auth/app/start` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppStartRequest {
    pub email: String,
    /// [`app_challenge`] of the verifier the app keeps: 64 lowercase hex
    /// characters.
    pub challenge: String,
    /// The app's own name for itself, e.g. "Faro Ally on Sam's Mac". Shown
    /// to the person where they see their sessions; never checked.
    pub label: String,
}

/// The challenge for a verifier: lowercase hex of
/// `blake3::derive_key("faro app-sign-in challenge v1", verifier)`.
pub fn app_challenge(verifier: &str) -> String {
    hex::encode(app_challenge_bytes(verifier))
}

fn app_challenge_bytes(verifier: &str) -> [u8; 32] {
    blake3::derive_key("faro app-sign-in challenge v1", verifier.as_bytes())
}

fn is_challenge_shaped(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `POST /v1/auth/app/start`: [`request_link`] for Faro Ally. The answer is
/// the same whether or not the address has an account.
pub async fn app_start(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<AppStartRequest>,
) -> AppResult<(StatusCode, Json<MagicLinkResponse>)> {
    if !is_challenge_shaped(&req.challenge) {
        return Err(AppError::bad_request(
            "invalid_challenge",
            "challenge must be 64 lowercase hex characters",
        ));
    }
    let label = normalize_display_name(&req.label).ok_or_else(|| {
        AppError::bad_request("invalid_label", "label must be 1-64 printable characters")
    })?;
    let app = AppLink {
        challenge: req.challenge,
        label,
    };
    send_link(&state, &req.email, Some(&app)).await
}

/// Email a sign-in link to `email`, if it may sign in. For an app's link,
/// `app` goes on the stored link and never into the email: anyone can ask
/// for a link to any address, so the email carries no text a stranger chose.
async fn send_link(
    state: &AppState,
    email: &str,
    app: Option<&AppLink>,
) -> AppResult<(StatusCode, Json<MagicLinkResponse>)> {
    // A syntactically invalid address reveals nothing about accounts.
    let email = normalize_email(email)
        .ok_or_else(|| AppError::bad_request("invalid_email", "invalid email address"))?;
    let now = state.now_ms();

    // Per-address limit so the instance cannot be used to flood one inbox.
    // Applied whether or not the account exists, and answered with the same
    // response, so it is not an existence oracle either.
    let email_key = format!(
        "email:{}",
        state.hasher().hash(TokenPurpose::RateLimitEmail, &email)
    );
    let per_email = Limit::per_hour(state.config().rate_limit.magic_links_per_email_per_hour);
    if state
        .rate_limiter()
        .check_account(&email_key, per_email, now)
        .is_err()
    {
        tracing::info!("magic link suppressed by per-address rate limit");
        return Ok(accepted());
    }

    let existing = users::by_email(state.db().pool(), &email).await?;
    let link_user: Option<Option<UserId>> = match &existing {
        Some(u) if !u.disabled => Some(Some(u.id.clone())),
        Some(_) => None,
        None if may_register(state, &email, now).await? => Some(None),
        None => None,
    };
    let Some(user_id) = link_user else {
        return Ok(accepted());
    };

    let token = new_token();
    auth_tokens::insert_magic_link(
        state.db().pool(),
        &state.hasher().hash(TokenPurpose::MagicLink, &token),
        &email,
        user_id.as_ref(),
        app,
        now,
        now + MAGIC_LINK_TTL_MS,
    )
    .await?;

    let cfg = state.config();
    let for_app = if app.is_some() {
        "This link was asked for by the Faro Ally app. Open it on the device the app is on.\n"
    } else {
        ""
    };
    let mail = Email {
        to: email,
        subject: format!("Sign in to {}", cfg.instance.name),
        text: format!(
            "Use this link to sign in to {name}:\n\n{url}/auth/verify#token={token}\n\n\
             {for_app}\
             The link works once and expires in 15 minutes.\n\
             If you did not ask to sign in, you can ignore this email.\n",
            name = cfg.instance.name,
            url = cfg.public_url,
            token = token.as_str(),
        ),
    };
    crate::mailer::send_detached(&state.mailer(), mail, "sign-in");
    Ok(accepted())
}

#[derive(Deserialize)]
pub struct VerifyRequest {
    pub token: String,
}

impl std::fmt::Debug for VerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifyRequest { .. }")
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VerifyResponse {
    pub user: users::User,
    /// True if this sign-in created the account (open registration).
    pub created: bool,
}

/// Whether an address without an account may create one by signing in:
/// never in `closed` mode; in `open` mode if its domain is allowed; and in
/// `invite-only` or `open` mode if it holds a live invite (an ally may be
/// anywhere, not only on the college's domain).
async fn may_register(state: &AppState, email: &str, now: i64) -> AppResult<bool> {
    let reg = state.settings().registration;
    if reg.mode == RegistrationMode::Closed {
        return Ok(false);
    }
    if reg.mode == RegistrationMode::Open && reg.domain_allowed(email) {
        return Ok(true);
    }
    if !invites::live_kinds_for_email(state.db().pool(), email, now)
        .await?
        .is_empty()
    {
        return Ok(true);
    }
    group_invite_allows(state, state.db().pool(), email, now).await
}

/// Whether a live group invitation lets `email` create an account: only
/// while groups are on and the admin allows it (GROUPS.md §13). Like an ally
/// invite, it opens registration for that address only.
async fn group_invite_allows<'e>(
    state: &AppState,
    e: impl sqlx::Executor<'e, Database = sqlx::Any>,
    email: &str,
    now: i64,
) -> AppResult<bool> {
    let g = state.settings().groups;
    if !g.enabled || !g.invites_create_accounts {
        return Ok(false);
    }
    Ok(crate::db::repo::groups::live_invite_for_email(e, email, now).await?)
}

/// Local part of an email, as a starting display name for self-registered users.
pub(crate) fn default_display_name(email: &str) -> String {
    let local = email.split('@').next().unwrap_or("member");
    let name: String = local.chars().take(64).collect();
    if name.is_empty() {
        "member".to_owned()
    } else {
        name
    }
}

/// Whether `display_name` is still the one [`default_display_name`] gave
/// the account, i.e. the person has (most likely) never set one. The web
/// app's home page asks them to (`MeResponse::name_is_default`).
///
/// Not the rule the user search uses to keep names that give an address
/// away out of its results: that one also ignores case ("Sam" for
/// `sam@…`), see `db::repo::groups::search_users`.
pub(crate) fn name_is_default(display_name: &str, email: &str) -> bool {
    display_name == default_display_name(email)
}

/// Who a redeemed link signs in: the account, created now if the link was
/// for a new address and registration still allows it. Runs inside the
/// transaction that used the link up.
async fn redeemed_user(
    state: &AppState,
    tx: &mut sqlx::AnyConnection,
    link: &auth_tokens::RedeemedLink,
    now: i64,
) -> AppResult<(users::User, bool)> {
    let (user, created) = match &link.user_id {
        Some(id) => {
            let u = users::by_id(&mut *tx, id)
                .await?
                .filter(|u| !u.disabled)
                .ok_or(AppError::AuthFailed("invalid_or_expired_link"))?;
            (u, false)
        }
        None => match users::by_email(&mut *tx, &link.email).await? {
            // Someone created the account between request and verify.
            Some(u) if !u.disabled => (u, false),
            Some(_) => return Err(AppError::AuthFailed("invalid_or_expired_link")),
            None => {
                // Re-check policy at verify time: the admin may have closed
                // registration (or the invite may have expired) since the
                // link was sent.
                let reg = state.settings().registration;
                let kinds = invites::live_kinds_for_email(&mut *tx, &link.email, now).await?;
                let open_ok = reg.mode == RegistrationMode::Open && reg.domain_allowed(&link.email);
                let group_ok = !open_ok
                    && kinds.is_empty()
                    && group_invite_allows(state, &mut *tx, &link.email, now).await?;
                if reg.mode == RegistrationMode::Closed
                    || (!open_ok && kinds.is_empty() && !group_ok)
                {
                    return Err(AppError::Forbidden("registration_closed"));
                }
                let u = users::User {
                    id: UserId::from_random(&random_bytes::<16>()),
                    display_name: default_display_name(&link.email),
                    email: link.email.clone(),
                    roles: users::Roles {
                        admin: false,
                        // Self-registered accounts are members (they came to
                        // be held accountable); an ally invite alone makes
                        // an ally-only account.
                        member: open_ok || kinds.contains(&InviteKind::Member),
                        ally: kinds.contains(&InviteKind::Ally),
                    },
                    disabled: false,
                    created_at_ms: now,
                    deletion: None,
                };
                users::insert(&mut *tx, &u).await?;
                (u, true)
            }
        },
    };
    // An admin's member invite is redeemed by signing in.
    let mut user = user;
    if invites::consume_member_invites(tx, &user.email, &user.id, now).await? > 0 {
        users::grant_member(&mut *tx, &user.id).await?;
        user.roles.member = true;
    }
    users::touch_login(&mut *tx, &user.id, now).await?;
    Ok((user, created))
}

/// The `409 app_sign_in` answer to a browser that opened a link Faro Ally
/// asked for. It carries the app's label so the page can say which app; the
/// label was typed by whoever asked for the link, and the page shows it as
/// that.
fn app_sign_in_response(label: &str) -> Response {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "error": "app_sign_in",
            "message": "this link signs in the Faro Ally app, not a browser",
            "label": label,
        })),
    )
        .into_response()
}

/// `POST /v1/auth/magic-link/verify`
///
/// A link Faro Ally asked for is not accepted here and is **not used up**:
/// the answer is `409 app_sign_in`, and the page hands the token to the app.
pub async fn verify_link(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<VerifyRequest>,
) -> AppResult<Response> {
    let token = req.token.trim();
    if !is_token_shaped(token) {
        return Err(AppError::AuthFailed("invalid_or_expired_link"));
    }
    let hash = state.hasher().hash(TokenPurpose::MagicLink, token);
    let now = state.now_ms();

    let mut tx = state.db().begin_write().await?;
    if let Some(Some(app)) = auth_tokens::live_magic_link_app(&mut *tx, &hash, now).await? {
        return Ok(app_sign_in_response(&app.label));
    }
    let link = auth_tokens::consume_magic_link(&mut tx, &hash, now)
        .await?
        .ok_or(AppError::AuthFailed("invalid_or_expired_link"))?;
    let (user, created) = redeemed_user(&state, &mut tx, &link, now).await?;
    tx.commit().await?;

    let cookie = session::create(&state, &user).await?;
    Ok((
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(VerifyResponse { user, created }),
    )
        .into_response())
}

/// `POST /v1/auth/app/finish` body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppFinishRequest {
    /// The token from the emailed link.
    pub token: String,
    /// The verifier whose [`app_challenge`] the app sent to [`app_start`].
    pub verifier: String,
}

impl std::fmt::Debug for AppFinishRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AppFinishRequest { .. }")
    }
}

#[derive(Serialize, Deserialize)]
pub struct AppFinishResponse {
    /// The app's bearer token: `Authorization: Bearer <session_token>`.
    /// Returned once.
    pub session_token: String,
    pub user: users::User,
    /// True if this sign-in created the account.
    pub created: bool,
}

impl std::fmt::Debug for AppFinishResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppFinishResponse")
            .field("user", &self.user.id)
            .finish_non_exhaustive()
    }
}

/// `POST /v1/auth/app/finish`: trade an app's sign-in link and its verifier
/// for an app session.
///
/// A link no app asked for, and a verifier that doesn't match, get the same
/// answer as a bad link, and **leave the link unused**: whoever intercepted
/// a link can neither sign in with it nor spend it.
pub async fn app_finish(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<AppFinishRequest>,
) -> AppResult<Json<AppFinishResponse>> {
    const BAD: AppError = AppError::AuthFailed("invalid_or_expired_link");
    let token = req.token.trim();
    if !is_token_shaped(token) || !is_token_shaped(&req.verifier) {
        return Err(BAD);
    }
    let hash = state.hasher().hash(TokenPurpose::MagicLink, token);
    let now = state.now_ms();

    let mut tx = state.db().begin_write().await?;
    let Some(Some(app)) = auth_tokens::live_magic_link_app(&mut *tx, &hash, now).await? else {
        return Err(BAD);
    };
    // `blake3::Hash` compares in constant time.
    let mut stored = [0u8; 32];
    if hex::decode_to_slice(&app.challenge, &mut stored).is_err()
        || blake3::Hash::from(stored) != blake3::Hash::from(app_challenge_bytes(&req.verifier))
    {
        return Err(BAD);
    }
    let link = auth_tokens::consume_magic_link(&mut tx, &hash, now)
        .await?
        .ok_or(BAD)?;
    let (user, created) = redeemed_user(&state, &mut tx, &link, now).await?;
    tx.commit().await?;

    let session_token = session::create_app(&state, &user, &app.label).await?;
    tracing::info!(user = %user.id, "app session created");
    Ok(Json(AppFinishResponse {
        session_token: session_token.as_str().to_owned(),
        user,
        created,
    }))
}

/// `POST /v1/auth/logout`: always succeeds and always clears the cookie.
/// An app's bearer session ends the same way.
pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Response> {
    if let Some(s) = session::from_headers(&state, &headers).await? {
        sessions::delete(state.db().pool(), &s.session_hash).await?;
    }
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, session::clear_cookie(&state))],
    )
        .into_response())
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MeResponse {
    pub user: users::User,
    /// The account has made its keys (`PUT /v1/me/keys`).
    pub has_keys: bool,
    /// When this session signed in: deleting the account needs a sign-in
    /// within the last [`super::account::REAUTH_WINDOW_MS`].
    pub session_started_at_ms: i64,
    /// The pending deletion of this account, if the person asked for one.
    pub deletion: Option<users::PendingDeletion>,
    /// The display name is still the address's local part, the one signing
    /// in started with ([`name_is_default`]).
    pub name_is_default: bool,
    /// The time zone the web app shows times in and the person's computers
    /// start daily reports by: their own, else the instance's.
    pub time_zone: String,
    /// The zone the person picked, if any (else they follow the instance's,
    /// [`Self::instance_time_zone`]).
    pub own_time_zone: Option<String>,
    pub instance_time_zone: String,
    /// The instance offers words and pictures of the member's own choosing
    /// for their block screen (docs/BLOCKING.md §9.1), an admin setting.
    /// Not secret: it only decides whether the Blocking page offers it.
    pub block_screen_words: bool,
    /// The instance offers a daily Scripture passage and picture on Home,
    /// an admin setting. Not secret: it only decides whether Home offers
    /// it. Whether this person has it on is kept in their browser.
    pub daily_passage: bool,
}

/// `PATCH /v1/me` body: the fields a person may change about themself.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateMe {
    pub display_name: Option<String>,
    /// An IANA zone name, or `""` to follow the instance's again.
    pub time_zone: Option<String>,
}

/// `PATCH /v1/me`: change your own display name (1–64 printable
/// characters), as members, allies and admins see it, and as emails name
/// you. Accounts made by signing in start with the address's local part.
pub async fn update_me(
    State(state): State<AppState>,
    s: session::SessionUser,
    ApiJson(req): ApiJson<UpdateMe>,
) -> AppResult<Json<MeResponse>> {
    if let Some(name) = &req.display_name {
        let name = normalize_display_name(name).ok_or_else(|| {
            AppError::bad_request(
                "invalid_display_name",
                "display_name must be 1-64 printable characters",
            )
        })?;
        users::set_display_name(state.db().pool(), &s.user.id, &name).await?;
    }
    if let Some(zone) = &req.time_zone {
        let zone = zone.trim();
        if !zone.is_empty() && !crate::config::known_time_zone(zone) {
            return Err(AppError::bad_request(
                "invalid_time_zone",
                "time_zone must be a known time zone name, such as America/New_York",
            ));
        }
        users::set_time_zone(
            state.db().pool(),
            &s.user.id,
            (!zone.is_empty()).then_some(zone),
        )
        .await?;
        // The person's computers check in at once (a block list hint makes
        // them), and start their next report day by the new zone.
        state.live().publish(crate::live::Hint::BlockList {
            member: s.user.id.clone(),
        });
    }
    let user = users::by_id(state.db().pool(), &s.user.id)
        .await?
        .ok_or(AppError::Unauthorized)?;
    me_response(&state, user, s.session_started_at_ms).await
}

async fn me_response(
    state: &AppState,
    user: users::User,
    session_started_at_ms: i64,
) -> AppResult<Json<MeResponse>> {
    let pool = state.db().pool();
    let has_keys = account_keys::has_keys(pool, &user.id).await?;
    let own_time_zone = users::time_zone(pool, &user.id)
        .await?
        .filter(|z| crate::config::known_time_zone(z));
    let settings = state.settings();
    let instance_time_zone = settings.time_zone;
    Ok(Json(MeResponse {
        block_screen_words: settings.block_screen_words,
        daily_passage: settings.daily_passage,
        name_is_default: name_is_default(&user.display_name, &user.email),
        deletion: user.deletion,
        time_zone: own_time_zone
            .clone()
            .unwrap_or_else(|| instance_time_zone.clone()),
        own_time_zone,
        instance_time_zone,
        user,
        has_keys,
        session_started_at_ms,
    }))
}

/// `GET /v1/me`
pub async fn me(
    State(state): State<AppState>,
    s: session::SessionUser,
) -> AppResult<Json<MeResponse>> {
    me_response(&state, s.user, s.session_started_at_ms).await
}
