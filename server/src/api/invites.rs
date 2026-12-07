//! Ally invitations (§4.3, §5.2 step 1, §7 "Member" step 4).
//!
//! 1. A member invites an address: `POST /v1/me/invites {email}`. The
//!    invite token (256-bit, stored hashed, 7 days) is emailed as
//!    `<public_url>/invite#token=…` (a URL fragment, so the page load never
//!    reaches access logs or `Referer`).
//! 2. The invitee opens the link: `GET /v1/invites/{token}` shows who
//!    invited them and on which instance. That call has the token in its
//!    **path**, so a reverse proxy's access log records it (and the accept
//!    call below). The token is single-use and expires, and it only lets the
//!    invited address sign in or accept, but operators are told to keep those
//!    paths out of logs they ship elsewhere (SELF-HOSTING.md).
//! 3. They sign in with the invited address (an outstanding invite lets that
//!    address create an account even under `invite-only` registration; see
//!    [`crate::api::auth`]). Their browser generates an X25519 keypair,
//!    wraps the private key with their passphrase, and
//!    `POST /v1/invites/{token}/accept` uploads it ([`AllyKeyUpload`]). The
//!    link is now `pending`.
//! 4. The member compares safety codes with the ally and signs an
//!    endorsement of that key (see [`crate::api::allies`]).
//!
//! Only the invited address can accept: possession of the link alone is not
//! enough, so an intercepted or forwarded invite cannot be used by someone
//! else. Nobody, including an instance admin, can create a link for a
//! member: invites are created from the member's own session and approval
//! needs the member's signing key.

use super::account::REAUTH_WINDOW_MS;
use super::allies::{end_link, EndReason};
use super::keys::{parse_wrapped, RewrapResponse, MAX_WRAPPED_BYTES};
use super::ApiJson;
use crate::auth::normalize_email;
use crate::auth::session::SessionUser;
use crate::db::repo::invites::{self, InviteKind, InviteRow};
use crate::db::repo::{allies, group_roster, is_unique_violation, users};
use crate::error::{AppError, AppResult};
use crate::mailer::Email;
use crate::state::AppState;
use crate::tokens::{is_token_shaped, new_token, TokenPurpose};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use faro_proto::api::{AllyKeyUpload, REQUEST_MAX_SKEW_MS};
use faro_proto::encoding::b64_encode;
use faro_proto::keys::{key_id, ProvenAllyKeyRewrap};
use faro_proto::{EncPublicKey, UserId};
use serde::{Deserialize, Serialize};

/// Invites expire after 7 days.
pub const INVITE_TTL_MS: i64 = 7 * 24 * 3600 * 1000;
/// Unused, unexpired invites one account may have out at once.
pub const MAX_LIVE_INVITES: i64 = 20;
/// Live (pending + active) allies per member: as many as one recipient
/// manifest can list (every item is wrapped to each ally, and the ingest
/// limit is 64 envelopes per item).
pub const MAX_ALLIES: i64 = faro_proto::keys::MAX_MANIFEST_ALLIES as i64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateInvite {
    pub email: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteCreated {
    pub email: String,
    pub expires_at_ms: i64,
    /// Also emailed. Returned so the member can share it another way if
    /// email is slow; only the invited address can accept it.
    pub invite_url: String,
}

/// What [`MAX_LIVE_INVITES`] counts: unused, unexpired email invitations
/// and alliance proposals that are open in the sender's view (GROUPS.md
/// §7.6: they share the limit).
pub(crate) async fn live_invites_and_proposals(
    conn: &mut sqlx::AnyConnection,
    user: &UserId,
    now: i64,
) -> AppResult<i64> {
    Ok(invites::count_live_by_inviter(&mut *conn, user, now).await?
        + crate::db::repo::proposals::count_open_by_sender(&mut *conn, user, now).await?)
}

fn invite_url(state: &AppState, token: &str) -> String {
    format!("{}/invite#token={token}", state.config().public_url)
}

/// Create, store and email an invite. Shared by the member (ally invites)
/// and admin (member invites) endpoints.
pub(crate) async fn create(
    state: &AppState,
    inviter: &users::User,
    kind: InviteKind,
    email: &str,
) -> AppResult<InviteCreated> {
    // Nobody new joins through someone whose account is being deleted.
    if inviter.deletion.is_some() {
        return Err(crate::auth::session::account_being_deleted());
    }
    let now = state.now_ms();
    let mut conn = state.db().pool().acquire().await?;
    let live = live_invites_and_proposals(&mut conn, &inviter.id, now).await?;
    drop(conn);
    if live >= MAX_LIVE_INVITES {
        return Err(AppError::conflict(
            "too_many_invites",
            "too many open invitations; wait for some to be accepted or expire",
        ));
    }
    let token = new_token();
    let expires_at_ms = now + INVITE_TTL_MS;
    invites::insert(
        state.db().pool(),
        &InviteRow {
            token_hash: state.hasher().hash(TokenPurpose::Invite, &token),
            kind,
            inviter_id: inviter.id.clone(),
            email: email.to_owned(),
            created_at_ms: now,
            expires_at_ms,
        },
    )
    .await?;

    let url = invite_url(state, &token);
    let instance = &state.config().instance.name;
    let public_url = &state.config().public_url;
    let inviter_name = &inviter.display_name;
    let (subject, text) = match kind {
        InviteKind::Ally => (
            format!("{inviter_name} invited you to be their ally on {instance}"),
            format!(
                "{inviter_name} has invited you to be an accountability ally on {instance}.\n\n\
                 As an ally you are told when something needs attention, and you can read \
                 what {inviter_name} shares with you after unlocking Faro with your own \
                 passphrase. The people who run this server cannot read it, with one limit: \
                 you unlock it in a web page that this server sends you, so you rely on \
                 whoever runs it not to change that page. The notice at {public_url}/privacy \
                 says more.\n\n\
                 Accept the invitation (sign in with this email address):\n{url}\n\n\
                 The invitation expires in 7 days. If you did not expect it, you can ignore \
                 this email.\n"
            ),
        ),
        InviteKind::Member => (
            format!("You are invited to {instance}"),
            format!(
                "{inviter_name} has invited you to join {instance}, a Faro accountability \
                 instance.\n\nSign in with this email address to create your account:\n\
                 {url}\n\nThe invitation expires in 7 days. If you did not expect it, you can \
                 ignore this email.\n"
            ),
        ),
    };
    let mail = Email {
        to: email.to_owned(),
        subject,
        text,
    };
    crate::mailer::send_detached(&state.mailer(), mail, "invitation");
    Ok(InviteCreated {
        email: email.to_owned(),
        expires_at_ms,
        invite_url: url,
    })
}

/// `POST /v1/me/invites`: a member invites an ally.
pub async fn create_ally_invite(
    State(state): State<AppState>,
    s: SessionUser,
    ApiJson(req): ApiJson<CreateInvite>,
) -> AppResult<(StatusCode, Json<InviteCreated>)> {
    s.require_member()?;
    let email = normalize_email(&req.email)
        .ok_or_else(|| AppError::bad_request("invalid_email", "invalid email address"))?;
    if email == s.user.email {
        return Err(AppError::bad_request(
            "cannot_invite_self",
            "you cannot be your own ally",
        ));
    }
    let pool = state.db().pool();
    if allies::count_live(pool, &s.user.id).await? >= MAX_ALLIES {
        return Err(AppError::conflict(
            "too_many_allies",
            format!("a member can have at most {MAX_ALLIES} allies"),
        ));
    }
    if let Some(existing) = users::by_email(pool, &email).await? {
        if allies::live_state(pool, &s.user.id, &existing.id)
            .await?
            .is_some()
        {
            return Err(AppError::conflict(
                "already_linked",
                "this person is already your ally (or has a pending invitation accepted)",
            ));
        }
    }
    let created = create(&state, &s.user, InviteKind::Ally, &email).await?;
    tracing::info!(member = %s.user.id, "ally invitation created");
    Ok((StatusCode::CREATED, Json(created)))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteInfo {
    pub kind: String,
    pub inviter_display_name: String,
    pub instance_name: String,
    /// The address that must sign in to accept.
    pub email: String,
    pub expires_at_ms: i64,
}

async fn live_invite(state: &AppState, token: &str) -> AppResult<InviteRow> {
    if !is_token_shaped(token) {
        return Err(AppError::NotFound);
    }
    invites::find_live(
        state.db().pool(),
        &state.hasher().hash(TokenPurpose::Invite, token),
        state.now_ms(),
    )
    .await?
    .ok_or(AppError::NotFound)
}

/// `GET /v1/invites/{token}` (unauthenticated; rate-limited). Unknown, used
/// and expired tokens are indistinguishable (404), and so are invitations
/// from an account that is disabled or being deleted (usable again if the
/// deletion is cancelled).
pub async fn get_invite(
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> AppResult<Json<InviteInfo>> {
    let inv = live_invite(&state, &token).await?;
    let inviter = users::by_id(state.db().pool(), &inv.inviter_id)
        .await?
        .filter(|u| !u.disabled && u.deletion.is_none())
        .ok_or(AppError::NotFound)?;
    Ok(Json(InviteInfo {
        kind: inv.kind.as_str().to_owned(),
        inviter_display_name: inviter.display_name,
        instance_name: state.config().instance.name.clone(),
        email: inv.email,
        expires_at_ms: inv.expires_at_ms,
    }))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteAccepted {
    pub member_id: UserId,
    pub state: String,
    pub ally_key_id: String,
}

/// `POST /v1/invites/{token}/accept`: the invited person (signed in with
/// the invited address) uploads their encryption key.
pub async fn accept(
    State(state): State<AppState>,
    Path(token): Path<String>,
    s: SessionUser,
    ApiJson(up): ApiJson<AllyKeyUpload>,
) -> AppResult<(StatusCode, Json<InviteAccepted>)> {
    s.require_not_being_deleted()?;
    validate_ally_key_upload(&up)?;
    let inv = live_invite(&state, &token).await?;
    // Member invites are redeemed by signing in, not here.
    if inv.kind != InviteKind::Ally {
        return Err(AppError::NotFound);
    }
    if s.user.email != inv.email {
        return Err(AppError::Forbidden("invite_email_mismatch"));
    }
    let member = inv.inviter_id.clone();
    let now = state.now_ms();

    let mut tx = state.db().begin_write().await?;
    // Everything is checked before the invite is consumed, and in one
    // transaction, so a mistake (a freshly generated key on a second
    // device) does not burn it.
    let ally_key_id = accept_ally_link(&mut tx, &member, &s.user.id, Some(&up), None, now).await?;
    if !invites::consume(&mut *tx, &inv.token_hash, &s.user.id, now).await? {
        return Err(AppError::NotFound);
    }
    tx.commit().await?;
    tracing::info!(member = %member, ally = %s.user.id, "ally invitation accepted");

    crate::notify::send_notice(
        &state,
        &member,
        format!("{} accepted your invitation", s.user.display_name),
        format!(
            "{} accepted your invitation to be your ally on {}. Open Faro, compare safety \
             codes with them, and approve them to start sharing.",
            s.user.display_name,
            state.config().instance.name
        ),
    );
    Ok((
        StatusCode::CREATED,
        Json(InviteAccepted {
            member_id: member,
            state: allies::LinkState::Pending.as_str().to_owned(),
            ally_key_id,
        }),
    ))
}

// ---- Accepting to be someone's ally ------------------------------------------
//
// Shared by email invitations (bound to an address, above) and alliance
// proposals in groups (bound to a user id, `super::proposals`). Both end in
// the same place: a **pending** link. Only the member's signed approval
// (`POST /v1/me/allies/{ally_id}/approve`) ever makes it active.

/// Check an uploaded ally key before anything is stored.
pub(crate) fn validate_ally_key_upload(up: &AllyKeyUpload) -> AppResult<()> {
    if faro_crypto::validate_enc_pubkey(&up.enc_pubkey).is_err() {
        return Err(AppError::bad_request(
            "invalid_enc_pubkey",
            "enc_pubkey is not a usable X25519 key",
        ));
    }
    if !up.wrapped_privkey.is_object() || up.wrapped_privkey.to_string().len() > MAX_WRAPPED_BYTES {
        return Err(AppError::bad_request(
            "invalid_wrapped_key",
            "wrapped_privkey must be a JSON object of at most 8 KiB",
        ));
    }
    Ok(())
}

/// Inside a transaction: `user`'s ally key, by its fingerprint. Their
/// existing key if they have one (an upload must then be that same key),
/// else the uploaded one, stored now. Without either: `409
/// ally_key_required`.
pub(crate) async fn ensure_ally_key(
    tx: &mut sqlx::AnyConnection,
    user: &UserId,
    up: Option<&AllyKeyUpload>,
    now: i64,
) -> AppResult<String> {
    if let Some(up) = up {
        validate_ally_key_upload(up)?;
    }
    match (allies::live_key(&mut *tx, user).await?, up) {
        (Some(k), Some(up)) if k.enc_pubkey != up.enc_pubkey => {
            // One key per ally: replacing it would silently cut them off
            // from every other member who endorsed the old one.
            Err(AppError::conflict(
                "ally_key_mismatch",
                "you already have an ally key; unlock it (GET /v1/me/ally-key) and use it",
            ))
        }
        (Some(k), _) => Ok(k.key_id),
        (None, Some(up)) => {
            allies::insert_key(&mut *tx, user, &up.enc_pubkey, &up.wrapped_privkey, now).await?;
            Ok(key_id(up.enc_pubkey.as_bytes()))
        }
        (None, None) => Err(AppError::conflict(
            "ally_key_required",
            "create your ally key first: send it with the request (ally_key)",
        )),
    }
}

/// Inside a transaction: `ally` agrees to be `member`'s ally, with their
/// existing ally key or `up`. Creates the **pending** link (labelled with
/// `origin_group` when it was proposed in a group) and returns the ally
/// key's fingerprint. Neither side may be on the way out: the member was
/// not told about a new ally in their deletion notice, nor the ally about a
/// new member. The member must have room for another ally; only the caller
/// (the person accepting) learns why not.
///
/// The caller has established that `ally` is the person entitled to accept
/// (the invited address, or a proposal's recipient or sender).
pub(crate) async fn accept_ally_link(
    tx: &mut sqlx::AnyConnection,
    member: &UserId,
    ally: &UserId,
    up: Option<&AllyKeyUpload>,
    origin_group: Option<&str>,
    now: i64,
) -> AppResult<String> {
    if member == ally {
        return Err(AppError::bad_request(
            "cannot_invite_self",
            "you cannot be your own ally",
        ));
    }
    if users::is_being_deleted(&mut *tx, member).await? {
        return Err(AppError::NotFound);
    }
    super::account::refuse_if_being_deleted(&mut *tx, ally).await?;
    let already = || AppError::conflict("already_linked", "these two people are already linked");
    if allies::live_state(&mut *tx, member, ally).await?.is_some() {
        return Err(already());
    }
    if allies::count_live(&mut *tx, member).await? >= MAX_ALLIES {
        return Err(AppError::conflict(
            "too_many_allies",
            format!("a member can have at most {MAX_ALLIES} allies, and this one has no room"),
        ));
    }
    let ally_key_id = ensure_ally_key(tx, ally, up, now).await?;
    match allies::insert_pending(&mut *tx, member, ally, origin_group, now).await {
        Ok(_) => {}
        Err(e) if is_unique_violation(&e) => return Err(already()),
        Err(e) => return Err(e.into()),
    }
    users::grant_ally(&mut *tx, ally).await?;
    Ok(ally_key_id)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllyKeyBlob {
    pub enc_pubkey: EncPublicKey,
    pub key_id: String,
    /// Passphrase-wrapped private key, opened in the browser.
    pub wrapped_privkey: serde_json::Value,
    pub created_at_ms: i64,
}

/// `GET /v1/me/ally-key`: the caller's own wrapped ally key, so they can
/// unlock it on another browser.
pub async fn get_my_ally_key(
    State(state): State<AppState>,
    s: SessionUser,
) -> AppResult<Json<AllyKeyBlob>> {
    let k = allies::live_key(state.db().pool(), &s.user.id)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(AllyKeyBlob {
        enc_pubkey: k.enc_pubkey,
        key_id: k.key_id,
        wrapped_privkey: k.wrapped_privkey,
        created_at_ms: k.created_at_ms,
    }))
}

// ---- Re-wrapping the ally key ---------------------------------------------
//
// An ally changes their passphrase, or gets a new recovery code, by
// replacing `wrapped_privkey`. The key itself never changes, so no member
// has to approve anything again and safety codes stay the same.
//
// The instance can't tell a good wrapping from garbage, so a stolen session
// alone must not be able to overwrite it: that would lock the ally out of
// every member they support. Members prove possession by signing
// (`PUT /v1/me/keys/wrapped`). An X25519 key can't sign, so the instance
// seals a challenge to the ally's public key instead, and only the holder of
// the private key can open it. The browser answers with a MAC keyed by the
// challenge (`AllyKeyRewrap::proof`), never the challenge itself, so this
// can't be used to make the browser open other sealed boxes for the
// instance. The challenge is a keyed hash over the ally, their key, the time
// and the wrapping it replaces, so it needs no storage, expires after
// `REQUEST_MAX_SKEW_MS`, and is good for one change only.

/// `POST /v1/me/ally-key/challenge` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllyKeyChallenge {
    pub enc_pubkey: EncPublicKey,
    /// The instance's clock, for the [`faro_proto::keys::AllyKeyRewrap`].
    pub issued_at_ms: i64,
    /// A 32-byte challenge sealed to `enc_pubkey` (`crypto_box_seal`),
    /// base64url.
    pub sealed_challenge: String,
}

fn challenge_for(
    state: &AppState,
    ally: &UserId,
    key: &allies::AllyKeyRow,
    issued_at_ms: i64,
) -> blake3::Hash {
    // Only the last field can contain a newline.
    let input = format!(
        "{}\n{}\n{issued_at_ms}\n{}",
        ally.as_str(),
        key.enc_pubkey.to_b64(),
        key.wrapped_privkey
    );
    state.hasher().mac(TokenPurpose::AllyKeyChallenge, &input)
}

/// `POST /v1/me/ally-key/challenge`: a challenge only the caller's ally key
/// can open, for [`put_my_wrapped_ally_key`].
pub async fn ally_key_challenge(
    State(state): State<AppState>,
    s: SessionUser,
) -> AppResult<Json<AllyKeyChallenge>> {
    let k = allies::live_key(state.db().pool(), &s.user.id)
        .await?
        .ok_or(AppError::NotFound)?;
    let issued_at_ms = state.now_ms();
    let challenge = challenge_for(&state, &s.user.id, &k, issued_at_ms);
    let sealed = faro_crypto::seal_to(&k.enc_pubkey, challenge.as_bytes())
        .map_err(|_| AppError::internal("could not seal the challenge"))?;
    Ok(Json(AllyKeyChallenge {
        enc_pubkey: k.enc_pubkey,
        issued_at_ms,
        sealed_challenge: b64_encode(&sealed),
    }))
}

/// `PUT /v1/me/ally-key/wrapped`: replace the wrapped copy of the caller's
/// ally key (a new passphrase, or a new recovery code), proven with a
/// challenge from [`ally_key_challenge`]. The public key can't change.
/// Like the member's re-wrap, this notifies nobody: nothing anyone else
/// sees has changed.
pub async fn put_my_wrapped_ally_key(
    State(state): State<AppState>,
    s: SessionUser,
    ApiJson(proven): ApiJson<ProvenAllyKeyRewrap>,
) -> AppResult<Json<RewrapResponse>> {
    let req = &proven.body;
    if &req.instance_id != state.instance_id() || req.ally_id != s.user.id {
        return Err(AppError::bad_request(
            "rewrap_mismatch",
            "the request must name this instance and your account",
        ));
    }
    let wrapped_privkey = parse_wrapped("wrapped_privkey", &req.wrapped_privkey)?;
    let pool = state.db().pool();
    let k = allies::live_key(pool, &s.user.id).await?.ok_or_else(|| {
        AppError::conflict(
            "ally_key_required",
            "you have no ally key; accept an invitation first",
        )
    })?;
    if req.enc_pubkey != k.enc_pubkey {
        return Err(AppError::conflict(
            "ally_key_mismatch",
            "your ally key can't be replaced, only wrapped under a new passphrase",
        ));
    }
    let now = state.now_ms();
    if req.issued_at_ms > now || now.abs_diff(req.issued_at_ms) > REQUEST_MAX_SKEW_MS.unsigned_abs()
    {
        return Err(AppError::bad_request(
            "stale_request",
            "the challenge has expired; ask for a new one",
        ));
    }
    let challenge = challenge_for(&state, &s.user.id, &k, req.issued_at_ms);
    let expected = req.proof(challenge.as_bytes());
    // `blake3::Hash` compares in constant time.
    if blake3::Hash::from_bytes(proven.proof.0) != blake3::Hash::from_bytes(expected.0) {
        return Err(AppError::bad_request(
            "bad_rewrap_proof",
            "the proof is wrong, or its challenge was already used",
        ));
    }
    if !allies::replace_wrapped(pool, &k.id, &k.wrapped_privkey, &wrapped_privkey).await? {
        return Err(AppError::conflict(
            "stale_request",
            "your key was changed while this request was being made",
        ));
    }
    tracing::info!(ally = %s.user.id, "ally re-wrapped their key");
    Ok(Json(RewrapResponse { updated_at_ms: now }))
}

// ---- Replacing a lost ally key --------------------------------------------
//
// An ally who has lost both their passphrase and their recovery code can't
// open their key again, and nobody can do it for them. They may replace the
// key instead (PROTOCOL.md §4.3). No member's approval carries over: an
// approval is a signature over one key, made after comparing its safety
// code, so each active link ends and starts again as pending, and each
// member approves the new key the way they approved the first one.
//
// This can't be proven with the old key (it is lost), so a session is all
// it takes. What a stolen session gains is bounded by that:
//
// * it needs a fresh sign-in ([`REAUTH_WINDOW_MS`]), like deleting the
//   account, and it is told to the ally by email at once;
// * it shares nothing new with anyone: the new key is a recipient of
//   nothing until a member compares its safety code with the ally and
//   approves, and every member is told that the key changed and to ask
//   the ally before approving;
// * what it takes away (the ally's access to each member) a stolen session
//   could already take away by leaving, and the member and their other
//   allies hear of it the same way, by an `ally_removed` alert nobody can
//   switch off;
// * it can be done once in [`ALLY_KEY_REPLACE_EVERY_MS`], so it can't be
//   used to flood members with alerts.
//
// Nothing sealed to the old key can be opened with the new one: reports and
// events from before stay unreadable to this ally.

/// How long after one replacement the next is refused.
pub const ALLY_KEY_REPLACE_EVERY_MS: i64 = 24 * 3600 * 1000;

/// `POST /v1/me/ally-key/replace` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllyKeyReplaced {
    pub enc_pubkey: EncPublicKey,
    pub key_id: String,
    /// The members who had approved the old key. The caller is not their
    /// ally again until each approves the new one.
    pub to_reapprove: Vec<UserId>,
}

/// `POST /v1/me/ally-key/replace`: the caller, who has lost their ally key,
/// replaces it with a new one (above). `409 ally_key_required` without a
/// key to replace (create one by accepting an invitation), `403
/// reauth_required` unless they signed in within [`REAUTH_WINDOW_MS`], `409
/// ally_key_replaced_recently` within [`ALLY_KEY_REPLACE_EVERY_MS`] of the
/// last time.
pub async fn replace_my_ally_key(
    State(state): State<AppState>,
    s: SessionUser,
    ApiJson(up): ApiJson<AllyKeyUpload>,
) -> AppResult<Json<AllyKeyReplaced>> {
    s.require_not_being_deleted()?;
    let now = state.now_ms();
    if now.saturating_sub(s.session_started_at_ms) > REAUTH_WINDOW_MS {
        return Err(AppError::Forbidden("reauth_required"));
    }
    validate_ally_key_upload(&up)?;
    let me = &s.user.id;

    let mut tx = state.db().begin_write().await?;
    super::account::refuse_if_being_deleted(&mut *tx, me).await?;
    let old = allies::live_key(&mut *tx, me).await?.ok_or_else(|| {
        AppError::conflict(
            "ally_key_required",
            "you have no ally key to replace; accept an invitation first",
        )
    })?;
    if old.enc_pubkey == up.enc_pubkey {
        return Err(AppError::bad_request(
            "ally_key_unchanged",
            "that is the key you already have; make a new one",
        ));
    }
    if let Some(at) = allies::last_key_replacement(&mut *tx, me).await? {
        if now.saturating_sub(at) < ALLY_KEY_REPLACE_EVERY_MS {
            return Err(AppError::conflict(
                "ally_key_replaced_recently",
                "you replaced your ally key less than a day ago; try again later",
            ));
        }
    }
    if !allies::revoke_key(&mut *tx, &old.id, now).await? {
        return Err(AppError::conflict(
            "stale_request",
            "your key was changed while this request was being made",
        ));
    }
    allies::insert_key(&mut *tx, me, &up.enc_pubkey, &up.wrapped_privkey, now).await?;
    // A group signing key's seed is sealed to the old key: it is as lost.
    // Without the row, they can make a new one (`PUT /v1/me/group-sign-key`).
    group_roster::delete_sign_key(&mut *tx, me).await?;

    // Each approved link was an approval of the old key. Pending ones were
    // never approved: the member will be shown the new key's safety code.
    let mut to_reapprove = Vec::new();
    for l in allies::list_for_ally(&mut *tx, me).await? {
        if l.state != allies::LinkState::Active {
            continue;
        }
        end_link(&mut tx, &l.member_id, me, EndReason::KeyReplaced, now).await?;
        allies::insert_pending_rekeyed(
            &mut *tx,
            &l.member_id,
            me,
            l.origin_group_id.as_deref(),
            now,
        )
        .await?;
        to_reapprove.push(l.member_id);
    }
    tx.commit().await?;
    tracing::info!(ally = %me, members = to_reapprove.len(), "ally replaced their key");

    let instance = &state.config().instance.name;
    let name = &s.user.display_name;
    crate::notify::send_notice(
        &state,
        me,
        format!("Your ally key on {instance} was replaced"),
        format!(
            "The key that opens what people share with you on {instance} was replaced with \
             a new one just now. Everyone you were an ally for has been asked to approve \
             you again, and until they do you can't see anything of theirs. If this wasn't \
             you, sign in, change how you sign in, and tell the people you support not to \
             approve the new key."
        ),
    );
    for member in &to_reapprove {
        crate::notify::send_notice(
            &state,
            member,
            format!("{name} replaced their ally key"),
            format!(
                "{name} replaced their ally key on {instance}, which people do when they \
                 have lost the old one. They can't see anything of yours until you approve \
                 them again: open Faro, compare the new safety code with them in person or \
                 on a call, and approve. Until you open Faro, your devices keep encrypting \
                 new items to the key they lost. If {name} didn't tell you about this, ask \
                 them before you approve: someone who got into their account could have \
                 done it."
            ),
        );
    }
    Ok(Json(AllyKeyReplaced {
        enc_pubkey: up.enc_pubkey,
        key_id: key_id(up.enc_pubkey.as_bytes()),
        to_reapprove,
    }))
}
