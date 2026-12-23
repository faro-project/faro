//! Ally invitations (§4.3, §5.2 step 1, §7 "Member" step 4; PROTOCOL.md
//! §4.3).
//!
//! 1. A member with account keys invites an address:
//!    `POST /v1/me/invites {email}` (`409 keys_required` without keys). The
//!    invite token (256-bit, stored hashed, 7 days) is emailed as
//!    `<public_url>/invite#token=…` (a URL fragment, so the page load never
//!    reaches access logs or `Referer`). With `send_email: false` nothing is
//!    emailed: the member's browser adds a secret of its own to the link,
//!    which this instance never sees, and the member sends it themself
//!    (PROTOCOL.md §5.3). Either way the answer has the link without a
//!    secret. Inviting an address again makes another link; the earlier ones
//!    keep working until they expire.
//! 2. The invitee opens the link: `GET /v1/invites/{token}` shows who
//!    invited them and on which instance. That call has the token in its
//!    **path**, so a reverse proxy's access log records it (and the accept
//!    call below). The token is single-use and expires, and it only lets the
//!    invited address sign in or accept, but operators are told to keep those
//!    paths out of logs they ship elsewhere (SELF-HOSTING.md).
//! 3. They sign in with the invited address (an outstanding invite lets that
//!    address create an account even under `invite-only` registration; see
//!    [`crate::api::auth`]), make their account keys if they have none
//!    (`PUT /v1/me/keys`), and accept: `POST /v1/invites/{token}/accept`
//!    with `{}`. It carries no key: the ally's keys are their account keys,
//!    and an account without them gets `409 keys_required`. The link is now
//!    `pending`. An ally whose link had the member's secret then stores a
//!    proof of it (`PUT /v1/ally/members/{member_id}/link-proof`).
//! 4. The member checks that proof, or compares safety codes with the ally
//!    when there is none, and signs an endorsement of the ally's signing key
//!    (see [`crate::api::allies`]).
//!
//! Only the invited address can accept: possession of the link alone is not
//! enough, so an intercepted or forwarded invite cannot be used by someone
//! else. Nobody, including an instance admin, can create a link for a
//! member: invites are created from the member's own session and approval
//! needs the member's signing key.

use super::keys::{keys_required, require_keys};
use super::ApiJson;
use crate::auth::normalize_email;
use crate::auth::session::SessionUser;
use crate::db::repo::invites::{self, InviteKind, InviteRow};
use crate::db::repo::{account_keys, allies, is_unique_violation, users};
use crate::error::{AppError, AppResult};
use crate::mailer::Email;
use crate::state::AppState;
use crate::tokens::{is_token_shaped, new_token, TokenPurpose};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use faro_proto::UserId;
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
    /// `false`: the member sends the link themself, and this instance emails
    /// nothing. An instance older than this field ignores it and emails.
    #[serde(default = "yes")]
    pub send_email: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteCreated {
    pub email: String,
    pub expires_at_ms: i64,
    /// The link that is emailed, or that the member's browser adds its
    /// secret to (PROTOCOL.md §5.3). Only the invited address can accept it.
    pub invite_url: String,
    /// Whether the invitation is being emailed, so the member's page can
    /// tell when an instance ignored `send_email: false` (an older one
    /// leaves this out).
    #[serde(default = "yes")]
    pub emailed: bool,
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

/// Create, store and (unless told not to) email an invite. Shared by the
/// member (ally invites) and admin (member invites) endpoints.
pub(crate) async fn create(
    state: &AppState,
    inviter: &users::User,
    kind: InviteKind,
    email: &str,
    send_email: bool,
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

    let created = InviteCreated {
        email: email.to_owned(),
        expires_at_ms,
        invite_url: invite_url(state, &token),
        emailed: send_email,
    };
    if !send_email {
        return Ok(created);
    }
    let url = &created.invite_url;
    let instance = &state.config().instance.name;
    let public_url = &state.config().public_url;
    let inviter_name = &inviter.display_name;
    let (subject, text) = match kind {
        InviteKind::Ally => (
            format!("{inviter_name} invited you to be their ally on {instance}"),
            format!(
                "{inviter_name} has invited you to be an accountability ally on {instance}.\n\n\
                 As an ally you are told when something needs attention, and you can read \
                 what {inviter_name} shares with you after unlocking your own keys in Faro. \
                 The people who run this server cannot read it, with one limit: \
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
    Ok(created)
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
    // An ally is approved with the member's signing key.
    require_keys(pool, &s.user.id).await?;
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
    let created = create(&state, &s.user, InviteKind::Ally, &email, req.send_email).await?;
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

/// `POST /v1/invites/{token}/accept` body: `{}`. It carries no key
/// (PROTOCOL.md §4.3); a JSON body is still required, like every
/// state-changing request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptInvite {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteAccepted {
    pub member_id: UserId,
    pub state: String,
}

/// `POST /v1/invites/{token}/accept`: the invited person (signed in with
/// the invited address, with account keys) agrees to be the inviter's ally.
/// `409 keys_required` without keys.
pub async fn accept(
    State(state): State<AppState>,
    Path(token): Path<String>,
    s: SessionUser,
    ApiJson(_): ApiJson<AcceptInvite>,
) -> AppResult<(StatusCode, Json<InviteAccepted>)> {
    s.require_not_being_deleted()?;
    let inv = live_invite(&state, &token).await?;
    // Member invites are redeemed by signing in, or by [`join`].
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
    // transaction, so a refusal (no keys yet) does not burn it.
    accept_ally_link(&mut tx, &member, &s.user.id, None, now).await?;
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
            "{} accepted your invitation to be your ally on {}. Open Faro to approve \
             them and start sharing. It says there whether you have a safety code to compare \
             with them first.",
            s.user.display_name,
            state.config().instance.name
        ),
    );
    Ok((
        StatusCode::CREATED,
        Json(InviteAccepted {
            member_id: member,
            state: allies::LinkState::Pending.as_str().to_owned(),
        }),
    ))
}

/// `POST /v1/invites/{token}/join` answer: the account, now a member.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteJoined {
    pub user: users::User,
}

/// `POST /v1/invites/{token}/join` with `{}`: someone already signed in
/// with the invited address redeems an admin's member invitation. Signing
/// in redeems it too (see [`crate::api::auth`]), but an account that has a
/// session already, such as an ally's, has no reason to sign in again.
/// Needs no keys, like that sign-in.
pub async fn join(
    State(state): State<AppState>,
    Path(token): Path<String>,
    s: SessionUser,
    ApiJson(_): ApiJson<AcceptInvite>,
) -> AppResult<Json<InviteJoined>> {
    s.require_not_being_deleted()?;
    let inv = live_invite(&state, &token).await?;
    if inv.kind != InviteKind::Member {
        return Err(AppError::NotFound);
    }
    if s.user.email != inv.email {
        return Err(AppError::Forbidden("invite_email_mismatch"));
    }
    let now = state.now_ms();
    let mut tx = state.db().begin_write().await?;
    // Every live member invite for the address, as a sign-in would.
    if invites::consume_member_invites(&mut tx, &s.user.email, &s.user.id, now).await? == 0 {
        return Err(AppError::NotFound);
    }
    users::grant_member(&mut *tx, &s.user.id).await?;
    tx.commit().await?;
    tracing::info!(user = %s.user.id, "member invitation redeemed by a signed-in account");
    let mut user = s.user;
    user.roles.member = true;
    Ok(Json(InviteJoined { user }))
}

// ---- Accepting to be someone's ally ------------------------------------------
//
// Shared by email invitations (bound to an address, above) and alliance
// proposals in groups (bound to a user id, `super::proposals`). Both end in
// the same place: a **pending** link. Only the member's signed approval
// (`POST /v1/me/allies/{ally_id}/approve`) ever makes it active.

/// Inside a transaction: `ally` agrees to be `member`'s ally. Both need
/// account keys (`409 keys_required`, PROTOCOL.md §4.3): the member
/// approves with theirs, and endorses the ally's. Creates the **pending**
/// link (labelled with `origin_group` when it was proposed in a group).
/// Neither side may be on the way out: the member was not told about a new
/// ally in their deletion notice, nor the ally about a new member. The
/// member must have room for another ally; only the caller (the person
/// accepting) learns why not.
///
/// The caller has established that `ally` is the person entitled to accept
/// (the invited address, or a proposal's recipient or sender).
pub(crate) async fn accept_ally_link(
    tx: &mut sqlx::AnyConnection,
    member: &UserId,
    ally: &UserId,
    origin_group: Option<&str>,
    now: i64,
) -> AppResult<()> {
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
    for who in [ally, member] {
        if !account_keys::has_keys(&mut *tx, who).await? {
            return Err(keys_required());
        }
    }
    match allies::insert_pending(&mut *tx, member, ally, origin_group, now).await {
        Ok(_) => {}
        Err(e) if is_unique_violation(&e) => return Err(already()),
        Err(e) => return Err(e.into()),
    }
    users::grant_ally(&mut *tx, ally).await?;
    Ok(())
}
