//! Account keys (PROTOCOL.md §4.3) and the key directory a
//! member's devices read.
//!
//! **Every account has one key set**, made once in the client, whatever the
//! person does on the instance: an Ed25519 signing key, which is the
//! account's identity, and an X25519 encryption key bound to it by a signed
//! `MemberEncKeyBinding`. Both come from one seed, which the instance holds
//! only wrapped (`wrapped_keys`, opaque: a JSON object of at most
//! [`MAX_WRAPPED_KEYS_BYTES`]).
//!
//! | Route | |
//! |---|---|
//! | `PUT /v1/me/keys` | [`MyKeys`], once: `409 keys_exist` afterwards |
//! | `GET /v1/me/keys` | the same four fields; `404` before the account has keys |
//! | `PUT /v1/me/keys/wrapped` | a signed `KeyRewrap` (format 2): new wrapped copies of the same keys |
//! | `POST /v1/me/keys/replace` | new keys in place of lost ones (below) |
//! | `GET /v1/members/{id}/keys` | the member's public keys, for the member and their own devices |
//!
//! An account without keys can still sign in, and an admin can still
//! administer. Whatever needs the caller's keys answers `409 keys_required`
//! ([`keys_required`]): enrolling a device, inviting or accepting an ally,
//! proposals, opening or joining a group, signing a message, an endorsement
//! or a key transfer.
//!
//! The instance verifies every signature it stores, even though devices and
//! browsers verify everything themselves: catching a bad binding at upload
//! gives a clear error instead of a silently broken setup. Checks run
//! cheapest first: sizes and shapes, then the keys themselves, then what the
//! binding names, then the signature.
//!
//! ## Replacing lost keys (§4.3)
//!
//! Someone who can open no copy of their seed can't be helped by anyone:
//! the instance holds only wrapped copies. They may start a new key set.
//! Nothing carries over, because everything other people trusted was a
//! statement about the old signing key. In one transaction the instance:
//!
//! 1. marks the old keys revoked, drops their wrapped copies, and stores the
//!    new ones;
//! 2. ends each **active** ally link the account has, **in either
//!    direction**, and starts a **pending** link in its place, marked
//!    `rekeyed_at`. Where the account is the ally, the member's feed gets an
//!    `ally_removed` alert with detail `rekeyed:<account id>`. Where it is
//!    the member, its feed gets one such alert for all of its allies, and
//!    each ally is told by an alert only they receive
//!    (`allies::end_link`). Pending links stay as they were;
//! 3. removes each of the account's devices, raising the tamper-class
//!    `device_removed` alert (detail `keys_replaced`) for each one that was
//!    active: a device pinned the old signing key and accepts nothing
//!    signed by another;
//! 4. deletes the account's recipient manifests and block lists, the
//!    endorsements it made and those made of it;
//! 5. leaves the account in its groups: its roster entry changes by a
//!    `keys` change a facilitator signs, and whole-group posting pauses
//!    until then (`GET /v1/groups/{id}/roster/pending`).
//!
//! The old key can't prove anything (it is lost), so this takes only a
//! session. What a stolen one gains is bounded:
//!
//! * it needs a sign-in within the last [`REAUTH_WINDOW_MS`]
//!   (`403 reauth_required`);
//! * the person is emailed at once, and so is everyone whose link ended;
//! * it is refused for [`KEYS_REPLACE_COOLDOWN_MS`] after the last
//!   replacement (`409 keys_replaced_recently`);
//! * it shares nothing: the new keys read nothing until a person compares
//!   the new safety code and approves;
//! * what it takes away (the account's access as an ally, its devices'
//!   reporting) a session could already take away by leaving and by
//!   removing devices, and it is announced the same way, by alerts nobody
//!   can switch off.
//!
//! Other refusals: `409 keys_required` (nothing to replace),
//! `400 keys_unchanged`, and `409 account_deleting`.

use super::account::REAUTH_WINDOW_MS;
use super::allies::{end_link, EndReason};
use super::ApiJson;
use crate::auth::session::SessionUser;
use crate::db::repo::alerts::{self, AlertSource, NewAlert};
use crate::db::repo::allies::{self, LinkState};
use crate::db::repo::devices::{self, DeviceStatus};
use crate::db::repo::{
    account_keys, block_lists, device_inbox_keys, endorsements, is_unique_violation,
    liveness as liveness_repo, manifests,
};
use crate::device_auth::DeviceOrSession;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use faro_proto::api::key_errors::{KEYS_EXIST, KEYS_REPLACED_RECENTLY, KEYS_UNCHANGED};
use faro_proto::api::{
    KeyRewrapRequest, MemberKeysResponse, MyKeys, ReplaceKeysRequest, ReplaceKeysResponse,
    ServerAlertKind, KEYS_REPLACE_COOLDOWN_MS, MAX_WRAPPED_KEYS_BYTES, REQUEST_MAX_SKEW_MS,
};
use faro_proto::UserId;
use serde::{Deserialize, Serialize};

/// `409 keys_required`: the caller (or the person an action needs) has no
/// account keys yet.
pub fn keys_required() -> AppError {
    AppError::conflict(
        faro_proto::api::key_errors::KEYS_REQUIRED,
        "make your keys first: this needs them",
    )
}

/// Inside a request: refuse with [`keys_required`] unless `user` has keys.
pub(crate) async fn require_keys<'e>(
    e: impl sqlx::Executor<'e, Database = sqlx::Any>,
    user: &UserId,
) -> AppResult<()> {
    if account_keys::has_keys(e, user).await? {
        Ok(())
    } else {
        Err(keys_required())
    }
}

fn invalid_wrapped(msg: &str) -> AppError {
    AppError::bad_request("invalid_wrapped_keys", msg)
}

/// `wrapped_keys` is a JSON object of at most [`MAX_WRAPPED_KEYS_BYTES`],
/// and nothing more to the instance (§4.3).
fn check_wrapped(v: &serde_json::Value) -> AppResult<()> {
    if !v.is_object() {
        return Err(invalid_wrapped("wrapped_keys must be a JSON object"));
    }
    if v.to_string().len() > MAX_WRAPPED_KEYS_BYTES {
        return Err(invalid_wrapped("wrapped_keys is larger than 16 KiB"));
    }
    Ok(())
}

/// Every check on a key set an account uploads (`PUT /v1/me/keys` and a
/// replacement), cheapest first: the wrapped copies' size and shape, both
/// keys usable (§4.2, §5.1 rule 4), a binding that names this instance, the
/// account and exactly `enc_pubkey`, and the binding's signature under
/// `sign_pubkey`.
fn check_new_keys(state: &AppState, account: &UserId, k: &MyKeys) -> AppResult<()> {
    check_wrapped(&k.wrapped_keys)?;
    if faro_crypto::validate_sign_pubkey(&k.sign_pubkey).is_err() {
        return Err(AppError::bad_request(
            "invalid_sign_pubkey",
            "sign_pubkey is not a usable Ed25519 key",
        ));
    }
    if faro_crypto::validate_enc_pubkey(&k.enc_pubkey).is_err() {
        return Err(AppError::bad_request(
            "invalid_enc_pubkey",
            "enc_pubkey is not a usable X25519 key",
        ));
    }
    let b = &k.enc_binding.body;
    if &b.instance_id != state.instance_id()
        || &b.member_id != account
        || b.member_enc_pubkey != k.enc_pubkey
    {
        return Err(AppError::bad_request(
            "binding_mismatch",
            "the binding must name this instance, your account and enc_pubkey",
        ));
    }
    faro_crypto::verify_signed(&k.sign_pubkey, &k.enc_binding).map_err(|_| {
        AppError::bad_request(
            "bad_binding_signature",
            "enc_binding is not signed by sign_pubkey",
        )
    })
}

fn key_in_use() -> AppError {
    AppError::conflict("key_in_use", "these keys are already registered")
}

/// `PUT /v1/me/keys`: the account's keys, once. `201` with the four fields.
pub async fn put_my_keys(
    State(state): State<AppState>,
    s: SessionUser,
    ApiJson(req): ApiJson<MyKeys>,
) -> AppResult<(StatusCode, Json<MyKeys>)> {
    check_new_keys(&state, &s.user.id, &req)?;
    let mut tx = state.db().begin_write().await?;
    if account_keys::has_keys(&mut *tx, &s.user.id).await? {
        return Err(AppError::conflict(
            KEYS_EXIST,
            "your account already has keys: replace them only if you have lost them",
        ));
    }
    match account_keys::insert(&mut *tx, &s.user.id, &req, state.now_ms()).await {
        Ok(()) => {}
        Err(e) if is_unique_violation(&e) => return Err(key_in_use()),
        Err(e) => return Err(e.into()),
    }
    tx.commit().await?;
    tracing::info!(user = %s.user.id, "account keys made");
    Ok((StatusCode::CREATED, Json(req)))
}

/// `GET /v1/me/keys`: the caller's keys with their wrapped copies, to
/// unlock them on another device. `404` before the account has keys.
pub async fn get_my_keys(State(state): State<AppState>, s: SessionUser) -> AppResult<Json<MyKeys>> {
    let row = account_keys::get(state.db().pool(), &s.user.id)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(row.mine()))
}

/// `PUT /v1/me/keys/wrapped` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewrapResponse {
    pub updated_at_ms: i64,
}

/// `PUT /v1/me/keys/wrapped`: new wrapped copies of the caller's keys
/// (§4.3): setting, changing or removing a passphrase, a new recovery
/// code, adding or removing a passkey copy. The keys never change, so
/// nobody else is affected or told.
///
/// The instance can't tell a good copy from garbage, so the request is
/// signed by the account's own signing key: a stolen session alone can't
/// overwrite the copies and lock the person out. `issued_at_ms` must be
/// within [`REQUEST_MAX_SKEW_MS`] of the instance's clock and later than
/// the last change, so an old request can't be replayed to restore an old
/// passphrase. `wrapped_keys` is the exact JSON text that was signed; the
/// instance verifies, then parses and stores it.
pub async fn put_my_wrapped_keys(
    State(state): State<AppState>,
    s: SessionUser,
    ApiJson(req): ApiJson<KeyRewrapRequest>,
) -> AppResult<Json<RewrapResponse>> {
    let r = &req.body;
    if &r.instance_id != state.instance_id() || r.account_id != s.user.id {
        return Err(AppError::bad_request(
            "rewrap_mismatch",
            "the request must name this instance and your account",
        ));
    }
    let now = state.now_ms();
    if now.abs_diff(r.issued_at_ms) > REQUEST_MAX_SKEW_MS.unsigned_abs() {
        return Err(AppError::bad_request(
            "stale_request",
            "issued_at_ms is too far from the server's clock",
        ));
    }
    if r.wrapped_keys.len() > MAX_WRAPPED_KEYS_BYTES {
        return Err(invalid_wrapped("wrapped_keys is larger than 16 KiB"));
    }
    let wrapped: serde_json::Value = serde_json::from_str(&r.wrapped_keys)
        .map_err(|_| invalid_wrapped("wrapped_keys is not JSON"))?;
    check_wrapped(&wrapped)?;
    let stored = account_keys::sign_pubkey(state.db().pool(), &s.user.id)
        .await?
        .ok_or_else(keys_required)?;
    if stored != r.sign_pubkey || faro_crypto::verify_signed(&stored, &req).is_err() {
        return Err(AppError::bad_request(
            "bad_rewrap_signature",
            "the request is not signed by your account key",
        ));
    }
    let updated = account_keys::update_wrapped(
        state.db().pool(),
        &s.user.id,
        &stored,
        &wrapped,
        r.issued_at_ms,
    )
    .await?;
    if !updated {
        return Err(AppError::conflict(
            "stale_request",
            "your keys were changed more recently than this request",
        ));
    }
    tracing::info!(user = %s.user.id, "account keys re-wrapped");
    Ok(Json(RewrapResponse {
        updated_at_ms: r.issued_at_ms,
    }))
}

/// How the account replacing its keys was linked with someone whose link
/// ended, for the email they get.
#[derive(Debug, Default, Clone, Copy)]
struct Ended {
    /// The account was their ally.
    was_their_ally: bool,
    /// They were the account's ally.
    was_my_ally: bool,
}

/// `POST /v1/me/keys/replace`: new keys in place of lost ones (module
/// docs, §4.3).
pub async fn replace_my_keys(
    State(state): State<AppState>,
    s: SessionUser,
    ApiJson(req): ApiJson<ReplaceKeysRequest>,
) -> AppResult<Json<ReplaceKeysResponse>> {
    s.require_not_being_deleted()?;
    let now = state.now_ms();
    if now.saturating_sub(s.session_started_at_ms) > REAUTH_WINDOW_MS {
        return Err(AppError::Forbidden("reauth_required"));
    }
    check_new_keys(&state, &s.user.id, &req)?;
    let me = &s.user.id;

    let mut tx = state.db().begin_write().await?;
    super::account::refuse_if_being_deleted(&mut *tx, me).await?;
    let old = account_keys::get(&mut *tx, me)
        .await?
        .ok_or_else(keys_required)?;
    if old.sign_pubkey == req.sign_pubkey || old.enc_pubkey == req.enc_pubkey {
        return Err(AppError::bad_request(
            KEYS_UNCHANGED,
            "those are the keys you already have: make new ones",
        ));
    }
    if let Some(at) = account_keys::last_replacement(&mut *tx, me).await? {
        if now.saturating_sub(at) < KEYS_REPLACE_COOLDOWN_MS {
            return Err(AppError::conflict(
                KEYS_REPLACED_RECENTLY,
                "you replaced your keys less than a day ago; try again later",
            ));
        }
    }

    // 1. The old keys are revoked, their wrapped copies dropped.
    if !account_keys::revoke_live(&mut *tx, me, now).await? {
        return Err(AppError::conflict(
            "stale_request",
            "your keys were changed while this request was being made",
        ));
    }
    match account_keys::insert(&mut *tx, me, &req, now).await {
        Ok(()) => {}
        Err(e) if is_unique_violation(&e) => return Err(key_in_use()),
        Err(e) => return Err(e.into()),
    }

    // 2. Every active link, either way, ends and starts again as pending.
    let mut ended: Vec<(UserId, Ended)> = Vec::new();
    let mut note = |who: &UserId, f: &dyn Fn(&mut Ended)| {
        match ended.iter_mut().find(|(u, _)| u == who) {
            Some((_, e)) => f(e),
            None => {
                let mut e = Ended::default();
                f(&mut e);
                ended.push((who.clone(), e));
            }
        };
    };
    for l in allies::list_for_ally(&mut *tx, me).await? {
        if l.state != LinkState::Active {
            continue;
        }
        end_link(
            &mut tx,
            &l.member_id,
            me,
            EndReason::KeysReplacedByAlly,
            now,
        )
        .await?;
        allies::insert_pending_rekeyed(
            &mut *tx,
            &l.member_id,
            me,
            l.origin_group_id.as_deref(),
            now,
        )
        .await?;
        note(&l.member_id, &|e| e.was_their_ally = true);
    }
    for l in allies::list_for_member(&mut *tx, me).await? {
        if l.state != LinkState::Active {
            continue;
        }
        end_link(
            &mut tx,
            me,
            &l.ally_id,
            EndReason::KeysReplacedByMember,
            now,
        )
        .await?;
        allies::insert_pending_rekeyed(&mut *tx, me, &l.ally_id, l.origin_group_id.as_deref(), now)
            .await?;
        note(&l.ally_id, &|e| e.was_my_ally = true);
    }
    // A link still waiting stays, but not a proof made for the old keys
    // (PROTOCOL.md §5.3).
    allies::clear_link_proofs(&mut *tx, me).await?;

    // 3. Every device goes: each pinned the old signing key.
    let mut removed_devices = 0usize;
    for d in devices::list_for_owner(&mut *tx, me).await? {
        if !devices::remove(&mut *tx, &d.id, me, now).await? {
            continue;
        }
        removed_devices += 1;
        liveness_repo::close_open_episode(&mut tx, &d.id, now).await?;
        device_inbox_keys::delete(&mut *tx, &d.id).await?;
        if d.status == DeviceStatus::Active {
            let kind = ServerAlertKind::DeviceRemoved;
            alerts::insert(
                &mut *tx,
                &NewAlert {
                    member_id: me,
                    device_id: Some(&d.id),
                    source: AlertSource::Server,
                    kind: kind.as_str(),
                    urgency: kind.urgency(),
                    event_seq: None,
                    detail: Some("keys_replaced".to_owned()),
                    dedupe_key: Some(format!("devremoved:{}", d.id)),
                    now_ms: now,
                },
            )
            .await?;
        }
    }

    // 4. What the old key signed, and every endorsement of it.
    manifests::delete_all(&mut *tx, me).await?;
    block_lists::delete_all(&mut *tx, me).await?;
    endorsements::delete_all_of(&mut *tx, me).await?;

    // 5. Groups: nothing here. The roster's pending work shows a `keys`
    // change for a facilitator to sign.
    tx.commit().await?;
    tracing::info!(
        user = %me,
        links = ended.len(),
        devices = removed_devices,
        "account replaced its keys"
    );
    tell_replaced(&state, &s.user.display_name, me, &ended, removed_devices);
    Ok(Json(ReplaceKeysResponse {
        sign_pubkey: req.sign_pubkey,
        enc_pubkey: req.enc_pubkey,
        to_reapprove: ended.into_iter().map(|(u, _)| u).collect(),
    }))
}

/// The emails a replacement sends at once: to the person, and to everyone
/// whose link with them ended.
fn tell_replaced(
    state: &AppState,
    name: &str,
    me: &UserId,
    ended: &[(UserId, Ended)],
    removed_devices: usize,
) {
    let instance = &state.config().instance.name;
    let mut text = format!(
        "The keys of your account on {instance} were replaced with new ones just now, which \
         people do when they have lost the old ones."
    );
    if !ended.is_empty() {
        text.push_str(
            " Everyone you were linked with as an ally has been asked to approve again, after \
             comparing the new safety code with you. Until then, neither of you can see \
             anything of the other's.",
        );
    }
    if removed_devices > 0 {
        text.push_str(&format!(
            " Your {removed_devices} device(s) were removed and stopped reporting: enroll each \
             one again."
        ));
    }
    text.push_str(
        " If this wasn't you, sign in, change how you sign in, and tell the people you are \
         linked with not to approve the new keys.",
    );
    crate::notify::send_notice(
        state,
        me,
        format!("Your keys on {instance} were replaced"),
        text,
    );
    for (other, how) in ended {
        let mut text = format!(
            "{name} replaced their keys on {instance}, which people do when they have lost the \
             old ones."
        );
        if how.was_their_ally {
            text.push_str(&format!(
                " They can't see anything of yours until you approve them again: open Faro, \
                 compare the new safety code with them in person or on a call, and approve. \
                 Until you open Faro, your devices keep encrypting new items to the keys \
                 {name} lost."
            ));
        }
        if how.was_my_ally {
            text.push_str(&format!(
                " You can't see anything of theirs until {name} approves you again, after the \
                 two of you compare the new safety code in person or on a call."
            ));
            if removed_devices > 0 {
                text.push_str(&format!(
                    " {name}'s devices were removed and stopped reporting until {name} \
                     enrolls them again."
                ));
            }
        }
        text.push_str(&format!(
            " If {name} didn't tell you about this, ask them before you compare codes: \
             someone who got into their account could have done it."
        ));
        crate::notify::send_notice(state, other, format!("{name} replaced their keys"), text);
    }
}

/// `GET /v1/members/{id}/keys`: a member's public account keys.
///
/// Callable by the member themself or by one of the member's own devices
/// (including a pending one, which needs the keys to finish setting up).
/// Anyone else, **including instance admins**, gets 404. Devices pick their
/// recipients from the signed recipient manifest only (§5.1), so nothing
/// about allies is listed here.
pub async fn member_keys_directory(
    State(state): State<AppState>,
    Path(member): Path<String>,
    caller: DeviceOrSession,
) -> AppResult<Json<MemberKeysResponse>> {
    let member = UserId::new(member);
    let allowed = match &caller {
        DeviceOrSession::Device(d) => d.row().owner_user_id == member,
        DeviceOrSession::Session(s) => s.user.id == member,
    };
    if !allowed || !member.is_well_formed() {
        return Err(AppError::NotFound);
    }
    let keys = account_keys::get(state.db().pool(), &member)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(MemberKeysResponse {
        member_id: member,
        member_sign_pubkey: keys.sign_pubkey,
        member_enc_key: keys.enc_binding,
    }))
}
