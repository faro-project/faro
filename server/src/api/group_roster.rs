//! Group roster log, snapshots and epoch keys (docs/GROUPS.md §10.3, §10.5,
//! §16 "Phase C"; docs/PROTOCOL.md §10, §15.6).
//!
//! A person's keys in a group are their account keys (`PUT /v1/me/keys`):
//! nothing is made on first opening a group, and everyone in a roster has a
//! signing key. A participant without account keys is listed in
//! `waiting_for_keys` until they make them.
//!
//! | Route | Who |
//! |---|---|
//! | `GET /v1/groups/{id}/roster?after_seq=` | participants: log entries after `after_seq`, 100 per page, with the head and the latest snapshot's seq |
//! | `GET /v1/groups/{id}/roster/snapshot?max_seq=` | participants: the latest signed snapshot (at or below `max_seq`) |
//! | `GET /v1/groups/{id}/roster/pending` | participants: the changes a facilitator's client should sign next, with the keys (`{user_id, sign_pubkey, enc_pubkey, enc_binding}`) of everyone a `join` or `keys` change names |
//! | `POST /v1/groups/{id}/roster` | facilitators: one signed entry, with the new epoch key sealed to everyone in the roster after it |
//! | `POST /v1/groups/{id}/roster/snapshot` | facilitators: a signed snapshot of the roster at the head |
//! | `GET /v1/groups/{id}/epoch-key?epoch=` | participants: their sealed copy of the current (or a given) epoch key |
//!
//! ## The instance is not the trust anchor
//!
//! Clients verify every entry against their own persisted checkpoint and
//! the roster as of the previous entry (signer a facilitator, signature,
//! chain, no rollback or fork), and every epoch key against the commitment
//! in the signed entry. What the instance checks on upload is there to keep
//! garbage out and to tie the roster to who is actually in the group:
//!
//! 1. the entry passes the same checks clients run
//!    ([`faro_crypto::roster::apply_entry`]) against the instance's mirror of
//!    the roster, and is signed by the caller, an active facilitator;
//! 2. every change matches the group: a join or key change carries the
//!    account keys the instance holds for that person, signing key included,
//!    and their current role; a
//!    leave or removal names someone who is no longer an active
//!    participant;
//! 3. an entry that rotates the epoch comes with exactly one sealed key for
//!    each person in the roster after it, all of them active participants,
//!    so a new epoch never goes to someone who left.
//!
//! **Departed participants** get `404` from every route here at once (they
//! are no longer active), before any facilitator has signed their removal.

use super::groups::{load, load_in_tx, require_facilitator, require_writable};
use super::RosterJson;
use crate::auth::session::SessionUser;
use crate::db::repo::group_roster::{self as repo, KeyedParticipant};
use crate::db::repo::groups::Role;
use crate::db::repo::is_unique_violation;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use faro_crypto::roster::{SignedRosterEntry, SignedRosterSnapshot};
use faro_proto::encoding::b64_decode;
use faro_proto::keys::AccountPublicKeys;
use faro_proto::roster::{
    GroupRole, RosterChange, RosterError, RosterHead, ROSTER_PAGE, ROSTER_SNAPSHOT_INTERVAL,
    SEALED_EPOCH_KEY_LEN,
};
use faro_proto::{EncPublicKey, Hash32, SignPublicKey, UserId};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

fn group_role(r: Role) -> GroupRole {
    match r {
        Role::Facilitator => GroupRole::Facilitator,
        Role::Participant => GroupRole::Participant,
    }
}

/// A roster error as an API error: a stale head (someone else signed first)
/// is a conflict to retry after reloading; anything else a bad request.
fn roster_error(e: RosterError) -> AppError {
    let msg = e.to_string();
    let msg = if msg.len() > 160 {
        format!("{}…", &msg[..msg.floor_char_boundary(160)])
    } else {
        msg
    };
    match e {
        RosterError::Rollback { .. }
        | RosterError::Gap { .. }
        | RosterError::Fork { .. }
        | RosterError::EpochNotNext { .. } => AppError::conflict("roster_conflict", msg),
        _ => AppError::bad_request("invalid_roster_entry", msg),
    }
}

// ---- Reading the log ---------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct RosterQuery {
    pub after_seq: Option<u64>,
}

/// `GET /v1/groups/{id}/roster`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RosterPage {
    /// The log's head, or null before the first entry.
    pub head: Option<RosterHead>,
    pub epoch: u64,
    /// The latest snapshot's seq, for a client without a checkpoint.
    pub latest_snapshot_seq: Option<u64>,
    /// Signed entries after `after_seq` (from 0 without it), oldest first.
    pub entries: Vec<serde_json::Value>,
    /// More entries follow: ask again after the last one.
    pub more: bool,
}

/// `GET /v1/groups/{id}/roster?after_seq=`
pub async fn get_roster(
    State(state): State<AppState>,
    s: SessionUser,
    Path(id): Path<String>,
    Query(q): Query<RosterQuery>,
) -> AppResult<Json<RosterPage>> {
    load(&state, &s, &id).await?;
    let mut conn = state.db().pool().acquire().await?;
    let limit = i64::try_from(ROSTER_PAGE).unwrap_or(100);
    let mut raw = repo::entries_after(&mut *conn, &id, q.after_seq, limit + 1).await?;
    let more = raw.len() > ROSTER_PAGE;
    raw.truncate(ROSTER_PAGE);
    let entries = raw
        .iter()
        .map(|t| serde_json::from_str(t))
        .collect::<Result<Vec<serde_json::Value>, _>>()
        .map_err(|e| AppError::Internal(format!("stored roster entry: {e}")))?;
    Ok(Json(RosterPage {
        head: repo::head(&mut *conn, &id).await?,
        epoch: repo::current_epoch(&mut *conn, &id).await?.0,
        latest_snapshot_seq: repo::latest_snapshot_seq(&mut *conn, &id).await?,
        entries,
        more,
    }))
}

#[derive(Debug, Deserialize)]
pub struct SnapshotQuery {
    pub max_seq: Option<u64>,
}

/// `GET /v1/groups/{id}/roster/snapshot?max_seq=`: the stored signed
/// snapshot, byte for byte. `404` if there is none.
pub async fn get_snapshot(
    State(state): State<AppState>,
    s: SessionUser,
    Path(id): Path<String>,
    Query(q): Query<SnapshotQuery>,
) -> AppResult<impl IntoResponse> {
    load(&state, &s, &id).await?;
    let (_, json) = repo::snapshot(state.db().pool(), &id, q.max_seq)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(([(header::CONTENT_TYPE, "application/json")], json))
}

// ---- Pending work --------------------------------------------------------------

/// `GET /v1/groups/{id}/roster/pending`: how the signed roster differs from
/// who is in the group. A facilitator's client checks these changes against
/// its own verified roster before signing them; nobody else can sign.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RosterPending {
    pub head: Option<RosterHead>,
    pub epoch: u64,
    /// Sorted by user, at most one per person (a second change for the same
    /// person shows up once the first is signed).
    pub changes: Vec<RosterChange>,
    /// The keys of everyone a `join` or `keys` change names, sorted by user,
    /// so the facilitator's browser can verify the binding (PROTOCOL.md
    /// §15.6) and say whether they have verified that person.
    pub keys: Vec<ParticipantKeys>,
    /// Participants who have no account keys yet, so can't be added.
    pub waiting_for_keys: Vec<UserId>,
    /// Someone who left is still in the signed roster, or someone's keys
    /// changed: whole-group posting waits for a facilitator.
    pub posting_paused: bool,
    /// The head is [`ROSTER_SNAPSHOT_INTERVAL`] or more entries past the
    /// last snapshot.
    pub snapshot_due: bool,
    pub latest_snapshot_seq: Option<u64>,
}

/// A participant's account keys, as [`RosterPending`] serves them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParticipantKeys {
    pub user_id: UserId,
    #[serde(flatten)]
    pub keys: AccountPublicKeys,
}

/// The diff behind [`RosterPending`]: the instance's roster mirror against
/// the group's active participants and their current keys.
pub(crate) async fn pending_changes(
    conn: &mut sqlx::AnyConnection,
    state: &AppState,
    group: &str,
) -> AppResult<(RosterPending, HashMap<UserId, KeyedParticipant>)> {
    let roster = repo::load_state(&mut *conn, state.instance_id(), group).await?;
    let people: HashMap<UserId, KeyedParticipant> = repo::keyed_participants(&mut *conn, group)
        .await?
        .into_iter()
        .map(|p| (p.user_id.clone(), p))
        .collect();
    let mut changes = Vec::new();
    let mut keys = Vec::new();
    let mut waiting = Vec::new();
    for p in people.values() {
        let Some(k) = &p.keys else {
            if !roster.members.contains_key(&p.user_id) {
                waiting.push(p.user_id.clone());
            }
            continue;
        };
        let role = group_role(p.role);
        let named = ParticipantKeys {
            user_id: p.user_id.clone(),
            keys: k.clone(),
        };
        match roster.member(&p.user_id) {
            None => {
                changes.push(RosterChange::Join {
                    user_id: p.user_id.clone(),
                    role,
                    enc_pubkey: k.enc_pubkey,
                    sign_pubkey: Some(k.sign_pubkey),
                });
                keys.push(named);
            }
            Some(m) if m.enc_pubkey != k.enc_pubkey || m.sign_pubkey != Some(k.sign_pubkey) => {
                changes.push(RosterChange::Keys {
                    user_id: p.user_id.clone(),
                    enc_pubkey: k.enc_pubkey,
                    sign_pubkey: Some(k.sign_pubkey),
                });
                keys.push(named);
            }
            Some(m) if m.role != role => changes.push(RosterChange::Role {
                user_id: p.user_id.clone(),
                role,
            }),
            Some(_) => {}
        }
    }
    for u in roster.members.keys() {
        if !people.contains_key(u) {
            // No rows at all: their account was deleted, which counts as a removal.
            let left = repo::was_removed(&mut *conn, group, u).await? == Some(false);
            changes.push(if left {
                RosterChange::Leave { user_id: u.clone() }
            } else {
                RosterChange::Remove { user_id: u.clone() }
            });
        }
    }
    changes.sort_by(|a, b| a.user_id().cmp(b.user_id()));
    keys.sort_by(|a, b| a.user_id.cmp(&b.user_id));
    waiting.sort();
    let head = roster.checkpoint();
    let latest = repo::latest_snapshot_seq(&mut *conn, group).await?;
    let since = head.map_or(0, |h| {
        (h.seq + 1).saturating_sub(latest.map_or(0, |s| s.saturating_add(1)))
    });
    let posting_paused = changes.iter().any(|c| {
        matches!(
            c,
            RosterChange::Leave { .. } | RosterChange::Remove { .. } | RosterChange::Keys { .. }
        )
    });
    Ok((
        RosterPending {
            head,
            epoch: roster.epoch,
            changes,
            keys,
            waiting_for_keys: waiting,
            posting_paused,
            snapshot_due: since >= ROSTER_SNAPSHOT_INTERVAL,
            latest_snapshot_seq: latest,
        },
        people,
    ))
}

/// `GET /v1/groups/{id}/roster/pending`
pub async fn get_pending(
    State(state): State<AppState>,
    s: SessionUser,
    Path(id): Path<String>,
) -> AppResult<Json<RosterPending>> {
    load(&state, &s, &id).await?;
    let mut conn = state.db().pool().acquire().await?;
    Ok(Json(pending_changes(&mut conn, &state, &id).await?.0))
}

// ---- Uploading entries and snapshots ---------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedKeyUpload {
    pub user_id: UserId,
    /// base64url `crypto_box_seal` of the 32-byte epoch key.
    pub sealed_key: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostEntry {
    pub entry: SignedRosterEntry,
    #[serde(default)]
    pub epoch_keys: Vec<SealedKeyUpload>,
}

fn mismatch(code: &'static str, msg: impl Into<String>) -> AppError {
    AppError::conflict(code, msg)
}

/// Rule 2 (module docs): every change matches who is in the group.
fn check_against_group(
    changes: &[RosterChange],
    people: &HashMap<UserId, KeyedParticipant>,
) -> AppResult<()> {
    // A signing key is required: everyone has account keys (§15.6).
    let keys_match = |p: &KeyedParticipant, enc: &EncPublicKey, sign: &Option<SignPublicKey>| {
        p.keys
            .as_ref()
            .is_some_and(|k| k.enc_pubkey == *enc && Some(k.sign_pubkey) == *sign)
    };
    for c in changes {
        let p = people.get(c.user_id());
        match (c, p) {
            (RosterChange::Leave { .. } | RosterChange::Remove { .. }, None) => {}
            (RosterChange::Leave { user_id } | RosterChange::Remove { user_id }, Some(_)) => {
                return Err(mismatch(
                    "roster_still_participant",
                    format!("{user_id} is still in the group"),
                ))
            }
            (_, None) => {
                return Err(mismatch(
                    "roster_not_participant",
                    format!("{} is not in the group", c.user_id()),
                ))
            }
            (
                RosterChange::Join {
                    role,
                    enc_pubkey,
                    sign_pubkey,
                    ..
                },
                Some(p),
            ) => {
                if group_role(p.role) != *role || !keys_match(p, enc_pubkey, sign_pubkey) {
                    return Err(mismatch(
                        "roster_keys_mismatch",
                        format!("{} has other keys or another role", p.user_id),
                    ));
                }
            }
            (RosterChange::Role { role, .. }, Some(p)) => {
                if group_role(p.role) != *role {
                    return Err(mismatch(
                        "roster_keys_mismatch",
                        format!("{} has another role", p.user_id),
                    ));
                }
            }
            (
                RosterChange::Keys {
                    enc_pubkey,
                    sign_pubkey,
                    ..
                },
                Some(p),
            ) => {
                if !keys_match(p, enc_pubkey, sign_pubkey) {
                    return Err(mismatch(
                        "roster_keys_mismatch",
                        format!("{} has other keys", p.user_id),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// `POST /v1/groups/{id}/roster`: a facilitator's signed entry. Returns the
/// new head.
pub async fn post_entry(
    State(state): State<AppState>,
    s: SessionUser,
    Path(id): Path<String>,
    RosterJson(req): RosterJson<PostEntry>,
) -> AppResult<(StatusCode, Json<RosterHead>)> {
    s.require_not_being_deleted()?;
    let e = &req.entry.body;
    e.validate().map_err(roster_error)?;
    if e.group_id != id || &e.instance_id != state.instance_id() {
        return Err(AppError::bad_request(
            "roster_entry_mismatch",
            "the entry must name this instance and group",
        ));
    }
    if e.signer != s.user.id {
        return Err(AppError::bad_request(
            "roster_signer_mismatch",
            "sign roster entries as yourself",
        ));
    }
    let now = state.now_ms();
    let mut tx = state.db().begin_write().await?;
    let (group, me) = load_in_tx(&mut tx, &s.user.id, &id).await?;
    require_facilitator(&me)?;
    require_writable(&state, &group)?;

    // 1. The checks every client runs, against the instance's mirror.
    let mut roster = repo::load_state(&mut tx, state.instance_id(), &id).await?;
    faro_crypto::roster::apply_entry(&mut roster, &req.entry).map_err(roster_error)?;

    // 2. The changes match the group.
    let people: HashMap<UserId, KeyedParticipant> = repo::keyed_participants(&mut *tx, &id)
        .await?
        .into_iter()
        .map(|p| (p.user_id.clone(), p))
        .collect();
    check_against_group(&e.changes, &people)?;

    // 3. A new epoch goes to exactly the roster after the entry, all of
    // whom are in the group.
    let mut sealed = Vec::with_capacity(req.epoch_keys.len());
    match e.epoch {
        Some(_) => {
            if let Some(gone) = roster.members.keys().find(|u| !people.contains_key(*u)) {
                return Err(mismatch(
                    "roster_still_lists_departed",
                    format!("remove {gone} before starting a new epoch"),
                ));
            }
            let mut seen = HashSet::new();
            for k in &req.epoch_keys {
                if !roster.members.contains_key(&k.user_id) || !seen.insert(&k.user_id) {
                    return Err(AppError::bad_request(
                        "invalid_epoch_keys",
                        format!("unexpected or repeated epoch key for {}", k.user_id),
                    ));
                }
                if b64_decode(&k.sealed_key).map(|b| b.len()) != Ok(SEALED_EPOCH_KEY_LEN) {
                    return Err(AppError::bad_request(
                        "invalid_epoch_keys",
                        "a sealed epoch key is 80 bytes, base64url",
                    ));
                }
                sealed.push((k.user_id.clone(), k.sealed_key.clone()));
            }
            if seen.len() != roster.members.len() {
                return Err(AppError::bad_request(
                    "invalid_epoch_keys",
                    "seal the new epoch key to everyone in the roster",
                ));
            }
        }
        None if !req.epoch_keys.is_empty() => {
            return Err(AppError::bad_request(
                "invalid_epoch_keys",
                "epoch keys come only with an entry that starts an epoch",
            ));
        }
        None => {}
    }

    match repo::store_entry(&mut tx, &req.entry, now).await {
        Ok(()) => {}
        Err(err) if is_unique_violation(&err) => {
            return Err(AppError::conflict(
                "roster_conflict",
                "someone else updated the roster first; reload and try again",
            ))
        }
        Err(err) => return Err(err.into()),
    }
    if let Some(r) = e.epoch {
        repo::store_epoch_keys(&mut tx, &id, r.epoch, &sealed, now).await?;
    }
    tx.commit().await?;
    tracing::info!(group = %id, seq = e.seq, epoch = ?e.epoch.map(|r| r.epoch), "roster entry stored");
    Ok((StatusCode::CREATED, Json(e.head())))
}

/// `POST /v1/groups/{id}/roster/snapshot`: a facilitator's signed snapshot
/// of the roster at the head (it must describe exactly the instance's
/// mirror, and be signed by the caller as a facilitator in it).
pub async fn post_snapshot(
    State(state): State<AppState>,
    s: SessionUser,
    Path(id): Path<String>,
    RosterJson(snap): RosterJson<SignedRosterSnapshot>,
) -> AppResult<StatusCode> {
    s.require_not_being_deleted()?;
    if snap.body.signer != s.user.id {
        return Err(AppError::bad_request(
            "roster_signer_mismatch",
            "sign snapshots as yourself",
        ));
    }
    faro_crypto::roster::verify_snapshot(&snap).map_err(roster_error)?;
    let json = serde_json::to_string(&snap).map_err(|e| AppError::Internal(e.to_string()))?;
    let now = state.now_ms();
    let mut tx = state.db().begin_write().await?;
    let (group, me) = load_in_tx(&mut tx, &s.user.id, &id).await?;
    require_facilitator(&me)?;
    require_writable(&state, &group)?;
    let roster = repo::load_state(&mut tx, state.instance_id(), &id).await?;
    if !roster.matches_snapshot(&snap.body) {
        return Err(AppError::conflict(
            "roster_conflict",
            "the snapshot isn't the roster at its head; reload and try again",
        ));
    }
    match repo::store_snapshot(&mut *tx, &id, &snap.body.head(), &s.user.id, &json, now).await {
        Ok(()) => {}
        // Someone else snapshotted the same head: theirs is as good.
        Err(err) if is_unique_violation(&err) => return Ok(StatusCode::NO_CONTENT),
        Err(err) => return Err(err.into()),
    }
    tx.commit().await?;
    Ok(StatusCode::CREATED)
}

// ---- Epoch keys -------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct EpochQuery {
    pub epoch: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochKeyView {
    pub epoch: u64,
    /// The entry that started this epoch, whose `key_check` the opened key
    /// must match.
    pub seq: u64,
    pub key_check: Hash32,
    pub sealed_key: String,
}

/// `GET /v1/groups/{id}/epoch-key?epoch=`: the caller's sealed copy of the
/// current epoch key (or of `epoch`). `404` if they have none: they joined
/// later, or no facilitator has added them yet.
pub async fn get_epoch_key(
    State(state): State<AppState>,
    s: SessionUser,
    Path(id): Path<String>,
    Query(q): Query<EpochQuery>,
) -> AppResult<Json<EpochKeyView>> {
    load(&state, &s, &id).await?;
    let k = repo::epoch_key_of(state.db().pool(), &id, &s.user.id, q.epoch)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(EpochKeyView {
        epoch: k.epoch,
        seq: k.seq,
        key_check: k.key_check,
        sealed_key: k.sealed_key,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_heads_are_conflicts() {
        assert!(matches!(
            roster_error(RosterError::Fork { seq: 1 }),
            AppError::Conflict { .. }
        ));
        assert!(matches!(
            roster_error(RosterError::BadSignature),
            AppError::BadRequest { .. }
        ));
    }
}
