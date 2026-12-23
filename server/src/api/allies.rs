//! Member ↔ ally links (§4.3, §5.2 steps 2 and 4, §3.7 "ally removed";
//! PROTOCOL.md §5.2, §5.1).
//!
//! Member side (`/v1/me/allies…`, member role required):
//!
//! * `GET` lists live links, each with the ally's account keys
//!   (`ally_keys`: `{sign_pubkey, enc_pubkey, enc_binding}`, served
//!   together, PROTOCOL.md §4.3). The browser computes the **safety code**
//!   over the two signing keys (`faro_proto::keys::safety_code`) so member
//!   and ally can compare it in person, and checks the binding before it
//!   uses the encryption key. The server deliberately does not compute the
//!   code: a code computed by the party it is meant to check proves nothing.
//!   A waiting ally who opened the member's private link has a `link_proof`
//!   here too, which the browser checks and which then stands in for the
//!   code (PROTOCOL.md §5.3).
//! * `POST …/{ally_id}/approve` takes `{endorsement, manifest}`
//!   ([`ApproveAllyRequest`]): the member's `PersonEndorsement` of the ally,
//!   which must name this instance, the caller as signer, that ally as
//!   subject and the ally's stored signing key, signed with the member's
//!   account key; and the next format 4 [`SignedRecipientManifest`], which
//!   must be the previous ally set plus exactly this ally with both their
//!   stored account keys ([`manifests::Change::Add`]). The link becomes
//!   `active` and the manifest is stored in **one** transaction, so devices
//!   can never be handed a manifest listing an ally whose link is not active
//!   (or the reverse). The endorsement is also kept as the member's
//!   endorsement of the ally (`GET /v1/me/endorsements`) unless a newer one
//!   is stored. A normal-urgency `ally_added` alert tells the member and the
//!   existing allies; the new ally gets a content-free notice instead.
//! * `DELETE …/{ally_id}` with `{manifest}` ([`RemoveAlly`]) removes the
//!   link. For an **active** ally the manifest is required and must be the
//!   previous set minus exactly this ally ([`manifests::Change::Remove`]); it
//!   is stored in the same transaction as the removal. Removing an active
//!   ally raises a normal-urgency `ally_removed` alert that goes to the
//!   removed ally (as the alert's extra recipient), the member, and the
//!   remaining allies: an ally can never be dropped silently. A pending
//!   link (never in any manifest) is removed without one.
//!
//! Ally side (`/v1/ally/members…`): list the members one supports, each
//! with their account keys (`member_keys`), and leave (`DELETE`), which
//! tells the member and the remaining allies. `PUT …/{member_id}/link-proof`
//! keeps the ally's [`LinkProof`] on their own link while it waits
//! ([`put_link_proof`]). The instance can't check one: it looks at the shape,
//! serves it to that member and to nobody else, and drops it when the link is
//! approved or ends and when either of the two replaces their keys. It never
//! changes what a link is or who can see anything.
//!
//! **Either side replacing lost keys** ([`super::keys::replace_my_keys`])
//! ends an active link as an ally who left would, and a pending link takes
//! its place at once, marked `rekeyed_at`: the active link ends with an
//! `ally_removed` alert (detail `rekeyed:{account}`, the account that
//! replaced its keys). Nothing is shared with the new keys until the member
//! compares the new safety code and approves. Such a link takes no link proof.
//!
//! **Leaving cannot update the manifest.** Only the member can sign one, so
//! when an ally leaves the link ends at once (feed and blob access stop with
//! it, because active links are the only authority for those) while the
//! stored manifest still lists them. The member's devices keep sealing new
//! items to the departed ally until the member signs and uploads the next
//! manifest without them; the ally can no longer fetch any of that
//! ciphertext from this instance. The member is told so by a notice, and
//! `GET /v1/me/allies` reports `manifest.needs_update` with the departed
//! ally listed until it is done.
//!
//! Admins have no route here that acts on anyone else's links: every
//! endpoint works on the caller's own relationships only.

use super::manifests::{self, Change, ManifestStatus};
use super::{ApiJson, OptionalApiJson};
use crate::auth::session::SessionUser;
use crate::db::repo::alerts::{self, AlertSource, NewAlert};
use crate::db::repo::allies::{self, LinkState, LinkView};
use crate::db::repo::{account_keys, endorsements, users};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use faro_proto::api::{ApproveAllyRequest, LinkProof, ServerAlertKind, SignedRecipientManifest};
use faro_proto::keys::{AccountPublicKeys, ManifestRef};
use faro_proto::UserId;
use serde::{Deserialize, Serialize};

/// One of the member's allies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllyLink {
    pub ally_id: UserId,
    pub display_name: String,
    pub email: String,
    pub state: LinkState,
    pub created_at_ms: i64,
    pub activated_at_ms: Option<i64>,
    /// The ally's account keys, served together (PROTOCOL.md §4.3): the
    /// safety code is over their `sign_pubkey` and the caller's own.
    pub ally_keys: Option<AccountPublicKeys>,
    /// When the ally's account will be deleted, if they asked for that
    /// (§12): they stop being an ally then.
    pub deletion_purge_after_ms: Option<i64>,
    /// The group the link was proposed in, if any (a label only).
    pub origin_group_id: Option<String>,
    /// When one of the two replaced their keys, if this link took the place
    /// of an active one approved for the old keys. A pending link with this
    /// set is waiting for the member to compare the new safety code and
    /// approve again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekeyed_at_ms: Option<i64>,
    /// While the ally waits: their proof that they held the caller's private
    /// invitation link (PROTOCOL.md §5.3), as they sent it. Only the
    /// caller's own client can check it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_proof: Option<LinkProof>,
}

/// `GET /v1/me/allies` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MyAllies {
    /// Live (pending and active) links.
    pub allies: Vec<AllyLink>,
    /// The latest recipient manifest and whether it needs re-signing (an
    /// ally left); `None` before the member's first manifest.
    pub manifest: Option<ManifestStatus>,
}

impl From<LinkView> for AllyLink {
    fn from(v: LinkView) -> Self {
        AllyLink {
            ally_id: v.ally_id,
            display_name: v.other_display_name,
            email: v.other_email,
            state: v.state,
            created_at_ms: v.created_at_ms,
            activated_at_ms: v.activated_at_ms,
            ally_keys: v.ally_keys,
            deletion_purge_after_ms: v.other_deletion_purge_after_ms,
            origin_group_id: v.origin_group_id,
            rekeyed_at_ms: v.rekeyed_at_ms,
            link_proof: v.link_proof,
        }
    }
}

/// `GET /v1/me/allies`
pub async fn list_my_allies(
    State(state): State<AppState>,
    s: SessionUser,
) -> AppResult<Json<MyAllies>> {
    s.require_member()?;
    let rows = allies::list_for_member(state.db().pool(), &s.user.id).await?;
    let manifest = manifests::status(&state, &s.user.id, &rows).await?;
    Ok(Json(MyAllies {
        allies: rows.into_iter().map(AllyLink::from).collect(),
        manifest,
    }))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkStatus {
    pub ally_id: UserId,
    pub state: LinkState,
    /// The recipient manifest stored with the change.
    pub manifest: ManifestRef,
}

/// `DELETE /v1/me/allies/{ally_id}` body (required for an active ally).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveAlly {
    /// The previous ally set minus exactly this ally.
    pub manifest: SignedRecipientManifest,
}

/// `POST /v1/me/allies/{ally_id}/approve`
pub async fn approve(
    State(state): State<AppState>,
    Path(ally): Path<String>,
    s: SessionUser,
    ApiJson(req): ApiJson<ApproveAllyRequest>,
) -> AppResult<Json<LinkStatus>> {
    s.require_member()?;
    s.require_not_being_deleted()?;
    let ally = super::parse_user(ally)?;
    let member = &s.user.id;
    let now = state.now_ms();
    let mut tx = state.db().begin_write().await?;
    super::account::refuse_if_being_deleted(&mut *tx, member).await?;
    // The ally's deletion notice went to the members they already
    // supported: a new one would not have been told.
    if users::is_being_deleted(&mut *tx, &ally).await? {
        return Err(AppError::conflict(
            "ally_deleting",
            "this person's account is being deleted",
        ));
    }
    match allies::live_state(&mut *tx, member, &ally).await? {
        Some(LinkState::Pending) => {}
        Some(LinkState::Active) => {
            return Err(AppError::conflict(
                "already_active",
                "this ally is already approved",
            ))
        }
        Some(LinkState::Removed) | None => return Err(AppError::NotFound),
    }
    let ally_keys = account_keys::public_keys(&mut *tx, &ally)
        .await?
        .ok_or_else(|| AppError::conflict("ally_has_no_keys", "the ally has no keys"))?;
    let endorsement = &req.endorsement;
    let e = &endorsement.body;
    if e.validate().is_err()
        || &e.instance_id != state.instance_id()
        || &e.signer_id != member
        || e.subject_id != ally
        || e.subject_sign_pubkey != ally_keys.sign_pubkey
    {
        return Err(AppError::bad_request(
            "endorsement_mismatch",
            "the endorsement must name this instance, you as signer, this ally and their \
             signing key",
        ));
    }
    let member_key = account_keys::sign_pubkey(&mut *tx, member)
        .await?
        .ok_or_else(super::keys::keys_required)?;
    faro_crypto::verify_signed(&member_key, endorsement).map_err(|_| {
        AppError::bad_request(
            "bad_endorsement_signature",
            "endorsement is not signed by your account key",
        )
    })?;
    manifests::check_upload(
        &mut tx,
        &state,
        member,
        &req.manifest,
        Change::Add {
            ally: &ally,
            keys: &ally_keys,
        },
    )
    .await?;
    let json = serde_json::to_string(endorsement)
        .map_err(|_| AppError::internal("cannot serialize endorsement"))?;
    if !allies::activate(&mut *tx, member, &ally, &json, now).await? {
        return Err(AppError::conflict(
            "not_pending",
            "the link is no longer pending",
        ));
    }
    let manifest = manifests::store(&mut tx, &req.manifest, now).await?;
    // The member's record that they compared codes with this ally, unless
    // they already sent a newer one.
    endorsements::upsert(&mut tx, endorsement, now).await?;
    let kind = ServerAlertKind::AllyAdded;
    alerts::insert_routed(
        &mut *tx,
        &NewAlert {
            member_id: member,
            device_id: None,
            source: AlertSource::Server,
            kind: kind.as_str(),
            urgency: kind.urgency(),
            event_seq: None,
            detail: Some(format!("added:{ally}")),
            dedupe_key: Some(format!("ally_added:{member}:{ally}:{}", manifest.version)),
            now_ms: now,
        },
        None,
        // The new ally hears about it from the notice below, not as an
        // "alert" about themself.
        Some(&ally),
        None,
    )
    .await?;
    tx.commit().await?;
    state.live().publish(crate::live::Hint::Manifest {
        member: member.clone(),
    });
    state.live().links([member, &ally]);
    state.live().feed(member);
    tracing::info!(member = %member, ally = %ally, version = manifest.version, "ally approved");
    crate::notify::send_notice(
        &state,
        &ally,
        format!("{} approved you as their ally", s.user.display_name),
        format!(
            "{} approved you as their ally on {}. You will now be notified when something \
             needs attention.",
            s.user.display_name,
            state.config().instance.name
        ),
    );
    Ok(Json(LinkStatus {
        ally_id: ally,
        state: LinkState::Active,
        manifest,
    }))
}

/// Why a link ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EndReason {
    /// The member removed the ally.
    RemovedByMember,
    /// The ally left.
    Left,
    /// The ally replaced their keys ([`super::keys::replace_my_keys`]): the
    /// link the member approved was for the old ones. A pending link takes
    /// its place in the same transaction.
    KeysReplacedByAlly,
    /// The member replaced their keys, which ends the link with every ally
    /// at once. The member's feed gets one alert for all of them, and each
    /// ally is told by an alert of their own that nobody else sees, since
    /// they didn't do it.
    KeysReplacedByMember,
    /// The purge of one side's account (§12). Nobody is alerted again: the
    /// deletion notices told everyone, with the date, when it was asked.
    AccountDeleted,
}

/// Inside `tx`: end the live link and, if it was active and the reason
/// calls for it, raise the `ally_removed` alert. Removed by the member: the
/// ally is the extra recipient, because they are no longer an ally but must
/// be told. Left, or the ally replaced their keys: the member is told
/// anyway, and the ally did it themself. The detail is `removed:`, `left:`
/// or `rekeyed:` and the ally's id, except that `rekeyed:` names whichever
/// of the two replaced their keys.
///
/// The member replaced their keys: every one of their links ends in the
/// same transaction, so the member's feed gets **one** alert for the
/// replacement (the same dedupe key from each link), and each ally is told
/// by an alert only they receive ([`alerts::insert_for_recipient_only`]).
pub(crate) async fn end_link(
    tx: &mut sqlx::AnyConnection,
    member: &UserId,
    ally: &UserId,
    reason: EndReason,
    now: i64,
) -> AppResult<LinkState> {
    let prev = allies::remove(&mut *tx, member, ally, now)
        .await?
        .ok_or(AppError::NotFound)?;
    if prev == LinkState::Active && reason != EndReason::AccountDeleted {
        let kind = ServerAlertKind::AllyRemoved;
        let (verb, who) = match reason {
            EndReason::RemovedByMember => ("removed", ally),
            EndReason::KeysReplacedByAlly => ("rekeyed", ally),
            EndReason::KeysReplacedByMember => ("rekeyed", member),
            EndReason::Left | EndReason::AccountDeleted => ("left", ally),
        };
        let alert = |dedupe_key: String| NewAlert {
            member_id: member,
            device_id: None,
            source: AlertSource::Server,
            kind: kind.as_str(),
            urgency: kind.urgency(),
            event_seq: None,
            detail: Some(format!("{verb}:{who}")),
            dedupe_key: Some(dedupe_key),
            now_ms: now,
        };
        let for_pair = format!("ally_removed:{member}:{ally}:{now}");
        if reason == EndReason::KeysReplacedByMember {
            alerts::insert(&mut *tx, &alert(format!("keys_replaced:{member}:{now}"))).await?;
            alerts::insert_for_recipient_only(&mut *tx, &alert(for_pair), ally).await?;
        } else {
            alerts::insert_with_extra_recipient(
                &mut *tx,
                &alert(for_pair),
                (reason == EndReason::RemovedByMember).then_some(ally),
            )
            .await?;
        }
    }
    crate::notify::link_ended(&mut *tx, ally, member).await?;
    Ok(prev)
}

/// `DELETE /v1/me/allies/{ally_id}`
pub async fn remove(
    State(state): State<AppState>,
    Path(ally): Path<String>,
    s: SessionUser,
    OptionalApiJson(req): OptionalApiJson<RemoveAlly>,
) -> AppResult<StatusCode> {
    s.require_member()?;
    let ally = super::parse_user(ally)?;
    let member = &s.user.id;
    let now = state.now_ms();
    let mut tx = state.db().begin_write().await?;
    let version = match (allies::live_state(&mut *tx, member, &ally).await?, req) {
        (Some(LinkState::Active), Some(req)) => {
            manifests::check_upload(
                &mut tx,
                &state,
                member,
                &req.manifest,
                Change::Remove { ally: &ally },
            )
            .await?;
            Some(manifests::store(&mut tx, &req.manifest, now).await?.version)
        }
        (Some(LinkState::Active), None) => {
            return Err(AppError::bad_request(
                "manifest_required",
                "removing an approved ally needs the next recipient manifest without them",
            ))
        }
        // Never in a manifest: nothing for devices to change.
        (Some(LinkState::Pending), None) => None,
        (Some(LinkState::Pending), Some(_)) => {
            return Err(AppError::bad_request(
                "manifest_not_needed",
                "this ally was never approved, so the recipient manifest does not change",
            ))
        }
        (Some(LinkState::Removed) | None, _) => return Err(AppError::NotFound),
    };
    end_link(&mut tx, member, &ally, EndReason::RemovedByMember, now).await?;
    tx.commit().await?;
    if version.is_some() {
        state.live().publish(crate::live::Hint::Manifest {
            member: member.clone(),
        });
    }
    state.live().links([member, &ally]);
    tracing::info!(member = %member, ally = %ally, ?version, "ally removed by member");
    Ok(StatusCode::NO_CONTENT)
}

/// A member the caller supports.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupportedMember {
    pub member_id: UserId,
    pub display_name: String,
    pub state: LinkState,
    pub created_at_ms: i64,
    pub activated_at_ms: Option<i64>,
    /// The member's account keys, served together (PROTOCOL.md §4.3).
    pub member_keys: Option<AccountPublicKeys>,
    /// When the member's account will be deleted, if they asked for that
    /// (§12). Their items can be opened until then.
    pub deletion_purge_after_ms: Option<i64>,
    /// The group the link was proposed in, if any (a label only).
    pub origin_group_id: Option<String>,
    /// When one of the two replaced their keys, if this link took the place
    /// of an active one and is waiting (or waited) for the member to approve
    /// again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekeyed_at_ms: Option<i64>,
}

/// `GET /v1/ally/members`
pub async fn list_my_members(
    State(state): State<AppState>,
    s: SessionUser,
) -> AppResult<Json<Vec<SupportedMember>>> {
    let rows = allies::list_for_ally(state.db().pool(), &s.user.id).await?;
    Ok(Json(
        rows.into_iter()
            .map(|v| SupportedMember {
                member_id: v.member_id,
                display_name: v.other_display_name,
                state: v.state,
                created_at_ms: v.created_at_ms,
                activated_at_ms: v.activated_at_ms,
                member_keys: v.member_keys,
                deletion_purge_after_ms: v.other_deletion_purge_after_ms,
                origin_group_id: v.origin_group_id,
                rekeyed_at_ms: v.rekeyed_at_ms,
            })
            .collect(),
    ))
}

/// The largest integer every client reads exactly (PROTOCOL.md §2).
const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

/// `PUT /v1/ally/members/{member_id}/link-proof` with a [`LinkProof`]: the
/// caller, waiting for that member's approval, shows they held the private
/// link the member sent (PROTOCOL.md §5.3).
///
/// Only the shape is checked. The caller can replace it while the link
/// waits, so there is never more than one. `404` without a live link to the
/// member; `409 not_pending` once it is approved, or when it took the place
/// of a link whose keys were replaced.
pub async fn put_link_proof(
    State(state): State<AppState>,
    Path(member): Path<String>,
    s: SessionUser,
    ApiJson(proof): ApiJson<LinkProof>,
) -> AppResult<StatusCode> {
    s.require_not_being_deleted()?;
    let member = super::parse_user(member)?;
    let ally = &s.user.id;
    if !(1..=MAX_SAFE_INTEGER).contains(&proof.expires_at_ms) {
        return Err(AppError::bad_request(
            "invalid_link_proof",
            "the link proof has no usable expiry",
        ));
    }
    let json = serde_json::to_string(&proof)
        .map_err(|_| AppError::internal("cannot serialize link proof"))?;
    let mut tx = state.db().begin_write().await?;
    if !allies::set_link_proof(&mut *tx, &member, ally, &json).await? {
        return Err(match allies::live_state(&mut *tx, &member, ally).await? {
            None => AppError::NotFound,
            Some(_) => AppError::conflict(
                "not_pending",
                "this link is not waiting for an approval that a link proof could settle",
            ),
        });
    }
    tx.commit().await?;
    state.live().links([&member]);
    tracing::info!(member = %member, ally = %ally, "ally sent a link proof");
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/ally/members/{member_id}`: the caller stops being an ally.
///
/// The ally cannot sign the member's manifest, so this ends the link alone
/// (module docs, "Leaving cannot update the manifest"): access stops now,
/// and the member is asked to sign a manifest without the ally.
pub async fn leave(
    State(state): State<AppState>,
    Path(member): Path<String>,
    s: SessionUser,
) -> AppResult<StatusCode> {
    let member = super::parse_user(member)?;
    let ally = &s.user.id;
    let now = state.now_ms();
    let mut tx = state.db().begin_write().await?;
    let prev = end_link(&mut tx, &member, ally, EndReason::Left, now).await?;
    tx.commit().await?;
    state.live().links([&member, ally]);
    tracing::info!(member = %member, ally = %ally, "ally left");
    if prev == LinkState::Active {
        crate::notify::send_notice(
            &state,
            &member,
            format!("{} is no longer your ally", s.user.display_name),
            format!(
                "{} stopped being your ally on {}. They can no longer see anything on this \
                 server, but your devices keep encrypting new items to them until you open \
                 Faro and confirm your updated ally list.",
                s.user.display_name,
                state.config().instance.name
            ),
        );
    }
    Ok(StatusCode::NO_CONTENT)
}
