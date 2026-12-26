//! `ally_links` (§4.3, §5.2; PROTOCOL.md §15).
//!
//! Link lifecycle: `pending` (the ally accepted an invitation or a
//! proposal) → `active` (the member signed a `PersonEndorsement` of the
//! ally's account signing key, PROTOCOL.md §5.1) → `removed` (by the
//! member, or the ally left). At most one live (pending or active) link
//! exists per (member, ally) pair, enforced by a partial unique index.
//! Removed links are kept as a record until retention removes them.
//!
//! Each side's keys are their account keys (`account_keys`, §4.3): one key
//! set per account, whatever it does. When either side replaces lost keys
//! (§4.3, [`crate::api::keys::replace_my_keys`]), every active link it has,
//! in either direction, ends and starts again as `pending` with
//! `rekeyed_at` set ([`insert_pending_rekeyed`]) for the member to approve.
//!
//! A pending link can hold the ally's link proof (PROTOCOL.md §5.3,
//! [`set_link_proof`]). It goes when the link is approved or ends and when
//! either side replaces their keys ([`clear_link_proofs`]), and a link that
//! began with a replacement never takes one.

use super::parse_col;
use crate::tokens::new_hex_id;
use faro_proto::api::LinkProof;
use faro_proto::keys::AccountPublicKeys;
use faro_proto::UserId;
use sqlx::{Any, Executor, Row};

/// Link state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    Pending,
    Active,
    Removed,
}

impl LinkState {
    pub fn as_str(self) -> &'static str {
        match self {
            LinkState::Pending => "pending",
            LinkState::Active => "active",
            LinkState::Removed => "removed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "active" => Some(Self::Active),
            "removed" => Some(Self::Removed),
            _ => None,
        }
    }
}

/// A live link joined with the other party's account and keys.
#[derive(Debug, Clone)]
pub struct LinkView {
    pub link_id: String,
    pub member_id: UserId,
    pub ally_id: UserId,
    pub state: LinkState,
    pub created_at_ms: i64,
    pub activated_at_ms: Option<i64>,
    /// The other party's display name (the ally's when listing a member's
    /// allies, the member's when listing an ally's members).
    pub other_display_name: String,
    pub other_email: String,
    /// The end of the hold, if the other party asked for their account to
    /// be deleted (§12).
    pub other_deletion_purge_after_ms: Option<i64>,
    /// The ally's account keys, if they have made them.
    pub ally_keys: Option<AccountPublicKeys>,
    /// The member's account keys, if they have made them.
    pub member_keys: Option<AccountPublicKeys>,
    /// The group the link was proposed in, if any: a label only, never used
    /// to authorize anything (GROUPS.md §5).
    pub origin_group_id: Option<String>,
    /// When one of the two replaced their keys, if this link began that
    /// way: it took the place of an active one, approved for the old keys.
    pub rekeyed_at_ms: Option<i64>,
    /// The ally's proof that they held the member's private invitation link
    /// (PROTOCOL.md §5.3), on a pending link. For the member only.
    pub link_proof: Option<LinkProof>,
}

/// The shared `SELECT … FROM ally_links l` prefix of the link views, as a
/// macro so each query is a `concat!`-built `&'static str` (no dynamic SQL).
macro_rules! view_select {
    () => {
        "SELECT l.id, l.member_id, l.ally_id, l.state, l.created_at,
            l.activated_at, o.display_name, o.email, o.deletion_purge_after,
            ak.sign_pubkey AS ally_sign, ak.enc_pubkey AS ally_enc,
            ak.enc_binding_json AS ally_binding,
            mk.sign_pubkey AS member_sign, mk.enc_pubkey AS member_enc,
            mk.enc_binding_json AS member_binding,
            l.origin_group_id, l.rekeyed_at, l.link_proof_json
         FROM ally_links l
         LEFT JOIN account_keys ak ON ak.user_id = l.ally_id AND ak.revoked_at IS NULL
         LEFT JOIN account_keys mk ON mk.user_id = l.member_id AND mk.revoked_at IS NULL"
    };
}

fn view_from_row(r: &sqlx::any::AnyRow) -> Result<LinkView, sqlx::Error> {
    Ok(LinkView {
        link_id: r.try_get("id")?,
        member_id: UserId::new(r.try_get::<String, _>("member_id")?),
        ally_id: UserId::new(r.try_get::<String, _>("ally_id")?),
        state: parse_col(r, "state", LinkState::parse)?,
        created_at_ms: r.try_get("created_at")?,
        activated_at_ms: r.try_get("activated_at")?,
        other_display_name: r.try_get("display_name")?,
        other_email: r.try_get("email")?,
        other_deletion_purge_after_ms: r.try_get("deletion_purge_after")?,
        ally_keys: super::account_keys::public_from_row(
            r,
            "ally_sign",
            "ally_enc",
            "ally_binding",
        )?,
        member_keys: super::account_keys::public_from_row(
            r,
            "member_sign",
            "member_enc",
            "member_binding",
        )?,
        origin_group_id: r.try_get("origin_group_id")?,
        rekeyed_at_ms: r.try_get("rekeyed_at")?,
        // Unreadable is the same as none: the two compare the safety code.
        link_proof: r
            .try_get::<Option<String>, _>("link_proof_json")?
            .and_then(|j| serde_json::from_str(&j).ok()),
    })
}

/// A member's live (pending and active) links, with each ally's details.
pub async fn list_for_member<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
) -> Result<Vec<LinkView>, sqlx::Error> {
    sqlx::query(concat!(
        view_select!(),
        " JOIN users o ON o.id = l.ally_id
         WHERE l.member_id = $1 AND l.state <> 'removed'
         ORDER BY l.created_at, l.id"
    ))
    .bind(member.as_str())
    .fetch_all(e)
    .await?
    .iter()
    .map(view_from_row)
    .collect()
}

/// An ally's live links, with each member's details.
pub async fn list_for_ally<'e>(
    e: impl Executor<'e, Database = Any>,
    ally: &UserId,
) -> Result<Vec<LinkView>, sqlx::Error> {
    sqlx::query(concat!(
        view_select!(),
        " JOIN users o ON o.id = l.member_id
         WHERE l.ally_id = $1 AND l.state <> 'removed'
         ORDER BY l.created_at, l.id"
    ))
    .bind(ally.as_str())
    .fetch_all(e)
    .await?
    .iter()
    .map(view_from_row)
    .collect()
}

/// The live link between `member` and `ally`, if any.
pub async fn live_state<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
    ally: &UserId,
) -> Result<Option<LinkState>, sqlx::Error> {
    sqlx::query(
        "SELECT state FROM ally_links
         WHERE member_id = $1 AND ally_id = $2 AND state <> 'removed'",
    )
    .bind(member.as_str())
    .bind(ally.as_str())
    .fetch_optional(e)
    .await?
    .map(|r| parse_col(&r, "state", LinkState::parse))
    .transpose()
}

/// Whether `ally` currently has an **active** link to `member`. This, not
/// device-declared envelope recipients, is what authorises feed and blob
/// access.
pub async fn is_active<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
    ally: &UserId,
) -> Result<bool, sqlx::Error> {
    Ok(live_state(e, member, ally).await? == Some(LinkState::Active))
}

/// Number of live links a member has (to cap allies per member).
pub async fn count_live<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
) -> Result<i64, sqlx::Error> {
    sqlx::query("SELECT COUNT(*) AS n FROM ally_links WHERE member_id = $1 AND state <> 'removed'")
        .bind(member.as_str())
        .fetch_one(e)
        .await?
        .try_get("n")
}

/// Create a pending link, never an active one: only the member's signed
/// approval ([`activate`]) does that. `origin_group` is the group it was
/// proposed in (a label only, never used to authorize anything). A live
/// link for the pair already existing surfaces as a unique violation.
pub async fn insert_pending<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
    ally: &UserId,
    origin_group: Option<&str>,
    now_ms: i64,
) -> Result<String, sqlx::Error> {
    let id = new_hex_id();
    sqlx::query(
        "INSERT INTO ally_links (id, member_id, ally_id, state, created_at, origin_group_id)
         VALUES ($1, $2, $3, 'pending', $4, $5)",
    )
    .bind(&id)
    .bind(member.as_str())
    .bind(ally.as_str())
    .bind(now_ms)
    .bind(origin_group.map(str::to_owned))
    .execute(e)
    .await?;
    Ok(id)
}

/// A pending link in place of an active one that ended because one of the
/// two replaced their keys. Like [`insert_pending`], with `rekeyed_at` set.
pub async fn insert_pending_rekeyed<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
    ally: &UserId,
    origin_group: Option<&str>,
    now_ms: i64,
) -> Result<String, sqlx::Error> {
    let id = new_hex_id();
    sqlx::query(
        "INSERT INTO ally_links
            (id, member_id, ally_id, state, created_at, origin_group_id, rekeyed_at)
         VALUES ($1, $2, $3, 'pending', $4, $5, $4)",
    )
    .bind(&id)
    .bind(member.as_str())
    .bind(ally.as_str())
    .bind(now_ms)
    .bind(origin_group.map(str::to_owned))
    .execute(e)
    .await?;
    Ok(id)
}

/// pending → active with the member's endorsement (a
/// `Signed<PersonEndorsement>` of the ally, as JSON). False if not pending.
pub async fn activate<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
    ally: &UserId,
    endorsement_json: &str,
    now_ms: i64,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query(
        "UPDATE ally_links SET state = 'active', endorsement_json = $1, activated_at = $2,
             link_proof_json = NULL
         WHERE member_id = $3 AND ally_id = $4 AND state = 'pending'",
    )
    .bind(endorsement_json)
    .bind(now_ms)
    .bind(member.as_str())
    .bind(ally.as_str())
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Keep the ally's link proof (a `LinkProof` as JSON) on their pending link
/// to `member`, in place of any before it. False if there is no pending
/// link, or it is one that took the place of a link approved for keys since
/// replaced: no invitation led to that one.
pub async fn set_link_proof<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
    ally: &UserId,
    proof_json: &str,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query(
        "UPDATE ally_links SET link_proof_json = $1
         WHERE member_id = $2 AND ally_id = $3 AND state = 'pending' AND rekeyed_at IS NULL",
    )
    .bind(proof_json)
    .bind(member.as_str())
    .bind(ally.as_str())
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Drop the link proof of every link `user` is part of, either way: they
/// replaced their keys, and each proof was made with, or names, an old one.
pub async fn clear_link_proofs<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE ally_links SET link_proof_json = NULL
         WHERE (member_id = $1 OR ally_id = $1) AND link_proof_json IS NOT NULL",
    )
    .bind(user.as_str())
    .execute(e)
    .await?;
    Ok(())
}

/// Remove the live link, returning the state it was in (None if there was
/// no live link).
pub async fn remove(
    conn: &mut sqlx::AnyConnection,
    member: &UserId,
    ally: &UserId,
    now_ms: i64,
) -> Result<Option<LinkState>, sqlx::Error> {
    let Some(prev) = live_state(&mut *conn, member, ally).await? else {
        return Ok(None);
    };
    sqlx::query(
        "UPDATE ally_links SET state = 'removed', removed_at = $1, link_proof_json = NULL
         WHERE member_id = $2 AND ally_id = $3 AND state <> 'removed'",
    )
    .bind(now_ms)
    .bind(member.as_str())
    .bind(ally.as_str())
    .execute(&mut *conn)
    .await?;
    Ok(Some(prev))
}

/// Ids of the member's active allies (notification recipients).
pub async fn active_ally_ids<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
) -> Result<Vec<UserId>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT ally_id FROM ally_links WHERE member_id = $1 AND state = 'active'
         ORDER BY activated_at, id",
    )
    .bind(member.as_str())
    .fetch_all(e)
    .await?;
    rows.iter()
        .map(|r| Ok(UserId::new(r.try_get::<String, _>("ally_id")?)))
        .collect()
}

/// Ids of `member`'s active allies, and of the allies whose link was active
/// at `at_ms` but was removed (or who left) after it. A tamper-class alert
/// raised at `at_ms` goes to them all, so ending a link in the seconds
/// before the alert is fanned out can't keep it from an ally (#236).
/// Today's active allies come first.
pub async fn ally_ids_at<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
    at_ms: i64,
) -> Result<Vec<UserId>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT ally_id FROM ally_links
         WHERE member_id = $1
           AND (state = 'active'
                OR (state = 'removed' AND activated_at IS NOT NULL AND activated_at <= $2
                    AND removed_at > $2))
         ORDER BY CASE WHEN state = 'active' THEN 0 ELSE 1 END, activated_at, id",
    )
    .bind(member.as_str())
    .bind(at_ms)
    .fetch_all(e)
    .await?;
    rows.iter()
        .map(|r| Ok(UserId::new(r.try_get::<String, _>("ally_id")?)))
        .collect()
}

/// Ids of the members `ally` is an active ally for.
pub async fn active_member_ids<'e>(
    e: impl Executor<'e, Database = Any>,
    ally: &UserId,
) -> Result<Vec<UserId>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT member_id FROM ally_links WHERE ally_id = $1 AND state = 'active'
         ORDER BY activated_at, id",
    )
    .bind(ally.as_str())
    .fetch_all(e)
    .await?;
    rows.iter()
        .map(|r| Ok(UserId::new(r.try_get::<String, _>("member_id")?)))
        .collect()
}

/// Every live (pending or active) link `user` is part of, as member or as
/// ally: `(member, ally)` pairs.
pub async fn live_links_of<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
) -> Result<Vec<(UserId, UserId)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT member_id, ally_id FROM ally_links
         WHERE (member_id = $1 OR ally_id = $1) AND state <> 'removed'
         ORDER BY created_at, id",
    )
    .bind(user.as_str())
    .fetch_all(e)
    .await?;
    rows.iter()
        .map(|r| {
            Ok((
                UserId::new(r.try_get::<String, _>("member_id")?),
                UserId::new(r.try_get::<String, _>("ally_id")?),
            ))
        })
        .collect()
}
