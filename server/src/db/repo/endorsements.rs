//! `person_endorsements` (PROTOCOL.md §15.4): one signed `PersonEndorsement`
//! for each signer and subject, served to the signer only. The rules are in
//! [`crate::api::endorsements`].

use super::parse_col;
use faro_proto::keys::{PersonEndorsement, Signed};
use faro_proto::UserId;
use sqlx::{Any, Executor, Row};

/// How [`upsert`] went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upserted {
    /// There was none for this subject.
    Inserted,
    /// It replaced an older one.
    Replaced,
    /// The stored one is this exact endorsement.
    Unchanged,
    /// The stored one is newer (or another one made at the same time): it
    /// stays.
    Older,
}

/// Store `e` as its signer's endorsement of its subject, unless the stored
/// one is newer. Run inside a write transaction.
pub async fn upsert(
    conn: &mut sqlx::AnyConnection,
    e: &Signed<PersonEndorsement>,
    now_ms: i64,
) -> Result<Upserted, sqlx::Error> {
    let json = serde_json::to_string(e).map_err(|err| sqlx::Error::Encode(Box::new(err)))?;
    let b = &e.body;
    let stored = sqlx::query(
        "SELECT endorsed_at, endorsement_json FROM person_endorsements
         WHERE signer_id = $1 AND subject_id = $2",
    )
    .bind(b.signer_id.as_str())
    .bind(b.subject_id.as_str())
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(r) = stored {
        let at: i64 = r.try_get("endorsed_at")?;
        let old: String = r.try_get("endorsement_json")?;
        if old == json {
            return Ok(Upserted::Unchanged);
        }
        if at >= b.endorsed_at_ms {
            return Ok(Upserted::Older);
        }
        sqlx::query(
            "UPDATE person_endorsements
             SET subject_sign_pubkey = $1, endorsed_at = $2, endorsement_json = $3,
                 received_at = $4
             WHERE signer_id = $5 AND subject_id = $6",
        )
        .bind(b.subject_sign_pubkey.to_b64())
        .bind(b.endorsed_at_ms)
        .bind(&json)
        .bind(now_ms)
        .bind(b.signer_id.as_str())
        .bind(b.subject_id.as_str())
        .execute(&mut *conn)
        .await?;
        return Ok(Upserted::Replaced);
    }
    sqlx::query(
        "INSERT INTO person_endorsements
            (signer_id, subject_id, subject_sign_pubkey, endorsed_at, endorsement_json,
             received_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(b.signer_id.as_str())
    .bind(b.subject_id.as_str())
    .bind(b.subject_sign_pubkey.to_b64())
    .bind(b.endorsed_at_ms)
    .bind(&json)
    .bind(now_ms)
    .execute(&mut *conn)
    .await?;
    Ok(Upserted::Inserted)
}

/// Every endorsement `signer` made, by subject.
pub async fn by_signer<'e>(
    e: impl Executor<'e, Database = Any>,
    signer: &UserId,
) -> Result<Vec<Signed<PersonEndorsement>>, sqlx::Error> {
    sqlx::query(
        "SELECT endorsement_json FROM person_endorsements WHERE signer_id = $1
         ORDER BY subject_id",
    )
    .bind(signer.as_str())
    .fetch_all(e)
    .await?
    .iter()
    .map(|r| parse_col(r, "endorsement_json", |s| serde_json::from_str(s).ok()))
    .collect()
}

/// Delete `signer`'s endorsement of `subject`. False if there was none.
pub async fn delete<'e>(
    e: impl Executor<'e, Database = Any>,
    signer: &UserId,
    subject: &UserId,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query("DELETE FROM person_endorsements WHERE signer_id = $1 AND subject_id = $2")
        .bind(signer.as_str())
        .bind(subject.as_str())
        .execute(e)
        .await?;
    Ok(r.rows_affected() == 1)
}

/// Delete every endorsement `user` made and every one made of them: what
/// replacing their keys does (§15.7 step 4). Returns how many.
pub async fn delete_all_of<'e>(
    e: impl Executor<'e, Database = Any>,
    user: &UserId,
) -> Result<u64, sqlx::Error> {
    let r = sqlx::query("DELETE FROM person_endorsements WHERE signer_id = $1 OR subject_id = $1")
        .bind(user.as_str())
        .execute(e)
        .await?;
    Ok(r.rows_affected())
}

/// Whether `a` and `b` share an ally link in any state, either way, or are
/// both active participants of one group: who may endorse whom (§15.4).
pub async fn related<'e>(
    e: impl Executor<'e, Database = Any>,
    a: &UserId,
    b: &UserId,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "SELECT 1 AS x FROM ally_links
         WHERE (member_id = $1 AND ally_id = $2) OR (member_id = $2 AND ally_id = $1)
         UNION ALL
         SELECT 1 AS x FROM group_participants p
         JOIN group_participants q ON q.group_id = p.group_id
         WHERE p.user_id = $1 AND q.user_id = $2 AND p.state = 'active' AND q.state = 'active'
         LIMIT 1",
    )
    .bind(a.as_str())
    .bind(b.as_str())
    .fetch_optional(e)
    .await?
    .is_some())
}
