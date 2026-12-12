//! `feed_notes`: a member's own notes on items in their activity. Resolved
//! is for the member alone; an explanation is a [`GroupMessageKind::Explanation`]
//! message signed by the member and sealed to them and their allies, stored
//! as uploaded (every reader's browser checks it again).
//!
//! [`GroupMessageKind::Explanation`]: faro_proto::group::GroupMessageKind::Explanation

use faro_proto::group::SealedGroupMessage;
use faro_proto::UserId;
use sqlx::{Any, Executor, Row};

/// A feed item a note is about, parsed from its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemRef {
    Event { device_id: String, seq: i64 },
    Report { id: String },
    Alert { id: String },
}

impl ItemRef {
    /// Parse a key [`faro_proto::group::is_feed_item_key`] accepts.
    pub fn parse(key: &str) -> Option<Self> {
        if !faro_proto::group::is_feed_item_key(key) {
            return None;
        }
        if let Some(rest) = key.strip_prefix("e:") {
            let (dev, seq) = rest.rsplit_once(':')?;
            return Some(ItemRef::Event {
                device_id: dev.to_owned(),
                seq: seq.parse().ok()?,
            });
        }
        if let Some(id) = key.strip_prefix("r:") {
            return Some(ItemRef::Report { id: id.to_owned() });
        }
        key.strip_prefix("a:")
            .map(|id| ItemRef::Alert { id: id.to_owned() })
    }

    fn columns(&self) -> (&'static str, Option<&str>, Option<i64>, Option<&str>) {
        match self {
            ItemRef::Event { device_id, seq } => ("e", Some(device_id), Some(*seq), None),
            ItemRef::Report { id } => ("r", None, None, Some(id)),
            ItemRef::Alert { id } => ("a", None, None, Some(id)),
        }
    }
}

/// Whether the item is in `member`'s activity.
pub async fn item_exists<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
    item: &ItemRef,
) -> Result<bool, sqlx::Error> {
    let q = match item {
        ItemRef::Event { device_id, seq } => sqlx::query(
            "SELECT 1 AS x FROM events WHERE member_id = $1 AND device_id = $2 AND seq = $3",
        )
        .bind(member.as_str())
        .bind(device_id.clone())
        .bind(*seq),
        ItemRef::Report { id } => {
            sqlx::query("SELECT 1 AS x FROM reports WHERE member_id = $1 AND id = $2")
                .bind(member.as_str())
                .bind(id.clone())
        }
        ItemRef::Alert { id } => {
            sqlx::query("SELECT 1 AS x FROM alerts WHERE member_id = $1 AND id = $2")
                .bind(member.as_str())
                .bind(id.clone())
        }
    };
    Ok(q.fetch_optional(e).await?.is_some())
}

/// A stored note.
#[derive(Debug, Clone)]
pub struct Note {
    pub item_key: String,
    pub resolved_at_ms: Option<i64>,
    pub explanation: Option<SealedGroupMessage>,
    pub explained_at_ms: Option<i64>,
}

/// Make sure the row exists, so the updates below have one to change.
async fn ensure(
    conn: &mut sqlx::AnyConnection,
    member: &UserId,
    key: &str,
    item: &ItemRef,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    let (t, dev, seq, rid) = item.columns();
    sqlx::query(
        "INSERT INTO feed_notes (member_id, item_key, item_type, device_id, seq, ref_id, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (member_id, item_key) DO NOTHING",
    )
    .bind(member.as_str())
    .bind(key)
    .bind(t)
    .bind(dev.map(str::to_owned))
    .bind(seq)
    .bind(rid.map(str::to_owned))
    .bind(now_ms)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Mark the item resolved, or not.
pub async fn set_resolved(
    conn: &mut sqlx::AnyConnection,
    member: &UserId,
    key: &str,
    item: &ItemRef,
    resolved: bool,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    ensure(conn, member, key, item, now_ms).await?;
    sqlx::query(
        "UPDATE feed_notes SET resolved_at = $3, updated_at = $4
         WHERE member_id = $1 AND item_key = $2",
    )
    .bind(member.as_str())
    .bind(key)
    .bind(resolved.then_some(now_ms))
    .bind(now_ms)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Store (or, with `None`, remove) the item's explanation.
pub async fn set_explanation(
    conn: &mut sqlx::AnyConnection,
    member: &UserId,
    key: &str,
    item: &ItemRef,
    explanation: Option<&SealedGroupMessage>,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    ensure(conn, member, key, item, now_ms).await?;
    let (message, body) = match explanation {
        Some(s) => (Some(encode(&s.message)), s.body.as_ref().map(encode)),
        None => (None, None),
    };
    sqlx::query(
        "UPDATE feed_notes SET message_json = $3, body_json = $4, explained_at = $5, updated_at = $6
         WHERE member_id = $1 AND item_key = $2",
    )
    .bind(member.as_str())
    .bind(key)
    .bind(message)
    .bind(body)
    .bind(explanation.map(|_| now_ms))
    .bind(now_ms)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

fn encode<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "null".to_owned())
}

/// The member's notes on the items named in `keys`. Rows that say nothing
/// (neither resolved nor explained) are left out.
pub async fn for_items<'e>(
    e: impl Executor<'e, Database = Any>,
    member: &UserId,
    keys: &std::collections::HashSet<String>,
) -> Result<Vec<Note>, sqlx::Error> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT item_key, resolved_at, message_json, body_json, explained_at
         FROM feed_notes
         WHERE member_id = $1 AND (resolved_at IS NOT NULL OR message_json IS NOT NULL)",
    )
    .bind(member.as_str())
    .fetch_all(e)
    .await?;
    let mut out = Vec::new();
    for r in rows {
        let key: String = r.try_get("item_key")?;
        if !keys.contains(&key) {
            continue;
        }
        let message: Option<String> = r.try_get("message_json")?;
        let body: Option<String> = r.try_get("body_json")?;
        let explanation = message.and_then(|m| {
            Some(SealedGroupMessage {
                message: serde_json::from_str(&m).ok()?,
                body: match body {
                    Some(b) => Some(serde_json::from_str(&b).ok()?),
                    None => None,
                },
            })
        });
        out.push(Note {
            item_key: key,
            resolved_at_ms: r.try_get("resolved_at")?,
            explained_at_ms: if explanation.is_some() {
                r.try_get("explained_at")?
            } else {
                None
            },
            explanation,
        });
    }
    Ok(out)
}

/// Mark an item of `member`'s resolved for `viewer`, an ally of theirs, or
/// take the mark away.
pub async fn set_viewer_resolved(
    conn: &mut sqlx::AnyConnection,
    viewer: &UserId,
    member: &UserId,
    key: &str,
    item: &ItemRef,
    resolved: bool,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    if !resolved {
        sqlx::query(
            "DELETE FROM feed_resolved WHERE viewer_id = $1 AND member_id = $2 AND item_key = $3",
        )
        .bind(viewer.as_str())
        .bind(member.as_str())
        .bind(key)
        .execute(&mut *conn)
        .await?;
        return Ok(());
    }
    let (t, dev, seq, rid) = item.columns();
    sqlx::query(
        "INSERT INTO feed_resolved
           (viewer_id, member_id, item_key, item_type, device_id, seq, ref_id, resolved_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (viewer_id, member_id, item_key) DO NOTHING",
    )
    .bind(viewer.as_str())
    .bind(member.as_str())
    .bind(key)
    .bind(t)
    .bind(dev.map(str::to_owned))
    .bind(seq)
    .bind(rid.map(str::to_owned))
    .bind(now_ms)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// What `viewer` marked resolved in `member`'s activity: item key and when.
pub async fn viewer_resolved<'e>(
    e: impl Executor<'e, Database = Any>,
    viewer: &UserId,
    member: &UserId,
) -> Result<Vec<(String, i64)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT item_key, resolved_at FROM feed_resolved WHERE viewer_id = $1 AND member_id = $2",
    )
    .bind(viewer.as_str())
    .bind(member.as_str())
    .fetch_all(e)
    .await?;
    rows.iter()
        .map(|r| Ok((r.try_get("item_key")?, r.try_get("resolved_at")?)))
        .collect()
}

/// Notes whose item is gone (retention deleted it), or that say nothing.
pub async fn sweep(conn: &mut sqlx::AnyConnection) -> Result<u64, sqlx::Error> {
    let marks = sqlx::query(
        "DELETE FROM feed_resolved
         WHERE (item_type = 'e' AND NOT EXISTS (
                    SELECT 1 FROM events v WHERE v.member_id = feed_resolved.member_id
                      AND v.device_id = feed_resolved.device_id AND v.seq = feed_resolved.seq))
            OR (item_type = 'r' AND NOT EXISTS (
                    SELECT 1 FROM reports v WHERE v.member_id = feed_resolved.member_id
                      AND v.id = feed_resolved.ref_id))
            OR (item_type = 'a' AND NOT EXISTS (
                    SELECT 1 FROM alerts v WHERE v.member_id = feed_resolved.member_id
                      AND v.id = feed_resolved.ref_id))",
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    Ok(marks
        + sqlx::query(
            "DELETE FROM feed_notes
         WHERE (resolved_at IS NULL AND message_json IS NULL)
            OR (item_type = 'e' AND NOT EXISTS (
                    SELECT 1 FROM events v WHERE v.member_id = feed_notes.member_id
                      AND v.device_id = feed_notes.device_id AND v.seq = feed_notes.seq))
            OR (item_type = 'r' AND NOT EXISTS (
                    SELECT 1 FROM reports v WHERE v.member_id = feed_notes.member_id
                      AND v.id = feed_notes.ref_id))
            OR (item_type = 'a' AND NOT EXISTS (
                    SELECT 1 FROM alerts v WHERE v.member_id = feed_notes.member_id
                      AND v.id = feed_notes.ref_id))",
        )
        .execute(&mut *conn)
        .await?
        .rows_affected())
}
