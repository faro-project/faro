//! A member's own notes on items in their activity.
//!
//! * `PUT /v1/me/feed-notes` `{item_key, resolved?, explanation?,
//!   remove_explanation?}`: mark one of the caller's own items resolved
//!   (or not), and attach, replace or remove an explanation.
//!
//! With `member_id`, someone the caller is an ally of, it marks one of that
//! person's items resolved for the caller alone (`resolved` only): an ally
//! tidying their own list. Nobody else is told.
//!
//! Resolved is for whoever marked it alone: nobody else ever learns it. An explanation
//! is a message of kind `explanation`, signed with the member's account key
//! and sealed to them and to allies of theirs (any subset: people without
//! keys can't be sealed to), whose `parent_id` is the item's key, so it
//! can't be moved to another item. Allies see it with the item in the feed
//! (`notes` in `GET /v1/ally/feed`).

use super::ApiJson;
use crate::auth::session::SessionUser;
use crate::db::repo::allies;
use crate::db::repo::feed_notes::{self, ItemRef};
use crate::db::repo::group_messages::Audience;
use crate::error::{AppError, AppResult};
use crate::messages::{self, Expect};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use faro_proto::group::{GroupMessageKind, SealedGroupMessage};
use faro_proto::UserId;
use serde::Deserialize;

/// `PUT /v1/me/feed-notes` body. Fields left out are left as they are.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutFeedNote {
    /// Whose item it is; left out: the caller's own.
    #[serde(default)]
    pub member_id: Option<String>,
    pub item_key: String,
    #[serde(default)]
    pub resolved: Option<bool>,
    #[serde(default)]
    pub explanation: Option<SealedGroupMessage>,
    #[serde(default)]
    pub remove_explanation: bool,
}

/// `PUT /v1/me/feed-notes`
pub async fn put(
    State(state): State<AppState>,
    s: SessionUser,
    ApiJson(req): ApiJson<PutFeedNote>,
) -> AppResult<StatusCode> {
    s.require_not_being_deleted()?;
    let me = &s.user.id;
    let item = ItemRef::parse(&req.item_key)
        .ok_or_else(|| AppError::bad_request("invalid_item", "item_key names no activity item"))?;
    if req.explanation.is_some() && req.remove_explanation {
        return Err(AppError::bad_request(
            "invalid_note",
            "send an explanation or remove it, not both",
        ));
    }
    let now = state.now_ms();
    if let Some(member) = req.member_id.as_deref().filter(|m| *m != me.as_str()) {
        // Someone else's item: only the caller's own resolved mark.
        let member = UserId::new(member.to_owned());
        if !member.is_well_formed() || !allies::is_active(state.db().pool(), &member, me).await? {
            return Err(AppError::NotFound);
        }
        if req.explanation.is_some() || req.remove_explanation {
            return Err(AppError::bad_request(
                "invalid_note",
                "only the person an item is about can explain it",
            ));
        }
        let mut tx = state.db().begin_write().await?;
        if !feed_notes::item_exists(&mut *tx, &member, &item).await? {
            return Err(AppError::NotFound);
        }
        if let Some(r) = req.resolved {
            feed_notes::set_viewer_resolved(&mut tx, me, &member, &req.item_key, &item, r, now)
                .await?;
        }
        tx.commit().await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    let mut tx = state.db().begin_write().await?;
    if !feed_notes::item_exists(&mut *tx, me, &item).await? {
        return Err(AppError::NotFound);
    }
    if let Some(sealed) = &req.explanation {
        let allies =
            messages::resolve_audience(&mut tx, &state, me, Audience::Allies, None, &[]).await?;
        messages::check_message(
            &mut tx,
            &state,
            me,
            sealed,
            &Expect {
                kind: GroupMessageKind::Explanation,
                group_id: None,
                allowed: &allies,
                whole_group: false,
            },
        )
        .await?;
        if sealed.message.body.parent_id.as_deref() != Some(req.item_key.as_str()) {
            return Err(AppError::bad_request(
                "invalid_message",
                "the explanation is about another item",
            ));
        }
        if sealed.body.is_none() {
            return Err(AppError::bad_request(
                "invalid_message",
                "an explanation has text",
            ));
        }
        feed_notes::set_explanation(&mut tx, me, &req.item_key, &item, Some(sealed), now).await?;
    } else if req.remove_explanation {
        feed_notes::set_explanation(&mut tx, me, &req.item_key, &item, None, now).await?;
    }
    if let Some(r) = req.resolved {
        feed_notes::set_resolved(&mut tx, me, &req.item_key, &item, r, now).await?;
    }
    tx.commit().await?;
    // The member's own pages, and their allies' if the explanation changed.
    state.live().feed(me);
    Ok(StatusCode::NO_CONTENT)
}
