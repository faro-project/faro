//! `GET /v1/ally/summary`: what is new for the caller, in one request
//! (docs/ALLY-APP-PLAN.md §3.5).
//!
//! Faro Ally asks this every couple of minutes for each account, to show a
//! count and raise a notification. It answers for the caller (if they are a
//! member) and for every member they have an **active** link to, with
//! counts of feed items received after `since_ms`.
//!
//! It is metadata `GET /v1/ally/feed` already serves to the same caller,
//! read through the same query, so the two can't disagree about what a
//! person may see or how urgent it is. Nothing here is content, and nothing
//! is decrypted.

use crate::auth::session::SessionUser;
use crate::db::repo::allies::{self, LinkState};
use crate::db::repo::devices;
use crate::db::repo::feed::{self, Cursor, Direction, FeedRowKind};
use crate::error::AppResult;
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::Json;
use faro_proto::{Urgency, UserId};
use serde::{Deserialize, Serialize};

/// Most feed rows counted per member. A member with more than this since
/// `since_ms` is reported `capped`: the counts are a floor, which is all a
/// badge or a notification needs.
pub const SUMMARY_SCAN_LIMIT: i64 = 200;

/// Most members answered for. An ally of more people than this gets the
/// first by name; the feed pages still show everyone.
pub const SUMMARY_MAX_MEMBERS: usize = 100;

/// Without `since_ms`, the last day.
pub const DEFAULT_SINCE_AGO_MS: i64 = 24 * 3600 * 1000;

#[derive(Debug, Deserialize)]
pub struct SummaryQuery {
    /// Count items the instance received after this (Unix ms).
    pub since_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewestUrgent {
    pub received_at_ms: i64,
    /// The device's name as the member's account has it, if a device
    /// raised it. The alert emails name it too.
    pub device_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberSummary {
    pub member_id: UserId,
    pub display_name: String,
    /// The caller's own feed.
    pub is_self: bool,
    /// Urgent items since `since_ms`.
    pub urgent: u32,
    /// Normal items since `since_ms`.
    pub normal: u32,
    /// Reports since `since_ms`.
    pub reports: u32,
    /// When the newest of them was received.
    pub newest_ms: Option<i64>,
    pub newest_urgent: Option<NewestUrgent>,
    /// The scan stopped at [`SUMMARY_SCAN_LIMIT`]: the counts are a floor.
    pub capped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryResponse {
    /// The instance's clock: pass it back as the next `since_ms`.
    pub now_ms: i64,
    pub members: Vec<MemberSummary>,
}

/// `GET /v1/ally/summary?since_ms=`
pub async fn get(
    State(state): State<AppState>,
    s: SessionUser,
    Query(q): Query<SummaryQuery>,
) -> AppResult<Json<SummaryResponse>> {
    let now = state.now_ms();
    let since = q
        .since_ms
        .unwrap_or_else(|| now.saturating_sub(DEFAULT_SINCE_AGO_MS))
        .max(0);
    let me = &s.user.id;

    let mut who: Vec<(UserId, String, bool)> = Vec::new();
    if s.user.roles.member {
        who.push((me.clone(), s.user.display_name.clone(), true));
    }
    let mut links = allies::list_for_ally(state.db().pool(), me).await?;
    links.retain(|l| l.state == LinkState::Active && &l.member_id != me);
    links.sort_by(|a, b| {
        (a.other_display_name.as_str(), a.member_id.as_str())
            .cmp(&(b.other_display_name.as_str(), b.member_id.as_str()))
    });
    who.extend(
        links
            .into_iter()
            .map(|l| (l.member_id, l.other_display_name, false)),
    );
    who.truncate(SUMMARY_MAX_MEMBERS);

    let mut conn = state.db().pool().acquire().await?;
    let mut members = Vec::with_capacity(who.len());
    for (member, display_name, is_self) in who {
        let rows = feed::page(
            &mut conn,
            &member,
            &Cursor::newest(),
            Direction::Backward { floor_ms: since },
            SUMMARY_SCAN_LIMIT,
        )
        .await?;
        let mut m = MemberSummary {
            member_id: member.clone(),
            display_name,
            is_self,
            urgent: 0,
            normal: 0,
            reports: 0,
            newest_ms: rows.first().map(|r| r.received_at_ms),
            newest_urgent: None,
            capped: rows.len() as i64 == SUMMARY_SCAN_LIMIT,
        };
        // Newest first, so the first urgent row is the newest urgent.
        let mut urgent_device = None;
        for r in &rows {
            let (urgency, device) = match &r.row {
                FeedRowKind::Event {
                    urgency, device_id, ..
                } => (*urgency, Some(device_id)),
                FeedRowKind::Alert {
                    urgency, device_id, ..
                } => (*urgency, device_id.as_ref()),
                FeedRowKind::Report { .. } => {
                    m.reports += 1;
                    continue;
                }
            };
            match urgency {
                Urgency::Urgent => {
                    m.urgent += 1;
                    if m.newest_urgent.is_none() {
                        urgent_device = device.cloned();
                        m.newest_urgent = Some(NewestUrgent {
                            received_at_ms: r.received_at_ms,
                            device_name: None,
                        });
                    }
                }
                Urgency::Normal => m.normal += 1,
                Urgency::None => {}
            }
        }
        if let (Some(u), Some(device)) = (m.newest_urgent.as_mut(), urgent_device) {
            u.device_name = devices::by_id(&mut *conn, &device)
                .await?
                .filter(|d| d.owner_user_id == member)
                .map(|d| d.name);
        }
        members.push(m);
    }
    Ok(Json(SummaryResponse {
        now_ms: now,
        members,
    }))
}
