//! Live hints over a WebSocket ([`crate::live`]).
//!
//! * `GET /v1/live`: a signed-in person, in a browser (session cookie) or
//!   in Faro Ally (bearer). They hear `{"type":"feed","member_id":…}` when
//!   their own feed (a member) or the feed of someone they actively support
//!   changes, and fetch it as they would on a poll, and `{"type":"inbox"}`
//!   when a reach out arrives for them or theirs is answered.
//! * `GET /v1/devices/self/live`: a device, with the usual signed headers
//!   on the upgrade request. It hears `{"type":"block_list"}` and
//!   `{"type":"manifest"}` when its member saves a new block list or
//!   recipient list, and fetches it at once instead of at its next
//!   heartbeat.
//!
//! Every connection first gets `{"type":"ready"}`, and `{"type":"resync"}`
//! if it fell behind (fetch everything again). The server pings every
//! [`PING_EVERY`] and closes a connection after [`MAX_AGE`]: the client
//! connects again, which checks its session or signature again, so a
//! revoked session or a removed device stops hearing within that time.
//! Nothing a client sends is read except to close.
//!
//! A browser's upgrade must come from the instance's own origin (the cookie
//! is `SameSite=Strict`, and this closes cross-site WebSocket hijacking for
//! older browsers too).

use crate::auth::session::{SessionKind, SessionUser};
use crate::conn_limit::Held;
use crate::db::repo::allies;
use crate::device_auth::DeviceRequest;
use crate::error::{AppError, AppResult};
use crate::live::{Hint, Slot};
use crate::state::AppState;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::response::Response;
use faro_proto::UserId;
use std::collections::BTreeSet;
use std::time::Duration;
use tokio::sync::broadcast::error::RecvError;

/// How often the server pings an open connection.
pub const PING_EVERY: Duration = Duration::from_secs(25);
/// How long one connection lasts before the client must connect again.
pub const MAX_AGE: Duration = Duration::from_secs(10 * 60);

const READY: &str = r#"{"type":"ready"}"#;
const RESYNC: &str = r#"{"type":"resync"}"#;
const BLOCK_LIST: &str = r#"{"type":"block_list"}"#;
const MANIFEST: &str = r#"{"type":"manifest"}"#;
const INBOX: &str = r#"{"type":"inbox"}"#;

fn feed_message(member: &UserId) -> String {
    serde_json::json!({ "type": "feed", "member_id": member.as_str() }).to_string()
}

/// Who a connection hears about, and what it is told.
enum Listener {
    /// A person: the members whose feeds they may read.
    Person {
        user: UserId,
        member: bool,
        readable: BTreeSet<UserId>,
    },
    /// A device: its member's block list and recipient list.
    Device { member: UserId },
}

impl Listener {
    /// The message for `hint`, if this connection may hear it.
    fn message(&self, hint: &Hint) -> Option<String> {
        match (self, hint) {
            (Listener::Person { readable, .. }, Hint::Feed { member })
                if readable.contains(member) =>
            {
                Some(feed_message(member))
            }
            (Listener::Person { user, .. }, Hint::Inbox { user: to }) if to == user => {
                Some(INBOX.to_owned())
            }
            (Listener::Device { member: mine }, Hint::BlockList { member }) if member == mine => {
                Some(BLOCK_LIST.to_owned())
            }
            (Listener::Device { member: mine }, Hint::Manifest { member }) if member == mine => {
                Some(MANIFEST.to_owned())
            }
            _ => None,
        }
    }
}

/// The members whose feeds `user` reads: their own (a member) and those
/// they actively support.
async fn readable(state: &AppState, user: &UserId, member: bool) -> AppResult<BTreeSet<UserId>> {
    let mut out: BTreeSet<UserId> = allies::active_member_ids(state.db().pool(), user)
        .await?
        .into_iter()
        .collect();
    if member {
        out.insert(user.clone());
    }
    Ok(out)
}

/// Whether a browser's upgrade comes from the instance's own page.
fn browser_origin_ok(headers: &HeaderMap, public_url: &str) -> bool {
    crate::csrf::websocket_origin_ok(headers, public_url)
}

fn no_room() -> AppError {
    AppError::Unavailable("live_full")
}

/// `GET /v1/live`.
pub async fn person(
    State(state): State<AppState>,
    headers: HeaderMap,
    s: SessionUser,
    held: Option<Extension<Held>>,
    ws: WebSocketUpgrade,
) -> AppResult<Response> {
    if s.kind == SessionKind::Browser && !browser_origin_ok(&headers, &state.config().public_url) {
        return Err(AppError::Forbidden("cross_site_request"));
    }
    let slot = state.live().try_open().ok_or_else(no_room)?;
    let user = s.user.id.clone();
    let member = s.user.roles.member;
    let listener = Listener::Person {
        readable: readable(&state, &user, member).await?,
        user,
        member,
    };
    Ok(ws.on_upgrade(move |socket| serve(state, socket, listener, (slot, held))))
}

/// `GET /v1/devices/self/live`.
pub async fn device(
    State(state): State<AppState>,
    held: Option<Extension<Held>>,
    ws: WebSocketUpgrade,
    dev: DeviceRequest,
) -> AppResult<Response> {
    let slot = state.live().try_open().ok_or_else(no_room)?;
    let listener = Listener::Device {
        member: dev.0.row().owner_user_id.clone(),
    };
    Ok(ws.on_upgrade(move |socket| serve(state, socket, listener, (slot, held))))
}

async fn send(socket: &mut WebSocket, text: &str) -> bool {
    socket
        .send(Message::Text(text.to_owned().into()))
        .await
        .is_ok()
}

/// `_hold` keeps this socket counted: its place among [`crate::live::MAX_OPEN`]
/// and, when served by [`crate::server`], its connection's permit.
async fn serve(
    state: AppState,
    mut socket: WebSocket,
    mut listener: Listener,
    _hold: (Slot, Option<Extension<Held>>),
) {
    // Subscribe before saying ready: nothing published after `ready` is lost.
    let mut hints = state.live().subscribe();
    if !send(&mut socket, READY).await {
        return;
    }
    let ends = tokio::time::sleep(MAX_AGE);
    tokio::pin!(ends);
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + PING_EVERY, PING_EVERY);
    loop {
        tokio::select! {
            () = &mut ends => break,
            _ = ping.tick() => {
                if socket.send(Message::Ping(Default::default())).await.is_err() {
                    return;
                }
            }
            incoming = socket.recv() => match incoming {
                // The client closed, or the connection broke.
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                // Pongs and anything else: nothing to do.
                Some(Ok(_)) => {}
            },
            hint = hints.recv() => match hint {
                Ok(hint) => {
                    if let (Listener::Person { user, member, readable: r }, Hint::Links { user: who }) =
                        (&mut listener, &hint)
                    {
                        if who == user {
                            match readable(&state, user, *member).await {
                                Ok(now) => *r = now,
                                // Keep what it had; the next connection reads it again.
                                Err(e) => tracing::debug!(error = %e, "live: links not reread"),
                            }
                            // Whom they support changed: their page reloads its lists.
                            if !send(&mut socket, RESYNC).await {
                                return;
                            }
                        }
                        continue;
                    }
                    if let Some(text) = listener.message(&hint) {
                        if !send(&mut socket, &text).await {
                            return;
                        }
                    }
                }
                Err(RecvError::Lagged(_)) => {
                    if !send(&mut socket, RESYNC).await {
                        return;
                    }
                }
                Err(RecvError::Closed) => break,
            },
        }
    }
    let _ = socket.send(Message::Close(None)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> UserId {
        UserId::new(s)
    }

    #[test]
    fn a_person_hears_only_the_feeds_they_read() {
        let l = Listener::Person {
            user: u("usr_a"),
            member: true,
            readable: [u("usr_a"), u("usr_m")].into_iter().collect(),
        };
        let m: serde_json::Value =
            serde_json::from_str(&l.message(&Hint::Feed { member: u("usr_m") }).unwrap()).unwrap();
        assert_eq!(m, serde_json::json!({"type": "feed", "member_id": "usr_m"}));
        assert!(l.message(&Hint::Feed { member: u("usr_x") }).is_none());
        assert_eq!(
            l.message(&Hint::Inbox { user: u("usr_a") }).as_deref(),
            Some(INBOX)
        );
        assert!(l.message(&Hint::Inbox { user: u("usr_m") }).is_none());
        // Devices' hints are not a person's.
        assert!(l.message(&Hint::BlockList { member: u("usr_a") }).is_none());
        assert!(l.message(&Hint::Manifest { member: u("usr_a") }).is_none());
    }

    #[test]
    fn a_device_hears_only_its_members_lists() {
        let l = Listener::Device { member: u("usr_m") };
        assert_eq!(
            l.message(&Hint::BlockList { member: u("usr_m") })
                .as_deref(),
            Some(BLOCK_LIST)
        );
        assert_eq!(
            l.message(&Hint::Manifest { member: u("usr_m") }).as_deref(),
            Some(MANIFEST)
        );
        assert!(l.message(&Hint::BlockList { member: u("usr_x") }).is_none());
        assert!(l.message(&Hint::Feed { member: u("usr_m") }).is_none());
        assert!(l.message(&Hint::Inbox { user: u("usr_m") }).is_none());
    }
}
