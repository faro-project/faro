//! Live hints (PROTOCOL.md §9): a WebSocket on which the instance says
//! that something changed, so a client looks now instead of at its next
//! poll. A device's (`GET /v1/devices/self/live`) says when the member's
//! block list or recipient manifest changed; a person's (`GET /v1/live`,
//! used by Faro Ally) when a feed or their inbox did.
//!
//! A hint carries no data and is never trusted for anything: the client
//! fetches and verifies exactly as it would anyway. Losing the connection
//! only means waiting for the next poll.
//!
//! The upgrade goes through the caller's reqwest client, with its TLS
//! settings and authentication; tungstenite only frames the upgraded
//! connection.

use crate::client::{response_date_ms, ClientError, InstanceClient};
use base64::Engine as _;
use futures_util::StreamExt as _;
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

/// The device's live path.
pub const LIVE_PATH: &str = "/v1/devices/self/live";

/// The largest message accepted; hints are a few dozen bytes.
const MAX_MESSAGE: usize = 4 * 1024;

/// What the instance said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveHint {
    /// The connection is open; nothing published from now on is missed.
    Ready,
    /// The member saved a block list.
    BlockList,
    /// The member's recipient manifest changed.
    Manifest,
    /// Hints were dropped: look at everything again.
    Resync,
}

#[derive(Deserialize)]
struct Wire {
    #[serde(rename = "type")]
    kind: String,
}

fn parse(text: &str) -> Option<LiveHint> {
    let w: Wire = serde_json::from_str(text).ok()?;
    match w.kind.as_str() {
        "ready" => Some(LiveHint::Ready),
        "block_list" => Some(LiveHint::BlockList),
        "manifest" => Some(LiveHint::Manifest),
        "resync" => Some(LiveHint::Resync),
        // A newer instance's hint this device doesn't know.
        _ => None,
    }
}

/// An open WebSocket that reads short text messages.
pub struct LiveSocket {
    ws: WebSocketStream<reqwest::Upgraded>,
}

impl LiveSocket {
    /// The next text message; `None` once the connection has ended.
    pub async fn next_text(&mut self) -> Option<String> {
        loop {
            match self.ws.next().await? {
                Ok(Message::Text(t)) => return Some(t.as_str().to_owned()),
                // tungstenite answers pings itself.
                Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => {}
                Ok(Message::Binary(_)) => {}
                Ok(Message::Close(_)) | Err(_) => return None,
            }
        }
    }

    /// Close the connection politely.
    pub async fn close(mut self) {
        let _ = self.ws.close(None).await;
    }
}

/// Why [`upgrade`] gave no socket.
#[derive(Debug)]
pub enum UpgradeFailed {
    /// No answer, or the connection broke while switching.
    Transport(reqwest::Error),
    /// An answer other than `101 Switching Protocols` (a 404 from an
    /// instance without live hints, a 401, a 503 when it is full).
    Refused(Box<reqwest::Response>),
}

/// Send `req` (a `GET`, with its authentication) as a WebSocket upgrade.
pub async fn upgrade(req: reqwest::RequestBuilder) -> Result<LiveSocket, UpgradeFailed> {
    let key = base64::engine::general_purpose::STANDARD.encode(rand::random::<[u8; 16]>());
    let resp = req
        .header(reqwest::header::CONNECTION, "upgrade")
        .header(reqwest::header::UPGRADE, "websocket")
        .header(reqwest::header::SEC_WEBSOCKET_VERSION, "13")
        .header(reqwest::header::SEC_WEBSOCKET_KEY, key)
        .send()
        .await
        .map_err(UpgradeFailed::Transport)?;
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Err(UpgradeFailed::Refused(Box::new(resp)));
    }
    let upgraded = resp.upgrade().await.map_err(UpgradeFailed::Transport)?;
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(MAX_MESSAGE);
    config.max_frame_size = Some(MAX_MESSAGE);
    let ws = WebSocketStream::from_raw_socket(upgraded, Role::Client, Some(config)).await;
    Ok(LiveSocket { ws })
}

/// A device's open live connection.
pub struct LiveStream {
    socket: LiveSocket,
}

impl LiveStream {
    /// The next hint; `None` once the connection has ended.
    pub async fn next(&mut self) -> Option<LiveHint> {
        loop {
            if let Some(h) = parse(&self.socket.next_text().await?) {
                return Some(h);
            }
        }
    }

    /// Close the connection politely.
    pub async fn close(self) {
        self.socket.close().await;
    }
}

impl InstanceClient {
    /// Open the device's live connection. An instance without live hints
    /// answers 404 ([`ClientError::Api`]).
    pub async fn live(&self) -> Result<LiveStream, ClientError> {
        let req = self.request(Method::GET, LIVE_PATH, Vec::new(), true)?;
        match upgrade(req).await {
            Ok(socket) => Ok(LiveStream { socket }),
            Err(UpgradeFailed::Transport(e)) => Err(ClientError::Transport(e)),
            Err(UpgradeFailed::Refused(resp)) => {
                let _ = self.observe_date(response_date_ms(&resp));
                Err(self.api_error(*resp).await)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_hints_it_knows_and_skips_the_rest() {
        assert_eq!(parse(r#"{"type":"ready"}"#), Some(LiveHint::Ready));
        assert_eq!(parse(r#"{"type":"block_list"}"#), Some(LiveHint::BlockList));
        assert_eq!(parse(r#"{"type":"manifest"}"#), Some(LiveHint::Manifest));
        assert_eq!(parse(r#"{"type":"resync"}"#), Some(LiveHint::Resync));
        assert_eq!(parse(r#"{"type":"feed","member_id":"usr_x"}"#), None);
        assert_eq!(parse("not json"), None);
    }
}
