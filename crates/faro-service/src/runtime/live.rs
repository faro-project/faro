//! Live hints from the instance (`faro_client::live`): when the member
//! saves a block list or changes who their allies are, the instance says
//! so on a WebSocket, and the service sends a heartbeat (whose answer
//! carries the block list version) or refreshes the manifest at once,
//! instead of at the next heartbeat or refresh.
//!
//! Hints only bring checks forward: everything fetched is verified as it
//! always is, and with no connection the periodic tasks still run.

use super::net::IdentityGate;
use crate::backoff::Backoff;
use crate::client::InstanceClient;
use faro_client::live::LiveHint;
use reqwest::StatusCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Notify};

/// The longest wait between failed attempts.
const MAX_RETRY: Duration = Duration::from_secs(5 * 60);
/// How long to wait before asking an instance without live hints again
/// (one older than this device).
const NOT_OFFERED: Duration = Duration::from_secs(60 * 60);
/// A connection that lasted this long ended normally (the instance closes
/// each after ten minutes): connect again at once.
const LASTED: Duration = Duration::from_secs(60);

pub(super) struct LivePokes {
    /// Sends a heartbeat, which fetches a newer block list.
    pub block_list: Arc<Notify>,
    /// Re-checks the identity and fetches the manifest.
    pub manifest: Arc<Notify>,
}

pub(super) async fn run(
    client: InstanceClient,
    gate: IdentityGate,
    pokes: LivePokes,
    mut stop: watch::Receiver<bool>,
) {
    let mut backoff = Backoff::new(Duration::from_secs(2), MAX_RETRY);
    // The first connection follows the service's own first heartbeat and
    // refresh; later ones may have missed hints while closed.
    let mut first = true;
    loop {
        if *stop.borrow() {
            return;
        }
        let wait = if !gate.is_open() {
            // The instance's identity is in doubt: talk to it no more than
            // the other tasks do.
            MAX_RETRY
        } else {
            match client.live().await {
                Ok(mut stream) => {
                    let opened = tokio::time::Instant::now();
                    loop {
                        tokio::select! {
                            hint = stream.next() => match hint {
                                Some(LiveHint::Ready) => {
                                    if !first {
                                        pokes.block_list.notify_one();
                                        pokes.manifest.notify_one();
                                    }
                                    first = false;
                                }
                                Some(LiveHint::BlockList) => pokes.block_list.notify_one(),
                                Some(LiveHint::Manifest) => pokes.manifest.notify_one(),
                                Some(LiveHint::Resync) => {
                                    pokes.block_list.notify_one();
                                    pokes.manifest.notify_one();
                                }
                                None => break,
                            },
                            // (The guard `wait_for` returns must not be held over the close.)
                            () = async { let _ = stop.wait_for(|s| *s).await; } => {
                                stream.close().await;
                                return;
                            }
                        }
                    }
                    if opened.elapsed() >= LASTED {
                        backoff.reset();
                        Duration::from_secs(1)
                    } else {
                        backoff.next_delay()
                    }
                }
                Err(e) if e.status() == Some(StatusCode::NOT_FOUND) => NOT_OFFERED,
                Err(e) => {
                    let wait = backoff.next_delay();
                    tracing::debug!(error = %e, retry_in = ?wait, "live hints unavailable");
                    wait
                }
            }
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            _ = stop.wait_for(|s| *s) => return,
        }
    }
}
