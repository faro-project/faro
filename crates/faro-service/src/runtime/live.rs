//! Live hints from the instance (`faro_client::live`): when the member
//! saves a block list or changes who their allies are, the instance says
//! so on a WebSocket, and the service sends a heartbeat (whose answer
//! carries the block list version) or refreshes the manifest at once,
//! instead of at the next heartbeat or refresh.
//!
//! Hints only bring checks forward: everything fetched is verified as it
//! always is, and with no connection the periodic tasks still run.
//!
//! A computer keeps the connection open all the time. Android keeps it open
//! only while the screen is on ([`ServiceBuilder::live_while`]): a socket
//! held open while the phone sleeps would keep its radio awake. Each time
//! the screen comes on the service sends a heartbeat at once, so a list
//! saved while it was off is fetched then, and one saved while it is on
//! arrives in seconds, as on a computer.
//!
//! [`ServiceBuilder::live_while`]: super::ServiceBuilder::live_while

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
    mut awake: Option<watch::Receiver<bool>>,
    mut stop: watch::Receiver<bool>,
) {
    let mut backoff = Backoff::new(Duration::from_secs(2), MAX_RETRY);
    // The first connection follows the service's own first heartbeat and
    // refresh; later ones may have missed hints while closed.
    let mut first = true;
    // An instance without live hints is asked again only after this, even
    // if the gate turns off and on meanwhile.
    let mut not_offered_until: Option<tokio::time::Instant> = None;
    // Whether the gate is on as last seen (always, without one).
    let mut was_on = awake.as_mut().is_none_or(|a| *a.borrow_and_update());
    loop {
        if *stop.borrow() {
            return;
        }
        // With a gate (`ServiceBuilder::live_while`): nothing while it is
        // off. Each time it turns on, a heartbeat at once, which fetches a
        // list saved while the connection was closed, even from an
        // instance without live hints.
        if let Some(a) = awake.as_mut() {
            let on = *a.borrow_and_update();
            if !on {
                was_on = false;
                let gone = tokio::select! {
                    r = a.wait_for(|on| *on) => r.is_err(),
                    _ = stop.wait_for(|s| *s) => return,
                };
                if gone {
                    // The gate is gone: the service is stopping.
                    let _ = stop.wait_for(|s| *s).await;
                    return;
                }
                continue;
            }
            if !was_on {
                was_on = true;
                pokes.block_list.notify_one();
                pokes.manifest.notify_one();
                // That heartbeat covers what was missed: the connection's
                // `ready` needn't send another.
                first = true;
                backoff.reset();
            }
        }
        let now = tokio::time::Instant::now();
        let wait = if let Some(until) = not_offered_until.filter(|u| *u > now) {
            until - now
        } else if !gate.is_open() {
            // The instance's identity is in doubt: talk to it no more than
            // the other tasks do.
            MAX_RETRY
        } else {
            match client.live().await {
                Ok(mut stream) => {
                    let opened = tokio::time::Instant::now();
                    let mut slept = false;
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
                            () = gate_off(&mut awake) => {
                                stream.close().await;
                                slept = true;
                                break;
                            }
                            // (The guard `wait_for` returns must not be held over the close.)
                            () = async { let _ = stop.wait_for(|s| *s).await; } => {
                                stream.close().await;
                                return;
                            }
                        }
                    }
                    if slept {
                        // The gate turned off: wait for it at the top.
                        first = false;
                        continue;
                    }
                    if opened.elapsed() >= LASTED {
                        backoff.reset();
                        Duration::from_secs(1)
                    } else {
                        backoff.next_delay()
                    }
                }
                Err(e) if e.status() == Some(StatusCode::NOT_FOUND) => {
                    not_offered_until = Some(tokio::time::Instant::now() + NOT_OFFERED);
                    NOT_OFFERED
                }
                Err(e) => {
                    let wait = backoff.next_delay();
                    tracing::debug!(error = %e, retry_in = ?wait, "live hints unavailable");
                    wait
                }
            }
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            // The gate turning off ends the wait (the top then waits for it
            // to turn on, and heartbeats when it does).
            () = gate_off(&mut awake) => {}
            _ = stop.wait_for(|s| *s) => return,
        }
    }
}

/// Returns once the gate is off (or gone); never without a gate.
async fn gate_off(awake: &mut Option<watch::Receiver<bool>>) {
    match awake {
        Some(a) => {
            if a.wait_for(|on| !*on).await.is_err() {
                // The gate is gone while on: the service is stopping.
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending().await,
    }
}
