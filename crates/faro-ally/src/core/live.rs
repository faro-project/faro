//! Live hints for each signed-in account (`GET /v1/live`, PROTOCOL.md
//! §9), on a computer: when a feed the person reads or their inbox
//! changes, the instance says so, and the app polls at once (so a
//! notification comes in seconds, not at the next two-minute poll) and
//! tells the window, whose pages reload what changed.
//!
//! A hint carries no data: everything is fetched and checked as it would
//! be anyway, and with no connection the poll still runs.

use super::Core;
use crate::transport::LiveRefused;
use crate::types::{Event, LiveHint};
use faro_client::backoff::Backoff;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

/// How often the accounts are looked at for connections to open or close.
const CHECK_EVERY: Duration = Duration::from_secs(20);
/// The longest wait between failed attempts.
const MAX_RETRY: Duration = Duration::from_secs(5 * 60);
/// How long before asking an instance without live hints again.
const NOT_OFFERED: Duration = Duration::from_secs(60 * 60);
/// A connection that lasted this long ended normally (the instance closes
/// each after ten minutes): connect again at once.
const LASTED: Duration = Duration::from_secs(60);
/// Hints that come together make one poll.
const SETTLE: Duration = Duration::from_millis(1500);

#[derive(Deserialize)]
struct Wire {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    member_id: Option<String>,
}

impl Core {
    /// Keep a live connection open for each signed-in account, for as long
    /// as the app runs. The shell runs it on a computer; a phone is told by
    /// push.
    pub async fn live_run(&self) {
        let refresh = Arc::new(Notify::new());
        {
            let core = self.clone();
            let refresh = refresh.clone();
            tokio::spawn(async move {
                loop {
                    refresh.notified().await;
                    tokio::time::sleep(SETTLE).await;
                    core.summary_refresh().await;
                }
            });
        }
        let mut running: BTreeMap<String, JoinHandle<()>> = BTreeMap::new();
        loop {
            let wanted: Vec<String> = self
                .lock()
                .file
                .accounts
                .iter()
                .filter(|r| r.signed_in && r.problem.is_none())
                .map(|r| r.id.clone())
                .collect();
            running.retain(|id, task| {
                let keep = wanted.contains(id) && !task.is_finished();
                if !keep {
                    task.abort();
                }
                keep
            });
            for id in wanted {
                running.entry(id.clone()).or_insert_with(|| {
                    let core = self.clone();
                    let refresh = refresh.clone();
                    tokio::spawn(async move { core.live_account(id, refresh).await })
                });
            }
            tokio::time::sleep(CHECK_EVERY).await;
        }
    }

    /// One account's connection, opened again whenever it ends. Returns
    /// when the account can't use one (signed out, or its instance's
    /// identity changed); [`Core::live_run`] starts it again if that ends.
    async fn live_account(&self, account: String, refresh: Arc<Notify>) {
        let mut backoff = Backoff::new(Duration::from_secs(2), MAX_RETRY);
        // The first connection follows the app's own first poll; later ones
        // may have missed hints while closed.
        let mut first = true;
        loop {
            let wait = match self.live_open(&account).await {
                Ok(mut socket) => {
                    let opened = tokio::time::Instant::now();
                    while let Some(text) = socket.next_text().await {
                        let Ok(w) = serde_json::from_str::<Wire>(&text) else {
                            continue;
                        };
                        let kind = match w.kind.as_str() {
                            "ready" if first => {
                                first = false;
                                continue;
                            }
                            "ready" | "resync" => "resync",
                            "feed" => "feed",
                            "inbox" => "inbox",
                            // A newer instance's hint this app doesn't know.
                            _ => continue,
                        };
                        refresh.notify_one();
                        self.emit(Event::Live(LiveHint {
                            account: account.clone(),
                            kind: kind.to_owned(),
                            member_id: w.member_id.filter(|_| kind == "feed"),
                        }));
                    }
                    if opened.elapsed() >= LASTED {
                        backoff.reset();
                        Duration::from_secs(1)
                    } else {
                        backoff.next_delay()
                    }
                }
                Err(LiveRefused::Gone) => return,
                Err(LiveRefused::NotOffered) => NOT_OFFERED,
                Err(LiveRefused::Other) => backoff.next_delay(),
            };
            tokio::time::sleep(wait).await;
        }
    }

    async fn live_open(&self, account: &str) -> Result<faro_client::live::LiveSocket, LiveRefused> {
        let r = self.usable(account).map_err(|_| LiveRefused::Gone)?;
        let token = self.token(&r).map_err(|_| LiveRefused::Gone)?;
        let base = Self::base(&r).map_err(|_| LiveRefused::Gone)?;
        let url = crate::transport::join(&base, "/v1/live").map_err(|_| LiveRefused::Other)?;
        self.http.live(url, &token).await
    }
}
