//! Waking Faro Ally on a phone, through the project's push relay
//! (docs/ALLY-APP-PLAN.md §3.6, §4).
//!
//! **Off unless the operator turns it on** (`push.relay_url`). Apple and
//! Google only let an app's publisher send to it, so a self-hosted instance
//! cannot reach a phone on its own. With the relay configured, an ally who
//! also turns push on in the app is woken when the notifier is about to
//! email them.
//!
//! **A push carries no words.** The instance sends the relay an opaque
//! handle, a random id, the time and one bit: urgent or not
//! ([`faro_proto::push::PushSend`]). The relay shows one of two fixed
//! sentences. No name, address, device or count leaves the instance this
//! way, and there is no field to put one in.
//!
//! **What the relay learns from this instance:** its identity key (inside
//! each handle), its network address, and when it alerts which handle. It
//! is told nothing about accounts.
//!
//! **Best effort.** A push never delays or fails the email: sends run
//! concurrently under [`SEND_TIMEOUT`], and a failure is logged by code and
//! counted on the registration. The relay answering "gone" (the app was
//! removed, or its handle expired) deletes the registration.

use crate::db::repo::push as repo;
use crate::error::AppError;
use crate::state::AppState;
use faro_proto::push::{PushSend, PUSH_PATH, SEND_VERSION};
use faro_proto::UserId;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Longest one send to the relay may take.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// What became of one send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    Sent,
    /// The relay says this handle will never work again.
    Gone,
    /// It didn't go out. A short code for the log, never a response body.
    Failed(&'static str),
}

pub type PushFuture<'a> = Pin<Box<dyn Future<Output = PushOutcome> + Send + 'a>>;

/// Something that can deliver a [`PushSend`] to the relay.
pub trait PushSender: Send + Sync + std::fmt::Debug + 'static {
    fn send(&self, send: PushSend) -> PushFuture<'_>;
}

/// The real sender: `POST <relay>/v1/push`.
#[derive(Debug)]
pub struct RelayPush {
    client: reqwest::Client,
    url: String,
}

impl RelayPush {
    /// `relay_url` is the validated `push.relay_url` (no trailing slash).
    pub fn new(relay_url: &str) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(SEND_TIMEOUT)
            // The relay never redirects. Following one would send a signed
            // request somewhere the operator didn't configure.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("faro-server/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(RelayPush {
            client,
            url: format!("{relay_url}{PUSH_PATH}"),
        })
    }
}

impl PushSender for RelayPush {
    fn send(&self, send: PushSend) -> PushFuture<'_> {
        Box::pin(async move {
            let Ok(body) = serde_json::to_vec(&send) else {
                return PushOutcome::Failed("unencodable");
            };
            let req = self
                .client
                .post(&self.url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) if e.is_timeout() => return PushOutcome::Failed("relay_timeout"),
                Err(_) => return PushOutcome::Failed("relay_unreachable"),
            };
            match resp.status().as_u16() {
                200 => PushOutcome::Sent,
                410 => PushOutcome::Gone,
                429 => PushOutcome::Failed("relay_rate_limited"),
                400..=499 => PushOutcome::Failed("relay_refused"),
                _ => PushOutcome::Failed("relay_failed"),
            }
        })
    }
}

/// A sender for tests: records every send and answers as told.
#[derive(Debug, Clone, Default)]
pub struct TestPush {
    sent: Arc<Mutex<Vec<PushSend>>>,
    outcome: Arc<Mutex<Option<PushOutcome>>>,
}

impl TestPush {
    pub fn new() -> Self {
        Self::default()
    }

    /// Everything sent so far.
    pub fn sent(&self) -> Vec<PushSend> {
        self.sent.lock().map(|v| v.clone()).unwrap_or_default()
    }

    pub fn clear(&self) {
        if let Ok(mut v) = self.sent.lock() {
            v.clear();
        }
    }

    /// Answer every later send with `outcome` (the default is `Sent`).
    pub fn answer(&self, outcome: PushOutcome) {
        if let Ok(mut o) = self.outcome.lock() {
            *o = Some(outcome);
        }
    }
}

impl PushSender for TestPush {
    fn send(&self, send: PushSend) -> PushFuture<'_> {
        if let Ok(mut v) = self.sent.lock() {
            v.push(send);
        }
        let outcome = self
            .outcome
            .lock()
            .ok()
            .and_then(|o| *o)
            .unwrap_or(PushOutcome::Sent);
        Box::pin(async move { outcome })
    }
}

/// One person to wake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wake {
    pub recipient: UserId,
    pub urgent: bool,
}

/// Fold a pass's wakes into one per person, urgent if any of theirs is.
pub fn coalesce(wakes: impl IntoIterator<Item = Wake>) -> Vec<Wake> {
    let mut out: Vec<Wake> = Vec::new();
    for w in wakes {
        match out.iter_mut().find(|o| o.recipient == w.recipient) {
            Some(o) => o.urgent |= w.urgent,
            None => out.push(w),
        }
    }
    out
}

/// A signed send for `handle`, stamped `now_ms`.
pub fn signed_send(state: &AppState, handle: &str, urgent: bool, now_ms: i64) -> PushSend {
    let id = crate::tokens::new_hex_id();
    let sig = state
        .identity()
        .signing_key()
        .sign_raw(&PushSend::signing_bytes(handle, &id, now_ms, urgent));
    PushSend {
        v: SEND_VERSION,
        handle: handle.to_owned(),
        id,
        sent_at_ms: now_ms,
        urgent,
        sig,
    }
}

/// Wake each person's registered phones. Returns how many sends the relay
/// accepted. Does nothing when the instance has no relay.
pub async fn wake_all(state: &AppState, wakes: Vec<Wake>) -> Result<usize, AppError> {
    let Some(sender) = state.push_sender() else {
        return Ok(0);
    };
    let now = state.now_ms();
    let mut sends = Vec::new();
    for w in coalesce(wakes) {
        for t in repo::live_for_user(state.db().pool(), &w.recipient, now).await? {
            sends.push((signed_send(state, &t.handle, w.urgent, now), t.session_hash));
        }
    }
    if sends.is_empty() {
        return Ok(0);
    }
    let outcomes = futures_util::future::join_all(sends.into_iter().map(|(send, session)| {
        let sender = Arc::clone(&sender);
        async move {
            let outcome = tokio::time::timeout(SEND_TIMEOUT, sender.send(send))
                .await
                .unwrap_or(PushOutcome::Failed("relay_timeout"));
            (session, outcome)
        }
    }))
    .await;
    let mut sent = 0;
    for (session, outcome) in outcomes {
        match outcome {
            PushOutcome::Sent => {
                repo::mark_sent(state.db().pool(), &session, now).await?;
                sent += 1;
            }
            PushOutcome::Gone => {
                repo::delete(state.db().pool(), &session).await?;
                tracing::info!("push registration removed: the relay says it is gone");
            }
            PushOutcome::Failed(code) => {
                repo::mark_failed(state.db().pool(), &session).await?;
                tracing::warn!(code, "push not sent");
            }
        }
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_wake_per_person_and_urgent_wins() {
        let u = |s: &str| UserId::new(s);
        let w = |s: &str, urgent| Wake {
            recipient: u(s),
            urgent,
        };
        assert_eq!(
            coalesce([w("usr_a", false), w("usr_b", false), w("usr_a", true)]),
            vec![w("usr_a", true), w("usr_b", false)]
        );
        assert!(coalesce([]).is_empty());
    }
}
