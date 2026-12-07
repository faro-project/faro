//! What the routes call to reach a phone: Apple ([`crate::apns`]), Google
//! ([`crate::fcm`]), or, in tests, [`RecordingSender`].

use faro_proto::push::{PushEnvironment, PushPlatform};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

/// A boxed future, so [`Sender`] can be used as `dyn Sender`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Where a send goes: what an opened handle holds, without the instance key.
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    pub platform: PushPlatform,
    pub environment: PushEnvironment,
    pub token: String,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("platform", &self.platform)
            .field("environment", &self.environment)
            .finish_non_exhaustive()
    }
}

/// Why a send didn't reach Apple or Google, or they refused it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    /// The push address is no longer valid: the app was removed, or the
    /// address belongs to another app or environment. The instance should
    /// delete the registration.
    #[error("the push address is no longer valid")]
    Gone,
    /// Apple or Google failed, refused the relay's credentials, or couldn't
    /// be reached. The code is short and safe to log.
    #[error("the push service failed: {0}")]
    Upstream(&'static str),
    /// This relay has no credentials for the platform.
    #[error("the relay has no credentials for this platform")]
    NotConfigured,
}

/// Something that can show a phone one of the two fixed sentences.
pub trait Sender: Send + Sync {
    /// Ask the push service to show the sentence for `urgent` on the phone
    /// at `target`. `collapse_id` is the send's id: a second send with the
    /// same id replaces the first notification instead of adding one.
    fn send<'a>(
        &'a self,
        target: &'a Target,
        urgent: bool,
        collapse_id: &'a str,
    ) -> BoxFuture<'a, Result<(), SendError>>;
}

/// One call to [`RecordingSender::send`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub target: Target,
    pub urgent: bool,
    pub collapse_id: String,
}

/// A sender for tests: records each call and answers with a set outcome.
#[derive(Debug)]
pub struct RecordingSender {
    sent: Mutex<Vec<Recorded>>,
    outcome: Mutex<Result<(), SendError>>,
}

impl Default for RecordingSender {
    fn default() -> Self {
        RecordingSender {
            sent: Mutex::new(Vec::new()),
            outcome: Mutex::new(Ok(())),
        }
    }
}

impl RecordingSender {
    pub fn new() -> Self {
        Self::default()
    }

    /// What later sends answer.
    pub fn answer(&self, outcome: Result<(), SendError>) {
        if let Ok(mut o) = self.outcome.lock() {
            *o = outcome;
        }
    }

    /// Every send so far.
    pub fn sent(&self) -> Vec<Recorded> {
        self.sent.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

impl Sender for RecordingSender {
    fn send<'a>(
        &'a self,
        target: &'a Target,
        urgent: bool,
        collapse_id: &'a str,
    ) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(async move {
            if let Ok(mut s) = self.sent.lock() {
                s.push(Recorded {
                    target: target.clone(),
                    urgent,
                    collapse_id: collapse_id.to_owned(),
                });
            }
            self.outcome
                .lock()
                .map(|o| *o)
                .unwrap_or(Err(SendError::Upstream("poisoned")))
        })
    }
}
