//! What every request shares.

use crate::config::LimitsConfig;
use crate::handle::HandleKeys;
use crate::limits::RateLimiter;
use crate::sender::Sender;
use faro_proto::push::PushPlatform;
use std::sync::Arc;

/// The relay's clock (Unix ms). Replaced in tests.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        now_ms()
    }
}

/// The system clock as Unix ms (0 before 1970, which never happens).
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Everything [`AppState::new`] needs.
pub struct RelayParts {
    pub handle_keys: HandleKeys,
    /// `None`: sends to iPhones answer `503 not_configured`.
    pub apns: Option<Arc<dyn Sender>>,
    /// `None`: sends to Android phones answer `503 not_configured`.
    pub fcm: Option<Arc<dyn Sender>>,
    pub limits: LimitsConfig,
    pub behind_proxy: bool,
    pub clock: Arc<dyn Clock>,
}

struct Inner {
    handle_keys: HandleKeys,
    apns: Option<Arc<dyn Sender>>,
    fcm: Option<Arc<dyn Sender>>,
    limits: LimitsConfig,
    behind_proxy: bool,
    clock: Arc<dyn Clock>,
    limiter: RateLimiter,
}

/// Shared by every request. Cheap to clone.
#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("handle_keys", &self.0.handle_keys)
            .field("apns", &self.0.apns.is_some())
            .field("fcm", &self.0.fcm.is_some())
            .field("behind_proxy", &self.0.behind_proxy)
            .finish_non_exhaustive()
    }
}

impl AppState {
    pub fn new(parts: RelayParts) -> Self {
        AppState(Arc::new(Inner {
            handle_keys: parts.handle_keys,
            apns: parts.apns,
            fcm: parts.fcm,
            limits: parts.limits,
            behind_proxy: parts.behind_proxy,
            clock: parts.clock,
            limiter: RateLimiter::new(),
        }))
    }

    pub fn handle_keys(&self) -> &HandleKeys {
        &self.0.handle_keys
    }

    pub fn sender(&self, platform: PushPlatform) -> Option<&Arc<dyn Sender>> {
        match platform {
            PushPlatform::Apns => self.0.apns.as_ref(),
            PushPlatform::Fcm => self.0.fcm.as_ref(),
        }
    }

    pub fn limits(&self) -> &LimitsConfig {
        &self.0.limits
    }

    pub fn behind_proxy(&self) -> bool {
        self.0.behind_proxy
    }

    pub fn now_ms(&self) -> i64 {
        self.0.clock.now_ms()
    }

    pub fn limiter(&self) -> &RateLimiter {
        &self.0.limiter
    }
}
