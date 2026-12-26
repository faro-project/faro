//! Whether the service believes that the session is locked, between the
//! agent's loop and the parts of a platform that go by it (Linux,
//! docs/LINUX.md §7.1).
//!
//! Capture pauses on the agent's word that the session is locked, and on
//! Linux any program of the member's can make that word false. So the service
//! stops believing a lock that someone works behind (`lock_claim.rs` in
//! faro-service) and captures again. A picture is rated by the app and the
//! title that come with it, which the platform keeps back behind a lock: it
//! must give them again behind that one, and it can't tell by itself.
//!
//! ```text
//! service ── ServiceMsg::LockBelieved ──▶ agent loop ── service_said ──▶ LockBelief
//!                                                       platform: believed()
//! ```
//!
//! What the service said last holds until it says something else, also when
//! the lock is let go. So a false one that is taken again is known for what
//! it is from its first moment, and a real one after it is as soon as the
//! service has heard of it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// The cell shared by the agent's loop and its platform. Clones share one.
/// A lock is believed until the service says otherwise.
#[derive(Debug, Clone)]
pub struct LockBelief(Arc<AtomicBool>);

impl Default for LockBelief {
    fn default() -> Self {
        LockBelief(Arc::new(AtomicBool::new(true)))
    }
}

impl LockBelief {
    pub fn believed(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    /// The agent's loop: what the service said last, or `true` when a new
    /// connection begins. Returns whether that is news.
    pub fn service_said(&self, believed: bool) -> bool {
        self.0.swap(believed, Ordering::Relaxed) != believed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clones_share_what_the_service_said() {
        let loop_s = LockBelief::default();
        let platform_s = loop_s.clone();
        assert!(platform_s.believed(), "until it is told otherwise");
        assert!(loop_s.service_said(false));
        assert!(!loop_s.service_said(false), "no news");
        assert!(!platform_s.believed());
        assert!(loop_s.service_said(true));
        assert!(platform_s.believed());
    }
}
