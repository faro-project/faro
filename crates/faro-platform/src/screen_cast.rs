//! The screen-cast restore token, between the agent's loop and a capture
//! backend that needs one (docs/LINUX.md §6.5).
//!
//! On a Wayland desktop that shares the screen through the screen-cast
//! portal, the desktop asks the person once and hands back a **restore
//! token**: with it the next share needs no dialog. The token is kept by
//! the service, per account, never in the member's home, where the member
//! could read or delete it. So it travels:
//!
//! ```text
//! service ── ServiceMsg::ScreenCastToken ──▶ agent loop ── service_said ──▶ ┐
//!                                                                 RestoreTokens
//! service ◀── AgentMsg::ScreenCastToken ─── agent loop ◀── take_outgoing ── ┘
//!                                           backend: current() / replace()
//! ```
//!
//! [`RestoreTokens`] is that shared cell. The backend never opens the
//! portal before the service has said what it holds
//! ([`RestoreTokens::current`] is `None` until then): opening it without
//! the token would ask the person again and throw the stored approval away.
//!
//! The token is the account's standing approval to share the screen. It is
//! never logged: `Debug` here prints only whether there is one.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

/// What a capture fails with (`PlatformError::Unavailable`) while the
/// desktop asks the person again because its monitors or its version
/// changed, for as long as the person has to answer before allies are told.
/// The service knows a failed capture by these words, and doesn't count it
/// towards `capture_failing` for that long (docs/LINUX.md §6.5).
pub const ASKING_AFTER_CHANGE: &str =
    "the desktop changed and is asking again whether to share the screen";

/// What a capture fails with (`PlatformError::Unavailable`, followed by the
/// portal's own words) where the desktop offers no way to share the screen:
/// what the agent reports as `unsupported_desktop` once it has lasted
/// (docs/LINUX.md §8.3). The service knows a failed capture by these words,
/// and leaves the first few minutes of them to that report instead of
/// raising `capture_failing` for the same cause.
pub const NO_WAY_TO_SHARE: &str = "this desktop has no way to share the screen";

#[derive(Default)]
struct State {
    /// What the service holds: `None` until it has said, then the token or
    /// that there is none.
    held: Option<Option<String>>,
    /// A change the backend made that the service hasn't been told.
    outgoing: Option<Option<String>>,
    /// The backend has replaced the token itself, so what it holds came
    /// from the desktop and is newer than anything the service says.
    own: bool,
}

/// The token cell shared by the agent's loop and its capture backend.
/// Clones share one cell.
#[derive(Clone, Default)]
pub struct RestoreTokens(Arc<Mutex<State>>);

impl fmt::Debug for RestoreTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.lock();
        f.debug_struct("RestoreTokens")
            .field("known", &s.held.is_some())
            .field("token", &s.held.as_ref().is_some_and(Option::is_some))
            .field("unsent", &s.outgoing.is_some())
            .finish()
    }
}

impl RestoreTokens {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The agent's loop: the service said which token it holds for this
    /// account (`None`: none). Once the backend has replaced the token
    /// itself, its own is the newer one and stays: a service that says an
    /// older one (after a reconnect, with the backend's change still on
    /// its way) doesn't bring it back.
    pub fn service_said(&self, token: Option<String>) {
        let mut s = self.lock();
        if !s.own {
            s.held = Some(token);
        }
    }

    /// The agent's loop: a change to tell the service, taken out of the
    /// cell. If the send fails, hand it back with [`Self::unsent`].
    pub fn take_outgoing(&self) -> Option<Option<String>> {
        self.lock().outgoing.take()
    }

    /// The agent's loop: `change` from [`Self::take_outgoing`] did not
    /// reach the service. Kept for the next connection, unless the backend
    /// has replaced the token again since.
    pub fn unsent(&self, change: Option<String>) {
        let mut s = self.lock();
        if s.outgoing.is_none() {
            s.outgoing = Some(change);
        }
    }

    /// The backend: the token to restore with. `None` until the service
    /// has said what it holds; then `Some(None)` for "none, ask the
    /// person" or `Some(Some(token))`.
    pub fn current(&self) -> Option<Option<String>> {
        self.lock().held.clone()
    }

    /// The backend: the desktop gave a new token (each restore makes one),
    /// or the old one stopped working (`None`). Becomes the current token
    /// and is queued for the service, unless nothing changed.
    pub fn replace(&self, token: Option<String>) {
        let mut s = self.lock();
        if s.held.as_ref() == Some(&token) && s.outgoing.is_none() {
            return;
        }
        s.held = Some(token.clone());
        s.outgoing = Some(token);
        s.own = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_known_until_the_service_says() {
        let t = RestoreTokens::new();
        assert_eq!(t.current(), None);
        t.service_said(None);
        assert_eq!(t.current(), Some(None));
        t.service_said(Some("a".into()));
        assert_eq!(t.current(), Some(Some("a".into())));
        assert_eq!(t.take_outgoing(), None, "nothing to send back");
    }

    #[test]
    fn a_new_token_goes_to_the_service_once() {
        let t = RestoreTokens::new();
        t.service_said(Some("a".into()));
        t.replace(Some("a".into()));
        assert_eq!(t.take_outgoing(), None, "the same token is not news");
        t.replace(Some("b".into()));
        assert_eq!(t.current(), Some(Some("b".into())));
        assert_eq!(t.take_outgoing(), Some(Some("b".into())));
        assert_eq!(t.take_outgoing(), None);
        t.replace(None);
        assert_eq!(t.take_outgoing(), Some(None), "a lost token is news too");
    }

    #[test]
    fn an_unsent_change_survives_a_reconnect() {
        let t = RestoreTokens::new();
        t.service_said(Some("a".into()));
        t.replace(Some("b".into()));
        let change = t.take_outgoing().unwrap();
        t.unsent(change);
        // The next connection's service still holds the old token.
        t.service_said(Some("a".into()));
        assert_eq!(t.current(), Some(Some("b".into())), "the newer one stays");
        assert_eq!(t.take_outgoing(), Some(Some("b".into())));
        // Also when the service's word arrives after the change was sent.
        t.service_said(Some("a".into()));
        assert_eq!(t.current(), Some(Some("b".into())));
        // A change made while the first was out is the one that is kept.
        t.replace(Some("c".into()));
        let c = t.take_outgoing().unwrap();
        t.replace(Some("d".into()));
        t.unsent(c);
        assert_eq!(t.take_outgoing(), Some(Some("d".into())));
    }

    #[test]
    fn debug_never_prints_the_token() {
        let t = RestoreTokens::new();
        t.service_said(Some("secret-token".into()));
        assert!(!format!("{t:?}").contains("secret"));
    }
}
