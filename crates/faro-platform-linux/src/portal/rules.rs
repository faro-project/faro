//! What the agent does with each answer of the screen-cast portal
//! (docs/LINUX.md §6.5): the decisions, apart from the bus that carries
//! them, so each can be tested.
//!
//! | What happened | Token | Permission | Reported | Then |
//! |---|---|---|---|---|
//! | Shared | the new one the desktop gave, or none | granted | | keep the share open |
//! | Declined, or the dialog closed | forgotten | denied (`permission_revoked`, `screen_cast`, raised by the service) | | ask again later ([`ASK_AGAIN_AFTER`]) |
//! | A token was held and the desktop still hasn't answered after [`TOKEN_LOST_AFTER`] | | | `wayland_token_lost`, once | keep waiting for the answer |
//! | The portal failed, or isn't there | kept | as it was | | try again ([`RETRY_FIRST`] doubling to [`RETRY_MAX`]) |
//! | A share ended (Stop in the desktop's indicator, the portal restarted) | kept | as it was | | restore at once; a share that keeps ending is restored more slowly |
//!
//! **Telling a lost token.** The portal doesn't say whether a restore
//! worked: when it can't restore it shows its dialog again, and the answer
//! looks the same either way. What differs is time: a restore answers in
//! well under a second with nobody at the screen, and a dialog waits for a
//! person. So a start with a token that has no answer after
//! [`TOKEN_LOST_AFTER`] is taken to be showing the dialog again, which is
//! `wayland_token_lost` ("Screen access was lost and needs approving
//! again"). A person who approves the dialog faster than that is not
//! reported: access was not lost for any time that matters. Spike L1 (not
//! run) says how often docking, a new monitor or a desktop update does
//! this; if often, the rule becomes §6.5's ten minutes.
//!
//! **Asking again after a decline.** Nothing but the dialog can grant the
//! share, so a decline can't be final: the agent asks again after a
//! minute, then five, then fifteen, then every half hour. Until the agent
//! has windows of its own (task T16a) that is the only way back to a
//! monitored screen short of logging in again.

use std::time::Duration;

use faro_platform::{PermissionState, TamperSignal};

/// A start with a token that has gone this long without an answer is
/// showing the dialog again: the token was lost.
pub const TOKEN_LOST_AFTER: Duration = Duration::from_secs(10);

/// The share is closed and restored this often on purpose, between
/// captures, because a grant revoked in the desktop's settings only shows
/// at the next restore (§6.5).
pub const RESTORE_CHECK_EVERY: Duration = Duration::from_secs(4 * 60 * 60);

/// The waits before asking again after each decline in a row; the last
/// one repeats.
pub const ASK_AGAIN_AFTER: [Duration; 4] = [
    Duration::from_secs(60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
    Duration::from_secs(30 * 60),
];

/// The first wait after the portal failed or wasn't there. At login the
/// agent can be up before the portal is.
pub const RETRY_FIRST: Duration = Duration::from_secs(5);
/// The longest wait between such tries.
pub const RETRY_MAX: Duration = Duration::from_secs(5 * 60);

/// A share that lasted at least this long ended for a reason of its own
/// (the person pressed Stop) and is restored at once.
pub const SHARE_SETTLED_AFTER: Duration = Duration::from_secs(30);

/// Why the screen isn't shared.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PortalError {
    /// The session bus can't be reached.
    #[error("no session bus: {0}")]
    NoBus(String),
    /// Nothing owns the portal's name, or it has no screen cast.
    #[error("no screen-cast portal: {0}")]
    NoPortal(String),
    /// The person declined the desktop's dialog, or closed it.
    #[error("sharing the screen was declined")]
    Declined,
    /// The portal failed, or stopped answering.
    #[error("the screen-cast portal failed: {0}")]
    Failed(String),
}

impl PortalError {
    /// The error as the rules see it.
    pub fn answer(&self) -> Answer {
        match self {
            PortalError::NoBus(_) | PortalError::NoPortal(_) => Answer::Unavailable,
            PortalError::Declined => Answer::Declined,
            PortalError::Failed(_) => Answer::Failed,
        }
    }
}

/// How one try to share the screen ended.
#[derive(Clone, PartialEq, Eq)]
pub enum Answer {
    /// The screen is shared. `token` is the restore token for next time,
    /// if the desktop will remember.
    Shared { token: Option<String> },
    /// The person declined, or closed the dialog.
    Declined,
    /// The portal answered with a failure, or stopped answering.
    Failed,
    /// There is no portal on the bus, or it has no screen cast.
    Unavailable,
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the token.
        match self {
            Answer::Shared { token } => f
                .debug_struct("Shared")
                .field("token", &token.is_some())
                .finish(),
            Answer::Declined => f.write_str("Declined"),
            Answer::Failed => f.write_str("Failed"),
            Answer::Unavailable => f.write_str("Unavailable"),
        }
    }
}

/// What to do after an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effects {
    /// `Some(t)`: the account's token is now `t` (`None`: forget it).
    /// `None`: leave the token as it is.
    pub token: Option<Option<String>>,
    /// The permission state from now on.
    pub permission: PermissionState,
    /// `None`: the share is open, hold it. `Some(d)`: try again after `d`.
    pub retry_after: Option<Duration>,
}

/// The agent's memory between tries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    permission: PermissionState,
    declines: usize,
    failures: u32,
    /// The shares that ended in a row before settling.
    short_shares: u32,
    /// `wayland_token_lost` was raised for the try under way.
    lost_reported: bool,
}

impl Default for Rules {
    fn default() -> Self {
        Rules {
            permission: PermissionState::NotDetermined,
            declines: 0,
            failures: 0,
            short_shares: 0,
            lost_reported: false,
        }
    }
}

/// `first` doubled `times` times, at most `max`.
fn backoff(first: Duration, times: u32, max: Duration) -> Duration {
    first
        .checked_mul(1u32.checked_shl(times).unwrap_or(u32::MAX))
        .map_or(max, |d| d.min(max))
}

impl Rules {
    pub fn new() -> Self {
        Self::default()
    }

    /// The permission state as of the last definite answer.
    pub fn permission(&self) -> PermissionState {
        self.permission
    }

    /// A try starts.
    pub fn asking(&mut self) {
        self.lost_reported = false;
    }

    /// The try under way, made with a token (`had_token`), has had no
    /// answer for [`TOKEN_LOST_AFTER`]. The signal to send, once per try.
    pub fn unanswered(&mut self, had_token: bool) -> Option<TamperSignal> {
        if !had_token || std::mem::replace(&mut self.lost_reported, true) {
            return None;
        }
        Some(TamperSignal::WaylandTokenLost)
    }

    /// The try ended with `answer`.
    pub fn answered(&mut self, answer: &Answer) -> Effects {
        match answer {
            Answer::Shared { token } => {
                self.permission = PermissionState::Granted;
                self.declines = 0;
                self.failures = 0;
                Effects {
                    // Each restore makes a new token and uses up the old
                    // one; no new one means the desktop won't remember.
                    token: Some(token.clone()),
                    permission: self.permission,
                    retry_after: None,
                }
            }
            Answer::Declined => {
                self.permission = PermissionState::Denied;
                self.failures = 0;
                let wait = ASK_AGAIN_AFTER[self.declines.min(ASK_AGAIN_AFTER.len() - 1)];
                self.declines += 1;
                Effects {
                    // Whatever was held is gone: the desktop asked, so it
                    // could not or would not restore it.
                    token: Some(None),
                    permission: self.permission,
                    retry_after: Some(wait),
                }
            }
            Answer::Failed | Answer::Unavailable => {
                let wait = backoff(RETRY_FIRST, self.failures, RETRY_MAX);
                self.failures = self.failures.saturating_add(1);
                Effects {
                    token: None,
                    permission: self.permission,
                    retry_after: Some(wait),
                }
            }
        }
    }

    /// A share that was open for `lived` ended. How long to wait before
    /// restoring it.
    pub fn share_ended(&mut self, lived: Duration) -> Duration {
        if lived >= SHARE_SETTLED_AFTER {
            self.short_shares = 0;
            return Duration::ZERO;
        }
        let wait = backoff(Duration::from_secs(2), self.short_shares, RETRY_MAX);
        self.short_shares = self.short_shares.saturating_add(1);
        wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared(token: Option<&str>) -> Answer {
        Answer::Shared {
            token: token.map(str::to_owned),
        }
    }

    #[test]
    fn a_share_is_granted_and_its_new_token_kept() {
        let mut r = Rules::new();
        assert_eq!(r.permission(), PermissionState::NotDetermined);
        let e = r.answered(&shared(Some("t2")));
        assert_eq!(e.token, Some(Some("t2".into())));
        assert_eq!(e.permission, PermissionState::Granted);
        assert_eq!(e.retry_after, None);
        // The desktop won't remember: the old token is not kept either.
        let e = r.answered(&shared(None));
        assert_eq!(e.token, Some(None));
        assert_eq!(e.permission, PermissionState::Granted);
    }

    #[test]
    fn a_decline_forgets_the_token_and_is_asked_again_more_and_more_slowly() {
        let mut r = Rules::new();
        let waits: Vec<Duration> = (0..6)
            .map(|_| {
                let e = r.answered(&Answer::Declined);
                assert_eq!(e.token, Some(None));
                assert_eq!(e.permission, PermissionState::Denied);
                e.retry_after.unwrap()
            })
            .collect();
        assert_eq!(&waits[..4], &ASK_AGAIN_AFTER);
        assert_eq!(waits[4], ASK_AGAIN_AFTER[3]);
        assert_eq!(waits[5], ASK_AGAIN_AFTER[3]);
        // Granting starts the waits over.
        r.answered(&shared(Some("t")));
        assert_eq!(r.permission(), PermissionState::Granted);
        assert_eq!(
            r.answered(&Answer::Declined).retry_after,
            Some(ASK_AGAIN_AFTER[0])
        );
    }

    #[test]
    fn a_failure_keeps_the_token_and_the_permission() {
        let mut r = Rules::new();
        r.answered(&shared(Some("t")));
        let mut last = Duration::ZERO;
        for answer in [Answer::Failed, Answer::Unavailable, Answer::Failed] {
            let e = r.answered(&answer);
            assert_eq!(e.token, None, "the token stays");
            assert_eq!(e.permission, PermissionState::Granted);
            let wait = e.retry_after.unwrap();
            assert!(wait > last);
            last = wait;
        }
        for _ in 0..40 {
            assert!(r.answered(&Answer::Failed).retry_after.unwrap() <= RETRY_MAX);
        }
        assert_eq!(r.answered(&Answer::Failed).retry_after, Some(RETRY_MAX));
        // A share starts the waits over.
        r.answered(&shared(None));
        assert_eq!(r.answered(&Answer::Failed).retry_after, Some(RETRY_FIRST));
    }

    #[test]
    fn a_lost_token_is_reported_once_for_each_try() {
        let mut r = Rules::new();
        r.asking();
        assert_eq!(r.unanswered(false), None, "no token, nothing was lost");
        r.asking();
        assert_eq!(r.unanswered(true), Some(TamperSignal::WaylandTokenLost));
        assert_eq!(r.unanswered(true), None);
        r.answered(&Answer::Declined);
        r.asking();
        assert_eq!(r.unanswered(true), Some(TamperSignal::WaylandTokenLost));
    }

    #[test]
    fn a_share_that_ends_is_restored_at_once_unless_it_keeps_ending() {
        let mut r = Rules::new();
        assert_eq!(r.share_ended(Duration::from_secs(3600)), Duration::ZERO);
        let a = r.share_ended(Duration::from_secs(1));
        let b = r.share_ended(Duration::from_secs(1));
        let c = r.share_ended(Duration::from_secs(1));
        assert!(Duration::ZERO < a && a < b && b < c, "{a:?} {b:?} {c:?}");
        for _ in 0..40 {
            assert!(r.share_ended(Duration::ZERO) <= RETRY_MAX);
        }
        assert_eq!(r.share_ended(SHARE_SETTLED_AFTER), Duration::ZERO);
        assert_eq!(r.share_ended(Duration::from_secs(1)), a);
    }

    #[test]
    fn debug_never_prints_the_token() {
        assert!(!format!("{:?}", shared(Some("secret"))).contains("secret"));
    }

    #[test]
    fn errors_map_to_what_the_rules_know() {
        assert_eq!(PortalError::Declined.answer(), Answer::Declined);
        assert_eq!(
            PortalError::NoPortal(String::new()).answer(),
            Answer::Unavailable
        );
        assert_eq!(
            PortalError::NoBus(String::new()).answer(),
            Answer::Unavailable
        );
        assert_eq!(PortalError::Failed(String::new()).answer(), Answer::Failed);
    }
}
