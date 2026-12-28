//! What the agent does with each answer of the screen-cast portal
//! (docs/LINUX.md §6.5): the decisions, apart from the bus that carries
//! them, so each can be tested.
//!
//! | What happened | Token | Permission | Reported | Then |
//! |---|---|---|---|---|
//! | Approved (by the person, or by the token) | the new one the desktop gave, or none, at once | granted | | open the share |
//! | The share is open | as it is | granted | | keep it open |
//! | Declined, or the dialog closed | forgotten | denied (`permission_revoked`, `screen_cast`, raised by the service) | | ask again later ([`ASK_AGAIN_AFTER`]) |
//! | A token was held and the desktop still hasn't answered after [`TOKEN_LOST_AFTER`] | | | `wayland_token_lost`, once; after a change of the desktop's only when it lasts ([`TOKEN_LOST_AFTER_CHANGE`]) | keep waiting for the answer |
//! | The portal is there and has no screen cast to offer, for [`NO_SCREEN_CAST_AFTER`] and [`NO_SCREEN_CAST_TRIES`] tries since a share was last open | kept | as it was | `unsupported_desktop`, once | try again, as below |
//! | The portal failed, or isn't there, or the share couldn't be opened | kept | as it was | | try again ([`RETRY_FIRST`] doubling to [`RETRY_MAX`]), sooner when a capture is due or the computer wakes |
//! | The session is locked (or GNOME's lock screen is up without a lock), or falls asleep | kept | as it was | | nothing until it is in use again, then at once |
//! | One monitor's stream gives nothing, the others do | as it is | granted | `capture_failing`, for that monitor | make the share again, seldom ([`MEND_AFTER`]) |
//! | A monitor is in no stream: plugged in since, or left out in the dialog | the old one, until the new share is open | granted | `capture_failing`, for that monitor | once that has lasted ([`NEW_MONITOR_AFTER`]), ask for a second share while the first stays open; after a no, again later ([`ASK_AGAIN_AFTER`]) |
//! | A shared monitor is unplugged | kept, and not used while it is away | granted | | go on with the others |
//! | Every shared monitor is unplugged, and another is in use | used | | as for a token that is refused after a change | restore, which asks |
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
//! reported: access was not lost for any time that matters.
//!
//! **When the desktop itself changed.** Docking, another monitor or an
//! update may make the desktop refuse a token that nobody took back (how
//! often is spike L1, which needs a person's desktop). GNOME refuses one
//! when a monitor it shared is no longer there, which it knows by maker,
//! model and serial number, wherever it stands. So when the monitors in use
//! are others, or the desktop's versions differ from those of the last good
//! share ([`super::setup`]), the member gets [`TOKEN_LOST_AFTER_CHANGE`] to
//! approve again before anyone is told. The captures that fail meanwhile say
//! why, and the service doesn't count them. A share revoked with nothing
//! changed is reported at once, as before.
//!
//! An agent that starts anew, at each login, begins its ten minutes anew.
//! The service does not: it keeps count for the account over all its logins
//! (`ASKING_MAX_MS` in its `core.rs`), and after ten minutes in all the
//! captures that fail count, whatever the agent says of them. A member who
//! never stays logged in for ten minutes is so reported as
//! `capture_failing` (once enough captures failed in one login), not as
//! `wayland_token_lost`.
//!
//! **Only time in use counts** ([`crate::session::SessionFacts`]): nobody
//! can answer a dialog behind a lock screen or while the computer sleeps.
//!
//! **Never behind a lock.** GNOME ends every share when its lock screen
//! comes up. Asked for one then, even with a good token, the portal
//! forgets the approval and shows its dialog behind the lock (run on GNOME
//! 46, docs/LINUX.md §19). So nothing is asked for before the session is
//! seen to be in use, by a look made after the last share ended.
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

/// The same when the monitors, the portal or the desktop's shell are not
/// those of the last good share.
pub const TOKEN_LOST_AFTER_CHANGE: Duration = Duration::from_secs(10 * 60);

/// How long after the end of a share the session is looked at, to know
/// whether a lock ended it. GNOME ends the share as its lock screen begins
/// to come down, and says that it is up about a third of a second later; the
/// rest is for a busy computer. A look too early costs the approval.
pub const LOCK_SHOWS_AFTER: Duration = Duration::from_secs(2);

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

/// How long a monitor must have been in no stream before the desktop is
/// asked to share it: docks and screens that wake up come and go for a
/// moment.
pub const NEW_MONITOR_AFTER: Duration = Duration::from_secs(30);

/// The waits before the share is made again for the sake of one stream that
/// gives nothing, after each time that was done; the last one repeats. The
/// first time is at once: a stream that was closed comes back that way. A
/// stream that doesn't must not cost the other monitors much.
pub const MEND_AFTER: [Duration; 4] = [
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
    Duration::from_secs(30 * 60),
    Duration::from_secs(60 * 60),
];

/// A share whose streams have all worked for this long is a good one: the
/// waits of [`MEND_AFTER`] begin anew.
pub const MENDED_AFTER: Duration = Duration::from_secs(10 * 60);

/// Something that is tried at once, and then after longer and longer waits.
/// Its moments are how long the session has been in use so far
/// ([`crate::session::SessionFacts::time_in_use`]): a night behind the lock
/// is no part of a wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tries {
    waits: &'static [Duration],
    done: usize,
    last: Option<Duration>,
}

impl Tries {
    /// `waits`: before the second try, the third and so on; the last repeats.
    pub fn new(waits: &'static [Duration]) -> Tries {
        Tries {
            waits,
            done: 0,
            last: None,
        }
    }

    /// Whether it may be tried at `now`.
    pub fn due(&self, now: Duration) -> bool {
        let Some(last) = self.last else { return true };
        let wait = self.waits[(self.done - 1).min(self.waits.len() - 1)];
        now.saturating_sub(last) >= wait
    }

    /// It was tried, and that was over at `now`.
    pub fn tried(&mut self, now: Duration) {
        self.done += 1;
        self.last = Some(now);
    }

    /// It is no longer needed.
    pub fn start_over(&mut self) {
        self.done = 0;
        self.last = None;
    }
}

/// The first wait after the portal failed or wasn't there. At login the
/// agent can be up before the portal is.
pub const RETRY_FIRST: Duration = Duration::from_secs(5);
/// The longest wait between such tries.
pub const RETRY_MAX: Duration = Duration::from_secs(5 * 60);

/// A share that lasted at least this long ended for a reason of its own
/// (the person pressed Stop) and is restored at once.
pub const SHARE_SETTLED_AFTER: Duration = Duration::from_secs(30);

/// How long, in time in use, the portal must have had no screen cast before
/// that is what is wrong with this desktop, and not a login still under way:
/// longer than it takes to start. Enough captures to be reported can fail in
/// that time, so they say why ([`faro_platform::screen_cast::NO_WAY_TO_SHARE`])
/// and the service leaves them to this report, for longer than it takes to
/// be made (`NO_WAY_MAX_MS` in its `core.rs`): whoever lengthens this, or the
/// waits between tries, must look at that.
pub const NO_SCREEN_CAST_AFTER: Duration = Duration::from_secs(60);
/// And how often it must have been asked.
pub const NO_SCREEN_CAST_TRIES: u32 = 3;

/// Why the screen isn't shared.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PortalError {
    /// The session bus can't be reached.
    #[error("no session bus: {0}")]
    NoBus(String),
    /// Nothing owns the portal's name.
    #[error("no screen-cast portal: {0}")]
    NoPortal(String),
    /// The portal is there, and can't share a monitor: this desktop has no
    /// backend for it, or it was switched off.
    #[error("the desktop's portal has no screen cast: {0}")]
    NoScreenCast(String),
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
            PortalError::NoBus(_) | PortalError::NoPortal(_) | PortalError::NoScreenCast(_) => {
                Answer::Unavailable
            }
            PortalError::Declined => Answer::Declined,
            PortalError::Failed(_) => Answer::Failed,
        }
    }
}

/// What came of a try to share the screen.
#[derive(Clone, PartialEq, Eq)]
pub enum Answer {
    /// The person agreed, or the token was good. `token` is the restore
    /// token for next time, if the desktop will remember. The share is not
    /// open yet, and that can fail.
    Approved { token: Option<String> },
    /// The share is open.
    Shared,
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
            Answer::Approved { token } => f
                .debug_struct("Approved")
                .field("token", &token.is_some())
                .finish(),
            Answer::Shared => f.write_str("Shared"),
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
    /// `None`: go on with this share. `Some(d)`: try again after `d`.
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
    /// How long the desktop's dialog has waited in earlier tries, since the
    /// last answer.
    waited_before: Duration,
    /// `wayland_token_lost` was raised since the last answer.
    lost_reported: bool,
    /// The same, since a share was last open.
    lost: bool,
    /// A share has been open.
    shared: bool,
    /// Since when, in time in use, and how often in a row, the portal has
    /// had no screen cast. A share that opens and any other failure end it.
    no_screen_cast: Option<(Duration, u32)>,
    /// That was reported.
    unsupported_reported: bool,
}

/// How long the dialog may wait, with a token held, before the token counts
/// as lost ([`TOKEN_LOST_AFTER`], [`TOKEN_LOST_AFTER_CHANGE`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LostAfter {
    pub unchanged: Duration,
    pub changed: Duration,
}

impl Default for LostAfter {
    fn default() -> Self {
        LostAfter {
            unchanged: TOKEN_LOST_AFTER,
            changed: TOKEN_LOST_AFTER_CHANGE,
        }
    }
}

impl Default for Rules {
    fn default() -> Self {
        Rules {
            permission: PermissionState::NotDetermined,
            declines: 0,
            failures: 0,
            short_shares: 0,
            waited_before: Duration::ZERO,
            lost_reported: false,
            lost: false,
            shared: false,
            no_screen_cast: None,
            unsupported_reported: false,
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

    /// The try under way, made with a token, has had no answer for `waited`
    /// of time in use. `changed`: the desktop is not what it was at the last
    /// good share. The signal to send, once until there is an answer: a
    /// portal that restarts while its dialog shows begins no new wait.
    pub fn unanswered(
        &mut self,
        waited: Duration,
        changed: bool,
        after: LostAfter,
    ) -> Option<TamperSignal> {
        let in_all = self.waited_before.saturating_add(waited);
        let lost = waited >= after.unchanged && (!changed || in_all >= after.changed);
        if !lost || std::mem::replace(&mut self.lost_reported, true) {
            return None;
        }
        self.lost = true;
        Some(TamperSignal::WaylandTokenLost)
    }

    /// A share is open: whether to say that a lost one is back. After it was
    /// reported lost, and at the first share, since the agent before this one
    /// may have reported it (the service knows). The approval alone doesn't
    /// count: what comes after it can still fail.
    pub fn found_again(&mut self) -> Option<TamperSignal> {
        let first = !std::mem::replace(&mut self.shared, true);
        (std::mem::take(&mut self.lost) || first).then_some(TamperSignal::WaylandTokenLost)
    }

    /// A try ended, at `at` on the clock of time in use, because the portal
    /// has no screen cast (`missing`) or for any other reason. Whether to
    /// report this desktop as one that can't be captured: once.
    pub fn no_screen_cast(&mut self, missing: bool, at: Duration, after: Duration) -> bool {
        if !missing {
            self.no_screen_cast = None;
            return false;
        }
        let (since, tries) = self.no_screen_cast.get_or_insert((at, 0));
        *tries = tries.saturating_add(1);
        *tries >= NO_SCREEN_CAST_TRIES
            && at.saturating_sub(*since) >= after
            && !std::mem::replace(&mut self.unsupported_reported, true)
    }

    /// Whether the person still has time to answer before anyone is told
    /// ([`Self::unanswered`] with the same): captures that fail meanwhile say
    /// so ([`faro_platform::screen_cast::ASKING_AFTER_CHANGE`]).
    pub fn has_time(&self, waited: Duration, changed: bool, after: LostAfter) -> bool {
        changed && !self.lost_reported && self.waited_before.saturating_add(waited) < after.changed
    }

    /// A try made with a token ended without an answer from the person,
    /// after `waited` of time in use.
    pub fn gave_up(&mut self, waited: Duration) {
        self.waited_before = self.waited_before.saturating_add(waited);
    }

    /// Nothing that went wrong before counts any more: the session is in
    /// use again after a lock or a sleep, or a capture is due.
    pub fn start_over(&mut self) {
        self.failures = 0;
        self.short_shares = 0;
    }

    /// The person, or the token, has answered.
    fn settled(&mut self) {
        self.waited_before = Duration::ZERO;
        self.lost_reported = false;
    }

    /// The try ended with `answer`.
    pub fn answered(&mut self, answer: &Answer) -> Effects {
        match answer {
            Answer::Approved { token } => {
                self.settled();
                self.permission = PermissionState::Granted;
                self.declines = 0;
                Effects {
                    // Each restore makes a new token and uses up the old
                    // one; no new one means the desktop won't remember.
                    token: Some(token.clone()),
                    permission: self.permission,
                    retry_after: None,
                }
            }
            Answer::Shared => {
                self.failures = 0;
                // There was a screen cast: one that goes missing later is
                // counted from then on.
                self.no_screen_cast = None;
                Effects {
                    token: None,
                    permission: self.permission,
                    retry_after: None,
                }
            }
            Answer::Declined => {
                self.settled();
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

    #[test]
    fn a_portal_without_a_screen_cast_is_reported_once_it_lasts() {
        let after = NO_SCREEN_CAST_AFTER;
        let s = Duration::from_secs;
        // The tries as they are spaced: 5, 10, 20 and 40 seconds apart.
        let mut rules = Rules::new();
        let told: Vec<bool> = [0, 5, 15, 35, 75, 155]
            .map(|at| rules.no_screen_cast(true, s(at), after))
            .to_vec();
        assert_eq!(told, [false, false, false, false, true, false]);
        // A portal that was still starting, or that fails in another way.
        let mut rules = Rules::new();
        assert!(!rules.no_screen_cast(true, s(0), after));
        assert!(!rules.no_screen_cast(true, s(50), after));
        assert!(!rules.no_screen_cast(false, s(70), after));
        assert!(!rules.no_screen_cast(true, s(80), after));
        assert!(!rules.no_screen_cast(true, s(139), after));
        assert!(rules.no_screen_cast(true, s(140), after));
        // A share that worked in between, for however long.
        let mut rules = Rules::new();
        assert!(!rules.no_screen_cast(true, s(0), after));
        assert!(!rules.no_screen_cast(true, s(5), after));
        rules.answered(&approved(None));
        rules.answered(&Answer::Shared);
        assert!(!rules.no_screen_cast(true, s(9000), after));
        assert!(!rules.no_screen_cast(true, s(9005), after));
        assert!(!rules.no_screen_cast(true, s(9015), after));
        assert!(rules.no_screen_cast(true, s(9060), after));
        // Two tries far apart are no proof.
        let mut rules = Rules::new();
        assert!(!rules.no_screen_cast(true, s(0), after));
        assert!(!rules.no_screen_cast(true, s(900), after));
        assert!(rules.no_screen_cast(true, s(901), after));
    }

    #[test]
    fn a_try_that_came_to_nothing_is_made_again_later_and_later() {
        let start = Duration::from_secs(5);
        let mut asks = Tries::new(&ASK_AGAIN_AFTER);
        assert!(asks.due(start), "the first at once");
        let mut now = start;
        for wait in ASK_AGAIN_AFTER.into_iter().chain([ASK_AGAIN_AFTER[3]; 2]) {
            asks.tried(now);
            assert!(!asks.due(now + wait - Duration::from_secs(1)), "{wait:?}");
            now += wait;
            assert!(asks.due(now), "{wait:?}");
        }
        asks.tried(now);
        asks.start_over();
        assert!(asks.due(now));
    }

    fn approved(token: Option<&str>) -> Answer {
        Answer::Approved {
            token: token.map(str::to_owned),
        }
    }

    #[test]
    fn a_share_is_granted_and_its_new_token_kept() {
        let mut r = Rules::new();
        assert_eq!(r.permission(), PermissionState::NotDetermined);
        let e = r.answered(&approved(Some("t2")));
        assert_eq!(e.token, Some(Some("t2".into())));
        assert_eq!(e.permission, PermissionState::Granted);
        assert_eq!(e.retry_after, None);
        assert_eq!(r.answered(&Answer::Shared).token, None, "it stays");
        // The desktop won't remember: the old token is not kept either.
        let e = r.answered(&approved(None));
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
        r.answered(&approved(Some("t")));
        assert_eq!(r.permission(), PermissionState::Granted);
        assert_eq!(
            r.answered(&Answer::Declined).retry_after,
            Some(ASK_AGAIN_AFTER[0])
        );
    }

    #[test]
    fn a_failure_keeps_the_token_and_the_permission() {
        let mut r = Rules::new();
        r.answered(&approved(Some("t")));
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
        r.answered(&approved(None));
        assert_eq!(r.answered(&Answer::Failed).retry_after, Some(RETRY_MAX));
        r.answered(&Answer::Shared);
        assert_eq!(r.answered(&Answer::Failed).retry_after, Some(RETRY_FIRST));
        // So does the end of a lock.
        r.answered(&Answer::Failed);
        r.start_over();
        assert_eq!(r.answered(&Answer::Failed).retry_after, Some(RETRY_FIRST));
    }

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn a_lost_token_is_reported_once_until_there_is_an_answer() {
        let after = LostAfter::default();
        let lost = Some(TamperSignal::WaylandTokenLost);
        let mut r = Rules::new();
        assert_eq!(r.unanswered(9 * S, false, after), None);
        assert_eq!(r.unanswered(10 * S, false, after), lost);
        assert_eq!(r.unanswered(11 * S, false, after), None);
        // The portal went away with its dialog, and shows it again.
        r.gave_up(20 * S);
        r.answered(&Answer::Failed);
        assert_eq!(r.unanswered(30 * S, false, after), None);
        r.answered(&Answer::Declined);
        assert_eq!(r.unanswered(10 * S, false, after), lost);
    }

    #[test]
    fn after_a_change_of_the_desktop_s_a_lost_token_has_ten_minutes() {
        let after = LostAfter::default();
        let lost = Some(TamperSignal::WaylandTokenLost);
        let mut r = Rules::new();
        assert!(!r.has_time(S, false, after), "nothing changed");
        assert_eq!(r.unanswered(599 * S, true, after), None);
        assert!(r.has_time(599 * S, true, after));
        assert!(!r.has_time(600 * S, true, after));
        assert_eq!(r.unanswered(600 * S, true, after), lost);
        assert!(!r.has_time(S, true, after), "they were told");
        assert_eq!(r.unanswered(700 * S, true, after), None);
        // The waits of tries that nobody answered add up; but a restore
        // that is only slow is never a lost token.
        let mut r = Rules::new();
        r.gave_up(400 * S);
        r.gave_up(400 * S);
        assert_eq!(r.unanswered(S, true, after), None);
        assert_eq!(r.unanswered(10 * S, true, after), lost);
        // An answer starts the count over.
        let mut r = Rules::new();
        r.gave_up(599 * S);
        r.answered(&approved(Some("t")));
        assert_eq!(r.unanswered(10 * S, true, after), None);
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
        assert!(!format!("{:?}", approved(Some("secret"))).contains("secret"));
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
