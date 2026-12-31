//! Which of several upstream resolvers a [`FramedSession`] asks, when the
//! caller chose [`Failover::InOrder`].
//!
//! The rule, for a list whose first resolver is the one to rely on and whose
//! last may be a stranger's:
//!
//! 1. A lookup goes to the first resolver in the list that isn't passed over.
//!    One is passed over once it left a lookup unanswered, until it answers one
//!    properly. Those before the one that is asked get a copy: of every lookup
//!    until they left a second one unanswered, sent after the first was given
//!    up, so for the first seconds; then of one every [`RETRY_MS`]; and of every
//!    one if the one that is asked isn't known to be well, having answered
//!    nothing properly in the last minute ([`FORGET_MS`]).
//! 2. If all are passed over, every one of them gets every lookup. The first
//!    proper answer ends that.
//! 3. A proper answer is an address, or "no such name". It puts its resolver
//!    back in its place, and goes to the client, whether it came to the lookup
//!    or to a copy. "No such name" is held back for [`PATIENCE_MS`] while an
//!    earlier resolver has the same lookup and may know better: one that left
//!    only one unanswered, or any if the one that says so wasn't known to be
//!    well.
//! 4. An error (`SERVFAIL`, `REFUSED`, or any other code but "no such name")
//!    isn't the client's answer yet. The lookup goes on as rules 1 and 2 say
//!    for a new one, among the resolvers that haven't had it, so also to those
//!    that are passed over once no other is left. It goes on too if the next
//!    says nothing for [`PATIENCE_MS`] after another's error. The client gets
//!    the error once every one has had the lookup and either failed it too or
//!    had its time: [`PATIENCE_MS`], but
//!    [`UDP_TIMEOUT_MS`](crate::session::UDP_TIMEOUT_MS) for one that is likely
//!    to be there (`InOrder::is_likely_there`), since a name that nobody looked
//!    up lately can take a second.
//! 5. A circle ends. A resolver that leads back here makes each lookup come
//!    again, as a new one, while it is still in flight. So a question isn't
//!    asked of a resolver any more, not even in a copy, when [`MAX_ALIKE`] are in
//!    flight there and it isn't the first in the list; when
//!    [`ALIKE_AND_FAILED`] are and one more has just failed; when
//!    [`MAX_FAILED`] have failed there one after another; and when
//!    [`MAX_PENDING`](crate::session::MAX_PENDING) lookups are in flight in all
//!    and this question is among them. That lasts until none like it is in
//!    flight there (nor one whose client was answered meanwhile) and
//!    [`SHUT_MS`] have passed, or until it answers that question properly. With
//!    nobody else to ask the client gets `SERVFAIL`, and that goes back the way
//!    the lookups came. (A name that simply fails, and is asked again and again,
//!    is treated the same: it isn't asked for some seconds now and then.)
//!
//! This is the order alone, without sockets or messages.
//!
//! [`FramedSession`]: crate::session::FramedSession

use std::cmp::Reverse;

/// How a [`FramedSession`](crate::session::FramedSession) goes from one
/// upstream resolver to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Failover {
    /// For resolvers that are as good as each other: one that leaves a lookup
    /// unanswered is left for the next, which is asked from then on until it
    /// does so itself. An error is an answer like any other.
    #[default]
    Stay,
    /// The first is the best, and is gone back to; see the
    /// [module](crate::failover).
    InOrder,
}

/// How often a resolver that is passed over is asked again, if anything is
/// looked up. Often, since it may be there all the while: a name whose own
/// servers are down goes unanswered at any resolver.
pub const RETRY_MS: i64 = 1_000;
/// How long an answer that isn't good enough is kept from the client for one
/// from another resolver.
pub const PATIENCE_MS: i64 = 500;
/// How long the silence of a resolver behind the one that answers is held
/// against it. It gets no copies while the other answers, so nothing else would
/// end that. And how long after its last proper answer one that is passed over
/// still counts as likely to be there.
pub const FORGET_MS: i64 = 60_000;
/// This many lookups with one question at a resolver behind the first are a
/// circle.
pub const MAX_ALIKE: usize = 32;
/// So are this many at any resolver that failed one: its own limit may be
/// lower.
pub const ALIKE_AND_FAILED: usize = 8;
/// So is one question that a resolver failed so often, with no longer than
/// [`SHUT_MS`] in between and no proper answer, however few were in flight at a
/// time.
pub const MAX_FAILED: usize = 16;
/// How long at least a question that went in a circle isn't asked there. A
/// resolver on the way asks again itself after an error, each time for as long as
/// another lets it wait, which begins the circle anew if it is open by then.
pub const SHUT_MS: i64 = 15_000;

/// How one resolver stands.
#[derive(Debug, Clone, Copy, Default)]
struct Standing {
    /// Lookups left unanswered in a row, each sent after the one before was
    /// given up. (Several sent at once count as one.) Two are as good as more.
    missed: u8,
    /// The count of lookups sent when the last of them was given up.
    missed_at: u64,
    missed_ms: i64,
    /// Which of all proper answers its last was; 0 for none.
    good_at: u64,
    good_ms: i64,
}

/// The state of [`Failover::InOrder`]. Resolvers are told by their place in
/// the list.
#[derive(Debug, Default)]
pub(crate) struct InOrder {
    all: Vec<Standing>,
    retried_ms: Option<i64>,
    /// Proper answers.
    goods: u64,
}

/// A clock that jumped back counts as time passing.
fn within(since_ms: i64, now_ms: i64, limit: i64) -> bool {
    now_ms.saturating_sub(since_ms).unsigned_abs() <= limit.unsigned_abs()
}

impl InOrder {
    /// A new list of so many.
    pub fn reset(&mut self, len: usize) {
        *self = InOrder {
            all: vec![Standing::default(); len],
            ..InOrder::default()
        };
    }

    /// Whom to ask, of those for which `open` holds: the first that isn't
    /// passed over. If all are, each gets the lookup ([`Self::copies`]), and
    /// this is the one that answered last, else the first.
    pub fn first(&self, open: impl Fn(usize) -> bool) -> Option<usize> {
        let open = || (0..self.all.len()).filter(|i| open(*i));
        let fine = open().find(|i| !self.is_passed_over(*i));
        fine.or_else(|| open().min_by_key(|i| Reverse(self.all[*i].good_at)))
    }

    /// Whether it can be relied on: it isn't passed over, and has answered
    /// properly in the last minute.
    pub fn is_well(&self, at: usize, now_ms: i64) -> bool {
        self.all
            .get(at)
            .is_some_and(|s| s.missed == 0 && s.good_at > 0 && within(s.good_ms, now_ms, FORGET_MS))
    }

    pub fn is_passed_over(&self, at: usize) -> bool {
        self.all.get(at).is_some_and(|s| s.missed > 0)
    }

    /// Whether it has a proper answer soon, if it is asked at all: it is passed
    /// over for one name at most.
    pub fn may_be_back(&self, at: usize) -> bool {
        self.all.get(at).is_some_and(|s| s.missed < 2)
    }

    /// Whether to give it all the time there is: it isn't passed over and has
    /// answered properly before (or nobody has yet), or it did in the last
    /// minute.
    pub fn is_likely_there(&self, at: usize, now_ms: i64) -> bool {
        self.all.get(at).is_some_and(|s| {
            s.missed == 0 && (s.good_at > 0 || self.goods == 0)
                || s.good_at > 0 && within(s.good_ms, now_ms, FORGET_MS)
        })
    }

    /// Those, of the ones for which `open` holds, that get a copy of the lookup
    /// that goes to `at`.
    pub fn copies(&mut self, at: usize, open: impl Fn(usize) -> bool, now_ms: i64) -> Vec<usize> {
        let due = self
            .retried_ms
            .is_none_or(|t| !within(t, now_ms, RETRY_MS - 1));
        let (nobody_is, is_well) = (self.is_passed_over(at), self.is_well(at, now_ms));
        let (mut copies, mut retried) = (Vec::new(), false);
        for (i, s) in self.all.iter().enumerate() {
            if i == at || s.missed == 0 || !open(i) {
                continue;
            }
            if nobody_is || i < at && (!is_well || s.missed == 1 || due) {
                copies.push(i);
                retried |= i < at;
            }
        }
        if due && retried {
            self.retried_ms = Some(now_ms);
        }
        copies
    }

    /// A proper answer.
    pub fn good(&mut self, at: usize, now_ms: i64) {
        self.goods += 1;
        for (i, s) in self.all.iter_mut().enumerate().skip(at) {
            if i == at {
                (s.missed, s.good_at, s.good_ms) = (0, self.goods, now_ms);
            } else if !within(s.missed_ms, now_ms, FORGET_MS) {
                s.missed = 0;
            }
        }
    }

    /// An error for an answer. It doesn't put back one that is passed over, and
    /// ends the doubt about it.
    pub fn bad(&mut self, at: usize) {
        if let Some(s) = self.all.get_mut(at) {
            if s.missed > 0 {
                s.missed = 2;
            }
        }
    }

    /// The lookup that was the `number`th sent was left unanswered; `sent` have
    /// been by now.
    pub fn miss(&mut self, at: usize, number: u64, sent: u64, now_ms: i64) {
        let Some(s) = self.all.get_mut(at) else {
            return;
        };
        if s.missed > 0 && number <= s.missed_at {
            return;
        }
        s.missed = (s.missed + 1).min(2);
        s.missed_at = sent;
        s.missed_ms = now_ms;
    }
}
