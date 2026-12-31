//! Which of several upstream resolvers a [`FramedSession`] asks, when the
//! caller chose [`Failover::InOrder`].
//!
//! The rule, for a list whose first resolver is the one to rely on and whose
//! last may be a stranger's:
//!
//! 1. A lookup goes to the first resolver in the list that isn't passed over.
//!    One is passed over once it left a lookup unanswered. If all are, nobody
//!    is known to be well: it goes to the one that left the fewest unanswered,
//!    of those with as many to the one that answered last, and the others are
//!    asked too (2). So where the first is dead, a name that the one in its
//!    place doesn't answer either sends nobody back to the dead one.
//! 2. Whether one that is passed over is back is seen by copies of lookups that
//!    go to a later one in its place: of every lookup until it left a second
//!    one unanswered, sent after the first was given up, so for the first
//!    seconds; then of one every [`RETRY_MS`]; and of every one while the
//!    later one's last answer was an error. A proper answer (also "no such
//!    name") puts it back in its place, and goes to the client if the later one
//!    hasn't answered yet. Where all are passed over, the ones behind the one
//!    that is asked get a copy of one lookup every [`RETRY_MS`] as well.
//! 3. An error (`SERVFAIL`, `REFUSED`, or any other code but "no such name")
//!    isn't the client's answer yet: the same lookup is asked of the next
//!    resolver in the list that hasn't had it. One that left two unanswered
//!    is waited for only if it has a copy of this very lookup. The client gets
//!    the error if nobody has anything better.
//! 4. "No such name" from a later one isn't believed in those first seconds
//!    either, nor when it answers the copy of a lookup that an earlier one has:
//!    that one may know the name, and is waited for.
//!    (An error or a "no such name" is held back like this for
//!    [`PATIENCE_MS`]. Then the client gets it, and if it was a resolver that is
//!    passed over that let it wait, that is the second one it left unanswered,
//!    so that no other lookup waits for it.)
//! 5. A circle ends. A resolver that leads back here makes each lookup come
//!    again, as a new one, while it is still in flight. So a question isn't
//!    asked of a resolver any more, not even in a copy, until none like it is
//!    in flight there (nor one whose client was answered meanwhile), when [`MAX_ALIKE`] are and it isn't the first in the list; when
//!    [`ALIKE_AND_FAILED`] are and one more has just failed; and when
//!    [`MAX_PENDING`](crate::session::MAX_PENDING) lookups are in flight in
//!    all and this question is among them. With nobody else to ask the client
//!    gets `SERVFAIL`, and that goes back the way the lookups came. (Two resolvers
//!    that both lead back here, one of which refuses when a few wait and also
//!    asks again itself, can keep a failing name going round for a minute and
//!    more, some 500 times a second. Other names are answered all the while.)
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
/// end that.
pub const FORGET_MS: i64 = 60_000;
/// This many lookups with one question at a resolver behind the first are a
/// circle.
pub const MAX_ALIKE: usize = 32;
/// So are this many at any resolver that failed one: its own limit may be
/// lower.
pub const ALIKE_AND_FAILED: usize = 8;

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
}

/// The state of [`Failover::InOrder`]. Resolvers are told by their place in
/// the list.
#[derive(Debug, Default)]
pub(crate) struct InOrder {
    all: Vec<Standing>,
    retried_ms: Option<i64>,
    /// Proper answers.
    goods: u64,
    /// The last answer from one in another's place was an error.
    failing: bool,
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
    /// passed over, else the one that is the likeliest to be there.
    pub fn first(&self, open: impl Fn(usize) -> bool) -> Option<usize> {
        let open: Vec<usize> = (0..self.all.len()).filter(|i| open(*i)).collect();
        let fine = open.iter().copied().find(|i| self.all[*i].missed == 0);
        // (With nothing else to tell them apart they take turns.)
        let doubt = |i: &usize| {
            let s = &self.all[*i];
            (s.missed, Reverse(s.good_at), s.missed_at)
        };
        fine.or_else(|| open.into_iter().min_by_key(doubt))
    }

    /// Whom to ask after another one's error.
    pub fn after_error(
        &self,
        open: impl Fn(usize) -> bool,
        being_asked: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        (0..self.all.len()).find(|i| open(*i) && (self.all[*i].missed < 2 || being_asked(*i)))
    }

    /// The first before `at` of which it is open whether it is back.
    pub fn in_doubt(&self, at: usize, open: impl Fn(usize) -> bool) -> Option<usize> {
        (0..at.min(self.all.len())).find(|i| self.all[*i].missed == 1 && open(*i))
    }

    pub fn is_passed_over(&self, at: usize) -> bool {
        self.all.get(at).is_some_and(|s| s.missed > 0)
    }

    /// Those that get a copy of the lookup that goes to `at`: of those before
    /// it, and, if it is passed over itself, of those behind it.
    pub fn retry(&mut self, at: usize, now_ms: i64) -> Vec<usize> {
        // A clock that jumped back counts as time passing.
        let due = self
            .retried_ms
            .is_none_or(|t| now_ms.saturating_sub(t).unsigned_abs() >= RETRY_MS.unsigned_abs());
        let in_doubt = self.is_passed_over(at);
        let copies: Vec<usize> = (0..self.all.len())
            .filter(|i| match self.all[*i].missed {
                0 => false,
                // (No more than that: one of them may lead back here.)
                _ if *i >= at => *i > at && in_doubt && due,
                1 => true,
                _ => due || self.failing,
            })
            .collect();
        if due && !copies.is_empty() {
            self.retried_ms = Some(now_ms);
        }
        copies
    }

    fn in_anothers_place(&self, at: usize) -> bool {
        self.all.iter().take(at).any(|s| s.missed > 0)
    }

    /// A proper answer.
    pub fn good(&mut self, at: usize, now_ms: i64) {
        self.goods += 1;
        if let Some(s) = self.all.get_mut(at) {
            s.good_at = self.goods;
        }
        for (i, s) in self.all.iter_mut().enumerate().skip(at) {
            let ago = now_ms.saturating_sub(s.missed_ms).unsigned_abs();
            if i == at || ago > FORGET_MS.unsigned_abs() {
                s.missed = 0;
            }
        }
        self.failing = false;
    }

    /// An error for an answer. It doesn't put back one that is passed over, and
    /// ends the doubt about it.
    pub fn bad(&mut self, at: usize) {
        if let Some(s) = self.all.get_mut(at) {
            if s.missed > 0 {
                s.missed = 2;
            }
        }
        self.failing |= self.in_anothers_place(at);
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
