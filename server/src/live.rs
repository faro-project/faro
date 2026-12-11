//! Live hints: telling open clients, at once, that something they read has
//! changed, so they fetch it again (`GET /v1/live`, `GET
//! /v1/devices/self/live`, [`crate::api::live`]).
//!
//! A hint carries **no content**: which member's feed changed, or that a
//! device's member saved a new block list or recipient list. The client
//! then makes the request it would have made on its next poll, with the
//! same checks. A lost hint costs only time: clients still poll (the web
//! app every 2 minutes, devices on their heartbeat), and fetch everything
//! again when they reconnect.
//!
//! Hints are published **after** the transaction that made the change
//! commits, so a client never fetches before the change is there. They go
//! over one in-process broadcast channel; each connection keeps the ones it
//! may see. An instance runs as one process, so that reaches every
//! connection.

use faro_proto::UserId;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast;

/// Live connections open at once: half the listener's default total
/// (`ConnLimits::max_connections`), so requests always have room. A client
/// refused one keeps polling.
pub const MAX_OPEN: usize = 2048;

/// Hints held for a slow connection before it misses some (it is then told
/// to fetch everything again).
const CHANNEL_CAPACITY: usize = 1024;

/// What changed. Every variant names the member whose data it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hint {
    /// An event, report or alert entered `member`'s feed.
    Feed { member: UserId },
    /// `member` saved a new block list: their devices fetch it.
    BlockList { member: UserId },
    /// `member`'s recipient list changed: their devices fetch it.
    Manifest { member: UserId },
    /// Who `user` supports changed (an ally link approved or ended), so
    /// which feeds their connection may hear about changed.
    Links { user: UserId },
    /// Something arrived for `user` to read or answer: a reach out to them,
    /// or an answer to theirs.
    Inbox { user: UserId },
}

/// The hint bus and the count of open live connections.
#[derive(Debug, Clone)]
pub struct Live {
    tx: broadcast::Sender<Hint>,
    open: Arc<AtomicUsize>,
    max_open: usize,
}

/// One open live connection, counted until dropped.
#[derive(Debug)]
pub struct Slot {
    open: Arc<AtomicUsize>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.open.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Live {
    /// At most `max_open` live connections at once: they are long-lived,
    /// and the listener's connection cap must leave room for requests.
    pub fn new(max_open: usize) -> Live {
        let (tx, _) = broadcast::channel(CHANNEL_CAPACITY);
        Live {
            tx,
            open: Arc::new(AtomicUsize::new(0)),
            max_open,
        }
    }

    /// Tell every open connection that may see it. Never blocks or fails:
    /// with nobody listening, it is dropped.
    pub fn publish(&self, hint: Hint) {
        let _ = self.tx.send(hint);
    }

    /// [`Hint::Feed`] for `member`.
    pub fn feed(&self, member: &UserId) {
        self.publish(Hint::Feed {
            member: member.clone(),
        });
    }

    /// [`Hint::Inbox`] for each of `users`.
    pub fn inbox<'a>(&self, users: impl IntoIterator<Item = &'a UserId>) {
        for user in users {
            self.publish(Hint::Inbox { user: user.clone() });
        }
    }

    /// [`Hint::Links`] for each of `users`.
    pub fn links<'a>(&self, users: impl IntoIterator<Item = &'a UserId>) {
        for user in users {
            self.publish(Hint::Links { user: user.clone() });
        }
    }

    /// Hints from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<Hint> {
        self.tx.subscribe()
    }

    /// A slot for one more connection, or `None` when [`Live::new`]'s
    /// limit is reached.
    pub fn try_open(&self) -> Option<Slot> {
        let mut n = self.open.load(Ordering::Acquire);
        loop {
            if n >= self.max_open {
                return None;
            }
            match self
                .open
                .compare_exchange(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Some(Slot {
                        open: self.open.clone(),
                    })
                }
                Err(now) => n = now,
            }
        }
    }

    /// Live connections open now.
    pub fn open(&self) -> usize {
        self.open.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(s: &str) -> UserId {
        UserId::new(s)
    }

    #[tokio::test]
    async fn subscribers_get_what_is_published_after_they_subscribe() {
        let live = Live::new(8);
        live.publish(Hint::Feed {
            member: user("usr_early"),
        });
        let mut rx = live.subscribe();
        let h = Hint::BlockList {
            member: user("usr_m"),
        };
        live.publish(h.clone());
        assert_eq!(rx.recv().await.unwrap(), h);
    }

    #[test]
    fn slots_are_capped_and_given_back() {
        let live = Live::new(2);
        let a = live.try_open().unwrap();
        let _b = live.try_open().unwrap();
        assert!(live.try_open().is_none());
        assert_eq!(live.open(), 2);
        drop(a);
        assert_eq!(live.open(), 1);
        assert!(live.try_open().is_some());
    }
}
