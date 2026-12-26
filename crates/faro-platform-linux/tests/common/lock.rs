//! A session that can be locked, for the tests of what the backends say
//! behind a lock.

use std::time::Duration;

use faro_platform::LockBelief;
use faro_platform_linux::session::{Desktop, LogindSessionState, Options, SessionFacts};

use super::dbus::{wait_until, Bus};
use super::login1::{FakeLogind, Session};

/// A session that a test locks and unlocks, as the agent sees it: the real
/// reader of a stand-in logind's hint, on a desktop that isn't asked.
pub struct Lock {
    rt: tokio::runtime::Runtime,
    system: Bus,
    logind: FakeLogind,
    /// What the service says of the lock.
    belief: LockBelief,
    state: LogindSessionState,
}

impl Lock {
    pub fn start() -> Option<Lock> {
        let system = Bus::start()?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a runtime");
        let logind = rt.block_on(async {
            let l = FakeLogind::start(&system.address).await;
            l.already(Session::new("c1", 1000, "member", "x11"));
            l
        });
        let state = LogindSessionState::start("c1", options(&system)).expect("a session");
        let belief = LockBelief::default();
        state.facts().believed_as(belief.clone());
        Some(Lock {
            rt,
            system,
            logind,
            belief,
            state,
        })
    }

    /// How session `c1` is read, for a backend that does so itself.
    pub fn options(&self) -> Options {
        options(&self.system)
    }

    /// The service says that it doesn't believe the lock.
    pub fn is_not_believed(&self) {
        self.belief.service_said(false);
    }

    pub fn facts(&self) -> SessionFacts {
        self.state.facts()
    }

    /// Lock or unlock, and wait until the agent's side knows.
    pub fn set(&self, locked: bool) {
        let hint = [("LockedHint", locked.into())];
        self.rt.block_on(self.logind.change("c1", &hint));
        wait_until("the lock is known", || self.facts().locked() == locked);
    }
}

fn options(system: &Bus) -> Options {
    Options {
        system_address: Some(system.address.clone()),
        session_address: Some(system.address.clone()),
        poll: Duration::from_millis(20),
        ..Options::new(Desktop::Unknown)
    }
}
