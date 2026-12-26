//! A session that can be locked, for the tests of what the backends say
//! behind a lock.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use faro_platform::ScreenCapture as _;
use faro_platform_linux::session::{
    AskedCapture, Clocks, Desktop, LogindSessionState, Options, SessionFacts,
};
use faro_platform_linux::unavailable::NoCapture;

use super::dbus::{wait_until, Bus};
use super::login1::{FakeLogind, Session};

/// A session that a test locks and unlocks, as the agent sees it: the real
/// reader of a stand-in logind's hint, on a desktop that isn't asked.
pub struct Lock {
    rt: tokio::runtime::Runtime,
    system: Bus,
    logind: FakeLogind,
    /// How far the session's clock is ahead of the real one, in ms.
    ahead: Arc<AtomicU64>,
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
        let ahead = Arc::new(AtomicU64::new(0));
        let options = options(&system, &ahead);
        let state = LogindSessionState::start("c1", options).expect("a session");
        Some(Lock {
            rt,
            system,
            logind,
            ahead,
            state,
        })
    }

    /// How session `c1` is read, for a backend that does so itself.
    pub fn options(&self) -> Options {
        options(&self.system, &self.ahead)
    }

    /// Time goes by for the session.
    pub fn pass(&self, d: Duration) {
        self.ahead.fetch_add(d.as_millis() as u64, Relaxed);
    }

    /// The service asks for pictures behind the lock, for longer than those
    /// can come that crossed the news of it.
    pub fn is_not_believed(&self) {
        self.ask_for_a_picture();
        self.pass(Duration::from_secs(10));
        self.ask_for_a_picture();
    }

    /// As the agent's capture sees it.
    pub fn ask_for_a_picture(&self) {
        let none = NoCapture::new("not in this test");
        let mut capture = AskedCapture::new(none, self.facts());
        assert!(capture.capture_all_displays().is_err());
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

fn options(system: &Bus, ahead: &Arc<AtomicU64>) -> Options {
    let (ahead, start) = (ahead.clone(), Instant::now());
    Options {
        system_address: Some(system.address.clone()),
        session_address: Some(system.address.clone()),
        poll: Duration::from_millis(20),
        clock: Arc::new(move || {
            let ms = start.elapsed().as_millis() as u64 + ahead.load(Relaxed);
            Clocks {
                boottime_ms: ms,
                monotonic_ms: ms,
            }
        }),
        ..Options::new(Desktop::Unknown)
    }
}
