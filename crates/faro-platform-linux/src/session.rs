//! The agent's session state (LINUX.md §7.3, task T10): idle, locked and
//! sleep, for `faro_platform::SessionState`.
//!
//! * **Locked:** logind's `LockedHint` for the agent's own session
//!   (`XDG_SESSION_ID`, which the service set). GNOME and KDE set it.
//! * **Idle:** Mutter's `org.gnome.Mutter.IdleMonitor` on GNOME (the
//!   session bus); elsewhere logind's `IdleHint` and
//!   `IdleSinceHintMonotonic`, where the desktop sets them. On X11 the
//!   server's own idle time is read instead ([`crate::x11::session`]).
//! * **Sleep:** `CLOCK_BOOTTIME` minus `CLOCK_MONOTONIC` is the time spent
//!   suspended, which is what `faro_platform::session::SessionSnapshot::
//!   slept` wants; the shared `SessionWatch` turns it into sleep and wake.
//! * **Display off:** not known yet on any desktop (spike L8), so never
//!   reported; the core's bounds on capture apply as for an unknown state.
//!
//! The values are read every [`POLL`] on a thread of its own, so the trait's
//! calls only read the last values and never wait on a bus. Spike L8 (not
//! run): that GNOME and KDE keep `LockedHint` in step with the lock screen,
//! and that Mutter's idle monitor answers a process the service started.

use std::time::Duration;

/// How often the buses are read.
pub const POLL: Duration = Duration::from_secs(2);

/// Time spent suspended since boot, from the two clocks (ms).
pub fn slept(boottime_ms: u64, monotonic_ms: u64) -> Duration {
    Duration::from_millis(boottime_ms.saturating_sub(monotonic_ms))
}

/// The last values read, and when (`CLOCK_MONOTONIC`, ms).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Observed {
    pub locked: bool,
    /// logind's `IdleHint`.
    pub idle_hint: bool,
    /// logind's `IdleSinceHintMonotonic`, in µs; 0 when unset.
    pub idle_since_us: u64,
    /// Mutter's idle time in ms, when it answered.
    pub mutter_idle_ms: Option<u64>,
    /// When the values were read.
    pub read_at_ms: u64,
}

impl Observed {
    /// Seconds without input at `now_ms` (`CLOCK_MONOTONIC`). Mutter's
    /// count, grown by the time since it was read, wins; else logind's
    /// hint; else 0 (never idle: capture isn't skipped on a guess).
    pub fn idle_secs(&self, now_ms: u64) -> u64 {
        if let Some(ms) = self.mutter_idle_ms {
            return ms.saturating_add(now_ms.saturating_sub(self.read_at_ms)) / 1000;
        }
        if self.idle_hint && self.idle_since_us > 0 {
            return now_ms.saturating_sub(self.idle_since_us / 1000) / 1000;
        }
        0
    }
}

#[cfg(target_os = "linux")]
pub(crate) use imp::now_slept as slept_now;
#[cfg(target_os = "linux")]
pub use imp::LogindSessionState;

#[cfg(target_os = "linux")]
mod imp {
    use super::{slept, Observed, POLL};
    use crate::boot_clock::{boottime_ms, monotonic_ms};
    use faro_platform::session::{SessionSnapshot, SessionWatch};
    use faro_platform::{SessionChange, SessionState};
    use std::sync::{Arc, Mutex};

    /// `faro_platform::SessionState` from logind (and Mutter on GNOME).
    pub struct LogindSessionState {
        last: Arc<Mutex<Observed>>,
        watch: SessionWatch,
    }

    impl LogindSessionState {
        /// Watch logind session `session_id` (`XDG_SESSION_ID`); ask
        /// Mutter for idle time when `gnome`. `None` when the id isn't a
        /// logind session id or the thread can't start.
        pub fn start(session_id: &str, gnome: bool) -> Option<Self> {
            if !crate::logind::valid_session_id(session_id) {
                return None;
            }
            let last = Arc::new(Mutex::new(Observed::default()));
            let shared = last.clone();
            let id = session_id.to_owned();
            std::thread::Builder::new()
                .name("faro-session-state".into())
                .spawn(move || {
                    let rt = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt,
                        Err(e) => {
                            tracing::warn!(error = %e, "cannot watch the session's state");
                            return;
                        }
                    };
                    rt.block_on(poll_forever(id, gnome, shared));
                })
                .ok()?;
            let baseline = SessionSnapshot {
                locked: false,
                display_asleep: false,
                slept: now_slept(),
            };
            Some(LogindSessionState {
                last,
                watch: SessionWatch::new(baseline),
            })
        }

        fn observed(&self) -> Observed {
            *self.last.lock().unwrap_or_else(|e| e.into_inner())
        }
    }

    /// Time spent suspended since boot, read now.
    pub(crate) fn now_slept() -> std::time::Duration {
        match (boottime_ms(), monotonic_ms()) {
            (Some(b), Some(m)) => slept(b, m),
            _ => std::time::Duration::ZERO,
        }
    }

    #[zbus::proxy(
        interface = "org.freedesktop.login1.Manager",
        default_service = "org.freedesktop.login1",
        default_path = "/org/freedesktop/login1",
        gen_blocking = false
    )]
    trait Manager {
        fn get_session(&self, id: &str) -> zbus::Result<zbus::zvariant::OwnedObjectPath>;
    }

    #[zbus::proxy(
        interface = "org.freedesktop.login1.Session",
        default_service = "org.freedesktop.login1",
        gen_blocking = false
    )]
    trait Session {
        #[zbus(property)]
        fn locked_hint(&self) -> zbus::Result<bool>;
        #[zbus(property)]
        fn idle_hint(&self) -> zbus::Result<bool>;
        #[zbus(property)]
        fn idle_since_hint_monotonic(&self) -> zbus::Result<u64>;
    }

    #[zbus::proxy(
        interface = "org.gnome.Mutter.IdleMonitor",
        default_service = "org.gnome.Mutter.IdleMonitor",
        default_path = "/org/gnome/Mutter/IdleMonitor/Core",
        gen_blocking = false
    )]
    trait IdleMonitor {
        fn get_idletime(&self) -> zbus::Result<u64>;
    }

    async fn poll_forever(id: String, gnome: bool, shared: Arc<Mutex<Observed>>) {
        let mut warned = false;
        loop {
            match read_once(&id, gnome).await {
                Ok(o) => {
                    *shared.lock().unwrap_or_else(|e| e.into_inner()) = o;
                    warned = false;
                }
                Err(e) if !warned => {
                    tracing::warn!(error = %e, "cannot read the session's lock and idle state; will retry");
                    warned = true;
                }
                Err(_) => {}
            }
            tokio::time::sleep(POLL).await;
        }
    }

    async fn read_once(id: &str, gnome: bool) -> zbus::Result<Observed> {
        // New connections each round: a restarted bus or logind is
        // simply found again. Every two seconds this is cheap.
        let system = zbus::Connection::system().await?;
        let manager = ManagerProxy::new(&system).await?;
        let path = manager.get_session(id).await?;
        let session = SessionProxy::builder(&system)
            .path(path)?
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?;
        let mut o = Observed {
            locked: session.locked_hint().await.unwrap_or(false),
            idle_hint: session.idle_hint().await.unwrap_or(false),
            idle_since_us: session.idle_since_hint_monotonic().await.unwrap_or(0),
            mutter_idle_ms: None,
            read_at_ms: monotonic_ms().unwrap_or(0),
        };
        if gnome {
            if let Ok(conn) = zbus::Connection::session().await {
                if let Ok(m) = IdleMonitorProxy::new(&conn).await {
                    o.mutter_idle_ms = m.get_idletime().await.ok();
                }
            }
        }
        Ok(o)
    }

    impl SessionState for LogindSessionState {
        fn idle_secs(&self) -> u64 {
            self.observed().idle_secs(monotonic_ms().unwrap_or(0))
        }

        fn is_locked(&self) -> bool {
            self.observed().locked
        }

        fn poll_changes(&mut self) -> Vec<SessionChange> {
            let next = SessionSnapshot {
                locked: self.observed().locked,
                display_asleep: false,
                slept: now_slept(),
            };
            self.watch.observe(next)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_is_the_difference_of_the_clocks() {
        assert_eq!(slept(10_000, 4_000), Duration::from_secs(6));
        // Read in the other order, monotonic can be a hair ahead.
        assert_eq!(slept(4_000, 4_001), Duration::ZERO);
    }

    #[test]
    fn idle_prefers_mutter_then_logind() {
        let mutter = Observed {
            mutter_idle_ms: Some(30_000),
            read_at_ms: 100_000,
            idle_hint: true,
            idle_since_us: 1,
            ..Observed::default()
        };
        assert_eq!(mutter.idle_secs(105_000), 35);
        let logind = Observed {
            idle_hint: true,
            idle_since_us: 40_000_000,
            ..Observed::default()
        };
        assert_eq!(logind.idle_secs(100_000), 60);
        let not_idle = Observed {
            idle_hint: false,
            idle_since_us: 40_000_000,
            ..Observed::default()
        };
        assert_eq!(not_idle.idle_secs(100_000), 0);
        assert_eq!(Observed::default().idle_secs(100_000), 0);
    }
}
