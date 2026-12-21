//! In-process background workers (§4.2 "Jobs"): uptime bookkeeping, the
//! notifier and digests, the liveness monitor, retention, the
//! account-deletion purge and the update mirror.
//!
//! Every worker is a periodic loop around a `run_once`-style function that
//! reads time only through [`AppState::now_ms`] (an injectable
//! [`crate::clock::Clock`]), so tests drive the same functions with a
//! [`crate::clock::ManualClock`] instead of waiting. Loops stop promptly when
//! the shared [`CancellationToken`] is cancelled; a pass already running is
//! allowed to finish (each pass is a handful of short transactions).
//!
//! **Nothing stops a worker.** A pass that fails is logged and retried on
//! the next tick. Inside a pass, a row that fails is logged and skipped and
//! the others go ahead (the notifier, the liveness monitor, retention and
//! the purge each say how), and the pass then reports the failure. A pass
//! that panics is caught (`catch_unwind`), logged, and the worker runs again
//! at its next tick. The notifier sends what is already queued even when
//! fanning out new alerts failed.
//!
//! **Status.** Each worker records its passes in `worker_status`
//! ([`crate::db::repo::worker_status`]): the last successful one, and the
//! failures and panics since. [`judge`] turns a row into ok, failing (three
//! failed passes in a row) or stopped (no pass finished for three periods,
//! and at least ten minutes). The admin overview and `faro-server doctor`
//! show any worker that isn't ok: the notifier and the liveness monitor are
//! what tell allies about tamper (ARCHITECTURE.md goal 6), so neither may
//! stop without anyone noticing.

use crate::db::repo::{uptime, worker_status};
use crate::error::AppError;
use crate::state::AppState;
use crate::tokens::new_hex_id;
use crate::{deletion, liveness, meetings, notify, retention};
use futures_util::FutureExt;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// How often `instance_uptime.last_alive_at` is refreshed. Bounds the error
/// in downtime accounting after a crash.
pub const UPTIME_TICK: Duration = Duration::from_secs(30);

/// Two observations of the clock by this process (uptime ticks, liveness
/// passes) further apart than this mean the process was not running in
/// between, although it never restarted: the host was suspended, the VM
/// paused, or the wall clock jumped forward (a Raspberry Pi without an RTC
/// boots on a stale time and NTP corrects it later). Ticks normally come
/// every 30 s.
pub const SUSPEND_GAP_MS: i64 = 5 * 60 * 1000;

/// A wall clock stepping back further than this (a host whose clock ran
/// ahead, corrected by NTP) starts a new stretch of running at the new time
/// (#237). Without that the liveness monitor would wait out the size of the
/// step plus a grace period before judging anyone again; with it, it waits
/// one grace period, as after a restart. Smaller steps are taken as they
/// are.
pub const BACKWARD_STEP_MS: i64 = 60 * 1000;

/// This process's row in `instance_uptime`, and when it last resumed.
#[derive(Debug)]
pub struct UptimeRun {
    state: std::sync::Mutex<RunState>,
}

#[derive(Debug, Clone)]
struct RunState {
    run_id: String,
    /// Start of the current stretch of uninterrupted running: the process
    /// start, or the end of the latest suspend / clock jump. This is the
    /// liveness monitor's `run_started`.
    resumed_at_ms: i64,
    /// The latest clock observation.
    last_seen_ms: i64,
    /// A detected gap `(last_alive, resumed)` not yet written to
    /// `instance_uptime` (whoever observes first detects it; the uptime
    /// tick records it).
    unrecorded_gap: Option<(i64, i64)>,
}

impl UptimeRun {
    /// Close any row a crashed predecessor left open (its `stopped_at`
    /// becomes its `last_alive_at`), then record this run's start.
    pub async fn start(state: &AppState) -> Result<Self, sqlx::Error> {
        let now = state.now_ms();
        let mut tx = state.db().begin_write().await?;
        let crashed = uptime::close_crashed(&mut *tx).await?;
        let run_id = new_hex_id();
        uptime::start(&mut *tx, &run_id, now).await?;
        tx.commit().await?;
        if crashed > 0 {
            tracing::warn!(
                "previous run did not shut down cleanly; its downtime is excluded from liveness"
            );
        }
        Ok(UptimeRun {
            state: std::sync::Mutex::new(RunState {
                run_id,
                resumed_at_ms: now,
                last_seen_ms: now,
                unrecorded_gap: None,
            }),
        })
    }

    fn snapshot(&self) -> RunState {
        match self.state.lock() {
            Ok(s) => s.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    /// When the current stretch of running began (see [`Self::observe`]).
    pub fn started_at_ms(&self) -> i64 {
        self.snapshot().resumed_at_ms
    }

    /// Record a clock observation at `now_ms` and return when the current
    /// stretch of running began. A gap longer than [`SUSPEND_GAP_MS`] since
    /// the previous observation is the instance's own downtime, so the
    /// stretch restarts at `now_ms` (and the liveness monitor waits a full
    /// grace period again). A step back of more than [`BACKWARD_STEP_MS`]
    /// restarts it at `now_ms` too.
    pub fn observe(&self, now_ms: i64) -> i64 {
        let mut s = match self.state.lock() {
            Ok(s) => s,
            Err(p) => p.into_inner(),
        };
        if now_ms.saturating_sub(s.last_seen_ms) > SUSPEND_GAP_MS {
            let first = s.unrecorded_gap.map_or(s.last_seen_ms, |(a, _)| a);
            s.unrecorded_gap = Some((first, now_ms));
            s.resumed_at_ms = now_ms;
        } else if s.last_seen_ms.saturating_sub(now_ms) > BACKWARD_STEP_MS {
            tracing::warn!(
                step_ms = s.last_seen_ms - now_ms,
                "the wall clock stepped back; liveness waits one grace period from now"
            );
            s.resumed_at_ms = now_ms;
        }
        // The next step either way is measured from here.
        s.last_seen_ms = now_ms;
        s.resumed_at_ms
    }

    /// The periodic uptime tick. After a suspend the current row is closed
    /// at its last tick and a new one starts, so `instance_uptime` shows the
    /// gap like any other downtime.
    pub async fn tick(&self, state: &AppState) -> Result<(), sqlx::Error> {
        let now = state.now_ms();
        self.observe(now);
        let gap = match self.state.lock() {
            Ok(mut s) => s.unrecorded_gap.take(),
            Err(_) => None,
        };
        if let Some((last_alive, resumed)) = gap {
            tracing::warn!(
                gap_ms = resumed - last_alive,
                "the instance was not running (host suspended or clock jumped); \
                 that gap is excluded from liveness"
            );
            let old = self.snapshot().run_id;
            let new_id = new_hex_id();
            let mut tx = state.db().begin_write().await?;
            uptime::stop(&mut *tx, &old, last_alive).await?;
            uptime::start(&mut *tx, &new_id, resumed).await?;
            tx.commit().await?;
            if let Ok(mut s) = self.state.lock() {
                s.run_id = new_id;
            }
        }
        uptime::alive(state.db().pool(), &self.snapshot().run_id, now).await
    }

    pub async fn stop(&self, state: &AppState) -> Result<(), sqlx::Error> {
        uptime::stop(state.db().pool(), &self.snapshot().run_id, state.now_ms()).await
    }
}

/// A worker that failed this many passes in a row is failing.
pub const FAILING_AFTER: i64 = 3;
/// Successful passes are written to `worker_status` at most this often
/// (failures always are).
const OK_WRITE_INTERVAL_MS: i64 = 60 * 1000;
/// A worker is stopped when no pass has finished for this many periods...
const STOPPED_AFTER_PERIODS: i64 = 3;
/// ...and for at least this long.
const STOPPED_AFTER_MIN_MS: i64 = 10 * 60 * 1000;

/// How a worker is doing ([`judge`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerState {
    Ok,
    /// Its last [`FAILING_AFTER`] passes or more failed.
    Failing,
    /// No pass has finished for three periods (and ten minutes): it is
    /// stuck, or its task is gone.
    Stopped,
}

/// Judge one worker's status row at `now_ms`.
pub fn judge(row: &worker_status::WorkerStatusRow, now_ms: i64) -> WorkerState {
    let last_pass = [row.last_ok_at_ms, row.last_error_at_ms]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(row.started_at_ms);
    let stopped_after = row
        .period_ms
        .saturating_mul(STOPPED_AFTER_PERIODS)
        .max(row.period_ms.saturating_add(STOPPED_AFTER_MIN_MS));
    if now_ms.saturating_sub(last_pass) > stopped_after {
        WorkerState::Stopped
    } else if row.failures >= FAILING_AFTER {
        WorkerState::Failing
    } else {
        WorkerState::Ok
    }
}

/// A short code for a failed pass (stored; never an error's text).
fn error_code(e: &AppError) -> &'static str {
    match e {
        AppError::Db(_) => "database",
        AppError::Blob(_) => "blob_store",
        AppError::Internal(_) => "internal",
        _ => "error",
    }
}

/// Records one worker's passes in `worker_status`. A failure to write the
/// status is logged and otherwise ignored: it must never stop the worker.
struct Health {
    state: AppState,
    name: &'static str,
    ok_written_at: Option<i64>,
    failing: bool,
}

impl Health {
    async fn register(state: AppState, name: &'static str, period: Duration) -> Health {
        let period_ms = i64::try_from(period.as_millis()).unwrap_or(i64::MAX);
        if let Err(e) =
            worker_status::register(state.db().pool(), name, period_ms, state.now_ms()).await
        {
            tracing::warn!(worker = name, error = %e, "cannot record worker status");
        }
        Health {
            state,
            name,
            ok_written_at: None,
            failing: false,
        }
    }

    async fn record(&mut self, outcome: Result<(), (&'static str, bool)>) {
        let now = self.state.now_ms();
        let pool = self.state.db().pool();
        let written = match outcome {
            Ok(()) => {
                if !self.failing
                    && self
                        .ok_written_at
                        .is_some_and(|t| now.saturating_sub(t) < OK_WRITE_INTERVAL_MS)
                {
                    return;
                }
                self.failing = false;
                self.ok_written_at = Some(now);
                worker_status::record_ok(pool, self.name, now).await
            }
            Err((code, panicked)) => {
                self.failing = true;
                worker_status::record_failure(pool, self.name, code, panicked, now).await
            }
        };
        if let Err(e) = written {
            tracing::warn!(worker = self.name, error = %e, "cannot record worker status");
        }
    }
}

/// Run one pass, catching a panic. `Err((code, panicked))` if it failed.
async fn run_pass(
    name: &'static str,
    pass: impl Future<Output = Result<(), AppError>>,
) -> Result<(), (&'static str, bool)> {
    match AssertUnwindSafe(pass).catch_unwind().await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            tracing::warn!(worker = name, error = %e, "worker pass failed");
            Err((error_code(&e), false))
        }
        Err(_) => {
            tracing::error!(
                worker = name,
                "worker pass panicked; it runs again at its next tick"
            );
            Err(("panic", true))
        }
    }
}

/// Run `pass` every `period` (the first after `initial_delay`) until
/// `cancel` fires. A failed pass is logged and a panicking one caught; both
/// are recorded ([`Health`]) and the worker carries on.
fn spawn_periodic<F, Fut>(
    state: AppState,
    name: &'static str,
    initial_delay: Duration,
    period: Duration,
    cancel: CancellationToken,
    mut pass: F,
) -> JoinHandle<()>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), AppError>> + Send,
{
    tokio::spawn(async move {
        let mut health = Health::register(state, name, period).await;
        tokio::select! {
            () = cancel.cancelled() => return,
            () = tokio::time::sleep(initial_delay) => {}
        }
        let mut every = tokio::time::interval(period);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = every.tick() => {}
            }
            let outcome = run_pass(name, pass()).await;
            health.record(outcome).await;
        }
        tracing::debug!(worker = name, "worker stopped");
    })
}

/// How each worker is doing at `now_ms`, for the admin overview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerView {
    pub name: String,
    pub state: WorkerState,
    pub last_ok_at_ms: Option<i64>,
    /// The code of the last failure, if any (`panic`, `database`, ...).
    pub last_error: Option<String>,
    pub panics: i64,
}

/// Every worker's status, judged at `now_ms`.
pub async fn views<'e>(
    e: impl sqlx::Executor<'e, Database = sqlx::Any>,
    now_ms: i64,
) -> Result<Vec<WorkerView>, sqlx::Error> {
    Ok(worker_status::list(e)
        .await?
        .into_iter()
        .map(|r| WorkerView {
            state: judge(&r, now_ms),
            name: r.name,
            last_ok_at_ms: r.last_ok_at_ms,
            last_error: r.last_error,
            panics: r.panics,
        })
        .collect())
}

/// Start every worker. They run until `cancel` is cancelled. The status
/// rows of a previous process are forgotten first.
pub async fn spawn_all(
    state: &AppState,
    run: Arc<UptimeRun>,
    cancel: &CancellationToken,
) -> Vec<JoinHandle<()>> {
    if let Err(e) = worker_status::reset(state.db().pool()).await {
        tracing::warn!(error = %e, "cannot reset worker status");
    }
    let mut handles = Vec::new();

    {
        let (state, run) = (state.clone(), run.clone());
        handles.push(spawn_periodic(
            state.clone(),
            "uptime",
            UPTIME_TICK,
            UPTIME_TICK,
            cancel.clone(),
            move || {
                let (state, run) = (state.clone(), run.clone());
                async move { run.tick(&state).await.map_err(AppError::from) }
            },
        ));
    }
    {
        let state = state.clone();
        handles.push(spawn_periodic(
            state.clone(),
            "notifier",
            Duration::from_secs(1),
            Duration::from_secs(notify::NOTIFY_INTERVAL_SECS),
            cancel.clone(),
            move || {
                let state = state.clone();
                async move {
                    // What is already queued goes out even if fanning out
                    // new alerts failed.
                    let dispatched = notify::dispatch(&state).await;
                    let sent = notify::send_immediate(&state).await;
                    // Pushes that ride no email; never in an email's way.
                    let pushed = notify::send_pushes(&state).await;
                    dispatched?;
                    sent?;
                    pushed.map(|_| ())
                }
            },
        ));
    }
    {
        let state = state.clone();
        handles.push(spawn_periodic(
            state.clone(),
            "digest",
            Duration::from_secs(notify::DIGEST_CHECK_SECS),
            Duration::from_secs(notify::DIGEST_CHECK_SECS),
            cancel.clone(),
            move || {
                let state = state.clone();
                async move {
                    // Fan out first so the digest includes the latest items;
                    // what is queued goes out even if that failed.
                    let dispatched = notify::dispatch(&state).await;
                    let sent = notify::send_digests(&state).await;
                    dispatched?;
                    sent.map(|_| ())
                }
            },
        ));
    }
    {
        let state = state.clone();
        handles.push(spawn_periodic(
            state.clone(),
            "meeting-reminders",
            Duration::from_secs(10),
            Duration::from_secs(meetings::REMINDER_INTERVAL_SECS),
            cancel.clone(),
            move || {
                let state = state.clone();
                async move { meetings::run_once(&state).await.map(|_| ()) }
            },
        ));
    }
    {
        let (state, run) = (state.clone(), run);
        handles.push(spawn_periodic(
            state.clone(),
            "liveness",
            Duration::from_secs(liveness::MONITOR_INTERVAL_SECS),
            Duration::from_secs(liveness::MONITOR_INTERVAL_SECS),
            cancel.clone(),
            move || {
                let (state, run) = (state.clone(), run.clone());
                async move { liveness::pass(&state, &run).await.map(|_| ()) }
            },
        ));
    }
    {
        let state = state.clone();
        // First pass shortly after start, so an instance restarted more
        // often than daily still prunes.
        handles.push(spawn_periodic(
            state.clone(),
            "retention",
            Duration::from_secs(60),
            Duration::from_secs(retention::RETENTION_INTERVAL_SECS),
            cancel.clone(),
            move || {
                let state = state.clone();
                async move { retention::run_once(&state).await.map(|_| ()) }
            },
        ));
    }
    {
        let state = state.clone();
        handles.push(spawn_periodic(
            state.clone(),
            "deletion",
            Duration::from_secs(deletion::PURGE_INTERVAL_SECS),
            Duration::from_secs(deletion::PURGE_INTERVAL_SECS),
            cancel.clone(),
            move || {
                let state = state.clone();
                async move { deletion::run_once(&state).await.map(|_| ()) }
            },
        ));
    }
    if let Some(mirror) = state.updates().cloned() {
        let state = state.clone();
        // An online mirror checks upstream every `refresh_secs`; an
        // air-gapped one only re-reads what `updates import` wrote, often.
        let period = if mirror.upstream().is_some() {
            state.config().updates.refresh_secs
        } else {
            60
        };
        handles.push(spawn_periodic(
            state.clone(),
            "updates",
            Duration::from_secs(5),
            Duration::from_secs(period),
            cancel.clone(),
            move || {
                let (state, mirror) = (state.clone(), mirror.clone());
                async move {
                    let channel =
                        crate::config::parse_update_channel(&state.settings().updates.channel)
                            .map_err(|e| AppError::internal(e.to_string()))?;
                    match mirror.refresh(state.now_ms(), &channel).await {
                        Ok(_) | Err(crate::updates::MirrorError::Busy) => Ok(()),
                        Err(e) => Err(AppError::internal(format!("update mirror: {e}"))),
                    }
                }
            },
        ));
    }
    handles
}

/// The file `serve` locks in the data directory, so that a second process
/// on the same data refuses to start (#237): the notifier claims nothing
/// per row, so two would send every email twice, and two uptime runs would
/// close each other's rows.
pub const LOCK_FILE: &str = "serve.lock";

/// The lock on [`LOCK_FILE`], held while `serve` runs. The operating
/// system releases it when the process exits, even after a crash.
#[derive(Debug)]
pub struct InstanceLock {
    _file: std::fs::File,
}

/// Why [`InstanceLock::acquire`] failed.
#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[error(
        "another faro-server is already running on {0} (it holds {LOCK_FILE}); \
         stop it first: two would send every email twice"
    )]
    Held(std::path::PathBuf),
    #[error("cannot lock {path}: {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl InstanceLock {
    /// Take the lock in `data_dir`, or fail if another process holds it.
    pub fn acquire(data_dir: &std::path::Path) -> Result<InstanceLock, LockError> {
        let path = data_dir.join(LOCK_FILE);
        let io = |source| LockError::Io {
            path: path.clone(),
            source,
        };
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(io)?;
        match file.try_lock() {
            Ok(()) => Ok(InstanceLock { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(LockError::Held(data_dir.to_owned())),
            Err(std::fs::TryLockError::Error(e)) => Err(io(e)),
        }
    }
}

/// Cancel and wait for the workers, giving up after `timeout`.
pub async fn shutdown(cancel: &CancellationToken, handles: Vec<JoinHandle<()>>, timeout: Duration) {
    cancel.cancel();
    let all = async {
        for h in handles {
            let _ = h.await;
        }
    };
    if tokio::time::timeout(timeout, all).await.is_err() {
        tracing::warn!("background workers did not stop in time");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: i64 = 60 * 1000;

    fn row(period_ms: i64) -> worker_status::WorkerStatusRow {
        worker_status::WorkerStatusRow {
            name: "notifier".into(),
            period_ms,
            started_at_ms: 0,
            last_ok_at_ms: None,
            last_error_at_ms: None,
            last_error: None,
            failures: 0,
            panics: 0,
        }
    }

    #[test]
    fn a_worker_is_stopped_when_no_pass_finishes_for_three_periods() {
        let r = row(10_000);
        assert_eq!(judge(&r, 10 * MIN), WorkerState::Ok, "ten minutes at least");
        assert_eq!(judge(&r, 10 * MIN + 10_001), WorkerState::Stopped);
        let mut daily = row(24 * 60 * MIN);
        daily.last_ok_at_ms = Some(0);
        assert_eq!(judge(&daily, 3 * 24 * 60 * MIN), WorkerState::Ok);
        assert_eq!(judge(&daily, 3 * 24 * 60 * MIN + 1), WorkerState::Stopped);
        // A failed pass is a finished pass.
        let mut r = row(10_000);
        r.last_error_at_ms = Some(20 * MIN);
        r.failures = 1;
        assert_eq!(judge(&r, 21 * MIN), WorkerState::Ok);
    }

    #[test]
    fn three_failed_passes_in_a_row_are_failing() {
        let mut r = row(10_000);
        r.last_error_at_ms = Some(MIN);
        r.failures = FAILING_AFTER - 1;
        assert_eq!(judge(&r, MIN), WorkerState::Ok);
        r.failures = FAILING_AFTER;
        assert_eq!(judge(&r, MIN), WorkerState::Failing);
    }

    #[test]
    fn a_clock_stepping_back_restarts_the_stretch() {
        let run = UptimeRun {
            state: std::sync::Mutex::new(RunState {
                run_id: "r".into(),
                resumed_at_ms: 1_000 * MIN,
                last_seen_ms: 1_000 * MIN,
                unrecorded_gap: None,
            }),
        };
        // A small step back is taken as it is.
        assert_eq!(run.observe(1_000 * MIN - 30_000), 1_000 * MIN);
        assert_eq!(run.observe(1_001 * MIN), 1_000 * MIN);
        // Two hours back: the stretch starts again now, so liveness waits
        // one grace period rather than two hours plus one.
        assert_eq!(run.observe(881 * MIN), 881 * MIN);
        assert_eq!(run.observe(882 * MIN), 881 * MIN);
    }

    #[tokio::test]
    async fn a_panicking_pass_is_caught_and_the_next_one_runs() {
        for n in 1..=3 {
            let outcome = run_pass("test", async move {
                if n == 2 {
                    panic!("a bug in one pass");
                }
                Ok(())
            })
            .await;
            assert_eq!(outcome.is_err(), n == 2, "pass {n}: {outcome:?}");
            if n == 2 {
                assert_eq!(outcome, Err(("panic", true)));
            }
        }
        let failed = run_pass("test", async { Err(AppError::internal("x")) }).await;
        assert_eq!(failed, Err(("internal", false)));
    }

    #[test]
    fn a_second_process_cannot_take_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let held = InstanceLock::acquire(dir.path()).unwrap();
        assert!(matches!(
            InstanceLock::acquire(dir.path()),
            Err(LockError::Held(_))
        ));
        drop(held);
        InstanceLock::acquire(dir.path()).expect("free again once released");
    }
}
