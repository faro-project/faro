//! `worker_status`: how each background worker of the running `serve`
//! process is doing ([`crate::workers`]). Short codes only, never an
//! error's text.

use sqlx::{Any, Executor, Row};

/// One worker's row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerStatusRow {
    pub name: String,
    pub period_ms: i64,
    pub started_at_ms: i64,
    pub last_ok_at_ms: Option<i64>,
    pub last_error_at_ms: Option<i64>,
    pub last_error: Option<String>,
    /// Consecutive failed passes (a panic counts as one).
    pub failures: i64,
    pub panics: i64,
}

/// Forget every row (a new `serve` process is starting its workers).
pub async fn reset<'e>(e: impl Executor<'e, Database = Any>) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM worker_status").execute(e).await?;
    Ok(())
}

/// A worker started at `now_ms`.
pub async fn register<'e>(
    e: impl Executor<'e, Database = Any>,
    name: &str,
    period_ms: i64,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO worker_status (name, period_ms, started_at, failures, panics, updated_at)
         VALUES ($1, $2, $3, 0, 0, $3)
         ON CONFLICT (name) DO UPDATE SET
            period_ms = excluded.period_ms, started_at = excluded.started_at,
            last_ok_at = NULL, last_error_at = NULL, last_error = NULL,
            failures = 0, panics = 0, updated_at = excluded.updated_at",
    )
    .bind(name)
    .bind(period_ms)
    .bind(now_ms)
    .execute(e)
    .await?;
    Ok(())
}

/// A pass finished without error.
pub async fn record_ok<'e>(
    e: impl Executor<'e, Database = Any>,
    name: &str,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE worker_status SET last_ok_at = $1, failures = 0, updated_at = $1
         WHERE name = $2",
    )
    .bind(now_ms)
    .bind(name)
    .execute(e)
    .await?;
    Ok(())
}

/// A pass failed (with `code`) or panicked.
pub async fn record_failure<'e>(
    e: impl Executor<'e, Database = Any>,
    name: &str,
    code: &str,
    panicked: bool,
    now_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE worker_status SET last_error_at = $1, last_error = $2,
                                  failures = failures + 1, panics = panics + $3,
                                  updated_at = $1
         WHERE name = $4",
    )
    .bind(now_ms)
    .bind(code)
    .bind(i64::from(panicked))
    .bind(name)
    .execute(e)
    .await?;
    Ok(())
}

/// Every row, by name.
pub async fn list<'e>(
    e: impl Executor<'e, Database = Any>,
) -> Result<Vec<WorkerStatusRow>, sqlx::Error> {
    sqlx::query(
        "SELECT name, period_ms, started_at, last_ok_at, last_error_at, last_error, failures,
                panics
         FROM worker_status ORDER BY name",
    )
    .fetch_all(e)
    .await?
    .iter()
    .map(|r| {
        Ok(WorkerStatusRow {
            name: r.try_get("name")?,
            period_ms: r.try_get("period_ms")?,
            started_at_ms: r.try_get("started_at")?,
            last_ok_at_ms: r.try_get("last_ok_at")?,
            last_error_at_ms: r.try_get("last_error_at")?,
            last_error: r.try_get("last_error")?,
            failures: r.try_get("failures")?,
            panics: r.try_get("panics")?,
        })
    })
    .collect()
}

/// The newest `last_alive_at` of a run that has not stopped, if any: a
/// `serve` process is running (or crashed without a clean stop).
pub async fn open_run_alive_at<'e>(
    e: impl Executor<'e, Database = Any>,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT MAX(last_alive_at) FROM instance_uptime WHERE stopped_at IS NULL")
        .fetch_one(e)
        .await
}
