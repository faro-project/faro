//! The one database in the app group container (docs/IOS.md §13).
//!
//! Everything lives in `faro_core`'s outbox file, `outbox.sqlite3`, in the
//! directory the app passes in: the outbox's own tables (events, reports,
//! chain head, recipient checkpoint; `faro_core::outbox`) and two of this
//! crate's, which the outbox never touches:
//!
//! | Table | Contents |
//! |---|---|
//! | `mobile_state` | small JSON records by key: the enrollment (without its token, which is in the key store), the verified endorsement, the update trust state, the installed domain bundle, Leave Faro's progress, whether a clock skew was reported, the last recipient manifest refused, the reports' progress, the web block list's state (signed list, delay clock, waiting unblocks) and the signed inbox key |
//! | `mobile_context` | context signals for the daily report (§10.2 "context"), oldest first |
//! | `mobile_report_log` | the facts the daily report is built from (`crate::reports`): blocked and shield summaries, protection samples, flags, loosenings. Kept a few days, then dropped |
//!
//! Every process (the app, the tunnel) opens its own connections, in WAL
//! mode with a busy timeout, so readers never block and writers queue for
//! the lock. Chain appends take it with `BEGIN EXCLUSIVE`
//! (`faro_core::Outbox::append_exclusive`); the records here change in
//! `IMMEDIATE` transactions. Nothing in this file is plaintext about what
//! the member did: event bodies are sealed before they reach the outbox,
//! and context signals are conditions of the phone (a VPN is active), not
//! activity. What the member chose to block is, as it is in `settings.json`
//! next to it: the web block list, opened and verified, so the filter can
//! enforce it (as the desktop service keeps `blocking.json`).

use crate::error::FaroError;
use faro_core::outbox::OUTBOX_FILE;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long a connection waits for another process's write lock. A chain
/// append holds it for a few milliseconds, so this is only reached if a
/// process stalls while holding it.
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(30);

/// `mobile_state` keys.
pub(crate) const ENROLLMENT: &str = "enrollment";
pub(crate) const ENDORSEMENT: &str = "endorsement";
pub(crate) const UPDATE_TRUST: &str = "update_trust";
pub(crate) const DOMAINS: &str = "domains";
/// Leave Faro's progress (`crate::core::Leaving`): once set, nothing more
/// is recorded or sent but the goodbye.
pub(crate) const LEAVING: &str = "leaving";
/// Whether a clock skew against the instance was reported and not yet
/// seen back in range (one signal per skew, across processes).
pub(crate) const CLOCK_SKEW: &str = "clock_skew_reported";
/// Bucket starts already turned into `blocked_summary` events.
pub(crate) const BLOCKED_REPORTED: &str = "blocked_reported";
/// The shield counters' totals at the last flush.
pub(crate) const SHIELD_BASELINE: &str = "shield_baseline";
/// How far the daily reports are queued, and a day being built
/// (`crate::reports`).
pub(crate) const REPORT_QUEUED_THROUGH: &str = "report_queued_through";
/// The last recipient manifest the phone refused (`crate::core`), until
/// one is accepted again.
pub(crate) const MANIFEST_REFUSED: &str = "manifest_refused";
/// When an enrollment found without its device key was cleared (a backup
/// restored onto another phone), until the next enrollment.
pub(crate) const CLEARED_WITHOUT_KEYS: &str = "cleared_without_keys";
/// `integrity_failure` components reported and not seen put right since.
pub(crate) const INTEGRITY_REPORTED: &str = "integrity_reported";
/// Seqs of `tamper` events the instance refused because its history
/// differs, whose signals are still to be written again
/// (`FaroCore::rewrite_refused_tamper`).
pub(crate) const TAMPER_REFUSED: &str = "tamper_refused";
/// The member's web block list as this phone keeps it (`crate::block`):
/// `faro_core::blocklist::BlockState`, the delay clock, the waiting
/// unblocks and their events, the choices in force and the signed list,
/// written at once.
pub(crate) const BLOCK_STATE: &str = "block_state";
/// This device's inbox key, signed with the device key
/// (`DeviceInboxKeyUpload`). Written after [`BLOCK_STATE`], so one without
/// the other means the state was removed.
pub(crate) const INBOX_KEY_DOC: &str = "inbox_key_doc";
/// What the web list's steps keep besides the state (`crate::block`): the
/// version the instance last named, the inbox key it holds, a refused
/// list, and integrity failures waiting to be recorded.
pub(crate) const BLOCK_META: &str = "block_meta";
/// What [`Store::clear_enrollment`] keeps: nothing in them belongs to an
/// enrollment.
const KEPT_ACROSS_ENROLLMENTS: [&str; 2] = [UPDATE_TRUST, DOMAINS];

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS mobile_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS mobile_context (
    id    INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    json  TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS mobile_report_log (
    id    INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    json  TEXT NOT NULL
) STRICT;
";

/// Context records kept at most; the oldest go first.
const MAX_CONTEXT: i64 = 10_000;
/// Report-log rows kept at most; the oldest go first.
const MAX_REPORT_LOG: i64 = 20_000;

/// This crate's tables. See the module docs.
pub(crate) struct Store {
    conn: Connection,
}

/// Create `dir` if missing (0700 on Unix).
pub(crate) fn ensure_dir(dir: &Path) -> Result<(), FaroError> {
    if !dir.exists() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(dir).map_err(FaroError::storage)?;
    }
    Ok(())
}

pub(crate) fn database_path(dir: &Path) -> PathBuf {
    dir.join(OUTBOX_FILE)
}

/// The `mobile_state` record `key`, read through `conn`: this store's
/// connection, or another connection's open transaction on the same
/// database (`Outbox::append_exclusive_with`).
pub(crate) fn get_in<T: DeserializeOwned>(
    conn: &Connection,
    key: &str,
) -> Result<Option<T>, FaroError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM mobile_state WHERE key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()?;
    raw.map(|s| {
        serde_json::from_str(&s)
            .map_err(|e| FaroError::storage(format!("stored {key} is corrupt: {e}")))
    })
    .transpose()
}

/// The raw JSON stored under `key`, read through `conn` (see [`get_in`]).
pub(crate) fn get_raw_in(conn: &Connection, key: &str) -> Result<Option<String>, FaroError> {
    Ok(conn
        .query_row(
            "SELECT value FROM mobile_state WHERE key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()?)
}

/// Store `value` under `key` through `conn`, replacing what is there (see
/// [`get_in`]).
pub(crate) fn put_in<T: Serialize>(
    conn: &Connection,
    key: &str,
    value: &T,
) -> Result<(), FaroError> {
    let json = serde_json::to_string(value).map_err(FaroError::storage)?;
    conn.execute(
        "INSERT INTO mobile_state (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, json],
    )?;
    Ok(())
}

impl Store {
    pub(crate) fn open(dir: &Path) -> Result<Store, FaroError> {
        ensure_dir(dir)?;
        let path = database_path(dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&path)
                .map_err(FaroError::storage)?;
        }
        let mut conn = Connection::open(&path)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(FaroError::storage(format!(
                "could not enable WAL (got {mode})"
            )));
        }
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "secure_delete", "ON")?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.commit()?;
        Ok(Store { conn })
    }

    pub(crate) fn get<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, FaroError> {
        get_in(&self.conn, key)
    }

    /// Store `value` under `key`, replacing what is there.
    pub(crate) fn put<T: Serialize>(&self, key: &str, value: &T) -> Result<(), FaroError> {
        put_in(&self.conn, key, value)
    }

    /// Store `value` under `key` unless something is there already, in one
    /// transaction. Returns whether it was stored.
    pub(crate) fn put_new<T: Serialize>(
        &mut self,
        key: &str,
        value: &T,
    ) -> Result<bool, FaroError> {
        let json = serde_json::to_string(value).map_err(FaroError::storage)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "INSERT INTO mobile_state (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO NOTHING",
            params![key, json],
        )?;
        tx.commit()?;
        Ok(n == 1)
    }

    /// Read `key`, let `f` change it, and store the result, in one
    /// immediate transaction, so two processes never both act on the same
    /// old value. `f` returns the new value (`None` leaves the record as
    /// it is) and whatever it wants handed back.
    pub(crate) fn update<T, R>(
        &mut self,
        key: &str,
        f: impl FnOnce(Option<T>) -> (Option<T>, R),
    ) -> Result<R, FaroError>
    where
        T: Serialize + DeserializeOwned,
    {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (new, out) = f(get_in(&tx, key)?);
        if let Some(new) = new {
            put_in(&tx, key, &new)?;
        }
        tx.commit()?;
        Ok(out)
    }

    /// Run `f` in one immediate transaction, so it reads and writes
    /// several records as one step: another process waits for it, and
    /// nothing it wrote stays if it fails.
    pub(crate) fn transaction<R>(
        &mut self,
        f: impl FnOnce(&Connection) -> Result<R, FaroError>,
    ) -> Result<R, FaroError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// Remove the record `key`, if there is one.
    pub(crate) fn remove(&self, key: &str) -> Result<(), FaroError> {
        self.conn
            .execute("DELETE FROM mobile_state WHERE key = ?1", [key])?;
        Ok(())
    }

    /// Clear everything that belongs to the enrollment whose record is
    /// `expected` (the JSON stored under [`ENROLLMENT`]), in one immediate
    /// transaction: every `mobile_state` record but the update trust and
    /// the installed domain list, the context and report logs, and the
    /// outbox's tables (`faro_core::Outbox` creates them afresh for the
    /// next enrollment). Then `marker` is stored under `marker_key`.
    /// Nothing changes, and `false` is returned, if the enrollment stored
    /// is another one by now (another process cleared it and the phone was
    /// enrolled again).
    pub(crate) fn clear_enrollment<T: Serialize>(
        &mut self,
        expected: &str,
        marker_key: &str,
        marker: &T,
    ) -> Result<bool, FaroError> {
        let marker = serde_json::to_string(marker).map_err(FaroError::storage)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored: Option<String> = tx
            .query_row(
                "SELECT value FROM mobile_state WHERE key = ?1",
                [ENROLLMENT],
                |r| r.get(0),
            )
            .optional()?;
        if stored.as_deref() != Some(expected) {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM mobile_state WHERE key NOT IN (?1, ?2)",
            KEPT_ACROSS_ENROLLMENTS,
        )?;
        tx.execute("DELETE FROM mobile_context", [])?;
        tx.execute("DELETE FROM mobile_report_log", [])?;
        // Every table that isn't this crate's is the outbox's.
        let outbox_tables: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table'
                 AND name NOT LIKE 'sqlite_%'
                 AND name NOT IN ('mobile_state', 'mobile_context', 'mobile_report_log')",
            )?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect::<Result<_, _>>()?
        };
        for t in outbox_tables {
            tx.execute_batch(&format!("DROP TABLE \"{}\"", t.replace('"', "\"\"")))?;
        }
        tx.execute(
            "INSERT INTO mobile_state (key, value) VALUES (?1, ?2)",
            params![marker_key, marker],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// The raw JSON stored under `key`.
    pub(crate) fn get_raw(&self, key: &str) -> Result<Option<String>, FaroError> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM mobile_state WHERE key = ?1",
                [key],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Set the boolean record `key` to `value` in one transaction and
    /// return what it was (`false` if missing). Nothing is written when it
    /// already holds `value`. Two processes racing see exactly one `false`
    /// to `true` change between them.
    pub(crate) fn swap_flag(&mut self, key: &str, value: bool) -> Result<bool, FaroError> {
        self.update::<bool, bool>(key, |old| {
            let old = old.unwrap_or(false);
            ((old != value).then_some(value), old)
        })
    }

    /// Add one fact for the daily report.
    pub(crate) fn add_fact(&mut self, ts_ms: i64, json: &str) -> Result<(), FaroError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO mobile_report_log (ts_ms, json) VALUES (?1, ?2)",
            params![ts_ms, json],
        )?;
        tx.execute(
            "DELETE FROM mobile_report_log WHERE id <= (SELECT MAX(id) FROM mobile_report_log) - ?1",
            [MAX_REPORT_LOG],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Facts with `since_ms <= ts < until_ms`, oldest first.
    pub(crate) fn facts_between(
        &self,
        since_ms: i64,
        until_ms: i64,
    ) -> Result<Vec<(i64, String)>, FaroError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT ts_ms, json FROM mobile_report_log
             WHERE ts_ms >= ?1 AND ts_ms < ?2 ORDER BY ts_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([since_ms, until_ms], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The newest fact `pick` answers for, as its row id and that answer.
    pub(crate) fn newest_fact<T>(
        &self,
        mut pick: impl FnMut(&str) -> Option<T>,
    ) -> Result<Option<(i64, T)>, FaroError> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT id, json FROM mobile_report_log ORDER BY id DESC")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let json: String = row.get(1)?;
            if let Some(found) = pick(&json) {
                return Ok(Some((row.get(0)?, found)));
            }
        }
        Ok(None)
    }

    /// Replace the fact in row `id`.
    pub(crate) fn set_fact(&self, id: i64, json: &str) -> Result<(), FaroError> {
        self.conn.execute(
            "UPDATE mobile_report_log SET json = ?2 WHERE id = ?1",
            params![id, json],
        )?;
        Ok(())
    }

    /// Drop facts older than `before_ms`.
    pub(crate) fn prune_facts(&self, before_ms: i64) -> Result<(), FaroError> {
        self.conn.execute(
            "DELETE FROM mobile_report_log WHERE ts_ms < ?1",
            [before_ms],
        )?;
        Ok(())
    }

    pub(crate) fn add_context(&mut self, ts_ms: i64, json: &str) -> Result<(), FaroError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO mobile_context (ts_ms, json) VALUES (?1, ?2)",
            params![ts_ms, json],
        )?;
        tx.execute(
            "DELETE FROM mobile_context WHERE id <= (SELECT MAX(id) FROM mobile_context) - ?1",
            [MAX_CONTEXT],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Context records at or after `since_ms`, oldest first.
    pub(crate) fn context_since(&self, since_ms: i64) -> Result<Vec<(i64, String)>, FaroError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT ts_ms, json FROM mobile_context WHERE ts_ms >= ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([since_ms], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clearing_an_enrollment_keeps_only_what_belongs_to_none() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("group");
        let mut s = Store::open(&dir).unwrap();
        s.put(ENROLLMENT, &"first").unwrap();
        s.put(ENDORSEMENT, &1).unwrap();
        s.put(UPDATE_TRUST, &2).unwrap();
        s.put(DOMAINS, &3).unwrap();
        s.add_context(1, "{}").unwrap();
        s.add_fact(1, "{}").unwrap();
        let instance = faro_proto::InstanceId::new("inst_a");
        let old = faro_proto::DeviceId::new("dev_old");
        drop(faro_core::Outbox::open(&dir, &instance, &old).unwrap());

        // Another enrollment is stored by now: nothing changes.
        assert!(!s.clear_enrollment("\"other\"", "marker", &9).unwrap());
        assert_eq!(s.get::<i32>(ENDORSEMENT).unwrap(), Some(1));

        assert!(s.clear_enrollment("\"first\"", "marker", &9).unwrap());
        assert_eq!(s.get::<String>(ENROLLMENT).unwrap(), None);
        assert_eq!(s.get::<i32>(ENDORSEMENT).unwrap(), None);
        assert_eq!(s.get::<i32>(UPDATE_TRUST).unwrap(), Some(2));
        assert_eq!(s.get::<i32>(DOMAINS).unwrap(), Some(3));
        assert_eq!(s.get::<i32>("marker").unwrap(), Some(9));
        assert!(s.context_since(0).unwrap().is_empty());
        assert!(s.facts_between(0, 10).unwrap().is_empty());
        // The outbox starts over, for another device.
        let new = faro_proto::DeviceId::new("dev_new");
        let o = faro_core::Outbox::open(&dir, &instance, &new).unwrap();
        assert_eq!(o.head().unwrap().next_seq, 0);
        drop(o);
        assert!(faro_core::Outbox::open(&dir, &instance, &old).is_err());
    }

    #[test]
    fn records_and_context() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::open(&d.path().join("group")).unwrap();
        assert_eq!(s.get::<u32>("x").unwrap(), None);
        assert!(s.put_new("x", &1u32).unwrap());
        assert!(!s.put_new("x", &2u32).unwrap(), "never replaced");
        assert_eq!(s.get::<u32>("x").unwrap(), Some(1));
        s.put("x", &3u32).unwrap();
        assert_eq!(s.get::<u32>("x").unwrap(), Some(3));
        assert!(!s.swap_flag("f", true).unwrap());
        assert!(s.swap_flag("f", true).unwrap(), "already set");
        assert!(s.swap_flag("f", false).unwrap());
        assert!(!s.swap_flag("f", false).unwrap());
        s.add_context(5, "{}").unwrap();
        s.add_context(9, "[]").unwrap();
        assert_eq!(s.context_since(6).unwrap(), vec![(9, "[]".to_owned())]);
        // A second connection (another process) sees the same records.
        let again = Store::open(&d.path().join("group")).unwrap();
        assert_eq!(again.get::<u32>("x").unwrap(), Some(3));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(database_path(&d.path().join("group")))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
