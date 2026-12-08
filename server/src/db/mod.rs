//! Database access: one code path for SQLite (default) and Postgres.
//!
//! We use sqlx's `Any` driver so the backend is chosen at runtime by
//! `DATABASE_URL`. That constrains the SQL we write, deliberately:
//!
//! * `$1`-style placeholders (SQLite and Postgres both accept them);
//! * only portable column types (BIGINT, TEXT); booleans as BIGINT 0/1;
//! * no compile-time checked `query!` macros (they bind to one backend);
//! * no `$n IS NULL` tests on untyped parameters (Postgres cannot infer them).
//!
//! All repository functions live in submodules and take `impl Executor` /
//! `&mut AnyConnection` so they compose inside transactions.

pub mod migrations;
pub mod repo;

use sqlx::any::{AnyConnectOptions, AnyPoolOptions};
use sqlx::{Any, AnyPool, Executor, Transaction};
use std::str::FromStr;
use std::time::Duration;

/// Which SQL backend a [`Db`] talks to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    Postgres,
}

impl Backend {
    /// The backend a database URL names, or `None` for any other scheme.
    pub fn from_url(url: &str) -> Option<Self> {
        if url.starts_with("sqlite:") {
            Some(Backend::Sqlite)
        } else if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            Some(Backend::Postgres)
        } else {
            None
        }
    }
}

/// What `doctor` and `serve` say about a Postgres database. The beta
/// supports SQLite only: the Postgres code paths are kept and compile-checked
/// ([`migrations`], [`repo`]), but nothing runs them in CI.
pub const POSTGRES_UNSUPPORTED: &str =
    "experimental, not supported in this release (the beta supports SQLite only)";

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("unsupported database URL (expected sqlite: or postgres://)")]
    UnsupportedUrl,
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("migration failed: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("{}", protocol_v1_message(*accounts))]
    ProtocolV1 {
        /// Accounts in the database.
        accounts: i64,
    },
}

/// What the server says when it refuses a protocol version 1 database
/// with accounts ([`Db::migrate`]).
pub fn protocol_v1_message(accounts: i64) -> String {
    format!(
        "this database belongs to Faro protocol version 1 and has {accounts} account(s). This \
         release speaks protocol version 2, which can't use it: there is no upgrade from \
         version 1 (docs/PROTOCOL.md §15.11). Nothing was changed. Start this release with a \
         new, empty database (and have everyone make their accounts and keys again), or keep \
         running a version 1 release on this one"
    )
}

/// A connection pool plus the backend it talks to.
#[derive(Debug, Clone)]
pub struct Db {
    pool: AnyPool,
    backend: Backend,
}

/// Advisory-lock key shared by every write transaction on Postgres ("FARO"
/// in ASCII, so it is recognisable in `pg_locks`).
pub const WRITE_LOCK_KEY: i64 = 0x4641_524F;

const POSTGRES_WRITE_LOCK: &str = "SELECT pg_advisory_xact_lock(1178686031)";

impl Db {
    /// Connect to `url`. For SQLite, applies WAL, foreign keys and a busy
    /// timeout to every pooled connection.
    pub async fn connect(url: &str) -> Result<Db, DbError> {
        sqlx::any::install_default_drivers();
        let backend = Backend::from_url(url).ok_or(DbError::UnsupportedUrl)?;
        let opts = AnyConnectOptions::from_str(url)?;
        let pool = match backend {
            Backend::Sqlite => {
                AnyPoolOptions::new()
                    // SQLite has one writer at a time; a handful of
                    // connections is plenty for concurrent readers.
                    .max_connections(8)
                    .acquire_timeout(Duration::from_secs(30))
                    .after_connect(|conn, _meta| {
                        Box::pin(async move {
                            conn.execute("PRAGMA foreign_keys = ON").await?;
                            conn.execute("PRAGMA busy_timeout = 10000").await?;
                            conn.execute("PRAGMA journal_mode = WAL").await?;
                            conn.execute("PRAGMA synchronous = NORMAL").await?;
                            Ok(())
                        })
                    })
                    .connect_with(opts)
                    .await?
            }
            Backend::Postgres => {
                AnyPoolOptions::new()
                    .max_connections(20)
                    .acquire_timeout(Duration::from_secs(30))
                    .connect_with(opts)
                    .await?
            }
        };
        Ok(Db { pool, backend })
    }

    pub fn pool(&self) -> &AnyPool {
        &self.pool
    }

    pub fn backend(&self) -> Backend {
        self.backend
    }

    /// Apply embedded migrations for this backend.
    ///
    /// **A protocol version 1 database with accounts is refused** before
    /// anything is migrated ([`DbError::ProtocolV1`]): version 2 has no
    /// upgrade from it (PROTOCOL.md §15.11), and its migration drops version
    /// 1's key tables. A fresh database, or a version 1 one nobody has
    /// signed in to yet (its key tables are empty), runs every migration.
    pub async fn migrate(&self) -> Result<(), DbError> {
        if let Some(accounts) = self.protocol_v1_accounts().await? {
            return Err(DbError::ProtocolV1 { accounts });
        }
        let migrator = migrations::migrator(self.backend).await?;
        migrator.run(&self.pool).await?;
        Ok(())
    }

    /// The newest migration applied to this database, or `None` before the
    /// first (no migrations table, or an empty one).
    pub async fn applied_version(&self) -> Result<Option<i64>, sqlx::Error> {
        use sqlx::Row;
        let exists = match self.backend {
            Backend::Sqlite => {
                "SELECT COUNT(*) AS n FROM sqlite_master
                 WHERE type = 'table' AND name = '_sqlx_migrations'"
            }
            Backend::Postgres => {
                "SELECT COUNT(*) AS n FROM information_schema.tables
                 WHERE table_name = '_sqlx_migrations' AND table_schema = current_schema()"
            }
        };
        let n: i64 = sqlx::query(exists)
            .fetch_one(&self.pool)
            .await?
            .try_get("n")?;
        if n == 0 {
            return Ok(None);
        }
        sqlx::query("SELECT MAX(version) AS v FROM _sqlx_migrations")
            .fetch_one(&self.pool)
            .await?
            .try_get("v")
    }

    /// If this is a protocol version 1 database (its newest migration is
    /// below [`migrations::PROTOCOL_V2_FIRST`]) that has accounts, how many.
    /// Reads only.
    pub async fn protocol_v1_accounts(&self) -> Result<Option<i64>, sqlx::Error> {
        use sqlx::Row;
        match self.applied_version().await? {
            Some(v) if v < migrations::PROTOCOL_V2_FIRST => {}
            _ => return Ok(None),
        }
        let n: i64 = sqlx::query("SELECT COUNT(*) AS n FROM users")
            .fetch_one(&self.pool)
            .await?
            .try_get("n")?;
        Ok((n > 0).then_some(n))
    }

    /// Begin a transaction that will write.
    ///
    /// On SQLite this is `BEGIN IMMEDIATE`, taking the write lock up front.
    /// A default (deferred) transaction that reads and then writes can fail
    /// with `SQLITE_BUSY` immediately (without honouring `busy_timeout`) if
    /// another writer committed in between; taking the lock first makes
    /// writers queue politely instead.
    ///
    /// On Postgres a plain `BEGIN` would let two writers both count rows and
    /// both insert (the count-then-insert limits all over the API), because
    /// the default isolation level does not stop that. So the transaction
    /// first takes one transaction-scoped advisory lock, [`WRITE_LOCK_KEY`],
    /// which the next writer waits on until this one commits or rolls back:
    /// the same one-writer-at-a-time behaviour SQLite has, without needing
    /// every caller to retry a serialization failure. Reads and writes made
    /// outside `begin_write` are not covered, as on SQLite. (Postgres is
    /// experimental and this path has not been run against a real server.)
    pub async fn begin_write(&self) -> Result<Transaction<'static, Any>, sqlx::Error> {
        match self.backend {
            Backend::Sqlite => self.pool.begin_with("BEGIN IMMEDIATE").await,
            Backend::Postgres => {
                let mut tx = self.pool.begin().await?;
                sqlx::query(POSTGRES_WRITE_LOCK).execute(&mut *tx).await?;
                Ok(tx)
            }
        }
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }
}

/// BIGINT 0/1 encoding for booleans.
pub fn flag(b: bool) -> i64 {
    i64::from(b)
}

/// Convert a protocol `u64` (seq numbers, lengths) to a BIGINT, rejecting
/// values that do not fit rather than wrapping.
pub fn to_i64(v: u64) -> Option<i64> {
    i64::try_from(v).ok()
}

/// Convert a BIGINT read from the database back to `u64`. Negative values can
/// only come from corruption; treat them as such.
pub fn to_u64(v: i64) -> Result<u64, sqlx::Error> {
    u64::try_from(v).map_err(|_| sqlx::Error::Decode("negative value in unsigned column".into()))
}

#[cfg(test)]
mod write_lock_tests {
    use super::*;

    #[test]
    fn the_lock_statement_uses_the_documented_key() {
        assert!(POSTGRES_WRITE_LOCK.contains(&WRITE_LOCK_KEY.to_string()));
    }
}
