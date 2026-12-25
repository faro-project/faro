//! Embedded schema migrations.
//!
//! The SQL is compiled into the binary (`include_str!`) so a single static
//! binary can create and upgrade its own database: there is nothing to ship
//! alongside it. We implement sqlx's public [`MigrationSource`] rather than
//! using `sqlx::migrate!()` so that no compile-time macros are needed.
//!
//! Every migration so far is portable SQL shared by both backends. If a future
//! migration needs dialect-specific SQL, give it a per-backend variant in
//! `sources` (keeping the same version number and description on both
//! sides) rather than forking the whole list.

use super::Backend;
use sqlx::error::BoxDynError;
use sqlx::migrate::{Migration, MigrationSource, MigrationType, Migrator};
use sqlx::SqlStr;
use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;

/// `(version, description, sql)` for each migration, in order.
fn sources(backend: Backend) -> Vec<(i64, &'static str, &'static str)> {
    match backend {
        Backend::Sqlite | Backend::Postgres => {
            vec![
                (1, "init", include_str!("../../migrations/0001_init.sql")),
                (
                    2,
                    "allies_notifier_liveness",
                    include_str!("../../migrations/0002_allies_notifier_liveness.sql"),
                ),
                (
                    3,
                    "recipient_manifests",
                    include_str!("../../migrations/0003_recipient_manifests.sql"),
                ),
                (
                    4,
                    "liveness_retention_fixes",
                    include_str!("../../migrations/0004_liveness_retention_fixes.sql"),
                ),
                (
                    5,
                    "account_status_alerts",
                    include_str!("../../migrations/0005_account_status_alerts.sql"),
                ),
                (
                    6,
                    "account_deletion",
                    include_str!("../../migrations/0006_account_deletion.sql"),
                ),
                (
                    7,
                    "branding",
                    include_str!("../../migrations/0007_branding.sql"),
                ),
                (
                    8,
                    "admin_log",
                    include_str!("../../migrations/0008_admin_log.sql"),
                ),
                (
                    9,
                    "admin_deletion",
                    include_str!("../../migrations/0009_admin_deletion.sql"),
                ),
                (
                    10,
                    "groups",
                    include_str!("../../migrations/0010_groups.sql"),
                ),
                (
                    11,
                    "alliance_proposals",
                    include_str!("../../migrations/0011_alliance_proposals.sql"),
                ),
                (
                    12,
                    "group_listing_meetings",
                    include_str!("../../migrations/0012_group_listing_meetings.sql"),
                ),
                (
                    13,
                    "group_roster",
                    include_str!("../../migrations/0013_group_roster.sql"),
                ),
                (
                    14,
                    "group_messages",
                    include_str!("../../migrations/0014_group_messages.sql"),
                ),
                (
                    15,
                    "group_sharing",
                    include_str!("../../migrations/0015_group_sharing.sql"),
                ),
                (
                    16,
                    "group_posts",
                    include_str!("../../migrations/0016_group_posts.sql"),
                ),
                (
                    17,
                    "admin_log_settings_detail",
                    include_str!("../../migrations/0017_admin_log_settings_detail.sql"),
                ),
                (
                    18,
                    "alert_repeats",
                    include_str!("../../migrations/0018_alert_repeats.sql"),
                ),
                (
                    19,
                    "block_lists",
                    include_str!("../../migrations/0019_block_lists.sql"),
                ),
                (
                    20,
                    "device_inbox_keys",
                    include_str!("../../migrations/0020_device_inbox_keys.sql"),
                ),
                (
                    21,
                    "report_cadence",
                    include_str!("../../migrations/0021_report_cadence.sql"),
                ),
                (
                    22,
                    "worker_status",
                    include_str!("../../migrations/0022_worker_status.sql"),
                ),
                (
                    23,
                    "quiet_hours_zone",
                    include_str!("../../migrations/0023_quiet_hours_zone.sql"),
                ),
                (
                    24,
                    "app_sessions_push",
                    include_str!("../../migrations/0024_app_sessions_push.sql"),
                ),
                (
                    25,
                    "ally_key_replaced",
                    include_str!("../../migrations/0025_ally_key_replaced.sql"),
                ),
                (
                    PROTOCOL_V2_FIRST,
                    "account_keys",
                    include_str!("../../migrations/0026_account_keys.sql"),
                ),
                (
                    27,
                    "device_names",
                    include_str!("../../migrations/0027_device_names.sql"),
                ),
                (
                    28,
                    "time_zones",
                    include_str!("../../migrations/0028_time_zones.sql"),
                ),
                (
                    29,
                    "feed_notes",
                    include_str!("../../migrations/0029_feed_notes.sql"),
                ),
                (
                    30,
                    "feed_resolved",
                    include_str!("../../migrations/0030_feed_resolved.sql"),
                ),
                (
                    31,
                    "reach_out_dismissals",
                    include_str!("../../migrations/0031_reach_out_dismissals.sql"),
                ),
                (
                    32,
                    "notification_settings",
                    include_str!("../../migrations/0032_notification_settings.sql"),
                ),
                (
                    33,
                    "device_link_proof",
                    include_str!("../../migrations/0033_device_link_proof.sql"),
                ),
                (
                    34,
                    "ally_link_proof",
                    include_str!("../../migrations/0034_ally_link_proof.sql"),
                ),
            ]
        }
    }
}

/// The first migration of protocol version 2 (PROTOCOL.md §15). A database
/// whose newest applied migration is below it was made by protocol
/// version 1, which has no upgrade path (§15.11): [`super::Db::migrate`]
/// refuses one that has accounts.
pub const PROTOCOL_V2_FIRST: i64 = 26;

/// Number of embedded migrations for `backend` (for `doctor`).
pub fn count(backend: Backend) -> i64 {
    i64::try_from(sources(backend).len()).unwrap_or(i64::MAX)
}

/// The embedded migrations for a backend, up to and including a version.
#[derive(Debug, Clone, Copy)]
struct Embedded(Backend, i64);

type ResolveFuture = Pin<Box<dyn Future<Output = Result<Vec<Migration>, BoxDynError>> + Send>>;

impl MigrationSource<'static> for Embedded {
    fn resolve(self) -> ResolveFuture {
        let migrations = sources(self.0)
            .into_iter()
            .filter(|(version, _, _)| *version <= self.1)
            .map(|(version, desc, sql)| {
                Migration::new(
                    version,
                    Cow::Borrowed(desc),
                    MigrationType::Simple,
                    SqlStr::from_static(sql),
                    false,
                )
            })
            .collect();
        Box::pin(async move { Ok(migrations) })
    }
}

pub async fn migrator(backend: Backend) -> Result<Migrator, sqlx::migrate::MigrateError> {
    Migrator::new(Embedded(backend, i64::MAX)).await
}

/// The migrations up to and including `version`: a database as an older
/// release left it, for tests.
#[cfg(test)]
pub(crate) async fn migrator_upto(
    backend: Backend,
    version: i64,
) -> Result<Migrator, sqlx::migrate::MigrateError> {
    Migrator::new(Embedded(backend, version)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_strictly_increase() {
        for b in [Backend::Sqlite, Backend::Postgres] {
            let v: Vec<i64> = sources(b).iter().map(|s| s.0).collect();
            assert!(v.windows(2).all(|w| w[0] < w[1]));
            assert!(v.iter().all(|&x| x > 0));
        }
    }

    /// Migration 16 rebuilds `reach_outs` to widen its `audience` CHECK.
    /// SQLite enforces foreign keys, so dropping the parent must not cascade
    /// over `reach_out_recipients`: rows, answers, links and indexes survive.
    #[tokio::test]
    async fn rebuilding_reach_outs_keeps_its_data() {
        use sqlx::{Connection, Row};
        let mut conn = sqlx::SqliteConnection::connect("sqlite::memory:")
            .await
            .expect("in-memory sqlite");
        sqlx::query("PRAGMA foreign_keys = ON")
            .execute(&mut conn)
            .await
            .unwrap();
        let all = sources(Backend::Sqlite);
        let at = all.iter().position(|m| m.0 == 16).unwrap();
        let before = &all[..at];
        for (_, _, sql) in before {
            sqlx::raw_sql(*sql).execute(&mut conn).await.unwrap();
        }
        for sql in [
            "INSERT INTO users (id, email, display_name, created_at)
             VALUES ('usr_a', 'a@x', 'A', 1), ('usr_b', 'b@x', 'B', 1)",
            "INSERT INTO accountability_groups (id, name, created_at) VALUES ('g1', 'G', 1)",
            "INSERT INTO group_messages (id, kind, author_id, group_id, message_json, created_at)
             VALUES ('m1', 'reach_out', 'usr_a', 'g1', '{}', 1)",
            "INSERT INTO reach_outs (id, sender_id, group_id, audience, created_at, sig, blob_ref)
             VALUES ('r1', 'usr_a', 'g1', 'people', 10, 'sig', 'm1'),
                    ('r2', 'usr_a', NULL, 'allies', 20, NULL, NULL)",
            "INSERT INTO reach_out_recipients (reach_out_id, recipient_id, answered_at, answer)
             VALUES ('r1', 'usr_b', 15, 'call'), ('r2', 'usr_b', NULL, NULL)",
        ] {
            sqlx::query(sql).execute(&mut conn).await.unwrap();
        }

        sqlx::raw_sql(all[at].2).execute(&mut conn).await.unwrap();

        let rows =
            sqlx::query("SELECT id, audience, group_id, blob_ref, sig FROM reach_outs ORDER BY id")
                .fetch_all(&mut conn)
                .await
                .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get::<String, _>("audience"), "people");
        assert_eq!(
            rows[0].get::<Option<String>, _>("blob_ref").as_deref(),
            Some("m1")
        );
        assert_eq!(
            rows[0].get::<Option<String>, _>("group_id").as_deref(),
            Some("g1")
        );
        let rec = sqlx::query(
            "SELECT reach_out_id, answered_at, answer FROM reach_out_recipients
             ORDER BY reach_out_id",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap();
        assert_eq!(rec.len(), 2);
        assert_eq!(rec[0].get::<Option<i64>, _>("answered_at"), Some(15));
        assert_eq!(
            rec[0].get::<Option<String>, _>("answer").as_deref(),
            Some("call")
        );
        assert_eq!(rec[1].get::<Option<String>, _>("answer"), None);

        // The new audience is allowed, a bad one isn't, the links still
        // cascade, and the helper tables and indexes are as they were.
        sqlx::query(
            "INSERT INTO reach_outs (id, sender_id, group_id, audience, created_at)
             VALUES ('r3', 'usr_a', 'g1', 'group', 30)",
        )
        .execute(&mut conn)
        .await
        .unwrap();
        assert!(sqlx::query(
            "INSERT INTO reach_outs (id, sender_id, audience, created_at)
             VALUES ('r4', 'usr_a', 'everyone', 30)"
        )
        .execute(&mut conn)
        .await
        .is_err());
        sqlx::query("DELETE FROM reach_outs WHERE id = 'r1'")
            .execute(&mut conn)
            .await
            .unwrap();
        let left: i64 = sqlx::query("SELECT COUNT(*) AS n FROM reach_out_recipients")
            .fetch_one(&mut conn)
            .await
            .unwrap()
            .get("n");
        assert_eq!(left, 1, "deleting a reach out deletes its recipients");
        let names: Vec<String> = sqlx::query(
            "SELECT name FROM sqlite_master WHERE tbl_name IN ('reach_outs', 'reach_out_recipients')
               AND type = 'index' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get("name"))
        .collect();
        assert_eq!(
            names,
            [
                "reach_out_recipients_recipient",
                "reach_outs_created",
                "reach_outs_sender"
            ]
        );
        let leftovers: i64 = sqlx::query(
            "SELECT COUNT(*) AS n FROM sqlite_master
             WHERE name IN ('reach_outs_new', 'reach_out_recipients_save')",
        )
        .fetch_one(&mut conn)
        .await
        .unwrap()
        .get("n");
        assert_eq!(leftovers, 0);
    }

    async fn table_names(db: &crate::db::Db) -> Vec<String> {
        use sqlx::Row;
        sqlx::query("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .fetch_all(db.pool())
            .await
            .unwrap()
            .iter()
            .map(|r| r.get("name"))
            .collect()
    }

    /// A fresh database gets the version 2 tables and none of version 1's
    /// key tables.
    #[tokio::test]
    async fn fresh_database_is_protocol_2() {
        let dir = tempfile::tempdir().unwrap();
        let url = crate::config::sqlite_url_for(&dir.path().join("f.db"));
        let db = crate::db::Db::connect(&url).await.unwrap();
        assert_eq!(db.protocol_v1_accounts().await.unwrap(), None);
        db.migrate().await.unwrap();
        let last = sources(Backend::Sqlite).last().unwrap().0;
        assert_eq!(db.applied_version().await.unwrap(), Some(last));
        let tables = table_names(&db).await;
        for t in ["account_keys", "person_endorsements", "key_transfers"] {
            assert!(tables.iter().any(|n| n == t), "missing {t}");
        }
        for t in ["member_keys", "ally_keys", "participant_sign_keys"] {
            assert!(!tables.iter().any(|n| n == t), "{t} is still there");
        }
        // Running it again is a no-op, and a version 2 database with
        // accounts starts.
        sqlx::query(
            "INSERT INTO users (id, email, display_name, created_at)
             VALUES ('usr_a', 'a@x', 'A', 1)",
        )
        .execute(db.pool())
        .await
        .unwrap();
        db.migrate().await.unwrap();
        assert_eq!(db.protocol_v1_accounts().await.unwrap(), None);
    }

    /// A version 1 database with accounts is refused before anything is
    /// migrated, with a message that says what to do; one without accounts
    /// moves to version 2.
    #[tokio::test]
    async fn protocol_1_database_with_accounts_is_refused_untouched() {
        use sqlx::Row;
        let dir = tempfile::tempdir().unwrap();
        let url = crate::config::sqlite_url_for(&dir.path().join("v1.db"));
        let db = crate::db::Db::connect(&url).await.unwrap();
        migrator_upto(Backend::Sqlite, PROTOCOL_V2_FIRST - 1)
            .await
            .unwrap()
            .run(db.pool())
            .await
            .unwrap();
        assert_eq!(
            db.applied_version().await.unwrap(),
            Some(PROTOCOL_V2_FIRST - 1)
        );
        // Without accounts there is nothing to lose: it is not refused.
        assert_eq!(db.protocol_v1_accounts().await.unwrap(), None);
        for sql in [
            "INSERT INTO users (id, email, display_name, created_at)
             VALUES ('usr_a', 'a@x', 'A', 1), ('usr_b', 'b@x', 'B', 1)",
            "INSERT INTO member_keys (user_id, sign_pubkey, enc_pubkey, enc_binding_json,
                 wrapped_sign_key, wrapped_enc_key, recovery_wrapped, created_at, updated_at)
             VALUES ('usr_a', 's', 'e', '{}', '{}', '{}', '{}', 1, 1)",
        ] {
            sqlx::query(sql).execute(db.pool()).await.unwrap();
        }
        let before = table_names(&db).await;

        let err = db.migrate().await.unwrap_err();
        assert!(
            matches!(err, crate::db::DbError::ProtocolV1 { accounts: 2 }),
            "{err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("protocol version 1"), "{msg}");
        assert!(msg.contains("2 account(s)"), "{msg}");
        assert!(msg.contains("Nothing was changed"), "{msg}");
        assert!(msg.contains("new, empty database"), "{msg}");

        // Nothing changed: the same tables, the same migrations, the old
        // keys still there.
        assert_eq!(table_names(&db).await, before);
        assert_eq!(
            db.applied_version().await.unwrap(),
            Some(PROTOCOL_V2_FIRST - 1)
        );
        let keys: i64 = sqlx::query("SELECT COUNT(*) AS n FROM member_keys")
            .fetch_one(db.pool())
            .await
            .unwrap()
            .get("n");
        assert_eq!(keys, 1);
        // Refused every time, not only the first.
        assert!(matches!(
            db.migrate().await,
            Err(crate::db::DbError::ProtocolV1 { accounts: 2 })
        ));
    }

    /// Migration 32 moves per-member preferences to one default, exceptions
    /// and one set of quiet hours, with push a choice of its own. Starting
    /// from rows as version 31 stored them, every pair still gets the same
    /// email modes and the same pushes (then: a push wherever the email was
    /// immediate), rows that only repeated the built-in defaults follow the
    /// default, and quiet hours collapse by the documented rule.
    #[tokio::test]
    async fn notification_settings_keep_everyones_delivery() {
        use crate::db::repo::notifications as notif;
        use crate::notify::policy::{default_mode, Mode, QuietHours};
        use faro_proto::{Urgency, UserId};
        use sqlx::Row;
        let dir = tempfile::tempdir().unwrap();
        let url = crate::config::sqlite_url_for(&dir.path().join("v31.db"));
        let db = crate::db::Db::connect(&url).await.unwrap();
        migrator_upto(Backend::Sqlite, 31)
            .await
            .unwrap()
            .run(db.pool())
            .await
            .unwrap();
        // (user, member, urgency, mode, quiet start, end, offset, zone)
        type Old = (
            &'static str,
            &'static str,
            &'static str,
            &'static str,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<&'static str>,
        );
        let chicago = Some("America/Chicago");
        let old: &[Old] = &[
            // Ann about herself: only the defaults, with quiet hours.
            (
                "usr_a",
                "usr_a",
                "urgent",
                "immediate",
                Some(1320),
                Some(420),
                Some(-360),
                chicago,
            ),
            (
                "usr_a",
                "usr_a",
                "normal",
                "digest",
                Some(1320),
                Some(420),
                Some(-360),
                chicago,
            ),
            (
                "usr_a",
                "usr_a",
                "none",
                "off",
                Some(1320),
                Some(420),
                Some(-360),
                chicago,
            ),
            // Ann about Bea: something else, and other quiet hours.
            (
                "usr_a",
                "usr_b",
                "urgent",
                "digest",
                Some(1380),
                Some(360),
                Some(0),
                None,
            ),
            (
                "usr_a",
                "usr_b",
                "normal",
                "immediate",
                Some(1380),
                Some(360),
                Some(0),
                None,
            ),
            (
                "usr_a",
                "usr_b",
                "none",
                "off",
                Some(1380),
                Some(360),
                Some(0),
                None,
            ),
            // Cal, an ally only: defaults about Bea, an exception about Dee,
            // quiet hours on both. Bea's id is lower.
            (
                "usr_c",
                "usr_d",
                "urgent",
                "off",
                Some(1200),
                Some(240),
                Some(60),
                None,
            ),
            (
                "usr_c",
                "usr_d",
                "normal",
                "digest",
                Some(1200),
                Some(240),
                Some(60),
                None,
            ),
            (
                "usr_c",
                "usr_d",
                "none",
                "digest",
                Some(1200),
                Some(240),
                Some(60),
                None,
            ),
            (
                "usr_c",
                "usr_b",
                "urgent",
                "immediate",
                Some(1260),
                Some(300),
                None,
                None,
            ),
            (
                "usr_c",
                "usr_b",
                "normal",
                "digest",
                Some(1260),
                Some(300),
                None,
                None,
            ),
            (
                "usr_c",
                "usr_b",
                "none",
                "off",
                Some(1260),
                Some(300),
                None,
                None,
            ),
            // Eve: one row only, no quiet hours.
            ("usr_e", "usr_b", "urgent", "off", None, None, None, None),
            // Fay, without quiet hours on her own rows: Bea's
            // come next.
            ("usr_f", "usr_f", "urgent", "digest", None, None, None, None),
            (
                "usr_f",
                "usr_b",
                "urgent",
                "immediate",
                Some(60),
                Some(120),
                Some(0),
                None,
            ),
        ];
        for id in ["usr_a", "usr_b", "usr_c", "usr_d", "usr_e", "usr_f"] {
            sqlx::query(
                "INSERT INTO users (id, email, display_name, created_at) VALUES ($1, $2, $1, 1)",
            )
            .bind(id)
            .bind(format!("{id}@x"))
            .execute(db.pool())
            .await
            .unwrap();
        }
        for (user, member, u, mode, start, end, tz, name) in old {
            sqlx::query(
                "INSERT INTO notification_prefs (user_id, member_id, urgency, channel, mode,
                     quiet_start_min, quiet_end_min, tz_offset_min, tz_name)
                 VALUES ($1, $2, $3, 'email', $4, $5, $6, $7, $8)",
            )
            .bind(*user)
            .bind(*member)
            .bind(*u)
            .bind(*mode)
            .bind(*start)
            .bind(*end)
            .bind(*tz)
            .bind(name.map(str::to_owned))
            .execute(db.pool())
            .await
            .unwrap();
        }
        // A row for the channel nothing ever read.
        sqlx::query(
            "INSERT INTO notification_prefs (user_id, member_id, urgency, channel, mode)
             VALUES ('usr_e', 'usr_d', 'urgent', 'web_push', 'off')",
        )
        .execute(db.pool())
        .await
        .unwrap();
        // Queued notifications: pending immediate (owed a push), pushed,
        // in the digest, sent.
        for (id, status, mode, pushed) in [
            ("n1", "pending", "immediate", None),
            ("n2", "pending", "immediate", Some(5)),
            ("n3", "pending", "digest", None),
            ("n4", "sent", "immediate", None),
        ] {
            sqlx::query(
                "INSERT INTO notifications (id, recipient_id, channel, urgency, status,
                     created_at, mode, due_at, next_attempt_at, pushed_at)
                 VALUES ($1, 'usr_a', 'email', 'urgent', $2, 1, $3, 7, 7, $4)",
            )
            .bind(id)
            .bind(status)
            .bind(mode)
            .bind(pushed)
            .execute(db.pool())
            .await
            .unwrap();
        }

        db.migrate().await.unwrap();

        // Every pair: the same email modes, push exactly where the email
        // was immediate. Pairs with no rows had the built-in defaults.
        let pool = db.pool();
        let people = ["usr_a", "usr_b", "usr_c", "usr_d", "usr_e", "usr_f"];
        for user in people {
            for member in people {
                let c = notif::choices_for(pool, &UserId::new(user), &UserId::new(member))
                    .await
                    .unwrap();
                for u in [Urgency::Urgent, Urgency::Normal, Urgency::None] {
                    let was = old
                        .iter()
                        .find(|o| o.0 == user && o.1 == member && o.2 == u.as_str())
                        .map_or(default_mode(u), |o| Mode::parse(o.3).unwrap());
                    let now = c.get(u);
                    assert_eq!(now.email, was, "{user} about {member}, {u}");
                    assert_eq!(
                        now.push,
                        was == Mode::Immediate,
                        "{user} about {member}, {u}: push"
                    );
                }
            }
        }
        // Rows that only repeated the defaults left no exception.
        let exceptions: Vec<(String, String)> = sqlx::query(
            "SELECT DISTINCT user_id, member_id FROM notification_exceptions
             ORDER BY user_id, member_id",
        )
        .fetch_all(pool)
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get("user_id"), r.get("member_id")))
        .collect();
        let pairs = |v: &[(&str, &str)]| -> Vec<(String, String)> {
            v.iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect()
        };
        assert_eq!(
            exceptions,
            pairs(&[
                ("usr_a", "usr_b"),
                ("usr_c", "usr_d"),
                ("usr_e", "usr_b"),
                ("usr_f", "usr_f")
            ])
        );
        let n: i64 = sqlx::query("SELECT COUNT(*) AS n FROM notification_exceptions")
            .fetch_one(pool)
            .await
            .unwrap()
            .get("n");
        assert_eq!(n, 12, "each exception has all three urgencies");
        let n: i64 = sqlx::query("SELECT COUNT(*) AS n FROM notification_defaults")
            .fetch_one(pool)
            .await
            .unwrap()
            .get("n");
        assert_eq!(n, 0, "everyone starts on the built-in default");

        // Quiet hours: one set each. Ann's own; Cal's from Bea (lowest
        // id), the missing offset as 0; Eve none; Fay's own rows had none,
        // so Bea's.
        let q = |user: &'static str| {
            let pool = pool.clone();
            async move { notif::get_quiet(&pool, &UserId::new(user)).await.unwrap() }
        };
        assert_eq!(
            q("usr_a").await,
            Some(QuietHours {
                start_min: 1320,
                end_min: 420,
                tz_offset_min: -360,
                time_zone: Some("America/Chicago".into())
            })
        );
        assert_eq!(
            q("usr_c").await,
            Some(QuietHours {
                start_min: 1260,
                end_min: 300,
                tz_offset_min: 0,
                time_zone: None
            })
        );
        assert_eq!(q("usr_e").await, None);
        assert_eq!(q("usr_f").await.map(|q| q.start_min), Some(60));
        assert_eq!(q("usr_b").await, None);

        // Queued notifications keep their push.
        let owed: Vec<String> =
            sqlx::query("SELECT id FROM notifications WHERE push_due_at IS NOT NULL ORDER BY id")
                .fetch_all(pool)
                .await
                .unwrap()
                .iter()
                .map(|r| r.get("id"))
                .collect();
        assert_eq!(owed, ["n1"]);
        let due: i64 = sqlx::query("SELECT push_due_at FROM notifications WHERE id = 'n1'")
            .fetch_one(pool)
            .await
            .unwrap()
            .get("push_due_at");
        assert_eq!(due, 7);
        assert!(!table_names(&db)
            .await
            .iter()
            .any(|t| t == "notification_prefs"));
    }

    #[test]
    fn schema_stays_portable() {
        // Guard against SQLite-only or Postgres-only constructs creeping in.
        for (_, _, sql) in sources(Backend::Sqlite) {
            let code: String = sql
                .lines()
                .map(|l| l.split("--").next().unwrap_or(""))
                .collect::<Vec<_>>()
                .join("\n")
                .to_ascii_uppercase();
            let words: Vec<&str> = code
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .collect();
            for banned in [
                "AUTOINCREMENT",
                "SERIAL",
                "BIGSERIAL",
                "BLOB",
                "BYTEA",
                "BOOLEAN",
                "JSONB",
                "ROWID",
                "TIMESTAMPTZ",
                "INTEGER",
            ] {
                assert!(!words.contains(&banned), "non-portable SQL: {banned}");
            }
        }
    }
}
