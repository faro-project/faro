-- Faro instance schema v32: one notification default per person, with an
-- exception for any one person they hear about, one set of quiet hours,
-- and push as a choice of its own (ARCHITECTURE.md §5.4).
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps).
--
-- Until now `notification_prefs` held, for each (person, member) pair, an
-- email mode per urgency and quiet hours repeated on every row, and a push
-- went out whenever the email mode was `immediate`. This moves everything
-- across so that nobody's delivery changes by upgrading:
--
-- * Each pair whose rows say anything but the built-in defaults (urgent
--   `immediate`, normal `digest`, none `off`) becomes an exception for that
--   member, with all three urgencies (a missing row takes the built-in
--   default, as it did) and push on exactly where the email mode is
--   `immediate`. A pair whose rows only repeat the built-in defaults becomes
--   "follows the default": the built-in default gives the same emails and,
--   with push on for urgent only, the same pushes.
-- * Quiet hours collapse into one set per person. The rule: the quiet hours
--   on the person's rows about themself, if those have quiet hours;
--   otherwise those of the member, lowest member id first, whose rows have
--   them. A person who had quiet hours anywhere keeps quiet hours. Someone
--   whose quiet hours differed between members now has one set for all of
--   them: that is the one change an upgrade can make, and it only ever
--   holds a notification, never drops one.
-- * Notifications already queued keep their push: a pending immediate one
--   not yet pushed is owed one (`push_due_at`).
--
-- `channel = 'web_push'` rows were never written or read, and are dropped
-- with the table.

-- The person's default, per urgency. A missing row is the built-in default.
CREATE TABLE notification_defaults (
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    urgency    TEXT NOT NULL CHECK (urgency IN ('none', 'normal', 'urgent')),
    email_mode TEXT NOT NULL CHECK (email_mode IN ('immediate', 'digest', 'off')),
    push       BIGINT NOT NULL CHECK (push IN (0, 1)),
    PRIMARY KEY (user_id, urgency)
);

-- An exception: how `user_id` hears about `member_id` (themself included)
-- instead of the default. Always all three urgencies.
CREATE TABLE notification_exceptions (
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    member_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    urgency    TEXT NOT NULL CHECK (urgency IN ('none', 'normal', 'urgent')),
    email_mode TEXT NOT NULL CHECK (email_mode IN ('immediate', 'digest', 'off')),
    push       BIGINT NOT NULL CHECK (push IN (0, 1)),
    PRIMARY KEY (user_id, member_id, urgency)
);
CREATE INDEX notification_exceptions_member ON notification_exceptions(member_id);

-- The person's one set of quiet hours: they hold emails and pushes alike.
-- Columns as `notification_prefs` had them (0001, 0002, 0023).
CREATE TABLE notification_quiet_hours (
    user_id       TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    start_min     BIGINT NOT NULL,
    end_min       BIGINT NOT NULL,
    tz_offset_min BIGINT NOT NULL,
    tz_name       TEXT
);

INSERT INTO notification_exceptions (user_id, member_id, urgency, email_mode, push)
SELECT pairs.user_id, pairs.member_id, d.urgency,
       COALESCE(p.mode, d.builtin),
       CASE WHEN COALESCE(p.mode, d.builtin) = 'immediate' THEN 1 ELSE 0 END
FROM (SELECT DISTINCT user_id, member_id FROM notification_prefs
      WHERE channel = 'email'
        AND ((urgency = 'urgent' AND mode <> 'immediate')
          OR (urgency = 'normal' AND mode <> 'digest')
          OR (urgency = 'none' AND mode <> 'off'))) pairs
CROSS JOIN (SELECT 'urgent' AS urgency, 'immediate' AS builtin
            UNION ALL SELECT 'normal', 'digest'
            UNION ALL SELECT 'none', 'off') d
LEFT JOIN notification_prefs p
       ON p.user_id = pairs.user_id AND p.member_id = pairs.member_id
      AND p.urgency = d.urgency AND p.channel = 'email';

INSERT INTO notification_quiet_hours (user_id, start_min, end_min, tz_offset_min, tz_name)
SELECT p.user_id, p.quiet_start_min, p.quiet_end_min, COALESCE(p.tz_offset_min, 0), p.tz_name
FROM notification_prefs p
WHERE p.channel = 'email'
  AND p.quiet_start_min IS NOT NULL AND p.quiet_end_min IS NOT NULL
  AND p.member_id = (
        SELECT q.member_id FROM notification_prefs q
        WHERE q.user_id = p.user_id AND q.channel = 'email'
          AND q.quiet_start_min IS NOT NULL AND q.quiet_end_min IS NOT NULL
        ORDER BY CASE WHEN q.member_id = q.user_id THEN 0 ELSE 1 END, q.member_id
        LIMIT 1)
  AND p.urgency = (
        SELECT MIN(r.urgency) FROM notification_prefs r
        WHERE r.user_id = p.user_id AND r.member_id = p.member_id AND r.channel = 'email'
          AND r.quiet_start_min IS NOT NULL AND r.quiet_end_min IS NOT NULL);

DROP TABLE notification_prefs;

-- A push this notification still owes, from this time on (quiet hours move
-- it). NULL: none is owed, because none was wanted or it went out
-- (`pushed_at`). One owed by a pending immediate email goes out with that
-- email; any other goes out on its own (`crate::notify::send_pushes`).
ALTER TABLE notifications ADD COLUMN push_due_at BIGINT;
UPDATE notifications SET push_due_at = due_at
WHERE status = 'pending' AND mode = 'immediate' AND pushed_at IS NULL;
CREATE INDEX notifications_push_due ON notifications(push_due_at);
-- The last push to a person, for the limit on pushes that ride no email.
CREATE INDEX notifications_recipient_pushed ON notifications(recipient_id, pushed_at);
