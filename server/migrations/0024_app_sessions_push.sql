-- Faro instance schema v24: sessions held by an app, and push
-- registrations (docs/ALLY-APP-PLAN.md §3).
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps).

-- A session is a browser's (a cookie) or an app's (a bearer token). The two
-- are never accepted in each other's place. `label` is the app's own name
-- for itself ("Faro Ally on Sam's Mac"): shown to the person, never checked.
ALTER TABLE sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'browser'
    CHECK (kind IN ('browser', 'app'));
ALTER TABLE sessions ADD COLUMN label TEXT;

-- A sign-in link an app asked for carries the hash of a verifier only that
-- app holds, so the link signs in that app and nothing else. NULL for a
-- link a browser asked for.
ALTER TABLE magic_links ADD COLUMN app_challenge TEXT;
ALTER TABLE magic_links ADD COLUMN app_label TEXT;

-- Where to wake Faro Ally on a phone. One per app session, and gone with
-- it: signing out, revoking the session, or disabling or deleting the
-- account ends the registration. `handle` is sealed by the push relay and
-- opaque here; the instance never sees the phone's push address.
CREATE TABLE push_registrations (
    session_hash TEXT PRIMARY KEY REFERENCES sessions(id_hash) ON DELETE CASCADE,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    platform     TEXT NOT NULL CHECK (platform IN ('apns', 'fcm')),
    handle       TEXT NOT NULL,
    created_at   BIGINT NOT NULL,
    updated_at   BIGINT NOT NULL,
    last_sent_at BIGINT,
    failures     BIGINT NOT NULL DEFAULT 0   -- consecutive failed sends
);
CREATE INDEX push_registrations_user ON push_registrations(user_id);

-- When a notification's push went out (once, whatever its email does).
ALTER TABLE notifications ADD COLUMN pushed_at BIGINT;
