-- Quiet hours keep the IANA time zone the browser is in (`America/Chicago`),
-- so the server follows daylight-saving changes itself. `tz_offset_min` stays
-- as the fixed offset for rows saved before this, and as the fallback if the
-- name is one a later server does not know.
ALTER TABLE notification_prefs ADD COLUMN tz_name TEXT;
