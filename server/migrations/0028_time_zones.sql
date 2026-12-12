-- Faro instance schema v28: a person's own time zone (Settings).
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps).

-- An IANA zone name (`America/New_York`), or NULL to follow the instance's
-- (`instance.time_zone`). A member's computers start each daily report at
-- its midnight, and the web app shows times in it.
ALTER TABLE users ADD COLUMN time_zone TEXT;
