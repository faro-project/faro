-- Faro instance schema v20: device inbox keys (docs/BLOCKING.md §6.1).
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps).

-- The X25519 key a device reads block lists with, signed by the device's own
-- key. One row per device; a device may replace it. The row goes with its
-- device (removal deletes it explicitly; the cascade is the backstop).
CREATE TABLE device_inbox_keys (
    device_id      TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    member_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    inbox_key_json TEXT NOT NULL,                     -- Signed<DeviceInboxKey>
    created_at     BIGINT NOT NULL,                   -- the key's own created_at_ms
    received_at    BIGINT NOT NULL
);
-- The block list version a device reports in its signed heartbeats (the
-- highest it has reported). A version number the instance already sees in
-- plaintext in the heartbeat; it is shown to the member and their allies as
-- "New-Mac has block list 4; the latest is 5" (BLOCKING.md 6.3).
ALTER TABLE devices ADD COLUMN block_list_applied BIGINT;

CREATE INDEX device_inbox_keys_member ON device_inbox_keys(member_id);
