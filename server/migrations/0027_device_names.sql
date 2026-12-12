-- Faro instance schema v27: member-signed device names (PROTOCOL.md §5,
-- `DeviceName`).
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps).

-- `Signed<DeviceName>` JSON, as the member uploaded it: what an ally's feed
-- names the device by. NULL until the member's web app signs one (at
-- approval, or for a device approved before, when they next open their
-- computers page). The plain `name` stays what the device enrolled with.
ALTER TABLE devices ADD COLUMN name_sig TEXT;
