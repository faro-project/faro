-- Faro instance schema v21: the daily-report cadence (#235).
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps).

-- When the instance last stored a report from this device (its own receive
-- time). The liveness monitor raises `upload_stalled` (`reports_lapsed`)
-- when a device that keeps checking in stops sending its daily report. Kept
-- on the device row because retention prunes report rows.
ALTER TABLE devices ADD COLUMN last_report_at BIGINT;

UPDATE devices SET last_report_at =
    (SELECT MAX(r.received_at) FROM reports r WHERE r.device_id = devices.id);

-- The monitor also reads when each device last came back online.
CREATE INDEX liveness_episodes_device ON liveness_episodes(device_id, closed_at);
