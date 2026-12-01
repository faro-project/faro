-- Faro instance schema v22: background worker status (#237).
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps).

-- One row per background worker of the running `serve` process, rewritten
-- when it starts. The admin overview and `faro-server doctor` read it to
-- tell an admin that a worker keeps failing or has stopped (the notifier and
-- the liveness monitor are what tell allies about tamper). Only a short
-- error code is stored, never an error's text.
CREATE TABLE worker_status (
    name          TEXT PRIMARY KEY,
    period_ms     BIGINT NOT NULL,
    started_at    BIGINT NOT NULL,
    last_ok_at    BIGINT,
    last_error_at BIGINT,
    last_error    TEXT,
    failures      BIGINT NOT NULL DEFAULT 0,  -- consecutive failed passes
    panics        BIGINT NOT NULL DEFAULT 0,
    updated_at    BIGINT NOT NULL
);
