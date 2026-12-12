-- Faro instance schema v29: a member's own notes on items in their
-- activity: resolved (private to them) and a signed explanation sealed to
-- them and their allies (a `GroupMessage` of kind `explanation`).
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps).

-- One row per item the member addressed. `item_key` is the reader's key
-- (`e:{device_id}:{seq}`, `r:{report_id}`, `a:{alert_id}`), also split
-- into columns so the retention pass can drop notes whose item is gone.
CREATE TABLE feed_notes (
    member_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    item_key      TEXT NOT NULL,
    item_type     TEXT NOT NULL CHECK (item_type IN ('e', 'r', 'a')),
    device_id     TEXT,
    seq           BIGINT,
    ref_id        TEXT,
    -- When the member marked it resolved; NULL: not resolved. Only the
    -- member is ever told.
    resolved_at   BIGINT,
    -- `Signed<GroupMessage>` and the sealed body, as the member uploaded
    -- them; NULL: no explanation.
    message_json  TEXT,
    body_json     TEXT,
    explained_at  BIGINT,
    updated_at    BIGINT NOT NULL,
    PRIMARY KEY (member_id, item_key)
);
