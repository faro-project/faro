-- Faro instance schema v30: items in someone else's activity that a reader
-- (an ally of theirs) marked resolved. Private to the reader: neither the
-- member nor their other allies are told. A member's marks on their own
-- activity stay in `feed_notes` (0029).
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps).

CREATE TABLE feed_resolved (
    viewer_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    member_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    item_key     TEXT NOT NULL,
    item_type    TEXT NOT NULL CHECK (item_type IN ('e', 'r', 'a')),
    device_id    TEXT,
    seq          BIGINT,
    ref_id       TEXT,
    resolved_at  BIGINT NOT NULL,
    PRIMARY KEY (viewer_id, member_id, item_key)
);
