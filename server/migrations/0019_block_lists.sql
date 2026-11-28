-- Faro instance schema v19: sealed block lists (docs/BLOCKING.md §6.2).
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps).

-- One row per version of a member's block list. `ciphertext` is the JSON of
-- the sealed item (`SealedBlockList.item`); the instance never opens it. The
-- cleartext `version`, `prev_hash` and `hash` repeat what is inside, so the
-- API can check the chain (`version = latest + 1`, `prev_hash = latest.hash`)
-- without keys. The primary key stops two concurrent uploads of one version.
CREATE TABLE block_lists (
    member_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    version     BIGINT NOT NULL CHECK (version >= 1),
    prev_hash   TEXT NOT NULL,                        -- b3:hex, zeros at version 1
    hash        TEXT NOT NULL,                        -- b3:hex of this version
    ciphertext  TEXT NOT NULL,                        -- EncryptedItem JSON
    received_at BIGINT NOT NULL,
    PRIMARY KEY (member_id, version)
);
