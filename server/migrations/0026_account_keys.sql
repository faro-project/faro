-- Faro instance schema v26: protocol version 2, one key set for each
-- account (PROTOCOL.md §15).
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps,
-- partial indexes that work on SQLite and Postgres).
--
-- **There is no upgrade from protocol version 1** (§15.11): every safety
-- code, manifest and key changes, so an instance starts again from an empty
-- database. `Db::migrate` refuses to run this (or anything) on a version 1
-- database that has accounts, before changing anything
-- (`DbError::ProtocolV1`). On a database without accounts the tables it
-- drops are empty: every row in them names a user.
--
-- Every column that references `users` must be in
-- `db::repo::deletion::USER_COLUMNS` (DEVELOPMENT.md invariant 6).

-- Version 1's three kinds of key go: member keys, ally keys and the group
-- signing keys of people without member keys.
DROP TABLE participant_sign_keys;
DROP TABLE ally_keys;
DROP TABLE member_keys;

-- One key set for each account (§4.3): the public keys, the binding of the
-- encryption key to the signing key, and the wrapped copies of the seed
-- (§4.3, opaque JSON). At most one live row per account. A replacement
-- (§4.3) marks the live row revoked, drops its wrapped copies (`'{}'`) and
-- adds a new one: revoked rows keep their public keys, so a message an
-- account signed before it replaced its keys can still be checked
-- (`account_keys::keys_at`), and the latest `revoked_at` is when the last
-- replacement happened (the 24-hour limit).
CREATE TABLE account_keys (
    id               TEXT PRIMARY KEY,
    user_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sign_pubkey      TEXT NOT NULL UNIQUE,
    enc_pubkey       TEXT NOT NULL UNIQUE,
    enc_binding_json TEXT NOT NULL,                   -- Signed<MemberEncKeyBinding>
    wrapped_keys     TEXT NOT NULL,                   -- opaque JSON object
    created_at       BIGINT NOT NULL,
    -- The `issued_at_ms` of the last `KeyRewrap` (§4.3), else
    -- `created_at`: a rewrap must be later.
    updated_at       BIGINT NOT NULL,
    revoked_at       BIGINT
);
CREATE UNIQUE INDEX account_keys_live ON account_keys(user_id) WHERE revoked_at IS NULL;
CREATE INDEX account_keys_user ON account_keys(user_id, created_at);

-- `ally_links.endorsement_json` now holds the member's
-- `Signed<PersonEndorsement>` of the ally (§5.1). The column is unchanged.

-- A proposal's label of the sender's key is the `key_id` of their account
-- signing key.
ALTER TABLE alliance_proposals RENAME COLUMN offer_ally_key_id TO offer_key_id;

-- One `PersonEndorsement` (§5.2) for each signer and subject: the signer
-- compared the safety code with the subject. Served to the signer only. A
-- newer one replaces the stored one.
CREATE TABLE person_endorsements (
    signer_id           TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject_sign_pubkey TEXT NOT NULL,
    endorsed_at         BIGINT NOT NULL,
    endorsement_json    TEXT NOT NULL,                -- Signed<PersonEndorsement>
    received_at         BIGINT NOT NULL,
    PRIMARY KEY (signer_id, subject_id)
);
CREATE INDEX person_endorsements_subject ON person_endorsements(subject_id);

-- Key transfers (§4.4): a seed sealed by one of a person's devices to a
-- one-use key of another. `sealed` (base64url) is kept for 5 minutes and
-- set to NULL when it is served or expires; the row itself stays an hour,
-- for the limit of 10 an hour, and the retention worker deletes it after.
-- At most one waiting (sealed, unexpired) transfer per account.
CREATE TABLE key_transfers (
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    id         TEXT NOT NULL,                         -- 32 lowercase hex
    sealed     TEXT,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    served_at  BIGINT,
    PRIMARY KEY (user_id, id)
);
CREATE INDEX key_transfers_created ON key_transfers(user_id, created_at);
CREATE UNIQUE INDEX key_transfers_waiting ON key_transfers(user_id) WHERE sealed IS NOT NULL;
CREATE INDEX key_transfers_expires ON key_transfers(expires_at);

-- An alert that exists only to tell its extra recipient. A member who
-- replaces their keys ends every ally link at once (§4.3): each ally is told
-- through one of these, and the member's feed gets a single ordinary
-- `ally_removed` alert for all of them. These rows are in no feed, and
-- nobody but `extra_recipient_id` is notified of them.
ALTER TABLE alerts ADD COLUMN extra_only BIGINT NOT NULL DEFAULT 0;
