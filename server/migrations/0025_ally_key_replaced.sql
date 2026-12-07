-- Faro instance schema v25: an ally who replaces a lost key
-- (PROTOCOL.md §4.3, "Replacing a lost ally key").
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps).

-- Replacing the key ends every active link the ally has and starts a
-- pending one in its place, which the member approves again after comparing
-- the new safety code. `rekeyed_at` says a pending (or re-approved) link
-- began that way and when, so the member is shown why it needs approving
-- again. NULL for a link that began with an invitation or a proposal.
ALTER TABLE ally_links ADD COLUMN rekeyed_at BIGINT;
