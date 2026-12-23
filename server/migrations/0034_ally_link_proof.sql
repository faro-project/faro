-- Faro instance schema v34: the proof an ally made from the member's
-- private invitation link (PROTOCOL.md §5.3).
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps).

-- `LinkProof` as JSON, from the ally, on a pending link only: the instance
-- can't check it and serves it to the member as it came. NULL when the ally
-- sent none, once the link is approved or ended, and after either of the
-- two replaced their keys (the proof was for the old ones).
ALTER TABLE ally_links ADD COLUMN link_proof_json TEXT;
