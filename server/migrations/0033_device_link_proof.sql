-- Faro instance schema v33: link proofs from enrollment (PROTOCOL.md §5.3).
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps).

-- `LinkProof` JSON, as the device sent it when it enrolled: served to the
-- device's owner, whose browser checks it. The instance can't check it.
-- NULL when the device sent none, or enrolled before link proofs.
ALTER TABLE devices ADD COLUMN link_proof TEXT;
