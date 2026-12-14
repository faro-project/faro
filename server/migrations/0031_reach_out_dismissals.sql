-- Faro instance schema v31: reach outs a person dismissed (GROUPS.md §8.3).
--
-- A reach out, to someone or from them, is listed on their home page until
-- it is a week old or they dismiss it. The dismissal is kept here, for the
-- account, so every browser and app the person is signed in on agrees. It
-- is private to them: nobody else is told, and it changes nothing for the
-- reach out's other people. `user_id` is the sender or a recipient. Rows go
-- with the reach out (alert retention) and with the account.
--
-- Same portability rules as 0001 (BIGINT/TEXT only, Unix-ms timestamps).

CREATE TABLE reach_out_dismissals (
    reach_out_id TEXT NOT NULL REFERENCES reach_outs(id) ON DELETE CASCADE,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    dismissed_at BIGINT NOT NULL,
    PRIMARY KEY (reach_out_id, user_id)
);
CREATE INDEX reach_out_dismissals_user ON reach_out_dismissals(user_id);
