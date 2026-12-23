-- Track upstream disabled/restricted account state and when to re-evaluate.
ALTER TABLE accounts ADD COLUMN disabled_reason TEXT;
ALTER TABLE accounts ADD COLUMN next_eval_at TEXT;

CREATE INDEX IF NOT EXISTS accounts_next_eval_at ON accounts(next_eval_at);
