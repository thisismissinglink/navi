-- Normalize credentials into dedicated 1:1 tables per account:
-- - accounts: user metadata, runtime state, challenges, cooldowns
-- - linkedin_credentials: encrypted LinkedIn login + optional TOTP secret
-- - mail_credentials: encrypted mail provider credentials for email PIN challenges
CREATE TABLE IF NOT EXISTS linkedin_credentials (
  account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  username TEXT NOT NULL UNIQUE,
  password_enc TEXT NOT NULL,
  totp_secret_enc TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mail_credentials (
  account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  email TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  auth_enc TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- Backfill existing accounts into linkedin_credentials idempotently.
INSERT OR IGNORE INTO linkedin_credentials (account_id, username, password_enc, totp_secret_enc, updated_at)
SELECT id, username, password_enc, totp_secret_enc, updated_at
  FROM accounts;
