-- Switch accounts.id to database-assigned INTEGER PRIMARY KEY AUTOINCREMENT
-- and align foreign keys in linkedin_credentials and mail_credentials.

CREATE TABLE _accounts_stage (
  old_id TEXT NOT NULL,
  username TEXT NOT NULL,
  password_enc TEXT NOT NULL,
  proxy TEXT,
  user_agent TEXT,
  enabled INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_refresh_at TEXT,
  last_error TEXT,
  totp_secret_enc TEXT,
  pending_challenge_enc TEXT,
  pending_challenge_type TEXT,
  pending_challenge_expires_at TEXT,
  cooldown_until TEXT,
  disabled_reason TEXT,
  next_eval_at TEXT,
  refresh_lock_until TEXT
);

INSERT INTO _accounts_stage (
  old_id, username, password_enc, proxy, user_agent, enabled,
  created_at, updated_at, last_refresh_at, last_error,
  totp_secret_enc, pending_challenge_enc, pending_challenge_type,
  pending_challenge_expires_at, cooldown_until, disabled_reason,
  next_eval_at, refresh_lock_until
)
SELECT
  id, username, password_enc, proxy, user_agent, enabled,
  created_at, updated_at, last_refresh_at, last_error,
  totp_secret_enc, pending_challenge_enc, pending_challenge_type,
  pending_challenge_expires_at, cooldown_until, disabled_reason,
  next_eval_at, refresh_lock_until
FROM accounts
ORDER BY created_at ASC, rowid ASC;

CREATE TABLE _linkedin_credentials_stage (
  old_account_id TEXT NOT NULL,
  username TEXT NOT NULL,
  password_enc TEXT NOT NULL,
  totp_secret_enc TEXT,
  updated_at TEXT NOT NULL
);

INSERT INTO _linkedin_credentials_stage (old_account_id, username, password_enc, totp_secret_enc, updated_at)
SELECT account_id, username, password_enc, totp_secret_enc, updated_at
FROM linkedin_credentials;

CREATE TABLE _mail_credentials_stage (
  old_account_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  email TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  auth_enc TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

INSERT INTO _mail_credentials_stage (old_account_id, provider, email, host, port, auth_enc, updated_at)
SELECT account_id, provider, email, host, port, auth_enc, updated_at
FROM mail_credentials;

DROP TABLE mail_credentials;
DROP TABLE linkedin_credentials;
DROP TABLE accounts;

CREATE TABLE accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_enc TEXT NOT NULL,
  proxy TEXT,
  user_agent TEXT,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_refresh_at TEXT,
  last_error TEXT,
  totp_secret_enc TEXT,
  pending_challenge_enc TEXT,
  pending_challenge_type TEXT,
  pending_challenge_expires_at TEXT,
  cooldown_until TEXT,
  disabled_reason TEXT,
  next_eval_at TEXT,
  refresh_lock_until TEXT
);

CREATE INDEX accounts_enabled ON accounts(enabled);
CREATE INDEX accounts_next_eval_at ON accounts(next_eval_at);

INSERT INTO accounts (
  username, password_enc, proxy, user_agent, enabled,
  created_at, updated_at, last_refresh_at, last_error,
  totp_secret_enc, pending_challenge_enc, pending_challenge_type,
  pending_challenge_expires_at, cooldown_until, disabled_reason,
  next_eval_at, refresh_lock_until
)
SELECT
  username, password_enc, proxy, user_agent, enabled,
  created_at, updated_at, last_refresh_at, last_error,
  totp_secret_enc, pending_challenge_enc, pending_challenge_type,
  pending_challenge_expires_at, cooldown_until, disabled_reason,
  next_eval_at, refresh_lock_until
FROM _accounts_stage;

CREATE TABLE linkedin_credentials (
  account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  username TEXT NOT NULL UNIQUE,
  password_enc TEXT NOT NULL,
  totp_secret_enc TEXT,
  updated_at TEXT NOT NULL
);

INSERT INTO linkedin_credentials (account_id, username, password_enc, totp_secret_enc, updated_at)
SELECT a.id, l.username, l.password_enc, l.totp_secret_enc, l.updated_at
FROM _linkedin_credentials_stage l
JOIN _accounts_stage s ON s.old_id = l.old_account_id
JOIN accounts a ON a.username = s.username;

CREATE TABLE mail_credentials (
  account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  email TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  auth_enc TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

INSERT INTO mail_credentials (account_id, provider, email, host, port, auth_enc, updated_at)
SELECT a.id, m.provider, m.email, m.host, m.port, m.auth_enc, m.updated_at
FROM _mail_credentials_stage m
JOIN _accounts_stage s ON s.old_id = m.old_account_id
JOIN accounts a ON a.username = s.username;

UPDATE session_versions
   SET session_id = (
     SELECT CAST(a.id AS TEXT)
       FROM _accounts_stage s
       JOIN accounts a ON a.username = s.username
      WHERE s.old_id = session_versions.session_id
   )
 WHERE EXISTS (
   SELECT 1 FROM _accounts_stage s WHERE s.old_id = session_versions.session_id
 );

DROP TABLE _mail_credentials_stage;
DROP TABLE _linkedin_credentials_stage;
DROP TABLE _accounts_stage;
