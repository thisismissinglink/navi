-- Two-factor authenticator secrets, pending sign-in challenge state, and
-- account cooldowns. Secrets/state are stored encrypted (AES-256-GCM) by navi
-- and never returned.
ALTER TABLE accounts ADD COLUMN totp_secret_enc TEXT;
ALTER TABLE accounts ADD COLUMN pending_challenge_enc TEXT;
ALTER TABLE accounts ADD COLUMN pending_challenge_type TEXT;
ALTER TABLE accounts ADD COLUMN pending_challenge_expires_at TEXT;
ALTER TABLE accounts ADD COLUMN cooldown_until TEXT;
