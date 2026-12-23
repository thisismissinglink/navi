-- Prevent concurrent refresh attempts on the same account.
ALTER TABLE accounts ADD COLUMN refresh_lock_until TEXT;
