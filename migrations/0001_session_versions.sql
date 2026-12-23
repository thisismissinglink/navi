-- SQLite schema for the versioned session pool.
--
-- Link reads rows where valid = 1; only navi writes new versions.
--
-- Example manual insert:
--   INSERT INTO session_versions (session_id, payload)
--   VALUES (
--     'acct-1',
--     '{"id":"acct-1","li_at":"<li_at>","jsessionid":"<jsessionid>"}'
--   );

CREATE TABLE IF NOT EXISTS session_versions (
  version_id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL,
  payload TEXT,
  valid INTEGER NOT NULL DEFAULT 1 CHECK (valid IN (0, 1)),
  imported_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  last_seen_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  invalidated_at TEXT,
  CONSTRAINT session_versions_valid_payload CHECK (valid = 0 OR payload IS NOT NULL)
);

CREATE UNIQUE INDEX IF NOT EXISTS session_versions_one_valid
  ON session_versions(session_id) WHERE valid = 1;

CREATE INDEX IF NOT EXISTS session_versions_order
  ON session_versions(session_id, version_id DESC);

CREATE INDEX IF NOT EXISTS session_versions_list_order
  ON session_versions(valid, imported_at DESC, version_id DESC);
