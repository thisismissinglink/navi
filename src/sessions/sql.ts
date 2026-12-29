import type { SqlDatabaseLike } from "../db/types.js";
import { NaviError } from "../navi-error.js";
import type { SessionStore } from "./store.js";
import type { PublishResult, SessionVersionMeta, StoredSession } from "./types.js";
import {
  canonicalSession,
  normalizeStoredSession,
  sessionPayload,
  validateSessions,
} from "./types.js";

interface LatestFullRow {
  version_id: number;
  payload: string | null;
  valid: number;
}

interface LatestMetaRow extends VersionRow {
  has_payload: number;
}

interface VersionRow {
  version_id: number;
  session_id: string;
  valid: number;
  imported_at: string;
  last_seen_at: string;
  invalidated_at: string | null;
}

function toVersionMeta(row: VersionRow): SessionVersionMeta {
  return {
    version_id: Number(row.version_id),
    session_id: row.session_id,
    valid: row.valid === 1,
    imported_at: row.imported_at,
    last_seen_at: row.last_seen_at,
    invalidated_at: row.invalidated_at,
  };
}

/**
 * Versioned session store shared with link:
 * - identical payload -> only last_seen_at moves;
 * - changed payload -> old valid version is invalidated and a new one is inserted;
 * - a manually disabled session stays disabled through its next version.
 */
export class SqlSessionStore implements SessionStore {
  constructor(
    private readonly db: SqlDatabaseLike,
    private readonly now: () => string = () => new Date().toISOString(),
  ) {}

  async publish(sessions: StoredSession[]): Promise<PublishResult> {
    validateSessions(sessions);
    const result: PublishResult = { kept: 0, rotated: 0, inserted: 0 };
    for (const session of sessions) {
      const id = session.id.trim();
      const payload = sessionPayload(session);
      const existing = await this.latestFull(id);

      if (existing) {
        const stored = normalizeStoredSession(existing.payload, id);
        if (stored && sessionPayload(stored) === payload) {
          try {
            await this.db
              .prepare("UPDATE session_versions SET last_seen_at = ? WHERE version_id = ?")
              .bind(this.now(), existing.version_id)
              .run();
          } catch {
            throw new NaviError("session_store_error", "could not touch the session store", 500);
          }
          result.kept++;
          continue;
        }

        const now = this.now();
        const newValid = existing.valid === 1 ? 1 : 0;
        const statements = [];
        if (existing.valid === 1) {
          statements.push(
            this.db
              .prepare(
                "UPDATE session_versions SET valid = 0, invalidated_at = ? WHERE session_id = ? AND valid = 1",
              )
              .bind(now, id),
          );
        }
        statements.push(
          this.db
            .prepare(
              `INSERT INTO session_versions
                 (session_id, payload, valid, imported_at, last_seen_at, invalidated_at)
               VALUES (?, ?, ?, ?, ?, ?)`,
            )
            .bind(id, payload, newValid, now, now, newValid === 1 ? null : now),
        );
        try {
          await this.db.batch(statements);
        } catch {
          throw new NaviError("session_store_error", "could not rotate the session store", 500);
        }
        if (existing.valid === 1) result.rotated++;
        result.inserted++;
        continue;
      }

      const now = this.now();
      try {
        await this.db
          .prepare(
            `INSERT INTO session_versions
               (session_id, payload, valid, imported_at, last_seen_at, invalidated_at)
             VALUES (?, ?, 1, ?, ?, NULL)`,
          )
          .bind(id, payload, now, now)
          .run();
      } catch {
        throw new NaviError("session_store_error", "could not insert into the session store", 500);
      }
      result.inserted++;
    }
    return result;
  }

  async list(onlyValid = true): Promise<SessionVersionMeta[]> {
    try {
      const result = await this.db
        .prepare(
          `SELECT version_id, session_id, valid, imported_at, last_seen_at, invalidated_at
             FROM session_versions
            WHERE valid = ?
            ORDER BY imported_at DESC, version_id DESC`,
        )
        .bind(onlyValid ? 1 : 0)
        .all<VersionRow>();
      return (result.results ?? []).map(toVersionMeta);
    } catch {
      throw new NaviError("session_store_error", "could not list sessions", 500);
    }
  }

  async countValid(): Promise<number> {
    try {
      const row = await this.db
        .prepare("SELECT COUNT(*) AS count FROM session_versions WHERE valid = 1")
        .first<{ count: number }>();
      return Number(row?.count ?? 0);
    } catch {
      throw new NaviError("session_store_error", "could not count valid sessions", 500);
    }
  }

  /** Returns the latest stored session only when it is currently valid. */
  async getValid(sessionId: string): Promise<StoredSession | null> {
    const id = sessionId.trim();
    const latest = await this.latestFull(id);
    if (!latest || latest.valid !== 1 || latest.payload === null) return null;
    return normalizeStoredSession(latest.payload, id);
  }

  /** Returns metadata for the latest version of a session (never includes payload). */
  async getLatestMeta(sessionId: string): Promise<SessionVersionMeta | null> {
    const row = await this.latestMeta(sessionId.trim());
    return row ? toVersionMeta(row) : null;
  }

  async setValid(sessionId: string, valid: boolean): Promise<SessionVersionMeta> {
    const id = sessionId.trim();
    const latest = await this.latestMeta(id);
    if (!latest) throw new NaviError("session_not_found", "session not found", 404);
    if (valid && latest.has_payload !== 1) {
      throw new NaviError("session_no_payload", "latest session version has no payload", 409);
    }

    const now = this.now();
    const statements = [
      this.db
        .prepare(
          `UPDATE session_versions
              SET valid = 0,
                  invalidated_at = CASE WHEN valid = 1 THEN ? ELSE invalidated_at END
            WHERE session_id = ? AND valid = 1`,
        )
        .bind(now, id),
    ];
    if (valid) {
      statements.push(
        this.db
          .prepare(
            `UPDATE session_versions
                SET valid = 1,
                    invalidated_at = NULL
              WHERE session_id = ?
                AND version_id = (SELECT MAX(version_id) FROM session_versions WHERE session_id = ?)`,
          )
          .bind(id, id),
      );
    }
    try {
      await this.db.batch(statements);
    } catch {
      throw new NaviError("session_store_error", "could not update the session store", 500);
    }

    const updated = await this.latestMeta(id);
    if (!updated) throw new NaviError("session_not_found", "session not found", 404);
    return toVersionMeta(updated);
  }

  private async latestMeta(sessionId: string): Promise<LatestMetaRow | null> {
    try {
      return await this.db
        .prepare(
          `SELECT version_id, session_id, valid, imported_at, last_seen_at, invalidated_at,
                  (payload IS NOT NULL) AS has_payload
             FROM session_versions
            WHERE session_id = ?
            ORDER BY version_id DESC
            LIMIT 1`,
        )
        .bind(sessionId)
        .first<LatestMetaRow>();
    } catch {
      throw new NaviError("session_store_error", "could not read the session store", 500);
    }
  }

  private async latestFull(sessionId: string): Promise<LatestFullRow | null> {
    try {
      return await this.db
        .prepare(
          `SELECT version_id, payload, valid
             FROM session_versions
            WHERE session_id = ?
            ORDER BY version_id DESC
            LIMIT 1`,
        )
        .bind(sessionId)
        .first<LatestFullRow>();
    } catch {
      throw new NaviError("session_store_error", "could not read the session store", 500);
    }
  }
}

export { canonicalSession };
