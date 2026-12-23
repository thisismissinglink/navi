import type { SqlDatabaseLike } from "../db/types.js";
import { NaviError } from "../navi-error.js";
import type { PublishResult, Session, SessionVersion } from "./types.js";
import {
  canonicalSession,
  normalizeStoredSession,
  sessionPayload,
  validateSessions,
} from "./types.js";

interface LatestRow {
  version_id: number;
  payload: string | null;
  valid: number;
}

interface VersionRow {
  version_id: number;
  session_id: string;
  valid: number;
  imported_at: string;
  last_seen_at: string;
  invalidated_at: string | null;
}

/**
 * Versioned session store shared with link:
 * - identical payload -> only last_seen_at moves;
 * - changed payload -> old valid version is invalidated and a new one is inserted;
 * - a manually disabled session stays disabled through its next version.
 */
export class SqlSessionStore {
  constructor(
    private readonly db: SqlDatabaseLike,
    private readonly now: () => string = () => new Date().toISOString(),
  ) {}

  async publish(sessions: Session[]): Promise<PublishResult> {
    validateSessions(sessions);
    const result: PublishResult = { kept: 0, rotated: 0, inserted: 0 };
    for (const session of sessions) {
      const id = session.id.trim();
      const payload = sessionPayload(session);
      const existing = await this.latest(id);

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
                "UPDATE session_versions SET valid = 0, invalidated_at = ? WHERE version_id = ?",
              )
              .bind(now, existing.version_id),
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

  async list(valid: boolean): Promise<SessionVersion[]> {
    try {
      const result = await this.db
        .prepare(
          `SELECT version_id, session_id, valid, imported_at, last_seen_at, invalidated_at
             FROM session_versions
            WHERE valid = ?
            ORDER BY imported_at DESC, version_id DESC`,
        )
        .bind(valid ? 1 : 0)
        .all<VersionRow>();
      return (result.results ?? []).map((row) => ({
        version_id: Number(row.version_id),
        session_id: row.session_id,
        valid: row.valid === 1,
        imported_at: row.imported_at,
        last_seen_at: row.last_seen_at,
        invalidated_at: row.invalidated_at,
      }));
    } catch {
      throw new NaviError("session_store_error", "could not list sessions", 500);
    }
  }

  /** Returns the latest stored session only when it is currently valid. */
  async getLatest(sessionId: string): Promise<Session | null> {
    const latest = await this.latest(sessionId.trim(), "version_id, payload, valid");
    if (!latest || latest.valid !== 1 || latest.payload === null) return null;
    return normalizeStoredSession(latest.payload, sessionId.trim());
  }

  /** Returns metadata for the latest version of a session (never includes payload). */
  async getLatestMeta(sessionId: string): Promise<SessionVersion | null> {
    try {
      const row = await this.db
        .prepare(
          `SELECT version_id, session_id, valid, imported_at, last_seen_at, invalidated_at
             FROM session_versions
            WHERE session_id = ?
            ORDER BY version_id DESC
            LIMIT 1`,
        )
        .bind(sessionId.trim())
        .first<VersionRow>();
      if (!row) return null;
      return {
        version_id: Number(row.version_id),
        session_id: row.session_id,
        valid: row.valid === 1,
        imported_at: row.imported_at,
        last_seen_at: row.last_seen_at,
        invalidated_at: row.invalidated_at,
      };
    } catch {
      throw new NaviError("session_store_error", "could not read the session store", 500);
    }
  }

  async setValid(sessionId: string, valid: boolean): Promise<void> {
    const id = sessionId.trim();
    const latest = await this.latest(id, "version_id, payload");
    if (!latest) throw new NaviError("session_not_found", "session not found", 404);
    if (valid && latest.payload === null) {
      throw new NaviError("session_not_found", "latest session version has no payload", 409);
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
            "UPDATE session_versions SET valid = 1, invalidated_at = NULL WHERE version_id = ?",
          )
          .bind(latest.version_id),
      );
    }
    try {
      await this.db.batch(statements);
    } catch {
      throw new NaviError("session_store_error", "could not update the session store", 500);
    }
  }

  private async latest(
    sessionId: string,
    columns = "version_id, payload, valid",
  ): Promise<LatestRow | null> {
    try {
      return await this.db
        .prepare(
          `SELECT ${columns}
             FROM session_versions
            WHERE session_id = ?
            ORDER BY version_id DESC
            LIMIT 1`,
        )
        .bind(sessionId)
        .first<LatestRow>();
    } catch {
      throw new NaviError("session_store_error", "could not read the session store", 500);
    }
  }
}

export { canonicalSession };
