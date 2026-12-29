import { NaviError } from "../navi-error.js";
import { isValidProxyUrl } from "../net/url-guard.js";

/** JSON shape stored in the versioned session pool. */
export interface StoredSession {
  id: string;
  li_at: string;
  jsessionid: string;
  bcookie?: string;
  bscookie?: string;
  proxy?: string;
  user_agent?: string;
}

/** Alias preserved for backward compatibility. */
export type Session = StoredSession;

export interface SessionVersionMeta {
  version_id: number;
  session_id: string;
  valid: boolean;
  imported_at: string;
  last_seen_at: string;
  invalidated_at: string | null;
}

/** Alias preserved for backward compatibility. */
export type SessionVersion = SessionVersionMeta;

export interface PublishResult {
  kept: number;
  rotated: number;
  inserted: number;
}

const ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

function nonEmpty(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

export function validateSessions(sessions: StoredSession[]): void {
  if (sessions.length === 0) {
    throw new NaviError("empty_sessions", "at least one session is required", 400);
  }
  const seen = new Set<string>();
  sessions.forEach((session, index) => {
    const label = `session ${index + 1}`;
    if (!nonEmpty(session.id) || !ID_PATTERN.test(session.id.trim())) {
      throw new NaviError("invalid_session", `${label}: invalid id`, 400);
    }
    if (!nonEmpty(session.li_at)) {
      throw new NaviError("invalid_session", `${label}: missing li_at`, 400);
    }
    if (!nonEmpty(session.jsessionid)) {
      throw new NaviError("invalid_session", `${label}: missing jsessionid`, 400);
    }
    const id = session.id.trim();
    if (seen.has(id)) {
      throw new NaviError("invalid_session", `${label}: duplicate id`, 400);
    }
    seen.add(id);
    if (session.proxy && !isValidProxyUrl(session.proxy)) {
      throw new NaviError("invalid_session", `${label}: invalid proxy url`, 400);
    }
  });
}

/** Normalizes a session into a stable key order for equality checks and storage. */
export function canonicalSession(session: StoredSession): StoredSession {
  const out: StoredSession = {
    id: session.id.trim(),
    li_at: session.li_at.trim(),
    jsessionid: session.jsessionid.trim(),
  };
  if (nonEmpty(session.bcookie)) out.bcookie = session.bcookie.trim();
  if (nonEmpty(session.bscookie)) out.bscookie = session.bscookie.trim();
  if (nonEmpty(session.proxy)) out.proxy = session.proxy.trim();
  if (nonEmpty(session.user_agent)) out.user_agent = session.user_agent.trim();
  return out;
}

export function sessionPayload(session: StoredSession): string {
  return JSON.stringify(canonicalSession(session));
}

export function normalizeStoredSession(raw: unknown, fallbackId: string): StoredSession | null {
  let obj: unknown = raw;
  if (typeof raw === "string") {
    try {
      obj = JSON.parse(raw);
    } catch {
      return null;
    }
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
  const rec = obj as Record<string, unknown>;
  const id = nonEmpty(rec.id) ? rec.id.trim() : fallbackId.trim();
  if (!nonEmpty(id) || !nonEmpty(rec.li_at) || !nonEmpty(rec.jsessionid)) return null;
  const session: StoredSession = {
    id,
    li_at: rec.li_at.trim(),
    jsessionid: rec.jsessionid.trim(),
  };
  if (nonEmpty(rec.bcookie)) session.bcookie = rec.bcookie.trim();
  if (nonEmpty(rec.bscookie)) session.bscookie = rec.bscookie.trim();
  if (nonEmpty(rec.proxy)) session.proxy = rec.proxy.trim();
  if (nonEmpty(rec.user_agent)) session.user_agent = rec.user_agent.trim();
  return session;
}
