import { NaviError } from "../navi-error.js";

/** JSON shape stored in the versioned session pool. */
export interface Session {
  id: string;
  li_at: string;
  jsessionid: string;
  bcookie?: string;
  bscookie?: string;
  proxy?: string;
  user_agent?: string;
}

export interface SessionVersion {
  version_id: number;
  session_id: string;
  valid: boolean;
  imported_at: string;
  last_seen_at: string;
  invalidated_at: string | null;
}

export interface PublishResult {
  kept: number;
  rotated: number;
  inserted: number;
}

const ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
const PROXY_SCHEMES = new Set(["http:", "https:", "socks5:", "socks5h:"]);

function nonEmpty(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

export function validateSessions(sessions: Session[]): void {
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
    if (session.proxy) {
      let url: URL;
      try {
        url = new URL(session.proxy);
      } catch {
        throw new NaviError("invalid_session", `${label}: invalid proxy url`, 400);
      }
      if (!PROXY_SCHEMES.has(url.protocol) || url.hostname === "") {
        throw new NaviError("invalid_session", `${label}: invalid proxy url`, 400);
      }
    }
  });
}

/** Normalizes a session into a stable key order for equality checks and storage. */
export function canonicalSession(session: Session): Session {
  const out: Session = {
    id: session.id.trim(),
    li_at: session.li_at.trim(),
    jsessionid: session.jsessionid.trim(),
  };
  if (session.bcookie) out.bcookie = session.bcookie;
  if (session.bscookie) out.bscookie = session.bscookie;
  if (session.proxy) out.proxy = session.proxy;
  if (session.user_agent) out.user_agent = session.user_agent;
  return out;
}

export function sessionPayload(session: Session): string {
  return JSON.stringify(canonicalSession(session));
}

export function normalizeStoredSession(raw: unknown, fallbackId: string): Session | null {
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
  const session: Session = { id, li_at: rec.li_at.trim(), jsessionid: rec.jsessionid.trim() };
  if (nonEmpty(rec.bcookie)) session.bcookie = rec.bcookie;
  if (nonEmpty(rec.bscookie)) session.bscookie = rec.bscookie;
  if (nonEmpty(rec.proxy)) session.proxy = rec.proxy;
  if (nonEmpty(rec.user_agent)) session.user_agent = rec.user_agent;
  return session;
}
