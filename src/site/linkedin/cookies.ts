import type { SiteResponse } from "../contracts.js";
import { headerLookup } from "./common.js";

const COOKIE_NAME_CHARS = "[!#$%&'*+\\-.^_`|~0-9A-Za-z]+";
const SET_COOKIE_SPLIT_RE = new RegExp(`^${COOKIE_NAME_CHARS}=`);
const SET_COOKIE_WEEKDAY_RE = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), /i;
const SET_COOKIE_NAME_VAL_RE = new RegExp(`^(${COOKIE_NAME_CHARS})=([^;]*)(.*)$`);

interface ParsedCookieOp {
  name: string;
  value: string;
  expired: boolean;
}

export interface ParsedSetCookies {
  get(name: string): string;
  getRaw(name: string): string;
  entries(): Array<[string, string]>;
  toCookieHeader(): string;
}

export function stripOuterQuotes(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value[start] === `"`) start++;
  while (end > start && value[end - 1] === `"`) end--;
  return value.slice(start, end);
}

function isDeletedValue(value: string): boolean {
  const unquoted = stripOuterQuotes(value).trim().toLowerCase();
  return unquoted === "" || unquoted === "delete me";
}

function parseSetCookieEntry(entry: string, nowMs: number): ParsedCookieOp | null {
  const m = SET_COOKIE_NAME_VAL_RE.exec(entry.trim());
  if (!m || m[1] === undefined || m[2] === undefined) {
    return null;
  }

  const name = m[1];
  const value = m[2].trim();
  const attrsRaw = m[3] ?? "";

  let expired = isDeletedValue(value);

  if (!expired && attrsRaw !== "") {
    for (const part of attrsRaw.split(";")) {
      const trimmed = part.trim();
      if (trimmed === "") continue;
      const eq = trimmed.indexOf("=");
      const attrName = (eq >= 0 ? trimmed.slice(0, eq) : trimmed).trim().toLowerCase();
      const attrVal = eq >= 0 ? trimmed.slice(eq + 1).trim() : "";

      if (attrName === "max-age") {
        const maxAge = Number(attrVal);
        if (Number.isFinite(maxAge) && maxAge <= 0) {
          expired = true;
          break;
        }
      } else if (attrName === "expires") {
        const expMs = Date.parse(attrVal);
        if (Number.isFinite(expMs) && expMs <= nowMs) {
          expired = true;
          break;
        }
      }
    }
  }

  return { name, value, expired };
}

function splitSetCookieHeader(joined: string): string[] {
  if (joined.trim() === "") return [];
  const raw: string[] = [];
  let start = 0;
  for (let i = 0; i < joined.length; i++) {
    if (joined[i] !== ",") continue;
    const seg = joined.slice(start, i);
    const afterComma = joined.slice(i + 1);
    const rest = afterComma.trimStart();
    if (
      start !== i &&
      SET_COOKIE_SPLIT_RE.test(rest) &&
      !SET_COOKIE_WEEKDAY_RE.test(rest)
    ) {
      raw.push(seg.trim());
      start = i + 1 + (afterComma.length - rest.length);
    }
  }
  raw.push(joined.slice(start).trim());
  return raw;
}

function parseSetCookieEntries(entries: string[], nowMs: number): ParsedCookieOp[] {
  const ops: ParsedCookieOp[] = [];
  for (const entry of entries) {
    const parsed = parseSetCookieEntry(entry, nowMs);
    if (parsed) ops.push(parsed);
  }
  return ops;
}

/**
 * Parses comma-joined Set-Cookie response headers into name/value pairs,
 * honoring RFC 6265 cookie names, Max-Age=0, past Expires, and delete-me values.
 */
export function parseSetCookieHeader(
  joined: string,
  nowMs: number = Date.now(),
): ParsedSetCookies {
  const latest = new Map<string, string>();
  const ops = parseSetCookieEntries(splitSetCookieHeader(joined), nowMs);
  for (const op of ops) {
    if (op.expired) {
      latest.delete(op.name);
    } else {
      latest.set(op.name, op.value);
    }
  }

  const getRaw = (name: string): string => latest.get(name) ?? "";

  return {
    getRaw,
    get: (name: string) => stripOuterQuotes(getRaw(name)),
    entries: () => [...latest.entries()],
    toCookieHeader: () =>
      Array.from(latest.entries())
        .map(([k, v]) => `${k}=${v}`)
        .join("; "),
  };
}

/**
 * Stateful cookie jar used across LinkedIn multi-step login and checkpoint flows.
 */
export class CookieJar {
  private readonly cookies = new Map<string, string>();

  constructor(initial?: Record<string, string>) {
    if (initial) {
      for (const [k, v] of Object.entries(initial)) {
        this.set(k, v);
      }
    }
  }

  get(name: string): string {
    return this.cookies.get(name) ?? "";
  }

  getUnquoted(name: string): string {
    return stripOuterQuotes(this.get(name)).trim();
  }

  set(name: string, value: string): void {
    const trimmedName = name.trim();
    const trimmedVal = value.trim();
    if (!trimmedName) return;
    if (isDeletedValue(trimmedVal)) {
      this.cookies.delete(trimmedName);
      return;
    }
    this.cookies.set(trimmedName, trimmedVal);
  }

  delete(name: string): boolean {
    return this.cookies.delete(name);
  }

  has(name: string): boolean {
    return this.cookies.has(name);
  }

  applyResponse(
    res: Pick<SiteResponse, "headers" | "setCookies">,
    nowMs: number = Date.now(),
  ): void {
    if (Array.isArray(res.setCookies) && res.setCookies.length > 0) {
      this.applyOps(parseSetCookieEntries(res.setCookies, nowMs));
      return;
    }
    const header = headerLookup(res.headers, "set-cookie");
    if (header !== "") {
      this.applyOps(parseSetCookieEntries(splitSetCookieHeader(header), nowMs));
    }
  }

  applySetCookieHeader(joined: string, nowMs: number = Date.now()): void {
    if (joined.trim() === "") return;
    this.applyOps(parseSetCookieEntries(splitSetCookieHeader(joined), nowMs));
  }

  private applyOps(ops: ParsedCookieOp[]): void {
    for (const op of ops) {
      if (op.expired) {
        this.cookies.delete(op.name);
      } else {
        this.cookies.set(op.name, op.value);
      }
    }
  }

  toHeader(): string {
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join("; ");
  }

  toRecord(): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [k, v] of this.cookies.entries()) {
      out[k] = v;
    }
    return out;
  }

  static fromRecord(record: Record<string, string>): CookieJar {
    return new CookieJar(record);
  }
}

export function jarHasSession(jar: CookieJar): boolean {
  const liAt = jar.getUnquoted("li_at");
  return liAt !== "" && liAt.toLowerCase() !== "delete me";
}
