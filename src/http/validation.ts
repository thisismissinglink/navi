import { NaviError } from "../navi-error.js";
import { hasControlChars, hasHeaderUnsafeChars, isValidProxyUrl } from "../net/url-guard.js";

const INTEGER_ID_PATTERN = /^[1-9]\d{0,15}$/;
const SESSION_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

export interface StringFieldOptions {
  trim?: boolean;
  allowControlChars?: boolean;
  headerSafe?: boolean;
}

export function accountIdFromPath(path: string, pattern: RegExp): number | null {
  const match = pattern.exec(path);
  if (!match) return null;
  let raw: string;
  try {
    raw = decodeURIComponent(match[1] ?? "");
  } catch {
    throw new NaviError("invalid_request", "invalid id", 400);
  }
  if (!INTEGER_ID_PATTERN.test(raw)) {
    throw new NaviError("invalid_request", "id must be a positive integer", 400);
  }
  const id = Number(raw);
  if (!Number.isSafeInteger(id) || id <= 0) {
    throw new NaviError("invalid_request", "id must be a positive integer", 400);
  }
  return id;
}

export function sessionIdFromPath(path: string, pattern: RegExp): string | null {
  const match = pattern.exec(path);
  if (!match) return null;
  let raw: string;
  try {
    raw = decodeURIComponent(match[1] ?? "");
  } catch {
    throw new NaviError("invalid_request", "invalid session id", 400);
  }
  if (!SESSION_ID_PATTERN.test(raw)) {
    throw new NaviError(
      "invalid_request",
      "session id must be 1-128 characters matching [A-Za-z0-9._:-]",
      400,
    );
  }
  return raw;
}

export function requireString(
  body: Record<string, unknown>,
  key: string,
  max = 512,
  options: StringFieldOptions = {},
): string {
  const value = body[key];
  if (typeof value !== "string") {
    throw new NaviError("invalid_request", `${key} is required`, 400);
  }
  const normalized = options.trim ? value.trim() : value;
  if (normalized.trim() === "") {
    throw new NaviError("invalid_request", `${key} is required`, 400);
  }
  if (!options.allowControlChars && hasControlChars(normalized)) {
    throw new NaviError("invalid_request", `${key} contains invalid control characters`, 400);
  }
  if (options.headerSafe && hasHeaderUnsafeChars(normalized)) {
    throw new NaviError("invalid_request", `${key} contains invalid control characters`, 400);
  }
  if (normalized.length > max) {
    throw new NaviError("invalid_request", `${key} is too long`, 400);
  }
  return normalized;
}

export function optionalString(
  body: Record<string, unknown>,
  key: string,
  max = 512,
  options: StringFieldOptions = {},
): string | null | undefined {
  const value = body[key];
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (typeof value !== "string") {
    throw new NaviError("invalid_request", `${key} must be a string`, 400);
  }
  if (!options.allowControlChars && hasControlChars(value)) {
    throw new NaviError("invalid_request", `${key} contains invalid control characters`, 400);
  }
  if (options.headerSafe && hasHeaderUnsafeChars(value)) {
    throw new NaviError("invalid_request", `${key} contains invalid control characters`, 400);
  }
  const normalized = options.trim === false ? value : value.trim();
  if (normalized === "") {
    throw new NaviError("invalid_request", `${key} must not be empty; omit or pass null`, 400);
  }
  if (normalized.length > max) {
    throw new NaviError("invalid_request", `${key} is too long`, 400);
  }
  return normalized;
}

export function optionalBoolean(body: Record<string, unknown>, key: string): boolean | undefined {
  const value = body[key];
  if (value === undefined) return undefined;
  if (typeof value !== "boolean") {
    throw new NaviError("invalid_request", `${key} must be a boolean`, 400);
  }
  return value;
}

export function validProxy(value: string): boolean {
  return isValidProxyUrl(value);
}

export function parseProxy(body: Record<string, unknown>): string | null | undefined {
  const value = optionalString(body, "proxy", 1024);
  if (value === undefined || value === null) return value;
  if (!validProxy(value)) {
    throw new NaviError("invalid_request", "proxy url is invalid", 400);
  }
  return value;
}

export function parseBooleanQuery(url: URL, name: string, fallback: boolean): boolean {
  const raw = url.searchParams.get(name);
  if (raw === null || raw.trim() === "") return fallback;
  const value = raw.trim().toLowerCase();
  if (value === "true" || value === "1") return true;
  if (value === "false" || value === "0") return false;
  throw new NaviError("invalid_request", `${name} must be true or false`, 400);
}

export function parseSinceDaysQuery(url: URL): number {
  const raw = url.searchParams.get("since_days");
  if (raw === null || raw.trim() === "") return 1;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 1 || parsed > 365) {
    throw new NaviError("invalid_request", "since_days must be a number between 1 and 365", 400);
  }
  return parsed;
}
