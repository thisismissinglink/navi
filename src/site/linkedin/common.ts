import { LinkError } from "../../errors.js";
import type { SiteResponse } from "../contracts.js";

export type JsonRecord = Record<string, unknown>;

export const VOYAGER_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  accept: "application/vnd.linkedin.normalized+json+2.1",
  "x-restli-protocol-version": "2.0.0",
});

const HTML_ENTITIES: Readonly<Record<string, string>> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  ndash: "-",
  mdash: "--",
  hellip: "...",
  bull: "*",
  middot: "*",
  rsquo: "'",
  lsquo: "'",
  rdquo: '"',
  ldquo: '"',
  copy: "(c)",
  reg: "(R)",
  trade: "(TM)",
};

export function hasOwn(obj: unknown, key: string): boolean {
  return !!obj && typeof obj === "object" && Object.prototype.hasOwnProperty.call(obj, key);
}

export function isRecord(val: unknown): val is JsonRecord {
  return !!val && typeof val === "object" && !Array.isArray(val);
}

export function asRecord(val: unknown): JsonRecord | null {
  return isRecord(val) ? val : null;
}

export function asArray(val: unknown): unknown[] {
  return Array.isArray(val) ? val : [];
}

export function strProp(obj: JsonRecord | null | undefined, key: string): string {
  const v = obj?.[key];
  return typeof v === "string" ? v : "";
}

export function cloneHeaders(base: Readonly<Record<string, string>>): Record<string, string> {
  return { ...base };
}

export function headerLookup(headers: Record<string, string> | undefined, name: string): string {
  if (!headers) return "";
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      return v ?? "";
    }
  }
  return "";
}

/**
 * Parses an HTTP Retry-After header (integer delay-seconds or HTTP-date)
 * into non-negative whole seconds.
 */
export function parseRetryAfterSeconds(
  header: string | undefined,
  nowMs: number = Date.now(),
): number | undefined {
  if (!header) return undefined;
  const trimmed = header.trim();
  if (trimmed === "") return undefined;

  if (/^\d+$/.test(trimmed)) {
    const secs = Number(trimmed);
    return Number.isFinite(secs) && secs >= 0 ? secs : undefined;
  }

  const parsedMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedMs)) return undefined;
  const deltaSec = Math.ceil((parsedMs - nowMs) / 1000);
  return deltaSec > 0 ? deltaSec : 0;
}

function codePointToString(code: number): string {
  if (!Number.isFinite(code) || code < 0 || code > 0x10ffff) return "";
  return String.fromCodePoint(code);
}

export function decodeHTML(str: unknown): string {
  if (str === null || str === undefined) return "";
  return String(str).replace(
    /&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z][a-zA-Z0-9]+);/g,
    (full, entity: string) => {
      if (entity.startsWith("#")) {
        const code =
          entity.charAt(1).toLowerCase() === "x"
            ? Number.parseInt(entity.slice(2), 16)
            : Number.parseInt(entity.slice(1), 10);
        return codePointToString(code) || full;
      }
      const lower = entity.toLowerCase();
      return hasOwn(HTML_ENTITIES, lower) ? (HTML_ENTITIES[lower] ?? full) : full;
    },
  );
}

function sanitizeRedirectPath(location: string): string {
  if (!location) return "";
  let s = location.trim();
  const qIdx = s.indexOf("?");
  if (qIdx !== -1) s = s.slice(0, qIdx);
  const hIdx = s.indexOf("#");
  if (hIdx !== -1) s = s.slice(0, hIdx);
  const schemeMatch = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.exec(s);
  if (schemeMatch) {
    const slashIdx = s.indexOf("/", schemeMatch[0].length);
    return slashIdx !== -1 ? s.slice(slashIdx) : "/";
  }
  if (s.startsWith("//")) {
    const protoRelSlash = s.indexOf("/", 2);
    return protoRelSlash !== -1 ? s.slice(protoRelSlash) : "/";
  }
  return s;
}

export function assertStatus(res: SiteResponse): void {
  if (!res || typeof res.status !== "number") {
    throw new LinkError("contract_violation", "response missing numeric status");
  }
  const { status } = res;
  if (status === 401 || status === 403) {
    throw new LinkError("auth_required", `upstream returned HTTP ${status}`);
  }
  if (status === 429 || status === 999) {
    const retryAfter = parseRetryAfterSeconds(headerLookup(res.headers, "retry-after"));
    throw new LinkError(
      "rate_limited",
      `upstream returned HTTP ${status}`,
      retryAfter !== undefined && retryAfter > 0 ? { retryAfter } : {},
    );
  }
  if (status === 404) {
    throw new LinkError("not_found", "upstream returned HTTP 404");
  }
  if (status >= 300 && status < 400) {
    const rawLoc = headerLookup(res.headers, "location");
    const loc = rawLoc.toLowerCase();
    if (
      loc.includes("/login") ||
      loc.includes("/authwall") ||
      loc.includes("/checkpoint")
    ) {
      throw new LinkError("auth_required", "redirected to authentication wall");
    }
    const safePath = sanitizeRedirectPath(rawLoc);
    const suffix = safePath ? ` -> ${safePath}` : "";
    throw new LinkError(
      "contract_violation",
      `unexpected redirect HTTP ${status}${suffix}`,
    );
  }
  if (status < 200 || status >= 300) {
    throw new LinkError("contract_violation", `upstream returned HTTP ${status}`);
  }
  if (typeof res.body === "string") {
    const contentType = headerLookup(res.headers, "content-type").toLowerCase();
    const trimmedStart = res.body.slice(0, 64).trimStart();
    if (contentType.includes("text/html") || trimmedStart.startsWith("<")) {
      const sample = res.body.slice(0, 65_536).toLowerCase();
      if (
        sample.includes("/authwall") ||
        sample.includes("session_password") ||
        sample.includes("/checkpoint/lg/login") ||
        sample.includes("/checkpoint/challenge") ||
        sample.includes("/uas/login") ||
        sample.includes("login-submit")
      ) {
        throw new LinkError("auth_required", "authentication wall returned");
      }
    }
  }
}

export function parseJSON(body: string): JsonRecord {
  if (typeof body !== "string" || body.trim() === "") {
    throw new LinkError("contract_violation", "empty JSON response body");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    throw new LinkError("contract_violation", `invalid JSON response: ${msg}`, { cause: error });
  }
  if (!isRecord(parsed)) {
    throw new LinkError("contract_violation", "expected JSON object response");
  }
  return parsed;
}

export function indexIncluded(payload: unknown): Record<string, JsonRecord> {
  const byUrn: Record<string, JsonRecord> = {};
  const obj = asRecord(payload);
  const inc = obj?.included;
  if (!Array.isArray(inc)) return byUrn;

  for (const item of inc) {
    if (!isRecord(item)) continue;
    if (typeof item.entityUrn === "string" && item.entityUrn !== "") {
      byUrn[item.entityUrn] = item;
    }
    if (typeof item.urn === "string" && item.urn !== "" && !byUrn[item.urn]) {
      byUrn[item.urn] = item;
    }
    if (typeof item.$id === "string" && item.$id !== "" && !byUrn[item.$id]) {
      byUrn[item.$id] = item;
    }
  }
  return byUrn;
}

export function resolveRef(val: unknown, byUrn: Record<string, JsonRecord>): unknown {
  if (typeof val === "string" && hasOwn(byUrn, val)) {
    return byUrn[val];
  }
  return val;
}

export function textOf(val: unknown): string {
  if (val === null || val === undefined) return "";
  if (typeof val === "string") return val.trim();
  if (isRecord(val)) {
    if (typeof val.text === "string") return val.text.trim();
    const inner = asRecord(val.text);
    if (inner && typeof inner.text === "string") return inner.text.trim();
    if (typeof val.value === "string") return val.value.trim();
  }
  return "";
}

export function urnID(urn: unknown): string {
  if (typeof urn !== "string" || urn === "") return "";
  const idx = urn.lastIndexOf(":");
  if (idx !== -1 && idx + 1 < urn.length) {
    return urn.slice(idx + 1);
  }
  return urn;
}

export function imageURL(img: unknown): string {
  const obj = asRecord(img);
  if (!obj) return "";

  const attrs = asArray(obj.attributes);
  const firstAttr = asRecord(attrs[0]);
  const detailData = asRecord(firstAttr?.detailData);
  const nonEntity = asRecord(detailData?.nonEntityProfilePicture);
  const vec = asRecord(obj.vectorImage) ?? asRecord(nonEntity?.vectorImage) ?? obj;

  const rootUrl = vec.rootUrl;
  const artifacts = vec.artifacts;
  if (typeof rootUrl === "string" && Array.isArray(artifacts) && artifacts.length > 0) {
    const best = asRecord(artifacts[artifacts.length - 1]);
    if (best && typeof best.fileIdentifyingUrlPathSegment === "string") {
      return rootUrl + best.fileIdentifyingUrlPathSegment;
    }
  }
  if (typeof obj.url === "string") return obj.url;
  return "";
}

export interface MiniProfileSummary {
  urn: string;
  member_id: string;
  public_identifier: string;
  first_name: string;
  last_name: string;
  full_name: string;
  headline: string;
  profile_url: string;
  avatar_url: string;
  connected_at?: number | null;
}

export function miniProfileSummary(
  mp: unknown,
  byUrn: Record<string, JsonRecord>,
): MiniProfileSummary | null {
  const obj = asRecord(resolveRef(mp, byUrn));
  if (!obj) return null;

  const firstName = textOf(obj.firstName);
  const lastName = textOf(obj.lastName);
  const fullName =
    textOf(obj.fullName) || textOf(obj.name) || `${firstName} ${lastName}`.trim();
  const slug = strProp(obj, "publicIdentifier");
  const urn = strProp(obj, "entityUrn") || strProp(obj, "urn");
  const memberId = typeof obj.objectUrn === "string" ? urnID(obj.objectUrn) : urnID(urn);

  return {
    urn,
    member_id: memberId,
    public_identifier: slug,
    first_name: firstName,
    last_name: lastName,
    full_name: fullName,
    headline: textOf(obj.occupation) || textOf(obj.headline),
    profile_url: slug ? `https://www.linkedin.com/in/${slug}` : "",
    avatar_url: imageURL(obj.picture ?? obj.profilePicture),
  };
}
