import { LinkError } from "../../errors.js";
import type {
  HttpTransport,
  LoginCredentials,
  LoginResult,
  SiteAuthenticator,
  SiteCredentials,
  SiteOperation,
  SiteRequest,
} from "../contracts.js";
import { asRecord, headerLookup } from "./common.js";
import { authOperations } from "./ops/auth.js";

const DEFAULT_BASE_URL = "https://www.linkedin.com";

const SET_COOKIE_SPLIT_RE = /^[A-Za-z][A-Za-z0-9_]*=/;
const SET_COOKIE_WEEKDAY_RE = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), /;
const SET_COOKIE_NAME_VAL_RE = /^([A-Za-z][A-Za-z0-9_]*)=([^;]*)/;

const validateOperation: SiteOperation = authOperations.find(
  (op) => op.name === "auth.validate",
)!;

/**
 * Browserless LinkedIn authenticator implementing the two-step UAS mobile
 * authentication flow (bootstrap GET for guest JSESSIONID -> credential POST
 * with LIAuthLibrary headers -> Set-Cookie extraction -> auth.validate check).
 */
export class LinkedInAuthenticator implements SiteAuthenticator {
  private readonly transport: HttpTransport;
  private readonly baseUrl: string;

  constructor(transport: HttpTransport, baseUrl: string = DEFAULT_BASE_URL) {
    this.transport = transport;
    this.baseUrl = baseUrl.replace(/\/+$/, "");
  }

  async login(input: LoginCredentials, signal?: AbortSignal): Promise<LoginResult> {
    const username = input.username.trim();
    if (username === "" || input.password === "") {
      throw new LinkError("invalid_params", "username and password are required");
    }

    const uasUrl = `${this.baseUrl}/uas/authenticate`;

    // Step 1: Bootstrap guest cookies (JSESSIONID, bcookie, lidc, bscookie).
    const bootReq: SiteRequest = {
      method: "GET",
      url: uasUrl,
      headers: uasLoginHeaders(false),
    };
    if (input.proxy) bootReq.proxy = input.proxy;

    const boot = await this.transport.send(bootReq, signal);
    const bootCookies = parseSetCookieHeader(headerLookup(boot.headers, "set-cookie"));
    const bootJsession = bootCookies.get("JSESSIONID");
    if (bootJsession === "") {
      throw new LinkError("upstream_error", "login bootstrap did not return JSESSIONID");
    }

    // Step 2: POST credentials with the bootstrap JSESSIONID (raw quoted value)
    // and forward the bootstrap cookies (stateless fetch has no implicit cookie jar).
    const form = new URLSearchParams();
    form.set("session_key", username);
    form.set("session_password", input.password);
    form.set("JSESSIONID", bootCookies.getRaw("JSESSIONID"));

    const postHeaders = uasLoginHeaders(true);
    const bootCookieHeader = bootCookies.toCookieHeader();
    if (bootCookieHeader !== "") {
      postHeaders.cookie = bootCookieHeader;
    }

    const loginReq: SiteRequest = {
      method: "POST",
      url: uasUrl,
      headers: postHeaders,
      body: form.toString(),
    };
    if (input.proxy) loginReq.proxy = input.proxy;

    const resp = await this.transport.send(loginReq, signal);
    const result = parseUASLoginResult(resp.body);

    if (resp.status === 200 && result === "PASS") {
      // Success: cookies are on the response.
    } else if (result === "CHALLENGE") {
      throw new LinkError(
        "login_challenge",
        `LinkedIn requested a login challenge: ${resp.body}`,
      );
    } else if (resp.status === 401 || result === "BAD_USERNAME_OR_PASSWORD") {
      throw new LinkError(
        "login_failed",
        `LinkedIn rejected the credentials (status ${resp.status}): ${resp.body}`,
      );
    } else {
      throw new LinkError(
        "upstream_error",
        `unexpected UAS login response (status ${resp.status}): ${resp.body}`,
      );
    }

    const cookies = parseSetCookieHeader(headerLookup(resp.headers, "set-cookie"));
    const liAt = cookies.get("li_at");
    const jsessionid = cookies.get("JSESSIONID") || bootJsession;
    if (liAt === "") {
      throw new LinkError("upstream_error", "login reported PASS but returned no li_at cookie");
    }

    const credentials: SiteCredentials = {
      liAt,
      jsessionid,
    };
    const bcookie = cookies.getRaw("bcookie") || bootCookies.getRaw("bcookie");
    if (bcookie !== "") credentials.bcookie = bcookie;
    const bscookie = cookies.getRaw("bscookie") || bootCookies.getRaw("bscookie");
    if (bscookie !== "") credentials.bscookie = bscookie;
    if (input.userAgent && input.userAgent.trim() !== "") {
      credentials.userAgent = input.userAgent.trim();
    }

    const account = await this.validate(credentials, input.proxy, signal);
    return { credentials, account, result };
  }

  async validate(
    credentials: SiteCredentials,
    proxy?: string,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    const ctx = { baseUrl: this.baseUrl };
    const req = validateOperation.buildRequest({}, ctx);
    req.auth = credentials;
    if (proxy) req.proxy = proxy;

    const res = await this.transport.send(req, signal);
    const parsed = validateOperation.parseResponse(res, {}, ctx);
    return asRecord(parsed) ?? {};
  }
}

/**
 * Mobile LIAuthLibrary headers required by LinkedIn's UAS endpoints.
 * Sending Accept: application/json on the bootstrap GET causes LinkedIn to
 * return JSON and omit the JSESSIONID cookie, so only the credential POST requests JSON.
 */
function uasLoginHeaders(withJson: boolean): Record<string, string> {
  const h: Record<string, string> = {
    "x-li-user-agent": "LIAuthLibrary:3.2.4 com.linkedin.LinkedIn:8.8.1 iPhone:8.3",
    "user-agent": "LinkedIn/8.8.1 CFNetwork/711.3.18 Darwin/14.0.0",
    "x-user-language": "en",
    "x-user-locale": "en_US",
    "accept-language": "en-us",
  };
  if (withJson) {
    h.accept = "application/json";
    h["content-type"] = "application/x-www-form-urlencoded";
  }
  return h;
}

function parseUASLoginResult(body: string): string {
  try {
    const parsed: unknown = JSON.parse(body);
    const obj = asRecord(parsed);
    if (obj && typeof obj.login_result === "string") {
      return obj.login_result;
    }
  } catch {
    // Fall back to substring extraction below.
  }

  const marker = `"login_result"`;
  const idx = body.indexOf(marker);
  if (idx < 0) return "";
  let rest = body.slice(idx + marker.length);
  const colon = rest.indexOf(":");
  if (colon >= 0) rest = rest.slice(colon + 1);
  rest = rest.trimStart();
  if (rest.startsWith(`"`)) rest = rest.slice(1);
  const endQuote = rest.indexOf(`"`);
  return endQuote >= 0 ? rest.slice(0, endQuote) : "";
}

interface ParsedSetCookies {
  get(name: string): string;
  getRaw(name: string): string;
  toCookieHeader(): string;
}

/**
 * Parses comma-joined Set-Cookie response headers back into name/value pairs.
 * Cookie expiration dates contain ", " sequences ("Wed, 23 Dec 2026 ..."), so a
 * comma only starts a new cookie when the following token looks like "name="
 * and not a weekday abbreviation.
 */
export function parseSetCookieHeader(joined: string): ParsedSetCookies {
  const pairs: Array<[string, string]> = [];
  if (joined.trim() !== "") {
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

    for (const entry of raw) {
      const m = SET_COOKIE_NAME_VAL_RE.exec(entry.trim());
      if (m?.[1] !== undefined && m[2] !== undefined) {
        pairs.push([m[1], m[2].trim()]);
      }
    }
  }

  const getRaw = (name: string): string => {
    for (const [k, v] of pairs) {
      if (k === name) return v;
    }
    return "";
  };

  return {
    getRaw,
    get: (name: string) => stripOuterQuotes(getRaw(name)),
    toCookieHeader: () => {
      const seen = new Map<string, string>();
      for (const [k, v] of pairs) {
        seen.set(k, v);
      }
      return Array.from(seen.entries())
        .map(([k, v]) => `${k}=${v}`)
        .join("; ");
    },
  };
}

function stripOuterQuotes(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value[start] === `"`) start++;
  while (end > start && value[end - 1] === `"`) end--;
  return value.slice(start, end);
}
