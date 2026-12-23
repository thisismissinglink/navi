import { LinkError } from "../../errors.js";
import { generateTotp, totpSecondsRemaining } from "../../totp.js";
import type {
  HttpTransport,
  LoginCredentials,
  LoginResult,
  SiteAuthenticator,
  SiteCredentials,
  SiteOperation,
  SiteRequest,
  SiteResponse,
} from "../contracts.js";
import { asRecord, decodeHTML, headerLookup } from "./common.js";
import { authOperations } from "./ops/auth.js";

const DEFAULT_BASE_URL = "https://www.linkedin.com";
const DEFAULT_BROWSER_UA =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36";
const MOBILE_UA = "LinkedIn/8.8.1 CFNetwork/711.3.18 Darwin/14.0.0";
const MOBILE_X_UA = "LIAuthLibrary:3.2.4 com.linkedin.LinkedIn:8.8.1 iPhone:8.3";

const SET_COOKIE_SPLIT_RE = /^[A-Za-z][A-Za-z0-9_]*=/;
const SET_COOKIE_WEEKDAY_RE = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), /;
const SET_COOKIE_NAME_VAL_RE = /^([A-Za-z][A-Za-z0-9_]*)=([^;]*)/;

const CHALLENGE_TTL_MS = 5 * 60 * 1000;
const RESTRICTION_COOLDOWN_MS = 6 * 60 * 60 * 1000;
const MAX_REDIRECTS = 6;

const validateOperation: SiteOperation = authOperations.find(
  (op) => op.name === "auth.validate",
)!;

export type ChallengeKind =
  | "2fa"
  | "email"
  | "sms"
  | "in_app"
  | "captcha"
  | "unknown";

export interface ChallengeState {
  version: 1;
  kind: ChallengeKind;
  rawType?: string;
  pageUrl: string;
  actionUrl: string;
  method: "POST";
  fields: Record<string, string>;
  cookies: Record<string, string>;
  codeField: string;
  createdAt: string;
  expiresAt: string;
}

export type AuthFlowResult =
  | {
      status: "success";
      credentials: SiteCredentials;
      account: Record<string, unknown>;
      result: string;
    }
  | {
      status: "challenge";
      challenge: ChallengeState;
      message: string;
    };

export interface AuthOptions {
  pending?: ChallengeState;
  code?: string;
  totpSecret?: string;
  poll?: boolean;
  device?: { bcookie?: string; bscookie?: string };
  now?: () => Date;
}

export type AccountDisabledReason =
  | "temporarily_restricted"
  | "account_disabled"
  | "account_locked"
  | "account_suspended"
  | "account_hibernated";

export class AccountRestrictedError extends LinkError {
  constructor(
    message: string,
    public readonly liftAt?: string,
    public readonly reason: AccountDisabledReason = "temporarily_restricted",
  ) {
    super("account_restricted", message, { status: 403, retryable: false });
  }
}

type CookieJar = Map<string, string>;

interface PageInspection {
  kind: "restricted" | "challenge" | "login" | "none";
  message?: string;
  liftAt?: string;
  reason?: AccountDisabledReason;
  state?: ChallengeState;
}

/**
 * Browserless LinkedIn authenticator implementing:
 * - the two-step UAS mobile authentication flow (bootstrap GET for guest
 *   JSESSIONID -> credential POST -> cookie extraction -> auth.validate check);
 * - a web-form fallback when UAS returns CHALLENGE;
 * - inspection and submission of LinkedIn sign-in checkpoint forms;
 * - automatic TOTP solving for 2FA checkpoints when a secret is configured;
 * - explicit detection of account restrictions / CAPTCHAs (never bypassed).
 */
export class LinkedInAuthenticator implements SiteAuthenticator {
  private readonly transport: HttpTransport;
  private readonly baseUrl: string;

  constructor(transport: HttpTransport, baseUrl: string = DEFAULT_BASE_URL) {
    this.transport = transport;
    this.baseUrl = baseUrl.replace(/\/+$/, "");
  }

  async login(input: LoginCredentials, signal?: AbortSignal): Promise<LoginResult> {
    const flow = await this.authenticate(input, {}, signal);
    if (flow.status === "success") {
      return {
        credentials: flow.credentials,
        account: flow.account,
        result: flow.result,
      };
    }
    throw new LinkError(
      "login_challenge",
      "LinkedIn requires a security verification challenge",
      { loginUrl: flow.challenge.pageUrl },
    );
  }

  async authenticate(
    input: LoginCredentials,
    options: AuthOptions = {},
    signal?: AbortSignal,
  ): Promise<AuthFlowResult> {
    const now = options.now?.() ?? new Date();
    if (options.pending) {
      if (options.pending.expiresAt <= now.toISOString()) {
        throw new LinkError("challenge_expired", "the sign-in challenge expired");
      }
      return this.handleChallenge(input, options.pending, options, signal, now);
    }

    const uas = await this.tryUas(input, options, signal, now);
    if (uas !== null) return uas;
    return this.webLogin(input, options, signal, now);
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

  private async tryUas(
    input: LoginCredentials,
    options: AuthOptions,
    signal: AbortSignal | undefined,
    now: Date,
  ): Promise<AuthFlowResult | null> {
    const username = input.username.trim();
    if (username === "" || input.password === "") {
      throw new LinkError("invalid_params", "username and password are required");
    }

    const uasUrl = `${this.baseUrl}/uas/authenticate`;

    const bootReq: SiteRequest = {
      method: "GET",
      url: uasUrl,
      headers: uasLoginHeaders(false),
    };
    if (input.proxy) bootReq.proxy = input.proxy;
    const boot = await this.transport.send(bootReq, signal);
    const bootCookies = parseSetCookieHeader(headerLookup(boot.headers, "set-cookie"));
    const bootJsession = bootCookies.getRaw("JSESSIONID");
    if (bootJsession === "") {
      throw new LinkError("upstream_error", "login bootstrap did not return JSESSIONID");
    }

    const form = new URLSearchParams();
    form.set("session_key", username);
    form.set("session_password", input.password);
    form.set("JSESSIONID", bootJsession);

    const postHeaders = uasLoginHeaders(true);
    const bootCookieHeader = bootCookies.toCookieHeader();
    if (bootCookieHeader !== "") postHeaders.cookie = bootCookieHeader;

    const loginReq: SiteRequest = {
      method: "POST",
      url: uasUrl,
      headers: postHeaders,
      body: form.toString(),
    };
    if (input.proxy) loginReq.proxy = input.proxy;

    const resp = await this.transport.send(loginReq, signal);
    const result = parseUASLoginResult(resp.body);
    const jar: CookieJar = new Map();
    mergeCookies(jar, bootCookies);
    const postCookies = parseSetCookieHeader(headerLookup(resp.headers, "set-cookie"));
    mergeCookies(jar, postCookies);

    if (resp.status === 200 && result === "PASS") {
      const credentials = credentialsFromJar(jar, input);
      const account = await this.validate(credentials, input.proxy, signal);
      return { status: "success", credentials, account, result: "PASS" };
    }

    if (result === "CHALLENGE") {
      const challengeUrl = extractChallengeUrl(resp.body);
      if (challengeUrl) {
        try {
          const page = await this.sendFollowing(
            "GET",
            resolveUrl(this.baseUrl, challengeUrl),
            desktopHeaders(input.userAgent),
            undefined,
            jar,
            input.proxy,
            signal,
          );
          const inspection = this.inspectPage(page.res.body, page.res, page.url, jar, now);
          if (inspection.kind === "restricted") {
            throw this.restrictedError(inspection);
          }
          if (inspection.kind === "challenge" && inspection.state) {
            return this.handleChallenge(input, inspection.state, options, signal, now);
          }
        } catch (error) {
          if (error instanceof AccountRestrictedError) throw error;
          // A failed direct challenge page falls back to the web sign-in flow.
        }
      }
      // UAS challenge pages are web checkpoints; start the web sign-in flow.
      return null;
    }

    const uasDisabled = detectUasDisabledResult(result, resp.status, resp.body, now);
    if (uasDisabled) {
      throw new AccountRestrictedError(
        uasDisabled.message,
        uasDisabled.liftAt,
        uasDisabled.reason,
      );
    }

    if (
      resp.status === 401 ||
      result === "BAD_USERNAME_OR_PASSWORD" ||
      result === "BAD_PASSWORD" ||
      result === "BAD_USERNAME"
    ) {
      throw new LinkError("login_failed", "LinkedIn rejected the credentials");
    }

    throw new LinkError("upstream_error", "unexpected LinkedIn login response");
  }

  private async webLogin(
    input: LoginCredentials,
    options: AuthOptions,
    signal: AbortSignal | undefined,
    now: Date,
  ): Promise<AuthFlowResult> {
    const jar: CookieJar = new Map();
    if (options.device?.bcookie) jar.set("bcookie", options.device.bcookie);
    if (options.device?.bscookie) jar.set("bscookie", options.device.bscookie);

    const seedUrl = `${this.baseUrl}/checkpoint/lg/login`;
    const seed = await this.sendFollowing(
      "GET",
      seedUrl,
      desktopHeaders(input.userAgent),
      undefined,
      jar,
      input.proxy,
      signal,
    );

    const seedInspection = this.inspectPage(seed.res.body, seed.res, seed.url, jar, now);
    if (seedInspection.kind === "restricted") {
      throw this.restrictedError(seedInspection);
    }
    const loginForm = parseLoginForm(seed.res.body, seed.url);
    if (!loginForm) {
      throw new LinkError("upstream_error", "could not start the LinkedIn sign-in flow");
    }

    const fields: Record<string, string> = { ...loginForm.fields };
    fields.session_key = input.username.trim();
    fields.session_password = input.password;
    const body = new URLSearchParams(fields).toString();

    const headers = desktopHeaders(input.userAgent);
    headers["content-type"] = "application/x-www-form-urlencoded";
    headers.origin = this.baseUrl;
    headers.referer = seed.url;
    const jsid = stripOuterQuotes(jar.get("JSESSIONID") ?? "");
    if (jsid !== "") headers["csrf-token"] = jsid;

    const res = await this.sendFollowing(
      "POST",
      loginForm.actionUrl,
      headers,
      body,
      jar,
      input.proxy,
      signal,
    );

    const inspection = this.inspectPage(res.res.body, res.res, res.url, jar, now);
    if (inspection.kind === "restricted") {
      throw this.restrictedError(inspection);
    }

    if (jarHasSession(jar) && inspection.kind !== "challenge") {
      const credentials = credentialsFromJar(
        jar,
        input,
        input.userAgent?.trim() || DEFAULT_BROWSER_UA,
      );
      const account = await this.validate(credentials, input.proxy, signal);
      return { status: "success", credentials, account, result: "PASS" };
    }

    if (inspection.kind === "challenge" && inspection.state) {
      return this.handleChallenge(input, inspection.state, options, signal, now);
    }

    if (inspection.kind === "login" || res.res.status === 401) {
      throw new LinkError("login_failed", "LinkedIn rejected the credentials");
    }

    throw new LinkError("upstream_error", "unexpected LinkedIn sign-in response");
  }

  private async handleChallenge(
    input: LoginCredentials,
    state: ChallengeState,
    options: AuthOptions,
    signal: AbortSignal | undefined,
    now: Date,
  ): Promise<AuthFlowResult> {
    if (state.expiresAt <= now.toISOString()) {
      throw new LinkError("challenge_expired", "the sign-in challenge expired");
    }

    if (state.kind === "captcha") {
      return {
        status: "challenge",
        challenge: state,
        message:
          "LinkedIn requires a CAPTCHA; complete verification in a browser or trusted network",
      };
    }

    if (options.code !== undefined && options.code.trim() !== "") {
      return this.submitChallenge(input, state, options.code.trim(), signal, now);
    }

    if (state.kind === "2fa" && options.totpSecret) {
      const remaining = totpSecondsRemaining(now.getTime());
      if (remaining < 3) {
        const waitMs = Math.min(Math.ceil((3 - remaining) * 1000), 2500);
        await new Promise((resolve) => setTimeout(resolve, waitMs));
      }
      const code = await generateTotp(options.totpSecret, Date.now());
      return this.submitChallenge(input, state, code, signal, new Date());
    }

    if (state.kind === "in_app" && options.poll) {
      return this.pollChallenge(input, state, signal, now);
    }

    return {
      status: "challenge",
      challenge: state,
      message: challengeMessage(state.kind),
    };
  }

  private async submitChallenge(
    input: LoginCredentials,
    state: ChallengeState,
    code: string,
    signal: AbortSignal | undefined,
    now: Date,
  ): Promise<AuthFlowResult> {
    if (state.expiresAt <= now.toISOString()) {
      throw new LinkError("challenge_expired", "the sign-in challenge expired");
    }
    const jar = recordToJar(state.cookies);
    const fields: Record<string, string> = { ...state.fields };
    fields[state.codeField || "pin"] = code;

    const headers = desktopHeaders(input.userAgent);
    headers["content-type"] = "application/x-www-form-urlencoded";
    headers.origin = this.baseUrl;
    headers.referer = state.pageUrl;
    const jsid = stripOuterQuotes(jar.get("JSESSIONID") ?? "");
    if (jsid !== "") headers["csrf-token"] = jsid;

    const res = await this.sendFollowing(
      "POST",
      state.actionUrl,
      headers,
      new URLSearchParams(fields).toString(),
      jar,
      input.proxy,
      signal,
    );

    const inspection = this.inspectPage(res.res.body, res.res, res.url, jar, now);
    if (inspection.kind === "restricted") {
      throw this.restrictedError(inspection);
    }

    const verifyError = detectVerifyError(visibleText(res.res.body));
    if (verifyError === "expired") {
      throw new LinkError("challenge_expired", "the sign-in challenge expired");
    }
    if (verifyError === "rejected") {
      throw new LinkError("challenge_rejected", "LinkedIn rejected the verification code");
    }

    if (inspection.kind === "challenge" && inspection.state) {
      return {
        status: "challenge",
        challenge: inspection.state,
        message: challengeMessage(inspection.state.kind),
      };
    }

    if (jarHasSession(jar) && inspection.kind !== "login") {
      const credentials = credentialsFromJar(
        jar,
        input,
        input.userAgent?.trim() || DEFAULT_BROWSER_UA,
      );
      const account = await this.validate(credentials, input.proxy, signal);
      return { status: "success", credentials, account, result: "PASS" };
    }

    if (jarHasSession(jar)) {
      const credentials = credentialsFromJar(
        jar,
        input,
        input.userAgent?.trim() || DEFAULT_BROWSER_UA,
      );
      const account = await this.validate(credentials, input.proxy, signal);
      return { status: "success", credentials, account, result: "PASS" };
    }

    throw new LinkError("challenge_rejected", "LinkedIn rejected the verification code");
  }

  private async pollChallenge(
    input: LoginCredentials,
    state: ChallengeState,
    signal: AbortSignal | undefined,
    now: Date,
  ): Promise<AuthFlowResult> {
    if (state.expiresAt <= now.toISOString()) {
      throw new LinkError("challenge_expired", "the sign-in challenge expired");
    }
    const jar = recordToJar(state.cookies);
    const res = await this.sendFollowing(
      "GET",
      state.pageUrl,
      desktopHeaders(input.userAgent),
      undefined,
      jar,
      input.proxy,
      signal,
    );
    const inspection = this.inspectPage(res.res.body, res.res, res.url, jar, now);
    if (inspection.kind === "restricted") {
      throw this.restrictedError(inspection);
    }
    if (jarHasSession(jar) && inspection.kind !== "challenge") {
      const credentials = credentialsFromJar(
        jar,
        input,
        input.userAgent?.trim() || DEFAULT_BROWSER_UA,
      );
      const account = await this.validate(credentials, input.proxy, signal);
      return { status: "success", credentials, account, result: "PASS" };
    }
    if (inspection.kind === "challenge" && inspection.state) {
      return {
        status: "challenge",
        challenge: inspection.state,
        message: challengeMessage(inspection.state.kind),
      };
    }
    return {
      status: "challenge",
      challenge: state,
      message: "waiting for approval in the LinkedIn mobile app",
    };
  }

  private inspectPage(
    body: string,
    res: SiteResponse,
    url: string,
    jar: CookieJar,
    now: Date,
  ): PageInspection {
    const text = visibleText(body);
    const lowerText = text.toLowerCase();

    const restriction = parseRestriction(text, body, url, now);
    if (restriction) {
      return {
        kind: "restricted",
        message: restriction.message,
        reason: restriction.reason,
        ...(restriction.liftAt ? { liftAt: restriction.liftAt } : {}),
      };
    }

    if (
      /captcha|recaptcha|verify you(?:'| a)?re human|complete the security check|security verification/i.test(
        text,
      ) &&
      !/challengeId|challengeType|session_password/.test(body)
    ) {
      return {
        kind: "challenge",
        state: buildCaptchaState(this.baseUrl, url, jar, now),
      };
    }

    const state = this.parseChallengeForm(body, url, jar, now);
    if (state) return { kind: "challenge", state };

    if (
      /sign in|iniciar sesión|join now|forgot password|session_password|login-submit/i.test(
        text,
      ) ||
      /\/checkpoint\/lg\/login|\/uas\/login|\/login\b/.test(safePath(url))
    ) {
      if (/captcha|recaptcha|verify you(?:'| a)?re human/i.test(text)) {
        return {
          kind: "challenge",
          state: buildCaptchaState(this.baseUrl, url, jar, now),
        };
      }
      return { kind: "login" };
    }

    if (res.status >= 400 && !jarHasSession(jar)) {
      return { kind: "none" };
    }
    return { kind: "none" };
  }

  private parseChallengeForm(
    body: string,
    url: string,
    jar: CookieJar,
    now: Date,
  ): ChallengeState | null {
    const forms = [...body.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)];
    let selected: { attrs: string; inner: string } | null = null;
    for (const match of forms) {
      const attrs = match[1] ?? "";
      const inner = match[2] ?? "";
      if (
        /challenge\/verify/i.test(attrs) ||
        /name=["'](?:challengeId|challengeType)["']/i.test(inner)
      ) {
        selected = { attrs, inner };
        break;
      }
    }
    if (
      !selected &&
      (/name=["']challengeId["']/i.test(body) || /\/checkpoint\/challenge\//i.test(url))
    ) {
      selected = { attrs: "", inner: body };
    }
    if (!selected) return null;

    const fields: Record<string, string> = {};
    let codeField = "";
    for (const inputMatch of selected.inner.matchAll(/<input\b[^>]*>/gi)) {
      const tag = inputMatch[0] ?? "";
      const name = attr(tag, "name");
      if (name === "") continue;
      const type = (attr(tag, "type") || "text").toLowerCase();
      const value = attr(tag, "value");
      if (type === "hidden") {
        fields[name] = decodeHTML(value);
      } else if (
        ["text", "tel", "number", "password", "email", "search"].includes(type)
      ) {
        if (codeField === "" || /^(pin|code|otp|verificationCode|verification_code)$/i.test(name)) {
          codeField = name;
          if (/^(pin|code|otp|verificationCode|verification_code)$/i.test(name)) break;
        }
      }
    }
    if (codeField === "") codeField = "pin";

    const rawType = fields.challengeType ?? "";
    const text = visibleText(selected.inner);
    const kind = classifyChallengeKind(rawType, text, body);
    const actionRaw = attr(selected.attrs, "action") || "/checkpoint/challenge/verify";
    const actionUrl = resolveUrl(url || this.baseUrl, decodeHTML(actionRaw));
    const createdAt = now.toISOString();
    const expiresAt = new Date(now.getTime() + CHALLENGE_TTL_MS).toISOString();
    const state: ChallengeState = {
      version: 1,
      kind,
      ...(rawType && rawType.length <= 128 ? { rawType } : {}),
      pageUrl: url,
      actionUrl,
      method: "POST",
      fields,
      cookies: jarToRecord(jar),
      codeField,
      createdAt,
      expiresAt,
    };
    return state;
  }

  private restrictedError(inspection: PageInspection): AccountRestrictedError {
    return new AccountRestrictedError(
      inspection.message ?? "LinkedIn temporarily restricted this account",
      inspection.liftAt,
      inspection.reason ?? "temporarily_restricted",
    );
  }

  private async sendFollowing(
    method: "GET" | "POST",
    url: string,
    headers: Record<string, string>,
    body: string | undefined,
    jar: CookieJar,
    proxy: string | undefined,
    signal: AbortSignal | undefined,
  ): Promise<{ res: SiteResponse; url: string }> {
    let currentUrl = url;
    let currentMethod: "GET" | "POST" = method;
    let currentBody = body;
    let referer = headers.referer;

    for (let redirects = 0; redirects <= MAX_REDIRECTS; redirects++) {
      const sendHeaders: Record<string, string> = { ...headers };
      if (referer) sendHeaders.referer = referer;
      const cookie = cookieHeader(jar);
      if (cookie !== "") sendHeaders.cookie = cookie;
      else delete sendHeaders.cookie;

      const req: SiteRequest = {
        method: currentMethod,
        url: currentUrl,
        headers: sendHeaders,
      };
      if (currentBody !== undefined) req.body = currentBody;
      if (proxy) req.proxy = proxy;

      const res = await this.transport.send(req, signal);
      mergeCookies(jar, parseSetCookieHeader(headerLookup(res.headers, "set-cookie")));

      if (res.status >= 300 && res.status < 400) {
        const location = headerLookup(res.headers, "location");
        if (!location) return { res, url: currentUrl };
        const nextUrl = resolveUrl(currentUrl, location);
        const nextPath = safePath(nextUrl);
        if (
          jarHasSession(jar) &&
          !/\/checkpoint\/challenge|\/checkpoint\/lg\/login|\/uas\/login|\/login\b|\/authwall/.test(
            nextPath,
          )
        ) {
          return {
            res: { status: 200, headers: res.headers, body: "" },
            url: nextUrl,
          };
        }
        referer = currentUrl;
        currentUrl = nextUrl;
        if (res.status !== 307 && res.status !== 308) {
          currentMethod = "GET";
          currentBody = undefined;
        }
        continue;
      }
      return { res, url: currentUrl };
    }
    throw new LinkError("upstream_error", "too many redirects during LinkedIn login");
  }
}

/**
 * Mobile LIAuthLibrary headers required by LinkedIn's UAS endpoints.
 */
function uasLoginHeaders(withJson: boolean): Record<string, string> {
  const h: Record<string, string> = {
    "x-li-user-agent": MOBILE_X_UA,
    "user-agent": MOBILE_UA,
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

function desktopHeaders(userAgent: string | undefined): Record<string, string> {
  return {
    "user-agent": userAgent?.trim() || DEFAULT_BROWSER_UA,
    accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "accept-language": "en-US,en;q=0.9",
    "upgrade-insecure-requests": "1",
    "sec-fetch-dest": "document",
    "sec-fetch-mode": "navigate",
    "sec-fetch-site": "same-origin",
  };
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

function extractChallengeUrl(body: string): string {
  try {
    const parsed: unknown = JSON.parse(body);
    const obj = asRecord(parsed);
    if (obj && typeof obj.challenge_url === "string") return obj.challenge_url;
  } catch {
    // ignore
  }
  return "";
}

function parseLoginForm(
  html: string,
  pageUrl: string,
): { actionUrl: string; fields: Record<string, string> } | null {
  const forms = [...html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)];
  let selected: { attrs: string; inner: string } | null = null;
  for (const match of forms) {
    const attrs = match[1] ?? "";
    const inner = match[2] ?? "";
    if (/login-submit/i.test(attrs) || /session_password/i.test(inner)) {
      selected = { attrs, inner };
      break;
    }
  }
  if (!selected) return null;
  const action = attr(selected.attrs, "action") || "/checkpoint/lg/login-submit";
  const fields: Record<string, string> = {};
  for (const inputMatch of selected.inner.matchAll(/<input\b[^>]*>/gi)) {
    const tag = inputMatch[0] ?? "";
    const name = attr(tag, "name");
    if (name === "") continue;
    const type = (attr(tag, "type") || "text").toLowerCase();
    if (["submit", "button", "reset", "file"].includes(type)) continue;
    const value = attr(tag, "value");
    fields[name] = decodeHTML(value);
  }
  return { actionUrl: resolveUrl(pageUrl, decodeHTML(action)), fields };
}

function classifyChallengeKind(rawType: string, text: string, body: string): ChallengeKind {
  const raw = rawType.trim().toLowerCase();
  if (/^(email|mail)$/.test(raw)) return "email";
  if (/^(sms|phone|text)$/.test(raw)) return "sms";
  if (/^(2fa|totp|authenticator|app_2fa|mfa)$/.test(raw)) return "2fa";
  if (/^(in_app|in-app|app|app_approval|approval)$/.test(raw)) return "in_app";
  if (/^(captcha|recaptcha)$/.test(raw)) return "captcha";

  const lower = text.toLowerCase();
  if (/captcha|verify you(?:'| a)?re human|security check/.test(lower)) {
    if (!/enter the code|verification code|challengeId/i.test(body)) return "captcha";
  }
  if (/authenticator|authentication app|two-factor|two-step|two step|6-digit|6 digit/.test(lower)) {
    return "2fa";
  }
  if (/linkedin (?:mobile )?app|approve|approval|sign in on your phone|tap.*(?:approve|yes)/.test(lower)) {
    return "in_app";
  }
  if (/text message|sms|mobile number|phone number|sent.*phone/.test(lower)) {
    return "sms";
  }
  if (/email|inbox|mail/.test(lower)) {
    return "email";
  }
  return "unknown";
}

function buildCaptchaState(
  baseUrl: string,
  url: string,
  jar: CookieJar,
  now: Date,
): ChallengeState {
  return {
    version: 1,
    kind: "captcha",
    pageUrl: url,
    actionUrl: resolveUrl(url, "/checkpoint/challenge/verify"),
    method: "POST",
    fields: {},
    cookies: jarToRecord(jar),
    codeField: "",
    createdAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + CHALLENGE_TTL_MS).toISOString(),
  };
}

function challengeMessage(kind: ChallengeKind): string {
  switch (kind) {
    case "2fa":
      return "LinkedIn requires a 2FA code from the authenticator app";
    case "email":
      return "LinkedIn sent a verification code by email; submit it to /accounts/{id}/challenge";
    case "sms":
      return "LinkedIn sent a verification code by SMS; submit it to /accounts/{id}/challenge";
    case "in_app":
      return "Approve the sign-in in the LinkedIn mobile app, then poll /accounts/{id}/challenge";
    case "captcha":
      return "LinkedIn requires a CAPTCHA; complete verification in a browser or trusted network";
    default:
      return "LinkedIn requires a verification code; submit it to /accounts/{id}/challenge";
  }
}

function detectVerifyError(text: string): "rejected" | "expired" | null {
  const lower = text.toLowerCase();
  if (
    /(challenge|verification|session|code|request).{0,50}(expired|timed out|no longer valid)/.test(
      lower,
    ) ||
    /expired/.test(lower)
  ) {
    return "expired";
  }
  if (
    /(code|pin).{0,60}(incorrect|invalid|wrong|not right|didn.t work|try again)/.test(lower) ||
    /(incorrect|invalid|wrong) (code|pin)/.test(lower) ||
    /that code didn.t work|please try again|check the code/.test(lower)
  ) {
    return "rejected";
  }
  return null;
}

function detectUasDisabledResult(
  loginResult: string,
  status: number,
  body: string,
  now: Date,
): { reason: AccountDisabledReason; message: string; liftAt?: string } | null {
  const code = loginResult.trim().toUpperCase();
  const parsedFromBody = parseRestriction(body, body, "", now);
  if (parsedFromBody) return parsedFromBody;

  if (/^(?:ACCOUNT|USER|MEMBER)_DISABLED$|^DISABLED$/.test(code)) {
    return {
      reason: "account_disabled",
      message: "LinkedIn reported that this account is disabled",
    };
  }
  if (/^(?:ACCOUNT|USER|MEMBER)_LOCKED$|^LOCKED$/.test(code)) {
    return {
      reason: "account_locked",
      message: "LinkedIn reported that this account is locked",
    };
  }
  if (/^(?:ACCOUNT|USER|MEMBER)_SUSPENDED$|^SUSPENDED$/.test(code)) {
    return {
      reason: "account_suspended",
      message: "LinkedIn reported that this account is suspended",
    };
  }
  if (/^(?:ACCOUNT|USER|MEMBER)_HIBERNATED$|^HIBERNATED$/.test(code)) {
    return {
      reason: "account_hibernated",
      message: "LinkedIn reported that this account is hibernated",
    };
  }
  if (/^(?:ACCOUNT|USER|MEMBER)_RESTRICTED$|^RESTRICTED$/.test(code)) {
    return {
      reason: "temporarily_restricted",
      message: "LinkedIn reported that this account is restricted",
    };
  }
  if (status === 403 && code !== "" && code !== "CHALLENGE") {
    return {
      reason: "account_disabled",
      message: `LinkedIn denied access to this account (${code})`,
    };
  }
  return null;
}

function parseRestriction(
  text: string,
  body: string,
  url: string,
  now: Date,
): { reason: AccountDisabledReason; message: string; liftAt?: string } | null {
  const lowerText = text.toLowerCase();
  const bodySample = body.slice(0, 200_000).toLowerCase();
  const combined = `${lowerText} ${bodySample}`;
  const path = safePath(url).toLowerCase();

  let reason: AccountDisabledReason | null = null;
  let defaultMessage = "LinkedIn temporarily restricted this account";

  if (
    /account (?:has been |is |was )?disabled|permanently restricted|cuenta (?:ha sido |está |esta )?deshabilitada|restringida permanentemente/.test(
      lowerText,
    ) ||
    /\/checkpoint\/disabled\b/.test(path)
  ) {
    reason = "account_disabled";
    defaultMessage = "LinkedIn disabled this account";
  } else if (
    /account (?:has been |is |was )?suspended|cuenta (?:ha sido |está |esta )?suspendida/.test(
      lowerText,
    )
  ) {
    reason = "account_suspended";
    defaultMessage = "LinkedIn suspended this account";
  } else if (
    /account (?:has been |is )?hibernated|cuenta (?:está |esta )?hibernada/.test(lowerText)
  ) {
    reason = "account_hibernated";
    defaultMessage = "LinkedIn account is hibernated";
  } else if (
    /account (?:has been |is |was )?locked|we(?:'| ha)ve locked your account|cuenta (?:ha sido |está |esta )?bloqueada/.test(
      lowerText,
    )
  ) {
    reason = "account_locked";
    defaultMessage = "LinkedIn locked this account";
  } else if (
    /temporarily restricted|restriction will be lifted|rehab[-_ ]?challenge|rehabrestrictionchallenge|unusually high volume|account (?:has been |is )?restricted|restringida temporalmente|cuenta (?:ha sido |está |esta )?restringida/.test(
      combined,
    ) ||
    /\/checkpoint\/(?:rm|rp|restricted)\b|\/account-restricted\b/.test(path)
  ) {
    reason = "temporarily_restricted";
    defaultMessage = "LinkedIn temporarily restricted this account";
  }

  if (!reason) return null;

  const liftAt = extractLiftAt(text, body, now);
  const message = liftAt
    ? `${defaultMessage}; next evaluation scheduled for ${liftAt}`
    : defaultMessage;
  return { reason, message, ...(liftAt ? { liftAt } : {}) };
}

function extractLiftAt(text: string, body: string, now: Date): string | undefined {
  // 1. Absolute English dates ("restriction will be lifted on Dec 24, 2026 12:26 AM UTC", etc.)
  const absMatch =
    /(?:restriction will be lifted on|lifted on|available again on|try again (?:on|after)|restricted until|locked until|until)\s+([A-Z][a-z]{2,8}\s+\d{1,2},?\s+\d{4}(?:,|\s+at)?\s+\d{1,2}:\d{2}\s*[AP]M(?:\s+[A-Z]{2,4})?)/i.exec(
      text,
    );
  if (absMatch?.[1]) {
    const parsed = parseEnglishDate(absMatch[1]);
    if (parsed) return parsed;
  }

  // 2. Relative durations ("try again in 24 hours", "wait 30 minutes", "intenta de nuevo en 2 horas")
  const relEn =
    /(?:try again in|wait|lifted in|available in|unlocks? in)\s+(\d{1,4})\s+(minute|minutes|min|mins|hour|hours|hr|hrs|day|days)\b/i.exec(
      text,
    );
  const relEs =
    /(?:intenta(?:lo)? de nuevo en|espera|disponible en)\s+(\d{1,4})\s+(minuto|minutos|hora|horas|d[ií]a|d[ií]as)\b/i.exec(
      text,
    );
  const rel = relEn ?? relEs;
  if (rel?.[1] && rel[2]) {
    const amount = Number(rel[1]);
    const unit = rel[2].toLowerCase();
    if (Number.isFinite(amount) && amount > 0) {
      let ms = 0;
      if (unit.startsWith("min")) ms = amount * 60 * 1000;
      else if (unit.startsWith("h")) ms = amount * 60 * 60 * 1000;
      else if (unit.startsWith("d")) ms = amount * 24 * 60 * 60 * 1000;
      if (ms > 0) {
        return new Date(now.getTime() + ms).toISOString();
      }
    }
  }

  // 3. Structured epoch-ms or ISO timestamps embedded in checkpoint JSON payloads
  const jsonEpoch =
    /"(?:restrictionEndTime|liftAt|unlockTime|rehabEndTime|cooldownUntil)"\s*:\s*(\d{13})\b/.exec(
      body.slice(0, 200_000),
    );
  if (jsonEpoch?.[1]) {
    const ms = Number(jsonEpoch[1]);
    if (Number.isFinite(ms) && ms > now.getTime()) {
      return new Date(ms).toISOString();
    }
  }
  const jsonIso =
    /"(?:restrictionEndTime|liftAt|unlockTime|rehabEndTime|cooldownUntil)"\s*:\s*"(\d{4}-\d{2}-\d{2}T[^"]+)"/.exec(
      body.slice(0, 200_000),
    );
  if (jsonIso?.[1]) {
    const parsed = Date.parse(jsonIso[1]);
    if (Number.isFinite(parsed) && parsed > now.getTime()) {
      return new Date(parsed).toISOString();
    }
  }

  return undefined;
}

function parseEnglishDate(value: string): string | undefined {
  const normalized = value.trim().replace(/\s+at\s+/i, " ").replace(/,\s+(?=\d{1,2}:\d{2})/, " ");
  const m =
    /^([A-Za-z]{3,9})\s+(\d{1,2}),?\s+(\d{4})\s+(\d{1,2}):(\d{2})\s*([AP]M)(?:\s+([A-Z]{2,4}))?$/i.exec(
      normalized,
    );
  if (!m) {
    const parsed = Date.parse(normalized);
    return Number.isFinite(parsed) ? new Date(parsed).toISOString() : undefined;
  }
  const months: Record<string, number> = {
    jan: 0,
    january: 0,
    feb: 1,
    february: 1,
    mar: 2,
    march: 2,
    apr: 3,
    april: 3,
    may: 4,
    jun: 5,
    june: 5,
    jul: 6,
    july: 6,
    aug: 7,
    august: 7,
    sep: 8,
    sept: 8,
    september: 8,
    oct: 9,
    october: 9,
    nov: 10,
    november: 10,
    dec: 11,
    december: 11,
  };
  const month = months[(m[1] ?? "").toLowerCase()];
  if (month === undefined) return undefined;
  const day = Number(m[2]);
  const year = Number(m[3]);
  let hour = Number(m[4]) % 12;
  if ((m[6] ?? "").toUpperCase() === "PM") hour += 12;
  const minute = Number(m[5]);
  const tz = (m[7] ?? "UTC").toUpperCase();
  const offsets: Record<string, number> = {
    PST: -8,
    PDT: -7,
    MST: -7,
    MDT: -6,
    CST: -6,
    CDT: -5,
    EST: -5,
    EDT: -4,
    UTC: 0,
    GMT: 0,
  };
  const offset = offsets[tz];
  if (offset === undefined) {
    const fallback = Date.parse(normalized);
    return Number.isFinite(fallback) ? new Date(fallback).toISOString() : undefined;
  }
  const utc = Date.UTC(year, month, day, hour, minute) - offset * 60 * 60 * 1000;
  return new Date(utc).toISOString();
}

function visibleText(html: string): string {
  return decodeHTML(
    html
      .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
      .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
      .replace(/<[^>]+>/g, " ")
      .replace(/\s+/g, " "),
  ).trim();
}

function attr(tag: string, name: string): string {
  const re = new RegExp(
    `\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`,
    "i",
  );
  const m = re.exec(tag);
  return m?.[1] ?? m?.[2] ?? m?.[3] ?? "";
}

function resolveUrl(base: string, value: string): string {
  try {
    return new URL(value, base).toString();
  } catch {
    return value;
  }
}

function safePath(value: string): string {
  try {
    return new URL(value).pathname;
  } catch {
    return value;
  }
}

function mergeCookies(jar: CookieJar, cookies: ParsedSetCookies): void {
  for (const [name, value] of cookies.entries()) {
    jar.set(name, value);
  }
}

function jarHasSession(jar: CookieJar): boolean {
  return Boolean(jar.get("li_at"));
}

function jarToRecord(jar: CookieJar): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of jar.entries()) out[k] = v;
  return out;
}

function recordToJar(record: Record<string, string>): CookieJar {
  return new Map(Object.entries(record));
}

function cookieHeader(jar: CookieJar): string {
  return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
}

function credentialsFromJar(
  jar: CookieJar,
  input: LoginCredentials,
  fallbackUserAgent?: string,
): SiteCredentials {
  const liAt = stripOuterQuotes(jar.get("li_at") ?? "");
  const jsessionid = stripOuterQuotes(jar.get("JSESSIONID") ?? "");
  if (liAt === "" || jsessionid === "") {
    throw new LinkError("upstream_error", "login did not return a complete session");
  }
  const credentials: SiteCredentials = { liAt, jsessionid };
  const bcookie = jar.get("bcookie") ?? "";
  const bscookie = jar.get("bscookie") ?? "";
  if (bcookie !== "") credentials.bcookie = bcookie;
  if (bscookie !== "") credentials.bscookie = bscookie;
  const userAgent = input.userAgent?.trim() || fallbackUserAgent?.trim() || "";
  if (userAgent !== "") credentials.userAgent = userAgent;
  return credentials;
}

interface ParsedSetCookies {
  get(name: string): string;
  getRaw(name: string): string;
  entries(): Array<[string, string]>;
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
    entries: () => {
      const latest = new Map<string, string>();
      for (const [k, v] of pairs) latest.set(k, v);
      return [...latest.entries()];
    },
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
