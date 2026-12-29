import { LinkError } from "../../errors.js";
import { generateTotp, totpSecondsRemaining } from "../../totp.js";
import type {
  AuthFlowResult,
  AuthOptions,
  AuthenticateOptions,
  ChallengeKind,
  ChallengeState,
  ChallengeType,
  DeviceCookies,
  HttpTransport,
  LoginCredentials,
  LoginResult,
  SiteAuthenticator,
  SiteCredentials,
  SiteRequest,
  SiteResponse,
} from "../contracts.js";
import { asRecord, headerLookup, parseRetryAfterSeconds } from "./common.js";
import { CookieJar, jarHasSession, parseSetCookieHeader } from "./cookies.js";
import {
  buildCaptchaState,
  challengeMessage,
  detectVerifyError,
  isCaptchaPage,
  parseChallengeForm,
  parseLoginForm,
  resolveUrl,
  safePath,
  visibleText,
} from "./forms.js";
import { validateOperation } from "./ops/auth.js";
import {
  type AccountDisabledReason,
  AccountRestrictedError,
  type DisabledReason,
  detectUasDisabledResult,
  parseRestriction,
} from "./restrictions.js";

export {
  AccountRestrictedError,
  CookieJar,
  parseSetCookieHeader,
  type AccountDisabledReason,
  type AuthFlowResult,
  type AuthOptions,
  type AuthenticateOptions,
  type ChallengeKind,
  type ChallengeState,
  type ChallengeType,
  type DeviceCookies,
  type DisabledReason,
};

const DEFAULT_BASE_URL = "https://www.linkedin.com";
const DEFAULT_BROWSER_UA =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36";
const MOBILE_UA = "LinkedIn/8.8.1 CFNetwork/711.3.18 Darwin/14.0.0";
const MOBILE_X_UA = "LIAuthLibrary:3.2.4 com.linkedin.LinkedIn:8.8.1 iPhone:8.3";

const MAX_REDIRECTS = 6;
const RESTRICTION_OR_AUTH_PATH_RE =
  /\/checkpoint\/(?:challenge|lg\/login|rm|rp|disabled|restricted)|\/uas\/login|\/login\b|\/authwall|\/account-restricted|\/rehab/;

interface PageInspection {
  kind: "restricted" | "challenge" | "login" | "none";
  message?: string;
  liftAt?: string;
  reason?: DisabledReason;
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
    options: AuthenticateOptions = {},
    signal?: AbortSignal,
  ): Promise<AuthFlowResult> {
    const getNow = options.now ?? (() => new Date());
    const now = getNow();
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
    options: AuthenticateOptions,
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
    throwIfRateLimited(boot);
    if (boot.status === 403) {
      const bootDisabled = detectUasDisabledResult("", boot.status, boot.body, now);
      if (bootDisabled) {
        throw new AccountRestrictedError(
          bootDisabled.message,
          bootDisabled.liftAt,
          bootDisabled.reason,
        );
      }
      throw new LinkError("upstream_error", "LinkedIn denied access during login bootstrap");
    }

    const jar = new CookieJar();
    jar.applyResponse(boot, now.getTime());
    const bootJsession = jar.get("JSESSIONID");
    if (jar.getUnquoted("JSESSIONID") === "") {
      throw new LinkError("upstream_error", "login bootstrap did not return JSESSIONID");
    }

    const form = new URLSearchParams();
    form.set("session_key", username);
    form.set("session_password", input.password);
    form.set("JSESSIONID", bootJsession);

    const postHeaders = uasLoginHeaders(true);
    const bootCookieHeader = jar.toHeader();
    if (bootCookieHeader !== "") postHeaders.cookie = bootCookieHeader;

    const loginReq: SiteRequest = {
      method: "POST",
      url: uasUrl,
      headers: postHeaders,
      body: form.toString(),
    };
    if (input.proxy) loginReq.proxy = input.proxy;

    const resp = await this.transport.send(loginReq, signal);
    throwIfRateLimited(resp);
    const result = parseUASLoginResult(resp.body);
    jar.applyResponse(resp, now.getTime());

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
            now,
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
          if (
            error instanceof LinkError &&
            (error.code === "rate_limited" ||
              error.code === "upstream_timeout" ||
              error.code === "timeout")
          ) {
            throw error;
          }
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
    options: AuthenticateOptions,
    signal: AbortSignal | undefined,
    now: Date,
  ): Promise<AuthFlowResult> {
    const jar = new CookieJar();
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
      now,
    );

    const seedInspection = this.inspectPage(seed.res.body, seed.res, seed.url, jar, now);
    if (seedInspection.kind === "restricted") {
      throw this.restrictedError(seedInspection);
    }
    if (seedInspection.kind === "challenge" && seedInspection.state) {
      return this.handleChallenge(input, seedInspection.state, options, signal, now);
    }
    if (jarHasSession(jar) && seedInspection.kind !== "login") {
      const credentials = credentialsFromJar(
        jar,
        input,
        input.userAgent?.trim() || DEFAULT_BROWSER_UA,
      );
      const account = await this.validate(credentials, input.proxy, signal);
      return { status: "success", credentials, account, result: "PASS" };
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
    const jsid = jar.getUnquoted("JSESSIONID");
    if (jsid !== "") headers["csrf-token"] = jsid;

    const res = await this.sendFollowing(
      "POST",
      loginForm.actionUrl,
      headers,
      body,
      jar,
      input.proxy,
      signal,
      now,
    );

    const inspection = this.inspectPage(res.res.body, res.res, res.url, jar, now);
    if (inspection.kind === "restricted") {
      throw this.restrictedError(inspection);
    }

    if (jarHasSession(jar) && inspection.kind !== "challenge" && inspection.kind !== "login") {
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
    options: AuthenticateOptions,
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
      const getNow = options.now ?? (() => new Date());
      const currentNow = getNow();
      const remaining = totpSecondsRemaining(currentNow.getTime());
      let submitNow = currentNow;
      if (remaining < 3) {
        const waitMs = Math.ceil(remaining * 1000) + 250;
        await abortableSleep(waitMs, signal);
        const afterWait = getNow();
        submitNow =
          afterWait.getTime() > currentNow.getTime()
            ? afterWait
            : new Date(currentNow.getTime() + waitMs);
      }
      const code = await generateTotp(options.totpSecret, submitNow.getTime());
      return this.submitChallenge(input, state, code, signal, submitNow);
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
    const jar = CookieJar.fromRecord(state.cookies);
    const fields: Record<string, string> = { ...state.fields };
    fields[state.codeField || "pin"] = code;

    const headers = desktopHeaders(input.userAgent);
    headers["content-type"] = "application/x-www-form-urlencoded";
    headers.origin = this.baseUrl;
    headers.referer = state.pageUrl;
    const jsid = jar.getUnquoted("JSESSIONID");
    if (jsid !== "") headers["csrf-token"] = jsid;

    const res = await this.sendFollowing(
      "POST",
      state.actionUrl,
      headers,
      new URLSearchParams(fields).toString(),
      jar,
      input.proxy,
      signal,
      now,
    );

    const inspection = this.inspectPage(res.res.body, res.res, res.url, jar, now);
    if (inspection.kind === "restricted") {
      throw this.restrictedError(inspection);
    }

    if (jarHasSession(jar) && inspection.kind !== "challenge" && inspection.kind !== "login") {
      const credentials = credentialsFromJar(
        jar,
        input,
        input.userAgent?.trim() || DEFAULT_BROWSER_UA,
      );
      const account = await this.validate(credentials, input.proxy, signal);
      return { status: "success", credentials, account, result: "PASS" };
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
    const jar = CookieJar.fromRecord(state.cookies);
    const res = await this.sendFollowing(
      "GET",
      state.pageUrl,
      desktopHeaders(input.userAgent),
      undefined,
      jar,
      input.proxy,
      signal,
      now,
    );
    const inspection = this.inspectPage(res.res.body, res.res, res.url, jar, now);
    if (inspection.kind === "restricted") {
      throw this.restrictedError(inspection);
    }
    if (jarHasSession(jar) && inspection.kind !== "challenge" && inspection.kind !== "login") {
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
    if (res.res.status >= 400) {
      throw new LinkError(
        "upstream_error",
        `LinkedIn returned HTTP ${res.res.status} while polling challenge`,
      );
    }
    if (inspection.kind === "login") {
      throw new LinkError("challenge_expired", "the sign-in challenge is no longer active");
    }
    return {
      status: "challenge",
      challenge: {
        ...state,
        cookies: jar.toRecord(),
      },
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

    const restriction = parseRestriction(text, body, url, now);
    if (restriction) {
      return {
        kind: "restricted",
        message: restriction.message,
        reason: restriction.reason,
        ...(restriction.liftAt ? { liftAt: restriction.liftAt } : {}),
      };
    }

    const state = parseChallengeForm(body, url, jar, now);
    if (state) return { kind: "challenge", state };

    if (isCaptchaPage(text, body)) {
      return {
        kind: "challenge",
        state: buildCaptchaState(url, jar, now),
      };
    }

    if (
      /sign in|iniciar sesión|join now|forgot password|session_password|login-submit/i.test(
        text,
      ) ||
      /\/checkpoint\/lg\/login|\/uas\/login|\/login\b/.test(safePath(url))
    ) {
      if (/\b(?:captcha|recaptcha|arkose|funcaptcha)\b|verify you(?:'| a)?re human/i.test(text)) {
        return {
          kind: "challenge",
          state: buildCaptchaState(url, jar, now),
        };
      }
      return { kind: "login" };
    }

    if (res.status >= 400 && !jarHasSession(jar)) {
      return { kind: "none" };
    }
    return { kind: "none" };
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
    now: Date,
  ): Promise<{ res: SiteResponse; url: string }> {
    let currentUrl = url;
    let currentMethod: "GET" | "POST" = method;
    let currentBody = body;
    const currentHeaders: Record<string, string> = { ...headers };
    let referer = headers.referer;

    for (let redirects = 0; redirects <= MAX_REDIRECTS; redirects++) {
      const sendHeaders: Record<string, string> = { ...currentHeaders };
      if (referer) sendHeaders.referer = referer;
      const cookie = jar.toHeader();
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
      throwIfRateLimited(res);
      jar.applyResponse(res, now.getTime());

      if (res.status >= 300 && res.status < 400) {
        const location = headerLookup(res.headers, "location");
        if (!location) return { res, url: currentUrl };
        const nextUrl = resolveUrl(currentUrl, location);
        if (isHttpsDowngrade(currentUrl, nextUrl)) {
          throw new LinkError(
            "upstream_error",
            "refusing HTTPS to HTTP redirect downgrade",
          );
        }
        const nextPath = safePath(nextUrl).toLowerCase();
        if (
          jarHasSession(jar) &&
          jar.getUnquoted("JSESSIONID") !== "" &&
          !RESTRICTION_OR_AUTH_PATH_RE.test(nextPath)
        ) {
          return {
            res: { status: 200, headers: res.headers, body: "" },
            url: nextUrl,
          };
        }
        referer = currentUrl;
        currentUrl = nextUrl;
        if (res.status !== 307 && res.status !== 308) {
          if (currentMethod === "POST") {
            deleteHeaderCaseInsensitive(currentHeaders, "content-type");
            deleteHeaderCaseInsensitive(currentHeaders, "origin");
            deleteHeaderCaseInsensitive(currentHeaders, "csrf-token");
          }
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

function throwIfRateLimited(res: SiteResponse): void {
  if (res.status === 429 || res.status === 999) {
    const retryAfter = parseRetryAfterSeconds(headerLookup(res.headers, "retry-after"));
    throw new LinkError(
      "rate_limited",
      `upstream returned HTTP ${res.status}`,
      retryAfter !== undefined && retryAfter > 0 ? { retryAfter } : {},
    );
  }
}

function isHttpsDowngrade(fromUrl: string, toUrl: string): boolean {
  try {
    const from = new URL(fromUrl);
    const to = new URL(toUrl);
    return from.protocol === "https:" && to.protocol === "http:";
  } catch {
    return false;
  }
}

function deleteHeaderCaseInsensitive(headers: Record<string, string>, name: string): void {
  const target = name.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === target) {
      delete headers[key];
    }
  }
}

function abortableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  if (signal?.aborted) {
    return Promise.reject(
      new LinkError("upstream_timeout", "upstream request aborted", {
        cause: signal.reason,
      }),
    );
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(
        new LinkError("upstream_timeout", "upstream request aborted", {
          cause: signal?.reason,
        }),
      );
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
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

function credentialsFromJar(
  jar: CookieJar,
  input: LoginCredentials,
  fallbackUserAgent?: string,
): SiteCredentials {
  const liAt = jar.getUnquoted("li_at");
  const jsessionid = jar.getUnquoted("JSESSIONID");
  if (liAt === "" || jsessionid === "") {
    throw new LinkError("upstream_error", "login did not return a complete session");
  }
  const credentials: SiteCredentials = { liAt, jsessionid };
  const bcookie = jar.get("bcookie");
  const bscookie = jar.get("bscookie");
  if (bcookie !== "") credentials.bcookie = bcookie;
  if (bscookie !== "") credentials.bscookie = bscookie;
  const userAgent = input.userAgent?.trim() || fallbackUserAgent?.trim() || "";
  if (userAgent !== "") credentials.userAgent = userAgent;
  return credentials;
}
