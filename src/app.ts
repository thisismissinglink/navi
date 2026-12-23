import type { AccountStore } from "./accounts/store.js";
import { type AccountRecord, toPublicAccount, type UpdateAccountPatch } from "./accounts/types.js";
import { accountAad, decryptSecret, encryptSecret, mailAad, totpAad } from "./crypto.js";
import {
  createMailProvider,
  type MailAuthSecret,
  parseMailCredentialsInput,
} from "./mail/index.js";
import { NaviError, toProblemDetails } from "./navi-error.js";
import { buildOpenApiSpec } from "./openapi.js";
import type { ProvisionDeps } from "./provision.js";
import {
  clearAccountChallenge,
  refreshAccountById,
  refreshAllAccounts,
  resolveAccountChallenge,
} from "./provision.js";
import type { SqlSessionStore } from "./sessions/sql.js";
import { normalizeTotpSecret } from "./totp.js";

const MAX_BODY_BYTES = 64 * 1024;
const INTEGER_ID_PATTERN = /^[1-9]\d{0,15}$/;
const PROXY_SCHEMES = new Set(["http:", "https:", "socks5:", "socks5h:"]);

export interface AppDeps extends ProvisionDeps {
  accounts: AccountStore;
  sessions: SqlSessionStore;
  adminToken: string;
}

export interface NaviApp {
  deps: AppDeps;
  handle(request: Request): Promise<Response>;
}

function baseHeaders(extra?: Record<string, string>): Headers {
  const headers = new Headers({
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
  });
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      headers.set(k, v);
    }
  }
  return headers;
}

function json(status: number, body: unknown, extraHeaders?: Record<string, string>): Response {
  const headers = baseHeaders(extraHeaders);
  headers.set("content-type", "application/json; charset=utf-8");
  return new Response(JSON.stringify(body), { status, headers });
}

function noContent(extraHeaders?: Record<string, string>): Response {
  return new Response(null, { status: 204, headers: baseHeaders(extraHeaders) });
}

function problemResponse(
  error: unknown,
  instance?: string,
  extraHeaders?: Record<string, string>,
): Response {
  const problem = toProblemDetails(error, instance);
  const headers = baseHeaders(extraHeaders);
  headers.set("content-type", "application/problem+json; charset=utf-8");
  if (problem.retry_after !== undefined) {
    headers.set("retry-after", String(problem.retry_after));
  }
  if (problem.status === 401 && !headers.has("www-authenticate")) {
    headers.set("www-authenticate", 'Bearer realm="navi"');
  }
  return new Response(JSON.stringify(problem), { status: problem.status, headers });
}

function allowHeader(methods: readonly string[]): string {
  return methods.join(", ");
}

function optionsResponse(methods: readonly string[]): Response {
  return noContent({ allow: allowHeader(methods) });
}

function methodNotAllowed(methods: readonly string[], instance: string): Response {
  return problemResponse(
    new NaviError(
      "method_not_allowed",
      `method not allowed; supported methods: ${allowHeader(methods)}`,
      405,
    ),
    instance,
    { allow: allowHeader(methods) },
  );
}

async function digest(value: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}

async function constantTimeEqual(left: string, right: string): Promise<boolean> {
  const [a, b] = await Promise.all([digest(left), digest(right)]);
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

async function authorized(request: Request, token: string): Promise<boolean> {
  if (token === "") return false;
  const header = request.headers.get("authorization") ?? "";
  if (!header.startsWith("Bearer ")) return false;
  return constantTimeEqual(header.slice("Bearer ".length), token);
}

function isJsonMediaType(headerValue: string): boolean {
  const mime = (headerValue.split(";")[0] ?? "").trim().toLowerCase();
  return mime === "application/json" || (mime.startsWith("application/") && mime.endsWith("+json"));
}

async function readJson(request: Request): Promise<Record<string, unknown>> {
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
    throw new NaviError("payload_too_large", "request body is too large", 413);
  }
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) {
    throw new NaviError("payload_too_large", "request body is too large", 413);
  }
  if (text.trim() === "") return {};

  const contentType = request.headers.get("content-type");
  if (contentType && !isJsonMediaType(contentType)) {
    throw new NaviError(
      "unsupported_media_type",
      "Content-Type must be application/json",
      415,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new NaviError("invalid_json", "request body must be valid JSON", 400);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new NaviError("invalid_json", "request body must be a JSON object", 400);
  }
  return parsed as Record<string, unknown>;
}

function requireString(body: Record<string, unknown>, key: string, max = 512): string {
  const value = body[key];
  if (typeof value !== "string" || value.trim() === "") {
    throw new NaviError("invalid_request", `${key} is required`, 400);
  }
  if (value.length > max) {
    throw new NaviError("invalid_request", `${key} is too long`, 400);
  }
  return value;
}

function optionalString(
  body: Record<string, unknown>,
  key: string,
  max = 512,
): string | null | undefined {
  const value = body[key];
  if (value === undefined) return undefined;
  if (value === null || value === "") return null;
  if (typeof value !== "string" || value.length > max) {
    throw new NaviError("invalid_request", `${key} must be a string`, 400);
  }
  return value;
}

function optionalBoolean(body: Record<string, unknown>, key: string): boolean | undefined {
  const value = body[key];
  if (value === undefined) return undefined;
  if (typeof value !== "boolean") {
    throw new NaviError("invalid_request", `${key} must be a boolean`, 400);
  }
  return value;
}

function validProxy(value: string): boolean {
  try {
    const url = new URL(value);
    return PROXY_SCHEMES.has(url.protocol) && url.hostname !== "";
  } catch {
    return false;
  }
}

function parseProxy(body: Record<string, unknown>): string | null | undefined {
  const value = optionalString(body, "proxy", 1024);
  if (value === undefined || value === null) return value;
  if (!validProxy(value)) throw new NaviError("invalid_request", "proxy url is invalid", 400);
  return value;
}

function parseBooleanQuery(url: URL, name: string, fallback: boolean): boolean {
  const raw = url.searchParams.get(name);
  if (raw === null || raw.trim() === "") return fallback;
  const value = raw.trim().toLowerCase();
  if (value === "true" || value === "1") return true;
  if (value === "false" || value === "0") return false;
  throw new NaviError("invalid_request", `${name} must be true or false`, 400);
}

function parseSinceDaysQuery(url: URL): number {
  const raw = url.searchParams.get("since_days");
  if (raw === null || raw.trim() === "") return 1;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0 || parsed > 365) {
    throw new NaviError("invalid_request", "since_days must be a number between 1 and 365", 400);
  }
  return parsed;
}

function accountIdFromPath(path: string, pattern: RegExp): number | null {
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

async function encryptMailInput(key: CryptoKey, accountId: number, raw: unknown) {
  const creds = parseMailCredentialsInput(raw);
  const authEnc = await encryptSecret(key, JSON.stringify(creds.auth), mailAad(accountId));
  return {
    provider: creds.provider,
    email: creds.email,
    host: creds.host,
    port: creds.port,
    authEnc,
  };
}

export function createApp(deps: AppDeps): NaviApp {
  async function dispatch(request: Request, url: URL, path: string, method: string): Promise<Response> {
    if (path === "/healthz") {
      const allowed = ["GET", "HEAD", "OPTIONS"];
      if (method === "OPTIONS") return optionsResponse(allowed);
      if (method === "GET") return json(200, { ok: true });
      return methodNotAllowed(allowed, path);
    }

    if (path === "/openapi.json") {
      const allowed = ["GET", "HEAD", "OPTIONS"];
      if (method === "OPTIONS") return optionsResponse(allowed);
      if (method === "GET") return json(200, buildOpenApiSpec(url.origin));
      return methodNotAllowed(allowed, path);
    }

    if (!(await authorized(request, deps.adminToken))) {
      return problemResponse(
        new NaviError("unauthorized", "missing or invalid bearer token", 401),
        path,
      );
    }

    if (path === "/status") {
      const allowed = ["GET", "HEAD", "OPTIONS"];
      if (method === "OPTIONS") return optionsResponse(allowed);
      if (method !== "GET") return methodNotAllowed(allowed, path);
      const nowIso = (deps.now?.() ?? new Date()).toISOString();
      const [accounts, sessions] = await Promise.all([
        deps.accounts.list(),
        deps.sessions.list(true),
      ]);
      return json(200, {
        accounts: {
          total: accounts.length,
          enabled: accounts.filter((account) => account.enabled).length,
          with_totp: accounts.filter((account) => Boolean(account.totpSecretEnc)).length,
          with_mail: accounts.filter((account) => Boolean(account.mail)).length,
          pending_challenges: accounts.filter(
            (account) =>
              Boolean(account.pendingChallengeEnc) &&
              (!account.pendingChallengeExpiresAt || account.pendingChallengeExpiresAt > nowIso),
          ).length,
          disabled: accounts.filter((account) => Boolean(account.disabledReason)).length,
          in_cooldown: accounts.filter((account) => {
            const until = account.nextEvalAt ?? account.cooldownUntil;
            return Boolean(until && until > nowIso);
          }).length,
        },
        sessions: { valid: sessions.length },
      });
    }

    if (path === "/accounts") {
      const allowed = ["GET", "HEAD", "POST", "OPTIONS"];
      if (method === "OPTIONS") return optionsResponse(allowed);
      if (method === "GET") {
        const accounts = await deps.accounts.list();
        return json(200, { accounts: accounts.map(toPublicAccount) });
      }
      if (method === "POST") {
        const body = await readJson(request);
        if (body.id !== undefined) {
          throw new NaviError("invalid_request", "id is assigned automatically by the database", 400);
        }
        const username = requireString(body, "username", 320).trim();
        const password = requireString(body, "password", 512);
        const proxy = parseProxy(body);
        const userAgent = optionalString(body, "user_agent", 1024);
        const enabled = optionalBoolean(body, "enabled") ?? true;
        const rawTotp = optionalString(body, "totp_secret", 512);
        const normalizedTotp = rawTotp ? normalizeTotpSecret(rawTotp) : undefined;
        const rawMail = body.mail !== undefined && body.mail !== null ? body.mail : undefined;
        if (rawMail !== undefined) {
          parseMailCredentialsInput(rawMail);
        }
        const account = await deps.accounts.create(
          {
            username,
            ...(proxy ? { proxy } : {}),
            ...(userAgent ? { userAgent } : {}),
            enabled,
          },
          async (accountId) => {
            const passwordEnc = await encryptSecret(deps.key, password, accountAad(accountId));
            const totpSecretEnc = normalizedTotp
              ? await encryptSecret(deps.key, normalizedTotp, totpAad(accountId))
              : undefined;
            const mail =
              rawMail !== undefined
                ? await encryptMailInput(deps.key, accountId, rawMail)
                : undefined;
            return {
              passwordEnc,
              ...(totpSecretEnc ? { totpSecretEnc } : {}),
              ...(mail ? { mail } : {}),
            };
          },
          (deps.now?.() ?? new Date()).toISOString(),
        );
        return json(
          201,
          { account: toPublicAccount(account) },
          { location: `/accounts/${account.id}` },
        );
      }
      return methodNotAllowed(allowed, path);
    }

    const challengePath = accountIdFromPath(path, /^\/accounts\/([^/]+)\/challenge$/);
    if (challengePath) {
      const allowed = ["GET", "HEAD", "POST", "DELETE", "OPTIONS"];
      if (method === "OPTIONS") return optionsResponse(allowed);
      if (method === "GET") {
        const account = await deps.accounts.get(challengePath);
        if (!account) throw new NaviError("account_not_found", "account not found", 404);
        const nowIso = (deps.now?.() ?? new Date()).toISOString();
        if (
          !account.pendingChallengeEnc ||
          !account.pendingChallengeType ||
          !account.pendingChallengeExpiresAt ||
          account.pendingChallengeExpiresAt <= nowIso
        ) {
          throw new NaviError("challenge_not_found", "account has no pending sign-in challenge", 404);
        }
        return json(200, {
          challenge: {
            account_id: account.id,
            type: account.pendingChallengeType,
            expires_at: account.pendingChallengeExpiresAt,
          },
        });
      }
      if (method === "POST") {
        const body = await readJson(request);
        const code = optionalString(body, "code", 64);
        const poll = optionalBoolean(body, "poll");
        const result = await resolveAccountChallenge(deps, challengePath, {
          ...(code ? { code } : {}),
          ...(poll !== undefined ? { poll } : {}),
        });
        return json(result.status === "challenge" ? 202 : 200, { result });
      }
      if (method === "DELETE") {
        await clearAccountChallenge(deps, challengePath);
        return noContent();
      }
      return methodNotAllowed(allowed, path);
    }

    const mailPath = accountIdFromPath(path, /^\/accounts\/([^/]+)\/mail$/);
    if (mailPath) {
      const allowed = ["GET", "HEAD", "PUT", "DELETE", "OPTIONS"];
      if (method === "OPTIONS") return optionsResponse(allowed);
      if (method === "GET") {
        const existing = await deps.accounts.get(mailPath);
        if (!existing) throw new NaviError("account_not_found", "account not found", 404);
        if (!existing.mail) {
          throw new NaviError("mail_not_configured", "account has no mail credentials", 404);
        }
        const mailMeta = {
          provider: existing.mail.provider,
          email: existing.mail.email,
          host: existing.mail.host,
          port: existing.mail.port,
        };
        const shouldVerify = parseBooleanQuery(url, "verify", false);
        if (!shouldVerify) {
          return json(200, { mail: mailMeta });
        }
        const sinceDays = parseSinceDaysQuery(url);
        const auth = JSON.parse(
          await decryptSecret(deps.key, existing.mail.authEnc, mailAad(existing.id)),
        ) as MailAuthSecret;
        const provider = createMailProvider({ ...mailMeta, auth }, deps.openSocket);
        const now = deps.now?.() ?? new Date();
        const since = new Date(now.getTime() - sinceDays * 24 * 60 * 60 * 1000);
        const code = await provider.fetchLatestCode({ to: mailMeta.email, since });
        return json(200, {
          mail: mailMeta,
          verification: {
            ok: true,
            code_found: code !== null,
            ...(code ? { code_length: code.length } : {}),
          },
        });
      }
      if (method === "PUT") {
        const existing = await deps.accounts.get(mailPath);
        if (!existing) throw new NaviError("account_not_found", "account not found", 404);
        const body = await readJson(request);
        const mail = await encryptMailInput(deps.key, mailPath, body);
        const nowIso = (deps.now?.() ?? new Date()).toISOString();
        await deps.accounts.setMailCredentials(mailPath, mail, nowIso);
        return json(200, {
          mail: {
            provider: mail.provider,
            email: mail.email,
            host: mail.host,
            port: mail.port,
          },
        });
      }
      if (method === "DELETE") {
        const existing = await deps.accounts.get(mailPath);
        if (!existing) throw new NaviError("account_not_found", "account not found", 404);
        const nowIso = (deps.now?.() ?? new Date()).toISOString();
        await deps.accounts.setMailCredentials(mailPath, null, nowIso);
        return noContent();
      }
      return methodNotAllowed(allowed, path);
    }

    const accountPath = accountIdFromPath(path, /^\/accounts\/([^/]+)$/);
    if (accountPath) {
      const allowed = ["GET", "HEAD", "PATCH", "DELETE", "OPTIONS"];
      if (method === "OPTIONS") return optionsResponse(allowed);
      if (method === "GET") {
        const account = await deps.accounts.get(accountPath);
        if (!account) throw new NaviError("account_not_found", "account not found", 404);
        return json(200, { account: toPublicAccount(account) });
      }
      if (method === "PATCH") {
        const body = await readJson(request);
        const patch: UpdateAccountPatch = {};
        if (body.username !== undefined) {
          patch.username = requireString(body, "username", 320).trim();
        }
        if (body.password !== undefined) {
          const password = requireString(body, "password", 512);
          patch.passwordEnc = await encryptSecret(
            deps.key,
            password,
            accountAad(accountPath),
          );
        }
        const rawTotp = optionalString(body, "totp_secret", 512);
        if (rawTotp === null) {
          patch.totpSecretEnc = null;
        } else if (rawTotp !== undefined) {
          patch.totpSecretEnc = await encryptSecret(
            deps.key,
            normalizeTotpSecret(rawTotp),
            totpAad(accountPath),
          );
        }
        const proxy = parseProxy(body);
        if (proxy !== undefined) patch.proxy = proxy;
        const userAgent = optionalString(body, "user_agent", 1024);
        if (userAgent !== undefined) patch.userAgent = userAgent;
        const enabled = optionalBoolean(body, "enabled");
        if (enabled !== undefined) patch.enabled = enabled;
        if (body.mail === null) {
          patch.mail = null;
        } else if (body.mail !== undefined) {
          patch.mail = await encryptMailInput(deps.key, accountPath, body.mail);
        }
        const updated = await deps.accounts.update(
          accountPath,
          patch,
          (deps.now?.() ?? new Date()).toISOString(),
        );
        if (!updated) throw new NaviError("account_not_found", "account not found", 404);
        return json(200, { account: toPublicAccount(updated) });
      }
      if (method === "DELETE") {
        const removed = await deps.accounts.remove(accountPath);
        if (!removed) throw new NaviError("account_not_found", "account not found", 404);
        return noContent();
      }
      return methodNotAllowed(allowed, path);
    }

    if (path === "/admin/refresh/all") {
      const allowed = ["POST", "OPTIONS"];
      if (method === "OPTIONS") return optionsResponse(allowed);
      if (method !== "POST") return methodNotAllowed(allowed, path);
      const body = await readJson(request);
      const force = optionalBoolean(body, "force") ?? false;
      const summary = await refreshAllAccounts(deps, { force });
      return json(200, { summary });
    }

    const adminRefreshPath = accountIdFromPath(path, /^\/admin\/refresh\/([^/]+)$/);
    if (adminRefreshPath) {
      const allowed = ["POST", "OPTIONS"];
      if (method === "OPTIONS") return optionsResponse(allowed);
      if (method !== "POST") return methodNotAllowed(allowed, path);
      const body = await readJson(request);
      const force = optionalBoolean(body, "force") ?? false;
      const result = await refreshAccountById(deps, adminRefreshPath, { force });
      return json(result.status === "challenge" ? 202 : 200, { result });
    }

    if (path === "/sessions") {
      const allowed = ["GET", "HEAD", "OPTIONS"];
      if (method === "OPTIONS") return optionsResponse(allowed);
      if (method !== "GET") return methodNotAllowed(allowed, path);
      const sessions = await deps.sessions.list(parseBooleanQuery(url, "valid", true));
      return json(200, { sessions });
    }

    const sessionPath = accountIdFromPath(path, /^\/sessions\/([^/]+)$/);
    if (sessionPath) {
      const sessionId = String(sessionPath);
      const allowed = ["GET", "HEAD", "PATCH", "OPTIONS"];
      if (method === "OPTIONS") return optionsResponse(allowed);
      if (method === "GET") {
        const session = await deps.sessions.getLatestMeta(sessionId);
        if (!session) throw new NaviError("session_not_found", "session not found", 404);
        return json(200, { session });
      }
      if (method === "PATCH") {
        const body = await readJson(request);
        if (typeof body.valid !== "boolean") {
          throw new NaviError("invalid_request", "valid must be a boolean", 400);
        }
        await deps.sessions.setValid(sessionId, body.valid);
        const session = await deps.sessions.getLatestMeta(sessionId);
        return json(200, { session });
      }
      return methodNotAllowed(allowed, path);
    }

    throw new NaviError("not_found", "route not found", 404);
  }

  async function handle(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const rawMethod = request.method.toUpperCase();
    const isHead = rawMethod === "HEAD";
    const effectiveMethod = isHead ? "GET" : rawMethod;

    try {
      const response = await dispatch(request, url, path, effectiveMethod);
      if (isHead) {
        return new Response(null, { status: response.status, headers: response.headers });
      }
      return response;
    } catch (error) {
      const response = problemResponse(error, path);
      if (isHead) {
        return new Response(null, { status: response.status, headers: response.headers });
      }
      return response;
    }
  }

  return { deps, handle };
}

export type { AccountRecord };
