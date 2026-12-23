import type { AccountStore } from "./accounts/store.js";
import { newAccountId } from "./accounts/id.js";
import { type AccountRecord, toPublicAccount, type UpdateAccountPatch } from "./accounts/types.js";
import { accountAad, decryptSecret, encryptSecret, mailAad, totpAad } from "./crypto.js";
import {
  createMailProvider,
  type MailAuthSecret,
  parseMailCredentialsInput,
} from "./mail/index.js";
import { NaviError, toPublicError } from "./navi-error.js";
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
const ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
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

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

function errorResponse(error: unknown): Response {
  const publicError = toPublicError(error);
  return json(publicError.status, {
    error: { code: publicError.code, message: publicError.message },
  });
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

function parseValidQuery(url: URL): boolean {
  const raw = url.searchParams.get("valid");
  if (raw === null || raw.trim() === "") return true;
  const value = raw.trim().toLowerCase();
  if (value === "true" || value === "1") return true;
  if (value === "false" || value === "0") return false;
  throw new NaviError("invalid_request", "valid must be true or false", 400);
}

function idFromPath(path: string, pattern: RegExp): string | null {
  const match = pattern.exec(path);
  if (!match) return null;
  const id = match[1] ?? "";
  if (!ID_PATTERN.test(id)) throw new NaviError("invalid_request", "invalid id", 400);
  return id;
}

async function encryptMailInput(key: CryptoKey, accountId: string, raw: unknown) {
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
  async function handle(request: Request): Promise<Response> {
    try {
      const url = new URL(request.url);
      const path = url.pathname;
      const method = request.method.toUpperCase();

      if (method === "GET" && path === "/healthz") {
        return json(200, { ok: true });
      }

      if (!(await authorized(request, deps.adminToken))) {
        return json(401, {
          error: { code: "unauthorized", message: "missing or invalid bearer token" },
        });
      }

      if (method === "GET" && path === "/status") {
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
            in_cooldown: accounts.filter(
              (account) => Boolean(account.cooldownUntil && account.cooldownUntil > nowIso),
            ).length,
          },
          sessions: { valid: sessions.length },
        });
      }

      if (path === "/accounts") {
        if (method === "GET") {
          const accounts = await deps.accounts.list();
          return json(200, { accounts: accounts.map(toPublicAccount) });
        }
        if (method === "POST") {
          const body = await readJson(request);
          const username = requireString(body, "username", 320).trim();
          const password = requireString(body, "password", 512);
          let id: string | undefined;
          if (body.id !== undefined) {
            if (typeof body.id !== "string" || !ID_PATTERN.test(body.id.trim())) {
              throw new NaviError("invalid_request", "id is invalid", 400);
            }
            id = body.id.trim();
          }
          const proxy = parseProxy(body);
          const userAgent = optionalString(body, "user_agent", 1024);
          const enabled = optionalBoolean(body, "enabled") ?? true;
          const rawTotp = optionalString(body, "totp_secret", 512);
          const accountId = id ?? newAccountId();
          const passwordEnc = await encryptSecret(deps.key, password, accountAad(accountId));
          let totpSecretEnc: string | undefined;
          if (rawTotp) {
            totpSecretEnc = await encryptSecret(
              deps.key,
              normalizeTotpSecret(rawTotp),
              totpAad(accountId),
            );
          }
          const mail =
            body.mail !== undefined && body.mail !== null
              ? await encryptMailInput(deps.key, accountId, body.mail)
              : undefined;
          const account = await deps.accounts.create(
            {
              id: accountId,
              username,
              passwordEnc,
              ...(proxy ? { proxy } : {}),
              ...(userAgent ? { userAgent } : {}),
              ...(totpSecretEnc ? { totpSecretEnc } : {}),
              ...(mail ? { mail } : {}),
              enabled,
            },
            new Date().toISOString(),
          );
          return json(201, { account: toPublicAccount(account) });
        }
      }

      const challengePath = idFromPath(path, /^\/accounts\/([^/]+)\/challenge$/);
      if (challengePath) {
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
          return json(200, { cleared: true, id: challengePath });
        }
        throw new NaviError("not_found", "route not found", 404);
      }

      const mailTestPath = idFromPath(path, /^\/accounts\/([^/]+)\/mail\/test$/);
      if (mailTestPath) {
        if (method !== "POST") {
          throw new NaviError("not_found", "route not found", 404);
        }
        const existing = await deps.accounts.get(mailTestPath);
        if (!existing) throw new NaviError("account_not_found", "account not found", 404);
        if (!existing.mail) {
          throw new NaviError("mail_not_configured", "account has no mail credentials", 409);
        }
        const body = await readJson(request);
        const sinceDays =
          typeof body.since_days === "number" &&
          Number.isFinite(body.since_days) &&
          body.since_days > 0 &&
          body.since_days <= 365
            ? body.since_days
            : 1;
        const auth = JSON.parse(
          await decryptSecret(deps.key, existing.mail.authEnc, mailAad(existing.id)),
        ) as MailAuthSecret;
        const provider = createMailProvider(
          {
            provider: existing.mail.provider,
            email: existing.mail.email,
            host: existing.mail.host,
            port: existing.mail.port,
            auth,
          },
          deps.openSocket,
        );
        const now = deps.now?.() ?? new Date();
        const since = new Date(now.getTime() - sinceDays * 24 * 60 * 60 * 1000);
        const code = await provider.fetchLatestCode({ to: existing.mail.email, since });
        return json(200, {
          ok: true,
          provider: provider.provider,
          email: existing.mail.email,
          code_found: code !== null,
          ...(code ? { code_length: code.length } : {}),
        });
      }

      const mailPath = idFromPath(path, /^\/accounts\/([^/]+)\/mail$/);
      if (mailPath) {
        if (method === "PUT") {
          const existing = await deps.accounts.get(mailPath);
          if (!existing) throw new NaviError("account_not_found", "account not found", 404);
          const body = await readJson(request);
          const mail = await encryptMailInput(deps.key, mailPath, body);
          const nowIso = (deps.now?.() ?? new Date()).toISOString();
          await deps.accounts.setMailCredentials(mailPath, mail, nowIso);
          const updated = await deps.accounts.get(mailPath);
          if (!updated) throw new NaviError("account_not_found", "account not found", 404);
          return json(200, { account: toPublicAccount(updated) });
        }
        if (method === "DELETE") {
          const existing = await deps.accounts.get(mailPath);
          if (!existing) throw new NaviError("account_not_found", "account not found", 404);
          const nowIso = (deps.now?.() ?? new Date()).toISOString();
          await deps.accounts.setMailCredentials(mailPath, null, nowIso);
          return json(200, { deleted: true, id: mailPath });
        }
        throw new NaviError("not_found", "route not found", 404);
      }

      const refreshPath = idFromPath(path, /^\/accounts\/([^/]+)\/refresh$/);
      if (refreshPath) {
        if (method !== "POST") {
          throw new NaviError("not_found", "route not found", 404);
        }
        const body = await readJson(request);
        const force = optionalBoolean(body, "force") ?? false;
        const result = await refreshAccountById(deps, refreshPath, { force });
        return json(result.status === "challenge" ? 202 : 200, { result });
      }

      const accountPath = idFromPath(path, /^\/accounts\/([^/]+)$/);
      if (accountPath) {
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
            new Date().toISOString(),
          );
          if (!updated) throw new NaviError("account_not_found", "account not found", 404);
          return json(200, { account: toPublicAccount(updated) });
        }
        if (method === "DELETE") {
          const removed = await deps.accounts.remove(accountPath);
          if (!removed) throw new NaviError("account_not_found", "account not found", 404);
          return json(200, { deleted: true, id: accountPath });
        }
      }

      if (method === "POST" && (path === "/admin/refresh/all" || path === "/admin/refresh-all")) {
        const body = await readJson(request);
        const force = optionalBoolean(body, "force") ?? false;
        const summary = await refreshAllAccounts(deps, { force });
        return json(200, { summary });
      }

      const adminRefreshPath = idFromPath(path, /^\/admin\/refresh\/([^/]+)$/);
      if (adminRefreshPath) {
        if (method !== "POST") {
          throw new NaviError("not_found", "route not found", 404);
        }
        const body = await readJson(request);
        const force = optionalBoolean(body, "force") ?? false;
        const result = await refreshAccountById(deps, adminRefreshPath, { force });
        return json(result.status === "challenge" ? 202 : 200, { result });
      }

      if (method === "GET" && path === "/sessions") {
        const sessions = await deps.sessions.list(parseValidQuery(url));
        return json(200, { sessions });
      }

      const sessionValidPath = idFromPath(path, /^\/sessions\/([^/]+)\/valid$/);
      if (sessionValidPath) {
        if (method !== "POST") {
          throw new NaviError("not_found", "route not found", 404);
        }
        const body = await readJson(request);
        if (typeof body.valid !== "boolean") {
          throw new NaviError("invalid_request", "valid must be a boolean", 400);
        }
        await deps.sessions.setValid(sessionValidPath, body.valid);
        return json(200, { session_id: sessionValidPath, valid: body.valid });
      }

      throw new NaviError("not_found", "route not found", 404);
    } catch (error) {
      return errorResponse(error);
    }
  }

  return { deps, handle };
}

export type { AccountRecord };
