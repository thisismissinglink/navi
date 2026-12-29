import type { AccountStore } from "./accounts/store.js";
import { type AccountRecord, toPublicAccount, type UpdateAccountPatch } from "./accounts/types.js";
import { accountAad, decryptSecret, encryptSecret, mailAad, totpAad } from "./crypto.js";
import { createBearerAuthenticator } from "./http/auth.js";
import {
  json,
  methodNotAllowed,
  noContent,
  optionsResponse,
  problemResponse,
  readJson,
  withoutBody,
} from "./http/problem.js";
import {
  accountIdFromPath,
  optionalBoolean,
  optionalString,
  parseBooleanQuery,
  parseProxy,
  parseSinceDaysQuery,
  requireString,
  sessionIdFromPath,
} from "./http/validation.js";
import {
  createMailProvider,
  type MailAuthSecret,
  type MailCredentials,
  parseMailCredentialsInput,
} from "./mail/index.js";
import { NaviError } from "./navi-error.js";
import { buildOpenApiSpec } from "./openapi.js";
import type { ProvisionDeps } from "./provision.js";
import {
  clearAccountChallenge,
  refreshAccountById,
  refreshAllAccounts,
  resolveAccountChallenge,
} from "./provision.js";
import type { SessionStore } from "./sessions/store.js";
import type { SiteAuthenticator } from "./site/contracts.js";
import { normalizeTotpSecret } from "./totp.js";

export interface AppDeps extends ProvisionDeps {
  accounts: AccountStore;
  sessions: SessionStore;
  authenticator: SiteAuthenticator;
  adminToken: string;
}

export interface NaviApp {
  deps: AppDeps;
  handle(request: Request): Promise<Response>;
}

function nowIsoString(deps: AppDeps): string {
  return (deps.now?.() ?? new Date()).toISOString();
}

function isForeignKeyConstraintError(error: unknown): boolean {
  return /foreign key|constraint/i.test(String(error));
}

async function encryptParsedMail(key: CryptoKey, accountId: number, creds: MailCredentials) {
  const authEnc = await encryptSecret(key, JSON.stringify(creds.auth), mailAad(accountId));
  return {
    provider: creds.provider,
    email: creds.email,
    host: creds.host,
    port: creds.port,
    authEnc,
  };
}

async function encryptMailInput(key: CryptoKey, accountId: number, raw: unknown) {
  return encryptParsedMail(key, accountId, parseMailCredentialsInput(raw));
}

export function createApp(deps: AppDeps): NaviApp {
  const authenticateBearer = createBearerAuthenticator(deps.adminToken);

  async function dispatch(
    request: Request,
    url: URL,
    path: string,
    method: string,
    isHead: boolean,
  ): Promise<Response> {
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

    if (!(await authenticateBearer(request))) {
      return problemResponse(
        new NaviError("unauthorized", "missing or invalid bearer token", 401),
        path,
      );
    }

    if (path === "/status") {
      const allowed = ["GET", "HEAD", "OPTIONS"];
      if (method === "OPTIONS") return optionsResponse(allowed);
      if (method !== "GET") return methodNotAllowed(allowed, path);
      const nowIso = nowIsoString(deps);
      const [accounts, validSessions] = await Promise.all([
        deps.accounts.getStatusCounts(nowIso),
        deps.sessions.countValid(),
      ]);
      return json(200, {
        accounts,
        sessions: { valid: validSessions },
      });
    }

    if (path === "/accounts") {
      const allowed = ["GET", "HEAD", "POST", "OPTIONS"];
      if (method === "OPTIONS") return optionsResponse(allowed);
      if (method === "GET") {
        const nowIso = nowIsoString(deps);
        const accounts = await deps.accounts.list();
        return json(200, {
          accounts: accounts.map((account) => toPublicAccount(account, nowIso)),
        });
      }
      if (method === "POST") {
        const body = await readJson(request);
        if (body.id !== undefined) {
          throw new NaviError("invalid_request", "id is assigned automatically by the database", 400);
        }
        const username = requireString(body, "username", 320, { trim: true });
        const password = requireString(body, "password", 512, { allowControlChars: true });
        const proxy = parseProxy(body);
        const userAgent = optionalString(body, "user_agent", 1024, { headerSafe: true });
        const enabled = optionalBoolean(body, "enabled") ?? true;
        const rawTotp = optionalString(body, "totp_secret", 512);
        const normalizedTotp =
          rawTotp !== undefined && rawTotp !== null ? normalizeTotpSecret(rawTotp) : undefined;
        const parsedMail =
          body.mail !== undefined && body.mail !== null
            ? parseMailCredentialsInput(body.mail)
            : undefined;
        const nowIso = nowIsoString(deps);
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
              parsedMail !== undefined
                ? await encryptParsedMail(deps.key, accountId, parsedMail)
                : undefined;
            return {
              passwordEnc,
              ...(totpSecretEnc ? { totpSecretEnc } : {}),
              ...(mail ? { mail } : {}),
            };
          },
          nowIso,
        );
        return json(
          201,
          { account: toPublicAccount(account, nowIso) },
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
        const nowIso = nowIsoString(deps);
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
        const sinceDays = shouldVerify ? parseSinceDaysQuery(url) : 1;
        if (!shouldVerify || isHead) {
          return json(200, { mail: mailMeta });
        }
        const auth = JSON.parse(
          await decryptSecret(deps.key, existing.mail.authEnc, mailAad(existing.id)),
        ) as MailAuthSecret;
        const provider = createMailProvider({ ...mailMeta, auth }, deps.openSocket);
        const now = deps.now?.() ?? new Date();
        const since = new Date(now.getTime() - sinceDays * 24 * 60 * 60 * 1000);
        let code: string | null;
        try {
          code = await provider.fetchLatestCode({ to: mailMeta.email, since });
        } catch (error) {
          if (error instanceof NaviError) throw error;
          const errorName =
            error && typeof error === "object" && "name" in error
              ? (error as { name?: unknown }).name
              : undefined;
          if (errorName === "TimeoutError" || errorName === "AbortError") {
            throw new NaviError("upstream_timeout", "upstream mail provider timed out", 504);
          }
          throw new NaviError("upstream_error", "upstream mail provider failed", 502);
        }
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
        const nowIso = nowIsoString(deps);
        try {
          await deps.accounts.setMailCredentials(mailPath, mail, nowIso);
        } catch (error) {
          if (error instanceof NaviError && error.code === "account_not_found") {
            throw error;
          }
          if (isForeignKeyConstraintError(error)) {
            throw new NaviError("account_not_found", "account not found", 404);
          }
          if (error instanceof NaviError && error.code === "account_store_error") {
            const stillExists = await deps.accounts.get(mailPath);
            if (!stillExists) {
              throw new NaviError("account_not_found", "account not found", 404);
            }
          }
          throw error;
        }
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
        await deps.accounts.setMailCredentials(mailPath, null, nowIsoString(deps));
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
        return json(200, { account: toPublicAccount(account, nowIsoString(deps)) });
      }
      if (method === "PATCH") {
        const body = await readJson(request);
        const patch: UpdateAccountPatch = {};
        if (body.username !== undefined) {
          patch.username = requireString(body, "username", 320, { trim: true });
        }
        if (body.password !== undefined) {
          const password = requireString(body, "password", 512, { allowControlChars: true });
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
        const userAgent = optionalString(body, "user_agent", 1024, { headerSafe: true });
        if (userAgent !== undefined) patch.userAgent = userAgent;
        const enabled = optionalBoolean(body, "enabled");
        if (enabled !== undefined) patch.enabled = enabled;
        if (body.mail === null) {
          patch.mail = null;
        } else if (body.mail !== undefined) {
          patch.mail = await encryptMailInput(deps.key, accountPath, body.mail);
        }
        const nowIso = nowIsoString(deps);
        const updated = await deps.accounts.update(accountPath, patch, nowIso);
        if (!updated) throw new NaviError("account_not_found", "account not found", 404);
        return json(200, { account: toPublicAccount(updated, nowIso) });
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

    const sessionId = sessionIdFromPath(path, /^\/sessions\/([^/]+)$/);
    if (sessionId) {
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
        const session = await deps.sessions.setValid(sessionId, body.valid);
        return json(200, { session });
      }
      return methodNotAllowed(allowed, path);
    }

    throw new NaviError("not_found", "route not found", 404);
  }

  async function handle(request: Request): Promise<Response> {
    const rawMethod = request.method.toUpperCase();
    const isHead = rawMethod === "HEAD";
    const effectiveMethod = isHead ? "GET" : rawMethod;
    let path = "/";

    try {
      let url: URL;
      try {
        url = new URL(request.url);
      } catch {
        throw new NaviError("invalid_request", "request URL is invalid", 400);
      }
      path = url.pathname;
      const response = await dispatch(request, url, path, effectiveMethod, isHead);
      return isHead ? withoutBody(response) : response;
    } catch (error) {
      const response = problemResponse(error, path);
      return isHead ? withoutBody(response) : response;
    }
  }

  return { deps, handle };
}

export type { AccountRecord };
