import { SqlAccountStore } from "./accounts/sql.js";
import { createApp } from "./app.js";
import { importCredentialKey } from "./crypto.js";
import type { Env, ExecutionContextLike, ScheduledEventLike } from "./env.js";
import {
  json,
  methodNotAllowed,
  optionsResponse,
  problemResponse,
  withoutBody,
} from "./http/problem.js";
import type { TlsSocketOpener } from "./mail/contracts.js";
import { NaviError } from "./navi-error.js";
import { buildOpenApiSpec } from "./openapi.js";
import { refreshAllAccounts } from "./provision.js";
import { SqlSessionStore } from "./sessions/sql.js";
import { FetchHttpTransport, type ProxyFetchFn } from "./site/fetch-transport.js";
import { LinkedInAuthenticator } from "./site/linkedin/authenticator.js";

interface Runtime {
  app: ReturnType<typeof createApp>;
}

export interface BuildRuntimeOptions {
  openSocket?: TlsSocketOpener;
  proxyFetch?: ProxyFetchFn;
}

let cachedCredentialKey: { raw: string; key: Promise<CryptoKey> } | null = null;

function getCredentialKey(rawKey: string): Promise<CryptoKey> {
  if (cachedCredentialKey && cachedCredentialKey.raw === rawKey) {
    return cachedCredentialKey.key;
  }
  const keyPromise = importCredentialKey(rawKey).catch((error) => {
    if (cachedCredentialKey?.key === keyPromise) {
      cachedCredentialKey = null;
    }
    throw error;
  });
  cachedCredentialKey = { raw: rawKey, key: keyPromise };
  return keyPromise;
}

export async function buildRuntime(
  env: Env,
  options: BuildRuntimeOptions = {},
): Promise<Runtime> {
  if (!env.NAVI_ADMIN_TOKEN?.trim()) {
    throw new Error("NAVI_ADMIN_TOKEN is required");
  }
  if (!env.NAVI_CREDENTIAL_KEY?.trim()) {
    throw new Error("NAVI_CREDENTIAL_KEY is required");
  }
  if (!env.DB) {
    throw new Error("DB binding is required");
  }

  const key = await getCredentialKey(env.NAVI_CREDENTIAL_KEY);
  const proxyFetch = options.proxyFetch ?? env.proxyFetch;
  const relayUrl = env.NAVI_PROXY_RELAY_URL?.trim();
  const relayToken = env.NAVI_PROXY_RELAY_TOKEN?.trim();
  const transport = new FetchHttpTransport({
    ...(proxyFetch ? { proxyFetch } : {}),
    ...(relayUrl ? { proxyRelay: { url: relayUrl, ...(relayToken ? { token: relayToken } : {}) } } : {}),
  });
  const baseUrl = env.NAVI_LINKEDIN_BASE_URL?.trim() || undefined;
  const authenticator = new LinkedInAuthenticator(transport, baseUrl);
  const sessions = new SqlSessionStore(env.DB);
  const accounts = new SqlAccountStore(env.DB);
  const openSocket = options.openSocket ?? env.openSocket;
  const app = createApp({
    accounts,
    sessions,
    authenticator,
    key,
    adminToken: env.NAVI_ADMIN_TOKEN.trim(),
    ...(openSocket ? { openSocket } : {}),
  });
  return { app };
}

function configError(instance?: string): Response {
  return problemResponse(
    new NaviError("configuration_error", "worker configuration is invalid", 500),
    instance,
  );
}

function handlePublicFastPath(request: Request, url: URL): Response | null {
  const path = url.pathname;
  if (path !== "/healthz" && path !== "/openapi.json") {
    return null;
  }

  const rawMethod = request.method.toUpperCase();
  const isHead = rawMethod === "HEAD";
  const method = isHead ? "GET" : rawMethod;
  const allowed = ["GET", "HEAD", "OPTIONS"];

  let response: Response;
  if (method === "OPTIONS") {
    response = optionsResponse(allowed);
  } else if (method === "GET") {
    response = path === "/healthz" ? json(200, { ok: true }) : json(200, buildOpenApiSpec(url.origin));
  } else {
    response = methodNotAllowed(allowed, path);
  }

  return isHead ? withoutBody(response) : response;
}

export default {
  async fetch(
    request: Request,
    env: Env,
    _ctx?: ExecutionContextLike,
  ): Promise<Response> {
    const isHead = request.method.toUpperCase() === "HEAD";
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      const response = problemResponse(
        new NaviError("invalid_request", "request URL is invalid", 400),
        "/",
      );
      return isHead ? withoutBody(response) : response;
    }

    const fastResponse = handlePublicFastPath(request, url);
    if (fastResponse) {
      return fastResponse;
    }

    let runtime: Runtime;
    try {
      runtime = await buildRuntime(env);
    } catch {
      const response = configError(url.pathname);
      return isHead ? withoutBody(response) : response;
    }
    return runtime.app.handle(request);
  },

  async scheduled(
    _event: ScheduledEventLike,
    env: Env,
    ctx: ExecutionContextLike,
  ): Promise<void> {
    if ((env.NAVI_REFRESH_ENABLED ?? "true").trim().toLowerCase() === "false") return;
    ctx.waitUntil(
      (async () => {
        try {
          const runtime = await buildRuntime(env);
          await refreshAllAccounts(runtime.app.deps);
        } catch {
          // Scheduled run failures must not crash the event handler.
        }
      })(),
    );
  },
};
