import { SqlAccountStore } from "./accounts/sql.js";
import { createApp } from "./app.js";
import { importCredentialKey } from "./crypto.js";
import type { Env, ExecutionContextLike, ScheduledEventLike } from "./env.js";
import type { TlsSocketOpener } from "./mail/contracts.js";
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

export async function buildRuntime(
  env: Env,
  options: BuildRuntimeOptions = {},
): Promise<Runtime> {
  if (!env.NAVI_ADMIN_TOKEN) throw new Error("NAVI_ADMIN_TOKEN is required");
  if (!env.NAVI_CREDENTIAL_KEY) throw new Error("NAVI_CREDENTIAL_KEY is required");
  if (!env.DB) throw new Error("DB binding is required");

  const key = await importCredentialKey(env.NAVI_CREDENTIAL_KEY);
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
    adminToken: env.NAVI_ADMIN_TOKEN,
    ...(openSocket ? { openSocket } : {}),
  });
  return { app };
}

function configError(message: string): Response {
  return new Response(
    JSON.stringify({
      type: "urn:navi:error:configuration_error",
      title: "Internal Server Error",
      status: 500,
      code: "configuration_error",
      detail: message,
    }),
    {
      status: 500,
      headers: {
        "content-type": "application/problem+json; charset=utf-8",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
      },
    },
  );
}

export default {
  async fetch(
    request: Request,
    env: Env,
    _ctx?: ExecutionContextLike,
  ): Promise<Response> {
    let runtime: Runtime;
    try {
      runtime = await buildRuntime(env);
    } catch (error) {
      const message = error instanceof Error ? error.message : "invalid configuration";
      return configError(message);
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
