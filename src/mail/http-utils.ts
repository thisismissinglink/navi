import { parseSafeUrl } from "../net/url-guard.js";

export const DEFAULT_MAIL_TIMEOUT_MS = 15_000;
export const MAX_MAIL_BODY_BYTES = 1024 * 1024;
const MAX_OAUTH_TOKEN_CACHE_ENTRIES = 64;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

interface CachedOAuthToken {
  accessToken: string;
  expiresAtMs: number;
}

const oauthTokenCache = new Map<string, CachedOAuthToken>();

/** Permanent OAuth / authentication failure that should not be retried during polling. */
export class MailAuthError extends Error {
  constructor(
    message: string,
    public readonly status?: number,
    public readonly errorCode?: string,
  ) {
    super(message);
    this.name = "MailAuthError";
  }
}

/** Creates an AbortSignal bounded by both an optional outer signal and a timeout. */
export function createTimeoutSignal(
  outer?: AbortSignal,
  timeoutMs = DEFAULT_MAIL_TIMEOUT_MS,
): { signal: AbortSignal; cleanup(): void } {
  const controller = new AbortController();
  if (outer?.aborted) {
    controller.abort(outer.reason);
    return { signal: controller.signal, cleanup: () => {} };
  }

  let timer: ReturnType<typeof setTimeout> | undefined;
  const onOuterAbort = () => {
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
    controller.abort(outer?.reason);
  };

  timer = setTimeout(() => {
    timer = undefined;
    if (outer) outer.removeEventListener("abort", onOuterAbort);
    const err = new Error("Mail request timed out");
    err.name = "TimeoutError";
    controller.abort(err);
  }, Math.max(1, timeoutMs));

  if (outer) {
    outer.addEventListener("abort", onOuterAbort, { once: true });
  }

  return {
    signal: controller.signal,
    cleanup: () => {
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      if (outer) {
        outer.removeEventListener("abort", onOuterAbort);
      }
    },
  };
}

/** Reads a Response body as UTF-8 text up to `maxBytes`, always cancelling the stream on failure. */
export async function readBoundedText(
  res: Response,
  maxBytes = MAX_MAIL_BODY_BYTES,
): Promise<string> {
  const contentLengthHeader = res.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const contentLength = Number(contentLengthHeader);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`Mail response body exceeds ${maxBytes} bytes`);
    }
  }

  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        throw new Error(`Mail response body exceeds ${maxBytes} bytes`);
      }
      chunks.push(value);
    }
  } catch (err) {
    await reader.cancel().catch(() => {});
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
    await res.body?.cancel().catch(() => {});
    throw err;
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(combined);
}

export interface SafeMailFetchOptions {
  validateRedirectUrl?: (nextUrl: URL) => boolean;
  maxRedirects?: number;
}

/**
 * Performs a `fetch` with `redirect: "manual"`, validating redirect targets
 * via `parseSafeUrl` and an optional `validateRedirectUrl` hook, cancelling
 * intermediate response bodies, and stripping `Authorization` on cross-origin hops.
 */
export async function safeMailFetch(
  url: string,
  init: RequestInit,
  options?: SafeMailFetchOptions,
): Promise<Response> {
  const maxRedirects = options?.maxRedirects ?? 3;
  let currentUrl = parseSafeUrl(url);
  if (!currentUrl) {
    throw new Error("Unsafe or invalid mail URL");
  }

  let currentMethod = (init.method ?? "GET").toUpperCase();
  let currentBody = init.body;
  const currentHeaders = new Headers(init.headers);

  for (let redirects = 0; ; redirects++) {
    const reqInit: RequestInit = {
      ...init,
      method: currentMethod,
      headers: currentHeaders,
      redirect: "manual",
    };
    if (currentBody !== undefined && currentMethod !== "GET" && currentMethod !== "HEAD") {
      reqInit.body = currentBody;
    } else {
      delete reqInit.body;
    }

    const res = await fetch(currentUrl.toString(), reqInit);
    if (!REDIRECT_STATUSES.has(res.status)) {
      return res;
    }

    const location = res.headers.get("location");
    if (!location) {
      return res;
    }

    await res.body?.cancel().catch(() => {});

    if (redirects >= maxRedirects) {
      throw new Error(`Mail request exceeded maximum redirects (${maxRedirects})`);
    }

    let resolvedLocation: string;
    try {
      resolvedLocation = new URL(location, currentUrl).toString();
    } catch {
      throw new Error("Mail redirect location is invalid");
    }

    const nextUrl = parseSafeUrl(resolvedLocation);
    if (!nextUrl) {
      throw new Error("Unsafe mail redirect target");
    }
    if (options?.validateRedirectUrl && !options.validateRedirectUrl(nextUrl)) {
      throw new Error("Mail redirect target rejected");
    }

    if (nextUrl.origin !== currentUrl.origin) {
      currentHeaders.delete("authorization");
    }

    if (
      res.status === 303 ||
      ((res.status === 301 || res.status === 302) && currentMethod === "POST")
    ) {
      currentMethod = "GET";
      currentBody = undefined;
      currentHeaders.delete("content-type");
    }

    currentUrl = nextUrl;
  }
}

/** Evicts a cached OAuth2 access token so the next fetch refreshes it. */
export function evictOAuthToken(cacheKey: string): void {
  oauthTokenCache.delete(cacheKey);
}

/** Fetches and caches an OAuth2 access token, throwing `MailAuthError` on permanent failures. */
export async function fetchOAuthAccessToken(params: {
  cacheKey: string;
  tokenUrl: string;
  body: URLSearchParams;
  signal?: AbortSignal;
}): Promise<string> {
  const now = Date.now();
  const cached = oauthTokenCache.get(params.cacheKey);
  if (cached) {
    if (cached.expiresAtMs > now) {
      // Refresh LRU position.
      oauthTokenCache.delete(params.cacheKey);
      oauthTokenCache.set(params.cacheKey, cached);
      return cached.accessToken;
    }
    oauthTokenCache.delete(params.cacheKey);
  }

  if (params.signal?.aborted) {
    throw new Error("OAuth token request aborted");
  }

  const { signal, cleanup } = createTimeoutSignal(params.signal, DEFAULT_MAIL_TIMEOUT_MS);
  try {
    const res = await fetch(params.tokenUrl, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      },
      signal,
      body: params.body.toString(),
    });

    const text = await readBoundedText(res);
    let data: Record<string, unknown> | undefined;
    try {
      const parsed: unknown = JSON.parse(text);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        data = parsed as Record<string, unknown>;
      }
    } catch {
      data = undefined;
    }

    const oauthErr = typeof data?.error === "string" ? data.error : undefined;
    if (!res.ok) {
      const isPermanent =
        res.status === 401 ||
        res.status === 403 ||
        oauthErr === "invalid_grant" ||
        oauthErr === "invalid_client" ||
        (res.status === 400 && oauthErr !== "temporarily_unavailable");
      const msg = `OAuth token request failed (${res.status}${oauthErr ? `: ${oauthErr}` : ""})`;
      if (isPermanent) {
        throw new MailAuthError(msg, res.status, oauthErr);
      }
      throw new Error(msg);
    }

    const accessToken = typeof data?.access_token === "string" ? data.access_token : "";
    if (!accessToken) {
      throw new Error("OAuth token response missing access_token");
    }

    const expiresIn = typeof data?.expires_in === "number" ? data.expires_in : undefined;
    if (expiresIn !== undefined && Number.isFinite(expiresIn) && expiresIn > 60) {
      if (!oauthTokenCache.has(params.cacheKey) && oauthTokenCache.size >= MAX_OAUTH_TOKEN_CACHE_ENTRIES) {
        const oldestKey = oauthTokenCache.keys().next().value;
        if (oldestKey !== undefined) oauthTokenCache.delete(oldestKey);
      }
      oauthTokenCache.set(params.cacheKey, {
        accessToken,
        expiresAtMs: Date.now() + (expiresIn - 60) * 1000,
      });
    }

    return accessToken;
  } finally {
    cleanup();
  }
}

/** Sleeps for up to `ms` milliseconds, resolving immediately if `signal` aborts. */
export function abortableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0 || signal?.aborted) {
    return Promise.resolve();
  }
  return new Promise<void>((resolve) => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const onAbort = () => {
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      resolve();
    };
    timer = setTimeout(() => {
      timer = undefined;
      if (signal) signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
}
