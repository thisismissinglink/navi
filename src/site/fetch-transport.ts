import { LinkError } from "../errors.js";
import type { HttpTransport, SiteRequest, SiteResponse } from "./contracts.js";

const DEFAULT_TIMEOUT_MS = 20_000;
const DEFAULT_MAX_BODY_BYTES = 8 * 1024 * 1024; // 8 MiB
const DEFAULT_USER_AGENT =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36";
const DEFAULT_ALLOWED_HOSTS: readonly string[] = ["www.linkedin.com", "linkedin.com"];

export type ProxyFetchFn = (
  url: string,
  init: RequestInit,
  proxy: string,
) => Promise<Response>;

export interface ProxyRelayConfig {
  url: string;
  token?: string;
}

export interface FetchHttpTransportOptions {
  fetchFn?: typeof fetch;
  proxyFetch?: ProxyFetchFn;
  proxyRelay?: ProxyRelayConfig;
  timeoutMs?: number;
  maxBodyBytes?: number;
  allowedHosts?: readonly string[];
  allowHttp?: boolean;
}

/**
 * Default HttpTransport backed by standard Web fetch.
 * Enforces HTTPS + host allowlisting, preserves raw Rest.li 2.0 query strings,
 * injects browser-like & session headers, caps timeout and body size, and
 * preserves multi-value Set-Cookie headers for browserless login.
 *
 * When a request specifies `proxy`, routes through an injected `proxyFetch`,
 * an optional HTTPS `proxyRelay` gateway, or falls back to direct `fetchFn`.
 */
export class FetchHttpTransport implements HttpTransport {
  private readonly fetchFn: typeof fetch;
  private readonly proxyFetch?: ProxyFetchFn;
  private readonly proxyRelay?: ProxyRelayConfig;
  private readonly timeoutMs: number;
  private readonly maxBodyBytes: number;
  private readonly allowedHosts: Set<string>;
  private readonly allowHttp: boolean;

  constructor(options: FetchHttpTransportOptions = {}) {
    this.fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);
    if (options.proxyFetch) this.proxyFetch = options.proxyFetch;
    if (options.proxyRelay) {
      const relayUrl = options.proxyRelay.url.trim();
      let parsedRelay: URL;
      try {
        parsedRelay = new URL(relayUrl);
      } catch (error) {
        throw new LinkError("invalid_request", "proxyRelay url is invalid", { cause: error });
      }
      if (parsedRelay.protocol !== "https:" && !(options.allowHttp && parsedRelay.protocol === "http:")) {
        throw new LinkError("invalid_request", "proxyRelay url must use https");
      }
      this.proxyRelay = {
        url: relayUrl,
        ...(options.proxyRelay.token?.trim() ? { token: options.proxyRelay.token.trim() } : {}),
      };
    }
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
    this.allowHttp = options.allowHttp ?? false;

    if (this.timeoutMs <= 0) {
      throw new LinkError("invalid_request", "transport timeoutMs must be positive");
    }
    if (this.maxBodyBytes <= 0) {
      throw new LinkError("invalid_request", "transport maxBodyBytes must be positive");
    }

    const hosts = options.allowedHosts ?? DEFAULT_ALLOWED_HOSTS;
    this.allowedHosts = new Set(
      hosts.map((h) => h.trim().toLowerCase()).filter((h) => h.length > 0),
    );
    if (this.allowedHosts.size === 0) {
      throw new LinkError("invalid_request", "transport requires at least one allowed host");
    }
  }

  async send(req: SiteRequest, signal?: AbortSignal): Promise<SiteResponse> {
    if (signal?.aborted) {
      throw new LinkError("upstream_timeout", "upstream request aborted", {
        cause: signal.reason,
      });
    }

    const targetUrl = this.prepareUrl(req.url, req.query);
    const method = (req.method || "GET").trim().toUpperCase();
    const headers = buildHeaders(req);

    const { signal: combinedSignal, cleanup, didTimeout } = createTimedSignal(
      this.timeoutMs,
      signal,
    );

    try {
      const init: RequestInit = {
        method,
        headers,
        redirect: "manual",
        signal: combinedSignal,
      };
      if (req.body !== undefined && req.body !== "" && method !== "GET" && method !== "HEAD") {
        init.body = req.body;
      }

      const proxy = req.proxy?.trim() || "";
      if (proxy !== "" && this.proxyFetch) {
        const res = await this.proxyFetch(targetUrl, init, proxy);
        const body = await readBoundedText(res, this.maxBodyBytes);
        return {
          status: res.status,
          headers: flattenHeaders(res.headers),
          body,
        };
      }

      if (proxy !== "" && this.proxyRelay) {
        return await this.sendViaRelay(targetUrl, method, headers, req.body, proxy, combinedSignal);
      }

      const res = await this.fetchFn(targetUrl, init);
      const body = await readBoundedText(res, this.maxBodyBytes);

      return {
        status: res.status,
        headers: flattenHeaders(res.headers),
        body,
      };
    } catch (error) {
      if (error instanceof LinkError) {
        throw error;
      }
      if (didTimeout() || isAbortError(error) || signal?.aborted) {
        throw new LinkError("upstream_timeout", "upstream request timed out", { cause: error });
      }
      throw new LinkError("upstream_error", "upstream request failed", { cause: error });
    } finally {
      cleanup();
    }
  }

  private async sendViaRelay(
    targetUrl: string,
    method: string,
    headers: Headers,
    body: string | undefined,
    proxy: string,
    signal: AbortSignal,
  ): Promise<SiteResponse> {
    const relayHeaders: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json",
    };
    if (this.proxyRelay?.token) {
      relayHeaders.authorization = `Bearer ${this.proxyRelay.token}`;
    }
    const headerRecord: Record<string, string> = {};
    headers.forEach((value, key) => {
      headerRecord[key] = value;
    });

    const relayRes = await this.fetchFn(this.proxyRelay!.url, {
      method: "POST",
      headers: relayHeaders,
      body: JSON.stringify({
        method,
        url: targetUrl,
        headers: headerRecord,
        ...(body !== undefined && body !== "" && method !== "GET" && method !== "HEAD"
          ? { body }
          : {}),
        proxy,
      }),
      redirect: "manual",
      signal,
    });

    const raw = await readBoundedText(relayRes, this.maxBodyBytes);
    if (!relayRes.ok) {
      throw new LinkError("upstream_error", `proxy relay failed with HTTP ${relayRes.status}`);
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new LinkError("upstream_error", "proxy relay returned invalid JSON");
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new LinkError("upstream_error", "proxy relay returned invalid envelope");
    }
    const env = parsed as Record<string, unknown>;
    const status = typeof env.status === "number" ? env.status : 0;
    const resBody = typeof env.body === "string" ? env.body : "";
    const outHeaders: Record<string, string> = {};
    if (env.headers && typeof env.headers === "object" && !Array.isArray(env.headers)) {
      for (const [k, v] of Object.entries(env.headers as Record<string, unknown>)) {
        if (typeof v === "string") {
          outHeaders[k.toLowerCase()] = v;
        } else if (Array.isArray(v)) {
          outHeaders[k.toLowerCase()] = v.map(String).join(", ");
        }
      }
    }
    if (status < 100 || status > 599) {
      throw new LinkError("upstream_error", "proxy relay returned invalid status code");
    }
    return { status, headers: outHeaders, body: resBody };
  }

  private prepareUrl(rawUrl: string, query?: Record<string, string>): string {
    const trimmed = rawUrl.trim();
    if (trimmed === "") {
      throw new LinkError("invalid_request", "upstream request URL is empty");
    }

    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch (error) {
      throw new LinkError("invalid_request", "upstream request URL is invalid", { cause: error });
    }

    const scheme = parsed.protocol.toLowerCase();
    if (scheme !== "https:" && !(this.allowHttp && scheme === "http:")) {
      throw new LinkError("invalid_request", `disallowed URL scheme "${parsed.protocol}"`);
    }

    const host = parsed.hostname.toLowerCase();
    if (host === "" || !this.allowedHosts.has(host)) {
      throw new LinkError("invalid_request", `disallowed host "${host}"`);
    }

    // Preserve raw query strings (such as Rest.li 2.0 unencoded tuple syntax) verbatim.
    if (!query || Object.keys(query).length === 0) {
      return trimmed;
    }

    for (const [k, v] of Object.entries(query)) {
      parsed.searchParams.set(k, v);
    }
    return parsed.toString();
  }
}

function buildHeaders(req: SiteRequest): Headers {
  const h = new Headers();
  h.set("user-agent", DEFAULT_USER_AGENT);
  h.set("accept", "*/*");
  h.set("accept-language", "en-US,en;q=0.9");
  h.set("sec-ch-ua", `"Chromium";v="154", "Not:A-Brand";v="99", "Google Chrome";v="154"`);
  h.set("sec-ch-ua-mobile", "?0");
  h.set("sec-ch-ua-platform", `"Linux"`);
  h.set("sec-fetch-dest", "empty");
  h.set("sec-fetch-mode", "cors");
  h.set("sec-fetch-site", "same-origin");

  if (req.auth) {
    const liAt = req.auth.liAt.trim();
    const cleanJsessionId = stripQuotes(req.auth.jsessionid.trim());
    if (liAt === "" || cleanJsessionId === "") {
      throw new LinkError(
        "invalid_session",
        "auth credentials require non-empty li_at and JSESSIONID",
      );
    }
    if (req.auth.userAgent && req.auth.userAgent.trim() !== "") {
      h.set("user-agent", req.auth.userAgent.trim());
    }
    const parts = [`li_at=${liAt}`, `JSESSIONID="${cleanJsessionId}"`];
    if (req.auth.bcookie && req.auth.bcookie.trim() !== "") {
      parts.push(`bcookie=${req.auth.bcookie.trim()}`);
    }
    if (req.auth.bscookie && req.auth.bscookie.trim() !== "") {
      parts.push(`bscookie=${req.auth.bscookie.trim()}`);
    }
    h.set("cookie", parts.join("; "));
    h.set("csrf-token", cleanJsessionId);
    h.set("x-restli-protocol-version", "2.0.0");
  }

  if (req.headers) {
    for (const [k, v] of Object.entries(req.headers)) {
      h.set(k, v);
    }
  }
  return h;
}

function flattenHeaders(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (lower === "set-cookie") return;
    out[lower] = value;
  });

  const getSetCookie = (headers as Headers & { getSetCookie?: () => string[] }).getSetCookie;
  if (typeof getSetCookie === "function") {
    const list = getSetCookie.call(headers);
    if (Array.isArray(list) && list.length > 0) {
      out["set-cookie"] = list.join(", ");
      return out;
    }
  }

  const single = headers.get("set-cookie");
  if (single !== null && single !== "") {
    out["set-cookie"] = single;
  }
  return out;
}

async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  const bytes = await readBoundedBytes(res, maxBytes, () => {
    throw new LinkError(
      "upstream_error",
      `upstream response body exceeds limit of ${maxBytes} bytes`,
    );
  });
  return new TextDecoder("utf-8").decode(bytes);
}

export async function readBoundedBytes(
  res: Response,
  maxBytes: number,
  onTooLarge: () => never,
): Promise<Uint8Array> {
  const contentLengthHeader = res.headers.get("content-length");
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      onTooLarge();
    }
  }

  if (!res.body) {
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      onTooLarge();
    }
    return buf;
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        onTooLarge();
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  if (chunks.length === 0) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0]!;

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

export function createTimedSignal(
  timeoutMs: number,
  outer?: AbortSignal,
): { signal: AbortSignal; cleanup: () => void; didTimeout: () => boolean } {
  const controller = new AbortController();
  let timedOut = false;

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort(new Error("request timeout"));
  }, timeoutMs);

  const onOuterAbort = () => {
    controller.abort(outer?.reason);
  };

  if (outer) {
    if (outer.aborted) {
      controller.abort(outer.reason);
    } else {
      outer.addEventListener("abort", onOuterAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    didTimeout: () => timedOut,
    cleanup: () => {
      clearTimeout(timer);
      if (outer) {
        outer.removeEventListener("abort", onOuterAbort);
      }
    },
  };
}

export function isAbortError(error: unknown): boolean {
  return (
    error instanceof Error && (error.name === "AbortError" || error.name === "TimeoutError")
  );
}

function stripQuotes(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value[start] === `"`) start++;
  while (end > start && value[end - 1] === `"`) end--;
  return value.slice(start, end);
}
