import { parseSafeUrl } from "../../net/url-guard.js";
import type {
  EmailCodeProvider,
  FetchCodeQuery,
  MailCredentials,
  MailProviderId,
} from "../contracts.js";
import {
  createTimeoutSignal,
  DEFAULT_MAIL_TIMEOUT_MS,
  MailAuthError,
  readBoundedText,
  safeMailFetch,
} from "../http-utils.js";
import { extractLinkedInPin, isLinkedInSender } from "../parser.js";

const JMAP_SESSION_CACHE_TTL_MS = 60_000;
const MAX_JMAP_SESSION_CACHE_ENTRIES = 64;

interface CachedJmapSession {
  apiUrl: string;
  accountId: string;
  expiresAtMs: number;
}

const jmapSessionCache = new Map<string, CachedJmapSession>();

function isAllowedApiHost(sessionHost: string, apiHost: string): boolean {
  const s = sessionHost.toLowerCase().replace(/\.+$/, "");
  const a = apiHost.toLowerCase().replace(/\.+$/, "");
  if (!s || !a) return false;
  if (a === s) return true;
  if (a.endsWith(`.${s}`)) return true;
  if (s.endsWith(`.${a}`) && a.includes(".")) return true;
  return false;
}

/**
 * RFC 8620 / RFC 8621 JMAP provider (Fastmail, Stalwart, Cyrus, self-hosted JMAP).
 */
export class JmapMailProvider implements EmailCodeProvider {
  readonly host: string;
  readonly port: number;
  private readonly sessionUrl: string;
  private readonly token: string;

  constructor(
    public readonly provider: MailProviderId,
    creds: MailCredentials,
    defaultSessionUrl?: string,
  ) {
    this.host = creds.host;
    this.port = creds.port;
    this.sessionUrl =
      creds.auth.session_url ??
      defaultSessionUrl ??
      `https://${creds.host}${creds.port !== 443 ? `:${creds.port}` : ""}/.well-known/jmap`;
    this.token = creds.auth.token ?? "";
  }

  async fetchLatestCode(query: FetchCodeQuery): Promise<string | null> {
    if (!this.token || query.signal?.aborted) return null;

    const authHeaders = {
      authorization: `Bearer ${this.token}`,
      accept: "application/json",
    };

    const session = await this.resolveSession(authHeaders, query.signal);
    if (!session) return null;

    const sessionHost = parseSafeUrl(this.sessionUrl)?.hostname ?? this.host;
    const sinceCutoff = query.since.getTime() - 5_000;
    const afterIso = new Date(query.since.getTime() - 60_000).toISOString();

    const { signal, cleanup } = createTimeoutSignal(query.signal, DEFAULT_MAIL_TIMEOUT_MS);
    let rpc: {
      methodResponses?: Array<[string, Record<string, unknown>, string]>;
    };
    try {
      const rpcRes = await safeMailFetch(
        session.apiUrl,
        {
          method: "POST",
          headers: { ...authHeaders, "content-type": "application/json" },
          signal,
          body: JSON.stringify({
            using: ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            methodCalls: [
              [
                "Email/query",
                {
                  accountId: session.accountId,
                  filter: { from: "linkedin", after: afterIso },
                  sort: [{ property: "receivedAt", isAscending: false }],
                  limit: 5,
                },
                "q1",
              ],
              [
                "Email/get",
                {
                  accountId: session.accountId,
                  "#ids": { resultOf: "q1", name: "Email/query", path: "/ids" },
                  properties: ["from", "subject", "receivedAt", "preview", "bodyValues"],
                  fetchTextBodyValues: true,
                  fetchHTMLBodyValues: true,
                  maxBodyValueBytes: 131072,
                },
                "g1",
              ],
            ],
          }),
        },
        {
          validateRedirectUrl: (nextUrl) => isAllowedApiHost(sessionHost, nextUrl.hostname),
        },
      );

      if (!rpcRes.ok) {
        await rpcRes.body?.cancel().catch(() => {});
        if (rpcRes.status === 401 || rpcRes.status === 403) {
          jmapSessionCache.delete(this.sessionCacheKey());
          throw new MailAuthError("JMAP authentication failed", rpcRes.status);
        }
        return null;
      }
      const text = await readBoundedText(rpcRes);
      rpc = JSON.parse(text) as typeof rpc;
    } finally {
      cleanup();
    }

    const responses = rpc.methodResponses ?? [];
    if (responses.some((r) => r[0] === "error" && (r[2] === "q1" || r[2] === "g1"))) {
      return null;
    }

    const getResp = responses.find((r) => r[0] === "Email/get" && r[2] === "g1");
    const emails = Array.isArray(getResp?.[1]?.list)
      ? (getResp[1].list as Array<Record<string, unknown>>)
      : [];

    for (const email of emails) {
      if (typeof email.receivedAt === "string") {
        const ts = Date.parse(email.receivedAt);
        if (Number.isFinite(ts) && ts < sinceCutoff) continue;
      }

      const fromList = Array.isArray(email.from)
        ? (email.from as Array<{ name?: string | null; email?: string | null }>)
        : [];
      const hasLinkedInSender = fromList.some(
        (addr) => typeof addr?.email === "string" && isLinkedInSender(addr.email),
      );
      if (!hasLinkedInSender) continue;

      const subject = typeof email.subject === "string" ? email.subject : "";
      const preview = typeof email.preview === "string" ? email.preview : "";
      const bodyValues = email.bodyValues as Record<string, { value?: string }> | undefined;
      const bodyText = bodyValues
        ? Object.values(bodyValues)
            .map((v) => v?.value ?? "")
            .join("\n")
        : "";
      const pin = extractLinkedInPin(`${subject}\n${preview}\n${bodyText}`);
      if (pin) return pin;
    }
    return null;
  }

  private sessionCacheKey(): string {
    return `${this.sessionUrl}\0${this.token}`;
  }

  private async resolveSession(
    authHeaders: Record<string, string>,
    outerSignal?: AbortSignal,
  ): Promise<{ apiUrl: string; accountId: string } | null> {
    const parsedSessionUrl = parseSafeUrl(this.sessionUrl);
    if (!parsedSessionUrl) return null;

    const key = this.sessionCacheKey();
    const now = Date.now();
    const cached = jmapSessionCache.get(key);
    if (cached) {
      if (cached.expiresAtMs > now) {
        jmapSessionCache.delete(key);
        jmapSessionCache.set(key, cached);
        return { apiUrl: cached.apiUrl, accountId: cached.accountId };
      }
      jmapSessionCache.delete(key);
    }

    const { signal, cleanup } = createTimeoutSignal(outerSignal, DEFAULT_MAIL_TIMEOUT_MS);
    try {
      const sessionRes = await safeMailFetch(
        this.sessionUrl,
        {
          method: "GET",
          headers: authHeaders,
          signal,
        },
        {
          validateRedirectUrl: (nextUrl) =>
            isAllowedApiHost(parsedSessionUrl.hostname, nextUrl.hostname),
        },
      );
      if (!sessionRes.ok) {
        await sessionRes.body?.cancel().catch(() => {});
        if (sessionRes.status === 401 || sessionRes.status === 403) {
          throw new MailAuthError("JMAP session authentication failed", sessionRes.status);
        }
        return null;
      }
      const text = await readBoundedText(sessionRes);
      const session = JSON.parse(text) as {
        apiUrl?: string;
        primaryAccounts?: Record<string, string>;
      };

      const rawApiUrl = session.apiUrl;
      const accountId = session.primaryAccounts?.["urn:ietf:params:jmap:mail"];
      if (!rawApiUrl || !accountId) return null;

      const parsedApiUrl = parseSafeUrl(rawApiUrl);
      if (!parsedApiUrl || !isAllowedApiHost(parsedSessionUrl.hostname, parsedApiUrl.hostname)) {
        return null;
      }

      const normalizedApiUrl = parsedApiUrl.toString();
      if (!jmapSessionCache.has(key) && jmapSessionCache.size >= MAX_JMAP_SESSION_CACHE_ENTRIES) {
        const oldestKey = jmapSessionCache.keys().next().value;
        if (oldestKey !== undefined) jmapSessionCache.delete(oldestKey);
      }
      jmapSessionCache.set(key, {
        apiUrl: normalizedApiUrl,
        accountId,
        expiresAtMs: Date.now() + JMAP_SESSION_CACHE_TTL_MS,
      });
      return { apiUrl: normalizedApiUrl, accountId };
    } finally {
      cleanup();
    }
  }
}
