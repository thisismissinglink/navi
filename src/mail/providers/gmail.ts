import type {
  EmailCodeProvider,
  FetchCodeQuery,
  MailCredentials,
  TlsSocketOpener,
} from "../contracts.js";
import {
  createTimeoutSignal,
  DEFAULT_MAIL_TIMEOUT_MS,
  evictOAuthToken,
  fetchOAuthAccessToken,
  MailAuthError,
  readBoundedText,
} from "../http-utils.js";
import { decodeBase64Url, extractLinkedInPin, isLinkedInSender } from "../parser.js";
import { MAIL_SERVER_PRESETS } from "../presets.js";

interface GmailMessagePart {
  mimeType?: string;
  filename?: string;
  headers?: Array<{ name?: string; value?: string }>;
  body?: { data?: string };
  parts?: GmailMessagePart[];
}

function collectGmailTextParts(part: GmailMessagePart | undefined, out: string[]): void {
  if (!part) return;
  const mime = (part.mimeType ?? "").toLowerCase().split(";")[0]?.trim() ?? "";

  if (mime.startsWith("multipart/") || (mime === "" && part.parts && part.parts.length > 0)) {
    for (const child of part.parts ?? []) {
      collectGmailTextParts(child, out);
    }
    return;
  }

  if (mime === "text/plain" || mime === "text/html" || (mime === "" && !part.parts?.length)) {
    if (part.body?.data) {
      out.push(decodeBase64Url(part.body.data));
    }
  }
}

/**
 * Gmail REST API provider (`https://gmail.googleapis.com`).
 * IMAP fallback for app-password accounts is routed by `createMailProvider`.
 */
export class GmailMailProvider implements EmailCodeProvider {
  readonly provider = "gmail" as const;
  readonly host: string;
  readonly port: number;

  constructor(
    private readonly creds: MailCredentials,
    _openSocket?: TlsSocketOpener,
  ) {
    this.host = creds.host || MAIL_SERVER_PRESETS.gmail.host;
    this.port = creds.port || MAIL_SERVER_PRESETS.gmail.port;
  }

  async fetchLatestCode(query: FetchCodeQuery): Promise<string | null> {
    const { client_id, client_secret, refresh_token } = this.creds.auth;
    if (!client_id || !client_secret || !refresh_token || query.signal?.aborted) {
      return null;
    }

    const cacheKey = `gmail:${this.creds.email}:${client_id}:${refresh_token}`;
    const tokenUrl = MAIL_SERVER_PRESETS.gmail.authUrl ?? "https://oauth2.googleapis.com/token";
    const tokenBody = new URLSearchParams({
      client_id,
      client_secret,
      refresh_token,
      grant_type: "refresh_token",
    });

    const accessToken = await fetchOAuthAccessToken({
      cacheKey,
      tokenUrl,
      body: tokenBody,
      signal: query.signal,
    });

    const headers: Record<string, string> = {
      authorization: `Bearer ${accessToken}`,
      accept: "application/json",
    };
    const refreshAuth = async (): Promise<void> => {
      evictOAuthToken(cacheKey);
      const freshToken = await fetchOAuthAccessToken({
        cacheKey,
        tokenUrl,
        body: tokenBody,
        signal: query.signal,
      });
      headers.authorization = `Bearer ${freshToken}`;
    };

    const baseApi =
      MAIL_SERVER_PRESETS.gmail.apiUrl ?? "https://gmail.googleapis.com/gmail/v1/users/me/messages";
    const afterSec = Math.floor((query.since.getTime() - 60_000) / 1000);

    const listData = await this.fetchJson<{ messages?: Array<{ id?: string }> }>(
      `${baseApi}?maxResults=5&q=${encodeURIComponent(`from:linkedin after:${afterSec}`)}`,
      headers,
      query.signal,
      refreshAuth,
    );
    if (!listData) return null;

    const sinceCutoff = query.since.getTime() - 5_000;

    for (const msg of listData.messages ?? []) {
      if (!msg.id || query.signal?.aborted) continue;
      const full = await this.fetchJson<{
        internalDate?: string;
        snippet?: string;
        payload?: GmailMessagePart;
      }>(`${baseApi}/${encodeURIComponent(msg.id)}?format=full`, headers, query.signal, refreshAuth);
      if (!full) continue;

      if (full.internalDate !== undefined) {
        const ts = Number(full.internalDate);
        if (Number.isFinite(ts) && ts < sinceCutoff) continue;
      }

      const from =
        full.payload?.headers?.find((h) => h.name?.toLowerCase() === "from")?.value ?? "";
      if (!isLinkedInSender(from)) continue;

      const subject =
        full.payload?.headers?.find((h) => h.name?.toLowerCase() === "subject")?.value ?? "";
      const chunks = [subject, full.snippet ?? ""];
      collectGmailTextParts(full.payload, chunks);

      const pin = extractLinkedInPin(chunks.join("\n"));
      if (pin) return pin;
    }
    return null;
  }

  private async fetchJson<T>(
    url: string,
    headers: Record<string, string>,
    outerSignal?: AbortSignal,
    refreshAuth?: () => Promise<void>,
  ): Promise<T | null> {
    for (let attempt = 0; attempt < 2; attempt++) {
      let retryWithFreshToken = false;
      const { signal, cleanup } = createTimeoutSignal(outerSignal, DEFAULT_MAIL_TIMEOUT_MS);
      try {
        const res = await fetch(url, { method: "GET", headers, signal });
        if (!res.ok) {
          await res.body?.cancel().catch(() => {});
          if (res.status === 401 && attempt === 0 && refreshAuth) {
            retryWithFreshToken = true;
          } else if (res.status === 401 || res.status === 403) {
            throw new MailAuthError("Gmail API rejected credentials", res.status);
          } else {
            return null;
          }
        } else {
          const text = await readBoundedText(res);
          return JSON.parse(text) as T;
        }
      } finally {
        cleanup();
      }
      if (retryWithFreshToken && refreshAuth) {
        await refreshAuth();
      }
    }
    return null;
  }
}
