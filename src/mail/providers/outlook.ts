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
import { extractLinkedInPin, isLinkedInSender } from "../parser.js";
import { MAIL_SERVER_PRESETS } from "../presets.js";

/**
 * Outlook / Hotmail / Microsoft 365 Microsoft Graph REST provider (`https://graph.microsoft.com`).
 * IMAP fallback for password accounts is routed by `createMailProvider`.
 */
export class OutlookMailProvider implements EmailCodeProvider {
  readonly provider = "outlook" as const;
  readonly host: string;
  readonly port: number;

  constructor(
    private readonly creds: MailCredentials,
    _openSocket?: TlsSocketOpener,
  ) {
    this.host = creds.host || MAIL_SERVER_PRESETS.outlook.host;
    this.port = creds.port || MAIL_SERVER_PRESETS.outlook.port;
  }

  async fetchLatestCode(query: FetchCodeQuery): Promise<string | null> {
    const { client_id, client_secret, refresh_token } = this.creds.auth;
    if (!client_id || !client_secret || !refresh_token || query.signal?.aborted) {
      return null;
    }

    const cacheKey = `outlook:${this.creds.email}:${client_id}:${refresh_token}`;
    const tokenUrl =
      MAIL_SERVER_PRESETS.outlook.authUrl ??
      "https://login.microsoftonline.com/common/oauth2/v2.0/token";
    const tokenBody = new URLSearchParams({
      client_id,
      client_secret,
      refresh_token,
      grant_type: "refresh_token",
      scope: "https://graph.microsoft.com/Mail.Read",
    });

    let accessToken = await fetchOAuthAccessToken({
      cacheKey,
      tokenUrl,
      body: tokenBody,
      signal: query.signal,
    });

    const baseApi =
      MAIL_SERVER_PRESETS.outlook.apiUrl ?? "https://graph.microsoft.com/v1.0/me/messages";
    const sinceCutoff = query.since.getTime() - 5_000;
    const sinceIso = new Date(sinceCutoff).toISOString();
    const filter = encodeURIComponent(`receivedDateTime ge ${sinceIso}`);
    const url = `${baseApi}?$top=5&$orderby=receivedDateTime desc&$filter=${filter}&$select=subject,bodyPreview,body,from,receivedDateTime`;

    let data:
      | {
          value?: Array<{
            subject?: string;
            bodyPreview?: string;
            body?: { content?: string };
            from?: { emailAddress?: { address?: string; name?: string } };
            receivedDateTime?: string;
          }>;
        }
      | undefined;

    for (let attempt = 0; attempt < 2; attempt++) {
      let retryWithFreshToken = false;
      const { signal, cleanup } = createTimeoutSignal(query.signal, DEFAULT_MAIL_TIMEOUT_MS);
      try {
        const res = await fetch(url, {
          method: "GET",
          headers: {
            authorization: `Bearer ${accessToken}`,
            accept: "application/json",
          },
          signal,
        });
        if (!res.ok) {
          await res.body?.cancel().catch(() => {});
          if (res.status === 401 && attempt === 0) {
            retryWithFreshToken = true;
          } else if (res.status === 401 || res.status === 403) {
            throw new MailAuthError("Microsoft Graph rejected credentials", res.status);
          } else {
            return null;
          }
        } else {
          const text = await readBoundedText(res);
          data = JSON.parse(text) as NonNullable<typeof data>;
          break;
        }
      } finally {
        cleanup();
      }
      if (retryWithFreshToken) {
        evictOAuthToken(cacheKey);
        accessToken = await fetchOAuthAccessToken({
          cacheKey,
          tokenUrl,
          body: tokenBody,
          signal: query.signal,
        });
      }
    }

    if (!data) return null;

    for (const msg of data.value ?? []) {
      if (msg.receivedDateTime) {
        const ts = Date.parse(msg.receivedDateTime);
        if (Number.isFinite(ts) && ts < sinceCutoff) continue;
      }
      const fromAddress = msg.from?.emailAddress?.address ?? "";
      if (!isLinkedInSender(fromAddress)) continue;

      const pin = extractLinkedInPin(
        `${msg.subject ?? ""}\n${msg.bodyPreview ?? ""}\n${msg.body?.content ?? ""}`,
      );
      if (pin) return pin;
    }
    return null;
  }
}
