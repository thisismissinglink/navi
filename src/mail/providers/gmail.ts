import type {
  EmailCodeProvider,
  FetchCodeQuery,
  MailCredentials,
  TlsSocketOpener,
} from "../contracts.js";
import { decodeBase64Url, extractLinkedInPin } from "../parser.js";
import { MAIL_SERVER_PRESETS } from "../presets.js";
import { ImapMailProvider } from "./imap.js";

const LINKEDIN_SENDER_RE = /linkedin/i;

/**
 * Gmail provider:
 * - Uses Gmail REST API (https://gmail.googleapis.com:443) when OAuth2 credentials are provided.
 * - Falls back to IMAP-over-TLS (imap.gmail.com:993) when an app password is provided.
 */
export class GmailMailProvider implements EmailCodeProvider {
  readonly provider = "gmail" as const;
  readonly host: string;
  readonly port: number;

  constructor(
    private readonly creds: MailCredentials,
    private readonly openSocket?: TlsSocketOpener,
  ) {
    this.host = creds.host || MAIL_SERVER_PRESETS.gmail.host;
    this.port = creds.port || MAIL_SERVER_PRESETS.gmail.port;
  }

  async fetchLatestCode(query: FetchCodeQuery): Promise<string | null> {
    const { auth } = this.creds;
    if (auth.client_id && auth.client_secret && auth.refresh_token) {
      return this.fetchViaRest(query);
    }
    if (auth.password) {
      const imap = new ImapMailProvider(
        "gmail",
        this.host,
        this.port,
        this.creds.email,
        auth.password,
        this.openSocket,
      );
      return imap.fetchLatestCode(query);
    }
    return null;
  }

  private async fetchViaRest(query: FetchCodeQuery): Promise<string | null> {
    const { client_id, client_secret, refresh_token } = this.creds.auth;
    if (!client_id || !client_secret || !refresh_token) return null;

    const tokenRes = await fetch(
      MAIL_SERVER_PRESETS.gmail.authUrl ?? "https://oauth2.googleapis.com/token",
      {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        signal: query.signal,
        body: new URLSearchParams({
          client_id,
          client_secret,
          refresh_token,
          grant_type: "refresh_token",
        }).toString(),
      },
    );
    if (!tokenRes.ok) return null;
    const tokenData = (await tokenRes.json()) as { access_token?: string };
    if (!tokenData.access_token) return null;

    const headers = {
      authorization: `Bearer ${tokenData.access_token}`,
      accept: "application/json",
    };
    const baseApi =
      MAIL_SERVER_PRESETS.gmail.apiUrl ?? "https://gmail.googleapis.com/gmail/v1/users/me/messages";
    const afterSec = Math.floor((query.since.getTime() - 60_000) / 1000);
    const listRes = await fetch(
      `${baseApi}?maxResults=5&q=${encodeURIComponent(`from:linkedin after:${afterSec}`)}`,
      { method: "GET", headers, signal: query.signal },
    );
    if (!listRes.ok) return null;
    const listData = (await listRes.json()) as { messages?: Array<{ id?: string }> };

    for (const msg of listData.messages ?? []) {
      if (!msg.id) continue;
      const msgRes = await fetch(`${baseApi}/${encodeURIComponent(msg.id)}?format=full`, {
        method: "GET",
        headers,
        signal: query.signal,
      });
      if (!msgRes.ok) continue;
      const full = (await msgRes.json()) as {
        snippet?: string;
        payload?: {
          headers?: Array<{ name?: string; value?: string }>;
          body?: { data?: string };
          parts?: Array<{ body?: { data?: string } }>;
        };
      };
      const from =
        full.payload?.headers?.find((h) => h.name?.toLowerCase() === "from")?.value ?? "";
      if (from && !LINKEDIN_SENDER_RE.test(from)) continue;
      const subject =
        full.payload?.headers?.find((h) => h.name?.toLowerCase() === "subject")?.value ?? "";
      const chunks = [subject, full.snippet ?? ""];
      if (full.payload?.body?.data) chunks.push(decodeBase64Url(full.payload.body.data));
      for (const part of full.payload?.parts ?? []) {
        if (part.body?.data) chunks.push(decodeBase64Url(part.body.data));
      }
      const pin = extractLinkedInPin(chunks.join("\n"));
      if (pin) return pin;
    }
    return null;
  }
}
