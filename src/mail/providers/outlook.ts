import type {
  EmailCodeProvider,
  FetchCodeQuery,
  MailCredentials,
  TlsSocketOpener,
} from "../contracts.js";
import { extractLinkedInPin } from "../parser.js";
import { MAIL_SERVER_PRESETS } from "../presets.js";
import { ImapMailProvider } from "./imap.js";

/**
 * Outlook / Hotmail / Microsoft 365 provider:
 * - Uses Microsoft Graph REST API (https://graph.microsoft.com:443) when OAuth2 credentials are provided.
 * - Falls back to IMAP-over-TLS (outlook.office365.com:993) when password is provided.
 */
export class OutlookMailProvider implements EmailCodeProvider {
  readonly provider = "outlook" as const;
  readonly host: string;
  readonly port: number;

  constructor(
    private readonly creds: MailCredentials,
    private readonly openSocket?: TlsSocketOpener,
  ) {
    this.host = creds.host || MAIL_SERVER_PRESETS.outlook.host;
    this.port = creds.port || MAIL_SERVER_PRESETS.outlook.port;
  }

  async fetchLatestCode(query: FetchCodeQuery): Promise<string | null> {
    const { auth } = this.creds;
    if (auth.client_id && auth.client_secret && auth.refresh_token) {
      return this.fetchViaGraph(query);
    }
    if (auth.password) {
      const imap = new ImapMailProvider(
        "outlook",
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

  private async fetchViaGraph(query: FetchCodeQuery): Promise<string | null> {
    const { client_id, client_secret, refresh_token } = this.creds.auth;
    if (!client_id || !client_secret || !refresh_token) return null;

    const tokenRes = await fetch(
      MAIL_SERVER_PRESETS.outlook.authUrl ??
        "https://login.microsoftonline.com/common/oauth2/v2.0/token",
      {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        signal: query.signal,
        body: new URLSearchParams({
          client_id,
          client_secret,
          refresh_token,
          grant_type: "refresh_token",
          scope: "https://graph.microsoft.com/Mail.Read",
        }).toString(),
      },
    );
    if (!tokenRes.ok) return null;
    const tokenData = (await tokenRes.json()) as { access_token?: string };
    if (!tokenData.access_token) return null;

    const baseApi =
      MAIL_SERVER_PRESETS.outlook.apiUrl ?? "https://graph.microsoft.com/v1.0/me/messages";
    const res = await fetch(
      `${baseApi}?$top=5&$orderby=receivedDateTime desc&$select=subject,bodyPreview,body,from,receivedDateTime`,
      {
        method: "GET",
        headers: {
          authorization: `Bearer ${tokenData.access_token}`,
          accept: "application/json",
        },
        signal: query.signal,
      },
    );
    if (!res.ok) return null;
    const data = (await res.json()) as {
      value?: Array<{
        subject?: string;
        bodyPreview?: string;
        body?: { content?: string };
        from?: { emailAddress?: { address?: string; name?: string } };
      }>;
    };

    for (const msg of data.value ?? []) {
      const sender = `${msg.from?.emailAddress?.name ?? ""} ${msg.from?.emailAddress?.address ?? ""}`;
      if (sender.trim() !== "" && !/linkedin/i.test(sender)) continue;
      const pin = extractLinkedInPin(
        `${msg.subject ?? ""}\n${msg.bodyPreview ?? ""}\n${msg.body?.content ?? ""}`,
      );
      if (pin) return pin;
    }
    return null;
  }
}
