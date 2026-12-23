import type { EmailCodeProvider, FetchCodeQuery, MailCredentials } from "../contracts.js";
import { extractLinkedInPin } from "../parser.js";

/**
 * Generic HTTP inbox / bridge provider (`GET <url>?to=<email>&since=<iso>`).
 */
export class HttpInboxProvider implements EmailCodeProvider {
  readonly provider = "http" as const;
  readonly host: string;
  readonly port: number;
  private readonly url: string;
  private readonly token?: string;

  constructor(creds: MailCredentials) {
    this.host = creds.host;
    this.port = creds.port;
    this.url =
      creds.auth.url ??
      `https://${creds.host}${creds.port !== 443 ? `:${creds.port}` : ""}/messages`;
    if (creds.auth.token) this.token = creds.auth.token;
  }

  async fetchLatestCode(query: FetchCodeQuery): Promise<string | null> {
    const target = new URL(this.url);
    target.searchParams.set("to", query.to);
    target.searchParams.set("since", query.since.toISOString());

    const headers: Record<string, string> = { accept: "application/json, text/plain" };
    if (this.token) headers.authorization = `Bearer ${this.token}`;

    const res = await fetch(target.toString(), { method: "GET", headers, signal: query.signal });
    if (!res.ok) return null;

    const text = await res.text();
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      if (typeof parsed.code === "string" && /^\d{6}$/.test(parsed.code.trim())) {
        return parsed.code.trim();
      }
      const combined = [parsed.subject, parsed.text, parsed.body, parsed.html]
        .filter((v): v is string => typeof v === "string")
        .join("\n");
      if (combined) return extractLinkedInPin(combined);
    } catch {
      return extractLinkedInPin(text);
    }
    return null;
  }
}
