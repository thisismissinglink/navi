import type { EmailCodeProvider, FetchCodeQuery, MailCredentials } from "../contracts.js";
import {
  createTimeoutSignal,
  DEFAULT_MAIL_TIMEOUT_MS,
  MailAuthError,
  readBoundedText,
  safeMailFetch,
} from "../http-utils.js";
import { extractLinkedInPin, isLinkedInSender } from "../parser.js";

function extractPinFromMessageRecord(
  msg: Record<string, unknown>,
  sinceCutoff: number,
): string | null {
  if (typeof msg.from === "string" && msg.from.trim() !== "") {
    if (!isLinkedInSender(msg.from)) return null;
  }

  const rawDate =
    typeof msg.received_at === "string"
      ? msg.received_at
      : typeof msg.receivedAt === "string"
        ? msg.receivedAt
        : undefined;
  if (rawDate !== undefined) {
    const ts = Date.parse(rawDate);
    if (Number.isFinite(ts) && ts < sinceCutoff) return null;
  }

  if (typeof msg.code === "string" && /^\d{6}$/.test(msg.code.trim())) {
    return msg.code.trim();
  }
  if (typeof msg.code === "number" && Number.isInteger(msg.code)) {
    const codeStr = String(msg.code);
    if (/^\d{6}$/.test(codeStr)) return codeStr;
  }

  const combined = [msg.subject, msg.text, msg.body, msg.html]
    .filter((v): v is string => typeof v === "string")
    .join("\n");
  if (combined) {
    return extractLinkedInPin(combined);
  }
  return null;
}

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
    if (query.signal?.aborted) return null;

    const target = new URL(this.url);
    target.searchParams.set("to", query.to);
    target.searchParams.set("since", query.since.toISOString());

    const headers: Record<string, string> = { accept: "application/json, text/plain" };
    if (this.token) headers.authorization = `Bearer ${this.token}`;

    const { signal, cleanup } = createTimeoutSignal(query.signal, DEFAULT_MAIL_TIMEOUT_MS);
    let text: string;
    try {
      const res = await safeMailFetch(target.toString(), { method: "GET", headers, signal });
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        if (res.status === 401 || res.status === 403) {
          throw new MailAuthError("HTTP inbox authentication failed", res.status);
        }
        return null;
      }
      text = await readBoundedText(res);
    } finally {
      cleanup();
    }

    const sinceCutoff = query.since.getTime() - 5_000;
    try {
      const parsed: unknown = JSON.parse(text);
      let items: unknown[];
      if (Array.isArray(parsed)) {
        items = parsed;
      } else if (
        parsed &&
        typeof parsed === "object" &&
        Array.isArray((parsed as Record<string, unknown>).messages)
      ) {
        items = (parsed as { messages: unknown[] }).messages;
      } else if (parsed && typeof parsed === "object") {
        items = [parsed];
      } else {
        items = [];
      }

      for (const item of items) {
        if (!item || typeof item !== "object" || Array.isArray(item)) continue;
        const pin = extractPinFromMessageRecord(item as Record<string, unknown>, sinceCutoff);
        if (pin) return pin;
      }
      return null;
    } catch {
      return extractLinkedInPin(text);
    }
  }
}
