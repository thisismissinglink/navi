import { NaviError } from "../navi-error.js";
import type {
  EmailCodeProvider,
  FetchCodeQuery,
  MailAuthSecret,
  MailCredentials,
  MailProviderId,
  TlsSocketOpener,
} from "./contracts.js";
import { isMailProviderId, MAIL_SERVER_PRESETS } from "./presets.js";
import { GmailMailProvider } from "./providers/gmail.js";
import { HttpInboxProvider } from "./providers/http.js";
import { ImapMailProvider } from "./providers/imap.js";
import { JmapMailProvider } from "./providers/jmap.js";
import { OutlookMailProvider } from "./providers/outlook.js";

export * from "./contracts.js";
export * from "./parser.js";
export * from "./presets.js";

function optStr(obj: Record<string, unknown>, key: string, max = 2048): string | undefined {
  const val = obj[key];
  if (val === undefined || val === null || val === "") return undefined;
  if (typeof val !== "string" || val.length > max) {
    throw new NaviError("invalid_mail_config", `mail.${key} must be a string`, 400);
  }
  return val.trim();
}

function validateHttpsUrl(raw: string, field: string): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new NaviError("invalid_mail_config", `mail.${field} must be a valid URL`, 400);
  }
  if (u.protocol !== "https:") {
    throw new NaviError("invalid_mail_config", `mail.${field} must use https`, 400);
  }
  return u.toString();
}

/** Validates and normalizes incoming mail credentials against server presets. */
export function parseMailCredentialsInput(raw: unknown): MailCredentials {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new NaviError("invalid_mail_config", "mail must be a JSON object", 400);
  }
  const obj = raw as Record<string, unknown>;
  const providerRaw = optStr(obj, "provider", 32)?.toLowerCase() ?? "";
  if (!isMailProviderId(providerRaw)) {
    throw new NaviError(
      "invalid_mail_config",
      `mail.provider must be one of: ${Object.keys(MAIL_SERVER_PRESETS).join(", ")}`,
      400,
    );
  }
  const provider: MailProviderId = providerRaw;
  const preset = MAIL_SERVER_PRESETS[provider];

  const email = optStr(obj, "email", 320);
  if (!email || !email.includes("@")) {
    throw new NaviError("invalid_mail_config", "mail.email must be a valid email address", 400);
  }

  let host = optStr(obj, "host", 255) ?? preset.host;
  let port = preset.port;
  if (obj.port !== undefined) {
    if (
      typeof obj.port !== "number" ||
      !Number.isInteger(obj.port) ||
      obj.port < 1 ||
      obj.port > 65535
    ) {
      throw new NaviError("invalid_mail_config", "mail.port must be an integer between 1 and 65535", 400);
    }
    port = obj.port;
  }

  const auth: MailAuthSecret = {};
  const password = optStr(obj, "password", 512);
  const token = optStr(obj, "token", 4096);
  const clientId = optStr(obj, "client_id", 512);
  const clientSecret = optStr(obj, "client_secret", 512);
  const refreshToken = optStr(obj, "refresh_token", 4096);
  const url = optStr(obj, "url", 1024);
  const sessionUrl = optStr(obj, "session_url", 1024);

  if (password) auth.password = password;
  if (token) auth.token = token;
  if (clientId) auth.client_id = clientId;
  if (clientSecret) auth.client_secret = clientSecret;
  if (refreshToken) auth.refresh_token = refreshToken;
  if (url) {
    auth.url = validateHttpsUrl(url, "url");
    if (!optStr(obj, "host", 255)) {
      const parsed = new URL(auth.url);
      host = parsed.hostname;
      if (parsed.port) port = Number(parsed.port);
    }
  }
  if (sessionUrl) {
    auth.session_url = validateHttpsUrl(sessionUrl, "session_url");
    if (!optStr(obj, "host", 255)) {
      const parsed = new URL(auth.session_url);
      host = parsed.hostname;
      if (parsed.port) port = Number(parsed.port);
    }
  }

  const hasAuth = Boolean(
    auth.password ||
      auth.token ||
      (auth.client_id && auth.client_secret && auth.refresh_token) ||
      auth.url,
  );
  if (!hasAuth) {
    throw new NaviError(
      "invalid_mail_config",
      "mail requires password, token, OAuth2 (client_id + client_secret + refresh_token), or url",
      400,
    );
  }

  return { provider, email, host, port, auth };
}

export function createMailProvider(
  creds: MailCredentials,
  openSocket?: TlsSocketOpener,
): EmailCodeProvider {
  switch (creds.provider) {
    case "gmail":
      return new GmailMailProvider(creds, openSocket);
    case "outlook":
      return new OutlookMailProvider(creds, openSocket);
    case "fastmail":
      if (creds.auth.token) {
        return new JmapMailProvider("fastmail", creds, MAIL_SERVER_PRESETS.fastmail.apiUrl);
      }
      return new ImapMailProvider(
        "fastmail",
        creds.host,
        creds.port,
        creds.email,
        creds.auth.password ?? "",
        openSocket,
      );
    case "jmap":
      return new JmapMailProvider("jmap", creds);
    case "http":
      return new HttpInboxProvider(creds);
    case "yahoo":
    case "icloud":
    case "zoho":
      return new ImapMailProvider(
        creds.provider,
        creds.host,
        creds.port,
        creds.email,
        creds.auth.password ?? "",
        openSocket,
      );
  }
}

export async function pollEmailCode(
  creds: MailCredentials,
  query: FetchCodeQuery,
  options: { attempts?: number; delayMs?: number; openSocket?: TlsSocketOpener } = {},
): Promise<string | null> {
  const provider = createMailProvider(creds, options.openSocket);
  const attempts = Math.max(1, options.attempts ?? 4);
  const delayMs = Math.max(0, options.delayMs ?? 3500);

  for (let i = 0; i < attempts; i++) {
    if (i > 0 && delayMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
    try {
      const code = await provider.fetchLatestCode(query);
      if (code) return code;
    } catch {
      // Transient mail-server failure: retry on next poll attempt.
    }
  }
  return null;
}
