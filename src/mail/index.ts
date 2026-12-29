import { NaviError } from "../navi-error.js";
import { hasControlChars, isValidPublicHost, parseSafeUrl } from "../net/url-guard.js";
import type {
  EmailCodeProvider,
  FetchCodeQuery,
  MailAuthSecret,
  MailCredentials,
  MailProviderId,
  TlsSocketOpener,
} from "./contracts.js";
import { abortableSleep, MailAuthError } from "./http-utils.js";
import { isMailProviderId, MAIL_SERVER_PRESETS } from "./presets.js";
import { GmailMailProvider } from "./providers/gmail.js";
import { HttpInboxProvider } from "./providers/http.js";
import { ImapMailProvider } from "./providers/imap.js";
import { JmapMailProvider } from "./providers/jmap.js";
import { OutlookMailProvider } from "./providers/outlook.js";

export * from "./contracts.js";
export { MailAuthError } from "./http-utils.js";
export * from "./parser.js";
export * from "./presets.js";

function optStr(obj: Record<string, unknown>, key: string, max = 2048): string | undefined {
  const val = obj[key];
  if (val === undefined || val === null || val === "") return undefined;
  if (typeof val !== "string" || val.length > max) {
    throw new NaviError("invalid_mail_config", `mail.${key} must be a string`, 400);
  }
  if (hasControlChars(val)) {
    throw new NaviError(
      "invalid_mail_config",
      `mail.${key} contains invalid control characters`,
      400,
    );
  }
  const trimmed = val.trim();
  return trimmed === "" ? undefined : trimmed;
}

function validateHttpsUrl(raw: string, field: string): URL {
  const parsed = parseSafeUrl(raw);
  if (!parsed) {
    throw new NaviError("invalid_mail_config", `mail.${field} must be a valid public https URL`, 400);
  }
  return parsed;
}

function validateEmailAddress(email: string | undefined): string {
  if (!email || /\s/.test(email)) {
    throw new NaviError("invalid_mail_config", "mail.email must be a valid email address", 400);
  }
  const parts = email.split("@");
  if (parts.length !== 2) {
    throw new NaviError("invalid_mail_config", "mail.email must be a valid email address", 400);
  }
  const [local, domain] = parts;
  if (!local || !domain || /[<>\\,"']/.test(local) || !isValidPublicHost(domain)) {
    throw new NaviError("invalid_mail_config", "mail.email must be a valid email address", 400);
  }
  return email;
}

function hasOAuth2Credentials(auth: MailAuthSecret): boolean {
  return Boolean(auth.client_id && auth.client_secret && auth.refresh_token);
}

function validateProviderAuth(
  provider: MailProviderId,
  auth: MailAuthSecret,
  hasExplicitHost: boolean,
): void {
  const hasOAuth = hasOAuth2Credentials(auth);
  const hasAnyOAuthField = Boolean(auth.client_id || auth.client_secret || auth.refresh_token);
  if (hasAnyOAuthField && !hasOAuth) {
    throw new NaviError(
      "invalid_mail_config",
      "mail OAuth2 requires client_id, client_secret, and refresh_token",
      400,
    );
  }

  switch (provider) {
    case "gmail":
    case "outlook":
      if (!hasOAuth && !auth.password) {
        throw new NaviError(
          "invalid_mail_config",
          `mail.${provider} requires OAuth2 (client_id + client_secret + refresh_token) or password`,
          400,
        );
      }
      return;
    case "fastmail":
      if (!auth.token && !auth.password) {
        throw new NaviError(
          "invalid_mail_config",
          "mail.fastmail requires token (JMAP) or password (IMAP)",
          400,
        );
      }
      return;
    case "yahoo":
    case "icloud":
    case "zoho":
      if (!auth.password) {
        throw new NaviError(
          "invalid_mail_config",
          `mail.${provider} requires password for IMAP authentication`,
          400,
        );
      }
      return;
    case "jmap":
      if (!auth.token || (!auth.session_url && !hasExplicitHost)) {
        throw new NaviError(
          "invalid_mail_config",
          "mail.jmap requires token and session_url (or host)",
          400,
        );
      }
      return;
    case "http":
      if (!auth.url && !hasExplicitHost) {
        throw new NaviError(
          "invalid_mail_config",
          "mail.http requires url (or host)",
          400,
        );
      }
      return;
  }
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

  const email = validateEmailAddress(optStr(obj, "email", 320));

  const explicitHost = optStr(obj, "host", 255);
  if (explicitHost !== undefined && !isValidPublicHost(explicitHost)) {
    throw new NaviError("invalid_mail_config", "mail.host must be a valid public hostname", 400);
  }

  let host = explicitHost ?? preset.host;
  let port = preset.port;
  const hasExplicitPort = obj.port !== undefined;
  if (hasExplicitPort) {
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
    const parsed = validateHttpsUrl(url, "url");
    auth.url = parsed.toString();
    if (provider === "http" && !explicitHost) {
      host = parsed.hostname;
      if (!hasExplicitPort) port = parsed.port ? Number(parsed.port) : 443;
    }
  }
  if (sessionUrl) {
    const parsed = validateHttpsUrl(sessionUrl, "session_url");
    auth.session_url = parsed.toString();
    if ((provider === "jmap" || provider === "fastmail") && !explicitHost) {
      host = parsed.hostname;
      if (!hasExplicitPort) port = parsed.port ? Number(parsed.port) : 443;
    }
  }

  validateProviderAuth(provider, auth, explicitHost !== undefined);

  if (!isValidPublicHost(host)) {
    throw new NaviError("invalid_mail_config", "mail.host must be a valid public hostname", 400);
  }

  return { provider, email, host, port, auth };
}

export function createMailProvider(
  creds: MailCredentials,
  openSocket?: TlsSocketOpener,
): EmailCodeProvider {
  switch (creds.provider) {
    case "gmail":
      if (creds.auth.password && !hasOAuth2Credentials(creds.auth)) {
        return new ImapMailProvider(
          "gmail",
          creds.host,
          creds.port,
          creds.email,
          creds.auth.password,
          openSocket,
        );
      }
      return new GmailMailProvider(creds, openSocket);
    case "outlook":
      if (creds.auth.password && !hasOAuth2Credentials(creds.auth)) {
        return new ImapMailProvider(
          "outlook",
          creds.host,
          creds.port,
          creds.email,
          creds.auth.password,
          openSocket,
        );
      }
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
    if (query.signal?.aborted) return null;
    if (i > 0 && delayMs > 0) {
      await abortableSleep(delayMs, query.signal);
      if (query.signal?.aborted) return null;
    }
    try {
      const code = await provider.fetchLatestCode(query);
      if (code) return code;
    } catch (error) {
      if (error instanceof MailAuthError || query.signal?.aborted) {
        return null;
      }
      // Transient mail-server failure: retry on next poll attempt.
    }
  }
  return null;
}
