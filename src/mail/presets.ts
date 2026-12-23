import type { MailProviderId, MailServerPreset } from "./contracts.js";

/**
 * Canonical mail server endpoints, hosts, and ports per provider.
 */
export const MAIL_SERVER_PRESETS: Readonly<Record<MailProviderId, MailServerPreset>> = {
  gmail: {
    provider: "gmail",
    host: "imap.gmail.com",
    port: 993,
    apiUrl: "https://gmail.googleapis.com/gmail/v1/users/me/messages",
    authUrl: "https://oauth2.googleapis.com/token",
    defaultProtocol: "gmail-rest",
  },
  outlook: {
    provider: "outlook",
    host: "outlook.office365.com",
    port: 993,
    apiUrl: "https://graph.microsoft.com/v1.0/me/messages",
    authUrl: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
    defaultProtocol: "graph-rest",
  },
  fastmail: {
    provider: "fastmail",
    host: "imap.fastmail.com",
    port: 993,
    apiUrl: "https://api.fastmail.com/jmap/session",
    defaultProtocol: "jmap",
  },
  yahoo: {
    provider: "yahoo",
    host: "imap.mail.yahoo.com",
    port: 993,
    defaultProtocol: "imap",
  },
  icloud: {
    provider: "icloud",
    host: "imap.mail.me.com",
    port: 993,
    defaultProtocol: "imap",
  },
  zoho: {
    provider: "zoho",
    host: "imap.zoho.com",
    port: 993,
    defaultProtocol: "imap",
  },
  jmap: {
    provider: "jmap",
    host: "localhost",
    port: 443,
    defaultProtocol: "jmap",
  },
  http: {
    provider: "http",
    host: "localhost",
    port: 443,
    defaultProtocol: "http",
  },
};

export function isMailProviderId(value: string): value is MailProviderId {
  return Object.prototype.hasOwnProperty.call(MAIL_SERVER_PRESETS, value);
}
