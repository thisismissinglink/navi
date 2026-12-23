export type MailProviderId =
  | "gmail"
  | "outlook"
  | "fastmail"
  | "yahoo"
  | "icloud"
  | "zoho"
  | "jmap"
  | "http";

export type MailTransportProtocol = "gmail-rest" | "graph-rest" | "jmap" | "http" | "imap";

export interface MailServerPreset {
  readonly provider: MailProviderId;
  readonly host: string;
  readonly port: number;
  readonly apiUrl?: string;
  readonly authUrl?: string;
  readonly defaultProtocol: MailTransportProtocol;
}

export interface MailAuthSecret {
  password?: string;
  token?: string;
  client_id?: string;
  client_secret?: string;
  refresh_token?: string;
  url?: string;
  session_url?: string;
}

export interface MailCredentials {
  provider: MailProviderId;
  email: string;
  host: string;
  port: number;
  auth: MailAuthSecret;
}

export interface FetchCodeQuery {
  to: string;
  since: Date;
  signal?: AbortSignal;
}

/**
 * Pure contract isolating all outbound contact with a mail server.
 * Each mail server provider implements this interface behind its own module.
 */
export interface EmailCodeProvider {
  readonly provider: MailProviderId;
  readonly host: string;
  readonly port: number;
  fetchLatestCode(query: FetchCodeQuery): Promise<string | null>;
}

/**
 * Optional runtime-injected TLS TCP socket opener for IMAP-over-TLS (:993).
 * Keeps the core mail layer 100% runtime-agnostic (zero static node:* or vendor imports).
 */
export interface TlsSocketLike {
  readonly readable: ReadableStream<Uint8Array>;
  readonly writable: WritableStream<Uint8Array>;
  close(): Promise<void> | void;
}

export type TlsSocketOpener = (host: string, port: number) => Promise<TlsSocketLike>;
