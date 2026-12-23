import type {
  EmailCodeProvider,
  FetchCodeQuery,
  MailProviderId,
  TlsSocketLike,
  TlsSocketOpener,
} from "../contracts.js";
import { extractLinkedInPin } from "../parser.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function escapeImapString(value: string): string {
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

class ImapSession {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private readonly writer: WritableStreamDefaultWriter<Uint8Array>;
  private buffer = "";
  private tagCounter = 0;

  constructor(private readonly socket: TlsSocketLike) {
    this.reader = socket.readable.getReader();
    this.writer = socket.writable.getWriter();
  }

  async readGreeting(): Promise<string> {
    return this.readUntil((buf) => buf.includes("\r\n"));
  }

  async command(cmd: string): Promise<{ ok: boolean; response: string }> {
    const tag = `A${++this.tagCounter}`;
    await this.writer.write(encoder.encode(`${tag} ${cmd}\r\n`));
    const response = await this.readUntil((buf) => {
      const lines = buf.split("\r\n");
      return lines.some(
        (l) => l.startsWith(`${tag} OK`) || l.startsWith(`${tag} NO`) || l.startsWith(`${tag} BAD`),
      );
    });
    const ok = response
      .split("\r\n")
      .some((l) => l.startsWith(`${tag} OK`));
    return { ok, response };
  }

  async close(): Promise<void> {
    try {
      await this.writer.write(encoder.encode(`A${++this.tagCounter} LOGOUT\r\n`));
    } catch {
      // ignore
    }
    try {
      this.reader.releaseLock();
      this.writer.releaseLock();
      await this.socket.close();
    } catch {
      // ignore
    }
  }

  private async readUntil(predicate: (buf: string) => boolean): Promise<string> {
    const deadline = Date.now() + 12_000;
    while (!predicate(this.buffer)) {
      if (Date.now() > deadline) {
        throw new Error("IMAP response timed out");
      }
      const { value, done } = await this.reader.read();
      if (done) break;
      if (value) {
        this.buffer += decoder.decode(value, { stream: true });
        if (this.buffer.length > 512 * 1024) {
          this.buffer = this.buffer.slice(-256 * 1024);
        }
      }
    }
    const out = this.buffer;
    this.buffer = "";
    return out;
  }
}

/**
 * Lightweight zero-dependency IMAP-over-TLS (:993) provider using an injected
 * TlsSocketOpener (works on any runtime that provides outbound TLS sockets).
 */
export class ImapMailProvider implements EmailCodeProvider {
  constructor(
    public readonly provider: MailProviderId,
    public readonly host: string,
    public readonly port: number,
    private readonly email: string,
    private readonly password: string,
    private readonly openSocket?: TlsSocketOpener,
  ) {}

  async fetchLatestCode(_query: FetchCodeQuery): Promise<string | null> {
    if (!this.openSocket || !this.password) return null;
    const socket = await this.openSocket(this.host, this.port);
    const imap = new ImapSession(socket);
    try {
      await imap.readGreeting();
      const login = await imap.command(
        `LOGIN ${escapeImapString(this.email)} ${escapeImapString(this.password)}`,
      );
      if (!login.ok) return null;

      const select = await imap.command("SELECT INBOX");
      if (!select.ok) return null;

      const search = await imap.command('SEARCH FROM "linkedin"');
      if (!search.ok) return null;

      const match = /\* SEARCH([^\r\n]*)/i.exec(search.response);
      const ids = (match?.[1] ?? "")
        .trim()
        .split(/\s+/)
        .filter((s) => /^\d+$/.test(s));
      if (ids.length === 0) return null;

      // Inspect the most recent 5 LinkedIn messages (newest first).
      const recent = ids.slice(-5).reverse();
      for (const msgId of recent) {
        const fetched = await imap.command(`FETCH ${msgId} (BODY.PEEK[HEADER.FIELDS (SUBJECT)] BODY.PEEK[TEXT])`);
        if (!fetched.ok) continue;
        const pin = extractLinkedInPin(fetched.response);
        if (pin) return pin;
      }
      return null;
    } finally {
      await imap.close();
    }
  }
}
