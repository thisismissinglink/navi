import type {
  EmailCodeProvider,
  FetchCodeQuery,
  MailProviderId,
  TlsSocketLike,
  TlsSocketOpener,
} from "../contracts.js";
import { decodeMimeBody, extractLinkedInPin, isLinkedInSender } from "../parser.js";

const encoder = new TextEncoder();
const IMAP_TIMEOUT_MS = 12_000;
const MAX_IMAP_RESPONSE_BYTES = 256 * 1024;
const MAX_IMAP_LINE_BYTES = 64 * 1024;
const MAX_IMAP_LITERAL_BYTES = 8 * 1024 * 1024;
const IMAP_MONTHS = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
] as const;

function escapeImapString(value: string): string {
  if (/[\r\n\0]/.test(value)) {
    throw new Error("IMAP string contains invalid control characters");
  }
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function formatImapSinceDate(date: Date): string {
  const day = String(date.getUTCDate()).padStart(2, "0");
  const month = IMAP_MONTHS[date.getUTCMonth()] ?? "Jan";
  const year = date.getUTCFullYear();
  return `${day}-${month}-${year}`;
}

function concatBytes(chunks: Uint8Array[], totalBytes: number): Uint8Array {
  const out = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function findCrlf(buf: Uint8Array, start: number): number {
  for (let i = start; i + 1 < buf.length; i++) {
    if (buf[i] === 0x0d && buf[i + 1] === 0x0a) {
      return i;
    }
  }
  return -1;
}

class ImapSession {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private readonly writer: WritableStreamDefaultWriter<Uint8Array>;
  private readonly decoder = new TextDecoder();
  private buffer: Uint8Array = new Uint8Array(0);
  private tagCounter = 0;

  constructor(private readonly socket: TlsSocketLike) {
    this.reader = socket.readable.getReader();
    this.writer = socket.writable.getWriter();
  }

  async readGreeting(signal?: AbortSignal): Promise<string> {
    const res = await this.readUntil(null, signal);
    return res.response;
  }

  async command(cmd: string, signal?: AbortSignal): Promise<{ ok: boolean; response: string }> {
    if (signal?.aborted) {
      throw new Error("IMAP operation aborted");
    }
    const tag = `A${++this.tagCounter}`;
    await this.writer.write(encoder.encode(`${tag} ${cmd}\r\n`));
    return this.readUntil(tag, signal);
  }

  async close(): Promise<void> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([
        this.writer.write(encoder.encode(`A${++this.tagCounter} LOGOUT\r\n`)),
        new Promise<void>((resolve) => {
          timer = setTimeout(resolve, 1000);
        }),
      ]);
    } catch {
      // ignore
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
    try {
      await this.reader.cancel().catch(() => {});
    } catch {
      // ignore
    }
    try {
      this.reader.releaseLock();
    } catch {
      // ignore
    }
    try {
      this.writer.releaseLock();
    } catch {
      // ignore
    }
    try {
      await this.socket.close();
    } catch {
      // ignore
    }
  }

  private async readChunk(deadline: number, signal?: AbortSignal): Promise<Uint8Array> {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw new Error("IMAP response timed out");
    }
    if (signal?.aborted) {
      throw new Error("IMAP operation aborted");
    }

    let timer: ReturnType<typeof setTimeout> | undefined;
    let onAbort: (() => void) | undefined;

    try {
      const timeoutPromise = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          timer = undefined;
          reject(new Error("IMAP response timed out"));
        }, remaining);
      });

      const racers: Array<Promise<ReadableStreamReadResult<Uint8Array>>> = [
        this.reader.read(),
        timeoutPromise,
      ];

      if (signal) {
        const abortPromise = new Promise<never>((_, reject) => {
          onAbort = () => reject(new Error("IMAP operation aborted"));
          signal.addEventListener("abort", onAbort, { once: true });
        });
        racers.push(abortPromise);
      }

      const { value, done } = await Promise.race(racers);
      if (done) {
        throw new Error("Unexpected IMAP EOF before tagged response");
      }
      return value ?? new Uint8Array(0);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      if (signal && onAbort) signal.removeEventListener("abort", onAbort);
    }
  }

  private async readUntil(
    tag: string | null,
    signal?: AbortSignal,
  ): Promise<{ ok: boolean; response: string }> {
    const deadline = Date.now() + IMAP_TIMEOUT_MS;
    const taggedRe = tag ? new RegExp(`^${tag} (OK|NO|BAD)(?: |$)`) : null;

    const collectedChunks: Uint8Array[] = [];
    let collectedBytes = 0;

    const appendHead = (slice: Uint8Array) => {
      if (slice.byteLength === 0 || collectedBytes >= MAX_IMAP_RESPONSE_BYTES) return;
      const room = MAX_IMAP_RESPONSE_BYTES - collectedBytes;
      const part = slice.byteLength <= room ? slice : slice.subarray(0, room);
      collectedChunks.push(part.slice());
      collectedBytes += part.byteLength;
    };

    let literalRemaining = 0;
    let inLineContinuation = false;

    for (;;) {
      let cursor = 0;
      let needMore = false;

      while (cursor < this.buffer.length) {
        if (literalRemaining > 0) {
          const available = this.buffer.length - cursor;
          const take = Math.min(literalRemaining, available);
          appendHead(this.buffer.subarray(cursor, cursor + take));
          cursor += take;
          literalRemaining -= take;
          if (literalRemaining === 0) {
            inLineContinuation = true;
          }
          continue;
        }

        const crlfIdx = findCrlf(this.buffer, cursor);
        if (crlfIdx === -1) {
          if (this.buffer.length - cursor > MAX_IMAP_LINE_BYTES) {
            throw new Error("IMAP response line too long");
          }
          needMore = true;
          break;
        }

        const lineBytes = this.buffer.subarray(cursor, crlfIdx);
        const segmentWithCrlf = this.buffer.subarray(cursor, crlfIdx + 2);
        appendHead(segmentWithCrlf);
        cursor = crlfIdx + 2;

        const lineText = this.decoder.decode(lineBytes);
        const litMatch = /\{(\d+)\}\+?$/.exec(lineText);
        if (litMatch?.[1]) {
          const litSize = Number(litMatch[1]);
          if (!Number.isFinite(litSize) || litSize > MAX_IMAP_LITERAL_BYTES) {
            throw new Error("IMAP literal size exceeds limit");
          }
          literalRemaining = litSize;
          inLineContinuation = false;
          continue;
        }

        const wasContinuation = inLineContinuation;
        inLineContinuation = false;

        if (!wasContinuation) {
          if (!taggedRe) {
            this.buffer = this.buffer.slice(cursor);
            return {
              ok: true,
              response: this.decoder.decode(concatBytes(collectedChunks, collectedBytes)),
            };
          }

          const tagMatch = taggedRe.exec(lineText);
          if (tagMatch) {
            this.buffer = this.buffer.slice(cursor);
            return {
              ok: tagMatch[1] === "OK",
              response: this.decoder.decode(concatBytes(collectedChunks, collectedBytes)),
            };
          }
        }
      }

      if (needMore || cursor === this.buffer.length) {
        this.buffer = cursor < this.buffer.length ? this.buffer.slice(cursor) : new Uint8Array(0);
      }

      const chunk = await this.readChunk(deadline, signal);
      if (chunk.byteLength > 0) {
        const merged = new Uint8Array(this.buffer.length + chunk.byteLength);
        merged.set(this.buffer, 0);
        merged.set(chunk, this.buffer.length);
        this.buffer = merged;
      }
    }
  }
}

interface ParsedImapMessage {
  from: string;
  subject: string;
  date: string;
  contentTransferEncoding: string;
  bodyText: string;
}

function decodeMultipartOrSingleBody(rawBody: string, topEncoding: string): string {
  const topEnc = topEncoding.trim().toLowerCase();
  if (topEnc === "quoted-printable" || topEnc === "base64") {
    return decodeMimeBody(rawBody, topEnc);
  }

  // Handle multipart/* bodies where individual MIME parts carry their own headers.
  const boundaryMatch = /^\s*--([^\r\n]+)\r?\n/m.exec(rawBody);
  if (boundaryMatch?.[1] && /content-type:/i.test(rawBody)) {
    const delimiter = `--${boundaryMatch[1].replace(/--$/, "")}`;
    const rawParts = rawBody.split(delimiter);
    const decodedChunks: string[] = [];

    for (const part of rawParts) {
      const cleaned = part.replace(/^\r?\n/, "");
      if (!cleaned || cleaned.startsWith("--")) continue;
      const sepMatch = /\r?\n\r?\n/.exec(cleaned);
      if (!sepMatch || sepMatch.index === undefined) continue;

      const partHeaders = cleaned.slice(0, sepMatch.index).replace(/\r?\n[ \t]+/g, " ");
      const partBody = cleaned.slice(sepMatch.index + sepMatch[0].length);
      const ctMatch = /^content-type:\s*([^;\r\n]+)/im.exec(partHeaders);
      const mimeType = (ctMatch?.[1] ?? "text/plain").trim().toLowerCase();
      if (mimeType !== "text/plain" && mimeType !== "text/html") continue;

      const cteMatch = /^content-transfer-encoding:\s*([^\r\n]+)/im.exec(partHeaders);
      decodedChunks.push(decodeMimeBody(partBody, cteMatch?.[1]));
    }

    if (decodedChunks.length > 0) {
      return decodedChunks.join("\n");
    }
  }

  return decodeMimeBody(rawBody, topEncoding);
}

function parseImapFetchResponse(response: string): ParsedImapMessage {
  let from = "";
  let subject = "";
  let date = "";
  let contentTransferEncoding = "";

  const headerStartRe = /BODY\[HEADER\.FIELDS\s*\([^)]*\)\]\s*(?:\{\d+\}\+?\r\n|")/i;
  const headerStart = headerStartRe.exec(response);
  if (headerStart && headerStart.index !== undefined) {
    const afterPrefix = response.slice(headerStart.index + headerStart[0].length);
    const headerEndIdx = afterPrefix.indexOf("\r\n\r\n");
    const rawHeaders = headerEndIdx !== -1 ? afterPrefix.slice(0, headerEndIdx) : afterPrefix;
    const unfolded = rawHeaders.replace(/\r\n[ \t]+/g, " ");

    from = /^from:\s*(.+)$/im.exec(unfolded)?.[1]?.trim() ?? "";
    subject = /^subject:\s*(.+)$/im.exec(unfolded)?.[1]?.trim() ?? "";
    date = /^date:\s*(.+)$/im.exec(unfolded)?.[1]?.trim() ?? "";
    contentTransferEncoding =
      /^content-transfer-encoding:\s*(.+)$/im.exec(unfolded)?.[1]?.trim() ?? "";
  }

  let bodyRaw = "";
  const textStartRe = /BODY\[TEXT\]\s*(?:\{\d+\}\+?\r\n|"((?:\\.|[^"\\])*)"|NIL)/i;
  const textMatch = textStartRe.exec(response);
  if (textMatch && textMatch.index !== undefined) {
    if (textMatch[1] !== undefined) {
      bodyRaw = textMatch[1].replace(/\\"/g, '"').replace(/\\\\/g, "\\");
    } else if (!textMatch[0].toUpperCase().endsWith("NIL")) {
      let rest = response.slice(textMatch.index + textMatch[0].length);
      const nextItemIdx = rest.search(/\sBODY\[HEADER\.FIELDS\s*\(/i);
      if (nextItemIdx !== -1) {
        rest = rest.slice(0, nextItemIdx);
      } else {
        rest = rest.replace(/\)\r\nA\d+ (?:OK|NO|BAD)[^\r\n]*\r\n?$/i, "");
      }
      bodyRaw = rest;
    }
  }

  return {
    from,
    subject,
    date,
    contentTransferEncoding,
    bodyText: decodeMultipartOrSingleBody(bodyRaw, contentTransferEncoding),
  };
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

  async fetchLatestCode(query: FetchCodeQuery): Promise<string | null> {
    if (!this.openSocket || !this.password || query.signal?.aborted) return null;
    const socket = await this.openSocket(this.host, this.port);
    const imap = new ImapSession(socket);
    try {
      await imap.readGreeting(query.signal);
      const login = await imap.command(
        `LOGIN ${escapeImapString(this.email)} ${escapeImapString(this.password)}`,
        query.signal,
      );
      if (!login.ok) return null;

      const examine = await imap.command("EXAMINE INBOX", query.signal);
      if (!examine.ok) return null;

      const sinceStr = formatImapSinceDate(query.since);
      const search = await imap.command(
        `UID SEARCH SINCE ${sinceStr} FROM "linkedin"`,
        query.signal,
      );
      if (!search.ok) return null;

      const uids: string[] = [];
      for (const line of search.response.split("\r\n")) {
        const match = /^\* SEARCH(?:\s+(.*))?$/i.exec(line);
        if (!match?.[1]) continue;
        for (const token of match[1].trim().split(/\s+/)) {
          if (/^\d+$/.test(token)) uids.push(token);
        }
      }
      if (uids.length === 0) return null;

      // Inspect the most recent 5 LinkedIn messages (newest first).
      const recent = uids.slice(-5).reverse();
      const sinceCutoff = query.since.getTime() - 5_000;

      for (const uid of recent) {
        const fetched = await imap.command(
          `UID FETCH ${uid} (BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE CONTENT-TRANSFER-ENCODING)] BODY.PEEK[TEXT])`,
          query.signal,
        );
        if (!fetched.ok) continue;

        const msg = parseImapFetchResponse(fetched.response);
        if (!isLinkedInSender(msg.from)) continue;
        if (msg.date) {
          const ts = Date.parse(msg.date);
          if (Number.isFinite(ts) && ts < sinceCutoff) continue;
        }

        const pin = extractLinkedInPin(`${msg.subject}\n${msg.bodyText}`);
        if (pin) return pin;
      }
      return null;
    } finally {
      await imap.close();
    }
  }
}
