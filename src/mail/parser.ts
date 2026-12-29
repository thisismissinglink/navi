const NAMED_ENTITIES: Readonly<Record<string, string>> = {
  nbsp: " ",
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  oacute: "ó",
  iacute: "í",
  eacute: "é",
  aacute: "á",
  uacute: "ú",
  thinsp: " ",
  zwnj: "",
};

const NAMED_ENTITY_RE = /&([a-z]+);/gi;
const DEC_ENTITY_RE = /&#(\d+);/g;
const HEX_ENTITY_RE = /&#x([0-9a-f]+);/gi;

const PIN_KEYWORDS = [
  "verification\\s+code",
  "security\\s+code",
  "confirmation\\s+code",
  "login\\s+code",
  "one[-\\s]?time\\s+(?:passcode|code|pin)",
  "6-digit\\s+code",
  "enter\\s+this\\s+code",
  "pin(?:\\s+code)?",
  // Spanish
  "c[oó]digo(?:\\s+de\\s+(?:verificaci[oó]n|seguridad|confirmaci[oó]n))?",
  "ingresa\\s+este\\s+c[oó]digo",
  "introduce\\s+este\\s+c[oó]digo",
  // French
  "code\\s+de\\s+(?:v[eé]rification|s[eé]curit[eé]|confirmation)",
  "saisissez\\s+ce\\s+code",
  "entrez\\s+ce\\s+code",
  // German
  "(?:best[aä]tigungs|verifizierungs|sicherheits)code",
  "geben\\s+sie\\s+diesen\\s+code\\s+ein",
  // Portuguese
  "c[oó]digo\\s+de\\s+(?:verifica[çc][aã]o|seguran[çc]a|confirma[çc][aã]o)",
  "insira\\s+este\\s+c[oó]digo",
  "digite\\s+este\\s+c[oó]digo",
  // Italian
  "codice\\s+di\\s+(?:verifica|sicurezza|conferma)",
  "inserisci\\s+questo\\s+codice",
  // Dutch
  "(?:verificatie|beveiligings|bevestigings)code",
  "voer\\s+deze\\s+code\\s+in",
].join("|");

const PIN_CONTEXT_AFTER_RE = new RegExp(
  `\\b(?:${PIN_KEYWORDS})\\b(?:(?!\\b\\d{6}\\b)[\\s\\S]){0,80}?\\b(\\d{6})\\b`,
  "i",
);

const PIN_CONTEXT_BEFORE_RE = new RegExp(
  `\\b(\\d{6})\\b(?:(?!\\b\\d{6}\\b)[\\s\\S]){0,60}?\\b(?:${PIN_KEYWORDS})\\b`,
  "i",
);

const STANDALONE_PIN_RE =
  /(?:^|[\s>:\-"'(\[*;])(\d{6})(?:$|[\s<.,!?\-"')\]*;])/m;

const LINKEDIN_DOMAIN_RE = /(^|\.)linkedin\.com$/i;
const DOMAIN_LABEL_RE = /^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/i;

function decodeHtmlEntities(input: string): string {
  const withNamed = input.replace(NAMED_ENTITY_RE, (full, name: string) => {
    const key = name.toLowerCase();
    const mapped = NAMED_ENTITIES[key];
    if (mapped === undefined) return full;
    // Preserve uppercase for accented vowels when the entity starts uppercase.
    if (name[0] && name[0] === name[0].toUpperCase() && /^[aeiou]acute$/.test(key)) {
      return mapped.toUpperCase();
    }
    return mapped;
  });

  const withDec = withNamed.replace(DEC_ENTITY_RE, (full, digits: string) => {
    const code = Number.parseInt(digits, 10);
    return decodeCodePoint(code) ?? full;
  });

  return withDec.replace(HEX_ENTITY_RE, (full, hex: string) => {
    const code = Number.parseInt(hex, 16);
    return decodeCodePoint(code) ?? full;
  });
}

function decodeCodePoint(code: number): string | null {
  if (!Number.isInteger(code) || code < 0 || code > 0x10ffff) return null;
  if (code === 160 || code === 8201) return " ";
  if (code === 8204) return "";
  if (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) return "";
  if (code >= 0xd800 && code <= 0xdfff) return null;
  return String.fromCodePoint(code);
}

/**
 * Verifies that an email `From` header resolves to an authentic `@linkedin.com`
 * or subdomain sender address, rejecting display-name spoofing.
 */
export function isLinkedInSender(fromHeader: string): boolean {
  if (typeof fromHeader !== "string" || /[\r\n\0]/.test(fromHeader)) {
    return false;
  }
  const trimmed = fromHeader.trim();
  if (!trimmed) return false;

  // Strip RFC 5322 quoted display-name strings and parenthesized comments first
  // so spoofed addresses inside display names cannot match.
  const stripped = trimmed
    .replace(/"(?:\\[\s\S]|[^"\\])*"/g, " ")
    .replace(/\([^()]*\)/g, " ");

  const angleMatches: string[] = [];
  const angleRe = /<([^<>]+)>/g;
  let match: RegExpExecArray | null;
  while ((match = angleRe.exec(stripped)) !== null) {
    if (match[1]) angleMatches.push(match[1].trim());
  }

  const candidates =
    angleMatches.length > 0
      ? angleMatches
      : stripped
          .split(/[\s,;]+/)
          .map((t) => t.trim())
          .filter((t) => t.includes("@"));

  if (candidates.length === 0) return false;

  for (const addr of candidates) {
    const atIndex = addr.lastIndexOf("@");
    if (atIndex <= 0 || atIndex === addr.length - 1) return false;
    const local = addr.slice(0, atIndex);
    const domain = addr.slice(atIndex + 1);
    if (/[\s<>@"'(),;:\\]/.test(local)) return false;
    if (!DOMAIN_LABEL_RE.test(domain) || !LINKEDIN_DOMAIN_RE.test(domain)) {
      return false;
    }
  }
  return true;
}

/** Decodes a MIME quoted-printable payload (including soft line breaks and UTF-8 bytes). */
export function decodeQuotedPrintable(input: string): string {
  if (!input) return "";
  const normalized = input.replace(/=(?:\r\n|\n)/g, "");
  const decoder = new TextDecoder();
  const out: string[] = [];
  let bytes: number[] = [];

  const flushBytes = () => {
    if (bytes.length > 0) {
      out.push(decoder.decode(new Uint8Array(bytes)));
      bytes = [];
    }
  };

  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i]!;
    if (ch === "=" && i + 2 < normalized.length) {
      const hex = normalized.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        bytes.push(Number.parseInt(hex, 16));
        i += 2;
        continue;
      }
    }
    const code = ch.charCodeAt(0);
    if (code < 0x80) {
      bytes.push(code);
    } else {
      flushBytes();
      out.push(ch);
    }
  }
  flushBytes();
  return out.join("");
}

/** Decodes a MIME body according to its Content-Transfer-Encoding header. */
export function decodeMimeBody(raw: string, encoding?: string): string {
  if (!raw) return "";
  const enc = encoding?.trim().toLowerCase();
  if (enc === "quoted-printable") {
    return decodeQuotedPrintable(raw);
  }
  if (enc === "base64") {
    try {
      const compact = raw.replace(/\s+/g, "");
      const padded = compact + "=".repeat((4 - (compact.length % 4)) % 4);
      const binary = atob(padded);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
      }
      return new TextDecoder().decode(bytes);
    } catch {
      return raw;
    }
  }
  return raw;
}

/** Extracts a 6-digit LinkedIn verification PIN from email subject/body text. */
export function extractLinkedInPin(text: string): string | null {
  const withoutHiddenBlocks = (text ?? "")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<[^>]+>/g, " ");

  const cleaned = decodeHtmlEntities(withoutHiddenBlocks)
    .replace(/\u200c/g, "")
    .replace(/[\u00a0\u2009]/g, " ");

  const afterMatch = PIN_CONTEXT_AFTER_RE.exec(cleaned);
  const beforeMatch = PIN_CONTEXT_BEFORE_RE.exec(cleaned);

  if (afterMatch?.[1] && beforeMatch?.[1]) {
    return afterMatch.index <= beforeMatch.index ? afterMatch[1] : beforeMatch[1];
  }
  if (afterMatch?.[1]) return afterMatch[1];
  if (beforeMatch?.[1]) return beforeMatch[1];

  const standalone = STANDALONE_PIN_RE.exec(cleaned);
  return standalone?.[1] ?? null;
}

export function decodeBase64Url(value: string): string {
  try {
    const padded =
      value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  } catch {
    return "";
  }
}
