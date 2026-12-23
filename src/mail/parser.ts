const PIN_CONTEXT_RE =
  /(?:verification\s+code|security\s+code|pin|c[oó]digo(?:\s+de\s+verificaci[oó]n)?|enter\s+this\s+code|ingresa\s+este\s+c[oó]digo)[^0-9]{0,60}\b(\d{6})\b/i;
const STANDALONE_PIN_RE = /(?:^|[\s>:\-])(\d{6})(?:$|[\s<.,!?\-])/m;

/** Extracts a 6-digit LinkedIn verification PIN from email subject/body text. */
export function extractLinkedInPin(text: string): string | null {
  const cleaned = (text ?? "").replace(/<[^>]+>/g, " ").replace(/&nbsp;/gi, " ");
  const contextual = PIN_CONTEXT_RE.exec(cleaned);
  if (contextual?.[1]) return contextual[1];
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
