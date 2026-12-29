import { NaviError } from "./navi-error.js";
import { toArrayBuffer } from "./util/bytes.js";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const PERIOD_SECONDS = 30;
const DIGITS = 6;

/**
 * Accepts a raw base32 secret or an otpauth:// URI and returns a canonical
 * uppercase base32 string. Used for the encrypted per-account TOTP secret.
 */
export function normalizeTotpSecret(raw: string): string {
  let value = (raw ?? "").trim();
  if (/^otpauth:\/\//i.test(value)) {
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      throw new NaviError("invalid_totp_secret", "totp_secret is not a valid otpauth URI", 400);
    }
    if (url.host.toLowerCase() !== "totp") {
      throw new NaviError("invalid_totp_secret", "only otpauth://totp URIs are supported", 400);
    }
    const algorithm = url.searchParams.get("algorithm");
    if (algorithm !== null) {
      const normalizedAlgorithm = algorithm.trim().toUpperCase();
      if (normalizedAlgorithm !== "SHA1" && normalizedAlgorithm !== "SHA-1") {
        throw new NaviError(
          "invalid_totp_secret",
          "unsupported TOTP algorithm; only SHA1 is supported",
          400,
        );
      }
    }
    const digits = url.searchParams.get("digits");
    if (digits !== null && digits.trim() !== String(DIGITS)) {
      throw new NaviError(
        "invalid_totp_secret",
        "unsupported TOTP digits; only 6 digits are supported",
        400,
      );
    }
    const period = url.searchParams.get("period");
    if (period !== null && period.trim() !== String(PERIOD_SECONDS)) {
      throw new NaviError(
        "invalid_totp_secret",
        "unsupported TOTP period; only 30s period is supported",
        400,
      );
    }
    value = url.searchParams.get("secret") ?? "";
  }
  value = value
    .replace(/[\s-]+/g, "")
    .replace(/=+$/g, "")
    .toUpperCase();
  if (value.length < 16 || value.length > 256 || /[^A-Z2-7]/.test(value)) {
    throw new NaviError(
      "invalid_totp_secret",
      "totp_secret must be a base32 secret (16+ characters) or otpauth URI",
      400,
    );
  }
  decodeBase32(value);
  return value;
}

function decodeBase32(secret: string): Uint8Array {
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const char of secret) {
    const value = BASE32_ALPHABET.indexOf(char);
    if (value < 0) {
      throw new NaviError("invalid_totp_secret", "totp_secret contains invalid base32 characters", 400);
    }
    buffer = (buffer << 5) | value;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >>> bits) & 0xff);
    }
  }
  if (bits > 0 && (buffer & ((1 << bits) - 1)) !== 0) {
    throw new NaviError(
      "invalid_totp_secret",
      "totp_secret contains non-zero trailing base32 bits",
      400,
    );
  }
  if (bytes.length < 10) {
    throw new NaviError("invalid_totp_secret", "totp_secret is too short", 400);
  }
  return Uint8Array.from(bytes);
}

/** RFC 6238 TOTP (HMAC-SHA1, 30s period, 6 digits), implemented with WebCrypto. */
export async function generateTotp(
  secret: string,
  timeMs: number = Date.now(),
): Promise<string> {
  const normalized = normalizeTotpSecret(secret);
  const keyBytes = decodeBase32(normalized);
  const key = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(keyBytes),
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"],
  );
  const counter = Math.floor(timeMs / 1000 / PERIOD_SECONDS);
  const counterBytes = new Uint8Array(8);
  const view = new DataView(counterBytes.buffer);
  view.setUint32(0, Math.floor(counter / 0x100000000), false);
  view.setUint32(4, counter >>> 0, false);
  const signature = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, toArrayBuffer(counterBytes)),
  );
  const offset = (signature[signature.length - 1] ?? 0) & 0x0f;
  const binary =
    ((signature[offset] ?? 0) & 0x7f) * 0x1000000 +
    ((signature[offset + 1] ?? 0) << 16) +
    ((signature[offset + 2] ?? 0) << 8) +
    (signature[offset + 3] ?? 0);
  return String(binary % 10 ** DIGITS).padStart(DIGITS, "0");
}

export function totpSecondsRemaining(timeMs: number = Date.now()): number {
  const elapsed = (timeMs / 1000) % PERIOD_SECONDS;
  return PERIOD_SECONDS - elapsed;
}
