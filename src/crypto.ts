import { NaviError } from "./navi-error.js";
import {
  base64OrUrlToBytes,
  base64ToBytes,
  bytesToBase64,
  toArrayBuffer,
} from "./util/bytes.js";

const KEY_BYTES = 32;
const IV_BYTES = 12;
const VERSION = "v1";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

function hexToBytes(value: string): Uint8Array {
  const out = new Uint8Array(value.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * Accepts a 32-byte key encoded as base64, base64url, or 64 hex characters.
 * The key is imported as non-extractable AES-GCM.
 */
export async function importCredentialKey(raw: string): Promise<CryptoKey> {
  const value = (raw ?? "").trim();
  if (value === "") throw new NaviError("invalid_key", "NAVI_CREDENTIAL_KEY is required", 500);

  let bytes: Uint8Array;
  if (/^[0-9a-fA-F]{64}$/.test(value)) {
    bytes = hexToBytes(value);
  } else {
    try {
      bytes = base64OrUrlToBytes(value);
    } catch {
      throw new NaviError(
        "invalid_key",
        "NAVI_CREDENTIAL_KEY is not valid base64 or base64url",
        500,
      );
    }
  }
  if (bytes.length !== KEY_BYTES) {
    throw new NaviError(
      "invalid_key",
      `NAVI_CREDENTIAL_KEY must decode to ${KEY_BYTES} bytes`,
      500,
    );
  }
  return crypto.subtle.importKey("raw", toArrayBuffer(bytes), { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export function accountAad(accountId: number | string): string {
  return `navi.account.v1:${accountId}`;
}

export function totpAad(accountId: number | string): string {
  return `navi.totp.v1:${accountId}`;
}

export function challengeAad(accountId: number | string): string {
  return `navi.challenge.v1:${accountId}`;
}

export function mailAad(accountId: number | string): string {
  return `navi.mail.v1:${accountId}`;
}

/** Returns `v1.<iv-b64>.<ciphertext+tag-b64>`. */
export async function encryptSecret(
  key: CryptoKey,
  plaintext: string,
  aad: string,
): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(aad) },
    key,
    encoder.encode(plaintext),
  );
  return `${VERSION}.${bytesToBase64(iv)}.${bytesToBase64(new Uint8Array(ciphertext))}`;
}

export async function decryptSecret(
  key: CryptoKey,
  blob: string,
  aad: string,
): Promise<string> {
  const parts = (blob ?? "").split(".");
  if (parts.length !== 3 || parts[0] !== VERSION) {
    throw new NaviError("invalid_ciphertext", "stored credential is malformed", 500);
  }
  let iv: Uint8Array;
  let ciphertext: Uint8Array;
  try {
    iv = base64ToBytes(parts[1] ?? "");
    ciphertext = base64ToBytes(parts[2] ?? "");
  } catch {
    throw new NaviError("invalid_ciphertext", "stored ciphertext is malformed", 500);
  }
  if (iv.length !== IV_BYTES || ciphertext.length < 16) {
    throw new NaviError("invalid_ciphertext", "stored credential is malformed", 500);
  }
  try {
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: encoder.encode(aad) },
      key,
      toArrayBuffer(ciphertext),
    );
    return decoder.decode(plaintext);
  } catch {
    throw new NaviError("decrypt_failed", "stored credential could not be decrypted", 500);
  }
}
