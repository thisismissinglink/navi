import { NaviError } from "./navi-error.js";

const KEY_BYTES = 32;
const IV_BYTES = 12;
const VERSION = "v1";

const encoder = new TextEncoder();

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value: string): Uint8Array {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function toBuffer(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(bytes.byteLength);
  out.set(bytes);
  return out;
}

function hexToBytes(value: string): Uint8Array {
  const out = new Uint8Array(value.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * Accepts a 32-byte key encoded as base64 or as 64 hex characters.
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
      bytes = base64ToBytes(value);
    } catch {
      throw new NaviError("invalid_key", "NAVI_CREDENTIAL_KEY is not valid base64", 500);
    }
  }
  if (bytes.length !== KEY_BYTES) {
    throw new NaviError(
      "invalid_key",
      `NAVI_CREDENTIAL_KEY must decode to ${KEY_BYTES} bytes`,
      500,
    );
  }
  return crypto.subtle.importKey("raw", toBuffer(bytes), { name: "AES-GCM" }, false, [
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
    throw new NaviError("invalid_ciphertext", "stored credential is malformed", 500);
  }
  if (iv.length !== IV_BYTES || ciphertext.length <= 16) {
    throw new NaviError("invalid_ciphertext", "stored credential is malformed", 500);
  }
  try {
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: toBuffer(iv), additionalData: encoder.encode(aad) },
      key,
      toBuffer(ciphertext),
    );
    return new TextDecoder().decode(plaintext);
  } catch {
    throw new NaviError("decrypt_failed", "stored credential could not be decrypted", 500);
  }
}
