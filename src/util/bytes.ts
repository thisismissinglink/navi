/**
 * Shared binary & Base64 encoding helpers for Web Standard runtimes.
 */

const BASE64_CHUNK_SIZE = 0x8000;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const STRICT_BASE64URL_RE = /^[A-Za-z0-9_-]+={0,2}$/;

/**
 * Returns an exact ArrayBuffer slice for a Uint8Array view (safe for WebCrypto).
 */
export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  if (bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength && bytes.buffer instanceof ArrayBuffer) {
    return bytes.buffer;
  }
  const out = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(out).set(bytes);
  return out;
}

/**
 * Encodes bytes to standard Base64 without O(N^2) string concatenation.
 */
export function bytesToBase64(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";
  const chunks: string[] = [];
  for (let i = 0; i < bytes.length; i += BASE64_CHUNK_SIZE) {
    const slice = bytes.subarray(i, Math.min(i + BASE64_CHUNK_SIZE, bytes.length));
    chunks.push(String.fromCharCode(...slice));
  }
  return btoa(chunks.join(""));
}

/**
 * Strictly decodes standard Base64 (rejects whitespace and malformed padding).
 */
export function base64ToBytes(value: string): Uint8Array {
  if (value === "") return new Uint8Array(0);
  if (!STRICT_BASE64_RE.test(value)) {
    throw new Error("invalid base64 encoding");
  }
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Decodes standard Base64 or Base64URL (with optional padding).
 */
export function base64OrUrlToBytes(value: string): Uint8Array {
  const trimmed = value.trim();
  if (trimmed === "") return new Uint8Array(0);
  if (STRICT_BASE64_RE.test(trimmed)) {
    return base64ToBytes(trimmed);
  }
  if (!STRICT_BASE64URL_RE.test(trimmed)) {
    throw new Error("invalid base64/base64url encoding");
  }
  if (trimmed.includes("=")) {
    if (trimmed.length % 4 !== 0 || !/^[A-Za-z0-9_-]+={1,2}$/.test(trimmed)) {
      throw new Error("invalid base64url padding");
    }
  }
  const normalized = trimmed.replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4;
  if (pad === 1) throw new Error("invalid base64url length");
  const padded = pad === 0 ? normalized : normalized + "=".repeat(4 - pad);
  return base64ToBytes(padded);
}
