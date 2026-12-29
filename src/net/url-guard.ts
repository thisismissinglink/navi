/**
 * Shared SSRF, hostname, URL, and control-character validation utilities.
 */

export const PROXY_SCHEMES = new Set(["http:", "https:", "socks4:", "socks4a:", "socks5:", "socks5h:"]);

const CONTROL_CHAR_RE = /[\r\n\0]/;
const HEADER_UNSAFE_RE = /[\x00-\x1f\x7f]/;
const HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*\.?$/i;

export function hasControlChars(value: string): boolean {
  return CONTROL_CHAR_RE.test(value);
}

export function hasHeaderUnsafeChars(value: string): boolean {
  return HEADER_UNSAFE_RE.test(value);
}

function parseIpv4(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function isPrivateIpv4(octets: [number, number, number, number]): boolean {
  const [a, b] = octets;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 (RFC 1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC 1918)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC 1918)
  if (a === 192 && b === 0 && octets[2] === 0) return true; // 192.0.0.0/24
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a >= 224) return true; // multicast / reserved
  return false;
}

function isPrivateIpv6(rawHost: string): boolean {
  const host = rawHost.replace(/^\[|\]$/g, "").toLowerCase();
  if (host === "::" || host === "::1") return true;
  // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
  if (host.startsWith("::ffff:")) {
    const rest = host.slice(7);
    const v4 = parseIpv4(rest);
    if (v4) return isPrivateIpv4(v4);
    const hexParts = rest.split(":");
    if (hexParts.length === 2) {
      const hi = Number.parseInt(hexParts[0]!, 16);
      const lo = Number.parseInt(hexParts[1]!, 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        return isPrivateIpv4([(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff]);
      }
    }
    return true;
  }
  const firstGroup = host.split(":")[0] ?? "";
  if (firstGroup === "") return false;
  const first = Number.parseInt(firstGroup, 16);
  if (!Number.isFinite(first)) return true;
  // fc00::/7 (ULA), fe80::/10 (link-local), ff00::/8 (multicast)
  if ((first & 0xfe00) === 0xfc00) return true;
  if ((first & 0xffc0) === 0xfe80) return true;
  if ((first & 0xff00) === 0xff00) return true;
  return false;
}

/**
 * Checks whether a hostname or IP literal resolves to a private, loopback,
 * link-local, or cloud-metadata address that must be blocked for SSRF safety.
 */
export function isPrivateOrLocalHost(rawHost: string): boolean {
  const host = rawHost.trim().toLowerCase().replace(/\.+$/, "");
  if (!host) return true;
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.google.internal" ||
    host === "metadata"
  ) {
    return true;
  }
  if (host.includes(":")) {
    return isPrivateIpv6(host);
  }
  // Reject integer / octal / hex IP obfuscations like 0x7f000001 or 2130706433
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
    return true;
  }
  const v4 = parseIpv4(host);
  if (v4) return isPrivateIpv4(v4);
  return false;
}

/**
 * Validates that a host string is a clean public hostname or public IP literal.
 */
export function isValidPublicHost(host: string): boolean {
  const trimmed = host.trim();
  if (!trimmed || trimmed.length > 255 || hasControlChars(trimmed)) return false;
  if (/[/?#@\\\s]/.test(trimmed)) return false;
  if (isPrivateOrLocalHost(trimmed)) return false;
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    return /^\[[0-9a-f:.]+\]$/i.test(trimmed);
  }
  if (parseIpv4(trimmed)) return true;
  return HOSTNAME_RE.test(trimmed);
}

export interface SafeUrlOptions {
  allowHttp?: boolean;
  allowCredentials?: boolean;
  allowPrivateHost?: boolean;
}

/**
 * Parses and validates an external URL against SSRF and protocol/credential rules.
 * Returns the normalized URL or null if invalid/unsafe.
 */
export function parseSafeUrl(raw: string, options: SafeUrlOptions = {}): URL | null {
  if (typeof raw !== "string" || raw.trim() === "" || hasControlChars(raw)) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return null;
  }
  const allowedProtocols = options.allowHttp ? new Set(["https:", "http:"]) : new Set(["https:"]);
  if (!allowedProtocols.has(parsed.protocol)) return null;
  if (!parsed.hostname) return null;
  if (!options.allowCredentials && (parsed.username !== "" || parsed.password !== "")) {
    return null;
  }
  if (!options.allowPrivateHost && isPrivateOrLocalHost(parsed.hostname)) {
    return null;
  }
  return parsed;
}

/**
 * Validates a proxy URL (http, https, socks4, socks4a, socks5, socks5h).
 * Blocks loopback/private/metadata targets by default.
 */
export function isValidProxyUrl(raw: string, allowPrivateHost = false): boolean {
  if (typeof raw !== "string" || raw.trim() === "" || hasControlChars(raw)) {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return false;
  }
  if (!PROXY_SCHEMES.has(parsed.protocol)) return false;
  if (!parsed.hostname) return false;
  if (!allowPrivateHost && isPrivateOrLocalHost(parsed.hostname)) return false;
  return true;
}
