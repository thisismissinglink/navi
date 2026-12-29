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

function parseIpv6(rawHost: string): number[] | null {
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith("[")) {
    if (!host.endsWith("]")) return null;
    host = host.slice(1, -1);
  } else if (host.includes("]")) {
    return null;
  }
  if (!host || host.includes("%")) return null;

  const parts = host.split("::");
  if (parts.length > 2) return null;

  const hasCompression = parts.length === 2;
  const leftStr = parts[0] ?? "";
  const rightStr = parts[1] ?? "";
  const leftGroups = leftStr === "" ? [] : leftStr.split(":");
  const rightGroups = !hasCompression || rightStr === "" ? [] : rightStr.split(":");

  if (leftGroups.some((group) => group === "") || rightGroups.some((group) => group === "")) {
    return null;
  }
  if (!hasCompression && leftGroups.length === 0) return null;

  let ipv4Tail: [number, number] | null = null;
  const tailGroup = hasCompression
    ? rightGroups[rightGroups.length - 1]
    : leftGroups[leftGroups.length - 1];
  if (tailGroup !== undefined && tailGroup.includes(".")) {
    const v4 = parseIpv4(tailGroup);
    if (!v4) return null;
    ipv4Tail = [((v4[0] << 8) | v4[1]) >>> 0, ((v4[2] << 8) | v4[3]) >>> 0];
    if (hasCompression) {
      rightGroups.pop();
    } else {
      leftGroups.pop();
    }
  }

  const parseHexGroup = (group: string): number | null => {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    return Number.parseInt(group, 16);
  };

  const leftNums: number[] = [];
  for (const group of leftGroups) {
    const parsed = parseHexGroup(group);
    if (parsed === null) return null;
    leftNums.push(parsed);
  }

  const rightNums: number[] = [];
  for (const group of rightGroups) {
    const parsed = parseHexGroup(group);
    if (parsed === null) return null;
    rightNums.push(parsed);
  }

  const explicitCount = leftNums.length + rightNums.length + (ipv4Tail ? 2 : 0);
  if (hasCompression) {
    if (explicitCount >= 8) return null;
    const zeros = new Array<number>(8 - explicitCount).fill(0);
    return [...leftNums, ...zeros, ...rightNums, ...(ipv4Tail ?? [])];
  }

  if (explicitCount !== 8) return null;
  return [...leftNums, ...(ipv4Tail ?? [])];
}

function isPrivateIpv6(rawHost: string): boolean {
  const groups = parseIpv6(rawHost);
  if (!groups) return true;
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];

  // ::/128 (unspecified), ::1/128 (loopback), and ::/96 (IPv4-compatible)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return true;
  }

  const tailV4: [number, number, number, number] = [
    (g6 >> 8) & 0xff,
    g6 & 0xff,
    (g7 >> 8) & 0xff,
    g7 & 0xff,
  ];

  // ::ffff:0:0/96 (IPv4-mapped)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return isPrivateIpv4(tailV4);
  }
  // 64:ff9b::/96 (NAT64)
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return isPrivateIpv4(tailV4);
  }
  // 100::/64 (discard)
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
  // 2001:db8::/32 (documentation)
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  // fc00::/7 (ULA)
  if ((g0 & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (link-local)
  if ((g0 & 0xffc0) === 0xfe80) return true;
  // ff00::/8 (multicast)
  if ((g0 & 0xff00) === 0xff00) return true;

  return false;
}

function canonicalizeHost(rawHost: string): string | null {
  const trimmed = rawHost.trim().toLowerCase().replace(/\.+$/, "");
  if (!trimmed || /[/?#@\\\s]/.test(trimmed)) return null;
  if (trimmed.startsWith("[")) {
    if (!/^\[[^\]]+\]$/.test(trimmed)) return null;
  } else if (trimmed.includes("]")) {
    return null;
  }
  const bracketed = !trimmed.startsWith("[") && trimmed.includes(":") ? `[${trimmed}]` : trimmed;
  try {
    const parsed = new URL(`http://${bracketed}`);
    if (parsed.username !== "" || parsed.password !== "" || parsed.port !== "") {
      return null;
    }
    const canonical = parsed.hostname.toLowerCase().replace(/\.+$/, "");
    return canonical === "" ? null : canonical;
  } catch {
    return null;
  }
}

/**
 * Checks whether a hostname or IP literal resolves to a private, loopback,
 * link-local, or cloud-metadata address that must be blocked for SSRF safety.
 */
export function isPrivateOrLocalHost(rawHost: string): boolean {
  const host = canonicalizeHost(rawHost);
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
  if (trimmed.startsWith("[")) {
    if (!/^\[[^\]]+\]$/.test(trimmed)) return false;
  } else if (trimmed.includes(":") || trimmed.includes("]")) {
    return false;
  }
  const canonical = canonicalizeHost(trimmed);
  if (!canonical) return false;
  if (isPrivateOrLocalHost(canonical)) return false;
  if (canonical.startsWith("[") && canonical.endsWith("]")) {
    return parseIpv6(canonical) !== null;
  }
  if (parseIpv4(canonical)) return true;
  return HOSTNAME_RE.test(canonical);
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
  const canonicalHost = canonicalizeHost(parsed.hostname);
  if (!canonicalHost) return false;
  if (!allowPrivateHost && isPrivateOrLocalHost(canonicalHost)) return false;
  return true;
}
