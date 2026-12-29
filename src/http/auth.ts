const TEXT_ENCODER = new TextEncoder();
const BEARER_SCHEME_RE = /^bearer\s+(.+)$/i;

async function sha256(value: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(value)));
}

function constantTimeBytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) {
    diff |= (left[i] ?? 0) ^ (right[i] ?? 0);
  }
  return diff === 0;
}

export type BearerAuthenticator = (request: Request) => Promise<boolean>;

/**
 * Builds a constant-time Bearer token verifier for an admin token.
 * Precomputes the expected SHA-256 digest once per app instance.
 */
export function createBearerAuthenticator(adminToken: string): BearerAuthenticator {
  const normalizedToken = adminToken.trim();
  if (normalizedToken === "") {
    return async () => false;
  }

  const expectedDigestPromise = sha256(normalizedToken);

  return async (request: Request): Promise<boolean> => {
    const header = request.headers.get("authorization");
    if (!header) return false;
    const match = BEARER_SCHEME_RE.exec(header);
    const presented = match?.[1]?.trim();
    if (!presented) return false;

    const [expected, actual] = await Promise.all([expectedDigestPromise, sha256(presented)]);
    return constantTimeBytesEqual(expected, actual);
  };
}
