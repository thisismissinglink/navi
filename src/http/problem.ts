import { NaviError, toProblemDetails } from "../navi-error.js";

export const MAX_BODY_BYTES = 64 * 1024;

const TEXT_DECODER = new TextDecoder();

export interface ReadJsonOptions {
  maxBytes?: number;
}

export function baseHeaders(extra?: Record<string, string>): Headers {
  const headers = new Headers({
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
  });
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      headers.set(k, v);
    }
  }
  return headers;
}

export function json(
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = baseHeaders(extraHeaders);
  headers.set("content-type", "application/json; charset=utf-8");
  return new Response(JSON.stringify(body), { status, headers });
}

export function noContent(extraHeaders?: Record<string, string>): Response {
  return new Response(null, { status: 204, headers: baseHeaders(extraHeaders) });
}

export function withoutBody(response: Response): Response {
  return new Response(null, { status: response.status, headers: response.headers });
}

export function problemResponse(
  error: unknown,
  instance?: string,
  extraHeaders?: Record<string, string>,
): Response {
  const problem = toProblemDetails(error, instance);
  const headers = baseHeaders(extraHeaders);
  headers.set("content-type", "application/problem+json; charset=utf-8");
  if (problem.retry_after !== undefined) {
    headers.set("retry-after", String(problem.retry_after));
  }
  if (problem.status === 401 && !headers.has("www-authenticate")) {
    headers.set("www-authenticate", 'Bearer realm="navi"');
  }
  return new Response(JSON.stringify(problem), { status: problem.status, headers });
}

export function allowHeader(methods: readonly string[]): string {
  return methods.join(", ");
}

export function optionsResponse(methods: readonly string[]): Response {
  return noContent({ allow: allowHeader(methods) });
}

export function methodNotAllowed(methods: readonly string[], instance: string): Response {
  return problemResponse(
    new NaviError(
      "method_not_allowed",
      `method not allowed; supported methods: ${allowHeader(methods)}`,
      405,
    ),
    instance,
    { allow: allowHeader(methods) },
  );
}

export function isJsonMediaType(headerValue: string): boolean {
  const mime = (headerValue.split(";")[0] ?? "").trim().toLowerCase();
  return mime === "application/json" || (mime.startsWith("application/") && mime.endsWith("+json"));
}

/**
 * Reads and parses a bounded JSON object request body.
 * Enforces UTF-8 byte limits, strict Content-Length validation, and strict JSON Content-Type.
 */
export async function readJson(
  request: Request,
  options: ReadJsonOptions = {},
): Promise<Record<string, unknown>> {
  const maxBytes = options.maxBytes ?? MAX_BODY_BYTES;

  const contentType = request.headers.get("content-type");
  if (contentType !== null && !isJsonMediaType(contentType)) {
    throw new NaviError("unsupported_media_type", "Content-Type must be application/json", 415);
  }

  const rawContentLength = request.headers.get("content-length");
  if (rawContentLength !== null) {
    const trimmedLength = rawContentLength.trim();
    if (trimmedLength === "" || !/^\d+$/.test(trimmedLength)) {
      throw new NaviError("invalid_request", "Content-Length header is invalid", 400);
    }
    const declared = Number(trimmedLength);
    if (!Number.isFinite(declared) || declared < 0) {
      throw new NaviError("invalid_request", "Content-Length header is invalid", 400);
    }
    if (declared > maxBytes) {
      throw new NaviError("payload_too_large", "request body is too large", 413);
    }
  }

  let text = "";
  if (request.body !== null) {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new NaviError("payload_too_large", "request body is too large", 413);
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }

    if (totalBytes > 0) {
      const buffer = new Uint8Array(totalBytes);
      let offset = 0;
      for (const chunk of chunks) {
        buffer.set(chunk, offset);
        offset += chunk.byteLength;
      }
      text = TEXT_DECODER.decode(buffer);
    }
  }
  if (text.trim() === "") {
    return {};
  }

  if (contentType === null) {
    throw new NaviError("unsupported_media_type", "Content-Type must be application/json", 415);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new NaviError("invalid_json", "request body must be valid JSON", 400);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new NaviError("invalid_json", "request body must be a JSON object", 400);
  }
  return parsed as Record<string, unknown>;
}
