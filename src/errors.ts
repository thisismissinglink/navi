/**
 * Canonical error codes shared across LinkedIn operations, storage providers,
 * session pooling, provisioning, and the RESTful v1 API (RFC 9457 Problem Details).
 */
export type LinkErrorCode =
  | "invalid_request"
  | "invalid_json"
  | "invalid_params"
  | "invalid_parameter"
  | "invalid_vertical"
  | "invalid_session"
  | "invalid_signature"
  | "invalid_media_url"
  | "invalid_key"
  | "invalid_ciphertext"
  | "payload_too_large"
  | "media_too_large"
  | "media_fetch_failed"
  | "auth_required"
  | "unauthorized"
  | "login_failed"
  | "login_challenge"
  | "not_found"
  | "session_not_found"
  | "empty_sessions"
  | "unknown_operation"
  | "rate_limited"
  | "no_available_session"
  | "contract_violation"
  | "upstream_error"
  | "upstream_timeout"
  | "timeout"
  | "session_store_error"
  | "decrypt_failed"
  | "internal_error";

export interface ProblemDetails {
  type: string;
  title: string;
  status: number;
  code: string;
  detail: string;
  retryable: boolean;
  login_url?: string;
  retry_after?: number;
}

const STATUS_TITLES: Record<number, string> = {
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  405: "Method Not Allowed",
  409: "Conflict",
  413: "Payload Too Large",
  422: "Unprocessable Entity",
  429: "Too Many Requests",
  500: "Internal Server Error",
  502: "Bad Gateway",
  503: "Service Unavailable",
  504: "Gateway Timeout",
};

export function statusTitle(status: number): string {
  return STATUS_TITLES[status] ?? "Error";
}

export function defaultStatusForCode(code: string): number {
  switch (code) {
    case "invalid_request":
    case "invalid_json":
    case "invalid_params":
    case "invalid_parameter":
    case "invalid_vertical":
    case "invalid_session":
    case "invalid_media_url":
    case "empty_sessions":
      return 400;
    case "auth_required":
    case "unauthorized":
    case "login_failed":
      return 401;
    case "invalid_signature":
    case "login_challenge":
      return 403;
    case "not_found":
    case "account_not_found":
    case "session_not_found":
    case "unknown_operation":
      return 404;
    case "duplicate_account":
      return 409;
    case "payload_too_large":
    case "media_too_large":
      return 413;
    case "rate_limited":
      return 429;
    case "no_available_session":
      return 503;
    case "timeout":
    case "upstream_timeout":
      return 504;
    case "contract_violation":
    case "upstream_error":
    case "media_fetch_failed":
      return 502;
    default:
      return 500;
  }
}

export function isRetryableCode(code: string): boolean {
  return (
    code === "rate_limited" ||
    code === "no_available_session" ||
    code === "timeout" ||
    code === "upstream_timeout" ||
    code === "upstream_error" ||
    code === "media_fetch_failed"
  );
}

export interface LinkErrorOptions {
  status?: number;
  retryable?: boolean;
  loginUrl?: string;
  retryAfter?: number;
  cause?: unknown;
}

export class LinkError extends Error {
  readonly code: string;
  readonly status: number;
  readonly retryable: boolean;
  readonly loginUrl?: string;
  readonly retryAfter?: number;

  constructor(code: string, message: string, options: LinkErrorOptions = {}) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "LinkError";
    this.code = code;
    this.status = options.status ?? defaultStatusForCode(code);
    this.retryable = options.retryable ?? isRetryableCode(code);
    if (options.loginUrl !== undefined) this.loginUrl = options.loginUrl;
    if (options.retryAfter !== undefined) this.retryAfter = options.retryAfter;
  }

  toProblem(): ProblemDetails {
    const problem: ProblemDetails = {
      type: "about:blank",
      title: statusTitle(this.status),
      status: this.status,
      code: this.code,
      detail: this.message,
      retryable: this.retryable,
    };
    if (this.loginUrl) problem.login_url = this.loginUrl;
    if (this.retryAfter && this.retryAfter > 0) problem.retry_after = this.retryAfter;
    return problem;
  }
}

/**
 * Normalizes any thrown error into a safe public LinkError.
 * Never leaks raw internal errors or secrets.
 */
export function toLinkError(error: unknown): LinkError {
  if (error instanceof LinkError) {
    return error;
  }
  if (error instanceof Error) {
    // Support prefixed messages like "invalid_params: slug is required"
    const match = /^([a-z][a-z0-9_]*):\s*(.+)$/i.exec(error.message);
    if (match) {
      const code = (match[1] ?? "").toLowerCase();
      const detail = (match[2] ?? "").trim();
      return new LinkError(code, detail, { cause: error });
    }
    if (error.name === "AbortError" || error.name === "TimeoutError") {
      return new LinkError("upstream_timeout", "upstream request timed out", { cause: error });
    }
  }
  return new LinkError("internal_error", "internal server error", { status: 500, retryable: false });
}
