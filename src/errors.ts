/**
 * Canonical error codes shared across site transport, authentication,
 * and upstream normalization.
 */
export type LinkErrorCode =
  | "invalid_request"
  | "invalid_params"
  | "invalid_session"
  | "auth_required"
  | "login_failed"
  | "login_challenge"
  | "account_restricted"
  | "challenge_expired"
  | "challenge_rejected"
  | "not_found"
  | "rate_limited"
  | "contract_violation"
  | "upstream_error"
  | "upstream_timeout"
  | "timeout"
  | "internal_error";

const KNOWN_LINK_ERROR_CODES: ReadonlySet<string> = new Set<LinkErrorCode>([
  "invalid_request",
  "invalid_params",
  "invalid_session",
  "auth_required",
  "login_failed",
  "login_challenge",
  "account_restricted",
  "challenge_expired",
  "challenge_rejected",
  "not_found",
  "rate_limited",
  "contract_violation",
  "upstream_error",
  "upstream_timeout",
  "timeout",
  "internal_error",
]);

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
  413: "Content Too Large",
  415: "Unsupported Media Type",
  422: "Unprocessable Content",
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
    case "invalid_params":
    case "invalid_session":
      return 400;
    case "auth_required":
    case "login_failed":
      return 401;
    case "login_challenge":
    case "account_restricted":
      return 403;
    case "not_found":
      return 404;
    case "challenge_expired":
    case "challenge_rejected":
      return 422;
    case "rate_limited":
      return 429;
    case "timeout":
    case "upstream_timeout":
      return 504;
    case "contract_violation":
    case "upstream_error":
      return 502;
    default:
      return 500;
  }
}

export function isRetryableCode(code: string): boolean {
  return (
    code === "rate_limited" ||
    code === "timeout" ||
    code === "upstream_timeout" ||
    code === "upstream_error"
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
 * Never matches arbitrary internal prefixes (e.g. D1_ERROR, SQLITE_CONSTRAINT).
 */
export function toLinkError(error: unknown): LinkError {
  if (error instanceof LinkError) {
    return error;
  }
  if (error instanceof Error) {
    if (error.name === "AbortError" || error.name === "TimeoutError") {
      return new LinkError("upstream_timeout", "upstream request timed out", { cause: error });
    }
    const match = /^([a-z][a-z0-9_]*):\s*(.+)$/i.exec(error.message);
    if (match) {
      const code = (match[1] ?? "").toLowerCase();
      const detail = (match[2] ?? "").trim();
      if (KNOWN_LINK_ERROR_CODES.has(code) && detail !== "") {
        return new LinkError(code, detail, { cause: error });
      }
    }
  }
  return new LinkError("upstream_error", "internal error", {
    status: 502,
    retryable: false,
  });
}
