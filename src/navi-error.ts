import { LinkError } from "./errors.js";

export type NaviErrorCode =
  | "account_cooldown"
  | "account_disabled"
  | "account_not_found"
  | "account_restricted"
  | "account_store_error"
  | "challenge_expired"
  | "challenge_not_found"
  | "challenge_rejected"
  | "configuration_error"
  | "decrypt_failed"
  | "duplicate_account"
  | "empty_sessions"
  | "internal_error"
  | "invalid_ciphertext"
  | "invalid_credentials"
  | "invalid_json"
  | "invalid_key"
  | "invalid_mail_config"
  | "invalid_request"
  | "invalid_session"
  | "invalid_totp_secret"
  | "login_challenge"
  | "mail_not_configured"
  | "method_not_allowed"
  | "no_pending_challenge"
  | "not_found"
  | "payload_too_large"
  | "rate_limited"
  | "refresh_in_progress"
  | "session_invalid"
  | "session_no_payload"
  | "session_not_found"
  | "session_store_error"
  | "unauthorized"
  | "unsupported_media_type"
  | "upstream_error"
  | "upstream_timeout";

export interface ProblemDetails {
  type: string;
  title: string;
  status: number;
  code: string;
  detail: string;
  instance?: string;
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
  504: "Gateway Timeout",
};

const MAX_FORWARDED_MESSAGE_LEN = 240;

function sanitizeLinkMessage(message: string, fallback: string): string {
  const cleaned = message.replace(/[\x00-\x1f\x7f]+/g, " ").replace(/\s+/g, " ").trim();
  if (cleaned === "") return fallback;
  return cleaned.length > MAX_FORWARDED_MESSAGE_LEN
    ? cleaned.slice(0, MAX_FORWARDED_MESSAGE_LEN)
    : cleaned;
}

export class NaviError extends Error {
  constructor(
    public readonly code: NaviErrorCode | (string & {}),
    message: string,
    public readonly status = 400,
    public readonly retryAfter?: number,
  ) {
    super(message);
    this.name = "NaviError";
  }
}

function fromLinkError(error: LinkError): NaviError {
  switch (error.code) {
    case "login_failed":
      return new NaviError("invalid_credentials", "LinkedIn rejected the credentials", 422);
    case "login_challenge":
      return new NaviError(
        "login_challenge",
        "LinkedIn requires a verification challenge (checkpoint, CAPTCHA, or MFA)",
        422,
      );
    case "account_restricted":
      return new NaviError(
        "account_restricted",
        sanitizeLinkMessage(error.message, "LinkedIn restricted this account"),
        403,
      );
    case "challenge_expired":
      return new NaviError(
        "challenge_expired",
        sanitizeLinkMessage(error.message, "the sign-in challenge expired"),
        422,
      );
    case "challenge_rejected":
      return new NaviError(
        "challenge_rejected",
        sanitizeLinkMessage(error.message, "LinkedIn rejected the verification code"),
        422,
      );
    case "rate_limited":
      return new NaviError(
        "rate_limited",
        "LinkedIn rate limited the request",
        429,
        error.retryAfter,
      );
    case "upstream_timeout":
    case "timeout":
      return new NaviError("upstream_timeout", "LinkedIn request timed out", 504);
    case "auth_required":
      return new NaviError("session_invalid", "LinkedIn rejected the refreshed session", 502);
    case "invalid_params":
    case "invalid_request":
      return new NaviError("invalid_request", "invalid request", 400);
    case "upstream_error":
    case "contract_violation":
      return new NaviError("upstream_error", "LinkedIn request failed", 502);
    default:
      return new NaviError("upstream_error", "LinkedIn request failed", 502);
  }
}

export function toNaviError(error: unknown): NaviError {
  if (error instanceof NaviError) return error;
  if (error instanceof LinkError) return fromLinkError(error);
  if (error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError")) {
    return new NaviError("upstream_timeout", "upstream request timed out", 504);
  }
  return new NaviError("internal_error", "internal error", 500);
}

/** RFC 9457 Problem Details safe to return to an API caller. Never includes cookies or passwords. */
export function toProblemDetails(error: unknown, instance?: string): ProblemDetails {
  const navi = toNaviError(error);
  const problem: ProblemDetails = {
    type: `urn:navi:error:${navi.code}`,
    title: STATUS_TITLES[navi.status] ?? "Error",
    status: navi.status,
    code: navi.code,
    detail: navi.message,
  };
  if (instance) problem.instance = instance;
  if (navi.retryAfter !== undefined && Number.isFinite(navi.retryAfter) && navi.retryAfter > 0) {
    problem.retry_after = Math.ceil(navi.retryAfter);
  }
  return problem;
}

/** Errors safe to return to an API caller. Never includes cookies or passwords. */
export function toPublicError(error: unknown): { code: string; message: string; status: number } {
  const navi = toNaviError(error);
  return { code: navi.code, message: navi.message, status: navi.status };
}

/** A short, non-secret description used for accounts.last_error. */
export function toStoredError(error: unknown): string {
  const navi = toNaviError(error);
  return `${navi.code}: ${navi.message}`.slice(0, 300);
}
