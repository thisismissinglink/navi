import { LinkError } from "./errors.js";

export class NaviError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly status = 400,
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
      return new NaviError("account_restricted", error.message, 403);
    case "challenge_expired":
      return new NaviError("challenge_expired", error.message, 422);
    case "challenge_rejected":
      return new NaviError("challenge_rejected", error.message, 422);
    case "rate_limited":
      return new NaviError("rate_limited", "LinkedIn rate limited the request", 429);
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
  if (error instanceof Error && /timeout/i.test(error.message)) {
    return new NaviError("upstream_timeout", "upstream request timed out", 504);
  }
  return new NaviError("internal_error", "internal error", 500);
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
