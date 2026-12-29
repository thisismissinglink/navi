import type { ChallengeState, ChallengeType } from "../contracts.js";
import { decodeHTML } from "./common.js";
import type { CookieJar } from "./cookies.js";

export const CHALLENGE_TTL_MS = 5 * 60 * 1000;

const CODE_FIELD_NAME_RE = /^(pin|code|otp|verificationCode|verification_code)$/i;
const STRONG_CAPTCHA_RE =
  /\b(?:captcha|recaptcha|arkose|funcaptcha)\b|verify you(?:'| a)?re human|complete the security check/i;

export function visibleText(html: string): string {
  return decodeHTML(
    html
      .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
      .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
      .replace(/<[^>]+>/g, " ")
      .replace(/\s+/g, " "),
  ).trim();
}

export function attr(tag: string, name: string): string {
  const re = new RegExp(
    `(?:^|[\\s"'/])${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]*?)(?=\\s|\\/>|>|$))`,
    "i",
  );
  const m = re.exec(tag);
  return m?.[1] ?? m?.[2] ?? m?.[3] ?? "";
}

export function resolveUrl(base: string, value: string): string {
  try {
    return new URL(value, base).toString();
  } catch {
    return value;
  }
}

export function safePath(value: string): string {
  try {
    return new URL(value).pathname;
  } catch {
    return value;
  }
}

export function parseLoginForm(
  html: string,
  pageUrl: string,
): { actionUrl: string; fields: Record<string, string> } | null {
  const forms = [...html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)];
  let selected: { attrs: string; inner: string } | null = null;
  for (const match of forms) {
    const attrs = match[1] ?? "";
    const inner = match[2] ?? "";
    if (/login-submit/i.test(attrs) || /session_password/i.test(inner)) {
      selected = { attrs, inner };
      break;
    }
  }
  if (!selected) return null;
  const action = attr(selected.attrs, "action") || "/checkpoint/lg/login-submit";
  const fields: Record<string, string> = {};
  for (const inputMatch of selected.inner.matchAll(/<input\b[^>]*>/gi)) {
    const tag = inputMatch[0] ?? "";
    const name = attr(tag, "name");
    if (name === "") continue;
    const type = (attr(tag, "type") || "text").toLowerCase();
    if (["submit", "button", "reset", "file"].includes(type)) continue;
    const value = attr(tag, "value");
    fields[name] = decodeHTML(value);
  }
  return { actionUrl: resolveUrl(pageUrl, decodeHTML(action)), fields };
}

export function parseChallengeForm(
  body: string,
  url: string,
  jar: CookieJar,
  now: Date,
): ChallengeState | null {
  const forms = [...body.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)];
  let selected: { attrs: string; inner: string } | null = null;
  for (const match of forms) {
    const attrs = match[1] ?? "";
    const inner = match[2] ?? "";
    if (
      /challenge\/verify/i.test(attrs) ||
      /name=["'](?:challengeId|challengeType)["']/i.test(inner)
    ) {
      selected = { attrs, inner };
      break;
    }
  }
  if (
    !selected &&
    (/name=["']challengeId["']/i.test(body) || /\/checkpoint\/challenge\//i.test(url))
  ) {
    selected = { attrs: "", inner: body };
  }
  if (!selected) return null;

  const fields: Record<string, string> = {};
  let codeField = "";
  let matchedNamedCode = false;
  for (const inputMatch of selected.inner.matchAll(/<input\b[^>]*>/gi)) {
    const tag = inputMatch[0] ?? "";
    const name = attr(tag, "name");
    if (name === "") continue;
    const type = (attr(tag, "type") || "text").toLowerCase();
    const value = attr(tag, "value");
    if (type === "hidden") {
      fields[name] = decodeHTML(value);
    } else if (["text", "tel", "number", "password"].includes(type)) {
      if (CODE_FIELD_NAME_RE.test(name)) {
        if (!matchedNamedCode) {
          codeField = name;
          matchedNamedCode = true;
        }
      } else if (codeField === "") {
        codeField = name;
      }
    }
  }
  if (codeField === "") codeField = "pin";

  const rawType = fields.challengeType ?? "";
  const text = visibleText(selected.inner);
  const kind = classifyChallenge(rawType, text, body);
  const actionRaw = attr(selected.attrs, "action") || "/checkpoint/challenge/verify";
  const actionUrl = resolveUrl(url, decodeHTML(actionRaw));
  const createdAt = now.toISOString();
  const expiresAt = new Date(now.getTime() + CHALLENGE_TTL_MS).toISOString();
  return {
    version: 1,
    kind,
    ...(rawType && rawType.length <= 128 ? { rawType } : {}),
    pageUrl: url,
    actionUrl,
    method: "POST",
    fields,
    cookies: jar.toRecord(),
    codeField,
    createdAt,
    expiresAt,
  };
}

export function classifyChallenge(rawType: string, text: string, body: string): ChallengeType {
  const raw = rawType.trim().toLowerCase();
  if (/^(email|mail)$/.test(raw)) return "email";
  if (/^(sms|phone|text)$/.test(raw)) return "sms";
  if (/^(2fa|totp|authenticator|app_2fa|mfa)$/.test(raw)) return "2fa";
  if (/^(in_app|in-app|app|app_approval|approval)$/.test(raw)) return "in_app";
  if (/^(captcha|recaptcha)$/.test(raw)) return "captcha";

  const lower = text.toLowerCase();
  if (STRONG_CAPTCHA_RE.test(lower)) {
    if (!/enter the code|verification code|authenticator|6[- ]digit|approve.*sign[- ]in|challengeId/i.test(body)) {
      return "captcha";
    }
  }
  if (/authenticator|authentication app|two-factor|two-step|two step|6-digit|6 digit/.test(lower)) {
    return "2fa";
  }
  if (/linkedin (?:mobile )?app|approve|approval|sign in on your phone|tap.*(?:approve|yes)/.test(lower)) {
    return "in_app";
  }
  if (/text message|sms|mobile number|phone number|sent.*phone/.test(lower)) {
    return "sms";
  }
  if (/email|inbox|mail/.test(lower)) {
    return "email";
  }
  return "unknown";
}

export function isCaptchaPage(text: string, body: string): boolean {
  return (
    STRONG_CAPTCHA_RE.test(text) &&
    !/challengeId|challengeType|session_password/i.test(body)
  );
}

export function buildCaptchaState(
  url: string,
  jar: CookieJar,
  now: Date,
): ChallengeState {
  return {
    version: 1,
    kind: "captcha",
    pageUrl: url,
    actionUrl: resolveUrl(url, "/checkpoint/challenge/verify"),
    method: "POST",
    fields: {},
    cookies: jar.toRecord(),
    codeField: "",
    createdAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + CHALLENGE_TTL_MS).toISOString(),
  };
}

export function challengeMessage(kind: ChallengeType): string {
  switch (kind) {
    case "2fa":
      return "LinkedIn requires a 2FA code from the authenticator app";
    case "email":
      return "LinkedIn sent a verification code by email; submit it to /accounts/{id}/challenge";
    case "sms":
      return "LinkedIn sent a verification code by SMS; submit it to /accounts/{id}/challenge";
    case "in_app":
      return "Approve the sign-in in the LinkedIn mobile app, then poll /accounts/{id}/challenge";
    case "captcha":
      return "LinkedIn requires a CAPTCHA; complete verification in a browser or trusted network";
    default:
      return "LinkedIn requires a verification code; submit it to /accounts/{id}/challenge";
  }
}

export function detectVerifyError(text: string): "rejected" | "expired" | null {
  const lower = text.toLowerCase();
  const withoutConditionalHelp = lower.replace(
    /\bif\s+(?:this|the|your)\s+(?:verification\s+)?(?:code|pin|link)\s+(?:has\s+|is\s+)?expired\b/g,
    "",
  );
  if (
    /(?:(?:this|the|your)\s+)?(?:verification\s+code|code|pin|challenge|session|request)\s+(?:has\s+|is\s+)?(?:expired|timed out|no longer valid)\b/.test(
      withoutConditionalHelp,
    ) ||
    /(?:código|sesión)\s+(?:ha\s+)?expirado\b/.test(withoutConditionalHelp)
  ) {
    return "expired";
  }
  if (
    /(code|pin).{0,60}(incorrect|invalid|wrong|not right|didn.t work|try again)/.test(lower) ||
    /(incorrect|invalid|wrong) (code|pin)/.test(lower) ||
    /that code didn.t work|please try again|check the code/.test(lower)
  ) {
    return "rejected";
  }
  return null;
}
