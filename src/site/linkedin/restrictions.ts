import { LinkError } from "../../errors.js";
import { safePath, visibleText } from "./forms.js";

export type DisabledReason =
  | "temporarily_restricted"
  | "account_disabled"
  | "account_locked"
  | "account_suspended"
  | "account_hibernated";

/** Alias preserved for backward compatibility. */
export type AccountDisabledReason = DisabledReason;

export class AccountRestrictedError extends LinkError {
  constructor(
    message: string,
    public readonly liftAt?: string,
    public readonly reason: DisabledReason = "temporarily_restricted",
  ) {
    super("account_restricted", message, { status: 403, retryable: false });
  }
}

export interface ParsedRestriction {
  reason: DisabledReason;
  message: string;
  liftAt?: string;
}

const SPECIFIC_RESTRICTION_MARKERS_RE =
  /rehabRestrictionChallenge|\/checkpoint\/(?:rm|rp|disabled)\b|\/account-restricted\b|"challengeType"\s*:\s*"REHAB"/i;

const MONTHS: Readonly<Record<string, number>> = {
  jan: 0,
  january: 0,
  feb: 1,
  february: 1,
  mar: 2,
  march: 2,
  apr: 3,
  april: 3,
  may: 4,
  jun: 5,
  june: 5,
  jul: 6,
  july: 6,
  aug: 7,
  august: 7,
  sep: 8,
  sept: 8,
  september: 8,
  oct: 9,
  october: 9,
  nov: 10,
  november: 10,
  dec: 11,
  december: 11,
};

const TZ_OFFSETS: Readonly<Record<string, number>> = {
  PST: -8,
  PDT: -7,
  MST: -7,
  MDT: -6,
  CST: -6,
  CDT: -5,
  EST: -5,
  EDT: -4,
  UTC: 0,
  GMT: 0,
};

export function detectUasDisabledResult(
  loginResult: string,
  _status: number,
  body: string,
  now: Date,
): ParsedRestriction | null {
  const code = loginResult.trim().toUpperCase();
  const parsedFromBody = parseRestriction(visibleText(body), body, "", now);
  if (parsedFromBody) return parsedFromBody;

  if (/^(?:ACCOUNT|USER|MEMBER)_DISABLED$|^DISABLED$/.test(code)) {
    return {
      reason: "account_disabled",
      message: "LinkedIn reported that this account is disabled",
    };
  }
  if (/^(?:ACCOUNT|USER|MEMBER)_LOCKED$|^LOCKED$/.test(code)) {
    return {
      reason: "account_locked",
      message: "LinkedIn reported that this account is locked",
    };
  }
  if (/^(?:ACCOUNT|USER|MEMBER)_SUSPENDED$|^SUSPENDED$/.test(code)) {
    return {
      reason: "account_suspended",
      message: "LinkedIn reported that this account is suspended",
    };
  }
  if (/^(?:ACCOUNT|USER|MEMBER)_HIBERNATED$|^HIBERNATED$/.test(code)) {
    return {
      reason: "account_hibernated",
      message: "LinkedIn reported that this account is hibernated",
    };
  }
  if (/^(?:ACCOUNT|USER|MEMBER)_RESTRICTED$|^RESTRICTED$/.test(code)) {
    return {
      reason: "temporarily_restricted",
      message: "LinkedIn reported that this account is restricted",
    };
  }
  return null;
}

export function parseRestriction(
  text: string,
  body: string,
  url: string,
  now: Date,
): ParsedRestriction | null {
  const lowerText = text.toLowerCase();
  const path = safePath(url).toLowerCase();
  const hasSpecificBodyMarker = SPECIFIC_RESTRICTION_MARKERS_RE.test(body.slice(0, 65_536));

  let reason: DisabledReason | null = null;
  let defaultMessage = "LinkedIn temporarily restricted this account";

  if (
    /account (?:has been |is |was )?disabled|permanently restricted|cuenta (?:ha sido |está |esta )?deshabilitada|restringida permanentemente/.test(
      lowerText,
    ) ||
    /\/checkpoint\/disabled\b/.test(path)
  ) {
    reason = "account_disabled";
    defaultMessage = "LinkedIn disabled this account";
  } else if (
    /account (?:has been |is |was )?suspended|cuenta (?:ha sido |está |esta )?suspendida/.test(
      lowerText,
    )
  ) {
    reason = "account_suspended";
    defaultMessage = "LinkedIn suspended this account";
  } else if (
    /account (?:has been |is )?hibernated|cuenta (?:está |esta )?hibernada/.test(lowerText)
  ) {
    reason = "account_hibernated";
    defaultMessage = "LinkedIn account is hibernated";
  } else if (
    /account (?:has been |is |was )?locked|we(?:'| ha)ve locked your account|cuenta (?:ha sido |está |esta )?bloqueada/.test(
      lowerText,
    )
  ) {
    reason = "account_locked";
    defaultMessage = "LinkedIn locked this account";
  } else if (
    /temporarily restricted|restriction will be lifted|rehab[-_ ]?challenge|unusually high volume|account (?:has been |is )?restricted|restringida temporalmente|cuenta (?:ha sido |está |esta )?restringida/.test(
      lowerText,
    ) ||
    /\/checkpoint\/(?:rm|rp|restricted)\b|\/account-restricted\b|\/rehab\b/.test(path) ||
    hasSpecificBodyMarker
  ) {
    reason = "temporarily_restricted";
    defaultMessage = "LinkedIn temporarily restricted this account";
  }

  if (!reason) return null;

  const liftAt = extractLiftAt(text, body, now);
  const message = liftAt
    ? `${defaultMessage}; next evaluation scheduled for ${liftAt}`
    : defaultMessage;
  return { reason, message, ...(liftAt ? { liftAt } : {}) };
}

function extractLiftAt(text: string, body: string, now: Date): string | undefined {
  // 1. Absolute English dates ("restriction will be lifted on Dec 24, 2026 12:26 AM UTC", etc.)
  const absMatch =
    /(?:restriction will be lifted on|lifted on|available again on|try again (?:on|after)|restricted until|locked until|until)\s+([A-Z][a-z]{2,8}\s+\d{1,2},?\s+\d{4}(?:,|\s+at)?\s+\d{1,2}:\d{2}\s*[AP]M(?:\s+[A-Z]{2,4})?)/i.exec(
      text,
    );
  if (absMatch?.[1]) {
    const parsed = parseEnglishDate(absMatch[1]);
    if (parsed) return parsed;
  }

  // 2. Relative durations ("try again in 24 hours", "wait 30 minutes", "intenta de nuevo en 2 horas")
  const relEn =
    /(?:try again in|wait|lifted in|available in|unlocks? in)\s+(\d{1,4})\s+(minute|minutes|min|mins|hour|hours|hr|hrs|day|days)\b/i.exec(
      text,
    );
  const relEs =
    /(?:intenta(?:lo)? de nuevo en|espera|disponible en)\s+(\d{1,4})\s+(minuto|minutos|hora|horas|d[ií]a|d[ií]as)\b/i.exec(
      text,
    );
  const rel = relEn ?? relEs;
  if (rel?.[1] && rel[2]) {
    const amount = Number(rel[1]);
    const unit = rel[2].toLowerCase();
    if (Number.isFinite(amount) && amount > 0) {
      let ms = 0;
      if (unit.startsWith("min")) ms = amount * 60 * 1000;
      else if (unit.startsWith("h")) ms = amount * 60 * 60 * 1000;
      else if (unit.startsWith("d")) ms = amount * 24 * 60 * 60 * 1000;
      if (ms > 0) {
        return new Date(now.getTime() + ms).toISOString();
      }
    }
  }

  // 3. Structured epoch-ms or ISO timestamps embedded in checkpoint JSON payloads
  const bodySample = body.slice(0, 65_536);
  const jsonEpoch =
    /"(?:restrictionEndTime|liftAt|unlockTime|rehabEndTime|cooldownUntil)"\s*:\s*(\d{13})\b/.exec(
      bodySample,
    );
  if (jsonEpoch?.[1]) {
    const ms = Number(jsonEpoch[1]);
    if (Number.isFinite(ms) && ms > now.getTime()) {
      return new Date(ms).toISOString();
    }
  }
  const jsonIso =
    /"(?:restrictionEndTime|liftAt|unlockTime|rehabEndTime|cooldownUntil)"\s*:\s*"(\d{4}-\d{2}-\d{2}T[^"]+)"/.exec(
      bodySample,
    );
  if (jsonIso?.[1]) {
    const parsed = Date.parse(jsonIso[1]);
    if (Number.isFinite(parsed) && parsed > now.getTime()) {
      return new Date(parsed).toISOString();
    }
  }

  return undefined;
}

export function parseEnglishDate(value: string): string | undefined {
  const normalized = value
    .trim()
    .replace(/\s+at\s+/i, " ")
    .replace(/,\s+(?=\d{1,2}:\d{2})/, " ");
  const m =
    /^([A-Za-z]{3,9})\s+(\d{1,2}),?\s+(\d{4})\s+(\d{1,2}):(\d{2})\s*([AP]M)(?:\s+([A-Z]{2,4}))?$/i.exec(
      normalized,
    );
  if (!m) {
    return undefined;
  }

  const month = MONTHS[(m[1] ?? "").toLowerCase()];
  if (month === undefined) return undefined;
  const day = Number(m[2]);
  const year = Number(m[3]);
  const rawHour = Number(m[4]);
  const minute = Number(m[5]);
  if (
    !Number.isInteger(year) ||
    !Number.isInteger(day) ||
    !Number.isInteger(rawHour) ||
    !Number.isInteger(minute) ||
    day < 1 ||
    day > 31 ||
    rawHour < 1 ||
    rawHour > 12 ||
    minute < 0 ||
    minute > 59
  ) {
    return undefined;
  }

  let hour = rawHour % 12;
  if ((m[6] ?? "").toUpperCase() === "PM") hour += 12;

  const tz = (m[7] ?? "UTC").toUpperCase();
  const offset = TZ_OFFSETS[tz];
  if (offset === undefined) {
    return undefined;
  }

  // Reject calendar overflows (e.g. Feb 31, Apr 31) before applying timezone offset.
  const localCheck = new Date(Date.UTC(year, month, day, hour, minute));
  if (
    localCheck.getUTCFullYear() !== year ||
    localCheck.getUTCMonth() !== month ||
    localCheck.getUTCDate() !== day
  ) {
    return undefined;
  }

  const utc = localCheck.getTime() - offset * 60 * 60 * 1000;
  return new Date(utc).toISOString();
}
