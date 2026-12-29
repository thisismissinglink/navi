import type { MailProviderId } from "../mail/contracts.js";

export interface MailCredentialsRecord {
  provider: MailProviderId;
  email: string;
  host: string;
  port: number;
  authEnc: string;
  updatedAt: string;
}

export interface PublicMailCredentials {
  provider: MailProviderId;
  email: string;
  host: string;
  port: number;
}

export interface AccountRecord {
  id: number;
  username: string;
  passwordEnc: string;
  proxy?: string;
  userAgent?: string;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
  lastRefreshAt?: string;
  lastError?: string;
  totpSecretEnc?: string;
  pendingChallengeEnc?: string;
  pendingChallengeType?: string;
  pendingChallengeExpiresAt?: string;
  cooldownUntil?: string;
  disabledReason?: string;
  nextEvalAt?: string;
  mail?: MailCredentialsRecord;
}

export interface DisabledStateRecord {
  reason: string;
  nextEvalAt: string;
}

export type DisabledStateWrite = DisabledStateRecord;

export interface PendingChallengeRecord {
  encrypted: string;
  type: string;
  expiresAt: string;
}

export type PendingChallengeWrite = PendingChallengeRecord;

export interface AccountStatusCounts {
  total: number;
  enabled: number;
  with_totp: number;
  with_mail: number;
  pending_challenges: number;
  disabled: number;
  in_cooldown: number;
}

export interface AccountRefreshUpdate {
  lastRefreshAt?: string;
  lastError?: string | null;
  pendingChallenge?: PendingChallengeWrite | null;
  disabledState?: DisabledStateWrite | null;
  releaseLockUntil?: string;
}

/** Account shape returned by the API. Never contains password/TOTP/mail auth material. */
export interface PublicAccount {
  id: number;
  username: string;
  proxy?: string;
  user_agent?: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
  last_refresh_at?: string;
  last_error?: string;
  has_totp: boolean;
  has_mail: boolean;
  mail?: PublicMailCredentials;
  pending_challenge?: {
    type: string;
    expires_at: string;
  };
  cooldown_until?: string;
  disabled_reason?: string;
  next_eval_at?: string;
}

export interface CreateAccountInput {
  username: string;
  proxy?: string;
  userAgent?: string;
  enabled?: boolean;
}

export interface EncryptedAccountSecrets {
  passwordEnc: string;
  totpSecretEnc?: string;
  mail?: Omit<MailCredentialsRecord, "updatedAt">;
}

export interface UpdateAccountPatch {
  username?: string;
  passwordEnc?: string;
  proxy?: string | null;
  userAgent?: string | null;
  enabled?: boolean;
  totpSecretEnc?: string | null;
  mail?: Omit<MailCredentialsRecord, "updatedAt"> | null;
}

export interface RefreshMark {
  ok: boolean;
  error?: string;
}

export function toPublicAccount(record: AccountRecord, nowIso?: string): PublicAccount {
  const cutoff = nowIso ?? new Date().toISOString();
  const hasActiveChallenge = Boolean(
    record.pendingChallengeType &&
      record.pendingChallengeExpiresAt &&
      record.pendingChallengeExpiresAt > cutoff,
  );
  return {
    id: record.id,
    username: record.username,
    ...(record.proxy ? { proxy: record.proxy } : {}),
    ...(record.userAgent ? { user_agent: record.userAgent } : {}),
    enabled: record.enabled,
    created_at: record.createdAt,
    updated_at: record.updatedAt,
    ...(record.lastRefreshAt ? { last_refresh_at: record.lastRefreshAt } : {}),
    ...(record.lastError ? { last_error: record.lastError } : {}),
    has_totp: Boolean(record.totpSecretEnc),
    has_mail: Boolean(record.mail),
    ...(record.mail
      ? {
          mail: {
            provider: record.mail.provider,
            email: record.mail.email,
            host: record.mail.host,
            port: record.mail.port,
          },
        }
      : {}),
    ...(hasActiveChallenge
      ? {
          pending_challenge: {
            type: record.pendingChallengeType!,
            expires_at: record.pendingChallengeExpiresAt!,
          },
        }
      : {}),
    ...(record.cooldownUntil ? { cooldown_until: record.cooldownUntil } : {}),
    ...(record.disabledReason ? { disabled_reason: record.disabledReason } : {}),
    ...(record.nextEvalAt ? { next_eval_at: record.nextEvalAt } : {}),
  };
}
