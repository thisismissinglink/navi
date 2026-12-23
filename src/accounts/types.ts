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

export interface PendingChallengeRecord {
  encrypted: string;
  type: string;
  expiresAt: string;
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

export function toPublicAccount(account: AccountRecord): PublicAccount {
  return {
    id: account.id,
    username: account.username,
    ...(account.proxy ? { proxy: account.proxy } : {}),
    ...(account.userAgent ? { user_agent: account.userAgent } : {}),
    enabled: account.enabled,
    created_at: account.createdAt,
    updated_at: account.updatedAt,
    ...(account.lastRefreshAt ? { last_refresh_at: account.lastRefreshAt } : {}),
    ...(account.lastError ? { last_error: account.lastError } : {}),
    has_totp: Boolean(account.totpSecretEnc),
    has_mail: Boolean(account.mail),
    ...(account.mail
      ? {
          mail: {
            provider: account.mail.provider,
            email: account.mail.email,
            host: account.mail.host,
            port: account.mail.port,
          },
        }
      : {}),
    ...(account.pendingChallengeType && account.pendingChallengeExpiresAt
      ? {
          pending_challenge: {
            type: account.pendingChallengeType,
            expires_at: account.pendingChallengeExpiresAt,
          },
        }
      : {}),
    ...(account.cooldownUntil ? { cooldown_until: account.cooldownUntil } : {}),
    ...(account.disabledReason ? { disabled_reason: account.disabledReason } : {}),
    ...(account.nextEvalAt ? { next_eval_at: account.nextEvalAt } : {}),
  };
}
