export interface AccountRecord {
  id: string;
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
}

export interface PendingChallengeRecord {
  encrypted: string;
  type: string;
  expiresAt: string;
}

/** Account shape returned by the API. Never contains password/TOTP material. */
export interface PublicAccount {
  id: string;
  username: string;
  proxy?: string;
  user_agent?: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
  last_refresh_at?: string;
  last_error?: string;
  has_totp: boolean;
  pending_challenge?: {
    type: string;
    expires_at: string;
  };
  cooldown_until?: string;
}

export interface CreateAccountInput {
  id?: string;
  username: string;
  passwordEnc: string;
  proxy?: string;
  userAgent?: string;
  enabled?: boolean;
  totpSecretEnc?: string;
}

export interface UpdateAccountPatch {
  username?: string;
  passwordEnc?: string;
  proxy?: string | null;
  userAgent?: string | null;
  enabled?: boolean;
  totpSecretEnc?: string | null;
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
    ...(account.pendingChallengeType && account.pendingChallengeExpiresAt
      ? {
          pending_challenge: {
            type: account.pendingChallengeType,
            expires_at: account.pendingChallengeExpiresAt,
          },
        }
      : {}),
    ...(account.cooldownUntil ? { cooldown_until: account.cooldownUntil } : {}),
  };
}
