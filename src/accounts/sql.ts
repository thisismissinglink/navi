import type { SqlDatabaseLike, SqlStatementLike } from "../db/types.js";
import type { MailProviderId } from "../mail/contracts.js";
import { NaviError } from "../navi-error.js";
import type { AccountStore } from "./store.js";
import type {
  AccountRecord,
  AccountRefreshUpdate,
  AccountStatusCounts,
  CreateAccountInput,
  DisabledStateRecord,
  EncryptedAccountSecrets,
  MailCredentialsRecord,
  PendingChallengeRecord,
  RefreshMark,
  UpdateAccountPatch,
} from "./types.js";

interface AccountRow {
  id: number;
  username: string;
  password_enc: string;
  proxy: string | null;
  user_agent: string | null;
  enabled: number;
  created_at: string;
  updated_at: string;
  last_refresh_at: string | null;
  last_error: string | null;
  totp_secret_enc: string | null;
  pending_challenge_enc: string | null;
  pending_challenge_type: string | null;
  pending_challenge_expires_at: string | null;
  cooldown_until: string | null;
  disabled_reason: string | null;
  next_eval_at: string | null;
  mail_provider: string | null;
  mail_email: string | null;
  mail_host: string | null;
  mail_port: number | null;
  mail_auth_enc: string | null;
  mail_updated_at: string | null;
}

const SELECT_ACCOUNTS_SQL = `
  SELECT
    a.id,
    CASE WHEN lc.account_id IS NOT NULL THEN lc.username ELSE a.username END AS username,
    CASE WHEN lc.account_id IS NOT NULL THEN lc.password_enc ELSE a.password_enc END AS password_enc,
    a.proxy,
    a.user_agent,
    a.enabled,
    a.created_at,
    a.updated_at,
    a.last_refresh_at,
    a.last_error,
    CASE WHEN lc.account_id IS NOT NULL THEN lc.totp_secret_enc ELSE a.totp_secret_enc END AS totp_secret_enc,
    a.pending_challenge_enc,
    a.pending_challenge_type,
    a.pending_challenge_expires_at,
    a.cooldown_until,
    a.disabled_reason,
    a.next_eval_at,
    mc.provider AS mail_provider,
    mc.email AS mail_email,
    mc.host AS mail_host,
    mc.port AS mail_port,
    mc.auth_enc AS mail_auth_enc,
    mc.updated_at AS mail_updated_at
  FROM accounts a
  LEFT JOIN linkedin_credentials lc ON lc.account_id = a.id
  LEFT JOIN mail_credentials mc ON mc.account_id = a.id
`;

interface StatusCountsRow {
  total: number;
  enabled: number;
  with_totp: number;
  with_mail: number;
  pending_challenges: number;
  disabled: number;
  in_cooldown: number;
}

const SELECT_STATUS_COUNTS_SQL = `
  SELECT
    COUNT(*) AS total,
    COALESCE(SUM(CASE WHEN a.enabled = 1 THEN 1 ELSE 0 END), 0) AS enabled,
    COALESCE(SUM(CASE WHEN COALESCE(CASE WHEN lc.account_id IS NOT NULL THEN lc.totp_secret_enc ELSE a.totp_secret_enc END, '') != '' THEN 1 ELSE 0 END), 0) AS with_totp,
    COALESCE(SUM(CASE WHEN mc.account_id IS NOT NULL THEN 1 ELSE 0 END), 0) AS with_mail,
    COALESCE(SUM(CASE WHEN a.pending_challenge_enc IS NOT NULL AND a.pending_challenge_enc != '' AND (a.pending_challenge_expires_at IS NULL OR a.pending_challenge_expires_at > ?) THEN 1 ELSE 0 END), 0) AS pending_challenges,
    COALESCE(SUM(CASE WHEN a.disabled_reason IS NOT NULL AND a.disabled_reason != '' THEN 1 ELSE 0 END), 0) AS disabled,
    COALESCE(SUM(CASE WHEN COALESCE(a.next_eval_at, a.cooldown_until) IS NOT NULL AND COALESCE(a.next_eval_at, a.cooldown_until) > ? THEN 1 ELSE 0 END), 0) AS in_cooldown
  FROM accounts a
  LEFT JOIN linkedin_credentials lc ON lc.account_id = a.id
  LEFT JOIN mail_credentials mc ON mc.account_id = a.id
`;

const UPSERT_MAIL_CREDENTIALS_SQL = `
  INSERT INTO mail_credentials (account_id, provider, email, host, port, auth_enc, updated_at)
  SELECT ?, ?, ?, ?, ?, ?, ?
   WHERE EXISTS (SELECT 1 FROM accounts WHERE id = ?)
  ON CONFLICT(account_id) DO UPDATE SET
    provider = excluded.provider,
    email = excluded.email,
    host = excluded.host,
    port = excluded.port,
    auth_enc = excluded.auth_enc,
    updated_at = excluded.updated_at
`;

function isUniqueConstraintError(error: unknown): boolean {
  return /unique constraint failed/i.test(String(error));
}

function fromRow(row: AccountRow): AccountRecord {
  const mail: MailCredentialsRecord | undefined =
    row.mail_provider !== null &&
    row.mail_email !== null &&
    row.mail_host !== null &&
    row.mail_port !== null &&
    row.mail_auth_enc !== null &&
    row.mail_updated_at !== null
      ? {
          provider: row.mail_provider as MailProviderId,
          email: row.mail_email,
          host: row.mail_host,
          port: row.mail_port,
          authEnc: row.mail_auth_enc,
          updatedAt: row.mail_updated_at,
        }
      : undefined;

  return {
    id: Number(row.id),
    username: row.username,
    passwordEnc: row.password_enc,
    ...(row.proxy !== null ? { proxy: row.proxy } : {}),
    ...(row.user_agent !== null ? { userAgent: row.user_agent } : {}),
    enabled: row.enabled === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    ...(row.last_refresh_at !== null ? { lastRefreshAt: row.last_refresh_at } : {}),
    ...(row.last_error !== null ? { lastError: row.last_error } : {}),
    ...(row.totp_secret_enc !== null ? { totpSecretEnc: row.totp_secret_enc } : {}),
    ...(row.pending_challenge_enc !== null
      ? { pendingChallengeEnc: row.pending_challenge_enc }
      : {}),
    ...(row.pending_challenge_type !== null
      ? { pendingChallengeType: row.pending_challenge_type }
      : {}),
    ...(row.pending_challenge_expires_at !== null
      ? { pendingChallengeExpiresAt: row.pending_challenge_expires_at }
      : {}),
    ...(row.cooldown_until !== null ? { cooldownUntil: row.cooldown_until } : {}),
    ...(row.disabled_reason !== null ? { disabledReason: row.disabled_reason } : {}),
    ...(row.next_eval_at !== null ? { nextEvalAt: row.next_eval_at } : {}),
    ...(mail ? { mail } : {}),
  };
}

function mailWriteStatement(
  db: SqlDatabaseLike,
  id: number,
  mail: Omit<MailCredentialsRecord, "updatedAt"> | null,
  now: string,
): SqlStatementLike {
  if (mail === null) {
    return db.prepare("DELETE FROM mail_credentials WHERE account_id = ?").bind(id);
  }
  return db
    .prepare(UPSERT_MAIL_CREDENTIALS_SQL)
    .bind(id, mail.provider, mail.email, mail.host, mail.port, mail.authEnc, now, id);
}

export class SqlAccountStore implements AccountStore {
  constructor(private readonly db: SqlDatabaseLike) {}

  async list(): Promise<AccountRecord[]> {
    try {
      const result = await this.db
        .prepare(`${SELECT_ACCOUNTS_SQL} ORDER BY a.id ASC`)
        .all<AccountRow>();
      return (result.results ?? []).map(fromRow);
    } catch {
      throw new NaviError("account_store_error", "could not list accounts", 500);
    }
  }

  async listEnabledIds(): Promise<number[]> {
    try {
      const result = await this.db
        .prepare("SELECT id FROM accounts WHERE enabled = 1 ORDER BY id ASC")
        .all<{ id: number }>();
      return (result.results ?? []).map((row) => Number(row.id));
    } catch {
      throw new NaviError("account_store_error", "could not list enabled accounts", 500);
    }
  }

  async getStatusCounts(nowIso: string): Promise<AccountStatusCounts> {
    try {
      const row = await this.db
        .prepare(SELECT_STATUS_COUNTS_SQL)
        .bind(nowIso, nowIso)
        .first<StatusCountsRow>();
      return {
        total: Number(row?.total ?? 0),
        enabled: Number(row?.enabled ?? 0),
        with_totp: Number(row?.with_totp ?? 0),
        with_mail: Number(row?.with_mail ?? 0),
        pending_challenges: Number(row?.pending_challenges ?? 0),
        disabled: Number(row?.disabled ?? 0),
        in_cooldown: Number(row?.in_cooldown ?? 0),
      };
    } catch {
      throw new NaviError("account_store_error", "could not count account statuses", 500);
    }
  }

  async get(id: number): Promise<AccountRecord | null> {
    try {
      const row = await this.db
        .prepare(`${SELECT_ACCOUNTS_SQL} WHERE a.id = ?`)
        .bind(id)
        .first<AccountRow>();
      return row ? fromRow(row) : null;
    } catch {
      throw new NaviError("account_store_error", "could not read the account", 500);
    }
  }

  async create(
    input: CreateAccountInput,
    encryptForId: (id: number) => Promise<EncryptedAccountSecrets>,
    now: string,
  ): Promise<AccountRecord> {
    const enabled = input.enabled ?? true;
    let id: number;
    try {
      const inserted = await this.db
        .prepare(
          `INSERT INTO accounts
             (username,password_enc,proxy,user_agent,enabled,created_at,updated_at)
           VALUES (?,?,?,?,?,?,?)`,
        )
        .bind(
          input.username,
          "",
          input.proxy ?? null,
          input.userAgent ?? null,
          enabled ? 1 : 0,
          now,
          now,
        )
        .run();
      const rawId = Number(inserted.meta?.last_row_id);
      if (!Number.isSafeInteger(rawId) || rawId <= 0) {
        throw new NaviError("account_store_error", "database did not return an account id", 500);
      }
      id = rawId;
    } catch (error) {
      if (error instanceof NaviError) throw error;
      if (isUniqueConstraintError(error)) {
        throw new NaviError(
          "duplicate_account",
          "an account with that username already exists",
          409,
        );
      }
      throw new NaviError("account_store_error", "could not create the account", 500);
    }

    try {
      const secrets = await encryptForId(id);
      const statements: SqlStatementLike[] = [
        this.db
          .prepare(
            "UPDATE accounts SET password_enc = ?, totp_secret_enc = ?, updated_at = ? WHERE id = ?",
          )
          .bind(secrets.passwordEnc, secrets.totpSecretEnc ?? null, now, id),
        this.db
          .prepare(
            `INSERT INTO linkedin_credentials
               (account_id,username,password_enc,totp_secret_enc,updated_at)
             VALUES (?,?,?,?,?)`,
          )
          .bind(id, input.username, secrets.passwordEnc, secrets.totpSecretEnc ?? null, now),
      ];
      if (secrets.mail) {
        statements.push(mailWriteStatement(this.db, id, secrets.mail, now));
      }
      await this.db.batch(statements);

      const mail: MailCredentialsRecord | undefined = secrets.mail
        ? { ...secrets.mail, updatedAt: now }
        : undefined;
      return {
        id,
        username: input.username,
        passwordEnc: secrets.passwordEnc,
        ...(input.proxy ? { proxy: input.proxy } : {}),
        ...(input.userAgent ? { userAgent: input.userAgent } : {}),
        enabled,
        createdAt: now,
        updatedAt: now,
        ...(secrets.totpSecretEnc ? { totpSecretEnc: secrets.totpSecretEnc } : {}),
        ...(mail ? { mail } : {}),
      };
    } catch (error) {
      await this.db.prepare("DELETE FROM accounts WHERE id = ?").bind(id).run().catch(() => {});
      if (error instanceof NaviError) throw error;
      if (isUniqueConstraintError(error)) {
        throw new NaviError(
          "duplicate_account",
          "an account with that username already exists",
          409,
        );
      }
      throw new NaviError("account_store_error", "could not create the account", 500);
    }
  }

  async update(
    id: number,
    patch: UpdateAccountPatch,
    now: string,
  ): Promise<AccountRecord | null> {
    const sets: string[] = ["updated_at = ?"];
    const values: unknown[] = [now];
    const lcConflictSets: string[] = [];

    if (patch.username !== undefined) {
      sets.push("username = ?");
      values.push(patch.username);
      lcConflictSets.push("username = excluded.username");
    }
    if (patch.passwordEnc !== undefined) {
      sets.push("password_enc = ?");
      values.push(patch.passwordEnc);
      lcConflictSets.push("password_enc = excluded.password_enc");
    }
    if (patch.proxy !== undefined) {
      sets.push("proxy = ?");
      values.push(patch.proxy);
    }
    if (patch.userAgent !== undefined) {
      sets.push("user_agent = ?");
      values.push(patch.userAgent);
    }
    if (patch.enabled !== undefined) {
      sets.push("enabled = ?");
      values.push(patch.enabled ? 1 : 0);
    }
    if (patch.totpSecretEnc !== undefined) {
      sets.push("totp_secret_enc = ?");
      values.push(patch.totpSecretEnc);
      lcConflictSets.push("totp_secret_enc = excluded.totp_secret_enc");
    }
    values.push(id);

    const statements: SqlStatementLike[] = [
      this.db.prepare(`UPDATE accounts SET ${sets.join(", ")} WHERE id = ?`).bind(...values),
    ];

    if (lcConflictSets.length > 0) {
      lcConflictSets.push("updated_at = excluded.updated_at");
      statements.push(
        this.db
          .prepare(
            `INSERT INTO linkedin_credentials
               (account_id, username, password_enc, totp_secret_enc, updated_at)
             SELECT id, username, password_enc, totp_secret_enc, ?
               FROM accounts
              WHERE id = ?
             ON CONFLICT(account_id) DO UPDATE SET ${lcConflictSets.join(", ")}`,
          )
          .bind(now, id),
      );
    }

    if (patch.mail !== undefined) {
      statements.push(mailWriteStatement(this.db, id, patch.mail, now));
    }

    try {
      const results = await this.db.batch<{ meta?: { changes?: number } }>(statements);
      if ((results[0]?.meta?.changes ?? 0) === 0) return null;
    } catch (error) {
      if (isUniqueConstraintError(error)) {
        throw new NaviError("duplicate_account", "an account with that username already exists", 409);
      }
      throw new NaviError("account_store_error", "could not update the account", 500);
    }
    return this.get(id);
  }

  async remove(id: number): Promise<boolean> {
    try {
      const results = await this.db.batch<{ meta?: { changes?: number } }>([
        this.db.prepare("DELETE FROM mail_credentials WHERE account_id = ?").bind(id),
        this.db.prepare("DELETE FROM linkedin_credentials WHERE account_id = ?").bind(id),
        this.db.prepare("DELETE FROM accounts WHERE id = ?").bind(id),
      ]);
      return (results[2]?.meta?.changes ?? 0) > 0;
    } catch {
      throw new NaviError("account_store_error", "could not remove the account", 500);
    }
  }

  async markRefresh(id: number, mark: RefreshMark, now: string): Promise<void> {
    try {
      await this.db
        .prepare("UPDATE accounts SET last_refresh_at = ?, last_error = ?, updated_at = ? WHERE id = ?")
        .bind(now, mark.ok ? null : (mark.error ?? "refresh_failed"), now, id)
        .run();
    } catch {
      // A bookkeeping failure must not hide the provisioning outcome.
    }
  }

  async setPendingChallenge(
    id: number,
    pending: PendingChallengeRecord | null,
    now: string,
  ): Promise<void> {
    try {
      if (pending) {
        await this.db
          .prepare(
            `UPDATE accounts
                SET pending_challenge_enc = ?,
                    pending_challenge_type = ?,
                    pending_challenge_expires_at = ?,
                    updated_at = ?
              WHERE id = ?`,
          )
          .bind(pending.encrypted, pending.type, pending.expiresAt, now, id)
          .run();
      } else {
        await this.db
          .prepare(
            `UPDATE accounts
                SET pending_challenge_enc = NULL,
                    pending_challenge_type = NULL,
                    pending_challenge_expires_at = NULL,
                    updated_at = ?
              WHERE id = ?`,
          )
          .bind(now, id)
          .run();
      }
    } catch {
      throw new NaviError("account_store_error", "could not store the pending challenge", 500);
    }
  }

  async setDisabledState(
    id: number,
    state: DisabledStateRecord | null,
    now: string,
  ): Promise<void> {
    try {
      await this.db
        .prepare(
          `UPDATE accounts
              SET disabled_reason = ?,
                  next_eval_at = ?,
                  cooldown_until = ?,
                  updated_at = ?
            WHERE id = ?`,
        )
        .bind(
          state ? state.reason : null,
          state ? state.nextEvalAt : null,
          state ? state.nextEvalAt : null,
          now,
          id,
        )
        .run();
    } catch {
      throw new NaviError("account_store_error", "could not store the account disabled state", 500);
    }
  }

  async acquireRefreshLock(id: number, lockUntil: string, now: string): Promise<boolean> {
    try {
      const result = await this.db
        .prepare(
          `UPDATE accounts
              SET refresh_lock_until = ?
            WHERE id = ?
              AND (refresh_lock_until IS NULL OR refresh_lock_until <= ?)`,
        )
        .bind(lockUntil, id, now)
        .run();
      return (result.meta?.changes ?? 0) > 0;
    } catch {
      throw new NaviError("account_store_error", "could not acquire refresh lock", 500);
    }
  }

  async releaseRefreshLock(id: number, lockUntil?: string): Promise<void> {
    try {
      if (lockUntil !== undefined) {
        await this.db
          .prepare("UPDATE accounts SET refresh_lock_until = NULL WHERE id = ? AND refresh_lock_until = ?")
          .bind(id, lockUntil)
          .run();
      } else {
        await this.db
          .prepare("UPDATE accounts SET refresh_lock_until = NULL WHERE id = ?")
          .bind(id)
          .run();
      }
    } catch {
      // Lock expires automatically on TTL if release fails.
    }
  }

  async updateAfterRefresh(
    id: number,
    patch: AccountRefreshUpdate,
    now: string,
  ): Promise<void> {
    const sets: string[] = ["updated_at = ?"];
    const values: unknown[] = [now];

    if (patch.lastRefreshAt !== undefined) {
      sets.push("last_refresh_at = ?");
      values.push(patch.lastRefreshAt);
    }
    if (patch.lastError !== undefined) {
      sets.push("last_error = ?");
      values.push(patch.lastError);
    }
    if (patch.pendingChallenge !== undefined) {
      if (patch.pendingChallenge === null) {
        sets.push(
          "pending_challenge_enc = NULL",
          "pending_challenge_type = NULL",
          "pending_challenge_expires_at = NULL",
        );
      } else {
        sets.push(
          "pending_challenge_enc = ?",
          "pending_challenge_type = ?",
          "pending_challenge_expires_at = ?",
        );
        values.push(
          patch.pendingChallenge.encrypted,
          patch.pendingChallenge.type,
          patch.pendingChallenge.expiresAt,
        );
      }
    }
    if (patch.disabledState !== undefined) {
      if (patch.disabledState === null) {
        sets.push("disabled_reason = NULL", "next_eval_at = NULL", "cooldown_until = NULL");
      } else {
        sets.push("disabled_reason = ?", "next_eval_at = ?", "cooldown_until = ?");
        values.push(
          patch.disabledState.reason,
          patch.disabledState.nextEvalAt,
          patch.disabledState.nextEvalAt,
        );
      }
    }
    if (patch.releaseLockUntil !== undefined) {
      sets.push(
        "refresh_lock_until = CASE WHEN refresh_lock_until = ? THEN NULL ELSE refresh_lock_until END",
      );
      values.push(patch.releaseLockUntil);
    }

    values.push(id);

    try {
      await this.db
        .prepare(`UPDATE accounts SET ${sets.join(", ")} WHERE id = ?`)
        .bind(...values)
        .run();
    } catch {
      throw new NaviError("account_store_error", "could not update account refresh state", 500);
    }
  }

  async setMailCredentials(
    id: number,
    mail: Omit<MailCredentialsRecord, "updatedAt"> | null,
    now: string,
  ): Promise<void> {
    try {
      const results = await this.db.batch<{ meta?: { changes?: number } }>([
        mailWriteStatement(this.db, id, mail, now),
        this.db.prepare("UPDATE accounts SET updated_at = ? WHERE id = ?").bind(now, id),
      ]);
      if ((results[1]?.meta?.changes ?? 0) === 0) {
        throw new NaviError("account_not_found", "account not found", 404);
      }
    } catch (error) {
      if (error instanceof NaviError) throw error;
      throw new NaviError("account_store_error", "could not store mail credentials", 500);
    }
  }
}
