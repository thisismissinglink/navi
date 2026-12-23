import type { SqlDatabaseLike, SqlStatementLike } from "../db/types.js";
import type { MailProviderId } from "../mail/contracts.js";
import { NaviError } from "../navi-error.js";
import { newAccountId } from "./id.js";
import type { AccountStore } from "./store.js";
import type {
  AccountRecord,
  CreateAccountInput,
  DisabledStateRecord,
  MailCredentialsRecord,
  PendingChallengeRecord,
  RefreshMark,
  UpdateAccountPatch,
} from "./types.js";

interface AccountRow {
  id: string;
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

const UPSERT_LINKEDIN_CREDENTIALS_SQL = `
  INSERT INTO linkedin_credentials (account_id, username, password_enc, totp_secret_enc, updated_at)
  VALUES (?, ?, ?, ?, ?)
  ON CONFLICT(account_id) DO UPDATE SET
    username = excluded.username,
    password_enc = excluded.password_enc,
    totp_secret_enc = excluded.totp_secret_enc,
    updated_at = excluded.updated_at
`;

const UPSERT_MAIL_CREDENTIALS_SQL = `
  INSERT INTO mail_credentials (account_id, provider, email, host, port, auth_enc, updated_at)
  VALUES (?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(account_id) DO UPDATE SET
    provider = excluded.provider,
    email = excluded.email,
    host = excluded.host,
    port = excluded.port,
    auth_enc = excluded.auth_enc,
    updated_at = excluded.updated_at
`;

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
    id: row.id,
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
  id: string,
  mail: Omit<MailCredentialsRecord, "updatedAt"> | null,
  now: string,
): SqlStatementLike {
  if (mail === null) {
    return db.prepare("DELETE FROM mail_credentials WHERE account_id = ?").bind(id);
  }
  return db
    .prepare(UPSERT_MAIL_CREDENTIALS_SQL)
    .bind(id, mail.provider, mail.email, mail.host, mail.port, mail.authEnc, now);
}

export class SqlAccountStore implements AccountStore {
  constructor(private readonly db: SqlDatabaseLike) {}

  async list(): Promise<AccountRecord[]> {
    try {
      const result = await this.db
        .prepare(`${SELECT_ACCOUNTS_SQL} ORDER BY a.created_at ASC`)
        .all<AccountRow>();
      return (result.results ?? []).map(fromRow);
    } catch {
      throw new NaviError("account_store_error", "could not list accounts", 500);
    }
  }

  async get(id: string): Promise<AccountRecord | null> {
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

  async create(input: CreateAccountInput, now: string): Promise<AccountRecord> {
    const mail: MailCredentialsRecord | undefined = input.mail
      ? { ...input.mail, updatedAt: now }
      : undefined;
    const record: AccountRecord = {
      id: input.id ?? newAccountId(),
      username: input.username,
      passwordEnc: input.passwordEnc,
      ...(input.proxy ? { proxy: input.proxy } : {}),
      ...(input.userAgent ? { userAgent: input.userAgent } : {}),
      enabled: input.enabled ?? true,
      createdAt: now,
      updatedAt: now,
      ...(input.totpSecretEnc ? { totpSecretEnc: input.totpSecretEnc } : {}),
      ...(mail ? { mail } : {}),
    };

    const statements: SqlStatementLike[] = [
      this.db
        .prepare(
          `INSERT INTO accounts
             (id,username,password_enc,proxy,user_agent,enabled,totp_secret_enc,created_at,updated_at)
           VALUES (?,?,?,?,?,?,?,?,?)`,
        )
        .bind(
          record.id,
          record.username,
          record.passwordEnc,
          record.proxy ?? null,
          record.userAgent ?? null,
          record.enabled ? 1 : 0,
          record.totpSecretEnc ?? null,
          record.createdAt,
          record.updatedAt,
        ),
      this.db
        .prepare(
          `INSERT INTO linkedin_credentials
             (account_id,username,password_enc,totp_secret_enc,updated_at)
           VALUES (?,?,?,?,?)`,
        )
        .bind(
          record.id,
          record.username,
          record.passwordEnc,
          record.totpSecretEnc ?? null,
          record.updatedAt,
        ),
    ];
    if (mail) {
      statements.push(mailWriteStatement(this.db, record.id, input.mail ?? null, now));
    }

    try {
      await this.db.batch(statements);
    } catch (error) {
      if (/unique|constraint/i.test(String(error))) {
        throw new NaviError(
          "duplicate_account",
          "an account with that username or id already exists",
          409,
        );
      }
      throw new NaviError("account_store_error", "could not create the account", 500);
    }
    return record;
  }

  async update(
    id: string,
    patch: UpdateAccountPatch,
    now: string,
  ): Promise<AccountRecord | null> {
    const existing = await this.get(id);
    if (existing === null) return null;

    const sets: string[] = ["updated_at = ?"];
    const values: unknown[] = [now];
    if (patch.username !== undefined) {
      sets.push("username = ?");
      values.push(patch.username);
    }
    if (patch.passwordEnc !== undefined) {
      sets.push("password_enc = ?");
      values.push(patch.passwordEnc);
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
    }
    values.push(id);

    const statements: SqlStatementLike[] = [
      this.db.prepare(`UPDATE accounts SET ${sets.join(", ")} WHERE id = ?`).bind(...values),
    ];

    if (
      patch.username !== undefined ||
      patch.passwordEnc !== undefined ||
      patch.totpSecretEnc !== undefined
    ) {
      statements.push(
        this.db
          .prepare(UPSERT_LINKEDIN_CREDENTIALS_SQL)
          .bind(
            id,
            patch.username ?? existing.username,
            patch.passwordEnc ?? existing.passwordEnc,
            patch.totpSecretEnc !== undefined
              ? patch.totpSecretEnc
              : (existing.totpSecretEnc ?? null),
            now,
          ),
      );
    }

    if (patch.mail !== undefined) {
      statements.push(mailWriteStatement(this.db, id, patch.mail, now));
    }

    try {
      await this.db.batch(statements);
    } catch (error) {
      if (/unique|constraint/i.test(String(error))) {
        throw new NaviError("duplicate_account", "an account with that username already exists", 409);
      }
      throw new NaviError("account_store_error", "could not update the account", 500);
    }
    return this.get(id);
  }

  async remove(id: string): Promise<boolean> {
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

  async markRefresh(id: string, mark: RefreshMark, now: string): Promise<void> {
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
    id: string,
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

  async setCooldown(id: string, until: string | null, now: string): Promise<void> {
    try {
      await this.db
        .prepare(
          "UPDATE accounts SET cooldown_until = ?, next_eval_at = ?, updated_at = ? WHERE id = ?",
        )
        .bind(until, until, now, id)
        .run();
    } catch {
      throw new NaviError("account_store_error", "could not store the account cooldown", 500);
    }
  }

  async setDisabledState(
    id: string,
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

  async acquireRefreshLock(id: string, lockUntil: string, now: string): Promise<boolean> {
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

  async releaseRefreshLock(id: string): Promise<void> {
    try {
      await this.db
        .prepare("UPDATE accounts SET refresh_lock_until = NULL WHERE id = ?")
        .bind(id)
        .run();
    } catch {
      // Lock expires automatically on TTL if release fails.
    }
  }

  async setMailCredentials(
    id: string,
    mail: Omit<MailCredentialsRecord, "updatedAt"> | null,
    now: string,
  ): Promise<void> {
    try {
      await this.db.batch([
        mailWriteStatement(this.db, id, mail, now),
        this.db.prepare("UPDATE accounts SET updated_at = ? WHERE id = ?").bind(now, id),
      ]);
    } catch {
      throw new NaviError("account_store_error", "could not store mail credentials", 500);
    }
  }
}
