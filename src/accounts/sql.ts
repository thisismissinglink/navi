import type { SqlDatabaseLike } from "../db/types.js";
import { NaviError } from "../navi-error.js";
import { newAccountId } from "./id.js";
import type { AccountStore } from "./store.js";
import type {
  AccountRecord,
  CreateAccountInput,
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
}

function fromRow(row: AccountRow): AccountRecord {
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
  };
}

export class SqlAccountStore implements AccountStore {
  constructor(private readonly db: SqlDatabaseLike) {}

  async list(): Promise<AccountRecord[]> {
    try {
      const result = await this.db
        .prepare("SELECT * FROM accounts ORDER BY created_at ASC")
        .all<AccountRow>();
      return (result.results ?? []).map(fromRow);
    } catch {
      throw new NaviError("account_store_error", "could not list accounts", 500);
    }
  }

  async get(id: string): Promise<AccountRecord | null> {
    try {
      const row = await this.db
        .prepare("SELECT * FROM accounts WHERE id = ?")
        .bind(id)
        .first<AccountRow>();
      return row ? fromRow(row) : null;
    } catch {
      throw new NaviError("account_store_error", "could not read the account", 500);
    }
  }

  async create(input: CreateAccountInput, now: string): Promise<AccountRecord> {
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
    };
    try {
      await this.db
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
        )
        .run();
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
    if ((await this.get(id)) === null) return null;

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
    try {
      await this.db
        .prepare(`UPDATE accounts SET ${sets.join(", ")} WHERE id = ?`)
        .bind(...values)
        .run();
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
      const result = await this.db.prepare("DELETE FROM accounts WHERE id = ?").bind(id).run();
      return (result.meta?.changes ?? 0) > 0;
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
        .prepare("UPDATE accounts SET cooldown_until = ?, updated_at = ? WHERE id = ?")
        .bind(until, now, id)
        .run();
    } catch {
      throw new NaviError("account_store_error", "could not store the account cooldown", 500);
    }
  }
}
