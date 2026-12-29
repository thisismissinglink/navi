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

export interface AccountStore {
  list(): Promise<AccountRecord[]>;
  listEnabledIds(): Promise<number[]>;
  getStatusCounts(nowIso: string): Promise<AccountStatusCounts>;
  get(id: number): Promise<AccountRecord | null>;
  create(
    input: CreateAccountInput,
    encryptForId: (id: number) => Promise<EncryptedAccountSecrets>,
    now: string,
  ): Promise<AccountRecord>;
  update(id: number, patch: UpdateAccountPatch, now: string): Promise<AccountRecord | null>;
  remove(id: number): Promise<boolean>;
  markRefresh(id: number, mark: RefreshMark, now: string): Promise<void>;
  setPendingChallenge(
    id: number,
    pending: PendingChallengeRecord | null,
    now: string,
  ): Promise<void>;
  setDisabledState(
    id: number,
    state: DisabledStateRecord | null,
    now: string,
  ): Promise<void>;
  acquireRefreshLock(id: number, lockUntil: string, now: string): Promise<boolean>;
  releaseRefreshLock(id: number, lockUntil?: string): Promise<void>;
  updateAfterRefresh(id: number, patch: AccountRefreshUpdate, now: string): Promise<void>;
  setMailCredentials(
    id: number,
    mail: Omit<MailCredentialsRecord, "updatedAt"> | null,
    now: string,
  ): Promise<void>;
}
