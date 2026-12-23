import type {
  AccountRecord,
  CreateAccountInput,
  DisabledStateRecord,
  MailCredentialsRecord,
  PendingChallengeRecord,
  RefreshMark,
  UpdateAccountPatch,
} from "./types.js";

export interface AccountStore {
  list(): Promise<AccountRecord[]>;
  get(id: string): Promise<AccountRecord | null>;
  create(input: CreateAccountInput, now: string): Promise<AccountRecord>;
  update(id: string, patch: UpdateAccountPatch, now: string): Promise<AccountRecord | null>;
  remove(id: string): Promise<boolean>;
  markRefresh(id: string, mark: RefreshMark, now: string): Promise<void>;
  setPendingChallenge(
    id: string,
    pending: PendingChallengeRecord | null,
    now: string,
  ): Promise<void>;
  setCooldown(id: string, until: string | null, now: string): Promise<void>;
  setDisabledState(
    id: string,
    state: DisabledStateRecord | null,
    now: string,
  ): Promise<void>;
  acquireRefreshLock(id: string, lockUntil: string, now: string): Promise<boolean>;
  releaseRefreshLock(id: string): Promise<void>;
  setMailCredentials(
    id: string,
    mail: Omit<MailCredentialsRecord, "updatedAt"> | null,
    now: string,
  ): Promise<void>;
}
