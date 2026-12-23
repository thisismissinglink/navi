import type {
  AccountRecord,
  CreateAccountInput,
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
}
