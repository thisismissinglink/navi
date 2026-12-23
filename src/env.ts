import type { SqlDatabaseLike } from "./db/types.js";
import type { TlsSocketOpener } from "./mail/contracts.js";

export interface Env {
  DB: SqlDatabaseLike;
  NAVI_ADMIN_TOKEN: string;
  NAVI_CREDENTIAL_KEY: string;
  NAVI_REFRESH_ENABLED?: string;
  NAVI_LINKEDIN_BASE_URL?: string;
  openSocket?: TlsSocketOpener;
}

export interface ScheduledEventLike {
  scheduledTime: number;
  cron: string;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
}
