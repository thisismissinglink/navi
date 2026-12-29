import type { PublishResult, SessionVersionMeta, StoredSession } from "./types.js";

/** Storage contract for the versioned session pool. */
export interface SessionStore {
  publish(sessions: StoredSession[]): Promise<PublishResult>;
  getValid(sessionId: string): Promise<StoredSession | null>;
  getLatestMeta(sessionId: string): Promise<SessionVersionMeta | null>;
  list(onlyValid?: boolean): Promise<SessionVersionMeta[]>;
  countValid(): Promise<number>;
  setValid(sessionId: string, valid: boolean): Promise<SessionVersionMeta>;
}
