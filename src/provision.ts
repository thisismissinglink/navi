import { accountAad, decryptSecret } from "./crypto.js";
import type { AccountRecord } from "./accounts/types.js";
import type { AccountStore } from "./accounts/store.js";
import { NaviError, toNaviError, toStoredError } from "./navi-error.js";
import type { PublishResult, Session } from "./sessions/types.js";
import type { SqlSessionStore } from "./sessions/sql.js";
import type {
  LoginResult,
  SiteAuthenticator,
  SiteCredentials,
} from "./site/contracts.js";

export interface ProvisionDeps {
  accounts: AccountStore;
  sessions: SqlSessionStore;
  authenticator: SiteAuthenticator;
  key: CryptoKey;
  now?: () => Date;
}

export interface ValidationSummary {
  valid: true;
  member_id?: string;
  fsd_profile_urn?: string;
  public_identifier?: string;
  full_name?: string;
}

export interface RefreshOutcome {
  account_id: string;
  session_id: string;
  validation: ValidationSummary;
  published: PublishResult;
}

export interface RefreshSummary {
  attempted: number;
  succeeded: number;
  failed: number;
  results: Array<{
    account_id: string;
    ok: boolean;
    error?: string;
    published?: PublishResult;
  }>;
}

function timestamp(deps: ProvisionDeps): string {
  return (deps.now?.() ?? new Date()).toISOString();
}

function validationSummary(account: Record<string, unknown>): ValidationSummary {
  const summary: ValidationSummary = { valid: true };
  for (const key of ["member_id", "fsd_profile_urn", "public_identifier", "full_name"] as const) {
    const value = account[key];
    if (typeof value === "string" && value !== "") summary[key] = value;
  }
  return summary;
}

function buildSession(account: AccountRecord, credentials: SiteCredentials): Session {
  const session: Session = {
    id: account.id,
    li_at: credentials.liAt,
    jsessionid: credentials.jsessionid,
  };
  if (credentials.bcookie) session.bcookie = credentials.bcookie;
  if (credentials.bscookie) session.bscookie = credentials.bscookie;
  if (account.proxy) session.proxy = account.proxy;
  const userAgent = account.userAgent ?? credentials.userAgent;
  if (userAgent) session.user_agent = userAgent;
  return session;
}

/**
 * Obtains a fresh cookie session for one account with the browserless flow,
 * validates it, and only then publishes it. A failed attempt never replaces
 * the previous stored session.
 */
export async function refreshAccount(
  deps: ProvisionDeps,
  account: AccountRecord,
): Promise<RefreshOutcome> {
  const now = timestamp(deps);
  let login: LoginResult;
  try {
    const password = await decryptSecret(deps.key, account.passwordEnc, accountAad(account.id));
    login = await deps.authenticator.login({
      username: account.username,
      password,
      ...(account.proxy ? { proxy: account.proxy } : {}),
      ...(account.userAgent ? { userAgent: account.userAgent } : {}),
    });
  } catch (error) {
    const navi = toNaviError(error);
    await deps.accounts.markRefresh(account.id, { ok: false, error: toStoredError(navi) }, now);
    throw navi;
  }

  let published: PublishResult;
  try {
    published = await deps.sessions.publish([buildSession(account, login.credentials)]);
  } catch (error) {
    const navi = toNaviError(error);
    await deps.accounts.markRefresh(account.id, { ok: false, error: toStoredError(navi) }, now);
    throw navi;
  }

  await deps.accounts.markRefresh(account.id, { ok: true }, now);
  return {
    account_id: account.id,
    session_id: account.id,
    validation: validationSummary(login.account),
    published,
  };
}

export async function refreshAccountById(
  deps: ProvisionDeps,
  accountId: string,
): Promise<RefreshOutcome> {
  const account = await deps.accounts.get(accountId);
  if (!account) throw new NaviError("account_not_found", "account not found", 404);
  if (!account.enabled) throw new NaviError("account_disabled", "account is disabled", 409);
  return refreshAccount(deps, account);
}

/** Cron/administrative sweep. One failure does not stop the others. */
export async function refreshAllAccounts(deps: ProvisionDeps): Promise<RefreshSummary> {
  const accounts = (await deps.accounts.list()).filter((account) => account.enabled);
  const summary: RefreshSummary = { attempted: 0, succeeded: 0, failed: 0, results: [] };
  for (const account of accounts) {
    summary.attempted++;
    try {
      const outcome = await refreshAccount(deps, account);
      summary.succeeded++;
      summary.results.push({
        account_id: account.id,
        ok: true,
        published: outcome.published,
      });
    } catch (error) {
      summary.failed++;
      summary.results.push({
        account_id: account.id,
        ok: false,
        error: toStoredError(error),
      });
    }
  }
  return summary;
}
