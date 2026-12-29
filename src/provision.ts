import {
  accountAad,
  challengeAad,
  decryptSecret,
  encryptSecret,
  mailAad,
  totpAad,
} from "./crypto.js";
import type { AccountRecord, AccountRefreshUpdate } from "./accounts/types.js";
import type { AccountStore } from "./accounts/store.js";
import {
  type MailAuthSecret,
  type MailCredentials,
  pollEmailCode,
  type TlsSocketOpener,
} from "./mail/index.js";
import { NaviError, toNaviError, toStoredError } from "./navi-error.js";
import type { SessionStore } from "./sessions/store.js";
import type { PublishResult, StoredSession } from "./sessions/types.js";
import type {
  AuthFlowResult,
  AuthOptions,
  ChallengeKind,
  ChallengeState,
  SiteAuthenticator,
  SiteCredentials,
} from "./site/contracts.js";
import {
  type AccountDisabledReason,
  AccountRestrictedError,
} from "./site/linkedin/authenticator.js";

const REFRESH_LOCK_TTL_MS = 2 * 60 * 1000;

const DEFAULT_NEXT_EVAL_MS: Record<AccountDisabledReason, number> = {
  temporarily_restricted: 6 * 60 * 60 * 1000,
  account_locked: 12 * 60 * 60 * 1000,
  account_disabled: 24 * 60 * 60 * 1000,
  account_suspended: 72 * 60 * 60 * 1000,
  account_hibernated: 72 * 60 * 60 * 1000,
};

export interface ProvisionDeps {
  accounts: AccountStore;
  sessions: SessionStore;
  authenticator: SiteAuthenticator;
  key: CryptoKey;
  now?: () => Date;
  openSocket?: TlsSocketOpener;
}

export interface ValidationSummary {
  valid: true;
  member_id?: string;
  fsd_profile_urn?: string;
  public_identifier?: string;
  full_name?: string;
}

export interface PendingChallengeSummary {
  type: ChallengeKind;
  expires_at: string;
  message: string;
}

export type RefreshOutcome =
  | {
      status: "refreshed" | "kept";
      account_id: number;
      session_id: string;
      validation: ValidationSummary;
      published: PublishResult;
    }
  | {
      status: "challenge";
      account_id: number;
      session_id: string;
      challenge: PendingChallengeSummary;
    };

export interface RefreshSummary {
  attempted: number;
  succeeded: number;
  kept: number;
  challenged: number;
  skipped: number;
  failed: number;
  results: Array<{
    account_id: number;
    ok: boolean;
    status: "refreshed" | "kept" | "challenge" | "skipped" | "failed";
    error?: string;
    disabled_reason?: string;
    next_eval_at?: string;
    challenge?: PendingChallengeSummary;
    published?: PublishResult;
  }>;
}

export interface RefreshOptions {
  force?: boolean;
}

export interface ResolveChallengeInput {
  code?: string;
  poll?: boolean;
}

class AccountCooldownError extends NaviError {
  constructor(
    readonly nextEvalAt: string,
    readonly disabledReason: string | undefined,
    retryAfter: number | undefined,
  ) {
    const reasonPrefix = disabledReason ? `${disabledReason}; ` : "";
    super(
      "account_cooldown",
      `${reasonPrefix}next evaluation scheduled for ${nextEvalAt}`,
      429,
      retryAfter,
    );
  }
}

function nowDate(deps: ProvisionDeps): Date {
  return deps.now?.() ?? new Date();
}

function validationSummary(account: Record<string, unknown>): ValidationSummary {
  const summary: ValidationSummary = { valid: true };
  for (const key of ["member_id", "fsd_profile_urn", "public_identifier", "full_name"] as const) {
    const value = account[key];
    if (typeof value === "string" && value !== "") summary[key] = value;
  }
  return summary;
}

function sessionIdFor(account: AccountRecord): string {
  return String(account.id);
}

function buildSession(account: AccountRecord, credentials: SiteCredentials): StoredSession {
  const session: StoredSession = {
    id: sessionIdFor(account),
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

function sessionToCredentials(session: StoredSession): SiteCredentials {
  const creds: SiteCredentials = {
    liAt: session.li_at,
    jsessionid: session.jsessionid,
  };
  if (session.bcookie) creds.bcookie = session.bcookie;
  if (session.bscookie) creds.bscookie = session.bscookie;
  if (session.user_agent) creds.userAgent = session.user_agent;
  return creds;
}

function effectiveNextEvalAt(account: AccountRecord): string | undefined {
  return account.nextEvalAt ?? account.cooldownUntil;
}

function isAwaitingReevaluation(account: AccountRecord, nowIso: string): boolean {
  const nextEvalAt = effectiveNextEvalAt(account);
  return Boolean(nextEvalAt && nextEvalAt > nowIso);
}

function computeNextEvalAt(error: AccountRestrictedError, now: Date): string {
  if (error.liftAt) {
    const parsed = Date.parse(error.liftAt);
    if (Number.isFinite(parsed) && parsed > now.getTime()) {
      return new Date(parsed).toISOString();
    }
  }
  const delayMs = DEFAULT_NEXT_EVAL_MS[error.reason] ?? DEFAULT_NEXT_EVAL_MS.temporarily_restricted;
  return new Date(now.getTime() + delayMs).toISOString();
}

async function acquireOwnedRefreshLock(deps: ProvisionDeps, accountId: number): Promise<string> {
  const lockStart = nowDate(deps);
  const lockStartIso = lockStart.toISOString();
  const lockUntil = new Date(lockStart.getTime() + REFRESH_LOCK_TTL_MS).toISOString();
  const locked = await deps.accounts.acquireRefreshLock(accountId, lockUntil, lockStartIso);
  if (!locked) {
    const existing = await deps.accounts.get(accountId);
    if (!existing) throw new NaviError("account_not_found", "account not found", 404);
    throw new NaviError("refresh_in_progress", "account refresh is already in progress", 409);
  }
  return lockUntil;
}

async function applyBestEffortRefreshUpdate(
  deps: ProvisionDeps,
  accountId: number,
  patch: AccountRefreshUpdate,
  nowIso: string,
  markLockReleased: () => void,
): Promise<void> {
  try {
    await deps.accounts.updateAfterRefresh(accountId, patch, nowIso);
    if (patch.releaseLockUntil !== undefined) markLockReleased();
  } catch {
    // A bookkeeping failure must not hide the provisioning outcome.
  }
}

async function handleFlowOutcome(
  deps: ProvisionDeps,
  account: AccountRecord,
  flow: AuthFlowResult,
  lockUntil: string,
  markLockReleased: () => void,
): Promise<RefreshOutcome> {
  if (flow.status === "challenge") {
    const encrypted = await encryptSecret(
      deps.key,
      JSON.stringify(flow.challenge),
      challengeAad(account.id),
    );
    const doneIso = nowDate(deps).toISOString();
    await deps.accounts.updateAfterRefresh(
      account.id,
      {
        lastRefreshAt: doneIso,
        lastError: `login_challenge (${flow.challenge.kind}): ${flow.message}`.slice(0, 300),
        pendingChallenge: {
          encrypted,
          type: flow.challenge.kind,
          expiresAt: flow.challenge.expiresAt,
        },
        disabledState: null,
        releaseLockUntil: lockUntil,
      },
      doneIso,
    );
    markLockReleased();
    return {
      status: "challenge",
      account_id: account.id,
      session_id: sessionIdFor(account),
      challenge: {
        type: flow.challenge.kind,
        expires_at: flow.challenge.expiresAt,
        message: flow.message,
      },
    };
  }

  let published: PublishResult;
  try {
    published = await deps.sessions.publish([buildSession(account, flow.credentials)]);
  } catch (error) {
    const navi = toNaviError(error);
    const errIso = nowDate(deps).toISOString();
    await applyBestEffortRefreshUpdate(
      deps,
      account.id,
      {
        lastRefreshAt: errIso,
        lastError: toStoredError(navi),
        releaseLockUntil: lockUntil,
      },
      errIso,
      markLockReleased,
    );
    throw navi;
  }

  const doneIso = nowDate(deps).toISOString();
  await deps.accounts.updateAfterRefresh(
    account.id,
    {
      lastRefreshAt: doneIso,
      lastError: null,
      pendingChallenge: null,
      disabledState: null,
      releaseLockUntil: lockUntil,
    },
    doneIso,
  );
  markLockReleased();
  return {
    status: "refreshed",
    account_id: account.id,
    session_id: sessionIdFor(account),
    validation: validationSummary(flow.account),
    published,
  };
}

async function refreshLockedAccount(
  deps: ProvisionDeps,
  account: AccountRecord,
  lockUntil: string,
  options: RefreshOptions,
  markLockReleased: () => void,
): Promise<RefreshOutcome> {
  const checkNow = nowDate(deps);
  const checkNowIso = checkNow.toISOString();

  if (!options.force && isAwaitingReevaluation(account, checkNowIso)) {
    const nextEvalAt = effectiveNextEvalAt(account)!;
    const untilMs = Date.parse(nextEvalAt);
    const retryAfter = Number.isFinite(untilMs)
      ? Math.max(1, Math.ceil((untilMs - checkNow.getTime()) / 1000))
      : undefined;
    throw new AccountCooldownError(nextEvalAt, account.disabledReason, retryAfter);
  }

  const existing = await deps.sessions.getValid(sessionIdFor(account));

  if (!options.force && existing) {
    let validated: Record<string, unknown> | null = null;
    try {
      validated = await deps.authenticator.validate(
        sessionToCredentials(existing),
        account.proxy ?? existing.proxy,
      );
    } catch {
      // Existing session is no longer accepted by LinkedIn; fall through to login.
    }

    if (validated !== null) {
      let sessionToPublish: StoredSession = existing;
      if (account.proxy !== existing.proxy || account.userAgent !== existing.user_agent) {
        const updatedSession: StoredSession = {
          id: existing.id,
          li_at: existing.li_at,
          jsessionid: existing.jsessionid,
          ...(existing.bcookie ? { bcookie: existing.bcookie } : {}),
          ...(existing.bscookie ? { bscookie: existing.bscookie } : {}),
          ...(account.proxy !== undefined ? { proxy: account.proxy } : {}),
          ...(account.userAgent !== undefined ? { user_agent: account.userAgent } : {}),
        };
        sessionToPublish = updatedSession;
      }

      let published: PublishResult;
      try {
        published = await deps.sessions.publish([sessionToPublish]);
      } catch (error) {
        const navi = toNaviError(error);
        const errIso = nowDate(deps).toISOString();
        await applyBestEffortRefreshUpdate(
          deps,
          account.id,
          {
            lastRefreshAt: errIso,
            lastError: toStoredError(navi),
            releaseLockUntil: lockUntil,
          },
          errIso,
          markLockReleased,
        );
        throw navi;
      }

      const doneIso = nowDate(deps).toISOString();
      await deps.accounts.updateAfterRefresh(
        account.id,
        {
          lastRefreshAt: doneIso,
          lastError: null,
          pendingChallenge: null,
          disabledState: null,
          releaseLockUntil: lockUntil,
        },
        doneIso,
      );
      markLockReleased();
      return {
        status: "kept",
        account_id: account.id,
        session_id: sessionIdFor(account),
        validation: validationSummary(validated),
        published,
      };
    }
  }

  let flow: AuthFlowResult;
  try {
    const password = await decryptSecret(deps.key, account.passwordEnc, accountAad(account.id));
    const loginStartedAt = nowDate(deps);
    const authOpts: AuthOptions = { now: () => nowDate(deps) };
    if (account.totpSecretEnc) {
      authOpts.totpSecret = await decryptSecret(
        deps.key,
        account.totpSecretEnc,
        totpAad(account.id),
      );
    }
    if (existing && (existing.bcookie || existing.bscookie)) {
      authOpts.device = {
        ...(existing.bcookie ? { bcookie: existing.bcookie } : {}),
        ...(existing.bscookie ? { bscookie: existing.bscookie } : {}),
      };
    }
    const loginInput = {
      username: account.username,
      password,
      ...(account.proxy ? { proxy: account.proxy } : {}),
      ...(account.userAgent ? { userAgent: account.userAgent } : {}),
    };
    flow = await deps.authenticator.authenticate(loginInput, authOpts);

    if (
      flow.status === "challenge" &&
      (flow.challenge.kind === "email" || flow.challenge.kind === "unknown") &&
      account.mail
    ) {
      let code: string | null = null;
      try {
        const rawAuth = await decryptSecret(
          deps.key,
          account.mail.authEnc,
          mailAad(account.id),
        );
        const auth = JSON.parse(rawAuth) as MailAuthSecret;
        const mailCreds: MailCredentials = {
          provider: account.mail.provider,
          email: account.mail.email,
          host: account.mail.host,
          port: account.mail.port,
          auth,
        };
        code = await pollEmailCode(
          mailCreds,
          { to: mailCreds.email, since: loginStartedAt },
          { attempts: 4, delayMs: 3500, openSocket: deps.openSocket },
        );
      } catch {
        // Mail decryption or fetch failed; fall through to save the pending challenge.
      }
      if (code) {
        flow = await deps.authenticator.authenticate(loginInput, {
          pending: flow.challenge,
          code,
          ...(authOpts.totpSecret !== undefined ? { totpSecret: authOpts.totpSecret } : {}),
          ...(authOpts.device !== undefined ? { device: authOpts.device } : {}),
          now: () => nowDate(deps),
        });
      }
    }
  } catch (error) {
    const errNow = nowDate(deps);
    const errIso = errNow.toISOString();
    const navi = toNaviError(error);
    const patch: AccountRefreshUpdate = {
      lastRefreshAt: errIso,
      lastError: toStoredError(navi),
      releaseLockUntil: lockUntil,
    };
    if (error instanceof AccountRestrictedError) {
      patch.disabledState = {
        reason: error.reason,
        nextEvalAt: computeNextEvalAt(error, errNow),
      };
      patch.pendingChallenge = null;
    }
    await applyBestEffortRefreshUpdate(deps, account.id, patch, errIso, markLockReleased);
    throw navi;
  }

  return await handleFlowOutcome(deps, account, flow, lockUntil, markLockReleased);
}

/**
 * Validates the currently stored session first (unless force=true) to avoid
 * unnecessary logins. Only runs the browserless login flow when the stored
 * session is missing, invalid, or force=true. A failed or challenged attempt
 * never replaces the previous valid session.
 */
export async function refreshAccount(
  deps: ProvisionDeps,
  account: AccountRecord,
  options: RefreshOptions = {},
): Promise<RefreshOutcome> {
  return refreshAccountById(deps, account.id, options);
}

export async function refreshAccountById(
  deps: ProvisionDeps,
  accountId: number,
  options: RefreshOptions = {},
): Promise<RefreshOutcome> {
  const lockUntil = await acquireOwnedRefreshLock(deps, accountId);
  let lockReleased = false;
  const markLockReleased = () => {
    lockReleased = true;
  };

  try {
    const account = await deps.accounts.get(accountId);
    if (!account) throw new NaviError("account_not_found", "account not found", 404);
    if (!account.enabled) throw new NaviError("account_disabled", "account is disabled", 409);
    return await refreshLockedAccount(deps, account, lockUntil, options, markLockReleased);
  } finally {
    if (!lockReleased) {
      await deps.accounts.releaseRefreshLock(accountId, lockUntil);
    }
  }
}

export async function resolveAccountChallenge(
  deps: ProvisionDeps,
  accountId: number,
  input: ResolveChallengeInput,
): Promise<RefreshOutcome> {
  const lockUntil = await acquireOwnedRefreshLock(deps, accountId);
  let lockReleased = false;
  const markLockReleased = () => {
    lockReleased = true;
  };

  try {
    const account = await deps.accounts.get(accountId);
    if (!account) throw new NaviError("account_not_found", "account not found", 404);
    if (!account.enabled) throw new NaviError("account_disabled", "account is disabled", 409);
    if (!account.pendingChallengeEnc) {
      throw new NaviError("no_pending_challenge", "account has no pending sign-in challenge", 409);
    }

    const checkNowIso = nowDate(deps).toISOString();
    if (account.pendingChallengeExpiresAt && account.pendingChallengeExpiresAt <= checkNowIso) {
      await deps.accounts.updateAfterRefresh(
        account.id,
        { pendingChallenge: null, releaseLockUntil: lockUntil },
        checkNowIso,
      );
      markLockReleased();
      throw new NaviError("challenge_expired", "the pending sign-in challenge has expired", 422);
    }

    let pending: ChallengeState;
    try {
      const raw = await decryptSecret(
        deps.key,
        account.pendingChallengeEnc,
        challengeAad(account.id),
      );
      pending = JSON.parse(raw) as ChallengeState;
    } catch {
      const errIso = nowDate(deps).toISOString();
      await deps.accounts.updateAfterRefresh(
        account.id,
        { pendingChallenge: null, releaseLockUntil: lockUntil },
        errIso,
      );
      markLockReleased();
      throw new NaviError("challenge_expired", "stored challenge state could not be loaded", 422);
    }

    let flow: AuthFlowResult;
    try {
      const authOpts: AuthOptions = {
        pending,
        now: () => nowDate(deps),
        ...(input.code !== undefined ? { code: input.code } : {}),
        ...(input.poll !== undefined ? { poll: input.poll } : {}),
      };
      if (account.totpSecretEnc && !input.code && !input.poll) {
        authOpts.totpSecret = await decryptSecret(
          deps.key,
          account.totpSecretEnc,
          totpAad(account.id),
        );
      }
      flow = await deps.authenticator.authenticate(
        {
          username: account.username,
          password: "",
          ...(account.proxy ? { proxy: account.proxy } : {}),
          ...(account.userAgent ? { userAgent: account.userAgent } : {}),
        },
        authOpts,
      );
    } catch (error) {
      const errNow = nowDate(deps);
      const errIso = errNow.toISOString();
      const navi = toNaviError(error);
      const patch: AccountRefreshUpdate = {
        lastRefreshAt: errIso,
        lastError: toStoredError(navi),
        releaseLockUntil: lockUntil,
      };
      if (error instanceof AccountRestrictedError) {
        patch.disabledState = {
          reason: error.reason,
          nextEvalAt: computeNextEvalAt(error, errNow),
        };
        patch.pendingChallenge = null;
      } else if (navi.code === "challenge_expired") {
        patch.pendingChallenge = null;
      }
      await applyBestEffortRefreshUpdate(deps, account.id, patch, errIso, markLockReleased);
      throw navi;
    }

    return await handleFlowOutcome(deps, account, flow, lockUntil, markLockReleased);
  } finally {
    if (!lockReleased) {
      await deps.accounts.releaseRefreshLock(accountId, lockUntil);
    }
  }
}

export async function clearAccountChallenge(
  deps: ProvisionDeps,
  accountId: number,
): Promise<void> {
  const lockUntil = await acquireOwnedRefreshLock(deps, accountId);
  let lockReleased = false;
  try {
    const account = await deps.accounts.get(accountId);
    if (!account) throw new NaviError("account_not_found", "account not found", 404);
    const nowIso = nowDate(deps).toISOString();
    await deps.accounts.updateAfterRefresh(
      account.id,
      {
        pendingChallenge: null,
        disabledState: null,
        releaseLockUntil: lockUntil,
      },
      nowIso,
    );
    lockReleased = true;
  } finally {
    if (!lockReleased) {
      await deps.accounts.releaseRefreshLock(accountId, lockUntil);
    }
  }
}

/** Cron/administrative sweep. One failure or challenge does not stop the others. */
export async function refreshAllAccounts(
  deps: ProvisionDeps,
  options: RefreshOptions = {},
): Promise<RefreshSummary> {
  const ids = await deps.accounts.listEnabledIds();
  const summary: RefreshSummary = {
    attempted: 0,
    succeeded: 0,
    kept: 0,
    challenged: 0,
    skipped: 0,
    failed: 0,
    results: [],
  };

  for (const id of ids) {
    summary.attempted++;
    try {
      const outcome = await refreshAccountById(deps, id, options);
      if (outcome.status === "challenge") {
        summary.challenged++;
        summary.results.push({
          account_id: id,
          ok: false,
          status: "challenge",
          challenge: outcome.challenge,
        });
      } else if (outcome.status === "kept") {
        summary.succeeded++;
        summary.kept++;
        summary.results.push({
          account_id: id,
          ok: true,
          status: "kept",
          published: outcome.published,
        });
      } else {
        summary.succeeded++;
        summary.results.push({
          account_id: id,
          ok: true,
          status: "refreshed",
          published: outcome.published,
        });
      }
    } catch (error) {
      if (error instanceof AccountCooldownError) {
        summary.attempted--;
        summary.skipped++;
        summary.results.push({
          account_id: id,
          ok: false,
          status: "skipped",
          ...(error.disabledReason ? { disabled_reason: error.disabledReason } : {}),
          next_eval_at: error.nextEvalAt,
          error: `${error.disabledReason ?? "account_cooldown"}: next evaluation at ${error.nextEvalAt}`,
        });
        continue;
      }
      const navi = toNaviError(error);
      if (
        navi.code === "refresh_in_progress" ||
        navi.code === "account_disabled" ||
        navi.code === "account_not_found"
      ) {
        if (navi.code !== "refresh_in_progress") {
          summary.attempted--;
        }
        summary.skipped++;
        summary.results.push({
          account_id: id,
          ok: false,
          status: "skipped",
          error: toStoredError(navi),
        });
        continue;
      }
      summary.failed++;
      summary.results.push({
        account_id: id,
        ok: false,
        status: "failed",
        error: toStoredError(navi),
      });
    }
  }
  return summary;
}
