import {
  accountAad,
  challengeAad,
  decryptSecret,
  encryptSecret,
  mailAad,
  totpAad,
} from "./crypto.js";
import type { AccountRecord } from "./accounts/types.js";
import type { AccountStore } from "./accounts/store.js";
import {
  type MailAuthSecret,
  type MailCredentials,
  pollEmailCode,
  type TlsSocketOpener,
} from "./mail/index.js";
import { NaviError, toNaviError, toStoredError } from "./navi-error.js";
import type { PublishResult, Session } from "./sessions/types.js";
import type { SqlSessionStore } from "./sessions/sql.js";
import type { SiteCredentials } from "./site/contracts.js";
import {
  type AccountDisabledReason,
  AccountRestrictedError,
  type AuthFlowResult,
  type AuthOptions,
  type ChallengeKind,
  type ChallengeState,
  type LinkedInAuthenticator,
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
  sessions: SqlSessionStore;
  authenticator: LinkedInAuthenticator;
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

function buildSession(account: AccountRecord, credentials: SiteCredentials): Session {
  const session: Session = {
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

function sessionToCredentials(session: Session): SiteCredentials {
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

async function handleFlowOutcome(
  deps: ProvisionDeps,
  account: AccountRecord,
  flow: AuthFlowResult,
  nowIso: string,
): Promise<RefreshOutcome> {
  if (flow.status === "challenge") {
    const encrypted = await encryptSecret(
      deps.key,
      JSON.stringify(flow.challenge),
      challengeAad(account.id),
    );
    await deps.accounts.setPendingChallenge(
      account.id,
      {
        encrypted,
        type: flow.challenge.kind,
        expiresAt: flow.challenge.expiresAt,
      },
      nowIso,
    );
    await deps.accounts.markRefresh(
      account.id,
      { ok: false, error: `login_challenge (${flow.challenge.kind}): ${flow.message}`.slice(0, 300) },
      nowIso,
    );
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
    await deps.accounts.markRefresh(account.id, { ok: false, error: toStoredError(navi) }, nowIso);
    throw navi;
  }

  await deps.accounts.setPendingChallenge(account.id, null, nowIso);
  await deps.accounts.setDisabledState(account.id, null, nowIso);
  await deps.accounts.markRefresh(account.id, { ok: true }, nowIso);
  return {
    status: "refreshed",
    account_id: account.id,
    session_id: sessionIdFor(account),
    validation: validationSummary(flow.account),
    published,
  };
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
  const now = nowDate(deps);
  const nowIso = now.toISOString();

  if (!options.force && isAwaitingReevaluation(account, nowIso)) {
    const nextEvalAt = effectiveNextEvalAt(account)!;
    const untilMs = Date.parse(nextEvalAt);
    const retryAfter = Number.isFinite(untilMs)
      ? Math.max(1, Math.ceil((untilMs - now.getTime()) / 1000))
      : undefined;
    const reasonPrefix = account.disabledReason ? `${account.disabledReason}; ` : "";
    throw new NaviError(
      "account_cooldown",
      `${reasonPrefix}next evaluation scheduled for ${nextEvalAt}`,
      429,
      retryAfter,
    );
  }

  const lockUntil = new Date(now.getTime() + REFRESH_LOCK_TTL_MS).toISOString();
  const locked = await deps.accounts.acquireRefreshLock(account.id, lockUntil, nowIso);
  if (!locked) {
    throw new NaviError("refresh_in_progress", "account refresh is already in progress", 409);
  }

  try {
    const existing = await deps.sessions.getLatest(sessionIdFor(account));

    if (!options.force && existing) {
      try {
        const validated = await deps.authenticator.validate(
          sessionToCredentials(existing),
          account.proxy ?? existing.proxy,
        );
        const published = await deps.sessions.publish([existing]);
        await deps.accounts.setPendingChallenge(account.id, null, nowIso);
        await deps.accounts.setDisabledState(account.id, null, nowIso);
        await deps.accounts.markRefresh(account.id, { ok: true }, nowIso);
        return {
          status: "kept",
          account_id: account.id,
          session_id: sessionIdFor(account),
          validation: validationSummary(validated),
          published,
        };
      } catch {
        // Existing session is no longer accepted by LinkedIn; fall through to login.
      }
    }

    let flow: AuthFlowResult;
    try {
      const password = await decryptSecret(deps.key, account.passwordEnc, accountAad(account.id));
      const loginStartedAt = nowDate(deps);
      const authOpts: AuthOptions = { now: () => loginStartedAt };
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
            now: () => nowDate(deps),
          });
        }
      }
    } catch (error) {
      if (error instanceof AccountRestrictedError) {
        const nextEvalAt = computeNextEvalAt(error, now);
        await deps.accounts.setDisabledState(
          account.id,
          { reason: error.reason, nextEvalAt },
          nowIso,
        );
        await deps.accounts.setPendingChallenge(account.id, null, nowIso);
      }
      const navi = toNaviError(error);
      await deps.accounts.markRefresh(account.id, { ok: false, error: toStoredError(navi) }, nowIso);
      throw navi;
    }

    return await handleFlowOutcome(deps, account, flow, nowIso);
  } finally {
    await deps.accounts.releaseRefreshLock(account.id);
  }
}

export async function refreshAccountById(
  deps: ProvisionDeps,
  accountId: number,
  options: RefreshOptions = {},
): Promise<RefreshOutcome> {
  const account = await deps.accounts.get(accountId);
  if (!account) throw new NaviError("account_not_found", "account not found", 404);
  if (!account.enabled) throw new NaviError("account_disabled", "account is disabled", 409);
  return refreshAccount(deps, account, options);
}

export async function resolveAccountChallenge(
  deps: ProvisionDeps,
  accountId: number,
  input: ResolveChallengeInput,
): Promise<RefreshOutcome> {
  const account = await deps.accounts.get(accountId);
  if (!account) throw new NaviError("account_not_found", "account not found", 404);
  if (!account.enabled) throw new NaviError("account_disabled", "account is disabled", 409);
  if (!account.pendingChallengeEnc) {
    throw new NaviError("no_pending_challenge", "account has no pending sign-in challenge", 409);
  }

  const now = nowDate(deps);
  const nowIso = now.toISOString();

  if (account.pendingChallengeExpiresAt && account.pendingChallengeExpiresAt <= nowIso) {
    await deps.accounts.setPendingChallenge(account.id, null, nowIso);
    throw new NaviError("challenge_expired", "the pending sign-in challenge has expired", 422);
  }

  let pending: ChallengeState;
  try {
    const raw = await decryptSecret(deps.key, account.pendingChallengeEnc, challengeAad(account.id));
    pending = JSON.parse(raw) as ChallengeState;
  } catch {
    await deps.accounts.setPendingChallenge(account.id, null, nowIso);
    throw new NaviError("challenge_expired", "stored challenge state could not be loaded", 422);
  }

  const lockUntil = new Date(now.getTime() + REFRESH_LOCK_TTL_MS).toISOString();
  const locked = await deps.accounts.acquireRefreshLock(account.id, lockUntil, nowIso);
  if (!locked) {
    throw new NaviError("refresh_in_progress", "account refresh is already in progress", 409);
  }

  try {
    let flow: AuthFlowResult;
    try {
      const password = await decryptSecret(deps.key, account.passwordEnc, accountAad(account.id));
      const authOpts: AuthOptions = {
        pending,
        now: () => now,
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
          password,
          ...(account.proxy ? { proxy: account.proxy } : {}),
          ...(account.userAgent ? { userAgent: account.userAgent } : {}),
        },
        authOpts,
      );
    } catch (error) {
      if (error instanceof AccountRestrictedError) {
        const nextEvalAt = computeNextEvalAt(error, now);
        await deps.accounts.setDisabledState(
          account.id,
          { reason: error.reason, nextEvalAt },
          nowIso,
        );
        await deps.accounts.setPendingChallenge(account.id, null, nowIso);
      }
      const navi = toNaviError(error);
      if (navi.code === "challenge_expired") {
        await deps.accounts.setPendingChallenge(account.id, null, nowIso);
      }
      await deps.accounts.markRefresh(account.id, { ok: false, error: toStoredError(navi) }, nowIso);
      throw navi;
    }

    return await handleFlowOutcome(deps, account, flow, nowIso);
  } finally {
    await deps.accounts.releaseRefreshLock(account.id);
  }
}

export async function clearAccountChallenge(
  deps: ProvisionDeps,
  accountId: number,
): Promise<void> {
  const account = await deps.accounts.get(accountId);
  if (!account) throw new NaviError("account_not_found", "account not found", 404);
  const nowIso = nowDate(deps).toISOString();
  await deps.accounts.setPendingChallenge(account.id, null, nowIso);
  await deps.accounts.setDisabledState(account.id, null, nowIso);
}

/** Cron/administrative sweep. One failure or challenge does not stop the others. */
export async function refreshAllAccounts(
  deps: ProvisionDeps,
  options: RefreshOptions = {},
): Promise<RefreshSummary> {
  const nowIso = nowDate(deps).toISOString();
  const accounts = (await deps.accounts.list()).filter((account) => account.enabled);
  const summary: RefreshSummary = {
    attempted: 0,
    succeeded: 0,
    kept: 0,
    challenged: 0,
    skipped: 0,
    failed: 0,
    results: [],
  };

  for (const account of accounts) {
    if (!options.force && isAwaitingReevaluation(account, nowIso)) {
      const nextEvalAt = effectiveNextEvalAt(account)!;
      summary.skipped++;
      summary.results.push({
        account_id: account.id,
        ok: false,
        status: "skipped",
        ...(account.disabledReason ? { disabled_reason: account.disabledReason } : {}),
        next_eval_at: nextEvalAt,
        error: `${account.disabledReason ?? "account_cooldown"}: next evaluation at ${nextEvalAt}`,
      });
      continue;
    }

    summary.attempted++;
    try {
      const outcome = await refreshAccount(deps, account, options);
      if (outcome.status === "challenge") {
        summary.challenged++;
        summary.results.push({
          account_id: account.id,
          ok: false,
          status: "challenge",
          challenge: outcome.challenge,
        });
      } else if (outcome.status === "kept") {
        summary.succeeded++;
        summary.kept++;
        summary.results.push({
          account_id: account.id,
          ok: true,
          status: "kept",
          published: outcome.published,
        });
      } else {
        summary.succeeded++;
        summary.results.push({
          account_id: account.id,
          ok: true,
          status: "refreshed",
          published: outcome.published,
        });
      }
    } catch (error) {
      const navi = toNaviError(error);
      if (navi.code === "refresh_in_progress") {
        summary.skipped++;
        summary.results.push({
          account_id: account.id,
          ok: false,
          status: "skipped",
          error: toStoredError(navi),
        });
        continue;
      }
      summary.failed++;
      summary.results.push({
        account_id: account.id,
        ok: false,
        status: "failed",
        error: toStoredError(navi),
      });
    }
  }
  return summary;
}
