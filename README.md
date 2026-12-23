<div align="center">
  <img src="./assets/icon.svg" width="96" height="96" alt="navi icon" />
  <h1>navi</h1>
  <p>Browserless LinkedIn session refresher and versioned session store writer for <a href="https://github.com/thisismissinglink/link"><strong>link</strong></a>.</p>

  <p>
    <a href="https://github.com/thisismissinglink/navi/actions/workflows/ci.yml"><img src="https://github.com/thisismissinglink/navi/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/thisismissinglink/navi/releases/tag/v2.0.0"><img src="https://img.shields.io/github/v/release/thisismissinglink/navi?color=6366F1&label=release" alt="Release" /></a>
    <img src="https://img.shields.io/badge/TypeScript-100%25-3178C6?logo=typescript&logoColor=white" alt="TypeScript 100%" />
    <img src="https://img.shields.io/badge/dependencies-0-10B981" alt="Zero Dependencies" />
    <img src="https://img.shields.io/badge/runtime-Edge%20Fetch-0EA5E9" alt="Edge Fetch runtime" />
    <img src="https://img.shields.io/badge/store-SQLite%20compatible-003B57?logo=sqlite&logoColor=white" alt="SQLite compatible store" />
  </p>
</div>

---

## Highlights

- **Browserless credential login** — talks to LinkedIn directly with the mobile UAS flow, validates the resulting cookies against `/voyager/api/me`, and publishes only sessions LinkedIn accepts.
- **Single writer, versioned pool** — `navi` is the only project that writes `session_versions`; `link` keeps reading the same store and picks up rotated sessions on its next pool sync.
- **Failed logins never erase a working session** — a checkpoint, CAPTCHA, MFA prompt, rejected password, or invalid cookie leaves the previous valid version untouched.
- **Credentials encrypted at rest** — LinkedIn passwords, optional TOTP secrets, and mail credentials are stored as AES-256-GCM ciphertext (`v1.<iv-b64>.<ciphertext-b64>`) with per-account, domain-separated AAD; the key lives only in the `NAVI_CREDENTIAL_KEY` secret.
- **Automatic challenge resolution** — validates the existing session before relogin, solves TOTP checkpoints when configured, and automatically polls configured mail providers (`gmail`, `outlook`, `fastmail`, `yahoo`, `icloud`, `zoho`, `jmap`, `http`) for email PIN challenges before falling back to manual resolution.
- **Zero runtime dependencies** — built on Web Standard APIs (`fetch`, `Request`, `Response`, `crypto.subtle`), with a minimal structural SQL contract instead of driver packages.
- **Two ways to renew** — an authenticated admin API for on-demand refreshes and a `scheduled` handler that sweeps enabled accounts on a cron (`0 */6 * * *` by default).
- **Metadata-only admin surface** — accounts and sessions return status metadata, never passwords, cookies, or tokens.

## Why "navi"?

Navi is Link's fairy companion in *The Legend of Zelda: Ocarina of Time* — a small helper that guides Link, points at what matters, and never replaces the hero. This project is that helper for `link`: it keeps the session pool fresh so the gateway can keep working.

## Architecture

```text
credentials in accounts (encrypted)
        │  scheduled sweep or admin refresh
        ▼
navi edge worker
  ├─ LinkedInAuthenticator (browserless UAS login + validate)
  └─ versioned session publisher
        │  atomic rotate: invalidate old valid row + insert new
        ▼
session_versions (shared SQLite-compatible store)
        │  link reads valid rows (read-only)
        ▼
link session pool
```

`navi` imports the browserless LinkedIn authentication layer from [`link`](https://github.com/thisismissinglink/link/tree/main/src/site) (`LinkedInAuthenticator`, `FetchHttpTransport`, the auth operation, and shared contracts/errors) and adapts it for credential-backed session provisioning.

## Data model

`navi` stores state across 4 SQLite-compatible tables:

1. **`accounts`** — account metadata, runtime status, pending encrypted challenges, and restriction cooldowns (`0002_accounts.sql`, `0003_challenges.sql`).
2. **`linkedin_credentials`** — 1:1 table storing encrypted LinkedIn login (`password_enc`) and optional encrypted TOTP secret (`totp_secret_enc`) (`0004_credentials_tables.sql`).
3. **`mail_credentials`** — 1:1 table storing mail provider metadata (`provider`, `email`, `host`, `port`) and encrypted authentication secret (`auth_enc`) for automatic email PIN resolution (`0004_credentials_tables.sql`).
4. **`session_versions`** — shared versioned session pool read by `link` (`0001_session_versions.sql`).

### Account catalog (`accounts`)

```sql
CREATE TABLE accounts (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_enc TEXT NOT NULL,      -- v1.<iv-b64>.<ciphertext-b64>, AES-256-GCM
  proxy TEXT,
  user_agent TEXT,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_refresh_at TEXT,
  last_error TEXT,
  totp_secret_enc TEXT,
  pending_challenge_enc TEXT,
  pending_challenge_type TEXT,
  pending_challenge_expires_at TEXT,
  cooldown_until TEXT,
  disabled_reason TEXT,
  next_eval_at TEXT,
  refresh_lock_until TEXT
);

CREATE INDEX accounts_enabled ON accounts(enabled);
```

- `id` maps directly to `session_id` in the shared session pool. Pass an existing id such as `acct-clysnelzum-01` when registering an account to rotate that pool entry in place; otherwise an `acct_<16 hex>` id is generated.
- `last_error` stores a short sanitized `code: message` string, never raw upstream response bodies.

### LinkedIn credentials (`linkedin_credentials`)

```sql
CREATE TABLE linkedin_credentials (
  account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  username TEXT NOT NULL UNIQUE,
  password_enc TEXT NOT NULL,      -- AAD: navi.account.v1:<account_id>
  totp_secret_enc TEXT,            -- AAD: navi.totp.v1:<account_id>
  updated_at TEXT NOT NULL
);
```

### Mail credentials (`mail_credentials`)

```sql
CREATE TABLE mail_credentials (
  account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  email TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  auth_enc TEXT NOT NULL,          -- AAD: navi.mail.v1:<account_id>
  updated_at TEXT NOT NULL
);
```

All secret blobs use a random 12-byte IV per write with AES-256-GCM and domain-separated associated data bound to `account_id`.

### Mail providers & server presets

| Provider | Default host | Default port | Default protocol | Notes |
| --- | --- | --- | --- | --- |
| `gmail` | `imap.gmail.com` | `993` | `gmail-rest` | REST over `fetch` (`gmail.googleapis.com`), optional IMAP fallback |
| `outlook` | `outlook.office365.com` | `993` | `graph-rest` | REST over `fetch` (`graph.microsoft.com`), optional IMAP fallback |
| `fastmail` | `imap.fastmail.com` | `993` | `jmap` | JMAP over `fetch` with `token` (`api.fastmail.com`), IMAP with `password` |
| `yahoo` | `imap.mail.yahoo.com` | `993` | `imap` | Requires runtime-injected `openSocket` (`TlsSocketOpener`) |
| `icloud` | `imap.mail.me.com` | `993` | `imap` | Requires runtime-injected `openSocket` (`TlsSocketOpener`) |
| `zoho` | `imap.zoho.com` | `993` | `imap` | Requires runtime-injected `openSocket` (`TlsSocketOpener`) |
| `jmap` | `localhost` | `443` | `jmap` | Custom HTTPS `session_url` over `fetch` |
| `http` | `localhost` | `443` | `http` | Custom HTTPS inbox `url` over `fetch` |

On an email PIN challenge during refresh, `navi` polls the configured provider for a 6-digit verification code sent after login started (4 attempts, 3.5 s apart). If a code arrives, it is submitted immediately; if not (or if mail fetch fails), the challenge is saved encrypted so it can be resolved manually via `POST /accounts/{id}/challenge`.

HTTP, JMAP, Gmail REST, and Graph REST providers run natively over Web Standard `fetch` everywhere. To enable IMAP-over-TLS (`:993`) in a given runtime, inject an optional `openSocket` (`TlsSocketOpener`) via `Env` or `buildRuntime(env, { openSocket })`.

### Session pool (`session_versions`)

The schema matches `link`'s SQLite session store:

```sql
CREATE TABLE session_versions (
  version_id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL,
  payload TEXT,
  valid INTEGER NOT NULL DEFAULT 1 CHECK (valid IN (0, 1)),
  imported_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  invalidated_at TEXT,
  CONSTRAINT session_versions_valid_payload CHECK (valid = 0 OR payload IS NOT NULL)
);

CREATE UNIQUE INDEX session_versions_one_valid
  ON session_versions(session_id) WHERE valid = 1;
```

Payload shape:

```json
{
  "id": "acct-clysnelzum-01",
  "li_at": "AQED...",
  "jsessionid": "ajax:1234567890",
  "bcookie": "\"v=2&...\"",
  "bscookie": "\"v=1&...\"",
  "proxy": "socks5://user:pass@host:1080",
  "user_agent": "Mozilla/5.0 ..."
}
```

Publish rules:

- identical payload → only `last_seen_at` moves;
- changed payload → the previous valid version is invalidated and a new version is inserted in one batch;
- a manually disabled session (`valid = 0`) stays disabled through its next version until explicitly re-enabled.

## HTTP API

All routes except `GET /healthz` and `GET /openapi.json` require `Authorization: Bearer <NAVI_ADMIN_TOKEN>`.

- Error responses follow **RFC 9457 Problem Details** (`application/problem+json; charset=utf-8`) with `type`, `title`, `status`, `code`, `detail`, `instance`, and optional `retry_after`.
- `401 Unauthorized` includes `WWW-Authenticate: Bearer realm="navi"`.
- Unsupported HTTP methods on matched paths return `405 Method Not Allowed` with an `Allow` header; `HEAD` and `OPTIONS` are supported on all matched resources.
- `429 Too Many Requests` (cooldown or upstream rate limit) includes a `Retry-After` header.
- JSON write requests validate `Content-Type: application/json` (`415 Unsupported Media Type` otherwise).

| Method | Path | Status | Purpose |
| --- | --- | --- | --- |
| `GET` | `/healthz` | `200` | Liveness check |
| `GET` | `/openapi.json` | `200` | OpenAPI 3.1.0 specification |
| `GET` | `/status` | `200` | Account (`total`, `enabled`, `with_totp`, `with_mail`, `pending_challenges`, `disabled`, `in_cooldown`) and valid-session counts |
| `GET` | `/accounts` | `200` | List accounts (metadata only) |
| `POST` | `/accounts` | `201` | Create an account and encrypt password, optional `totp_secret`, and optional `mail` (`Location: /accounts/{id}`) |
| `GET` | `/accounts/{id}` | `200` | Account metadata |
| `PATCH` | `/accounts/{id}` | `200` | Partially update username, password, `totp_secret`, `mail` (`null` clears), proxy, user agent, or `enabled` |
| `DELETE` | `/accounts/{id}` | `204` | Remove an account from the catalog (published session remains) |
| `GET` | `/accounts/{id}/mail` | `200` | Read mail provider metadata; pass `?verify=true&since_days=1` to test connectivity and check for a recent verification code |
| `PUT` | `/accounts/{id}/mail` | `200` | Set or replace encrypted mail credentials for automatic email PIN resolution |
| `DELETE` | `/accounts/{id}/mail` | `204` | Remove mail credentials for an account |
| `GET` | `/accounts/{id}/challenge` | `200` | Inspect an active pending sign-in challenge (`404` if none or expired) |
| `POST` | `/accounts/{id}/challenge` | `200` / `202` | Submit or poll a pending sign-in challenge (`{ code?, poll? }`) |
| `DELETE` | `/accounts/{id}/challenge` | `204` | Clear a pending challenge and cooldown |
| `GET` | `/sessions?valid=true` | `200` | List session version metadata (no payloads) |
| `GET` | `/sessions/{id}` | `200` | Latest session version metadata for `{id}` (no payload) |
| `PATCH` | `/sessions/{id}` | `200` | Enable or disable the latest version of a session (`{ "valid": boolean }`) |
| `POST` | `/admin/refresh/{id}` | `200` / `202` | Validate and refresh one account (`{ force? }`; `202` on pending challenge) |
| `POST` | `/admin/refresh/all` | `200` | Sweep every enabled account (`{ force? }`) |

### Add an account

```sh
curl -X POST "$NAVI_BASE_URL/accounts" \
  -H "Authorization: Bearer $NAVI_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "acct-01",
    "username": "user@example.com",
    "password": "your-linkedin-password",
    "proxy": "socks5://user:pass@host:1080",
    "user_agent": "Mozilla/5.0 ..."
  }'
```

### Verify mail credentials

```sh
curl "$NAVI_BASE_URL/accounts/acct-01/mail?verify=true&since_days=1" \
  -H "Authorization: Bearer $NAVI_ADMIN_TOKEN"
```

### Provision now

```sh
curl -X POST "$NAVI_BASE_URL/admin/refresh/acct-01" \
  -H "Authorization: Bearer $NAVI_ADMIN_TOKEN"
```

Successful refresh returns only metadata:

```json
{
  "result": {
    "status": "refreshed",
    "account_id": "acct-01",
    "session_id": "acct-01",
    "validation": {
      "valid": true,
      "member_id": "123456789",
      "fsd_profile_urn": "urn:li:fsd_profile:...",
      "public_identifier": "example",
      "full_name": "Example Name"
    },
    "published": { "kept": 0, "rotated": 1, "inserted": 1 }
  }
}
```

### Disable a session without deleting it

```sh
curl -X PATCH "$NAVI_BASE_URL/sessions/acct-01" \
  -H "Authorization: Bearer $NAVI_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"valid": false}'
```

## Deploying

`navi` exposes a Web Standard `fetch` handler and a `scheduled` event handler; it has no runtime-specific packages.

1. Create a SQLite-compatible database and apply [`migrations/`](./migrations/) in order (`0001_session_versions.sql` through `0006_refresh_lock.sql`). The session table is safe to apply over an existing `link` pool store.
2. Bind the database as `DB`. The binding must implement `prepare().bind()/.first()/.all()/.run()` and `batch()` (see [`src/db/types.ts`](./src/db/types.ts)).
3. Set secrets:
   - `NAVI_ADMIN_TOKEN` — bearer token for the admin API;
   - `NAVI_CREDENTIAL_KEY` — 32 random bytes as base64 or 64 hex chars (for example `openssl rand -base64 32`).
4. Optional per-account proxy egress:
   - Set `NAVI_PROXY_RELAY_URL` (and optional `NAVI_PROXY_RELAY_TOKEN`) to forward requests for accounts with a configured `proxy` through an HTTPS relay gateway (`POST { method, url, headers, body?, proxy }` → `{ status, headers, body }`), or inject a custom `proxyFetch` via `buildRuntime(env, { proxyFetch })`.
5. Set `NAVI_REFRESH_ENABLED=true` (or `false` to pause scheduled sweeps) and deploy the fetch/scheduled entrypoint with your edge runtime CLI.
6. Trigger a one-off refresh of each account, or let the scheduled sweep do it.

The scheduled sweep is sequential and refreshes enabled accounts on the configured cron (`0 */6 * * *` in the deployment config). One failure does not stop the others.

## Security notes

- The admin API is intended to be private: put it behind a secret path, IP allowlist, or access proxy in addition to the bearer token. Only `GET /healthz` and `GET /openapi.json` are unauthenticated.
- LinkedIn passwords are encrypted at rest and decrypted only inside a refresh attempt. The encryption key is provided by secret, not stored in the database.
- Passwords, cookies, tokens, and raw upstream error bodies are never returned by the API or written to logs.
- `proxy` is stored on the account and included in published session payloads for downstream consumers. When `NAVI_PROXY_RELAY_URL` or a runtime `proxyFetch` hook is configured, `navi` routes login/validation requests for that account through the configured proxy; otherwise it falls back to direct egress.
- If credential catalog and session pool share a database, database operators can read the encrypted credential column. Use a separate database or key-management boundary if that threat matters to you.
- Use accounts you own or are authorized to automate, and comply with LinkedIn's terms. Repeated password logins can trigger checkpoints, CAPTCHAs, MFA prompts, or rate limits.

## Limitations

- `navi` does not solve or bypass checkpoints, CAPTCHAs, or MFA. LinkedIn may return `login_challenge`; the account records the error and the previously published session remains intact.
- LinkedIn can change its login endpoints or response shape at any time; that is an upstream failure, not a session-store failure.
- Only one writer should sweep the pool at a time. The unique partial index prevents two valid versions, but concurrent refreshes for the same account may cause one attempt to fail with a store error.

## Credits

The browserless LinkedIn authentication flow, site contracts, and transport are adapted from [`link`](https://github.com/thisismissinglink/link). `navi` adds the credential catalog, encrypted storage, versioned session publisher, admin API, and scheduled refresh loop.
