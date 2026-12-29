# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.1.0] - 2026-12-29

### Added

- **Shared SSRF & network guard** (`src/net/url-guard.ts`, `src/util/bytes.ts`): centralizes public host/URL/proxy validation with full IPv6 expansion (`::/96`, `::ffff:0:0/96`, `64:ff9b::/96`, `fc00::/7`, `fe80::/10`, `ff00::/8`, loopback, metadata), WHATWG host canonicalization for non-canonical IPv4/IPv6 aliases (including `socks5://`), control-character rejection, and chunked/strict Base64 helpers.
- **Modular HTTP, LinkedIn, mail, and session boundaries**:
  - Split `src/app.ts` into `src/http/auth.ts`, `src/http/problem.ts`, and `src/http/validation.ts`.
  - Split `src/site/linkedin/authenticator.ts` into `src/site/linkedin/cookies.ts`, `src/site/linkedin/forms.ts`, and `src/site/linkedin/restrictions.ts`.
  - Added `SessionStore` interface (`src/sessions/store.ts`), aligned `SiteAuthenticator` (`src/site/contracts.ts`), and extracted shared mail HTTP/OAuth utilities (`src/mail/http-utils.ts`).
- **OAuth2 & JMAP session caching** (`src/mail/http-utils.ts`, `src/mail/providers/gmail.ts`, `src/mail/providers/outlook.ts`, `src/mail/providers/jmap.ts`): caches short-lived OAuth access tokens (with automatic eviction and retry on `401`) and JMAP sessions to cut subrequests during PIN polling.

### Changed

- **Performance & resource efficiency**:
  - Added isolate-level `CryptoKey` caching and fast-path routing for `/healthz` and `/openapi.json` (`src/index.ts`), precomputed SHA-256 Bearer token digest (`src/http/auth.ts`), and module-level OpenAPI spec caching (`src/openapi.ts`).
  - Replaced full-table memory loads on `GET /status` with SQL aggregation (`AccountStore.getStatusCounts` + `SessionStore.countValid`), switched `refreshAllAccounts` to indexed `listEnabledIds()`, and batched post-refresh account updates into a single `updateAfterRefresh()` SQL statement (`src/accounts/sql.ts`, `src/sessions/sql.ts`, `src/provision.ts`).
  - Enforced incremental streaming byte limits on JSON request bodies (`src/http/problem.ts`) and explicit `res.body?.cancel()` on oversized/errored upstream responses (`src/site/fetch-transport.ts`, `src/mail/http-utils.ts`) to prevent Cloudflare Workers stream leaks.
  - Pruned ~450 lines of unused LinkedIn operation/contract helpers (`src/site/linkedin/common.ts`, `src/site/contracts.ts`).
- **OpenAPI 3.1.0 & API alignment** (`src/openapi.ts`, `src/app.ts`):
  - Updated `/sessions/{id}` to accept valid string `session_id`s (`^[A-Za-z0-9._:-]{1,128}$`) matching `link`'s store in addition to positive integers.
  - Added concrete `RefreshResult`, `RefreshAllSummary`, and `ChallengeResult` schemas, missing error status codes (`400`, `403`, `405`, `409`, `413`, `415`, `422`, `429`, `500`, `502`, `504`), field length/port bounds, and `challenge.type` enum.
  - Propagated updated `account.proxy` / `account.user_agent` on `"kept"` session refreshes and filtered expired `pending_challenge` metadata consistently across all account endpoints.

### Fixed

- **Concurrency & provisioning races** (`src/provision.ts`, `src/accounts/sql.ts`, `src/sessions/sql.ts`):
  - Scoped refresh lock releases to lock ownership (`WHERE id = ? AND refresh_lock_until = ?`), acquired locks before reading fresh account state across refresh/challenge/clear flows, and distinguished deleted accounts (`404`) from active locks (`409`).
  - Isolated `authenticator.validate()` from downstream DB writes so D1 failures no longer trigger unnecessary credential logins; passed `totpSecret` and `device` on follow-up `authenticate()` after auto email-PIN resolution; avoided decrypting passwords during challenge resolution; cleared stale `disabled_reason`/`next_eval_at` when `force=true` reaches a challenge.
  - Eliminated `SqlAccountStore.update()` TOCTOU races across `accounts` and `linkedin_credentials`, narrowed duplicate-username detection to `UNIQUE constraint failed`, checked missing-account writes in `setMailCredentials()`, and hardened `SqlSessionStore.publish()`/`setValid()` against concurrent rotation collisions.
- **Security & error hygiene** (`src/index.ts`, `src/errors.ts`, `src/navi-error.ts`, `src/http/`, `src/crypto.ts`, `src/totp.ts`):
  - Sanitized `configError`, `toLinkError`, and `toNaviError` so internal DB/config errors never leak and arbitrary `"timeout"` messages are not misclassified as `504`.
  - Trimmed `NAVI_ADMIN_TOKEN`, supported RFC 9110 case-insensitive `Bearer` schemes, fixed `HEAD /accounts/{id}/mail?verify=true` to validate `since_days` without triggering outbound mail checks, and mapped upstream mail failures/timeouts to `502`/`504`.
  - Fixed `decryptSecret` for encrypted empty strings (`ciphertext.length < 16`) with fatal UTF-8 decoding and strict Base64/Base64URL validation; rejected `otpauth://hotp/` and unsupported TOTP parameters/trailing base32 bits.
- **Mail providers & PIN parser** (`src/mail/`):
  - Prevented IMAP CRLF command injection, fixed per-session `TextDecoder`, RFC 3501 `{N}` literal framing, zero-byte literals, nested `multipart/*` decoding, timezone-safe `UID SEARCH SINCE`, read-only `EXAMINE INBOX`, and abortable socket timeouts.
  - Added `safeMailFetch` (`redirect: "manual"` + revalidation) in HTTP/JMAP providers, JMAP `apiUrl` origin/SSRF validation, recursive MIME traversal in Gmail, `$filter=receivedDateTime ge ...` in Outlook, strict `isLinkedInSender` domain verification, and multilingual/quoted-printable/HTML-entity PIN extraction.
- **LinkedIn transport, cookies, forms & challenges** (`src/site/`):
  - Preserved multi-value `Set-Cookie` headers (`getSetCookie()`), supported RFC 6265 cookie names (`_`, `-`), handled `Max-Age=0`/`"delete me"` deletions, and made `getRaw()` consistent with `toCookieHeader()`.
  - Fixed TOTP boundary waiting (`remaining` seconds + abortable sleep + fresh clock), `Retry-After` parsing on `429`/`999`, `extractMe` `plainId: null`, `data-*` attribute collisions and hidden-field collection in `forms.ts`, restriction redirect short-circuiting and `JSESSIONID` checks in `sendFollowing`, and calendar date validation in `restrictions.ts`.

## [2.0.0] - 2026-12-22

### Added

- **OpenAPI 3.1.0 specification** (`GET /openapi.json`, `src/openapi.ts`): exposes the full machine-readable API contract, Bearer security scheme, and RFC 9457 error schema.
- **Per-account concurrency lock** (`migrations/0006_refresh_lock.sql`, `src/accounts/sql.ts`, `src/provision.ts`): atomic `refresh_lock_until` lease prevents overlapping cron and manual refresh calls for the same account (`409 Conflict` on direct calls; cleanly skipped on sweeps).
- **Per-account proxy egress relay** (`src/site/fetch-transport.ts`, `src/env.ts`, `src/index.ts`): supports an injected `proxyFetch` hook or HTTPS relay gateway (`NAVI_PROXY_RELAY_URL` + optional `NAVI_PROXY_RELAY_TOKEN`) whenever an account configures `proxy`, falling back to direct `fetch` when unset.
- **Disabled / restricted account detection & re-evaluation scheduling** (`migrations/0005_account_disabled.sql`, `src/site/linkedin/authenticator.ts`, `src/provision.ts`, `src/accounts/`):
  - Detects disabled, locked, suspended, hibernated, and temporarily restricted accounts across both UAS login responses and web checkpoint pages (English/Spanish copy, URLs, and embedded JSON timestamps).
  - Extracts explicit lift dates and relative retry durations (e.g., `"try again in 24 hours"`), falling back to per-reason intervals (`6h` restricted, `12h` locked, `24h` disabled, `72h` suspended/hibernated).
  - Persists `disabled_reason` and `next_eval_at` on `accounts` (indexed) and skips scheduled sweeps until `next_eval_at` is reached, automatically re-evaluating once due and clearing the state on recovery.

### Changed (Breaking)

- **Database-assigned integer account IDs** (`migrations/0007_integer_account_ids.sql`, `src/accounts/`, `src/app.ts`, `src/provision.ts`, `src/openapi.ts`):
  - `accounts.id` is now `INTEGER PRIMARY KEY AUTOINCREMENT` (`1`, `2`, `3`, …) and `linkedin_credentials.account_id` / `mail_credentials.account_id` reference it as `INTEGER`.
  - Manual `id` values are rejected on `POST /accounts`, and `/accounts/{id}*`, `/sessions/{id}`, and `/admin/refresh/{id}` require positive integer IDs.
- **RFC-compliant RESTful HTTP API** (`src/app.ts`, `src/navi-error.ts`, `src/sessions/sql.ts`, `src/index.ts`):
  - All error responses now return **RFC 9457 Problem Details** (`application/problem+json; charset=utf-8`).
  - Added `405 Method Not Allowed` with `Allow` header, `HEAD` and `OPTIONS` support, `WWW-Authenticate: Bearer realm="navi"` on `401`, `Retry-After` on `429`, `415 Unsupported Media Type` on non-JSON write bodies, and `Location` header on `201 Created` (`POST /accounts`).
  - Standardized all `DELETE` endpoints (`/accounts/{id}`, `/accounts/{id}/mail`, `/accounts/{id}/challenge`) to return `204 No Content`.
  - Replaced `POST /sessions/{id}/valid` with `GET /sessions/{id}` and `PATCH /sessions/{id}` (`{ "valid": boolean }`).
  - Added `GET /accounts/{id}/challenge` to inspect active pending sign-in challenges.
  - Replaced `POST /accounts/{id}/mail/test` with `GET /accounts/{id}/mail?verify=true&since_days=1`, and made `PUT /accounts/{id}/mail` return the symmetric `{ mail }` representation.
  - Removed backward-compatible refresh aliases (`POST /admin/refresh-all`, `POST /accounts/{id}/refresh`), keeping `POST /admin/refresh/all` and `POST /admin/refresh/{id}` canonical.

## [1.2.0] - 2026-12-22

### Added

- **Normalized 4-table credential schema** (`migrations/0004_credentials_tables.sql`): separates LinkedIn login/TOTP secrets (`linkedin_credentials`) and mail provider secrets (`mail_credentials`) into dedicated 1:1 tables alongside `accounts` and `session_versions`.
- **Automatic email PIN challenge resolution** (`src/mail/`, `src/provision.ts`): supports encrypted mail credentials with server presets (`gmail`, `outlook`, `fastmail`, `yahoo`, `icloud`, `zoho`, `jmap`, `http`). REST/JMAP/HTTP providers run natively over `fetch`, while IMAP-over-TLS (`:993`) accepts an optional runtime-injected `openSocket` (`TlsSocketOpener`). On email challenges during refresh, `navi` polls for the 6-digit verification code and submits it automatically, falling back gracefully to persisted manual challenge resolution on failure or timeout.
- **Canonical admin refresh & mail endpoints** (`src/app.ts`):
  - `POST /admin/refresh/all` and `POST /admin/refresh/{id}` (keeping `POST /admin/refresh-all` and `POST /accounts/{id}/refresh` as backward-compatible aliases).
  - Optional `mail` configuration on `POST /accounts` and `PATCH /accounts/{id}` (`mail: null` clears credentials).
  - Dedicated `PUT /accounts/{id}/mail` and `DELETE /accounts/{id}/mail` routes.
  - `with_mail` counter under `accounts` in `GET /status`.

## [1.1.0] - 2026-12-22

### Added

- **Keep-alive validation before relogin**: validates the currently active session first and touches `last_seen_at` when still accepted, avoiding unnecessary logins (pass `{ "force": true }` on refresh endpoints to force a fresh login).
- **Web-form fallback & RFC 6238 TOTP**: falls back from UAS to the web sign-in flow on challenge, reuses stored device cookies (`bcookie`/`bscookie`), and automatically solves 2FA checkpoints when an encrypted `totp_secret` is configured on the account (`POST /accounts`, `PATCH /accounts/{id}`).
- **Interactive challenge state & cooldowns** (`migrations/0003_challenges.sql`): persists encrypted pending challenge state (email/SMS PIN, in-app approval, CAPTCHA detection without bypass) and restriction cooldowns (`cooldown_until`), exposed via `POST /accounts/{id}/challenge` (`{ code?, poll? }`) and `DELETE /accounts/{id}/challenge`, plus `pending_challenges` and `in_cooldown` counters on `GET /status`.
- **Provider-agnostic CD workflow** (`.github/workflows/deploy.yml`) reading deployment credentials and commands exclusively from repository secrets.

## [1.0.0] - 2026-12-22

### Added

- **Browserless session refresher worker** built on Web Standard APIs with zero runtime dependencies:
  - `fetch` handler with an admin-only JSON API and unauthenticated `GET /healthz`.
  - `scheduled` handler that sweeps every enabled account sequentially, paused with `NAVI_REFRESH_ENABLED=false`.
  - Browserless LinkedIn UAS authentication and validation, adapted from `link` (`LinkedInAuthenticator`, `FetchHttpTransport`, auth operation, contracts, and error model).
- **Encrypted account catalog** in SQLite-compatible storage:
  - `accounts` migration with `id`, unique `username`, `password_enc`, optional `proxy`/`user_agent`, `enabled`, refresh timestamps, and sanitized `last_error`.
  - AES-256-GCM password encryption (`v1.<iv-b64>.<ciphertext-b64>`) with per-account AAD and key from `NAVI_CREDENTIAL_KEY`.
  - Admin endpoints for CRUD, per-account refresh, full sweep, session metadata listing, and session enable/disable.
- **Versioned session publisher** sharing `link`'s `session_versions` schema:
  - identical payload updates `last_seen_at` only;
  - changed payload invalidates the old valid version and inserts a new one in a single batch;
  - manually disabled sessions stay disabled through future versions;
  - raw cookies and passwords are never returned or logged.
- **Deployment assets**: migration files for session versions and accounts, local deployment configuration, and CI typecheck workflow.
- **Project documentation and artwork**: README with architecture, API examples, security notes, limitations, and a custom `navi` icon.

[2.1.0]: https://github.com/thisismissinglink/navi/releases/tag/v2.1.0
[2.0.0]: https://github.com/thisismissinglink/navi/releases/tag/v2.0.0
[1.2.0]: https://github.com/thisismissinglink/navi/releases/tag/v1.2.0
[1.1.0]: https://github.com/thisismissinglink/navi/releases/tag/v1.1.0
[1.0.0]: https://github.com/thisismissinglink/navi/releases/tag/v1.0.0
