# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

[2.0.0]: https://github.com/thisismissinglink/navi/releases/tag/v2.0.0
[1.2.0]: https://github.com/thisismissinglink/navi/releases/tag/v1.2.0
[1.1.0]: https://github.com/thisismissinglink/navi/releases/tag/v1.1.0
[1.0.0]: https://github.com/thisismissinglink/navi/releases/tag/v1.0.0
