# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

[1.0.0]: https://github.com/thisismissinglink/navi/releases/tag/v1.0.0
