const CHALLENGE_TYPES = ["2fa", "email", "sms", "in_app", "captcha", "unknown"] as const;
const MAIL_PROVIDERS = [
  "gmail",
  "outlook",
  "fastmail",
  "yahoo",
  "icloud",
  "zoho",
  "jmap",
  "http",
] as const;

interface BaseOpenApiSpec {
  openapi: string;
  info: Record<string, unknown>;
  security: Array<Record<string, unknown[]>>;
  paths: Record<string, unknown>;
  components: Record<string, unknown>;
}

function createBaseOpenApiSpec(): BaseOpenApiSpec {
  const errorRef = { $ref: "#/components/schemas/ProblemDetails" };
  const errorResponse = (description: string) => ({
    description,
    content: { "application/problem+json": { schema: errorRef } },
  });
  const jsonContent = (schema: Record<string, unknown>) => ({
    content: { "application/json": { schema } },
  });
  const idParam = {
    name: "id",
    in: "path",
    required: true,
    schema: { type: "integer", minimum: 1 },
  };
  const sessionIdParam = {
    name: "id",
    in: "path",
    required: true,
    schema: {
      type: "string",
      minLength: 1,
      maxLength: 128,
      pattern: "^[A-Za-z0-9._:-]{1,128}$",
    },
  };
  const bearer = [{ bearerAuth: [] }];

  return {
    openapi: "3.1.0",
    info: {
      title: "navi API",
      version: "2.1.0",
      description:
        "Browserless LinkedIn session refresher and versioned session store writer. All error responses follow RFC 9457 Problem Details.",
    },
    security: bearer,
    paths: {
      "/healthz": {
        get: {
          summary: "Liveness check",
          security: [],
          responses: {
            "200": {
              description: "Service is healthy",
              ...jsonContent({
                type: "object",
                properties: { ok: { type: "boolean", const: true } },
                required: ["ok"],
              }),
            },
            "405": errorResponse("Method Not Allowed"),
          },
        },
      },
      "/openapi.json": {
        get: {
          summary: "OpenAPI 3.1.0 specification",
          security: [],
          responses: {
            "200": {
              description: "OpenAPI document",
              ...jsonContent({ type: "object" }),
            },
            "405": errorResponse("Method Not Allowed"),
          },
        },
      },
      "/status": {
        get: {
          summary: "Aggregate account and valid-session counts",
          responses: {
            "200": {
              description: "Service status summary",
              ...jsonContent({ $ref: "#/components/schemas/StatusResponse" }),
            },
            "401": errorResponse("Unauthorized"),
            "405": errorResponse("Method Not Allowed"),
            "500": errorResponse("Internal Server Error"),
          },
        },
      },
      "/accounts": {
        get: {
          summary: "List accounts (metadata only)",
          responses: {
            "200": {
              description: "Account list",
              ...jsonContent({
                type: "object",
                properties: {
                  accounts: { type: "array", items: { $ref: "#/components/schemas/Account" } },
                },
                required: ["accounts"],
              }),
            },
            "401": errorResponse("Unauthorized"),
            "405": errorResponse("Method Not Allowed"),
            "500": errorResponse("Internal Server Error"),
          },
        },
        post: {
          summary: "Create an account with encrypted credentials",
          requestBody: {
            required: true,
            ...jsonContent({ $ref: "#/components/schemas/CreateAccountRequest" }),
          },
          responses: {
            "201": {
              description: "Account created",
              headers: {
                Location: {
                  description: "Canonical URL of the created account",
                  schema: { type: "string" },
                },
              },
              ...jsonContent({
                type: "object",
                properties: { account: { $ref: "#/components/schemas/Account" } },
                required: ["account"],
              }),
            },
            "400": errorResponse("Invalid request"),
            "401": errorResponse("Unauthorized"),
            "405": errorResponse("Method Not Allowed"),
            "409": errorResponse("Duplicate account"),
            "413": errorResponse("Payload Too Large"),
            "415": errorResponse("Unsupported Media Type"),
            "500": errorResponse("Internal Server Error"),
          },
        },
      },
      "/accounts/{id}": {
        parameters: [idParam],
        get: {
          summary: "Get account metadata",
          responses: {
            "200": {
              description: "Account metadata",
              ...jsonContent({
                type: "object",
                properties: { account: { $ref: "#/components/schemas/Account" } },
                required: ["account"],
              }),
            },
            "400": errorResponse("Invalid account id"),
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account not found"),
            "405": errorResponse("Method Not Allowed"),
            "500": errorResponse("Internal Server Error"),
          },
        },
        patch: {
          summary: "Partially update an account",
          requestBody: {
            required: true,
            ...jsonContent({ $ref: "#/components/schemas/UpdateAccountRequest" }),
          },
          responses: {
            "200": {
              description: "Updated account metadata",
              ...jsonContent({
                type: "object",
                properties: { account: { $ref: "#/components/schemas/Account" } },
                required: ["account"],
              }),
            },
            "400": errorResponse("Invalid request"),
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account not found"),
            "405": errorResponse("Method Not Allowed"),
            "409": errorResponse("Duplicate username"),
            "413": errorResponse("Payload Too Large"),
            "415": errorResponse("Unsupported Media Type"),
            "500": errorResponse("Internal Server Error"),
          },
        },
        delete: {
          summary: "Remove an account and its stored credentials",
          responses: {
            "204": { description: "Account deleted" },
            "400": errorResponse("Invalid account id"),
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account not found"),
            "405": errorResponse("Method Not Allowed"),
            "500": errorResponse("Internal Server Error"),
          },
        },
      },
      "/accounts/{id}/mail": {
        parameters: [idParam],
        get: {
          summary: "Read mail provider metadata or verify connectivity",
          parameters: [
            {
              name: "verify",
              in: "query",
              schema: { type: "boolean", default: false },
              description:
                "When true (on GET requests), connects to the configured mail provider and checks for a recent verification code.",
            },
            {
              name: "since_days",
              in: "query",
              schema: { type: "number", minimum: 1, maximum: 365, default: 1 },
              description: "Lookback window in days when verify=true.",
            },
          ],
          responses: {
            "200": {
              description: "Mail metadata (and optional verification result)",
              ...jsonContent({ $ref: "#/components/schemas/MailResponse" }),
            },
            "400": errorResponse("Invalid request or query parameter"),
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account or mail configuration not found"),
            "405": errorResponse("Method Not Allowed"),
            "500": errorResponse("Internal Server Error"),
            "502": errorResponse("Upstream mail provider failed"),
            "504": errorResponse("Upstream mail provider timed out"),
          },
        },
        put: {
          summary: "Set or replace encrypted mail credentials",
          requestBody: {
            required: true,
            ...jsonContent({ $ref: "#/components/schemas/MailCredentialsInput" }),
          },
          responses: {
            "200": {
              description: "Saved mail metadata",
              ...jsonContent({
                type: "object",
                properties: { mail: { $ref: "#/components/schemas/PublicMailCredentials" } },
                required: ["mail"],
              }),
            },
            "400": errorResponse("Invalid mail credentials"),
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account not found"),
            "405": errorResponse("Method Not Allowed"),
            "413": errorResponse("Payload Too Large"),
            "415": errorResponse("Unsupported Media Type"),
            "500": errorResponse("Internal Server Error"),
          },
        },
        delete: {
          summary: "Remove mail credentials for an account",
          responses: {
            "204": { description: "Mail credentials removed" },
            "400": errorResponse("Invalid account id"),
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account not found"),
            "405": errorResponse("Method Not Allowed"),
            "500": errorResponse("Internal Server Error"),
          },
        },
      },
      "/accounts/{id}/challenge": {
        parameters: [idParam],
        get: {
          summary: "Inspect an active pending sign-in challenge",
          responses: {
            "200": {
              description: "Pending challenge metadata",
              ...jsonContent({
                type: "object",
                properties: {
                  challenge: {
                    type: "object",
                    properties: {
                      account_id: { type: "integer", minimum: 1 },
                      type: { type: "string", enum: [...CHALLENGE_TYPES] },
                      expires_at: { type: "string", format: "date-time" },
                    },
                    required: ["account_id", "type", "expires_at"],
                  },
                },
                required: ["challenge"],
              }),
            },
            "400": errorResponse("Invalid account id"),
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account or active challenge not found"),
            "405": errorResponse("Method Not Allowed"),
            "500": errorResponse("Internal Server Error"),
          },
        },
        post: {
          summary: "Submit a verification code or poll an in-app approval challenge",
          requestBody: {
            required: false,
            ...jsonContent({
              type: "object",
              properties: {
                code: { type: "string", minLength: 1, maxLength: 64 },
                poll: { type: "boolean" },
              },
            }),
          },
          responses: {
            "200": {
              description: "Challenge resolved and session published",
              ...jsonContent({
                type: "object",
                properties: { result: { $ref: "#/components/schemas/ChallengeResult" } },
                required: ["result"],
              }),
            },
            "202": {
              description: "Challenge still pending",
              ...jsonContent({
                type: "object",
                properties: { result: { $ref: "#/components/schemas/ChallengeResult" } },
                required: ["result"],
              }),
            },
            "400": errorResponse("Invalid request"),
            "401": errorResponse("Unauthorized"),
            "403": errorResponse("Account restricted or disabled upstream"),
            "404": errorResponse("Account not found"),
            "405": errorResponse("Method Not Allowed"),
            "409": errorResponse("No pending challenge, disabled account, or refresh in progress"),
            "413": errorResponse("Payload Too Large"),
            "415": errorResponse("Unsupported Media Type"),
            "422": errorResponse("Challenge expired, rejected, or invalid credentials"),
            "429": errorResponse("Rate limited by upstream"),
            "500": errorResponse("Internal Server Error"),
            "502": errorResponse("Upstream error"),
            "504": errorResponse("Upstream timeout"),
          },
        },
        delete: {
          summary: "Clear a pending challenge, disabled state, and cooldown",
          responses: {
            "204": { description: "Challenge and cooldown cleared" },
            "400": errorResponse("Invalid account id"),
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account not found"),
            "405": errorResponse("Method Not Allowed"),
            "409": errorResponse("Refresh already in progress"),
            "500": errorResponse("Internal Server Error"),
          },
        },
      },
      "/sessions": {
        get: {
          summary: "List session version metadata (no cookie payloads)",
          parameters: [
            {
              name: "valid",
              in: "query",
              schema: { type: "boolean", default: true },
            },
          ],
          responses: {
            "200": {
              description: "Session version list",
              ...jsonContent({
                type: "object",
                properties: {
                  sessions: { type: "array", items: { $ref: "#/components/schemas/SessionVersion" } },
                },
                required: ["sessions"],
              }),
            },
            "400": errorResponse("Invalid query parameter"),
            "401": errorResponse("Unauthorized"),
            "405": errorResponse("Method Not Allowed"),
            "500": errorResponse("Internal Server Error"),
          },
        },
      },
      "/sessions/{id}": {
        parameters: [sessionIdParam],
        get: {
          summary: "Get latest session version metadata (no cookie payload)",
          responses: {
            "200": {
              description: "Session version metadata",
              ...jsonContent({
                type: "object",
                properties: { session: { $ref: "#/components/schemas/SessionVersion" } },
                required: ["session"],
              }),
            },
            "400": errorResponse("Invalid session id"),
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Session not found"),
            "405": errorResponse("Method Not Allowed"),
            "500": errorResponse("Internal Server Error"),
          },
        },
        patch: {
          summary: "Enable or disable the latest version of a session",
          requestBody: {
            required: true,
            ...jsonContent({
              type: "object",
              properties: { valid: { type: "boolean" } },
              required: ["valid"],
            }),
          },
          responses: {
            "200": {
              description: "Updated session version metadata",
              ...jsonContent({
                type: "object",
                properties: { session: { $ref: "#/components/schemas/SessionVersion" } },
                required: ["session"],
              }),
            },
            "400": errorResponse("Invalid request"),
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Session not found"),
            "405": errorResponse("Method Not Allowed"),
            "409": errorResponse("Session has no payload"),
            "413": errorResponse("Payload Too Large"),
            "415": errorResponse("Unsupported Media Type"),
            "500": errorResponse("Internal Server Error"),
          },
        },
      },
      "/admin/refresh/all": {
        post: {
          summary: "Validate and refresh all enabled accounts",
          requestBody: {
            required: false,
            ...jsonContent({
              type: "object",
              properties: { force: { type: "boolean", default: false } },
            }),
          },
          responses: {
            "200": {
              description: "Refresh sweep summary",
              ...jsonContent({
                type: "object",
                properties: { summary: { $ref: "#/components/schemas/RefreshAllSummary" } },
                required: ["summary"],
              }),
            },
            "400": errorResponse("Invalid request"),
            "401": errorResponse("Unauthorized"),
            "405": errorResponse("Method Not Allowed"),
            "413": errorResponse("Payload Too Large"),
            "415": errorResponse("Unsupported Media Type"),
            "500": errorResponse("Internal Server Error"),
          },
        },
      },
      "/admin/refresh/{id}": {
        parameters: [idParam],
        post: {
          summary: "Validate and refresh one account",
          requestBody: {
            required: false,
            ...jsonContent({
              type: "object",
              properties: { force: { type: "boolean", default: false } },
            }),
          },
          responses: {
            "200": {
              description: "Session kept or refreshed",
              ...jsonContent({
                type: "object",
                properties: { result: { $ref: "#/components/schemas/RefreshResult" } },
                required: ["result"],
              }),
            },
            "202": {
              description: "Sign-in challenge required",
              ...jsonContent({
                type: "object",
                properties: { result: { $ref: "#/components/schemas/RefreshResult" } },
                required: ["result"],
              }),
            },
            "400": errorResponse("Invalid request"),
            "401": errorResponse("Unauthorized"),
            "403": errorResponse("Account restricted or disabled upstream"),
            "404": errorResponse("Account not found"),
            "405": errorResponse("Method Not Allowed"),
            "409": errorResponse("Account disabled locally or refresh already in progress"),
            "413": errorResponse("Payload Too Large"),
            "415": errorResponse("Unsupported Media Type"),
            "422": errorResponse("Invalid credentials or rejected/expired challenge"),
            "429": errorResponse("Account awaiting next_eval_at or rate limited"),
            "500": errorResponse("Internal Server Error"),
            "502": errorResponse("Upstream error"),
            "504": errorResponse("Upstream timeout"),
          },
        },
      },
    },
    components: {
      securitySchemes: {
        bearerAuth: {
          type: "http",
          scheme: "bearer",
        },
      },
      schemas: {
        ProblemDetails: {
          type: "object",
          properties: {
            type: { type: "string" },
            title: { type: "string" },
            status: { type: "integer" },
            code: { type: "string" },
            detail: { type: "string" },
            instance: { type: "string" },
            retry_after: { type: "integer", minimum: 1 },
          },
          required: ["type", "title", "status", "code", "detail"],
        },
        PublicMailCredentials: {
          type: "object",
          properties: {
            provider: { type: "string", enum: [...MAIL_PROVIDERS] },
            email: { type: "string", format: "email", maxLength: 320 },
            host: { type: "string", maxLength: 255 },
            port: { type: "integer", minimum: 1, maximum: 65535 },
          },
          required: ["provider", "email", "host", "port"],
        },
        MailCredentialsInput: {
          type: "object",
          properties: {
            provider: { type: "string", enum: [...MAIL_PROVIDERS] },
            email: { type: "string", format: "email", maxLength: 320 },
            host: { type: "string", maxLength: 255 },
            port: { type: "integer", minimum: 1, maximum: 65535 },
            password: { type: "string", maxLength: 512 },
            token: { type: "string", maxLength: 4096 },
            client_id: { type: "string", maxLength: 512 },
            client_secret: { type: "string", maxLength: 512 },
            refresh_token: { type: "string", maxLength: 4096 },
            session_url: { type: "string", format: "uri", maxLength: 1024 },
            url: { type: "string", format: "uri", maxLength: 1024 },
          },
          required: ["provider", "email"],
        },
        MailResponse: {
          type: "object",
          properties: {
            mail: { $ref: "#/components/schemas/PublicMailCredentials" },
            verification: {
              type: "object",
              properties: {
                ok: { type: "boolean" },
                code_found: { type: "boolean" },
                code_length: { type: "integer", minimum: 1 },
              },
              required: ["ok", "code_found"],
            },
          },
          required: ["mail"],
        },
        Account: {
          type: "object",
          properties: {
            id: { type: "integer", minimum: 1 },
            username: { type: "string", maxLength: 320 },
            proxy: { type: "string", maxLength: 1024 },
            user_agent: { type: "string", maxLength: 1024 },
            enabled: { type: "boolean" },
            created_at: { type: "string", format: "date-time" },
            updated_at: { type: "string", format: "date-time" },
            last_refresh_at: { type: "string", format: "date-time" },
            last_error: { type: "string" },
            has_totp: { type: "boolean" },
            has_mail: { type: "boolean" },
            mail: { $ref: "#/components/schemas/PublicMailCredentials" },
            pending_challenge: {
              type: "object",
              properties: {
                type: { type: "string", enum: [...CHALLENGE_TYPES] },
                expires_at: { type: "string", format: "date-time" },
              },
              required: ["type", "expires_at"],
            },
            cooldown_until: { type: "string", format: "date-time" },
            disabled_reason: { type: "string" },
            next_eval_at: { type: "string", format: "date-time" },
          },
          required: [
            "id",
            "username",
            "enabled",
            "created_at",
            "updated_at",
            "has_totp",
            "has_mail",
          ],
        },
        CreateAccountRequest: {
          type: "object",
          properties: {
            username: { type: "string", minLength: 1, maxLength: 320 },
            password: { type: "string", minLength: 1, maxLength: 512 },
            totp_secret: { type: "string", maxLength: 512 },
            mail: { $ref: "#/components/schemas/MailCredentialsInput" },
            proxy: { type: "string", maxLength: 1024 },
            user_agent: { type: "string", maxLength: 1024 },
            enabled: { type: "boolean", default: true },
          },
          required: ["username", "password"],
        },
        UpdateAccountRequest: {
          type: "object",
          properties: {
            username: { type: "string", minLength: 1, maxLength: 320 },
            password: { type: "string", minLength: 1, maxLength: 512 },
            totp_secret: { type: ["string", "null"], maxLength: 512 },
            mail: {
              oneOf: [{ $ref: "#/components/schemas/MailCredentialsInput" }, { type: "null" }],
            },
            proxy: { type: ["string", "null"], maxLength: 1024 },
            user_agent: { type: ["string", "null"], maxLength: 1024 },
            enabled: { type: "boolean" },
          },
        },
        SessionVersion: {
          type: "object",
          properties: {
            version_id: { type: "integer", minimum: 1 },
            session_id: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,128}$" },
            valid: { type: "boolean" },
            imported_at: { type: "string", format: "date-time" },
            last_seen_at: { type: "string", format: "date-time" },
            invalidated_at: { type: ["string", "null"], format: "date-time" },
          },
          required: [
            "version_id",
            "session_id",
            "valid",
            "imported_at",
            "last_seen_at",
            "invalidated_at",
          ],
        },
        StatusResponse: {
          type: "object",
          properties: {
            accounts: {
              type: "object",
              properties: {
                total: { type: "integer", minimum: 0 },
                enabled: { type: "integer", minimum: 0 },
                with_totp: { type: "integer", minimum: 0 },
                with_mail: { type: "integer", minimum: 0 },
                pending_challenges: { type: "integer", minimum: 0 },
                disabled: { type: "integer", minimum: 0 },
                in_cooldown: { type: "integer", minimum: 0 },
              },
              required: [
                "total",
                "enabled",
                "with_totp",
                "with_mail",
                "pending_challenges",
                "disabled",
                "in_cooldown",
              ],
            },
            sessions: {
              type: "object",
              properties: { valid: { type: "integer", minimum: 0 } },
              required: ["valid"],
            },
          },
          required: ["accounts", "sessions"],
        },
        ValidationSummary: {
          type: "object",
          properties: {
            valid: { type: "boolean", const: true },
            member_id: { type: "string" },
            fsd_profile_urn: { type: "string" },
            public_identifier: { type: "string" },
            full_name: { type: "string" },
          },
          required: ["valid"],
        },
        PublishResult: {
          type: "object",
          properties: {
            kept: { type: "integer", minimum: 0 },
            rotated: { type: "integer", minimum: 0 },
            inserted: { type: "integer", minimum: 0 },
          },
          required: ["kept", "rotated", "inserted"],
        },
        PendingChallengeSummary: {
          type: "object",
          properties: {
            type: { type: "string", enum: [...CHALLENGE_TYPES] },
            expires_at: { type: "string", format: "date-time" },
            message: { type: "string" },
          },
          required: ["type", "expires_at", "message"],
        },
        RefreshResult: {
          oneOf: [
            {
              type: "object",
              properties: {
                status: { type: "string", enum: ["refreshed", "kept"] },
                account_id: { type: "integer", minimum: 1 },
                session_id: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,128}$" },
                validation: { $ref: "#/components/schemas/ValidationSummary" },
                published: { $ref: "#/components/schemas/PublishResult" },
              },
              required: ["status", "account_id", "session_id", "validation", "published"],
            },
            {
              type: "object",
              properties: {
                status: { type: "string", const: "challenge" },
                account_id: { type: "integer", minimum: 1 },
                session_id: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,128}$" },
                challenge: { $ref: "#/components/schemas/PendingChallengeSummary" },
              },
              required: ["status", "account_id", "session_id", "challenge"],
            },
          ],
        },
        ChallengeResult: {
          oneOf: [
            {
              type: "object",
              properties: {
                status: { type: "string", const: "refreshed" },
                account_id: { type: "integer", minimum: 1 },
                session_id: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,128}$" },
                validation: { $ref: "#/components/schemas/ValidationSummary" },
                published: { $ref: "#/components/schemas/PublishResult" },
              },
              required: ["status", "account_id", "session_id", "validation", "published"],
            },
            {
              type: "object",
              properties: {
                status: { type: "string", const: "challenge" },
                account_id: { type: "integer", minimum: 1 },
                session_id: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,128}$" },
                challenge: { $ref: "#/components/schemas/PendingChallengeSummary" },
              },
              required: ["status", "account_id", "session_id", "challenge"],
            },
          ],
        },
        RefreshAllSummary: {
          type: "object",
          properties: {
            attempted: { type: "integer", minimum: 0 },
            succeeded: { type: "integer", minimum: 0 },
            kept: { type: "integer", minimum: 0 },
            challenged: { type: "integer", minimum: 0 },
            skipped: { type: "integer", minimum: 0 },
            failed: { type: "integer", minimum: 0 },
            results: {
              type: "array",
              items: {
                type: "object",
                properties: {
                  account_id: { type: "integer", minimum: 1 },
                  ok: { type: "boolean" },
                  status: {
                    type: "string",
                    enum: ["refreshed", "kept", "challenge", "skipped", "failed"],
                  },
                  error: { type: "string" },
                  disabled_reason: { type: "string" },
                  next_eval_at: { type: "string", format: "date-time" },
                  challenge: { $ref: "#/components/schemas/PendingChallengeSummary" },
                  published: { $ref: "#/components/schemas/PublishResult" },
                },
                required: ["account_id", "ok", "status"],
              },
            },
          },
          required: [
            "attempted",
            "succeeded",
            "kept",
            "challenged",
            "skipped",
            "failed",
            "results",
          ],
        },
      },
    },
  };
}

const BASE_OPENAPI_SPEC: Readonly<BaseOpenApiSpec> = createBaseOpenApiSpec();

/**
 * OpenAPI 3.1.0 contract for the navi HTTP API.
 * Static metadata only — never includes runtime secrets or database state.
 */
export function buildOpenApiSpec(serverUrl?: string): Record<string, unknown> {
  return {
    openapi: BASE_OPENAPI_SPEC.openapi,
    info: BASE_OPENAPI_SPEC.info,
    ...(serverUrl ? { servers: [{ url: serverUrl }] } : {}),
    security: BASE_OPENAPI_SPEC.security,
    paths: BASE_OPENAPI_SPEC.paths,
    components: BASE_OPENAPI_SPEC.components,
  };
}
