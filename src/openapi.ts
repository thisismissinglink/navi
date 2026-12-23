/**
 * OpenAPI 3.1.0 contract for the navi HTTP API.
 * Static metadata only — never includes runtime secrets or database state.
 */
export function buildOpenApiSpec(serverUrl?: string): Record<string, unknown> {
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
    schema: { type: "string", pattern: "^[A-Za-z0-9._:-]{1,128}$" },
  };
  const bearer = [{ bearerAuth: [] }];

  return {
    openapi: "3.1.0",
    info: {
      title: "navi API",
      version: "2.0.0",
      description:
        "Browserless LinkedIn session refresher and versioned session store writer. All error responses follow RFC 9457 Problem Details.",
    },
    ...(serverUrl ? { servers: [{ url: serverUrl }] } : {}),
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
            "409": errorResponse("Duplicate account"),
            "415": errorResponse("Unsupported Media Type"),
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
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account not found"),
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
            "409": errorResponse("Duplicate username"),
            "415": errorResponse("Unsupported Media Type"),
          },
        },
        delete: {
          summary: "Remove an account and its stored credentials",
          responses: {
            "204": { description: "Account deleted" },
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account not found"),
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
              description: "When true, connects to the configured mail provider and checks for a recent verification code.",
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
            "400": errorResponse("Invalid query parameter"),
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account or mail configuration not found"),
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
            "415": errorResponse("Unsupported Media Type"),
          },
        },
        delete: {
          summary: "Remove mail credentials for an account",
          responses: {
            "204": { description: "Mail credentials removed" },
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account not found"),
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
                      account_id: { type: "string" },
                      type: { type: "string" },
                      expires_at: { type: "string", format: "date-time" },
                    },
                    required: ["account_id", "type", "expires_at"],
                  },
                },
                required: ["challenge"],
              }),
            },
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account or active challenge not found"),
          },
        },
        post: {
          summary: "Submit a verification code or poll an in-app approval challenge",
          requestBody: {
            required: false,
            ...jsonContent({
              type: "object",
              properties: {
                code: { type: "string" },
                poll: { type: "boolean" },
              },
            }),
          },
          responses: {
            "200": {
              description: "Challenge resolved and session published",
              ...jsonContent({ type: "object", properties: { result: { type: "object" } } }),
            },
            "202": {
              description: "Challenge still pending",
              ...jsonContent({ type: "object", properties: { result: { type: "object" } } }),
            },
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account not found"),
            "409": errorResponse("No pending challenge, disabled account, or refresh in progress"),
            "422": errorResponse("Challenge expired or rejected"),
          },
        },
        delete: {
          summary: "Clear a pending challenge, disabled state, and cooldown",
          responses: {
            "204": { description: "Challenge and cooldown cleared" },
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Account not found"),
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
          },
        },
      },
      "/sessions/{id}": {
        parameters: [idParam],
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
            "401": errorResponse("Unauthorized"),
            "404": errorResponse("Session not found"),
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
            "409": errorResponse("Session has no payload"),
            "415": errorResponse("Unsupported Media Type"),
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
              ...jsonContent({ type: "object", properties: { summary: { type: "object" } } }),
            },
            "401": errorResponse("Unauthorized"),
            "415": errorResponse("Unsupported Media Type"),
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
              ...jsonContent({ type: "object", properties: { result: { type: "object" } } }),
            },
            "202": {
              description: "Sign-in challenge required",
              ...jsonContent({ type: "object", properties: { result: { type: "object" } } }),
            },
            "401": errorResponse("Unauthorized"),
            "403": errorResponse("Account restricted or disabled upstream"),
            "404": errorResponse("Account not found"),
            "409": errorResponse("Account disabled locally or refresh already in progress"),
            "429": errorResponse("Account awaiting next_eval_at or rate limited"),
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
            retry_after: { type: "integer" },
          },
          required: ["type", "title", "status", "code", "detail"],
        },
        PublicMailCredentials: {
          type: "object",
          properties: {
            provider: {
              type: "string",
              enum: ["gmail", "outlook", "fastmail", "yahoo", "icloud", "zoho", "jmap", "http"],
            },
            email: { type: "string" },
            host: { type: "string" },
            port: { type: "integer" },
          },
          required: ["provider", "email", "host", "port"],
        },
        MailCredentialsInput: {
          type: "object",
          properties: {
            provider: {
              type: "string",
              enum: ["gmail", "outlook", "fastmail", "yahoo", "icloud", "zoho", "jmap", "http"],
            },
            email: { type: "string" },
            host: { type: "string" },
            port: { type: "integer" },
            password: { type: "string" },
            token: { type: "string" },
            client_id: { type: "string" },
            client_secret: { type: "string" },
            refresh_token: { type: "string" },
            session_url: { type: "string" },
            url: { type: "string" },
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
                code_length: { type: "integer" },
              },
              required: ["ok", "code_found"],
            },
          },
          required: ["mail"],
        },
        Account: {
          type: "object",
          properties: {
            id: { type: "string" },
            username: { type: "string" },
            proxy: { type: "string" },
            user_agent: { type: "string" },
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
                type: { type: "string" },
                expires_at: { type: "string", format: "date-time" },
              },
              required: ["type", "expires_at"],
            },
            cooldown_until: { type: "string", format: "date-time" },
            disabled_reason: { type: "string" },
            next_eval_at: { type: "string", format: "date-time" },
          },
          required: ["id", "username", "enabled", "created_at", "updated_at", "has_totp", "has_mail"],
        },
        CreateAccountRequest: {
          type: "object",
          properties: {
            id: { type: "string" },
            username: { type: "string" },
            password: { type: "string" },
            totp_secret: { type: "string" },
            mail: { $ref: "#/components/schemas/MailCredentialsInput" },
            proxy: { type: "string" },
            user_agent: { type: "string" },
            enabled: { type: "boolean", default: true },
          },
          required: ["username", "password"],
        },
        UpdateAccountRequest: {
          type: "object",
          properties: {
            username: { type: "string" },
            password: { type: "string" },
            totp_secret: { type: ["string", "null"] },
            mail: { oneOf: [{ $ref: "#/components/schemas/MailCredentialsInput" }, { type: "null" }] },
            proxy: { type: ["string", "null"] },
            user_agent: { type: ["string", "null"] },
            enabled: { type: "boolean" },
          },
        },
        SessionVersion: {
          type: "object",
          properties: {
            version_id: { type: "integer" },
            session_id: { type: "string" },
            valid: { type: "boolean" },
            imported_at: { type: "string", format: "date-time" },
            last_seen_at: { type: "string", format: "date-time" },
            invalidated_at: { type: ["string", "null"], format: "date-time" },
          },
          required: ["version_id", "session_id", "valid", "imported_at", "last_seen_at", "invalidated_at"],
        },
        StatusResponse: {
          type: "object",
          properties: {
            accounts: {
              type: "object",
              properties: {
                total: { type: "integer" },
                enabled: { type: "integer" },
                with_totp: { type: "integer" },
                with_mail: { type: "integer" },
                pending_challenges: { type: "integer" },
                disabled: { type: "integer" },
                in_cooldown: { type: "integer" },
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
              properties: { valid: { type: "integer" } },
              required: ["valid"],
            },
          },
          required: ["accounts", "sessions"],
        },
      },
    },
  };
}
