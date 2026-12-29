/**
 * Pure contracts isolating all outbound contact with an upstream site
 * (HTTP transport, site operations, and authentication).
 */

export interface SiteCredentials {
  liAt: string;
  jsessionid: string;
  bcookie?: string;
  bscookie?: string;
  userAgent?: string;
}

export interface SiteRequest {
  method: string;
  url: string;
  query?: Record<string, string>;
  headers?: Record<string, string>;
  body?: string;
  auth?: SiteCredentials;
  proxy?: string;
}

export interface SiteResponse {
  status: number;
  headers: Record<string, string>;
  setCookies?: string[];
  body: string;
}

export interface HttpTransport {
  send(req: SiteRequest, signal?: AbortSignal): Promise<SiteResponse>;
}

export interface SiteContext {
  baseUrl: string;
}

export interface SiteOperation {
  name: string;
  auth: "none" | "pool" | "user";
  description: string;
  buildRequest(params: Record<string, unknown>, ctx: SiteContext): SiteRequest;
  parseResponse(res: SiteResponse, params: Record<string, unknown>, ctx: SiteContext): unknown;
}

export interface LoginCredentials {
  username: string;
  password: string;
  proxy?: string;
  userAgent?: string;
}

export interface LoginResult {
  credentials: SiteCredentials;
  account: Record<string, unknown>;
  result: string;
}

export type ChallengeType =
  | "2fa"
  | "email"
  | "sms"
  | "in_app"
  | "captcha"
  | "unknown";

/** Alias preserved for backward compatibility. */
export type ChallengeKind = ChallengeType;

export interface ChallengeState {
  version: 1;
  kind: ChallengeType;
  rawType?: string;
  pageUrl: string;
  actionUrl: string;
  method: "POST";
  fields: Record<string, string>;
  cookies: Record<string, string>;
  codeField: string;
  createdAt: string;
  expiresAt: string;
}

export type AuthFlowResult =
  | {
      status: "success";
      credentials: SiteCredentials;
      account: Record<string, unknown>;
      result: string;
    }
  | {
      status: "challenge";
      challenge: ChallengeState;
      message: string;
    };

export interface DeviceCookies {
  bcookie?: string;
  bscookie?: string;
}

export interface AuthenticateOptions {
  pending?: ChallengeState;
  code?: string;
  totpSecret?: string;
  poll?: boolean;
  device?: DeviceCookies;
  now?: () => Date;
}

/** Alias preserved for backward compatibility. */
export type AuthOptions = AuthenticateOptions;

export interface SiteAuthenticator {
  login(input: LoginCredentials, signal?: AbortSignal): Promise<LoginResult>;
  authenticate(
    input: LoginCredentials,
    options?: AuthenticateOptions,
    signal?: AbortSignal,
  ): Promise<AuthFlowResult>;
  validate(
    credentials: SiteCredentials,
    proxy?: string,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>>;
}
