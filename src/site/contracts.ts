/**
 * Pure contracts isolating all outbound contact with an upstream site
 * (HTTP transport, media relay, site operations, provider registry, and authentication).
 */

export type SiteAuthMode = "none" | "pool" | "user";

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
  auth: SiteAuthMode;
  description: string;
  buildRequest(params: Record<string, unknown>, ctx: SiteContext): SiteRequest;
  parseResponse(res: SiteResponse, params: Record<string, unknown>, ctx: SiteContext): unknown;
}

export interface SiteProvider {
  readonly name: string;
  readonly baseUrl: string;
  getOperation(name: string): SiteOperation | undefined;
  listOperations(): SiteOperation[];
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

export interface SiteAuthenticator {
  login(input: LoginCredentials, signal?: AbortSignal): Promise<LoginResult>;
  validate(
    credentials: SiteCredentials,
    proxy?: string,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>>;
}

export interface MediaResponse {
  body: Uint8Array;
  contentType: string;
}

export interface MediaRelay {
  fetch(rawUrl: string, signal?: AbortSignal): Promise<MediaResponse>;
}
