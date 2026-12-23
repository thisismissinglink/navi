import type {
  EmailCodeProvider,
  FetchCodeQuery,
  MailCredentials,
  MailProviderId,
} from "../contracts.js";
import { extractLinkedInPin } from "../parser.js";

/**
 * RFC 8620 / RFC 8621 JMAP provider (Fastmail, Stalwart, Cyrus, self-hosted JMAP).
 */
export class JmapMailProvider implements EmailCodeProvider {
  readonly host: string;
  readonly port: number;
  private readonly sessionUrl: string;
  private readonly token: string;

  constructor(
    public readonly provider: MailProviderId,
    creds: MailCredentials,
    defaultSessionUrl?: string,
  ) {
    this.host = creds.host;
    this.port = creds.port;
    this.sessionUrl =
      creds.auth.session_url ??
      defaultSessionUrl ??
      `https://${creds.host}${creds.port !== 443 ? `:${creds.port}` : ""}/.well-known/jmap`;
    this.token = creds.auth.token ?? "";
  }

  async fetchLatestCode(query: FetchCodeQuery): Promise<string | null> {
    if (!this.token) return null;
    const authHeaders = {
      authorization: `Bearer ${this.token}`,
      accept: "application/json",
    };

    const sessionRes = await fetch(this.sessionUrl, {
      method: "GET",
      headers: authHeaders,
      signal: query.signal,
    });
    if (!sessionRes.ok) return null;
    const session = (await sessionRes.json()) as {
      apiUrl?: string;
      primaryAccounts?: Record<string, string>;
    };
    const apiUrl = session.apiUrl;
    const accountId = session.primaryAccounts?.["urn:ietf:params:jmap:mail"];
    if (!apiUrl || !accountId) return null;

    const afterIso = new Date(query.since.getTime() - 60_000).toISOString();
    const rpcRes = await fetch(apiUrl, {
      method: "POST",
      headers: { ...authHeaders, "content-type": "application/json" },
      signal: query.signal,
      body: JSON.stringify({
        using: ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        methodCalls: [
          [
            "Email/query",
            {
              accountId,
              filter: { from: "linkedin", after: afterIso },
              sort: [{ property: "receivedAt", isAscending: false }],
              limit: 5,
            },
            "q1",
          ],
          [
            "Email/get",
            {
              accountId,
              "#ids": { resultOf: "q1", name: "Email/query", path: "/ids" },
              properties: ["subject", "preview", "bodyValues"],
              fetchTextBodyValues: true,
            },
            "g1",
          ],
        ],
      }),
    });
    if (!rpcRes.ok) return null;
    const rpc = (await rpcRes.json()) as {
      methodResponses?: Array<[string, { list?: Array<Record<string, unknown>> }, string]>;
    };
    const emails = rpc.methodResponses?.find((r) => r[0] === "Email/get")?.[1]?.list ?? [];
    for (const email of emails) {
      const subject = typeof email.subject === "string" ? email.subject : "";
      const preview = typeof email.preview === "string" ? email.preview : "";
      const bodyValues = email.bodyValues as Record<string, { value?: string }> | undefined;
      const bodyText = bodyValues
        ? Object.values(bodyValues)
            .map((v) => v?.value ?? "")
            .join("\n")
        : "";
      const pin = extractLinkedInPin(`${subject}\n${preview}\n${bodyText}`);
      if (pin) return pin;
    }
    return null;
  }
}
