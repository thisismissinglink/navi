import { LinkError } from "../../../errors.js";
import type { SiteContext, SiteOperation, SiteResponse } from "../../contracts.js";
import {
  VOYAGER_HEADERS,
  asRecord,
  assertStatus,
  cloneHeaders,
  indexIncluded,
  miniProfileSummary,
  parseJSON,
  resolveRef,
  strProp,
} from "../common.js";

function buildAuthRequest(_params: Record<string, unknown>, ctx: SiteContext) {
  return {
    method: "GET",
    url: `${ctx.baseUrl}/voyager/api/me`,
    headers: cloneHeaders(VOYAGER_HEADERS),
  };
}

function extractMe(res: SiteResponse) {
  assertStatus(res);
  const payload = parseJSON(res.body);
  const byUrn = indexIncluded(payload);
  const data = asRecord(payload.data) ?? payload;

  let mp = data["*miniProfile"]
    ? asRecord(resolveRef(data["*miniProfile"], byUrn))
    : asRecord(data.miniProfile) ?? asRecord(payload.miniProfile);

  if (!mp && Array.isArray(payload.included)) {
    for (const item of payload.included) {
      const inc = asRecord(item);
      if (
        inc &&
        (inc.$type === "com.linkedin.voyager.identity.shared.MiniProfile" ||
          typeof inc.publicIdentifier === "string")
      ) {
        mp = inc;
        break;
      }
    }
  }

  const summary = mp ? miniProfileSummary(mp, byUrn) : null;
  const plainId =
    data.plainId != null
      ? String(data.plainId)
      : payload.plainId != null
        ? String(payload.plainId)
        : "";
  const memberId = summary?.member_id || plainId;
  const slug = summary?.public_identifier || "";

  if (!memberId && !slug) {
    throw new LinkError("auth_required", "active LinkedIn session not found");
  }

  let fsdProfileURN = "";
  const rawURN = strProp(mp, "entityUrn");
  const urnMatch = /^urn:li:fs(?:d)?_(?:miniProfile|profile):(.+)$/.exec(rawURN);
  if (urnMatch?.[1]) {
    fsdProfileURN = `urn:li:fsd_profile:${urnMatch[1]}`;
  }

  return {
    authenticated: true,
    member_id: memberId,
    fsd_profile_urn: fsdProfileURN,
    public_identifier: slug,
    first_name: summary?.first_name ?? "",
    last_name: summary?.last_name ?? "",
    full_name: summary?.full_name ?? "",
    headline: summary?.headline ?? "",
    profile_url: summary?.profile_url ?? "",
    avatar_url: summary?.avatar_url ?? "",
  };
}

export const meOperation: SiteOperation = {
  name: "auth.me",
  auth: "user",
  description: "Fetch the authenticated LinkedIn member's profile summary and fsd_profile_urn.",
  buildRequest: buildAuthRequest,
  parseResponse: (res) => extractMe(res),
};

export const validateOperation: SiteOperation = {
  name: "auth.validate",
  auth: "user",
  description: "Validate that the supplied LinkedIn session credentials are active.",
  buildRequest: buildAuthRequest,
  parseResponse: (res) => {
    const me = extractMe(res);
    return {
      valid: true,
      authenticated: true,
      member_id: me.member_id,
      fsd_profile_urn: me.fsd_profile_urn,
      public_identifier: me.public_identifier,
      full_name: me.full_name,
    };
  },
};

export const authOperations: SiteOperation[] = [meOperation, validateOperation];
