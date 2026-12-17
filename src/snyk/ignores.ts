/**
 * API calls behind the ignore tools (src/tools/ignores.ts): finding issues to ignore (REST Issues
 * API), Open Source project ignores (V1 Ignores API), and reading or deleting one Snyk Code ignore
 * policy (REST Policies API; listing and creating them lives in rest.ts with the copy tool).
 *
 * The V1 Ignores API has five endpoints. This client deliberately has no wrapper for two of them:
 * - PUT .../ignore/{issueId} ("Replace ignores") takes the issue's whole ignore list, so using it
 *   to change one rule means re-sending everyone else's, which can reset who made them and when.
 * - DELETE .../ignore/{issueId} ("Delete ignores") is wrapped, but takes no ignore ID: it removes
 *   every ignore on that issue in the project. Only the batch undo calls it, and only after
 *   checking the issue has exactly one ignore and that it's one this server made.
 */
import { POLICIES_API_VERSION, REST_API_VERSION, sanitizePathSegment, type SnykApiConfig } from "./types.js";
import { cursorFromLink, encodeQuery, restFetch, type IgnorePolicy, type PageLinks } from "./rest.js";
import { v1Fetch } from "./v1.js";

// ---------------------------------------------------------------------------
// Who the API token belongs to (REST, GA). GET /self.
// ---------------------------------------------------------------------------

export type SelfIdentity = { id: string; type: string; name?: string; email?: string };

/** The token's user or service account. Ignores are created under this identity. */
export async function getSelf(config: SnykApiConfig): Promise<SelfIdentity> {
  const res = await restFetch(config, "/self", { version: REST_API_VERSION });
  if (!res.ok) throw new Error(`REST getSelf failed: ${res.status} ${await res.text()}`);
  const body = (await res.json()) as { data?: { id?: string; type?: string; attributes?: { name?: string; email?: string } } };
  if (!body.data?.id) throw new Error("REST getSelf returned no ID");
  return { id: body.data.id, type: body.data.type ?? "user", name: body.data.attributes?.name, email: body.data.attributes?.email };
}

// ---------------------------------------------------------------------------
// Issues (REST, GA). GET /orgs/{org_id}/issues.
// For Open Source issues `key` is the Snyk ID the V1 Ignores API takes (SNYK-JS-QS-10019, or
// snyk:lic:npm:pkg:GPL-2.0 for a license issue). For Snyk Code issues `key_asset` is the
// repository-level finding ID (`snyk/asset/finding/v1`) an ignore policy matches. Both verified live.
// ---------------------------------------------------------------------------

export const ISSUE_TYPES = ["package_vulnerability", "license", "code"] as const;
export const ISSUE_SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

export type IssueCoordinate = {
  is_upgradeable?: boolean;
  is_patchable?: boolean;
  is_pinnable?: boolean;
  representations?: (
    | { dependency?: { package_name?: string; package_version?: string } }
    | { sourceLocation?: { file?: string; commit_id?: string; region?: { start?: { line?: number }; end?: { line?: number } } } }
    | Record<string, unknown>
  )[];
} & Record<string, unknown>;

export type IssueResource = {
  id: string;
  type?: string;
  attributes: {
    key: string;
    key_asset?: string;
    title?: string;
    type?: string;
    status?: string;
    ignored?: boolean;
    effective_severity_level?: string;
    coordinates?: IssueCoordinate[];
    created_at?: string;
  } & Record<string, unknown>;
  relationships?: { scan_item?: { data?: { id?: string; type?: string } } } & Record<string, unknown>;
};
export type ListIssuesResponse = { data: IssueResource[]; links?: PageLinks };

export type ListIssuesOptions = {
  project_id?: string;
  type?: (typeof ISSUE_TYPES)[number];
  severities?: string[];
  statuses?: string[];
  ignored?: boolean;
  limit?: number;
  starting_after?: string;
};

/** One page of an org's issues. Array filters are comma-separated (`explode: false`). */
export async function listIssues(config: SnykApiConfig, orgId: string, opts: ListIssuesOptions = {}): Promise<ListIssuesResponse> {
  const safeOrgId = sanitizePathSegment(orgId, "org_id");
  const search = new URLSearchParams();
  if (opts.project_id) {
    search.append("scan_item.id", sanitizePathSegment(opts.project_id, "project_id"));
    search.append("scan_item.type", "project");
  }
  if (opts.type) search.append("type", opts.type);
  if (opts.severities?.length) search.append("effective_severity_level", opts.severities.join(","));
  if (opts.statuses?.length) search.append("status", opts.statuses.join(","));
  if (opts.ignored !== undefined) search.append("ignored", String(opts.ignored));
  if (opts.limit !== undefined) search.append("limit", String(opts.limit));
  if (opts.starting_after) search.append("starting_after", opts.starting_after);
  const qs = encodeQuery(search);
  const res = await restFetch(config, `/orgs/${safeOrgId}/issues${qs ? `?${qs}` : ""}`);
  if (!res.ok) throw new Error(`REST listIssues failed: ${res.status} ${await res.text()}`);
  return res.json() as Promise<ListIssuesResponse>;
}

/** Safety cap when reading every matching issue: 50 pages of 100. */
const MAX_ISSUE_PAGES = 50;

/** Every issue matching the filters, 100 per page. Throws past the cap rather than work from a partial list. */
export async function listAllIssues(config: SnykApiConfig, orgId: string, opts: Omit<ListIssuesOptions, "limit" | "starting_after">): Promise<IssueResource[]> {
  const out: IssueResource[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < MAX_ISSUE_PAGES; page++) {
    const res = await listIssues(config, orgId, { ...opts, limit: 100, starting_after: cursor });
    out.push(...(res.data ?? []));
    const next = cursorFromLink(res.links?.next, "starting_after");
    if (!next) return out;
    cursor = next;
  }
  throw new Error(`More than ${MAX_ISSUE_PAGES * 100} matching issues; stopped rather than work from a partial list.`);
}

/** How many pages of open Snyk Code issues a finding lookup reads at most: 200 pages of 100. */
const MAX_FINDING_LOOKUP_PAGES = 200;

/**
 * The open Snyk Code issues for these repository-level finding IDs (lowercase). Across a whole
 * org it reads pages of 100 only until every finding has been seen, so a large org isn't read in
 * full; `complete` is then false, and other projects with the same finding may be missing from the
 * result. With projectIds, each of those projects is read in full instead.
 */
export async function findCodeIssues(
  config: SnykApiConfig,
  orgId: string,
  findingIds: string[],
  projectIds?: string[]
): Promise<{ byFinding: Map<string, IssueResource[]>; complete: boolean }> {
  const want = new Set(findingIds);
  const byFinding = new Map<string, IssueResource[]>();
  const scopes: { project_id?: string }[] = projectIds?.length ? projectIds.map((project_id) => ({ project_id })) : [{}];
  let pages = 0;
  for (const scope of scopes) {
    let cursor: string | undefined;
    for (;;) {
      if (pages >= MAX_FINDING_LOOKUP_PAGES) {
        throw new Error(`Read ${MAX_FINDING_LOOKUP_PAGES * 100} open Snyk Code issues without finding ${want.size - byFinding.size} of these findings. Pass project_ids with the projects they're in, so only those are read. Nothing was planned.`);
      }
      const res = await listIssues(config, orgId, { ...scope, type: "code", statuses: ["open"], limit: 100, starting_after: cursor });
      pages++;
      for (const i of res.data ?? []) {
        const f = i.attributes.key_asset?.toLowerCase();
        if (f && want.has(f)) byFinding.set(f, [...(byFinding.get(f) ?? []), i]);
      }
      const next = cursorFromLink(res.links?.next, "starting_after");
      if (!next) break;
      if (!projectIds?.length && byFinding.size === want.size) return { byFinding, complete: false };
      cursor = next;
    }
  }
  return { byFinding, complete: true };
}

// ---------------------------------------------------------------------------
// Open Source project ignores (V1 Ignores API).
// Docs: https://docs.snyk.io/developer-tools/snyk-api/reference/ignores-v1
// Responses (verified live): GET .../ignores is `{ [issueId]: [ { [path]: rule } ] }`, and
// GET .../ignore/{issueId} is that issue's array, `[ { "*": rule } ]`. These don't include
// ignores from `.snyk` files or security policies.
// ---------------------------------------------------------------------------

export const V1_REASON_TYPES = ["not-vulnerable", "wont-fix", "temporary-ignore"] as const;

/** One ignore rule as the V1 API returns it. */
export type V1IgnoreRule = {
  reason?: string;
  reasonType?: string;
  ignoredBy?: { id?: string; name?: string; email?: string; type?: string };
  created?: string;
  expires?: string;
  disregardIfFixable?: boolean;
  source?: string;
} & Record<string, unknown>;
/** An issue's ignores: a list of `{ path: rule }` entries. */
export type V1IssueIgnores = Record<string, V1IgnoreRule>[];

/** What the add endpoint takes. `expires` is left out for a permanent ignore (an empty string is rejected). */
export type V1NewIgnore = {
  ignorePath: string;
  reason: string;
  reasonType: (typeof V1_REASON_TYPES)[number];
  disregardIfFixable: boolean;
  expires?: string;
};

/**
 * Check an issue ID before it goes in a V1 URL. Unlike org and project IDs, these contain ':',
 * '.', '_' and, for license issues of scoped npm packages, '@' and '/' (snyk:lic:npm:@scope/pkg:MIT),
 * so they're checked against their own pattern and then percent-encoded.
 */
export function encodeIssueId(issueId: string): string {
  if (!issueId || typeof issueId !== "string" || issueId.length > 256 || !/^[A-Za-z0-9:._@/+-]+$/.test(issueId) || issueId.includes("..")) {
    throw new Error(`Invalid issue_id: ${JSON.stringify(issueId).slice(0, 80)}`);
  }
  return encodeURIComponent(issueId);
}

/** Flatten an issue's ignore entries into one item per path rule. */
export function ignoreRules(entries: V1IssueIgnores | undefined | null): { path: string; rule: V1IgnoreRule }[] {
  return (entries ?? []).flatMap((entry) => Object.entries(entry ?? {}).map(([path, rule]) => ({ path, rule: rule ?? {} })));
}

/** Every ignore stored on a project, keyed by issue ID. */
export async function listProjectIgnores(config: SnykApiConfig, orgId: string, projectId: string): Promise<Record<string, V1IssueIgnores>> {
  const org = sanitizePathSegment(orgId, "org_id");
  const project = sanitizePathSegment(projectId, "project_id");
  const res = await v1Fetch(config, `org/${org}/project/${project}/ignores`);
  if (!res.ok) throw new Error(`V1 listProjectIgnores failed: ${res.status} ${await res.text()}`);
  return ((await res.json()) ?? {}) as Record<string, V1IssueIgnores>;
}

/** One issue's ignores in a project; an empty list when it has none. */
export async function getIssueIgnores(config: SnykApiConfig, orgId: string, projectId: string, issueId: string): Promise<V1IssueIgnores> {
  const org = sanitizePathSegment(orgId, "org_id");
  const project = sanitizePathSegment(projectId, "project_id");
  const res = await v1Fetch(config, `org/${org}/project/${project}/ignore/${encodeIssueId(issueId)}`);
  if (res.status === 404) return [];
  if (!res.ok) throw new Error(`V1 getIssueIgnores failed: ${res.status} ${await res.text()}`);
  const body = (await res.json()) as unknown;
  return Array.isArray(body) ? (body as V1IssueIgnores) : [];
}

/** Add one ignore to an issue in a project (POST "Add ignore"). */
export async function addIssueIgnore(config: SnykApiConfig, orgId: string, projectId: string, issueId: string, ignore: V1NewIgnore): Promise<unknown> {
  const org = sanitizePathSegment(orgId, "org_id");
  const project = sanitizePathSegment(projectId, "project_id");
  const body: Record<string, unknown> = {
    ignorePath: ignore.ignorePath,
    reason: ignore.reason,
    reasonType: ignore.reasonType,
    disregardIfFixable: ignore.disregardIfFixable,
  };
  if (ignore.expires) body.expires = ignore.expires;
  const res = await v1Fetch(config, `org/${org}/project/${project}/ignore/${encodeIssueId(issueId)}`, {
    method: "POST",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`V1 addIssueIgnore failed: ${res.status} ${await res.text()}`);
  return res.json().catch(() => null);
}

/**
 * Remove every ignore on one issue in a project (DELETE "Delete ignores"; the endpoint takes no
 * ignore ID). Callers must have checked the issue has only the one ignore they mean to remove.
 */
export async function deleteIssueIgnores(config: SnykApiConfig, orgId: string, projectId: string, issueId: string): Promise<void> {
  const org = sanitizePathSegment(orgId, "org_id");
  const project = sanitizePathSegment(projectId, "project_id");
  const res = await v1Fetch(config, `org/${org}/project/${project}/ignore/${encodeIssueId(issueId)}`, { method: "DELETE" });
  if (!res.ok) throw new Error(`V1 deleteIssueIgnores failed: ${res.status} ${await res.text()}`);
}

// ---------------------------------------------------------------------------
// One Snyk Code ignore policy (REST Policies API, GA 2026-03-25).
// ---------------------------------------------------------------------------

/** One policy by ID; null when it doesn't exist (already deleted). */
export async function getIgnorePolicy(config: SnykApiConfig, orgId: string, policyId: string): Promise<IgnorePolicy | null> {
  const org = sanitizePathSegment(orgId, "org_id");
  const policy = sanitizePathSegment(policyId, "policy_id");
  const res = await restFetch(config, `/orgs/${org}/policies/${policy}`, { version: POLICIES_API_VERSION });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`REST getIgnorePolicy failed: ${res.status} ${await res.text()}`);
  return ((await res.json()) as { data: IgnorePolicy }).data;
}

/** Delete one policy by ID (204). */
export async function deleteIgnorePolicy(config: SnykApiConfig, orgId: string, policyId: string): Promise<void> {
  const org = sanitizePathSegment(orgId, "org_id");
  const policy = sanitizePathSegment(policyId, "policy_id");
  const res = await restFetch(config, `/orgs/${org}/policies/${policy}`, { method: "DELETE", version: POLICIES_API_VERSION });
  if (!res.ok && res.status !== 404) throw new Error(`REST deleteIgnorePolicy failed: ${res.status} ${await res.text()}`);
}

export type PolicyEvent = { type?: string; created_at?: string; created_by?: { id?: string; name?: string } };

/**
 * A policy's event history (create, edit, approve, reject, cancel, reopen). Early Access, so it
 * may not be served: returns null when it isn't (any 4xx), and callers fall back to timestamps.
 */
export async function listIgnorePolicyEvents(config: SnykApiConfig, orgId: string, policyId: string): Promise<PolicyEvent[] | null> {
  const org = sanitizePathSegment(orgId, "org_id");
  const policy = sanitizePathSegment(policyId, "policy_id");
  const res = await restFetch(config, `/orgs/${org}/policies/${policy}/events?limit=100`, { version: POLICIES_API_VERSION });
  if (res.status >= 400 && res.status < 500) return null;
  if (!res.ok) throw new Error(`REST listIgnorePolicyEvents failed: ${res.status} ${await res.text()}`);
  const body = (await res.json()) as { data?: { attributes?: PolicyEvent }[] };
  return (body.data ?? []).map((e) => e.attributes ?? {});
}
