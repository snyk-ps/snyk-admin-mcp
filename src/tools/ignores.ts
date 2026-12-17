/**
 * Ignore tools: find issues, create Open Source and Snyk Code ignores, review Open Source ignores,
 * and undo a batch of ignores this server made.
 *
 * Safeguards, because an ignore hides a security finding:
 * - Add only. The create tools only call Snyk's "add" endpoints. They never replace or remove an
 *   existing ignore, and they skip any issue that's already ignored, however it was ignored.
 * - Real issues only. Every issue is looked up in the dry run: it must be open in the named project
 *   (Open Source) or org (Snyk Code). No wildcards, no filters, at most 50 ignores per call.
 * - Deliberate and traceable. A reason, an ignore type, and an expiry (at most 365 days ahead, or an
 *   explicit permanent: true) are required. Every ignore carries a batch marker: Open Source in its
 *   reason, Snyk Code in its policy name. The dry run names the identity the ignores are made as.
 * - Same approval flow as every write tool, and the plan is checked again when applied.
 * - Undo removes only ignores from one batch that this token made, that nobody has changed since,
 *   and (Open Source) that are the only ignore on their issue, since Snyk's V1 delete removes every
 *   ignore on an issue at once.
 */
import { createHash, randomBytes } from "node:crypto";
import { z } from "zod";
import * as rest from "../snyk/rest.js";
import * as v1 from "../snyk/v1.js";
import * as ign from "../snyk/ignores.js";
import type { SnykApiConfig } from "../snyk/types.js";
import { runMutationTool, type ToolResult } from "../mutation.js";
import { DESTRUCTIVE, READ_ONLY, defineTool } from "./types.js";
import { formatOrgId, nextPageHint, pageCursors, pageLimitStep10, requireProjectsInOrg } from "./format.js";
import { renamedArgs } from "./guards.js";

// --- Limits and markers ---

const MAX_IGNORES_PER_CALL = 50;
const MAX_PROJECTS_PER_CALL = 25;
const MAX_EXPIRY_DAYS = 365;
const MIN_REASON = 10;
const MAX_REASON = 5000;
/** Stop applying after this many failures in a row with the same error: it will almost always repeat. */
const STOP_AFTER_SAME_FAILURES = 3;
const DAY_MS = 24 * 60 * 60 * 1000;
/** How far a policy's updated_at may trail its created_at before it counts as edited (timestamps fallback only). */
const EDIT_SLACK_MS = 60 * 1000;

type BatchKind = "os" | "code";
const BATCH_ID_PATTERN = /^(os|code)-\d{8}-[0-9a-f]{6}$/;

/** A new batch ID, e.g. os-20261216-7f3a9c: kind, UTC date, and 6 random hex characters. */
export function newBatchId(kind: BatchKind, now = new Date()): string {
  const date = now.toISOString().slice(0, 10).replace(/-/g, "");
  return `${kind}-${date}-${randomBytes(3).toString("hex")}`;
}
/** Appended to every Open Source ignore's reason. */
export const osReasonMarker = (batchId: string) => `[via snyk-admin-mcp, batch ${batchId}]`;
/** The start of every Snyk Code ignore's name: the batch, then (from 2.2.2) a fingerprint of what it was made with. */
export const codeNamePrefix = (batchId: string, fingerprint?: string) => `snyk-admin-mcp ${batchId}${fingerprint ? ` #${fingerprint}` : ""}: `;
/** A batch's name prefix, with or without a fingerprint (ignores made by 2.2.0 and 2.2.1 have none); group 1 is the fingerprint. */
const codeNamePattern = (batchId: string) => new RegExp(`^snyk-admin-mcp ${batchId}(?: #([0-9a-f]{8}))?: `);

/**
 * A short hash of what a Snyk Code ignore was made with: ignore type, reason, expiry, and finding.
 * It goes in the ignore's name, so undo can tell one nobody has edited from one someone changed,
 * whatever its review state: approving or rejecting an ignore changes none of these.
 */
export function codeIgnoreFingerprint(f: { ignore_type?: string; reason?: string; expires?: string; finding?: string }): string {
  const at = f.expires ? Date.parse(f.expires) : Number.NaN;
  const expires = f.expires ? (Number.isNaN(at) ? f.expires : new Date(at).toISOString()) : null;
  const canonical = JSON.stringify([f.ignore_type ?? null, (f.reason ?? "").trim(), expires, (f.finding ?? "").toLowerCase()]);
  return createHash("sha256").update(canonical).digest("hex").slice(0, 8);
}

const errorResult = (text: string): ToolResult => ({ content: [{ type: "text", text }], isError: true });
const RFC3339 = z.iso.datetime({ offset: true });

/** Expiry rules shared by both create tools. Returns a message when they're broken, else null. */
export function expiryError(ignoreType: string, expires: string | undefined, permanent: boolean | undefined, now = Date.now()): string | null {
  if (permanent && expires) return "Pass either expires or permanent: true, not both.";
  if (!permanent && !expires) return `Set expires (a date up to ${MAX_EXPIRY_DAYS} days ahead), or permanent: true for an ignore that never expires.`;
  if (permanent && ignoreType === "temporary-ignore") return "A temporary-ignore needs an expiry date. Use permanent: true only with not-vulnerable or wont-fix.";
  if (expires) {
    const at = Date.parse(expires);
    if (!(at > now)) return `expires (${expires}) must be in the future.`;
    if (at > now + MAX_EXPIRY_DAYS * DAY_MS) return `expires (${expires}) is more than ${MAX_EXPIRY_DAYS} days ahead. Pick an earlier date, or use permanent: true (not-vulnerable or wont-fix only).`;
  }
  return null;
}

const ignoreReasonSchema = z
  .string()
  .trim()
  .min(MIN_REASON, `Give a reason of at least ${MIN_REASON} characters: it's what people see on the ignored issue.`)
  .max(MAX_REASON)
  .describe("Why these issues are being ignored. Required; shown on every ignore");
const expirySchema = {
  expires: RFC3339.optional().describe(`When the ignores end (RFC3339), at most ${MAX_EXPIRY_DAYS} days ahead. Required unless permanent: true`),
  permanent: z.boolean().optional().describe("true for ignores that never expire (not-vulnerable or wont-fix only). Leave out to set expires instead"),
};

// --- Display helpers ---

function identityLabel(self: ign.SelfIdentity): string {
  const who = self.name ?? self.id;
  return self.type === "service_account" ? `service account "${who}"` : `user ${who}`;
}

function expiryText(expires: string | undefined): string {
  return expires ? `expires ${expires.slice(0, 10)}` : "never expires";
}

const representations = (i: ign.IssueResource) => (i.attributes.coordinates ?? []).flatMap((c) => c.representations ?? []);

/** "pkg@1.2.3" for an Open Source issue, "app.js:42" for a Code finding; "" when the API gave neither. */
function issueLocation(i: ign.IssueResource): string {
  for (const r of representations(i)) {
    const dep = (r as { dependency?: { package_name?: string; package_version?: string } }).dependency;
    if (dep?.package_name) return `${dep.package_name}${dep.package_version ? `@${dep.package_version}` : ""}`;
    const src = (r as { sourceLocation?: { file?: string; region?: { start?: { line?: number } } } }).sourceLocation;
    if (src?.file) return `${src.file}${src.region?.start?.line ? `:${src.region.start.line}` : ""}`;
  }
  return "";
}

/** Whether Snyk reports an upgrade, patch, or pin for this Open Source issue right now. */
export function isFixableNow(i: ign.IssueResource): boolean {
  return (i.attributes.coordinates ?? []).some((c) => c.is_upgradeable || c.is_patchable || c.is_pinnable);
}

function issueLine(i: ign.IssueResource): string {
  const a = i.attributes;
  const where = issueLocation(i);
  return `[${a.effective_severity_level ?? "?"}] ${a.title ?? "(no title)"}${where ? ` — ${where}` : ""}`;
}

/**
 * Org ignore settings that change how new ignores behave. Read softly: a failure only drops the note.
 * Verified live 2026-12-16 with the approval workflow on and auto-approve off: a new Snyk Code policy
 * starts as review "pending", while a V1 Open Source ignore is saved straight away with no review state.
 */
async function orgIgnoreSettingsNote(config: SnykApiConfig, orgId: string, kind: BatchKind): Promise<string> {
  try {
    const settings = (await v1.getOrgSettings(config, orgId)) as { ignores?: { approvalWorkflowEnabled?: boolean; autoApproveIgnores?: boolean; reasonRequired?: boolean } };
    const s = settings.ignores ?? {};
    const notes: string[] = [];
    // Snyk's approval workflow covers Snyk Code and Snyk Secrets, not Open Source, so in an org that
    // uses it, Open Source ignores skipping approval is worth a warning of its own, not a settings note.
    const warning = s.approvalWorkflowEnabled && kind === "os"
      ? "\n\nWarning: this org uses the ignore approval workflow, but Snyk's workflow covers Snyk Code and Snyk Secrets, not Open Source. These Open Source ignores take effect straight away, without approval."
      : "";
    if (s.approvalWorkflowEnabled && kind === "code") {
      notes.push(s.autoApproveIgnores
        ? "This org has the ignore approval workflow on, with auto-approve, so these ignores may be approved straight away."
        : "This org has the ignore approval workflow on, so these ignores start as pending review and take effect once someone approves them.");
    }
    if (s.reasonRequired) notes.push("This org requires a reason for every ignore (one is given).");
    return `${warning}${notes.length ? `\n\nOrg settings: ${notes.join(" ")}` : ""}`;
  } catch {
    return "";
  }
}

// --- Project types the Open Source tool refuses ---

/** Snyk Code, container OS packages, and IaC. The V1 Ignores API serves these too, but this tool is for Open Source. */
const NON_OPEN_SOURCE_TYPES = new Set(["sast", "apk", "deb", "rpm", "linux", "dockerfile", "terraformplan"]);
/** Container registry and Kubernetes origins: their projects are container images, even when the type is npm or maven. */
const CONTAINER_ORIGINS = new Set([
  "docker-hub", "ecr", "acr", "gcr", "quay", "artifactory-cr", "harbor-cr", "nexus-cr", "github-cr", "gitlab-cr",
  "digitalocean-cr", "google-artifact-cr", "kubernetes",
]);

export function nonOpenSourceReason(p: rest.ProjectResource): string | null {
  const type = p.attributes?.type ?? "";
  const origin = p.attributes?.origin ?? "";
  if (type === "sast") return "a Snyk Code project (use snyk_create_code_ignores)";
  if (NON_OPEN_SOURCE_TYPES.has(type)) return `a container project (type ${type})`;
  if (/config$/.test(type)) return `an IaC project (type ${type})`;
  if (CONTAINER_ORIGINS.has(origin)) return `a container image project (origin ${origin})`;
  return null;
}

/** One item's outcome in an apply: created, removed, skipped, already_removed, failed, or not_attempted. */
type ItemResult = { status: string; detail?: string } & Record<string, unknown>;

/** Run items one at a time, stopping after STOP_AFTER_SAME_FAILURES failures in a row with the same error. */
async function applyInTurn<T>(
  items: T[],
  run: (item: T) => Promise<ItemResult>,
  notAttempted: (item: T) => ItemResult
): Promise<{ results: ItemResult[]; stopped: string | null }> {
  const results: ItemResult[] = [];
  let lastError = "";
  let sameInARow = 0;
  let stopped: string | null = null;
  for (const item of items) {
    if (stopped) {
      results.push(notAttempted(item));
      continue;
    }
    const r = await run(item);
    results.push(r);
    if (r.status === "failed") {
      const err = (r.detail ?? "").slice(0, 200);
      sameInARow = err === lastError ? sameInARow + 1 : 1;
      lastError = err;
      if (sameInARow >= STOP_AFTER_SAME_FAILURES) stopped = err;
    } else {
      sameInARow = 0;
      lastError = "";
    }
  }
  return { results, stopped };
}

const errMessage = (err: unknown) => (err instanceof Error ? err.message : String(err));
const countBy = (rs: { status: string }[], status: string) => rs.filter((r) => r.status === status).length;

// --- snyk_list_issues ---

const ListIssuesArgsSchema = z.object({
  org_id: z.string().describe("Organization ID"),
  project_id: z.string().optional().describe("Only this project's issues"),
  type: z.enum(ign.ISSUE_TYPES).optional().describe("package_vulnerability or license (Open Source), or code (Snyk Code). Default: all"),
  severity: z.array(z.enum(ign.ISSUE_SEVERITIES)).optional().describe("Only these severities"),
  status: z.enum(["open", "resolved"]).default("open").describe("Default open"),
  ignored: z.boolean().optional().describe("true = only ignored issues, false = only issues not ignored. Default: both"),
  limit: pageLimitStep10("default 50 here"),
  starting_after: z.string().optional().describe("From next_starting_after"),
});

export const listIssues = defineTool({
  name: "snyk_list_issues",
  description: "List an org's issues, or one project's, one line each: severity, title, the package@version or file:line, the project, whether a fix is available (Open Source), whether it's ignored, and the ID to pass when ignoring it: the Snyk ID (e.g. SNYK-JS-QS-10019) for Open Source, the repository-level finding ID for Snyk Code. Filter by type, severity, status, and ignored. Use it to find issues for snyk_create_open_source_ignores and snyk_create_code_ignores. Read-only.",
  schema: ListIssuesArgsSchema,
  annotations: READ_ONLY,
  handler: async (a, config) => {
    const page = await ign.listIssues(config, a.org_id, {
      project_id: a.project_id,
      type: a.type,
      severities: a.severity,
      statuses: [a.status],
      ignored: a.ignored,
      limit: a.limit ?? 50,
      starting_after: a.starting_after,
    });
    const issues = page.data ?? [];
    const projectIds = [...new Set(issues.map((i) => i.relationships?.scan_item?.data?.id).filter((id): id is string => !!id))];
    const { found } = projectIds.length ? await rest.findProjectsByIds(config, a.org_id, projectIds) : { found: new Map<string, rest.ProjectResource>() };
    const lines = issues.map((i) => {
      const at = i.attributes;
      const pid = i.relationships?.scan_item?.data?.id;
      const project = pid ? `${found.get(pid.toLowerCase())?.attributes?.name ?? "(project)"} (${pid})` : "(no project)";
      const isCode = at.type === "code";
      const id = isCode ? `finding ID to ignore: ${at.key_asset ?? "(none: can't be ignored this way)"}` : `ID to ignore: ${at.key}`;
      const fix = isCode ? "" : isFixableNow(i) ? "; fix available" : "; no fix yet";
      return `- ${issueLine(i)}; ${id}; ${at.type ?? "?"}; project ${project}${fix}${at.ignored ? "; ignored" : ""}`;
    });
    const where = await formatOrgId(config, a.org_id);
    const pagination = pageCursors(page.links);
    const header = `${issues.length} ${a.status} issue${issues.length === 1 ? "" : "s"} in ${where}${a.project_id ? `, project ${a.project_id}` : ""}${pagination.next_starting_after ? " (more on the next page)" : ""}:`;
    return { content: [{ type: "text", text: `${header}\n\n${lines.join("\n") || "No matching issues."}${nextPageHint(pagination.next_starting_after)}` }], isError: false };
  },
});

// --- snyk_list_open_source_ignores ---

const ListOsIgnoresArgsSchema = z.object({
  org_id: z.string().describe("Organization ID"),
  project_ids: z.array(z.string().min(1)).min(1).max(MAX_PROJECTS_PER_CALL).describe(`Projects to list ignores for (up to ${MAX_PROJECTS_PER_CALL})`),
  batch_id: z.string().regex(BATCH_ID_PATTERN, "batch_id looks like os-20261216-7f3a9c").optional().describe("Only ignores this server made in this batch"),
  permanent_only: z.boolean().optional().describe("Only ignores with no expiry date"),
  expiring_within_days: z.number().int().min(1).max(MAX_EXPIRY_DAYS).optional().describe("Only ignores that expire within this many days"),
});

export const listOpenSourceIgnores = defineTool({
  name: "snyk_list_open_source_ignores",
  description: "List the Open Source ignores stored on up to 25 projects: issue ID, ignore type, expiry (or never, or until a fix is available), who made it and when, where (web, API, CLI), the reason, and the snyk-admin-mcp batch it came from, if any. Filter to one batch, to permanent ignores, or to ones expiring soon. Doesn't include ignores from .snyk files or security policies. For Snyk Code ignores use snyk_list_code_ignores. Read-only.",
  schema: ListOsIgnoresArgsSchema,
  annotations: READ_ONLY,
  handler: async (a, config) => {
    const projects = await requireProjectsInOrg(config, a.org_id, a.project_ids);
    const now = Date.now();
    const marker = a.batch_id ? osReasonMarker(a.batch_id) : null;
    const sections: string[] = [];
    let total = 0;
    for (const pid of [...new Set(a.project_ids.map((p) => p.toLowerCase()))]) {
      const project = projects.get(pid)!;
      const all = await ign.listProjectIgnores(config, a.org_id, project.id);
      const lines: string[] = [];
      for (const [issueId, entries] of Object.entries(all)) {
        for (const { path, rule } of ign.ignoreRules(entries)) {
          if (marker && !rule.reason?.includes(marker)) continue;
          if (a.permanent_only && (rule.expires || rule.disregardIfFixable)) continue;
          if (a.expiring_within_days && !(rule.expires && Date.parse(rule.expires) <= now + a.expiring_within_days * DAY_MS)) continue;
          const until = rule.expires ? expiryText(rule.expires) : rule.disregardIfFixable ? "until a fix is available" : "never expires";
          const fixNote = rule.expires && rule.disregardIfFixable ? ", or sooner if a fix is available" : "";
          const by = rule.ignoredBy?.name ? `; by ${rule.ignoredBy.name}${rule.created ? ` on ${rule.created.slice(0, 10)}` : ""}` : "";
          const batch = rule.reason?.match(/\[via snyk-admin-mcp, batch ((?:os|code)-\d{8}-[0-9a-f]{6})\]/)?.[1];
          const reason = rule.reason ? `; reason: ${rule.reason.length > 120 ? `${rule.reason.slice(0, 120)}…` : rule.reason}` : "";
          lines.push(`- ${issueId}${path !== "*" ? ` (path ${path})` : ""}: ${rule.reasonType ?? "?"}, ${until}${fixNote}${by}${rule.source ? ` via ${rule.source}` : ""}${batch ? `; batch ${batch}` : ""}${reason}`);
        }
      }
      total += lines.length;
      sections.push(`${project.attributes?.name ?? "(project)"} (${project.id}): ${lines.length} ignore${lines.length === 1 ? "" : "s"}${lines.length ? `\n${lines.join("\n")}` : ""}`);
    }
    const where = await formatOrgId(config, a.org_id);
    const filters = [a.batch_id ? `batch ${a.batch_id}` : "", a.permanent_only ? "permanent only" : "", a.expiring_within_days ? `expiring within ${a.expiring_within_days} days` : ""].filter(Boolean).join(", ");
    const text = `${total} Open Source ignore${total === 1 ? "" : "s"} in ${projects.size} project${projects.size === 1 ? "" : "s"} in ${where}${filters ? ` (${filters})` : ""}:\n\n${sections.join("\n\n")}`;
    return { content: [{ type: "text", text }], isError: false };
  },
});

// --- snyk_create_open_source_ignores ---

const CreateOsIgnoresArgsSchema = z.object({
  org_id: z.string().describe("Organization ID"),
  ignores: z
    .array(z.object({ project_id: z.string().min(1), issue_id: z.string().min(1).describe("Snyk ID, e.g. SNYK-JS-QS-10019 or snyk:lic:npm:pkg:GPL-2.0") }))
    .min(1)
    .max(MAX_IGNORES_PER_CALL)
    .optional()
    .describe(`Project and issue pairs to ignore (up to ${MAX_IGNORES_PER_CALL}). Or use issue_id with project_ids`),
  issue_id: z.string().min(1).optional().describe("One issue to ignore in every project in project_ids"),
  project_ids: z.array(z.string().min(1)).min(1).max(MAX_PROJECTS_PER_CALL).optional().describe(`With issue_id: the projects to ignore it in (up to ${MAX_PROJECTS_PER_CALL})`),
  ignore_type: z.enum(ign.V1_REASON_TYPES).describe("not-vulnerable, wont-fix, or temporary-ignore"),
  reason: ignoreReasonSchema,
  ...expirySchema,
  until_fix_available: z.boolean().optional().describe("Ignore only while no upgrade or patch is available. Default: true for temporary-ignore, false otherwise"),
  dry_run: z.boolean().default(true),
  approval_token: z.string().optional(),
});

type OsCreateItem = { project_id: string; project_name: string; issue_id: string; line: string; fixable_now: boolean };
type Skipped = { project_id?: string; id: string; why: string };
type OsCreatePlan = {
  org_id: string;
  batch_id: string;
  identity: string;
  ignore: ign.V1NewIgnore;
  create: OsCreateItem[];
  skipped: Skipped[];
  settings_note: string;
};

function describeExistingIgnore(rule: ign.V1IgnoreRule): string {
  const by = rule.ignoredBy?.name ? ` by ${rule.ignoredBy.name}` : "";
  const on = rule.created ? ` on ${rule.created.slice(0, 10)}` : "";
  return `already ignored (${rule.reasonType ?? "?"}${by}${on})`;
}

export const createOpenSourceIgnores = defineTool({
  name: "snyk_create_open_source_ignores",
  description: `Ignore Open Source issues (vulnerabilities and licenses) in named projects: pass ignores (project and issue pairs), or issue_id with project_ids to ignore one issue in several projects. Up to ${MAX_IGNORES_PER_CALL} ignores in up to ${MAX_PROJECTS_PER_CALL} projects per call. Only adds ignores: issues already ignored are skipped, and existing ignores are never changed. Each issue must be open in its project (find IDs with snyk_list_issues). Requires ignore_type, a reason, and expires (at most ${MAX_EXPIRY_DAYS} days ahead) or permanent: true. A temporary-ignore applies only while no fix is available unless until_fix_available is false; when an issue already has a fix, the dry run asks you to set until_fix_available yourself, because by default that ignore wouldn't take effect. Each ignore covers all dependency paths, and its reason gets a batch marker so snyk_undo_ignore_batch can undo the batch. Not for Snyk Code, container, or IaC projects. Use dry_run=true first, then dry_run=false with approval_token to apply.`,
  schema: CreateOsIgnoresArgsSchema,
  annotations: DESTRUCTIVE,
  handler: async (a, config) => {
    if (a.ignores && (a.issue_id || a.project_ids)) return errorResult("Pass either ignores, or issue_id with project_ids, not both.");
    if (!a.ignores && !(a.issue_id && a.project_ids)) return errorResult("Pass ignores (project and issue pairs), or issue_id with project_ids.");
    const expiry = expiryError(a.ignore_type, a.expires, a.permanent);
    if (expiry) return errorResult(expiry);
    const rawPairs = a.ignores ?? a.project_ids!.map((project_id) => ({ project_id, issue_id: a.issue_id! }));
    const seen = new Set<string>();
    const pairs = rawPairs
      .map((p) => ({ project_id: p.project_id.trim().toLowerCase(), issue_id: p.issue_id.trim() }))
      .filter((p) => {
        const k = `${p.project_id}|${p.issue_id}`;
        if (seen.has(k)) return false;
        seen.add(k);
        return true;
      })
      .sort((x, y) => `${x.project_id}|${x.issue_id}`.localeCompare(`${y.project_id}|${y.issue_id}`));
    for (const p of pairs) ign.encodeIssueId(p.issue_id);
    const projectIds = [...new Set(pairs.map((p) => p.project_id))];
    if (projectIds.length > MAX_PROJECTS_PER_CALL) return errorResult(`These ignores span ${projectIds.length} projects; the limit is ${MAX_PROJECTS_PER_CALL} per call. Split them into smaller calls.`);
    const untilFix = a.until_fix_available ?? a.ignore_type === "temporary-ignore";

    return await runMutationTool<OsCreatePlan>({
      action: "create_open_source_ignores",
      toolName: "snyk_create_open_source_ignores",
      dryRun: a.dry_run,
      approvalToken: a.approval_token,
      bindingArgs: { org_id: a.org_id, pairs, ignore_type: a.ignore_type, reason: a.reason, expires: a.expires ?? null, permanent: a.permanent ?? false, until_fix_available: untilFix },
      buildPlanData: async () => {
        const projects = await requireProjectsInOrg(config, a.org_id, projectIds);
        const refused = projectIds.map((id) => ({ id, why: nonOpenSourceReason(projects.get(id)!) })).filter((r) => r.why);
        if (refused.length) {
          throw new Error(`Not Open Source projects: ${refused.map((r) => `${projects.get(r.id)!.attributes?.name ?? r.id} (${r.id}) is ${r.why}`).join("; ")}. Nothing was planned.`);
        }
        const byProject = new Map<string, { issues: Map<string, ign.IssueResource>; ignores: Record<string, ign.V1IssueIgnores> }>();
        for (const pid of projectIds) {
          const [issues, ignores] = await Promise.all([
            ign.listAllIssues(config, a.org_id, { project_id: pid, statuses: ["open"] }),
            ign.listProjectIgnores(config, a.org_id, pid),
          ]);
          const openSource = issues.filter((i) => i.attributes.type === "package_vulnerability" || i.attributes.type === "license");
          byProject.set(pid, { issues: new Map(openSource.map((i) => [i.attributes.key, i])), ignores });
        }
        const missing = pairs.filter((p) => !byProject.get(p.project_id)!.issues.has(p.issue_id));
        if (missing.length) {
          throw new Error(`${missing.length} issue(s) aren't open Open Source issues in the project given: ${missing.map((m) => `${m.issue_id} in ${m.project_id}`).join(", ")}. Use snyk_list_issues with project_id to find the IDs. Nothing was planned.`);
        }
        const [self, settings_note] = await Promise.all([ign.getSelf(config), orgIgnoreSettingsNote(config, a.org_id, "os")]);
        const batch_id = newBatchId("os");
        const create: OsCreateItem[] = [];
        const skipped: Skipped[] = [];
        for (const p of pairs) {
          const { issues, ignores } = byProject.get(p.project_id)!;
          const issue = issues.get(p.issue_id)!;
          const existing = ign.ignoreRules(ignores[p.issue_id]);
          if (existing.length) skipped.push({ project_id: p.project_id, id: p.issue_id, why: describeExistingIgnore(existing[0].rule) });
          else if (issue.attributes.ignored) skipped.push({ project_id: p.project_id, id: p.issue_id, why: "already ignored by a .snyk file or a security policy" });
          else create.push({ project_id: p.project_id, project_name: projects.get(p.project_id)!.attributes?.name ?? "(project)", issue_id: p.issue_id, line: issueLine(issue), fixable_now: isFixableNow(issue) });
        }
        // By default a temporary-ignore applies only while no fix is available, so on an issue that
        // already has one it would be created and never take effect. Make that choice explicit.
        const fixableNow = create.filter((c) => c.fixable_now);
        if (untilFix && a.until_fix_available === undefined && fixableNow.length) {
          const one = fixableNow.length === 1;
          throw new Error(`${fixableNow.length} of these issues already ${one ? "has" : "have"} a fix available: ${fixableNow.map((c) => `${c.issue_id} in ${c.project_name}`).join(", ")}. By default a temporary-ignore applies only while no fix is available, so the ignore wouldn't take effect on ${one ? "it" : "them"}. Pass until_fix_available: false to ignore ${one ? "it" : "them"} until the expiry date anyway, or leave ${one ? "it" : "them"} out and apply the fix. Nothing was planned.`);
        }
        const ignore: ign.V1NewIgnore = {
          ignorePath: "*",
          reason: `${a.reason} ${osReasonMarker(batch_id)}`,
          reasonType: a.ignore_type,
          disregardIfFixable: untilFix,
          ...(a.expires ? { expires: new Date(a.expires).toISOString() } : {}),
        };
        return { org_id: a.org_id, batch_id, identity: identityLabel(self), ignore, create, skipped, settings_note };
      },
      describeDryRun: async (data) => {
        const where = await formatOrgId(config, data.org_id);
        const projects = new Set(data.create.map((c) => c.project_id));
        const head = data.create.length
          ? `Dry run – will ignore ${data.create.length} Open Source issue${data.create.length === 1 ? "" : "s"} in ${projects.size} project${projects.size === 1 ? "" : "s"} in ${where}, as ${data.identity}. Batch ${data.batch_id}.`
          : `Dry run – nothing to ignore in ${where}: every issue given is already ignored.`;
        const how = `Ignore type ${data.ignore.reasonType}; ${expiryText(data.ignore.expires)}; ${data.ignore.disregardIfFixable ? "only while no fix is available" : "even if a fix becomes available"}; all dependency paths.\nReason: "${data.ignore.reason}"`;
        const groups = [...projects].map((pid) => {
          const items = data.create.filter((c) => c.project_id === pid);
          const lines = items.map((c) => `- ${c.line} (${c.issue_id})${c.fixable_now && data.ignore.disregardIfFixable ? " — a fix is available now, so this ignore won't take effect while it is" : ""}`);
          return `${items[0].project_name} (${pid}):\n${lines.join("\n")}`;
        });
        const fixable = data.create.filter((c) => c.fixable_now).length;
        const fixNote = fixable && data.ignore.disregardIfFixable
          ? `\n\nNote: ${fixable} of these ${fixable === 1 ? "has" : "have"} a fix available now. With "only while no fix is available", ${fixable === 1 ? "it stays" : "they stay"} open until the fix is applied; upgrading fixes ${fixable === 1 ? "it" : "them"} instead.`
          : "";
        const skipped = data.skipped.length ? `\n\nSkipped (${data.skipped.length}):\n${data.skipped.map((s) => `- ${s.id} in ${s.project_id}: ${s.why}`).join("\n")}` : "";
        const undo = data.create.length ? `\n\nTo undo later: snyk_undo_ignore_batch with org_id, batch_id "${data.batch_id}", and project_ids ${JSON.stringify([...projects])}.` : "";
        const plan = { org_id: data.org_id, batch_id: data.batch_id, ignores: data.create.map((c) => ({ project_id: c.project_id, issue_id: c.issue_id })) };
        return `${head}${data.create.length ? `\n\n${how}\n\n${groups.join("\n\n")}` : ""}${fixNote}${data.settings_note}${skipped}${undo}\n\nPlan:\n${JSON.stringify(plan, null, 2)}`;
      },
      apply: async (data) => {
        const current = new Map<string, Record<string, ign.V1IssueIgnores>>();
        const { results, stopped } = await applyInTurn(
          data.create,
          async (c) => {
            const base = { project_id: c.project_id, issue_id: c.issue_id };
            try {
              // Checked again: the approval token lives 10 minutes, and someone may have ignored it since.
              if (!current.has(c.project_id)) current.set(c.project_id, await ign.listProjectIgnores(config, data.org_id, c.project_id));
              const now = ign.ignoreRules(current.get(c.project_id)![c.issue_id]);
              if (now.length) return { ...base, status: "skipped", detail: `${describeExistingIgnore(now[0].rule)} since the dry run` };
              await ign.addIssueIgnore(config, data.org_id, c.project_id, c.issue_id, data.ignore);
              const saved = ign.ignoreRules(await ign.getIssueIgnores(config, data.org_id, c.project_id, c.issue_id)).find((r) => r.rule.reason === data.ignore.reason);
              if (!saved) return { ...base, status: "failed", detail: "Snyk accepted the request, but the ignore wasn't there when read back" };
              const diffs: string[] = [];
              if (saved.rule.reasonType !== data.ignore.reasonType) diffs.push(`type ${saved.rule.reasonType}`);
              if (Boolean(saved.rule.disregardIfFixable) !== data.ignore.disregardIfFixable) diffs.push(`until a fix is available: ${saved.rule.disregardIfFixable}`);
              if ((saved.rule.expires ? Date.parse(saved.rule.expires) : null) !== (data.ignore.expires ? Date.parse(data.ignore.expires) : null)) diffs.push(`expiry ${saved.rule.expires ?? "none"}`);
              const by = saved.rule.ignoredBy?.name ? `ignored by ${saved.rule.ignoredBy.name}` : "ignored";
              return diffs.length ? { ...base, status: "failed", detail: `created, but saved with different values: ${diffs.join(", ")}` } : { ...base, status: "created", detail: by };
            } catch (err) {
              return { ...base, status: "failed", detail: errMessage(err) };
            }
          },
          (c) => ({ project_id: c.project_id, issue_id: c.issue_id, status: "not_attempted" })
        );
        const where = await formatOrgId(config, data.org_id);
        const created = countBy(results, "created");
        const failed = countBy(results, "failed");
        const summary = `Created ${created} of ${data.create.length} Open Source ignore${data.create.length === 1 ? "" : "s"} in ${where} (batch ${data.batch_id})${failed ? `; ${failed} failed` : ""}${countBy(results, "skipped") ? `; ${countBy(results, "skipped")} skipped` : ""}.`;
        const stopNote = stopped ? `\n\nStopped after ${STOP_AFTER_SAME_FAILURES} failures in a row with the same error; ${countBy(results, "not_attempted")} weren't attempted. Error: ${stopped}` : "";
        const projects = [...new Set(data.create.map((c) => c.project_id))];
        const undo = created ? `\n\nTo undo: snyk_undo_ignore_batch with org_id, batch_id "${data.batch_id}", and project_ids ${JSON.stringify(projects)}.` : "";
        return `${summary}${stopNote}${undo}\n\nResults:\n${JSON.stringify({ batch_id: data.batch_id, results }, null, 2)}`;
      },
    });
  },
});

// --- snyk_create_code_ignores ---

const CreateCodeIgnoresArgsSchema = z.object({
  org_id: z.string().describe("Organization ID"),
  finding_ids: z
    .array(z.string().min(1))
    .min(1)
    .max(MAX_IGNORES_PER_CALL)
    .describe(`Repository-level finding IDs to ignore (the "finding ID to ignore" from snyk_list_issues), up to ${MAX_IGNORES_PER_CALL}`),
  project_ids: z
    .array(z.string().min(1))
    .min(1)
    .max(MAX_PROJECTS_PER_CALL)
    .optional()
    .describe(`Look for the findings only in these Snyk Code projects (up to ${MAX_PROJECTS_PER_CALL}). Faster in a large org; the ignores still apply across each repository`),
  ignore_type: z.enum(rest.IGNORE_TYPES).describe("not-vulnerable, wont-fix, or temporary-ignore"),
  reason: ignoreReasonSchema,
  ...expirySchema,
  dry_run: z.boolean().default(true),
  approval_token: z.string().optional(),
});

type CodeCreateItem = { finding_id: string; line: string; projects: string[]; content: rest.IgnorePolicyContent };
type CodeCreatePlan = { org_id: string; batch_id: string; identity: string; create: CodeCreateItem[]; projects_complete: boolean; skipped: Skipped[]; settings_note: string };

const findingOf = (p: rest.IgnorePolicy) => p.attributes.conditions_group?.conditions?.[0]?.value;
const ignoreInEffect = (p: rest.IgnorePolicy, now: number) => {
  const e = p.attributes.action?.data?.expires;
  return p.attributes.review !== "rejected" && !(e && Date.parse(e) <= now);
};

/** Every Snyk Code ignore in the org; a 403 means consistent ignores aren't on, which is said plainly. */
async function codeIgnoresOrExplain(config: SnykApiConfig, orgId: string): Promise<rest.IgnorePolicy[]> {
  try {
    return await rest.listAllIgnorePolicies(config, orgId);
  } catch (err) {
    if (/ 403 /.test(errMessage(err))) {
      const where = await formatOrgId(config, orgId);
      throw new Error(`Snyk Code consistent ignores ("Ignores across the repository for Snyk Code") aren't turned on in ${where}, or this token can't manage Snyk Code ignores there. Nothing was planned.`);
    }
    throw err;
  }
}

export const createCodeIgnores = defineTool({
  name: "snyk_create_code_ignores",
  description: `Ignore Snyk Code findings across their repository (every branch, the CLI, IDEs, and PR checks) with consistent ignores, one per finding, up to ${MAX_IGNORES_PER_CALL} per call. Only adds: findings that already have an ignore in effect or pending are skipped, and existing ignores are never changed. Each finding must be an open Snyk Code issue in the org (find finding IDs with snyk_list_issues, type code); in a large org, pass project_ids to look only in those projects. Requires ignore_type, a reason, and expires (at most ${MAX_EXPIRY_DAYS} days ahead) or permanent: true. Each ignore's name starts with a batch marker and a fingerprint of what it was made with, so snyk_undo_ignore_batch can undo the batch and tell whether anyone edited an ignore since. The org needs Snyk Code consistent ignores turned on. Use dry_run=true first, then dry_run=false with approval_token to apply.`,
  schema: CreateCodeIgnoresArgsSchema,
  annotations: DESTRUCTIVE,
  handler: async (a, config) => {
    const expiry = expiryError(a.ignore_type, a.expires, a.permanent);
    if (expiry) return errorResult(expiry);
    const findingIds = [...new Set(a.finding_ids.map((f) => f.trim().toLowerCase()))].sort();
    const projectIds = a.project_ids ? [...new Set(a.project_ids.map((p) => p.trim().toLowerCase()))].sort() : null;

    return await runMutationTool<CodeCreatePlan>({
      action: "create_code_ignores",
      toolName: "snyk_create_code_ignores",
      dryRun: a.dry_run,
      approvalToken: a.approval_token,
      bindingArgs: { org_id: a.org_id, finding_ids: findingIds, project_ids: projectIds, ignore_type: a.ignore_type, reason: a.reason, expires: a.expires ?? null, permanent: a.permanent ?? false },
      buildPlanData: async () => {
        if (projectIds) await requireProjectsInOrg(config, a.org_id, projectIds);
        const [existingIgnores, lookup] = await Promise.all([
          codeIgnoresOrExplain(config, a.org_id),
          ign.findCodeIssues(config, a.org_id, findingIds, projectIds ?? undefined),
        ]);
        const { byFinding, complete } = lookup;
        const missing = findingIds.filter((f) => !byFinding.has(f));
        if (missing.length) {
          const where = projectIds ? "those projects" : "this org";
          throw new Error(`${missing.length} finding ID(s) aren't open Snyk Code issues in ${where}: ${missing.join(", ")}. Use snyk_list_issues with type code to find them. Nothing was planned.`);
        }
        const now = Date.now();
        const covered = new Map(existingIgnores.filter((p) => ignoreInEffect(p, now)).map((p) => [findingOf(p)?.toLowerCase(), p]));
        const [self, settings_note] = await Promise.all([ign.getSelf(config), orgIgnoreSettingsNote(config, a.org_id, "code")]);
        const seenIn = [...new Set([...byFinding.values()].flat().map((i) => i.relationships?.scan_item?.data?.id).filter((id): id is string => !!id))];
        const { found } = seenIn.length ? await rest.findProjectsByIds(config, a.org_id, seenIn) : { found: new Map<string, rest.ProjectResource>() };
        const batch_id = newBatchId("code");
        const expires = a.expires ? new Date(a.expires).toISOString() : undefined;
        const create: CodeCreateItem[] = [];
        const skipped: Skipped[] = [];
        for (const f of findingIds) {
          const existing = covered.get(f);
          if (existing) {
            skipped.push({ id: f, why: `already has a Snyk Code ignore (${existing.attributes.name}${existing.attributes.review === "pending" ? ", pending review" : ""})` });
            continue;
          }
          const instances = byFinding.get(f)!;
          const first = instances[0];
          const where = issueLocation(first);
          const fingerprint = codeIgnoreFingerprint({ ignore_type: a.ignore_type, reason: a.reason, expires, finding: f });
          const name = `${codeNamePrefix(batch_id, fingerprint)}${first.attributes.title ?? "Snyk Code finding"}${where ? ` in ${where}` : ""}`.slice(0, 255);
          const projects = [...new Set(instances.map((i) => i.relationships?.scan_item?.data?.id).filter((id): id is string => !!id))].map((id) => found.get(id.toLowerCase())?.attributes?.name ?? id);
          create.push({
            finding_id: f,
            line: issueLine(first),
            projects,
            content: {
              name,
              action_type: "ignore",
              action: { data: { ignore_type: a.ignore_type, reason: a.reason, ...(expires ? { expires } : {}) } },
              conditions_group: { logical_operator: "and", conditions: [{ field: "snyk/asset/finding/v1", operator: "includes", value: f }] },
            },
          });
        }
        return { org_id: a.org_id, batch_id, identity: identityLabel(self), create, projects_complete: complete, skipped, settings_note };
      },
      describeDryRun: async (data) => {
        const where = await formatOrgId(config, data.org_id);
        const first = data.create[0]?.content.action.data;
        const n = data.create.length;
        const head = n
          ? `Dry run – will create ${n} Snyk Code ignore${n === 1 ? "" : "s"} in ${where}, as ${data.identity}. Batch ${data.batch_id}. Each ignores its finding across the whole repository: every branch, the CLI, IDEs, and PR checks. One request each; not atomic.`
          : `Dry run – nothing to ignore in ${where}: every finding given already has a Snyk Code ignore.`;
        const how = first ? `Ignore type ${first.ignore_type}; ${expiryText(first.expires)}.\nReason: "${first.reason}"` : "";
        const seen = data.projects_complete ? "seen in" : "seen in at least";
        const lines = data.create.map((c) => `- ${c.line} (finding ${c.finding_id}); ${seen} ${c.projects.join(", ")}\n  Name: "${c.content.name}"`);
        const skipped = data.skipped.length ? `\n\nSkipped (${data.skipped.length}):\n${data.skipped.map((s) => `- ${s.id}: ${s.why}`).join("\n")}` : "";
        const undo = n ? `\n\nTo undo later: snyk_undo_ignore_batch with org_id and batch_id "${data.batch_id}". The ignored findings disappear from projects after their next test.` : "";
        const plan = { org_id: data.org_id, batch_id: data.batch_id, finding_ids: data.create.map((c) => c.finding_id) };
        return `${head}${how ? `\n\n${how}` : ""}${lines.length ? `\n\n${lines.join("\n")}` : ""}${data.settings_note}${skipped}${undo}\n\nPlan:\n${JSON.stringify(plan, null, 2)}`;
      },
      apply: async (data) => {
        const now = Date.now();
        const current = new Map((await rest.listAllIgnorePolicies(config, data.org_id)).filter((p) => ignoreInEffect(p, now)).map((p) => [findingOf(p)?.toLowerCase(), p]));
        const { results, stopped } = await applyInTurn(
          data.create,
          async (c) => {
            const base = { finding_id: c.finding_id };
            try {
              const existing = current.get(c.finding_id);
              if (existing) return { ...base, status: "skipped", detail: `got a Snyk Code ignore since the dry run (${existing.attributes.name})` };
              const created = await rest.createIgnorePolicy(config, data.org_id, c.content);
              const saved = (await ign.getIgnorePolicy(config, data.org_id, created.id)) ?? created;
              const s = saved.attributes;
              const diffs: string[] = [];
              if (s.name !== c.content.name) diffs.push(`name "${s.name}"`);
              if (s.action?.data?.ignore_type !== c.content.action.data.ignore_type) diffs.push(`type ${s.action?.data?.ignore_type}`);
              if ((s.action?.data?.reason ?? "").trim() !== (c.content.action.data.reason ?? "").trim()) diffs.push("reason");
              if ((s.action?.data?.expires ? Date.parse(s.action.data.expires) : null) !== (c.content.action.data.expires ? Date.parse(c.content.action.data.expires) : null)) diffs.push(`expiry ${s.action?.data?.expires ?? "none"}`);
              if (findingOf(saved)?.toLowerCase() !== c.finding_id) diffs.push(`finding ${findingOf(saved)}`);
              const review = s.review ? `; review ${s.review}` : "";
              return diffs.length
                ? { ...base, ignore_id: created.id, status: "failed", detail: `created, but saved with different values: ${diffs.join(", ")}` }
                : { ...base, ignore_id: created.id, status: "created", review: s.review, detail: `ignore ${created.id}${review}` };
            } catch (err) {
              return { ...base, status: "failed", detail: errMessage(err) };
            }
          },
          (c) => ({ finding_id: c.finding_id, status: "not_attempted" })
        );
        const where = await formatOrgId(config, data.org_id);
        const created = countBy(results, "created");
        const failed = countBy(results, "failed");
        const pending = results.filter((r) => r.status === "created" && r.review === "pending").length;
        const n = data.create.length;
        const summary = `Created ${created} of ${n} Snyk Code ignore${n === 1 ? "" : "s"} in ${where} (batch ${data.batch_id})${failed ? `; ${failed} failed` : ""}${countBy(results, "skipped") ? `; ${countBy(results, "skipped")} skipped` : ""}.${pending ? ` ${pending === created ? (pending === 1 ? "It is" : "All are") : `${pending} ${pending === 1 ? "is" : "are"}`} pending review and ${pending === 1 ? "takes" : "take"} effect once someone approves ${pending === 1 ? "it" : "them"}.` : ""} Retest the affected projects for the ignores to show.`;
        const stopNote = stopped ? `\n\nStopped after ${STOP_AFTER_SAME_FAILURES} failures in a row with the same error; ${countBy(results, "not_attempted")} weren't attempted. Error: ${stopped}` : "";
        const undo = created ? `\n\nTo undo: snyk_undo_ignore_batch with org_id and batch_id "${data.batch_id}".` : "";
        return `${summary}${stopNote}${undo}\n\nResults:\n${JSON.stringify({ batch_id: data.batch_id, results }, null, 2)}`;
      },
    });
  },
});

// --- snyk_undo_ignore_batch ---

// Strict: policy_ids (renamed in 2.2.2) must fail, not be dropped and widen the undo to the whole batch.
const UndoBatchArgsSchema = z.strictObject({
  org_id: z.string().describe("Organization ID the batch was created in"),
  batch_id: z.string().regex(BATCH_ID_PATTERN, "batch_id looks like os-20261216-7f3a9c or code-20261216-7f3a9c").describe("From the create tool's result"),
  project_ids: z.array(z.string().min(1)).min(1).max(MAX_PROJECTS_PER_CALL).optional().describe("Open Source batches: the projects from the create result. Required for os- batches"),
  issue_ids: z.array(z.string().min(1)).min(1).max(MAX_IGNORES_PER_CALL).optional().describe("Open Source batches: undo only these issues"),
  ignore_ids: z.array(z.string().min(1)).min(1).max(MAX_IGNORES_PER_CALL).optional().describe("Snyk Code batches: undo only these ignores (their IDs from the create result or snyk_list_code_ignores)"),
  include_reviewed: z.boolean().optional().describe("Snyk Code batches made before 2.2.2, whose ignores have no fingerprint: also remove ignores approved or rejected since they were made, though they can't be checked for edits"),
  dry_run: z.boolean().default(true),
  approval_token: z.string().optional(),
}, renamedArgs({ policy_ids: "ignore_ids" }, "2.2.2"));

type OsRemoval = { project_id: string; project_name: string; issue_id: string; created?: string; summary: string };
type CodeRemoval = { ignore_id: string; name: string; finding?: string; review?: string; created_at?: string };
type UndoPlan = { org_id: string; batch_id: string; kind: BatchKind; self_id: string; include_reviewed: boolean; os: OsRemoval[]; code: CodeRemoval[]; skipped: Skipped[] };

/** Why an Open Source issue's ignores can't be undone safely, or null when they can. */
export function osUndoBlocker(rules: { path: string; rule: ign.V1IgnoreRule }[], marker: string, selfId: string): string | null {
  const ours = rules.filter((r) => r.rule.reason?.includes(marker));
  if (!ours.length) return "no ignore from this batch on it any more";
  if (rules.length > 1) return `it has ${rules.length} ignores, and Snyk's delete would remove them all; remove this batch's one in the Snyk UI`;
  const { path, rule } = ours[0];
  if (path !== "*") return `its ignore covers path ${path}, not all paths as this server makes them`;
  if (rule.ignoredBy?.id !== selfId) return `made by ${rule.ignoredBy?.name ?? "someone else"}, not this token's identity`;
  return null;
}

/**
 * Why a Snyk Code ignore can't be undone safely, or null when it can. An ignore made from 2.2.2 on
 * carries a fingerprint of its type, reason, expiry, and finding in its name, so an edit is caught
 * exactly and a review (approve, reject) doesn't count as one. Older ignores have no fingerprint:
 * for those a changed updated_at counts as an edit unless the review history explains it, and one
 * that was approved or rejected is removed only with includeReviewed, since an edit can't be ruled out.
 */
export function codeUndoBlocker(p: rest.IgnorePolicy, batchId: string, selfId: string, events: ign.PolicyEvent[] | null, includeReviewed = false): string | null {
  const a = p.attributes;
  const marker = a.name?.match(codeNamePattern(batchId));
  if (!marker) return "its name no longer has this batch's marker";
  if (a.created_by?.id !== selfId) return `made by ${a.created_by?.name ?? "someone else"}, not this token's identity`;
  if ((a.conditions_group?.conditions?.length ?? 0) !== 1) return "its conditions have changed";
  const fingerprint = marker[1];
  if (fingerprint) {
    const now = codeIgnoreFingerprint({ ignore_type: a.action?.data?.ignore_type, reason: a.action?.data?.reason, expires: a.action?.data?.expires, finding: findingOf(p) });
    return now === fingerprint ? null : "its ignore type, reason, expiry, or finding changed since it was made; remove it in the Snyk UI if it should still go";
  }
  // No fingerprint (made by 2.2.0 or 2.2.1). The review history (Early Access) records create,
  // approve, and edit events with what changed (verified live 2026-12-16; Snyk also refuses to change
  // an approved ignore's reason), but it has come back empty before. So a changed updated_at is an
  // edit unless the history shows a review, or the review state does and includeReviewed accepts that.
  if (events?.some((e) => e.type === "edit")) return "edited since it was made; remove it in the Snyk UI if it should still go";
  const touched = !!(a.created_at && a.updated_at && Date.parse(a.updated_at) - Date.parse(a.created_at) > EDIT_SLACK_MS);
  if (!touched || events?.some((e) => e.type && e.type !== "edit" && e.type !== "create")) return null;
  if (a.review === "approved" || a.review === "rejected") {
    return includeReviewed
      ? null
      : `${a.review} since it was made, before ignores carried a fingerprint, so an edit can't be ruled out. Pass include_reviewed: true to remove it anyway`;
  }
  return "edited since it was made; remove it in the Snyk UI if it should still go";
}

export const undoIgnoreBatch = defineTool({
  name: "snyk_undo_ignore_batch",
  description: "Undo a batch of ignores made by snyk_create_open_source_ignores or snyk_create_code_ignores, using the batch_id from its result. Removes only ignores from that batch that this token's identity made and that nobody has changed since. For Open Source (os- batches, pass the project_ids from the create result), it removes an issue's ignore only when it's the only ignore on that issue, because Snyk's delete removes every ignore on an issue at once. For Snyk Code, a fingerprint in each ignore's name shows whether it was edited; approving or rejecting it doesn't count. Can't remove any other ignore. Pass issue_ids or ignore_ids to undo part of a batch. The issues show as open again (Snyk Code after the next test). Use dry_run=true first, then dry_run=false with approval_token to apply.",
  schema: UndoBatchArgsSchema,
  annotations: DESTRUCTIVE,
  handler: async (a, config) => {
    const kind: BatchKind = a.batch_id.startsWith("os-") ? "os" : "code";
    if (kind === "os" && !a.project_ids) return errorResult("An os- batch needs project_ids: the projects listed in the create tool's result.");
    if (kind === "os" && (a.ignore_ids || a.include_reviewed !== undefined)) return errorResult("ignore_ids and include_reviewed are for code- batches; for an os- batch use issue_ids.");
    if (kind === "code" && (a.project_ids || a.issue_ids)) return errorResult("A code- batch takes no project_ids or issue_ids; use ignore_ids to undo part of it.");
    const projectIds = a.project_ids ? [...new Set(a.project_ids.map((p) => p.toLowerCase()))].sort() : [];
    const issueFilter = a.issue_ids ? [...new Set(a.issue_ids.map((i) => i.trim()))].sort() : null;
    const ignoreFilter = a.ignore_ids ? [...new Set(a.ignore_ids.map((p) => p.toLowerCase()))].sort() : null;
    const includeReviewed = a.include_reviewed ?? false;
    const marker = osReasonMarker(a.batch_id);
    const namePattern = codeNamePattern(a.batch_id);

    return await runMutationTool<UndoPlan>({
      action: "undo_ignore_batch",
      toolName: "snyk_undo_ignore_batch",
      dryRun: a.dry_run,
      approvalToken: a.approval_token,
      bindingArgs: { org_id: a.org_id, batch_id: a.batch_id, project_ids: projectIds, issue_ids: issueFilter, ignore_ids: ignoreFilter, include_reviewed: includeReviewed },
      buildPlanData: async () => {
        const self = await ign.getSelf(config);
        const os: OsRemoval[] = [];
        const code: CodeRemoval[] = [];
        const skipped: Skipped[] = [];
        if (kind === "os") {
          const projects = await requireProjectsInOrg(config, a.org_id, projectIds);
          const inBatch = new Set<string>();
          for (const pid of projectIds) {
            const all = await ign.listProjectIgnores(config, a.org_id, pid);
            for (const [issueId, entries] of Object.entries(all)) {
              const rules = ign.ignoreRules(entries);
              if (!rules.some((r) => r.rule.reason?.includes(marker))) continue;
              inBatch.add(issueId);
              if (issueFilter && !issueFilter.includes(issueId)) continue;
              const blocker = osUndoBlocker(rules, marker, self.id);
              if (blocker) {
                skipped.push({ project_id: pid, id: issueId, why: blocker });
                continue;
              }
              const rule = rules[0].rule;
              os.push({ project_id: pid, project_name: projects.get(pid)!.attributes?.name ?? "(project)", issue_id: issueId, created: rule.created, summary: `${rule.reasonType ?? "?"}, ${expiryText(rule.expires)}${rule.created ? `, made ${rule.created.slice(0, 10)}` : ""}` });
            }
          }
          const notInBatch = (issueFilter ?? []).filter((i) => !inBatch.has(i));
          if (notInBatch.length) throw new Error(`Not ignored by batch ${a.batch_id} in those projects: ${notInBatch.join(", ")}. Nothing was planned.`);
        } else {
          const ours = (await rest.listAllIgnorePolicies(config, a.org_id)).filter((p) => namePattern.test(p.attributes.name ?? ""));
          if (ignoreFilter) {
            const ids = new Set(ours.map((p) => p.id.toLowerCase()));
            const notInBatch = ignoreFilter.filter((id) => !ids.has(id));
            if (notInBatch.length) throw new Error(`Not Snyk Code ignores from batch ${a.batch_id}: ${notInBatch.join(", ")}. Nothing was planned.`);
          }
          for (const p of ours) {
            if (ignoreFilter && !ignoreFilter.includes(p.id.toLowerCase())) continue;
            const events = await ign.listIgnorePolicyEvents(config, a.org_id, p.id);
            const blocker = codeUndoBlocker(p, a.batch_id, self.id, events, includeReviewed);
            if (blocker) skipped.push({ id: p.id, why: `${p.attributes.name}: ${blocker}` });
            else code.push({ ignore_id: p.id, name: p.attributes.name, finding: findingOf(p), review: p.attributes.review, created_at: p.attributes.created_at });
          }
        }
        return { org_id: a.org_id, batch_id: a.batch_id, kind, self_id: self.id, include_reviewed: includeReviewed, os, code, skipped };
      },
      describeDryRun: async (data) => {
        const where = await formatOrgId(config, data.org_id);
        const count = data.os.length + data.code.length;
        const head = count
          ? `Dry run – will remove ${count} ignore${count === 1 ? "" : "s"} that snyk-admin-mcp made in batch ${data.batch_id}, from ${where}. ${data.kind === "os" ? "The issues show as open again" : "The findings show as open again after their projects' next test"}, and PR checks will flag them again.`
          : `Dry run – nothing to undo: no ignore from batch ${data.batch_id} can be removed${data.skipped.length ? "" : data.kind === "os" ? " (check the batch_id, org_id, and project_ids)" : " (check the batch_id and org_id)"}.`;
        const lines = data.kind === "os"
          ? [...new Set(data.os.map((o) => o.project_id))].map((pid) => {
            const items = data.os.filter((o) => o.project_id === pid);
            return `${items[0].project_name} (${pid}):\n${items.map((o) => `- ${o.issue_id}: ${o.summary}`).join("\n")}`;
          })
          : data.code.map((c) => `- ${c.name} (ignore ${c.ignore_id}); finding ${c.finding ?? "?"}${c.review ? `; review ${c.review}` : ""}`);
        const skipped = data.skipped.length ? `\n\nNot removed (${data.skipped.length}):\n${data.skipped.map((s) => `- ${s.id}${s.project_id ? ` in ${s.project_id}` : ""}: ${s.why}`).join("\n")}` : "";
        const plan = data.kind === "os"
          ? { org_id: data.org_id, batch_id: data.batch_id, remove: data.os.map((o) => ({ project_id: o.project_id, issue_id: o.issue_id })) }
          : { org_id: data.org_id, batch_id: data.batch_id, remove_ignore_ids: data.code.map((c) => c.ignore_id) };
        return `${head}${lines.length ? `\n\n${lines.join(data.kind === "os" ? "\n\n" : "\n")}` : ""}${skipped}\n\nPlan:\n${JSON.stringify(plan, null, 2)}`;
      },
      apply: async (data) => {
        const marker = osReasonMarker(data.batch_id);
        const where = await formatOrgId(config, data.org_id);
        if (data.kind === "os") {
          const { results, stopped } = await applyInTurn(
            data.os,
            async (o) => {
              const base = { project_id: o.project_id, issue_id: o.issue_id };
              try {
                // Re-read right before deleting: Snyk's delete removes every ignore on the issue,
                // so it only runs if the issue still has exactly this batch's one ignore.
                const rules = ign.ignoreRules(await ign.getIssueIgnores(config, data.org_id, o.project_id, o.issue_id));
                if (!rules.length) return { ...base, status: "already_removed" };
                const blocker = osUndoBlocker(rules, marker, data.self_id) ?? (rules[0].rule.created !== o.created ? "its ignore changed since the dry run" : null);
                if (blocker) return { ...base, status: "skipped", detail: blocker };
                await ign.deleteIssueIgnores(config, data.org_id, o.project_id, o.issue_id);
                const left = ign.ignoreRules(await ign.getIssueIgnores(config, data.org_id, o.project_id, o.issue_id));
                return left.length ? { ...base, status: "failed", detail: "Snyk accepted the delete, but an ignore is still there when read back" } : { ...base, status: "removed" };
              } catch (err) {
                return { ...base, status: "failed", detail: errMessage(err) };
              }
            },
            (o) => ({ project_id: o.project_id, issue_id: o.issue_id, status: "not_attempted" })
          );
          return undoSummary(where, data.batch_id, results, stopped, "The issues show as open again.");
        }
        const { results, stopped } = await applyInTurn(
          data.code,
          async (c) => {
            const base = { ignore_id: c.ignore_id };
            try {
              const p = await ign.getIgnorePolicy(config, data.org_id, c.ignore_id);
              if (!p) return { ...base, status: "already_removed" };
              const events = await ign.listIgnorePolicyEvents(config, data.org_id, c.ignore_id);
              const blocker = codeUndoBlocker(p, data.batch_id, data.self_id, events, data.include_reviewed);
              if (blocker) return { ...base, status: "skipped", detail: blocker };
              await ign.deleteIgnorePolicy(config, data.org_id, c.ignore_id);
              const left = await ign.getIgnorePolicy(config, data.org_id, c.ignore_id);
              return left ? { ...base, status: "failed", detail: "Snyk accepted the delete, but the ignore is still there when read back" } : { ...base, status: "removed" };
            } catch (err) {
              return { ...base, status: "failed", detail: errMessage(err) };
            }
          },
          (c) => ({ ignore_id: c.ignore_id, status: "not_attempted" })
        );
        return undoSummary(where, data.batch_id, results, stopped, "Retest the affected projects for the findings to show again.");
      },
    });
  },
});

function undoSummary(where: string, batchId: string, results: { status: string }[], stopped: string | null, after: string): string {
  const removed = countBy(results, "removed");
  const extra = [
    countBy(results, "already_removed") ? `${countBy(results, "already_removed")} already removed` : "",
    countBy(results, "skipped") ? `${countBy(results, "skipped")} skipped (changed since the dry run)` : "",
    countBy(results, "failed") ? `${countBy(results, "failed")} failed` : "",
  ].filter(Boolean).join("; ");
  const stopNote = stopped ? `\n\nStopped after ${STOP_AFTER_SAME_FAILURES} failures in a row with the same error; ${countBy(results, "not_attempted")} weren't attempted. Error: ${stopped}` : "";
  return `Removed ${removed} of ${results.length} ignore${results.length === 1 ? "" : "s"} from batch ${batchId} in ${where}${extra ? `; ${extra}` : ""}.${removed ? ` ${after}` : ""}${stopNote}\n\nResults:\n${JSON.stringify({ batch_id: batchId, results }, null, 2)}`;
}
