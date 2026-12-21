/**
 * Snyk Code ignore tools: list and copy an org's Snyk Code consistent ignores. Snyk stores each one
 * through the REST Policies API (GA 2026-03-25) as an "ignore policy", which is why this file and
 * the API calls use that word; the tools call them ignores, as the Snyk UI does. They aren't the
 * Policy Manager's security and license policies. Each ignores one Snyk Code finding across a
 * repository, matched by the finding's repository-level ID (`snyk/asset/finding/v1`) rather than a
 * file and line.
 *
 * Copying is deliberately conservative, because an ignore hides a security finding:
 * only ignores in effect are copied by default (not rejected, pending, or expired ones), and a
 * finding the target org already has an ignore for is never given a second one.
 */
import { z } from "zod";
import * as rest from "../snyk/rest.js";
import { runMutationTool } from "../mutation.js";
import { DESTRUCTIVE, READ_ONLY, defineTool } from "./types.js";
import { formatOrgId, nextPageHint, pageCursors, pageLimitStep10 } from "./format.js";
import { renamedArgs, sameOrgError } from "./guards.js";
import { applyInTurn, countBy, errMessage, stopNote, type ItemResult } from "./applyInTurn.js";

const RFC3339 = z.iso.datetime({ offset: true });
const ignores = (n: number) => `Snyk Code ignore${n === 1 ? "" : "s"}`;

/** The finding an ignore matches (each has at most one condition). */
const findingOf = (p: rest.IgnorePolicy) => p.attributes.conditions_group?.conditions?.[0]?.value ?? "(no condition)";
const expiresOf = (p: rest.IgnorePolicy) => p.attributes.action?.data?.expires;
const isExpired = (p: rest.IgnorePolicy, now: number) => {
  const e = expiresOf(p);
  return e !== undefined && Date.parse(e) <= now;
};

/** One line per ignore: name, ID, type, expiry, review state, finding, who, when, reason. */
function describeIgnore(p: rest.IgnorePolicy): string {
  const a = p.attributes;
  const expires = expiresOf(p) ? `expires ${expiresOf(p)}` : "never expires";
  const by = a.created_by?.name ? `; by ${a.created_by.name}${a.created_at ? ` on ${a.created_at.slice(0, 10)}` : ""}` : "";
  const reason = a.action?.data?.reason ? `; reason: ${a.action.data.reason.length > 120 ? `${a.action.data.reason.slice(0, 120)}…` : a.action.data.reason}` : "";
  return `${a.name} (${p.id}) — ${a.action?.data?.ignore_type ?? "?"}, ${expires}, review ${a.review ?? "?"}; finding ${findingOf(p)}${by}${reason}`;
}

// --- List ---

const ListCodeIgnoresArgsSchema = z.object({
  org_id: z.string().describe("Organization ID"),
  search: z.string().optional().describe("Match the ignoring user's name or email, or the ignore type"),
  review: z.array(z.enum(rest.POLICY_REVIEW_STATES)).optional().describe("Only these review states"),
  expires_before: RFC3339.optional().describe("Only ignores expiring before this time (RFC3339)"),
  expires_after: RFC3339.optional().describe("Only ignores expiring after this time (RFC3339)"),
  expires_never: z.boolean().optional().describe("true = only ignores that never expire"),
  order_by: z.enum(["created", "expires", "ignore-type", "requested-by"]).optional(),
  order_direction: z.enum(["asc", "desc"]).optional(),
  limit: pageLimitStep10("default 100 here"),
  starting_after: z.string().optional().describe("From next_starting_after"),
});

export const listCodeIgnores = defineTool({
  name: "snyk_list_code_ignores",
  description: "List an org's Snyk Code ignores (consistent ignores), one line each: name, ignore ID, ignore type (wont-fix, temporary-ignore, not-vulnerable), expiry, review state, the finding it ignores (its repository-level finding ID), who created it, and the reason. Filter by review state, expiry, or the ignoring user. Only orgs with Snyk Code consistent ignores turned on have these. Read-only.",
  schema: ListCodeIgnoresArgsSchema,
  annotations: READ_ONLY,
  handler: async (a, config) => {
    const data = await rest.listIgnorePolicies(config, a.org_id, {
      search: a.search,
      review: a.review,
      expires_before: a.expires_before,
      expires_after: a.expires_after,
      expires_never: a.expires_never,
      order_by: a.order_by,
      order_direction: a.order_direction,
      limit: a.limit ?? 100,
      starting_after: a.starting_after,
    });
    const found = data.data ?? [];
    const pagination = pageCursors(data.links);
    const where = await formatOrgId(config, a.org_id);
    const header = `${found.length} ${ignores(found.length)} in ${where}${pagination.next_starting_after ? " (more on the next page)" : ""}:`;
    const body = found.length ? found.map(describeIgnore).join("\n") : "No Snyk Code ignores (or Snyk Code consistent ignores aren't turned on for this org).";
    return { content: [{ type: "text", text: `${header}\n\n${body}${nextPageHint(pagination.next_starting_after)}` }], isError: false };
  },
});

// --- Copy ---

// Strict: policy_ids (renamed in 2.2.2) must fail, not be dropped and widen the copy to every ignore.
const CopyCodeIgnoresArgsSchema = z.strictObject({
  source_org_id: z.string().describe("Org to copy Snyk Code ignores from"),
  target_org_id: z.string().describe("Org to create them in"),
  ignore_ids: z.array(z.string().min(1)).min(1).max(1000).optional().describe("Copy only these ignores (IDs from snyk_list_code_ignores). Omit to copy every ignore in effect"),
  include_pending: z.boolean().optional().describe("Also copy ignores still pending review (default false: only approved or not-required ones)"),
  dry_run: z.boolean().default(true),
  approval_token: z.string().optional(),
}, renamedArgs({ policy_ids: "ignore_ids" }, "2.2.2"));

/** Why an ignore isn't copied; the dry run counts each kind. */
type SkipKind = "rejected" | "pending" | "expired" | "in_target" | "duplicate";
const SKIP_LABELS: Record<SkipKind, string> = {
  in_target: "already covered in the target",
  pending: "pending review",
  expired: "expired",
  rejected: "rejected",
  duplicate: "a second ignore for the same finding",
};
type Skipped = { id: string; name: string; why: string; kind: SkipKind };
/** How many items a dry run or result lists one by one; the rest are counted, so a large copy stays readable. */
const LIST_AT_MOST = 25;
/** How many source IDs the printed plan shows. The approval token holds the whole plan, so this is only for reading. */
const PLAN_IDS_SHOWN = 50;
type CopyPlan = {
  source_org_id: string;
  target_org_id: string;
  create: { source_id: string; content: rest.IgnorePolicyContent; pending_in_source?: boolean }[];
  skipped: Skipped[];
};

export const copyCodeIgnores = defineTool({
  name: "snyk_copy_code_ignores",
  description: "Copy Snyk Code ignores (consistent ignores) from one org to another, e.g. when a repository is also scanned in another org. Copies every ignore in effect, or just ignore_ids. Skips rejected and expired ignores, pending ones unless include_pending, and findings the target org already has an ignore for. A copy only hides a finding where the target org scans the same repository, and the target org needs consistent ignores turned on. The new ignores are created as this API token's user. Stops early if the same error repeats; running it again copies only what's missing. Use dry_run=true first, then dry_run=false with approval_token to apply.",
  schema: CopyCodeIgnoresArgsSchema,
  annotations: DESTRUCTIVE,
  handler: async (a, config) => {
    const sameOrg = sameOrgError(a.source_org_id, a.target_org_id);
    if (sameOrg) return sameOrg;
    const ignoreIds = a.ignore_ids ? [...new Set(a.ignore_ids.map((id) => id.toLowerCase()))] : null;
    return await runMutationTool<CopyPlan>({
      action: "copy_code_ignores",
      toolName: "snyk_copy_code_ignores",
      dryRun: a.dry_run,
      approvalToken: a.approval_token,
      bindingArgs: { source_org_id: a.source_org_id, target_org_id: a.target_org_id, ignore_ids: ignoreIds, include_pending: a.include_pending ?? false },
      buildPlanData: async () => {
        const [source, target] = await Promise.all([rest.listAllIgnorePolicies(config, a.source_org_id), rest.listAllIgnorePolicies(config, a.target_org_id)]);
        let candidates = source;
        if (ignoreIds) {
          const byId = new Map(source.map((p) => [p.id.toLowerCase(), p]));
          const missing = ignoreIds.filter((id) => !byId.has(id));
          if (missing.length) {
            const where = await formatOrgId(config, a.source_org_id);
            throw new Error(`${missing.length} Snyk Code ignore ID(s) not found in ${where}: ${missing.join(", ")}. Use snyk_list_code_ignores to find them. Nothing was planned.`);
          }
          candidates = ignoreIds.map((id) => byId.get(id)!);
        }
        const now = Date.now();
        // Only target ignores that are, or may become, in effect count as covering a finding:
        // an expired or rejected one doesn't ignore anything, so the source's ignore is still needed.
        const targetFindings = new Map(
          target.filter((p) => p.attributes.review !== "rejected" && !isExpired(p, now)).map((p) => [findingOf(p), p])
        );
        const create: CopyPlan["create"] = [];
        const skipped: Skipped[] = [];
        const planned = new Set<string>();
        for (const p of candidates) {
          const finding = findingOf(p);
          const skip = (kind: SkipKind, why: string) => skipped.push({ id: p.id, name: p.attributes.name, why, kind });
          if (p.attributes.review === "rejected") skip("rejected", "review rejected, so not in effect");
          else if (p.attributes.review === "pending" && !a.include_pending) skip("pending", "pending review (pass include_pending to copy it)");
          else if (isExpired(p, now)) skip("expired", `expired ${expiresOf(p)}`);
          else if (targetFindings.has(finding)) {
            const existing = targetFindings.get(finding)!;
            skip("in_target", `target org already has an ignore for this finding (${existing.attributes.name}${existing.attributes.review === "pending" ? ", pending review there" : ""})`);
          }
          else if (planned.has(finding)) skip("duplicate", "another ignore in this copy already covers this finding");
          else {
            planned.add(finding);
            const { name, action_type, action, conditions_group } = p.attributes;
            create.push({ source_id: p.id, content: { name, action_type, action, conditions_group }, pending_in_source: p.attributes.review === "pending" });
          }
        }
        return { source_org_id: a.source_org_id, target_org_id: a.target_org_id, create, skipped };
      },
      describeDryRun: async (data) => {
        const [from, to] = await Promise.all([formatOrgId(config, data.source_org_id), formatOrgId(config, data.target_org_id)]);
        const lines = data.create.slice(0, LIST_AT_MOST).map((c) => {
          const d = c.content.action.data;
          return `- ${c.content.name}: ${d.ignore_type}, ${d.expires ? `expires ${d.expires}` : "never expires"}; finding ${c.content.conditions_group.conditions[0]?.value ?? "?"}${c.pending_in_source ? " (pending review in the source)" : ""}`;
        });
        const more = data.create.length > LIST_AT_MOST ? `\n- …and ${data.create.length - LIST_AT_MOST} more` : "";
        const skipped = data.skipped.length
          ? `\n\nSkipped (${data.skipped.length}${data.skipped.length > LIST_AT_MOST ? `: ${tally(data.skipped)}` : ""}):\n${data.skipped.slice(0, LIST_AT_MOST).map((s) => `- ${s.name} (${s.id}): ${s.why}`).join("\n")}${data.skipped.length > LIST_AT_MOST ? `\n- …and ${data.skipped.length - LIST_AT_MOST} more` : ""}`
          : "";
        const pending = data.create.filter((c) => c.pending_in_source).length;
        const pendingWarning = pending
          ? `\n\nWarning: ${pending} of these ${pending === 1 ? "is" : "are"} still pending review in ${from}. In ${to} ${pending === 1 ? "it" : "they"} may take effect straight away if that org doesn't require approval for ignores.`
          : "";
        const head = data.create.length
          ? `Dry run – will create ${data.create.length} ${ignores(data.create.length)} in ${to}, copied from ${from} (one request each; not atomic). They will be created as this API token's user, and only hide findings where ${to} scans the same repository. The target org's ignore approval settings may put them in review.`
          : `Dry run – nothing to copy from ${from} to ${to}.`;
        const ids = data.create.map((c) => c.source_id);
        const plan = {
          source_org_id: data.source_org_id,
          target_org_id: data.target_org_id,
          copy_count: ids.length,
          copy_ignore_ids: ids.slice(0, PLAN_IDS_SHOWN),
          ...(ids.length > PLAN_IDS_SHOWN ? { more_ignore_ids: ids.length - PLAN_IDS_SHOWN } : {}),
        };
        const planNote = ids.length > PLAN_IDS_SHOWN ? `\n(The first ${PLAN_IDS_SHOWN} IDs are shown; the approval token holds the full plan.)` : "";
        return `${head}${lines.length ? `\n\n${lines.join("\n")}${more}` : ""}${pendingWarning}${skipped}\n\nPlan:\n${JSON.stringify(plan, null, 2)}${planNote}`;
      },
      apply: async (data) => {
        // One at a time, stopping early when the same error repeats (e.g. consistent ignores off in
        // the target org, or a token that can't create ignores there): it would fail for every ignore.
        const { results, stopped } = await applyInTurn(
          data.create,
          async (c) => {
            const base = { source_id: c.source_id, name: c.content.name };
            try {
              const created = await rest.createIgnorePolicy(config, data.target_org_id, c.content);
              return { ...base, status: "created", new_id: created.id };
            } catch (err) {
              return { ...base, status: "failed", detail: errMessage(err) };
            }
          },
          (c) => ({ source_id: c.source_id, name: c.content.name, status: "not_attempted" })
        );
        const to = await formatOrgId(config, data.target_org_id);
        return describeCopyResults(results, stopped, to);
      },
    });
  },
});

/** "650 already covered in the target, 40 pending review": skipped ignores counted by kind, largest first. */
function tally(skipped: Skipped[]): string {
  const counts = new Map<SkipKind, number>();
  for (const s of skipped) counts.set(s.kind, (counts.get(s.kind) ?? 0) + 1);
  return [...counts].sort((x, y) => y[1] - x[1]).map(([k, n]) => `${n} ${SKIP_LABELS[k]}`).join(", ");
}

/**
 * A copy's result, sized for a conversation however many ignores it covered: counts, failures
 * grouped by error with a few examples each, and the first LIST_AT_MOST created ignores.
 */
export function describeCopyResults(results: ItemResult[], stopped: string | null, to: string): string {
  const created = results.filter((r) => r.status === "created");
  const failed = results.filter((r) => r.status === "failed");
  const notAttempted = countBy(results, "not_attempted");
  const n = results.length;
  const summary = n === 0
    ? `Nothing to copy to ${to}.`
    : created.length === n
      ? `Created ${n} ${ignores(n)} in ${to}. Retest the target org's Snyk Code projects for the ignores to show.`
      : `Created ${created.length} of ${n} ${ignores(n)} in ${to}${failed.length ? `; ${failed.length} failed` : ""}${notAttempted ? `; ${notAttempted} not attempted` : ""}.`;
  const label = (r: ItemResult) => `${r.name} (${r.source_id})`;
  const byError = new Map<string, ItemResult[]>();
  for (const r of failed) {
    const key = (r.detail ?? "unknown error").slice(0, 300);
    byError.set(key, [...(byError.get(key) ?? []), r]);
  }
  const groups = [...byError].sort((x, y) => y[1].length - x[1].length);
  const failedText = failed.length
    ? `\n\nFailed (${failed.length}), by error:\n${groups.slice(0, 10).map(([err, rs]) => `- ${rs.length} × ${err}\n  e.g. ${rs.slice(0, 5).map(label).join(", ")}${rs.length > 5 ? `, …and ${rs.length - 5} more` : ""}`).join("\n")}${groups.length > 10 ? `\n- …and ${groups.length - 10} other errors` : ""}`
    : "";
  const retry = failed.length || notAttempted
    ? "\n\nTo retry, run the same copy again once the cause is fixed: the dry run skips ignores the target org already has, so only the missing ones are planned."
    : "";
  const createdText = created.length
    ? `\n\nCreated${created.length > LIST_AT_MOST ? ` (first ${LIST_AT_MOST} of ${created.length})` : ""}:\n${created.slice(0, LIST_AT_MOST).map((r) => `- ${label(r)} → ${r.new_id}`).join("\n")}${created.length > LIST_AT_MOST ? `\n- …and ${created.length - LIST_AT_MOST} more; snyk_list_code_ignores on ${to} lists them` : ""}`
    : "";
  return `${summary}${stopNote(results, stopped)}${failedText}${retry}${createdText}`;
}
