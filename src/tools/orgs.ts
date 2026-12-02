/**
 * Org-level tools: list orgs/integrations/projects, create an org, copy org settings,
 * and clone an integration between orgs.
 */
import { z } from "zod";
import * as rest from "../snyk/rest.js";
import * as v1 from "../snyk/v1.js";
import { sanitizePathSegment } from "../snyk/types.js";
import { runMutationTool } from "../mutation.js";
import { ADDITIVE, DESTRUCTIVE, READ_ONLY, defineTool } from "./types.js";
import { sameOrgError } from "./guards.js";
import { describeProject, formatOrgId, formatIntegrationId, nextPageHint, pageCursors, pageLimitStep10 } from "./format.js";

// --- List orgs (REST) ---
const ListOrgsArgsSchema = z.object({
  limit: pageLimitStep10(),
  starting_after: z.string().optional().describe("From next_starting_after"),
  ending_before: z.string().optional().describe("From prev_ending_before"),
  group_id: z.string().optional().describe("Filter: only return orgs within this group"),
  is_personal: z.boolean().optional().describe("Filter: if true, only return orgs not part of any group"),
  slug: z.string().optional().describe("Filter: only return orgs whose slug exactly matches this value"),
  name: z.string().optional().describe("Filter: only return orgs whose name contains this value"),
});

// --- List integrations (V1) ---
const ListIntegrationsArgsSchema = z.object({
  org_id: z.string().describe("Organization ID"),
});

// --- List projects (REST) ---
/** A tag filter is `key:value`; the spec's pattern requires both parts. */
const ProjectTagFilterSchema = z.object({
  key: z.string().regex(/^[a-zA-Z0-9_-]+$/, "Tag keys are letters, digits, _ and -"),
  value: z.string().regex(/^[:/?#@&+=%a-zA-Z0-9_.~-]+$/, "Tag values are letters, digits, and :/?#@&+=%_.~-"),
});
/**
 * Snyk sends these filters comma-separated (`explode: false`), so a value containing a comma
 * would silently become two values. Rejected instead, with the reason.
 */
const NoCommaSchema = z.string().min(1).refine((v) => !v.includes(","), "Can't contain a comma: Snyk splits this filter on commas");
const ListProjectsArgsSchema = z.object({
  org_id: z.string().describe("Organization ID"),
  names: z.array(NoCommaSchema).optional().describe("Only projects with exactly these names"),
  names_start_with: z.array(NoCommaSchema).optional().describe("Only projects whose name starts with one of these. For one repo's projects use \"owner/repo(\": the \"(\" stops a sibling repo such as owner/repo-api from matching too. Or filter by target_id"),
  tags: z.array(ProjectTagFilterSchema).optional().describe("Only projects that have every one of these tags"),
  origins: z.array(NoCommaSchema).optional().describe("Only these origins, e.g. github, github-cloud-app, gitlab, cli, docker-hub"),
  types: z.array(NoCommaSchema).optional().describe("Only these project types, e.g. npm, maven, sast, deb, terraformconfig"),
  target_id: z.array(z.guid()).optional().describe("Only projects in these targets"),
  target_reference: z.string().optional().describe("Only this branch or tag, e.g. main"),
  business_criticality: z.array(z.enum(rest.PROJECT_BUSINESS_CRITICALITY)).optional().describe("Only projects with all of these"),
  environment: z.array(z.enum(rest.PROJECT_ENVIRONMENT)).optional().describe("Only projects with all of these"),
  lifecycle: z.array(z.enum(rest.PROJECT_LIFECYCLE)).optional().describe("Only projects with all of these"),
  include_issue_counts: z.boolean().optional().describe("Add each project's latest critical/high/medium/low counts"),
  count_only: z.boolean().optional().describe("Return only how many projects match"),
  limit: pageLimitStep10("default 100 here"),
  starting_after: z.string().optional().describe("From next_starting_after"),
});

// --- Copy org settings ---
const CopySettingsArgsSchema = z.object({
  source_org_id: z.string().describe("Source organization ID (to copy from)"),
  target_org_id: z.string().describe("Target organization ID (to copy to)"),
  dry_run: z.boolean().default(true).describe("If true, only return a plan; no changes. Set false and provide approval_token to apply."),
  approval_token: z.string().optional().describe("Required when dry_run is false; use the token returned from a prior dry run."),
});

// --- Clone integration ---
const CloneIntegrationArgsSchema = z.object({
  source_org_id: z.string().describe("Organization ID that has the integration"),
  integration_id: z.string().describe("Integration ID to clone"),
  target_org_id: z.string().describe("Organization ID to clone the integration into"),
  dry_run: z.boolean().default(true),
  approval_token: z.string().optional(),
});

// --- Create organization (V1) ---
const CreateOrganizationArgsSchema = z.object({
  name: z.string().describe("Name of the new organization"),
  group_id: z.string().optional().describe("Group ID to create the org under (required for Enterprise/group accounts)"),
  source_org_id: z.string().optional().describe("Optional template org ID to copy settings from"),
  dry_run: z.boolean().default(true),
  approval_token: z.string().optional(),
});

export const listOrgs = defineTool({
  name: "snyk_list_orgs",
  description: "List organizations accessible to the token, with each org's group_id (which the group-scoped tools need). Filter by group, name, slug, or personal; returns next_starting_after for the next page. Read-only.",
  schema: ListOrgsArgsSchema,
  annotations: READ_ONLY,
  handler: async (a, config) => {
    const data = await rest.listOrgs(config, {
      limit: a.limit,
      starting_after: a.starting_after,
      ending_before: a.ending_before,
      group_id: a.group_id,
      is_personal: a.is_personal,
      slug: a.slug,
      name: a.name,
    });
    const lines = (data.data ?? []).map((org) => {
      const orgName = org.attributes?.name ?? "—";
      return `${orgName} (${org.id})`;
    });
    const summary = lines.length ? lines.join("\n") : "No organizations.";
    const nextCursor = rest.cursorFromLink(data.links?.next, "starting_after");
    const full = {
      data: data.data?.map((org) => ({
        id: org.id,
        name: org.attributes?.name ?? null,
        slug: org.attributes?.slug ?? null,
        group_id: org.attributes?.group_id ?? null,
      })),
      pagination: {
        next_starting_after: nextCursor,
        prev_ending_before: rest.cursorFromLink(data.links?.prev, "ending_before"),
        count: data.meta?.count ?? null,
      },
    };
    const nextHint = nextCursor
      ? `\n\nMore results: pass starting_after="${nextCursor}" (with the same filters) to get the next page.`
      : "";
    return {
      content: [{ type: "text", text: `${summary}${nextHint}\n\nFull data:\n${JSON.stringify(full, null, 2)}` }],
      isError: false,
    };
  },
});

export const listIntegrations = defineTool({
  name: "snyk_list_integrations",
  description: "List integrations for an organization (V1 API). Read-only.",
  schema: ListIntegrationsArgsSchema,
  annotations: READ_ONLY,
  handler: async ({ org_id }, config) => {
    const data = await v1.listIntegrations(config, sanitizePathSegment(org_id, "org_id"));
    const orgName = await rest.getOrgName(config, org_id);
    const header = orgName ? `Integrations for ${orgName} (${org_id}):` : `Integrations for org ${org_id}:`;
    const lines = Object.entries(data).map(([typeName, id]) => `${typeName} (${id})`);
    const body = lines.length ? lines.join("\n") : "No integrations.";
    return {
      content: [{ type: "text", text: `${header}\n\n${body}\n\nRaw:\n${JSON.stringify(data, null, 2)}` }],
      isError: false,
    };
  },
});

export const listProjects = defineTool({
  name: "snyk_list_projects",
  description: "List an org's projects, one line each: name, ID, type, origin, branch, criticality/environment/lifecycle, and tags. Filter by name or name prefix (e.g. a repo), tags, origin, type, target, branch, or attributes; count_only returns just the number. Up to 100 per page; follow next_starting_after for more. Use it to find project IDs for the tag, move, collection, and snyk_update_projects tools. Read-only.",
  schema: ListProjectsArgsSchema,
  annotations: READ_ONLY,
  handler: async (a, config) => {
    const orgId = sanitizePathSegment(a.org_id, "org_id");
    const filters = {
      names: a.names,
      names_start_with: a.names_start_with,
      tags: a.tags?.map((t) => `${t.key}:${t.value}`),
      origins: a.origins,
      types: a.types,
      target_id: a.target_id,
      target_reference: a.target_reference,
      business_criticality: a.business_criticality,
      environment: a.environment,
      lifecycle: a.lifecycle,
    };
    const orgLabel = await formatOrgId(config, orgId);
    const filtered = Object.values(filters).some((v) => (Array.isArray(v) ? v.length : v));
    const matching = filtered ? " matching the filters" : "";
    if (a.count_only) {
      const data = await rest.listProjects(config, orgId, { ...filters, count_only: true });
      return { content: [{ type: "text", text: `${data.meta?.count ?? "Unknown number of"} project(s) in ${orgLabel}${matching}.` }], isError: false };
    }
    const data = await rest.listProjects(config, orgId, {
      ...filters,
      latest_issue_counts: a.include_issue_counts,
      limit: a.limit ?? 100,
      starting_after: a.starting_after,
    });
    const projects = data.data ?? [];
    const pagination = pageCursors(data.links);
    const header = `${projects.length} project(s) in ${orgLabel}${matching}${pagination.next_starting_after ? " (more on the next page)" : ""}:`;
    const body = projects.length ? projects.map(describeProject).join("\n") : "No projects.";
    return {
      content: [{ type: "text", text: `${header}\n\n${body}${nextPageHint(pagination.next_starting_after)}` }],
      isError: false,
    };
  },
});

export const createOrganization = defineTool({
  name: "snyk_create_organization",
  description: "Create a new Snyk organization. Uses Snyk V1 API (POST /org). Optional: group_id (required for group/Enterprise), source_org_id (copy settings from template). Use dry_run=true first, then dry_run=false with approval_token to execute.",
  schema: CreateOrganizationArgsSchema,
  annotations: ADDITIVE,
  handler: async (parsed, config) => {
    type CreateOrgPlan = { name: string; group_id: string; source_org_id?: string };
    return await runMutationTool<CreateOrgPlan>({
      action: "create_organization",
      toolName: "snyk_create_organization",
      dryRun: parsed.dry_run,
      approvalToken: parsed.approval_token,
      // Bind on the raw group_id (possibly undefined), not a resolved value — resolving
      // rebinds on every apply call too, so a shifting org list between dry run and apply
      // could spuriously invalidate an otherwise-unchanged approval. Resolution only needs
      // to happen once, at dry-run time, and its result is frozen into the stored plan;
      // apply reads data.group_id from that plan and never re-resolves.
      bindingArgs: { name: parsed.name, group_id: parsed.group_id, source_org_id: parsed.source_org_id },
      buildPlanData: async () => {
        const resolvedGroupId = parsed.group_id ?? (await rest.getDefaultGroupId(config));
        if (!resolvedGroupId) {
          throw new Error("No group_id provided and none could be inferred (token may have only personal orgs or no orgs). Provide group_id explicitly, or use snyk_list_orgs to get an org's group_id from attributes.");
        }
        return { name: parsed.name, group_id: resolvedGroupId, source_org_id: parsed.source_org_id };
      },
      describeDryRun: async (data) => {
        const sourceOrgLabel = data.source_org_id ? ` (copying settings from ${await formatOrgId(config, data.source_org_id)})` : "";
        return `Dry run – will create organization "${data.name}" in group ${data.group_id}${sourceOrgLabel}.\n\nPlan:\n${JSON.stringify(data, null, 2)}`;
      },
      apply: async (data) => {
        const result = await v1.createOrganization(config, {
          name: data.name,
          group_id: sanitizePathSegment(data.group_id, "group_id"),
          source_org_id: data.source_org_id ? sanitizePathSegment(data.source_org_id, "source_org_id") : undefined,
        });
        const resultOrgName = (result as { name?: string }).name ?? (result as { id?: string }).id;
        return `Organization created: ${resultOrgName}. Result: ${JSON.stringify(result, null, 2)}`;
      },
    });
  },
});

/** An org's IaC custom rules in words: "inherits from its group (off, tag latest)", "own settings (on, registry …)", "not set". */
function describeIacRules(r: rest.IacCustomRules | null): string {
  if (!r) return "unknown";
  const parts = [
    r.is_enabled === true ? "on" : r.is_enabled === false ? "off" : "",
    r.oci_registry_url ? `registry ${r.oci_registry_url}` : "",
    r.oci_registry_tag ? `tag ${r.oci_registry_tag}` : "",
  ].filter(Boolean).join(", ");
  if (r.inherit_from_parent === "group") return `inherits from its group${parts ? ` (${parts})` : ""}`;
  return parts ? `own settings (${parts})` : "not set";
}

/**
 * What to send so the target org's IaC custom rules match the source's, or why nothing is sent.
 * A source that inherits from its group makes the target inherit from *its* group; a source with
 * its own registry, tag, or on/off sends just those, which stops the target inheriting.
 * `targetGroupHasSettings` is null when it wasn't or couldn't be checked.
 */
export function planIacCopy(
  source: rest.IacCustomRules,
  target: rest.IacCustomRules | null,
  targetGroupHasSettings: boolean | null
): { apply: rest.IacCustomRules | null; note?: string } {
  if (source.inherit_from_parent === "group") {
    if (target?.inherit_from_parent === "group") return { apply: null, note: "no change (both orgs inherit their group's)" };
    // Snyk rejects this PATCH with a 400 when the group has nothing to inherit (live-checked).
    if (targetGroupHasSettings === false) return { apply: null, note: "not copied: the source org inherits its group's, but the target org's group has none to inherit" };
    return { apply: { inherit_from_parent: "group" } };
  }
  const own: rest.IacCustomRules = {};
  if (source.is_enabled !== undefined) own.is_enabled = source.is_enabled;
  if (source.oci_registry_url !== undefined) own.oci_registry_url = source.oci_registry_url;
  if (source.oci_registry_tag !== undefined) own.oci_registry_tag = source.oci_registry_tag;
  if (Object.keys(own).length === 0) return { apply: null, note: "not copied: nothing set at the source org" };
  const same = target !== null && target.inherit_from_parent !== "group" && (Object.keys(own) as (keyof rest.IacCustomRules)[]).every((k) => target[k] === own[k]);
  if (same) return { apply: null, note: "no change (the target org already has the same settings)" };
  return { apply: own };
}

/** `{a: {b: 1}}` → `{"a.b": 1}`, one level deep: the shape of V1 org and notification settings. */
export function flattenSettings(o: Record<string, unknown> | null | undefined): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(o ?? {}).flatMap(([k, v]) =>
      v !== null && typeof v === "object" && !Array.isArray(v) ? Object.entries(v).map(([sub, x]) => [`${k}.${sub}`, x]) : [[k, v]]
    )
  );
}

/** The V1 org settings in the words of the org's Settings → General page; `values` is [false, true]. */
const V1_ORG_SETTINGS: Record<string, { label: string; values?: [string, string] }> = {
  "requestAccess.enabled": { label: "Requesting Access" },
  "ignores.disregardFilesystemIgnores": { label: "Ignore sources", values: ["Snyk app, API, CLI and .snyk file", "Snyk app and API only"] },
  "ignores.reasonRequired": { label: "Reason required for ignores" },
  "ignores.approvalWorkflowEnabled": { label: "Ignore approval workflow" },
  "ignores.autoApproveIgnores": { label: "Auto-approve ignores" },
};

function describeV1Setting(key: string, v: unknown): string {
  if (v === undefined) return "unknown";
  const values = V1_ORG_SETTINGS[key]?.values;
  if (typeof v === "boolean") return values ? values[v ? 1 : 0] : v ? "on" : "off";
  return JSON.stringify(v);
}

export const copyOrgSettings = defineTool({
  name: "snyk_copy_org_settings",
  description: "Copy organization settings from a source org to a target org: V1 org settings (Requesting Access, and the ignore settings: whether ignores from the Snyk CLI and .snyk files count, reason required, approval workflow, auto-approve) and default notification settings via Snyk's V1 API, plus SAST settings (whether Snyk Code is on), Open Source language settings, Secrets settings, and IaC settings (the custom rules bundle, or inheriting it from the group), all via the REST API; Secrets settings is Early Access/beta. Always run with dry_run=true first to get a plan and approval_token, then run with dry_run=false and approval_token to apply.",
  schema: CopySettingsArgsSchema,
  annotations: DESTRUCTIVE,
  handler: async (parsed, config) => {
    const sameOrg = sameOrgError(parsed.source_org_id, parsed.target_org_id);
    if (sameOrg) return sameOrg;
    type CopySettingsPlan = {
      source_org_id: string;
      target_org_id: string;
      settings_to_apply: Record<string, unknown>;
      sast_settings_to_apply: rest.SastSettingsResource;
      language_settings_to_apply: rest.LanguageSettingsMap;
      /** null when the source org's Secrets settings couldn't be read; the reason is in secrets_settings_unavailable. */
      secrets_settings_to_apply: rest.SecretsSettingsResource | null;
      secrets_settings_unavailable?: string;
      /** The target's current on/off states, for the dry run's before → after lines (null = couldn't read). */
      target_current: { org_settings: Record<string, unknown> | null; sast_enabled: boolean | null; secrets_enabled: boolean | null; notification_settings: v1.NotificationSettings | null; iac_custom_rules: rest.IacCustomRules | null };
      /** The source org's default notification settings (V1); null when they couldn't be read. */
      notification_settings_to_apply: v1.NotificationSettings | null;
      notification_settings_unavailable?: string;
      /** The IaC custom rules fields to send; null when nothing is sent, with the reason in iac_note. */
      iac_custom_rules_to_apply: rest.IacCustomRules | null;
      iac_note?: string;
    };
    return await runMutationTool<CopySettingsPlan>({
      action: "copy_org_settings",
      toolName: "snyk_copy_org_settings",
      dryRun: parsed.dry_run,
      approvalToken: parsed.approval_token,
      bindingArgs: { source_org_id: parsed.source_org_id, target_org_id: parsed.target_org_id },
      buildPlanData: async () => {
        const safeSourceOrgId = sanitizePathSegment(parsed.source_org_id, "source_org_id");
        const safeTargetOrgId = sanitizePathSegment(parsed.target_org_id, "target_org_id");
        // The target's current state is read only to show what changes (e.g. Secrets on → off);
        // a read failure just leaves that line as "unknown".
        const soft = <T,>(p: Promise<T>) => p.then((v) => v, () => null);
        const [settings_to_apply, targetOrgSettings, sast_settings_to_apply, languageSettings, secrets, targetSast, targetSecrets, notifications, targetNotifications, sourceIac, targetIac] = await Promise.all([
          v1.getOrgSettings(config, safeSourceOrgId),
          soft(v1.getOrgSettings(config, safeTargetOrgId)),
          rest.getSastSettings(config, safeSourceOrgId),
          rest.getLanguageSettings(config, safeSourceOrgId),
          // Secrets settings is a beta endpoint, and an org without Snyk Secrets can answer it
          // with a 403/404. That must not block copying the three GA setting groups, so a read
          // failure is recorded in the plan and the Secrets step is skipped on apply.
          rest.getSecretsSettings(config, safeSourceOrgId).then(
            (resource) => ({ resource, error: undefined }),
            (err: unknown) => ({ resource: null, error: err instanceof Error ? err.message : String(err) })
          ),
          soft(rest.getSastSettings(config, safeTargetOrgId)),
          soft(rest.getSecretsSettings(config, safeTargetOrgId)),
          v1.getNotificationSettings(config, safeSourceOrgId).then(
            (settings) => ({ settings, error: undefined }),
            (err: unknown) => ({ settings: null, error: err instanceof Error ? err.message : String(err) })
          ),
          soft(v1.getNotificationSettings(config, safeTargetOrgId)),
          // IaC custom rules are an Enterprise feature; a source whose IaC settings can't be read
          // skips this part rather than blocking the rest, like Secrets.
          rest.getIacSettings(config, safeSourceOrgId).then(
            (s) => ({ rules: rest.pickIacCustomRules(s.attributes.custom_rules), error: undefined }),
            (err: unknown) => ({ rules: null, error: err instanceof Error ? err.message : String(err) })
          ),
          soft(rest.getIacSettings(config, safeTargetOrgId).then((s) => rest.pickIacCustomRules(s.attributes.custom_rules))),
        ]);
        let iac: { apply: rest.IacCustomRules | null; note?: string };
        if (!sourceIac.rules) {
          iac = { apply: null, note: `not copied: couldn't read the source org's IaC settings (${sourceIac.error})` };
        } else {
          // Only needed when the target would be switched to inheriting: is there anything to inherit?
          const needsGroup = sourceIac.rules.inherit_from_parent === "group" && targetIac?.inherit_from_parent !== "group";
          const targetGroupId = needsGroup ? await rest.getOrgGroupId(config, safeTargetOrgId) : null;
          const targetGroupHasSettings = targetGroupId ? await rest.getGroupIacSettings(config, targetGroupId).then((s) => s !== null, () => null) : null;
          iac = planIacCopy(sourceIac.rules, targetIac, targetGroupHasSettings);
        }
        return {
          source_org_id: parsed.source_org_id,
          target_org_id: parsed.target_org_id,
          settings_to_apply,
          sast_settings_to_apply,
          language_settings_to_apply: languageSettings.attributes.languages ?? {},
          secrets_settings_to_apply: secrets.resource,
          ...(secrets.error !== undefined ? { secrets_settings_unavailable: secrets.error } : {}),
          target_current: {
            org_settings: targetOrgSettings,
            sast_enabled: typeof targetSast?.attributes.sast_enabled === "boolean" ? targetSast.attributes.sast_enabled : null,
            secrets_enabled: typeof targetSecrets?.attributes.secrets_enabled === "boolean" ? targetSecrets.attributes.secrets_enabled : null,
            notification_settings: targetNotifications,
            iac_custom_rules: targetIac,
          },
          notification_settings_to_apply: notifications.settings,
          ...(notifications.error !== undefined ? { notification_settings_unavailable: notifications.error } : {}),
          iac_custom_rules_to_apply: iac.apply,
          ...(iac.note !== undefined ? { iac_note: iac.note } : {}),
        };
      },
      describeDryRun: async (data) => {
        const sourceLabel = await formatOrgId(config, data.source_org_id);
        const targetLabel = await formatOrgId(config, data.target_org_id);
        const configured = Object.entries(data.language_settings_to_apply)
          .filter(([, packageManagers]) => Object.keys(packageManagers).length > 0)
          .map(([language]) => language);
        const emptyCount = Object.keys(data.language_settings_to_apply).length - configured.length;
        const languageSummary = configured.length
          ? `${configured.length} language setting(s): ${configured.join(", ")}`
          : "no language settings";
        const emptyNote = emptyCount ? `; ${emptyCount} language(s) skipped, nothing configured at the source` : "";
        const secretsSummary = data.secrets_settings_to_apply
          ? ` + Secrets settings [secrets_enabled=${data.secrets_settings_to_apply.attributes.secrets_enabled}]`
          : "";
        const secretsWarning = data.secrets_settings_to_apply
          ? ""
          : `\n\nSecrets settings will NOT be copied: they couldn't be read from the source org. Secrets settings is Early Access: this usually means the source org doesn't have Snyk Secrets, or the token can't read its settings. The other settings are unaffected. Error: ${data.secrets_settings_unavailable}`;
        const onOff = (v: boolean | null | undefined) => (v === true ? "on" : v === false ? "off" : "unknown");
        const change = (label: string, from: boolean | null, to: boolean | undefined) => {
          if (to === undefined) return null;
          const line = `- ${label}: ${onOff(from)} → ${onOff(to)}${from === to ? " (no change)" : ""}`;
          return from === true && to === false ? `${line} — this turns ${label} OFF in ${targetLabel}` : line;
        };
        // V1 org settings: one line per setting that differs, e.g. Ignore sources: Snyk app, API, CLI and .snyk file → Snyk app and API only.
        const v1From = flattenSettings(data.target_current.org_settings);
        const v1To = flattenSettings(data.settings_to_apply);
        const v1Diffs = Object.keys(v1To).filter((k) => JSON.stringify(v1From[k]) !== JSON.stringify(v1To[k]));
        const v1Lines = v1Diffs.length
          ? v1Diffs.map((k) => `- ${V1_ORG_SETTINGS[k]?.label ?? k}: ${describeV1Setting(k, v1From[k])} → ${describeV1Setting(k, v1To[k])}`)
          : ["- Requesting Access and ignore settings: (no change)"];
        const ignoreSourcesWarning = v1Diffs.includes("ignores.disregardFilesystemIgnores") && v1To["ignores.disregardFilesystemIgnores"] === true
          ? `\n\nWarning: after this copy, ${targetLabel} counts only ignores made in the Snyk app or API. Issues ignored with the Snyk CLI or a .snyk file in a repository show as open again (Snyk Code isn't affected).`
          : "";
        const changes = [
          ...v1Lines,
          change("Snyk Code (SAST)", data.target_current.sast_enabled, data.sast_settings_to_apply.attributes.sast_enabled),
          data.secrets_settings_to_apply ? change("Snyk Secrets", data.target_current.secrets_enabled, data.secrets_settings_to_apply.attributes.secrets_enabled) : null,
        ].filter(Boolean);
        // Notification settings: one line per setting that differs, e.g. new-issues-remediations.issueSeverity "all" → "high".
        if (data.notification_settings_to_apply) {
          const from = flattenSettings(data.target_current.notification_settings);
          const to = flattenSettings(data.notification_settings_to_apply);
          const diffs = Object.keys({ ...from, ...to }).filter((k) => JSON.stringify(from[k]) !== JSON.stringify(to[k]));
          changes.push(
            data.target_current.notification_settings === null
              ? "- Notification settings: current values unknown; the source's will replace them"
              : diffs.length
                ? `- Notification settings: ${diffs.map((k) => `${k} ${JSON.stringify(from[k])} → ${JSON.stringify(to[k])}`).join("; ")}`
                : "- Notification settings: (no change)"
          );
        }
        const iacTo = data.iac_custom_rules_to_apply;
        if (iacTo) {
          const iacFrom = data.target_current.iac_custom_rules;
          const iacOff = iacFrom?.is_enabled === true && iacTo.is_enabled === false ? ` — this turns IaC custom rules OFF in ${targetLabel}` : "";
          const iacKept = iacTo.inherit_from_parent ? "" : " (anything the source doesn't set stays as it is)";
          changes.push(`- IaC custom rules: ${describeIacRules(iacFrom)} → ${describeIacRules(iacTo)}${iacKept}${iacOff}`);
        } else {
          changes.push(`- IaC custom rules: ${data.iac_note}`);
        }
        const turnsOff = changes.some((l) => l!.includes(" OFF in "));
        const changeBlock = `\n\nIn ${targetLabel}:\n${changes.join("\n")}${turnsOff ? "\n\nWarning: this copy turns a product off in the target org, so it stops scanning with it." : ""}`;
        const notificationsSummary = data.notification_settings_to_apply ? " + notification settings" : "";
        const notificationsWarning = data.notification_settings_to_apply
          ? ""
          : `\n\nNotification settings will NOT be copied: they couldn't be read from the source org. Error: ${data.notification_settings_unavailable}`;
        const iacSummary = data.iac_custom_rules_to_apply ? " + IaC custom rules" : "";
        return `Dry run – copy settings from ${sourceLabel} to ${targetLabel} (V1 org settings + SAST settings + ${languageSummary}${emptyNote}${secretsSummary}${notificationsSummary}${iacSummary}).${changeBlock}${ignoreSourcesWarning}${secretsWarning}${notificationsWarning}\n\nPlan:\n${JSON.stringify(data, null, 2)}\n\nNote: V1 org settings are Requesting Access and the ignore settings (settings_to_apply); SAST, Open Source language, Secrets, and IaC settings are copied via the REST API (Secrets settings is Early Access/beta).`;
      },
      apply: async (data) => {
        const safeTargetOrgId = sanitizePathSegment(data.target_org_id, "target_org_id");
        // This writes to three separate endpoints and cannot be rolled back, so every step
        // is attempted and reported individually — a bare throw would leave the caller
        // unable to tell which settings actually landed on the target org.
        const steps: { step: string; ok: boolean; skipped?: boolean; note?: string; error?: string }[] = [];
        const record = async (step: string, run: () => Promise<unknown>) => {
          try {
            await run();
            steps.push({ step, ok: true });
          } catch (err) {
            steps.push({ step, ok: false, error: err instanceof Error ? err.message : String(err) });
          }
        };

        // Read the response back: a V1 PUT can answer 200 without saving everything it was sent.
        await record("org settings (V1)", async () => {
          const sent = flattenSettings(data.settings_to_apply);
          const saved = flattenSettings(await v1.updateOrgSettings(config, safeTargetOrgId, data.settings_to_apply));
          const notSaved = Object.keys(sent).filter((k) => JSON.stringify(saved[k]) !== JSON.stringify(sent[k]));
          if (notSaved.length) {
            throw new Error(`Snyk accepted the update but didn't save ${notSaved.map((k) => `${k} (sent ${JSON.stringify(sent[k])}, now ${JSON.stringify(saved[k])})`).join(", ")}`);
          }
        });
        await record("SAST settings", () =>
          rest.updateSastSettings(config, safeTargetOrgId, data.sast_settings_to_apply)
        );
        const notificationSettings = data.notification_settings_to_apply;
        if (notificationSettings) {
          await record("notification settings", () => v1.updateNotificationSettings(config, safeTargetOrgId, notificationSettings));
        } else {
          steps.push({ step: "notification settings", ok: true, skipped: true, note: `not copied: couldn't read the source org's notification settings (${data.notification_settings_unavailable})` });
        }
        const secretsSettings = data.secrets_settings_to_apply;
        if (secretsSettings) {
          await record("Secrets settings", () =>
            rest.updateSecretsSettings(config, safeTargetOrgId, secretsSettings)
          );
        } else {
          steps.push({
            step: "Secrets settings",
            ok: true,
            skipped: true,
            note: `not copied: couldn't read the source org's Secrets settings (${data.secrets_settings_unavailable})`,
          });
        }
        const iacRules = data.iac_custom_rules_to_apply;
        if (iacRules) {
          await record("IaC settings", () => rest.updateIacCustomRules(config, safeTargetOrgId, iacRules));
        } else {
          steps.push({ step: "IaC settings", ok: true, skipped: true, note: data.iac_note });
        }
        await Promise.all(
          Object.entries(data.language_settings_to_apply).map(([language, packageManagers]) => {
            // `package_managers` is a oneOf across the six per-language schemas, and an empty
            // object matches all of them, so the API rejects `{}` with "must match exactly one
            // schema in oneOf". An empty object also means the source org has nothing
            // configured for that language, so there is genuinely nothing to copy.
            if (Object.keys(packageManagers).length === 0) {
              steps.push({
                step: `language settings (${language})`,
                ok: true,
                skipped: true,
                note: "source org has no package manager settings for this language",
              });
              return Promise.resolve();
            }
            return record(`language settings (${language})`, () =>
              rest.updateLanguageSettings(config, safeTargetOrgId, language, packageManagers)
            );
          })
        );

        const failed = steps.filter((s) => !s.ok);
        const skipped = steps.filter((s) => s.skipped);
        const applied = steps.length - failed.length - skipped.length;
        const targetLabel = await formatOrgId(config, data.target_org_id);
        const secretsSkipped = !secretsSettings;
        const languageSkips = skipped.filter((s) => s.step.startsWith("language settings")).length;
        const skippedNote = languageSkips ? ` (${languageSkips} skipped — nothing configured at the source)` : "";
        const skipNotes = (secretsSkipped ? " Secrets settings were not copied: they couldn't be read from the source org (see steps)." : "")
          + (iacRules ? "" : ` IaC custom rules: ${data.iac_note}.`);
        const summary = failed.length === 0
          ? `Copied ${applied} setting group(s) to ${targetLabel}${skippedNote}.${skipNotes}`
          : `Copied ${applied} of ${steps.length - skipped.length} setting group(s) to ${targetLabel}${skippedNote}; ${failed.length} failed — the target org is partially configured.${skipNotes}`;
        return `${summary}\n\nSteps:\n${JSON.stringify(steps, null, 2)}`;
      },
    });
  },
});

export const cloneIntegration = defineTool({
  name: "snyk_clone_integration",
  description: "Clone an integration (with settings and credentials) from one organization to another. Uses Snyk V1 API. If the target org already has an integration of that type, Snyk writes into it, replacing its settings and credentials; the dry run says when that will happen. CLI integrations are not supported (rejected). Use dry_run=true first, then dry_run=false with approval_token to execute.",
  schema: CloneIntegrationArgsSchema,
  annotations: DESTRUCTIVE,
  handler: async (parsed, config) => {
    const sameOrg = sameOrgError(parsed.source_org_id, parsed.target_org_id);
    if (sameOrg) return sameOrg;
    const safeSourceOrg = sanitizePathSegment(parsed.source_org_id, "source_org_id");
    const safeIntegrationId = sanitizePathSegment(parsed.integration_id, "integration_id");
    const integrationType = await v1.getIntegrationTypeName(config, safeSourceOrg, safeIntegrationId);
    if (v1.isCliIntegrationType(integrationType)) {
      return {
        content: [{
          type: "text",
          text: "CLI integration cannot be cloned via the API; skip it when copying integrations between organizations.",
        }],
        isError: true,
      };
    }
    type CloneIntegrationPlan = { source_org_id: string; integration_id: string; target_org_id: string; replaces_integration_id: string | null };
    return await runMutationTool<CloneIntegrationPlan>({
      action: "clone_integration",
      toolName: "snyk_clone_integration",
      dryRun: parsed.dry_run,
      approvalToken: parsed.approval_token,
      bindingArgs: { source_org_id: parsed.source_org_id, integration_id: parsed.integration_id, target_org_id: parsed.target_org_id },
      // Cloning into an org that already has that integration type doesn't add a second one or
      // fail: Snyk returns the existing integration's ID and writes the source's settings and
      // credentials into it (verified live, 2026-11-10). So the dry run looks for one first.
      buildPlanData: async () => {
        // Fresh, not the 60 s cache: this decides whether the dry run warns about an overwrite,
        // and a clone moments ago may have added that integration type to the target.
        const targetIntegrations = integrationType ? await v1.listIntegrations(config, sanitizePathSegment(parsed.target_org_id, "target_org_id"), { fresh: true }) : {};
        return {
          source_org_id: parsed.source_org_id,
          integration_id: parsed.integration_id,
          target_org_id: parsed.target_org_id,
          replaces_integration_id: integrationType ? targetIntegrations[integrationType] ?? null : null,
        };
      },
      describeDryRun: async (data) => {
        const sourceLabel = await formatOrgId(config, data.source_org_id);
        const targetLabel = await formatOrgId(config, data.target_org_id);
        const integrationLabel = await formatIntegrationId(config, data.source_org_id, data.integration_id);
        const replaces = data.replaces_integration_id
          ? `\n\nWarning: ${targetLabel} already has a ${integrationType} integration (${data.replaces_integration_id}). Snyk will write this integration's settings and credentials into that one, replacing what it has now; it doesn't add a second ${integrationType} integration.`
          : `\n\n${targetLabel} has no ${integrationType ?? "such"} integration yet, so this adds one.`;
        return `Dry run – clone integration ${integrationLabel} from ${sourceLabel} to ${targetLabel}.${replaces}\n\nPlan:\n${JSON.stringify(data, null, 2)}`;
      },
      apply: async (data) => {
        const result = await v1.cloneIntegration(
          config,
          sanitizePathSegment(data.source_org_id, "source_org_id"),
          sanitizePathSegment(data.integration_id, "integration_id"),
          sanitizePathSegment(data.target_org_id, "target_org_id")
        );
        v1.invalidateIntegrations(data.target_org_id);
        const doneTargetLabel = await formatOrgId(config, data.target_org_id);
        const doneIntegrationLabel = await formatIntegrationId(config, data.source_org_id, data.integration_id);
        return `Integration ${doneIntegrationLabel} cloned to ${doneTargetLabel}.\n\nResult: ${JSON.stringify(result, null, 2)}`;
      },
    });
  },
});
