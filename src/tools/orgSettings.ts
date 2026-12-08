/**
 * Org settings across many orgs: list orgs' Requesting Access and ignore settings (V1
 * /org/{id}/settings), set them in many orgs at once, and compare orgs with a baseline
 * ("standard") org across the settings areas snyk_copy_org_settings copies.
 *
 * Snyk's V1 settings PUT treats requestAccess and ignores as one unit: a PUT that leaves
 * requestAccess out switches Requesting Access on. So every write here sends each org's own
 * Requesting Access value, read again just before the write, unless the call is setting it.
 * Fields left out of `ignores` keep their values (live-checked).
 */
import { z } from "zod";
import * as rest from "../snyk/rest.js";
import * as v1 from "../snyk/v1.js";
import type { SnykApiConfig } from "../snyk/types.js";
import { runMutationTool } from "../mutation.js";
import { DESTRUCTIVE, READ_ONLY, defineTool } from "./types.js";
import { formatOrgId, nextPageHint } from "./format.js";

// --- Shared helpers (snyk_copy_org_settings uses these too) ---

/** `{a: {b: 1}}` → `{"a.b": 1}`, one level deep: the shape of V1 org and notification settings. */
export function flattenSettings(o: Record<string, unknown> | null | undefined): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(o ?? {}).flatMap(([k, v]) =>
      v !== null && typeof v === "object" && !Array.isArray(v) ? Object.entries(v).map(([sub, x]) => [`${k}.${sub}`, x]) : [[k, v]]
    )
  );
}

/** The V1 org settings in the words of the org's Settings → General page; `values` is [false, true]. */
export const V1_ORG_SETTINGS: Record<string, { label: string; values?: [string, string] }> = {
  "requestAccess.enabled": { label: "Requesting Access" },
  "ignores.disregardFilesystemIgnores": { label: "Ignore sources", values: ["Snyk app, API, CLI and .snyk file", "Snyk app and API only"] },
  "ignores.reasonRequired": { label: "Reason required for ignores" },
  "ignores.approvalWorkflowEnabled": { label: "Ignore approval workflow" },
  "ignores.autoApproveIgnores": { label: "Auto-approve ignores" },
};

const V1_KEY_ORDER = Object.keys(V1_ORG_SETTINGS);
const v1Label = (key: string) => V1_ORG_SETTINGS[key]?.label ?? key;

export function describeV1Setting(key: string, v: unknown): string {
  if (v === undefined) return "unknown";
  const values = V1_ORG_SETTINGS[key]?.values;
  if (typeof v === "boolean") return values ? values[v ? 1 : 0] : v ? "on" : "off";
  return JSON.stringify(v);
}

/** An org's IaC custom rules in words: "inherits from its group (off, tag latest)", "own settings (on, registry …)", "not set". */
export function describeIacRules(r: rest.IacCustomRules | null): string {
  if (!r) return "unknown";
  const parts = [
    r.is_enabled === true ? "on" : r.is_enabled === false ? "off" : "",
    r.oci_registry_url ? `registry ${r.oci_registry_url}` : "",
    r.oci_registry_tag ? `tag ${r.oci_registry_tag}` : "",
  ].filter(Boolean).join(", ");
  if (r.inherit_from_parent === "group") return `inherits from its group${parts ? ` (${parts})` : ""}`;
  return parts ? `own settings (${parts})` : "not set";
}

/** JSON with object keys sorted, so two orgs' settings compare equal whatever order Snyk returns them in. */
export function stableJson(v: unknown): string | undefined {
  return JSON.stringify(v, (_k, x: unknown) =>
    x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => a.localeCompare(b))) : x
  );
}

const errorText = (err: unknown) => (err instanceof Error ? err.message : String(err));
const errorResult = (text: string) => ({ content: [{ type: "text" as const, text }], isError: true });
const OrgIdsSchema = z.array(z.string().min(1)).min(1);
const dedupe = (ids: string[]) => [...new Set(ids.map((id) => id.trim().toLowerCase()))];

/** How many of a group's orgs snyk_list_org_settings reads in one call. */
const MAX_GROUP_ORGS = 500;

/** A group's orgs, up to `max`, a page of 100 at a time. Their names are cached for the labels. */
async function listGroupOrgIds(config: SnykApiConfig, groupId: string, max: number): Promise<{ ids: string[]; more: boolean }> {
  const ids: string[] = [];
  let cursor: string | undefined;
  while (ids.length < max) {
    const page = await rest.listOrgs(config, { group_id: groupId, limit: 100, starting_after: cursor });
    const orgs = page.data ?? [];
    rest.rememberOrgNames(orgs);
    ids.push(...orgs.map((o) => o.id));
    const next = rest.cursorFromLink(page.links?.next, "starting_after");
    if (!next || orgs.length === 0) return { ids, more: false };
    cursor = next;
  }
  return { ids: ids.slice(0, max), more: true };
}

const labels = (config: SnykApiConfig, ids: string[]) => Promise.all(ids.map((id) => formatOrgId(config, id)));

// --- List ---

const ListOrgSettingsArgsSchema = z.object({
  org_ids: OrgIdsSchema.max(100).optional().describe("Org IDs to read, up to 100. Provide this or group_id"),
  group_id: z.string().optional().describe(`Read every org in this group (up to ${MAX_GROUP_ORGS})`),
});

export const listOrgSettings = defineTool({
  name: "snyk_list_org_settings",
  description: `Show the Requesting Access and ignore settings (ignore sources: whether ignores from the Snyk CLI and .snyk files count; reason required; approval workflow; auto-approve) of many orgs, or every org in a group (up to ${MAX_GROUP_ORGS}), grouped by identical settings with each group's org IDs. Read-only.`,
  schema: ListOrgSettingsArgsSchema,
  annotations: READ_ONLY,
  handler: async (a, config) => {
    if (!!a.org_ids === !!a.group_id) return errorResult("Provide org_ids or group_id (one of them).");
    const { ids, more } = a.org_ids ? { ids: dedupe(a.org_ids), more: false } : await listGroupOrgIds(config, a.group_id!, MAX_GROUP_ORGS);
    const reads = await Promise.all(ids.map((id) =>
      v1.getOrgSettings(config, id).then((s) => ({ id, values: flattenSettings(s) }), (err: unknown) => ({ id, error: errorText(err) }))
    ));
    const groups = new Map<string, { values: Record<string, unknown>; ids: string[] }>();
    const failed: { id: string; error: string }[] = [];
    for (const r of reads) {
      if ("error" in r) { failed.push(r); continue; }
      const key = stableJson(r.values)!;
      const g = groups.get(key) ?? { values: r.values, ids: [] };
      g.ids.push(r.id);
      groups.set(key, g);
    }
    const describeValues = (values: Record<string, unknown>) => {
      const keys = [...V1_KEY_ORDER.filter((k) => k in values), ...Object.keys(values).filter((k) => !V1_KEY_ORDER.includes(k)).sort()];
      return keys.map((k) => `${v1Label(k)}: ${describeV1Setting(k, values[k])}`).join("; ");
    };
    const blocks = await Promise.all([...groups.values()].sort((x, y) => y.ids.length - x.ids.length).map(async (g) =>
      `${g.ids.length} org(s) — ${describeValues(g.values)}\n${(await labels(config, g.ids)).map((l) => `- ${l}`).join("\n")}`
    ));
    const failedBlock = failed.length
      ? `\n\nCouldn't read ${failed.length} org(s):\n${(await Promise.all(failed.map(async (f) => `- ${await formatOrgId(config, f.id)}: ${f.error}`))).join("\n")}`
      : "";
    const where = a.group_id ? ` of group ${a.group_id}` : "";
    const cap = more ? ` The group has more than ${MAX_GROUP_ORGS} orgs; only the first ${MAX_GROUP_ORGS} were read. Pass org_ids for the rest.` : "";
    const head = `Requesting Access and ignore settings in ${ids.length} org(s)${where}: ${groups.size} different combination(s).${cap}`;
    return { content: [{ type: "text", text: `${head}${blocks.length ? `\n\n${blocks.join("\n\n")}` : ""}${failedBlock}` }], isError: false };
  },
});

// --- Update ---

const OrgSettingsSchema = z
  .object({
    request_access: z.boolean().optional().describe("Requesting Access: whether users outside the org can ask to join it"),
    ignore_sources: z.enum(["app_and_api_only", "all_sources"]).optional().describe("Where ignores count from. app_and_api_only: only ignores made in the Snyk app or API; ignores made with the Snyk CLI or in a .snyk file in the repository are disregarded (Snyk Code isn't affected). all_sources: those count too (Snyk's default)"),
    reason_required: z.boolean().optional().describe("Whether ignoring an issue needs a reason"),
    approval_workflow: z.boolean().optional().describe("Turn the ignore approval workflow on or off"),
    auto_approve_ignores: z.boolean().optional().describe("Turn auto-approve ignores on or off"),
  })
  .strict();
type OrgSettingsArgs = z.infer<typeof OrgSettingsSchema>;

/** Each setting's place in the V1 settings object, and the API value for an argument value. */
const SETTING_KEYS: Record<keyof OrgSettingsArgs, string> = {
  request_access: "requestAccess.enabled",
  ignore_sources: "ignores.disregardFilesystemIgnores",
  reason_required: "ignores.reasonRequired",
  approval_workflow: "ignores.approvalWorkflowEnabled",
  auto_approve_ignores: "ignores.autoApproveIgnores",
};
const toApiValue = (name: keyof OrgSettingsArgs, v: unknown): boolean => (name === "ignore_sources" ? v === "app_and_api_only" : v === true);

const UpdateOrgSettingsArgsSchema = z.object({
  org_ids: OrgIdsSchema.max(100).describe("Org IDs to update, up to 100 (snyk_list_org_settings or snyk_list_orgs gives them)"),
  settings: OrgSettingsSchema.describe("Settings to set; ones you leave out are kept"),
  dry_run: z.boolean().default(true),
  approval_token: z.string().optional(),
});

type OrgChange = { org_id: string; set: Record<string, boolean>; lines: string[] };

export const updateOrgSettings = defineTool({
  name: "snyk_update_org_settings",
  description: "Set the Requesting Access and ignore settings (ignore sources, reason required, approval workflow, auto-approve) in each of many orgs (V1; one request per org). Use ignore_sources=app_and_api_only so only ignores made in the Snyk app or API count; issues ignored with the Snyk CLI or a .snyk file then show as open again (Snyk Code isn't affected). Only the settings you pass change. Each write also sends the org's own Requesting Access value, read again just before writing, because Snyk switches it on when it's left out. The dry run shows each org's current → new values and skips orgs already set; after applying, each org's response is checked and any setting that didn't take effect is reported. Use dry_run=true first, then dry_run=false with approval_token to apply.",
  schema: UpdateOrgSettingsArgsSchema,
  annotations: DESTRUCTIVE,
  handler: async (parsed, config) => {
    const wanted: Record<string, boolean> = {};
    for (const [name, v] of Object.entries(parsed.settings) as [keyof OrgSettingsArgs, unknown][]) {
      if (v !== undefined) wanted[SETTING_KEYS[name]] = toApiValue(name, v);
    }
    if (Object.keys(wanted).length === 0) return errorResult(`Provide at least one setting: ${Object.keys(SETTING_KEYS).join(", ")}.`);
    const orgIds = dedupe(parsed.org_ids);
    const setsRequestAccess = "requestAccess.enabled" in wanted;
    type Plan = { wanted: Record<string, boolean>; changes: OrgChange[]; unchanged: string[]; skipped: { org_id: string; why: string }[] };
    return await runMutationTool<Plan>({
      action: "update_org_settings",
      toolName: "snyk_update_org_settings",
      dryRun: parsed.dry_run,
      approvalToken: parsed.approval_token,
      bindingArgs: { org_ids: orgIds, wanted },
      buildPlanData: async () => {
        const reads = await Promise.all(orgIds.map((id) =>
          v1.getOrgSettings(config, id).then((s) => ({ id, current: flattenSettings(s) }), (err: unknown) => ({ id, error: errorText(err) }))
        ));
        const changes: OrgChange[] = [];
        const unchanged: string[] = [];
        const skipped: { org_id: string; why: string }[] = [];
        for (const r of reads) {
          if ("error" in r) { skipped.push({ org_id: r.id, why: `couldn't read its settings (${r.error})` }); continue; }
          if (!setsRequestAccess && typeof r.current["requestAccess.enabled"] !== "boolean") {
            skipped.push({ org_id: r.id, why: "couldn't read its Requesting Access value, which every write must send back (Snyk switches it on when it's left out)" });
            continue;
          }
          const set: Record<string, boolean> = {};
          const lines: string[] = [];
          for (const [k, v] of Object.entries(wanted)) {
            if (r.current[k] !== v) {
              set[k] = v;
              lines.push(`${v1Label(k)}: ${describeV1Setting(k, r.current[k])} → ${describeV1Setting(k, v)}`);
            }
          }
          if (lines.length) changes.push({ org_id: r.id, set, lines });
          else unchanged.push(r.id);
        }
        return { wanted, changes, unchanged, skipped };
      },
      describeDryRun: async (data) => {
        const label = (id: string) => formatOrgId(config, id);
        const lines = await Promise.all(data.changes.slice(0, 25).map(async (c) => `- ${await label(c.org_id)}: ${c.lines.join("; ")}`));
        const more = data.changes.length > 25 ? `\n- …and ${data.changes.length - 25} more (all in the plan below)` : "";
        const toAppOnly = data.changes.filter((c) => c.set["ignores.disregardFilesystemIgnores"] === true).length;
        const warning = toAppOnly
          ? `\n\nWarning: after this, ${toAppOnly} org(s) count only ignores made in the Snyk app or API. Issues ignored with the Snyk CLI or a .snyk file in a repository show as open again there (Snyk Code isn't affected).`
          : "";
        const requestAccessNote = data.changes.length && !setsRequestAccess
          ? "\n\nRequesting Access isn't changed: each write sends the org's current value, read again just before writing, because Snyk switches Requesting Access on when a write leaves it out."
          : "";
        const unchanged = data.unchanged.length
          ? `\n\nAlready set (${data.unchanged.length}): ${(await Promise.all(data.unchanged.slice(0, 10).map(label))).join(", ")}${data.unchanged.length > 10 ? `, …and ${data.unchanged.length - 10} more` : ""}`
          : "";
        const skipped = data.skipped.length
          ? `\n\nSkipped (${data.skipped.length}):\n${(await Promise.all(data.skipped.slice(0, 25).map(async (s) => `- ${await label(s.org_id)}: ${s.why}`))).join("\n")}${data.skipped.length > 25 ? `\n- …and ${data.skipped.length - 25} more` : ""}`
          : "";
        const head = data.changes.length
          ? `Dry run – will update Requesting Access and ignore settings in ${data.changes.length} org(s) (one request each; not atomic).`
          : `Dry run – nothing to change in these ${orgIds.length} org(s).`;
        return `${head}${lines.length ? `\n\n${lines.join("\n")}${more}` : ""}${warning}${requestAccessNote}${unchanged}${skipped}\n\nPlan:\n${JSON.stringify({ settings: parsed.settings, org_ids: data.changes.map((c) => c.org_id) }, null, 2)}`;
      },
      apply: async (data) => {
        const results = await Promise.all(data.changes.map(async (c) => {
          try {
            const current = flattenSettings(await v1.getOrgSettings(config, c.org_id));
            const requestAccess = c.set["requestAccess.enabled"] ?? current["requestAccess.enabled"];
            if (typeof requestAccess !== "boolean") {
              throw new Error("couldn't read its Requesting Access value, so nothing was sent (Snyk switches Requesting Access on when a write leaves it out)");
            }
            const ignores = Object.fromEntries(Object.entries(c.set).filter(([k]) => k.startsWith("ignores.")).map(([k, v]) => [k.slice("ignores.".length), v]));
            const body = { requestAccess: { enabled: requestAccess }, ...(Object.keys(ignores).length ? { ignores } : {}) };
            const saved = flattenSettings(await v1.updateOrgSettings(config, c.org_id, body));
            const expected = { ...c.set, "requestAccess.enabled": requestAccess };
            const notSaved = Object.entries(expected).filter(([k, v]) => saved[k] !== v).map(([k, v]) => `${v1Label(k)} (wanted ${describeV1Setting(k, v)}, now ${describeV1Setting(k, saved[k])})`);
            return notSaved.length
              ? { org_id: c.org_id, ok: false as const, error: `accepted, but these didn't take effect: ${notSaved.join(", ")}` }
              : { org_id: c.org_id, ok: true as const };
          } catch (err) {
            return { org_id: c.org_id, ok: false as const, error: errorText(err) };
          }
        }));
        const failed = results.filter((r) => !r.ok).length;
        const summary = results.length === 0
          ? "Nothing to change."
          : failed === 0
            ? `Updated ${results.length} org(s); each response matches the settings sent, and Requesting Access is as intended.`
            : `Updated ${results.length - failed} of ${results.length} org(s); ${failed} failed or didn't fully take effect (see results).`;
        return `${summary}\n\nResults:\n${JSON.stringify(results, null, 2)}`;
      },
    });
  },
});

// --- Compare with a baseline org ---

export const COMPARE_AREAS = ["org_settings", "snyk_code", "secrets", "notifications", "iac", "open_source_languages"] as const;
type CompareArea = (typeof COMPARE_AREAS)[number];
type Values = Record<string, unknown>;

const onOff = (_k: string, v: unknown) => (v === true ? "on" : v === false ? "off" : "not set");
const shown = (_k: string, v: unknown) => {
  if (v === undefined) return "not set";
  const s = typeof v === "string" ? v : stableJson(v)!;
  return s.length > 150 ? `${s.slice(0, 150)}…` : s;
};

/** Each area: what it's called, how to read one org's values, and how to show a setting and a value. */
const AREAS: Record<CompareArea, { title: string; read: (config: SnykApiConfig, orgId: string) => Promise<Values>; label: (key: string) => string; show: (key: string, v: unknown) => string }> = {
  org_settings: {
    title: "Requesting Access and ignore settings",
    read: async (c, id) => flattenSettings(await v1.getOrgSettings(c, id)),
    label: v1Label,
    show: describeV1Setting,
  },
  snyk_code: {
    title: "Snyk Code",
    read: async (c, id) => ({ sast_enabled: (await rest.getSastSettings(c, id)).attributes.sast_enabled }),
    label: () => "Snyk Code",
    show: onOff,
  },
  secrets: {
    title: "Snyk Secrets",
    read: async (c, id) => ({ secrets_enabled: (await rest.getSecretsSettings(c, id)).attributes.secrets_enabled }),
    label: () => "Snyk Secrets",
    show: onOff,
  },
  notifications: {
    title: "notification settings",
    read: async (c, id) => flattenSettings(await v1.getNotificationSettings(c, id)),
    label: (k) => `Notifications: ${k}`,
    show: shown,
  },
  iac: {
    title: "IaC custom rules",
    read: async (c, id) => ({ custom_rules: describeIacRules(rest.pickIacCustomRules((await rest.getIacSettings(c, id)).attributes.custom_rules)) }),
    label: () => "IaC custom rules",
    show: shown,
  },
  open_source_languages: {
    title: "Open Source language settings",
    // A language with no package manager settings has nothing configured, the same as leaving it out.
    read: async (c, id) => Object.fromEntries(Object.entries((await rest.getLanguageSettings(c, id)).attributes.languages ?? {}).filter(([, pm]) => Object.keys(pm ?? {}).length > 0)),
    label: (k) => `Open Source ${k} settings`,
    show: shown,
  },
};

type AreaRead = { values: Values } | { error: string };

async function readAreas(config: SnykApiConfig, orgId: string, areas: readonly CompareArea[]): Promise<Record<CompareArea, AreaRead>> {
  const reads = await Promise.all(areas.map((area) =>
    AREAS[area].read(config, orgId).then((values): AreaRead => ({ values }), (err: unknown): AreaRead => ({ error: errorText(err) }))
  ));
  return Object.fromEntries(areas.map((area, i) => [area, reads[i]])) as Record<CompareArea, AreaRead>;
}

const CompareOrgSettingsArgsSchema = z.object({
  baseline_org_id: z.string().min(1).describe("The org whose settings are the standard to compare with"),
  org_ids: OrgIdsSchema.max(100).optional().describe("Orgs to compare with the baseline, up to 100. Provide this or group_id"),
  group_id: z.string().optional().describe("Compare the orgs in this group, 100 per call (the baseline itself is left out)"),
  starting_after: z.string().optional().describe("With group_id: from next_starting_after, for the next 100 orgs"),
  areas: z.array(z.enum(COMPARE_AREAS)).min(1).optional().describe("Settings areas to compare (default: all of them)"),
});

export const compareOrgSettings = defineTool({
  name: "snyk_compare_org_settings",
  description: "Compare orgs with a baseline (standard) org and report which settings differ: Requesting Access and ignore settings, Snyk Code and Snyk Secrets on/off, notification settings, IaC custom rules, and Open Source language settings, the areas snyk_copy_org_settings copies. Takes up to 100 org IDs, or a group's orgs 100 per call. Groups the differences by setting and value, with the org IDs, and ends with the IDs of every org that differs. Read-only.",
  schema: CompareOrgSettingsArgsSchema,
  annotations: READ_ONLY,
  handler: async (a, config) => {
    if (!!a.org_ids === !!a.group_id) return errorResult("Provide org_ids or group_id (one of them).");
    if (a.starting_after && !a.group_id) return errorResult("starting_after only goes with group_id.");
    const areas = a.areas ? [...new Set(a.areas)] : [...COMPARE_AREAS];
    const baselineId = a.baseline_org_id.trim().toLowerCase();
    let ids: string[];
    let next: string | null = null;
    if (a.org_ids) {
      ids = dedupe(a.org_ids);
    } else {
      const page = await rest.listOrgs(config, { group_id: a.group_id, limit: 100, starting_after: a.starting_after });
      rest.rememberOrgNames(page.data ?? []);
      ids = (page.data ?? []).map((o) => o.id.toLowerCase());
      next = rest.cursorFromLink(page.links?.next, "starting_after");
    }
    ids = ids.filter((id) => id !== baselineId);

    const [baseline, orgs] = await Promise.all([
      readAreas(config, baselineId, areas),
      Promise.all(ids.map(async (id) => ({ id, reads: await readAreas(config, id, areas) }))),
    ]);

    // Differences keyed by area + setting, then by the org's value as shown.
    const diffs = new Map<string, { area: CompareArea; key: string; baselineShown: string; byValue: Map<string, string[]> }>();
    const unreadable = new Map<CompareArea, { ids: string[]; error: string }>();
    const differing = new Set<string>();
    const partial = new Set<string>();
    for (const { id, reads } of orgs) {
      for (const area of areas) {
        const base = baseline[area];
        if ("error" in base) continue;
        const mine = reads[area];
        if ("error" in mine) {
          const u = unreadable.get(area) ?? { ids: [], error: mine.error };
          u.ids.push(id);
          unreadable.set(area, u);
          partial.add(id);
          continue;
        }
        for (const key of new Set([...Object.keys(base.values), ...Object.keys(mine.values)])) {
          if (stableJson(base.values[key]) === stableJson(mine.values[key])) continue;
          const def = AREAS[area];
          const dk = `${area}\u0000${key}`;
          const d = diffs.get(dk) ?? { area, key, baselineShown: def.show(key, base.values[key]), byValue: new Map<string, string[]>() };
          const value = def.show(key, mine.values[key]);
          d.byValue.set(value, [...(d.byValue.get(value) ?? []), id]);
          diffs.set(dk, d);
          differing.add(id);
        }
      }
    }

    const keyOrder = (d: { area: CompareArea; key: string }) => {
      const v1Index = d.area === "org_settings" ? V1_KEY_ORDER.indexOf(d.key) : -1;
      return [areas.indexOf(d.area), v1Index === -1 ? Number.MAX_SAFE_INTEGER : v1Index, d.key] as const;
    };
    const sorted = [...diffs.values()].sort((x, y) => {
      const [a1, b1, c1] = keyOrder(x);
      const [a2, b2, c2] = keyOrder(y);
      return a1 - a2 || b1 - b2 || c1.localeCompare(c2);
    });
    const diffBlocks = await Promise.all(sorted.map(async (d) => {
      const values = await Promise.all([...d.byValue.entries()].sort((x, y) => y[1].length - x[1].length).map(async ([value, orgIds]) =>
        `- ${value} (${orgIds.length}): ${(await labels(config, orgIds)).join(", ")}`
      ));
      return `${AREAS[d.area].label(d.key)}, baseline: ${d.baselineShown}\n${values.join("\n")}`;
    }));

    const baselineLabel = await formatOrgId(config, baselineId);
    const notCompared = areas.filter((area) => "error" in baseline[area]).map((area) => `- ${AREAS[area].title}: couldn't read the baseline's (${(baseline[area] as { error: string }).error})`);
    const unreadableLines = await Promise.all([...unreadable.entries()].map(async ([area, u]) =>
      `- ${AREAS[area].title} in ${u.ids.length} org(s): ${(await labels(config, u.ids)).join(", ")} (e.g. ${u.error})`
    ));
    const matching = ids.filter((id) => !differing.has(id) && !partial.has(id)).length;
    const partialOnly = [...partial].filter((id) => !differing.has(id)).length;
    const where = a.group_id ? ` in group ${a.group_id}${a.starting_after || next ? " (this page)" : ""}` : "";
    const counts = [
      `- ${matching} match the baseline in everything compared.`,
      `- ${differing.size} differ.`,
      partialOnly ? `- ${partialOnly} match in what could be read, but some areas couldn't be read (below).` : "",
    ].filter(Boolean).join("\n");
    const sections = [
      `Compared ${ids.length} org(s)${where} with baseline ${baselineLabel}: ${areas.map((area) => AREAS[area].title).join(", ")}.\n\n${counts}`,
      diffBlocks.length ? `Differences:\n\n${diffBlocks.join("\n\n")}` : "",
      notCompared.length ? `Not compared:\n${notCompared.join("\n")}` : "",
      unreadableLines.length ? `Couldn't read:\n${unreadableLines.join("\n")}` : "",
      differing.size
        ? `Org IDs that differ (to bring them in line, pass up to 25 at a time as target_org_ids to snyk_copy_org_settings with this baseline as source_org_id, or use snyk_update_org_settings for just the ignore settings):\n${JSON.stringify(ids.filter((id) => differing.has(id)))}`
        : "",
    ].filter(Boolean);
    return { content: [{ type: "text", text: `${sections.join("\n\n")}${nextPageHint(next)}` }], isError: false };
  },
});
