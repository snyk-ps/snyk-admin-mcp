/** Argument checks shared by tools in more than one area. */
import type { z } from "zod";
import type { ToolResult } from "../mutation.js";

/**
 * The error option for `z.strictObject` on a tool whose arguments were renamed. Unknown arguments
 * are otherwise dropped, so a caller still sending an old filter name (policy_ids) would silently
 * widen the call to everything. With a strict schema it fails instead, naming the new argument.
 */
export function renamedArgs(renames: Record<string, string>, since: string) {
  return {
    error: (iss: z.core.$ZodRawIssue): string | undefined => {
      if (iss.code !== "unrecognized_keys") return undefined;
      const old = (iss as { keys: string[] }).keys.filter((k) => k in renames);
      return old.length ? old.map((k) => `${k} was renamed to ${renames[k]} in ${since}`).join("; ") : undefined;
    },
  };
}

/**
 * An error result when source and target are the same org, else null. Copying settings,
 * moving projects, or cloning an integration onto the org it came from is never intended —
 * it usually means the two IDs got mixed up — so it's rejected before any API call.
 */
export function sameOrgError(sourceOrgId: string, targetOrgId: string): ToolResult | null {
  if (sourceOrgId.trim().toLowerCase() !== targetOrgId.trim().toLowerCase()) return null;
  return {
    content: [{ type: "text", text: `source_org_id and target_org_id are the same org (${sourceOrgId}). Use a different target org.` }],
    isError: true,
  };
}
