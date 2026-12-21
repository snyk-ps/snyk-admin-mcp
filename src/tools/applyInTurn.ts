/**
 * Applying a planned change one item at a time, shared by the ignore tools. A failure that repeats
 * for every item (consistent ignores off, no permission, a token that can't write there) stops the
 * run early instead of sending one failing request per item.
 */

/** Stop applying after this many failures in a row with the same error: it will almost always repeat. */
export const STOP_AFTER_SAME_FAILURES = 3;

/** One item's outcome in an apply: created, removed, skipped, already_removed, failed, or not_attempted. */
export type ItemResult = { status: string; detail?: string } & Record<string, unknown>;

/** Run items one at a time, stopping after STOP_AFTER_SAME_FAILURES failures in a row with the same error. */
export async function applyInTurn<T>(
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

export const errMessage = (err: unknown) => (err instanceof Error ? err.message : String(err));
export const countBy = (rs: { status: string }[], status: string) => rs.filter((r) => r.status === status).length;

/** The note added to a result when applyInTurn stopped early, or "" when it didn't. */
export function stopNote(results: { status: string }[], stopped: string | null): string {
  return stopped
    ? `\n\nStopped after ${STOP_AFTER_SAME_FAILURES} failures in a row with the same error; ${countBy(results, "not_attempted")} weren't attempted. Error: ${stopped}`
    : "";
}
