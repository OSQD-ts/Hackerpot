import type { CaseListingView, CaseSeverity } from "./types.js";

/**
 * The Cases screen's decisions, kept apart from the DOM so they are unit tests rather than
 * something to find out in a browser: how a countdown reads, when it turns amber or red, and how
 * a box of pasted ids is split into incidents, implicit cases and case files.
 */

export const SEVERITY_ORDER: readonly CaseSeverity[] = ["critical", "high", "medium", "low"];

/** A target's distance as people read it: `2h 14m left`, `35m over`, `3d 2h left`. */
export function countdownText(remainingMs: number | undefined): string {
  if (remainingMs === undefined || !Number.isFinite(remainingMs)) return "no target";
  const over = remainingMs < 0;
  let seconds = Math.floor(Math.abs(remainingMs) / 1000);
  const days = Math.floor(seconds / 86_400);
  seconds -= days * 86_400;
  const hours = Math.floor(seconds / 3600);
  seconds -= hours * 3600;
  const minutes = Math.floor(seconds / 60);
  seconds -= minutes * 60;
  const text = days > 0 ? `${days}d ${hours}h` : hours > 0 ? `${hours}h ${minutes}m` : minutes > 0 ? `${minutes}m ${seconds}s` : `${seconds}s`;
  return over ? `${text} over` : `${text} left`;
}

/**
 * How urgent a countdown looks: `over` once passed (or a breach is recorded), `soon` inside the
 * last hour, `ok` otherwise, `none` when no target runs.
 */
export function countdownTone(remainingMs: number | undefined, breached: boolean): "over" | "soon" | "ok" | "none" {
  if (breached || (remainingMs !== undefined && remainingMs < 0)) return "over";
  if (remainingMs === undefined) return "none";
  return remainingMs < 3_600_000 ? "soon" : "ok";
}

/** The countdown now, from the server's answer and how long ago it was fetched. */
export function remainingNow(listing: Pick<CaseListingView, "sla">, fetchedAt: number, now: number): number | undefined {
  const remaining = listing.sla.remainingMs;
  return remaining === undefined ? undefined : remaining - (now - fetchedAt);
}

/** Open cases first, then most severe, then nearest target, then most recent activity. */
export function sortCases(cases: readonly CaseListingView[]): CaseListingView[] {
  const open = (c: CaseListingView): number => (c.mergedInto === undefined && (c.status === "new" || c.status === "acknowledged") ? 1 : 0);
  const rank = (c: CaseListingView): number => SEVERITY_ORDER.indexOf(c.severity);
  return [...cases].sort(
    (a, b) =>
      open(b) - open(a) ||
      rank(a) - rank(b) ||
      (a.sla.remainingMs ?? Number.POSITIVE_INFINITY) - (b.sla.remainingMs ?? Number.POSITIVE_INFINITY) ||
      b.lastActivity.localeCompare(a.lastActivity),
  );
}

/** A box of ids, pasted or typed, sorted into what each one is. Duplicates and blanks dropped. */
export function parseMemberList(text: string): { incidents: string[]; cases: string[]; caseFiles: string[] } {
  const incidents = new Set<string>();
  const cases = new Set<string>();
  const caseFiles = new Set<string>();
  for (const raw of text.split(/[\s,]+/)) {
    const id = raw.trim();
    if (id === "") continue;
    if (/^c_[0-9a-f]{16}$/.test(id)) caseFiles.add(id);
    else if (id.startsWith("ip:") || id.startsWith("actor:")) cases.add(id);
    else if (id.startsWith("case:ip:") || id.startsWith("case:actor:")) cases.add(id.slice("case:".length));
    else incidents.add(id);
  }
  return { incidents: [...incidents], cases: [...cases], caseFiles: [...caseFiles] };
}

/** The `#cases?id=c_…` link an escalation carries, or undefined. */
export function caseFromHash(hash: string): string | undefined {
  const match = /^#cases\?(?:.*&)?id=(c_[0-9a-f]{16})(?:&|$)/.exec(hash);
  return match?.[1];
}
