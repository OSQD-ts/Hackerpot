import type { Incident, TriageSummary } from "./types.js";

/**
 * The triage view's decisions, kept apart from the DOM so they can be tested without a page:
 * which incidents a filter lets through, and the noisy-detectors table.
 */

export function incidentTarget(id: string): string {
  return `incident:${id}`;
}

export interface TriageFilter {
  status: string;
  owner: string;
  showSuppressed: boolean;
}

/**
 * Whether the triage filter lets an incident through. Suppressed incidents are hidden unless
 * asked for: that is the "hidden from the default view" half of a suppression.
 */
export function triageAllows(incident: Pick<Incident, "id" | "suppressed">, filter: TriageFilter, records: ReadonlyMap<string, TriageSummary>, me: string): boolean {
  if (incident.suppressed !== undefined && !filter.showSuppressed) return false;
  const record = records.get(incidentTarget(incident.id));
  const status = record?.status ?? "new";
  if (filter.status === "open" && status !== "new" && status !== "acknowledged") return false;
  if (filter.status !== "" && filter.status !== "open" && status !== filter.status) return false;
  if (filter.owner === "me" && (me === "" || record?.owner !== me)) return false;
  if (filter.owner === "none" && record?.owner !== undefined) return false;
  return true;
}

export interface NoisyRow {
  detector: string;
  incidents: number;
  triaged: number;
  falsePositives: number;
  suppressed: number;
}

/**
 * Per strongest detector over the loaded incidents: how many there are, how many analysts have
 * moved past `new`, how many they closed as false positives, and how many a suppression covered.
 * Sorted by false positives, then by suppressed: the detectors costing analysts the most time.
 */
export function noisyRows(incidents: readonly Incident[], records: ReadonlyMap<string, TriageSummary>): NoisyRow[] {
  const rows = new Map<string, NoisyRow>();
  for (const incident of incidents) {
    const detector = incident.detections[0]?.detector;
    if (detector === undefined) continue;
    const row = rows.get(detector) ?? { detector, incidents: 0, triaged: 0, falsePositives: 0, suppressed: 0 };
    row.incidents += 1;
    const status = records.get(incidentTarget(incident.id))?.status ?? "new";
    if (status !== "new") row.triaged += 1;
    if (status === "false_positive") row.falsePositives += 1;
    if (incident.suppressed !== undefined) row.suppressed += 1;
    rows.set(detector, row);
  }
  return [...rows.values()].filter((row) => row.triaged > 0 || row.suppressed > 0).sort((a, b) => b.falsePositives - a.falsePositives || b.suppressed - a.suppressed || b.incidents - a.incidents);
}
