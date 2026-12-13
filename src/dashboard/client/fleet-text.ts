import { fmtDur } from "./format.js";
import type { FleetMember, FleetReport, SensorHealth } from "./types.js";

/**
 * The Fleet screen's words, kept apart from its drawing so they can be checked without a page:
 * every status, notice and drift finding is said as a sentence, not only as a colour.
 */

export const STATUS_TEXT: Readonly<Record<SensorHealth, string>> = {
  up: "up",
  degraded: "degraded",
  down: "down",
};

/** The first twelve characters of a hash: enough to tell hashes apart on screen, short enough to read aloud. */
export function shortHash(hash: string): string {
  return hash.slice(0, 12);
}

/** One sentence saying what the member's status means, for its row and for a screen reader. */
export function statusSentence(member: FleetMember, now: number = Date.now()): string {
  const since = member.lastSuccessAt === undefined ? undefined : now - Date.parse(member.lastSuccessAt);
  if (member.status === "up") return "Answered the last read.";
  const last = since === undefined ? "It has not answered since this dashboard started." : `Last answered ${fmtDur(since)} ago.`;
  const why = member.lastError === undefined ? "" : ` The last failure: ${member.lastError}`;
  return member.status === "degraded" ? `Missed the last read. ${last}${why}` : `Not answering. ${last}${why}`;
}

/**
 * The notice above every screen when any sensor is not answering, or undefined when all are.
 * Rows from a missing sensor are absent from every list and count, and a fleet view that does
 * not say so reads as a quiet sensor rather than a silent one.
 */
export function fleetNotice(report: FleetReport | undefined): string | undefined {
  if (report === undefined) return undefined;
  const missing = report.members.filter((member) => member.status !== "up");
  if (missing.length === 0) return undefined;
  const names = missing.map((member) => `${member.name} (${STATUS_TEXT[member.status]})`).join(", ");
  const total = report.members.length;
  const verb = missing.length === 1 ? "is" : "are";
  return `${missing.length} of ${total} sensors ${verb} not answering: ${names}. Their incidents are missing from every screen until they answer again.`;
}

/** One sentence per drifted group and for version skew, for the panel above the table. */
export function driftLines(report: FleetReport): string[] {
  const lines = report.drift.map((finding) => {
    const parts = finding.hashes.map((entry) => `${shortHash(entry.hash)} on ${entry.sensors.join(", ")}`);
    return `Config drift in ${finding.group}: ${parts.join("; ")}.`;
  });
  if (report.versions.length > 1) {
    const parts = report.versions.map((entry) => `${entry.version} on ${entry.sensors.join(", ")}`);
    lines.push(`Version skew: ${parts.join("; ")}.`);
  }
  return lines;
}
