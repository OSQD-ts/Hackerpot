import { tenantNameProblem } from "../tenancy.js";
import { isTriageStatus, TRIAGE_LIMITS, type Suppression, type TriageComment, type TriageRecord } from "./types.js";

/**
 * Records read back from a file or from Redis, checked before anything uses them.
 *
 * Another replica, an older version or a hand edit may have written what is read here, so a
 * record is rebuilt field by field from what is actually there, and one that cannot be is
 * skipped rather than allowed to stop the rest from loading: a damaged record is not a reason
 * to stop serving the intact ones.
 */

const str = (value: unknown, max: number = TRIAGE_LIMITS.maxFieldChars): string | undefined => (typeof value === "string" && value.length <= max ? value : undefined);
/** A tenant id read back, or undefined when absent or unusable: a record with a bad tenant is nobody's to show a tenant. */
const tenant = (value: unknown): string | undefined => (typeof value === "string" && tenantNameProblem(value) === undefined ? value : undefined);
const iso = (value: unknown): string | undefined => (typeof value === "string" && value.length <= 64 && Number.isFinite(Date.parse(value)) ? value : undefined);

function cleanComment(value: unknown): TriageComment | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const v = value as Record<string, unknown>;
  const id = str(v["id"], 64);
  const author = str(v["author"]);
  const at = iso(v["at"]);
  const text = str(v["text"], TRIAGE_LIMITS.maxCommentChars);
  if (id === undefined || author === undefined || at === undefined || text === undefined) return undefined;
  return { id, author, at, text };
}

/** @experimental */
export function cleanRecord(value: unknown): TriageRecord | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const v = value as Record<string, unknown>;
  const target = str(v["target"], 1024);
  const kind = v["kind"] === "incident" || v["kind"] === "case" ? v["kind"] : undefined;
  const status = isTriageStatus(v["status"]) ? v["status"] : undefined;
  const createdAt = iso(v["createdAt"]);
  const updatedAt = iso(v["updatedAt"]);
  const updatedBy = str(v["updatedBy"]);
  if (target === undefined || kind === undefined || status === undefined || createdAt === undefined || updatedAt === undefined || updatedBy === undefined) return undefined;
  const comments = Array.isArray(v["comments"]) ? v["comments"].slice(0, TRIAGE_LIMITS.maxComments).map(cleanComment).filter((c): c is TriageComment => c !== undefined) : [];
  const record: TriageRecord = { target, kind, status, createdAt, updatedAt, updatedBy, comments };
  const owner = str(v["owner"]);
  if (owner !== undefined && owner !== "") record.owner = owner;
  const ip = str(v["ip"]);
  if (ip !== undefined && ip !== "") record.ip = ip;
  const detector = str(v["detector"]);
  if (detector !== undefined && detector !== "") record.detector = detector;
  const scoped = tenant(v["tenant"]);
  if (scoped !== undefined) record.tenant = scoped;
  return record;
}

/** @experimental */
export function cleanSuppression(value: unknown): Suppression | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const v = value as Record<string, unknown>;
  const id = str(v["id"], 64);
  const detector = str(v["detector"]);
  const reason = str(v["reason"], TRIAGE_LIMITS.maxFieldChars * 4);
  const author = str(v["author"]);
  const createdAt = iso(v["createdAt"]);
  const expiresAt = iso(v["expiresAt"]);
  if (id === undefined || detector === undefined || detector === "" || reason === undefined || author === undefined || createdAt === undefined || expiresAt === undefined) return undefined;
  const rule: Suppression = { id, detector, reason, author, createdAt, expiresAt };
  for (const key of ["path", "address", "fingerprint"] as const) {
    const field = str(v[key]);
    if (field !== undefined && field !== "") rule[key] = field;
  }
  // A scope that does not read back must not turn into no scope, which would widen the rule to
  // every tenant's incidents: such a rule is dropped instead.
  if (v["tenant"] !== undefined) {
    const scoped = tenant(v["tenant"]);
    if (scoped === undefined) return undefined;
    rule.tenant = scoped;
  }
  return rule;
}
