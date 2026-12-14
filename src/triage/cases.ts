import { isTriageStatus, TRIAGE_LIMITS, type TriageComment, type TriageStatus } from "./types.js";

/**
 * Explicit cases: the shapes case management is made of.
 *
 * Triage already groups incidents implicitly, by address (`case:ip:…`) and by actor
 * (`case:actor:…`). That covers "twenty incidents from one scanner", and nothing else: a
 * campaign that moved addresses and changed its fingerprint, or three addresses an analyst
 * knows are one contractor's scanner, cannot be one implicit case. An explicit case is a file an
 * analyst (or an assignment rule) opens and puts things into: single incidents, whole implicit
 * cases, links to related files. It carries what a SOC queue needs on top of a triage record — a
 * title, a severity, an assignee group, tags, a timeline, and response-time targets.
 *
 * A case belongs to at most one tenant: the tenant of the first incident put into it, and an
 * incident of another tenant is refused rather than mixed in. Until the routes filter by tenant,
 * cases are refused to tenant-bound keys and viewers, like the rest of triage.
 */

/**
 * How bad a case is. Decides its response-time targets (`[cases.sla]`) and its place in the queue.
 * @experimental
 */
export const CASE_SEVERITIES = ["low", "medium", "high", "critical"] as const;
/** @experimental */
export type CaseSeverity = (typeof CASE_SEVERITIES)[number];

/** @experimental */
export function isCaseSeverity(value: unknown): value is CaseSeverity {
  return typeof value === "string" && (CASE_SEVERITIES as readonly string[]).includes(value);
}

/**
 * What happened to a case, as its timeline records it.
 *
 * - `created`, `title`, `severity`, `status`, `assigned` (owner or group), `tags` — the fields.
 * - `added` / `removed` — incidents or implicit cases put in or taken out (`merge` / `split`).
 * - `merged` — another explicit case was folded into this one; `merged_into` on the folded one.
 * - `split` — members moved out into a new case.
 * - `linked` / `unlinked` — a related case.
 * - `comment` — somebody wrote on the thread (the text stays in `comments`).
 * - `breach` — a response-time target passed; `escalated` when a target was told.
 * - `ticket` — a Jira issue or ServiceNow incident was opened for the case, linked or unlinked.
 * - `conflict` — a change made on the ticket lost to a newer one made here (last writer wins).
 * @experimental
 */
export const CASE_EVENT_TYPES = ["created", "title", "severity", "status", "assigned", "tags", "added", "removed", "merged", "merged_into", "split", "linked", "unlinked", "comment", "breach", "escalated", "ticket", "conflict"] as const;
/** @experimental */
export type CaseEventType = (typeof CASE_EVENT_TYPES)[number];

/**
 * One line of a case's timeline. `detail` is a short description written by the service, never
 * free text from a request: a comment's text lives in `comments`, not here.
 * @experimental
 */
export interface CaseEvent {
  /** ISO-8601. */
  at: string;
  /** A management key's name, a dashboard identity, `rule:<name>` or `system`. */
  by: string;
  type: CaseEventType;
  detail?: string;
}

/**
 * A response-time target that was missed.
 *
 * - `acknowledge` — the case was still `new` when its time-to-acknowledge ran out.
 * - `resolve` — the case was still open (`new` or `acknowledged`) when its time-to-resolve ran out.
 *
 * A breach is recorded once per case and kind, on the case itself, before anybody is told: a
 * process that restarts, or a second replica reading the same store, sees it and does not
 * escalate it again.
 * @experimental
 */
export interface CaseBreach {
  kind: "acknowledge" | "resolve";
  /** The severity the target was taken from. */
  severity: CaseSeverity;
  /** ISO-8601: when the target ran out. */
  dueAt: string;
  /** ISO-8601: when the breach was noticed. */
  at: string;
  /** Escalation targets told about it, by id. Empty when none were configured or none answered. */
  escalated: string[];
}

/** @experimental */
export type CaseBreachKind = CaseBreach["kind"];

/**
 * The ticketing systems a case can be kept in step with.
 * @experimental
 */
export const TICKET_SYSTEMS = ["jira", "servicenow"] as const;
/** @experimental */
export type TicketSystem = (typeof TICKET_SYSTEMS)[number];

/**
 * A ticket a case is kept in step with (`[cases.sync]`): at most one per system.
 * @experimental
 */
export interface CaseTicket {
  system: TicketSystem;
  /** What the API addresses: a Jira issue key, a ServiceNow `sys_id`. */
  id: string;
  /** What a person reads: `SEC-42`, `INC0010042`. */
  key: string;
  /** The ticket in the system's own UI, when known. */
  url?: string;
  linkedAt: string;
  linkedBy: string;
  /** ISO-8601: the remote update time of the newest change read from the ticket. */
  remoteUpdatedAt?: string;
  /** ISO-8601: when this side last pushed to or read from the ticket successfully. */
  syncedAt?: string;
  /** Remote comment ids already copied into the case, newest last. */
  seen: string[];
  /** Case comment ids already copied to the ticket, newest last. */
  pushed: string[];
}

/** Most remote and local comment ids a ticket remembers; past it the oldest go. @experimental */
export const MAX_TICKET_MEMORY = 200;

/**
 * An explicit case.
 * @experimental
 */
export interface CaseFile {
  /** `c_` and 16 lowercase hex characters. */
  id: string;
  title: string;
  severity: CaseSeverity;
  status: TriageStatus;
  /** Who has it. */
  owner?: string;
  /** The team it is queued for: `soc-l1`, `network`. */
  group?: string;
  tags: string[];
  /** The tenant of the incidents in it, when they carry one. Set by the first incident added and never mixed. */
  tenant?: string;
  /** Incident ids, oldest added first. An incident is in at most one open case. */
  incidents: string[];
  /** Implicit case ids, `ip:<address>` or `actor:<fingerprint>`. */
  cases: string[];
  /** Related explicit cases, by id. Symmetric: linking A to B links B to A. */
  links: string[];
  /** Set when this case was merged into another; it is then closed and kept for the record. */
  mergedInto?: string;
  /** The assignment rule that opened it, when one did. */
  rule?: string;
  /** What the rule grouped on (`rule:<name>:<value>`), so the next match joins this case rather than opening another. */
  key?: string;
  createdAt: string;
  createdBy: string;
  updatedAt: string;
  updatedBy: string;
  /** The earliest incident or event the case knows of. */
  firstActivity: string;
  /** The latest. */
  lastActivity: string;
  /** When it first left `new`. The time-to-acknowledge clock stops here. */
  acknowledgedAt?: string;
  /** When it was last closed (`resolved` or `false_positive`). The time-to-resolve clock stops here. */
  resolvedAt?: string;
  breaches: CaseBreach[];
  /** Tickets this case is kept in step with, at most one per system. Absent when none. */
  tickets?: CaseTicket[];
  /** Oldest first, at most the service's `maxComments`. */
  comments: TriageComment[];
  /** Oldest first. Past the cap the oldest events rotate out and `timelineDropped` counts them. */
  timeline: CaseEvent[];
  timelineDropped: number;
}

/**
 * A case without its thread and timeline, as listings return it.
 * @experimental
 */
export type CaseSummary = Omit<CaseFile, "comments" | "timeline"> & { commentCount: number; incidentCount: number };

/**
 * Caps, public so a configuration past one can be refused rather than silently clamped.
 * @experimental
 */
export const CASE_LIMITS = {
  /** Most explicit cases a store keeps. Past it the least recently updated closed case goes first. */
  maxCases: 100_000,
  /** Most incidents one case holds. Past it an add is refused: a case that big is a detector to tune or a suppression to write. */
  maxIncidents: 5000,
  /** Most implicit cases one case holds. */
  maxImplicit: 500,
  /** Most timeline events one case keeps. */
  maxTimeline: 2000,
  /** Most related cases one case links to. */
  maxLinks: 50,
  /** Most tags on one case. */
  maxTags: 20,
  /** Longest tag, in characters. */
  maxTagChars: 64,
  /** Longest title, in characters. */
  maxTitleChars: 200,
  /** Most assignment rules. Each is matched against every recorded incident (off the request path). */
  maxRules: 100,
  /** Most incidents waiting for the assignment rules. Past it new ones are dropped and counted. */
  maxQueue: 100_000,
  /** Most cases one bulk change touches. */
  maxBulk: 500,
  /** Longest response-time target, in seconds: 90 days. */
  maxTargetSeconds: 90 * 86_400,
} as const;

/**
 * True when the string is a case id the case service could have issued.
 * @experimental
 */
export function isCaseId(value: unknown): value is string {
  return typeof value === "string" && /^c_[0-9a-f]{16}$/.test(value);
}

/**
 * Statuses that close a case: the time-to-resolve clock stops.
 * @experimental
 */
export const CLOSED_CASE_STATUSES: ReadonlySet<TriageStatus> = new Set(["resolved", "false_positive"]);

const str = (value: unknown, max: number = TRIAGE_LIMITS.maxFieldChars): string | undefined => (typeof value === "string" && value.length <= max ? value : undefined);
const iso = (value: unknown): string | undefined => (typeof value === "string" && value.length <= 64 && Number.isFinite(Date.parse(value)) ? value : undefined);
const strings = (value: unknown, maxItems: number, maxChars: number): string[] =>
  Array.isArray(value) ? value.slice(0, maxItems).filter((item): item is string => typeof item === "string" && item !== "" && item.length <= maxChars) : [];

function cleanEvent(value: unknown): CaseEvent | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const v = value as Record<string, unknown>;
  const at = iso(v["at"]);
  const by = str(v["by"]);
  const type = typeof v["type"] === "string" && (CASE_EVENT_TYPES as readonly string[]).includes(v["type"]) ? (v["type"] as CaseEventType) : undefined;
  if (at === undefined || by === undefined || type === undefined) return undefined;
  const event: CaseEvent = { at, by, type };
  const detail = str(v["detail"], 1024);
  if (detail !== undefined && detail !== "") event.detail = detail;
  return event;
}

function cleanBreach(value: unknown): CaseBreach | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const v = value as Record<string, unknown>;
  const kind = v["kind"] === "acknowledge" || v["kind"] === "resolve" ? v["kind"] : undefined;
  const severity = isCaseSeverity(v["severity"]) ? v["severity"] : undefined;
  const dueAt = iso(v["dueAt"]);
  const at = iso(v["at"]);
  if (kind === undefined || severity === undefined || dueAt === undefined || at === undefined) return undefined;
  return { kind, severity, dueAt, at, escalated: strings(v["escalated"], 16, 64) };
}

function cleanTicket(value: unknown): CaseTicket | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const v = value as Record<string, unknown>;
  const system = typeof v["system"] === "string" && (TICKET_SYSTEMS as readonly string[]).includes(v["system"]) ? (v["system"] as TicketSystem) : undefined;
  const id = str(v["id"], 128);
  const key = str(v["key"], 128);
  const linkedAt = iso(v["linkedAt"]);
  const linkedBy = str(v["linkedBy"]);
  if (system === undefined || id === undefined || id === "" || key === undefined || linkedAt === undefined || linkedBy === undefined) return undefined;
  const ticket: CaseTicket = { system, id, key, linkedAt, linkedBy, seen: strings(v["seen"], MAX_TICKET_MEMORY, 128), pushed: strings(v["pushed"], MAX_TICKET_MEMORY, 128) };
  const url = str(v["url"], 2048);
  if (url !== undefined && /^https?:\/\//i.test(url)) ticket.url = url;
  for (const field of ["remoteUpdatedAt", "syncedAt"] as const) {
    const at = iso(v[field]);
    if (at !== undefined) ticket[field] = at;
  }
  return ticket;
}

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

/**
 * A case read back from a file or from Redis, rebuilt field by field. Undefined when it cannot
 * be: a damaged case is skipped, never allowed to stop the rest from loading.
 * @experimental
 */
export function cleanCase(value: unknown): CaseFile | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const v = value as Record<string, unknown>;
  const id = isCaseId(v["id"]) ? v["id"] : undefined;
  const title = str(v["title"], CASE_LIMITS.maxTitleChars);
  const severity = isCaseSeverity(v["severity"]) ? v["severity"] : undefined;
  const status = isTriageStatus(v["status"]) ? v["status"] : undefined;
  const createdAt = iso(v["createdAt"]);
  const createdBy = str(v["createdBy"]);
  const updatedAt = iso(v["updatedAt"]);
  const updatedBy = str(v["updatedBy"]);
  if (id === undefined || title === undefined || severity === undefined || status === undefined || createdAt === undefined || createdBy === undefined || updatedAt === undefined || updatedBy === undefined) return undefined;
  const record: CaseFile = {
    id,
    title,
    severity,
    status,
    tags: strings(v["tags"], CASE_LIMITS.maxTags, CASE_LIMITS.maxTagChars),
    incidents: strings(v["incidents"], CASE_LIMITS.maxIncidents, 256),
    cases: strings(v["cases"], CASE_LIMITS.maxImplicit, TRIAGE_LIMITS.maxFieldChars + 8),
    links: strings(v["links"], CASE_LIMITS.maxLinks, 32).filter(isCaseId),
    createdAt,
    createdBy,
    updatedAt,
    updatedBy,
    firstActivity: iso(v["firstActivity"]) ?? createdAt,
    lastActivity: iso(v["lastActivity"]) ?? updatedAt,
    breaches: Array.isArray(v["breaches"]) ? v["breaches"].slice(0, 2).map(cleanBreach).filter((b): b is CaseBreach => b !== undefined) : [],
    comments: Array.isArray(v["comments"]) ? v["comments"].slice(0, TRIAGE_LIMITS.maxComments).map(cleanComment).filter((c): c is TriageComment => c !== undefined) : [],
    timeline: Array.isArray(v["timeline"]) ? v["timeline"].slice(-CASE_LIMITS.maxTimeline).map(cleanEvent).filter((e): e is CaseEvent => e !== undefined) : [],
    timelineDropped: typeof v["timelineDropped"] === "number" && Number.isInteger(v["timelineDropped"]) && v["timelineDropped"] >= 0 ? v["timelineDropped"] : 0,
  };
  for (const key of ["owner", "group", "tenant", "rule", "key"] as const) {
    const field = str(v[key], key === "key" ? 512 : TRIAGE_LIMITS.maxFieldChars);
    if (field !== undefined && field !== "") record[key] = field;
  }
  if (isCaseId(v["mergedInto"])) record.mergedInto = v["mergedInto"];
  if (Array.isArray(v["tickets"])) {
    const tickets = v["tickets"]
      .slice(0, TICKET_SYSTEMS.length)
      .map(cleanTicket)
      .filter((t): t is CaseTicket => t !== undefined)
      .filter((t, i, all) => all.findIndex((other) => other.system === t.system) === i);
    if (tickets.length > 0) record.tickets = tickets;
  }
  for (const key of ["acknowledgedAt", "resolvedAt"] as const) {
    const at = iso(v[key]);
    if (at !== undefined) record[key] = at;
  }
  return record;
}

/**
 * Which cases to drop when a store is over its cap: closed ones before open ones, least recently
 * updated first within each. The same order of sacrifice as triage records.
 * @experimental
 */
export function caseEvictionOrder(cases: readonly CaseFile[], over: number): string[] {
  if (over <= 0) return [];
  const rank = (c: CaseFile): number => (CLOSED_CASE_STATUSES.has(c.status) ? 0 : 1);
  return [...cases]
    .sort((a, b) => rank(a) - rank(b) || Date.parse(a.updatedAt) - Date.parse(b.updatedAt))
    .slice(0, over)
    .map((c) => c.id);
}
