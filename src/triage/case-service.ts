import { randomBytes, randomUUID } from "node:crypto";
import { systemClock, type Clock } from "../internal/clock.js";
import type { OperatorLog } from "../oplog.js";
import type { HitStore, HoneypotHit, HitQuery, SubjectErasure, SubjectExport } from "../types.js";
import {
  CASE_LIMITS,
  CASE_SEVERITIES,
  CLOSED_CASE_STATUSES,
  isCaseId,
  isCaseSeverity,
  MAX_TICKET_MEMORY,
  type CaseTicket,
  type TicketSystem,
  type CaseBreach,
  type CaseBreachKind,
  type CaseEvent,
  type CaseEventType,
  type CaseFile,
  type CaseSeverity,
  type CaseSummary,
} from "./cases.js";
import type { CaseBreachNotice, CaseEscalationTarget } from "./escalation.js";
import { caseSubject, TriageError } from "./service.js";
import { isTriageStatus, TRIAGE_LIMITS, type TriageComment, type TriageStatus, type TriageStore } from "./types.js";

/**
 * Case management as an operation: explicit cases, response-time targets, escalation and
 * assignment rules, with the same rules for every surface that writes them.
 *
 * The management API, the dashboard and the CLI all go through this, exactly as they go through
 * `TriageService` for records. Every change is an operator-log entry under the actor the caller
 * authenticated, and a line on the case's own timeline; the timeline is what the case shows,
 * the operator log is the tamper-evident record of who did it.
 *
 * Off the request path entirely. The one thing a recorded incident does to this service is
 * `observe(hit)`, which copies a handful of fields into a bounded queue and returns; the
 * assignment rules run from that queue on a later tick, and a full queue drops and counts.
 *
 * High availability: breach detection runs on a timer in every process that has the service.
 * With several replicas sharing one store, the breach is written to the case before anybody is
 * told, so a replica that reads it afterwards does not escalate it again; two replicas checking
 * in the same instant can still both escalate. `isLeader` is the hook for a leader election: a
 * process where it answers false keeps its gauges current and leaves breach detection to the
 * leader.
 */

/**
 * Response-time targets for one severity, in milliseconds. 0 or absent is no target.
 * @experimental
 */
export interface CaseSlaTarget {
  acknowledgeMs?: number;
  resolveMs?: number;
}

/**
 * An assignment rule: which recorded incidents open (or join) a case, and what the case gets.
 * Every criterion that is present must match; lists match any of their entries.
 * @experimental
 */
export interface CaseRule {
  name: string;
  /** Any of the incident's detectors is one of these. */
  detector?: readonly string[];
  /** The sensor's site is one of these. */
  site?: readonly string[];
  /** Any of the sensor's tags is one of these. */
  sensorTag?: readonly string[];
  /** The sensor's tenant is one of these. */
  tenant?: readonly string[];
  /** The incident's running score (`totalScore`) is at least this. */
  minScore?: number;
  severity: CaseSeverity;
  owner?: string;
  group?: string;
  tags?: readonly string[];
  /**
   * Which matching incidents share one case while it is open: `source` (one per address, the
   * default), `actor` (one per fingerprint, falling back to the address), or `rule` (one for
   * everything the rule matches).
   */
  groupBy?: "source" | "actor" | "rule";
  /** The case title. Default `<rule name>: <what it grouped on>`. */
  title?: string;
}

/** @experimental */
export interface CaseServiceOptions {
  store: TriageStore;
  operatorLog?: OperatorLog;
  clock?: Clock;
  /** Most incidents per case. Default 500, at most `CASE_LIMITS.maxIncidents`. */
  maxIncidents?: number;
  /** Most timeline events per case. Default 200, at most `CASE_LIMITS.maxTimeline`. */
  maxTimeline?: number;
  /** Most comments per case. Default 50, at most `TRIAGE_LIMITS.maxComments`. */
  maxComments?: number;
  /** Longest comment. Default 2000, at most `TRIAGE_LIMITS.maxCommentChars`. */
  maxCommentChars?: number;
  /** Targets per severity. A severity without one has no target. */
  sla?: Partial<Record<CaseSeverity, CaseSlaTarget>>;
  /** How often targets are checked. Default 60 s, at least 1 s. */
  checkMs?: number;
  /** Who is told about a breach. A function, so targets built after the service (paging sinks) are found when needed. */
  escalation?: readonly CaseEscalationTarget[] | (() => readonly CaseEscalationTarget[]);
  /** Breaches escalated per hour, across every case. Past it a breach is recorded and counted, not sent. Default 30. */
  maxEscalationsPerHour?: number;
  /** Assignment rules, first match wins. At most `CASE_LIMITS.maxRules`. */
  rules?: readonly CaseRule[];
  /** Incidents waiting for the rules. Default 1000, at most `CASE_LIMITS.maxQueue`. */
  maxQueue?: number;
  /** The leader-election hook. Absent: this process checks targets. */
  isLeader?: () => boolean;
  /** `[dashboard] public_url`, for the link in an escalation. */
  dashboardUrl?: string;
  /**
   * Told after every change an operator or a rule made, once it is stored: what ticket sync
   * pushes to the linked tickets. Never told about a change `applyRemote` made, which is what
   * keeps a change read from a ticket from being written back to it. Must not throw; a throw is
   * reported and swallowed. A function so a sync built after the service is found when needed.
   */
  onChange?: () => ((record: CaseFile, change: CaseChange) => void) | undefined;
  onError?: (error: Error) => void;
}

/**
 * What changed on a case, as `onChange` hears it.
 * @experimental
 */
export interface CaseChange {
  /** Who made it. */
  by: string;
  /** `created`, the fields that changed, or `comment` with the comment. */
  fields: ReadonlyArray<"created" | "status" | "owner" | "severity" | "title" | "comment">;
  comment?: TriageComment;
}

/**
 * A change read from a linked ticket, for `applyRemote`.
 * @experimental
 */
export interface RemoteCaseChange {
  system: TicketSystem;
  /** The ticket's id, as `CaseTicket.id` holds it. */
  ticket: string;
  /** ISO-8601: when the ticket was last updated, as the system says. The conflict rule compares this. */
  updatedAt: string;
  /** Who changed it on the other side, as the system names them. */
  actor: string;
  status?: TriageStatus;
  /** A user mapped back to an owner, or null when the ticket was unassigned. Absent: not mapped or not changed. */
  owner?: string | null;
  /** Comments made on the ticket. Already-seen ids are skipped. */
  comments?: ReadonlyArray<{ remoteId: string; author: string; text: string; at: string }>;
}

/**
 * What `applyRemote` did.
 * @experimental
 */
export interface RemoteApplyResult {
  /** Fields taken from the ticket. */
  applied: Array<"status" | "owner">;
  /** Fields where a newer change made here was kept: these are pushed back to the ticket. */
  conflicts: Array<"status" | "owner">;
  /** Comments copied in. */
  comments: number;
  /** Comments not copied because the case's thread is full. */
  commentsRefused: number;
  /** The case after the change. */
  case: CaseFile;
}

/**
 * What a case is created from.
 * @experimental
 */
export interface CaseInput {
  title: string;
  severity?: CaseSeverity;
  owner?: string;
  group?: string;
  tags?: string[];
}

/**
 * A change to a case's fields. `owner: null` / `group: null` unassigns.
 * @experimental
 */
export interface CasePatch {
  title?: string;
  severity?: CaseSeverity;
  status?: TriageStatus;
  owner?: string | null;
  group?: string | null;
  tags?: string[];
}

/**
 * An incident put into a case, as the caller resolved it from the hit store: the service never
 * reads the hit store itself, so the caller says which tenant and time the incident has.
 * @experimental
 */
export interface CaseIncidentRef {
  id: string;
  tenant?: string | undefined;
  /** ISO-8601, the incident's own time. */
  at?: string | undefined;
}

/**
 * What a merge or split moves: incidents, implicit cases (`ip:…`, `actor:…`), and, for a merge,
 * other explicit cases.
 * @experimental
 */
export interface CaseMembers {
  incidents?: readonly CaseIncidentRef[];
  cases?: readonly string[];
  caseFiles?: readonly string[];
}

/**
 * Filters for listing cases.
 * @experimental
 */
export interface CaseQuery {
  status?: TriageStatus;
  /** Only `new` and `acknowledged` cases not merged away. */
  open?: boolean;
  severity?: CaseSeverity;
  /** An owner's name, or `""` for unassigned. */
  owner?: string;
  group?: string;
  tag?: string;
  /** Include cases merged into another. Default false. */
  merged?: boolean;
  limit?: number;
}

/**
 * When a case's targets run out, and how long is left: what the list shows as a countdown.
 * @experimental
 */
export interface CaseSlaState {
  acknowledgeDue?: string;
  resolveDue?: string;
  /** The nearer running target, ms from now; negative once passed. Absent when no target runs. */
  remainingMs?: number;
  breached: CaseBreachKind[];
}

/** A case in a listing: its summary and where its targets stand. @experimental */
export type CaseListing = CaseSummary & { sla: CaseSlaState };

/** One breach across cases, for the breaches list. @experimental */
export type CaseBreachEntry = CaseBreach & { caseId: string; title: string; status: TriageStatus };

/** The fields `observe` keeps of a hit: enough for the rules, nothing of the request itself. */
interface Observed {
  id: string;
  at: string;
  ip: string;
  fingerprint: string | undefined;
  detectors: string[];
  totalScore: number;
  site: string | undefined;
  tags: readonly string[];
  tenant: string | undefined;
}

const SEVERITY_RANK: Readonly<Record<CaseSeverity, number>> = { low: 0, medium: 1, high: 2, critical: 3 };
const HOUR_MS = 3_600_000;

function escapeLabel(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/[\u0000-\u001f\u007f]/g, (ch) => (ch === "\n" ? "\\n" : ""));
}

/** Text as typed, minus control characters other than newline and tab. */
function cleanText(text: string): string {
  return text.replace(/\r\n?/g, "\n").replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, "");
}

/** A one-line field: trimmed, controls removed, capped. Undefined when nothing is left. */
function cleanName(value: unknown, what: string, max: number = TRIAGE_LIMITS.maxFieldChars): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") throw new TriageError(`${what} must be a string`);
  const text = cleanText(value).replace(/\s+/g, " ").trim();
  if (text.length > max) throw new TriageError(`${what} is longer than ${max} characters`);
  return text === "" ? undefined : text;
}

function cleanTags(value: unknown): string[] {
  if (!Array.isArray(value)) throw new TriageError("tags must be an array of strings");
  if (value.length > CASE_LIMITS.maxTags) throw new TriageError(`at most ${CASE_LIMITS.maxTags} tags on a case`);
  const tags = new Set<string>();
  for (const tag of value) {
    const cleaned = cleanName(tag, "a tag", CASE_LIMITS.maxTagChars);
    if (cleaned !== undefined) tags.add(cleaned);
  }
  return [...tags];
}

/** Where a case's targets stand at `now`. Exported for the CLI and the dashboard's server-side answer. @experimental */
export function caseSlaState(record: Pick<CaseFile, "createdAt" | "severity" | "status" | "acknowledgedAt" | "breaches" | "mergedInto">, sla: Partial<Record<CaseSeverity, CaseSlaTarget>>, now: number): CaseSlaState {
  const state: CaseSlaState = { breached: record.breaches.map((breach) => breach.kind) };
  const target = sla[record.severity];
  if (target === undefined || record.mergedInto !== undefined) return state;
  const created = Date.parse(record.createdAt);
  const running: number[] = [];
  if ((target.acknowledgeMs ?? 0) > 0) {
    const due = created + (target.acknowledgeMs as number);
    state.acknowledgeDue = new Date(due).toISOString();
    if (record.status === "new" && record.acknowledgedAt === undefined) running.push(due - now);
  }
  if ((target.resolveMs ?? 0) > 0) {
    const due = created + (target.resolveMs as number);
    state.resolveDue = new Date(due).toISOString();
    if (!CLOSED_CASE_STATUSES.has(record.status)) running.push(due - now);
  }
  if (running.length > 0) state.remainingMs = Math.min(...running);
  return state;
}

/** @experimental */
export class CaseService {
  readonly store: TriageStore;
  private readonly oplog: OperatorLog | undefined;
  private readonly clock: Clock;
  readonly maxIncidents: number;
  readonly maxTimeline: number;
  readonly maxComments: number;
  readonly maxCommentChars: number;
  readonly sla: Partial<Record<CaseSeverity, CaseSlaTarget>>;
  private readonly checkMs: number;
  private readonly escalation: () => readonly CaseEscalationTarget[];
  private readonly maxEscalationsPerHour: number;
  readonly rules: readonly CaseRule[];
  private readonly maxQueue: number;
  private readonly isLeader: (() => boolean) | undefined;
  private readonly dashboardUrl: string | undefined;
  private readonly onError: ((error: Error) => void) | undefined;
  private readonly onChange: CaseServiceOptions["onChange"];
  private timer: ReturnType<typeof setInterval> | undefined;
  /** Open rule-made cases by grouping key, so the next match joins rather than opens. Rebuilt on every refresh. */
  private keyIndex = new Map<string, string>();
  private queue: Observed[] = [];
  private draining: Promise<void> | undefined;
  private escalationTimes: number[] = [];
  /** Counters: breaches noticed here, by severity and kind; escalations by target; rule matches by rule. */
  private readonly breachCounts = new Map<string, number>();
  private readonly escalationCounts = new Map<string, { sent: number; failed: number }>();
  private readonly ruleCounts = new Map<string, number>();
  private escalationsSuppressed = 0;
  private queueDropped = 0;
  private open: Record<CaseSeverity, number> = { low: 0, medium: 0, high: 0, critical: 0 };

  constructor(options: CaseServiceOptions) {
    const store = options.store;
    if (typeof store.getCase !== "function" || typeof store.putCase !== "function" || typeof store.listCases !== "function" || typeof store.removeCases !== "function") {
      throw new TriageError(`the ${store.kind} triage store does not keep cases (it has no getCase/putCase/listCases/removeCases)`);
    }
    this.store = store;
    this.oplog = options.operatorLog;
    this.clock = options.clock ?? systemClock;
    const bounded = (value: number | undefined, fallback: number, min: number, cap: number, name: string): number => {
      const chosen = value ?? fallback;
      // Refused rather than clamped: a limit past the cap would look configured and not be.
      if (!Number.isInteger(chosen) || chosen < min || chosen > cap) throw new TriageError(`${name} must be an integer from ${min} to ${cap}, got ${chosen}`);
      return chosen;
    };
    this.maxIncidents = bounded(options.maxIncidents, 500, 1, CASE_LIMITS.maxIncidents, "maxIncidents");
    this.maxTimeline = bounded(options.maxTimeline, 200, 10, CASE_LIMITS.maxTimeline, "maxTimeline");
    this.maxComments = bounded(options.maxComments, 50, 1, TRIAGE_LIMITS.maxComments, "maxComments");
    this.maxCommentChars = bounded(options.maxCommentChars, 2000, 1, TRIAGE_LIMITS.maxCommentChars, "maxCommentChars");
    this.maxEscalationsPerHour = bounded(options.maxEscalationsPerHour, 30, 0, 10_000, "maxEscalationsPerHour");
    this.maxQueue = bounded(options.maxQueue, 1000, 1, CASE_LIMITS.maxQueue, "maxQueue");
    this.checkMs = Math.max(1000, options.checkMs ?? 60_000);
    const sla: Partial<Record<CaseSeverity, CaseSlaTarget>> = {};
    for (const severity of CASE_SEVERITIES) {
      const target = options.sla?.[severity];
      if (target === undefined) continue;
      for (const [name, ms] of [
        ["acknowledge", target.acknowledgeMs],
        ["resolve", target.resolveMs],
      ] as const) {
        if (ms !== undefined && (!Number.isFinite(ms) || ms < 0 || ms > CASE_LIMITS.maxTargetSeconds * 1000)) throw new TriageError(`sla.${severity}.${name} must be from 0 to ${CASE_LIMITS.maxTargetSeconds} seconds`);
      }
      sla[severity] = { ...target };
    }
    this.sla = sla;
    const escalation = options.escalation;
    this.escalation = typeof escalation === "function" ? escalation : () => escalation ?? [];
    const rules = options.rules ?? [];
    if (rules.length > CASE_LIMITS.maxRules) throw new TriageError(`at most ${CASE_LIMITS.maxRules} assignment rules, got ${rules.length}`);
    const names = new Set<string>();
    for (const rule of rules) {
      if (typeof rule.name !== "string" || rule.name === "" || names.has(rule.name)) throw new TriageError(`every assignment rule needs a unique name, got "${String(rule.name)}"`);
      if (!isCaseSeverity(rule.severity)) throw new TriageError(`rule "${rule.name}": severity must be one of ${CASE_SEVERITIES.join(", ")}`);
      names.add(rule.name);
    }
    this.rules = rules.map((rule) => ({ ...rule }));
    this.isLeader = options.isLeader;
    this.dashboardUrl = options.dashboardUrl;
    this.onError = options.onError;
    this.onChange = options.onChange;
  }

  /** Reads the store once and starts the unref'd timer that checks targets and refreshes the gauges. */
  async start(): Promise<void> {
    await this.refresh().catch((error: unknown) => this.report(error));
    if (this.timer !== undefined) return;
    this.timer = setInterval(() => {
      this.check().catch((error: unknown) => this.report(error));
    }, this.checkMs);
    this.timer.unref();
  }

  /** Stops the timer and waits for the rules queue to settle. Does not close the store: the triage service owns it. */
  async close(): Promise<void> {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
    await this.idle();
  }

  private report(error: unknown): void {
    this.onError?.(error instanceof Error ? error : new Error(String(error)));
  }

  private now(): number {
    return this.clock.now();
  }

  private iso(): string {
    return new Date(this.now()).toISOString();
  }

  /** Tells the change hook, after the change is stored. Never throws. */
  private changed(record: CaseFile, change: CaseChange): void {
    if (change.fields.length === 0) return;
    try {
      this.onChange?.()?.(record, change);
    } catch (error) {
      this.report(error);
    }
  }

  private log(actor: string, action: string, target: string, detail?: Record<string, unknown>): void {
    try {
      this.oplog?.record({ actor, action, target, ...(detail !== undefined ? { detail } : {}) });
    } catch {
      /* the operator log never throws by contract; this is the second fence */
    }
  }

  private async load(id: string): Promise<CaseFile> {
    if (!isCaseId(id)) throw new TriageError('a case id is "c_" and 16 hex characters', 404);
    const record = await (this.store.getCase as (id: string) => CaseFile | undefined | Promise<CaseFile | undefined>)(id);
    if (record === undefined) throw new TriageError("no case with that id", 404);
    return record;
  }

  private async save(record: CaseFile): Promise<void> {
    await (this.store.putCase as (record: CaseFile) => void | Promise<void>)(record);
    if (record.key !== undefined) {
      if (this.isOpen(record)) this.keyIndex.set(record.key, record.id);
      else if (this.keyIndex.get(record.key) === record.id) this.keyIndex.delete(record.key);
    }
  }

  private async all(): Promise<CaseFile[]> {
    return (this.store.listCases as () => CaseFile[] | Promise<CaseFile[]>)();
  }

  private isOpen(record: CaseFile): boolean {
    return record.mergedInto === undefined && !CLOSED_CASE_STATUSES.has(record.status);
  }

  /** Appends a timeline event, rotating the oldest out past the cap. */
  private event(record: CaseFile, by: string, type: CaseEventType, detail?: string, at: string = this.iso()): void {
    const entry: CaseEvent = { at, by, type };
    if (detail !== undefined && detail !== "") entry.detail = detail.slice(0, 1024);
    record.timeline.push(entry);
    if (record.timeline.length > this.maxTimeline) {
      const over = record.timeline.length - this.maxTimeline;
      record.timeline.splice(0, over);
      record.timelineDropped += over;
    }
    record.updatedAt = at;
    record.updatedBy = by;
    if (at > record.lastActivity) record.lastActivity = at;
  }

  private newId(): string {
    return `c_${randomBytes(8).toString("hex")}`;
  }

  // ---- reading ---------------------------------------------------------------------

  async get(id: string): Promise<CaseFile> {
    return this.load(id);
  }

  /** Where a case's targets stand now. */
  slaState(record: CaseFile): CaseSlaState {
    return caseSlaState(record, this.sla, this.now());
  }

  /** Cases without their threads and timelines: open first, then by severity, then by last activity. */
  async list(query: CaseQuery = {}): Promise<CaseListing[]> {
    const limit = Math.min(Math.max(1, query.limit ?? 1000), CASE_LIMITS.maxCases);
    const now = this.now();
    return (await this.all())
      .filter((c) => query.merged === true || c.mergedInto === undefined)
      .filter((c) => query.status === undefined || c.status === query.status)
      .filter((c) => query.open !== true || this.isOpen(c))
      .filter((c) => query.severity === undefined || c.severity === query.severity)
      .filter((c) => query.owner === undefined || (query.owner === "" ? c.owner === undefined : c.owner === query.owner))
      .filter((c) => query.group === undefined || c.group === query.group)
      .filter((c) => query.tag === undefined || c.tags.includes(query.tag))
      .sort((a, b) => Number(this.isOpen(b)) - Number(this.isOpen(a)) || SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.lastActivity.localeCompare(a.lastActivity))
      .slice(0, limit)
      .map(({ comments, timeline, ...rest }) => ({ ...rest, commentCount: comments.length, incidentCount: rest.incidents.length, sla: caseSlaState(rest, this.sla, now) }));
  }

  /** Every recorded breach, most recent first. */
  async breaches(limit = 200): Promise<CaseBreachEntry[]> {
    const entries: CaseBreachEntry[] = [];
    for (const c of await this.all()) for (const breach of c.breaches) entries.push({ ...breach, caseId: c.id, title: c.title, status: c.status });
    return entries.sort((a, b) => b.at.localeCompare(a.at)).slice(0, Math.max(1, Math.min(limit, 1000)));
  }

  // ---- checking what a request asked for ---------------------------------------------

  static parseInput(body: unknown): CaseInput {
    if (typeof body !== "object" || body === null || Array.isArray(body)) throw new TriageError("expected a JSON object: { title, severity?, owner?, group?, tags? }");
    const v = body as Record<string, unknown>;
    const title = cleanName(v["title"], "title", CASE_LIMITS.maxTitleChars);
    if (title === undefined) throw new TriageError("title is required: say in a line what the case is about");
    const input: CaseInput = { title };
    if (v["severity"] !== undefined) {
      if (!isCaseSeverity(v["severity"])) throw new TriageError(`severity must be one of ${CASE_SEVERITIES.join(", ")}`);
      input.severity = v["severity"];
    }
    const owner = cleanName(v["owner"], "owner");
    if (owner !== undefined) input.owner = owner;
    const group = cleanName(v["group"], "group");
    if (group !== undefined) input.group = group;
    if (v["tags"] !== undefined) input.tags = cleanTags(v["tags"]);
    return input;
  }

  static parsePatch(body: unknown): CasePatch {
    if (typeof body !== "object" || body === null || Array.isArray(body)) throw new TriageError("expected a JSON object with title, severity, status, owner, group and/or tags");
    const v = body as Record<string, unknown>;
    const patch: CasePatch = {};
    if (v["title"] !== undefined) {
      const title = cleanName(v["title"], "title", CASE_LIMITS.maxTitleChars);
      if (title === undefined) throw new TriageError("a title cannot be empty");
      patch.title = title;
    }
    if (v["severity"] !== undefined) {
      if (!isCaseSeverity(v["severity"])) throw new TriageError(`severity must be one of ${CASE_SEVERITIES.join(", ")}`);
      patch.severity = v["severity"];
    }
    if (v["status"] !== undefined) {
      if (!isTriageStatus(v["status"])) throw new TriageError('status must be one of "new", "acknowledged", "false_positive", "resolved"');
      patch.status = v["status"];
    }
    if (v["owner"] !== undefined) patch.owner = v["owner"] === null ? null : (cleanName(v["owner"], "owner") ?? null);
    if (v["group"] !== undefined) patch.group = v["group"] === null ? null : (cleanName(v["group"], "group") ?? null);
    if (v["tags"] !== undefined) patch.tags = cleanTags(v["tags"]);
    if (Object.keys(patch).length === 0) throw new TriageError("nothing to change: give title, severity, status, owner, group or tags");
    return patch;
  }

  /** Implicit case ids, checked: `ip:<address>` or `actor:<fingerprint>`. */
  static parseImplicit(value: unknown): string[] {
    if (value === undefined) return [];
    if (!Array.isArray(value) || value.some((id) => typeof id !== "string")) throw new TriageError('cases must be an array of implicit case ids, "ip:<address>" or "actor:<fingerprint>"');
    if (value.length > CASE_LIMITS.maxImplicit) throw new TriageError(`at most ${CASE_LIMITS.maxImplicit} implicit cases at once`);
    return [...new Set(value as string[])].map((id) => {
      if (caseSubject(id) === undefined) throw new TriageError(`"${id.slice(0, 64)}" is not an implicit case id: "ip:<address>" or "actor:<fingerprint>"`);
      return id;
    });
  }

  // ---- writing -------------------------------------------------------------------------

  /** Opens a case, with members when given. */
  async create(input: CaseInput, by: string, members: CaseMembers = {}, extra: Partial<Pick<CaseFile, "rule" | "key">> = {}): Promise<CaseFile> {
    return this.createCase(input, by, members, extra, true);
  }

  private async createCase(input: CaseInput, by: string, members: CaseMembers, extra: Partial<Pick<CaseFile, "rule" | "key">>, steal: boolean): Promise<CaseFile> {
    const at = this.iso();
    const record: CaseFile = {
      id: this.newId(),
      title: input.title,
      severity: input.severity ?? "medium",
      status: "new",
      tags: input.tags ?? [],
      incidents: [],
      cases: [],
      links: [],
      createdAt: at,
      createdBy: by,
      updatedAt: at,
      updatedBy: by,
      firstActivity: at,
      lastActivity: at,
      breaches: [],
      comments: [],
      timeline: [],
      timelineDropped: 0,
    };
    if (input.owner !== undefined) record.owner = input.owner;
    if (input.group !== undefined) record.group = input.group;
    if (extra.rule !== undefined) record.rule = extra.rule;
    if (extra.key !== undefined) record.key = extra.key;
    this.event(record, by, "created", `${record.severity}${extra.rule !== undefined ? `, by rule ${extra.rule}` : ""}`, at);
    if ((members.incidents?.length ?? 0) > 0 || (members.cases?.length ?? 0) > 0) {
      await this.claim(record, members, by, new Set(), steal);
    }
    await this.save(record);
    this.log(by, "case.create", record.id, { title: record.title, severity: record.severity, incidents: record.incidents.length, cases: record.cases.length, ...(extra.rule !== undefined ? { rule: extra.rule } : {}) });
    if (this.isOpen(record)) this.open[record.severity] += 1;
    this.changed(record, { by, fields: ["created"] });
    return record;
  }

  /** Changes fields. Answers the case as stored. */
  async update(id: string, patch: CasePatch, by: string): Promise<CaseFile> {
    const record = await this.load(id);
    if (record.mergedInto !== undefined) throw new TriageError(`this case was merged into ${record.mergedInto}; change that one`, 409);
    const before = { title: record.title, severity: record.severity, status: record.status, owner: record.owner, group: record.group, tags: record.tags };
    this.applyPatch(record, patch, by);
    await this.save(record);
    this.log(by, "case.update", id, { before, after: { title: record.title, severity: record.severity, status: record.status, owner: record.owner, group: record.group, tags: record.tags } });
    await this.recount();
    this.changed(record, { by, fields: changedFields(before, record) });
    return record;
  }

  private applyPatch(record: CaseFile, patch: CasePatch, by: string): void {
    const at = this.iso();
    if (patch.title !== undefined && patch.title !== record.title) {
      record.title = patch.title;
      this.event(record, by, "title", patch.title, at);
    }
    if (patch.severity !== undefined && patch.severity !== record.severity) {
      this.event(record, by, "severity", `${record.severity} → ${patch.severity}`, at);
      record.severity = patch.severity;
    }
    if (patch.status !== undefined && patch.status !== record.status) {
      this.event(record, by, "status", `${record.status} → ${patch.status}`, at);
      record.status = patch.status;
      if (patch.status !== "new" && record.acknowledgedAt === undefined) record.acknowledgedAt = at;
      if (CLOSED_CASE_STATUSES.has(patch.status)) record.resolvedAt = at;
    }
    if (patch.owner !== undefined && (patch.owner ?? undefined) !== record.owner) {
      if (patch.owner === null) Reflect.deleteProperty(record, "owner");
      else record.owner = patch.owner;
      this.event(record, by, "assigned", `owner ${record.owner ?? "(none)"}`, at);
    }
    if (patch.group !== undefined && (patch.group ?? undefined) !== record.group) {
      if (patch.group === null) Reflect.deleteProperty(record, "group");
      else record.group = patch.group;
      this.event(record, by, "assigned", `group ${record.group ?? "(none)"}`, at);
    }
    if (patch.tags !== undefined && patch.tags.join("\u0000") !== record.tags.join("\u0000")) {
      record.tags = patch.tags;
      this.event(record, by, "tags", patch.tags.join(", ") || "(none)", at);
    }
  }

  /** The same change on many cases. One operator-log entry for the batch. */
  async bulk(ids: readonly string[], patch: CasePatch, by: string): Promise<{ updated: number; missing: number }> {
    if (ids.length === 0) throw new TriageError("no cases given");
    if (ids.length > CASE_LIMITS.maxBulk) throw new TriageError(`at most ${CASE_LIMITS.maxBulk} cases in one change, got ${ids.length}`);
    let updated = 0;
    let missing = 0;
    for (const id of new Set(ids)) {
      let record: CaseFile;
      try {
        record = await this.load(id);
      } catch (error) {
        if (error instanceof TriageError && error.status === 404) {
          missing += 1;
          continue;
        }
        throw error;
      }
      if (record.mergedInto !== undefined) {
        missing += 1;
        continue;
      }
      const before = { title: record.title, severity: record.severity, status: record.status, owner: record.owner };
      this.applyPatch(record, patch, by);
      await this.save(record);
      updated += 1;
      this.changed(record, { by, fields: changedFields(before, record) });
    }
    if (updated === 0) throw new TriageError("none of those cases exist", 404);
    this.log(by, "case.bulk", `${updated} cases`, { patch, cases: [...ids].slice(0, 50) });
    await this.recount();
    return { updated, missing };
  }

  /** Adds a comment. Refused past the caps rather than trimmed. */
  async comment(id: string, text: unknown, by: string): Promise<CaseFile> {
    if (typeof text !== "string") throw new TriageError("expected { text } with the comment as a string");
    const cleaned = cleanText(text).trim();
    if (cleaned === "") throw new TriageError("a comment cannot be empty");
    if (cleaned.length > this.maxCommentChars) throw new TriageError(`a comment is at most ${this.maxCommentChars} characters, this one is ${cleaned.length}`);
    const record = await this.load(id);
    if (record.comments.length >= this.maxComments) throw new TriageError(`this case already has ${this.maxComments} comments, the most one may hold; continue in your ticketing system`, 409);
    const comment: TriageComment = { id: randomUUID(), author: by, at: this.iso(), text: cleaned };
    record.comments.push(comment);
    this.event(record, by, "comment", `${cleaned.length} characters`, comment.at);
    await this.save(record);
    this.log(by, "case.comment", id, { comment: comment.id, chars: cleaned.length });
    this.changed(record, { by, fields: ["comment"], comment });
    return record;
  }

  /**
   * Puts incidents and implicit cases into a case, taking them out of whichever other open case
   * held them, and folds whole explicit cases into it. A folded case is closed, marked
   * `mergedInto`, and kept for its history; its links move over.
   */
  async merge(id: string, members: CaseMembers, by: string): Promise<CaseFile> {
    const record = await this.load(id);
    if (record.mergedInto !== undefined) throw new TriageError(`this case was merged into ${record.mergedInto}; merge into that one`, 409);
    const files = [...new Set(members.caseFiles ?? [])];
    if (files.includes(id)) throw new TriageError("a case cannot be merged into itself");
    if ((members.incidents?.length ?? 0) === 0 && (members.cases?.length ?? 0) === 0 && files.length === 0) throw new TriageError("nothing to merge: give incidents, cases or caseFiles");
    const folded: CaseFile[] = [];
    let incidents: CaseIncidentRef[] = [...(members.incidents ?? [])];
    let implicit: string[] = [...(members.cases ?? [])];
    for (const other of files) {
      const source = await this.load(other);
      if (source.mergedInto !== undefined) throw new TriageError(`${other} was already merged into ${source.mergedInto}`, 409);
      if (source.tenant !== undefined && record.tenant !== undefined && source.tenant !== record.tenant) throw new TriageError(`${other} belongs to another tenant; cases of different tenants are not merged`, 409);
      folded.push(source);
      incidents = [...incidents, ...source.incidents.map((incident) => ({ id: incident, tenant: source.tenant }))];
      implicit = [...implicit, ...source.cases];
    }
    await this.claim(record, { incidents, cases: implicit }, by, new Set(files));
    const at = this.iso();
    for (const source of folded) {
      if (source.firstActivity < record.firstActivity) record.firstActivity = source.firstActivity;
      for (const link of source.links) if (link !== record.id && !record.links.includes(link) && record.links.length < CASE_LIMITS.maxLinks) record.links.push(link);
      if (record.tenant === undefined && source.tenant !== undefined) record.tenant = source.tenant;
      this.event(record, by, "merged", `${source.id} (${source.incidents.length} incidents, ${source.cases.length} implicit cases)`, at);
      source.mergedInto = record.id;
      source.incidents = [];
      source.cases = [];
      if (!CLOSED_CASE_STATUSES.has(source.status)) {
        source.status = "resolved";
        source.resolvedAt = at;
      }
      this.event(source, by, "merged_into", record.id, at);
      await this.save(source);
      this.changed(source, { by, fields: ["status"] });
    }
    await this.save(record);
    this.log(by, "case.merge", id, { incidents: members.incidents?.length ?? 0, cases: members.cases?.length ?? 0, caseFiles: files });
    await this.recount();
    return record;
  }

  /**
   * Adds members to `record` in memory: checks caps and tenants, takes each member out of any
   * other open case that holds it (saving those), and writes the timeline. The caller saves `record`.
   */
  private async claim(record: CaseFile, members: CaseMembers, by: string, skip: ReadonlySet<string> = new Set(), steal = true): Promise<void> {
    const incidents = [...new Map((members.incidents ?? []).map((ref) => [ref.id, ref])).values()].filter((ref) => !record.incidents.includes(ref.id));
    const implicit = [...new Set(members.cases ?? [])].filter((caseId) => !record.cases.includes(caseId));
    if (record.incidents.length + incidents.length > this.maxIncidents) throw new TriageError(`a case holds at most ${this.maxIncidents} incidents; this would make ${record.incidents.length + incidents.length}`, 409);
    if (record.cases.length + implicit.length > CASE_LIMITS.maxImplicit) throw new TriageError(`a case holds at most ${CASE_LIMITS.maxImplicit} implicit cases`, 409);
    // One tenant per case: the case's own, or the first incident's.
    let tenant = record.tenant;
    for (const ref of incidents) {
      if (ref.tenant === undefined) continue;
      if (tenant === undefined) tenant = ref.tenant;
      else if (ref.tenant !== tenant) throw new TriageError(`incident ${ref.id} belongs to another tenant than this case; cases do not mix tenants`, 409);
    }
    if (tenant !== undefined) record.tenant = tenant;
    // Whatever another open case held moves here. Read once, because a merge of many members
    // must not read the whole store per member.
    const wanted = new Set(incidents.map((ref) => ref.id));
    const wantedImplicit = new Set(implicit);
    // `steal` is off for an incident an assignment rule just saw recorded: it cannot be in
    // another case yet, and reading every case per recorded incident is the cost to avoid.
    if (steal && (wanted.size > 0 || wantedImplicit.size > 0)) {
      for (const other of await this.all()) {
        if (other.id === record.id || skip.has(other.id) || other.mergedInto !== undefined) continue;
        const takenIncidents = other.incidents.filter((incident) => wanted.has(incident));
        const takenCases = other.cases.filter((caseId) => wantedImplicit.has(caseId));
        if (takenIncidents.length === 0 && takenCases.length === 0) continue;
        other.incidents = other.incidents.filter((incident) => !wanted.has(incident));
        other.cases = other.cases.filter((caseId) => !wantedImplicit.has(caseId));
        this.event(other, by, "removed", `${describeMembers(takenIncidents, takenCases)} moved to ${record.id}`);
        await this.save(other);
      }
    }
    const at = this.iso();
    for (const ref of incidents) {
      record.incidents.push(ref.id);
      if (ref.at !== undefined && Number.isFinite(Date.parse(ref.at))) {
        const when = new Date(Date.parse(ref.at)).toISOString();
        if (when < record.firstActivity) record.firstActivity = when;
        if (when > record.lastActivity) record.lastActivity = when;
      }
    }
    record.cases.push(...implicit);
    if (incidents.length > 0 || implicit.length > 0) this.event(record, by, "added", describeMembers(incidents.map((ref) => ref.id), implicit), at);
  }

  /**
   * Takes incidents and implicit cases out of a case. With `into`, they become a new case
   * (inheriting severity, owner, group, tags and tenant), linked both ways to this one.
   */
  async split(id: string, members: Pick<CaseMembers, "incidents" | "cases">, by: string, into?: CaseInput): Promise<{ case: CaseFile; created?: CaseFile }> {
    const record = await this.load(id);
    if (record.mergedInto !== undefined) throw new TriageError(`this case was merged into ${record.mergedInto}`, 409);
    const incidents = [...new Set((members.incidents ?? []).map((ref) => ref.id))].filter((incident) => record.incidents.includes(incident));
    const implicit = [...new Set(members.cases ?? [])].filter((caseId) => record.cases.includes(caseId));
    if (incidents.length === 0 && implicit.length === 0) throw new TriageError("none of those are in this case", 404);
    record.incidents = record.incidents.filter((incident) => !incidents.includes(incident));
    record.cases = record.cases.filter((caseId) => !implicit.includes(caseId));
    let created: CaseFile | undefined;
    if (into !== undefined) {
      const at = this.iso();
      created = {
        id: this.newId(),
        title: into.title,
        severity: into.severity ?? record.severity,
        status: "new",
        tags: into.tags ?? [...record.tags],
        incidents,
        cases: implicit,
        links: [record.id],
        createdAt: at,
        createdBy: by,
        updatedAt: at,
        updatedBy: by,
        firstActivity: at,
        lastActivity: at,
        breaches: [],
        comments: [],
        timeline: [],
        timelineDropped: 0,
      };
      const owner = into.owner ?? record.owner;
      if (owner !== undefined) created.owner = owner;
      const group = into.group ?? record.group;
      if (group !== undefined) created.group = group;
      if (record.tenant !== undefined) created.tenant = record.tenant;
      this.event(created, by, "created", `${created.severity}, split from ${record.id}`, at);
      this.event(created, by, "added", describeMembers(incidents, implicit), at);
      await this.save(created);
      if (!record.links.includes(created.id) && record.links.length < CASE_LIMITS.maxLinks) record.links.push(created.id);
      this.event(record, by, "split", `${describeMembers(incidents, implicit)} into ${created.id}`, at);
      if (this.isOpen(created)) this.open[created.severity] += 1;
    } else {
      this.event(record, by, "removed", describeMembers(incidents, implicit));
    }
    await this.save(record);
    this.log(by, "case.split", id, { incidents: incidents.length, cases: implicit.length, ...(created !== undefined ? { into: created.id } : {}) });
    return created !== undefined ? { case: record, created } : { case: record };
  }

  /** Links two cases, both ways; `remove` unlinks. */
  async link(id: string, other: string, by: string, remove = false): Promise<CaseFile> {
    if (id === other) throw new TriageError("a case cannot be linked to itself");
    const record = await this.load(id);
    const peer = await this.load(other);
    if (!remove) {
      if (record.links.includes(other)) return record;
      if (record.links.length >= CASE_LIMITS.maxLinks || peer.links.length >= CASE_LIMITS.maxLinks) throw new TriageError(`a case links to at most ${CASE_LIMITS.maxLinks} others`, 409);
      record.links.push(other);
      if (!peer.links.includes(id)) peer.links.push(id);
      this.event(record, by, "linked", other);
      this.event(peer, by, "linked", id);
    } else {
      if (!record.links.includes(other)) throw new TriageError("those cases are not linked", 404);
      record.links = record.links.filter((link) => link !== other);
      peer.links = peer.links.filter((link) => link !== id);
      this.event(record, by, "unlinked", other);
      this.event(peer, by, "unlinked", id);
    }
    await this.save(peer);
    await this.save(record);
    this.log(by, remove ? "case.unlink" : "case.link", id, { other });
    return record;
  }

  // ---- linked tickets ---------------------------------------------------------------------

  /** Links a ticket, replacing any of the same system. A timeline line and an operator-log entry. */
  async linkTicket(id: string, ticket: Omit<CaseTicket, "linkedAt" | "linkedBy" | "seen" | "pushed"> & Partial<Pick<CaseTicket, "seen" | "pushed">>, by: string, opened = false): Promise<CaseFile> {
    const record = await this.load(id);
    if (record.mergedInto !== undefined) throw new TriageError(`this case was merged into ${record.mergedInto}; link the ticket to that one`, 409);
    const at = this.iso();
    const linked: CaseTicket = { ...ticket, linkedAt: at, linkedBy: by, seen: [...(ticket.seen ?? [])].slice(-MAX_TICKET_MEMORY), pushed: [...(ticket.pushed ?? [])].slice(-MAX_TICKET_MEMORY) };
    // A comment already on the case when the ticket is linked is copied once, by the sync, not here.
    record.tickets = [...(record.tickets ?? []).filter((t) => t.system !== ticket.system), linked];
    this.event(record, by, "ticket", `${opened ? "opened" : "linked"} ${ticket.system} ${ticket.key}`, at);
    await this.save(record);
    this.log(by, "case.ticket-link", id, { system: ticket.system, ticket: ticket.key, opened });
    return record;
  }

  /** Unlinks a system's ticket. The ticket itself is left alone. */
  async unlinkTicket(id: string, system: TicketSystem, by: string): Promise<CaseFile> {
    const record = await this.load(id);
    const ticket = record.tickets?.find((t) => t.system === system);
    if (ticket === undefined) throw new TriageError(`this case has no ${system} ticket`, 404);
    const rest = (record.tickets ?? []).filter((t) => t.system !== system);
    if (rest.length > 0) record.tickets = rest;
    else Reflect.deleteProperty(record, "tickets");
    this.event(record, by, "ticket", `unlinked ${system} ${ticket.key}`);
    await this.save(record);
    this.log(by, "case.ticket-unlink", id, { system, ticket: ticket.key });
    return record;
  }

  /**
   * Updates a linked ticket's bookkeeping (what was seen, pushed, when) without a timeline line:
   * these are the sync's notes, not a change anybody made to the case.
   */
  async touchTicket(id: string, system: TicketSystem, update: (ticket: CaseTicket) => void): Promise<void> {
    const record = await this.load(id);
    const ticket = record.tickets?.find((t) => t.system === system);
    if (ticket === undefined) return;
    update(ticket);
    ticket.seen = ticket.seen.slice(-MAX_TICKET_MEMORY);
    ticket.pushed = ticket.pushed.slice(-MAX_TICKET_MEMORY);
    await this.save(record);
  }

  /**
   * Applies a change read from a linked ticket, by the conflict rule: **last writer wins**,
   * comparing the ticket's update time with the time of the newest change to the same field made
   * on this side (the field's latest timeline line). A ticket change newer than ours is applied;
   * an older one loses, is recorded as a `conflict` line, and is answered in `conflicts` so the
   * caller pushes our value back. A field that differs while the ticket's update time is not newer
   * than the last one read is a push of ours still on its way, and is neither applied nor a conflict.
   *
   * Comments never conflict: each one not seen before is appended. Every applied change is a
   * timeline line under `<system>:<actor>` and one `cases.sync` operator-log entry. `onChange`
   * is not told, so nothing read from a ticket is written back to it.
   */
  async applyRemote(id: string, remote: RemoteCaseChange): Promise<RemoteApplyResult> {
    const record = await this.load(id);
    const ticket = record.tickets?.find((t) => t.system === remote.system && t.id === remote.ticket);
    if (ticket === undefined) throw new TriageError(`this case is not linked to that ${remote.system} ticket`, 404);
    const result: RemoteApplyResult = { applied: [], conflicts: [], comments: 0, commentsRefused: 0, case: record };
    if (record.mergedInto !== undefined) return result;
    const remoteAt = Date.parse(remote.updatedAt);
    const known = ticket.remoteUpdatedAt !== undefined ? Date.parse(ticket.remoteUpdatedAt) : Number.NEGATIVE_INFINITY;
    const fresh = Number.isFinite(remoteAt) && remoteAt > known;
    const by = `${remote.system}:${cleanName(remote.actor, "actor") ?? "unknown"}`.slice(0, TRIAGE_LIMITS.maxFieldChars);
    const at = this.iso();
    const lastLocal = (match: (event: CaseEvent) => boolean): number => {
      for (let i = record.timeline.length - 1; i >= 0; i--) {
        const event = record.timeline[i] as CaseEvent;
        if (event.by.startsWith(`${remote.system}:`)) continue;
        if (match(event)) return Date.parse(event.at);
      }
      return Number.NEGATIVE_INFINITY;
    };
    const decide = (field: "status" | "owner", differs: boolean, match: (event: CaseEvent) => boolean, describe: string): boolean => {
      if (!differs || !fresh) return false;
      const local = lastLocal(match);
      if (local > remoteAt) {
        result.conflicts.push(field);
        this.event(record, "system", "conflict", `${field}: kept ${describe} (changed here ${new Date(local).toISOString()}, after the ${remote.system} change at ${new Date(remoteAt).toISOString()})`, at);
        return false;
      }
      return true;
    };
    if (remote.status !== undefined && decide("status", remote.status !== record.status, (e) => e.type === "status", record.status)) {
      this.applyPatch(record, { status: remote.status }, by);
      result.applied.push("status");
    }
    if (remote.owner !== undefined && decide("owner", (remote.owner ?? undefined) !== record.owner, (e) => e.type === "assigned" && (e.detail ?? "").startsWith("owner "), record.owner ?? "(none)")) {
      this.applyPatch(record, { owner: remote.owner }, by);
      result.applied.push("owner");
    }
    for (const comment of remote.comments ?? []) {
      if (ticket.seen.includes(comment.remoteId)) continue;
      ticket.seen.push(comment.remoteId);
      const text = cleanText(comment.text).trim().slice(0, this.maxCommentChars);
      if (text === "") continue;
      if (record.comments.length >= this.maxComments) {
        result.commentsRefused += 1;
        continue;
      }
      const author = `${remote.system}:${cleanName(comment.author, "author") ?? "unknown"}`.slice(0, TRIAGE_LIMITS.maxFieldChars);
      const entry: TriageComment = { id: randomUUID(), author, at: Number.isFinite(Date.parse(comment.at)) ? new Date(Date.parse(comment.at)).toISOString() : at, text };
      record.comments.push(entry);
      // Remembered as pushed, so the sync never copies it back to where it came from.
      ticket.pushed.push(entry.id);
      this.event(record, author, "comment", `${text.length} characters, from ${remote.system} ${ticket.key}`, at);
      result.comments += 1;
    }
    if (fresh) ticket.remoteUpdatedAt = new Date(remoteAt).toISOString();
    ticket.syncedAt = at;
    ticket.seen = ticket.seen.slice(-MAX_TICKET_MEMORY);
    ticket.pushed = ticket.pushed.slice(-MAX_TICKET_MEMORY);
    await this.save(record);
    if (result.applied.length > 0 || result.conflicts.length > 0 || result.comments > 0) {
      this.log(by, "cases.sync", id, { system: remote.system, ticket: ticket.key, remoteUpdatedAt: remote.updatedAt, applied: result.applied, conflicts: result.conflicts, comments: result.comments, ...(result.applied.length > 0 ? { status: record.status, owner: record.owner ?? null } : {}) });
    }
    if (result.applied.length > 0) await this.recount();
    return result;
  }

  // ---- response-time targets ------------------------------------------------------------

  /**
   * Notices targets that ran out, records each breach on its case, counts it, and escalates it
   * once. Run on the timer; public for a test or a CLI. Skipped (gauges only) where `isLeader`
   * answers false.
   */
  async check(): Promise<{ breaches: number; escalated: number }> {
    const cases = await this.all();
    this.rebuild(cases);
    let leader = true;
    try {
      leader = this.isLeader === undefined || this.isLeader();
    } catch (error) {
      this.report(error);
      leader = false;
    }
    if (!leader || Object.keys(this.sla).length === 0) return { breaches: 0, escalated: 0 };
    const now = this.now();
    let breaches = 0;
    let escalated = 0;
    for (const record of cases) {
      if (!this.isOpen(record)) continue;
      const state = caseSlaState(record, this.sla, now);
      const due: Array<[CaseBreachKind, string]> = [];
      if (state.acknowledgeDue !== undefined && record.status === "new" && record.acknowledgedAt === undefined && Date.parse(state.acknowledgeDue) <= now) due.push(["acknowledge", state.acknowledgeDue]);
      if (state.resolveDue !== undefined && Date.parse(state.resolveDue) <= now) due.push(["resolve", state.resolveDue]);
      const fresh = due.filter(([kind]) => !record.breaches.some((breach) => breach.kind === kind));
      if (fresh.length === 0) continue;
      // Re-read just before writing: an analyst may have acknowledged it since the list was taken.
      const current = await this.load(record.id).catch(() => undefined);
      if (current === undefined || !this.isOpen(current)) continue;
      const notices: CaseBreachNotice[] = [];
      for (const [kind, dueAt] of fresh) {
        if (current.breaches.some((breach) => breach.kind === kind)) continue;
        if (kind === "acknowledge" && (current.status !== "new" || current.acknowledgedAt !== undefined)) continue;
        const at = new Date(now).toISOString();
        const targets = this.spendEscalation(now) ? this.escalation() : [];
        const breach: CaseBreach = { kind, severity: current.severity, dueAt, at, escalated: targets.map((target) => target.id) };
        current.breaches.push(breach);
        this.event(current, "system", "breach", `${kind} target for ${current.severity} passed (due ${dueAt})`, at);
        if (targets.length > 0) this.event(current, "system", "escalated", targets.map((target) => target.id).join(", "), at);
        notices.push(this.notice(current, breach));
        const label = `${current.severity}\u0000${kind}`;
        this.breachCounts.set(label, (this.breachCounts.get(label) ?? 0) + 1);
        breaches += 1;
      }
      if (notices.length === 0) continue;
      // Written before anybody is told: at most once, never twice. A crash between the two loses
      // the escalation and keeps the breach, which the dashboard still shows.
      await this.save(current);
      for (const notice of notices) {
        this.log("system", "case.sla-breach", current.id, { kind: notice.kind, severity: notice.severity, dueAt: notice.dueAt, escalated: current.breaches.find((breach) => breach.kind === notice.kind)?.escalated ?? [] });
        const targets = current.breaches.find((breach) => breach.kind === notice.kind)?.escalated ?? [];
        if (targets.length > 0) {
          escalated += 1;
          this.escalate(notice, targets);
        }
      }
    }
    return { breaches, escalated };
  }

  private spendEscalation(now: number): boolean {
    if (this.escalation().length === 0) return false;
    if (this.maxEscalationsPerHour === 0) {
      this.escalationsSuppressed += 1;
      return false;
    }
    this.escalationTimes = this.escalationTimes.filter((at) => now - at < HOUR_MS);
    if (this.escalationTimes.length >= this.maxEscalationsPerHour) {
      this.escalationsSuppressed += 1;
      return false;
    }
    this.escalationTimes.push(now);
    return true;
  }

  private notice(record: CaseFile, breach: CaseBreach): CaseBreachNotice {
    const notice: CaseBreachNotice = {
      caseId: record.id,
      title: record.title,
      severity: breach.severity,
      kind: breach.kind,
      dueAt: breach.dueAt,
      at: breach.at,
      status: record.status,
      owner: record.owner,
      group: record.group,
      tags: [...record.tags],
      tenant: record.tenant,
      incidents: record.incidents.length,
    };
    if (this.dashboardUrl !== undefined && this.dashboardUrl !== "") notice.link = `${this.dashboardUrl.replace(/\/+$/, "")}/#cases?id=${encodeURIComponent(record.id)}`;
    return notice;
  }

  /** Fire and forget: each target's failure is reported and counted, never retried here. */
  private escalate(notice: CaseBreachNotice, ids: readonly string[]): void {
    for (const target of this.escalation()) {
      if (!ids.includes(target.id)) continue;
      const counts = this.escalationCounts.get(target.id) ?? { sent: 0, failed: 0 };
      this.escalationCounts.set(target.id, counts);
      try {
        Promise.resolve(target.escalate(notice)).then(
          () => void (counts.sent += 1),
          (error: unknown) => {
            counts.failed += 1;
            this.report(new Error(`case escalation to ${target.id} failed: ${error instanceof Error ? error.message : String(error)}`));
          },
        );
      } catch (error) {
        counts.failed += 1;
        this.report(new Error(`case escalation to ${target.id} failed: ${error instanceof Error ? error.message : String(error)}`));
      }
    }
  }

  // ---- assignment rules ------------------------------------------------------------------

  /**
   * Queues a recorded incident for the assignment rules. Synchronous, O(1), never throws: called
   * from the recording path, so the worst a failure here can do is skip a rule, never slow or
   * break a request. Suppressed incidents are skipped: the analysts said not to be told.
   */
  observe(hit: HoneypotHit): void {
    if (this.rules.length === 0) return;
    try {
      if (hit.suppressed !== undefined) return;
      if (this.queue.length >= this.maxQueue) {
        this.queueDropped += 1;
        return;
      }
      this.queue.push({
        id: hit.id,
        at: hit.timestamp,
        ip: hit.ip,
        fingerprint: hit.fingerprint,
        detectors: hit.detections.map((detection) => detection.detector),
        totalScore: hit.totalScore,
        site: hit.sensor?.site,
        tags: hit.sensor?.tags ?? [],
        tenant: hit.sensor?.tenant,
      });
      if (this.draining === undefined) {
        // On a later turn, never inside the caller's.
        this.draining = new Promise<void>((resolve) => setImmediate(resolve)).then(() => this.drain());
      }
    } catch (error) {
      this.report(error);
    }
  }

  /** Resolves once the rules queue is empty. For tests and shutdown. */
  async idle(): Promise<void> {
    while (this.draining !== undefined) await this.draining;
  }

  /** One at a time, in order: two incidents for one key must not open two cases. */
  private async drain(): Promise<void> {
    try {
      while (this.queue.length > 0) {
        const item = this.queue.shift() as Observed;
        try {
          await this.applyRules(item);
        } catch (error) {
          this.report(error);
        }
      }
    } finally {
      this.draining = undefined;
    }
  }

  /** The first rule an incident matches, or undefined. Public for a test and for `hackerpot check`. */
  matchRule(hit: Pick<Observed, "detectors" | "site" | "tags" | "tenant" | "totalScore">): CaseRule | undefined {
    return this.rules.find((rule) => {
      if (rule.detector !== undefined && rule.detector.length > 0 && !hit.detectors.some((detector) => rule.detector?.includes(detector))) return false;
      if (rule.site !== undefined && rule.site.length > 0 && (hit.site === undefined || !rule.site.includes(hit.site))) return false;
      if (rule.sensorTag !== undefined && rule.sensorTag.length > 0 && !hit.tags.some((tag) => rule.sensorTag?.includes(tag))) return false;
      if (rule.tenant !== undefined && rule.tenant.length > 0 && (hit.tenant === undefined || !rule.tenant.includes(hit.tenant))) return false;
      if (rule.minScore !== undefined && hit.totalScore < rule.minScore) return false;
      return true;
    });
  }

  private async applyRules(item: Observed): Promise<void> {
    const rule = this.matchRule(item);
    if (rule === undefined) return;
    this.ruleCounts.set(rule.name, (this.ruleCounts.get(rule.name) ?? 0) + 1);
    const groupBy = rule.groupBy ?? "source";
    const value = groupBy === "rule" ? "" : groupBy === "actor" ? (item.fingerprint ?? item.ip) : item.ip;
    const key = `rule:${rule.name}:${item.tenant ?? ""}:${value}`.slice(0, 512);
    const by = `rule:${rule.name}`;
    const ref: CaseIncidentRef = { id: item.id, tenant: item.tenant, at: item.at };
    const existingId = this.keyIndex.get(key);
    if (existingId !== undefined) {
      const existing = await (this.store.getCase as (id: string) => CaseFile | undefined | Promise<CaseFile | undefined>)(existingId);
      if (existing !== undefined && this.isOpen(existing)) {
        if (existing.incidents.includes(item.id)) return;
        // A full case takes no more from its rule; the incident stays in triage on its own.
        if (existing.incidents.length >= this.maxIncidents) return;
        await this.claim(existing, { incidents: [ref] }, by, new Set(), false);
        await this.save(existing);
        return;
      }
      this.keyIndex.delete(key);
    }
    const input: CaseInput = { title: (rule.title ?? (value === "" ? rule.name : `${rule.name}: ${value}`)).slice(0, CASE_LIMITS.maxTitleChars), severity: rule.severity };
    if (rule.owner !== undefined) input.owner = rule.owner;
    if (rule.group !== undefined) input.group = rule.group;
    if (rule.tags !== undefined) input.tags = [...rule.tags];
    await this.createCase(input, by, { incidents: [ref] }, { rule: rule.name, key }, false);
  }

  // ---- gauges ------------------------------------------------------------------------

  /** Re-reads the store for the open gauge and the rule index. */
  async refresh(): Promise<void> {
    this.rebuild(await this.all());
  }

  private async recount(): Promise<void> {
    try {
      this.rebuild(await this.all());
    } catch (error) {
      this.report(error);
    }
  }

  private rebuild(cases: readonly CaseFile[]): void {
    const open: Record<CaseSeverity, number> = { low: 0, medium: 0, high: 0, critical: 0 };
    const index = new Map<string, string>();
    for (const record of cases) {
      if (!this.isOpen(record)) continue;
      open[record.severity] += 1;
      if (record.key !== undefined) index.set(record.key, record.id);
    }
    this.open = open;
    this.keyIndex = index;
  }

  // ---- data governance -----------------------------------------------------------------

  /** Cases naming one address, as an implicit member or in their title, for an access request. */
  async exportSubject(addresses: readonly string[]): Promise<CaseFile[]> {
    return (await this.all()).filter((record) => addresses.some((address) => record.cases.includes(`ip:${address}`) || record.title.includes(address)));
  }

  /**
   * Takes one address out of every case, for an erasure request: the `ip:<address>` member, the
   * address in a title (a rule-made case is titled after its source) and timeline lines naming it.
   * The case itself stays: it is the analysts' work, and its other members are other people.
   */
  async eraseSubject(addresses: readonly string[]): Promise<SubjectErasure> {
    let removed = 0;
    const errors: string[] = [];
    try {
      for (const record of await this.all()) {
        let touched = false;
        for (const address of addresses) {
          if (address === "") continue;
          const member = `ip:${address}`;
          if (record.cases.includes(member)) {
            record.cases = record.cases.filter((caseId) => caseId !== member);
            touched = true;
          }
          if (record.title.includes(address)) {
            record.title = record.title.split(address).join("[erased]");
            touched = true;
          }
          if (record.key?.includes(address)) {
            Reflect.deleteProperty(record, "key");
            touched = true;
          }
          for (const entry of record.timeline) {
            if (entry.detail?.includes(address)) {
              entry.detail = entry.detail.split(address).join("[erased]");
              touched = true;
            }
          }
        }
        if (touched) {
          await this.save(record);
          removed += 1;
        }
      }
      await this.refresh();
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
    }
    return { store: "cases", removed, scores: 0, ...(errors.length > 0 ? { errors } : {}) };
  }

  // ---- metrics -----------------------------------------------------------------------

  counters(): { open: Record<CaseSeverity, number>; breaches: Record<string, number>; escalations: Record<string, { sent: number; failed: number }>; escalationsSuppressed: number; rules: Record<string, number>; queueDropped: number; queued: number } {
    const breaches: Record<string, number> = {};
    for (const [label, count] of this.breachCounts) breaches[label.replace("\u0000", ":")] = count;
    return {
      open: { ...this.open },
      breaches,
      escalations: Object.fromEntries([...this.escalationCounts].map(([id, counts]) => [id, { ...counts }])),
      escalationsSuppressed: this.escalationsSuppressed,
      rules: Object.fromEntries(this.ruleCounts),
      queueDropped: this.queueDropped,
      queued: this.queue.length,
    };
  }

  /** The Prometheus lines `/metrics` appends. The open gauge has a series per severity from the first scrape. */
  metricsText(): string {
    const lines = ["# HELP hackerpot_cases_open Explicit cases still new or acknowledged, by severity.", "# TYPE hackerpot_cases_open gauge"];
    for (const severity of CASE_SEVERITIES) lines.push(`hackerpot_cases_open{severity="${severity}"} ${this.open[severity]}`);
    lines.push("# HELP hackerpot_case_sla_breaches_total Response-time targets this process noticed passing, by the case's severity and the target (acknowledge, resolve).", "# TYPE hackerpot_case_sla_breaches_total counter");
    for (const [label, count] of this.breachCounts) {
      const [severity, kind] = label.split("\u0000");
      lines.push(`hackerpot_case_sla_breaches_total{severity="${severity}",kind="${kind}"} ${count}`);
    }
    lines.push("# HELP hackerpot_case_escalations_total Breach escalations handed to a target, by target and outcome.", "# TYPE hackerpot_case_escalations_total counter");
    for (const [id, counts] of this.escalationCounts) {
      lines.push(`hackerpot_case_escalations_total{target="${escapeLabel(id)}",outcome="sent"} ${counts.sent}`, `hackerpot_case_escalations_total{target="${escapeLabel(id)}",outcome="failed"} ${counts.failed}`);
    }
    lines.push(
      "# HELP hackerpot_case_escalations_suppressed_total Breaches recorded but not escalated, because the hourly escalation cap was spent.",
      "# TYPE hackerpot_case_escalations_suppressed_total counter",
      `hackerpot_case_escalations_suppressed_total ${this.escalationsSuppressed}`,
      "# HELP hackerpot_case_rule_matches_total Recorded incidents an assignment rule matched, by rule.",
      "# TYPE hackerpot_case_rule_matches_total counter",
    );
    for (const [rule, count] of this.ruleCounts) lines.push(`hackerpot_case_rule_matches_total{rule="${escapeLabel(rule)}"} ${count}`);
    lines.push(
      "# HELP hackerpot_case_rule_dropped_total Incidents dropped because the assignment-rule queue was full.",
      "# TYPE hackerpot_case_rule_dropped_total counter",
      `hackerpot_case_rule_dropped_total ${this.queueDropped}`,
    );
    return `${lines.join("\n")}\n`;
  }
}

/** The fields `onChange` reports, from a before and after. */
function changedFields(before: { title: string; severity: CaseSeverity; status: TriageStatus; owner?: string | undefined }, after: CaseFile): CaseChange["fields"] {
  const fields: Array<CaseChange["fields"][number]> = [];
  if (before.status !== after.status) fields.push("status");
  if (before.owner !== after.owner) fields.push("owner");
  if (before.severity !== after.severity) fields.push("severity");
  if (before.title !== after.title) fields.push("title");
  return fields;
}

function describeMembers(incidents: readonly string[], implicit: readonly string[]): string {
  const parts: string[] = [];
  if (incidents.length > 0) parts.push(incidents.length <= 3 ? `incident${incidents.length === 1 ? "" : "s"} ${incidents.join(", ")}` : `${incidents.length} incidents`);
  if (implicit.length > 0) parts.push(implicit.length <= 3 ? implicit.join(", ") : `${implicit.length} implicit cases`);
  return parts.join(" and ");
}

/**
 * The hit store, with every recorded hit handed to the assignment rules afterwards.
 *
 * Wrapped outside `withSuppressions`, so a hit reaches the rules already marked; `observe` is
 * called after the inner store accepted the write, and it only queues, so recording is no slower
 * than before and a failure in the rules never fails a write.
 * @experimental
 */
export function withCaseRules(store: HitStore, cases: Pick<CaseService, "observe">): HitStore {
  const wrapped: HitStore = {
    record(hit: HoneypotHit) {
      const result = store.record(hit);
      if (result instanceof Promise) return result.then(() => cases.observe(hit));
      cases.observe(hit);
      return result;
    },
    list: () => store.list(),
    scoreFor: (ip: string) => store.scoreFor(ip),
  };
  if (store.query) wrapped.query = (query: HitQuery) => (store.query as NonNullable<HitStore["query"]>).call(store, query);
  if (store.ping) wrapped.ping = () => (store.ping as NonNullable<HitStore["ping"]>).call(store);
  if (store.exportSubject) wrapped.exportSubject = (ip: string): SubjectExport[] | Promise<SubjectExport[]> => (store.exportSubject as NonNullable<HitStore["exportSubject"]>).call(store, ip);
  if (store.eraseSubject) wrapped.eraseSubject = (ip: string): SubjectErasure[] | Promise<SubjectErasure[]> => (store.eraseSubject as NonNullable<HitStore["eraseSubject"]>).call(store, ip);
  return wrapped;
}
