import { randomUUID } from "node:crypto";
import net from "node:net";
import { systemClock, type Clock } from "../internal/clock.js";
import type { ExclusiveRunner } from "../cluster/coordinator.js";
import type { OperatorLog } from "../oplog.js";
import { tenantNameProblem } from "../tenancy.js";
import type { HoneypotHit, SubjectErasure } from "../types.js";
import { isAddressOrRange, SuppressionSet, type SuppressionMarker } from "./suppressions.js";
import {
  isTriageStatus,
  OPEN_TRIAGE_STATUSES,
  TRIAGE_LIMITS,
  type Suppression,
  type SuppressionInput,
  type TriageComment,
  type TriageQuery,
  type TriageRecord,
  type TriageStatus,
  type TriageStore,
  type TriageSummary,
} from "./types.js";

/**
 * Triage as an operation: the rules every write goes through, whoever makes it.
 *
 * The management API and the dashboard both call this, so a cap, a validation or an
 * operator-log entry cannot be enforced on one surface and forgotten on the other. It owns
 * the store, the in-memory copy of the suppression list the request path matches against,
 * and the counters `/metrics` reports.
 *
 * Every change is recorded in the operator log under the actor the caller authenticated:
 * a management key's name or a dashboard identity. A triage decision is a judgement about an
 * attack, and "who closed this as a false positive" is exactly the question asked later.
 */

/**
 * Thrown for a request the service refuses, so a route answers 400 or 404 rather than 500.
 * @experimental
 */
export class TriageError extends Error {
  override name = "TriageError";
  constructor(
    message: string,
    readonly status: 400 | 403 | 404 | 409 = 400,
  ) {
    super(message);
  }
}

/**
 * What a record is about, as the caller resolved it from the incident or the case id.
 * @experimental
 */
export interface TriageSubject {
  target: string;
  kind: "incident" | "case";
  ip?: string | undefined;
  detector?: string | undefined;
  /**
   * The tenant the subject belongs to: the incident's `sensor.tenant`, or the tenant a case was
   * opened for. A new record is stamped with it.
   * @experimental
   */
  tenant?: string | undefined;
}

/**
 * The tenants one request may read and write triage for: `undefined` for an unbound reader
 * (every record), otherwise the request's effective tenant set. Every service method that
 * reads or writes a record takes one, so a route cannot forget the check by forgetting to
 * filter afterwards.
 * @experimental
 */
export type TriageScope = ReadonlySet<string> | undefined;

/**
 * The triage subject for one incident. Its tenant is the incident's own stamp.
 * @experimental
 */
export function incidentSubject(incident: Pick<HoneypotHit, "id" | "ip" | "detections" | "sensor">): TriageSubject {
  const subject: TriageSubject = { target: `incident:${incident.id}`, kind: "incident", ip: incident.ip, detector: incident.detections[0]?.detector };
  if (incident.sensor?.tenant !== undefined) subject.tenant = incident.sensor.tenant;
  return subject;
}

/**
 * The triage subject for a case id, `ip:<address>` or `actor:<fingerprint>`, or undefined when
 * the id is neither (or `tenant` is not a usable tenant id). With `tenant`, the case is that
 * tenant's own, keyed `case@<tenant>:…`; without, it is the installation-wide case, `case:…`.
 * @experimental
 */
export function caseSubject(id: string, tenant?: string): TriageSubject | undefined {
  const colon = id.indexOf(":");
  if (colon === -1) return undefined;
  const kind = id.slice(0, colon);
  const value = id.slice(colon + 1);
  if (value === "" || value.length > TRIAGE_LIMITS.maxFieldChars) return undefined;
  if (tenant !== undefined && tenantNameProblem(tenant) !== undefined) return undefined;
  const prefix = tenant === undefined ? "case" : `case@${tenant}`;
  const scoped = tenant === undefined ? {} : { tenant };
  if (kind === "ip") return { target: `${prefix}:ip:${value}`, kind: "case", ip: value, ...scoped };
  if (kind === "actor") return { target: `${prefix}:actor:${value}`, kind: "case", ...scoped };
  return undefined;
}

/**
 * The tenant a case is opened for, for a request reading with `scope`: none for an unbound
 * reader, the one tenant of a reader scoped to exactly one. A reader scoped to several must
 * say which (`?tenant=`), because a case belongs to one tenant and guessing would put an
 * analyst's notes on the wrong customer's thread.
 * @experimental
 */
export function caseTenant(scope: TriageScope): string | undefined {
  if (scope === undefined) return undefined;
  if (scope.size !== 1) throw new TriageError("a case belongs to one tenant, and this request may read several: name one with ?tenant=");
  return [...scope][0]!;
}

/** True when a record (or suppression) with this tenant is visible to `scope`. Untenanted ones are unbound readers' only. */
function inScope(tenant: string | undefined, scope: TriageScope): boolean {
  return scope === undefined || (tenant !== undefined && scope.has(tenant));
}

/**
 * A change to status and owner. `owner: null` (or `""`) unassigns.
 * @experimental
 */
export interface TriagePatch {
  status?: TriageStatus;
  owner?: string | null;
}

/** @experimental */
export interface TriageServiceOptions {
  store: TriageStore;
  operatorLog?: OperatorLog;
  clock?: Clock;
  /** Most comments per record. Default 50, at most `TRIAGE_LIMITS.maxComments`. */
  maxComments?: number;
  /** Longest comment. Default 2000 characters, at most `TRIAGE_LIMITS.maxCommentChars`. */
  maxCommentChars?: number;
  /** Most suppressions at once. Default 200, at most `TRIAGE_LIMITS.maxSuppressions`. */
  maxSuppressions?: number;
  /** Longest a suppression may last. Default 90 days, at most `TRIAGE_LIMITS.maxSuppressionDays`. */
  maxSuppressionDays?: number;
  /** Drop records not updated for this long. 0 keeps them until the record cap. Default 0. */
  retentionMs?: number;
  /** How often the suppression list is re-read from the store (another replica may have changed it). Default 10 s. */
  refreshMs?: number;
  /** Background failures: a refresh or a sweep that could not reach the store. */
  onError?: (error: Error) => void;
  /**
   * Runs the timer's sweeps, when given: a cluster coordinator's `runExclusive`, so with several
   * replicas sharing one store only the lease holder expires suppressions (and writes the one
   * operator-log entry for each). The refresh is never gated: every replica matches against its
   * own copy of the list. @experimental
   */
  exclusive?: ExclusiveRunner;
}

/** Distinct detectors the counters keep. Detector ids come from the configuration, so this is generous. */
const MAX_COUNTED_DETECTORS = 256;

function escapeLabel(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/[\u0000-\u001f\u007f]/g, (ch) => (ch === "\n" ? "\\n" : ""));
}

/** Text as typed, minus control characters other than newline and tab, which would corrupt a log line or a terminal. */
function cleanText(text: string): string {
  return text.replace(/\r\n?/g, "\n").replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, "");
}

/** A name field: trimmed, controls removed, capped. Undefined when nothing is left. */
function cleanName(value: unknown, what: string): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") throw new TriageError(`${what} must be a string`);
  const text = cleanText(value).replace(/\s+/g, " ").trim();
  if (text.length > TRIAGE_LIMITS.maxFieldChars) throw new TriageError(`${what} is longer than ${TRIAGE_LIMITS.maxFieldChars} characters`);
  return text === "" ? undefined : text;
}

/** @experimental */
export class TriageService implements SuppressionMarker {
  readonly store: TriageStore;
  private readonly oplog: OperatorLog | undefined;
  private readonly clock: Clock;
  readonly maxComments: number;
  readonly maxCommentChars: number;
  readonly maxSuppressions: number;
  readonly maxSuppressionDays: number;
  private readonly retentionMs: number;
  private readonly refreshMs: number;
  private readonly onError: ((error: Error) => void) | undefined;
  private readonly exclusive: ExclusiveRunner | undefined;
  private active = new SuppressionSet();
  private timer: ReturnType<typeof setInterval> | undefined;
  /** Status changes by detector and new status, counted in memory so the counter never falls. */
  private readonly changes = new Map<string, Map<TriageStatus, number>>();
  private suppressedTotal = 0;
  private open = 0;

  constructor(options: TriageServiceOptions) {
    this.store = options.store;
    this.oplog = options.operatorLog;
    this.clock = options.clock ?? systemClock;
    const bounded = (value: number | undefined, fallback: number, cap: number, name: string): number => {
      const chosen = value ?? fallback;
      // Refused rather than clamped: a limit past the cap would look configured and not be.
      if (!Number.isInteger(chosen) || chosen < 1 || chosen > cap) throw new TriageError(`${name} must be an integer from 1 to ${cap}, got ${chosen}`);
      return chosen;
    };
    this.maxComments = bounded(options.maxComments, 50, TRIAGE_LIMITS.maxComments, "maxComments");
    this.maxCommentChars = bounded(options.maxCommentChars, 2000, TRIAGE_LIMITS.maxCommentChars, "maxCommentChars");
    this.maxSuppressions = bounded(options.maxSuppressions, 200, TRIAGE_LIMITS.maxSuppressions, "maxSuppressions");
    this.maxSuppressionDays = bounded(options.maxSuppressionDays, 90, TRIAGE_LIMITS.maxSuppressionDays, "maxSuppressionDays");
    this.retentionMs = Math.max(0, options.retentionMs ?? 0);
    this.refreshMs = Math.max(1000, options.refreshMs ?? 10_000);
    this.onError = options.onError;
    this.exclusive = options.exclusive;
  }

  /**
   * Loads the suppression list and starts the timer that keeps it current and sweeps expired
   * rules and retained records. The timer is unref'd: it never keeps the process alive.
   */
  async start(): Promise<void> {
    // A store that cannot be read at startup (Redis not up yet) leaves the list empty and is
    // tried again on the timer: an alert too many is the failure, never a service that will
    // not start because the analysts' notes are unreachable.
    await this.refresh().catch((error: unknown) => this.onError?.(error instanceof Error ? error : new Error(String(error))));
    if (this.timer !== undefined) return;
    this.timer = setInterval(() => {
      const exclusive = this.exclusive;
      this.refresh()
        .then(() => (exclusive ? exclusive(() => this.sweep()) : this.sweep()))
        .catch((error: unknown) => this.onError?.(error instanceof Error ? error : new Error(String(error))));
    }, this.refreshMs);
    this.timer.unref();
  }

  async close(): Promise<void> {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
    await this.store.close?.();
  }

  /** Re-reads the suppression list and the open count from the store. */
  async refresh(): Promise<void> {
    const rules = await this.store.suppressions();
    this.active = new SuppressionSet(rules);
    const records = await this.store.list();
    this.open = records.filter((record) => OPEN_TRIAGE_STATUSES.has(record.status)).length;
  }

  private now(): number {
    return this.clock.now();
  }

  private iso(): string {
    return new Date(this.now()).toISOString();
  }

  private log(actor: string, action: string, target: string, detail?: Record<string, unknown>): void {
    try {
      this.oplog?.record({ actor, action, target, ...(detail !== undefined ? { detail } : {}) });
    } catch {
      /* the operator log never throws by contract; this is the second fence */
    }
  }

  // ---- the request path ----------------------------------------------------------

  /**
   * Marks a hit covered by a suppression: `suppressed` names the rule and `alert: false` keeps
   * it out of every sink. In memory, synchronous, and never throws: a failure here leaves the
   * hit unmarked, which means an alert too many rather than a request broken.
   */
  mark(hit: HoneypotHit): void {
    try {
      const rule = this.active.match(hit, this.now());
      if (rule === undefined) return;
      hit.suppressed = rule.id;
      hit.alert = false;
      this.suppressedTotal += 1;
    } catch (error) {
      this.onError?.(error instanceof Error ? error : new Error(String(error)));
    }
  }

  // ---- records -------------------------------------------------------------------

  /**
   * The record for a subject, or the implicit `new` one when nobody has touched it yet. A
   * subject (or a stored record) outside `scope` answers 404, the same as one that does not
   * exist, so a tenant-bound reader cannot even learn that another tenant's record is there.
   */
  async get(subject: TriageSubject, scope?: TriageScope): Promise<TriageRecord> {
    this.checkSubject(subject, scope);
    const stored = await this.store.get(subject.target);
    if (stored !== undefined && !inScope(stored.tenant, scope)) throw new TriageError("not found", 404);
    return stored ?? this.blank(subject, "");
  }

  /** Refuses a subject outside the request's tenants before anything is read or written. */
  private checkSubject(subject: TriageSubject, scope: TriageScope): void {
    if (!inScope(subject.tenant, scope)) throw new TriageError("not found", 404);
  }

  private blank(subject: TriageSubject, by: string): TriageRecord {
    const at = this.iso();
    const record: TriageRecord = { target: subject.target, kind: subject.kind, status: "new", createdAt: at, updatedAt: at, updatedBy: by, comments: [] };
    if (subject.ip !== undefined && subject.ip !== "") record.ip = subject.ip;
    if (subject.detector !== undefined && subject.detector !== "") record.detector = subject.detector;
    if (subject.tenant !== undefined) record.tenant = subject.tenant;
    return record;
  }

  /** Checks a patch before anything is written. */
  static parsePatch(body: unknown): TriagePatch {
    if (typeof body !== "object" || body === null || Array.isArray(body)) throw new TriageError("expected a JSON object with status and/or owner");
    const v = body as Record<string, unknown>;
    const patch: TriagePatch = {};
    if (v["status"] !== undefined) {
      if (!isTriageStatus(v["status"])) throw new TriageError('status must be one of "new", "acknowledged", "false_positive", "resolved"');
      patch.status = v["status"];
    }
    if (v["owner"] !== undefined) patch.owner = v["owner"] === null ? null : (cleanName(v["owner"], "owner") ?? null);
    if (patch.status === undefined && patch.owner === undefined) throw new TriageError("nothing to change: give status, owner, or both");
    return patch;
  }

  /** Changes status and/or owner. Answers the record as stored. 404 outside `scope`. */
  async update(subject: TriageSubject, patch: TriagePatch, by: string, scope?: TriageScope): Promise<TriageRecord> {
    this.checkSubject(subject, scope);
    const { record, was } = await this.patchOne(subject, patch, by, scope);
    this.log(by, "triage.update", subject.target, { before: was, after: { status: record.status, owner: record.owner } });
    return record;
  }

  /**
   * The same patch on many incidents. Answers how many changed. One operator-log entry for the
   * batch. With `scope`, every subject and every stored record is checked first, and one
   * outside it refuses the whole batch: nothing is written, rather than the in-scope part.
   */
  async bulk(subjects: readonly TriageSubject[], patch: TriagePatch, by: string, scope?: TriageScope): Promise<{ updated: number }> {
    if (subjects.length === 0) throw new TriageError("no incidents given");
    if (subjects.length > TRIAGE_LIMITS.maxBulk) throw new TriageError(`at most ${TRIAGE_LIMITS.maxBulk} incidents in one change, got ${subjects.length}`);
    if (scope !== undefined) {
      for (const subject of subjects) {
        this.checkSubject(subject, scope);
        const stored = await this.store.get(subject.target);
        if (stored !== undefined && !inScope(stored.tenant, scope)) throw new TriageError("not found", 404);
      }
    }
    let updated = 0;
    for (const subject of subjects) {
      await this.patchOne(subject, patch, by, scope);
      updated += 1;
    }
    this.log(by, "triage.bulk", `${updated} incidents`, { status: patch.status, owner: patch.owner, targets: subjects.slice(0, 50).map((s) => s.target) });
    return { updated };
  }

  private async patchOne(subject: TriageSubject, patch: TriagePatch, by: string, scope: TriageScope): Promise<{ record: TriageRecord; was: { status: TriageStatus; owner: string | undefined } }> {
    const before = await this.store.get(subject.target);
    // Checked against the stored record too: a record written before tenants has none, and a
    // tenant-bound writer may not claim it.
    if (before !== undefined && !inScope(before.tenant, scope)) throw new TriageError("not found", 404);
    const was = { status: before?.status ?? ("new" as TriageStatus), owner: before?.owner };
    let record = before ?? this.blank(subject, by);
    if (patch.status !== undefined) record.status = patch.status;
    if (patch.owner === null || patch.owner === "") {
      const { owner: _cleared, ...rest } = record;
      record = rest;
    } else if (patch.owner !== undefined) record.owner = patch.owner;
    // A record written before its incident's detector was known learns it now.
    if (record.detector === undefined && subject.detector !== undefined && subject.detector !== "") record.detector = subject.detector;
    if (record.ip === undefined && subject.ip !== undefined && subject.ip !== "") record.ip = subject.ip;
    // An untenanted record an unbound analyst edits learns its incident's tenant, so it becomes
    // visible to that tenant's own readers from then on.
    if (record.tenant === undefined && subject.tenant !== undefined) record.tenant = subject.tenant;
    record.updatedAt = this.iso();
    record.updatedBy = by;
    await this.store.put(record);
    if (patch.status !== undefined && patch.status !== was.status) this.countChange(record.detector ?? "unknown", patch.status);
    this.adjustOpen(was.status, record.status, before === undefined);
    return { record, was };
  }

  /** Adds a comment. Refused past the comment cap or the length cap rather than trimmed. */
  async comment(subject: TriageSubject, text: unknown, by: string, scope?: TriageScope): Promise<TriageRecord> {
    this.checkSubject(subject, scope);
    if (typeof text !== "string") throw new TriageError("expected { text } with the comment as a string");
    const cleaned = cleanText(text).trim();
    if (cleaned === "") throw new TriageError("a comment cannot be empty");
    if (cleaned.length > this.maxCommentChars) throw new TriageError(`a comment is at most ${this.maxCommentChars} characters, this one is ${cleaned.length}`);
    const before = await this.store.get(subject.target);
    if (before !== undefined && !inScope(before.tenant, scope)) throw new TriageError("not found", 404);
    const record = before ?? this.blank(subject, by);
    if (record.tenant === undefined && subject.tenant !== undefined) record.tenant = subject.tenant;
    if (record.comments.length >= this.maxComments) throw new TriageError(`this record already has ${this.maxComments} comments, the most one may hold; continue in your ticketing system`, 409);
    const comment: TriageComment = { id: randomUUID(), author: by, at: this.iso(), text: cleaned };
    record.comments.push(comment);
    record.updatedAt = comment.at;
    record.updatedBy = by;
    await this.store.put(record);
    if (before === undefined) this.adjustOpen("new", record.status, true);
    // The text stays in the triage store; the operator log says that somebody commented, and how much.
    this.log(by, "triage.comment", subject.target, { comment: comment.id, chars: cleaned.length });
    return record;
  }

  /** Records without their threads, most recently updated first. Only those in `scope`. */
  async list(query: TriageQuery = {}, scope?: TriageScope): Promise<TriageSummary[]> {
    const limit = Math.min(Math.max(1, query.limit ?? TRIAGE_LIMITS.maxRecords), TRIAGE_LIMITS.maxRecords);
    const records = (await this.store.list())
      .filter((record) => inScope(record.tenant, scope))
      .filter((record) => (query.status === undefined || record.status === query.status) && (query.kind === undefined || record.kind === query.kind))
      .filter((record) => query.owner === undefined || (query.owner === "" ? record.owner === undefined : record.owner === query.owner))
      .sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt))
      .slice(0, limit);
    return records.map(({ comments, ...rest }) => ({ ...rest, commentCount: comments.length }));
  }

  private countChange(detector: string, status: TriageStatus): void {
    let byStatus = this.changes.get(detector);
    if (byStatus === undefined) {
      // Past the cap, new detectors fold into one bucket rather than growing the map.
      if (this.changes.size >= MAX_COUNTED_DETECTORS) detector = "other";
      byStatus = this.changes.get(detector) ?? new Map();
      this.changes.set(detector, byStatus);
    }
    byStatus.set(status, (byStatus.get(status) ?? 0) + 1);
  }

  private adjustOpen(was: TriageStatus, now: TriageStatus, created: boolean): void {
    const wasOpen = !created && OPEN_TRIAGE_STATUSES.has(was);
    const isOpen = OPEN_TRIAGE_STATUSES.has(now);
    if (wasOpen && !isOpen) this.open = Math.max(0, this.open - 1);
    else if (!wasOpen && isOpen) this.open += 1;
  }

  // ---- suppressions ----------------------------------------------------------------

  /** Every stored suppression in `scope`, soonest to expire first. Unscoped ones only an unbound reader sees. */
  async suppressions(scope?: TriageScope): Promise<Suppression[]> {
    return (await this.store.suppressions()).filter((rule) => inScope(rule.tenant, scope)).sort((a, b) => Date.parse(a.expiresAt) - Date.parse(b.expiresAt));
  }

  /** Checks a suppression before anything is written. */
  parseSuppression(body: unknown): SuppressionInput {
    if (typeof body !== "object" || body === null || Array.isArray(body)) throw new TriageError("expected a JSON object: { detector, reason, expiresAt, path?, address?, fingerprint? }");
    const v = body as Record<string, unknown>;
    const detector = cleanName(v["detector"], "detector");
    if (detector === undefined) throw new TriageError("detector is required: a suppression is about one detector");
    if (typeof v["reason"] !== "string" || cleanText(v["reason"]).trim() === "") throw new TriageError("reason is required: say why this is safe to stop alerting on");
    const reason = cleanText(v["reason"]).replace(/\s+/g, " ").trim();
    if (reason.length > TRIAGE_LIMITS.maxFieldChars * 4) throw new TriageError(`reason is longer than ${TRIAGE_LIMITS.maxFieldChars * 4} characters`);
    if (typeof v["expiresAt"] !== "string") throw new TriageError("expiresAt is required, as an ISO-8601 instant: a suppression that never ends is a permanent blind spot");
    const expires = Date.parse(v["expiresAt"]);
    if (!Number.isFinite(expires)) throw new TriageError(`expiresAt "${String(v["expiresAt"]).slice(0, 64)}" is not a date`);
    const now = this.now();
    if (expires <= now) throw new TriageError("expiresAt is in the past");
    if (expires - now > this.maxSuppressionDays * 86_400_000) throw new TriageError(`a suppression may last at most ${this.maxSuppressionDays} days`);
    const input: SuppressionInput = { detector, reason, expiresAt: new Date(expires).toISOString() };
    const path = cleanName(v["path"], "path");
    if (path !== undefined) {
      if (!path.startsWith("/") && !path.startsWith("*")) throw new TriageError(`path "${path}" does not start with "/" or "*", so it can never match a request path`);
      input.path = path;
    }
    const address = cleanName(v["address"], "address");
    if (address !== undefined) {
      if (!isAddressOrRange(address)) throw new TriageError(`address "${address}" is not an IP address or CIDR range`);
      input.address = address;
    }
    const fingerprint = cleanName(v["fingerprint"], "fingerprint");
    if (fingerprint !== undefined) input.fingerprint = fingerprint;
    if (v["tenant"] !== undefined && v["tenant"] !== null) {
      if (typeof v["tenant"] !== "string") throw new TriageError("tenant must be a string");
      const problem = tenantNameProblem(v["tenant"]);
      if (problem !== undefined) throw new TriageError(`tenant ${problem}`);
      input.tenant = v["tenant"];
    }
    return input;
  }

  /**
   * Creates a suppression. It applies to new incidents from the next one on, in this process;
   * other replicas within `refreshMs`.
   *
   * With `scope`, the suppression must be one of the scope's tenants': one named outside it is
   * refused (403), and one naming none is scoped to the scope's only tenant, or refused when
   * the scope has several. An unscoped suppression covers every tenant's incidents, so only
   * an unbound caller creates one.
   */
  async suppress(input: SuppressionInput, by: string, scope?: TriageScope): Promise<Suppression> {
    if (scope !== undefined) {
      if (input.tenant === undefined) {
        if (scope.size !== 1) throw new TriageError("a suppression made by a reader bound to several tenants must name one: give tenant");
        input = { ...input, tenant: [...scope][0]! };
      } else if (!scope.has(input.tenant)) {
        throw new TriageError("this request may not suppress incidents of a tenant outside its own", 403);
      }
    }
    const existing = await this.store.suppressions();
    const live = existing.filter((rule) => Date.parse(rule.expiresAt) > this.now());
    if (live.length >= this.maxSuppressions) throw new TriageError(`there are already ${this.maxSuppressions} suppressions, the most allowed; remove one first`, 409);
    const rule: Suppression = { id: randomUUID(), ...input, author: by, createdAt: this.iso() };
    await this.store.putSuppression(rule);
    this.active = new SuppressionSet([...live, rule]);
    this.log(by, "triage.suppress", rule.id, { detector: rule.detector, path: rule.path, address: rule.address, fingerprint: rule.fingerprint, tenant: rule.tenant, expiresAt: rule.expiresAt, reason: rule.reason });
    return rule;
  }

  /** Removes a suppression. False when there was none by that id, or none `scope` may see. */
  async unsuppress(id: string, by: string, scope?: TriageScope): Promise<boolean> {
    if (scope !== undefined) {
      const rule = (await this.store.suppressions()).find((candidate) => candidate.id === id);
      if (rule === undefined || !inScope(rule.tenant, scope)) return false;
    }
    const removed = await this.store.removeSuppression(id);
    if (removed) {
      this.active = new SuppressionSet((await this.store.suppressions()).filter((rule) => rule.id !== id));
      this.log(by, "triage.unsuppress", id);
    }
    return removed;
  }

  /**
   * Removes expired suppressions and, with a retention set, records not updated within it.
   * Run on the refresh timer; public for a test or a CLI.
   */
  async sweep(): Promise<{ suppressions: number; records: number }> {
    const now = this.now();
    let suppressions = 0;
    for (const rule of await this.store.suppressions()) {
      if (Date.parse(rule.expiresAt) > now) continue;
      if (await this.store.removeSuppression(rule.id)) {
        suppressions += 1;
        this.log("system", "triage.suppression-expired", rule.id, { detector: rule.detector, expiresAt: rule.expiresAt });
      }
    }
    if (suppressions > 0) this.active = new SuppressionSet(await this.store.suppressions());
    let records = 0;
    if (this.retentionMs > 0) {
      const cutoff = now - this.retentionMs;
      const old = (await this.store.list()).filter((record) => Date.parse(record.updatedAt) < cutoff);
      if (old.length > 0) {
        records = await this.store.remove(old.map((record) => record.target));
        this.open = Math.max(0, this.open - old.filter((record) => OPEN_TRIAGE_STATUSES.has(record.status)).length);
      }
    }
    return { suppressions, records };
  }

  // ---- data governance ---------------------------------------------------------------

  /**
   * Every triage record about one address, for an access request. `addresses` are the forms the
   * address may be stored under: the canonical address, and its pseudonym when pseudonymisation
   * is on.
   */
  async exportSubject(addresses: readonly string[]): Promise<TriageRecord[]> {
    const keys = new Set(addresses);
    return (await this.store.list()).filter((record) => this.concerns(record, keys));
  }

  /**
   * Removes every triage record about one address, and every suppression naming exactly that
   * address, for an erasure request. A suppression naming a range is left: it is about a
   * network, not a person.
   */
  async eraseSubject(addresses: readonly string[]): Promise<SubjectErasure> {
    const keys = new Set(addresses);
    const errors: string[] = [];
    let removed = 0;
    try {
      const targets = (await this.store.list()).filter((record) => this.concerns(record, keys)).map((record) => record.target);
      removed = await this.store.remove(targets);
      for (const rule of await this.store.suppressions()) {
        if (rule.address !== undefined && keys.has(rule.address) && (await this.store.removeSuppression(rule.id))) removed += 1;
      }
      await this.refresh();
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
    }
    return { store: "triage", removed, scores: 0, ...(errors.length > 0 ? { errors } : {}) };
  }

  private concerns(record: TriageRecord, keys: ReadonlySet<string>): boolean {
    if (record.ip !== undefined && keys.has(record.ip)) return true;
    if (record.target.startsWith("case:ip:") && keys.has(record.target.slice("case:ip:".length))) return true;
    return false;
  }

  // ---- metrics -----------------------------------------------------------------------

  /** The counters, for a test or another exposition. */
  counters(): { changes: Record<string, Partial<Record<TriageStatus, number>>>; suppressed: number; open: number; suppressions: number } {
    const changes: Record<string, Partial<Record<TriageStatus, number>>> = {};
    for (const [detector, byStatus] of this.changes) changes[detector] = Object.fromEntries(byStatus);
    return { changes, suppressed: this.suppressedTotal, open: this.open, suppressions: this.active.size };
  }

  /** The Prometheus lines `/metrics` appends. The two unlabelled series exist from the first scrape, at zero. */
  metricsText(): string {
    const lines = [
      "# HELP hackerpot_triage_total Triage status changes, by the incident's strongest detector and the status it moved to. false_positive over the total is a detector's false-positive rate.",
      "# TYPE hackerpot_triage_total counter",
    ];
    for (const [detector, byStatus] of this.changes) {
      for (const [status, count] of byStatus) lines.push(`hackerpot_triage_total{detector="${escapeLabel(detector)}",status="${status}"} ${count}`);
    }
    lines.push(
      "# HELP hackerpot_triage_open Triaged incidents and cases still new or acknowledged.",
      "# TYPE hackerpot_triage_open gauge",
      `hackerpot_triage_open ${this.open}`,
      "# HELP hackerpot_triage_suppressed_total Incidents a suppression marked: recorded and scored, not alerted.",
      "# TYPE hackerpot_triage_suppressed_total counter",
      `hackerpot_triage_suppressed_total ${this.suppressedTotal}`,
      "# HELP hackerpot_triage_suppressions Suppressions this process is matching against.",
      "# TYPE hackerpot_triage_suppressions gauge",
      `hackerpot_triage_suppressions ${this.active.size}`,
    );
    return `${lines.join("\n")}\n`;
  }
}

/**
 * True when the value reads as an IP address, for a case id written by hand.
 * @experimental
 */
export function isAddress(value: string): boolean {
  return net.isIP(value.replace(/^::ffff:/i, "")) !== 0;
}
