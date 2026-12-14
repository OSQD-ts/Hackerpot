import { createHash, randomBytes } from "node:crypto";
import { chmod, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { withDeadline } from "../internal/async.js";
import { systemClock, type Clock } from "../internal/clock.js";
import { NO_OPERATOR_LOG, type OperatorLog } from "../oplog.js";
import type { PolicyActor } from "../policy/changes.js";
import type { HoneypotHit } from "../types.js";
import { dedupKey, fillPlaceholders, triggerHitOf, triggerMatches, type Playbook, type PlaybookCondition, type PlaybookStep, type PlaybookTriggerHit } from "./schema.js";

/**
 * Running response playbooks: the ordered steps a playbook file describes, started by recorded
 * incidents and run off the request path.
 *
 * What makes it safe to leave on:
 *
 * - **Off the request path.** `observe` is synchronous, never throws and never waits: it copies
 *   a handful of the incident's fields into a bounded queue. Runs start and advance on a timer,
 *   each step under its own timeout, and nothing a step does reaches a request.
 * - **Only what already exists.** Every step kind calls a part of the service that has its own
 *   limits and its own approval rules: a block step *nominates* through block push, so the
 *   address still waits for block push's own four-eyes approval; a page step queues on a paging
 *   sink like a case escalation. No step runs a command or code.
 * - **Optional four-eyes per step.** A step with `approval` waits for `approversMin` named
 *   people, as a pending block does; identities that cannot be told apart cannot approve.
 * - **Deduplicated and rate-limited.** One run per playbook and key (address, actor, incident or
 *   the playbook itself) while one is active and for `dedup` after it started; at most
 *   `maxRunsPerMinute` runs start across every playbook, and the rest are dropped and counted.
 * - **Durable.** Runs are written to a state file (or, with `[cluster]`, a Redis key) after
 *   every change. A restart resumes runs that were waiting or queued; a step that was running
 *   when the process stopped is marked interrupted, or retried with `resumeInFlight`.
 * - **One leader.** Only the replica `isLeader` names starts and advances runs. With a shared
 *   trigger queue, every replica's incidents and decisions reach the leader.
 * - **Recorded.** Every run and step, and every approval, rejection and cancellation, is an
 *   operator-log entry, with inputs and outputs redacted (secret-named fields hidden, URLs
 *   without their query, text clipped).
 */

/**
 * What a step can reach. Each is optional: a playbook naming a step whose effect is missing is
 * refused when the service is built from the config, and a step whose effect is absent fails.
 * @experimental
 */
export interface PlaybookEffects {
  /** The address's category, and its reputation when `reputation` is asked for. */
  enrich?(ip: string, options: { reputation: boolean; timeoutMs: number }): Promise<Record<string, unknown>>;
  /** Opens a case holding the incident. */
  openCase?(input: { title: string; severity: string; owner?: string | undefined; group?: string | undefined; tags: string[] }, incident: { id: string; tenant?: string | undefined; at: string }, by: string): Promise<{ caseId: string }>;
  commentCase?(caseId: string, text: string, by: string): Promise<void>;
  updateCase?(caseId: string, patch: { severity?: string; status?: string; owner?: string; group?: string; tags?: string[] }, by: string): Promise<void>;
  /** Nominates an address through block push's own approval queue. */
  nominateBlock?(ip: string, by: string, reason: string): Promise<{ pending?: string; already?: boolean }>;
  /** Queues one alert on a paging sink. */
  page?(sink: string, key: string, alert: { title: string; hit: PlaybookTriggerHit; playbook: string; run: string }): Promise<void>;
  /** A comment on the incident's triage record. */
  annotate?(hit: PlaybookTriggerHit, text: string, by: string): Promise<void>;
  /** POSTs a JSON body. Resolves with the status; rejects on a refusal or a timeout. */
  webhook?(url: string, secret: string | undefined, body: string, timeoutMs: number): Promise<{ status: number }>;
  /** A run whose failed step says `on_failure = "escalate"`. */
  escalate?(run: PlaybookRunView): Promise<void>;
}

/**
 * Where runs are kept between restarts.
 * @experimental
 */
export interface PlaybookStateBackend {
  load(): Promise<string | undefined>;
  save(text: string): Promise<void>;
}

/**
 * Incidents and decisions on their way to the leader, when several replicas share one.
 * @experimental
 */
export interface PlaybookSharedQueue {
  /** Appends one item. Never throws; a failure is reported by the queue itself. */
  push(item: string): void;
  /** Takes up to `max` items, oldest first. */
  take(max: number): Promise<string[]>;
}

/** @experimental */
export interface PlaybookServiceOptions {
  playbooks: readonly Playbook[];
  effects?: PlaybookEffects;
  operatorLog?: OperatorLog;
  clock?: Clock;
  /** The leader-election hook. Absent: this process runs playbooks. */
  isLeader?: () => boolean;
  /** How often runs are started and advanced, ms. Default 1000. */
  tickMs?: number;
  /** Runs started per minute across every playbook. Default 30. */
  maxRunsPerMinute?: number;
  /** Runs advanced at once. Default 4. */
  maxConcurrent?: number;
  /** Runs not yet finished, at most; past it new triggers are dropped. Default 1000. */
  maxActive?: number;
  /** Finished runs kept for the API, oldest dropped first. Default 1000. */
  maxRuns?: number;
  /** Incidents waiting to be matched. Default 1000. */
  maxQueue?: number;
  /** Approvals, from distinct named people, before an approval-gated step runs. Default 1. */
  approversMin?: number;
  /** How long an approval-gated step waits before its run expires, ms. Default 24 hours. */
  approvalTtlMs?: number;
  /** Retry a step that was running when the process stopped, instead of marking its run interrupted. Default false. */
  resumeInFlight?: boolean;
  state?: PlaybookStateBackend;
  shared?: PlaybookSharedQueue;
  onError?: (error: Error) => void;
  /** One structured line per run or step change, for the service log. */
  onEvent?: (event: Record<string, unknown>) => void;
}

/** @experimental */
export type PlaybookRunStatus = "queued" | "running" | "waiting" | "approval" | "completed" | "stopped" | "failed" | "escalated" | "rejected" | "expired" | "cancelled" | "interrupted";
/** @experimental */
export type PlaybookStepStatus = "pending" | "running" | "waiting" | "approval" | "ok" | "failed" | "skipped" | "rejected" | "expired" | "cancelled" | "interrupted";

/** The outcomes a finished run can have, for the counters. @experimental */
export const PLAYBOOK_RUN_OUTCOMES = ["completed", "stopped", "failed", "escalated", "rejected", "expired", "cancelled", "interrupted"] as const;
const FINISHED: ReadonlySet<PlaybookRunStatus> = new Set(PLAYBOOK_RUN_OUTCOMES);

/** One step of a run. Times are epoch ms. */
interface StepState {
  id: string;
  kind: PlaybookStep["kind"];
  status: PlaybookStepStatus;
  attempts: number;
  startedAt?: number | undefined;
  finishedAt?: number | undefined;
  /** When a wait step wakes, or a failed attempt is retried. */
  wakeAt?: number | undefined;
  approvals: Array<{ by: string; at: number }>;
  approvalExpiresAt?: number | undefined;
  /** Set once enough approvals are in. */
  approved?: boolean | undefined;
  output?: Record<string, unknown> | undefined;
  error?: string | undefined;
}

interface RunState {
  id: string;
  playbook: string;
  status: PlaybookRunStatus;
  createdAt: number;
  updatedAt: number;
  finishedAt?: number | undefined;
  dedupKey: string;
  trigger: PlaybookTriggerHit;
  cursor: number;
  steps: StepState[];
  /** Why it ended, for a stop, a failure, a cancellation. */
  reason?: string | undefined;
  caseId?: string | undefined;
}

/** A step, as the routes answer it. @experimental */
export interface PlaybookStepView {
  id: string;
  kind: string;
  status: PlaybookStepStatus;
  attempts: number;
  startedAt?: string;
  finishedAt?: string;
  wakeAt?: string;
  approvals: Array<{ by: string; at: string }>;
  approvalExpiresAt?: string;
  output?: Record<string, unknown>;
  error?: string;
}

/** A run, as the routes answer it. @experimental */
export interface PlaybookRunView {
  id: string;
  playbook: string;
  status: PlaybookRunStatus;
  createdAt: string;
  updatedAt: string;
  finishedAt?: string;
  trigger: PlaybookTriggerHit;
  /** The step the run is at; its length once finished. */
  cursor: number;
  steps: PlaybookStepView[];
  reason?: string;
  caseId?: string;
}

/** A playbook, as the routes answer it: never a webhook's secret or query string. @experimental */
export interface PlaybookView {
  name: string;
  description: string;
  enabled: boolean;
  origin: string;
  trigger: Playbook["trigger"];
  steps: Array<{ id: string; kind: string; approval: boolean; timeoutSeconds: number; retries: number; onFailure: string; onlyIf?: string; summary: Record<string, unknown> }>;
  runs: Record<string, number>;
}

/**
 * A refusal with the HTTP status a route answers it with.
 * @experimental
 */
export class PlaybookRunError extends Error {
  constructor(
    readonly status: 400 | 403 | 404 | 409,
    message: string,
  ) {
    super(message);
    this.name = "PlaybookRunError";
  }
}

/** Why an incident started no run, for `hackerpot_playbook_triggers_dropped_total`. */
type DropReason = "deduplicated" | "rate-limited" | "active-full" | "queue-full";
const DROP_REASONS: readonly DropReason[] = ["deduplicated", "rate-limited", "active-full", "queue-full"];

const MAX_ACTOR_CHARS = 128;
const MAX_NOTE_CHARS = 500;
const MAX_ERROR_CHARS = 500;
const MAX_STATE_BYTES = 64 * 1024 * 1024;
const MAX_DEDUP_KEYS = 50_000;
const SECRET_SHAPE = /pass(word|wd)?|secret|token|api[-_]?key|credential|authorization|cookie/i;

const cleanName = (name: string): string => name.trim().slice(0, MAX_ACTOR_CHARS);
const nameKey = (name: string): string => cleanName(name).toLowerCase();
const cleanNote = (note: string | undefined): string => (note ?? "").replace(/\s+/g, " ").trim().slice(0, MAX_NOTE_CHARS);
const iso = (ms: number | undefined): string | undefined => (ms === undefined ? undefined : new Date(ms).toISOString());

/** A URL without its credentials, query or fragment: what a log may show of a webhook. */
function displayUrl(url: string): string {
  try {
    const parsed = new URL(url);
    return `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
  } catch {
    return "[unparsable url]";
  }
}

/**
 * A value as the operator log and the views keep it: secret-named fields hidden, URLs without
 * their query, strings clipped, depth and lengths bounded.
 * @experimental
 */
export function redactPlaybookValue(value: unknown, depth = 0): unknown {
  if (value === null || typeof value === "number" || typeof value === "boolean") return value;
  if (typeof value === "string") return /^https?:\/\//i.test(value) ? displayUrl(value) : value.length > 200 ? `${value.slice(0, 200)}…` : value;
  if (depth >= 4) return "[nested]";
  if (Array.isArray(value)) return value.slice(0, 20).map((item) => redactPlaybookValue(item, depth + 1));
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value as Record<string, unknown>).slice(0, 32)) out[key] = SECRET_SHAPE.test(key) ? "[redacted]" : redactPlaybookValue(item, depth + 1);
    return out;
  }
  return undefined;
}

const redactRecord = (value: Record<string, unknown>): Record<string, unknown> => redactPlaybookValue(value) as Record<string, unknown>;

/** What a step is asked to do, for the operator log and the playbook view. Never a secret. */
function stepSummary(step: PlaybookStep): Record<string, unknown> {
  switch (step.kind) {
    case "enrich":
      return { reputation: step.reputation === true };
    case "case":
      return { action: step.caseAction, ...(step.title !== undefined ? { title: step.title } : {}), ...(step.severity !== undefined ? { severity: step.severity } : {}), ...(step.status !== undefined ? { status: step.status } : {}), ...(step.text !== undefined ? { text: step.text } : {}) };
    case "block":
      return { reason: step.text };
    case "page":
      return { sinks: step.sinks, title: step.title };
    case "annotate":
      return { text: step.text };
    case "wait":
      return { seconds: step.waitSeconds };
    case "condition":
      return { ...(step.condition as PlaybookCondition) };
    case "webhook":
      return { url: displayUrl(step.url ?? ""), signed: step.secret !== undefined };
  }
}

/** Reads a dotted path out of an object. */
function readPath(root: unknown, path: readonly string[]): unknown {
  let value = root;
  for (const part of path) {
    if (value === null || typeof value !== "object") return undefined;
    value = (value as Record<string, unknown>)[part];
  }
  return value;
}

/**
 * Whether a condition holds, and the value it compared, given the incident and the outputs of
 * the steps before it. A missing value holds nothing but `not_equals`.
 * @experimental
 */
export function evaluatePlaybookCondition(condition: PlaybookCondition, hit: PlaybookTriggerHit, outputs: Readonly<Record<string, Record<string, unknown> | undefined>>): { matched: boolean; value: unknown } {
  const parts = condition.field.split(".");
  const value = parts[0] === "hit" ? readPath(hit, parts.slice(1)) : readPath(outputs[parts[1]!], parts.slice(2));
  const values = Array.isArray(value) ? value : [value];
  const same = (expected: string | number | boolean): boolean => values.some((item) => item !== undefined && item !== null && String(item) === String(expected));
  let matched = true;
  if (condition.equals !== undefined) matched &&= same(condition.equals);
  if (condition.notEquals !== undefined) matched &&= !same(condition.notEquals);
  if (condition.matches !== undefined) {
    const pattern = new RegExp(condition.matches);
    matched &&= values.some((item) => item !== undefined && item !== null && pattern.test(String(item).slice(0, 4096)));
  }
  const number = typeof value === "number" ? value : typeof value === "string" && value.trim() !== "" ? Number(value) : Number.NaN;
  if (condition.gte !== undefined) matched &&= Number.isFinite(number) && number >= condition.gte;
  if (condition.lte !== undefined) matched &&= Number.isFinite(number) && number <= condition.lte;
  return { matched, value: redactPlaybookValue(value) };
}

/**
 * One step of a dry run: what would happen, in words, and why.
 * @experimental
 */
export interface PlaybookDryRunStep {
  id: string;
  kind: string;
  /** `would-run`, `would-wait-for-approval` then run, `skipped`, `stops-run`, `holds`. */
  verdict: "would-run" | "would-wait-for-approval" | "skipped" | "holds" | "stops-run" | "not-reached";
  detail: string;
}

/** @experimental */
export interface PlaybookDryRun {
  playbook: string;
  matched: boolean;
  dedupKey: string;
  steps: PlaybookDryRunStep[];
}

/**
 * What a run of `playbook` for `hit` would do, with no side effects: nothing is looked up,
 * opened, nominated, paged or sent. `outputs` stands in for what earlier steps would answer
 * (an enrich step's reputation, say), so a condition on it can be tried both ways.
 * @experimental
 */
export function dryRunPlaybook(playbook: Playbook, hit: PlaybookTriggerHit, outputs: Record<string, Record<string, unknown>> = {}): PlaybookDryRun {
  const result: PlaybookDryRun = { playbook: playbook.name, matched: triggerMatches({ ...playbook, enabled: true }, hit), dedupKey: dedupKey(playbook, hit), steps: [] };
  const fill = (text: string | undefined): string => fillPlaceholders(text ?? "", hit, { playbook: playbook.name, run: "dry-run" });
  const conditions = new Map<string, boolean>();
  let stopped = false;
  for (const step of playbook.steps) {
    if (stopped) {
      result.steps.push({ id: step.id, kind: step.kind, verdict: "not-reached", detail: "an earlier condition ends the run" });
      continue;
    }
    if (step.onlyIf !== undefined && conditions.get(step.onlyIf) !== true) {
      result.steps.push({ id: step.id, kind: step.kind, verdict: "skipped", detail: `only_if "${step.onlyIf}" did not hold` });
      continue;
    }
    if (step.kind === "condition") {
      const { matched, value } = evaluatePlaybookCondition(step.condition!, hit, outputs);
      conditions.set(step.id, matched);
      const shown = JSON.stringify(value) ?? "nothing";
      if (matched) result.steps.push({ id: step.id, kind: step.kind, verdict: "holds", detail: `${step.condition!.field} is ${shown}` });
      else if (step.condition!.otherwise === "stop") {
        stopped = true;
        result.steps.push({ id: step.id, kind: step.kind, verdict: "stops-run", detail: `${step.condition!.field} is ${shown}, so the run ends here` });
      } else result.steps.push({ id: step.id, kind: step.kind, verdict: "skipped", detail: `${step.condition!.field} is ${shown}; steps with only_if = "${step.id}" are skipped` });
      continue;
    }
    let detail: string;
    switch (step.kind) {
      case "enrich":
        detail = `look up ${hit.ip}${step.reputation ? " and its reputation" : ""}`;
        break;
      case "case":
        detail = step.caseAction === "open" ? `open a ${step.severity} case "${fill(step.title)}" holding incident ${hit.id}` : step.caseAction === "comment" ? `comment on the run's case: "${fill(step.text)}"` : `update the run's case: ${JSON.stringify(stepSummary(step))}`;
        break;
      case "block":
        detail = `nominate ${hit.ip} for block push approval: "${fill(step.text)}"`;
        break;
      case "page":
        detail = `page ${(step.sinks ?? []).join(", ")}: "${fill(step.title)}"`;
        break;
      case "annotate":
        detail = `comment on incident ${hit.id}: "${fill(step.text)}"`;
        break;
      case "wait":
        detail = `wait ${step.waitSeconds} seconds`;
        break;
      default:
        detail = `POST the run to ${displayUrl(step.url ?? "")}${step.secret !== undefined ? ", signed" : ""}`;
    }
    const limits = `timeout ${step.timeoutSeconds}s, ${step.retries} retr${step.retries === 1 ? "y" : "ies"}, on failure ${step.onFailure}`;
    result.steps.push({ id: step.id, kind: step.kind, verdict: step.approval ? "would-wait-for-approval" : "would-run", detail: `${detail} (${limits})` });
  }
  return result;
}

/** @experimental */
export class PlaybookService {
  readonly playbooks: readonly Playbook[];
  readonly approversMin: number;
  private readonly byName: Map<string, Playbook>;
  private readonly effects: PlaybookEffects;
  private readonly oplog: OperatorLog;
  private readonly clock: Clock;
  private readonly tickMs: number;
  private readonly maxRunsPerMinute: number;
  private readonly maxConcurrent: number;
  private readonly maxActive: number;
  private readonly maxRuns: number;
  private readonly maxQueue: number;
  private readonly approvalTtlMs: number;
  /** In creation order: the eviction order for finished runs. */
  private readonly runs = new Map<string, RunState>();
  /** Dedup key → epoch ms until which another run is skipped. */
  private readonly dedup = new Map<string, number>();
  private readonly queue: PlaybookTriggerHit[] = [];
  private readonly busy = new Map<string, Promise<void>>();
  private starts: number[] = [];
  private readonly outcomes = new Map<string, number>();
  private readonly stepFailures = new Map<string, number>();
  private readonly dropped = new Map<DropReason, number>(DROP_REASONS.map((reason) => [reason, 0]));
  private timer: ReturnType<typeof setInterval> | undefined;
  private ticking: Promise<void> | undefined;
  private leading = false;
  private dirty = false;
  private saving: Promise<void> | undefined;

  constructor(private readonly options: PlaybookServiceOptions) {
    this.playbooks = options.playbooks;
    this.byName = new Map(options.playbooks.map((playbook) => [playbook.name, playbook]));
    if (this.byName.size !== options.playbooks.length) throw new Error("two playbooks share a name");
    const approversMin = options.approversMin ?? 1;
    if (!Number.isInteger(approversMin) || approversMin < 1) throw new Error(`approversMin must be a whole number of at least 1, got ${approversMin}`);
    this.approversMin = approversMin;
    this.effects = options.effects ?? {};
    this.oplog = options.operatorLog ?? NO_OPERATOR_LOG;
    this.clock = options.clock ?? systemClock;
    this.tickMs = options.tickMs ?? 1000;
    this.maxRunsPerMinute = options.maxRunsPerMinute ?? 30;
    this.maxConcurrent = Math.max(1, options.maxConcurrent ?? 4);
    this.maxActive = options.maxActive ?? 1000;
    this.maxRuns = options.maxRuns ?? 1000;
    this.maxQueue = options.maxQueue ?? 1000;
    this.approvalTtlMs = options.approvalTtlMs ?? 24 * 3_600_000;
    if (!(this.approvalTtlMs > 0)) throw new Error("approvalTtlMs must be greater than 0");
  }

  /** Starts the timer. The state is read on the first tick this process leads. Unref'd. */
  start(): void {
    if (this.timer !== undefined) return;
    this.timer = setInterval(() => void this.tick(), this.tickMs);
    this.timer.unref?.();
  }

  /** Stops the timer, lets steps in flight finish (each is bounded by its timeout), and saves. */
  async close(): Promise<void> {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
    await this.ticking;
    await this.idle();
    await this.save();
  }

  /** Resolves once no step is in flight. For tests and shutdown. */
  async idle(): Promise<void> {
    while (this.busy.size > 0) await Promise.all([...this.busy.values()]);
    await this.saving;
  }

  private isLeader(): boolean {
    try {
      return this.options.isLeader?.() ?? true;
    } catch {
      return false;
    }
  }

  private error(error: unknown): void {
    try {
      this.options.onError?.(error instanceof Error ? error : new Error(String(error)));
    } catch {
      /* a reporting hook that throws must not take the service with it */
    }
  }

  private event(event: Record<string, unknown>): void {
    try {
      this.options.onEvent?.({ kind: "playbook", ...event });
    } catch {
      /* as above */
    }
  }

  private drop(reason: DropReason): void {
    this.dropped.set(reason, (this.dropped.get(reason) ?? 0) + 1);
  }

  // --- the hit path ---------------------------------------------------------------------------

  /**
   * Considers one recorded incident. Synchronous, O(playbooks), never throws: the recording path
   * calls it for every incident. Suppressed incidents start nothing.
   */
  observe(hit: HoneypotHit): void {
    try {
      if (hit.suppressed !== undefined) return;
      const trigger = triggerHitOf(hit);
      if (!this.playbooks.some((playbook) => triggerMatches(playbook, trigger))) return;
      if (this.options.shared !== undefined) {
        this.options.shared.push(JSON.stringify({ t: "hit", hit: trigger }));
        return;
      }
      if (this.queue.length >= this.maxQueue) {
        this.drop("queue-full");
        return;
      }
      this.queue.push(trigger);
    } catch (err) {
      this.error(err);
    }
  }

  // --- the timer ------------------------------------------------------------------------------

  /** One pass: start queued triggers, advance runs that can move. Only where `isLeader` says. */
  tick(): Promise<void> {
    if (this.ticking !== undefined) return this.ticking;
    this.ticking = this.runTick()
      .catch((err: unknown) => this.error(err))
      .finally(() => {
        this.ticking = undefined;
      });
    return this.ticking;
  }

  private async runTick(): Promise<void> {
    if (!this.isLeader()) {
      // A follower keeps no runs of its own: when it leads again it reads them afresh.
      this.leading = false;
      return;
    }
    if (!this.leading) {
      this.leading = true;
      await this.load();
    }
    if (this.options.shared !== undefined) {
      const items = await this.options.shared.take(this.maxQueue).catch((err: unknown) => {
        this.error(err);
        return [] as string[];
      });
      for (const item of items) this.applyShared(item);
    }
    const now = this.clock.now();
    while (this.queue.length > 0) this.consider(this.queue.shift()!, now);
    this.sweep(now);
    for (const run of this.runs.values()) {
      if (this.busy.size >= this.maxConcurrent) break;
      if (FINISHED.has(run.status) || this.busy.has(run.id) || !this.ready(run, now)) continue;
      const work = this.advance(run)
        .catch((err: unknown) => this.error(err))
        .finally(() => {
          this.busy.delete(run.id);
          void this.save();
        });
      this.busy.set(run.id, work);
    }
    await this.save();
  }

  /** Whether a run has something to do now. */
  private ready(run: RunState, now: number): boolean {
    if (run.status === "approval") return false;
    const step = run.steps[run.cursor];
    if (step === undefined) return true;
    return step.wakeAt === undefined || step.wakeAt <= now;
  }

  /** Approvals that ran out, and dedup keys past their time. */
  private sweep(now: number): void {
    for (const run of this.runs.values()) {
      if (run.status !== "approval") continue;
      const step = run.steps[run.cursor];
      if (step === undefined || step.approvalExpiresAt === undefined || step.approvalExpiresAt > now) continue;
      step.status = "expired";
      step.finishedAt = now;
      this.recordStep(run, step, "failed", { reason: "nobody approved it in time" });
      this.finish(run, "expired", now, `step "${step.id}" waited ${Math.round(this.approvalTtlMs / 1000)}s for approval`);
    }
    for (const [key, until] of this.dedup) if (until <= now && !this.activeFor(key)) this.dedup.delete(key);
  }

  private activeFor(key: string): boolean {
    for (const run of this.runs.values()) if (run.dedupKey === key && !FINISHED.has(run.status)) return true;
    return false;
  }

  private applyShared(item: string): void {
    let parsed: { t?: unknown; hit?: unknown; run?: unknown; step?: unknown; decision?: unknown; actor?: unknown; note?: unknown };
    try {
      parsed = JSON.parse(item) as typeof parsed;
    } catch {
      return;
    }
    if (parsed.t === "hit" && parsed.hit !== null && typeof parsed.hit === "object") {
      const hit = asTriggerHit(parsed.hit);
      if (hit !== undefined) this.queue.push(hit);
      return;
    }
    const actor = parsed.actor as PolicyActor | undefined;
    if (actor === undefined || typeof actor !== "object" || typeof actor.name !== "string" || typeof parsed.run !== "string") return;
    const who: PolicyActor = { name: actor.name, distinct: actor.distinct === true, ...(typeof actor.why === "string" ? { why: actor.why } : {}) };
    const note = typeof parsed.note === "string" ? parsed.note : undefined;
    try {
      if (parsed.t === "cancel") this.cancel(parsed.run, who.name, note);
      else if (parsed.t === "decide" && typeof parsed.step === "string") {
        if (parsed.decision === "approve") this.approve(parsed.run, parsed.step, who, note);
        else if (parsed.decision === "reject") this.reject(parsed.run, parsed.step, who, note);
      }
    } catch (err) {
      // Refused at the leader: the operator log already has the refusal; the log line says why.
      if (!(err instanceof PlaybookRunError)) this.error(err);
      else this.event({ op: "decision-refused", run: parsed.run, by: who.name, reason: err.message });
    }
  }

  /** Starts a run of every playbook the incident matches, deduplicated and within the rate limit. */
  private consider(hit: PlaybookTriggerHit, now: number): void {
    for (const playbook of this.playbooks) {
      if (!triggerMatches(playbook, hit)) continue;
      const key = dedupKey(playbook, hit);
      const until = this.dedup.get(key);
      if ((until !== undefined && until > now) || this.activeFor(key)) {
        this.drop("deduplicated");
        continue;
      }
      this.starts = this.starts.filter((at) => at > now - 60_000);
      if (this.starts.length >= this.maxRunsPerMinute) {
        this.drop("rate-limited");
        continue;
      }
      let active = 0;
      for (const run of this.runs.values()) if (!FINISHED.has(run.status)) active += 1;
      if (active >= this.maxActive) {
        this.drop("active-full");
        continue;
      }
      this.starts.push(now);
      if (playbook.trigger.dedupSeconds > 0) {
        if (this.dedup.size >= MAX_DEDUP_KEYS) this.dedup.delete(this.dedup.keys().next().value!);
        this.dedup.set(key, now + playbook.trigger.dedupSeconds * 1000);
      }
      const run: RunState = {
        id: `pr-${randomBytes(6).toString("hex")}`,
        playbook: playbook.name,
        status: "queued",
        createdAt: now,
        updatedAt: now,
        dedupKey: key,
        trigger: hit,
        cursor: 0,
        steps: playbook.steps.map((step) => ({ id: step.id, kind: step.kind, status: "pending", attempts: 0, approvals: [] })),
      };
      this.runs.set(run.id, run);
      this.evict();
      this.dirty = true;
      this.oplog.record({ actor: "system", action: "playbook.run", target: playbook.name, detail: { run: run.id, phase: "started", incident: hit.id, ip: hit.ip, detectors: hit.detectors.slice(0, 8) } });
      this.event({ op: "started", playbook: playbook.name, run: run.id, incident: hit.id, ip: hit.ip });
    }
  }

  /** Finished runs past `maxRuns`, oldest first. */
  private evict(): void {
    let finished = 0;
    for (const run of this.runs.values()) if (FINISHED.has(run.status)) finished += 1;
    for (const [id, run] of this.runs) {
      if (finished <= this.maxRuns) break;
      if (!FINISHED.has(run.status)) continue;
      this.runs.delete(id);
      finished -= 1;
    }
  }

  // --- running steps --------------------------------------------------------------------------

  /** Runs steps until the run finishes, has to wait, or is cancelled. */
  private async advance(run: RunState): Promise<void> {
    const playbook = this.byName.get(run.playbook);
    if (playbook === undefined) {
      this.finish(run, "failed", this.clock.now(), `playbook "${run.playbook}" is no longer loaded`);
      return;
    }
    while (!FINISHED.has(run.status) && run.status !== "approval") {
      const now = this.clock.now();
      const step = run.steps[run.cursor];
      const definition = playbook.steps.find((candidate) => candidate.id === step?.id);
      if (step === undefined || definition === undefined) {
        this.finish(run, "completed", now);
        return;
      }
      if (step.wakeAt !== undefined && step.wakeAt > now) {
        run.status = "waiting";
        return;
      }
      if (step.status === "pending" && definition.onlyIf !== undefined) {
        const gate = run.steps.find((candidate) => candidate.id === definition.onlyIf);
        if (gate?.output?.["matched"] !== true) {
          step.status = "skipped";
          step.finishedAt = now;
          this.recordStep(run, step, "ok", { reason: `only_if "${definition.onlyIf}" did not hold` });
          run.cursor += 1;
          continue;
        }
      }
      if (definition.approval && step.approved !== true) {
        if (step.status !== "approval") {
          step.status = "approval";
          step.approvalExpiresAt = now + this.approvalTtlMs;
          run.status = "approval";
          run.updatedAt = now;
          this.dirty = true;
          this.recordStep(run, step, "ok", { state: "awaiting-approval", approversMin: this.approversMin, input: stepSummary(definition) });
          this.event({ op: "approval", playbook: run.playbook, run: run.id, step: step.id });
        }
        run.status = "approval";
        return;
      }
      await this.runStep(run, playbook, definition, step);
    }
  }

  private async runStep(run: RunState, playbook: Playbook, definition: PlaybookStep, step: StepState): Promise<void> {
    const now = this.clock.now();
    if (definition.kind === "wait") {
      if (step.status !== "waiting") {
        step.status = "waiting";
        step.startedAt = now;
        step.wakeAt = now + (definition.waitSeconds ?? 0) * 1000;
        run.status = "waiting";
        run.updatedAt = now;
        this.dirty = true;
        return;
      }
      step.status = "ok";
      step.wakeAt = undefined;
      step.finishedAt = now;
      step.output = { waitedSeconds: Math.round((now - (step.startedAt ?? now)) / 1000) };
      this.recordStep(run, step, "ok", { output: step.output });
      this.next(run, now);
      return;
    }
    if (definition.kind === "condition") {
      const outputs = Object.fromEntries(run.steps.map((candidate) => [candidate.id, candidate.output]));
      const result = evaluatePlaybookCondition(definition.condition!, run.trigger, outputs);
      step.status = "ok";
      step.startedAt = now;
      step.finishedAt = now;
      step.output = { matched: result.matched, value: result.value };
      this.recordStep(run, step, "ok", { input: stepSummary(definition), output: step.output });
      if (!result.matched && definition.condition!.otherwise === "stop") {
        run.cursor += 1;
        this.finish(run, "stopped", now, `condition "${step.id}" did not hold`);
        return;
      }
      this.next(run, now);
      return;
    }
    step.status = "running";
    step.startedAt ??= now;
    step.wakeAt = undefined;
    step.attempts += 1;
    run.status = "running";
    run.updatedAt = now;
    this.dirty = true;
    await this.save();
    let output: Record<string, unknown> | undefined;
    let failure: Error | undefined;
    try {
      output = await withDeadline(this.perform(run, playbook, definition), definition.timeoutSeconds * 1000, `step "${definition.id}"`);
    } catch (err) {
      failure = err instanceof Error ? err : new Error(String(err));
    }
    const done = this.clock.now();
    // Cancelled while it ran: the result is recorded on nothing.
    if (FINISHED.has(run.status)) return;
    if (failure === undefined) {
      step.status = "ok";
      step.finishedAt = done;
      step.error = undefined;
      step.output = output === undefined ? undefined : redactRecord(output);
      this.recordStep(run, step, "ok", { input: stepSummary(definition), ...(step.output !== undefined ? { output: step.output } : {}), attempts: step.attempts });
      this.next(run, done);
      return;
    }
    step.error = failure.message.slice(0, MAX_ERROR_CHARS);
    if (step.attempts <= definition.retries) {
      // Backed off: twice as long after each failure, from `retry_delay`.
      step.status = "pending";
      step.wakeAt = done + definition.retryDelaySeconds * 1000 * 2 ** (step.attempts - 1);
      run.status = "waiting";
      run.updatedAt = done;
      this.dirty = true;
      this.event({ op: "retry", playbook: run.playbook, run: run.id, step: step.id, attempt: step.attempts, error: step.error });
      return;
    }
    step.status = "failed";
    step.finishedAt = done;
    const key = `${run.playbook}|${definition.kind}`;
    this.stepFailures.set(key, (this.stepFailures.get(key) ?? 0) + 1);
    this.recordStep(run, step, "failed", { input: stepSummary(definition), error: step.error, attempts: step.attempts, onFailure: definition.onFailure });
    if (definition.onFailure === "continue") {
      this.next(run, done);
      return;
    }
    run.cursor += 1;
    if (definition.onFailure === "stop") {
      this.finish(run, "failed", done, `step "${step.id}" failed: ${step.error}`);
      return;
    }
    this.finish(run, "escalated", done, `step "${step.id}" failed: ${step.error}`);
    const view = this.view(run);
    if (this.effects.escalate === undefined) this.error(new Error(`playbook ${run.playbook}: run ${run.id} asked to escalate, and no escalation is configured`));
    else void this.effects.escalate(view).catch((err: unknown) => this.error(new Error(`playbook ${run.playbook}: escalating run ${run.id} failed: ${(err as Error).message}`)));
  }

  /** What one step does. Rejects when it cannot; the caller retries, times out and records. */
  private async perform(run: RunState, playbook: Playbook, step: PlaybookStep): Promise<Record<string, unknown> | undefined> {
    const hit = run.trigger;
    const fill = (text: string | undefined): string => fillPlaceholders(text ?? "", hit, { playbook: playbook.name, run: run.id });
    const by = `playbook:${playbook.name}`;
    const need = <K extends keyof PlaybookEffects>(name: K): NonNullable<PlaybookEffects[K]> => {
      const effect = this.effects[name];
      if (effect === undefined) throw new Error(`a ${step.kind} step needs ${String(name)}, which this service was not given`);
      return effect as NonNullable<PlaybookEffects[K]>;
    };
    switch (step.kind) {
      case "enrich":
        return await need("enrich")(hit.ip, { reputation: step.reputation === true, timeoutMs: step.timeoutSeconds * 1000 });
      case "case": {
        if (step.caseAction === "open") {
          if (run.caseId !== undefined) return { caseId: run.caseId };
          const opened = await need("openCase")({ title: fill(step.title), severity: step.severity ?? "medium", owner: step.owner, group: step.group, tags: step.tags ?? [] }, { id: hit.id, tenant: hit.tenant, at: hit.at }, by);
          run.caseId = opened.caseId;
          return { caseId: opened.caseId };
        }
        if (run.caseId === undefined) throw new Error("this run has no case: the step that opens it did not run");
        if (step.caseAction === "comment") await need("commentCase")(run.caseId, fill(step.text), by);
        else
          await need("updateCase")(
            run.caseId,
            {
              ...(step.severity !== undefined ? { severity: step.severity } : {}),
              ...(step.status !== undefined ? { status: step.status } : {}),
              ...(step.owner !== undefined ? { owner: fill(step.owner) } : {}),
              ...(step.group !== undefined ? { group: fill(step.group) } : {}),
              ...(step.tags !== undefined ? { tags: step.tags } : {}),
            },
            by,
          );
        return { caseId: run.caseId };
      }
      case "block":
        return { address: hit.ip, ...(await need("nominateBlock")(hit.ip, by, fill(step.text))) };
      case "page": {
        const page = need("page");
        const key = `hackerpot-${createKey(`playbook:${run.id}:${step.id}`)}`;
        const sent: string[] = [];
        for (const sink of step.sinks ?? []) {
          await page(sink, key, { title: fill(step.title), hit, playbook: playbook.name, run: run.id });
          sent.push(sink);
        }
        return { sinks: sent, key };
      }
      case "annotate":
        await need("annotate")(hit, fill(step.text), by);
        return { incident: hit.id };
      case "webhook": {
        const body = JSON.stringify({
          type: "playbook-step",
          playbook: playbook.name,
          run: run.id,
          step: step.id,
          incident: { id: hit.id, at: hit.at, ip: hit.ip, method: hit.method, path: hit.path, detectors: hit.detectors, totalScore: hit.totalScore, proof: hit.proof, ...(hit.tenant !== undefined ? { tenant: hit.tenant } : {}), ...(hit.site !== undefined ? { site: hit.site } : {}) },
          steps: Object.fromEntries(run.steps.filter((candidate) => candidate.output !== undefined).map((candidate) => [candidate.id, candidate.output])),
          ...(run.caseId !== undefined ? { caseId: run.caseId } : {}),
        });
        const answer = await need("webhook")(step.url!, step.secret, body, step.timeoutSeconds * 1000);
        return { status: answer.status };
      }
      default:
        return undefined;
    }
  }

  private next(run: RunState, now: number): void {
    run.cursor += 1;
    run.status = "running";
    run.updatedAt = now;
    this.dirty = true;
  }

  private finish(run: RunState, outcome: (typeof PLAYBOOK_RUN_OUTCOMES)[number], now: number, reason?: string): void {
    run.status = outcome;
    run.finishedAt = now;
    run.updatedAt = now;
    if (reason !== undefined) run.reason = reason.slice(0, MAX_ERROR_CHARS);
    for (const step of run.steps) if (step.status === "pending" || step.status === "waiting" || step.status === "approval") step.wakeAt = undefined;
    this.dirty = true;
    const key = `${run.playbook}|${outcome}`;
    this.outcomes.set(key, (this.outcomes.get(key) ?? 0) + 1);
    const failed = outcome === "failed" || outcome === "escalated" || outcome === "interrupted" || outcome === "expired";
    this.oplog.record({ actor: "system", action: "playbook.run", target: run.playbook, outcome: failed ? "failed" : "ok", detail: { run: run.id, phase: "finished", status: outcome, ...(run.reason !== undefined ? { reason: run.reason } : {}), steps: run.steps.map((step) => `${step.id}:${step.status}`) } });
    this.event({ op: "finished", playbook: run.playbook, run: run.id, status: outcome, ...(run.reason !== undefined ? { reason: run.reason } : {}) });
    this.evict();
  }

  private recordStep(run: RunState, step: StepState, outcome: "ok" | "failed", detail: Record<string, unknown>): void {
    this.dirty = true;
    this.oplog.record({ actor: "system", action: "playbook.step", target: run.playbook, outcome, detail: redactRecord({ run: run.id, step: step.id, kind: step.kind, status: step.status, ...detail }) });
  }

  // --- the routes' side -----------------------------------------------------------------------

  private findRun(id: string): RunState {
    const run = this.runs.get(id);
    if (run === undefined) throw new PlaybookRunError(404, `no playbook run "${id.slice(0, 64)}"`);
    return run;
  }

  /** Approves the step a run is waiting on. With enough approvals the run goes on at the next tick. */
  approve(runId: string, stepId: string, actor: PolicyActor, note?: string): PlaybookRunView {
    const run = this.findRun(runId);
    const name = cleanName(actor.name);
    const refuse = (status: 403 | 409, message: string): never => {
      this.oplog.record({ actor: name || "unknown", action: "playbook.approve", target: run.playbook, outcome: "refused", detail: { run: runId, step: stepId, reason: message } });
      throw new PlaybookRunError(status, message);
    };
    const step = run.steps[run.cursor];
    if (run.status !== "approval" || step === undefined || step.id !== stepId || step.status !== "approval") refuse(409, `run ${runId} is not waiting for approval of step "${stepId.slice(0, 64)}"`);
    if (name === "") refuse(403, "this approval cannot be attributed to anybody, so it is refused");
    if (!actor.distinct) refuse(403, `${actor.why ?? `"${name}" may be several people`}, so nobody could tell this approval from another's; approve with a named management key`);
    if (step!.approvals.some((approval) => nameKey(approval.by) === nameKey(name))) refuse(403, `${name} has already approved this step; it needs a different person`);
    const now = this.clock.now();
    step!.approvals.push({ by: name, at: now });
    run.updatedAt = now;
    this.dirty = true;
    this.oplog.record({ actor: name, action: "playbook.approve", target: run.playbook, detail: { run: runId, step: stepId, approvals: step!.approvals.length, of: this.approversMin, ...(note ? { note: cleanNote(note) } : {}) } });
    if (step!.approvals.length >= this.approversMin) {
      step!.approved = true;
      step!.status = "pending";
      step!.approvalExpiresAt = undefined;
      run.status = "queued";
      this.event({ op: "approved", playbook: run.playbook, run: runId, step: stepId, by: step!.approvals.map((approval) => approval.by) });
    }
    void this.save();
    return this.view(run);
  }

  /** Rejects the step a run is waiting on. The run ends `rejected`; nothing after it runs. */
  reject(runId: string, stepId: string, actor: PolicyActor, note?: string): PlaybookRunView {
    const run = this.findRun(runId);
    const name = cleanName(actor.name);
    const step = run.steps[run.cursor];
    if (run.status !== "approval" || step === undefined || step.id !== stepId) {
      this.oplog.record({ actor: name || "unknown", action: "playbook.reject", target: run.playbook, outcome: "refused", detail: { run: runId, step: stepId, reason: "not waiting for approval" } });
      throw new PlaybookRunError(409, `run ${runId} is not waiting for approval of step "${stepId.slice(0, 64)}"`);
    }
    if (name === "") throw new PlaybookRunError(403, "this rejection cannot be attributed to anybody, so it is refused");
    const now = this.clock.now();
    step.status = "rejected";
    step.finishedAt = now;
    this.oplog.record({ actor: name, action: "playbook.reject", target: run.playbook, detail: { run: runId, step: stepId, ...(note ? { note: cleanNote(note) } : {}) } });
    this.finish(run, "rejected", now, `step "${stepId}" rejected by ${name}${note ? `: ${cleanNote(note)}` : ""}`);
    void this.save();
    return this.view(run);
  }

  /** Cancels a run that has not finished. A step in flight finishes, and its result is discarded. */
  cancel(runId: string, actor: string, reason?: string): PlaybookRunView {
    const run = this.findRun(runId);
    const name = cleanName(actor) || "unknown";
    if (FINISHED.has(run.status)) throw new PlaybookRunError(409, `run ${runId} has already finished (${run.status})`);
    const now = this.clock.now();
    const step = run.steps[run.cursor];
    if (step !== undefined && !["ok", "failed", "skipped"].includes(step.status)) {
      step.status = "cancelled";
      step.finishedAt = now;
    }
    this.oplog.record({ actor: name, action: "playbook.cancel", target: run.playbook, detail: { run: runId, ...(reason ? { reason: cleanNote(reason) } : {}) } });
    this.finish(run, "cancelled", now, `cancelled by ${name}${reason ? `: ${cleanNote(reason)}` : ""}`);
    void this.save();
    return this.view(run);
  }

  /**
   * A decision taken on a replica that does not lead: sent to the leader through the shared
   * queue, where it is checked and recorded exactly as if it had been made there. False when
   * there is no shared queue (this replica must decide itself).
   */
  forward(item: { t: "decide"; run: string; step: string; decision: "approve" | "reject"; actor: PolicyActor; note?: string | undefined } | { t: "cancel"; run: string; actor: PolicyActor; note?: string | undefined }): boolean {
    if (this.options.shared === undefined || this.isLeader()) return false;
    this.options.shared.push(JSON.stringify(item));
    return true;
  }

  /** Re-reads the runs the leader saved, on a replica that does not lead. Does nothing on the leader. */
  async refresh(): Promise<void> {
    if (this.isLeader() || this.options.state === undefined) return;
    this.runs.clear();
    this.dedup.clear();
    await this.load();
  }

  /** True when this replica runs playbooks now. */
  get leader(): boolean {
    return this.isLeader();
  }

  view(run: RunState): PlaybookRunView {
    const out: PlaybookRunView = {
      id: run.id,
      playbook: run.playbook,
      status: run.status,
      createdAt: iso(run.createdAt)!,
      updatedAt: iso(run.updatedAt)!,
      trigger: { ...run.trigger, detectors: [...run.trigger.detectors], tags: [...run.trigger.tags] },
      cursor: run.cursor,
      steps: run.steps.map((step) => {
        const shown: PlaybookStepView = { id: step.id, kind: step.kind, status: step.status, attempts: step.attempts, approvals: step.approvals.map((approval) => ({ by: approval.by, at: iso(approval.at)! })) };
        if (step.startedAt !== undefined) shown.startedAt = iso(step.startedAt)!;
        if (step.finishedAt !== undefined) shown.finishedAt = iso(step.finishedAt)!;
        if (step.wakeAt !== undefined) shown.wakeAt = iso(step.wakeAt)!;
        if (step.approvalExpiresAt !== undefined) shown.approvalExpiresAt = iso(step.approvalExpiresAt)!;
        if (step.output !== undefined) shown.output = step.output;
        if (step.error !== undefined) shown.error = step.error;
        return shown;
      }),
    };
    if (run.finishedAt !== undefined) out.finishedAt = iso(run.finishedAt)!;
    if (run.reason !== undefined) out.reason = run.reason;
    if (run.caseId !== undefined) out.caseId = run.caseId;
    return out;
  }

  /** One run. */
  getRun(id: string): PlaybookRunView {
    return this.view(this.findRun(id));
  }

  /** Runs, newest first, filtered by playbook and status (`active` for every unfinished one). */
  listRuns(query: { playbook?: string | undefined; status?: string | undefined; limit?: number | undefined } = {}): PlaybookRunView[] {
    const limit = Math.max(1, Math.min(query.limit ?? 100, 1000));
    const out: PlaybookRunView[] = [];
    for (const run of [...this.runs.values()].reverse()) {
      if (query.playbook !== undefined && run.playbook !== query.playbook) continue;
      if (query.status === "active" ? FINISHED.has(run.status) : query.status !== undefined && run.status !== query.status) continue;
      out.push(this.view(run));
      if (out.length >= limit) break;
    }
    return out;
  }

  /** The loaded playbooks, with their run counts by outcome. */
  listPlaybooks(): PlaybookView[] {
    return this.playbooks.map((playbook) => ({
      name: playbook.name,
      description: playbook.description,
      enabled: playbook.enabled,
      origin: playbook.origin,
      trigger: { ...playbook.trigger },
      steps: playbook.steps.map((step) => ({ id: step.id, kind: step.kind, approval: step.approval, timeoutSeconds: step.timeoutSeconds, retries: step.retries, onFailure: step.onFailure, ...(step.onlyIf !== undefined ? { onlyIf: step.onlyIf } : {}), summary: stepSummary(step) })),
      runs: Object.fromEntries([...this.outcomes].filter(([key]) => key.startsWith(`${playbook.name}|`)).map(([key, count]) => [key.slice(playbook.name.length + 1), count])),
    }));
  }

  /** What a run of one playbook for `hit` would do, with no side effects. */
  dryRun(name: string, hit: HoneypotHit, outputs?: Record<string, Record<string, unknown>>): PlaybookDryRun {
    const playbook = this.byName.get(name);
    if (playbook === undefined) throw new PlaybookRunError(404, `no playbook "${name.slice(0, 64)}"`);
    return dryRunPlaybook(playbook, triggerHitOf(hit), outputs);
  }

  /** Counts, for `/metrics` and the summary line. */
  counters(): { active: number; pendingApprovals: number; runs: Record<string, number>; stepFailures: Record<string, number>; dropped: Record<string, number> } {
    let active = 0;
    let pendingApprovals = 0;
    for (const run of this.runs.values()) {
      if (!FINISHED.has(run.status)) active += 1;
      if (run.status === "approval") pendingApprovals += 1;
    }
    return { active, pendingApprovals, runs: Object.fromEntries(this.outcomes), stepFailures: Object.fromEntries(this.stepFailures), dropped: Object.fromEntries(this.dropped) };
  }

  /** The Prometheus series, appended to `/metrics`. Labels are playbook names (validated) and our own words. */
  metricsText(): string {
    const c = this.counters();
    const lines: string[] = [];
    const series = (name: string, type: "counter" | "gauge", help: string, rows: Array<[string, number]>): void => {
      lines.push(`# HELP hackerpot_playbook_${name} ${help}`, `# TYPE hackerpot_playbook_${name} ${type}`);
      for (const [labels, value] of rows) lines.push(`hackerpot_playbook_${name}${labels} ${value}`);
    };
    const runRows: Array<[string, number]> = [];
    for (const playbook of this.playbooks) for (const outcome of PLAYBOOK_RUN_OUTCOMES) runRows.push([`{playbook="${playbook.name}",outcome="${outcome}"}`, c.runs[`${playbook.name}|${outcome}`] ?? 0]);
    series("runs_total", "counter", "Playbook runs finished, by playbook and outcome.", runRows);
    series(
      "step_failures_total",
      "counter",
      "Playbook steps that failed after their retries, by playbook and step kind.",
      Object.entries(c.stepFailures).map(([key, count]) => {
        const [playbook, kind] = key.split("|");
        return [`{playbook="${playbook}",kind="${kind}"}`, count] as [string, number];
      }),
    );
    series("active_runs", "gauge", "Playbook runs not yet finished.", [["", c.active]]);
    series("pending_approvals", "gauge", "Playbook steps waiting for approval.", [["", c.pendingApprovals]]);
    series("triggers_dropped_total", "counter", "Incidents that matched a playbook and started no run, by reason.", DROP_REASONS.map((reason) => [`{reason="${reason}"}`, c.dropped[reason] ?? 0]));
    series("leader", "gauge", "1 when this replica runs playbooks.", [["", this.isLeader() ? 1 : 0]]);
    return `${lines.join("\n")}\n`;
  }

  // --- state between restarts -----------------------------------------------------------------

  private async save(): Promise<void> {
    const backend = this.options.state;
    if (backend === undefined || !this.dirty || !this.isLeader()) return;
    if (this.saving !== undefined) {
      await this.saving;
      if (!this.dirty) return;
    }
    this.dirty = false;
    const doc = { version: 1, savedAt: new Date(this.clock.now()).toISOString(), runs: [...this.runs.values()], dedup: [...this.dedup.entries()] };
    this.saving = backend
      .save(JSON.stringify(doc))
      .catch((err: unknown) => {
        this.dirty = true;
        this.error(new Error(`playbook state could not be written: ${(err as Error).message}`));
      })
      .finally(() => {
        this.saving = undefined;
      });
    await this.saving;
  }

  private async load(): Promise<void> {
    const backend = this.options.state;
    if (backend === undefined) return;
    let text: string | undefined;
    try {
      text = await backend.load();
    } catch (err) {
      this.error(new Error(`playbook state could not be read (${(err as Error).message}); starting with no runs`));
      return;
    }
    if (text === undefined || text === "") return;
    if (text.length > MAX_STATE_BYTES) {
      this.error(new Error(`playbook state is larger than ${MAX_STATE_BYTES} bytes; starting with no runs`));
      return;
    }
    let doc: { version?: unknown; runs?: unknown; dedup?: unknown };
    try {
      doc = JSON.parse(text) as typeof doc;
    } catch {
      this.error(new Error("playbook state is not JSON; starting with no runs"));
      return;
    }
    if (doc === null || typeof doc !== "object" || doc.version !== 1) {
      this.error(new Error("playbook state is not a version 1 state file; starting with no runs"));
      return;
    }
    const now = this.clock.now();
    const leading = this.isLeader();
    for (const raw of Array.isArray(doc.runs) ? doc.runs : []) {
      const run = asRun(raw);
      if (run === undefined || this.runs.has(run.id)) continue;
      // Only the leader settles what a restart cut short; a follower shows the runs as saved.
      if (leading && !FINISHED.has(run.status)) this.resume(run, now);
      this.runs.set(run.id, run);
    }
    for (const item of Array.isArray(doc.dedup) ? doc.dedup : []) {
      if (!Array.isArray(item) || typeof item[0] !== "string" || typeof item[1] !== "number" || item[1] <= now) continue;
      if (this.dedup.size < MAX_DEDUP_KEYS) this.dedup.set(item[0], item[1]);
    }
    this.evict();
  }

  /** A run that was not finished when the state was saved. */
  private resume(run: RunState, now: number): void {
    if (!this.byName.has(run.playbook)) {
      this.finish(run, "interrupted", now, `playbook "${run.playbook}" is no longer loaded`);
      return;
    }
    const step = run.steps[run.cursor];
    if (step === undefined || step.status !== "running") return;
    if (this.options.resumeInFlight === true) {
      // The attempt that was cut short still counts against the step's retries.
      step.status = "pending";
      run.status = "queued";
      this.dirty = true;
      this.event({ op: "resumed", playbook: run.playbook, run: run.id, step: step.id });
      return;
    }
    step.status = "interrupted";
    step.finishedAt = now;
    this.recordStep(run, step, "failed", { reason: "the process stopped while this step ran; whether it took effect is unknown" });
    run.cursor += 1;
    this.finish(run, "interrupted", now, `step "${step.id}" was running when the process stopped`);
  }
}

/** 24 hex characters, stable for one run's step: a retry finds the alert the first attempt opened. */
function createKey(text: string): string {
  return createHash("sha256").update(text).digest("hex").slice(0, 24);
}

function asTriggerHit(raw: unknown): PlaybookTriggerHit | undefined {
  if (raw === null || typeof raw !== "object") return undefined;
  const h = raw as Record<string, unknown>;
  if (typeof h["id"] !== "string" || typeof h["ip"] !== "string" || typeof h["at"] !== "string") return undefined;
  const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((item): item is string => typeof item === "string").slice(0, 32) : []);
  const optional = (key: string): Record<string, string> => (typeof h[key] === "string" ? { [key]: h[key] as string } : {});
  return {
    id: h["id"].slice(0, 128),
    at: h["at"].slice(0, 64),
    ip: h["ip"].slice(0, 64),
    method: typeof h["method"] === "string" ? h["method"].slice(0, 16) : "",
    path: typeof h["path"] === "string" ? h["path"].slice(0, 256) : "",
    ...optional("fingerprint"),
    detectors: strings(h["detectors"]),
    score: typeof h["score"] === "number" ? h["score"] : 0,
    totalScore: typeof h["totalScore"] === "number" ? h["totalScore"] : 0,
    proof: h["proof"] === true,
    ...optional("rule"),
    action: typeof h["action"] === "string" ? h["action"].slice(0, 64) : "",
    honeytoken: h["honeytoken"] === true,
    ...optional("tenant"),
    ...optional("site"),
    tags: strings(h["tags"]),
  };
}

const RUN_STATUSES: ReadonlySet<string> = new Set(["queued", "running", "waiting", "approval", ...PLAYBOOK_RUN_OUTCOMES]);
const STEP_STATUSES: ReadonlySet<string> = new Set(["pending", "running", "waiting", "approval", "ok", "failed", "skipped", "rejected", "expired", "cancelled", "interrupted"]);

function asRun(raw: unknown): RunState | undefined {
  if (raw === null || typeof raw !== "object") return undefined;
  const r = raw as Record<string, unknown>;
  if (typeof r["id"] !== "string" || typeof r["playbook"] !== "string" || typeof r["status"] !== "string" || !RUN_STATUSES.has(r["status"])) return undefined;
  if (typeof r["createdAt"] !== "number" || typeof r["cursor"] !== "number" || !Array.isArray(r["steps"])) return undefined;
  const trigger = asTriggerHit(r["trigger"]);
  if (trigger === undefined) return undefined;
  const num = (value: unknown): number | undefined => (typeof value === "number" && Number.isFinite(value) ? value : undefined);
  const steps: StepState[] = [];
  for (const item of r["steps"].slice(0, 64)) {
    if (item === null || typeof item !== "object") return undefined;
    const s = item as Record<string, unknown>;
    if (typeof s["id"] !== "string" || typeof s["kind"] !== "string" || typeof s["status"] !== "string" || !STEP_STATUSES.has(s["status"])) return undefined;
    steps.push({
      id: s["id"],
      kind: s["kind"] as StepState["kind"],
      status: s["status"] as PlaybookStepStatus,
      attempts: num(s["attempts"]) ?? 0,
      startedAt: num(s["startedAt"]),
      finishedAt: num(s["finishedAt"]),
      wakeAt: num(s["wakeAt"]),
      approvals: Array.isArray(s["approvals"]) ? s["approvals"].filter((a): a is { by: string; at: number } => a !== null && typeof a === "object" && typeof (a as { by?: unknown }).by === "string" && typeof (a as { at?: unknown }).at === "number") : [],
      approvalExpiresAt: num(s["approvalExpiresAt"]),
      approved: s["approved"] === true ? true : undefined,
      output: s["output"] !== null && typeof s["output"] === "object" ? (s["output"] as Record<string, unknown>) : undefined,
      error: typeof s["error"] === "string" ? s["error"].slice(0, MAX_ERROR_CHARS) : undefined,
    });
  }
  return {
    id: r["id"],
    playbook: r["playbook"],
    status: r["status"] as PlaybookRunStatus,
    createdAt: r["createdAt"],
    updatedAt: num(r["updatedAt"]) ?? r["createdAt"],
    finishedAt: num(r["finishedAt"]),
    dedupKey: typeof r["dedupKey"] === "string" ? r["dedupKey"] : "",
    trigger,
    cursor: Math.max(0, Math.min(r["cursor"], steps.length)),
    steps,
    reason: typeof r["reason"] === "string" ? r["reason"] : undefined,
    caseId: typeof r["caseId"] === "string" ? r["caseId"] : undefined,
  };
}

/**
 * Runs kept in a file, written atomically with mode 0600.
 * @experimental
 */
export function filePlaybookState(path: string): PlaybookStateBackend {
  return {
    async load() {
      try {
        return await readFile(path, "utf8");
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
        throw new Error(`${path}: ${(err as NodeJS.ErrnoException).code ?? "error"}`);
      }
    },
    async save(text) {
      await mkdir(dirname(path), { recursive: true });
      const tmp = `${path}.${process.pid}.tmp`;
      await writeFile(tmp, text, { mode: 0o600 });
      await chmod(tmp, 0o600).catch(() => undefined);
      await rename(tmp, path);
    },
  };
}

/**
 * The Redis commands shared playbook state uses. An ioredis client satisfies it; so does a test double.
 * @experimental
 */
export interface PlaybookRedisClient {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<unknown>;
  rpush(key: string, ...values: string[]): Promise<number>;
  ltrim(key: string, start: number, stop: number): Promise<unknown>;
  lpop(key: string, count: number): Promise<string[] | null>;
}

/**
 * Runs kept in one Redis key, and the queue every replica's incidents and decisions reach the
 * leader through, for `[cluster]`.
 * @experimental
 */
export function redisPlaybookShared(client: PlaybookRedisClient, keyPrefix: string, maxQueue: number, onError: (error: Error) => void): { state: PlaybookStateBackend; queue: PlaybookSharedQueue } {
  const stateKey = `${keyPrefix}playbooks:state`;
  const queueKey = `${keyPrefix}playbooks:queue`;
  return {
    state: {
      async load() {
        return (await client.get(stateKey)) ?? undefined;
      },
      async save(text) {
        await client.set(stateKey, text);
      },
    },
    queue: {
      push(item) {
        // Trimmed from the front, so a leader that is gone for a while finds the newest work.
        client
          .rpush(queueKey, item)
          .then((length) => (length > maxQueue ? client.ltrim(queueKey, -maxQueue, -1) : undefined))
          .catch((err: unknown) => onError(new Error(`playbook queue: ${(err as Error).message}`)));
      },
      async take(max) {
        return (await client.lpop(queueKey, max)) ?? [];
      },
    },
  };
}
