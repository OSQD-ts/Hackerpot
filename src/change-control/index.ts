import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { systemClock, type Clock } from "../internal/clock.js";
import { NO_OPERATOR_LOG, type OperatorAction, type OperatorLog } from "../oplog.js";
import { CHANGE_AREA_DEFINITIONS, protectedAreas, type ChangeArea } from "./areas.js";
import { canonicalJson, diffConfigTrees, type ConfigDiffEntry } from "./diff.js";

export { CHANGE_AREAS, CHANGE_AREA_DEFINITIONS, areaOfParsedPath, protectedAreas, type ChangeArea, type ChangeAreaDefinition } from "./areas.js";
export { canonicalJson, classifyConfigDiff, diffConfigTrees, formatClassifiedDiff, MAX_DIFF_ENTRIES, type ClassifiedDiffEntry, type ConfigDiffEntry, type DiffClass } from "./diff.js";

/**
 * Four-eyes approval for the risky parts of a configuration file.
 *
 * A reload used to apply whatever the file said to every part that could take it live, and a
 * restart applied the rest: one person with write access to the file and a shell to send SIGHUP
 * could add a management key, switch pseudonymisation off, or point block push at a new list,
 * and the operator log would record that it happened, not that anybody else agreed. With
 * `[change_control]` on, a reload or a start that changes a protected area does not apply that
 * area. The change is held as a pending change, the rest of the file applies as before, and the
 * area keeps its last approved values until a second person approves.
 *
 * The hold works on the parsed TOML, before the schema reads it: the approved tables of each
 * changed area are put back where the file changed them, and the result is validated and built
 * like any file. Nothing downstream knows a hold happened, so no part of the service can apply a
 * held value by accident, at a reload or at a start.
 *
 * The state (the approved values of every protected area, the pending changes and the recent
 * decisions) is one JSON file, written whole and renamed into place, mode 0600. It holds the
 * protected tables as the file wrote them, credentials included where the file has them in
 * clear: it is as sensitive as the config file, and lives beside it.
 */

/** @experimental */
export type ChangeStatus = "pending" | "approved" | "rejected" | "expired" | "superseded" | "withdrawn";

/**
 * Who changed it, as far as anybody can tell. The file does not say who edited it: a change
 * starts with the file's hash only, and the person who made it may claim it with a note.
 * @experimental
 */
export interface ChangeProposer {
  name: string;
  note?: string | undefined;
  at: string;
}

/** @experimental */
export interface ChangeApproval {
  by: string;
  at: string;
  note?: string | undefined;
  /** The proposer approved their own change under `break_glass`. */
  breakGlass?: true;
}

/** @experimental */
export interface ChangeDecision {
  status: Exclude<ChangeStatus, "pending">;
  by: string;
  at: string;
  note?: string | undefined;
}

/**
 * A change as the API and the CLI show it. The proposed values themselves stay in the state
 * file; `diff` shows them, redacted.
 * @experimental
 */
export interface ChangeView {
  id: string;
  status: ChangeStatus;
  areas: ChangeArea[];
  proposedAt: string;
  expiresAt: string;
  /** SHA-256 of the config file's text when the change was proposed. */
  fileHash: string;
  /** The config file. */
  source: string;
  proposer?: ChangeProposer | undefined;
  approvals: ChangeApproval[];
  /** Approvals it needs in all: `approvers_min`, and one more while nobody has claimed it. */
  approvalsNeeded: number;
  decision?: ChangeDecision | undefined;
  diff: ConfigDiffEntry[];
}

interface StoredChange extends Omit<ChangeView, "approvalsNeeded"> {
  /** The proposed raw values of the changed areas' paths, by dotted path. Absent path: unset. */
  values: Record<string, unknown>;
}

interface ApprovedState {
  /** Raw values of every protected path, by dotted path. Absent path: unset in the file. */
  values: Record<string, unknown>;
  /** The areas these values were approved for. An area listed later adopts the file's values. */
  areas: ChangeArea[];
  at: string;
  /** The change that put the latest values here, or `baseline`. */
  change: string;
}

interface StateFile {
  version: 1;
  approved?: ApprovedState | undefined;
  changes: StoredChange[];
}

/**
 * A refusal with the HTTP status a route answers it with.
 * @experimental
 */
export class ChangeControlError extends Error {
  constructor(
    readonly status: 400 | 403 | 404 | 409,
    message: string,
  ) {
    super(message);
    this.name = "ChangeControlError";
  }
}

/**
 * Who is deciding, and whether the name is one person. Same shape as `PolicyActor`.
 * @experimental
 */
export interface ChangeActor {
  name: string;
  distinct: boolean;
  why?: string | undefined;
  /** The request was admitted through a time-limited grant rather than the identity's own scopes. */
  grant?: string | undefined;
}

/** @experimental */
export interface ChangeControlOptions {
  statePath: string;
  /** Areas from `[change_control] areas`; `change_control` is added. */
  areas: readonly string[];
  approversMin?: number;
  pendingTtlMs?: number;
  alertAfterMs?: number;
  breakGlass?: boolean;
  operatorLog?: OperatorLog;
  clock?: Clock;
  onError?: (error: Error) => void;
  /** Loud notices: a start holding values, a change proposed. `engine.warn` fits. */
  onNotice?: (message: string) => void;
}

/** What `plan` makes of one read of the file. @experimental */
export interface ChangePlan {
  /** The file with the approved values of every held area put back. */
  raw: Record<string, unknown>;
  /** Areas the file changes that keep their approved values. */
  held: ChangeArea[];
  /** The pending change holding them. Set once `commit` has run. */
  change?: ChangeView | undefined;
  /** First read with change control on: the file's values became the approved ones. */
  baseline: boolean;
  /** Records the plan: proposes, supersedes or withdraws. Call once the result has validated. */
  commit(actor: string): ChangeView | undefined;
}

/** Decided changes kept in the state file, for the API's listing and the restart message. */
const MAX_DECIDED = 100;
const MAX_NOTE_CHARS = 500;
const MAX_NAME_CHARS = 128;
const SWEEP_MS = 30_000;

const cleanNote = (note: string | undefined): string | undefined => {
  const text = (note ?? "").replace(/\s+/g, " ").trim();
  return text === "" ? undefined : text.slice(0, MAX_NOTE_CHARS);
};
const nameKey = (name: string): string => name.trim().toLowerCase();

const isTable = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof Date);

/** The value at a path of the parsed TOML, or undefined. */
function pick(raw: Record<string, unknown>, path: readonly string[]): unknown {
  let node: unknown = raw;
  for (const key of path) {
    if (!isTable(node)) return undefined;
    node = node[key];
  }
  return node;
}

/** A copy of `raw` with `value` at `path` (removed when undefined), copying only the tables on the way. */
function place(raw: Record<string, unknown>, path: readonly string[], value: unknown): Record<string, unknown> {
  const [head, ...rest] = path;
  if (head === undefined) return raw;
  const copy = { ...raw };
  if (rest.length === 0) {
    if (value === undefined) delete copy[head];
    else copy[head] = value;
    return copy;
  }
  const child = isTable(raw[head]) ? (raw[head] as Record<string, unknown>) : undefined;
  if (child === undefined && value === undefined) return raw;
  copy[head] = place(child ?? {}, rest, value);
  return copy;
}

/** Plain JSON of a TOML value: dates become their text, as they would after a round trip through the state file. */
const plain = (value: unknown): unknown => (value === undefined ? undefined : JSON.parse(JSON.stringify(value)) as unknown);

/**
 * The change controller. One per process, built at startup from `[change_control]` (or from the
 * approved values when the file no longer enables it, see `openChangeControl`).
 * @experimental
 */
export class ChangeControl {
  readonly areas: ChangeArea[];
  readonly approversMin: number;
  readonly pendingTtlMs: number;
  readonly alertAfterMs: number;
  readonly breakGlass: boolean;
  readonly statePath: string;
  private state: StateFile = { version: 1, changes: [] };
  private readonly clock: Clock;
  private oplog: OperatorLog;
  /** Entries made before the operator log exists (the first read of the file at startup). */
  private readonly early: OperatorAction[] = [];
  private oplogAttached = false;
  private timer: ReturnType<typeof setInterval> | undefined;
  private onApproved: ((change: ChangeView, actor: ChangeActor) => void) | undefined;

  constructor(private readonly options: ChangeControlOptions) {
    this.areas = protectedAreas(options.areas);
    this.approversMin = options.approversMin ?? 1;
    if (!Number.isInteger(this.approversMin) || this.approversMin < 1) throw new Error(`approversMin must be a whole number of at least 1, got ${this.approversMin}`);
    this.pendingTtlMs = options.pendingTtlMs ?? 7 * 86_400_000;
    this.alertAfterMs = options.alertAfterMs ?? 86_400_000;
    this.breakGlass = options.breakGlass === true;
    this.statePath = options.statePath;
    this.clock = options.clock ?? systemClock;
    this.oplog = options.operatorLog ?? NO_OPERATOR_LOG;
    this.oplogAttached = options.operatorLog !== undefined;
    this.load();
  }

  /** Whether approved values exist yet: false before the first read of the file. */
  get hasBaseline(): boolean {
    return this.state.approved !== undefined;
  }

  /** Attaches the operator log, writing the entries made before it existed. */
  attachOperatorLog(oplog: OperatorLog): void {
    this.oplog = oplog;
    this.oplogAttached = true;
    for (const entry of this.early.splice(0)) oplog.record(entry);
  }

  /** Called once a change has its approvals, so the service can read the file again and apply it. */
  whenApproved(callback: (change: ChangeView, actor: ChangeActor) => void): void {
    this.onApproved = callback;
  }

  private record(action: OperatorAction): void {
    if (this.oplogAttached) this.oplog.record(action);
    else if (this.early.length < 50) this.early.push(action);
  }

  private notice(message: string): void {
    try {
      this.options.onNotice?.(message);
    } catch {
      /* a notice hook that throws must not undo a decision already made */
    }
  }

  private now(): string {
    return new Date(this.clock.now()).toISOString();
  }

  private load(): void {
    if (!existsSync(this.statePath)) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(this.statePath, "utf8"));
    } catch (err) {
      // Starting without the approved values would adopt whatever the file says now: the one
      // thing this exists to prevent. Refused, with the way out in the message.
      throw new Error(`[change_control] state_path ${this.statePath} cannot be read (${(err as Error).message}); restore it from a backup, or move it aside to adopt the file's values as approved (break-glass, recorded in the operator log)`);
    }
    if (!isTable(parsed) || parsed["version"] !== 1 || !Array.isArray(parsed["changes"])) {
      throw new Error(`[change_control] state_path ${this.statePath} is not a change-control state file`);
    }
    this.state = parsed as unknown as StateFile;
  }

  private persist(): void {
    const temporary = `${this.statePath}.${process.pid}.tmp`;
    try {
      mkdirSync(dirname(this.statePath), { recursive: true });
      writeFileSync(temporary, `${JSON.stringify(this.state)}\n`, { encoding: "utf8", mode: 0o600 });
      renameSync(temporary, this.statePath);
    } catch (err) {
      this.options.onError?.(new Error(`[change_control] could not write ${this.statePath}: ${(err as Error).message}; the decision holds in memory until the process ends`));
    }
  }

  /** Every raw path of the areas in force, with its area. */
  private paths(areas: readonly ChangeArea[] = this.areas): Array<{ area: ChangeArea; path: readonly string[]; key: string }> {
    return areas.flatMap((area) => CHANGE_AREA_DEFINITIONS[area].raw.map((path) => ({ area, path, key: path.join(".") })));
  }

  private valuesOf(raw: Record<string, unknown>, areas: readonly ChangeArea[] = this.areas): Record<string, unknown> {
    const values: Record<string, unknown> = {};
    for (const { path, key } of this.paths(areas)) {
      const value = plain(pick(raw, path));
      if (value !== undefined) values[key] = value;
    }
    return values;
  }

  private areaKey(values: Record<string, unknown>, area: ChangeArea): string {
    return canonicalJson(CHANGE_AREA_DEFINITIONS[area].raw.map((path) => values[path.join(".")] ?? null));
  }

  private stored(id: string): StoredChange {
    const change = this.state.changes.find((entry) => entry.id === id);
    if (change === undefined) throw new ChangeControlError(404, `no change ${id}`);
    return change;
  }

  private view(change: StoredChange): ChangeView {
    const { values: _values, ...rest } = change;
    return { ...rest, approvalsNeeded: this.approvalsNeeded(change) };
  }

  private approvalsNeeded(change: Pick<StoredChange, "proposer">): number {
    // Nobody claimed it, so nobody can say the approver is not its author: one more approval.
    return this.approversMin + (change.proposer === undefined ? 1 : 0);
  }

  /** The pending change, if any. There is at most one: a newer file supersedes it. */
  pending(): ChangeView | undefined {
    const change = this.state.changes.find((entry) => entry.status === "pending");
    return change !== undefined ? this.view(change) : undefined;
  }

  /** Every change kept, newest first. */
  list(): ChangeView[] {
    return [...this.state.changes].reverse().map((change) => this.view(change));
  }

  get(id: string): ChangeView {
    return this.view(this.stored(id));
  }

  /** For `/metrics`: pending changes, how long the oldest has waited, how many are past `alert_after`. */
  stats(now: number = this.clock.now()): { pending: number; oldestPendingSeconds: number; overdue: number; held: number } {
    const pending = this.state.changes.filter((change) => change.status === "pending");
    const ages = pending.map((change) => Math.max(0, now - Date.parse(change.proposedAt)));
    return {
      pending: pending.length,
      oldestPendingSeconds: ages.length > 0 ? Math.floor(Math.max(...ages) / 1000) : 0,
      overdue: ages.filter((age) => age >= this.alertAfterMs).length,
      held: pending.reduce((sum, change) => sum + change.areas.length, 0),
    };
  }

  /**
   * What one read of the file comes to: the file with every changed protected area put back to
   * its approved values, and which areas those are. Pure until `commit`.
   */
  plan(raw: Record<string, unknown>, text: string, source: string): ChangePlan {
    const fileHash = createHash("sha256").update(text).digest("hex");
    const proposed = this.valuesOf(raw);
    const approved = this.state.approved;
    if (approved === undefined) {
      return {
        raw,
        held: [],
        baseline: true,
        commit: (actor) => {
          this.state.approved = { values: proposed, areas: [...this.areas], at: this.now(), change: "baseline" };
          this.persist();
          this.record({ actor, action: "change.baseline", target: source, detail: { areas: this.areas, fileHash } });
          this.notice(`[change_control] no approved values yet: adopted ${source} as approved for ${this.areas.join(", ")}; from now on a change to them waits for a second person`);
          return undefined;
        },
      };
    }
    // An area protected now but not when the values were approved adopts the file's values.
    const adopted = this.areas.filter((area) => !approved.areas.includes(area));
    const changed = this.areas.filter((area) => !adopted.includes(area) && this.areaKey(proposed, area) !== this.areaKey(approved.values, area));
    let spliced = raw;
    for (const { path, key } of this.paths(changed)) spliced = place(spliced, path, approved.values[key]);
    const changedValues: Record<string, unknown> = {};
    for (const { key } of this.paths(changed)) if (proposed[key] !== undefined) changedValues[key] = proposed[key];
    const plan: ChangePlan = {
      raw: spliced,
      held: changed,
      baseline: false,
      commit: (actor) => {
        if (adopted.length > 0) {
          for (const { key } of this.paths(adopted)) {
            if (proposed[key] !== undefined) approved.values[key] = proposed[key];
            else delete approved.values[key];
          }
          approved.areas = [...new Set([...approved.areas, ...adopted])];
          this.record({ actor, action: "change.baseline", target: source, detail: { areas: adopted, fileHash } });
        }
        const result = this.propose(changed, changedValues, approved, { fileHash, source, actor });
        plan.change = result;
        this.persist();
        return result;
      },
    };
    return plan;
  }

  /** Opens, keeps, supersedes or withdraws the pending change for what the file now says. */
  private propose(areas: ChangeArea[], values: Record<string, unknown>, approved: ApprovedState, meta: { fileHash: string; source: string; actor: string }): ChangeView | undefined {
    const current = this.state.changes.find((entry) => entry.status === "pending");
    const sameAs = (change: StoredChange): boolean => canonicalJson(change.areas) === canonicalJson(areas) && canonicalJson(change.values) === canonicalJson(values);
    if (areas.length === 0) {
      if (current !== undefined) this.decide(current, "withdrawn", "system", "the file no longer changes a protected area");
      return undefined;
    }
    if (current !== undefined && sameAs(current)) return this.view(current);
    // The same values were rejected last time: holding them again is right, asking again is not.
    const last = [...this.state.changes].reverse().find((entry) => entry.status !== "pending" && entry.status !== "superseded" && entry.status !== "withdrawn");
    if (current === undefined && last !== undefined && last.status === "rejected" && sameAs(last)) {
      this.notice(`[change_control] ${meta.source} still carries change ${last.id} to ${areas.join(", ")}, which was rejected; those areas keep their approved values. Put the file back, or make a new change.`);
      return this.view(last);
    }
    if (current !== undefined) this.decide(current, "superseded", "system", "the file changed again before it was decided");
    const now = this.clock.now();
    const before: Record<string, unknown> = {};
    const after: Record<string, unknown> = {};
    for (const { key } of this.paths(areas)) {
      if (approved.values[key] !== undefined) before[key] = approved.values[key];
      if (values[key] !== undefined) after[key] = values[key];
    }
    const diff = this.paths(areas).flatMap(({ key }) => diffConfigTrees(before[key], after[key], key));
    const change: StoredChange = {
      id: `ch_${randomBytes(6).toString("hex")}`,
      status: "pending",
      areas,
      proposedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + this.pendingTtlMs).toISOString(),
      fileHash: meta.fileHash,
      source: meta.source,
      approvals: [],
      diff,
      values,
    };
    this.state.changes.push(change);
    this.trim();
    this.record({ actor: meta.actor, action: "change.propose", target: change.id, detail: { areas, fileHash: meta.fileHash, source: meta.source, changed: diff.map((entry) => entry.path).slice(0, 50) } });
    this.notice(`[change_control] ${meta.source} changes ${areas.join(", ")}: held as change ${change.id} until a second person approves (hackerpot changes approve ${change.id}); those areas keep their approved values`);
    return this.view(change);
  }

  private trim(): void {
    const decided = this.state.changes.filter((entry) => entry.status !== "pending");
    if (decided.length <= MAX_DECIDED) return;
    const drop = new Set(decided.slice(0, decided.length - MAX_DECIDED));
    this.state.changes = this.state.changes.filter((entry) => !drop.has(entry));
  }

  private decide(change: StoredChange, status: ChangeDecision["status"], by: string, note: string | undefined): void {
    change.status = status;
    change.decision = { status, by, at: this.now(), ...(note !== undefined ? { note } : {}) };
    const action = status === "approved" ? "change.approve" : status === "expired" ? "change.expire" : "change.reject";
    this.record({ actor: by, action, target: change.id, detail: { areas: change.areas, status, ...(note !== undefined ? { note } : {}) } });
  }

  private pendingOrRefuse(id: string): StoredChange {
    const change = this.stored(id);
    if (change.status !== "pending") throw new ChangeControlError(409, `change ${id} is ${change.status}, not pending`);
    if (Date.parse(change.expiresAt) <= this.clock.now()) {
      this.decide(change, "expired", "system", undefined);
      this.persist();
      throw new ChangeControlError(409, `change ${id} expired at ${change.expiresAt}`);
    }
    return change;
  }

  private refuseIndistinct(actor: ChangeActor, verb: string): void {
    if (!actor.distinct) throw new ChangeControlError(403, `cannot ${verb} as "${actor.name}": ${actor.why ?? "that name is shared"}`);
  }

  /**
   * Puts a name to a change: the person who edited the file says so, with a note. From then on
   * that name cannot approve it, and one approval less is needed than for an unclaimed change.
   */
  claim(id: string, actor: ChangeActor, note?: string): ChangeView {
    this.refuseIndistinct(actor, "claim a change");
    const change = this.pendingOrRefuse(id);
    if (change.approvals.some((approval) => nameKey(approval.by) === nameKey(actor.name))) throw new ChangeControlError(409, `${actor.name} already approved change ${id}, so cannot also be its proposer`);
    if (change.proposer !== undefined && nameKey(change.proposer.name) !== nameKey(actor.name)) throw new ChangeControlError(409, `change ${id} was already claimed by ${change.proposer.name}`);
    const cleaned = cleanNote(note);
    change.proposer = { name: actor.name.slice(0, MAX_NAME_CHARS), at: this.now(), ...(cleaned !== undefined ? { note: cleaned } : {}) };
    this.persist();
    this.record({ actor: actor.name, action: "change.propose", target: id, detail: { claimed: true, areas: change.areas, ...(cleaned !== undefined ? { note: cleaned } : {}), ...(actor.grant !== undefined ? { grant: actor.grant } : {}) } });
    return this.view(change);
  }

  /**
   * Approves a pending change. The proposer cannot, unless `break_glass` is on and they say why;
   * a name that is not provably one person cannot either. With enough approvals the change's
   * values become the approved ones and `whenApproved` runs.
   */
  approve(id: string, actor: ChangeActor, note?: string, options: { breakGlass?: boolean } = {}): ChangeView {
    this.refuseIndistinct(actor, "approve");
    const change = this.pendingOrRefuse(id);
    const cleaned = cleanNote(note);
    const own = change.proposer !== undefined && nameKey(change.proposer.name) === nameKey(actor.name);
    if (own && !(options.breakGlass === true && this.breakGlass)) {
      throw new ChangeControlError(403, this.breakGlass ? `${actor.name} proposed change ${id}; another person approves it, or approve it as break-glass with a reason` : `${actor.name} proposed change ${id}, so another person must approve it`);
    }
    if (own && cleaned === undefined) throw new ChangeControlError(400, "a break-glass approval needs a note saying why");
    if (options.breakGlass === true && !own) throw new ChangeControlError(400, "break-glass is only for approving your own change; approve it normally");
    if (change.approvals.some((approval) => nameKey(approval.by) === nameKey(actor.name))) throw new ChangeControlError(409, `${actor.name} already approved change ${id}`);
    change.approvals.push({ by: actor.name.slice(0, MAX_NAME_CHARS), at: this.now(), ...(cleaned !== undefined ? { note: cleaned } : {}), ...(own ? { breakGlass: true as const } : {}) });
    const complete = own || change.approvals.length >= this.approvalsNeeded(change);
    if (!complete) {
      this.persist();
      this.record({ actor: actor.name, action: "change.approve", target: id, detail: { areas: change.areas, approvals: change.approvals.length, needed: this.approvalsNeeded(change), ...(actor.grant !== undefined ? { grant: actor.grant } : {}) } });
      return this.view(change);
    }
    const approved = this.state.approved;
    if (approved !== undefined) {
      for (const { key } of this.paths(change.areas)) {
        if (change.values[key] !== undefined) approved.values[key] = change.values[key];
        else delete approved.values[key];
      }
      approved.at = this.now();
      approved.change = change.id;
    }
    change.status = "approved";
    change.decision = { status: "approved", by: actor.name, at: this.now(), ...(cleaned !== undefined ? { note: cleaned } : {}) };
    this.persist();
    this.record({
      actor: actor.name,
      action: "change.approve",
      target: id,
      detail: { areas: change.areas, approvedBy: change.approvals.map((approval) => approval.by), ...(own ? { breakGlass: true } : {}), ...(actor.grant !== undefined ? { grant: actor.grant } : {}) },
    });
    if (own) this.notice(`[change_control] change ${id} was approved by its own proposer ${actor.name} as break-glass: ${cleaned ?? ""}`);
    const view = this.view(change);
    try {
      this.onApproved?.(view, actor);
    } catch (err) {
      this.options.onError?.(err as Error);
    }
    return view;
  }

  /** Rejects a pending change. Anyone with the scope may, the proposer included: withdrawing is always allowed. */
  reject(id: string, actor: ChangeActor, note?: string): ChangeView {
    const change = this.pendingOrRefuse(id);
    this.decide(change, "rejected", actor.name, cleanNote(note));
    this.persist();
    return this.view(change);
  }

  /** Expires pending changes past their time. Returns how many. */
  sweep(now: number = this.clock.now()): number {
    let expired = 0;
    for (const change of this.state.changes) {
      if (change.status === "pending" && Date.parse(change.expiresAt) <= now) {
        this.decide(change, "expired", "system", undefined);
        this.notice(`[change_control] change ${change.id} to ${change.areas.join(", ")} expired unapproved; those areas keep their approved values, and the next reload proposes the file's values again`);
        expired += 1;
      }
    }
    if (expired > 0) this.persist();
    return expired;
  }

  startTimers(): void {
    if (this.timer !== undefined) return;
    this.timer = setInterval(() => {
      try {
        this.sweep();
      } catch (err) {
        this.options.onError?.(err as Error);
      }
    }, SWEEP_MS);
    this.timer.unref?.();
  }

  close(): void {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
  }
}

/**
 * Whether a state file says change control was on when its values were last approved. A file
 * that drops `[change_control]` (or sets `enabled = false`) is itself a change to a protected
 * area, so a start reads this before believing it.
 * @experimental
 */
export function approvedChangeControl(statePath: string): Record<string, unknown> | undefined {
  if (!existsSync(statePath)) return undefined;
  try {
    const state = JSON.parse(readFileSync(statePath, "utf8")) as StateFile;
    const section = state.approved?.values["change_control"];
    return isTable(section) && section["enabled"] === true ? section : undefined;
  } catch {
    // Unreadable: the controller's own load refuses it with the full message.
    return { enabled: true };
  }
}
