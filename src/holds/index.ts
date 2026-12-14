/**
 * Legal holds: named sets of captured hits that nothing may delete or rewrite until the hold is
 * lifted.
 *
 * A honeypot's records become evidence the day somebody decides to act on them: a referral to
 * law enforcement, an abuse complaint that turns into litigation, an internal investigation.
 * From that day the ordinary deletion machinery is the danger. Retention sweeps the hits at 30
 * days as the privacy notice promised, the file store prunes its oldest archives, a data-subject
 * erasure request arrives from the very address under investigation, and an object-store
 * lifecycle rule expires the archived copy. Each of those is correct on its own and wrong for
 * the records under a hold.
 *
 * A hold names hits by a selector:
 *
 * - `ips`: source addresses (with pseudonymisation on, the address's tokens are matched too, so
 *   a hold is set with the address the investigator has, not the token the store holds);
 * - `from` / `to`: a time range on the hit's timestamp, inclusive;
 * - `case`: an explicit case (`src/triage/cases.ts`), whose incidents, implicit-case addresses
 *   and actor fingerprints are copied into the hold when it is set;
 * - `query`: a fingerprint, detector, sensor, site or tenant, as `HitQuery` filters them.
 *
 * Every constraint given must match (a hold on `ips` with a `from` holds that address's hits
 * from then on); within `ips`, and within a case's members, any one matching is enough.
 *
 * The check every deletion path makes is `HoldCheck.isHeld(hit)`, synchronous, over the holds in
 * memory: the memory store's expiry, the file store's archive pruning, the Redis and
 * Elasticsearch sweeps, the archive tier's expiry and privacy erasure and rekey all go through
 * it. A store added later (Postgres, ClickHouse) calls the same predicate from its own sweep, or
 * pushes `active()` down into its query when it can express the selectors, and keeps what it
 * cannot express.
 *
 * Holds are kept in one JSON file, written whole through a temporary file and renamed, and read
 * again when it changes, so replicas sharing a volume agree. Lifted and expired holds stay in the
 * file for the record; only active holds are consulted.
 */
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import net from "node:net";
import type { HoneypotHit } from "../types.js";
import type { OperatorLog } from "../oplog.js";
import { canonicalAddress, type Pseudonymizer } from "../privacy/pseudonym.js";

/**
 * The format tag of the holds file.
 * @experimental
 */
export const HOLDS_FILE_FORMAT = "hackerpot-holds/1";

/**
 * Most holds one file keeps, active, lifted and expired together. Past it a new hold is refused
 * until old records are moved out of the file by hand: a hold is a legal record, so it is never
 * dropped on its own.
 * @experimental
 */
export const MAX_HOLDS = 10_000;

/**
 * Most addresses, incidents or case members one hold names.
 * @experimental
 */
export const MAX_HOLD_MEMBERS = 10_000;

/** Longest reason kept. A reason is a ticket number and a sentence, not a brief. */
const MAX_REASON = 1000;

/**
 * The non-address filters a hold can carry: the subset of `HitQuery` that names something.
 * @experimental
 */
export interface HoldQuery {
  fingerprint?: string;
  detector?: string;
  sensor?: string;
  site?: string;
  tenant?: string;
}

/**
 * The members of an explicit case, copied when the hold is set.
 * @experimental
 */
export interface HoldCaseMembers {
  id: string;
  /** Incident (hit) ids. */
  incidents: string[];
  /** Addresses of the case's implicit `ip:` members. */
  ips: string[];
  /** Fingerprints of the case's implicit `actor:` members. */
  actors: string[];
}

/**
 * What a hold covers. At least one constraint is required.
 * @experimental
 */
export interface HoldSelector {
  ips?: string[];
  /** ISO-8601, inclusive. */
  from?: string;
  /** ISO-8601, inclusive. */
  to?: string;
  case?: HoldCaseMembers;
  /** Incident ids named directly. */
  incidents?: string[];
  query?: HoldQuery;
}

/**
 * One hold, as stored and as the routes answer it.
 * @experimental
 */
export interface LegalHold {
  /** `h_` and 16 lowercase hex characters. */
  id: string;
  reason: string;
  /** Who set it: a management key's name, `cli`, a person. */
  by: string;
  /** ISO-8601. */
  at: string;
  /** ISO-8601; after it the hold no longer applies. Absent: until lifted. */
  expiresAt?: string;
  selector: HoldSelector;
  liftedAt?: string;
  liftedBy?: string;
  liftReason?: string;
}

/**
 * A hold's state now.
 * @experimental
 */
export type HoldState = "active" | "lifted" | "expired";

/**
 * A hold with its state, as listed.
 * @experimental
 */
export interface HoldView extends LegalHold {
  state: HoldState;
}

/**
 * An active hold with its selector compiled, for a store that pushes the check into its own
 * query. `ips` already holds every form an address may be stored under (its tokens included).
 * @experimental
 */
export interface ActiveHold {
  id: string;
  ips: ReadonlySet<string> | undefined;
  fromMs: number | undefined;
  toMs: number | undefined;
  incidents: ReadonlySet<string> | undefined;
  /** A case's members: a hit is in the case when any one of these matches. */
  caseMembers: { incidents: ReadonlySet<string>; ips: ReadonlySet<string>; actors: ReadonlySet<string> } | undefined;
  query: HoldQuery | undefined;
}

/**
 * The check every deletion path makes. Small on purpose: a store written later (Postgres,
 * ClickHouse) takes this, calls `isHeld` on each candidate row in its sweep, or translates
 * `active()` into its own `NOT (…)` clause and keeps every row a hold it cannot translate might
 * cover.
 * @experimental
 */
export interface HoldCheck {
  /** True when an active hold covers this hit. Never throws. */
  isHeld(hit: HoneypotHit): boolean;
  /** True when any hold is active: lets a sweep skip the per-hit check entirely. */
  hasActive(): boolean;
  /** The active holds, compiled. */
  active(): readonly ActiveHold[];
  /** The ids of the active holds that name this address directly (in `ips` or as a case member). */
  holdsNaming(ip: string): string[];
}

/**
 * A check that holds nothing, for code built without holds.
 * @experimental
 */
export const NO_HOLDS: HoldCheck = { isHeld: () => false, hasActive: () => false, active: () => [], holdsNaming: () => [] };

/**
 * Thrown for a request a hold refuses (an erasure of held data) or a hold that cannot be set,
 * with the HTTP status a route answers.
 * @experimental
 */
export class HoldError extends Error {
  override name = "HoldError";
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/**
 * Whether one hit matches one compiled hold.
 * @experimental
 */
export function matchesHold(hold: ActiveHold, hit: HoneypotHit): boolean {
  if (hold.ips !== undefined && !hold.ips.has(hit.ip)) return false;
  if (hold.fromMs !== undefined || hold.toMs !== undefined) {
    const at = Date.parse(hit.timestamp);
    // A timestamp that will not parse cannot be shown to be outside the range: kept.
    if (!Number.isNaN(at)) {
      if (hold.fromMs !== undefined && at < hold.fromMs) return false;
      if (hold.toMs !== undefined && at > hold.toMs) return false;
    }
  }
  if (hold.incidents !== undefined && !hold.incidents.has(hit.id)) return false;
  if (hold.caseMembers !== undefined) {
    const m = hold.caseMembers;
    const inCase = m.incidents.has(hit.id) || m.ips.has(hit.ip) || (hit.fingerprint !== undefined && m.actors.has(hit.fingerprint));
    if (!inCase) return false;
  }
  const q = hold.query;
  if (q !== undefined) {
    if (q.fingerprint !== undefined && hit.fingerprint !== q.fingerprint) return false;
    if (q.detector !== undefined && !hit.detections.some((d) => d.detector === q.detector)) return false;
    if (q.sensor !== undefined && hit.sensor?.id !== q.sensor) return false;
    if (q.site !== undefined && hit.sensor?.site !== q.site) return false;
    if (q.tenant !== undefined && hit.sensor?.tenant !== q.tenant) return false;
  }
  return true;
}

/** @experimental */
export interface HoldServiceOptions {
  /** The holds file. Empty: holds live in memory only (tests, a library user who persists them elsewhere). */
  path: string;
  /** With pseudonymisation on: an address in a hold also matches its tokens. */
  pseudonymizer?: Pseudonymizer | undefined;
  /** `hold.set` and `hold.lift` are recorded here. */
  operatorLog?: OperatorLog | undefined;
  /** Reads a case's members when a hold names one. Without it a case hold is refused. */
  caseMembers?: ((id: string) => Promise<Omit<HoldCaseMembers, "id"> | undefined>) | undefined;
  /** Told when an active hold changes, so the archive tier can place or release its object holds. */
  onChange?: ((change: { kind: "set" | "lift"; hold: LegalHold }) => void) | undefined;
  now?: () => number;
}

/** @experimental */
export interface SetHoldRequest {
  reason: string;
  by: string;
  /** ISO-8601 or epoch ms. */
  expiresAt?: string | undefined;
  ips?: readonly string[] | undefined;
  from?: string | undefined;
  to?: string | undefined;
  caseId?: string | undefined;
  incidents?: readonly string[] | undefined;
  query?: HoldQuery | undefined;
}

interface HoldsFile {
  format: typeof HOLDS_FILE_FORMAT;
  holds: LegalHold[];
}

const isoOrUndefined = (value: string | undefined, what: string): string | undefined => {
  if (value === undefined || value === "") return undefined;
  const at = Date.parse(value);
  if (!Number.isFinite(at)) throw new HoldError(400, `${what} "${value.slice(0, 64)}" is not a date`);
  return new Date(at).toISOString();
};

const QUERY_KEYS = ["fingerprint", "detector", "sensor", "site", "tenant"] as const;

/**
 * The holds, kept in a file and checked in memory. See the module comment.
 * @experimental
 */
export class HoldService implements HoldCheck {
  private holds: LegalHold[] = [];
  private compiled: ActiveHold[] = [];
  /** When the compiled list next needs rebuilding because a hold expires. */
  private nextExpiry = Infinity;
  private mtimeMs = 0;
  private readonly now: () => number;

  constructor(private readonly options: HoldServiceOptions) {
    this.now = options.now ?? Date.now;
    this.load();
  }

  /** Reads the file again when it changed since the last read (another replica, a restore). */
  refresh(): void {
    if (this.options.path === "" || !existsSync(this.options.path)) return;
    let changed: boolean;
    try {
      changed = statSync(this.options.path).mtimeMs !== this.mtimeMs;
    } catch {
      // A file mid-replace: the next refresh reads it.
      return;
    }
    if (!changed) return;
    const before = new Map(this.holds.map((hold) => [hold.id, hold]));
    this.load();
    // Changes another writer made (`hackerpot holds set` beside a running service, a replica on
    // the same volume) reach this process's operator log too, attributed to whoever made them.
    for (const hold of this.holds) {
      const old = before.get(hold.id);
      if (old === undefined) {
        this.options.operatorLog?.record({ actor: hold.by, action: "hold.set", target: hold.id, detail: { reason: hold.reason.slice(0, 200), ...describeSelector(hold.selector), source: "file" } });
        this.announce("set", hold);
      } else if (old.liftedAt === undefined && hold.liftedAt !== undefined) {
        this.options.operatorLog?.record({ actor: hold.liftedBy ?? "unknown", action: "hold.lift", target: hold.id, detail: { heldSince: hold.at, source: "file" } });
        this.announce("lift", hold);
      }
    }
  }

  private load(): void {
    const path = this.options.path;
    if (path === "" || !existsSync(path)) {
      this.holds = [];
      this.compile();
      return;
    }
    let doc: HoldsFile;
    try {
      doc = JSON.parse(readFileSync(path, "utf8")) as HoldsFile;
    } catch (err) {
      // Never "no holds" for a file that is there and unreadable: that would release everything.
      throw new Error(`the holds file "${path}" cannot be read: ${(err as Error).message}`);
    }
    if (doc === null || typeof doc !== "object" || doc.format !== HOLDS_FILE_FORMAT || !Array.isArray(doc.holds)) throw new Error(`the holds file "${path}" is not a ${HOLDS_FILE_FORMAT} file`);
    this.holds = doc.holds.filter((hold) => typeof hold?.id === "string" && hold.selector !== null && typeof hold.selector === "object");
    this.mtimeMs = statSync(path).mtimeMs;
    this.compile();
  }

  private save(): void {
    const path = this.options.path;
    if (path === "") return;
    mkdirSync(dirname(path), { recursive: true });
    const temp = `${path}.${process.pid}.tmp`;
    writeFileSync(temp, `${JSON.stringify({ format: HOLDS_FILE_FORMAT, holds: this.holds } satisfies HoldsFile, null, 2)}\n`, { mode: 0o600 });
    renameSync(temp, path);
    this.mtimeMs = statSync(path).mtimeMs;
  }

  private stateOf(hold: LegalHold, now: number): HoldState {
    if (hold.liftedAt !== undefined) return "lifted";
    if (hold.expiresAt !== undefined && Date.parse(hold.expiresAt) <= now) return "expired";
    return "active";
  }

  /** Every form an address may be stored under: itself, and its tokens when pseudonymising. */
  private forms(values: readonly string[]): Set<string> {
    const out = new Set<string>();
    for (const value of values) {
      out.add(value);
      if (this.options.pseudonymizer && net.isIP(value) !== 0) for (const token of this.options.pseudonymizer.allPseudonyms(value)) out.add(token);
    }
    return out;
  }

  private compile(): void {
    const now = this.now();
    this.nextExpiry = Infinity;
    this.compiled = [];
    for (const hold of this.holds) {
      if (this.stateOf(hold, now) !== "active") continue;
      if (hold.expiresAt !== undefined) this.nextExpiry = Math.min(this.nextExpiry, Date.parse(hold.expiresAt));
      const s = hold.selector;
      this.compiled.push({
        id: hold.id,
        ips: s.ips !== undefined ? this.forms(s.ips) : undefined,
        fromMs: s.from !== undefined ? Date.parse(s.from) : undefined,
        toMs: s.to !== undefined ? Date.parse(s.to) : undefined,
        incidents: s.incidents !== undefined ? new Set(s.incidents) : undefined,
        caseMembers: s.case !== undefined ? { incidents: new Set(s.case.incidents), ips: this.forms(s.case.ips), actors: new Set(s.case.actors) } : undefined,
        query: s.query,
      });
    }
  }

  private current(): ActiveHold[] {
    if (this.now() >= this.nextExpiry) this.compile();
    return this.compiled;
  }

  isHeld(hit: HoneypotHit): boolean {
    try {
      for (const hold of this.current()) if (matchesHold(hold, hit)) return true;
      return false;
    } catch {
      // A hit too damaged to compare cannot be shown to be outside every hold.
      return this.compiled.length > 0;
    }
  }

  hasActive(): boolean {
    return this.current().length > 0;
  }

  active(): readonly ActiveHold[] {
    return this.current();
  }

  holdsNaming(ip: string): string[] {
    const forms = this.forms([canonicalAddress(ip)]);
    const out: string[] = [];
    for (const hold of this.current()) {
      const named = [...forms].some((form) => hold.ips?.has(form) === true || hold.caseMembers?.ips.has(form) === true);
      if (named) out.push(hold.id);
    }
    return out;
  }

  /** Every hold, newest first, with its state; `state` narrows the list. */
  list(state?: HoldState): HoldView[] {
    const now = this.now();
    return this.holds
      .map((hold) => ({ ...hold, state: this.stateOf(hold, now) }))
      .filter((hold) => state === undefined || hold.state === state)
      .reverse();
  }

  get(id: string): HoldView | undefined {
    const hold = this.holds.find((h) => h.id === id);
    return hold === undefined ? undefined : { ...hold, state: this.stateOf(hold, this.now()) };
  }

  /** Sets a hold. Throws `HoldError` (400) for a request that names nothing or names it badly. */
  async set(request: SetHoldRequest): Promise<HoldView> {
    this.refresh();
    const reason = (request.reason ?? "").trim();
    if (reason === "") throw new HoldError(400, "a hold needs a reason: the matter, ticket or order it is kept for");
    if (this.holds.length >= MAX_HOLDS) throw new HoldError(409, `the holds file already keeps ${MAX_HOLDS} holds; archive old lifted holds out of it first`);
    const selector: HoldSelector = {};
    if (request.ips !== undefined && request.ips.length > 0) {
      if (request.ips.length > MAX_HOLD_MEMBERS) throw new HoldError(400, `a hold names at most ${MAX_HOLD_MEMBERS} addresses`);
      selector.ips = [...new Set(request.ips.map((value) => {
        const ip = canonicalAddress(String(value).trim());
        // A token is accepted as it is: an investigator may only have what the store shows.
        if (net.isIP(ip) === 0 && !/^ph:[A-Za-z0-9:./~_-]{1,200}$/.test(ip)) throw new HoldError(400, `"${String(value).slice(0, 64)}" is not an IP address`);
        return ip;
      }))];
    }
    const from = isoOrUndefined(request.from, "from");
    const to = isoOrUndefined(request.to, "to");
    if (from !== undefined) selector.from = from;
    if (to !== undefined) selector.to = to;
    if (from !== undefined && to !== undefined && Date.parse(from) > Date.parse(to)) throw new HoldError(400, "from is after to");
    if (request.incidents !== undefined && request.incidents.length > 0) {
      if (request.incidents.length > MAX_HOLD_MEMBERS) throw new HoldError(400, `a hold names at most ${MAX_HOLD_MEMBERS} incidents`);
      selector.incidents = [...new Set(request.incidents.map(String))];
    }
    if (request.caseId !== undefined && request.caseId !== "") {
      if (!this.options.caseMembers) throw new HoldError(400, "a hold on a case needs case management ([cases] enabled = true)");
      const members = await this.options.caseMembers(request.caseId);
      if (members === undefined) throw new HoldError(404, `no case "${request.caseId.slice(0, 64)}"`);
      const cap = <T>(values: T[]): T[] => values.slice(0, MAX_HOLD_MEMBERS);
      selector.case = { id: request.caseId, incidents: cap(members.incidents), ips: cap(members.ips.map(canonicalAddress)), actors: cap(members.actors) };
    }
    if (request.query !== undefined) {
      const query: HoldQuery = {};
      for (const key of QUERY_KEYS) {
        const value = request.query[key];
        if (typeof value === "string" && value !== "") query[key] = value.slice(0, 256);
      }
      if (Object.keys(query).length > 0) selector.query = query;
    }
    if (Object.keys(selector).length === 0) throw new HoldError(400, "a hold must name what it holds: ips, from/to, case, incidents or query");
    const expiresAt = isoOrUndefined(request.expiresAt, "expires");
    if (expiresAt !== undefined && Date.parse(expiresAt) <= this.now()) throw new HoldError(400, "expires is in the past");
    const hold: LegalHold = { id: `h_${randomBytes(8).toString("hex")}`, reason: reason.slice(0, MAX_REASON), by: request.by || "unknown", at: new Date(this.now()).toISOString(), selector, ...(expiresAt !== undefined ? { expiresAt } : {}) };
    this.holds.push(hold);
    try {
      this.save();
    } catch (err) {
      this.holds.pop();
      throw new Error(`the hold could not be written: ${(err as Error).message}`);
    }
    this.compile();
    this.options.operatorLog?.record({ actor: hold.by, action: "hold.set", target: hold.id, detail: { reason: hold.reason.slice(0, 200), ...describeSelector(selector), ...(expiresAt !== undefined ? { expiresAt } : {}) } });
    this.announce("set", hold);
    return { ...hold, state: "active" };
  }

  /** Lifts a hold. Throws `HoldError` 404 for an unknown id and 409 for one already lifted. */
  lift(id: string, by: string, reason?: string): HoldView {
    this.refresh();
    const hold = this.holds.find((h) => h.id === id);
    if (hold === undefined) throw new HoldError(404, `no hold "${id.slice(0, 64)}"`);
    if (hold.liftedAt !== undefined) throw new HoldError(409, `hold ${id} was lifted at ${hold.liftedAt} by ${hold.liftedBy ?? "unknown"}`);
    const lifted: LegalHold = { ...hold, liftedAt: new Date(this.now()).toISOString(), liftedBy: by || "unknown", ...(reason !== undefined && reason.trim() !== "" ? { liftReason: reason.trim().slice(0, MAX_REASON) } : {}) };
    const index = this.holds.indexOf(hold);
    this.holds[index] = lifted;
    try {
      this.save();
    } catch (err) {
      this.holds[index] = hold;
      throw new Error(`the hold could not be written: ${(err as Error).message}`);
    }
    this.compile();
    this.options.operatorLog?.record({ actor: lifted.liftedBy!, action: "hold.lift", target: id, detail: { ...(lifted.liftReason !== undefined ? { reason: lifted.liftReason.slice(0, 200) } : {}), heldSince: hold.at } });
    this.announce("lift", lifted);
    return { ...lifted, state: "lifted" };
  }

  private announce(kind: "set" | "lift", hold: LegalHold): void {
    try {
      this.options.onChange?.({ kind, hold });
    } catch {
      // A failing listener must not undo a recorded hold.
    }
  }

  /** Counts by state, for `/metrics`. */
  counts(): Record<HoldState, number> {
    const out: Record<HoldState, number> = { active: 0, lifted: 0, expired: 0 };
    const now = this.now();
    for (const hold of this.holds) out[this.stateOf(hold, now)] += 1;
    return out;
  }

  /** The Prometheus lines. */
  metricsText(): string {
    const counts = this.counts();
    return [
      "# HELP hackerpot_holds Legal holds, by state.",
      "# TYPE hackerpot_holds gauge",
      ...Object.entries(counts).map(([state, n]) => `hackerpot_holds{state="${state}"} ${n}`),
      "",
    ].join("\n");
  }
}

/**
 * A summary of a selector that names no address in clear, for the operator log and the startup
 * log: counts and ranges only.
 * @experimental
 */
export function describeSelector(selector: HoldSelector): Record<string, unknown> {
  return {
    ...(selector.ips !== undefined ? { ips: selector.ips.length } : {}),
    ...(selector.from !== undefined ? { from: selector.from } : {}),
    ...(selector.to !== undefined ? { to: selector.to } : {}),
    ...(selector.case !== undefined ? { case: selector.case.id, caseMembers: selector.case.incidents.length + selector.case.ips.length + selector.case.actors.length } : {}),
    ...(selector.incidents !== undefined ? { incidents: selector.incidents.length } : {}),
    ...(selector.query !== undefined ? { query: Object.keys(selector.query) } : {}),
  };
}
