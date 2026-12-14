import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { systemClock, type Clock } from "../internal/clock.js";
import { MANAGEMENT_SCOPES, type ManagementScope } from "../management/keys.js";
import { NO_OPERATOR_LOG, type OperatorLog } from "../oplog.js";
import { ChangeControlError, type ChangeActor } from "./index.js";

/**
 * Time-limited elevation on the management API ("just in time" access).
 *
 * A standing admin key is the credential an attacker wants most and the one an operator needs
 * least often. With `[access]` on, an identity holding a narrower scope asks for more, for a
 * stated time and reason; somebody else who holds `admin` approves; the grant lapses on its own.
 * Grants are by identity name, so they work alike for a `[[management.keys]]` key and for a
 * bearer token's subject (`jwt:<sub>`), and the secret itself never changes hands.
 *
 * Every request admitted through a grant rather than the identity's own scopes is written to the
 * operator log as `access.use` with the grant's id, so "who did this with what right" has an
 * answer for each call, not only for the approval.
 *
 * The state is a JSON file, written whole and renamed into place, so a grant made before a
 * restart is still revocable after it and still expires on time. The request path reads only
 * memory: a write that fails keeps the decision in memory and says so.
 */

/** @experimental */
export type GrantStatus = "requested" | "active" | "rejected" | "expired" | "revoked";

/** @experimental */
export interface AccessGrant {
  id: string;
  /** The identity the grant is for: a key's name, or `jwt:<subject>`. */
  identity: string;
  scope: ManagementScope;
  durationSeconds: number;
  reason: string;
  status: GrantStatus;
  requestedAt: string;
  /** When an unanswered request lapses. */
  requestExpiresAt: string;
  approvedBy?: string | undefined;
  approvedAt?: string | undefined;
  /** When an active grant stops working: approval time plus the duration. */
  expiresAt?: string | undefined;
  /** Who rejected or revoked it, and when. */
  endedBy?: string | undefined;
  endedAt?: string | undefined;
  note?: string | undefined;
}

/** @experimental */
export interface AccessGrantsOptions {
  /** Where requests and grants are kept. Empty: memory only (tests, embedding). */
  statePath: string;
  maxDurationMs: number;
  requestTtlMs: number;
  operatorLog?: OperatorLog;
  clock?: Clock;
  onError?: (error: Error) => void;
}

const MAX_RECORDS = 500;
const MAX_OPEN_REQUESTS = 100;
const MAX_OPEN_PER_IDENTITY = 3;
const MAX_REASON_CHARS = 500;
const SWEEP_MS = 15_000;
const nameKey = (name: string): string => name.trim().toLowerCase();
const clean = (text: string | undefined): string => (text ?? "").replace(/\s+/g, " ").trim().slice(0, MAX_REASON_CHARS);

/** Parses `30m`, `2h`, `90s` or a number of seconds; undefined when it is none of those. @experimental */
export function parseGrantDuration(value: unknown): number | undefined {
  if (typeof value === "number") return Number.isInteger(value) && value > 0 ? value : undefined;
  if (typeof value !== "string") return undefined;
  const match = /^\s*(\d+)\s*([smhd]?)\s*$/i.exec(value);
  if (!match) return undefined;
  const unit = { s: 1, m: 60, h: 3600, d: 86_400 }[(match[2] || "s").toLowerCase() as "s" | "m" | "h" | "d"];
  const seconds = Number(match[1]) * unit;
  return seconds > 0 && Number.isSafeInteger(seconds) ? seconds : undefined;
}

/** @experimental */
export class AccessGrants {
  private grants: AccessGrant[] = [];
  private readonly clock: Clock;
  private readonly oplog: OperatorLog;
  private timer: ReturnType<typeof setInterval> | undefined;

  constructor(private readonly options: AccessGrantsOptions) {
    this.clock = options.clock ?? systemClock;
    this.oplog = options.operatorLog ?? NO_OPERATOR_LOG;
    if (!(options.maxDurationMs >= 60_000)) throw new Error("maxDurationMs must be at least a minute");
    this.load();
  }

  get maxDurationSeconds(): number {
    return Math.floor(this.options.maxDurationMs / 1000);
  }

  private now(): string {
    return new Date(this.clock.now()).toISOString();
  }

  private load(): void {
    const path = this.options.statePath;
    if (path === "" || !existsSync(path)) return;
    try {
      const parsed = JSON.parse(readFileSync(path, "utf8")) as { version?: number; grants?: AccessGrant[] };
      if (parsed.version !== 1 || !Array.isArray(parsed.grants)) throw new Error("not an access-grant state file");
      this.grants = parsed.grants.slice(-MAX_RECORDS);
    } catch (err) {
      // Starting with no grants fails closed: an elevation lost is asked for again, none is invented.
      this.options.onError?.(new Error(`[access] state_path ${path} cannot be read (${(err as Error).message}); starting with no grants`));
    }
  }

  private persist(): void {
    const path = this.options.statePath;
    if (path === "") return;
    const temporary = `${path}.${process.pid}.tmp`;
    try {
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(temporary, `${JSON.stringify({ version: 1, grants: this.grants })}\n`, { encoding: "utf8", mode: 0o600 });
      renameSync(temporary, path);
    } catch (err) {
      this.options.onError?.(new Error(`[access] could not write ${path}: ${(err as Error).message}; the grant holds in memory until the process ends`));
    }
  }

  private find(id: string): AccessGrant {
    const grant = this.grants.find((entry) => entry.id === id);
    if (grant === undefined) throw new ChangeControlError(404, `no grant ${id}`);
    return grant;
  }

  /** Every request and grant kept, newest first, after lapsing what is due. */
  list(): AccessGrant[] {
    this.sweep();
    return [...this.grants].reverse().map((grant) => ({ ...grant }));
  }

  get(id: string): AccessGrant {
    this.sweep();
    return { ...this.find(id) };
  }

  /** Active grants and open requests, for `/metrics`. */
  stats(now: number = this.clock.now()): { active: number; requested: number } {
    let active = 0;
    let requested = 0;
    for (const grant of this.grants) {
      if (grant.status === "active" && grant.expiresAt !== undefined && Date.parse(grant.expiresAt) > now) active += 1;
      if (grant.status === "requested" && Date.parse(grant.requestExpiresAt) > now) requested += 1;
    }
    return { active, requested };
  }

  /**
   * Asks for `scope` for `durationSeconds`. The identity is the request's own; somebody else
   * approves. Refused for a scope the identity already holds, or past `max_duration`.
   */
  request(actor: ChangeActor, held: ReadonlySet<ManagementScope>, scope: string, durationSeconds: number, reason: string | undefined): AccessGrant {
    if (!actor.distinct) throw new ChangeControlError(403, `cannot request elevation as "${actor.name}": ${actor.why ?? "that name is shared"}`);
    if (!(MANAGEMENT_SCOPES as readonly string[]).includes(scope)) throw new ChangeControlError(400, `"${scope}" is not a scope; use one of ${MANAGEMENT_SCOPES.join(", ")}`);
    const wanted = scope as ManagementScope;
    if (held.has("admin") || held.has(wanted)) throw new ChangeControlError(409, `${actor.name} already holds ${held.has("admin") ? "admin" : wanted}`);
    if (!Number.isInteger(durationSeconds) || durationSeconds < 60) throw new ChangeControlError(400, "a grant lasts at least a minute");
    if (durationSeconds > this.maxDurationSeconds) throw new ChangeControlError(400, `${durationSeconds}s is longer than [access] max_duration (${this.maxDurationSeconds}s)`);
    const why = clean(reason);
    if (why === "") throw new ChangeControlError(400, "say why: an elevation without a reason cannot be reviewed");
    this.sweep();
    const open = this.grants.filter((grant) => grant.status === "requested");
    if (open.length >= MAX_OPEN_REQUESTS) throw new ChangeControlError(409, "too many requests are waiting; decide some first");
    if (open.filter((grant) => nameKey(grant.identity) === nameKey(actor.name)).length >= MAX_OPEN_PER_IDENTITY) throw new ChangeControlError(409, `${actor.name} already has ${MAX_OPEN_PER_IDENTITY} requests waiting`);
    const now = this.clock.now();
    const grant: AccessGrant = {
      id: `g_${randomBytes(6).toString("hex")}`,
      identity: actor.name,
      scope: wanted,
      durationSeconds,
      reason: why,
      status: "requested",
      requestedAt: new Date(now).toISOString(),
      requestExpiresAt: new Date(now + this.options.requestTtlMs).toISOString(),
    };
    this.grants.push(grant);
    this.trim();
    this.persist();
    this.oplog.record({ actor: actor.name, action: "access.request", target: grant.id, detail: { scope: wanted, durationSeconds, reason: why } });
    return { ...grant };
  }

  /**
   * Approves a request: the grant runs from now for its duration. Not by the identity it is for,
   * and not by a name shared between people.
   */
  approve(id: string, actor: ChangeActor, note?: string): AccessGrant {
    if (!actor.distinct) throw new ChangeControlError(403, `cannot approve as "${actor.name}": ${actor.why ?? "that name is shared"}`);
    this.sweep();
    const grant = this.find(id);
    if (grant.status !== "requested") throw new ChangeControlError(409, `grant ${id} is ${grant.status}, not requested`);
    if (nameKey(grant.identity) === nameKey(actor.name)) throw new ChangeControlError(403, `${actor.name} asked for grant ${id}, so another person must approve it`);
    const now = this.clock.now();
    grant.status = "active";
    grant.approvedBy = actor.name;
    grant.approvedAt = new Date(now).toISOString();
    grant.expiresAt = new Date(now + grant.durationSeconds * 1000).toISOString();
    const cleaned = clean(note);
    if (cleaned !== "") grant.note = cleaned;
    this.persist();
    this.oplog.record({ actor: actor.name, action: "access.grant", target: grant.id, detail: { identity: grant.identity, scope: grant.scope, expiresAt: grant.expiresAt, ...(cleaned !== "" ? { note: cleaned } : {}) } });
    return { ...grant };
  }

  /** Turns a request down. */
  reject(id: string, actor: ChangeActor, note?: string): AccessGrant {
    this.sweep();
    const grant = this.find(id);
    if (grant.status !== "requested") throw new ChangeControlError(409, `grant ${id} is ${grant.status}, not requested`);
    return this.end(grant, "rejected", actor.name, note, "access.reject");
  }

  /** Ends an active grant now, or withdraws a request. */
  revoke(id: string, actor: ChangeActor, note?: string): AccessGrant {
    this.sweep();
    const grant = this.find(id);
    if (grant.status !== "active" && grant.status !== "requested") throw new ChangeControlError(409, `grant ${id} is ${grant.status}; there is nothing to revoke`);
    return this.end(grant, "revoked", actor.name, note, "access.revoke");
  }

  private end(grant: AccessGrant, status: "rejected" | "revoked" | "expired", by: string, note: string | undefined, action: string): AccessGrant {
    grant.status = status;
    grant.endedBy = by;
    grant.endedAt = this.now();
    const cleaned = clean(note);
    if (cleaned !== "") grant.note = cleaned;
    this.persist();
    this.oplog.record({ actor: by, action, target: grant.id, detail: { identity: grant.identity, scope: grant.scope, ...(cleaned !== "" ? { note: cleaned } : {}) } });
    return { ...grant };
  }

  /**
   * The active grant that lets `identity` use a route needing `scope`, if any. Read on the
   * request path: memory only, and the expiry is checked against the clock here, so a grant
   * stops working at its instant whether or not the sweep has run.
   */
  covering(identity: string, scope: ManagementScope, now: number = this.clock.now()): AccessGrant | undefined {
    const name = nameKey(identity);
    for (const grant of this.grants) {
      if (grant.status !== "active" || nameKey(grant.identity) !== name || grant.expiresAt === undefined || Date.parse(grant.expiresAt) <= now) continue;
      if (grant.scope === "admin" || grant.scope === scope) return grant;
    }
    return undefined;
  }

  /** Records one use of a grant: the request it let through. Never throws. */
  recordUse(grant: AccessGrant, target: string, method: string): void {
    this.oplog.record({ actor: grant.identity, action: "access.use", target, detail: { grant: grant.id, scope: grant.scope, method, approvedBy: grant.approvedBy } });
  }

  /** Lapses grants and requests past their time, recording each. */
  sweep(now: number = this.clock.now()): number {
    let changed = 0;
    for (const grant of this.grants) {
      const lapsed = (grant.status === "active" && grant.expiresAt !== undefined && Date.parse(grant.expiresAt) <= now) || (grant.status === "requested" && Date.parse(grant.requestExpiresAt) <= now);
      if (!lapsed) continue;
      const stage = grant.status;
      grant.status = "expired";
      grant.endedBy = "system";
      grant.endedAt = new Date(now).toISOString();
      this.oplog.record({ actor: "system", action: "access.expire", target: grant.id, detail: { identity: grant.identity, scope: grant.scope, stage } });
      changed += 1;
    }
    if (changed > 0) this.persist();
    return changed;
  }

  private trim(): void {
    if (this.grants.length <= MAX_RECORDS) return;
    const ended = this.grants.filter((grant) => grant.status !== "active" && grant.status !== "requested");
    const drop = new Set(ended.slice(0, this.grants.length - MAX_RECORDS));
    this.grants = this.grants.filter((grant) => !drop.has(grant));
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
