import net from "node:net";
import { IpAllowlist } from "../allowlist.js";
import type { HitAnnotation, HitQuery, HitStore, HoneypotHit, SubjectErasure, SubjectExport } from "../types.js";
import type { Suppression } from "./types.js";

/**
 * Matching new incidents against the suppression list.
 *
 * This is the one part of triage on the request path, so it is built for it: the list is
 * compiled once when it changes, held in memory, and matched synchronously with no I/O. A
 * shared store (Redis) is refreshed into that memory on a timer, never read per request.
 *
 * Path patterns are globs, not regular expressions, on purpose. A pattern is typed by an
 * analyst into a form, and a regular expression from a form is a catastrophic-backtracking
 * switch sitting on the hit path; `*` matched by the linear two-pointer algorithm below
 * cannot be made slow by any pattern or any path.
 */

/** Longest path a pattern is matched against. Paths are already capped upstream; this is the second fence. */
const MAX_MATCH_CHARS = 8192;

/**
 * True when `text` matches `pattern`, where `*` is any run of characters (including none)
 * and everything else is literal. Linear in practice and O(n·m) at worst, with no recursion.
 * @experimental
 */
export function globMatch(pattern: string, text: string): boolean {
  const s = text.length > MAX_MATCH_CHARS ? text.slice(0, MAX_MATCH_CHARS) : text;
  let p = 0;
  let t = 0;
  let star = -1;
  let mark = 0;
  while (t < s.length) {
    if (p < pattern.length && pattern[p] !== "*" && pattern[p] === s[t]) {
      p += 1;
      t += 1;
    } else if (p < pattern.length && pattern[p] === "*") {
      star = p;
      mark = t;
      p += 1;
    } else if (star !== -1) {
      p = star + 1;
      mark += 1;
      t = mark;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === "*") p += 1;
  return p === pattern.length;
}

/**
 * True when the value is an address or a CIDR range `IpAllowlist` accepts.
 * @experimental
 */
export function isAddressOrRange(value: string): boolean {
  const list = new IpAllowlist([value]);
  return list.invalid.length === 0 && list.size > 0;
}

interface Compiled {
  rule: Suppression;
  expiresAt: number;
  addresses: IpAllowlist | undefined;
}

/**
 * The active suppressions, compiled. Replaced whole when the list changes, so a match never
 * sees half of an update.
 * @experimental
 */
export class SuppressionSet {
  private readonly compiled: Compiled[];

  constructor(rules: readonly Suppression[] = []) {
    this.compiled = [];
    for (const rule of rules) {
      const expiresAt = Date.parse(rule.expiresAt);
      // A rule whose expiry does not parse is a rule nobody can say when ends; it matches nothing.
      if (!Number.isFinite(expiresAt)) continue;
      this.compiled.push({ rule, expiresAt, addresses: rule.address !== undefined && rule.address !== "" ? new IpAllowlist([rule.address]) : undefined });
    }
  }

  get size(): number {
    return this.compiled.length;
  }

  /**
   * The suppression covering this hit, or undefined.
   *
   * A hit is suppressed only when **every** detection on it is covered by an active rule.
   * Suppressing a noisy `path-probe` must not also silence the request that tripped a
   * honeytoken at the same time: the unsuppressed detection is news, so the hit alerts.
   * The rule answered is the one covering the strongest detection.
   */
  match(hit: Pick<HoneypotHit, "ip" | "path" | "fingerprint" | "detections" | "sensor">, now: number): Suppression | undefined {
    if (this.compiled.length === 0 || hit.detections.length === 0) return undefined;
    let first: Suppression | undefined;
    for (const detection of hit.detections) {
      const rule = this.covering(detection.detector, hit, now);
      if (rule === undefined) return undefined;
      first ??= rule;
    }
    return first;
  }

  private covering(detector: string, hit: Pick<HoneypotHit, "ip" | "path" | "fingerprint" | "sensor">, now: number): Suppression | undefined {
    for (const entry of this.compiled) {
      const rule = entry.rule;
      if (rule.detector !== detector || now >= entry.expiresAt) continue;
      // A tenant's suppression is about that tenant's incidents: it never silences the same
      // pattern on another customer's sensor, and an unstamped incident is no tenant's.
      if (rule.tenant !== undefined && rule.tenant !== hit.sensor?.tenant) continue;
      if (rule.path !== undefined && rule.path !== "" && !globMatch(rule.path, hit.path)) continue;
      if (rule.fingerprint !== undefined && rule.fingerprint !== "" && rule.fingerprint !== hit.fingerprint) continue;
      if (entry.addresses !== undefined && (net.isIP(hit.ip) === 0 || !entry.addresses.allows(hit.ip))) continue;
      return rule;
    }
    return undefined;
  }
}

/**
 * What `withSuppressions` asks of whoever holds the list. `TriageService` fits.
 * @experimental
 */
export interface SuppressionMarker {
  /** Marks the hit in place when a suppression covers it. Synchronous; never throws. */
  mark(hit: HoneypotHit): void;
}

/**
 * The hit store, with suppressions applied to every hit on its way in.
 *
 * Wrapping the store is what reaches every recording path at once: the HTTP engine and each
 * protocol listener all record through the store they were given, and then publish the same
 * object they recorded. LOAD-BEARING: the hit is marked **in place**, before the inner
 * store sees it, so the stored record and the object every sink is handed afterwards both
 * carry `suppressed` and `alert: false`. Marking a copy would store the flag and alert anyway.
 *
 * It runs after detection, scoring and the policy have all decided, which is the guarantee
 * that a suppression cannot weaken any of them.
 * @experimental
 */
export function withSuppressions(store: HitStore, marker: SuppressionMarker): HitStore {
  const wrapped: HitStore = {
    record(hit: HoneypotHit) {
      marker.mark(hit);
      return store.record(hit);
    },
    list: () => store.list(),
    scoreFor: (ip: string) => store.scoreFor(ip),
  };
  if (store.query) wrapped.query = (query: HitQuery) => (store.query as NonNullable<HitStore["query"]>).call(store, query);
  if (store.ping) wrapped.ping = () => (store.ping as NonNullable<HitStore["ping"]>).call(store);
  if (store.exportSubject) wrapped.exportSubject = (ip: string): SubjectExport[] | Promise<SubjectExport[]> => (store.exportSubject as NonNullable<HitStore["exportSubject"]>).call(store, ip);
  // The engine annotates through the store it records into, which is this wrapper: without the
  // forward a reputation verdict never reached the stored hit while triage was on.
  if (store.annotate) wrapped.annotate = (id: string, patch: HitAnnotation): void | Promise<void> => (store.annotate as NonNullable<HitStore["annotate"]>).call(store, id, patch);
  if (store.eraseSubject) wrapped.eraseSubject = (ip: string): SubjectErasure[] | Promise<SubjectErasure[]> => (store.eraseSubject as NonNullable<HitStore["eraseSubject"]>).call(store, ip);
  return wrapped;
}
