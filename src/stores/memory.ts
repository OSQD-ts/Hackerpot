import { ScoreLedger } from "./scores.js";
import { matchesQuery } from "./query.js";
import { DEFAULT_SWEEP_INTERVAL_MS, startSweeper, type RetentionSweep } from "./retention.js";
import type { HitAnnotation, HitQuery, HitStore, HoneypotHit, SubjectErasure, SubjectExport } from "../types.js";
import type { HoldCheck } from "../holds/index.js";

export interface MemoryStoreOptions {
  /**
   * Cap on retained hits — the store keeps only the most recent `maxHits` (a ring
   * buffer). Without a bound, an attacker flooding distinct requests grows the array
   * without limit until the process OOMs. Default 10000. Per-IP scores are retained
   * separately (they're small) and still drive blocking.
   */
  maxHits?: number;
  /**
   * Cap on per-IP scores retained. Least-recently-updated are dropped past this, so an
   * IP under active attack is never the one evicted. Default 100000.
   */
  maxScoreEntries?: number;
  /**
   * Drop hits, and scores not updated, older than this many ms, as well as keeping the count
   * cap. 0 (the default) keeps by count alone. Expired hits are never returned from a read, and
   * a timer removes them; see `retention.ts`.
   */
  retentionMs?: number;
  /** How often the retention timer runs. Default 300000 (5 minutes). */
  sweepIntervalMs?: number;
  /** Told what each retention sweep removed, when it removed anything. */
  onSweep?: (sweep: RetentionSweep) => void;
  /** Where "now" comes from for retention. Default `Date.now`. */
  now?: () => number;
  /**
   * Legal holds: an expired hit an active hold covers is kept past the retention age. The count
   * cap (`maxHits`) still applies; a memory store keeps nothing past the process anyway.
   * @experimental
   */
  holds?: HoldCheck;
}


/** Simple in-process hit store. Good for a single instance / development; use FileStore or RedisStore to persist across restarts or share across instances. */
export class MemoryStore implements HitStore {
  private hits: HoneypotHit[] = [];
  private readonly scores: ScoreLedger;
  private readonly maxHits: number;
  private readonly retentionMs: number;
  private readonly now: () => number;
  private readonly onSweep: ((sweep: RetentionSweep) => void) | undefined;
  private readonly stopSweeper: (() => void) | undefined;
  /** Removed by the lazy pruning on reads and writes since the last report. */
  private expiredSinceReport = 0;
  private readonly holds: HoldCheck | undefined;

  constructor(options: MemoryStoreOptions = {}) {
    this.maxHits = Math.max(1, options.maxHits ?? 10_000);
    this.retentionMs = Math.max(0, options.retentionMs ?? 0);
    this.now = options.now ?? Date.now;
    this.onSweep = options.onSweep;
    this.holds = options.holds;
    this.scores = new ScoreLedger(options.maxScoreEntries ?? 100_000, { trackAge: this.retentionMs > 0, now: this.now });
    if (this.retentionMs > 0) this.stopSweeper = startSweeper(options.sweepIntervalMs ?? DEFAULT_SWEEP_INTERVAL_MS, async () => this.sweep());
  }

  /** Stops the retention timer. Nothing else is held open. */
  close(): void {
    this.stopSweeper?.();
  }

  /**
   * Drops hits from the head of the buffer that are past the retention age. The buffer is in
   * arrival order, so this stops at the first fresh hit and costs what it removes. A hit whose
   * timestamp will not parse cannot be shown to be inside the retention period, so it goes too.
   */
  private expire(): void {
    if (this.retentionMs === 0 || this.hits.length === 0) return;
    const cutoff = this.now() - this.retentionMs;
    let drop = 0;
    while (drop < this.hits.length) {
      const at = Date.parse(this.hits[drop]!.timestamp);
      if (!Number.isNaN(at) && at >= cutoff) break;
      drop += 1;
    }
    if (drop === 0) return;
    if (this.holds?.hasActive()) {
      // Held hits stay at the head, in order; only the rest of the expired prefix goes.
      const head = this.hits.slice(0, drop);
      const kept = head.filter((hit) => this.holds!.isHeld(hit));
      if (kept.length === head.length) return;
      this.hits.splice(0, drop, ...kept);
      this.expiredSinceReport += head.length - kept.length;
      return;
    }
    this.hits.splice(0, drop);
    this.expiredSinceReport += drop;
  }

  /** One retention pass: expired hits and stale scores removed, and reported when there were any. */
  sweep(): RetentionSweep | undefined {
    if (this.retentionMs === 0) return undefined;
    this.expire();
    const cutoffMs = this.now() - this.retentionMs;
    const removedScores = this.scores.pruneOlderThan(cutoffMs);
    const removedHits = this.expiredSinceReport;
    this.expiredSinceReport = 0;
    if (removedHits === 0 && removedScores === 0) return undefined;
    const report: RetentionSweep = { store: "memory", removedHits, removedScores, cutoff: new Date(cutoffMs).toISOString() };
    this.onSweep?.(report);
    return report;
  }

  record(hit: HoneypotHit): void {
    this.expire();
    this.hits.push(hit);
    // Bounded ring buffer: drop the oldest hit(s) once we exceed the cap, so a flood of
    // distinct requests can't grow memory without limit.
    if (this.hits.length > this.maxHits) this.hits.splice(0, this.hits.length - this.maxHits);
    this.scores.add(hit.ip, hit.score);
  }

  list(): HoneypotHit[] {
    this.expire();
    return [...this.hits];
  }

  /**
   * Walks backwards from the newest hit and stops as soon as `limit` matches are
   * found, so a `?limit=10` read touches ten records rather than copying the whole
   * ring buffer (up to `maxHits`, 10 000 by default) and discarding almost all of it.
   */
  query(query: HitQuery): HoneypotHit[] {
    this.expire();
    const limit = query.limit !== undefined && query.limit >= 0 ? query.limit : Infinity;
    const found: HoneypotHit[] = [];
    for (let i = this.hits.length - 1; i >= 0 && found.length < limit; i -= 1) {
      const hit = this.hits[i]!;
      if (matchesQuery(hit, query)) found.push(hit);
    }
    // Collected newest-first; `list()`'s contract is oldest-first.
    return found.reverse();
  }

  scoreFor(ip: string): number {
    return this.scores.get(ip);
  }

  exportSubject(ip: string): SubjectExport[] {
    this.expire();
    return [{ store: "memory", hits: this.hits.filter((hit) => hit.ip === ip), truncated: false }];
  }

  eraseSubject(ip: string): SubjectErasure[] {
    const before = this.hits.length;
    this.hits = this.hits.filter((hit) => hit.ip !== ip);
    return [{ store: "memory", removed: before - this.hits.length, scores: this.scores.delete(ip) ? 1 : 0 }];
  }

  /** Adds fields to a held hit. Searched newest first: an annotation follows its hit closely. */
  annotate(id: string, patch: HitAnnotation): void {
    for (let i = this.hits.length - 1; i >= 0; i -= 1) {
      const hit = this.hits[i]!;
      if (hit.id !== id) continue;
      this.hits[i] = { ...hit, ...patch };
      return;
    }
  }
}
