/**
 * Per-IP cumulative suspicion scores, bounded.
 *
 * Every store kept this as a plain `Map<string, number>` that only ever grew: one
 * permanent entry for each distinct source address ever seen, never expired, never
 * capped. A honeypot is internet-facing by design, so the entry count is "how many
 * hosts have touched us since boot" — unbounded on its own, and driven far faster by a
 * botnet, a spoofed-source flood, or (with `trustProxy` on) a single host minting
 * `X-Forwarded-For` values. Small per entry, but no ceiling is still no ceiling.
 *
 * Eviction is least-recently-*updated*, which is the policy that costs nothing where
 * it matters: `add()` refreshes an IP's recency on every hit, so an IP actively
 * attacking is never the one dropped. What ages out is a source that scored once and
 * left — and if it comes back it simply starts accruing again, then blocks on its own
 * merits. Durable stores keep the underlying records regardless (the file store's
 * archive, Redis, Elasticsearch), so an evicted score is a dropped cache entry, not
 * lost evidence.
 */
/**
 * Coerces a score read back from an external store into a usable number.
 *
 * A score is only ever *compared against a threshold*, and every comparison against
 * `NaN` is false — so a single unusable value does not degrade blocking for that IP,
 * it silently switches it off entirely: `totalScore` becomes NaN, `NaN >= blockThreshold`
 * is false, `NaN >= tarpitThreshold` is false, and the attacker is served the benign
 * default response no matter how much they accrue. Nothing logs, because nothing threw.
 *
 * The remote stores read a value they did not necessarily write. `RedisStore` returns
 * whatever `GET` yields — normally an integer written by `INCRBY`, but this project
 * already treats a foreign writer to the same key/path as part of its threat model
 * (see `RedisStore.list` and `FileStore.list`, both hardened against exactly that), and
 * a shared Redis with a colliding key prefix reaches it without an attacker at all.
 * `ScoreLedger.seed` has always applied this rail to the checkpoint file; the remote
 * stores were reading their equivalent unguarded.
 *
 * Negative is treated the same way as unusable: scores in this system only ever
 * accumulate positive detection points, so a negative total is not a low score, it is a
 * value that could only have come from outside — and it suppresses blocking just as
 * effectively. Both fail to 0, which loses accrued history but leaves the IP blockable
 * on its next request.
 */
export function usableScore(value: unknown): number {
  const score = typeof value === "number" ? value : Number(value);
  return Number.isFinite(score) && score > 0 ? score : 0;
}

export interface ScoreLedgerOptions {
  /**
   * Remember when each entry was last updated, so `pruneOlderThan` can drop the ones past a
   * retention age. Off by default: it costs a second map entry per tracked address.
   */
  trackAge?: boolean;
  /** Where "now" comes from when ages are tracked. Default `Date.now`. */
  now?: () => number;
}

export class ScoreLedger {
  private readonly scores = new Map<string, number>();
  private readonly maxEntries: number;
  /** Last update per address, in the same least-recently-updated order. Only when ages are tracked. */
  private readonly updated: Map<string, number> | undefined;
  private readonly now: () => number;

  constructor(maxEntries = 100_000, options: ScoreLedgerOptions = {}) {
    this.maxEntries = Math.max(1, maxEntries);
    this.updated = options.trackAge ? new Map() : undefined;
    this.now = options.now ?? Date.now;
  }

  /** Adds `points` to `ip`'s running total and returns the new total. */
  add(ip: string, points: number): number {
    const total = (this.scores.get(ip) ?? 0) + points;
    // Delete before set so the entry moves to the end: Map iterates in insertion order,
    // which makes "first key" the least-recently-updated one.
    this.scores.delete(ip);
    if (this.scores.size >= this.maxEntries) this.evict();
    this.scores.set(ip, total);
    if (this.updated) {
      this.updated.delete(ip);
      this.updated.set(ip, this.now());
    }
    return total;
  }

  /** Forgets one address entirely. True when it was tracked. For erasure requests. */
  delete(ip: string): boolean {
    this.updated?.delete(ip);
    return this.scores.delete(ip);
  }

  /**
   * Drops every entry last updated before `cutoffMs` and returns how many went. Walks from the
   * least-recently-updated end and stops at the first fresh entry, so a sweep costs what it
   * removes rather than the size of the ledger. Does nothing unless ages are tracked.
   */
  pruneOlderThan(cutoffMs: number): number {
    if (!this.updated) return 0;
    let removed = 0;
    for (const [ip, at] of this.updated) {
      if (at >= cutoffMs) break;
      this.updated.delete(ip);
      this.scores.delete(ip);
      removed += 1;
    }
    return removed;
  }

  get(ip: string): number {
    return this.scores.get(ip) ?? 0;
  }

  get size(): number {
    return this.scores.size;
  }

  /** Current totals, for persisting across a restart. Bounded by `maxEntries`. */
  entries(): Record<string, number> {
    return Object.fromEntries(this.scores);
  }

  /** Adds persisted totals back in. Used to restore state the live log no longer holds. */
  seed(totals: Record<string, number>): void {
    for (const [ip, score] of Object.entries(totals)) {
      if (typeof score === "number" && Number.isFinite(score)) this.add(ip, score);
    }
  }

  private evict(): void {
    const target = Math.max(0, this.maxEntries - 1);
    for (const ip of this.scores.keys()) {
      if (this.scores.size <= target) break;
      this.scores.delete(ip);
      this.updated?.delete(ip);
    }
  }
}
