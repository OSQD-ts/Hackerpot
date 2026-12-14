/**
 * A store wrapper that writes pseudonyms and reads by them.
 *
 * Wrapping, rather than teaching each backend about pseudonyms, keeps the rule in one place
 * and the backends ignorant of it: whatever sits behind this (a file, Redis, Elasticsearch,
 * a composite of them, a store of your own) only ever sees tokens, and everything above it
 * (the engine, the protocol listeners) keeps handing it real addresses. `scoreFor(ip)` turns
 * into `scoreFor(token)`, which is what makes scoring keep working on the real address while
 * the persisted score is keyed by the token — and what makes replicas sharing a Redis agree,
 * as long as they share the key.
 *
 * Reads hand back what is stored, so the management API, the dashboard and the IOC feed see
 * tokens. A query by address is translated, so `/incidents?ip=203.0.113.7` still finds that
 * address's records; a query by token passes through.
 *
 * The one place a token is turned back into an address is `reveal()`, which answers from a
 * bounded in-memory map of tokens this process wrote. It exists for the IOC feed, whose
 * consumers are firewalls that need addresses; it can only reveal what this process saw since
 * it started, and never reads the key backwards.
 *
 * During a key rotation (`[privacy] previous_keys`) every lookup by address also asks under the
 * tokens the previous keys gave it, so an address's score, its records and an erasure request
 * still reach what was written before the rotation; writes only ever use the current key. That
 * costs one extra read per previous key on each score lookup, which is why the window is meant
 * to be closed by `hackerpot privacy rekey` or by retention, and the keys then removed.
 */
import { queryHits } from "../stores/query.js";
import type { HitAnnotation, HitQuery, HitStore, HitSummary, HitSummaryScope, HoneypotHit, SubjectErasure, SubjectExport } from "../types.js";
import { isPseudonym, type Pseudonymizer } from "./pseudonym.js";

/**
 * Tokens remembered for `reveal()`. A token and an address are ~70 bytes together with the
 * map's own overhead, so the cap costs about 7 MB at most. Least-recently-written go first:
 * an address that keeps attacking stays revealable.
 */
export const MAX_REVEALABLE = 100_000;

export class PseudonymizingStore implements HitStore {
  readonly inner: HitStore;
  readonly pseudonymizer: Pseudonymizer;
  private readonly revealable = new Map<string, string>();

  constructor(inner: HitStore, pseudonymizer: Pseudonymizer) {
    this.inner = inner;
    this.pseudonymizer = pseudonymizer;
  }

  /** The token for an address; a token is returned unchanged. */
  pseudonym(ip: string): string {
    return this.pseudonymizer.pseudonym(ip);
  }

  /** The real address behind a token this process wrote, if it still remembers it. */
  reveal(value: string): string | undefined {
    if (!isPseudonym(value)) return value;
    return this.revealable.get(value);
  }

  record(hit: HoneypotHit): void | Promise<void> {
    const stored = this.pseudonymizer.hit(hit);
    if (stored.ip !== hit.ip) {
      this.revealable.delete(stored.ip);
      if (this.revealable.size >= MAX_REVEALABLE) {
        const oldest = this.revealable.keys().next();
        if (!oldest.done) this.revealable.delete(oldest.value);
      }
      this.revealable.set(stored.ip, hit.ip);
    }
    return this.inner.record(stored);
  }

  list(): HoneypotHit[] | Promise<HoneypotHit[]> {
    return this.inner.list();
  }

  /** The backend's aggregates, over tokens as `list()` is. */
  async summarize(scope?: HitSummaryScope): Promise<HitSummary | undefined> {
    return this.inner.summarize ? this.inner.summarize(scope) : undefined;
  }

  async query(query: HitQuery): Promise<HoneypotHit[]> {
    if (query.ip === undefined) return queryHits(this.inner, query);
    const tokens = this.pseudonymizer.allPseudonyms(query.ip);
    if (tokens.length === 1) return queryHits(this.inner, { ...query, ip: tokens[0]! });
    // One query per token, merged oldest first and trimmed to the most recent `limit`, which is
    // what one query over both names would have answered.
    const parts = await Promise.all(tokens.map((ip) => queryHits(this.inner, { ...query, ip })));
    const merged = parts.flat().sort((a, b) => (a.timestamp < b.timestamp ? -1 : a.timestamp > b.timestamp ? 1 : 0));
    return query.limit !== undefined && query.limit >= 0 && merged.length > query.limit ? merged.slice(merged.length - query.limit) : merged;
  }

  scoreFor(ip: string): number | Promise<number> {
    const previous = this.pseudonymizer.previousPseudonyms(ip);
    if (previous.length === 0) return this.inner.scoreFor(this.pseudonym(ip));
    // The highest of the address's scores rather than their sum: a rekey that merged a previous
    // score into the current one, then met a copy still written under the old token by a
    // replica, would otherwise count it twice and block somebody on arithmetic.
    return Promise.all([this.pseudonym(ip), ...previous].map((token) => this.inner.scoreFor(token))).then((scores) => Math.max(...scores));
  }

  async exportSubject(ip: string): Promise<SubjectExport[]> {
    if (!this.inner.exportSubject) return [];
    const parts: SubjectExport[] = [];
    for (const token of this.pseudonymizer.allPseudonyms(ip)) parts.push(...(await this.inner.exportSubject(token)));
    return mergeByStore(parts, (a, b) => ({ ...a, hits: [...a.hits, ...b.hits], truncated: a.truncated || b.truncated }));
  }

  async eraseSubject(ip: string): Promise<SubjectErasure[]> {
    const tokens = this.pseudonymizer.allPseudonyms(ip);
    for (const token of tokens) this.revealable.delete(token);
    if (!this.inner.eraseSubject) return [];
    const parts: SubjectErasure[] = [];
    for (const token of tokens) parts.push(...(await this.inner.eraseSubject(token)));
    return mergeByStore(parts, (a, b) => {
      const merged: SubjectErasure = { ...a, removed: a.removed + b.removed, scores: a.scores + b.scores };
      if (a.files !== undefined || b.files !== undefined) merged.files = (a.files ?? 0) + (b.files ?? 0);
      const errors = [...(a.errors ?? []), ...(b.errors ?? [])];
      if (errors.length > 0) merged.errors = errors;
      return merged;
    });
  }

  /**
   * Forwards a late field (a reputation verdict) to the wrapped store. The hit is named by its
   * id, which is not personal data, and a verdict names no address, so nothing here needs a
   * pseudonym. A wrapped store that cannot annotate is skipped, as `CompositeStore` does.
   */
  annotate(id: string, patch: HitAnnotation): void | Promise<void> {
    return this.inner.annotate?.(id, patch);
  }

  /** Closes the wrapped store, when it has anything to close. */
  async close(): Promise<void> {
    await (this.inner as { close?: () => unknown }).close?.();
  }
}

/** One entry per store, combining what each token's lookup returned. Order of first appearance. */
function mergeByStore<T extends { store: string }>(parts: readonly T[], combine: (a: T, b: T) => T): T[] {
  const byStore = new Map<string, T>();
  for (const part of parts) {
    const existing = byStore.get(part.store);
    byStore.set(part.store, existing === undefined ? part : combine(existing, part));
  }
  return [...byStore.values()];
}
