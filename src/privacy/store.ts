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
 */
import { queryHits } from "../stores/query.js";
import type { HitQuery, HitStore, HoneypotHit, SubjectErasure, SubjectExport } from "../types.js";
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

  query(query: HitQuery): Promise<HoneypotHit[]> {
    return queryHits(this.inner, query.ip !== undefined ? { ...query, ip: this.pseudonym(query.ip) } : query);
  }

  scoreFor(ip: string): number | Promise<number> {
    return this.inner.scoreFor(this.pseudonym(ip));
  }

  async exportSubject(ip: string): Promise<SubjectExport[]> {
    if (!this.inner.exportSubject) return [];
    return this.inner.exportSubject(this.pseudonym(ip));
  }

  async eraseSubject(ip: string): Promise<SubjectErasure[]> {
    const token = this.pseudonym(ip);
    this.revealable.delete(token);
    if (!this.inner.eraseSubject) return [];
    return this.inner.eraseSubject(token);
  }

  /** Closes the wrapped store, when it has anything to close. */
  async close(): Promise<void> {
    await (this.inner as { close?: () => unknown }).close?.();
  }
}
