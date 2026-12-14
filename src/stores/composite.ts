import { queryHits } from "./query.js";
import type { HitAnnotation, HitQuery, HitStore, HitSummary, HitSummaryScope, HoneypotHit, SubjectErasure, SubjectExport } from "../types.js";

/**
 * Fans every hit out to several stores at once, reading back from the first
 * (the primary). Typical use: keep a fast in-memory/Redis store as the primary
 * for scoring while also durably logging every hit to a FileStore.
 */
export class CompositeStore implements HitStore {
  private readonly stores: HitStore[];

  constructor(primary: HitStore, ...others: HitStore[]) {
    this.stores = [primary, ...others];
  }

  private get primary(): HitStore {
    return this.stores[0]!;
  }

  async record(hit: HoneypotHit): Promise<void> {
    await Promise.all(this.stores.map((store) => store.record(hit)));
  }

  list(): HoneypotHit[] | Promise<HoneypotHit[]> {
    return this.primary.list();
  }

  /** Same source as `list()` — the primary — using its native query when it has one. */
  query(query: HitQuery): Promise<HoneypotHit[]> {
    return queryHits(this.primary, query);
  }

  scoreFor(ip: string): number | Promise<number> {
    return this.primary.scoreFor(ip);
  }

  /** The primary's aggregates, the source `list()` reads; undefined when it has none. */
  async summarize(scope?: HitSummaryScope): Promise<HitSummary | undefined> {
    return this.primary.summarize ? this.primary.summarize(scope) : undefined;
  }

  /** Annotates every member that can be annotated; the rest are append-only and skipped. */
  async annotate(id: string, patch: HitAnnotation): Promise<void> {
    await Promise.all(this.stores.map((store) => store.annotate?.(id, patch)));
  }

  /** Ready when every member that can be pinged answers: a write fans out to all of them. */
  async ping(): Promise<boolean> {
    const answers = await Promise.all(this.stores.map((store) => (store.ping ? store.ping() : true)));
    return answers.every((ok) => ok === true);
  }

  /**
   * Asks every store, not only the primary: a subject's records are wherever the fan-out put
   * them. A store that cannot export is named with no records rather than left out, so the
   * answer says which backends were not searched; one that fails is reported the same way.
   */
  async exportSubject(ip: string): Promise<SubjectExport[]> {
    const parts = await Promise.all(
      this.stores.map(async (store): Promise<SubjectExport[]> => {
        if (!store.exportSubject) return [{ store: storeName(store), hits: [], truncated: true }];
        return store.exportSubject(ip);
      }),
    );
    return parts.flat();
  }

  /**
   * Erases from every store and aggregates one report per store. A store that throws is
   * reported with its error, and the others still run: a partial erasure that says which part
   * failed is worth more than none.
   */
  async eraseSubject(ip: string): Promise<SubjectErasure[]> {
    const parts = await Promise.all(
      this.stores.map(async (store): Promise<SubjectErasure[]> => {
        if (!store.eraseSubject) return [{ store: storeName(store), removed: 0, scores: 0, errors: ["this store cannot erase by address"] }];
        try {
          return await store.eraseSubject(ip);
        } catch (err) {
          return [{ store: storeName(store), removed: 0, scores: 0, errors: [err instanceof Error ? err.message : String(err)] }];
        }
      }),
    );
    return parts.flat();
  }
}

/** A readable name for a store in a report: its class, lower-cased, without "Store". */
function storeName(store: HitStore): string {
  const name = (store as { constructor?: { name?: string } }).constructor?.name ?? "store";
  return name.replace(/Store$/, "").toLowerCase() || "store";
}
