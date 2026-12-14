import { CASE_LIMITS, caseEvictionOrder, type CaseFile } from "./cases.js";
import { OPEN_TRIAGE_STATUSES, TRIAGE_LIMITS, type Suppression, type TriageRecord, type TriageStore } from "./types.js";

/**
 * Which records to drop when a store is over its cap: closed ones before open ones, and the
 * least recently updated first within each.
 *
 * The order of sacrifice: a resolved record nobody has touched in months is the cheapest thing
 * to lose; an open one is somebody's work in progress and goes only when nothing closed is left.
 * @experimental
 */
export function evictionOrder(records: readonly TriageRecord[], over: number): string[] {
  if (over <= 0) return [];
  const rank = (record: TriageRecord): number => (OPEN_TRIAGE_STATUSES.has(record.status) ? 1 : 0);
  return [...records]
    .sort((a, b) => rank(a) - rank(b) || Date.parse(a.updatedAt) - Date.parse(b.updatedAt))
    .slice(0, over)
    .map((record) => record.target);
}

/** @experimental */
export interface MemoryTriageStoreOptions {
  /** Most records kept. Default 10000, at most `TRIAGE_LIMITS.maxRecords`. */
  maxRecords?: number;
  /** Most explicit cases kept. Default 5000, at most `CASE_LIMITS.maxCases`. @experimental */
  maxCases?: number;
}

/**
 * Triage kept in this process. Lost on restart and not shared with another replica or another
 * dashboard: right for trying it out and for a single dashboard over a memory store, and the
 * table the file store replays into.
 * @experimental
 */
export class MemoryTriageStore implements TriageStore {
  readonly kind: string = "memory";
  private readonly records = new Map<string, TriageRecord>();
  private readonly rules = new Map<string, Suppression>();
  private readonly maxRecords: number;
  private readonly caseFiles = new Map<string, CaseFile>();
  private readonly maxCases: number;

  constructor(options: MemoryTriageStoreOptions = {}) {
    this.maxRecords = Math.min(TRIAGE_LIMITS.maxRecords, Math.max(1, options.maxRecords ?? 10_000));
    this.maxCases = Math.min(CASE_LIMITS.maxCases, Math.max(1, options.maxCases ?? 5000));
  }

  get(target: string): TriageRecord | undefined {
    const record = this.records.get(target);
    return record === undefined ? undefined : structuredClone(record);
  }

  put(record: TriageRecord): void {
    this.records.set(record.target, structuredClone(record));
    if (this.records.size > this.maxRecords) {
      for (const target of evictionOrder([...this.records.values()], this.records.size - this.maxRecords)) this.records.delete(target);
    }
  }

  list(): TriageRecord[] {
    return [...this.records.values()].map((record) => structuredClone(record));
  }

  remove(targets: readonly string[]): number {
    let removed = 0;
    for (const target of targets) if (this.records.delete(target)) removed += 1;
    return removed;
  }

  suppressions(): Suppression[] {
    return [...this.rules.values()].map((rule) => ({ ...rule }));
  }

  putSuppression(suppression: Suppression): void {
    this.rules.set(suppression.id, { ...suppression });
  }

  removeSuppression(id: string): boolean {
    return this.rules.delete(id);
  }

  getCase(id: string): CaseFile | undefined {
    const record = this.caseFiles.get(id);
    return record === undefined ? undefined : structuredClone(record);
  }

  putCase(record: CaseFile): void {
    this.caseFiles.set(record.id, structuredClone(record));
    if (this.caseFiles.size > this.maxCases) {
      for (const id of caseEvictionOrder([...this.caseFiles.values()], this.caseFiles.size - this.maxCases)) this.caseFiles.delete(id);
    }
  }

  /** How many cases are kept, without copying them. @experimental */
  get caseCount(): number {
    return this.caseFiles.size;
  }

  listCases(): CaseFile[] {
    return [...this.caseFiles.values()].map((record) => structuredClone(record));
  }

  removeCases(ids: readonly string[]): number {
    let removed = 0;
    for (const id of ids) if (this.caseFiles.delete(id)) removed += 1;
    return removed;
  }
}
