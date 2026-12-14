import { cleanRecord, cleanSuppression } from "./clean.js";
import { CASE_LIMITS, caseEvictionOrder, cleanCase, type CaseFile } from "./cases.js";
import { evictionOrder } from "./memory.js";
import { TRIAGE_LIMITS, type Suppression, type TriageRecord, type TriageStore } from "./types.js";

/**
 * Triage in Redis, shared by every replica and every dashboard pointing at it.
 *
 * Three hashes under the store's key prefix: `triage:records` (target → record JSON),
 * `triage:suppressions` (id → rule JSON) and `triage:cases` (case id → case JSON). One `HSET` per change, so each write is a single
 * atomic command and a crash between two of them leaves nothing half-written.
 *
 * Takes the client the deployment already has, typed structurally rather than importing the
 * driver here: the standalone service hands over the `[store.redis]` connection, which carries
 * its own command timeout, so a Redis that stops answering fails a triage call rather than
 * hanging it.
 */

/**
 * The commands this store uses. An ioredis client fits.
 * @experimental
 */
export interface TriageRedisClient {
  hget(key: string, field: string): Promise<string | null>;
  hset(key: string, field: string, value: string): Promise<unknown>;
  hdel(key: string, ...fields: string[]): Promise<number>;
  hvals(key: string): Promise<string[]>;
  hlen(key: string): Promise<number>;
}

/** @experimental */
export interface RedisTriageStoreOptions {
  client: TriageRedisClient;
  /** Default `"hackerpot:"`, the store's own prefix. */
  keyPrefix?: string;
  /** Most records kept. Default 10000. */
  maxRecords?: number;
  /** Most explicit cases kept. Default 5000. @experimental */
  maxCases?: number;
}

const parse = <T>(text: string | null, clean: (value: unknown) => T | undefined): T | undefined => {
  if (text === null) return undefined;
  try {
    return clean(JSON.parse(text));
  } catch {
    return undefined;
  }
};

/** @experimental */
export class RedisTriageStore implements TriageStore {
  readonly kind: string = "redis";
  private readonly client: TriageRedisClient;
  private readonly recordsKey: string;
  private readonly rulesKey: string;
  private readonly maxRecords: number;
  private readonly casesKey: string;
  private readonly maxCases: number;

  constructor(options: RedisTriageStoreOptions) {
    this.client = options.client;
    const prefix = options.keyPrefix ?? "hackerpot:";
    this.recordsKey = `${prefix}triage:records`;
    this.rulesKey = `${prefix}triage:suppressions`;
    this.maxRecords = Math.min(TRIAGE_LIMITS.maxRecords, Math.max(1, options.maxRecords ?? 10_000));
    this.casesKey = `${prefix}triage:cases`;
    this.maxCases = Math.min(CASE_LIMITS.maxCases, Math.max(1, options.maxCases ?? 5000));
  }

  async get(target: string): Promise<TriageRecord | undefined> {
    return parse(await this.client.hget(this.recordsKey, target), cleanRecord);
  }

  async put(record: TriageRecord): Promise<void> {
    await this.client.hset(this.recordsKey, record.target, JSON.stringify(record));
    // Checked after the write rather than before, so concurrent writers from several replicas
    // can each overshoot by one, never undershoot; the next write trims what they left.
    const size = await this.client.hlen(this.recordsKey);
    if (size > this.maxRecords) {
      const drop = evictionOrder(await this.list(), size - this.maxRecords);
      if (drop.length > 0) await this.client.hdel(this.recordsKey, ...drop);
    }
  }

  async list(): Promise<TriageRecord[]> {
    return (await this.client.hvals(this.recordsKey)).map((text) => parse(text, cleanRecord)).filter((r): r is TriageRecord => r !== undefined);
  }

  async remove(targets: readonly string[]): Promise<number> {
    if (targets.length === 0) return 0;
    return this.client.hdel(this.recordsKey, ...targets);
  }

  async suppressions(): Promise<Suppression[]> {
    return (await this.client.hvals(this.rulesKey)).map((text) => parse(text, cleanSuppression)).filter((r): r is Suppression => r !== undefined);
  }

  async putSuppression(suppression: Suppression): Promise<void> {
    await this.client.hset(this.rulesKey, suppression.id, JSON.stringify(suppression));
  }

  async removeSuppression(id: string): Promise<boolean> {
    return (await this.client.hdel(this.rulesKey, id)) > 0;
  }

  async getCase(id: string): Promise<CaseFile | undefined> {
    return parse(await this.client.hget(this.casesKey, id), cleanCase);
  }

  async putCase(record: CaseFile): Promise<void> {
    await this.client.hset(this.casesKey, record.id, JSON.stringify(record));
    // Trimmed after the write, as records are: replicas overshoot by one at most, never undershoot.
    const size = await this.client.hlen(this.casesKey);
    if (size > this.maxCases) {
      const drop = caseEvictionOrder(await this.listCases(), size - this.maxCases);
      if (drop.length > 0) await this.client.hdel(this.casesKey, ...drop);
    }
  }

  async listCases(): Promise<CaseFile[]> {
    return (await this.client.hvals(this.casesKey)).map((text) => parse(text, cleanCase)).filter((c): c is CaseFile => c !== undefined);
  }

  async removeCases(ids: readonly string[]): Promise<number> {
    if (ids.length === 0) return 0;
    return this.client.hdel(this.casesKey, ...ids);
  }
}
