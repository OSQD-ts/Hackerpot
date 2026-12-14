import { applyQuery } from "./query.js";
import type { ExclusiveRunner } from "../cluster/coordinator.js";
import { usableScore } from "./scores.js";
import { DEFAULT_SWEEP_INTERVAL_MS, startSweeper, type RetentionSweep } from "./retention.js";
import { BatchQueue, type SinkStats } from "../notify/batch.js";
import type { HitAnnotation, HitQuery, HitStore, HoneypotHit, SubjectErasure, SubjectExport } from "../types.js";
import { upgradeHit } from "../detectors/legacy.js";
import type { ActiveHold, HoldCheck } from "../holds/index.js";

/**
 * PostgreSQL as a hit store, without making `pg` a dependency.
 *
 * The same arrangement as the Kafka sink (`notify/kafka.ts`): `pg` is an **optional peer
 * dependency**, imported only when the store first needs a connection, and a deployment that
 * configured `[store.postgres]` without installing it fails at startup with the package named.
 * The pool is typed structurally ({@link PgPoolLike}), so a test, or an application that already
 * holds a pool, hands one in and the package is never loaded.
 *
 * **The request path never waits on Postgres.** `record()` queues the hit in a bounded batch
 * queue (the one the SIEM sinks use: new hits dropped and counted past the ceiling, a failing
 * batch retried with backoff and then dropped and counted) and returns. `scoreFor()` answers from
 * an in-process cache of per-address totals, refreshed from the table in the background; an
 * address this process has not seen yet scores what it has recorded here until the first lookup
 * lands. With several replicas that need exact shared scores at once, put a `RedisStore` first in
 * the composite and keep this one for retention and search.
 *
 * **Every value is a bind parameter.** Identifiers (schema, table, partition names) cannot be,
 * so they are validated against a strict pattern when the store is built and then quoted, and
 * partition bounds are dates this code computes. Nothing that arrives in a request is ever part
 * of a statement's text.
 */

/** The part of a `pg` query result this store reads. */
export interface PgResultLike {
  rows: Array<Record<string, unknown>>;
  rowCount?: number | null;
}

/** A checked-out connection: what a transaction runs on. */
export interface PgClientLike {
  query(text: string, values?: unknown[]): Promise<PgResultLike>;
  release(error?: Error | boolean): void;
}

/** The part of a `pg.Pool` this store uses. */
export interface PgPoolLike {
  query(text: string, values?: unknown[]): Promise<PgResultLike>;
  connect(): Promise<PgClientLike>;
  end(): Promise<void>;
  on?(event: "error", listener: (error: Error) => void): unknown;
}

/** How the table is cut into partitions. Fixed when the table is created. */
export type PostgresPartition = "day" | "month";

export interface PostgresStoreOptions {
  /** `postgres://user@host:5432/db`. Not needed when `pool` is given. */
  connectionString?: string;
  /** The password, kept out of the connection string so it can come from a secret reference. */
  password?: string;
  /** Schema the table lives in. Must already exist. Default "public". */
  schema?: string;
  /** The partitioned hits table. Default "hackerpot_hits". */
  table?: string;
  /** Partition size. Default "day". Only read when the table is created; see `migrate()`. */
  partition?: PostgresPartition;
  /** Connections in the pool. Default 10. */
  poolSize?: number;
  /** Server-side `statement_timeout`, ms; the client gives up a second later. Default 5000. */
  statementTimeoutMs?: number;
  /** Connect deadline, ms. Default 5000. */
  connectTimeoutMs?: number;
  /** TLS to the server. Omitted: none (unless the connection string asks for it). */
  tls?: { ca?: string | Buffer; rejectUnauthorized?: boolean };
  /** Most rows `list()` and `query()` return, newest first then reversed. Default 1000, at most 10000. */
  maxHits?: number;
  /** Rows per INSERT. Default 100, at most 1000. */
  batchSize?: number;
  /** Longest a hit waits for its batch, ms. Default 1000. */
  flushMs?: number;
  /** Ceiling on hits waiting to be written. Default 10000. */
  maxQueued?: number;
  /** Run pending migrations the first time a connection is made. Default true. */
  migrateOnStart?: boolean;
  /** How long a cached score is trusted before it is read again in the background, ms. Default 30000. */
  scoreRefreshMs?: number;
  /** Addresses whose score is cached. Default 100000. */
  maxScoreEntries?: number;
  /** Drop partitions wholly older than this many seconds. 0 (the default) keeps everything. */
  retentionSeconds?: number;
  /** How often retention and partition upkeep run. Default 300000 (5 minutes). */
  sweepIntervalMs?: number;
  /**
   * Retention for one tenant's rows in a table several tenants share: their rows past the age
   * are deleted (bounded per pass), since a partition holds every tenant's rows and cannot be
   * dropped for one of them.
   */
  retentionTenant?: string;
  /** Gates the sweep timer's ticks, as on the other shared stores. A direct `sweep()` is never gated. */
  exclusive?: ExclusiveRunner;
  onSweep?: (sweep: RetentionSweep) => void;
  /**
   * Legal holds. While one is active, retention never drops a partition holding a row a hold
   * covers: it deletes that partition's other rows instead (bounded per pass, see `sweep()`), and
   * an erasure keeps held rows. Every selector is translated into SQL (see `heldSql`); a hold that
   * cannot be keeps everything retention would have removed.
   * @experimental
   */
  holds?: HoldCheck;
  /** Where background failures go. Nothing here throws into a request. */
  onError?: (error: Error) => void;
  /** A pool to use instead of loading `pg`. Not ended by `close()`. */
  pool?: PgPoolLike;
  /** Loads the client module. Defaults to `import("pg")`; replaced in tests. */
  loadModule?: () => Promise<unknown>;
  now?: () => number;
}

/** The package name, in one place, because the startup error has to say it exactly. */
export const POSTGRES_PEER_PACKAGE = "pg";

/** The message a deployment sees when `[store.postgres]` is configured and `pg` is not installed. */
export class PostgresClientMissingError extends Error {
  constructor(cause: unknown) {
    super(`[store.postgres] is configured but the optional package "${POSTGRES_PEER_PACKAGE}" is not installed; run \`npm install ${POSTGRES_PEER_PACKAGE}\` beside hackerpot, or remove [store.postgres]`);
    this.name = "PostgresClientMissingError";
    (this as { cause?: unknown }).cause = cause;
  }
}

/** What `migrate()` and `migrationStatus()` report. */
export interface PostgresMigrationStatus {
  /** `schema.table`. */
  table: string;
  /** Versions recorded in the migrations table, ascending. */
  applied: number[];
  /** Versions this build knows and the database has not run. */
  pending: number[];
  /** Applied by this call (only from `migrate()`). */
  ran: number[];
  /** The partition size the table was created with, once it exists. */
  partition?: PostgresPartition;
  /** The partitions that exist, oldest first. */
  partitions: string[];
}

/** Identifiers are checked, never escaped: a name that needs escaping is refused. */
const IDENTIFIER = /^[a-z_][a-z0-9_]{0,39}$/;
/** Most rows a subject export returns, the same bound as the other remote stores. */
const MAX_SUBJECT_EXPORT = 10_000;
/** Rows one tenant-scoped retention pass deletes; the next tick picks up the rest. */
const SWEEP_MAX_ROWS = 10_000;
/** Attempts per batch before the queue drops it; rows are let go of here at the same count. */
const MAX_ATTEMPTS = 3;
/** Score lookups in flight at once. Past it an address is looked up on a later call. */
const MAX_SCORE_LOOKUPS = 32;

/**
 * The migrations, in order. Each runs once, in the transaction that records it, under an
 * advisory lock on the table's name, so replicas starting together apply each exactly once and
 * the rest wait and find nothing to do. `{t}` is the quoted `schema.table`, `{n}` the bare table
 * name for index names, `{m}` the quoted migrations table. Never edit a released entry: add one.
 */
const MIGRATIONS: ReadonlyArray<{ version: number; name: string; statements: (t: string, n: string, partition: PostgresPartition, settings: string) => string[] }> = [
  {
    version: 1,
    name: "hits table, range-partitioned on ts",
    statements: (t, _n, partition, settings) => [
      `CREATE TABLE IF NOT EXISTS ${settings} (key text PRIMARY KEY, value text NOT NULL)`,
      // Recorded once: changing `partition` later cannot re-cut partitions that exist.
      `INSERT INTO ${settings} (key, value) VALUES ('partition', '${partition}') ON CONFLICT (key) DO NOTHING`,
      `CREATE TABLE IF NOT EXISTS ${t} (
        seq bigserial,
        id text NOT NULL,
        ts timestamptz NOT NULL,
        ip text NOT NULL,
        tenant text,
        sensor text,
        site text,
        fingerprint text,
        detectors text[] NOT NULL DEFAULT '{}',
        score double precision NOT NULL DEFAULT 0,
        doc jsonb NOT NULL
      ) PARTITION BY RANGE (ts)`,
    ],
  },
  {
    version: 2,
    name: "indexes for the dashboard's filters",
    statements: (t, n) => [
      // (id, ts) is unique so a batch retried after a lost acknowledgement is not written twice.
      `CREATE UNIQUE INDEX IF NOT EXISTS ${n}_id_ts_key ON ${t} (id, ts)`,
      `CREATE INDEX IF NOT EXISTS ${n}_ts_idx ON ${t} (ts DESC, seq DESC)`,
      `CREATE INDEX IF NOT EXISTS ${n}_ip_ts_idx ON ${t} (ip, ts DESC)`,
      `CREATE INDEX IF NOT EXISTS ${n}_tenant_ts_idx ON ${t} (tenant, ts DESC)`,
      `CREATE INDEX IF NOT EXISTS ${n}_fingerprint_ts_idx ON ${t} (fingerprint, ts DESC)`,
      `CREATE INDEX IF NOT EXISTS ${n}_sensor_ts_idx ON ${t} (sensor, ts DESC)`,
      `CREATE INDEX IF NOT EXISTS ${n}_detectors_idx ON ${t} USING gin (detectors)`,
    ],
  },
];

/** The newest migration this build knows. */
export const POSTGRES_SCHEMA_VERSION = MIGRATIONS[MIGRATIONS.length - 1]!.version;

/** A queued hit, kept addressable until it is written so an erasure or a late verdict can reach it. */
interface PendingRow {
  seq: number;
  hit: HoneypotHit;
  /** Set by an erasure that arrived while the row waited: it is skipped, never written. */
  erased: boolean;
  /** True while its batch is being written: too late to change in place. */
  sending: boolean;
  /** Write attempts so far. */
  attempts: number;
}

/** One cached per-address total. */
interface CachedScore {
  total: number;
  /** When the table was last read for it; 0 never. */
  fetchedAt: number;
}

/** Strings Postgres refuses: NUL anywhere, and UTF-16 surrogates without their pair. */
const UNSTORABLE = /\0|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;
/** `\u0000` in JSON text, not preceded by an escaping backslash: jsonb refuses it even in a key. */
const JSON_NUL = /(?<!\\)((?:\\\\)*)\\u0000/g;

/** `value` with what Postgres cannot store replaced by U+FFFD. */
function storable(value: string): string {
  return value.replace(UNSTORABLE, "�");
}

/**
 * A value as jsonb text. Request content is attacker-chosen, and one NUL byte in a header would
 * otherwise fail the whole batch it rode in, so every string is made storable first.
 */
function jsonText(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) => (typeof v === "string" ? storable(v) : v)).replace(JSON_NUL, "$1\\ufffd");
}

/** Reads a row's `doc` whether the driver parsed it (jsonb) or handed back text. */
function decode(doc: unknown): HoneypotHit | undefined {
  try {
    const value = typeof doc === "string" ? JSON.parse(doc) : doc;
    if (value === null || typeof value !== "object" || typeof (value as { ip?: unknown }).ip !== "string") return undefined;
    return upgradeHit(value as HoneypotHit);
  } catch {
    return undefined;
  }
}

/** The start of the partition holding `ms`, as epoch ms, UTC. */
function partitionStart(ms: number, partition: PostgresPartition): number {
  const d = new Date(ms);
  return partition === "day" ? Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()) : Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1);
}

/** The start of the partition after the one starting at `start`. */
function partitionEnd(start: number, partition: PostgresPartition): number {
  const d = new Date(start);
  return partition === "day" ? Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1) : Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1);
}

/** `<table>_p20261214` or `<table>_p202612`. */
function partitionSuffix(start: number, partition: PostgresPartition): string {
  const iso = new Date(start).toISOString();
  return partition === "day" ? `${iso.slice(0, 4)}${iso.slice(5, 7)}${iso.slice(8, 10)}` : `${iso.slice(0, 4)}${iso.slice(5, 7)}`;
}

/** The range a partition name covers, or undefined for a table this store did not name. */
function partitionRange(name: string, table: string): { start: number; end: number; partition: PostgresPartition } | undefined {
  const match = new RegExp(`^${table}_p(\\d{4})(\\d{2})(\\d{2})?$`).exec(name);
  if (!match) return undefined;
  const [, y, m, d] = match;
  const partition: PostgresPartition = d === undefined ? "month" : "day";
  const start = Date.UTC(Number(y), Number(m) - 1, d === undefined ? 1 : Number(d));
  if (!Number.isFinite(start)) return undefined;
  return { start, end: partitionEnd(start, partition), partition };
}

/**
 * A `doc` timestamp `Date.parse` reads. A hit whose timestamp does not parse was given its write
 * time as `ts`, and `matchesHold` cannot place it outside a hold's range, so such a row counts as
 * inside every range. The pattern is looser than `Date.parse` only in the direction of keeping.
 */
const PARSEABLE_TS = "doc->>'timestamp' ~ '^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])'";

/**
 * The active holds as one SQL condition, true for a row any of them covers, its values added
 * through `param`. Undefined when a hold cannot be translated: the caller then deletes nothing.
 *
 * Each selector has a column of its own, written from the same hit as `doc` (`storable` applied,
 * as on insert, which can only make more rows match): `ips` (pseudonym tokens already included by
 * `active()`) and case addresses on `ip`, incidents on `id`, actors and `query.fingerprint` on
 * `fingerprint`, the range on `ts`, the detector on `detectors`, sensor, site and tenant on their
 * columns. A NULL column (a hit without a fingerprint, say) leaves its comparison NULL, which the
 * callers read with `IS TRUE` / `IS NOT TRUE`, as `matchesHold` reads an absent field: no match.
 */
function heldSql(holds: readonly ActiveHold[], param: (value: unknown, cast?: string) => string): string | undefined {
  const any = (values: ReadonlySet<string>): string => param([...values].map(storable), "::text[]");
  const one = (value: string): string => param(storable(value));
  const clauses: string[] = [];
  for (const hold of holds) {
    // A bound that did not parse: `matchesHold` would ignore it, which no SQL here says exactly.
    if ((hold.fromMs !== undefined && !Number.isFinite(hold.fromMs)) || (hold.toMs !== undefined && !Number.isFinite(hold.toMs))) return undefined;
    const and: string[] = [];
    if (hold.ips !== undefined) and.push(`ip = ANY(${any(hold.ips)})`);
    if (hold.fromMs !== undefined || hold.toMs !== undefined) {
      const range: string[] = [];
      if (hold.fromMs !== undefined) range.push(`ts >= ${param(new Date(hold.fromMs).toISOString(), "::timestamptz")}`);
      if (hold.toMs !== undefined) range.push(`ts <= ${param(new Date(hold.toMs).toISOString(), "::timestamptz")}`);
      and.push(`((${range.join(" AND ")}) OR doc->>'timestamp' IS NULL OR NOT (${PARSEABLE_TS}))`);
    }
    if (hold.incidents !== undefined) and.push(`id = ANY(${any(hold.incidents)})`);
    if (hold.caseMembers !== undefined) {
      const m = hold.caseMembers;
      and.push(`(id = ANY(${any(m.incidents)}) OR ip = ANY(${any(m.ips)}) OR fingerprint = ANY(${any(m.actors)}))`);
    }
    const q = hold.query;
    if (q !== undefined) {
      if (q.fingerprint !== undefined) and.push(`fingerprint = ${one(q.fingerprint)}`);
      if (q.detector !== undefined) and.push(`detectors @> ARRAY[${one(q.detector)}]::text[]`);
      if (q.sensor !== undefined) and.push(`sensor = ${one(q.sensor)}`);
      if (q.site !== undefined) and.push(`site = ${one(q.site)}`);
      if (q.tenant !== undefined) and.push(`tenant = ${one(q.tenant)}`);
    }
    // A hold with no constraint left covers every row, as `matchesHold` says.
    clauses.push(and.length === 0 ? "TRUE" : `(${and.join(" AND ")})`);
  }
  return clauses.length === 0 ? "FALSE" : `(${clauses.join(" OR ")})`;
}

export class PostgresStore implements HitStore {
  private readonly opts: PostgresStoreOptions;
  private readonly schemaName: string;
  private readonly tableName: string;
  /** `"schema"."table"`. */
  private readonly qualified: string;
  private readonly migrationsTable: string;
  private readonly settingsTable: string;
  private readonly lockName: string;
  private readonly maxHits: number;
  private readonly now: () => number;
  private readonly queue: BatchQueue<PendingRow>;
  private readonly retentionSeconds: number;
  private readonly stopSweeper: (() => void) | undefined;
  private readonly scoreRefreshMs: number;
  private readonly maxScoreEntries: number;
  private pool: PgPoolLike | undefined;
  private ownsPool = false;
  private creating: Promise<PgPoolLike> | undefined;
  private readying: Promise<void> | undefined;
  private ready = false;
  /** The partition size the table actually has, read back after migrating. */
  private partition: PostgresPartition;
  /** Partition starts known to exist, so a batch does not ask for them again. */
  private readonly partitions = new Set<number>();
  /** Queued rows by sequence, oldest first: what an erasure or annotation may still change. */
  private readonly unsent = new Map<number, PendingRow>();
  private nextSeq = 0;
  /** The batch being written, awaited by an erasure so nothing it held survives it. */
  private inFlight: Promise<void> | undefined;
  private readonly scores = new Map<string, CachedScore>();
  private readonly lookups = new Set<string>();
  /** Rows refused one by one after their batch was refused, and dropped. */
  private rejected = 0;
  private closed = false;
  private readonly holds: HoldCheck | undefined;
  /** Ids of holds already reported as untranslatable, so a sweep every five minutes says it once. */
  private readonly untranslatable = new Set<string>();

  constructor(options: PostgresStoreOptions) {
    const schema = options.schema ?? "public";
    const table = options.table ?? "hackerpot_hits";
    if (!IDENTIFIER.test(schema)) throw new Error(`PostgresStore: schema "${schema}" must be lowercase letters, digits and _, at most 40 characters`);
    if (!IDENTIFIER.test(table)) throw new Error(`PostgresStore: table "${table}" must be lowercase letters, digits and _, at most 40 characters`);
    if (options.pool === undefined && (options.connectionString ?? "") === "") throw new Error("PostgresStore: a connection string or a pool is required");
    this.opts = options;
    this.schemaName = schema;
    this.tableName = table;
    this.qualified = `"${schema}"."${table}"`;
    this.migrationsTable = `"${schema}"."${table}_migrations"`;
    this.settingsTable = `"${schema}"."${table}_settings"`;
    this.lockName = `hackerpot:${schema}.${table}`;
    this.partition = options.partition ?? "day";
    if (this.partition !== "day" && this.partition !== "month") throw new Error(`PostgresStore: partition must be "day" or "month"`);
    this.maxHits = Math.max(1, Math.min(options.maxHits ?? 1000, 10_000));
    this.now = options.now ?? Date.now;
    this.pool = options.pool;
    this.scoreRefreshMs = Math.max(1000, options.scoreRefreshMs ?? 30_000);
    this.maxScoreEntries = Math.max(1, options.maxScoreEntries ?? 100_000);
    const batchSize = Math.max(1, Math.min(options.batchSize ?? 100, 1000));
    this.queue = new BatchQueue<PendingRow>({
      name: "postgres",
      batchSize,
      flushMs: Math.max(1, options.flushMs ?? 1000),
      maxQueued: options.maxQueued ?? 10_000,
      maxRetries: MAX_ATTEMPTS,
      ...(options.onError !== undefined ? { onError: options.onError } : {}),
      send: (batch) => this.write(batch),
    });
    this.retentionSeconds = Math.max(0, options.retentionSeconds ?? 0);
    this.holds = options.holds;
    // Partition upkeep (creating the next ones) and retention share one timer, so a store with
    // retention off still has tomorrow's partition before midnight.
    const report = (error: Error): void => this.opts.onError?.(error);
    const exclusive = options.exclusive;
    this.stopSweeper = startSweeper(options.sweepIntervalMs ?? DEFAULT_SWEEP_INTERVAL_MS, () => (exclusive ? exclusive(() => this.sweep()) : this.sweep()), report);
  }

  /**
   * Loads `pg` and starts connecting, running migrations when `migrateOnStart` is on. Rejects with
   * {@link PostgresClientMissingError} when the package is absent: a configuration error the
   * operator must see at startup. A server that is down is not one: it is reported through
   * `onError`, and every later write tries again.
   */
  async start(): Promise<void> {
    await this.getPool();
    // Without migrate_on_start the first write says what is pending; starting changes nothing.
    if (this.opts.migrateOnStart === false) return;
    void this.ensureReady().catch((error: unknown) => this.opts.onError?.(new Error(`postgres: not ready yet (${error instanceof Error ? error.message : String(error)}); hits are queued up to the ceiling and dropped past it`)));
  }

  /** Writes what is queued and closes the pool this store opened. */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.stopSweeper?.();
    await this.queue.close();
    if (this.ownsPool && this.pool !== undefined) await this.pool.end().catch((error: unknown) => this.opts.onError?.(error as Error));
  }

  /** Delivery counters, for `/metrics`: written, dropped at the ceiling, given up after retries, waiting. */
  stats(): SinkStats & { rejected: number } {
    return { ...this.queue.snapshot(), rejected: this.rejected };
  }

  /** `schema.table`, for the startup log. */
  get target(): string {
    return `${this.schemaName}.${this.tableName}`;
  }

  /** Queues the hit. Synchronous and never throws: it sits on the hit path. */
  record(hit: HoneypotHit): void {
    try {
      const row: PendingRow = { seq: this.nextSeq++, hit, erased: false, sending: false, attempts: 0 };
      const before = this.queue.snapshot().dropped;
      this.queue.push(row);
      if (this.queue.snapshot().dropped === before) {
        this.unsent.set(row.seq, row);
        // The queue bounds itself; this map follows it, and a row it gave up on is not kept here.
        while (this.unsent.size > (this.opts.maxQueued ?? 10_000) + 1000) this.unsent.delete(this.unsent.keys().next().value!);
      }
      const cached = this.scores.get(hit.ip);
      if (cached !== undefined) cached.total += usableScore(hit.score);
      else this.cacheScore(hit.ip, { total: usableScore(hit.score), fetchedAt: 0 });
    } catch (error) {
      this.opts.onError?.(error instanceof Error ? error : new Error(String(error)));
    }
  }

  /**
   * The cached total for `ip`, never waiting on the database. A missing or stale entry is read
   * again in the background, and the next call sees the answer.
   */
  scoreFor(ip: string): number {
    const cached = this.scores.get(ip);
    if (cached === undefined || this.now() - cached.fetchedAt >= this.scoreRefreshMs) this.lookupScore(ip);
    return cached?.total ?? 0;
  }

  /** The newest `maxHits` rows, oldest first. Never throws: a failed read is an empty one, reported. */
  async list(): Promise<HoneypotHit[]> {
    return this.query({});
  }

  /**
   * A filtered read, every filter in SQL with its value as a parameter: `ip`, `fingerprint`,
   * `sensor`, `site` and the tenant list as equality on their own columns, `detector` as array
   * containment on the GIN-indexed `detectors`, `sinceMs` as a range on `ts`. All of them are
   * exact on this schema, so the limit is applied in SQL too. The answer still goes through
   * `applyQuery`, which keeps it identical to every other store's.
   *
   * Hits still waiting in the queue (up to `flushMs`) are not in it yet.
   */
  async query(query: HitQuery): Promise<HoneypotHit[]> {
    try {
      await this.ensureReady();
      const where: string[] = [];
      const values: unknown[] = [];
      const param = (value: unknown, cast = ""): string => {
        values.push(value);
        return `$${values.length}${cast}`;
      };
      if (query.ip !== undefined) where.push(`ip = ${param(query.ip)}`);
      if (query.fingerprint !== undefined) where.push(`fingerprint = ${param(query.fingerprint)}`);
      if (query.sensor !== undefined) where.push(`sensor = ${param(query.sensor)}`);
      if (query.site !== undefined) where.push(`site = ${param(query.site)}`);
      if (query.detector !== undefined) where.push(`detectors @> ARRAY[${param(query.detector)}]::text[]`);
      // An empty list matches nothing (`= ANY('{}')` is false), which is the fail-closed rule.
      if (query.tenants !== undefined) where.push(`tenant = ANY(${param([...query.tenants], "::text[]")})`);
      if (query.sinceMs !== undefined) {
        if (!Number.isFinite(query.sinceMs)) return [];
        where.push(`ts >= ${param(new Date(query.sinceMs).toISOString(), "::timestamptz")}`);
      }
      const limit = query.limit !== undefined && query.limit >= 0 ? Math.min(query.limit, this.maxHits) : this.maxHits;
      const sql = `SELECT doc FROM ${this.qualified}${where.length > 0 ? ` WHERE ${where.join(" AND ")}` : ""} ORDER BY ts DESC, seq DESC LIMIT ${param(limit)}`;
      const result = await this.getPoolSync().query(sql, values);
      const hits = result.rows.map((row) => decode(row["doc"])).filter((hit): hit is HoneypotHit => hit !== undefined);
      return applyQuery(hits.reverse(), query);
    } catch (error) {
      this.opts.onError?.(error instanceof Error ? error : new Error(String(error)));
      return [];
    }
  }

  /**
   * Adds a late field to a recorded hit. A hit still queued is changed in place, so it is
   * written with the verdict; one already written is updated by id. A hit in the batch being
   * written is waited for, then updated. Off the request path; may reject.
   */
  async annotate(id: string, patch: HitAnnotation): Promise<void> {
    if (patch.reputation === undefined || id === "") return;
    for (const row of this.unsent.values()) {
      if (row.hit.id === id && !row.erased && !row.sending) {
        row.hit = { ...row.hit, reputation: patch.reputation };
        return;
      }
    }
    await this.ensureReady();
    const update = async (): Promise<number> => {
      const result = await this.getPoolSync().query(`UPDATE ${this.qualified} SET doc = jsonb_set(doc, '{reputation}', $2::jsonb, true) WHERE id = $1`, [id, jsonText(patch.reputation)]);
      return result.rowCount ?? 0;
    };
    if ((await update()) > 0 || this.inFlight === undefined) return;
    await this.inFlight.catch(() => undefined);
    await update();
  }

  /**
   * Every row from `ip`, oldest first, up to 10 000, plus any still queued. Throws on a database
   * error: an access request answered with "nothing" because the server was down would be a
   * wrong answer, not a degraded one.
   */
  async exportSubject(ip: string): Promise<SubjectExport[]> {
    await this.ensureReady();
    const result = await this.getPoolSync().query(`SELECT doc FROM ${this.qualified} WHERE ip = $1 ORDER BY ts ASC, seq ASC LIMIT $2`, [ip, MAX_SUBJECT_EXPORT + 1]);
    const hits = result.rows.map((row) => decode(row["doc"])).filter((hit): hit is HoneypotHit => hit !== undefined);
    const truncated = hits.length > MAX_SUBJECT_EXPORT;
    const out = hits.slice(0, MAX_SUBJECT_EXPORT);
    for (const row of this.unsent.values()) if (row.hit.ip === ip && !row.erased && out.length < MAX_SUBJECT_EXPORT) out.push(row.hit);
    return [{ store: "postgres", hits: out, truncated }];
  }

  /**
   * Deletes every row from `ip`. Rows still queued are marked so they are never written, the
   * batch being written is waited for so nothing it held survives, and the cached score goes.
   * Rows an active legal hold covers are kept, queued or written. Throws on a database error,
   * for the reason `exportSubject` does.
   */
  async eraseSubject(ip: string): Promise<SubjectErasure[]> {
    let removed = 0;
    let kept = 0;
    const holds = this.holds?.hasActive() ? this.holds : undefined;
    for (const row of this.unsent.values()) {
      if (row.hit.ip !== ip || row.erased || row.sending) continue;
      if (holds?.isHeld(row.hit) === true) kept += 1;
      else {
        row.erased = true;
        removed += 1;
      }
    }
    const scores = this.scores.delete(ip) ? 1 : 0;
    await this.inFlight?.catch(() => undefined);
    await this.ensureReady();
    // Defence in depth: `SubjectRequests` refuses an erasure of held data before it gets here.
    const values: unknown[] = [ip];
    const held = holds ? this.heldClause(holds, values) : "FALSE";
    if (held === undefined) {
      this.scores.delete(ip);
      return [{ store: "postgres", removed, scores, errors: ["an active legal hold could not be translated into SQL; no stored row was deleted"] }];
    }
    const pool = this.getPoolSync();
    const result = await pool.query(holds ? `DELETE FROM ${this.qualified} WHERE ip = $1 AND ${held} IS NOT TRUE` : `DELETE FROM ${this.qualified} WHERE ip = $1`, values);
    if (holds) kept += Number((await pool.query(`SELECT count(*) AS n FROM ${this.qualified} WHERE ip = $1 AND ${held}`, values)).rows[0]?.["n"]) || 0;
    // A lookup that started before the erasure could put the old total back.
    this.scores.delete(ip);
    return [{ store: "postgres", removed: removed + (result.rowCount ?? 0), scores, ...(kept > 0 ? { errors: [`${kept} record(s) under a legal hold were kept`] } : {}) }];
  }

  /** Every pseudonym in `ip`, at most `limit`, for `hackerpot privacy rekey`. */
  async pseudonymTokens(limit: number): Promise<Set<string>> {
    await this.ensureReady();
    const result = await this.getPoolSync().query(`SELECT DISTINCT ip FROM ${this.qualified} WHERE ip LIKE 'ph:%' LIMIT $1`, [Math.max(0, limit)]);
    return new Set(result.rows.map((row) => row["ip"]).filter((ip): ip is string => typeof ip === "string"));
  }

  /**
   * Rewrites `ip` (the column and the document's field) from old tokens to new, 500 a
   * statement. Idempotent, so a run that stops part-way is finished by running it again.
   */
  async remapPseudonyms(mapping: ReadonlyMap<string, string>): Promise<{ updated: number; failures: number }> {
    await this.ensureReady();
    const entries = [...mapping];
    let updated = 0;
    for (let i = 0; i < entries.length; i += 500) {
      const batch = entries.slice(i, i + 500);
      const result = await this.getPoolSync().query(
        `UPDATE ${this.qualified} AS h SET ip = m.next, doc = jsonb_set(h.doc, '{ip}', to_jsonb(m.next), true) FROM unnest($1::text[], $2::text[]) AS m(prev, next) WHERE h.ip = m.prev`,
        [batch.map(([from]) => from), batch.map(([, to]) => to)],
      );
      updated += result.rowCount ?? 0;
    }
    return { updated, failures: 0 };
  }

  /**
   * Readiness: `SELECT 1` under a deadline of at most two seconds. Never throws and never
   * reports: a probe is not a failure worth a log line per scrape.
   */
  async ping(): Promise<boolean> {
    let timer: NodeJS.Timeout | undefined;
    try {
      const pool = await this.getPool();
      const deadline = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("timeout")), Math.min(this.opts.statementTimeoutMs ?? 5000, 2000));
        timer.unref?.();
      });
      await Promise.race([pool.query("SELECT 1"), deadline]);
      return true;
    } catch {
      return false;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /**
   * Applies pending migrations under the advisory lock and reports. Safe to run from several
   * replicas, and from `hackerpot store migrate` beside a running service. Throws on failure.
   */
  async migrate(): Promise<PostgresMigrationStatus> {
    const pool = await this.getPool();
    const client = await pool.connect();
    const ran: number[] = [];
    try {
      await client.query("BEGIN");
      await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [this.lockName]);
      await client.query(`CREATE TABLE IF NOT EXISTS ${this.migrationsTable} (version integer PRIMARY KEY, name text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`);
      const applied = new Set((await client.query(`SELECT version FROM ${this.migrationsTable}`)).rows.map((row) => Number(row["version"])));
      for (const migration of MIGRATIONS) {
        if (applied.has(migration.version)) continue;
        for (const statement of migration.statements(this.qualified, this.tableName, this.partition, this.settingsTable)) await client.query(statement);
        await client.query(`INSERT INTO ${this.migrationsTable} (version, name) VALUES ($1, $2)`, [migration.version, migration.name]);
        ran.push(migration.version);
      }
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      client.release(true);
      throw error;
    }
    client.release();
    const status = await this.migrationStatus();
    return { ...status, ran };
  }

  /** What has been applied and what is pending, without changing anything. Throws on failure. */
  async migrationStatus(): Promise<PostgresMigrationStatus> {
    const pool = await this.getPool();
    const exists = await pool.query("SELECT to_regclass($1) AS migrations, to_regclass($2) AS settings", [`${this.schemaName}.${this.tableName}_migrations`, `${this.schemaName}.${this.tableName}_settings`]);
    const applied = exists.rows[0]?.["migrations"] ? (await pool.query(`SELECT version FROM ${this.migrationsTable} ORDER BY version`)).rows.map((row) => Number(row["version"])) : [];
    let partition: PostgresPartition | undefined;
    if (exists.rows[0]?.["settings"]) {
      const value = (await pool.query(`SELECT value FROM ${this.settingsTable} WHERE key = 'partition'`)).rows[0]?.["value"];
      if (value === "day" || value === "month") partition = value;
    }
    const partitions = applied.length > 0 ? (await this.listPartitions(pool)).map((p) => p.name) : [];
    return {
      table: this.target,
      applied,
      pending: MIGRATIONS.map((m) => m.version).filter((v) => !applied.includes(v)),
      ran: [],
      ...(partition !== undefined ? { partition } : {}),
      partitions,
    };
  }

  /**
   * One upkeep pass: creates the current and the next partition, then applies retention.
   * Without a tenant, partitions whose whole range is older than the cutoff are dropped, so
   * a row is kept up to one partition longer than the retention age. With `retentionTenant`,
   * that tenant's rows past the age are deleted, at most 10 000 a pass. While a legal hold is
   * active, an expired partition holding a row a hold covers is not dropped: its other rows are
   * deleted (at most 10 000 a pass, across partitions) and the partition goes on a later pass,
   * once nothing in it is held. Throws on a database error, which the sweeper reports; the next
   * tick tries again.
   */
  async sweep(): Promise<RetentionSweep | undefined> {
    await this.ensureReady();
    const now = this.now();
    const current = partitionStart(now, this.partition);
    await this.ensurePartitions([current, partitionEnd(current, this.partition)]);
    if (this.retentionSeconds === 0) return undefined;
    const cutoffMs = now - this.retentionSeconds * 1000;
    const cutoff = new Date(cutoffMs).toISOString();
    const pool = this.getPoolSync();
    const holds = this.holds?.hasActive() ? this.holds : undefined;
    let removed = 0;
    if (this.opts.retentionTenant !== undefined) {
      const values: unknown[] = [this.opts.retentionTenant, cutoff, SWEEP_MAX_ROWS];
      const held = holds ? this.heldClause(holds, values) : "FALSE";
      // A hold that cannot be translated keeps every row this pass would have deleted.
      if (held !== undefined) {
        const result = await pool.query(`DELETE FROM ${this.qualified} WHERE (id, ts) IN (SELECT id, ts FROM ${this.qualified} WHERE tenant = $1 AND ts < $2::timestamptz${holds ? ` AND ${held} IS NOT TRUE` : ""} LIMIT $3)`, values);
        removed = result.rowCount ?? 0;
      }
    } else {
      let budget = SWEEP_MAX_ROWS;
      for (const partition of await this.listPartitions(pool)) {
        if (partition.end > cutoffMs) continue;
        const client = await pool.connect();
        let kept = false;
        try {
          await client.query("BEGIN");
          await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [this.lockName]);
          const exists = await client.query("SELECT to_regclass($1) AS name", [`${this.schemaName}.${partition.name}`]);
          if (exists.rows[0]?.["name"]) {
            const name = `"${this.schemaName}"."${partition.name}"`;
            if (holds) {
              // Writes wait from here to the commit, so no held row can land between the check and
              // the drop; reads go on.
              await client.query(`LOCK TABLE ${name} IN SHARE ROW EXCLUSIVE MODE`);
              const values: unknown[] = [];
              const held = this.heldClause(holds, values);
              if (held === undefined) {
                // Untranslatable: the partition is kept whole until the hold is lifted.
                kept = true;
              } else if ((await client.query(`SELECT 1 FROM ${name} WHERE ${held} LIMIT 1`, values)).rows.length > 0) {
                // A held row inside: the partition stays and only its other rows go, bounded per
                // pass. It is dropped on a later pass, once nothing in it is held.
                kept = true;
                if (budget > 0) {
                  const result = await client.query(`DELETE FROM ${name} WHERE (id, ts) IN (SELECT id, ts FROM ${name} WHERE ${held} IS NOT TRUE LIMIT $${values.length + 1})`, [...values, budget]);
                  removed += result.rowCount ?? 0;
                  budget -= result.rowCount ?? 0;
                }
              }
            }
            if (!kept) {
              const counted = await client.query(`SELECT count(*) AS n FROM ${name}`);
              removed += Number(counted.rows[0]?.["n"]) || 0;
              await client.query(`DROP TABLE IF EXISTS ${name}`);
            }
          }
          await client.query("COMMIT");
          client.release();
        } catch (error) {
          await client.query("ROLLBACK").catch(() => undefined);
          client.release(true);
          throw error;
        }
        if (!kept) this.partitions.delete(partition.start);
      }
    }
    if (removed === 0) return undefined;
    const report: RetentionSweep = { store: "postgres", removedHits: removed, removedScores: 0, cutoff };
    this.opts.onSweep?.(report);
    return report;
  }

  // --- internals -----------------------------------------------------------------------

  /**
   * `heldSql` over the active holds, its values appended to `values`. Undefined when a hold
   * cannot be translated, reported once per hold.
   */
  private heldClause(holds: HoldCheck, values: unknown[]): string | undefined {
    const active = holds.active();
    const clause = heldSql(active, (value, cast = "") => {
      values.push(value);
      return `$${values.length}${cast}`;
    });
    if (clause === undefined) {
      const unparsed = (ms: number | undefined): boolean => ms !== undefined && !Number.isFinite(ms);
      const fresh = active.filter((hold) => unparsed(hold.fromMs) || unparsed(hold.toMs)).map((hold) => hold.id).filter((id) => !this.untranslatable.has(id));
      for (const id of fresh) this.untranslatable.add(id);
      if (fresh.length > 0) this.opts.onError?.(new Error(`postgres: an active legal hold (${fresh.join(", ")}) has a range that does not parse and cannot be put into SQL; retention and erasure keep every row until it is lifted`));
    }
    return clause;
  }

  /** Writes one batch. Rejecting hands it back to the queue's retry and drop accounting. */
  private write(batch: PendingRow[]): Promise<void> {
    for (const row of batch) row.sending = true;
    const job = (async () => {
      const rows = batch.filter((row) => !row.erased);
      if (rows.length > 0) {
        await this.ensureReady();
        await this.ensurePartitions(rows.map((row) => this.timeOf(row.hit)));
        try {
          await this.insert(rows);
        } catch (error) {
          // A data error (SQLSTATE class 22) is one row Postgres refuses, not an outage: retrying
          // the batch would fail the same way and drop every hit in it. Write them one by one
          // instead and drop only the ones that are refused again.
          if (!isDataError(error)) throw error;
          for (const row of rows) {
            try {
              await this.insert([row]);
            } catch (single) {
              if (!isDataError(single)) throw single;
              this.rejected += 1;
              this.opts.onError?.(new Error(`postgres: hit ${row.hit.id} was refused and dropped (${(single as Error).message})`));
            }
          }
        }
      }
      for (const row of batch) this.unsent.delete(row.seq);
    })();
    // A batch the queue is about to drop is dropped here too, so an export or a score never
    // counts a hit that will not be written.
    job.catch(() => {
      for (const row of batch) if (++row.attempts >= MAX_ATTEMPTS) this.unsent.delete(row.seq);
    });
    const settled = job.finally(() => {
      // A batch handed back for a retry can be changed in place again until the next attempt.
      for (const row of batch) row.sending = false;
    });
    this.inFlight = settled.then(
      () => undefined,
      () => undefined,
    );
    return settled;
  }

  private async insert(rows: PendingRow[]): Promise<void> {
    const values: unknown[] = [];
    const tuples: string[] = [];
    for (const { hit } of rows) {
      const base = values.length;
      const detectors = [...new Set((hit.detections ?? []).map((d) => d.detector).filter((d): d is string => typeof d === "string").map(storable))];
      values.push(
        storable(String(hit.id ?? "")),
        new Date(this.timeOf(hit)).toISOString(),
        storable(String(hit.ip)),
        hit.sensor?.tenant !== undefined ? storable(hit.sensor.tenant) : null,
        hit.sensor?.id !== undefined ? storable(hit.sensor.id) : null,
        hit.sensor?.site !== undefined ? storable(hit.sensor.site) : null,
        hit.fingerprint !== undefined ? storable(hit.fingerprint) : null,
        detectors,
        usableScore(hit.score),
        jsonText(hit),
      );
      const p = (i: number): string => `$${base + i}`;
      tuples.push(`(${p(1)}, ${p(2)}::timestamptz, ${p(3)}, ${p(4)}, ${p(5)}, ${p(6)}, ${p(7)}, ${p(8)}::text[], ${p(9)}, ${p(10)}::jsonb)`);
    }
    await this.getPoolSync().query(`INSERT INTO ${this.qualified} (id, ts, ip, tenant, sensor, site, fingerprint, detectors, score, doc) VALUES ${tuples.join(", ")} ON CONFLICT DO NOTHING`, values);
  }

  /** The hit's time, or now for one whose timestamp does not parse: it must land in some partition. */
  private timeOf(hit: HoneypotHit): number {
    const at = Date.parse(hit.timestamp);
    return Number.isFinite(at) ? at : this.now();
  }

  /** Creates any missing partition for the given times, under the advisory lock. */
  private async ensurePartitions(times: number[]): Promise<void> {
    const starts = [...new Set(times.map((ms) => partitionStart(ms, this.partition)))].filter((start) => !this.partitions.has(start));
    if (starts.length === 0) return;
    const client = await this.getPoolSync().connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [this.lockName]);
      for (const start of starts) {
        const name = `"${this.schemaName}"."${this.tableName}_p${partitionSuffix(start, this.partition)}"`;
        // DDL takes no bind parameters; both bounds are ISO instants computed above.
        await client.query(`CREATE TABLE IF NOT EXISTS ${name} PARTITION OF ${this.qualified} FOR VALUES FROM ('${new Date(start).toISOString()}') TO ('${new Date(partitionEnd(start, this.partition)).toISOString()}')`);
      }
      await client.query("COMMIT");
      client.release();
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      client.release(true);
      throw error;
    }
    for (const start of starts) this.partitions.add(start);
  }

  /** This table's partitions, oldest first, by the names this store gives them. */
  private async listPartitions(pool: PgPoolLike): Promise<Array<{ name: string; start: number; end: number }>> {
    const result = await pool.query(
      "SELECT c.relname AS name FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent JOIN pg_namespace n ON n.oid = p.relnamespace WHERE n.nspname = $1 AND p.relname = $2",
      [this.schemaName, this.tableName],
    );
    const out: Array<{ name: string; start: number; end: number }> = [];
    for (const row of result.rows) {
      const name = String(row["name"]);
      const range = partitionRange(name, this.tableName);
      if (range) out.push({ name, start: range.start, end: range.end });
    }
    return out.sort((a, b) => a.start - b.start);
  }

  /** Migrates (or checks) once, then reads the partition size back. Retried after a failure. */
  private ensureReady(): Promise<void> {
    if (this.ready) return Promise.resolve();
    this.readying ??= (async () => {
      const status = this.opts.migrateOnStart === false ? await this.migrationStatus() : await this.migrate();
      if (status.pending.length > 0) throw new Error(`${this.target} needs migration(s) ${status.pending.join(", ")}; run \`hackerpot store migrate\` or set migrate_on_start = true`);
      if (status.partition !== undefined && status.partition !== this.partition) {
        this.opts.onError?.(new Error(`postgres: ${this.target} was created with ${status.partition} partitions; partition = "${this.partition}" is ignored, since existing partitions cannot be re-cut`));
        this.partition = status.partition;
      }
      for (const name of status.partitions) {
        const range = partitionRange(name, this.tableName);
        if (range && range.partition === this.partition) this.partitions.add(range.start);
      }
      this.ready = true;
    })().finally(() => {
      this.readying = undefined;
    });
    return this.readying;
  }

  private getPoolSync(): PgPoolLike {
    if (this.pool === undefined) throw new Error("postgres: no connection yet");
    return this.pool;
  }

  private getPool(): Promise<PgPoolLike> {
    if (this.pool !== undefined) return Promise.resolve(this.pool);
    this.creating ??= this.createPool().then(
      (pool) => {
        this.pool = pool;
        this.creating = undefined;
        return pool;
      },
      (error: unknown) => {
        this.creating = undefined;
        throw error;
      },
    );
    return this.creating;
  }

  private async createPool(): Promise<PgPoolLike> {
    let mod: unknown;
    try {
      // Held in a variable so neither the type checker nor the bundler tries to resolve a
      // package that is, by design, usually absent.
      const specifier = POSTGRES_PEER_PACKAGE;
      mod = await (this.opts.loadModule ?? (() => import(specifier)))();
    } catch (error) {
      throw new PostgresClientMissingError(error);
    }
    const root = mod as { Pool?: unknown; default?: { Pool?: unknown } };
    const Pool = (root.Pool ?? root.default?.Pool) as (new (config: Record<string, unknown>) => PgPoolLike) | undefined;
    if (typeof Pool !== "function") throw new PostgresClientMissingError(new Error(`"${POSTGRES_PEER_PACKAGE}" loaded but exports no Pool class`));
    const statementTimeout = Math.max(1, this.opts.statementTimeoutMs ?? 5000);
    const config: Record<string, unknown> = {
      connectionString: this.opts.connectionString,
      max: Math.max(1, this.opts.poolSize ?? 10),
      connectionTimeoutMillis: Math.max(1, this.opts.connectTimeoutMs ?? 5000),
      // The server stops a statement at the deadline; the client gives up a second later, for
      // a server that stopped answering altogether.
      statement_timeout: statementTimeout,
      query_timeout: statementTimeout + 1000,
      idle_in_transaction_session_timeout: statementTimeout * 2,
      application_name: "hackerpot",
    };
    if (this.opts.password !== undefined && this.opts.password !== "") config["password"] = this.opts.password;
    if (this.opts.tls !== undefined) config["ssl"] = { ...this.opts.tls };
    const pool = new Pool(config);
    // An idle connection the server closes is emitted on the pool; unhandled, it would end the process.
    pool.on?.("error", (error) => this.opts.onError?.(new Error(`postgres: idle connection lost (${error.message})`)));
    this.ownsPool = true;
    return pool;
  }

  /** Starts a background read of `ip`'s total, unless one is running or too many are. */
  private lookupScore(ip: string): void {
    if (this.closed || this.lookups.has(ip) || this.lookups.size >= MAX_SCORE_LOOKUPS || this.pool === undefined || !this.ready) return;
    this.lookups.add(ip);
    this.getPoolSync()
      .query(`SELECT coalesce(sum(score), 0) AS total FROM ${this.qualified} WHERE ip = $1`, [ip])
      .then(
        (result) => {
          // Rows still queued are not in the sum yet; they are added back so the total never dips.
          let queued = 0;
          for (const row of this.unsent.values()) if (row.hit.ip === ip && !row.erased) queued += usableScore(row.hit.score);
          this.cacheScore(ip, { total: usableScore(result.rows[0]?.["total"]) + queued, fetchedAt: this.now() });
        },
        (error: unknown) => this.opts.onError?.(error instanceof Error ? error : new Error(String(error))),
      )
      .finally(() => this.lookups.delete(ip));
  }

  /** Sets an entry as the most recent, evicting the least recently set past the cap. */
  private cacheScore(ip: string, entry: CachedScore): void {
    this.scores.delete(ip);
    if (this.scores.size >= this.maxScoreEntries) this.scores.delete(this.scores.keys().next().value!);
    this.scores.set(ip, entry);
  }
}

/** True for SQLSTATE class 22 (data exception): the row is at fault, not the connection. */
function isDataError(error: unknown): boolean {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" && code.startsWith("22");
}
