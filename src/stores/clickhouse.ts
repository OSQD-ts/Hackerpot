import { randomUUID } from "node:crypto";
import { applyQuery, matchesQuery } from "./query.js";
import { usableScore } from "./scores.js";
import type { HitAnnotation, HitQuery, HitStore, HitSummary, HitSummaryScope, HoneypotHit, SubjectErasure, SubjectExport } from "../types.js";
import { upgradeHit } from "../detectors/legacy.js";
import type { ExclusiveRunner } from "../cluster/coordinator.js";
import type { ActiveHold, HoldCheck } from "../holds/index.js";
import { DEFAULT_SWEEP_INTERVAL_MS, startSweeper, type RetentionSweep } from "./retention.js";

/**
 * A ClickHouse-backed hit store, for hit volumes the other stores were never meant to hold.
 *
 * Dependency-free: it speaks ClickHouse's HTTP interface over `fetch`. Three things shape it.
 *
 * **Writes never wait on ClickHouse.** `record()` appends the row to a bounded in-process buffer
 * and returns; a timer (or a full batch) sends the buffer as one `INSERT … FORMAT JSONEachRow`.
 * ClickHouse wants few large inserts rather than many small ones, and the request path must
 * never hold a request open on a database. A buffer that is full drops the hit and counts it,
 * the way the SIEM sinks drop at their queue: a honeypot under a flood keeps answering and says
 * how much of the flood it did not keep.
 *
 * **Reads and aggregates run in ClickHouse.** Every `HitQuery` field becomes a `WHERE` clause
 * and the `/stats` aggregates become `GROUP BY` queries, so the dashboard summarises the whole
 * table rather than the newest `max_hits` rows. Every value travels as a query parameter
 * (`{name:Type}` in the SQL, `param_name` on the URL): nothing from a hit or a request is ever
 * spliced into SQL text. The identifiers that are (the database, the table, an `ON CLUSTER`
 * name) come from the configuration and are refused unless they are plain identifiers.
 *
 * **Retention is the table's own TTL**, set from the retention age and kept in step with it at
 * startup, so ClickHouse drops whole expired parts as it merges and no sweep runs here. A TTL
 * cannot be told about a legal hold, so with holds on (`holds` given) the TTL is removed and a
 * sweep deletes expired rows instead, leaving out every row an active hold covers (`sweep()`).
 */

/** Which table engine the hit table is created with. @experimental */
export type ClickHouseEngine = "MergeTree" | "ReplicatedMergeTree";

/** How an erasure removes rows. Both are asynchronous on disk; see `eraseSubject`. @experimental */
export type ClickHouseEraseMode = "lightweight" | "mutation";

/** @experimental */
export interface ClickHouseStoreOptions {
  /** The HTTP interface, e.g. "http://localhost:8123" or "https://ch.internal:8443". */
  url: string;
  /** Database the tables live in. Created if missing. Default "default". */
  database?: string;
  /** The hit table. Default "hackerpot_hits". Its migrations and annotations tables take it as a prefix. */
  table?: string;
  /** Sent as HTTP basic auth when set. A user with no password sends an empty one. */
  username?: string;
  password?: string;
  /** Per-request deadline in ms, also sent to the server as `max_execution_time`. Default 10000. */
  timeoutMs?: number;
  /**
   * Deadline for the score lookup, in ms. Default 1000. `scoreFor()` is on the request path, so it
   * gets a shorter leash than the reads behind the dashboard: an overloaded server costs a request
   * a second at most, and the engine reads a failed lookup as a score of 0.
   */
  scoreTimeoutMs?: number;
  /**
   * How long a score read from ClickHouse is reused, in ms, with every hit recorded since added
   * to it. Default 5000; 0 asks ClickHouse on every flagged request. A busy address is otherwise
   * one aggregate query per request, at the rate the attacker chooses.
   */
  scoreCacheMs?: number;
  /** Most rows `list()` and an unlimited `query()` return, newest first. Default 1000, at most 10000. */
  maxHits?: number;
  /** Rows sent in one INSERT. Default 1000. */
  batchSize?: number;
  /** How often the buffer is sent, in ms, when it has not filled a batch first. Default 1000. */
  flushIntervalMs?: number;
  /** Most rows waiting to be sent. Past it a hit is dropped and counted. Default 10000. */
  maxBuffered?: number;
  /** Attempts a batch gets before it is dropped. Default 3. */
  maxAttempts?: number;
  /**
   * Ask the server to buffer inserts itself (`async_insert=1`, `wait_for_async_insert=1`), for
   * many sensors writing small batches to one server. Default false: the batching here is
   * usually enough.
   */
  asyncInsert?: boolean;
  /** Table engine. `ReplicatedMergeTree` uses the server's `default_replica_path` and `default_replica_name`. */
  engine?: ClickHouseEngine;
  /** Run the DDL `ON CLUSTER <cluster>`, for a replicated table created on every node at once. */
  cluster?: string;
  /**
   * Rows older than this many seconds are dropped by the table's TTL. 0 (the default) removes the
   * TTL, so rows are kept until deleted.
   */
  retentionSeconds?: number;
  /** How `eraseSubject` deletes, and the holds sweep. Default `"lightweight"` (`DELETE FROM`). */
  eraseMode?: ClickHouseEraseMode;
  /**
   * Legal holds ([holds] enabled). With a retention age, the table TTL is removed (a TTL drops
   * parts whatever they hold) and a sweep every `sweepIntervalMs` deletes rows past the age that
   * no active hold covers; an erasure keeps held rows. A hold that cannot be put into a query
   * stops the sweep until it is lifted. @experimental
   */
  holds?: HoldCheck;
  /** How often the holds sweep runs. Default 300000 (5 minutes). Only with `holds` and a retention age. */
  sweepIntervalMs?: number;
  /** Gates the sweep timer's ticks, as on the other shared stores. A direct `sweep()` is never gated. */
  exclusive?: ExclusiveRunner;
  /** Told what each holds sweep removed. */
  onSweep?: (sweep: RetentionSweep) => void;
  /** Failures: a batch not sent, a read that failed, a migration refused. Never thrown out of `record()`. */
  onError?: (error: Error) => void;
  /** Injected for tests; defaults to the global `fetch`. */
  fetch?: typeof fetch;
  /** Where "now" comes from for the score cache and the retry backoff. Default `Date.now`. */
  now?: () => number;
}

/** What the write buffer has done, for `/metrics`. @experimental */
export interface ClickHouseStoreStats {
  /** Rows the server accepted. */
  written: number;
  /** Hits dropped because the buffer was full. */
  dropped: number;
  /** Rows dropped after their batch failed every attempt. */
  failed: number;
  /** Rows waiting to be sent, the batch on the wire included. */
  queued: number;
}

/** A bucket of `timeline()`. @experimental */
export interface ClickHouseTimelineBucket {
  /** The bucket's start, ISO-8601 UTC. */
  at: string;
  count: number;
}

/** What `top()` can rank. @experimental */
export type ClickHouseTopDimension = "ip" | "path" | "detector" | "fingerprint" | "response" | "sensor";

/** One row of `top()`. @experimental */
export interface ClickHouseTopEntry {
  value: string;
  count: number;
  score: number;
}

/** Most rows a subject export returns, as the file store's export. */
const MAX_SUBJECT_EXPORT = 50_000;
/** Score entries the cache holds; the least recently read go first. */
const MAX_SCORE_CACHE = 10_000;
/** Most groups an aggregate returns: detectors and responses are a short list, so this is a backstop. */
const MAX_GROUPS = 1_000;
/** Annotation ids one erasure statement names. */
const ERASE_ID_CHUNK = 1_000;
/** Rows one holds sweep removes; the next tick picks up the rest. */
const SWEEP_MAX_ROWS = 10_000;
/**
 * Most characters the holds' parameters may take on the URL. Past it (holds naming tens of
 * thousands of members) the server would refuse the request; the sweep is skipped instead.
 */
const MAX_HELD_PARAM_CHARS = 512 * 1024;
/** Longest wait between failed batches. */
const MAX_BACKOFF_MS = 30_000;
/** Most characters of a server error kept in a message: its text can quote the query. */
const MAX_ERROR_CHARS = 300;

/** A plain SQL identifier. Anything else is refused rather than quoted. @experimental */
export const CLICKHOUSE_IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]{0,190}$/;

/**
 * The schema's versions, applied in order and recorded in `<table>_migrations`. Every statement
 * is idempotent (`IF NOT EXISTS`), so two replicas starting at once both succeed and a version
 * whose record was lost is applied again harmlessly. A new column is a new version at the end;
 * a version is never edited once released.
 * @experimental
 */
export interface ClickHouseMigration {
  version: number;
  description: string;
  statements(names: ClickHouseNames): string[];
}

/** The quoted names the DDL is written with. @experimental */
export interface ClickHouseNames {
  /** `` `db`.`table` `` */
  hits: string;
  annotations: string;
  migrations: string;
  database: string;
  /** ` ON CLUSTER \`name\`` or "". */
  onCluster: string;
  /** The engine clause for a plain table, e.g. `MergeTree` or `ReplicatedMergeTree`. */
  engine: string;
  /** The same for the annotations table, which keeps the latest row per id. */
  replacingEngine: string;
}

/**
 * The hit table and its history.
 *
 * Partitioned by month, so the TTL drops whole parts and a month can be detached or moved as one
 * unit. Ordered by `(tenant, timestamp, ip)`: every dashboard read is "the newest N, perhaps for
 * a tenant", which reads in key order and stops, and a tenant's rows sit together. The address,
 * the hit id, the fingerprint and the detectors carry bloom-filter skip indexes for the lookups
 * that are not by time (a score, an erasure, an actor). `doc` holds the hit exactly as recorded,
 * compressed; the columns beside it exist only to be filtered and grouped on.
 * @experimental
 */
export const CLICKHOUSE_MIGRATIONS: readonly ClickHouseMigration[] = [
  {
    version: 1,
    description: "hit table",
    statements: (n) => [
      `CREATE TABLE IF NOT EXISTS ${n.hits}${n.onCluster} (
  timestamp DateTime64(3, 'UTC'),
  id String,
  ip String,
  method LowCardinality(String),
  path String,
  score Float64,
  total_score Float64,
  responded_with LowCardinality(String),
  detectors Array(LowCardinality(String)),
  fingerprint String,
  sensor LowCardinality(String),
  site LowCardinality(String),
  tenant LowCardinality(String),
  doc String CODEC(ZSTD(3)),
  INDEX ip_bf ip TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX id_bf id TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX fingerprint_bf fingerprint TYPE bloom_filter(0.01) GRANULARITY 4,
  INDEX detectors_bf detectors TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = ${n.engine}
PARTITION BY toYYYYMM(timestamp)
ORDER BY (tenant, timestamp, ip)
SETTINGS index_granularity = 8192, non_replicated_deduplication_window = 1000`,
    ],
  },
  {
    version: 2,
    description: "late annotations (reputation verdicts)",
    statements: (n) => [
      `CREATE TABLE IF NOT EXISTS ${n.annotations}${n.onCluster} (
  id String,
  at DateTime64(3, 'UTC'),
  reputation String CODEC(ZSTD(3))
) ENGINE = ${n.replacingEngine}
ORDER BY id`,
    ],
  },
];

/** Quotes an identifier already checked against `CLICKHOUSE_IDENTIFIER`. */
function quote(name: string): string {
  return `\`${name}\``;
}

/**
 * A string as a query parameter's value. Parameters are parsed in ClickHouse's escaped text
 * format, where a backslash starts an escape and a tab or newline ends a field, so those three
 * are escaped and nothing else needs to be.
 * @experimental
 */
export function clickhouseParamString(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/\t/g, "\\t").replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/\0/g, "\\0");
}

/** An `Array(String)` parameter: a literal with each element single-quoted and escaped. @experimental */
export function clickhouseParamArray(values: readonly string[]): string {
  return `[${values.map((value) => `'${value.replace(/\\/g, "\\\\").replace(/'/g, "\\'").replace(/\t/g, "\\t").replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/\0/g, "\\0")}'`).join(",")}]`;
}

/** A parameter value of any type this store sends. */
type Param = string | number | readonly string[];

function paramValue(value: Param): string {
  if (typeof value === "number") return String(value);
  if (typeof value === "string") return clickhouseParamString(value);
  return clickhouseParamArray(value);
}

/** `DateTime64(3)` in the basic text format, read as UTC by the column's time zone. */
function toDateTime64(timestamp: string, fallback: number): string {
  const at = Date.parse(timestamp);
  return new Date(Number.isNaN(at) ? fallback : at).toISOString().replace("T", " ").replace("Z", "");
}

/** A buffered row: the columns, and the hit they came from, so reads can include it before it is sent. */
interface Row {
  hit: HoneypotHit;
  line: string;
}

/** The columns of one hit, as a JSONEachRow line. */
function rowOf(hit: HoneypotHit, now: number): string {
  return JSON.stringify({
    timestamp: toDateTime64(hit.timestamp, now),
    id: hit.id,
    ip: hit.ip,
    method: hit.method,
    path: hit.path,
    score: Number.isFinite(hit.score) ? hit.score : 0,
    total_score: Number.isFinite(hit.totalScore) ? hit.totalScore : 0,
    responded_with: hit.respondedWith,
    // One entry per detection, repeats included, so `byDetector` counts what `computeStats` counts.
    detectors: hit.detections.map((d) => d.detector),
    fingerprint: hit.fingerprint ?? "",
    sensor: hit.sensor?.id ?? "",
    site: hit.sensor?.site ?? "",
    tenant: hit.sensor?.tenant ?? "",
    doc: JSON.stringify(hit),
  });
}

/** Reads a stored `doc`, or undefined for one that is not a hit. */
function decode(doc: unknown): HoneypotHit | undefined {
  if (typeof doc !== "string") return undefined;
  try {
    const value = JSON.parse(doc) as unknown;
    if (value === null || typeof value !== "object" || typeof (value as { id?: unknown }).id !== "string") return undefined;
    return upgradeHit(value as HoneypotHit);
  } catch {
    return undefined;
  }
}

/** Oldest first, by parsed timestamp; an unparseable one sorts first. */
function byTime(a: HoneypotHit, b: HoneypotHit): number {
  return (Date.parse(a.timestamp) || 0) - (Date.parse(b.timestamp) || 0);
}

/**
 * A `doc` timestamp `Date.parse` reads. A hit whose timestamp does not parse was stored at its
 * write time, and `matchesHold` cannot place it outside a hold's range, so such a row counts as
 * inside every range. Looser than `Date.parse` only in the direction of keeping.
 */
const PARSEABLE_TS = "match(JSONExtractString(doc, 'timestamp'), '^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])')";

/**
 * The active holds as one condition, true for a row any of them covers, their values added to
 * `params` as `h<i>_<what>`. Undefined when a hold cannot be translated: the caller deletes
 * nothing. Every selector has a column written from the same hit as `doc`: `ips` (pseudonym
 * tokens already included by `active()`) and case addresses on `ip`, incidents on `id`, actors and
 * `query.fingerprint` on `fingerprint`, the range on `timestamp`, the detector on `detectors`,
 * sensor, site and tenant on theirs. An absent field is stored as "", which no hold value is (a
 * hold drops empty filters), so the comparison is as exact as `matchesHold`'s.
 */
function heldCondition(holds: readonly ActiveHold[], params: Record<string, Param>): string | undefined {
  const clauses: string[] = [];
  for (const [i, hold] of holds.entries()) {
    if ((hold.fromMs !== undefined && !Number.isFinite(hold.fromMs)) || (hold.toMs !== undefined && !Number.isFinite(hold.toMs))) return undefined;
    const p = (what: string, value: Param, type: string): string => {
      params[`h${i}_${what}`] = value;
      return `{h${i}_${what}:${type}}`;
    };
    const and: string[] = [];
    if (hold.ips !== undefined) and.push(`has(${p("ips", [...hold.ips], "Array(String)")}, ip)`);
    if (hold.fromMs !== undefined || hold.toMs !== undefined) {
      const range: string[] = [];
      if (hold.fromMs !== undefined) range.push(`timestamp >= fromUnixTimestamp64Milli(${p("from", Math.floor(hold.fromMs), "Int64")}, 'UTC')`);
      if (hold.toMs !== undefined) range.push(`timestamp <= fromUnixTimestamp64Milli(${p("to", Math.floor(hold.toMs), "Int64")}, 'UTC')`);
      and.push(`((${range.join(" AND ")}) OR NOT ${PARSEABLE_TS})`);
    }
    if (hold.incidents !== undefined) and.push(`has(${p("ids", [...hold.incidents], "Array(String)")}, id)`);
    if (hold.caseMembers !== undefined) {
      const m = hold.caseMembers;
      and.push(`(has(${p("case_ids", [...m.incidents], "Array(String)")}, id) OR has(${p("case_ips", [...m.ips], "Array(String)")}, ip) OR has(${p("case_actors", [...m.actors], "Array(String)")}, fingerprint))`);
    }
    const q = hold.query;
    if (q !== undefined) {
      if (q.fingerprint !== undefined) and.push(`fingerprint = ${p("fingerprint", q.fingerprint, "String")}`);
      if (q.detector !== undefined) and.push(`has(detectors, ${p("detector", q.detector, "String")})`);
      if (q.sensor !== undefined) and.push(`sensor = ${p("sensor", q.sensor, "String")}`);
      if (q.site !== undefined) and.push(`site = ${p("site", q.site, "String")}`);
      if (q.tenant !== undefined) and.push(`tenant = ${p("tenant", q.tenant, "String")}`);
    }
    // A hold with no constraint left covers every row, as `matchesHold` says.
    clauses.push(and.length === 0 ? "1" : `(${and.join(" AND ")})`);
  }
  return clauses.length === 0 ? "0" : `(${clauses.join(" OR ")})`;
}

/** The WHERE clause for a set of tenants. An empty set matches nothing: a tenant filter fails closed. */
function tenantClause(tenants: readonly string[] | undefined, params: Record<string, Param>): string | undefined {
  if (tenants === undefined) return undefined;
  params["tenants"] = tenants.filter((tenant) => tenant !== "");
  return "has({tenants:Array(String)}, tenant)";
}

/**
 * ClickHouse-backed store. See the module comment for how writes, reads and retention work, and
 * docs/operations/stores.md for sizing.
 * @experimental
 */
export class ClickHouseStore implements HitStore {
  private readonly url: string;
  private readonly names: ClickHouseNames;
  /** The bare database and table names, for `system.tables`. */
  private readonly bare: { database: string; table: string };
  private readonly authHeader: string | undefined;
  private readonly timeoutMs: number;
  private readonly scoreTimeoutMs: number;
  private readonly scoreCacheMs: number;
  private readonly maxHits: number;
  private readonly batchSize: number;
  private readonly maxBuffered: number;
  private readonly maxAttempts: number;
  private readonly asyncInsert: boolean;
  private readonly retentionSeconds: number;
  private readonly eraseMode: ClickHouseEraseMode;
  private readonly onError: ((error: Error) => void) | undefined;
  private readonly doFetch: typeof fetch;
  private readonly now: () => number;
  private readonly timer: ReturnType<typeof setInterval>;
  private readonly holds: HoldCheck | undefined;
  private readonly onSweep: ((sweep: RetentionSweep) => void) | undefined;
  private readonly stopSweeper: (() => void) | undefined;
  /** Set while a hold cannot be put into a query, so the skipped sweep is reported once. */
  private untranslatableReported = false;

  /** Rows not yet sent. */
  private buffer: Row[] = [];
  /** The batch on the wire, with its deduplication token, kept for a retry. */
  private sending: { rows: Row[]; token: string; attempts: number } | undefined;
  private flushing: Promise<void> | undefined;
  private backoffUntil = 0;
  private closed = false;
  private ensured: Promise<void> | undefined;
  private readonly scores = new Map<string, { value: number; at: number }>();
  private readonly lookups = new Map<string, Promise<number>>();
  private counters = { written: 0, dropped: 0, failed: 0 };

  constructor(options: ClickHouseStoreOptions) {
    if (!/^https?:\/\//i.test(options.url)) throw new Error(`ClickHouseStore: url must be http(s), got "${options.url}"`);
    this.url = options.url.replace(/\/+$/, "");
    const database = options.database ?? "default";
    const table = options.table ?? "hackerpot_hits";
    const cluster = options.cluster ?? "";
    for (const [what, name] of [["database", database], ["table", table]] as const) {
      if (!CLICKHOUSE_IDENTIFIER.test(name)) throw new Error(`ClickHouseStore: ${what} "${name}" is not a plain identifier (letters, digits, underscore)`);
    }
    if (cluster !== "" && !CLICKHOUSE_IDENTIFIER.test(cluster)) throw new Error(`ClickHouseStore: cluster "${cluster}" is not a plain identifier`);
    this.bare = { database, table };
    const replicated = (options.engine ?? "MergeTree") === "ReplicatedMergeTree";
    const db = quote(database);
    this.names = {
      hits: `${db}.${quote(table)}`,
      annotations: `${db}.${quote(`${table}_annotations`)}`,
      migrations: `${db}.${quote(`${table}_migrations`)}`,
      database: db,
      onCluster: cluster === "" ? "" : ` ON CLUSTER ${quote(cluster)}`,
      engine: replicated ? "ReplicatedMergeTree" : "MergeTree",
      replacingEngine: replicated ? "ReplicatedReplacingMergeTree(at)" : "ReplacingMergeTree(at)",
    };
    if (options.username !== undefined && options.username !== "") {
      this.authHeader = `Basic ${Buffer.from(`${options.username}:${options.password ?? ""}`).toString("base64")}`;
    }
    this.timeoutMs = options.timeoutMs ?? 10_000;
    this.scoreTimeoutMs = options.scoreTimeoutMs ?? 1_000;
    this.scoreCacheMs = Math.max(0, options.scoreCacheMs ?? 5_000);
    this.maxHits = Math.max(1, Math.min(options.maxHits ?? 1000, 10_000));
    this.batchSize = Math.max(1, options.batchSize ?? 1000);
    this.maxBuffered = Math.max(this.batchSize, options.maxBuffered ?? 10_000);
    this.maxAttempts = Math.max(1, options.maxAttempts ?? 3);
    this.asyncInsert = options.asyncInsert ?? false;
    this.retentionSeconds = Math.max(0, Math.floor(options.retentionSeconds ?? 0));
    this.eraseMode = options.eraseMode ?? "lightweight";
    this.onError = options.onError;
    this.doFetch = options.fetch ?? fetch;
    this.now = options.now ?? Date.now;
    this.timer = setInterval(() => void this.flush(), Math.max(50, options.flushIntervalMs ?? 1000));
    this.timer.unref?.();
    this.holds = options.holds;
    this.onSweep = options.onSweep;
    if (this.holds !== undefined && this.retentionSeconds > 0) {
      // The table is shared by every replica, so with several of them only one sweeps.
      const exclusive = options.exclusive;
      this.stopSweeper = startSweeper(options.sweepIntervalMs ?? DEFAULT_SWEEP_INTERVAL_MS, () => (exclusive ? exclusive(() => this.sweep()) : this.sweep()), (error) => this.report(error));
    }
  }

  /** The DDL names in use, for an operator creating the tables by hand. */
  get tableNames(): Readonly<ClickHouseNames> {
    return this.names;
  }

  /** The write buffer's counters. */
  stats(): ClickHouseStoreStats {
    return { ...this.counters, queued: this.buffer.length + (this.sending?.rows.length ?? 0) };
  }

  private report(err: unknown): void {
    this.onError?.(err instanceof Error ? err : new Error(String(err)));
  }

  /**
   * One request to the HTTP interface. `sql` goes in the body, values as `param_<name>` on the
   * URL, settings beside them. Rejects on a network error, the deadline, or a status that is
   * not 200; the server's error text is cut short because it can quote the statement.
   */
  private async request(sql: string, options: { params?: Record<string, Param>; settings?: Record<string, string | number>; body?: string; timeoutMs?: number } = {}): Promise<string> {
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    const search = new URLSearchParams();
    // The insert's rows are the body, so its statement travels on the URL instead.
    if (options.body !== undefined) search.set("query", sql);
    search.set("max_execution_time", String(Math.max(1, Math.ceil(timeoutMs / 1000))));
    for (const [name, value] of Object.entries(options.settings ?? {})) search.set(name, String(value));
    for (const [name, value] of Object.entries(options.params ?? {})) search.set(`param_${name}`, paramValue(value));
    const headers: Record<string, string> = { "Content-Type": "text/plain; charset=utf-8" };
    if (this.authHeader) headers["Authorization"] = this.authHeader;
    const res = await this.doFetch(`${this.url}/?${search.toString()}`, {
      method: "POST",
      headers,
      body: options.body ?? sql,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    if (!res.ok) throw new Error(`ClickHouse answered ${res.status}: ${text.trim().slice(0, MAX_ERROR_CHARS)}`);
    return text;
  }

  /** A SELECT's rows, each a JSON object. */
  private async select<T extends Record<string, unknown>>(sql: string, params: Record<string, Param> = {}, timeoutMs?: number): Promise<T[]> {
    const text = await this.request(`${sql}\nFORMAT JSONEachRow`, { params, ...(timeoutMs !== undefined ? { timeoutMs } : {}) });
    const rows: T[] = [];
    for (const line of text.split("\n")) {
      if (line.trim() === "") continue;
      rows.push(JSON.parse(line) as T);
    }
    return rows;
  }

  /**
   * Creates the database and tables and applies pending migrations, once, then brings the TTL
   * in step with the retention age. A failure is not cached: the next call tries again.
   */
  ensureSchema(): Promise<void> {
    if (!this.ensured) {
      this.ensured = this.migrate().catch((err) => {
        this.ensured = undefined;
        throw err instanceof Error ? err : new Error(String(err));
      });
    }
    return this.ensured;
  }

  private async migrate(): Promise<void> {
    const n = this.names;
    // Tolerated: a user without DDL rights, writing to tables an operator created, is refused
    // these even though everything exists. What matters is whether the history can be read.
    const refused: unknown[] = [];
    for (const statement of [
      `CREATE DATABASE IF NOT EXISTS ${n.database}${n.onCluster}`,
      `CREATE TABLE IF NOT EXISTS ${n.migrations}${n.onCluster} (version UInt32, description String, applied_at DateTime DEFAULT now()) ENGINE = ${n.engine} ORDER BY version`,
    ]) {
      await this.request(statement).catch((err: unknown) => refused.push(err));
    }
    let current: number;
    try {
      const [row] = await this.select<{ v?: unknown }>(`SELECT max(version) AS v FROM ${n.migrations}`);
      current = Number(row?.v ?? 0) || 0;
    } catch (err) {
      throw refused.at(-1) ?? err;
    }
    for (const migration of CLICKHOUSE_MIGRATIONS) {
      if (migration.version <= current) continue;
      for (const statement of migration.statements(n)) await this.request(statement);
      await this.request(`INSERT INTO ${n.migrations} (version, description) VALUES ({version:UInt32}, {description:String})`, { params: { version: migration.version, description: migration.description } });
    }
    // A TTL the user may not set is reported, not fatal: refusing every insert over it would trade
    // the evidence for the retention promise.
    await this.reconcileTtl().catch((err: unknown) => this.report(new Error(`ClickHouse retention TTL not applied: ${err instanceof Error ? err.message : String(err)}`)));
  }

  /**
   * Sets the TTL both tables should have, or removes it, only when it differs from what they
   * have: changing a TTL rewrites every part, so a restart with the same retention must not.
   */
  private async reconcileTtl(): Promise<void> {
    const n = this.names;
    const { database, table: hits } = this.bare;
    const annotations = `${hits}_annotations`;
    const rows = await this.select<{ name?: unknown; engine_full?: unknown }>("SELECT name, engine_full FROM system.tables WHERE database = {database:String} AND name IN ({hits:String}, {annotations:String})", { database, hits, annotations });
    // With holds on, no TTL: it would drop held rows with their parts. The sweep does retention.
    const want = this.retentionSeconds > 0 && this.holds === undefined ? `toIntervalSecond(${this.retentionSeconds})` : undefined;
    for (const [table, name, column] of [[n.hits, hits, "timestamp"], [n.annotations, annotations, "at"]] as const) {
      const engine = String(rows.find((r) => r.name === name)?.engine_full ?? "");
      const has = / TTL /.test(engine);
      if (want !== undefined && !engine.includes(want)) {
        await this.request(`ALTER TABLE ${table}${n.onCluster} MODIFY TTL toDateTime(${column}) + toIntervalSecond(${this.retentionSeconds})`);
      } else if (want === undefined && has) {
        await this.request(`ALTER TABLE ${table}${n.onCluster} REMOVE TTL`);
      }
    }
  }

  /** Never waits and never throws: the hit joins the buffer, or is dropped and counted when it is full. */
  record(hit: HoneypotHit): void {
    const queued = this.buffer.length + (this.sending?.rows.length ?? 0);
    if (queued >= this.maxBuffered) {
      this.counters.dropped += 1;
      return;
    }
    let line: string;
    try {
      line = rowOf(hit, this.now());
    } catch (err) {
      // A hit that will not serialise (a value a custom detector put there) is lost, not thrown.
      this.counters.failed += 1;
      this.report(err);
      return;
    }
    this.buffer.push({ hit, line });
    // A score read moments ago stays current without asking again.
    const cached = this.scores.get(hit.ip);
    if (cached !== undefined) cached.value += usableScore(hit.score);
    if (this.buffer.length >= this.batchSize || this.closed) void this.flush();
  }

  /**
   * Sends what is buffered, a batch at a time, one batch in flight. Resolves when the buffer is
   * empty or a batch failed (the next tick retries it, after a backoff). Never rejects.
   */
  flush(): Promise<void> {
    if (this.flushing) return this.flushing;
    if (this.buffer.length === 0 && this.sending === undefined) return Promise.resolve();
    if (this.now() < this.backoffUntil) return Promise.resolve();
    this.flushing = this.drain().finally(() => {
      this.flushing = undefined;
    });
    return this.flushing;
  }

  private async drain(): Promise<void> {
    try {
      await this.ensureSchema();
    } catch (err) {
      this.report(err);
      this.backoffUntil = this.now() + 1000;
      return;
    }
    while (this.sending !== undefined || this.buffer.length > 0) {
      // A batch keeps its token across retries, so an insert that reached the server and timed out on
      // the way back is deduplicated by the server rather than written twice.
      const batch = this.sending ?? { rows: this.buffer.splice(0, this.batchSize), token: randomUUID(), attempts: 0 };
      this.sending = batch;
      try {
        await this.request(`INSERT INTO ${this.names.hits} (timestamp, id, ip, method, path, score, total_score, responded_with, detectors, fingerprint, sensor, site, tenant, doc) FORMAT JSONEachRow`, {
          body: `${batch.rows.map((r) => r.line).join("\n")}\n`,
          settings: {
            insert_deduplication_token: batch.token,
            ...(this.asyncInsert ? { async_insert: 1, wait_for_async_insert: 1 } : {}),
          },
        });
        this.counters.written += batch.rows.length;
        this.sending = undefined;
        this.backoffUntil = 0;
      } catch (err) {
        batch.attempts += 1;
        if (batch.attempts >= this.maxAttempts) {
          this.counters.failed += batch.rows.length;
          this.sending = undefined;
          this.report(new Error(`ClickHouse insert of ${batch.rows.length} hit(s) dropped after ${batch.attempts} attempts: ${(err as Error).message}`));
        } else {
          this.report(err);
        }
        this.backoffUntil = this.now() + Math.min(MAX_BACKOFF_MS, 1000 * 2 ** Math.min(batch.attempts, 5));
        return;
      }
    }
  }

  /** Stops the timer and sends what is buffered, each batch getting its remaining attempts. */
  async close(): Promise<void> {
    this.closed = true;
    clearInterval(this.timer);
    this.stopSweeper?.();
    for (let pass = 0; pass < this.maxAttempts && (this.buffer.length > 0 || this.sending !== undefined); pass += 1) {
      this.backoffUntil = 0;
      await this.flush();
    }
  }

  /** The buffered hits, sent or not, that satisfy `query`. */
  private pending(query: HitQuery): HoneypotHit[] {
    const rows = [...(this.sending?.rows ?? []), ...this.buffer];
    return rows.map((r) => r.hit).filter((hit) => matchesQuery(hit, query));
  }

  /** ClickHouse's rows plus the buffer's, one per id, oldest first, through the shared filter. */
  private merged(stored: HoneypotHit[], query: HitQuery): HoneypotHit[] {
    const seen = new Set(stored.map((hit) => hit.id));
    const all = [...stored];
    for (const hit of this.pending(query)) if (!seen.has(hit.id)) all.push(hit);
    const limit = query.limit !== undefined && query.limit >= 0 ? Math.min(query.limit, this.maxHits) : this.maxHits;
    return applyQuery(all.sort(byTime), { ...query, limit });
  }

  /** The newest `maxHits` hits, oldest first, including those still buffered. */
  async list(): Promise<HoneypotHit[]> {
    return this.query({});
  }

  /**
   * A filtered read with every field pushed down: the answer comes back already filtered and
   * limited, newest first, and is reversed here. The shared filter runs again over it (and over
   * the buffered hits merged in), as every pushed-down store does, so the meaning of a query is
   * the one in `stores/query.ts` whatever the server did.
   */
  async query(query: HitQuery): Promise<HoneypotHit[]> {
    try {
      await this.ensureSchema();
      const params: Record<string, Param> = {};
      const where: string[] = [];
      if (query.ip !== undefined) {
        where.push("ip = {ip:String}");
        params["ip"] = query.ip;
      }
      if (query.detector !== undefined) {
        where.push("has(detectors, {detector:String})");
        params["detector"] = query.detector;
      }
      if (query.fingerprint !== undefined) {
        where.push("fingerprint = {fingerprint:String}");
        params["fingerprint"] = query.fingerprint;
      }
      if (query.sinceMs !== undefined && Number.isFinite(query.sinceMs)) {
        where.push("timestamp >= fromUnixTimestamp64Milli({since:Int64}, 'UTC')");
        params["since"] = Math.floor(query.sinceMs);
      }
      if (query.sensor !== undefined) {
        where.push("sensor = {sensor:String}");
        params["sensor"] = query.sensor;
      }
      if (query.site !== undefined) {
        where.push("site = {site:String}");
        params["site"] = query.site;
      }
      const tenants = tenantClause(query.tenants, params);
      if (tenants !== undefined) where.push(tenants);
      params["limit"] = query.limit !== undefined && query.limit >= 0 ? Math.min(Math.floor(query.limit), this.maxHits) : this.maxHits;
      const rows = await this.select<{ doc?: unknown }>(`SELECT doc FROM ${this.names.hits}${where.length > 0 ? ` WHERE ${where.join(" AND ")}` : ""} ORDER BY timestamp DESC LIMIT {limit:UInt32}`, params);
      const hits = rows.map((r) => decode(r.doc)).filter((hit): hit is HoneypotHit => hit !== undefined);
      return this.merged(await this.withAnnotations(hits.reverse()), query);
    } catch (err) {
      this.report(err);
      return this.merged([], query);
    }
  }

  /** Merges the latest annotation of each hit into it. An annotations read that fails leaves the hits as they are. */
  private async withAnnotations(hits: HoneypotHit[]): Promise<HoneypotHit[]> {
    if (hits.length === 0) return hits;
    try {
      const rows = await this.select<{ id?: unknown; reputation?: unknown }>(`SELECT id, argMax(reputation, at) AS reputation FROM ${this.names.annotations} WHERE has({ids:Array(String)}, id) GROUP BY id`, { ids: hits.map((h) => h.id) });
      if (rows.length === 0) return hits;
      const byId = new Map<string, string>();
      for (const row of rows) if (typeof row.id === "string" && typeof row.reputation === "string") byId.set(row.id, row.reputation);
      return hits.map((hit) => {
        const raw = byId.get(hit.id);
        if (raw === undefined) return hit;
        try {
          return { ...hit, reputation: JSON.parse(raw) as HoneypotHit["reputation"] };
        } catch {
          return hit;
        }
      });
    } catch (err) {
      this.report(err);
      return hits;
    }
  }

  /**
   * An address's summed score: the server's sum, plus what is still buffered, reused for
   * `scoreCacheMs` with every later hit added. Under its own short deadline; a failure reads as 0.
   */
  async scoreFor(ip: string): Promise<number> {
    const now = this.now();
    const cached = this.scores.get(ip);
    if (cached !== undefined && now - cached.at < this.scoreCacheMs) return cached.value;
    // Concurrent requests from one address share one lookup.
    const running = this.lookups.get(ip);
    if (running) return running;
    const lookup = (async () => {
      try {
        await this.ensureSchema();
        const [row] = await this.select<{ s?: unknown }>(`SELECT sum(score) AS s FROM ${this.names.hits} WHERE ip = {ip:String}`, { ip }, this.scoreTimeoutMs);
        // Only what has not been sent: a batch on the wire may already be counted by the server.
        const buffered = this.buffer.reduce((sum, r) => (r.hit.ip === ip ? sum + usableScore(r.hit.score) : sum), 0);
        const value = usableScore(row?.s) + buffered;
        if (this.scoreCacheMs > 0) {
          this.scores.delete(ip);
          if (this.scores.size >= MAX_SCORE_CACHE) {
            const oldest = this.scores.keys().next();
            if (!oldest.done) this.scores.delete(oldest.value);
          }
          this.scores.set(ip, { value, at: this.now() });
        }
        return value;
      } catch (err) {
        this.report(err);
        return 0;
      } finally {
        this.lookups.delete(ip);
      }
    })();
    this.lookups.set(ip, lookup);
    return lookup;
  }

  /**
   * The `/stats` aggregates over every row the table holds, as `GROUP BY` queries: the count, the
   * distinct addresses (`uniq`, exact to 65 536 and within about 2% past it), first and last
   * seen, hits per detector and per response, and the ten addresses with the highest summed
   * score. Rows still in the buffer are not included; they arrive within `flushIntervalMs`.
   * Resolves undefined when the server cannot be read, so the caller falls back to `list()`.
   * @experimental
   */
  async summarize(scope: HitSummaryScope = {}): Promise<HitSummary | undefined> {
    try {
      await this.ensureSchema();
      const params: Record<string, Param> = {};
      const tenants = tenantClause(scope.tenants, params);
      const where = tenants !== undefined ? ` WHERE ${tenants}` : "";
      const t = this.names.hits;
      const [totals, responses, detectors, offenders] = await Promise.all([
        this.select<{ total?: unknown; ips?: unknown; first?: unknown; last?: unknown }>(`SELECT count() AS total, uniq(ip) AS ips, toUnixTimestamp64Milli(min(timestamp)) AS first, toUnixTimestamp64Milli(max(timestamp)) AS last FROM ${t}${where}`, params),
        this.select<{ k?: unknown; n?: unknown }>(`SELECT responded_with AS k, count() AS n FROM ${t}${where} GROUP BY k ORDER BY n DESC LIMIT ${MAX_GROUPS}`, params),
        this.select<{ k?: unknown; n?: unknown }>(`SELECT arrayJoin(detectors) AS k, count() AS n FROM ${t}${where} GROUP BY k ORDER BY n DESC LIMIT ${MAX_GROUPS}`, params),
        this.select<{ ip?: unknown; s?: unknown; n?: unknown }>(`SELECT ip, sum(score) AS s, count() AS n FROM ${t}${where} GROUP BY ip ORDER BY s DESC LIMIT 10`, params),
      ]);
      const total = Number(totals[0]?.total ?? 0) || 0;
      const summary: HitSummary = {
        totalIncidents: total,
        uniqueIps: Number(totals[0]?.ips ?? 0) || 0,
        byDetector: Object.fromEntries(detectors.map((r) => [String(r.k), Number(r.n) || 0])),
        byResponse: Object.fromEntries(responses.map((r) => [String(r.k), Number(r.n) || 0])),
        topOffenders: offenders.map((r) => ({ ip: String(r.ip), score: Number(r.s) || 0, incidents: Number(r.n) || 0 })),
      };
      if (total > 0) {
        summary.firstSeen = new Date(Number(totals[0]?.first)).toISOString();
        summary.lastSeen = new Date(Number(totals[0]?.last)).toISOString();
      }
      return summary;
    } catch (err) {
      this.report(err);
      return undefined;
    }
  }

  /**
   * Hits per time bucket, oldest first: the volume chart's numbers over the whole table rather than
   * the incidents a page holds. Empty buckets are absent. Throws on a server error.
   * @experimental
   */
  async timeline(options: { bucketSeconds: number; sinceMs?: number; tenants?: readonly string[] }): Promise<ClickHouseTimelineBucket[]> {
    await this.ensureSchema();
    const params: Record<string, Param> = { bucket: Math.max(1, Math.floor(options.bucketSeconds)) };
    const where: string[] = [];
    if (options.sinceMs !== undefined) {
      where.push("timestamp >= fromUnixTimestamp64Milli({since:Int64}, 'UTC')");
      params["since"] = Math.floor(options.sinceMs);
    }
    const tenants = tenantClause(options.tenants, params);
    if (tenants !== undefined) where.push(tenants);
    const rows = await this.select<{ at?: unknown; n?: unknown }>(
      `SELECT toUnixTimestamp(toStartOfInterval(timestamp, toIntervalSecond({bucket:UInt32}))) AS at, count() AS n FROM ${this.names.hits}${where.length > 0 ? ` WHERE ${where.join(" AND ")}` : ""} GROUP BY at ORDER BY at LIMIT 100000`,
      params,
    );
    return rows.map((r) => ({ at: new Date(Number(r.at) * 1000).toISOString(), count: Number(r.n) || 0 }));
  }

  /**
   * The most frequent values of one dimension, with their hit counts and summed scores. Throws
   * on a server error.
   * @experimental
   */
  async top(dimension: ClickHouseTopDimension, options: { limit?: number; sinceMs?: number; tenants?: readonly string[] } = {}): Promise<ClickHouseTopEntry[]> {
    await this.ensureSchema();
    // A fixed map from a closed set: the expression is ours, never the caller's text.
    const expression: Record<ClickHouseTopDimension, string> = { ip: "ip", path: "path", detector: "arrayJoin(detectors)", fingerprint: "fingerprint", response: "responded_with", sensor: "sensor" };
    const column = expression[dimension];
    if (column === undefined) throw new Error(`unknown dimension "${String(dimension)}"`);
    const params: Record<string, Param> = { limit: Math.max(1, Math.min(Math.floor(options.limit ?? 10), MAX_GROUPS)) };
    const where: string[] = [];
    if (dimension === "fingerprint" || dimension === "sensor") where.push(`${column} != ''`);
    if (options.sinceMs !== undefined) {
      where.push("timestamp >= fromUnixTimestamp64Milli({since:Int64}, 'UTC')");
      params["since"] = Math.floor(options.sinceMs);
    }
    const tenants = tenantClause(options.tenants, params);
    if (tenants !== undefined) where.push(tenants);
    const rows = await this.select<{ v?: unknown; n?: unknown; s?: unknown }>(
      `SELECT ${column} AS v, count() AS n, sum(score) AS s FROM ${this.names.hits}${where.length > 0 ? ` WHERE ${where.join(" AND ")}` : ""} GROUP BY v ORDER BY n DESC LIMIT {limit:UInt32}`,
      params,
    );
    return rows.map((r) => ({ value: String(r.v), count: Number(r.n) || 0, score: Number(r.s) || 0 }));
  }

  /**
   * Stores a late verdict as a row of the annotations table, which reads merge into the hit.
   * ClickHouse has no cheap in-place update, and a mutation per verdict would rewrite a part per
   * verdict; an append is what the engine is built for. Off the request path; may reject.
   */
  async annotate(id: string, patch: HitAnnotation): Promise<void> {
    if (patch.reputation === undefined || id === "") return;
    await this.ensureSchema();
    await this.request(`INSERT INTO ${this.names.annotations} (id, at, reputation) FORMAT JSONEachRow`, {
      body: `${JSON.stringify({ id, at: toDateTime64("", this.now()), reputation: JSON.stringify(patch.reputation) })}\n`,
    });
  }

  /**
   * Every row from `ip`, oldest first, up to `MAX_SUBJECT_EXPORT`, buffered ones included. Throws
   * on a server error: "nothing" because the server was down would be a wrong answer.
   */
  async exportSubject(ip: string): Promise<SubjectExport[]> {
    await this.ensureSchema();
    const rows = await this.select<{ doc?: unknown }>(`SELECT doc FROM ${this.names.hits} WHERE ip = {ip:String} ORDER BY timestamp LIMIT {limit:UInt32}`, { ip, limit: MAX_SUBJECT_EXPORT + 1 });
    const truncated = rows.length > MAX_SUBJECT_EXPORT;
    const stored = rows.slice(0, MAX_SUBJECT_EXPORT).map((r) => decode(r.doc)).filter((hit): hit is HoneypotHit => hit !== undefined);
    const seen = new Set(stored.map((hit) => hit.id));
    const hits = [...(await this.withAnnotations(stored)), ...this.pending({ ip }).filter((hit) => !seen.has(hit.id))].sort(byTime);
    return [{ store: "clickhouse", hits, truncated }];
  }

  /**
   * Deletes every row from `ip`, its annotations first, and drops its buffered hits and cached
   * score. With `lightweight` the rows are masked at once (no query returns them) and removed from
   * disk as parts merge; with `mutation` an `ALTER TABLE … DELETE` rewrites the parts holding them
   * in the background. Either way the bytes are gone only later, which the report cannot see;
   * docs/operations/stores.md says how to check. Throws on a server error.
   */
  async eraseSubject(ip: string): Promise<SubjectErasure[]> {
    await this.ensureSchema();
    // Defence in depth: `SubjectRequests` refuses an erasure of held data before it gets here.
    const holds = this.holds?.hasActive() ? this.holds : undefined;
    const subject: Record<string, Param> = { ip };
    const held = holds ? this.heldClause(holds, subject) : "0";
    const before = this.buffer.length;
    this.buffer = this.buffer.filter((r) => r.hit.ip !== ip || (held === undefined ? true : holds?.isHeld(r.hit) === true));
    const unsent = before - this.buffer.length;
    this.scores.delete(ip);
    if (held === undefined) return [{ store: "clickhouse", removed: unsent, scores: 0, errors: ["an active legal hold could not be put into a query; no stored row was deleted"] }];
    const keptBuffered = holds ? this.buffer.filter((r) => r.hit.ip === ip).length : 0;
    const condition = holds ? `ip = {ip:String} AND NOT ${held}` : "ip = {ip:String}";
    const [row] = await this.select<{ n?: unknown }>(`SELECT count() AS n FROM ${this.names.hits} WHERE ${condition}`, subject);
    const stored = Number(row?.n ?? 0) || 0;
    const n = this.names;
    // The annotations by id, from the ids read first: a mutation whose condition reads another
    // table is refused on a replicated table, and an annotation holds no address to match on.
    if (stored > 0) {
      const ids = (await this.select<{ id?: unknown }>(`SELECT id FROM ${n.hits} WHERE ${condition}`, subject)).map((r) => String(r.id));
      for (let i = 0; i < ids.length; i += ERASE_ID_CHUNK) await this.remove(n.annotations, "has({ids:Array(String)}, id)", { ids: ids.slice(i, i + ERASE_ID_CHUNK) });
      await this.remove(n.hits, condition, subject);
    }
    const report: SubjectErasure = { store: "clickhouse", removed: stored + unsent, scores: 0 };
    if (holds) {
      const [kept] = await this.select<{ held?: unknown }>(`SELECT count() AS held FROM ${n.hits} WHERE ip = {ip:String} AND ${held}`, subject);
      const total = (Number(kept?.held ?? 0) || 0) + keptBuffered;
      if (total > 0) report.errors = [`${total} record(s) under a legal hold were kept`];
    }
    // A batch already on the wire cannot be recalled; it lands after the delete ran.
    const inFlight = this.sending?.rows.filter((r) => r.hit.ip === ip).length ?? 0;
    if (inFlight > 0) report.errors = [...(report.errors ?? []), `${inFlight} hit(s) were being sent while the erasure ran and may have been written after it; run the erasure again`];
    return [report];
  }

  /** One delete in the configured erase mode. */
  private remove(table: string, condition: string, params: Record<string, Param>): Promise<string> {
    const n = this.names;
    return this.request(this.eraseMode === "lightweight" ? `DELETE FROM ${table}${n.onCluster} WHERE ${condition}` : `ALTER TABLE ${table}${n.onCluster} DELETE WHERE ${condition}`, { params });
  }

  /**
   * `heldCondition` over the active holds, into `params`. Undefined when a hold cannot be put
   * into a query (a range that does not parse, or members past what the URL carries), reported
   * once until it can again.
   */
  private heldClause(holds: HoldCheck, params: Record<string, Param>): string | undefined {
    const own: Record<string, Param> = {};
    let clause = heldCondition(holds.active(), own);
    let why = "a hold's range does not parse";
    if (clause !== undefined && Object.values(own).reduce<number>((sum, value) => sum + paramValue(value).length, 0) > MAX_HELD_PARAM_CHARS) {
      clause = undefined;
      why = `the active holds name more members than one request carries (${MAX_HELD_PARAM_CHARS} characters of parameters)`;
    }
    if (clause === undefined) {
      if (!this.untranslatableReported) this.report(new Error(`ClickHouse: ${why}; retention and erasure delete nothing until the hold is lifted or narrowed`));
      this.untranslatableReported = true;
      return undefined;
    }
    this.untranslatableReported = false;
    Object.assign(params, own);
    return clause;
  }

  /**
   * One holds sweep: deletes up to `SWEEP_MAX_ROWS` rows older than the retention age that no
   * active hold covers, with their annotations, in the configured erase mode. Runs only with
   * holds on (otherwise the TTL does retention) and a retention age. The ids are read first and
   * the deletes name them, a chunk at a time, with the age and hold condition repeated, so a hold
   * set between the read and the delete still keeps its hits (their annotations, deleted by id as
   * in `eraseSubject`, are what such a race can lose). A hold that cannot be translated skips the pass. Throws on a server
   * error, which the sweeper reports; the next tick tries again.
   * @experimental
   */
  async sweep(): Promise<RetentionSweep | undefined> {
    if (this.holds === undefined || this.retentionSeconds === 0) return undefined;
    await this.ensureSchema();
    const cutoffMs = this.now() - this.retentionSeconds * 1000;
    const cutoff = new Date(cutoffMs).toISOString();
    const params: Record<string, Param> = { cutoff: Math.floor(cutoffMs) };
    let condition = "timestamp < fromUnixTimestamp64Milli({cutoff:Int64}, 'UTC')";
    if (this.holds.hasActive()) {
      const held = this.heldClause(this.holds, params);
      if (held === undefined) return undefined;
      condition += ` AND NOT ${held}`;
    }
    const n = this.names;
    const ids = (await this.select<{ id?: unknown }>(`SELECT id FROM ${n.hits} WHERE ${condition} ORDER BY timestamp LIMIT {limit:UInt32}`, { ...params, limit: SWEEP_MAX_ROWS })).map((r) => String(r.id));
    if (ids.length === 0) return undefined;
    for (let i = 0; i < ids.length; i += ERASE_ID_CHUNK) {
      const chunk = ids.slice(i, i + ERASE_ID_CHUNK);
      await this.remove(n.annotations, "has({ids:Array(String)}, id)", { ids: chunk });
      await this.remove(n.hits, `has({ids:Array(String)}, id) AND ${condition}`, { ...params, ids: chunk });
    }
    const report: RetentionSweep = { store: "clickhouse", removedHits: ids.length, removedScores: 0, cutoff };
    this.onSweep?.(report);
    return report;
  }

  /**
   * Readiness: `SELECT 1` with the store's credentials, under a deadline of at most two seconds.
   * Not `/ping`, which answers without authenticating: credentials the server refuses are
   * credentials every insert will fail with. Never throws and never reports.
   */
  async ping(): Promise<boolean> {
    try {
      const text = await this.request("SELECT 1", { timeoutMs: Math.min(this.timeoutMs, 2_000) });
      return text.trim() === "1";
    } catch {
      return false;
    }
  }
}
