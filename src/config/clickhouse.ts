import type { Section } from "./reader.js";
import { isIndirectSecret } from "../secrets/refs.js";
import { CLICKHOUSE_IDENTIFIER } from "../stores/clickhouse.js";

/**
 * `[store.clickhouse]`: the ClickHouse hit store.
 *
 * Kept beside the schema, like `[cases]`, because it has its own cross-checks. Read through the
 * `Section` accessors like everything else, so an unknown key is a startup error.
 */

/** @experimental */
export interface ClickHouseStoreConfig {
  enabled: boolean;
  /** The HTTP interface, e.g. "http://localhost:8123". May be a secret reference. */
  url: string;
  database: string;
  /** May hold `{tenant}`, replaced by `[sensor] tenant` with anything but letters, digits and `_` as `_`. */
  table: string;
  username: string;
  /** May be a secret reference. */
  password: string;
  timeoutMs: number;
  scoreTimeoutMs: number;
  scoreCacheMs: number;
  maxHits: number;
  batchSize: number;
  flushIntervalMs: number;
  maxBuffered: number;
  asyncInsert: boolean;
  engine: "MergeTree" | "ReplicatedMergeTree";
  /** `ON CLUSTER` for the DDL; "" for none. */
  cluster: string;
  /** Seconds a row is kept, as the table's TTL. 0 removes the TTL. */
  retentionSeconds: number;
  eraseMode: "lightweight" | "mutation";
}

/** The most rows the buffer may hold: past it a stalled server would cost the process its memory. @experimental */
export const MAX_CLICKHOUSE_BUFFERED = 1_000_000;

/** Reads `[store.clickhouse]`. Off unless `url` is set. @experimental */
export function parseClickHouseStore(section: Section): ClickHouseStoreConfig {
  const url = section.string("url", "");
  const config: ClickHouseStoreConfig = {
    enabled: section.boolean("enabled", url !== ""),
    url,
    database: section.string("database", "default"),
    table: section.string("table", "hackerpot_hits"),
    username: section.string("username", ""),
    password: section.string("password", ""),
    timeoutMs: section.integer("timeout_ms", 10_000),
    scoreTimeoutMs: section.integer("score_timeout_ms", 1_000),
    scoreCacheMs: section.integer("score_cache_ms", 5_000),
    maxHits: section.integer("max_hits", 1_000),
    batchSize: section.integer("batch_size", 1_000),
    flushIntervalMs: section.integer("flush_interval_ms", 1_000),
    maxBuffered: section.integer("max_buffered", 10_000),
    asyncInsert: section.boolean("async_insert", false),
    engine: section.enum("engine", ["MergeTree", "ReplicatedMergeTree"] as const, "MergeTree"),
    cluster: section.string("cluster", ""),
    retentionSeconds: section.duration("retention", 0),
    eraseMode: section.enum("erase_mode", ["lightweight", "mutation"] as const, "lightweight"),
  };
  if (config.enabled) {
    if (config.url === "") section.fail("url", "is required when the clickhouse store is enabled");
    if (!/^https?:\/\//i.test(config.url) && !isIndirectSecret(config.url)) section.fail("url", `must be an http(s) URL, got "${config.url}"`);
  }
  if (!CLICKHOUSE_IDENTIFIER.test(config.database)) section.fail("database", `"${config.database}" is not a plain identifier (letters, digits and _, not starting with a digit)`);
  // `{tenant}` is checked as the placeholder it will be replaced by.
  if (!CLICKHOUSE_IDENTIFIER.test(config.table.split("{tenant}").join("t"))) section.fail("table", `"${config.table}" is not a plain identifier (letters, digits and _, not starting with a digit; {tenant} may appear in it)`);
  if (config.cluster !== "" && !CLICKHOUSE_IDENTIFIER.test(config.cluster)) section.fail("cluster", `"${config.cluster}" is not a plain identifier`);
  if (config.password !== "" && config.username === "") section.fail("password", "is set but username is not; ClickHouse needs the user the password belongs to");
  if (config.timeoutMs < 100) section.fail("timeout_ms", `must be at least 100, got ${config.timeoutMs}`);
  if (config.scoreTimeoutMs < 50 || config.scoreTimeoutMs > config.timeoutMs) section.fail("score_timeout_ms", `must be from 50 to timeout_ms (${config.timeoutMs}), got ${config.scoreTimeoutMs}`);
  if (config.maxHits < 1 || config.maxHits > 10_000) section.fail("max_hits", `must be from 1 to 10000, got ${config.maxHits}`);
  if (config.batchSize < 1) section.fail("batch_size", `must be at least 1, got ${config.batchSize}`);
  if (config.flushIntervalMs < 50) section.fail("flush_interval_ms", `must be at least 50, got ${config.flushIntervalMs}`);
  if (config.maxBuffered < config.batchSize || config.maxBuffered > MAX_CLICKHOUSE_BUFFERED) section.fail("max_buffered", `must be from batch_size (${config.batchSize}) to ${MAX_CLICKHOUSE_BUFFERED}, got ${config.maxBuffered}`);
  section.done();
  return config;
}

/** `table` with `{tenant}` replaced, so each tenant's sensors write a table of their own. @experimental */
export function effectiveClickHouseTable(config: ClickHouseStoreConfig, tenant: string): string {
  return config.table.split("{tenant}").join(tenant.replace(/[^A-Za-z0-9_]/g, "_"));
}
