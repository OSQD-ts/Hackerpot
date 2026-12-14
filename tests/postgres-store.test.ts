import { afterEach, describe, expect, it } from "vitest";
import { PostgresClientMissingError, PostgresStore, POSTGRES_SCHEMA_VERSION, type PgClientLike, type PgPoolLike, type PgResultLike, type PostgresStoreOptions } from "../src/stores/postgres.js";
import { createStore } from "../src/config/build.js";
import { parseConfig } from "../src/config/schema.js";
import { ConfigError } from "../src/config/reader.js";
import { renderMetrics } from "../src/management/metrics.js";
import { MemoryStore } from "../src/stores/memory.js";
import { residencyReport } from "../src/residency.js";
import { buildComplianceReport } from "../src/compliance.js";
import type { HoneypotHit } from "../src/types.js";
import { type ActiveHold, type HoldCheck, matchesHold } from "../src/holds/index.js";
import { hit } from "./helpers.js";

/**
 * `PostgresStore` against a fake `pg` pool that records every statement and its parameters and
 * keeps rows in memory, interpreting exactly the statements the store issues. Enough to check
 * the contract (batching, migrations under the lock, parameterised filters, retention by
 * partition, erasure, annotation) without a database; tests/integration/postgres.test.ts runs
 * the same round trips against a real one.
 */

/**
 * The held condition `heldSql` writes, as a function of a row: each form it emits translated to
 * JavaScript, then the boolean words. NULL columns compare false, as `IS TRUE` reads them.
 */
function heldPredicate(sql: string, values: unknown[]): (row: Row) => boolean {
  const js = sql
    .replace(/doc->>'timestamp' ~ '([^']+)'/g, (_, re: string) => `new RegExp(${JSON.stringify(re)}).test(String(r.doc.timestamp))`)
    .replace(/doc->>'timestamp' IS NULL/g, "(r.doc.timestamp == null)")
    .replace(/\b(ip|id|fingerprint) = ANY\(\$(\d+)::text\[\]\)/g, (_, c: string, n: string) => `V[${n}].includes(r.${c})`)
    .replace(/\bts (>=|<=) \$(\d+)::timestamptz/g, (_, op: string, n: string) => `Date.parse(r.ts) ${op} Date.parse(V[${n}])`)
    .replace(/detectors @> ARRAY\[\$(\d+)\]::text\[\]/g, (_, n: string) => `r.detectors.includes(V[${n}])`)
    .replace(/\b(fingerprint|sensor|site|tenant) = \$(\d+)/g, (_, c: string, n: string) => `r.${c} === V[${n}]`)
    .replace(/\bAND\b/g, "&&")
    .replace(/\bOR\b/g, "||")
    .replace(/\bNOT\b/g, "!")
    .replace(/\bTRUE\b/g, "true")
    .replace(/\bFALSE\b/g, "false");
  const fn = new Function("r", "V", `return Boolean(${js});`) as (row: Row, v: unknown[]) => boolean;
  return (row) => fn(row, [undefined, ...values]);
}

interface Row {
  id: string;
  ts: string;
  ip: string;
  tenant: string | null;
  sensor: string | null;
  site: string | null;
  fingerprint: string | null;
  detectors: string[];
  score: number;
  doc: HoneypotHit;
  seq: number;
}

class FakeDatabase {
  readonly statements: Array<{ text: string; values: unknown[] }> = [];
  readonly migrations = new Map<number, string>();
  readonly partitions = new Set<string>();
  rows: Row[] = [];
  settings: Record<string, string> = {};
  locks = 0;
  seq = 0;
  /** Throws for a statement matching this, once per entry. */
  failures: Array<{ match: RegExp; error: Error & { code?: string } }> = [];
  /** Each call of `connect()`. */
  connections = 0;
  ended = false;

  run(text: string, values: unknown[] = []): PgResultLike {
    this.statements.push({ text, values });
    const failure = this.failures.findIndex((f) => f.match.test(text));
    if (failure >= 0) {
      const { error } = this.failures[failure]!;
      this.failures.splice(failure, 1);
      throw error;
    }
    const sql = text.replace(/\s+/g, " ").trim();
    if (/^(BEGIN|COMMIT|ROLLBACK)$/.test(sql)) return { rows: [] };
    if (sql.startsWith("SELECT pg_advisory_xact_lock")) {
      this.locks += 1;
      return { rows: [] };
    }
    if (sql === "SELECT 1") return { rows: [{ "?column?": 1 }] };
    if (sql.startsWith("SELECT to_regclass($1) AS migrations")) return { rows: [{ migrations: this.migrations.size > 0 ? values[0] : null, settings: "partition" in this.settings ? values[1] : null }] };
    if (sql.startsWith("SELECT to_regclass($1) AS name")) return { rows: [{ name: this.partitions.has(String(values[0]).split(".")[1]!) ? values[0] : null }] };
    if (/^CREATE TABLE IF NOT EXISTS "\w+"\."\w+_migrations"/.test(sql)) return { rows: [] };
    if (/^SELECT version FROM/.test(sql)) return { rows: [...this.migrations.keys()].sort((a, b) => a - b).map((version) => ({ version })) };
    if (/^INSERT INTO "\w+"\."\w+_migrations"/.test(sql)) {
      this.migrations.set(Number(values[0]), String(values[1]));
      return { rows: [], rowCount: 1 };
    }
    if (/^INSERT INTO "\w+"\."\w+_settings"/.test(sql)) {
      const partition = /VALUES \('partition', '(\w+)'\)/.exec(sql)?.[1];
      if (partition && !("partition" in this.settings)) this.settings["partition"] = partition;
      return { rows: [] };
    }
    if (/^SELECT value FROM "\w+"\."\w+_settings"/.test(sql)) return { rows: this.settings["partition"] ? [{ value: this.settings["partition"] }] : [] };
    if (/^CREATE (TABLE IF NOT EXISTS "\w+"\."\w+_settings"|TABLE IF NOT EXISTS "\w+"\."\w+" \(|UNIQUE INDEX|INDEX)/.test(sql)) return { rows: [] };
    const partitionOf = /^CREATE TABLE IF NOT EXISTS "\w+"\."(\w+)" PARTITION OF/.exec(sql);
    if (partitionOf) {
      this.partitions.add(partitionOf[1]!);
      return { rows: [] };
    }
    if (sql.startsWith("SELECT c.relname AS name FROM pg_inherits")) return { rows: [...this.partitions].map((name) => ({ name })) };
    const counted = /^SELECT count\(\*\) AS n FROM "\w+"\."(\w+_p(\d{4})(\d{2})(\d{2})?)"$/.exec(sql);
    if (counted) return { rows: [{ n: String(this.rowsIn(counted[1]!).length) }] };
    const dropped = /^DROP TABLE IF EXISTS "\w+"\."(\w+)"$/.exec(sql);
    if (dropped) {
      const inside = new Set(this.rowsIn(dropped[1]!));
      this.rows = this.rows.filter((row) => !inside.has(row));
      this.partitions.delete(dropped[1]!);
      return { rows: [] };
    }
    if (/^INSERT INTO "\w+"\."\w+" \(id, ts, ip/.test(sql)) {
      let inserted = 0;
      for (let i = 0; i < values.length; i += 10) {
        const [id, ts, ip, tenant, sensor, site, fingerprint, detectors, score, doc] = values.slice(i, i + 10) as [string, string, string, string | null, string | null, string | null, string | null, string[], number, string];
        if (this.rows.some((row) => row.id === id && row.ts === ts)) continue;
        const name = this.partitionFor(ts);
        if (!this.partitions.has(name)) throw Object.assign(new Error(`no partition of relation found for row (${ts})`), { code: "23514" });
        if (doc.includes("\\u0000")) throw Object.assign(new Error("unsupported Unicode escape sequence"), { code: "22P05" });
        this.rows.push({ id, ts, ip, tenant, sensor, site, fingerprint, detectors, score, doc: JSON.parse(doc) as HoneypotHit, seq: ++this.seq });
        inserted += 1;
      }
      return { rows: [], rowCount: inserted };
    }
    if (/^SELECT doc FROM/.test(sql)) {
      const asc = / ORDER BY ts ASC/.test(sql);
      const limit = Number(values[Number(/LIMIT \$(\d+)/.exec(sql)![1]) - 1]);
      const matched = this.filter(sql, values).sort((a, b) => (asc ? 1 : -1) * (Date.parse(a.ts) - Date.parse(b.ts) || a.seq - b.seq));
      return { rows: matched.slice(0, limit).map((row) => ({ doc: row.doc })) };
    }
    if (sql.startsWith("SELECT coalesce(sum(score), 0) AS total")) return { rows: [{ total: String(this.rows.filter((row) => row.ip === values[0]).reduce((sum, row) => sum + row.score, 0)) }] };
    if (sql.startsWith("SELECT DISTINCT ip")) return { rows: [...new Set(this.rows.map((row) => row.ip).filter((ip) => ip.startsWith("ph:")))].slice(0, Number(values[0])).map((ip) => ({ ip })) };
    if (/^LOCK TABLE "\w+"\."\w+" IN SHARE ROW EXCLUSIVE MODE$/.test(sql)) return { rows: [] };
    const anyHeld = /^SELECT 1 FROM "\w+"\."(\w+)" WHERE (.*) LIMIT 1$/.exec(sql);
    if (anyHeld) {
      const held = heldPredicate(anyHeld[2]!, values);
      return { rows: this.rowsIn(anyHeld[1]!).some(held) ? [{ "?column?": 1 }] : [] };
    }
    const unheld = /^DELETE FROM "\w+"\."(\w+_p\d+)" WHERE \(id, ts\) IN \(SELECT id, ts FROM "\w+"\."\w+" WHERE (.*) IS NOT TRUE LIMIT \$(\d+)\)$/.exec(sql);
    if (unheld) {
      const held = heldPredicate(unheld[2]!, values);
      const doomed = this.rowsIn(unheld[1]!).filter((row) => !held(row)).slice(0, Number(values[Number(unheld[3]) - 1]));
      this.rows = this.rows.filter((row) => !doomed.includes(row));
      return { rows: [], rowCount: doomed.length };
    }
    const tenantHeld = /^DELETE FROM .* WHERE \(id, ts\) IN \(SELECT id, ts FROM \S+ WHERE tenant = \$1 AND ts < \$2::timestamptz AND (.*) IS NOT TRUE LIMIT \$3\)$/.exec(sql);
    if (tenantHeld) {
      const held = heldPredicate(tenantHeld[1]!, values);
      const cutoff = Date.parse(String(values[1]));
      const doomed = this.rows.filter((row) => row.tenant === values[0] && Date.parse(row.ts) < cutoff && !held(row)).slice(0, Number(values[2]));
      this.rows = this.rows.filter((row) => !doomed.includes(row));
      return { rows: [], rowCount: doomed.length };
    }
    const keptHeld = /^SELECT count\(\*\) AS n FROM "\w+"\."\w+" WHERE ip = \$1 AND (.*)$/.exec(sql);
    if (keptHeld) {
      const held = heldPredicate(keptHeld[1]!, values);
      return { rows: [{ n: String(this.rows.filter((row) => row.ip === values[0] && held(row)).length) }] };
    }
    const eraseHeld = /^DELETE FROM "\w+"\."\w+" WHERE ip = \$1 AND (.*) IS NOT TRUE$/.exec(sql);
    if (eraseHeld) {
      const held = heldPredicate(eraseHeld[1]!, values);
      const before = this.rows.length;
      this.rows = this.rows.filter((row) => row.ip !== values[0] || held(row));
      return { rows: [], rowCount: before - this.rows.length };
    }
    if (/^DELETE FROM "\w+"\."\w+" WHERE ip = \$1$/.test(sql)) {
      const before = this.rows.length;
      this.rows = this.rows.filter((row) => row.ip !== values[0]);
      return { rows: [], rowCount: before - this.rows.length };
    }
    if (/^DELETE FROM .* WHERE \(id, ts\) IN/.test(sql)) {
      const cutoff = Date.parse(String(values[1]));
      const doomed = this.rows.filter((row) => row.tenant === values[0] && Date.parse(row.ts) < cutoff).slice(0, Number(values[2]));
      this.rows = this.rows.filter((row) => !doomed.includes(row));
      return { rows: [], rowCount: doomed.length };
    }
    if (/^UPDATE "\w+"\."\w+" SET doc = jsonb_set\(doc, '\{reputation\}'/.test(sql)) {
      const matched = this.rows.filter((row) => row.id === values[0]);
      for (const row of matched) row.doc = { ...row.doc, reputation: JSON.parse(String(values[1])) };
      return { rows: [], rowCount: matched.length };
    }
    if (/^UPDATE "\w+"\."\w+" AS h SET ip = m.next/.test(sql)) {
      const [from, to] = values as [string[], string[]];
      let updated = 0;
      for (const row of this.rows) {
        const index = from.indexOf(row.ip);
        if (index >= 0) {
          row.ip = to[index]!;
          row.doc = { ...row.doc, ip: to[index]! };
          updated += 1;
        }
      }
      return { rows: [], rowCount: updated };
    }
    throw new Error(`fake pg: unexpected statement: ${sql}`);
  }

  partitionFor(ts: string): string {
    const iso = new Date(ts).toISOString();
    return this.settings["partition"] === "month" ? `hackerpot_hits_p${iso.slice(0, 4)}${iso.slice(5, 7)}` : `hackerpot_hits_p${iso.slice(0, 4)}${iso.slice(5, 7)}${iso.slice(8, 10)}`;
  }

  rowsIn(partition: string): Row[] {
    return this.rows.filter((row) => this.partitionFor(row.ts) === partition);
  }

  /** The WHERE clauses the store writes, evaluated from their parameters. */
  private filter(sql: string, values: unknown[]): Row[] {
    const param = (n: string): unknown => values[Number(n) - 1];
    const tests: Array<(row: Row) => boolean> = [];
    for (const [, column, n] of sql.matchAll(/\b(ip|fingerprint|sensor|site) = \$(\d+)/g)) tests.push((row) => row[column as "ip"] === param(n!));
    for (const [, n] of sql.matchAll(/detectors @> ARRAY\[\$(\d+)\]/g)) tests.push((row) => row.detectors.includes(String(param(n!))));
    for (const [, n] of sql.matchAll(/tenant = ANY\(\$(\d+)::text\[\]\)/g)) tests.push((row) => row.tenant !== null && (param(n!) as string[]).includes(row.tenant));
    for (const [, n] of sql.matchAll(/ts >= \$(\d+)::timestamptz/g)) tests.push((row) => Date.parse(row.ts) >= Date.parse(String(param(n!))));
    return this.rows.filter((row) => tests.every((t) => t(row)));
  }

  pool(): PgPoolLike {
    return {
      query: async (text, values) => this.run(text, values),
      connect: async (): Promise<PgClientLike> => {
        this.connections += 1;
        return { query: async (text, values) => this.run(text, values), release: () => undefined };
      },
      end: async () => {
        this.ended = true;
      },
    };
  }
}

const stores: PostgresStore[] = [];
afterEach(async () => {
  for (const store of stores.splice(0)) await store.close();
});

function open(db: FakeDatabase, options: Partial<PostgresStoreOptions> = {}): { store: PostgresStore; errors: Error[] } {
  const errors: Error[] = [];
  const store = new PostgresStore({ pool: db.pool(), flushMs: 5, onError: (error) => errors.push(error), ...options });
  stores.push(store);
  return { store, errors };
}

/** A `HoldCheck` over compiled holds, as `HoldService` hands one to a store; `list` is mutable. */
function holdsOf(partial: Array<Partial<ActiveHold> & { id: string }>): HoldCheck & { list: ActiveHold[] } {
  const list: ActiveHold[] = partial.map((h) => ({ ips: undefined, fromMs: undefined, toMs: undefined, incidents: undefined, caseMembers: undefined, query: undefined, ...h }));
  return {
    list,
    isHeld: (row) => list.some((hold) => matchesHold(hold, row)),
    hasActive: () => list.length > 0,
    active: () => list,
    holdsNaming: () => [],
  };
}

/** Waits until the queue has written everything. */
async function drained(store: PostgresStore): Promise<void> {
  for (let i = 0; i < 200 && store.stats().queued > 0; i += 1) await new Promise((resolve) => setTimeout(resolve, 5));
  await new Promise((resolve) => setTimeout(resolve, 5));
}

describe("PostgresStore", () => {
  it("migrates once, under the advisory lock, and records each version", async () => {
    const db = new FakeDatabase();
    const { store } = open(db);
    const first = await store.migrate();
    expect(first.ran).toEqual([1, 2]);
    expect(first.pending).toEqual([]);
    expect(first.partition).toBe("day");
    expect(db.locks).toBe(1);
    expect(db.statements.findIndex((s) => s.text.startsWith("SELECT pg_advisory_xact_lock"))).toBeLessThan(db.statements.findIndex((s) => s.text.includes("PARTITION BY RANGE (ts)")));
    const again = await store.migrate();
    expect(again.ran).toEqual([]);
    expect(again.applied).toEqual([1, 2]);
    expect(POSTGRES_SCHEMA_VERSION).toBe(2);
    expect(db.statements.filter((s) => s.text.includes("PARTITION BY RANGE (ts)"))).toHaveLength(1);
    expect(db.statements.some((s) => /USING gin \(detectors\)/.test(s.text))).toBe(true);
  });

  it("status changes nothing and lists what is pending", async () => {
    const db = new FakeDatabase();
    const { store } = open(db, { migrateOnStart: false });
    const status = await store.migrationStatus();
    expect(status.applied).toEqual([]);
    expect(status.pending).toEqual([1, 2]);
    expect(db.statements.some((s) => /^CREATE|^INSERT/.test(s.text))).toBe(false);
  });

  it("writes in batches off the request path and reads back oldest first", async () => {
    const db = new FakeDatabase();
    const { store, errors } = open(db, { batchSize: 3 });
    const base = Date.parse("2026-12-14T10:00:00Z");
    for (let i = 0; i < 7; i += 1) expect(store.record(hit({ id: `h${i}`, timestamp: new Date(base + i * 1000).toISOString() }))).toBeUndefined();
    await drained(store);
    expect(errors).toEqual([]);
    const inserts = db.statements.filter((s) => s.text.startsWith('INSERT INTO "public"."hackerpot_hits" '));
    expect(inserts.map((s) => s.values.length / 10)).toEqual([3, 3, 1]);
    expect(db.partitions.has("hackerpot_hits_p20261214")).toBe(true);
    const listed = await store.list();
    expect(listed.map((h) => h.id)).toEqual(["h0", "h1", "h2", "h3", "h4", "h5", "h6"]);
    expect(store.stats()).toMatchObject({ sent: 7, dropped: 0, failed: 0, queued: 0 });
  });

  it("drops and counts past the queue ceiling instead of growing", async () => {
    const db = new FakeDatabase();
    db.failures.push({ match: /PARTITION BY RANGE/, error: new Error("connection refused") });
    const { store, errors } = open(db, { batchSize: 2, maxQueued: 4, flushMs: 60_000 });
    for (let i = 0; i < 10; i += 1) store.record(hit());
    expect(store.stats()).toMatchObject({ dropped: 6, queued: 4 });
    expect(errors.filter((e) => /queue full/.test(e.message))).toHaveLength(1);
  });

  it("pushes every filter down as a parameter and never into the statement text", async () => {
    const db = new FakeDatabase();
    const { store } = open(db);
    const hostile = "203.0.113.9'; DROP TABLE hackerpot_hits; --";
    store.record(hit({ id: "a", ip: hostile, fingerprint: "fp1", sensor: { id: "s1", site: "eu", tenant: "acme" } }));
    store.record(hit({ id: "b", ip: hostile, fingerprint: "fp2", sensor: { id: "s1", site: "eu", tenant: "other" } }));
    store.record(hit({ id: "c", ip: "198.51.100.1", detections: [{ detector: "sqli", summary: "x", score: 5 }], sensor: { id: "s2", tenant: "acme" } }));
    await drained(store);
    db.statements.length = 0;
    expect((await store.query({ ip: hostile, tenants: ["acme"] })).map((h) => h.id)).toEqual(["a"]);
    expect((await store.query({ detector: "sqli" })).map((h) => h.id)).toEqual(["c"]);
    expect((await store.query({ fingerprint: "fp2", sensor: "s1", site: "eu" })).map((h) => h.id)).toEqual(["b"]);
    expect(await store.query({ tenants: [] })).toEqual([]);
    expect((await store.query({ limit: 2 })).map((h) => h.id)).toEqual(["b", "c"]);
    expect((await store.query({ sinceMs: Date.now() + 60_000 })).map((h) => h.id)).toEqual([]);
    for (const { text, values } of db.statements) {
      expect(text).not.toContain("DROP TABLE");
      expect(text).not.toContain("acme");
      expect(text).not.toContain("sqli");
      if (text.includes("ip = $1")) expect(values[0]).toBe(hostile);
    }
  });

  it("writes a hit carrying NUL bytes and lone surrogates instead of failing its batch", async () => {
    const db = new FakeDatabase();
    const { store, errors } = open(db);
    store.record(hit({ id: "nul", path: "/a\u0000b", headers: { "x-a": "\ud800", "x\u0000k": "v" }, body: "\u0000" }));
    store.record(hit({ id: "ok" }));
    await drained(store);
    expect(errors).toEqual([]);
    const [nul] = await store.query({ limit: 2 }).then((hits) => hits.filter((h) => h.id === "nul"));
    expect(nul!.path).toBe("/a�b");
    expect(nul!.headers["x-a"]).toBe("�");
  });

  it("writes the rest of a batch one by one when the database refuses a row", async () => {
    const db = new FakeDatabase();
    db.failures.push({ match: /^INSERT INTO "public"."hackerpot_hits" /, error: Object.assign(new Error("invalid input syntax"), { code: "22P02" }) });
    db.failures.push({ match: /^INSERT INTO "public"."hackerpot_hits" /, error: Object.assign(new Error("invalid input syntax"), { code: "22P02" }) });
    const { store, errors } = open(db, { batchSize: 3 });
    for (const id of ["x", "y", "z"]) store.record(hit({ id }));
    await drained(store);
    expect(db.rows.map((row) => row.id).sort()).toEqual(["y", "z"]);
    expect(store.stats().rejected).toBe(1);
    expect(errors.some((e) => /hit x was refused/.test(e.message))).toBe(true);
  });

  it("answers scoreFor from its cache without waiting, then from the table", async () => {
    const db = new FakeDatabase();
    const ip = "192.0.2.50";
    // Another replica's history.
    await open(db).store.migrate();
    db.partitions.add(db.partitionFor(new Date().toISOString()));
    db.rows.push({ id: "old", ts: new Date().toISOString(), ip, tenant: null, sensor: null, site: null, fingerprint: null, detectors: [], score: 40, doc: hit({ ip }), seq: 0 });
    const { store } = open(db, { scoreRefreshMs: 1000 });
    await store.start();
    await new Promise((resolve) => setTimeout(resolve, 10));
    const before = db.statements.length;
    expect(store.scoreFor(ip)).toBe(0);
    store.record(hit({ ip, score: 5 }));
    expect(store.scoreFor(ip)).toBe(5);
    await new Promise((resolve) => setTimeout(resolve, 10));
    // 40 from the table plus the 5 still queued (or written: either way counted once).
    expect(store.scoreFor(ip)).toBe(45);
    expect(db.statements.slice(before).filter((s) => s.text.startsWith("SELECT coalesce(sum(score)")).length).toBeGreaterThan(0);
    await drained(store);
  });

  it("erases rows written and rows still queued, and the cached score", async () => {
    const db = new FakeDatabase();
    const { store } = open(db, { flushMs: 60_000, batchSize: 100 });
    await store.migrate();
    const ip = "198.51.100.77";
    store.record(hit({ ip, id: "queued" }));
    store.record(hit({ ip: "192.0.2.1", id: "other" }));
    db.partitions.add(db.partitionFor(new Date().toISOString()));
    db.rows.push({ id: "written", ts: new Date().toISOString(), ip, tenant: null, sensor: null, site: null, fingerprint: null, detectors: [], score: 1, doc: hit({ ip, id: "written" }), seq: 0 });
    const exported = await store.exportSubject(ip);
    expect(exported[0]!.hits.map((h) => h.id).sort()).toEqual(["queued", "written"]);
    const [report] = await store.eraseSubject(ip);
    expect(report).toMatchObject({ store: "postgres", removed: 2, scores: 1 });
    await store.close();
    expect(db.rows.map((row) => row.id)).toEqual(["other"]);
    expect(store.scoreFor(ip)).toBe(0);
  });

  it("annotates a queued hit in place and a written one by id", async () => {
    const db = new FakeDatabase();
    const { store } = open(db, { flushMs: 60_000 });
    const verdict = { verdict: "malicious", sources: [] } as unknown as NonNullable<HoneypotHit["reputation"]>;
    store.record(hit({ id: "q" }));
    await store.annotate("q", { reputation: verdict });
    await store.close();
    expect(db.rows.find((row) => row.id === "q")!.doc.reputation).toEqual(verdict);
    const later = open(db).store;
    await later.annotate("q", { reputation: { ...verdict, verdict: "benign" } as typeof verdict });
    expect(db.rows.find((row) => row.id === "q")!.doc.reputation).toMatchObject({ verdict: "benign" });
    expect(db.statements.some((s) => s.text.includes("jsonb_set(doc, '{reputation}', $2::jsonb, true) WHERE id = $1"))).toBe(true);
  });

  it("retention drops whole partitions past the cutoff and keeps the one holding it", async () => {
    const db = new FakeDatabase();
    const now = Date.parse("2026-12-14T12:00:00Z");
    const { store } = open(db, { retentionSeconds: 2 * 86_400, now: () => now });
    const reports: unknown[] = [];
    const swept = open(db, { retentionSeconds: 2 * 86_400, now: () => now, onSweep: (r) => reports.push(r) }).store;
    for (const day of ["2026-12-10", "2026-12-11", "2026-12-12", "2026-12-13"]) store.record(hit({ id: day, timestamp: `${day}T08:00:00Z` }));
    await drained(store);
    const report = await swept.sweep();
    // The cutoff is 12-12 12:00: the 10th and 11th are wholly older; the 12th holds the cutoff.
    expect(report).toMatchObject({ store: "postgres", removedHits: 2, cutoff: "2026-12-12T12:00:00.000Z" });
    expect(db.rows.map((row) => row.id).sort()).toEqual(["2026-12-12", "2026-12-13"]);
    expect(db.partitions.has("hackerpot_hits_p20261214")).toBe(true);
    expect(db.partitions.has("hackerpot_hits_p20261215")).toBe(true);
    expect(db.statements.some((s) => s.text.startsWith("DELETE"))).toBe(false);
    expect(reports).toHaveLength(1);
  });

  it("retention for one tenant deletes that tenant's rows rather than dropping partitions", async () => {
    const db = new FakeDatabase();
    const now = Date.parse("2026-12-14T12:00:00Z");
    const { store } = open(db, { retentionSeconds: 86_400, retentionTenant: "acme", now: () => now });
    store.record(hit({ id: "a-old", timestamp: "2026-12-10T00:00:00Z", sensor: { id: "s", tenant: "acme" } }));
    store.record(hit({ id: "b-old", timestamp: "2026-12-10T00:00:00Z", sensor: { id: "s", tenant: "beta" } }));
    store.record(hit({ id: "a-new", timestamp: "2026-12-14T00:00:00Z", sensor: { id: "s", tenant: "acme" } }));
    await drained(store);
    expect(await store.sweep()).toMatchObject({ removedHits: 1 });
    expect(db.rows.map((row) => row.id).sort()).toEqual(["a-new", "b-old"]);
    expect(db.statements.some((s) => s.text.startsWith("DROP TABLE"))).toBe(false);
  });

  it("with an active hold, keeps a partition holding a held row and deletes only its other rows", async () => {
    const db = new FakeDatabase();
    const now = Date.parse("2026-12-14T12:00:00Z");
    const holds = holdsOf([{ id: "h_1", ips: new Set(["198.51.100.9", "ph:tok"]) }]);
    const { store } = open(db, { retentionSeconds: 2 * 86_400, now: () => now, holds });
    store.record(hit({ id: "held", ip: "198.51.100.9", timestamp: "2026-12-10T08:00:00Z" }));
    store.record(hit({ id: "token", ip: "ph:tok", timestamp: "2026-12-10T09:00:00Z" }));
    store.record(hit({ id: "free-10", timestamp: "2026-12-10T10:00:00Z" }));
    store.record(hit({ id: "free-11", timestamp: "2026-12-11T10:00:00Z" }));
    store.record(hit({ id: "new", timestamp: "2026-12-13T10:00:00Z" }));
    await drained(store);
    expect(await store.sweep()).toMatchObject({ removedHits: 2 });
    // The 11th held nothing and was dropped; the 10th keeps its held rows, address and token.
    expect(db.rows.map((row) => row.id).sort()).toEqual(["held", "new", "token"]);
    expect(db.partitions.has("hackerpot_hits_p20261211")).toBe(false);
    expect(db.partitions.has("hackerpot_hits_p20261210")).toBe(true);
    const deleted = db.statements.find((s) => s.text.startsWith("DELETE"))!;
    expect(deleted.text).toBe('DELETE FROM "public"."hackerpot_hits_p20261210" WHERE (id, ts) IN (SELECT id, ts FROM "public"."hackerpot_hits_p20261210" WHERE ((ip = ANY($1::text[]))) IS NOT TRUE LIMIT $2)');
    expect(deleted.values).toEqual([["198.51.100.9", "ph:tok"], 10_000]);
    expect(db.statements.some((s) => s.text === 'LOCK TABLE "public"."hackerpot_hits_p20261210" IN SHARE ROW EXCLUSIVE MODE')).toBe(true);
    // Lifted: the next pass drops the partition.
    holds.list.length = 0;
    expect(await store.sweep()).toMatchObject({ removedHits: 2 });
    expect(db.partitions.has("hackerpot_hits_p20261210")).toBe(false);
  });

  it("translates every selector into parameters and deletes exactly what isHeld would let go", async () => {
    const db = new FakeDatabase();
    const now = Date.parse("2026-12-14T12:00:00Z");
    const holds = holdsOf([
      { id: "h_range", ips: new Set(["192.0.2.1"]), fromMs: Date.parse("2026-12-10T06:00:00Z"), toMs: Date.parse("2026-12-10T12:00:00Z") },
      { id: "h_case", caseMembers: { incidents: new Set(["inc"]), ips: new Set(["192.0.2.2"]), actors: new Set(["actor"]) } },
      { id: "h_query", incidents: new Set(["q1", "q2"]), query: { detector: "sqli", sensor: "s1", site: "eu", tenant: "acme", fingerprint: "fp" } },
    ]);
    const { store } = open(db, { retentionSeconds: 2 * 86_400, now: () => now, holds });
    const sqli = [{ detector: "sqli", summary: "x", score: 5 }];
    const sensor = { id: "s1", site: "eu", tenant: "acme" };
    const rows = [
      hit({ id: "in-range", ip: "192.0.2.1", timestamp: "2026-12-10T08:00:00Z" }),
      hit({ id: "out-of-range", ip: "192.0.2.1", timestamp: "2026-12-10T20:00:00Z" }),
      hit({ id: "inc", timestamp: "2026-12-10T01:00:00Z" }),
      hit({ id: "case-ip", ip: "192.0.2.2", timestamp: "2026-12-11T01:00:00Z" }),
      hit({ id: "actor-row", fingerprint: "actor", timestamp: "2026-12-11T02:00:00Z" }),
      hit({ id: "q1", detections: sqli, sensor, fingerprint: "fp", timestamp: "2026-12-09T02:00:00Z" }),
      hit({ id: "q2", detections: sqli, sensor: { ...sensor, site: "us" }, fingerprint: "fp", timestamp: "2026-12-09T03:00:00Z" }),
      hit({ id: "plain", timestamp: "2026-12-09T04:00:00Z" }),
      hit({ id: "recent", ip: "192.0.2.2", timestamp: "2026-12-13T04:00:00Z" }),
    ];
    for (const row of rows) store.record(row);
    await drained(store);
    await store.sweep();
    const cutoffPartition = Date.parse("2026-12-12T00:00:00Z");
    const expected = rows.filter((row) => Date.parse(row.timestamp) >= cutoffPartition || holds.isHeld(row)).map((row) => row.id);
    expect(db.rows.map((row) => row.id).sort()).toEqual(expected.sort());
    expect(expected.sort()).toEqual(["actor-row", "case-ip", "in-range", "inc", "q1", "recent"]);
    const probe = db.statements.find((s) => s.text.startsWith("SELECT 1 FROM"))!;
    expect(probe.text).toBe(
      'SELECT 1 FROM "public"."hackerpot_hits_p20261209" WHERE ((ip = ANY($1::text[]) AND ((ts >= $2::timestamptz AND ts <= $3::timestamptz) OR doc->>\'timestamp\' IS NULL OR NOT (doc->>\'timestamp\' ~ \'^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])\'))) OR ((id = ANY($4::text[]) OR ip = ANY($5::text[]) OR fingerprint = ANY($6::text[]))) OR (id = ANY($7::text[]) AND fingerprint = $8 AND detectors @> ARRAY[$9]::text[] AND sensor = $10 AND site = $11 AND tenant = $12)) LIMIT 1',
    );
    expect(probe.values).toEqual([["192.0.2.1"], "2026-12-10T06:00:00.000Z", "2026-12-10T12:00:00.000Z", ["inc"], ["192.0.2.2"], ["actor"], ["q1", "q2"], "fp", "sqli", "s1", "eu", "acme"]);
    // No value from a hold is ever in the statement text.
    for (const s of db.statements) expect(s.text).not.toMatch(/192\.0\.2|acme|sqli/);
  });

  it("keeps everything, and says so once, while a hold cannot be translated", async () => {
    const db = new FakeDatabase();
    const now = Date.parse("2026-12-14T12:00:00Z");
    const { store, errors } = open(db, { retentionSeconds: 86_400, now: () => now, holds: holdsOf([{ id: "h_bad", fromMs: Number.NaN }]) });
    store.record(hit({ id: "old", timestamp: "2026-12-01T00:00:00Z" }));
    await drained(store);
    expect(await store.sweep()).toBeUndefined();
    expect(await store.sweep()).toBeUndefined();
    expect(db.rows.map((row) => row.id)).toEqual(["old"]);
    expect(db.statements.some((s) => /^(DELETE|DROP)/.test(s.text))).toBe(false);
    expect(errors.filter((e) => /h_bad/.test(e.message))).toHaveLength(1);
    const [erased] = await store.eraseSubject("203.0.113.7");
    expect(erased!.errors?.[0]).toMatch(/could not be translated/);
    expect(db.rows).toHaveLength(1);
  });

  it("tenant retention and erasure leave held rows, written and queued", async () => {
    const db = new FakeDatabase();
    const now = Date.parse("2026-12-14T12:00:00Z");
    const holds = holdsOf([{ id: "h_t", incidents: new Set(["keep", "queued-keep"]) }]);
    const { store } = open(db, { retentionSeconds: 86_400, retentionTenant: "acme", now: () => now, holds });
    const sensor = { id: "s", tenant: "acme" };
    store.record(hit({ id: "keep", timestamp: "2026-12-10T00:00:00Z", sensor }));
    store.record(hit({ id: "go", timestamp: "2026-12-10T00:00:00Z", sensor }));
    await drained(store);
    expect(await store.sweep()).toMatchObject({ removedHits: 1 });
    expect(db.rows.map((row) => row.id)).toEqual(["keep"]);
    expect(db.statements.find((s) => s.text.startsWith("DELETE"))!.text).toContain("AND ((id = ANY($4::text[]))) IS NOT TRUE LIMIT $3)");
    store.record(hit({ id: "queued-keep", timestamp: "2026-12-14T00:00:00Z" }));
    store.record(hit({ id: "queued-go", timestamp: "2026-12-14T00:00:00Z" }));
    const [report] = await store.eraseSubject("203.0.113.7");
    expect(report).toMatchObject({ removed: 1, errors: ["2 record(s) under a legal hold were kept"] });
    await drained(store);
    expect(db.rows.map((row) => row.id).sort()).toEqual(["keep", "queued-keep"]);
    expect(db.statements.some((s) => /^DELETE FROM "public"."hackerpot_hits" WHERE ip = \$1 AND \(\(id = ANY\(\$2::text\[\]\)\)\) IS NOT TRUE$/.test(s.text))).toBe(true);
  });

  it("keeps the partition size the table was created with", async () => {
    const db = new FakeDatabase();
    await open(db, { partition: "month" }).store.migrate();
    const { store, errors } = open(db, { partition: "day" });
    store.record(hit({ timestamp: "2026-12-14T00:00:00Z" }));
    await drained(store);
    expect(db.partitions.has("hackerpot_hits_p202612")).toBe(true);
    expect(errors.some((e) => /created with month partitions/.test(e.message))).toBe(true);
  });

  it("waits for `hackerpot store migrate` when migrate_on_start is off, and says so", async () => {
    const db = new FakeDatabase();
    const { store, errors } = open(db, { migrateOnStart: false, batchSize: 1, flushMs: 1 });
    store.record(hit());
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(errors.some((e) => /needs migration\(s\) 1, 2/.test(e.message))).toBe(true);
    expect(await store.list()).toEqual([]);
  });

  it("reports readiness without throwing", async () => {
    const db = new FakeDatabase();
    expect(await open(db).store.ping()).toBe(true);
    const broken = new PostgresStore({ pool: { query: () => new Promise(() => undefined), connect: () => new Promise(() => undefined), end: async () => undefined }, statementTimeoutMs: 20 });
    stores.push(broken);
    expect(await broken.ping()).toBe(false);
  });

  it("refuses identifiers it would have to escape", () => {
    expect(() => new PostgresStore({ pool: new FakeDatabase().pool(), table: 'hits"; drop' })).toThrow(/table/);
    expect(() => new PostgresStore({ pool: new FakeDatabase().pool(), schema: "Public" })).toThrow(/schema/);
  });

  it("names the missing package, and builds the pool from its options", async () => {
    const missing = new PostgresStore({ connectionString: "postgres://h/db", loadModule: async () => Promise.reject(new Error("Cannot find package 'pg'")) });
    stores.push(missing);
    await expect(missing.start()).rejects.toBeInstanceOf(PostgresClientMissingError);
    await expect(missing.start()).rejects.toThrow(/npm install pg/);

    const seen: Array<Record<string, unknown>> = [];
    const db = new FakeDatabase();
    class Pool {
      constructor(config: Record<string, unknown>) {
        seen.push(config);
        return db.pool() as unknown as Pool;
      }
    }
    const store = new PostgresStore({ connectionString: "postgres://u@h/db", password: "pw", poolSize: 3, statementTimeoutMs: 1500, tls: { ca: "PEM", rejectUnauthorized: true }, loadModule: async () => ({ default: { Pool } }) });
    stores.push(store);
    await store.start();
    expect(seen[0]).toMatchObject({ connectionString: "postgres://u@h/db", password: "pw", max: 3, statement_timeout: 1500, query_timeout: 2500, ssl: { ca: "PEM", rejectUnauthorized: true }, application_name: "hackerpot" });
  });

  it("rekeys pseudonyms in the column and the document", async () => {
    const db = new FakeDatabase();
    const { store } = open(db);
    store.record(hit({ ip: "ph:AAAA" }));
    await drained(store);
    expect([...(await store.pseudonymTokens(10))]).toEqual(["ph:AAAA"]);
    expect(await store.remapPseudonyms(new Map([["ph:AAAA", "ph:BBBB"]]))).toEqual({ updated: 1, failures: 0 });
    expect(db.rows[0]).toMatchObject({ ip: "ph:BBBB", doc: { ip: "ph:BBBB" } });
  });
});

describe("[store.postgres]", () => {
  const configOf = (postgres: Record<string, unknown>) => parseConfig({ store: { postgres } }, "test.toml");

  it("is off by default and on with a url", () => {
    expect(parseConfig({}, "test.toml").store.postgres.enabled).toBe(false);
    const config = configOf({ url: "postgres://hackerpot@db:5432/hp", partition: "month", retention: "30d", score_refresh: "1m" });
    expect(config.store.postgres).toMatchObject({ enabled: true, partition: "month", retentionSeconds: 30 * 86_400, scoreRefreshSeconds: 60, poolSize: 10, migrateOnStart: true });
  });

  it("refuses what would not work", () => {
    expect(() => configOf({ url: "http://db" })).toThrow(/postgres:\/\//);
    expect(() => configOf({ url: "postgres://u:secret@db/x", table: "Hits" })).toThrow(/table/);
    expect(() => configOf({ url: "postgres://db/x", tls_verify: false })).toThrow(/tls = true/);
    expect(() => configOf({ url: "postgres://db/x", batch_size: 5000 })).toThrow(/batch_size/);
    expect(() => configOf({ url: "postgres://db/x", unknown_key: 1 })).toThrow(/unknown_key/);
    expect(() => configOf({ url: "postgres://u:secret@db/x", table: "Hits" })).not.toThrow(/secret/);
  });

  it("accepts a secret reference for the url", () => {
    expect(configOf({ url: "env:HP_PG_URL" }).store.postgres.url).toBe("env:HP_PG_URL");
  });

  it("is composed with the other stores, Redis or the first first, and its start is a ConfigError when pg is missing", async () => {
    const built = createStore(configOf({ url: "postgres://hackerpot@db.internal:5432/hp" }));
    try {
      expect(built.describe).toBe("postgres(db.internal:5432/public.hackerpot_hits, day partitions)");
      expect(built.describe).not.toContain("hackerpot@");
      expect(built.postgres).toBeDefined();
      // pg is not installed in this repository.
      await expect(built.start!()).rejects.toBeInstanceOf(ConfigError);
    } finally {
      await built.close();
    }
  });

  it("is checked for residency by its host, and an RDS endpoint is placed by its region", () => {
    const report = residencyReport(parseConfig({ residency: { region: "eu" }, store: { postgres: { url: "postgres://u:pw@db.abc123.eu-central-1.rds.amazonaws.com:5432/hp" } } }, "test.toml"));
    expect(report.endpoints).toContainEqual(expect.objectContaining({ section: "store.postgres", key: "store.postgres.url", host: "db.abc123.eu-central-1.rds.amazonaws.com", region: "eu", ok: true }));
    const us = residencyReport(parseConfig({ residency: { region: "eu" }, store: { postgres: { url: "postgres://db.x.us-east-1.rds.amazonaws.com/hp" } } }, "test.toml"));
    expect(us.problems).toHaveLength(1);
  });

  it("shows in the compliance evidence: retention granularity, transport and encryption at rest", async () => {
    const report = await buildComplianceReport(parseConfig({ store: { postgres: { url: "postgres://u:pw@db.internal/hp", retention: "30d", tls: true, tls_verify: false } } }, "test.toml"));
    const text = JSON.stringify(report);
    expect(text).toContain("whole day partitions dropped");
    expect(text).toContain("certificate NOT verified");
    expect(text).not.toContain("pw@");
  });

  it("puts its write counters on /metrics", async () => {
    const text = await renderMetrics(new MemoryStore(), undefined, { operational: { storeWrites: { postgres: { sent: 5, dropped: 2, failed: 1, queued: 3, rejected: 1 } } } });
    expect(text).toContain('hackerpot_store_written_total{store="postgres"} 5');
    expect(text).toContain('hackerpot_store_dropped_total{store="postgres",reason="queue_full"} 2');
    expect(text).toContain('hackerpot_store_dropped_total{store="postgres",reason="failed"} 1');
    expect(text).toContain('hackerpot_store_dropped_total{store="postgres",reason="rejected"} 1');
    expect(text).toContain('hackerpot_store_queued{store="postgres"} 3');
  });
});
