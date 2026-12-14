import { afterAll, beforeAll, expect, it } from "vitest";
import { PostgresStore, type PgPoolLike, type PostgresStoreOptions } from "../../src/stores/postgres.js";
import { hit } from "../helpers.js";
import { backend, describeWith, eventually, unique } from "./backend.js";

/**
 * `PostgresStore` with the real optional `pg` against PostgreSQL 17.
 *
 * The store loads `pg` the way a deployment does, by dynamic import, so the package must be
 * installed beside the checkout (`npm install --no-save pg`); without it the suite fails on its
 * first test with the store's own "not installed" message. Each test gets a table of its own.
 * Two stores migrate the same table at once to show the advisory lock, then the round trips
 * run: batched writes, every pushed-down filter, the score lookup, retention by dropping
 * partitions, export, erasure, annotation, a hit carrying NUL bytes, and the readiness probe.
 */

const url = backend("HP_IT_POSTGRES_URL");
const run = unique("hp_it").replace(/-/g, "_").toLowerCase().slice(0, 28);

describeWith(["HP_IT_POSTGRES_URL"], "PostgresStore with pg against a real PostgreSQL", () => {
  const stores: PostgresStore[] = [];
  const errors: Error[] = [];
  let tables = 0;
  /** A pool of the suite's own, for reading back what the stores did. */
  let admin: PgPoolLike;

  const open = (options: Partial<PostgresStoreOptions> = {}): PostgresStore => {
    const store = new PostgresStore({ connectionString: url!, table: `${run}_${tables}`, flushMs: 20, onError: (error) => errors.push(error), ...options });
    stores.push(store);
    return store;
  };
  const table = (): string => `${run}_${++tables}`;

  beforeAll(async () => {
    const specifier = "pg";
    const pg = (await import(specifier)) as { default: { Pool: new (config: Record<string, unknown>) => PgPoolLike } };
    admin = new pg.default.Pool({ connectionString: url, max: 2 });
  });

  afterAll(async () => {
    for (const store of stores) await store.close();
    for (let i = 1; i <= tables; i += 1) {
      for (const suffix of ["", "_migrations", "_settings"]) await admin.query(`DROP TABLE IF EXISTS "public"."${run}_${i}${suffix}" CASCADE`);
    }
    await admin.end();
  });

  it("migrates from two replicas at once exactly once", async () => {
    const name = table();
    const [a, b] = [open({ table: name }), open({ table: name })];
    const [first, second] = await Promise.all([a.migrate(), b.migrate()]);
    expect([...first.ran, ...second.ran].sort()).toEqual([1, 2]);
    const versions = await admin.query(`SELECT version FROM "public"."${name}_migrations" ORDER BY version`);
    expect(versions.rows.map((row) => row["version"])).toEqual([1, 2]);
    expect((await a.migrationStatus()).pending).toEqual([]);
  });

  it("writes in batches and reads back with every filter pushed down", async () => {
    const name = table();
    const store = open({ table: name, batchSize: 2 });
    await store.start();
    const hostile = "203.0.113.9'; DROP TABLE x; --";
    store.record(hit({ id: "a", ip: hostile, fingerprint: "fp", sensor: { id: "s1", site: "eu", tenant: "acme" } }));
    store.record(hit({ id: "b", ip: "198.51.100.2", detections: [{ detector: "sqli", summary: "x", score: 3 }], sensor: { id: "s2", tenant: "beta" } }));
    store.record(hit({ id: "c", ip: "198.51.100.3", path: "/a\u0000b", headers: { "x\u0000y": "\ud800" } }));
    await eventually("three rows", async () => ((await store.list()).length === 3 ? true : undefined));
    expect((await store.list()).map((h) => h.id)).toEqual(["a", "b", "c"]);
    expect((await store.query({ ip: hostile })).map((h) => h.id)).toEqual(["a"]);
    expect((await store.query({ detector: "sqli" })).map((h) => h.id)).toEqual(["b"]);
    expect((await store.query({ tenants: ["acme"] })).map((h) => h.id)).toEqual(["a"]);
    expect(await store.query({ tenants: [] })).toEqual([]);
    expect((await store.query({ fingerprint: "fp", sensor: "s1", site: "eu" })).map((h) => h.id)).toEqual(["a"]);
    expect((await store.query({ limit: 1 })).map((h) => h.id)).toEqual(["c"]);
    expect((await store.query({ ip: "198.51.100.3" }))[0]!.path).toBe("/a�b");
    expect(store.stats()).toMatchObject({ sent: 3, dropped: 0, failed: 0, rejected: 0 });
    const plan = await admin.query(`EXPLAIN SELECT doc FROM "public"."${name}" WHERE ip = $1 ORDER BY ts DESC LIMIT 10`, ["x"]);
    expect(JSON.stringify(plan.rows)).toMatch(/Index|Seq Scan/);
  });

  it("scores from the table in the background, then erases, exports and annotates", async () => {
    const store = open({ table: table(), scoreRefreshMs: 1000 });
    await store.start();
    const ip = "192.0.2.44";
    for (const id of ["s1", "s2"]) store.record(hit({ id, ip, score: 7 }));
    await eventually("both written", async () => ((await store.query({ ip })).length === 2 ? true : undefined));
    const fresh = open({ table: `${run}_${tables}` });
    await fresh.start();
    await eventually("the score lookup", () => {
      const score = fresh.scoreFor(ip);
      return score === 14 ? score : undefined;
    });
    await store.annotate("s1", { reputation: { verdict: "malicious", checkedAt: new Date().toISOString(), sources: [] } });
    expect((await store.query({ ip })).find((h) => h.id === "s1")!.reputation).toMatchObject({ verdict: "malicious" });
    expect((await store.exportSubject(ip))[0]!.hits).toHaveLength(2);
    expect((await store.eraseSubject(ip))[0]).toMatchObject({ store: "postgres", removed: 2 });
    expect(await store.query({ ip })).toEqual([]);
  });

  it("drops whole partitions past retention", async () => {
    const name = table();
    const now = Date.now();
    const writer = open({ table: name });
    await writer.start();
    writer.record(hit({ id: "old", timestamp: new Date(now - 10 * 86_400_000).toISOString() }));
    writer.record(hit({ id: "new", timestamp: new Date(now).toISOString() }));
    await eventually("both written", async () => ((await writer.list()).length === 2 ? true : undefined));
    const sweeper = open({ table: name, retentionSeconds: 3 * 86_400 });
    expect(await sweeper.sweep()).toMatchObject({ store: "postgres", removedHits: 1 });
    expect((await writer.list()).map((h) => h.id)).toEqual(["new"]);
    const partitions = (await sweeper.migrationStatus()).partitions;
    expect(partitions.every((p) => p >= `${name}_p${new Date(now - 4 * 86_400_000).toISOString().slice(0, 10).replace(/-/g, "")}`)).toBe(true);
  });

  it("answers readiness, and says no when the server is unreachable", async () => {
    expect(await open({ table: table() }).ping()).toBe(true);
    const down = open({ table: table(), connectionString: "postgres://nobody@127.0.0.1:1/none", connectTimeoutMs: 500 });
    expect(await down.ping()).toBe(false);
    expect(errors.filter((error) => !/idle connection lost/.test(error.message))).toEqual([]);
  });
});
