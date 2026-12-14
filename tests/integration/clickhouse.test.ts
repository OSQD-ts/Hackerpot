import { afterAll, expect, it } from "vitest";
import { ClickHouseStore, type ClickHouseStoreOptions } from "../../src/stores/clickhouse.js";
import { computeStats } from "../../src/management/rest.js";
import { TenantStoreView } from "../../src/tenancy.js";
import { hit } from "../helpers.js";
import { backend, describeWith, eventually, unique } from "./backend.js";

/**
 * `ClickHouseStore` against a real ClickHouse server over its HTTP interface.
 *
 * Each run works in a database of its own, which the suite drops at the end. What a fake cannot
 * show is checked here: that the DDL and the migrations are accepted, that parameters in every
 * statement (the mutations included) are substituted by the server, that the TTL reconcile reads
 * `engine_full` the way the server writes it, and that a lightweight delete hides rows at once.
 *
 *   HP_IT_CLICKHOUSE_URL=http://127.0.0.1:18123 [HP_IT_CLICKHOUSE_USER=default HP_IT_CLICKHOUSE_PASSWORD=…]
 */

const url = backend("HP_IT_CLICKHOUSE_URL");
const user = backend("HP_IT_CLICKHOUSE_USER");
const password = backend("HP_IT_CLICKHOUSE_PASSWORD") ?? "";
const database = unique("hp_it").replace(/[^A-Za-z0-9_]/g, "_");

async function admin(sql: string): Promise<string> {
  const res = await fetch(`${url}/`, {
    method: "POST",
    body: sql,
    headers: user ? { authorization: `Basic ${Buffer.from(`${user}:${password}`).toString("base64")}` } : {},
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`${res.status} ${text}`);
  return text;
}

describeWith(["HP_IT_CLICKHOUSE_URL"], "ClickHouseStore against a real ClickHouse", () => {
  const stores: ClickHouseStore[] = [];
  const errors: Error[] = [];
  const open = (options: Partial<ClickHouseStoreOptions> = {}): ClickHouseStore => {
    const store = new ClickHouseStore({ url: url!, database, ...(user ? { username: user, password } : {}), flushIntervalMs: 200, onError: (error) => errors.push(error), ...options });
    stores.push(store);
    return store;
  };

  afterAll(async () => {
    for (const store of stores) await store.close();
    await admin(`DROP DATABASE IF EXISTS \`${database}\``).catch(() => undefined);
  });

  it("creates its schema, writes, reads, aggregates and sums scores", async () => {
    const store = open({ retentionSeconds: 86_400 });
    expect(await store.ping()).toBe(true);
    const now = Date.now();
    store.record(hit({ id: "a", ip: "198.51.100.1", score: 10, timestamp: new Date(now - 3000).toISOString(), sensor: { id: "s", tenant: "t1" } }));
    store.record(hit({ id: "b", ip: "198.51.100.1", score: 5, timestamp: new Date(now - 2000).toISOString(), respondedWith: "block", sensor: { id: "s", tenant: "t1" } }));
    store.record(hit({ id: "c", ip: "198.51.100.2' OR 1=1 --", score: 1, timestamp: new Date(now - 1000).toISOString(), sensor: { id: "s", tenant: "t2" } }));
    await store.flush();
    expect(errors).toEqual([]);
    expect(store.stats()).toMatchObject({ written: 3, queued: 0 });

    expect((await store.list()).map((h) => h.id)).toEqual(["a", "b", "c"]);
    expect((await store.query({ ip: "198.51.100.2' OR 1=1 --" })).map((h) => h.id)).toEqual(["c"]);
    expect((await store.query({ detector: "decoy-path", tenants: ["t1"], limit: 1 })).map((h) => h.id)).toEqual(["b"]);
    expect(await store.query({ tenants: [] })).toEqual([]);
    expect(await store.scoreFor("198.51.100.1")).toBe(15);

    const stats = await computeStats(store);
    expect(stats).toMatchObject({ totalIncidents: 3, uniqueIps: 2, byResponse: { "decoy-content": 2, block: 1 }, byDetector: { "decoy-path": 3 } });
    expect(stats.topOffenders[0]).toEqual({ ip: "198.51.100.1", score: 15, incidents: 2 });
    expect((await computeStats(new TenantStoreView(store, ["t2"]))).totalIncidents).toBe(1);
    expect((await store.timeline({ bucketSeconds: 3600 })).reduce((s, b) => s + b.count, 0)).toBe(3);
    expect((await store.top("ip", { limit: 1 }))[0]).toMatchObject({ value: "198.51.100.1", count: 2 });

    const engine = await admin(`SELECT engine_full FROM system.tables WHERE database = '${database}' AND name = 'hackerpot_hits'`);
    expect(engine).toContain("toIntervalSecond(86400)");
    // A second store with the same settings changes nothing.
    const again = open({ retentionSeconds: 86_400 });
    await again.ensureSchema();
    expect(await admin(`SELECT max(version) FROM \`${database}\`.hackerpot_hits_migrations`)).toBe("2\n");
  });

  it("annotates, exports and erases a subject", async () => {
    const store = open({ table: "erase_hits" });
    store.record(hit({ id: "e1", ip: "198.51.100.9" }));
    store.record(hit({ id: "keep", ip: "198.51.100.10" }));
    await store.flush();
    await store.annotate("e1", { reputation: { verdict: "malicious" } as never });
    expect((await store.query({ ip: "198.51.100.9" }))[0]?.reputation).toEqual({ verdict: "malicious" });
    expect((await store.exportSubject("198.51.100.9"))[0]?.hits.map((h) => h.id)).toEqual(["e1"]);
    const [report] = await store.eraseSubject("198.51.100.9");
    expect(report).toMatchObject({ store: "clickhouse", removed: 1 });
    await eventually("the erased rows to be gone", async () => ((await store.query({ ip: "198.51.100.9" })).length === 0 ? true : undefined));
    expect((await store.list()).map((h) => h.id)).toEqual(["keep"]);
  });

  it("erases with a mutation too", async () => {
    const store = open({ table: "mutation_hits", eraseMode: "mutation" });
    store.record(hit({ id: "m1", ip: "198.51.100.11" }));
    await store.flush();
    await store.eraseSubject("198.51.100.11");
    await eventually("the mutation to finish", async () => ((await store.query({ ip: "198.51.100.11" })).length === 0 ? true : undefined));
  });
});
