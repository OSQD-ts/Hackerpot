import { afterAll, beforeAll, expect, it } from "vitest";
import { ElasticStore, type ElasticStoreOptions } from "../../src/stores/elastic.js";
import type { HoneypotHit } from "../../src/types.js";
import { hit } from "../helpers.js";
import { backend, describeWith, unique } from "./backend.js";

/**
 * `ElasticStore` against a real Elasticsearch 8 with security on.
 *
 * The suite signs in as the `elastic` superuser only to set up: it creates API keys and reads
 * back what the store did. The store itself runs under an API key scoped to this run's indices
 * with exactly the privileges docs/operations/stores.md lists, so a request the store makes
 * that needs more than that fails here rather than in somebody's locked-down cluster. Both
 * schemas run the same round trips: write, read, query, aggregate, retention, export, erasure,
 * and the readiness probe.
 */

const node = backend("HP_IT_ELASTIC_URL");
const password = backend("HP_IT_ELASTIC_PASSWORD") ?? "hackerpot-it";
const run = unique("hp-it").toLowerCase();

/** Index privileges the store needs, as documented. */
const INDEX_PRIVILEGES = ["create_index", "create_doc", "read", "delete", "view_index_metadata", "maintenance"];

async function admin(method: string, path: string, body?: unknown): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await fetch(`${node}${path}`, {
    method,
    headers: { "content-type": "application/json", authorization: `Basic ${Buffer.from(`elastic:${password}`).toString("base64")}` },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await res.text();
  return { status: res.status, json: text === "" ? {} : (JSON.parse(text) as Record<string, unknown>) };
}

async function apiKey(name: string, cluster: string[]): Promise<string> {
  const { status, json } = await admin("POST", "/_security/api_key", {
    name: `${run}-${name}`,
    expiration: "1h",
    role_descriptors: { store: { cluster, indices: [{ names: [`${run}-*`], privileges: INDEX_PRIVILEGES }] } },
  });
  expect(status).toBe(200);
  return String(json["encoded"]);
}

describeWith(["HP_IT_ELASTIC_URL"], "ElasticStore against a real Elasticsearch", () => {
  /** Holds the documented privileges, plus manage_index_templates for the ECS template. */
  let scopedKey: string;
  /** The same, without any cluster privilege: the template install is refused. */
  let indexOnlyKey: string;
  const stores: ElasticStore[] = [];
  const errors: Error[] = [];

  const open = (schema: "native" | "ecs", options: Partial<ElasticStoreOptions> = {}): { store: ElasticStore; index: string } => {
    const index = `${run}-${schema}-${stores.length}`;
    const store = new ElasticStore({ node: node!, index, apiKey: scopedKey, refresh: true, schema, onError: (error) => errors.push(error), ...options });
    stores.push(store);
    return { store, index };
  };

  beforeAll(async () => {
    scopedKey = await apiKey("scoped", ["manage_index_templates"]);
    indexOnlyKey = await apiKey("index-only", []);
  });

  afterAll(async () => {
    for (const store of stores) store.close();
    if (node === undefined) return;
    await admin("DELETE", `/${run}-*`);
    await admin("DELETE", `/_index_template/${run}-*`);
    await admin("DELETE", "/_security/api_key", { name: `${run}-*` });
  });

  const at = (iso: string, overrides: Partial<HoneypotHit> = {}): HoneypotHit => hit({ timestamp: iso, ...overrides });
  const T0 = Date.parse("2026-12-01T12:00:00.000Z");
  const minutesBefore = (minutes: number): string => new Date(T0 - minutes * 60_000).toISOString();

  for (const schema of ["native", "ecs"] as const) {
    it(`${schema}: writes, reads oldest first, filters and sums scores under a scoped key`, async () => {
      errors.length = 0;
      const { store } = open(schema);
      await store.record(at(minutesBefore(30), { ip: "198.51.100.1", path: "/.env", score: 10, fingerprint: "fp-a" }));
      await store.record(
        at(minutesBefore(20), {
          ip: "198.51.100.2",
          path: "/wp-login.php",
          score: 15,
          detections: [{ detector: "credential-bruteforce", summary: "x", score: 15 }],
        }),
      );
      await store.record(at(minutesBefore(10), { ip: "198.51.100.1", path: "/.git/config", score: 25 }));
      expect(errors).toEqual([]);

      const all = await store.list();
      expect(all.map((h) => h.path)).toEqual(["/.env", "/wp-login.php", "/.git/config"]);
      expect(all[0]).toMatchObject({ ip: "198.51.100.1", method: "GET", score: 10, respondedWith: "decoy-content" });
      expect(all[0]!.detections.map((d) => d.detector)).toEqual(["decoy-path"]);

      expect((await store.query({ ip: "198.51.100.1" })).map((h) => h.path)).toEqual(["/.env", "/.git/config"]);
      expect((await store.query({ limit: 1 })).map((h) => h.path)).toEqual(["/.git/config"]);
      expect((await store.query({ sinceMs: T0 - 25 * 60_000 })).map((h) => h.path)).toEqual(["/wp-login.php", "/.git/config"]);
      expect((await store.query({ detector: "credential-bruteforce" })).map((h) => h.ip)).toEqual(["198.51.100.2"]);
      expect((await store.query({ fingerprint: "fp-a" })).map((h) => h.path)).toEqual(["/.env"]);
      expect(await store.scoreFor("198.51.100.1")).toBe(35);
      expect(await store.scoreFor("198.51.100.9")).toBe(0);
      expect(errors).toEqual([]);
    });

    it(`${schema}: retention deletes by query what is older than the cutoff, and nothing newer`, async () => {
      errors.length = 0;
      const sweeps: unknown[] = [];
      const { store } = open(schema, { retentionSeconds: 3600, sweepIntervalMs: 3_600_000, now: () => T0, onSweep: (sweep) => sweeps.push(sweep) });
      await store.record(at(minutesBefore(180), { path: "/old-1" }));
      await store.record(at(minutesBefore(61), { path: "/old-2" }));
      await store.record(at(minutesBefore(59), { path: "/fresh" }));
      const report = await store.sweep();
      expect(report).toMatchObject({ store: "elastic", removedHits: 2 });
      expect(sweeps).toHaveLength(1);
      // delete_by_query refreshes nothing by default; the next read must not see the deleted.
      await admin("POST", `/${run}-*/_refresh`);
      expect((await store.list()).map((h) => h.path)).toEqual(["/fresh"]);
      expect(errors).toEqual([]);
    });

    it(`${schema}: exports one address's documents and erases them, leaving everybody else's`, async () => {
      errors.length = 0;
      const { store } = open(schema);
      await store.record(at(minutesBefore(3), { ip: "192.0.2.10", path: "/a" }));
      await store.record(at(minutesBefore(2), { ip: "192.0.2.11", path: "/b" }));
      await store.record(at(minutesBefore(1), { ip: "192.0.2.10", path: "/c" }));
      const [exported] = await store.exportSubject("192.0.2.10");
      expect(exported!.truncated).toBe(false);
      expect(exported!.hits.map((h) => h.path)).toEqual(["/a", "/c"]);
      expect(exported!.hits[0]!.ip).toBe("192.0.2.10");
      expect(await store.eraseSubject("192.0.2.10")).toEqual([{ store: "elastic", removed: 2, scores: 0 }]);
      expect((await store.list()).map((h) => h.path)).toEqual(["/b"]);
      expect(await store.scoreFor("192.0.2.10")).toBe(0);
      expect(errors).toEqual([]);
    });

    it(`${schema}: the readiness probe passes on a missing and an existing index, and fails on refused credentials`, async () => {
      const { store, index } = open(schema);
      expect(await store.ping()).toBe(true);
      await store.record(hit());
      expect(await store.ping()).toBe(true);
      const refused = new ElasticStore({ node: node!, index, apiKey: Buffer.from("nobody:nothing").toString("base64") });
      expect(await refused.ping()).toBe(false);
      const unreachable = new ElasticStore({ node: "http://127.0.0.1:1", index });
      expect(await unreachable.ping()).toBe(false);
    });
  }

  it("ecs: installs the index template and creates the index with its mappings", async () => {
    errors.length = 0;
    const { store, index } = open("ecs");
    await store.record(hit({ ip: "2001:db8::1" }));
    expect(errors).toEqual([]);
    const template = await admin("GET", `/_index_template/${index}`);
    expect(template.status).toBe(200);
    const templates = template.json["index_templates"] as Array<{ name: string; index_template: { index_patterns: string[]; _meta: Record<string, unknown> } }>;
    expect(templates[0]!.index_template.index_patterns).toEqual([index]);
    expect(templates[0]!.index_template._meta["managed_by"]).toBe("hackerpot");
    const mapping = await admin("GET", `/${index}/_mapping`);
    const properties = ((mapping.json[index] as { mappings: { properties: Record<string, { properties?: Record<string, { type?: string }> }> } }).mappings.properties);
    expect(properties["source"]!.properties!["ip"]!.type).toBe("ip");
    // An IPv6 source is stored as an ip and still found by an exact query.
    expect((await store.query({ ip: "2001:db8::1" })).length).toBe(1);
    // The document is ECS: read through the superuser, it has the ECS fields and no native ones.
    const raw = await admin("POST", `/${index}/_search`, { size: 1 });
    const source = ((raw.json["hits"] as { hits: Array<{ _source: Record<string, unknown> }> }).hits[0]!._source);
    expect(source["@timestamp"]).toBeDefined();
    expect((source["source"] as { ip: string }).ip).toBe("2001:db8::1");
    expect(source["ip"]).toBeUndefined();
  });

  it("ecs: a key that may not install templates reports it and still records", async () => {
    errors.length = 0;
    const { store, index } = open("ecs", { apiKey: indexOnlyKey });
    await store.record(hit({ path: "/kept" }));
    expect(errors.map((e) => e.message).join("\n")).toMatch(/index template refused: 403/);
    expect(errors).toHaveLength(1);
    expect((await store.list()).map((h) => h.path)).toEqual(["/kept"]);
    expect((await admin("GET", `/_index_template/${index}`)).status).toBe(404);
  });
});
