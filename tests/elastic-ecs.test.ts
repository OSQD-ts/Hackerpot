import { describe, expect, it, vi } from "vitest";
import { ECS_INDEX_MAPPINGS, ElasticStore, queryHits } from "../src/index.js";
import type { HoneypotHit } from "../src/index.js";
import { hit } from "./helpers.js";

/**
 * `ElasticStore` with `schema: "ecs"`: what is written, the index template, and that the
 * dashboard's read path (`queryHits`) answers exactly as it does for the native layout.
 */

/** Reads a dotted path out of a document, the way a term query addresses an object field. */
function at(doc: unknown, path: string): unknown {
  return path.split(".").reduce<unknown>((node, key) => (node !== null && typeof node === "object" ? (node as Record<string, unknown>)[key] : undefined), doc);
}

/** An in-memory cluster understanding just enough of term, range, sort and sum. */
function fakeCluster() {
  const docs: Array<Record<string, unknown>> = [];
  const calls: Array<{ method: string; path: string; body: unknown }> = [];
  const matches = (doc: Record<string, unknown>, filter: Record<string, Record<string, unknown>>): boolean => {
    if (filter["term"]) {
      const [field, value] = Object.entries(filter["term"])[0]!;
      const actual = at(doc, field);
      return Array.isArray(actual) ? actual.includes(value) : actual === value;
    }
    if (filter["range"]) {
      const [field, bound] = Object.entries(filter["range"])[0]! as [string, { gte: string }];
      return Date.parse(String(at(doc, field))) >= Date.parse(bound.gte);
    }
    return true;
  };
  const fetch = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
    const path = String(url).replace(/^https?:\/\/[^/]+/, "");
    const method = init?.method ?? "GET";
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
    calls.push({ method, path, body });
    if (method === "PUT") return new Response('{"acknowledged":true}', { status: 200 });
    if (method === "POST" && path.includes("/_doc")) {
      docs.push(body!);
      return new Response('{"result":"created"}', { status: 201 });
    }
    if (method === "POST" && path.endsWith("/_search")) {
      const q = body as { size: number; sort?: Array<Record<string, string>>; query?: { term?: Record<string, unknown>; bool?: { filter: Array<Record<string, Record<string, unknown>>> } }; aggs?: { total: { sum: { field: string } } } };
      const filters = q.query?.bool?.filter ?? (q.query?.term ? [{ term: q.query.term }] : []);
      const hits = docs.filter((doc) => filters.every((f) => matches(doc, f)));
      if (q.aggs) {
        const sum = hits.reduce((total, doc) => total + Number(at(doc, q.aggs!.total.sum.field) ?? 0), 0);
        return new Response(JSON.stringify({ aggregations: { total: { value: sum } } }), { status: 200 });
      }
      const sortField = Object.keys(q.sort?.[0] ?? {})[0]!;
      const sorted = [...hits].sort((a, b) => Date.parse(String(at(b, sortField))) - Date.parse(String(at(a, sortField))));
      return new Response(JSON.stringify({ hits: { hits: sorted.slice(0, q.size).map((d) => ({ _source: d })) } }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  });
  return { fetch: fetch as unknown as typeof globalThis.fetch, docs, calls };
}

const HITS: HoneypotHit[] = [
  hit({ id: "a", ip: "198.51.100.1", score: 10, timestamp: "2026-12-01T10:00:00.000Z", fingerprint: "fp-1", headers: { "user-agent": "curl" }, body: "x=1" }),
  hit({ id: "b", ip: "198.51.100.1", score: 5, timestamp: "2026-12-01T10:00:05.000Z", detections: [{ detector: "scanner-signature", summary: "nikto", score: 5 }] }),
  hit({ id: "c", ip: "198.51.100.2", score: 7, timestamp: "2026-12-01T10:00:02.000Z", method: "SSH", path: "login", detections: [{ detector: "ssh-auth-bruteforce", summary: "brute", score: 7 }] }),
];

describe("ElasticStore with schema = ecs", () => {
  it("installs the index template, creates the index with the same mappings, and writes ECS documents", async () => {
    const cluster = fakeCluster();
    const store = new ElasticStore({ node: "http://es:9200", schema: "ecs", fetch: cluster.fetch });
    await store.record(HITS[0]!);
    const template = cluster.calls.find((c) => c.path === "/_index_template/hackerpot-hits");
    expect(template?.method).toBe("PUT");
    expect(template?.body).toMatchObject({ index_patterns: ["hackerpot-hits"], template: { mappings: ECS_INDEX_MAPPINGS } });
    expect(cluster.calls.find((c) => c.path === "/hackerpot-hits")?.body).toEqual({ mappings: ECS_INDEX_MAPPINGS });
    expect(cluster.docs[0]).toMatchObject({ "@timestamp": "2026-12-01T10:00:00.000Z", event: { kind: "alert" }, source: { ip: "198.51.100.1" }, observer: { type: "honeypot" } });
  });

  it("round-trips through the query layer exactly as recorded", async () => {
    const cluster = fakeCluster();
    const store = new ElasticStore({ node: "http://es:9200", schema: "ecs", fetch: cluster.fetch });
    for (const one of HITS) await store.record(one);

    expect(await store.list()).toEqual([HITS[0], HITS[2], HITS[1]]);
    expect(await queryHits(store, { ip: "198.51.100.1" })).toEqual([HITS[0], HITS[1]]);
    expect(await queryHits(store, { detector: "scanner-signature" })).toEqual([HITS[1]]);
    expect(await queryHits(store, { fingerprint: "fp-1" })).toEqual([HITS[0]]);
    expect(await queryHits(store, { sinceMs: Date.parse("2026-12-01T10:00:02.000Z") })).toEqual([HITS[2], HITS[1]]);
    expect(await queryHits(store, { limit: 1 })).toEqual([HITS[1]]);
    expect(await store.scoreFor("198.51.100.1")).toBe(15);

    // Filters are pushed down on the ECS field names, the detector and fingerprint included.
    const search = cluster.calls.filter((c) => c.path.endsWith("/_search")).map((c) => JSON.stringify(c.body));
    expect(search.some((body) => body.includes('"source.ip"'))).toBe(true);
    expect(search.some((body) => body.includes('"hackerpot.detectors"'))).toBe(true);
    expect(search.some((body) => body.includes('"@timestamp":"desc"'))).toBe(true);
  });

  it("still records when the template is refused, and says so", async () => {
    const cluster = fakeCluster();
    const errors: string[] = [];
    const refusing = (async (url: string | URL | Request, init?: RequestInit) =>
      String(url).includes("_index_template") ? new Response("forbidden", { status: 403 }) : cluster.fetch(url, init)) as typeof globalThis.fetch;
    const store = new ElasticStore({ node: "http://es:9200", schema: "ecs", fetch: refusing, onError: (e) => errors.push(e.message) });
    await store.record(HITS[0]!);
    expect(cluster.docs).toHaveLength(1);
    expect(errors[0]).toMatch(/index template refused: 403/);
  });

  it("reads native documents in an ECS store, and ECS documents in a native one", async () => {
    const cluster = fakeCluster();
    const ecs = new ElasticStore({ node: "http://es:9200", schema: "ecs", fetch: cluster.fetch });
    await ecs.record(HITS[0]!);
    cluster.docs.push({ ...HITS[1]!, "@timestamp": HITS[1]!.timestamp } as unknown as Record<string, unknown>);
    const native = new ElasticStore({ node: "http://es:9200", fetch: cluster.fetch });
    const listed = await native.list();
    expect(listed.map((h) => h.id).sort()).toEqual(["a", "b"]);
    expect(listed.find((h) => h.id === "a")).toEqual(HITS[0]);
  });

  // Found by the integration suite against a real cluster: retention, subject export and
  // erasure addressed the native `timestamp` and `ip` fields in an ECS index, which maps
  // neither. Retention then expired nothing, the export failed with a 400 on the sort, and an
  // erasure reported zero documents removed while every one stayed.
  it("addresses the ECS fields in retention, subject export and erasure", async () => {
    const cluster = fakeCluster();
    const responses: Record<string, unknown> = { "/_delete_by_query": { deleted: 1 }, "/_refresh": {} };
    const fetch = (async (url: string | URL | Request, init?: RequestInit) => {
      const key = Object.keys(responses).find((suffix) => String(url).split("?")[0]!.endsWith(suffix));
      if (key === undefined) return cluster.fetch(url, init);
      cluster.calls.push({ method: init?.method ?? "GET", path: String(url).replace(/^https?:\/\/[^/]+/, ""), body: init?.body ? JSON.parse(String(init.body)) : undefined });
      return new Response(JSON.stringify(responses[key]), { status: 200 });
    }) as typeof globalThis.fetch;
    const store = new ElasticStore({ node: "http://es:9200", schema: "ecs", fetch, retentionSeconds: 60, sweepIntervalMs: 3_600_000, now: () => Date.parse("2026-12-02T00:00:00Z") });
    for (const h of HITS) await store.record(h);
    const [exported] = await store.exportSubject("198.51.100.1");
    // Decoded back from ECS (the fake cluster ignores the sort direction, so order is not asserted).
    expect(exported!.hits.map((h) => h.id).sort()).toEqual(["a", "b"]);
    expect(exported!.hits.find((h) => h.id === "a")).toEqual(HITS[0]);
    await store.sweep();
    await store.eraseSubject("198.51.100.1");
    store.close();
    const bodies = cluster.calls.filter((c) => c.path.includes("_delete_by_query") || (c.path.endsWith("/_search") && JSON.stringify(c.body).includes("track_total_hits"))).map((c) => JSON.stringify(c.body));
    expect(bodies).toHaveLength(3);
    for (const body of bodies) {
      expect(body).not.toMatch(/"timestamp"|"ip"/);
      expect(body).toMatch(/"@timestamp"|"source\.ip"/);
    }
  });
});
