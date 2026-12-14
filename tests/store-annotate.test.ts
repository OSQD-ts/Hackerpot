import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { ElasticStore, FileStore, MemoryStore, RedisStore } from "../src/stores/index.js";
import { Pseudonymizer, PseudonymizingStore } from "../src/privacy/index.js";
import { withSuppressions } from "../src/triage/suppressions.js";
import { ecsStoreDocument } from "../src/notify/siem.js";
import type { HitAnnotation, HoneypotHit } from "../src/types.js";
import type { ReputationVerdict } from "../src/reputation/index.js";
import { hit } from "./helpers.js";

/**
 * A reputation verdict arrives after its hit was written. Every built-in store must keep it on
 * the hit it belongs to, and every wrapper on the recording path must pass it through.
 */

const VERDICT: ReputationVerdict = { verdict: "malicious", checkedAt: "2026-12-13T10:00:00.000Z", sources: [{ provider: "abuseipdb", verdict: "malicious", score: 90 }] };
const PATCH: HitAnnotation = { reputation: VERDICT };
const KEY = "a".repeat(64);

/** An ioredis stand-in: the hit list, LRANGE with negative indices, and the annotate script run in JS. */
function fakeRedis() {
  const list: string[] = [];
  const scripts: string[] = [];
  return {
    list,
    scripts,
    client: {
      multi() {
        const ops: Array<() => void> = [];
        const chain = {
          incrby: () => chain,
          expire: () => chain,
          rpush: (_k: string, v: string) => (ops.push(() => void list.push(v)), chain),
          ltrim: () => chain,
          exec: async () => (ops.forEach((op) => op()), []),
        };
        return chain;
      },
      async lrange(_key: string, start: number, stop: number) {
        const from = start < 0 ? Math.max(0, list.length + start) : start;
        const to = stop < 0 ? list.length + stop : stop;
        return list.slice(from, to + 1);
      },
      async eval(script: string, _n: number, _key: string, from: string, to: string) {
        scripts.push(script);
        const at = list.lastIndexOf(from);
        if (at === -1) return 0;
        list[at] = to;
        return 1;
      },
    },
  };
}

describe("RedisStore.annotate", () => {
  it("rewrites the stored entry by id, leaving every other entry as it was", async () => {
    const redis = fakeRedis();
    const store = new RedisStore({ client: redis.client as never });
    const target = hit({ id: "target-1" });
    await store.record(hit({ id: "before" }));
    await store.record(target);
    await store.record(hit({ id: "after" }));
    const untouched = [redis.list[0], redis.list[2]];
    await store.annotate("target-1", PATCH);
    const listed = await store.list();
    expect(listed.find((h) => h.id === "target-1")?.reputation).toEqual(VERDICT);
    expect(listed.filter((h) => h.id !== "target-1").every((h) => h.reputation === undefined)).toBe(true);
    expect([redis.list[0], redis.list[2]]).toEqual(untouched);
    expect(redis.scripts[0]).toContain("RANK");
  });

  it("does nothing for an id it does not hold, or one outside the searched window", async () => {
    const redis = fakeRedis();
    const store = new RedisStore({ client: redis.client as never });
    await store.record(hit({ id: "old" }));
    for (let i = 0; i < 1000; i += 1) redis.list.push(JSON.stringify(hit({ id: `filler-${i}` })));
    await store.annotate("missing", PATCH);
    await store.annotate("old", PATCH);
    expect(redis.scripts).toEqual([]);
    expect((await store.list()).some((h) => h.reputation !== undefined)).toBe(false);
  });

  it("skips a damaged entry that happens to contain the id", async () => {
    const redis = fakeRedis();
    const store = new RedisStore({ client: redis.client as never });
    redis.list.push('{"id":"x-1", broken');
    await store.record(hit({ id: "x-1" }));
    await store.annotate("x-1", PATCH);
    expect(redis.list[0]).toBe('{"id":"x-1", broken');
    expect((await store.list())[0]?.reputation).toEqual(VERDICT);
  });
});

/** An Elasticsearch stand-in holding documents under generated ids, with `_update_by_query` run in JS. */
function fakeElastic(options: { searchableAfterRefresh?: boolean; refuse?: number } = {}) {
  const docs: Array<{ source: Record<string, any>; searchable: boolean }> = [];
  const calls: Array<{ method: string; url: string; body: any }> = [];
  const fetch = vi.fn(async (url: string | URL, init?: RequestInit) => {
    const u = String(url);
    const method = init?.method ?? "GET";
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, url: u, body });
    if (method === "PUT") return new Response("{}", { status: 200 });
    if (method === "POST" && /\/_doc/.test(u)) {
      docs.push({ source: body, searchable: options.searchableAfterRefresh !== true });
      return new Response("{}", { status: 201 });
    }
    if (method === "POST" && /_refresh$/.test(u)) {
      for (const doc of docs) doc.searchable = true;
      return new Response("{}", { status: 200 });
    }
    if (method === "POST" && /_update_by_query/.test(u)) {
      if (options.refuse !== undefined) return new Response('{"error":"forbidden"}', { status: options.refuse });
      const ecs = body.script.source.includes("hackerpot.reputation");
      const id = body.script.params.id;
      let updated = 0;
      for (const doc of docs) {
        if (!doc.searchable) continue;
        const stored = ecs ? doc.source["hackerpot"]?.id : doc.source["id"];
        if (stored !== id) continue;
        if (ecs) doc.source["hackerpot"].reputation = body.script.params.r;
        else doc.source["reputation"] = body.script.params.r;
        updated += 1;
      }
      return new Response(JSON.stringify({ updated, noops: 0 }), { status: 200 });
    }
    if (method === "POST" && /_search$/.test(u)) {
      return new Response(JSON.stringify({ hits: { hits: docs.map((d) => ({ _source: d.source })).reverse() } }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  });
  return { fetch: fetch as unknown as typeof globalThis.fetch, docs, calls };
}

describe("ElasticStore.annotate", () => {
  it("updates the native document by the hit's id, checking the id in the script", async () => {
    const es = fakeElastic();
    const store = new ElasticStore({ node: "http://es:9200", fetch: es.fetch });
    await store.record(hit({ id: "n-1" }));
    await store.record(hit({ id: "n-2" }));
    await store.annotate("n-1", PATCH);
    const update = es.calls.find((call) => call.url.includes("_update_by_query"))!;
    expect(update.url).toContain("conflicts=proceed");
    expect(update.url).toMatch(/max_docs=\d+/);
    expect(update.body.script.source).toContain("params.id");
    expect(JSON.stringify(update.body.query)).toContain("id.keyword");
    const listed = await store.list();
    expect(listed.find((h) => h.id === "n-1")?.reputation).toEqual(VERDICT);
    expect(listed.find((h) => h.id === "n-2")?.reputation).toBeUndefined();
  });

  it("updates hackerpot.reputation in an ECS document, which reads back as the hit's verdict", async () => {
    const es = fakeElastic();
    const store = new ElasticStore({ node: "http://es:9200", fetch: es.fetch, schema: "ecs" });
    await store.record(hit({ id: "e-1" }));
    await store.annotate("e-1", PATCH);
    const update = es.calls.find((call) => call.url.includes("_update_by_query"))!;
    expect(update.body.query).toEqual({ term: { "hackerpot.id": "e-1" } });
    expect(es.docs[0]!.source["hackerpot"].reputation).toEqual(VERDICT);
    expect(es.docs[0]!.source["reputation"]).toBeUndefined();
    expect((await store.list())[0]?.reputation).toEqual(VERDICT);
    // The same place the store writes a verdict known at record time.
    expect((ecsStoreDocument(hit({ reputation: VERDICT })) as { hackerpot: { reputation: unknown } }).hackerpot.reputation).toEqual(VERDICT);
  });

  it("refreshes once and retries when the document is not searchable yet", async () => {
    const es = fakeElastic({ searchableAfterRefresh: true });
    const store = new ElasticStore({ node: "http://es:9200", fetch: es.fetch });
    await store.record(hit({ id: "late-1" }));
    await store.annotate("late-1", PATCH);
    expect(es.calls.filter((call) => call.url.includes("_update_by_query"))).toHaveLength(2);
    expect(es.calls.filter((call) => call.url.endsWith("/_refresh"))).toHaveLength(1);
    expect(es.docs[0]!.source["reputation"]).toEqual(VERDICT);
    // A hit that does not exist costs the same two tries and stops.
    es.calls.length = 0;
    await store.annotate("nobody", PATCH);
    expect(es.calls.filter((call) => call.url.includes("_update_by_query"))).toHaveLength(2);
  });

  it("reports a refused update once, then stops asking", async () => {
    const es = fakeElastic({ refuse: 403 });
    const store = new ElasticStore({ node: "http://es:9200", fetch: es.fetch });
    await store.record(hit({ id: "r-1" }));
    await expect(store.annotate("r-1", PATCH)).rejects.toThrow(/refused an update/);
    await store.annotate("r-1", PATCH);
    expect(es.calls.filter((call) => call.url.includes("_update_by_query"))).toHaveLength(1);
  });
});

describe("FileStore.annotate", () => {
  const path = (): string => join(mkdtempSync(join(tmpdir(), "hp-annotate-")), "hits.jsonl");

  it("does nothing with annotations off, the default: the file holds only incidents", async () => {
    const file = path();
    const store = new FileStore({ path: file, loadOnStart: false });
    await store.record(hit({ id: "f-1" }));
    await store.annotate("f-1", PATCH);
    await store.close();
    expect(readFileSync(file, "utf8").trim().split("\n")).toHaveLength(1);
    expect(store.list()[0]?.reputation).toBeUndefined();
  });

  for (const encrypted of [false, true]) {
    it(`appends an annotation line that list, query and export merge${encrypted ? ", sealed with the cipher" : ""}`, async () => {
      const file = path();
      const store = new FileStore({ path: file, loadOnStart: false, annotations: true, ...(encrypted ? { encryption: { key: KEY } } : {}) });
      await store.record(hit({ id: "f-1", ip: "203.0.113.9" }));
      await store.record(hit({ id: "f-2", ip: "203.0.113.10" }));
      await store.annotate("f-1", PATCH);
      await store.annotate("not-held", PATCH);
      const lines = readFileSync(file, "utf8").trim().split("\n");
      expect(lines).toHaveLength(4);
      if (encrypted) expect(lines.every((line) => !line.includes("annotates"))).toBe(true);
      const listed = store.list();
      // The annotation lines are never shown as incidents.
      expect(listed.map((h) => h.id)).toEqual(["f-1", "f-2"]);
      expect(listed[0]?.reputation).toEqual(VERDICT);
      expect(listed[1]?.reputation).toBeUndefined();
      expect(store.query({ ip: "203.0.113.9" })[0]?.reputation).toEqual(VERDICT);
      expect(store.query({ limit: 1 }).map((h) => h.id)).toEqual(["f-2"]);
      const exported = await store.exportSubject("203.0.113.9");
      expect(exported[0]!.hits.map((h) => h.reputation?.verdict)).toEqual(["malicious"]);
      await store.close();
    });
  }

  it("keeps the score ledger right: an annotation line adds nothing, live or on replay", async () => {
    const file = path();
    const store = new FileStore({ path: file, loadOnStart: false, annotations: true });
    await store.record(hit({ id: "s-1", ip: "203.0.113.20", score: 7 }));
    await store.annotate("s-1", PATCH);
    await store.record(hit({ id: "s-2", ip: "203.0.113.20", score: 5 }));
    expect(store.scoreFor("203.0.113.20")).toBe(12);
    await store.close();
    const reopened = new FileStore({ path: file, annotations: true });
    expect(reopened.scoreFor("203.0.113.20")).toBe(12);
    expect(reopened.scoreFor("")).toBe(0);
    await reopened.close();
  });

  it("removes an erased hit's annotation with it", async () => {
    const file = path();
    const store = new FileStore({ path: file, loadOnStart: false, annotations: true });
    await store.record(hit({ id: "x-1", ip: "203.0.113.30" }));
    await store.record(hit({ id: "x-2", ip: "203.0.113.31" }));
    await store.annotate("x-1", PATCH);
    await store.annotate("x-2", PATCH);
    const [report] = await store.eraseSubject("203.0.113.30");
    expect(report!.removed).toBe(2);
    const text = readFileSync(file, "utf8");
    expect(text).not.toContain("x-1");
    expect(text).toContain('"annotates":"x-2"');
    expect(store.list().map((h) => [h.id, h.reputation?.verdict])).toEqual([["x-2", "malicious"]]);
    await store.close();
  });
});

describe("wrappers on the recording path pass an annotation through", () => {
  it("PseudonymizingStore forwards it to the wrapped store", async () => {
    const inner = new MemoryStore();
    const store = new PseudonymizingStore(inner, new Pseudonymizer({ key: KEY }));
    await store.record(hit({ id: "p-1" }));
    await store.annotate("p-1", PATCH);
    const [stored] = await inner.list();
    expect(stored?.reputation).toEqual(VERDICT);
    expect(stored?.ip.startsWith("ph:")).toBe(true);
    // A wrapped store that cannot annotate is skipped, not an error.
    const plain = new PseudonymizingStore({ record: () => undefined, list: () => [], scoreFor: () => 0 }, new Pseudonymizer({ key: KEY }));
    expect(() => plain.annotate("p-1", PATCH)).not.toThrow();
  });

  it("the suppression wrapper forwards it, so triage being on does not lose verdicts", async () => {
    const inner = new MemoryStore();
    const store = withSuppressions(inner, { mark: () => undefined });
    await store.record(hit({ id: "w-1" }));
    await store.annotate?.("w-1", PATCH);
    expect(((await inner.list()) as HoneypotHit[])[0]?.reputation).toEqual(VERDICT);
  });
});
