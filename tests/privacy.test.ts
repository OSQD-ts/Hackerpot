import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import {
  CompositeStore,
  ElasticStore,
  FileStore,
  HoneypotEngine,
  ManagementServer,
  MemoryStore,
  Pseudonymizer,
  PseudonymizingStore,
  RecordCipher,
  RedisStore,
  SubjectRequests,
  canonicalAddress,
  isPseudonym,
  parseDuration,
  pseudonymizingSink,
  sensitiveFileDetector,
  type HoneypotHit,
  type PrivacyActionEvent,
} from "../src/index.js";
import { applyEnvOverrides } from "../src/config/env.js";
import { createStore } from "../src/config/build.js";
import { describeConfig } from "../src/config/load.js";
import { parseConfig } from "../src/config/schema.js";
import { privacyCommand, storeCommand } from "../src/data-cli.js";
import { facts, hit } from "./helpers.js";

/**
 * Data governance: pseudonymised addresses at rest, retention by age in every store,
 * per-address export and erasure, and encryption of the file store.
 */

const KEY = "a-pseudonym-key-from-a-random-source";
const FILE_KEY = Buffer.alloc(32, 7).toString("base64");
const OTHER_FILE_KEY = Buffer.alloc(32, 9).toString("hex");

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "hackerpot-privacy-"));
  dirs.push(dir);
  return dir;
}
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

const opened: Array<{ close(): unknown }> = [];
function fileStore(options: ConstructorParameters<typeof FileStore>[0]): FileStore {
  const store = new FileStore(options);
  opened.push(store);
  return store;
}
afterEach(async () => {
  for (const store of opened.splice(0)) await store.close();
});

/** Waits for a file store's writer to finish whatever it was doing, rotation included. */
async function settle(store: FileStore): Promise<void> {
  await (store as unknown as { writer: { flush(): Promise<void> } }).writer.flush();
}

describe("pseudonyms", () => {
  it("are stable for one key and unrelated across keys", () => {
    const a = new Pseudonymizer({ key: KEY });
    const b = new Pseudonymizer({ key: KEY });
    const other = new Pseudonymizer({ key: `${KEY}-rotated` });
    expect(a.pseudonym("203.0.113.7")).toBe(b.pseudonym("203.0.113.7"));
    expect(a.pseudonym("203.0.113.7")).not.toBe(other.pseudonym("203.0.113.7"));
    expect(a.pseudonym("203.0.113.7")).not.toBe(a.pseudonym("203.0.113.8"));
    expect(a.keyId).toBe(b.keyId);
    expect(a.keyId).not.toBe(other.keyId);
    expect(a.pseudonym("203.0.113.7")).toMatch(/^ph:[A-Z2-7]{16}$/);
  });

  it("give one token for every spelling of one address", () => {
    const p = new Pseudonymizer({ key: KEY });
    expect(p.pseudonym("::ffff:203.0.113.7")).toBe(p.pseudonym("203.0.113.7"));
    expect(p.pseudonym("2001:DB8:0:0:0:0:0:1")).toBe(p.pseudonym("2001:db8::1"));
    expect(canonicalAddress("2001:0db8:0000:0000:0001:0000:0000:0001")).toBe("2001:db8::1:0:0:1");
  });

  it("keep the network in clear only when asked", () => {
    const p = new Pseudonymizer({ key: KEY, keepPrefixV4: 24, keepPrefixV6: 48 });
    expect(p.pseudonym("203.0.113.7")).toMatch(/^ph:203\.0\.113\.0\/24~[A-Z2-7]{16}$/);
    expect(p.pseudonym("2001:db8:1:2::5")).toMatch(/^ph:2001:db8:1::\/48~[A-Z2-7]{16}$/);
    expect(isPseudonym(p.pseudonym("203.0.113.7"))).toBe(true);
  });

  it("refuse a short key", () => {
    expect(() => new Pseudonymizer({ key: "short" })).toThrow(/16 characters/);
  });

  it("replace the address in forwarding headers and detection text, and leave the original alone", () => {
    const p = new Pseudonymizer({ key: KEY });
    const original = hit({
      ip: "203.0.113.7",
      headers: { "x-forwarded-for": "203.0.113.7, 198.51.100.2", "user-agent": "curl/8 203.0.113.7" },
      detections: [{ detector: "repeat-actor", summary: "also seen from 198.51.100.9", score: 5, metadata: { ips: ["198.51.100.9"] } }],
    });
    const out = p.hit(original);
    expect(out.ip).toBe(p.pseudonym("203.0.113.7"));
    expect(out.headers["x-forwarded-for"]).toBe(`${p.pseudonym("203.0.113.7")}, ${p.pseudonym("198.51.100.2")}`);
    // Only forwarding headers are rewritten; a user agent is the attacker's own text.
    expect(out.headers["user-agent"]).toBe("curl/8 203.0.113.7");
    expect(out.detections[0]!.summary).toBe(`also seen from ${p.pseudonym("198.51.100.9")}`);
    expect(out.detections[0]!.metadata).toEqual({ ips: [p.pseudonym("198.51.100.9")] });
    expect(original.ip).toBe("203.0.113.7");
  });
});

describe("a pseudonymised store", () => {
  it("scores the real address while the file holds only the token", async () => {
    const path = join(tempDir(), "hits.jsonl");
    const pseudonymizer = new Pseudonymizer({ key: KEY });
    const store = new PseudonymizingStore(fileStore({ path }), pseudonymizer);
    const engine = new HoneypotEngine({ store, detectors: [sensitiveFileDetector()] });
    await engine.evaluate(facts({ path: "/backup.sql", ip: "203.0.113.7" }));
    const second = await engine.evaluate(facts({ path: "/dump.sql", ip: "203.0.113.7" }));

    expect(second.totalScore).toBeGreaterThan(second.score);
    expect(await engine.scoreFor("203.0.113.7")).toBe(second.totalScore);
    const disk = readFileSync(path, "utf8");
    expect(disk).not.toContain("203.0.113.7");
    expect(disk).toContain(pseudonymizer.pseudonym("203.0.113.7"));
    // A query by address is translated; a query by token passes through.
    expect(await store.query({ ip: "203.0.113.7" })).toHaveLength(2);
    expect(await store.query({ ip: pseudonymizer.pseudonym("203.0.113.7") })).toHaveLength(2);
    expect(store.reveal(pseudonymizer.pseudonym("203.0.113.7"))).toBe("203.0.113.7");
  });

  it("is what createStore builds for a persisting backend, and not for memory", () => {
    const dir = tempDir();
    const memory = createStore(parseConfig({ privacy: { pseudonymize: true, key: KEY } }, "<test>"));
    expect(memory.privacy).toBeUndefined();
    const file = createStore(parseConfig({ privacy: { pseudonymize: true, key: KEY }, store: { file: { path: join(dir, "h.jsonl") } } }, "<test>"));
    opened.push(file);
    expect(file.store).toBeInstanceOf(PseudonymizingStore);
    expect(file.describe).toMatch(/^pseudonymized\(key [A-Z2-7]{8}\) file\(.*plain\)$/);
  });

  it("sends tokens to a sink when sinks are in scope", async () => {
    const p = new Pseudonymizer({ key: KEY });
    const seen: string[] = [];
    const sink = pseudonymizingSink({ id: "x", notify: (event) => void seen.push(event.incident!.ip) }, p);
    await sink.notify({ type: "hit", at: "", incident: hit({ ip: "203.0.113.7" }) });
    expect(seen).toEqual([p.pseudonym("203.0.113.7")]);
  });
});

describe("privacy config", () => {
  it("requires a key when pseudonymize is on, from the file or the environment", () => {
    // The key may arrive from the environment, so a missing one is refused once that is applied.
    expect(() => applyEnvOverrides(parseConfig({ privacy: { pseudonymize: true } }, "<test>"), {})).toThrow(/PRIVACY_KEY/);
    expect(() => createStore(parseConfig({ privacy: { pseudonymize: true }, store: { file: { path: join(tempDir(), "x.jsonl") } } }, "<test>"))).toThrow(/no key is set/);
    expect(() => parseConfig({ privacy: { key: "short" } }, "<test>")).toThrow(/16 characters/);
    expect(() => parseConfig({ privacy: { scope: ["sinks"] } }, "<test>")).toThrow(/must include "stores"/);
    expect(() => parseConfig({ privacy: { scope: ["disk"] } }, "<test>")).toThrow(/"stores" or "sinks"/);
    const config = applyEnvOverrides(parseConfig({}, "<test>"), { PRIVACY_PSEUDONYMIZE: "true", PRIVACY_KEY: KEY });
    expect(config.privacy).toMatchObject({ pseudonymize: true, key: KEY });
    expect(() => applyEnvOverrides(parseConfig({}, "<test>"), { PRIVACY_PSEUDONYMIZE: "true" })).toThrow(/PRIVACY_KEY/);
  });

  it("reads retention as a duration and refuses one that is not", () => {
    expect(parseDuration("30d")).toBe(2_592_000);
    expect(parseDuration("15m")).toBe(900);
    expect(parseDuration(3600)).toBe(3600);
    expect(parseDuration("0")).toBe(0);
    expect(parseDuration("thirty days")).toBeUndefined();
    expect(parseConfig({ store: { redis: { url: "redis://r", retention: "7d" } } }, "<test>").store.redis.retentionSeconds).toBe(604_800);
    expect(() => parseConfig({ store: { memory: { retention: "a while" } } }, "<test>")).toThrow(/must be a duration/);
    expect(() => parseConfig({ store: { elastic: { node: "http://es:9200", ilm: true } } }, "<test>")).toThrow(/retention is 0/);
  });

  it("checks file keys when the file is read and keeps them out of a printed config", () => {
    expect(() => applyEnvOverrides(parseConfig({ store: { file: { path: "/tmp/x.jsonl", encrypt: true } } }, "<test>"), {})).toThrow(/no key is set/);
    expect(applyEnvOverrides(parseConfig({ store: { file: { path: "/tmp/x.jsonl", encrypt: true } } }, "<test>"), { HIT_LOG_KEY: FILE_KEY }).store.file.key).toBe(FILE_KEY);
    expect(() => parseConfig({ store: { file: { path: "/tmp/x.jsonl", encrypt: true, key: "too-short" } } }, "<test>")).toThrow(/32 bytes/);
    const config = parseConfig({ store: { file: { path: "/tmp/x.jsonl", encrypt: true, key: FILE_KEY } }, privacy: { key: KEY } }, "<test>");
    const printed = describeConfig(config);
    expect(printed).not.toContain(FILE_KEY);
    expect(printed).not.toContain(KEY);
    expect(() => applyEnvOverrides(parseConfig({}, "<test>"), { HIT_LOG_KEY: "nope" })).toThrow(/HIT_LOG_KEY/);
  });
});

describe("retention", () => {
  it("drops old hits and stale scores from the memory store", () => {
    let now = Date.parse("2026-01-31T00:00:00Z");
    const sweeps: unknown[] = [];
    const store = new MemoryStore({ retentionMs: 86_400_000, now: () => now, onSweep: (sweep) => sweeps.push(sweep) });
    opened.push(store);
    store.record(hit({ ip: "198.51.100.1", timestamp: "2026-01-29T00:00:00Z" }));
    store.record(hit({ ip: "198.51.100.2", timestamp: "2026-01-30T12:00:00Z" }));
    expect(store.list().map((h) => h.ip)).toEqual(["198.51.100.2"]);
    // Scores are aged from their last update, which was "now" when each hit was recorded.
    now += 2 * 86_400_000;
    expect(store.sweep()).toMatchObject({ store: "memory", removedHits: 2, removedScores: 2 });
    expect(store.scoreFor("198.51.100.2")).toBe(0);
    expect(sweeps).toHaveLength(1);
    expect(store.sweep()).toBeUndefined();
  });

  it("pops expired entries off the Redis hit log and caps score keys at the retention", async () => {
    const redis = fakeRedis();
    const now = Date.parse("2026-02-01T00:00:00Z");
    const store = new RedisStore({ client: redis.client as never, retentionSeconds: 86_400, now: () => now });
    opened.push(store);
    await store.record(hit({ ip: "198.51.100.1", timestamp: "2026-01-30T00:00:00Z" }));
    await store.record(hit({ ip: "198.51.100.2", timestamp: "2026-01-31T12:00:00Z" }));
    expect(redis.expires.get("hackerpot:score:198.51.100.1")).toBe(86_400);
    expect(await store.sweep()).toMatchObject({ store: "redis", removedHits: 1, cutoff: "2026-01-31T00:00:00.000Z" });
    expect((await store.list()).map((h) => h.ip)).toEqual(["198.51.100.2"]);
  });

  it("sweeps Elasticsearch with delete_by_query by default, or installs an ILM policy", async () => {
    const calls: Array<{ url: string; body: any }> = [];
    const fetch = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), body: init?.body ? JSON.parse(String(init.body)) : undefined });
      return new Response(JSON.stringify({ deleted: 3, acknowledged: true }), { status: 200 });
    }) as unknown as typeof globalThis.fetch;
    const now = Date.parse("2026-02-01T00:00:00Z");
    const sweeping = new ElasticStore({ node: "http://es:9200", fetch, retentionSeconds: 3600, now: () => now });
    opened.push(sweeping);
    expect(await sweeping.sweep()).toMatchObject({ store: "elastic", removedHits: 3 });
    expect(calls[0]!.url).toContain("/hackerpot-hits/_delete_by_query");
    expect(calls[0]!.body).toEqual({ query: { range: { timestamp: { lt: "2026-01-31T23:00:00.000Z" } } } });

    const ilm = new ElasticStore({ node: "http://es:9200", fetch, retentionSeconds: 3600, retentionMode: "ilm" });
    opened.push(ilm);
    await ilm.sweep();
    expect(calls[1]!.url).toBe("http://es:9200/_ilm/policy/hackerpot-hits-retention");
    expect(calls[1]!.body.policy.phases.delete.min_age).toBe("3600s");
    await ilm.sweep();
    expect(calls).toHaveLength(2);
  });
});

describe("subject export and erasure", () => {
  it("finds and removes an address across the live file, rolled archives and the checkpoint", async () => {
    const dir = tempDir();
    const path = join(dir, "hits.jsonl");
    const store = fileStore({ path, maxBytes: 300, maxArchives: 0 });
    for (let i = 0; i < 6; i += 1) {
      await store.record(hit({ ip: i % 2 === 0 ? "203.0.113.7" : "198.51.100.2", id: `h${i}` }));
      await settle(store);
    }
    expect(store.archives().length).toBeGreaterThan(1);
    expect(store.archives().every((file) => file.endsWith(".gz"))).toBe(true);
    // An old mtime, to prove the rewrite keeps it (archive pruning goes by mtime).
    const oldest = store.archives().at(-1)!;
    const longAgo = new Date("2025-06-01T00:00:00Z");
    utimesSync(oldest, longAgo, longAgo);

    const [exported] = await store.exportSubject("203.0.113.7");
    expect(exported!.hits.map((h) => h.id)).toEqual(["h0", "h2", "h4"]);

    const [erased] = await store.eraseSubject("203.0.113.7");
    expect(erased!.removed).toBe(3);
    expect(erased!.errors).toBeUndefined();
    expect(store.scoreFor("203.0.113.7")).toBe(0);
    expect(store.scoreFor("198.51.100.2")).toBeGreaterThan(0);
    for (const file of [path, ...store.archives()]) {
      const text = file.endsWith(".gz") ? gunzipSync(readFileSync(file)).toString("utf8") : readFileSync(file, "utf8");
      expect(text).not.toContain("203.0.113.7");
    }
    expect(statSync(oldest).mtime.getTime()).toBe(longAgo.getTime());
    const checkpoint = `${path}.scores.json`;
    if (existsSync(checkpoint)) expect(Object.keys(JSON.parse(readFileSync(checkpoint, "utf8")))).not.toContain("203.0.113.7");

    // The writer carries on after the pause.
    await store.record(hit({ ip: "198.51.100.3", id: "after" }));
    expect((await store.exportSubject("198.51.100.3"))[0]!.hits).toHaveLength(1);
  });

  it("fans out through a composite and reports per store", async () => {
    const memory = new MemoryStore();
    const file = fileStore({ path: join(tempDir(), "hits.jsonl") });
    const store = new CompositeStore(memory, file);
    await store.record(hit({ ip: "203.0.113.7" }));
    await store.record(hit({ ip: "198.51.100.2" }));
    const exported = await store.exportSubject("203.0.113.7");
    expect(exported.map((part) => [part.store, part.hits.length])).toEqual([["memory", 1], ["file", 1]]);
    const erased = await store.eraseSubject("203.0.113.7");
    expect(erased.map((part) => [part.store, part.removed, part.scores])).toEqual([["memory", 1, 1], ["file", 1, 1]]);
    expect(memory.list().map((h) => h.ip)).toEqual(["198.51.100.2"]);
  });

  it("erases from Redis and Elasticsearch", async () => {
    const redis = fakeRedis();
    const store = new RedisStore({ client: redis.client as never });
    await store.record(hit({ ip: "203.0.113.7" }));
    await store.record(hit({ ip: "198.51.100.2" }));
    expect((await store.exportSubject("203.0.113.7"))[0]!.hits).toHaveLength(1);
    expect(await store.eraseSubject("203.0.113.7")).toEqual([{ store: "redis", removed: 1, scores: 1 }]);
    expect((await store.list()).map((h) => h.ip)).toEqual(["198.51.100.2"]);

    const calls: Array<{ url: string; body: any }> = [];
    const fetch = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), body: init?.body ? JSON.parse(String(init.body)) : undefined });
      return new Response(JSON.stringify({ deleted: 4 }), { status: 200 });
    }) as unknown as typeof globalThis.fetch;
    const elastic = new ElasticStore({ node: "http://es:9200", fetch });
    expect(await elastic.eraseSubject("203.0.113.7")).toEqual([{ store: "elastic", removed: 4, scores: 0 }]);
    expect(calls.map((call) => call.url.replace("http://es:9200", ""))).toEqual(["/hackerpot-hits/_refresh", "/hackerpot-hits/_delete_by_query?conflicts=proceed&refresh=true"]);
    expect(calls[1]!.body).toEqual({ query: { term: { ip: "203.0.113.7" } } });
  });

  it("clears in-memory state too, and announces the erasure by token only", async () => {
    const pseudonymizer = new Pseudonymizer({ key: KEY });
    const store = new PseudonymizingStore(fileStore({ path: join(tempDir(), "hits.jsonl") }), pseudonymizer);
    const engine = new HoneypotEngine({ store, detectors: [sensitiveFileDetector()] });
    await engine.evaluate(facts({ path: "/backup.sql", ip: "203.0.113.7", headers: { "user-agent": "sqlmap" } }));
    expect(engine.registry.size).toBe(1);
    const events: PrivacyActionEvent[] = [];
    const requests = new SubjectRequests({ store, pseudonymizer, forget: [(ip) => engine.forgetAddress(ip)], onPrivacyAction: (event) => events.push(event) });

    const report = await requests.erase("::ffff:203.0.113.7", { by: "test" });
    expect(report.errors).toEqual([]);
    expect(report.stores).toEqual([expect.objectContaining({ store: "file", removed: 1, scores: 1 })]);
    expect(report.memory).toMatchObject({ activity: 1, fingerprints: 1 });
    expect(engine.registry.size).toBe(0);
    expect(await engine.scoreFor("203.0.113.7")).toBe(0);
    expect(events).toEqual([expect.objectContaining({ action: "erase", subject: pseudonymizer.pseudonym("203.0.113.7"), pseudonymized: true, by: "test", records: 1 })]);
    expect(JSON.stringify(events)).not.toContain("203.0.113.7");
    await expect(requests.export("not-an-address")).rejects.toThrow(/not an IP address/);
  });

  it("is served by the management API, and the IOC feed reveals addresses it knows", async () => {
    const pseudonymizer = new Pseudonymizer({ key: KEY });
    const store = new PseudonymizingStore(new MemoryStore(), pseudonymizer);
    await store.record(hit({ ip: "203.0.113.7" }));
    // A token this process never wrote, as another replica's record would be.
    await store.inner.record(hit({ ip: pseudonymizer.pseudonym("198.51.100.9") }));
    const server = new ManagementServer({
      store,
      host: "127.0.0.1",
      port: 0,
      apiKeys: ["secret-key"],
      privacy: new SubjectRequests({ store, pseudonymizer }),
      revealAddress: (value) => store.reveal(value),
    });
    opened.push(server);
    await server.listen();
    const port = (server.address() as { port: number }).port;
    const call = async (method: string, path: string, key = "secret-key"): Promise<{ status: number; body: any }> => {
      const res = await fetch(`http://127.0.0.1:${port}${path}`, { method, headers: { authorization: `Bearer ${key}` } });
      return { status: res.status, body: res.headers.get("content-type")?.includes("json") ? await res.json() : await res.text() };
    };

    expect((await call("GET", "/privacy/subjects/203.0.113.7", "wrong")).status).toBe(401);
    expect((await call("GET", "/privacy/subjects/nope")).status).toBe(400);
    const exported = await call("GET", "/privacy/subjects/203.0.113.7");
    expect(exported.status).toBe(200);
    expect(exported.body.subject).toBe(pseudonymizer.pseudonym("203.0.113.7"));
    expect(exported.body.stores[0].hits).toHaveLength(1);
    expect(await call("GET", "/ioc.txt")).toEqual({ status: 200, body: "203.0.113.7\n" });

    const erased = await call("DELETE", "/privacy/subjects/203.0.113.7?by=dpo");
    expect(erased.status).toBe(200);
    expect(erased.body.stores[0]).toMatchObject({ removed: 1 });
    expect((await call("GET", "/ioc.txt")).body).toBe("");
  });

  it("answers 404 on the privacy routes when nothing handles them", async () => {
    const server = new ManagementServer({ store: new MemoryStore(), host: "127.0.0.1", port: 0, apiKeys: ["k"] });
    opened.push(server);
    await server.listen();
    const port = (server.address() as { port: number }).port;
    const res = await fetch(`http://127.0.0.1:${port}/privacy/subjects/203.0.113.7`, { method: "DELETE", headers: { authorization: "Bearer k" } });
    expect(res.status).toBe(404);
  });
});

describe("file store encryption", () => {
  it("seals every line and reads it back", async () => {
    const path = join(tempDir(), "hits.jsonl");
    const store = fileStore({ path, encryption: { key: FILE_KEY } });
    expect(store.encrypted).toBe(true);
    await store.record(hit({ ip: "203.0.113.7", path: "/.env" }));
    const disk = readFileSync(path, "utf8");
    expect(disk).toMatch(/^hpe1:[A-Z2-7]{8}:/);
    expect(disk).not.toContain("203.0.113.7");
    expect(store.list().map((h) => h.ip)).toEqual(["203.0.113.7"]);
    expect(store.query({ ip: "203.0.113.7" })).toHaveLength(1);
    const reopened = fileStore({ path, encryption: { key: FILE_KEY } });
    expect(reopened.scoreFor("203.0.113.7")).toBe(10);
  });

  it("reads plain and encrypted lines from one file, and skips what no key opens", async () => {
    const path = join(tempDir(), "hits.jsonl");
    const current = new RecordCipher({ key: FILE_KEY });
    const retired = new RecordCipher({ key: OTHER_FILE_KEY });
    const stranger = new RecordCipher({ key: Buffer.alloc(32, 1) });
    writeFileSync(
      path,
      [
        JSON.stringify(hit({ id: "plain" })),
        current.seal(JSON.stringify(hit({ id: "current" }))),
        retired.seal(JSON.stringify(hit({ id: "retired" }))),
        stranger.seal(JSON.stringify(hit({ id: "stranger" }))),
        `${current.seal(JSON.stringify(hit({ id: "tampered" }))).slice(0, -6)}AAAAAA`,
      ].join("\n") + "\n",
    );
    const store = fileStore({ path, encryption: { key: FILE_KEY, oldKeys: [OTHER_FILE_KEY] } });
    expect(store.list().map((h) => h.id)).toEqual(["plain", "current", "retired"]);
    expect(store.undecryptable).toBeGreaterThan(0);
    // Without any key, only the plain line reads.
    expect(fileStore({ path, loadOnStart: false }).list().map((h) => h.id)).toEqual(["plain"]);
  });

  it("rekeys a file and its archives, and decrypts a compressed archive on the command line", async () => {
    const dir = tempDir();
    const path = join(dir, "hits.jsonl");
    const retired = new RecordCipher({ key: OTHER_FILE_KEY });
    writeFileSync(path, `${JSON.stringify(hit({ id: "plain" }))}\n${retired.seal(JSON.stringify(hit({ id: "old" })))}\n`);
    const archive = join(dir, "hits-2026-01-01T00-00-00-000Z.jsonl.gz");
    writeFileSync(archive, gzipSync(`${retired.seal(JSON.stringify(hit({ id: "archived" })))}\n`));
    const config = parseConfig({ store: { file: { path, encrypt: true, key: FILE_KEY, old_keys: [OTHER_FILE_KEY] } } }, "<test>");
    const io = { out: vi.fn(), err: vi.fn() };

    expect(await storeCommand(config, ["rekey"], io)).toBe(0);
    const current = new RecordCipher({ key: FILE_KEY });
    const lines = readFileSync(path, "utf8").trim().split("\n");
    expect(lines.every((line) => RecordCipher.keyIdOf(line) === current.keyId)).toBe(true);
    expect(RecordCipher.keyIdOf(gunzipSync(readFileSync(archive)).toString("utf8").trim())).toBe(current.keyId);

    // The retired key is no longer needed once everything is re-sealed.
    const withoutOld = parseConfig({ store: { file: { path, encrypt: true, key: FILE_KEY } } }, "<test>");
    const out: string[] = [];
    expect(await storeCommand(withoutOld, ["decrypt", archive], { out: (text) => void out.push(text), err: () => undefined })).toBe(0);
    expect(JSON.parse(out.join("")).id).toBe("archived");

    const wrong = parseConfig({ store: { file: { path, encrypt: true, key: OTHER_FILE_KEY } } }, "<test>");
    expect(await storeCommand(wrong, ["decrypt", path], { out: () => undefined, err: () => undefined })).toBe(1);
  });
});

describe("the privacy command", () => {
  it("prints the token for an address and refuses anything else", async () => {
    const config = parseConfig({ privacy: { key: KEY } }, "<test>");
    const out: string[] = [];
    expect(await privacyCommand(config, ["pseudonym", "203.0.113.7"], { out: (text) => void out.push(text), err: () => undefined })).toBe(0);
    expect(out.join("")).toBe(`${new Pseudonymizer({ key: KEY }).pseudonym("203.0.113.7")}\n`);
    await expect(privacyCommand(config, ["pseudonym", "example.com"], { out: () => undefined, err: () => undefined })).rejects.toThrow(/not an IP address/);
  });

  it("exports and, only with --yes, erases from the configured file store", async () => {
    const path = join(tempDir(), "hits.jsonl");
    const seed = new FileStore({ path });
    await seed.record(hit({ ip: "203.0.113.7" }));
    await seed.record(hit({ ip: "198.51.100.2" }));
    await seed.close();
    const config = parseConfig({ store: { file: { path } } }, "<test>");
    const out: string[] = [];
    const io = { out: (text: string) => void out.push(text), err: () => undefined };

    expect(await privacyCommand(config, ["export", "203.0.113.7"], io)).toBe(0);
    expect(JSON.parse(out.join("")).stores[0].hits).toHaveLength(1);
    out.length = 0;
    expect(await privacyCommand(config, ["erase", "203.0.113.7"], io)).toBe(1);
    expect(readFileSync(path, "utf8")).toContain("203.0.113.7");
    expect(await privacyCommand(config, ["erase", "203.0.113.7", "--yes"], io)).toBe(0);
    expect(readFileSync(path, "utf8")).not.toContain("203.0.113.7");
  });
});

/** An ioredis stand-in: one list, string keys with expiries, and the retention script run in JS. */
function fakeRedis() {
  let list: string[] = [];
  const strings = new Map<string, string>();
  const expires = new Map<string, number>();
  return {
    expires,
    client: {
      multi() {
        const ops: Array<() => void> = [];
        const chain = {
          incrby: (k: string, n: number) => (ops.push(() => strings.set(k, String(Number(strings.get(k) ?? 0) + n))), chain),
          expire: (k: string, s: number) => (ops.push(() => expires.set(k, s)), chain),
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
      async get(k: string) {
        return strings.get(k) ?? null;
      },
      async del(k: string) {
        return strings.delete(k) ? 1 : 0;
      },
      async lrem(_key: string, _count: number, value: string) {
        const before = list.length;
        list = list.filter((entry) => entry !== value);
        return before - list.length;
      },
      async eval(_script: string, _keys: number, _key: string, cutoff: string, limit: number) {
        let removed = 0;
        while (removed < limit && list.length > 0) {
          let ts: unknown;
          try {
            ts = (JSON.parse(list[0]!) as HoneypotHit).timestamp;
          } catch {
            ts = undefined;
          }
          if (typeof ts === "string" && ts >= cutoff) break;
          list.shift();
          removed += 1;
        }
        return removed;
      },
    },
  };
}
