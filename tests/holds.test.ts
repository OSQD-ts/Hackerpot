import { existsSync, mkdtempSync, readFileSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { afterEach, describe, expect, it, vi } from "vitest";
import { holdsCommand } from "../src/archive-cli.js";
import { parseConfig } from "../src/config/schema.js";
import { privacyCommand } from "../src/data-cli.js";
import { HoldService, matchesHold, type HoneypotHit } from "../src/index.js";
import type { OperatorLog } from "../src/oplog.js";
import { SubjectHoldError, SubjectRequests } from "../src/privacy/subjects.js";
import { Pseudonymizer } from "../src/privacy/index.js";
import { ElasticStore, holdFilter } from "../src/stores/elastic.js";
import { FileStore } from "../src/stores/file.js";
import { MemoryStore } from "../src/stores/memory.js";
import { RedisStore } from "../src/stores/redis.js";
import { hit } from "./helpers.js";
import { ADMIN_KEY, startFixture } from "./management-fixture.js";

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "hp-holds-"));
  dirs.push(dir);
  return dir;
}

function memoryLog() {
  const entries: Array<{ actor: string; action: string; target?: string; detail?: Record<string, unknown> }> = [];
  return { log: { record: (entry: (typeof entries)[number]) => void entries.push(entry) } as unknown as OperatorLog, entries };
}

describe("HoldService", () => {
  it("sets, matches, lifts and keeps holds across a restart, logging each change", async () => {
    const path = join(tempDir(), "holds.json");
    const { log, entries } = memoryLog();
    const holds = new HoldService({ path, operatorLog: log });
    expect(holds.hasActive()).toBe(false);
    const hold = await holds.set({ reason: "matter 2026-114", by: "counsel", ips: ["198.51.100.4"], from: "2026-12-01T00:00:00Z" });
    expect(hold.state).toBe("active");
    expect(holds.isHeld(hit({ ip: "198.51.100.4", timestamp: "2026-12-02T00:00:00Z" }))).toBe(true);
    expect(holds.isHeld(hit({ ip: "198.51.100.4", timestamp: "2026-11-30T00:00:00Z" }))).toBe(false);
    expect(holds.isHeld(hit({ ip: "198.51.100.5", timestamp: "2026-12-02T00:00:00Z" }))).toBe(false);
    expect(holds.holdsNaming("198.51.100.4")).toEqual([hold.id]);
    expect(entries[0]).toMatchObject({ action: "hold.set", target: hold.id, actor: "counsel", detail: { ips: 1 } });
    // The operator log carries counts, not the addresses.
    expect(JSON.stringify(entries[0])).not.toContain("198.51.100.4");

    const reopened = new HoldService({ path });
    expect(reopened.get(hold.id)?.state).toBe("active");
    reopened.lift(hold.id, "counsel", "matter closed");
    expect(() => reopened.lift(hold.id, "counsel")).toThrow(/was lifted/);
    expect(() => reopened.lift("h_missing", "counsel")).toThrow(/no hold/);
    expect(reopened.isHeld(hit({ ip: "198.51.100.4", timestamp: "2026-12-02T00:00:00Z" }))).toBe(false);

    // The first service sees the lift made by the other writer and logs it.
    utimesSync(path, new Date(), new Date(Date.now() + 5000));
    holds.refresh();
    expect(holds.hasActive()).toBe(false);
    expect(entries.find((e) => e.action === "hold.lift")).toMatchObject({ target: hold.id, detail: { source: "file" } });
    expect(holds.metricsText()).toMatch(/hackerpot_holds\{state="lifted"\} 1/);
  });

  it("expires a hold at its expiry", async () => {
    let now = Date.parse("2026-12-01T00:00:00Z");
    const holds = new HoldService({ path: "", now: () => now });
    await holds.set({ reason: "preservation letter", by: "legal", ips: ["198.51.100.6"], expiresAt: "2026-12-10T00:00:00Z" });
    expect(holds.isHeld(hit({ ip: "198.51.100.6" }))).toBe(true);
    now = Date.parse("2026-12-11T00:00:00Z");
    expect(holds.isHeld(hit({ ip: "198.51.100.6" }))).toBe(false);
    expect(holds.list("expired")).toHaveLength(1);
  });

  it("refuses a hold without a reason, without a selector, or with a bad address or date", async () => {
    const holds = new HoldService({ path: "" });
    await expect(holds.set({ reason: "", by: "x", ips: ["198.51.100.1"] })).rejects.toThrow(/needs a reason/);
    await expect(holds.set({ reason: "r", by: "x" })).rejects.toThrow(/must name what it holds/);
    await expect(holds.set({ reason: "r", by: "x", ips: ["not-an-ip"] })).rejects.toThrow(/not an IP address/);
    await expect(holds.set({ reason: "r", by: "x", from: "yesterday-ish" })).rejects.toThrow(/not a date/);
    await expect(holds.set({ reason: "r", by: "x", from: "2026-12-02", to: "2026-12-01" })).rejects.toThrow(/from is after to/);
    await expect(holds.set({ reason: "r", by: "x", caseId: "c1" })).rejects.toThrow(/case management/);
  });

  it("matches by query, by incident and by case members, and finds pseudonymized hits by address", async () => {
    const pseudonymizer = new Pseudonymizer({ key: "hold-test-pseudonym-key-0123456789" });
    const holds = new HoldService({ path: "", pseudonymizer, caseMembers: async (id) => (id === "c1" ? { incidents: ["i-9"], ips: ["192.0.2.50"], actors: ["fp-actor"] } : undefined) });
    await holds.set({ reason: "r", by: "x", query: { detector: "scanner-signature", sensor: "edge-1" } });
    await holds.set({ reason: "r", by: "x", incidents: ["i-1"] });
    await holds.set({ reason: "r", by: "x", caseId: "c1" });
    await holds.set({ reason: "r", by: "x", ips: ["203.0.113.80"] });
    await expect(holds.set({ reason: "r", by: "x", caseId: "c2" })).rejects.toThrow(/no case/);
    const scanner = hit({ ip: "192.0.2.1", detections: [{ detector: "scanner-signature", summary: "s", score: 10 }], sensor: { id: "edge-1" } });
    expect(holds.isHeld(scanner)).toBe(true);
    expect(holds.isHeld({ ...scanner, sensor: { id: "edge-2" } })).toBe(false);
    expect(holds.isHeld(hit({ id: "i-1", ip: "192.0.2.2" }))).toBe(true);
    expect(holds.isHeld(hit({ id: "i-9", ip: "192.0.2.3" }))).toBe(true);
    expect(holds.isHeld(hit({ ip: "192.0.2.50" }))).toBe(true);
    expect(holds.isHeld(hit({ ip: "192.0.2.51", fingerprint: "fp-actor" }))).toBe(true);
    expect(holds.isHeld(hit({ ip: pseudonymizer.pseudonym("203.0.113.80") }))).toBe(true);
    expect(matchesHold(holds.active()[0]!, hit())).toBe(false);
  });

  it("refuses to start on a holds file it cannot read rather than treating it as empty", () => {
    const path = join(tempDir(), "holds.json");
    writeFileSync(path, "{ not json");
    expect(() => new HoldService({ path })).toThrow();
  });
});

describe("holds vs retention", () => {
  it("keeps held hits in the memory store past their age", async () => {
    const now = Date.parse("2026-12-10T00:00:00Z");
    const holds = new HoldService({ path: "", now: () => now });
    await holds.set({ reason: "r", by: "x", ips: ["198.51.100.1"] });
    const store = new MemoryStore({ retentionMs: 86_400_000, now: () => now, holds });
    await store.record(hit({ ip: "198.51.100.1", timestamp: "2026-12-01T00:00:00.000Z" }));
    await store.record(hit({ ip: "198.51.100.2", timestamp: "2026-12-01T00:00:01.000Z" }));
    await store.record(hit({ ip: "198.51.100.3", timestamp: "2026-12-09T12:00:00.000Z" }));
    store.sweep();
    expect((await store.list()).map((h) => h.ip).sort()).toEqual(["198.51.100.1", "198.51.100.3"]);
    store.close();
  });

  it("keeps a file-store archive that holds a held record past max_archives", async () => {
    const dir = tempDir();
    const path = join(dir, "hits.jsonl");
    const holds = new HoldService({ path: "" });
    await holds.set({ reason: "r", by: "x", ips: ["198.51.100.99"] });
    const store = new FileStore({ path, maxBytes: 600, maxArchives: 1, compressArchives: true, holds });
    await store.record(hit({ ip: "198.51.100.99" }));
    for (let i = 0; i < 30; i += 1) await store.record(hit({ ip: `192.0.2.${i}` }));
    await store.close();
    const archives = store.archives();
    expect(archives.length).toBeGreaterThan(1);
    const all = archives.map((a) => gunzipSync(readFileSync(a)).toString()).join("") + (existsSync(path) ? readFileSync(path, "utf8") : "");
    expect(all).toContain("198.51.100.99");
  });

  it("moves held, expired Redis entries to the held list and releases them when the hold lifts", async () => {
    const redis = fakeRedis();
    const holds = new HoldService({ path: "" });
    const hold = await holds.set({ reason: "r", by: "x", ips: ["198.51.100.1"] });
    const now = Date.parse("2026-02-01T00:00:00Z");
    const store = new RedisStore({ client: redis.client as never, retentionSeconds: 86_400, now: () => now, holds });
    await store.record(hit({ ip: "198.51.100.1", timestamp: "2026-01-29T00:00:00Z" }));
    await store.record(hit({ ip: "198.51.100.2", timestamp: "2026-01-29T00:00:01Z" }));
    await store.record(hit({ ip: "198.51.100.3", timestamp: "2026-01-31T12:00:00Z" }));
    await store.sweep();
    expect(redis.lists.get("hackerpot:hits")!.map((l) => JSON.parse(l).ip)).toEqual(["198.51.100.3"]);
    expect(redis.lists.get("hackerpot:held")!.map((l) => JSON.parse(l).ip)).toEqual(["198.51.100.1"]);
    // An erasure of a held address is refused before any store is touched.
    await expect(new SubjectRequests({ store, holds }).erase("198.51.100.1")).rejects.toBeInstanceOf(SubjectHoldError);
    holds.lift(hold.id, "x");
    await store.sweep();
    expect(redis.lists.get("hackerpot:held") ?? []).toHaveLength(0);
    await store.close?.();
  });

  it("adds a must_not per hold to the Elasticsearch sweep and erasure", async () => {
    const bodies: any[] = [];
    const fetch = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
      bodies.push(init?.body ? JSON.parse(String(init.body)) : undefined);
      return new Response(JSON.stringify({ deleted: 1 }), { status: 200 });
    }) as unknown as typeof globalThis.fetch;
    const holds = new HoldService({ path: "" });
    await holds.set({ reason: "r", by: "x", ips: ["198.51.100.1"], from: "2026-01-01T00:00:00Z" });
    const store = new ElasticStore({ node: "http://es:9200", fetch, retentionSeconds: 3600, holds });
    await store.sweep();
    const mustNot = bodies[0].query.bool.must_not;
    expect(mustNot).toHaveLength(1);
    expect(JSON.stringify(mustNot)).toContain("198.51.100.1");
    expect(JSON.stringify(mustNot)).toContain("2026-01-01T00:00:00.000Z");
    expect(JSON.stringify(holdFilter(holds.active()[0]!, "ecs"))).toContain("source.ip");
    await store.close();
  });
});

describe("holds vs erasure", () => {
  it("refuses to erase an address a hold names, with the hold ids", async () => {
    const holds = new HoldService({ path: "" });
    const hold = await holds.set({ reason: "r", by: "x", ips: ["198.51.100.1"] });
    const store = new MemoryStore();
    await store.record(hit({ ip: "198.51.100.1" }));
    const requests = new SubjectRequests({ store, holds });
    const refused = await requests.erase("198.51.100.1").catch((err: unknown) => err);
    expect(refused).toBeInstanceOf(SubjectHoldError);
    expect((refused as SubjectHoldError).holds).toEqual([hold.id]);
    expect((refused as Error).message).toMatch(/legal hold/);
    expect(await store.list()).toHaveLength(1);
  });

  it("keeps held lines when the file store erases an address a broader hold covers", async () => {
    const dir = tempDir();
    const holds = new HoldService({ path: "" });
    await holds.set({ reason: "r", by: "x", from: "2026-12-01T00:00:00Z", to: "2026-12-02T00:00:00Z" });
    const store = new FileStore({ path: join(dir, "hits.jsonl"), holds });
    await store.record(hit({ ip: "198.51.100.1", timestamp: "2026-12-01T10:00:00.000Z" }));
    await store.record(hit({ ip: "198.51.100.1", timestamp: "2026-12-05T10:00:00.000Z" }));
    const [report] = await store.eraseSubject("198.51.100.1");
    expect(JSON.stringify(report)).toMatch(/under a legal hold were kept/);
    await store.close();
    const left = readFileSync(join(dir, "hits.jsonl"), "utf8");
    expect(left).toContain("2026-12-01T10:00:00.000Z");
    expect(left).not.toContain("2026-12-05T10:00:00.000Z");
  });

  it("answers 409 through the management API, and manages holds on /holds", async () => {
    const holds = new HoldService({ path: "" });
    const fixture = await startFixture({ overrides: { holds, privacy: new SubjectRequests({ store: new MemoryStore(), holds }) } });
    try {
      const auth = { authorization: `Bearer ${ADMIN_KEY}`, "content-type": "application/json" };
      const created = await fetch(`${fixture.base}/holds`, { method: "POST", headers: auth, body: JSON.stringify({ reason: "matter 9", ips: ["203.0.113.7"] }) });
      expect(created.status).toBe(201);
      const { hold } = (await created.json()) as { hold: { id: string; by: string } };
      expect(hold.by).toBe("ops");
      const erase = await fetch(`${fixture.base}/privacy/subjects/203.0.113.7`, { method: "DELETE", headers: auth });
      expect(erase.status).toBe(409);
      expect(((await erase.json()) as { holds: string[] }).holds).toEqual([hold.id]);
      const listed = (await (await fetch(`${fixture.base}/holds?state=active`, { headers: auth })).json()) as { holds: unknown[] };
      expect(listed.holds).toHaveLength(1);
      expect((await fetch(`${fixture.base}/holds`, { method: "POST", headers: auth, body: JSON.stringify({ ips: ["203.0.113.7"] }) })).status).toBe(400);
      const lifted = await fetch(`${fixture.base}/holds/${hold.id}?reason=closed`, { method: "DELETE", headers: auth });
      expect(lifted.status).toBe(200);
      expect(((await lifted.json()) as { hold: { state: string } }).hold.state).toBe("lifted");
      expect((await fetch(`${fixture.base}/holds/${hold.id}`, { method: "DELETE", headers: auth })).status).toBe(409);
      expect((await fetch(`${fixture.base}/holds/h_none`, { headers: auth })).status).toBe(404);
    } finally {
      await fixture.close();
    }
  });
});

describe("holds and privacy CLI", () => {
  it("sets, lists and lifts holds, and a held address is not erased by privacy erase", async () => {
    const dir = tempDir();
    const storePath = join(dir, "hits.jsonl");
    const seed = new FileStore({ path: storePath });
    await seed.record(hit({ ip: "203.0.113.7" }));
    await seed.close();
    const config = parseConfig({ store: { file: { path: storePath } }, holds: { enabled: true, path: join(dir, "holds.json") } }, "<test>");
    const out: string[] = [];
    const err: string[] = [];
    const io = { out: (text: string) => void out.push(text), err: (text: string) => void err.push(text) };
    expect(await holdsCommand(config, ["set", "--ip", "203.0.113.7", "--reason", "matter 3", "--by", "alice"], io)).toBe(0);
    const hold = JSON.parse(out.join("")) as { id: string };
    expect(err.join("")).toContain('"action":"hold.set"');
    out.length = 0;
    expect(await privacyCommand(config, ["erase", "203.0.113.7", "--yes"], io)).toBe(1);
    expect(err.join("")).toMatch(/legal hold/);
    expect(readFileSync(storePath, "utf8")).toContain("203.0.113.7");
    expect(await holdsCommand(config, ["list", "--json"], io)).toBe(0);
    expect(JSON.parse(out.join(""))).toHaveLength(1);
    expect(await holdsCommand(config, ["lift", hold.id, "--reason", "closed"], io)).toBe(0);
    expect(await privacyCommand(config, ["erase", "203.0.113.7", "--yes"], io)).toBe(0);
    expect(readFileSync(storePath, "utf8")).not.toContain("203.0.113.7");
    await expect(holdsCommand(config, ["set", "--reason", "x"], io)).rejects.toThrow(/must name what it holds/);
  });
});

describe("config", () => {
  it("parses [holds] and [archive] and refuses what cannot work", () => {
    expect(parseConfig({}, "<t>").holds.enabled).toBe(false);
    expect(parseConfig({}, "<t>").archive.enabled).toBe(false);
    expect(() => parseConfig({ holds: { enabled: true, colour: "red" } }, "<t>")).toThrow(/colour/);
    expect(() => parseConfig({ archive: { enabled: true, provider: "s3", s3: { bucket: "b", region: "us-east-1" }, signing_key: "k.pem" } }, "<t>")).toThrow(/store\.file/);
    expect(() => parseConfig({ archive: { enabled: true, provider: "ftp" } }, "<t>")).toThrow(/provider/);
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

/** An ioredis stand-in with named lists and the hold-aware sweep script run in JS. */
function fakeRedis() {
  const lists = new Map<string, string[]>();
  const strings = new Map<string, string>();
  const list = (key: string): string[] => {
    if (!lists.has(key)) lists.set(key, []);
    return lists.get(key)!;
  };
  return {
    lists,
    client: {
      multi() {
        const ops: Array<() => void> = [];
        const chain = {
          incrby: (k: string, n: number) => (ops.push(() => strings.set(k, String(Number(strings.get(k) ?? 0) + n))), chain),
          expire: () => chain,
          rpush: (k: string, v: string) => (ops.push(() => void list(k).push(v)), chain),
          ltrim: () => chain,
          exec: async () => (ops.forEach((op) => op()), []),
        };
        return chain;
      },
      async lrange(key: string, start: number, stop: number) {
        const l = list(key);
        const from = start < 0 ? Math.max(0, l.length + start) : start;
        const to = stop < 0 ? l.length + stop : stop;
        return l.slice(from, to + 1);
      },
      async get(k: string) {
        return strings.get(k) ?? null;
      },
      async del(k: string) {
        return strings.delete(k) ? 1 : 0;
      },
      async lrem(key: string, count: number, value: string) {
        const l = list(key);
        let removed = 0;
        for (let i = 0; i < l.length && (count === 0 || removed < count); ) {
          if (l[i] === value) {
            l.splice(i, 1);
            removed += 1;
          } else i += 1;
        }
        return removed;
      },
      async eval(_script: string, keys: number, ...args: Array<string | number>) {
        const [hitsKey, heldKey] = args.slice(0, keys) as string[];
        const [cutoff, limit, ...held] = args.slice(keys) as [string, number, ...string[]];
        const hits = list(hitsKey!);
        const heldSet = new Set(held);
        let removed = 0;
        let moved = 0;
        while (removed + moved < Number(limit) && hits.length > 0) {
          let ts: unknown;
          try {
            ts = (JSON.parse(hits[0]!) as HoneypotHit).timestamp;
          } catch {
            ts = undefined;
          }
          if (typeof ts === "string" && ts >= cutoff) break;
          const head = hits.shift()!;
          if (keys === 2 && heldSet.has(head)) {
            list(heldKey!).push(head);
            moved += 1;
          } else removed += 1;
        }
        return keys === 2 ? [removed, moved] : removed;
      },
    },
  };
}
