import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it, vi } from "vitest";
import { ElasticStore, FileStore, MemoryStore, Pseudonymizer, PseudonymizingStore, RedisStore, type HoneypotHit } from "../src/index.js";
import { applyEnvOverrides } from "../src/config/env.js";
import { parseConfig } from "../src/config/schema.js";
import { privacyCommand } from "../src/data-cli.js";
import { buildRekeyMapping } from "../src/privacy/rekey.js";
import { remapPseudonymText } from "../src/privacy/pseudonym.js";
import { hit } from "./helpers.js";

/**
 * Rotating the pseudonymisation key: lookups that still reach history written under a previous
 * key, and `hackerpot privacy rekey` moving stored tokens to the new key where it can name them.
 */

const OLD = "the-old-pseudonym-key-0123456789";
const NEW = "the-new-pseudonym-key-9876543210";
const FILE_KEY = Buffer.alloc(32, 7).toString("base64");

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "hackerpot-rotation-"));
  dirs.push(dir);
  return dir;
}
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

const quiet = { out: () => undefined, err: () => undefined };

describe("previous keys", () => {
  it("give the tokens the old key wrote, with the same clear prefix, while writes use the new key", () => {
    const rotated = new Pseudonymizer({ key: NEW, previousKeys: [OLD], keepPrefixV4: 24 });
    const old = new Pseudonymizer({ key: OLD, keepPrefixV4: 24 });
    expect(rotated.pseudonym("203.0.113.7")).not.toBe(old.pseudonym("203.0.113.7"));
    expect(rotated.previousPseudonyms("203.0.113.7")).toEqual([old.pseudonym("203.0.113.7")]);
    expect(rotated.allPseudonyms("203.0.113.7")).toEqual([rotated.pseudonym("203.0.113.7"), old.pseudonym("203.0.113.7")]);
    expect(rotated.previousPseudonyms(old.pseudonym("203.0.113.7"))).toEqual([]);
  });

  it("are bounded, and never the current key", () => {
    expect(() => new Pseudonymizer({ key: NEW, previousKeys: [NEW] })).toThrow(/must not be the current key/);
    expect(() => new Pseudonymizer({ key: NEW, previousKeys: Array.from({ length: 5 }, (_v, i) => `${OLD}-${i}`) })).toThrow(/at most 4/);
    expect(() => parseConfig({ privacy: { key: NEW, previous_keys: [NEW] } }, "<test>")).toThrow(/lists the current key/);
    expect(() => parseConfig({ privacy: { key: NEW, previous_keys: ["short"] } }, "<test>")).toThrow(/previous_keys\[0\]/);
    expect(applyEnvOverrides(parseConfig({ privacy: { key: NEW } }, "<test>"), { PRIVACY_PREVIOUS_KEYS: `${OLD}, ${OLD}-2` }).privacy.previousKeys).toEqual([OLD, `${OLD}-2`]);
  });

  it("let scores, queries, exports and erasures reach what was written before the rotation", async () => {
    const inner = new MemoryStore();
    const before = new PseudonymizingStore(inner, new Pseudonymizer({ key: OLD }));
    await before.record(hit({ ip: "203.0.113.7", score: 40, timestamp: "2026-12-01T00:00:00.000Z" }));
    const after = new PseudonymizingStore(inner, new Pseudonymizer({ key: NEW, previousKeys: [OLD] }));
    await after.record(hit({ ip: "203.0.113.7", score: 5, timestamp: "2026-12-02T00:00:00.000Z" }));

    expect(await after.scoreFor("203.0.113.7")).toBe(40);
    const found = await after.query({ ip: "203.0.113.7" });
    expect(found.map((h) => h.timestamp)).toEqual(["2026-12-01T00:00:00.000Z", "2026-12-02T00:00:00.000Z"]);
    expect((await after.query({ ip: "203.0.113.7", limit: 1 })).map((h) => h.timestamp)).toEqual(["2026-12-02T00:00:00.000Z"]);
    const exported = await after.exportSubject("203.0.113.7");
    expect(exported).toHaveLength(1);
    expect(exported[0]!.hits).toHaveLength(2);
    const erased = await after.eraseSubject("203.0.113.7");
    expect(erased[0]!.removed).toBe(2);
    expect(await inner.list()).toEqual([]);

    // Without the previous key the old history is invisible: the split the docs warn about.
    await before.record(hit({ ip: "198.51.100.9", score: 30 }));
    expect(await new PseudonymizingStore(inner, new Pseudonymizer({ key: NEW })).scoreFor("198.51.100.9")).toBe(0);
  });

  it("are printed by privacy pseudonym on stderr, keeping stdout the current token", async () => {
    const out: string[] = [];
    const err: string[] = [];
    const config = parseConfig({ privacy: { key: NEW, previous_keys: [OLD] } }, "<test>");
    expect(await privacyCommand(config, ["pseudonym", "203.0.113.7"], { out: (t) => void out.push(t), err: (t) => void err.push(t) })).toBe(0);
    expect(out.join("")).toBe(`${new Pseudonymizer({ key: NEW }).pseudonym("203.0.113.7")}\n`);
    expect(err.join("")).toContain(new Pseudonymizer({ key: OLD }).pseudonym("203.0.113.7"));
  });
});

describe("the rekey mapping", () => {
  it("names tokens through a kept network and through an address list, and leaves the rest", () => {
    const old = new Pseudonymizer({ key: OLD, keepPrefixV4: 24 });
    const rotated = new Pseudonymizer({ key: NEW, previousKeys: [OLD], keepPrefixV4: 24 });
    const found = new Set([old.pseudonym("203.0.113.7"), old.pseudonym("198.51.100.20"), rotated.pseudonym("192.0.2.1")]);
    const plan = buildRekeyMapping(found, rotated);
    expect(plan.mapping.get(old.pseudonym("203.0.113.7"))).toBe(rotated.pseudonym("203.0.113.7"));
    expect(plan.mapping.size).toBe(2);
    expect(plan.unmapped).toBe(1);

    const bare = new Pseudonymizer({ key: OLD });
    const bareRotated = new Pseudonymizer({ key: NEW, previousKeys: [OLD] });
    const tokens = new Set([bare.pseudonym("2001:db8::1"), bare.pseudonym("203.0.113.9")]);
    const listed = buildRekeyMapping(tokens, bareRotated, ["2001:db8::1"]);
    expect([...listed.mapping]).toEqual([[bare.pseudonym("2001:db8::1"), bareRotated.pseudonym("2001:db8::1")]]);
    expect(listed.unmapped).toBe(1);
  });

  it("rewrites tokens inside free text as well as in the ip field", () => {
    const mapping = new Map([["ph:AAAAAAAAAAAAAAAA", "ph:BBBBBBBBBBBBBBBB"]]);
    expect(remapPseudonymText('{"ip":"ph:AAAAAAAAAAAAAAAA","summary":"seen with ph:AAAAAAAAAAAAAAAA"}', mapping)).toBe('{"ip":"ph:BBBBBBBBBBBBBBBB","summary":"seen with ph:BBBBBBBBBBBBBBBB"}');
  });
});

describe("hackerpot privacy rekey", () => {
  async function seed(path: string, options: { encrypt?: boolean; keepPrefixV4?: number }): Promise<void> {
    const store = new PseudonymizingStore(new FileStore({ path, ...(options.encrypt ? { encryption: { key: FILE_KEY } } : {}) }), new Pseudonymizer({ key: OLD, keepPrefixV4: options.keepPrefixV4 ?? 0 }));
    await store.record(hit({ ip: "203.0.113.7" }));
    await store.record(hit({ ip: "198.51.100.2" }));
    await store.close();
  }

  it("dry-runs first, then moves the tokens it can name in an encrypted file store, and is idempotent", async () => {
    const path = join(tempDir(), "hits.jsonl");
    await seed(path, { encrypt: true, keepPrefixV4: 24 });
    const config = parseConfig({ store: { file: { path, encrypt: true, key: FILE_KEY } }, privacy: { pseudonymize: true, key: NEW, previous_keys: [OLD], keep_prefix_v4: 24 } }, "<test>");
    const before = readFileSync(path, "utf8");
    const out: string[] = [];
    expect(await privacyCommand(config, ["rekey"], { out: (t) => void out.push(t), err: () => undefined })).toBe(1);
    expect(JSON.parse(out.join(""))).toMatchObject({ tokens: 2, movable: 2, notMoved: 0 });
    expect(readFileSync(path, "utf8")).toBe(before);

    expect(await privacyCommand(config, ["rekey", "--yes"], quiet)).toBe(0);
    const reread = new PseudonymizingStore(new FileStore({ path, encryption: { key: FILE_KEY } }), new Pseudonymizer({ key: NEW, keepPrefixV4: 24 }));
    expect(await reread.query({ ip: "203.0.113.7" })).toHaveLength(1);
    expect(await reread.query({ ip: "198.51.100.2" })).toHaveLength(1);
    await reread.close();
    expect(readFileSync(path, "utf8").split("\n").filter(Boolean).every((line) => line.startsWith("hpe1:"))).toBe(true);

    out.length = 0;
    expect(await privacyCommand(config, ["rekey"], { out: (t) => void out.push(t), err: () => undefined })).toBe(1);
    expect(JSON.parse(out.join(""))).toMatchObject({ movable: 0 });
  });

  it("needs an address list when no prefix is kept, and moves only what the list names", async () => {
    const dir = tempDir();
    const path = join(dir, "hits.jsonl");
    await seed(path, {});
    const list = join(dir, "addresses.txt");
    writeFileSync(list, "# known sources\n203.0.113.7\nnot-an-address\n");
    const config = parseConfig({ store: { file: { path } }, privacy: { pseudonymize: true, key: NEW, previous_keys: [OLD] } }, "<test>");
    const err: string[] = [];
    expect(await privacyCommand(config, ["rekey", "--addresses", list, "--yes"], { out: () => undefined, err: (t) => void err.push(t) })).toBe(0);
    expect(err.join("")).toContain("1 line(s)");
    const text = readFileSync(path, "utf8");
    expect(text).toContain(new Pseudonymizer({ key: NEW }).pseudonym("203.0.113.7"));
    expect(text).toContain(new Pseudonymizer({ key: OLD }).pseudonym("198.51.100.2"));
  });

  it("refuses without previous keys", async () => {
    await expect(privacyCommand(parseConfig({ privacy: { key: NEW } }, "<test>"), ["rekey"], quiet)).rejects.toThrow(/previous_keys is empty/);
  });
});

/** An ioredis stand-in with SCAN and the two rekey scripts run in JS. */
function fakeRedis() {
  const list: string[] = [];
  const strings = new Map<string, string>();
  const ttl = new Map<string, number>();
  return {
    list,
    strings,
    ttl,
    client: {
      async scan(_cursor: string, _match: string, pattern: string) {
        const prefix = pattern.replace(/\*$/, "");
        return ["0", [...strings.keys()].filter((k) => k.startsWith(prefix))];
      },
      async lrange() {
        return [...list];
      },
      async eval(script: string, _n: number, ...args: string[]) {
        if (script.includes("INCRBY")) {
          const [from, to] = args as [string, string];
          const value = strings.get(from);
          if (value === undefined) return 0;
          const existed = strings.has(to);
          strings.set(to, String(Number(strings.get(to) ?? 0) + Number(value)));
          const old = ttl.get(from);
          if (old !== undefined && (!existed || (ttl.get(to) ?? Number.POSITIVE_INFINITY) < old)) ttl.set(to, old);
          strings.delete(from);
          ttl.delete(from);
          return 1;
        }
        const [, from, to] = args as [string, string, string];
        const at = list.indexOf(from);
        if (at === -1) return 0;
        list[at] = to;
        return 1;
      },
    },
  };
}

describe("rekeying the shared stores", () => {
  const old = new Pseudonymizer({ key: OLD });
  const rotated = new Pseudonymizer({ key: NEW });
  const from = old.pseudonym("203.0.113.7");
  const to = rotated.pseudonym("203.0.113.7");
  const mapping = new Map([[from, to]]);

  it("moves Redis scores onto the new token, keeping the longer expiry, and rewrites the hit log", async () => {
    const redis = fakeRedis();
    redis.strings.set(`hackerpot:score:${from}`, "40");
    redis.ttl.set(`hackerpot:score:${from}`, 90_000);
    redis.strings.set(`hackerpot:score:${to}`, "5");
    redis.ttl.set(`hackerpot:score:${to}`, 10_000);
    redis.list.push(JSON.stringify({ ...hit({ ip: from }) }), JSON.stringify(hit({ ip: "ph:CCCCCCCCCCCCCCCC" })));
    const store = new RedisStore({ client: redis.client as never });
    expect(await store.pseudonymTokens(100)).toEqual(new Set([from, to, "ph:CCCCCCCCCCCCCCCC"]));
    expect(await store.remapPseudonyms(mapping)).toEqual({ scores: 1, hits: 1 });
    expect(redis.strings.get(`hackerpot:score:${to}`)).toBe("45");
    expect(redis.ttl.get(`hackerpot:score:${to}`)).toBe(90_000);
    expect(redis.strings.has(`hackerpot:score:${from}`)).toBe(false);
    expect((JSON.parse(redis.list[0]!) as HoneypotHit).ip).toBe(to);
    // Running it again finds nothing left to move.
    expect(await store.remapPseudonyms(mapping)).toEqual({ scores: 0, hits: 0 });
  });

  it("rewrites the Elasticsearch ip field with update_by_query, and refuses the ECS schema", async () => {
    const bodies: Array<Record<string, unknown>> = [];
    const fetch = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      bodies.push({ url: String(url), ...(JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>) });
      if (String(url).includes("_update_by_query")) return new Response(JSON.stringify({ updated: 3, failures: [] }), { status: 200 });
      return new Response(JSON.stringify({ aggregations: { tokens: { buckets: [{ key: { ip: from } }] } } }), { status: 200 });
    });
    const store = new ElasticStore({ node: "http://es:9200", fetch: fetch as never });
    expect(await store.pseudonymTokens(10)).toEqual(new Set([from]));
    expect(await store.remapPseudonyms(mapping)).toEqual({ updated: 3, failures: 0 });
    const update = bodies.find((b) => String(b["url"]).includes("_update_by_query"))!;
    expect(update["query"]).toEqual({ terms: { ip: [from] } });
    expect((update["script"] as { params: unknown }).params).toEqual({ m: { [from]: to } });
    await expect(new ElasticStore({ node: "http://es:9200", fetch: fetch as never, schema: "ecs" }).remapPseudonyms(mapping)).rejects.toThrow(/ECS schema/);
  });
});
