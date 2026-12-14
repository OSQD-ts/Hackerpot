import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inflateRawSync } from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";
import { HoneypotEngine } from "../src/core.js";
import { honeytokenDetector } from "../src/detectors/honeytoken.js";
import { payloadInjectionDetector } from "../src/detectors/payload-injection.js";
import {
  FileHoneytokenRegistry,
  HoneytokenGenerateError,
  HoneytokenMatcher,
  MemoryHoneytokenRegistry,
  RedisHoneytokenRegistry,
  applyRegisteredToken,
  buildDocx,
  createHoneytoken,
  generateHoneytoken,
  honeytokenAwareStore,
  mergeHoneytoken,
  parseCreateRequest,
  retireHoneytoken,
  sanitizeHoneytoken,
  tokenFingerprint,
} from "../src/honeytokens/index.js";
import { scrubDeep } from "../src/honeytokens/matcher.js";
import { ManualClock } from "../src/internal/clock.js";
import { MemoryStore } from "../src/stores/memory.js";
import { RecordCipher } from "../src/stores/cipher.js";
import { ecsDocument } from "../src/notify/siem.js";
import type { HoneypotHit } from "../src/types.js";

const IP = "198.51.100.7";
const KEY = "a".repeat(64);

function tmp(): string {
  return mkdtempSync(join(tmpdir(), "hp-honeytokens-"));
}

const open: Array<{ close(): Promise<void> }> = [];
afterEach(async () => {
  for (const r of open.splice(0)) await r.close();
});

function engineWith(registry: MemoryHoneytokenRegistry, store = new MemoryStore()) {
  const hits: HoneypotHit[] = [];
  const engine = new HoneypotEngine({
    enricher: null,
    store,
    detectors: [honeytokenDetector({ tokens: [], registry, registryScore: 15 })],
    honeytokens: registry,
    onHit: (hit) => void hits.push(hit),
  });
  return { engine, hits, store };
}

const request = (path: string, headers: Record<string, string> = {}, body?: string) => ({
  method: body === undefined ? "GET" : "POST",
  path,
  query: {},
  headers: { host: "files.example.com", "user-agent": "curl/8.5.0", ...headers },
  ip: IP,
  ...(body !== undefined ? { body } : {}),
});

describe("generators", () => {
  const base = { location: "ci/.env", publicUrl: "https://files.example.com", dnsZone: "canary.example.com", databaseHost: "db.example.com" };

  it("makes an AWS key id in the AKIA shape, with a secret that is not kept", () => {
    const made = generateHoneytoken({ ...base, kind: "aws" });
    expect(made.material["aws_access_key_id"]).toMatch(/^AKIA[A-Z2-7]{16}$/);
    expect(made.material["aws_secret_access_key"]).toHaveLength(40);
    expect(made.record.match).toBe("substring");
    expect(made.record.value).toBe(made.material["aws_access_key_id"]);
    expect(JSON.stringify(made.record)).not.toContain(made.material["aws_secret_access_key"]!);
    expect(made.snippet).toContain("[default]");
    expect(made.record.id).toMatch(/^ht_[a-z2-7]{12}$/);
  });

  it("makes a database connection string against the operator's host", () => {
    const made = generateHoneytoken({ ...base, kind: "database", databaseEngine: "mysql" });
    expect(made.material["connection_string"]).toMatch(/^mysql:\/\/svc_[a-z0-9]{8}:[A-Za-z0-9]{24}@db\.example\.com:3306\/app$/);
    expect(made.record.value).toBe(made.material["password"]);
    expect(() => generateHoneytoken({ location: "x", kind: "database" })).toThrow(HoneytokenGenerateError);
  });

  it("keeps only the hash of a bearer token", () => {
    const made = generateHoneytoken({ ...base, kind: "bearer", bearerPrefix: "sk" });
    expect(made.material["token"]).toMatch(/^sk_[A-Za-z0-9]{32}$/);
    expect(made.record.value).toBeUndefined();
    expect(made.record.sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("makes URL tokens under the prefix, and refuses without a public URL", () => {
    const made = generateHoneytoken({ ...base, kind: "url" });
    expect(made.material["url"]).toMatch(/^https:\/\/files\.example\.com\/t\/[A-Za-z0-9]{24}$/);
    expect(() => generateHoneytoken({ location: "x", kind: "url" })).toThrow(/public/i);
  });

  it("makes hostname tokens only inside an operator-owned zone", () => {
    const made = generateHoneytoken({ ...base, kind: "hostname" });
    expect(made.material["hostname"]).toMatch(/^[a-z0-9]{20}\.canary\.example\.com$/);
    expect(() => generateHoneytoken({ location: "x", kind: "hostname" })).toThrow(/zone/);
  });

  it("makes an HTML document whose only active content is the URL token's image", () => {
    const made = generateHoneytoken({ ...base, kind: "document", documentTitle: "VPN passwords" });
    const html = made.file!.bytes.toString("utf8");
    expect(made.file!.name).toBe("VPN-passwords.html");
    expect(html).toContain(made.material["url"]!);
    expect(html).not.toMatch(/<script/i);
  });

  it("makes a .docx with an external image relationship and no macros, with valid CRCs", () => {
    const bytes = buildDocx({ title: "Payroll", beaconUrl: "https://files.example.com/t/abcdefghijklmnopqrstuvwx" });
    const entries = readZip(bytes);
    const names = entries.map((e) => e.name);
    expect(names).toContain("[Content_Types].xml");
    expect(names).toContain("word/document.xml");
    expect(names.some((n) => /vba|\.bin$/i.test(n))).toBe(false);
    const rels = entries.find((e) => e.name === "word/_rels/document.xml.rels")!.data.toString("utf8");
    expect(rels).toContain('TargetMode="External"');
    expect(rels).toContain("https://files.example.com/t/abcdefghijklmnopqrstuvwx");
  });

  it("refuses an unknown kind and a missing location", () => {
    expect(() => generateHoneytoken({ location: "x", kind: "ssh" as never })).toThrow(/unknown token kind/);
    expect(() => generateHoneytoken({ location: " ", kind: "aws" })).toThrow(/location/);
  });
});

/** A minimal reader for the stored (uncompressed) ZIPs `buildDocx` writes, checking each CRC. */
function readZip(bytes: Buffer): Array<{ name: string; data: Buffer }> {
  const out: Array<{ name: string; data: Buffer }> = [];
  let at = 0;
  while (bytes.readUInt32LE(at) === 0x04034b50) {
    const method = bytes.readUInt16LE(at + 8);
    const crc = bytes.readUInt32LE(at + 14);
    const size = bytes.readUInt32LE(at + 18);
    const nameLength = bytes.readUInt16LE(at + 26);
    const extra = bytes.readUInt16LE(at + 28);
    const name = bytes.subarray(at + 30, at + 30 + nameLength).toString("utf8");
    const raw = bytes.subarray(at + 30 + nameLength + extra, at + 30 + nameLength + extra + size);
    const data = method === 8 ? inflateRawSync(raw) : raw;
    expect(crc32(data), `crc of ${name}`).toBe(crc);
    out.push({ name, data });
    at += 30 + nameLength + extra + size;
  }
  return out;
}

function crc32(data: Buffer): number {
  let crc = 0xffffffff;
  for (const byte of data) {
    crc ^= byte;
    for (let k = 0; k < 8; k++) crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
  }
  return (crc ^ 0xffffffff) >>> 0;
}

describe("the matcher", () => {
  it("finds substring, hashed and path tokens, and scrubs each to its fingerprint", () => {
    const aws = generateHoneytoken({ kind: "aws", location: "a" });
    const bearer = generateHoneytoken({ kind: "bearer", location: "b" });
    const url = generateHoneytoken({ kind: "url", location: "c", publicUrl: "https://h.example" });
    const matcher = new HoneytokenMatcher([aws.record, bearer.record, url.record], "/t/");
    const keyId = aws.material["aws_access_key_id"]!;
    expect(matcher.scan(`x-amz: ${keyId} more`)?.record.id).toBe(aws.record.id);
    expect(matcher.scan(`Bearer ${bearer.material["token"]}`)?.record.id).toBe(bearer.record.id);
    expect(matcher.matchPath(new URL(url.material["url"]!).pathname)?.id).toBe(url.record.id);
    expect(matcher.matchPath("/t/not-a-planted-token-at-all")).toBeUndefined();
    expect(matcher.scan("nothing to see here, not even AKIA")).toBeUndefined();
    const scrubbed = matcher.scrub(`k=${keyId}&t=${bearer.material["token"]}`);
    expect(scrubbed).not.toContain(keyId);
    expect(scrubbed).not.toContain(bearer.material["token"]!);
    expect(scrubbed).toContain(`[honeytoken ${aws.record.fingerprint}]`);
  });

  it("matches thousands of tokens within a bounded scan", () => {
    const records = Array.from({ length: 5000 }, (_, i) => generateHoneytoken({ kind: i % 2 === 0 ? "aws" : "bearer", location: `l${i}` }).record);
    const target = generateHoneytoken({ kind: "aws", location: "needle" });
    const matcher = new HoneytokenMatcher([...records, target.record], "/t/");
    const haystack = `${"x".repeat(8000)}${target.material["aws_access_key_id"]}${"y".repeat(100)}`;
    const started = performance.now();
    for (let i = 0; i < 200; i++) expect(matcher.scan(haystack)?.record.id).toBe(target.record.id);
    // Generous: the point is that the cost does not grow with the number of tokens.
    expect((performance.now() - started) / 200).toBeLessThan(5);
  });

  it("finds a token after characters outside latin1, at the right offset", () => {
    const target = generateHoneytoken({ kind: "aws", location: "unicode" });
    const matcher = new HoneytokenMatcher([target.record], "/t/");
    const key = target.material["aws_access_key_id"]!;
    const text = `zażółć 🔑 ${key} done`;
    const found = matcher.scan(text);
    expect(found?.record.id).toBe(target.record.id);
    expect(text.slice(found!.start, found!.end)).toBe(key);
    expect(matcher.scrub(text)).toBe(`zażółć 🔑 [honeytoken ${target.record.fingerprint}] done`);
  });

  it("does not look past the scan cap", () => {
    const target = generateHoneytoken({ kind: "aws", location: "deep" });
    const matcher = new HoneytokenMatcher([target.record], "/t/");
    expect(matcher.scan(`${"x".repeat(20_000)}${target.material["aws_access_key_id"]}`)).toBeUndefined();
  });

  // Found by the fuzzer (tests/fuzz/corpus/honeytokens): scrub() reused scan(), so it stopped at
  // the scan window and after 32 replacements, and a body could be stored with the material in it.
  it("scrubs every copy of a token, past the scan cap and past the thirty-second", () => {
    const aws = generateHoneytoken({ kind: "aws", location: "deep" });
    const bearer = generateHoneytoken({ kind: "bearer", location: "deep" });
    const matcher = new HoneytokenMatcher([aws.record, bearer.record], "/t/");
    const key = aws.material["aws_access_key_id"]!;
    const token = bearer.material["token"]!;
    const deep = `${key} ${"x".repeat(20_000)} ${key} ${token}`;
    expect(matcher.scrub(deep)).not.toContain(key);
    expect(matcher.scrub(deep)).not.toContain(token);
    const many = Array.from({ length: 40 }, () => key).join(",");
    const scrubbed = matcher.scrub(many);
    expect(scrubbed).not.toContain(key);
    expect(scrubbed.split(`[honeytoken ${aws.record.fingerprint}]`)).toHaveLength(41);
  });

  it("scrubs a URL token's material wherever it appears, not only at the start of the path", () => {
    const url = generateHoneytoken({ kind: "url", location: "wiki", publicUrl: "https://h.example" });
    const matcher = new HoneytokenMatcher([url.record], "/t/");
    const secret = url.record.value!;
    expect(matcher.scrub(`Referer: https://h.example/t/${secret}`)).toBe(`Referer: https://h.example/t/[honeytoken ${url.record.fingerprint}]`);
    // Detection is unchanged: mentioning a URL token is not using it.
    expect(matcher.scan(`see /t/${secret}`)).toBeUndefined();
  });

  it("scrubs strings inside detection metadata and leaves untouched metadata as it was", () => {
    const db = generateHoneytoken({ kind: "database", location: "app/.env", databaseHost: "db.example.com" });
    const matcher = new HoneytokenMatcher([db.record], "/t/");
    const password = db.material["password"]!;
    const clean = { label: "x", nested: [{ n: 1 }] };
    expect(scrubDeep(matcher, clean)).toBe(clean);
    expect(JSON.stringify(scrubDeep(matcher, { sample: `password=${password}`, list: [[password]] }))).not.toContain(password);
  });
});

describe("the registry", () => {
  it("keeps records, retires them for good, and lists no material", async () => {
    const registry = new MemoryHoneytokenRegistry();
    const made = generateHoneytoken({ kind: "aws", location: "repo/.env", owner: "platform" });
    const view = await registry.add(made.record);
    expect(view).not.toHaveProperty("value");
    expect(JSON.stringify(registry.list())).not.toContain(made.material["aws_access_key_id"]!);
    expect(registry.matcher.size).toBe(1);
    await expect(registry.add(made.record)).rejects.toThrow();
    const retired = await registry.retire(made.record.id);
    expect(retired?.status).toBe("retired");
    expect(registry.matcher.size).toBe(0);
    expect(await registry.retire("ht_nope")).toBeUndefined();
  });

  it("stops watching an expired token", async () => {
    const clock = new ManualClock(Date.parse("2026-12-01T00:00:00Z"));
    const registry = new MemoryHoneytokenRegistry({ clock });
    await registry.add(generateHoneytoken({ kind: "aws", location: "x", expiresAt: "2026-12-02T00:00:00Z", now: new Date(clock.now()) }).record);
    expect(registry.matcher.size).toBe(1);
    clock.advance(2 * 86_400_000);
    expect(registry.matcher.size).toBe(0);
  });

  it("counts uses: first, last and how many", async () => {
    const registry = new MemoryHoneytokenRegistry();
    const made = generateHoneytoken({ kind: "aws", location: "x" });
    await registry.add(made.record);
    registry.recordUse(made.record.id, new Date("2026-12-10T10:00:00Z"));
    registry.recordUse(made.record.id, new Date("2026-12-10T11:00:00Z"));
    const record = registry.get(made.record.id)!;
    expect(record).toMatchObject({ status: "triggered", uses: 2, firstUsedAt: "2026-12-10T10:00:00.000Z", lastUsedAt: "2026-12-10T11:00:00.000Z" });
    expect(registry.recordUse("ht_unknown", new Date())).toBeUndefined();
  });

  it("merges two copies of a record without losing uses or un-retiring", () => {
    const made = generateHoneytoken({ kind: "aws", location: "x" }).record;
    const a = { ...made, status: "retired" as const, retiredAt: "2026-12-01T00:00:00.000Z", updatedAt: "2026-12-01T00:00:00.000Z" };
    const b = { ...made, status: "triggered" as const, uses: 3, firstUsedAt: "2026-11-01T00:00:00.000Z", lastUsedAt: "2026-12-05T00:00:00.000Z", updatedAt: "2026-12-05T00:00:00.000Z" };
    const merged = mergeHoneytoken(a, b);
    expect(merged.status).toBe("retired");
    expect(merged.uses).toBe(3);
    expect(merged.lastUsedAt).toBe("2026-12-05T00:00:00.000Z");
  });

  it("refuses malformed and oversized records", () => {
    expect(sanitizeHoneytoken({ id: "ht_x", kind: "aws" })).toBeUndefined();
    const made = generateHoneytoken({ kind: "aws", location: "x" }).record;
    expect(sanitizeHoneytoken({ ...made, location: "l".repeat(5000) })?.location.length ?? 0).toBeLessThanOrEqual(256);
    expect(sanitizeHoneytoken({ ...made, kind: "nope" })).toBeUndefined();
  });

  it("persists to a 0600 file, sealed with the file-store key, and reads it back", async () => {
    const dir = tmp();
    const path = join(dir, "honeytokens.jsonl");
    const cipher = new RecordCipher({ key: KEY });
    const first = new FileHoneytokenRegistry({ path, cipher, flushMs: 0, refreshMs: 0 });
    const made = generateHoneytoken({ kind: "database", location: "app/config.yml", databaseHost: "db.example.com" });
    await first.add(made.record);
    first.recordUse(made.record.id, new Date("2026-12-10T10:00:00Z"));
    await first.close();

    const text = readFileSync(path, "utf8");
    expect(text).not.toContain(made.material["password"]!);
    expect(text).not.toContain("app/config.yml");
    expect(text.startsWith("hpe1:")).toBe(true);
    expect(statSync(path).mode & 0o777).toBe(0o600);

    const second = new FileHoneytokenRegistry({ path, cipher, flushMs: 0, refreshMs: 0 });
    open.push(second);
    expect(second.get(made.record.id)).toMatchObject({ location: "app/config.yml", uses: 1, status: "triggered" });
    expect(second.matcher.scan(`password=${made.material["password"]}`)?.record.id).toBe(made.record.id);
  });

  it("picks up a token another process added, on refresh", async () => {
    const path = join(tmp(), "honeytokens.jsonl");
    const service = new FileHoneytokenRegistry({ path, flushMs: 0, refreshMs: 0 });
    open.push(service);
    const cli = new FileHoneytokenRegistry({ path, flushMs: 0, refreshMs: 0 });
    const made = generateHoneytoken({ kind: "aws", location: "x" });
    await cli.add(made.record);
    await cli.close();
    expect(service.matcher.size).toBe(0);
    await service.refresh();
    expect(service.matcher.size).toBe(1);
  });

  it("skips unreadable lines rather than failing", () => {
    const path = join(tmp(), "honeytokens.jsonl");
    writeFileSync(path, "not json\n{\"id\":1}\n", { mode: 0o600 });
    const errors: Error[] = [];
    const registry = new FileHoneytokenRegistry({ path, flushMs: 0, refreshMs: 0, onError: (e) => void errors.push(e) });
    open.push(registry);
    expect(registry.list()).toEqual([]);
  });

  it("shares records through Redis, counting uses atomically", async () => {
    const client = fakeRedis();
    const one = new RedisHoneytokenRegistry({ client: client as never, keyPrefix: "hp:", refreshMs: 0 });
    const two = new RedisHoneytokenRegistry({ client: client as never, keyPrefix: "hp:", refreshMs: 0 });
    open.push(one, two);
    const made = generateHoneytoken({ kind: "aws", location: "x" });
    await one.add(made.record);
    await two.refresh();
    expect(two.matcher.size).toBe(1);
    two.recordUse(made.record.id, new Date("2026-12-10T10:00:00Z"));
    one.recordUse(made.record.id, new Date("2026-12-10T11:00:00Z"));
    await one.flush();
    await two.flush();
    await one.refresh();
    expect(one.get(made.record.id)).toMatchObject({ uses: 2, firstUsedAt: "2026-12-10T10:00:00.000Z", lastUsedAt: "2026-12-10T11:00:00.000Z" });
  });
});

/** The handful of hash commands the Redis registry uses. */
function fakeRedis() {
  const hashes = new Map<string, Map<string, string>>();
  const h = (key: string): Map<string, string> => {
    let map = hashes.get(key);
    if (!map) hashes.set(key, (map = new Map()));
    return map;
  };
  return {
    hset: async (key: string, field: string, value: string) => void h(key).set(field, value),
    hsetnx: async (key: string, field: string, value: string) => (h(key).has(field) ? 0 : (h(key).set(field, value), 1)),
    hget: async (key: string, field: string) => h(key).get(field) ?? null,
    hincrby: async (key: string, field: string, by: number) => {
      const next = Number(h(key).get(field) ?? 0) + by;
      h(key).set(field, String(next));
      return next;
    },
    hgetall: async (key: string) => Object.fromEntries(h(key)),
    hdel: async (key: string, field: string) => (h(key).delete(field) ? 1 : 0),
    hlen: async (key: string) => h(key).size,
  };
}

describe("the engine with a registry", () => {
  it("serves the decoy image for a URL token, and the incident is certain and attached", async () => {
    const registry = new MemoryHoneytokenRegistry();
    const made = generateHoneytoken({ kind: "url", location: "wiki/onboarding", owner: "it", publicUrl: "https://files.example.com" });
    await registry.add(made.record);
    const { engine, hits } = engineWith(registry);
    const path = new URL(made.material["url"]!).pathname;
    const result = await engine.evaluate(request(path));
    expect(result.actionId).toBe("decoy-content");
    expect(result.detections[0]?.certain).toBe(true);
    expect((result.detections[0]?.metadata?.["payload"] as { contentType: string }).contentType).toBe("image/svg+xml");
    const hit = hits[0]!;
    expect(hit.honeytoken).toEqual({ id: made.record.id, kind: "url", location: "wiki/onboarding", owner: "it", fingerprint: made.record.fingerprint });
    expect(hit.confidence).toBe(1);
    expect(hit.path).not.toContain(made.record.value!);
    expect(registry.get(made.record.id)).toMatchObject({ status: "triggered", uses: 1 });
  });

  it("fires when a document token is opened: the document fetches the URL token", async () => {
    const registry = new MemoryHoneytokenRegistry();
    const made = generateHoneytoken({ kind: "document", location: "share/finance", publicUrl: "https://files.example.com", documentFormat: "docx" });
    await registry.add(made.record);
    const { engine, hits } = engineWith(registry);
    const rels = readZip(made.file!.bytes).find((e) => e.name === "word/_rels/document.xml.rels")!.data.toString("utf8");
    const beacon = /Target="([^"]+)"/.exec(rels.slice(rels.indexOf("External") - 300))?.[1] ?? made.material["url"]!;
    await engine.evaluate(request(new URL(beacon).pathname, { "user-agent": "Microsoft Office Word 2014" }));
    expect(hits[0]?.honeytoken?.kind).toBe("document");
  });

  it("finds a replayed credential in a Basic header and a bearer token, and scrubs both from the record", async () => {
    const registry = new MemoryHoneytokenRegistry();
    const db = generateHoneytoken({ kind: "database", location: "app/.env", databaseHost: "db.example.com" });
    const bearer = generateHoneytoken({ kind: "bearer", location: "ci/secrets" });
    await registry.add(db.record);
    await registry.add(bearer.record);
    const { engine, hits } = engineWith(registry);

    const password = db.material["password"]!;
    await engine.evaluate(request("/admin", { authorization: `Basic ${Buffer.from(`svc:${password}`).toString("base64")}` }));
    await engine.evaluate(request("/api/v1/me", { authorization: `Bearer ${bearer.material["token"]}` }, `{"token":"${bearer.material["token"]}"}`));

    expect(hits.map((h) => h.honeytoken?.id)).toEqual([db.record.id, bearer.record.id]);
    const serialized = JSON.stringify(hits);
    expect(serialized).not.toContain(password);
    expect(serialized).not.toContain(Buffer.from(`svc:${password}`).toString("base64"));
    expect(serialized).not.toContain(bearer.material["token"]!);
    // ...nor in what a SIEM sink would ship.
    expect(JSON.stringify(hits.map((h) => ecsDocument(h)))).not.toContain(bearer.material["token"]!);
    expect(JSON.stringify(ecsDocument(hits[1]!))).toContain(bearer.record.fingerprint);
  });

  // Found by the fuzzer (tests/fuzz/corpus/http): a detector's metadata quoted the request with
  // the material in it, and the method (like header names) was never scrubbed.
  it("scrubs the material from detection metadata and the method too", async () => {
    const registry = new MemoryHoneytokenRegistry();
    const db = generateHoneytoken({ kind: "database", location: "app/.env", databaseHost: "db.example.com" });
    await registry.add(db.record);
    const hits: HoneypotHit[] = [];
    const engine = new HoneypotEngine({
      enricher: null,
      detectors: [honeytokenDetector({ tokens: [], registry, registryScore: 15 }), payloadInjectionDetector()],
      honeytokens: registry,
      onHit: (hit) => void hits.push(hit),
    });
    const password = db.material["password"]!;
    // payload-injection keeps a sample of what it matched, password included.
    await engine.evaluate(request(`/login`, { "x-api-key": password }, `user=' OR 1=1--&password=${password}`));
    await engine.evaluate({ ...request("/", { "x-api-key": password }), method: `GET${password}` });
    expect(hits).toHaveLength(2);
    expect(hits.every((h) => h.honeytoken?.id === db.record.id)).toBe(true);
    expect(JSON.stringify(hits)).not.toContain(password);
    expect(hits[0]!.detections.some((d) => d.detector === "payload-injection" && typeof d.metadata?.["sample"] === "string")).toBe(true);
  });

  it("ignores a retired token", async () => {
    const registry = new MemoryHoneytokenRegistry();
    const made = generateHoneytoken({ kind: "aws", location: "x" });
    await registry.add(made.record);
    await registry.retire(made.record.id);
    const { engine, hits } = engineWith(registry);
    await engine.evaluate(request("/", { "x-key": made.material["aws_access_key_id"]! }));
    expect(hits).toHaveLength(0);
  });
});

describe("protocol honeypots", () => {
  it("turns a token typed into a protocol session into a certain detection, scrubbed", async () => {
    const registry = new MemoryHoneytokenRegistry();
    const made = generateHoneytoken({ kind: "database", location: "ops/notes", databaseHost: "db.example.com" });
    await registry.add(made.record);
    const inner = new MemoryStore();
    const store = honeytokenAwareStore(inner, registry, { score: 15 });
    const hit: HoneypotHit = {
      id: "p1",
      timestamp: new Date().toISOString(),
      ip: IP,
      method: "SSH",
      path: "ssh://login",
      headers: {},
      body: `user=root password=${made.material["password"]}`,
      detections: [{ detector: "ssh-login", summary: "login attempt", score: 3 }],
      score: 3,
      totalScore: 3,
      respondedWith: "fake-shell",
    };
    await store.record(hit);
    const [stored] = await inner.list();
    expect(stored?.honeytoken?.id).toBe(made.record.id);
    expect(stored?.detections.some((d) => d.detector === "honeytoken" && d.certain === true)).toBe(true);
    expect(JSON.stringify(stored)).not.toContain(made.material["password"]!);
    expect(registry.get(made.record.id)?.uses).toBe(1);
  });

  it("leaves a hit without a token alone", () => {
    const registry = new MemoryHoneytokenRegistry();
    const hit = { body: "hello", headers: {}, path: "/", detections: [], score: 0, totalScore: 0 } as unknown as HoneypotHit;
    applyRegisteredToken(hit, registry, 15);
    expect(hit.honeytoken).toBeUndefined();
  });
});

describe("administration", () => {
  const defaults = { publicUrl: "https://files.example.com", urlPrefix: "/t/", dnsZone: "", databaseHost: "db.example.com" };

  it("creates through the admin path, logging only the fingerprint", async () => {
    const registry = new MemoryHoneytokenRegistry();
    const entries: Array<Record<string, unknown>> = [];
    const operatorLog = { record: (entry: Record<string, unknown>) => void entries.push(entry) };
    const admin = { registry, defaults, operatorLog: operatorLog as never };
    const created = await createHoneytoken(admin, parseCreateRequest({ kind: "aws", location: "repo/.env", owner: "sec" }), "alice");
    expect(created.honeytoken).not.toHaveProperty("value");
    expect(created.material["aws_access_key_id"]).toMatch(/^AKIA/);
    expect(JSON.stringify(entries)).not.toContain(created.material["aws_access_key_id"]!);
    expect(JSON.stringify(entries)).toContain(created.honeytoken.fingerprint);
    expect(entries[0]).toMatchObject({ actor: "alice", action: "honeytokens.create" });
    await retireHoneytoken(admin, created.honeytoken.id, "alice");
    expect(entries[1]).toMatchObject({ action: "honeytokens.retire" });
  });

  it("refuses request fields that would change where a token points", () => {
    expect(() => parseCreateRequest({ kind: "url", location: "x", publicUrl: "https://elsewhere.example" })).toThrow();
    expect(() => parseCreateRequest({ kind: "url", location: "x", databaseHost: "elsewhere.example" })).toThrow(/unknown field/);
    expect(() => parseCreateRequest({ kind: "ssh", location: "x" })).toThrow(/kind/);
  });

  it("fingerprints are stable, short and reveal nothing", () => {
    expect(tokenFingerprint("secret-value-123")).toBe(tokenFingerprint("secret-value-123"));
    expect(tokenFingerprint("secret-value-123")).toMatch(/^[0-9a-f]{12}$/);
  });
});
