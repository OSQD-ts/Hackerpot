import { generateKeyPairSync, randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { archiveCommand } from "../src/archive-cli.js";
import { createArchive } from "../src/archive/build.js";
import { archiveSigner, archiveVerifier, checkManifest, signManifest } from "../src/archive/format.js";
import { readChain, readRecords, selectSeqs } from "../src/archive/reader.js";
import { ArchiveService, archiveKeyring, manifestKey, type ArchiveServiceOptions } from "../src/archive/service.js";
import type { ObjectTarget, PutObjectOptions } from "../src/archive/targets.js";
import { HoldService } from "../src/holds/index.js";
import type { OperatorLog, OperatorLogEntry } from "../src/oplog.js";
import { parseConfig } from "../src/config/schema.js";
import { RecordCipher } from "../src/stores/cipher.js";
import { hit, portOf } from "./helpers.js";

/** An in-memory object store with a switch to make puts fail. */
function memoryTarget() {
  const objects = new Map<string, { body: Buffer; options: PutObjectOptions }>();
  const legalHolds = new Set<string>();
  const state = { failPuts: 0 };
  const target: ObjectTarget = {
    kind: "s3",
    endpoint: "http://127.0.0.1:1",
    describe: "memory",
    async put(key, body, options) {
      if (state.failPuts > 0) {
        state.failPuts -= 1;
        throw new Error("503 slow down");
      }
      objects.set(key, { body: Buffer.from(body), options });
    },
    async get(key) {
      return objects.get(key)?.body;
    },
    async list(prefix, limit) {
      return [...objects.keys()].filter((k) => k.startsWith(prefix)).sort().slice(0, limit);
    },
    async delete(key) {
      objects.delete(key);
    },
    async setLegalHold(key, on) {
      if (on) legalHolds.add(key);
      else legalHolds.delete(key);
    },
  };
  return { target, objects, legalHolds, state };
}

function ed25519() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(), publicPem: publicKey.export({ type: "spki", format: "pem" }).toString() };
}

function memoryLog() {
  const entries: Array<Omit<OperatorLogEntry, "hash" | "prev" | "seq" | "at">> = [];
  const log = { record: (entry: (typeof entries)[number]) => entries.push(entry) } as unknown as OperatorLog;
  return { log, entries };
}

let stampCounter = 0;
/** A rolled segment of the file store, written straight to disk. */
function segment(dir: string, hits: ReturnType<typeof hit>[], options: { gzip?: boolean; seal?: RecordCipher } = {}): string {
  stampCounter += 1;
  const name = `hits-2026-12-01T00-00-${String(stampCounter).padStart(2, "0")}-000Z.jsonl${options.gzip ? ".gz" : ""}`;
  const text = hits.map((h) => (options.seal ? options.seal.seal(JSON.stringify(h)) : JSON.stringify(h))).join("\n") + "\n";
  const path = join(dir, name);
  writeFileSync(path, options.gzip ? gzipSync(text) : text);
  return path;
}

function setup(overrides: Partial<ArchiveServiceOptions> = {}, cipher?: RecordCipher) {
  const dir = mkdtempSync(join(tmpdir(), "hp-archive-"));
  const keys = ed25519();
  const memory = memoryTarget();
  const keyring = archiveKeyring({ storeCipher: cipher, tenant: "default" });
  const errors: string[] = [];
  const options: ArchiveServiceOptions = {
    target: memory.target,
    prefix: "hackerpot/",
    sensor: { id: "s1", tenant: "default" },
    signer: archiveSigner(keys.privatePem),
    keyring,
    storeCipher: cipher,
    source: join(dir, "hits.jsonl"),
    statePath: join(dir, "state.json"),
    maxQueue: 100,
    maxAttempts: 3,
    retryBaseMs: 10,
    scanIntervalMs: 60_000,
    maxPendingSegments: 50,
    deleteLocal: false,
    expireAfterMs: 0,
    objectLegalHold: false,
    onError: (err) => errors.push(err.message),
    sleep: async () => {},
    ...overrides,
  };
  return { dir, keys, memory, keyring, errors, options, verifiers: [archiveVerifier(keys.publicPem)] };
}

describe("ArchiveService", () => {
  it("uploads each segment as an object and a signed manifest chained to the one before", async () => {
    const t = setup();
    segment(t.dir, [hit({ ip: "198.51.100.1", timestamp: "2026-12-01T00:00:01.000Z" }), hit({ ip: "198.51.100.2", timestamp: "2026-12-01T00:00:03.000Z" })]);
    segment(t.dir, [hit({ ip: "198.51.100.3" })], { gzip: true });
    const service = new ArchiveService(t.options);
    service.scan();
    await service.idle();
    const chain = await readChain(t.memory.target, "hackerpot/", "s1", t.verifiers);
    expect(chain.ok).toBe(true);
    expect(chain.entries.map((e) => e.manifest?.seq)).toEqual([1, 2]);
    const first = chain.entries[0]!.manifest!;
    expect(first.object).toMatchObject({ records: 2, first: "2026-12-01T00:00:01.000Z", last: "2026-12-01T00:00:03.000Z" });
    expect(first.encryption).toEqual({ mode: "none" });
    const records = await readRecords(t.memory.target, chain.entries[1]!.manifest!, t.keyring);
    expect(records.problem).toBeUndefined();
    expect(JSON.parse(records.lines[0]!).ip).toBe("198.51.100.3");
    expect(service.metricsText()).toMatch(/hackerpot_archive_uploaded_total 2/);
    expect(service.snapshot().lagSeconds).toBe(0);
    // A second scan uploads nothing again.
    service.scan();
    await service.idle();
    expect([...t.memory.objects.keys()].filter((k) => k.includes("/manifests/"))).toHaveLength(2);
    await service.close();
  });

  it("opens sealed lines and seals each object under its own data key", async () => {
    const cipher = new RecordCipher({ key: randomBytes(32) });
    const t = setup({}, cipher);
    segment(t.dir, [hit({ ip: "198.51.100.9" })], { seal: cipher });
    const service = new ArchiveService(t.options);
    service.scan();
    await service.idle();
    const chain = await readChain(t.memory.target, "hackerpot/", "s1", t.verifiers);
    const manifest = chain.entries[0]!.manifest!;
    expect(manifest.encryption.mode).toBe("key");
    const stored = t.memory.objects.get(manifest.object.key)!.body;
    expect(stored.subarray(0, 5).toString()).toBe("hpa1:");
    expect(stored.includes(Buffer.from("198.51.100.9"))).toBe(false);
    const records = await readRecords(t.memory.target, manifest, t.keyring);
    expect(JSON.parse(records.lines[0]!).ip).toBe("198.51.100.9");
    // Without the store key the object cannot be opened.
    const other = archiveKeyring({ storeCipher: new RecordCipher({ key: randomBytes(32) }), tenant: "default" });
    expect((await readRecords(t.memory.target, manifest, other)).problem).toMatch(/store key/);
  });

  it("reports a tampered object, a forged manifest and a gap in the chain", async () => {
    const t = setup();
    for (let i = 0; i < 3; i += 1) segment(t.dir, [hit({ ip: `198.51.100.${i}` })]);
    const service = new ArchiveService(t.options);
    service.scan();
    await service.idle();
    const chain = await readChain(t.memory.target, "hackerpot/", "s1", t.verifiers);
    const one = chain.entries[0]!.manifest!;
    const stored = t.memory.objects.get(one.object.key)!;
    stored.body[stored.body.length - 1]! ^= 1;
    expect((await readRecords(t.memory.target, one, t.keyring)).problem).toMatch(/SHA-256/);
    // A manifest re-signed with another key does not verify.
    const { signature: _drop, ...unsigned } = chain.entries[1]!.manifest!;
    t.memory.objects.get(manifestKey("hackerpot/", "s1", 2))!.body = signManifest(unsigned, archiveSigner(ed25519().privatePem));
    t.memory.objects.delete(manifestKey("hackerpot/", "s1", 3));
    segment(t.dir, [hit()]);
    service.scan();
    await service.idle();
    const again = await readChain(t.memory.target, "hackerpot/", "s1", t.verifiers);
    expect(again.ok).toBe(false);
    expect(again.entries[1]!.problems.join(" ")).toMatch(/signature|key/);
    expect(again.entries[2]!.problems.join(" ")).toMatch(/seq 4 follows 2/);
    expect(checkManifest(Buffer.from("not json"), t.verifiers).problem).toBeDefined();
  });

  it("retries a failed upload with backoff and counts the failures", async () => {
    const waits: number[] = [];
    const t = setup({ sleep: async (ms) => void waits.push(ms) });
    t.memory.state.failPuts = 2;
    segment(t.dir, [hit()]);
    const service = new ArchiveService(t.options);
    service.scan();
    await service.idle();
    expect(service.snapshot()).toMatchObject({ failed: 2, uploaded: 1 });
    expect(waits).toHaveLength(2);
    expect(waits[1]!).toBeGreaterThanOrEqual(waits[0]! * 1.5);
    expect(t.errors[0]).toMatch(/attempt 1 of 3 failed: 503/);
  });

  it("gives up after max_attempts and leaves the segment for the next scan", async () => {
    const t = setup();
    t.memory.state.failPuts = 99;
    segment(t.dir, [hit()]);
    const service = new ArchiveService(t.options);
    service.scan();
    await service.idle();
    expect(service.snapshot()).toMatchObject({ failed: 3, uploaded: 0, queue: 0 });
    t.memory.state.failPuts = 0;
    service.scan();
    await service.idle();
    expect(service.snapshot().uploaded).toBe(1);
  });

  it("counts a full queue as dropped and keeps segments past pruning up to max_pending_segments", async () => {
    const t = setup({ maxQueue: 1, maxPendingSegments: 1, sleep: () => new Promise(() => {}) });
    t.memory.state.failPuts = 99;
    const a = segment(t.dir, [hit()]);
    const b = segment(t.dir, [hit()]);
    const service = new ArchiveService(t.options);
    service.enqueue(a);
    service.enqueue(b);
    expect(service.snapshot().dropped).toBe(1);
    expect(service.retain(a)).toBe(false);
    expect(service.snapshot().lost).toBe(1);
    expect(t.errors.some((e) => /pruned before it could be uploaded/.test(e))).toBe(true);
  });

  it("recovers the chain head from the bucket when the state file is gone", async () => {
    const t = setup();
    segment(t.dir, [hit()]);
    const first = new ArchiveService(t.options);
    first.scan();
    await first.idle();
    await first.close();
    const fresh = setup();
    segment(fresh.dir, [hit()]);
    const second = new ArchiveService({ ...fresh.options, target: t.memory.target, signer: t.options.signer });
    await second.start();
    await second.idle();
    await second.close();
    const chain = await readChain(t.memory.target, "hackerpot/", "s1", t.verifiers);
    expect(chain.ok).toBe(true);
    expect(chain.entries).toHaveLength(2);
  });

  it("deletes the local copy after upload unless it is held", async () => {
    let heldPath = "";
    const t = setup({ deleteLocal: true, localHeld: async (path) => path === heldPath });
    const plain = segment(t.dir, [hit()]);
    heldPath = segment(t.dir, [hit({ ip: "198.51.100.77" })]);
    const service = new ArchiveService(t.options);
    service.scan();
    await service.idle();
    expect(service.snapshot().uploaded).toBe(2);
    expect(existsSync(plain)).toBe(false);
    expect(existsSync(heldPath)).toBe(true);
  });

  it("expires old objects but never a held one or a manifest, and logs the sweep", async () => {
    let now = Date.parse("2026-12-01T00:00:00Z");
    const holds = new HoldService({ path: "", now: () => now });
    const { log, entries } = memoryLog();
    const t = setup({ now: () => now, expireAfterMs: 86_400_000, holds, operatorLog: log });
    segment(t.dir, [hit({ ip: "198.51.100.10", timestamp: "2026-11-30T10:00:00.000Z" })]);
    segment(t.dir, [hit({ ip: "198.51.100.11", timestamp: "2026-11-30T11:00:00.000Z" })]);
    const service = new ArchiveService(t.options);
    service.scan();
    await service.idle();
    await holds.set({ reason: "matter 1", by: "counsel", ips: ["198.51.100.11"] });
    now += 2 * 86_400_000;
    expect(await service.expire()).toBe(1);
    const chain = await readChain(t.memory.target, "hackerpot/", "s1", t.verifiers);
    expect(chain.ok).toBe(true);
    expect((await readRecords(t.memory.target, chain.entries[0]!.manifest!, t.keyring)).missing).toBe(true);
    expect((await readRecords(t.memory.target, chain.entries[1]!.manifest!, t.keyring)).lines).toHaveLength(1);
    expect(entries.find((e) => e.action === "retention.sweep")).toMatchObject({ target: "archive", detail: { removedObjects: 1 } });
    expect(service.metricsText()).toMatch(/hackerpot_archive_expired_total 1/);
  });

  it("does not expire an object under write-once retention", async () => {
    let now = Date.parse("2026-12-01T00:00:00Z");
    const t = setup({ now: () => now, expireAfterMs: 86_400_000, writeOnce: { mode: "governance", days: 30 } });
    segment(t.dir, [hit()]);
    const service = new ArchiveService(t.options);
    service.scan();
    await service.idle();
    const put = [...t.memory.objects.values()][0]!;
    expect(put.options.retention?.mode).toBe("governance");
    now += 2 * 86_400_000;
    expect(await service.expire()).toBe(0);
    now += 40 * 86_400_000;
    expect(await service.expire()).toBe(1);
  });

  it("places and releases the vendor legal hold as holds are set and lifted", async () => {
    const cipher = new RecordCipher({ key: randomBytes(32) });
    const holds = new HoldService({ path: "" });
    const t = setup({ objectLegalHold: true, holds }, cipher);
    segment(t.dir, [hit({ ip: "198.51.100.20" })], { seal: cipher });
    segment(t.dir, [hit({ ip: "198.51.100.21" })], { seal: cipher });
    const service = new ArchiveService(t.options);
    service.scan();
    await service.idle();
    expect(t.memory.legalHolds.size).toBe(0);
    const hold = await holds.set({ reason: "matter 2", by: "counsel", ips: ["198.51.100.21"] });
    await service.syncLegalHolds();
    expect([...t.memory.legalHolds]).toEqual([expect.stringContaining("/objects/000000000002-")]);
    // A new segment under the hold is held as it is uploaded.
    segment(t.dir, [hit({ ip: "198.51.100.21" })], { seal: cipher });
    service.scan();
    await service.idle();
    expect(t.memory.legalHolds.size).toBe(2);
    holds.lift(hold.id, "counsel");
    await service.syncLegalHolds();
    expect(t.memory.legalHolds.size).toBe(0);
  });
});

describe("selectSeqs", () => {
  it("reads one seq, a range or all", () => {
    expect(selectSeqs("2", [1, 2, 3])).toEqual([2]);
    expect(selectSeqs("2-3", [1, 2, 3])).toEqual([2, 3]);
    expect(selectSeqs("all", [1, 2, 3])).toEqual([1, 2, 3]);
    expect(selectSeqs("x", [1])).toBeUndefined();
  });
});

describe("hackerpot archive (CLI), end to end over a local S3 fake", () => {
  it("lists, verifies, restores to a file and replays what the configured tier uploaded", async () => {
    const objects = new Map<string, Buffer>();
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const url = new URL(req.url ?? "/", "http://x");
        if (!String(req.headers.authorization ?? "").startsWith("AWS4-HMAC-SHA256 ")) return void res.writeHead(403).end();
        const path = decodeURIComponent(url.pathname);
        if (req.method === "PUT") {
          objects.set(path, Buffer.concat(chunks));
          return void res.writeHead(200).end();
        }
        if (url.searchParams.get("list-type") === "2") {
          const prefix = `/bucket/${url.searchParams.get("prefix") ?? ""}`;
          const keys = [...objects.keys()].filter((k) => k.startsWith(prefix)).map((k) => `<Contents><Key>${k.slice(8)}</Key></Contents>`);
          return void res.writeHead(200).end(`<ListBucketResult>${keys.join("")}</ListBucketResult>`);
        }
        const body = objects.get(path);
        if (body === undefined) return void res.writeHead(404).end();
        res.writeHead(200).end(body);
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const dir = mkdtempSync(join(tmpdir(), "hp-archive-cli-"));
      const keys = ed25519();
      const config = parseConfig(
        {
          store: { file: { path: join(dir, "hits.jsonl") } },
          archive: {
            enabled: true,
            provider: "s3",
            signing_key: keys.privatePem,
            s3: { bucket: "bucket", region: "us-east-1", endpoint: `http://127.0.0.1:${portOf(server)}`, path_style: true, access_key_id: "AKIDEXAMPLE", secret_access_key: "secret" },
          },
        },
        "<test>",
      );
      segment(dir, [hit({ ip: "198.51.100.30", path: "/.env" }), hit({ ip: "198.51.100.31", path: "/wp-login.php" })]);
      const service = createArchive(config)!;
      service.scan();
      await service.idle();
      await service.close();
      expect(service.snapshot().uploaded).toBe(1);

      const out: string[] = [];
      const err: string[] = [];
      const io = { out: (t: string) => void out.push(t), err: (t: string) => void err.push(t) };
      expect(await archiveCommand(config, ["list", "--json"], io)).toBe(0);
      expect(JSON.parse(out.join(""))[0]).toMatchObject({ seq: 1, records: 2, problems: [] });
      out.length = 0;
      expect(await archiveCommand(config, ["verify"], io)).toBe(0);
      expect(err.join("")).toMatch(/verified: 1 manifest\(s\) signed and chained, 2 record\(s\)/);
      const file = join(dir, "restored.jsonl");
      expect(await archiveCommand(config, ["restore", "all", "--out", file], io)).toBe(0);
      expect(readFileSync(file, "utf8").trim().split("\n")).toHaveLength(2);
      out.length = 0;
      expect(await archiveCommand(config, ["replay", "1", "--json"], io)).toBe(0);
      expect(out.join("")).toContain("198.51.100");
      // A changed object fails verification.
      const objectKey = [...objects.keys()].find((k) => k.includes("/objects/"))!;
      objects.get(objectKey)![0]! ^= 1;
      expect(await archiveCommand(config, ["verify"], io)).toBe(1);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});
