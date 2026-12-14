import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { backupCommand } from "../src/backup-cli.js";
import { createBackup, restoreBackup, type BackupRedis } from "../src/backup.js";
import { fileEncryption } from "../src/config/build.js";
import { parseConfig } from "../src/config/index.js";
import type { HackerpotConfig } from "../src/config/schema.js";
import { resolveConfigSecrets } from "../src/config/secrets.js";
import { FileOperatorLog, rotatedOperatorLogs, verifyOperatorLog } from "../src/oplog.js";
import { RecordCipher } from "../src/stores/cipher.js";
import { clearDataKeyCache } from "../src/stores/data-keys.js";

/**
 * Backup bundles: what goes in, that a sealed bundle hides its content, that restore verifies
 * every record, hash, count and the operator log chain before writing anything, that it is a
 * dry run without --yes, and that it moves existing files aside rather than deleting them.
 */

const root = mkdtempSync(join(tmpdir(), "hackerpot-backup-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const KEY = "a".repeat(64);
const OTHER_KEY = "b".repeat(64);

function site(name: string, extra: { key?: string; oldKeys?: string[]; redis?: boolean } = {}): HackerpotConfig {
  const dir = join(root, name);
  mkdirSync(dir, { recursive: true });
  return parseConfig(
    {
      store: {
        file: { path: join(dir, "hits.jsonl"), encrypt: true, key: extra.key ?? KEY, old_keys: extra.oldKeys ?? [] },
        ...(extra.redis ? { redis: { url: "redis://127.0.0.1:1" } } : {}),
      },
      triage: { enabled: true, store: "file", path: join(dir, "triage.jsonl") },
      honeytokens: { enabled: true, backend: "file", path: join(dir, "honeytokens.jsonl") },
      policy: { history: { store: "file", path: join(dir, "policy.jsonl") } },
      oplog: { enabled: true, path: join(dir, "oplog.jsonl") },
    },
    "<test>",
  );
}

function populate(config: HackerpotConfig): void {
  const cipher = new RecordCipher(fileEncryption(config)!);
  writeFileSync(config.triage.path, `${cipher.seal('{"op":"suppress","suppression":{"id":"s1"}}')}\n${cipher.seal('{"op":"put","record":{"target":"case-secret-note"}}')}\n`);
  writeFileSync(config.honeytokens.path, `${cipher.seal('{"id":"tok-1","value":"AKIAHONEYTOKENVALUE"}')}\n`);
  writeFileSync(config.policyChange.history.path, '{"seq":1,"policy":{}}\n');
  const log = new FileOperatorLog({ path: config.oplog.path });
  log.record({ actor: "alice", action: "policy.replace" });
  log.record({ actor: "bob", action: "config.reload" });
  writeFileSync(config.store.file.path, `${cipher.seal('{"ip":"203.0.113.7","path":"/.env"}')}\n`);
  // An archive, gzip-compressed, as the file store rolls them.
  writeFileSync(join(config.store.file.path, "..", "hits-2026-11-01T00-00-00-000Z.jsonl.gz"), gzipSync(`${cipher.seal('{"ip":"198.51.100.9"}')}\n`));
}

class FakeRedis implements BackupRedis {
  readonly data = new Map<string, { payload: Buffer; ttl: number }>();
  async scan(cursor: string, _m: "MATCH", pattern: string): Promise<[string, string[]]> {
    const prefix = pattern.replace(/\*$/, "").replace(/\\(.)/g, "$1");
    const keys = [...this.data.keys()].filter((key) => key.startsWith(prefix));
    // Two pages, and one key returned twice, as SCAN may.
    return cursor === "0" ? ["1", keys.slice(0, 1)] : ["0", [...keys.slice(0, 1), ...keys.slice(1)]];
  }
  async dumpBuffer(key: string): Promise<Buffer | null> {
    return this.data.get(key)?.payload ?? null;
  }
  async pttl(key: string): Promise<number> {
    return this.data.get(key)?.ttl ?? -2;
  }
  async restore(key: string, ttl: number, payload: Buffer): Promise<unknown> {
    this.data.set(key, { payload, ttl: ttl === 0 ? -1 : ttl });
    return "OK";
  }
  async exists(...keys: string[]): Promise<number> {
    return keys.filter((key) => this.data.has(key)).length;
  }
}

describe("backup create", () => {
  it("bundles every part, sealed with a data key of its own", async () => {
    const config = site("create");
    populate(config);
    const out = join(root, "create.bundle.jsonl");
    const notes: string[] = [];
    const result = await createBackup(config, out, { note: (m) => notes.push(m) });
    expect(result.header.encryption.mode).toBe("key");
    expect(Object.keys(result.manifest.parts).sort()).toEqual(["honeytokens", "oplog", "policy-history", "triage"]);
    expect(result.manifest.parts.oplog?.records).toBe(2);
    expect(result.manifest.oplog).toMatchObject({ ok: true, entries: 2 });
    const text = readFileSync(out, "utf8");
    // Nothing captured or planted is readable in the bundle.
    for (const secret of ["AKIAHONEYTOKENVALUE", "case-secret-note", "alice", "policy.replace"]) expect(text).not.toContain(secret);
    expect(text.split("\n").filter(Boolean).slice(1).every((line) => line.startsWith("hpe1:"))).toBe(true);
    await expect(createBackup(config, out)).rejects.toThrow("already exists");
  });

  it("includes the hit store with --hits, archives and all, opened from the store key", async () => {
    const config = site("hits");
    populate(config);
    const out = join(root, "hits.bundle.jsonl.gz");
    const result = await createBackup(config, out, { hits: true });
    expect(result.manifest.parts.hits?.records).toBe(2);
  });

  it("dumps the Redis keys under the prefix, leaving hits and scores out unless asked", async () => {
    const config = site("redis", { redis: true });
    const redis = new FakeRedis();
    redis.data.set("hackerpot:triage:records", { payload: Buffer.from("rdb-1"), ttl: -1 });
    redis.data.set("hackerpot:policy:versions", { payload: Buffer.from("rdb-2"), ttl: 5000 });
    redis.data.set("hackerpot:hits", { payload: Buffer.from("rdb-3"), ttl: -1 });
    redis.data.set("hackerpot:score:203.0.113.7", { payload: Buffer.from("rdb-4"), ttl: -1 });
    redis.data.set("other:key", { payload: Buffer.from("rdb-5"), ttl: -1 });
    const out = join(root, "redis.bundle.jsonl");
    const result = await createBackup(config, out, { redis });
    expect(result.manifest.parts.redis?.records).toBe(2);
    const withHits = await createBackup(config, join(root, "redis-hits.bundle.jsonl"), { redis, hits: true });
    expect(withHits.manifest.parts.redis?.records).toBe(4);

    // Restored into an empty Redis, with the TTL kept.
    const target = new FakeRedis();
    const dry = await restoreBackup(config, out, { redis: target });
    expect(dry.dryRun).toBe(true);
    expect(target.data.size).toBe(0);
    await restoreBackup(config, out, { redis: target, yes: true });
    expect([...target.data.keys()].sort()).toEqual(["hackerpot:policy:versions", "hackerpot:triage:records"]);
    expect(target.data.get("hackerpot:policy:versions")?.ttl).toBe(5000);
    // A second dry run sees the keys are there now.
    const again = await restoreBackup(config, out, { redis: target });
    expect(again.parts.find((part) => part.part === "redis")).toMatchObject({ nonEmpty: true });
  });
});

describe("backup restore", () => {
  it("verifies and reports without writing, then restores re-sealed under the key in force now", async () => {
    const source = site("src");
    populate(source);
    const out = join(root, "restore.bundle.jsonl");
    await createBackup(source, out, { hits: true });

    // A new installation with a new key, the old one kept to open the bundle's key.
    const target = site("dst", { key: OTHER_KEY, oldKeys: [KEY] });
    const dry = await restoreBackup(target, out);
    expect(dry.dryRun).toBe(true);
    expect(dry.verified).toBe(true);
    expect(existsSync(target.triage.path)).toBe(false);

    const report = await restoreBackup(target, out, { yes: true });
    expect(report.parts.every((part) => part.restored)).toBe(true);
    const cipher = new RecordCipher(fileEncryption(target)!);
    const triage = readFileSync(target.triage.path, "utf8").trim().split("\n");
    expect(triage.every((line) => RecordCipher.keyIdOf(line) === cipher.keyId)).toBe(true);
    expect(cipher.open(triage[1]!)).toContain("case-secret-note");
    expect(readFileSync(target.policyChange.history.path, "utf8")).toBe('{"seq":1,"policy":{}}\n');
    expect(verifyOperatorLog([...rotatedOperatorLogs(target.oplog.path), target.oplog.path])).toMatchObject({ ok: true, entries: 2 });
    expect(readdirSync(join(root, "dst")).some((name) => name === "hits-2026-11-01T00-00-00-000Z.jsonl.gz")).toBe(true);

    // Restoring again over data that is there now moves it aside, never deletes it.
    const second = await restoreBackup(target, out, { yes: true, now: () => new Date("2026-12-01T10:00:00Z") });
    expect(second.parts.find((part) => part.part === "triage")?.nonEmpty).toBe(true);
    expect(second.movedAside).toContain(`${target.triage.path}.pre-restore-20261201T100000Z`);
    expect(existsSync(`${target.triage.path}.pre-restore-20261201T100000Z`)).toBe(true);
  });

  it("carries the operator log's time-stamp anchors, outside the chain check", async () => {
    const source = site("anchors-src");
    populate(source);
    const anchorLine = '{"seq":2,"hash":"00","token":"MIIB"}';
    writeFileSync(`${source.oplog.path}.anchors`, `${anchorLine}\n`);
    const out = join(root, "anchors.bundle.jsonl");
    const created = await createBackup(source, out);
    expect(created.manifest.oplog).toMatchObject({ ok: true, entries: 2 });
    expect(created.manifest.parts.oplog?.records).toBe(3);

    const target = site("anchors-dst");
    const report = await restoreBackup(target, out, { yes: true });
    expect(report.verified).toBe(true);
    expect(readFileSync(`${target.oplog.path}.anchors`, "utf8")).toBe(`${anchorLine}\n`);
    expect(verifyOperatorLog([...rotatedOperatorLogs(target.oplog.path), target.oplog.path])).toMatchObject({ ok: true, entries: 2 });
  });

  it("refuses a bundle whose key it does not hold", async () => {
    const source = site("nokey-src");
    populate(source);
    const out = join(root, "nokey.bundle.jsonl");
    await createBackup(source, out);
    await expect(restoreBackup(site("nokey-dst", { key: OTHER_KEY }), out)).rejects.toThrow("neither [store.file] key nor in old_keys");
  });

  it("refuses an altered, shortened or re-headed bundle", async () => {
    const config = site("tamper");
    populate(config);
    const out = join(root, "tamper.bundle.jsonl");
    await createBackup(config, out);
    const lines = readFileSync(out, "utf8").trim().split("\n");
    const write = (name: string, content: string[]): string => {
      const path = join(root, name);
      writeFileSync(path, `${content.join("\n")}\n`);
      return path;
    };
    const flipped = [...lines];
    flipped[2] = `${flipped[2]!.slice(0, -6)}AAAAA=`;
    await expect(restoreBackup(config, write("t1", flipped))).rejects.toThrow("cannot be opened with the bundle's key");
    await expect(restoreBackup(config, write("t2", [...lines.slice(0, 2), ...lines.slice(3)]))).rejects.toThrow("does not match the manifest");
    await expect(restoreBackup(config, write("t3", lines.slice(0, -1)))).rejects.toThrow("has no manifest");
    const header = JSON.parse(lines[0]!) as Record<string, unknown>;
    await expect(restoreBackup(config, write("t4", [JSON.stringify({ ...header, created: "2020-01-01T00:00:00.000Z" }), ...lines.slice(1)]))).rejects.toThrow("header does not match");
  });

  it("refuses a plain bundle whose operator log no longer verifies", async () => {
    const config = site("plain");
    populate(config);
    const out = join(root, "plain.bundle.jsonl");
    const result = await createBackup(config, out, { plain: true });
    expect(result.header.encryption.mode).toBe("none");
    // Edit an oplog entry and recompute the part hash, as an editor would: the chain still catches it.
    const lines = readFileSync(out, "utf8").trim().split("\n");
    const { createHash } = await import("node:crypto");
    const records = lines.slice(1, -1).map((line) => JSON.parse(line) as { p: string; d: string });
    const target = records.find((r) => r.p === "oplog" && r.d.includes("alice"))!;
    target.d = target.d.replace("alice", "mallory");
    const manifest = JSON.parse(lines.at(-1)!) as { parts: Record<string, { records: number; sha256: string }> };
    const hash = createHash("sha256");
    for (const record of records.filter((r) => r.p === "oplog")) hash.update(`${JSON.stringify(record)}\n`);
    manifest.parts["oplog"]!.sha256 = hash.digest("hex");
    const edited = join(root, "plain-edited.jsonl");
    writeFileSync(edited, `${[lines[0], ...records.map((r) => JSON.stringify(r)), JSON.stringify(manifest)].join("\n")}\n`);
    await expect(restoreBackup(config, edited)).rejects.toThrow("operator log in the bundle does not verify");
  });

  it("wraps the bundle's key with the key service when [store.file] kms is set", async () => {
    clearDataKeyCache();
    const keys = new Map<string, string>();
    const server: Server = createServer((req, res) => {
      let body = "";
      req.on("data", (chunk: Buffer) => (body += chunk.toString()));
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/json" });
        if (req.url === "/v1/transit/datakey/plaintext/hp") {
          const plain = Buffer.alloc(32, keys.size + 1).toString("base64");
          const handle = `vault:v1:${keys.size}`;
          keys.set(handle, plain);
          res.end(JSON.stringify({ data: { plaintext: plain, ciphertext: handle } }));
        } else {
          res.end(JSON.stringify({ data: { plaintext: keys.get((JSON.parse(body) as { ciphertext: string }).ciphertext) } }));
        }
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const dir = join(root, "kms");
      mkdirSync(dir, { recursive: true });
      const written = parseConfig(
        {
          store: { file: { path: join(dir, "hits.jsonl"), encrypt: true, kms: "vault-transit:transit/hp" } },
          oplog: { enabled: true, path: join(dir, "oplog.jsonl") },
          secrets: { vault: { address: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, token: "t" } },
        },
        "<test>",
      );
      const config = (await resolveConfigSecrets(written, { env: {} })).config;
      new FileOperatorLog({ path: config.oplog.path }).record({ actor: "alice", action: "service.start" });
      const out = join(root, "kms.bundle.jsonl");
      const result = await createBackup(config, out);
      expect(result.header.encryption).toMatchObject({ mode: "kms", kms: "vault-transit:transit/hp", context: { purpose: "hackerpot-backup" } });
      clearDataKeyCache();
      expect((await restoreBackup(config, out)).verified).toBe(true);
    } finally {
      server.close();
    }
  });
});

describe("backup state files", () => {
  /** A site with every feature that keeps a state file switched on and pointed into its directory. */
  function stateful(name: string, extra: { key?: string; oldKeys?: string[] } = {}): HackerpotConfig {
    const config = site(name, extra);
    const dir = join(root, name);
    return {
      ...config,
      blockpush: { ...config.blockpush, enabled: true, statePath: join(dir, "blockpush.json") },
      kits: { ...config.kits, enabled: true, dir: join(dir, "kits") },
      playbooks: { ...config.playbooks, enabled: true, statePath: join(dir, "playbooks.json") },
      holds: { ...config.holds, enabled: true, path: join(dir, "holds.json") },
      changeControl: { ...config.changeControl, enabled: true, statePath: join(dir, "change-control.json") },
      access: { ...config.access, enabled: true, statePath: join(dir, "access.json") },
      archive: { ...config.archive, enabled: true, statePath: "" },
      dashboard: { ...config.dashboard, scim: { ...config.dashboard.scim, enabled: true, store: "file", path: join(dir, "scim.json") } },
    };
  }
  /** Each state file's contents: multi-line, no final newline, and a kit file that is not text. */
  function stateFiles(config: HackerpotConfig): Map<string, Buffer> {
    const kit = join(config.kits.dir, "internal-wiki", "1.0.0");
    return new Map<string, Buffer>([
      [`${config.store.file.path}.scores.json`, Buffer.from('{"203.0.113.7":40}')],
      [config.blockpush.statePath, Buffer.from('{"version":1,\n  "connectors":{}}\n')],
      [join(config.kits.dir, "kits.json"), Buffer.from('{\n  "format": 1,\n  "kits": {}\n}\n')],
      [join(kit, "kit.toml"), Buffer.from('name = "internal-wiki"\r\nversion = "1.0.0"\r\n')],
      [join(kit, "assets", "logo.png"), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0a, 0x00, 0xff, 0x0d])],
      [config.playbooks.statePath, Buffer.from('{"runs":[]}')],
      [config.holds.path, Buffer.from('{\n  "format": 1,\n  "holds": []\n}\n')],
      [config.changeControl.statePath, Buffer.from('{"approved":{"secrets":"vault-token-SECRETVALUE"}}\n')],
      [config.access.statePath, Buffer.from('{"version":1,"grants":[]}\n')],
      [`${config.store.file.path}.archive.json`, Buffer.from('{"stored":{}}\n')],
      [config.dashboard.scim.path, Buffer.from('{"version":1,"users":[],"groups":[]}\n')],
    ]);
  }
  function write(files: Map<string, Buffer>): void {
    for (const [path, data] of files) {
      mkdirSync(join(path, ".."), { recursive: true });
      writeFileSync(path, data);
    }
  }

  it("carries every state file byte for byte, the kit store as a directory, and puts each where the target config says", async () => {
    const source = stateful("state-src");
    populate(source);
    write(stateFiles(source));
    // Neither a staging directory nor a write in progress is part of the store.
    mkdirSync(join(source.kits.dir, "internal-wiki", ".staging-abcd"), { recursive: true });
    writeFileSync(join(source.kits.dir, "internal-wiki", ".staging-abcd", "kit.toml"), "half");
    writeFileSync(join(source.kits.dir, "kits.json.1234abcd.tmp"), "{");
    const out = join(root, "state.bundle.jsonl");
    const result = await createBackup(source, out, { hits: true });
    expect(result.manifest.parts).toMatchObject({ scores: { records: 1 }, blockpush: { records: 1 }, kits: { records: 3 }, playbooks: { records: 1 }, holds: { records: 1 }, "change-control": { records: 1 }, access: { records: 1 }, archive: { records: 1 }, scim: { records: 1 } });
    // Sealed: the approved secret in the change-control state is not readable in the bundle.
    expect(readFileSync(out, "utf8")).not.toContain("SECRETVALUE");
    expect(readFileSync(out, "utf8")).not.toContain(Buffer.from('{"approved"').toString("base64").slice(0, 12));

    const target = stateful("state-dst", { key: OTHER_KEY, oldKeys: [KEY] });
    const dry = await restoreBackup(target, out);
    expect(dry.parts.find((part) => part.part === "holds")).toMatchObject({ target: target.holds.path, nonEmpty: false, restored: false });
    const report = await restoreBackup(target, out, { yes: true });
    expect(report.parts.filter((part) => !part.restored)).toEqual([]);
    const sourceFiles = stateFiles(source);
    const targetFiles = [...stateFiles(target).keys()];
    [...sourceFiles.values()].forEach((data, i) => expect(readFileSync(targetFiles[i]!).equals(data)).toBe(true));
    expect(readdirSync(join(target.kits.dir, "internal-wiki")).sort()).toEqual(["1.0.0"]);
    expect(readdirSync(target.kits.dir).sort()).toEqual(["internal-wiki", "kits.json"]);

    // Again over what is there now: reported non-empty, each file and the kit store moved aside whole.
    const again = await restoreBackup(target, out);
    expect(again.parts.filter((part) => ["kits", "holds", "change-control", "scores"].includes(part.part)).every((part) => part.nonEmpty)).toBe(true);
    const second = await restoreBackup(target, out, { yes: true, now: () => new Date("2026-12-14T10:00:00Z") });
    expect(second.movedAside).toEqual(expect.arrayContaining([`${target.kits.dir}.pre-restore-20261214T100000Z`, `${target.holds.path}.pre-restore-20261214T100000Z`]));
    expect(readFileSync(join(`${target.kits.dir}.pre-restore-20261214T100000Z`, "internal-wiki", "1.0.0", "kit.toml")).equals(sourceFiles.get(join(source.kits.dir, "internal-wiki", "1.0.0", "kit.toml"))!)).toBe(true);
    expect(readdirSync(join(root, "state-dst")).some((name) => name.includes(".restore-"))).toBe(false);
  });

  it("leaves a feature's state out when it is off, and the score checkpoint out without --hits", async () => {
    const source = stateful("state-off");
    write(stateFiles(source));
    const off = { ...source, holds: { ...source.holds, enabled: false }, kits: { ...source.kits, enabled: false } };
    const result = await createBackup(off, join(root, "state-off.bundle.jsonl"));
    expect(result.manifest.parts.holds).toBeUndefined();
    expect(result.manifest.parts.kits).toBeUndefined();
    expect(result.manifest.parts.scores).toBeUndefined();
    expect(result.manifest.parts.blockpush?.records).toBe(1);
    // Restored into a config that has the feature off: named and skipped.
    const report = await restoreBackup({ ...source, blockpush: { ...source.blockpush, enabled: false } }, join(root, "state-off.bundle.jsonl"));
    expect(report.parts.find((part) => part.part === "blockpush")).toMatchObject({ target: undefined, note: expect.stringContaining("skipped") });
  });

  it("refuses a kit path that would climb out of the store", async () => {
    const source = stateful("state-unsafe");
    write(stateFiles(source));
    const out = join(root, "state-unsafe.bundle.jsonl");
    await createBackup(source, out, { plain: true });
    const lines = readFileSync(out, "utf8").trim().split("\n");
    const at = lines.findIndex((line) => line.includes('"p":"kits"') && line.includes("kit.toml"));
    writeFileSync(out, `${lines.map((line, i) => (i === at ? line.replace(/"n":"[^"]+"/, '"n":"../../escape.toml"') : line)).join("\n")}\n`);
    await expect(restoreBackup(source, out)).rejects.toThrow("unsafe file path");
  });

  it("merges the wrapped data keys: this installation's stay current, the bundle's are added as retired", async () => {
    const entry = (id: string, state: "current" | "retired") => ({ id, tenant: "", state, created: "2026-12-01T00:00:00.000Z", kms: "aws-kms:arn:aws:kms:eu-west-1:1:key/k", wrapped: Buffer.from(id).toString("base64"), context: { purpose: "hackerpot-file-store" } });
    const withKms = (name: string): HackerpotConfig => {
      const config = site(name);
      return { ...config, store: { ...config.store, file: { ...config.store.file, kms: "aws-kms:arn:aws:kms:eu-west-1:1:key/k", kmsKeyFile: join(root, name, "keys.json") } } };
    };
    const source = withKms("keys-src");
    const bundled = `${JSON.stringify({ format: "hackerpot-data-keys/1", keys: [entry("OLDKEY01", "retired"), entry("SRCKEY01", "current")] }, null, 2)}\n`;
    writeFileSync(source.store.file.kmsKeyFile, bundled);
    const out = join(root, "keys.bundle.jsonl");
    const result = await createBackup(source, out, { plain: true });
    expect(result.manifest.parts["data-keys"]?.records).toBe(1);

    // No key file at the target: the bundle's goes back as it was.
    const fresh = withKms("keys-fresh");
    await restoreBackup(fresh, out, { yes: true });
    expect(readFileSync(fresh.store.file.kmsKeyFile, "utf8")).toBe(bundled);

    // A key file there: kept, the bundle's entries added, its current one retired.
    const target = withKms("keys-dst");
    writeFileSync(target.store.file.kmsKeyFile, JSON.stringify({ format: "hackerpot-data-keys/1", keys: [entry("DSTKEY01", "current"), entry("OLDKEY01", "retired")] }));
    const dry = await restoreBackup(target, out);
    expect(dry.parts.find((part) => part.part === "data-keys")).toMatchObject({ nonEmpty: true, note: expect.stringContaining("merged") });
    await restoreBackup(target, out, { yes: true });
    const merged = JSON.parse(readFileSync(target.store.file.kmsKeyFile, "utf8")) as { keys: Array<{ id: string; state: string }> };
    expect(merged.keys.map((key) => [key.id, key.state])).toEqual([
      ["DSTKEY01", "current"],
      ["OLDKEY01", "retired"],
      ["SRCKEY01", "retired"],
    ]);
  });
});

describe("hackerpot backup", () => {
  afterEach(() => clearDataKeyCache());
  it("creates, then dry-runs a restore with exit 1 and a report on stdout", async () => {
    const config = site("cli");
    populate(config);
    const out = join(root, "cli.bundle.jsonl");
    const io = { out: [] as string[], err: [] as string[] };
    const sink = { out: (t: string) => void io.out.push(t), err: (t: string) => void io.err.push(t) };
    expect(await backupCommand(config, ["create", "--out", out], sink)).toBe(0);
    expect(JSON.parse(io.out.join(""))).toMatchObject({ encryption: "key", parts: { triage: { records: 2 } } });
    io.out.length = 0;
    expect(await backupCommand(config, ["restore", out], sink)).toBe(1);
    expect(JSON.parse(io.out.join(""))).toMatchObject({ verified: true, dryRun: true });
    expect(io.err.join("")).toContain("would replace data that is there now");
    await expect(backupCommand(config, ["create"], sink)).rejects.toThrow("--out <file> is required");
  });
});
