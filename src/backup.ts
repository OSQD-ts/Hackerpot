/**
 * Backup and restore of what a HackerPot installation keeps: `hackerpot backup create` and
 * `hackerpot backup restore`.
 *
 * A volume snapshot already copies the files, but it cannot answer the questions a restore
 * drill asks: is every part there, has anything changed since it was taken, does the operator
 * log still verify, and can it be read with the keys this installation has now? So a backup is
 * a bundle with a manifest. One JSON Lines file (gzip when the name ends in `.gz`):
 *
 *     {"format":"hackerpot-backup/1", "created":…, "encryption":{…}, …}   header, never sealed
 *     <record>                                                             one per line
 *     …
 *     <manifest record>                                                    counts and SHA-256 per part
 *
 * A record is `{"p":<part>,"f":<file suffix>,"d":<line>}` for a file's line, or
 * `{"p":"redis","k":<key>,"t":<ttl ms>,"d":<base64 DUMP>}`. The parts are the honeytoken
 * registry, triage records and suppressions, the policy history, the operator log and every
 * file it rotated, the Redis keys under the store's prefix, and, with `--hits`, the file store's
 * live file and archives (and the hit and score keys in Redis). Elasticsearch is left to its
 * snapshot API and PostgreSQL to pg_dump, each of which does this better than any client can.
 *
 * The state files of the other features are parts too, each only when its feature is on and
 * keeps its state in a file: the score checkpoint (with `--hits`, since it pairs with the live
 * segment), block push, the deception kit store (every file under `[kits] dir`), playbook runs,
 * legal holds, change control, access grants, the archive tier, a file-backed SCIM directory and
 * the wrapped data keys. These are written whole, not by line: `{"p":<part>,"d":<base64>}` (a
 * kit file adds `"n":<path relative to the kit store>`), so a restored file is the same bytes.
 *
 * Lines sealed with the store key are written *opened*: a backup that needed the key in force
 * on the day it was taken would stop opening after the next rotation. Instead the whole bundle
 * is sealed with a data key of its own (AES-256-GCM per record, the `hpe1:` format of
 * `stores/cipher.ts`), and that key is wrapped in the header, by the key service when
 * `[store.file] kms` is set or with the store key otherwise. Encryption is on whenever the store
 * has a key; `--plain` turns it off on purpose and says so.
 *
 * The manifest holds, per part, the number of records and the SHA-256 over their plain JSON,
 * plus the SHA-256 of the header line and the config hash. In a sealed bundle every record
 * (manifest included) is authenticated, so an edit, a removal or a swapped header is refused;
 * a plain bundle's hashes catch damage, not an editor who recomputes them.
 *
 * Restore is a dry run unless `--yes` is given: it verifies the header, every record, every
 * hash and count, and the operator log's chain, and reports what it would replace. With `--yes`
 * it writes each part beside its target first, re-sealed with the store key in force now, and
 * only then moves the existing file aside (`<file>.pre-restore-<time>`, never deleted) and the
 * new one into place. The kit store is restored as a directory, moved aside whole the same way;
 * the wrapped data keys are merged rather than replaced (see {@link mergeDataKeys}).
 */
import { createHash, randomBytes } from "node:crypto";
import { createReadStream, createWriteStream, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { finished } from "node:stream/promises";
import { createGunzip, createGzip } from "node:zlib";
import type { Redis } from "ioredis";
import { effectiveFilePath, effectiveRedisPrefix, fileEncryption } from "./config/build.js";
import { ConfigError } from "./config/reader.js";
import type { HackerpotConfig } from "./config/schema.js";
import { SecretResolver } from "./config/secrets.js";
import { hashOperatorEntry, rotatedOperatorLogs, type OperatorLogEntry } from "./oplog.js";
import { anchorsPathFor } from "./oplog-anchor.js";
import { KeyService, type WrappedDataKey } from "./secrets/kms.js";
import { configHash } from "./sensor.js";
import { listArchives } from "./stores/archive.js";
import { fileKeyId, RecordCipher } from "./stores/cipher.js";
import { DATA_KEY_FILE_FORMAT, dataKeyContext, dataKeyFilePath, MAX_DATA_KEYS, readDataKeyFile, unwrapDataKey, type DataKeyEntry, type DataKeyFile } from "./stores/data-keys.js";
import { forEachLine } from "./stores/rewrite.js";
import { VERSION } from "./version.js";

/**
 * The first field of a backup's header line.
 * @experimental
 */
export const BACKUP_FORMAT = "hackerpot-backup/1";

/**
 * Most Redis keys one backup copies. Past it the backup is refused rather than cut short: a
 * backup that silently left keys out would pass a restore drill and fail the real restore.
 * @experimental
 */
export const MAX_BACKUP_REDIS_KEYS = 100_000;

/**
 * Most bytes of Redis `DUMP` payload one backup copies, for the same reason.
 * @experimental
 */
export const MAX_BACKUP_REDIS_BYTES = 256 * 1024 * 1024;

/** Longest record line restore reads. The longest file line is a hit with a 64 KB body. */
const MAX_RECORD_CHARS = 64 * 1024 * 1024;

/**
 * Largest state file one backup copies, and the most files of the kit store. Past either the
 * backup is refused rather than cut short, like the Redis limits.
 * @experimental
 */
export const MAX_BACKUP_STATE_BYTES = 32 * 1024 * 1024;
const MAX_BACKUP_KIT_FILES = 10_000;

/**
 * The state files a bundle can hold, each copied whole.
 * @experimental
 */
export type BackupStatePart = "scores" | "blockpush" | "kits" | "playbooks" | "holds" | "change-control" | "access" | "archive" | "scim" | "data-keys";

/**
 * The parts a bundle can hold.
 * @experimental
 */
export type BackupPart = "honeytokens" | "triage" | "policy-history" | "oplog" | "hits" | "redis" | BackupStatePart;

type LinePart = "honeytokens" | "triage" | "policy-history" | "oplog" | "hits";
const FILE_PARTS: readonly LinePart[] = ["honeytokens", "triage", "policy-history", "oplog", "hits"];
const STATE_PARTS: readonly BackupStatePart[] = ["scores", "blockpush", "kits", "playbooks", "holds", "change-control", "access", "archive", "scim", "data-keys"];
const isStatePart = (part: string): part is BackupStatePart => (STATE_PARTS as readonly string[]).includes(part);

/**
 * The header line. Nothing in it is secret: a wrapped key is useless without what wrapped it.
 * @experimental
 */
export interface BackupHeader {
  format: typeof BACKUP_FORMAT;
  created: string;
  version: string;
  configHash: string;
  sensor: { id: string; tenant: string };
  /** `none`; `key`: the data key sealed with the store key; `kms`: wrapped by the key service. */
  encryption: { mode: "none" } | { mode: "key"; keyId: string; storeKeyId: string; sealed: string } | ({ mode: "kms"; keyId: string } & WrappedDataKey);
}

/**
 * One part's line in the manifest.
 * @experimental
 */
export interface BackupPartSummary {
  records: number;
  /** SHA-256 over each record's plain JSON followed by a newline, in order. */
  sha256: string;
}

/**
 * The last record.
 * @experimental
 */
export interface BackupManifest {
  p: "manifest";
  header: string;
  parts: Partial<Record<BackupPart, BackupPartSummary>>;
  /** The operator log's chain as it was when backed up. */
  oplog?: { ok: boolean; entries: number; head: string | undefined; anchor: string | undefined; problem?: string };
  /** Parts that were configured but could not be copied, with the reason. */
  skipped: Array<{ part: string; reason: string }>;
}

interface FileRecord {
  p: LinePart;
  f: string;
  d: string;
}
interface StateRecord {
  p: BackupStatePart;
  /** A kit store file's path relative to `[kits] dir`; absent for the single-file parts. */
  n?: string;
  /** The whole file, base64. */
  d: string;
}
interface RedisRecord {
  p: "redis";
  k: string;
  t: number;
  d: string;
}
type BackupRecord = FileRecord | StateRecord | RedisRecord | BackupManifest;

/** @experimental */
export interface BackupOptions {
  /** Include the hit store: the file store's segments and the hit and score keys in Redis. */
  hits?: boolean;
  /** Write the bundle unencrypted even though the store has a key. */
  plain?: boolean;
  /** A Redis connection to dump. Built from `[store.redis]` when absent and the store is enabled. */
  redis?: BackupRedis | undefined;
  /** The key service, for a KMS-wrapped bundle. Built from `[secrets]` when absent. */
  keys?: KeyService;
  /** Told what is skipped or worth knowing. */
  note?: (message: string) => void;
  now?: () => Date;
}

/**
 * The slice of an ioredis client backup and restore use.
 * @experimental
 */
export interface BackupRedis {
  scan(cursor: string, match: "MATCH", pattern: string, count: "COUNT", n: number): Promise<[string, string[]]>;
  dumpBuffer(key: string): Promise<Buffer | null>;
  pttl(key: string): Promise<number>;
  restore(key: string, ttl: number, payload: Buffer, replace: "REPLACE"): Promise<unknown>;
  exists(...keys: string[]): Promise<number>;
}

/** @experimental */
export interface BackupResult {
  path: string;
  header: BackupHeader;
  manifest: BackupManifest;
}

/**
 * Where each state part lives in this config, or undefined when its feature is off or does not
 * keep its state in a file here. `kits` is the store's directory.
 */
function stateTargets(config: HackerpotConfig): Partial<Record<BackupStatePart, string>> {
  const out: Partial<Record<BackupStatePart, string>> = {};
  const hits = config.store.file.enabled ? effectiveFilePath(config) : "";
  // `<path>.scores.json`, as stores/file.ts names its checkpoint.
  if (hits !== "") out.scores = `${hits}.scores.json`;
  if (config.blockpush.enabled && config.blockpush.statePath !== "") out.blockpush = config.blockpush.statePath;
  if (config.kits.enabled && config.kits.dir !== "") out.kits = config.kits.dir;
  if (config.playbooks.enabled && config.playbooks.statePath !== "") out.playbooks = config.playbooks.statePath;
  if (config.holds.enabled && config.holds.path !== "") out.holds = config.holds.path;
  if (config.changeControl.enabled && config.changeControl.statePath !== "") out["change-control"] = config.changeControl.statePath;
  if (config.access.enabled && config.access.statePath !== "") out.access = config.access.statePath;
  // archiveStatePath (archive/build.ts), without pulling the providers in.
  if (config.archive.enabled && (config.archive.statePath !== "" || hits !== "")) out.archive = config.archive.statePath !== "" ? config.archive.statePath : `${hits}.archive.json`;
  if (config.dashboard.scim.enabled && config.dashboard.scim.store === "file" && config.dashboard.scim.path !== "") out.scim = config.dashboard.scim.path;
  if (config.store.file.kms !== "") {
    try {
      out["data-keys"] = dataKeyFilePath(config);
    } catch {
      // Neither kms_key_file nor path: the store refuses to start, so there is nothing to copy.
    }
  }
  return out;
}

/** The kit store's files, relative to it, sorted: what `readPackSource` would read, plus `kits.json`. */
function kitFiles(dir: string): Array<{ path: string; rel: string }> {
  const out: Array<{ path: string; rel: string }> = [];
  const walk = (at: string, prefix: string): void => {
    for (const name of readdirSync(at).sort()) {
      // Dot entries are staging directories and hidden files; `.tmp` a write in progress.
      if (name.startsWith(".") || name.endsWith(".tmp")) continue;
      const path = join(at, name);
      const rel = prefix === "" ? name : `${prefix}/${name}`;
      const stat = lstatSync(path);
      if (stat.isDirectory()) walk(path, rel);
      else if (stat.isFile()) {
        if (!safeRelative(rel)) throw new ConfigError(`backup create: kit store file "${rel}" has a name a bundle cannot carry safely`);
        out.push({ path, rel });
        if (out.length > MAX_BACKUP_KIT_FILES) throw new ConfigError(`backup create: the kit store "${dir}" holds more than ${MAX_BACKUP_KIT_FILES} files`);
      }
    }
  };
  if (existsSync(dir)) walk(dir, "");
  return out;
}

/** A state file, whole, as base64. */
function readState(part: BackupStatePart, path: string): string {
  const size = statSync(path).size;
  if (size > MAX_BACKUP_STATE_BYTES) throw new ConfigError(`backup create: ${part} file "${path}" is larger than ${MAX_BACKUP_STATE_BYTES} bytes`);
  return readFileSync(path).toString("base64");
}

/** A kit store path from a bundle: relative, no `..`, no dot entries, nothing but plain names. */
function safeRelative(rel: unknown): rel is string {
  if (typeof rel !== "string" || rel.length === 0 || rel.length > 1024) return false;
  return rel.split("/").every((segment) => /^[A-Za-z0-9_@+=,~ -][A-Za-z0-9._@+=,~ -]{0,254}$/.test(segment) && !segment.includes(".."));
}

/** Where each file part lives in this config, or undefined when it is not file-backed here. */
function fileTargets(config: HackerpotConfig): Partial<Record<BackupPart, string>> {
  const out: Partial<Record<BackupPart, string>> = {};
  if (config.honeytokens.enabled && config.honeytokens.backend === "file") out.honeytokens = config.honeytokens.path;
  if (config.triage.enabled && config.triage.store === "file") out.triage = config.triage.path;
  if (config.policyChange.history.store === "file") out["policy-history"] = config.policyChange.history.path;
  if (config.oplog.enabled) out.oplog = config.oplog.path;
  if (config.store.file.enabled) out.hits = effectiveFilePath(config);
  return out;
}

/** The suffix of the operator log's anchors file, relative to the log. */
const ANCHORS_SUFFIX = anchorsPathFor("");

/** A part's files, oldest first, each with the suffix that names it relative to the live file. */
function partFiles(part: BackupPart, live: string): Array<{ path: string; suffix: string }> {
  // The operator log's time-stamp anchors (`<path>.anchors`, see oplog-anchor.ts) travel with it:
  // without them a restored chain verifies but can no longer be shown unrewritten.
  if (part === "oplog") return [...rotatedOperatorLogs(live).map((path) => ({ path, suffix: path.slice(live.length) })), { path: live, suffix: "" }, { path: anchorsPathFor(live), suffix: ANCHORS_SUFFIX }];
  if (part === "hits") {
    const stem = basename(live).replace(/\.jsonl$/, "");
    return [...listArchives(live).reverse().map((path) => ({ path, suffix: basename(path).slice(stem.length) })), { path: live, suffix: "" }];
  }
  return [{ path: live, suffix: "" }];
}

/** Where a part's file with this suffix goes. */
function targetOf(part: BackupPart, live: string, suffix: string): string {
  if (suffix === "") return live;
  if (part === "hits") return join(dirname(live), `${basename(live).replace(/\.jsonl$/, "")}${suffix}`);
  return `${live}${suffix}`;
}

/** A suffix from a bundle, checked so it cannot climb out of the target's directory. */
function safeSuffix(suffix: string): boolean {
  return suffix === "" || (/^[A-Za-z0-9._-]{1,128}$/.test(suffix) && !suffix.includes(".."));
}

/** True for a Redis key of the hit store: the hit list and the per-address scores. */
function isHitKey(key: string, config: HackerpotConfig): boolean {
  const own = effectiveRedisPrefix(config);
  if (key === `${own}hits` || key.startsWith(`${own}score:`)) return true;
  const rest = key.slice(config.store.redis.keyPrefix.length);
  return /^(?:[A-Za-z0-9_.-]+:)?(?:hits|score:.+)$/.test(rest) && config.store.redis.tenantNamespacing;
}

const sha = (): ReturnType<typeof createHash> => createHash("sha256");

/**
 * Writes a backup bundle to `out`. Refuses to overwrite an existing file.
 * @experimental
 */
export async function createBackup(config: HackerpotConfig, out: string, options: BackupOptions = {}): Promise<BackupResult> {
  if (existsSync(out)) throw new ConfigError(`backup create: "${out}" already exists; choose a new file`);
  const note = options.note ?? (() => undefined);
  const now = options.now ?? (() => new Date());
  const storeEncryption = fileEncryption(config);
  const storeCipher = storeEncryption ? new RecordCipher(storeEncryption) : undefined;

  // The bundle's own data key, wrapped by the key service or sealed with the store key.
  let header: BackupHeader;
  let cipher: RecordCipher | undefined;
  const base = { format: BACKUP_FORMAT, created: now().toISOString(), version: VERSION, configHash: configHash(config), sensor: { id: config.sensor.id, tenant: config.sensor.tenant } } as const;
  if (options.plain || storeCipher?.encrypts !== true) {
    if (!options.plain && storeCipher === undefined) note("the store has no key, so this bundle is not encrypted; keep it somewhere access-controlled");
    if (options.plain && storeCipher?.encrypts === true) note("--plain: this bundle holds the store's data unencrypted");
    header = { ...base, encryption: { mode: "none" } };
  } else if (config.store.file.kms !== "") {
    const service = options.keys ?? new KeyService(new SecretResolver(config.secrets).providers);
    const { key, wrapped } = await service.generate(config.store.file.kms, dataKeyContext(config.sensor.tenant, "hackerpot-backup"));
    cipher = new RecordCipher({ key });
    header = { ...base, encryption: { mode: "kms", keyId: fileKeyId(key), ...wrapped } };
  } else {
    const key = randomBytes(32);
    cipher = new RecordCipher({ key });
    header = { ...base, encryption: { mode: "key", keyId: fileKeyId(key), storeKeyId: storeCipher.keyId!, sealed: storeCipher.seal(key.toString("base64")) } };
  }

  const headerLine = JSON.stringify(header);
  const manifest: BackupManifest = { p: "manifest", header: createHash("sha256").update(headerLine).digest("hex"), parts: {}, skipped: [] };
  const hashes = new Map<BackupPart, { records: number; hash: ReturnType<typeof createHash> }>();
  mkdirSync(dirname(out), { recursive: true });
  const file = createWriteStream(out, { mode: 0o600, flags: "wx" });
  const gzip = out.endsWith(".gz") ? createGzip() : undefined;
  const sink: Writable = gzip ?? file;
  if (gzip) gzip.pipe(file);
  const write = (text: string): Promise<void> | undefined => (sink.write(`${text}\n`) ? undefined : new Promise<void>((resolve) => sink.once("drain", () => resolve())));
  const emit = async (record: BackupRecord): Promise<void> => {
    const json = JSON.stringify(record);
    if (record.p !== "manifest") {
      const entry = hashes.get(record.p) ?? { records: 0, hash: sha() };
      entry.records += 1;
      entry.hash.update(`${json}\n`);
      hashes.set(record.p, entry);
    }
    await write(cipher ? cipher.seal(json) : json);
  };

  let redis = options.redis;
  let ownRedis: Redis | undefined;
  try {
    await write(headerLine);
    const targets = fileTargets(config);
    for (const part of FILE_PARTS) {
      const live = targets[part];
      if (live === undefined || (part === "hits" && !options.hits)) continue;
      let unreadable = 0;
      for (const { path, suffix } of partFiles(part, live)) {
        if (!existsSync(path)) continue;
        const lines: string[] = [];
        await forEachLine(path, (line) => {
          // Sealed lines are written opened; the bundle's own key protects them now.
          const plain = storeCipher ? storeCipher.open(line) : line.startsWith("hpe1:") ? undefined : line;
          if (plain === undefined) unreadable += 1;
          else lines.push(plain);
        });
        for (const line of lines) await emit({ p: part, f: suffix, d: line });
      }
      if (unreadable > 0) note(`${part}: ${unreadable} line(s) could not be opened with the configured keys and were left out`);
      if (part === "oplog") {
        const check = verifyChain(partFiles(part, live).filter((f) => f.suffix !== ANCHORS_SUFFIX && existsSync(f.path)).map((f) => f.path));
        manifest.oplog = check;
        if (!check.ok) note(`oplog: the chain does not verify (${check.problem}); it is backed up as it is, and restore will say so`);
      }
    }
    const states = stateTargets(config);
    for (const part of STATE_PARTS) {
      const target = states[part];
      // The checkpoint and the live segment are one history: the scores travel with the hits.
      if (target === undefined || (part === "scores" && !options.hits)) continue;
      if (part === "kits") {
        for (const { path, rel } of kitFiles(target)) await emit({ p: part, n: rel, d: readState(part, path) });
        continue;
      }
      if (!existsSync(target)) continue;
      await emit({ p: part, d: readState(part, target) });
      if (part === "change-control" && cipher === undefined) note("change-control: its state holds the approved values of protected areas, secrets included, and this bundle is not encrypted; keep it somewhere access-controlled");
    }
    if (config.store.elastic.enabled && options.hits) {
      manifest.skipped.push({ part: "elastic", reason: "Elasticsearch is backed up with its snapshot API" });
      note("Elasticsearch: not in this bundle; take a snapshot with the cluster's snapshot API (docs/operations/backup.md)");
    }
    if (config.store.postgres.enabled && options.hits) {
      manifest.skipped.push({ part: "postgres", reason: "PostgreSQL is backed up with pg_dump" });
      note("PostgreSQL: not in this bundle; back the hits table up with pg_dump (docs/operations/backup.md)");
    }
    if (config.store.clickhouse.enabled && options.hits) {
      manifest.skipped.push({ part: "clickhouse", reason: "ClickHouse is backed up with BACKUP TABLE" });
      note("ClickHouse: not in this bundle; back the table up with ClickHouse's BACKUP TABLE (docs/operations/backup.md)");
    }
    if (config.store.redis.enabled) {
      if (!redis) {
        const { Redis: RedisClient } = await import("ioredis");
        ownRedis = new RedisClient(config.store.redis.url, { maxRetriesPerRequest: 1, lazyConnect: false });
        redis = ownRedis as unknown as BackupRedis;
      }
      await dumpRedis(config, redis, options.hits === true, emit);
    }
    for (const [part, entry] of hashes) manifest.parts[part] = { records: entry.records, sha256: entry.hash.digest("hex") };
    await write(cipher ? cipher.seal(JSON.stringify(manifest)) : JSON.stringify(manifest));
    sink.end();
    await finished(file);
  } catch (err) {
    file.destroy();
    // Only the file this call created, so a half-written bundle is never mistaken for a backup.
    if (existsSync(out)) unlinkSync(out);
    throw err;
  } finally {
    ownRedis?.disconnect();
  }
  return { path: out, header, manifest };
}

async function dumpRedis(config: HackerpotConfig, redis: BackupRedis, hits: boolean, emit: (record: BackupRecord) => Promise<void>): Promise<void> {
  const prefix = config.store.redis.keyPrefix;
  const pattern = `${prefix.replace(/[*?[\]\\]/g, (c) => `\\${c}`)}*`;
  let cursor = "0";
  let keys = 0;
  let bytes = 0;
  const seen = new Set<string>();
  do {
    const [next, batch] = await redis.scan(cursor, "MATCH", pattern, "COUNT", 500);
    cursor = next;
    for (const key of batch) {
      // SCAN may return a key twice; a backup holds it once.
      if (seen.has(key) || (!hits && isHitKey(key, config))) continue;
      seen.add(key);
      const payload = await redis.dumpBuffer(key);
      if (payload === null) continue; // expired between SCAN and DUMP
      const ttl = await redis.pttl(key);
      keys += 1;
      bytes += payload.length;
      if (keys > MAX_BACKUP_REDIS_KEYS) throw new ConfigError(`backup create: more than ${MAX_BACKUP_REDIS_KEYS} Redis keys under "${prefix}"; back up Redis with its own RDB/AOF persistence instead (docs/operations/backup.md)`);
      if (bytes > MAX_BACKUP_REDIS_BYTES) throw new ConfigError(`backup create: more than ${MAX_BACKUP_REDIS_BYTES} bytes of Redis data under "${prefix}"; back up Redis with its own RDB/AOF persistence instead`);
      await emit({ p: "redis", k: key, t: ttl > 0 ? ttl : 0, d: payload.toString("base64") });
    }
  } while (cursor !== "0");
}

/** The operator log's chain over these files, oldest first, as `verifyOperatorLog` checks it but over lines. */
function verifyChain(files: string[]): NonNullable<BackupManifest["oplog"]> {
  const checker = chainChecker();
  for (const file of files) {
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch (err) {
      return { ok: false, entries: checker.entries, head: checker.head, anchor: checker.anchor, problem: `${file}: cannot read (${(err as Error).message})` };
    }
    for (const line of text.split("\n")) {
      if (line === "") continue;
      const problem = checker.add(line);
      if (problem !== undefined) return { ok: false, entries: checker.entries, head: checker.head, anchor: checker.anchor, problem };
    }
  }
  return { ok: true, entries: checker.entries, head: checker.head, anchor: checker.anchor };
}

/** An incremental operator-log chain check: feed lines in order, get the first problem. */
function chainChecker(): { add(line: string): string | undefined; entries: number; head: string | undefined; anchor: string | undefined } {
  let prev: string | undefined;
  let seq: number | undefined;
  const state = {
    entries: 0,
    head: undefined as string | undefined,
    anchor: undefined as string | undefined,
    add(line: string): string | undefined {
      let entry: OperatorLogEntry;
      try {
        entry = JSON.parse(line) as OperatorLogEntry;
      } catch {
        return `entry ${state.entries + 1} is not JSON`;
      }
      if (entry === null || typeof entry !== "object" || typeof entry.hash !== "string" || typeof entry.prev !== "string" || typeof entry.seq !== "number") return `entry ${state.entries + 1} is not an operator log entry`;
      if (hashOperatorEntry(entry) !== entry.hash) return `entry seq ${entry.seq} does not match its hash: it was edited`;
      if (prev === undefined) state.anchor = entry.prev;
      else if (entry.prev !== prev) return `entry seq ${entry.seq} does not link to the entry before it`;
      if (seq !== undefined && entry.seq !== seq + 1) return `sequence jumps from ${seq} to ${entry.seq}`;
      prev = entry.hash;
      seq = entry.seq;
      state.entries += 1;
      state.head = entry.hash;
      return undefined;
    },
  };
  return state;
}

// --- restore -----------------------------------------------------------------------------

/** @experimental */
export interface RestoreOptions {
  /** Write. Without it, restore verifies and reports only. */
  yes?: boolean;
  redis?: BackupRedis | undefined;
  keys?: KeyService;
  note?: (message: string) => void;
  now?: () => Date;
  /**
   * The config hash the bundle is compared with. Defaults to this config's; a drill restores the
   * production config into scratch paths, so it passes the production hash.
   */
  configHash?: string;
}

/**
 * What restore found, and with `yes`, did.
 * @experimental
 */
export interface RestoreReport {
  header: BackupHeader;
  manifest: BackupManifest;
  /** True when every record opened and every hash, count and the oplog chain verified. */
  verified: boolean;
  /** Per part: records, where they go, and whether the target already holds data. */
  parts: Array<{ part: BackupPart; records: number; target: string | undefined; nonEmpty: boolean; restored: boolean; note?: string }>;
  /** Files moved aside before being replaced. */
  movedAside: string[];
  dryRun: boolean;
}

function input(path: string): Readable {
  const raw = createReadStream(path);
  return path.endsWith(".gz") ? raw.pipe(createGunzip()) : raw;
}

async function eachLine(path: string, onLine: (line: string, index: number) => Promise<void> | void): Promise<void> {
  const stream = input(path);
  const lines = createInterface({ input: stream, crlfDelay: Number.POSITIVE_INFINITY });
  let index = 0;
  try {
    for await (const line of lines) {
      index += 1;
      if (line === "") continue;
      if (line.length > MAX_RECORD_CHARS) throw new ConfigError(`backup restore: line ${index} is longer than ${MAX_RECORD_CHARS} characters`);
      await onLine(line, index);
    }
  } finally {
    lines.close();
    stream.destroy();
  }
}

/**
 * A bundle's header, or undefined when the file is not a backup bundle (or cannot be read). Reads
 * the first line only, so finding the newest bundle in a directory stays cheap.
 * @experimental
 */
export async function readBackupHeader(path: string): Promise<BackupHeader | undefined> {
  let header: BackupHeader | undefined;
  try {
    const stream = input(path);
    const lines = createInterface({ input: stream, crlfDelay: Number.POSITIVE_INFINITY });
    try {
      for await (const line of lines) {
        if (line.length > MAX_RECORD_CHARS) break;
        const parsed = JSON.parse(line) as BackupHeader;
        if (parsed?.format === BACKUP_FORMAT && typeof parsed.created === "string") header = parsed;
        break;
      }
    } finally {
      lines.close();
      stream.destroy();
    }
  } catch {
    return undefined;
  }
  return header;
}

/** The bundle's cipher, from its header: the key service, or the store key (current or old). */
async function bundleCipher(header: BackupHeader, config: HackerpotConfig, keys: KeyService | undefined): Promise<RecordCipher | undefined> {
  const encryption = header.encryption;
  if (encryption.mode === "none") return undefined;
  if (encryption.mode === "kms") {
    const service = keys ?? new KeyService(new SecretResolver(config.secrets).providers);
    try {
      return new RecordCipher({ key: await unwrapDataKey(service, encryption, encryption.keyId) });
    } catch (err) {
      throw new ConfigError(`backup restore: the bundle's key could not be unwrapped with ${encryption.kms}: ${(err as Error).message}`);
    }
  }
  const storeEncryption = fileEncryption(config);
  const opened = storeEncryption ? new RecordCipher(storeEncryption).open(encryption.sealed) : undefined;
  if (opened === undefined) throw new ConfigError(`backup restore: the bundle's key is sealed with store key ${encryption.storeKeyId}, which is neither [store.file] key nor in old_keys`);
  const key = Buffer.from(opened, "base64");
  if (key.length !== 32 || fileKeyId(key) !== encryption.keyId) throw new ConfigError("backup restore: the bundle's key does not match its header");
  return new RecordCipher({ key });
}

/**
 * Verifies a bundle, and with `yes` restores it into the targets this config names.
 * Throws `ConfigError` for a bundle that does not verify; nothing is written then.
 * @experimental
 */
export async function restoreBackup(config: HackerpotConfig, path: string, options: RestoreOptions = {}): Promise<RestoreReport> {
  if (!existsSync(path)) throw new ConfigError(`backup restore: "${path}" does not exist`);
  const note = options.note ?? (() => undefined);
  let parsedHeader: BackupHeader | undefined;
  let headerHash = "";
  let cipher: RecordCipher | undefined;
  let manifest: BackupManifest | undefined;
  const hashes = new Map<BackupPart, { records: number; hash: ReturnType<typeof createHash> }>();
  const chain = chainChecker();
  let chainProblem: string | undefined;
  const redisKeys: string[] = [];

  const decode = (line: string, index: number): BackupRecord => {
    const text = cipher ? (line.startsWith("hpe1:") ? cipher.open(line) : undefined) : line;
    if (text === undefined) throw new ConfigError(`backup restore: record on line ${index} cannot be opened with the bundle's key: the bundle is damaged or was altered`);
    try {
      return JSON.parse(text) as BackupRecord;
    } catch {
      throw new ConfigError(`backup restore: record on line ${index} is not JSON`);
    }
  };

  // Pass 1: verify everything; write nothing.
  await eachLine(path, async (line, index) => {
    if (parsedHeader === undefined) {
      let parsed: BackupHeader;
      try {
        parsed = JSON.parse(line) as BackupHeader;
      } catch {
        throw new ConfigError(`backup restore: "${path}" is not a HackerPot backup (no header)`);
      }
      if (parsed?.format !== BACKUP_FORMAT) throw new ConfigError(`backup restore: "${path}" is not a ${BACKUP_FORMAT} bundle`);
      parsedHeader = parsed;
      headerHash = createHash("sha256").update(line).digest("hex");
      cipher = await bundleCipher(parsed, config, options.keys);
      return;
    }
    if (manifest !== undefined) throw new ConfigError(`backup restore: line ${index} follows the manifest; the bundle was altered`);
    const record = decode(line, index);
    if (record.p === "manifest") {
      manifest = record;
      return;
    }
    if (!(FILE_PARTS as readonly string[]).includes(record.p) && record.p !== "redis" && !isStatePart(record.p)) throw new ConfigError(`backup restore: line ${index} names an unknown part "${String(record.p)}"`);
    if (isStatePart(record.p)) {
      const state = record as StateRecord;
      if (typeof state.d !== "string") throw new ConfigError(`backup restore: line ${index} holds no file`);
      if (record.p === "kits" ? !safeRelative(state.n) : state.n !== undefined) throw new ConfigError(`backup restore: line ${index} names an unsafe file path`);
    } else if (record.p !== "redis" && !safeSuffix((record as FileRecord).f)) throw new ConfigError(`backup restore: line ${index} names an unsafe file suffix`);
    const entry = hashes.get(record.p) ?? { records: 0, hash: sha() };
    entry.records += 1;
    entry.hash.update(`${JSON.stringify(record)}\n`);
    hashes.set(record.p, entry);
    if (record.p === "oplog" && (record as FileRecord).f !== ANCHORS_SUFFIX && chainProblem === undefined) chainProblem = chain.add((record as FileRecord).d);
    if (record.p === "redis") {
      if (redisKeys.length >= MAX_BACKUP_REDIS_KEYS) throw new ConfigError(`backup restore: more than ${MAX_BACKUP_REDIS_KEYS} Redis keys in the bundle`);
      redisKeys.push((record as RedisRecord).k);
    }
  });
  // Assigned inside the callback, which flow analysis does not follow.
  const header = parsedHeader as BackupHeader | undefined;
  if (header === undefined) throw new ConfigError(`backup restore: "${path}" is empty`);
  if ((manifest as BackupManifest | undefined) === undefined) throw new ConfigError("backup restore: the bundle has no manifest; it was cut short");
  const found = manifest as unknown as BackupManifest;
  if (found.header !== headerHash) throw new ConfigError("backup restore: the header does not match the manifest; it was replaced");
  const listed = new Set([...Object.keys(found.parts), ...hashes.keys()]);
  for (const part of listed) {
    const want = found.parts[part as BackupPart];
    const got = hashes.get(part as BackupPart);
    if (!want || !got) throw new ConfigError(`backup restore: part ${part} is ${want ? "missing from the bundle" : "not in the manifest"}`);
    const digest = got.hash.digest("hex");
    if (want.records !== got.records || want.sha256 !== digest) throw new ConfigError(`backup restore: part ${part} does not match the manifest (${got.records} of ${want.records} records, hash ${digest === want.sha256 ? "matches" : "differs"})`);
    if (isStatePart(part) && part !== "kits" && got.records !== 1) throw new ConfigError(`backup restore: part ${part} holds ${got.records} files where one is kept`);
  }
  if (chainProblem !== undefined) {
    // A chain recorded as broken when it was backed up is restored as it was, with a warning:
    // it is evidence. One that verified then and does not now was altered since.
    if (found.oplog?.ok !== false) throw new ConfigError(`backup restore: the operator log in the bundle does not verify (${chainProblem}); it verified when backed up, so the bundle was altered`);
    note(`oplog: the chain does not verify (${chainProblem}), as it did not when backed up; restored as it is`);
  }
  if (header.configHash !== (options.configHash ?? configHash(config))) note("the bundle was taken under a different configuration (config hash differs); check the targets below before restoring");

  // What would be written where.
  const targets = { ...fileTargets(config), ...stateTargets(config) };
  const report: RestoreReport = { header, manifest: found, verified: true, parts: [], movedAside: [], dryRun: !options.yes };
  let redis = options.redis;
  let ownRedis: Redis | undefined;
  if (!redis && config.store.redis.enabled && found.parts.redis !== undefined) {
    const { Redis: RedisClient } = await import("ioredis");
    ownRedis = new RedisClient(config.store.redis.url, { maxRetriesPerRequest: 1, lazyConnect: false });
    redis = ownRedis as unknown as BackupRedis;
  }
  try {
    return await restoreInto(config, path, options, { report, found, targets, redis, redisKeys, decode, note });
  } finally {
    ownRedis?.disconnect();
  }
}

interface RestoreContext {
  report: RestoreReport;
  found: BackupManifest;
  targets: Partial<Record<BackupPart, string>>;
  redis: BackupRedis | undefined;
  redisKeys: string[];
  decode: (line: string, index: number) => BackupRecord;
  note: (message: string) => void;
}

async function restoreInto(config: HackerpotConfig, path: string, options: RestoreOptions, context: RestoreContext): Promise<RestoreReport> {
  const { report, found, targets, redis, redisKeys, decode } = context;
  for (const part of Object.keys(found.parts) as BackupPart[]) {
    const records = found.parts[part]!.records;
    if (part === "redis") {
      const existing = config.store.redis.enabled && redis ? await existingRedisKeys(redis, redisKeys) : 0;
      report.parts.push({ part, records, target: config.store.redis.enabled ? `redis ${config.store.redis.keyPrefix}*` : undefined, nonEmpty: existing > 0, restored: false, ...(config.store.redis.enabled ? (existing > 0 ? { note: `${existing} of the bundle's keys already exist and would be replaced` } : {}) : { note: "no [store.redis] is configured; skipped" }) });
      continue;
    }
    const live = targets[part];
    if (isStatePart(part)) {
      const nonEmpty = live !== undefined && existsSync(live) && (part === "kits" ? readdirSync(live).length > 0 : statSync(live).size > 0);
      const why = live === undefined ? "off or not file-backed in this configuration; skipped" : part === "data-keys" && nonEmpty ? "merged: this installation's keys stay as they are, the bundle's are added as retired entries" : undefined;
      report.parts.push({ part, records, target: live, nonEmpty, restored: false, ...(why !== undefined ? { note: why } : {}) });
      continue;
    }
    const nonEmpty = live !== undefined && partFiles(part, live).some((f) => existsSync(f.path) && statSync(f.path).size > 0);
    report.parts.push({ part, records, target: live, nonEmpty, restored: false, ...(live === undefined ? { note: `not file-backed in this configuration; skipped` } : {}) });
  }
  if (!options.yes) return report;

  // Pass 2: write each part beside its target, sealed with the store key in force now.
  const storeEncryption = fileEncryption(config);
  const storeCipher = storeEncryption?.key !== undefined ? new RecordCipher(storeEncryption) : undefined;
  const stamp = (options.now ?? (() => new Date()))().toISOString().replace(/[-:]/g, "").replace(/\.\d+/, "");
  const staged = new Map<string, { temp: string; stream: Writable; file: ReturnType<typeof createWriteStream> }>();
  const stage = (target: string): Writable => {
    let entry = staged.get(target);
    if (!entry) {
      mkdirSync(dirname(target), { recursive: true });
      const temp = `${target}.restore-${process.pid}.tmp`;
      const file = createWriteStream(temp, { mode: 0o600 });
      const gzip = target.endsWith(".gz") ? createGzip() : undefined;
      if (gzip) gzip.pipe(file);
      entry = { temp, stream: gzip ?? file, file };
      staged.set(target, entry);
    }
    return entry.stream;
  };
  // State files are written whole beside their target; the kit store into a directory beside it.
  const stagedState = new Map<string, { temp: string; dir: boolean }>();
  const stageState = (record: StateRecord, target: string): void => {
    const data = Buffer.from(record.d, "base64");
    if (record.p === "kits") {
      let entry = stagedState.get(target);
      if (!entry) {
        entry = { temp: `${target}.restore-${process.pid}-${randomBytes(4).toString("hex")}.tmp`, dir: true };
        mkdirSync(entry.temp, { recursive: true });
        stagedState.set(target, entry);
      }
      const out = join(entry.temp, record.n!);
      mkdirSync(dirname(out), { recursive: true });
      writeFileSync(out, data, { mode: 0o644 });
      return;
    }
    mkdirSync(dirname(target), { recursive: true });
    const temp = `${target}.restore-${process.pid}.tmp`;
    writeFileSync(temp, record.p === "data-keys" ? mergeDataKeys(target, data) : data, { mode: 0o600 });
    stagedState.set(target, { temp, dir: false });
  };
  const sealedParts = new Set<BackupPart>(["honeytokens", "triage", "hits"]);
  const redisWrites: RedisRecord[] = [];
  let redisCount = 0;
  try {
    await eachLine(path, async (line, index) => {
      if (index === 1) return;
      const record = decode(line, index);
      if (record.p === "manifest") return;
      if (record.p === "redis") {
        if (!config.store.redis.enabled || !redis) return;
        redisWrites.push(record);
        if (redisWrites.length >= 500) {
          redisCount += await applyRedis(redis, redisWrites.splice(0));
        }
        return;
      }
      const live = targets[record.p];
      if (live === undefined) return;
      if (isStatePart(record.p)) {
        stageState(record as StateRecord, live);
        return;
      }
      const fileRecord = record as FileRecord;
      const text = sealedParts.has(fileRecord.p) && storeCipher ? storeCipher.seal(fileRecord.d) : fileRecord.d;
      const out = stage(targetOf(fileRecord.p, live, fileRecord.f));
      if (!out.write(`${text}\n`)) await new Promise<void>((resolve) => out.once("drain", () => resolve()));
    });
    if (redis && redisWrites.length > 0) redisCount += await applyRedis(redis, redisWrites.splice(0));
    for (const entry of staged.values()) {
      entry.stream.end();
      await finished(entry.file);
    }
  } catch (err) {
    for (const entry of staged.values()) {
      entry.file.destroy();
      if (existsSync(entry.temp)) unlinkSync(entry.temp);
    }
    // Only what this call staged; the targets are untouched until everything is staged.
    for (const entry of stagedState.values()) if (existsSync(entry.temp)) rmSync(entry.temp, { recursive: true, force: true });
    throw err;
  }
  // Everything staged: move each existing file (and every rotated sibling of a part being
  // replaced) aside, then the staged ones into place.
  for (const part of report.parts) {
    if (part.part === "redis") {
      part.restored = redis !== undefined && config.store.redis.enabled;
      if (config.store.redis.enabled && !redis) part.note = "no Redis connection was given; skipped";
      else if (part.restored) part.note = `${redisCount} key(s) written`;
      continue;
    }
    if (part.target === undefined) continue;
    if (isStatePart(part.part)) {
      if (existsSync(part.target)) {
        const aside = `${part.target}.pre-restore-${stamp}`;
        renameSync(part.target, aside);
        report.movedAside.push(aside);
      }
      part.restored = stagedState.has(part.target);
      continue;
    }
    for (const { path: existing } of partFiles(part.part as LinePart, part.target)) {
      if (!existsSync(existing)) continue;
      const aside = `${existing}.pre-restore-${stamp}`;
      renameSync(existing, aside);
      report.movedAside.push(aside);
    }
    part.restored = true;
  }
  for (const [target, entry] of staged) renameSync(entry.temp, target);
  for (const [target, entry] of stagedState) renameSync(entry.temp, target);
  return report;
}

/**
 * The data-key file to put back. Restored lines are re-sealed with the data key this
 * installation has now, so its own file must survive the restore: the bundle's entries are
 * added beside its own, a `current` one marked `retired` where this tenant already has one.
 * That keeps the original sealed files (a moved-aside segment, a volume snapshot) readable here.
 * With no file at the target, the bundle's is put back as it was.
 */
function mergeDataKeys(target: string, bundled: Buffer): Buffer {
  let theirs: DataKeyFile;
  try {
    theirs = JSON.parse(bundled.toString("utf8")) as DataKeyFile;
  } catch {
    throw new ConfigError("backup restore: the bundle's data-key file is not JSON");
  }
  if (theirs?.format !== DATA_KEY_FILE_FORMAT || !Array.isArray(theirs.keys)) throw new ConfigError(`backup restore: the bundle's data-key file is not a ${DATA_KEY_FILE_FORMAT} file`);
  const ours = readDataKeyFile(target);
  if (ours === undefined) return bundled;
  const name = (entry: DataKeyEntry): string => `${entry.tenant}\u0000${entry.id}`;
  const have = new Set(ours.keys.map(name));
  const current = new Set(ours.keys.filter((entry) => entry.state === "current").map((entry) => entry.tenant));
  const added = theirs.keys.filter((entry) => !have.has(name(entry))).map((entry): DataKeyEntry => (entry.state === "current" && current.has(entry.tenant) ? { ...entry, state: "retired" } : entry));
  if (added.length === 0) return readFileSync(target);
  const keys = [...ours.keys, ...added];
  if (keys.length > MAX_DATA_KEYS) throw new ConfigError(`backup restore: merging the bundle's data keys into "${target}" would hold more than ${MAX_DATA_KEYS} keys; finish a pending hackerpot store rekey first`);
  return Buffer.from(`${JSON.stringify({ format: DATA_KEY_FILE_FORMAT, keys } satisfies DataKeyFile, null, 2)}\n`);
}

async function applyRedis(redis: BackupRedis, records: RedisRecord[]): Promise<number> {
  for (const record of records) await redis.restore(record.k, record.t, Buffer.from(record.d, "base64"), "REPLACE");
  return records.length;
}

/** How many of these keys already exist. */
async function existingRedisKeys(redis: BackupRedis, keys: string[]): Promise<number> {
  let count = 0;
  for (let i = 0; i < keys.length; i += 500) count += await redis.exists(...keys.slice(i, i + 500));
  return count;
}
