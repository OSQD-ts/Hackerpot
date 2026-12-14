/**
 * The object-storage tier: rolled segments of the file store uploaded, sealed and signed, to S3,
 * Cloud Storage or Azure Blob.
 *
 * The file store already rolls its live file into compressed archives and prunes them by count
 * and age. This takes each archive as it is rolled and keeps a copy where the sensor's disk is
 * not: one object per segment, one signed manifest per object, chained (`format.ts`). Uploads
 * run one at a time off a bounded queue, each retried with exponential backoff, and nothing here
 * is on the request path: a stalled bucket costs a growing lag and an alert, never a hit.
 *
 * The queue is bounded and nothing is lost by bounding it: a segment that does not fit is left
 * on disk, and the periodic scan, which lists the store's archives and queues every one not yet
 * uploaded, picks it up later. Until a segment is uploaded the file store keeps it past its own
 * pruning, up to `maxPendingSegments` such segments, so a bucket that is down for an afternoon
 * does not cost the afternoon's evidence and a bucket that is gone for good does not fill the
 * disk.
 *
 * State (the chain's head, which segments are uploaded, which objects are expired or carry a
 * vendor legal hold) is one small JSON file beside the store, written through a temporary file
 * and renamed. Lose it and the head is recovered from the bucket: the newest manifest is read
 * and its hash is the next `prev`.
 */
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { basename, dirname } from "node:path";
import { listArchives } from "../stores/archive.js";
import { forEachLine } from "../stores/rewrite.js";
import { fileKeyId, type RecordCipher } from "../stores/cipher.js";
import { dataKeyContext, unwrapDataKey } from "../stores/data-keys.js";
import type { KeyService } from "../secrets/kms.js";
import type { OperatorLog } from "../oplog.js";
import type { ActiveHold, HoldCheck } from "../holds/index.js";
import {
  addressTag,
  ARCHIVE_GENESIS,
  ARCHIVE_MANIFEST_FORMAT,
  indexKeyFor,
  MAX_ARCHIVE_INDEX,
  sealObject,
  signManifest,
  type ArchiveEncryption,
  type ArchiveManifest,
  type ArchiveSigner,
} from "./format.js";
import type { ObjectTarget } from "./targets.js";

/**
 * The state file's format tag.
 * @experimental
 */
export const ARCHIVE_STATE_FORMAT = "hackerpot-archive-state/1";

/**
 * Most manifests one listing reads: a verify, a legal-hold pass, an expiry pass.
 * @experimental
 */
export const MAX_ARCHIVE_MANIFESTS = 100_000;

/** Objects one expiry pass deletes at most; a backlog is worked through over passes. */
const MAX_EXPIRE_PER_PASS = 100;
/** Longest wait between two attempts at one segment. */
const MAX_BACKOFF_MS = 5 * 60_000;

/**
 * Makes and opens the data keys objects are sealed with: the key service's, the store key's, or
 * none.
 * @experimental
 */
export interface ArchiveKeyring {
  /** A fresh data key and how it is kept, or no key when the store has none. */
  create(): Promise<{ key: Buffer | undefined; encryption: ArchiveEncryption }>;
  /** The data key a manifest names. Rejects when no configured key opens it. */
  open(encryption: ArchiveEncryption): Promise<Buffer | undefined>;
}

/** @experimental */
export interface ArchiveKeyringOptions {
  /** The store's cipher: its current key seals data keys in `key` mode, and every key it holds opens them. */
  storeCipher?: RecordCipher | undefined;
  /** `[store.file] kms`: data keys are generated and unwrapped by the key service instead. */
  kms?: string | undefined;
  keys?: () => KeyService;
  tenant: string;
}

/**
 * The keyring the configuration describes. Encryption is on whenever the store seals new lines.
 * @experimental
 */
export function archiveKeyring(options: ArchiveKeyringOptions): ArchiveKeyring {
  return {
    async create() {
      const cipher = options.storeCipher;
      if (cipher?.encrypts !== true) return { key: undefined, encryption: { mode: "none" } };
      if (options.kms !== undefined && options.kms !== "" && options.keys) {
        const { key, wrapped } = await options.keys().generate(options.kms, dataKeyContext(options.tenant, "hackerpot-archive"));
        return { key, encryption: { mode: "kms", keyId: fileKeyId(key), ...wrapped } };
      }
      const key = randomBytes(32);
      return { key, encryption: { mode: "key", keyId: fileKeyId(key), storeKeyId: cipher.keyId!, sealed: cipher.seal(key.toString("base64")) } };
    },
    async open(encryption) {
      if (encryption.mode === "none") return undefined;
      if (encryption.mode === "kms") {
        if (!options.keys) throw new Error(`the object's key is wrapped by ${encryption.kms}, and no key service is configured`);
        return unwrapDataKey(options.keys(), encryption, encryption.keyId);
      }
      const opened = options.storeCipher?.open(encryption.sealed);
      if (opened === undefined) throw new Error(`the object's key is sealed with store key ${encryption.storeKeyId}, which is neither [store.file] key nor in old_keys`);
      const key = Buffer.from(opened, "base64");
      if (key.length !== 32 || fileKeyId(key) !== encryption.keyId) throw new Error("the object's key does not match its manifest");
      return key;
    },
  };
}

/** @experimental */
export interface ArchiveServiceOptions {
  target: ObjectTarget;
  /** Prepended to every key: `hackerpot/`. */
  prefix: string;
  sensor: { id: string; tenant: string };
  signer: ArchiveSigner;
  keyring: ArchiveKeyring;
  /** Opens lines the store sealed, so objects hold plain lines under their own key. */
  storeCipher?: RecordCipher | undefined;
  /** The file store's live file; its archives are what is uploaded. */
  source: string;
  statePath: string;
  maxQueue: number;
  maxAttempts: number;
  retryBaseMs: number;
  scanIntervalMs: number;
  /** Segments kept on disk past the store's pruning while they wait for upload. */
  maxPendingSegments: number;
  /** Delete the local segment once its object and manifest are stored (never a held one). */
  deleteLocal: boolean;
  /** Whether a local segment holds a held record: the file store's `segmentHeld`. */
  localHeld?: ((segment: string) => Promise<boolean>) | undefined;
  /** Write-once retention for every object and manifest. */
  writeOnce?: { mode: "governance" | "compliance"; days: number } | undefined;
  /** Delete objects (never manifests) this long after they were stored, unless held. 0: never. */
  expireAfterMs: number;
  /** Place and release the vendor's legal hold on objects a hold covers. */
  objectLegalHold: boolean;
  holds?: HoldCheck | undefined;
  operatorLog?: OperatorLog | undefined;
  onError?: ((error: Error) => void) | undefined;
  onEvent?: ((event: Record<string, unknown>) => void) | undefined;
  now?: () => number;
  /** The wait between attempts, for tests. Default `setTimeout`. */
  sleep?: (ms: number) => Promise<void>;
}

interface ArchiveState {
  format: typeof ARCHIVE_STATE_FORMAT;
  seq: number;
  head: string;
  /** Segment file name → the manifest seq it was stored under. */
  uploaded: Record<string, number>;
  /** Seqs whose object the expiry pass deleted. */
  expired: number[];
  /** Seqs whose object carries a vendor legal hold placed by this tier. */
  legalHolds: number[];
}

/** A segment waiting, with how many attempts it has had and when the next may start. */
interface Pending {
  segment: string;
  attempts: number;
  notBefore: number;
}

/** @experimental */
export interface ArchiveStats {
  uploaded: number;
  uploadedBytes: number;
  failed: number;
  dropped: number;
  /** Segments the store pruned before they could be uploaded. */
  lost: number;
  expired: number;
  queue: number;
  /** Seconds since the oldest segment still waiting was rolled; 0 when none waits. */
  lagSeconds: number;
  lastSuccess: number | undefined;
  seq: number;
}

/** Characters a sensor id keeps in a key; the rest become `_`. */
const safeName = (value: string): string => value.replace(/[^A-Za-z0-9._-]/g, "_") || "sensor";

/**
 * The prefix one sensor's objects and manifests sit under.
 * @experimental
 */
export function sensorPrefix(prefix: string, sensorId: string): string {
  return `${prefix}${safeName(sensorId)}/`;
}

/**
 * The key a manifest is stored under.
 * @experimental
 */
export function manifestKey(prefix: string, sensorId: string, seq: number): string {
  return `${sensorPrefix(prefix, sensorId)}manifests/${String(seq).padStart(12, "0")}.json`;
}

/**
 * Whether an object may hold a record one of the holds covers, from its manifest and its index
 * alone. Conservative: whatever a manifest cannot rule out (an incident id, a query, a truncated
 * index) counts as covered, so an object is only ever released when it provably holds nothing.
 * @experimental
 */
export function objectMayBeHeld(manifest: ArchiveManifest, holds: readonly ActiveHold[], indexKey: Buffer | undefined): boolean {
  const first = manifest.object.first !== undefined ? Date.parse(manifest.object.first) : undefined;
  const last = manifest.object.last !== undefined ? Date.parse(manifest.object.last) : undefined;
  const index = new Set(manifest.object.index);
  const named = (ips: ReadonlySet<string>): boolean => manifest.object.indexTruncated || indexKey === undefined || [...ips].some((ip) => index.has(addressTag(indexKey, ip)));
  for (const hold of holds) {
    if (first !== undefined && last !== undefined) {
      if (hold.toMs !== undefined && first > hold.toMs) continue;
      if (hold.fromMs !== undefined && last < hold.fromMs) continue;
    }
    if (hold.ips !== undefined && !named(hold.ips)) continue;
    // A case is covered by any member; only its addresses can be checked against the index.
    if (hold.caseMembers !== undefined && hold.caseMembers.incidents.size === 0 && hold.caseMembers.actors.size === 0 && !named(hold.caseMembers.ips)) continue;
    return true;
  }
  return false;
}

/**
 * The uploader. See the module comment.
 * @experimental
 */
export class ArchiveService {
  private state: ArchiveState;
  private readonly queue: Pending[] = [];
  private running: Promise<void> | undefined;
  private timer: NodeJS.Timeout | undefined;
  private closed = false;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly stats = { uploaded: 0, uploadedBytes: 0, failed: 0, dropped: 0, lost: 0, expired: 0, lastSuccess: undefined as number | undefined };
  /** Set while a legal-hold pass runs, so a burst of hold changes makes one pass, not many. */
  private holdPass: Promise<void> | undefined;
  private holdPassAgain = false;

  constructor(private readonly options: ArchiveServiceOptions) {
    this.now = options.now ?? Date.now;
    this.sleep = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms).unref?.()));
    this.state = this.readState() ?? { format: ARCHIVE_STATE_FORMAT, seq: 0, head: ARCHIVE_GENESIS, uploaded: {}, expired: [], legalHolds: [] };
  }

  get target(): ObjectTarget {
    return this.options.target;
  }

  private readState(): ArchiveState | undefined {
    const path = this.options.statePath;
    if (!existsSync(path)) return undefined;
    const doc = JSON.parse(readFileSync(path, "utf8")) as ArchiveState;
    if (doc?.format !== ARCHIVE_STATE_FORMAT || typeof doc.seq !== "number" || typeof doc.head !== "string") throw new Error(`the archive state file "${path}" is not a ${ARCHIVE_STATE_FORMAT} file`);
    return { ...doc, uploaded: doc.uploaded ?? {}, expired: doc.expired ?? [], legalHolds: doc.legalHolds ?? [] };
  }

  private saveState(): void {
    const path = this.options.statePath;
    mkdirSync(dirname(path), { recursive: true });
    const temp = `${path}.${process.pid}.tmp`;
    writeFileSync(temp, `${JSON.stringify(this.state)}\n`, { mode: 0o600 });
    renameSync(temp, path);
  }

  private error(err: unknown): void {
    this.options.onError?.(err instanceof Error ? err : new Error(String(err)));
  }

  /**
   * Recovers the chain head from the bucket when there is no state file, queues every archive not
   * uploaded yet, and starts the periodic scan. A bucket that cannot be read at startup is
   * reported and retried by the scan; the service still starts.
   */
  async start(): Promise<void> {
    if (!existsSync(this.options.statePath)) {
      try {
        await this.recoverHead();
      } catch (err) {
        this.error(new Error(`archive: the chain head could not be read from ${this.options.target.describe}: ${(err as Error).message}`));
      }
    }
    this.scan();
    this.timer = setInterval(() => void this.tick(), Math.max(1000, this.options.scanIntervalMs));
    this.timer.unref?.();
  }

  private async recoverHead(): Promise<void> {
    const keys = await this.options.target.list(`${sensorPrefix(this.options.prefix, this.options.sensor.id)}manifests/`, MAX_ARCHIVE_MANIFESTS);
    const newest = keys[keys.length - 1];
    if (newest === undefined) return;
    const bytes = await this.options.target.get(newest);
    if (bytes === undefined) return;
    const manifest = JSON.parse(bytes.toString("utf8")) as ArchiveManifest;
    this.state.seq = manifest.seq;
    this.state.head = createHash("sha256").update(bytes).digest("hex");
    this.options.onEvent?.({ kind: "archive", event: "head-recovered", seq: manifest.seq });
  }

  private async tick(): Promise<void> {
    if (this.closed) return;
    this.scan();
    try {
      if (this.options.expireAfterMs > 0) await this.expire();
    } catch (err) {
      this.error(err);
    }
  }

  /**
   * Queues every archive of the store that is not uploaded, oldest first, and forgets uploaded
   * segments that are no longer on disk.
   */
  scan(): void {
    const archives = listArchives(this.options.source).reverse();
    const present = new Set(archives.map((path) => basename(path)));
    for (const name of Object.keys(this.state.uploaded)) if (!present.has(name)) delete this.state.uploaded[name];
    for (const path of archives) this.enqueue(path);
  }

  /** Queues one rolled segment. Past `maxQueue` it is left for the next scan. */
  enqueue(segment: string): void {
    if (this.closed) return;
    const name = basename(segment);
    if (this.state.uploaded[name] !== undefined || this.queue.some((p) => basename(p.segment) === name)) return;
    if (this.queue.length >= this.options.maxQueue) {
      this.stats.dropped += 1;
      return;
    }
    this.queue.push({ segment, attempts: 0, notBefore: 0 });
    this.schedule();
  }

  /**
   * Whether the file store should keep this segment past its pruning: not uploaded yet, and no
   * more than `maxPendingSegments` are being kept for that reason.
   */
  retain(segment: string): boolean {
    if (this.state.uploaded[basename(segment)] !== undefined) return false;
    const waiting = listArchives(this.options.source).filter((path) => this.state.uploaded[basename(path)] === undefined).length;
    if (waiting <= this.options.maxPendingSegments) return true;
    this.stats.lost += 1;
    this.error(new Error(`archive: ${basename(segment)} was pruned before it could be uploaded (${waiting} segments wait, more than max_pending_segments)`));
    return false;
  }

  private schedule(): void {
    if (this.running || this.closed) return;
    this.running = this.drain().finally(() => {
      this.running = undefined;
      if (this.queue.length > 0 && !this.closed) this.schedule();
    });
  }

  private async drain(): Promise<void> {
    while (this.queue.length > 0 && !this.closed) {
      const item = this.queue[0]!;
      const wait = item.notBefore - this.now();
      if (wait > 0) await this.sleep(wait);
      if (this.closed) return;
      if (!existsSync(item.segment)) {
        // Pruned, or uploaded and removed by another path, before its turn.
        this.queue.shift();
        continue;
      }
      try {
        await this.upload(item.segment);
        this.queue.shift();
      } catch (err) {
        this.stats.failed += 1;
        item.attempts += 1;
        this.error(new Error(`archive: ${basename(item.segment)}: attempt ${item.attempts} of ${this.options.maxAttempts} failed: ${(err as Error).message}`));
        this.queue.shift();
        if (item.attempts < this.options.maxAttempts) {
          const backoff = Math.min(MAX_BACKOFF_MS, this.options.retryBaseMs * 2 ** (item.attempts - 1));
          item.notBefore = this.now() + backoff + Math.floor(Math.random() * Math.min(1000, backoff / 4));
          this.queue.unshift(item);
        }
        // Past the attempts it is left on disk; the next scan queues it afresh.
      }
    }
  }

  /** Builds, stores and records one segment's object and manifest. */
  private async upload(segment: string): Promise<void> {
    const lines: string[] = [];
    let unreadable = 0;
    let first: string | undefined;
    let last: string | undefined;
    const ips = new Set<string>();
    const cipher = this.options.storeCipher;
    await forEachLine(segment, (line) => {
      const plain = cipher ? cipher.open(line) : line;
      if (plain === undefined) {
        // Kept sealed rather than dropped: whoever holds the old key can still open it.
        unreadable += 1;
        lines.push(line);
        return;
      }
      lines.push(plain);
      try {
        const record = JSON.parse(plain) as { ip?: unknown; timestamp?: unknown };
        if (typeof record.ip === "string" && ips.size <= MAX_ARCHIVE_INDEX) ips.add(record.ip);
        if (typeof record.timestamp === "string" && !Number.isNaN(Date.parse(record.timestamp))) {
          if (first === undefined || record.timestamp < first) first = record.timestamp;
          if (last === undefined || record.timestamp > last) last = record.timestamp;
        }
      } catch {
        // A damaged line is archived as it is; it just names no address or time.
      }
    });
    const plain = Buffer.from(lines.length > 0 ? `${lines.join("\n")}\n` : "");
    const seq = this.state.seq + 1;
    const name = basename(segment);
    const objectKey = `${sensorPrefix(this.options.prefix, this.options.sensor.id)}objects/${String(seq).padStart(12, "0")}-${safeName(name.replace(/\.gz$/, ""))}.hpa`;
    const { key, encryption } = await this.options.keyring.create();
    const stored = sealObject(plain, objectKey, key);
    const indexKey = indexKeyFor(key);
    const truncated = ips.size > MAX_ARCHIVE_INDEX;
    const index = truncated ? [] : [...new Set([...ips].map((ip) => addressTag(indexKey, ip)))].sort();
    key?.fill(0);
    const retention = this.options.writeOnce ? { mode: this.options.writeOnce.mode, until: new Date(this.now() + this.options.writeOnce.days * 86_400_000) } : undefined;
    const manifest: Omit<ArchiveManifest, "signature"> = {
      format: ARCHIVE_MANIFEST_FORMAT,
      seq,
      prev: this.state.head,
      created: new Date(this.now()).toISOString(),
      sensor: { id: this.options.sensor.id, tenant: this.options.sensor.tenant },
      source: name,
      object: {
        key: objectKey,
        bytes: stored.length,
        sha256: createHash("sha256").update(stored).digest("hex"),
        plainSha256: createHash("sha256").update(plain).digest("hex"),
        records: lines.length,
        unreadable,
        ...(first !== undefined ? { first } : {}),
        ...(last !== undefined ? { last } : {}),
        index,
        indexTruncated: truncated,
      },
      encryption,
      ...(retention ? { retention: { mode: retention.mode, until: retention.until.toISOString() } } : {}),
    };
    const manifestBytes = signManifest(manifest, this.options.signer);
    const target = this.options.target;
    // The object first: a manifest is only ever stored for an object that is there.
    await target.put(objectKey, stored, { contentType: "application/octet-stream", sha256: manifest.object.sha256, retention });
    await target.put(manifestKey(this.options.prefix, this.options.sensor.id, seq), manifestBytes, { contentType: "application/json", sha256: createHash("sha256").update(manifestBytes).digest("hex"), retention });
    this.state.seq = seq;
    this.state.head = createHash("sha256").update(manifestBytes).digest("hex");
    this.state.uploaded[name] = seq;
    this.saveState();
    this.stats.uploaded += 1;
    this.stats.uploadedBytes += stored.length;
    this.stats.lastSuccess = this.now();
    this.options.onEvent?.({ kind: "archive", event: "uploaded", seq, segment: name, records: lines.length, bytes: stored.length, target: target.describe });
    if (this.options.objectLegalHold && this.options.holds?.hasActive() && objectMayBeHeld(manifest as ArchiveManifest, this.options.holds.active(), indexKeyFor(await this.options.keyring.open(encryption)))) {
      await target.setLegalHold(objectKey, true);
      this.state.legalHolds.push(seq);
      this.saveState();
    }
    if (this.options.deleteLocal && !(await this.options.localHeld?.(segment))) {
      try {
        unlinkSync(segment);
      } catch (err) {
        this.error(err);
      }
    }
  }

  /** Every manifest of this sensor, oldest first, parsed but not verified. */
  private async manifests(): Promise<ArchiveManifest[]> {
    const target = this.options.target;
    const keys = await target.list(`${sensorPrefix(this.options.prefix, this.options.sensor.id)}manifests/`, MAX_ARCHIVE_MANIFESTS);
    const out: ArchiveManifest[] = [];
    for (const key of keys) {
      const bytes = await target.get(key);
      if (bytes === undefined) continue;
      try {
        out.push(JSON.parse(bytes.toString("utf8")) as ArchiveManifest);
      } catch {
        // `archive verify` reports a damaged manifest; the passes here only skip it.
      }
    }
    return out;
  }

  /** Whether an object may hold held records, opening its data key for the index. */
  private async held(manifest: ArchiveManifest): Promise<boolean> {
    const holds = this.options.holds;
    if (!holds?.hasActive()) return false;
    let indexKey: Buffer | undefined;
    try {
      indexKey = indexKeyFor(await this.options.keyring.open(manifest.encryption));
    } catch {
      // Without the key the index cannot be read: treated as naming every address.
      indexKey = undefined;
    }
    return objectMayBeHeld(manifest, holds.active(), indexKey);
  }

  /**
   * Deletes objects past `expireAfterMs`, never one a hold may cover, one under write-once
   * retention, or a manifest (the chain stays whole, and `archive verify` reports the object as
   * expired rather than missing).
   */
  async expire(): Promise<number> {
    const cutoff = this.now() - this.options.expireAfterMs;
    const expired = new Set(this.state.expired);
    let removed = 0;
    for (const manifest of await this.manifests()) {
      if (removed >= MAX_EXPIRE_PER_PASS) break;
      if (expired.has(manifest.seq) || Date.parse(manifest.created) > cutoff) continue;
      if (manifest.retention !== undefined && Date.parse(manifest.retention.until) > this.now()) continue;
      if (this.state.legalHolds.includes(manifest.seq) || (await this.held(manifest))) continue;
      await this.options.target.delete(manifest.object.key);
      this.state.expired.push(manifest.seq);
      expired.add(manifest.seq);
      removed += 1;
    }
    if (removed > 0) {
      this.saveState();
      this.stats.expired += removed;
      this.options.operatorLog?.record({ actor: "system", action: "retention.sweep", target: "archive", detail: { removedObjects: removed, cutoff: new Date(cutoff).toISOString() } });
    }
    return removed;
  }

  /**
   * Places the vendor's legal hold on every stored object an active hold may cover, and releases
   * it from objects this tier held that no hold covers any more. Runs after a hold is set or
   * lifted; a burst of changes makes one pass.
   */
  syncLegalHolds(): Promise<void> {
    if (!this.options.objectLegalHold) return Promise.resolve();
    if (this.holdPass) {
      this.holdPassAgain = true;
      return this.holdPass;
    }
    this.holdPass = (async () => {
      do {
        this.holdPassAgain = false;
        try {
          await this.legalHoldPass();
        } catch (err) {
          this.error(new Error(`archive: legal hold pass failed: ${(err as Error).message}`));
        }
      } while (this.holdPassAgain && !this.closed);
    })().finally(() => {
      this.holdPass = undefined;
    });
    return this.holdPass;
  }

  private async legalHoldPass(): Promise<void> {
    const placed = new Set(this.state.legalHolds);
    const expired = new Set(this.state.expired);
    let changed = 0;
    for (const manifest of await this.manifests()) {
      if (expired.has(manifest.seq)) continue;
      const want = await this.held(manifest);
      if (want === placed.has(manifest.seq)) continue;
      await this.options.target.setLegalHold(manifest.object.key, want);
      if (want) placed.add(manifest.seq);
      else placed.delete(manifest.seq);
      changed += 1;
    }
    if (changed > 0) {
      this.state.legalHolds = [...placed].sort((a, b) => a - b);
      this.saveState();
      this.options.onEvent?.({ kind: "archive", event: "legal-holds", changed, held: placed.size });
    }
  }

  /** Counters and gauges for `/metrics`. */
  snapshot(): ArchiveStats {
    let oldest: number | undefined;
    for (const path of listArchives(this.options.source)) {
      if (this.state.uploaded[basename(path)] !== undefined) continue;
      try {
        const at = statSync(path).mtimeMs;
        if (oldest === undefined || at < oldest) oldest = at;
      } catch {
        // Pruned between the listing and the stat.
      }
    }
    return {
      ...this.stats,
      queue: this.queue.length,
      lagSeconds: oldest === undefined ? 0 : Math.max(0, Math.round((this.now() - oldest) / 1000)),
      seq: this.state.seq,
    };
  }

  /** The Prometheus lines. */
  metricsText(): string {
    const s = this.snapshot();
    const lines = [
      ["hackerpot_archive_uploaded_total", "counter", "Segments stored as objects in the archive tier.", s.uploaded],
      ["hackerpot_archive_uploaded_bytes_total", "counter", "Bytes stored in the archive tier, as sealed.", s.uploadedBytes],
      ["hackerpot_archive_failed_total", "counter", "Upload attempts that failed (each is retried with backoff).", s.failed],
      ["hackerpot_archive_dropped_total", "counter", "Segments not queued because the upload queue was full (the next scan queues them).", s.dropped],
      ["hackerpot_archive_lost_total", "counter", "Segments the file store pruned before they were uploaded.", s.lost],
      ["hackerpot_archive_expired_total", "counter", "Objects deleted by the archive tier's own expiry.", s.expired],
      ["hackerpot_archive_queue", "gauge", "Segments waiting in the upload queue.", s.queue],
      ["hackerpot_archive_lag_seconds", "gauge", "Age of the oldest rolled segment not yet uploaded; 0 when none waits.", s.lagSeconds],
      ["hackerpot_archive_last_success_timestamp_seconds", "gauge", "When the last upload completed, as a Unix time; 0 before the first.", s.lastSuccess === undefined ? 0 : Math.floor(s.lastSuccess / 1000)],
    ] as const;
    return `${lines.map(([name, type, help, value]) => `# HELP ${name} ${help}\n# TYPE ${name} ${type}\n${name} ${value}`).join("\n")}\n`;
  }

  /** Stops the scan and waits for the upload in flight. Queued segments stay on disk for the next start. */
  async close(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.closed = true;
    await this.running;
    await this.holdPass;
  }

  /** Waits until the queue is empty (or every item is waiting on backoff past `max_attempts`). For tests and the CLI. */
  async idle(): Promise<void> {
    while (this.running) await this.running;
  }
}
