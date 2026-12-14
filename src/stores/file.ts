import { closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync, renameSync, statSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { RotatingJsonlWriter } from "./archive.js";
import { ENCRYPTED_LINE_PREFIX, RecordCipher, type RecordCipherOptions } from "./cipher.js";
import { matchesQuery } from "./query.js";
import { forEachLine, rewriteSegment } from "./rewrite.js";
import { ScoreLedger } from "./scores.js";
import type { HitAnnotation, HitQuery, HitStore, HoneypotHit, SubjectErasure, SubjectExport } from "../types.js";
import { upgradeHit } from "../detectors/legacy.js";
import { redactIncident } from "../management/redact.js";
import type { HoldCheck } from "../holds/index.js";

/** Read granularity for the streaming readers. */
const CHUNK_BYTES = 1024 * 1024;
/** Longest single line reassembled before it is abandoned as not-a-record. */
const MAX_LINE_BYTES = 8 * 1024 * 1024;
/**
 * Most records one subject export returns. One address with more retained records than this
 * is an attacker, not a person asking for their data, and the export says it was truncated.
 */
export const MAX_SUBJECT_EXPORT = 50_000;

export interface FileStoreOptions {
  /** Path to the append-only JSON Lines file hits are written to. */
  path: string;
  /** Replay the existing file on startup to rebuild per-IP scores. Default true. */
  loadOnStart?: boolean;
  /**
   * Ceiling on how many bytes of the file a single read pulls into memory. Reads take
   * the **tail** — the most recent hits — and discard a leading partial line. Default
   * 67108864 (64 MB). See `list()` for why this bound has to exist.
   */
  maxReadBytes?: number;
  /** Roll the live file into a compressed archive at this size. 0 disables rotation. Default 134217728 (128 MB). */
  maxBytes?: number;
  /** Compressed archives kept alongside the live file. 0 keeps them all. Default 10. */
  maxArchives?: number;
  /** Delete an archive older than this many ms. 0 disables age pruning. Default 0. */
  maxArchiveAgeMs?: number;
  /** gzip rolled segments. Default true. */
  compressArchives?: boolean;
  /**
   * Cap on per-IP scores held in memory. Least-recently-updated are dropped past this,
   * so an IP under active attack is never the one evicted. Default 100000.
   */
  maxScoreEntries?: number;
  /**
   * Replace credential headers (`Authorization`, `Cookie`, API-key and secret-named headers) and
   * secret-named form or JSON body fields with `[redacted]` before a hit is written, and scrub
   * the same values out of detection summaries. Default true.
   *
   * Scanners send credentials, and often stolen ones belonging to somebody else: a file that
   * keeps them verbatim for weeks is a store of other people's passwords. The dashboard has
   * always redacted what it shows; this is the same rule for what reaches the disk.
   */
  redact?: boolean;
  /** Header names this deployment knows hold a secret, redacted beyond the built-in list. */
  secretHeaders?: readonly string[];
  /** Write request headers at all. Default true; false keeps only the hit's own fields. */
  includeHeaders?: boolean;
  /** Write the request body at all. Default true; false drops it before the line is written. */
  includeBody?: boolean;
  /** Reported write/rotation failures. Recording never throws into the request path. */
  onError?: (error: Error) => void;
  /**
   * Encryption at rest: each line sealed with AES-256-GCM under `key`, and lines sealed by any
   * of `oldKeys` still readable. With only `oldKeys`, nothing new is encrypted but existing
   * encrypted lines still read. See `cipher.ts` for the format.
   */
  encryption?: RecordCipherOptions;
  /**
   * Keep fields that arrive after a hit was written (a reputation verdict) by appending an
   * annotation line, `{"annotates":"<hit id>","at":…,"reputation":{…}}`, sealed like every other
   * line, which every read of this store merges into the hit it names. Default false: the file
   * is append-only JSON Lines that log shippers tail, and a line that is not an incident would
   * reach every parser reading it. Off, `annotate` does nothing and the verdict reaches only
   * later hits, as before.
   * @experimental
   */
  annotations?: boolean;
  /**
   * Legal holds: an archive holding a record an active hold covers is never pruned (by count or
   * by age), and an erasure keeps held lines and says so. See `src/holds/index.ts`.
   * @experimental
   */
  holds?: HoldCheck;
  /**
   * Asked before an archive is pruned, after the holds: true keeps it. The object-storage tier
   * keeps a segment it has not uploaded yet.
   * @experimental
   */
  retainArchive?: (segment: string) => boolean;
  /**
   * Told about each archive once it is rolled and compressed: the object-storage tier queues it.
   * @experimental
   */
  onArchived?: (segment: string) => void;
}

/** An annotation line, as `FileStore.annotate` writes it and its readers merge it. */
interface AnnotationLine {
  annotates: string;
  at?: string;
  reputation?: HoneypotHit["reputation"];
}

/**
 * The annotation a parsed line carries, or undefined when the line is a hit (or anything else).
 * A hit always has an `ip`; an annotation never does, so neither can be taken for the other.
 */
function annotationOf(parsed: unknown): AnnotationLine | undefined {
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return undefined;
  const line = parsed as Record<string, unknown>;
  if (typeof line["annotates"] !== "string" || "ip" in line) return undefined;
  return line as unknown as AnnotationLine;
}

/** `hit` with an annotation's fields merged in. Only the fields an annotation may carry are read. */
function applyAnnotation(hit: HoneypotHit, annotation: AnnotationLine): HoneypotHit {
  const reputation = annotation.reputation;
  if (reputation === undefined || reputation === null || typeof reputation !== "object" || typeof reputation.verdict !== "string") return hit;
  return { ...hit, reputation };
}

/**
 * Append-only, dependency-free store that persists every hit as one JSON object
 * per line (JSONL). Per-IP scores are cached in memory for fast lookups and
 * rebuilt from the file on startup, so scores survive a restart. Suitable for a
 * single instance; for multiple instances sharing state, use RedisStore.
 */
export class FileStore implements HitStore {
  private readonly path: string;
  private readonly maxReadBytes: number;
  private readonly writer: RotatingJsonlWriter;
  private readonly scores: ScoreLedger;
  private readonly checkpointPath: string;
  /**
   * Queued-but-not-yet-written hits, FIFO, mirroring the writer's own buffer. Scores
   * move into the ledger only when the writer reports the line durable, so at rotation
   * the ledger is exactly "what the archives hold" — see `writeCheckpoint`.
   */
  private readonly inFlight: Array<{ ip: string; score: number }> = [];
  private readonly onError: ((error: Error) => void) | undefined;
  /** True once a read had to drop older records to stay under `maxReadBytes`. */
  truncated = false;
  private readonly redact: boolean;
  private readonly secretHeaders: readonly string[];
  private readonly includeHeaders: boolean;
  private readonly includeBody: boolean;
  private readonly cipher: RecordCipher | undefined;
  /** Lines skipped because they are encrypted and no configured key opens them. */
  undecryptable = 0;
  private readonly annotations: boolean;
  private readonly holds: HoldCheck | undefined;
  /** Which archives held a held record, for the active holds as they were: `<hold ids>` → segment → held. */
  private heldSegments: { key: string; segments: Map<string, boolean> } = { key: "", segments: new Map() };

  constructor(options: FileStoreOptions) {
    this.path = options.path;
    this.maxReadBytes = Math.max(1024, options.maxReadBytes ?? 64 * 1024 * 1024);
    this.scores = new ScoreLedger(options.maxScoreEntries ?? 100_000);
    this.onError = options.onError;
    this.redact = options.redact ?? true;
    this.secretHeaders = options.secretHeaders ?? [];
    this.includeHeaders = options.includeHeaders ?? true;
    this.includeBody = options.includeBody ?? true;
    this.annotations = options.annotations ?? false;
    this.holds = options.holds;
    this.cipher = options.encryption && (options.encryption.key !== undefined || (options.encryption.oldKeys?.length ?? 0) > 0) ? new RecordCipher(options.encryption) : undefined;
    mkdirSync(dirname(this.path), { recursive: true });
    this.checkpointPath = `${this.path}.scores.json`;
    if (options.loadOnStart ?? true) this.replay();
    const writerOptions: ConstructorParameters<typeof RotatingJsonlWriter>[0] = {
      path: this.path,
      onRotate: () => this.writeCheckpoint(),
      onDurable: (count) => this.commitScores(count),
      onDrop: (count) => this.inFlight.splice(0, count),
      maxBytes: options.maxBytes ?? 128 * 1024 * 1024,
      maxArchives: options.maxArchives ?? 10,
      maxAgeMs: options.maxArchiveAgeMs ?? 0,
      compress: options.compressArchives ?? true,
    };
    if (options.onError) writerOptions.onError = options.onError;
    const retainArchive = options.retainArchive;
    if (this.holds || retainArchive) writerOptions.retain = async (segment) => (retainArchive?.(segment) ?? false) || (await this.segmentHeld(segment));
    if (options.onArchived) writerOptions.onArchived = options.onArchived;
    this.writer = new RotatingJsonlWriter(writerOptions);
  }

  /** True when new lines are written encrypted. */
  get encrypted(): boolean {
    return this.cipher?.encrypts === true;
  }

  /**
   * The JSON text of one stored line: decrypted when sealed, as-is when plain, undefined when
   * sealed and no configured key opens it. Every reader goes through this, which is what lets
   * plain and encrypted lines share a file during a migration.
   */
  private decode(line: string): string | undefined {
    const text = this.cipher ? this.cipher.open(line) : line.startsWith(ENCRYPTED_LINE_PREFIX) ? undefined : line;
    if (text === undefined) this.undecryptable += 1;
    return text;
  }

  /**
   * One stored line as a hit or an annotation, or undefined for a damaged or unreadable one.
   * Every reader goes through this, so an annotation line is never shown as an incident.
   */
  private parseRecord(line: string): { hit: HoneypotHit } | { annotation: AnnotationLine } | undefined {
    const text = this.decode(line);
    if (text === undefined) return undefined;
    try {
      const parsed: unknown = JSON.parse(text);
      const annotation = annotationOf(parsed);
      if (annotation !== undefined) return { annotation };
      return { hit: upgradeHit(parsed as HoneypotHit) };
    } catch {
      return undefined;
    }
  }

  /**
   * Whether an archive holds a record an active hold covers. Read once per archive while the same
   * holds are active: a pruning pass asks about the same old archives at every roll. A line no
   * configured key opens cannot be matched, and does not keep its archive.
   * @experimental
   */
  async segmentHeld(segment: string): Promise<boolean> {
    const holds = this.holds;
    if (!holds?.hasActive()) return false;
    const key = holds.active().map((hold) => hold.id).join(",");
    if (this.heldSegments.key !== key) this.heldSegments = { key, segments: new Map() };
    const known = this.heldSegments.segments.get(segment);
    if (known !== undefined) return known;
    let held = false;
    await forEachLine(segment, (line) => {
      const record = this.parseRecord(line);
      if (record !== undefined && "hit" in record && holds.isHeld(record.hit)) {
        held = true;
        return false;
      }
      return undefined;
    });
    this.heldSegments.segments.set(segment, held);
    return held;
  }

  /** Compressed archives rolled off the live file, newest first. */
  archives(): string[] {
    return this.writer.archives();
  }

  /** Records discarded because the write buffer was saturated. See `RotatingJsonlWriter.append`. */
  get dropped(): number {
    return this.writer.dropped;
  }

  /** Flushes buffered writes and releases the file handle. */
  async close(): Promise<void> {
    await this.writer.close();
  }

  /**
   * Streams the file from `fromByte`, handing each complete line to `onLine`.
   *
   * Nothing here ever holds more than one chunk plus one line, which is the whole
   * point: both read paths used `readFileSync` on a file that is append-only, never
   * rotated, and grown by the attacker — one JSON record per malicious request, headers
   * and up to 64 KB of body included. So the file's size is a remote input, and loading
   * it whole was a remote OOM on two separate paths:
   *
   *  - `list()`, which every management endpoint sits on (`/incidents`, `/stats`,
   *    `/metrics`, `/ioc`, `/sessions`, `/actors`) and which Prometheus typically
   *    scrapes every 15s — so the operator's view of an attack dies exactly when they
   *    need it, and takes the honeypot process with it, since the store shares it.
   *  - `replay()` at construction, which is worse: the process then cannot start at
   *    all. An attacker inflates the file, the next restart (a deploy, a crash, the OOM
   *    above) fails, and retries keep failing — the honeypot is off until someone
   *    manually truncates the file.
   *
   * Streaming fixes both without giving anything up: `replay()` still sees every record,
   * so per-IP scores stay complete and blocking decisions are unchanged.
   */
  private eachLine(fromByte: number, onLine: (line: string) => void): void {
    const fd = openSync(this.path, "r");
    try {
      const chunk = Buffer.allocUnsafe(CHUNK_BYTES);
      // Decode across chunk boundaries: a record holding non-ASCII (a captured path,
      // header, or body — routinely UTF-8) that straddles the 1 MB read boundary would
      // otherwise have that character replaced, silently corrupting a stored incident on
      // the way back out.
      const decoder = new StringDecoder("utf8");
      let position = fromByte;
      let carry = "";
      for (;;) {
        const read = readSync(fd, chunk, 0, CHUNK_BYTES, position);
        if (read <= 0) break;
        position += read;
        const text = carry + decoder.write(chunk.subarray(0, read));
        const lines = text.split("\n");
        // The last element is a partial line (or "" when the chunk ended on a newline).
        carry = lines.pop() ?? "";
        // A file with no newlines at all — foreign content, or a single colossal record
        // — must not turn the carry into the unbounded buffer we just removed.
        if (carry.length > MAX_LINE_BYTES) carry = "";
        for (const line of lines) onLine(line);
      }
      const tail = carry + decoder.end();
      if (tail) onLine(tail);
    } finally {
      closeSync(fd);
    }
  }

  /**
   * Rebuilds per-IP scores: the checkpoint of everything already rotated away, plus
   * every record still in the live segment.
   *
   * Rotation would otherwise have quietly broken what `load_on_start` promises. Replay
   * reads the live segment, and rotation is what empties it — so after the first roll an
   * attacker's accrued suspicion silently reset to whatever the current segment held.
   * That is a security regression, not just lost history: cumulative score is what
   * crosses the block threshold, so a long-running attacker would be handed a clean
   * slate by an unrelated restart.
   *
   * The checkpoint closes it. It is written at each roll, at the one moment the live
   * segment is empty, so "checkpoint + live segment" is exactly the full history with
   * nothing counted twice. It is also small and bounded (one number per tracked IP,
   * capped by `maxScoreEntries`), which is why this stays a fast synchronous read
   * instead of decompressing gigabytes of archives at boot.
   */
  private replay(): void {
    try {
      if (existsSync(this.checkpointPath)) {
        const saved = JSON.parse(readFileSync(this.checkpointPath, "utf8")) as Record<string, number>;
        this.scores.seed(saved);
      }
    } catch (err) {
      // A damaged checkpoint costs history, not startup.
      this.onError?.(err instanceof Error ? err : new Error(String(err)));
    }
    if (!existsSync(this.path)) return;
    this.eachLine(0, (line) => {
      if (!line.trim()) return;
      const text = this.decode(line);
      if (text === undefined) return;
      try {
        const hit = JSON.parse(text) as HoneypotHit;
        // An annotation line names a hit, not an address, and carries no score.
        if (typeof hit?.ip !== "string" || annotationOf(hit) !== undefined) return;
        this.scores.add(hit.ip, hit.score);
      } catch {
        // Skip a corrupt/partial line rather than failing startup.
      }
    });
  }

  /**
   * Persists the score ledger. Called only at rotation, while the live segment is
   * empty — see `replay()` for why that timing is what keeps the sum exact. Written to
   * a temp file and renamed so a crash mid-write can never leave a half-parsed
   * checkpoint behind.
   */
  private writeCheckpoint(): void {
    try {
      const temp = `${this.checkpointPath}.tmp`;
      writeFileSync(temp, JSON.stringify(this.scores.entries()));
      renameSync(temp, this.checkpointPath);
    } catch (err) {
      // Never let a checkpoint failure stop the honeypot recording hits.
      this.onError?.(err instanceof Error ? err : new Error(String(err)));
    }
  }

  /**
   * Appends the hit, asynchronously and batched — never `appendFileSync`.
   *
   * The returned promise settles once the line is written, so `await record(); list()`
   * still sees it and ordering is unchanged. What changed is that the write no longer
   * halts the event loop: a synchronous append froze every other in-flight request for
   * the duration of the disk write, at a frequency the attacker chose. See
   * `RotatingJsonlWriter` for that and for how the file is kept from filling the disk.
   */
  record(hit: HoneypotHit): Promise<void> {
    this.inFlight.push({ ip: hit.ip, score: hit.score });
    const json = JSON.stringify(this.forDisk(hit));
    return this.writer.append(this.cipher ? this.cipher.seal(json) : json);
  }

  /**
   * Appends an annotation line naming the hit, when `annotations` is on; does nothing otherwise.
   * The hit's own line is never rewritten: the file stays append-only, and the readers merge
   * the annotation into the hit as they stream past it. A reader that sees the annotation but
   * not its hit (the hit rolled into an archive, or fell outside the read window) ignores it.
   * @experimental
   */
  annotate(id: string, patch: HitAnnotation): Promise<void> | undefined {
    if (!this.annotations || patch.reputation === undefined || id === "") return undefined;
    // A placeholder in the score queue: the writer reports durable lines by count, and this
    // line must take its place in that count without adding a score to anybody.
    this.inFlight.push({ ip: "", score: 0 });
    const json = JSON.stringify({ annotates: id, at: new Date().toISOString(), reputation: patch.reputation } satisfies AnnotationLine);
    return this.writer.append(this.cipher ? this.cipher.seal(json) : json);
  }

  /**
   * The copy of a hit that is written: redacted, and without headers or body when those are
   * off. The caller's object is never changed, because the engine still hands it to the
   * other stores, the notifier and the response action after this.
   */
  private forDisk(hit: HoneypotHit): HoneypotHit {
    let out = this.redact ? redactIncident(hit, { credentials: true, secretHeaders: this.secretHeaders }) : hit;
    if (!this.includeHeaders || (!this.includeBody && out.body !== undefined)) {
      out = { ...out };
      if (!this.includeHeaders) out.headers = {};
      if (!this.includeBody) out.body = undefined;
    }
    return out;
  }

  /** Moves the oldest `count` queued hits into the ledger, now that they are on disk. */
  private commitScores(count: number): void {
    for (const entry of this.inFlight.splice(0, count)) if (entry.ip !== "") this.scores.add(entry.ip, entry.score);
  }

  /**
   * The most recent hits in the file, skipping any line that won't parse.
   *
   * `replay()` already tolerated a corrupt line; this did not, and it is the read path
   * the whole management API sits on (`/incidents`, `/stats`, `/metrics`, `/ioc`,
   * `/sessions`, `/actors` all call it). One truncated line — a crash mid-append, a
   * full disk, two instances sharing a path — turned every one of those endpoints into
   * a permanent 500, so the operator loses visibility into an ongoing attack at exactly
   * the moment they need it. A malformed line is a damaged record, not a reason to stop
   * serving the intact ones.
   *
   * Bounded to the newest `maxReadBytes` of the file and streamed a chunk at a time —
   * see `eachLine()`. When the file is larger than that, older records are not returned
   * and `truncated` is set.
   */
  list(): HoneypotHit[] {
    if (!existsSync(this.path)) return [];
    const size = statSync(this.path).size;
    // Read only the newest `maxReadBytes`. The recent window is what an operator
    // responding to a live attack is reading anyway, and it is what keeps every
    // management endpoint answering however large the file has grown.
    const from = Math.max(0, size - this.maxReadBytes);
    if (from > 0) this.truncated = true;

    const hits: HoneypotHit[] = [];
    // Where each hit sits, for an annotation line further down. As large as `hits` at most.
    const at = new Map<string, number>();
    let first = true;
    this.eachLine(from, (line) => {
      // A non-zero offset almost certainly lands mid-record; drop that partial line
      // rather than handing a half-record to JSON.parse.
      if (first) {
        first = false;
        if (from > 0) return;
      }
      if (!line.trim()) return;
      // Skip a corrupt/partial line rather than failing every read.
      const record = this.parseRecord(line);
      if (record === undefined) return;
      if ("annotation" in record) {
        const index = at.get(record.annotation.annotates);
        if (index !== undefined) hits[index] = applyAnnotation(hits[index]!, record.annotation);
        return;
      }
      at.set(record.hit.id, hits.length);
      hits.push(record.hit);
    });
    return hits;
  }

  /**
   * The same read as `list()`, but only the matching hits are ever retained.
   *
   * `list()` builds an array of every parsed record in the read window — up to
   * `maxReadBytes` (64 MB) of JSON — and the caller then throws nearly all of it away.
   * Streaming into a bounded window instead means a `?limit=100` read holds a hundred
   * objects rather than however many the file happens to contain, which is the
   * difference between a constant cost and one an attacker sets by filling the log.
   */
  query(query: HitQuery): HoneypotHit[] {
    if (!existsSync(this.path)) return [];
    const size = statSync(this.path).size;
    const from = Math.max(0, size - this.maxReadBytes);
    if (from > 0) this.truncated = true;

    const limit = query.limit !== undefined && query.limit >= 0 ? query.limit : Infinity;
    // A ring buffer, not `push` + `shift`: shifting a bounded window on every matching
    // record is O(limit) per record, so a large file with `?limit=1000` would spend
    // more time re-indexing the window than reading the file. Writes here are O(1).
    const ring: HoneypotHit[] = [];
    // Which slot each retained hit is in, for an annotation line further down. Kept in step
    // with the ring, so it never holds more entries than the window does.
    const slots = new Map<string, number>();
    let next = 0;
    let seen = 0;
    const keep = (hit: HoneypotHit): void => {
      // A zero window keeps nothing — and would make the modulo below a division by
      // zero, so it is handled before any indexing.
      if (limit === 0) return;
      seen += 1;
      if (limit === Infinity) {
        slots.set(hit.id, ring.length);
        ring.push(hit);
        return;
      }
      if (ring.length < limit) {
        slots.set(hit.id, ring.length);
        ring.push(hit);
      } else {
        const evicted = ring[next]!;
        if (slots.get(evicted.id) === next) slots.delete(evicted.id);
        ring[next] = hit;
        slots.set(hit.id, next);
      }
      next = (next + 1) % limit;
    };
    let first = true;
    this.eachLine(from, (line) => {
      if (first) {
        first = false;
        // A non-zero offset lands mid-record; drop that partial line.
        if (from > 0) return;
      }
      if (!line.trim()) return;
      // A damaged record is not a reason to stop serving the intact ones.
      const record = this.parseRecord(line);
      if (record === undefined) return;
      if ("annotation" in record) {
        // An annotation changes no field a query filters on, so it only ever updates a hit
        // already kept.
        const slot = slots.get(record.annotation.annotates);
        if (slot !== undefined) ring[slot] = applyAnnotation(ring[slot]!, record.annotation);
        return;
      }
      if (!matchesQuery(record.hit, query)) return;
      keep(record.hit);
    });
    // Unwrap the ring back into chronological order. Once it has wrapped, the oldest
    // retained record sits at `next`; before that it is already in order.
    if (limit === Infinity || seen <= limit) return ring;
    return [...ring.slice(next), ...ring.slice(0, next)];
  }

  scoreFor(ip: string): number {
    return this.scores.get(ip);
  }

  /** Every segment, oldest first: the archives, then the live file. */
  private segments(): string[] {
    return [...this.writer.archives().reverse(), this.path];
  }

  /**
   * Every record from `ip` across the live file and every archive, compressed or not, oldest
   * first, capped at `MAX_SUBJECT_EXPORT`. Read-only, so it runs beside the writer; a hit
   * appended during the walk may or may not be included.
   */
  async exportSubject(ip: string): Promise<SubjectExport[]> {
    // Lets a roll in progress finish, so a segment is never read half-compressed.
    await this.writer.flush();
    const hits: HoneypotHit[] = [];
    const at = new Map<string, number>();
    let truncated = false;
    for (const segment of this.segments()) {
      await forEachLine(segment, (line) => {
        const record = this.parseRecord(line);
        if (record === undefined) return;
        if ("annotation" in record) {
          const index = at.get(record.annotation.annotates);
          if (index !== undefined) hits[index] = applyAnnotation(hits[index]!, record.annotation);
          return;
        }
        const hit = record.hit;
        if (hit.ip !== ip) return;
        if (hits.length >= MAX_SUBJECT_EXPORT) {
          truncated = true;
          return false;
        }
        at.set(hit.id, hits.length);
        hits.push(hit);
      });
      if (truncated) break;
    }
    return [{ store: "file", hits, truncated }];
  }

  /**
   * Removes every record from `ip` from the live file and every archive, and its score from
   * the ledger and the rotation checkpoint.
   *
   * The writer is paused for the duration (see `RotatingJsonlWriter.exclusive`), so no append
   * or roll races the rewrite. Each segment is rewritten through a temporary file and renamed
   * over the original, keeping its mtime so archive pruning is not postponed. A line that is
   * encrypted under a key this store does not hold cannot be matched, so it is kept and counted
   * in the report's errors rather than silently claimed as erased.
   */
  async eraseSubject(ip: string): Promise<SubjectErasure[]> {
    const report: SubjectErasure = { store: "file", removed: 0, scores: 0, files: 0 };
    const errors: string[] = [];
    let unreadable = 0;
    let held = 0;
    // Ids of the hits removed so far, oldest segment first, so an annotation written after its
    // hit (in the same segment or a later one) is removed too.
    const erasedIds = new Set<string>();
    await this.writer.exclusive(async () => {
      for (const segment of this.segments()) {
        try {
          const result = await rewriteSegment(segment, (line) => {
            const text = this.cipher ? this.cipher.open(line) : line.startsWith(ENCRYPTED_LINE_PREFIX) ? undefined : line;
            if (text === undefined) {
              unreadable += 1;
              return line;
            }
            try {
              const parsed = JSON.parse(text) as HoneypotHit;
              // An annotation of an erased hit goes with it: it names the hit, and the verdict
              // it carries is about the address being erased.
              const annotation = annotationOf(parsed);
              if (annotation !== undefined) return erasedIds.has(annotation.annotates) ? undefined : line;
              if (parsed.ip !== ip) return line;
              // Defence in depth: `SubjectRequests` refuses an erasure that reaches held data
              // before it gets here, and a direct caller still never removes a held line.
              if (this.holds?.isHeld(upgradeHit(parsed))) {
                held += 1;
                return line;
              }
              if (typeof parsed.id === "string" && erasedIds.size < MAX_SUBJECT_EXPORT) erasedIds.add(parsed.id);
              return undefined;
            } catch {
              return line;
            }
          });
          report.removed += result.removed;
          if (result.rewritten) report.files! += 1;
        } catch (err) {
          errors.push(`${segment}: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
    });
    if (this.scores.delete(ip)) report.scores += 1;
    try {
      if (existsSync(this.checkpointPath)) {
        const saved = JSON.parse(readFileSync(this.checkpointPath, "utf8")) as Record<string, number>;
        if (Object.hasOwn(saved, ip)) {
          delete saved[ip];
          const temp = `${this.checkpointPath}.tmp`;
          writeFileSync(temp, JSON.stringify(saved));
          renameSync(temp, this.checkpointPath);
          report.scores += 1;
        }
      }
    } catch (err) {
      errors.push(`${this.checkpointPath}: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (unreadable > 0) errors.push(`${unreadable} encrypted line(s) could not be opened with the configured keys and were kept`);
    if (held > 0) errors.push(`${held} record(s) under a legal hold were kept`);
    if (errors.length > 0) report.errors = errors;
    return [report];
  }
}
