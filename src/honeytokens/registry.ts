/**
 * The registry of planted honeytokens: what was planted, where, by whom, and whether anybody
 * has used it.
 *
 * A honeytoken is only as useful as the answer to "where did this come from?". A configured
 * `[detectors.honeytoken] tokens` entry carries a label at best, and an operator who planted
 * forty fake keys across repositories, wikis and CI systems a year ago cannot say which one an
 * attacker is replaying. The registry keeps that inventory beside the material, marks a token
 * triggered with its first and last use, and is what the honeytoken detector watches.
 *
 * Three backings: memory (a library user, a test), a file (one JSON object per line, sealed with
 * the file store's cipher when encryption is on), and Redis (shared by every replica, with use
 * counts kept by `HINCRBY` so two replicas never overwrite each other's counts). Every backing
 * holds the whole set in memory too: the detector reads it synchronously on every request, and
 * a network round trip per request to look up bait is the bargain this library refuses.
 *
 * Memory budget: at most `MAX_HONEYTOKENS` records of a few hundred bytes each, about 5 MB at
 * the cap, plus the matcher's maps over the same records.
 */
import { existsSync, readFileSync } from "node:fs";
import { chmod, readFile, rename, writeFile } from "node:fs/promises";
import type { Redis } from "ioredis";
import { systemClock, type Clock } from "../internal/clock.js";
import type { RecordCipher } from "../stores/cipher.js";
import { HoneytokenMatcher, MIN_SUBSTRING_TOKEN_CHARS } from "./matcher.js";
import { tenantNameProblem } from "../tenancy.js";
import { HONEYTOKEN_KINDS, honeytokenView, isWatched, type HoneytokenRecord, type HoneytokenView } from "./types.js";

/**
 * Most tokens one registry holds. Ten thousand is far past any planting programme run by hand,
 * and keeps the in-memory copy and the matcher in single-digit megabytes. Public so a
 * configured `max_tokens` above it can be refused rather than silently capped.
 * @experimental
 */
export const MAX_HONEYTOKENS = 10_000;

/**
 * Longest free-text field (location, owner, system, a tag) a record keeps.
 * @experimental
 */
export const MAX_HONEYTOKEN_FIELD_CHARS = 256;

/** @experimental */
export class HoneytokenRegistryError extends Error {
  override name = "HoneytokenRegistryError";
}

/**
 * Where planted tokens are kept. Every method that persists may reject; the request path never
 * awaits one, so a failing backing costs the bookkeeping, never a response.
 * @experimental
 */
export interface HoneytokenRegistry {
  /** The index the detector reads, rebuilt whenever the set changes. Synchronous. */
  readonly matcher: HoneytokenMatcher;
  /** Every record, without material, newest first. */
  list(): HoneytokenView[];
  /** One record, with its material. For the process that planted it; never sent anywhere. */
  get(id: string): HoneytokenRecord | undefined;
  /** Registers a new token. Rejects past `MAX_HONEYTOKENS`, on a duplicate id, or a malformed record. */
  add(record: HoneytokenRecord): Promise<HoneytokenView>;
  /** Stops watching a token. Undefined when there is no such id. */
  retire(id: string): Promise<HoneytokenView | undefined>;
  /**
   * Counts one use. Synchronous and never throws: called from the engine as an incident is
   * recorded, with persistence left to a later write. Undefined when the id is unknown.
   */
  recordUse(id: string, at: Date): HoneytokenRecord | undefined;
  /** Writes anything pending. */
  flush(): Promise<void>;
  /** Re-reads the backing, picking up tokens another process added or retired. */
  refresh(): Promise<void>;
  /** Stops timers and flushes. */
  close(): Promise<void>;
}

/** @experimental */
export interface HoneytokenRegistryOptions {
  /** Prefix URL and document tokens are served under. Default `/t/`. */
  urlPrefix?: string;
  /** Most records held. Default and ceiling `MAX_HONEYTOKENS`. */
  maxTokens?: number;
  clock?: Clock;
  /** Persistence failures. The registry keeps working from memory. */
  onError?: (error: Error) => void;
}

function str(value: unknown, max = MAX_HONEYTOKEN_FIELD_CHARS): string | undefined {
  return typeof value === "string" && value !== "" ? value.slice(0, max) : undefined;
}

function iso(value: unknown): string | undefined {
  return typeof value === "string" && Number.isFinite(Date.parse(value)) ? value : undefined;
}

/**
 * A record read back from a file or Redis, checked field by field. Undefined for anything that
 * is not a usable record: a damaged line must not take the intact ones with it, and a record
 * with a non-numeric use count must not turn every later count into `NaN`.
 * @experimental
 */
export function sanitizeHoneytoken(raw: unknown): HoneytokenRecord | undefined {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const r = raw as Record<string, unknown>;
  const id = str(r["id"], 64);
  const kind = r["kind"];
  const match = r["match"];
  const fingerprint = str(r["fingerprint"], 64);
  const location = str(r["location"]);
  const createdAt = iso(r["createdAt"]);
  if (id === undefined || fingerprint === undefined || location === undefined || createdAt === undefined) return undefined;
  if (typeof kind !== "string" || !(HONEYTOKEN_KINDS as readonly string[]).includes(kind)) return undefined;
  if (match !== "path" && match !== "substring" && match !== "sha256") return undefined;
  const value = str(r["value"], 4096);
  const sha256 = typeof r["sha256"] === "string" && /^[0-9a-f]{64}$/.test(r["sha256"]) ? r["sha256"] : undefined;
  if (match === "sha256" ? sha256 === undefined : value === undefined) return undefined;
  const status = r["status"] === "retired" || r["status"] === "triggered" ? r["status"] : "active";
  const uses = typeof r["uses"] === "number" && Number.isFinite(r["uses"]) && r["uses"] >= 0 ? Math.floor(r["uses"]) : 0;
  const record: HoneytokenRecord = {
    id,
    kind: kind as HoneytokenRecord["kind"],
    match,
    fingerprint,
    location,
    createdAt,
    status,
    uses,
    updatedAt: iso(r["updatedAt"]) ?? createdAt,
  };
  if (value !== undefined && match !== "sha256") record.value = value;
  if (sha256 !== undefined && match === "sha256") record.sha256 = sha256;
  const owner = str(r["owner"]);
  if (owner !== undefined) record.owner = owner;
  const system = str(r["system"]);
  if (system !== undefined) record.system = system;
  // A tenant that does not read back as a tenant id is dropped, which leaves the token visible
  // to unbound readers only: never to the wrong tenant.
  if (typeof r["tenant"] === "string" && tenantNameProblem(r["tenant"]) === undefined) record.tenant = r["tenant"];
  if (Array.isArray(r["tags"])) {
    const tags = r["tags"].map((tag) => str(tag)).filter((tag): tag is string => tag !== undefined).slice(0, 32);
    if (tags.length > 0) record.tags = tags;
  }
  for (const key of ["expiresAt", "retiredAt", "firstUsedAt", "lastUsedAt"] as const) {
    const at = iso(r[key]);
    if (at !== undefined) record[key] = at;
  }
  return record;
}

/**
 * Two copies of one record, reconciled: the later edit wins, uses never go backwards, the first
 * use is the earliest either saw and the last the latest. Retirement is final, so a copy that
 * missed it cannot bring a token back.
 * @experimental
 */
export function mergeHoneytoken(a: HoneytokenRecord, b: HoneytokenRecord): HoneytokenRecord {
  const later = Date.parse(b.updatedAt) > Date.parse(a.updatedAt) ? b : a;
  const merged: HoneytokenRecord = { ...later, uses: Math.max(a.uses, b.uses) };
  const first = [a.firstUsedAt, b.firstUsedAt].filter((x): x is string => x !== undefined).sort()[0];
  const last = [a.lastUsedAt, b.lastUsedAt].filter((x): x is string => x !== undefined).sort().at(-1);
  if (first !== undefined) merged.firstUsedAt = first;
  if (last !== undefined) merged.lastUsedAt = last;
  if (a.status === "retired" || b.status === "retired") {
    merged.status = "retired";
    const retiredAt = a.retiredAt ?? b.retiredAt;
    if (retiredAt !== undefined) merged.retiredAt = retiredAt;
  } else if (merged.uses > 0) merged.status = "triggered";
  return merged;
}

/** Refuses a record that could never match, or would match too much. */
function validate(record: HoneytokenRecord): void {
  if (sanitizeHoneytoken(record) === undefined) throw new HoneytokenRegistryError(`honeytoken "${String(record.id).slice(0, 64)}" is malformed`);
  if (record.match === "substring" && (record.value?.length ?? 0) < MIN_SUBSTRING_TOKEN_CHARS) {
    // A short value matches ordinary traffic, and a honeytoken that fires on a real visitor is
    // proof against the wrong person.
    throw new HoneytokenRegistryError(`honeytoken "${record.id}" is shorter than ${MIN_SUBSTRING_TOKEN_CHARS} characters, short enough to appear in ordinary requests`);
  }
}

/**
 * A registry held only in this process. The base the file and Redis backings extend.
 * @experimental
 */
export class MemoryHoneytokenRegistry implements HoneytokenRegistry {
  protected readonly records = new Map<string, HoneytokenRecord>();
  protected readonly urlPrefix: string;
  protected readonly maxTokens: number;
  protected readonly clock: Clock;
  protected readonly onError: ((error: Error) => void) | undefined;
  private current: HoneytokenMatcher;
  /** When the matcher was built, so a token passing its expiry drops out without a change. */
  private builtAt = 0;
  private nextExpiry = Number.POSITIVE_INFINITY;

  constructor(options: HoneytokenRegistryOptions = {}) {
    this.urlPrefix = options.urlPrefix ?? "/t/";
    if (!this.urlPrefix.startsWith("/") || !this.urlPrefix.endsWith("/")) throw new HoneytokenRegistryError(`the URL token prefix must start and end with "/", got "${this.urlPrefix}"`);
    this.maxTokens = Math.min(options.maxTokens ?? MAX_HONEYTOKENS, MAX_HONEYTOKENS);
    this.clock = options.clock ?? systemClock;
    this.onError = options.onError;
    this.current = new HoneytokenMatcher([], this.urlPrefix);
  }

  get matcher(): HoneytokenMatcher {
    // Checked on read, so an expired token stops matching on time without a timer.
    if (this.clock.now() >= this.nextExpiry) this.rebuild();
    return this.current;
  }

  get size(): number {
    return this.records.size;
  }

  protected rebuild(): void {
    const now = this.clock.now();
    const watched: HoneytokenRecord[] = [];
    let nextExpiry = Number.POSITIVE_INFINITY;
    for (const record of this.records.values()) {
      if (!isWatched(record, now)) continue;
      watched.push(record);
      if (record.expiresAt !== undefined) nextExpiry = Math.min(nextExpiry, Date.parse(record.expiresAt));
    }
    this.current = new HoneytokenMatcher(watched, this.urlPrefix);
    this.builtAt = now;
    this.nextExpiry = nextExpiry;
  }

  list(): HoneytokenView[] {
    return [...this.records.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt)).map(honeytokenView);
  }

  get(id: string): HoneytokenRecord | undefined {
    return this.records.get(id);
  }

  async add(record: HoneytokenRecord): Promise<HoneytokenView> {
    validate(record);
    if (this.records.has(record.id)) throw new HoneytokenRegistryError(`a honeytoken with id "${record.id}" already exists`);
    if (this.records.size >= this.maxTokens) throw new HoneytokenRegistryError(`the registry is full (${this.maxTokens} tokens); retire tokens or raise max_tokens up to ${MAX_HONEYTOKENS}`);
    const clean = sanitizeHoneytoken(record)!;
    this.records.set(clean.id, clean);
    this.rebuild();
    await this.persistAdd(clean);
    return honeytokenView(clean);
  }

  async retire(id: string): Promise<HoneytokenView | undefined> {
    const record = this.records.get(id);
    if (!record) return undefined;
    if (record.status !== "retired") {
      const at = new Date(this.clock.now()).toISOString();
      record.status = "retired";
      record.retiredAt = at;
      record.updatedAt = at;
      this.rebuild();
      await this.persistRecord(record);
    }
    return honeytokenView(record);
  }

  recordUse(id: string, at: Date): HoneytokenRecord | undefined {
    const record = this.records.get(id);
    if (!record) return undefined;
    const when = at.toISOString();
    record.uses += 1;
    record.firstUsedAt ??= when;
    if (record.lastUsedAt === undefined || when > record.lastUsedAt) record.lastUsedAt = when;
    if (record.status === "active") record.status = "triggered";
    record.updatedAt = when;
    try {
      this.persistUse(record, at);
    } catch (err) {
      this.onError?.(err as Error);
    }
    return record;
  }

  /** Replaces the held set with `records` merged into it, and rebuilds the matcher. */
  protected absorb(records: Iterable<HoneytokenRecord>): void {
    let changed = false;
    for (const incoming of records) {
      const held = this.records.get(incoming.id);
      if (held === undefined) {
        if (this.records.size >= this.maxTokens) continue;
        this.records.set(incoming.id, incoming);
        changed = true;
        continue;
      }
      const merged = mergeHoneytoken(held, incoming);
      if (JSON.stringify(merged) !== JSON.stringify(held)) {
        // Mutated in place: the engine may hold this record while an incident is built.
        Object.assign(held, merged);
        changed = true;
      }
    }
    if (changed || this.builtAt === 0) this.rebuild();
  }

  protected async persistAdd(_record: HoneytokenRecord): Promise<void> {}
  protected async persistRecord(_record: HoneytokenRecord): Promise<void> {}
  protected persistUse(_record: HoneytokenRecord, _at: Date): void {}
  async flush(): Promise<void> {}
  async refresh(): Promise<void> {}
  async close(): Promise<void> {}
}

/** @experimental */
export interface FileHoneytokenRegistryOptions extends HoneytokenRegistryOptions {
  /** The registry file. Created with mode 0600. */
  path: string;
  /** Seals each line, as the file store does when encryption is on. */
  cipher?: RecordCipher;
  /** How long use counts may wait before they are written. Default 2000 ms. */
  flushMs?: number;
  /** How often the file is re-read for tokens another process added. Default 30000 ms; 0 never. */
  refreshMs?: number;
}

/**
 * A registry in a file: one JSON object per line, each sealed when a cipher is given.
 *
 * The file is rewritten whole (to a temporary sibling, then renamed) rather than appended to,
 * because a use updates a record that already exists. Before every write the file is read back
 * and merged, so a token the `hackerpot tokens` command added or retired while the service was
 * running is kept rather than overwritten. Two writers racing between that read and the rename
 * can still lose one write; the next refresh brings it back from whichever copy holds it.
 * @experimental
 */
export class FileHoneytokenRegistry extends MemoryHoneytokenRegistry {
  readonly path: string;
  private readonly cipher: RecordCipher | undefined;
  private readonly flushMs: number;
  private flushTimer: NodeJS.Timeout | undefined;
  private refreshTimer: NodeJS.Timeout | undefined;
  private writing: Promise<void> = Promise.resolve();
  private dirty = false;
  /** Lines that would not open or parse, reported once per read. */
  damaged = 0;

  constructor(options: FileHoneytokenRegistryOptions) {
    super(options);
    this.path = options.path;
    this.cipher = options.cipher;
    this.flushMs = options.flushMs ?? 2000;
    // Read once, synchronously, at construction: the service builds this before any listener
    // binds, and a detector built over an empty set that filled in later would miss the first
    // requests after a restart.
    if (existsSync(this.path)) this.absorb(this.parse(readFileSync(this.path, "utf8")));
    else this.absorb([]);
    const refreshMs = options.refreshMs ?? 30_000;
    if (refreshMs > 0) {
      this.refreshTimer = setInterval(() => {
        this.refresh().catch((err: unknown) => this.onError?.(err as Error));
      }, refreshMs);
      this.refreshTimer.unref();
    }
  }

  private parse(text: string): HoneytokenRecord[] {
    const out: HoneytokenRecord[] = [];
    let damaged = 0;
    for (const line of text.split("\n")) {
      if (line.trim() === "") continue;
      const plain = this.cipher ? this.cipher.open(line) : line;
      let record: HoneytokenRecord | undefined;
      try {
        record = plain === undefined ? undefined : sanitizeHoneytoken(JSON.parse(plain));
      } catch {
        record = undefined;
      }
      if (record) out.push(record);
      else damaged++;
    }
    this.damaged = damaged;
    if (damaged > 0) this.onError?.(new HoneytokenRegistryError(`${damaged} line(s) of ${this.path} could not be read (damaged, or sealed with a key that is not configured)`));
    return out;
  }

  override async refresh(): Promise<void> {
    if (!existsSync(this.path)) return;
    this.absorb(this.parse(await readFile(this.path, "utf8")));
  }

  protected override async persistAdd(): Promise<void> {
    await this.write();
  }

  protected override async persistRecord(): Promise<void> {
    await this.write();
  }

  protected override persistUse(): void {
    this.dirty = true;
    if (this.flushTimer) return;
    this.flushTimer = setTimeout(() => {
      this.flushTimer = undefined;
      this.write().catch((err: unknown) => this.onError?.(err as Error));
    }, this.flushMs);
    this.flushTimer.unref();
  }

  /** Serialised: a second write waits for the first, so two renames never interleave. */
  private write(): Promise<void> {
    this.dirty = false;
    const run = this.writing.then(async () => {
      if (existsSync(this.path)) this.absorb(this.parse(await readFile(this.path, "utf8")));
      const lines = [...this.records.values()].map((record) => {
        const json = JSON.stringify(record);
        return this.cipher ? this.cipher.seal(json) : json;
      });
      const temporary = `${this.path}.${process.pid}.tmp`;
      await writeFile(temporary, lines.length > 0 ? `${lines.join("\n")}\n` : "", { mode: 0o600 });
      // writeFile's mode applies only to a file it creates; a leftover temporary keeps its own.
      await chmod(temporary, 0o600);
      await rename(temporary, this.path);
    });
    this.writing = run.catch(() => undefined);
    return run;
  }

  override async flush(): Promise<void> {
    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = undefined;
    }
    if (this.dirty) await this.write();
    await this.writing;
  }

  override async close(): Promise<void> {
    if (this.refreshTimer) clearInterval(this.refreshTimer);
    this.refreshTimer = undefined;
    await this.flush();
  }
}

/** @experimental */
export interface RedisHoneytokenRegistryOptions extends HoneytokenRegistryOptions {
  client: Redis;
  /** Key prefix, shared with the store. Default `hackerpot:`. */
  keyPrefix?: string;
  /** Seals each record, as the file registry does. */
  cipher?: RecordCipher;
  /** How often the set is re-read. Default 30000 ms; 0 never. */
  refreshMs?: number;
}

/**
 * A registry in Redis, for replicas that must agree on what is planted and on how often it was
 * used. Records live in one hash; use counts, first and last use in three more, written with
 * `HINCRBY`, `HSETNX` and a plain `HSET`, so concurrent uses on several replicas add up rather
 * than overwrite. Each replica keeps the whole set in memory and re-reads it on a timer: a token
 * planted through one replica is watched by the others within `refreshMs`.
 * @experimental
 */
export class RedisHoneytokenRegistry extends MemoryHoneytokenRegistry {
  private readonly client: Redis;
  private readonly key: string;
  private readonly cipher: RecordCipher | undefined;
  private refreshTimer: NodeJS.Timeout | undefined;

  constructor(options: RedisHoneytokenRegistryOptions) {
    super(options);
    this.client = options.client;
    this.key = `${options.keyPrefix ?? "hackerpot:"}honeytokens`;
    this.cipher = options.cipher;
    const refreshMs = options.refreshMs ?? 30_000;
    if (refreshMs > 0) {
      this.refreshTimer = setInterval(() => {
        this.refresh().catch((err: unknown) => this.onError?.(err as Error));
      }, refreshMs);
      this.refreshTimer.unref();
    }
  }

  private seal(record: HoneytokenRecord): string {
    // Counts live in their own hashes; the record keeps only what changes by hand.
    const { uses: _uses, firstUsedAt: _first, lastUsedAt: _last, ...rest } = record;
    const json = JSON.stringify({ ...rest, uses: 0 });
    return this.cipher ? this.cipher.seal(json) : json;
  }

  override async refresh(): Promise<void> {
    const [records, uses, first, last] = await Promise.all([
      this.client.hgetall(this.key),
      this.client.hgetall(`${this.key}:uses`),
      this.client.hgetall(`${this.key}:first`),
      this.client.hgetall(`${this.key}:last`),
    ]);
    const out: HoneytokenRecord[] = [];
    for (const [id, sealed] of Object.entries(records)) {
      if (out.length >= this.maxTokens) break;
      const plain = this.cipher ? this.cipher.open(sealed) : sealed;
      let record: HoneytokenRecord | undefined;
      try {
        record = plain === undefined ? undefined : sanitizeHoneytoken(JSON.parse(plain));
      } catch {
        record = undefined;
      }
      if (!record || record.id !== id) continue;
      const count = Number(uses[id] ?? 0);
      record.uses = Number.isFinite(count) && count > 0 ? Math.floor(count) : 0;
      const firstAt = iso(first[id]);
      const lastAt = iso(last[id]);
      if (firstAt !== undefined) record.firstUsedAt = firstAt;
      if (lastAt !== undefined) record.lastUsedAt = lastAt;
      if (record.uses > 0 && record.status === "active") record.status = "triggered";
      out.push(record);
    }
    this.absorb(out);
  }

  protected override async persistAdd(record: HoneytokenRecord): Promise<void> {
    await this.client.hset(this.key, record.id, this.seal(record));
  }

  protected override async persistRecord(record: HoneytokenRecord): Promise<void> {
    await this.client.hset(this.key, record.id, this.seal(record));
  }

  protected override persistUse(record: HoneytokenRecord, at: Date): void {
    const when = at.toISOString();
    const report = (err: unknown): void => this.onError?.(err as Error);
    this.client.hincrby(`${this.key}:uses`, record.id, 1).catch(report);
    this.client.hsetnx(`${this.key}:first`, record.id, when).catch(report);
    this.client.hset(`${this.key}:last`, record.id, when).catch(report);
  }

  override async close(): Promise<void> {
    if (this.refreshTimer) clearInterval(this.refreshTimer);
    this.refreshTimer = undefined;
  }
}
