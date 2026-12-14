import { Redis, type RedisOptions } from "ioredis";
import type { ExclusiveRunner } from "../cluster/coordinator.js";
import { applyQuery, isFiltered } from "./query.js";
import { usableScore } from "./scores.js";
import { DEFAULT_SWEEP_INTERVAL_MS, startSweeper, type RetentionSweep } from "./retention.js";
import type { HitAnnotation, HitQuery, HitStore, HoneypotHit, SubjectErasure, SubjectExport } from "../types.js";
import { upgradeHit } from "../detectors/legacy.js";
import { PSEUDONYM_TOKENS, remapPseudonymText } from "../privacy/pseudonym.js";
import type { HoldCheck } from "../holds/index.js";

export interface RedisStoreOptions {
  /** An existing ioredis client to reuse. If omitted, one is created from `redisOptions`. */
  client?: Redis;
  /** Connection options used to create a client when `client` is not given. */
  redisOptions?: RedisOptions;
  /** Namespace prefix for all keys. Default "hackerpot:". */
  keyPrefix?: string;
  /**
   * TTL (seconds) applied to each IP's score key, refreshed on every hit. This
   * makes suspicion decay for IPs that go quiet, and bounds key growth. Omit
   * for scores that never expire.
   */
  scoreTtlSeconds?: number;
  /** Cap the retained hit log to this many most-recent entries. Default 10000. */
  maxHits?: number;
  /**
   * Drop hit-log entries older than this many seconds, and let score keys expire this long
   * after an address's last hit (or after `scoreTtlSeconds`, whichever is shorter). 0 (the
   * default) keeps by count alone.
   */
  retentionSeconds?: number;
  /** How often the retention sweep runs. Default 300000 (5 minutes). */
  sweepIntervalMs?: number;
  /** Told what each retention sweep removed, when it removed anything. */
  onSweep?: (sweep: RetentionSweep) => void;
  /** Reported sweep failures. A failing sweep is retried on the next tick. */
  onError?: (error: Error) => void;
  /** Where "now" comes from for retention. Default `Date.now`. */
  now?: () => number;  /**
   * Runs the retention sweep timer's ticks, when given: a cluster coordinator's `runExclusive`,
   * so with several replicas only the one holding the lease sweeps. A direct `sweep()` call is
   * never gated. @experimental
   */
  exclusive?: ExclusiveRunner;
  /**
   * Legal holds: an expired entry an active hold covers is moved to `<prefix>held` rather than
   * dropped, and released from there by a later sweep once no hold covers it. Subject exports read
   * that list too. The count cap (`maxHits`) is not retention and still trims the hit log.
   * @experimental
   */
  holds?: HoldCheck;
}

/**
 * Pops expired entries off the head like `SWEEP_SCRIPT`, but an entry named in the arguments (a
 * held one, matched by exact value) is pushed onto the held list instead of being dropped.
 * Atomic for the same reason: a replica's `RPUSH` + `LTRIM` can never shift what is popped.
 */
const SWEEP_HOLD_SCRIPT = `
local held = {}
for i = 3, #ARGV do held[ARGV[i]] = true end
local removed = 0
local moved = 0
local limit = tonumber(ARGV[2])
while removed + moved < limit do
  local head = redis.call('LINDEX', KEYS[1], 0)
  if not head then break end
  local ok, hit = pcall(cjson.decode, head)
  local ts = nil
  if ok and type(hit) == 'table' then ts = hit['timestamp'] end
  if type(ts) == 'string' and ts >= ARGV[1] then break end
  redis.call('LPOP', KEYS[1])
  if held[head] then
    redis.call('RPUSH', KEYS[2], head)
    moved = moved + 1
  else
    removed = removed + 1
  end
end
return {removed, moved}
`;

/** Held-list entries one sweep looks at to release. */
const HELD_RELEASE_BATCH = 1000;

/**
 * Entries one sweep pass may pop. The script runs inside Redis, which blocks every other
 * client while it runs, so a pass is kept short; a backlog is worked through over successive
 * passes (each sweep loops passes until one comes back short, up to `MAX_SWEEP_PASSES`).
 */
const SWEEP_BATCH = 500;
const MAX_SWEEP_PASSES = 200;

/**
 * Pops entries off the head of the hit log while they are older than the cutoff.
 *
 * Atomic, which is the point: a read-then-LTRIM from the client races every replica's
 * `RPUSH` + `LTRIM` and could trim newer entries that shifted into the counted range. The
 * list is in arrival order, so the head is the oldest. Timestamps are ISO-8601 UTC, which
 * compare correctly as strings. An entry that will not decode cannot be shown to be inside
 * the retention period and is popped too — otherwise one damaged head would stall every sweep.
 */
const SWEEP_SCRIPT = `
local removed = 0
local limit = tonumber(ARGV[2])
while removed < limit do
  local head = redis.call('LINDEX', KEYS[1], 0)
  if not head then break end
  local ok, hit = pcall(cjson.decode, head)
  local ts = nil
  if ok and type(hit) == 'table' then ts = hit['timestamp'] end
  if type(ts) == 'string' and ts >= ARGV[1] then break end
  redis.call('LPOP', KEYS[1])
  removed = removed + 1
end
return removed
`;

/** Adds one score key onto another, keeps the longer expiry, deletes the first. Used by a pseudonym rekey. */
const MOVE_SCORE_SCRIPT = `
local value = redis.call('GET', KEYS[1])
if not value then return 0 end
local amount = tonumber(value)
if not amount then return 0 end
local ttl = redis.call('PTTL', KEYS[1])
local existed = redis.call('EXISTS', KEYS[2])
redis.call('INCRBY', KEYS[2], math.floor(amount))
if ttl > 0 then
  local current = redis.call('PTTL', KEYS[2])
  if existed == 0 or (current > 0 and current < ttl) then redis.call('PEXPIRE', KEYS[2], ttl) end
end
redis.call('DEL', KEYS[1])
return 1
`;

/** Replaces one hit-log entry, found by exact value, in place. Needs Redis 6.0.6 for LPOS. */
const REPLACE_ENTRY_SCRIPT = `
local at = redis.call('LPOS', KEYS[1], ARGV[1])
if not at then return 0 end
redis.call('LSET', KEYS[1], at, ARGV[2])
return 1
`;

/**
 * Replaces one hit-log entry, found by exact value searching from the tail (`RANK -1`), where an
 * annotation's hit almost always is. Answers 0 when another replica trimmed or rewrote the entry
 * in the meantime, so a stale read can never overwrite anything but the exact line it read.
 */
const ANNOTATE_ENTRY_SCRIPT = `
local at = redis.call('LPOS', KEYS[1], ARGV[1], 'RANK', -1)
if not at then return 0 end
redis.call('LSET', KEYS[1], at, ARGV[2])
return 1
`;

/**
 * Newest hit-log entries `annotate` searches for the hit it names. A reputation verdict arrives
 * within seconds of its hit, so the hit is near the tail; a hit further back than this (a log
 * flooded meanwhile) keeps its first form, which is what every store did before annotations.
 */
const REDIS_ANNOTATE_WINDOW = 1000;

/**
 * Redis-backed store for scores and the hit log, so suspicion is shared across
 * every honeypot instance pointing at the same Redis — essential when the
 * honeypot runs behind a load balancer or as several replicas, since an
 * attacker's requests may land on different instances.
 */
export class RedisStore implements HitStore {
  private readonly redis: Redis;
  private readonly ownsClient: boolean;
  private readonly prefix: string;
  private readonly scoreTtl: number | undefined;
  private readonly maxHits: number;
  private readonly retentionSeconds: number;
  private readonly now: () => number;
  private readonly onSweep: ((sweep: RetentionSweep) => void) | undefined;
  private readonly stopSweeper: (() => void) | undefined;
  private readonly holds: HoldCheck | undefined;

  constructor(options: RedisStoreOptions = {}) {
    // ioredis exposes many constructor overloads; narrow to the two shapes we use.
    const RedisCtor = Redis as unknown as { new (options: RedisOptions): Redis; new (): Redis };
    this.redis = options.client ?? (options.redisOptions ? new RedisCtor(options.redisOptions) : new RedisCtor());
    this.ownsClient = !options.client;
    this.prefix = options.keyPrefix ?? "hackerpot:";
    this.retentionSeconds = Math.max(0, options.retentionSeconds ?? 0);
    // A score key outliving the retention period would keep an address on record past it.
    this.scoreTtl =
      this.retentionSeconds > 0 ? Math.min(options.scoreTtlSeconds ?? this.retentionSeconds, this.retentionSeconds) : options.scoreTtlSeconds;
    this.maxHits = options.maxHits ?? 10_000;
    this.now = options.now ?? Date.now;
    this.onSweep = options.onSweep;
    this.holds = options.holds;
    // The hit log is shared by every replica, so with several of them only one sweeps.
    const exclusive = options.exclusive;
    if (this.retentionSeconds > 0) this.stopSweeper = startSweeper(options.sweepIntervalMs ?? DEFAULT_SWEEP_INTERVAL_MS, () => (exclusive ? exclusive(() => this.sweep()) : this.sweep()), options.onError);
  }

  /**
   * One retention pass over the hit log. Score keys need none: they carry their own expiry,
   * armed in the same transaction that writes them.
   */
  async sweep(): Promise<RetentionSweep | undefined> {
    if (this.retentionSeconds === 0) return undefined;
    const cutoff = new Date(this.now() - this.retentionSeconds * 1000).toISOString();
    let removed = 0;
    for (let pass = 0; pass < MAX_SWEEP_PASSES; pass += 1) {
      let popped: number;
      if (this.holds?.hasActive()) {
        // Which of the next batch are expired and held, decided here (the predicate is not Lua),
        // then handed to the script by exact value.
        const held: string[] = [];
        for (const line of await this.redis.lrange(this.hitsKey, 0, SWEEP_BATCH - 1)) {
          try {
            const hit = upgradeHit(JSON.parse(line) as HoneypotHit);
            if (typeof hit.timestamp === "string" && hit.timestamp >= cutoff) break;
            if (this.holds.isHeld(hit)) held.push(line);
          } catch {
            // A damaged entry is popped like any other: it names nothing a hold can match.
          }
        }
        const [dropped, moved] = ((await this.redis.eval(SWEEP_HOLD_SCRIPT, 2, this.hitsKey, this.heldKey, cutoff, SWEEP_BATCH, ...held)) as [number, number]) ?? [0, 0];
        removed += Number(dropped) || 0;
        popped = (Number(dropped) || 0) + (Number(moved) || 0);
      } else {
        popped = Number(await this.redis.eval(SWEEP_SCRIPT, 1, this.hitsKey, cutoff, SWEEP_BATCH)) || 0;
        removed += popped;
      }
      if (popped < SWEEP_BATCH) break;
    }
    removed += await this.releaseHeld();
    if (removed === 0) return undefined;
    const report: RetentionSweep = { store: "redis", removedHits: removed, removedScores: 0, cutoff };
    this.onSweep?.(report);
    return report;
  }

  private scoreKey(ip: string): string {
    return `${this.prefix}score:${ip}`;
  }

  /** Expired entries kept for a legal hold. */
  private get heldKey(): string {
    return `${this.prefix}held`;
  }

  /**
   * Drops held-list entries no active hold covers any more: the hold was lifted or expired, and
   * the entry was already past retention when it was moved. Removed by exact value.
   */
  private async releaseHeld(): Promise<number> {
    // Without the holds configured nothing can say what is still held, so nothing is released.
    if (!this.holds) return 0;
    const entries = await this.redis.lrange(this.heldKey, 0, HELD_RELEASE_BATCH - 1);
    let released = 0;
    for (const line of entries) {
      let keep: boolean;
      try {
        keep = this.holds.isHeld(upgradeHit(JSON.parse(line) as HoneypotHit));
      } catch {
        keep = false;
      }
      if (!keep) released += Number(await this.redis.lrem(this.heldKey, 1, line)) || 0;
    }
    return released;
  }

  private get hitsKey(): string {
    return `${this.prefix}hits`;
  }

  async record(hit: HoneypotHit): Promise<void> {
    const scoreKey = this.scoreKey(hit.ip);
    const pipeline = this.redis.multi();
    pipeline.incrby(scoreKey, hit.score);
    if (this.scoreTtl !== undefined) pipeline.expire(scoreKey, this.scoreTtl);
    pipeline.rpush(this.hitsKey, JSON.stringify(hit));
    pipeline.ltrim(this.hitsKey, -this.maxHits, -1);
    await pipeline.exec();
  }

  /**
   * The retained hit log, skipping any entry that will not parse.
   *
   * This is the read path the whole management API sits on, and an unguarded
   * `JSON.parse` turned one damaged entry — a truncated write, a foreign writer to the
   * same key, a half-migrated prefix — into a permanent 500 on `/incidents`, `/stats`,
   * `/metrics`, `/ioc`, `/sessions` and `/actors`. The operator loses visibility into
   * an ongoing attack at exactly the moment they need it. The file store was already
   * hardened against precisely this; Redis was not.
   */
  async list(): Promise<HoneypotHit[]> {
    return this.parse(await this.redis.lrange(this.hitsKey, 0, -1));
  }

  /**
   * Redis holds the hit log as an opaque list of JSON strings, so it cannot filter
   * server-side — but it CAN slice. A plain `?limit=N` read therefore asks for only
   * the last N entries instead of transferring the whole retained log (up to
   * `maxHits`, 10 000 by default) to return a screenful.
   *
   * When a filter is present the candidates still have to be fetched and matched
   * here; the slice is skipped in that case, because trimming before filtering would
   * silently answer from the newest N *records* rather than the newest N *matches*.
   */
  async query(query: HitQuery): Promise<HoneypotHit[]> {
    const filtered = isFiltered(query);
    const raw =
      !filtered && query.limit !== undefined && query.limit >= 0
        ? await this.redis.lrange(this.hitsKey, -query.limit, -1)
        : await this.redis.lrange(this.hitsKey, 0, -1);
    return applyQuery(this.parse(raw), query);
  }

  /** Parse a batch of stored records, skipping any that will not parse. See `list()`. */
  private parse(raw: string[]): HoneypotHit[] {
    const hits: HoneypotHit[] = [];
    for (const line of raw) {
      try {
        hits.push(upgradeHit(JSON.parse(line) as HoneypotHit));
      } catch {
        // A damaged record is not a reason to stop serving the intact ones.
      }
    }
    return hits;
  }

  async scoreFor(ip: string): Promise<number> {
    // Guarded: an unusable value here silently disables blocking for this IP rather
    // than degrading it — see `usableScore`.
    return usableScore(await this.redis.get(this.scoreKey(ip)));
  }

  /**
   * Readiness: `PING`, answered `PONG`. A connection that is not up answers false at once
   * rather than sending the command, because ioredis would otherwise hold it in the offline
   * queue until the reconnect gives up, and a probe that hangs is a probe that times out.
   */
  async ping(): Promise<boolean> {
    if (this.redis.status !== "ready") return false;
    return (await this.redis.ping()) === "PONG";
  }

  /**
   * Every retained hit-log entry from `ip`. The log is bounded by `maxHits`, so this reads it
   * whole, the same read `list()` makes.
   */
  async exportSubject(ip: string): Promise<SubjectExport[]> {
    // Entries kept past retention for a legal hold are the address's records too.
    const held = this.holds ? this.parse(await this.redis.lrange(this.heldKey, 0, -1)) : [];
    return [{ store: "redis", hits: [...held, ...(await this.list())].filter((hit) => hit.ip === ip), truncated: false }];
  }

  /**
   * Removes `ip`'s score key and every hit-log entry from it. Entries are removed by exact
   * value with `LREM`, so an entry another replica trimmed in the meantime is simply not
   * found, and nothing else in the list is disturbed.
   */
  async eraseSubject(ip: string): Promise<SubjectErasure[]> {
    const raw = await this.redis.lrange(this.hitsKey, 0, -1);
    const matching = new Set<string>();
    let held = 0;
    for (const line of raw) {
      try {
        const hit = JSON.parse(line) as HoneypotHit;
        if (hit.ip !== ip) continue;
        // Defence in depth: `SubjectRequests` refuses an erasure of held data before it gets here.
        if (this.holds?.isHeld(upgradeHit(hit))) held += 1;
        else matching.add(line);
      } catch {
        // A damaged entry names nobody we can match.
      }
    }
    let removed = 0;
    for (const line of matching) removed += Number(await this.redis.lrem(this.hitsKey, 0, line)) || 0;
    const scores = Number(await this.redis.del(this.scoreKey(ip))) || 0;
    return [{ store: "redis", removed, scores, ...(held > 0 ? { errors: [`${held} record(s) under a legal hold were kept`] } : {}) }];
  }

  /**
   * Every pseudonym this store holds: the score keys' names (found with `SCAN`, never `KEYS`,
   * which blocks the server for the length of the keyspace) and the tokens inside the hit log.
   * At most `limit`. For `hackerpot privacy rekey`.
   */
  async pseudonymTokens(limit: number): Promise<Set<string>> {
    const found = new Set<string>();
    const scorePrefix = `${this.prefix}score:`;
    let cursor = "0";
    do {
      const [next, keys] = await this.redis.scan(cursor, "MATCH", `${scorePrefix}ph:*`, "COUNT", 1000);
      cursor = next;
      for (const key of keys) if (found.size < limit) found.add(key.slice(scorePrefix.length));
    } while (cursor !== "0" && found.size < limit);
    for (const line of await this.redis.lrange(this.hitsKey, 0, -1)) {
      for (const token of line.match(PSEUDONYM_TOKENS) ?? []) if (found.size < limit) found.add(token);
    }
    return found;
  }

  /**
   * Moves pseudonyms from old tokens to new: each score is added onto the new token's (its
   * expiry kept, the longer of the two) and the old key deleted, and each hit-log entry naming
   * an old token is rewritten in place. Each step is one atomic script, so a run that stops
   * part-way leaves every key either moved or untouched, and running it again finishes the job.
   */
  async remapPseudonyms(mapping: ReadonlyMap<string, string>): Promise<{ scores: number; hits: number }> {
    let scores = 0;
    for (const [from, to] of mapping) scores += Number(await this.redis.eval(MOVE_SCORE_SCRIPT, 2, this.scoreKey(from), this.scoreKey(to))) || 0;
    let hits = 0;
    for (const line of await this.redis.lrange(this.hitsKey, 0, -1)) {
      const rewritten = remapPseudonymText(line, mapping);
      if (rewritten !== line) hits += Number(await this.redis.eval(REPLACE_ENTRY_SCRIPT, 1, this.hitsKey, line, rewritten)) || 0;
    }
    return { scores, hits };
  }

  /**
   * Adds a late field (a reputation verdict) to a hit already in the log: the entry is found
   * among the newest `REDIS_ANNOTATE_WINDOW`, merged, and swapped in by exact value with one
   * atomic script, so a concurrent `RPUSH`, trim or erasure on another replica can make the
   * annotation miss, never land on the wrong entry. Off the request path; may reject.
   * @experimental
   */
  async annotate(id: string, patch: HitAnnotation): Promise<void> {
    if (patch.reputation === undefined) return;
    const tail = await this.redis.lrange(this.hitsKey, -REDIS_ANNOTATE_WINDOW, -1);
    for (let i = tail.length - 1; i >= 0; i -= 1) {
      const line = tail[i]!;
      // The id is a plain string inside the JSON, so a cheap substring test skips almost every
      // entry without parsing it.
      if (!line.includes(id)) continue;
      let stored: HoneypotHit;
      try {
        stored = JSON.parse(line) as HoneypotHit;
      } catch {
        continue;
      }
      if (stored === null || typeof stored !== "object" || stored.id !== id) continue;
      const next = JSON.stringify({ ...stored, reputation: patch.reputation });
      if (next !== line) await this.redis.eval(ANNOTATE_ENTRY_SCRIPT, 1, this.hitsKey, line, next);
      return;
    }
  }

  /** Stops the retention sweep and closes the connection — only if this store created it. */
  async close(): Promise<void> {
    this.stopSweeper?.();
    if (this.ownsClient) await this.redis.quit();
  }
}
