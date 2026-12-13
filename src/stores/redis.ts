import { Redis, type RedisOptions } from "ioredis";
import { applyQuery, isFiltered } from "./query.js";
import { usableScore } from "./scores.js";
import { DEFAULT_SWEEP_INTERVAL_MS, startSweeper, type RetentionSweep } from "./retention.js";
import type { HitQuery, HitStore, HoneypotHit, SubjectErasure, SubjectExport } from "../types.js";
import { upgradeHit } from "../detectors/legacy.js";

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
  now?: () => number;
}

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
    if (this.retentionSeconds > 0) this.stopSweeper = startSweeper(options.sweepIntervalMs ?? DEFAULT_SWEEP_INTERVAL_MS, () => this.sweep(), options.onError);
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
      const popped = Number(await this.redis.eval(SWEEP_SCRIPT, 1, this.hitsKey, cutoff, SWEEP_BATCH)) || 0;
      removed += popped;
      if (popped < SWEEP_BATCH) break;
    }
    if (removed === 0) return undefined;
    const report: RetentionSweep = { store: "redis", removedHits: removed, removedScores: 0, cutoff };
    this.onSweep?.(report);
    return report;
  }

  private scoreKey(ip: string): string {
    return `${this.prefix}score:${ip}`;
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
    return [{ store: "redis", hits: (await this.list()).filter((hit) => hit.ip === ip), truncated: false }];
  }

  /**
   * Removes `ip`'s score key and every hit-log entry from it. Entries are removed by exact
   * value with `LREM`, so an entry another replica trimmed in the meantime is simply not
   * found, and nothing else in the list is disturbed.
   */
  async eraseSubject(ip: string): Promise<SubjectErasure[]> {
    const raw = await this.redis.lrange(this.hitsKey, 0, -1);
    const matching = new Set<string>();
    for (const line of raw) {
      try {
        if ((JSON.parse(line) as HoneypotHit).ip === ip) matching.add(line);
      } catch {
        // A damaged entry names nobody we can match.
      }
    }
    let removed = 0;
    for (const line of matching) removed += Number(await this.redis.lrem(this.hitsKey, 0, line)) || 0;
    const scores = Number(await this.redis.del(this.scoreKey(ip))) || 0;
    return [{ store: "redis", removed, scores }];
  }

  /** Stops the retention sweep and closes the connection — only if this store created it. */
  async close(): Promise<void> {
    this.stopSweeper?.();
    if (this.ownsClient) await this.redis.quit();
  }
}
