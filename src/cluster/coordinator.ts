import { randomBytes } from "node:crypto";
import { hostname } from "node:os";
import { withDeadline } from "../internal/async.js";

/**
 * Several replicas of one service, and the jobs only one of them may run.
 *
 * Behind a load balancer every replica runs the same timers: the retention sweep over the shared
 * Redis hit log, the triage sweep that expires suppressions in the shared triage store, the
 * policy proposals that time out in the shared history, the paging sinks' auto-resolve and their
 * hourly summary. Run by every replica, each of those happens N times: N operator-log entries for
 * one expired suppression, N resolves for one quiet alert, N summaries an hour. So one replica
 * holds a **lease** and runs them; the others skip their tick and stand by.
 *
 * The lease is the classic single-key one, on the `[store.redis]` connection the service already
 * has, so it needs no new dependency and no new server:
 *
 * - **Taken** with `SET key token PX lease NX`: exactly one replica gets `OK`.
 * - **Renewed** every `renewMs` by a script that extends the expiry only while the key still
 *   holds this replica's token, so a replica that stalled past its lease cannot extend somebody
 *   else's.
 * - **Fenced**: the token carries a number from `INCR`, larger for every lease ever granted. A job
 *   that writes somewhere a stale leader could also write can compare it; the jobs here are
 *   idempotent or claim their own work with `SET NX`, so they only report it.
 * - **Given up promptly**: leadership is believed only until `sentAt + leaseMs - margin`, where
 *   `sentAt` is when the last successful renewal was *sent*. A replica that cannot reach Redis
 *   stops calling itself leader before the key can expire on the server, so two replicas never
 *   both believe it (short of clocks running at very different rates, which `margin` absorbs).
 * - **Released** on a clean shutdown, so a rolling restart hands over at once rather than after a
 *   lease's worth of silence.
 *
 * Failover after a crash takes at most `leaseMs + renewMs`: the key expires, and the next
 * follower to poll takes it. During that window the once-only jobs simply do not run, which costs
 * a sweep tick or a resolve a little late, never a duplicate.
 *
 * Without `[cluster]` (or without Redis) the service builds a {@link SingleReplicaCoordinator},
 * which is always the leader: exactly the behaviour before this existed.
 *
 * Nothing here is on the request path, and nothing here gates readiness: a follower is as ready
 * to take traffic as the leader.
 */

/**
 * The lease a job runs under.
 * @experimental
 */
export interface LeaseGrant {
  /** The fencing token: grows with every lease ever granted. 0 for a single replica. */
  readonly fence: number;
  /** Whether this replica still holds the lease the job started under. A long job checks between steps. */
  valid(): boolean;
}

/**
 * Runs a job only where it should run, or skips it and resolves undefined.
 * @experimental
 */
export type ExclusiveRunner = <T>(job: (lease: LeaseGrant) => Promise<T>) => Promise<T | undefined>;

/**
 * What a coordinator has done, for `/metrics`.
 * @experimental
 */
export interface ClusterStats {
  /** Whether this replica runs the once-only jobs now. */
  leader: boolean;
  /** Leases this replica acquired. */
  acquired: number;
  /** Leases this replica lost: taken over, or expired while Redis could not be reached. A clean release is not counted. */
  lost: number;
  /** Once-only job ticks skipped because another replica leads. */
  skipped: number;
  /** Lease calls to Redis that failed or timed out. */
  redisErrors: number;
}

/**
 * Who runs the once-only jobs.
 * @experimental
 */
export interface ClusterCoordinator {
  readonly replicaId: string;
  /** True when replicas actually coordinate; false for the single-replica no-op. */
  readonly coordinated: boolean;
  /** Whether this replica runs the once-only jobs now. Cheap: reads local state only. */
  isLeader(): boolean;
  /** Runs `job` when this replica leads; otherwise counts a skip and resolves undefined. Rejections pass through. */
  runExclusive<T>(job: (lease: LeaseGrant) => Promise<T>): Promise<T | undefined>;
  stats(): ClusterStats;
  /** Starts campaigning. Idempotent. */
  start(): void;
  /** Stops, and releases the lease when held. Never throws. */
  close(): Promise<void>;
}

/**
 * The default replica id: the host name, the process id and three random bytes, so two processes
 * on one host, or a restarted pod that kept its name, never share an id.
 * @experimental
 */
export function defaultReplicaId(name: string = hostname()): string {
  const host = name.replace(/[^A-Za-z0-9._-]/g, "-").replace(/^[^A-Za-z0-9]+/, "").slice(0, 96) || "hackerpot";
  return `${host}-${process.pid}-${randomBytes(3).toString("hex")}`;
}

/** Longest replica id: it rides in the lease value and in log lines. */
export const MAX_REPLICA_ID_CHARS = 128;

/**
 * Why a replica id is unusable, or undefined when it is fine.
 * @experimental
 */
export function replicaIdProblem(value: string): string | undefined {
  if (value.length > MAX_REPLICA_ID_CHARS) return `"${value.slice(0, 20)}…" is longer than ${MAX_REPLICA_ID_CHARS} characters`;
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(value)) return `"${value}" may contain only letters, digits and . _ : - (and must start with a letter or digit)`;
  return undefined;
}

/**
 * The single-replica coordinator: always the leader, runs every job. What the service uses
 * without `[cluster]`, and what a library embedder gets by default.
 * @experimental
 */
export class SingleReplicaCoordinator implements ClusterCoordinator {
  readonly coordinated = false;
  private static readonly grant: LeaseGrant = { fence: 0, valid: () => true };
  constructor(readonly replicaId: string = "single") {}
  isLeader(): boolean {
    return true;
  }
  runExclusive<T>(job: (lease: LeaseGrant) => Promise<T>): Promise<T | undefined> {
    return job(SingleReplicaCoordinator.grant);
  }
  stats(): ClusterStats {
    return { leader: true, acquired: 0, lost: 0, skipped: 0, redisErrors: 0 };
  }
  start(): void {}
  async close(): Promise<void> {}
}

/**
 * The Redis commands the lease uses. An ioredis client satisfies it; so does a test double.
 * @experimental
 */
export interface LeaseRedisClient {
  get(key: string): Promise<string | null>;
  incr(key: string): Promise<number>;
  set(key: string, value: string, px: "PX", ms: number, nx: "NX"): Promise<"OK" | null>;
  eval(script: string, numKeys: number, ...args: Array<string | number>): Promise<unknown>;
}

/**
 * Extends the lease only while it still holds this replica's token. Returns 1 when extended.
 * @experimental
 */
export const LEASE_RENEW_SCRIPT = "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('PEXPIRE', KEYS[1], ARGV[2]) else return 0 end";

/**
 * Deletes the lease only while it still holds this replica's token. Returns 1 when deleted.
 * @experimental
 */
export const LEASE_RELEASE_SCRIPT = "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) else return 0 end";

/**
 * Bounds on the lease timings: below the floor a lease is a busy loop on Redis, above the
 * ceiling failover takes longer than anybody would wait for a paging resolve.
 * @experimental
 */
export const LEASE_LIMITS = { minLeaseMs: 1000, maxLeaseMs: 300_000, minRenewMs: 200 } as const;

/**
 * Why a lease/renew pair is unusable, or undefined. Refused rather than clamped, like every
 * other limit: a renewal that cannot fit twice inside the lease leaves no room for one failed
 * call, and the lease would flap on the first slow round-trip.
 * @experimental
 */
export function leaseTimingProblem(leaseMs: number, renewMs: number): string | undefined {
  if (!Number.isInteger(leaseMs) || leaseMs < LEASE_LIMITS.minLeaseMs || leaseMs > LEASE_LIMITS.maxLeaseMs) return `lease_ms must be an integer from ${LEASE_LIMITS.minLeaseMs} to ${LEASE_LIMITS.maxLeaseMs}, got ${leaseMs}`;
  if (!Number.isInteger(renewMs) || renewMs < LEASE_LIMITS.minRenewMs) return `renew_ms must be an integer of at least ${LEASE_LIMITS.minRenewMs}, got ${renewMs}`;
  if (renewMs * 2 > leaseMs) return `renew_ms (${renewMs}) must be at most half of lease_ms (${leaseMs}), so one failed renewal does not lose the lease`;
  return undefined;
}

/** @experimental */
export interface RedisLeaseCoordinatorOptions {
  client: LeaseRedisClient;
  /** Key namespace. Default `"hackerpot:"`; the lease lives at `<prefix>cluster:leader`. */
  keyPrefix?: string;
  replicaId?: string;
  /** How long a lease lasts without renewal, ms. Default 15000. */
  leaseMs?: number;
  /** How often the leader renews and a follower polls, ms. Default 5000. At most half of `leaseMs`. */
  renewMs?: number;
  /** Told when this replica gains or loses the lease. Never throws into the coordinator. */
  onChange?: (leader: boolean, detail: { fence: number; reason: "acquired" | "taken" | "expired" | "released" }) => void;
  /** Lease calls that failed. */
  onError?: (error: Error) => void;
  /** Where "now" comes from. Default `Date.now`. */
  now?: () => number;
}

/**
 * The Redis lease. See the module comment for the protocol.
 * @experimental
 */
export class RedisLeaseCoordinator implements ClusterCoordinator {
  readonly coordinated = true;
  readonly replicaId: string;
  private readonly client: LeaseRedisClient;
  private readonly key: string;
  private readonly fenceKey: string;
  private readonly leaseMs: number;
  private readonly renewMs: number;
  /** How much earlier than the server this replica gives the lease up. */
  private readonly margin: number;
  private readonly now: () => number;
  private readonly onChange: RedisLeaseCoordinatorOptions["onChange"];
  private readonly onError: RedisLeaseCoordinatorOptions["onError"];
  private token: string | undefined;
  /** The token of the lease this replica last held, so one it gave up early (a slow renewal) can be taken back. */
  private lastToken: string | undefined;
  private fence = 0;
  private validUntil = 0;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private expiry: ReturnType<typeof setTimeout> | undefined;
  private ticking: Promise<void> | undefined;
  private started = false;
  private closed = false;
  private readonly counts = { acquired: 0, lost: 0, skipped: 0, redisErrors: 0 };

  constructor(options: RedisLeaseCoordinatorOptions) {
    this.client = options.client;
    const prefix = options.keyPrefix ?? "hackerpot:";
    this.key = `${prefix}cluster:leader`;
    this.fenceKey = `${prefix}cluster:leader:fence`;
    this.leaseMs = options.leaseMs ?? 15_000;
    this.renewMs = options.renewMs ?? 5000;
    const timing = leaseTimingProblem(this.leaseMs, this.renewMs);
    if (timing !== undefined) throw new Error(timing);
    this.replicaId = options.replicaId ?? defaultReplicaId();
    const idProblem = replicaIdProblem(this.replicaId);
    if (idProblem !== undefined) throw new Error(`replicaId: ${idProblem}`);
    this.margin = Math.min(1000, Math.floor(this.leaseMs / 10));
    this.now = options.now ?? Date.now;
    this.onChange = options.onChange;
    this.onError = options.onError;
  }

  isLeader(): boolean {
    return this.token !== undefined && this.now() < this.validUntil;
  }

  async runExclusive<T>(job: (lease: LeaseGrant) => Promise<T>): Promise<T | undefined> {
    if (!this.isLeader()) {
      this.counts.skipped += 1;
      return undefined;
    }
    const fence = this.fence;
    return job({ fence, valid: () => this.isLeader() && this.fence === fence });
  }

  stats(): ClusterStats {
    return { leader: this.isLeader(), ...this.counts };
  }

  start(): void {
    if (this.started || this.closed) return;
    this.started = true;
    this.schedule(0);
  }

  /** One renewal or one campaign, now. Public for tests; the timer calls it every `renewMs`. */
  tick(): Promise<void> {
    if (this.ticking === undefined) {
      this.ticking = this.step().finally(() => {
        this.ticking = undefined;
      });
    }
    return this.ticking;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this.timer) clearTimeout(this.timer);
    if (this.expiry) clearTimeout(this.expiry);
    this.timer = undefined;
    this.expiry = undefined;
    await this.ticking?.catch(() => undefined);
    const token = this.token;
    if (token === undefined) return;
    this.token = undefined;
    this.validUntil = 0;
    this.notify(false, "released");
    // Best effort: a release that fails leaves the key to expire on its own.
    await withDeadline(this.client.eval(LEASE_RELEASE_SCRIPT, 1, this.key, token), this.renewMs, "lease release").catch(() => undefined);
  }

  private schedule(ms: number): void {
    if (this.closed) return;
    this.timer = setTimeout(() => {
      this.timer = undefined;
      void this.tick().finally(() => this.schedule(this.renewMs));
    }, ms);
    this.timer.unref?.();
  }

  private async step(): Promise<void> {
    if (this.closed) return;
    const sentAt = this.now();
    try {
      if (this.token !== undefined) {
        const extended = await withDeadline(this.client.eval(LEASE_RENEW_SCRIPT, 1, this.key, this.token, this.leaseMs), this.renewMs, "lease renewal");
        if (this.closed || this.token === undefined) return;
        if (Number(extended) === 1) this.hold(sentAt);
        else this.lose("taken");
        return;
      }
      // A GET first, so a follower costs one command per poll while somebody holds the lease,
      // and fencing numbers are spent only on real attempts.
      const holder = await withDeadline(this.client.get(this.key), this.renewMs, "lease read");
      if (this.closed) return;
      if (holder !== null) {
        // Still ours on the server: this replica stepped down on a renewal that answered late. Taken
        // back by renewing it, rather than leaving every job idle until it expires.
        if (holder !== this.lastToken) return;
        const extended = await withDeadline(this.client.eval(LEASE_RENEW_SCRIPT, 1, this.key, holder, this.leaseMs), this.renewMs, "lease renewal");
        if (Number(extended) !== 1 || this.closed) return;
        this.token = holder;
        this.hold(sentAt);
        this.counts.acquired += 1;
        this.notify(true, "acquired");
        return;
      }
      const fence = Number(await withDeadline(this.client.incr(this.fenceKey), this.renewMs, "lease fence"));
      const token = `${this.replicaId}#${fence}`;
      const taken = await withDeadline(this.client.set(this.key, token, "PX", this.leaseMs, "NX"), this.renewMs, "lease acquire");
      if (taken !== "OK" || this.closed) return;
      this.token = token;
      this.lastToken = token;
      this.fence = Number.isFinite(fence) ? fence : 0;
      this.hold(sentAt);
      this.counts.acquired += 1;
      this.notify(true, "acquired");
    } catch (err) {
      this.counts.redisErrors += 1;
      try {
        this.onError?.(err instanceof Error ? err : new Error(String(err)));
      } catch {
        /* a reporting hook must not stop the lease */
      }
      if (this.token !== undefined && this.now() >= this.validUntil) this.lose("expired");
    }
  }

  /** Believes the lease until shortly before the server can expire it, and arms the step-down for that moment. */
  private hold(sentAt: number): void {
    this.validUntil = sentAt + this.leaseMs - this.margin;
    if (this.expiry) clearTimeout(this.expiry);
    this.expiry = setTimeout(
      () => {
        this.expiry = undefined;
        if (this.token !== undefined && this.now() >= this.validUntil) this.lose("expired");
      },
      Math.max(0, this.validUntil - this.now()),
    );
    this.expiry.unref?.();
  }

  private lose(reason: "taken" | "expired"): void {
    if (this.token === undefined) return;
    this.token = undefined;
    this.validUntil = 0;
    if (this.expiry) clearTimeout(this.expiry);
    this.expiry = undefined;
    this.counts.lost += 1;
    this.notify(false, reason);
  }

  private notify(leader: boolean, reason: "acquired" | "taken" | "expired" | "released"): void {
    try {
      this.onChange?.(leader, { fence: this.fence, reason });
    } catch {
      /* a reporting hook must not stop the lease */
    }
  }
}
