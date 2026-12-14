import { afterEach, describe, expect, it, vi } from "vitest";
import {
  LEASE_RELEASE_SCRIPT,
  LEASE_RENEW_SCRIPT,
  PagingSink,
  RedisLeaseCoordinator,
  RedisStore,
  SingleReplicaCoordinator,
  applyEnvOverrides,
  createClusterCoordinator,
  defaultConfig,
  parseConfigText,
  planReload,
  renderMetrics,
  MemoryStore,
} from "../src/index.js";
import type { LeaseRedisClient, PagingAdapter, PagingContent, PagingRedisClient, PagingResolution } from "../src/index.js";
import type { HoneypotHit } from "../src/types.js";
import { hit } from "./helpers.js";

/**
 * Several replicas sharing one Redis: the leader lease, once-only jobs under it, and paging
 * groups opened once across replicas. Every replica here is an in-process instance talking to
 * one in-memory Redis double, so "several replicas" is several objects and one shared map.
 */

afterEach(() => {
  vi.useRealTimers();
});

/**
 * The commands the lease and the shared paging groups use, over Maps, with `PX` expiry read
 * from `Date.now()` (which fake timers move). The two lease scripts are implemented by name:
 * they are the only scripts the coordinator sends.
 */
class FakeRedis implements LeaseRedisClient, PagingRedisClient {
  readonly strings = new Map<string, { value: string; expiresAt?: number }>();
  readonly zsets = new Map<string, Map<string, number>>();
  /** Set to make every command reject, as a Redis that went away does. */
  down = false;
  commands = 0;

  private live(key: string): { value: string; expiresAt?: number } | undefined {
    const entry = this.strings.get(key);
    if (entry?.expiresAt !== undefined && entry.expiresAt <= Date.now()) {
      this.strings.delete(key);
      return undefined;
    }
    return entry;
  }
  private async run<T>(work: () => T): Promise<T> {
    this.commands += 1;
    if (this.down) throw new Error("connect ECONNREFUSED");
    return work();
  }
  private zset(key: string): Map<string, number> {
    let set = this.zsets.get(key);
    if (!set) this.zsets.set(key, (set = new Map()));
    return set;
  }
  private sorted(key: string): Array<[string, number]> {
    return [...this.zset(key).entries()].sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0]));
  }
  get(key: string) {
    return this.run(() => this.live(key)?.value ?? null);
  }
  set(key: string, value: string, _px: "PX", ms: number, nx?: "NX"): Promise<"OK" | null> {
    return this.run(() => {
      if (nx === "NX" && this.live(key) !== undefined) return null;
      this.strings.set(key, { value, expiresAt: Date.now() + ms });
      return "OK" as const;
    });
  }
  del(...keys: string[]) {
    return this.run(() => keys.filter((key) => this.strings.delete(key) || this.zsets.delete(key)).length);
  }
  incr(key: string) {
    return this.run(() => {
      const entry = this.live(key);
      const next = (Number(entry?.value ?? 0) || 0) + 1;
      this.strings.set(key, { value: String(next), ...(entry?.expiresAt !== undefined ? { expiresAt: entry.expiresAt } : {}) });
      return next;
    });
  }
  pexpire(key: string, ms: number) {
    return this.run(() => {
      const entry = this.live(key);
      if (!entry) return 0;
      entry.expiresAt = Date.now() + ms;
      return 1;
    });
  }
  getset(key: string, value: string) {
    return this.run(() => {
      const old = this.live(key);
      this.strings.set(key, { value });
      return old?.value ?? null;
    });
  }
  zadd(key: string, score: number, member: string) {
    return this.run(() => {
      this.zset(key).set(member, score);
      return 1;
    });
  }
  zscore(key: string, member: string) {
    return this.run(() => {
      const score = this.zset(key).get(member);
      return score === undefined ? null : String(score);
    });
  }
  zrem(key: string, member: string) {
    return this.run(() => (this.zset(key).delete(member) ? 1 : 0));
  }
  zrangebyscore(key: string, min: number | string, max: number | string, _limit: "LIMIT", offset: number, count: number) {
    const lo = min === "-inf" ? Number.NEGATIVE_INFINITY : Number(min);
    const hi = max === "+inf" ? Number.POSITIVE_INFINITY : Number(max);
    return this.run(() =>
      this.sorted(key)
        .filter(([, score]) => score >= lo && score <= hi)
        .slice(offset, offset + count)
        .map(([member]) => member),
    );
  }
  zremrangebyscore(key: string, min: number | string, max: number | string) {
    const lo = min === "-inf" ? Number.NEGATIVE_INFINITY : Number(min);
    const hi = Number(max);
    return this.run(() => {
      let removed = 0;
      for (const [member, score] of this.sorted(key)) if (score >= lo && score <= hi && this.zset(key).delete(member)) removed += 1;
      return removed;
    });
  }
  zcard(key: string) {
    return this.run(() => this.zset(key).size);
  }
  zpopmin(key: string, count: number) {
    return this.run(() => {
      const out: string[] = [];
      for (const [member, score] of this.sorted(key).slice(0, count)) {
        this.zset(key).delete(member);
        out.push(member, String(score));
      }
      return out;
    });
  }
  eval(script: string, _numKeys: number, ...args: Array<string | number>): Promise<unknown> {
    return this.run(() => {
      const [key, token, ms] = args as [string, string, number | undefined];
      const holds = this.live(key)?.value === token;
      if (script === LEASE_RENEW_SCRIPT) {
        if (!holds) return 0;
        this.strings.get(key)!.expiresAt = Date.now() + Number(ms);
        return 1;
      }
      if (script === LEASE_RELEASE_SCRIPT) return holds && this.strings.delete(key) ? 1 : 0;
      throw new Error("unknown script");
    });
  }
}

/** One replica's view of the shared Redis: the same data, but its connection can be cut on its own. */
function replica(shared: FakeRedis): FakeRedis & { cut: boolean } {
  const view = Object.create(shared) as FakeRedis & { cut: boolean };
  view.cut = false;
  for (const name of Object.getOwnPropertyNames(FakeRedis.prototype)) {
    const method = (shared as unknown as Record<string, unknown>)[name];
    if (name === "constructor" || typeof method !== "function") continue;
    (view as unknown as Record<string, unknown>)[name] = (...args: unknown[]) => (view.cut ? Promise.reject(new Error("connection lost")) : (method as (...a: unknown[]) => unknown).apply(shared, args));
  }
  return view;
}

const LEASE = 3000;
const RENEW = 1000;

function coordinators(redis: FakeRedis, n: number): Array<RedisLeaseCoordinator & { net: FakeRedis & { cut: boolean } }> {
  return Array.from({ length: n }, (_, i) => {
    const client = replica(redis);
    const coordinator = new RedisLeaseCoordinator({ client, replicaId: `replica-${i}`, leaseMs: LEASE, renewMs: RENEW }) as RedisLeaseCoordinator & { net: FakeRedis & { cut: boolean } };
    coordinator.net = client;
    return coordinator;
  });
}

const leaders = (all: readonly RedisLeaseCoordinator[]): string[] => all.filter((c) => c.isLeader()).map((c) => c.replicaId);

describe("the leader lease", () => {
  it("elects exactly one leader among several replicas, and keeps it while it renews", async () => {
    vi.useFakeTimers({ now: 1_000_000 });
    const redis = new FakeRedis();
    const all = coordinators(redis, 3);
    for (const c of all) c.start();
    await vi.advanceTimersByTimeAsync(10);
    expect(leaders(all)).toHaveLength(1);
    const first = leaders(all)[0];
    // Many lease lengths later, still the same one: renewal works and nobody steals it.
    await vi.advanceTimersByTimeAsync(LEASE * 5);
    expect(leaders(all)).toEqual([first]);
    expect(all.reduce((sum, c) => sum + c.stats().acquired, 0)).toBe(1);
    await Promise.all(all.map((c) => c.close()));
  });

  it("fails over when the leader stops renewing, and the old leader gives up before the new one takes over", async () => {
    vi.useFakeTimers({ now: 2_000_000 });
    const redis = new FakeRedis();
    const all = coordinators(redis, 3);
    const changes: string[] = [];
    for (const c of all) c.start();
    await vi.advanceTimersByTimeAsync(10);
    const old = all.find((c) => c.isLeader())!;
    const fence = Number(redis.strings.get("hackerpot:cluster:leader")?.value.split("#")[1]);
    // The leader loses its connection: its renewals fail from here on.
    old.net.cut = true;
    let gaveUpAt: number | undefined;
    let takenAt: number | undefined;
    for (let t = 0; t < LEASE * 3; t += 50) {
      await vi.advanceTimersByTimeAsync(50);
      if (gaveUpAt === undefined && !old.isLeader()) gaveUpAt = Date.now();
      const now = leaders(all).filter((id) => id !== old.replicaId);
      if (takenAt === undefined && now.length > 0) takenAt = Date.now();
      // Never two at once.
      expect(leaders(all).length).toBeLessThanOrEqual(1);
    }
    expect(gaveUpAt).toBeDefined();
    expect(takenAt).toBeDefined();
    expect(gaveUpAt!).toBeLessThanOrEqual(takenAt!);
    // Within a lease and a renewal of the cut.
    expect(takenAt! - 2_000_010).toBeLessThanOrEqual(LEASE + RENEW + 100);
    expect(old.stats().lost).toBe(1);
    expect(old.stats().redisErrors).toBeGreaterThan(0);
    const next = Number(redis.strings.get("hackerpot:cluster:leader")?.value.split("#")[1]);
    expect(next).toBeGreaterThan(fence);
    changes.push(...leaders(all));
    expect(changes).toHaveLength(1);
    await Promise.all(all.map((c) => c.close()));
  });

  it("hands over at once on a clean shutdown", async () => {
    vi.useFakeTimers({ now: 3_000_000 });
    const redis = new FakeRedis();
    const all = coordinators(redis, 2);
    for (const c of all) c.start();
    await vi.advanceTimersByTimeAsync(10);
    const old = all.find((c) => c.isLeader())!;
    const other = all.find((c) => c !== old)!;
    await old.close();
    expect(old.stats().lost).toBe(0);
    // One poll, not a whole lease.
    await vi.advanceTimersByTimeAsync(RENEW + 10);
    expect(other.isLeader()).toBe(true);
    await other.close();
  });

  it("refuses timings that leave no room for one failed renewal", () => {
    const client = new FakeRedis();
    expect(() => new RedisLeaseCoordinator({ client, leaseMs: 1000, renewMs: 600 })).toThrow(/at most half/);
    expect(() => new RedisLeaseCoordinator({ client, leaseMs: 500 })).toThrow(/lease_ms/);
    expect(() => new RedisLeaseCoordinator({ client, replicaId: "bad id" })).toThrow(/replicaId/);
  });

  it("runs every job, always, as a single replica", async () => {
    const single = new SingleReplicaCoordinator();
    expect(single.isLeader()).toBe(true);
    expect(await single.runExclusive(async (lease) => lease.fence + 1)).toBe(1);
    expect(single.coordinated).toBe(false);
  });
});

describe("once-only jobs", () => {
  it("run once per tick across replicas, and on another replica after failover", async () => {
    vi.useFakeTimers({ now: 4_000_000 });
    const redis = new FakeRedis();
    const all = coordinators(redis, 3);
    for (const c of all) c.start();
    await vi.advanceTimersByTimeAsync(10);
    const runs = new Map<string, number>();
    // Every replica's sweep timer ticks; only the leader's tick does work.
    const tick = async (): Promise<void> => {
      await Promise.all(all.map((c) => c.runExclusive(async () => runs.set(c.replicaId, (runs.get(c.replicaId) ?? 0) + 1))));
    };
    for (let i = 0; i < 5; i += 1) {
      await tick();
      await vi.advanceTimersByTimeAsync(500);
    }
    const first = leaders(all)[0]!;
    expect([...runs.values()].reduce((a, b) => a + b, 0)).toBe(5);
    expect(runs.get(first)).toBe(5);
    expect(all.reduce((sum, c) => sum + c.stats().skipped, 0)).toBe(10);
    all.find((c) => c.replicaId === first)!.net.cut = true;
    await vi.advanceTimersByTimeAsync(LEASE + RENEW * 2);
    const second = leaders(all)[0]!;
    expect(second).not.toBe(first);
    runs.clear();
    for (let i = 0; i < 5; i += 1) await tick();
    expect([...runs.entries()]).toEqual([[second, 5]]);
    await Promise.all(all.map((c) => c.close()));
  });

  it("gate the Redis store's retention sweep timer", async () => {
    vi.useFakeTimers({ now: 5_000_000 });
    const calls: string[] = [];
    const client = { eval: async () => (calls.push("eval"), 0) } as unknown as import("ioredis").Redis;
    const follower = new RedisStore({ client, retentionSeconds: 60, sweepIntervalMs: 1000, exclusive: async () => undefined });
    await vi.advanceTimersByTimeAsync(3500);
    expect(calls).toEqual([]);
    await follower.close();
    const leader = new RedisStore({ client, retentionSeconds: 60, sweepIntervalMs: 1000, exclusive: new SingleReplicaCoordinator().runExclusive.bind(new SingleReplicaCoordinator()) });
    await vi.advanceTimersByTimeAsync(1500);
    expect(calls.length).toBeGreaterThan(0);
    await leader.close();
  });
});

/** A proven incident from `ip`. */
function proof(ip: string, overrides: Partial<HoneypotHit> = {}): HoneypotHit {
  return hit({ ip, detections: [{ detector: "honeytoken", summary: "replayed token", score: 100, certain: true, family: "honeytoken" }], score: 100, totalScore: 100, ...overrides });
}

type Call = { op: string; key: string; content?: PagingContent; resolution?: PagingResolution; count?: number };

function recorder(): PagingAdapter & { calls: Call[] } {
  const calls: Call[] = [];
  return {
    id: "pagerduty",
    calls,
    async open(group, content) {
      calls.push({ op: "open", key: group.key, content });
      return undefined;
    },
    async update(group, content) {
      calls.push({ op: "update", key: group.key, content });
    },
    async resolve(group, resolution) {
      calls.push({ op: "resolve", key: group.key, resolution });
    },
    async suppressed(count, _windowMs, key) {
      calls.push({ op: "suppressed", key, count });
    },
  };
}

/** Lets the queued Redis round-trips and the sinks' one-job batches run. */
async function settle(ms = 50): Promise<void> {
  for (let i = 0; i < 10; i += 1) await vi.advanceTimersByTimeAsync(ms / 10);
}

describe("shared paging groups", () => {
  function replicas(n: number, options: ConstructorParameters<typeof PagingSink>[1] = {}, leader = 0) {
    const redis = new FakeRedis();
    const adapters = Array.from({ length: n }, () => recorder());
    const sinks = adapters.map((adapter, i) => new PagingSink(adapter, { backoffMs: 1, ...options, shared: { client: replica(redis), isLeader: () => i === leader } }));
    const all = (op: string): Call[] => adapters.flatMap((a) => a.calls.filter((c) => c.op === op));
    return { redis, adapters, sinks, all };
  }

  it("open one alert per attack across replicas, with the follow-ups bounded across them too", async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1, 10, 0, 0) });
    const { sinks, all } = replicas(3, { maxUpdates: 2, maxPerHour: 100 });
    // A scanner's requests spread round-robin over three replicas by the load balancer.
    for (let i = 0; i < 30; i += 1) {
      sinks[i % 3]!.send(proof("203.0.113.9"));
      await settle(10);
    }
    await settle();
    expect(all("open")).toHaveLength(1);
    expect(all("update")).toHaveLength(2);
    const folded = sinks.reduce((sum, s) => sum + s.stats().folded, 0);
    expect(folded).toBe(27);
    // The counts in the alerts are the group's across every replica.
    expect(all("update").at(-1)!.content!.count).toBe(3);
    await Promise.all(sinks.map((s) => s.close()));
  });

  it("open one alert per attack even when the replicas race", async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1, 10, 0, 0) });
    const { sinks, all } = replicas(4, { maxUpdates: 0 });
    // All four see the first incident at the same instant.
    for (const sink of sinks) sink.send(proof("198.51.100.4"));
    await settle();
    expect(all("open")).toHaveLength(1);
    await Promise.all(sinks.map((s) => s.close()));
  });

  it("share the hourly cap, and the leader alone sends the hour's one summary", async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1, 10, 0, 0) });
    const { sinks, all } = replicas(3, { maxPerHour: 5, maxUpdates: 0 });
    for (let i = 0; i < 12; i += 1) {
      sinks[i % 3]!.send(proof(`192.0.2.${i + 1}`));
      await settle(10);
    }
    await settle();
    expect(all("open")).toHaveLength(5);
    expect(sinks.reduce((sum, s) => sum + s.stats().suppressed, 0)).toBe(7);
    // The hour rolls; every replica's sweeper ticks, only one summary goes out.
    await vi.advanceTimersByTimeAsync(3_600_000);
    await settle();
    expect(all("suppressed")).toEqual([expect.objectContaining({ op: "suppressed", count: 7 })]);
    await Promise.all(sinks.map((s) => s.close()));
  });

  it("are resolved once, by the leader, after silence", async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1, 10, 0, 0) });
    const { adapters, sinks, all } = replicas(3, { resolveAfterMs: 2000, maxUpdates: 0 });
    sinks[1]!.send(proof("203.0.113.50"));
    await settle();
    sinks[2]!.send(proof("203.0.113.50"));
    await settle();
    await vi.advanceTimersByTimeAsync(5000);
    await settle();
    expect(all("resolve")).toHaveLength(1);
    expect(adapters[0]!.calls.filter((c) => c.op === "resolve")).toHaveLength(1);
    expect(all("resolve")[0]!.resolution!.count).toBe(2);
    await Promise.all(sinks.map((s) => s.close()));
  });

  it("fall back to this replica's own groups when Redis fails, and count it", async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1, 10, 0, 0) });
    const { redis, sinks, all } = replicas(2);
    redis.down = true;
    sinks[0]!.send(proof("203.0.113.77"));
    sinks[1]!.send(proof("203.0.113.77"));
    await settle();
    // Each pages alone: twice is the failure, never not at all.
    expect(all("open")).toHaveLength(2);
    expect(sinks[0]!.stats().sharedFallbacks).toBeGreaterThan(0);
    await Promise.all(sinks.map((s) => s.close()));
  });
});

describe("[cluster]", () => {
  const redis = '[store.redis]\nenabled = true\nurl = "redis://127.0.0.1:6379"\n';

  it("is off by default, with a 15 s lease renewed every 5 s", () => {
    expect(defaultConfig().cluster).toEqual({ enabled: false, leaseMs: 15_000, renewMs: 5000, replicaId: "" });
  });

  it("parses, and refuses rather than clamps", () => {
    const config = parseConfigText(`${redis}[cluster]\nenabled = true\nlease_ms = 20000\nrenew_ms = 4000\nreplica_id = "pod-1"\n`, "t.toml");
    expect(config.cluster).toEqual({ enabled: true, leaseMs: 20_000, renewMs: 4000, replicaId: "pod-1" });
    expect(() => parseConfigText("[cluster]\nenabled = true\n", "t.toml")).toThrow(/\[cluster\.enabled\] needs \[store\.redis\]/);
    expect(() => parseConfigText(`${redis}[cluster]\nlease_ms = 4000\nrenew_ms = 3000\n`, "t.toml")).toThrow(/renew_ms/);
    expect(() => parseConfigText(`${redis}[cluster]\nlease_ms = 999999\n`, "t.toml")).toThrow(/lease_ms/);
    expect(() => parseConfigText(`${redis}[cluster]\nreplica_id = "two words"\n`, "t.toml")).toThrow(/replica_id/);
    expect(() => parseConfigText("[cluster]\nleader = true\n", "t.toml")).toThrow(/leader/);
  });

  it("takes the replica id from HACKERPOT_REPLICA_ID", () => {
    const config = applyEnvOverrides(defaultConfig(), { HACKERPOT_REPLICA_ID: "hackerpot-7d9f-0" });
    expect(config.cluster.replicaId).toBe("hackerpot-7d9f-0");
    expect(() => applyEnvOverrides(defaultConfig(), { HACKERPOT_REPLICA_ID: "a b" })).toThrow(/HACKERPOT_REPLICA_ID/);
  });

  it("needs a restart to change", () => {
    const before = parseConfigText(redis, "t.toml");
    const after = parseConfigText(`${redis}[cluster]\nenabled = true\n`, "t.toml");
    expect(planReload(before, after).requiresRestart.some((entry) => entry.key === "cluster")).toBe(true);
  });

  it("builds the single-replica no-op when off or without a connection", () => {
    expect(createClusterCoordinator(defaultConfig(), new FakeRedis()).coordinated).toBe(false);
    const on = parseConfigText(`${redis}[cluster]\nenabled = true\n`, "t.toml");
    expect(createClusterCoordinator(on, undefined).coordinated).toBe(false);
    expect(createClusterCoordinator(on, new FakeRedis()).coordinated).toBe(true);
  });

  it("reports leadership on /metrics", async () => {
    const text = await renderMetrics(new MemoryStore(), undefined, {
      operational: { cluster: { leader: true, acquired: 1, lost: 0, skipped: 3, redisErrors: 0, pagingFallbacks: 0 } },
    } as Parameters<typeof renderMetrics>[2]);
    expect(text).toContain("hackerpot_cluster_leader 1");
    expect(text).toContain("hackerpot_cluster_lease_acquired_total 1");
    expect(text).toContain("hackerpot_cluster_lease_lost_total 0");
    expect(text).toContain("hackerpot_cluster_jobs_skipped_total 3");
  });
});
