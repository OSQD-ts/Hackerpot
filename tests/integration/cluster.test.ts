import { Redis } from "ioredis";
import { afterAll, beforeAll, expect, it } from "vitest";
import { RedisLeaseCoordinator } from "../../src/cluster/coordinator.js";
import { PagingSink, type PagingAdapter } from "../../src/notify/paging.js";
import { hit } from "../helpers.js";
import { backend, describeWith, unique } from "./backend.js";

/**
 * The leader lease and shared paging groups against a real Redis 7: the renew and release
 * scripts, `SET … PX … NX`, and the sorted-set commands run on the server they were written for,
 * with each replica on its own connection, as separate processes would be.
 */

const url = backend("HP_IT_REDIS_URL");

const until = async (check: () => boolean, ms = 10_000): Promise<void> => {
  const start = Date.now();
  while (!check()) {
    if (Date.now() - start > ms) throw new Error("timed out waiting");
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
};

describeWith(["HP_IT_REDIS_URL"], "the cluster lease and shared paging against a real Redis", () => {
  const clients: Redis[] = [];
  const connect = (): Redis => {
    const client = new Redis(url!, { maxRetriesPerRequest: 1, commandTimeout: 1000 });
    clients.push(client);
    return client;
  };

  beforeAll(async () => {
    await connect().ping();
  });

  afterAll(async () => {
    for (const client of clients) client.disconnect();
  });

  it("elects one leader, and fails over when its connection goes", async () => {
    const keyPrefix = `${unique("hp-it")}:`;
    const replicas = [0, 1, 2].map((i) => {
      const client = connect();
      return { client, lease: new RedisLeaseCoordinator({ client, keyPrefix, replicaId: `r${i}`, leaseMs: 1500, renewMs: 300 }) };
    });
    for (const r of replicas) r.lease.start();
    await until(() => replicas.some((r) => r.lease.isLeader()));
    const old = replicas.find((r) => r.lease.isLeader())!;
    expect(replicas.filter((r) => r.lease.isLeader())).toHaveLength(1);
    old.client.disconnect();
    await until(() => replicas.some((r) => r !== old && r.lease.isLeader()));
    expect(old.lease.isLeader()).toBe(false);
    expect(replicas.filter((r) => r.lease.isLeader())).toHaveLength(1);
    for (const r of replicas) await r.lease.close();
  });

  it("opens one alert per attack across replicas, and resolves it once", async () => {
    const keyPrefix = `${unique("hp-it")}:`;
    const calls: string[] = [];
    const adapter: PagingAdapter = {
      id: "pagerduty",
      open: async () => (calls.push("open"), undefined),
      update: async () => void calls.push("update"),
      resolve: async () => void calls.push("resolve"),
      suppressed: async () => void calls.push("suppressed"),
    };
    const sinks = [0, 1, 2].map((i) => new PagingSink(adapter, { maxUpdates: 1, resolveAfterMs: 1000, backoffMs: 1, shared: { client: connect(), keyPrefix, isLeader: () => i === 0 } }));
    const incident = hit({ ip: "203.0.113.5", detections: [{ detector: "honeytoken", summary: "replayed", score: 100, certain: true }], score: 100, totalScore: 100 });
    for (let i = 0; i < 9; i += 1) sinks[i % 3]!.send(incident);
    await until(() => calls.includes("resolve"));
    await new Promise((resolve) => setTimeout(resolve, 600));
    expect(calls.filter((c) => c === "open")).toHaveLength(1);
    expect(calls.filter((c) => c === "update")).toHaveLength(1);
    expect(calls.filter((c) => c === "resolve")).toHaveLength(1);
    expect(sinks.reduce((sum, s) => sum + s.stats().sharedFallbacks, 0)).toBe(0);
    await Promise.all(sinks.map((s) => s.close()));
  });
});
