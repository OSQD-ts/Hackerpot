import { Redis } from "ioredis";
import { afterAll, beforeAll, expect, it } from "vitest";
import { RedisStore } from "../../src/stores/redis.js";
import { hit } from "../helpers.js";
import { backend, describeWith, unique } from "./backend.js";

/**
 * `RedisStore` against a real Redis 7: the Lua retention script, `MULTI` with `EXPIRE`, `LREM`
 * by value and `PING` all run on the server they were written for, which the unit suite's
 * in-memory stand-in cannot vouch for. Each test uses its own key prefix, so runs never meet.
 */

const url = backend("HP_IT_REDIS_URL");

describeWith(["HP_IT_REDIS_URL"], "RedisStore against a real Redis", () => {
  let admin: Redis;
  const opened: RedisStore[] = [];
  const open = (prefix: string, options: Partial<ConstructorParameters<typeof RedisStore>[0]> = {}): RedisStore => {
    const store = new RedisStore({ redisOptions: { ...redisOptions(), lazyConnect: false }, keyPrefix: prefix, ...options });
    opened.push(store);
    return store;
  };

  beforeAll(async () => {
    admin = new Redis(url!);
    await admin.ping();
  });

  afterAll(async () => {
    for (const store of opened) await store.close();
    await admin.quit();
  });

  it("shares one address's score between two stores, as two replicas behind a load balancer would", async () => {
    const prefix = `${unique("hp-it")}:`;
    const a = open(prefix, { scoreTtlSeconds: 600 });
    const b = open(prefix, { scoreTtlSeconds: 600 });
    await a.record(hit({ ip: "198.51.100.1", score: 10 }));
    await b.record(hit({ ip: "198.51.100.1", score: 25 }));
    await a.record(hit({ ip: "198.51.100.2", score: 5 }));
    expect(await a.scoreFor("198.51.100.1")).toBe(35);
    expect(await b.scoreFor("198.51.100.1")).toBe(35);
    expect(await b.scoreFor("198.51.100.2")).toBe(5);
    expect(await b.scoreFor("198.51.100.3")).toBe(0);
    // Both replicas append to one log, and either reads all of it, oldest first.
    expect((await b.list()).map((h) => h.score)).toEqual([10, 25, 5]);
    expect((await a.query({ ip: "198.51.100.1" })).map((h) => h.score)).toEqual([10, 25]);
    expect((await a.query({ limit: 1 })).map((h) => h.ip)).toEqual(["198.51.100.2"]);
    // The expiry is armed in the same transaction as the increment.
    const ttl = await admin.ttl(`${prefix}score:198.51.100.1`);
    expect(ttl).toBeGreaterThan(590);
    expect(ttl).toBeLessThanOrEqual(600);
  });

  it("trims the log to maxHits across writers", async () => {
    const prefix = `${unique("hp-it")}:`;
    const a = open(prefix, { maxHits: 3 });
    const b = open(prefix, { maxHits: 3 });
    for (let i = 0; i < 5; i += 1) await (i % 2 === 0 ? a : b).record(hit({ path: `/p${i}` }));
    expect((await a.list()).map((h) => h.path)).toEqual(["/p2", "/p3", "/p4"]);
  });

  it("sweeps entries older than the retention period with the server-side script, and keeps the rest", async () => {
    const prefix = `${unique("hp-it")}:`;
    const now = Date.parse("2026-12-01T12:00:00Z");
    const store = open(prefix, { retentionSeconds: 3600, sweepIntervalMs: 3_600_000, now: () => now });
    const old = (minutes: number) => new Date(now - minutes * 60_000).toISOString();
    await store.record(hit({ path: "/old-1", timestamp: old(180) }));
    await store.record(hit({ path: "/old-2", timestamp: old(61) }));
    await store.record(hit({ path: "/fresh", timestamp: old(59) }));
    // A record the script cannot decode is popped too, rather than stalling every sweep.
    await admin.lpush(`${prefix}hits`, "{not json");
    const report = await store.sweep();
    expect(report).toMatchObject({ store: "redis", removedHits: 3, removedScores: 0 });
    expect((await store.list()).map((h) => h.path)).toEqual(["/fresh"]);
    expect(await store.sweep()).toBeUndefined();
    // Retention also caps the score key's lifetime.
    expect(await admin.ttl(`${prefix}score:203.0.113.7`)).toBeLessThanOrEqual(3600);
  });

  it("works through a backlog larger than one script pass", async () => {
    const prefix = `${unique("hp-it")}:`;
    const now = Date.now();
    const store = open(prefix, { retentionSeconds: 60, sweepIntervalMs: 3_600_000, maxHits: 5000, now: () => now });
    const stale = JSON.stringify(hit({ timestamp: new Date(now - 3_600_000).toISOString() }));
    await admin.rpush(`${prefix}hits`, ...Array.from({ length: 1234 }, () => stale));
    await store.record(hit({ path: "/kept", timestamp: new Date(now).toISOString() }));
    expect((await store.sweep())?.removedHits).toBe(1234);
    expect((await store.list()).map((h) => h.path)).toEqual(["/kept"]);
  });

  it("erases one address's entries and score and leaves everybody else's", async () => {
    const prefix = `${unique("hp-it")}:`;
    const store = open(prefix);
    await store.record(hit({ ip: "192.0.2.10", path: "/a" }));
    await store.record(hit({ ip: "192.0.2.11", path: "/b" }));
    await store.record(hit({ ip: "192.0.2.10", path: "/c" }));
    expect((await store.exportSubject("192.0.2.10"))[0]!.hits.map((h) => h.path)).toEqual(["/a", "/c"]);
    expect(await store.eraseSubject("192.0.2.10")).toEqual([{ store: "redis", removed: 2, scores: 1 }]);
    expect((await store.list()).map((h) => h.path)).toEqual(["/b"]);
    expect(await store.scoreFor("192.0.2.10")).toBe(0);
    expect(await admin.exists(`${prefix}score:192.0.2.10`)).toBe(0);
    expect(await store.scoreFor("192.0.2.11")).toBe(10);
  });

  it("answers the readiness ping, and answers false at once on a connection that is not up", async () => {
    const store = open(`${unique("hp-it")}:`);
    await store.record(hit());
    expect(await store.ping()).toBe(true);
    // Port 1 on loopback: nothing listens, so the client never reaches "ready".
    const down = new RedisStore({ redisOptions: { host: "127.0.0.1", port: 1, lazyConnect: true, maxRetriesPerRequest: 0, retryStrategy: () => null } });
    const started = Date.now();
    expect(await down.ping()).toBe(false);
    expect(Date.now() - started).toBeLessThan(1000);
    await down.close().catch(() => undefined);
  });
});

/** ioredis options from the URL, so a password or a database number in it is honoured. */
function redisOptions(): { host: string; port: number; password?: string; username?: string; db?: number } {
  const parsed = new URL(url!);
  const options: { host: string; port: number; password?: string; username?: string; db?: number } = { host: parsed.hostname, port: Number(parsed.port || 6379) };
  if (parsed.password !== "") options.password = decodeURIComponent(parsed.password);
  if (parsed.username !== "") options.username = decodeURIComponent(parsed.username);
  const db = Number(parsed.pathname.slice(1));
  if (parsed.pathname.length > 1 && Number.isInteger(db)) options.db = db;
  return options;
}
