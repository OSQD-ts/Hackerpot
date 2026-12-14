import { mkdtempSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { BlockPushService, type BlockPushOptions } from "../src/blockpush/service.js";
import type { BlockConnector, BlockPushEntry, BlockPushPolicy } from "../src/blockpush/types.js";
import { ManualClock } from "../src/internal/clock.js";
import type { OperatorAction } from "../src/oplog.js";
import type { HoneypotHit } from "../src/types.js";

const HOUR = 3_600_000;

function hit(ip: string, options: { proof?: boolean; total?: number; id?: string } = {}): HoneypotHit {
  return {
    id: options.id ?? `h-${ip}`,
    timestamp: new Date().toISOString(),
    ip,
    method: "GET",
    path: "/.env",
    headers: {},
    detections: [{ detector: options.proof === false ? "decoy-path" : "scanner-signature", summary: "test", score: 10, ...(options.proof === false ? {} : { certain: true }) }],
    score: 10,
    totalScore: options.total ?? 10,
    respondedWith: "block",
  };
}

/** A connector that records every call, and can be told to fail. */
function fakeConnector(id = "fake", extra: Partial<BlockConnector> = {}): BlockConnector & { calls: Array<{ op: "add" | "remove"; values: string[] }>; held: Set<string>; failNext: number } {
  const state = {
    calls: [] as Array<{ op: "add" | "remove"; values: string[] }>,
    held: new Set<string>(),
    failNext: 0,
  };
  return Object.assign(state, {
    id,
    maxBatch: 1000,
    valueFor: (address: string) => address,
    async add(entries: readonly BlockPushEntry[]) {
      if (state.failNext > 0) {
        state.failNext -= 1;
        throw new Error("vendor said no");
      }
      state.calls.push({ op: "add", values: entries.map((e) => e.value) });
      for (const entry of entries) state.held.add(entry.value);
      return undefined;
    },
    async remove(entries: readonly BlockPushEntry[]) {
      if (state.failNext > 0) {
        state.failNext -= 1;
        throw new Error("vendor said no");
      }
      state.calls.push({ op: "remove", values: entries.map((e) => e.value) });
      for (const entry of entries) state.held.delete(entry.value);
    },
    ...extra,
  });
}

const POLICY: BlockPushPolicy = { requireProof: true, minScore: 0, ttlMs: HOUR, maxEntries: 100, dryRun: false };

function service(connector: BlockConnector, options: Partial<BlockPushOptions> & { policy?: Partial<BlockPushPolicy>; maxCallsPerMinute?: number } = {}) {
  const clock = new ManualClock(1_000_000);
  const oplog: OperatorAction[] = [];
  const errors: string[] = [];
  const svc = new BlockPushService({
    connectors: [{ connector, policy: { ...POLICY, ...options.policy }, maxCallsPerMinute: options.maxCallsPerMinute ?? 1000 }],
    clock,
    operatorLog: { record: (action) => void oplog.push(action) },
    onError: (error) => void errors.push(error.message),
    ...options,
  });
  return { svc, clock, oplog, errors };
}

const actor = (name: string) => ({ name, distinct: true });

describe("block push: what is pushed", () => {
  it("pushes an address with proof, in one batch, and records it in the operator log", async () => {
    const connector = fakeConnector();
    const { svc, oplog } = service(connector);
    svc.observe(hit("203.0.113.5"));
    svc.observe(hit("203.0.113.6"));
    await svc.flush();
    expect(connector.calls).toEqual([{ op: "add", values: ["203.0.113.5", "203.0.113.6"] }]);
    const push = oplog.find((entry) => entry.action === "blockpush.push");
    expect(push?.target).toBe("fake");
    expect(push?.detail?.["values"]).toEqual(["203.0.113.5", "203.0.113.6"]);
    expect(svc.entries().map((entry) => entry.state)).toEqual(["active", "active"]);
  });

  it("does not push suspicion by default, and pushes it on score once proof is not required", async () => {
    const connector = fakeConnector();
    const { svc } = service(connector);
    svc.observe(hit("203.0.113.5", { proof: false, total: 500 }));
    await svc.flush();
    expect(connector.calls).toEqual([]);
    expect(svc.skippedCounts()["no-proof"]).toBe(1);

    const scored = fakeConnector();
    const { svc: onScore } = service(scored, { policy: { requireProof: false, minScore: 50 } });
    onScore.observe(hit("203.0.113.7", { proof: false, total: 20 }));
    onScore.observe(hit("203.0.113.8", { proof: false, total: 60 }));
    await onScore.flush();
    expect(scored.calls).toEqual([{ op: "add", values: ["203.0.113.8"] }]);
    expect(onScore.skippedCounts()["low-score"]).toBe(1);
  });

  it("never pushes private, loopback, CGNAT, allowlisted, own or crawler ranges", async () => {
    const connector = fakeConnector();
    const { svc } = service(connector, { neverBlock: ["198.51.100.0/24"], isAllowlisted: (ip) => ip === "203.0.113.9", isCrawler: (ip) => ip === "66.249.66.1" });
    for (const ip of ["10.1.2.3", "192.168.0.4", "127.0.0.1", "100.64.1.1", "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "198.51.100.77", "203.0.113.9", "66.249.66.1", "unknown"]) svc.observe(hit(ip));
    await svc.flush();
    expect(connector.calls).toEqual([]);
    expect(svc.skippedCounts()).toMatchObject({ "never-block": 9, allowlisted: 1, crawler: 1, "not-ip": 1 });
  });

  it("skips an address the connector cannot hold", async () => {
    const connector = fakeConnector("v4only", { valueFor: (address: string) => (address.includes(":") ? undefined : address) });
    const { svc } = service(connector);
    svc.observe(hit("2001:db8::5"));
    await svc.flush();
    expect(connector.calls).toEqual([]);
    expect(svc.skippedCounts()["unsupported"]).toBe(1);
  });

  it("never lets observe throw, whatever the hit", () => {
    const { svc } = service(fakeConnector());
    expect(() => svc.observe({ ip: "203.0.113.5" } as unknown as HoneypotHit)).not.toThrow();
  });
});

describe("block push: expiry, eviction, batching and limits", () => {
  it("removes an entry when its time to live runs out, extended while the address keeps attacking", async () => {
    const connector = fakeConnector();
    const { svc, clock, oplog } = service(connector);
    svc.observe(hit("203.0.113.5"));
    await svc.flush();
    clock.advance(HOUR / 2);
    svc.observe(hit("203.0.113.5"));
    clock.advance(HOUR / 2 + 1);
    await svc.flush();
    expect(connector.calls.map((call) => call.op)).toEqual(["add"]);
    clock.advance(HOUR / 2);
    await svc.flush();
    expect(connector.calls.at(-1)).toEqual({ op: "remove", values: ["203.0.113.5"] });
    expect(connector.held.size).toBe(0);
    expect(oplog.find((entry) => entry.action === "blockpush.remove")?.detail?.["reasons"]).toEqual({ expired: 1, evicted: 0, manual: 0 });
  });

  it("evicts the least recently confirmed entry first at max_entries", async () => {
    const connector = fakeConnector();
    const { svc, clock } = service(connector, { policy: { maxEntries: 2 } });
    svc.observe(hit("203.0.113.1"));
    svc.observe(hit("203.0.113.2"));
    await svc.flush();
    clock.advance(1000);
    svc.observe(hit("203.0.113.1")); // confirmed again: .2 is now the oldest
    svc.observe(hit("203.0.113.3"));
    await svc.flush();
    expect([...connector.held].sort()).toEqual(["203.0.113.1", "203.0.113.3"]);
    expect(svc.connectors()[0]!.stats.removed.evicted).toBe(1);
  });

  it("batches by batch_size and holds batches past the per-minute call ceiling", async () => {
    const connector = fakeConnector();
    const { svc, clock } = service(connector, { batchSize: 2, maxCallsPerMinute: 2 });
    for (let i = 1; i <= 7; i += 1) svc.observe(hit(`203.0.113.${i}`));
    await svc.flush();
    expect(connector.calls.map((call) => call.values.length)).toEqual([2, 2]);
    expect(svc.connectors()[0]!.stats.throttled).toBe(1);
    clock.advance(61_000);
    await svc.flush();
    expect(connector.calls.map((call) => call.values.length)).toEqual([2, 2, 2, 1]);
  });

  it("retries a refused batch on later flushes and drops it after max_attempts, logging both", async () => {
    const connector = fakeConnector();
    connector.failNext = 2;
    const { svc, oplog, errors } = service(connector, { maxAttempts: 3 });
    svc.observe(hit("203.0.113.5"));
    await svc.flush();
    await svc.flush();
    await svc.flush();
    expect(connector.calls).toEqual([{ op: "add", values: ["203.0.113.5"] }]);
    expect(errors.length).toBe(2);

    connector.failNext = 3;
    svc.observe(hit("203.0.113.6"));
    for (let i = 0; i < 3; i += 1) await svc.flush();
    expect(svc.connectors()[0]!.stats.dropped).toBe(1);
    expect(svc.entries().map((entry) => entry.value)).toEqual(["203.0.113.5"]);
    expect(oplog.filter((entry) => entry.action === "blockpush.push" && entry.outcome === "failed").length).toBe(5);
  });

  it("decides and records everything in a dry run, and calls nothing", async () => {
    const connector = fakeConnector();
    const { svc, oplog } = service(connector, { policy: { dryRun: true } });
    svc.observe(hit("203.0.113.5"));
    await svc.flush();
    expect(connector.calls).toEqual([]);
    expect(oplog.find((entry) => entry.action === "blockpush.push")?.detail?.["dryRun"]).toBe(true);
    expect(svc.connectors()[0]!.stats).toMatchObject({ pushed: 1, calls: 0 });
  });

  it("refuses a max_entries above the vendor's ceiling rather than clipping it", () => {
    expect(() => service(fakeConnector("small", { vendorMaxEntries: 10 }), { policy: { maxEntries: 50 } })).toThrow(/above what the vendor holds/);
  });
});

describe("block push: approval", () => {
  it("queues a candidate, pushes it once a named person approves, and refuses an approver who cannot be told apart", async () => {
    const connector = fakeConnector();
    const { svc, oplog } = service(connector, { requireApproval: true });
    svc.observe(hit("203.0.113.5"));
    await svc.flush();
    expect(connector.calls).toEqual([]);
    const [pending] = svc.pending();
    expect(pending?.address).toBe("203.0.113.5");
    expect(() => svc.approve(pending!.id, { name: "dashboard", distinct: false, why: "one shared password" })).toThrow(/shared password/);
    svc.approve(pending!.id, actor("alice"));
    await svc.flush();
    expect(connector.calls).toEqual([{ op: "add", values: ["203.0.113.5"] }]);
    expect(oplog.find((entry) => entry.action === "blockpush.push")?.actor).toBe("alice");
    expect(svc.pending()).toEqual([]);
  });

  it("needs a second person for a hand nomination, and approvers_min distinct approvers", async () => {
    const connector = fakeConnector();
    const { svc } = service(connector, { approversMin: 2 });
    const pending = svc.nominate("203.0.113.44", actor("alice"), "seen in the VPN logs");
    expect(() => svc.approve(pending.id, actor("Alice"))).toThrow(/cannot also approve/);
    svc.approve(pending.id, actor("bob"));
    expect(() => svc.approve(pending.id, actor("bob"))).toThrow(/already approved/);
    await svc.flush();
    expect(connector.calls).toEqual([]);
    svc.approve(pending.id, actor("carol"));
    await svc.flush();
    // A hand nomination skips the proof filter: two people decided instead.
    expect(connector.calls).toEqual([{ op: "add", values: ["203.0.113.44"] }]);
  });

  it("refuses to nominate a never-block address", () => {
    const { svc } = service(fakeConnector());
    expect(() => svc.nominate("10.0.0.1", actor("alice"))).toThrow(/never-block/);
    expect(() => svc.nominate("not-an-ip", actor("alice"))).toThrow(/not an IP/);
  });

  it("holds back a rejected address, and expires a pending block nobody approved", async () => {
    const connector = fakeConnector();
    const { svc, clock } = service(connector, { requireApproval: true, approvalTtlMs: HOUR });
    svc.observe(hit("203.0.113.5"));
    svc.reject(svc.pending()[0]!.id, actor("alice"), "our pentest");
    svc.observe(hit("203.0.113.5"));
    expect(svc.pending()).toEqual([]);
    expect(svc.skippedCounts()["held-back"]).toBe(1);
    svc.observe(hit("203.0.113.6"));
    clock.advance(HOUR + 1);
    expect(svc.pending()).toEqual([]);
    svc.observe(hit("203.0.113.5"));
    expect(svc.pending().map((p) => p.address)).toEqual(["203.0.113.5"]);
  });

  it("drops candidates past max_pending rather than queueing them", () => {
    const { svc } = service(fakeConnector(), { requireApproval: true, maxPending: 2 });
    for (let i = 1; i <= 4; i += 1) svc.observe(hit(`203.0.113.${i}`));
    expect(svc.pending().length).toBe(2);
    expect(svc.skippedCounts()["pending-full"]).toBe(2);
  });
});

describe("block push: unblock, metrics and state", () => {
  it("takes an address off every list by hand and does not push it again for a while", async () => {
    const connector = fakeConnector();
    const { svc, oplog } = service(connector);
    svc.observe(hit("203.0.113.5"));
    await svc.flush();
    expect(svc.unblock("203.0.113.5", "alice")).toEqual({ address: "203.0.113.5", connectors: ["fake"] });
    await svc.flush();
    expect(connector.held.size).toBe(0);
    svc.observe(hit("203.0.113.5"));
    await svc.flush();
    expect(connector.held.size).toBe(0);
    expect(oplog.some((entry) => entry.action === "blockpush.unblock" && entry.actor === "alice")).toBe(true);
    expect(() => svc.unblock("203.0.113.200", "alice")).toThrow(/on no list/);
  });

  it("exposes counters per connector", async () => {
    const connector = fakeConnector();
    const { svc } = service(connector);
    svc.observe(hit("203.0.113.5"));
    await svc.flush();
    const text = svc.metricsText();
    expect(text).toContain('hackerpot_blockpush_pushed_total{connector="fake"} 1');
    expect(text).toContain('hackerpot_blockpush_entries{connector="fake"} 1');
    expect(text).toContain('hackerpot_blockpush_skipped_total{reason="no-proof"} 0');
    expect(text).toContain("hackerpot_blockpush_pending 0");
  });

  it("keeps the lists in a 0600 state file, so entries pushed before a restart still expire", async () => {
    const dir = mkdtempSync(join(tmpdir(), "blockpush-"));
    const statePath = join(dir, "state.json");
    const first = fakeConnector();
    const { svc, clock } = service(first, { statePath });
    await svc.start();
    svc.observe(hit("203.0.113.5"));
    await svc.close();
    expect(first.held.has("203.0.113.5")).toBe(true);
    expect(statSync(statePath).mode & 0o777).toBe(0o600);
    expect(JSON.parse(readFileSync(statePath, "utf8")).version).toBe(1);

    const second = fakeConnector();
    second.held.add("203.0.113.5");
    const later = new ManualClock(clock.now() + HOUR + 1);
    const restarted = new BlockPushService({ connectors: [{ connector: second, policy: POLICY, maxCallsPerMinute: 100 }], clock: later, statePath });
    await restarted.start();
    await restarted.flush();
    await restarted.close();
    expect(second.calls).toEqual([{ op: "remove", values: ["203.0.113.5"] }]);
  });

  it("adds a volatile list's entries again after a restart instead of trusting them", async () => {
    const dir = mkdtempSync(join(tmpdir(), "blockpush-"));
    const statePath = join(dir, "state.json");
    const first = fakeConnector("edl", { volatile: true });
    const { svc } = service(first, { statePath });
    await svc.start();
    svc.observe(hit("203.0.113.5"));
    await svc.close();
    const second = fakeConnector("edl", { volatile: true });
    const restarted = new BlockPushService({ connectors: [{ connector: second, policy: POLICY, maxCallsPerMinute: 100 }], clock: new ManualClock(1_000_100), statePath });
    await restarted.start();
    await restarted.close();
    expect(second.calls).toEqual([{ op: "add", values: ["203.0.113.5"] }]);
  });
});
