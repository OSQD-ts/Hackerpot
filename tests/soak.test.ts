import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  type CanaryRecord,
  canariesIn,
  canaryAddress,
  canarySeq,
  DEFAULT_LIMITS,
  type IntervalReport,
  judge,
  LeaderTracker,
  parseLimits,
  passed,
  type ReplicaSample,
  renderMarkdown,
  replicaTrends,
  settleCanaries,
  slope,
  sumSeries,
  type Totals,
} from "../scripts/soak-lib.js";

/**
 * The soak harness's judgement (scripts/soak-lib.ts): every number the report states is computed
 * here, so these check the arithmetic without starting replicas or Redis.
 */

const sample = (replica: number, over: Partial<ReplicaSample> = {}): ReplicaSample => ({
  replica,
  up: true,
  uptimeS: 10,
  leader: false,
  rssMb: 150,
  heapUsedMb: 30,
  heapTotalMb: 50,
  lagP50Ms: 1,
  lagP99Ms: 10,
  lagMaxMs: 20,
  handles: 20,
  fds: 40,
  cpuPercent: 5,
  storeErrors: 0,
  sinkQueued: 0,
  sinkDropped: 0,
  notifySuppressed: 0,
  liveFeedDropped: 0,
  webhookDropped: 0,
  incidents: 0,
  ...over,
});

const interval = (index: number, atS: number, replicas: ReplicaSample[]): IntervalReport => ({
  index,
  atS,
  durationS: 60,
  sent: 600,
  ratePerS: 10,
  errors: 0,
  chaosErrors: 0,
  saturated: 0,
  latencyMs: {},
  all: { p50: 1, p95: 2, p99: 3, max: 4 },
  replicas,
  leaders: ["soak-r0"],
  hitLogLength: 0,
  sinkEvents: 0,
  canaries: { sent: 0, acknowledged: 0, unacknowledged: 0, storeMissing: 0, storeUnverifiable: 0, sinkMissing: 0, sinkLostWithKilledReplica: 0 },
});

const totals = (over: Partial<Totals> = {}): Totals => ({
  sent: 1000,
  errors: 0,
  chaosErrors: 0,
  saturated: 0,
  latencyMs: { benign: { count: 100, p50: 1, p95: 2, p99: 3, max: 4 } },
  canaries: { sent: 10, acknowledged: 10, unacknowledged: 0, storeMissing: 0, storeUnverifiable: 0, sinkMissing: 0, sinkLostWithKilledReplica: 0 },
  storeErrors: 0,
  sinkDropped: 0,
  notifySuppressed: 0,
  liveFeedDropped: 0,
  webhookDropped: 0,
  leaders: { changes: 0, maxSimultaneous: 1, splitPolls: 0, maxLeaderlessMs: 0 },
  ...over,
});

describe("soak limits", () => {
  it("the shipped limits file parses to the defaults", () => {
    expect(parseLimits(readFileSync("scripts/soak-limits.json", "utf8"))).toEqual(DEFAULT_LIMITS);
  });

  it("overrides what it names and keeps the rest", () => {
    const limits = parseLimits(JSON.stringify({ maxErrorRate: 0.01, p99Ms: { benign: 50 } }));
    expect(limits.maxErrorRate).toBe(0.01);
    expect(limits.p99Ms.benign).toBe(50);
    expect(limits.p99Ms.protocol).toBe(DEFAULT_LIMITS.p99Ms.protocol);
  });

  it("refuses an unknown key, an unknown traffic class and a negative number", () => {
    expect(() => parseLimits('{"maxErorRate": 0.01}')).toThrow(/unknown key "maxErorRate"/);
    expect(() => parseLimits('{"p99Ms": {"http": 10}}')).toThrow(/not a traffic class/);
    expect(() => parseLimits('{"maxFdGrowth": -1}')).toThrow(/at or above 0/);
    expect(() => parseLimits("[]")).toThrow(/expected an object/);
    expect(() => parseLimits("{")).toThrow(/not JSON/);
  });
});

describe("soak measurements", () => {
  it("fits a least-squares slope", () => {
    expect(slope([])).toBe(0);
    expect(slope([[1, 5]])).toBe(0);
    expect(slope([[0, 100], [1, 110], [2, 120]])).toBeCloseTo(10);
    expect(slope([[1, 1], [1, 2]])).toBe(0);
  });

  it("sums Prometheus series across labels and skips comments", () => {
    const sums = sumSeries(['# HELP x', 'hackerpot_sink_dropped_total{sink="splunk",reason="failed"} 2', 'hackerpot_sink_dropped_total{sink="kafka",reason="queue_full"} 3', "hackerpot_cluster_leader 1", "garbage line here", "nan_series NaN"].join("\n"));
    expect(sums.get("hackerpot_sink_dropped_total")).toBe(5);
    expect(sums.get("hackerpot_cluster_leader")).toBe(1);
    expect(sums.has("nan_series")).toBe(false);
  });

  it("maps canary sequence numbers to unique addresses and back", () => {
    for (const seq of [0, 1, 255, 256, 65_535, 65_536, 0x3fffff]) expect(canarySeq(canaryAddress(seq))).toBe(seq);
    expect(canaryAddress(0)).toBe("100.64.0.0");
    expect(canaryAddress(0x3fffff)).toBe("100.127.255.255");
    expect(canarySeq("100.63.0.1")).toBeUndefined();
    expect(canarySeq("10.0.0.1")).toBeUndefined();
  });

  it("finds canaries in a hit log page or a sink batch, and nothing else", () => {
    const text = `{"ip":"${canaryAddress(7)}","path":"/.env"}\n{"ip":"203.0.113.9"}{"event":{"ip":"${canaryAddress(70_000)}"}}{"ip":"100.200.1.1"}`;
    expect(canariesIn(text)).toEqual([7, 70_000]);
  });
});

describe("soak leadership", () => {
  it("counts changes and the longest leaderless stretch after the first election", () => {
    const tracker = new LeaderTracker();
    tracker.observe(0, []);
    tracker.observe(1000, []);
    tracker.observe(2000, ["a"]);
    tracker.observe(3000, ["a"]);
    tracker.observe(4000, []);
    tracker.observe(5000, []);
    tracker.observe(7000, ["b"]);
    expect(tracker.changes).toBe(1);
    expect(tracker.maxLeaderlessMs).toBe(3000);
    expect(tracker.maxSimultaneous).toBe(1);
    expect(tracker.leader).toBe("b");
  });

  it("forgives one poll with two leaders (a handover seen mid-way), not two in a row", () => {
    const tracker = new LeaderTracker();
    tracker.observe(0, ["a"]);
    tracker.observe(1000, ["a", "b"]);
    tracker.observe(2000, ["b"]);
    expect(tracker.splitPolls).toBe(0);
    expect(tracker.maxSimultaneous).toBe(1);
    tracker.observe(3000, ["a", "b"]);
    tracker.observe(4000, ["a", "b"]);
    expect(tracker.splitPolls).toBe(1);
    expect(tracker.maxSimultaneous).toBe(2);
  });
});

describe("soak canaries", () => {
  const record = (seq: number, over: Partial<CanaryRecord> = {}): CanaryRecord => ({ seq, sentAt: 1000 + seq, replica: 0, acknowledged: true, inStore: true, inSink: true, ...over });

  it("only judges canaries old enough to have arrived", () => {
    const verdict = settleCanaries([record(1, { inStore: false }), record(5000, { inStore: false })], { settledBefore: 3000, storeOldest: 0, killed: [], flushWindowMs: 2000 });
    expect(verdict.sent).toBe(1);
    expect(verdict.storeMissing).toBe(1);
  });

  it("separates unanswered, trimmed, and lost with a killed replica's sink queue", () => {
    const verdict = settleCanaries(
      [
        record(1, { acknowledged: false, inStore: false, inSink: false }),
        record(2, { inStore: false }),
        record(500, { inStore: false }),
        record(600, { replica: 1, inSink: false }),
        record(700, { replica: 2, inSink: false }),
      ],
      { settledBefore: Number.POSITIVE_INFINITY, storeOldest: 1100, killed: [{ replica: 1, at: 2000 }], flushWindowMs: 2500 },
    );
    expect(verdict).toEqual({ sent: 5, acknowledged: 4, unacknowledged: 1, storeMissing: 1, storeUnverifiable: 1, sinkMissing: 1, sinkLostWithKilledReplica: 1 });
  });
});

describe("soak verdict", () => {
  it("takes the slope over the longest lifetime, after warm-up, and splits a restart", () => {
    const intervals = [
      interval(1, 60, [sample(0, { rssMb: 300, uptimeS: 60 }), sample(1, { uptimeS: 60 })]),
      interval(2, 120, [sample(0, { rssMb: 100, uptimeS: 120, fds: 40 }), sample(1, { uptimeS: 120 })]),
      interval(3, 180, [sample(0, { rssMb: 110, uptimeS: 180, fds: 45 }), sample(1, { up: false })]),
      interval(4, 240, [sample(0, { rssMb: 120, uptimeS: 240, fds: 50 }), sample(1, { uptimeS: 30, rssMb: 900 })]),
    ];
    const [zero, one] = replicaTrends(intervals, 1);
    expect(zero!.slopeMbPerHour).toBeCloseTo(600);
    expect(zero!.slopeSeconds).toBe(120);
    expect(zero!.fdGrowth).toBe(10);
    expect(zero!.peakRssMb).toBe(300);
    expect(one!.segments).toBe(2);
    expect(one!.peakRssMb).toBe(900);
  });

  it("passes a clean run, and leaves a short slope unjudged", () => {
    const intervals = [interval(1, 60, [sample(0)]), interval(2, 120, [sample(0, { rssMb: 200 })])];
    const checks = judge(DEFAULT_LIMITS, totals(), replicaTrends(intervals, 0), intervals);
    expect(checks.find((c) => c.name === "replica 0 memory growth")!.ok).toBe("not-judged");
    expect(passed(checks)).toBe(true);
  });

  it("fails each limit it holds", () => {
    const long = Array.from({ length: 40 }, (_, i) => interval(i + 1, (i + 1) * 60, [sample(0, { rssMb: 100 + i * 5, lagP99Ms: i === 3 ? 500 : 10, fds: 40 + i * 3 })]));
    const failing = totals({
      errors: 50,
      latencyMs: { benign: { count: 100, p50: 1, p95: 2, p99: 900, max: 1000 } },
      canaries: { sent: 10, acknowledged: 10, unacknowledged: 0, storeMissing: 2, storeUnverifiable: 0, sinkMissing: 3, sinkLostWithKilledReplica: 0 },
      storeErrors: 1,
      sinkDropped: 3,
      leaders: { changes: 4, maxSimultaneous: 2, splitPolls: 2, maxLeaderlessMs: 30_000 },
    });
    const checks = judge(DEFAULT_LIMITS, failing, replicaTrends(long, 1), long);
    const failed = checks.filter((c) => c.ok === false).map((c) => c.name);
    expect(failed).toEqual(["replica 0 memory growth", "replica 0 fd growth", "benign p99", "error rate", "unexplained drops", "leaders at once", "longest leaderless stretch", "event-loop delay p99 (worst interval)"]);
    expect(checks.find((c) => c.name === "unexplained drops")!.measured).toMatch(/^1 /);
  });

  it("renders the verdict, the checks and every interval in markdown", () => {
    const intervals = [interval(1, 60, [sample(0, { leader: true }), sample(1, { up: false })])];
    const t = totals({ chaos: { killed: 1, killedAt: 30, restartedAt: 40, handoverMs: 3000, wasLeader: true } });
    const checks = judge(DEFAULT_LIMITS, t, replicaTrends(intervals, 0), intervals);
    const md = renderMarkdown({
      machine: { cpu: "Test CPU", cores: 4, memoryGb: 8, node: "v22.0.0", platform: "linux", load: [1, 2, 3] },
      options: { replicas: 2 },
      limits: DEFAULT_LIMITS,
      startedAt: "2026-12-14T00:00:00.000Z",
      measuredS: 60,
      intervals,
      totals: t,
      trends: replicaTrends(intervals, 0),
      checks,
      passed: passed(checks),
      notes: ["a note"],
    });
    expect(md).toContain("**PASSED**");
    expect(md).toContain("replica 1 (the leader) killed with SIGKILL at 30.0 s, restarted at 40.0 s");
    expect(md).toContain("| 1 | 60 |");
    expect(md).toContain("down");
    expect(md).toContain("- a note");
  });
});
