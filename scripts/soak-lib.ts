/**
 * The soak harness's arithmetic: what it measures, what it judges, and how it writes it down.
 *
 * Kept apart from `scripts/soak.ts`, which owns the processes and sockets, so that every number
 * the report states (a quantile, a memory slope, a leader count, a canary that went missing) is
 * computed by a function `tests/soak.test.ts` can check without starting anything.
 */
import { readFileSync } from "node:fs";

// ---- limits -----------------------------------------------------------------

/** What a soak run must stay within to pass. Read from a JSON file (`--limits`). */
export interface SoakLimits {
  /** Resident-memory growth per replica, MB per hour, as a least-squares slope after warm-up. */
  memoryGrowthMbPerHour: number;
  /** Below this many measured seconds a slope is reported but not judged: a few minutes of a warming heap say nothing about a day. */
  minSecondsForSlope: number;
  /** Ceiling on the whole run's p99 latency per kind of traffic, ms. A kind left out is not judged. */
  p99Ms: Partial<Record<TrafficClass, number>>;
  /** Most requests (outside the chaos window) that may fail, as a fraction of those sent. */
  maxErrorRate: number;
  /** Canary hits missing from the store or the sink and not explained by a counted drop or the chaos window. */
  maxUnexplainedDrops: number;
  /** Replicas that may claim the lease at once. One; anything else is a split brain. */
  maxSimultaneousLeaders: number;
  /** Longest stretch with no leader once the first was elected, ms. */
  maxLeaderlessMs: number;
  /** Ceiling on any replica's event-loop delay p99 in any interval, ms. */
  eventLoopP99Ms: number;
  /** Open file descriptors a replica may gain between the first measured interval and the last. */
  maxFdGrowth: number;
  /** Intervals at the start (and after a restart) left out of the slope and the growth checks. */
  warmupIntervals: number;
}

export const TRAFFIC_CLASSES = ["benign", "attack", "canary", "protocol", "management", "dashboard"] as const;
export type TrafficClass = (typeof TRAFFIC_CLASSES)[number];

export const DEFAULT_LIMITS: SoakLimits = {
  memoryGrowthMbPerHour: 50,
  minSecondsForSlope: 1800,
  p99Ms: { benign: 250, attack: 250, canary: 250, protocol: 2000, management: 2000, dashboard: 2000 },
  maxErrorRate: 0.001,
  maxUnexplainedDrops: 0,
  maxSimultaneousLeaders: 1,
  maxLeaderlessMs: 10_000,
  eventLoopP99Ms: 200,
  maxFdGrowth: 64,
  warmupIntervals: 1,
};

/** Reads a limits file over the defaults. Unknown keys are refused, so a misspelt limit cannot pass silently. */
export function parseLimits(text: string, source = "limits"): SoakLimits {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    throw new Error(`${source}: not JSON (${(error as Error).message})`);
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) throw new Error(`${source}: expected an object`);
  const limits: SoakLimits = { ...DEFAULT_LIMITS, p99Ms: { ...DEFAULT_LIMITS.p99Ms } };
  for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
    if (key.startsWith("//")) continue;
    if (key === "p99Ms") {
      if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error(`${source}: p99Ms must be an object of traffic class to ms`);
      for (const [kind, ms] of Object.entries(value as Record<string, unknown>)) {
        if (!(TRAFFIC_CLASSES as readonly string[]).includes(kind)) throw new Error(`${source}: p99Ms.${kind} is not a traffic class (${TRAFFIC_CLASSES.join(", ")})`);
        if (typeof ms !== "number" || !(ms > 0)) throw new Error(`${source}: p99Ms.${kind} must be a positive number`);
        limits.p99Ms[kind as TrafficClass] = ms;
      }
      continue;
    }
    if (!(key in DEFAULT_LIMITS)) throw new Error(`${source}: unknown key "${key}" (known: ${Object.keys(DEFAULT_LIMITS).join(", ")})`);
    if (typeof value !== "number" || !Number.isFinite(value) || value < 0) throw new Error(`${source}: ${key} must be a number at or above 0`);
    (limits as unknown as Record<string, number>)[key] = value;
  }
  return limits;
}

export function readLimits(path: string): SoakLimits {
  return parseLimits(readFileSync(path, "utf8"), path);
}

// ---- measurement ------------------------------------------------------------

/** Latency samples in a fixed-size reservoir, so a long run's memory stays flat. */
export class Reservoir {
  private readonly values: number[] = [];
  count = 0;
  constructor(private readonly size = 20_000) {}
  add(value: number): void {
    this.count += 1;
    if (this.values.length < this.size) this.values.push(value);
    else {
      const at = Math.floor(Math.random() * this.count);
      if (at < this.size) this.values[at] = value;
    }
  }
  quantiles(): Quantiles {
    return quantiles(this.values);
  }
}

export interface Quantiles {
  p50: number;
  p95: number;
  p99: number;
  max: number;
}

export function quantiles(values: readonly number[]): Quantiles {
  const sorted = [...values].sort((a, b) => a - b);
  const q = (p: number): number => (sorted.length === 0 ? 0 : sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))]!);
  return { p50: q(0.5), p95: q(0.95), p99: q(0.99), max: sorted.at(-1) ?? 0 };
}

/** Least-squares slope of y over x. 0 with fewer than two distinct x. */
export function slope(points: ReadonlyArray<readonly [x: number, y: number]>): number {
  const n = points.length;
  if (n < 2) return 0;
  const mx = points.reduce((sum, [x]) => sum + x, 0) / n;
  const my = points.reduce((sum, [, y]) => sum + y, 0) / n;
  let num = 0;
  let den = 0;
  for (const [x, y] of points) {
    num += (x - mx) * (y - my);
    den += (x - mx) ** 2;
  }
  return den === 0 ? 0 : num / den;
}

/** Prometheus text exposition, summed by series name (labels dropped). Comments and malformed lines are skipped. */
export function sumSeries(text: string): Map<string, number> {
  const sums = new Map<string, number>();
  for (const line of text.split("\n")) {
    if (line === "" || line.startsWith("#")) continue;
    const match = /^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?\s+(\S+)/.exec(line);
    if (!match) continue;
    const value = Number(match[3]);
    if (!Number.isFinite(value)) continue;
    sums.set(match[1]!, (sums.get(match[1]!) ?? 0) + value);
  }
  return sums;
}

/**
 * Who holds the lease, from repeated polls of every replica's `hackerpot_cluster_leader`.
 *
 * Polls of different replicas are not simultaneous, so a clean handover can look like two leaders
 * for one poll (the old one read before it released, the new one after it acquired). Two leaders
 * in two consecutive polls is not a race in the observer: that is a split brain.
 */
export class LeaderTracker {
  changes = 0;
  splitPolls = 0;
  maxSimultaneous = 0;
  maxLeaderlessMs = 0;
  private current: string | undefined;
  private leaderlessSince: number | undefined;
  private elected = false;
  private lastSplit = false;

  observe(at: number, leaders: readonly string[]): void {
    const split = leaders.length > 1;
    if (split && this.lastSplit) {
      this.splitPolls += 1;
      this.maxSimultaneous = Math.max(this.maxSimultaneous, leaders.length);
    }
    if (!split) this.maxSimultaneous = Math.max(this.maxSimultaneous, leaders.length);
    this.lastSplit = split;
    if (leaders.length === 0) {
      if (this.elected && this.leaderlessSince === undefined) this.leaderlessSince = at;
      if (this.leaderlessSince !== undefined) this.maxLeaderlessMs = Math.max(this.maxLeaderlessMs, at - this.leaderlessSince);
      return;
    }
    if (this.leaderlessSince !== undefined) this.maxLeaderlessMs = Math.max(this.maxLeaderlessMs, at - this.leaderlessSince);
    this.leaderlessSince = undefined;
    const leader = leaders.length === 1 ? leaders[0] : this.current;
    if (this.elected && leader !== this.current) this.changes += 1;
    this.current = leader;
    this.elected = true;
  }

  get leader(): string | undefined {
    return this.current;
  }
}

// ---- canaries ---------------------------------------------------------------

/**
 * The address a canary is sent from: one per sequence number, in 100.64.0.0/10 (shared address
 * space, four million addresses), so no canary is ever refused for an earlier one's score and
 * each can be found in the hit log by its address alone.
 */
export function canaryAddress(seq: number): string {
  const n = seq % 0x400000;
  return `100.${64 + (n >> 16)}.${(n >> 8) & 255}.${n & 255}`;
}

export function canarySeq(address: string): number | undefined {
  const match = /^100\.(\d+)\.(\d+)\.(\d+)$/.exec(address);
  if (!match) return undefined;
  const a = Number(match[1]) - 64;
  if (a < 0 || a > 63) return undefined;
  return (a << 16) | (Number(match[2]) << 8) | Number(match[3]);
}

/** Every canary address that appears in a block of text: a page of the hit log, a sink batch. */
export function canariesIn(text: string): number[] {
  const found: number[] = [];
  for (const match of text.matchAll(/"(100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})"/g)) {
    const seq = canarySeq(match[1]!);
    if (seq !== undefined) found.push(seq);
  }
  return found;
}

export function emptyVerdict(): CanaryVerdict {
  return { sent: 0, acknowledged: 0, unacknowledged: 0, storeMissing: 0, storeUnverifiable: 0, sinkMissing: 0, sinkLostWithKilledReplica: 0 };
}

export interface CanaryRecord {
  seq: number;
  sentAt: number;
  replica: number;
  /** True once a replica answered it: only an answered canary can be lost. */
  acknowledged: boolean;
  inStore: boolean;
  inSink: boolean;
}

export interface CanaryVerdict {
  sent: number;
  acknowledged: number;
  unacknowledged: number;
  storeMissing: number;
  storeUnverifiable: number;
  sinkMissing: number;
  /** Missing from the sink, but answered by a replica killed before its sink could flush. */
  sinkLostWithKilledReplica: number;
}

/**
 * Settles canaries sent before `settledBefore`. `storeOldest` is the timestamp of the oldest hit
 * in the page of the log that was searched: an older canary may simply have been trimmed by
 * `max_hits`, so it is counted as unverifiable rather than lost. `killed` lists replicas killed by
 * the chaos step and when, and `flushWindowMs` how long a sink may hold an event in memory.
 */
export function settleCanaries(
  records: Iterable<CanaryRecord>,
  options: {
    settledBefore: number;
    storeOldest: number | undefined;
    killed: ReadonlyArray<{ replica: number; at: number }>;
    flushWindowMs: number;
  },
): CanaryVerdict {
  const verdict = emptyVerdict();
  for (const record of records) {
    if (record.sentAt >= options.settledBefore) continue;
    verdict.sent += 1;
    if (!record.acknowledged) {
      verdict.unacknowledged += 1;
      continue;
    }
    verdict.acknowledged += 1;
    if (!record.inStore) {
      if (options.storeOldest === undefined || record.sentAt < options.storeOldest) verdict.storeUnverifiable += 1;
      else verdict.storeMissing += 1;
    }
    if (!record.inSink) {
      const kill = options.killed.find((k) => k.replica === record.replica && record.sentAt <= k.at && k.at - record.sentAt <= options.flushWindowMs);
      if (kill) verdict.sinkLostWithKilledReplica += 1;
      else verdict.sinkMissing += 1;
    }
  }
  return verdict;
}

// ---- the report -------------------------------------------------------------

export interface ReplicaSample {
  replica: number;
  up: boolean;
  /** Seconds since this replica (re)started. */
  uptimeS: number;
  leader: boolean;
  rssMb: number;
  heapUsedMb: number;
  heapTotalMb: number;
  lagP50Ms: number;
  lagP99Ms: number;
  lagMaxMs: number;
  handles: number;
  fds: number;
  cpuPercent: number;
  storeErrors: number;
  sinkQueued: number;
  sinkDropped: number;
  /** Events this replica's notification hub held back from its alerting sinks (`hackerpot_notify_suppressed_total`). */
  notifySuppressed: number;
  liveFeedDropped: number;
  webhookDropped: number;
  incidents: number;
}

export interface IntervalReport {
  index: number;
  /** Seconds since measuring began, at the end of the interval. */
  atS: number;
  durationS: number;
  sent: number;
  ratePerS: number;
  errors: number;
  chaosErrors: number;
  /** Requests the generator could not start because too many were already in flight. */
  saturated: number;
  latencyMs: Partial<Record<TrafficClass, Quantiles & { count: number }>>;
  all: Quantiles;
  replicas: ReplicaSample[];
  leaders: string[];
  hitLogLength: number;
  sinkEvents: number;
  canaries: CanaryVerdict;
}

export interface Check {
  name: string;
  ok: boolean | "not-judged";
  measured: string;
  limit: string;
}

export interface ReplicaTrend {
  replica: number;
  segments: number;
  slopeMbPerHour: number;
  slopeSeconds: number;
  fdGrowth: number;
  handleGrowth: number;
  peakRssMb: number;
  peakLagP99Ms: number;
}

/**
 * Per-replica memory slope, fd and handle growth, over the longest stretch the replica ran
 * without a restart, warm-up intervals left out.
 */
export function replicaTrends(intervals: readonly IntervalReport[], warmupIntervals: number): ReplicaTrend[] {
  const replicas = new Set(intervals.flatMap((interval) => interval.replicas.map((r) => r.replica)));
  const trends: ReplicaTrend[] = [];
  for (const replica of [...replicas].sort((a, b) => a - b)) {
    const segments: Array<Array<{ atS: number; sample: ReplicaSample }>> = [];
    let current: Array<{ atS: number; sample: ReplicaSample }> = [];
    let lastUptime = Number.POSITIVE_INFINITY;
    for (const interval of intervals) {
      const sample = interval.replicas.find((r) => r.replica === replica);
      if (!sample || !sample.up) {
        if (current.length > 0) segments.push(current);
        current = [];
        lastUptime = Number.POSITIVE_INFINITY;
        continue;
      }
      if (sample.uptimeS < lastUptime && current.length > 0) {
        segments.push(current);
        current = [];
      }
      current.push({ atS: interval.atS, sample });
      lastUptime = sample.uptimeS;
    }
    if (current.length > 0) segments.push(current);
    const measured = segments.map((segment) => segment.slice(warmupIntervals));
    const longest = measured.reduce<Array<{ atS: number; sample: ReplicaSample }>>((best, segment) => (segment.length > best.length ? segment : best), []);
    const all = segments.flat();
    trends.push({
      replica,
      segments: segments.length,
      slopeMbPerHour: slope(longest.map(({ atS, sample }) => [atS / 3600, sample.rssMb] as const)),
      slopeSeconds: longest.length < 2 ? 0 : longest.at(-1)!.atS - longest[0]!.atS,
      fdGrowth: longest.length < 2 ? 0 : longest.at(-1)!.sample.fds - longest[0]!.sample.fds,
      handleGrowth: longest.length < 2 ? 0 : longest.at(-1)!.sample.handles - longest[0]!.sample.handles,
      peakRssMb: Math.max(0, ...all.map(({ sample }) => sample.rssMb)),
      peakLagP99Ms: Math.max(0, ...all.map(({ sample }) => sample.lagP99Ms)),
    });
  }
  return trends;
}

export interface Totals {
  sent: number;
  errors: number;
  chaosErrors: number;
  saturated: number;
  latencyMs: Partial<Record<TrafficClass, Quantiles & { count: number }>>;
  canaries: CanaryVerdict;
  storeErrors: number;
  sinkDropped: number;
  /** Events the replicas' notification hubs held back from its alerting sinks (`hackerpot_notify_suppressed_total`). */
  notifySuppressed: number;
  liveFeedDropped: number;
  webhookDropped: number;
  leaders: { changes: number; maxSimultaneous: number; splitPolls: number; maxLeaderlessMs: number };
  chaos?: { killed: number; killedAt: number; restartedAt?: number | undefined; handoverMs?: number | undefined; wasLeader: boolean } | undefined;
}

export function judge(limits: SoakLimits, totals: Totals, trends: readonly ReplicaTrend[], intervals: readonly IntervalReport[]): Check[] {
  const checks: Check[] = [];
  const round = (value: number, digits = 1): string => value.toFixed(digits);
  for (const trend of trends) {
    const judged = trend.slopeSeconds >= limits.minSecondsForSlope;
    checks.push({
      name: `replica ${trend.replica} memory growth`,
      ok: judged ? trend.slopeMbPerHour <= limits.memoryGrowthMbPerHour : "not-judged",
      measured: `${round(trend.slopeMbPerHour)} MB/h over ${Math.round(trend.slopeSeconds)} s`,
      limit: `${limits.memoryGrowthMbPerHour} MB/h (judged after ${limits.minSecondsForSlope} s)`,
    });
    checks.push({
      name: `replica ${trend.replica} fd growth`,
      ok: trend.fdGrowth <= limits.maxFdGrowth,
      measured: `${trend.fdGrowth} fds, ${trend.handleGrowth} handles`,
      limit: `${limits.maxFdGrowth} fds`,
    });
  }
  for (const kind of TRAFFIC_CLASSES) {
    const ceiling = limits.p99Ms[kind];
    const measured = totals.latencyMs[kind];
    if (ceiling === undefined || measured === undefined || measured.count === 0) continue;
    checks.push({ name: `${kind} p99`, ok: measured.p99 <= ceiling, measured: `${round(measured.p99, 2)} ms (${measured.count} requests)`, limit: `${ceiling} ms` });
  }
  const errorRate = totals.sent === 0 ? 0 : totals.errors / totals.sent;
  checks.push({ name: "error rate", ok: errorRate <= limits.maxErrorRate, measured: `${(errorRate * 100).toFixed(3)} % (${totals.errors} of ${totals.sent}; ${totals.chaosErrors} more in the chaos window)`, limit: `${(limits.maxErrorRate * 100).toFixed(3)} %` });
  const unexplained = Math.max(0, totals.canaries.storeMissing - totals.storeErrors) + Math.max(0, totals.canaries.sinkMissing - totals.sinkDropped);
  checks.push({
    name: "unexplained drops",
    ok: unexplained <= limits.maxUnexplainedDrops,
    measured: `${unexplained} (store missing ${totals.canaries.storeMissing} vs ${totals.storeErrors} store errors; sink missing ${totals.canaries.sinkMissing} vs ${totals.sinkDropped} sink drops (the Splunk sink is not behind the notification hubs' dedupe and ceiling); ${totals.canaries.sinkLostWithKilledReplica} more went with a killed replica)`,
    limit: String(limits.maxUnexplainedDrops),
  });
  checks.push({ name: "leaders at once", ok: totals.leaders.maxSimultaneous <= limits.maxSimultaneousLeaders && totals.leaders.splitPolls === 0, measured: `${totals.leaders.maxSimultaneous} (${totals.leaders.splitPolls} split polls)`, limit: String(limits.maxSimultaneousLeaders) });
  checks.push({ name: "longest leaderless stretch", ok: totals.leaders.maxLeaderlessMs <= limits.maxLeaderlessMs, measured: `${totals.leaders.maxLeaderlessMs} ms`, limit: `${limits.maxLeaderlessMs} ms` });
  const worstLag = Math.max(0, ...intervals.flatMap((interval) => interval.replicas.filter((r) => r.up).map((r) => r.lagP99Ms)));
  checks.push({ name: "event-loop delay p99 (worst interval)", ok: worstLag <= limits.eventLoopP99Ms, measured: `${round(worstLag, 1)} ms`, limit: `${limits.eventLoopP99Ms} ms` });
  return checks;
}

export function passed(checks: readonly Check[]): boolean {
  return checks.every((check) => check.ok !== false);
}

export interface SoakReport {
  machine: { cpu: string; cores: number; memoryGb: number; node: string; platform: string; load: number[] };
  options: Record<string, unknown>;
  limits: SoakLimits;
  startedAt: string;
  measuredS: number;
  intervals: IntervalReport[];
  totals: Totals;
  trends: ReplicaTrend[];
  checks: Check[];
  passed: boolean;
  notes: string[];
}

function cell(value: number, digits = 1): string {
  return value.toFixed(digits);
}

/** The markdown half of the report: the verdict first, then the intervals, then the replicas. */
export function renderMarkdown(report: SoakReport): string {
  const lines: string[] = [];
  const m = report.machine;
  lines.push(`# Soak run ${report.startedAt}`, "");
  lines.push(`**${report.passed ? "PASSED" : "FAILED"}** — ${report.checks.filter((c) => c.ok === false).length} failed, ${report.checks.filter((c) => c.ok === "not-judged").length} not judged, of ${report.checks.length} checks.`, "");
  lines.push(`Machine: ${m.cpu}, ${m.cores} logical cores, ${m.memoryGb} GB, ${m.platform}, Node ${m.node}; load average at start ${m.load.map((l) => l.toFixed(1)).join(" / ")}.`, "");
  lines.push(`Options: ${Object.entries(report.options).map(([key, value]) => `${key} ${JSON.stringify(value)}`).join(", ")}. Measured for ${Math.round(report.measuredS)} s.`, "");
  lines.push("## Checks", "", "| Check | Result | Measured | Limit |", "| --- | --- | --- | --- |");
  for (const check of report.checks) lines.push(`| ${check.name} | ${check.ok === true ? "pass" : check.ok === false ? "**FAIL**" : "not judged"} | ${check.measured} | ${check.limit} |`);
  lines.push("", "## Latency over the run", "", "| Traffic | Requests | p50 ms | p95 ms | p99 ms | max ms |", "| --- | --- | --- | --- | --- | --- |");
  for (const [kind, q] of Object.entries(report.totals.latencyMs)) lines.push(`| ${kind} | ${q.count} | ${cell(q.p50, 2)} | ${cell(q.p95, 2)} | ${cell(q.p99, 2)} | ${cell(q.max, 2)} |`);
  const c = report.totals.canaries;
  lines.push(
    "",
    "## Canaries",
    "",
    `${c.sent} sent, ${c.acknowledged} answered, ${c.unacknowledged} unanswered (in flight to a killed replica, or failed). Of the answered: ${c.storeMissing} missing from the store (${c.storeUnverifiable} too old to check against the retained log), ${c.sinkMissing} missing from the sink, ${c.sinkLostWithKilledReplica} lost with a killed replica's in-memory sink queue. The notification hubs held back ${report.totals.notifySuppressed} events from their alerting sinks (\`hackerpot_notify_suppressed_total\`: repeats inside the dedupe window and events past the per-window ceiling); the Splunk sink is a log-shipping sink, past those bounds, so only its own drops explain a canary missing from it.`,
  );
  const l = report.totals.leaders;
  lines.push("", "## Leadership", "", `${l.changes} leader changes; at most ${l.maxSimultaneous} leader(s) seen at once (${l.splitPolls} split polls); longest leaderless stretch ${l.maxLeaderlessMs} ms.`);
  if (report.totals.chaos) {
    const chaos = report.totals.chaos;
    lines.push(
      "",
      `Chaos: replica ${chaos.killed}${chaos.wasLeader ? " (the leader)" : ""} killed with SIGKILL at ${cell(chaos.killedAt)} s${chaos.restartedAt !== undefined ? `, restarted at ${cell(chaos.restartedAt)} s` : ""}; ${chaos.handoverMs !== undefined ? `a new leader was seen ${chaos.handoverMs} ms after the kill` : "no handover was needed or none was seen"}. ${report.totals.chaosErrors} requests failed in the chaos window.`,
    );
  }
  lines.push("", "## Replicas", "", "| Replica | Lifetimes | Peak RSS MB | RSS slope MB/h | Over s | fd growth | Handle growth | Worst loop p99 ms |", "| --- | --- | --- | --- | --- | --- | --- | --- |");
  for (const t of report.trends) lines.push(`| ${t.replica} | ${t.segments} | ${cell(t.peakRssMb)} | ${cell(t.slopeMbPerHour)} | ${Math.round(t.slopeSeconds)} | ${t.fdGrowth} | ${t.handleGrowth} | ${cell(t.peakLagP99Ms)} |`);
  lines.push("", "## Intervals", "", "| # | At s | Req/s | Errors | p50 | p95 | p99 ms | Leader | RSS MB per replica | Loop p99 ms | fds | Store err | Sink q / drop / hub held | Hit log | Canaries ok |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |");
  for (const i of report.intervals) {
    const up = i.replicas.filter((r) => r.up);
    lines.push(
      `| ${i.index} | ${cell(i.atS, 0)} | ${cell(i.ratePerS)} | ${i.errors}${i.chaosErrors > 0 ? ` (+${i.chaosErrors} chaos)` : ""} | ${cell(i.all.p50, 2)} | ${cell(i.all.p95, 2)} | ${cell(i.all.p99, 2)} | ${i.leaders.join(", ") || "none"} | ${i.replicas.map((r) => (r.up ? cell(r.rssMb, 0) : "down")).join(" / ")} | ${up.map((r) => cell(r.lagP99Ms, 0)).join(" / ")} | ${up.map((r) => r.fds).join(" / ")} | ${up.reduce((s, r) => s + r.storeErrors, 0)} | ${up.reduce((s, r) => s + r.sinkQueued, 0)} / ${i.replicas.reduce((s, r) => s + r.sinkDropped, 0)} / ${i.replicas.reduce((s, r) => s + r.notifySuppressed, 0)} | ${i.hitLogLength} | ${i.canaries.acknowledged - i.canaries.storeMissing}/${i.canaries.acknowledged} |`,
    );
  }
  if (report.notes.length > 0) lines.push("", "## Notes", "", ...report.notes.map((note) => `- ${note}`));
  lines.push("");
  return lines.join("\n");
}
