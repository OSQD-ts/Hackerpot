import { afterEach, describe, expect, it } from "vitest";
import { buildDashboardSource, defaultConfig, parseConfigText } from "../src/config/index.js";
import { HoneypotEngine } from "../src/core.js";
import { driftLines, fleetNotice, shortHash, statusSentence } from "../src/dashboard/client/fleet-text.js";
import { matchesFilter } from "../src/dashboard/client/query.js";
import type { FleetReport as ClientFleetReport, Incident as ClientIncident } from "../src/dashboard/client/types.js";
import { detectDrift, managementApiSource, MAX_MERGED_TIMELINE, mergeExpositions, mergedSource, startDashboard, storeSource } from "../src/dashboard/index.js";
import type { DashboardServer, DashboardSource, FleetReport } from "../src/dashboard/index.js";
import { ManagementServer } from "../src/management/index.js";
import type { ActorGroup, AttackSession, IocEntry, StatsSummary } from "../src/management/rest.js";
import type { SensorSummary } from "../src/sensor.js";
import { MemoryStore } from "../src/stores/index.js";
import type { HoneypotHit } from "../src/types.js";
import { hit } from "./helpers.js";

/**
 * Several sensors read as one: ordering, aggregation, a sensor that is down or slow, the bounds,
 * and the Fleet screen's drift and skew verdicts.
 */

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
});

function summary(overrides: Partial<SensorSummary> = {}): SensorSummary {
  return {
    id: "s",
    tags: [],
    version: "0.4.1",
    node: "v22.0.0",
    startedAt: "2026-01-01T00:00:00.000Z",
    uptimeSeconds: 60,
    configHash: "a".repeat(64),
    listeners: [],
    protocols: ["http"],
    stores: ["memory"],
    counters: { hits: 0, downgrades: 0, drops: 0 },
    ...overrides,
  };
}

const stats = (overrides: Partial<StatsSummary> = {}): StatsSummary => ({ totalIncidents: 0, uniqueIps: 0, byDetector: {}, byResponse: {}, topOffenders: [], ...overrides });

/** A source answering fixed values, with hooks to fail, stall, or count concurrent reads. */
function fake(options: {
  incidents?: HoneypotHit[];
  stats?: StatsSummary;
  sessions?: AttackSession[];
  actors?: ActorGroup[];
  ioc?: IocEntry[];
  metrics?: string;
  sensor?: SensorSummary;
  fail?: boolean;
  stall?: boolean;
  gauge?: { now: number; max: number };
}): DashboardSource {
  const answer = async <T>(value: T): Promise<T> => {
    if (options.gauge) {
      options.gauge.now += 1;
      options.gauge.max = Math.max(options.gauge.max, options.gauge.now);
    }
    try {
      if (options.stall) await new Promise(() => undefined);
      await new Promise((resolve) => setTimeout(resolve, 5));
      if (options.fail) throw new Error("connection refused");
      return value;
    } finally {
      if (options.gauge) options.gauge.now -= 1;
    }
  };
  return {
    description: "fake",
    listIncidents: (query) => {
      const sensor = query.get("sensor");
      const rows = (options.incidents ?? []).filter((row) => sensor === null || row.sensor?.id === sensor);
      return answer(rows);
    },
    getIncident: (id) => answer((options.incidents ?? []).find((row) => row.id === id)),
    stats: () => answer(options.stats ?? stats()),
    sessions: () => answer(options.sessions ?? []),
    actors: () => answer(options.actors ?? []),
    ioc: () => answer(options.ioc ?? []),
    metrics: () => answer(options.metrics ?? ""),
    subscribe: () => () => undefined,
    sensor: () => answer(options.sensor),
  };
}

describe("a merged source", () => {
  it("merges incidents newest first, stamps unstamped rows with the source's name, and honours the limit", async () => {
    const source = mergedSource({
      sources: [
        { name: "a", source: fake({ incidents: [hit({ id: "a1", timestamp: "2026-01-01T00:00:01Z" }), hit({ id: "a3", timestamp: "2026-01-01T00:00:03Z" })] }) },
        { name: "b", source: fake({ incidents: [hit({ id: "b2", timestamp: "2026-01-01T00:00:02Z", sensor: { id: "web-b" } })] }) },
      ],
    });
    const rows = await source.listIncidents(new URLSearchParams("limit=10"));
    expect(rows.map((row) => row.id)).toEqual(["a3", "b2", "a1"]);
    expect(rows.map((row) => row.sensor?.id)).toEqual(["a", "web-b", "a"]);
    expect((await source.listIncidents(new URLSearchParams("limit=2"))).map((row) => row.id)).toEqual(["a3", "b2"]);
  });

  it("filters by sensor, matching a source's own name even when its rows carry no stamp", async () => {
    const source = mergedSource({
      sources: [
        { name: "a", source: fake({ incidents: [hit({ id: "a1" })] }) },
        { name: "b", source: fake({ incidents: [hit({ id: "b1", sensor: { id: "web-b" } }), hit({ id: "b2", sensor: { id: "other" } })] }) },
      ],
    });
    expect((await source.listIncidents(new URLSearchParams("sensor=a"))).map((row) => row.id)).toEqual(["a1"]);
    expect((await source.listIncidents(new URLSearchParams("sensor=web-b"))).map((row) => row.id)).toEqual(["b1"]);
  });

  it("sums counts, keeps the highest score and unions addresses", async () => {
    const source = mergedSource({
      sources: [
        {
          name: "a",
          source: fake({
            stats: stats({ totalIncidents: 3, uniqueIps: 2, byDetector: { "decoy-path": 3 }, byResponse: { block: 1 }, topOffenders: [{ ip: "1.1.1.1", score: 40, incidents: 2 }], firstSeen: "2026-01-01T00:00:05Z", lastSeen: "2026-01-01T00:00:09Z" }),
            ioc: [{ ip: "1.1.1.1", score: 40, incidents: 2, detectors: ["decoy-path"], firstSeen: "2026-01-01T00:00:05Z", lastSeen: "2026-01-01T00:00:06Z" }],
            actors: [{ fingerprint: "fp", ips: ["1.1.1.1"], score: 10, incidents: 1, detectors: ["a"], firstSeen: "2026-01-01T00:00:05Z", lastSeen: "2026-01-01T00:00:05Z" }],
          }),
        },
        {
          name: "b",
          source: fake({
            stats: stats({ totalIncidents: 2, uniqueIps: 1, byDetector: { "decoy-path": 1, "ssh-auth": 1 }, byResponse: { block: 2 }, topOffenders: [{ ip: "1.1.1.1", score: 25, incidents: 2 }], firstSeen: "2026-01-01T00:00:01Z", lastSeen: "2026-01-01T00:00:07Z" }),
            ioc: [{ ip: "1.1.1.1", score: 25, incidents: 2, detectors: ["ssh-auth"], firstSeen: "2026-01-01T00:00:01Z", lastSeen: "2026-01-01T00:00:08Z" }],
            actors: [{ fingerprint: "fp", ips: ["2.2.2.2"], score: 30, incidents: 4, detectors: ["b"], firstSeen: "2026-01-01T00:00:01Z", lastSeen: "2026-01-01T00:00:09Z" }],
          }),
        },
      ],
    });
    expect(await source.stats()).toEqual({
      totalIncidents: 5,
      uniqueIps: 3,
      byDetector: { "decoy-path": 4, "ssh-auth": 1 },
      byResponse: { block: 3 },
      topOffenders: [{ ip: "1.1.1.1", score: 40, incidents: 4 }],
      firstSeen: "2026-01-01T00:00:01Z",
      lastSeen: "2026-01-01T00:00:09Z",
    });
    expect(await source.ioc(0)).toEqual([{ ip: "1.1.1.1", score: 40, incidents: 4, detectors: ["decoy-path", "ssh-auth"], firstSeen: "2026-01-01T00:00:01Z", lastSeen: "2026-01-01T00:00:08Z" }]);
    expect(await source.actors()).toEqual([{ fingerprint: "fp", ips: ["1.1.1.1", "2.2.2.2"], score: 30, incidents: 5, detectors: ["a", "b"], firstSeen: "2026-01-01T00:00:01Z", lastSeen: "2026-01-01T00:00:09Z" }]);
  });

  it("merges one address's sessions into one timeline, in time order and bounded", async () => {
    const step = (second: number) => ({ timestamp: new Date(Date.UTC(2026, 0, 1, 0, 0, second)).toISOString(), method: "GET", path: "/", detectors: ["x"], score: 1, totalScore: 1, respondedWith: "pass" });
    const session = (steps: number[]): AttackSession => ({ ip: "1.1.1.1", score: steps.length, incidents: steps.length, detectors: ["x"], responses: ["pass"], firstSeen: step(steps[0]!).timestamp, lastSeen: step(steps.at(-1)!).timestamp, timeline: steps.map(step) });
    const source = mergedSource({ sources: [{ name: "a", source: fake({ sessions: [session([1, 3])] }) }, { name: "b", source: fake({ sessions: [session([2])] }) }] });
    const [merged] = await source.sessions();
    expect(merged?.incidents).toBe(3);
    expect(merged?.timeline.map((entry) => entry.timestamp.slice(17, 19))).toEqual(["01", "02", "03"]);

    const long = Array.from({ length: MAX_MERGED_TIMELINE + 50 }, (_, i) => i % 60);
    const big = mergedSource({ sources: [{ name: "a", source: fake({ sessions: [session(long)] }) }, { name: "b", source: fake({ sessions: [session([1])] }) }] });
    expect((await big.sessions())[0]?.timeline).toHaveLength(MAX_MERGED_TIMELINE);
  });

  it("keeps answering when one source is down, and fails only when none answers", async () => {
    const errors: string[] = [];
    const source = mergedSource({
      sources: [
        { name: "up", source: fake({ incidents: [hit({ id: "u1" })] }) },
        { name: "down", source: fake({ fail: true }) },
      ],
      onError: (error) => errors.push(String(error)),
    });
    expect((await source.listIncidents(new URLSearchParams())).map((row) => row.id)).toEqual(["u1"]);
    expect(errors.some((error) => error.includes('source "down"') && error.includes("connection refused"))).toBe(true);

    const dead = mergedSource({ sources: [{ name: "x", source: fake({ fail: true }) }, { name: "y", source: fake({ fail: true }) }] });
    await expect(dead.stats()).rejects.toThrow(/no source answered the stats \(x: connection refused; y: connection refused\)/);
  });

  it("gives up on a source that misses its deadline rather than holding the page", async () => {
    const source = mergedSource({ sources: [{ name: "fast", source: fake({ incidents: [hit({ id: "f" })] }) }, { name: "slow", source: fake({ stall: true }) }], timeoutMs: 50 });
    const started = Date.now();
    expect((await source.listIncidents(new URLSearchParams())).map((row) => row.id)).toEqual(["f"]);
    expect(Date.now() - started).toBeLessThan(1000);
    const fleet = await source.fleet();
    expect(fleet.members.find((member) => member.name === "slow")).toMatchObject({ status: "down", lastError: expect.stringContaining("did not finish within 50ms") });
  });

  it("asks at most max_concurrency sources at once", async () => {
    const gauge = { now: 0, max: 0 };
    const source = mergedSource({ sources: Array.from({ length: 8 }, (_, i) => ({ name: `s${i}`, source: fake({ gauge }) })), maxConcurrency: 3 });
    await source.stats();
    expect(gauge.max).toBe(3);
  });

  it("labels each sensor's samples rather than concatenating expositions", async () => {
    const text = (n: number) => `# HELP hackerpot_incidents_total Incidents.\n# TYPE hackerpot_incidents_total counter\nhackerpot_incidents_total ${n}\n# TYPE hackerpot_x histogram\nhackerpot_x_bucket{le="1"} ${n}\nhackerpot_x_count ${n}\n`;
    const merged = mergeExpositions([{ name: "a", text: text(1) }, { name: "b", text: text(2) }]);
    expect(merged.match(/# TYPE hackerpot_incidents_total/g)).toHaveLength(1);
    expect(merged).toContain('hackerpot_incidents_total{sensor="a"} 1');
    expect(merged).toContain('hackerpot_incidents_total{sensor="b"} 2');
    expect(merged).toContain('hackerpot_x_bucket{sensor="b",le="1"} 2');
    expect(merged.indexOf("# TYPE hackerpot_x histogram")).toBeLessThan(merged.indexOf("hackerpot_x_count{sensor=\"a\"}"));
  });

  it("refuses two sources with one name, and none at all", () => {
    expect(() => mergedSource({ sources: [] })).toThrow(/at least one/);
    expect(() => mergedSource({ sources: [{ name: "a", source: fake({}) }, { name: "a", source: fake({}) }] })).toThrow(/two sources are named "a"/);
  });
});

describe("the fleet report", () => {
  it("marks a sensor up, degraded after a missed read, and down once nothing has answered for five minutes", async () => {
    let now = Date.parse("2026-01-01T00:00:00Z");
    let failing = false;
    const flaky: DashboardSource = { ...fake({ sensor: summary({ id: "f" }) }), stats: async () => (failing ? Promise.reject(new Error("timeout")) : stats()) };
    const source = mergedSource({ sources: [{ name: "f", source: flaky, endpoint: "10.0.0.1:9500" }, { name: "ok", source: fake({ sensor: summary({ id: "ok" }) }) }], now: () => now });
    expect((await source.fleet()).members.map((member) => member.status)).toEqual(["up", "up"]);
    failing = true;
    flaky.sensor = async () => Promise.reject(new Error("timeout"));
    await source.stats();
    now += 60_000;
    let member = (await source.fleet()).members[0]!;
    expect(member).toMatchObject({ name: "f", endpoint: "10.0.0.1:9500", status: "degraded", lastError: "timeout" });
    now += 5 * 60_000;
    member = (await source.fleet()).members[0]!;
    expect(member.status).toBe("down");
  });

  it("flags config drift within a site or tag, against what most of the group runs", () => {
    const one = "1".repeat(64);
    const two = "2".repeat(64);
    const result = detectDrift([
      { name: "eu-1", sensor: summary({ site: "eu", tags: ["edge"], configHash: one }) },
      { name: "eu-2", sensor: summary({ site: "eu", tags: ["edge"], configHash: one }) },
      { name: "eu-3", sensor: summary({ site: "eu", configHash: two }) },
      // A different site is expected to differ: not drift.
      { name: "us-1", sensor: summary({ site: "us", configHash: two }) },
      { name: "down" },
    ]);
    expect(result.drift).toEqual([{ group: "site eu", hashes: [{ hash: one, sensors: ["eu-1", "eu-2"] }, { hash: two, sensors: ["eu-3"] }] }]);
    expect([...result.flagged.entries()]).toEqual([["eu-3", ["site eu"]]]);
  });

  it("flags every member on a tie, because there is no majority to call right", () => {
    const result = detectDrift([
      { name: "a", sensor: summary({ tags: ["edge"], configHash: "1".repeat(64) }) },
      { name: "b", sensor: summary({ tags: ["edge"], configHash: "2".repeat(64) }) },
    ]);
    expect([...result.flagged.keys()].sort()).toEqual(["a", "b"]);
  });

  it("flags version skew against the newest version, comparing numerically", () => {
    const result = detectDrift([
      { name: "new", sensor: summary({ version: "0.10.0" }) },
      { name: "old", sensor: summary({ version: "0.9.3" }) },
    ]);
    expect(result.versions.map((entry) => entry.version)).toEqual(["0.10.0", "0.9.3"]);
    expect([...result.behind]).toEqual(["old"]);
  });
});

describe("the fleet on a running dashboard", () => {
  async function started(source: Parameters<typeof startDashboard>[0], options: Parameters<typeof startDashboard>[1] = {}): Promise<DashboardServer> {
    const server = await startDashboard(source, { port: 0, ...options });
    cleanups.push(() => server.close());
    return server;
  }

  it("serves /api/fleet under one named key, and turns the section on in the bootstrap", async () => {
    const source = mergedSource({ sources: [{ name: "a", source: fake({ sensor: summary({ id: "a", site: "eu", configHash: "1".repeat(64) }) }) }, { name: "b", source: fake({ sensor: summary({ id: "b", site: "eu", configHash: "2".repeat(64) }) }) }] });
    const server = await started(source);
    const boot = (await (await fetch(`${server.url}api/bootstrap`)).json()) as { sections: { fleet: boolean }; source: string };
    expect(boot.sections.fleet).toBe(true);
    expect(boot.source).toBe("2 sources: a, b");
    const body = (await (await fetch(`${server.url}api/fleet`)).json()) as { fleet: FleetReport };
    expect(body.fleet.members.map((member) => member.name)).toEqual(["a", "b"]);
    expect(body.fleet.drift).toHaveLength(1);
    // The browser's mirror of the shape has to accept what the server sends.
    const mirrored: ClientFleetReport = body.fleet;
    expect(mirrored.members).toHaveLength(2);
  });

  it("answers 404 with the reason when the dashboard reads one engine, and withholds the section", async () => {
    const server = await started(new HoneypotEngine({ enricher: null }));
    const boot = (await (await fetch(`${server.url}api/bootstrap`)).json()) as { sections: { fleet: boolean } };
    expect(boot.sections.fleet).toBe(false);
    const response = await fetch(`${server.url}api/fleet`);
    expect(response.status).toBe(404);
    expect(((await response.json()) as { error: string }).error).toMatch(/no fleet of sensors/);
  });

  it("withholds the section when hidden, even for a source that has a fleet", async () => {
    const server = await started(mergedSource({ sources: [{ name: "a", source: fake({}) }] }), { sections: { fleet: false } });
    expect((await fetch(`${server.url}api/fleet`)).status).toBe(404);
  });

  it("reads /sensor from a real management API, as a fleet of one", async () => {
    const management = new ManagementServer({ store: new MemoryStore(), host: "127.0.0.1", port: 0, apiKeys: ["management-key-0123456789"] });
    await management.listen();
    cleanups.push(() => management.close());
    const port = (management.address() as { port: number }).port;
    const server = await started(managementApiSource({ url: `http://127.0.0.1:${port}`, apiKey: "management-key-0123456789" }));
    const body = (await (await fetch(`${server.url}api/fleet`)).json()) as { fleet: FleetReport };
    expect(body.fleet.members).toHaveLength(1);
    expect(body.fleet.members[0]).toMatchObject({ status: "up", sensor: { protocols: ["http"] } });
  });

  it("keeps the incident list answering through a merged source with one sensor down", async () => {
    const store = new MemoryStore();
    store.record(hit({ id: "x", sensor: { id: "web-1" } }));
    const source = mergedSource({ sources: [{ name: "web-1", source: storeSource({ store, subscribe: () => () => undefined }) }, { name: "gone", source: fake({ fail: true }) }] });
    const server = await started(source);
    const { incidents } = (await (await fetch(`${server.url}api/incidents`)).json()) as { incidents: HoneypotHit[] };
    expect(incidents.map((row) => row.id)).toEqual(["x"]);
  });
});

describe("building the dashboard's source from the config", () => {
  it("merges [[dashboard.sources]], and needs a key for each", () => {
    const toml = '[[dashboard.sources]]\nname = "a"\nmanagement_url = "http://10.0.0.1:9500"\napi_key = "key-a"\n\n[[dashboard.sources]]\nname = "b"\nmanagement_url = "http://10.0.0.2:9500"\n';
    expect(() => buildDashboardSource(parseConfigText(toml, "t.toml"), { env: {} })).toThrow(/DASHBOARD_SOURCE_B_API_KEY/);
    const source = buildDashboardSource(parseConfigText(toml, "t.toml"), { env: { DASHBOARD_SOURCE_B_API_KEY: "key-b" } });
    expect(source.description).toBe("2 sources: a, b");
    expect(source.fleet).toBeTypeOf("function");
  });

  it("takes --source entries over the file, with keys from the environment", () => {
    const source = buildDashboardSource(defaultConfig(), { sources: [{ name: "x", managementUrl: "http://10.0.0.9:9500" }], env: { DASHBOARD_SOURCE_X_API_KEY: "k" } });
    expect(source.description).toBe("1 sources: x");
    expect(() => buildDashboardSource(defaultConfig(), { sources: [{ name: "x", managementUrl: "ftp://h" }], env: { DASHBOARD_SOURCE_X_API_KEY: "k" } })).toThrow(/http\(s\)/);
    expect(() => buildDashboardSource(defaultConfig(), { managementUrl: "http://h:9500", sources: [{ name: "x", managementUrl: "http://h" }], env: { DASHBOARD_SOURCE_X_API_KEY: "k" } })).toThrow(/one or the other/);
  });
});

describe("the Fleet screen's words", () => {
  const report: ClientFleetReport = {
    generatedAt: "2026-01-01T00:10:00.000Z",
    members: [
      { name: "a", status: "up", drift: [], versionSkew: false, lastSuccessAt: "2026-01-01T00:10:00.000Z" },
      { name: "b", status: "degraded", drift: ["site eu"], versionSkew: true, lastSuccessAt: "2026-01-01T00:08:00.000Z", lastError: "timeout" },
      { name: "c", status: "down", drift: [], versionSkew: false },
    ],
    drift: [{ group: "site eu", hashes: [{ hash: "1".repeat(64), sensors: ["a"] }, { hash: "2".repeat(64), sensors: ["b"] }] }],
    versions: [
      { version: "0.5.0", sensors: ["a"] },
      { version: "0.4.1", sensors: ["b"] },
    ],
  };

  it("names the sensors a screen is missing, and says nothing when all answer", () => {
    expect(fleetNotice(report)).toBe("2 of 3 sensors are not answering: b (degraded), c (down). Their incidents are missing from every screen until they answer again.");
    expect(fleetNotice({ ...report, members: [report.members[0]!] })).toBeUndefined();
    expect(fleetNotice(undefined)).toBeUndefined();
  });

  it("says drift and skew in words, not only as a colour", () => {
    expect(driftLines(report)).toEqual([`Config drift in site eu: ${"1".repeat(12)} on a; ${"2".repeat(12)} on b.`, "Version skew: 0.5.0 on a; 0.4.1 on b."]);
    expect(shortHash("abcdef0123456789")).toBe("abcdef012345");
  });

  it("explains each status in a sentence", () => {
    const now = Date.parse("2026-01-01T00:10:00.000Z");
    expect(statusSentence(report.members[0]!, now)).toBe("Answered the last read.");
    expect(statusSentence(report.members[1]!, now)).toBe("Missed the last read. Last answered 2.0m ago. The last failure: timeout");
    expect(statusSentence(report.members[2]!, now)).toBe("Not answering. It has not answered since this dashboard started.");
  });

  it("filters incidents by sensor and site in the search box", () => {
    const row = { ...hit({ sensor: { id: "web-1", site: "eu" } }) } as ClientIncident;
    const filter = { limit: 100, detector: "", ip: "", query: "sensor:web-1 site:eu" };
    expect(matchesFilter(row, filter)).toBe(true);
    expect(matchesFilter(row, { ...filter, query: "sensor:web-2" })).toBe(false);
  });
});
