import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import http from "node:http";
import { type AddressInfo, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { IncidentBroker } from "../src/management/broker.js";
import { MetricsListener } from "../src/management/metrics-listener.js";
import { type EngineCounters, renderKeyExpiry, renderReadinessMetrics } from "../src/management/metrics.js";
import { Readiness } from "../src/management/readiness.js";
import { ManagementServer } from "../src/management/server.js";
import { FileOperatorLog } from "../src/oplog.js";
import { isRetentionSweepFailure, startSweeper } from "../src/stores/retention.js";
import { MemoryStore } from "../src/stores/index.js";
import { CaseService } from "../src/triage/case-service.js";
import { MemoryTriageStore } from "../src/triage/memory.js";
import { CaseTicketSync } from "../src/triage/ticket-sync.js";
import { VERSION } from "../src/version.js";
import { ServiceLevelCounters } from "../src/management/service-levels.js";
import { BURN_RATES, SLO_WINDOWS, SLOS, helmRules, plainRules, sloGroups } from "../scripts/monitoring.mjs";

/**
 * The monitoring pack: the series the alert rules and dashboards read exist from the first scrape,
 * every rule and panel names only series that exist, the generated files are current, and (when
 * the binaries are available, via PROMTOOL and HELM) the rules pass promtool and the chart renders.
 */

const servers: Array<{ close: () => Promise<void> | void }> = [];
afterEach(async () => {
  for (const server of servers.splice(0)) await server.close();
});

const OPERATIONAL: EngineCounters = {
  sinks: { splunk: { sent: 3, dropped: 0, failed: 0, queued: 1 } },
  operational: {
    build: { version: VERSION, configHash: "abc123", sensor: "sensor-1", site: "eu" },
    storeErrors: 0,
    retentionSweepFailures: 0,
    oplogWriteErrors: 0,
    oplogAnchors: { ok: 0, failed: 0 },
    cluster: { leader: true, acquired: 1, lost: 0, skipped: 0, redisErrors: 0, pagingFallbacks: 0 },
    kits: { active: 1, loadFailures: 0, changes: 0 },
    webhookDropped: { webhooks: 0 },
    storeWrites: { postgres: { sent: 0, dropped: 0, failed: 0, queued: 0, rejected: 0 }, clickhouse: { sent: 0, dropped: 0, failed: 0, queued: 0 } },
    changeControl: { pending: 0, oldestPendingSeconds: 0, overdue: 0, held: 0 },
    access: { active: 0, requested: 0 },
    notifySuppressed: { dedupe: 0, ceiling: 0 },
    backupDrill: { ok: 1, failed: 0, intervalSeconds: 604_800, rtoTargetSeconds: 900, rpoTargetSeconds: 86_400, lastRunSeconds: 1, lastSuccessSeconds: 1, lastSuccess: 1, restoreSeconds: 1, readySeconds: 1, recoverySeconds: 2, backupAgeSeconds: 60 },
    serviceLevels: new ServiceLevelCounters().snapshot(),
  },
  storeWriteDuration: { count: 0, total: 0, max: 0, buckets: new Array(11).fill(0) },
};

async function managementMetrics(engine?: EngineCounters): Promise<string> {
  const server = new ManagementServer({
    store: new MemoryStore(),
    host: "127.0.0.1",
    port: 0,
    keys: [
      { name: "ci", key: "ci-secret-key-0001", scopes: ["stats:read"], expires: new Date(Date.now() + 3 * 86_400_000).toISOString() },
      { name: "forever", key: "forever-secret-01", scopes: ["admin"] },
    ],
    ...(engine !== undefined ? { engineCounters: () => engine } : {}),
  });
  return server.metricsText();
}

/** Every sample name in an exposition. */
function seriesNames(text: string): Set<string> {
  const names = new Set<string>();
  for (const line of text.split("\n")) {
    const match = /^([a-zA-Z_:][a-zA-Z0-9_:]*)[{ ]/.exec(line);
    if (match !== null && !line.startsWith("#")) names.add(match[1]!);
  }
  return names;
}

describe("the series alerts watch, from the first scrape", () => {
  it("are present on the management API at zero before anything has happened", async () => {
    const text = await managementMetrics(OPERATIONAL);
    expect(text).toContain(`hackerpot_build_info{version="${VERSION}",config_hash="abc123",sensor="sensor-1",site="eu"} 1`);
    for (const line of [
      "hackerpot_store_errors_total 0",
      "hackerpot_retention_sweep_failures_total 0",
      "hackerpot_oplog_write_errors_total 0",
      'hackerpot_oplog_anchors_total{outcome="failed"} 0',
      'hackerpot_webhook_dropped_total{source="webhooks"} 0',
      'hackerpot_webhook_dropped_total{source="management"} 0',
      'hackerpot_notify_suppressed_total{reason="dedupe"} 0',
      'hackerpot_notify_suppressed_total{reason="ceiling"} 0',
      'hackerpot_management_refused_total{reason="throttled"} 0',
      "hackerpot_stream_dropped_total 0",
      "hackerpot_downgrades_total 0",
      'hackerpot_readiness_check{check="shutdown"} 1',
      'hackerpot_sink_dropped_total{sink="splunk",reason="queue_full"} 0',
    ]) {
      expect(text).toContain(line);
    }
    expect(text).toMatch(/^hackerpot_ready [01]$/m);
    expect(text).toMatch(/^# TYPE hackerpot_store_errors_total counter$/m);
    expect(text).toMatch(/^# TYPE hackerpot_build_info gauge$/m);
  });

  it("gives build_info from the sensor summary when no service supplies it", async () => {
    const text = await managementMetrics();
    expect(text).toMatch(new RegExp(`^hackerpot_build_info\\{version="${VERSION.replace(/\./g, "\\.")}",config_hash="",sensor="[^"]+",site=""\\} 1$`, "m"));
    expect(text).toContain('hackerpot_webhook_dropped_total{source="management"} 0');
  });

  it("reports seconds to expiry per key by name, never the secret, and nothing for a key that never expires", async () => {
    const text = await managementMetrics();
    const match = /^hackerpot_management_key_expiry_seconds\{key="ci"\} (-?\d+)$/m.exec(text);
    expect(match).not.toBeNull();
    expect(Number(match![1])).toBeGreaterThan(3 * 86_400 - 60);
    expect(Number(match![1])).toBeLessThanOrEqual(3 * 86_400);
    expect(text).not.toContain('key="forever"');
    expect(text).not.toContain("ci-secret-key-0001");
    expect(renderKeyExpiry([{ name: "old", expiresAt: 1_000 }], 61_000)).toContain('hackerpot_management_key_expiry_seconds{key="old"} -60');
  });

  it("renders readiness as gauges, and escapes check names", () => {
    const text = renderReadinessMetrics({ status: "unready", checks: [{ name: "store", ok: false }, { name: 'odd"name', ok: true }] });
    expect(text).toContain("hackerpot_ready 0");
    expect(text).toContain('hackerpot_readiness_check{check="store"} 0');
    expect(text).toContain('hackerpot_readiness_check{check="odd\\"name"} 1');
  });

  it("are served by the metrics listener too, readiness included", async () => {
    const readiness = new Readiness().add({ name: "store", check: () => false });
    const listener = new MetricsListener({ port: 0, broker: new IncidentBroker(), readiness, engineCounters: () => OPERATIONAL });
    const text = await listener.text();
    expect(text).toContain("hackerpot_ready 0");
    expect(text).toContain('hackerpot_readiness_check{check="store"} 0');
    expect(text).toContain("hackerpot_store_errors_total 0");
    expect(text).toContain('hackerpot_build_info{version="');
  });
});

describe("the counters behind them", () => {
  it("counts an operator-log entry that could not be written, and not a forwarder that threw", () => {
    const dir = mkdtempSync(join(tmpdir(), "hackerpot-oplog-errors-"));
    const errors: Error[] = [];
    const log = new FileOperatorLog({
      path: join(dir, "oplog.jsonl"),
      onError: (error) => errors.push(error),
      onEntry: () => {
        throw new Error("forwarder down");
      },
    });
    log.record({ actor: "t", action: "a.b", target: "x" });
    expect(log.writeErrors).toBe(0);
    expect(errors).toHaveLength(1);
    // A directory where the file should be: every append fails.
    const broken = new FileOperatorLog({ path: dir, onError: (error) => errors.push(error) });
    broken.record({ actor: "t", action: "a.b", target: "x" });
    expect(broken.writeErrors).toBe(1);
  });

  it("marks a failed retention sweep so it can be counted apart from other store errors", async () => {
    const seen: Error[] = [];
    const stop = startSweeper(1000, () => Promise.reject(new Error("redis gone")), (error) => seen.push(error));
    try {
      for (let i = 0; i < 40 && seen.length === 0; i += 1) await new Promise((resolve) => setTimeout(resolve, 50));
    } finally {
      stop();
    }
    expect(seen.length).toBeGreaterThan(0);
    expect(isRetentionSweepFailure(seen[0])).toBe(true);
    expect(isRetentionSweepFailure(new Error("redis gone"))).toBe(false);
  });
});

/** Names a PromQL expression reads: identifiers that look like series, minus functions and keywords. */
function seriesIn(expr: string): string[] {
  const withoutStrings = expr.replace(/"(?:[^"\\]|\\.)*"/g, '""').replace(/\{[^}]*\}/g, "{}").replace(/\[[^\]]*\]/g, "[]");
  const found = new Set<string>();
  for (const match of withoutStrings.matchAll(/\b(hackerpot_[a-z0-9_]+|up)\b/g)) found.add(match[1]!);
  return [...found];
}

function recordExprs(): Array<{ record: string; expr: string }> {
  const text = readFileSync("deploy/monitoring/prometheus/hackerpot.rules.yml", "utf8");
  return [...text.matchAll(/\n\s+- record: (\S+)\n\s+expr: (".*")/g)].map((m) => ({ record: m[1]!, expr: JSON.parse(m[2]!) as string }));
}

function ruleExprs(): Array<{ alert: string; expr: string; runbook: string }> {
  const text = readFileSync("deploy/monitoring/prometheus/hackerpot.rules.yml", "utf8");
  const out: Array<{ alert: string; expr: string; runbook: string }> = [];
  for (const block of text.split(/\n\s+- alert: /).slice(1)) {
    const alert = block.split("\n")[0]!.trim();
    const expr = JSON.parse(/\n\s+expr: (".*")/.exec(block)![1]!) as string;
    const runbook = JSON.parse(/\n\s+runbook_url: (".*")/.exec(block)![1]!) as string;
    out.push({ alert, expr, runbook });
  }
  return out;
}

function dashboardExprs(): Array<{ file: string; title: string; expr: string }> {
  const out: Array<{ file: string; title: string; expr: string }> = [];
  for (const file of readdirSync("deploy/monitoring/grafana").filter((name) => name.endsWith(".json"))) {
    const dashboard = JSON.parse(readFileSync(join("deploy/monitoring/grafana", file), "utf8")) as { panels: Array<{ title: string; targets?: Array<{ expr: string }> }> };
    for (const panel of dashboard.panels) for (const target of panel.targets ?? []) out.push({ file, title: panel.title, expr: target.expr });
  }
  return out;
}

describe("the monitoring pack", () => {
  it("is current with its generator", () => {
    execFileSync(process.execPath, ["scripts/monitoring.mjs", "--check"], { encoding: "utf8" });
  });

  it("names only series HackerPot exposes", async () => {
    const exposed = seriesNames(await managementMetrics(OPERATIONAL));
    // Histograms are exposed as their parts.
    for (const name of [...exposed]) {
      const base = name.replace(/_(bucket|sum|count)$/, "");
      if (base !== name) exposed.add(base);
    }
    // Present only once an incident or a sink exists (or a case breach is escalated, or [playbooks] is on), so absent from an idle scrape.
    for (const later of ["hackerpot_incidents_by_detector", "hackerpot_incidents_by_response", "hackerpot_score_bucket", "hackerpot_evaluation_duration_ms_bucket", "hackerpot_bypassed_total", "hackerpot_refused_blocked_total", "hackerpot_active_blocks", "hackerpot_detector_failures_total", "hackerpot_case_escalations_total", "hackerpot_playbook_runs_total"]) exposed.add(later);
    // Present only when the archive tier is configured ([archive] enabled = true).
    for (const archive of ["hackerpot_archive_lag_seconds", "hackerpot_archive_lost_total"]) exposed.add(archive);
    exposed.add("up");
    // Exposed only with [cases.sync] on; the sync's own exposition is checked in case-ticket-sync.test.ts.
    for (const line of new CaseTicketSync({ cases: new CaseService({ store: new MemoryTriageStore() }), connectors: [] }).metricsText().split("\n")) {
      const help = /^# TYPE ([a-z_]+) /.exec(line);
      if (help !== null) exposed.add(help[1]!);
    }
    const unknown: string[] = [];
    for (const rule of ruleExprs()) for (const name of seriesIn(rule.expr)) if (!exposed.has(name)) unknown.push(`${rule.alert}: ${name}`);
    for (const rule of recordExprs()) for (const name of seriesIn(rule.expr)) if (!exposed.has(name)) unknown.push(`${rule.record}: ${name}`);
    for (const target of dashboardExprs()) for (const name of seriesIn(target.expr)) if (!exposed.has(name)) unknown.push(`${target.file} "${target.title}": ${name}`);
    expect(unknown).toEqual([]);
  });

  it("links every rule to a runbook section that exists", () => {
    const headings = (file: string) => new Set([...readFileSync(file, "utf8").matchAll(/^#{2,3} (.+)$/gm)].map((match) => match[1]!.trim().toLowerCase().replace(/[^a-z0-9 -]/g, "").replace(/ /g, "-")));
    const docs = { "alerts.md": headings("docs/operations/alerts.md"), "slo.md": headings("docs/operations/slo.md") };
    const rules = ruleExprs();
    expect(rules.length).toBeGreaterThanOrEqual(15);
    for (const rule of rules) {
      const match = /docs\/operations\/(alerts|slo)\.md#(.+)$/.exec(rule.runbook);
      expect(match, `${rule.alert} links ${rule.runbook}`).not.toBeNull();
      expect(docs[`${match![1]}.md` as keyof typeof docs], `no runbook section for ${rule.alert}`).toContain(match![2]);
    }
  });

  it("generates a recording rule per SLO and window, and a fast and a slow burn-rate alert per SLO", () => {
    const groups = sloGroups();
    const records = groups.find((g: { group: string }) => g.group === "hackerpot.slo.records")!.rules as Array<{ record: string; expr: string; labels: Record<string, string> }>;
    const alerts = groups.find((g: { group: string }) => g.group === "hackerpot.slo.alerts")!.rules as Array<{ alert: string; expr: string; for: string; severity: string; runbook: string }>;
    expect(SLOS.length).toBeGreaterThanOrEqual(6);
    for (const slo of SLOS) {
      expect(slo.objective).toBeGreaterThan(0.9);
      expect(slo.objective).toBeLessThan(1);
      expect(slo.name).toMatch(/^[a-z]+(-[a-z]+)*$/);
      const mine = records.filter((r) => r.labels["slo"] === slo.name);
      expect(mine.map((r) => r.record)).toEqual(SLO_WINDOWS.map((w: string) => `hackerpot:slo_error_ratio:rate${w}`));
      for (const [i, r] of mine.entries()) expect(r.expr).toContain(`[${SLO_WINDOWS[i]}]`);
      for (const burn of BURN_RATES) {
        const alert = alerts.find((a) => a.alert === `HackerpotSlo${slo.name.replace(/(^|-)([a-z])/g, (_: string, __: string, c: string) => c.toUpperCase())}${burn.kind}Burn`)!;
        expect(alert, `${slo.name} ${burn.kind}`).toBeDefined();
        const limit = burn.factor * (1 - slo.objective);
        const [long, short] = [...alert.expr.matchAll(/rate(\w+)\{slo="([^"]+)"\} > ([0-9.e-]+)/g)];
        expect([long![1], short![1]]).toEqual([burn.long, burn.short]);
        expect([long![2], short![2]]).toEqual([slo.name, slo.name]);
        expect(Number(long![3])).toBeCloseTo(limit, 9);
        expect(Number(short![3])).toBeCloseTo(limit, 9);
        expect(alert.expr).toContain(" and ");
        expect(alert.runbook).toMatch(new RegExp(`slo\\.md#${slo.name}$`));
      }
    }
    // The objectives table in slo.md states the same targets the generator alerts on.
    const doc = readFileSync("docs/operations/slo.md", "utf8");
    for (const slo of SLOS) {
      const row = doc.split("\n").find((line) => line.startsWith(`| [\`${slo.name}\`]`));
      expect(row, slo.name).toBeDefined();
      expect(row!.split("|")[2]!.trim().startsWith(`${Number((slo.objective * 100).toFixed(3))}%`), `${slo.name}: ${row}`).toBe(true);
    }
    // The workbook's two pairs: 2% of the budget in an hour pages, 5% in six hours tickets.
    expect(BURN_RATES.map((b: { factor: number; long: string; short: string; severity: string }) => [b.factor, b.long, b.short, b.severity])).toEqual([
      [14.4, "1h", "5m", "critical"],
      [6, "6h", "30m", "warning"],
    ]);
    // Every alert reads only recording rules that exist.
    const recorded = new Set(records.map((r) => r.record));
    for (const alert of alerts) for (const name of alert.expr.match(/hackerpot:[a-z_:0-9]+/g) ?? []) expect(recorded).toContain(name);
    // Rendered into both files, with the job selector applied and Prometheus templating escaped for Helm.
    expect(plainRules()).toContain("- record: hackerpot:slo_error_ratio:rate30d");
    expect(plainRules()).not.toContain("{{JOB}}");
    expect(helmRules()).toContain('job=~\\"{{ $job }}\\"');
    expect(helmRules()).toContain("{{`{{ $labels.job }}`}}");
  });

  it("uses a datasource variable everywhere, with no hard-coded UID", () => {
    for (const file of readdirSync("deploy/monitoring/grafana").filter((name) => name.endsWith(".json"))) {
      const text = readFileSync(join("deploy/monitoring/grafana", file), "utf8");
      const dashboard = JSON.parse(text) as { uid: string; templating: { list: Array<{ name: string; type: string }> }; panels: Array<{ id: number; gridPos: { x: number; w: number } }> };
      expect(dashboard.templating.list.find((v) => v.name === "datasource")?.type).toBe("datasource");
      const uids = [...text.matchAll(/"uid": "([^"]*)"/g)].map((match) => match[1]);
      expect(uids.filter((uid) => uid !== "${datasource}" && uid !== dashboard.uid)).toEqual([]);
      const ids = dashboard.panels.map((panel) => panel.id);
      expect(new Set(ids).size).toBe(ids.length);
      for (const panel of dashboard.panels) expect(panel.gridPos.x + panel.gridPos.w).toBeLessThanOrEqual(24);
      // The chart packages the same files.
      expect(readFileSync(join("deploy/helm/hackerpot/dashboards", file), "utf8")).toBe(text);
    }
  });

  const promtool = process.env["PROMTOOL"];
  it.skipIf(promtool === undefined || !existsSync(promtool))("passes promtool check and its unit tests", () => {
    execFileSync(promtool!, ["check", "rules", "deploy/monitoring/prometheus/hackerpot.rules.yml"], { encoding: "utf8" });
    execFileSync(promtool!, ["test", "rules", "deploy/monitoring/prometheus/hackerpot.rules.test.yml"], { encoding: "utf8" });
  });

  const helm = process.env["HELM"];
  it.skipIf(helm === undefined || !existsSync(helm))("renders the PrometheusRule and dashboards ConfigMap from the chart", () => {
    const off = execFileSync(helm!, ["template", "t", "deploy/helm/hackerpot"], { encoding: "utf8" });
    expect(off).not.toContain("kind: PrometheusRule");
    const on = execFileSync(helm!, ["template", "t", "deploy/helm/hackerpot", "--set", "prometheusRule.enabled=true", "--set", "grafanaDashboards.enabled=true", "--set", "prometheusRule.jobSelector=my-job"], { encoding: "utf8" });
    expect(on).toContain("kind: PrometheusRule");
    expect(on).toContain('up{job=~\\"my-job\\"} == 0');
    // Prometheus templating survives Helm's.
    expect(on).toContain("{{ $labels.instance }}");
    expect(on).toContain("hackerpot-overview.json: |-");
    expect(on).toContain('grafana_dashboard: "1"');
  });
});

const freePort = (): Promise<number> =>
  new Promise((resolve) => {
    const server = createServer();
    server.listen(0, "127.0.0.1", () => {
      const port = (server.address() as AddressInfo).port;
      server.close(() => resolve(port));
    });
  });
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

describe("the service", () => {
  it("serves the new series on its first scrape and exports request spans over OTLP", async () => {
    const received: Array<{ url: string; body: string }> = [];
    const collector = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        received.push({ url: req.url ?? "", body: Buffer.concat(chunks).toString("utf8") });
        res.writeHead(200, { "content-type": "application/json" });
        res.end("{}");
      });
    });
    await new Promise<void>((resolve) => collector.listen(0, "127.0.0.1", () => resolve()));
    servers.push({ close: () => new Promise<void>((resolve) => collector.close(() => resolve())) });
    const dir = mkdtempSync(join(tmpdir(), "hackerpot-monitoring-service-"));
    const configPath = join(dir, "hackerpot.toml");
    const [port, metricsPort] = [await freePort(), await freePort()];
    writeFileSync(
      configPath,
      [
        `[server]\nhost = "127.0.0.1"\nport = ${port}`,
        `[logging]\nstartup = false`,
        `[sensor]\nid = "probe-7"\nsite = "lab"`,
        `[oplog]\npath = ${JSON.stringify(join(dir, "oplog.jsonl"))}`,
        `[metrics]\nenabled = true\nport = ${metricsPort}`,
        `[otel]\nendpoint = "http://127.0.0.1:${(collector.address() as AddressInfo).port}"\nlogs = false\nmetrics = false\ntraces = true\ntrace_sample_ratio = 1\nflush_ms = 50`,
      ].join("\n\n"),
    );
    const child = spawn(process.execPath, ["--import", "tsx", "src/standalone.ts", "-c", configPath], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    const exited = new Promise<number | null>((resolve) => child.on("exit", resolve));
    const scrape = async (): Promise<string> => {
      try {
        return await (await fetch(`http://127.0.0.1:${metricsPort}/metrics`)).text();
      } catch {
        return "";
      }
    };
    try {
      let text = "";
      for (let i = 0; i < 150 && text === ""; i += 1) {
        text = await scrape();
        if (text === "") await sleep(100);
      }
      expect(text, out).toMatch(/^hackerpot_build_info\{version="[^"]+",config_hash="[0-9a-f]{64}",sensor="probe-7",site="lab"\} 1$/m);
      expect(text).toContain("hackerpot_store_errors_total 0");
      expect(text).toContain("hackerpot_retention_sweep_failures_total 0");
      expect(text).toContain("hackerpot_oplog_write_errors_total 0");
      expect(text).toContain("hackerpot_ready 1");
      expect(text).toContain('hackerpot_readiness_check{check="store"} 1');
      expect(text).toContain('hackerpot_sink_sent_total{sink="otel_traces"} 0');
      await fetch(`http://127.0.0.1:${port}/.env`, { headers: { "user-agent": "curl/8.0", traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" } }).then((r) => r.text()).catch(() => "");
      for (let i = 0; i < 50 && !received.some((r) => r.url === "/v1/traces"); i += 1) await sleep(100);
      const traces = received.filter((r) => r.url === "/v1/traces").map((r) => JSON.parse(r.body) as { resourceSpans: Array<{ scopeSpans: Array<{ spans: Array<{ name: string; traceId: string; attributes: Array<{ key: string }> }> }> }> });
      const spans = traces.flatMap((t) => t.resourceSpans.flatMap((r) => r.scopeSpans.flatMap((s) => s.spans)));
      const root = spans.find((span) => span.name === "hackerpot.request");
      expect(root, out).toBeDefined();
      expect(root!.traceId).not.toBe("4bf92f3577b34da6a3ce929d0e0e4736");
      expect(root!.attributes.map((a) => a.key)).toContain("hackerpot.trace.incoming");
    } finally {
      child.kill("SIGTERM");
      await exited;
    }
  }, 90_000);

  it("gives the trace collector tokens, not addresses, with [privacy] scope including sinks", async () => {
    const received: Array<{ url: string; body: string }> = [];
    const collector = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        received.push({ url: req.url ?? "", body: Buffer.concat(chunks).toString("utf8") });
        res.writeHead(200, { "content-type": "application/json" });
        res.end("{}");
      });
    });
    await new Promise<void>((resolve) => collector.listen(0, "127.0.0.1", () => resolve()));
    servers.push({ close: () => new Promise<void>((resolve) => collector.close(() => resolve())) });
    const dir = mkdtempSync(join(tmpdir(), "hackerpot-monitoring-privacy-"));
    const configPath = join(dir, "hackerpot.toml");
    const port = await freePort();
    writeFileSync(
      configPath,
      [
        `[server]\nhost = "127.0.0.1"\nport = ${port}`,
        `[logging]\nstartup = false`,
        `[privacy]\npseudonymize = true\nkey = "a-test-key-of-enough-length"\nscope = ["stores", "sinks"]`,
        `[otel]\nendpoint = "http://127.0.0.1:${(collector.address() as AddressInfo).port}"\nlogs = false\nmetrics = false\ntraces = true\ntrace_sample_ratio = 1\nflush_ms = 50`,
      ].join("\n\n"),
    );
    const child = spawn(process.execPath, ["--import", "tsx", "src/standalone.ts", "-c", configPath], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    const exited = new Promise<number | null>((resolve) => child.on("exit", resolve));
    try {
      for (let i = 0; i < 150 && !received.some((r) => r.url === "/v1/traces"); i += 1) {
        await fetch(`http://127.0.0.1:${port}/.env`, { headers: { "user-agent": "curl/8.0" } }).then((r) => r.text()).catch(() => "");
        await sleep(100);
      }
      const traces = received.filter((r) => r.url === "/v1/traces").map((r) => r.body);
      expect(traces.length, out).toBeGreaterThan(0);
      const body = traces.join("\n");
      expect(body).toContain('"client.address"');
      expect(body).toMatch(/"stringValue":"ph:/);
      expect(body).not.toContain("127.0.0.1");
    } finally {
      child.kill("SIGTERM");
      await exited;
    }
  }, 90_000);
});
