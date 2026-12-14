#!/usr/bin/env node
/**
 * The HackerPot monitoring pack — alert rules and Grafana dashboards — written once, rendered
 * into every place it ships.
 *
 *   node scripts/monitoring.mjs          # rewrites every generated file
 *   node scripts/monitoring.mjs --check  # fails when any is stale
 *
 * The rules ship as a plain Prometheus rule file (deploy/monitoring/prometheus) and as the Helm
 * chart's optional PrometheusRule; the dashboards as JSON for import (deploy/monitoring/grafana)
 * and inside the chart, which can only package files under its own directory. Kept by hand in
 * two places they would drift, and an alert that fires in one deployment and not the other is
 * worse than no alert. So they live here, and `tests/monitoring.test.ts` runs `--check`.
 *
 * Every rule carries a `runbook_url` pointing at its section of docs/operations/alerts.md; the
 * test checks each anchor exists.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const RUNBOOK = "https://github.com/OSQD-ts/Hackerpot/blob/main/docs/operations/alerts.md";

/**
 * `{{JOB}}` is the scrape job selector: a regex in the plain file, the chart's value in the
 * template. `{{ $labels.x }}` is Prometheus's own templating and must survive Helm, so the
 * template escapes it (see `helmEscape`).
 */
export const RULES = [
  {
    group: "hackerpot.availability",
    rules: [
      {
        alert: "HackerpotSensorDown",
        expr: 'up{job=~"{{JOB}}"} == 0',
        for: "5m",
        severity: "critical",
        summary: "HackerPot sensor {{ $labels.instance }} is not answering scrapes",
        description: "Prometheus has failed to scrape {{ $labels.instance }} for 5 minutes: the process is down, wedged, or the metrics port is unreachable.",
      },
      {
        alert: "HackerpotSensorsAbsent",
        expr: 'absent(up{job=~"{{JOB}}"})',
        for: "15m",
        severity: "warning",
        summary: "No HackerPot sensor is being scraped at all",
        description: "There has been no scrape target matching the HackerPot job for 15 minutes; the scrape configuration or service discovery lost them.",
      },
      {
        alert: "HackerpotNotReady",
        expr: "hackerpot_ready == 0",
        for: "5m",
        severity: "warning",
        summary: "HackerPot sensor {{ $labels.instance }} reports not ready",
        description: "The sensor has answered /ready with 503 for 5 minutes; a load balancer is routing around it. hackerpot_readiness_check says which check fails.",
      },
      {
        alert: "HackerpotReadinessCheckFailing",
        expr: 'hackerpot_readiness_check{check!="shutdown"} == 0',
        for: "5m",
        severity: "warning",
        summary: "Readiness check {{ $labels.check }} failing on {{ $labels.instance }}",
        description: "A listener has not bound or the store is unreachable ({{ $labels.check }}) for 5 minutes.",
      },
    ],
  },
  {
    group: "hackerpot.detection",
    rules: [
      {
        alert: "HackerpotBlocksWithoutProof",
        expr: "increase(hackerpot_downgrades_total[15m]) > 20",
        for: "0m",
        severity: "warning",
        summary: "The proof guard is refusing blocks on {{ $labels.instance }}",
        description: "More than 20 blocks in 15 minutes were refused for lack of a certain detection. Scores are reaching the block line on evidence that proves nothing: the shape of detectors adding up on real visitors.",
      },
      {
        alert: "HackerpotDetectorFailing",
        expr: "sum by (instance, detector) (increase(hackerpot_detector_failures_total[10m])) > 0",
        for: "0m",
        severity: "warning",
        summary: "Detector {{ $labels.detector }} is failing on {{ $labels.instance }}",
        description: "The detector threw or timed out in the last 10 minutes; detection is degraded. Usually a resolver or a custom detector, not the traffic.",
      },
    ],
  },
  {
    group: "hackerpot.delivery",
    rules: [
      {
        alert: "HackerpotSinkDropping",
        expr: "sum by (instance, sink, reason) (increase(hackerpot_sink_dropped_total[15m])) > 0",
        for: "0m",
        severity: "warning",
        summary: "Sink {{ $labels.sink }} on {{ $labels.instance }} is dropping events ({{ $labels.reason }})",
        description: "A notification sink dropped events in the last 15 minutes: queue_full means it cannot keep up or its collector is down, failed means batches failed every retry.",
      },
      {
        alert: "HackerpotWebhookDropping",
        expr: "sum by (instance, source) (increase(hackerpot_webhook_dropped_total[15m])) > 0",
        for: "0m",
        severity: "warning",
        summary: "Webhooks on {{ $labels.instance }} are dropping deliveries",
        description: "Webhook deliveries were dropped at their in-flight cap in the last 15 minutes ({{ $labels.source }}); the receiving end is slow or down.",
      },
      {
        alert: "HackerpotLiveFeedDropping",
        expr: "increase(hackerpot_stream_dropped_total[15m]) > 0",
        for: "15m",
        severity: "info",
        summary: "Live-feed viewers on {{ $labels.instance }} are missing incidents",
        description: "Incidents have been dropped for live-feed viewers that stopped reading for over 15 minutes. Nothing is lost from the store; a viewer is behind.",
      },
    ],
  },
  {
    group: "hackerpot.management",
    rules: [
      {
        alert: "HackerpotManagementRefusalsSpiking",
        expr: 'sum by (instance) (rate(hackerpot_management_refused_total{reason=~"unauthenticated|expired|throttled"}[5m])) * 60 > 10',
        for: "10m",
        severity: "warning",
        summary: "Management API on {{ $labels.instance }} is refusing more than 10 requests a minute",
        description: "Refused management requests have run above 10 a minute for 10 minutes: a misconfigured client with a stale key, or somebody guessing keys.",
      },
      {
        alert: "HackerpotManagementKeyBruteForce",
        expr: 'increase(hackerpot_management_refused_total{reason="throttled"}[10m]) > 0',
        for: "0m",
        severity: "critical",
        summary: "Possible management key brute force on {{ $labels.instance }}",
        description: "A peer passed 20 failed authentications in a minute and is being throttled, or an identity spent its request budget. The operator log tells which (auth.refused with the peer address, or auth.throttled with the identity).",
      },
      {
        alert: "HackerpotManagementKeyExpiringSoon",
        expr: "hackerpot_management_key_expiry_seconds > 0 and hackerpot_management_key_expiry_seconds < 7 * 86400",
        for: "0m",
        severity: "warning",
        summary: "Management key {{ $labels.key }} on {{ $labels.instance }} expires within 7 days",
        description: "The key stops working in {{ $value | humanizeDuration }}. Rotate it before whatever uses it starts being refused.",
      },
      {
        alert: "HackerpotManagementKeyExpired",
        expr: "hackerpot_management_key_expiry_seconds <= 0",
        for: "0m",
        severity: "info",
        summary: "Management key {{ $labels.key }} on {{ $labels.instance }} has expired",
        description: "The key is past its date and every request with it is refused. Remove it from the configuration once nothing uses it.",
      },
    ],
  },
  {
    group: "hackerpot.storage",
    rules: [
      {
        alert: "HackerpotStoreErrors",
        expr: "increase(hackerpot_store_errors_total[10m]) > 0",
        for: "0m",
        severity: "warning",
        summary: "Store errors on {{ $labels.instance }}",
        description: "Store operations failed in the last 10 minutes: hits may not be recorded and scores read as zero. Detection keeps running; the record of it does not.",
      },
      {
        alert: "HackerpotRetentionSweepFailing",
        expr: "increase(hackerpot_retention_sweep_failures_total[1h]) > 3",
        for: "0m",
        severity: "warning",
        summary: "Retention sweeps are failing on {{ $labels.instance }}",
        description: "More than 3 retention sweeps failed in an hour. Records older than the retention age are being kept past it, which may break a retention promise.",
      },
      {
        alert: "HackerpotOperatorLogWriteErrors",
        expr: "increase(hackerpot_oplog_write_errors_total[15m]) > 0",
        for: "0m",
        severity: "critical",
        summary: "The operator log on {{ $labels.instance }} cannot be written",
        description: "Operator actions are happening without being recorded: the audit trail has a gap. Usually a full disk or a changed permission.",
      },
      {
        alert: "HackerpotOperatorLogAnchorFailing",
        expr: 'increase(hackerpot_oplog_anchors_total{outcome="failed"}[3h]) > 2',
        for: "0m",
        severity: "warning",
        summary: "The operator log on {{ $labels.instance }} is not being anchored",
        description: "Time-stamp requests to the [oplog.anchor] authority keep failing. The chain is still written; what is missing is the outside proof that would show it rewritten or cut short.",
      },
    ],
  },
  {
    group: "hackerpot.cluster",
    rules: [
      {
        alert: "HackerpotClusterNoLeader",
        expr: 'sum by (job) (hackerpot_cluster_leader{job=~"{{JOB}}"}) == 0',
        for: "5m",
        severity: "warning",
        summary: "No HackerPot replica holds the cluster lease",
        description: "Every replica with [cluster] on reports itself a follower, so the once-only jobs (retention sweeps, paging resolves and summaries, case escalation) are not running anywhere. Usually Redis is unreachable from all of them.",
      },
      {
        alert: "HackerpotClusterSplitLeadership",
        expr: 'sum by (job) (hackerpot_cluster_leader{job=~"{{JOB}}"}) > 1',
        for: "2m",
        severity: "warning",
        summary: "More than one HackerPot replica believes it leads",
        description: "Two replicas sharing a job each report holding the lease. A handover shows this for a moment; minutes of it mean the replicas are not on the same Redis or key prefix, and the once-only jobs run twice.",
      },
      {
        alert: "HackerpotClusterRedisErrors",
        expr: "increase(hackerpot_cluster_redis_errors_total[10m]) > 5 or increase(hackerpot_paging_shared_fallbacks_total[10m]) > 5",
        for: "0m",
        severity: "warning",
        summary: "Cluster calls to Redis are failing on {{ $labels.instance }}",
        description: "Lease calls or shared paging-group calls keep failing. Leadership may flap, and paging falls back to this replica's own groups, so an attack can page once per replica.",
      },
      {
        alert: "HackerpotCaseEscalationFailing",
        expr: 'increase(hackerpot_case_escalations_total{outcome="failed"}[1h]) > 0',
        for: "0m",
        severity: "warning",
        summary: "A case breach could not be escalated to {{ $labels.target }}",
        description: "A case missed its response-time target and the escalation webhook or paging sink failed. The breach is recorded on the case and is not escalated again, so somebody has to look at the case queue.",
      },
    ],
  },
  {
    group: "hackerpot.fleet",
    rules: [
      {
        alert: "HackerpotVersionSkew",
        expr: 'count(count by (version) (hackerpot_build_info{job=~"{{JOB}}"})) > 1',
        for: "1h",
        severity: "info",
        summary: "HackerPot sensors are running more than one version",
        description: "Sensors have reported different versions for an hour. Expected during a rollout; a sensor left behind is not.",
      },
      {
        alert: "HackerpotConfigDrift",
        expr: 'count by (site) (count by (site, config_hash) (hackerpot_build_info{job=~"{{JOB}}",config_hash!=""})) > 1',
        for: "30m",
        severity: "info",
        summary: "Sensors in site {{ $labels.site }} are running different configurations",
        description: "Sensors in one site are expected to share a configuration, and their config hashes have differed for 30 minutes. One of them was edited, or missed a deploy.",
      },
    ],
  },
];

const DEFAULT_JOB = ".*hackerpot.*";

function quote(text) {
  return JSON.stringify(text);
}

function anchor(alert) {
  return alert.toLowerCase();
}

/** The rule body, indented for a `groups:` list at `indent` spaces. */
function renderGroups(job, indent, escape) {
  const pad = " ".repeat(indent);
  const lines = [];
  for (const group of RULES) {
    lines.push(`${pad}- name: ${group.group}`);
    lines.push(`${pad}  rules:`);
    for (const rule of group.rules) {
      lines.push(`${pad}    - alert: ${rule.alert}`);
      lines.push(`${pad}      expr: ${quote(escape(rule.expr).replaceAll("{{JOB}}", job))}`);
      lines.push(`${pad}      for: ${rule.for}`);
      lines.push(`${pad}      labels:`);
      lines.push(`${pad}        severity: ${rule.severity}`);
      lines.push(`${pad}      annotations:`);
      lines.push(`${pad}        summary: ${quote(escape(rule.summary))}`);
      lines.push(`${pad}        description: ${quote(escape(rule.description))}`);
      lines.push(`${pad}        runbook_url: ${quote(`${RUNBOOK}#${anchor(rule.alert)}`)}`);
    }
  }
  return lines.join("\n");
}

/** Prometheus templating (`{{ $labels.x }}`) written so Helm prints it rather than evaluating it. */
function helmEscape(text) {
  return text.replace(/\{\{(?!JOB\}\})(.*?)\}\}/g, (match) => `{{\`${match}\`}}`);
}

export function plainRules() {
  return `# HackerPot alert rules for Prometheus. Generated by scripts/monitoring.mjs; edit there.
#
#   promtool check rules deploy/monitoring/prometheus/hackerpot.rules.yml
#
# The job selector below matches any scrape job whose name contains "hackerpot"; change it if
# yours is named otherwise. Each rule links its runbook in docs/operations/alerts.md.
groups:
${renderGroups(DEFAULT_JOB, 2, (text) => text)}
`;
}

export function helmRules() {
  return `{{- if .Values.prometheusRule.enabled }}
{{- /* Generated by scripts/monitoring.mjs from the same rules as deploy/monitoring/prometheus; edit there. */}}
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: {{ include "hackerpot.fullname" . }}
  labels:
    {{- include "hackerpot.labels" . | nindent 4 }}
    {{- with .Values.prometheusRule.labels }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
spec:
  {{- $job := .Values.prometheusRule.jobSelector | default (printf "%s-internal" (include "hackerpot.fullname" .)) }}
  groups:
${renderGroups("{{ $job }}", 4, helmEscape)}
{{- end }}
`;
}

// ---- Grafana dashboards ---------------------------------------------------------------

/**
 * Every panel reads `${datasource}`, a datasource variable, so the JSON imports into any Grafana
 * without a UID to edit; `$job` and `$instance` narrow it to some sensors.
 */
const DS = { type: "prometheus", uid: "${datasource}" };
const SEL = 'job=~"$job",instance=~"$instance"';

function variables() {
  return {
    list: [
      { name: "datasource", label: "Data source", type: "datasource", query: "prometheus", current: {}, hide: 0, refresh: 1, options: [] },
      {
        name: "job",
        label: "Job",
        type: "query",
        datasource: DS,
        query: { query: "label_values(hackerpot_incidents_total, job)", refId: "job" },
        definition: "label_values(hackerpot_incidents_total, job)",
        includeAll: true,
        multi: true,
        allValue: ".*",
        current: {},
        refresh: 2,
        sort: 1,
        options: [],
      },
      {
        name: "instance",
        label: "Instance",
        type: "query",
        datasource: DS,
        query: { query: 'label_values(hackerpot_incidents_total{job=~"$job"}, instance)', refId: "instance" },
        definition: 'label_values(hackerpot_incidents_total{job=~"$job"}, instance)',
        includeAll: true,
        multi: true,
        allValue: ".*",
        current: {},
        refresh: 2,
        sort: 1,
        options: [],
      },
    ],
  };
}

function target(expr, legend, extra = {}) {
  return { datasource: DS, expr, legendFormat: legend, refId: "", ...extra };
}

/** A panel; ids, refIds and positions are assigned by `layout`. */
function panel(type, title, targets, options = {}) {
  const { w = 12, h = 8, unit, description, fieldConfig, opts, transformations } = options;
  return {
    type,
    title,
    ...(description !== undefined ? { description } : {}),
    datasource: DS,
    w,
    h,
    targets,
    fieldConfig: fieldConfig ?? { defaults: { ...(unit !== undefined ? { unit } : {}) }, overrides: [] },
    options: opts ?? {},
    ...(transformations !== undefined ? { transformations } : {}),
  };
}

function row(title) {
  return { type: "row", title, collapsed: false, panels: [], w: 24, h: 1 };
}

/** Flows panels left to right in a 24-column grid, wrapping, and numbers everything. */
function layout(items) {
  let x = 0;
  let y = 0;
  let rowHeight = 0;
  return items.map((item, index) => {
    const { w, h, ...rest } = item;
    if (x + w > 24 || item.type === "row") {
      x = 0;
      y += rowHeight;
      rowHeight = 0;
    }
    const placed = { id: index + 1, gridPos: { x, y, w, h }, ...rest };
    if (placed.targets) placed.targets = placed.targets.map((t, i) => ({ ...t, refId: String.fromCharCode(65 + i) }));
    x += w;
    rowHeight = Math.max(rowHeight, h);
    if (item.type === "row") {
      x = 0;
      y += h;
      rowHeight = 0;
    }
    return placed;
  });
}

function dashboard(uid, title, description, items) {
  return {
    uid,
    title,
    description,
    tags: ["hackerpot"],
    timezone: "browser",
    editable: true,
    graphTooltip: 1,
    schemaVersion: 39,
    version: 1,
    refresh: "30s",
    time: { from: "now-6h", to: "now" },
    templating: variables(),
    annotations: { list: [] },
    links: [
      { title: "HackerPot dashboards", type: "dashboards", tags: ["hackerpot"], asDropdown: true, includeVars: true, keepTime: true },
    ],
    panels: layout(items),
  };
}

const rate = (series, by) => (by ? `sum by (${by}) (rate(${series}{${SEL}}[$__rate_interval]))` : `sum(rate(${series}{${SEL}}[$__rate_interval]))`);
const quantile = (q) => `histogram_quantile(${q}, sum by (le) (rate(hackerpot_evaluation_duration_ms_bucket{${SEL}}[$__rate_interval])))`;

export function overviewDashboard() {
  return dashboard("hackerpot-overview", "HackerPot / Overview", "What the honeypot is catching: incidents by detector and response, proof against suspicion, the proof guard, and the sources scoring highest.", [
    row("Now"),
    panel("stat", "Incidents per minute", [target(`${rate("hackerpot_incidents_total")} * 60`, "incidents/min")], { w: 6, h: 4, unit: "short" }),
    panel("stat", "Resting on proof (1h)", [target(`sum(increase(hackerpot_proven_total{${SEL}}[1h])) / clamp_min(sum(increase(hackerpot_incidents_total{${SEL}}[1h])), 1)`, "proof")], {
      w: 6,
      h: 4,
      unit: "percentunit",
      description: "Share of the last hour's incidents with at least one detection that is proof rather than suspicion.",
    }),
    panel("stat", "Blocks refused by the guard (1h)", [target(`sum(increase(hackerpot_downgrades_total{${SEL}}[1h]))`, "downgrades")], {
      w: 6,
      h: 4,
      unit: "short",
      description: "Blocks the proof guard refused for lack of a certain detection. A rising count means scores reach the block line on evidence that proves nothing.",
      fieldConfig: { defaults: { unit: "short", thresholds: { mode: "absolute", steps: [{ color: "green", value: null }, { color: "orange", value: 1 }, { color: "red", value: 20 }] } }, overrides: [] },
    }),
    panel("stat", "Distinct sources", [target(`sum(hackerpot_unique_ips{${SEL}})`, "sources")], { w: 6, h: 4, unit: "short", description: "Distinct source addresses each sensor remembers (at most 100,000 per sensor), summed." }),
    row("Incidents"),
    panel("timeseries", "Incidents by detector", [target(`${rate("hackerpot_incidents_by_detector", "detector")} * 60`, "{{detector}}")], { unit: "short", description: "Per minute. One incident counts once for every detector that fired on it." }),
    panel("timeseries", "Incidents by response", [target(`${rate("hackerpot_incidents_by_response", "response")} * 60`, "{{response}}")], { unit: "short", description: "Per minute, by the response action served." }),
    panel("timeseries", "Proof against suspicion", [target(`${rate("hackerpot_proven_total")} * 60`, "proof"), target(`(${rate("hackerpot_incidents_total")} - ${rate("hackerpot_proven_total")}) * 60`, "suspicion only")], {
      unit: "short",
      description: "Per minute: incidents resting on a detection that is proof, and those resting on suspicion alone.",
    }),
    panel("timeseries", "The proof guard and the blocklist", [target(`${rate("hackerpot_downgrades_total")} * 60`, "blocks refused (downgrades)"), target(`${rate("hackerpot_refused_blocked_total")} * 60`, "requests refused while blocked")], {
      unit: "short",
      description: "Per minute. A refused request runs no detector and records no incident, so this is the only place a block's effect shows.",
    }),
    row("Sources and scores"),
    panel("bargauge", "Top offender score by sensor", [target(`topk(10, max by (instance) (hackerpot_top_offender_score{${SEL}}))`, "{{instance}}", { instant: true })], {
      unit: "short",
      description: "The highest cumulative score of any one address, per sensor. Addresses are deliberately not metric labels (unbounded and personal data); open the dashboard or GET /stats for the addresses themselves.",
      opts: { orientation: "horizontal", displayMode: "gradient", reduceOptions: { calcs: ["lastNotNull"], fields: "", values: false } },
    }),
    panel("bargauge", "Top detectors (24h)", [target(`topk(10, sum by (detector) (increase(hackerpot_incidents_by_detector{${SEL}}[24h])))`, "{{detector}}", { instant: true })], {
      unit: "short",
      opts: { orientation: "horizontal", displayMode: "gradient", reduceOptions: { calcs: ["lastNotNull"], fields: "", values: false } },
    }),
    panel("heatmap", "Cumulative score at each incident", [target(`sum by (le) (increase(hackerpot_score_bucket{${SEL}}[$__rate_interval]))`, "{{le}}", { format: "heatmap" })], {
      description: "Where traffic runs against the tarpit and block lines: look here before moving a threshold.",
      opts: { calculate: false, yAxis: { unit: "short" }, cellGap: 1, color: { mode: "scheme", scheme: "Oranges" } },
    }),
    panel("timeseries", "Evaluation time", [target(quantile(0.5), "p50"), target(quantile(0.95), "p95"), target(quantile(0.99), "p99")], { unit: "ms", description: "Time spent evaluating one request, from hackerpot_evaluation_duration_ms." }),
  ]);
}

export function operationsDashboard() {
  return dashboard("hackerpot-operations", "HackerPot / Operations", "Whether the honeypot is healthy: readiness, sinks, webhooks, the management API, the store and the operator log.", [
    row("Health"),
    panel("state-timeline", "Ready", [target(`max by (instance) (hackerpot_ready{${SEL}})`, "{{instance}}")], {
      w: 12,
      unit: "short",
      fieldConfig: {
        defaults: { mappings: [{ type: "value", options: { 0: { text: "not ready", color: "red" }, 1: { text: "ready", color: "green" } } }], thresholds: { mode: "absolute", steps: [{ color: "red", value: null }, { color: "green", value: 1 }] } },
        overrides: [],
      },
    }),
    panel("table", "Failing readiness checks", [target(`hackerpot_readiness_check{${SEL}} == 0`, "", { instant: true, format: "table" })], {
      w: 12,
      description: "Empty when every check passes.",
      transformations: [{ id: "organize", options: { excludeByName: { Time: true, __name__: true, Value: true } } }],
    }),
    panel("timeseries", "Store and operator-log failures", [
      target(`sum by (instance) (increase(hackerpot_store_errors_total{${SEL}}[$__rate_interval]))`, "store errors {{instance}}"),
      target(`sum by (instance) (increase(hackerpot_retention_sweep_failures_total{${SEL}}[$__rate_interval]))`, "retention sweeps failed {{instance}}"),
      target(`sum by (instance) (increase(hackerpot_oplog_write_errors_total{${SEL}}[$__rate_interval]))`, "oplog writes failed {{instance}}"),
    ], { unit: "short", description: "Store latency is not exported as a metric; a slow store shows as evaluation time on the overview and as readiness failing past the 2 s check deadline." }),
    panel("timeseries", "Detector failures", [target(`sum by (detector) (increase(hackerpot_detector_failures_total{${SEL}}[$__rate_interval]))`, "{{detector}}")], { unit: "short" }),
    row("Delivery"),
    panel("timeseries", "Sink events sent", [target(`${rate("hackerpot_sink_sent_total", "sink")} * 60`, "{{sink}}")], { w: 8, unit: "short", description: "Per minute." }),
    panel("timeseries", "Sink events dropped", [target(`sum by (sink, reason) (increase(hackerpot_sink_dropped_total{${SEL}}[$__rate_interval]))`, "{{sink}} {{reason}}")], { w: 8, unit: "short" }),
    panel("timeseries", "Sink queues", [target(`sum by (sink) (hackerpot_sink_queued{${SEL}})`, "{{sink}}")], { w: 8, unit: "short" }),
    panel("timeseries", "Webhook and live-feed drops", [
      target(`sum by (source) (increase(hackerpot_webhook_dropped_total{${SEL}}[$__rate_interval]))`, "webhooks ({{source}})"),
      target(`sum(increase(hackerpot_stream_dropped_total{${SEL}}[$__rate_interval]))`, "live feed"),
    ], { unit: "short" }),
    panel("timeseries", "Exempted requests", [target(`${rate("hackerpot_bypassed_total", "reason")} * 60`, "{{reason}}")], { unit: "short", description: "Per minute: allowlisted addresses, service tokens and ignored paths." }),
    row("Management API"),
    panel("timeseries", "Refused management requests", [target(`${rate("hackerpot_management_refused_total", "reason")} * 60`, "{{reason}}")], {
      unit: "short",
      description: "Per minute, by reason. A climb in unauthenticated or throttled is a client with a stale key, or somebody guessing.",
    }),
    panel("table", "Management key expiry", [target(`hackerpot_management_key_expiry_seconds{${SEL}}`, "", { instant: true, format: "table" })], {
      unit: "s",
      description: "Time until each expiring key stops working; negative once it has. Keys that never expire are not listed.",
      transformations: [{ id: "organize", options: { excludeByName: { Time: true, __name__: true, job: true }, renameByName: { Value: "expires in" } } }],
    }),
  ]);
}

export function fleetDashboard() {
  const join = "* on (instance) group_left (sensor) max by (instance, sensor) (hackerpot_build_info)";
  return dashboard("hackerpot-fleet", "HackerPot / Fleet", "Every sensor side by side: identity, version skew, configuration drift, and each one's traffic.", [
    row("Sensors"),
    panel("stat", "Sensors up", [target(`sum(up{${SEL}})`, "up"), target(`count(up{${SEL}})`, "scraped")], { w: 6, h: 4, unit: "short" }),
    panel("stat", "Versions running", [target(`count(count by (version) (hackerpot_build_info{${SEL}}))`, "versions")], {
      w: 6,
      h: 4,
      unit: "short",
      fieldConfig: { defaults: { thresholds: { mode: "absolute", steps: [{ color: "green", value: null }, { color: "orange", value: 2 }] } }, overrides: [] },
    }),
    panel("stat", "Sites with configuration drift", [target(`count(count by (site) (count by (site, config_hash) (hackerpot_build_info{${SEL}}) ) > 1) or vector(0)`, "drifting sites")], {
      w: 6,
      h: 4,
      unit: "short",
      description: "Sites whose sensors report more than one configuration hash. Sensors in one site are expected to share a configuration.",
      fieldConfig: { defaults: { thresholds: { mode: "absolute", steps: [{ color: "green", value: null }, { color: "orange", value: 1 }] } }, overrides: [] },
    }),
    panel("stat", "Not ready", [target(`count(hackerpot_ready{${SEL}} == 0) or vector(0)`, "not ready")], {
      w: 6,
      h: 4,
      unit: "short",
      fieldConfig: { defaults: { thresholds: { mode: "absolute", steps: [{ color: "green", value: null }, { color: "red", value: 1 }] } }, overrides: [] },
    }),
    panel("table", "Sensor identity", [target(`hackerpot_build_info{${SEL}}`, "", { instant: true, format: "table" })], {
      w: 24,
      description: "One row per sensor: its id, site, version and configuration hash. Two sensors in one site with different hashes are running different configurations.",
      transformations: [{ id: "organize", options: { excludeByName: { Time: true, __name__: true, Value: true }, indexByName: { sensor: 0, site: 1, instance: 2, version: 3, config_hash: 4, job: 5 } } }],
    }),
    panel("state-timeline", "Scrape up", [target(`up{${SEL}}`, "{{instance}}")], {
      unit: "short",
      fieldConfig: { defaults: { mappings: [{ type: "value", options: { 0: { text: "down", color: "red" }, 1: { text: "up", color: "green" } } }] }, overrides: [] },
    }),
    panel("state-timeline", "Ready by sensor", [target(`max by (sensor) (hackerpot_ready{${SEL}} ${join})`, "{{sensor}}")], {
      unit: "short",
      fieldConfig: { defaults: { mappings: [{ type: "value", options: { 0: { text: "not ready", color: "red" }, 1: { text: "ready", color: "green" } } }] }, overrides: [] },
    }),
    row("Traffic by sensor"),
    panel("timeseries", "Incidents per minute by sensor", [target(`sum by (sensor) (rate(hackerpot_incidents_total{${SEL}}[$__rate_interval]) ${join}) * 60`, "{{sensor}}")], { unit: "short" }),
    panel("timeseries", "Blocks refused by the guard, by sensor", [target(`sum by (sensor) (increase(hackerpot_downgrades_total{${SEL}}[$__rate_interval]) ${join})`, "{{sensor}}")], { unit: "short" }),
    panel("timeseries", "Sink drops by sensor", [target(`sum by (sensor) (increase(hackerpot_sink_dropped_total{${SEL}}[$__rate_interval]) ${join})`, "{{sensor}}")], { unit: "short" }),
    panel("timeseries", "Evaluation p95 by sensor", [target(`histogram_quantile(0.95, sum by (sensor, le) (rate(hackerpot_evaluation_duration_ms_bucket{${SEL}}[$__rate_interval]) ${join}))`, "{{sensor}}")], { unit: "ms" }),
  ]);
}

export const DASHBOARDS = { overview: overviewDashboard, operations: operationsDashboard, fleet: fleetDashboard };

const dashboardTargets = Object.entries(DASHBOARDS).flatMap(([name, build]) => {
  const render = () => `${JSON.stringify(build(), null, 2)}\n`;
  return [
    [join(root, `deploy/monitoring/grafana/hackerpot-${name}.json`), render],
    [join(root, `deploy/helm/hackerpot/dashboards/hackerpot-${name}.json`), render],
  ];
});

const targets = [
  ...dashboardTargets,
  [join(root, "deploy/monitoring/prometheus/hackerpot.rules.yml"), plainRules],
  [join(root, "deploy/helm/hackerpot/templates/prometheusrule.yaml"), helmRules],
];

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const check = process.argv.includes("--check");
  let stale = 0;
  for (const [path, render] of targets) {
    const want = render();
    let have = "";
    try {
      have = readFileSync(path, "utf8");
    } catch {
      // Missing reads as stale.
    }
    if (have === want) continue;
    if (check) {
      process.stderr.write(`${path} is stale: run node scripts/monitoring.mjs\n`);
      stale += 1;
    } else {
      writeFileSync(path, want);
      process.stdout.write(`wrote ${path}\n`);
    }
  }
  process.exit(stale > 0 ? 1 : 0);
}
