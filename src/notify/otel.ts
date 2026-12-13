import type { HoneypotHit } from "../types.js";
import { VERSION } from "../version.js";
import { BatchQueue, type OutgoingOptions, outgoingCopy, postBody, type SinkStats } from "./batch.js";
import { siemSeverity } from "./siem.js";
import { type FinishedSpan, otlpSpan } from "./trace.js";
import type { NotifyEvent, NotifySink } from "./types.js";

/**
 * An OpenTelemetry exporter over OTLP/HTTP with the JSON encoding, and nothing else.
 *
 * The SDK is several packages and a protobuf runtime to send what amounts to two JSON
 * documents: incidents as log records to `/v1/logs`, and the metrics `/metrics` already
 * renders as OTLP metrics to `/v1/metrics`. Both are written here by hand against the OTLP
 * JSON mapping, so a collector, Grafana Alloy, or any vendor's OTLP endpoint receives them
 * without HackerPot taking a dependency.
 *
 * The metrics are not counted twice. They are the Prometheus exposition the scrape endpoint
 * serves, parsed back and re-shaped, so a series means the same thing whichever way it is
 * collected, and a counter keeps Prometheus's rule: cumulative from process start, never
 * derived from a store that trims.
 */

/** @experimental */
export interface OtlpExporterOptions extends OutgoingOptions {
  /** Base OTLP/HTTP URL, e.g. `http://otel-collector:4318`. `/v1/logs` and `/v1/metrics` are appended. */
  endpoint: string;
  /** Extra request headers, typically a vendor's API key. */
  headers?: Record<string, string>;
  /** Export incidents as log records. Default true. */
  logs?: boolean;
  /** Export metrics. Default true; needs `metricsSource`. */
  metrics?: boolean;
  /**
   * Export spans handed to `exportSpans` to `/v1/traces`. Default false. They share the log
   * records' batch size, flush interval and ceiling, in a queue of their own.
   */
  traces?: boolean;
  /** Metric push interval, ms. Default 60000. */
  intervalMs?: number;
  /** Resource attributes beyond `service.name` and `service.version`, which they may override. */
  resourceAttributes?: Record<string, string>;
  /** The Prometheus exposition to export as metrics. */
  metricsSource?: () => string | Promise<string>;
  /** Log records per request. Default 100. */
  batchSize?: number;
  /** Longest a log record waits for its batch, ms. Default 5000. */
  flushMs?: number;
  /** Ceiling on queued log records. Default `batchSize * 20`. */
  maxQueued?: number;
  /** Per-request deadline, ms. Default 10000. */
  timeoutMs?: number;
  /** PEM CA bundle to trust, for a collector behind a private CA. */
  ca?: string | Buffer;
  onError?: (error: Error) => void;
}

type AnyValue = { stringValue: string } | { intValue: string } | { doubleValue: number } | { boolValue: boolean } | { arrayValue: { values: AnyValue[] } };
interface KeyValue {
  key: string;
  value: AnyValue;
}

function anyValue(value: string | number | boolean | string[]): AnyValue {
  if (Array.isArray(value)) return { arrayValue: { values: value.map((v) => ({ stringValue: v })) } };
  if (typeof value === "boolean") return { boolValue: value };
  if (typeof value === "number") return Number.isInteger(value) ? { intValue: String(value) } : { doubleValue: value };
  return { stringValue: value };
}

function attributes(record: Record<string, string | number | boolean | string[] | undefined>): KeyValue[] {
  const out: KeyValue[] = [];
  for (const [key, value] of Object.entries(record)) if (value !== undefined) out.push({ key, value: anyValue(value) });
  return out;
}

/** Nanoseconds since the epoch, as the decimal string OTLP JSON uses for 64-bit integers. */
function nanos(ms: number): string {
  return `${BigInt(Math.max(0, Math.round(ms))) * 1_000_000n}`;
}

/** Longest attribute value sent. Attacker-written text; a log backend is not the place for all of it. */
const MAX_ATTRIBUTE_CHARS = 2048;

function clip(text: string): string {
  return text.length <= MAX_ATTRIBUTE_CHARS ? text : `${text.slice(0, MAX_ATTRIBUTE_CHARS - 1)}…`;
}

const PROTOCOLS = new Set(["SSH", "FTP", "SMTP", "TELNET"]);

/**
 * One incident as an OTLP log record.
 *
 * Attribute names follow the OpenTelemetry semantic conventions where one exists
 * (`client.address`, `http.request.method`, `url.path`, `user_agent.original`), and
 * HackerPot's own fields are namespaced `hackerpot.*`. Severity follows the incident:
 * ERROR for a score in CEF's top band, WARN in the middle, INFO below.
 */
export function otlpLogRecord(hit: HoneypotHit, observedMs: number): Record<string, unknown> {
  const sev = siemSeverity(hit);
  const severity = sev >= 9 ? { number: 17, text: "ERROR" } : sev >= 5 ? { number: 13, text: "WARN" } : { number: 9, text: "INFO" };
  const protocol = PROTOCOLS.has(hit.method.toUpperCase()) ? hit.method.toLowerCase() : undefined;
  const ua = hit.headers["user-agent"];
  const proven = hit.detections.some((d) => d.certain === true);
  const summary = hit.detections[0]?.summary ?? "honeypot hit";
  const time = Date.parse(hit.timestamp);
  return {
    timeUnixNano: nanos(Number.isFinite(time) ? time : observedMs),
    observedTimeUnixNano: nanos(observedMs),
    severityNumber: severity.number,
    severityText: severity.text,
    body: { stringValue: clip(summary) },
    attributes: attributes({
      "event.name": "hackerpot.incident",
      "client.address": hit.ip,
      ...(protocol === undefined
        ? {
            "http.request.method": clip(hit.method),
            "url.path": clip(hit.path),
            "user_agent.original": ua === undefined ? undefined : clip(Array.isArray(ua) ? (ua[0] ?? "") : ua),
          }
        : { "network.protocol.name": protocol }),
      "hackerpot.id": clip(hit.id),
      "hackerpot.score": hit.score,
      "hackerpot.total_score": hit.totalScore,
      "hackerpot.responded_with": clip(hit.respondedWith),
      "hackerpot.detectors": hit.detections.map((d) => clip(d.detector)),
      "hackerpot.proof": proven,
      "hackerpot.policy_rule": hit.rule === undefined ? undefined : clip(hit.rule),
      "hackerpot.reason": hit.reason === undefined ? undefined : clip(hit.reason),
      "hackerpot.path": protocol === undefined ? undefined : clip(hit.path),
    }),
  };
}

interface Sample {
  labels: Record<string, string>;
  value: number;
}
interface Family {
  name: string;
  help: string;
  type: "counter" | "gauge" | "histogram" | "untyped";
  samples: Map<string, Sample[]>;
}

/** Unescapes a Prometheus label value: `\\`, `\"` and `\n`. */
function unescapeLabel(value: string): string {
  return value.replace(/\\(["\\n])/g, (_m, ch: string) => (ch === "n" ? "\n" : ch));
}

function parseLabels(text: string): Record<string, string> {
  const labels: Record<string, string> = {};
  const pattern = /([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"/g;
  for (let match = pattern.exec(text); match !== null; match = pattern.exec(text)) labels[match[1]!] = unescapeLabel(match[2]!);
  return labels;
}

function parseValue(text: string): number {
  if (text === "+Inf") return Number.POSITIVE_INFINITY;
  if (text === "-Inf") return Number.NEGATIVE_INFINITY;
  return Number(text);
}

/**
 * Reads Prometheus text exposition into metric families. Only what `renderSummary` emits is
 * needed — HELP, TYPE, samples with or without labels — and that is all this understands; a
 * line it cannot read is skipped rather than guessed at.
 */
export function parsePrometheus(text: string): Family[] {
  const families = new Map<string, Family>();
  const family = (name: string): Family => {
    let found = families.get(name);
    if (found === undefined) {
      found = { name, help: "", type: "untyped", samples: new Map() };
      families.set(name, found);
    }
    return found;
  };
  const histogramOf = (sample: string): string | undefined => {
    const base = sample.replace(/_(bucket|sum|count)$/, "");
    return base !== sample && families.get(base)?.type === "histogram" ? base : undefined;
  };
  for (const line of text.split("\n")) {
    if (line === "") continue;
    const meta = /^# (HELP|TYPE) ([a-zA-Z_:][a-zA-Z0-9_:]*) ?(.*)$/.exec(line);
    if (meta) {
      const f = family(meta[2]!);
      if (meta[1] === "HELP") f.help = meta[3] ?? "";
      else f.type = (["counter", "gauge", "histogram"].includes(meta[3] ?? "") ? meta[3] : "untyped") as Family["type"];
      continue;
    }
    if (line.startsWith("#")) continue;
    const sample = /^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{.*\})? (\S+)/.exec(line);
    if (!sample) continue;
    const value = parseValue(sample[3]!);
    if (Number.isNaN(value)) continue;
    const name = sample[1]!;
    const owner = histogramOf(name) ?? name;
    const f = family(owner);
    const list = f.samples.get(name) ?? [];
    list.push({ labels: parseLabels(sample[2] ?? ""), value });
    f.samples.set(name, list);
  }
  return [...families.values()].filter((f) => f.samples.size > 0);
}

function labelKey(labels: Record<string, string>, without?: string): string {
  return JSON.stringify(Object.entries(labels).filter(([k]) => k !== without).sort(([a], [b]) => a.localeCompare(b)));
}

function dataAttributes(labels: Record<string, string>, without?: string): KeyValue[] {
  return Object.entries(labels)
    .filter(([key]) => key !== without)
    .map(([key, value]) => ({ key, value: { stringValue: value } }));
}

/**
 * Prometheus families as OTLP metrics. Counters become monotonic cumulative sums, gauges
 * gauges, and histograms explicit-bucket histograms, with Prometheus's cumulative bucket
 * counts turned back into the per-bucket counts OTLP carries.
 */
export function prometheusToOtlpMetrics(text: string, startMs: number, nowMs: number): Array<Record<string, unknown>> {
  const start = nanos(startMs);
  const now = nanos(nowMs);
  const metrics: Array<Record<string, unknown>> = [];
  for (const f of parsePrometheus(text)) {
    if (f.type === "histogram") {
      const buckets = f.samples.get(`${f.name}_bucket`) ?? [];
      const sums = f.samples.get(`${f.name}_sum`) ?? [];
      const counts = f.samples.get(`${f.name}_count`) ?? [];
      const groups = new Map<string, Sample[]>();
      for (const bucket of buckets) {
        const key = labelKey(bucket.labels, "le");
        groups.set(key, [...(groups.get(key) ?? []), bucket]);
      }
      const dataPoints: Array<Record<string, unknown>> = [];
      for (const [key, group] of groups) {
        const sorted = group.map((b) => ({ le: parseValue(b.labels["le"] ?? "+Inf"), value: b.value })).sort((a, b) => a.le - b.le);
        const bounds = sorted.filter((b) => Number.isFinite(b.le)).map((b) => b.le);
        const perBucket: string[] = [];
        let previous = 0;
        for (const b of sorted) {
          perBucket.push(String(Math.max(0, b.value - previous)));
          previous = b.value;
        }
        const sum = sums.find((s) => labelKey(s.labels) === key)?.value ?? 0;
        const count = counts.find((s) => labelKey(s.labels) === key)?.value ?? previous;
        dataPoints.push({
          attributes: dataAttributes(group[0]!.labels, "le"),
          startTimeUnixNano: start,
          timeUnixNano: now,
          count: String(count),
          sum,
          bucketCounts: perBucket,
          explicitBounds: bounds,
        });
      }
      metrics.push({ name: f.name, description: f.help, histogram: { aggregationTemporality: 2, dataPoints } });
      continue;
    }
    const points = [...f.samples.values()].flat().map((sample) => ({
      attributes: dataAttributes(sample.labels),
      ...(f.type === "counter" ? { startTimeUnixNano: start } : {}),
      timeUnixNano: now,
      asDouble: sample.value,
    }));
    if (f.type === "counter") metrics.push({ name: f.name, description: f.help, sum: { aggregationTemporality: 2, isMonotonic: true, dataPoints: points } });
    else metrics.push({ name: f.name, description: f.help, gauge: { dataPoints: points } });
  }
  return metrics;
}

/**
 * Parses `OTEL_EXPORTER_OTLP_HEADERS`: `key=value` pairs separated by commas, values
 * percent-decoded, as the OpenTelemetry specification defines it.
 */
export function parseOtlpHeaders(text: string): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const pair of text.split(",")) {
    const at = pair.indexOf("=");
    if (at <= 0) continue;
    const key = pair.slice(0, at).trim();
    let value = pair.slice(at + 1).trim();
    try {
      value = decodeURIComponent(value);
    } catch {
      // Left as written: a header value that is not valid percent-encoding is still a value.
    }
    if (key !== "") headers[key] = value;
  }
  return headers;
}

/** @experimental */
export class OtlpExporter implements NotifySink {
  readonly id = "otel";
  private readonly opts: OtlpExporterOptions;
  private readonly base: string;
  private readonly logs: BatchQueue<Record<string, unknown>> | undefined;
  private readonly traces: BatchQueue<Record<string, unknown>> | undefined;
  private readonly resource: { attributes: KeyValue[] };
  private readonly startMs = Date.now();
  private timer: NodeJS.Timeout | undefined;
  private pushing: Promise<void> | undefined;
  private metricFailureReported = false;
  private readonly metricStats = { pushed: 0, failed: 0, skipped: 0 };
  /** Read on every push, so rotated vendor credentials take effect without a rebuild. See `setHeaders`. */
  private headers: Record<string, string> | undefined;

  constructor(options: OtlpExporterOptions) {
    if (!/^https?:\/\//i.test(options.endpoint)) throw new Error(`OtlpExporter: endpoint must be an http(s) URL, got "${options.endpoint}"`);
    this.opts = options;
    this.headers = options.headers;
    this.base = options.endpoint.replace(/\/+$/, "");
    this.resource = { attributes: attributes({ "service.name": "hackerpot", "service.version": VERSION, ...(options.resourceAttributes ?? {}) }) };
    if (options.logs !== false) {
      this.logs = new BatchQueue<Record<string, unknown>>({
        name: "otel logs",
        batchSize: Math.max(1, options.batchSize ?? 100),
        flushMs: Math.max(1, options.flushMs ?? 5000),
        ...(options.maxQueued !== undefined ? { maxQueued: options.maxQueued } : {}),
        ...(options.onError !== undefined ? { onError: options.onError } : {}),
        send: (batch) => this.post("/v1/logs", { resourceLogs: [{ resource: this.resource, scopeLogs: [{ scope: { name: "hackerpot", version: VERSION }, logRecords: batch }] }] }),
        ...(options.onDelivery !== undefined ? { onDelivery: options.onDelivery } : {}),
      });
    }
    // Its own queue, so a burst of spans can never push incidents out of the log queue. Not
    // observed for delivery spans: a trace of the trace exporter would feed itself.
    if (options.traces === true) {
      this.traces = new BatchQueue<Record<string, unknown>>({
        name: "otel traces",
        batchSize: Math.max(1, options.batchSize ?? 100),
        flushMs: Math.max(1, options.flushMs ?? 5000),
        ...(options.maxQueued !== undefined ? { maxQueued: options.maxQueued } : {}),
        ...(options.onError !== undefined ? { onError: options.onError } : {}),
        send: (batch) => this.post("/v1/traces", { resourceSpans: [{ resource: this.resource, scopeSpans: [{ scope: { name: "hackerpot", version: VERSION }, spans: batch }] }] }),
      });
    }
  }

  /** Whether spans are exported. */
  get tracing(): boolean {
    return this.traces !== undefined;
  }

  /** Queues finished spans for `/v1/traces`. Synchronous, never throws; a no-op with traces off. */
  exportSpans(spans: readonly FinishedSpan[]): void {
    if (this.traces === undefined) return;
    try {
      for (const span of spans) this.traces.push(otlpSpan(span));
    } catch (error) {
      this.opts.onError?.(error as Error);
    }
  }

  /** Span delivery counters, when traces are on. */
  traceStats(): SinkStats | undefined {
    return this.traces?.snapshot();
  }

  /** Swaps the request headers (a vendor API key) in place, for a rotation. The queue and timer are kept. */
  setHeaders(headers: Record<string, string>): void {
    this.headers = { ...headers };
  }

  /** Starts the metric push timer. A no-op when metrics are off or have no source. */
  start(): void {
    if (this.opts.metrics === false || this.opts.metricsSource === undefined || this.timer !== undefined) return;
    this.timer = setInterval(() => this.pushMetrics(), Math.max(1000, this.opts.intervalMs ?? 60_000));
    this.timer.unref?.();
  }

  notify(event: NotifyEvent): void {
    if (event.incident !== undefined) this.send(event.incident);
  }

  /** Queues one incident as a log record. Never throws and never returns a promise. */
  send(hit: HoneypotHit): void {
    if (this.logs === undefined) return;
    try {
      const outgoing = outgoingCopy(hit, this.opts);
      if (outgoing !== undefined) this.logs.push(otlpLogRecord(outgoing, Date.now()));
    } catch (error) {
      this.opts.onError?.(error as Error);
    }
  }

  /**
   * Pushes the current metrics once. One push at a time: a push still running when the next
   * is due is not doubled up, the later one is skipped and counted, because the next carries
   * the same cumulative totals anyway.
   */
  pushMetrics(): Promise<void> {
    if (this.pushing !== undefined) {
      this.metricStats.skipped += 1;
      return this.pushing;
    }
    const source = this.opts.metricsSource;
    if (source === undefined) return Promise.resolve();
    this.pushing = Promise.resolve()
      .then(source)
      .then((text) => {
        const metrics = prometheusToOtlpMetrics(text, this.startMs, Date.now());
        return this.post("/v1/metrics", { resourceMetrics: [{ resource: this.resource, scopeMetrics: [{ scope: { name: "hackerpot", version: VERSION }, metrics }] }] });
      })
      .then(
        () => {
          this.metricStats.pushed += 1;
          if (this.metricFailureReported) this.opts.onError?.(new Error("otel metrics: pushing again"));
          this.metricFailureReported = false;
        },
        (error: unknown) => {
          this.metricStats.failed += 1;
          // Once per outage: a collector down for a day is one report, not 1440.
          if (!this.metricFailureReported) this.opts.onError?.(new Error(`otel metrics: push failed (${error instanceof Error ? error.message : String(error)}); later pushes carry the same cumulative totals`));
          this.metricFailureReported = true;
        },
      )
      .finally(() => {
        this.pushing = undefined;
      });
    return this.pushing;
  }

  /** Log-record delivery counters, and how many metric pushes failed. */
  stats(): SinkStats & { metricPushesFailed: number } {
    return { ...(this.logs?.snapshot() ?? { sent: 0, dropped: 0, failed: 0, queued: 0 }), metricPushesFailed: this.metricStats.failed };
  }

  /** Stops the timer, sends what is queued and one last metric push, so a clean shutdown loses nothing. */
  async close(): Promise<void> {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
    await this.logs?.close();
    await this.traces?.close();
    if (this.opts.metrics !== false && this.opts.metricsSource !== undefined) await this.pushMetrics();
  }

  private async post(path: string, payload: unknown): Promise<void> {
    const response = await postBody(`${this.base}${path}`, JSON.stringify(payload), {
      headers: { ...(this.headers ?? {}), "content-type": "application/json" },
      timeoutMs: this.opts.timeoutMs ?? 10_000,
      ca: this.opts.ca,
    });
    // OTLP answers 200 (possibly with a partial-success body) on success.
    if (response.status < 200 || response.status >= 300) throw new Error(`the collector answered ${response.status} on ${path}`);
  }
}
