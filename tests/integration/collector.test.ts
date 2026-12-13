import { expect, it } from "vitest";
import { IncidentCounters } from "../../src/management/metrics.js";
import { OtlpExporter } from "../../src/notify/otel.js";
import { SplunkHecSink } from "../../src/notify/splunk.js";
import { hit } from "../helpers.js";
import { backend, describeWith, eventually, linesOf, unique } from "./backend.js";

/**
 * The OTLP exporter and the Splunk HEC sink against a real OpenTelemetry Collector.
 *
 * The collector (contrib distribution) receives OTLP/HTTP and Splunk HEC and writes what it
 * accepted to one file per receiver, which the suite reads back. That proves the hand-written
 * OTLP JSON and the HEC batches are accepted and decoded by a real implementation of each
 * protocol, not only by the fakes in the unit suite. Every record carries an id unique to the
 * run, so the files can be shared between runs and suites.
 */

const otlpUrl = backend("HP_IT_OTLP_URL");
const otlpFile = backend("HP_IT_OTLP_FILE");
const splunkUrl = backend("HP_IT_SPLUNK_URL");
const splunkFile = backend("HP_IT_SPLUNK_FILE");

type KeyValue = { key: string; value: Record<string, unknown> };
interface LogRecord {
  timeUnixNano: string;
  severityText: string;
  body: { stringValue: string };
  attributes: KeyValue[];
}

/** Every OTLP log record the collector wrote, with its resource attributes. */
async function otlpLogs(): Promise<Array<{ resource: KeyValue[]; record: LogRecord }>> {
  const out: Array<{ resource: KeyValue[]; record: LogRecord }> = [];
  for (const line of await linesOf(otlpFile!)) {
    const doc = JSON.parse(line) as { resourceLogs?: Array<{ resource: { attributes: KeyValue[] }; scopeLogs: Array<{ logRecords: LogRecord[] }> }> };
    for (const rl of doc.resourceLogs ?? []) for (const sl of rl.scopeLogs) for (const record of sl.logRecords) out.push({ resource: rl.resource.attributes, record });
  }
  return out;
}

const attr = (list: KeyValue[], key: string): unknown => {
  const value = list.find((a) => a.key === key)?.value;
  if (value === undefined) return undefined;
  if ("arrayValue" in value) return ((value["arrayValue"] as { values?: Array<{ stringValue: string }> }).values ?? []).map((v) => v.stringValue);
  return Object.values(value)[0];
};

describeWith(["HP_IT_OTLP_URL", "HP_IT_OTLP_FILE"], "OtlpExporter against a real OpenTelemetry Collector", () => {
  it("delivers incidents as log records the collector decodes, attributes and severity intact", async () => {
    const run = unique("otlp");
    const errors: Error[] = [];
    const exporter = new OtlpExporter({ endpoint: otlpUrl!, metrics: false, flushMs: 100, resourceAttributes: { "deployment.environment": run }, onError: (e) => errors.push(e) });
    exporter.send(hit({ id: `${run}-1`, ip: "198.51.100.7", path: "/.env", score: 10, headers: { "user-agent": "sqlmap/1.7" } }));
    exporter.send(hit({ id: `${run}-2`, ip: "198.51.100.8", path: "/admin", score: 90, totalScore: 120, detections: [{ detector: "web-shell", summary: "shell upload", score: 90, certain: true }] }));
    await exporter.close();
    expect(errors).toEqual([]);
    expect(exporter.stats()).toMatchObject({ sent: 2, failed: 0, dropped: 0 });

    const mine = await eventually("both log records in the collector's file", async () => {
      const found = (await otlpLogs()).filter((l) => String(attr(l.record.attributes, "hackerpot.id")).startsWith(run));
      return found.length >= 2 ? found : undefined;
    });
    const first = mine.find((l) => attr(l.record.attributes, "hackerpot.id") === `${run}-1`)!;
    expect(attr(first.resource, "service.name")).toBe("hackerpot");
    expect(attr(first.resource, "deployment.environment")).toBe(run);
    expect(attr(first.record.attributes, "client.address")).toBe("198.51.100.7");
    expect(attr(first.record.attributes, "url.path")).toBe("/.env");
    expect(attr(first.record.attributes, "user_agent.original")).toBe("sqlmap/1.7");
    expect(attr(first.record.attributes, "hackerpot.detectors")).toEqual(["decoy-path"]);
    expect(first.record.body.stringValue).toBe("probe");
    const second = mine.find((l) => attr(l.record.attributes, "hackerpot.id") === `${run}-2`)!;
    expect(attr(second.record.attributes, "hackerpot.proof")).toBe(true);
    expect(second.record.severityText).toBe("ERROR");
  });

  it("pushes the Prometheus series as OTLP metrics the collector accepts", async () => {
    const run = unique("otlp-metrics");
    const counters = new IncidentCounters();
    counters.record(hit());
    counters.record(hit({ ip: "198.51.100.9", detections: [{ detector: "scanner-signature", summary: "nikto", score: 20 }], score: 20, totalScore: 20 }));
    const errors: Error[] = [];
    const exporter = new OtlpExporter({ endpoint: otlpUrl!, logs: false, resourceAttributes: { "deployment.environment": run }, metricsSource: () => counters.render({ active_blocks: 0, tracked_ips: 2 }), onError: (e) => errors.push(e) });
    await exporter.pushMetrics();
    await exporter.close();
    expect(errors).toEqual([]);
    expect(exporter.stats().metricPushesFailed).toBe(0);

    const metrics = await eventually("the metrics document in the collector's file", async () => {
      for (const line of await linesOf(otlpFile!)) {
        const doc = JSON.parse(line) as { resourceMetrics?: Array<{ resource: { attributes: KeyValue[] }; scopeMetrics: Array<{ metrics: Array<{ name: string; sum?: { dataPoints: Array<{ asInt?: string; asDouble?: number; attributes?: KeyValue[] }> }; gauge?: unknown }> }> }> };
        for (const rm of doc.resourceMetrics ?? []) if (attr(rm.resource.attributes, "deployment.environment") === run) return rm.scopeMetrics.flatMap((s) => s.metrics);
      }
      return undefined;
    });
    const names = metrics.map((m) => m.name);
    const incidents = metrics.find((m) => /incidents/.test(m.name) && m.sum !== undefined);
    expect(incidents, `an incidents counter among ${names.join(", ")}`).toBeDefined();
    const total = incidents!.sum!.dataPoints.reduce((sum, p) => sum + Number(p.asInt ?? p.asDouble ?? 0), 0);
    expect(total).toBeGreaterThanOrEqual(2);
  });

  it("reports a collector that is not there instead of throwing", async () => {
    const errors: Error[] = [];
    const exporter = new OtlpExporter({ endpoint: "http://127.0.0.1:1", metrics: false, flushMs: 10, timeoutMs: 1000, onError: (e) => errors.push(e) });
    exporter.send(hit());
    await eventually("the failed delivery to be reported", () => (errors.some((e) => /delivery failed, retrying/.test(e.message)) ? true : undefined));
    // Shutdown makes one last attempt per batch and counts what it could not send.
    await exporter.close();
    expect(exporter.stats()).toMatchObject({ sent: 0, failed: 1, queued: 0 });
  });
});

describeWith(["HP_IT_SPLUNK_URL", "HP_IT_SPLUNK_FILE"], "SplunkHecSink against a Splunk HEC receiver", () => {
  it("delivers a batch the receiver splits into one event per incident, with source, sourcetype, index and host", async () => {
    const run = unique("hec");
    const errors: Error[] = [];
    const sink = new SplunkHecSink({ url: splunkUrl!, token: "00000000-0000-0000-0000-000000000000", index: "hackerpot", host: run, flushMs: 100, onError: (e) => errors.push(e) });
    sink.send(hit({ id: `${run}-1`, ip: "198.51.100.20", path: "/.env" }));
    sink.send(hit({ id: `${run}-2`, ip: "198.51.100.21", path: "/phpmyadmin/" }));
    sink.send(hit({ id: `${run}-3`, ip: "198.51.100.22", path: "/.git/HEAD" }));
    await sink.close();
    expect(errors).toEqual([]);
    expect(sink.stats()).toMatchObject({ sent: 3, failed: 0 });

    const events = await eventually("three HEC events in the receiver's file", async () => {
      const found: Array<{ body: Record<string, unknown>; attributes: KeyValue[]; resource: KeyValue[]; timeUnixNano: string }> = [];
      for (const line of await linesOf(splunkFile!)) {
        const doc = JSON.parse(line) as { resourceLogs?: Array<{ resource: { attributes: KeyValue[] }; scopeLogs: Array<{ logRecords: Array<{ body: { kvlistValue?: { values: KeyValue[] }; stringValue?: string }; attributes?: KeyValue[]; timeUnixNano: string }> }> }> };
        for (const rl of doc.resourceLogs ?? []) {
          if (attr(rl.resource.attributes, "host.name") !== run) continue;
          for (const sl of rl.scopeLogs) for (const r of sl.logRecords) found.push({ body: kvlist(r.body), attributes: r.attributes ?? [], resource: rl.resource.attributes, timeUnixNano: r.timeUnixNano });
        }
      }
      return found.length >= 3 ? found : undefined;
    });
    expect(events.map((e) => e.body["id"]).sort()).toEqual([`${run}-1`, `${run}-2`, `${run}-3`]);
    const first = events.find((e) => e.body["id"] === `${run}-1`)!;
    expect(first.body).toMatchObject({ kind: "hit", ip: "198.51.100.20", path: "/.env" });
    const fields = [...first.resource, ...first.attributes];
    expect(attr(fields, "com.splunk.source")).toBe("hackerpot");
    expect(attr(fields, "com.splunk.sourcetype")).toBe("hackerpot:incident");
    expect(attr(fields, "com.splunk.index")).toBe("hackerpot");
    // HEC's `time` is epoch seconds with a fraction; the receiver keeps it to the millisecond.
    expect(Math.abs(Number(BigInt(first.timeUnixNano) / 1_000_000n) - Date.parse(String(first.body["ts"])))).toBeLessThanOrEqual(1);
  });
});

/** An OTLP AnyValue body back to a plain object: the receiver turns the HEC event into a kvlist. */
function kvlist(body: { kvlistValue?: { values: KeyValue[] }; stringValue?: string }): Record<string, unknown> {
  if (body.stringValue !== undefined) {
    try {
      return JSON.parse(body.stringValue) as Record<string, unknown>;
    } catch {
      return { message: body.stringValue };
    }
  }
  const out: Record<string, unknown> = {};
  for (const entry of body.kvlistValue?.values ?? []) out[entry.key] = plain(entry.value);
  return out;
}

function plain(value: Record<string, unknown>): unknown {
  if ("kvlistValue" in value) return kvlist(value as { kvlistValue: { values: KeyValue[] } });
  if ("arrayValue" in value) return ((value["arrayValue"] as { values?: Array<Record<string, unknown>> }).values ?? []).map(plain);
  return Object.values(value)[0];
}
