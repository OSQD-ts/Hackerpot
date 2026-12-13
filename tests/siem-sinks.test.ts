import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { IncidentCounters, KafkaClientMissingError, KafkaSink, OtlpExporter, SplunkHecSink, SyslogSink } from "../src/index.js";
import type { KafkaProducerLike } from "../src/index.js";
import { BatchQueue } from "../src/notify/batch.js";
import { parseOtlpHeaders, parsePrometheus, prometheusToOtlpMetrics } from "../src/notify/otel.js";
import { hit } from "./helpers.js";

/**
 * The SIEM sinks and the bounded queue under them: batching, the ceiling, retries with
 * backoff, and what reaches a real HTTP listener.
 */

interface Received {
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

const servers: http.Server[] = [];
afterEach(async () => {
  vi.useRealTimers();
  await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
});

/** A local collector answering each request with the next status in `statuses` (then the last). */
async function collector(statuses: number[] = [200]): Promise<{ url: string; received: Received[] }> {
  const received: Received[] = [];
  let at = 0;
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      received.push({ url: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString("utf8") });
      const status = statuses[Math.min(at, statuses.length - 1)]!;
      at += 1;
      res.writeHead(status, { "content-type": "application/json" });
      res.end(status === 200 ? '{"text":"Success","code":0}' : '{"text":"Invalid token","code":4}');
    });
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, received };
}

async function until(check: () => boolean, ms = 3000): Promise<void> {
  const start = Date.now();
  while (!check()) {
    if (Date.now() - start > ms) throw new Error("timed out waiting");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

describe("BatchQueue", () => {
  it("sends a full batch at once and a partial one after flush_ms", async () => {
    vi.useFakeTimers();
    const batches: number[][] = [];
    const queue = new BatchQueue<number>({ name: "t", batchSize: 3, flushMs: 1000, send: async (batch) => void batches.push(batch) });
    for (const n of [1, 2, 3, 4]) queue.push(n);
    await vi.advanceTimersByTimeAsync(0);
    expect(batches).toEqual([[1, 2, 3]]);
    await vi.advanceTimersByTimeAsync(999);
    expect(batches).toEqual([[1, 2, 3]]);
    await vi.advanceTimersByTimeAsync(1);
    expect(batches).toEqual([[1, 2, 3], [4]]);
    expect(queue.snapshot()).toEqual({ sent: 4, dropped: 0, failed: 0, queued: 0 });
  });

  it("drops new events past the ceiling, counts them, and reports the outage once", async () => {
    vi.useFakeTimers();
    const errors: string[] = [];
    // A send that never settles: the consumer is wedged.
    const queue = new BatchQueue<number>({ name: "t", batchSize: 2, flushMs: 10, maxQueued: 4, send: () => new Promise(() => undefined), onError: (e) => errors.push(e.message) });
    for (let n = 0; n < 50; n += 1) queue.push(n);
    await vi.advanceTimersByTimeAsync(100);
    for (let n = 0; n < 50; n += 1) queue.push(n);
    const stats = queue.snapshot();
    expect(stats.queued).toBeLessThanOrEqual(4);
    expect(stats.dropped).toBe(100 - 2 - 4);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatch(/queue full/);
  });

  it("retries a failing batch with exponential backoff, then drops it and counts the loss", async () => {
    vi.useFakeTimers();
    const attempts: number[] = [];
    const errors: string[] = [];
    const queue = new BatchQueue<number>({
      name: "t",
      batchSize: 1,
      flushMs: 1,
      backoffMs: 100,
      maxRetries: 3,
      send: async () => {
        attempts.push(Date.now());
        throw new Error("down");
      },
      onError: (e) => errors.push(e.message),
    });
    const start = Date.now();
    queue.push(1);
    await vi.advanceTimersByTimeAsync(1000);
    expect(attempts.map((t) => t - start)).toEqual([0, 100, 300]);
    expect(queue.snapshot()).toMatchObject({ sent: 0, failed: 1, queued: 0 });
    expect(errors.at(-1)).toMatch(/failed 3 time\(s\) and was dropped/);
  });

  it("says how much was lost when delivery recovers", async () => {
    vi.useFakeTimers();
    let fail = true;
    const errors: string[] = [];
    const queue = new BatchQueue<number>({
      name: "t",
      batchSize: 1,
      flushMs: 1,
      backoffMs: 10,
      maxRetries: 1,
      send: async () => {
        if (fail) throw new Error("down");
      },
      onError: (e) => errors.push(e.message),
    });
    queue.push(1);
    await vi.advanceTimersByTimeAsync(50);
    fail = false;
    queue.push(2);
    await vi.advanceTimersByTimeAsync(50);
    expect(errors.at(-1)).toMatch(/delivering again; 1 event\(s\) were lost/);
  });

  it("treats a send that throws synchronously as a failed batch", async () => {
    vi.useFakeTimers();
    const queue = new BatchQueue<number>({
      name: "t",
      batchSize: 1,
      flushMs: 1,
      maxRetries: 1,
      send: () => {
        throw new Error("sync");
      },
    });
    queue.push(1);
    await vi.advanceTimersByTimeAsync(10);
    expect(queue.snapshot().failed).toBe(1);
  });
});

describe("SplunkHecSink", () => {
  it("posts batches of HEC events with the token, index and sourcetype", async () => {
    const hec = await collector();
    const sink = new SplunkHecSink({ url: `${hec.url}/`, token: "tok-123", index: "honeypot", batchSize: 2, flushMs: 20, format: "ecs" });
    sink.send(hit({ ip: "198.51.100.1", timestamp: "2026-12-01T10:00:00.000Z" }));
    sink.send(hit({ ip: "198.51.100.2" }));
    sink.send(hit({ ip: "198.51.100.3" }));
    await until(() => hec.received.length === 2);
    expect(hec.received[0]!.url).toBe("/services/collector/event");
    expect(hec.received[0]!.headers.authorization).toBe("Splunk tok-123");
    const events = hec.received[0]!.body.split("\n").map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(events).toHaveLength(2);
    expect(events[0]).toMatchObject({ time: Date.parse("2026-12-01T10:00:00.000Z") / 1000, index: "honeypot", source: "hackerpot", sourcetype: "hackerpot:incident" });
    expect(events[0]!["event"]).toMatchObject({ source: { ip: "198.51.100.1" }, event: { kind: "alert" } });
    await until(() => sink.stats().sent === 3);
    await sink.close();
  });

  it("redacts credentials, honours min_score, and lets proof through", async () => {
    const hec = await collector();
    const sink = new SplunkHecSink({ url: hec.url, token: "t", batchSize: 10, flushMs: 10, minScore: 50, includeBody: true });
    sink.send(hit({ totalScore: 10 }));
    sink.send(hit({ totalScore: 60, body: "password=hunter22", headers: { authorization: "Bearer sekrit-token" } }));
    sink.send(hit({ totalScore: 1, detections: [{ detector: "honeytoken", summary: "replayed", score: 1, certain: true }] }));
    await until(() => hec.received.length === 1);
    const events = hec.received[0]!.body.split("\n");
    expect(events).toHaveLength(2);
    expect(hec.received[0]!.body).not.toContain("hunter22");
    expect(hec.received[0]!.body).not.toContain("sekrit-token");
    await sink.close();
  });

  it("retries a refused batch and reports the refusal in Splunk's own terms", async () => {
    const hec = await collector([403, 200]);
    const errors: string[] = [];
    const sink = new SplunkHecSink({ url: hec.url, token: "bad", batchSize: 1, flushMs: 1, onError: (e) => errors.push(e.message) });
    sink.send(hit());
    await until(() => sink.stats().sent === 1, 5000);
    expect(hec.received).toHaveLength(2);
    expect(errors[0]).toMatch(/refused the token/);
    await sink.close();
  });

  it("gives up on a collector that never answers, within the deadline", async () => {
    const server = http.createServer(() => undefined);
    servers.push(server);
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const errors: string[] = [];
    const sink = new SplunkHecSink({ url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, token: "t", batchSize: 1, flushMs: 1, timeoutMs: 50, onError: (e) => errors.push(e.message) });
    sink.send(hit());
    await until(() => errors.length > 0);
    expect(errors[0]).toMatch(/no answer within 50ms/);
    server.closeAllConnections();
  });

  it("refuses a missing token at construction", () => {
    expect(() => new SplunkHecSink({ url: "http://x", token: "" })).toThrow(/token is required/);
  });
});

describe("KafkaSink", () => {
  function producer(): KafkaProducerLike & { sent: Array<{ topic: string; acks?: number; messages: Array<{ key?: string; value: string }> }>; connects: number } {
    const p = {
      sent: [] as Array<{ topic: string; acks?: number; messages: Array<{ key?: string; value: string }> }>,
      connects: 0,
      connect: async () => {
        p.connects += 1;
      },
      send: async (record: { topic: string; acks?: number; messages: Array<{ key?: string; value: string }> }) => {
        p.sent.push(record);
      },
      disconnect: async () => undefined,
    };
    return p;
  }

  it("produces batches to the topic, keyed by source address, in the chosen format", async () => {
    const mock = producer();
    const sink = new KafkaSink({ brokers: ["k:9092"], topic: "incidents", producer: mock, batchSize: 2, flushMs: 10, format: "ocsf", acks: 1 });
    await sink.start();
    sink.send(hit({ ip: "192.0.2.1" }));
    sink.send(hit({ ip: "192.0.2.2" }));
    await until(() => mock.sent.length === 1);
    expect(mock.sent[0]!.topic).toBe("incidents");
    expect(mock.sent[0]!.acks).toBe(1);
    expect(mock.sent[0]!.messages.map((m) => m.key)).toEqual(["192.0.2.1", "192.0.2.2"]);
    expect(JSON.parse(mock.sent[0]!.messages[0]!.value)).toMatchObject({ class_uid: 2004 });
    expect(mock.connects).toBe(1);
    await sink.close();
  });

  it("reconnects after a failed produce, and drops what does not fit", async () => {
    const mock = producer();
    let fail = true;
    let attempts = 0;
    mock.send = async (record) => {
      attempts += 1;
      if (fail) throw new Error("broker gone");
      mock.sent.push(record);
    };
    const sink = new KafkaSink({ brokers: ["k:9092"], topic: "t", producer: mock, batchSize: 1, flushMs: 1, maxQueued: 2 });
    await sink.start();
    for (let n = 0; n < 10; n += 1) sink.send(hit());
    expect(sink.stats().dropped).toBeGreaterThan(0);
    await until(() => attempts > 0);
    fail = false;
    await until(() => sink.stats().queued === 0, 5000);
    expect(mock.connects).toBeGreaterThan(1);
    await sink.close();
  });

  it("names the missing package at start", async () => {
    const sink = new KafkaSink({
      brokers: ["k:9092"],
      topic: "t",
      loadModule: async () => {
        throw new Error("Cannot find module 'kafkajs'");
      },
    });
    await expect(sink.start()).rejects.toBeInstanceOf(KafkaClientMissingError);
    await expect(sink.start()).rejects.toThrow(/npm install kafkajs/);
  });

  it("builds a kafkajs client with SASL and TLS when the package is present", async () => {
    const mock = producer();
    let config: Record<string, unknown> | undefined;
    class Kafka {
      constructor(c: Record<string, unknown>) {
        config = c;
      }
      producer(): KafkaProducerLike {
        return mock;
      }
    }
    const sink = new KafkaSink({ brokers: ["k:9093"], topic: "t", ssl: true, sasl: { mechanism: "scram-sha-512", username: "u", password: "p" }, loadModule: async () => ({ default: { Kafka } }) });
    await sink.start();
    expect(config).toMatchObject({ brokers: ["k:9093"], ssl: true, sasl: { mechanism: "scram-sha-512", username: "u", password: "p" }, retry: { retries: 0 } });
    await sink.close();
  });
});

describe("OtlpExporter", () => {
  it("exports incidents as OTLP JSON log records with service.name and version", async () => {
    const otlp = await collector();
    const exporter = new OtlpExporter({ endpoint: otlp.url, headers: { "x-api-key": "k" }, metrics: false, batchSize: 10, flushMs: 10, resourceAttributes: { "host.name": "sensor-1" } });
    exporter.send(hit({ ip: "203.0.113.9", headers: { "user-agent": "sqlmap" }, timestamp: "2026-12-01T10:00:00.000Z" }));
    await until(() => otlp.received.length === 1);
    const request = otlp.received[0]!;
    expect(request.url).toBe("/v1/logs");
    expect(request.headers["x-api-key"]).toBe("k");
    const body = JSON.parse(request.body) as { resourceLogs: Array<{ resource: { attributes: Array<{ key: string; value: unknown }> }; scopeLogs: Array<{ logRecords: Array<Record<string, unknown>> }> }> };
    const resource = Object.fromEntries(body.resourceLogs[0]!.resource.attributes.map((a) => [a.key, a.value]));
    expect(resource["service.name"]).toEqual({ stringValue: "hackerpot" });
    expect(resource["service.version"]).toBeDefined();
    expect(resource["host.name"]).toEqual({ stringValue: "sensor-1" });
    const record = body.resourceLogs[0]!.scopeLogs[0]!.logRecords[0]!;
    expect(record["timeUnixNano"]).toBe(`${Date.parse("2026-12-01T10:00:00.000Z")}000000`);
    const attrs = Object.fromEntries((record["attributes"] as Array<{ key: string; value: unknown }>).map((a) => [a.key, a.value]));
    expect(attrs["client.address"]).toEqual({ stringValue: "203.0.113.9" });
    expect(attrs["user_agent.original"]).toEqual({ stringValue: "sqlmap" });
    expect(attrs["hackerpot.detectors"]).toEqual({ arrayValue: { values: [{ stringValue: "decoy-path" }] } });
    await exporter.close();
  });

  it("pushes the Prometheus metrics as OTLP metrics on its interval", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    const otlp = await collector();
    const counters = new IncidentCounters();
    counters.record(hit({ totalScore: 30 }));
    const exporter = new OtlpExporter({ endpoint: otlp.url, logs: false, intervalMs: 1000, metricsSource: () => counters.render() });
    exporter.start();
    vi.advanceTimersByTime(1000);
    vi.useRealTimers();
    await until(() => otlp.received.length === 1);
    expect(otlp.received[0]!.url).toBe("/v1/metrics");
    const body = JSON.parse(otlp.received[0]!.body) as { resourceMetrics: Array<{ scopeMetrics: Array<{ metrics: Array<Record<string, unknown>> }> }> };
    const metrics = body.resourceMetrics[0]!.scopeMetrics[0]!.metrics;
    const total = metrics.find((m) => m["name"] === "hackerpot_incidents_total") as { sum: { isMonotonic: boolean; aggregationTemporality: number; dataPoints: Array<{ asDouble: number }> } };
    expect(total.sum).toMatchObject({ isMonotonic: true, aggregationTemporality: 2 });
    expect(total.sum.dataPoints[0]!.asDouble).toBe(1);
    const score = metrics.find((m) => m["name"] === "hackerpot_score") as { histogram: { dataPoints: Array<{ count: string; bucketCounts: string[]; explicitBounds: number[] }> } };
    const point = score.histogram.dataPoints[0]!;
    expect(point.count).toBe("1");
    expect(point.bucketCounts).toHaveLength(point.explicitBounds.length + 1);
    expect(point.bucketCounts.reduce((a, b) => a + Number(b), 0)).toBe(1);
    await exporter.close();
  });

  it("reports a failing collector once per outage", async () => {
    const otlp = await collector([500]);
    const errors: string[] = [];
    const exporter = new OtlpExporter({ endpoint: otlp.url, logs: false, metricsSource: () => "# TYPE hackerpot_x_total counter\nhackerpot_x_total 1\n", onError: (e) => errors.push(e.message) });
    await exporter.pushMetrics();
    await exporter.pushMetrics();
    expect(errors).toHaveLength(1);
    expect(exporter.stats().metricPushesFailed).toBe(2);
    await exporter.close();
  });
});

describe("Prometheus to OTLP", () => {
  it("parses labels with escapes, and turns cumulative buckets into per-bucket counts", () => {
    const text = [
      "# HELP hackerpot_by counter with labels",
      "# TYPE hackerpot_by counter",
      'hackerpot_by{detector="a\\"b\\\\c\\n"} 3',
      "# TYPE hackerpot_h histogram",
      'hackerpot_h_bucket{le="1"} 2',
      'hackerpot_h_bucket{le="5"} 5',
      'hackerpot_h_bucket{le="+Inf"} 6',
      "hackerpot_h_sum 20",
      "hackerpot_h_count 6",
      "# TYPE hackerpot_g gauge",
      "hackerpot_g 7",
      "garbage line {",
    ].join("\n");
    expect(parsePrometheus(text).map((f) => f.name)).toEqual(["hackerpot_by", "hackerpot_h", "hackerpot_g"]);
    const metrics = prometheusToOtlpMetrics(text, 0, 1);
    expect(metrics[0]).toMatchObject({ name: "hackerpot_by", sum: { dataPoints: [{ attributes: [{ key: "detector", value: { stringValue: 'a"b\\c\n' } }], asDouble: 3 }] } });
    expect(metrics[1]).toMatchObject({ histogram: { dataPoints: [{ count: "6", sum: 20, bucketCounts: ["2", "3", "1"], explicitBounds: [1, 5] }] } });
    expect(metrics[2]).toMatchObject({ gauge: { dataPoints: [{ asDouble: 7 }] } });
  });

  it("reads OTEL_EXPORTER_OTLP_HEADERS", () => {
    expect(parseOtlpHeaders("api-key=a%20b, x=1,bad,=v")).toEqual({ "api-key": "a b", x: "1" });
  });
});

describe("sink counters on /metrics", () => {
  it("renders sent, dropped by reason, and queued per sink", () => {
    const text = new IncidentCounters().render(undefined, undefined, undefined, { sinks: { splunk: { sent: 5, dropped: 2, failed: 1, queued: 3 }, syslog: { dropped: 4 } } });
    expect(text).toContain('hackerpot_sink_sent_total{sink="splunk"} 5');
    expect(text).toContain('hackerpot_sink_dropped_total{sink="splunk",reason="queue_full"} 2');
    expect(text).toContain('hackerpot_sink_dropped_total{sink="splunk",reason="failed"} 1');
    expect(text).toContain('hackerpot_sink_dropped_total{sink="syslog",reason="queue_full"} 4');
    expect(text).toContain('hackerpot_sink_queued{sink="splunk"} 3');
  });
});

describe("SyslogSink with the SIEM formats", () => {
  async function receive(format: "ecs" | "leef" | "ocsf", path: string): Promise<string> {
    const dgram = await import("node:dgram");
    const socket = dgram.createSocket("udp4");
    await new Promise<void>((resolve) => socket.bind(0, "127.0.0.1", () => resolve()));
    const message = new Promise<string>((resolve) => socket.once("message", (msg) => resolve(msg.toString("utf8"))));
    const sink = new SyslogSink({ host: "127.0.0.1", port: socket.address().port, format, maxBytes: 2048 });
    sink.send(hit({ path, headers: { "user-agent": "€".repeat(3000) } }));
    const text = await message;
    await sink.close();
    socket.close();
    return text;
  }

  it("keeps an oversized ECS or OCSF incident a valid JSON document inside max_bytes", async () => {
    for (const format of ["ecs", "ocsf"] as const) {
      const text = await receive(format, `/${"a".repeat(50_000)}\r\nforged`);
      expect(Buffer.byteLength(text)).toBeLessThanOrEqual(2048);
      expect(() => JSON.parse(text.slice(text.indexOf("hackerpot: ") + "hackerpot: ".length))).not.toThrow();
    }
  });

  it("ships LEEF inside the envelope", async () => {
    const text = await receive("leef", "/x");
    expect(text).toMatch(/hackerpot: LEEF:2\.0\|OSQD\|HackerPot\|/);
  });
});
