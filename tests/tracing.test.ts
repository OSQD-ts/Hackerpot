import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { HoneypotEngine } from "../src/core.js";
import type { Detector } from "../src/detectors/types.js";
import { ManagementServer } from "../src/management/server.js";
import { BatchQueue } from "../src/notify/batch.js";
import { OtlpExporter } from "../src/notify/otel.js";
import { type FinishedSpan, MAX_SPANS_PER_TRACE, Tracer, formatTraceparent, otlpSpan, parseTraceparent } from "../src/notify/trace.js";
import { deliverySpans } from "../src/config/build.js";
import { honeytokenDetector } from "../src/detectors/honeytoken.js";
import { MemoryHoneytokenRegistry, generateHoneytoken } from "../src/honeytokens/index.js";
import { parseConfigText } from "../src/index.js";
import { MemoryStore } from "../src/stores/index.js";
import type { HitStore } from "../src/types.js";

/**
 * Traces without the SDK: the span tree one evaluation records, the sampling rule (proof always,
 * the rest at a ratio), the refusal to adopt an attacker's `traceparent`, and the OTLP/JSON
 * payload a real collector receives.
 */

const discard: HitStore = { record: () => undefined, list: () => [], scoreFor: () => 0 };
const CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36";
const BROWSER_HEADERS = { host: "shop.example", "user-agent": CHROME, accept: "text/html,*/*", "accept-language": "en-US", "accept-encoding": "gzip" };
const FOREIGN = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

const proofDetector: Detector = {
  id: "proof-test",
  inspect: (ctx) => (ctx.path === "/proof" ? { detector: "proof-test", summary: "touched a honeytoken", score: 5, certain: true } : undefined),
};

function engineWith(tracer: Tracer, extra: Partial<ConstructorParameters<typeof HoneypotEngine>[0]> = {}): HoneypotEngine {
  return new HoneypotEngine({ enricher: null, store: discard, activityWindowMs: 1, tracer, extraDetectors: [proofDetector], ...extra });
}

function collectingTracer(options: Partial<ConstructorParameters<typeof Tracer>[0]> = {}): { tracer: Tracer; traces: FinishedSpan[][] } {
  const traces: FinishedSpan[][] = [];
  return { tracer: new Tracer({ exporter: (spans) => traces.push(spans), sampleRatio: 1, ...options }), traces };
}

const servers: Array<{ close: () => unknown }> = [];
afterEach(async () => {
  for (const server of servers.splice(0)) await server.close();
});

describe("traceparent", () => {
  it("parses a well-formed header and refuses everything else", () => {
    expect(parseTraceparent(FOREIGN)).toEqual({ traceId: "4bf92f3577b34da6a3ce929d0e0e4736", spanId: "00f067aa0ba902b7", sampled: true });
    expect(parseTraceparent(["00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"])?.sampled).toBe(false);
    for (const bad of [
      undefined,
      "",
      "garbage",
      "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
      "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
      "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
      "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
      `${FOREIGN}-extra`,
      `00-${"a".repeat(300)}`,
    ]) {
      expect(parseTraceparent(bad)).toBeUndefined();
    }
    expect(formatTraceparent({ traceId: "4bf92f3577b34da6a3ce929d0e0e4736", spanId: "00f067aa0ba902b7", sampled: true })).toBe(FOREIGN);
  });
});

describe("the span tree of one evaluation", () => {
  it("records detectors, policy and action under one root, with the outcome on the root", async () => {
    const { tracer, traces } = collectingTracer();
    const engine = engineWith(tracer);
    await engine.evaluate({ method: "GET", path: "/.env", query: {}, headers: { "user-agent": "curl/8.0" }, ip: "203.0.113.9" });
    expect(traces).toHaveLength(1);
    const spans = traces[0]!;
    const root = spans[0]!;
    expect(root.name).toBe("hackerpot.request");
    expect(root.parentSpanId).toBeUndefined();
    expect(spans.map((span) => span.name)).toEqual(["hackerpot.request", "hackerpot.detectors", "hackerpot.policy", "hackerpot.action"]);
    for (const child of spans.slice(1)) {
      expect(child.parentSpanId).toBe(root.spanId);
      expect(child.traceId).toBe(root.traceId);
      expect(child.startMs).toBeGreaterThanOrEqual(root.startMs);
      expect(child.endMs).toBeLessThanOrEqual(root.endMs);
    }
    expect(root.attributes["client.address"]).toBe("203.0.113.9");
    expect(root.attributes["url.path"]).toBe("/.env");
    expect(typeof root.attributes["hackerpot.response"]).toBe("string");
    expect(root.attributes["hackerpot.detectors"]).toEqual(expect.arrayContaining(["decoy-path"]));
    expect(root.attributes["hackerpot.downgraded"]).toBe(false);
    expect(spans[1]!.attributes["hackerpot.detectors.fired"]).toEqual(expect.arrayContaining(["decoy-path"]));
    expect(spans[2]!.attributes["hackerpot.policy.rule"]).toBeDefined();
    expect(root.traceId).toMatch(/^[0-9a-f]{32}$/);
    expect(root.spanId).toMatch(/^[0-9a-f]{16}$/);
  });

  it("masks honeytoken material in the root's url.path, as the stored hit does", async () => {
    const registry = new MemoryHoneytokenRegistry();
    const made = generateHoneytoken({ kind: "url", location: "wiki", publicUrl: "https://shop.example" });
    await registry.add(made.record);
    const { tracer, traces } = collectingTracer();
    const engine = engineWith(tracer, { honeytokens: registry, detectors: [honeytokenDetector({ tokens: [], registry, registryScore: 15 })] });
    const path = new URL(made.material["url"]!).pathname;
    const secret = path.split("/").pop()!;
    await engine.evaluate({ method: "GET", path, query: {}, headers: { "user-agent": "curl/8.0" }, ip: "203.0.113.9" });
    await engine.evaluate({ method: "GET", path: `/x/${secret}`, query: {}, headers: { "user-agent": "curl/8.0" }, ip: "203.0.113.9" });
    expect(traces.length).toBeGreaterThan(0);
    expect(JSON.stringify(traces)).not.toContain(secret);
  });

  it("adds a guard span where the proof guard applies, saying whether it downgraded", async () => {
    const { tracer, traces } = collectingTracer();
    const engine = engineWith(tracer, { policy: () => "block" });
    await engine.evaluate({ method: "GET", path: "/.env", query: {}, headers: { "user-agent": "curl/8.0" }, ip: "203.0.113.9" }, { blockRequiresProof: true });
    const guard = traces[0]!.find((span) => span.name === "hackerpot.guard");
    expect(guard?.attributes).toMatchObject({ "hackerpot.downgraded": true, "hackerpot.downgraded_from": "block" });
    expect(traces[0]![0]!.attributes["hackerpot.downgraded"]).toBe(true);
  });

  it("records only the root and detectors for a clean request, and nothing for a deferred pass", async () => {
    const { tracer, traces } = collectingTracer();
    const engine = engineWith(tracer);
    await engine.evaluate({ method: "GET", path: "/", query: {}, headers: BROWSER_HEADERS, ip: "198.51.100.4" });
    expect(traces.map((spans) => spans.map((span) => span.name))).toEqual([["hackerpot.request", "hackerpot.detectors"]]);
    // The middleware's first pass defers a flagged request; the second pass is the one traced.
    await engine.evaluate({ method: "GET", path: "/.env", query: {}, headers: { "user-agent": "curl/8.0" }, ip: "198.51.100.5" }, { recordHit: false });
    expect(traces).toHaveLength(1);
    // A dry run is not traffic.
    await engine.evaluate({ method: "GET", path: "/.env", query: {}, headers: { "user-agent": "curl/8.0" }, ip: "198.51.100.6" }, { audit: false });
    expect(traces).toHaveLength(1);
  });
});

describe("sampling", () => {
  it("keeps every proof incident and drops ordinary traffic at ratio 0", async () => {
    const { tracer, traces } = collectingTracer({ sampleRatio: 0 });
    const engine = engineWith(tracer);
    for (let i = 0; i < 20; i += 1) await engine.evaluate({ method: "GET", path: "/.env", query: {}, headers: { "user-agent": "curl/8.0" }, ip: `198.51.100.${i}` });
    await engine.evaluate({ method: "GET", path: "/", query: {}, headers: BROWSER_HEADERS, ip: "198.51.100.30" });
    expect(traces).toHaveLength(0);
    await engine.evaluate({ method: "GET", path: "/proof", query: {}, headers: BROWSER_HEADERS, ip: "198.51.100.31" });
    expect(traces).toHaveLength(1);
    expect(traces[0]![0]!.attributes["hackerpot.proof"]).toBe(true);
    expect(tracer.stats()).toMatchObject({ traces: 22, sampled: 1 });
  });

  it("keeps ordinary traffic at the configured ratio", async () => {
    let n = 0;
    // A deterministic stand-in for Math.random: 0.00, 0.01, … 0.99, so exactly a quarter fall under 0.25.
    const { tracer, traces } = collectingTracer({ sampleRatio: 0.25, random: () => (n++ % 100) / 100 });
    const engine = engineWith(tracer);
    for (let i = 0; i < 100; i += 1) await engine.evaluate({ method: "GET", path: "/", query: {}, headers: BROWSER_HEADERS, ip: "198.51.100.40" });
    expect(traces).toHaveLength(25);
  });

  it("refuses a ratio outside 0 to 1", () => {
    expect(() => new Tracer({ exporter: () => undefined, sampleRatio: 1.5 })).toThrow(/between 0 and 1/);
    expect(() => new Tracer({ exporter: () => undefined, sampleRatio: Number.NaN })).toThrow(/between 0 and 1/);
  });

  it("bounds the spans one recording keeps", () => {
    const { tracer, traces } = collectingTracer();
    const trace = tracer.begin("root");
    for (let i = 0; i < MAX_SPANS_PER_TRACE + 10; i += 1) trace.end(trace.child(`c${i}`));
    trace.finish();
    expect(traces[0]).toHaveLength(MAX_SPANS_PER_TRACE);
    expect(tracer.stats().spansDropped).toBe(11);
  });
});

describe("an incoming traceparent", () => {
  it("is never adopted from honeypot traffic: a new trace, the header kept as an attribute", async () => {
    const { tracer, traces } = collectingTracer();
    const engine = engineWith(tracer);
    await engine.evaluate({ method: "GET", path: "/.env", query: {}, headers: { "user-agent": "curl/8.0", traceparent: FOREIGN }, ip: "203.0.113.9" });
    const root = traces[0]![0]!;
    expect(root.traceId).not.toBe("4bf92f3577b34da6a3ce929d0e0e4736");
    expect(root.parentSpanId).toBeUndefined();
    expect(root.attributes["hackerpot.trace.incoming"]).toBe(FOREIGN);
  });

  it("ignores a malformed header rather than recording attacker text", async () => {
    const { tracer, traces } = collectingTracer();
    const engine = engineWith(tracer);
    await engine.evaluate({ method: "GET", path: "/.env", query: {}, headers: { "user-agent": "curl/8.0", traceparent: "<script>alert(1)</script>" }, ip: "203.0.113.9" });
    expect(traces[0]![0]!.attributes["hackerpot.trace.incoming"]).toBeUndefined();
  });

  it("continues from a trusted source, and honours its sampled flag at ratio 0", async () => {
    const { tracer, traces } = collectingTracer({ sampleRatio: 0, trustedSources: ["10.0.0.0/8"] });
    const engine = engineWith(tracer);
    await engine.evaluate({ method: "GET", path: "/", query: {}, headers: { ...BROWSER_HEADERS, traceparent: FOREIGN }, ip: "10.1.2.3" });
    const root = traces[0]![0]!;
    expect(root.traceId).toBe("4bf92f3577b34da6a3ce929d0e0e4736");
    expect(root.parentSpanId).toBe("00f067aa0ba902b7");
    // The same header from outside the range is a stranger's.
    await engine.evaluate({ method: "GET", path: "/", query: {}, headers: { ...BROWSER_HEADERS, traceparent: FOREIGN }, ip: "203.0.113.50" });
    expect(traces).toHaveLength(1);
  });

  it("is continued by the management API only for an authenticated request", async () => {
    const { tracer, traces } = collectingTracer();
    const server = new ManagementServer({ store: new MemoryStore(), host: "127.0.0.1", port: 0, apiKeys: ["secret-key"], tracer });
    servers.push(server);
    await server.listen();
    const port = (server.address() as AddressInfo).port;
    const get = (path: string, headers: Record<string, string>) =>
      new Promise<number>((resolve, reject) => {
        http.get({ host: "127.0.0.1", port, path, headers }, (res) => {
          res.resume();
          res.on("end", () => resolve(res.statusCode ?? 0));
        }).on("error", reject);
      });
    expect(await get("/stats", { authorization: "Bearer secret-key", traceparent: FOREIGN })).toBe(200);
    expect(await get("/stats", { authorization: "Bearer wrong", traceparent: FOREIGN })).toBe(401);
    expect(await get("/health", { traceparent: FOREIGN })).toBe(200);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(traces).toHaveLength(2);
    const [admitted, refused] = traces.map((spans) => spans[0]!);
    expect(admitted!.traceId).toBe("4bf92f3577b34da6a3ce929d0e0e4736");
    expect(admitted!.parentSpanId).toBe("00f067aa0ba902b7");
    expect(admitted!.attributes).toMatchObject({ "hackerpot.management.key": "api_keys[0]", "http.response.status_code": 200, "url.path": "/stats" });
    expect(refused!.traceId).not.toBe("4bf92f3577b34da6a3ce929d0e0e4736");
    expect(refused!.attributes["hackerpot.trace.incoming"]).toBe(FOREIGN);
    expect(refused!.attributes["hackerpot.management.key"]).toBeUndefined();
  });
});

describe("off", () => {
  it("leaves evaluation unchanged when no tracer is given", async () => {
    const engine = new HoneypotEngine({ enricher: null, store: discard, activityWindowMs: 1 });
    expect(engine.tracer).toBeUndefined();
    const result = await engine.evaluate({ method: "GET", path: "/.env", query: {}, headers: { "user-agent": "curl/8.0", traceparent: FOREIGN }, ip: "203.0.113.9" });
    expect(result.detections.length).toBeGreaterThan(0);
  });
});

describe("sink delivery spans", () => {
  it("records each batch attempt, keeping failures even at ratio 0", async () => {
    const { tracer, traces } = collectingTracer({ sampleRatio: 0 });
    let fail = true;
    const queue = new BatchQueue<number>({
      name: "splunk",
      batchSize: 2,
      flushMs: 1,
      maxRetries: 2,
      backoffMs: 1,
      send: async () => {
        if (fail) {
          fail = false;
          throw new Error("collector refused");
        }
      },
      onDelivery: deliverySpans(tracer)!,
    });
    queue.push(1);
    queue.push(2);
    for (let i = 0; i < 100 && queue.snapshot().sent < 2; i += 1) await new Promise((resolve) => setTimeout(resolve, 5));
    expect(queue.snapshot().sent).toBe(2);
    // The failed attempt is kept; the successful retry is ordinary and sampled out at ratio 0.
    expect(traces).toHaveLength(1);
    expect(traces[0]![0]).toMatchObject({ name: "hackerpot.sink.deliver", kind: 3, error: "collector refused" });
    expect(traces[0]![0]!.attributes).toMatchObject({ "hackerpot.sink": "splunk", "hackerpot.sink.batch_size": 2, "hackerpot.sink.attempt": 1, "hackerpot.sink.outcome": "retry" });
    expect(tracer.stats().traces).toBe(2);
  });
});

describe("OTLP trace export", () => {
  it("posts spans to /v1/traces in the OTLP/JSON shape", async () => {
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
    servers.push({ close: () => new Promise<void>((resolve) => collector.close(() => resolve())) });
    await new Promise<void>((resolve) => collector.listen(0, "127.0.0.1", () => resolve()));
    const exporter = new OtlpExporter({ endpoint: `http://127.0.0.1:${(collector.address() as AddressInfo).port}`, logs: false, metrics: false, traces: true, flushMs: 10 });
    const tracer = new Tracer({ exporter: (spans) => exporter.exportSpans(spans), sampleRatio: 1 });
    const engine = engineWith(tracer);
    await engine.evaluate({ method: "GET", path: "/.env", query: {}, headers: { "user-agent": "curl/8.0" }, ip: "203.0.113.9" });
    await exporter.close();
    expect(received.map((r) => r.url)).toEqual(["/v1/traces"]);
    const payload = JSON.parse(received[0]!.body) as {
      resourceSpans: Array<{ resource: { attributes: Array<{ key: string; value: { stringValue?: string } }> }; scopeSpans: Array<{ scope: { name: string }; spans: Array<Record<string, unknown>> }> }>;
    };
    const resource = payload.resourceSpans[0]!;
    expect(resource.resource.attributes.find((a) => a.key === "service.name")?.value.stringValue).toBe("hackerpot");
    const spans = resource.scopeSpans[0]!.spans;
    expect(resource.scopeSpans[0]!.scope.name).toBe("hackerpot");
    expect(spans.map((span) => span["name"])).toEqual(["hackerpot.request", "hackerpot.detectors", "hackerpot.policy", "hackerpot.action"]);
    const root = spans[0]!;
    expect(root["traceId"]).toMatch(/^[0-9a-f]{32}$/);
    expect(root["kind"]).toBe(2);
    expect(root["startTimeUnixNano"]).toMatch(/^\d{19}$/);
    expect(BigInt(root["endTimeUnixNano"] as string) >= BigInt(root["startTimeUnixNano"] as string)).toBe(true);
    expect(root["status"]).toEqual({ code: 0 });
    expect(spans[1]!["parentSpanId"]).toBe(root["spanId"]);
    expect(exporter.traceStats()).toMatchObject({ sent: 4, dropped: 0 });
  });

  it("is a no-op with traces off, and marks a failed span with status 2", () => {
    const exporter = new OtlpExporter({ endpoint: "http://127.0.0.1:9", logs: false, metrics: false });
    expect(exporter.tracing).toBe(false);
    exporter.exportSpans([{ traceId: "a".repeat(32), spanId: "b".repeat(16), name: "x", kind: 1, startMs: 1, endMs: 2, attributes: {} }]);
    expect(exporter.traceStats()).toBeUndefined();
    const span = otlpSpan({ traceId: "a".repeat(32), spanId: "b".repeat(16), name: "x", kind: 1, startMs: 1_700_000_000_000.5, endMs: 1_700_000_000_001.25, attributes: { n: 1, f: 0.5, b: true, s: "x", a: ["y"] }, error: "boom" });
    expect(span["status"]).toEqual({ code: 2, message: "boom" });
    expect(span["startTimeUnixNano"]).toBe("1700000000000500000");
    expect(span["endTimeUnixNano"]).toBe("1700000000001250000");
    expect(span["attributes"]).toEqual([
      { key: "n", value: { intValue: "1" } },
      { key: "f", value: { doubleValue: 0.5 } },
      { key: "b", value: { boolValue: true } },
      { key: "s", value: { stringValue: "x" } },
      { key: "a", value: { arrayValue: { values: [{ stringValue: "y" }] } } },
    ]);
  });
});

describe("[otel] trace keys", () => {
  it("are off by default and validated", () => {
    const config = parseConfigText("", "test.toml");
    expect(config.otel).toMatchObject({ traces: false, traceSampleRatio: 0.05, trustTraceparentFrom: [] });
    const on = parseConfigText('[otel]\nendpoint = "http://c:4318"\nlogs = false\nmetrics = false\ntraces = true\ntrace_sample_ratio = 0.5\ntrust_traceparent_from = ["10.0.0.0/8"]', "test.toml");
    expect(on.otel).toMatchObject({ enabled: true, traces: true, traceSampleRatio: 0.5, trustTraceparentFrom: ["10.0.0.0/8"] });
    expect(() => parseConfigText('[otel]\ntrace_sample_ratio = 2', "test.toml")).toThrow(/trace_sample_ratio/);
    expect(() => parseConfigText('[otel]\ntrust_traceparent_from = ["not-an-ip"]', "test.toml")).toThrow(/trust_traceparent_from/);
    expect(() => parseConfigText('[otel]\nendpoint = "http://c:4318"\nlogs = false\nmetrics = false', "test.toml")).toThrow(/neither logs, metrics nor traces/);
  });
});

describe("protocol session spans", () => {
  it("records one span per connection with byte counts and nothing the peer typed", async () => {
    const { FtpHoneypot } = await import("../src/protocols/ftp/index.js");
    const net = await import("node:net");
    const { tracer, traces } = collectingTracer();
    const ftp = new FtpHoneypot({ host: "127.0.0.1", port: 0, tracer });
    await ftp.listen();
    servers.push(ftp);
    const port = (ftp.address() as AddressInfo).port;
    await new Promise<void>((resolve) => {
      const socket = net.connect(port, "127.0.0.1", () => socket.write("USER admin\r\nPASS hunter2\r\nQUIT\r\n"));
      socket.on("data", () => undefined);
      socket.on("close", () => resolve());
    });
    for (let i = 0; i < 40 && traces.length === 0; i += 1) await new Promise((resolve) => setTimeout(resolve, 25));
    expect(traces).toHaveLength(1);
    const span = traces[0]![0]!;
    expect(span).toMatchObject({ name: "hackerpot.session", kind: 2 });
    expect(span.attributes).toMatchObject({ "network.protocol.name": "ftp", "client.address": "127.0.0.1" });
    expect(span.attributes["network.io.received"]).toBeGreaterThan(0);
    expect(JSON.stringify(span)).not.toContain("hunter2");
  });
});
