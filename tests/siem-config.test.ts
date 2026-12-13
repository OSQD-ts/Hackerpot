import { describe, expect, it } from "vitest";
import { ConfigError, applyEnvOverrides, createKafkaSink, createOtelExporter, createSplunkSink, defaultConfig, describeConfig, parseConfig, planReload } from "../src/index.js";

/** `[splunk]`, `[kafka]`, `[otel]`, the new syslog and log formats, and `[store.elastic] schema`. */

const env = (config: ReturnType<typeof parseConfig>, vars: Record<string, string>) => applyEnvOverrides(config, vars);

describe("the SIEM sink sections", () => {
  it("are all off by default", () => {
    const config = defaultConfig();
    expect([config.splunk.enabled, config.kafka.enabled, config.otel.enabled]).toEqual([false, false, false]);
    expect(config.store.elastic.schema).toBe("native");
    expect(createSplunkSink(config)).toBeUndefined();
    expect(createKafkaSink(config)).toBeUndefined();
    expect(createOtelExporter(config)).toBeUndefined();
  });

  it("turn on when their destination is set", () => {
    const config = parseConfig({ splunk: { url: "https://splunk:8088", token: "t" }, kafka: { brokers: ["k:9092"] }, otel: { endpoint: "http://otel:4318" } }, "<test>");
    expect([config.splunk.enabled, config.kafka.enabled, config.otel.enabled]).toEqual([true, true, true]);
    expect(createSplunkSink(config)?.id).toBe("splunk");
    expect(createKafkaSink(config)?.id).toBe("kafka");
    expect(createOtelExporter(config)?.id).toBe("otel");
  });

  it("refuse a Splunk sink without a token, and take one from SPLUNK_HEC_TOKEN", () => {
    const config = parseConfig({ splunk: { url: "https://splunk:8088" } }, "<test>");
    expect(() => env(config, {})).toThrow(/SPLUNK_HEC_TOKEN/);
    expect(env(parseConfig({ splunk: { url: "https://splunk:8088" } }, "<test>"), { SPLUNK_HEC_TOKEN: "abc" }).splunk.token).toBe("abc");
  });

  it("validate what would otherwise fail at the first event", () => {
    expect(() => parseConfig({ splunk: { url: "splunk:8088" } }, "<test>")).toThrow(ConfigError);
    expect(() => parseConfig({ kafka: { brokers: ["no-port"] } }, "<test>")).toThrow(/not host:port/);
    expect(() => parseConfig({ kafka: { brokers: ["k:9092"], acks: 2 } }, "<test>")).toThrow(/acks/);
    expect(() => parseConfig({ kafka: { brokers: ["k:9092"], batch_size: 10, max_queued: 5 } }, "<test>")).toThrow(/batch can never fill/);
    expect(() => parseConfig({ kafka: { sasl: { mechanism: "plain" } } }, "<test>")).toThrow(/username/);
    expect(() => parseConfig({ otel: { endpoint: "http://o:4318", logs: false, metrics: false } }, "<test>")).toThrow(/export nothing/);
    expect(() => parseConfig({ otel: { interval_ms: 10 } }, "<test>")).toThrow(/interval_ms/);
    expect(() => parseConfig({ splunk: { nope: 1 } }, "<test>")).toThrow(ConfigError);
  });

  it("require a SASL password, from the file or KAFKA_SASL_PASSWORD", () => {
    const raw = { kafka: { brokers: ["k:9092"], sasl: { mechanism: "scram-sha-256", username: "u" } } };
    expect(() => env(parseConfig(raw, "<test>"), {})).toThrow(/KAFKA_SASL_PASSWORD/);
    expect(env(parseConfig(raw, "<test>"), { KAFKA_SASL_PASSWORD: "p" }).kafka.sasl.password).toBe("p");
    expect(parseConfig({ kafka: { acks: -1 } }, "<test>").kafka.acks).toBe(-1);
  });

  it("take the OTLP endpoint and headers from the standard variables as fallbacks only", () => {
    // Never switched on by the environment alone: a container can carry these for another process.
    const off = env(defaultConfig(), { OTEL_EXPORTER_OTLP_ENDPOINT: "http://otel:4318" });
    expect(off.otel.enabled).toBe(false);
    const on = env(parseConfig({ otel: { enabled: true } }, "<test>"), { OTEL_EXPORTER_OTLP_ENDPOINT: "http://otel:4318", OTEL_EXPORTER_OTLP_HEADERS: "api-key=s3cr%3Dt" });
    expect(on.otel.endpoint).toBe("http://otel:4318");
    expect(on.otel.headers).toEqual({ "api-key": "s3cr=t" });
    // The file wins over the fallback.
    const file = env(parseConfig({ otel: { endpoint: "http://file:4318", headers: { a: "b" } } }, "<test>"), { OTEL_EXPORTER_OTLP_ENDPOINT: "http://env:4318", OTEL_EXPORTER_OTLP_HEADERS: "c=d" });
    expect(file.otel.endpoint).toBe("http://file:4318");
    expect(file.otel.headers).toEqual({ a: "b" });
    expect(() => env(parseConfig({ otel: { enabled: true } }, "<test>"), {})).toThrow(/OTEL_EXPORTER_OTLP_ENDPOINT/);
  });

  it("never print their secrets", () => {
    const config = parseConfig({ splunk: { url: "https://splunk:8088", token: "hec-secret" }, kafka: { sasl: { mechanism: "plain", username: "u", password: "kafka-secret" } }, otel: { headers: { "x-api-key": "otel-secret" } } }, "<test>");
    const printed = describeConfig(config);
    for (const secret of ["hec-secret", "kafka-secret", "otel-secret"]) expect(printed).not.toContain(secret);
  });

  it("need a restart to change, by name", () => {
    const next = parseConfig({ splunk: { url: "https://splunk:8088", token: "t" } }, "<test>");
    expect(planReload(defaultConfig(), next).requiresRestart.map((r) => r.key)).toEqual(["splunk"]);
  });

  it("refuse a CA bundle that cannot be read, naming the key", () => {
    const config = parseConfig({ splunk: { url: "https://splunk:8088", token: "t", ca: "/nonexistent/ca.pem" } }, "<test>");
    expect(() => createSplunkSink(config)).toThrow(/\[splunk\] ca: cannot read the CA bundle/);
  });
});

describe("the new formats in existing sections", () => {
  it("accept ecs, leef and ocsf for syslog, and refuse a JSON format below its byte floor", () => {
    expect(parseConfig({ syslog: { host: "s", format: "leef" } }, "<test>").syslog.format).toBe("leef");
    expect(() => parseConfig({ syslog: { host: "s", format: "ecs" } }, "<test>")).toThrow(/at least 2048/);
    expect(parseConfig({ syslog: { host: "s", format: "ocsf", max_bytes: 4096, protocol: "tcp" } }, "<test>").syslog.format).toBe("ocsf");
  });

  it("accept ecs as a log format, from the file or LOG_FORMAT", () => {
    expect(parseConfig({ logging: { format: "ecs" } }, "<test>").logging.format).toBe("ecs");
    expect(env(defaultConfig(), { LOG_FORMAT: "ECS" }).logging.format).toBe("ecs");
  });

  it("accept an ECS schema for the elastic store", () => {
    expect(parseConfig({ store: { elastic: { node: "http://es:9200", schema: "ecs" } } }, "<test>").store.elastic.schema).toBe("ecs");
    expect(() => parseConfig({ store: { elastic: { schema: "otel" } } }, "<test>")).toThrow(ConfigError);
  });
});
