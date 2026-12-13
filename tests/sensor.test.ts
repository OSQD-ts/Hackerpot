import { describe, expect, it } from "vitest";
import { ConfigError, applyEnvOverrides, buildHoneypotConfig, buildSensorStamp, createSshHoneypot, dashboardSourceKeyEnv, defaultConfig, parseConfigText, planReload } from "../src/config/index.js";
import { HoneypotEngine } from "../src/core.js";
import { SensorStatus, canonicalConfig, configHash, defaultSensorId, describeSensor, sensorStamp, MAX_SENSOR_TAGS } from "../src/sensor.js";
import { MemoryStore } from "../src/stores/index.js";
import { facts } from "./helpers.js";

/**
 * Sensor identity: what a fleet uses to tell its honeypots apart. The stamp is the process's
 * word, never the request's, and the config hash must be a fingerprint of behaviour that no
 * secret can move or leak through.
 */

const parse = (toml: string) => parseConfigText(toml, "test.toml");

describe("the [sensor] section", () => {
  it("defaults to the hostname, no site and no tags", () => {
    const config = defaultConfig();
    expect(config.sensor).toEqual({ id: "", site: "", tags: [], tenant: "" });
    const stamp = buildSensorStamp(config);
    expect(stamp.id).toBe(defaultSensorId());
    expect(stamp).not.toHaveProperty("site");
    expect(stamp).not.toHaveProperty("tags");
  });

  it("reads id, site and tags", () => {
    const config = parse('[sensor]\nid = "web-1"\nsite = "eu-west"\ntags = ["edge", "canary"]\n');
    expect(buildSensorStamp(config)).toEqual({ id: "web-1", site: "eu-west", tags: ["edge", "canary"] });
  });

  it("refuses names with characters that would need escaping downstream", () => {
    expect(() => parse('[sensor]\nid = "web 1"\n')).toThrow(/\[sensor\.id\]/);
    expect(() => parse('[sensor]\nsite = "eu\\nwest"\n')).toThrow(/\[sensor\.site\]/);
    expect(() => parse(`[sensor]\nid = "${"a".repeat(65)}"\n`)).toThrow(/longer than 64/);
  });

  it("bounds the tag list, because every tag is copied onto every incident", () => {
    const many = Array.from({ length: MAX_SENSOR_TAGS + 1 }, (_, i) => `"t${i}"`).join(", ");
    expect(() => parse(`[sensor]\ntags = [${many}]\n`)).toThrow(/at most 16/);
    expect(() => parse('[sensor]\ntags = ["edge", "edge"]\n')).toThrow(/twice/);
    expect(() => parse(`[sensor]\ntags = ["${"x".repeat(33)}"]\n`)).toThrow(/longer than 32/);
  });

  it("rejects an unknown key", () => {
    expect(() => parse('[sensor]\nname = "web-1"\n')).toThrow(/unknown key/);
  });

  it("takes SENSOR_ID, SENSOR_SITE and SENSOR_TAGS from the environment, through the same rules", () => {
    const config = applyEnvOverrides(defaultConfig(), { SENSOR_ID: "web-2", SENSOR_SITE: "us-east", SENSOR_TAGS: "edge, dmz" });
    expect(config.sensor).toEqual({ id: "web-2", site: "us-east", tags: ["edge", "dmz"], tenant: "" });
    expect(() => applyEnvOverrides(defaultConfig(), { SENSOR_ID: "bad id" })).toThrow(ConfigError);
    expect(() => applyEnvOverrides(defaultConfig(), { SENSOR_TAGS: "a,a" })).toThrow(/SENSOR_TAGS/);
  });

  it("needs a restart to change, and says why", () => {
    const plan = planReload(defaultConfig(), parse('[sensor]\nid = "renamed"\n'));
    expect(plan.requiresRestart.map((entry) => entry.key)).toEqual(["sensor"]);
  });
});

describe("the default sensor id", () => {
  it("is the hostname cut to what an id may hold", () => {
    expect(defaultSensorId("web-1.example.internal")).toBe("web-1.example.internal");
    expect(defaultSensorId("weird host!")).toBe("weird-host-");
    expect(defaultSensorId("-leading")).toBe("leading");
    expect(defaultSensorId("x".repeat(100))).toHaveLength(64);
    expect(defaultSensorId("")).toBe("hackerpot");
  });

  it("is frozen once built, so one shared stamp cannot be changed by anyone holding a hit", () => {
    const stamp = sensorStamp({ id: "a", site: "b", tags: ["c"] });
    expect(Object.isFrozen(stamp)).toBe(true);
    expect(Object.isFrozen(stamp.tags)).toBe(true);
  });
});

describe("stamping hits", () => {
  it("stamps every hit the engine records, and nothing when no identity is given", async () => {
    const stamped = new HoneypotEngine({ store: new MemoryStore(), sensor: { id: "web-1", site: "eu" } });
    await stamped.evaluate(facts({ path: "/.env" }));
    const [hit] = await stamped.store.list();
    expect(hit?.sensor).toEqual({ id: "web-1", site: "eu" });

    const plain = new HoneypotEngine({ store: new MemoryStore() });
    await plain.evaluate(facts({ path: "/.env" }));
    expect((await plain.store.list())[0]).not.toHaveProperty("sensor");
  });

  it("cannot be set by the request: a header naming another sensor changes nothing", async () => {
    const engine = new HoneypotEngine({ store: new MemoryStore(), sensor: { id: "web-1" } });
    await engine.evaluate(facts({ path: "/.env", headers: { sensor: "forged", "x-sensor-id": "forged" } }));
    expect((await engine.store.list())[0]?.sensor).toEqual({ id: "web-1" });
  });

  it("is wired from the config into the engine and the protocol listeners alike", () => {
    const config = parse('[sensor]\nid = "web-1"\n\n[ssh]\nenabled = true\nport = 0\n');
    const built = buildHoneypotConfig(config);
    expect(built.config.sensor).toEqual({ id: "web-1" });
    const ssh = createSshHoneypot(config, built.store, () => undefined);
    // The same frozen object: every listener built from one config shares one stamp.
    expect((ssh as unknown as { opts: { sensor: unknown } }).opts.sensor).toBe(built.config.sensor);
  });
});

describe("the config hash", () => {
  const base = `[management]\napi_keys = ["first-key-0123456789"]\n\n[[webhooks]]\nurl = "https://hooks.slack.com/services/T0/B0/SECRETPATH"\nsecret = "hmac-one"\n\n[store.redis]\nenabled = true\nurl = "redis://:hunter2@cache:6379/0"\n\n[markers]\nenabled = true\nsecret = "marker-secret-0123456789abcdef"\n`;

  it("is the same for the same configuration, whatever the file path or sensor identity", () => {
    const a = parseConfigText(`[sensor]\nid = "a"\nsite = "eu"\n\n${base}`, "/etc/a.toml");
    const b = parseConfigText(`[sensor]\nid = "b"\nsite = "us"\ntags = ["x"]\n\n${base}`, "/srv/b.toml");
    expect(configHash(a)).toBe(configHash(b));
    expect(configHash(a)).toMatch(/^[0-9a-f]{64}$/);
  });

  it("does not move when only secrets differ", () => {
    const other = base
      .replace("first-key-0123456789", "other-key-9876543210")
      .replace("hmac-one", "hmac-two")
      .replace("hunter2", "letmein")
      .replace("SECRETPATH", "OTHERPATH")
      .replace("marker-secret-0123456789abcdef", "another-secret-0123456789abcdef");
    expect(configHash(parse(other))).toBe(configHash(parse(base)));
  });

  it("never contains a secret in the rendering it digests", () => {
    const text = canonicalConfig(parse(`${base}\n[service_tokens.tokens]\nmonitor = "service-token-0123456789"\n\n[detectors.honeytoken]\nenabled = true\n[[detectors.honeytoken.tokens]]\nvalue = "AKIAHONEYTOKEN000000"\nlabel = "aws"\n`));
    for (const secret of ["first-key-0123456789", "hmac-one", "hunter2", "SECRETPATH", "marker-secret", "service-token-0123456789", "AKIAHONEYTOKEN000000"]) {
      expect(text).not.toContain(secret);
    }
    // Hosts survive, so two sensors pointed at different backends do differ.
    expect(text).toContain("redis://cache:6379");
    expect(text).toContain("https://hooks.slack.com");
  });

  it("moves when behaviour changes", () => {
    expect(configHash(parse("[policy]\nblock_threshold = 99\n"))).not.toBe(configHash(defaultConfig()));
    expect(configHash(parse('[store.redis]\nenabled = true\nurl = "redis://other:6379"\n'))).not.toBe(configHash(parse('[store.redis]\nenabled = true\nurl = "redis://cache:6379"\n')));
  });

  it("does not depend on key order in the file", () => {
    expect(configHash(parse("[policy]\nblock_threshold = 50\ntarpit_threshold = 20\n"))).toBe(configHash(parse("[policy]\ntarpit_threshold = 20\nblock_threshold = 50\n")));
  });

  it("leaves out the dashboard's instance name, which differs per machine", () => {
    expect(configHash(parse('[dashboard]\ninstance = "a"\n'))).toBe(configHash(parse('[dashboard]\ninstance = "b"\n')));
  });
});

describe("the sensor summary", () => {
  it("counts hits and downgrades, and follows reloads", () => {
    let now = Date.parse("2026-01-01T00:00:00Z");
    const config = parse('[sensor]\nid = "web-1"\nsite = "eu"\ntags = ["edge"]\n');
    const status = new SensorStatus({ stamp: buildSensorStamp(config), config, now: () => now });
    status.recordHit({});
    status.recordHit({ downgradedFrom: "block" });
    now += 90_000;
    const summary = status.summary({ listeners: [{ name: "server", address: "0.0.0.0:4004", protocol: "http" }, { name: "ssh", address: "0.0.0.0:2222", protocol: "ssh" }], stores: ["memory"], drops: 3 });
    expect(summary).toMatchObject({
      id: "web-1",
      site: "eu",
      tags: ["edge"],
      startedAt: "2026-01-01T00:00:00.000Z",
      uptimeSeconds: 90,
      configHash: configHash(config),
      protocols: ["http", "ssh"],
      stores: ["memory"],
      counters: { hits: 2, downgrades: 1, drops: 3 },
    });
    expect(summary.node).toBe(process.version);
    expect(summary).not.toHaveProperty("lastReload");

    const next = parse('[sensor]\nid = "web-1"\n\n[policy]\nblock_threshold = 77\n');
    status.recordReload({ outcome: "applied", applied: ["policy"], requiresRestart: [] }, next);
    const after = status.summary({ listeners: [], stores: [], drops: 0 });
    expect(after.lastReload).toMatchObject({ outcome: "applied", applied: ["policy"] });
    expect(after.configHash).toBe(configHash(next));
  });

  it("describes itself in one line for the startup log and the CLI", () => {
    expect(describeSensor({ id: "web-1", site: "eu", tags: ["edge", "dmz"] }, "abcdef0123456789")).toBe("sensor web-1 · site eu · tags edge,dmz · config abcdef012345");
  });
});

describe("[[dashboard.sources]]", () => {
  it("reads each source, and takes its key from the environment", () => {
    const config = parse('[[dashboard.sources]]\nname = "eu-1"\nmanagement_url = "http://10.0.0.1:9500"\n\n[[dashboard.sources]]\nname = "us_1"\nmanagement_url = "https://10.0.0.2:9500"\napi_key = "from-file"\n');
    applyEnvOverrides(config, { DASHBOARD_SOURCE_EU_1_API_KEY: "from-env" });
    expect(config.dashboard.sources).toEqual([
      { name: "eu-1", managementUrl: "http://10.0.0.1:9500", apiKey: "from-env", tenants: [] },
      { name: "us_1", managementUrl: "https://10.0.0.2:9500", apiKey: "from-file", tenants: [] },
    ]);
    expect(dashboardSourceKeyEnv("eu-1")).toBe("DASHBOARD_SOURCE_EU_1_API_KEY");
  });

  it("refuses a duplicate name, a bad name and a non-http URL", () => {
    expect(() => parse('[[dashboard.sources]]\nname = "a"\nmanagement_url = "http://x"\n[[dashboard.sources]]\nname = "a"\nmanagement_url = "http://y"\n')).toThrow(/more than one source/);
    expect(() => parse('[[dashboard.sources]]\nname = "Eu 1"\nmanagement_url = "http://x"\n')).toThrow(/lowercase/);
    expect(() => parse('[[dashboard.sources]]\nname = "a"\nmanagement_url = "ftp://x"\n')).toThrow(/http\(s\)/);
  });

  it("bounds the timeout and the concurrency", () => {
    expect(() => parse("[dashboard]\nsource_timeout_ms = 0\n")).toThrow(/source_timeout_ms/);
    expect(() => parse("[dashboard]\nsource_timeout_ms = 600000\n")).toThrow(/source_timeout_ms/);
    expect(() => parse("[dashboard]\nmax_concurrent_sources = 99\n")).toThrow(/max_concurrent_sources/);
  });
});
