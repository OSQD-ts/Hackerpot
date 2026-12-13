import dgram from "node:dgram";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { defaultConfig } from "../src/config/index.js";
import { renderAlert } from "../src/management/alerts.js";
import { listIncidents } from "../src/management/rest.js";
import { ManagementServer } from "../src/management/server.js";
import { cefFormat } from "../src/notify/formats.js";
import { notifyJsSink } from "../src/notify/index.js";
import { SyslogSink } from "../src/notify/syslog.js";
import { hitEvent } from "../src/service.js";
import { applyQuery, FileStore, MemoryStore } from "../src/stores/index.js";
import { formatTextLine } from "../src/internal/logfmt.js";
import type { SensorSummary } from "../src/sensor.js";
import { hit } from "./helpers.js";

/**
 * The sensor stamp has to reach every place an incident goes, or a fleet view is right on the
 * page and wrong in the SIEM. One suite per output, each asserting the stamp arrives where that
 * output's consumers look for it.
 */

const stamped = (overrides = {}) => hit({ sensor: { id: "web-1", site: "eu-west", tags: ["edge", "dmz"] }, ...overrides });

describe("the sensor stamp in the log", () => {
  it("adds sensor and site to the hit line, in JSON and in text", () => {
    const event = hitEvent(defaultConfig(), stamped());
    expect(event).toMatchObject({ kind: "hit", sensor: "web-1", site: "eu-west" });
    // `ip` stays ahead of anything the stamp adds, so a filter anchored on it is unaffected.
    const keys = Object.keys(event);
    expect(keys.indexOf("ip")).toBeLessThan(keys.indexOf("sensor"));
    expect(formatTextLine(event)).toContain("sensor=web-1");
  });

  it("adds nothing for an unstamped hit", () => {
    expect(hitEvent(defaultConfig(), hit())).not.toHaveProperty("sensor");
  });
});

describe("the sensor stamp in CEF", () => {
  it("is the reporting device, with the site and tags in custom strings", () => {
    const line = cefFormat(stamped());
    expect(line).toContain("dvchost=web-1");
    expect(line).toContain("cs2Label=site cs2=eu-west");
    expect(line).toContain("cs3Label=sensorTags cs3=edge,dmz");
    // Appended after the fields that were already there, so a byte cap trims the stamp first.
    expect(line.indexOf("rt=")).toBeLessThan(line.indexOf("dvchost="));
  });

  it("leaves an unstamped line exactly as it was", () => {
    expect(cefFormat(hit())).not.toContain("dvchost");
  });
});

describe("the sensor stamp over syslog", () => {
  let socket: dgram.Socket | undefined;
  afterEach(() => socket?.close());

  it("arrives in the JSON rendering", async () => {
    socket = dgram.createSocket("udp4");
    const received = new Promise<string>((resolve) => socket?.once("message", (message) => resolve(message.toString())));
    await new Promise<void>((resolve) => socket?.bind(0, "127.0.0.1", resolve));
    const port = (socket.address() as { port: number }).port;
    const sink = new SyslogSink({ host: "127.0.0.1", port, format: "json" });
    sink.start();
    sink.send(stamped());
    const line = await received;
    await sink.close();
    const json = JSON.parse(line.slice(line.indexOf("{")));
    expect(json).toMatchObject({ sensor: "web-1", site: "eu-west" });
  });
});

describe("the sensor stamp in alerts", () => {
  it("travels inside the native webhook payload", () => {
    const body = JSON.parse(renderAlert("hackerpot", stamped()).body);
    expect(body.incident.sensor).toEqual({ id: "web-1", site: "eu-west", tags: ["edge", "dmz"] });
  });

  it("is a short line in Slack and Discord alerts, escaped like the rest", () => {
    expect(JSON.parse(renderAlert("slack", stamped()).body).text).toContain("sensor: web-1 (eu-west)");
    // Discord's markdown escaping covers the parentheses too.
    expect(JSON.parse(renderAlert("discord", stamped()).body).content).toContain("sensor: web-1 \\(eu-west\\)");
    expect(JSON.parse(renderAlert("slack", hit()).body).text).not.toContain("sensor:");
  });

  it("reaches NotifyJS in the event data", async () => {
    const sent: unknown[] = [];
    const fetch = (async (_url: string | URL, init: { body: string }) => {
      sent.push(JSON.parse(init.body));
      return new Response(null, { status: 202 });
    }) as unknown as typeof globalThis.fetch;
    await notifyJsSink({ url: "https://hub.example.com", token: "njs_abc", fetch }).notify({ type: "hit", at: new Date().toISOString(), incident: stamped() });
    expect((sent[0] as { data: Record<string, unknown> }).data).toMatchObject({ sensor: "web-1", site: "eu-west" });
  });
});

describe("the sensor stamp in the stores and the query layer", () => {
  const dir = mkdtempSync(join(tmpdir(), "hackerpot-sensor-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  const rows = [
    hit({ id: "a", timestamp: "2026-01-01T00:00:01Z", sensor: { id: "web-1", site: "eu" } }),
    hit({ id: "b", timestamp: "2026-01-01T00:00:02Z", sensor: { id: "web-2", site: "eu" } }),
    hit({ id: "c", timestamp: "2026-01-01T00:00:03Z", sensor: { id: "web-3", site: "us" } }),
    hit({ id: "d", timestamp: "2026-01-01T00:00:04Z" }),
  ];

  it("filters by sensor and by site, and an unstamped hit matches neither", () => {
    expect(applyQuery(rows, { sensor: "web-2" }).map((h) => h.id)).toEqual(["b"]);
    expect(applyQuery(rows, { site: "eu" }).map((h) => h.id)).toEqual(["a", "b"]);
    expect(applyQuery(rows, { site: "eu", limit: 1 }).map((h) => h.id)).toEqual(["b"]);
  });

  it("persists the stamp in the file store and filters it natively", async () => {
    const path = join(dir, "hits.jsonl");
    const store = new FileStore({ path });
    for (const row of rows) await store.record(row);
    await store.close();
    expect(readFileSync(path, "utf8")).toContain('"sensor":{"id":"web-1","site":"eu"}');
    const reopened = new FileStore({ path });
    expect(reopened.query({ sensor: "web-3" }).map((h) => h.id)).toEqual(["c"]);
    await reopened.close();
  });

  it("answers ?sensor= and ?site= on the incident listing", async () => {
    const store = new MemoryStore();
    for (const row of rows) store.record(row);
    expect((await listIncidents(store, new URLSearchParams("sensor=web-1"))).map((h) => h.id)).toEqual(["a"]);
    expect((await listIncidents(store, new URLSearchParams("site=eu"))).map((h) => h.id)).toEqual(["b", "a"]);
  });
});

describe("GET /sensor on the management API", () => {
  let server: ManagementServer | undefined;
  afterEach(async () => {
    await server?.close();
    server = undefined;
  });

  async function start(options: Partial<ConstructorParameters<typeof ManagementServer>[0]> = {}): Promise<number> {
    server = new ManagementServer({ store: new MemoryStore(), host: "127.0.0.1", port: 0, apiKeys: ["secret-key"], ...options });
    await server.listen();
    return (server.address() as { port: number }).port;
  }

  it("requires the API key like every other read", async () => {
    const port = await start();
    expect((await fetch(`http://127.0.0.1:${port}/sensor`)).status).toBe(401);
  });

  it("answers from the server's own view when it was given no summary", async () => {
    const port = await start();
    server?.publish(hit({ downgradedFrom: "block" }));
    const response = await fetch(`http://127.0.0.1:${port}/sensor`, { headers: { authorization: "Bearer secret-key" } });
    expect(response.status).toBe(200);
    const { sensor } = (await response.json()) as { sensor: SensorSummary };
    expect(sensor).toMatchObject({ tags: [], configHash: "", protocols: ["http"], counters: { hits: 1, downgrades: 1, drops: 0 } });
    expect(sensor.id).toMatch(/^[A-Za-z0-9]/);
    expect(sensor.version).toMatch(/^\d+\.\d+\.\d+/);
    expect(sensor.listeners[0]).toMatchObject({ name: "management", protocol: "http" });
  });

  it("answers the summary it was given, under one named key", async () => {
    const summary: SensorSummary = {
      id: "web-1",
      site: "eu",
      tags: ["edge"],
      version: "9.9.9",
      node: "v22.0.0",
      startedAt: "2026-01-01T00:00:00.000Z",
      uptimeSeconds: 5,
      configHash: "a".repeat(64),
      listeners: [],
      protocols: [],
      stores: ["memory"],
      counters: { hits: 0, downgrades: 0, drops: 0 },
    };
    const port = await start({ sensor: () => summary });
    const body = await (await fetch(`http://127.0.0.1:${port}/sensor`, { headers: { authorization: "Bearer secret-key" } })).json();
    expect(body).toEqual({ sensor: summary });
  });
});
