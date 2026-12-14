import http from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { HoneypotEngine } from "../src/core.js";
import { IncidentCounters } from "../src/management/metrics.js";
import { ManagementServer } from "../src/management/server.js";
import { DELIVERY_BUCKETS_SECONDS, ServiceLevelCounters, renderServiceLevels } from "../src/management/service-levels.js";
import { WebhookDispatcher } from "../src/management/webhooks.js";
import { PagingSink, type PagingAdapter } from "../src/notify/paging.js";
import { MemoryStore } from "../src/stores/index.js";
import type { Incident } from "../src/management/types.js";
import { hit } from "./helpers.js";

/**
 * The series behind HackerPot's own service-level indicators: every label present at zero from
 * the first scrape, a closed label set whatever the traffic, and each one observed where the event
 * it measures actually ends — the receiver accepting a webhook, a paging service accepting the
 * first alert of a group, a management response finishing, a store write settling.
 */

const servers: http.Server[] = [];
afterEach(async () => {
  while (servers.length > 0) await new Promise<void>((resolve) => servers.pop()?.close(() => resolve()));
});

async function serve(handler: http.RequestListener): Promise<string> {
  const server = http.createServer(handler);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`;
}

const incident = (secondsAgo: number): Incident => hit({ timestamp: new Date(Date.now() - secondsAgo * 1000).toISOString(), totalScore: 50 }) as Incident;

describe("the service-level series", () => {
  it("are all present at zero before anything happened, with a fixed set of labels", () => {
    const text = renderServiceLevels(new ServiceLevelCounters().snapshot());
    for (const line of [
      'hackerpot_alert_delivery_seconds_count{channel="webhook"} 0',
      'hackerpot_alert_delivery_seconds_count{channel="paging"} 0',
      'hackerpot_alert_deliveries_total{channel="webhook",outcome="ok"} 0',
      'hackerpot_alert_deliveries_total{channel="webhook",outcome="failed"} 0',
      'hackerpot_management_request_duration_seconds_count{code="5xx"} 0',
      'hackerpot_management_request_duration_seconds_bucket{code="2xx",le="+Inf"} 0',
    ]) expect(text).toContain(line);
    expect(text).toMatch(/^# TYPE hackerpot_alert_delivery_seconds histogram$/m);
    // Two channels and five classes, each with its buckets, +Inf, sum and count; two outcome counters.
    const samples = text.split("\n").filter((line) => line !== "" && !line.startsWith("#"));
    expect(samples).toHaveLength(2 * (DELIVERY_BUCKETS_SECONDS.length + 3) + 2 + 5 * (10 + 3));
  });

  it("bucket by status class and channel, and never take a negative delivery time", () => {
    const counters = new ServiceLevelCounters();
    counters.request(200, 0.004);
    counters.request(503, 2);
    counters.request(101, 0.001);
    counters.delivered("webhook", "ok", 0.7);
    counters.delivered("webhook", "failed");
    counters.delivered("paging", "ok", -3);
    const text = renderServiceLevels(counters.snapshot());
    expect(text).toContain('hackerpot_management_request_duration_seconds_bucket{code="2xx",le="0.005"} 1');
    expect(text).toContain('hackerpot_management_request_duration_seconds_bucket{code="5xx",le="1"} 0');
    expect(text).toContain('hackerpot_management_request_duration_seconds_bucket{code="5xx",le="2.5"} 1');
    expect(text).toContain('hackerpot_management_request_duration_seconds_count{code="other"} 1');
    expect(text).toContain('hackerpot_alert_delivery_seconds_bucket{channel="webhook",le="1"} 1');
    expect(text).toContain('hackerpot_alert_deliveries_total{channel="webhook",outcome="failed"} 1');
    expect(text).toContain('hackerpot_alert_delivery_seconds_bucket{channel="paging",le="0.5"} 1');
  });

  it("are rendered with the operational counters, and the store write time with the engine's", () => {
    const counters = new ServiceLevelCounters();
    const text = new IncidentCounters().render(undefined, undefined, undefined, { storeWriteDuration: { count: 2, total: 0.01, max: 0.008, buckets: [1, 2, 2, 2, 2, 2, 2, 2, 2, 2] }, operational: { serviceLevels: counters.snapshot() } });
    expect(text).toContain('hackerpot_store_write_duration_seconds_bucket{le="0.001"} 1');
    expect(text).toContain("hackerpot_store_write_duration_seconds_count 2");
    expect(text).toContain('hackerpot_alert_deliveries_total{channel="webhook",outcome="ok"} 0');
  });
});

describe("where they are observed", () => {
  it("times each incident's store write in the engine, once per incident", async () => {
    const engine = new HoneypotEngine({ enricher: null, store: new MemoryStore() });
    expect(engine.counters().storeWriteDuration.count).toBe(0);
    await engine.evaluate({ method: "GET", path: "/.env", query: {}, headers: { host: "shop.example", "user-agent": "curl/8.4.0" }, ip: "203.0.113.9" });
    await engine.evaluate({ method: "GET", path: "/", query: {}, headers: { host: "shop.example", "user-agent": "Mozilla/5.0" }, ip: "198.51.100.3" });
    const writes = engine.counters().storeWriteDuration;
    expect(writes.count).toBe(1);
    expect(writes.total).toBeGreaterThanOrEqual(0);
  });

  it("reports a webhook accepted with its age, and one refused or dropped at the cap as failed", async () => {
    let status = 200;
    let hold: (() => void) | undefined;
    const url = await serve((req, res) => {
      req.resume();
      if (hold === undefined) res.writeHead(status).end();
      else {
        const release = hold;
        hold = undefined;
        // Kept open, so a second delivery finds the hook at its in-flight cap.
        setTimeout(() => (res.writeHead(200).end(), release()), 100);
      }
    });
    const seen: Array<[string, number | undefined]> = [];
    const dispatcher = new WebhookDispatcher({ webhooks: [{ url, maxRetries: 1, maxInFlight: 1 }], onDelivery: (outcome, seconds) => seen.push([outcome, seconds]) });
    await dispatcher.deliverIncident(incident(5));
    expect(seen).toHaveLength(1);
    expect(seen[0]![0]).toBe("ok");
    expect(seen[0]![1]).toBeGreaterThanOrEqual(5);
    expect(seen[0]![1]).toBeLessThan(30);
    status = 400;
    await dispatcher.deliverIncident(incident(1));
    expect(seen[1]).toEqual(["failed", undefined]);
    status = 200;
    let released!: Promise<void>;
    released = new Promise<void>((resolve) => (hold = resolve));
    const slow = dispatcher.deliverIncident(incident(0));
    await new Promise((resolve) => setTimeout(resolve, 30));
    await dispatcher.deliverIncident(incident(0));
    await released;
    await slow;
    expect(seen.slice(2).map(([outcome]) => outcome).sort()).toEqual(["failed", "ok"]);
  });

  it("an observer that throws never fails a delivery", async () => {
    const url = await serve((req, res) => (req.resume(), res.writeHead(200).end()));
    const dispatcher = new WebhookDispatcher({
      webhooks: [{ url }],
      onDelivery: () => {
        throw new Error("observer broke");
      },
    });
    await expect(dispatcher.deliverIncident(incident(0))).resolves.toBeUndefined();
  });

  it("reports the first page of each group, not its updates, once it is accepted", async () => {
    let fail = 1;
    const adapter: PagingAdapter = {
      id: "pagerduty",
      open: async () => {
        if (fail-- > 0) throw new Error("503");
        return "remote-1";
      },
      update: async () => undefined,
      resolve: async () => undefined,
      suppressed: async () => undefined,
    };
    const sink = new PagingSink(adapter, { proofOnly: false, backoffMs: 10, maxRetries: 3 });
    const seen: number[] = [];
    sink.observeDeliveries((seconds) => seen.push(seconds));
    const first = hit({ timestamp: new Date(Date.now() - 2000).toISOString(), totalScore: 50 });
    sink.send(first);
    sink.send({ ...first, id: "second" });
    for (let i = 0; i < 100 && seen.length === 0; i += 1) await new Promise((resolve) => setTimeout(resolve, 10));
    await sink.close();
    // Retried once, reported once, and the update that followed is not a page.
    expect(seen).toHaveLength(1);
    expect(seen[0]).toBeGreaterThanOrEqual(2);
  });

  it("times every management response by status class, refusals included", async () => {
    const levels = new ServiceLevelCounters();
    const server = new ManagementServer({ store: new MemoryStore(), host: "127.0.0.1", port: 0, apiKeys: ["a-management-key-0001"], serviceLevels: levels });
    await server.listen();
    try {
      const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
      expect((await fetch(`${base}/health`)).status).toBe(200);
      expect((await fetch(`${base}/stats`, { headers: { authorization: "Bearer a-management-key-0001" } })).status).toBe(200);
      expect((await fetch(`${base}/stats`, { headers: { authorization: "Bearer wrong" } })).status).toBe(401);
      await new Promise((resolve) => setTimeout(resolve, 20));
      const requests = levels.snapshot().requests;
      expect(requests["2xx"].count).toBe(2);
      expect(requests["4xx"].count).toBe(1);
      expect(requests["5xx"].count).toBe(0);
    } finally {
      await server.close();
    }
  });
});
