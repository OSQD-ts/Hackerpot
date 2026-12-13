import http from "node:http";
import { afterEach, describe, expect, it, vi } from "vitest";
import { parseConfigText } from "../src/config/load.js";
import { applyEnvOverrides } from "../src/config/env.js";
import { defaultConfig } from "../src/config/schema.js";
import { buildDashboardOptions, buildSensorStamp, effectiveFilePath, effectiveRedisPrefix, effectiveRetentionSeconds, createStore } from "../src/config/build.js";
import { planReload } from "../src/config/reload.js";
import { KeyRing } from "../src/management/keys.js";
import { WebhookDispatcher } from "../src/management/webhooks.js";
import { IncidentBroker } from "../src/management/broker.js";
import { splunkIndexFor } from "../src/notify/splunk.js";
import { ElasticStore } from "../src/stores/elastic.js";
import { MemoryStore } from "../src/stores/memory.js";
import { applyQuery } from "../src/stores/query.js";
import { describeSensor, sensorStamp } from "../src/sensor.js";
import { hitEvent } from "../src/service.js";
import { effectiveTenants, expandTenantTemplate, inTenantScope, parseTenantParam, TenantStoreView, tenantListProblem } from "../src/tenancy.js";
import { mapTenants } from "../src/dashboard/roles.js";
import { startDashboard } from "../src/dashboard/index.js";
import { validateAccess } from "../src/dashboard/access.js";
import { managementApiSource } from "../src/dashboard/source.js";
import { mergeExpositions } from "../src/dashboard/merged.js";
import { SubjectRequests, SubjectScopeError } from "../src/privacy/subjects.js";
import type { Incident } from "../src/management/types.js";
import type { HoneypotHit } from "../src/types.js";
import { hit } from "./helpers.js";

const tenanted = (tenant: string | undefined, overrides: Partial<HoneypotHit> = {}): HoneypotHit => hit({ sensor: tenant === undefined ? { id: "s" } : { id: "s", tenant }, ...overrides });

describe("the tenant stamp", () => {
  it("is part of the sensor stamp when [sensor] tenant is set, and absent otherwise", () => {
    expect(sensorStamp({ id: "a", site: "", tags: [], tenant: "acme" })).toEqual({ id: "a", tenant: "acme" });
    expect(sensorStamp({ id: "a", site: "", tags: [] })).toEqual({ id: "a" });
    const config = parseConfigText('[sensor]\nid = "web-1"\ntenant = "acme"\n', "<test>");
    expect(buildSensorStamp(config)).toEqual({ id: "web-1", tenant: "acme" });
    expect(describeSensor(buildSensorStamp(config), "0".repeat(64))).toContain("tenant acme");
  });

  it("is validated like a site, from the file and from SENSOR_TENANT", () => {
    expect(() => parseConfigText('[sensor]\ntenant = "acme corp"\n', "<test>")).toThrow(/tenant/);
    expect(() => parseConfigText(`[sensor]\ntenant = "${"a".repeat(65)}"\n`, "<test>")).toThrow(/tenant/);
    expect(applyEnvOverrides(defaultConfig(), { SENSOR_TENANT: "globex" }).sensor.tenant).toBe("globex");
    expect(() => applyEnvOverrides(defaultConfig(), { SENSOR_TENANT: "-x" })).toThrow(/SENSOR_TENANT/);
  });

  it("travels into the hit log line", () => {
    const event = hitEvent(defaultConfig(), tenanted("acme"));
    expect(event).toMatchObject({ sensor: "s", tenant: "acme" });
  });

  it("needs a restart to change, as the rest of the identity does", () => {
    const next = parseConfigText('[sensor]\ntenant = "acme"\n[tenants.acme]\nretention = "30d"\n', "<test>");
    const keys = planReload(defaultConfig(), next).requiresRestart.map((entry) => entry.key);
    expect(keys).toEqual(expect.arrayContaining(["sensor", "tenants"]));
  });
});

describe("the tenant filter", () => {
  it("fails closed: no tenant, an empty list or another tenant matches nothing", () => {
    expect(inTenantScope(tenanted("acme"), new Set(["acme"]))).toBe(true);
    expect(inTenantScope(tenanted("globex"), new Set(["acme"]))).toBe(false);
    expect(inTenantScope(tenanted(undefined), new Set(["acme"]))).toBe(false);
    expect(inTenantScope(tenanted(undefined), undefined)).toBe(true);
    expect(applyQuery([tenanted("acme"), tenanted("globex")], { tenants: [] })).toEqual([]);
  });

  it("parses ?tenant= lists and refuses what is not a tenant id", () => {
    expect(parseTenantParam("acme, globex,acme")).toEqual(["acme", "globex"]);
    expect(typeof parseTenantParam("")).toBe("string");
    expect(typeof parseTenantParam("a b")).toBe("string");
    expect(typeof parseTenantParam(Array.from({ length: 65 }, (_, i) => `t${i}`).join(","))).toBe("string");
  });

  it("never widens a binding", () => {
    expect(effectiveTenants(new Set(["acme"]), ["globex"])).toBe("outside");
    expect(effectiveTenants(new Set(["acme", "globex"]), ["acme"])).toEqual(new Set(["acme"]));
    expect(effectiveTenants(undefined, ["acme"])).toEqual(new Set(["acme"]));
    expect(effectiveTenants(undefined, undefined)).toBeUndefined();
  });

  it("is a read-only view whose every read is filtered again after the backend answers", async () => {
    const store = new MemoryStore();
    for (const entry of [tenanted("acme", { ip: "198.51.100.1" }), tenanted("globex", { ip: "198.51.100.1" }), tenanted(undefined)]) await store.record(entry);
    const view = new TenantStoreView(store, ["acme"]);
    expect((await view.list()).map((entry) => entry.sensor?.tenant)).toEqual(["acme"]);
    expect(await view.query({ ip: "198.51.100.1" })).toHaveLength(1);
    expect(await view.query({ tenants: ["globex"] })).toEqual([]);
    expect(view.scoreFor("198.51.100.1")).toBe(0);
    expect(() => view.record(tenanted("acme"))).toThrow(/read-only/);
    // A backend that ignores the tenant filter still cannot hand over another tenant's records.
    const careless = { list: () => store.list(), query: () => store.list(), record: () => undefined, scoreFor: () => 0 };
    expect((await new TenantStoreView(careless, ["acme"]).query({})).every((entry) => entry.sensor?.tenant === "acme")).toBe(true);
  });

  it("fills {tenant} templates", () => {
    expect(expandTenantTemplate("hits-{tenant}.jsonl", "acme")).toBe("hits-acme.jsonl");
    expect(expandTenantTemplate("plain", "acme")).toBe("plain");
    expect(tenantListProblem(["acme", "acme"])).toMatch(/twice/);
  });
});

describe("tenant-bound management keys", () => {
  it("carry their tenants into the authenticated key, and refuse an empty or invalid list", () => {
    const ring = new KeyRing([], [{ name: "acme", key: "k-acme-0123456789", scopes: ["incidents:read"], tenants: ["acme"] }]);
    const check = ring.authenticate("k-acme-0123456789");
    expect(check.ok && [...(check.key.tenants ?? [])]).toEqual(["acme"]);
    expect(() => new KeyRing([], [{ name: "x", key: "k", scopes: ["admin"], tenants: [] }])).toThrow(/empty/);
    expect(() => new KeyRing([], [{ name: "x", key: "k", scopes: ["admin"], tenants: ["no spaces"] }])).toThrow(/tenants/);
    // A flat api_keys entry reads every tenant, as before.
    const legacy = new KeyRing(["flat"]).authenticate("flat");
    expect(legacy.ok && legacy.key.tenants).toBeUndefined();
  });

  it("are read from [[management.keys]] tenants", () => {
    const config = parseConfigText('[management]\n[[management.keys]]\nname = "acme"\nkey = "k"\nscopes = ["admin"]\ntenants = ["acme"]\n', "<test>");
    expect(config.management.keys[0]?.tenants).toEqual(["acme"]);
    expect(() => parseConfigText('[management]\n[[management.keys]]\nname = "acme"\nkey = "k"\nscopes = ["admin"]\ntenants = []\n', "<test>")).toThrow(/tenants/);
  });
});

describe("per-tenant settings", () => {
  it("routes webhooks by tenant, and keeps process-wide messages out of a tenant's channel", async () => {
    const posted: string[] = [];
    const original = globalThis.fetch;
    globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
      posted.push(`${String(url)} ${String(init?.body).includes('"tenant":"acme"') ? "acme" : String(init?.body).includes('"tenant":"globex"') ? "globex" : "none"}`);
      return new Response("", { status: 200 });
    }) as typeof fetch;
    try {
      const broker = new IncidentBroker();
      const dispatcher = new WebhookDispatcher({ webhooks: [{ url: "https://acme.example/hook", tenants: ["acme"] }, { url: "https://soc.example/hook" }] });
      dispatcher.attach(broker);
      broker.publish(tenanted("acme") as Incident);
      broker.publish(tenanted("globex") as Incident);
      broker.publish(tenanted(undefined) as Incident);
      dispatcher.operation({ seq: 1, at: new Date().toISOString(), actor: "system", action: "service.start", target: "x", outcome: "ok", prev: "", hash: "" } as never);
      await new Promise((resolve) => setTimeout(resolve, 100));
      dispatcher.detach();
    } finally {
      globalThis.fetch = original;
    }
    expect(posted.filter((line) => line.startsWith("https://acme.example"))).toEqual(["https://acme.example/hook acme"]);
    expect(posted.filter((line) => line.startsWith("https://soc.example"))).toHaveLength(3);
  });

  it("refuses a tenant webhook that also asks for operator log entries or anomalies, which belong to no tenant", () => {
    expect(() => parseConfigText('[[webhooks]]\nurl = "https://x.example/"\ntenants = ["acme"]\noplog = true\n', "<test>")).toThrow(/oplog/);
    expect(() => parseConfigText('[[webhooks]]\nurl = "https://x.example/"\ntenants = ["acme"]\nanomalies = true\n', "<test>")).toThrow(/anomalies/);
    expect(parseConfigText('[[webhooks]]\nurl = "https://x.example/"\ntenants = ["acme"]\n', "<test>").webhooks[0]?.tenants).toEqual(["acme"]);
  });

  it("fills a Splunk index template per incident", () => {
    expect(splunkIndexFor("hp-{tenant}", "Acme.EU")).toBe("hp-acme_eu");
    expect(splunkIndexFor("hp-{tenant}", undefined)).toBe("");
    expect(splunkIndexFor("honeypot", "acme")).toBe("honeypot");
  });

  it("applies [tenants.<id>] retention to the sensor of that tenant only", () => {
    const text = '[store.memory]\nretention = "7d"\n[tenants.acme]\nretention = "90d"\n';
    const acme = applyEnvOverrides(parseConfigText(text, "<test>"), { SENSOR_TENANT: "acme" });
    const globex = applyEnvOverrides(parseConfigText(text, "<test>"), { SENSOR_TENANT: "globex" });
    expect(effectiveRetentionSeconds(acme, acme.store.memory.retentionSeconds)).toBe(90 * 86_400);
    expect(effectiveRetentionSeconds(globex, globex.store.memory.retentionSeconds)).toBe(7 * 86_400);
    expect(createStore(acme).describe).toContain(`retention=${90 * 86_400}s`);
    expect(() => parseConfigText('[tenants."not ok"]\nretention = "1d"\n', "<test>")).toThrow(/tenant id/);
    expect(() => parseConfigText("[tenants.acme]\nretention_days = 1\n", "<test>")).toThrow(/unknown key/);
  });

  it("namespaces Redis keys and file paths by tenant, and refuses either without a tenant", () => {
    const redis = applyEnvOverrides(parseConfigText('[store.redis]\nurl = "redis://127.0.0.1:1"\ntenant_namespacing = true\n', "<test>"), { SENSOR_TENANT: "acme" });
    expect(effectiveRedisPrefix(redis)).toBe("hackerpot:acme:");
    expect(() => applyEnvOverrides(parseConfigText('[store.redis]\nurl = "redis://127.0.0.1:1"\ntenant_namespacing = true\n', "<test>"), {})).toThrow(/tenant_namespacing/);
    const file = applyEnvOverrides(parseConfigText('[store.file]\npath = "data/hits-{tenant}.jsonl"\n', "<test>"), { SENSOR_TENANT: "acme" });
    expect(effectiveFilePath(file)).toBe("data/hits-acme.jsonl");
    expect(() => applyEnvOverrides(parseConfigText('[store.file]\npath = "data/hits-{tenant}.jsonl"\n', "<test>"), {})).toThrow(/\{tenant\}/);
    // A config built without the environment step is refused when the store is built, too.
    expect(() => createStore(parseConfigText('[store.file]\npath = "data/hits-{tenant}.jsonl"\n', "<test>"))).toThrow(/\{tenant\}/);
  });

  it("pushes the tenant filter down to Elasticsearch, and sweeps only this sensor's tenant", async () => {
    const bodies: Array<{ url: string; body: unknown }> = [];
    const fetch = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      bodies.push({ url: String(url), body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (String(url).includes("_search")) return new Response(JSON.stringify({ hits: { hits: [{ _source: tenanted("globex") }, { _source: tenanted("acme") }] } }), { status: 200 });
      if (String(url).includes("_delete_by_query")) return new Response(JSON.stringify({ deleted: 0 }), { status: 200 });
      return new Response("{}", { status: 200 });
    });
    const store = new ElasticStore({ node: "http://es:9200", fetch: fetch as unknown as typeof globalThis.fetch, retentionSeconds: 60, retentionTenant: "acme" });
    const found = await store.query({ tenants: ["acme"] });
    expect(found.map((entry) => entry.sensor?.tenant)).toEqual(["acme"]);
    const search = bodies.find((entry) => entry.url.includes("_search"))?.body;
    expect(JSON.stringify(search)).toContain('"sensor.tenant":["acme"]');
    await store.sweep();
    const sweep = bodies.find((entry) => entry.url.includes("_delete_by_query"))?.body;
    expect(JSON.stringify(sweep)).toContain('"sensor.tenant":["acme"]');
    store.close();
  });
});

describe("data-subject requests scoped to tenants", () => {
  it("exports only the tenants' records and refuses an erasure that would reach another tenant", async () => {
    const store = new MemoryStore();
    await store.record(tenanted("acme", { ip: "198.51.100.9" }));
    await store.record(tenanted("globex", { ip: "198.51.100.9" }));
    const requests = new SubjectRequests({ store });
    const exported = await requests.export("198.51.100.9", { tenants: ["acme"] });
    expect(exported.stores.flatMap((part) => part.hits).map((entry) => entry.sensor?.tenant)).toEqual(["acme"]);
    await expect(requests.erase("198.51.100.9", { tenants: ["acme"] })).rejects.toBeInstanceOf(SubjectScopeError);
    expect(await store.list()).toHaveLength(2);
    expect((await requests.erase("198.51.100.9", { tenants: ["acme", "globex"] })).stores[0]?.removed).toBe(2);
  });
});

describe("tenant-bound dashboard viewers", () => {
  it("map groups to tenants, with * for the provider's staff and a refusal for the unmapped", () => {
    const map = { "*": ["soc"], acme: ["acme-sec"], globex: ["globex-sec", "shared"] };
    expect(mapTenants(["acme-sec"], map)).toEqual(["acme"]);
    expect(mapTenants(["acme-sec", "shared"], map)).toEqual(["acme", "globex"]);
    expect(mapTenants(["soc", "acme-sec"], map)).toBe("all");
    expect(mapTenants(["marketing"], map)).toBeUndefined();
    expect(mapTenants(["anything"], undefined)).toBe("all");
  });

  it("validates tenant maps and account tenants", () => {
    expect(validateAccess({ forwardAuth: { trustedProxies: ["127.0.0.1"], tenants: { "bad id": ["g"] } } })).toMatch(/tenant/);
    expect(validateAccess({ forwardAuth: { trustedProxies: ["127.0.0.1"], tenants: { acme: [] } } })).toMatch(/non-empty/);
    expect(validateAccess({ username: "u", password: "p", tenants: [] })).toMatch(/empty/);
    expect(validateAccess({ token: "t".repeat(16), tenants: ["acme"] })).toBeUndefined();
  });

  it("are read from the config: the account's tenants, and the SSO and forward-auth maps", () => {
    const config = parseConfigText(
      '[dashboard]\nusername = "u"\npassword = "p"\ntenants = ["acme"]\n[dashboard.oidc.tenants]\n"*" = ["soc"]\n[dashboard.forward_auth.tenants]\nacme = ["acme-sec"]\n[[dashboard.sources]]\nname = "eu"\nmanagement_url = "http://10.0.0.1:9500"\ntenants = ["acme"]\n',
      "<test>",
    );
    expect(config.dashboard.tenants).toEqual(["acme"]);
    expect(config.dashboard.oidc.tenants).toEqual({ "*": ["soc"] });
    expect(config.dashboard.forwardAuth.tenants).toEqual({ acme: ["acme-sec"] });
    expect(config.dashboard.sources[0]?.tenants).toEqual(["acme"]);
    expect(buildDashboardOptions(config).auth).toMatchObject({ username: "u", tenants: ["acme"] });
    expect(() => parseConfigText('[dashboard]\nauth = "none"\ntenants = ["acme"]\n', "<test>")).toThrow(/tenants/);
    expect(() => parseConfigText('[dashboard.oidc.tenants]\nacme = []\n', "<test>")).toThrow(/no group/);
  });

  it("come through forward auth bound to their tenants, and the unmapped are refused", async () => {
    const dashboard = await startDashboard(new MemoryStoreSource(), {
      port: 0,
      auth: { forwardAuth: { trustedProxies: ["127.0.0.1"], roles: { viewer: ["acme-sec", "soc"] }, tenants: { "*": ["soc"], acme: ["acme-sec"] } } },
    });
    try {
      const headers = (groups: string): Record<string, string> => ({ "x-authentik-username": "alice", "x-authentik-groups": groups });
      const bound = (await (await fetch(`${dashboard.url}api/bootstrap`, { headers: headers("acme-sec") })).json()) as { viewer: { tenants?: string[] } };
      expect(bound.viewer.tenants).toEqual(["acme"]);
      const staff = (await (await fetch(`${dashboard.url}api/bootstrap`, { headers: headers("soc") })).json()) as { viewer: { tenants?: string[] } };
      expect(staff.viewer.tenants).toBeUndefined();
      expect((await fetch(`${dashboard.url}api/bootstrap`, { headers: headers("soc-other") })).status).toBe(401);
    } finally {
      await dashboard.close();
    }
  });
});

/** A memory store as an engine-free dashboard source. */
class MemoryStoreSource {
  readonly description = "test";
  private readonly store = new MemoryStore();
  listIncidents = async (): Promise<Incident[]> => [];
  getIncident = async (): Promise<undefined> => undefined;
  stats = async () => ({ totalIncidents: 0, uniqueIps: 0, byDetector: {}, byResponse: {}, topOffenders: [] });
  sessions = async () => [];
  actors = async () => [];
  ioc = async () => [];
  metrics = async () => "";
  subscribe = () => () => undefined;
  forTenants = () => this;
}

describe("a remote management API that predates tenants", () => {
  const servers: http.Server[] = [];
  afterEach(async () => {
    for (const server of servers.splice(0)) await new Promise((resolve) => server.close(resolve));
  });

  it("is refused for a tenant-bound reader, because it would ignore ?tenant= and answer everything", async () => {
    const old = http.createServer((_request, response) => {
      response.setHeader("content-type", "application/json");
      response.end(JSON.stringify({ incidents: [tenanted("globex")], totalIncidents: 9, uniqueIps: 9, byDetector: {}, byResponse: {}, topOffenders: [] }));
    });
    servers.push(old);
    await new Promise<void>((resolve) => old.listen(0, "127.0.0.1", resolve));
    const address = old.address() as { port: number };
    const source = managementApiSource({ url: `http://127.0.0.1:${address.port}`, apiKey: "k" });
    // Unbound, it reads as before.
    expect((await source.stats()).totalIncidents).toBe(9);
    const narrowed = source.forTenants?.(["acme"]);
    await expect(narrowed!.stats()).rejects.toThrow(/does not filter by tenant/);
    await expect(narrowed!.listIncidents(new URLSearchParams())).rejects.toThrow(/does not filter by tenant/);
    await source.close?.();
    await narrowed!.close?.();
  });
});

describe("the per-tenant metrics exposition", () => {
  it("labels each family's samples by tenant once", () => {
    const text = mergeExpositions(
      [
        { name: "acme", text: "# TYPE hackerpot_incidents_total counter\nhackerpot_incidents_total 3\n" },
        { name: "globex", text: "# TYPE hackerpot_incidents_total counter\nhackerpot_incidents_total 4\n" },
      ],
      "tenant",
    );
    expect(text).toBe('# TYPE hackerpot_incidents_total counter\nhackerpot_incidents_total{tenant="acme"} 3\nhackerpot_incidents_total{tenant="globex"} 4\n');
  });
});
