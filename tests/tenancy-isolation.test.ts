import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { DEFAULT_ROUTE_SCOPES, type ManagementKey } from "../src/management/keys.js";
import { ManagementServer } from "../src/management/server.js";
import type { OperatorAction, OperatorLogEntry } from "../src/oplog.js";
import { SubjectRequests } from "../src/privacy/subjects.js";
import { MemoryStore } from "../src/stores/memory.js";
import type { HoneypotHit } from "../src/types.js";
import type { SensorSummary } from "../src/sensor.js";
import { startDashboard } from "../src/dashboard/server.js";
import { managementApiSource, managementServerSource, storeSource } from "../src/dashboard/source.js";
import { mergedSource } from "../src/dashboard/merged.js";
import type { DashboardServer, DashboardSource } from "../src/dashboard/index.js";
import { hit } from "./helpers.js";
import { incidentSubject, TriageService } from "../src/triage/service.js";
import { CaseService } from "../src/triage/case-service.js";
import { MemoryTriageStore } from "../src/triage/memory.js";
import { MemoryHoneytokenRegistry } from "../src/honeytokens/registry.js";
import { createHoneytoken, type HoneytokenAdmin } from "../src/honeytokens/admin.js";
import type { HoneytokenView } from "../src/honeytokens/types.js";

/**
 * The core promise of multi-tenancy: a reader bound to tenant A gets nothing of tenant B's, from
 * any route, the live feed, or any aggregate.
 *
 * Every tenant's data carries markers that cannot appear by accident (its own address range, a
 * path, a detector, a fingerprint), and every answer a tenant-A reader gets is searched for
 * every other tenant's markers. The route list is not written out here: it is
 * DEFAULT_ROUTE_SCOPES, so a route added to the table later without a sample (and without
 * thinking about tenants) fails this file rather than passing it.
 */

const ACME = { tenant: "acme", ip: "198.51.100.10", path: "/acme-path", detector: "acme-detector", fingerprint: "fp-acme-0001" };
const GLOBEX = { tenant: "globex", ip: "203.0.113.20", path: "/globex-path", detector: "globex-detector", fingerprint: "fp-globex-0001" };
const NOBODY = { ip: "192.0.2.30", path: "/nobody-path", detector: "nobody-detector", fingerprint: "fp-nobody-0001" };
/** An address that probed two tenants' sensors: neither tenant may erase the other's record of it. */
const SHARED_IP = "198.18.0.40";

/** Everything that would show tenant B's data (or untenanted data) to a tenant-A reader. */
const FOREIGN_TO_ACME = [GLOBEX.ip, GLOBEX.path, GLOBEX.detector, GLOBEX.fingerprint, "globex", NOBODY.ip, NOBODY.path, NOBODY.detector, NOBODY.fingerprint];

function stamped(base: { ip: string; path: string; detector: string; fingerprint: string }, tenant: string | undefined, id: string, extra: Partial<HoneypotHit> = {}): HoneypotHit {
  return hit({
    id,
    ip: base.ip,
    path: base.path,
    fingerprint: base.fingerprint,
    detections: [{ detector: base.detector, summary: `probe of ${base.path}`, score: 50 }],
    score: 50,
    totalScore: 50,
    sensor: tenant === undefined ? { id: `sensor-${id}` } : { id: `sensor-${tenant}`, tenant },
    ...extra,
  });
}

const HITS: HoneypotHit[] = [
  stamped(ACME, "acme", "acme-1"),
  stamped(ACME, "acme", "acme-2"),
  stamped(GLOBEX, "globex", "globex-1"),
  stamped(GLOBEX, "globex", "globex-2"),
  stamped(NOBODY, undefined, "nobody-1"),
  // The shared address: once on each tenant's sensor. Its path and detector are neutral.
  stamped({ ip: SHARED_IP, path: "/shared", detector: "shared-detector", fingerprint: "fp-shared" }, "acme", "shared-acme"),
  stamped({ ip: SHARED_IP, path: "/shared", detector: "shared-detector", fingerprint: "fp-shared" }, "globex", "shared-globex"),
];

const KEYS: ManagementKey[] = [
  // Admin scope, so every route's scope check passes and only the tenant binding decides.
  { name: "acme-admin", key: "acme-key-0123456789", scopes: ["admin"], tenants: ["acme"] },
  { name: "globex-admin", key: "globex-key-0123456789", scopes: ["admin"], tenants: ["globex"] },
  { name: "provider", key: "provider-key-0123456789", scopes: ["admin"] },
];
const auth = (key: string): Record<string, string> => ({ authorization: `Bearer ${key}` });

/**
 * Concrete requests for every route in the table, keyed by the route's path (a string, or a
 * pattern's source). Each one that names a resource names one of tenant B's, so a route that
 * forgot the tenant would hand it over.
 */
const SAMPLES: Record<string, Array<{ method?: string; path: string }>> = {
  "/health": [{ path: "/health" }],
  "/ready": [{ path: "/ready" }],
  "/incidents": [{ path: "/incidents" }, { path: "/incidents?limit=1000" }, { path: `/incidents?ip=${GLOBEX.ip}` }],
  [/^\/incidents\/[^/]+$/.source]: [{ path: "/incidents/globex-1" }, { path: "/incidents/nobody-1" }],
  "/sessions": [{ path: "/sessions" }],
  [/^\/sessions\/[^/]+$/.source]: [{ path: `/sessions/${GLOBEX.ip}` }, { path: `/sessions/${SHARED_IP}` }],
  "/actors": [{ path: "/actors" }],
  [/^\/actors\/[^/]+$/.source]: [{ path: `/actors/${GLOBEX.fingerprint}` }],
  "/stream": [], // the WebSocket feed, covered by its own test below
  "/stats": [{ path: "/stats" }],
  "/ioc": [{ path: "/ioc" }],
  "/ioc.txt": [{ path: "/ioc.txt" }],
  "/metrics": [{ path: "/metrics" }],
  "/oplog": [{ path: "/oplog" }],
  "/sensor": [{ path: "/sensor" }],
  "/misp/event.json": [{ path: "/misp/event.json" }],
  [/^\/taxii2(\/.*)?$/.source]: [
    { path: "/taxii2/" },
    { path: "/taxii2/api/collections/" },
    { path: "/taxii2/api/collections/hackerpot-indicators/objects/" },
    { path: "/taxii2/api/collections/hackerpot-indicators/manifest/" },
  ],
  [/^\/privacy\/subjects\/[^/]+$/.source]: [
    { path: `/privacy/subjects/${GLOBEX.ip}` },
    { path: `/privacy/subjects/${SHARED_IP}` },
    { method: "DELETE", path: `/privacy/subjects/${GLOBEX.ip}` },
    { method: "DELETE", path: `/privacy/subjects/${SHARED_IP}` },
  ],
  // Triage and planted tokens are kept per tenant (served filtered); the policy is shared by
  // every tenant of a process and refused to a bound key. Triage and the registry are seeded
  // with tenant B's records in the "per tenant" block below, where these samples run again.
  "/triage": [{ path: "/triage" }],
  "/triage/bulk": [{ method: "POST", path: "/triage/bulk" }],
  [/^\/(incidents|cases)\/[^/]+\/triage$/.source]: [
    { path: "/incidents/globex-1/triage" },
    { path: "/incidents/nobody-1/triage" },
    { path: `/cases/ip:${GLOBEX.ip}/triage` },
    { path: `/cases/ip:${GLOBEX.ip}/triage?tenant=globex` },
    { method: "PATCH", path: `/cases/ip:${GLOBEX.ip}/triage` },
    { method: "PATCH", path: "/incidents/globex-1/triage" },
  ],
  [/^\/(incidents|cases)\/[^/]+\/comments$/.source]: [{ method: "POST", path: "/incidents/globex-1/comments" }, { method: "POST", path: `/cases/actor:${GLOBEX.fingerprint}/comments` }],
  "/suppressions": [{ path: "/suppressions" }, { method: "POST", path: "/suppressions" }],
  [/^\/suppressions\/[^/]+$/.source]: [{ method: "DELETE", path: "/suppressions/s-1" }],
  "/policy/versions": [{ path: "/policy/versions" }],
  [/^\/policy\/versions\/[^/]+$/.source]: [{ path: "/policy/versions/1" }],
  "/policy/diff": [{ path: "/policy/diff?from=1" }],
  "/policy/proposals": [{ path: "/policy/proposals" }, { method: "POST", path: "/policy/proposals" }],
  [/^\/policy\/proposals\/[^/]+$/.source]: [{ path: "/policy/proposals/p-1" }],
  [/^\/policy\/proposals\/[^/]+\/(approve|reject)$/.source]: [{ method: "POST", path: "/policy/proposals/p-1/approve" }],
  [/^\/policy\/rollback\/[^/]+$/.source]: [{ method: "POST", path: "/policy/rollback/1" }],
  // Explicit cases carry a tenant but are not filtered by it yet: refused to a bound key.
  "/cases": [{ path: "/cases" }, { path: "/cases?open=1" }, { method: "POST", path: "/cases" }],
  "/cases/bulk": [{ method: "POST", path: "/cases/bulk" }],
  "/cases/breaches": [{ path: "/cases/breaches" }],
  [/^\/cases\/c_[^/]+$/.source]: [{ path: "/cases/c_0123456789abcdef" }, { method: "PATCH", path: "/cases/c_0123456789abcdef" }],
  [/^\/cases\/c_[^/]+\/(merge|split|links)$/.source]: [
    { method: "POST", path: "/cases/c_0123456789abcdef/merge" },
    { method: "POST", path: "/cases/c_0123456789abcdef/split" },
    { method: "POST", path: "/cases/c_0123456789abcdef/links" },
  ],
  // Ticket sync works on cases, so it is refused to a bound key the same way; the inbound
  // webhooks take no key at all and are verified by each system's own secret.
  [/^\/cases\/sync\/(jira|servicenow)$/.source]: [{ method: "POST", path: "/cases/sync/jira" }, { method: "POST", path: "/cases/sync/servicenow" }],
  "/cases/sync": [{ path: "/cases/sync" }],
  "/cases/sync/poll": [{ method: "POST", path: "/cases/sync/poll" }],
  [/^\/cases\/c_[^/]+\/tickets$/.source]: [{ method: "POST", path: "/cases/c_0123456789abcdef/tickets" }],
  [/^\/cases\/c_[^/]+\/tickets\/[^/]+$/.source]: [{ method: "DELETE", path: "/cases/c_0123456789abcdef/tickets/jira" }],
  "/honeytokens": [{ path: "/honeytokens" }, { method: "POST", path: "/honeytokens" }],
  [/^\/honeytokens\/[^/]+$/.source]: [{ path: "/honeytokens/ht_aaaaaaaaaaaa" }],
  [/^\/honeytokens\/[^/]+\/retire$/.source]: [{ method: "POST", path: "/honeytokens/ht_aaaaaaaaaaaa/retire" }],
  // Describes routes, never data.
  "/openapi.json": [{ path: "/openapi.json" }],
  // The evidence bundle describes the whole installation: refused to a bound key.
  "/compliance/evidence": [{ path: "/compliance/evidence?framework=soc2" }],
  // Block push lists sit on the operator's edge, shared by every tenant: refused to a bound key.
  "/blockpush": [{ path: "/blockpush" }],
  "/blockpush/entries": [{ path: "/blockpush/entries" }],
  "/blockpush/pending": [{ path: "/blockpush/pending" }, { method: "POST", path: "/blockpush/pending" }],
  [/^\/blockpush\/pending\/[^/]+\/(approve|reject)$/.source]: [{ method: "POST", path: "/blockpush/pending/bp-1/approve" }],
  [/^\/blockpush\/entries\/[^/]+$/.source]: [{ method: "DELETE", path: `/blockpush/entries/${GLOBEX.ip}` }],
  "/blockpush/edl.txt": [{ path: "/blockpush/edl.txt" }],
  "/playbooks": [{ path: "/playbooks" }],
  "/playbooks/runs": [{ path: "/playbooks/runs" }],
  [/^\/playbooks\/runs\/[^/]+$/.source]: [{ path: "/playbooks/runs/pr-1" }],
  [/^\/playbooks\/runs\/[^/]+\/steps\/[^/]+\/(approve|reject)$/.source]: [{ method: "POST", path: "/playbooks/runs/pr-1/steps/block/approve" }],
  [/^\/playbooks\/runs\/[^/]+\/cancel$/.source]: [{ method: "POST", path: "/playbooks/runs/pr-1/cancel" }],
  // Change control, grants and the effective configuration are about who may change the
  // process, which every tenant shares: refused to a bound key, the elevation request included.
  "/changes": [{ path: "/changes" }],
  [/^\/changes\/[^/]+$/.source]: [{ path: "/changes/ch_000000000000" }],
  [/^\/changes\/[^/]+\/(claim|approve|reject)$/.source]: [{ method: "POST", path: "/changes/ch_000000000000/approve" }],
  "/access/grants": [{ path: "/access/grants" }, { method: "POST", path: "/access/grants" }],
  [/^\/access\/grants\/[^/]+$/.source]: [{ path: "/access/grants/g_000000000000" }],
  [/^\/access\/grants\/[^/]+\/(approve|reject|revoke)$/.source]: [{ method: "POST", path: "/access/grants/g_000000000000/approve" }],
  "/config/effective": [{ path: "/config/effective" }],
  "/kits": [{ path: "/kits" }],
  "/kits/active": [{ path: "/kits/active" }],
  "/kits/activate": [{ method: "POST", path: "/kits/activate" }],
  [/^\/kits\/[^/]+\/(rollback|deactivate)$/.source]: [{ method: "POST", path: "/kits/wiki/rollback" }, { method: "POST", path: "/kits/wiki/deactivate" }],
  // Legal holds are the provider's, over every tenant's data: refused to a bound key.
  "/holds": [{ path: "/holds" }, { method: "POST", path: "/holds" }],
  [/^\/holds\/[^/]+$/.source]: [{ path: "/holds/h_0000000000000000" }, { method: "DELETE", path: "/holds/h_0000000000000000" }],
};

/** Routes that serve data shared by every tenant of a process, so a bound key is refused outright. */
const SHARED_ROUTES = /^\/(blockpush|playbooks|compliance\/|policy\/|changes|access\/|config\/effective|kits|holds|cases(\?|$|\/(c_|bulk|breaches)))/;

const routeKey = (path: string | RegExp): string => (typeof path === "string" ? path : path.source);

function assertNoForeign(text: string, where: string): void {
  for (const marker of FOREIGN_TO_ACME) {
    expect(text.includes(marker), `${where} leaked "${marker}": ${text.slice(0, 400)}`).toBe(false);
  }
}

let store: MemoryStore;
let server: ManagementServer;
let base: string;
const sensorTenant = { value: "globex" as string | undefined };

beforeEach(async () => {
  store = new MemoryStore();
  const entries: OperatorAction[] = [];
  const operatorLog = { record: (action: OperatorAction) => void entries.push(action), query: () => entries as unknown as OperatorLogEntry[] };
  sensorTenant.value = "globex";
  server = new ManagementServer({
    store,
    host: "127.0.0.1",
    port: 0,
    apiKeys: [],
    keys: KEYS,
    operatorLog,
    intelExport: { taxii: true },
    privacy: new SubjectRequests({ store }),
    sensor: () => sensorSummary(sensorTenant.value),
  });
  for (const entry of HITS) {
    await store.record(entry);
    server.publish(entry);
  }
  // Something in the operator log that names the other tenant, so a leak would show.
  operatorLog.record({ actor: "globex-admin", action: "privacy.export", target: GLOBEX.ip, detail: { tenants: ["globex"] } });
  await server.listen();
  const address = server.address();
  base = `http://127.0.0.1:${typeof address === "object" && address !== null ? address.port : 0}`;
});

afterEach(async () => {
  await server.close();
});

function sensorSummary(tenant: string | undefined): SensorSummary {
  return {
    id: tenant === undefined ? "sensor-x" : `sensor-${tenant}`,
    ...(tenant !== undefined ? { tenant } : {}),
    tags: [],
    version: "0.0.0",
    node: process.version,
    startedAt: new Date().toISOString(),
    uptimeSeconds: 1,
    configHash: "",
    listeners: [],
    protocols: [],
    stores: ["memory"],
    counters: { hits: 7, downgrades: 0, drops: 0 },
  };
}

describe("every management route, for a key bound to another tenant", () => {
  it("has a sample here for every route in DEFAULT_ROUTE_SCOPES, so a new route cannot skip this test", () => {
    const missing = DEFAULT_ROUTE_SCOPES.map((route) => routeKey(route.path)).filter((key) => !(key in SAMPLES));
    expect(missing, "add samples (and tenant handling) for these routes").toEqual([]);
  });

  it("answers a tenant-A key nothing of tenant B's, or refuses it", async () => {
    for (const route of DEFAULT_ROUTE_SCOPES) {
      for (const sample of SAMPLES[routeKey(route.path)] ?? []) {
        const method = sample.method ?? route.method;
        if (method !== route.method) continue;
        const response = await fetch(`${base}${sample.path}`, { method, headers: { ...auth("acme-key-0123456789"), accept: "*/*" } });
        // A data-subject answer names the address the request itself gave; that is the
        // requester's own input, not anything read from another tenant.
        const text = (await response.text()).replace(/"subject":"[^"]*"/g, "");
        const where = `${method} ${sample.path} (${response.status})`;
        expect([200, 207, 400, 403, 404]).toContain(response.status);
        assertNoForeign(text, where);
      }
    }
    // The destructive samples above changed nothing of tenant B's.
    const remaining = await store.list();
    expect(remaining.filter((entry) => entry.sensor?.tenant === "globex").map((entry) => entry.id).sort()).toEqual(["globex-1", "globex-2", "shared-globex"]);
  });

  it("answers every sample under /v1 exactly as its unversioned alias: same status, nothing foreign", async () => {
    for (const route of DEFAULT_ROUTE_SCOPES) {
      for (const sample of SAMPLES[routeKey(route.path)] ?? []) {
        const method = sample.method ?? route.method;
        if (method !== route.method || method === "DELETE") continue;
        for (const key of ["acme-key-0123456789", "provider-key-0123456789"]) {
          const plain = await fetch(`${base}${sample.path}`, { method, headers: { ...auth(key), accept: "*/*" } });
          await plain.arrayBuffer();
          const versioned = await fetch(`${base}/v1${sample.path}`, { method, headers: { ...auth(key), accept: "*/*" } });
          const text = (await versioned.text()).replace(/"subject":"[^"]*"/g, "");
          expect(versioned.status, `${method} /v1${sample.path} with ${key}`).toBe(plain.status);
          if (key.startsWith("acme")) assertNoForeign(text, `${method} /v1${sample.path}`);
        }
      }
    }
  });

  it("refuses a bound key on the policy's history, which every tenant shares", async () => {
    for (const route of DEFAULT_ROUTE_SCOPES) {
      for (const sample of SAMPLES[routeKey(route.path)] ?? []) {
        if (!SHARED_ROUTES.test(sample.path) || (sample.method ?? route.method) !== route.method) continue;
        const response = await fetch(`${base}${sample.path}`, { method: route.method, headers: auth("acme-key-0123456789") });
        expect(response.status, `${route.method} ${sample.path}`).toBe(403);
      }
    }
  });

  it("refuses a bound key on a route that does not say it filters by tenant: the operator log, and anything registered later", async () => {
    expect((await fetch(`${base}/oplog`, { headers: auth("acme-key-0123456789") })).status).toBe(403);
    server.routes.register({ method: "GET", path: "/custom-report", access: "stats:read" });
    expect((await fetch(`${base}/custom-report`, { headers: auth("acme-key-0123456789") })).status).toBe(403);
    // The unbound key reaches it (and gets the 404 of a route with no handler).
    expect((await fetch(`${base}/custom-report`, { headers: auth("provider-key-0123456789") })).status).toBe(404);
  });

  it("still shows a tenant its own data", async () => {
    const incidents = (await (await fetch(`${base}/incidents`, { headers: auth("acme-key-0123456789") })).json()) as { incidents: HoneypotHit[] };
    expect(incidents.incidents.map((entry) => entry.id).sort()).toEqual(["acme-1", "acme-2", "shared-acme"]);
    expect((await fetch(`${base}/incidents/acme-1`, { headers: auth("acme-key-0123456789") })).status).toBe(200);
    const ioc = await (await fetch(`${base}/ioc.txt`, { headers: auth("acme-key-0123456789") })).text();
    expect(ioc.split("\n").filter(Boolean).sort()).toEqual([ACME.ip, SHARED_IP].sort());
  });

  it("keeps aggregates apart: stats, top offenders and metrics count only the key's tenants", async () => {
    const stats = (await (await fetch(`${base}/stats`, { headers: auth("acme-key-0123456789") })).json()) as { totalIncidents: number; uniqueIps: number; byDetector: Record<string, number>; topOffenders: Array<{ ip: string; incidents: number }> };
    expect(stats.totalIncidents).toBe(3);
    expect(stats.uniqueIps).toBe(2);
    expect(Object.keys(stats.byDetector).sort()).toEqual([ACME.detector, "shared-detector"]);
    // The shared address counts once for acme, not twice.
    expect(stats.topOffenders.find((entry) => entry.ip === SHARED_IP)?.incidents).toBe(1);

    const metrics = await (await fetch(`${base}/metrics`, { headers: auth("acme-key-0123456789") })).text();
    expect(metrics).toMatch(/^hackerpot_incidents_total 3$/m);
    expect(metrics).toMatch(/^hackerpot_unique_ips 2$/m);
    // Nothing the process counts across tenants.
    expect(metrics).not.toContain("hackerpot_management_refused_total");
    const full = await (await fetch(`${base}/metrics`, { headers: auth("provider-key-0123456789") })).text();
    expect(full).toMatch(/^hackerpot_incidents_total 7$/m);
  });

  it("labels each tenant's counters when a key reads several", async () => {
    const metrics = await (await fetch(`${base}/metrics?tenant=acme,globex`, { headers: auth("provider-key-0123456789") })).text();
    expect(metrics).toContain('hackerpot_incidents_total{tenant="acme"} 3');
    expect(metrics).toContain('hackerpot_incidents_total{tenant="globex"} 3');
    expect(metrics.match(/# TYPE hackerpot_incidents_total/g)?.length).toBe(1);
  });

  it("lets ?tenant= narrow an unbound key, and refuses a bound key asking for a tenant it is not bound to", async () => {
    const narrowed = (await (await fetch(`${base}/incidents?tenant=globex`, { headers: auth("provider-key-0123456789") })).json()) as { incidents: HoneypotHit[] };
    expect(narrowed.incidents.every((entry) => entry.sensor?.tenant === "globex")).toBe(true);
    expect((await fetch(`${base}/incidents?tenant=globex`, { headers: auth("acme-key-0123456789") })).status).toBe(403);
    expect((await fetch(`${base}/incidents?tenant=acme,globex`, { headers: auth("acme-key-0123456789") })).status).toBe(403);
    expect((await fetch(`${base}/incidents?tenant=acme`, { headers: auth("acme-key-0123456789") })).status).toBe(200);
    expect((await fetch(`${base}/incidents?tenant=-bad`, { headers: auth("provider-key-0123456789") })).status).toBe(400);
    // A route that cannot be narrowed says so rather than ignoring the parameter.
    expect((await fetch(`${base}/oplog?tenant=acme`, { headers: auth("provider-key-0123456789") })).status).toBe(400);
  });

  it("shows the sensor summary only to keys bound to the sensor's own tenant", async () => {
    sensorTenant.value = "acme";
    expect((await fetch(`${base}/sensor`, { headers: auth("acme-key-0123456789") })).status).toBe(200);
    expect((await fetch(`${base}/sensor`, { headers: auth("globex-key-0123456789") })).status).toBe(404);
    sensorTenant.value = undefined;
    expect((await fetch(`${base}/sensor`, { headers: auth("acme-key-0123456789") })).status).toBe(404);
    expect((await fetch(`${base}/sensor`, { headers: auth("provider-key-0123456789") })).status).toBe(200);
  });

  it("scopes data-subject requests: exports hold only the key's tenants, and an erasure reaching another tenant is refused", async () => {
    const exported = (await (await fetch(`${base}/privacy/subjects/${SHARED_IP}`, { headers: auth("acme-key-0123456789") })).json()) as { stores: Array<{ hits: HoneypotHit[] }> };
    expect(exported.stores.flatMap((part) => part.hits).map((entry) => entry.id)).toEqual(["shared-acme"]);
    expect((await fetch(`${base}/privacy/subjects/${SHARED_IP}`, { method: "DELETE", headers: auth("acme-key-0123456789") })).status).toBe(403);
    expect((await store.list()).some((entry) => entry.id === "shared-globex")).toBe(true);
    // An address only acme's sensors saw is acme's to erase.
    expect((await fetch(`${base}/privacy/subjects/${ACME.ip}`, { method: "DELETE", headers: auth("acme-key-0123456789") })).status).toBe(200);
    expect((await store.list()).some((entry) => entry.ip === ACME.ip)).toBe(false);
  });
});

/**
 * Triage records, suppressions and planted tokens carry a tenant. Tenant B's (and untenanted
 * ones, written before tenants) are seeded with B's markers in them, so a route that forgot the
 * scope on a read shows them; every write a bound key could aim at them is then tried and the
 * records are checked unchanged.
 */
describe("triage, suppressions and planted tokens, per tenant", () => {
  let triage: TriageService;
  let registry: MemoryHoneytokenRegistry;
  let scoped: ManagementServer;
  let url: string;
  const ids: { globexRule: string; openRule: string; globexToken: string; openToken: string; acmeToken: string } = { globexRule: "", openRule: "", globexToken: "", openToken: "", acmeToken: "" };

  beforeEach(async () => {
    triage = new TriageService({ store: new MemoryTriageStore() });
    registry = new MemoryHoneytokenRegistry();
    const admin: HoneytokenAdmin = { registry };
    const provider = "provider";
    const globexHit = HITS.find((entry) => entry.id === "globex-1")!;
    await triage.update(incidentSubject(globexHit), { status: "acknowledged", owner: "globex-analyst" }, provider);
    await triage.comment(incidentSubject(globexHit), `globex note about ${GLOBEX.ip} ${GLOBEX.path}`, provider);
    await triage.comment({ target: `case@globex:ip:${GLOBEX.ip}`, kind: "case", ip: GLOBEX.ip, tenant: "globex" }, `globex case ${GLOBEX.fingerprint}`, provider);
    // Written before tenants: no tenant at all, so only unbound readers see it.
    await triage.comment(incidentSubject(HITS.find((entry) => entry.id === "nobody-1")!), `nobody note ${NOBODY.ip}`, provider);
    const expiresAt = new Date(Date.now() + 86_400_000).toISOString();
    ids.globexRule = (await triage.suppress({ detector: GLOBEX.detector, reason: `globex noise ${GLOBEX.path}`, expiresAt, tenant: "globex" }, provider)).id;
    ids.openRule = (await triage.suppress({ detector: NOBODY.detector, reason: `everyone ${NOBODY.path}`, expiresAt }, provider)).id;
    ids.globexToken = (await createHoneytoken(admin, { kind: "aws", location: `globex-repo ${GLOBEX.path}`, tenant: "globex" }, provider)).honeytoken.id;
    ids.openToken = (await createHoneytoken(admin, { kind: "aws", location: `nobody-wiki ${NOBODY.path}` }, provider)).honeytoken.id;
    ids.acmeToken = (await createHoneytoken(admin, { kind: "aws", location: "acme-wiki", tenant: "acme" }, provider)).honeytoken.id;
    scoped = new ManagementServer({ store, host: "127.0.0.1", port: 0, apiKeys: [], keys: KEYS, triage, honeytokens: admin });
    await scoped.listen();
    const address = scoped.address();
    url = `http://127.0.0.1:${typeof address === "object" && address !== null ? address.port : 0}`;
  });

  afterEach(async () => {
    await scoped.close();
    await triage.close();
  });

  const send = (path: string, method = "GET", body?: unknown, key = "acme-key-0123456789"): Promise<Response> =>
    fetch(`${url}${path}`, { method, headers: { ...auth(key), ...(body !== undefined ? { "content-type": "application/json" } : {}) }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });

  it("answers every triage and registry sample with nothing of tenant B's or untenanted", async () => {
    for (const route of DEFAULT_ROUTE_SCOPES) {
      if (!/triage|suppressions|honeytokens|cases|comments/.test(routeKey(route.path))) continue;
      for (const sample of SAMPLES[routeKey(route.path)] ?? []) {
        const method = sample.method ?? route.method;
        if (method !== route.method) continue;
        // Concrete ids for the samples' placeholders, so they aim at tenant B's real records.
        const path = sample.path.replace("s-1", ids.globexRule).replace("ht_aaaaaaaaaaaa", ids.globexToken);
        const body = method === "GET" || method === "DELETE" ? undefined : path.endsWith("/comments") ? { text: "leak?" } : path === "/suppressions" ? { detector: GLOBEX.detector, reason: "r", expiresAt: new Date(Date.now() + 3_600_000).toISOString(), tenant: "globex" } : path === "/triage/bulk" ? { ids: ["globex-1"], status: "resolved" } : path === "/honeytokens" ? { kind: "aws", location: "x", tenant: "globex" } : { status: "resolved" };
        const response = await send(path, method, body);
        // A case answer names the address or fingerprint the request itself gave, on the key's
        // own tenant's case: that is the requester's input, not anything read from tenant B.
        let text = await response.text();
        if (path.startsWith("/cases/")) text = text.replace(/"target":"case@acme:(ip|actor):[^"]*"/g, "").replace(/"ip":"[^"]*"/g, "");
        expect([200, 201, 400, 403, 404], `${method} ${path}: ${text}`).toContain(response.status);
        assertNoForeign(text, `${method} ${path} (${response.status})`);
      }
    }
  });

  it("does not let a bound key change another tenant's records", async () => {
    const globexTarget = "incident:globex-1";
    const before = JSON.stringify(await triage.store.get(globexTarget));
    expect((await send("/incidents/globex-1/triage", "PATCH", { status: "false_positive" })).status).toBe(404);
    expect((await send("/incidents/globex-1/comments", "POST", { text: "mine now" })).status).toBe(404);
    expect((await send("/triage/bulk", "POST", { ids: ["globex-1"], status: "resolved" })).status).toBe(404);
    // A mixed batch changes only the key's own incident; the other tenant's counts as missing.
    const mixed = (await (await send("/triage/bulk", "POST", { ids: ["acme-1", "globex-1"], status: "resolved" })).json()) as { updated: number; missing: number };
    expect(mixed).toEqual({ updated: 1, missing: 1 });
    expect(JSON.stringify(await triage.store.get(globexTarget))).toBe(before);
    // An untenanted record is not claimable either.
    expect((await send("/incidents/nobody-1/triage", "PATCH", { status: "resolved" })).status).toBe(404);
    expect((await triage.store.get("incident:nobody-1"))?.status).toBe("new");
    // A case id names the key's own tenant's case, never tenant B's or the shared one.
    expect((await send(`/cases/ip:${GLOBEX.ip}/comments`, "POST", { text: "acme's own thread" })).status).toBe(201);
    expect((await triage.store.get(`case@globex:ip:${GLOBEX.ip}`))?.comments).toHaveLength(1);
    expect((await triage.store.get(`case@acme:ip:${GLOBEX.ip}`))?.tenant).toBe("acme");
    expect(await triage.store.get(`case:ip:${GLOBEX.ip}`)).toBeUndefined();
    expect((await send(`/cases/ip:${GLOBEX.ip}/triage?tenant=globex`)).status).toBe(403);
  });

  it("scopes suppressions: a bound key sees and removes only its own, and cannot create an unscoped one", async () => {
    expect((await send(`/suppressions/${ids.globexRule}`, "DELETE")).status).toBe(404);
    expect((await send(`/suppressions/${ids.openRule}`, "DELETE")).status).toBe(404);
    expect((await triage.suppressions()).map((rule) => rule.id).sort()).toEqual([ids.globexRule, ids.openRule].sort());
    const expiresAt = new Date(Date.now() + 3_600_000).toISOString();
    expect((await send("/suppressions", "POST", { detector: GLOBEX.detector, reason: "theirs", expiresAt, tenant: "globex" })).status).toBe(403);
    // Naming no tenant scopes it to the key's one tenant: never unscoped.
    const created = (await (await send("/suppressions", "POST", { detector: ACME.detector, reason: "ours", expiresAt })).json()) as { suppression: { id: string; tenant?: string } };
    expect(created.suppression.tenant).toBe("acme");
    expect((await triage.suppressions()).filter((rule) => rule.tenant === undefined).map((rule) => rule.id)).toEqual([ids.openRule]);
    const listed = (await (await send("/suppressions")).json()) as { suppressions: Array<{ id: string }> };
    expect(listed.suppressions.map((rule) => rule.id)).toEqual([created.suppression.id]);
    expect((await send(`/suppressions/${created.suppression.id}`, "DELETE")).status).toBe(200);
  });

  it("scopes planted tokens: a bound key sees, plants and retires only its own tenant's", async () => {
    const listed = (await (await send("/honeytokens")).json()) as { honeytokens: HoneytokenView[] };
    expect(listed.honeytokens.map((token) => token.id)).toEqual([ids.acmeToken]);
    expect((await send(`/honeytokens/${ids.globexToken}`)).status).toBe(404);
    expect((await send(`/honeytokens/${ids.openToken}`)).status).toBe(404);
    expect((await send(`/honeytokens/${ids.globexToken}/retire`, "POST", {})).status).toBe(404);
    expect((await send(`/honeytokens/${ids.openToken}/retire`, "POST", {})).status).toBe(404);
    expect(registry.get(ids.globexToken)?.status).toBe("active");
    expect(registry.get(ids.openToken)?.status).toBe("active");
    expect((await send("/honeytokens", "POST", { kind: "aws", location: "x", tenant: "globex" })).status).toBe(403);
    const planted = (await (await send("/honeytokens", "POST", { kind: "aws", location: "acme-ci" })).json()) as { honeytoken: HoneytokenView };
    expect(planted.honeytoken.tenant).toBe("acme");
    expect((await send(`/honeytokens/${ids.acmeToken}/retire`, "POST", {})).status).toBe(200);
  });

  it("still shows a bound key its own records, and an unbound key everything", async () => {
    await send("/incidents/acme-1/triage", "PATCH", { status: "acknowledged" });
    const own = (await (await send("/triage")).json()) as { records: Array<{ target: string; tenant?: string }> };
    expect(own.records.map((record) => record.target)).toEqual(["incident:acme-1"]);
    expect(own.records[0]?.tenant).toBe("acme");
    const all = (await (await send("/triage", "GET", undefined, "provider-key-0123456789")).json()) as { records: unknown[] };
    expect(all.records).toHaveLength(4);
    const tokens = (await (await send("/honeytokens", "GET", undefined, "provider-key-0123456789")).json()) as { honeytokens: unknown[] };
    expect(tokens.honeytokens).toHaveLength(3);
    // ?tenant= narrows an unbound key to one tenant's records.
    const narrowed = (await (await send("/triage?tenant=globex", "GET", undefined, "provider-key-0123456789")).json()) as { records: Array<{ tenant?: string }> };
    expect(narrowed.records.length).toBe(2);
    expect(narrowed.records.every((record) => record.tenant === "globex")).toBe(true);
  });
});

describe("the live feed", () => {
  function collect(url: string, key: string): Promise<{ ws: WebSocket; messages: string[] }> {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url, { headers: auth(key) });
      const messages: string[] = [];
      ws.on("message", (data) => messages.push(String(data)));
      ws.on("open", () => resolve({ ws, messages }));
      ws.on("unexpected-response", (_request, response) => reject(new Error(`refused with ${response.statusCode}`)));
      ws.on("error", reject);
    });
  }

  it("carries only the bound key's tenants' incidents", async () => {
    const acme = await collect(`${base.replace("http", "ws")}/stream`, "acme-key-0123456789");
    const provider = await collect(`${base.replace("http", "ws")}/stream`, "provider-key-0123456789");
    for (const entry of HITS) server.publish(entry);
    await new Promise((resolve) => setTimeout(resolve, 100));
    acme.ws.close();
    provider.ws.close();
    const acmeIncidents = acme.messages.map((text) => JSON.parse(text) as { type: string; incident?: HoneypotHit }).filter((message) => message.type === "incident");
    expect(acmeIncidents.map((message) => message.incident?.id).sort()).toEqual(["acme-1", "acme-2", "shared-acme"]);
    assertNoForeign(acme.messages.join("\n"), "/stream");
    expect(provider.messages.filter((text) => text.includes('"type":"incident"')).length).toBe(HITS.length);
  });

  it("filters /v1/stream exactly like /stream", async () => {
    const acme = await collect(`${base.replace("http", "ws")}/v1/stream`, "acme-key-0123456789");
    for (const entry of HITS) server.publish(entry);
    await new Promise((resolve) => setTimeout(resolve, 100));
    acme.ws.close();
    assertNoForeign(acme.messages.join("\n"), "/v1/stream");
    expect(acme.messages.filter((text) => text.includes('"type":"incident"')).length).toBe(3);
    await expect(collect(`${base.replace("http", "ws")}/v1/stream?tenant=globex`, "acme-key-0123456789")).rejects.toThrow(/403/);
  });

  it("refuses an upgrade asking for a tenant the key is not bound to", async () => {
    await expect(collect(`${base.replace("http", "ws")}/stream?tenant=globex`, "acme-key-0123456789")).rejects.toThrow(/403/);
  });
});

// --- the dashboard ------------------------------------------------------------------------

/** Dashboard routes read from the router's source, so one added later fails the coverage check below. */
function dashboardRoutes(): string[] {
  const source = readFileSync("src/dashboard/server.ts", "utf8");
  const literal = [...source.matchAll(/path === "(\/api\/[a-z/]+)"/g)].map((match) => match[1]!);
  const patterns = [...source.matchAll(/\^\\\/api\\\/([a-z]+)/g)].map((match) => `/api/${match[1]}/:id`);
  return [...new Set([...literal, ...patterns])].sort();
}

/** One request per dashboard route; resource routes ask for tenant B's resources. */
const DASHBOARD_SAMPLES: Record<string, string[]> = {
  "/api/bootstrap": ["/api/bootstrap", "/"],
  "/api/counts": ["/api/counts"],
  "/api/notices": ["/api/notices"],
  "/api/incidents": ["/api/incidents", "/api/incidents?limit=5000", `/api/incidents?ip=${GLOBEX.ip}`],
  "/api/incidents/:id": ["/api/incidents/globex-1", "/api/incidents/nobody-1"],
  "/api/stats": ["/api/stats"],
  "/api/sessions/:id": ["/api/sessions", `/api/sessions/${GLOBEX.ip}`],
  "/api/actors/:id": ["/api/actors", `/api/actors/${GLOBEX.fingerprint}`],
  "/api/ioc": ["/api/ioc"],
  "/api/fleet": ["/api/fleet"],
  "/api/metrics": ["/api/metrics"],
  "/api/filters": ["/api/filters"],
  "/api/events": [], // the SSE feed, covered below
  "/api/test": [],
  "/api/policy/preview": [],
  "/api/policy/apply": [],
  "/api/triage": ["/api/triage", "/api/incidents/globex-1/triage", "/api/incidents/case:ip:198.51.100.20/triage"],
  "/api/triage/bulk": [],
  "/api/suppressions": ["/api/suppressions"],
  "/api/suppressions/:id": [],
  "/api/policy/versions": ["/api/policy/versions", "/api/policy/proposals", "/api/policy/diff?from=1"],
  "/api/cases": ["/api/cases", "/api/cases?open=1", "/api/cases/breaches"],
  "/api/cases/:id": ["/api/cases/c_0123456789abcdef"],
  "/api/honeytokens": ["/api/honeytokens"],
  "/api/honeytokens/:id": [],
};

const VIEWERS: Record<string, { name: string; role: "admin"; tenants?: string[] }> = {
  acme: { name: "alice@acme", role: "admin", tenants: ["acme"] },
  provider: { name: "sam@provider", role: "admin" },
};

describe("the dashboard, for a viewer bound to another tenant", () => {
  const cleanups: Array<() => Promise<void>> = [];
  afterEach(async () => {
    while (cleanups.length > 0) await cleanups.pop()!();
  });

  async function dashboard(source: DashboardSource): Promise<DashboardServer> {
    const started = await startDashboard(source, {
      port: 0,
      controls: { testRequest: true, previewPolicy: true, editPolicy: true },
      auth: { authorize: (request) => VIEWERS[String(request.headers["x-viewer"])] ?? false },
    });
    cleanups.push(() => started.close());
    return started;
  }

  it("serves a bound viewer only their own tenants' triage, suppressions and planted tokens, and refuses writes to anyone else's", async () => {
    const triageStore = new MemoryTriageStore();
    const triage = new TriageService({ store: triageStore });
    const cases = new CaseService({ store: triageStore });
    const globexHit = HITS.find((entry) => entry.id === "globex-1")!;
    await triage.comment(incidentSubject(globexHit), `globex note ${GLOBEX.ip}`, "provider");
    const expiresAt = new Date(Date.now() + 86_400_000).toISOString();
    const globexRule = await triage.suppress({ detector: GLOBEX.detector, reason: `globex ${GLOBEX.path}`, expiresAt, tenant: "globex" }, "provider");
    await triage.suppress({ detector: NOBODY.detector, reason: `shared ${NOBODY.path}`, expiresAt }, "provider");
    const token = (id: string, location: string, tenant?: string): HoneytokenView => ({ id, kind: "aws", match: "substring", fingerprint: "abcdef012345", location, createdAt: new Date(0).toISOString(), status: "active", uses: 0, updatedAt: new Date(0).toISOString(), ...(tenant !== undefined ? { tenant } : {}) });
    const planted = [token("ht_aaaaaaaaaaaa", "globex-repo/.env", "globex"), token("ht_bbbbbbbbbbbb", "acme-repo/.env", "acme"), token("ht_cccccccccccc", "nobody-wiki")];
    const retired: string[] = [];
    const withRegistry: DashboardSource = {
      ...storeSource({ store, subscribe: () => () => undefined }),
      honeytokens: async () => planted,
      retireHoneytoken: async (id: string) => {
        retired.push(id);
        return planted.find((entry) => entry.id === id);
      },
    };
    const started = await startDashboard(withRegistry, {
      port: 0,
      triage,
      cases,
      controls: { testRequest: false, previewPolicy: false, editPolicy: false, triage: true, suppress: true, retireHoneytokens: true },
      auth: { authorize: (request) => VIEWERS[String(request.headers["x-viewer"])] ?? false },
    });
    cleanups.push(() => started.close());
    const origin = started.url.replace(/\/$/, "");
    const write = (path: string, method: string, body: unknown): Promise<Response> => fetch(`${started.url}${path}`, { method, headers: { "x-viewer": "acme", "content-type": "application/json", origin }, body: JSON.stringify(body) });
    for (const path of ["api/triage", "api/suppressions", "api/honeytokens"]) {
      const response = await fetch(`${started.url}${path}`, { headers: { "x-viewer": "acme" } });
      expect(response.status, path).toBe(200);
      assertNoForeign(await response.text(), `dashboard ${path}`);
      expect((await fetch(`${started.url}${path}`, { headers: { "x-viewer": "provider" } })).status, path).toBe(200);
    }
    const tokens = (await (await fetch(`${started.url}api/honeytokens`, { headers: { "x-viewer": "acme" } })).json()) as { honeytokens: HoneytokenView[] };
    expect(tokens.honeytokens.map((entry) => entry.id)).toEqual(["ht_bbbbbbbbbbbb"]);
    expect((await fetch(`${started.url}api/incidents/globex-1/triage`, { headers: { "x-viewer": "acme" } })).status).toBe(404);
    // The role's controls are the viewer's, acting on their own tenants only.
    const boot = (await (await fetch(`${started.url}api/bootstrap`, { headers: { "x-viewer": "acme" } })).json()) as { controls: Record<string, boolean>; sections: Record<string, boolean> };
    expect(boot.controls.triage).toBe(true);
    expect(boot.controls.suppress).toBe(true);
    expect(boot.controls.retireHoneytokens).toBe(true);
    expect(boot.sections.honeytokens).toBe(true);
    // Writes aimed at tenant B's records, or untenanted ones.
    expect((await write("api/incidents/globex-1/triage", "PATCH", { status: "resolved" })).status).toBe(404);
    expect((await write("api/incidents/globex-1/comments", "POST", { text: "x" })).status).toBe(404);
    expect((await write("api/triage/bulk", "POST", { ids: ["globex-1"], status: "resolved" })).status).toBe(404);
    expect((await write(`api/suppressions/${globexRule.id}`, "DELETE", {})).status).toBe(404);
    expect((await write("api/suppressions", "POST", { detector: GLOBEX.detector, reason: "x", expiresAt, tenant: "globex" })).status).toBe(403);
    expect((await write("api/honeytokens/ht_aaaaaaaaaaaa/retire", "POST", {})).status).toBe(404);
    expect((await write("api/honeytokens/ht_cccccccccccc/retire", "POST", {})).status).toBe(404);
    expect(retired).toEqual([]);
    expect((await triage.store.get("incident:globex-1"))?.status).toBe("new");
    expect((await triage.suppressions()).length).toBe(2);
    // And their own.
    expect((await write("api/incidents/acme-1/triage", "PATCH", { status: "acknowledged" })).status).toBe(200);
    const rule = (await (await write("api/suppressions", "POST", { detector: ACME.detector, reason: "ours", expiresAt })).json()) as { suppression: { tenant?: string } };
    expect(rule.suppression.tenant).toBe("acme");
    expect((await write("api/honeytokens/ht_bbbbbbbbbbbb/retire", "POST", {})).status).toBe(200);
    expect(retired).toEqual(["ht_bbbbbbbbbbbb"]);
    // Explicit cases are not filtered by tenant yet, so a bound viewer is refused them outright.
    for (const path of ["api/cases", "api/cases/breaches"]) {
      expect((await fetch(`${started.url}${path}`, { headers: { "x-viewer": "acme" } })).status, path).toBe(403);
      expect((await fetch(`${started.url}${path}`, { headers: { "x-viewer": "provider" } })).status, path).toBe(200);
    }
    expect((boot as { cases?: boolean }).cases).toBe(false);
    expect((await write("api/cases", "POST", { title: "globex campaign" })).status).toBe(403);
    expect((await triageStore.listCases()).length).toBe(0);
  });

  it("has a sample here for every dashboard route", () => {
    const missing = dashboardRoutes().filter((route) => !(route in DASHBOARD_SAMPLES));
    expect(missing, "add samples (and tenant handling) for these dashboard routes").toEqual([]);
  });

  // The last number is what acme's stats total: a merged source sums its members, and two of
  // them here hold acme's incidents.
  for (const [label, make, acmeTotal] of [
    ["an in-process management server", (): DashboardSource => managementServerSource(server, store), 3],
    ["a store source", (): DashboardSource => storeSource({ store, subscribe: (listener) => server.broker.subscribe(listener) }), 3],
    [
      "a merged source of members with and without declared tenants",
      (): DashboardSource =>
        mergedSource({
          sources: [
            { name: "acme-only", tenants: ["acme"], source: storeSource({ store: filtered("acme"), subscribe: () => () => undefined }) },
            { name: "globex-only", tenants: ["globex"], source: storeSource({ store: filtered("globex"), subscribe: () => () => undefined }) },
            { name: "shared", source: managementServerSource(server, store) },
          ],
        }),
      6,
    ],
    ["the management API over HTTP", (): DashboardSource => managementApiSource({ url: base, apiKey: "provider-key-0123456789" }), 3],
  ] as const) {
    it(`answers nothing of tenant B's through ${label}`, async () => {
      const page = await dashboard(make());
      for (const paths of Object.values(DASHBOARD_SAMPLES)) {
        for (const path of paths) {
          const response = await fetch(`${page.url}${path.slice(1)}`, { headers: { "x-viewer": "acme" } });
          const text = await response.text();
          expect([200, 403, 404]).toContain(response.status);
          assertNoForeign(text, `dashboard ${path} via ${label} (${response.status})`);
        }
      }
      // And the viewer still sees their own.
      const own = (await (await fetch(`${page.url}api/incidents`, { headers: { "x-viewer": "acme" } })).json()) as { incidents: HoneypotHit[] };
      expect(own.incidents.length).toBeGreaterThan(0);
      expect(own.incidents.every((entry) => entry.sensor?.tenant === "acme")).toBe(true);
      const stats = (await (await fetch(`${page.url}api/stats`, { headers: { "x-viewer": "acme" } })).json()) as { totalIncidents: number };
      expect(stats.totalIncidents).toBe(acmeTotal);
    });
  }

  it("filters the live feed and the counts per viewer", async () => {
    const page = await dashboard(managementServerSource(server, store));
    const controller = new AbortController();
    const response = await fetch(`${page.url}api/events`, { headers: { "x-viewer": "acme" }, signal: controller.signal });
    const reader = response.body!.getReader();
    await new Promise((resolve) => setTimeout(resolve, 50));
    for (const entry of HITS) server.publish(entry);
    let text = "";
    const deadline = Date.now() + 1000;
    while (Date.now() < deadline && (text.match(/event: incident/g)?.length ?? 0) < 3) {
      const chunk = await Promise.race([reader.read(), new Promise<{ value: undefined }>((resolve) => setTimeout(() => resolve({ value: undefined }), 200))]);
      if (chunk.value) text += new TextDecoder().decode(chunk.value);
    }
    controller.abort();
    expect(text.match(/event: incident/g)?.length).toBe(3);
    assertNoForeign(text, "/api/events");
    const counts = (await (await fetch(`${page.url}api/counts`, { headers: { "x-viewer": "acme" } })).json()) as { total: number };
    expect(counts.total).toBe(3);
    const all = (await (await fetch(`${page.url}api/counts`, { headers: { "x-viewer": "provider" } })).json()) as { total: number };
    expect(all.total).toBe(HITS.length);
  });

  it("shows a bound viewer only their tenants' sensors on the Fleet screen", async () => {
    const page = await dashboard(
      mergedSource({
        sources: [
          { name: "acme-eu", tenants: ["acme"], source: { ...storeSource({ store: filtered("acme"), subscribe: () => () => undefined }), sensor: async () => sensorSummary("acme") } },
          { name: "globex-us", tenants: ["globex"], source: { ...storeSource({ store: filtered("globex"), subscribe: () => () => undefined }), sensor: async () => sensorSummary("globex") } },
        ],
      }),
    );
    const fleet = (await (await fetch(`${page.url}api/fleet`, { headers: { "x-viewer": "acme" } })).json()) as { fleet: { members: Array<{ name: string }> } };
    expect(fleet.fleet.members.map((member) => member.name)).toEqual(["acme-eu"]);
    const bootstrap = await (await fetch(`${page.url}api/bootstrap`, { headers: { "x-viewer": "acme" } })).text();
    expect(bootstrap).not.toContain("globex-us");
    const everyone = (await (await fetch(`${page.url}api/fleet`, { headers: { "x-viewer": "provider" } })).json()) as { fleet: { members: unknown[] } };
    expect(everyone.fleet.members).toHaveLength(2);
  });

  it("refuses a bound viewer when the source cannot be narrowed, rather than showing everything", async () => {
    const plain = storeSource({ store, subscribe: () => () => undefined });
    const { forTenants: _ignored, ...unnarrowable } = plain;
    const page = await dashboard(unnarrowable);
    expect((await fetch(`${page.url}api/incidents`, { headers: { "x-viewer": "acme" } })).status).toBe(403);
    expect((await fetch(`${page.url}api/incidents`, { headers: { "x-viewer": "provider" } })).status).toBe(200);
  });
});

/** A store holding only one tenant's hits, as that tenant's own sensor would. */
function filtered(tenant: string): MemoryStore {
  const own = new MemoryStore();
  for (const entry of HITS) if (entry.sensor?.tenant === tenant) void own.record(entry);
  return own;
}
