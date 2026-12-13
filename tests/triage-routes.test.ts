import { afterEach, describe, expect, it } from "vitest";
import { parseConfigText } from "../src/config/index.js";
import { HoneypotEngine } from "../src/core.js";
import { availableTabs } from "../src/dashboard/client/query.js";
import { noisyRows, triageAllows } from "../src/dashboard/client/triage-logic.js";
import { startDashboard } from "../src/dashboard/index.js";
import type { DashboardOptions, DashboardServer } from "../src/dashboard/index.js";
import { DEFAULT_ROUTE_SCOPES, ManagementServer, MANAGEMENT_SCOPES, RouteScopes, type ManagementKey } from "../src/management/index.js";
import type { OperatorAction } from "../src/oplog.js";
import { MemoryStore } from "../src/stores/index.js";
import { MemoryTriageStore } from "../src/triage/memory.js";
import { TriageService } from "../src/triage/service.js";
import { hit } from "./helpers.js";

/**
 * Triage over HTTP: the management routes and the scopes that open them, the dashboard's
 * routes and the roles that may use them, and the configuration that turns them on.
 */

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
});

const inAWeek = (): string => new Date(Date.now() + 7 * 86_400_000).toISOString();

function seeded(): { store: MemoryStore; triage: TriageService; log: OperatorAction[] } {
  const store = new MemoryStore();
  store.record(hit({ id: "inc-1", ip: "203.0.113.7" }));
  store.record(hit({ id: "inc-2", ip: "203.0.113.8" }));
  const log: OperatorAction[] = [];
  const triage = new TriageService({ store: new MemoryTriageStore(), operatorLog: { record: (a) => void log.push(a) } });
  return { store, triage, log };
}

describe("the triage scope", () => {
  it("is a scope, reads need incidents:read, triage writes need triage:write and suppression writes admin", () => {
    expect(MANAGEMENT_SCOPES).toContain("triage:write");
    const routes = new RouteScopes(DEFAULT_ROUTE_SCOPES);
    expect(routes.accessFor("GET", "/triage")).toBe("incidents:read");
    expect(routes.accessFor("GET", "/incidents/x/triage")).toBe("incidents:read");
    expect(routes.accessFor("PATCH", "/incidents/x/triage")).toBe("triage:write");
    expect(routes.accessFor("POST", "/cases/ip:1.2.3.4/comments")).toBe("triage:write");
    expect(routes.accessFor("POST", "/triage/bulk")).toBe("triage:write");
    expect(routes.accessFor("GET", "/suppressions")).toBe("incidents:read");
    expect(routes.accessFor("POST", "/suppressions")).toBe("admin");
    expect(routes.accessFor("DELETE", "/suppressions/abc")).toBe("admin");
  });
});

describe("the management triage routes", () => {
  const KEYS: ManagementKey[] = [
    { name: "reader", key: "reader-secret-0001", scopes: ["incidents:read"] },
    { name: "triager", key: "triager-secret-001", scopes: ["incidents:read", "triage:write"] },
    { name: "ops", key: "ops-secret-0000001", scopes: ["admin"] },
  ];

  async function start(withTriage = true) {
    const { store, triage, log } = seeded();
    const server = new ManagementServer({ store, host: "127.0.0.1", port: 0, apiKeys: [], keys: KEYS, ...(withTriage ? { triage } : {}) });
    await server.listen();
    cleanups.push(() => server.close());
    const port = (server.address() as { port: number }).port;
    const call = async (method: string, path: string, key: string, body?: unknown) => {
      const res = await fetch(`http://127.0.0.1:${port}${path}`, {
        method,
        headers: { authorization: `Bearer ${key}`, ...(body !== undefined ? { "content-type": "application/json" } : {}) },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
      const text = await res.text();
      return { status: res.status, body: text.startsWith("{") ? JSON.parse(text) : text };
    };
    return { call, log, triage };
  }

  it("changes status and owner under the key's name, and refuses a read-only key", async () => {
    const { call, log } = await start();
    expect((await call("PATCH", "/incidents/inc-1/triage", "reader-secret-0001", { status: "acknowledged" })).status).toBe(403);
    const res = await call("PATCH", "/incidents/inc-1/triage", "triager-secret-001", { status: "acknowledged", owner: "jo" });
    expect(res.status).toBe(200);
    expect(res.body.triage).toMatchObject({ target: "incident:inc-1", status: "acknowledged", owner: "jo", updatedBy: "triager" });
    expect(log.at(-1)).toMatchObject({ actor: "triager", action: "triage.update", target: "incident:inc-1" });
    expect((await call("GET", "/incidents/inc-1/triage", "reader-secret-0001")).body.triage.status).toBe("acknowledged");
    expect((await call("GET", "/triage?status=acknowledged", "reader-secret-0001")).body.records).toHaveLength(1);
    expect((await call("GET", "/triage?status=closed", "reader-secret-0001")).status).toBe(400);
  });

  it("answers 404 for an unknown incident and 400 for a bad patch", async () => {
    const { call } = await start();
    expect((await call("PATCH", "/incidents/nope/triage", "triager-secret-001", { status: "resolved" })).status).toBe(404);
    expect((await call("PATCH", "/incidents/inc-1/triage", "triager-secret-001", { status: "closed" })).status).toBe(400);
    expect((await call("PATCH", "/cases/host:x/triage", "triager-secret-001", { status: "resolved" })).status).toBe(400);
  });

  it("takes comments on cases and bulk changes", async () => {
    const { call, log } = await start();
    const comment = await call("POST", "/cases/ip:203.0.113.7/comments", "triager-secret-001", { text: "seen at the edge too" });
    expect(comment.status).toBe(201);
    expect(comment.body.triage.comments[0]).toMatchObject({ author: "triager", text: "seen at the edge too" });
    const bulk = await call("POST", "/triage/bulk", "triager-secret-001", { ids: ["inc-1", "inc-2", "missing"], status: "acknowledged" });
    expect(bulk.body).toEqual({ updated: 2, missing: 1 });
    expect(log.map((e) => e.action)).toEqual(["triage.comment", "triage.bulk"]);
  });

  it("keeps suppression writes to admin keys and records them", async () => {
    const { call, log } = await start();
    const input = { detector: "decoy-path", path: "/wp-*", reason: "our own uptime check", expiresAt: inAWeek() };
    expect((await call("POST", "/suppressions", "triager-secret-001", input)).status).toBe(403);
    const created = await call("POST", "/suppressions", "ops-secret-0000001", input);
    expect(created.status).toBe(201);
    expect(created.body.suppression).toMatchObject({ detector: "decoy-path", author: "ops" });
    expect((await call("GET", "/suppressions", "reader-secret-0001")).body.suppressions).toHaveLength(1);
    expect((await call("POST", "/suppressions", "ops-secret-0000001", { detector: "x", reason: "r" })).status).toBe(400);
    const id = created.body.suppression.id as string;
    expect((await call("DELETE", `/suppressions/${id}`, "triager-secret-001")).status).toBe(403);
    expect((await call("DELETE", `/suppressions/${id}`, "ops-secret-0000001")).body).toEqual({ removed: id });
    expect((await call("DELETE", `/suppressions/${id}`, "ops-secret-0000001")).status).toBe(404);
    expect(log.map((e) => [e.actor, e.action])).toEqual([
      ["ops", "triage.suppress"],
      ["ops", "triage.unsuppress"],
    ]);
  });

  it("says triage is off when no service is configured, and adds triage metrics when it is", async () => {
    const off = await start(false);
    expect((await off.call("GET", "/triage", "ops-secret-0000001")).status).toBe(404);
    const on = await start();
    expect((await on.call("GET", "/metrics", "ops-secret-0000001")).body).toContain("hackerpot_triage_open");
  });
});

describe("the dashboard triage routes", () => {
  const who = (name: string, role: string): Record<string, string> => ({ "x-who": `${name}:${role}` });

  async function started(options: Partial<DashboardOptions> = {}) {
    const { store, triage, log } = seeded();
    const server = await startDashboard(new HoneypotEngine({ enricher: null, store }), {
      port: 0,
      triage,
      controls: { triage: true, suppress: true },
      auth: {
        authorize: (request) => {
          const [name, role] = String(request.headers["x-who"] ?? "").split(":");
          return name ? { name, role: role as "viewer" | "analyst" | "admin" } : false;
        },
      },
      ...options,
    });
    cleanups.push(() => server.close());
    return { server, log, triage };
  }

  const send = (server: DashboardServer, method: string, path: string, headers: Record<string, string>, body?: unknown) =>
    fetch(`${server.url}${path}`, { method, headers: { ...headers, ...(body !== undefined ? { "content-type": "application/json" } : {}) }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });

  it("lets an analyst triage and comment, and refuses a viewer", async () => {
    const { server, log } = await started();
    expect((await send(server, "PATCH", "api/incidents/inc-1/triage", who("vic", "viewer"), { status: "acknowledged" })).status).toBe(403);
    const res = await send(server, "PATCH", "api/incidents/inc-1/triage", who("ana", "analyst"), { status: "acknowledged", owner: "ana" });
    expect(res.status).toBe(200);
    expect(((await res.json()) as { triage: { updatedBy: string } }).triage.updatedBy).toBe("ana");
    expect((await send(server, "POST", "api/incidents/inc-1/comments", who("ana", "analyst"), { text: "looking" })).status).toBe(201);
    expect((await send(server, "POST", "api/triage/bulk", who("ana", "analyst"), { ids: ["inc-1", "inc-2"], status: "resolved" })).status).toBe(200);
    // Reads are open to every role that can see incidents.
    const listed = (await (await send(server, "GET", "api/triage", who("vic", "viewer"))).json()) as { records: unknown[] };
    expect(listed.records).toHaveLength(2);
    expect(log.map((e) => [e.actor, e.action])).toEqual([
      ["ana", "triage.update"],
      ["ana", "triage.comment"],
      ["ana", "triage.bulk"],
    ]);
  });

  it("keeps suppressions to admins", async () => {
    const { server } = await started();
    const input = { detector: "decoy-path", reason: "load balancer probe", expiresAt: inAWeek() };
    expect((await send(server, "POST", "api/suppressions", who("ana", "analyst"), input)).status).toBe(403);
    const created = await send(server, "POST", "api/suppressions", who("ada", "admin"), input);
    expect(created.status).toBe(201);
    const { suppression } = (await created.json()) as { suppression: { id: string; author: string } };
    expect(suppression.author).toBe("ada");
    expect((await send(server, "DELETE", `api/suppressions/${suppression.id}`, who("ana", "analyst"))).status).toBe(403);
    expect((await send(server, "DELETE", `api/suppressions/${suppression.id}`, who("ada", "admin"))).status).toBe(200);
  });

  it("refuses a write that is not JSON, and a cross-site write", async () => {
    const { server } = await started();
    const form = await fetch(`${server.url}api/incidents/inc-1/triage`, { method: "PATCH", headers: { ...who("ana", "analyst"), "content-type": "text/plain" }, body: '{"status":"resolved"}' });
    expect([403, 415]).toContain(form.status);
    const crossSite = await fetch(`${server.url}api/incidents/inc-1/triage`, {
      method: "PATCH",
      headers: { ...who("ana", "analyst"), "content-type": "application/json", origin: "https://evil.example", "sec-fetch-site": "cross-site" },
      body: '{"status":"resolved"}',
    });
    expect(crossSite.status).toBe(403);
  });

  it("keeps the routes closed without the control, and tells the page whether triage is on", async () => {
    const { server } = await started({ controls: {} });
    expect((await send(server, "PATCH", "api/incidents/inc-1/triage", who("ada", "admin"), { status: "resolved" })).status).toBe(404);
    expect((await send(server, "GET", "api/incidents/inc-1/triage", who("ada", "admin"))).status).toBe(200);
    const boot = (await (await send(server, "GET", "api/bootstrap", who("ada", "admin"))).json()) as { triage: boolean };
    expect(boot.triage).toBe(true);
    const page = await (await send(server, "GET", "", who("ada", "admin"))).text();
    for (const id of ["pane-suppressions", "tab-suppressions", "f-triage", "st-noisy-panel", "sup-create"]) expect(page).toContain(`id="${id}"`);
  });

  it("refuses the controls without a service, and suppress without authentication", async () => {
    const engine = new HoneypotEngine({ enricher: null });
    await expect(startDashboard(engine, { port: 0, controls: { triage: true } })).rejects.toThrow(/need `triage`/);
    await expect(startDashboard(engine, { port: 0, controls: { suppress: true }, triage: seeded().triage })).rejects.toThrow(/needs authentication/);
  });
});

describe("triage configuration", () => {
  it("is off by default and parses its keys", () => {
    expect(parseConfigText("", "t.toml").triage.enabled).toBe(false);
    const config = parseConfigText('[triage]\nenabled = true\nstore = "file"\npath = "data/t.jsonl"\nmax_comments = 10\nretention = "30d"\n', "t.toml");
    expect(config.triage).toMatchObject({ enabled: true, store: "file", path: "data/t.jsonl", maxComments: 10 });
  });

  it("refuses dashboard triage controls with triage off, and a Redis store with no Redis", () => {
    expect(() => parseConfigText("[dashboard]\nenabled = true\n[dashboard.controls]\ntriage = true\n", "t.toml")).toThrow(/triage/);
    expect(() => parseConfigText('[triage]\nenabled = true\nstore = "redis"\n', "t.toml")).toThrow(/redis/i);
    expect(() => parseConfigText("[triage]\nenabled = true\nmax_comments = 100000\n", "t.toml")).toThrow(/max_comments/);
  });
});

describe("the dashboard's triage view logic", () => {
  it("filters by status, owner and suppression", () => {
    const base = { status: "", owner: "", showSuppressed: false };
    const records = new Map([
      ["incident:a", { target: "incident:a", kind: "incident", status: "resolved", createdAt: "", updatedAt: "", updatedBy: "jo", commentCount: 0 }],
      ["incident:b", { target: "incident:b", kind: "incident", status: "acknowledged", owner: "me", createdAt: "", updatedAt: "", updatedBy: "jo", commentCount: 0 }],
    ]) as never;
    const a = { id: "a" };
    const b = { id: "b" };
    const fresh = { id: "c" };
    expect(triageAllows(fresh, base, records, "me")).toBe(true);
    expect(triageAllows({ id: "c", suppressed: "r1" }, base, records, "me")).toBe(false);
    expect(triageAllows({ id: "c", suppressed: "r1" }, { ...base, showSuppressed: true }, records, "me")).toBe(true);
    expect(triageAllows(a, { ...base, status: "open" }, records, "me")).toBe(false);
    expect(triageAllows(b, { ...base, status: "open" }, records, "me")).toBe(true);
    expect(triageAllows(fresh, { ...base, status: "new" }, records, "me")).toBe(true);
    expect(triageAllows(b, { ...base, owner: "me" }, records, "me")).toBe(true);
    expect(triageAllows(a, { ...base, owner: "me" }, records, "me")).toBe(false);
    expect(triageAllows(a, { ...base, owner: "none" }, records, "me")).toBe(true);
  });

  it("ranks noisy detectors by false positives", () => {
    const incident = (id: string, detector: string, suppressed?: string) => ({ id, detections: [{ detector }], ...(suppressed ? { suppressed } : {}) });
    const status = (target: string, value: string) => [target, { target, status: value }] as const;
    const records = new Map([status("incident:1", "false_positive"), status("incident:2", "false_positive"), status("incident:3", "resolved"), status("incident:4", "false_positive")]) as never;
    const rows = noisyRows([incident("1", "a"), incident("2", "a"), incident("3", "a"), incident("4", "b"), incident("5", "c"), incident("6", "d", "r1")] as never, records);
    expect(rows.map((r) => r.detector)).toEqual(["a", "b", "d"]);
    expect(rows[0]).toMatchObject({ incidents: 3, falsePositives: 2, triaged: 3 });
    expect(rows[2]).toMatchObject({ suppressed: 1 });
  });

  it("shows the suppressions tab only when the control is on", () => {
    const sections = { overview: true, incidents: true, attackers: true, actors: true, timeline: true, map: true, statistics: true, health: true, protocols: true } as never;
    expect(availableTabs(sections)).not.toContain("suppressions");
    expect(availableTabs(sections, false, true)).toContain("suppressions");
  });
});
