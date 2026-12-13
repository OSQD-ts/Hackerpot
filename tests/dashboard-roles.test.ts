import { afterEach, describe, expect, it } from "vitest";
import { HoneypotEngine } from "../src/core.js";
import { dashboardAccessLine, startDashboard } from "../src/dashboard/index.js";
import type { DashboardAccessEvent, DashboardOptions, DashboardServer } from "../src/dashboard/index.js";
import { claimAt, claimValues, controlsFor, mapRole, MAX_GROUPS } from "../src/dashboard/roles.js";

/**
 * Roles outside single sign-on: forward auth from a trusted proxy (authentik's outpost and
 * its relatives), and the older modes, which must keep meaning exactly what they meant —
 * every granted control — unless a role is set.
 */

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
});

const ALL_CONTROLS = { testRequest: true, previewPolicy: true, editPolicy: true };

async function started(options: DashboardOptions): Promise<{ server: DashboardServer; events: DashboardAccessEvent[] }> {
  const events: DashboardAccessEvent[] = [];
  const server = await startDashboard(new HoneypotEngine({ enricher: null }), { port: 0, controls: ALL_CONTROLS, onAccess: (event) => events.push(event), ...options });
  cleanups.push(() => server.close());
  return { server, events };
}

const AUTHENTIK = (groups: string, user = "akadmin"): Record<string, string> => ({ "x-authentik-username": user, "x-authentik-email": `${user}@example.com`, "x-authentik-groups": groups });
const roles = { admin: ["authentik Admins"], analyst: ["hp-analysts"], viewer: ["hp-viewers"] };

async function boot(server: DashboardServer, headers: Record<string, string>): Promise<Response> {
  return fetch(`${server.url}api/bootstrap`, { headers });
}

describe("forward auth from authentik's proxy outpost", () => {
  it("believes the headers from a trusted proxy and maps pipe-separated groups to a role", async () => {
    const { server } = await started({ auth: { forwardAuth: { trustedProxies: ["127.0.0.1/32"], roles } } });
    const response = await boot(server, AUTHENTIK("hp-viewers|authentik Admins"));
    expect(response.status).toBe(200);
    const body = (await response.json()) as { viewer: { name: string; role: string; signOut?: string }; controls: unknown };
    expect(body.viewer).toEqual({ name: "akadmin", role: "admin" });
    expect(body.controls).toEqual({ ...ALL_CONTROLS, triage: false, suppress: false, retireHoneytokens: false });

    const analyst = (await (await boot(server, AUTHENTIK("hp-analysts"))).json()) as { controls: unknown };
    expect(analyst.controls).toEqual({ testRequest: true, previewPolicy: true, editPolicy: false, triage: false, suppress: false, retireHoneytokens: false });
  });

  it("refuses the same headers from a peer that is not a trusted proxy, rather than admitting anonymously", async () => {
    const { server, events } = await started({ auth: { forwardAuth: { trustedProxies: ["10.9.9.9"], roles } } });
    expect((await boot(server, AUTHENTIK("authentik Admins"))).status).toBe(401);
    expect((await fetch(server.url)).status).toBe(401);
    expect(events.at(-1)).toMatchObject({ kind: "login-failed", reason: expect.stringMatching(/not a trusted proxy/) });
  });

  it("refuses a request from the proxy that names nobody, or whose groups map to no role", async () => {
    const { server, events } = await started({ auth: { forwardAuth: { trustedProxies: ["127.0.0.1"], roles } } });
    expect((await boot(server, {})).status).toBe(401);
    expect((await boot(server, AUTHENTIK("marketing"))).status).toBe(401);
    expect(events.at(-1)).toMatchObject({ kind: "login-failed", identity: { name: "akadmin" } });
  });

  it("never locks out the proxy, whose address every person shares", async () => {
    const { server } = await started({ auth: { forwardAuth: { trustedProxies: ["127.0.0.1"], roles } }, authThrottle: { maxAttempts: 1 } });
    for (let attempt = 0; attempt < 3; attempt += 1) expect((await boot(server, {})).status).toBe(401);
    expect((await boot(server, AUTHENTIK("hp-viewers"))).status).toBe(200);
  });

  it("enforces the role on the server: a viewer's control POST is refused and reported", async () => {
    const { server, events } = await started({ auth: { forwardAuth: { trustedProxies: ["127.0.0.1"], roles } } });
    const response = await fetch(`${server.url}api/policy/apply`, { method: "POST", headers: { ...AUTHENTIK("hp-viewers"), "content-type": "application/json" }, body: JSON.stringify({ rules: [] }) });
    expect(response.status).toBe(403);
    expect(events.at(-1)).toMatchObject({ kind: "denied", control: "editPolicy", identity: { name: "akadmin", role: "viewer", via: "forward-auth" } });
  });

  it("takes other providers' header names: Authelia's Remote-User and comma-separated Remote-Groups", async () => {
    const { server } = await started({
      auth: { forwardAuth: { trustedProxies: ["127.0.0.1"], userHeader: "Remote-User", groupsHeader: "Remote-Groups", groupsSeparator: ",", roles: { analyst: ["ops"] } } },
    });
    const body = (await (await boot(server, { "remote-user": "jo", "remote-groups": "dev, ops" })).json()) as { viewer: unknown };
    expect(body.viewer).toEqual({ name: "jo", role: "analyst" });
  });

  it("bounds the headers it reads", async () => {
    const { server } = await started({ auth: { forwardAuth: { trustedProxies: ["127.0.0.1"], roles, defaultRole: "viewer" } } });
    expect((await boot(server, AUTHENTIK("x", "a".repeat(600)))).status).toBe(401);
    // Past the group cap the rest are not read, so an admin group buried at the end is not found.
    const many = [...Array.from({ length: MAX_GROUPS }, (_, index) => `g${index}`), "authentik Admins"].join("|");
    const body = (await (await boot(server, AUTHENTIK(many))).json()) as { viewer: { role: string } };
    expect(body.viewer.role).toBe("viewer");
  });

  it("refuses to start without trusted proxies, or with one that is not an address", async () => {
    const engine = new HoneypotEngine({ enricher: null });
    await expect(startDashboard(engine, { port: 0, auth: { forwardAuth: { trustedProxies: [] } } })).rejects.toThrow(/trustedProxies/);
    await expect(startDashboard(engine, { port: 0, auth: { forwardAuth: { trustedProxies: ["proxy.local"] } } })).rejects.toThrow(/not addresses or CIDRs/);
  });
});

describe("roles in the older modes", () => {
  const TOKEN = "dashboard-token-0123456789";

  it("leave a token or password with every granted control, as before", async () => {
    const { server } = await started({ auth: { token: TOKEN } });
    const body = (await (await boot(server, { authorization: `Bearer ${TOKEN}` })).json()) as { controls: unknown; viewer?: unknown };
    expect(body.controls).toEqual({ ...ALL_CONTROLS, triage: false, suppress: false, retireHoneytokens: false });
    // A mode that names nobody and holds every power adds nothing to the bootstrap.
    expect(body.viewer).toBeUndefined();
  });

  it("narrow a Basic account to its configured role", async () => {
    const { server, events } = await started({ auth: { username: "ops", password: "pw", role: "viewer" } });
    const authorization = `Basic ${Buffer.from("ops:pw").toString("base64")}`;
    const body = (await (await boot(server, { authorization })).json()) as { controls: unknown; viewer: unknown };
    expect(body.viewer).toEqual({ name: "ops", role: "viewer" });
    const response = await fetch(`${server.url}api/test`, { method: "POST", headers: { authorization, "content-type": "application/json" }, body: JSON.stringify({ text: "GET / HTTP/1.1" }) });
    expect(response.status).toBe(403);
    expect(events.at(-1)).toMatchObject({ kind: "denied", control: "testRequest" });
    await fetch(`${server.url}api/stats`, { headers: { authorization: `Basic ${Buffer.from("ops:nope").toString("base64")}` } });
    expect(events.at(-1)).toMatchObject({ kind: "login-failed" });
  });

  it("let an authorize hook answer with a name and a role, and refuse a role it does not know", async () => {
    const errors: unknown[] = [];
    const { server } = await started({
      auth: { authorize: (request) => (request.headers["x-who"] === "ana" ? { name: "ana", role: "analyst" } : request.headers["x-who"] === "bad" ? ({ name: "x", role: "root" } as never) : false) },
      onError: (error) => errors.push(error),
    });
    const body = (await (await boot(server, { "x-who": "ana" })).json()) as { viewer: unknown; controls: unknown };
    expect(body.viewer).toEqual({ name: "ana", role: "analyst" });
    expect(body.controls).toEqual({ testRequest: true, previewPolicy: true, editPolicy: false, triage: false, suppress: false, retireHoneytokens: false });
    expect((await boot(server, { "x-who": "bad" })).status).toBe(401);
    expect(errors).toHaveLength(1);
  });

  it("refuse a role that is not one", async () => {
    await expect(startDashboard(new HoneypotEngine({ enricher: null }), { port: 0, auth: { token: TOKEN, role: "root" as never } })).rejects.toThrow(/auth.role/);
  });

  it("survive an access hook that throws", async () => {
    const server = await startDashboard(new HoneypotEngine({ enricher: null }), {
      port: 0,
      auth: { token: TOKEN },
      onAccess: () => {
        throw new Error("audit sink down");
      },
    });
    cleanups.push(() => server.close());
    expect((await fetch(`${server.url}api/stats?token=wrong-token-0123456789`)).status).toBe(401);
    expect((await fetch(`${server.url}api/stats?token=${TOKEN}`)).status).toBe(200);
  });
});

describe("mapping groups to roles", () => {
  it("picks the strongest role any group grants, and the fallback otherwise", () => {
    expect(mapRole(["v", "a"], { admin: ["a"], viewer: ["v"] }, "none")).toBe("admin");
    expect(mapRole(["x"], { admin: ["a"] }, "none")).toBeUndefined();
    expect(mapRole(["x"], { admin: ["a"] }, "viewer")).toBe("viewer");
    expect(mapRole([], undefined, undefined)).toBeUndefined();
  });

  it("reads dotted claim paths, whole-key names with dots, strings and arrays", () => {
    const claims = { realm_access: { roles: ["r1", 2] }, "https://example.com/roles": ["ns"], groups: "solo" };
    expect(claimValues(claimAt(claims, "realm_access.roles"))).toEqual(["r1", "2"]);
    expect(claimValues(claimAt(claims, "https://example.com/roles"))).toEqual(["ns"]);
    expect(claimValues(claimAt(claims, "groups"))).toEqual(["solo"]);
    expect(claimAt(claims, "realm_access.missing.deeper")).toBeUndefined();
    expect(claimAt(claims, "__proto__.polluted")).toBeUndefined();
  });

  it("narrows the deployment's controls and never widens them", () => {
    expect(controlsFor("admin", { testRequest: false, previewPolicy: true, editPolicy: false, triage: false, suppress: false, retireHoneytokens: false })).toEqual({ testRequest: false, previewPolicy: true, editPolicy: false, triage: false, suppress: false, retireHoneytokens: false });
    expect(controlsFor("analyst", { ...ALL_CONTROLS, triage: true, suppress: true, retireHoneytokens: true })).toEqual({ testRequest: true, previewPolicy: true, editPolicy: false, triage: true, suppress: false, retireHoneytokens: false });
    expect(controlsFor("viewer", { ...ALL_CONTROLS, triage: true, suppress: true, retireHoneytokens: true })).toEqual({ testRequest: false, previewPolicy: false, editPolicy: false, triage: false, suppress: false, retireHoneytokens: false });
    expect(controlsFor("admin", { ...ALL_CONTROLS, triage: false, suppress: false, retireHoneytokens: true }).retireHoneytokens).toBe(true);
  });

  it("flattens an access event into one log line", () => {
    expect(dashboardAccessLine({ kind: "denied", at: "t", address: "::1", identity: { name: "jo", role: "viewer", via: "oidc" }, control: "editPolicy" })).toEqual({
      kind: "dashboard-access",
      event: "denied",
      at: "t",
      address: "::1",
      identity: "jo",
      role: "viewer",
      via: "oidc",
      control: "editPolicy",
    });
  });
});
