import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Redis } from "ioredis";
import { afterEach, describe, expect, it } from "vitest";
import { HoneypotEngine } from "../src/core.js";
import { FileScimStore, MemoryScimStore, RedisScimStore, startDashboard } from "../src/dashboard/index.js";
import type { DashboardOptions, DashboardServer, ScimDirectoryStore } from "../src/dashboard/index.js";
import { ScimDirectory } from "../src/dashboard/scim.js";
import { ManualClock } from "../src/internal/clock.js";
import type { OperatorAction } from "../src/oplog.js";
import { parseConfigText, applyEnvOverrides } from "../src/config/index.js";
import { assertionXml, encode, makeTestKey, readAuthnRequest, responseXml, signElement } from "./saml-idp.js";

/**
 * SCIM provisioning: the identity provider's half of who may sign in. The cases an identity
 * provider actually sends (Entra's capitalised ops and string booleans, Okta's PUT, filtered
 * member removal) and the one the feature exists for: deactivating somebody ends their session.
 */

const IDP = "https://idp.example.test/metadata";
const SP = "https://hackerpot.example.test/saml";
const ACS = "http://127.0.0.1/auth/saml/acs";
const TOKEN = "scim-token-0123456789abcdef0123456789abcdef";
const key = makeTestKey("rsa");

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
});

interface Setup {
  dashboard: DashboardServer;
  clock: ManualClock;
  log: OperatorAction[];
}

async function setup(scim: NonNullable<DashboardOptions["scim"]> = {}, extra: Partial<DashboardOptions> = {}, withToken = true): Promise<Setup> {
  const clock = new ManualClock(Date.parse("2026-12-01T12:00:00Z"));
  const log: OperatorAction[] = [];
  const dashboard = await startDashboard(new HoneypotEngine({ enricher: null }), {
    port: 0,
    clock,
    authThrottle: false,
    operatorLog: { record: (action) => log.push(action) },
    auth: { saml: { idpEntityId: IDP, idpSsoUrl: "https://idp.example.test/sso", idpCertificates: [key.pem], spEntityId: SP, acsUrl: ACS, roles: { admin: ["hp-admins"], viewer: ["hp-viewers"] } } },
    scim: { ...(withToken ? { token: TOKEN } : {}), ...scim },
    ...extra,
  });
  cleanups.push(() => dashboard.close());
  return { dashboard, clock, log };
}

async function scim(s: Setup, method: string, path: string, body?: unknown, token = TOKEN): Promise<{ status: number; json: Record<string, unknown> }> {
  const response = await fetch(`${s.dashboard.url}scim/v2${path}`, {
    method,
    headers: { authorization: `Bearer ${token}`, "content-type": "application/scim+json" },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const text = await response.text();
  return { status: response.status, json: text === "" ? {} : (JSON.parse(text) as Record<string, unknown>) };
}

const PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

async function signIn(s: Setup, nameId: string, groups: string[] = []): Promise<{ status: number; session: string | undefined; body: string }> {
  const login = await fetch(`${s.dashboard.url}auth/login`, { redirect: "manual" });
  const request = readAuthnRequest(login.headers.get("location")!);
  const cookie = login.headers.getSetCookie().find((line) => line.startsWith("hackerpot-saml="))!.split(";")[0]!;
  const o = { requestId: request.id, idpEntityId: IDP, audience: SP, acsUrl: ACS, now: s.clock.now(), nameId, assertionId: `_a${Math.random().toString(16).slice(2)}`, attributes: { groups } };
  const response = await fetch(`${s.dashboard.url}auth/saml/acs`, {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded", cookie, "sec-fetch-site": "cross-site" },
    body: new URLSearchParams({ SAMLResponse: encode(responseXml(o, signElement(assertionXml(o), o.assertionId, key))), RelayState: request.relayState }).toString(),
  });
  const session = response.headers.getSetCookie().find((line) => line.startsWith("hackerpot-session="))?.split(";")[0]?.slice("hackerpot-session=".length);
  return { status: response.status, session, body: await response.text() };
}

async function signedIn(s: Setup, session: string): Promise<{ name: string; role: string } | undefined> {
  const response = await fetch(`${s.dashboard.url}api/bootstrap`, { headers: { cookie: `hackerpot-session=${session}` } });
  return response.status === 200 ? ((await response.json()) as { viewer: { name: string; role: string } }).viewer : undefined;
}

describe("SCIM provisioning", () => {
  it("refuses a missing or wrong bearer token", async () => {
    const s = await setup();
    expect((await scim(s, "GET", "/Users", undefined, "")).status).toBe(401);
    const wrong = await scim(s, "GET", "/Users", undefined, "not-the-token");
    expect(wrong.status).toBe(401);
    expect(wrong.json["schemas"]).toEqual(["urn:ietf:params:scim:api:messages:2.0:Error"]);
    expect(s.dashboard.refusalCounts()["scim:token"]).toBe(2);
  });

  it("is not reachable with a dashboard session, however privileged", async () => {
    const s = await setup();
    await scim(s, "POST", "/Users", { userName: "root@example.com" });
    const { session } = await signIn(s, "root@example.com", ["hp-admins"]);
    const response = await fetch(`${s.dashboard.url}scim/v2/Users`, { headers: { cookie: `hackerpot-session=${session}` } });
    expect(response.status).toBe(401);
  });

  it("accepts the token by its SHA-256 alone", async () => {
    const s = await setup({ tokenSha256: createHash("sha256").update(TOKEN).digest("hex") }, {}, false);
    expect((await scim(s, "GET", "/ServiceProviderConfig")).status).toBe(200);
  });

  it("creates, reads, lists by userName, and refuses duplicates", async () => {
    const s = await setup();
    const created = await scim(s, "POST", "/Users", { schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"], userName: "alice@example.com", displayName: "Alice", emails: [{ value: "alice@example.com", primary: true }], externalId: "ext-1" });
    expect(created.status).toBe(201);
    const id = created.json["id"] as string;
    expect(created.json).toMatchObject({ userName: "alice@example.com", active: true, meta: { resourceType: "User" } });
    expect((await scim(s, "GET", `/Users/${id}`)).json["displayName"]).toBe("Alice");
    const list = await scim(s, "GET", `/Users?filter=${encodeURIComponent('userName eq "ALICE@example.com"')}`);
    expect(list.json).toMatchObject({ totalResults: 1, Resources: [{ id }] });
    expect((await scim(s, "GET", `/Users?filter=${encodeURIComponent('userName eq "nobody"')}`)).json["totalResults"]).toBe(0);
    expect((await scim(s, "GET", `/Users?filter=${encodeURIComponent('title co "x"')}`)).status).toBe(400);
    expect((await scim(s, "POST", "/Users", { userName: "Alice@Example.com" })).status).toBe(409);
    expect(s.log.map((entry) => entry.action)).toEqual(["scim.user.create"]);
  });

  it("requires a provisioned, active user to sign in, and adds SCIM groups to the role map", async () => {
    const s = await setup();
    const unknown = await signIn(s, "bob@example.com", ["hp-admins"]);
    expect(unknown.status).toBe(403);
    expect(unknown.body).toContain("not provisioned");
    const user = await scim(s, "POST", "/Users", { userName: "bob@example.com", active: false });
    expect((await signIn(s, "bob@example.com", ["hp-admins"])).body).toContain("deactivated");
    await scim(s, "PATCH", `/Users/${user.json["id"]}`, { schemas: [PATCH], Operations: [{ op: "Replace", path: "active", value: "True" }] });
    // No group in the assertion, but SCIM put bob in hp-viewers.
    const group = await scim(s, "POST", "/Groups", { displayName: "hp-viewers", members: [{ value: user.json["id"] }] });
    expect(group.status).toBe(201);
    const ok = await signIn(s, "bob@example.com");
    expect(ok.status, ok.body).toBe(303);
    expect(await signedIn(s, ok.session!)).toMatchObject({ name: "bob@example.com", role: "viewer" });
    expect(s.dashboard.refusalCounts()).toMatchObject({ "directory:not-provisioned": 1, "directory:inactive": 1 });
  });

  it("ends the sessions of somebody deactivated (Entra's PATCH), and logs it", async () => {
    const s = await setup();
    const user = await scim(s, "POST", "/Users", { userName: "carol@example.com" });
    const first = await signIn(s, "carol@example.com", ["hp-admins"]);
    const second = await signIn(s, "carol@example.com", ["hp-admins"]);
    expect(await signedIn(s, first.session!)).toBeDefined();
    const patched = await scim(s, "PATCH", `/Users/${user.json["id"]}`, { schemas: [PATCH], Operations: [{ op: "Replace", value: { active: "False" } }] });
    expect(patched.json["active"]).toBe(false);
    expect(await signedIn(s, first.session!)).toBeUndefined();
    expect(await signedIn(s, second.session!)).toBeUndefined();
    expect(s.log.at(-1)).toMatchObject({ actor: "scim", action: "scim.user.update", target: "carol@example.com", detail: { deactivated: true, sessionsEnded: 2 } });
    expect((await signIn(s, "carol@example.com", ["hp-admins"])).status).toBe(403);
  });

  it("ends sessions on delete, on PUT deactivation, and on group removal", async () => {
    const s = await setup();
    const dave = await scim(s, "POST", "/Users", { userName: "dave@example.com" });
    const erin = await scim(s, "POST", "/Users", { userName: "erin@example.com" });
    const frank = await scim(s, "POST", "/Users", { userName: "frank@example.com" });
    const group = await scim(s, "POST", "/Groups", { displayName: "hp-admins", members: [{ value: frank.json["id"] }] });
    const daveSession = (await signIn(s, "dave@example.com", ["hp-admins"])).session!;
    const erinSession = (await signIn(s, "erin@example.com", ["hp-admins"])).session!;
    const frankSession = (await signIn(s, "frank@example.com")).session!;
    expect(await signedIn(s, frankSession)).toMatchObject({ role: "admin" });

    expect((await scim(s, "DELETE", `/Users/${dave.json["id"]}`)).status).toBe(204);
    expect(await signedIn(s, daveSession)).toBeUndefined();
    // Okta replaces the whole user with active false.
    expect((await scim(s, "PUT", `/Users/${erin.json["id"]}`, { userName: "erin@example.com", active: false })).json["active"]).toBe(false);
    expect(await signedIn(s, erinSession)).toBeUndefined();
    // Entra's filtered remove.
    const removed = await scim(s, "PATCH", `/Groups/${group.json["id"]}`, { schemas: [PATCH], Operations: [{ op: "Remove", path: `members[value eq "${frank.json["id"]}"]` }] });
    expect(removed.json["members"]).toEqual([]);
    expect(await signedIn(s, frankSession)).toBeUndefined();
  });

  it("manages groups: add and remove members, filter, exclude members, delete", async () => {
    const s = await setup();
    const a = await scim(s, "POST", "/Users", { userName: "a@example.com" });
    const b = await scim(s, "POST", "/Users", { userName: "b@example.com" });
    const group = await scim(s, "POST", "/Groups", { displayName: "Analysts", externalId: "g-1" });
    const id = group.json["id"] as string;
    await scim(s, "PATCH", `/Groups/${id}`, { schemas: [PATCH], Operations: [{ op: "add", path: "members", value: [{ value: a.json["id"] }, { value: b.json["id"] }] }] });
    expect(((await scim(s, "GET", `/Groups/${id}`)).json["members"] as unknown[]).length).toBe(2);
    await scim(s, "PATCH", `/Groups/${id}`, { schemas: [PATCH], Operations: [{ op: "remove", path: "members", value: [{ value: a.json["id"] }] }] });
    const user = await scim(s, "GET", `/Users/${b.json["id"]}`);
    expect(user.json["groups"]).toMatchObject([{ value: id, display: "Analysts" }]);
    const listed = await scim(s, "GET", `/Groups?filter=${encodeURIComponent('displayName eq "analysts"')}&excludedAttributes=members`);
    expect(listed.json).toMatchObject({ totalResults: 1 });
    expect((listed.json["Resources"] as Array<Record<string, unknown>>)[0]!["members"]).toBeUndefined();
    expect((await scim(s, "PATCH", `/Groups/${id}`, { schemas: [PATCH], Operations: [{ op: "add", path: "members", value: [{ value: "nobody" }] }] })).status).toBe(400);
    expect((await scim(s, "DELETE", `/Groups/${id}`)).status).toBe(204);
    expect((await scim(s, "GET", `/Groups/${id}`)).status).toBe(404);
  });

  it("is bounded: users, bodies, PATCH shape", async () => {
    const s = await setup({ maxUsers: 2 });
    await scim(s, "POST", "/Users", { userName: "1@example.com" });
    await scim(s, "POST", "/Users", { userName: "2@example.com" });
    expect((await scim(s, "POST", "/Users", { userName: "3@example.com" })).json).toMatchObject({ scimType: "tooMany" });
    expect((await scim(s, "POST", "/Users", { userName: "x".repeat(600 * 1024) })).status).toBe(413);
    expect((await scim(s, "PATCH", "/Users/whatever", { Operations: [] })).status).toBe(404);
    const id = ((await scim(s, "GET", "/Users")).json["Resources"] as Array<{ id: string }>)[0]!.id;
    expect((await scim(s, "PATCH", `/Users/${id}`, { Operations: [{ op: "replace", path: "active", value: false }] })).json).toMatchObject({ scimType: "invalidSyntax" });
    expect((await scim(s, "GET", "/Bulk")).status).toBe(404);
  });

  it("is off unless configured, and refused for auth modes without people", async () => {
    const plain = await startDashboard(new HoneypotEngine({ enricher: null }), { port: 0, auth: { token: "a-dashboard-token-0123456789" } });
    cleanups.push(() => plain.close());
    expect((await fetch(`${plain.url}scim/v2/Users`, { headers: { authorization: `Bearer ${TOKEN}` } })).status).toBe(404);
    await expect(startDashboard(new HoneypotEngine({ enricher: null }), { port: 0, auth: { token: "a-dashboard-token-0123456789" }, scim: { token: TOKEN } })).rejects.toThrow(/oidc/);
    await expect(setup({ token: "short" })).rejects.toThrow(/32/);
  });

  it("checks forward auth against the directory on every request", async () => {
    const clock = new ManualClock(Date.parse("2026-12-01T12:00:00Z"));
    const dashboard = await startDashboard(new HoneypotEngine({ enricher: null }), {
      port: 0,
      clock,
      authThrottle: false,
      auth: { forwardAuth: { trustedProxies: ["127.0.0.1"], roles: { viewer: ["staff"] } } },
      scim: { token: TOKEN },
    });
    cleanups.push(() => dashboard.close());
    const s = { dashboard, clock, log: [] };
    const asProxy = (): Promise<Response> => fetch(`${dashboard.url}api/bootstrap`, { headers: { "x-authentik-username": "gina", "x-authentik-groups": "staff" } });
    expect((await asProxy()).status).toBe(401);
    const user = await scim(s, "POST", "/Users", { userName: "gina" });
    expect((await asProxy()).status).toBe(200);
    await scim(s, "PATCH", `/Users/${user.json["id"]}`, { schemas: [PATCH], Operations: [{ op: "replace", path: "active", value: false }] });
    expect((await asProxy()).status).toBe(401);
  });
});

describe("SCIM stores", () => {
  it("keeps the directory in a file, mode 0600, across restarts", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "hp-scim-")), "scim.json");
    const s = await setup({ store: new FileScimStore(path) });
    const user = await scim(s, "POST", "/Users", { userName: "hank@example.com" });
    await scim(s, "POST", "/Groups", { displayName: "hp-admins", members: [{ value: user.json["id"] }] });
    expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(JSON.parse(readFileSync(path, "utf8")).users).toHaveLength(1);
    const directory = new ScimDirectory(new FileScimStore(path), { maxUsers: 10, maxGroups: 10, maxMembers: 10 });
    expect(await directory.ready()).toBe(true);
    expect(directory.admit(["HANK@example.com"])).toMatchObject({ user: { userName: "hank@example.com" }, groups: ["hp-admins"] });
  });

  it("refuses everybody while the store cannot be read", async () => {
    const broken: ScimDirectoryStore = { load: () => Promise.reject(new Error("down")), put: async () => undefined, remove: async () => undefined };
    const directory = new ScimDirectory(broken, { maxUsers: 10, maxGroups: 10, maxMembers: 10 });
    expect(await directory.ready()).toBe(false);
    expect(directory.admit(["anybody"])).toEqual({ refused: "unavailable" });
    expect(await new ScimDirectory(new MemoryScimStore(), { maxUsers: 1, maxGroups: 1, maxMembers: 1 }).ready()).toBe(true);
  });

  it("notices another process's writes through a shared Redis store", async () => {
    const hashes = new Map<string, Map<string, string>>();
    const values = new Map<string, string>();
    const fake = {
      hgetall: async (key: string) => Object.fromEntries(hashes.get(key) ?? []),
      get: async (key: string) => values.get(key) ?? null,
      multi() {
        const ops: Array<() => void> = [];
        const chain = {
          hset: (key: string, field: string, value: string) => (ops.push(() => hashes.set(key, (hashes.get(key) ?? new Map()).set(field, value))), chain),
          hdel: (key: string, field: string) => (ops.push(() => hashes.get(key)?.delete(field)), chain),
          incr: (key: string) => (ops.push(() => values.set(key, String(Number(values.get(key) ?? "0") + 1))), chain),
          exec: async () => ops.forEach((op) => op()),
        };
        return chain;
      },
    } as unknown as Redis;
    const clock = new ManualClock(0);
    const ended: string[][] = [];
    const one = new ScimDirectory(new RedisScimStore({ client: fake }), { maxUsers: 10, maxGroups: 10, maxMembers: 10 }, clock);
    const two = new ScimDirectory(new RedisScimStore({ client: fake }), { maxUsers: 10, maxGroups: 10, maxMembers: 10 }, clock, undefined, (affected) => ended.push(affected));
    await one.ready();
    await two.ready();
    const { user } = await one.createUser({ userName: "ivy" });
    clock.advance(1_500);
    await two.ready();
    expect(two.admit(["ivy"])).toMatchObject({ user: { id: user.id } });
    await one.patchUser(user.id, { schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], Operations: [{ op: "replace", path: "active", value: false }] });
    clock.advance(1_500);
    await two.ready();
    expect(two.admit(["ivy"])).toEqual({ refused: "inactive" });
    expect(ended).toEqual([[user.id]]);
  });
});

describe("[dashboard.scim] in the configuration", () => {
  const base = `[dashboard]\nenabled = true\nauth = "saml"\n[dashboard.saml]\nsp_entity_id = "${SP}"\nacs_url = "https://h.example.test/auth/saml/acs"\nidp_metadata_url = "https://idp.example.test/m"\n`;

  it("parses, takes the token from the environment, and refuses what cannot work", () => {
    const config = parseConfigText(`${base}[dashboard.scim]\nenabled = true\nstore = "file"\npath = "data/scim.json"\n`, "test.toml");
    expect(config.dashboard.scim).toMatchObject({ enabled: true, store: "file" });
    expect(() => applyEnvOverrides(config, {})).toThrow(/DASHBOARD_SCIM_TOKEN/);
    expect(applyEnvOverrides(config, { DASHBOARD_SCIM_TOKEN: TOKEN }).dashboard.scim.token).toBe(TOKEN);
    expect(() => parseConfigText(`${base}[dashboard.scim]\nenabled = true\ntoken = "short"\n`, "test.toml")).toThrow(/32 characters/);
    expect(() => parseConfigText(`[dashboard]\nauth = "token"\ntoken = "0123456789abcdef0123"\n[dashboard.scim]\nenabled = true\ntoken = "${TOKEN}"\n`, "test.toml")).toThrow(/single sign-on/);
    expect(() => parseConfigText(`${base}[dashboard.scim]\nmax_users = 0\n`, "test.toml")).toThrow(/max_users/);
  });
});
