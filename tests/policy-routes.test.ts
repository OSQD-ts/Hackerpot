import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { policyApprovalNotices, policyFromSpec, parseConfigText } from "../src/config/index.js";
import { HoneypotEngine } from "../src/core.js";
import { startDashboard, type DashboardServer } from "../src/dashboard/index.js";
import { dashboardActor } from "../src/dashboard/policy-changes.js";
import { ManagementServer, RouteScopes } from "../src/management/index.js";
import { keyActor } from "../src/management/policy-routes.js";
import type { OperatorAction } from "../src/oplog.js";
import { PolicyChanges } from "../src/policy/changes.js";
import { MemoryPolicyHistory } from "../src/policy/history.js";
import { policyCommand, specToToml } from "../src/policy-cli.js";
import { MemoryStore } from "../src/stores/index.js";

/**
 * The surfaces of controlled policy changes: the management API's routes and scopes, the
 * dashboard's routes and who it says its viewers are, and `hackerpot policy`.
 */

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
});

function changesFor(engine: HoneypotEngine, log: OperatorAction[], requireApproval: boolean): PolicyChanges {
  return new PolicyChanges({
    history: new MemoryPolicyHistory(),
    apply: (policy, by) => void engine.reconfigure({ policy }, { by }),
    build: policyFromSpec,
    operatorLog: { record: (action) => log.push(action) },
    requireApproval,
    hits: engine,
  });
}

const FILE_POLICY = { blockThreshold: 40, tarpitThreshold: 15, rules: [] };
const DRAFT = { rules: [{ id: "block-proven", match: { certain: true }, respondWith: "block" }], reason: "proof only" };

describe("the management API's policy routes", () => {
  async function start(requireApproval: boolean) {
    const engine = new HoneypotEngine({ enricher: null });
    const log: OperatorAction[] = [];
    const changes = changesFor(engine, log, requireApproval);
    await changes.start(FILE_POLICY);
    const server = new ManagementServer({
      store: new MemoryStore(),
      host: "127.0.0.1",
      port: 0,
      keys: [
        { name: "alice", key: "alice-secret-00001", scopes: ["policy:write"] },
        { name: "bob", key: "bob-secret-0000001", scopes: ["policy:write", "policy:read"] },
        { name: "reader", key: "reader-secret-0001", scopes: ["policy:read"] },
        { name: "reports", key: "reports-secret-001", scopes: ["stats:read"] },
      ],
      operatorLog: { record: (action) => void log.push(action) },
      policyChanges: changes,
    });
    await server.listen();
    cleanups.push(async () => {
      await changes.close();
      await server.close();
    });
    const port = (server.address() as { port: number }).port;
    const call = async (method: string, path: string, key: string, body?: unknown): Promise<{ status: number; body: any }> => {
      const response = await fetch(`http://127.0.0.1:${port}${path}`, { method, headers: { authorization: `Bearer ${key}`, "content-type": "application/json" }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
      return { status: response.status, body: await response.json() };
    };
    return { call, log, changes, engine, server };
  }

  it("maps every route to policy:read or policy:write", () => {
    const routes = new RouteScopes();
    expect(routes.accessFor("GET", "/policy/versions")).toBe("policy:read");
    expect(routes.accessFor("GET", "/policy/versions/3")).toBe("policy:read");
    expect(routes.accessFor("GET", "/policy/diff")).toBe("policy:read");
    expect(routes.accessFor("GET", "/policy/proposals/p-1")).toBe("policy:read");
    expect(routes.accessFor("POST", "/policy/proposals")).toBe("policy:write");
    expect(routes.accessFor("POST", "/policy/proposals/p-1/approve")).toBe("policy:write");
    expect(routes.accessFor("POST", "/policy/proposals/p-1/reject")).toBe("policy:write");
    expect(routes.accessFor("POST", "/policy/rollback/2")).toBe("policy:write");
    expect(routes.accessFor("DELETE", "/policy/versions/2")).toBe("admin");
  });

  it("applies, lists, shows, diffs and rolls back, each attributed to the key", async () => {
    const { call, log } = await start(false);
    const applied = await call("POST", "/policy/proposals", "alice-secret-00001", DRAFT);
    expect(applied).toMatchObject({ status: 200, body: { version: { id: "2", author: "alice", source: "api", reason: "proof only" } } });
    expect((await call("GET", "/policy/versions", "reader-secret-0001")).body).toMatchObject({ live: "2", backend: "memory", versions: [{ id: "2", rules: 1 }, { id: "1", rules: 0 }] });
    expect((await call("GET", "/policy/versions/2", "reader-secret-0001")).body.version.spec.rules[0]).toMatchObject({ id: "block-proven", match: { certain: true } });
    const diff = await call("GET", "/policy/diff?from=1&to=2", "reader-secret-0001");
    expect(diff.body.diff).toMatchObject({ from: "1", to: "2", same: false, text: ['+ rule "block-proven": respond_with = "block", certain = true'] });
    expect((await call("GET", "/policy/diff", "reader-secret-0001")).status).toBe(400);
    const rolled = await call("POST", "/policy/rollback/1", "bob-secret-0000001", { reason: "too strict" });
    expect(rolled.body.version).toMatchObject({ id: "3", rollbackOf: "1", author: "bob", reason: "too strict" });
    expect(log.filter((entry) => entry.action.startsWith("policy.")).map((entry) => [entry.actor, entry.action])).toEqual([
      ["alice", "policy.apply"],
      ["bob", "policy.rollback"],
    ]);
  });

  it("refuses a write to a read-only key, and every policy read to a stats key", async () => {
    const { call } = await start(false);
    expect((await call("POST", "/policy/proposals", "reader-secret-0001", DRAFT)).status).toBe(403);
    expect((await call("GET", "/policy/versions", "reports-secret-001")).status).toBe(403);
    expect((await call("GET", "/policy/versions/99", "reader-secret-0001")).status).toBe(404);
    expect((await call("POST", "/policy/proposals", "alice-secret-00001", { rules: [{ id: "x", respondWith: "block", match: { nope: 1 } }] })).body.error).toMatch(/unknown key "nope"/);
  });

  it("with approval on, proposes; the proposer cannot approve; another key can", async () => {
    const { call, changes } = await start(true);
    const proposed = await call("POST", "/policy/proposals", "alice-secret-00001", DRAFT);
    expect(proposed.status).toBe(202);
    const id = proposed.body.proposal.id as string;
    expect((await call("POST", `/policy/proposals/${id}/approve`, "alice-secret-00001", {})).status).toBe(403);
    expect(changes.live?.id).toBe("1");
    const approved = await call("POST", `/policy/proposals/${id}/approve`, "bob-secret-0000001", { note: "ok" });
    expect(approved.body.proposal).toMatchObject({ status: "approved", version: "2" });
    expect((await call("GET", "/policy/proposals", "reader-secret-0001")).body.proposals[0]).toMatchObject({ id, status: "approved" });
    expect((await call("POST", `/policy/proposals/${id}/reject`, "bob-secret-0000001", {})).status).toBe(409);
  });

  it("answers 404 when the server was built without a history", async () => {
    const server = new ManagementServer({ store: new MemoryStore(), host: "127.0.0.1", port: 0, keys: [{ name: "r", key: "reader-secret-0001", scopes: ["policy:read"] }] });
    await server.listen();
    cleanups.push(() => server.close());
    const response = await fetch(`http://127.0.0.1:${(server.address() as { port: number }).port}/policy/versions`, { headers: { authorization: "Bearer reader-secret-0001" } });
    expect(response.status).toBe(404);
    expect(((await response.json()) as { error: string }).error).toMatch(/without a policy history/);
  });

  it("names a key as one person, except a certificate admitted on its own", () => {
    expect(keyActor("ops-alice")).toEqual({ name: "ops-alice", distinct: true });
    expect(keyActor("client-certificate").distinct).toBe(false);
    expect(keyActor(undefined).distinct).toBe(false);
  });
});

describe("the dashboard's policy routes", () => {
  /** An authorize hook naming whoever the header names: one person per name. */
  const authorize = (request: { headers: Record<string, string | string[] | undefined> }) => {
    const who = request.headers["x-user"];
    return typeof who === "string" && who !== "" ? { name: who, role: who === "viewer" ? ("viewer" as const) : ("admin" as const) } : false;
  };

  async function start(requireApproval: boolean): Promise<{ server: DashboardServer; changes: PolicyChanges; log: OperatorAction[] }> {
    const engine = new HoneypotEngine({ enricher: null });
    const log: OperatorAction[] = [];
    const changes = changesFor(engine, log, requireApproval);
    await changes.start(FILE_POLICY);
    const server = await startDashboard(engine, { port: 0, auth: { authorize }, controls: { previewPolicy: true, editPolicy: true }, policyChanges: changes });
    cleanups.push(async () => {
      await changes.close();
      await server.close();
    });
    return { server, changes, log };
  }

  const call = async (server: DashboardServer, method: string, path: string, user: string, body?: unknown): Promise<{ status: number; body: any }> => {
    const response = await fetch(`${server.url}api/${path}`, { method, headers: { "x-user": user, "content-type": "application/json", origin: server.url.replace(/\/$/, "") }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
    return { status: response.status, body: await response.json() };
  };

  it("records an apply from the page as a version, with history, diff and rollback", async () => {
    const { server, changes } = await start(false);
    const applied = await call(server, "POST", "policy/apply", "alice", DRAFT);
    expect(applied.body).toMatchObject({ applied: 1, by: "alice", version: { id: "2", source: "dashboard" } });
    const history = await call(server, "GET", "policy/versions", "alice");
    expect(history.body).toMatchObject({ live: "2", viewer: { name: "alice", distinct: true }, versions: [{ id: "2" }, { id: "1" }] });
    expect((await call(server, "GET", "policy/diff?from=1&to=2", "alice")).body.diff.added).toHaveLength(1);
    expect((await call(server, "POST", "policy/rollback/1", "bob", {})).body.version).toMatchObject({ id: "3", rollbackOf: "1", author: "bob" });
    expect(changes.live?.id).toBe("3");
  });

  it("turns an apply into a proposal, and approval needs somebody else", async () => {
    const { server, changes, log } = await start(true);
    const proposed = await call(server, "POST", "policy/apply", "alice", DRAFT);
    expect(proposed.status).toBe(202);
    const id = proposed.body.proposal.id as string;
    expect((await call(server, "POST", `policy/proposals/${id}/approve`, "alice", {})).body.error).toMatch(/cannot also approve/);
    expect((await call(server, "POST", `policy/proposals/${id}/approve`, "bob", {})).body.proposal.status).toBe("approved");
    expect(changes.live?.approvedBy).toEqual(["bob"]);
    expect(log.map((entry) => entry.action)).toEqual(["policy.propose", "policy.approve", "policy.approve", "policy.apply"]);
  });

  it("keeps the writes behind editPolicy and the admin role", async () => {
    const { server } = await start(false);
    expect((await call(server, "POST", "policy/rollback/1", "viewer", {})).status).toBe(403);
    expect((await call(server, "GET", "policy/versions", "viewer")).status).toBe(403);
  });

  it("says when its authentication cannot tell two viewers apart", () => {
    expect(dashboardActor({ name: "admin", role: "admin", via: "basic" })).toMatchObject({ distinct: false, why: expect.stringMatching(/one username and password/) });
    expect(dashboardActor({ name: "", role: "admin", via: "token" })).toMatchObject({ name: "dashboard", distinct: false });
    expect(dashboardActor({ name: "a@example.com", role: "admin", via: "oidc" }).distinct).toBe(true);
    expect(dashboardActor({ name: "alice", role: "admin", via: "authorize" }).distinct).toBe(true);
  });
});

describe("startup notices for four-eyes approval", () => {
  it("say why approval cannot work with one shared password and one key", () => {
    const config = parseConfigText(
      `[policy.change]\nrequire_approval = true\n[dashboard]\nenabled = true\nauth = "basic"\nusername = "admin"\npassword = "a-long-dashboard-password"\n[dashboard.controls]\nedit_policy = true\n[management]\nenabled = true\n[[management.keys]]\nname = "ops"\nkey = "ops-secret-000001"\nscopes = ["policy:write"]\n`,
      "t.toml",
    );
    const notices = policyApprovalNotices(config).join("\n");
    expect(notices).toMatch(/one username and password admits everybody under one name/);
    expect(notices).toMatch(/only one management key may write the policy/);
  });

  it("are silent when approval is off or two named keys may write", () => {
    expect(policyApprovalNotices(parseConfigText("", "t.toml"))).toEqual([]);
    const two = parseConfigText(
      `[policy.change]\nrequire_approval = true\n[management]\nenabled = true\n[[management.keys]]\nname = "a"\nkey = "a-secret-0000001"\nscopes = ["policy:write"]\n[[management.keys]]\nname = "b"\nkey = "b-secret-0000001"\nscopes = ["admin"]\n`,
      "t.toml",
    );
    expect(policyApprovalNotices(two)).toEqual([]);
  });
});

describe("the [policy.change] and [policy.history] sections", () => {
  it("default to off, in memory", () => {
    expect(parseConfigText("", "t.toml").policyChange).toEqual({ requireApproval: false, approversMin: 1, proposalTtlSeconds: 86_400, shadowSeconds: 0, shadowSampleRate: 1, history: { store: "memory", path: "", maxVersions: 200 } });
  });

  it("refuse what would look configured and do nothing", () => {
    expect(() => parseConfigText('[policy.history]\nstore = "file"\n', "t.toml")).toThrow(/path.*required/);
    expect(() => parseConfigText('[policy.history]\npath = "x.jsonl"\n', "t.toml")).toThrow(/never written/);
    expect(() => parseConfigText('[policy.history]\nstore = "redis"\n', "t.toml")).toThrow(/\[store.redis\] is not enabled/);
    expect(() => parseConfigText("[policy.change]\napprovers_min = 0\n", "t.toml")).toThrow(/at least 1/);
    expect(() => parseConfigText('[policy.change]\nproposal_ttl = "0"\n', "t.toml")).toThrow(/greater than 0/);
    expect(() => parseConfigText("[policy.change]\nshadow_sample_rate = 0\n", "t.toml")).toThrow(/greater than 0/);
    expect(() => parseConfigText("[policy.change]\nshadow = \"30d\"\n", "t.toml")).toThrow(/at most/);
    expect(() => parseConfigText("[policy.change]\nrequire_aproval = true\n", "t.toml")).toThrow(/unknown key/);
  });

  it("read durations as the rest of the file does", () => {
    const config = parseConfigText('[policy.change]\nproposal_ttl = "2h"\nshadow = "1d"\n', "t.toml");
    expect(config.policyChange).toMatchObject({ proposalTtlSeconds: 7200, shadowSeconds: 86_400 });
  });
});

describe("hackerpot policy", () => {
  const dir = mkdtempSync(join(tmpdir(), "policy-cli-"));
  const file = (name: string, text: string): string => {
    const path = join(dir, name);
    writeFileSync(path, text);
    return path;
  };
  const run = async (argv: string[], fetchImpl?: typeof fetch, env: NodeJS.ProcessEnv = {}) => {
    let out = "";
    let err = "";
    const code = await policyCommand(argv, () => parseConfigText("", "t.toml"), { out: (text) => void (out += text), err: (text) => void (err += text), env, ...(fetchImpl ? { fetch: fetchImpl } : {}) });
    return { code, out, err };
  };

  it("diff exits 0 for policies that decide alike, 1 when they differ, with the diff on stdout", async () => {
    const a = file("a.toml", '[policy]\nblock_threshold = 40\n[[policy.rules]]\nid = "x"\ndetector = ["d"]\nrespond_with = "tarpit"\n');
    const same = file("same.toml", '[[policy.rules]]\nrespond_with = "tarpit"\ndetector = ["d"]\nid = "x"\n');
    const b = file("b.toml", '[[policy.rules]]\nid = "x"\ndetector = ["d"]\nrespond_with = "block"\n');
    const alike = await run(["diff", a, same]);
    expect(alike).toMatchObject({ code: 0, out: "" });
    expect(alike.err).toMatch(/decide every request alike/);
    const differ = await run(["diff", a, b]);
    expect(differ.code).toBe(1);
    expect(differ.out).toBe('~ rule "x":\n    respond_with: "tarpit" -> "block"\n');
    expect(differ.err).toMatch(/1 changed/);
    expect(JSON.parse((await run(["diff", a, b, "--json"])).out)).toMatchObject({ same: false, changed: [{ id: "x" }] });
  });

  it("diff refuses a bad file as a config error, and the wrong number of files", async () => {
    const bad = file("bad.toml", "[policy]\nblock_threshold = 1\ntarpit_threshold = 5\n");
    await expect(run(["diff", bad, bad])).rejects.toThrow(/must not exceed/);
    await expect(run(["diff", bad])).rejects.toThrow(/expects two configuration files/);
  });

  it("history and rollback talk to the management API with the caller's key", async () => {
    const calls: Array<{ url: string; method: string; auth: string }> = [];
    const fake = (async (url: string, init: RequestInit) => {
      calls.push({ url, method: init.method ?? "GET", auth: (init.headers as Record<string, string>)["authorization"]! });
      const body = url.endsWith("/policy/versions")
        ? { live: "2", backend: "memory", versions: [{ id: "2", createdAt: "t", source: "api", author: "alice", rules: 1, hash: "abcdef0123456789", reason: "r" }] }
        : { version: { id: "3", rollbackOf: "1" } };
      return new Response(JSON.stringify(body), { status: 200 });
    }) as unknown as typeof fetch;
    const env = { MANAGEMENT_URL: "http://127.0.0.1:9500/", MANAGEMENT_API_KEY: "alice-secret" };
    const history = await run(["history"], fake, env);
    expect(history.code).toBe(0);
    expect(history.out).toMatch(/^\* {4}2 {2}t {2}api {7}alice/);
    const rolled = await run(["rollback", "1", "--reason", "too strict"], fake, env);
    expect(rolled.out).toBe("version 3 is live: the rules of version 1\n");
    expect(calls.map((c) => `${c.method} ${c.url} ${c.auth}`)).toEqual(["GET http://127.0.0.1:9500/policy/versions Bearer alice-secret", "POST http://127.0.0.1:9500/policy/rollback/1 Bearer alice-secret"]);
  });

  it("reports the API's refusal on stderr with exit 1", async () => {
    const refusing = (async () => new Response(JSON.stringify({ error: "this key does not have the policy:write scope" }), { status: 403 })) as unknown as typeof fetch;
    const result = await run(["rollback", "1"], refusing, { MANAGEMENT_URL: "http://127.0.0.1:9500", MANAGEMENT_API_KEY: "k" });
    expect(result).toMatchObject({ code: 1, out: "" });
    expect(result.err).toMatch(/policy:write scope/);
  });

  it("refuses a missing key and unknown commands", async () => {
    await expect(run(["history"], undefined, { MANAGEMENT_URL: "http://127.0.0.1:9500" })).rejects.toThrow(/needs a management API key/);
    expect((await run(["nope"])).code).toBe(1);
    await expect(run(["show"], undefined, {})).rejects.toThrow(/expects a version id/);
  });

  it("prints a version as the [policy] section that describes it", () => {
    const text = specToToml({ blockThreshold: 30, tarpitThreshold: 10, preset: "standalone", rules: [{ id: "r", respondWith: "block", reason: "why", match: { certain: true, pathPrefix: ["/a"] } }] });
    expect(text).toBe('[policy]\nblock_threshold = 30\ntarpit_threshold = 10\npreset = "standalone"\n\n[[policy.rules]]\nid = "r"\ncertain = true\npath_prefix = ["/a"]\nrespond_with = "block"\nreason = "why"\n');
    expect(parseConfigText(text, "t.toml").policy.rules[0]).toMatchObject({ id: "r", match: { certain: true, pathPrefix: ["/a"] } });
  });
});
