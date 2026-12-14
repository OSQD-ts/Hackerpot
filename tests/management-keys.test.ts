import { createHash } from "node:crypto";
import * as crypto from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { WebSocket } from "ws";
import { applyEnvOverrides, describeConfig, parseConfigText, planReload } from "../src/config/index.js";
import { DEFAULT_ROUTE_SCOPES, KeyRing, ManagementServer, MANAGEMENT_SCOPES, RouteScopes, type ManagementKey } from "../src/management/index.js";
import { MemoryStore } from "../src/stores/index.js";
import type { OperatorAction, OperatorLogEntry, OperatorLogQuery } from "../src/oplog.js";

vi.mock("node:crypto", async (importOriginal) => {
  const original = await importOriginal<typeof import("node:crypto")>();
  return { ...original, timingSafeEqual: vi.fn(original.timingSafeEqual) };
});

/**
 * Named, scoped, expiring management keys: which route each scope opens, 401 against 403,
 * expiry, digests in the file, and the comparison that must not say which key matched.
 */

const sha = (text: string): string => createHash("sha256").update(text).digest("hex");

const KEYS: ManagementKey[] = [
  { name: "scraper", key: "scraper-secret-0001", scopes: ["metrics:read"] },
  { name: "reports", keySha256: sha("reports-secret-0001"), scopes: ["stats:read"] },
  { name: "feed", key: "feed-secret-000001", scopes: ["ioc:read"] },
  { name: "analyst", key: "analyst-secret-001", scopes: ["incidents:read"] },
  { name: "ops", key: "ops-secret-0000001", scopes: ["admin"] },
  { name: "retired", key: "retired-secret-001", scopes: ["admin"], expires: "2020-01-01" },
];

describe("the key ring", () => {
  it("accepts a key by its secret or by its digest, and names it", () => {
    const ring = new KeyRing(["legacy"], KEYS);
    expect(ring.authenticate("scraper-secret-0001")).toMatchObject({ ok: true, key: { name: "scraper" } });
    expect(ring.authenticate("reports-secret-0001")).toMatchObject({ ok: true, key: { name: "reports" } });
    // A flat api_keys entry is a full-access key, named by position, never by value.
    const legacy = ring.authenticate("legacy");
    expect(legacy.ok && legacy.key.name).toBe("api_keys[0]");
    expect(legacy.ok && [...legacy.key.scopes]).toEqual(["admin"]);
  });

  it("refuses a missing, wrong or expired key, and says which", () => {
    const ring = new KeyRing([], KEYS);
    expect(ring.authenticate(undefined)).toEqual({ ok: false, reason: "missing" });
    expect(ring.authenticate("nope")).toEqual({ ok: false, reason: "invalid" });
    expect(ring.authenticate("retired-secret-001")).toEqual({ ok: false, reason: "expired", name: "retired" });
    expect(ring.expired()).toEqual(["retired"]);
  });

  it("treats expires as an instant", () => {
    const ring = new KeyRing([], [{ name: "k", key: "k-secret", scopes: ["admin"], expires: "2030-01-01T00:00:00Z" }]);
    const at = Date.parse("2030-01-01T00:00:00Z");
    expect(ring.authenticate("k-secret", at - 1).ok).toBe(true);
    expect(ring.authenticate("k-secret", at).ok).toBe(false);
    expect(ring.expiringSoon(86_400_000, at - 1000)).toEqual(["k"]);
  });

  it("compares against every key whatever matches, on equal-length digests", () => {
    const ring = new KeyRing(["a", "b"], KEYS);
    const compare = vi.mocked(crypto.timingSafeEqual);
    for (const presented of ["a", "ops-secret-0000001", "wrong", "a-much-longer-wrong-key-than-any-configured-one"]) {
      compare.mockClear();
      ring.authenticate(presented);
      // One comparison per key, first match, last match or none: the time says nothing about which.
      expect(compare).toHaveBeenCalledTimes(ring.size);
      for (const [left, right] of compare.mock.calls) {
        expect((left as Buffer).length).toBe(32);
        expect((right as Buffer).length).toBe(32);
      }
    }
  });

  it("refuses to build a key with no usable secret or expiry", () => {
    expect(() => new KeyRing([], [{ name: "x", scopes: ["admin"] }])).toThrow(/no secret/);
    expect(() => new KeyRing([], [{ name: "x", keySha256: "abc", scopes: ["admin"] }])).toThrow(/no secret/);
    expect(() => new KeyRing([], [{ name: "x", key: "s", scopes: ["admin"], expires: "soon" }])).toThrow(/not a date/);
  });
});

describe("the route table", () => {
  it("maps every built-in route to a scope", () => {
    const routes = new RouteScopes();
    expect(routes.accessFor("GET", "/health")).toBe("public");
    expect(routes.accessFor("GET", "/incidents")).toBe("incidents:read");
    expect(routes.accessFor("HEAD", "/incidents/abc")).toBe("incidents:read");
    expect(routes.accessFor("GET", "/sessions/198.51.100.1")).toBe("incidents:read");
    expect(routes.accessFor("GET", "/actors/fp")).toBe("incidents:read");
    expect(routes.accessFor("GET", "/stream")).toBe("incidents:read");
    expect(routes.accessFor("GET", "/stats")).toBe("stats:read");
    expect(routes.accessFor("GET", "/ioc.txt")).toBe("ioc:read");
    expect(routes.accessFor("GET", "/metrics")).toBe("metrics:read");
    expect(routes.accessFor("GET", "/oplog")).toBe("admin");
    for (const route of DEFAULT_ROUTE_SCOPES) expect([...MANAGEMENT_SCOPES, "public", "authenticated"]).toContain(route.access);
  });

  it("fails closed: a route nobody mapped needs admin", () => {
    const routes = new RouteScopes();
    expect(routes.accessFor("GET", "/not-a-route")).toBe("admin");
    expect(routes.accessFor("POST", "/incidents")).toBe("admin");
    routes.register({ method: "get", path: /^\/custom\//, access: "ioc:read" });
    expect(routes.accessFor("GET", "/custom/thing")).toBe("ioc:read");
  });

  it("maps the routes other features add: exports read like /ioc, privacy stays admin, probes are public", () => {
    const routes = new RouteScopes();
    expect(routes.accessFor("GET", "/taxii2/")).toBe("ioc:read");
    expect(routes.accessFor("GET", "/taxii2/api/collections/hackerpot-indicators/objects/")).toBe("ioc:read");
    expect(routes.accessFor("POST", "/taxii2/api/collections/hackerpot-indicators/objects/")).toBe("admin");
    expect(routes.accessFor("GET", "/misp/event.json")).toBe("ioc:read");
    expect(routes.accessFor("GET", "/sensor")).toBe("stats:read");
    expect(routes.accessFor("GET", "/ready")).toBe("public");
    expect(routes.accessFor("GET", "/privacy/subjects/203.0.113.7")).toBe("admin");
    expect(routes.accessFor("DELETE", "/privacy/subjects/203.0.113.7")).toBe("admin");
  });
});

describe("a management server with scoped keys", () => {
  let server: ManagementServer | undefined;
  afterEach(async () => {
    await server?.close();
    server = undefined;
  });

  const recorded: OperatorAction[] = [];
  const entries: OperatorLogEntry[] = [];
  const operatorLog = {
    record: (action: OperatorAction) => void recorded.push(action),
    query: (_filter: OperatorLogQuery) => entries,
  };

  async function start(opts: Partial<ConstructorParameters<typeof ManagementServer>[0]> = {}): Promise<number> {
    recorded.length = 0;
    server = new ManagementServer({ store: new MemoryStore(), host: "127.0.0.1", port: 0, apiKeys: [], keys: KEYS, operatorLog, ...opts });
    await server.listen();
    return (server.address() as { port: number }).port;
  }

  const get = async (port: number, path: string, key?: string): Promise<{ status: number; body: any }> => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, { headers: key ? { authorization: `Bearer ${key}` } : {} });
    const text = await res.text();
    return { status: res.status, body: text.startsWith("{") ? JSON.parse(text) : text };
  };

  it("keeps erasure to admin keys and records which key asked", async () => {
    const seen: string[] = [];
    const privacy = {
      export: async (address: string, options: { by?: string }) => {
        seen.push(`export ${address} ${options.by}`);
        return { subject: address, pseudonymized: false, exportedAt: "", stores: [] };
      },
      erase: async (address: string, options: { by?: string }) => {
        seen.push(`erase ${address} ${options.by}`);
        return { subject: address, pseudonymized: false, erasedAt: "", stores: [], memory: {}, errors: [] };
      },
    };
    const port = await start({ privacy: privacy as never });
    const erase = (key: string, query = "") =>
      fetch(`http://127.0.0.1:${port}/privacy/subjects/203.0.113.7${query}`, { method: "DELETE", headers: { authorization: `Bearer ${key}` } });
    expect((await erase("feed-secret-000001")).status).toBe(403);
    expect((await erase("analyst-secret-001")).status).toBe(403);
    expect((await get(port, "/privacy/subjects/203.0.113.7", "reports-secret-0001")).status).toBe(403);
    expect(seen).toEqual([]);
    expect((await erase("ops-secret-0000001", "?by=ticket-42")).status).toBe(200);
    expect(seen).toEqual(["erase 203.0.113.7 ops (for ticket-42)"]);
  });

  it("opens each route to its scope and answers 403 outside it", async () => {
    const port = await start();
    const cases: Array<[string, string, number]> = [
      ["/metrics", "scraper-secret-0001", 200],
      ["/stats", "scraper-secret-0001", 403],
      ["/stats", "reports-secret-0001", 200],
      ["/incidents", "reports-secret-0001", 403],
      ["/ioc", "feed-secret-000001", 200],
      ["/ioc.txt", "feed-secret-000001", 200],
      ["/incidents", "feed-secret-000001", 403],
      ["/incidents", "analyst-secret-001", 200],
      ["/sessions", "analyst-secret-001", 200],
      ["/actors", "analyst-secret-001", 200],
      ["/metrics", "analyst-secret-001", 403],
      ["/oplog", "analyst-secret-001", 403],
      ["/incidents", "ops-secret-0000001", 200],
      ["/metrics", "ops-secret-0000001", 200],
      ["/oplog", "ops-secret-0000001", 200],
    ];
    for (const [path, key, status] of cases) {
      const res = await get(port, path, key);
      expect({ path, key, status: res.status }).toEqual({ path, key, status });
      if (status === 403) expect(res.body.error).toMatch(/does not have the .+ scope/);
    }
  });

  it("answers 401 to a wrong key and to an expired one, 403 only to a valid key out of scope", async () => {
    const port = await start();
    const wrong = await get(port, "/stats", "nope");
    expect(wrong.status).toBe(401);
    expect(wrong.body.error).toBe("unauthorized");
    const expired = await get(port, "/stats", "retired-secret-001");
    expect(expired.status).toBe(401);
    expect(expired.body.error).toMatch(/expired/);
    expect((await get(port, "/stats", "scraper-secret-0001")).status).toBe(403);
    // An unknown path is still 404 for a key that could have reached it, 403 for one that could not.
    expect((await get(port, "/nowhere", "ops-secret-0000001")).status).toBe(404);
    expect((await get(port, "/nowhere", "scraper-secret-0001")).status).toBe(403);
    expect((await get(port, "/health")).status).toBe(200);
  });

  it("keeps the flat api_keys working as full-access keys", async () => {
    const port = await start({ apiKeys: ["legacy-key"], keys: [] });
    for (const path of ["/incidents", "/stats", "/ioc", "/metrics", "/oplog"]) expect((await get(port, path, "legacy-key")).status).toBe(200);
  });

  it("counts refusals by reason, and keeps the brute-force backoff for wrong keys only", async () => {
    const port = await start();
    await get(port, "/stats", "scraper-secret-0001");
    await get(port, "/stats", "retired-secret-001");
    for (let i = 0; i < 25; i += 1) await get(port, "/stats", `wrong-${i}`);
    expect((await get(port, "/stats", "ops-secret-0000001")).status).toBe(429);
    expect(server!.refusals).toMatchObject({ forbidden: 1, expired: 1 });
    expect(server!.refusals.unauthenticated).toBe(19);
    expect(server!.refusals.throttled).toBeGreaterThan(0);
    const metrics = await server!.metricsText();
    expect(metrics).toContain('hackerpot_management_refused_total{reason="forbidden"} 1');
    expect(metrics).toContain("# TYPE hackerpot_management_refused_total counter");
  });

  it("records refusals in the operator log under the key's name or as anonymous", async () => {
    const port = await start();
    await get(port, "/stats", "scraper-secret-0001");
    await get(port, "/stats", "nope");
    await get(port, "/stats", "retired-secret-001");
    expect(recorded.map((r) => [r.actor, r.action, r.target, r.outcome])).toEqual([
      ["scraper", "auth.forbidden", "/stats", "refused"],
      ["anonymous", "auth.refused", "/stats", "refused"],
      ["retired", "auth.refused", "/stats", "refused"],
    ]);
    // The presented secret is never recorded.
    expect(JSON.stringify(recorded)).not.toContain("nope");
  });

  it("serves the operator log to admin keys, filtered", async () => {
    const port = await start();
    const res = await get(port, "/oplog?since=2020-01-01&actor=ops&action=config.&limit=abc", "ops-secret-0000001");
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ entries: [] });
    await server!.close();
    server = new ManagementServer({ store: new MemoryStore(), host: "127.0.0.1", port: 0, apiKeys: ["k"] });
    await server.listen();
    const off = await get((server.address() as { port: number }).port, "/oplog", "k");
    expect(off.status).toBe(404);
    expect(off.body.error).toMatch(/operator log is off/);
  });

  it("enforces the scope on the live feed, 403 apart from 401", async () => {
    const port = await start();
    const open = (key: string): Promise<number> =>
      new Promise((resolve) => {
        const ws = new WebSocket(`ws://127.0.0.1:${port}/stream?api_key=${key}`);
        ws.on("open", () => {
          ws.close();
          resolve(101);
        });
        ws.on("unexpected-response", (_req, res) => resolve(res.statusCode ?? 0));
        ws.on("error", () => resolve(-1));
      });
    expect(await open("analyst-secret-001")).toBe(101);
    expect(await open("scraper-secret-0001")).toBe(403);
    expect(await open("nope")).toBe(401);
  });

  it("swaps keys in place, so a revoked key stops working without a restart", async () => {
    const port = await start();
    expect((await get(port, "/stats", "reports-secret-0001")).status).toBe(200);
    server!.setKeys([], KEYS.filter((k) => k.name !== "reports"));
    expect((await get(port, "/stats", "reports-secret-0001")).status).toBe(401);
    expect(() => server!.setKeys([], [{ name: "bad", scopes: ["admin"] }])).toThrow();
    expect((await get(port, "/stats", "ops-secret-0000001")).status).toBe(200);
  });
});

describe("[[management.keys]] in the config file", () => {
  const parse = (text: string) => parseConfigText(text, "test.toml");
  const base = '[management]\n[[management.keys]]\nname = "prom"\nscopes = ["metrics:read"]\n';

  it("parses named keys and turns the API on", () => {
    const config = parse(`${base}key = "s3cret"\nexpires = "2030-01-01"\n`);
    expect(config.management.enabled).toBe(true);
    expect(config.management.keys).toEqual([{ name: "prom", key: "s3cret", scopes: ["metrics:read"], expires: "2030-01-01" }]);
  });

  it("refuses what would look configured and match nothing", () => {
    expect(() => parse(`${base}key = "a"\nkey_sha256 = "${sha("a")}"\n`)).toThrow(/both key and key_sha256/);
    expect(() => parse(`${base}key_sha256 = "abc"\n`)).toThrow(/64 hex digits/);
    expect(() => parse(`${base}key = "a"\nexpires = "someday"\n`)).toThrow(/not an ISO-8601 date/);
    expect(() => parse('[[management.keys]]\nname = "x"\nkey = "a"\nscopes = ["incidents:write"]\n')).toThrow(/incidents:write is not a scope/);
    expect(() => parse('[[management.keys]]\nname = "x"\nkey = "a"\nscopes = []\n')).toThrow(/scopes.*required/);
    expect(() => parse('[[management.keys]]\nname = "x"\nkey = "a"\nscopes = ["admin"]\n[[management.keys]]\nname = "x"\nkey = "b"\nscopes = ["admin"]\n')).toThrow(/used twice/);
    expect(() => parse('[[management.keys]]\nname = "has space"\nkey = "a"\nscopes = ["admin"]\n')).toThrow(/name/);
    expect(() => parse(`${base}key = "a"\nkye = "typo"\n`)).toThrow(/kye/);
  });

  it("takes the secret from MANAGEMENT_KEY_<NAME>, and refuses a key left without one", () => {
    const config = applyEnvOverrides(parse(base), { MANAGEMENT_KEY_PROM: "from-env" });
    expect(config.management.keys[0]!.key).toBe("from-env");
    expect(() => applyEnvOverrides(parse(base), {})).toThrow(/has no secret.*MANAGEMENT_KEY_PROM/);
    expect(() => applyEnvOverrides(parse(`${base}key = "a"\n`), { MANAGEMENT_KEY_OTHER: "x" })).toThrow(/names no \[\[management.keys\]\] entry/);
  });

  it("never prints a key or its digest", () => {
    const text = describeConfig(parse(`${base}key = "very-secret-value"\n[[management.keys]]\nname = "d"\nkey_sha256 = "${sha("x")}"\nscopes = ["admin"]\n`));
    expect(text).not.toContain("very-secret-value");
    expect(text).not.toContain(sha("x"));
    expect(text).toContain('"name": "prom"');
  });

  it("reloads keys live, and leaves the rest of [management] a restart", () => {
    const running = parse(`${base}key = "a"\n`);
    expect(planReload(running, parse(`${base}key = "b"\n`))).toMatchObject({ applied: ["management.keys"], requiresRestart: [] });
    expect(planReload(running, parse(`[management]\nport = 9600\n[[management.keys]]\nname = "prom"\nscopes = ["metrics:read"]\nkey = "a"\n`)).requiresRestart.map((r) => r.key)).toEqual(["management"]);
  });
});
