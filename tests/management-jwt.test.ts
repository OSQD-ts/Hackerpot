import { createHmac, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import { applyEnvOverrides, parseConfigText } from "../src/config/index.js";
import { enableFipsMode, resetFipsModeForTests } from "../src/internal/fips.js";
import { ManualClock } from "../src/internal/clock.js";
import { looksLikeJwt, ManagementJwtVerifier, ManagementRateLimiter, ManagementServer, managementJwtProblem, type ManagementJwtOptions } from "../src/management/index.js";
import { MemoryStore } from "../src/stores/index.js";
import type { OperatorAction } from "../src/oplog.js";

/**
 * Identity-provider bearer tokens on the management API, and per-identity request budgets:
 * which tokens are admitted, which are refused and how, what a token may read, and what
 * happens past a budget.
 */

const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
const ed = generateKeyPairSync("ed25519");
let rotated = generateKeyPairSync("ec", { namedCurve: "P-256" });
let rotatedKid = "ec-rotated-0";

const b64 = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64url");

/** Signs a compact JWS. `alg` picks how; `header` overrides anything. */
function token(claims: Record<string, unknown>, options: { alg?: string; kid?: string; key?: KeyObject; header?: Record<string, unknown>; raw?: (input: string) => string } = {}): string {
  const alg = options.alg ?? "RS256";
  const header = { alg, typ: "JWT", ...(options.kid !== undefined ? { kid: options.kid } : alg === "RS256" ? { kid: "rsa-1" } : alg === "ES256" ? { kid: "ec-1" } : alg === "EdDSA" ? { kid: "ed-1" } : {}), ...options.header };
  const input = `${b64(header)}.${b64(claims)}`;
  if (options.raw) return `${input}.${options.raw(input)}`;
  const key = options.key ?? (alg === "RS256" ? rsa.privateKey : alg === "ES256" ? ec.privateKey : ed.privateKey);
  const signature = alg === "EdDSA" ? sign(null, Buffer.from(input), key) : alg === "ES256" ? sign("sha256", Buffer.from(input), { key, dsaEncoding: "ieee-p1363" }) : sign("sha256", Buffer.from(input), key);
  return `${input}.${signature.toString("base64url")}`;
}

const ISSUER = "https://idp.example.test/";
const now = (): number => Math.floor(Date.now() / 1000);
const claims = (extra: Record<string, unknown> = {}): Record<string, unknown> => ({ iss: ISSUER, aud: "hackerpot-api", sub: "alice", exp: now() + 300, iat: now(), scope: "hp.read", ...extra });

let jwksServer: http.Server;
let jwksUrl: string;
let jwksHits = 0;
let jwksDown = false;
const jwks = (): unknown => ({
  keys: [
    { ...rsa.publicKey.export({ format: "jwk" }), kid: "rsa-1", use: "sig", alg: "RS256" },
    { ...ec.publicKey.export({ format: "jwk" }), kid: "ec-1", use: "sig" },
    { ...ed.publicKey.export({ format: "jwk" }), kid: "ed-1" },
    { ...rotated.publicKey.export({ format: "jwk" }), kid: rotatedKid },
    // A symmetric key in the set is never used: HS* is refused before any key is looked at.
    { kty: "oct", kid: "hmac", k: "c2VjcmV0" },
  ],
});

beforeAll(async () => {
  jwksServer = http.createServer((_req, res) => {
    jwksHits += 1;
    if (jwksDown) {
      res.statusCode = 503;
      return res.end();
    }
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify(jwks()));
  });
  await new Promise<void>((resolve) => jwksServer.listen(0, "127.0.0.1", resolve));
  jwksUrl = `http://127.0.0.1:${(jwksServer.address() as AddressInfo).port}/jwks`;
});
afterAll(async () => {
  await new Promise<void>((resolve) => jwksServer.close(() => resolve()));
});

const options = (extra: Partial<ManagementJwtOptions> = {}): ManagementJwtOptions => ({
  issuer: ISSUER,
  audience: ["hackerpot-api"],
  jwksUrl,
  scopes: { "hp.read": ["incidents:read", "stats:read"], "hp.admin": ["admin"] },
  ...extra,
});

describe("the token verifier", () => {
  afterEach(() => {
    resetFipsModeForTests();
    jwksDown = false;
  });

  it("admits RS256, ES256 and EdDSA tokens, named by subject and scoped by mapped claims", async () => {
    const verifier = new ManagementJwtVerifier(options());
    for (const alg of ["RS256", "ES256", "EdDSA"]) {
      const check = await verifier.verify(token(claims(), { alg }));
      expect(check.ok, alg).toBe(true);
      if (check.ok) {
        expect(check.token.name).toBe("jwt:alice");
        expect([...check.token.scopes].sort()).toEqual(["incidents:read", "stats:read"]);
        expect(check.token.tenants).toBeUndefined();
      }
    }
    // Arrays (`scp`) and unmapped values: only mapped values grant anything.
    const scp = await verifier.verify(token(claims({ scope: undefined, scp: ["hp.admin", "something.else"] })));
    expect(scp.ok && [...scp.token.scopes]).toEqual(["admin"]);
  });

  it.each([
    ["alg none", () => token(claims(), { alg: "none", raw: () => "" }), /never accepted/],
    ["HS256 keyed with the public key", () => token(claims(), { alg: "HS256", kid: "rsa-1", raw: (input) => createHmac("sha256", rsa.publicKey.export({ type: "spki", format: "pem" })).update(input).digest("base64url") }), /never accepted/],
    ["an RS256 header on an EC key", () => token(claims(), { alg: "RS256", kid: "ec-1", key: rsa.privateKey }), /no usable key/],
    ["a forged signature", () => token(claims(), { key: generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey }), /signature/],
    ["the wrong issuer", () => token(claims({ iss: "https://evil.example/" })), /issued by somebody else/],
    ["the wrong audience", () => token(claims({ aud: ["other-api"] })), /another audience/],
    ["no expiry", () => token(claims({ exp: undefined })), /no expiry/],
    ["not valid yet", () => token(claims({ nbf: now() + 3600 })), /not valid yet/],
    ["issued in the future", () => token(claims({ iat: now() + 3600 })), /future/],
    ["a lifetime past the ceiling", () => token(claims({ exp: now() + 3 * 86_400 })), /longer than max_lifetime_seconds/],
    ["no subject", () => token(claims({ sub: undefined })), /no subject/],
    ["a crit header", () => token(claims(), { header: { crit: ["exp"] } }), /critical/],
  ])("refuses %s", async (_name, make, reason) => {
    const check = await new ManagementJwtVerifier(options()).verify(make());
    expect(check.ok).toBe(false);
    if (!check.ok) {
      expect(check.reason).toBe("invalid");
      expect(check.detail).toMatch(reason);
    }
  });

  it("says expired, and forbidden for a token that maps to nothing", async () => {
    const verifier = new ManagementJwtVerifier(options());
    expect(await verifier.verify(token(claims({ exp: now() - 3600, iat: now() - 3700 })))).toMatchObject({ ok: false, reason: "expired" });
    expect(await verifier.verify(token(claims({ scope: "unrelated" })))).toMatchObject({ ok: false, reason: "forbidden" });
  });

  it("binds tenants from a claim, refuses a token in no tenant group, and reads * as every tenant", async () => {
    const verifier = new ManagementJwtVerifier(options({ tenantClaims: ["groups"], tenants: { "acme-soc": ["acme"], "provider-soc": ["*"] } }));
    const bound = await verifier.verify(token(claims({ groups: ["acme-soc", "staff"] })));
    expect(bound.ok && [...(bound.token.tenants ?? [])]).toEqual(["acme"]);
    const all = await verifier.verify(token(claims({ groups: ["provider-soc", "acme-soc"] })));
    expect(all.ok && all.token.tenants).toBeUndefined();
    expect(await verifier.verify(token(claims({ groups: ["staff"] })))).toMatchObject({ ok: false, reason: "forbidden" });
  });

  it("reads nested claims by dotted path", async () => {
    const verifier = new ManagementJwtVerifier(options({ scopeClaims: ["realm_access.roles"], subjectClaim: "preferred_username" }));
    const check = await verifier.verify(token(claims({ scope: undefined, preferred_username: "bob", realm_access: { roles: ["hp.admin"] } })));
    expect(check.ok && check.token.name).toBe("jwt:bob");
  });

  it("refuses EdDSA in FIPS mode, and refuses it as configuration", async () => {
    enableFipsMode({ getFips: () => 1, tlsDefaults: false });
    const verifier = new ManagementJwtVerifier(options());
    expect(await verifier.verify(token(claims(), { alg: "EdDSA" }))).toMatchObject({ ok: false, detail: expect.stringMatching(/FIPS/) });
    expect((await verifier.verify(token(claims(), { alg: "ES256" }))).ok).toBe(true);
    expect(() => new ManagementJwtVerifier(options({ algorithms: ["EdDSA"] }))).toThrow(/FIPS/);
  });

  it("refuses an algorithm left off the configured list", async () => {
    const verifier = new ManagementJwtVerifier(options({ algorithms: ["ES256"] }));
    expect(await verifier.verify(token(claims()))).toMatchObject({ ok: false, detail: expect.stringMatching(/not in \[management.jwt\] algorithms/) });
  });

  it("fetches the key set once, again on an unknown kid at most once a minute, and keeps it when the provider is down", async () => {
    const clock = new ManualClock(Date.now());
    const verifier = new ManagementJwtVerifier(options(), clock);
    const before = jwksHits;
    await verifier.verify(token(claims()));
    await verifier.verify(token(claims(), { alg: "ES256" }));
    expect(jwksHits - before).toBe(1);
    // A rotation: a kid the cached set does not hold triggers one refetch.
    rotated = generateKeyPairSync("ec", { namedCurve: "P-256" });
    rotatedKid = "ec-rotated-1";
    // Within the minute after the first fetch, an unknown kid is refused without a fetch.
    expect((await verifier.verify(token(claims(), { alg: "ES256", kid: rotatedKid, key: rotated.privateKey }))).ok).toBe(false);
    expect(jwksHits - before).toBe(1);
    clock.advance(61_000);
    expect((await verifier.verify(token(claims(), { alg: "ES256", kid: rotatedKid, key: rotated.privateKey }))).ok).toBe(true);
    expect(jwksHits - before).toBe(2);
    // Garbage kids within the minute do not fetch again.
    for (let i = 0; i < 5; i += 1) await verifier.verify(token(claims(), { alg: "ES256", kid: `nope-${i}` }));
    expect(jwksHits - before).toBe(2);
    // Down past the refresh: the keys already held keep working.
    jwksDown = true;
    clock.advance(3_700_000);
    const later = Math.floor(clock.now() / 1000);
    expect((await verifier.verify(token(claims({ iat: later, exp: later + 300 }))))).toMatchObject({ ok: true });
  });

  it("answers unavailable when no key set was ever fetched, without hammering the provider", async () => {
    jwksDown = true;
    const verifier = new ManagementJwtVerifier(options());
    const before = jwksHits;
    expect(await verifier.verify(token(claims()))).toMatchObject({ ok: false, reason: "unavailable" });
    expect(await verifier.verify(token(claims()))).toMatchObject({ ok: false, reason: "unavailable" });
    expect(jwksHits - before).toBe(1);
  });

  it("tells a token from a key by shape", () => {
    expect(looksLikeJwt(token(claims()))).toBe(true);
    expect(looksLikeJwt("plain-api-key-0001")).toBe(false);
    expect(looksLikeJwt("a.b.c")).toBe(false);
  });

  it("refuses configuration that could never admit anything, or would admit too much", () => {
    expect(managementJwtProblem(options({ jwksUrl: "http://idp.example.test/jwks" }))).toMatch(/https/);
    expect(managementJwtProblem(options({ algorithms: ["HS256" as never] }))).toMatch(/never accepted/);
    expect(managementJwtProblem(options({ scopes: {} }))).toMatch(/scopes is empty/);
    expect(managementJwtProblem(options({ scopes: { x: ["write-everything" as never] } }))).toMatch(/not a scope/);
    expect(managementJwtProblem(options({ tenantClaims: ["groups"] }))).toMatch(/tenants maps no claim value/);
    expect(managementJwtProblem(options({ audience: [] }))).toMatch(/audience/);
    expect(managementJwtProblem(options())).toBeUndefined();
  });
});

describe("the rate limiter", () => {
  it("lets a minute's allowance through, then says how long to wait, and refills evenly", () => {
    const clock = new ManualClock(0);
    const limiter = new ManagementRateLimiter({ perMinute: 6, clock });
    for (let i = 0; i < 6; i += 1) expect(limiter.take("k", undefined).ok).toBe(true);
    expect(limiter.take("k", undefined)).toEqual({ ok: false, retryAfterSeconds: 10, limit: "identity" });
    clock.advance(10_000);
    expect(limiter.take("k", undefined).ok).toBe(true);
    // Its own limit wins; 0 is unlimited.
    for (let i = 0; i < 100; i += 1) expect(limiter.take("unlimited", 0).ok).toBe(true);
  });

  it("shares a tenant's budget across its identities without charging a refused identity", () => {
    const limiter = new ManagementRateLimiter({ perMinute: 0, tenantPerMinute: 2, clock: new ManualClock(0) });
    const acme = new Set(["acme"]);
    expect(limiter.take("a", undefined, acme).ok).toBe(true);
    expect(limiter.take("b", undefined, acme).ok).toBe(true);
    expect(limiter.take("c", undefined, acme)).toMatchObject({ ok: false, limit: "tenant" });
    expect(limiter.take("d", undefined, new Set(["other"])).ok).toBe(true);
  });

  it("holds a bounded number of buckets", () => {
    const limiter = new ManagementRateLimiter({ perMinute: 5, maxBuckets: 3, clock: new ManualClock(0) });
    for (let i = 0; i < 10; i += 1) limiter.take(`id-${i}`, undefined);
    expect(limiter.size).toBe(3);
  });

  it("refuses a limit past the ceiling rather than clamping it", () => {
    expect(() => new ManagementRateLimiter({ perMinute: 10_000_000 })).toThrow(/0 to/);
  });
});

describe("the management API with tokens and budgets", () => {
  let server: ManagementServer | undefined;
  const recorded: OperatorAction[] = [];
  afterEach(async () => {
    await server?.close();
    server = undefined;
    recorded.length = 0;
  });

  const start = async (extra: Partial<ConstructorParameters<typeof ManagementServer>[0]> = {}): Promise<number> => {
    server = new ManagementServer({
      store: new MemoryStore(),
      host: "127.0.0.1",
      port: 0,
      keys: [{ name: "reports", key: "reports-secret-0001", scopes: ["stats:read"], rateLimit: 2 }],
      jwt: options({ tenantClaims: ["groups"], tenants: { "acme-soc": ["acme"], ops: ["*"] } }),
      operatorLog: { record: (action) => recorded.push(action) },
      ...extra,
    });
    await server.listen();
    return (server.address() as AddressInfo).port;
  };
  const get = (port: number, path: string, credential?: string): Promise<Response> => fetch(`http://127.0.0.1:${port}${path}`, { headers: credential ? { authorization: `Bearer ${credential}` } : {} });

  it("admits a token beside the keys, applies its scopes and tenants, and refuses it where it falls short", async () => {
    const port = await start();
    const ops = token(claims({ groups: ["ops"] }));
    expect((await get(port, "/incidents", ops)).status).toBe(200);
    expect((await get(port, "/oplog", ops)).status).toBe(403);
    // Bound to a tenant: a filtered route answers, a route that cannot filter refuses.
    const acme = token(claims({ sub: "carol", groups: ["acme-soc"], scope: "hp.admin" }));
    expect((await get(port, "/incidents", acme)).status).toBe(200);
    expect((await get(port, "/oplog", acme)).status).toBe(403);
    expect((await get(port, "/stats", "reports-secret-0001")).status).toBe(200);
    const expired = await get(port, "/incidents", token(claims({ exp: now() - 3600, iat: now() - 3700, groups: ["ops"] })));
    expect(expired.status).toBe(401);
    expect(expired.headers.get("www-authenticate")).toBe("Bearer");
    expect(recorded.some((a) => a.action === "auth.refused" && (a.detail as { reason?: string }).reason === "jwt-expired")).toBe(true);
    expect(recorded.some((a) => a.action === "auth.forbidden" && a.actor === "jwt:carol")).toBe(true);
  });

  it("answers 503 when the provider's keys cannot be fetched, without spending the peer's failure budget", async () => {
    const port = await start({ jwt: { ...options(), jwksUrl: "http://127.0.0.1:1/jwks", jwksTimeoutMs: 200 } });
    const res = await get(port, "/incidents", token(claims()));
    expect(res.status).toBe(503);
    expect(res.headers.get("retry-after")).toBe("10");
  });

  it("throttles a key past its own limit with 429 and Retry-After, and counts it", async () => {
    const port = await start();
    expect((await get(port, "/stats", "reports-secret-0001")).status).toBe(200);
    expect((await get(port, "/stats", "reports-secret-0001")).status).toBe(200);
    const third = await get(port, "/stats", "reports-secret-0001");
    expect(third.status).toBe(429);
    expect(Number(third.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);
    expect(server!.refusals.rate_limited).toBe(1);
    expect(server!.refusals.throttled).toBe(0);
    expect(recorded.some((a) => a.action === "auth.throttled" && a.actor === "reports")).toBe(true);
    const metrics = await (await get(port, "/metrics", token(claims({ groups: ["ops"], scope: "hp.admin" })))).text();
    expect(metrics).toContain('hackerpot_management_refused_total{reason="rate_limited"} 1');
  });

  it("throttles a token subject at the default, and a tenant across its subjects", async () => {
    const port = await start({ rateLimit: 1, tenantRateLimit: 2 });
    const alice = token(claims({ groups: ["ops"] }));
    expect((await get(port, "/incidents", alice)).status).toBe(200);
    expect((await get(port, "/incidents", alice)).status).toBe(429);
    const subject = (sub: string): string => token(claims({ sub, groups: ["acme-soc"] }));
    expect((await get(port, "/incidents", subject("a1"))).status).toBe(200);
    expect((await get(port, "/incidents", subject("a2"))).status).toBe(200);
    const third = await get(port, "/incidents", subject("a3"));
    expect(third.status).toBe(429);
    expect((await third.json()) as { error: string }).toEqual({ error: "this tenant's request budget is spent" });
  });

  it("accepts a token on the live feed's upgrade, and refuses a bad one", async () => {
    const port = await start();
    const open = (credential: string): Promise<number> =>
      new Promise((resolve) => {
        const ws = new WebSocket(`ws://127.0.0.1:${port}/stream`, { headers: { authorization: `Bearer ${credential}` } });
        ws.on("open", () => {
          ws.close();
          resolve(101);
        });
        ws.on("unexpected-response", (_req, res) => resolve(res.statusCode ?? 0));
        ws.on("error", () => resolve(-1));
      });
    expect(await open(token(claims({ groups: ["ops"] })))).toBe(101);
    expect(await open(token(claims({ groups: ["ops"], aud: "other" })))).toBe(401);
  });
});

describe("[management.jwt] and rate limits in the config file", () => {
  const base = `[management]\nenabled = true\n`;
  it("reads a token-only management API and per-key limits", () => {
    const config = parseConfigText(
      `${base}rate_limit = 600\ntenant_rate_limit = 1200\n[[management.keys]]\nname = "r"\nkey = "r-secret-000001"\nscopes = ["stats:read"]\nrate_limit = 0\n[management.jwt]\nissuer = "${ISSUER}"\naudience = "hackerpot-api"\njwks_url = "https://idp.example.test/jwks"\ntenant_claims = ["groups"]\n[management.jwt.scopes]\n"hp.read" = ["incidents:read"]\n[management.jwt.tenants]\n"acme-soc" = ["acme"]\n`,
      "test.toml",
    );
    expect(config.management.jwt).toMatchObject({ enabled: true, audience: ["hackerpot-api"], scopeClaims: ["scope", "scp"], scopes: { "hp.read": ["incidents:read"] }, tenants: { "acme-soc": ["acme"] } });
    expect(config.management).toMatchObject({ rateLimit: 600, tenantRateLimit: 1200 });
    expect(config.management.keys[0]!.rateLimit).toBe(0);
    // Tokens alone are enough to turn the API on, with or without the environment's say.
    const tokenOnly = parseConfigText(`${base}[management.jwt]\nissuer = "${ISSUER}"\naudience = "a"\njwks_url = "https://idp.example.test/jwks"\n[management.jwt.scopes]\nx = ["admin"]\n`, "test.toml");
    expect(() => applyEnvOverrides(tokenOnly, {})).not.toThrow();
  });

  it.each([
    ['algorithms = ["HS256"]', /never are/],
    ['algorithms = ["none"]', /never are/],
    ['jwks_url = "http://idp.example.test/jwks"', /https/],
    ["clock_skew_seconds = 3600", /clock_skew_seconds/],
    ["max_lifetime_seconds = 1", /max_lifetime_seconds/],
    ["surprise = 1", /unknown key/],
  ])("refuses %s", (line, reason) => {
    const jwksLine = line.startsWith("jwks_url") ? "" : 'jwks_url = "https://idp.example.test/jwks"\n';
    expect(() => parseConfigText(`${base}[management.jwt]\nissuer = "${ISSUER}"\naudience = "a"\n${jwksLine}${line}\n[management.jwt.scopes]\nx = ["admin"]\n`, "test.toml")).toThrow(reason);
  });

  it("refuses a limit past the ceiling", () => {
    expect(() => parseConfigText(`${base}api_keys = ["k-000000000000001"]\nrate_limit = 5000000\n`, "test.toml")).toThrow(/rate_limit/);
  });
});
