import { createHash, createHmac, generateKeyPairSync, sign, constants, type KeyObject } from "node:crypto";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { HoneypotEngine } from "../src/core.js";
import { startDashboard } from "../src/dashboard/index.js";
import type { DashboardAccessEvent, DashboardOidcOptions, DashboardServer } from "../src/dashboard/index.js";
import { ManualClock } from "../src/internal/clock.js";
import { enableFipsMode, resetFipsModeForTests } from "../src/internal/fips.js";

/**
 * Single sign-on against a provider that lives in this test: discovery, a JWKS, a token
 * endpoint that checks PKCE and the client's secret, and an ID token signed with keys made
 * here. Every check the dashboard makes on that token gets a case where it fails, because a
 * verifier that only ever sees good tokens has not been tested at all.
 */

type Alg = "RS256" | "PS256" | "ES256" | "EdDSA";

interface SigningKey {
  kid: string;
  alg: Alg;
  privateKey: KeyObject;
  publicKey: KeyObject;
}

function makeKey(kid: string, alg: Alg): SigningKey {
  const pair =
    alg === "ES256"
      ? generateKeyPairSync("ec", { namedCurve: "P-256" })
      : alg === "EdDSA"
        ? generateKeyPairSync("ed25519")
        : generateKeyPairSync("rsa", { modulusLength: 2048 });
  return { kid, alg, privateKey: pair.privateKey, publicKey: pair.publicKey };
}

const b64 = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64url");

function signJwt(header: Record<string, unknown>, payload: Record<string, unknown>, key: SigningKey | undefined): string {
  const input = `${b64(header)}.${b64(payload)}`;
  const alg = header["alg"];
  if (key === undefined || alg === "none") return `${input}.`;
  let signature: Buffer;
  if (alg === "EdDSA") signature = sign(null, Buffer.from(input), key.privateKey);
  else if (alg === "PS256") signature = sign("sha256", Buffer.from(input), { key: key.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST });
  else if (alg === "ES256") signature = sign("sha256", Buffer.from(input), { key: key.privateKey, dsaEncoding: "ieee-p1363" });
  else signature = sign("sha256", Buffer.from(input), key.privateKey);
  return `${input}.${signature.toString("base64url")}`;
}

const jwkOf = (key: SigningKey): Record<string, unknown> => ({ ...key.publicKey.export({ format: "jwk" }), kid: key.kid, alg: key.alg, use: "sig" });

const CLIENT_ID = "hackerpot-dashboard";
const CLIENT_SECRET = "s3cret-for-the-dashboard";
const REDIRECT = "http://127.0.0.1/auth/callback";

/** The fake provider. Each knob is what one test turns. */
class FakeProvider {
  server!: Server;
  origin = "";
  /** authentik-style: per application, with the trailing slash. */
  issuerPath = "/application/o/hackerpot/";
  keys: SigningKey[] = [makeKey("k1", "RS256")];
  /** Which key signs, by default the first published. */
  signer: SigningKey | undefined;
  header: (key: SigningKey) => Record<string, unknown> = (key) => ({ alg: key.alg, kid: key.kid, typ: "JWT" });
  claims: (base: Record<string, unknown>) => Record<string, unknown> = (base) => base;
  /** The token to return verbatim, when a test builds its own. */
  rawToken: string | undefined;
  groups: unknown = ["hp-admins"];
  expectAuth: "basic" | "post" | "none" = "basic";
  jwksFetches = 0;
  readonly codes = new Map<string, { nonce: string; challenge: string; redirect: string }>();
  constructor(private readonly clock: ManualClock) {}

  get issuer(): string {
    return `${this.origin}${this.issuerPath}`;
  }

  async start(): Promise<void> {
    this.server = createServer((request, response) => {
      void this.handle(request).then(({ status, body }) => {
        response.writeHead(status, { "content-type": "application/json" });
        response.end(JSON.stringify(body));
      });
    });
    await new Promise<void>((resolve) => this.server.listen(0, "127.0.0.1", resolve));
    this.origin = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }

  async stop(): Promise<void> {
    this.server.closeAllConnections();
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
  }

  /** What the browser would do at the authorization endpoint: the provider hands back a code. */
  authorize(location: string): string {
    const url = new URL(location);
    expect(url.origin + url.pathname).toBe(`${this.issuer}authorize`);
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("response_type")).toBe("code");
    expect(url.searchParams.get("scope")).toBe("openid profile email");
    const code = `code-${this.codes.size + 1}`;
    this.codes.set(code, { nonce: url.searchParams.get("nonce")!, challenge: url.searchParams.get("code_challenge")!, redirect: url.searchParams.get("redirect_uri")! });
    return code;
  }

  private async handle(request: IncomingMessage): Promise<{ status: number; body: unknown }> {
    const url = new URL(request.url ?? "/", this.origin);
    if (url.pathname === `${this.issuerPath}.well-known/openid-configuration`) {
      return {
        status: 200,
        body: {
          issuer: this.issuer,
          authorization_endpoint: `${this.issuer}authorize`,
          token_endpoint: `${this.issuer}token`,
          jwks_uri: `${this.issuer}jwks`,
          end_session_endpoint: `${this.issuer}end-session/`,
        },
      };
    }
    if (url.pathname === `${this.issuerPath}jwks`) {
      this.jwksFetches += 1;
      return { status: 200, body: { keys: this.keys.map(jwkOf) } };
    }
    if (url.pathname === `${this.issuerPath}token` && request.method === "POST") {
      let raw = "";
      for await (const chunk of request) raw += chunk;
      const form = new URLSearchParams(raw);
      const basic = request.headers.authorization;
      if (this.expectAuth === "basic" && basic !== `Basic ${Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString("base64")}`) return { status: 401, body: { error: "invalid_client" } };
      if (this.expectAuth === "post" && (form.get("client_id") !== CLIENT_ID || form.get("client_secret") !== CLIENT_SECRET)) return { status: 401, body: { error: "invalid_client" } };
      const issued = this.codes.get(form.get("code") ?? "");
      this.codes.delete(form.get("code") ?? "");
      if (issued === undefined) return { status: 400, body: { error: "invalid_grant" } };
      // PKCE: the verifier must hash to the challenge the authorization request carried.
      const challenge = createHash("sha256").update(form.get("code_verifier") ?? "").digest("base64url");
      if (challenge !== issued.challenge || form.get("redirect_uri") !== issued.redirect) return { status: 400, body: { error: "invalid_grant" } };
      if (this.rawToken !== undefined) return { status: 200, body: { id_token: this.rawToken, access_token: "a", token_type: "Bearer" } };
      const now = Math.floor(this.clock.now() / 1000);
      const key = this.signer ?? this.keys[0]!;
      const base = { iss: this.issuer, aud: CLIENT_ID, sub: "u-1", iat: now, exp: now + 300, nonce: issued.nonce, preferred_username: "akadmin", email: "ak@example.com", email_verified: true, groups: this.groups };
      return { status: 200, body: { id_token: signJwt(this.header(key), this.claims(base), key), access_token: "a", token_type: "Bearer" } };
    }
    return { status: 404, body: { error: "not found" } };
  }
}

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
});

interface Setup {
  provider: FakeProvider;
  dashboard: DashboardServer;
  clock: ManualClock;
  events: DashboardAccessEvent[];
}

async function setup(oidc: Partial<DashboardOidcOptions> = {}, tweak?: (provider: FakeProvider) => void, extra: Parameters<typeof startDashboard>[1] = {}): Promise<Setup> {
  const clock = new ManualClock(Date.parse("2026-12-01T12:00:00Z"));
  const provider = new FakeProvider(clock);
  tweak?.(provider);
  await provider.start();
  cleanups.push(() => provider.stop());
  const events: DashboardAccessEvent[] = [];
  const dashboard = await startDashboard(new HoneypotEngine({ enricher: null }), {
    port: 0,
    clock,
    authThrottle: false,
    controls: { testRequest: true, previewPolicy: true, editPolicy: true },
    onAccess: (event) => events.push(event),
    auth: {
      oidc: {
        provider: "authentik",
        issuer: provider.issuer,
        clientId: CLIENT_ID,
        clientSecret: CLIENT_SECRET,
        redirectUri: REDIRECT,
        roles: { admin: ["hp-admins"], analyst: ["hp-analysts"], viewer: ["hp-viewers"] },
        ...oidc,
      },
    },
    ...extra,
  });
  cleanups.push(() => dashboard.close());
  return { provider, dashboard, clock, events };
}

const cookieValue = (setCookies: string[], name: string): string | undefined => {
  for (const line of setCookies) if (line.startsWith(`${name}=`)) return line.slice(name.length + 1).split(";")[0];
  return undefined;
};

/** The browser's part: start, visit the provider, come back with the code. */
async function signIn(s: Setup, mutate?: { state?: string; loginCookie?: string; code?: string }): Promise<{ response: Response; session: string | undefined; body: string }> {
  const login = await fetch(`${s.dashboard.url}auth/login`, { redirect: "manual" });
  expect(login.status).toBe(302);
  const location = login.headers.get("location")!;
  const state = new URL(location).searchParams.get("state")!;
  const loginCookie = cookieValue(login.headers.getSetCookie(), "hackerpot-login")!;
  const code = mutate?.code ?? s.provider.authorize(location);
  const callback = await fetch(`${s.dashboard.url}auth/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(mutate?.state ?? state)}`, {
    redirect: "manual",
    headers: { cookie: `hackerpot-login=${mutate?.loginCookie ?? loginCookie}` },
  });
  const value = cookieValue(callback.headers.getSetCookie(), "hackerpot-session");
  return { response: callback, session: value === "" ? undefined : value, body: await callback.text() };
}

const withSession = (session: string, extra: Record<string, string> = {}): Record<string, string> => ({ cookie: `hackerpot-session=${session}`, ...extra });

async function bootstrapOf(s: Setup, session: string): Promise<{ viewer?: { name: string; role: string; csrf?: string; signOut?: string }; controls: Record<string, boolean> }> {
  const response = await fetch(`${s.dashboard.url}api/bootstrap`, { headers: withSession(session) });
  expect(response.status).toBe(200);
  return (await response.json()) as never;
}

const post = (s: Setup, path: string, session: string, body: unknown, csrf?: string): Promise<Response> =>
  fetch(`${s.dashboard.url}${path}`, {
    method: "POST",
    headers: withSession(session, { "content-type": "application/json", ...(csrf === undefined ? {} : { "x-hackerpot-csrf": csrf }) }),
    body: JSON.stringify(body),
  });

describe("signing in with OpenID Connect", () => {
  it("finishes the code flow with PKCE against an authentik-style issuer and keeps a server-side session", async () => {
    const s = await setup();
    const { response, session } = await signIn(s);
    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe("/");
    expect(session).toBeDefined();
    const line = response.headers.getSetCookie().find((entry) => entry.startsWith("hackerpot-session="))!;
    expect(line).toMatch(/HttpOnly/);
    expect(line).toMatch(/SameSite=Lax/);
    // Plain http on loopback: no Secure, and so no __Host- prefix, which requires it.
    expect(line).not.toMatch(/Secure/);

    const boot = await bootstrapOf(s, session!);
    expect(boot.viewer).toMatchObject({ name: "akadmin", role: "admin" });
    expect(boot.viewer?.csrf).toMatch(/^[A-Za-z0-9_-]{20,}$/);
    expect(boot.controls).toEqual({ testRequest: true, previewPolicy: true, editPolicy: true, triage: false, suppress: false, retireHoneytokens: false });
    const page = await fetch(s.dashboard.url, { headers: withSession(session!) });
    expect(page.status).toBe(200);
    expect(await page.text()).toContain("akadmin");
    expect(s.events.map((event) => event.kind)).toEqual(["login"]);
    expect(s.events[0]!.identity).toEqual({ name: "akadmin", role: "admin", via: "oidc" });
  });

  it("sends a browser without a session to sign in, and refuses the API outright", async () => {
    const s = await setup();
    const page = await fetch(s.dashboard.url, { redirect: "manual" });
    expect(page.status).toBe(302);
    expect(page.headers.get("location")).toBe("/auth/login");
    expect((await fetch(`${s.dashboard.url}api/stats`)).status).toBe(401);
    expect((await fetch(`${s.dashboard.url}api/stats`, { headers: withSession("made-up") })).status).toBe(401);
  });

  it("accepts an issuer written without authentik's trailing slash, and holds the token to the provider's spelling", async () => {
    const s = await setup({}, undefined);
    await s.dashboard.close();
    const clock = s.clock;
    const dashboard = await startDashboard(new HoneypotEngine({ enricher: null }), {
      port: 0,
      clock,
      authThrottle: false,
      auth: { oidc: { issuer: s.provider.issuer.slice(0, -1), clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, redirectUri: REDIRECT, roles: { admin: ["hp-admins"] } } },
    });
    cleanups.push(() => dashboard.close());
    const { response } = await signIn({ ...s, dashboard });
    expect(response.status).toBe(303);
  });

  it("presents the secret in the form with client_secret_post", async () => {
    const s = await setup({ tokenEndpointAuth: "client_secret_post" }, (provider) => {
      provider.expectAuth = "post";
    });
    expect((await signIn(s)).response.status).toBe(303);
  });

  it.each(["PS256", "ES256", "EdDSA"] as const)("verifies %s signatures", async (alg) => {
    const s = await setup({}, (provider) => {
      provider.keys = [makeKey(`k-${alg}`, alg)];
    });
    expect((await signIn(s)).response.status).toBe(303);
  });
});

describe("an ID token that must be refused", () => {
  const refused = async (s: Setup, pattern: RegExp, mutate?: Parameters<typeof signIn>[1]): Promise<void> => {
    const { response, session, body } = await signIn(s, mutate);
    expect(response.status).toBe(403);
    expect(session).toBeUndefined();
    expect(body).toMatch(pattern);
    expect(s.events.at(-1)?.kind).toBe("login-failed");
  };

  it("is signed by a key the provider does not publish", async () => {
    const s = await setup({}, (provider) => {
      const impostor = makeKey("k1", "RS256");
      provider.signer = impostor;
    });
    await refused(s, /signature does not verify/);
  });

  it("was issued to another client", async () => {
    const s = await setup({}, (provider) => {
      provider.claims = (base) => ({ ...base, aud: "someone-else" });
    });
    await refused(s, /another client/);
  });

  it("names several audiences and no authorized party, or another authorized party", async () => {
    const s = await setup({}, (provider) => {
      provider.claims = (base) => ({ ...base, aud: [CLIENT_ID, "other"] });
    });
    await refused(s, /several audiences/);
    s.provider.claims = (base) => ({ ...base, azp: "other" });
    await refused(s, /authorized party is another client/);
  });

  it("was issued by somebody else", async () => {
    const s = await setup({}, (provider) => {
      provider.claims = (base) => ({ ...base, iss: "https://evil.example/application/o/hackerpot/" });
    });
    await refused(s, /issued by somebody else/);
  });

  it("differs from the provider's issuer only by its trailing slash", async () => {
    const s = await setup({}, (provider) => {
      provider.claims = (base) => ({ ...base, iss: String(base["iss"]).slice(0, -1) });
    });
    await refused(s, /issued by somebody else/);
  });

  it("has expired, beyond the clock skew", async () => {
    const s = await setup({}, (provider) => {
      provider.claims = (base) => ({ ...base, exp: Number(base["iat"]) - 61 });
    });
    await refused(s, /expired/);
  });

  it("is not valid yet, or was issued in the future", async () => {
    const s = await setup({}, (provider) => {
      provider.claims = (base) => ({ ...base, nbf: Number(base["iat"]) + 120 });
    });
    await refused(s, /not valid yet/);
    s.provider.claims = (base) => ({ ...base, iat: Number(base["iat"]) + 120 });
    await refused(s, /in the future/);
  });

  it("carries another sign-in's nonce", async () => {
    const s = await setup({}, (provider) => {
      provider.claims = (base) => ({ ...base, nonce: "replayed" });
    });
    await refused(s, /nonce/);
  });

  it("claims alg none", async () => {
    const s = await setup({}, (provider) => {
      provider.header = (key) => ({ alg: "none", kid: key.kid });
    });
    await refused(s, /not an accepted asymmetric algorithm/);
  });

  it("is an HMAC over the provider's public key, the classic confusion", async () => {
    const s = await setup({}, (provider) => {
      provider.claims = (base) => base;
    });
    // Built by hand: HS256 keyed with the published public key's PEM.
    const key = s.provider.keys[0]!;
    const now = Math.floor(s.clock.now() / 1000);
    s.provider.rawToken = "placeholder";
    const login = await fetch(`${s.dashboard.url}auth/login`, { redirect: "manual" });
    const location = login.headers.get("location")!;
    const nonce = new URL(location).searchParams.get("nonce")!;
    const input = `${b64({ alg: "HS256", kid: key.kid })}.${b64({ iss: s.provider.issuer, aud: CLIENT_ID, sub: "x", iat: now, exp: now + 300, nonce, groups: ["hp-admins"] })}`;
    const mac = createHmac("sha256", key.publicKey.export({ format: "pem", type: "spki" })).update(input).digest("base64url");
    s.provider.rawToken = `${input}.${mac}`;
    const code = s.provider.authorize(location);
    const state = new URL(location).searchParams.get("state")!;
    const callback = await fetch(`${s.dashboard.url}auth/callback?code=${code}&state=${state}`, {
      redirect: "manual",
      headers: { cookie: `hackerpot-login=${cookieValue(login.headers.getSetCookie(), "hackerpot-login")}` },
    });
    expect(callback.status).toBe(403);
    expect(await callback.text()).toMatch(/not an accepted asymmetric algorithm/);
  });

  it("comes back with a state this browser was not given, or one already used", async () => {
    const s = await setup();
    await refused(s, /state does not match/, { loginCookie: "another-browsers-state" });
    // A state is single use: the same callback a second time is refused.
    const login = await fetch(`${s.dashboard.url}auth/login`, { redirect: "manual" });
    const location = login.headers.get("location")!;
    const state = new URL(location).searchParams.get("state")!;
    const cookie = `hackerpot-login=${cookieValue(login.headers.getSetCookie(), "hackerpot-login")}`;
    const first = await fetch(`${s.dashboard.url}auth/callback?code=${s.provider.authorize(location)}&state=${state}`, { redirect: "manual", headers: { cookie } });
    expect(first.status).toBe(303);
    const again = await fetch(`${s.dashboard.url}auth/callback?code=${s.provider.authorize(location)}&state=${state}`, { redirect: "manual", headers: { cookie } });
    expect(again.status).toBe(403);
    expect(await again.text()).toMatch(/expired or was already used/);
  });

  it("never repeats what the caller sent", async () => {
    const s = await setup();
    const hostile = "<script>alert(1)</script>";
    const response = await fetch(`${s.dashboard.url}auth/callback?state=${encodeURIComponent(hostile)}&error=${encodeURIComponent(hostile)}`, {
      redirect: "manual",
      headers: { cookie: `hackerpot-login=${encodeURIComponent(hostile)}` },
    });
    expect(response.status).toBe(403);
    expect(response.headers.get("content-type")).toMatch(/^text\/plain/);
    expect(await response.text()).not.toContain("<script>");
  });
});

describe("the provider's keys", () => {
  it("are fetched again when a token names a key that appeared after they were cached, and no more often than once a minute", async () => {
    const s = await setup();
    expect((await signIn(s)).response.status).toBe(303);
    expect(s.provider.jwksFetches).toBe(1);

    // The provider rotates.
    const next = makeKey("k2", "ES256");
    s.provider.keys = [next, ...s.provider.keys];
    s.provider.signer = next;
    expect((await signIn(s)).response.status).toBe(303);
    expect(s.provider.jwksFetches).toBe(2);

    // A token naming a key that never existed does not make every callback refetch.
    s.provider.header = (key) => ({ alg: key.alg, kid: "ghost" });
    expect((await signIn(s)).response.status).toBe(403);
    expect((await signIn(s)).response.status).toBe(403);
    expect(s.provider.jwksFetches).toBe(2);
    s.clock.advance(61_000);
    expect((await signIn(s)).response.status).toBe(403);
    expect(s.provider.jwksFetches).toBe(3);
  });
});

describe("roles from the provider's groups", () => {
  it("lets a viewer read and refuses every control on the server, reporting the attempt", async () => {
    const s = await setup({}, (provider) => {
      provider.groups = ["hp-viewers"];
    });
    const { session } = await signIn(s);
    const boot = await bootstrapOf(s, session!);
    expect(boot.viewer?.role).toBe("viewer");
    expect(boot.controls).toEqual({ testRequest: false, previewPolicy: false, editPolicy: false, triage: false, suppress: false, retireHoneytokens: false });
    expect((await fetch(`${s.dashboard.url}api/stats`, { headers: withSession(session!) })).status).toBe(200);

    const apply = await post(s, "api/policy/apply", session!, { rules: [] }, boot.viewer!.csrf);
    expect(apply.status).toBe(403);
    expect(((await apply.json()) as { error: string }).error).toMatch(/your role \(viewer\)/);
    expect((await post(s, "api/test", session!, { text: "GET / HTTP/1.1" }, boot.viewer!.csrf)).status).toBe(403);
    expect((await post(s, "api/filters", session!, { name: "x", query: "", filter: "all" }, boot.viewer!.csrf)).status).toBe(403);
    const denied = s.events.filter((event) => event.kind === "denied");
    expect(denied.map((event) => event.control)).toEqual(["editPolicy", "testRequest", "savedFilters"]);
    expect(denied[0]!.identity?.name).toBe("akadmin");
  });

  it("lets an analyst probe but not change the policy, and an admin do both", async () => {
    const s = await setup({}, (provider) => {
      provider.groups = ["hp-analysts"];
    });
    const analyst = await signIn(s);
    const csrf = (await bootstrapOf(s, analyst.session!)).viewer!.csrf;
    expect((await post(s, "api/test", analyst.session!, { text: "GET /.env HTTP/1.1\nHost: x" }, csrf)).status).toBe(200);
    expect((await post(s, "api/policy/preview", analyst.session!, { rules: [] }, csrf)).status).toBe(200);
    expect((await post(s, "api/policy/apply", analyst.session!, { rules: [] }, csrf)).status).toBe(403);
    // Saved filters are shared state but change nothing in the engine: an analyst keeps them.
    expect((await post(s, "api/filters", analyst.session!, { name: "env probes", query: "path:/.env", filter: "all" }, csrf)).status).toBe(200);

    s.provider.groups = ["hp-viewers", "hp-admins"];
    const admin = await signIn(s);
    const adminCsrf = (await bootstrapOf(s, admin.session!)).viewer!.csrf;
    const applied = await post(s, "api/policy/apply", admin.session!, { rules: [] }, adminCsrf);
    expect(applied.status).toBe(200);
    // Attributed to the person, not to "dashboard".
    expect(await applied.json()).toEqual({ applied: 0, by: "akadmin" });
  });

  it("binds a person to the tenants their groups map to, and refuses one mapped to none", async () => {
    const tenants = { "*": ["soc"], acme: ["acme-security"] };
    const s = await setup({ tenants }, (provider) => {
      provider.groups = ["hp-viewers", "acme-security"];
    });
    const bound = await signIn(s);
    expect(((await bootstrapOf(s, bound.session!)) as { viewer?: { tenants?: string[] } }).viewer?.tenants).toEqual(["acme"]);
    s.provider.groups = ["hp-viewers", "soc"];
    const staff = await signIn(s);
    expect(((await bootstrapOf(s, staff.session!)) as { viewer?: { tenants?: string[] } }).viewer?.tenants).toBeUndefined();
    s.provider.groups = ["hp-viewers"];
    const unmapped = await signIn(s);
    expect(unmapped.response.status).toBe(403);
    expect(unmapped.body).toMatch(/maps to a tenant/);
  });

  it("reads a nested claim path such as Keycloak's realm_access.roles", async () => {
    const s = await setup({ roleClaim: "realm_access.roles" }, (provider) => {
      provider.claims = (base) => ({ ...base, groups: undefined, realm_access: { roles: ["offline_access", "hp-analysts"] } });
    });
    const { session } = await signIn(s);
    expect((await bootstrapOf(s, session!)).viewer?.role).toBe("analyst");
  });

  it("refuses somebody whose groups map to nothing, unless a default role is set", async () => {
    const s = await setup({}, (provider) => {
      provider.groups = ["marketing"];
    });
    const refused = await signIn(s);
    expect(refused.response.status).toBe(403);
    expect(refused.body).toMatch(/maps to a dashboard role/);

    const lenient = await setup({ defaultRole: "viewer" }, (provider) => {
      provider.groups = ["marketing"];
    });
    const { session } = await signIn(lenient);
    expect((await bootstrapOf(lenient, session!)).viewer?.role).toBe("viewer");
  });

  it("refuses email domains that are not allowed, and claims that do not hold the required value", async () => {
    const s = await setup({ allowedDomains: ["corp.example"] });
    expect((await signIn(s)).body).toMatch(/email domain/);
    const t = await setup({ requiredClaims: { email_verified: "true", tenant: "blue" } });
    expect((await signIn(t)).body).toMatch(/required claim tenant/);
  });
});

describe("a session", () => {
  it("needs the page's CSRF token on every write", async () => {
    const s = await setup();
    const { session } = await signIn(s);
    const missing = await post(s, "api/policy/preview", session!, { rules: [] });
    expect(missing.status).toBe(403);
    expect(((await missing.json()) as { error: string }).error).toMatch(/CSRF/);
    expect((await post(s, "api/policy/preview", session!, { rules: [] }, "wrong")).status).toBe(403);
    const csrf = (await bootstrapOf(s, session!)).viewer!.csrf;
    expect((await post(s, "api/policy/preview", session!, { rules: [] }, csrf)).status).toBe(200);
  });

  it("lapses after the idle timeout, and after the absolute lifetime however busy", async () => {
    const s = await setup({ sessionIdleMs: 60_000, sessionMaxMs: 150_000 });
    const { session } = await signIn(s);
    const stats = (): Promise<number> => fetch(`${s.dashboard.url}api/stats`, { headers: withSession(session!) }).then((response) => response.status);
    for (let step = 0; step < 2; step += 1) {
      s.clock.advance(59_000);
      expect(await stats()).toBe(200);
    }
    s.clock.advance(30_000);
    // 148 s in and active all along: still inside the 150 s absolute lifetime.
    expect(await stats()).toBe(200);
    s.clock.advance(3_000);
    expect(await stats()).toBe(401);

    const idle = await signIn(s);
    s.clock.advance(60_000);
    expect((await fetch(`${s.dashboard.url}api/stats`, { headers: withSession(idle.session!) })).status).toBe(401);
  });

  it("is bounded in number: past the cap the oldest ends", async () => {
    const s = await setup({ maxSessions: 2 });
    const first = await signIn(s);
    const second = await signIn(s);
    const third = await signIn(s);
    const status = (session: string): Promise<number> => fetch(`${s.dashboard.url}api/stats`, { headers: withSession(session) }).then((response) => response.status);
    expect(await status(first.session!)).toBe(401);
    expect(await status(second.session!)).toBe(200);
    expect(await status(third.session!)).toBe(200);
  });

  it("ends at sign-out, and the browser is sent to the provider's end-session endpoint", async () => {
    const s = await setup({ postLogoutRedirectUri: "https://hackerpot.example.com/" });
    const { session } = await signIn(s);
    const boot = await bootstrapOf(s, session!);
    expect(boot.viewer?.signOut).toBe("/auth/logout");

    expect((await post(s, "auth/logout", session!, {})).status).toBe(403);
    const response = await post(s, "auth/logout", session!, {}, boot.viewer!.csrf);
    expect(response.status).toBe(200);
    expect(response.headers.getSetCookie().join("\n")).toMatch(/hackerpot-session=;.*Max-Age=0/);
    const { redirect } = (await response.json()) as { redirect: string };
    const url = new URL(redirect);
    expect(`${url.origin}${url.pathname}`).toBe(`${s.provider.issuer}end-session/`);
    expect(url.searchParams.get("id_token_hint")).toMatch(/^ey/);
    expect(url.searchParams.get("post_logout_redirect_uri")).toBe("https://hackerpot.example.com/");
    expect((await fetch(`${s.dashboard.url}api/stats`, { headers: withSession(session!) })).status).toBe(401);
    expect(s.events.map((event) => event.kind)).toEqual(["login", "logout"]);
    expect((await fetch(`${s.dashboard.url}auth/logout`)).status).toBe(405);
  });
});

describe("the sign-in routes", () => {
  it("rate-limit how often one address may start a sign-in", async () => {
    const s = await setup();
    const statuses: number[] = [];
    for (let attempt = 0; attempt < 22; attempt += 1) statuses.push((await fetch(`${s.dashboard.url}auth/login`, { redirect: "manual" })).status);
    expect(statuses.slice(0, 20).every((status) => status === 302)).toBe(true);
    expect(statuses.at(-1)).toBe(429);
  });

  it("count failed callbacks toward the credential throttle", async () => {
    const s = await setup({}, undefined, { authThrottle: { maxAttempts: 2 } });
    for (let attempt = 0; attempt < 2; attempt += 1) await fetch(`${s.dashboard.url}auth/callback?state=x&code=y`, { redirect: "manual" });
    expect((await fetch(`${s.dashboard.url}auth/login`, { redirect: "manual" })).status).toBe(429);
  });
});

describe("configuration the dashboard refuses", () => {
  const engine = new HoneypotEngine({ enricher: null });
  const base = { issuer: "https://auth.example.com/application/o/hp/", clientId: "c", redirectUri: "https://hp.example.com/auth/callback" };

  it.each([
    [{ ...base, issuer: "http://auth.example.com/" }, /must use https/],
    [{ ...base, redirectUri: "http://hp.example.com/auth/callback" }, /redirectUri.*https/],
    [{ ...base, redirectUri: "https://hp.example.com/callback" }, /auth\/callback/],
    [{ ...base, tokenEndpointAuth: "client_secret_post" as const }, /needs `clientSecret`/],
    [{ ...base, defaultRole: "root" as never }, /defaultRole/],
    [{ ...base, roles: { superuser: ["x"] } as never }, /not a role/],
  ])("refuses %o", async (oidc, message) => {
    await expect(startDashboard(engine, { port: 0, auth: { oidc } })).rejects.toThrow(message);
  });

  it("uses a Secure, __Host- cookie when the redirect URI is https", async () => {
    const clock = new ManualClock(Date.parse("2026-12-01T12:00:00Z"));
    const provider = new FakeProvider(clock);
    await provider.start();
    cleanups.push(() => provider.stop());
    const dashboard = await startDashboard(engine, { port: 0, clock, auth: { oidc: { issuer: provider.issuer, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, redirectUri: "https://hp.example.com/auth/callback" } } });
    cleanups.push(() => dashboard.close());
    const login = await fetch(`${dashboard.url}auth/login`, { redirect: "manual" });
    expect(login.headers.getSetCookie()[0]).toMatch(/^__Host-hackerpot-login=[^;]+; Path=\/; HttpOnly; SameSite=Lax; Secure/);
  });
});

describe("single sign-on in FIPS mode", () => {
  afterEach(() => resetFipsModeForTests());

  it("refuses an EdDSA-signed ID token, which no validated FIPS provider verifies", async () => {
    enableFipsMode({ getFips: () => 1, tlsDefaults: false });
    const s = await setup({}, (provider) => {
      provider.keys = [makeKey("k-ed", "EdDSA")];
    });
    const { response, session, body } = await signIn(s);
    expect(response.status).toBe(403);
    expect(session).toBeUndefined();
    expect(body).toMatch(/FIPS mode does not accept/);
  });

  it("still accepts RS256 and ES256", async () => {
    enableFipsMode({ getFips: () => 1, tlsDefaults: false });
    for (const alg of ["RS256", "ES256"] as const) {
      const s = await setup({}, (provider) => {
        provider.keys = [makeKey(`k-${alg}`, alg)];
      });
      expect((await signIn(s)).response.status).toBe(303);
    }
  });
});
