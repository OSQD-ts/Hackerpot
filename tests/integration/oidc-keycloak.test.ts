import { afterAll, beforeAll, expect, it } from "vitest";
import { HoneypotEngine } from "../../src/core.js";
import { startDashboard, type DashboardAccessEvent, type DashboardServer } from "../../src/dashboard/index.js";
import { backend, describeWith } from "./backend.js";

/**
 * The dashboard's OpenID Connect sign-in against a real Keycloak.
 *
 * The realm (tests/integration/backends/keycloak-realm.json) has one confidential client with
 * PKCE required, a group-membership mapper that puts `groups` in the ID token, and three users:
 * alice in hp-admins, bob in hp-viewers, carol in no group. The browser's part is played with
 * `fetch` and a cookie jar: follow the dashboard to Keycloak's authorization endpoint, post the
 * login form it serves, and carry the code back to the dashboard's callback. Everything the
 * dashboard does from there — discovery, the code exchange with PKCE and the client secret,
 * verifying Keycloak's RS256 ID token, mapping groups to roles — runs as in production.
 */

const issuer = backend("HP_IT_OIDC_ISSUER");
const CLIENT_ID = "hackerpot-dashboard";
const CLIENT_SECRET = "hackerpot-it-secret";
/** Registered with the client in the realm. The dashboard listens elsewhere; the code is carried back by hand. */
const REDIRECT = "http://127.0.0.1:9599/auth/callback";

/** Just enough of a browser's cookie handling for one origin at a time. */
class CookieJar {
  private readonly cookies = new Map<string, string>();
  take(response: Response): void {
    for (const line of response.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const eq = pair!.indexOf("=");
      const name = pair!.slice(0, eq).trim();
      const value = pair!.slice(eq + 1).trim();
      if (value === "" || /max-age=0/i.test(line)) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }
  header(): string {
    return [...this.cookies].map(([name, value]) => `${name}=${value}`).join("; ");
  }
}

const decodeEntities = (text: string): string => text.replace(/&amp;/g, "&").replace(/&#x3d;|&#61;/gi, "=").replace(/&quot;/g, '"');

describeWith(["HP_IT_OIDC_ISSUER"], "dashboard single sign-on against a real Keycloak", () => {
  let dashboard: DashboardServer;
  const events: DashboardAccessEvent[] = [];

  beforeAll(async () => {
    dashboard = await startDashboard(new HoneypotEngine({ enricher: null }), {
      port: 0,
      authThrottle: false,
      controls: { testRequest: true, previewPolicy: true, editPolicy: true },
      onAccess: (event) => events.push(event),
      auth: {
        oidc: {
          issuer: issuer!,
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
          redirectUri: REDIRECT,
          postLogoutRedirectUri: "http://127.0.0.1:9599/",
          roles: { admin: ["hp-admins"], analyst: ["hp-analysts"], viewer: ["hp-viewers"] },
        },
      },
    });
  });

  afterAll(async () => {
    await dashboard?.close();
  });

  /** The whole browser round trip for one user; returns the dashboard's answer to the callback. */
  async function signIn(username: string, password: string): Promise<{ callback: Response; session: string | undefined }> {
    const login = await fetch(`${dashboard.url}auth/login`, { redirect: "manual" });
    expect(login.status).toBe(302);
    const authorize = login.headers.get("location")!;
    expect(authorize.startsWith(`${issuer}/protocol/openid-connect/auth?`)).toBe(true);
    const loginCookie = login.headers
      .getSetCookie()
      .find((line) => line.startsWith("hackerpot-login="))!
      .split(";")[0]!;

    const keycloak = new CookieJar();
    const page = await fetch(authorize, { redirect: "manual" });
    keycloak.take(page);
    expect(page.status).toBe(200);
    const html = await page.text();
    const action = /<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"/.exec(html)?.[1];
    expect(action, "Keycloak's login form").toBeDefined();
    const submitted = await fetch(decodeEntities(action!), {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: keycloak.header() },
      body: new URLSearchParams({ username, password, credentialId: "" }).toString(),
    });
    expect(submitted.status, `Keycloak accepted ${username}'s password`).toBe(302);
    const back = new URL(submitted.headers.get("location")!);
    expect(`${back.origin}${back.pathname}`).toBe(REDIRECT);
    expect(back.searchParams.get("code")).toBeTruthy();

    const callback = await fetch(`${dashboard.url}auth/callback${back.search}`, { redirect: "manual", headers: { cookie: loginCookie } });
    const session = callback.headers
      .getSetCookie()
      .find((line) => line.startsWith("hackerpot-session="))
      ?.split(";")[0]!
      .slice("hackerpot-session=".length);
    return { callback, session: session === "" ? undefined : session };
  }

  const bootstrap = async (session: string): Promise<{ viewer?: { name: string; role: string; csrf?: string; signOut?: string } }> => {
    const response = await fetch(`${dashboard.url}api/bootstrap`, { headers: { cookie: `hackerpot-session=${session}` } });
    expect(response.status).toBe(200);
    return (await response.json()) as never;
  };

  it("signs a member of hp-admins in as admin, through PKCE, the client secret and Keycloak's own signature", async () => {
    const { callback, session } = await signIn("alice", "alice-password");
    expect(callback.status).toBe(303);
    expect(session).toBeDefined();
    const boot = await bootstrap(session!);
    expect(boot.viewer).toMatchObject({ name: "alice", role: "admin" });
    expect(events.at(-1)).toMatchObject({ kind: "login", identity: { name: "alice", role: "admin", via: "oidc" } });
  });

  it("maps hp-viewers to the viewer role", async () => {
    const { callback, session } = await signIn("bob", "bob-password");
    expect(callback.status).toBe(303);
    expect((await bootstrap(session!)).viewer).toMatchObject({ name: "bob", role: "viewer" });
  });

  it("refuses a user in none of the mapped groups, since the default role is none", async () => {
    const { callback, session } = await signIn("carol", "carol-password");
    expect(callback.status).toBe(403);
    expect(session).toBeUndefined();
    expect(events.at(-1)?.kind).toBe("login-failed");
  });

  it("refuses a code Keycloak never issued", async () => {
    const login = await fetch(`${dashboard.url}auth/login`, { redirect: "manual" });
    const loginCookie = login.headers
      .getSetCookie()
      .find((line) => line.startsWith("hackerpot-login="))!
      .split(";")[0]!;
    const state = new URL(login.headers.get("location")!).searchParams.get("state")!;
    const forged = await fetch(`${dashboard.url}auth/callback?code=not-a-code&state=${encodeURIComponent(state)}`, { redirect: "manual", headers: { cookie: loginCookie } });
    expect(forged.status).toBe(403);
  });

  it("signs out through Keycloak's end-session endpoint with the ID token as the hint", async () => {
    const { session } = await signIn("alice", "alice-password");
    const boot = await bootstrap(session!);
    const response = await fetch(`${dashboard.url}auth/logout`, {
      method: "POST",
      headers: { cookie: `hackerpot-session=${session}`, "content-type": "application/json", "x-hackerpot-csrf": boot.viewer!.csrf! },
      body: "{}",
    });
    expect(response.status).toBe(200);
    const { redirect } = (await response.json()) as { redirect: string };
    const url = new URL(redirect);
    expect(`${url.origin}${url.pathname}`).toBe(`${issuer}/protocol/openid-connect/logout`);
    expect(url.searchParams.get("id_token_hint")).toMatch(/^ey/);
    // Keycloak accepts the hint and the registered post-logout URI and sends the browser back.
    const ended = await fetch(redirect, { redirect: "manual" });
    expect(ended.status).toBe(302);
    expect(ended.headers.get("location")).toBe("http://127.0.0.1:9599/");
    expect((await fetch(`${dashboard.url}api/stats`, { headers: { cookie: `hackerpot-session=${session}` } })).status).toBe(401);
  });
});
