import { describe, expect, it } from "vitest";
import { applyEnvOverrides, buildDashboardOptions, describeConfig, parseConfig } from "../src/config/index.js";

/**
 * `[dashboard.oidc]`, `[dashboard.forward_auth]` and `[dashboard] role` as the file states
 * them. The failure each check prevents is a section that looks configured and is not: a
 * filled-in single sign-on block under `auth = "basic"`, a forward-auth mode trusting no proxy.
 */

const OIDC = {
  issuer: "https://auth.example.com/application/o/hackerpot/",
  client_id: "hackerpot",
  redirect_uri: "https://hp.example.com/auth/callback",
};

describe("[dashboard.oidc]", () => {
  it("builds single sign-on options the dashboard accepts, presets left to the library", () => {
    const config = parseConfig({ dashboard: { auth: "oidc", oidc: { ...OIDC, provider: "authentik", client_secret: "s", roles: { admin: ["authentik Admins"] }, required_claims: { email_verified: "true" } } } }, "<test>");
    const options = buildDashboardOptions(config);
    expect(options.auth).toMatchObject({
      oidc: { provider: "authentik", issuer: OIDC.issuer, clientId: "hackerpot", clientSecret: "s", redirectUri: OIDC.redirect_uri, roles: { admin: ["authentik Admins"], analyst: [], viewer: [] }, defaultRole: "none", requiredClaims: { email_verified: "true" } },
    });
    const oidc = (options.auth as unknown as { oidc: Record<string, unknown> }).oidc;
    expect(oidc["scopes"]).toBeUndefined();
    expect(oidc["roleClaim"]).toBeUndefined();
  });

  it("requires the issuer, the client id and the redirect URI", () => {
    expect(() => parseConfig({ dashboard: { auth: "oidc", oidc: { ...OIDC, client_id: "" } } }, "<test>")).toThrow(/oidc\.client_id\] is required/);
  });

  it("is validated by the dashboard's own rules, naming the file's keys", () => {
    expect(() => parseConfig({ dashboard: { auth: "oidc", oidc: { ...OIDC, issuer: "http://auth.example.com/" } } }, "<test>")).toThrow(/issuer.*https/);
    expect(() => parseConfig({ dashboard: { auth: "oidc", oidc: { ...OIDC, redirect_uri: "https://hp.example.com/" } } }, "<test>")).toThrow(/redirect_uri/);
  });

  it("is refused when filled in under another auth mode", () => {
    expect(() => parseConfig({ dashboard: { token: "a-token-of-sixteen-chars", oidc: OIDC } }, "<test>")).toThrow(/auth is not "oidc"/);
  });

  it("rejects an unknown key, in the section and in its roles", () => {
    expect(() => parseConfig({ dashboard: { auth: "oidc", oidc: { ...OIDC, client_secert: "x" } } }, "<test>")).toThrow(/unknown key: client_secert/);
    expect(() => parseConfig({ dashboard: { auth: "oidc", oidc: { ...OIDC, roles: { superuser: ["x"] } } } }, "<test>")).toThrow(/unknown key: superuser/);
  });

  it("takes the client secret from DASHBOARD_OIDC_CLIENT_SECRET, and says so when a secret method has none", () => {
    const config = parseConfig({ dashboard: { auth: "oidc", oidc: { ...OIDC, token_endpoint_auth: "client_secret_post" } } }, "<test>");
    expect(() => applyEnvOverrides(structuredClone(config), {})).toThrow(/DASHBOARD_OIDC_CLIENT_SECRET/);
    const applied = applyEnvOverrides(config, { DASHBOARD_OIDC_CLIENT_SECRET: "from-env" });
    expect(applied.dashboard.oidc.clientSecret).toBe("from-env");
    // Printing the config never shows it.
    expect(describeConfig(applied)).not.toContain("from-env");
  });
});

describe("[dashboard.forward_auth]", () => {
  it("builds forward-auth options with authentik's headers by default", () => {
    const config = parseConfig({ dashboard: { auth: "forward_auth", forward_auth: { trusted_proxies: ["10.0.0.0/8"], roles: { viewer: ["staff"] } } } }, "<test>");
    expect(buildDashboardOptions(config).auth).toEqual({
      forwardAuth: { trustedProxies: ["10.0.0.0/8"], userHeader: "x-authentik-username", emailHeader: "x-authentik-email", groupsHeader: "x-authentik-groups", groupsSeparator: "|", roles: { admin: [], analyst: [], viewer: ["staff"] }, defaultRole: "none" },
    });
  });

  it("requires trusted proxies, and refuses one that is not an address", () => {
    expect(() => parseConfig({ dashboard: { auth: "forward_auth" } }, "<test>")).toThrow(/trusted_proxies\] must list/);
    expect(() => parseConfig({ dashboard: { auth: "forward_auth", forward_auth: { trusted_proxies: ["proxy"] } } }, "<test>")).toThrow(/not a valid IP/);
  });

  it("is refused when filled in under another auth mode", () => {
    expect(() => parseConfig({ dashboard: { auth: "none", forward_auth: { trusted_proxies: ["10.0.0.1"] } } }, "<test>")).toThrow(/auth is not "forward_auth"/);
  });
});

describe("[dashboard] role", () => {
  it("narrows the username/password or token account", () => {
    const config = parseConfig({ dashboard: { username: "ops", password: "pw", role: "analyst" } }, "<test>");
    expect(buildDashboardOptions(config).auth).toEqual({ username: "ops", password: "pw", role: "analyst" });
  });

  it("is left out at its default, so the options are what they always were", () => {
    expect(buildDashboardOptions(parseConfig({ dashboard: { token: "a-token-of-sixteen-chars" } }, "<test>")).auth).toEqual({ token: "a-token-of-sixteen-chars" });
  });

  it("is refused where it would do nothing", () => {
    expect(() => parseConfig({ dashboard: { auth: "none", role: "viewer" } }, "<test>")).toThrow(/applies to the username\/password or token account/);
  });
});
