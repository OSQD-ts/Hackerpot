import { expect, it } from "vitest";
import { ManagementJwtVerifier } from "../../../src/management/jwt.js";
import { account, describeWithAccount } from "./account.js";

/**
 * authentik as the management API's identity provider: discovery, a machine-to-machine token from
 * the client-credentials grant, and that token verified by `ManagementJwtVerifier` against
 * authentik's own JWKS, exactly as `[management.jwt]` verifies it. A token with one character
 * changed must be refused.
 *
 * authentik's client-credentials grant takes either the provider's client secret or a service
 * account's username and app password; set whichever the test provider uses.
 */

const issuer = account("HACKERPOT_IT_AUTHENTIK_ISSUER");
const clientId = account("HACKERPOT_IT_AUTHENTIK_CLIENT_ID");
const clientSecret = account("HACKERPOT_IT_AUTHENTIK_CLIENT_SECRET");
const username = account("HACKERPOT_IT_AUTHENTIK_USERNAME");
const password = account("HACKERPOT_IT_AUTHENTIK_PASSWORD");

describeWithAccount(["HACKERPOT_IT_AUTHENTIK_ISSUER", "HACKERPOT_IT_AUTHENTIK_CLIENT_ID"], "authentik client-credentials tokens for the management API (real provider)", () => {
  it("issues a token the management verifier accepts, and refuses a tampered one", async () => {
    if (clientSecret === undefined && (username === undefined || password === undefined)) throw new Error("set HACKERPOT_IT_AUTHENTIK_CLIENT_SECRET, or HACKERPOT_IT_AUTHENTIK_USERNAME and HACKERPOT_IT_AUTHENTIK_PASSWORD");
    const discovery = (await (await fetch(`${issuer!.replace(/\/+$/, "")}/.well-known/openid-configuration`)).json()) as { issuer: string; token_endpoint: string; jwks_uri: string };
    expect(discovery.issuer.replace(/\/+$/, "")).toBe(issuer!.replace(/\/+$/, ""));

    const form = new URLSearchParams({ grant_type: "client_credentials", client_id: clientId!, scope: "openid profile" });
    if (clientSecret !== undefined) form.set("client_secret", clientSecret);
    if (username !== undefined && password !== undefined) {
      form.set("username", username);
      form.set("password", password);
    }
    const response = await fetch(discovery.token_endpoint, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form });
    expect(response.status).toBe(200);
    const { access_token: token } = (await response.json()) as { access_token: string };

    const verifier = new ManagementJwtVerifier({
      issuer: discovery.issuer,
      audience: [clientId!],
      jwksUrl: discovery.jwks_uri,
      scopes: { openid: ["stats:read"], profile: ["stats:read"] },
    });
    const accepted = await verifier.verify(token);
    expect(accepted.ok, accepted.ok ? "" : `${accepted.reason}: ${accepted.detail}`).toBe(true);

    const [head, body, signature] = token.split(".");
    const flipped = `${head}.${body}.${signature!.slice(0, -2)}${signature!.endsWith("AA") ? "BB" : "AA"}`;
    const refused = await verifier.verify(flipped);
    expect(refused.ok).toBe(false);
  }, 60_000);
});
