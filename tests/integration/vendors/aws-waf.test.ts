import { afterAll, expect, it } from "vitest";
import { awsWafConnector } from "../../../src/blockpush/aws.js";
import { defaultSecretsConfig } from "../../../src/secrets/types.js";
import { AwsProvider } from "../../../src/secrets/providers.js";
import { providerRequest } from "../../../src/secrets/http.js";
import { signRequest } from "../../../src/secrets/sigv4.js";
import { account, describeWithAccount, entriesFor, testAddresses } from "./account.js";

/**
 * The AWS WAF v2 connector against a real IP set: GetIPSet, UpdateIPSet with its lock token, and
 * the credentials `[secrets.aws]` resolves from the standard chain (AWS_ACCESS_KEY_ID and
 * AWS_SECRET_ACCESS_KEY, optionally AWS_SESSION_TOKEN; web identity; the instance role). The set
 * is read back with its own signed GetIPSet call. Addresses already in the set are left alone,
 * which the test checks: it records the set before, and the set after must equal it.
 */

const name = account("HACKERPOT_IT_AWS_IPSET_NAME");
const id = account("HACKERPOT_IT_AWS_IPSET_ID");
const scope = (account("HACKERPOT_IT_AWS_SCOPE") ?? "REGIONAL") as "REGIONAL" | "CLOUDFRONT";

describeWithAccount(["HACKERPOT_IT_AWS_IPSET_NAME", "HACKERPOT_IT_AWS_IPSET_ID", "AWS_REGION"], "AWS WAF v2 IP set (real API)", () => {
  const region = scope === "CLOUDFRONT" ? "us-east-1" : account("AWS_REGION")!;
  const provider = new AwsProvider(defaultSecretsConfig().aws, { timeoutMs: 10_000, env: process.env, now: Date.now, warn: () => {} });
  const connector = awsWafConnector({ region, scope, ipv4: { name: name!, id: id! }, credentials: () => provider.credentialsFor(region), onCredentialsRefused: () => provider.forgetCredentials() });
  const entries = entriesFor(connector, testAddresses(3));

  const addresses = async (): Promise<string[]> => {
    const url = `https://wafv2.${region}.amazonaws.com/`;
    const body = JSON.stringify({ Name: name, Scope: scope, Id: id });
    const headers = signRequest({ method: "POST", url, headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "AWSWAF_20190729.GetIPSet" }, body }, await provider.credentialsFor(region), region, "wafv2");
    const response = await providerRequest(url, { method: "POST", headers, body, timeoutMs: 10_000 });
    if (response.status !== 200) throw new Error(`GetIPSet answered ${response.status}`);
    return ((JSON.parse(response.text) as { IPSet?: { Addresses?: string[] } }).IPSet?.Addresses ?? []).slice().sort();
  };

  afterAll(async () => {
    await connector.remove(entries).catch(() => {});
  });

  it("adds to the set, keeps what others put there, and removes only its own", async () => {
    const before = await addresses();
    await connector.add(entries);
    const during = await addresses();
    for (const entry of entries) expect(during).toContain(entry.value);
    for (const address of before) expect(during).toContain(address);
    await connector.remove(entries);
    expect(await addresses()).toEqual(before);
  });
});
