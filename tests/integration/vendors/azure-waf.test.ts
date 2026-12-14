import { randomBytes } from "node:crypto";
import { afterAll, expect, it } from "vitest";
import { azureWafConnector, type AzureWafConnectorOptions } from "../../../src/blockpush/azure.js";
import { defaultSecretsConfig } from "../../../src/secrets/types.js";
import { AzureProvider } from "../../../src/secrets/providers.js";
import { account, describeWithAccount, entriesFor, testAddresses } from "./account.js";

/**
 * The Azure WAF connector against a real policy, signed in with an app registration's client
 * credentials (AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET) through `[secrets.azure]`'s
 * token code. It owns one custom rule, named per run, in the policy the variables name: the test
 * reads the policy back with its own GET, checks the rule holds the addresses, removes them (which
 * removes the rule), and checks the rule is gone and every other custom rule is untouched.
 */

const VERSIONS: Record<AzureWafConnectorOptions["kind"], { type: string; version: string }> = {
  "front-door": { type: "FrontDoorWebApplicationFirewallPolicies", version: "2022-05-01" },
  "application-gateway": { type: "ApplicationGatewayWebApplicationFirewallPolicies", version: "2023-09-01" },
};

describeWithAccount(
  ["AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "HACKERPOT_IT_AZURE_SUBSCRIPTION_ID", "HACKERPOT_IT_AZURE_RESOURCE_GROUP", "HACKERPOT_IT_AZURE_POLICY"],
  "Azure WAF policy custom rule (real API)",
  () => {
    const kind = (account("HACKERPOT_IT_AZURE_KIND") ?? "front-door") as AzureWafConnectorOptions["kind"];
    const subscriptionId = account("HACKERPOT_IT_AZURE_SUBSCRIPTION_ID")!;
    const resourceGroup = account("HACKERPOT_IT_AZURE_RESOURCE_GROUP")!;
    const policyName = account("HACKERPOT_IT_AZURE_POLICY")!;
    const ruleName = `hackerpotit${randomBytes(4).toString("hex")}`;
    const priority = Number(account("HACKERPOT_IT_AZURE_PRIORITY") ?? 97);
    const provider = new AzureProvider({ ...defaultSecretsConfig().azure, auth: "client-credentials" }, { timeoutMs: 15_000, env: process.env, now: Date.now, warn: () => {} }, "https://management.azure.com");
    const connector = azureWafConnector({ kind, subscriptionId, resourceGroup, policyName, ruleName, priority, token: () => provider.bearerToken(), onTokenRefused: () => provider.forgetToken() });
    const entries = entriesFor(connector, testAddresses(3));

    const rules = async (): Promise<Array<{ name?: string; matchConditions?: Array<Record<string, unknown>> }>> => {
      const api = VERSIONS[kind];
      const url = `https://management.azure.com/subscriptions/${subscriptionId}/resourceGroups/${resourceGroup}/providers/Microsoft.Network/${api.type}/${policyName}?api-version=${api.version}`;
      const response = await fetch(url, { headers: { authorization: `Bearer ${await provider.bearerToken()}`, accept: "application/json" } });
      if (!response.ok) throw new Error(`GET policy answered ${response.status}`);
      const policy = (await response.json()) as { properties?: { customRules?: unknown } };
      const custom = policy.properties?.customRules;
      return (kind === "front-door" ? ((custom as { rules?: unknown[] } | undefined)?.rules ?? []) : ((custom as unknown[] | undefined) ?? [])) as Array<{ name?: string; matchConditions?: Array<Record<string, unknown>> }>;
    };
    const values = (rule: { matchConditions?: Array<Record<string, unknown>> } | undefined): unknown[] => {
      const condition = rule?.matchConditions?.[0];
      return ((condition?.["matchValue"] ?? condition?.["matchValues"]) as unknown[] | undefined) ?? [];
    };

    afterAll(async () => {
      await connector.remove(entries).catch(() => {});
    });

    it("writes its own rule with the addresses, and removes the rule with the last of them", async () => {
      const others = (await rules()).filter((rule) => rule.name !== ruleName);
      await connector.add(entries);
      const mine = (await rules()).find((rule) => rule.name === ruleName);
      expect(values(mine).sort()).toEqual(entries.map((entry) => entry.value).sort());
      await connector.remove(entries);
      const after = await rules();
      expect(after.find((rule) => rule.name === ruleName)).toBeUndefined();
      expect(after.map((rule) => rule.name).sort()).toEqual(others.map((rule) => rule.name).sort());
    }, 180_000);
  },
);
