import net from "node:net";
import { providerRequest } from "../secrets/http.js";
import { normalizeAddress } from "../internal/ip.js";
import type { BlockConnector, BlockPushEntry } from "./types.js";
import { valueKey } from "./values.js";

/**
 * Azure WAF: one custom rule, `IPMatch` on the client address with action `Block`, in a Front
 * Door or Application Gateway WAF policy, through Azure Resource Manager's REST API.
 *
 * ARM has no "add one address" call for a custom rule: the policy is read, the rule's match
 * values are changed, and the policy is written back whole with `If-Match` set to the etag the
 * read returned. A policy changed in between answers 412 and is read and written again, a few
 * times. The rule is created (at the configured priority) when it is missing and removed when
 * its last address expires, since ARM refuses an `IPMatch` condition with no values. Every
 * other rule in the policy is left exactly as it was read.
 *
 * The token comes from the identity `[secrets.azure]` already describes (managed identity,
 * client credentials or workload identity), asked for Resource Manager instead of Key Vault.
 * The identity needs write access to the one policy (Network Contributor scoped to it, or a
 * custom role with the policy's read and write actions).
 */

/** @experimental */
export interface AzureWafConnectorOptions {
  kind: "front-door" | "application-gateway";
  subscriptionId: string;
  resourceGroup: string;
  policyName: string;
  /** The custom rule this connector owns. Letters and digits only (Front Door's rule-name rule). */
  ruleName: string;
  /** Its priority; must not collide with another custom rule in the policy. */
  priority: number;
  /** A bearer token for Resource Manager. */
  token: () => Promise<string>;
  /** Told on a 401, so a cached token is dropped. */
  onTokenRefused?: () => void;
  /** Resource Manager's base URL. Default `https://management.azure.com` (a sovereign cloud has its own). */
  endpoint?: string;
  timeoutMs?: number;
}

/** Azure's ceiling on values in one IPMatch condition. */
const MATCH_VALUES_MAX = 600;
const ETAG_RETRIES = 3;

const API: Record<AzureWafConnectorOptions["kind"], { type: string; version: string }> = {
  "front-door": { type: "FrontDoorWebApplicationFirewallPolicies", version: "2022-05-01" },
  "application-gateway": { type: "ApplicationGatewayWebApplicationFirewallPolicies", version: "2023-09-01" },
};

type Json = Record<string, unknown>;

/** The rule's current values, and a function writing new ones into the policy document (or removing the rule for none). */
function ruleOf(kind: AzureWafConnectorOptions["kind"], policy: Json, name: string, priority: number): { values: string[]; write: (values: string[]) => void } {
  const properties = (policy["properties"] ??= {}) as Json;
  if (kind === "front-door") {
    const container = (properties["customRules"] ??= {}) as Json;
    const rules = (Array.isArray(container["rules"]) ? container["rules"] : (container["rules"] = [])) as Json[];
    const index = rules.findIndex((rule) => rule["name"] === name);
    const rule = index === -1 ? undefined : rules[index]!;
    const condition = (rule?.["matchConditions"] as Json[] | undefined)?.[0];
    const values = Array.isArray(condition?.["matchValue"]) ? (condition["matchValue"] as unknown[]).filter((v): v is string => typeof v === "string") : [];
    return {
      values,
      write: (next) => {
        if (next.length === 0) {
          if (index !== -1) rules.splice(index, 1);
          return;
        }
        const fresh: Json = {
          name,
          priority,
          enabledState: "Enabled",
          ruleType: "MatchRule",
          matchConditions: [{ matchVariable: "RemoteAddr", operator: "IPMatch", negateCondition: false, matchValue: next, transforms: [] }],
          action: "Block",
        };
        if (index === -1) rules.push(fresh);
        else rules[index] = { ...rule, matchConditions: fresh["matchConditions"] };
      },
    };
  }
  const rules = (Array.isArray(properties["customRules"]) ? properties["customRules"] : (properties["customRules"] = [])) as Json[];
  const index = rules.findIndex((rule) => rule["name"] === name);
  const rule = index === -1 ? undefined : rules[index]!;
  const condition = (rule?.["matchConditions"] as Json[] | undefined)?.[0];
  const values = Array.isArray(condition?.["matchValues"]) ? (condition["matchValues"] as unknown[]).filter((v): v is string => typeof v === "string") : [];
  return {
    values,
    write: (next) => {
      if (next.length === 0) {
        if (index !== -1) rules.splice(index, 1);
        return;
      }
      // `negationConditon` is how the Application Gateway API spells it.
      const conditions = [{ matchVariables: [{ variableName: "RemoteAddr" }], operator: "IPMatch", negationConditon: false, matchValues: next }];
      if (index === -1) rules.push({ name, priority, ruleType: "MatchRule", action: "Block", state: "Enabled", matchConditions: conditions });
      else rules[index] = { ...rule, matchConditions: conditions };
    },
  };
}

/**
 * An Azure WAF connector.
 * @experimental
 */
export function azureWafConnector(options: AzureWafConnectorOptions): BlockConnector {
  const api = API[options.kind];
  const base = (options.endpoint ?? "https://management.azure.com").replace(/\/+$/, "");
  const url = `${base}/subscriptions/${encodeURIComponent(options.subscriptionId)}/resourceGroups/${encodeURIComponent(options.resourceGroup)}/providers/Microsoft.Network/${api.type}/${encodeURIComponent(options.policyName)}?api-version=${api.version}`;
  const timeoutMs = options.timeoutMs ?? 15_000;

  const request = async (method: "GET" | "PUT", body?: Json, etag?: string): Promise<{ status: number; json: Json; etag?: string | undefined }> => {
    const token = await options.token();
    const headers: Record<string, string> = { authorization: `Bearer ${token}`, accept: "application/json", "user-agent": "hackerpot-blockpush" };
    if (body !== undefined) headers["content-type"] = "application/json";
    if (etag !== undefined) headers["if-match"] = etag;
    const response = await providerRequest(url, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}), timeoutMs });
    let json: Json = {};
    try {
      json = response.text === "" ? {} : (JSON.parse(response.text) as Json);
    } catch {
      throw new Error(`Azure Resource Manager answered ${response.status} without JSON`);
    }
    if (response.status === 401) options.onTokenRefused?.();
    return { status: response.status, json, etag: typeof json["etag"] === "string" ? json["etag"] : undefined };
  };

  const describe = (status: number, json: Json): string => {
    const code = (json["error"] as { code?: unknown } | undefined)?.code;
    return `Azure Resource Manager answered ${status}${typeof code === "string" ? ` (${code.slice(0, 80)})` : ""}`;
  };

  const change = async (add: readonly string[], remove: readonly string[]): Promise<void> => {
    for (let attempt = 0; ; attempt += 1) {
      const read = await request("GET");
      if (read.status !== 200) throw new Error(describe(read.status, read.json));
      const policy = read.json;
      const rule = ruleOf(options.kind, policy, options.ruleName, options.priority);
      const drop = new Set(remove.map(valueKey));
      const next = rule.values.filter((value) => !drop.has(valueKey(value)));
      const present = new Set(next.map(valueKey));
      for (const value of add) if (!present.has(valueKey(value))) next.push(value);
      if (next.length > MATCH_VALUES_MAX) throw new Error(`the Azure custom rule ${options.ruleName} would hold ${next.length} addresses, above Azure's ${MATCH_VALUES_MAX}`);
      rule.write(next);
      const written = await request("PUT", policy, read.etag);
      if (written.status === 200 || written.status === 201 || written.status === 202) return;
      if (written.status === 412 && attempt < ETAG_RETRIES) continue;
      throw new Error(describe(written.status, written.json));
    }
  };

  return {
    id: "azure",
    maxBatch: MATCH_VALUES_MAX,
    vendorMaxEntries: MATCH_VALUES_MAX,
    valueFor(address) {
      const ip = normalizeAddress(address);
      return net.isIP(ip) === 0 ? undefined : ip;
    },
    async add(entries: readonly BlockPushEntry[]) {
      await change(
        entries.map((entry) => entry.value),
        [],
      );
      return undefined;
    },
    async remove(entries: readonly BlockPushEntry[]) {
      await change(
        [],
        entries.map((entry) => entry.value),
      );
    },
  };
}
