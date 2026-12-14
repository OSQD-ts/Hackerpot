import http from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { awsWafConnector } from "../src/blockpush/aws.js";
import { azureWafConnector } from "../src/blockpush/azure.js";
import { cloudflareConnector } from "../src/blockpush/cloudflare.js";
import { edlConnector } from "../src/blockpush/edl.js";
import { ipv6Slash64 } from "../src/blockpush/values.js";
import type { BlockPushEntry } from "../src/blockpush/types.js";

/**
 * Each connector against a fake server implementing the request and response shapes the
 * vendor documents: Cloudflare's v4 envelope, AWS WAF v2's JSON 1.1 protocol with LockToken,
 * Azure Resource Manager's policy document with etag.
 */

interface Seen {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

const servers: http.Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
});

async function fake(handler: (seen: Seen, res: http.ServerResponse) => void): Promise<{ url: string; seen: Seen[] }> {
  const seen: Seen[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const entry = { method: req.method ?? "", url: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString("utf8") };
      seen.push(entry);
      handler(entry, res);
    });
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const address = server.address() as { port: number };
  return { url: `http://127.0.0.1:${address.port}`, seen };
}

function json(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

const entry = (value: string, address = value): BlockPushEntry => ({ value, address, addedAt: 0, expiresAt: Date.parse("2026-12-14T00:00:00Z"), score: 15, proof: true, detectors: ["scanner-signature"] });

describe("Cloudflare", () => {
  it("adds list items in one POST and removes them by id after a paged GET", async () => {
    const items = new Map<string, string>();
    let nextId = 1;
    const server = await fake((seen, res) => {
      expect(seen.headers.authorization).toBe("Bearer cf-token");
      const path = seen.url.split("?")[0];
      if (path !== "/accounts/acc/rules/lists/lst/items") return json(res, 404, { success: false, errors: [{ code: 7003, message: "No route" }] });
      if (seen.method === "POST") {
        for (const item of JSON.parse(seen.body) as Array<{ ip: string; comment: string }>) {
          expect(item.comment).toMatch(/^hackerpot: proof scanner-signature until /);
          items.set(`id${nextId++}`, item.ip);
        }
        return json(res, 200, { success: true, errors: [], result: { operation_id: "op1" } });
      }
      if (seen.method === "GET") {
        const all = [...items.entries()].map(([id, ip]) => ({ id, ip }));
        const cursor = new URLSearchParams(seen.url.split("?")[1]).get("cursor");
        // Two pages, to exercise the cursor.
        const page = cursor === null ? all.slice(0, 1) : all.slice(1);
        return json(res, 200, { success: true, errors: [], result: page, result_info: cursor === null && all.length > 1 ? { cursors: { after: "next" } } : { cursors: {} } });
      }
      if (seen.method === "DELETE") {
        for (const { id } of (JSON.parse(seen.body) as { items: Array<{ id: string }> }).items) items.delete(id);
        return json(res, 200, { success: true, errors: [], result: { operation_id: "op2" } });
      }
      json(res, 405, { success: false, errors: [{ code: 1, message: "method" }] });
    });
    const connector = cloudflareConnector({ mode: "list", apiToken: "cf-token", accountId: "acc", listId: "lst", zoneId: "", endpoint: server.url });
    expect(connector.valueFor("2001:db8:1:2::99")).toBe("2001:db8:1:2::/64");
    await connector.add([entry("203.0.113.5"), entry("2001:db8:1:2::/64", "2001:db8:1:2::99")]);
    expect([...items.values()]).toEqual(["203.0.113.5", "2001:db8:1:2::/64"]);
    await connector.remove([entry("2001:db8:1:2::/64", "2001:db8:1:2::99"), entry("203.0.113.5")]);
    expect(items.size).toBe(0);
  });

  it("creates one access rule per address, keeps its id, and treats a 404 on removal as done", async () => {
    const server = await fake((seen, res) => {
      if (seen.method === "POST" && seen.url === "/zones/zn/firewall/access_rules/rules") {
        const body = JSON.parse(seen.body) as { mode: string; configuration: { target: string; value: string } };
        expect(body.mode).toBe("block");
        expect(body.configuration.target).toBe(body.configuration.value.includes(":") ? "ip6" : "ip");
        return json(res, 200, { success: true, errors: [], result: { id: `rule-${body.configuration.value}` } });
      }
      if (seen.method === "DELETE") return seen.url.endsWith("rule-gone") ? json(res, 404, { success: false, errors: [{ code: 10001, message: "not found" }] }) : json(res, 200, { success: true, errors: [], result: { id: "x" } });
      json(res, 400, { success: false, errors: [{ code: 1, message: "bad" }] });
    });
    const connector = cloudflareConnector({ mode: "access_rules", apiToken: "t", accountId: "", listId: "", zoneId: "zn", endpoint: server.url });
    expect(connector.maxBatch).toBe(1);
    const refs = await connector.add([entry("203.0.113.5")]);
    expect(refs).toEqual({ "203.0.113.5": "rule-203.0.113.5" });
    await connector.remove([{ ...entry("203.0.113.5"), ref: "rule-gone" }]);
    expect(server.seen.at(-1)?.url).toBe("/zones/zn/firewall/access_rules/rules/rule-gone");
  });

  it("reports Cloudflare's error code without echoing the request", async () => {
    const server = await fake((_seen, res) => json(res, 403, { success: false, errors: [{ code: 10000, message: "Authentication error" }] }));
    const connector = cloudflareConnector({ mode: "list", apiToken: "secret-token", accountId: "a", listId: "l", zoneId: "", endpoint: server.url });
    await expect(connector.add([entry("203.0.113.5")])).rejects.toThrow(/answered 403 \(10000: Authentication error\)/);
    await expect(connector.add([entry("203.0.113.5")])).rejects.not.toThrow(/secret-token/);
  });
});

describe("AWS WAF v2", () => {
  it("reads the set, merges, and writes it back with the LockToken, retrying on an optimistic lock conflict", async () => {
    let addresses = ["192.0.2.1/32"];
    let lock = 1;
    let conflictOnce = true;
    const server = await fake((seen, res) => {
      expect(seen.headers["content-type"]).toBe("application/x-amz-json-1.1");
      expect(String(seen.headers.authorization)).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\/\d{8}\/eu-west-1\/wafv2\/aws4_request, SignedHeaders=[a-z0-9;-]+, Signature=[0-9a-f]{64}$/);
      const body = JSON.parse(seen.body) as Record<string, unknown>;
      expect(body["Scope"]).toBe("REGIONAL");
      if (seen.headers["x-amz-target"] === "AWSWAF_20190729.GetIPSet") {
        return json(res, 200, { IPSet: { Name: body["Name"], Id: body["Id"], Addresses: addresses, IPAddressVersion: "IPV4", Description: "managed" }, LockToken: `lock-${lock}` });
      }
      if (seen.headers["x-amz-target"] === "AWSWAF_20190729.UpdateIPSet") {
        if (conflictOnce) {
          conflictOnce = false;
          lock += 1;
          addresses = [...addresses, "192.0.2.2/32"]; // somebody else changed it meanwhile
          return json(res, 400, { __type: "com.amazonaws.wafv2#WAFOptimisticLockException", message: "stale" });
        }
        if (body["LockToken"] !== `lock-${lock}`) return json(res, 400, { __type: "WAFOptimisticLockException" });
        expect(body["Description"]).toBe("managed");
        addresses = body["Addresses"] as string[];
        lock += 1;
        return json(res, 200, { NextLockToken: `lock-${lock}` });
      }
      json(res, 400, { __type: "UnknownOperationException" });
    });
    const connector = awsWafConnector({
      region: "eu-west-1",
      scope: "REGIONAL",
      ipv4: { name: "hackerpot", id: "abc" },
      credentials: async () => ({ accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" }),
      endpoint: server.url,
    });
    expect(connector.valueFor("203.0.113.5")).toBe("203.0.113.5/32");
    expect(connector.valueFor("2001:db8::1")).toBeUndefined();
    await connector.add([entry("203.0.113.5/32")]);
    // The other writer's address survived the retry.
    expect(addresses).toEqual(["192.0.2.1/32", "192.0.2.2/32", "203.0.113.5/32"]);
    await connector.remove([entry("203.0.113.5/32")]);
    expect(addresses).toEqual(["192.0.2.1/32", "192.0.2.2/32"]);
  });

  it("sends IPv6 to the second set and matches an address AWS wrote back expanded", async () => {
    const sets: Record<string, string[]> = { v4: [], v6: ["2001:0db8:0000:0000:0000:0000:0000:0001/128"] };
    const server = await fake((seen, res) => {
      const body = JSON.parse(seen.body) as { Id: string; Addresses?: string[] };
      if (String(seen.headers["x-amz-target"]).endsWith("GetIPSet")) return json(res, 200, { IPSet: { Addresses: sets[body.Id] }, LockToken: "t" });
      sets[body.Id] = body.Addresses ?? [];
      json(res, 200, { NextLockToken: "t2" });
    });
    let refused = 0;
    const connector = awsWafConnector({ region: "us-east-1", scope: "CLOUDFRONT", ipv4: { name: "a", id: "v4" }, ipv6: { name: "b", id: "v6" }, credentials: async () => ({ accessKeyId: "A", secretAccessKey: "S", sessionToken: "T" }), onCredentialsRefused: () => (refused += 1), endpoint: server.url });
    expect(connector.valueFor("2001:db8::1")).toBe("2001:db8::1/128");
    await connector.remove([entry("2001:db8::1/128")]);
    expect(sets["v6"]).toEqual([]);
    expect(server.seen[0]?.headers["x-amz-security-token"]).toBe("T");
    expect(refused).toBe(0);
  });

  it("drops cached credentials when AWS refuses them", async () => {
    const server = await fake((_seen, res) => json(res, 403, { __type: "UnrecognizedClientException", message: "bad" }));
    let refused = 0;
    const connector = awsWafConnector({ region: "eu-west-1", scope: "REGIONAL", ipv4: { name: "a", id: "b" }, credentials: async () => ({ accessKeyId: "A", secretAccessKey: "S" }), onCredentialsRefused: () => (refused += 1), endpoint: server.url });
    await expect(connector.add([entry("203.0.113.5/32")])).rejects.toThrow(/403 \(UnrecognizedClientException\)/);
    expect(refused).toBe(1);
  });
});

describe("Azure WAF", () => {
  it("creates the Front Door custom rule, adds to it with If-Match, retries a 412, and removes the rule with its last value", async () => {
    let etag = 1;
    let policy: Record<string, unknown> = {
      name: "pol",
      etag: `"${etag}"`,
      properties: { customRules: { rules: [{ name: "Existing", priority: 10, ruleType: "MatchRule", action: "Allow", matchConditions: [] }] }, managedRules: { managedRuleSets: [] } },
    };
    let stale = true;
    const server = await fake((seen, res) => {
      expect(seen.headers.authorization).toBe("Bearer arm-token");
      expect(seen.url).toBe("/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/FrontDoorWebApplicationFirewallPolicies/pol?api-version=2022-05-01");
      if (seen.method === "GET") return json(res, 200, policy);
      if (stale) {
        stale = false;
        etag += 1;
        policy = { ...policy, etag: `"${etag}"` };
        return json(res, 412, { error: { code: "PreconditionFailed", message: "etag" } });
      }
      if (seen.headers["if-match"] !== `"${etag}"`) return json(res, 412, { error: { code: "PreconditionFailed" } });
      etag += 1;
      policy = { ...(JSON.parse(seen.body) as Record<string, unknown>), etag: `"${etag}"` };
      json(res, 200, policy);
    });
    const connector = azureWafConnector({ kind: "front-door", subscriptionId: "sub", resourceGroup: "rg", policyName: "pol", ruleName: "HackerpotBlock", priority: 90, token: async () => "arm-token", endpoint: server.url });
    await connector.add([entry("203.0.113.5"), entry("2001:db8::7")]);
    const rules = (policy["properties"] as { customRules: { rules: Array<Record<string, unknown>> } }).customRules.rules;
    expect(rules.map((rule) => rule["name"])).toEqual(["Existing", "HackerpotBlock"]);
    expect(rules[1]).toMatchObject({ priority: 90, action: "Block", enabledState: "Enabled", matchConditions: [{ matchVariable: "RemoteAddr", operator: "IPMatch", matchValue: ["203.0.113.5", "2001:db8::7"] }] });
    await connector.remove([entry("203.0.113.5"), entry("2001:db8::7")]);
    const after = (policy["properties"] as { customRules: { rules: Array<Record<string, unknown>> } }).customRules.rules;
    expect(after.map((rule) => rule["name"])).toEqual(["Existing"]);
  });

  it("writes the Application Gateway shape", async () => {
    let policy: Record<string, unknown> = { etag: "W/\"1\"", properties: { customRules: [], policySettings: { state: "Enabled" } } };
    const server = await fake((seen, res) => {
      expect(seen.url).toContain("/ApplicationGatewayWebApplicationFirewallPolicies/agw?api-version=2023-09-01");
      if (seen.method === "PUT") policy = JSON.parse(seen.body) as Record<string, unknown>;
      json(res, 200, policy);
    });
    const connector = azureWafConnector({ kind: "application-gateway", subscriptionId: "s", resourceGroup: "r", policyName: "agw", ruleName: "HackerpotBlock", priority: 50, token: async () => "t", endpoint: server.url });
    await connector.add([entry("203.0.113.5")]);
    expect((policy["properties"] as { customRules: unknown[] }).customRules).toEqual([
      { name: "HackerpotBlock", priority: 50, ruleType: "MatchRule", action: "Block", state: "Enabled", matchConditions: [{ matchVariables: [{ variableName: "RemoteAddr" }], operator: "IPMatch", negationConditon: false, matchValues: ["203.0.113.5"] }] },
    ]);
    expect((policy["properties"] as { policySettings: unknown }).policySettings).toEqual({ state: "Enabled" });
  });

  it("reports ARM's error code and drops the token on a 401", async () => {
    const server = await fake((_seen, res) => json(res, 401, { error: { code: "InvalidAuthenticationToken", message: "expired" } }));
    let refused = 0;
    const connector = azureWafConnector({ kind: "front-door", subscriptionId: "s", resourceGroup: "r", policyName: "p", ruleName: "HackerpotBlock", priority: 1, token: async () => "t", onTokenRefused: () => (refused += 1), endpoint: server.url });
    await expect(connector.add([entry("203.0.113.5")])).rejects.toThrow(/401 \(InvalidAuthenticationToken\)/);
    expect(refused).toBe(1);
  });
});

describe("EDL feed", () => {
  it("serves one address per line with a stable ETag and an HMAC signature", async () => {
    const edl = edlConnector({ secret: "edl-signing-secret-1234" });
    expect(edl.feed()).toMatchObject({ body: "", count: 0 });
    await edl.add([entry("203.0.113.5"), entry("2001:db8::7")]);
    const feed = edl.feed();
    expect(feed.body).toBe("203.0.113.5\n2001:db8::7\n");
    expect(feed.etag).toMatch(/^"[0-9a-f]{32}"$/);
    expect(feed.signature).toMatch(/^sha256=[0-9a-f]{64}$/);
    expect(edl.feed()).toBe(feed);
    await edl.remove([entry("203.0.113.5")]);
    expect(edl.feed().body).toBe("2001:db8::7\n");
    expect(edl.feed().etag).not.toBe(feed.etag);
  });
});

describe("values", () => {
  it("takes an IPv6 address to its /64", () => {
    expect(ipv6Slash64("2001:db8:aa:bb:1:2:3:4")).toBe("2001:db8:aa:bb::/64");
    expect(ipv6Slash64("2001:db8::1")).toBe("2001:db8::/64");
    expect(ipv6Slash64("not")).toBeUndefined();
  });
});
