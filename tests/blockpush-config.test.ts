import { describe, expect, it } from "vitest";
import { applyEnvOverrides, ConfigError, createBlockPush, parseConfig } from "../src/config/index.js";

const parse = (blockpush: Record<string, unknown>, extra: Record<string, unknown> = {}) => parseConfig({ blockpush, ...extra }, "test.toml");

describe("[blockpush] configuration", () => {
  it("is off by default and builds nothing", () => {
    const config = parse({});
    expect(config.blockpush.enabled).toBe(false);
    expect(config.blockpush.requireProof).toBe(true);
    expect(createBlockPush(config)).toBeUndefined();
  });

  it("refuses an enabled section with no connector, and a connector under a disabled section", () => {
    expect(() => parse({ enabled: true })).toThrow(/no connector is/);
    expect(() => parse({ edl: { enabled: true } })).toThrow(/enabled\] is false/);
  });

  it("refuses values out of range instead of clamping them", () => {
    expect(() => parse({ enabled: true, ttl: 30, edl: { enabled: true } })).toThrow(/ttl\] must be at least 60/);
    expect(() => parse({ enabled: true, approvers_min: 6, edl: { enabled: true } })).toThrow(/approvers_min\] must be from 1 to 5/);
    expect(() => parse({ enabled: true, batch_size: 0, edl: { enabled: true } })).toThrow(/batch_size/);
    expect(() => parse({ enabled: true, azure: { enabled: true, subscription_id: "s", resource_group: "g", policy_name: "p", max_entries: 601 } })).toThrow(/max_entries\] must be from 1 to 600 \(the vendor's own ceiling\)/);
    expect(() => parse({ enabled: true, azure: { enabled: true, kind: "application-gateway", subscription_id: "s", resource_group: "g", policy_name: "p", priority: 101 } })).toThrow(/priority\] must be from 1 to 100/);
    expect(() => parse({ enabled: true, azure: { enabled: true, subscription_id: "s", resource_group: "g", policy_name: "p", rule_name: "bad-name" } })).toThrow(/rule_name/);
    expect(() => parse({ enabled: true, aws: { enabled: true, ip_set_name: "n", ip_set_id: "i", scope: "CLOUDFRONT", region: "eu-west-1" } })).toThrow(/us-east-1/);
    expect(() => parse({ enabled: true, aws: { enabled: true, ip_set_name: "n" } })).toThrow(/ip_set_id\] is required/);
    expect(() => parse({ enabled: true, cloudflare: { enabled: true, account_id: "a" } })).toThrow(/list_id\] is required/);
    expect(() => parse({ enabled: true, cloudflare: { enabled: true, mode: "access_rules" } })).toThrow(/zone_id\] or account_id is required/);
    expect(() => parse({ enabled: true, edl: { enabled: true, surprise: 1 } })).toThrow(/surprise/);
  });

  it("lets a connector override the shared policy", () => {
    const config = parse({ enabled: true, min_score: 20, ttl: "2h", edl: { enabled: true, require_proof: false, max_entries: 50 } });
    expect(config.blockpush.edl).toMatchObject({ minScore: 20, ttlSeconds: 7200, requireProof: false, maxEntries: 50 });
  });

  it("reads the Cloudflare token from CLOUDFLARE_API_TOKEN and requires one", () => {
    const cloudflare = { enabled: true, account_id: "a", list_id: "l" };
    expect(() => applyEnvOverrides(parse({ enabled: true, cloudflare }), {})).toThrow(ConfigError);
    const config = applyEnvOverrides(parse({ enabled: true, cloudflare }), { CLOUDFLARE_API_TOKEN: "cf-token" });
    expect(config.blockpush.cloudflare.apiToken).toBe("cf-token");
    const filed = applyEnvOverrides(parse({ enabled: true, cloudflare: { ...cloudflare, api_token: "from-file" } }), { CLOUDFLARE_API_TOKEN: "cf-token" });
    expect(filed.blockpush.cloudflare.apiToken).toBe("from-file");
  });

  it("refuses the EDL feed without the management API that serves it", () => {
    const config = parse({ enabled: true, edl: { enabled: true } }, { management: { enabled: false } });
    expect(() => applyEnvOverrides(config, {})).toThrow(/\[management\] is disabled/);
  });

  it("builds a service with one connector per enabled section", async () => {
    const config = parse(
      { enabled: true, edl: { enabled: true, secret: "a-long-enough-feed-secret" }, aws: { enabled: true, ip_set_name: "n", ip_set_id: "i", region: "eu-west-1" } },
      { management: { enabled: true, api_keys: ["dev-key-for-tests-only"] } },
    );
    const built = createBlockPush(config, { env: {} });
    expect(built?.edl).toBeDefined();
    expect(built?.service.connectors().map((connector) => connector.id).sort()).toEqual(["aws", "edl"]);
    await built?.service.close();
    const noRegion = parse({ enabled: true, aws: { enabled: true, ip_set_name: "n", ip_set_id: "i" } });
    expect(() => createBlockPush(noRegion, { env: {} })).toThrow(/region: is required/);
  });
});
