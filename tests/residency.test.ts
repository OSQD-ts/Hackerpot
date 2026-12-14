import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { residencyCommand } from "../src/backup-cli.js";
import { ConfigError, loadConfig, parseConfig } from "../src/config/index.js";
import { resolveConfigSecrets } from "../src/config/secrets.js";
import { classifyHost, defaultResidencyConfig, enforceResidency, residencyReport } from "../src/residency.js";

/**
 * Data residency: how a host is placed in a region, which configured endpoints are checked,
 * that startup refuses an endpoint outside the region, and that exceptions turn a refusal into
 * a warning.
 */

const dir = mkdtempSync(join(tmpdir(), "hackerpot-residency-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function refusal(raw: Record<string, unknown>): string {
  try {
    enforceResidency(parseConfig(raw, "<test>"));
    return "";
  } catch (err) {
    expect(err).toBeInstanceOf(ConfigError);
    return (err as Error).message;
  }
}

describe("where a host is", () => {
  const eu = { ...defaultResidencyConfig(), region: "eu" };
  it("reads the region from cloud host names, and knows London and Zurich are not the EU", () => {
    expect(classifyHost("kms.eu-central-1.amazonaws.com", eu, "eu").region).toBe("eu");
    expect(classifyHost("kms.eu-west-2.amazonaws.com", eu, "eu").region).toBe("uk");
    expect(classifyHost("kms.us-east-1.amazonaws.com", eu, "eu").region).toBe("us");
    expect(classifyHost("cloudkms.europe-west3.rep.googleapis.com", eu, "eu").region).toBe("eu");
    expect(classifyHost("cloudkms.europe-west6.rep.googleapis.com", eu, "eu").region).toBe("ch");
    expect(classifyHost("abc.eu-west-1.aws.found.io", eu, "eu").region).toBe("eu");
    expect(classifyHost("api.eu.opsgenie.com", eu, "eu").region).toBe("eu");
    expect(classifyHost("events.pagerduty.com", eu, "eu")).toMatchObject({ region: "us", basis: "host name" });
    expect(classifyHost("api.abuseipdb.com", eu, "eu").note).toContain("US only");
  });

  it("says nothing for a global name, and treats private addresses as local", () => {
    expect(classifyHost("cloudkms.googleapis.com", eu, "eu")).toEqual({ region: undefined, basis: "unknown" });
    expect(classifyHost("acme.atlassian.net", eu, "eu").region).toBeUndefined();
    expect(classifyHost("10.0.0.5", eu, "eu").region).toBe("local");
    expect(classifyHost("localhost", eu, "eu").region).toBe("local");
    expect(classifyHost("fd00::1", eu, "eu").region).toBe("local");
    expect(classifyHost("10.0.0.5", { ...eu, privateIsLocal: false }, "eu").region).toBeUndefined();
  });

  it("lets a declaration win, most specific first", () => {
    const declared = { ...eu, hosts: { ".atlassian.net": "us", "acme.atlassian.net": "eu" }, allowedHosts: [".corp.example"] };
    expect(classifyHost("acme.atlassian.net", declared, "eu")).toEqual({ region: "eu", basis: "declared" });
    expect(classifyHost("other.atlassian.net", declared, "eu").region).toBe("us");
    expect(classifyHost("siem.corp.example", declared, "eu")).toEqual({ region: "eu", basis: "allowed_hosts" });
    expect(classifyHost("corp.example", declared, "eu").region).toBe("eu");
    expect(classifyHost("notcorp.example", declared, "eu").region).toBeUndefined();
  });
});

describe("the startup check", () => {
  it("is off without a region", () => {
    expect(refusal({ splunk: { url: "https://splunk.example.com:8088", token: "x".repeat(20) } })).toBe("");
  });

  it("refuses sinks, paging and reputation outside the region, naming each key", () => {
    const message = refusal({
      residency: { region: "eu" },
      splunk: { url: "https://splunk.example.com:8088", token: "x".repeat(20) },
      pagerduty: { enabled: true, routing_key: "r".repeat(32) },
      reputation: { enabled: true, abuseipdb: { enabled: true, api_key: "k".repeat(20) } },
      webhooks: [{ url: "https://hooks.internal.example/x" }],
    });
    expect(message).toContain("[splunk.url] sends to splunk.example.com, which is not declared in any region");
    expect(message).toContain("[pagerduty.url] sends to events.pagerduty.com, which is in region us");
    expect(message).toContain("[reputation.abuseipdb] sends to api.abuseipdb.com");
    expect(message).toContain("[webhooks[0].url]");
    expect(message).toContain("4 endpoints are outside it");
  });

  it("checks where block push sends attacking addresses: AWS WAF by its region, others by declaration", () => {
    const message = refusal({
      residency: { region: "eu" },
      blockpush: {
        enabled: true,
        cloudflare: { enabled: true, api_token: "t".repeat(40), account_id: "a".repeat(32), list_id: "l".repeat(32) },
        aws: { enabled: true, region: "us-west-2", ip_set_name: "hp", ip_set_id: "11111111-2222-3333-4444-555555555555" },
      },
    });
    expect(message).toContain("[blockpush.cloudflare.endpoint] sends to api.cloudflare.com, which is not declared in any region");
    expect(message).toContain("[blockpush.aws.region] sends to wafv2.us-west-2.amazonaws.com, which is in region us");
    expect(
      refusal({
        residency: { region: "eu", allowed_hosts: ["api.cloudflare.com"] },
        blockpush: {
          enabled: true,
          cloudflare: { enabled: true, api_token: "t".repeat(40), account_id: "a".repeat(32), list_id: "l".repeat(32) },
          aws: { enabled: true, region: "eu-central-1", ip_set_name: "hp", ip_set_id: "11111111-2222-3333-4444-555555555555" },
        },
      }),
    ).toBe("");
  });

  it("accepts declared hosts, region-named hosts and private addresses", () => {
    expect(
      refusal({
        residency: { region: "eu", allowed_hosts: [".internal.example"], hosts: { "splunk.example.com": "eu" } },
        splunk: { url: "https://splunk.example.com:8088", token: "x".repeat(20) },
        webhooks: [{ url: "https://hooks.internal.example/x" }],
        opsgenie: { enabled: true, api_key: "k".repeat(20), region: "eu" },
        store: { redis: { url: "redis://10.1.2.3:6379" } },
        kafka: { brokers: ["192.168.1.5:9092"], topic: "hp" },
      }),
    ).toBe("");
  });

  it("checks the key service's endpoint and the key's own location", () => {
    expect(refusal({ residency: { region: "eu" }, store: { file: { path: join(dir, "h.jsonl"), encrypt: true, kms: "aws-kms:arn:aws:kms:eu-central-1:111122223333:key/abc" } } })).toBe("");
    expect(refusal({ residency: { region: "eu" }, store: { file: { path: join(dir, "h.jsonl"), encrypt: true, kms: "aws-kms:arn:aws:kms:us-east-1:111122223333:key/abc" } } })).toContain("kms.us-east-1.amazonaws.com, which is in region us");
    // A global Cloud KMS endpoint is not declared anywhere; a regional one in front of an EU key is fine.
    const gcp = (endpoint: string, location: string): string =>
      refusal({ residency: { region: "eu" }, store: { file: { path: join(dir, "h.jsonl"), encrypt: true, kms: `gcp-kms:projects/p/locations/${location}/keyRings/r/cryptoKeys/k` } }, secrets: { gcp: { kms_endpoint: endpoint } } });
    expect(gcp("https://cloudkms.googleapis.com", "europe-west3")).toContain("cloudkms.googleapis.com, which is not declared");
    expect(gcp("https://cloudkms.europe-west3.rep.googleapis.com", "europe-west3")).toBe("");
    expect(gcp("https://cloudkms.europe-west3.rep.googleapis.com", "us-east1")).toContain("the Cloud KMS key's location us-east1, which is in region us");
  });

  it("turns a listed exception into a warning", () => {
    const config = parseConfig({ residency: { region: "eu", exceptions: ["reputation.greynoise"] }, reputation: { enabled: true, greynoise: { enabled: true } } }, "<test>");
    const warnings = enforceResidency(config);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("allowed by [residency] exceptions");
  });

  it("holds a tenant's sensor to the tenant's region", () => {
    const raw = { sensor: { tenant: "acme" }, residency: { region: "eu", tenant_regions: { acme: "us" } }, pagerduty: { enabled: true, routing_key: "r".repeat(32) } };
    expect(refusal(raw)).toBe("");
    expect(refusal({ ...raw, sensor: { tenant: "globex" } })).toContain("not eu");
  });

  it("checks secret providers that a reference uses, and endpoints that were references once resolved", async () => {
    expect(refusal({ residency: { region: "eu" }, splunk: { url: "https://splunk.example.com", token: "vault:secret/hp#token" }, secrets: { vault: { address: "https://vault.example.com" } } })).toContain("[secrets.vault.address] sends to vault.example.com");
    const urlFile = join(dir, "hook-url");
    writeFileSync(urlFile, "https://hooks.us.example/x", { mode: 0o600 });
    const config = parseConfig({ residency: { region: "eu" }, webhooks: [{ url: `file:${urlFile}` }] }, "<test>");
    expect(enforceResidency(config)).toEqual(["[webhooks[0].url] is a secret reference; its host is checked once it is resolved"]);
    await expect(resolveConfigSecrets(config, { env: {} })).rejects.toThrow("[webhooks[0].url] sends to hooks.us.example");
  });

  it("validates the section itself", () => {
    expect(() => parseConfig({ residency: { region: "EU!" } }, "<t>")).toThrow("is not a region name");
    expect(() => parseConfig({ residency: { region: "eu", exceptions: ["webhook"] } }, "<t>")).toThrow("is not a section that sends data");
    expect(() => parseConfig({ residency: { allowed_hosts: ["a.example"] } }, "<t>")).toThrow("no region");
    expect(() => parseConfig({ residency: { region: "eu", hosts: { "a b": "eu" } } }, "<t>")).toThrow("not a host name");
  });

  it("refuses at load, and hackerpot residency check reports instead", () => {
    const path = join(dir, "residency.toml");
    writeFileSync(path, '[residency]\nregion = "eu"\n\n[pagerduty]\nenabled = true\nrouting_key = "rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr"\n');
    expect(() => loadConfig({ path, env: {} })).toThrow("outside it");
    const out: string[] = [];
    const err: string[] = [];
    const code = residencyCommand(loadConfig({ path, env: {}, enforceResidency: false }), ["check"], { out: (t) => void out.push(t), err: (t) => void err.push(t) });
    expect(code).toBe(1);
    expect(out.join("")).toMatch(/OUT {4}pagerduty\.url\s+events\.pagerduty\.com\s+us \(host name\)/);
    expect(err.join("")).toContain("cannot show where a service stores");
    expect(residencyReport(loadConfig({ path, env: {}, enforceResidency: false })).problems).toHaveLength(1);
  });
});
