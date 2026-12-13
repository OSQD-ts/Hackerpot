import { mkdtempSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { applyEnvOverrides, buildReputationService, describeConfig, parseConfigText, planReload } from "../src/config/index.js";
import { HoneypotEngine } from "../src/core.js";
import { honeytokenDetector } from "../src/detectors/honeytoken.js";
import { MemoryHoneytokenRegistry } from "../src/honeytokens/index.js";
import { DEFAULT_ROUTE_SCOPES, MANAGEMENT_SCOPES, ManagementServer, renderAlert } from "../src/management/index.js";
import { hitEvent } from "../src/service.js";
import { MemoryStore } from "../src/stores/memory.js";
import { tokensCommand } from "../src/tokens-cli.js";
import type { HoneypotHit } from "../src/types.js";

function tmp(): string {
  return mkdtempSync(join(tmpdir(), "hp-tokens-"));
}

const config = (toml: string) => parseConfigText(toml, "test.toml");

describe("configuration", () => {
  it("is off by default and builds nothing", () => {
    const c = config("");
    expect(c.honeytokens.enabled).toBe(false);
    expect(c.reputation.enabled).toBe(false);
    expect(c.reputation.scoreBump).toBe(0);
    expect(buildReputationService(c)).toBeUndefined();
  });

  it("reads the registry and reputation sections", () => {
    const c = config(`
[honeytokens]
enabled = true
public_url = "https://files.example.com"
url_prefix = "/c/"
score = 20

[reputation]
enabled = true
score_bump = 2

[reputation.abuseipdb]
enabled = true
api_key = "abc"
daily_quota = 500

[reputation.greynoise]
enabled = true
`);
    expect(c.honeytokens).toMatchObject({ enabled: true, publicUrl: "https://files.example.com", urlPrefix: "/c/", score: 20 });
    expect(c.reputation).toMatchObject({ enabled: true, scoreBump: 2, abuseipdb: { enabled: true, apiKey: "abc", dailyQuota: 500 }, greynoise: { enabled: true, edition: "community" } });
    expect(buildReputationService(c)).toBeDefined();
  });

  it("refuses a bump above the cap, an unknown key, and a bad prefix", () => {
    expect(() => config("[reputation]\nscore_bump = 6")).toThrow(/score_bump/);
    expect(() => config("[honeytokens]\nfrobnicate = 1")).toThrow(/frobnicate/);
    expect(() => config('[honeytokens]\nurl_prefix = "t"')).toThrow(/url_prefix/);
  });

  it("refuses enabled lookups that could never run", () => {
    expect(() => applyEnvOverrides(config("[reputation]\nenabled = true"), {})).toThrow(/provider/);
    expect(() => applyEnvOverrides(config("[reputation]\nenabled = true\n[reputation.abuseipdb]\nenabled = true"), {})).toThrow(/ABUSEIPDB_API_KEY|api_key/);
    expect(() => applyEnvOverrides(config('[reputation]\nenabled = true\n[reputation.greynoise]\nenabled = true\nedition = "enterprise"'), {})).toThrow(/GREYNOISE_API_KEY|api_key/);
  });

  it("takes keys and the public URL from the environment, and never prints the keys", () => {
    const c = applyEnvOverrides(config("[reputation]\nenabled = true\n[reputation.abuseipdb]\nenabled = true\n[honeytokens]\nenabled = true"), {
      ABUSEIPDB_API_KEY: "env-abuse-key-123",
      HONEYTOKEN_PUBLIC_URL: "https://files.example.com",
    });
    expect(c.reputation.abuseipdb.apiKey).toBe("env-abuse-key-123");
    expect(c.honeytokens.publicUrl).toBe("https://files.example.com");
    expect(JSON.stringify(describeConfig(c))).not.toContain("env-abuse-key-123");
  });

  it("needs a restart to change either section", () => {
    const before = config("");
    const after = config("[honeytokens]\nenabled = true");
    expect(planReload(before, after).requiresRestart.map((r) => r.key)).toContain("honeytokens");
    expect(planReload(before, config("[reputation]\nscore_bump = 1")).requiresRestart.map((r) => r.key)).toContain("reputation");
  });
});

describe("the management routes", () => {
  let server: ManagementServer | undefined;
  afterEach(async () => {
    await server?.close();
    server = undefined;
  });

  it("registers its routes with scopes: reading needs honeytokens:read, writing needs admin", () => {
    expect(MANAGEMENT_SCOPES).toContain("honeytokens:read");
    const accessOf = (method: string, path: string) =>
      DEFAULT_ROUTE_SCOPES.find((route) => route.method === method && (typeof route.path === "string" ? route.path === path : route.path.test(path)))?.access;
    expect(accessOf("GET", "/honeytokens")).toBe("honeytokens:read");
    expect(accessOf("GET", "/honeytokens/ht_abc")).toBe("honeytokens:read");
    expect(accessOf("POST", "/honeytokens")).toBe("admin");
    expect(accessOf("POST", "/honeytokens/ht_abc/retire")).toBe("admin");
  });

  it("lists, creates and retires, shows the material once, and refuses a reader's write", async () => {
    const registry = new MemoryHoneytokenRegistry();
    server = new ManagementServer({
      store: new MemoryStore(),
      host: "127.0.0.1",
      port: 0,
      keys: [
        { name: "ops", key: "ops-secret-0000001", scopes: ["admin"] },
        { name: "reader", key: "reader-secret-0001", scopes: ["honeytokens:read"] },
      ],
      honeytokens: { registry, defaults: { publicUrl: "https://files.example.com", urlPrefix: "/t/", dnsZone: "", databaseHost: "db.example.com" } },
    });
    await server.listen();
    const port = (server.address() as { port: number }).port;
    const call = (path: string, key: string, body?: unknown) =>
      fetch(`http://127.0.0.1:${port}${path}`, {
        method: body === undefined ? "GET" : "POST",
        headers: { "X-API-Key": key, ...(body !== undefined ? { "Content-Type": "application/json" } : {}) },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });

    const created = await call("/honeytokens", "ops-secret-0000001", { kind: "aws", location: "repo/.env", owner: "platform" });
    expect(created.status).toBe(201);
    const answer = (await created.json()) as { honeytoken: { id: string; fingerprint: string }; material: Record<string, string> };
    expect(answer.material["aws_access_key_id"]).toMatch(/^AKIA/);
    expect(created.headers.get("cache-control")).toContain("no-store");

    const listed = await call("/honeytokens", "reader-secret-0001");
    expect(listed.status).toBe(200);
    const text = await listed.text();
    expect(text).toContain(answer.honeytoken.fingerprint);
    expect(text).not.toContain(answer.material["aws_access_key_id"]!);

    expect((await call("/honeytokens", "reader-secret-0001", { kind: "aws", location: "x" })).status).toBe(403);
    expect((await call(`/honeytokens/${answer.honeytoken.id}/retire`, "reader-secret-0001", {})).status).toBe(403);
    const retired = await call(`/honeytokens/${answer.honeytoken.id}/retire`, "ops-secret-0000001", {});
    expect(retired.status).toBe(200);
    expect(((await retired.json()) as { honeytoken: { status: string } }).honeytoken.status).toBe("retired");
    expect((await call("/honeytokens/ht_nope/retire", "ops-secret-0000001", {})).status).toBe(404);
    expect((await call("/honeytokens", "ops-secret-0000001", { kind: "url", location: "x", publicUrl: "https://elsewhere.example" })).status).toBe(400);
  });

  it("answers 404 when the registry is off", async () => {
    server = new ManagementServer({ store: new MemoryStore(), host: "127.0.0.1", port: 0, apiKeys: ["k-secret-000000001"] });
    await server.listen();
    const port = (server.address() as { port: number }).port;
    expect((await fetch(`http://127.0.0.1:${port}/honeytokens`, { headers: { "X-API-Key": "k-secret-000000001" } })).status).toBe(404);
  });
});

describe("the tokens command", () => {
  function io() {
    const out: string[] = [];
    const err: string[] = [];
    return { out, err, io: { out: (t: string) => void out.push(t), err: (t: string) => void err.push(t) } };
  }

  it("plants, lists, reports and retires against the registry file, which it keeps 0600", async () => {
    const dir = tmp();
    const c = config(`[honeytokens]\nenabled = true\npath = "${join(dir, "reg.jsonl")}"\ndatabase_host = "db.example.com"`);
    const made = io();
    expect(await tokensCommand(c, ["new", "database", "--location", "app/.env", "--owner", "platform", "--tag", "prod", "--json"], made.io)).toBe(0);
    const created = JSON.parse(made.out.join("")) as { honeytoken: { id: string; fingerprint: string }; material: Record<string, string> };
    expect(created.material["password"]).toHaveLength(24);
    expect(statSync(join(dir, "reg.jsonl")).mode & 0o777).toBe(0o600);
    // The material went to stdout once; nothing on stderr repeats it.
    expect(made.err.join("")).not.toContain(created.material["password"]!);

    const listed = io();
    expect(await tokensCommand(c, ["list"], listed.io)).toBe(0);
    expect(listed.out.join("")).toContain(created.honeytoken.fingerprint);
    expect(listed.out.join("")).not.toContain(created.material["password"]!);

    const report = io();
    expect(await tokensCommand(c, ["report", "--json"], report.io)).toBe(0);
    expect(report.out.join("")).not.toContain(created.material["password"]!);

    const retired = io();
    expect(await tokensCommand(c, ["retire", created.honeytoken.id], retired.io)).toBe(0);
    expect(readFileSync(join(dir, "reg.jsonl"), "utf8")).toContain('"retired"');
    expect(await tokensCommand(c, ["retire", "ht_nope"], io().io)).not.toBe(0);
  });

  it("writes a document token to the file named, and needs one", async () => {
    const dir = tmp();
    const c = config(`[honeytokens]\npath = "${join(dir, "reg.jsonl")}"\npublic_url = "https://files.example.com"`);
    await expect(tokensCommand(c, ["new", "document", "--location", "share/hr"], io().io)).rejects.toThrow(/--out/);
    const out = join(dir, "Salaries.docx");
    const made = io();
    expect(await tokensCommand(c, ["new", "document", "--location", "share/hr", "--format", "docx", "--title", "Salaries", "--out", out], made.io)).toBe(0);
    expect(readFileSync(out).subarray(0, 2).toString()).toBe("PK");
    expect(statSync(out).mode & 0o777).toBe(0o600);
    // [honeytokens] is off in this file: the command says the service is not watching yet.
    expect(made.err.join("")).toMatch(/enabled is false/);
  });

  it("explains its usage on a bad command", async () => {
    const bad = io();
    expect(await tokensCommand(config(""), ["frob"], bad.io)).not.toBe(0);
    expect(bad.err.join("")).toMatch(/unknown command/);
  });
});

describe("logs", () => {
  it("carry the token by id and fingerprint, never its material", async () => {
    const registry = new MemoryHoneytokenRegistry();
    const { generateHoneytoken } = await import("../src/honeytokens/index.js");
    const made = generateHoneytoken({ kind: "aws", location: "repo/.env" });
    await registry.add(made.record);
    const hits: HoneypotHit[] = [];
    const engine = new HoneypotEngine({ enricher: null, detectors: [honeytokenDetector({ tokens: [], registry })], honeytokens: registry, onHit: (h) => void hits.push(h) });
    const key = made.material["aws_access_key_id"]!;
    await engine.evaluate({ method: "POST", path: `/upload?k=${key}`, rawPath: `/upload?k=${key}`, query: { k: key }, headers: { host: "x", "x-amz-key": key }, ip: "198.51.100.7", body: `key=${key}` });
    const c = config("[logging]\ninclude_headers = true\ninclude_body = true");
    const line = JSON.stringify(hitEvent(c, hits[0]!));
    expect(line).toContain(made.record.id);
    expect(line).not.toContain(key);
  });
});

describe("alerts", () => {
  it("lead with where the token was planted and who used it, by fingerprint", () => {
    const hit = {
      id: "h1",
      timestamp: "2026-12-13T10:00:00.000Z",
      ip: "198.51.100.7",
      method: "GET",
      path: "/t/[honeytoken abcdef123456]",
      headers: {},
      detections: [{ detector: "honeytoken", summary: "Honeytoken abcdef123456 (url) planted in \"wiki/onboarding\" was used, in path", score: 15, certain: true }],
      score: 15,
      totalScore: 15,
      respondedWith: "decoy-content",
      honeytoken: { id: "ht_x", kind: "url" as const, location: "wiki/onboarding", owner: "it", fingerprint: "abcdef123456" },
      reputation: { verdict: "malicious" as const, checkedAt: "2026-12-13T10:00:01.000Z", sources: [{ provider: "abuseipdb" as const, verdict: "malicious" as const, score: 100, reports: 9 }] },
    } satisfies HoneypotHit;
    const text = JSON.parse(renderAlert("slack", hit).body).text as string;
    expect(text.split("\n")[1]).toBe("token planted in wiki/onboarding was used from 198.51.100.7 (url abcdef123456, owner it)");
    expect(text).toContain("reputation: malicious: AbuseIPDB 100% (9 reports)");
  });
});
