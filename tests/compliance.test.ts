import { appendFileSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";
import { buildComplianceReport, COMPLIANCE_NOTICE, FileOperatorLog, ManualClock, parseConfigText, renderComplianceHtml, renderComplianceMarkdown, VERSION } from "../src/index.js";

/**
 * The compliance evidence pack, against a fixture deployment: a config with every kind of
 * evidence in it, and an operator log with sweeps, privacy requests and other entries.
 * Asserts the content an auditor reads and, as hard as the content, what must never be in it:
 * secrets and addresses.
 */

const SECRETS = {
  managementKey: "mgmt-key-abcdefghijklmnop",
  privacyKey: "privacy-key-0123456789abcdef",
  fileKey: "a".repeat(64),
  token: "service-token-0123456789",
  dashboardPassword: "dash-password-very-secret",
  redisPassword: "redis-pass-xyz",
};
const ADDRESS = "203.0.113.77";

function fixture(): { dir: string; configPath: string; oplogPath: string } {
  const dir = mkdtempSync(join(tmpdir(), "hackerpot-compliance-"));
  const oplogPath = join(dir, "oplog.jsonl");
  const configPath = join(dir, "hackerpot.toml");
  writeFileSync(
    configPath,
    `
[sensor]
id = "edge-1"
site = "fra"

[store.memory]
retention = "7d"

[store.file]
enabled = true
path = "${join(dir, "hits.jsonl")}"
encrypt = true
key = "${SECRETS.fileKey}"
max_archive_age_seconds = 2592000

[store.redis]
enabled = true
url = "redis://:${SECRETS.redisPassword}@redis.internal:6379"

[privacy]
pseudonymize = true
key = "${SECRETS.privacyKey}"

[service-tokens.tokens]
monitor = "${SECRETS.token}"

[management]
enabled = true
host = "0.0.0.0"

[[management.keys]]
name = "siem"
key = "${SECRETS.managementKey}"
scopes = ["incidents:read"]
expires = "2030-01-01"

[[management.keys]]
name = "old-script"
key_sha256 = "${"b".repeat(64)}"
scopes = ["admin"]
expires = "2024-01-01"

[dashboard]
enabled = true
username = "ops"
password = "${SECRETS.dashboardPassword}"

[[webhooks]]
url = "https://hooks.example.com/hp?token=${SECRETS.token}"

[oplog]
path = "${oplogPath}"
`,
  );
  return { dir, configPath, oplogPath };
}

function writeOplog(path: string): void {
  const clock = new ManualClock(Date.parse("2026-11-01T00:00:00Z"));
  const log = new FileOperatorLog({ path, clock });
  log.record({ actor: "system", action: "service.start", target: "hackerpot.toml" });
  clock.advance(60_000);
  log.record({ actor: "system", action: "retention.sweep", target: "redis", detail: { removedHits: 12, removedScores: 3, cutoff: "2026-10-01T00:00:00.000Z" } });
  clock.set(Date.parse("2026-12-01T00:00:00Z"));
  log.record({ actor: "dpo", action: "privacy.erase", target: "hp1:ABCDEFGH:XYZ", detail: { pseudonymized: true, records: 4, errors: 0 } });
  log.record({ actor: "dpo", action: "privacy.export", target: "hp1:ABCDEFGH:XYZ", detail: { pseudonymized: true, records: 4, errors: 0 } });
  log.record({ actor: "system", action: "retention.sweep", target: "memory", detail: { removedHits: 2, removedScores: 0, cutoff: "2026-11-24T00:00:00.000Z" } });
}

describe("the compliance evidence pack", () => {
  const now = Date.parse("2026-12-13T12:00:00Z");

  it("collects retention, sweeps, privacy requests, the chain head and the key inventory", async () => {
    const { configPath, oplogPath } = fixture();
    writeOplog(oplogPath);
    const config = parseConfigText(readFileSync(configPath, "utf8"), configPath);
    const report = await buildComplianceReport(config, { now });

    expect(report.kind).toBe("hackerpot-compliance-evidence");
    expect(report.product.version).toBe(VERSION);
    expect(report.config.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(report.config.sensor).toBe("edge-1");
    expect(report.sbom.package).toContain(`hackerpot-${VERSION}.cdx.json`);

    const retention = Object.fromEntries(report.retention.stores.map((store) => [store.store, store]));
    expect(retention["memory"]!.policy).toBe("1w");
    expect(retention["file"]!.policy).toContain("delete archives after 30d");
    expect(retention["redis"]!.policy).toMatch(/kept by count/);
    expect(report.retention.sweeps.map((sweep) => [sweep.store, sweep.removedHits])).toEqual([
      ["redis", 12],
      ["memory", 2],
    ]);

    expect(report.privacy.pseudonymize).toBe(true);
    expect(report.privacy.keyId).toMatch(/^[A-Z2-7]+$/);
    expect(report.privacy.requests.map((request) => [request.action, request.subject, request.records])).toEqual([
      ["privacy.erase", "hp1:ABCDEFGH:XYZ", 4],
      ["privacy.export", "hp1:ABCDEFGH:XYZ", 4],
    ]);
    expect(report.privacy.counts).toEqual({ "privacy.erase": 1, "privacy.export": 1 });

    const lastLine = readFileSync(oplogPath, "utf8").trim().split("\n").at(-1)!;
    expect(report.operatorLog.verification).toMatchObject({ ok: true, entries: 5, head: JSON.parse(lastLine).hash });

    expect(report.keys.management).toEqual([
      { name: "siem", scopes: ["incidents:read"], expires: "2030-01-01", expired: false, stored: "key" },
      { name: "old-script", scopes: ["admin"], expires: "2024-01-01", expired: true, stored: "sha256" },
    ]);
    expect(report.keys.serviceTokens).toEqual(["monitor"]);

    expect(report.access.dashboard.authentication).toMatch(/username and password/);
    expect(report.access.dashboard.mfa).toMatch(/single sign-on/);
    const atRest = Object.fromEntries(report.encryption.atRest.map((row) => [row.store, row]));
    expect(atRest["file"]!.status).toBe("encrypted");
    expect(atRest["file"]!.detail).toMatch(/AES-256-GCM per line, key id [A-Z2-7]+/);
    const transit = Object.fromEntries(report.encryption.inTransit.map((row) => [row.channel, row]));
    expect(transit["management API"]!.transport).toBe("plaintext");
    expect(transit["store: redis"]!.transport).toBe("plaintext");
    expect(transit["webhook 1"]).toMatchObject({ transport: "tls", detail: "https://hooks.example.com" });

    const status = Object.fromEntries(report.controls.map((control) => [control.id, control.status]));
    expect(status).toMatchObject({ retention: "gap", "operator-log": "evidence", "key-inventory": "gap", encryption: "gap", "privacy-requests": "evidence" });
    expect(report.controls.every((control) => control.references.soc2.length > 0 && control.references.iso27001.length > 0)).toBe(true);
    expect(report.notice).toBe(COMPLIANCE_NOTICE);
  });

  it("never contains a secret or an address, in any format", async () => {
    const { configPath, oplogPath } = fixture();
    writeOplog(oplogPath);
    const config = parseConfigText(readFileSync(configPath, "utf8"), configPath);
    const report = await buildComplianceReport(config, { now });
    for (const text of [JSON.stringify(report), renderComplianceMarkdown(report), renderComplianceHtml(report)]) {
      for (const secret of Object.values(SECRETS)) expect(text).not.toContain(secret);
      expect(text).not.toContain(ADDRESS);
    }
  });

  it("limits sweeps and requests to the period asked for", async () => {
    const { configPath, oplogPath } = fixture();
    writeOplog(oplogPath);
    const config = parseConfigText(readFileSync(configPath, "utf8"), configPath);
    const report = await buildComplianceReport(config, { now, since: "2026-11-15T00:00:00Z" });
    expect(report.period.since).toBe("2026-11-15T00:00:00.000Z");
    expect(report.retention.sweeps.map((sweep) => sweep.store)).toEqual(["memory"]);
    expect(report.privacy.requests).toHaveLength(2);
    // The chain is verified whole whatever the period: a break before it still matters.
    expect(report.operatorLog.verification?.entries).toBe(5);
  });

  it("reports a broken chain as a gap, naming where it broke", async () => {
    const { configPath, oplogPath } = fixture();
    writeOplog(oplogPath);
    const lines = readFileSync(oplogPath, "utf8").trim().split("\n");
    const tampered = JSON.parse(lines[2]!);
    tampered.actor = "somebody-else";
    lines[2] = JSON.stringify(tampered);
    writeFileSync(oplogPath, `${lines.join("\n")}\n`);
    const config = parseConfigText(readFileSync(configPath, "utf8"), configPath);
    const report = await buildComplianceReport(config, { now });
    expect(report.operatorLog.verification?.ok).toBe(false);
    expect(report.operatorLog.verification?.problem?.line).toBe(3);
    expect(report.controls.find((control) => control.id === "operator-log")?.status).toBe("gap");
    expect(renderComplianceMarkdown(report)).toContain("BROKEN at");
  });

  it("says when the operator log is off rather than inventing evidence", async () => {
    const config = parseConfigText("", "<empty>");
    const report = await buildComplianceReport(config, { now });
    expect(report.operatorLog).toMatchObject({ enabled: false, files: [] });
    expect(report.retention.sweepsSource).toMatch(/unavailable/);
    expect(report.controls.find((control) => control.id === "operator-log")?.note).toBe("the operator log is off");
  });

  it("compares a running service's config hash with the file's", async () => {
    const config = parseConfigText("", "<empty>");
    const local = (await buildComplianceReport(config, { now })).config.hash;
    const calls: string[] = [];
    const fake = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push(`${String(url)} ${JSON.stringify(init?.headers ?? {})}`);
      if (String(url).endsWith("/ready")) return new Response(JSON.stringify({ status: "ready", checks: [] }), { status: 200 });
      return new Response(JSON.stringify({ version: "9.9.9", configHash: "f".repeat(64) }), { status: 200 });
    }) as typeof fetch;
    const report = await buildComplianceReport(config, { now, managementUrl: "https://user:pw@sensor.example:9500/", apiKey: "k-123", fetch: fake });
    expect(report.live).toEqual({ url: "https://sensor.example:9500", ok: true, ready: "ready", version: "9.9.9", configHash: "f".repeat(64), matchesConfig: false });
    expect(report.controls.find((control) => control.id === "configuration")?.status).toBe("gap");
    expect(calls[1]).toContain("Bearer k-123");
    expect(local).not.toBe("f".repeat(64));
  });

  it("renders HTML with every value escaped and nothing external", async () => {
    const config = parseConfigText('[sensor]\nid = "a"\nsite = "b"\n', "<x>");
    const report = await buildComplianceReport(config, { now });
    report.controls[0]!.note = '<script>alert("x")</script> | pipe';
    const html = renderComplianceHtml(report);
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; | pipe");
    expect(html).not.toMatch(/<(script|link|img)\b/);
    expect(html).toContain("default-src 'none'");
  });
});

describe("hackerpot report compliance", () => {
  afterEach(() => vi.restoreAllMocks());

  const capture = (): { out: string[]; err: string[] } => {
    const out: string[] = [];
    const err: string[] = [];
    vi.spyOn(process.stdout, "write").mockImplementation((chunk: string | Uint8Array) => {
      out.push(String(chunk));
      return true;
    });
    vi.spyOn(process.stderr, "write").mockImplementation((chunk: string | Uint8Array) => {
      err.push(String(chunk));
      return true;
    });
    return { out, err };
  };

  it("prints JSON on stdout and the tally on stderr", async () => {
    const { configPath, oplogPath } = fixture();
    writeOplog(oplogPath);
    appendFileSync(oplogPath, "");
    const { out, err } = capture();
    expect(await main(["report", "compliance", "-c", configPath, "--format", "json", "--since", "3650d"])).toBe(0);
    const report = JSON.parse(out.join(""));
    expect(report.kind).toBe("hackerpot-compliance-evidence");
    expect(report.privacy.requests).toHaveLength(2);
    expect(err.join("")).toMatch(/8 controls mapped, \d+ with a gap/);
  });

  it("writes Markdown by default and HTML on request", async () => {
    const { dir, configPath } = fixture();
    const { out } = capture();
    expect(await main(["report", "compliance", "-c", configPath])).toBe(0);
    expect(out.join("")).toMatch(/^# hackerpot compliance evidence/);
    const target = join(dir, "evidence.html");
    expect(await main(["report", "compliance", "-c", configPath, "--format", "html", "--out", target])).toBe(0);
    expect(readFileSync(target, "utf8")).toMatch(/^<!DOCTYPE html>/);
  });

  it("refuses bad arguments with exit 2", async () => {
    const { err } = capture();
    expect(await main(["report", "audit"])).toBe(2);
    expect(await main(["report", "compliance", "--format", "pdf"])).toBe(2);
    expect(await main(["report", "compliance", "--since", "last tuesday"])).toBe(2);
    expect(await main(["report", "compliance", "--management-url", "ftp://x"])).toBe(2);
    expect(await main(["report", "compliance", "--bogus"])).toBe(2);
    expect(err.join("")).toMatch(/hackerpot: report: expected "compliance"/);
  });
});
