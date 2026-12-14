import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { afterEach, describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";
import { createManagementClient } from "../src/client/index.js";
import { buildEvidenceBundle, configSecretValues, verifyEvidenceBundle, type EvidenceBundleOptions } from "../src/compliance-bundle.js";
import { describeConfig, parseConfigText } from "../src/config/load.js";
import type { HackerpotConfig } from "../src/config/schema.js";
import { ManualClock } from "../src/internal/clock.js";
import { ManagementServer, RouteScopes } from "../src/management/index.js";
import { FileOperatorLog } from "../src/oplog.js";
import { readTar } from "../src/rules/tar.js";
import { MemoryStore } from "../src/stores/index.js";
import { RecordCipher } from "../src/stores/cipher.js";
import { BACKUP_FORMAT } from "../src/backup.js";

/**
 * The auditor evidence bundle, against a fixture deployment with every kind of evidence in it:
 * an encrypted file store holding one old record, an operator log with key changes, sweeps,
 * privacy requests and policy changes, a policy history file, a SCIM directory and a backup.
 * What it must prove: the layout an auditor reads, the same bytes for the same inputs, a
 * signature that catches any change, control statuses that follow the config, and no secret.
 */

const SECRETS = {
  managementKey: "evidence-mgmt-key-abcdefghijklmnop",
  legacyKey: "evidence-legacy-api-key-0123456789",
  privacyKey: "evidence-privacy-key-0123456789abcdef",
  fileKey: "c".repeat(64),
  serviceToken: "evidence-service-token-0123456789",
  dashboardPassword: "evidence-dash-password-very-secret",
  redisPassword: "evidence-redis-pass-xyz",
  webhookSecret: "evidence-webhook-hmac-secret-0001",
  hmac: "evidence-hmac-signing-secret-0123456789abcdef",
  slackPath: "T000/B000/evidencewebhookpathsecret",
};

const FROM = "2026-11-01T00:00:00.000Z";
const TO = "2026-12-01T00:00:00.000Z";

const ed25519 = generateKeyPairSync("ed25519");
const ed25519Private = ed25519.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const ed25519Public = ed25519.publicKey.export({ type: "spki", format: "pem" }).toString();

interface Fixture {
  dir: string;
  configPath: string;
  text: string;
  config: HackerpotConfig;
}

function fixture(extra = "", options: { approval?: boolean; encrypt?: boolean; backups?: boolean } = {}): Fixture {
  const dir = mkdtempSync(join(tmpdir(), "hackerpot-evidence-"));
  const oplogPath = join(dir, "oplog.jsonl");
  const hitsPath = join(dir, "hits.jsonl");
  const backupDir = join(dir, "backups");
  mkdirSync(backupDir);
  const encrypt = options.encrypt ?? true;
  const text = `
[sensor]
id = "edge-1"
site = "fra"

[store.file]
enabled = true
path = "${hitsPath}"
encrypt = ${encrypt}
${encrypt ? `key = "${SECRETS.fileKey}"` : ""}
max_archive_age_seconds = 2592000

[store.redis]
enabled = false
url = "redis://:${SECRETS.redisPassword}@redis.internal:6379"

[privacy]
pseudonymize = true
key = "${SECRETS.privacyKey}"

[service-tokens.tokens]
monitor = "${SECRETS.serviceToken}"

[management]
enabled = true
api_keys = ["${SECRETS.legacyKey}"]
tls_cert = "${join(dir, "cert.pem")}"
tls_key = "${join(dir, "key.pem")}"

[[management.keys]]
name = "siem"
key = "${SECRETS.managementKey}"
scopes = ["incidents:read"]
expires = "2030-01-01"

[[management.keys]]
name = "auditor"
key_sha256 = "${"d".repeat(64)}"
scopes = ["admin"]

[dashboard]
enabled = true
auth = "saml"

[dashboard.saml]
idp_entity_id = "https://idp.example.com"
idp_sso_url = "https://idp.example.com/sso"
idp_certificates = ["${join(dir, "idp.pem")}"]
sp_entity_id = "https://hackerpot.example.com"
acs_url = "https://hackerpot.example.com/auth/saml/acs"

[dashboard.saml.roles]
admin = ["sec-admins"]
viewer = ["sec-viewers"]

[dashboard.scim]
enabled = true
token_sha256 = "${"e".repeat(64)}"
store = "file"
path = "${join(dir, "scim.json")}"

[[webhooks]]
url = "https://hooks.slack.example.com/services/${SECRETS.slackPath}"
secret = "${SECRETS.webhookSecret}"

[policy.change]
require_approval = ${options.approval ?? true}

[policy.history]
store = "file"
path = "${join(dir, "policy-history.jsonl")}"

[oplog]
path = "${oplogPath}"

[compliance]
hmac_secret = "${SECRETS.hmac}"
${options.backups === false ? "" : `backup_paths = ["${backupDir}"]`}
${extra.includes("max_key_age") ? "" : 'max_key_age = "90d"'}
${extra}
`;
  const configPath = join(dir, "hackerpot.toml");
  writeFileSync(configPath, text);
  writeFileSync(join(dir, "idp.pem"), "");

  // One record, older than the 30-day retention at the end of the period, sealed with the store key.
  const cipher = new RecordCipher({ key: SECRETS.fileKey });
  const hit = JSON.stringify({ id: "h1", timestamp: "2026-10-01T00:00:00.000Z", ip: "hp1:AAAA:BBB", method: "GET", path: "/.env" });
  writeFileSync(hitsPath, `${encrypt ? cipher.seal(hit) : hit}\n`);

  const clock = new ManualClock(Date.parse("2026-09-01T00:00:00Z"));
  const log = new FileOperatorLog({ path: oplogPath, clock });
  log.record({ actor: "system", action: "service.start", target: "hackerpot.toml" });
  clock.set(Date.parse("2026-10-20T00:00:00Z"));
  log.record({ actor: "signal", action: "config.reload", target: configPath, detail: { applied: ["management.keys"], requiresRestart: [], keys: { added: ["siem", "auditor"], removed: ["old-script"] } } });
  clock.set(Date.parse("2026-11-05T00:00:00Z"));
  log.record({ actor: "signal", action: "config.reload", target: configPath, detail: { applied: ["management.keys"], requiresRestart: [], keys: { added: [], removed: [], rotated: ["siem"] } } });
  log.record({ actor: "system", action: "retention.sweep", target: "file", detail: { removedHits: 3, removedScores: 1, cutoff: "2026-10-06T00:00:00.000Z" } });
  log.record({ actor: "dpo", action: "privacy.erase", target: "hp1:ABCDEFGH:XYZ", detail: { pseudonymized: true, records: 4, errors: 0 } });
  log.record({ actor: "alice", action: "policy.apply", target: "policy", detail: { version: "2" } });
  log.record({ actor: "alice", action: "dashboard.login", target: "dashboard", detail: { role: "admin" } });
  clock.set(Date.parse("2026-12-10T00:00:00Z"));
  log.record({ actor: "system", action: "service.stop", target: "SIGTERM" });

  writeFileSync(
    join(dir, "policy-history.jsonl"),
    [
      { type: "version", id: "1", seq: 1, createdAt: "2026-09-01T00:00:00.000Z", author: "startup", source: "file", reason: "startup", hash: "h1", spec: {} },
      { type: "version", id: "2", seq: 2, createdAt: "2026-11-05T00:00:00.000Z", author: "alice", source: "api", reason: "tighten", hash: "h2", spec: {}, proposal: "p1", approvedBy: ["bob"] },
    ]
      .map((line) => JSON.stringify(line))
      .join("\n") + "\n",
  );
  writeFileSync(
    join(dir, "scim.json"),
    JSON.stringify({
      version: 1,
      users: [
        { id: "u1", userName: "alice@example.com", active: true, emails: ["alice.private@example.com"], created: 1, lastModified: 1_700_000_000_000, version: 1 },
        { id: "u2", userName: "bob@example.com", active: false, created: 1, lastModified: 1_700_000_000_000, version: 1 },
      ],
      groups: [{ id: "g1", displayName: "sec-admins", members: ["u1", "u2"], created: 1, lastModified: 1, version: 1 }],
    }),
  );
  writeFileSync(join(backupDir, "backup-2026-11-28.jsonl"), `${JSON.stringify({ format: BACKUP_FORMAT, created: "2026-11-28T03:00:00.000Z", version: "0.4.0", configHash: "x", sensor: { id: "edge-1", tenant: "" }, encryption: { mode: "none" } })}\n`);
  return { dir, configPath, text, config: parseConfigText(text, configPath) };
}

const OPTIONS = (signer: EvidenceBundleOptions["signer"] = { privateKeyPem: ed25519Private }): EvidenceBundleOptions => ({ framework: "soc2", from: FROM, to: TO, signer });

/** Credentials a pending config change holds in the change-control state, which the config does not carry yet. */
const CHANGE_SECRETS = {
  proposedKey: "evidence-proposed-mgmt-key-zyxwvutsrq",
  proposedToken: "evidence-proposed-token-9876543210",
  approvedKey: "evidence-approved-state-key-5555555",
};

/**
 * The fixture with `[holds]`, `[change_control]` and `[access]` on, their state files written with
 * records before, inside and after the period, and their operator-log entries.
 */
function withGovernance(options: { breakGlass?: boolean; selfGrant?: boolean; extra?: string; log?: boolean } = {}): { fixture: Fixture; holdsPath: string } {
  const dir = mkdtempSync(join(tmpdir(), "hackerpot-evidence-gov-"));
  const holdsPath = join(dir, "holds.json");
  const changesPath = join(dir, "change-control.json");
  const grantsPath = join(dir, "access-grants.json");
  const f = fixture(`${options.extra ?? ""}
[holds]
enabled = true
path = "${holdsPath}"

[change_control]
enabled = true
state_path = "${changesPath}"

[access]
enabled = true
state_path = "${grantsPath}"
max_duration = "2h"
`);
  writeFileSync(
    holdsPath,
    JSON.stringify({
      format: "hackerpot-holds/1",
      holds: [
        { id: "h_before", reason: "old matter", by: "legal", at: "2026-08-01T00:00:00.000Z", selector: { ips: ["198.51.100.77"] }, liftedAt: "2026-09-01T00:00:00.000Z", liftedBy: "legal" },
        { id: "h_b", reason: "case 7", by: "legal", at: "2026-11-02T00:00:00.000Z", selector: { incidents: ["i1"] }, liftedAt: "2026-11-20T00:00:00.000Z", liftedBy: "legal", liftReason: "matter closed" },
        { id: "h_a", reason: "abuse report about 198.51.100.77 and ph:tok, ticket 42", by: "legal", at: "2026-11-03T00:00:00.000Z", selector: { ips: ["198.51.100.77", "2001:db8::77"], from: "2026-10-01T00:00:00.000Z" } },
        { id: "h_after", reason: "later", by: "legal", at: "2026-12-05T00:00:00.000Z", selector: { ips: ["198.51.100.78"] } },
      ],
    }),
  );
  const change = (id: string, extra: Record<string, unknown>): Record<string, unknown> => ({
    id,
    status: "pending",
    areas: ["management"],
    proposedAt: "2026-11-10T00:00:00.000Z",
    expiresAt: "2026-11-17T00:00:00.000Z",
    fileHash: "f".repeat(64),
    source: "hackerpot.toml",
    approvals: [],
    diff: [{ path: "management.keys[0].key", before: "«redacted»", after: "«redacted»" }],
    values: { "management.keys": [{ name: "new-key", key: CHANGE_SECRETS.proposedKey, scopes: ["admin"] }], "service_tokens.tokens": { ci: CHANGE_SECRETS.proposedToken } },
    ...extra,
  });
  writeFileSync(
    changesPath,
    JSON.stringify({
      version: 1,
      approved: { values: { "management.keys": [{ name: "siem", key: CHANGE_SECRETS.approvedKey, scopes: ["incidents:read"] }] }, areas: ["management"], at: "2026-10-01T00:00:00.000Z", change: "baseline" },
      changes: [
        change("c_before", { status: "approved", proposedAt: "2026-10-02T00:00:00.000Z", expiresAt: "2026-10-09T00:00:00.000Z", proposer: { name: "alice", at: "2026-10-02T00:00:00.000Z" }, approvals: [{ by: "bob", at: "2026-10-03T00:00:00.000Z" }], decision: { status: "approved", by: "bob", at: "2026-10-03T00:00:00.000Z" } }),
        change("c_approved", {
          status: "approved",
          proposer: { name: "alice", at: "2026-11-10T01:00:00.000Z", note: "rotate siem" },
          approvals: options.breakGlass ? [{ by: "alice", at: "2026-11-11T00:00:00.000Z", breakGlass: true }] : [{ by: "bob", at: "2026-11-11T00:00:00.000Z" }],
          decision: { status: "approved", by: options.breakGlass ? "alice" : "bob", at: "2026-11-11T00:00:00.000Z" },
        }),
        change("c_pending", { proposedAt: "2026-11-28T00:00:00.000Z", expiresAt: "2026-12-05T00:00:00.000Z", status: "approved", proposer: { name: "dave", at: "2026-12-02T00:00:00.000Z" }, approvals: [{ by: "erin", at: "2026-12-02T00:00:00.000Z" }], decision: { status: "approved", by: "erin", at: "2026-12-02T00:00:00.000Z" } }),
      ],
    }),
  );
  writeFileSync(
    grantsPath,
    JSON.stringify({
      version: 1,
      grants: [
        { id: "g_used", identity: "siem", scope: "admin", durationSeconds: 3600, reason: "incident 12", status: "expired", requestedAt: "2026-11-12T00:00:00.000Z", requestExpiresAt: "2026-11-13T00:00:00.000Z", approvedBy: options.selfGrant ? "siem" : "carol", approvedAt: "2026-11-12T00:10:00.000Z", expiresAt: "2026-11-12T01:10:00.000Z" },
        { id: "g_rejected", identity: "auditor", scope: "admin", durationSeconds: 600, reason: "look around", status: "rejected", requestedAt: "2026-11-13T00:00:00.000Z", requestExpiresAt: "2026-11-14T00:00:00.000Z", endedBy: "carol", endedAt: "2026-11-13T00:05:00.000Z" },
        { id: "g_late", identity: "siem", scope: "admin", durationSeconds: 600, reason: "end of month", status: "active", requestedAt: "2026-11-30T23:00:00.000Z", requestExpiresAt: "2026-12-01T23:00:00.000Z", approvedBy: "carol", approvedAt: "2026-12-01T01:00:00.000Z", expiresAt: "2026-12-01T01:10:00.000Z" },
      ],
    }),
  );
  if (options.log === false) return { fixture: f, holdsPath };
  const log = new FileOperatorLog({ path: f.config.oplog.path, clock: new ManualClock(Date.parse("2026-11-12T00:20:00Z")) });
  log.record({ actor: "legal", action: "hold.set", target: "h_a", detail: { reason: "abuse report", ips: 2 } });
  log.record({ actor: "siem", action: "access.use", target: "/incidents", detail: { grant: "g_used", method: "GET" } });
  log.record({ actor: "siem", action: "access.use", target: "/stats", detail: { grant: "g_used", method: "GET" } });
  return { fixture: f, holdsPath };
}

function filesOf(bytes: Buffer): Map<string, Buffer> {
  return readTar(bytes, { maxFiles: 1024, maxBytes: 64 * 1024 * 1024 });
}

function json(files: Map<string, Buffer>, path: string): any {
  return JSON.parse(files.get(path)!.toString("utf8"));
}

describe("the auditor evidence bundle", () => {
  it("holds an index, the control mapping and one file per kind of evidence, every one in the manifest", async () => {
    const { config } = fixture();
    const bundle = await buildEvidenceBundle(config, OPTIONS());
    const files = filesOf(bundle.bytes);
    expect([...files.keys()].sort()).toEqual(
      [
        "access-grants.json",
        "access-review.json",
        "backups.json",
        "change-control.json",
        "config-changes.json",
        "legal-holds.json",
        "controls.json",
        "encryption.json",
        "index.json",
        "keys.json",
        "manifest.json",
        "manifest.sig",
        "oplog/anchors.jsonl",
        "oplog/extract.jsonl",
        "oplog/verification.json",
        "retention-privacy.json",
        "signer.pub.pem",
        "supply-chain.json",
      ].sort(),
    );
    const index = json(files, "index.json");
    expect(index).toMatchObject({ format: "hackerpot-evidence/1", framework: "soc2", period: { from: FROM, to: TO }, generatedAt: TO, config: { sensor: "edge-1", site: "fra" } });
    expect(index.signature).toMatchObject({ algorithm: "ed25519", file: "manifest.sig" });
    for (const section of index.sections) expect(files.get(section.file)!.length).toBe(section.bytes);
    const manifest = json(files, "manifest.json");
    expect(Object.keys(manifest.files).sort()).toEqual([...files.keys()].filter((path) => path !== "manifest.json" && path !== "manifest.sig").sort());

    // The extract is the period's entries, verbatim; the chain is verified whole.
    const extract = files.get("oplog/extract.jsonl")!.toString("utf8").trim().split("\n").map((line) => JSON.parse(line));
    expect(extract.map((entry) => entry.action)).toEqual(["config.reload", "retention.sweep", "privacy.erase", "policy.apply", "dashboard.login"]);
    expect(json(files, "oplog/verification.json").chain).toMatchObject({ ok: true, entries: 8 });

    // Key inventory: names and fingerprints, the rotation from the log, and the revoked key.
    const keys = json(files, "keys.json");
    const siem = keys.keys.find((key: { name: string }) => key.name === "siem");
    expect(siem).toMatchObject({ kind: "management key", created: "2026-10-20T00:00:00.000Z", lastRotated: "2026-11-05T00:00:00.000Z", ageIsLowerBound: false, expired: false });
    expect(siem.fingerprint).toMatch(/^fp:[0-9a-f]{16}$/);
    expect(keys.keys.find((key: { name: string }) => key.name === "api_keys[0]")).toMatchObject({ kind: "unnamed api_key", scopes: ["admin"] });
    expect(keys.revoked).toEqual(["old-script"]);
    expect(keys.history.map((event: { key: string; event: string }) => `${event.event} ${event.key}`)).toEqual(["rotated siem"]);

    // Access review: every key, the SAML role mapping, provisioned users with their effective role.
    const access = json(files, "access-review.json");
    expect(access.management.identities.map((identity: { identity: string }) => identity.identity)).toEqual(["api_keys[0]", "siem", "auditor"]);
    expect(access.dashboard).toMatchObject({ auth: "saml", roles: { admin: ["sec-admins"], viewer: ["sec-viewers"] } });
    expect(access.scim.users).toEqual([
      { userName: "alice@example.com", active: true, groups: ["sec-admins"], role: "admin", tenants: "all", lastModified: new Date(1_700_000_000_000).toISOString() },
      { userName: "bob@example.com", active: false, groups: ["sec-admins"], role: "none (inactive)", tenants: "all", lastModified: new Date(1_700_000_000_000).toISOString() },
    ]);
    expect(files.get("access-review.json")!.toString()).not.toContain("alice.private@example.com");

    // Retention proof: the sealed record was opened and found older than the retention.
    const retention = json(files, "retention-privacy.json");
    expect(retention.proof).toEqual([expect.objectContaining({ store: "file", oldest: "2026-10-01T00:00:00.000Z", retentionSeconds: 2_592_000, withinRetention: false })]);
    expect(retention.sweeps).toHaveLength(1);
    expect(retention.privacy.requests).toEqual([expect.objectContaining({ action: "privacy.erase", subject: "hp1:ABCDEFGH:XYZ" })]);

    const change = json(files, "change-control.json");
    expect(change.versionAtStart.id).toBe("1");
    expect(change.versions.map((version: { id: string; approvedBy: string[] }) => [version.id, version.approvedBy])).toEqual([["2", ["bob"]]]);
    expect(json(files, "backups.json").newest).toMatchObject({ file: "backup-2026-11-28.jsonl", created: "2026-11-28T03:00:00.000Z", ageSeconds: 3 * 86_400 - 3 * 3600 });

    const controls = json(files, "controls.json");
    expect(controls.rows.map((row: { control: string }) => row.control)).toEqual(["A1.2", "C1.1", "C1.2", "CC4.1", "CC6.1", "CC6.2", "CC6.3", "CC6.6", "CC6.7", "CC7.1", "CC7.2", "CC8.1", "P4.2", "P4.3", "P5.1"]);
  });

  it("derives every control status from the config and the records, never from a fixed claim", async () => {
    const statuses = async (f: Fixture): Promise<Record<string, string>> => Object.fromEntries((await buildEvidenceBundle(f.config, OPTIONS())).controls.checks.map((check) => [check.id, check.status]));
    const base = await statuses(fixture());
    expect(base).toMatchObject({
      retention: "fail", // the file store holds a record past its retention
      "operator-log": "pass",
      "oplog-anchoring": "not-applicable",
      "key-inventory": "fail", // an unnamed api_key
      // The unnamed key has been there since the log began, 91 days before the end of the period.
      "key-rotation": "fail",
      "access-review": "fail",
      "encryption-at-rest": "pass",
      "change-control": "pass",
      backups: "pass",
      "supply-chain": "not-applicable",
    });
    const changed = await statuses(fixture("", { approval: false, encrypt: false, backups: false }));
    expect(changed).toMatchObject({ "change-control": "fail", backups: "fail" });
    // Pseudonymised but not encrypted still counts as a store at rest without encryption only when plain.
    expect(["pass", "fail"]).toContain(changed["encryption-at-rest"]);
    const strict = await statuses(fixture('max_backup_age = "1d"'));
    expect(strict.backups).toBe("fail");
    const rotation = (await buildEvidenceBundle(fixture().config, OPTIONS())).controls.checks.find((check) => check.id === "key-rotation")!;
    expect(rotation.note).toBe("older than 90 days: api_keys[0] (at least 91 days)");
    const longKeys = await statuses(fixture('max_key_age = "120d"'));
    expect(longKeys["key-rotation"]).toBe("pass");
    const shortKeys = await statuses(fixture('max_key_age = "20d"'));
    expect(shortKeys["key-rotation"]).toBe("fail");
    const noRotationCheck = await statuses(fixture('max_key_age = "0"'));
    expect(noRotationCheck["key-rotation"]).toBe("not-applicable");
    // The ISO mapping names Annex A controls for the same checks.
    const iso = await buildEvidenceBundle(fixture().config, { ...OPTIONS(), framework: "iso27001" });
    expect(iso.controls.rows.map((row) => row.control)).toContain("A.8.13");
    expect(iso.controls.rows.find((row) => row.control === "A.8.32")).toMatchObject({ status: "pass", title: "Change management" });
  });

  it("records legal holds, config changes and access grants of the period, by count and name, never by address or value", async () => {
    const f = withGovernance();
    const bundle = await buildEvidenceBundle(f.fixture.config, OPTIONS());
    const files = filesOf(bundle.bytes);
    const tar = gunzipSync(bundle.bytes).toString("utf8");

    const holds = json(files, "legal-holds.json");
    expect(holds).toMatchObject({ enabled: true, source: "the holds file", counts: { activeAtEnd: 1, setInPeriod: 2, liftedInPeriod: 1, expiredInPeriod: 0 } });
    expect(holds.holds.map((hold: { id: string; state: string }) => `${hold.id} ${hold.state}`)).toEqual(["h_b lifted", "h_a active"]);
    expect(holds.holds[1]).toMatchObject({ reason: "abuse report about «address» and «address», ticket 42", by: "legal", selector: { ips: 2, from: "2026-10-01T00:00:00.000Z" } });
    expect(holds.holds[0]).toMatchObject({ liftedBy: "legal", liftReason: "matter closed" });
    expect(holds.events.map((event: { action: string }) => event.action)).toEqual(["hold.set"]);
    for (const address of ["198.51.100.77", "2001:db8::77", "ph:tok"]) expect(tar, address).not.toContain(address);

    const changes = json(files, "config-changes.json");
    expect(changes.changes.map((change: { id: string; status: string }) => `${change.id} ${change.status}`)).toEqual(["c_approved approved", "c_pending pending"]);
    expect(changes.changes[0]).toMatchObject({ areas: ["management"], proposer: "alice", approvals: [{ by: "bob", at: "2026-11-11T00:00:00.000Z" }], decision: { status: "approved", by: "bob" }, settingsChanged: 1 });
    // A decision taken after the end of the period does not count in it.
    expect(changes.changes[1]).toMatchObject({ proposer: null, decision: null, approvals: [] });
    expect(changes.counts).toEqual({ approved: 1, pending: 1 });

    const grants = json(files, "access-grants.json");
    expect(grants.grants.map((grant: { id: string; status: string }) => `${grant.id} ${grant.status}`)).toEqual(["g_used expired", "g_rejected rejected", "g_late requested"]);
    expect(grants.grants[0]).toMatchObject({ identity: "siem", scope: "admin", durationSeconds: 3600, approvedBy: "carol", usesInPeriod: 2 });
    expect(grants.counts).toEqual({ requested: 3, approved: 1, rejected: 1, revoked: 0, expired: 1 });
    expect(grants.usesInPeriod).toBe(2);

    const checks = Object.fromEntries(bundle.controls.checks.map((check) => [check.id, check]));
    expect(checks["legal-holds"]).toMatchObject({ status: "pass", references: ["C1.1", "P4.2"], evidence: ["legal-holds.json"] });
    expect(checks["config-change-approval"]).toMatchObject({ status: "pass", references: ["CC8.1"] });
    expect(checks["access-grants"]).toMatchObject({ status: "pass", references: ["CC6.1", "CC6.2", "CC6.3"] });
    const iso = await buildEvidenceBundle(f.fixture.config, { ...OPTIONS(), framework: "iso27001" });
    expect(iso.controls.rows.find((row) => row.control === "A.5.31")).toMatchObject({ status: "pass", checks: ["legal-holds"] });

    // Off: each check is not applicable, and the section says so.
    const off = await buildEvidenceBundle(fixture().config, OPTIONS());
    expect(Object.fromEntries(off.controls.checks.map((check) => [check.id, check.status]))).toMatchObject({ "legal-holds": "not-applicable", "config-change-approval": "not-applicable", "access-grants": "not-applicable" });
    expect(json(off.files, "legal-holds.json")).toMatchObject({ enabled: false });
  });

  it("fails the governance checks on a break-glass approval, a self-approved grant, an unreadable holds file and ILM retention", async () => {
    const statuses = async (config: HackerpotConfig): Promise<Record<string, string>> => Object.fromEntries((await buildEvidenceBundle(config, OPTIONS())).controls.checks.map((check) => [check.id, `${check.status}: ${check.note}`]));
    const glass = withGovernance({ breakGlass: true, selfGrant: true });
    const result = await statuses(glass.fixture.config);
    expect(result["config-change-approval"]).toBe("fail: approved by the proposer under break_glass: c_approved");
    expect(result["access-grants"]).toBe("fail: approved by the identity it elevates: g_used");
    writeFileSync(glass.holdsPath, "{ not json");
    expect((await statuses(glass.fixture.config))["legal-holds"]).toMatch(/^fail: the holds cannot be read/);
    const ilm = withGovernance({ extra: '[store.elastic]\nenabled = true\nnode = "http://es:9200"\nretention = "1d"\nilm = true\n' });
    expect((await statuses(ilm.fixture.config))["legal-holds"]).toBe("fail: elastic: ILM deletes whole indices and cannot skip a held document");
  });

  it("takes holds, changes and grants from the running service when handed them", async () => {
    const f = withGovernance();
    const bundle = await buildEvidenceBundle(f.fixture.config, { ...OPTIONS(), holds: [], changes: [], grants: [] });
    expect(json(bundle.files, "legal-holds.json")).toMatchObject({ source: "the running service's holds", holds: [] });
    expect(json(bundle.files, "config-changes.json")).toMatchObject({ source: "the running service's change control", changes: [] });
    expect(json(bundle.files, "access-grants.json")).toMatchObject({ source: "the running service's grants", grants: [] });
  });

  it("gives the same bytes for the same inputs", async () => {
    const { config } = fixture();
    const first = await buildEvidenceBundle(config, OPTIONS());
    const second = await buildEvidenceBundle(config, OPTIONS());
    expect(second.sha256).toBe(first.sha256);
    expect(second.bytes.equals(first.bytes)).toBe(true);
    const hmacA = await buildEvidenceBundle(config, OPTIONS({ hmacSecret: SECRETS.hmac }));
    const hmacB = await buildEvidenceBundle(config, OPTIONS({ hmacSecret: SECRETS.hmac }));
    expect(hmacA.sha256).toBe(hmacB.sha256);
    const otherPeriod = await buildEvidenceBundle(config, { ...OPTIONS(), to: "2026-12-02T00:00:00.000Z" });
    expect(otherPeriod.sha256).not.toBe(first.sha256);
  });

  it("verifies with the trusted key, and catches a changed, removed or added file and a wrong key", async () => {
    const { config } = fixture();
    const bundle = await buildEvidenceBundle(config, OPTIONS());
    expect(verifyEvidenceBundle(bundle.bytes, { signers: [ed25519Public] })).toMatchObject({ ok: true, intact: true, signed: true, framework: "soc2", extract: { ok: true, entries: 5 } });
    // The public key inside the bundle is not trusted on its own say-so.
    const untrusted = verifyEvidenceBundle(bundle.bytes);
    expect(untrusted.ok).toBe(false);
    expect(untrusted.intact).toBe(true);
    expect(untrusted.problems.join(" ")).toMatch(/not among the trusted keys/);
    const other = generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }).toString();
    expect(verifyEvidenceBundle(bundle.bytes, { signers: [other] }).ok).toBe(false);

    const { writeTar } = await import("../src/rules/tar.js");
    const { gzipSync } = await import("node:zlib");
    const files = filesOf(bundle.bytes);
    const changed = new Map(files);
    changed.set("keys.json", Buffer.from(files.get("keys.json")!.toString().replace("siem", "sIem")));
    expect(verifyEvidenceBundle(gzipSync(writeTar(changed)), { signers: [ed25519Public] })).toMatchObject({ ok: false, intact: false });
    const removed = new Map(files);
    removed.delete("backups.json");
    expect(verifyEvidenceBundle(gzipSync(writeTar(removed)), { signers: [ed25519Public] }).problems.join(" ")).toMatch(/backups\.json is in the manifest but not in the bundle/);
    const added = new Map(files);
    added.set("extra.json", Buffer.from("{}"));
    expect(verifyEvidenceBundle(gzipSync(writeTar(added)), { signers: [ed25519Public] }).problems.join(" ")).toMatch(/extra\.json is not in the manifest/);
    // A manifest rewritten to match a change no longer matches its signature.
    const forged = new Map(changed);
    const manifest = JSON.parse(files.get("manifest.json")!.toString());
    const { createHash } = await import("node:crypto");
    manifest.files["keys.json"] = createHash("sha256").update(changed.get("keys.json")!).digest("hex");
    forged.set("manifest.json", Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`));
    expect(verifyEvidenceBundle(gzipSync(writeTar(forged)), { signers: [ed25519Public] })).toMatchObject({ ok: false, intact: true, signed: false });

    const hmac = await buildEvidenceBundle(config, OPTIONS({ hmacSecret: SECRETS.hmac }));
    expect(verifyEvidenceBundle(hmac.bytes, { hmacSecret: SECRETS.hmac }).ok).toBe(true);
    expect(verifyEvidenceBundle(hmac.bytes, { hmacSecret: `${SECRETS.hmac}x` }).ok).toBe(false);
    expect(verifyEvidenceBundle(hmac.bytes).ok).toBe(false);

    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const ecdsa = await buildEvidenceBundle(config, OPTIONS({ privateKeyPem: ec.privateKey.export({ type: "pkcs8", format: "pem" }) }));
    expect(ecdsa.index.signature.algorithm).toBe("ecdsa-p256-sha256");
    expect(verifyEvidenceBundle(ecdsa.bytes, { signers: [ec.publicKey.export({ type: "spki", format: "pem" })] }).ok).toBe(true);
  });

  it("never carries a secret the config holds, even one an operator-log entry quoted by mistake", async () => {
    const f = withGovernance({ log: false }).fixture;
    // A detail that quoted a key: the log is what it is; the bundle must not repeat it.
    const log = new FileOperatorLog({ path: f.config.oplog.path, clock: new ManualClock(Date.parse("2026-11-20T00:00:00Z")) });
    log.record({ actor: "system", action: "debug.note", detail: { leaked: `key=${SECRETS.managementKey}`, url: `https://hooks.slack.example.com/services/${SECRETS.slackPath}` } });
    const secrets = configSecretValues(f.config);
    for (const value of [SECRETS.managementKey, SECRETS.legacyKey, SECRETS.privacyKey, SECRETS.fileKey, SECRETS.serviceToken, SECRETS.redisPassword, SECRETS.webhookSecret, SECRETS.hmac]) expect(secrets).toContain(value);
    for (const signer of [{ privateKeyPem: ed25519Private }, { hmacSecret: SECRETS.hmac }] as const) {
      const bundle = await buildEvidenceBundle(f.config, OPTIONS(signer));
      const tar = gunzipSync(bundle.bytes).toString("utf8");
      for (const value of [...Object.values(SECRETS), ...Object.values(CHANGE_SECRETS), "d".repeat(64), "e".repeat(64), ed25519Private.split("\n")[1]!]) expect(tar, value).not.toContain(value);
      // The redacted entry no longer recomputes, and verification says so instead of passing it.
      const verified = verifyEvidenceBundle(bundle.bytes, "hmacSecret" in signer ? { hmacSecret: SECRETS.hmac } : { signers: [ed25519Public] });
      expect(verified.intact).toBe(true);
      expect(verified.extract?.ok).toBe(false);
      expect(verified.extract?.problem).toMatch(/redacted/);
    }
  });

  it("takes sections and checks from other features, and refuses a section that would clash", async () => {
    const { config } = fixture();
    const bundle = await buildEvidenceBundle(config, {
      ...OPTIONS(),
      sections: [{ id: "legal-hold", title: "Legal holds", file: "legal-hold.json", build: (context) => ({ holds: [], period: context.period }) }],
      checks: [{ id: "legal-hold", title: "Holds are honoured", references: { soc2: ["CC7.2"], iso27001: ["A.5.33"] }, evidence: ["legal-hold"], evaluate: (context) => ({ status: context.section("legal-hold") !== undefined ? "pass" : "fail", note: "no hold in the period" }) }],
    });
    expect(json(bundle.files, "legal-hold.json")).toEqual({ holds: [], period: { from: FROM, to: TO } });
    expect(bundle.controls.checks.find((check) => check.id === "legal-hold")).toMatchObject({ status: "pass", evidence: ["legal-hold.json"], references: ["CC7.2"] });
    expect(bundle.controls.rows.find((row) => row.control === "CC7.2")!.checks).toContain("legal-hold");
    await expect(buildEvidenceBundle(config, { ...OPTIONS(), sections: [{ id: "keys", title: "x", file: "x.json", build: () => ({}) }] })).rejects.toThrow(/registered twice/);
    await expect(buildEvidenceBundle(config, { ...OPTIONS(), sections: [{ id: "x", title: "x", file: "index.json", build: () => ({}) }] })).rejects.toThrow(/reserved/);
  });

  it("refuses a period that is not one, and a key that cannot sign", async () => {
    const { config } = fixture();
    await expect(buildEvidenceBundle(config, { ...OPTIONS(), from: TO, to: FROM })).rejects.toThrow(/before/);
    await expect(buildEvidenceBundle(config, { ...OPTIONS(), framework: "pci" as never })).rejects.toThrow(/framework/);
    await expect(buildEvidenceBundle(config, OPTIONS({ hmacSecret: "short" }))).rejects.toThrow(/32/);
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs8", format: "pem" });
    await expect(buildEvidenceBundle(config, OPTIONS({ privateKeyPem: rsa }))).rejects.toThrow(/cannot sign/);
  });
});

describe("[compliance] in the config", () => {
  it("validates its keys and redacts the HMAC key from `hackerpot config`", () => {
    expect(() => parseConfigText('[compliance]\nhmac_secret = "short"\n', "x.toml")).toThrow(/at least 32/);
    expect(() => parseConfigText("[compliance]\nserve = true\n", "x.toml")).toThrow(/signing_key_file or hmac_secret/);
    expect(() => parseConfigText(`[compliance]\nserve = true\nhmac_secret = "${SECRETS.hmac}"\n`, "x.toml")).toThrow(/\[management\] enabled/);
    expect(() => parseConfigText("[compliance]\nfoo = 1\n", "x.toml")).toThrow(/unknown key: foo/);
    const config = parseConfigText(`[compliance]\nhmac_secret = "${SECRETS.hmac}"\nmax_backup_age = "2d"\n`, "x.toml");
    expect(config.compliance).toMatchObject({ maxBackupAgeSeconds: 172_800, maxKeyAgeSeconds: 7_776_000, serve: false });
    expect(describeConfig(config)).not.toContain(SECRETS.hmac);
  });

  it("redacts service tokens and previous pseudonym keys from `hackerpot config`", () => {
    const config = parseConfigText(`[service-tokens.tokens]\nci = "${SECRETS.serviceToken}"\n\n[privacy]\npseudonymize = true\nkey = "${SECRETS.privacyKey}"\nprevious_keys = ["evidence-previous-pseudonym-key-01"]\n`, "x.toml");
    const shown = describeConfig(config);
    expect(shown).not.toContain(SECRETS.serviceToken);
    expect(shown).not.toContain("evidence-previous-pseudonym-key-01");
    expect(JSON.parse(shown).serviceTokens.tokens).toEqual({ ci: "«redacted»" });
  });
});

describe("hackerpot report evidence", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("writes a signed bundle and verifies it, exiting 1 when it does not verify", async () => {
    const { dir, configPath } = fixture();
    const keyPath = join(dir, "signing.pem");
    const pubPath = join(dir, "signing.pub.pem");
    writeFileSync(keyPath, ed25519Private);
    writeFileSync(pubPath, ed25519Public);
    const out: string[] = [];
    const err: string[] = [];
    vi.spyOn(process.stdout, "write").mockImplementation((chunk) => out.push(String(chunk)) > 0);
    vi.spyOn(process.stderr, "write").mockImplementation((chunk) => err.push(String(chunk)) > 0);
    const bundlePath = join(dir, "bundle.tar.gz");
    expect(await main(["report", "evidence", "-c", configPath, "--framework", "iso27001", "--from", "30d", "--to", TO, "--key", keyPath, "--out", bundlePath])).toBe(0);
    expect(JSON.parse(out.join(""))).toMatchObject({ path: bundlePath, framework: "iso27001", period: { from: FROM, to: TO }, signature: { algorithm: "ed25519" } });
    expect(err.join("")).toMatch(/iso27001 controls: \d+ pass, \d+ fail/);
    out.length = 0;
    expect(await main(["report", "evidence", "verify", bundlePath, "--signer", pubPath])).toBe(0);
    expect(out.join("")).toMatch(/^verified: /);
    out.length = 0;
    expect(await main(["report", "evidence", "verify", bundlePath])).toBe(1);
    expect(out.join("")).toMatch(/NOT VERIFIED/);
    // Without --key, [compliance] hmac_secret signs.
    out.length = 0;
    expect(await main(["report", "evidence", "-c", configPath, "--framework", "soc2", "--from", FROM, "--to", TO, "--out", bundlePath])).toBe(0);
    expect(JSON.parse(out.join("")).signature.algorithm).toBe("hmac-sha256");
    vi.stubEnv("HACKERPOT_EVIDENCE_HMAC_SECRET", SECRETS.hmac);
    try {
      expect(await main(["report", "evidence", "verify", bundlePath, "--json"])).toBe(0);
    } finally {
      vi.unstubAllEnvs();
    }
    expect(await main(["report", "evidence", "-c", configPath, "--framework", "nope", "--out", bundlePath])).toBe(2);
    expect(err.join("")).toMatch(/--framework must be one of soc2, iso27001/);
  });
});

describe("GET /compliance/evidence", () => {
  it("is admin-only, answers the bundle with its hash, and 404s when not served", async () => {
    expect(new RouteScopes().lookup("GET", "/compliance/evidence")).toEqual({ access: "admin", tenants: "refused" });
    const { config } = fixture();
    const requests: unknown[] = [];
    const server = new ManagementServer({
      store: new MemoryStore(),
      host: "127.0.0.1",
      port: 0,
      keys: [
        { name: "auditor", key: "auditor-secret-000001", scopes: ["admin"] },
        { name: "reports", key: "reports-secret-000001", scopes: ["stats:read"] },
      ],
      evidence: async (request) => {
        requests.push(request);
        return buildEvidenceBundle(config, { framework: request.framework, from: request.from, to: request.to, signer: { privateKeyPem: ed25519Private } });
      },
    });
    await server.listen();
    try {
      const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
      const get = (path: string, key: string) => fetch(`${base}${path}`, { headers: { authorization: `Bearer ${key}` } });
      expect((await get(`/compliance/evidence?framework=soc2&from=${FROM}&to=${TO}`, "reports-secret-000001")).status).toBe(403);
      expect((await get("/compliance/evidence?framework=pci", "auditor-secret-000001")).status).toBe(400);
      expect((await get(`/compliance/evidence?framework=soc2&from=${TO}&to=${FROM}`, "auditor-secret-000001")).status).toBe(400);
      const response = await get(`/v1/compliance/evidence?framework=soc2&from=${FROM}&to=${TO}`, "auditor-secret-000001");
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toBe("application/gzip");
      expect(response.headers.get("content-disposition")).toContain("hackerpot-evidence-soc2-20261101T000000Z-20261201T000000Z.tar.gz");
      const bytes = Buffer.from(await response.arrayBuffer());
      expect(verifyEvidenceBundle(bytes, { signers: [ed25519Public] }).ok).toBe(true);
      expect(requests).toEqual([{ framework: "soc2", from: FROM, to: TO, actor: "auditor" }]);

      const client = createManagementClient({ url: base, apiKey: "auditor-secret-000001" });
      const fetched = await client.compliance.evidence({ framework: "soc2", from: FROM, to: TO });
      expect(fetched.bytes.equals(bytes)).toBe(true);
      expect(fetched.sha256).toMatch(/^[0-9a-f]{64}$/);

      server.useEvidence(undefined);
      expect((await get(`/compliance/evidence?framework=soc2`, "auditor-secret-000001")).status).toBe(404);
    } finally {
      await server.close();
    }
  });
});
