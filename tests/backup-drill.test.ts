import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse as parseToml } from "smol-toml";
import { afterAll, describe, expect, it } from "vitest";
import { backupCommand } from "../src/backup-cli.js";
import { BackupDrillScheduler, DRILL_SCRUBBED_ENV, drillConfigTables, drillEnvironment, drillLayout, type DrillLauncher, type DrillResult, latestBackup, runBackupDrill } from "../src/backup-drill.js";
import { type BackupOptions, type BackupRedis, createBackup as create } from "../src/backup.js";
import { fileEncryption } from "../src/config/build.js";
import { parseConfig } from "../src/config/index.js";
import type { HackerpotConfig } from "../src/config/schema.js";
import { IncidentCounters } from "../src/management/metrics.js";
import { FileOperatorLog, type OperatorAction, verifyOperatorLog } from "../src/oplog.js";
import { RecordCipher } from "../src/stores/cipher.js";

/**
 * The restore drill: it finds the newest bundle, restores it into a scratch directory, checks the
 * operator log, the hits and the keys, starts an isolated service on it (cut down from the
 * production config, with every sink and override removed) and times it against the RTO and RPO.
 * One test starts the real service; the rest use a stand-in that answers on the ports the drill
 * picked, so each failure path is quick and certain.
 */

const root = mkdtempSync(join(tmpdir(), "hackerpot-drill-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const KEY = "c".repeat(64);

function site(name: string, drill: Record<string, unknown> = {}): { config: HackerpotConfig; raw: Record<string, unknown>; dir: string } {
  const dir = join(root, name);
  mkdirSync(join(dir, "backups"), { recursive: true });
  const raw: Record<string, unknown> = {
    sensor: { id: "drill-site" },
    logging: { startup: false },
    server: { host: "0.0.0.0", port: 8080 },
    store: { file: { path: join(dir, "hits.jsonl"), encrypt: true, key: KEY }, redis: { url: "redis://127.0.0.1:1" } },
    triage: { enabled: true, store: "file", path: join(dir, "triage.jsonl") },
    honeytokens: { enabled: true, backend: "file", path: join(dir, "honeytokens.jsonl") },
    policy: { history: { store: "file", path: join(dir, "policy.jsonl") } },
    oplog: { enabled: true, path: join(dir, "oplog.jsonl"), anchor: { tsa_url: "https://tsa.example.test", ca_file: "/nonexistent.pem" } },
    webhooks: [{ url: "https://hooks.example.test/x" }],
    syslog: { enabled: true, host: "syslog.example.test" },
    pagerduty: { routing_key: "R0123456789abcdef0123456789abcdef" },
    management: { enabled: true, port: 9500, api_keys: ["production-key-0001"] },
    metrics: { enabled: true, port: 9600 },
    cluster: { enabled: true },
    backup: { drill: { dir: join(dir, "backups"), ...drill } },
  };
  return { config: parseConfig(raw, join(dir, "hackerpot.toml")), raw, dir };
}

function populate(config: HackerpotConfig, hits = 3): void {
  const cipher = new RecordCipher(fileEncryption(config)!);
  const lines: string[] = [];
  for (let i = 0; i < hits; i += 1) lines.push(cipher.seal(JSON.stringify({ id: `h${i}`, ip: `203.0.113.${i + 1}`, timestamp: new Date().toISOString(), method: "GET", path: "/.env", detections: [], score: 5, totalScore: 5, respondedWith: "not-found", headers: {} })));
  writeFileSync(config.store.file.path, `${lines.join("\n")}\n`);
  writeFileSync(config.triage.path, `${cipher.seal('{"op":"suppress","suppression":{"id":"s1"}}')}\n`);
  writeFileSync(config.honeytokens.path, `${cipher.seal('{"id":"tok-1","value":"AKIAHONEYTOKENVALUE"}')}\n`);
  const log = new FileOperatorLog({ path: config.oplog.path });
  log.record({ actor: "alice", action: "policy.replace" });
  log.record({ actor: "bob", action: "config.reload" });
}

/** A stand-in for the isolated service: reads the drill's config and answers on its management port. */
function fakeService(options: { readyAfterMs?: number; exitAtOnce?: boolean; stats?: number } = {}): { launch: DrillLauncher; seen: { config?: Record<string, unknown>; env?: NodeJS.ProcessEnv } } {
  const seen: { config?: Record<string, unknown>; env?: NodeJS.ProcessEnv } = {};
  const launch: DrillLauncher = (configPath, env) => {
    seen.config = parseToml(readFileSync(configPath, "utf8")) as Record<string, unknown>;
    seen.env = env;
    if (options.exitAtOnce) return { exited: Promise.resolve(1), output: () => "listen EADDRINUSE", stop: async () => undefined };
    const port = (seen.config["management"] as { port: number }).port;
    const started = Date.now();
    const server = createServer((req, res) => {
      if (req.url === "/ready") res.writeHead(Date.now() - started >= (options.readyAfterMs ?? 0) ? 200 : 503).end();
      else if (req.url === "/stats") res.writeHead(options.stats ?? 200, { "content-type": "application/json" }).end('{"totalIncidents":3}');
      else res.writeHead(404).end();
    });
    server.listen(port, "127.0.0.1");
    let done: (code: number | null) => void = () => undefined;
    const exited = new Promise<number | null>((resolve) => (done = resolve));
    return { exited, output: () => "", stop: () => new Promise<void>((resolve) => server.close(() => (done(0), resolve()))) };
  };
  return { launch, seen };
}

/** The sites name a Redis no test reaches: their bundles get an empty one. */
const noKeys: BackupRedis = { scan: async () => ["0", []], dumpBuffer: async () => null, pttl: async () => -2, restore: async () => "OK", exists: async () => 0 };
const createBackup = (config: HackerpotConfig, out: string, options: BackupOptions = {}) => create(config, out, { redis: noKeys, ...options });

const byName = (result: DrillResult, name: string) => result.checks.find((c) => c.name === name);

describe("[backup.drill]", () => {
  it("is off by default, and refuses settings that would look configured and do nothing", () => {
    const d = parseConfig({}, "<t>").backup.drill;
    expect(d).toMatchObject({ enabled: false, dir: "", scheduleSeconds: 604_800, rtoSeconds: 0, rpoSeconds: 0 });
    expect(parseConfig({ backup: { drill: { dir: "/b", schedule: "1d", rto_seconds: "15m", rpo_seconds: 90_000 } } }, "<t>").backup.drill).toMatchObject({ scheduleSeconds: 86_400, rtoSeconds: 900, rpoSeconds: 90_000 });
    expect(() => parseConfig({ backup: { drill: { enabled: true } } }, "<t>")).toThrow(/\[backup\.drill\.dir\] is required/);
    expect(() => parseConfig({ backup: { drill: { schedule: "10m" } } }, "<t>")).toThrow(/at least 1 hour/);
    expect(() => parseConfig({ backup: { drill: { enabled: true, dir: "/b", schedule: 0 } } }, "<t>")).toThrow(/only on demand/);
    expect(() => parseConfig({ backup: { drill: { rto: 5 } } }, "<t>")).toThrow(/unknown key: rto/);
    expect(() => parseConfig({ backup: { nightly: true } }, "<t>")).toThrow(/unknown key: nightly/);
  });
});

describe("the isolated service's config and environment", () => {
  it("keeps only what reads the data, on loopback, with every path in the scratch directory", () => {
    const { config, raw, dir } = site("tables");
    const layout = drillLayout(config, join(dir, "scratch"));
    const { tables, skipped } = drillConfigTables(raw, config, layout, { server: 40001, management: 40002 }, "0".repeat(64));
    for (const gone of ["webhooks", "syslog", "pagerduty", "metrics", "cluster", "backup"]) expect(tables[gone]).toBeUndefined();
    expect(tables["server"]).toEqual({ host: "127.0.0.1", port: 40001 });
    expect(tables["management"]).toMatchObject({ host: "127.0.0.1", port: 40002, keys: [{ name: "drill", scopes: ["stats:read"] }] });
    expect(JSON.stringify(tables)).not.toContain("production-key-0001");
    const store = tables["store"] as Record<string, Record<string, unknown>>;
    expect(store["redis"]).toBeUndefined();
    expect(store["file"]!["path"]).toBe(layout.hits);
    expect((tables["oplog"] as Record<string, unknown>)["anchor"]).toBeUndefined();
    expect(tables["oplog"]).toMatchObject({ path: layout.oplog, syslog: false, ship: false });
    expect(tables["triage"]).toMatchObject({ path: layout.triage });
    expect((tables["policy"] as Record<string, Record<string, unknown>>)["history"]!["path"]).toBe(layout.history);
    expect(skipped.join(" ")).toMatch(/redis: not restored/);
    // It validates as a config of its own.
    const parsed = parseConfig(tables, "<drill>");
    expect(parsed.store.redis.enabled).toBe(false);
    expect(parsed.cluster.enabled).toBe(false);
    expect(parsed.webhooks).toEqual([]);
  });

  it("turns off parts kept in Redis rather than pointing them at the production Redis", () => {
    const { config, raw, dir } = site("redis-parts");
    const redisRaw = { ...raw, triage: { enabled: true, store: "redis" }, cases: { enabled: true }, honeytokens: { enabled: true, backend: "redis" }, policy: { history: { store: "redis" } } };
    const redisConfig = parseConfig(redisRaw, "<t>");
    const { tables, skipped } = drillConfigTables(redisRaw, redisConfig, drillLayout(config, join(dir, "s")), { server: 1, management: 2 }, "0".repeat(64));
    expect(tables["triage"]).toEqual({ enabled: false });
    expect(tables["cases"]).toEqual({ enabled: false });
    expect(tables["honeytokens"]).toEqual({ enabled: false });
    expect((tables["policy"] as Record<string, Record<string, unknown>>)["history"]!["store"]).toBe("memory");
    expect(skipped).toHaveLength(4);
    expect(() => parseConfig(tables, "<drill>")).not.toThrow();
  });

  it("scrubs every variable that would point the service elsewhere, and keeps the credentials that open the data", () => {
    const env = drillEnvironment({ PATH: "/usr/bin", PORT: "80", REDIS_URL: "redis://prod", KAFKA_BROKERS: "k:9092", MANAGEMENT_KEY_OPS: "x", OTEL_EXPORTER_OTLP_ENDPOINT: "http://c", HIT_LOG: "/data/hits.jsonl", HIT_LOG_KEY: "k", VAULT_TOKEN: "t", PRIVACY_KEY: "p" });
    expect(Object.keys(env).sort()).toEqual(["HIT_LOG_KEY", "PATH", "PRIVACY_KEY", "VAULT_TOKEN"]);
  });

  it("has decided, for every environment override config/env.ts reads, whether a drill keeps it", () => {
    const source = readFileSync("src/config/env.ts", "utf8") + readFileSync("src/config/blockpush.ts", "utf8");
    const names = new Set([...source.matchAll(/read\(env, "([A-Z0-9_]+)"\)|env\["([A-Z0-9_]+)"\]/g)].map((m) => (m[1] ?? m[2])!));
    // Kept on purpose: they open the data or name this sensor; none is a listener, a path or a sink.
    const kept = new Set(["HACKERPOT_FIPS", "TRUST_PROXY", "TRUSTED_PROXIES", "PROXY_HOPS", "LOG_FORMAT", "HIT_LOG_KEY", "HIT_LOG_OLD_KEYS", "HIT_LOG_KMS", "PRIVACY_KEY", "PRIVACY_PREVIOUS_KEYS", "PRIVACY_PSEUDONYMIZE", "SENSOR_ID", "SENSOR_SITE", "SENSOR_TAGS", "SENSOR_TENANT", "VAULT_ADDR", "VAULT_CACERT", "VAULT_NAMESPACE", "VAULT_TOKEN", "AWS_REGION", "AWS_DEFAULT_REGION"]);
    const scrubbed = (name: string): boolean => DRILL_SCRUBBED_ENV.some((entry) => (entry.endsWith("_") ? name.startsWith(entry) : name === entry));
    const undecided = [...names].filter((name) => !kept.has(name) && !scrubbed(name));
    expect(undecided).toEqual([]);
  });
});

describe("finding the bundle", () => {
  it("takes the newest by the time in its header, and ignores files that are not bundles", async () => {
    const { config, dir } = site("latest");
    populate(config);
    const backups = join(dir, "backups");
    await createBackup(config, join(backups, "old.jsonl"), { now: () => new Date("2026-12-01T00:00:00Z") });
    await createBackup(config, join(backups, "new.jsonl.gz"), { now: () => new Date("2026-12-10T00:00:00Z") });
    writeFileSync(join(backups, "notes.jsonl"), '{"not":"a bundle"}\n');
    // The file written last is not the newest backup.
    utimesSync(join(backups, "old.jsonl"), new Date(), new Date(Date.now() + 60_000));
    const found = await latestBackup(backups);
    expect(found?.path).toBe(join(backups, "new.jsonl.gz"));
    expect(await latestBackup(join(dir, "nowhere"))).toBeUndefined();
  });
});

describe("a drill", () => {
  it("restores, verifies, starts the service, meets its targets and leaves nothing behind", async () => {
    const { config, raw, dir } = site("pass", { rto_seconds: 600, rpo_seconds: "1d", scratch: join(root, "pass-scratch") });
    populate(config);
    await createBackup(config, join(dir, "backups", "b.jsonl.gz"), { hits: true });
    const { launch, seen } = fakeService({ readyAfterMs: 300 });
    const result = await runBackupDrill(config, { raw, launch });
    expect(result.checks.filter((c) => !c.ok)).toEqual([]);
    expect(result.ok).toBe(true);
    expect(byName(result, "oplog")?.detail).toMatch(/2 entries/);
    expect(byName(result, "hits")?.detail).toBe("3 of 3 hit record(s) restored");
    expect(byName(result, "keys")?.detail).toMatch(/open with the configured keys/);
    expect(result.records).toMatchObject({ hits: 3, oplog: 2, triage: 1, honeytokens: 1 });
    expect(result.readySeconds).toBeGreaterThanOrEqual(0.3);
    expect(result.recoverySeconds).toBeCloseTo((result.restoreSeconds ?? 0) + (result.readySeconds ?? 0), 2);
    expect(result.rto).toEqual({ targetSeconds: 600, met: true });
    expect(result.rpo).toEqual({ targetSeconds: 86_400, met: true });
    // The scratch directory is gone, and the service never saw a production override.
    expect(result.kept).toBe(false);
    expect(existsSync(result.target)).toBe(false);
    expect(readdirSync(join(root, "pass-scratch"))).toEqual([]);
    expect(seen.config?.["webhooks"]).toBeUndefined();
    expect(Object.keys(seen.env ?? {}).some((name) => name === "PORT" || name.startsWith("MANAGEMENT_"))).toBe(false);
  });

  it("fails on a missing bundle, an old bundle, a slow start, a service that never starts and a damaged bundle", async () => {
    const empty = site("none");
    const none = await runBackupDrill(empty.config, { raw: empty.raw, launch: fakeService().launch });
    expect(none.ok).toBe(false);
    expect(byName(none, "bundle")?.detail).toMatch(/no backup bundle in/);

    const { config, raw, dir } = site("fail", { rto_seconds: 1, rpo_seconds: 3600 });
    populate(config);
    await createBackup(config, join(dir, "backups", "b.jsonl"), { now: () => new Date(Date.now() - 2 * 3600_000) });
    const slow = await runBackupDrill(config, { raw, launch: fakeService({ readyAfterMs: 1300 }).launch });
    expect(slow.ok).toBe(false);
    expect(slow.rpo.met).toBe(false);
    expect(byName(slow, "rpo")?.detail).toMatch(/the target is 3600 s/);
    expect(slow.rto.met).toBe(false);
    expect(byName(slow, "service")?.ok).toBe(true);

    const dead = await runBackupDrill(config, { raw, launch: fakeService({ exitAtOnce: true }).launch });
    expect(byName(dead, "service")).toMatchObject({ ok: false });
    expect(byName(dead, "service")?.detail).toMatch(/exited with 1 before it was ready: listen EADDRINUSE/);
    expect(dead.rto.met).toBeUndefined();

    const noStats = await runBackupDrill(config, { raw, launch: fakeService({ stats: 500 }).launch });
    expect(byName(noStats, "service")?.detail).toMatch(/\/stats answered 500/);

    const bundle = join(dir, "backups", "b.jsonl");
    const lines = readFileSync(bundle, "utf8").split("\n");
    lines.splice(2, 1);
    writeFileSync(join(dir, "damaged.jsonl"), lines.join("\n"));
    const damaged = await runBackupDrill(config, { raw, bundle: join(dir, "damaged.jsonl"), launch: fakeService().launch });
    expect(byName(damaged, "restore")).toMatchObject({ ok: false });
    expect(byName(damaged, "restore")?.detail).toMatch(/missing from the bundle|does not match the manifest|cannot be opened/);
  });

  it("restores into a given empty directory and keeps it; refuses one that holds anything", async () => {
    const { config, raw, dir } = site("target");
    populate(config);
    await createBackup(config, join(dir, "backups", "b.jsonl"));
    const target = join(dir, "kept");
    const result = await runBackupDrill(config, { raw, target, launch: fakeService().launch });
    expect(result.ok).toBe(true);
    expect(result.kept).toBe(true);
    expect(verifyOperatorLog([join(target, "oplog", "oplog.jsonl")]).ok).toBe(true);
    await expect(runBackupDrill(config, { raw, target, launch: fakeService().launch })).rejects.toThrow(/is not empty/);
  });

  it("restores the state files into the scratch directory, never over the production ones, and reads them back", async () => {
    const base = site("state");
    populate(base.config);
    const config: HackerpotConfig = {
      ...base.config,
      holds: { ...base.config.holds, enabled: true, path: join(base.dir, "holds.json") },
      kits: { ...base.config.kits, enabled: true, dir: join(base.dir, "kits") },
    };
    writeFileSync(config.holds.path, '{\n  "format": 1,\n  "holds": []\n}\n');
    mkdirSync(join(config.kits.dir, "wiki", "1.0.0"), { recursive: true });
    writeFileSync(join(config.kits.dir, "kits.json"), '{"format":1,"kits":{}}\n');
    writeFileSync(join(config.kits.dir, "wiki", "1.0.0", "kit.toml"), 'name = "wiki"\n');
    await createBackup(config, join(base.dir, "backups", "b.jsonl"));
    const target = join(base.dir, "kept");
    const result = await runBackupDrill(config, { raw: base.raw, target, launch: fakeService().launch });
    expect(byName(result, "state")).toMatchObject({ ok: true, detail: "kits, holds restored and read back" });
    expect(readFileSync(join(target, "state", "holds.json"), "utf8")).toBe('{\n  "format": 1,\n  "holds": []\n}\n');
    expect(existsSync(join(target, "state", "kits", "wiki", "1.0.0", "kit.toml"))).toBe(true);
    // Nothing beside the production files: no staging, nothing moved aside.
    expect(readdirSync(base.dir).filter((name) => name.includes("restore"))).toEqual([]);
  });

  it("is `hackerpot backup drill`: the report on stdout, exit 1 when it fails, recorded only with --record", async () => {
    const { config, raw, dir } = site("cli", { rpo_seconds: 60 });
    populate(config);
    await createBackup(config, join(dir, "backups", "b.jsonl"), { now: () => new Date(Date.now() - 3600_000) });
    const out: string[] = [];
    const err: string[] = [];
    const io = { out: (t: string) => out.push(t), err: (t: string) => err.push(t) };
    const before = readFileSync(config.oplog.path, "utf8").trim().split("\n").length;
    expect(await backupCommand(config, ["drill"], io, { raw, launch: fakeService().launch })).toBe(1);
    expect(JSON.parse(out.join("")).rpo).toEqual({ targetSeconds: 60, met: false });
    expect(err.join("")).toMatch(/FAILED rpo/);
    expect(readFileSync(config.oplog.path, "utf8").trim().split("\n")).toHaveLength(before);
    expect(await backupCommand(config, ["drill", "--record"], io, { raw, launch: fakeService().launch })).toBe(1);
    const entries = readFileSync(config.oplog.path, "utf8").trim().split("\n").map((line) => JSON.parse(line));
    expect(entries.at(-1)).toMatchObject({ actor: "cli", action: "backup.drill", target: "b.jsonl", outcome: "failed" });
    expect(verifyOperatorLog([config.oplog.path]).ok).toBe(true);
    await expect(backupCommand(config, ["drill", "a", "b"], io)).rejects.toThrow(/unexpected argument/);
  });

  it("starts the real service on the restore", async () => {
    const { config, raw, dir } = site("real", { rto_seconds: 300 });
    populate(config);
    await createBackup(config, join(dir, "backups", "b.jsonl"), { hits: true });
    const launch: DrillLauncher = (configPath, env) => {
      const child = spawn(process.execPath, ["--import", "tsx", "src/standalone.ts", "serve", "-c", configPath], { env, stdio: ["ignore", "pipe", "pipe"] });
      let output = "";
      child.stdout.on("data", (d: Buffer) => (output += d.toString()));
      child.stderr.on("data", (d: Buffer) => (output += d.toString()));
      const exited = new Promise<number | null>((resolve) => child.on("exit", resolve));
      return { exited, output: () => output, stop: async () => void (child.exitCode === null && child.kill("SIGTERM"), await exited) };
    };
    const result = await runBackupDrill(config, { raw, launch });
    expect(result.checks.filter((c) => !c.ok)).toEqual([]);
    expect(byName(result, "service")?.detail).toMatch(/\/stats answers with 3 incident/);
  }, 90_000);
});

describe("scheduled drills", () => {
  const passed: DrillResult = { ok: true, startedAt: "2026-12-14T10:00:00.000Z", bundle: "/b/x.jsonl.gz", created: "2026-12-14T02:00:00.000Z", backupAgeSeconds: 28_800, restoreSeconds: 1.5, readySeconds: 2.25, recoverySeconds: 3.75, rto: { targetSeconds: 900, met: true }, rpo: { targetSeconds: 86_400, met: true }, records: { oplog: 4 }, checks: [{ name: "restore", ok: true, detail: "" }], target: "/tmp/x", kept: false };

  it("run on the leader only, record backup.drill, and feed /metrics", async () => {
    const { config } = site("scheduled", { enabled: true, rto_seconds: 900, rpo_seconds: "1d" });
    const entries: OperatorAction[] = [];
    let leader = false;
    const scheduler = new BackupDrillScheduler(config, {
      exclusive: async (job) => (leader ? job({ fence: 1, valid: () => true }) : undefined),
      operatorLog: { record: (entry) => entries.push(entry) },
      run: async () => passed,
    });
    expect(await scheduler.tick()).toBeUndefined();
    expect(scheduler.counters()).toMatchObject({ ok: 0, failed: 0, intervalSeconds: 604_800 });
    leader = true;
    expect(await scheduler.tick()).toBe(passed);
    expect(entries).toEqual([expect.objectContaining({ actor: "system", action: "backup.drill", target: "x.jsonl.gz", outcome: "ok" })]);
    scheduler.record({ ...passed, ok: false, startedAt: "2026-12-14T11:00:00.000Z", checks: [{ name: "rto", ok: false, detail: "too slow" }] }, "system");
    expect(entries.at(-1)?.detail?.["failed"]).toEqual([{ check: "rto", detail: "too slow" }]);
    const text = new IncidentCounters().render(undefined, undefined, undefined, { operational: { backupDrill: scheduler.counters() } });
    for (const line of [
      'hackerpot_backup_drill_runs_total{outcome="ok"} 1',
      'hackerpot_backup_drill_runs_total{outcome="failed"} 1',
      "hackerpot_backup_drill_success 0",
      `hackerpot_backup_drill_last_success_timestamp_seconds ${Date.parse(passed.startedAt) / 1000}`,
      `hackerpot_backup_drill_last_run_timestamp_seconds ${Date.parse("2026-12-14T11:00:00Z") / 1000}`,
      "hackerpot_backup_drill_recovery_seconds 3.75",
      "hackerpot_backup_drill_rto_target_seconds 900",
      "hackerpot_backup_drill_rpo_target_seconds 86400",
      "hackerpot_backup_drill_interval_seconds 604800",
      "hackerpot_backup_drill_backup_age_seconds 28800",
    ]) expect(text).toContain(line);
    // Leadership moved: this replica's last result is no longer the drills' state.
    leader = false;
    await scheduler.tick();
    expect(scheduler.counters()).toEqual({ ok: 1, failed: 1, intervalSeconds: 604_800, rtoTargetSeconds: 900, rpoTargetSeconds: 86_400 });
  });

  it("never runs two at once, and survives a drill that throws", async () => {
    const { config } = site("overlap", { enabled: true });
    let release: () => void = () => undefined;
    let runs = 0;
    const errors: Error[] = [];
    const scheduler = new BackupDrillScheduler(config, {
      run: () => {
        runs += 1;
        return runs === 1 ? new Promise<DrillResult>((resolve) => (release = () => resolve(passed))) : Promise.reject(new Error("disk full"));
      },
      onError: (error) => errors.push(error),
    });
    const first = scheduler.tick();
    expect(await scheduler.tick()).toBeUndefined();
    release();
    await first;
    expect(await scheduler.tick()).toBeUndefined();
    expect(errors.map((e) => e.message)).toEqual(["disk full"]);
    expect(runs).toBe(2);
  });
});
