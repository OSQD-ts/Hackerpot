/**
 * The restore drill: `hackerpot backup drill`, and the same drill on a schedule in the service.
 *
 * A backup nobody has restored is a hope. docs/operations/backup.md describes the drill as eight
 * steps on a scratch host; this runs them on this host, unattended, in a directory of its own:
 *
 *  1. find the newest bundle in `[backup.drill] dir` (or the one named), and its age: the RPO;
 *  2. restore it into a fresh scratch directory, every part to a path of its own there, re-sealed
 *     with the keys in force now, timed: the time to restore;
 *  3. check what was restored: the operator log's chain verifies and holds as many entries as the
 *     manifest says, every hit is there, and every sealed line opens with the configured keys;
 *  4. start an isolated copy of the service on it: listeners on ephemeral loopback ports, no
 *     sinks, no Redis, no cluster, no dashboard, and an environment scrubbed of every variable
 *     that could point it elsewhere. It must answer `/ready` and `/stats`, timed: time to ready;
 *  5. compare restore + ready with `rto_seconds` and the bundle's age with `rpo_seconds`;
 *  6. stop it, and remove the scratch directory (unless asked to keep it, or given one).
 *
 * The isolated service is a child process, not this one: a drill that shared the running
 * service's process would share its sockets, timers and operator log, and prove less. It is
 * started from the same entry point and Node flags this process was, so the service drills
 * itself with the build it is running.
 *
 * What it does not cover: Redis-backed parts (verified in the bundle, never restored into a
 * Redis: there is no scratch Redis to restore them into), Elasticsearch (its snapshot API), and
 * the key service itself.
 */
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import http from "node:http";
import { type AddressInfo, createServer } from "node:net";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { parse as parseToml, stringify as stringifyToml } from "smol-toml";
import { type BackupHeader, type BackupPart, type BackupStatePart, readBackupHeader, type RestoreReport, restoreBackup } from "./backup.js";
import type { ExclusiveRunner } from "./cluster/coordinator.js";
import { effectiveFilePath, fileEncryption } from "./config/build.js";
import { ConfigError } from "./config/reader.js";
import { type HackerpotConfig, parseConfig } from "./config/schema.js";
import { type OperatorLog, rotatedOperatorLogs, verifyOperatorLog } from "./oplog.js";
import type { KeyService } from "./secrets/kms.js";
import { configHash } from "./sensor.js";
import { listArchives } from "./stores/archive.js";
import { RecordCipher } from "./stores/cipher.js";
import { dataKeyFilePath } from "./stores/data-keys.js";
import { forEachLine } from "./stores/rewrite.js";

/**
 * One thing the drill checked.
 * @experimental
 */
export interface DrillCheck {
  name: "bundle" | "restore" | "oplog" | "hits" | "keys" | "state" | "config" | "service" | "rto" | "rpo";
  ok: boolean;
  detail: string;
}

/**
 * What a drill found. `ok` only when every check passed.
 * @experimental
 */
export interface DrillResult {
  ok: boolean;
  startedAt: string;
  /** The bundle drilled; undefined when none was found. */
  bundle: string | undefined;
  /** When the bundle was taken, and by which version. */
  created?: string;
  version?: string;
  /** Seconds between the bundle being taken and the drill starting: what a restore now would lose. */
  backupAgeSeconds?: number;
  /** Seconds the restore took, verification included. */
  restoreSeconds?: number;
  /** Seconds from starting the isolated service to its first ready answer. */
  readySeconds?: number;
  /** `restoreSeconds + readySeconds`: what an RTO is measured against. */
  recoverySeconds?: number;
  rto: { targetSeconds: number; met: boolean | undefined };
  rpo: { targetSeconds: number; met: boolean | undefined };
  /** Records restored per part, from the manifest. */
  records: Partial<Record<BackupPart, number>>;
  checks: DrillCheck[];
  /** Where it restored to. */
  target: string;
  /** Whether that directory was left in place. */
  kept: boolean;
}

/**
 * The isolated service a drill starts. `stop` ends it (SIGTERM, then SIGKILL) and never throws.
 * @experimental
 */
export interface DrillProcess {
  readonly exited: Promise<number | null>;
  stop(): Promise<void>;
  /** The last few KB it printed, for the report when it never became ready. */
  output(): string;
}

/**
 * Starts `hackerpot serve -c <configPath>` with this environment.
 * @experimental
 */
export type DrillLauncher = (configPath: string, env: NodeJS.ProcessEnv) => DrillProcess;

/** @experimental */
export interface DrillOptions {
  /** The bundle to drill. Default: the newest bundle in `[backup.drill] dir`. */
  bundle?: string;
  /** Restore here (must be empty or absent; kept afterwards). Default: a fresh directory under `scratch`, removed afterwards. */
  target?: string;
  /** Keep the scratch directory. */
  keep?: boolean;
  /** The parsed config file, as TOML tables. Read from `config.source` when absent. */
  raw?: Record<string, unknown>;
  /** The key service, for a KMS-wrapped bundle. */
  keys?: KeyService;
  /** Starts the isolated service. Default: this process's entry point and Node flags, `serve -c`. */
  launch?: DrillLauncher;
  note?: (message: string) => void;
  now?: () => Date;
}

/** Most bytes of the isolated service's output kept for the report. */
const MAX_OUTPUT_CHARS = 8 * 1024;

/**
 * Top-level config sections the isolated service is given. Everything else is left out: an
 * allowlist, so a sink added in a later release is off in a drill without anybody remembering it.
 * `store`, `oplog`, `honeytokens`, `triage`, `cases` and `detectors` are rewritten below.
 */
const KEPT_SECTIONS: readonly string[] = ["sensor", "logging", "engine", "policy", "actors", "markers", "privacy", "secrets", "security", "tenants", "allowlist", "detectors", "responses", "service_tokens", "store", "oplog", "honeytokens", "triage", "cases"];

/**
 * Environment variables the isolated service must not see: each one overrides the config file
 * (config/env.ts) with a listener, a path, a store or a sink, and would point a drill at the
 * production one. Prefixes end in `_`. Credentials for secret references and the key service
 * (`VAULT_*`, `AWS_*`, `HIT_LOG_KEY`, `PRIVACY_KEY`, …) are kept: a drill must open the data.
 * @experimental
 */
export const DRILL_SCRUBBED_ENV: readonly string[] = [
  "PORT",
  "HOST",
  "HIT_LOG",
  "REDIS_URL",
  "REDIS_MAX_HITS",
  "REDIS_SCORE_TTL",
  "KAFKA_",
  "SPLUNK_",
  "OTEL_",
  "PAGERDUTY_",
  "OPSGENIE_",
  "SERVICENOW_",
  "SENTINEL_",
  "CHRONICLE_",
  "JIRA_",
  "MANAGEMENT_",
  "DASHBOARD_",
  "SCAN_",
  "ABUSEIPDB_",
  "GREYNOISE_",
  "HONEYTOKENS",
  "HONEYTOKEN_PUBLIC_URL",
  "HACKERPOT_REPLICA_ID",
  "HACKERPOT_MANAGEMENT_API_KEY",
  "CLOUDFLARE_",
];

/**
 * This environment without the variables in {@link DRILL_SCRUBBED_ENV}.
 * @experimental
 */
export function drillEnvironment(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  for (const [name, value] of Object.entries(env)) {
    if (DRILL_SCRUBBED_ENV.some((entry) => (entry.endsWith("_") ? name.startsWith(entry) : name === entry))) continue;
    out[name] = value;
  }
  return out;
}

/**
 * The newest bundle in `dir`, by the time in its header, or undefined when there is none.
 * Only `*.jsonl` and `*.jsonl.gz` files whose first line is a backup header count.
 * @experimental
 */
export async function latestBackup(dir: string): Promise<{ path: string; header: BackupHeader } | undefined> {
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return undefined;
  }
  // Newest file first, so the usual case reads one header; the header's own time decides.
  const candidates = names
    .filter((name) => /\.jsonl(\.gz)?$/.test(name))
    .map((name) => join(dir, name))
    .flatMap((path) => {
      try {
        const stat = statSync(path);
        return stat.isFile() ? [{ path, mtime: stat.mtimeMs }] : [];
      } catch {
        return [];
      }
    })
    .sort((a, b) => b.mtime - a.mtime)
    .slice(0, 200);
  let best: { path: string; header: BackupHeader } | undefined;
  for (const candidate of candidates) {
    const header = await readBackupHeader(candidate.path);
    if (header === undefined) continue;
    if (best === undefined || Date.parse(header.created) > Date.parse(best.header.created)) best = { path: candidate.path, header };
  }
  return best;
}

/**
 * Where each part goes under the scratch directory: a subdirectory each, so two parts never share a name.
 * @experimental
 */
export interface DrillLayout {
  hits: string;
  oplog: string;
  honeytokens: string;
  triage: string;
  history: string;
  dataKeys: string | undefined;
  /** The state files (block push, kits, playbooks, holds, change control, access, archive, SCIM): one name each in here. */
  state: string;
}

/** @experimental */
export function drillLayout(config: HackerpotConfig, target: string): DrillLayout {
  const name = (path: string, fallback: string): string => (path === "" ? fallback : basename(path));
  return {
    hits: join(target, "hits", name(effectiveFilePath(config), "hits.jsonl")),
    oplog: join(target, "oplog", name(config.oplog.path, "oplog.jsonl")),
    honeytokens: join(target, "honeytokens", name(config.honeytokens.path, "honeytokens.jsonl")),
    triage: join(target, "triage", name(config.triage.path, "triage.jsonl")),
    history: join(target, "policy-history", name(config.policyChange.history.path, "policy-history.jsonl")),
    dataKeys: config.store.file.kms !== "" ? join(target, "keys", "data-keys.json") : undefined,
    state: join(target, "state"),
  };
}

/** The production config with every file part pointed into the scratch directory and Redis off. */
function scratchConfig(config: HackerpotConfig, layout: DrillLayout): HackerpotConfig {
  // A state path left as it is would be restored over the production file; empty stays empty.
  const state = (path: string, name: string): string => (path === "" ? "" : join(layout.state, name));
  return {
    ...config,
    store: { ...config.store, file: { ...config.store.file, path: layout.hits, ...(layout.dataKeys !== undefined ? { kmsKeyFile: layout.dataKeys } : {}) }, redis: { ...config.store.redis, enabled: false } },
    blockpush: { ...config.blockpush, statePath: state(config.blockpush.statePath, "blockpush.json") },
    kits: { ...config.kits, dir: join(layout.state, "kits") },
    playbooks: { ...config.playbooks, statePath: state(config.playbooks.statePath, "playbooks.json") },
    holds: { ...config.holds, path: state(config.holds.path, "holds.json") },
    changeControl: { ...config.changeControl, statePath: state(config.changeControl.statePath, "change-control.json") },
    access: { ...config.access, statePath: state(config.access.statePath, "access-grants.json") },
    archive: { ...config.archive, statePath: join(layout.state, "archive.json") },
    dashboard: { ...config.dashboard, scim: { ...config.dashboard.scim, path: state(config.dashboard.scim.path, "scim.json") } },
    oplog: { ...config.oplog, path: layout.oplog },
    honeytokens: { ...config.honeytokens, path: layout.honeytokens },
    triage: { ...config.triage, path: layout.triage },
    policyChange: { ...config.policyChange, history: { ...config.policyChange.history, path: layout.history } },
  };
}

const isTable = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof Date);
const table = (raw: Record<string, unknown>, key: string): Record<string, unknown> => (isTable(raw[key]) ? { ...(raw[key] as Record<string, unknown>) } : {});
const without = (raw: Record<string, unknown>, key: string): Record<string, unknown> => Object.fromEntries(Object.entries(raw).filter(([name]) => name !== key));

/**
 * The config file the isolated service runs: the production file's own tables (secret
 * references and all, so the service resolves them itself), cut down to {@link KEPT_SECTIONS},
 * with every path in the scratch directory, Redis-backed parts off, and loopback listeners on
 * the given ports. Exported for its test.
 * @experimental
 */
export function drillConfigTables(raw: Record<string, unknown>, config: HackerpotConfig, layout: DrillLayout, ports: { server: number; management: number }, keySha256: string): { tables: Record<string, unknown>; skipped: string[] } {
  const skipped: string[] = [];
  const out: Record<string, unknown> = {};
  for (const key of KEPT_SECTIONS) if (raw[key] !== undefined && (key !== "oplog" || config.oplog.enabled)) out[key] = isTable(raw[key]) ? { ...(raw[key] as Record<string, unknown>) } : raw[key];
  out["server"] = { host: "127.0.0.1", port: ports.server };
  out["management"] = { enabled: true, host: "127.0.0.1", port: ports.management, websocket: false, keys: [{ name: "drill", key_sha256: keySha256, scopes: ["stats:read"] }] };

  // Only the file store: Redis and Elasticsearch would be the production ones.
  const store = table(out, "store");
  const file = table(store, "file");
  if (config.store.file.enabled) {
    file["path"] = layout.hits;
    if (layout.dataKeys !== undefined) file["kms_key_file"] = layout.dataKeys;
  }
  out["store"] = { ...(store["memory"] !== undefined ? { memory: store["memory"] } : {}), ...(Object.keys(file).length > 0 ? { file } : {}) };
  if (config.store.redis.enabled) skipped.push("redis: not restored (no scratch Redis); the bundle's Redis part is verified only");

  if (config.oplog.enabled) out["oplog"] = { ...without(table(out, "oplog"), "anchor"), path: layout.oplog, syslog: false, ship: false };

  if (config.honeytokens.enabled && config.honeytokens.backend === "redis") {
    out["honeytokens"] = { enabled: false };
    skipped.push("honeytokens: kept in Redis, not started");
  } else if (config.honeytokens.enabled) out["honeytokens"] = { ...table(out, "honeytokens"), path: layout.honeytokens };

  if (out["cases"] !== undefined) out["cases"] = without(table(out, "cases"), "escalation");
  if (config.triage.enabled && config.triage.store === "redis") {
    out["triage"] = { enabled: false };
    if (out["cases"] !== undefined) out["cases"] = { enabled: false };
    skipped.push("triage and cases: kept in Redis, not started");
  } else if (config.triage.enabled && config.triage.store === "file") out["triage"] = { ...table(out, "triage"), path: layout.triage };

  const policy = table(out, "policy");
  if (policy["history"] !== undefined) {
    let history = table(policy, "history");
    if (config.policyChange.history.store === "file") history["path"] = layout.history;
    else if (config.policyChange.history.store === "redis") {
      history = { ...without(history, "path"), store: "memory" };
      skipped.push("policy history: kept in Redis, not started");
    }
    policy["history"] = history;
    out["policy"] = policy;
  }

  // Not a sink, but outbound: the crawler ranges would be fetched at startup.
  const detectors = table(out, "detectors");
  for (const id of ["crawler-verification", "crawler_verification"]) {
    if (isTable(detectors[id]) && (detectors[id] as Record<string, unknown>)["published_ranges"] !== undefined) detectors[id] = { ...(detectors[id] as Record<string, unknown>), published_ranges: false };
  }
  if (out["detectors"] !== undefined) out["detectors"] = detectors;
  return { tables: out, skipped };
}

/** A port nothing is listening on now. Released before use, so a race is possible and reported as a failed start. */
function freePort(): Promise<number> {
  return new Promise((done, fail) => {
    const server = createServer();
    server.once("error", fail);
    server.listen(0, "127.0.0.1", () => {
      const port = (server.address() as AddressInfo).port;
      server.close(() => done(port));
    });
  });
}

/** GET on loopback; the status and up to 64 KB of body, or undefined when nothing answered. */
function get(port: number, path: string, key?: string, timeoutMs = 2000): Promise<{ status: number; body: string } | undefined> {
  return new Promise((done) => {
    const req = http.get({ host: "127.0.0.1", port, path, timeout: timeoutMs, headers: key !== undefined ? { authorization: `Bearer ${key}` } : {} }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (chunk: string) => {
        if (body.length < 65_536) body += chunk;
      });
      res.on("end", () => done({ status: res.statusCode ?? 0, body }));
      res.on("error", () => done(undefined));
    });
    req.on("timeout", () => req.destroy());
    req.on("error", () => done(undefined));
  });
}

/**
 * Starts the isolated service from this process's own entry point and Node flags, so a running
 * service drills with the build it runs and `npm run hackerpot` with the sources.
 * @experimental
 */
export const defaultDrillLauncher: DrillLauncher = (configPath, env) => {
  const entry = process.argv[1];
  if (entry === undefined) throw new ConfigError("backup drill: cannot tell which program to start (no entry point); pass a launcher");
  const child = spawn(process.execPath, [...process.execArgv, entry, "serve", "-c", configPath], { env, stdio: ["ignore", "pipe", "pipe"] });
  let output = "";
  const keep = (chunk: Buffer): void => {
    output = (output + chunk.toString("utf8")).slice(-MAX_OUTPUT_CHARS);
  };
  child.stdout?.on("data", keep);
  child.stderr?.on("data", keep);
  const exited = new Promise<number | null>((done) => {
    child.once("exit", (code) => done(code));
    child.once("error", (error) => {
      keep(Buffer.from(`\n${error.message}\n`));
      done(-1);
    });
  });
  return {
    exited,
    output: () => output,
    stop: async () => {
      if (child.exitCode !== null || child.signalCode !== null) return;
      child.kill("SIGTERM");
      const timer = setTimeout(() => child.kill("SIGKILL"), 10_000);
      await exited;
      clearTimeout(timer);
    },
  };
};

/** Lines in a part's restored files that do not open with this cipher, and the lines read. */
async function sealedLines(files: string[], cipher: RecordCipher | undefined): Promise<{ lines: number; unopened: number; unparsed: number }> {
  let lines = 0;
  let unopened = 0;
  let unparsed = 0;
  for (const file of files) {
    await forEachLine(file, (line) => {
      lines += 1;
      const text = line.startsWith("hpe1:") ? cipher?.open(line) : line;
      if (text === undefined) {
        unopened += 1;
        return;
      }
      try {
        JSON.parse(text);
      } catch {
        unparsed += 1;
      }
    });
  }
  return { lines, unopened, unparsed };
}

const seconds = (ms: number): number => Math.round(ms) / 1000;

/**
 * Runs one drill. Never throws for a failed drill: a failure is a check that did not pass, and
 * the result says which. Throws `ConfigError` only for a call that cannot be a drill at all (a
 * target that is not empty).
 * @experimental
 */
export async function runBackupDrill(config: HackerpotConfig, options: DrillOptions = {}): Promise<DrillResult> {
  const drill = config.backup.drill;
  const note = options.note ?? (() => undefined);
  const now = options.now ?? (() => new Date());
  const started = now();
  const checks: DrillCheck[] = [];
  const check = (name: DrillCheck["name"], ok: boolean, detail: string): boolean => {
    checks.push({ name, ok, detail });
    return ok;
  };

  if (options.target !== undefined && existsSync(options.target) && readdirSync(options.target).length > 0) {
    throw new ConfigError(`backup drill: "${options.target}" is not empty; a drill restores into an empty directory only, so it can never write over data`);
  }
  const result: DrillResult = { ok: false, startedAt: started.toISOString(), bundle: undefined, rto: { targetSeconds: drill.rtoSeconds, met: undefined }, rpo: { targetSeconds: drill.rpoSeconds, met: undefined }, records: {}, checks, target: options.target ?? "", kept: true };

  // 1. The bundle, and what it is worth: its age is what a restore now would lose.
  let bundle: { path: string; header: BackupHeader } | undefined;
  if (options.bundle !== undefined) {
    const header = await readBackupHeader(options.bundle);
    if (header !== undefined) bundle = { path: options.bundle, header };
  } else if (drill.dir !== "") bundle = await latestBackup(drill.dir);
  if (bundle === undefined) {
    check("bundle", false, options.bundle !== undefined ? `"${options.bundle}" is not a backup bundle, or cannot be read` : drill.dir === "" ? "no bundle given and [backup.drill] dir is not set" : `no backup bundle in "${drill.dir}"`);
    return finish(result);
  }
  result.bundle = bundle.path;
  result.created = bundle.header.created;
  result.version = bundle.header.version;
  const age = Math.max(0, (started.getTime() - Date.parse(bundle.header.created)) / 1000);
  result.backupAgeSeconds = Math.round(age);
  check("bundle", true, `${basename(bundle.path)}, taken ${bundle.header.created} by ${bundle.header.version}`);
  if (drill.rpoSeconds > 0) {
    result.rpo.met = age <= drill.rpoSeconds;
    check("rpo", result.rpo.met, `the bundle is ${Math.round(age)} s old; the target is ${drill.rpoSeconds} s`);
  }

  // 2. Restore, into a directory nothing else uses.
  const ownTarget = options.target === undefined;
  let target: string;
  if (ownTarget) {
    const base = drill.scratch !== "" ? drill.scratch : tmpdir();
    mkdirSync(base, { recursive: true });
    target = mkdtempSync(join(base, "hackerpot-drill-"));
  } else {
    target = resolve(options.target!);
    mkdirSync(target, { recursive: true, mode: 0o700 });
  }
  result.target = target;
  result.kept = !ownTarget || options.keep === true;
  let child: DrillProcess | undefined;
  try {
    const layout = drillLayout(config, target);
    const scratch = scratchConfig(config, layout);
    // The wrapped data keys the restored lines are sealed under go in first: restore merges the
    // bundle's own entries into them rather than replacing them.
    if (layout.dataKeys !== undefined) {
      const source = dataKeyFilePath(config);
      if (existsSync(source)) {
        mkdirSync(join(target, "keys"), { recursive: true, mode: 0o700 });
        copyFileSync(source, layout.dataKeys);
      }
    }
    let report: RestoreReport;
    const restoreStart = performance.now();
    try {
      report = await restoreBackup(scratch, bundle.path, { yes: true, note, configHash: configHash(config), ...(options.keys !== undefined ? { keys: options.keys } : {}), now });
    } catch (err) {
      check("restore", false, (err as Error).message);
      return result;
    }
    result.restoreSeconds = seconds(performance.now() - restoreStart);
    for (const part of report.parts) result.records[part.part] = part.records;
    const restored = report.parts.filter((part) => part.restored).map((part) => part.part);
    const skippedParts = report.parts.filter((part) => !part.restored).map((part) => `${part.part} (${part.note ?? "not restored"})`);
    check("restore", true, `restored ${restored.length > 0 ? restored.join(", ") : "nothing"} in ${result.restoreSeconds} s${skippedParts.length > 0 ? `; not restored: ${skippedParts.join(", ")}` : ""}`);

    // 3. What was restored, read back the way the service will read it.
    integrity(report, layout, check);
    const keyed = await keysCheck(scratch, report, layout);
    check("keys", keyed.ok, keyed.detail);
    const state = stateCheck(report);
    if (state !== undefined) check("state", state.ok, state.detail);
    const hits = report.manifest.parts.hits;
    if (hits !== undefined && report.parts.some((part) => part.part === "hits" && part.restored)) {
      const files = [...listArchives(layout.hits), layout.hits].filter((file) => existsSync(file));
      const read = await sealedLines(files, cipherFor(scratch));
      check("hits", read.lines === hits.records, `${read.lines} of ${hits.records} hit record(s) restored`);
    }

    // 4. An isolated service on it.
    const raw = options.raw ?? readRawConfig(config.source);
    const ports = { server: await freePort(), management: await freePort() };
    const key = randomBytes(24).toString("base64url");
    const { tables, skipped } = drillConfigTables(raw, config, layout, ports, createHash("sha256").update(key).digest("hex"));
    for (const line of skipped) note(line);
    const configPath = join(target, "drill.toml");
    try {
      parseConfig(tables, configPath);
    } catch (err) {
      check("config", false, `the drill's config does not validate: ${(err as Error).message}`);
      return result;
    }
    writeFileSync(configPath, `# Written by hackerpot backup drill for an isolated service on a scratch restore.\n${stringifyToml(tables)}\n`, { mode: 0o600 });
    check("config", true, `loopback ports ${ports.server} and ${ports.management}; no sinks, Redis, cluster or dashboard${skipped.length > 0 ? `; ${skipped.join("; ")}` : ""}`);
    const launch = options.launch ?? defaultDrillLauncher;
    const readyStart = performance.now();
    child = launch(configPath, drillEnvironment());
    const deadline = readyStart + drill.readyTimeoutSeconds * 1000;
    let exited: number | null | undefined;
    void child.exited.then((code) => {
      exited = code;
    });
    let ready = false;
    while (performance.now() < deadline && exited === undefined) {
      const answer = await get(ports.management, "/ready");
      if (answer?.status === 200) {
        ready = true;
        break;
      }
      await new Promise((done) => setTimeout(done, 200));
    }
    if (!ready) {
      const tail = child.output().trim().split("\n").slice(-5).join(" | ");
      check("service", false, `${exited !== undefined ? `exited with ${exited} before it was ready` : `not ready within ${drill.readyTimeoutSeconds} s`}${tail !== "" ? `: ${tail}` : ""}`);
      return result;
    }
    result.readySeconds = seconds(performance.now() - readyStart);
    result.recoverySeconds = Math.round(((result.restoreSeconds ?? 0) + result.readySeconds) * 1000) / 1000;
    const stats = await get(ports.management, "/stats", key);
    let incidents: number | undefined;
    try {
      incidents = stats?.status === 200 ? (JSON.parse(stats.body) as { totalIncidents?: number }).totalIncidents : undefined;
    } catch {
      incidents = undefined;
    }
    check("service", stats?.status === 200, stats?.status === 200 ? `ready in ${result.readySeconds} s; /stats answers with ${incidents ?? "no"} incident(s)` : `ready in ${result.readySeconds} s, but /stats answered ${stats?.status ?? "nothing"}`);
    if (drill.rtoSeconds > 0) {
      result.rto.met = result.recoverySeconds <= drill.rtoSeconds;
      check("rto", result.rto.met, `restore ${result.restoreSeconds} s + ready ${result.readySeconds} s = ${result.recoverySeconds} s; the target is ${drill.rtoSeconds} s`);
    }
    return result;
  } finally {
    await child?.stop();
    // Only the directory this drill made, and only once its service has stopped.
    if (ownTarget && options.keep !== true) {
      try {
        rmSync(target, { recursive: true, force: true });
      } catch (err) {
        note(`the scratch directory ${target} could not be removed: ${(err as Error).message}`);
        result.kept = true;
      }
    }
    finish(result);
  }
}

function finish(result: DrillResult): DrillResult {
  result.ok = result.checks.length > 0 && result.checks.every((c) => c.ok);
  return result;
}

function cipherFor(config: HackerpotConfig): RecordCipher | undefined {
  const encryption = fileEncryption(config);
  return encryption ? new RecordCipher(encryption) : undefined;
}

/** The operator log restored verifies, and holds what the manifest says it held. */
function integrity(report: RestoreReport, layout: DrillLayout, check: (name: DrillCheck["name"], ok: boolean, detail: string) => boolean): void {
  const recorded = report.manifest.oplog;
  if (recorded === undefined || !report.parts.some((part) => part.part === "oplog" && part.restored)) return;
  const files = [...rotatedOperatorLogs(layout.oplog), layout.oplog].filter((file) => existsSync(file));
  const verified = verifyOperatorLog(files);
  if (!recorded.ok) {
    check("oplog", true, `the chain did not verify when backed up either (${recorded.problem ?? "broken"}); restored as it was, ${verified.entries} entries`);
    return;
  }
  const ok = verified.ok && verified.entries === recorded.entries && verified.head === recorded.head;
  check("oplog", ok, ok ? `the chain verifies: ${verified.entries} entries, head ${verified.head?.slice(0, 12) ?? "none"}` : verified.ok ? `${verified.entries} entries restored, ${recorded.entries} backed up (head ${verified.head?.slice(0, 12)} against ${recorded.head?.slice(0, 12)})` : `the restored chain does not verify: ${verified.problem?.reason ?? "broken"}`);
}

/** Every sealed line restored opens with the keys this installation has, and parses. */
async function keysCheck(scratch: HackerpotConfig, report: RestoreReport, layout: DrillLayout): Promise<{ ok: boolean; detail: string }> {
  const cipher = cipherFor(scratch);
  const parts: Array<[BackupPart, string[]]> = [
    ["honeytokens", [layout.honeytokens]],
    ["triage", [layout.triage]],
    ["hits", [...listArchives(layout.hits), layout.hits]],
  ];
  let lines = 0;
  let unopened = 0;
  let unparsed = 0;
  for (const [part, files] of parts) {
    if (!report.parts.some((p) => p.part === part && p.restored)) continue;
    const read = await sealedLines(files.filter((file) => existsSync(file)), cipher);
    lines += read.lines;
    unopened += read.unopened;
    unparsed += read.unparsed;
  }
  if (unopened > 0 || unparsed > 0) return { ok: false, detail: `${unopened} of ${lines} restored line(s) do not open with the configured keys${unparsed > 0 ? `, ${unparsed} do not parse` : ""}` };
  return { ok: true, detail: `${lines} restored line(s) open with the configured keys${cipher === undefined ? " (no store key: nothing is sealed)" : ""}` };
}

/** Every state file restored is there and parses as JSON; the kit store holds as many files as backed up. */
function stateCheck(report: RestoreReport): { ok: boolean; detail: string } | undefined {
  const restored = report.parts.filter((part) => STATE_PARTS.includes(part.part as BackupStatePart) && part.restored && part.target !== undefined);
  if (restored.length === 0) return undefined;
  const problems: string[] = [];
  for (const part of restored) {
    const target = part.target!;
    if (part.part === "kits") {
      const count = countFiles(target);
      if (count !== part.records) problems.push(`kits: ${count} of ${part.records} file(s)`);
      continue;
    }
    try {
      JSON.parse(readFileSync(target, "utf8"));
    } catch (err) {
      problems.push(`${part.part}: ${(err as Error).message}`);
    }
  }
  const names = restored.map((part) => part.part).join(", ");
  return problems.length > 0 ? { ok: false, detail: `restored state does not read back: ${problems.join("; ")}` } : { ok: true, detail: `${names} restored and read back` };
}

const STATE_PARTS: readonly BackupStatePart[] = ["scores", "blockpush", "kits", "playbooks", "holds", "change-control", "access", "archive", "scim", "data-keys"];

function countFiles(dir: string): number {
  let count = 0;
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    count += statSync(path).isDirectory() ? countFiles(path) : 1;
  }
  return count;
}

/** The config file as TOML tables; empty for the built-in defaults or a file that is gone. */
function readRawConfig(source: string): Record<string, unknown> {
  if (source === "" || source.startsWith("<") || !existsSync(source)) return {};
  return parseToml(readFileSync(source, "utf8")) as Record<string, unknown>;
}

// --- scheduled drills -------------------------------------------------------------------------

/**
 * What `/metrics` reports about drills. Timestamps are epoch seconds, absent before the first.
 * @experimental
 */
export interface BackupDrillCounters {
  ok: number;
  failed: number;
  /** Seconds between scheduled drills; 0 when only on demand. */
  intervalSeconds: number;
  rtoTargetSeconds: number;
  rpoTargetSeconds: number;
  lastRunSeconds?: number | undefined;
  lastSuccessSeconds?: number | undefined;
  /** The last drill's outcome: 1 passed, 0 failed. */
  lastSuccess?: number | undefined;
  restoreSeconds?: number | undefined;
  readySeconds?: number | undefined;
  recoverySeconds?: number | undefined;
  backupAgeSeconds?: number | undefined;
}

/** @experimental */
export interface BackupDrillSchedulerOptions {
  /** Runs the drill on the leader only; without one, here. */
  exclusive?: ExclusiveRunner;
  operatorLog?: OperatorLog;
  /** Told each result, for the service's own log. */
  onResult?: (result: DrillResult) => void;
  onError?: (error: Error) => void;
  /** The drill itself, for tests. */
  run?: (config: HackerpotConfig) => Promise<DrillResult>;
  /** First drill this long after start, ms. Default: a minute, or the interval when shorter. */
  firstDelayMs?: number;
}

/**
 * The drill on `[backup.drill] schedule`, on the cluster leader only, with its result in the
 * operator log (`backup.drill`) and in `/metrics`. One drill at a time: a tick that finds the last
 * still running is skipped.
 * @experimental
 */
export class BackupDrillScheduler {
  private timer: NodeJS.Timeout | undefined;
  private first: NodeJS.Timeout | undefined;
  private running = false;
  private readonly state: BackupDrillCounters;

  constructor(
    private readonly config: HackerpotConfig,
    private readonly options: BackupDrillSchedulerOptions = {},
  ) {
    const drill = config.backup.drill;
    this.state = { ok: 0, failed: 0, intervalSeconds: drill.enabled ? drill.scheduleSeconds : 0, rtoTargetSeconds: drill.rtoSeconds, rpoTargetSeconds: drill.rpoSeconds };
  }

  start(): void {
    const drill = this.config.backup.drill;
    if (!drill.enabled || drill.scheduleSeconds === 0 || this.timer !== undefined) return;
    const interval = drill.scheduleSeconds * 1000;
    this.first = setTimeout(() => void this.tick(), this.options.firstDelayMs ?? Math.min(60_000, interval));
    this.first.unref();
    this.timer = setInterval(() => void this.tick(), interval);
    this.timer.unref();
  }

  stop(): void {
    if (this.first) clearTimeout(this.first);
    if (this.timer) clearInterval(this.timer);
    this.first = undefined;
    this.timer = undefined;
  }

  counters(): BackupDrillCounters {
    return { ...this.state };
  }

  /** One scheduled drill, if this replica leads and none is running. Never throws. */
  async tick(): Promise<DrillResult | undefined> {
    if (this.running) return undefined;
    this.running = true;
    try {
      const run = this.options.run ?? ((config: HackerpotConfig) => runBackupDrill(config));
      const exclusive: ExclusiveRunner = this.options.exclusive ?? ((job) => job({ fence: 0, valid: () => true }));
      const result = await exclusive(() => run(this.config));
      if (result !== undefined) this.record(result, "system");
      else this.forget();
      return result;
    } catch (err) {
      this.options.onError?.(err instanceof Error ? err : new Error(String(err)));
      return undefined;
    } finally {
      this.running = false;
    }
  }

  /**
   * Another replica leads: this one's last result is history, not the state of the drills, so its
   * gauges go and only the leader's are alerted on. The counters stay; they only rise.
   */
  private forget(): void {
    for (const key of ["lastRunSeconds", "lastSuccessSeconds", "lastSuccess", "restoreSeconds", "readySeconds", "recoverySeconds", "backupAgeSeconds"] as const) delete this.state[key];
  }

  /** Counts a result and writes it to the operator log. Also used for a drill run elsewhere and reported here. */
  record(result: DrillResult, actor: string): void {
    const at = Math.floor(Date.parse(result.startedAt) / 1000);
    if (result.ok) this.state.ok += 1;
    else this.state.failed += 1;
    this.state.lastRunSeconds = at;
    this.state.lastSuccess = result.ok ? 1 : 0;
    if (result.ok) this.state.lastSuccessSeconds = at;
    this.state.restoreSeconds = result.restoreSeconds;
    this.state.readySeconds = result.readySeconds;
    this.state.recoverySeconds = result.recoverySeconds;
    this.state.backupAgeSeconds = result.backupAgeSeconds;
    this.options.operatorLog?.record(drillEntry(result, actor));
    this.options.onResult?.(result);
  }
}

/**
 * The operator-log entry for a drill: `backup.drill`, the bundle as target, the timings, the
 * targets and every check that failed.
 * @experimental
 */
export function drillEntry(result: DrillResult, actor: string): Parameters<OperatorLog["record"]>[0] {
  return {
    actor,
    action: "backup.drill",
    target: result.bundle !== undefined ? basename(result.bundle) : "",
    outcome: result.ok ? "ok" : "failed",
    detail: {
      created: result.created,
      backupAgeSeconds: result.backupAgeSeconds,
      restoreSeconds: result.restoreSeconds,
      readySeconds: result.readySeconds,
      rto: result.rto,
      rpo: result.rpo,
      records: result.records,
      failed: result.checks.filter((c) => !c.ok).map((c) => ({ check: c.name, detail: c.detail })),
    },
  };
}
