import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { stringify as stringifyToml } from "smol-toml";
import { drillEnvironment } from "../../src/backup-drill.js";
import { verifyOperatorLog } from "../../src/oplog.js";

/**
 * The upgrade and rollback scenario, shared by the integration suite (`tests/integration/
 * upgrade.test.ts`, the previous release against this build) and the fast local variant
 * (`tests/upgrade.test.ts`, this build on both sides).
 *
 * One data directory, four runs of the real `hackerpot serve` over it:
 *
 *   A  previous, with the sections the previous release accepts: probes, writes
 *   B  current, the same file unchanged: it must be accepted and read everything A left
 *   C  current, every section this build knows: more probes and writes
 *   D  previous again (the rollback), with A's file: it must still start and read the hits
 *      C appended, and whatever it wrote itself in A
 *
 * Sections the previous release refuses (it refuses unknown keys) are found by asking it,
 * `hackerpot config -c`, one feature at a time. Leaving them out for D is the documented
 * rollback step; the data they wrote stays on disk for the next upgrade.
 */

/** How to run one side's `hackerpot` command. */
export interface UpgradeSide {
  label: string;
  /** argv before the hackerpot arguments, e.g. [node, "--import", "tsx", "<root>/src/standalone.ts"]. */
  command: string[];
  /** Where to run it; `--import tsx` resolves from here. */
  cwd: string;
}

export interface UpgradeOptions {
  previous: UpgradeSide;
  current: UpgradeSide;
  /** A Redis to add as the hit store's shared half; its keys get a prefix of their own. */
  redisUrl?: string | undefined;
  /** The data directory; a fresh temporary one by default. */
  dir?: string | undefined;
  /** Progress lines, one per step. */
  log?: (line: string) => void;
}

export interface UpgradeReport {
  dir: string;
  /** Features both sides ran. */
  shared: string[];
  /** Features only the current side ran, with why the previous refused them. */
  currentOnly: Array<{ feature: string; refused: string }>;
  /** Hits /stats counted after each run. */
  incidents: Record<"A" | "B" | "C" | "D", number>;
  /** Every failed expectation; empty when the upgrade and the rollback held. */
  failures: string[];
}

type Tables = Record<string, unknown>;

/** The current source tree run through tsx: the fast variant's two sides, and the default current. */
export function sourceSide(label: string, root = resolve(".")): UpgradeSide {
  return { label, command: [process.execPath, "--import", "tsx", join(root, "src", "standalone.ts")], cwd: root };
}

/** A side from an `HP_IT_UPGRADE_*` value: a source tree (has src/standalone.ts) or a command line. */
export function sideFrom(label: string, value: string): UpgradeSide {
  const path = resolve(value);
  if (existsSync(join(path, "src", "standalone.ts"))) return sourceSide(label, path);
  if (path.endsWith(".mjs") || path.endsWith(".js")) return { label, command: [process.execPath, path], cwd: resolve(path, "..", "..") };
  return { label, command: value.split(" ").filter((part) => part !== ""), cwd: resolve(".") };
}

/** Requests every release since 0.1 records as a probe. */
const PROBES = ["/.env", "/wp-login.php", "/.git/config", "/phpmyadmin/index.php", "/server-status", "/.aws/credentials", "/wp-config.php.bak", "/.ssh/id_rsa", "/backup.sql", "/config.php~"];

const API_KEY = "upgrade-drill-key-0001";
const NAMED_KEY = "upgrade-named-key-0001";

interface Feature {
  name: string;
  tables: (dir: string, redisUrl: string | undefined) => Tables;
  /** Leaves something behind through the API. Returns a marker the check looks for. */
  write?: (api: Api, run: string) => Promise<string>;
  /** Reads back what every earlier write left. */
  check?: (api: Api, dir: string, written: string[]) => Promise<string | undefined>;
}

interface Api {
  get(path: string, key?: string): Promise<{ status: number; body: Record<string, unknown> }>;
  post(path: string, body: unknown): Promise<{ status: number; body: Record<string, unknown> }>;
}

const list = (body: Record<string, unknown>, field: string): Array<Record<string, unknown>> => (Array.isArray(body[field]) ? (body[field] as Array<Record<string, unknown>>) : []);

const FEATURES: Feature[] = [
  {
    name: "oplog",
    tables: (dir) => ({ oplog: { path: join(dir, "oplog", "oplog.jsonl"), syslog: false } }),
    check: async (_api, dir) => {
      const path = join(dir, "oplog", "oplog.jsonl");
      if (!existsSync(path)) return undefined;
      const verified = verifyOperatorLog([path]);
      return verified.ok ? undefined : `the operator log chain does not verify: ${JSON.stringify(verified).slice(0, 300)}`;
    },
  },
  {
    name: "cases",
    tables: (dir) => ({ triage: { enabled: true, store: "file", path: join(dir, "triage.jsonl") }, cases: { enabled: true } }),
    write: async (api, run) => {
      const title = `upgrade case ${run}`;
      const answer = await api.post("/cases", { title, severity: "low" });
      if (answer.status !== 201 && answer.status !== 200) throw new Error(`POST /cases answered ${answer.status}: ${JSON.stringify(answer.body)}`);
      return title;
    },
    check: async (api, _dir, written) => {
      const titles = new Set(list((await api.get("/cases")).body, "cases").map((c) => c["title"]));
      const missing = written.filter((title) => !titles.has(title));
      return missing.length === 0 ? undefined : `cases missing after the restart: ${missing.join(", ")}`;
    },
  },
  {
    name: "honeytokens",
    tables: (dir) => ({ honeytokens: { enabled: true, backend: "file", path: join(dir, "honeytokens.jsonl"), public_url: "http://127.0.0.1:1" } }),
    write: async (api, run) => {
      const answer = await api.post("/honeytokens", { kind: "bearer", location: `upgrade ${run}`, owner: "upgrade" });
      if (answer.status !== 201 && answer.status !== 200) throw new Error(`POST /honeytokens answered ${answer.status}: ${JSON.stringify(answer.body)}`);
      return `upgrade ${run}`;
    },
    check: async (api, _dir, written) => {
      const seen = new Set(list((await api.get("/honeytokens")).body, "honeytokens").map((t) => t["location"]));
      const missing = written.filter((location) => !seen.has(location));
      return missing.length === 0 ? undefined : `honeytokens missing after the restart: ${missing.join(", ")}`;
    },
  },
  {
    name: "policy-history",
    tables: (dir) => ({ policy: { history: { store: "file", path: join(dir, "policy-history.jsonl") } } }),
    write: async (api, run) => {
      const threshold = 60 + Math.floor(Math.random() * 30);
      const answer = await api.post("/policy/proposals", { rules: [], blockThreshold: threshold, reason: `upgrade ${run}` });
      if (answer.status >= 300) throw new Error(`POST /policy/proposals answered ${answer.status}: ${JSON.stringify(answer.body)}`);
      return `upgrade ${run}`;
    },
    check: async (api, _dir, written) => {
      const reasons = new Set(list((await api.get("/policy/versions")).body, "versions").map((v) => v["reason"]));
      const missing = written.filter((reason) => !reasons.has(reason));
      return missing.length === 0 ? undefined : `policy versions missing after the restart: ${missing.join(", ")}`;
    },
  },
  {
    name: "named-keys",
    tables: () => ({ management: { keys: [{ name: "upgrade", key: NAMED_KEY, scopes: ["stats:read"] }] } }),
    check: async (api) => {
      const answer = await api.get("/stats", NAMED_KEY);
      return answer.status === 200 ? undefined : `the named key is refused: GET /stats answered ${answer.status}`;
    },
  },
  {
    name: "blockpush-state",
    tables: (dir) => ({ blockpush: { enabled: true, dry_run: true, state_path: join(dir, "blockpush-state.json"), edl: { enabled: true, secret: "upgrade-edl-secret-0001" } } }),
    check: async (_api, dir) => {
      const path = join(dir, "blockpush-state.json");
      if (!existsSync(path)) return undefined;
      const doc = JSON.parse(readFileSync(path, "utf8")) as { version?: unknown };
      return doc.version === 1 ? undefined : `the block push state carries version ${String(doc.version)}, not 1`;
    },
  },
];

/** Deep merge of plain tables; arrays and scalars from `b` win. */
function merge(a: Tables, b: Tables): Tables {
  const out: Tables = { ...a };
  for (const [key, value] of Object.entries(b)) {
    const left = out[key];
    out[key] = left !== null && typeof left === "object" && !Array.isArray(left) && value !== null && typeof value === "object" && !Array.isArray(value) ? merge(left as Tables, value as Tables) : value;
  }
  return out;
}

async function freePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address() as { port: number };
      server.close(() => resolvePort(port));
    });
  });
}

function runOnce(side: UpgradeSide, args: string[], env: NodeJS.ProcessEnv): Promise<{ code: number | null; output: string }> {
  return new Promise((done) => {
    const child = spawn(side.command[0]!, [...side.command.slice(1), ...args], { cwd: side.cwd, env, stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    child.stdout.on("data", (d: Buffer) => (output += d.toString()));
    child.stderr.on("data", (d: Buffer) => (output += d.toString()));
    child.on("exit", (code) => done({ code, output }));
  });
}

async function poll<T>(what: string, check: () => Promise<T | undefined>, child: ChildProcess, output: () => string, timeoutMs = 90_000): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`exited with ${child.exitCode} while waiting for ${what}:\n${output().slice(-2000)}`);
    try {
      const value = await check();
      if (value !== undefined) return value;
    } catch {
      // Not listening yet.
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`timed out waiting for ${what}:\n${output().slice(-2000)}`);
}

/** Runs the four phases and reports; throws only when a side does not start at all. */
export async function runUpgradeScenario(options: UpgradeOptions): Promise<UpgradeReport> {
  const dir = options.dir ?? mkdtempSync(join(tmpdir(), "hackerpot-upgrade-"));
  const log = options.log ?? (() => undefined);
  const { HACKERPOT_CONFIG: _config, ...inherited } = drillEnvironment();
  const env: NodeJS.ProcessEnv = { ...inherited, NODE_ENV: "production" };
  const serverPort = await freePort();
  const managementPort = await freePort();
  const base: Tables = {
    server: { host: "127.0.0.1", port: serverPort },
    store: {
      file: { enabled: true, path: join(dir, "hits.jsonl") },
      ...(options.redisUrl !== undefined ? { redis: { enabled: true, url: options.redisUrl, key_prefix: `hackerpot-upgrade-${process.pid}-${Date.now().toString(36)}:` } } : {}),
    },
    management: { enabled: true, host: "127.0.0.1", port: managementPort, api_keys: [API_KEY] },
  };
  const write = (name: string, tables: Tables): string => {
    const path = join(dir, name);
    writeFileSync(path, `${stringifyToml(tables)}\n`, { mode: 0o600 });
    return path;
  };

  // Which features the previous release takes. The same build on both sides takes them all.
  const shared: Feature[] = [];
  const currentOnly: UpgradeReport["currentOnly"] = [];
  const sameBuild = JSON.stringify(options.previous.command) === JSON.stringify(options.current.command);
  for (const feature of FEATURES) {
    const tables = merge(base, feature.tables(dir, options.redisUrl));
    if (!sameBuild) {
      const probe = await runOnce(options.previous, ["config", "-c", write(`probe-${feature.name}.toml`, tables)], env);
      if (probe.code !== 0) {
        currentOnly.push({ feature: feature.name, refused: probe.output.trim().split("\n").find((line) => line.includes("hackerpot")) ?? probe.output.trim().split("\n")[0] ?? "" });
        continue;
      }
    }
    const check = await runOnce(options.current, ["config", "-c", write(`probe-current-${feature.name}.toml`, tables)], env);
    if (check.code !== 0) throw new Error(`${options.current.label} refuses its own feature ${feature.name}:\n${check.output}`);
    shared.push(feature);
  }
  log(`features on both sides: ${shared.map((f) => f.name).join(", ") || "(none)"}; current only: ${currentOnly.map((f) => f.feature).join(", ") || "(none)"}`);
  const previousConfig = write("previous.toml", shared.reduce((tables, feature) => merge(tables, feature.tables(dir, options.redisUrl)), base));
  const currentConfig = write("current.toml", FEATURES.reduce((tables, feature) => merge(tables, feature.tables(dir, options.redisUrl)), base));

  const failures: string[] = [];
  const written = new Map<string, string[]>();
  const incidents = { A: 0, B: 0, C: 0, D: 0 };
  let sent = 0;
  const fail = (phase: string, message: string): void => {
    failures.push(`${phase}: ${message}`);
    log(`FAIL ${phase}: ${message}`);
  };

  const phase = async (name: "A" | "B" | "C" | "D", side: UpgradeSide, config: string, features: Feature[], probes: number, writes: boolean): Promise<void> => {
    log(`${name}: ${side.label} serve -c ${config}`);
    const child = spawn(side.command[0]!, [...side.command.slice(1), "serve", "-c", config], { cwd: side.cwd, env, stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    child.stdout.on("data", (d: Buffer) => (output += d.toString()));
    child.stderr.on("data", (d: Buffer) => (output += d.toString()));
    const exited = new Promise<void>((r) => child.on("exit", () => r()));
    const request = async (method: string, path: string, body?: unknown, key = API_KEY): Promise<{ status: number; body: Record<string, unknown> }> => {
      const response = await fetch(`http://127.0.0.1:${managementPort}${path}`, { method, headers: { authorization: `Bearer ${key}`, ...(body !== undefined ? { "content-type": "application/json" } : {}) }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
      const text = await response.text();
      let parsed: Record<string, unknown> = {};
      try {
        parsed = JSON.parse(text) as Record<string, unknown>;
      } catch {
        parsed = { text };
      }
      return { status: response.status, body: parsed };
    };
    const api: Api = { get: (path, key) => request("GET", path, undefined, key), post: (path, body) => request("POST", path, body) };
    const stats = async (): Promise<{ totalIncidents: number; topScore: number }> => {
      const body = (await api.get("/stats")).body;
      return { totalIncidents: Number(body["totalIncidents"] ?? 0), topScore: Number(list(body, "topOffenders")[0]?.["score"] ?? 0) };
    };
    try {
      await poll("the management API", async () => ((await fetch(`http://127.0.0.1:${managementPort}/health`)).ok ? true : undefined), child, () => output);
      await poll("the honeypot listener", async () => (await fetch(`http://127.0.0.1:${serverPort}/`)).status, child, () => output);
      const before = await stats();
      const expected = name === "A" ? 0 : Math.max(incidents.A, incidents.B, incidents.C);
      if (before.totalIncidents < expected) fail(name, `/stats counts ${before.totalIncidents} incidents at startup, the data held ${expected}`);
      for (const feature of features) {
        if (feature.check === undefined) continue;
        try {
          const problem = await feature.check(api, dir, written.get(feature.name) ?? []);
          if (problem !== undefined) fail(name, problem);
        } catch (error) {
          fail(name, `${feature.name} check: ${(error as Error).message}`);
        }
      }
      for (let i = 0; i < probes; i += 1) await fetch(`http://127.0.0.1:${serverPort}${PROBES[sent++ % PROBES.length]}?upgrade=${name}${i}`).then((r) => r.text());
      if (writes) {
        for (const feature of features) {
          if (feature.write === undefined) continue;
          try {
            const marker = await feature.write(api, name);
            written.set(feature.name, [...(written.get(feature.name) ?? []), marker]);
          } catch (error) {
            fail(name, `${feature.name} write: ${(error as Error).message}`);
          }
        }
      }
      const after = await poll("the probes on /stats", async () => {
        const now = await stats();
        // At least one: once the source's score passes the block threshold, how many of its
        // requests a release records is that release's policy, not a property of its data.
        return now.totalIncidents > before.totalIncidents ? now : undefined;
      }, child, () => output, 20_000).catch(async () => {
        fail(name, `/stats counted none of the ${probes} probes`);
        return stats();
      });
      incidents[name] = after.totalIncidents;
      log(`${name}: ${after.totalIncidents} incidents`);
    } finally {
      if (child.exitCode === null) child.kill("SIGTERM");
      await exited;
    }
  };

  const previousFeatures = shared;
  await phase("A", options.previous, previousConfig, previousFeatures, 3, true);
  await phase("B", options.current, previousConfig, previousFeatures, 2, true);
  await phase("C", options.current, currentConfig, FEATURES, 2, true);
  // C's writes of current-only features are not checked by D: the previous release does not run them.
  await phase("D", options.previous, previousConfig, previousFeatures, 2, true);
  return { dir, shared: shared.map((f) => f.name), currentOnly, incidents, failures };
}
