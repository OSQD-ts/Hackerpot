#!/usr/bin/env tsx
/**
 * The soak test: several replicas sharing Redis, held at a steady rate for a long time.
 *
 *   npm run soak                                          # 3 replicas, 2 minutes, 50 requests/s
 *   npm run soak -- --replicas 3 --hours 8 --rate 200     # the overnight run
 *   npm run soak -- --minutes 3 --chaos                   # kill the leader mid-run and restart it
 *   npm run soak -- --limits my-limits.json --out ./soak-results
 *
 * `npm run load` answers "how fast is one process". This answers "does a cluster of them stay
 * healthy for hours": it starts N copies of the shipped service from source, all on one Redis
 * with `[cluster]` on, and drives them at a fixed rate (an open loop: requests are started on a
 * clock, not when the previous one finishes, so a slow replica shows as latency, not as a lower
 * rate) with a mix of
 *
 *   benign       the corpus's human requests and ordinary pages, from 5,000 addresses
 *   attack       every single request of the corpus's hostile cases, from 500 attacker addresses
 *   canary       a decoy probe from an address never used before, one per sequence number
 *   protocol     an FTP, SMTP or telnet login session
 *   management   reads of the management API (/incidents, /stats, /metrics)
 *   dashboard    the dashboard's own queries (/api/incidents, /api/stats, /api/counts)
 *
 * spread round-robin over the replicas, as a load balancer would. Each interval it records
 * latency per kind, and per replica: resident memory, heap, event-loop delay, open handles and
 * file descriptors (from scripts/soak-probe.mjs, loaded into each replica), CPU, the store's
 * errors, the sinks' queues and drops, and who holds the lease. A Splunk HEC endpoint inside the
 * harness receives every replica's sink, so drops are measured at both ends.
 *
 * **Canaries** make "no hit lost" checkable. Each one comes from its own address, so the hit log
 * (searched by address) and the sink's stream show exactly which arrived. A canary a replica
 * answered must be in Redis (the store write is awaited before the response) and must reach the
 * sink, unless a counted store error or sink drop explains it, or the replica holding it in its
 * in-memory sink queue was killed by `--chaos`.
 *
 * **Chaos** (`--chaos`): at `--chaos-at` seconds (default 40 % of the run) the current leader is
 * killed with SIGKILL, taken out of the rotation, and restarted `--chaos-down` seconds later. The
 * report states how long the cluster went without a leader (bounded by `lease_ms + renew_ms`,
 * docs/operations/high-availability.md) and which canaries, if any, went with the dead process.
 *
 * Pass or fail is judged against a limits file (`--limits`, default scripts/soak-limits.json): the
 * memory slope, p99 per kind, the error rate, unexplained drops, one leader at a time, the
 * longest leaderless stretch, event-loop delay and fd growth. The report is written as JSON and
 * markdown to `--out` (default .soak/<time>/), and rewritten after every interval, so a run that
 * dies still leaves what it measured.
 *
 * Redis comes from `--redis`, HP_IT_REDIS_URL (as the integration suite finds it) or REDIS_URL; or,
 * when `redis-server` is on PATH, a private one is started on a free port and stopped afterwards.
 * With none of those the run is skipped, saying so, and exits 0.
 *
 * Bounded so it cannot become the thing it measures: at most 8 replicas, 2,000 requests a second
 * and 512 requests in flight (past that a request is counted as `saturated`, not queued), a 10 s
 * deadline per request, and latency kept in fixed-size reservoirs. Run it under `nice`.
 */
import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Redis } from "ioredis";
import {
  type CanaryRecord,
  type CanaryVerdict,
  canariesIn,
  canaryAddress,
  emptyVerdict,
  type IntervalReport,
  judge,
  LeaderTracker,
  passed,
  type ReplicaSample,
  Reservoir,
  readLimits,
  renderMarkdown,
  replicaTrends,
  type SoakReport,
  settleCanaries,
  sumSeries,
  TRAFFIC_CLASSES,
  type Totals,
  type TrafficClass,
} from "./soak-lib.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");

const MAX_REPLICAS = 8;
const MAX_RATE = 2000;
const MAX_IN_FLIGHT = 512;
const REQUEST_DEADLINE_MS = 10_000;
/** The lease is short here so a chaos run sees a handover within seconds; production defaults are 15 s / 5 s. */
const LEASE_MS = 3000;
const RENEW_MS = 1000;
/** The sink flushes this often; a canary is settled this long after it was sent. */
const SINK_FLUSH_MS = 1000;
const SETTLE_MS = 5000;

interface Options {
  replicas: number;
  durationS: number;
  rate: number;
  intervalS: number;
  warmupS: number;
  chaos: boolean;
  chaosAtS: number;
  chaosDownS: number;
  limitsPath: string;
  redis: string | undefined;
  out: string;
  maxHits: number;
  json: boolean;
}

function parseArgs(argv: string[]): Options {
  const value = (name: string): string | undefined => {
    const at = argv.indexOf(name);
    return at === -1 ? undefined : argv[at + 1];
  };
  const number = (name: string, fallback: number, min = 0): number => {
    const raw = value(name);
    const parsed = raw === undefined ? fallback : Number(raw);
    if (!Number.isFinite(parsed) || parsed < min) throw new Error(`${name} must be a number at or above ${min}, got "${raw}"`);
    return parsed;
  };
  if (argv.includes("--help")) {
    process.stdout.write(
      [
        "usage: npm run soak -- [--replicas n] [--hours h | --minutes m] [--rate r] [--interval s] [--warmup s]",
        "                       [--chaos] [--chaos-at s] [--chaos-down s] [--limits file] [--redis url]",
        "                       [--out dir] [--max-hits n] [--json]",
        "",
      ].join("\n"),
    );
    process.exit(0);
  }
  const hours = value("--hours");
  const minutes = value("--minutes");
  const durationS = hours !== undefined ? number("--hours", 0, 0.001) * 3600 : minutes !== undefined ? number("--minutes", 0, 0.05) * 60 : 120;
  if (durationS > 7 * 86_400) throw new Error("--hours: at most a week");
  const intervalS = number("--interval", Math.min(60, Math.max(5, Math.round(durationS / 30))), 1);
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  return {
    replicas: Math.min(MAX_REPLICAS, Math.max(1, Math.floor(number("--replicas", 3, 1)))),
    durationS,
    rate: Math.min(MAX_RATE, number("--rate", 50, 1)),
    intervalS,
    warmupS: number("--warmup", 5),
    chaos: argv.includes("--chaos"),
    chaosAtS: number("--chaos-at", Math.round(durationS * 0.4)),
    chaosDownS: number("--chaos-down", 5),
    limitsPath: value("--limits") ?? join(here, "soak-limits.json"),
    redis: value("--redis"),
    out: resolve(value("--out") ?? join(root, ".soak", stamp)),
    maxHits: Math.floor(number("--max-hits", 5000, 100)),
    json: argv.includes("--json"),
  };
}

// ---- helpers ----------------------------------------------------------------

const sleep = (ms: number): Promise<void> => new Promise((done) => setTimeout(done, ms));

const freePort = (): Promise<number> =>
  new Promise((done, fail) => {
    const server = net.createServer();
    server.once("error", fail);
    server.listen(0, "127.0.0.1", () => {
      const port = (server.address() as net.AddressInfo).port;
      server.close(() => done(port));
    });
  });

function get(port: number, path: string, headers: Record<string, string> = {}, timeoutMs = 2000): Promise<{ status: number; body: string }> {
  return new Promise((done, fail) => {
    const req = http.get({ host: "127.0.0.1", port, path, headers, timeout: timeoutMs }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (chunk: string) => (body += chunk));
      res.on("end", () => done({ status: res.statusCode ?? 0, body }));
      res.on("error", fail);
    });
    req.on("timeout", () => req.destroy(new Error("deadline")));
    req.on("error", fail);
  });
}

function procStats(pid: number | undefined): { rssMb: number; cpuS: number } | undefined {
  if (pid === undefined) return undefined;
  try {
    const status = readFileSync(`/proc/${pid}/status`, "utf8");
    const rss = /VmRSS:\s+(\d+) kB/.exec(status);
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
    return { rssMb: rss ? Number(rss[1]) / 1024 : 0, cpuS: (Number(fields[11]) + Number(fields[12])) / 100 };
  } catch {
    return undefined;
  }
}

// ---- Redis ------------------------------------------------------------------

interface RedisHandle {
  url: string;
  how: string;
  stop: () => Promise<void>;
}

async function reachable(url: string): Promise<boolean> {
  const client = new Redis(url, { maxRetriesPerRequest: 0, connectTimeout: 1500, lazyConnect: true, retryStrategy: () => null });
  client.on("error", () => {});
  try {
    await client.connect();
    return (await client.ping()) === "PONG";
  } catch {
    return false;
  } finally {
    client.disconnect();
  }
}

/** Redis to share, or undefined (and why) when there is none. */
async function findRedis(explicit: string | undefined): Promise<RedisHandle | string> {
  for (const [url, how] of [
    [explicit, "--redis"],
    [process.env["HP_IT_REDIS_URL"], "HP_IT_REDIS_URL"],
    [process.env["REDIS_URL"], "REDIS_URL"],
  ] as const) {
    if (url === undefined || url.trim() === "") continue;
    if (await reachable(url)) return { url, how, stop: async () => {} };
    return `${how} is set to ${url}, but nothing answers PING there`;
  }
  if (spawnSync("redis-server", ["--version"], { stdio: "ignore" }).status !== 0) return "no Redis: pass --redis, set HP_IT_REDIS_URL (npm run integration:up prints it) or REDIS_URL, or put redis-server on PATH";
  const port = await freePort();
  // A private, memory-only server: no snapshot, no AOF, capped, refusing writes rather than evicting when full.
  const child = spawn("redis-server", ["--port", String(port), "--bind", "127.0.0.1", "--save", "", "--appendonly", "no", "--maxmemory", "256mb", "--maxmemory-policy", "noeviction"], { stdio: "ignore" });
  const url = `redis://127.0.0.1:${port}`;
  for (let i = 0; i < 50 && !(await reachable(url)); i += 1) await sleep(100);
  return {
    url,
    how: `a private redis-server on port ${port}`,
    stop: async () => {
      child.kill("SIGTERM");
      await Promise.race([new Promise((done) => child.once("exit", done)), sleep(3000)]);
    },
  };
}

// ---- the Splunk HEC end of the sinks ----------------------------------------

interface Hec {
  port: number;
  events: number;
  canaries: Set<number>;
  close: () => void;
}

async function startHec(): Promise<Hec> {
  const port = await freePort();
  const hec: Hec = { port, events: 0, canaries: new Set(), close: () => server.close() };
  const server = http.createServer((req, res) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (chunk: string) => (body += chunk));
    req.on("end", () => {
      hec.events += (body.match(/"event"\s*:/g) ?? []).length;
      for (const seq of canariesIn(body)) hec.canaries.add(seq);
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"text":"Success","code":0}');
    });
  });
  await new Promise<void>((done) => server.listen(port, "127.0.0.1", () => done()));
  return hec;
}

// ---- the replicas -----------------------------------------------------------

interface ProbeReport {
  uptimeS: number;
  heapUsedMb: number;
  heapTotalMb: number;
  rssMb: number;
  lagP50Ms: number;
  lagP99Ms: number;
  lagMaxMs: number;
  handles: number;
  fds: number;
}

/** Counters that only rise within one lifetime of a replica. */
const COUNTERS = {
  storeErrors: "hackerpot_store_errors_total",
  sinkDropped: "hackerpot_sink_dropped_total",
  notifySuppressed: "hackerpot_notify_suppressed_total",
  liveFeedDropped: "hackerpot_stream_dropped_total",
  webhookDropped: "hackerpot_webhook_dropped_total",
  incidents: "hackerpot_incidents_total",
} as const;
type Counter = keyof typeof COUNTERS;

interface Replica {
  index: number;
  id: string;
  configPath: string;
  ports: { http: number; metrics: number; management: number; dashboard: number; ftp: number; smtp: number; telnet: number };
  agent: http.Agent;
  child?: ChildProcess | undefined;
  up: boolean;
  routable: boolean;
  startedAt: number;
  probe?: ProbeReport | undefined;
  metrics: Map<string, number>;
  /** Counter totals carried over from lifetimes that ended. */
  carried: Record<Counter, number>;
  cpu?: { cpuS: number; at: number } | undefined;
  stderr: string;
}

const API_KEY = `soak-${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`;
const DASHBOARD_TOKEN = `soak-dashboard-${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`;

async function prepareReplica(index: number, dir: string, redisUrl: string, keyPrefix: string, hecPort: number, maxHits: number): Promise<Replica> {
  const ports = {
    http: await freePort(),
    metrics: await freePort(),
    management: await freePort(),
    dashboard: await freePort(),
    ftp: await freePort(),
    smtp: await freePort(),
    telnet: await freePort(),
  };
  const id = `soak-r${index}`;
  const config = [
    `[server]\nhost = "127.0.0.1"\nport = ${ports.http}\ntrust_proxy = true\ntrusted_proxies = ["127.0.0.1"]`,
    `[logging]\nstartup = false`,
    `[store.redis]\nenabled = true\nurl = "${redisUrl}"\nkey_prefix = "${keyPrefix}"\nmax_hits = ${maxHits}\nscore_ttl_seconds = 3600`,
    `[cluster]\nenabled = true\nlease_ms = ${LEASE_MS}\nrenew_ms = ${RENEW_MS}\nreplica_id = "${id}"`,
    `[metrics]\nenabled = true\nport = ${ports.metrics}`,
    `[management]\nenabled = true\nport = ${ports.management}\napi_keys = ["${API_KEY}"]`,
    `[dashboard]\nenabled = true\nport = ${ports.dashboard}\ntoken = "${DASHBOARD_TOKEN}"\nrole = "viewer"`,
    `[ftp]\nenabled = true\nhost = "127.0.0.1"\nport = ${ports.ftp}`,
    `[smtp]\nenabled = true\nhost = "127.0.0.1"\nport = ${ports.smtp}`,
    `[telnet]\nenabled = true\nhost = "127.0.0.1"\nport = ${ports.telnet}`,
    `[responses.tarpit]\ndelay_ms = 0\nescalate = false`,
    `[splunk]\nurl = "http://127.0.0.1:${hecPort}"\ntoken = "soak"\nhost = "${id}"\nflush_ms = ${SINK_FLUSH_MS}\nbatch_size = 200\nmax_queued = 5000`,
  ].join("\n\n");
  const configPath = join(dir, `${id}.toml`);
  writeFileSync(configPath, `${config}\n`);
  return {
    index,
    id,
    configPath,
    ports,
    agent: new http.Agent({ keepAlive: true, maxSockets: 64 }),
    up: false,
    routable: false,
    startedAt: 0,
    metrics: new Map(),
    carried: { storeErrors: 0, sinkDropped: 0, notifySuppressed: 0, liveFeedDropped: 0, webhookDropped: 0, incidents: 0 },
    stderr: "",
  };
}

async function startReplica(replica: Replica, probeMs: number): Promise<void> {
  const child = spawn(process.execPath, ["--import", "tsx", "--import", join(here, "soak-probe.mjs"), "src/standalone.ts", "-c", replica.configPath], {
    cwd: root,
    stdio: ["ignore", "pipe", "pipe", "ipc"],
    env: { ...process.env, HACKERPOT_SOAK_PROBE_MS: String(probeMs) },
  });
  replica.child = child;
  replica.stderr = "";
  replica.probe = undefined;
  replica.metrics = new Map();
  replica.cpu = undefined;
  // One log line per hit, read and discarded, as a log shipper would.
  child.stdout?.resume();
  child.stderr?.on("data", (chunk: Buffer) => {
    if (replica.stderr.length < 16_384) replica.stderr += chunk.toString();
  });
  child.on("message", (message: unknown) => {
    if (message !== null && typeof message === "object" && "soakProbe" in message) replica.probe = message as unknown as ProbeReport;
  });
  child.once("exit", () => {
    replica.up = false;
    replica.routable = false;
  });
  replica.startedAt = Date.now();
  for (let i = 0; i < 300; i += 1) {
    if (child.exitCode !== null) throw new Error(`replica ${replica.index} exited during startup:\n${replica.stderr}`);
    const ready = await get(replica.ports.metrics, "/ready", {}, 1000).then(
      (answer) => answer.status === 200,
      () => false,
    );
    if (ready) {
      replica.up = true;
      replica.routable = true;
      return;
    }
    await sleep(100);
  }
  throw new Error(`replica ${replica.index} was not ready after 30 s:\n${replica.stderr}`);
}

function counterNow(replica: Replica, counter: Counter): number {
  return replica.carried[counter] + (replica.up ? (replica.metrics.get(COUNTERS[counter]) ?? 0) : 0);
}

/** Folds the ending lifetime's counters into `carried`, before the process goes. */
function carryCounters(replica: Replica): void {
  for (const counter of Object.keys(COUNTERS) as Counter[]) replica.carried[counter] += replica.metrics.get(COUNTERS[counter]) ?? 0;
  replica.metrics = new Map();
}

async function stopReplica(replica: Replica, signal: NodeJS.Signals): Promise<void> {
  const child = replica.child;
  if (!child || child.exitCode !== null) return;
  replica.routable = false;
  const exited = new Promise((done) => child.once("exit", done));
  child.kill(signal);
  await Promise.race([exited, sleep(8000)]);
  if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
  replica.up = false;
}

// ---- the traffic ------------------------------------------------------------

type RawRequest = { method: string; path: string; headers: string[]; body: string };

const CLEAN_PATHS = ["/", "/products/12", "/products/97?colour=blue", "/about", "/cart", "/search?q=walking+boots", "/static/app.js", "/favicon.ico"];
const BROWSER_HEADERS = [
  "user-agent",
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  "accept",
  "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  "accept-language",
  "en-GB,en;q=0.9",
];
/** Headers the harness sets itself: framing, the connection, and the client address. */
const DROPPED_HEADERS = new Set(["host", "x-forwarded-for", "content-length", "transfer-encoding", "connection", "forwarded", "x-real-ip"]);

async function corpusPools(): Promise<{ benign: RawRequest[]; attack: RawRequest[] }> {
  const { CORPUS } = await import("../src/corpus/index.js");
  const benign: RawRequest[] = CLEAN_PATHS.map((path) => ({ method: "GET", path, headers: BROWSER_HEADERS, body: "" }));
  const attack: RawRequest[] = [];
  for (const testCase of CORPUS) {
    // The same exclusions as the corpus replay over sockets (scripts/simulate.ts): capabilities
    // the generated config lacks, controlled DNS, pinned addresses, HTTP/2, pacing.
    if ((testCase.requires ?? []).length > 0 || testCase.dns !== undefined) continue;
    const pool = testCase.audience === "human" ? benign : testCase.audience === "hostile" ? attack : undefined;
    if (!pool) continue;
    for (const request of testCase.requests) {
      if (request.ip !== undefined || request.httpVersion?.startsWith("2") === true || (request.atMs ?? 0) > 0) continue;
      const headers: string[] = [];
      for (const [name, value] of request.headers) if (!DROPPED_HEADERS.has(name.toLowerCase())) headers.push(name, value);
      pool.push({ method: request.method ?? "GET", path: request.path ?? "/", headers, body: request.body ?? "" });
    }
  }
  return { benign, attack };
}

const WEIGHTS: Array<[TrafficClass, number]> = [
  ["benign", 55],
  ["attack", 20],
  ["canary", 4],
  ["protocol", 7],
  ["management", 7],
  ["dashboard", 7],
];
const TOTAL_WEIGHT = WEIGHTS.reduce((sum, [, weight]) => sum + weight, 0);

function pickClass(): TrafficClass {
  let roll = Math.random() * TOTAL_WEIGHT;
  for (const [kind, weight] of WEIGHTS) {
    roll -= weight;
    if (roll < 0) return kind;
  }
  return "benign";
}

const pick = <T>(items: readonly T[]): T => items[Math.floor(Math.random() * items.length)]!;
const cleanIp = (): string => `10.${Math.floor(Math.random() * 20)}.${Math.floor(Math.random() * 250)}.${1 + Math.floor(Math.random() * 250)}`;
const attackerIp = (): string => `${Math.random() < 0.5 ? "203.0.113" : "198.51.100"}.${1 + Math.floor(Math.random() * 250)}`;

/** Requests retried once because the server closed an idle keep-alive socket as it was reused. */
let keepAliveRetries = 0;

/**
 * One HTTP request. A server may close an idle keep-alive socket at the moment the client reuses
 * it; that race is the client's to absorb (Node's documentation retries on `reusedSocket`, as
 * browsers and load balancers do), so such a request is retried once on a fresh socket and
 * counted, rather than reported as the service failing.
 */
function httpCall(agent: http.Agent, port: number, request: RawRequest, ip: string, retry = true): Promise<number> {
  return new Promise((done, fail) => {
    const headers = [...request.headers, "host", `127.0.0.1:${port}`, "x-forwarded-for", ip];
    if (request.body !== "") headers.push("content-length", String(Buffer.byteLength(request.body)));
    const req = http.request({ agent, host: "127.0.0.1", port, path: request.path, method: request.method, headers, timeout: REQUEST_DEADLINE_MS }, (res) => {
      res.resume();
      res.on("end", () => done(res.statusCode ?? 0));
      res.on("error", fail);
    });
    req.on("timeout", () => req.destroy(new Error("deadline")));
    req.on("error", (error: NodeJS.ErrnoException) => {
      if (retry && req.reusedSocket && error.code === "ECONNRESET") {
        keepAliveRetries += 1;
        httpCall(agent, port, request, ip, false).then(done, fail);
      } else fail(error);
    });
    req.end(request.body === "" ? undefined : request.body);
  });
}

/**
 * One protocol session: wait for each prompt, answer it, and close. FTP and SMTP replies are
 * numbered lines; telnet's are prompts, after its option negotiation, which is ignored.
 */
function protocolSession(port: number, protocol: "ftp" | "smtp" | "telnet"): Promise<void> {
  const script: Array<[RegExp, string]> =
    protocol === "ftp"
      ? [
          [/^220 /m, "USER admin"],
          [/^331 /m, "PASS admin123"],
          [/^530 /m, "QUIT"],
        ]
      : protocol === "smtp"
        ? [
            [/^220 /m, "EHLO scanner.example"],
            [/^250 /m, "AUTH PLAIN AGFkbWluAGFkbWluMTIz"],
            [/^\d{3} /m, "QUIT"],
          ]
        : [
            [/login:\s*$/i, "root"],
            [/password:\s*$/i, "admin"],
            [/(login:|incorrect|\$|#)\s*$/i, "exit"],
          ];
  return new Promise((done, fail) => {
    const socket = net.connect(port, "127.0.0.1");
    socket.setNoDelay(true);
    socket.setTimeout(REQUEST_DEADLINE_MS, () => socket.destroy(new Error("deadline")));
    let step = 0;
    let buffered = "";
    socket.on("data", (chunk: Buffer) => {
      // Telnet's IAC sequences are dropped; what is left is text.
      buffered += chunk.toString("latin1").replace(/\xff[\xfb-\xfe]./gs, "");
      while (step < script.length && script[step]![0].test(buffered)) {
        buffered = "";
        socket.write(`${script[step]![1]}\r\n`);
        step += 1;
      }
      if (step === script.length) socket.end();
    });
    socket.on("close", () => (step > 0 ? done() : fail(new Error(`${protocol}: closed before the first prompt`))));
    socket.on("error", fail);
  });
}

// ---- the run ----------------------------------------------------------------

async function main(): Promise<void> {
  const options = parseArgs(process.argv.slice(2));
  const limits = readLimits(options.limitsPath);
  const say = (line: string): void => {
    if (!options.json) process.stdout.write(`${line}\n`);
  };

  const redis = await findRedis(options.redis);
  if (typeof redis === "string") {
    process.stdout.write(`soak skipped: ${redis}\n`);
    return;
  }
  mkdirSync(options.out, { recursive: true });
  const keyPrefix = `hackerpot-soak:${process.pid}-${Date.now().toString(36)}:`;
  const redisClient = new Redis(redis.url, { maxRetriesPerRequest: 2, commandTimeout: 5000 });
  redisClient.on("error", () => {});
  const hitsKey = `${keyPrefix}hits`;
  const hec = await startHec();
  const pools = await corpusPools();
  const replicas: Replica[] = [];
  for (let i = 0; i < options.replicas; i += 1) replicas.push(await prepareReplica(i, options.out, redis.url, keyPrefix, hec.port, options.maxHits));

  let shuttingDown = false;
  const shutdown = async (): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    await Promise.all(replicas.map((replica) => stopReplica(replica, "SIGTERM")));
    for (const replica of replicas) replica.agent.destroy();
    hec.close();
    // Only this run's keys: the prefix carries the harness's pid and start time.
    try {
      let cursor = "0";
      do {
        const [next, keys] = await redisClient.scan(cursor, "MATCH", `${keyPrefix}*`, "COUNT", 500);
        cursor = next;
        if (keys.length > 0) await redisClient.unlink(...keys);
      } while (cursor !== "0");
    } catch {
      // A private server is about to stop anyway; a shared one keeps a few stray keys under a unique prefix.
    }
    redisClient.disconnect();
    await redis.stop();
  };
  process.once("SIGINT", () => {
    say("\ninterrupted: stopping the replicas");
    void shutdown().then(() => process.exit(130));
  });

  say(`soak: ${options.replicas} replicas on ${redis.how}, ${options.rate} requests/s for ${Math.round(options.durationS)} s (+${options.warmupS} s warm-up), an interval every ${options.intervalS} s${options.chaos ? `, chaos at ${options.chaosAtS} s` : ""}`);
  say(`      corpus: ${pools.benign.length} benign and ${pools.attack.length} hostile requests; report in ${options.out}`);
  for (const replica of replicas) await startReplica(replica, 1000);
  say(`      ${replicas.length} replicas ready`);

  // ---- measurement state
  const runWide = new Map<TrafficClass, Reservoir>(TRAFFIC_CLASSES.map((kind) => [kind, new Reservoir(50_000)]));
  let perInterval = new Map<TrafficClass, Reservoir>(TRAFFIC_CLASSES.map((kind) => [kind, new Reservoir()]));
  let intervalAll = new Reservoir();
  let sent = 0;
  let errors = 0;
  let chaosErrors = 0;
  let saturated = 0;
  const totalsCount = { sent: 0, errors: 0, chaosErrors: 0, saturated: 0 };
  const errorReasons = new Map<string, number>();
  const canaries = new Map<number, CanaryRecord>();
  let canarySeq = 0;
  const canaryTotals: CanaryVerdict = emptyVerdict();
  const leaders = new LeaderTracker();
  const killed: Array<{ replica: number; at: number }> = [];
  let chaos: Totals["chaos"];
  let measuring = false;
  let measureStart = 0;
  let inFlight = 0;
  let rr = 0;

  const route = (): Replica | undefined => {
    for (let i = 0; i < replicas.length; i += 1) {
      const replica = replicas[(rr + i) % replicas.length]!;
      if (replica.routable) {
        rr = (rr + i + 1) % replicas.length;
        return replica;
      }
    }
    return undefined;
  };

  const one = async (): Promise<void> => {
    const kind = pickClass();
    const replica = route();
    if (!replica) return;
    const lifetime = replica.startedAt;
    const counted = measuring;
    const started = performance.now();
    let canary: CanaryRecord | undefined;
    try {
      if (kind === "benign") {
        const status = await httpCall(replica.agent, replica.ports.http, pick(pools.benign), cleanIp());
        if (status >= 500) throw new Error(`benign request answered ${status}`);
      } else if (kind === "attack") {
        // Any status is the honeypot answering: a 5xx can be the chaos response.
        await httpCall(replica.agent, replica.ports.http, pick(pools.attack), attackerIp());
      } else if (kind === "canary") {
        const seq = canarySeq++;
        canary = { seq, sentAt: Date.now(), replica: replica.index, acknowledged: false, inStore: false, inSink: false };
        if (counted) canaries.set(seq, canary);
        const status = await httpCall(replica.agent, replica.ports.http, { method: "GET", path: "/.env", headers: ["user-agent", "curl/8.5.0", "accept", "*/*"], body: "" }, canaryAddress(seq));
        if (status >= 500) throw new Error(`canary answered ${status}`);
        canary.acknowledged = true;
      } else if (kind === "protocol") {
        const protocol = pick(["ftp", "smtp", "telnet"] as const);
        await protocolSession(replica.ports[protocol], protocol);
      } else if (kind === "management") {
        const answer = await get(replica.ports.management, pick(["/incidents?limit=50", "/stats", "/metrics", "/health"]), { authorization: `Bearer ${API_KEY}` }, REQUEST_DEADLINE_MS);
        if (answer.status !== 200) throw new Error(`management answered ${answer.status}`);
      } else {
        const answer = await get(replica.ports.dashboard, pick(["/api/incidents?limit=50", "/api/stats", "/api/counts"]), { authorization: `Bearer ${DASHBOARD_TOKEN}` }, REQUEST_DEADLINE_MS);
        if (answer.status !== 200) throw new Error(`dashboard answered ${answer.status}`);
      }
      if (counted && measuring) {
        const ms = performance.now() - started;
        perInterval.get(kind)!.add(ms);
        runWide.get(kind)!.add(ms);
        intervalAll.add(ms);
      }
    } catch (error) {
      if (!counted || !measuring) return;
      // A request in flight to a replica the chaos step killed (or to its lifetime before the
      // kill) failing is the kill, not the service.
      const chaosCaused = killed.some((k) => k.replica === replica.index) && (replica.startedAt !== lifetime || !replica.up);
      if (chaosCaused) chaosErrors += 1;
      else {
        errors += 1;
        const reason = `${kind}: ${(error as Error).message.slice(0, 80)}`;
        errorReasons.set(reason, (errorReasons.get(reason) ?? 0) + 1);
      }
    }
  };

  // ---- the open-loop driver
  const loopStart = performance.now();
  let issued = 0;
  const driver = setInterval(() => {
    const due = Math.floor(((performance.now() - loopStart) / 1000) * options.rate) - issued;
    for (let i = 0; i < due; i += 1) {
      issued += 1;
      if (inFlight >= MAX_IN_FLIGHT) {
        if (measuring) saturated += 1;
        continue;
      }
      if (measuring) sent += 1;
      inFlight += 1;
      void one().finally(() => (inFlight -= 1));
    }
  }, 10);

  // ---- the leader and metrics poll, once a second
  const pollMetrics = async (): Promise<void> => {
    const at = Date.now();
    const holding: string[] = [];
    await Promise.all(
      replicas.map(async (replica) => {
        if (!replica.up) return;
        const startedAt = replica.startedAt;
        try {
          const answer = await get(replica.ports.metrics, "/metrics", {}, 1500);
          if (answer.status !== 200 || replica.startedAt !== startedAt || !replica.up) return;
          replica.metrics = sumSeries(answer.body);
          if (replica.metrics.get("hackerpot_cluster_leader") === 1) holding.push(replica.id);
        } catch {
          // A replica that cannot answer a scrape is visible in the next interval's numbers.
        }
      }),
    );
    if (measuring) leaders.observe(at, holding.sort());
    if (chaos !== undefined && chaos.wasLeader && chaos.handoverMs === undefined && holding.some((id) => id !== `soak-r${chaos!.killed}`)) chaos.handoverMs = at - (measureStart + chaos.killedAt * 1000);
  };
  let polling = false;
  const poller = setInterval(() => {
    if (polling) return;
    polling = true;
    void pollMetrics().finally(() => (polling = false));
  }, 1000);

  // ---- interval bookkeeping
  const intervals: IntervalReport[] = [];
  const notes: string[] = [];
  const settle = async (settledBefore: number): Promise<CanaryVerdict & { hitLogLength: number }> => {
    let hitLogLength = 0;
    let storeOldest: number | undefined;
    try {
      hitLogLength = await redisClient.llen(hitsKey);
      const page = await redisClient.lrange(hitsKey, -options.maxHits, -1);
      if (page.length > 0) {
        const first = /"timestamp"\s*:\s*"([^"]+)"/.exec(page[0]!);
        storeOldest = first ? Date.parse(first[1]!) : undefined;
      }
      const inStore = new Set(canariesIn(page.join("\n")));
      for (const record of canaries.values()) if (inStore.has(record.seq)) record.inStore = true;
    } catch (error) {
      notes.push(`hit log read failed at ${new Date().toISOString()}: ${(error as Error).message}`);
    }
    for (const record of canaries.values()) if (hec.canaries.has(record.seq)) record.inSink = true;
    const due = [...canaries.values()].filter((record) => record.sentAt < settledBefore);
    const verdict = settleCanaries(due, { settledBefore, storeOldest, killed, flushWindowMs: SINK_FLUSH_MS * 2 + 500});
    for (const record of due) {
      canaries.delete(record.seq);
      hec.canaries.delete(record.seq);
    }
    for (const key of Object.keys(canaryTotals) as Array<keyof CanaryVerdict>) canaryTotals[key] += verdict[key];
    return { ...verdict, hitLogLength };
  };

  const closeInterval = async (final: boolean, measuredUntilS?: number): Promise<IntervalReport> => {
    const now = Date.now();
    // The last interval ends when the driver stopped, not after the drain that follows it.
    const atS = measuredUntilS ?? (now - measureStart) / 1000;
    const previousAt = intervals.at(-1)?.atS ?? 0;
    const durationS = atS - previousAt;
    const samples: ReplicaSample[] = replicas.map((replica) => {
      const stats = replica.up ? procStats(replica.child?.pid) : undefined;
      let cpuPercent = 0;
      if (stats) {
        if (replica.cpu) cpuPercent = ((stats.cpuS - replica.cpu.cpuS) / ((now - replica.cpu.at) / 1000)) * 100;
        replica.cpu = { cpuS: stats.cpuS, at: now };
      }
      const probe = replica.probe;
      return {
        replica: replica.index,
        up: replica.up,
        uptimeS: (now - replica.startedAt) / 1000,
        leader: replica.up && replica.metrics.get("hackerpot_cluster_leader") === 1,
        rssMb: stats?.rssMb ?? probe?.rssMb ?? 0,
        heapUsedMb: probe?.heapUsedMb ?? 0,
        heapTotalMb: probe?.heapTotalMb ?? 0,
        lagP50Ms: probe?.lagP50Ms ?? 0,
        lagP99Ms: probe?.lagP99Ms ?? 0,
        lagMaxMs: probe?.lagMaxMs ?? 0,
        handles: probe?.handles ?? 0,
        fds: probe?.fds ?? 0,
        cpuPercent,
        storeErrors: counterNow(replica, "storeErrors"),
        sinkQueued: replica.up ? (replica.metrics.get("hackerpot_sink_queued") ?? 0) : 0,
        sinkDropped: counterNow(replica, "sinkDropped"),
        notifySuppressed: counterNow(replica, "notifySuppressed"),
        liveFeedDropped: counterNow(replica, "liveFeedDropped"),
        webhookDropped: counterNow(replica, "webhookDropped"),
        incidents: counterNow(replica, "incidents"),
      };
    });
    const canaryVerdict = await settle(final ? Number.POSITIVE_INFINITY : now - SETTLE_MS);
    const latencyMs: IntervalReport["latencyMs"] = {};
    for (const [kind, reservoir] of perInterval) if (reservoir.count > 0) latencyMs[kind] = { count: reservoir.count, ...reservoir.quantiles() };
    const { hitLogLength, ...canaryCounts } = canaryVerdict;
    const report: IntervalReport = {
      index: intervals.length + 1,
      atS,
      durationS,
      sent,
      ratePerS: durationS > 0 ? sent / durationS : 0,
      errors,
      chaosErrors,
      saturated,
      latencyMs,
      all: intervalAll.quantiles(),
      replicas: samples,
      leaders: replicas.filter((replica) => replica.up && replica.metrics.get("hackerpot_cluster_leader") === 1).map((replica) => replica.id),
      hitLogLength,
      sinkEvents: hec.events,
      canaries: canaryCounts,
    };
    totalsCount.sent += sent;
    totalsCount.errors += errors;
    totalsCount.chaosErrors += chaosErrors;
    totalsCount.saturated += saturated;
    sent = 0;
    errors = 0;
    chaosErrors = 0;
    saturated = 0;
    perInterval = new Map(TRAFFIC_CLASSES.map((kind) => [kind, new Reservoir()]));
    intervalAll = new Reservoir();
    intervals.push(report);
    return report;
  };

  const progressLine = (report: IntervalReport, total: number): string => {
    const replicaPart = report.replicas
      .map((r) => (r.up ? `r${r.replica}${r.leader ? "*" : " "} ${r.rssMb.toFixed(0)}MB heap ${r.heapUsedMb.toFixed(0)} lag99 ${r.lagP99Ms.toFixed(0)}ms fd ${r.fds} cpu ${r.cpuPercent.toFixed(0)}%` : `r${r.replica}  down`))
      .join(" | ");
    const up = report.replicas.filter((r) => r.up);
    const sinkQ = up.reduce((s, r) => s + r.sinkQueued, 0);
    const sinkDrop = report.replicas.reduce((s, r) => s + r.sinkDropped, 0);
    const storeErr = report.replicas.reduce((s, r) => s + r.storeErrors, 0);
    const held = report.replicas.reduce((s, r) => s + r.notifySuppressed, 0);
    return [
      `[${String(report.index).padStart(3)}/${total}] ${report.atS.toFixed(0).padStart(5)} s  ${report.ratePerS.toFixed(1)}/s  p50 ${report.all.p50.toFixed(1)} p95 ${report.all.p95.toFixed(1)} p99 ${report.all.p99.toFixed(1)} ms  err ${report.errors}${report.chaosErrors > 0 ? ` (+${report.chaosErrors} chaos)` : ""}${report.saturated > 0 ? ` sat ${report.saturated}` : ""}`,
      `      ${replicaPart}`,
      `      store err ${storeErr}  hit log ${report.hitLogLength}  sink q ${sinkQ} drop ${sinkDrop} recv ${report.sinkEvents} hub held ${held}  canaries ${report.canaries.acknowledged - report.canaries.storeMissing}/${report.canaries.acknowledged} in store, ${report.canaries.acknowledged - report.canaries.sinkMissing - report.canaries.sinkLostWithKilledReplica}/${report.canaries.acknowledged} in sink`,
    ].join("\n");
  };

  const buildReport = (measuredS: number): SoakReport => {
    const latencyMs: Totals["latencyMs"] = {};
    for (const [kind, reservoir] of runWide) if (reservoir.count > 0) latencyMs[kind] = { count: reservoir.count, ...reservoir.quantiles() };
    const sum = (counter: Counter): number => replicas.reduce((total, replica) => total + counterNow(replica, counter), 0);
    const totals: Totals = {
      ...totalsCount,
      latencyMs,
      canaries: { ...canaryTotals },
      storeErrors: sum("storeErrors"),
      sinkDropped: sum("sinkDropped"),
      notifySuppressed: sum("notifySuppressed"),
      liveFeedDropped: sum("liveFeedDropped"),
      webhookDropped: sum("webhookDropped"),
      leaders: { changes: leaders.changes, maxSimultaneous: leaders.maxSimultaneous, splitPolls: leaders.splitPolls, maxLeaderlessMs: leaders.maxLeaderlessMs },
      ...(chaos ? { chaos } : {}),
    };
    const trends = replicaTrends(intervals, limits.warmupIntervals);
    const checks = judge(limits, totals, trends, intervals);
    if (keepAliveRetries > 0) notes.splice(0, notes.length, ...notes.filter((n) => !n.startsWith("keep-alive: ")), `keep-alive: ${keepAliveRetries} requests retried once after the server closed an idle keep-alive socket as it was reused`);
    if (errorReasons.size > 0) notes.splice(0, notes.length, ...notes.filter((n) => !n.startsWith("errors: ")), `errors: ${JSON.stringify(Object.fromEntries(errorReasons))}`);
    return {
      machine: { cpu: os.cpus()[0]?.model ?? "unknown", cores: os.cpus().length, memoryGb: Math.round(os.totalmem() / 1024 ** 3), node: process.version, platform: `${os.platform()} ${os.release()}`, load: os.loadavg() },
      options: { replicas: options.replicas, durationS: Math.round(options.durationS), rate: options.rate, intervalS: options.intervalS, warmupS: options.warmupS, chaos: options.chaos, ...(options.chaos ? { chaosAtS: options.chaosAtS, chaosDownS: options.chaosDownS } : {}), maxHits: options.maxHits, leaseMs: LEASE_MS, renewMs: RENEW_MS, redis: redis.how },
      limits,
      startedAt: new Date(measureStart).toISOString(),
      measuredS,
      intervals,
      totals,
      trends,
      checks,
      passed: passed(checks),
      notes: [...notes],
    };
  };
  const save = (report: SoakReport): void => {
    writeFileSync(join(options.out, "soak-report.json"), `${JSON.stringify(report, null, 2)}\n`);
    writeFileSync(join(options.out, "soak-report.md"), renderMarkdown(report));
  };

  // ---- warm-up, then the measured run
  await sleep(options.warmupS * 1000);
  measuring = true;
  measureStart = Date.now();
  const totalIntervals = Math.max(1, Math.ceil(options.durationS / options.intervalS));
  for (const replica of replicas) {
    const stats = procStats(replica.child?.pid);
    if (stats) replica.cpu = { cpuS: stats.cpuS, at: Date.now() };
  }

  let chaosTimer: NodeJS.Timeout | undefined;
  if (options.chaos && options.chaosAtS < options.durationS) {
    chaosTimer = setTimeout(() => {
      void (async () => {
        const target = replicas.find((replica) => replica.up && replica.metrics.get("hackerpot_cluster_leader") === 1) ?? replicas.find((replica) => replica.up);
        if (!target) return;
        const wasLeader = target.metrics.get("hackerpot_cluster_leader") === 1;
        const killedAt = (Date.now() - measureStart) / 1000;
        say(`      chaos: SIGKILL replica ${target.index}${wasLeader ? " (the leader)" : ""} at ${killedAt.toFixed(1)} s`);
        target.routable = false;
        killed.push({ replica: target.index, at: Date.now() });
        chaos = { killed: target.index, killedAt, wasLeader };
        carryCounters(target);
        await stopReplica(target, "SIGKILL");
        await sleep(options.chaosDownS * 1000);
        if (shuttingDown || !measuring) return;
        await startReplica(target, 1000).catch((error: Error) => notes.push(`chaos restart of replica ${target.index} failed: ${error.message}`));
        chaos.restartedAt = (Date.now() - measureStart) / 1000;
        say(`      chaos: replica ${target.index} back at ${chaos.restartedAt.toFixed(1)} s`);
      })();
    }, options.chaosAtS * 1000);
  }

  for (let index = 1; index <= totalIntervals; index += 1) {
    const endAt = measureStart + Math.min(options.durationS, index * options.intervalS) * 1000;
    await sleep(Math.max(0, endAt - Date.now()));
    if (index === totalIntervals) break;
    const report = await closeInterval(false);
    say(progressLine(report, totalIntervals));
    save(buildReport(report.atS));
  }

  // ---- the end: stop starting requests, let the last ones and the sinks finish, settle
  measuring = false;
  clearInterval(driver);
  if (chaosTimer) clearTimeout(chaosTimer);
  const measuredS = (Date.now() - measureStart) / 1000;
  measuring = true;
  for (let i = 0; i < 200 && inFlight > 0; i += 1) await sleep(50);
  await sleep(SINK_FLUSH_MS * 2 + 1000);
  await pollMetrics();
  const last = await closeInterval(true, measuredS);
  measuring = false;
  clearInterval(poller);
  say(progressLine(last, totalIntervals));
  const report = buildReport(measuredS);
  save(report);
  await shutdown();

  if (options.json) process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  else {
    say("");
    for (const check of report.checks) say(`  ${check.ok === true ? "pass" : check.ok === false ? "FAIL" : "n/a "}  ${check.name.padEnd(36)} ${check.measured}   (limit ${check.limit})`);
    say(`\n  ${report.passed ? "PASSED" : "FAILED"}; report: ${join(options.out, "soak-report.md")}`);
  }
  if (!report.passed) process.exitCode = 1;
}

await main();
