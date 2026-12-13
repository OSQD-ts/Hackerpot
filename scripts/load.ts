#!/usr/bin/env tsx
/**
 * The load test.
 *
 *   npm run load                                  # 20 s, 8 connections, against a fresh service
 *   npm run load -- --duration 60 --connections 32
 *   npm run load -- --traces                      # the same, with [otel] traces on at 5 %
 *   npm run load -- --target http://127.0.0.1:4004   # HTTP only, against something already running
 *   npm run load -- --json                        # the summary as JSON
 *
 * `bench:guard` answers "did evaluation get slower". This answers the operator's question: what
 * does one process sustain over real sockets, at what latency, in how much memory. It starts the
 * shipped service from source (`src/standalone.ts`) with a generated configuration (a memory store,
 * the metrics listener, the FTP and SMTP honeypots), drives it with a mix, and reports p50/p95/p99
 * latency per kind of traffic, throughput, error rate, and the service's resident memory and CPU.
 *
 * The mix, by weight: clean browser traffic (70), decoy probes (15), injection payloads (10),
 * protocol logins over FTP and SMTP (5). Every simulated client gets its own address through
 * `X-Forwarded-For`, which the generated configuration trusts from 127.0.0.1 only, so an
 * attacker's score blocks that attacker and not every client sharing the load generator's
 * address. The tarpit is set to answer at once: a tarpit holding a probe for eight seconds is the
 * honeypot working, and measuring it would measure the delay, not the server.
 *
 * Bounded so it cannot become the thing it measures: at most 120 s and 64 connections, a 10 s
 * deadline per request, and latency samples kept in a fixed-size reservoir. Run it under `nice`
 * on a shared machine.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import { join } from "node:path";

const MAX_DURATION_S = 120;
const MAX_CONNECTIONS = 64;
const REQUEST_DEADLINE_MS = 10_000;
/** Latency samples kept per kind of traffic; past it, reservoir sampling keeps the distribution fair. */
const RESERVOIR = 50_000;

interface Options {
  durationS: number;
  connections: number;
  target: string | undefined;
  traces: boolean;
  json: boolean;
  warmupS: number;
}

function parseArgs(argv: string[]): Options {
  const value = (name: string): string | undefined => {
    const at = argv.indexOf(name);
    return at === -1 ? undefined : argv[at + 1];
  };
  const number = (name: string, fallback: number): number => {
    const raw = value(name);
    const parsed = raw === undefined ? fallback : Number(raw);
    if (!Number.isFinite(parsed) || parsed <= 0) throw new Error(`${name} must be a positive number, got "${raw}"`);
    return parsed;
  };
  if (argv.includes("--help")) {
    process.stdout.write("usage: npm run load -- [--duration s] [--connections n] [--warmup s] [--traces] [--target url] [--json]\n");
    process.exit(0);
  }
  return {
    durationS: Math.min(MAX_DURATION_S, number("--duration", 20)),
    connections: Math.min(MAX_CONNECTIONS, Math.floor(number("--connections", 8))),
    warmupS: Math.min(30, number("--warmup", 3)),
    target: value("--target"),
    traces: argv.includes("--traces"),
    json: argv.includes("--json"),
  };
}

// ---- the traffic ------------------------------------------------------------

const BROWSER = {
  "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  "accept-language": "en-GB,en;q=0.9",
  "accept-encoding": "gzip, deflate, br",
  "sec-fetch-site": "none",
  "sec-fetch-mode": "navigate",
};
const CLEAN_PATHS = ["/", "/products/12", "/products/97?colour=blue", "/about", "/cart", "/search?q=walking+boots", "/static/app.js", "/favicon.ico"];
const PROBE_PATHS = ["/.env", "/wp-login.php", "/.git/config", "/phpmyadmin/", "/admin/config.php", "/server-status", "/backup.sql", "/actuator/env"];
const PAYLOADS = [
  "/products?id=1%27%20OR%20%271%27%3D%271",
  "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
  "/download?file=..%2F..%2F..%2Fetc%2Fpasswd",
  "/api/run?cmd=%3Bcat%20%2Fetc%2Fshadow",
  "/index.php?page=php%3A%2F%2Ffilter%2Fconvert.base64-encode%2Fresource%3Dindex",
  "/login?redirect=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F",
];
const SCANNER_AGENTS = ["sqlmap/1.7.2#stable", "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)", "curl/8.5.0", "python-requests/2.31.0"];

type Kind = "clean" | "probe" | "payload" | "login";
const MIX: Array<[Kind, number]> = [
  ["clean", 70],
  ["probe", 15],
  ["payload", 10],
  ["login", 5],
];

function pick<T>(items: readonly T[]): T {
  return items[Math.floor(Math.random() * items.length)]!;
}

function pickKind(protocols: boolean): Kind {
  const mix = protocols ? MIX : MIX.filter(([kind]) => kind !== "login");
  const total = mix.reduce((sum, [, weight]) => sum + weight, 0);
  let roll = Math.random() * total;
  for (const [kind, weight] of mix) {
    roll -= weight;
    if (roll < 0) return kind;
  }
  return "clean";
}

/** 5,000 clean visitors in 10.0.0.0/8, 500 attackers in the documentation ranges. */
const cleanIp = (): string => `10.${Math.floor(Math.random() * 20)}.${Math.floor(Math.random() * 250)}.${1 + Math.floor(Math.random() * 250)}`;
const attackerIp = (): string => `${Math.random() < 0.5 ? "203.0.113" : "198.51.100"}.${1 + Math.floor(Math.random() * 250)}`;

// ---- measurement ------------------------------------------------------------

class Samples {
  private readonly values: number[] = [];
  count = 0;
  errors = 0;
  add(ms: number): void {
    this.count += 1;
    if (this.values.length < RESERVOIR) this.values.push(ms);
    else {
      const at = Math.floor(Math.random() * this.count);
      if (at < RESERVOIR) this.values[at] = ms;
    }
  }
  quantiles(): { p50: number; p95: number; p99: number; max: number } {
    const sorted = [...this.values].sort((a, b) => a - b);
    const q = (p: number): number => (sorted.length === 0 ? 0 : sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))]!);
    return { p50: q(0.5), p95: q(0.95), p99: q(0.99), max: sorted.at(-1) ?? 0 };
  }
}

/** Resident memory and CPU time of a process, from /proc. Undefined where /proc is not there. */
function procStats(pid: number): { rssMb: number; cpuS: number } | undefined {
  try {
    const status = readFileSync(`/proc/${pid}/status`, "utf8");
    const rss = /VmRSS:\s+(\d+) kB/.exec(status);
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
    const ticks = Number(fields[11]) + Number(fields[12]);
    return { rssMb: rss ? Number(rss[1]) / 1024 : 0, cpuS: ticks / 100 };
  } catch {
    return undefined;
  }
}

// ---- the service under test -------------------------------------------------

const freePort = (): Promise<number> =>
  new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const port = (server.address() as net.AddressInfo).port;
      server.close(() => resolve(port));
    });
  });

interface Service {
  child: ChildProcess;
  http: number;
  metrics: number;
  ftp: number;
  smtp: number;
  stop: () => Promise<void>;
}

async function startService(traces: boolean): Promise<Service> {
  const dir = mkdtempSync(join(os.tmpdir(), "hackerpot-load-"));
  const [httpPort, metricsPort, ftpPort, smtpPort, collectorPort] = [await freePort(), await freePort(), await freePort(), await freePort(), await freePort()];
  // A collector that accepts and discards, so traced runs pay for export without a real backend.
  const collector = traces
    ? http.createServer((req, res) => {
        req.resume();
        req.on("end", () => res.end("{}"));
      })
    : undefined;
  if (collector) await new Promise<void>((resolve) => collector.listen(collectorPort, "127.0.0.1", () => resolve()));
  const config = [
    `[server]\nhost = "127.0.0.1"\nport = ${httpPort}\ntrust_proxy = true\ntrusted_proxies = ["127.0.0.1"]`,
    `[logging]\nstartup = false`,
    `[metrics]\nenabled = true\nport = ${metricsPort}`,
    `[ftp]\nenabled = true\nhost = "127.0.0.1"\nport = ${ftpPort}`,
    `[smtp]\nenabled = true\nhost = "127.0.0.1"\nport = ${smtpPort}`,
    `[responses.tarpit]\ndelay_ms = 0\nescalate = false`,
    ...(traces ? [`[otel]\nendpoint = "http://127.0.0.1:${collectorPort}"\nlogs = false\nmetrics = false\ntraces = true`] : []),
  ].join("\n\n");
  const configPath = join(dir, "hackerpot.toml");
  writeFileSync(configPath, config);
  const child = spawn(process.execPath, ["--import", "tsx", "src/standalone.ts", "-c", configPath], { stdio: ["ignore", "pipe", "pipe"] });
  // The service logs a line per hit; drained and discarded, as a log shipper would read it.
  let stderr = "";
  child.stdout?.resume();
  child.stderr?.on("data", (chunk: Buffer) => {
    if (stderr.length < 8192) stderr += chunk.toString();
  });
  const exited = new Promise<void>((resolve) => child.once("exit", () => resolve()));
  for (let i = 0; i < 200; i += 1) {
    const up = await new Promise<boolean>((resolve) => {
      const req = http.get({ host: "127.0.0.1", port: metricsPort, path: "/ready" }, (res) => {
        res.resume();
        resolve(res.statusCode === 200);
      });
      req.on("error", () => resolve(false));
    });
    if (up) break;
    if (child.exitCode !== null) throw new Error(`the service exited during startup:\n${stderr}`);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return {
    child,
    http: httpPort,
    metrics: metricsPort,
    ftp: ftpPort,
    smtp: smtpPort,
    stop: async () => {
      child.kill("SIGTERM");
      await Promise.race([exited, new Promise((resolve) => setTimeout(resolve, 5000))]);
      if (child.exitCode === null) child.kill("SIGKILL");
      collector?.close();
    },
  };
}

// ---- the drivers ------------------------------------------------------------

function httpRequest(agent: http.Agent, base: URL, path: string, headers: Record<string, string>): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = http.request({ agent, host: base.hostname, port: base.port, path, method: "GET", headers, timeout: REQUEST_DEADLINE_MS }, (res) => {
      res.resume();
      res.on("end", () => resolve(res.statusCode ?? 0));
      res.on("error", reject);
    });
    req.on("timeout", () => req.destroy(new Error("deadline")));
    req.on("error", reject);
    req.end();
  });
}

/** One FTP or SMTP login: connect, read the banner, try a credential, quit. */
function protocolLogin(port: number, protocol: "ftp" | "smtp"): Promise<void> {
  return new Promise((resolve, reject) => {
    const script = protocol === "ftp" ? ["USER admin", "PASS admin123", "QUIT"] : ["EHLO scanner.example", "AUTH PLAIN AGFkbWluAGFkbWluMTIz", "QUIT"];
    const socket = net.connect(port, "127.0.0.1");
    socket.setNoDelay(true);
    socket.setTimeout(REQUEST_DEADLINE_MS, () => socket.destroy(new Error("deadline")));
    let step = 0;
    let buffered = "";
    socket.on("data", (chunk: Buffer) => {
      buffered += chunk.toString("latin1");
      // One command per complete reply line (the last line of a multi-line reply has a space after the code).
      while (/^\d{3} .*\r?\n/m.test(buffered)) {
        buffered = buffered.replace(/^(?:\d{3}-.*\r?\n)*\d{3} .*\r?\n/m, "");
        if (step < script.length) socket.write(`${script[step]}\r\n`);
        step += 1;
      }
    });
    socket.on("close", () => (step > 0 ? resolve() : reject(new Error("closed before the banner"))));
    socket.on("error", reject);
  });
}

async function main(): Promise<void> {
  const options = parseArgs(process.argv.slice(2));
  const service = options.target === undefined ? await startService(options.traces) : undefined;
  const base = new URL(options.target ?? `http://127.0.0.1:${service!.http}`);
  const agent = new http.Agent({ keepAlive: true, maxSockets: options.connections });
  const byKind = new Map<Kind, Samples>(MIX.map(([kind]) => [kind, new Samples()]));
  const statuses = new Map<number, number>();
  const errorReasons = new Map<string, number>();
  let measuring = false;
  let stop = false;

  const one = async (): Promise<void> => {
    const kind = pickKind(service !== undefined);
    const started = performance.now();
    try {
      if (kind === "login") {
        const protocol = Math.random() < 0.5 ? "ftp" : "smtp";
        await protocolLogin(protocol === "ftp" ? service!.ftp : service!.smtp, protocol);
      }
      else {
        const attacker = kind !== "clean";
        const path = kind === "clean" ? pick(CLEAN_PATHS) : kind === "probe" ? pick(PROBE_PATHS) : pick(PAYLOADS);
        const headers = attacker ? { "user-agent": pick(SCANNER_AGENTS), accept: "*/*", "x-forwarded-for": attackerIp() } : { ...BROWSER, "x-forwarded-for": cleanIp() };
        const status = await httpRequest(agent, base, path, headers);
        if (measuring) statuses.set(status, (statuses.get(status) ?? 0) + 1);
        // A deliberate 5xx (the chaos action) is the honeypot answering; only the clean side must never see one.
        if (status >= 500 && kind === "clean") throw new Error(`clean request answered ${status}`);
      }
      if (measuring) byKind.get(kind)!.add(performance.now() - started);
    } catch (error) {
      if (measuring) {
        byKind.get(kind)!.errors += 1;
        const reason = (error as Error).message.slice(0, 80);
        errorReasons.set(reason, (errorReasons.get(reason) ?? 0) + 1);
      }
    }
  };
  const worker = async (): Promise<void> => {
    while (!stop) await one();
  };

  const workers = Array.from({ length: options.connections }, () => worker());
  await new Promise((resolve) => setTimeout(resolve, options.warmupS * 1000));
  measuring = true;
  const pid = service?.child.pid;
  const before = pid !== undefined ? procStats(pid) : undefined;
  let peakRss = before?.rssMb ?? 0;
  const sampler = setInterval(() => {
    const now = pid !== undefined ? procStats(pid) : undefined;
    if (now !== undefined) peakRss = Math.max(peakRss, now.rssMb);
    if (!options.json) process.stderr.write(".");
  }, 1000);
  const startedAt = performance.now();
  await new Promise((resolve) => setTimeout(resolve, options.durationS * 1000));
  measuring = false;
  const elapsedS = (performance.now() - startedAt) / 1000;
  const after = pid !== undefined ? procStats(pid) : undefined;
  clearInterval(sampler);
  stop = true;
  await Promise.all(workers);
  agent.destroy();

  let evaluation: { p50: number; p95: number; p99: number } | undefined;
  if (service) {
    const text = await new Promise<string>((resolve) => {
      http.get({ host: "127.0.0.1", port: service.metrics, path: "/metrics" }, (res) => {
        let body = "";
        res.on("data", (chunk: Buffer) => (body += chunk));
        res.on("end", () => resolve(body));
      }).on("error", () => resolve(""));
    });
    evaluation = evaluationQuantiles(text);
    await service.stop();
  }

  const total = [...byKind.values()].reduce((sum, s) => sum + s.count, 0);
  const errors = [...byKind.values()].reduce((sum, s) => sum + s.errors, 0);
  const summary = {
    machine: { cpu: os.cpus()[0]?.model ?? "unknown", cores: os.cpus().length, memoryGb: Math.round(os.totalmem() / 1024 ** 3), node: process.version, platform: `${os.platform()} ${os.release()}` },
    options: { durationS: options.durationS, connections: options.connections, traces: options.traces, target: options.target ?? "spawned service" },
    elapsedS: round(elapsedS),
    requests: total,
    throughputPerS: round(total / elapsedS),
    errorRate: total + errors === 0 ? 0 : round(errors / (total + errors), 4),
    errors: Object.fromEntries(errorReasons),
    latencyMs: Object.fromEntries([...byKind].filter(([, s]) => s.count > 0).map(([kind, s]) => [kind, { count: s.count, ...mapValues(s.quantiles(), (v) => round(v, 2)) }])),
    statuses: Object.fromEntries([...statuses].sort(([a], [b]) => a - b)),
    ...(evaluation !== undefined ? { evaluationMs: mapValues(evaluation, (v) => round(v, 3)) } : {}),
    ...(before !== undefined && after !== undefined
      ? { service: { rssStartMb: round(before.rssMb), rssEndMb: round(after.rssMb), rssPeakMb: round(peakRss), cpuPercentOfOneCore: round(((after.cpuS - before.cpuS) / elapsedS) * 100) } }
      : {}),
  };
  if (options.json) {
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    return;
  }
  process.stderr.write("\n");
  const lines = [
    "",
    `  ${summary.machine.cpu}, ${summary.machine.cores} cores, ${summary.machine.memoryGb} GB, Node ${summary.machine.node}`,
    `  ${options.connections} connections for ${round(elapsedS)} s${options.traces ? ", traces on at 5 %" : ""}`,
    "",
    `  throughput   ${summary.throughputPerS} requests/s   (${total} requests, error rate ${(summary.errorRate * 100).toFixed(2)} %)`,
    "",
    "  latency ms      count      p50      p95      p99      max",
    ...Object.entries(summary.latencyMs).map(([kind, q]) => `  ${kind.padEnd(10)} ${String(q.count).padStart(10)} ${fmt(q.p50)} ${fmt(q.p95)} ${fmt(q.p99)} ${fmt(q.max)}`),
    ...(summary.evaluationMs ? ["", `  evaluation (service histogram, bucket bounds)  p50 ≤ ${summary.evaluationMs.p50}  p95 ≤ ${summary.evaluationMs.p95}  p99 ≤ ${summary.evaluationMs.p99} ms`] : []),
    ...(summary.service ? ["", `  service RSS  ${summary.service.rssStartMb} MB at start, ${summary.service.rssPeakMb} MB peak, ${summary.service.rssEndMb} MB at end;  CPU ${summary.service.cpuPercentOfOneCore} % of one core`] : []),
    ...(Object.keys(summary.errors).length > 0 ? ["", `  errors: ${JSON.stringify(summary.errors)}`] : []),
    "",
  ];
  process.stdout.write(lines.join("\n"));
}

/** Upper bucket bounds of the p50/p95/p99 evaluation time from the service's own histogram. */
function evaluationQuantiles(text: string): { p50: number; p95: number; p99: number } | undefined {
  const buckets: Array<[number, number]> = [];
  for (const match of text.matchAll(/^hackerpot_evaluation_duration_ms_bucket\{le="([^"]+)"\} (\d+)/gm)) buckets.push([match[1] === "+Inf" ? Number.POSITIVE_INFINITY : Number(match[1]), Number(match[2])]);
  const count = buckets.at(-1)?.[1] ?? 0;
  if (count === 0) return undefined;
  const q = (p: number): number => buckets.find(([, cumulative]) => cumulative >= p * count)?.[0] ?? Number.POSITIVE_INFINITY;
  return { p50: q(0.5), p95: q(0.95), p99: q(0.99) };
}

function round(value: number, digits = 1): number {
  const scale = 10 ** digits;
  return Math.round(value * scale) / scale;
}
function fmt(value: number): string {
  return value.toFixed(2).padStart(8);
}
function mapValues<T extends Record<string, number>>(record: T, fn: (value: number) => number): T {
  return Object.fromEntries(Object.entries(record).map(([key, value]) => [key, fn(value)])) as T;
}

await main();
