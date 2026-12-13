/**
 * The command line.
 *
 * `hackerpot` with no command runs the service, which is what a container does. The other
 * commands answer questions without binding a honeypot port: what a config resolves to,
 * whether its responses work, what it would have made of an access log or of one request,
 * and which detectors it installs. `hackerpot dashboard` runs only the dashboard, as its own
 * service beside a running stack.
 *
 * The flags the service took before these commands existed (`--check`, `--replay`,
 * `--explain`, `--print-config`) still work, so a container or a script written against
 * them keeps running.
 */
import { mkdir, rename, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { buildDashboardOptions, buildDashboardSource, buildDetectors, ConfigError, configuredDecoys, createStore, loadConfig } from "./config/index.js";
import { buildMispEvent, buildMispFeed, buildStixBundle, collectObservations } from "./intel/index.js";
import { dashboardAccessLine, startDashboard } from "./dashboard/index.js";
import { DEFAULT_TRAP_PATHS } from "./detectors/index.js";
import { defaultProbeTarget, probe, type ProbeTarget } from "./healthcheck.js";
import { generateRobotsTxt } from "./robots.js";
import { readStdin, runService, SERVICE_USAGE } from "./service.js";
import type { HoneypotHit } from "./types.js";
import { PRIVACY_USAGE, STORE_USAGE, privacyCommand, storeCommand } from "./data-cli.js";
import { VERSION } from "./version.js";
import { GENESIS_HASH, rotatedOperatorLogs, verifyOperatorLog } from "./oplog.js";

const USAGE = `hackerpot ${VERSION} — a honeypot for TypeScript servers

  hackerpot serve [options]            Run the service every enabled section describes (the default)
  hackerpot dashboard [options]        Run only the dashboard, reading a running HackerPot
  hackerpot check [options]            Validate the config and serve every response action once
  hackerpot config [options]           Print the resolved configuration as JSON
  hackerpot replay <log> [--json]      What the configured detectors would make of an access log
  hackerpot explain [request] [--json] Which detectors fire on one request, and why
  hackerpot detectors [options]        List the detectors the config installs
  hackerpot robots [options]           A robots.txt disallowing the decoys and trap paths
  hackerpot oplog verify [file…]       Check the operator log's hash chain (exit 1 if broken)
  hackerpot healthcheck [options]      Probe a running service; exits 0 when it is ready
  hackerpot export --format <format>   This sensor's observations as STIX 2.1 or MISP
  hackerpot privacy <command> <ip>     Pseudonym lookup, export or erasure of one address
  hackerpot store <command>            Decrypt or re-key the file store
  hackerpot --help | --version

Every command takes -c, --config <path> (env: HACKERPOT_CONFIG).

dashboard options
  --management-url <url>   The management API to read (env: DASHBOARD_MANAGEMENT_URL).
                           Default: [dashboard] management_url, else this config's
                           own [management] listener.
  --api-key <key>          One of its api_keys (env: DASHBOARD_MANAGEMENT_API_KEY).
  --management-ca <path>   CA bundle for an https management URL (env: DASHBOARD_MANAGEMENT_CA).
  --management-cert <path> Client certificate, for a management API with client_auth
                           (env: DASHBOARD_MANAGEMENT_CERT).
  --management-cert-key <path>
                           The private key for --management-cert
                           (env: DASHBOARD_MANAGEMENT_CERT_KEY).
  --source <name>=<url>    Read several sensors as one; repeat for each. Replaces
                           [[dashboard.sources]]. Each key comes from
                           DASHBOARD_SOURCE_<NAME>_API_KEY.
  --host <address>         Bind address (env: DASHBOARD_HOST). Default 127.0.0.1.
  --port <port>            Port (env: DASHBOARD_PORT). Default 9501.
  Authentication comes from [dashboard]: username and password, or a token
  (env: DASHBOARD_USERNAME, DASHBOARD_PASSWORD, DASHBOARD_TOKEN).

explain options
  --url <path>  --method <verb>  --ip <address>

robots options
  --sitemap <url>

oplog verify options
  Files are read in the order given, oldest first. With none, the [oplog] path and
  its rotated files are read.  --json prints the result as JSON.

healthcheck options
  --url <url>       Probe this URL; ready means a 2xx answer. Default: /ready on
                    this config's [management] listener, else its [metrics]
                    listener, else a TCP connect to the honeypot port.
  --timeout <ms>    Give up after this long. Default 3000.

export options
  --format stix|misp|misp-feed   A STIX bundle, a MISP event, or a static MISP feed directory
  --min-score <n>                Only sources at or above this score. Default: [intel.export] min_score
  --out <file|dir>               Where to write. stix and misp default to stdout; misp-feed
                                 needs a directory, created if missing

${PRIVACY_USAGE}

${STORE_USAGE}

${SERVICE_USAGE.split("\n").slice(3).join("\n")}`;

/** Commands that are the service's own flags, spelled as a command. */
const SERVICE_COMMANDS: Record<string, string | undefined> = {
  serve: undefined,
  check: "--check",
  config: "--print-config",
  replay: "--replay",
  explain: "--explain",
};

/** Reads `--name value` and `--name=value`; everything else is left for the caller. */
function takeFlag(argv: string[], name: string): string | undefined {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === `--${name}`) {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("-")) throw new ConfigError(`--${name}: expects a value`);
      argv.splice(i, 2);
      return value;
    }
    if (arg.startsWith(`--${name}=`)) {
      argv.splice(i, 1);
      return arg.slice(name.length + 3);
    }
  }
  return undefined;
}

function configPathOf(argv: string[]): string | undefined {
  return takeFlag(argv, "config") ?? (() => {
    const index = argv.indexOf("-c");
    if (index === -1) return undefined;
    const value = argv[index + 1];
    if (value === undefined) throw new ConfigError("-c: expects a file path");
    argv.splice(index, 2);
    return value;
  })();
}

/**
 * Runs a command and resolves to its exit code. The service's own command resolves once it
 * is listening; the process then stays up until a signal.
 */
export async function main(argv: readonly string[]): Promise<number> {
  const [first, ...rest] = argv;
  try {
    if (first === "--version" || first === "-v") {
      process.stdout.write(`hackerpot ${VERSION}\n`);
      return 0;
    }
    if (first === "help" || ((first === "--help" || first === "-h") && rest.length === 0)) {
      process.stdout.write(USAGE);
      return 0;
    }
    if (first === "dashboard") return await dashboard(rest);
    if (first === "detectors") return detectors(rest);
    if (first === "robots") return robots(rest);
    if (first === "oplog") return oplog(rest);
    if (first === "healthcheck") return await healthcheck(rest);
    if (first === "export") return await exportIntel(rest);
    if (first === "privacy" || first === "store") {
      const args = [...rest];
      const config = loadConfig({ path: configPathOf(args) });
      return first === "privacy" ? await privacyCommand(config, args) : await storeCommand(config, args);
    }

    let serviceArgs: string[];
    if (first !== undefined && Object.hasOwn(SERVICE_COMMANDS, first)) {
      const flag = SERVICE_COMMANDS[first];
      serviceArgs = flag === undefined ? rest : [flag, ...rest];
    } else if (first === undefined || first.startsWith("-")) {
      serviceArgs = [...argv];
    } else {
      process.stderr.write(`Unknown command "${first}".\n\n${USAGE}`);
      return 1;
    }
    process.exitCode = undefined;
    await runService(serviceArgs);
    return typeof process.exitCode === "number" ? process.exitCode : 0;
  } catch (err) {
    if (err instanceof ConfigError) {
      // A bad config or bad arguments are an operator mistake, not a crash.
      process.stderr.write(`hackerpot: ${err.message}\n`);
      return 2;
    }
    throw err;
  }
}

/**
 * The dashboard as its own service. Reads a running HackerPot through its management API,
 * holding the API key here so no browser ever sees it, and serves the page with the
 * `[dashboard]` section's listener and authentication.
 */
async function dashboard(argv: string[]): Promise<number> {
  const args = [...argv];
  const configPath = configPathOf(args);
  const managementUrl = takeFlag(args, "management-url");
  const apiKey = takeFlag(args, "api-key");
  const managementCa = takeFlag(args, "management-ca");
  const managementCert = takeFlag(args, "management-cert");
  const managementKey = takeFlag(args, "management-cert-key");
  const host = takeFlag(args, "host");
  const port = takeFlag(args, "port");
  const sources: Array<{ name: string; managementUrl: string }> = [];
  for (let value = takeFlag(args, "source"); value !== undefined; value = takeFlag(args, "source")) {
    const eq = value.indexOf("=");
    if (eq <= 0 || eq === value.length - 1) throw new ConfigError(`--source: expects name=url, got "${value}"`);
    sources.push({ name: value.slice(0, eq), managementUrl: value.slice(eq + 1) });
  }
  if (args.length > 0) throw new ConfigError(`dashboard: unexpected argument "${args[0]}"`);

  const config = loadConfig({ path: configPath });
  const source = buildDashboardSource(config, {
    managementUrl,
    apiKey,
    managementCa,
    managementCert,
    managementKey,
    ...(sources.length > 0 ? { sources } : {}),
    onError: (error) => log({ kind: "dashboard-source-error", error: error instanceof Error ? error.message : String(error) }),
  });
  const options = buildDashboardOptions(config);
  if (host !== undefined) options.host = host;
  if (port !== undefined) {
    const parsed = Number(port);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65_535) throw new ConfigError(`--port: "${port}" is not a port`);
    options.port = parsed;
  }
  let server: Awaited<ReturnType<typeof startDashboard>>;
  try {
    server = await startDashboard(source, {
      ...options,
      onError: (error) => log({ kind: "dashboard-error", error: error instanceof Error ? error.message : String(error) }),
      onAccess: (event) => log(dashboardAccessLine(event)),
    });
  } catch (err) {
    // The dashboard's own refusals (no auth on a public bind, a taken port) are config errors.
    if (err instanceof Error && err.name === "DashboardConfigError") throw new ConfigError(err.message);
    throw err;
  }
  log({ kind: "startup", service: "dashboard", url: server.url, source: source.description });

  const stop = (signal: string): void => {
    log({ kind: "shutdown", signal });
    server.close().then(
      () => process.exit(0),
      () => process.exit(1),
    );
  };
  process.once("SIGTERM", () => stop("SIGTERM"));
  process.once("SIGINT", () => stop("SIGINT"));
  return 0;
}

function detectors(argv: string[]): number {
  const args = [...argv];
  const config = loadConfig({ path: configPathOf(args) });
  if (args.length > 0) throw new ConfigError(`detectors: unexpected argument "${args[0]}"`);
  const installed = buildDetectors(config);
  const shadowed = new Set(config.engine.shadowDetectors);
  for (const detector of installed) {
    process.stdout.write(`${detector.id.padEnd(26)} ${(detector.needsBody ? "body" : "headers").padEnd(8)} ${shadowed.has(detector.id) ? "shadow " : "       "}${detector.description ?? ""}\n`);
  }
  process.stdout.write(`\n${installed.length} detectors installed from ${config.source}.\n`);
  return 0;
}

function robots(argv: string[]): number {
  const args = [...argv];
  const config = loadConfig({ path: configPathOf(args) });
  const sitemap = takeFlag(args, "sitemap");
  if (args.length > 0) throw new ConfigError(`robots: unexpected argument "${args[0]}"`);
  const trap = config.detectors.trap;
  const decoys = configuredDecoys(config);
  process.stdout.write(
    generateRobotsTxt({
      decoys,
      ...(trap.enabled ? { trapPaths: trap.options.paths ?? DEFAULT_TRAP_PATHS } : {}),
      ...(sitemap !== undefined ? { sitemap } : {}),
    }),
  );
  return 0;
}

/** `hackerpot oplog verify`: whether the chain is intact, and where it broke if not. */
function oplog(argv: string[]): number {
  const args = [...argv];
  const configPath = configPathOf(args);
  const json = args.includes("--json");
  const rest = args.filter((arg) => arg !== "--json");
  const [verb, ...files] = rest;
  if (verb !== "verify") throw new ConfigError(`oplog: expected "verify", got ${verb === undefined ? "nothing" : `"${verb}"`}`);
  const unknown = files.find((file) => file.startsWith("-"));
  if (unknown !== undefined) throw new ConfigError(`oplog verify: unknown option "${unknown}"`);
  let targets = files;
  if (targets.length === 0) {
    const config = loadConfig({ path: configPath });
    if (config.oplog.path === "") throw new ConfigError("oplog verify: name a file, or set [oplog] path in the config");
    targets = [...rotatedOperatorLogs(config.oplog.path), config.oplog.path];
  }
  const result = verifyOperatorLog(targets);
  if (json) {
    process.stdout.write(`${JSON.stringify({ files: targets, ...result }, null, 2)}\n`);
  } else if (result.ok) {
    const anchored = result.anchor === undefined || result.anchor === GENESIS_HASH ? "from the first entry ever written" : `from an entry whose predecessor (${result.anchor.slice(0, 16)}…) is in a file not given`;
    process.stdout.write(`intact: ${result.entries} entr${result.entries === 1 ? "y" : "ies"} in ${targets.length} file(s), ${anchored}\nhead ${result.head ?? "(empty)"}\n`);
  } else {
    const p = result.problem!;
    process.stdout.write(`BROKEN: ${p.file} line ${p.line}: ${p.reason}\n${result.entries} entr${result.entries === 1 ? "y" : "ies"} verified before it\n`);
  }
  return result.ok ? 0 : 1;
}

/**
 * Probes a running service, for a container `HEALTHCHECK` or a script. Exit 0 ready, 1 not
 * ready or unreachable, 2 a bad config or bad arguments. The verdict line is the artifact,
 * so it goes to stdout either way.
 */
async function healthcheck(argv: string[]): Promise<number> {
  const args = [...argv];
  const configPath = configPathOf(args);
  const url = takeFlag(args, "url");
  const timeout = takeFlag(args, "timeout");
  if (args.length > 0) throw new ConfigError(`healthcheck: unexpected argument "${args[0]}"`);
  let timeoutMs = 3_000;
  if (timeout !== undefined) {
    timeoutMs = Number(timeout);
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 600_000) throw new ConfigError(`--timeout: "${timeout}" is not a whole number of milliseconds between 1 and 600000`);
  }
  // An explicit URL needs no config at all, so a broken file cannot make a probe of some
  // other service fail; without one, the config says where this deployment answers.
  const target: ProbeTarget = url !== undefined ? { kind: "http", url } : defaultProbeTarget(loadConfig({ path: configPath }));
  const result = await probe(target, timeoutMs);
  process.stdout.write(`${result.ok ? "ready" : "not ready"}: ${result.detail}\n`);
  return result.ok ? 0 : 1;
}

const EXPORT_FORMATS = ["stix", "misp", "misp-feed"] as const;

/** Writes through a temporary file, so a subscriber polling the path never reads half a file. */
async function writeAtomically(path: string, content: string): Promise<void> {
  const temporary = `${path}.${process.pid}.tmp`;
  await writeFile(temporary, content);
  await rename(temporary, path);
}

/**
 * Publishes the configured store's observations as STIX or MISP. Reads the store the way the
 * service writes it (a file store's log, Redis, Elasticsearch), so it runs beside a live
 * service; a memory-only store belongs to the running process and has nothing to give here.
 */
async function exportIntel(argv: string[]): Promise<number> {
  const args = [...argv];
  const config = loadConfig({ path: configPathOf(args) });
  const format = takeFlag(args, "format");
  const minScoreRaw = takeFlag(args, "min-score");
  const out = takeFlag(args, "out");
  if (args.length > 0) throw new ConfigError(`export: unexpected argument "${args[0]}"`);
  if (format === undefined) throw new ConfigError(`export: --format is required (${EXPORT_FORMATS.join(", ")})`);
  if (!(EXPORT_FORMATS as readonly string[]).includes(format)) throw new ConfigError(`--format: "${format}" is not one of ${EXPORT_FORMATS.join(", ")}`);
  let minScore = config.intel.export.minScore;
  if (minScoreRaw !== undefined) {
    const parsed = Number(minScoreRaw);
    if (minScoreRaw.trim() === "" || !Number.isFinite(parsed) || parsed < 0) throw new ConfigError(`--min-score: "${minScoreRaw}" is not a non-negative number`);
    minScore = parsed;
  }
  if (format === "misp-feed" && out === undefined) throw new ConfigError("export: --format misp-feed writes a directory, so --out <dir> is required");

  if (!config.store.file.enabled && !config.store.redis.enabled && !config.store.elastic.enabled) {
    process.stderr.write("note: the configured store is memory-only, so a separate process has nothing to export; configure [store.file], [store.redis] or [store.elastic]\n");
  }
  const built = createStore(config, (error) => process.stderr.write(`hackerpot: store: ${error.message}\n`));
  let hits: HoneypotHit[];
  try {
    hits = await built.store.list();
  } finally {
    await built.close();
  }
  const sources = collectObservations(hits, { minScore });
  const settings = config.intel.export;

  if (format === "misp-feed") {
    const feed = buildMispFeed(sources, settings);
    await mkdir(out!, { recursive: true });
    for (const { uuid, event } of feed.events) await writeAtomically(join(out!, `${uuid}.json`), `${JSON.stringify(event, null, 2)}\n`);
    await writeAtomically(join(out!, "hashes.csv"), feed.hashes);
    // The manifest last: a subscriber that reads it finds every event it names already written.
    await writeAtomically(join(out!, "manifest.json"), `${JSON.stringify(feed.manifest, null, 2)}\n`);
    process.stderr.write(`${sources.length} source address${sources.length === 1 ? "" : "es"} written to the MISP feed in ${out}\n`);
    return 0;
  }

  const document = format === "stix" ? buildStixBundle(sources, settings) : buildMispEvent(sources, settings);
  const text = `${JSON.stringify(document, null, 2)}\n`;
  if (out === undefined) process.stdout.write(text);
  else await writeAtomically(out, text);
  process.stderr.write(`${sources.length} source address${sources.length === 1 ? "" : "es"} exported as ${format}${out !== undefined ? ` to ${out}` : ""}\n`);
  return 0;
}

function log(event: Record<string, unknown>): void {
  console.log(JSON.stringify({ ts: new Date().toISOString(), ...event }));
}

// Re-exported for callers that want stdin handling identical to `hackerpot explain`.
export { readStdin };
