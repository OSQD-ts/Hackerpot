import { HoneypotServer } from "./adapters/server.js";
import { NotificationHub, syslogNotifySink, webhookNotifySink } from "./notify/index.js";
import type { NotifySink } from "./notify/index.js";
import { WebhookDispatcher } from "./management/index.js";
import {
  buildDetectors,
  buildHoneypotConfig,
  buildPolicy,
  policyNotices,
  createPolicyChanges,
  policyApprovalNotices,
  buildResponseActions,
  createManagementServer,
  createPortScanSentinel,
  createSmtpHoneypot,
  createSshHoneypot,
  createFtpHoneypot,
  createTelnetHoneypot,
  createSyslogSink,
  createSplunkSink,
  createKafkaSink,
  createSentinelSink,
  createChronicleSink,
  createCaseSync,
  createOtelExporter,
  createPagingSinks,
  createTracer,
  deliverySpans,
  describeConfig,
  loadConfig,
  planReload,
  ConfigError,
} from "./config/index.js";
import type { HackerpotConfig, PagingCommonConfig } from "./config/index.js";
import { MetricsListener } from "./management/index.js";
import { Readiness, storeReadinessCheck } from "./management/readiness.js";
import type { ManagementServer } from "./management/index.js";
import type { SyslogSink } from "./notify/syslog.js";
import type { SplunkHecSink } from "./notify/splunk.js";
import { KafkaClientMissingError, type KafkaSink } from "./notify/kafka.js";
import type { SentinelSink } from "./notify/sentinel.js";
import type { ChronicleSink } from "./notify/chronicle.js";
import { type CaseTicketSync, redisWebhookNonces, type WebhookNonceRedisClient } from "./triage/ticket-sync.js";
import type { OtlpExporter } from "./notify/otel.js";
import type { FinishedSpan } from "./notify/trace.js";
import type { PagingSink } from "./notify/paging.js";
import { displayUrl } from "./notify/paging.js";
import { serviceNowBaseUrl } from "./notify/servicenow.js";
import { IncidentCounters, renderReadinessMetrics, type EngineCounters, type OperationalCounters, type SinkCounters, type StoreWriteCounters } from "./management/metrics.js";
import { isRetentionSweepFailure } from "./stores/retention.js";
import { formatTextLine } from "./internal/logfmt.js";
import { ecsLogEvent } from "./notify/siem.js";
import type { IpAllowlist } from "./allowlist.js";
import type { Blocklist } from "./blocklist.js";
import { applyIocEntries, fetchIocFeed } from "./intel/index.js";
import { checkResponseActions } from "./actions/index.js";
import { HoneypotEngine } from "./core.js";
import { MemoryStore } from "./stores/index.js";
import type { ClickHouseStoreStats } from "./stores/clickhouse.js";
import { formatReplaySummary, readLogLines, replayLog } from "./replay.js";
import { formatExplanation, parseRequest } from "./explain.js";
import { CrawlerRanges, startCrawlerRangeRefresh } from "./crawler-ranges.js";
import { ServiceTokens } from "./service-tokens.js";
import { buildDashboardOptions, createOperatorLog, createOperatorLogAnchor, createTriageService } from "./config/build.js";
import { withSuppressions } from "./triage/suppressions.js";
import { createCaseService } from "./config/build.js";
import { withCaseRules } from "./triage/case-service.js";
import { managementTlsOptions, metricsTlsOptions, syslogTlsOptions } from "./config/build.js";
import { isLoopbackHost } from "./internal/tls.js";
import { AuthFailureRecorder, formatOperatorEntry, type OperatorLog, NO_OPERATOR_LOG } from "./oplog.js";
import { VERSION } from "./version.js";
import { dashboardAccessLine, engineSource, startDashboard, type DashboardServer } from "./dashboard/index.js";
import type { IntelConfig } from "./config/index.js";
import { TtlLru } from "./internal/lru.js";
import type { HoneypotHit } from "./types.js";
import { buildPseudonymizer, fileEncryption } from "./config/build.js";
import { RecordCipher } from "./stores/cipher.js";
import { SubjectRequests, checkSharedKeyId, pseudonymizingSink } from "./privacy/index.js";
import { pseudonymizeSpans } from "./privacy/sinks.js";
import { buildSensorStamp, effectiveRedisPrefix } from "./config/build.js";
import { createClusterCoordinator } from "./config/cluster.js";
import type { ClusterCoordinator, ExclusiveRunner } from "./cluster/coordinator.js";
import { BackupDrillScheduler } from "./backup-drill.js";
import { ServiceLevelCounters } from "./management/service-levels.js";
import { applySecurityConfig } from "./config/security.js";
import { SensorStatus, configHash, describeSensor, type SensorListener } from "./sensor.js";
import { changedSecretKeys, resolveConfigSecrets, SecretResolver } from "./config/secrets.js";
import type { ReloadPlan } from "./config/index.js";
import { buildReputationService, honeytokenDefaults } from "./config/build.js";
import { honeytokenAwareStore } from "./honeytokens/protocols.js";
import { describeReputation } from "./reputation/index.js";
import { createBlockPush } from "./config/blockpush.js";
import { configuredRulePacks, createDeceptionKits, type SharedDetectorState } from "./config/build.js";
import { createArchive, createHolds } from "./archive/build.js";
import type { ArchiveService } from "./archive/service.js";
import type { BlockPushService } from "./blockpush/service.js";
import { createPlaybooks, PlaybookSecrets } from "./config/playbooks.js";
import type { PlaybookRedisClient } from "./playbooks/service.js";
import type { PlaybookService } from "./playbooks/service.js";
import { createHash } from "node:crypto";
import { buildEvidenceBundle, configuredEvidenceSigner } from "./compliance-bundle.js";
import { ChangeControl, approvedChangeControl, type ChangePlan } from "./change-control/index.js";
import { AccessGrants } from "./change-control/access.js";
import { parseChangeControl } from "./config/change-control.js";
import { Section } from "./config/reader.js";
import { parseConfig } from "./config/schema.js";

/**
 * The standalone service: every listener a config file turns on, in one process. Settings
 * come from a TOML file, with environment variables overriding it for last-mile,
 * per-deployment tweaks. Reached through the command line (`hackerpot serve`, see
 * `cli.ts`); `demo/server.ts` is the tsx-driven convenience for local testing.
 */

export const SERVICE_USAGE = `hackerpot serve — the standalone honeypot service

Usage: hackerpot serve [options]

Options:
  -c, --config <path>   Load this TOML config file (env: HACKERPOT_CONFIG).
                        Without it, the first of hackerpot.toml,
                        hackerpot.config.toml, config/hackerpot.toml, or
                        /etc/hackerpot/hackerpot.toml is used; if none exist,
                        the built-in defaults apply.
      --print-config    Print the resolved configuration as JSON and exit.
                        Validates the file without binding any port.
      --check           Validate the file, then serve every enabled response
                        action once over loopback and report each one. Exits 1
                        if any action throws or reports a failure.
      --replay <file>   Run an access log (combined log format, or one JSON
                        object per line) through the configured detectors and
                        summarise what they would have done. Binds nothing.
      --json            With --replay or --explain, print JSON.
      --explain [text]  Show which detectors fire on one request, and why. Takes a
                        User-Agent, a curl command or a block of request headers,
                        as an argument or on stdin. Binds nothing, looks nothing up.
      --url <path>      With --explain, the request path and query.
      --method <verb>   With --explain, the request method.
      --ip <address>    With --explain, the client address.
  -h, --help            Show this message.

Send SIGHUP to reload detectors, responses, policy, allowlist, service tokens,
intel feeds and logging from
the config file without restarting. Listener, store, and management settings are
reported as needing a restart rather than silently ignored.
TLS certificate files are re-read on every SIGHUP and swapped in without re-binding.

Environment variables override the config file — see docs/reference/environment.md.
`;

interface Args {
  configPath: string | undefined;
  printConfig: boolean;
  check: boolean;
  replay: string | undefined;
  json: boolean;
  /** Set when --explain was given: the text, or "" to read it from stdin. */
  explain: string | undefined;
  url: string | undefined;
  method: string | undefined;
  ip: string | undefined;
  help: boolean;
}

export function parseArgs(argv: string[]): Args {
  const args: Args = { configPath: undefined, printConfig: false, check: false, replay: undefined, json: false, explain: undefined, url: undefined, method: undefined, ip: undefined, help: false };
  const flagValue = (arg: string, i: number, what: string): string => {
    const value = argv[i + 1];
    if (value === undefined || value.startsWith("-")) throw new ConfigError(`${arg}: expects ${what}`);
    return value;
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--config" || arg === "-c") {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("-")) throw new ConfigError(`${arg}: expects a file path`);
      args.configPath = value;
      i += 1;
    } else if (arg.startsWith("--config=")) {
      args.configPath = arg.slice("--config=".length);
    } else if (arg === "--print-config") {
      args.printConfig = true;
    } else if (arg === "--check") {
      args.check = true;
    } else if (arg === "--replay") {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("-")) throw new ConfigError(`${arg}: expects a log file path`);
      args.replay = value;
      i += 1;
    } else if (arg.startsWith("--replay=")) {
      args.replay = arg.slice("--replay=".length);
    } else if (arg === "--json") {
      args.json = true;
    } else if (arg === "--explain") {
      // The text is optional: without one it is read from stdin. A User-Agent never starts with "-".
      const value = argv[i + 1];
      if (value !== undefined && !value.startsWith("-")) {
        args.explain = value;
        i += 1;
      } else {
        args.explain = "";
      }
    } else if (arg === "--url" || arg === "--method" || arg === "--ip") {
      args[arg.slice(2) as "url" | "method" | "ip"] = flagValue(arg, i, "a value");
      i += 1;
    } else if (arg === "--help" || arg === "-h") {
      args.help = true;
    } else {
      throw new ConfigError(`unknown argument "${arg}" — run with --help`);
    }
  }
  return args;
}

let logFormat: "json" | "text" | "ecs" = "json";

function log(event: Record<string, unknown>): void {
  if (logFormat === "text") {
    console.log(formatTextLine(event));
  } else if (logFormat === "ecs") {
    console.log(JSON.stringify(ecsLogEvent({ ts: new Date().toISOString(), ...event })));
  } else {
    console.log(JSON.stringify({ ts: new Date().toISOString(), ...event }));
  }
}

/** The `kind: "hit"` log line for one hit. Exported for the tests that pin its fields. */
export function hitEvent(config: HackerpotConfig, hit: HoneypotHit): Record<string, unknown> {
  const event: Record<string, unknown> = {
    kind: "hit",
    id: hit.id,
    ip: hit.ip,
    method: hit.method,
    path: hit.path,
    score: hit.score,
    totalScore: hit.totalScore,
    respondedWith: hit.respondedWith,
    detectors: hit.detections.map((d) => d.detector),
    reasons: hit.detections.map((d) => d.summary),
  };
  // Which sensor caught it: written by the process, never by the request, so it is safe to key a
  // fleet-wide search on.
  if (hit.sensor !== undefined) {
    event["sensor"] = hit.sensor.id;
    if (hit.sensor.site !== undefined) event["site"] = hit.sensor.site;
    if (hit.sensor.tenant !== undefined) event["tenant"] = hit.sensor.tenant;
  }
  // Context, never evidence: what AbuseIPDB and GreyNoise said, in one short phrase.
  if (hit.reputation !== undefined) event["reputation"] = describeReputation(hit.reputation);
  if (hit.honeytoken !== undefined) event["honeytoken"] = hit.honeytoken.id;
  if (config.logging.includeHeaders) event["headers"] = hit.headers;
  if (config.logging.includeBody && hit.body !== undefined) event["body"] = hit.body;
  return event;
}

/** Why a hit is worth acting on at the edge. Ordered strongest first. */
export type VerdictReason = "proof" | "block" | "burst";

/**
 * Decides which hits earn a `verdict` line: the stable, one-shape record an edge ban
 * (fail2ban, a firewall script) can match without parsing the free-form hit line.
 *
 * - `proof`: a detection no legitimate client can produce (a replayed honeytoken, a tool
 *   naming itself, a protocol violation);
 * - `block`: the policy refused the address;
 * - `burst`: `burstHits` hits from one address within `burstWindowMs`, which is machine speed:
 *   a person typing bait addresses cannot do it, a script can. Reported once per window.
 *
 * Everything else is suspicion and stays a plain hit line, so a ban built on verdicts never
 * acts on a single curious visitor.
 */
export class VerdictTracker {
  private readonly bursts: TtlLru<number[]>;

  constructor(
    private readonly burstHits: number,
    private readonly burstWindowMs: number,
  ) {
    this.bursts = new TtlLru<number[]>(50_000, Math.max(1, burstWindowMs));
  }

  judge(hit: HoneypotHit): { reason: VerdictReason; hits?: number } | undefined {
    const at = Date.parse(hit.timestamp) || Date.now();
    const recent = (this.bursts.get(hit.ip) ?? []).filter((time) => at - time < this.burstWindowMs);
    recent.push(at);
    const burst = recent.length >= this.burstHits;
    // Reported once: the window starts over, so a long flood is one verdict per window, not one per hit.
    this.bursts.set(hit.ip, burst ? [] : recent.slice(-this.burstHits));
    if (hit.detections.some((detection) => detection.certain === true)) return { reason: "proof" };
    if (hit.respondedWith === "block") return { reason: "block" };
    if (burst) return { reason: "burst", hits: recent.length };
    return undefined;
  }

  /** Forgets one address's burst window. For erasure requests. */
  forget(ip: string): number {
    return this.bursts.delete(ip) ? 1 : 0;
  }
}

function verdictEvent(hit: HoneypotHit, verdict: { reason: VerdictReason; hits?: number }): Record<string, unknown> {
  // ip second, right after kind and before anything attacker-controlled: a filter anchored on
  // the start of the line can then never be fooled by a forged "ip" inside the path.
  return {
    kind: "verdict",
    ip: hit.ip,
    reason: verdict.reason,
    ...(verdict.hits !== undefined ? { hits: verdict.hits } : {}),
    hit: hit.id,
    rule: hit.rule,
    respondedWith: hit.respondedWith,
    detectors: hit.detections.map((d) => d.detector),
    ...(hit.sensor !== undefined ? { sensor: hit.sensor.id } : {}),
    ...(hit.sensor?.tenant !== undefined ? { tenant: hit.sensor.tenant } : {}),
  };
}

/** Adds the confidence filter to a feed URL without clobbering an existing query. */
function feedUrl(feed: string, minScore: number): string {
  if (minScore <= 0) return feed;
  const url = new URL(feed);
  url.searchParams.set("min_score", String(minScore));
  return url.toString();
}

/**
 * Polls peer /ioc.txt feeds and applies what they list to the ingest target.
 *
 * Deliberately dumb: it owns only scheduling and failure tolerance. Fetching and
 * applying live in the library, where the safety rules (allowlist first, https only,
 * body cap, entry cap, TTL) are enforced and can't be bypassed from here.
 */
class IntelPoller {
  private timer: NodeJS.Timeout | undefined;
  private stopped = false;

  constructor(
    private readonly settings: IntelConfig,
    private readonly target: Blocklist,
    /**
     * Read live, never captured: `reconfigure()` replaces the allowlist on SIGHUP,
     * and the allowlist is the rail that stops a poisoned feed blocking your own
     * monitoring. A stale reference here would quietly re-open exactly that hole.
     */
    private readonly allowlist: () => IpAllowlist,
  ) {}

  start(): void {
    // Never `void` a promise on an attacker-adjacent path: an unhandled rejection
    // terminates the process by default, which would make a hostile feed response
    // a remote kill switch. tick() already catches per feed; this is the backstop.
    this.tick().catch((err: unknown) => log({ kind: "intel-error", error: (err as Error).message }));
  }

  stop(): void {
    this.stopped = true;
    if (this.timer) clearTimeout(this.timer);
  }

  private schedule(): void {
    if (this.stopped) return;
    // ±10% jitter so a fleet polling one peer doesn't arrive in lockstep.
    const base = this.settings.refreshSeconds * 1000;
    this.timer = setTimeout(
      () => this.tick().catch((err: unknown) => log({ kind: "intel-error", error: (err as Error).message })),
      Math.round(base * (0.9 + Math.random() * 0.2)),
    );
    this.timer.unref();
  }

  private async tick(): Promise<void> {
    for (const feed of this.settings.feeds) {
      if (this.stopped) return;
      try {
        const options: Parameters<typeof fetchIocFeed>[1] = { timeoutMs: 10_000 };
        if (this.settings.apiKey) options.apiKey = this.settings.apiKey;
        const ips = await fetchIocFeed(feedUrl(feed, this.settings.minScore), options);
        const result = applyIocEntries(ips, {
          blocklist: this.target,
          allowlist: this.allowlist(),
          ttlMs: this.settings.ttlSeconds * 1000,
          maxEntries: this.settings.maxEntries,
          // An async blocklist (Redis under enforce=true) can reject; without this
          // the rejection is unhandled and Node terminates the process.
          onError: (error) => log({ kind: "intel-block-error", feed, error: error.message }),
        });
        log({ kind: "intel", feed, fetched: ips.length, ...result });
      } catch (err) {
        // A feed that is down, slow, or hostile must never take the honeypot with it.
        log({ kind: "intel-error", feed, error: (err as Error).message });
      }
    }
    this.schedule();
  }
}

/**
 * Runs the service, or one of the one-shot modes its flags select. Resolves when a one-shot
 * mode finishes, and once every listener is bound for the service itself; the process then
 * lives until a signal. Throws `ConfigError` for a bad config or bad arguments.
 */
export async function runService(argv: string[]): Promise<void> {
  const args = parseArgs(argv);
  if (args.help) {
    process.stdout.write(SERVICE_USAGE);
    return;
  }

  // As written: references in place. That is what `config` prints and what a refresh re-reads.
  let written = loadConfig({ path: args.configPath });
  logFormat = written.logging.format;

  // Deprecated keys the file still uses (config/deprecations.ts): on stderr for the commands
  // that answer a question, so stdout stays the artifact, and in the log for the service.
  const answering = args.printConfig || args.check || args.explain !== undefined || args.replay !== undefined;
  for (const deprecation of written.deprecations) {
    if (answering) process.stderr.write(`warning: ${deprecation.message}\n`);
    else log({ kind: "warning", what: "config.deprecated", key: deprecation.key, ...(deprecation.replacement !== undefined ? { replacement: deprecation.replacement } : {}), removal: deprecation.removal, detail: deprecation.message });
  }

  if (args.printConfig) {
    process.stdout.write(`${describeConfig(written)}\n`);
    // stderr, so redirecting stdout still produces a valid JSON file.
    process.stderr.write(`${describeSensor(buildSensorStamp(written), configHash(written))}\n`);
    return;
  }

  // `[change_control]`: the service runs the approved values of every protected area, so the file
  // is read again with the hold in place before anything is built from it. The answering modes
  // below (check, explain, replay) describe the file as written and are left alone.
  const serving = !(args.check || args.explain !== undefined || args.replay !== undefined);
  const changeControl = serving ? openChangeControl(written) : undefined;
  /** Reads the config file through the hold; `plan` says what was held. */
  const loadHeld = (): { config: HackerpotConfig; plan: ChangePlan | undefined } => {
    let plan: ChangePlan | undefined;
    const config = loadConfig({
      path: args.configPath,
      ...(changeControl
        ? {
            transform: (raw: Record<string, unknown>, text: string, source: string) => {
              // The file as written must be valid on its own, or a change nobody can apply would wait for approval.
              parseConfig(raw, source);
              plan = changeControl.plan(raw, text, source);
              return plan.raw;
            },
          }
        : {}),
    });
    return { config, plan };
  };
  let startHeld: string[] = [];
  if (changeControl) {
    const first = loadHeld();
    written = first.config;
    first.plan?.commit("system");
    startHeld = first.plan?.held ?? [];
    // Loud on purpose: the process is not running what its file says, and whoever restarted it
    // may believe it is.
    if (startHeld.length > 0) {
      const pending = changeControl.pending();
      log({
        kind: "warning",
        what: "change_control",
        held: startHeld,
        ...(pending !== undefined ? { change: pending.id } : {}),
        detail: `STARTED WITH THE LAST APPROVED VALUES for ${startHeld.join(", ")}, not the file's: ${pending !== undefined ? `change ${pending.id} waits for a second person (hackerpot changes approve ${pending.id})` : "the file's values were rejected"}`,
      });
    }
  }

  // Every mode below uses credentials, so references are read now; one that cannot be read is
  // a config error naming the key. The resolver is kept so a reload reuses provider logins.
  const secretResolver = new SecretResolver(written.secrets);
  const startupSecrets = await resolveConfigSecrets(written, { resolver: secretResolver });
  const config = startupSecrets.config;
  for (const warning of startupSecrets.warnings) log({ kind: "warning", detail: warning, part: "secrets" });
  // FIPS mode, before anything hashes, seals or binds: refused here with a config error when
  // the provider is not in FIPS mode (config/security.ts).
  applySecurityConfig(config);

  // A config can validate and still produce a response that breaks once a request is
  // routed to it. Serve each action once, before real traffic finds out.
  if (args.check) {
    process.stderr.write(`${describeSensor(buildSensorStamp(config), configHash(config))}\n`);
    const results = await checkResponseActions(buildResponseActions(config));
    for (const result of results) {
      const status = result.status !== undefined ? ` (${result.status})` : "";
      process.stdout.write(`${result.outcome.padEnd(6)} ${result.id}${status}${result.error ? ` — ${result.error}` : ""}\n`);
    }
    const failed = results.filter((result) => result.outcome === "failed").length;
    process.stdout.write(failed > 0 ? `\n${failed} response action(s) failed\n` : `\nall ${results.length} response actions answered\n`);
    process.exitCode = failed > 0 ? 1 : 0;
    return;
  }

  // One request, and which detectors fire on it. Offline: crawler verification gets a
  // resolver that answers nothing, so a claim reads as unverifiable rather than refuted.
  if (args.explain !== undefined) {
    const text = args.explain !== "" ? args.explain : await readStdin();
    let facts: ReturnType<typeof parseRequest>;
    try {
      facts = parseRequest(text, { url: args.url, method: args.method, ip: args.ip });
    } catch (err) {
      throw new ConfigError((err as Error).message);
    }
    const offline = { reverse: () => Promise.reject(new Error("offline")), resolveAddresses: () => Promise.reject(new Error("offline")) };
    const crawler = config.detectors["crawler-verification"];
    const offlineConfig: HackerpotConfig = { ...config, detectors: { ...config.detectors, "crawler-verification": { ...crawler, options: { ...crawler.options, resolver: offline } } } };
    const engine = new HoneypotEngine({
      detectors: buildDetectors(offlineConfig),
      responseActions: buildResponseActions(config),
      policy: buildPolicy(config),
      shadowDetectors: config.engine.shadowDetectors,
      store: new MemoryStore(),
      enricher: null,
    });
    const result = await engine.evaluate(facts);
    if (args.json) {
      const { tracker: _tracker, action: _action, ...rest } = result;
      process.stdout.write(`${JSON.stringify({ request: { method: facts.method, path: result.path, query: facts.query, headers: facts.headers, ip: facts.ip }, ...rest }, null, 2)}\n`);
    } else {
      process.stdout.write(formatExplanation(facts, result));
    }
    return;
  }

  // What the configured detectors would have made of real traffic, before any of it is
  // pointed at the honeypot. A store of its own, so a replay never writes into a live one.
  if (args.replay !== undefined) {
    const engine = new HoneypotEngine({
      detectors: buildDetectors(config),
      responseActions: buildResponseActions(config),
      policy: buildPolicy(config),
      allowlist: config.allowlist,
      activityWindowMs: config.engine.activityWindowMs,
      fingerprintWindowMs: config.engine.fingerprintWindowMs,
      detectorTimeoutMs: config.engine.detectorTimeoutMs,
      shadowDetectors: config.engine.shadowDetectors,
      store: new MemoryStore(),
      enricher: null,
    });
    // A hit log written with encryption on reads back through the same keys the store uses,
    // so replaying the store's own file works whether its lines are sealed or not.
    const encryption = fileEncryption(config);
    const cipher = encryption ? new RecordCipher(encryption) : undefined;
    const lines = readLogLines(args.replay);
    const summary = await replayLog(engine, cipher ? lines.map((line) => cipher.open(line) ?? "") : lines);
    process.stdout.write(args.json ? `${JSON.stringify(summary, null, 2)}\n` : formatReplaySummary(summary));
    return;
  }

  // The management server needs the store, and the engine needs an onHit that
  // feeds it — so the hit handler closes over a binding filled in just below.
  let management: ManagementServer | undefined;
  let metricsListener: MetricsListener | undefined;
  let syslogSink: SyslogSink | undefined;
  // The SIEM sinks. Declared here so the metrics closures below can read their counters.
  let splunkSink: SplunkHecSink | undefined;
  let kafkaSink: KafkaSink | undefined;
  let sentinelSink: SentinelSink | undefined;
  let chronicleSink: ChronicleSink | undefined;
  let otelExporter: OtlpExporter | undefined;
  /** The paging and ticketing sinks: PagerDuty, Opsgenie, ServiceNow, Jira. */
  let pagingSinks: PagingSink[] = [];
  /** Delivery counters for every configured sink, for `/metrics` and the OTLP push. */
  const sinkCounters = (): Record<string, SinkCounters> | undefined => {
    const sinks: Record<string, SinkCounters> = {};
    if (syslogSink) sinks["syslog"] = { dropped: syslogSink.droppedCount };
    if (splunkSink) sinks["splunk"] = splunkSink.stats();
    if (kafkaSink) sinks["kafka"] = kafkaSink.stats();
    if (sentinelSink) sinks["sentinel"] = sentinelSink.stats();
    if (chronicleSink) sinks["chronicle"] = chronicleSink.stats();
    if (otelExporter) sinks["otel"] = otelExporter.stats();
    for (const sink of pagingSinks) {
      const { sent, dropped, failed, queued, suppressed } = sink.stats();
      sinks[sink.id] = { sent, dropped, failed, queued, suppressed };
    }
    const traceStats = otelExporter?.traceStats();
    if (traceStats) sinks["otel_traces"] = traceStats;
    return Object.keys(sinks).length > 0 ? sinks : undefined;
  };
  /** Where incidents leave the process. Exists whether or not the management API does. */
  let notify: NotificationHub | undefined;
  // Declared here, ahead of the shutdown handler that closes it.
  let dashboard: DashboardServer | undefined;

  /**
   * The configuration currently in force. Declared here, ahead of every closure that
   * reads it, and REASSIGNED by the SIGHUP handler — the hit-logging closures must see
   * the reloaded values, not the ones present when they were created.
   *
   * They used to close over the initial `config` while the reload assigned a separate
   * binding, so only `logFormat` (a module-level `let`) actually moved. The result was
   * worse than a reload that did nothing: `[logging] format` changed while
   * `include_headers` / `include_body` silently did not, and `planReload` reported
   * `applied: ["logging"], requiresRestart: []` — telling the operator the whole section
   * took. Silently ignoring a changed setting is the exact failure `config/reload.ts` is
   * written to prevent.
   */
  let running: HackerpotConfig = config;
  // Rebuilt when a reload changes the burst settings; a verdict needs the running config.
  let verdicts = new VerdictTracker(config.logging.burstHits, config.logging.burstWindowMs);
  const logVerdict = (hit: HoneypotHit): void => {
    if (!running.logging.verdicts) return;
    const verdict = verdicts.judge(hit);
    if (verdict) log(verdictEvent(hit, verdict));
  };

  // A registered token used: its own line, naming where it was planted and the fingerprint,
  // never the material, so an alert rule can match on `kind` alone.
  const logHoneytoken = (hit: HoneypotHit): void => {
    if (hit.honeytoken === undefined) return;
    const t = hit.honeytoken;
    log({ kind: "honeytoken", ip: hit.ip, token: t.id, tokenKind: t.kind, fingerprint: t.fingerprint, location: t.location, ...(t.owner !== undefined ? { owner: t.owner } : {}), hit: hit.id, detail: `token planted in ${t.location} was used from ${hit.ip}` });
  };

  // Who this sensor is, and the counters `GET /sensor` reports. Counted here, on the one path
  // every hit takes, so HTTP and protocol hits are counted alike.
  const sensorStatus = new SensorStatus({ stamp: buildSensorStamp(config), config });
  /** Filled in once everything is bound, so `/sensor` lists what is actually listening. */
  let listeners: SensorListener[] = [];

  // Shared by every detector set this process builds, so a SIGHUP rebuild keeps the ranges fetched so far.
  const crawlerRanges = new CrawlerRanges();
  // Deception kits: the store's active set, read now so the first detector set already serves
  // their routes. A kit that does not load is refused, logged and left out; it never stops the start.
  const kits = createDeceptionKits(config, { onEvent: (event) => log(event) });
  const kitStart = kits?.reload("system");
  const shared: SharedDetectorState = { crawlerRanges, ...(kits ? { kits } : {}) };

  // Filled in once the operator log exists, below; a sweep can only run after startup.
  let sweepLog: OperatorLog | undefined;
  // Who runs the once-only jobs when several replicas share [store.redis]. Built once the store's
  // connection exists, just below; the store's sweep timer reads it through this binding, and its
  // first tick is minutes away. Until then (and without [cluster]) every job runs here.
  let cluster: ClusterCoordinator | undefined;
  const exclusive: ExclusiveRunner = (job) => (cluster ? cluster.runExclusive(job) : job({ fence: 0, valid: () => true }));
  // Block push, when [blockpush] is on: told about every recorded hit, built once the operator
  // log and the engine exist. `observe` is synchronous and never throws.
  let blockPush: BlockPushService | undefined;
  // Response playbooks, when [playbooks] is on: told about every recorded hit like block push,
  // built once the parts their steps call exist. `observe` is synchronous and never throws.
  let playbooks: PlaybookService | undefined;
  // Failures the engine and the store report through callbacks, counted so `/metrics` can
  // carry them: a store that rejects every write otherwise shows only as log lines.
  const failures = { store: 0, retentionSweeps: 0 };
  // Alert delivery and management request durations, for the service-level indicators
  // (docs/operations/slo.md). Shared by the webhooks, the paging sinks and the management API.
  const serviceLevels = new ServiceLevelCounters();
  const countStoreError = (error: unknown): void => {
    if (isRetentionSweepFailure(error)) failures.retentionSweeps += 1;
    else failures.store += 1;
  };
  // Legal holds, when [holds] is on: built before the store, whose retention and erasure consult
  // them. The operator log, the cases and the archive tier are read through bindings when a hold
  // changes: they are created further down.
  let archive: ArchiveService | undefined;
  let caseLookup: ((id: string) => Promise<{ incidents: string[]; ips: string[]; actors: string[] } | undefined>) | undefined;
  const holds = createHolds(config, {
    pseudonymizer: buildPseudonymizer(config),
    operatorLog: { record: (action) => oplog.record(action) },
    caseMembers: (id) => (caseLookup ? caseLookup(id) : Promise.resolve(undefined)),
    onChange: ({ kind, hold }) => {
      log({ kind: "hold", action: kind, id: hold.id, by: kind === "set" ? hold.by : hold.liftedBy });
      void archive?.syncLegalHolds();
    },
  });

  const built = buildHoneypotConfig(
    config,
    (hit) => {
      sensorStatus.recordHit(hit);
      log(hitEvent(running, hit));
      logHoneytoken(hit);
      logVerdict(hit);
      blockPush?.observe(hit);
      playbooks?.observe(hit);
      // One publish reaches every sink: the management feed and its counters, webhooks, and
      // syslog. Declared below and filled in before any listener binds — the store this
      // closure needs has to exist before the thing that consumes it can be constructed.
      notify?.publish(hit);
    },
    // Neither a failing firewall call nor an unreachable store may break the
    // honeypot's own response, so both are reported here rather than thrown —
    // each under its own kind, so the log points at the right thing.
    (error, source) => {
      if (source === "store") countStoreError(error);
      log({ kind: `${source}-error`, error: error.message });
    },
    shared,
    // What a retention sweep removed, so an operator can see the retention promise being kept.
    // Also in the operator log, so the evidence that retention ran sits in the tamper-evident
    // record `hackerpot report compliance` reads, not only in a log somebody may rotate away.
    {
      onSweep: (sweep) => {
        log({ kind: "retention", store: sweep.store, removedHits: sweep.removedHits, removedScores: sweep.removedScores, cutoff: sweep.cutoff });
        sweepLog?.record({ actor: "system", action: "retention.sweep", target: sweep.store, detail: { removedHits: sweep.removedHits, removedScores: sweep.removedScores, cutoff: sweep.cutoff } });
      },
      exclusive,
      ...(holds ? { holds } : {}),
      // The archive tier, through a binding: it is built once the store exists.
      ...(config.archive.enabled ? { retainArchive: (segment: string) => archive?.retain(segment) ?? true, onArchived: (segment: string) => archive?.enqueue(segment) } : {}),
    },
  );
  // A lease on the store's own connection. Leadership changes are logged and written to the
  // operator log, so "which replica swept, resolved, summarised" has an answer later.
  cluster = createClusterCoordinator(config, built.redis, {
    keyPrefix: effectiveRedisPrefix(config),
    onChange: (leader, detail) => {
      log({ kind: "cluster-leader", replica: cluster?.replicaId, leader, reason: detail.reason, fence: detail.fence });
      sweepLog?.record({ actor: "system", action: leader ? "cluster.lease-acquired" : "cluster.lease-lost", target: cluster?.replicaId ?? "", detail: { reason: detail.reason, fence: detail.fence } });
    },
    onError: (error) => log({ kind: "cluster-error", error: error.message }),
  });

  // A swallowed failure is the invisible kind: a store that rejects every write, or
  // a detector throwing on every request, leaves the honeypot looking healthy while
  // recording nothing. The library defaults to swallowing (safe); this makes it
  // visible. Deliberately not a config option — there is no deployment that wants
  // these silent.
  built.config.onError = (error, context) => {
    if (context.source === "store") countStoreError(error);
    log({ kind: "engine-error", source: context.source, error: error instanceof Error ? error.message : String(error) });
  };
  // What a shadowed detector would have done, reported on its own kind so it is easy to
  // compare against the live hits before promoting the detector.
  built.config.onShadow = (event) =>
    log({ kind: "shadow", ip: event.ip, method: event.method, path: event.path, detectors: event.detections.map((d) => d.detector), alsoHit: event.alsoHit });
  // Incident triage. Built before the engine, because the store the engine records into is
  // wrapped so suppressions mark each hit as it is recorded. The operator log is read through
  // a binding when an entry is written, never captured here: it is created further down.
  const triage = createTriageService(config, {
    redis: built.redis,
    exclusive,
    operatorLog: { record: (action) => oplog.record(action) },
    onError: (error) => log({ kind: "triage-error", error: error.message }),
  });
  // Explicit cases over the same store. The paging sinks are read through a binding when a
  // breach is escalated: they are created further down. With [cluster] only the leader checks
  // targets and escalates; the others keep their gauges. Without it this replica always leads.
  // Ticket sync is told about every case change through a binding, because it is built over the
  // case service just below; with [cluster] only the leader polls the ticketing systems, and
  // inbound delivery nonces are kept in Redis so a replay is taken once by the whole cluster.
  let caseSync: CaseTicketSync | undefined;
  const cases = createCaseService(config, triage?.service, {
    operatorLog: { record: (action) => oplog.record(action) },
    onError: (error) => log({ kind: "cases-error", error: error.message }),
    pagingSinks: () => pagingSinks,
    isLeader: () => cluster?.isLeader() ?? true,
    onChange: () => (caseSync ? (record, change) => caseSync?.caseChanged(record, change) : undefined),
  });
  caseSync = createCaseSync(config, cases, {
    operatorLog: { record: (action) => oplog.record(action) },
    onError: (error) => log({ kind: "cases-sync-error", error: error.message }),
    isLeader: () => cluster?.isLeader() ?? true,
    ...(cluster.coordinated && built.redis ? { sharedNonces: redisWebhookNonces(built.redis as unknown as WebhookNonceRedisClient, effectiveRedisPrefix(config)) } : {}),
  });
  if (cases) {
    caseLookup = async (id) => {
      let file: Awaited<ReturnType<typeof cases.get>>;
      try {
        file = await cases.get(id);
      } catch {
        return undefined;
      }
      return {
        incidents: [...file.incidents],
        ips: file.cases.filter((member) => member.startsWith("ip:")).map((member) => member.slice(3)),
        actors: file.cases.filter((member) => member.startsWith("actor:")).map((member) => member.slice(6)),
      };
    };
  }
  /**
   * What every recording path writes to: the hit store, with suppressions applied when triage is
   * on, and each recorded hit queued for the assignment rules when cases are.
   */
  const suppressedStore = triage ? withSuppressions(built.store, triage.service) : built.store;
  const recordStore = cases && cases.rules.length > 0 ? withCaseRules(suppressedStore, cases) : suppressedStore;
  built.config.store = recordStore;
  if (triage) await triage.service.start();
  if (cases) await cases.start();
  // Loads an optional client package (`pg`) and starts connecting; only a missing package fails
  // here. A database that is down is reported and retried while hits queue up to the ceiling.
  await built.start?.();
  caseSync?.start();
  // Spans, when `[otel] traces` is on. Built ahead of the server so the engine records from the
  // first request; the exporter is created further down and read only when a span is kept.
  // With `[privacy] scope` including "sinks", the collector gets tokens, as every other sink does;
  // the pseudonymiser is built further down, and the hook is read only when a span is kept.
  let spanPrivacy = (spans: FinishedSpan[]): FinishedSpan[] => spans;
  const tracer = createTracer(config, (spans) => otelExporter?.exportSpans(spanPrivacy(spans)));
  if (tracer) built.config.tracer = tracer;
  // Third-party reputation: asked after a hit is recorded, never on the request path. What it
  // says about itself (a quota spent, a quota renewed) is a notice, like any degraded component.
  const reputation = buildReputationService(config, {
    onError: (error, provider) => log({ kind: "reputation-error", provider, error: error.message }),
    onNotice: (message) => server.engine.warn(message),
  });
  if (reputation) built.config.reputation = reputation;
  const server = new HoneypotServer(built.config);

  // Anything the engine announces about itself: a risky setting, an allowlist entry that
  // matches nothing, a part replaced on SIGHUP. Subscribed before anything can raise one.
  // A refused request is not an incident, so without this a block's effect never showed in
  // the log. Sampled by the engine to one line a minute per address.
  server.engine.on("refused", (event) => {
    if (running.logging.refusals) log({ kind: "refused", ip: event.ip, count: event.count, reason: "blocked" });
  });
  server.engine.on("warning", (notice) => log({ kind: "warning", detail: notice.message, ...(notice.change ? { part: notice.change.part, by: notice.change.by } : {}) }));

  // What the engine counts, plus what the sinks count, so a sink's drops show on /metrics.
  // The bindings read here (`fileOplog`, `topLevelWebhooks`, `management`) are declared below and
  // read only when a scrape or push asks, by which time they exist.
  const operationalCounters = (): OperationalCounters => ({
    build: { version: VERSION, configHash: sensorStatus.configHash, sensor: sensorStatus.stamp.id, site: sensorStatus.stamp.site ?? "" },
    storeErrors: failures.store,
    retentionSweepFailures: failures.retentionSweeps,
    ...(built.postgres || built.clickhouse
      ? {
          storeWrites: {
            ...(built.postgres ? { postgres: built.postgres.stats() } : {}),
            ...(built.clickhouse ? { clickhouse: clickhouseWrites(built.clickhouse.stats()) } : {}),
          },
        }
      : {}),
    ...(cluster?.coordinated ? { cluster: { ...cluster.stats(), pagingFallbacks: pagingSinks.reduce((sum, sink) => sum + sink.stats().sharedFallbacks, 0) } } : {}),
    ...(fileOplog ? { oplogWriteErrors: fileOplog.writeErrors } : {}),
    ...(oplogAnchor ? { oplogAnchors: oplogAnchor.counters } : {}),
    ...(backupDrills ? { backupDrill: backupDrills.counters() } : {}),
    serviceLevels: serviceLevels.snapshot(),
    webhookDropped: {
      ...(topLevelWebhooks ? { webhooks: topLevelWebhooks.droppedCount } : {}),
      ...(management ? { management: management.webhookDropped } : {}),
    },
    ...(notify ? { notifySuppressed: notify.suppressedCounts() } : {}),
    ...(dashboard ? { dashboardRefusals: dashboard.refusalCounts() } : {}),
    ...(changeControl ? { changeControl: changeControl.stats() } : {}),
    ...(accessGrants ? { access: accessGrants.stats() } : {}),
    ...(kits ? { kits: kits.counters() } : {}),
  });
  const engineCounters = (): EngineCounters => ({ ...server.engine.counters(), sinks: sinkCounters(), operational: operationalCounters() });

  // Built before the management server, which shares its fan-out: one publish per incident,
  // reaching the live feed, the counters and every other sink alike.
  notify = new NotificationHub({
    onError: (sink, error) => log({ kind: "notify-error", sink, error: error instanceof Error ? error.message : String(error) }),
  });

  // The operator log. Forwarding reaches sinks built below through bindings read when an
  // entry is written, never captured here, so the first entry after startup finds them all.
  let topLevelWebhooks: WebhookDispatcher | undefined;
  const fileOplog = createOperatorLog(
    config,
    (error) => log({ kind: "oplog-error", error: error.message }),
    (entry) => {
      if (running.oplog.syslog) syslogSink?.sendMessage(formatOperatorEntry(entry, running.syslog.format, VERSION), entry.ts);
      // `[oplog] ship`: the SIEM sinks too, each entry whole with its hash and link, so the
      // collector holds a copy of the chain the host cannot rewrite.
      if (running.oplog.ship) {
        splunkSink?.sendOperatorEntry(entry);
        kafkaSink?.sendOperatorEntry(entry);
        sentinelSink?.sendOperatorEntry(entry);
        chronicleSink?.sendOperatorEntry(entry);
      }
      management?.forwardOperatorEntry(entry);
      topLevelWebhooks?.operation(entry);
    },
  );
  const oplog: OperatorLog = fileOplog ?? NO_OPERATOR_LOG;
  sweepLog = oplog;
  changeControl?.attachOperatorLog(oplog);
  // `[access]`: time-limited elevation on the management API. Read before the API listens, so a
  // grant made before a restart is honoured (and expires) from the first request.
  const accessGrants = config.access.enabled && config.management.enabled
    ? new AccessGrants({
        statePath: config.access.statePath,
        maxDurationMs: config.access.maxDurationSeconds * 1000,
        requestTtlMs: config.access.requestTtlSeconds * 1000,
        operatorLog: oplog,
        onError: (error) => log({ kind: "access-error", error: error.message }),
      })
    : undefined;
  if (config.access.enabled && !config.management.enabled) log({ kind: "warning", what: "access", detail: "[access] is on, but [management] is off: there is no API to request or use a grant on" });
  // `[oplog.anchor]`: the chain head time-stamped by an outside authority, on a timer. Started
  // with the other background work below, once everything is listening.
  const oplogAnchor = fileOplog
    ? createOperatorLogAnchor(config, fileOplog, {
        onAnchor: (record) => log({ kind: "oplog-anchor", seq: record.seq, head: record.head, genTime: record.genTime }),
        onError: (error) => log({ kind: "oplog-anchor-error", error: error.message }),
      })
    : undefined;
  // `[backup.drill]`: restore drills on a timer, on the leader only. Started with the other
  // background work below; each result goes to the operator log and /metrics.
  const backupDrills = config.backup.drill.enabled
    ? new BackupDrillScheduler(config, {
        exclusive,
        operatorLog: oplog,
        onResult: (result) =>
          log({ kind: "backup-drill", ok: result.ok, bundle: result.bundle, backupAgeSeconds: result.backupAgeSeconds, restoreSeconds: result.restoreSeconds, readySeconds: result.readySeconds, failed: result.checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`) }),
        onError: (error) => log({ kind: "backup-drill-error", error: error.message }),
      })
    : undefined;
  // Refused dashboard sign-ins and controls come from whoever reaches the page, so they are
  // bounded the way refused management keys are: ten a minute in full, then a summary.
  const dashboardRefusals = new AuthFailureRecorder(oplog);
  /** Keys past their date are refused; keys close to it are about to be. Said at startup and on every reload. */
  const reportKeyExpiry = (actor: string): void => {
    if (!management) return;
    const expired = management.expiredKeys();
    const soon = management.keysExpiringSoon(7 * 86_400_000);
    if (expired.length > 0) {
      log({ kind: "warning", what: "management.keys", detail: `expired management keys are refused: ${expired.join(", ")}` });
      oplog.record({ actor, action: "keys.expired", target: "management.keys", detail: { keys: expired } });
    }
    if (soon.length > 0) log({ kind: "warning", what: "management.keys", detail: `management keys expiring within 7 days: ${soon.join(", ")}` });
  };

  // What `/ready` answers, on the management API and the metrics listener alike. The config
  // check is trivially true here: a config that failed to load never reaches this line, so
  // its presence says "this process is running the file it was given". Listener checks are
  // added as each listener is created, and read `address()` live, so a listener that closes
  // fails its check without anybody having to remember to say so.
  const readiness = new Readiness();
  readiness.add({ name: "config", check: () => true });
  readiness.add({ name: "listener:http", check: () => server.address() !== null });
  readiness.add(storeReadinessCheck(built.store));

  // Data-subject requests: every store and every piece of in-memory state that can hold an
  // address. The event names the token, never the address, when pseudonymisation is on.
  // Built from the config even when no persisting store was wrapped: sinks in scope still need
  // it, and a memory-only deployment's privacy events still name tokens.
  const pseudonymizer = built.privacy?.pseudonymizer ?? buildPseudonymizer(config);
  if (pseudonymizer && !built.privacy && !config.privacy.scope.includes("sinks")) {
    server.engine.warn("[privacy] pseudonymize is on, but no file, Redis, Elasticsearch or Postgres store is configured, so nothing is persisted and there is nothing to pseudonymise; add \"sinks\" to scope to cover syslog and webhooks");
  }
  const sinksPseudonymized = pseudonymizer !== undefined && config.privacy.scope.includes("sinks");
  if (sinksPseudonymized) spanPrivacy = (spans) => pseudonymizeSpans(spans, pseudonymizer);
  const subjects = new SubjectRequests({
    store: built.store,
    pseudonymizer,
    holds,
    forget: [(ip) => server.engine.forgetAddress(ip), (ip) => ({ verdicts: verdicts.forget(ip) }), (ip) => ({ reputation: reputation?.forget(ip) ?? 0 })],
    // Cases name addresses too (an implicit `ip:` member, a rule-made title), so an erasure
    // reaches them through the same notes hook as triage.
    triage: triage && cases ? { exportSubject: (forms: readonly string[]) => triage.service.exportSubject(forms), eraseSubject: async (forms: readonly string[]) => {
      const notes = await triage.service.eraseSubject(forms);
      const files = await cases.eraseSubject(forms);
      const errors = [...(notes.errors ?? []), ...(files.errors ?? [])];
      return { ...notes, removed: notes.removed + files.removed, ...(errors.length > 0 ? { errors } : {}) };
    } } : triage?.service,
    onPrivacyAction: (event) => {
      log({ kind: "privacy", action: event.action, subject: event.subject, pseudonymized: event.pseudonymized, by: event.by, records: event.records, errors: event.errors, ...(event.tenants !== undefined ? { tenants: event.tenants } : {}) });
      // The subject is already the token when pseudonymising, so the operator log never keeps
      // an erased address in clear.
      oplog.record({
        actor: event.by,
        action: `privacy.${event.action}`,
        target: event.subject,
        detail: { pseudonymized: event.pseudonymized, records: event.records, errors: event.errors.length, ...(event.tenants !== undefined ? { tenants: event.tenants } : {}) },
        outcome: event.errors.length > 0 ? "failed" : "ok",
      });
    },
  });

  // Live gauges the store cannot supply — current block count and tracked IPs.
  management = createManagementServer(config, built.store, (error) => log({ kind: "management-error", error: error.message }), async () => ({
    active_blocks: (await server.engine.blocklist.size?.()) ?? 0,
    tracked_ips: server.engine.registry.size,
  }), () => server.engine.detectorFailures, notify.broker, engineCounters, fileOplog, readiness, {
    privacy: subjects,
    ...(built.privacy ? { revealAddress: (value: string) => built.privacy?.store.reveal(value) } : {}),
    ...(sinksPseudonymized ? { outgoing: (incident: HoneypotHit) => pseudonymizer.hit(incident) } : {}),
  }, () =>
    sensorStatus.summary({
      listeners,
      stores: storeKinds(config),
      // Every place this process drops rather than queues, together: one number to alert on.
      drops: (syslogSink?.droppedCount ?? 0) + (management?.streamDropped ?? 0) + (webhookDispatcher?.droppedCount ?? 0),
    }), triage?.service, tracer, {
      ...(built.honeytokens ? { honeytokens: { registry: built.honeytokens, defaults: honeytokenDefaults(config), operatorLog: oplog } } : {}),
      ...(cases ? { cases } : {}),
      ...(caseSync ? { caseSync } : {}),
      serviceLevels,
    });
  // Controlled policy changes: every applied policy becomes a version, with four-eyes approval
  // and a shadow comparison when [policy.change] asks for them. Built here, once the engine and
  // the management server exist, and settled (`start`) before any listener takes traffic.
  const policyChanges = createPolicyChanges(config, {
    apply: (policy, by) => void server.engine.reconfigure({ policy }, { by }),
    hits: server.engine,
    operatorLog: oplog,
    onNotice: (message) => server.engine.warn(message),
    onError: (error) => log({ kind: "policy-history-error", error: error.message }),
    redis: built.redis,
  });
  management?.usePolicyChanges(policyChanges);
  management?.useChangeControl({
    changeControl,
    accessGrants,
    // What runs, credentials redacted the way `hackerpot config` redacts them, for `config diff --live`.
    effectiveConfig: () => {
      const pending = changeControl?.pending();
      return {
        config: JSON.parse(describeConfig(running)) as Record<string, unknown>,
        configHash: sensorStatus.configHash,
        source: running.source,
        changeControl: {
          enabled: changeControl !== undefined,
          areas: changeControl?.areas ?? [],
          ...(pending !== undefined ? { pending: { id: pending.id, areas: pending.areas, proposedAt: pending.proposedAt } } : {}),
        },
      };
    },
  });

  // The auditor evidence bundle on GET /compliance/evidence. The signing key is read now, so a
  // key that cannot be read stops the start rather than the first audit request; everything
  // else is read per request from the config running then, so a reloaded key list is current.
  if (management !== undefined && config.compliance.serve) {
    const signer = configuredEvidenceSigner(config)!;
    management.useEvidence(async (request) => {
      const current = running;
      const hits = await built.store.list();
      const bundle = await buildEvidenceBundle(current, {
        framework: request.framework,
        from: request.from,
        to: request.to,
        signer,
        policyVersions: await policyChanges.versions(current.policyChange.history.maxVersions),
        oldestRecords: [{ store: "served", oldest: hits[0]?.timestamp, source: "the stores as this process reads them" }],
        // As this process holds them, so a state write that failed does not hide a decision.
        ...(holds ? { holds: holds.list() } : {}),
        ...(changeControl ? { changes: changeControl.list() } : {}),
        ...(accessGrants ? { grants: accessGrants.list() } : {}),
      });
      oplog.record({ actor: request.actor, action: "compliance.evidence", target: request.framework, detail: { from: request.from, to: request.to, sha256: bundle.sha256, controls: { pass: bundle.index.controls.pass, fail: bundle.index.controls.fail } } });
      return bundle;
    });
  }
  // Kits, once the registry, the operator log and the engine exist: tokens planted, start-up
  // refusals recorded, and a change (an activation through the API, a SIGHUP) rebuilds the
  // detectors so the new routes and tokens are live on the next request.
  if (kits) {
    kits.attach({
      registry: built.honeytokens,
      operatorLog: oplog,
      onChange: (layer) => {
        server.engine.reconfigure({ detectors: buildDetectors(running, shared) }, { by: "kits" });
        // ssh2 fixed the identification string when the listener was built.
        if (ssh && layer.sshIdent !== startSshIdent) log({ kind: "reload-requires-restart", key: "kits.ssh.ident", reason: "the SSH listener's identification string is fixed when it is built", note: "not applied; restart to change this" });
      },
    });
    for (const refused of kitStart?.refused ?? []) oplog.record({ actor: "system", action: "kit.load", target: refused.kit, outcome: "failed", detail: { error: refused.error.slice(0, 500) } });
    management?.useKits(kits);
  }

  // Pushing proven attackers to the operator's own defences. Built after the operator log (every
  // push and removal is recorded there) and the engine (whose allowlist is never pushed); the
  // state file is read before any hit can arrive, so entries pushed before a restart still expire.
  const builtBlockPush = createBlockPush(config, {
    operatorLog: oplog,
    isAllowlisted: (ip) => server.engine.isAllowlisted(ip),
    crawlerRanges,
    onError: (error, connector) => log({ kind: "blockpush-error", ...(connector !== undefined ? { connector } : {}), error: error.message }),
    onEvent: (event) => log(event),
  });
  // Legal holds over the management API, and the archive tier: built after the store (whose file
  // store says which segments are held) and the operator log. A bucket that cannot be read at
  // startup is reported, never fatal: the scan retries it.
  archive = createArchive(config, {
    holds,
    ...(built.file ? { localHeld: (segment: string) => built.file!.segmentHeld(segment) } : {}),
    operatorLog: oplog,
    onError: (error) => log({ kind: "archive-error", error: error.message }),
    onEvent: (event) => log(event),
  });
  if (archive) {
    if (config.store.file.key === "" && config.store.file.keyFile === "" && config.store.file.kms === "") {
      log({ kind: "warning", what: "archive.plain", detail: "[store.file] has no key, so archived objects are compressed but not encrypted; anyone who can read the bucket reads the hits" });
    }
    await archive.start();
  }
  management?.useHolds(holds, archive ? () => archive!.metricsText() : undefined);
  const holdsTimer = holds ? setInterval(() => {
    try {
      holds.refresh();
    } catch (err) {
      log({ kind: "holds-error", error: (err as Error).message });
    }
  }, 30_000) : undefined;
  holdsTimer?.unref?.();
  if (holds && config.store.elastic.enabled && config.store.elastic.ilm && config.store.elastic.retentionSeconds > 0) {
    log({ kind: "warning", what: "holds.elastic_ilm", detail: "[store.elastic] ilm deletes whole indices and cannot skip held documents; legal holds are not honoured by Elasticsearch retention in this mode" });
  }

  if (builtBlockPush) {
    await builtBlockPush.service.start();
    blockPush = builtBlockPush.service;
    management?.useBlockPush(builtBlockPush.service, builtBlockPush.edl);
    if (config.blockpush.statePath === "") log({ kind: "warning", what: "blockpush.state_path", detail: "block push keeps its lists in memory only: entries pushed before a restart are not removed when they expire; set [blockpush] state_path" });
    const onScore = builtBlockPush.service.connectors().filter((connector) => !connector.requireProof).map((connector) => connector.id);
    if (onScore.length > 0) log({ kind: "warning", what: "blockpush.require_proof", detail: `require_proof is off for ${onScore.join(", ")}: addresses are pushed to your edge on score alone, and scores are sums of guesses` });
  }

  // Response playbooks. Built after block push, the cases and the operator log (every run and step
  // is recorded there); the paging sinks are read through a binding when a step pages, since they
  // are created further down. With [cluster], runs and the trigger queue live in Redis and only
  // the lease holder starts and advances them; started once the lease campaign is. Webhook
  // secrets written as references are read here with the config's providers, and again with
  // every SIGHUP and secrets refresh; one that cannot be read at startup is a config error.
  const playbookSecrets = new PlaybookSecrets(secretResolver.providers);
  playbooks = createPlaybooks(config, {
    secrets: playbookSecrets,
    operatorLog: oplog,
    isLeader: () => cluster?.isLeader() ?? true,
    cases,
    triage: triage?.service,
    blockPush: () => blockPush,
    pagingSinks: () => pagingSinks,
    reputation,
    ...(sinksPseudonymized ? { outgoingAddress: (ip: string) => pseudonymizer.pseudonym(ip) } : {}),
    ...(cluster.coordinated && built.redis ? { shared: { client: built.redis as unknown as PlaybookRedisClient, keyPrefix: effectiveRedisPrefix(config) } } : {}),
    onError: (error) => log({ kind: "playbook-error", error: error.message }),
    onEvent: (event) => log(event),
  });
  if (playbooks) {
    await playbookSecrets.load(playbooks.playbooks);
    management?.usePlaybooks(playbooks);
    if (config.playbooks.statePath === "" && !cluster.coordinated) log({ kind: "warning", what: "playbooks.state_path", detail: "playbook runs are kept in memory only: a restart forgets runs waiting for approval or a wait step; set [playbooks] state_path" });
  }

  // Replicas sharing a Redis must share the key; say so now rather than let scores split quietly.
  if (pseudonymizer && built.redis) {
    const redis = built.redis;
    void checkSharedKeyId(redis, effectiveRedisPrefix(config), pseudonymizer.keyId)
      .then((warning) => {
        if (warning) server.engine.warn(warning);
      })
      .catch(() => undefined);
  }

  // Scraping without the management API: counters only, nothing captured, no key to hold.
  if (config.metrics.enabled) {
    const metricsTls = metricsTlsOptions(config);
    metricsListener = new MetricsListener({
      ...(metricsTls ? { tls: metricsTls } : {}),
      host: config.metrics.host,
      port: config.metrics.port,
      path: config.metrics.path,
      allowedClients: config.metrics.allowedClients,
      broker: notify.broker,
      gauges: async () => ({ active_blocks: (await server.engine.blocklist.size?.()) ?? 0, tracked_ips: server.engine.registry.size }),
      engineCounters,
      readiness,
      onError: (error) => log({ kind: "metrics-error", error: error.message }),
    });
  }

  // Anomalies go to the log and to every webhook that accepts them.
  server.engine.audit?.start(config.audit.intervalSeconds * 1000, (anomaly) => {
    log({ kind: "anomaly", id: anomaly.id, severity: anomaly.severity, summary: anomaly.summary, value: anomaly.value, baseline: anomaly.baseline, ...(anomaly.details ?? {}) });
    management?.announce(anomaly);
    notify?.announce(anomaly);
  });

  const crawler = config.detectors["crawler-verification"];
  const stopRangeRefresh =
    crawler.enabled && crawler.publishedRanges
      ? startCrawlerRangeRefresh(crawlerRanges, {
          intervalMs: crawler.rangesRefreshHours * 3_600_000,
          onRefresh: (result) => {
            for (const failure of result.failed) log({ kind: "crawler-ranges-error", crawler: failure.id, error: failure.reason, note: "previous ranges kept" });
            if (result.updated.length > 0) log({ kind: "crawler-ranges", updated: result.updated });
          },
        })
      : undefined;
  // Read through the engine on every call, never captured: `reconfigure()` replaces the
  // allowlist on SIGHUP, and these listeners are not rebuilt on reload — a captured
  // instance would keep exempting yesterday's set.
  const isAllowlisted = (ip: string): boolean => server.engine.isAllowlisted(ip);

  const sentinel = createPortScanSentinel(
    config,
    (event) => log({ kind: event.isScan ? "port-scan" : "port-touch", ip: event.ip, port: event.port, portsTouched: event.portsTouched, banner: event.banner }),
    isAllowlisted,
  );

  // Syslog forwarding sits on the hit path itself rather than behind the management
  // API, so a deployment can ship to its SIEM without also exposing a REST service
  // over the captured data. `send` never throws and never returns a promise.
  syslogSink = createSyslogSink(config, (error) => log({ kind: "syslog-error", error: error.message }));
  // Log shipping, not alerting: past the hub's dedupe and ceiling (see the SIEM sinks below).
  if (syslogSink) notify.add(sinksPseudonymized ? pseudonymizingSink(syslogNotifySink(syslogSink), pseudonymizer) : syslogNotifySink(syslogSink), { unbounded: true });

  // The SIEM sinks ride the same hub, so they see HTTP and protocol incidents alike, but not its
  // dedupe and ceiling: those are for whoever reads an alert, and a SIEM is the record that has
  // to hold every incident. Each bounds its own queue and counts what it drops instead.
  splunkSink = createSplunkSink(config, (error) => log({ kind: "splunk-error", error: error.message }), deliverySpans(tracer));
  // Pseudonymised like syslog and webhooks when [privacy] scope includes "sinks": a SIEM is a
  // copy run outside this process, so it gets tokens rather than addresses.
  const outgoing = (sink: NotifySink): NotifySink => (sinksPseudonymized ? pseudonymizingSink(sink, pseudonymizer) : sink);
  if (splunkSink) notify.add(outgoing(splunkSink), { unbounded: true });
  kafkaSink = createKafkaSink(config, (error) => log({ kind: "kafka-error", error: error.message }), deliverySpans(tracer));
  if (kafkaSink) {
    try {
      // Here rather than at the first incident: a missing optional package is a
      // configuration mistake, and the operator has to see it before traffic arrives.
      await kafkaSink.start();
    } catch (err) {
      if (err instanceof KafkaClientMissingError) throw new ConfigError(err.message);
      throw err;
    }
    notify.add(outgoing(kafkaSink), { unbounded: true });
    if (config.kafka.sasl.mechanism !== "none" && !config.kafka.ssl.enabled) {
      log({ kind: "warning", what: "kafka.sasl", detail: `SASL ${config.kafka.sasl.mechanism} without [kafka.ssl]: the broker connection is unencrypted${config.kafka.sasl.mechanism === "plain" ? ", so the password crosses the network in the clear" : ""}` });
    }
  }
  // Sentinel and Chronicle: fetch-only, so nothing to load; pseudonymised like the others.
  sentinelSink = createSentinelSink(config, (error) => log({ kind: "sentinel-error", error: error.message }), deliverySpans(tracer));
  if (sentinelSink) notify.add(outgoing(sentinelSink), { unbounded: true });
  chronicleSink = createChronicleSink(config, (error) => log({ kind: "chronicle-error", error: error.message }), deliverySpans(tracer));
  if (chronicleSink) notify.add(outgoing(chronicleSink), { unbounded: true });
  if (config.otel.enabled) {
    // Counted from the same fan-out as /metrics, so the pushed series match a scrape.
    const otelCounters = config.otel.metrics ? new IncidentCounters() : undefined;
    if (otelCounters) notify.broker.subscribe((incident) => otelCounters.record(incident));
    const metricsSource = otelCounters
      ? async () => {
          const engine = engineCounters();
          const text = otelCounters.render({ active_blocks: (await server.engine.blocklist.size?.()) ?? 0, tracked_ips: server.engine.registry.size }, undefined, engine.detectorFailures, engine);
          return `${text}${renderReadinessMetrics(await readiness.report())}`;
        }
      : undefined;
    otelExporter = createOtelExporter(config, metricsSource, (error) => log({ kind: "otel-error", error: error.message }), deliverySpans(tracer));
    if (otelExporter && config.otel.logs) notify.add(outgoing(otelExporter), { unbounded: true });
  }

  // Paging and ticketing ride the same hub, behind its dedupe and ceiling, and then fold incidents
  // into groups of their own so a burst opens one alert. Pseudonymised like syslog and webhooks
  // when [privacy] scope includes "sinks": an on-call tool run by somebody else sees tokens.
  // With [cluster] on, the groups live in Redis, so N replicas open one alert per attack, and only
  // the lease holder resolves, forgets and summarises.
  const sharedPaging = cluster.coordinated && built.redis ? { client: built.redis, keyPrefix: effectiveRedisPrefix(config), isLeader: () => cluster?.isLeader() ?? true } : undefined;
  pagingSinks = createPagingSinks(config, (sink, error) => log({ kind: `${sink}-error`, error: error.message }), sharedPaging);
  for (const sink of pagingSinks) sink.observeDeliveries((seconds) => serviceLevels.delivered("paging", "ok", seconds));
  for (const sink of pagingSinks) notify.add(sinksPseudonymized ? pseudonymizingSink(sink, pseudonymizer) : sink);
  // Campaigning starts once every job it gates exists.
  cluster.start();
  playbooks?.start();

  // Webhooks configured at the top level are delivered by the hub, so an alert in a chat
  // channel no longer requires exposing a REST API over the captured data.
  let webhookDispatcher: WebhookDispatcher | undefined;
  if (config.webhooks.length > 0) {
    const dispatcher = new WebhookDispatcher({
      webhooks: config.webhooks,
      ...(config.management.webhookGlobalMaxPerMinute ? { globalMaxPerMinute: config.management.webhookGlobalMaxPerMinute } : {}),
      onError: (url, error) => log({ kind: "webhook-error", url, error: error.message }),
      onDelivery: (outcome, seconds) => serviceLevels.delivered("webhook", outcome, seconds),
    });
    notify.add(sinksPseudonymized ? pseudonymizingSink(webhookNotifySink(dispatcher), pseudonymizer) : webhookNotifySink(dispatcher));
    topLevelWebhooks = dispatcher;
    webhookDispatcher = dispatcher;
  }
  // Silence is the worst way to find out an alert was never configured to arrive.
  if (!config.management.enabled && config.management.webhooks.length > 0) {
    log({
      kind: "warning",
      detail: "[[management.webhooks]] is configured but [management] is disabled, so nothing delivers them; move them to top-level [[webhooks]]",
    });
  }

  // SMTP, SSH, FTP and Telnet incidents are already mapped into HoneypotHit, so they
  // log and reach the management API through exactly the same path as HTTP hits.
  const onProtocolHit = (hit: HoneypotHit): void => {
    sensorStatus.recordHit(hit);
    log(hitEvent(running, hit));
    logHoneytoken(hit);
    logVerdict(hit);
    blockPush?.observe(hit);
    playbooks?.observe(hit);
    // Protocol hits are recorded by their listener, so the reputation lookup is asked for here.
    reputation?.request(hit.ip, (verdict) => {
      Promise.resolve(built.store.annotate?.(hit.id, { reputation: verdict })).catch((error: unknown) => log({ kind: "store-error", error: (error as Error).message }));
    });
    notify?.publish(hit);
    // So a dashboard in this process sees the whole deployment, not only HTTP.
    server.engine.publish(hit);
  };
  const onProtocolError = (error: unknown) => log({ kind: "protocol-error", error: error instanceof Error ? error.message : String(error) });
  // A planted password tried as an SSH, FTP or Telnet login is a token use like any other.
  const protocolStore = built.honeytokens ? honeytokenAwareStore(recordStore, built.honeytokens, { score: config.honeytokens.score, onError: (error) => log({ kind: "honeytokens-error", error: (error as Error).message }) }) : built.store;
  // Read when a connection opens, so a kit activated later reaches the next connection.
  const startSshIdent = kits?.layer().sshIdent;
  const deception = kits ? { overlay: () => kits.layer().protocols, sshIdent: startSshIdent } : undefined;
  const smtp = createSmtpHoneypot(config, protocolStore, onProtocolHit, onProtocolError, isAllowlisted, tracer, deception);
  const ssh = createSshHoneypot(config, protocolStore, onProtocolHit, onProtocolError, isAllowlisted, tracer, deception);
  const ftp = createFtpHoneypot(config, protocolStore, onProtocolHit, onProtocolError, isAllowlisted, tracer, deception);
  const telnet = createTelnetHoneypot(config, protocolStore, onProtocolHit, onProtocolError, isAllowlisted, tracer, deception);
  if (sentinel) readiness.add({ name: "listener:port-scan", check: () => sentinel.listening });
  if (smtp) readiness.add({ name: "listener:smtp", check: () => smtp.address() !== null });
  if (ssh) readiness.add({ name: "listener:ssh", check: () => ssh.address() !== null });
  if (ftp) readiness.add({ name: "listener:ftp", check: () => ftp.address() !== null });
  if (telnet) readiness.add({ name: "listener:telnet", check: () => telnet.address() !== null });

  let poller: IntelPoller | undefined;
  if (config.intel.enabled && built.ingestTarget) {
    poller = new IntelPoller(config.intel, built.ingestTarget, () => server.engine.allowlist);
    if (config.intel.enforce) {
      log({
        kind: "warning",
        what: "intel.enforce",
        detail: "ingested feed entries are written to the ENFORCING blocklist — a feed you enforce is as trusted as root on this host",
      });
    }
  }

  const shutdown = async (signal: string): Promise<void> => {
    log({ kind: "shutdown", signal });
    if (secretsTimer) clearInterval(secretsTimer);
    // First, before any listener closes: every probe from here on answers 503, so a load
    // balancer stops routing new connections to a replica that is going away.
    readiness.shutdown();
    oplogAnchor?.stop();
    backupDrills?.stop();
    // Before the sinks close, so the entry is forwarded as well as written.
    dashboardRefusals.flush();
    oplog.record({ actor: "signal", action: "service.stop", target: signal });
    try {
      await server.close();
      if (sentinel) await sentinel.close();
      poller?.stop();
      reputation?.close();
      server.engine.audit?.stop();
      stopRangeRefresh?.();
      if (smtp) await smtp.close();
      if (ssh) await ssh.close();
      if (ftp) await ftp.close();
      if (telnet) await telnet.close();
      if (management) await management.close();
      if (metricsListener) await metricsListener.close();
      if (dashboard) await dashboard.close();
      await policyChanges.close();
      changeControl?.close();
      accessGrants?.close();
      // A last flush, so removals already due reach the vendors before the process goes.
      if (blockPush) await blockPush.close();
      // Steps in flight finish (each bounded by its timeout) and the runs are saved.
      if (playbooks) await playbooks.close();
      // The upload in flight finishes; queued segments stay on disk for the next start.
      if (holdsTimer) clearInterval(holdsTimer);
      if (archive) await archive.close();
      // Closes every sink it owns, syslog and the SIEM sinks included.
      if (notify) await notify.close();
      // Added to the hub only when it exports logs; a metrics-only exporter is closed here.
      if (otelExporter && !running.otel.logs) await otelExporter.close();
      const sinks = sinkCounters();
      if (sinks) log({ kind: "sinks", ...sinks });
      if (caseSync) await caseSync.close();
      if (cases) await cases.close();
      if (triage) await triage.close();
      // Released before the connection closes, so another replica takes over at once.
      await cluster?.close();
      await built.close();
    } catch (err) {
      log({ kind: "shutdown-error", error: (err as Error).message });
    }
    process.exit(0);
  };

  /**
   * Re-reads every certificate this process serves or presents, from the paths it started
   * with, and swaps them in without re-binding. A path that changed in the file is a restart
   * like any other `[management]` change; this only follows the files' contents, which is
   * what a certificate manager rewrites. A file that fails to read or parse keeps the
   * certificate already loaded, so a half-written rotation cannot take a listener down.
   */
  const reloadCertificates = (): void => {
    const reloaded: string[] = [];
    const attempt = (name: string, reload: () => boolean): void => {
      try {
        if (reload()) reloaded.push(name);
      } catch (err) {
        log({ kind: "tls-reload-failed", listener: name, error: (err as Error).message, note: "keeping the certificates already loaded" });
      }
    };
    attempt("management", () => {
      const tls = management?.secure ? managementTlsOptions(config) : undefined;
      if (!tls || !management) return false;
      management.reloadTls(tls);
      return true;
    });
    attempt("metrics", () => {
      const tls = metricsListener?.secure ? metricsTlsOptions(config) : undefined;
      if (!tls || !metricsListener) return false;
      metricsListener.reloadTls(tls);
      return true;
    });
    attempt("syslog", () => {
      const tls = syslogSink ? syslogTlsOptions(config) : undefined;
      if (!tls || !syslogSink) return false;
      syslogSink.setTls(tls);
      return true;
    });
    if (reloaded.length > 0) log({ kind: "tls-reload", reloaded, by: "SIGHUP" });
  };

  let shuttingDown = false;
  const onSignal = (signal: string): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    // Same reason: a rejection here would replace a clean exit with a crash.
    shutdown(signal).catch((err: unknown) => {
      log({ kind: "shutdown-error", error: (err as Error).message });
      process.exit(1);
    });
  };
  process.on("SIGTERM", () => onSignal("SIGTERM"));
  process.on("SIGINT", () => onSignal("SIGINT"));

  /**
   * Applies a planned reload: the SIGHUP path and the secrets refresh share it, so a rotated
   * secret takes effect exactly as the same edit made by hand would, and is refused by name
   * exactly where that edit would be.
   */
  const applyReload = (next: HackerpotConfig, planned: ReloadPlan, origin: { actor: string; by: string; action: string; kind: string; detail?: Record<string, unknown> }): ReloadPlan => {
    let plan = planned;
    // Swapped first and on its own: a key that cannot be built (a malformed digest from code)
    // keeps the old keys and says so, rather than leaving the API with none.
    let keysFailed: string | undefined;
    if (plan.applied.includes("management.keys") && management) {
      try {
        management.setKeys(next.management.apiKeys, next.management.keys);
      } catch (err) {
        keysFailed = (err as Error).message;
        log({ kind: "reload-failed", what: "management.keys", error: keysFailed, note: "keeping the running keys" });
      }
    }

    // Credentials a running part swaps in place. A part that cannot take the swap (a dashboard
    // whose auth mode has no such credential) is reported as needing a restart, never ignored.
    const swapRefused: Array<{ key: string; why: string }> = [];
    const swap = (key: string, apply: () => boolean, why: string): void => {
      if (!plan.applied.includes(key)) return;
      let ok = false;
      try {
        ok = apply();
      } catch {
        ok = false;
      }
      if (!ok) swapRefused.push({ key, why });
    };
    swap("splunk.token", () => (splunkSink ? (splunkSink.setToken(next.splunk.token), true) : false), "the Splunk sink is not running");
    swap("otel.headers", () => (otelExporter ? (otelExporter.setHeaders(next.otel.headers), true) : false), "the OpenTelemetry exporter is not running");
    swap("webhooks.credentials", () => topLevelWebhooks?.rotateCredentials(next.webhooks) ?? false, "the webhook dispatcher could not take the new credentials in place");
    swap("dashboard.credentials", () => {
      if (!dashboard) return false;
      const auth = next.dashboard.auth;
      if (auth.kind === "oidc") return dashboard.rotateCredentials({ clientSecret: next.dashboard.oidc.clientSecret });
      if (auth.kind === "token") return dashboard.rotateCredentials({ token: auth.token });
      if (auth.kind === "basic") return dashboard.rotateCredentials({ password: auth.password });
      return false;
    }, "this dashboard's auth mode has no credential to swap");
    for (const refused of swapRefused) plan = { ...plan, applied: plan.applied.filter((key) => key !== refused.key), requiresRestart: [...plan.requiresRestart, refused] };

    // Report what cannot take effect, by name, before applying the rest — an
    // operator who edited a port must not be left believing it took.
    for (const { key, why } of plan.requiresRestart) {
      log({ kind: "reload-requires-restart", key, reason: why, note: "not applied; restart to change this" });
    }

    if (plan.applied.length > 0) {
      // Attributed, so the notice and the change event say a reload did this rather than
      // leaving an operator to guess what replaced their detector set at 3am.
      // The policy only when [policy] changed: a runtime version (dashboard, API) stays live
      // through a reload of anything else, and is replaced, with a warning and a version of
      // its own, by one that changes the file's policy.
      const policyChanged = plan.applied.includes("policy");
      server.engine.reconfigure(
        {
          detectors: buildDetectors(next, shared),
          serviceTokens: { header: next.serviceTokens.header, tokens: next.serviceTokens.tokens },
          responseActions: buildResponseActions(next),
          ...(policyChanged ? { policy: buildPolicy(next) } : {}),
          allowlist: next.allowlist,
          shadowDetectors: next.engine.shadowDetectors,
        },
        { by: origin.by },
      );
      if (policyChanged) void policyChanges.recordReload(next.policy).catch((err: unknown) => log({ kind: "policy-history-error", error: (err as Error).message }));
      for (const notice of policyNotices(next)) server.engine.warn(notice);
    }
    // Applied before anything can log: `running` carries include_headers/include_body to
    // the hit closures, `logFormat` carries the rendering choice to `log()`. Both are
    // `[logging]`, and both have to move together or the section is half-applied.
    if (next.logging.burstHits !== running.logging.burstHits || next.logging.burstWindowMs !== running.logging.burstWindowMs) {
      verdicts = new VerdictTracker(next.logging.burstHits, next.logging.burstWindowMs);
    }
    const previous = running;
    running = next;
    logFormat = next.logging.format;

    // fetchIocFeed/applyIocEntries are pure, so the poller can simply be replaced.
    if (plan.applied.includes("intel") && poller && built.ingestTarget) {
      poller.stop();
      poller = new IntelPoller(next.intel, built.ingestTarget, () => server.engine.allowlist);
      poller.start();
    }

    // The hash follows what now runs: the reloadable sections moved, the rest did not. Hashing the
    // whole new file would report a restart-only change as if it had taken.
    sensorStatus.recordReload(
      { outcome: plan.applied.length > 0 ? "applied" : "unchanged", applied: plan.applied, requiresRestart: plan.requiresRestart.map((r) => r.key) },
      plan.requiresRestart.length === 0 ? next : undefined,
    );
    log({
      kind: origin.kind,
      ...(origin.detail ?? {}),
      config: next.source,
      applied: plan.applied,
      requiresRestart: plan.requiresRestart.map((r) => r.key),
      detectors: server.engine.detectors.length,
    });
    oplog.record({
      actor: origin.actor,
      action: origin.action,
      target: next.source,
      outcome: keysFailed !== undefined ? "failed" : "ok",
      detail: { ...(origin.detail ?? {}), applied: plan.applied, requiresRestart: plan.requiresRestart.map((r) => r.key), ...reloadChanges(previous, next, plan.applied), ...(keysFailed !== undefined ? { keysError: keysFailed } : {}) },
    });
    if (plan.applied.includes("management.keys")) reportKeyExpiry(origin.actor);
    return plan;
  };

  /**
   * Reloads and refreshes run one at a time: each plans against `running`, and two interleaved
   * would plan against a config the other is halfway through replacing.
   */
  let reloadChain: Promise<void> = Promise.resolve();
  const serially = (task: () => Promise<void>): void => {
    reloadChain = reloadChain.then(task).catch((err: unknown) => log({ kind: "reload-failed", error: (err as Error).message, note: "keeping the running configuration" }));
  };
  /** The running config as written, references in place, for the refresh to read again. */
  let runningWritten = written;

  /**
   * Re-reads the file and hot-applies what can be applied safely. A bad config must never take
   * the honeypot down, so validation failures are logged and the running configuration is kept.
   * A SIGHUP runs it, and so does an approved change, which reads the file again with the change's
   * values now approved.
   */
  // Playbook files are read once, at startup; their webhook secrets' references are read again
  // with the config's, keeping the value in use when a provider fails, as the config's do.
  const refreshPlaybookSecrets = async (): Promise<void> => {
    if (!playbooks) return;
    const { kept } = await playbookSecrets.load(playbooks.playbooks, { keep: true });
    for (const entry of kept) log({ kind: "secret-refresh-failed", part: "playbooks", step: entry.step, error: entry.error, note: "keeping the value in use" });
  };
  const reloadFromFile = (origin: { actor: string; by: string; detail?: Record<string, unknown> }): void => {
    serially(async () => {
      // The kit store's active set, whatever happens to the config file below: a `hackerpot kits
      // activate` is followed by a SIGHUP, and an unrelated typo in the file must not block it.
      if (kits) kits.reload("signal");
      let nextWritten: HackerpotConfig;
      let next: HackerpotConfig;
      let held: string[] = [];
      try {
        const read = loadHeld();
        nextWritten = read.config;
        if (read.plan !== undefined) {
          const change = read.plan.commit(origin.actor);
          held = read.plan.held;
          if (held.length > 0) log({ kind: "change-held", held, ...(change !== undefined ? { change: change.id, status: change.status } : {}), note: "the file changes these protected areas; they keep their approved values until a second person approves" });
        }
        // Read and verified here, where a refusal keeps the running configuration; the detector
        // rebuild below reads them again.
        if (nextWritten.rules.packs.length > 0) configuredRulePacks(nextWritten);
        // A reference that fails keeps the value already running for that key; a new one fails the reload.
        const resolution = await resolveConfigSecrets(nextWritten, { resolver: secretResolver, previous: running });
        next = resolution.config;
        for (const warning of resolution.warnings) log({ kind: "warning", detail: warning, part: "secrets" });
        for (const kept of resolution.kept) log({ kind: "secret-refresh-failed", key: kept.key, error: kept.error, note: "keeping the value in use" });
        await refreshPlaybookSecrets();
      } catch (err) {
        log({ kind: "reload-failed", error: (err as Error).message, note: "keeping the running configuration" });
        oplog.record({ actor: origin.actor, action: "config.reload", target: args.configPath ?? running.source, outcome: "failed", detail: { ...(origin.detail ?? {}), error: (err as Error).message.slice(0, 500) } });
        sensorStatus.recordReload({ outcome: "failed", error: (err as Error).message });
        return;
      }

      const plan = planReload(running, next);
      runningWritten = nextWritten;
      const heldDetail = held.length > 0 ? { held } : {};
      if (plan.unchanged) {
        log({ kind: "reload", config: next.source, applied: [], ...heldDetail, note: "no changes" });
        oplog.record({ actor: origin.actor, action: "config.reload", target: next.source, detail: { ...(origin.detail ?? {}), applied: [], ...heldDetail, note: "no changes" } });
        sensorStatus.recordReload({ outcome: "unchanged" });
        return;
      }
      applyReload(next, plan, { actor: origin.actor, by: origin.by, action: "config.reload", kind: "reload", detail: { ...(origin.detail ?? {}), ...heldDetail } });
    });
  };

  process.on("SIGHUP", () => {
    // Certificates first, and whatever happens to the config file below: a rotation is the
    // common reason for a SIGHUP, and an unrelated typo in the file must not block it.
    reloadCertificates();
    reloadFromFile({ actor: "signal", by: "SIGHUP" });
  });
  // An approved change: read the file again, now with the change's values approved, so the parts
  // a reload can take move at once and the rest are named as needing a restart.
  changeControl?.whenApproved((change, actor) => reloadFromFile({ actor: actor.name, by: "change-approval", detail: { change: change.id } }));

  // Which version is live: the file's, or a newer runtime one the file has not changed
  // since. A history that cannot be read keeps the file's policy running and says so: the
  // request path must not wait on it.
  try {
    await policyChanges.start(config.policy);
  } catch (err) {
    log({ kind: "policy-history-error", error: (err as Error).message, note: "running the file's policy; this start is not recorded as a version" });
  }
  policyChanges.startTimers();
  changeControl?.startTimers();
  accessGrants?.startTimers();
  for (const notice of policyApprovalNotices(config)) server.engine.warn(notice);
  // `[secrets] refresh_seconds`: read every reference again and apply what rotated, through the
  // same plan a SIGHUP makes. Only references move: the file is not re-read, so an edit still
  // waits for a SIGHUP, and a refresh can never apply half an edit somebody is still writing.
  let secretsTimer: NodeJS.Timeout | undefined;
  if (config.secrets.refreshSeconds > 0) {
    secretsTimer = setInterval(() => {
      serially(async () => {
        const base = runningWritten;
        let resolution: Awaited<ReturnType<typeof resolveConfigSecrets>>;
        try {
          resolution = await resolveConfigSecrets(base, { resolver: secretResolver, previous: running });
        } catch (err) {
          log({ kind: "secret-refresh-failed", error: (err as Error).message, note: "keeping the values in use" });
          return;
        }
        for (const warning of resolution.warnings) log({ kind: "warning", detail: warning, part: "secrets" });
        for (const kept of resolution.kept) log({ kind: "secret-refresh-failed", key: kept.key, error: kept.error, note: "keeping the value in use" });
        await refreshPlaybookSecrets().catch((err: unknown) => log({ kind: "secret-refresh-failed", part: "playbooks", error: (err as Error).message, note: "keeping the values in use" }));
        const rotated = changedSecretKeys(base, running, resolution.config);
        if (rotated.length === 0) return;
        // A refresh changes only secret values, so the plan names only the parts they belong to.
        // Key names only, never values: which credentials moved, and (in the entry) which wait for a restart.
        applyReload(resolution.config, planReload(running, resolution.config), { actor: "secrets-refresh", by: "secrets-refresh", action: "secrets.rotate", kind: "secrets-rotated", detail: { rotated } });
      });
    }, config.secrets.refreshSeconds * 1000);
    secretsTimer.unref();
  }

  await server.listen(config.server.port, config.server.host);
  if (sentinel) await sentinel.listen();
  if (smtp) await smtp.listen();
  if (ssh) await ssh.listen();
  if (ftp) await ftp.listen();
  if (telnet) await telnet.listen();
  if (management) await management.listen();
  if (metricsListener) await metricsListener.listen();
  // The dashboard reads this process's engine directly, so it needs no management API.
  // A dashboard beside the stack instead of inside it is `hackerpot dashboard`.
  if (config.dashboard.enabled) {
    dashboard = await startDashboard(engineSource(server.engine), {
      ...buildDashboardOptions(config),
      ...(fileOplog ? { operatorLog: fileOplog } : {}),
      ...(triage ? { triage: triage.service } : {}),
      ...(cases ? { cases } : {}),
      policyChanges,
      onError: (error) => log({ kind: "dashboard-error", error: error instanceof Error ? error.message : String(error) }),
      onAccess: (event) => {
        log(dashboardAccessLine(event));
        const entry = {
          actor: event.identity?.name || (event.kind === "login-failed" ? "anonymous" : "dashboard"),
          action: `dashboard.${event.kind}`,
          target: event.control ?? "dashboard",
          detail: { ...(event.identity ? { role: event.identity.role, via: event.identity.via } : {}), ...(event.reason ? { reason: event.reason } : {}) },
        };
        if (event.kind === "login-failed" || event.kind === "denied") dashboardRefusals.record({ ...entry, peer: event.address, outcome: "refused" });
        else oplog.record({ ...entry, detail: { ...entry.detail, peer: event.address } });
      },
    });
  }
  listeners = boundListeners(config, { sentinel: sentinel !== undefined, smtp: smtp !== undefined, ssh: ssh !== undefined, ftp: ftp !== undefined, telnet: telnet !== undefined, management: management !== undefined, metrics: metricsListener !== undefined, dashboard: dashboard !== undefined });

  // Before any listener takes traffic: a TCP collector that is only dialled by the
  // first incident loses that incident, and an unreachable one should be reported now
  // rather than in the middle of an attack.
  syslogSink?.start();
  otelExporter?.start();
  poller?.start();
  oplogAnchor?.start();
  backupDrills?.start();
  if (config.oplog.ship && !splunkSink && !kafkaSink && !sentinelSink && !chronicleSink) {
    server.engine.warn("[oplog] ship = true, but none of [splunk], [kafka], [sentinel] or [chronicle] is configured, so it ships nothing; syslog receives entries through [oplog] syslog");
  }

  // A threshold that decides nothing says so here, rather than sitting in the startup line
  // beside the active ones looking like it does.
  for (const notice of policyNotices(config)) server.engine.warn(notice);

  // An operator listener reachable from the network, unencrypted, sends its API key and the
  // captured data in the clear to anybody on the path. It still starts — a private overlay
  // network or a TLS-terminating sidecar may be doing the job — but it says so.
  if (management && !management.secure && !isLoopbackHost(config.management.host)) {
    server.engine.warn(`the management API binds ${config.management.host} without TLS: API keys and captured data cross the network in the clear. Set [management] tls_cert and tls_key, or keep it on loopback behind something that encrypts.`);
  }
  if (metricsListener && !metricsListener.secure && !isLoopbackHost(config.metrics.host)) {
    server.engine.warn(`the metrics listener binds ${config.metrics.host} without TLS. Set [metrics] tls_cert and tls_key if the scrape crosses a network you do not trust.`);
  }
  if (syslogSink && config.syslog.protocol === "tls" && !config.syslog.rejectUnauthorized) {
    server.engine.warn(`syslog over TLS to ${config.syslog.host} does NOT verify the collector's certificate (reject_unauthorized = false): the link is encrypted to whoever answers, which may not be your collector.`);
  }
  // A setting that would quietly do nothing says so: `serve` reads its own engine.
  if (config.dashboard.sources.length > 0) {
    server.engine.warn("[[dashboard.sources]] is read only by `hackerpot dashboard`; the dashboard `serve` runs shows this process alone. Run `hackerpot dashboard` to read the fleet.");
  }

  // Triage records outliving the hits they are about would keep notes on addresses the hit
  // store has already forgotten, which is the retention promise kept for half the data.
  if (triage && config.triage.retentionSeconds === 0 && (config.store.redis.retentionSeconds > 0 || config.store.memory.retentionSeconds > 0 || config.store.elastic.retentionSeconds > 0 || config.store.postgres.retentionSeconds > 0)) {
    server.engine.warn("the hit store has a retention period and [triage] retention is 0, so triage records outlive the incidents they describe; set [triage] retention to match");
  }
  if (triage && config.triage.store === "memory" && config.management.enabled) {
    server.engine.warn('[triage] store = "memory": triage records and suppressions are lost on restart and not shared with another replica or a separate dashboard; use "file" or "redis"');
  }

  const weakTokens = new ServiceTokens(config.serviceTokens).weak;
  if (weakTokens.length > 0) {
    server.engine.warn(`service tokens short enough to guess: ${weakTokens.join(", ")}. Use at least 16 characters from a random source.`);
  }

  oplog.record({
    actor: "system",
    action: "service.start",
    target: config.source,
    detail: { version: VERSION, managementKeys: management ? config.management.apiKeys.length + config.management.keys.length : 0, ...(startHeld.length > 0 ? { held: startHeld } : {}) },
  });
  reportKeyExpiry("system");

  if (config.logging.startup) {
    log({
      kind: "startup",
      config: config.source,
      sensor: sensorStatus.stamp.id,
      ...(sensorStatus.stamp.site !== undefined ? { site: sensorStatus.stamp.site } : {}),
      ...(sensorStatus.stamp.tenant !== undefined ? { tenant: sensorStatus.stamp.tenant } : {}),
      ...(sensorStatus.stamp.tags !== undefined ? { tags: sensorStatus.stamp.tags } : {}),
      configHash: sensorStatus.configHash,
      listen: `${config.server.host}:${config.server.port}`,
      store: built.describe,
      privacy: pseudonymizer ? `pseudonymized (${[...(built.privacy ? ["stores"] : []), ...(sinksPseudonymized ? ["sinks"] : [])].join(" + ") || "nothing persisted"}), key ${pseudonymizer.keyId}` : "off",
      blocklist: built.blocklistDescribe,
      allowlist: config.allowlist.length,
      detectors: server.engine.detectors.map((detector) => detector.id),
      shadow: config.engine.shadowDetectors,
      // Names only: the secrets never reach a log.
      serviceTokens: Object.keys(config.serviceTokens.tokens),
      audit: config.audit.enabled ? `every ${config.audit.intervalSeconds}s` : "off",
      crawlerRanges: crawler.enabled && crawler.publishedRanges ? `refresh every ${crawler.rangesRefreshHours}h` : "off",
      responses: [...server.engine.actions.keys()],
      policy: config.policy,
      policyChange: `history ${config.policyChange.history.store}${policyChanges.live ? `, live version ${policyChanges.live.id}` : ""}${config.policyChange.requireApproval ? `, approval by ${config.policyChange.approversMin} other` : ""}${config.policyChange.shadowSeconds > 0 ? `, shadow ${config.policyChange.shadowSeconds}s` : ""}`,
      honeytokens: config.detectors.honeytoken.options.tokens.length,
      // How many are planted and where the registry lives; never a token.
      honeytokenRegistry: built.honeytokens ? `${config.honeytokens.backend === "redis" ? "redis" : config.honeytokens.path} (${built.honeytokens.list().length} planted)` : "off",
      blockpush: blockPush ? `${blockPush.connectorIds.join(" + ")}${config.blockpush.requireProof ? ", proof only" : `, min score ${config.blockpush.minScore}`}${config.blockpush.requireApproval ? `, approval by ${config.blockpush.approversMin}` : ""}${config.blockpush.dryRun ? ", DRY RUN" : ""}` : "off",
      archive: archive ? `${archive.target.describe}${config.archive.writeOnce.enabled ? `, write-once ${config.archive.writeOnce.mode}` : ""}${config.archive.expireAfterSeconds > 0 ? `, expire after ${config.archive.expireAfterSeconds}s` : ""}` : "off",
      holds: holds ? `${config.holds.path} (${holds.counts().active} active)` : "off",
      rulePacks: config.rules.packs.length,
      reputation: reputation ? [config.reputation.abuseipdb.enabled ? "abuseipdb" : "", config.reputation.greynoise.enabled ? `greynoise ${config.reputation.greynoise.edition}` : ""].filter(Boolean).join(" + ") + `, bump ${config.reputation.scoreBump}` : "off",
      scanPorts: config.portScan.enabled ? config.portScan.ports : [],
      smtp: smtp ? `${config.smtp.host}:${config.smtp.port}` : "off",
      ssh: ssh ? `${config.ssh.host}:${config.ssh.port}` : "off",
      ftp: ftp ? `${config.ftp.host}:${config.ftp.port}` : "off",
      telnet: telnet ? `${config.telnet.host}:${config.telnet.port}` : "off",
      syslog: syslogSink
        ? `${config.syslog.protocol}://${config.syslog.host}:${config.syslog.port} (${config.syslog.format})${config.syslog.protocol === "tls" && !config.syslog.rejectUnauthorized ? " CERTIFICATE NOT VERIFIED" : ""}`
        : "off",
      // Where each SIEM sink sends and how it is bounded. Token, password and headers never.
      splunk: splunkSink ? `${redactUrl(config.splunk.url)} (${config.splunk.format}, batch ${config.splunk.batchSize}, queue ${config.splunk.maxQueued})` : "off",
      kafka: kafkaSink ? `${config.kafka.brokers.join(",")}/${config.kafka.topic} (${config.kafka.format}, acks ${config.kafka.acks}, queue ${config.kafka.maxQueued})` : "off",
      sentinel: sentinelSink ? `${redactUrl(config.sentinel.endpoint)} ${config.sentinel.stream} (${config.sentinel.format}, batch ${config.sentinel.batchSize}, queue ${config.sentinel.maxQueued})` : "off",
      chronicle: chronicleSink ? `${config.chronicle.endpoint !== "" ? redactUrl(config.chronicle.endpoint) : `region ${config.chronicle.region}`} (${config.chronicle.mode}, batch ${config.chronicle.batchSize}, queue ${config.chronicle.maxQueued})` : "off",
      ...pagingStartup(config, pagingSinks),
      otel: otelExporter ? `${redactUrl(config.otel.endpoint)} (${[config.otel.logs ? "logs" : "", config.otel.metrics ? `metrics every ${config.otel.intervalMs}ms` : "", config.otel.traces ? `traces at ${config.otel.traceSampleRatio}` : ""].filter(Boolean).join(", ")})` : "off",
      management: management ? `${management.secure ? "https://" : ""}${config.management.host}:${config.management.port}${clientAuthNote(config.management.clientAuth, config.management.clientCertAuthOnly)}` : "off",
      metrics: metricsListener ? `${metricsListener.secure ? "https://" : ""}${config.metrics.host}:${config.metrics.port}${config.metrics.path}${clientAuthNote(config.metrics.clientAuth, false)}` : "off",
      dashboard: dashboard ? dashboard.url : "off",
      intel: poller ? `${config.intel.feeds.length} feed(s)${config.intel.enforce ? ", ENFORCING" : ""}` : "off",
      trustProxy: config.server.trustProxy,
      reload: "SIGHUP",
      // Names only: the secrets never reach a log.
      managementKeys: management ? config.management.keys.map((key) => `${key.name} (${key.scopes.join(" ")})`) : [],
      oplog: fileOplog ? fileOplog.path : "off",
      fips: config.security.fips ? "on" : "off",
      triage: triage ? triage.describe : "off",
      cluster: cluster.coordinated ? `replica ${cluster.replicaId}, lease ${config.cluster.leaseMs}ms renewed every ${config.cluster.renewMs}ms, shared paging groups` : "off",
      cases: cases ? `on (${cases.rules.length} rules, targets for ${Object.keys(cases.sla).join(", ") || "no severity"}${caseSync ? `, ticket sync with ${caseSync.systems.join(", ")}` : ""})` : "off",
      playbooks: playbooks ? `${playbooks.playbooks.filter((playbook) => playbook.enabled).length} of ${playbooks.playbooks.length} enabled, ${config.playbooks.maxRunsPerMinute} runs/min, approval by ${config.playbooks.approversMin}` : "off",
      changeControl: changeControl ? `${changeControl.areas.join(", ")}; approval by ${changeControl.approversMin} other${changeControl.breakGlass ? ", break-glass allowed" : ""}${startHeld.length > 0 ? `; HOLDING ${startHeld.join(", ")} at approved values` : ""}` : "off",
      access: accessGrants ? `grants up to ${config.access.maxDurationSeconds}s, kept in ${config.access.statePath}` : "off",
    });
  }
}

/**
 * Where each paging sink sends and how it is bounded, for the startup line. Endpoints without
 * userinfo or query, and never a key, token, password or secret.
 */
function pagingStartup(config: HackerpotConfig, sinks: readonly PagingSink[]): Record<string, string> {
  const on = new Set(sinks.map((sink) => sink.id));
  const bounds = (c: PagingCommonConfig): string =>
    `${c.proofOnly ? "proof only" : `min score ${c.minScore}`}, group by ${c.groupBy}, ${c.maxPerHour === 0 ? "no hourly cap" : `${c.maxPerHour}/h`}${c.resolveAfterSeconds > 0 ? `, resolve after ${c.resolveAfterSeconds}s` : ""}`;
  const out: Record<string, string> = {};
  if (on.has("pagerduty")) out["pagerduty"] = `${displayUrl(config.pagerduty.url)} (${bounds(config.pagerduty)})`;
  if (on.has("opsgenie")) out["opsgenie"] = `${config.opsgenie.url !== "" ? displayUrl(config.opsgenie.url) : `region ${config.opsgenie.region}`} (${bounds(config.opsgenie)})`;
  if (on.has("servicenow")) out["servicenow"] = `${displayUrl(serviceNowBaseUrl(config.servicenow.instance))}/${config.servicenow.table} (${config.servicenow.clientId !== "" ? "oauth" : "basic"}, ${bounds(config.servicenow)}${config.servicenow.autoClose ? ", auto-close" : ""})`;
  if (on.has("jira")) out["jira"] = `${displayUrl(config.jira.baseUrl)} ${config.jira.project} (${config.jira.deployment}, ${config.jira.pat !== "" ? "pat" : "api token"}, ${bounds(config.jira)}${config.jira.autoClose ? ", auto-close" : ""})`;
  return out;
}

/** How a TLS listener treats client certificates, for the startup line. */
function clientAuthNote(mode: "none" | "optional" | "require", certOnly: boolean): string {
  if (mode === "none") return "";
  if (mode === "optional") return " (client certificate optional)";
  return certOnly ? " (client certificate required, replaces the API key)" : " (client certificate required)";
}

/** A URL with any userinfo removed, for the startup line. */
function redactUrl(url: string): string {
  return url.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/@]*@/i, "$1«redacted»@");
}

/** The store backends `[store]` turns on, by kind, for `GET /sensor`. Memory when nothing else is. */
/** The ClickHouse store's write counters in the shape every queued store reports. */
function clickhouseWrites(stats: ClickHouseStoreStats): StoreWriteCounters {
  return { sent: stats.written, dropped: stats.dropped, failed: stats.failed, queued: stats.queued };
}

function storeKinds(config: HackerpotConfig): string[] {
  const kinds = (["file", "redis", "elastic", "postgres", "clickhouse"] as const).filter((kind) => config.store[kind].enabled);
  return kinds.length > 0 ? [...kinds] : ["memory"];
}

/** What this process has bound, by section, for `GET /sensor`. */
function boundListeners(config: HackerpotConfig, on: Record<"sentinel" | "smtp" | "ssh" | "ftp" | "telnet" | "management" | "metrics" | "dashboard", boolean>): SensorListener[] {
  const at = (host: string, port: number): string => `${host.includes(":") ? `[${host}]` : host}:${port}`;
  const list: SensorListener[] = [{ name: "server", address: at(config.server.host, config.server.port), protocol: "http" }];
  if (on.sentinel) for (const port of config.portScan.ports) list.push({ name: "port-scan", address: at(config.portScan.host, port), protocol: "tcp" });
  if (on.smtp) list.push({ name: "smtp", address: at(config.smtp.host, config.smtp.port), protocol: "smtp" });
  if (on.ssh) list.push({ name: "ssh", address: at(config.ssh.host, config.ssh.port), protocol: "ssh" });
  if (on.ftp) list.push({ name: "ftp", address: at(config.ftp.host, config.ftp.port), protocol: "ftp" });
  if (on.telnet) list.push({ name: "telnet", address: at(config.telnet.host, config.telnet.port), protocol: "telnet" });
  if (on.management) list.push({ name: "management", address: at(config.management.host, config.management.port), protocol: "http" });
  if (on.metrics) list.push({ name: "metrics", address: at(config.metrics.host, config.metrics.port), protocol: "http" });
  if (on.dashboard) list.push({ name: "dashboard", address: at(config.dashboard.host, config.dashboard.port), protocol: "http" });
  return list;
}

/** Everything on stdin, or "" when stdin is a terminal nobody is typing into. */
export async function readStdin(): Promise<string> {
  if (process.stdin.isTTY) return "";
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

const sha256Hex = (text: string): string => createHash("sha256").update(text).digest("hex");

/**
 * What a reload changed, small enough for one operator log entry: the before and after of
 * the policy and the allowlist (the two an operator most often edits), and the names of the
 * management keys added and removed. Secrets never appear, only key names.
 */
function reloadChanges(before: HackerpotConfig, after: HackerpotConfig, applied: readonly string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (applied.includes("policy")) out["policy"] = { before: before.policy, after: after.policy };
  if (applied.includes("allowlist")) {
    const was = new Set(before.allowlist);
    const now = new Set(after.allowlist);
    out["allowlist"] = { added: after.allowlist.filter((e) => !was.has(e)).slice(0, 50), removed: before.allowlist.filter((e) => !now.has(e)).slice(0, 50) };
  }
  if (applied.includes("detectors")) {
    const on = (c: HackerpotConfig): string[] => Object.entries(c.detectors).filter(([, d]) => (d as { enabled?: boolean }).enabled).map(([id]) => id);
    const was = new Set(on(before));
    const now = new Set(on(after));
    out["detectors"] = { enabled: [...now].filter((id) => !was.has(id)), disabled: [...was].filter((id) => !now.has(id)) };
  }
  if (applied.includes("management.keys")) {
    const names = (c: HackerpotConfig): string[] => [...c.management.apiKeys.map((_k, i) => `api_keys[${i}]`), ...c.management.keys.map((k) => k.name)];
    const was = new Set(names(before));
    const now = new Set(names(after));
    // A key whose name stayed and whose secret changed was rotated: by name only, never the digest.
    const digests = (c: HackerpotConfig): Map<string, string> =>
      new Map([...c.management.apiKeys.map((k, i): [string, string] => [`api_keys[${i}]`, sha256Hex(k)]), ...c.management.keys.map((k): [string, string] => [k.name, k.key !== undefined && k.key !== "" ? sha256Hex(k.key) : (k.keySha256 ?? "").toLowerCase()])]);
    const old = digests(before);
    const rotated = [...digests(after)].filter(([name, digest]) => old.has(name) && old.get(name) !== digest).map(([name]) => name);
    out["keys"] = { added: [...now].filter((n) => !was.has(n)), removed: [...was].filter((n) => !now.has(n)), ...(rotated.length > 0 ? { rotated } : {}) };
  }
  return out;
}

/**
 * The change controller `[change_control]` describes, or undefined when it is off. A file that
 * turns it off while the state file says it was approved on is itself a change to a protected
 * area: the controller is opened from the approved settings, and the hold keeps it on until a
 * second person approves turning it off.
 */
function openChangeControl(config: HackerpotConfig): ChangeControl | undefined {
  let settings = config.changeControl;
  if (!settings.enabled) {
    const approved = approvedChangeControl(settings.statePath);
    if (approved === undefined) return undefined;
    settings = { ...parseChangeControl(new Section(settings.statePath, "change_control", approved)), statePath: settings.statePath };
  }
  try {
    return new ChangeControl({
      statePath: settings.statePath,
      areas: settings.areas,
      approversMin: settings.approversMin,
      pendingTtlMs: settings.pendingTtlSeconds * 1000,
      alertAfterMs: settings.alertAfterSeconds * 1000,
      breakGlass: settings.breakGlass,
      onNotice: (message) => log({ kind: "warning", what: "change_control", detail: message }),
      onError: (error) => log({ kind: "change-control-error", error: error.message }),
    });
  } catch (err) {
    throw new ConfigError((err as Error).message);
  }
}
