import { Redis } from "ioredis";
import {
  PortScanSentinel,
  clientAnomalyDetector,
  crawlerVerificationDetector,
  credentialBruteforceDetector,
  crlfInjectionDetector,
  decoyPathDetector,
  DEFAULT_DECOY_SEED,
  decoyHoneytokens,
  decoyPathsFor,
  graphqlAbuseDetector,
  prototypePollutionDetector,
  headerAnomalyDetector,
  headerIntegrityDetector,
  honeytokenDetector,
  hostHeaderInjectionDetector,
  insecureDeserializationDetector,
  jwtWeaknessDetector,
  nosqlInjectionDetector,
  openRedirectDetector,
  pathBruteforceDetector,
  payloadInjectionDetector,
  rateSpikeDetector,
  markerDriftDetector,
  pathNoveltyDetector,
  repeatActorDetector,
  uaRotationDetector,
  scannerSignatureDetector,
  sensitiveFileDetector,
  ssrfProbeDetector,
  suspiciousMethodDetector,
  targetIntegrityDetector,
  trapDetector,
  webShellDetector,
} from "../detectors/index.js";
import { TrafficAudit } from "../audit.js";
import type { CrawlerRanges } from "../crawler-ranges.js";
import { managementApiSource, type DashboardOptions, type DashboardSource } from "../dashboard/index.js";
import { mergedSource } from "../dashboard/merged.js";
import { sensorStamp, type SensorStamp } from "../sensor.js";
import { dashboardSourceKeyEnv } from "./env.js";
import type { DecoyPath, Detector, PortScanEvent, PortScanSentinelOptions } from "../detectors/index.js";
import {
  blockAction,
  chaosAction,
  decoyContentAction,
  dripFeedAction,
  fakeDataAction,
  fakeSuccessAction,
  gzipBombAction,
  largePayloadAction,
  notFoundAction,
  passAction,
  rateLimitAction,
  redirectAction,
  tarpitAction,
} from "../actions/index.js";
import { PRESETS, PRESET_THRESHOLDS, ladderPolicy, rulePolicy } from "../policy/index.js";
import type { PresetThresholds } from "../policy/index.js";
import type { ResponseAction } from "../actions/index.js";
import type { ResponsePolicy, Rule } from "../policy/index.js";
import { ManagementServer } from "../management/index.js";
import { FileOperatorLog, type OperatorLogEntry } from "../oplog.js";
import { OperatorLogAnchor, type OperatorLogAnchorOptions } from "../oplog-anchor.js";
import type { IncidentBroker } from "../management/broker.js";
import type { EngineCounters, ManagementServerOptions } from "../management/index.js";
import type { Readiness } from "../management/readiness.js";
import { readFileSync } from "node:fs";
import { loadRulePacks, loadSigners, packDetectors, type RulePack } from "../rules/pack.js";
import type { DeceptionLayer } from "../kits/layer.js";
import { DeceptionKits, type DeceptionKitsOptions } from "../kits/service.js";
import type { KitVerifyOptions } from "../kits/store.js";
import type { ProtocolOverlay } from "../protocols/overlay.js";
import { RuleError } from "../rules/schema.js";
import { fipsMode } from "../internal/fips.js";
import { FileHoneytokenRegistry, RedisHoneytokenRegistry, type HoneytokenRegistry } from "../honeytokens/registry.js";
import { ReputationService, abuseIpdbProvider, greyNoiseProvider, type ReputationProvider, type ReputationProviderId } from "../reputation/index.js";
import { CompositeBlocklist, MemoryBlocklist, RedisBlocklist, type Blocklist } from "../blocklist.js";
import { EnforcingBlocklist, commandEnforcer, webhookEnforcer, type BlockEnforcer } from "../firewall.js";
import { SmtpHoneypot } from "../protocols/smtp/index.js";
import type { SmtpHoneypotOptions } from "../protocols/smtp/index.js";
import { SshHoneypot } from "../protocols/ssh/index.js";
import type { SshHoneypotOptions } from "../protocols/ssh/index.js";
import { FtpHoneypot } from "../protocols/ftp/index.js";
import type { FtpHoneypotOptions } from "../protocols/ftp/index.js";
import { TelnetHoneypot } from "../protocols/telnet/index.js";
import type { TelnetHoneypotOptions } from "../protocols/telnet/index.js";
import { SyslogSink } from "../notify/syslog.js";
import type { SyslogSinkOptions, SyslogTlsOptions } from "../notify/syslog.js";
import type { ListenerTlsOptions, ManagementTlsOptions } from "../management/index.js";
import { readTlsFiles, type TlsMaterial } from "../internal/tls.js";
import { SplunkHecSink, type SplunkHecSinkOptions } from "../notify/splunk.js";
import { KafkaSink, type KafkaSinkOptions } from "../notify/kafka.js";
import { SentinelSink, type SentinelSinkOptions } from "../notify/sentinel.js";
import { ChronicleSink, type ChronicleSinkOptions } from "../notify/chronicle.js";
import { parseGoogleServiceAccount, type GoogleServiceAccount } from "../notify/cloud-auth.js";
import { CaseTicketSync, type TicketConnector, type WebhookNonceStore } from "../triage/ticket-sync.js";
import { JiraTicketConnector } from "../triage/ticket-jira.js";
import { ServiceNowTicketConnector } from "../triage/ticket-servicenow.js";
import type { TicketSystem } from "../triage/cases.js";
import { OtlpExporter, type OtlpExporterOptions } from "../notify/otel.js";
import { PagerDutySink } from "../notify/pagerduty.js";
import { OpsgenieSink, parseOpsgenieResponder, type OpsgenieResponder } from "../notify/opsgenie.js";
import { ServiceNowSink, type ServiceNowSinkOptions } from "../notify/servicenow.js";
import { JiraSink, type JiraSinkOptions } from "../notify/jira.js";
import type { PagingSharedOptions, PagingSink, PagingSinkOptions } from "../notify/paging.js";
import type { ExclusiveRunner } from "../cluster/coordinator.js";
import type { PagingCommonConfig } from "./paging.js";
import { type FinishedSpan, SpanKind, Tracer } from "../notify/trace.js";
import type { DeliveryObserver } from "../notify/batch.js";
import { ConfigError, toRegExp } from "./reader.js";
import { ActorLabels } from "../labels.js";
import { MarkerCookie } from "../marker.js";
import type { ActorLabel } from "../labels.js";
import { cachingResolver, nodeDnsResolver } from "../internal/dns.js";
import { ClickHouseStore, CompositeStore, ElasticStore, FileStore, MemoryStore, RedisStore } from "../stores/index.js";
import { PostgresClientMissingError, PostgresStore } from "../stores/postgres.js";
import { effectiveClickHouseTable } from "./clickhouse.js";
import type { HoldCheck } from "../holds/index.js";
import type { HitStore, HoneypotConfig, HoneypotHit } from "../types.js";
import type { RetentionSweep } from "../stores/retention.js";
import { RecordCipher, type RecordCipherOptions } from "../stores/cipher.js";
import { Pseudonymizer } from "../privacy/pseudonym.js";
import { PseudonymizingStore } from "../privacy/store.js";
import { dashboardForwardAuthOptions, dashboardOidcOptions, dashboardSamlOptions, managementJwtOptions, tenantSettingsProblem } from "./schema.js";
import { FileScimStore, MemoryScimStore, RedisScimStore } from "../dashboard/scim.js";
import type { DashboardSamlOptions, DashboardScimOptions } from "../dashboard/types.js";
import { expandTenantTemplate } from "../tenancy.js";
import { FileTriageStore } from "../triage/file.js";
import { MemoryTriageStore } from "../triage/memory.js";
import { RedisTriageStore } from "../triage/redis.js";
import { TriageService } from "../triage/service.js";
import type { TriageStore } from "../triage/types.js";
import { CaseService, type CaseRule, type CaseServiceOptions, type CaseSlaTarget } from "../triage/case-service.js";
import type { CaseSeverity } from "../triage/cases.js";
import { pagingEscalation, WebhookEscalation, type CaseEscalationTarget } from "../triage/escalation.js";
import type { CasesConfig } from "./cases.js";
import type { OperatorLog } from "../oplog.js";
import { MAX_DASHBOARD_SOURCES, type ActorLabelConfig, type DashboardSourceConfig, type HackerpotConfig, type PolicyConfig, type PolicyRuleConfig } from "./schema.js";
import { PolicyChanges, type PolicyChangesOptions } from "../policy/changes.js";
import { FilePolicyHistory, MemoryPolicyHistory, RedisPolicyHistory, type PolicyHistoryBackend } from "../policy/history.js";

const stamps = new WeakMap<object, Readonly<SensorStamp>>();

/**
 * The identity `[sensor]` describes, stamped on every hit the engine and the protocol listeners
 * record. One frozen object per config, so every listener built from it shares the same stamp.
 */
export function buildSensorStamp(config: HackerpotConfig): Readonly<SensorStamp> {
  let stamp = stamps.get(config.sensor);
  if (stamp === undefined) {
    stamp = sensorStamp(config.sensor);
    stamps.set(config.sensor, stamp);
  }
  return stamp;
}

/**
 * Turns a validated config file into the live objects the engine runs on. Kept
 * separate from parsing so the config can be inspected (or printed) without
 * opening Redis connections or binding sockets.
 */

/** Live objects detectors share across reloads, so a rebuilt detector set keeps them. */
export interface SharedDetectorState {
  /** Published crawler ranges, filled by the refresher `standalone` starts. */
  crawlerRanges?: CrawlerRanges;
  /** The honeytoken registry, so a rebuilt honeytoken detector watches the same live set. */
  honeytokens?: HoneytokenRegistry;
  /** The active deception kits: their routes are decoys, their honeytokens watched. @experimental */
  kits?: { layer(): DeceptionLayer };
}

/** In the same order as `defaultDetectors()`, minus anything switched off. */
export function buildDetectors(config: HackerpotConfig, shared: SharedDetectorState = {}): Detector[] {
  const d = config.detectors;
  const detectors: Detector[] = [];

  // First when enabled: a crawler DNS confirms is exempted from the volume detectors after it.
  if (d["crawler-verification"].enabled) {
    const options = { ...d["crawler-verification"].options };
    if (d["crawler-verification"].publishedRanges && shared.crawlerRanges) options.ranges = shared.crawlerRanges;
    detectors.push(crawlerVerificationDetector(options));
  }
  // Early, and before anything that could answer the request first: a trap is proof.
  if (d.trap.enabled) detectors.push(trapDetector(d.trap.options));
  // Kit routes are decoys too, ahead of the file's: the decoy detector answers with the first that
  // matches, so an active kit can answer for a path the built-in set also claims. They are served
  // even with the built-in decoys off: [kits] enabled is the switch for them.
  const kitLayer = shared.kits?.layer();
  const kitDecoys = kitLayer?.decoys ?? [];
  if (d["decoy-path"].enabled) {
    // Custom decoys come first so one sharing an id with a built-in wins the match.
    detectors.push(decoyPathDetector([...kitDecoys, ...configuredDecoys(config)]));
  } else if (kitDecoys.length > 0) {
    detectors.push(decoyPathDetector(kitDecoys));
  }
  if (d["payload-injection"].enabled) detectors.push(payloadInjectionDetector(d["payload-injection"].options));
  if (d["ssrf-probe"].enabled) detectors.push(ssrfProbeDetector(d["ssrf-probe"].options));
  if (d["nosql-injection"].enabled) detectors.push(nosqlInjectionDetector(d["nosql-injection"].options));
  if (d["prototype-pollution"].enabled) detectors.push(prototypePollutionDetector(d["prototype-pollution"].options));
  if (d["insecure-deserialization"].enabled) detectors.push(insecureDeserializationDetector(d["insecure-deserialization"].options));
  if (d["graphql-abuse"].enabled) detectors.push(graphqlAbuseDetector(d["graphql-abuse"].options));
  if (d["jwt-weakness"].enabled) detectors.push(jwtWeaknessDetector(d["jwt-weakness"].options));
  if (d["crlf-injection"].enabled) detectors.push(crlfInjectionDetector(d["crlf-injection"].options));
  if (d["web-shell"].enabled) detectors.push(webShellDetector(d["web-shell"].options));
  if (d["header-anomaly"].enabled) detectors.push(headerAnomalyDetector(d["header-anomaly"].options));
  if (d["header-integrity"].enabled) detectors.push(headerIntegrityDetector(d["header-integrity"].options));
  if (d["target-integrity"].enabled) detectors.push(targetIntegrityDetector(d["target-integrity"].options));
  if (d["host-header-injection"].enabled) detectors.push(hostHeaderInjectionDetector(d["host-header-injection"].options));
  if (d["sensitive-file"].enabled) detectors.push(sensitiveFileDetector(d["sensitive-file"].options));
  if (d["open-redirect"].enabled) detectors.push(openRedirectDetector(d["open-redirect"].options));
  if (d["suspicious-method"].enabled) detectors.push(suspiciousMethodDetector(d["suspicious-method"].options));
  if (d["credential-bruteforce"].enabled) detectors.push(credentialBruteforceDetector(d["credential-bruteforce"].options));
  if (d["path-bruteforce"].enabled) detectors.push(pathBruteforceDetector(d["path-bruteforce"].options));
  if (d["path-novelty"].enabled) detectors.push(pathNoveltyDetector(d["path-novelty"].options));
  if (d["marker-drift"].enabled) detectors.push(markerDriftDetector(d["marker-drift"].options));
  if (d["scanner-signature"].enabled) detectors.push(scannerSignatureDetector(d["scanner-signature"].options));
  if (d["client-anomaly"].enabled) detectors.push(clientAnomalyDetector(d["client-anomaly"].options));
  if (d["rate-spike"].enabled) detectors.push(rateSpikeDetector(d["rate-spike"].options));
  if (d["repeat-actor"].enabled) detectors.push(repeatActorDetector(d["repeat-actor"].options));
  if (d["ua-rotation"].enabled) detectors.push(uaRotationDetector(d["ua-rotation"].options));
  // The built-in decoys' planted secrets are honeytokens too: they exist only in what the
  // decoys hand out, so one coming back is somebody using what they harvested.
  const planted = plantedHoneytokens(config);
  // The registry is watched whenever it is on, even while it is still empty: a token planted
  // later through the API or the command line must be watched without a rebuild.
  const registry = config.honeytokens.enabled ? shared.honeytokens : undefined;
  // Kit honeytokens are planted in the registry when there is one (so SSH, FTP and Telnet logins
  // see them too), and watched here directly when there is not; never both, or one use would
  // report twice.
  const kitTokens = registry === undefined ? (kitLayer?.honeytokens ?? []) : [];
  const tokens = [...(d.honeytoken.enabled ? d.honeytoken.options.tokens : []), ...planted, ...kitTokens];
  if (tokens.length > 0 || registry !== undefined) {
    detectors.push(honeytokenDetector({ ...d.honeytoken.options, tokens, ...(registry !== undefined ? { registry, registryScore: config.honeytokens.score } : {}) }));
  }
  // Signed rule packs, last: declarative rules add to the built-in detectors, never replace one.
  if (config.rules.packs.length > 0) detectors.push(...packDetectors(configuredRulePacks(config)));

  return detectors;
}

/**
 * The packs `[rules] packs` names, read and verified now. A pack that is unsigned (without
 * `allow_unsigned`), signed by a key not in `signers`, or changed since it was signed is a
 * `ConfigError`: the start, or the reload, that asked for it fails rather than running without
 * the rules somebody believes are loaded. In FIPS mode only ECDSA signatures are accepted.
 * @experimental
 */
export function configuredRulePacks(config: HackerpotConfig): RulePack[] {
  try {
    return loadRulePacks(config.rules, { fips: fipsMode() || config.security.fips });
  } catch (err) {
    if (err instanceof RuleError) throw new ConfigError(`${config.source}: [rules] ${err.message}`);
    throw err;
  }
}

/**
 * The signature checks `[kits]` describes: its signers, `allow_unsigned`, FIPS. A signer that
 * cannot be read is a `ConfigError`, so a start with an unreadable key fails rather than
 * refusing every kit.
 * @experimental
 */
export function kitVerifyOptions(config: HackerpotConfig): KitVerifyOptions {
  try {
    return { signers: loadSigners(config.kits.signers), allowUnsigned: config.kits.allowUnsigned, fips: fipsMode() || config.security.fips };
  } catch (err) {
    if (err instanceof RuleError) throw new ConfigError(`${config.source}: [kits] ${err.message}`);
    throw err;
  }
}

/**
 * The deception kits `[kits]` turns on, or undefined when kits are off. Nothing is read until
 * `reload()`: a kit that does not load is then refused and reported, never thrown, so the
 * honeypot starts without it.
 * @experimental
 */
export function createDeceptionKits(config: HackerpotConfig, options: Omit<DeceptionKitsOptions, "dir" | "verify" | "placeholders"> = {}): DeceptionKits | undefined {
  if (!config.kits.enabled) return undefined;
  return new DeceptionKits({
    ...options,
    dir: config.kits.dir,
    verify: kitVerifyOptions(config),
    placeholders: { sensor: config.sensor.id, site: config.sensor.site, hostname: config.ssh.shellHostname },
  });
}

export function buildResponseActions(config: HackerpotConfig): ResponseAction[] {
  const r = config.responses;
  const actions: ResponseAction[] = [];
  if (r.pass.enabled) actions.push(passAction());
  if (r["decoy-content"].enabled) actions.push(decoyContentAction());
  if (r["not-found"].enabled) actions.push(notFoundAction());
  if (r.redirect.enabled) actions.push(redirectAction());
  if (r.block.enabled) actions.push(blockAction(r.block.options));
  if (r.tarpit.enabled) actions.push(tarpitAction(r.tarpit.options));
  if (r["drip-feed"].enabled) actions.push(dripFeedAction(r["drip-feed"].options));
  if (r["large-payload"].enabled) actions.push(largePayloadAction(r["large-payload"].options));
  if (r["fake-success"].enabled) actions.push(fakeSuccessAction(r["fake-success"].options));
  if (r["fake-data"].enabled) actions.push(fakeDataAction(r["fake-data"].options));
  if (r["gzip-bomb"].enabled) actions.push(gzipBombAction(r["gzip-bomb"].options));
  if (r.chaos.enabled) actions.push(chaosAction(r.chaos.options));
  if (r["rate-limit"].enabled) actions.push(rateLimitAction(r["rate-limit"].options));
  return actions;
}

/** Compiles one configured rule. Patterns are compiled here; the file keeps their source text. */
function toRule(configured: PolicyRuleConfig): Rule {
  const m = configured.match;
  const paths: Array<string | RegExp> = [
    ...(m.pathPrefix ?? []),
    ...(m.pathPattern ?? []).map((pattern) =>
      toRegExp(pattern, (message) => {
        throw new ConfigError(`[policy.rules] rule "${configured.id}" path_pattern ${message}`);
      }),
    ),
  ];
  return {
    id: configured.id,
    respondWith: configured.respondWith,
    ...(configured.fallbackAction !== undefined ? { fallbackAction: configured.fallbackAction } : {}),
    ...(configured.reason !== undefined ? { reason: configured.reason } : {}),
    match: {
      ...(m.detector !== undefined ? { detector: m.detector } : {}),
      ...(m.certain !== undefined ? { certain: m.certain } : {}),
      ...(m.detectorResponds !== undefined ? { detectorResponds: m.detectorResponds } : {}),
      ...(m.minScore !== undefined ? { minScore: m.minScore } : {}),
      ...(m.maxScore !== undefined ? { maxScore: m.maxScore } : {}),
      ...(m.minConfidence !== undefined ? { minConfidence: m.minConfidence } : {}),
      ...(m.maxConfidence !== undefined ? { maxConfidence: m.maxConfidence } : {}),
      ...(m.minTotalScore !== undefined ? { minTotalScore: m.minTotalScore } : {}),
      ...(m.maxTotalScore !== undefined ? { maxTotalScore: m.maxTotalScore } : {}),
      ...(paths.length > 0 ? { path: paths } : {}),
      ...(m.method !== undefined ? { method: m.method } : {}),
      ...(m.ip !== undefined ? { ip: m.ip } : {}),
    },
  };
}

/** A `/pattern/flags` literal compiles to a regex; anything else matches as plain text. */
const ACTOR_REGEX_LITERAL = /^\/(.*)\/([a-z]*)$/s;

function patternOrText(value: string | undefined, name: string, key: string): string | RegExp | undefined {
  if (value === undefined || !ACTOR_REGEX_LITERAL.test(value)) return value;
  return toRegExp(value, (message) => {
    throw new ConfigError(`[[actors]] "${name}" ${key} ${message}`);
  });
}

function toActorLabel(configured: ActorLabelConfig): ActorLabel {
  const org = patternOrText(configured.org, configured.name, "org");
  const userAgent = patternOrText(configured.userAgent, configured.name, "user_agent");
  const hostname = patternOrText(configured.hostname, configured.name, "hostname");
  return {
    name: configured.name,
    ...(configured.note !== undefined ? { note: configured.note } : {}),
    ...(configured.hideFromFeed !== undefined ? { hideFromFeed: configured.hideFromFeed } : {}),
    match: {
      ...(configured.ip !== undefined ? { ip: configured.ip } : {}),
      ...(configured.asn !== undefined ? { asn: configured.asn } : {}),
      ...(org !== undefined ? { org } : {}),
      ...(userAgent !== undefined ? { userAgent } : {}),
      ...(hostname !== undefined ? { hostname } : {}),
    },
  };
}

/**
 * Names for known sources, or undefined when none are configured.
 *
 * A resolver is attached only when some label matches on a hostname, so a configuration that
 * names nobody by DNS never resolves anything. Even then it is never on the request path —
 * see `ActorLabels.labelFor`.
 */
export function buildActorLabels(config: HackerpotConfig, onError?: (error: unknown) => void): ActorLabels | undefined {
  if (config.actors.length === 0) return undefined;
  const needsDns = config.actors.some((actor) => actor.hostname !== undefined);
  return new ActorLabels({
    labels: config.actors.map(toActorLabel),
    ...(needsDns ? { resolver: cachingResolver(nodeDnsResolver()) } : {}),
    ...(onError !== undefined ? { onError } : {}),
  });
}

/** The marker `[markers]` describes, or undefined when it is off. */
export function buildMarkerCookie(config: HackerpotConfig): MarkerCookie | undefined {
  const m = config.markers;
  if (!m.enabled) return undefined;
  return new MarkerCookie({ secret: m.secret, name: m.name, maxAgeSeconds: m.maxAgeSeconds, secure: m.secure, sameSite: m.sameSite });
}

/** The decoys a configuration serves: its own first, then the built-ins it keeps, seeded. */
export function configuredDecoys(config: HackerpotConfig): DecoyPath[] {
  const settings = config.detectors["decoy-path"];
  const base = settings.replaceDefaults ? [] : decoyPathsFor(settings.seed ?? DEFAULT_DECOY_SEED).filter((decoy) => !settings.disabled.includes(decoy.id));
  return [...settings.decoys, ...base];
}

/** The built-in decoys' secrets to watch for, or none when those decoys are off or replaced. */
function plantedHoneytokens(config: HackerpotConfig): Array<{ value: string; label: string }> {
  const settings = config.detectors["decoy-path"];
  if (!settings.enabled || !settings.honeytokens || settings.replaceDefaults) return [];
  const serving = new Set(configuredDecoys(config).map((decoy) => decoy.id));
  // A custom decoy sharing a built-in's id replaces it, so its secrets are no longer handed out.
  const own = new Set(settings.decoys.map((decoy) => decoy.id));
  if (!["dotenv", "aws-credentials"].some((id) => serving.has(id) && !own.has(id))) return [];
  return decoyHoneytokens(settings.seed ?? DEFAULT_DECOY_SEED);
}

export function buildPolicy(config: HackerpotConfig): ResponsePolicy {
  return policyFromSpec(config.policy);
}

/**
 * The policy one `[policy]` describes. `buildPolicy` is this over a whole configuration; a
 * policy version (see `PolicyHistory`) is rebuilt through it too, so a version applied from
 * the dashboard and the same rules in the file decide every request alike.
 */
export function policyFromSpec(policy: PolicyConfig): ResponsePolicy {
  const ladder = ladderPolicy(policy.blockThreshold, policy.tarpitThreshold);
  const own = policy.rules.map(toRule);
  // The operator's own rules come first, and a rule sharing an id with one of the preset's
  // replaces it rather than colliding with it: a preset is a starting point you can override
  // one rule at a time. Anything neither covers falls through to the shipped ladder.
  const ownIds = new Set(own.map((rule) => rule.id));
  const fromPreset = policy.preset ? PRESETS[policy.preset](presetThresholds(policy)).filter((rule) => !ownIds.has(rule.id)) : [];
  const rules = [...own, ...fromPreset];
  return rules.length === 0 ? ladder : rulePolicy(rules, { fallback: ladder });
}

/** The thresholds the file set, in the shape a preset takes. Unset ones keep the preset's own default. */
function presetThresholds(policy: PolicyConfig): PresetThresholds {
  const set = policy.explicitThresholds ?? [];
  return {
    ...(set.includes("block_threshold") ? { blockThreshold: policy.blockThreshold } : {}),
    ...(set.includes("tarpit_threshold") ? { tarpitThreshold: policy.tarpitThreshold } : {}),
  };
}

const THRESHOLD_KEYS: Record<keyof PresetThresholds, "block_threshold" | "tarpit_threshold"> = { blockThreshold: "block_threshold", tarpitThreshold: "tarpit_threshold" };

/**
 * What in `[policy]` looks configured but decides nothing, in words for the startup log.
 *
 * A threshold the preset does not read, or one shadowed by a rule that matches every request,
 * used to be printed beside the active ones with nothing to tell them apart, so an edit to it
 * changed nothing and said nothing. Empty when every number in the file is in effect.
 */
export function policyNotices(config: HackerpotConfig): string[] {
  const notices: string[] = [];
  const set = config.policy.explicitThresholds ?? [];
  const preset = config.policy.preset;
  if (preset !== undefined) {
    const read = PRESET_THRESHOLDS[preset];
    const unused = (Object.keys(THRESHOLD_KEYS) as Array<keyof PresetThresholds>).filter((key) => !read.includes(key) && set.includes(THRESHOLD_KEYS[key]));
    if (unused.length > 0) {
      const names = unused.map((key) => THRESHOLD_KEYS[key]).join(" and ");
      notices.push(`[policy] ${names} ${unused.length > 1 ? "are" : "is"} not used: preset "${preset}" ${preset === "observe" ? "passes every request" : "never blocks on a score alone"}.`);
    }
  }
  const catchAll = config.policy.rules.find((rule) => Object.values(rule.match).every((value) => value === undefined));
  if (catchAll !== undefined) {
    const after = [
      ...config.policy.rules.slice(config.policy.rules.indexOf(catchAll) + 1).map((rule) => `rule "${rule.id}"`),
      ...(preset !== undefined ? [`preset "${preset}"`] : []),
      "block_threshold",
      "tarpit_threshold",
    ];
    notices.push(`[policy] rule "${catchAll.id}" matches every request, so ${after.join(", ")} ${after.length > 1 ? "are" : "is"} never consulted.`);
  }
  return notices;
}

export interface BuiltStore {
  store: HitStore;
  /** Human-readable summary of the backends in play, for the startup log. */
  describe: string;
  /**
   * The Redis client this store opened, if any. Surfaced so the blocklist can
   * share the one connection rather than opening a second to the same server.
   */
  redis?: Redis;
  /** The Postgres store, if one is configured: its queue counters feed `/metrics`. */
  postgres?: PostgresStore;
  /**
   * Connects what needs connecting before traffic. Present when a store loads an optional
   * package: a missing `pg` is a `ConfigError` here, at startup, not a store error per hit.
   */
  start?(): Promise<void>;
  /** Releases anything the store owns (currently the Redis connection). */
  close(): Promise<void>;
  /** The ClickHouse store, when `[store.clickhouse]` is on: its write buffer's counters feed `/metrics`. @experimental */
  clickhouse?: ClickHouseStore;
  /** Present when `[privacy] pseudonymize` is on: the wrapper writing tokens, and its pseudonymiser. */
  privacy?: { store: PseudonymizingStore; pseudonymizer: Pseudonymizer };
  /** The file store, when `[store.file]` is on: the archive tier asks it which segments are held. @experimental */
  file?: FileStore;
}

/** What the stores report that is neither a hit nor an error. */
export interface StoreHooks {
  /** A retention sweep removed something. */
  onSweep?: (sweep: RetentionSweep) => void;
  /** Gates the sweeps of shared stores (Redis, Elasticsearch, Postgres): a cluster coordinator's `runExclusive`. Per-process stores always sweep. */
  exclusive?: ExclusiveRunner;
  /** Legal holds every store's retention and erasure honour. @experimental */
  holds?: HoldCheck;
  /** The archive tier's say before the file store prunes a segment: true keeps it. @experimental */
  retainArchive?: (segment: string) => boolean;
  /** Told about each segment the file store rolls, for the archive tier. @experimental */
  onArchived?: (segment: string) => void;
}

/**
 * The file store's encryption settings, with `key_file` read. Undefined when nothing is
 * configured. A key file that cannot be read or holds no usable key is a config error: the
 * alternative is a store that silently writes plain text, or refuses every write, at runtime.
 */
export function fileEncryption(config: HackerpotConfig): RecordCipherOptions | undefined {
  const settings = config.store.file;
  let key = settings.key;
  if (key === "" && settings.keyFile !== "") {
    try {
      key = readFileSync(settings.keyFile, "utf8").trim();
    } catch (err) {
      throw new ConfigError(`[store.file] key_file "${settings.keyFile}" could not be read: ${(err as Error).message}`);
    }
    if (key === "") throw new ConfigError(`[store.file] key_file "${settings.keyFile}" is empty`);
  }
  // With a key service the data key arrives in `key` once resolveConfigSecrets has unwrapped it
  // (stores/data-keys.ts); a config that skipped that step must not fall back to writing plain.
  if (settings.encrypt && key === "" && settings.kms !== "") throw new ConfigError("[store.file] kms: the data key has not been unwrapped; build from the config resolveConfigSecrets() returns");
  if (settings.encrypt && key === "") throw new ConfigError("[store.file] encrypt is on but no key is set: set HIT_LOG_KEY, key or key_file (openssl rand -base64 32)");
  // A key without `encrypt` is a decrypt-only key, like `old_keys`: it reads lines written
  // while encryption was on, and nothing new is sealed.
  const current = settings.encrypt ? key : "";
  const old = [...settings.oldKeys, ...(!settings.encrypt && key !== "" ? [key] : [])];
  if (current === "" && old.length === 0) return undefined;
  const options: RecordCipherOptions = { oldKeys: old };
  if (current !== "") options.key = current;
  return options;
}

/** The pseudonymiser `[privacy]` describes, or undefined when pseudonymisation is off. */
export function buildPseudonymizer(config: HackerpotConfig): Pseudonymizer | undefined {
  const p = config.privacy;
  if (!p.pseudonymize) return undefined;
  if (p.key === "") throw new ConfigError("[privacy] pseudonymize is on but no key is set: set PRIVACY_KEY or [privacy] key");
  return new Pseudonymizer({ key: p.key, keepPrefixV4: p.keepPrefixV4, keepPrefixV6: p.keepPrefixV6, previousKeys: p.previousKeys });
}

/**
 * The key prefix the Redis store writes under: `[store.redis] key_prefix`, followed by the
 * tenant and a colon when `tenant_namespacing` is on, so each tenant's hits and scores sit
 * under a prefix of their own and a Redis ACL can be written per tenant.
 */
export function effectiveRedisPrefix(config: HackerpotConfig): string {
  const settings = config.store.redis;
  return settings.tenantNamespacing && config.sensor.tenant !== "" ? `${settings.keyPrefix}${config.sensor.tenant}:` : settings.keyPrefix;
}

/** `[store.file] path` with `{tenant}` replaced by `[sensor] tenant`. */
export function effectiveFilePath(config: HackerpotConfig): string {
  return expandTenantTemplate(config.store.file.path, config.sensor.tenant === "" ? undefined : config.sensor.tenant);
}

/**
 * The retention every store uses on this sensor: `[tenants.<tenant>] retention` when this
 * sensor's tenant sets one, else the store's own `retention`.
 */
export function effectiveRetentionSeconds(config: HackerpotConfig, own: number): number {
  const tenant = config.sensor.tenant;
  const override = tenant === "" ? 0 : (config.tenants[tenant]?.retentionSeconds ?? 0);
  return override > 0 ? override : own;
}

export function createStore(config: HackerpotConfig, onError?: (error: Error) => void, hooks: StoreHooks = {}): BuiltStore {
  // Refused before any connection opens: a prefix or path meant for one tenant must never be
  // written as everybody's.
  const tenantProblem = tenantSettingsProblem(config);
  if (tenantProblem !== undefined) throw new ConfigError(tenantProblem);
  const backends: HitStore[] = [];
  const names: string[] = [];
  let redis: Redis | undefined;
  /** Every backend with something to stop (a sweep timer), closed with the store. */
  const closers: Array<{ close(): unknown }> = [];
  // Both can refuse the config (a missing key), so they are resolved before any connection opens.
  const pseudonymizer = buildPseudonymizer(config);
  const encryption = config.store.file.enabled ? fileEncryption(config) : undefined;

  if (config.store.redis.enabled) {
    const settings = config.store.redis;
    // Bounded failure, not an unbounded wait. `maxRetriesPerRequest: null` — ioredis's
    // "queue the command and retry until the server comes back" mode — meant that when
    // Redis went down, `scoreFor()` never settled. That call is on the **request path**:
    // the engine awaits it for every request, and `HoneypotEngine.safeScore` wraps it in
    // a try/catch precisely so a flaky store degrades to a score of 0 rather than
    // failing the request. A promise that never settles never reaches that catch, so
    // the designed degradation could not happen: instead every request hung, ioredis's
    // offline queue grew at the attacker's chosen rate, and in middleware mode the host
    // application hung along with it. A dead logging backend must cost us the log, not
    // the service.
    //
    // `commandTimeout` covers the other half — a server that holds the connection open
    // and stops answering, which retry counting alone never notices.
    redis = new Redis(settings.url, {
      lazyConnect: false,
      maxRetriesPerRequest: settings.maxRetriesPerRequest > 0 ? settings.maxRetriesPerRequest : null,
      ...(settings.commandTimeoutMs > 0 ? { commandTimeout: settings.commandTimeoutMs } : {}),
    });
    const retentionSeconds = effectiveRetentionSeconds(config, settings.retentionSeconds);
    const options: ConstructorParameters<typeof RedisStore>[0] = { client: redis, keyPrefix: effectiveRedisPrefix(config), maxHits: settings.maxHits };
    if (settings.scoreTtlSeconds > 0) options.scoreTtlSeconds = settings.scoreTtlSeconds;
    if (hooks.holds) options.holds = hooks.holds;
    if (retentionSeconds > 0) {
      options.retentionSeconds = retentionSeconds;
      if (hooks.onSweep) options.onSweep = hooks.onSweep;
      if (hooks.exclusive) options.exclusive = hooks.exclusive;
      if (onError) options.onError = onError;
    }
    const store = new RedisStore(options);
    closers.push(store);
    backends.push(store);
    names.push(`redis(${settings.url}${settings.tenantNamespacing ? `, prefix ${effectiveRedisPrefix(config)}` : ""}${settings.scoreTtlSeconds > 0 ? `, ttl=${settings.scoreTtlSeconds}s` : ""}${retentionSeconds > 0 ? `, retention=${retentionSeconds}s` : ""})`);
  }
  if (config.store.elastic.enabled) {
    const settings = config.store.elastic;
    const options: ConstructorParameters<typeof ElasticStore>[0] = { node: settings.node, index: settings.index, maxHits: settings.maxHits, refresh: settings.refresh };
    if (settings.timeoutMs > 0) options.timeoutMs = settings.timeoutMs;
    if (settings.schema !== "native") options.schema = settings.schema;
    if (settings.apiKey) options.apiKey = settings.apiKey;
    if (settings.username) {
      options.username = settings.username;
      options.password = settings.password;
    }
    if (onError) options.onError = onError;
    if (hooks.holds) options.holds = hooks.holds;
    const retentionSeconds = effectiveRetentionSeconds(config, settings.retentionSeconds);
    if (retentionSeconds > 0) {
      options.retentionSeconds = retentionSeconds;
      options.retentionMode = settings.ilm ? "ilm" : "delete_by_query";
      if (hooks.onSweep) options.onSweep = hooks.onSweep;
      // Several tenants' sensors may share an index, each with its own retention: a sensor
      // with a tenant sweeps only that tenant's documents.
      if (config.sensor.tenant !== "") options.retentionTenant = config.sensor.tenant;
      if (hooks.exclusive) options.exclusive = hooks.exclusive;
    }
    const store = new ElasticStore(options);
    closers.push(store);
    backends.push(store);
    names.push(`elastic(${settings.node}/${settings.index}${settings.schema === "ecs" ? ", ecs" : ""}${retentionSeconds > 0 ? `, retention=${retentionSeconds}s${settings.ilm ? " via ILM" : ""}` : ""})`);
  }
  let postgres: PostgresStore | undefined;
  if (config.store.postgres.enabled) {
    const settings = config.store.postgres;
    const options: ConstructorParameters<typeof PostgresStore>[0] = {
      connectionString: settings.url,
      schema: settings.schema,
      table: settings.table,
      partition: settings.partition,
      poolSize: settings.poolSize,
      statementTimeoutMs: settings.statementTimeoutMs,
      connectTimeoutMs: settings.connectTimeoutMs,
      maxHits: settings.maxHits,
      batchSize: settings.batchSize,
      flushMs: settings.flushMs,
      maxQueued: settings.maxQueued,
      migrateOnStart: settings.migrateOnStart,
      scoreRefreshMs: settings.scoreRefreshSeconds * 1000,
      maxScoreEntries: settings.maxScoreEntries,
    };
    if (settings.password !== "") options.password = settings.password;
    if (settings.tls) {
      const ca = readCa("[store.postgres] tls_ca", settings.tlsCa);
      options.tls = { rejectUnauthorized: settings.tlsVerify, ...(ca !== undefined ? { ca } : {}) };
    }
    if (onError) options.onError = onError;
    const retentionSeconds = effectiveRetentionSeconds(config, settings.retentionSeconds);
    if (retentionSeconds > 0) {
      options.retentionSeconds = retentionSeconds;
      if (hooks.onSweep) options.onSweep = hooks.onSweep;
      // As with Elasticsearch: tenants sharing a table each keep their own retention, by row.
      if (config.sensor.tenant !== "") options.retentionTenant = config.sensor.tenant;
    }
    if (hooks.exclusive) options.exclusive = hooks.exclusive;
    if (hooks.holds) options.holds = hooks.holds;
    postgres = new PostgresStore(options);
    closers.push(postgres);
    backends.push(postgres);
    // The host only: the URL may carry a user and password.
    names.push(`postgres(${postgresHost(settings.url)}/${postgres.target}, ${settings.partition} partitions${retentionSeconds > 0 ? `, retention=${retentionSeconds}s` : ""})`);
  }
  let clickhouse: ClickHouseStore | undefined;
  if (config.store.clickhouse.enabled) {
    const settings = config.store.clickhouse;
    const table = effectiveClickHouseTable(settings, config.sensor.tenant);
    const retentionSeconds = effectiveRetentionSeconds(config, settings.retentionSeconds);
    // The TTL is the table's, so a tenant's own retention needs a table of its own: on a shared
    // table each tenant's sensor would set its age over the others' rows at every start.
    if (retentionSeconds !== settings.retentionSeconds && !settings.table.includes("{tenant}")) {
      throw new ConfigError(`[store.clickhouse] table: [tenants.${config.sensor.tenant}] sets its own retention, and a ClickHouse TTL covers a whole table; put {tenant} in the table name (e.g. "hackerpot_hits_{tenant}")`);
    }
    const options: ConstructorParameters<typeof ClickHouseStore>[0] = {
      url: settings.url,
      database: settings.database,
      table,
      timeoutMs: settings.timeoutMs,
      scoreTimeoutMs: settings.scoreTimeoutMs,
      scoreCacheMs: settings.scoreCacheMs,
      maxHits: settings.maxHits,
      batchSize: settings.batchSize,
      flushIntervalMs: settings.flushIntervalMs,
      maxBuffered: settings.maxBuffered,
      asyncInsert: settings.asyncInsert,
      engine: settings.engine,
      cluster: settings.cluster,
      retentionSeconds,
      eraseMode: settings.eraseMode,
    };
    if (settings.username !== "") {
      options.username = settings.username;
      options.password = settings.password;
    }
    if (onError) options.onError = onError;
    // A TTL cannot skip held rows: with holds on, retention is a sweep and the TTL is removed.
    if (hooks.holds) {
      options.holds = hooks.holds;
      if (hooks.onSweep) options.onSweep = hooks.onSweep;
      if (hooks.exclusive) options.exclusive = hooks.exclusive;
    }
    clickhouse = new ClickHouseStore(options);
    closers.push(clickhouse);
    backends.push(clickhouse);
    names.push(`clickhouse(${settings.url.replace(/\/\/[^/@]*@/, "//«redacted»@")}/${settings.database}.${table}${settings.engine === "ReplicatedMergeTree" ? ", replicated" : ""}${retentionSeconds > 0 ? (hooks.holds ? `, retention=${retentionSeconds}s by sweep (holds)` : `, ttl=${retentionSeconds}s`) : ""})`);
  }
  let file: FileStore | undefined;
  if (config.store.file.enabled) {
    const settings = config.store.file;
    const options: ConstructorParameters<typeof FileStore>[0] = {
      path: effectiveFilePath(config),
      loadOnStart: settings.loadOnStart,
      maxBytes: settings.maxBytes,
      maxArchives: settings.maxArchives,
      maxArchiveAgeMs: settings.maxArchiveAgeSeconds * 1000,
      compressArchives: settings.compressArchives,
      maxScoreEntries: settings.maxScoreEntries,
      redact: settings.redact,
      secretHeaders: settings.secretHeaders,
      includeHeaders: settings.includeHeaders,
      includeBody: settings.includeBody,
      annotations: settings.annotations,
    };
    if (onError) options.onError = onError;
    if (encryption) options.encryption = encryption;
    if (hooks.holds) options.holds = hooks.holds;
    if (hooks.retainArchive) options.retainArchive = hooks.retainArchive;
    if (hooks.onArchived) options.onArchived = hooks.onArchived;
    file = new FileStore(options);
    backends.push(file);
    names.push(`file(${options.path}${settings.maxBytes > 0 ? `, roll at ${Math.round(settings.maxBytes / 1024 / 1024)}MB x${settings.maxArchives}` : ""}${settings.redact ? ", redacted" : ", UNREDACTED"}${file.encrypted ? ", encrypted" : ", plain"})`);
  }

  const close = async (): Promise<void> => {
    // Flush buffered hits before the process exits — writes are batched and async now,
    // so a shutdown that skipped this would drop whatever had not reached disk yet.
    if (file) await file.close();
    for (const closer of closers) await closer.close();
    if (redis) await redis.quit();
  };

  let built: BuiltStore;
  if (backends.length === 0) {
    const memory = config.store.memory;
    const options: ConstructorParameters<typeof MemoryStore>[0] = { maxHits: memory.maxHits, maxScoreEntries: memory.maxScoreEntries };
    if (hooks.holds) options.holds = hooks.holds;
    const retentionSeconds = effectiveRetentionSeconds(config, memory.retentionSeconds);
    if (retentionSeconds > 0) {
      options.retentionMs = retentionSeconds * 1000;
      if (hooks.onSweep) options.onSweep = hooks.onSweep;
    }
    const store = new MemoryStore(options);
    closers.push(store);
    built = { store, describe: `memory(max ${memory.maxHits}${retentionSeconds > 0 ? `, retention=${retentionSeconds}s` : ""})`, close };
  } else {
    built =
      backends.length === 1
        ? { store: backends[0]!, describe: names[0]!, close }
        : { store: new CompositeStore(backends[0]!, ...backends.slice(1)), describe: `composite[${names.join(" + ")}]`, close };
    // Only persisting backends are wrapped: the memory store keeps nothing past the process,
    // which is where real addresses are allowed to live.
    if (pseudonymizer) {
      const store = new PseudonymizingStore(built.store, pseudonymizer);
      built = { ...built, store, describe: `pseudonymized(key ${pseudonymizer.keyId}) ${built.describe}`, privacy: { store, pseudonymizer } };
    }
  }
  if (redis) built.redis = redis;
  if (postgres) {
    const store = postgres;
    built.postgres = store;
    built.start = async () => {
      try {
        await store.start();
      } catch (err) {
        if (err instanceof PostgresClientMissingError) throw new ConfigError(err.message);
        throw err;
      }
    };
  }
  if (clickhouse) built.clickhouse = clickhouse;
  if (file) built.file = file;
  return built;
}

/** The host a Postgres URL names, for logs: never the user or password. */
function postgresHost(url: string): string {
  try {
    const parsed = new URL(url);
    return `${parsed.hostname || "localhost"}${parsed.port !== "" ? `:${parsed.port}` : ""}`;
  } catch {
    return "postgres";
  }
}

export interface BuiltBlocklist {
  blocklist: Blocklist;
  describe: string;
  /**
   * Where IOC ingest must write. By default a separate NON-enforcing child of a
   * CompositeBlocklist: an ingested IP is short-circuited by the honeypot, but its
   * block never reaches the firewall enforcer, because CompositeBlocklist.block()
   * only ever writes to the primary child. Feeds are hearsay; locally-observed
   * attacks are first-hand evidence, and only the latter earns a firewall rule.
   *
   * With `[intel] enforce = true` this is the enforcing blocklist itself — the one
   * explicit opt-in that lets a feed drive the firewall.
   */
  ingestTarget?: Blocklist;
}

/**
 * Where "this IP is blocked" lives. Memory (the default) is per-instance and
 * lost on restart; redis makes blocks survive restarts and apply across every
 * replica. The redis backend deliberately reuses the store's connection — the
 * schema refuses `backend = "redis"` without a configured [store.redis], so a
 * client is guaranteed here.
 */
export function createBlocklist(config: HackerpotConfig, redis?: Redis, onError?: (error: Error) => void): BuiltBlocklist {
  let blocklist: Blocklist;
  let describe: string;

  if (config.blocklist.backend === "redis") {
    if (!redis) throw new ConfigError('[blocklist] backend = "redis" requires a configured [store.redis] connection');
    blocklist = new RedisBlocklist({ client: redis, keyPrefix: config.blocklist.keyPrefix });
    describe = `redis(${config.blocklist.keyPrefix})`;
  } else {
    blocklist = new MemoryBlocklist({ maxEntries: config.blocklist.maxEntries });
    // Report the cap the way the memory store already reports its own: an operator
    // reading the startup banner can see every ceiling that is actually in force.
    describe = `memory(max ${config.blocklist.maxEntries})`;
  }

  const settings = config.blocklist.enforcer;
  if (!settings.enabled) return withIngestTarget(config, blocklist, describe);

  // argv is assembled from a real TOML array, so the no-shell guarantee is
  // structural: there is no single string a pipeline could hide in. The library
  // validates the IP before substituting it, so config re-encodes nothing.
  let enforce: BlockEnforcer;
  if (settings.command !== "") {
    const options: Parameters<typeof commandEnforcer>[0] = { argv: [settings.command, ...settings.args], timeoutMs: settings.timeoutMs, windowMs: settings.windowMs };
    // 0 means "unset" here — leave the library default rather than passing it through.
    if (settings.maxPerWindow > 0) options.maxPerWindow = settings.maxPerWindow;
    if (onError) options.onError = onError;
    enforce = commandEnforcer(options);
    describe += ` + enforce(command:${settings.command})`;
  } else {
    const options: Parameters<typeof webhookEnforcer>[0] = { url: settings.webhook, windowMs: settings.windowMs };
    if (settings.maxPerWindow > 0) options.maxPerWindow = settings.maxPerWindow;
    if (settings.secret) options.secret = settings.secret;
    if (Object.keys(settings.headers).length > 0) options.headers = settings.headers;
    if (onError) options.onError = onError;
    enforce = webhookEnforcer(options);
    describe += ` + enforce(webhook)`;
  }

  return withIngestTarget(config, new EnforcingBlocklist(blocklist, enforce, onError), describe);
}

/**
 * Wraps the operator's blocklist so IOC ingest writes somewhere that cannot reach
 * the enforcer, unless they explicitly asked for it.
 */
function withIngestTarget(config: HackerpotConfig, local: Blocklist, describe: string): BuiltBlocklist {
  if (!config.intel.enabled) return { blocklist: local, describe };
  if (config.intel.enforce) {
    // Explicit opt-in: ingested hearsay is treated exactly like first-hand evidence.
    return { blocklist: local, describe: `${describe} + intel(enforcing)`, ingestTarget: local };
  }
  // The ingest child gets the same ceiling as the local one: it holds hearsay, which is
  // exactly the list an over-eager or poisoned feed would try to grow without bound.
  const feed = new MemoryBlocklist({ maxEntries: config.blocklist.maxEntries });
  return {
    blocklist: new CompositeBlocklist(local, feed),
    describe: `${describe} + intel(non-enforcing)`,
    ingestTarget: feed,
  };
}

export function createPortScanSentinel(config: HackerpotConfig, onEvent: (event: PortScanEvent) => void, isAllowlisted?: (ip: string) => boolean): PortScanSentinel | undefined {
  const settings = config.portScan;
  if (!settings.enabled || settings.ports.length === 0) return undefined;
  const options: PortScanSentinelOptions = {
    ports: settings.ports,
    host: settings.host,
    scanThreshold: settings.scanThreshold,
    maxTrackedIps: settings.maxTrackedIps,
    retentionMs: settings.retentionMs,
    onEvent,
  };
  if (settings.banner) options.banner = settings.banner;
  if (isAllowlisted) options.isAllowlisted = isAllowlisted;
  return new PortScanSentinel(options);
}

/**
 * What the active deception kits change about a protocol listener: the overlay it reads when a
 * connection opens, and the SSH identification string, which only a start can apply.
 * @experimental
 */
export interface ProtocolDeception {
  overlay: () => ProtocolOverlay | undefined;
  sshIdent?: string | undefined;
}

/**
 * The SMTP honeypot, if the config turns it on. Like the port-scan sentinel it is
 * a TCP listener independent of the HTTP engine, but it shares the same store, so
 * mail-side incidents accumulate against the same per-IP score and surface in the
 * management API alongside HTTP hits.
 */
export function createSmtpHoneypot(config: HackerpotConfig, store: HitStore, onHit: (hit: HoneypotHit) => void, onError?: (error: unknown) => void, isAllowlisted?: (ip: string) => boolean, tracer?: Tracer, deception?: ProtocolDeception): SmtpHoneypot | undefined {
  const settings = config.smtp;
  if (!settings.enabled) return undefined;
  const options: SmtpHoneypotOptions = {
    port: settings.port,
    host: settings.host,
    banner: settings.banner,
    hostname: settings.hostname,
    localDomains: settings.localDomains,
    maxConnections: settings.maxConnections,
    maxSessionMs: settings.maxSessionMs,
    captureBody: settings.captureBody,
    maxBodyChars: settings.maxBodyChars,
    store,
    onHit,
    sensor: buildSensorStamp(config),
  };
  if (onError) options.onError = onError;
  if (settings.dropAboveScore > 0) options.dropAboveScore = settings.dropAboveScore;
  if (isAllowlisted) options.isAllowlisted = isAllowlisted;
  if (tracer) options.tracer = tracer;
  if (deception) options.overlay = deception.overlay;
  return new SmtpHoneypot(options);
}

/**
 * The SSH honeypot, if the config turns it on. Like the SMTP one it shares the
 * store, so credential brute-force from an IP already probing over HTTP stacks
 * onto the same score.
 *
 * Host keys are read here rather than at parse time, so validating a config never
 * touches private key material on disk.
 */
export function createSshHoneypot(config: HackerpotConfig, store: HitStore, onHit: (hit: HoneypotHit) => void, onError?: (error: unknown) => void, isAllowlisted?: (ip: string) => boolean, tracer?: Tracer, deception?: ProtocolDeception): SshHoneypot | undefined {
  const settings = config.ssh;
  if (!settings.enabled) return undefined;

  const hostKeys = [...settings.hostKeys];
  for (const path of settings.hostKeyFiles) {
    try {
      hostKeys.push(readFileSync(path, "utf8"));
    } catch (err) {
      throw new ConfigError(`[ssh] host_key_files: cannot read ${path}: ${(err as Error).message}`);
    }
  }

  const options: SshHoneypotOptions = {
    port: settings.port,
    host: settings.host,
    ident: settings.ident,
    maxAuthAttempts: settings.maxAuthAttempts,
    maxConnections: settings.maxConnections,
    interactive: settings.interactive,
    acceptOnAttempt: settings.acceptOnAttempt,
    shellHostname: settings.shellHostname,
    maxCommands: settings.maxCommands,
    maxCommandLength: settings.maxCommandLength,
    maxSessionMs: settings.maxSessionMs,
    store,
    onHit,
    sensor: buildSensorStamp(config),
  };
  // An empty list means "generate an ephemeral key at startup", which is what a
  // honeypot wants — never pass [] through as if it were a configured key set.
  if (hostKeys.length > 0) options.hostKeys = hostKeys;
  if (settings.dropAboveScore > 0) options.dropAboveScore = settings.dropAboveScore;
  if (onError) options.onError = onError;
  if (isAllowlisted) options.isAllowlisted = isAllowlisted;
  if (tracer) options.tracer = tracer;
  if (deception) options.overlay = deception.overlay;
  // ssh2 fixes the identification string when the server is built: a kit's applies from the next start.
  if (deception?.sshIdent !== undefined) options.ident = deception.sshIdent;
  return new SshHoneypot(options);
}

/**
 * The FTP honeypot, if the config turns it on. Shares the store with every other
 * listener, so an IP brute-forcing FTP credentials stacks onto the same score it is
 * accruing over HTTP.
 */
export function createFtpHoneypot(config: HackerpotConfig, store: HitStore, onHit: (hit: HoneypotHit) => void, onError?: (error: unknown) => void, isAllowlisted?: (ip: string) => boolean, tracer?: Tracer, deception?: ProtocolDeception): FtpHoneypot | undefined {
  const settings = config.ftp;
  if (!settings.enabled) return undefined;
  const options: FtpHoneypotOptions = {
    port: settings.port,
    host: settings.host,
    banner: settings.banner,
    maxAuthAttempts: settings.maxAuthAttempts,
    maxConnections: settings.maxConnections,
    interactive: settings.interactive,
    acceptOnAttempt: settings.acceptOnAttempt,
    maxCommands: settings.maxCommands,
    maxCommandLength: settings.maxCommandLength,
    maxSessionMs: settings.maxSessionMs,
    store,
    onHit,
    sensor: buildSensorStamp(config),
  };
  if (onError) options.onError = onError;
  if (settings.dropAboveScore > 0) options.dropAboveScore = settings.dropAboveScore;
  if (isAllowlisted) options.isAllowlisted = isAllowlisted;
  if (tracer) options.tracer = tracer;
  if (deception) options.overlay = deception.overlay;
  return new FtpHoneypot(options);
}

/**
 * The Telnet honeypot, if the config turns it on. The highest-volume of the protocol
 * listeners in practice — port 23 is swept continuously by IoT botnets — and it
 * shares the store like the rest.
 */
export function createTelnetHoneypot(config: HackerpotConfig, store: HitStore, onHit: (hit: HoneypotHit) => void, onError?: (error: unknown) => void, isAllowlisted?: (ip: string) => boolean, tracer?: Tracer, deception?: ProtocolDeception): TelnetHoneypot | undefined {
  const settings = config.telnet;
  if (!settings.enabled) return undefined;
  const options: TelnetHoneypotOptions = {
    port: settings.port,
    host: settings.host,
    banner: settings.banner,
    hostname: settings.hostname,
    maxAuthAttempts: settings.maxAuthAttempts,
    maxConnections: settings.maxConnections,
    interactive: settings.interactive,
    acceptOnAttempt: settings.acceptOnAttempt,
    maxCommands: settings.maxCommands,
    maxCommandLength: settings.maxCommandLength,
    maxSessionMs: settings.maxSessionMs,
    store,
    onHit,
    sensor: buildSensorStamp(config),
  };
  if (onError) options.onError = onError;
  if (settings.dropAboveScore > 0) options.dropAboveScore = settings.dropAboveScore;
  if (isAllowlisted) options.isAllowlisted = isAllowlisted;
  if (tracer) options.tracer = tracer;
  if (deception) options.overlay = deception.overlay;
  return new TelnetHoneypot(options);
}

/**
 * The syslog forwarder, if the config turns it on.
 *
 * Deliberately independent of the management API: shipping to a SIEM should not
 * require also standing up a REST service over the captured data.
 */
export function createSyslogSink(config: HackerpotConfig, onError?: (error: Error) => void): SyslogSink | undefined {
  const settings = config.syslog;
  if (!settings.enabled) return undefined;
  const options: SyslogSinkOptions = {
    host: settings.host,
    port: settings.port,
    protocol: settings.protocol,
    format: settings.format,
    facility: settings.facility,
    severity: settings.severity,
    hostname: settings.hostname,
    minScore: settings.minScore,
    maxBytes: settings.maxBytes,
    includeBody: settings.includeBody,
    redact: settings.redact,
    maskIp: settings.maskIp,
  };
  if (onError) options.onError = onError;
  const tls = syslogTlsOptions(config);
  if (tls) options.tls = tls;
  return new SyslogSink(options);
}

/**
 * Reads a CA bundle named in the file, at startup, so a wrong path is a startup error naming
 * the key rather than every delivery failing with a TLS error later.
 */
function readCa(key: string, path: string): Buffer | undefined {
  if (path === "") return undefined;
  try {
    return readFileSync(path);
  } catch (error) {
    throw new ConfigError(`${key}: cannot read the CA bundle "${path}": ${(error as Error).message}`);
  }
}

/** The Splunk HEC sink, if the config turns it on. */
export function createSplunkSink(config: HackerpotConfig, onError?: (error: Error) => void, onDelivery?: DeliveryObserver): SplunkHecSink | undefined {
  const s = config.splunk;
  if (!s.enabled) return undefined;
  const options: SplunkHecSinkOptions = {
    url: s.url,
    token: s.token,
    index: s.index,
    source: s.source,
    sourcetype: s.sourcetype,
    // Empty falls back to the sensor id, so a fleet's events say which sensor sent them.
    host: s.host || buildSensorStamp(config).id,
    format: s.format,
    batchSize: s.batchSize,
    flushMs: s.flushMs,
    maxQueued: s.maxQueued,
    timeoutMs: s.timeoutMs,
    minScore: s.minScore,
    redact: s.redact,
    maskIp: s.maskIp,
    includeBody: s.includeBody,
  };
  const ca = readCa("[splunk] ca", s.ca);
  if (ca !== undefined) options.ca = ca;
  if (onError) options.onError = onError;
  if (onDelivery) options.onDelivery = onDelivery;
  return new SplunkHecSink(options);
}

/** The Microsoft Sentinel sink, if the config turns it on. @experimental */
export function createSentinelSink(config: HackerpotConfig, onError?: (error: Error) => void, onDelivery?: DeliveryObserver): SentinelSink | undefined {
  const s = config.sentinel;
  if (!s.enabled) return undefined;
  const options: SentinelSinkOptions = {
    endpoint: s.endpoint,
    dcrImmutableId: s.dcrImmutableId,
    stream: s.stream,
    tenantId: s.tenantId,
    clientId: s.clientId,
    clientSecret: s.clientSecret,
    authorityUrl: s.authorityUrl,
    scope: s.scope,
    format: s.format,
    batchSize: s.batchSize,
    flushMs: s.flushMs,
    maxQueued: s.maxQueued,
    timeoutMs: s.timeoutMs,
    minScore: s.minScore,
    redact: s.redact,
    maskIp: s.maskIp,
    includeBody: s.includeBody,
  };
  if (onError) options.onError = onError;
  if (onDelivery) options.onDelivery = onDelivery;
  return new SentinelSink(options);
}

/** The Google SecOps (Chronicle) sink, if the config turns it on. The key file is read here, at startup. @experimental */
export function createChronicleSink(config: HackerpotConfig, onError?: (error: Error) => void, onDelivery?: DeliveryObserver): ChronicleSink | undefined {
  const c = config.chronicle;
  if (!c.enabled) return undefined;
  let account: GoogleServiceAccount;
  try {
    account = c.credentialsFile !== "" ? parseGoogleServiceAccount(readFileSync(c.credentialsFile, "utf8")) : parseGoogleServiceAccount(JSON.stringify({ client_email: c.clientEmail, private_key: c.privateKey }));
  } catch (error) {
    throw new ConfigError(`[chronicle] ${c.credentialsFile !== "" ? "credentials_file" : "private_key"}: ${(error as Error).message}`);
  }
  const options: ChronicleSinkOptions = {
    customerId: c.customerId,
    region: c.region,
    account,
    mode: c.mode,
    format: c.format,
    batchSize: c.batchSize,
    flushMs: c.flushMs,
    maxQueued: c.maxQueued,
    timeoutMs: c.timeoutMs,
    minScore: c.minScore,
    redact: c.redact,
    maskIp: c.maskIp,
    includeBody: c.includeBody,
  };
  if (c.endpoint !== "") options.endpoint = c.endpoint;
  if (c.logType !== "") options.logType = c.logType;
  if (c.namespace !== "") options.namespace = c.namespace;
  if (onError) options.onError = onError;
  if (onDelivery) options.onDelivery = onDelivery;
  return new ChronicleSink(options);
}

/** The options every paging sink takes from its section's shared keys. */
function pagingOptions(config: HackerpotConfig, key: string, c: PagingCommonConfig, onError?: (error: Error) => void, shared?: PagingSharedOptions): PagingSinkOptions & { ca?: Buffer } {
  const options: PagingSinkOptions & { ca?: Buffer } = {
    proofOnly: c.proofOnly,
    minScore: c.minScore,
    highScore: c.highScore,
    redact: c.redact,
    maskIp: c.maskIp,
    groupBy: c.groupBy,
    maxPerHour: c.maxPerHour,
    maxUpdates: c.maxUpdates,
    updateWindowMs: c.updateWindowSeconds * 1000,
    resolveAfterMs: c.resolveAfterSeconds * 1000,
    groupTtlMs: c.groupTtlSeconds * 1000,
    maxGroups: c.maxGroups,
    maxQueued: c.maxQueued,
    timeoutMs: c.timeoutMs,
    maxRetries: c.maxRetries,
  };
  if (config.dashboard.publicUrl !== "") options.dashboardUrl = config.dashboard.publicUrl;
  const ca = readCa(`[${key}] ca`, c.ca);
  if (ca !== undefined) options.ca = ca;
  if (onError) options.onError = onError;
  if (shared) options.shared = shared;
  return options;
}

/** The PagerDuty sink, if the config turns it on. */
export function createPagerDutySink(config: HackerpotConfig, onError?: (error: Error) => void, shared?: PagingSharedOptions): PagerDutySink | undefined {
  const c = config.pagerduty;
  if (!c.enabled) return undefined;
  return new PagerDutySink({ ...pagingOptions(config, "pagerduty", c, onError, shared), routingKey: c.routingKey, url: c.url, severity: c.severity, component: c.component, group: c.group });
}

/** The Opsgenie sink, if the config turns it on. */
export function createOpsgenieSink(config: HackerpotConfig, onError?: (error: Error) => void, shared?: PagingSharedOptions): OpsgenieSink | undefined {
  const c = config.opsgenie;
  if (!c.enabled) return undefined;
  const responders = c.responders.map(parseOpsgenieResponder).filter((r): r is OpsgenieResponder => r !== undefined);
  return new OpsgenieSink({ ...pagingOptions(config, "opsgenie", c, onError, shared), apiKey: c.apiKey, region: c.region, ...(c.url !== "" ? { url: c.url } : {}), responders, tags: c.tags, priority: c.priority });
}

/** The ServiceNow sink, if the config turns it on. */
export function createServiceNowSink(config: HackerpotConfig, onError?: (error: Error) => void, shared?: PagingSharedOptions): ServiceNowSink | undefined {
  const c = config.servicenow;
  if (!c.enabled) return undefined;
  const options: ServiceNowSinkOptions = {
    ...pagingOptions(config, "servicenow", c, onError, shared),
    instance: c.instance,
    table: c.table,
    category: c.category,
    urgency: c.urgency,
    impact: c.impact,
    autoClose: c.autoClose,
    closeCode: c.closeCode,
  };
  if (c.clientId !== "") {
    options.clientId = c.clientId;
    options.clientSecret = c.clientSecret;
  } else {
    options.username = c.username;
    options.password = c.password;
  }
  if (c.assignmentGroup !== "") options.assignmentGroup = c.assignmentGroup;
  if (c.caller !== "") options.caller = c.caller;
  return new ServiceNowSink(options);
}

/** The Jira sink, if the config turns it on. */
export function createJiraSink(config: HackerpotConfig, onError?: (error: Error) => void, shared?: PagingSharedOptions): JiraSink | undefined {
  const c = config.jira;
  if (!c.enabled) return undefined;
  const options: JiraSinkOptions = {
    ...pagingOptions(config, "jira", c, onError, shared),
    baseUrl: c.baseUrl,
    deployment: c.deployment,
    project: c.project,
    issueType: c.issueType,
    labels: c.labels,
    priority: c.priority,
    fields: c.fields,
    autoClose: c.autoClose,
    closeTransition: c.closeTransition,
  };
  if (c.pat !== "") options.pat = c.pat;
  else {
    options.email = c.email;
    options.apiToken = c.apiToken;
  }
  return new JiraSink(options);
}

/**
 * Every paging and ticketing sink the config turns on, each reporting under its own name.
 * Built here rather than at the first incident, so a bad CA path or a missing credential is a
 * startup error.
 */
export function createPagingSinks(config: HackerpotConfig, onError?: (sink: string, error: Error) => void, shared?: PagingSharedOptions): PagingSink[] {
  const report = (sink: string) => (onError ? (error: Error) => onError(sink, error) : undefined);
  return [
    createPagerDutySink(config, report("pagerduty"), shared),
    createOpsgenieSink(config, report("opsgenie"), shared),
    createServiceNowSink(config, report("servicenow"), shared),
    createJiraSink(config, report("jira"), shared),
  ].filter((sink): sink is PagerDutySink | OpsgenieSink | ServiceNowSink | JiraSink => sink !== undefined);
}

/**
 * The Kafka sink, if the config turns it on. Call `start()` on it before traffic: that is
 * where a missing `kafkajs` is reported.
 */
export function createKafkaSink(config: HackerpotConfig, onError?: (error: Error) => void, onDelivery?: DeliveryObserver): KafkaSink | undefined {
  const k = config.kafka;
  if (!k.enabled) return undefined;
  const options: KafkaSinkOptions = {
    brokers: k.brokers,
    topic: k.topic,
    clientId: k.clientId,
    format: k.format,
    acks: k.acks,
    batchSize: k.batchSize,
    flushMs: k.flushMs,
    maxQueued: k.maxQueued,
    timeoutMs: k.timeoutMs,
    minScore: k.minScore,
    redact: k.redact,
    maskIp: k.maskIp,
    includeBody: k.includeBody,
  };
  if (k.sasl.mechanism !== "none") options.sasl = { mechanism: k.sasl.mechanism, username: k.sasl.username, password: k.sasl.password };
  if (k.ssl.enabled) {
    const ca = readCa("[kafka.ssl] ca", k.ssl.ca);
    options.ssl = ca === undefined && k.ssl.rejectUnauthorized ? true : { ...(ca !== undefined ? { ca } : {}), rejectUnauthorized: k.ssl.rejectUnauthorized };
  }
  if (onError) options.onError = onError;
  if (onDelivery) options.onDelivery = onDelivery;
  return new KafkaSink(options);
}

/**
 * The OTLP exporter, if the config turns it on. `metricsSource` is the Prometheus exposition
 * to push; without it only log records are exported.
 *
 * @experimental
 */
export function createOtelExporter(config: HackerpotConfig, metricsSource?: () => string | Promise<string>, onError?: (error: Error) => void, onDelivery?: DeliveryObserver): OtlpExporter | undefined {
  const o = config.otel;
  if (!o.enabled) return undefined;
  const options: OtlpExporterOptions = {
    endpoint: o.endpoint,
    headers: o.headers,
    logs: o.logs,
    metrics: o.metrics,
    traces: o.traces,
    intervalMs: o.intervalMs,
    // The sensor's identity as OpenTelemetry resource attributes; the file's own win.
    resourceAttributes: (() => {
      const stamp = buildSensorStamp(config);
      return { "service.instance.id": stamp.id, "host.name": stamp.id, ...(stamp.site !== undefined ? { "hackerpot.site": stamp.site } : {}), ...o.resourceAttributes };
    })(),
    batchSize: o.batchSize,
    flushMs: o.flushMs,
    maxQueued: o.maxQueued,
    timeoutMs: o.timeoutMs,
    minScore: o.minScore,
    redact: o.redact,
    maskIp: o.maskIp,
  };
  const ca = readCa("[otel] ca", o.ca);
  if (ca !== undefined) options.ca = ca;
  if (metricsSource) options.metricsSource = metricsSource;
  if (onError) options.onError = onError;
  if (onDelivery) options.onDelivery = onDelivery;
  return new OtlpExporter(options);
}

/**
 * The span recorder, if `[otel]` is on with `traces = true`. `exporter` receives kept spans;
 * pass the exporter's `exportSpans` (read late, since the tracer is built before the exporter).
 */
export function createTracer(config: HackerpotConfig, exporter: (spans: FinishedSpan[]) => void): Tracer | undefined {
  const o = config.otel;
  if (!o.enabled || !o.traces) return undefined;
  return new Tracer({ exporter, sampleRatio: o.traceSampleRatio, trustedSources: o.trustTraceparentFrom });
}

/** Delivery spans for a sink's batches: failures always kept, successes at the tracer's ratio. */
export function deliverySpans(tracer: Tracer | undefined): DeliveryObserver | undefined {
  if (tracer === undefined) return undefined;
  return (attempt) => {
    tracer.record(
      "hackerpot.sink.deliver",
      SpanKind.CLIENT,
      attempt.startMs,
      attempt.endMs,
      { "hackerpot.sink": attempt.sink, "hackerpot.sink.batch_size": attempt.size, "hackerpot.sink.attempt": attempt.attempt, "hackerpot.sink.outcome": attempt.outcome },
      attempt.outcome === "sent" ? {} : { force: true, error: attempt.error ?? attempt.outcome },
    );
  };
}

/**
 * The operator-facing API, if the config turns it on. Bound separately from the
 * honeypot listener and on loopback by default — it exposes captured attacker
 * data and must never share the attacker-facing interface.
 */
export function createManagementServer(
  config: HackerpotConfig,
  store: HitStore,
  onError?: (error: Error) => void,
  metrics?: () => Record<string, number> | Promise<Record<string, number>>,
  detectorFailures?: () => Map<string, number> | Record<string, number>,
  /** Fan-out to share, so one publish feeds the live feed, the counters and every other sink. */
  broker?: IncidentBroker,
  /** What the engine counts that no incident carries: exemptions and evaluation time. */
  engineCounters?: () => EngineCounters,
  /** Where refused calls are recorded and what `GET /oplog` reads. See `createOperatorLog`. */
  operatorLog?: ManagementServerOptions["operatorLog"],
  /** What `GET /ready` reports, shared with the metrics listener. */
  readiness?: Readiness,
  /** Data-subject requests, IOC address reveal and the outgoing webhook transform. See `ManagementServerOptions`. */
  privacy?: Pick<ManagementServerOptions, "privacy" | "revealAddress" | "outgoing">,
  /** What `GET /sensor` answers. See `ManagementServerOptions.sensor`. */
  sensor?: ManagementServerOptions["sensor"],
  /** Incident triage, when `[triage]` is on. See `createTriageService`. */
  triage?: TriageService,
  /** Spans per management request. See `createTracer`. */
  tracer?: Tracer,
  /** The honeytoken and case routes, and the service-level counters. See `ManagementServerOptions`. */
  extras?: Pick<ManagementServerOptions, "honeytokens" | "cases" | "caseSync" | "serviceLevels">,
): ManagementServer | undefined {
  const settings = config.management;
  if (!settings.enabled) return undefined;
  const options: ManagementServerOptions = {
    store,
    host: settings.host,
    port: settings.port,
    apiKeys: settings.apiKeys,
    websocket: settings.websocket,
    webhooks: settings.webhooks,
    webhookGlobalMaxPerMinute: settings.webhookGlobalMaxPerMinute,
    keys: settings.keys,
  };
  if (settings.rateLimit > 0) options.rateLimit = settings.rateLimit;
  if (settings.tenantRateLimit > 0) options.tenantRateLimit = settings.tenantRateLimit;
  if (settings.jwt.enabled) options.jwt = managementJwtOptions(settings.jwt);
  const tls = managementTlsOptions(config);
  if (tls) options.tls = tls;
  if (operatorLog) options.operatorLog = operatorLog;
  if (onError) options.onError = onError;
  if (metrics) options.metrics = metrics;
  if (detectorFailures) options.detectorFailures = detectorFailures;
  if (broker) options.broker = broker;
  if (engineCounters) options.engineCounters = engineCounters;
  if (readiness) options.readiness = readiness;
  options.intelExport = config.intel.export;
  if (privacy?.privacy) options.privacy = privacy.privacy;
  if (privacy?.revealAddress) options.revealAddress = privacy.revealAddress;
  if (privacy?.outgoing) options.outgoing = privacy.outgoing;
  if (sensor) options.sensor = sensor;
  if (triage) options.triage = triage;
  if (tracer) options.tracer = tracer;
  if (extras?.honeytokens) options.honeytokens = extras.honeytokens;
  if (extras?.cases) options.cases = extras.cases;
  if (extras?.caseSync) options.caseSync = extras.caseSync;
  if (extras?.serviceLevels) options.serviceLevels = extras.serviceLevels;
  return new ManagementServer(options);
}

/**
 * Reads the PEM files a section names, turning a read or parse failure into a config error
 * that names the key — at startup, and again on every SIGHUP for a certificate rotation.
 */
function tlsFiles(section: string, files: Parameters<typeof readTlsFiles>[1]): TlsMaterial {
  try {
    return readTlsFiles(section, files);
  } catch (err) {
    throw new ConfigError((err as Error).message);
  }
}

/** `[syslog]`'s certificates, read from disk, or undefined when the transport is not TLS. */
export function syslogTlsOptions(config: HackerpotConfig): SyslogTlsOptions | undefined {
  const s = config.syslog;
  if (s.protocol !== "tls") return undefined;
  const material = tlsFiles("syslog", { ca: { key: "ca", path: s.ca }, cert: { key: "cert", path: s.cert }, key: { key: "key", path: s.key } });
  return { ...material, rejectUnauthorized: s.rejectUnauthorized, ...(s.servername !== "" ? { servername: s.servername } : {}) };
}

/** `[management]`'s certificates, read from disk, or undefined when it serves plain HTTP. */
export function managementTlsOptions(config: HackerpotConfig): ManagementTlsOptions | undefined {
  const m = config.management;
  if (m.tlsCert === "") return undefined;
  const material = tlsFiles("management", { cert: { key: "tls_cert", path: m.tlsCert }, key: { key: "tls_key", path: m.tlsKey }, ca: { key: "tls_ca", path: m.tlsCa } });
  return { cert: material.cert!, key: material.key!, ...(material.ca ? { ca: material.ca } : {}), clientAuth: m.clientAuth, clientCertAuthOnly: m.clientCertAuthOnly };
}

/** `[metrics]`'s certificates, read from disk, or undefined when it serves plain HTTP. */
export function metricsTlsOptions(config: HackerpotConfig): ListenerTlsOptions | undefined {
  const m = config.metrics;
  if (m.tlsCert === "") return undefined;
  const material = tlsFiles("metrics", { cert: { key: "tls_cert", path: m.tlsCert }, key: { key: "tls_key", path: m.tlsKey }, ca: { key: "tls_ca", path: m.tlsCa } });
  return { cert: material.cert!, key: material.key!, ...(material.ca ? { ca: material.ca } : {}), clientAuth: m.clientAuth };
}

/**
 * The operator log, if `[oplog]` turns it on. `onEntry` receives each entry once it is on
 * disk, for forwarding; see `operatorLogForwarder`.
 */
export function createOperatorLog(config: HackerpotConfig, onError?: (error: Error) => void, onEntry?: (entry: OperatorLogEntry) => void): FileOperatorLog | undefined {
  const settings = config.oplog;
  if (!settings.enabled) return undefined;
  return new FileOperatorLog({
    path: settings.path,
    maxBytes: settings.maxBytes,
    keep: settings.keep,
    ...(onError ? { onError } : {}),
    ...(onEntry ? { onEntry } : {}),
  });
}

/**
 * The time-stamp anchoring `[oplog.anchor]` describes, for a live operator log, or undefined
 * when it is off. Reads the CA bundle now, so a missing or empty file stops startup rather
 * than failing every anchor later.
 */
export function createOperatorLogAnchor(
  config: HackerpotConfig,
  log: FileOperatorLog,
  callbacks: Pick<OperatorLogAnchorOptions, "onAnchor" | "onError"> = {},
): OperatorLogAnchor | undefined {
  const settings = config.oplog.anchor;
  if (!settings.enabled) return undefined;
  let trusted: Buffer;
  try {
    trusted = readFileSync(settings.caFile);
  } catch (error) {
    throw new ConfigError(`[oplog.anchor] ca_file ${settings.caFile}: ${(error as Error).message}`);
  }
  try {
    return new OperatorLogAnchor({
      log,
      tsaUrl: settings.tsaUrl,
      trusted,
      intervalSeconds: settings.intervalSeconds,
      policy: settings.policy === "" ? undefined : settings.policy,
      timeoutMs: settings.timeoutMs,
      ...callbacks,
    });
  } catch (error) {
    throw new ConfigError(`[oplog.anchor] ca_file ${settings.caFile}: ${(error as Error).message}`);
  }
}

export interface BuiltEngineConfig extends BuiltStore {
  config: HoneypotConfig;
  /** Summary of the blocklist backend, for the startup log. */
  blocklistDescribe: string;
  /** Where IOC ingest must write — see `BuiltBlocklist.ingestTarget`. */
  ingestTarget?: Blocklist;
  /** The honeytoken registry, when `[honeytokens]` is on. Closed by `close()`. */
  honeytokens?: HoneytokenRegistry;
}

/**
 * Assembles the full `HoneypotConfig` a `HoneypotEngine`/`HoneypotServer` takes.
 * The caller supplies `onHit`, since where alerts go is a property of the
 * deployment rather than of the config file.
 */
/** Where a background failure came from, so it can be reported as itself. */
export type BuiltErrorSource = "store" | "enforce" | "honeytokens";

/** What `[honeytokens]` supplies to every token generated from this config. */
export function honeytokenDefaults(config: HackerpotConfig): { publicUrl: string; urlPrefix: string; dnsZone: string; databaseHost: string } {
  const h = config.honeytokens;
  return { publicUrl: h.publicUrl, urlPrefix: h.urlPrefix, dnsZone: h.dnsZone, databaseHost: h.databaseHost };
}

/**
 * The honeytoken registry `[honeytokens]` describes, or undefined when it is off. The file
 * backing is sealed with the `[store.file]` key whenever one is configured, since the registry
 * holds token material and is as much a secret as the hit log.
 */
export function createHoneytokenRegistry(config: HackerpotConfig, redis?: Redis, onError?: (error: Error) => void): HoneytokenRegistry | undefined {
  const settings = config.honeytokens;
  if (!settings.enabled) return undefined;
  const encryption = fileEncryption(config);
  const cipher = encryption ? new RecordCipher(encryption) : undefined;
  const common = { urlPrefix: settings.urlPrefix, maxTokens: settings.maxTokens, refreshMs: settings.refreshSeconds * 1000, ...(onError ? { onError } : {}), ...(cipher ? { cipher } : {}) };
  if (settings.backend === "redis") {
    if (!redis) throw new ConfigError('[honeytokens] backend = "redis" requires a configured [store.redis] connection');
    return new RedisHoneytokenRegistry({ ...common, client: redis, keyPrefix: config.store.redis.keyPrefix });
  }
  try {
    return new FileHoneytokenRegistry({ ...common, path: settings.path });
  } catch (err) {
    throw new ConfigError(`[honeytokens] path "${settings.path}" could not be read: ${(err as Error).message}`);
  }
}

/**
 * The reputation service `[reputation]` describes, or undefined when it is off. Built by the
 * caller rather than inside `buildHoneypotConfig`, because what it says (a quota spent, a
 * provider failing) goes to the caller's log.
 */
export function buildReputationService(
  config: HackerpotConfig,
  hooks: { onError?: (error: Error, provider: ReputationProviderId) => void; onNotice?: (message: string) => void; fetch?: Parameters<typeof abuseIpdbProvider>[0]["fetch"] } = {},
): ReputationService | undefined {
  const r = config.reputation;
  if (!r.enabled) return undefined;
  const providers: Array<{ provider: ReputationProvider; limits: { requestsPerMinute: number; dailyQuota: number } }> = [];
  if (r.abuseipdb.enabled) {
    providers.push({
      provider: abuseIpdbProvider({ apiKey: r.abuseipdb.apiKey, maxAgeDays: r.abuseipdb.maxAgeDays, maliciousAt: r.abuseipdb.maliciousAt, suspiciousAt: r.abuseipdb.suspiciousAt, ...(hooks.fetch ? { fetch: hooks.fetch } : {}) }),
      limits: { requestsPerMinute: r.abuseipdb.requestsPerMinute, dailyQuota: r.abuseipdb.dailyQuota },
    });
  }
  if (r.greynoise.enabled) {
    providers.push({
      provider: greyNoiseProvider({ edition: r.greynoise.edition, ...(r.greynoise.apiKey ? { apiKey: r.greynoise.apiKey } : {}), ...(hooks.fetch ? { fetch: hooks.fetch } : {}) }),
      limits: { requestsPerMinute: r.greynoise.requestsPerMinute, dailyQuota: r.greynoise.dailyQuota },
    });
  }
  return new ReputationService({
    providers,
    scoreBump: r.scoreBump,
    cacheSize: r.cacheSize,
    ttlMs: r.ttlSeconds * 1000,
    negativeTtlMs: r.negativeTtlSeconds * 1000,
    timeoutMs: r.timeoutMs,
    maxPending: r.maxPending,
    ...(hooks.onError ? { onError: hooks.onError } : {}),
    ...(hooks.onNotice ? { onNotice: hooks.onNotice } : {}),
  });
}

export function buildHoneypotConfig(
  config: HackerpotConfig,
  onHit?: (hit: HoneypotHit) => void | Promise<void>,
  /**
   * Background failures that must never throw into a request. `source` matters:
   * an unreachable Elasticsearch and a failing firewall command are different
   * problems with different fixes, and reporting both under one label sends the
   * operator to the wrong config section.
   */
  onError?: (error: Error, source: BuiltErrorSource) => void,
  shared: SharedDetectorState = {},
  storeHooks: StoreHooks = {},
): BuiltEngineConfig {
  const built = createStore(config, onError && ((error) => onError(error, "store")), storeHooks);
  const { blocklist, describe: blocklistDescribe, ingestTarget } = createBlocklist(
    config,
    built.redis,
    onError && ((error) => onError(error, "enforce")),
  );
  // Before the detectors, which watch it. Kept on `shared` so a reload's rebuild watches the same set.
  const honeytokens = createHoneytokenRegistry(config, built.redis, onError && ((error) => onError(error, "honeytokens")));
  if (honeytokens) shared.honeytokens = honeytokens;
  const honeypot: HoneypotConfig = {
    detectors: buildDetectors(config, shared),
    responseActions: buildResponseActions(config),
    policy: buildPolicy(config),
    store: built.store,
    blocklist,
    allowlist: config.allowlist,
    activityWindowMs: config.engine.activityWindowMs,
    fingerprintWindowMs: config.engine.fingerprintWindowMs,
    detectorTimeoutMs: config.engine.detectorTimeoutMs,
    shadowDetectors: config.engine.shadowDetectors,
    sensor: buildSensorStamp(config),
    proxy: {
      trustProxy: config.server.trustProxy,
      ...(config.server.trustedProxies !== undefined ? { trustedProxies: config.server.trustedProxies } : {}),
      ...(config.server.proxyHops !== undefined ? { hops: config.server.proxyHops } : {}),
      ...(config.server.forwardedHeader !== undefined ? { header: config.server.forwardedHeader } : {}),
    },
    ignorePaths: [
      ...config.engine.ignorePaths,
      ...config.engine.ignorePathPatterns.map((pattern) =>
        toRegExp(pattern, (message) => {
          throw new ConfigError(`[engine] ignore_path_patterns ${message}`);
        }),
      ),
    ],
  };
  if (Object.keys(config.serviceTokens.tokens).length > 0) honeypot.serviceTokens = { header: config.serviceTokens.header, tokens: config.serviceTokens.tokens };
  if (config.audit.enabled) honeypot.audit = buildAudit(config);
  // Names for known sources. Only ever additive: a label changes what an incident is called,
  // never whether it is one.
  const labels = buildActorLabels(config);
  if (labels) honeypot.labels = labels;
  const markers = buildMarkerCookie(config);
  if (markers) honeypot.markers = markers;
  if (onHit) honeypot.onHit = onHit;
  if (honeytokens) honeypot.honeytokens = honeytokens;
  const close = honeytokens
    ? async (): Promise<void> => {
        await honeytokens.close();
        await built.close();
      }
    : built.close;
  const result: BuiltEngineConfig = { ...built, close, config: honeypot, blocklistDescribe, ...(honeytokens ? { honeytokens } : {}) };
  if (ingestTarget) result.ingestTarget = ingestTarget;
  return result;
}

/** Command-line sources when given, else the file's; each with a key, or a config error naming where to put one. */
function resolveDashboardSources(config: HackerpotConfig, overrides: DashboardSourceOverrides): DashboardSourceConfig[] {
  const env = overrides.env ?? process.env;
  const fromEnv = (name: string): string => env[dashboardSourceKeyEnv(name)]?.trim() ?? "";
  const listed: DashboardSourceConfig[] = (overrides.sources !== undefined && overrides.sources.length > 0 ? overrides.sources : config.dashboard.sources).map((source) => ({
    name: source.name,
    managementUrl: source.managementUrl,
    apiKey: source.apiKey !== undefined && source.apiKey !== "" ? source.apiKey : fromEnv(source.name),
    tenants: "tenants" in source && source.tenants !== undefined ? [...source.tenants] : [],
  }));
  if (listed.length > MAX_DASHBOARD_SOURCES) throw new ConfigError(`${listed.length} dashboard sources given; at most ${MAX_DASHBOARD_SOURCES} are read`);
  const seen = new Set<string>();
  for (const source of listed) {
    if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(source.name)) throw new ConfigError(`dashboard source "${source.name}": a name must be lowercase letters, digits, _ and -, at most 32 characters`);
    if (seen.has(source.name)) throw new ConfigError(`dashboard source "${source.name}" is given twice`);
    seen.add(source.name);
    if (!/^https?:\/\//i.test(source.managementUrl)) throw new ConfigError(`dashboard source "${source.name}": the management URL must be http(s), got "${source.managementUrl}"`);
    if (source.apiKey === "") throw new ConfigError(`dashboard source "${source.name}" has no API key: set api_key in [[dashboard.sources]], or ${dashboardSourceKeyEnv(source.name)}`);
  }
  return listed;
}

/** The traffic audit `[audit]` describes. Started by the caller, which decides where anomalies go. */
export function buildAudit(config: HackerpotConfig): TrafficAudit {
  const a = config.audit;
  return new TrafficAudit({
    windowMs: a.windowSeconds * 1000,
    baselineMs: a.baselineSeconds * 1000,
    minSamples: a.minSamples,
    cooldownMs: a.cooldownSeconds * 1000,
    campaignMinIps: a.campaignMinIps,
  });
}

/** What `createTriageService` built, and how to describe and release it. */
export interface BuiltTriage {
  service: TriageService;
  /** One line for the startup log, e.g. `file(data/triage.jsonl, encrypted)`. */
  describe: string;
  /** Stops the timer, waits for queued writes, and closes a Redis connection this opened. */
  close(): Promise<void>;
}

/**
 * The triage service `[triage]` describes, or undefined when it is off. Not started: the caller
 * awaits `service.start()` once it is ready to match suppressions.
 *
 * `redis` is the `[store.redis]` connection when the caller already has one (the standalone
 * service does); without it, a Redis-backed triage store opens its own from `[store.redis]`,
 * which is what `hackerpot dashboard` does, having no hit store of its own.
 */
export function createTriageService(
  config: HackerpotConfig,
  options: { redis?: Redis | undefined; operatorLog?: OperatorLog | undefined; onError?: (error: Error) => void; exclusive?: ExclusiveRunner | undefined } = {},
): BuiltTriage | undefined {
  const t = config.triage;
  if (!t.enabled) return undefined;
  let store: TriageStore;
  let describe: string;
  let ownRedis: Redis | undefined;
  if (t.store === "file") {
    const encryption = fileEncryption(config);
    store = new FileTriageStore({ path: t.path, maxRecords: t.maxRecords, maxCases: config.cases.maxCases, ...(encryption ? { encryption } : {}), ...(options.onError ? { onError: options.onError } : {}) });
    describe = `file(${t.path}${encryption?.key !== undefined ? ", encrypted" : ""})`;
  } else if (t.store === "redis") {
    const settings = config.store.redis;
    let client = options.redis;
    if (client === undefined) {
      // The same bounded-failure settings as the hit store's connection: a Redis that stops
      // answering fails a triage call rather than hanging it.
      ownRedis = new Redis(settings.url, {
        lazyConnect: false,
        maxRetriesPerRequest: settings.maxRetriesPerRequest > 0 ? settings.maxRetriesPerRequest : null,
        ...(settings.commandTimeoutMs > 0 ? { commandTimeout: settings.commandTimeoutMs } : {}),
      });
      client = ownRedis;
    }
    store = new RedisTriageStore({ client, keyPrefix: settings.keyPrefix, maxRecords: t.maxRecords, maxCases: config.cases.maxCases });
    describe = `redis(${settings.keyPrefix}triage:*)`;
  } else {
    store = new MemoryTriageStore({ maxRecords: t.maxRecords, maxCases: config.cases.maxCases });
    describe = "memory";
  }
  const service = new TriageService({
    store,
    ...(options.operatorLog ? { operatorLog: options.operatorLog } : {}),
    ...(options.onError ? { onError: options.onError } : {}),
    maxComments: t.maxComments,
    maxCommentChars: t.maxCommentChars,
    maxSuppressions: t.maxSuppressions,
    maxSuppressionDays: t.maxSuppressionDays,
    retentionMs: t.retentionSeconds * 1000,
    refreshMs: t.refreshSeconds * 1000,
    // Only a Redis store is shared; a file or memory store belongs to this process and sweeps here.
    ...(t.store === "redis" && options.exclusive ? { exclusive: options.exclusive } : {}),
  });
  return {
    service,
    describe,
    async close() {
      await service.close();
      if (ownRedis) await ownRedis.quit().catch(() => ownRedis?.disconnect());
    },
  };
}

/**
 * The case service `[cases]` describes, over the triage service's store, or undefined when cases
 * (or triage) are off. Not started: the caller awaits `start()`.
 *
 * Escalation targets are resolved when a breach happens, not here: `pagingSinks` is read then,
 * so the service can be built before the paging sinks are. `isLeader` is the leader-election
 * hook; without it every process checks targets (see `CaseService`).
 * @experimental
 */
export function createCaseService(
  config: HackerpotConfig,
  triage: TriageService | undefined,
  options: { operatorLog?: OperatorLog | undefined; onError?: (error: Error) => void; pagingSinks?: () => readonly PagingSink[]; isLeader?: () => boolean; onChange?: CaseServiceOptions["onChange"] } = {},
): CaseService | undefined {
  const c = config.cases;
  if (!c.enabled || triage === undefined) return undefined;
  const targets: CaseEscalationTarget[] = [];
  if (c.escalation.webhookUrl !== "") {
    targets.push(new WebhookEscalation({ url: c.escalation.webhookUrl, ...(c.escalation.webhookSecret !== "" ? { secret: c.escalation.webhookSecret } : {}), timeoutMs: c.escalation.timeoutMs }));
  }
  for (const name of c.escalation.paging) targets.push(pagingEscalation(name, () => options.pagingSinks?.().find((sink) => sink.id === name)));
  const sla: Partial<Record<CaseSeverity, CaseSlaTarget>> = {};
  for (const [severity, target] of Object.entries(c.sla) as Array<[CaseSeverity, CasesConfig["sla"][CaseSeverity]]>) {
    if (target.acknowledgeSeconds > 0 || target.resolveSeconds > 0) sla[severity] = { acknowledgeMs: target.acknowledgeSeconds * 1000, resolveMs: target.resolveSeconds * 1000 };
  }
  const rules: CaseRule[] = c.rules.map((rule) => ({
    name: rule.name,
    ...(rule.detector.length > 0 ? { detector: rule.detector } : {}),
    ...(rule.site.length > 0 ? { site: rule.site } : {}),
    ...(rule.sensorTag.length > 0 ? { sensorTag: rule.sensorTag } : {}),
    ...(rule.tenant.length > 0 ? { tenant: rule.tenant } : {}),
    ...(rule.minScore > 0 ? { minScore: rule.minScore } : {}),
    severity: rule.severity,
    ...(rule.owner !== "" ? { owner: rule.owner } : {}),
    ...(rule.group !== "" ? { group: rule.group } : {}),
    ...(rule.tags.length > 0 ? { tags: rule.tags } : {}),
    groupBy: rule.groupBy,
    ...(rule.title !== "" ? { title: rule.title } : {}),
  }));
  return new CaseService({
    store: triage.store,
    ...(options.operatorLog ? { operatorLog: options.operatorLog } : {}),
    ...(options.onError ? { onError: options.onError } : {}),
    ...(options.isLeader ? { isLeader: options.isLeader } : {}),
    ...(options.onChange ? { onChange: options.onChange } : {}),
    maxIncidents: c.maxIncidents,
    maxTimeline: c.maxTimeline,
    maxComments: config.triage.maxComments,
    maxCommentChars: config.triage.maxCommentChars,
    sla,
    checkMs: c.checkSeconds * 1000,
    escalation: targets,
    maxEscalationsPerHour: c.escalation.maxPerHour,
    rules,
    maxQueue: c.maxQueue,
    ...(config.dashboard.publicUrl !== "" ? { dashboardUrl: config.dashboard.publicUrl } : {}),
  });
}

/**
 * Two-way ticket sync over a running case service, if `[cases.sync]` turns it on. The caller
 * hands `caseChanged` to the case service's `onChange` and starts the sync.
 * @experimental
 */
export function createCaseSync(config: HackerpotConfig, cases: CaseService | undefined, options: { operatorLog?: OperatorLog | undefined; onError?: (error: Error) => void; isLeader?: () => boolean; sharedNonces?: WebhookNonceStore } = {}): CaseTicketSync | undefined {
  const sync = config.cases.sync;
  if (!sync.enabled || cases === undefined) return undefined;
  const connectors: TicketConnector[] = [];
  const openAt: Partial<Record<TicketSystem, CaseSeverity>> = {};
  const dashboardUrl = config.dashboard.publicUrl !== "" ? { dashboardUrl: config.dashboard.publicUrl } : {};
  const j = sync.jira;
  if (j.enabled) {
    const ca = readCa("[cases.sync.jira] ca", j.ca);
    connectors.push(
      new JiraTicketConnector({
        baseUrl: j.baseUrl,
        deployment: j.deployment,
        ...(j.email !== "" ? { email: j.email } : {}),
        ...(j.apiToken !== "" ? { apiToken: j.apiToken } : {}),
        ...(j.pat !== "" ? { pat: j.pat } : {}),
        project: j.project,
        issueType: j.issueType,
        labels: j.labels,
        inbound: j.inbound,
        outbound: j.outbound,
        users: j.users,
        comments: j.comments,
        webhookAuth: j.webhookAuth,
        webhookSecret: j.webhookSecret,
        timeoutMs: j.timeoutMs,
        ...(ca !== undefined ? { ca } : {}),
        ...dashboardUrl,
      }),
    );
    if (j.openAt !== "off") openAt.jira = j.openAt;
  }
  const s = sync.servicenow;
  if (s.enabled) {
    const ca = readCa("[cases.sync.servicenow] ca", s.ca);
    connectors.push(
      new ServiceNowTicketConnector({
        instance: s.instance,
        ...(s.username !== "" ? { username: s.username } : {}),
        ...(s.password !== "" ? { password: s.password } : {}),
        ...(s.clientId !== "" ? { clientId: s.clientId, clientSecret: s.clientSecret } : {}),
        table: s.table,
        ...(s.assignmentGroup !== "" ? { assignmentGroup: s.assignmentGroup } : {}),
        category: s.category,
        inbound: s.inbound,
        outbound: s.outbound,
        users: s.users,
        commentField: s.commentField,
        comments: s.comments,
        closeCode: s.closeCode,
        webhookSecret: s.webhookSecret,
        timeoutMs: s.timeoutMs,
        ...(ca !== undefined ? { ca } : {}),
        ...dashboardUrl,
      }),
    );
    if (s.openAt !== "off") openAt.servicenow = s.openAt;
  }
  return new CaseTicketSync({
    cases,
    connectors,
    openAt,
    pollMs: sync.pollSeconds * 1000,
    webhookWindowMs: sync.webhookWindowSeconds * 1000,
    maxQueued: sync.maxQueue,
    maxRetries: sync.maxRetries,
    ...(options.isLeader ? { isLeader: options.isLeader } : {}),
    ...(options.sharedNonces ? { sharedNonces: options.sharedNonces } : {}),
    ...(options.operatorLog ? { operatorLog: options.operatorLog } : {}),
    ...(options.onError ? { onError: options.onError } : {}),
  });
}

/** The dashboard listener `[dashboard]` describes, for `startDashboard`. */
export function buildDashboardOptions(config: HackerpotConfig): DashboardOptions {
  const d = config.dashboard;
  const options: DashboardOptions = {
    host: d.host,
    port: d.port,
    basePath: d.basePath,
    title: d.title,
    refusal: d.refusal,
    redact: { credentials: d.redactCredentials, maskIp: d.maskIp },
    sections: Object.fromEntries(d.hide.map((name) => [name, false])),
  };
  if (d.instance !== "") options.instance = d.instance;
  if (d.allowedHosts.length > 0) options.allowedHosts = d.allowedHosts;
  if (d.allowedClients.length > 0) options.allowedClients = d.allowedClients;
  if (d.auth.kind === "basic") options.auth = { username: d.auth.username, password: d.auth.password };
  else if (d.auth.kind === "token") options.auth = { token: d.auth.token };
  else if (d.auth.kind === "none") options.auth = false;
  else if (d.auth.kind === "oidc") options.auth = { oidc: dashboardOidcOptions(d.oidc) };
  else if (d.auth.kind === "forward_auth") options.auth = { forwardAuth: dashboardForwardAuthOptions(d.forwardAuth) };
  else if (d.auth.kind === "saml") options.auth = { saml: samlWithFiles(d.saml) };
  if (d.scim.enabled) options.scim = dashboardScim(config);
  // Only written when it says something: the default is what these modes always meant.
  if (options.auth !== undefined && options.auth !== false && ("username" in options.auth || "token" in options.auth) && d.role !== "admin") options.auth.role = d.role;
  if (options.auth !== undefined && options.auth !== false && ("username" in options.auth || "token" in options.auth) && d.tenants.length > 0) options.auth.tenants = [...d.tenants];
  if (d.controls.testRequest || d.controls.previewPolicy || d.controls.editPolicy || d.controls.triage || d.controls.suppress || d.controls.retireHoneytokens) {
    // retireHoneytokens only when granted, so a deployment without the registry hands the
    // dashboard the same controls object it always did.
    const { retireHoneytokens, ...rest } = d.controls;
    options.controls = retireHoneytokens ? { ...rest, retireHoneytokens } : rest;
  }
  return options;
}

/** `[dashboard.saml]` with the metadata file and the certificate files read. */
function samlWithFiles(saml: HackerpotConfig["dashboard"]["saml"]): DashboardSamlOptions {
  const options = dashboardSamlOptions(saml);
  const read = (path: string, key: string): string => {
    try {
      return readFileSync(path, "utf8");
    } catch (error) {
      throw new ConfigError(`[dashboard.saml] ${key}: cannot read ${path}: ${(error as Error).message}`);
    }
  };
  if (saml.idpMetadataFile !== "") options.idpMetadataXml = read(saml.idpMetadataFile, "idp_metadata_file");
  // Each entry is the PEM itself or a path to it.
  if (saml.idpCertificates.length > 0) options.idpCertificates = saml.idpCertificates.map((entry) => (entry.trim().startsWith("-----BEGIN") ? entry : read(entry, "idp_certificates")));
  return options;
}

/**
 * `[dashboard.scim]` as `startDashboard` takes it. A Redis store opens a connection of its own
 * from `[store.redis]`, lazily, closed with the dashboard.
 */
function dashboardScim(config: HackerpotConfig): DashboardScimOptions {
  const scim = config.dashboard.scim;
  let store: DashboardScimOptions["store"];
  if (scim.store === "file") store = new FileScimStore(scim.path);
  else if (scim.store === "redis") {
    const settings = config.store.redis;
    const client = new Redis(settings.url, {
      lazyConnect: true,
      maxRetriesPerRequest: settings.maxRetriesPerRequest > 0 ? settings.maxRetriesPerRequest : null,
      ...(settings.commandTimeoutMs > 0 ? { commandTimeout: settings.commandTimeoutMs } : {}),
    });
    store = new RedisScimStore({ client, keyPrefix: settings.keyPrefix, ownsClient: true });
  } else store = new MemoryScimStore();
  return {
    ...(scim.token !== "" ? { token: scim.token } : { tokenSha256: scim.tokenSha256 }),
    store,
    maxUsers: scim.maxUsers,
    maxGroups: scim.maxGroups,
    maxMembers: scim.maxMembers,
  };
}

export interface DashboardSourceOverrides {
  managementUrl?: string | undefined;
  apiKey?: string | undefined;
  /** PEM paths, overriding `[dashboard] management_ca`, `management_cert` and `management_key`. */
  managementCa?: string | undefined;
  managementCert?: string | undefined;
  managementKey?: string | undefined;
  /**
   * Sources named on the command line (`--source name=url`). Replace `[[dashboard.sources]]` when
   * given. A source without a key reads `DASHBOARD_SOURCE_<NAME>_API_KEY` from `env`.
   */
  sources?: ReadonlyArray<{ name: string; managementUrl: string; apiKey?: string; tenants?: readonly string[] }> | undefined;
  /** Where per-source keys are read for `sources`. Default `process.env`. */
  env?: NodeJS.ProcessEnv;
  onError?: (error: unknown) => void;
}

/**
 * Where `hackerpot dashboard` reads from: an explicit management API URL and key, else
 * `[dashboard] management_url`, else this config's own `[management]` listener with its first
 * key. A dashboard beside the stack has no engine of its own to read.
 */
export function buildDashboardSource(config: HackerpotConfig, overrides: DashboardSourceOverrides = {}): DashboardSource {
  const sources = resolveDashboardSources(config, overrides);
  if (sources.length > 0) {
    if (overrides.managementUrl) throw new ConfigError("--management-url reads one sensor and --source / [[dashboard.sources]] several: use one or the other");
    const onError = overrides.onError;
    return mergedSource({
      sources: sources.map((source) => ({
        name: source.name,
        endpoint: new URL(source.managementUrl).host,
        source: managementApiSource({ url: source.managementUrl, apiKey: source.apiKey, timeoutMs: config.dashboard.sourceTimeoutMs, ...(onError ? { onError } : {}) }),
        ...(source.tenants.length > 0 ? { tenants: source.tenants } : {}),
      })),
      timeoutMs: config.dashboard.sourceTimeoutMs,
      maxConcurrency: config.dashboard.maxConcurrentSources,
      ...(onError ? { onError } : {}),
    });
  }
  const m = config.management;
  // This config's own listener is read over https when it serves TLS, so the default URL is not
  // a plaintext request the listener would refuse.
  const scheme = m.tlsCert !== "" ? "https" : "http";
  const url = overrides.managementUrl || config.dashboard.managementUrl || (m.enabled ? `${scheme}://${m.host.includes(":") ? `[${m.host}]` : m.host === "0.0.0.0" ? "127.0.0.1" : m.host}:${m.port}` : "");
  const apiKey = overrides.apiKey || config.dashboard.managementApiKey || m.apiKeys[0] || m.keys.find((key) => (key.key ?? "") !== "" && (key.scopes.includes("admin") || key.scopes.includes("incidents:read")))?.key || "";
  const caPath = overrides.managementCa || config.dashboard.managementCa;
  const certPath = overrides.managementCert || config.dashboard.managementCert;
  const keyPath = overrides.managementKey || config.dashboard.managementKey;
  if ((certPath === "") !== (keyPath === "")) throw new ConfigError("the dashboard's management client certificate needs both halves: set management_cert and management_key (or --management-cert and --management-key) together");
  if (url === "") throw new ConfigError("the dashboard has no management API to read: pass --management-url, set [dashboard] management_url, or enable [management] in this config");
  // A management API in client_cert_auth_only mode takes no key, so a client certificate can stand in for one.
  if (apiKey === "" && certPath === "") throw new ConfigError(`the dashboard needs an API key for ${url}: pass --api-key, set [dashboard] management_api_key, or DASHBOARD_MANAGEMENT_API_KEY`);
  const hasTls = caPath !== "" || certPath !== "";
  if (hasTls && !url.toLowerCase().startsWith("https://")) {
    throw new ConfigError(`the dashboard has a CA or client certificate for the management API, but ${url} is not https, so neither would be used`);
  }
  const tls = hasTls ? tlsFiles("dashboard", { ca: { key: "management_ca", path: caPath }, cert: { key: "management_cert", path: certPath }, key: { key: "management_key", path: keyPath } }) : undefined;
  return managementApiSource({ url, apiKey, ...(tls ? { tls } : {}), ...(config.honeytokens.enabled ? { honeytokens: true } : {}), ...(overrides.onError ? { onError: overrides.onError } : {}) });
}

/**
 * The policy change controller `[policy.change]` and `[policy.history]` describe, for an
 * engine of this configuration. The history is shared through `redis` (the store's own
 * connection) when `store = "redis"`; the schema refuses that without `[store.redis]`.
 */
export function createPolicyChanges(
  config: HackerpotConfig,
  deps: Pick<PolicyChangesOptions, "apply" | "hits" | "operatorLog" | "onNotice" | "onError" | "clock" | "blockRequiresProof"> & { redis?: Redis | undefined },
): PolicyChanges {
  const settings = config.policyChange;
  let history: PolicyHistoryBackend;
  if (settings.history.store === "file") history = new FilePolicyHistory(settings.history.path, settings.history.maxVersions, deps.onError);
  else if (settings.history.store === "redis") {
    if (!deps.redis) throw new ConfigError('[policy.history] store = "redis" requires a configured [store.redis] connection');
    history = new RedisPolicyHistory(deps.redis, config.store.redis.keyPrefix, settings.history.maxVersions);
  } else history = new MemoryPolicyHistory(settings.history.maxVersions);
  const { redis: _redis, ...rest } = deps;
  return new PolicyChanges({
    ...rest,
    history,
    build: policyFromSpec,
    requireApproval: settings.requireApproval,
    approversMin: settings.approversMin,
    proposalTtlMs: settings.proposalTtlSeconds * 1000,
    shadowMs: settings.shadowSeconds * 1000,
    shadowSampleRate: settings.shadowSampleRate,
  });
}

/**
 * Why four-eyes approval cannot work in this deployment, in words for the startup log.
 *
 * Approval compares names, and a name only proves a person where nobody else can hold it: a
 * single sign-on or forward-auth identity, a named management key. A dashboard behind one
 * password or one token admits everybody under one name, so it can neither propose nor
 * approve; a deployment where at most one key may write the policy has nobody to approve
 * that key's proposals. Empty when approval is off or can work.
 */
export function policyApprovalNotices(config: HackerpotConfig): string[] {
  const settings = config.policyChange;
  if (!settings.requireApproval) return [];
  const notices: string[] = [];
  const d = config.dashboard;
  const dashboardEdits = d.enabled && d.controls.editPolicy;
  const dashboardDistinct = d.auth.kind === "oidc" || d.auth.kind === "saml" || d.auth.kind === "forward_auth";
  if (dashboardEdits && !dashboardDistinct) {
    const why = d.auth.kind === "basic" ? "one username and password admits everybody under one name" : d.auth.kind === "token" ? "one shared token admits everybody under no name at all" : "the dashboard does not authenticate anybody by name";
    notices.push(`[policy.change] require_approval: the dashboard cannot propose or approve policy changes, because ${why}. Use auth = "oidc" or "forward_auth" for the dashboard, or named [[management.keys]] with policy:write.`);
  }
  const m = config.management;
  const writers = m.enabled ? m.apiKeys.length + m.keys.filter((key) => key.scopes.includes("admin") || key.scopes.includes("policy:write")).length : 0;
  const people = writers + (dashboardEdits && dashboardDistinct ? 2 : 0);
  if (people < 2) {
    notices.push(
      `[policy.change] require_approval is on, but ${writers === 0 ? "no management key may write the policy" : "only one management key may write the policy"}${dashboardEdits && dashboardDistinct ? "" : " and the dashboard cannot name its viewers"}, so no proposal can ever be approved by a second person.`,
    );
  }
  if (m.enabled && m.clientCertAuthOnly) notices.push("[policy.change] require_approval: [management] client_cert_auth_only admits every certificate under one name, so management API callers cannot approve policy changes.");
  return notices;
}
