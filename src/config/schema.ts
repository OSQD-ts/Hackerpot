import { ConfigError, Section, toRegExp } from "./reader.js";
import { IpAllowlist } from "../allowlist.js";
import { defaultDecoyPaths } from "../detectors/index.js";
import { DEFAULT_INDICATOR_TTL_SECONDS, DEFAULT_TO_IDS_SCORE, MAX_INDICATOR_TTL_SECONDS, TLP_LEVELS, type TlpLevel } from "../intel/observations.js";
import { validateAccess } from "../dashboard/access.js";
import type { DashboardForwardAuthOptions, DashboardOidcOptions, DashboardSamlOptions } from "../dashboard/types.js";
import type {
  ClientAnomalyOptions,
  CrawlerVerificationOptions,
  CredentialBruteforceOptions,
  CrlfInjectionOptions,
  DecoyPath,
  GraphqlAbuseOptions,
  HeaderAnomalyOptions,
  HeaderIntegrityOptions,
  HostHeaderInjectionOptions,
  HoneytokenOptions,
  InsecureDeserializationOptions,
  JwtWeaknessOptions,
  NosqlInjectionOptions,
  OpenRedirectOptions,
  PathBruteforceOptions,
  PayloadInjectionOptions,
  PrototypePollutionOptions,
  RateSpikeOptions,
  MarkerDriftOptions,
  PathNoveltyOptions,
  RepeatActorOptions,
  UaRotationOptions,
  ScannerSignatureOptions,
  SensitiveFileOptions,
  SsrfProbeOptions,
  SuspiciousMethodOptions,
  TargetIntegrityOptions,
  TrapOptions,
  WebShellOptions,
} from "../detectors/index.js";
import type {
  BlockOptions,
  ChaosOptions,
  DripFeedOptions,
  FakeDataOptions,
  FakeSuccessOptions,
  GzipBombOptions,
  LargePayloadOptions,
  RateLimitOptions,
  TarpitOptions,
} from "../actions/index.js";
import { PRESET_NAMES } from "../policy/presets.js";
import { DEFAULT_MAX_VERSIONS, MAX_APPROVERS, MAX_POLICY_VERSIONS } from "../policy/history.js";
import { MAX_SHADOW_SECONDS } from "../policy/shadow.js";
import { DEFAULT_MAX_EVENTS, MAX_IPS_PER_FINGERPRINT } from "../state.js";
import type { PresetName } from "../policy/presets.js";
import type { AlertFormat, WebhookConfig } from "../management/index.js";
import { MANAGEMENT_SCOPES, parseExpiry, type ManagementKey, type ManagementScope } from "../management/keys.js";
import { MANAGEMENT_JWT_ALGORITHMS, managementJwtProblem, MAX_RATE_LIMIT_PER_MINUTE, type ManagementJwtAlgorithm, type ManagementJwtOptions } from "../management/jwt.js";
import type { SyslogMessageFormat } from "../notify/syslog.js";
import { parseFileKey } from "../stores/cipher.js";
import { MAX_PREVIOUS_PSEUDONYM_KEYS, MIN_PSEUDONYM_KEY_LENGTH } from "../privacy/pseudonym.js";
import { TRIAGE_LIMITS } from "../triage/types.js";
import { parseCases, type CasesConfig } from "./cases.js";
import { parseClickHouseStore, type ClickHouseStoreConfig } from "./clickhouse.js";
import { MAX_SENSOR_ID_CHARS, sensorNameProblem, sensorTagsProblem } from "../sensor.js";
import { parseJira, parseOpsgenie, parsePagerDuty, parseServiceNow } from "./paging.js";
import type { JiraConfig, OpsgenieConfig, PagerDutyConfig, ServiceNowConfig } from "./paging.js";
import { tenantListProblem, tenantNameProblem } from "../tenancy.js";
import { applyConfigDeprecations, type ConfigDeprecation } from "./deprecations.js";
import { isIndirectSecret } from "../secrets/refs.js";
import { CHRONICLE_REGIONS } from "../notify/chronicle.js";
import { parseKmsReference } from "../secrets/kms.js";
import { defaultResidencyConfig, REGION_NAME, RESIDENCY_SECTIONS, type ResidencyConfig } from "../residency.js";
import { defaultSecretsConfig, type SecretsConfig } from "../secrets/types.js";
import { parseCluster, type ClusterConfig } from "./cluster.js";
import { parseBackup, type BackupConfig } from "./backup.js";
import { parseBlockPush, type BlockPushConfig } from "./blockpush.js";
import { parseAccess, parseChangeControl, type AccessConfig, type ChangeControlConfig } from "./change-control.js";
import { archiveConfigProblem, parseArchive, parseHolds, type ArchiveConfig, type HoldsConfig } from "./archive.js";
import { parseRulesSection } from "./rules.js";
import { parsePlaybooksSection, type PlaybooksConfig } from "./playbooks.js";
import { parseComplianceSection, type ComplianceConfig } from "./compliance.js";
import { parseKitsSection, type KitsConfig } from "./kits.js";
import type { RulesConfig } from "../rules/pack.js";
import { MAX_HONEYTOKENS } from "../honeytokens/registry.js";
import { MAX_REPUTATION_CACHE, MAX_REPUTATION_SCORE_BUMP } from "../reputation/index.js";

/**
 * The shape of a hackerpot TOML file, after parsing, validation, and defaulting.
 * Everything here is fully populated — there are no "unset" fields — so the
 * resolved config can be printed as-is to show exactly what the process will do.
 */

/** A component that can be switched off without losing its settings. */
export interface Toggle<T> {
  enabled: boolean;
  options: T;
}

export interface ServerConfig {
  host: string;
  port: number;
  /** Resolve the client IP from X-Forwarded-For (only safe behind a trusted proxy). */
  trustProxy: boolean;
  /** Addresses/CIDRs of your own proxies; the forwarded chain is walked from the right past them. See `ProxyConfig`. */
  trustedProxies?: string[];
  /** How many proxies sit in front, when they cannot be listed. Ignored with `trustedProxies`. */
  proxyHops?: number;
  /** Header carrying the chain. Default "x-forwarded-for". */
  forwardedHeader?: string;
}

export interface LoggingConfig {
  /** `ecs` writes every log event as an Elastic Common Schema document. */
  format: "json" | "text" | "ecs";
  /** Emit the one-line startup summary. */
  startup: boolean;
  /** Include the request headers of each hit in the log line. */
  includeHeaders: boolean;
  /** Include the (possibly truncated) request body of each hit in the log line. */
  includeBody: boolean;
  /** Emit a `verdict` line for each hit that is ban-worthy: proof, a block, or a burst. */
  verdicts: boolean;
  /** Hits from one address within `burstWindowMs` that make a burst verdict. */
  burstHits: number;
  /** Window for `burstHits`, in ms. */
  burstWindowMs: number;
  /** Emit a `refused` line, at most once a minute per address, for requests refused while blocked. */
  refusals: boolean;
}

export interface EngineConfig {
  /** Paths skipped entirely: exact, or a prefix when it ends in "/". See `HoneypotConfig.ignorePaths`. */
  ignorePaths: string[];
  /** Regular expressions (source text) for paths skipped entirely. Compiled when the engine is built. */
  ignorePathPatterns: string[];
  /** Sliding-window length the stateful detectors read, in ms. */
  activityWindowMs: number;
  /** How long the actor registry remembers a fingerprint's IPs — bounds repeat-actor's horizon and its memory. */
  fingerprintWindowMs: number;
  /** Longest an asynchronous detector may run before it is skipped for that request, in ms. 0 disables the limit. */
  detectorTimeoutMs: number;
  /** Detector ids whose findings are reported but never acted on. */
  shadowDetectors: string[];
}

/**
 * One `[[policy.rules]]` entry, as written in the file.
 *
 * Patterns are kept as their source text rather than compiled here, so two configurations
 * compare equal exactly when the file says the same thing — which is what the SIGHUP reload
 * uses to decide whether the policy actually changed. `buildPolicy` compiles them.
 */
export interface PolicyRuleConfig {
  id: string;
  /** A response action id, or `"@detector"` for whatever the detector asked for. */
  respondWith: string;
  fallbackAction?: string | undefined;
  reason?: string | undefined;
  match: {
    detector?: string[] | undefined;
    certain?: boolean | undefined;
    detectorResponds?: boolean | undefined;
    minScore?: number | undefined;
    maxScore?: number | undefined;
    minConfidence?: number | undefined;
    maxConfidence?: number | undefined;
    minTotalScore?: number | undefined;
    maxTotalScore?: number | undefined;
    pathPrefix?: string[] | undefined;
    pathPattern?: string[] | undefined;
    method?: string[] | undefined;
    ip?: string[] | undefined;
  };
}

/**
 * One `[[actors]]` entry: a name for a source you already know.
 *
 * Patterns are kept as their source text, as in `PolicyRuleConfig`, so two configurations
 * compare equal exactly when the file says the same thing.
 */
export interface ActorLabelConfig {
  name: string;
  ip?: string[] | undefined;
  asn?: number[] | undefined;
  org?: string | undefined;
  userAgent?: string | undefined;
  hostname?: string | undefined;
  note?: string | undefined;
  hideFromFeed?: boolean | undefined;
}

export interface MarkersConfig {
  enabled: boolean;
  /** HMAC secret. Required when enabled: an unsigned marker is one an attacker can mint. */
  secret: string;
  name: string;
  maxAgeSeconds: number;
  secure: boolean;
  sameSite: "Lax" | "Strict" | "None";
}

export interface PolicyConfig {
  /** Cumulative score at which an IP is blocked outright. */
  blockThreshold: number;
  /** Cumulative score at which unclaimed detections are tarpitted. */
  tarpitThreshold: number;
  /** A shipped rule set to start from, consulted after any rules written here. */
  preset?: PresetName | undefined;
  /**
   * The thresholds this file sets explicitly. A preset is built from these, and keeps its own
   * default for any left out (`protect-app` tarpits at 25, not at the ladder's 15).
   */
  explicitThresholds?: Array<"block_threshold" | "tarpit_threshold"> | undefined;
  /** Rules, in order. The first that matches decides the response. */
  rules: PolicyRuleConfig[];
}

/**
 * `[policy.change]` and `[policy.history]`: how the policy may be changed while the process
 * runs, and where every version is kept. Kept apart from {@link PolicyConfig}, which is the
 * policy itself: a reload compares that one to decide whether the policy changed, and turning
 * approval on is not a change to any rule.
 */
export interface PolicyChangeConfig {
  /** Every apply from the dashboard or the API becomes a proposal another person must approve. */
  requireApproval: boolean;
  /** Approvals, from people other than the proposer, before a proposal goes live. */
  approversMin: number;
  /** Seconds a proposal waits for approval before it expires. */
  proposalTtlSeconds: number;
  /** Seconds a proposal runs in shadow beside the live policy. 0 runs none. */
  shadowSeconds: number;
  /** Fraction of hits the shadow comparison reads, in (0, 1]. */
  shadowSampleRate: number;
  history: {
    /** `memory` (default, forgotten on restart), `file` (JSONL at `path`) or `redis` (shared, on `[store.redis]`). */
    store: "memory" | "file" | "redis";
    path: string;
    maxVersions: number;
  };
}

export interface FileStoreConfig {
  enabled: boolean;
  /** May hold `{tenant}`, replaced with `[sensor] tenant`, so each tenant's sensors write their own file. */
  path: string;
  loadOnStart: boolean;
  /** Roll the live file into an archive at this size, in bytes. 0 disables rotation. */
  maxBytes: number;
  /** Archives kept alongside the live file. 0 keeps every one. */
  maxArchives: number;
  /** Delete an archive older than this many seconds. 0 disables age pruning. */
  maxArchiveAgeSeconds: number;
  /** gzip rolled segments. */
  compressArchives: boolean;
  /** Cap on per-IP scores held in memory; least-recently-updated are dropped past it. */
  maxScoreEntries: number;
  /** Redact credential headers and secret-named body fields before a hit reaches the disk. */
  redact: boolean;
  /** Extra header names to redact, beyond the built-in credential list. */
  secretHeaders: string[];
  /** Write request headers at all. */
  includeHeaders: boolean;
  /** Write the request body at all. */
  includeBody: boolean;
  /** Seal each new line with AES-256-GCM. */
  encrypt: boolean;
  /** The current encryption key (64 hex characters or base64 of 32 bytes). Required with `encrypt`. */
  key: string;
  /** A file holding the key, read at startup. Used when `key` is empty. */
  keyFile: string;
  /** Retired keys, used only to read lines they sealed. */
  oldKeys: string[];
  /** Append annotation lines (a late reputation verdict) that reads merge into their hit. */
  annotations: boolean;
  /**
   * A key service holding the key-encryption key, in place of `key`: `aws-kms:<arn>`,
   * `gcp-kms:projects/…/cryptoKeys/…`, `azure-kv-key:<vault>/<key>`, `vault-transit:<mount>/<key>`.
   * The data key it wraps is kept in `kms_key_file`. See `stores/data-keys.ts`.
   * @experimental
   */
  kms: string;
  /** Where the wrapped data keys are kept. Empty: `<path>.keys.json`. @experimental */
  kmsKeyFile: string;
  /** One data key per `[sensor] tenant`, each wrapped with the tenant bound as context. @experimental */
  kmsPerTenant: boolean;
}

export interface RedisStoreConfig {
  enabled: boolean;
  url: string;
  keyPrefix: string;
  /** Seconds; 0 means scores never expire. */
  scoreTtlSeconds: number;
  maxHits: number;
  /**
   * Reconnect attempts a single command makes before it is rejected. 0 means
   * ioredis's "wait forever" behaviour — see `store.redis.max_retries_per_request`
   * in the TOML for why that is not the default.
   */
  maxRetriesPerRequest: number;
  /** Milliseconds a command may wait on a live-but-silent server before rejecting. 0 disables. */
  commandTimeoutMs: number;
  /** Seconds a hit-log entry and an idle score key are kept. 0 keeps by count alone. */
  retentionSeconds: number;
  /** Put this sensor's keys under `<key_prefix><tenant>:`, so each tenant's data has a prefix of its own. */
  tenantNamespacing: boolean;
}

export interface ElasticStoreConfig {
  enabled: boolean;
  /** Base URL of the cluster, e.g. "http://localhost:9200". */
  node: string;
  index: string;
  apiKey: string;
  username: string;
  password: string;
  maxHits: number;
  /** Make each write immediately searchable. Slower; leave off in production. */
  refresh: boolean;
  /** Per-request deadline in ms — `scoreFor()` is on the request path. 0 disables. */
  timeoutMs: number;
  /** Document layout: the incident as it is, or Elastic Common Schema. */
  schema: "native" | "ecs";
  /** Seconds a document is kept. 0 keeps everything. */
  retentionSeconds: number;
  /** Install an ILM policy for the retention instead of sweeping with delete-by-query. */
  ilm: boolean;
}

/** `[store.postgres]`: hits in a time-partitioned PostgreSQL table (needs the optional `pg` package). @experimental */
export interface PostgresStoreConfig {
  enabled: boolean;
  /** `postgres://user@host:5432/db`; may be a secret reference. */
  url: string;
  /** Kept out of the URL so it can be a reference of its own. */
  password: string;
  schema: string;
  table: string;
  /** Partition size, fixed when the table is created. */
  partition: "day" | "month";
  poolSize: number;
  statementTimeoutMs: number;
  connectTimeoutMs: number;
  /** TLS to the server. */
  tls: boolean;
  /** A PEM CA bundle to trust, read at startup. */
  tlsCa: string;
  /** Check the server's certificate and name. Off only for a lab. */
  tlsVerify: boolean;
  maxHits: number;
  batchSize: number;
  flushMs: number;
  maxQueued: number;
  /** Run pending migrations at startup, under an advisory lock. */
  migrateOnStart: boolean;
  /** Seconds a cached per-address score is trusted before it is read again in the background. */
  scoreRefreshSeconds: number;
  maxScoreEntries: number;
  /** Seconds a row is kept; whole partitions past it are dropped. 0 keeps everything. */
  retentionSeconds: number;
}

export interface MemoryStoreConfig {
  /** Retained hits — the store keeps the most recent N. Scores are kept separately. */
  maxHits: number;
  /** Cap on per-IP scores held in memory; least-recently-updated are dropped past it. */
  maxScoreEntries: number;
  /** Seconds a hit, and a score not updated, are kept. 0 keeps by count alone. */
  retentionSeconds: number;
}

/** `[privacy]`: what is pseudonymised, and where. */
export interface PrivacyConfig {
  /** Replace source addresses with keyed tokens in everything persisted (and sent, per `scope`). */
  pseudonymize: boolean;
  /** The HMAC key. Required with `pseudonymize`; every replica sharing data needs the same one. */
  key: string;
  /** Where tokens replace addresses: `"stores"` always, `"sinks"` (syslog, webhooks) when listed. */
  scope: Array<"stores" | "sinks">;
  /** Leading IPv4 bits kept in clear in front of the token. 0 keeps none. */
  keepPrefixV4: number;
  /** Leading IPv6 bits kept in clear in front of the token. 0 keeps none. */
  keepPrefixV6: number;
  /**
   * Keys used before `key`, newest first. Lookups (scores, exports, erasures, queries by
   * address) also try the tokens these give, so history written before a rotation stays
   * reachable while `hackerpot privacy rekey` moves it; nothing new is written under them.
   */
  previousKeys: string[];
}

/** `[honeytokens]`: the registry of planted tokens. See `HoneytokenRegistry`. */
export interface HoneytokenRegistryConfig {
  enabled: boolean;
  /** `file` (one process) or `redis` (shared by replicas; needs `[store.redis]`). */
  backend: "file" | "redis";
  /** The registry file, for the file backend. A secret: it holds the token material. */
  path: string;
  /** Path prefix URL and document tokens are served under. */
  urlPrefix: string;
  /** This honeypot's public base URL, for URL and document tokens. */
  publicUrl: string;
  /** A DNS zone the operator owns, for hostname tokens. */
  dnsZone: string;
  /** The host database tokens name. */
  databaseHost: string;
  /** Most tokens held. At most `MAX_HONEYTOKENS`. */
  maxTokens: number;
  /** Points a registered token's use adds. */
  score: number;
  /** How often the registry is re-read for tokens another process added. 0 never. */
  refreshSeconds: number;
}

/** `[reputation.abuseipdb]`. */
export interface AbuseIpdbConfig {
  enabled: boolean;
  apiKey: string;
  maxAgeDays: number;
  maliciousAt: number;
  suspiciousAt: number;
  requestsPerMinute: number;
  dailyQuota: number;
}

/** `[reputation.greynoise]`. */
export interface GreyNoiseConfig {
  enabled: boolean;
  apiKey: string;
  edition: "community" | "enterprise";
  requestsPerMinute: number;
  dailyQuota: number;
}

/** `[reputation]`: third-party lookups, off the request path. See `ReputationService`. */
export interface ReputationConfig {
  enabled: boolean;
  /** Points a malicious verdict adds. At most `MAX_REPUTATION_SCORE_BUMP`. */
  scoreBump: number;
  cacheSize: number;
  ttlSeconds: number;
  negativeTtlSeconds: number;
  timeoutMs: number;
  maxPending: number;
  abuseipdb: AbuseIpdbConfig;
  greynoise: GreyNoiseConfig;
}

export interface StoreConfig {
  memory: MemoryStoreConfig;
  file: FileStoreConfig;
  redis: RedisStoreConfig;
  elastic: ElasticStoreConfig;
  postgres: PostgresStoreConfig;
  /** @experimental */
  clickhouse: ClickHouseStoreConfig;
}

export interface EnforcerConfig {
  enabled: boolean;
  /** Program to run — never a shell, so no pipeline or metacharacter is interpreted. */
  command: string;
  /** Arguments; the token `{ip}` is replaced with the validated client IP. */
  args: string[];
  timeoutMs: number;
  /** Ceiling on external enforcement actions per `windowMs` — the fork-bomb guard. */
  maxPerWindow: number;
  windowMs: number;
  /** URL POSTed per block, as an alternative to a local command. */
  webhook: string;
  /** HMAC-SHA256 signing secret for the webhook body. */
  secret: string;
  headers: Record<string, string>;
}

export interface IntelConfig {
  enabled: boolean;
  /** Peer /ioc.txt feed URLs. https, except a loopback host. */
  feeds: string[];
  refreshSeconds: number;
  /** Appended as ?min_score= so only confident offenders are pulled. */
  minScore: number;
  apiKey: string;
  /** How long an ingested block lasts — hearsay expires on its own. */
  ttlSeconds: number;
  maxEntries: number;
  /**
   * Send ingested blocks to the ENFORCING blocklist, so a feed can drive the OS
   * firewall. Off by default and deliberately hard to turn on: a feed you enforce
   * is as trusted as root on this host.
   */
  enforce: boolean;
  /** Publishing this sensor's own observations: STIX, TAXII and MISP. */
  export: IntelExportConfig;
}

/** `[intel.export]`: how this sensor's first-hand observations are published. */
export interface IntelExportConfig {
  /** Names the sensor in every export and seeds every exported id. */
  sensorName: string;
  tlp: TlpLevel;
  /** STIX `valid_until` is last seen plus this. */
  indicatorTtlSeconds: number;
  minScore: number;
  /** MISP `to_ids` is true at or above this cumulative score. */
  toIdsScore: number;
  /** Serve the read-only TAXII 2.1 API on the management listener. */
  taxii: boolean;
}

export interface BlocklistConfig {
  /** "memory" (default, per-instance) or "redis" (blocks survive restarts, shared across replicas). */
  backend: "memory" | "redis";
  /** Key namespace for the redis backend. */
  keyPrefix: string;
  /**
   * Hard ceiling on tracked blocks for the memory backend. Expired entries are swept
   * first; past that the soonest-to-expire live blocks are shed. Ignored by redis,
   * where expiry is the server's job.
   */
  maxEntries: number;
  /** Optional external enforcement — an OS firewall command or a webhook. */
  enforcer: EnforcerConfig;
}

export interface DecoyPathConfig {
  enabled: boolean;
  /** Use only the decoys listed in the file, instead of appending them to the built-in set. */
  replaceDefaults: boolean;
  /** Ids of built-in decoys to drop (ignored when `replaceDefaults` is set). */
  disabled: string[];
  decoys: DecoyPath[];
  /**
   * Seed for the secrets the built-in decoys serve (the fake `.env`, AWS credentials and git
   * remote). Unset: random per process start, so the values change on every restart.
   */
  seed?: string | undefined;
  /** Watch for the built-in decoys' planted secrets being replayed, as honeytokens. */
  honeytokens: boolean;
}

export interface DetectorsConfig {
  "decoy-path": DecoyPathConfig;
  "crawler-verification": Toggle<CrawlerVerificationOptions> & {
    /** Also verify against the address ranges operators publish, fetched over HTTPS on a schedule. */
    publishedRanges: boolean;
    /** How often published ranges are refreshed, in hours. */
    rangesRefreshHours: number;
  };
  trap: Toggle<TrapOptions>;
  "payload-injection": Toggle<PayloadInjectionOptions>;
  "ssrf-probe": Toggle<SsrfProbeOptions>;
  "nosql-injection": Toggle<NosqlInjectionOptions>;
  "prototype-pollution": Toggle<PrototypePollutionOptions>;
  "insecure-deserialization": Toggle<InsecureDeserializationOptions>;
  "graphql-abuse": Toggle<GraphqlAbuseOptions>;
  "jwt-weakness": Toggle<JwtWeaknessOptions>;
  "crlf-injection": Toggle<CrlfInjectionOptions>;
  "web-shell": Toggle<WebShellOptions>;
  "header-anomaly": Toggle<HeaderAnomalyOptions>;
  "header-integrity": Toggle<HeaderIntegrityOptions>;
  "target-integrity": Toggle<TargetIntegrityOptions>;
  "host-header-injection": Toggle<HostHeaderInjectionOptions>;
  "sensitive-file": Toggle<SensitiveFileOptions>;
  "open-redirect": Toggle<OpenRedirectOptions>;
  "suspicious-method": Toggle<SuspiciousMethodOptions>;
  "credential-bruteforce": Toggle<CredentialBruteforceOptions>;
  "path-bruteforce": Toggle<PathBruteforceOptions>;
  "scanner-signature": Toggle<ScannerSignatureOptions>;
  "client-anomaly": Toggle<ClientAnomalyOptions>;
  "repeat-actor": Toggle<RepeatActorOptions>;
  "ua-rotation": Toggle<UaRotationOptions>;
  "path-novelty": Toggle<PathNoveltyOptions>;
  "marker-drift": Toggle<MarkerDriftOptions>;
  "rate-spike": Toggle<RateSpikeOptions>;
  honeytoken: Toggle<HoneytokenOptions>;
}

export interface ResponsesConfig {
  pass: Toggle<Record<string, never>>;
  "decoy-content": Toggle<Record<string, never>>;
  "not-found": Toggle<Record<string, never>>;
  redirect: Toggle<Record<string, never>>;
  block: Toggle<BlockOptions>;
  tarpit: Toggle<TarpitOptions>;
  "drip-feed": Toggle<DripFeedOptions>;
  "large-payload": Toggle<LargePayloadOptions>;
  "fake-success": Toggle<FakeSuccessOptions>;
  "fake-data": Toggle<FakeDataOptions>;
  "gzip-bomb": Toggle<GzipBombOptions>;
  chaos: Toggle<ChaosOptions>;
  "rate-limit": Toggle<RateLimitOptions>;
}

export interface SmtpConfig {
  enabled: boolean;
  port: number;
  host: string;
  /** Greeting banner shown after the 220 code; a realistic one draws more interaction. */
  banner: string;
  /** Hostname advertised in EHLO/HELO responses. */
  hostname: string;
  /** Domains this server would legitimately accept mail for; anything else is relay abuse. */
  localDomains: string[];
  /** Drop connections from IPs at or above this cumulative score. 0 = never. */
  dropAboveScore: number;
  /** Cap on simultaneous open connections, so a flood cannot exhaust our sockets. */
  maxConnections: number;
  /** Hard cap on how long one connection may stay open, in ms — bounds a slow connection-hold DoS. */
  maxSessionMs: number;
  /** Store the raw DATA body. Off still records the parsed Subject and byte count. */
  captureBody: boolean;
  maxBodyChars: number;
}

export interface SshConfig {
  enabled: boolean;
  port: number;
  host: string;
  /** Server software identifier; the client sees "SSH-2.0-<ident>". */
  ident: string;
  /** Host private keys, inline as PEM. Empty means an ephemeral key at startup. */
  hostKeys: string[];
  /** Paths to PEM host-key files, read at build time and appended to `hostKeys`. */
  hostKeyFiles: string[];
  /** Close the connection after this many credential attempts. */
  maxAuthAttempts: number;
  /** Drop connections from IPs at or above this cumulative score. 0 = never. */
  dropAboveScore: number;
  /** Cap on simultaneous open connections, so a flood cannot exhaust our sockets. */
  maxConnections: number;
  /** Accept the login after `acceptOnAttempt` tries and capture fake-shell commands. */
  interactive: boolean;
  acceptOnAttempt: number;
  /** Hostname shown in the fake shell prompt. Cosmetic. */
  shellHostname: string;
  maxCommands: number;
  maxCommandLength: number;
  /** Hard lifetime for one SSH connection, so a held-open session can't hold a slot forever. */
  maxSessionMs: number;
}

export interface FtpConfig {
  enabled: boolean;
  port: number;
  host: string;
  /** Greeting banner shown after the 220 code; a realistic one draws more interaction. */
  banner: string;
  /** Close the connection after this many credential attempts. */
  maxAuthAttempts: number;
  /** Drop connections from IPs at or above this cumulative score. 0 = never. */
  dropAboveScore: number;
  /** Cap on simultaneous open connections, so a flood cannot exhaust our sockets. */
  maxConnections: number;
  /** Accept the login after `acceptOnAttempt` tries and capture the commands that follow. */
  interactive: boolean;
  acceptOnAttempt: number;
  maxCommands: number;
  maxCommandLength: number;
  /** Hard lifetime for one FTP connection, so a held-open session can't hold a slot forever. */
  maxSessionMs: number;
}

export interface TelnetConfig {
  enabled: boolean;
  port: number;
  host: string;
  /** Banner printed before the login prompt. A device-shaped one draws the IoT botnets. */
  banner: string;
  /** Hostname in the login and shell prompts. */
  hostname: string;
  /** Close the connection after this many credential attempts. */
  maxAuthAttempts: number;
  /** Drop connections from IPs at or above this cumulative score. 0 = never. */
  dropAboveScore: number;
  /** Cap on simultaneous open connections, so a flood cannot exhaust our sockets. */
  maxConnections: number;
  /** Accept the login after `acceptOnAttempt` tries and capture fake-shell commands. */
  interactive: boolean;
  acceptOnAttempt: number;
  maxCommands: number;
  maxCommandLength: number;
  /** Hard lifetime for one Telnet connection, so a held-open session can't hold a slot forever. */
  maxSessionMs: number;
}

export interface SyslogConfig {
  /** Strip credentials before an incident leaves for the collector. */
  redact: boolean;
  /** Send the source address as its network rather than in full. */
  maskIp: boolean;
  enabled: boolean;
  /** Collector address. */
  host: string;
  port: number;
  protocol: "udp" | "tcp" | "tls";
  /** TLS only: CA bundle (PEM path) the collector's certificate is verified against. "" = Node's roots. */
  ca: string;
  /** TLS only: client certificate (PEM path) for a collector that asks for one. "" = none. */
  cert: string;
  /** TLS only: the private key (PEM path) for `cert`. */
  key: string;
  /** TLS only: name the collector's certificate must carry. "" = `host`. */
  servername: string;
  /** TLS only: verify the collector's certificate. Off is for a first test, and says so loudly. */
  rejectUnauthorized: boolean;
  /** How the message inside the syslog envelope is rendered. */
  format: SyslogMessageFormat;
  facility: number;
  severity: number;
  /** Hostname written into the syslog header. */
  hostname: string;
  /** Only forward incidents at or above this total score. 0 = everything. */
  minScore: number;
  /** Ceiling on one rendered message, in bytes. */
  maxBytes: number;
  /** Include the attacker-controlled request body in the forwarded message. */
  includeBody: boolean;
}

/** What the SIEM sinks can send in each event. */
export type SiemSinkFormat = "json" | "ecs" | "ocsf";

/** Settings every network SIEM sink shares: what leaves, and how it is bounded. */
export interface SiemSinkCommonConfig {
  enabled: boolean;
  /** What each event holds. */
  format: SiemSinkFormat;
  /** Only forward incidents at or above this total score. Proof always passes. */
  minScore: number;
  /** Strip credentials before an incident leaves. */
  redact: boolean;
  /** Send the source address as its network rather than in full. */
  maskIp: boolean;
  /** Include the attacker-controlled request body. */
  includeBody: boolean;
  /** Events per request. */
  batchSize: number;
  /** Longest an event waits for its batch, ms. */
  flushMs: number;
  /** Ceiling on queued events; past it new events are dropped and counted. */
  maxQueued: number;
  /** Per-request deadline, ms. */
  timeoutMs: number;
}

export interface SplunkConfig extends SiemSinkCommonConfig {
  /** HEC base URL; `/services/collector/event` is appended. */
  url: string;
  /** HEC token. `SPLUNK_HEC_TOKEN` overrides it. */
  token: string;
  /** Empty leaves it to the token's default index. May hold `{tenant}`, filled per incident. */
  index: string;
  source: string;
  sourcetype: string;
  /** Empty leaves it to Splunk. */
  host: string;
  /** Path to a PEM CA bundle to trust. Empty uses the system store. */
  ca: string;
}

/** `[sentinel]`: Microsoft Sentinel through the Logs Ingestion API. @experimental */
export interface SentinelConfig extends SiemSinkCommonConfig {
  /** The data collection endpoint's logs ingestion URL. */
  endpoint: string;
  /** The data collection rule's immutable id, `dcr-…`. */
  dcrImmutableId: string;
  stream: string;
  /** Entra ID directory (tenant) id. */
  tenantId: string;
  clientId: string;
  /** `SENTINEL_CLIENT_SECRET` overrides it. */
  clientSecret: string;
  authorityUrl: string;
  scope: string;
}

/** `[chronicle]`: Google SecOps (Chronicle) through the ingestion API. @experimental */
export interface ChronicleConfig extends SiemSinkCommonConfig {
  customerId: string;
  region: string;
  /** Overrides the regional endpoint. */
  endpoint: string;
  /** Path to the service account's JSON key file. */
  credentialsFile: string;
  /** Or the account inline: its email and PEM key. `CHRONICLE_PRIVATE_KEY` overrides the key. */
  clientEmail: string;
  privateKey: string;
  mode: "udm" | "unstructured";
  logType: string;
  namespace: string;
}

export interface KafkaConfig extends SiemSinkCommonConfig {
  brokers: string[];
  topic: string;
  clientId: string;
  /** -1 all in-sync replicas, 1 the leader, 0 none. */
  acks: -1 | 0 | 1;
  /** Nested so `password` is redacted by name, like every other credential. */
  sasl: {
    /** `none`, or a SASL mechanism. */
    mechanism: "none" | "plain" | "scram-sha-256" | "scram-sha-512";
    username: string;
    /** `KAFKA_SASL_PASSWORD` overrides it. */
    password: string;
  };
  ssl: {
    /** TLS to the brokers. */
    enabled: boolean;
    /** Path to a PEM CA bundle to trust. Empty uses the system store. */
    ca: string;
    /** Verify the broker certificate. */
    rejectUnauthorized: boolean;
  };
}

export interface OtelConfig {
  enabled: boolean;
  /** Base OTLP/HTTP URL. `OTEL_EXPORTER_OTLP_ENDPOINT` fills it when empty. */
  endpoint: string;
  /** Request headers. `OTEL_EXPORTER_OTLP_HEADERS` fills it when empty. */
  headers: Record<string, string>;
  /** Incidents as log records. */
  logs: boolean;
  /** The Prometheus metrics as OTLP metrics. */
  metrics: boolean;
  /** Spans for the request path, protocol sessions, sink deliveries and management requests. */
  traces: boolean;
  /** Share of ordinary traces kept, in [0, 1]. Proof incidents and failures are always kept. */
  traceSampleRatio: number;
  /** Addresses or ranges whose incoming `traceparent` honeypot traffic may continue. */
  trustTraceparentFrom: string[];
  intervalMs: number;
  /** Resource attributes beyond `service.name` / `service.version`. */
  resourceAttributes: Record<string, string>;
  minScore: number;
  redact: boolean;
  maskIp: boolean;
  batchSize: number;
  flushMs: number;
  maxQueued: number;
  timeoutMs: number;
  /** Path to a PEM CA bundle to trust. Empty uses the system store. */
  ca: string;
}

export interface ManagementApiConfig {
  enabled: boolean;
  host: string;
  port: number;
  apiKeys: string[];
  websocket: boolean;
  webhooks: WebhookConfig[];
  /** Cap on webhook deliveries started per minute across all hooks together. 0 disables it. */
  webhookGlobalMaxPerMinute: number;
  /** Serve HTTPS with this certificate (PEM path). "" = plain HTTP. */
  tlsCert: string;
  /** The private key (PEM path) for `tlsCert`. */
  tlsKey: string;
  /** CA bundle (PEM path) client certificates are verified against. */
  tlsCa: string;
  /** Whether a client certificate is asked for, and whether it is needed. */
  clientAuth: "none" | "optional" | "require";
  /** With `clientAuth = "require"`: a verified certificate alone authenticates, without an API key. */
  clientCertAuthOnly: boolean;
  /** `[[management.keys]]`: named keys with scopes and an optional expiry. */
  keys: ManagementKey[];
  /** Requests per minute per identity without a limit of its own. 0: unlimited. */
  rateLimit: number;
  /** Requests per minute per tenant, across every key and token bound to it. 0: unlimited. */
  tenantRateLimit: number;
  /** `[management.jwt]`: bearer tokens from the identity provider. */
  jwt: ManagementJwtConfig;
}

/** `[management.jwt]`. See `src/management/jwt.ts`. */
export interface ManagementJwtConfig {
  enabled: boolean;
  issuer: string;
  audience: string[];
  jwksUrl: string;
  /** Empty: the default list. */
  algorithms: ManagementJwtAlgorithm[];
  clockSkewSeconds: number;
  maxLifetimeSeconds: number;
  subjectClaim: string;
  scopeClaims: string[];
  /** Claim value → scopes. */
  scopes: Record<string, ManagementScope[]>;
  tenantClaims: string[];
  /** Claim value → tenants; `*` for every tenant. */
  tenants: Record<string, string[]>;
  jwksRefreshSeconds: number;
  jwksTimeoutMs: number;
  /** Requests per minute per subject. Unset: `[management] rate_limit`. */
  rateLimit?: number;
}

/** `[triage]`: incident triage and suppressions. See `src/triage/service.ts`. */
export interface TriageConfig {
  enabled: boolean;
  /** Where records and suppressions are kept. `redis` shares them across replicas and dashboards. */
  store: "memory" | "file" | "redis";
  /** For `store = "file"`: the JSON Lines file. Sealed like the hit log when `[store.file] encrypt` is on. */
  path: string;
  maxRecords: number;
  maxComments: number;
  maxCommentChars: number;
  maxSuppressions: number;
  maxSuppressionDays: number;
  /** Seconds; drop records not updated for this long. 0 keeps them until `max_records`. */
  retentionSeconds: number;
  /** How often the suppression list is re-read from the store, in seconds. */
  refreshSeconds: number;
}

/** `[oplog]`: the operator log. See `src/oplog.ts`. */
export interface OperatorLogConfig {
  enabled: boolean;
  path: string;
  maxBytes: number;
  keep: number;
  /** Also send each entry to the `[syslog]` collector, when one is configured. */
  syslog: boolean;
  /** Also send each entry to the `[splunk]` and `[kafka]` sinks, with its hash and link. */
  ship: boolean;
  /** `[oplog.anchor]`: RFC 3161 time-stamps of the chain head. */
  anchor: OperatorLogAnchorConfig;
}

/** `[oplog.anchor]`. See `src/oplog-anchor.ts`. */
export interface OperatorLogAnchorConfig {
  enabled: boolean;
  /** The time-stamping authority's URL. */
  tsaUrl: string;
  /** PEM bundle the authority's certificate chains to. */
  caFile: string;
  /** Seconds between anchors. 0: only `hackerpot oplog anchor`. */
  intervalSeconds: number;
  /** Policy OID to request. "" leaves it to the authority. */
  policy: string;
  timeoutMs: number;
}

export interface PortScanConfig {
  enabled: boolean;
  ports: number[];
  host: string;
  scanThreshold: number;
  /** Fake service banner sent on connect; empty string stays silent. */
  banner: string;
  /** Max source IPs whose touched-port sets are remembered; least-recently-seen are shed past this. */
  maxTrackedIps: number;
  /** How long an IP's touched-port set is remembered, in ms. */
  retentionMs: number;
}

export interface AuditConfig {
  enabled: boolean;
  windowSeconds: number;
  baselineSeconds: number;
  intervalSeconds: number;
  minSamples: number;
  cooldownSeconds: number;
  campaignMinIps: number;
}

export interface ServiceTokensConfig {
  header: string;
  /** Name → secret. */
  tokens: Record<string, string>;
}

export interface MetricsListenerConfig {
  enabled: boolean;
  host: string;
  port: number;
  /** The one path served. Everything else is a 404. */
  path: string;
  /** Addresses or ranges allowed to scrape. Empty allows any peer that can reach the bind. */
  allowedClients: string[];
  /** Serve HTTPS with this certificate (PEM path). "" = plain HTTP. */
  tlsCert: string;
  /** The private key (PEM path) for `tlsCert`. */
  tlsKey: string;
  /** CA bundle (PEM path) scraper certificates are verified against. */
  tlsCa: string;
  /** Whether a scraper certificate is asked for, and whether it is needed. */
  clientAuth: "none" | "optional" | "require";
}

export interface DashboardServiceConfig {
  /** Serve the dashboard from the standalone service, reading this process's engine. */
  enabled: boolean;
  host: string;
  port: number;
  basePath: string;
  title: string;
  /** Empty means the machine's hostname. */
  instance: string;
  /** `none` must be written to run without authentication on a non-loopback bind. */
  auth: { kind: "basic"; username: string; password: string } | { kind: "token"; token: string } | { kind: "none" } | { kind: "default" } | { kind: "oidc" } | { kind: "forward_auth" } | { kind: "saml" };
  /** The role of the one Basic or token account. Default `admin`: every granted control, as before roles. */
  role: "viewer" | "analyst" | "admin";
  /** The tenants the one Basic or token account may read. Empty: every tenant. */
  tenants: string[];
  /** `[dashboard.oidc]`: single sign-on, used when `auth = "oidc"`. */
  oidc: DashboardOidcConfig;
  /** `[dashboard.forward_auth]`: identity from a trusted reverse proxy, used when `auth = "forward_auth"`. */
  forwardAuth: DashboardForwardAuthConfig;
  /** `[dashboard.saml]`: SAML 2.0 single sign-on, used when `auth = "saml"`. */
  saml: DashboardSamlConfig;
  /** `[dashboard.scim]`: SCIM 2.0 provisioning of the people who sign in. */
  scim: DashboardScimConfig;
  refusal: "unauthorized" | "not-found" | "close";
  allowedHosts: string[];
  allowedClients: string[];
  redactCredentials: boolean;
  maskIp: boolean;
  /** Section names switched off on the server. */
  hide: Array<"overview" | "incidents" | "statistics" | "sessions" | "actors" | "intel" | "fleet" | "honeytokens">;
  /** What viewers may do, beyond reading. Each is off unless granted. See `DashboardControls`. */
  controls: { testRequest: boolean; previewPolicy: boolean; editPolicy: boolean; triage: boolean; suppress: boolean; retireHoneytokens: boolean };
  /**
   * Where operators reach this dashboard, e.g. `https://hackerpot.example.com`. Paging and
   * ticketing sinks link each alert to the incident there. Empty: no link.
   */
  publicUrl: string;
  /** For `hackerpot dashboard`: the management API to read, and its key. */
  managementUrl: string;
  managementApiKey: string;
  /** For an https management URL: CA bundle (PEM path) its certificate is verified against. "" = Node's roots. */
  managementCa: string;
  /** Client certificate (PEM path) presented to a management API that asks for one. */
  managementCert: string;
  /** The private key (PEM path) for `managementCert`. */
  managementKey: string;
  /** For `hackerpot dashboard`: several management APIs read as one. Empty reads `managementUrl` alone. */
  sources: DashboardSourceConfig[];
  /** Longest one source may take to answer one read before it is counted as down for that read. */
  sourceTimeoutMs: number;
  /** Sources asked at once. */
  maxConcurrentSources: number;
}

/** Group names per dashboard role, for single sign-on and forward auth. */
export interface DashboardRolesConfig {
  admin: string[];
  analyst: string[];
  viewer: string[];
}

export interface DashboardOidcConfig {
  provider: "generic" | "authentik";
  issuer: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  /** Empty means the provider preset's: openid, profile, email. */
  scopes: string[];
  /** `""` means automatic: `client_secret_basic` with a secret, `none` without. */
  tokenEndpointAuth: "" | "client_secret_basic" | "client_secret_post" | "none";
  /** `""` means the provider preset's: `groups`. */
  roleClaim: string;
  roles: DashboardRolesConfig;
  defaultRole: "none" | "viewer" | "analyst" | "admin";
  /** Tenant id (or `*` for every tenant) → the groups that may read it. Empty: nobody is tenant-bound. */
  tenants: Record<string, string[]>;
  allowedDomains: string[];
  requiredClaims: Record<string, string>;
  postLogoutRedirectUri: string;
  sessionIdleMs: number;
  sessionMaxMs: number;
  maxSessions: number;
  clockSkewMs: number;
  discoveryTtlMs: number;
}

export interface DashboardSamlConfig {
  idpMetadataUrl: string;
  /** A metadata file, read when the dashboard starts. */
  idpMetadataFile: string;
  idpEntityId: string;
  idpSsoUrl: string;
  /** PEM text or PEM file paths. Given, they replace the metadata's certificates. */
  idpCertificates: string[];
  spEntityId: string;
  acsUrl: string;
  nameAttribute: string;
  emailAttribute: string;
  groupsAttribute: string;
  nameIdFormat: string;
  roles: DashboardRolesConfig;
  defaultRole: "none" | "viewer" | "analyst" | "admin";
  tenants: Record<string, string[]>;
  wantAssertionsSigned: boolean;
  sessionIdleMs: number;
  sessionMaxMs: number;
  maxSessions: number;
  clockSkewMs: number;
  metadataTtlMs: number;
}

export interface DashboardScimConfig {
  enabled: boolean;
  /** The bearer token, or a secret reference to it. */
  token: string;
  /** Instead of `token`: its SHA-256, 64 hex digits. */
  tokenSha256: string;
  store: "memory" | "file" | "redis";
  path: string;
  maxUsers: number;
  maxGroups: number;
  maxMembers: number;
}

export interface DashboardForwardAuthConfig {
  trustedProxies: string[];
  userHeader: string;
  emailHeader: string;
  groupsHeader: string;
  groupsSeparator: string;
  roles: DashboardRolesConfig;
  defaultRole: "none" | "viewer" | "analyst" | "admin";
  /** Tenant id (or `*` for every tenant) → the groups that may read it. Empty: nobody is tenant-bound. */
  tenants: Record<string, string[]>;
}

/** `[sensor]`: who this process is when several feed one dashboard. See `SensorStamp`. */
export interface SensorConfig {
  /** Empty means the machine's hostname. */
  id: string;
  /** Empty means no site. */
  site: string;
  tags: string[];
  /** The customer this sensor belongs to. Empty means none: the deployment is not multi-tenant. */
  tenant: string;
}

/** `[tenants.<id>]`: the settings one tenant may have of its own. See docs/operations/multi-tenancy.md. */
export interface TenantSettingsConfig {
  /**
   * Seconds this tenant's incidents are kept, replacing every store's `retention` on a sensor
   * whose `[sensor] tenant` is this one. 0 keeps the store's own setting.
   */
  retentionSeconds: number;
}

/** One `[[dashboard.sources]]` entry: a sensor's management API for `hackerpot dashboard` to read. */
export interface DashboardSourceConfig {
  /** Shown on every row read from it, and on the Fleet screen. */
  name: string;
  managementUrl: string;
  apiKey: string;
  /** The tenants this source's sensors belong to. Empty: not said, so it is asked to filter for tenant-bound viewers. */
  tenants: string[];
}

export interface HackerpotConfig {
  /** Where these settings came from — a file path, or "<defaults>". */
  source: string;
  /** This sensor's identity, stamped on every hit. */
  sensor: SensorConfig;
  server: ServerConfig;
  logging: LoggingConfig;
  engine: EngineConfig;
  policy: PolicyConfig;
  /** How the policy may change at runtime, and where its versions are kept. */
  policyChange: PolicyChangeConfig;
  /** Names for known sources. A label never exempts anybody — see `[[actors]]`. */
  actors: ActorLabelConfig[];
  /** The marker handed to whoever probes, for correlating a client across addresses. */
  markers: MarkersConfig;
  /**
   * Webhooks configured at the top level, delivered whether or not the management API is
   * enabled. `[[management.webhooks]]` still works and the two are delivered together.
   */
  webhooks: WebhookConfig[];
  store: StoreConfig;
  /** Pseudonymisation of what is persisted or sent. */
  privacy: PrivacyConfig;
  blocklist: BlocklistConfig;
  intel: IntelConfig;
  /** IPs and CIDR ranges exempt from all detection — never scored, blocked, or recorded. */
  allowlist: string[];
  detectors: DetectorsConfig;
  responses: ResponsesConfig;
  /** Anomaly watch over the traffic the engine evaluates. */
  audit: AuditConfig;
  /** Shared secrets that exempt your own services from detection. */
  serviceTokens: ServiceTokensConfig;
  portScan: PortScanConfig;
  smtp: SmtpConfig;
  ssh: SshConfig;
  ftp: FtpConfig;
  telnet: TelnetConfig;
  /** Forward every incident to a syslog collector. Independent of the management API. */
  syslog: SyslogConfig;
  /** Forward incidents to a Splunk HTTP Event Collector. */
  splunk: SplunkConfig;
  /** Produce incidents to a Kafka topic (needs the optional `kafkajs` package). */
  kafka: KafkaConfig;
  /** Send incidents to Microsoft Sentinel. */
  sentinel: SentinelConfig;
  /** Send incidents to Google SecOps (Chronicle). */
  chronicle: ChronicleConfig;
  /** Export incidents and metrics over OTLP/HTTP JSON. */
  otel: OtelConfig;
  /** Page through PagerDuty's Events API v2. */
  pagerduty: PagerDutyConfig;
  /** Raise Opsgenie alerts. */
  opsgenie: OpsgenieConfig;
  /** Open ServiceNow incidents. */
  servicenow: ServiceNowConfig;
  /** Open Jira issues, Cloud or Data Center. */
  jira: JiraConfig;
  management: ManagementApiConfig;
  /** A listener that serves only `/metrics`: no captured data, no API key. */
  metrics: MetricsListenerConfig;
  /** The operator dashboard: served by `serve` when enabled, or on its own by `hackerpot dashboard`. */
  dashboard: DashboardServiceConfig;
  /** The operator log: who changed what, hash-chained. */
  oplog: OperatorLogConfig;
  /** The registry of planted honeytokens. */
  honeytokens: HoneytokenRegistryConfig;
  /** AbuseIPDB and GreyNoise lookups, attached to incidents as context. */
  reputation: ReputationConfig;
  /** Where secret references are resolved from, and how often they are read again. */
  secrets: SecretsConfig;
  /** The region data must stay in, and which endpoints are declared in it. Off by default. */
  residency: ResidencyConfig;
  /** Pushing proven attackers to the operator's own defences: Cloudflare, AWS WAF, Azure WAF, an EDL feed. Off by default. */
  blockpush: BlockPushConfig;
  /** Uploading the file store's rolled segments to S3, Cloud Storage or Azure Blob, sealed and signed. Off by default. @experimental */
  archive: ArchiveConfig;
  /** Legal holds over captured hits: kept from retention and erasure until lifted. Off by default. @experimental */
  holds: HoldsConfig;
  /** Signed rule packs of declarative detectors, loaded at startup. */
  rules: RulesConfig;
  /** Response playbooks: ordered steps started by incidents, run off the request path. Off by default. @experimental */
  playbooks: PlaybooksConfig;
  /** The auditor evidence bundle: its signing key, backup and key-age evidence, and the management route. @experimental */
  compliance: ComplianceConfig;
  /** Deception kits: signed, versioned decoy content, activated from a store on disk. Off by default. @experimental */
  kits: KitsConfig;
  /** Incident triage: status, owner, comments, and suppressions. Off by default. */
  triage: TriageConfig;
  /** Explicit cases, response-time targets and assignment rules, kept in the triage store. Off by default. @experimental */
  cases: CasesConfig;
  /** `[tenants.<id>]`: per-tenant settings, by tenant id. Empty for a deployment without tenants. */
  tenants: Record<string, TenantSettingsConfig>;
  /** Process-wide cryptographic posture. */
  security: SecurityConfig;
  /** Several replicas sharing `[store.redis]`: the leader lease and shared paging groups. Off by default. */
  cluster: ClusterConfig;
  /** Four-eyes approval for the risky parts of this file. Off by default. @experimental */
  changeControl: ChangeControlConfig;
  /** Time-limited elevation of a management identity's scopes. Off by default. @experimental */
  access: AccessConfig;
  /** Restore drills: `[backup.drill]`. Off by default. @experimental */
  backup: BackupConfig;
  /** Deprecated keys the file used, already rewritten to their replacements. Logged at startup. */
  deprecations: ConfigDeprecation[];
}

/** `[security]`. */
export interface SecurityConfig {
  /**
   * Use only FIPS 140-3 approved algorithms, and refuse to start unless Node's OpenSSL runs a
   * FIPS provider. See docs/operations/fips.md.
   */
  fips: boolean;
}

/** Assigns only when a value was actually supplied, so optional fields stay absent. */
function put<T extends object, K extends keyof T>(target: T, key: K, value: T[K] | undefined): void {
  if (value !== undefined) target[key] = value;
}

/** Section names may be written with either the id's hyphens or underscores. */
function child(parent: Section, id: string): Section {
  const snake = id.replace(/-/g, "_");
  return parent.has(id) || !parent.has(snake) ? parent.section(id) : parent.section(snake);
}

/** Reads the `enabled` flag and the two settings every detector shares. */
function toggle<T extends { score?: number; respondWith?: string }>(section: Section, defaultEnabled: boolean, options: T): Toggle<T> {
  const enabled = section.boolean("enabled", defaultEnabled);
  const shared = options as { score?: number; respondWith?: string };
  put(shared, "score", section.integer("score"));
  put(shared, "respondWith", section.string("respond_with"));
  return { enabled, options };
}

function parseDecoy(section: Section): DecoyPath {
  const id = section.string("id");
  if (id === undefined) section.fail("id", "is required");
  const description = section.string("description", id);
  const exact = section.string("path");
  const pattern = section.regexp("pattern");
  if (exact === undefined && pattern === undefined) section.fail(undefined, 'needs either "path" (exact match) or "pattern" (regular expression)');
  if (exact !== undefined && pattern !== undefined) section.fail(undefined, 'cannot set both "path" and "pattern"');

  const decoy: DecoyPath = { id, description, path: (pattern ?? exact)!, score: section.integer("score", 5) };
  const match = section.string("match");
  if (match !== undefined) {
    if (match !== "exact" && match !== "prefix" && match !== "anywhere") section.fail("match", `must be "exact", "prefix" or "anywhere", got "${match}"`);
    if (pattern !== undefined) section.fail("match", 'applies to "path" only; a "pattern" already says how it matches');
    decoy.match = match;
  }
  put(decoy, "method", section.string("method"));
  put(decoy, "respondWith", section.string("respond_with"));

  const payload = section.section("payload");
  const body: NonNullable<DecoyPath["payload"]> = {};
  put(body, "status", payload.integer("status"));
  put(body, "contentType", payload.string("content_type"));
  put(body, "body", payload.string("body"));
  put(body, "location", payload.string("location"));
  payload.done();
  if (Object.keys(body).length > 0) decoy.payload = body;

  section.done();
  return decoy;
}

function parseDecoyPaths(section: Section): DecoyPathConfig {
  const config: DecoyPathConfig = {
    enabled: section.boolean("enabled", true),
    replaceDefaults: section.boolean("replace_defaults", false),
    disabled: section.stringArray("disabled", []),
    decoys: (section.sections("decoys") ?? []).map(parseDecoy),
    honeytokens: section.boolean("honeytokens", true),
  };
  const seed = section.string("seed");
  if (seed !== undefined) {
    // Short enough to guess means the planted values can be computed by anybody who reads the
    // source, and then they prove nothing when they come back.
    if (seed.length < 16 && !isIndirectSecret(seed)) section.fail("seed", "must be at least 16 characters from a random source (for example `openssl rand -hex 16`)");
    config.seed = seed;
  }
  const known = new Set(defaultDecoyPaths.map((decoy) => decoy.id));
  const unknown = config.disabled.filter((id) => !known.has(id));
  if (unknown.length > 0) section.fail("disabled", `names built-in decoys that do not exist: ${unknown.join(", ")}`);
  section.done();
  return config;
}

function parseHoneytokens(section: Section): Toggle<HoneytokenOptions> {
  const raw = section.value("tokens");
  const tokens: HoneytokenOptions["tokens"] = [];

  if (Array.isArray(raw) && raw.every((entry) => typeof entry === "string")) {
    tokens.push(...(raw as string[]));
  } else if (raw !== undefined) {
    if (!Array.isArray(raw)) section.fail("tokens", "must be an array of strings or an array of tables");
    for (const [index, entry] of raw.entries()) {
      if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
        section.fail("tokens", `entry ${index} must be a string or a table with a "value" key`);
      }
      const token: Section = new Section(section.source, `${section.path}.tokens[${index}]`, entry as Record<string, unknown>);
      const value = token.string("value");
      if (value === undefined) token.fail("value", "is required");
      const label = token.string("label");
      token.done();
      tokens.push(label === undefined ? { value } : { value, label });
    }
  }

  const options: HoneytokenOptions = { tokens };
  const result = toggle(section, tokens.length > 0, options);
  section.done();
  return result;
}

function parseDetectors(section: Section): DetectorsConfig {
  const crawlerSection = child(section, "crawler-verification");
  const crawlerOptions: CrawlerVerificationOptions = {};
  put(crawlerOptions, "treatMissingPtrAsForgery", crawlerSection.boolean("treat_missing_ptr_as_forgery"));
  // Off by default: it makes DNS lookups for requests that claim to be a known crawler.
  const crawlerToggle = toggle(crawlerSection, false, crawlerOptions);
  const rangesRefreshHours = crawlerSection.integer("ranges_refresh_hours", 12);
  // The library floors the interval at an hour; saying so here beats silently polling less often than asked.
  if (rangesRefreshHours < 1) crawlerSection.fail("ranges_refresh_hours", "must be at least 1");
  const crawlerVerification = { ...crawlerToggle, publishedRanges: crawlerSection.boolean("published_ranges", false), rangesRefreshHours };
  crawlerSection.done();

  const trapSection = child(section, "trap");
  const trapOptions: TrapOptions = {};
  const trapPaths = trapSection.stringArray("paths");
  if (trapPaths !== undefined) {
    const relative = trapPaths.filter((path) => !path.startsWith("/"));
    if (relative.length > 0) trapSection.fail("paths", `${relative.map((p) => `"${p}"`).join(", ")} must begin with "/": it is matched against the request path`);
    put(trapOptions, "paths", trapPaths);
  }
  put(trapOptions, "formFields", trapSection.stringArray("form_fields"));
  put(trapOptions, "headerName", trapSection.string("header_name"));
  // Off by default: a trap is only proof once it is linked from hidden markup and disallowed in robots.txt.
  const trap = toggle(trapSection, false, trapOptions);
  trapSection.done();

  const decoyPath = parseDecoyPaths(child(section, "decoy-path"));

  const injection = child(section, "payload-injection");
  const injectionOptions: PayloadInjectionOptions = {};
  put(injectionOptions, "inspectBody", injection.boolean("inspect_body"));
  put(injectionOptions, "inspectHeaders", injection.stringArray("inspect_headers")?.map((name) => name.toLowerCase()));
  const payloadInjection = toggle(injection, true, injectionOptions);
  injection.done();

  const ssrf = child(section, "ssrf-probe");
  const ssrfOptions: SsrfProbeOptions = {};
  put(ssrfOptions, "inspectBody", ssrf.boolean("inspect_body"));
  put(ssrfOptions, "inspectHeaders", ssrf.stringArray("inspect_headers")?.map((name) => name.toLowerCase()));
  const ssrfProbe = toggle(ssrf, true, ssrfOptions);
  ssrf.done();

  const nosql = child(section, "nosql-injection");
  const nosqlOptions: NosqlInjectionOptions = {};
  put(nosqlOptions, "inspectBody", nosql.boolean("inspect_body"));
  const nosqlInjection = toggle(nosql, true, nosqlOptions);
  nosql.done();

  const proto = child(section, "prototype-pollution");
  const protoOptions: PrototypePollutionOptions = {};
  put(protoOptions, "inspectBody", proto.boolean("inspect_body"));
  const prototypePollution = toggle(proto, true, protoOptions);
  proto.done();

  const deser = child(section, "insecure-deserialization");
  const deserOptions: InsecureDeserializationOptions = {};
  put(deserOptions, "inspectBody", deser.boolean("inspect_body"));
  put(deserOptions, "inspectHeaders", deser.stringArray("inspect_headers")?.map((name) => name.toLowerCase()));
  const insecureDeserialization = toggle(deser, true, deserOptions);
  deser.done();

  const graphql = child(section, "graphql-abuse");
  const graphqlOptions: GraphqlAbuseOptions = {};
  put(graphqlOptions, "maxDepth", graphql.integer("max_depth"));
  put(graphqlOptions, "inspectBody", graphql.boolean("inspect_body"));
  const graphqlAbuse = toggle(graphql, true, graphqlOptions);
  graphql.done();

  const jwt = child(section, "jwt-weakness");
  const jwtOptions: JwtWeaknessOptions = {};
  put(jwtOptions, "inspectHeaders", jwt.stringArray("inspect_headers")?.map((name) => name.toLowerCase()));
  const jwtWeakness = toggle(jwt, true, jwtOptions);
  jwt.done();

  const crlf = child(section, "crlf-injection");
  const crlfOptions: CrlfInjectionOptions = {};
  put(crlfOptions, "inspectHeaders", crlf.stringArray("inspect_headers")?.map((name) => name.toLowerCase()));
  const crlfInjection = toggle(crlf, true, crlfOptions);
  crlf.done();

  const shell = child(section, "web-shell");
  const shellOptions: WebShellOptions = {};
  put(shellOptions, "patterns", shell.regexpArray("patterns"));
  const webShell = toggle(shell, true, shellOptions);
  shell.done();

  const redirect = child(section, "open-redirect");
  const redirectOptions: OpenRedirectOptions = {};
  put(redirectOptions, "params", redirect.stringArray("params")?.map((name) => name.toLowerCase()));
  // Lowercased here so --print-config shows exactly what gets matched; the
  // detector lowercases too, and treats an empty list as "fall back to Host".
  put(redirectOptions, "trustedHosts", redirect.stringArray("trusted_hosts")?.map((host) => host.toLowerCase()));
  const openRedirect = toggle(redirect, true, redirectOptions);
  redirect.done();

  const header = child(section, "header-anomaly");
  const headerOptions: HeaderAnomalyOptions = {};
  put(headerOptions, "flagMissingHost", header.boolean("flag_missing_host"));
  const headerAnomaly = toggle(header, true, headerOptions);
  header.done();

  const integritySection = child(section, "header-integrity");
  const integrityOptions: HeaderIntegrityOptions = {};
  put(integrityOptions, "duplicateScore", integritySection.integer("duplicate_score"));
  const headerIntegrity = toggle(integritySection, true, integrityOptions);
  integritySection.done();

  const targetSection = child(section, "target-integrity");
  const targetOptions: TargetIntegrityOptions = {};
  put(targetOptions, "weakScore", targetSection.integer("weak_score"));
  const targetIntegrity = toggle(targetSection, true, targetOptions);
  targetSection.done();

  const hostHeader = child(section, "host-header-injection");
  const hostOptions: HostHeaderInjectionOptions = {};
  const expectedHosts = hostHeader.stringArray("expected_hosts")?.map((host) => host.trim().toLowerCase());
  if (expectedHosts !== undefined) {
    // The detector compares against port-stripped incoming hosts but does NOT
    // strip ports from this list, so an entry like "example.com:8443" could never
    // match — and with a list set, every real request would then be flagged as an
    // unexpected host. Reject it here rather than let that ship silently.
    const withPort = expectedHosts.filter((host) => /:\d+$/.test(host));
    if (withPort.length > 0) {
      hostHeader.fail("expected_hosts", `${withPort.map((h) => `"${h}"`).join(", ")} must not include a port — write just the hostname (the Host header's port is stripped before comparison)`);
    }
    const malformed = expectedHosts.filter((host) => host === "" || /[^a-z0-9.\-_[\]:]/.test(host));
    if (malformed.length > 0) {
      hostHeader.fail("expected_hosts", `${malformed.map((h) => `"${h}"`).join(", ")} is not a valid hostname`);
    }
    put(hostOptions, "expectedHosts", expectedHosts);
  }
  const hostHeaderInjection = toggle(hostHeader, true, hostOptions);
  hostHeader.done();

  const sensitive = child(section, "sensitive-file");
  const sensitiveOptions: SensitiveFileOptions = {};
  put(sensitiveOptions, "patterns", sensitive.regexpArray("patterns"));
  const sensitiveFile = toggle(sensitive, true, sensitiveOptions);
  sensitive.done();

  const method = child(section, "suspicious-method");
  const methodOptions: SuspiciousMethodOptions = {};
  put(methodOptions, "methods", method.stringArray("methods"));
  const suspiciousMethod = toggle(method, true, methodOptions);
  method.done();

  const credential = child(section, "credential-bruteforce");
  const credentialOptions: CredentialBruteforceOptions = {};
  put(credentialOptions, "authPaths", credential.regexp("auth_paths"));
  put(credentialOptions, "windowMs", credential.integer("window_ms"));
  const attempts = credential.integer("attempt_threshold");
  put(credentialOptions, "attemptThreshold", attempts);
  capped(credential, "attempt_threshold", attempts, DEFAULT_MAX_EVENTS, "one address's activity window holds only so many requests");
  const credentialBruteforce = toggle(credential, true, credentialOptions);
  credential.done();

  const pathBrute = child(section, "path-bruteforce");
  const pathOptions: PathBruteforceOptions = {};
  put(pathOptions, "windowMs", pathBrute.integer("window_ms"));
  const uniquePaths = pathBrute.integer("unique_path_threshold");
  put(pathOptions, "uniquePathThreshold", uniquePaths);
  capped(pathBrute, "unique_path_threshold", uniquePaths, DEFAULT_MAX_EVENTS, "one address's activity window holds only so many requests");
  const pathBruteforce = toggle(pathBrute, true, pathOptions);
  pathBrute.done();

  const scanner = child(section, "scanner-signature");
  const scannerOptions: ScannerSignatureOptions = {};
  put(scannerOptions, "extraPatterns", scanner.regexpArray("extra_patterns"));
  put(scannerOptions, "flagMissingUserAgent", scanner.boolean("flag_missing_user_agent"));
  const scannerSignature = toggle(scanner, true, scannerOptions);
  scanner.done();

  const client = child(section, "client-anomaly");
  const clientOptions: ClientAnomalyOptions = {};
  put(clientOptions, "requiredBrowserHeaders", client.stringArray("required_browser_headers")?.map((name) => name.toLowerCase()));
  const clientAnomaly = toggle(client, true, clientOptions);
  client.done();

  const drift = child(section, "marker-drift");
  const driftOptions: MarkerDriftOptions = {};
  const driftThreshold = drift.integer("distinct_ip_threshold");
  put(driftOptions, "distinctIpThreshold", driftThreshold);
  capped(drift, "distinct_ip_threshold", driftThreshold, MAX_IPS_PER_FINGERPRINT, "the registry remembers only so many addresses per marker");
  put(driftOptions, "windowMs", drift.integer("window_ms"));
  // Off by default: it needs [markers], which only work in front of a real application.
  const markerDrift = toggle(drift, false, driftOptions);
  drift.done();

  const novelty = child(section, "path-novelty");
  const noveltyOptions: PathNoveltyOptions = {};
  put(noveltyOptions, "windowMs", novelty.integer("window_ms"));
  put(noveltyOptions, "unseenPathThreshold", novelty.integer("unseen_path_threshold"));
  put(noveltyOptions, "walkerThreshold", novelty.integer("walker_threshold"));
  put(noveltyOptions, "minObservations", novelty.integer("min_observations"));
  put(noveltyOptions, "minServedPaths", novelty.integer("min_served_paths"));
  // Off by default: it reads the site baseline, which is only fed where the application
  // answers requests itself — middleware mode.
  const pathNovelty = toggle(novelty, false, noveltyOptions);
  novelty.done();

  const actor = child(section, "repeat-actor");
  const actorOptions: RepeatActorOptions = {};
  const actorThreshold = actor.integer("distinct_ip_threshold");
  put(actorOptions, "distinctIpThreshold", actorThreshold);
  capped(actor, "distinct_ip_threshold", actorThreshold, MAX_IPS_PER_FINGERPRINT, "the registry remembers only so many addresses per fingerprint");
  put(actorOptions, "windowMs", actor.integer("window_ms"));
  const repeatActor = toggle(actor, true, actorOptions);
  actor.done();

  const rotation = child(section, "ua-rotation");
  const rotationOptions: UaRotationOptions = {};
  put(rotationOptions, "windowMs", rotation.integer("window_ms"));
  const rotationThreshold = rotation.integer("distinct_threshold");
  put(rotationOptions, "distinctThreshold", rotationThreshold);
  // The detector keeps at most 16 User-Agents per address: a threshold above that never fires.
  capped(rotation, "distinct_threshold", rotationThreshold, 16, "the detector remembers only so many User-Agents per address");
  if (rotationThreshold !== undefined && rotationThreshold < 2) rotation.fail("distinct_threshold", "must be at least 2: one User-Agent is not a rotation");
  put(rotationOptions, "maxAddresses", rotation.integer("max_addresses"));
  // Off by default: in front of real users a shared address carries several browsers at once.
  const uaRotation = toggle(rotation, false, rotationOptions);
  rotation.done();

  const rate = child(section, "rate-spike");
  const rateOptions: RateSpikeOptions = {};
  put(rateOptions, "windowMs", rate.integer("window_ms"));
  put(rateOptions, "requestThreshold", rate.integer("request_threshold"));
  const rateSpike = toggle(rate, true, rateOptions);
  rate.done();

  const honeytoken = parseHoneytokens(child(section, "honeytoken"));

  section.done();
  return {
    "crawler-verification": crawlerVerification,
    trap,
    "decoy-path": decoyPath,
    "payload-injection": payloadInjection,
    "ssrf-probe": ssrfProbe,
    "nosql-injection": nosqlInjection,
    "prototype-pollution": prototypePollution,
    "insecure-deserialization": insecureDeserialization,
    "graphql-abuse": graphqlAbuse,
    "jwt-weakness": jwtWeakness,
    "crlf-injection": crlfInjection,
    "web-shell": webShell,
    "header-anomaly": headerAnomaly,
    "header-integrity": headerIntegrity,
    "target-integrity": targetIntegrity,
    "host-header-injection": hostHeaderInjection,
    "sensitive-file": sensitiveFile,
    "open-redirect": openRedirect,
    "suspicious-method": suspiciousMethod,
    "credential-bruteforce": credentialBruteforce,
    "path-bruteforce": pathBruteforce,
    "scanner-signature": scannerSignature,
    "client-anomaly": clientAnomaly,
    "repeat-actor": repeatActor,
    "ua-rotation": uaRotation,
    "path-novelty": pathNovelty,
    "marker-drift": markerDrift,
    "rate-spike": rateSpike,
    honeytoken,
  };
}

/** An action with no settings of its own — only an on/off switch. */
function bareAction(section: Section): Toggle<Record<string, never>> {
  const enabled = section.boolean("enabled", true);
  section.done();
  return { enabled, options: {} };
}

function parseResponses(section: Section): ResponsesConfig {
  const blockSection = child(section, "block");
  const blockOptions: BlockOptions = {};
  put(blockOptions, "durationMs", blockSection.integer("duration_ms"));
  put(blockOptions, "status", blockSection.integer("status"));
  put(blockOptions, "body", blockSection.string("body"));
  put(blockOptions, "sendRetryAfter", blockSection.boolean("send_retry_after"));
  const block = { enabled: blockSection.boolean("enabled", true), options: blockOptions };
  blockSection.done();

  const tarpitSection = child(section, "tarpit");
  const tarpitOptions: TarpitOptions = {};
  put(tarpitOptions, "delayMs", tarpitSection.numberOrRange("delay_ms"));
  put(tarpitOptions, "status", tarpitSection.integer("status"));
  put(tarpitOptions, "body", tarpitSection.string("body"));
  put(tarpitOptions, "escalate", tarpitSection.boolean("escalate"));
  put(tarpitOptions, "maxConcurrent", tarpitSection.integer("max_concurrent"));
  const tarpit = { enabled: tarpitSection.boolean("enabled", true), options: tarpitOptions };
  tarpitSection.done();

  const dripSection = child(section, "drip-feed");
  const dripOptions: DripFeedOptions = {};
  put(dripOptions, "chunkBytes", dripSection.integer("chunk_bytes"));
  put(dripOptions, "intervalMs", dripSection.integer("interval_ms"));
  put(dripOptions, "maxDurationMs", dripSection.integer("max_duration_ms"));
  put(dripOptions, "status", dripSection.integer("status"));
  put(dripOptions, "maxConcurrent", dripSection.integer("max_concurrent"));
  const dripFeed = { enabled: dripSection.boolean("enabled", true), options: dripOptions };
  dripSection.done();

  const largeSection = child(section, "large-payload");
  const largeOptions: LargePayloadOptions = {};
  put(largeOptions, "totalBytes", largeSection.integer("total_bytes"));
  const largeChunkBytes = largeSection.integer("chunk_bytes");
  // Caught here rather than at runtime: the streaming loop advances by `chunk_bytes`,
  // so 0 (or negative) never terminates — a tight spin with no await on it, which pins
  // the event loop and takes the whole process down on the first request routed here.
  if (largeChunkBytes !== undefined && largeChunkBytes < 1) {
    largeSection.fail("chunk_bytes", `must be at least 1, got ${largeChunkBytes} — the stream advances by this, so 0 never finishes`);
  }
  put(largeOptions, "chunkBytes", largeChunkBytes);
  put(largeOptions, "throttleMs", largeSection.integer("throttle_ms"));
  put(largeOptions, "contentType", largeSection.string("content_type"));
  put(largeOptions, "maxConcurrent", largeSection.integer("max_concurrent"));
  const largePayload = { enabled: largeSection.boolean("enabled", true), options: largeOptions };
  largeSection.done();

  const successSection = child(section, "fake-success");
  const successOptions: FakeSuccessOptions = {};
  put(successOptions, "status", successSection.integer("status"));
  put(successOptions, "body", successSection.string("body"));
  put(successOptions, "contentType", successSection.string("content_type"));
  put(successOptions, "setSessionCookie", successSection.boolean("set_session_cookie"));
  const fakeSuccess = { enabled: successSection.boolean("enabled", true), options: successOptions };
  successSection.done();

  const fakeDataSection = child(section, "fake-data");
  const fakeDataOptions: FakeDataOptions = {};
  put(fakeDataOptions, "names", fakeDataSection.stringArray("names"));
  put(fakeDataOptions, "domain", fakeDataSection.string("domain"));
  put(fakeDataOptions, "rows", fakeDataSection.integer("rows"));
  const fakeData = { enabled: fakeDataSection.boolean("enabled", true), options: fakeDataOptions };
  fakeDataSection.done();

  const bombSection = child(section, "gzip-bomb");
  const bombOptions: GzipBombOptions = {};
  // Bounded because the bomb is built on OUR side: the action allocates a buffer of
  // exactly this size and gzips it synchronously the first time it is served. An
  // over-large value (a stray zero on `10485760`) is not a bigger bomb for the
  // attacker, it is a multi-gigabyte allocation and a blocked event loop on the first
  // probe that trips it. Failing here means the operator learns at startup instead of
  // during an attack.
  const decompressedBytes = bombSection.integer("decompressed_bytes");
  if (decompressedBytes !== undefined && decompressedBytes > MAX_GZIP_BOMB_BYTES) {
    bombSection.fail(
      "decompressed_bytes",
      `must not exceed ${MAX_GZIP_BOMB_BYTES} (256 MB) — the payload is allocated and compressed in this process, so a larger value stalls the honeypot, not the attacker`,
    );
  }
  put(bombOptions, "decompressedBytes", decompressedBytes);
  put(bombOptions, "contentType", bombSection.string("content_type"));
  const gzipBomb = { enabled: bombSection.boolean("enabled", true), options: bombOptions };
  bombSection.done();

  const chaosSection = child(section, "chaos");
  const chaosOptions: ChaosOptions = {};
  put(chaosOptions, "statuses", chaosSection.integerArray("statuses"));
  const garbageChance = chaosSection.number("garbage_chance");
  if (garbageChance !== undefined && (garbageChance < 0 || garbageChance > 1)) {
    chaosSection.fail("garbage_chance", `must be a probability between 0 and 1, got ${garbageChance}`);
  }
  put(chaosOptions, "garbageChance", garbageChance);
  const maxGarbageBytes = chaosSection.integer("max_garbage_bytes");
  // Caught here rather than at runtime: these feed `randomInt`, which throws on an
  // empty range, and the throw surfaces as a 500 from the response action — a honeypot
  // tell, emitted intermittently (garbage_chance defaults to 0.5) long after the config
  // that caused it was accepted. `garbage_chance` above is range-checked for the same
  // reason; these two were not.
  if (maxGarbageBytes !== undefined && maxGarbageBytes < 64) {
    chaosSection.fail("max_garbage_bytes", `must be at least 64, got ${maxGarbageBytes}`);
  }
  put(chaosOptions, "maxGarbageBytes", maxGarbageBytes);
  if (chaosOptions.statuses?.length === 0) {
    chaosSection.fail("statuses", "is empty — give at least one status code, or set enabled = false to switch the action off");
  }
  const chaos = { enabled: chaosSection.boolean("enabled", true), options: chaosOptions };
  chaosSection.done();

  const limitSection = child(section, "rate-limit");
  const limitOptions: RateLimitOptions = {};
  put(limitOptions, "retryAfterSeconds", limitSection.integer("retry_after_seconds"));
  put(limitOptions, "status", limitSection.integer("status"));
  put(limitOptions, "body", limitSection.string("body"));
  const rateLimit = { enabled: limitSection.boolean("enabled", true), options: limitOptions };
  limitSection.done();

  const config: ResponsesConfig = {
    pass: bareAction(child(section, "pass")),
    "decoy-content": bareAction(child(section, "decoy-content")),
    "not-found": bareAction(child(section, "not-found")),
    redirect: bareAction(child(section, "redirect")),
    block,
    tarpit,
    "drip-feed": dripFeed,
    "large-payload": largePayload,
    "fake-success": fakeSuccess,
    "fake-data": fakeData,
    "gzip-bomb": gzipBomb,
    chaos,
    "rate-limit": rateLimit,
  };
  section.done();
  return config;
}

function parsePortScan(section: Section): PortScanConfig {
  const ports = section.portArray("ports", []);
  const config: PortScanConfig = {
    enabled: section.boolean("enabled", ports.length > 0),
    ports,
    host: section.string("host", "0.0.0.0"),
    scanThreshold: section.integer("scan_threshold", 2),
    banner: section.string("banner", "SSH-2.0-OpenSSH_8.4"),
    maxTrackedIps: section.integer("max_tracked_ips", 10_000),
    retentionMs: section.integer("retention_ms", 3_600_000),
  };
  if (config.maxTrackedIps === 0) section.fail("max_tracked_ips", "must be greater than 0 — 0 would remember no IP long enough to ever see a second port, so no sweep is ever reported");
  if (config.retentionMs === 0) section.fail("retention_ms", "must be greater than 0 — an IP's touched ports would be forgotten immediately and no sweep could be correlated");
  section.done();
  return config;
}

function parseSmtp(section: Section): SmtpConfig {
  const port = section.port("port", 2525);
  const config: SmtpConfig = {
    // Off unless asked for: binding a mail port is a deliberate choice, and port
    // 25 needs privileges the container deliberately does not have.
    enabled: section.boolean("enabled", false),
    port,
    host: section.string("host", "0.0.0.0"),
    banner: section.string("banner", "Postfix"),
    hostname: section.string("hostname", "mail"),
    localDomains: section.stringArray("local_domains", []).map((domain) => domain.toLowerCase()),
    dropAboveScore: section.integer("drop_above_score", 0),
    maxConnections: section.integer("max_connections", 256),
    maxSessionMs: section.integer("max_session_ms", 120_000),
    captureBody: section.boolean("capture_body", true),
    maxBodyChars: section.integer("max_body_chars", 2_000),
  };
  if (config.enabled && config.port === 0) section.fail("port", "is required when the SMTP honeypot is enabled");
  if (config.maxSessionMs === 0) {
    section.fail("max_session_ms", "must be greater than 0 — a session with no lifetime cap can be held open forever, which is the exhaustion this bounds");
  }
  if (config.captureBody && config.maxBodyChars === 0) {
    section.fail("max_body_chars", 'is 0 while capture_body is true — set capture_body = false to stop storing bodies, rather than capturing an empty one');
  }
  section.done();
  return config;
}

function parseSsh(section: Section): SshConfig {
  const config: SshConfig = {
    // Off unless asked for, like the SMTP honeypot: binding a service port is a
    // deliberate choice, and 22 needs privileges the container does not have.
    enabled: section.boolean("enabled", false),
    port: section.port("port", 2222),
    host: section.string("host", "0.0.0.0"),
    ident: section.string("ident", "OpenSSH_8.4"),
    hostKeys: section.stringArray("host_keys", []),
    hostKeyFiles: section.stringArray("host_key_files", []),
    maxAuthAttempts: section.integer("max_auth_attempts", 6),
    dropAboveScore: section.integer("drop_above_score", 0),
    maxConnections: section.integer("max_connections", 256),
    interactive: section.boolean("interactive", false),
    acceptOnAttempt: section.integer("accept_on_attempt", 1),
    shellHostname: section.string("shell_hostname", "srv01"),
    maxCommands: section.integer("max_commands", 100),
    maxCommandLength: section.integer("max_command_length", 4096),
    maxSessionMs: section.integer("max_session_ms", 120_000),
  };
  if (config.maxSessionMs === 0) {
    section.fail("max_session_ms", "must be greater than 0 — a session with no lifetime cap can be held open forever, which is the exhaustion this bounds");
  }
  if (config.maxAuthAttempts === 0) section.fail("max_auth_attempts", "must be at least 1, or the honeypot captures no credentials");
  if (config.interactive) {
    if (config.acceptOnAttempt === 0) section.fail("accept_on_attempt", "must be at least 1 — attempt numbering starts at 1");
    if (config.acceptOnAttempt > config.maxAuthAttempts) {
      section.fail("accept_on_attempt", `(${config.acceptOnAttempt}) exceeds max_auth_attempts (${config.maxAuthAttempts}) — the connection closes before the login is ever accepted, so no shell is entered`);
    }
    if (config.maxCommands === 0) section.fail("max_commands", "must be at least 1 in interactive mode, or no commands are captured");
    if (config.maxCommandLength === 0) section.fail("max_command_length", "must be greater than 0");
  }
  section.done();
  return config;
}

function parseFtp(section: Section): FtpConfig {
  const config: FtpConfig = {
    // Off unless asked for, like the other protocol listeners: binding a service port
    // is a deliberate choice, and 21 needs privileges the container does not have.
    enabled: section.boolean("enabled", false),
    port: section.port("port", 2121),
    host: section.string("host", "0.0.0.0"),
    banner: section.string("banner", "(vsFTPd 3.0.3)"),
    maxAuthAttempts: section.integer("max_auth_attempts", 6),
    dropAboveScore: section.integer("drop_above_score", 0),
    maxConnections: section.integer("max_connections", 256),
    interactive: section.boolean("interactive", false),
    acceptOnAttempt: section.integer("accept_on_attempt", 1),
    maxCommands: section.integer("max_commands", 100),
    maxCommandLength: section.integer("max_command_length", 512),
    maxSessionMs: section.integer("max_session_ms", 120_000),
  };
  if (config.enabled && config.port === 0) section.fail("port", "is required when the FTP honeypot is enabled");
  if (config.maxAuthAttempts === 0) section.fail("max_auth_attempts", "must be at least 1, or the honeypot captures no credentials");
  if (config.maxSessionMs === 0) {
    section.fail("max_session_ms", "must be greater than 0 — a session with no lifetime cap can be held open forever, which is the exhaustion this bounds");
  }
  if (config.maxCommandLength === 0) section.fail("max_command_length", "must be greater than 0 — every captured command would be empty");
  if (config.interactive) {
    if (config.acceptOnAttempt === 0) section.fail("accept_on_attempt", "must be at least 1 — attempt numbering starts at 1");
    if (config.acceptOnAttempt > config.maxAuthAttempts) {
      section.fail("accept_on_attempt", `(${config.acceptOnAttempt}) exceeds max_auth_attempts (${config.maxAuthAttempts}) — the connection closes before the login is ever accepted, so no commands are captured`);
    }
    if (config.maxCommands === 0) section.fail("max_commands", "must be at least 1 in interactive mode, or no commands are captured");
  }
  section.done();
  return config;
}

function parseTelnet(section: Section): TelnetConfig {
  const config: TelnetConfig = {
    // Off unless asked for. Port 23 needs privileges the container does not have;
    // 2323 is the usual unprivileged stand-in and is itself swept constantly.
    enabled: section.boolean("enabled", false),
    port: section.port("port", 2323),
    host: section.string("host", "0.0.0.0"),
    banner: section.string("banner", "Ubuntu 22.04.3 LTS"),
    hostname: section.string("hostname", "srv01"),
    // Three is what telnetd allows, and matching it keeps the fiction intact.
    maxAuthAttempts: section.integer("max_auth_attempts", 3),
    dropAboveScore: section.integer("drop_above_score", 0),
    maxConnections: section.integer("max_connections", 256),
    interactive: section.boolean("interactive", false),
    acceptOnAttempt: section.integer("accept_on_attempt", 1),
    maxCommands: section.integer("max_commands", 100),
    maxCommandLength: section.integer("max_command_length", 4096),
    maxSessionMs: section.integer("max_session_ms", 120_000),
  };
  if (config.enabled && config.port === 0) section.fail("port", "is required when the Telnet honeypot is enabled");
  if (config.maxAuthAttempts === 0) section.fail("max_auth_attempts", "must be at least 1, or the honeypot captures no credentials");
  if (config.maxCommandLength === 0) section.fail("max_command_length", "must be greater than 0 — every captured credential and command would be empty");
  if (config.maxSessionMs === 0) {
    section.fail("max_session_ms", "must be greater than 0 — a session with no lifetime cap can be held open forever, which is the exhaustion this bounds");
  }
  if (config.interactive) {
    if (config.acceptOnAttempt === 0) section.fail("accept_on_attempt", "must be at least 1 — attempt numbering starts at 1");
    if (config.acceptOnAttempt > config.maxAuthAttempts) {
      section.fail("accept_on_attempt", `(${config.acceptOnAttempt}) exceeds max_auth_attempts (${config.maxAuthAttempts}) — the connection closes before the login is ever accepted, so no shell is entered`);
    }
    if (config.maxCommands === 0) section.fail("max_commands", "must be at least 1 in interactive mode, or no commands are captured");
  }
  section.done();
  return config;
}

/** Smallest `max_bytes` the structured JSON syslog formats are accepted with. */
export const SYSLOG_MIN_JSON_BYTES = 2048;

function parseSyslog(section: Section): SyslogConfig {
  const host = section.string("host", "");
  // Read before the port: the default port follows the transport (514, or RFC 5425's 6514).
  const protocol = section.enum("protocol", ["udp", "tcp", "tls"] as const, "udp");
  const config: SyslogConfig = {
    enabled: section.boolean("enabled", host !== ""),
    host,
    port: section.port("port", protocol === "tls" ? 6514 : 514),
    protocol,
    ca: section.string("ca", ""),
    cert: section.string("cert", ""),
    key: section.string("key", ""),
    servername: section.string("servername", ""),
    rejectUnauthorized: section.boolean("reject_unauthorized", true),
    format: section.enum("format", ["cef", "json", "text", "ecs", "leef", "ocsf"] as const, "cef"),
    facility: section.integer("facility", 13),
    severity: section.integer("severity", 4),
    hostname: section.string("hostname", "hackerpot"),
    minScore: section.integer("min_score", 0),
    maxBytes: section.integer("max_bytes", 1024),
    includeBody: section.boolean("include_body", false),
    redact: section.boolean("redact", true),
    maskIp: section.boolean("mask_ip", false),
  };
  // Enabled with nowhere to send is the failure an operator finds months later, when
  // they go looking for the events they assumed had been arriving all along.
  if (config.enabled && config.host === "") section.fail("host", "is required when syslog forwarding is enabled");
  if (config.enabled && config.port === 0) section.fail("port", "is required when syslog forwarding is enabled");
  // These are the RFC 3164 field widths. A value outside them does not produce a
  // syslog record with an odd priority — it produces one the collector cannot parse.
  if (config.facility > 23) section.fail("facility", `must be a syslog facility between 0 and 23, got ${config.facility}`);
  if (config.severity > 7) section.fail("severity", `must be a syslog severity between 0 and 7, got ${config.severity}`);
  if (config.maxBytes < 480) {
    section.fail("max_bytes", `must be at least 480 — below that the syslog header and the incident's own identifiers no longer fit, so every message is truncated to noise (got ${config.maxBytes})`);
  }
  // Certificates under a plaintext transport are the textbook "looks configured and is not":
  // the operator believes the link is encrypted and every message crosses it in the clear.
  if (config.protocol !== "tls") {
    for (const key of ["ca", "cert", "key", "servername"] as const) {
      if (config[key] !== "") section.fail(key, `only applies to protocol = "tls", but protocol is "${config.protocol}", so nothing would be encrypted`);
    }
    if (!config.rejectUnauthorized) section.fail("reject_unauthorized", `only applies to protocol = "tls", but protocol is "${config.protocol}"`);
  }
  if ((config.cert === "") !== (config.key === "")) section.fail(config.cert === "" ? "cert" : "key", "needs its pair: a client certificate is sent with its key, and either alone is unusable");
  // A JSON document cut at the byte ceiling is not a shorter document but an unparseable one,
  // so a JSON format below the size its fixed fields need would deliver nothing usable.
  if ((config.format === "ecs" || config.format === "ocsf") && config.maxBytes < SYSLOG_MIN_JSON_BYTES) {
    section.fail("max_bytes", `must be at least ${SYSLOG_MIN_JSON_BYTES} with format "${config.format}": a ${config.format} document cut at ${config.maxBytes} bytes is not valid JSON. Raise max_bytes and use protocol = "tcp", whose messages are not limited by a datagram`);
  }
  section.done();
  return config;
}

/** The keys every SIEM sink section shares, with that sink's own defaults. */
function parseSiemCommon(section: Section, enabledByDefault: boolean, defaults: { batchSize: number; flushMs: number }): SiemSinkCommonConfig {
  const config: SiemSinkCommonConfig = {
    enabled: section.boolean("enabled", enabledByDefault),
    format: section.enum("format", ["json", "ecs", "ocsf"] as const, "json"),
    minScore: section.integer("min_score", 0),
    redact: section.boolean("redact", true),
    maskIp: section.boolean("mask_ip", false),
    includeBody: section.boolean("include_body", false),
    batchSize: section.integer("batch_size", defaults.batchSize),
    flushMs: section.integer("flush_ms", defaults.flushMs),
    maxQueued: section.integer("max_queued", defaults.batchSize * 20),
    timeoutMs: section.integer("timeout_ms", 10_000),
  };
  if (config.batchSize < 1) section.fail("batch_size", "must be at least 1");
  if (config.flushMs < 1) section.fail("flush_ms", "must be at least 1");
  // A ceiling below one batch would drop every event before a batch could ever fill.
  if (config.maxQueued < config.batchSize) section.fail("max_queued", `(${config.maxQueued}) must be at least batch_size (${config.batchSize}), or a batch can never fill`);
  if (config.timeoutMs < 1) section.fail("timeout_ms", "must be at least 1: a request with no deadline holds its batch forever against a collector that stops answering");
  return config;
}

function parseSplunk(section: Section): SplunkConfig {
  const url = section.string("url", "");
  const config: SplunkConfig = {
    ...parseSiemCommon(section, url !== "", { batchSize: 100, flushMs: 2000 }),
    url,
    token: section.string("token", ""),
    index: section.string("index", ""),
    source: section.string("source", "hackerpot"),
    sourcetype: section.string("sourcetype", "hackerpot:incident"),
    host: section.string("host", ""),
    ca: section.string("ca", ""),
  };
  if (config.enabled) {
    if (config.url === "") section.fail("url", "is required when the Splunk sink is enabled");
    if (!/^https?:\/\//i.test(config.url) && !isIndirectSecret(config.url)) section.fail("url", `must be an http(s) URL, got "${config.url}"`);
  }
  // The token is checked after the environment is applied (SPLUNK_HEC_TOKEN), in env.ts.
  section.done();
  return config;
}

function parseSentinel(section: Section): SentinelConfig {
  const endpoint = section.string("endpoint", "");
  const config: SentinelConfig = {
    ...parseSiemCommon(section, endpoint !== "", { batchSize: 200, flushMs: 5000 }),
    endpoint,
    dcrImmutableId: section.string("dcr_immutable_id", ""),
    stream: section.string("stream", "Custom-HackerPot_CL"),
    tenantId: section.string("tenant_id", ""),
    clientId: section.string("client_id", ""),
    clientSecret: section.string("client_secret", ""),
    authorityUrl: section.string("authority_url", "https://login.microsoftonline.com"),
    scope: section.string("scope", "https://monitor.azure.com/.default"),
  };
  if (config.enabled) {
    if (!/^https?:\/\//i.test(config.endpoint) && !isIndirectSecret(config.endpoint)) section.fail("endpoint", "is required: the data collection endpoint's logs ingestion URL, https://…ingest.monitor.azure.com");
    if (!/^dcr-[0-9a-f]{32}$/i.test(config.dcrImmutableId)) section.fail("dcr_immutable_id", `must be the rule's immutable id, "dcr-" and 32 hex digits, got "${config.dcrImmutableId.slice(0, 64)}"`);
    if (!/^[A-Za-z0-9.-]{1,128}$/.test(config.tenantId)) section.fail("tenant_id", "is required: the Entra ID directory (tenant) id");
    if (config.clientId === "") section.fail("client_id", "is required: the app registration's client id");
  }
  if (!/^(Custom|Microsoft)-[A-Za-z0-9_]{1,200}$/.test(config.stream)) section.fail("stream", `must be a DCR stream name such as "Custom-HackerPot_CL", got "${config.stream.slice(0, 64)}"`);
  if (!/^https:\/\//i.test(config.authorityUrl)) section.fail("authority_url", "must be an https URL");
  // The secret is checked after the environment is applied (SENTINEL_CLIENT_SECRET), in env.ts.
  section.done();
  return config;
}

function parseChronicle(section: Section): ChronicleConfig {
  const customerId = section.string("customer_id", "");
  const config: ChronicleConfig = {
    ...parseSiemCommon(section, customerId !== "", { batchSize: 200, flushMs: 5000 }),
    customerId,
    region: section.string("region", "us"),
    endpoint: section.string("endpoint", ""),
    credentialsFile: section.string("credentials_file", ""),
    clientEmail: section.string("client_email", ""),
    privateKey: section.string("private_key", ""),
    mode: section.enum("mode", ["udm", "unstructured"] as const, "udm"),
    logType: section.string("log_type", ""),
    namespace: section.string("namespace", ""),
  };
  if (config.enabled) {
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(config.customerId)) section.fail("customer_id", "must be the Chronicle customer id, a UUID");
    if (config.endpoint === "" && !(CHRONICLE_REGIONS as readonly string[]).includes(config.region)) section.fail("region", `must be one of ${CHRONICLE_REGIONS.join(", ")}, got "${config.region}"`);
    if (config.endpoint !== "" && !/^https?:\/\//i.test(config.endpoint)) section.fail("endpoint", "must be an http(s) URL");
    if (config.mode === "unstructured" && !/^[A-Z0-9_]{1,64}$/.test(config.logType)) section.fail("log_type", 'is required with mode = "unstructured": an upper-case log type such as "HACKERPOT"');
  }
  if (config.credentialsFile !== "" && (config.clientEmail !== "" || config.privateKey !== "")) section.fail("credentials_file", "give credentials_file, or client_email and private_key, not both");
  // The key is checked after the environment is applied (CHRONICLE_PRIVATE_KEY), in env.ts.
  section.done();
  return config;
}

function parseKafka(section: Section): KafkaConfig {
  const brokers = section.stringArray("brokers", []);
  const sasl = section.section("sasl");
  const ssl = section.section("ssl");
  const config: KafkaConfig = {
    ...parseSiemCommon(section, brokers.length > 0, { batchSize: 100, flushMs: 1000 }),
    brokers,
    topic: section.string("topic", "hackerpot-incidents"),
    clientId: section.string("client_id", "hackerpot"),
    acks: -1,
    sasl: {
      mechanism: sasl.enum("mechanism", ["none", "plain", "scram-sha-256", "scram-sha-512"] as const, "none"),
      username: sasl.string("username", ""),
      password: sasl.string("password", ""),
    },
    ssl: {
      enabled: ssl.boolean("enabled", false),
      ca: ssl.string("ca", ""),
      rejectUnauthorized: ssl.boolean("reject_unauthorized", true),
    },
  };
  const acks = section.number("acks", -1);
  // `integer` refuses negatives, so -1 is read through `number`; a value outside the three
  // Kafka defines would be sent and refused by every broker.
  if (acks !== -1 && acks !== 0 && acks !== 1) section.fail("acks", `must be -1 (all in-sync replicas), 1 (the leader) or 0 (none), got ${acks}`);
  config.acks = acks as -1 | 0 | 1;
  if (config.enabled) {
    if (config.brokers.length === 0) section.fail("brokers", "is required when the Kafka sink is enabled");
    const bad = config.brokers.filter((broker) => !/^[^\s:/]+:\d{1,5}$/.test(broker) && !/^\[[0-9a-fA-F:]+\]:\d{1,5}$/.test(broker));
    if (bad.length > 0) section.fail("brokers", `${bad.join(", ")} is not host:port`);
    if (config.topic === "") section.fail("topic", "is required when the Kafka sink is enabled");
  }
  if (config.sasl.mechanism !== "none" && config.sasl.username === "") sasl.fail("username", `is required with mechanism "${config.sasl.mechanism}"`);
  sasl.done();
  ssl.done();
  section.done();
  return config;
}

function parseOtel(section: Section): OtelConfig {
  const endpoint = section.string("endpoint", "");
  const config: OtelConfig = {
    enabled: section.boolean("enabled", endpoint !== ""),
    endpoint,
    headers: section.stringTable("headers") ?? {},
    logs: section.boolean("logs", true),
    metrics: section.boolean("metrics", true),
    traces: section.boolean("traces", false),
    traceSampleRatio: section.number("trace_sample_ratio", 0.05),
    trustTraceparentFrom: section.ipList("trust_traceparent_from", []),
    intervalMs: section.integer("interval_ms", 60_000),
    resourceAttributes: section.stringTable("resource_attributes") ?? {},
    minScore: section.integer("min_score", 0),
    redact: section.boolean("redact", true),
    maskIp: section.boolean("mask_ip", false),
    batchSize: section.integer("batch_size", 100),
    flushMs: section.integer("flush_ms", 5000),
    maxQueued: section.integer("max_queued", 2000),
    timeoutMs: section.integer("timeout_ms", 10_000),
    ca: section.string("ca", ""),
  };
  if (config.endpoint !== "" && !/^https?:\/\//i.test(config.endpoint)) section.fail("endpoint", `must be an http(s) URL, got "${config.endpoint}"`);
  if (config.enabled && !config.logs && !config.metrics && !config.traces) section.fail(undefined, "enables neither logs, metrics nor traces, so it would export nothing");
  if (!(config.traceSampleRatio >= 0 && config.traceSampleRatio <= 1)) section.fail("trace_sample_ratio", `must be between 0 and 1, got ${config.traceSampleRatio}`);
  if (config.intervalMs < 1000) section.fail("interval_ms", `must be at least 1000, got ${config.intervalMs}`);
  if (config.batchSize < 1) section.fail("batch_size", "must be at least 1");
  if (config.flushMs < 1) section.fail("flush_ms", "must be at least 1");
  if (config.maxQueued < config.batchSize) section.fail("max_queued", `(${config.maxQueued}) must be at least batch_size (${config.batchSize}), or a batch can never fill`);
  if (config.timeoutMs < 1) section.fail("timeout_ms", "must be at least 1");
  // The endpoint is checked after the environment is applied (OTEL_EXPORTER_OTLP_ENDPOINT), in env.ts.
  section.done();
  return config;
}

function parseWebhook(section: Section): WebhookConfig {
  const url = section.string("url");
  if (url === undefined) section.fail("url", "is required");
  // A chat webhook's URL is itself the credential, so it may be a secret reference, checked once resolved.
  if (!/^https?:\/\//i.test(url) && !isIndirectSecret(url)) section.fail("url", `must be an http(s) URL, got "${url}"`);

  const webhook: WebhookConfig = { url };
  const format = section.enum("format", ["hackerpot", "slack", "discord"] as const satisfies readonly AlertFormat[], "hackerpot");
  if (format !== "hackerpot") webhook.format = format;
  put(webhook, "secret", section.string("secret"));
  put(webhook, "headers", section.stringTable("headers"));
  put(webhook, "maxRetries", section.integer("max_retries"));
  put(webhook, "minScore", section.integer("min_score"));
  put(webhook, "dedupeWindowSeconds", section.integer("dedupe_window_seconds"));
  put(webhook, "omitBody", section.boolean("omit_body"));
  put(webhook, "redact", section.boolean("redact"));
  put(webhook, "maskIp", section.boolean("mask_ip"));
  put(webhook, "anomalies", section.boolean("anomalies"));
  put(webhook, "oplog", section.boolean("oplog"));
  const tenants = section.stringArray("tenants");
  if (tenants !== undefined) {
    if (tenants.length === 0) section.fail("tenants", "is empty, so this webhook would receive nothing; leave it out to receive every tenant's incidents");
    const problem = tenantListProblem(tenants);
    if (problem !== undefined) section.fail("tenants", problem);
    webhook.tenants = tenants;
    // Both describe the whole process, so a tenant's channel never receives them.
    if (webhook.oplog === true) section.fail("oplog", "is true but tenants limits this webhook to tenants' incidents, and operator log entries belong to no tenant; remove one of them");
    if (webhook.anomalies === true) section.fail("anomalies", "is true but tenants limits this webhook to tenants' incidents, and traffic anomalies belong to no tenant; remove one of them");
  }

  // Throttling needs both halves; setting one alone silently does nothing, which
  // is the failure an operator would only discover when a flood pages them 400 times.
  const throttleWindow = section.integer("throttle_window_seconds");
  const maxPerWindow = section.integer("max_per_window");
  if ((throttleWindow === undefined) !== (maxPerWindow === undefined)) {
    section.fail(undefined, "sets only one of throttle_window_seconds / max_per_window — throttling needs both to take effect");
  }
  if (throttleWindow === 0) section.fail("throttle_window_seconds", "must be greater than 0");
  if (maxPerWindow === 0) section.fail("max_per_window", "must be greater than 0 — that would drop every alert");
  put(webhook, "throttleWindowSeconds", throttleWindow);
  put(webhook, "maxPerWindow", maxPerWindow);

  const maxInFlight = section.integer("max_in_flight");
  if (maxInFlight === 0) section.fail("max_in_flight", "must be greater than 0 — that would drop every delivery");
  put(webhook, "maxInFlight", maxInFlight);
  const timeoutMs = section.integer("timeout_ms");
  if (timeoutMs === 0) section.fail("timeout_ms", "must be greater than 0 — 0 would abort every delivery immediately");
  put(webhook, "timeoutMs", timeoutMs);
  section.done();
  return webhook;
}

/**
 * Ceiling for `[responses.gzip-bomb] decompressed_bytes`. The buffer is allocated in
 * this process before being compressed, so this bounds our own memory, not theirs.
 */
const MAX_GZIP_BOMB_BYTES = 256 * 1024 * 1024;

/**
 * One `[[management.keys]]` entry. The secret may be absent here only because the
 * environment can supply it (`MANAGEMENT_KEY_<NAME>`); `applyEnvOverrides` refuses an entry
 * still without one, and so does the server.
 */
function parseManagementKey(section: Section): ManagementKey {
  const name = section.string("name", "");
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(name)) section.fail("name", `"${name}" must be 1–64 letters, digits, ".", "_" or "-", starting with a letter or digit`);
  const key = section.string("key", "");
  const writtenSha256 = section.string("key_sha256", "");
  // A reference is case-sensitive (an environment variable's name); its value is checked once resolved.
  const keySha256 = isIndirectSecret(writtenSha256) ? writtenSha256 : writtenSha256.toLowerCase();
  if (key !== "" && keySha256 !== "") section.fail(undefined, "sets both key and key_sha256; give one");
  if (keySha256 !== "" && !isIndirectSecret(keySha256) && !/^[0-9a-f]{64}$/.test(keySha256)) section.fail("key_sha256", "must be a SHA-256 digest written as 64 hex digits");
  const scopes = section.stringArray("scopes", []);
  if (scopes.length === 0) section.fail("scopes", `is required: a key with no scope can read nothing. Use ${MANAGEMENT_SCOPES.join(", ")}`);
  const unknown = scopes.filter((scope) => !(MANAGEMENT_SCOPES as readonly string[]).includes(scope));
  if (unknown.length > 0) section.fail("scopes", `${unknown.join(", ")} is not a scope; use ${MANAGEMENT_SCOPES.join(", ")}`);
  const expires = section.string("expires", "");
  if (expires !== "" && parseExpiry(expires) === undefined) section.fail("expires", `"${expires}" is not an ISO-8601 date`);
  const tenants = section.stringArray("tenants");
  if (tenants !== undefined) {
    if (tenants.length === 0) section.fail("tenants", "is empty, so the key would read nothing; leave it out for a key that reads every tenant");
    const problem = tenantListProblem(tenants);
    if (problem !== undefined) section.fail("tenants", problem);
  }
  const rateLimit = section.integer("rate_limit");
  if (rateLimit !== undefined && rateLimit > MAX_RATE_LIMIT_PER_MINUTE) section.fail("rate_limit", `must be from 0 (unlimited) to ${MAX_RATE_LIMIT_PER_MINUTE} requests per minute, got ${rateLimit}`);
  section.done();
  const parsed: ManagementKey = { name, scopes: [...new Set(scopes)] as ManagementScope[] };
  if (rateLimit !== undefined) parsed.rateLimit = rateLimit;
  if (key !== "") parsed.key = key;
  if (keySha256 !== "") parsed.keySha256 = keySha256;
  if (expires !== "") parsed.expires = expires;
  if (tenants !== undefined) parsed.tenants = tenants;
  return parsed;
}

/** A table whose every value is an array of strings: claim value → scopes, or → tenants. */
function stringArrayTable(section: Section): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const key of section.keys()) {
    const values = section.stringArray(key);
    if (values !== undefined) out[key] = values;
  }
  section.done();
  return out;
}

/**
 * `[management.jwt]`. Off unless an issuer is given. The checks are `managementJwtProblem`'s,
 * shared with the verifier, so a server built from code refuses what the file refuses.
 */
function parseManagementJwt(section: Section): ManagementJwtConfig {
  const issuer = section.string("issuer", "");
  const audienceRaw = section.value("audience");
  let audience: string[] = [];
  if (typeof audienceRaw === "string") audience = [audienceRaw];
  else if (Array.isArray(audienceRaw) && audienceRaw.every((value) => typeof value === "string")) audience = audienceRaw as string[];
  else if (audienceRaw !== undefined) section.fail("audience", "must be a string or an array of strings");
  const algorithms = section.stringArray("algorithms", []);
  const unknownAlgorithms = algorithms.filter((alg) => !(MANAGEMENT_JWT_ALGORITHMS as readonly string[]).includes(alg));
  if (unknownAlgorithms.length > 0) section.fail("algorithms", `${unknownAlgorithms.join(", ")} is not accepted: only asymmetric algorithms are (${MANAGEMENT_JWT_ALGORITHMS.join(", ")}); none and HS* never are`);
  const config: ManagementJwtConfig = {
    enabled: section.boolean("enabled", issuer !== ""),
    issuer,
    audience,
    jwksUrl: section.string("jwks_url", ""),
    algorithms: algorithms as ManagementJwtAlgorithm[],
    clockSkewSeconds: section.integer("clock_skew_seconds", 60),
    maxLifetimeSeconds: section.integer("max_lifetime_seconds", 86_400),
    subjectClaim: section.string("subject_claim", "sub"),
    scopeClaims: section.stringArray("scope_claims", ["scope", "scp"]),
    scopes: stringArrayTable(section.section("scopes")) as Record<string, ManagementScope[]>,
    tenantClaims: section.stringArray("tenant_claims", []),
    tenants: stringArrayTable(section.section("tenants")),
    jwksRefreshSeconds: section.integer("jwks_refresh_seconds", 3600),
    jwksTimeoutMs: section.integer("jwks_timeout_ms", 5000),
  };
  const rateLimit = section.integer("rate_limit");
  if (rateLimit !== undefined) config.rateLimit = rateLimit;
  section.done();
  if (config.enabled) {
    if (config.subjectClaim === "") section.fail("subject_claim", "must name a claim");
    if (config.scopeClaims.length === 0) section.fail("scope_claims", "must name at least one claim, or no token could be granted a scope");
    const problem = managementJwtProblem(managementJwtOptions(config));
    if (problem !== undefined) section.fail(undefined, problem);
  }
  return config;
}

/** `[management.jwt]` as the server takes it. */
export function managementJwtOptions(config: ManagementJwtConfig): ManagementJwtOptions {
  return {
    issuer: config.issuer,
    audience: config.audience,
    jwksUrl: config.jwksUrl,
    ...(config.algorithms.length > 0 ? { algorithms: config.algorithms } : {}),
    clockSkewSeconds: config.clockSkewSeconds,
    maxLifetimeSeconds: config.maxLifetimeSeconds,
    subjectClaim: config.subjectClaim,
    scopeClaims: config.scopeClaims,
    scopes: config.scopes,
    tenantClaims: config.tenantClaims,
    tenants: config.tenants,
    jwksRefreshSeconds: config.jwksRefreshSeconds,
    jwksTimeoutMs: config.jwksTimeoutMs,
    ...(config.rateLimit !== undefined ? { rateLimit: config.rateLimit } : {}),
  };
}

function parseManagement(section: Section): ManagementApiConfig {
  const apiKeys = section.stringArray("api_keys", []);
  const keySections = section.sections("keys") ?? [];
  const keys = keySections.map(parseManagementKey);
  const names = new Set<string>();
  for (const key of keys) {
    if (names.has(key.name)) section.fail("keys", `name "${key.name}" is used twice; the operator log could not tell the two apart`);
    names.add(key.name);
  }
  const config: ManagementApiConfig = {
    enabled: section.boolean("enabled", apiKeys.length > 0 || keys.length > 0),
    host: section.string("host", "127.0.0.1"),
    port: section.port("port", 9500),
    apiKeys,
    websocket: section.boolean("websocket", true),
    webhooks: (section.sections("webhooks") ?? []).map(parseWebhook),
    webhookGlobalMaxPerMinute: section.integer("webhook_global_max_per_minute", 0),
    ...parseListenerTls(section),
    clientCertAuthOnly: section.boolean("client_cert_auth_only", false),
    keys,
    rateLimit: section.integer("rate_limit", 0),
    tenantRateLimit: section.integer("tenant_rate_limit", 0),
    jwt: parseManagementJwt(section.section("jwt")),
  };
  // Past the ceiling a limiter would be refusing nothing anybody could reach; refused rather than clamped.
  for (const key of ["rate_limit", "tenant_rate_limit"] as const) {
    const value = key === "rate_limit" ? config.rateLimit : config.tenantRateLimit;
    if (value > MAX_RATE_LIMIT_PER_MINUTE) section.fail(key, `must be from 0 (unlimited) to ${MAX_RATE_LIMIT_PER_MINUTE} requests per minute, got ${value}`);
  }
  if (config.clientCertAuthOnly && config.clientAuth !== "require") {
    section.fail("client_cert_auth_only", `needs client_auth = "require" — with "${config.clientAuth}" a client could arrive with neither a certificate nor a key`);
  }
  // The API serves captured attacker data; with no keys every request is denied,
  // so an enabled-but-keyless API is a misconfiguration, not a permissive one.
  if (config.enabled && config.apiKeys.length === 0 && config.keys.length === 0 && !config.clientCertAuthOnly && !config.jwt.enabled) section.fail("api_keys", "is required when the management API is enabled, unless [[management.keys]] gives named keys, [management.jwt] accepts tokens or client_cert_auth_only is set");
  section.done();
  return config;
}

/**
 * `tls_cert`, `tls_key`, `tls_ca` and `client_auth`, shared by every operator listener.
 *
 * Each refusal here is a setting that would otherwise look like it protects something: a CA
 * with client_auth = "none" verifies nobody, and client_auth without a CA can verify nobody.
 */
function parseListenerTls(section: Section): { tlsCert: string; tlsKey: string; tlsCa: string; clientAuth: "none" | "optional" | "require" } {
  const tlsCert = section.string("tls_cert", "");
  const tlsKey = section.string("tls_key", "");
  const tlsCa = section.string("tls_ca", "");
  const clientAuth = section.enum("client_auth", ["none", "optional", "require"] as const, "none");
  if ((tlsCert === "") !== (tlsKey === "")) section.fail(tlsCert === "" ? "tls_cert" : "tls_key", "needs its pair: the listener cannot serve TLS with a certificate and no key, or a key and no certificate");
  if (clientAuth !== "none" && tlsCert === "") section.fail("client_auth", `is "${clientAuth}" but tls_cert is not set — client certificates only exist over TLS`);
  if (clientAuth !== "none" && tlsCa === "") section.fail("tls_ca", `is required with client_auth = "${clientAuth}": it is what client certificates are verified against`);
  if (clientAuth === "none" && tlsCa !== "") section.fail("tls_ca", 'only verifies client certificates, and client_auth = "none" never asks for one; set client_auth or remove tls_ca');
  return { tlsCert, tlsKey, tlsCa, clientAuth };
}

/** Validates a parsed TOML document and fills in every default. */
/** A string that is a `/pattern/flags` literal rather than plain text to match. */
const REGEX_LITERAL = /^\/(.*)\/([a-z]*)$/s;

/**
 * Refuses a threshold the state behind it can never reach.
 *
 * The registries are bounded on purpose — the keys are attacker-chosen — and a threshold
 * above a bound is not a strict setting, it is a detector that never fires. Silence reads as
 * "nothing happened", so this is a startup error rather than something to discover months
 * later when the traffic it was meant to catch turns out never to have been flagged.
 */
function capped(section: Section, key: string, value: number | undefined, cap: number, because: string): void {
  if (value !== undefined && value > cap) {
    section.fail(key, `is ${value}, which can never be reached: ${because} (at most ${cap}), so this detector would never fire`);
  }
}

/** One `[[actors]]` table: what to call a source, and how to recognise it. */
function parseActorLabel(actor: Section): ActorLabelConfig {
  const name = actor.string("name");
  if (name === undefined || name.trim() === "") actor.fail("name", "is required: it is what replaces the address wherever this actor appears");
  // A bare string matches as a case-insensitive substring; a /pattern/flags literal is a
  // regular expression. Only the second can fail to compile, so only it is validated here.
  const text = (key: string): string | undefined => {
    const value = actor.string(key);
    if (value !== undefined && REGEX_LITERAL.test(value)) toRegExp(value, (message) => actor.fail(key, message));
    return value;
  };
  const label: ActorLabelConfig = {
    name,
    ...(actor.has("ip") ? { ip: actor.ipList("ip", []) } : {}),
    ...(actor.has("asn") ? { asn: actor.integerArray("asn", []) } : {}),
    ...(actor.has("org") ? { org: text("org") } : {}),
    ...(actor.has("user_agent") ? { userAgent: text("user_agent") } : {}),
    ...(actor.has("hostname") ? { hostname: text("hostname") } : {}),
    ...(actor.has("note") ? { note: actor.string("note") } : {}),
    ...(actor.has("hide_from_feed") ? { hideFromFeed: actor.boolean("hide_from_feed") } : {}),
  };
  // A label with nothing to match on would name nobody, silently.
  if (label.ip === undefined && label.asn === undefined && label.org === undefined && label.userAgent === undefined && label.hostname === undefined) {
    actor.fail(undefined, `label "${name}" has nothing to match on; give it at least one of ip, asn, org, user_agent or hostname`);
  }
  actor.done();
  return label;
}

/** A confidence, which is a share and not a score: outside [0, 1] it is a misunderstanding, not a value. */
function confidence(rule: Section, key: string): number | undefined {
  const value = rule.number(key);
  if (value !== undefined && (value < 0 || value > 1)) rule.fail(key, `must be between 0 and 1 (it is a confidence, not a score), got ${value}`);
  return value;
}

/** One `[[policy.rules]]` table. Absent match keys are absent constraints, so `{}` matches everything. */
function parsePolicyRule(rule: Section, index: number): PolicyRuleConfig {
  const id = rule.string("id", `rule-${index + 1}`);
  if (id.trim() === "") rule.fail("id", "must not be empty: it is what an incident names when this rule decides");
  const respondWith = rule.string("respond_with");
  if (respondWith === undefined) rule.fail("respond_with", 'is required: a rule must say which response action to run, or "@detector" for the detector\'s own choice');
  // Prefixes and patterns are separate keys rather than one guessed-at value: "/admin/" is a
  // perfectly good prefix and a perfectly good regular expression, and a rule that silently
  // read it as the wrong one would match the wrong traffic.
  const pathPattern = rule.stringArray("path_pattern");
  for (const pattern of pathPattern ?? []) toRegExp(pattern, (message) => rule.fail("path_pattern", message));
  const parsed: PolicyRuleConfig = {
    id,
    respondWith,
    ...(rule.has("fallback_action") ? { fallbackAction: rule.string("fallback_action") } : {}),
    ...(rule.has("reason") ? { reason: rule.string("reason") } : {}),
    match: {
      ...(rule.has("detector") ? { detector: rule.stringArray("detector", []) } : {}),
      ...(rule.has("certain") ? { certain: rule.boolean("certain") } : {}),
      ...(rule.has("detector_responds") ? { detectorResponds: rule.boolean("detector_responds") } : {}),
      ...(rule.has("min_score") ? { minScore: rule.number("min_score") } : {}),
      ...(rule.has("max_score") ? { maxScore: rule.number("max_score") } : {}),
      ...(rule.has("min_confidence") ? { minConfidence: confidence(rule, "min_confidence") } : {}),
      ...(rule.has("max_confidence") ? { maxConfidence: confidence(rule, "max_confidence") } : {}),
      ...(rule.has("min_total_score") ? { minTotalScore: rule.number("min_total_score") } : {}),
      ...(rule.has("max_total_score") ? { maxTotalScore: rule.number("max_total_score") } : {}),
      ...(rule.has("path_prefix") ? { pathPrefix: rule.stringArray("path_prefix", []) } : {}),
      ...(pathPattern !== undefined ? { pathPattern } : {}),
      ...(rule.has("method") ? { method: rule.stringArray("method", []) } : {}),
      ...(rule.has("ip") ? { ip: rule.ipList("ip", []) } : {}),
    },
  };
  rule.done();
  return parsed;
}

export function parseConfig(raw: Record<string, unknown>, source: string): HackerpotConfig {
  // Deprecated keys become their replacements before anything reads the file (deprecations.ts).
  const { raw: current, deprecations } = applyConfigDeprecations(raw, source);
  const root = new Section(source, "", current);

  const server = root.section("server");
  const serverConfig: ServerConfig = {
    host: server.string("host", "0.0.0.0"),
    port: server.port("port", 4004),
    // Defaults to FALSE, and must stay that way. When this is on, the client IP comes
    // from an attacker-supplied header, and that IP is what the allowlist exempts, the
    // blocklist blocks, and the firewall enforcer acts on — so trusting it without a
    // proxy in front hands an attacker a detection bypass (spoof an allowlisted source)
    // and a way to get an arbitrary victim firewalled. Defaulting on made every
    // directly-exposed deployment vulnerable unless the operator knew to turn it off;
    // defaulting off means enabling it is a deliberate act by someone who has a proxy.
    trustProxy: server.boolean("trust_proxy", false),
  };
  // Adapted from bothandlerjs's ProxyConfig. Each of these is refused rather than tolerated
  // when it could not do what it says: a proxy list that matches nothing, a hop count of
  // zero, or proxy settings left behind with `trust_proxy` off would all look configured
  // while the forwarded header was read wrongly or not at all.
  if (server.has("trusted_proxies")) {
    const trusted = server.ipList("trusted_proxies", []);
    if (trusted.length === 0) server.fail("trusted_proxies", "is empty, so no peer could ever be trusted; remove it or list your proxies");
    const unusable = new IpAllowlist(trusted).invalid;
    if (unusable.length > 0) server.fail("trusted_proxies", `${unusable.map((entry) => `"${entry}"`).join(", ")} cannot be matched at runtime`);
    serverConfig.trustedProxies = trusted;
  }
  const proxyHops = server.integer("proxy_hops");
  if (proxyHops !== undefined) {
    if (proxyHops < 1) server.fail("proxy_hops", "must be at least 1");
    serverConfig.proxyHops = proxyHops;
  }
  const forwardedHeader = server.string("forwarded_header");
  if (forwardedHeader !== undefined) {
    if (forwardedHeader.trim() === "") server.fail("forwarded_header", "must not be empty");
    serverConfig.forwardedHeader = forwardedHeader.trim().toLowerCase();
  }
  if (!serverConfig.trustProxy) {
    for (const key of ["trusted_proxies", "proxy_hops", "forwarded_header"]) {
      if (server.has(key)) server.fail(key, "is set but trust_proxy is false, so the forwarded header is never read; set trust_proxy = true or remove it");
    }
  }
  server.done();

  const logging = root.section("logging");
  const loggingConfig: LoggingConfig = {
    format: logging.enum("format", ["json", "text", "ecs"] as const, "json"),
    startup: logging.boolean("startup", true),
    includeHeaders: logging.boolean("include_headers", false),
    includeBody: logging.boolean("include_body", false),
    verdicts: logging.boolean("verdicts", true),
    burstHits: logging.integer("burst_hits", 3),
    burstWindowMs: logging.integer("burst_window_ms", 5_000),
    refusals: logging.boolean("refusals", true),
  };
  if (loggingConfig.burstHits < 2) logging.fail("burst_hits", "must be at least 2: one hit is not a burst (proof and blocks already have their own verdicts)");
  if (loggingConfig.burstWindowMs < 1) logging.fail("burst_window_ms", "must be at least 1");
  logging.done();

  const engine = root.section("engine");
  const engineConfig: EngineConfig = {
    activityWindowMs: engine.integer("activity_window_ms", 60_000),
    fingerprintWindowMs: engine.integer("fingerprint_window_ms", 3_600_000),
    detectorTimeoutMs: engine.integer("detector_timeout_ms", 2_000),
    shadowDetectors: engine.stringArray("shadow_detectors", []),
    ignorePaths: engine.stringArray("ignore_paths", []),
    ignorePathPatterns: engine.stringArray("ignore_path_patterns", []),
  };
  // Compiled here only to refuse a pattern that does not compile; the file keeps the source text.
  engine.regexpArray("ignore_path_patterns");
  const notAPath = engineConfig.ignorePaths.filter((entry) => !entry.startsWith("/"));
  if (notAPath.length > 0) engine.fail("ignore_paths", `${notAPath.map((entry) => `"${entry}"`).join(", ")} does not start with "/", so it can never match a path`);
  engine.done();

  const policy = root.section("policy");
  const preset = policy.string("preset");
  if (preset !== undefined && !PRESET_NAMES.includes(preset as PresetName)) {
    policy.fail("preset", `must be one of ${PRESET_NAMES.map((name) => `"${name}"`).join(", ")}, got "${preset}"`);
  }
  const rules = (policy.sections("rules") ?? []).map(parsePolicyRule);
  const ruleIds = new Set<string>();
  for (const rule of rules) {
    if (ruleIds.has(rule.id)) policy.fail("rules", `has two rules with the id "${rule.id}"; an incident could not say which one decided`);
    ruleIds.add(rule.id);
  }
  const explicitThresholds = (["block_threshold", "tarpit_threshold"] as const).filter((key) => policy.has(key));
  const policyConfig: PolicyConfig = {
    blockThreshold: policy.integer("block_threshold", 40),
    tarpitThreshold: policy.integer("tarpit_threshold", 15),
    ...(preset !== undefined ? { preset: preset as PresetName } : {}),
    ...(explicitThresholds.length > 0 ? { explicitThresholds: [...explicitThresholds] } : {}),
    rules,
  };
  if (policyConfig.tarpitThreshold > policyConfig.blockThreshold) {
    policy.fail("tarpit_threshold", `(${policyConfig.tarpitThreshold}) must not exceed block_threshold (${policyConfig.blockThreshold}); nothing would ever be tarpitted`);
  }
  const changeSection = policy.section("change");
  const historySection = policy.section("history");
  const policyChange: PolicyChangeConfig = {
    requireApproval: changeSection.boolean("require_approval", false),
    approversMin: changeSection.integer("approvers_min", 1),
    proposalTtlSeconds: changeSection.duration("proposal_ttl", 86_400),
    shadowSeconds: changeSection.duration("shadow", 0),
    shadowSampleRate: changeSection.number("shadow_sample_rate", 1),
    history: {
      store: historySection.enum("store", ["memory", "file", "redis"] as const, "memory"),
      path: historySection.string("path", ""),
      maxVersions: historySection.integer("max_versions", DEFAULT_MAX_VERSIONS),
    },
  };
  if (policyChange.approversMin < 1) changeSection.fail("approvers_min", "must be at least 1: a proposal nobody needs to approve is an apply");
  if (policyChange.approversMin > MAX_APPROVERS) changeSection.fail("approvers_min", `must be at most ${MAX_APPROVERS}`);
  if (policyChange.proposalTtlSeconds === 0) changeSection.fail("proposal_ttl", "must be greater than 0: a proposal that expires at once can never be approved");
  if (policyChange.shadowSeconds > MAX_SHADOW_SECONDS) changeSection.fail("shadow", `must be at most ${MAX_SHADOW_SECONDS} seconds (a week)`);
  if (!(policyChange.shadowSampleRate > 0 && policyChange.shadowSampleRate <= 1)) changeSection.fail("shadow_sample_rate", `must be greater than 0 and at most 1, got ${policyChange.shadowSampleRate}`);
  if (policyChange.history.maxVersions < 1 || policyChange.history.maxVersions > MAX_POLICY_VERSIONS) historySection.fail("max_versions", `must be between 1 and ${MAX_POLICY_VERSIONS}`);
  if (policyChange.history.store === "file" && policyChange.history.path === "") historySection.fail("path", 'is required when store = "file"');
  if (policyChange.history.store !== "file" && policyChange.history.path !== "") historySection.fail("path", `is set but store is "${policyChange.history.store}", so it is never written; set store = "file" or remove it`);
  changeSection.done();
  historySection.done();
  policy.done();

  // Delivered by the notification hub, which exists with or without the management server:
  // getting an alert into a chat channel must not require exposing a REST API over the
  // captured data.
  const topLevelWebhooks = (root.sections("webhooks") ?? []).map(parseWebhook);

  const markersSection = root.section("markers");
  const markerSecret = markersSection.string("secret", "");
  const markers: MarkersConfig = {
    enabled: markersSection.boolean("enabled", markerSecret !== ""),
    secret: markerSecret,
    name: markersSection.string("name", "__hp"),
    maxAgeSeconds: markersSection.integer("max_age_seconds", 86_400),
    secure: markersSection.boolean("secure", true),
    sameSite: markersSection.enum("same_site", ["Lax", "Strict", "None"] as const, "Lax"),
  };
  if (markers.enabled && markers.secret === "") {
    markersSection.fail("secret", "is required when markers are enabled: a marker anybody can mint correlates nothing, it invents actors");
  }
  markersSection.done();

  const actors = (root.sections("actors") ?? []).map(parseActorLabel);
  const actorNames = new Set<string>();
  for (const actor of actors) {
    if (actorNames.has(actor.name)) throw new ConfigError(`${source}: [[actors]] has two labels named "${actor.name}"; an incident could not say which one it is`);
    actorNames.add(actor.name);
  }

  const store = root.section("store");
  const memorySection = child(store, "memory");
  const memoryConfig: MemoryStoreConfig = {
    maxHits: memorySection.integer("max_hits", 10_000),
    maxScoreEntries: memorySection.integer("max_score_entries", 100_000),
    retentionSeconds: memorySection.duration("retention", 0),
  };
  // 0 keeps no hits at all: scoring and blocking still work, but the management API,
  // dashboard, and IOC feed all go permanently empty — a config that looks like a
  // retention setting and is actually an off switch for every read path.
  if (memoryConfig.maxHits === 0) memorySection.fail("max_hits", "must be greater than 0 — 0 retains no incidents at all, leaving the API, dashboard, and IOC feed empty");
  if (memoryConfig.maxScoreEntries === 0) {
    memorySection.fail("max_score_entries", "must be greater than 0 — 0 retains no per-IP score at all, so nothing would ever accumulate enough suspicion to be blocked");
  }
  memorySection.done();

  const fileSection = child(store, "file");
  const filePath = fileSection.string("path", "");
  const fileConfig: FileStoreConfig = {
    enabled: fileSection.boolean("enabled", filePath !== ""),
    path: filePath,
    loadOnStart: fileSection.boolean("load_on_start", true),
    maxBytes: fileSection.integer("max_bytes", 128 * 1024 * 1024),
    maxArchives: fileSection.integer("max_archives", 10),
    maxArchiveAgeSeconds: fileSection.integer("max_archive_age_seconds", 0),
    compressArchives: fileSection.boolean("compress_archives", true),
    maxScoreEntries: fileSection.integer("max_score_entries", 100_000),
    redact: fileSection.boolean("redact", true),
    secretHeaders: fileSection.stringArray("secret_headers", []),
    includeHeaders: fileSection.boolean("include_headers", true),
    includeBody: fileSection.boolean("include_body", true),
    encrypt: fileSection.boolean("encrypt", false),
    key: fileSection.string("key", ""),
    keyFile: fileSection.string("key_file", ""),
    oldKeys: fileSection.stringArray("old_keys", []),
    annotations: fileSection.boolean("annotations", false),
    kms: fileSection.string("kms", ""),
    kmsKeyFile: fileSection.string("kms_key_file", ""),
    kmsPerTenant: fileSection.boolean("kms_per_tenant", false),
  };
  if (fileConfig.kms !== "") {
    try {
      parseKmsReference(fileConfig.kms);
    } catch (err) {
      fileSection.fail("kms", (err as Error).message);
    }
    // One source for the current key: a static key beside a key service would leave it unclear
    // which one new lines are sealed with. Retired static keys stay in old_keys, which is how a
    // static key is migrated to a key service.
    if (fileConfig.key !== "") fileSection.fail("kms", "is set together with key; the key service makes the data key, so remove key (or move it to old_keys to keep reading what it sealed)");
    if (fileConfig.keyFile !== "") fileSection.fail("kms", "is set together with key_file; remove key_file (or move the key to old_keys)");
  } else {
    if (fileConfig.kmsKeyFile !== "") fileSection.fail("kms_key_file", "is set but kms is not; it is where the key service's wrapped data keys are kept");
    if (fileConfig.kmsPerTenant) fileSection.fail("kms_per_tenant", "is true but kms is not set");
  }
  // Keys are checked here, while the operator is looking at the file, rather than at the first
  // write: a key that cannot be used would otherwise surface as a store that records nothing.
  // A missing key is not checked here, because the key belongs in the environment (HIT_LOG_KEY),
  // which is applied after the file; `applyEnvOverrides` and `fileEncryption` refuse it.
  if (fileConfig.key !== "" && fileConfig.keyFile !== "") fileSection.fail("key_file", "is set together with key; set one of them");
  for (const [name, value] of [["key", fileConfig.key], ...fileConfig.oldKeys.map((key, index) => [`old_keys[${index}]`, key])] as Array<[string, string]>) {
    // A reference is checked once it is resolved (see config/secrets.ts).
    if (value === "" || isIndirectSecret(value)) continue;
    try {
      parseFileKey(value);
    } catch (err) {
      fileSection.fail(name, (err as Error).message);
    }
  }
  if (fileConfig.enabled && fileConfig.path === "") fileSection.fail("path", "is required when the file store is enabled");
  // Rotation off plus archives kept is a contradiction the operator should hear about
  // now rather than discover as a full disk: nothing ever rolls, so nothing is pruned.
  if (fileConfig.enabled && fileConfig.maxBytes === 0 && fileConfig.maxArchives > 0) {
    fileSection.fail("max_bytes", "is 0 (rotation disabled) while max_archives is set — with rotation off the live file grows without limit and no archive is ever created; set max_bytes, or set max_archives = 0 to say the unbounded file is deliberate");
  }
  if (fileConfig.enabled && fileConfig.maxScoreEntries === 0) {
    fileSection.fail("max_score_entries", "must be greater than 0 — 0 retains no per-IP score at all, so nothing would ever accumulate enough suspicion to be blocked");
  }
  fileSection.done();

  const redisSection = child(store, "redis");
  const redisUrl = redisSection.string("url", "");
  const redisConfig: RedisStoreConfig = {
    enabled: redisSection.boolean("enabled", redisUrl !== ""),
    url: redisUrl,
    keyPrefix: redisSection.string("key_prefix", "hackerpot:"),
    scoreTtlSeconds: redisSection.integer("score_ttl_seconds", 0),
    maxHits: redisSection.integer("max_hits", 10_000),
    maxRetriesPerRequest: redisSection.integer("max_retries_per_request", 3),
    commandTimeoutMs: redisSection.integer("command_timeout_ms", 5_000),
    retentionSeconds: redisSection.duration("retention", 0),
    tenantNamespacing: redisSection.boolean("tenant_namespacing", false),
  };
  if (redisConfig.enabled && redisConfig.url === "") redisSection.fail("url", "is required when the redis store is enabled");
  if (policyChange.history.store === "redis" && !redisConfig.enabled) historySection.fail("store", 'is "redis", which shares the store\'s connection, but [store.redis] is not enabled');
  redisSection.done();

  const elasticSection = child(store, "elastic");
  const elasticNode = elasticSection.string("node", "");
  const elasticConfig: ElasticStoreConfig = {
    enabled: elasticSection.boolean("enabled", elasticNode !== ""),
    node: elasticNode,
    index: elasticSection.string("index", "hackerpot-hits"),
    apiKey: elasticSection.string("api_key", ""),
    username: elasticSection.string("username", ""),
    password: elasticSection.string("password", ""),
    maxHits: elasticSection.integer("max_hits", 1_000),
    refresh: elasticSection.boolean("refresh", false),
    timeoutMs: elasticSection.integer("timeout_ms", 10_000),
    schema: elasticSection.enum("schema", ["native", "ecs"] as const, "native"),
    retentionSeconds: elasticSection.duration("retention", 0),
    ilm: elasticSection.boolean("ilm", false),
  };
  if (elasticConfig.ilm && elasticConfig.retentionSeconds === 0) elasticSection.fail("ilm", "is on but retention is 0, so there is no age to put in the policy; set retention");
  if (elasticConfig.enabled) {
    if (elasticConfig.node === "") elasticSection.fail("node", "is required when the elastic store is enabled");
    if (!/^https?:\/\//i.test(elasticConfig.node)) elasticSection.fail("node", `must be an http(s) URL, got "${elasticConfig.node}"`);
    // Half-configured basic auth silently sends no Authorization header at all,
    // so the cluster answers 401 and every write is dropped into onError.
    if ((elasticConfig.username === "") !== (elasticConfig.password === "")) {
      elasticSection.fail(undefined, "sets only one of username/password — basic auth needs both (or use api_key)");
    }
  }
  elasticSection.done();

  const postgresSection = child(store, "postgres");
  const postgresUrl = postgresSection.string("url", "");
  const postgresConfig: PostgresStoreConfig = {
    enabled: postgresSection.boolean("enabled", postgresUrl !== ""),
    url: postgresUrl,
    password: postgresSection.string("password", ""),
    schema: postgresSection.string("schema", "public"),
    table: postgresSection.string("table", "hackerpot_hits"),
    partition: postgresSection.enum("partition", ["day", "month"] as const, "day"),
    poolSize: postgresSection.integer("pool_size", 10),
    statementTimeoutMs: postgresSection.integer("statement_timeout_ms", 5_000),
    connectTimeoutMs: postgresSection.integer("connect_timeout_ms", 5_000),
    tls: postgresSection.boolean("tls", false),
    tlsCa: postgresSection.string("tls_ca", ""),
    tlsVerify: postgresSection.boolean("tls_verify", true),
    maxHits: postgresSection.integer("max_hits", 1_000),
    batchSize: postgresSection.integer("batch_size", 100),
    flushMs: postgresSection.integer("flush_ms", 1_000),
    maxQueued: postgresSection.integer("max_queued", 10_000),
    migrateOnStart: postgresSection.boolean("migrate_on_start", true),
    scoreRefreshSeconds: postgresSection.duration("score_refresh", 30),
    maxScoreEntries: postgresSection.integer("max_score_entries", 100_000),
    retentionSeconds: postgresSection.duration("retention", 0),
  };
  if (postgresConfig.enabled) {
    if (postgresConfig.url === "") postgresSection.fail("url", "is required when the postgres store is enabled");
    // A reference is checked once it is resolved (see config/secrets.ts).
    else if (!/^postgres(?:ql)?:\/\//i.test(postgresConfig.url) && !isIndirectSecret(postgresConfig.url)) postgresSection.fail("url", `must be a postgres:// or postgresql:// URL, got "${postgresConfig.url.replace(/\/\/[^@/]*@/, "//…@")}"`);
  }
  for (const key of ["schema", "table"] as const) {
    if (!/^[a-z_][a-z0-9_]{0,39}$/.test(postgresConfig[key])) postgresSection.fail(key, "must be lowercase letters, digits and _, starting with a letter or _, at most 40 characters: it is a SQL identifier, checked rather than escaped");
  }
  if (postgresConfig.poolSize < 1) postgresSection.fail("pool_size", "must be at least 1");
  if (postgresConfig.statementTimeoutMs < 1) postgresSection.fail("statement_timeout_ms", "must be at least 1");
  if (postgresConfig.connectTimeoutMs < 1) postgresSection.fail("connect_timeout_ms", "must be at least 1");
  if (postgresConfig.maxHits < 1 || postgresConfig.maxHits > 10_000) postgresSection.fail("max_hits", "must be between 1 and 10000");
  if (postgresConfig.batchSize < 1 || postgresConfig.batchSize > 1_000) postgresSection.fail("batch_size", "must be between 1 and 1000");
  if (postgresConfig.flushMs < 1) postgresSection.fail("flush_ms", "must be at least 1");
  if (postgresConfig.maxQueued < postgresConfig.batchSize) postgresSection.fail("max_queued", `(${postgresConfig.maxQueued}) must be at least batch_size (${postgresConfig.batchSize}), or a batch can never fill`);
  if (postgresConfig.scoreRefreshSeconds < 1) postgresSection.fail("score_refresh", "must be at least one second");
  if (postgresConfig.maxScoreEntries < 1) postgresSection.fail("max_score_entries", "must be greater than 0");
  if (!postgresConfig.tls && (postgresConfig.tlsCa !== "" || !postgresConfig.tlsVerify)) postgresSection.fail(postgresConfig.tlsCa !== "" ? "tls_ca" : "tls_verify", "is set but tls is false, so it would not be used; set tls = true");
  postgresSection.done();
  const clickhouseConfig = parseClickHouseStore(child(store, "clickhouse"));
  store.done();

  const privacy = parsePrivacy(root.section("privacy"));

  const blocklistSection = child(root, "blocklist");
  const enforcerSection = blocklistSection.section("enforcer");
  const enforcer: EnforcerConfig = {
    command: enforcerSection.string("command", ""),
    args: enforcerSection.stringArray("args", []),
    timeoutMs: enforcerSection.integer("timeout_ms", 5_000),
    maxPerWindow: enforcerSection.integer("max_per_window", 0),
    windowMs: enforcerSection.integer("window_ms", 1_000),
    webhook: enforcerSection.string("webhook", ""),
    secret: enforcerSection.string("secret", ""),
    headers: enforcerSection.stringTable("headers") ?? {},
    enabled: false,
  };
  enforcer.enabled = enforcerSection.boolean("enabled", enforcer.command !== "" || enforcer.webhook !== "");

  if (enforcer.enabled) {
    if (enforcer.command === "" && enforcer.webhook === "") {
      enforcerSection.fail(undefined, 'is enabled but sets neither "command" nor "webhook"');
    }
    if (enforcer.command !== "" && enforcer.webhook !== "") {
      enforcerSection.fail(undefined, 'sets both "command" and "webhook" — pick one; a block fires a single enforcer');
    }
    if (enforcer.webhook !== "" && !/^https?:\/\//i.test(enforcer.webhook)) {
      enforcerSection.fail("webhook", `must be an http(s) URL, got "${enforcer.webhook}"`);
    }
    // Without the token the same command runs for every block, so it cannot
    // actually target the offending IP — always a mistake, never a style choice.
    if (enforcer.command !== "" && !enforcer.args.some((arg) => arg.includes("{ip}"))) {
      enforcerSection.fail("args", 'must contain the "{ip}" token, or the command cannot target the blocked address');
    }
  }
  if (enforcer.args.length > 0 && enforcer.command === "") enforcerSection.fail("args", 'requires "command"');
  // 0 reads as "no limit" and means the opposite: the counter is never below the
  // cap, so every enforcement is dropped and the firewall is silently never touched.
  if (enforcerSection.has("max_per_window") && enforcer.maxPerWindow === 0) {
    enforcerSection.fail("max_per_window", "must be greater than 0 — 0 drops every enforcement, silently disabling the firewall rather than removing the limit");
  }
  if (enforcerSection.has("window_ms") && enforcer.windowMs === 0) enforcerSection.fail("window_ms", "must be greater than 0");
  enforcerSection.done();

  const blocklistConfig: BlocklistConfig = {
    backend: blocklistSection.enum("backend", ["memory", "redis"] as const, "memory"),
    keyPrefix: blocklistSection.string("key_prefix", "hackerpot:block:"),
    maxEntries: blocklistSection.integer("max_entries", 100_000),
    enforcer,
  };
  if (blocklistConfig.backend === "redis" && !redisConfig.enabled) {
    blocklistSection.fail("backend", 'is "redis" but no [store.redis] url is configured — the blocklist shares that connection');
  }
  blocklistSection.done();

  // A table rather than a bare top-level key: a bare key placed after any
  // [section] header silently belongs to that section instead of the root, which
  // is a trap in a file this long.
  const intelSection: Section = root.section("intel");
  const feeds = intelSection.stringArray("feeds", []);
  const intel: IntelConfig = {
    enabled: intelSection.boolean("enabled", feeds.length > 0),
    feeds,
    refreshSeconds: intelSection.integer("refresh_seconds", 300),
    minScore: intelSection.integer("min_score", 0),
    apiKey: intelSection.string("api_key", ""),
    ttlSeconds: intelSection.integer("ttl_seconds", 3_600),
    maxEntries: intelSection.integer("max_entries", 10_000),
    enforce: intelSection.boolean("enforce", false),
    export: parseIntelExport(intelSection.section("export")),
  };
  if (intel.enabled) {
    if (intel.feeds.length === 0) intelSection.fail("feeds", "is required when intel ingest is enabled");
    for (const feed of intel.feeds) {
      let parsed: URL | undefined;
      try {
        parsed = new URL(feed);
      } catch {
        // Reported just below, so the narrowing stays visible to the compiler.
      }
      if (!parsed) intelSection.fail("feeds", `"${feed}" is not a valid URL`);
      const loopback = ["localhost", "127.0.0.1", "::1", "[::1]"].includes(parsed.hostname.toLowerCase());
      // Matches the library: a feed decides which IPs you block, so it must not be
      // readable or forgeable in transit. Plaintext is allowed only to a local peer.
      if (parsed.protocol !== "https:" && !loopback) {
        intelSection.fail("feeds", `"${feed}" must use https (plaintext is allowed only for a loopback host)`);
      }
    }
    // A typo'd interval shouldn't turn this host into a hammer on a peer.
    if (intel.refreshSeconds < 30) intelSection.fail("refresh_seconds", `must be at least 30, got ${intel.refreshSeconds}`);
    if (intel.ttlSeconds === 0) intelSection.fail("ttl_seconds", "must be greater than 0 — ingested blocks have to expire");
    if (intel.maxEntries === 0) intelSection.fail("max_entries", "must be greater than 0");
  }
  intelSection.done();

  const allowlistSection = root.section("allowlist");
  const allowlist = allowlistSection.ipList("ips", []);
  // IpAllowlist is what actually matches at runtime, so ask it directly rather
  // than trusting the shape check above to agree with it — a second parser that
  // is merely more permissive puts us back to silently exempting nothing. This
  // catches e.g. an IPv4-mapped "::ffff:10.0.0.0/104", which looks like a valid
  // IPv6 CIDR but normalizes to an IPv4 address with an out-of-range prefix.
  const unusable = new IpAllowlist(allowlist).invalid;
  if (unusable.length > 0) {
    allowlistSection.fail("ips", `${unusable.map((entry) => `"${entry}"`).join(", ")} cannot be matched at runtime — write an IPv4 range in plain form (10.0.0.0/8) rather than IPv4-mapped IPv6`);
  }
  allowlistSection.done();

  const detectors = parseDetectors(root.section("detectors"));
  // Checked here rather than with the rest of [engine], which is parsed before the detector
  // set exists. A misspelled id would otherwise shadow nothing, silently.
  const unknownShadow = engineConfig.shadowDetectors.filter((id) => !Object.hasOwn(detectors, id));
  if (unknownShadow.length > 0) {
    throw new ConfigError(
      `${source}: [engine.shadow_detectors] ${unknownShadow.map((id) => `"${id}"`).join(", ")} is not a detector id; use one of ${Object.keys(detectors).join(", ")}`,
    );
  }
  const responses = parseResponses(root.section("responses"));

  // A rule naming an action that is missing or switched off is not a loud failure at request
  // time: the response silently degrades to a plain 404 (see `middleware.ts`). So it is a
  // failure here, while the operator is still looking at the file.
  for (const rule of policyConfig.rules) {
    if (rule.respondWith === "@detector") continue;
    const action = (responses as unknown as Record<string, { enabled: boolean } | undefined>)[rule.respondWith];
    if (action === undefined) {
      throw new ConfigError(`${source}: [policy.rules] rule "${rule.id}" responds with "${rule.respondWith}", which is not a response action; expected one of ${Object.keys(responses).join(", ")} or "@detector"`);
    }
    if (!action.enabled) {
      throw new ConfigError(`${source}: [policy.rules] rule "${rule.id}" responds with "${rule.respondWith}", but [responses.${rule.respondWith}] is disabled; it would quietly serve a 404 instead`);
    }
  }

  const auditSection = root.section("audit");
  const audit: AuditConfig = {
    enabled: auditSection.boolean("enabled", true),
    windowSeconds: auditSection.integer("window_seconds", 300),
    baselineSeconds: auditSection.integer("baseline_seconds", 3600),
    intervalSeconds: auditSection.integer("interval_seconds", 60),
    minSamples: auditSection.integer("min_samples", 50),
    cooldownSeconds: auditSection.integer("cooldown_seconds", 900),
    campaignMinIps: auditSection.integer("campaign_min_ips", 10),
  };
  if (audit.windowSeconds < 1) auditSection.fail("window_seconds", "must be at least 1");
  if (audit.baselineSeconds < audit.windowSeconds) auditSection.fail("baseline_seconds", `(${audit.baselineSeconds}) must be at least window_seconds (${audit.windowSeconds}); a shorter baseline has nothing to compare against`);
  if (audit.intervalSeconds < 1) auditSection.fail("interval_seconds", "must be at least 1");
  auditSection.done();

  const tokensSection = child(root, "service-tokens");
  const serviceTokens: ServiceTokensConfig = {
    header: tokensSection.string("header", "x-hackerpot-token").toLowerCase(),
    tokens: tokensSection.stringTable("tokens") ?? {},
  };
  if (!/^[a-z0-9-]+$/.test(serviceTokens.header)) tokensSection.fail("header", `"${serviceTokens.header}" is not a valid header name`);
  const emptyTokens = Object.entries(serviceTokens.tokens).filter(([, secret]) => secret === "").map(([name]) => name);
  if (emptyTokens.length > 0) tokensSection.fail("tokens", `${emptyTokens.join(", ")} has an empty secret, which would match nothing`);
  tokensSection.done();
  const portScan = parsePortScan(child(root, "port-scan"));
  const smtp = parseSmtp(root.section("smtp"));
  const ssh = parseSsh(root.section("ssh"));
  const ftp = parseFtp(root.section("ftp"));
  const telnet = parseTelnet(root.section("telnet"));
  const syslog = parseSyslog(root.section("syslog"));
  const splunk = parseSplunk(root.section("splunk"));
  const kafka = parseKafka(root.section("kafka"));
  const sentinel = parseSentinel(root.section("sentinel"));
  const chronicle = parseChronicle(root.section("chronicle"));
  const otel = parseOtel(root.section("otel"));
  const pagerduty = parsePagerDuty(root.section("pagerduty"));
  const opsgenie = parseOpsgenie(root.section("opsgenie"));
  const servicenow = parseServiceNow(root.section("servicenow"));
  const jira = parseJira(root.section("jira"));
  const management = parseManagement(root.section("management"));
  const dashboard = parseDashboard(root.section("dashboard"));
  const metrics = parseMetrics(root.section("metrics"));
  const oplog = parseOperatorLog(root.section("oplog"));
  const triage = parseTriage(root.section("triage"), redisConfig.enabled);
  if ((dashboard.controls.triage || dashboard.controls.suppress) && !triage.enabled) {
    throw new ConfigError(`${source}: [dashboard.controls] triage and suppress need [triage] enabled = true, or there is nowhere to keep what the page writes`);
  }
  const cases = parseCases(
    root.section("cases"),
    triage.enabled,
    new Set([pagerduty, opsgenie, servicenow, jira].flatMap((sink, i) => (sink.enabled ? [["pagerduty", "opsgenie", "servicenow", "jira"][i] as string] : []))),
  );
  const sensor = parseSensor(root.section("sensor"));
  const tenants = parseTenants(root.section("tenants"));
  const security = parseSecurity(root.section("security"));
  const secrets = parseSecrets(root.section("secrets"));
  const residency = parseResidency(root.section("residency"));
  const honeytokens = parseHoneytokenRegistry(root.section("honeytokens"), redisConfig.enabled);
  const reputation = parseReputation(root.section("reputation"));
  const cluster = parseCluster(root.section("cluster"), redisConfig.enabled);
  const backup = parseBackup(root.section("backup"));
  const blockpush = parseBlockPush(root.section("blockpush"));
  const archive = parseArchive(root.section("archive"));
  const holds = parseHolds(root.section("holds"));
  const rulePacks = parseRulesSection(root.section("rules"));
  const playbooks = parsePlaybooksSection(root.section("playbooks"));
  const compliance = parseComplianceSection(root.section("compliance"));
  if (compliance.serve && !management.enabled) throw new ConfigError(`${source}: [compliance] serve needs [management] enabled = true; the bundle is served on the management API`);
  const changeControl = parseChangeControl(root.section("change_control"));
  const access = parseAccess(root.section("access"));
  const kits = parseKitsSection(root.section("kits"));

  root.done();

  // Every listener binds on the same host by default, so a duplicated port means
  // one of them silently fails to start. Catch it here rather than at bind time.
  const claimed = new Map<number, string>();
  const claim = (port: number, owner: string): void => {
    const existing = claimed.get(port);
    if (existing !== undefined) {
      throw new ConfigError(`${source}: port ${port} is claimed by both ${existing} and ${owner}`);
    }
    claimed.set(port, owner);
  };
  claim(serverConfig.port, "[server]");
  if (portScan.enabled) for (const port of portScan.ports) claim(port, "[port-scan]");
  if (smtp.enabled) claim(smtp.port, "[smtp]");
  if (ssh.enabled) claim(ssh.port, "[ssh]");
  if (ftp.enabled) claim(ftp.port, "[ftp]");
  if (telnet.enabled) claim(telnet.port, "[telnet]");
  if (management.enabled) claim(management.port, "[management]");
  if (dashboard.enabled) claim(dashboard.port, "[dashboard]");
  if (metrics.enabled) claim(metrics.port, "[metrics]");
  const archiveProblem = archiveConfigProblem({ archive, holds, store: { file: fileConfig } } as unknown as HackerpotConfig);
  if (archiveProblem !== undefined) throw new ConfigError(`${source}: ${archiveProblem}`);

  return {
    source,
    sensor,
    server: serverConfig,
    logging: loggingConfig,
    engine: engineConfig,
    policy: policyConfig,
    policyChange,
    actors,
    markers,
    webhooks: topLevelWebhooks,
    store: { memory: memoryConfig, file: fileConfig, redis: redisConfig, elastic: elasticConfig, postgres: postgresConfig, clickhouse: clickhouseConfig },
    privacy,
    blocklist: blocklistConfig,
    intel,
    allowlist,
    detectors,
    responses,
    audit,
    serviceTokens,
    portScan,
    smtp,
    ssh,
    ftp,
    telnet,
    syslog,
    splunk,
    kafka,
    sentinel,
    chronicle,
    otel,
    pagerduty,
    opsgenie,
    servicenow,
    jira,
    management,
    metrics,
    dashboard,
    oplog,
    tenants,
    security,
    deprecations,
    triage,
    cases,
    secrets,
    residency,
    honeytokens,
    reputation,
    cluster,
    backup,
    blockpush,
    archive,
    holds,
    rules: rulePacks,
    playbooks,
    compliance,
    changeControl,
    access,
    kits,
  };
}

/**
 * `[residency]`. Region names, host entries and exceptions are checked here; whether the
 * endpoints are in the region is checked once the environment is applied (`enforceResidency`,
 * from `loadConfig` and again on the resolved config), since the environment can supply them.
 */
function parseResidency(section: Section): ResidencyConfig {
  const d = defaultResidencyConfig();
  const config: ResidencyConfig = {
    region: section.string("region", d.region),
    allowedHosts: section.stringArray("allowed_hosts", d.allowedHosts),
    hosts: section.stringTable("hosts") ?? d.hosts,
    exceptions: section.stringArray("exceptions", d.exceptions),
    tenantRegions: section.stringTable("tenant_regions") ?? d.tenantRegions,
    privateIsLocal: section.boolean("private_is_local", d.privateIsLocal),
  };
  const regionProblem = (value: string): string | undefined => (REGION_NAME.test(value) ? undefined : `"${value}" is not a region name: use a short lower-case word such as eu, uk, us`);
  if (config.region !== "") {
    const problem = regionProblem(config.region);
    if (problem !== undefined) section.fail("region", problem);
  }
  const hostEntry = /^\.?(?:[a-z0-9-]+\.)*[a-z0-9-]+$|^\.?[0-9a-f:.]+$/i;
  for (const entry of config.allowedHosts) if (!hostEntry.test(entry)) section.fail("allowed_hosts", `"${entry}" is not a host name or .suffix`);
  if (config.allowedHosts.length > 256) section.fail("allowed_hosts", "holds more than 256 entries");
  if (Object.keys(config.hosts).length > 256) section.fail("hosts", "holds more than 256 entries");
  for (const [host, region] of Object.entries(config.hosts)) {
    if (!hostEntry.test(host)) section.fail("hosts", `"${host}" is not a host name or .suffix`);
    const problem = regionProblem(region);
    if (problem !== undefined) section.fail("hosts", `${host}: ${problem}`);
  }
  for (const entry of config.exceptions) {
    if (!(RESIDENCY_SECTIONS as readonly string[]).includes(entry)) section.fail("exceptions", `"${entry}" is not a section that sends data; use one of ${RESIDENCY_SECTIONS.join(", ")}`);
  }
  for (const [tenant, region] of Object.entries(config.tenantRegions)) {
    const tenantProblem = tenantNameProblem(tenant);
    if (tenantProblem !== undefined) section.fail("tenant_regions", `${tenant} is not a usable tenant id: ${tenantProblem}`);
    const problem = regionProblem(region);
    if (problem !== undefined) section.fail("tenant_regions", `${tenant}: ${problem}`);
  }
  // Settings that only mean something with a region would otherwise sit there looking like a policy.
  if (config.region === "" && Object.keys(config.tenantRegions).length === 0 && (config.allowedHosts.length > 0 || config.exceptions.length > 0)) {
    section.fail(config.allowedHosts.length > 0 ? "allowed_hosts" : "exceptions", "is set but no region (or tenant_regions) is, so nothing is checked; set region");
  }
  section.done();
  return config;
}

/** `[tenants.<id>]`: each id validated like `[sensor] tenant`, each table holding only what a tenant may set. */
function parseTenants(section: Section): Record<string, TenantSettingsConfig> {
  const out: Record<string, TenantSettingsConfig> = {};
  for (const id of section.keys()) {
    const problem = tenantNameProblem(id);
    if (problem !== undefined) section.fail(id, `is not a usable tenant id: ${problem}`);
    const entry = section.section(id);
    out[id] = { retentionSeconds: entry.duration("retention", 0) };
    entry.done();
  }
  section.done();
  return out;
}

/**
 * Settings that need `[sensor] tenant` and do nothing useful without one. Checked once the
 * environment is applied (SENSOR_TENANT can supply the tenant), and again when the stores are
 * built, so a sensor never writes "every tenant's" data under a prefix meant for one.
 */
export function tenantSettingsProblem(config: HackerpotConfig): string | undefined {
  if (config.sensor.tenant !== "") return undefined;
  if (config.store.redis.enabled && config.store.redis.tenantNamespacing) return "[store.redis] tenant_namespacing: needs [sensor] tenant (or SENSOR_TENANT); without one there is no tenant to put in the key prefix";
  if (config.store.file.enabled && config.store.file.path.includes("{tenant}")) return "[store.file] path: holds {tenant} but [sensor] tenant (or SENSOR_TENANT) is not set";
  if (config.store.clickhouse.enabled && config.store.clickhouse.table.includes("{tenant}")) return "[store.clickhouse] table: holds {tenant} but [sensor] tenant (or SENSOR_TENANT) is not set";
  if (config.store.file.kmsPerTenant) return "[store.file] kms_per_tenant: needs [sensor] tenant (or SENSOR_TENANT); without one there is no tenant to keep a data key for";
  return undefined;
}

/** `[security]`. Whether FIPS mode can actually be honoured is checked at startup, not here. */
function parseSecurity(section: Section): SecurityConfig {
  const config: SecurityConfig = { fips: section.boolean("fips", false) };
  section.done();
  return config;
}

/** `[triage]`. Every cap is checked against `TRIAGE_LIMITS`, so a value past one is refused rather than clamped. */
function parseTriage(section: Section, redisConfigured: boolean): TriageConfig {
  const config: TriageConfig = {
    enabled: section.boolean("enabled", false),
    store: section.enum("store", ["memory", "file", "redis"] as const, "memory"),
    path: section.string("path", "data/triage.jsonl"),
    maxRecords: section.integer("max_records", 10_000),
    maxComments: section.integer("max_comments", 50),
    maxCommentChars: section.integer("max_comment_chars", 2000),
    maxSuppressions: section.integer("max_suppressions", 200),
    maxSuppressionDays: section.integer("max_suppression_days", 90),
    retentionSeconds: section.duration("retention", 0),
    refreshSeconds: section.integer("refresh_seconds", 10),
  };
  const capped = (key: string, value: number, cap: number): void => {
    if (value < 1 || value > cap) section.fail(key, `must be from 1 to ${cap}, got ${value}`);
  };
  capped("max_records", config.maxRecords, TRIAGE_LIMITS.maxRecords);
  capped("max_comments", config.maxComments, TRIAGE_LIMITS.maxComments);
  capped("max_comment_chars", config.maxCommentChars, TRIAGE_LIMITS.maxCommentChars);
  capped("max_suppressions", config.maxSuppressions, TRIAGE_LIMITS.maxSuppressions);
  capped("max_suppression_days", config.maxSuppressionDays, TRIAGE_LIMITS.maxSuppressionDays);
  capped("refresh_seconds", config.refreshSeconds, 3600);
  if (config.enabled && config.store === "file" && config.path === "") section.fail("path", 'is required when store = "file"');
  // The triage store reuses the [store.redis] connection rather than opening a second one.
  if (config.enabled && config.store === "redis" && !redisConfigured) section.fail("store", 'is "redis" but [store.redis] is not configured; set its url');
  section.done();
  return config;
}

/**
 * `[secrets]`: the providers secret references are read from. Nothing here is used until a
 * config value is written as a reference, so every default is inert.
 */
function parseSecrets(section: Section): SecretsConfig {
  const d = defaultSecretsConfig();
  const config: SecretsConfig = {
    refreshSeconds: section.duration("refresh_seconds", d.refreshSeconds),
    timeoutMs: section.integer("timeout_ms", d.timeoutMs),
    vault: d.vault,
    aws: d.aws,
    gcp: d.gcp,
    azure: d.azure,
  };
  // A refresh is a round of provider calls for every reference; once a minute is already more
  // than any rotation schedule needs, and a typo of "6" for "600" should not become a hammer.
  if (config.refreshSeconds !== 0 && config.refreshSeconds < 60) section.fail("refresh_seconds", `must be 0 (off) or at least 60, got ${config.refreshSeconds}`);
  if (config.timeoutMs < 100 || config.timeoutMs > 60_000) section.fail("timeout_ms", `must be from 100 to 60000, got ${config.timeoutMs}`);
  const endpoint = (s: Section, key: string, fallback: string): string => {
    const value = s.string(key, fallback);
    if (value !== "" && !/^https?:\/\/[^\s]+$/i.test(value)) s.fail(key, `must be an http(s) URL, got "${value}"`);
    return value;
  };

  const vault = section.section("vault");
  config.vault = {
    address: endpoint(vault, "address", d.vault.address),
    namespace: vault.string("namespace", d.vault.namespace),
    caFile: vault.string("ca_file", d.vault.caFile),
    auth: vault.enum("auth", ["token", "approle", "kubernetes"] as const, d.vault.auth),
    token: vault.string("token", d.vault.token),
    authMount: vault.string("auth_mount", d.vault.authMount),
    roleId: vault.string("role_id", d.vault.roleId),
    secretId: vault.string("secret_id", d.vault.secretId),
    role: vault.string("role", d.vault.role),
    jwtFile: vault.string("jwt_file", d.vault.jwtFile),
  };
  if (config.vault.authMount !== "" && !/^[A-Za-z0-9_./-]+$/.test(config.vault.authMount)) vault.fail("auth_mount", "must be a Vault mount path");
  if (config.vault.auth === "approle" && (config.vault.roleId === "" || config.vault.secretId === "")) vault.fail(config.vault.roleId === "" ? "role_id" : "secret_id", 'is required with auth = "approle"');
  if (config.vault.auth === "kubernetes" && config.vault.role === "") vault.fail("role", 'is required with auth = "kubernetes"');
  for (const key of ["token", "secret_id"] as const) {
    const value = key === "token" ? config.vault.token : config.vault.secretId;
    if (/^(vault|aws-sm|gcp-sm|azure-kv):/.test(value)) vault.fail(key, "may be a literal, a file: or an env: reference; a provider's own credential cannot come from another provider");
  }
  vault.done();

  const aws = section.section("aws");
  config.aws = {
    region: aws.string("region", d.aws.region),
    endpoint: endpoint(aws, "endpoint", d.aws.endpoint),
    stsEndpoint: endpoint(aws, "sts_endpoint", d.aws.stsEndpoint),
    kmsEndpoint: endpoint(aws, "kms_endpoint", d.aws.kmsEndpoint),
    imdsEndpoint: endpoint(aws, "imds_endpoint", d.aws.imdsEndpoint),
    credentials: aws.enum("credentials", ["auto", "env", "web-identity", "imds"] as const, d.aws.credentials),
  };
  if (config.aws.region !== "" && !/^[a-z]{2}(-[a-z]+)+-\d+$/.test(config.aws.region)) aws.fail("region", `"${config.aws.region}" is not an AWS region name such as eu-central-1`);
  aws.done();

  const gcp = section.section("gcp");
  config.gcp = {
    credentialsFile: gcp.string("credentials_file", d.gcp.credentialsFile),
    endpoint: endpoint(gcp, "endpoint", d.gcp.endpoint),
    metadataEndpoint: endpoint(gcp, "metadata_endpoint", d.gcp.metadataEndpoint),
    kmsEndpoint: endpoint(gcp, "kms_endpoint", d.gcp.kmsEndpoint),
  };
  gcp.done();

  const azure = section.section("azure");
  config.azure = {
    auth: azure.enum("auth", ["managed-identity", "client-credentials", "workload-identity"] as const, d.azure.auth),
    tenantId: azure.string("tenant_id", d.azure.tenantId),
    clientId: azure.string("client_id", d.azure.clientId),
    clientSecret: azure.string("client_secret", d.azure.clientSecret),
    vaultSuffix: azure.string("vault_suffix", d.azure.vaultSuffix),
    endpoint: azure.string("endpoint", d.azure.endpoint),
    authority: endpoint(azure, "authority", d.azure.authority),
    imdsEndpoint: endpoint(azure, "imds_endpoint", d.azure.imdsEndpoint),
    federatedTokenFile: azure.string("federated_token_file", d.azure.federatedTokenFile),
  };
  if (!/^[a-z0-9.-]+$/i.test(config.azure.vaultSuffix)) azure.fail("vault_suffix", "must be a DNS suffix such as vault.azure.net");
  if (config.azure.endpoint !== "" && (!/^https?:\/\//i.test(config.azure.endpoint) || !config.azure.endpoint.includes("{vault}"))) azure.fail("endpoint", 'must be an http(s) URL containing "{vault}", such as https://{vault}.privatelink.vaultcore.azure.net');
  if (/^(vault|aws-sm|gcp-sm|azure-kv):/.test(config.azure.clientSecret)) azure.fail("client_secret", "may be a literal, a file: or an env: reference; a provider's own credential cannot come from another provider");
  azure.done();

  section.done();
  return config;
}

/** `[honeytokens]`. */
function parseHoneytokenRegistry(section: Section, redisConfigured: boolean): HoneytokenRegistryConfig {
  const config: HoneytokenRegistryConfig = {
    enabled: section.boolean("enabled", false),
    backend: section.enum("backend", ["file", "redis"] as const, "file"),
    path: section.string("path", "data/honeytokens.jsonl"),
    urlPrefix: section.string("url_prefix", "/t/"),
    publicUrl: section.string("public_url", ""),
    dnsZone: section.string("dns_zone", ""),
    databaseHost: section.string("database_host", ""),
    maxTokens: section.integer("max_tokens", MAX_HONEYTOKENS),
    score: section.integer("score", 15),
    refreshSeconds: section.integer("refresh_seconds", 30),
  };
  if (config.backend === "file" && config.path.trim() === "") section.fail("path", "is required for the file backend");
  if (config.enabled && config.backend === "redis" && !redisConfigured) section.fail("backend", 'is "redis" but no [store.redis] url is configured: the registry shares that connection');
  // Matched against the normalised path, which always starts with "/"; without the trailing
  // slash "/t" would also claim "/team" and "/terms".
  if (!config.urlPrefix.startsWith("/") || !config.urlPrefix.endsWith("/") || config.urlPrefix === "/") section.fail("url_prefix", `must start and end with "/" and name a directory, like "/t/", got "${config.urlPrefix}"`);
  if (config.publicUrl !== "" && !/^https?:\/\/[^/\s]+/i.test(config.publicUrl)) section.fail("public_url", `must be an http(s) URL, got "${config.publicUrl}"`);
  if (config.dnsZone !== "" && !/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]\.?$/i.test(config.dnsZone)) section.fail("dns_zone", `must be a DNS name you own, got "${config.dnsZone}"`);
  if (config.maxTokens < 1 || config.maxTokens > MAX_HONEYTOKENS) section.fail("max_tokens", `must be from 1 to ${MAX_HONEYTOKENS}, got ${config.maxTokens}`);
  section.done();
  return config;
}

/** `[reputation]` and its provider sections. */
function parseReputation(section: Section): ReputationConfig {
  const abuse = section.section("abuseipdb");
  const abuseipdb: AbuseIpdbConfig = {
    enabled: abuse.boolean("enabled", false),
    apiKey: abuse.string("api_key", ""),
    maxAgeDays: abuse.integer("max_age_days", 90),
    maliciousAt: abuse.integer("malicious_at", 75),
    suspiciousAt: abuse.integer("suspicious_at", 25),
    requestsPerMinute: abuse.integer("requests_per_minute", 30),
    dailyQuota: abuse.integer("daily_quota", 1000),
  };
  if (abuseipdb.maxAgeDays < 1 || abuseipdb.maxAgeDays > 365) abuse.fail("max_age_days", `must be from 1 to 365 (AbuseIPDB's own limit), got ${abuseipdb.maxAgeDays}`);
  if (abuseipdb.maliciousAt > 100 || abuseipdb.suspiciousAt > 100) abuse.fail(abuseipdb.maliciousAt > 100 ? "malicious_at" : "suspicious_at", "must be from 0 to 100: it is compared against a confidence percentage");
  if (abuseipdb.suspiciousAt > abuseipdb.maliciousAt) abuse.fail("suspicious_at", `must not be above malicious_at (${abuseipdb.maliciousAt})`);
  if (abuseipdb.requestsPerMinute < 1) abuse.fail("requests_per_minute", "must be at least 1");
  abuse.done();

  const grey = section.section("greynoise");
  const greynoise: GreyNoiseConfig = {
    enabled: grey.boolean("enabled", false),
    apiKey: grey.string("api_key", ""),
    edition: grey.enum("edition", ["community", "enterprise"] as const, "community"),
    requestsPerMinute: grey.integer("requests_per_minute", 10),
    dailyQuota: grey.integer("daily_quota", 50),
  };
  if (greynoise.requestsPerMinute < 1) grey.fail("requests_per_minute", "must be at least 1");
  grey.done();

  const config: ReputationConfig = {
    enabled: section.boolean("enabled", false),
    scoreBump: section.integer("score_bump", 0),
    cacheSize: section.integer("cache_size", 10_000),
    ttlSeconds: section.integer("ttl_seconds", 86_400),
    negativeTtlSeconds: section.integer("negative_ttl_seconds", 21_600),
    timeoutMs: section.integer("timeout_ms", 5000),
    maxPending: section.integer("max_pending", 200),
    abuseipdb,
    greynoise,
  };
  // Past the cap the bump would be clipped while the file claimed more: refused instead.
  if (config.scoreBump > MAX_REPUTATION_SCORE_BUMP) section.fail("score_bump", `must be from 0 to ${MAX_REPUTATION_SCORE_BUMP}: reputation is context, and may add only a few points; got ${config.scoreBump}`);
  if (config.cacheSize < 1 || config.cacheSize > MAX_REPUTATION_CACHE) section.fail("cache_size", `must be from 1 to ${MAX_REPUTATION_CACHE}, got ${config.cacheSize}`);
  if (config.ttlSeconds < 1) section.fail("ttl_seconds", "must be at least 1");
  if (config.negativeTtlSeconds < 1) section.fail("negative_ttl_seconds", "must be at least 1");
  if (config.timeoutMs < 100 || config.timeoutMs > 60_000) section.fail("timeout_ms", `must be from 100 to 60000, got ${config.timeoutMs}`);
  section.done();
  return config;
}

function parseOperatorLog(section: Section): OperatorLogConfig {
  const path = section.string("path", "");
  const config: OperatorLogConfig = {
    enabled: section.boolean("enabled", path !== ""),
    path,
    maxBytes: section.integer("max_bytes", 16 * 1024 * 1024),
    keep: section.integer("keep", 10),
    syslog: section.boolean("syslog", true),
    ship: section.boolean("ship", false),
    anchor: parseOperatorLogAnchor(section.section("anchor")),
  };
  if (config.enabled && config.path === "") section.fail("path", "is required when the operator log is enabled");
  // A roll point smaller than one entry would rotate on every write and keep nothing whole.
  if (config.maxBytes !== 0 && config.maxBytes < 65_536) section.fail("max_bytes", "must be 0 (never rotate) or at least 65536");
  // Anchoring or shipping a log that is not written would look configured and do nothing.
  if (config.anchor.enabled && !config.enabled) section.fail("anchor", "is set but the operator log is off; set [oplog] path");
  if (config.ship && !config.enabled) section.fail("ship", "is true but the operator log is off; set [oplog] path");
  section.done();
  return config;
}

/** `[oplog.anchor]`. Off unless `tsa_url` is given. */
function parseOperatorLogAnchor(section: Section): OperatorLogAnchorConfig {
  const tsaUrl = section.string("tsa_url", "");
  const config: OperatorLogAnchorConfig = {
    enabled: section.boolean("enabled", tsaUrl !== ""),
    tsaUrl,
    caFile: section.string("ca_file", ""),
    intervalSeconds: section.duration("interval", 3600),
    policy: section.string("policy", ""),
    timeoutMs: section.integer("timeout_ms", 10_000),
  };
  section.done();
  if (!config.enabled) return config;
  if (!/^https?:\/\/[^/]/i.test(config.tsaUrl)) section.fail("tsa_url", `must be an http(s) URL, got "${config.tsaUrl}"`);
  // Without the authority's CA a token cannot be checked, and an unchecked token proves nothing.
  if (config.caFile === "") section.fail("ca_file", "is required: the PEM bundle the time-stamping authority's certificate chains to, without which no token can be verified");
  if (config.intervalSeconds !== 0 && config.intervalSeconds < 60) section.fail("interval", `must be 0 (only on demand) or at least 60 seconds, got ${config.intervalSeconds}`);
  if (config.policy !== "" && !/^\d+(\.\d+)+$/.test(config.policy)) section.fail("policy", `must be a dotted object identifier such as 1.3.6.1.4.1.4146.2.3, got "${config.policy}"`);
  if (config.timeoutMs < 100 || config.timeoutMs > 60_000) section.fail("timeout_ms", `must be from 100 to 60000, got ${config.timeoutMs}`);
  return config;
}

/**
 * `[intel.export]`. Independent of ingest: a sensor can publish without consuming any feed, and
 * what it publishes is only what it saw itself.
 */
function parseIntelExport(section: Section): IntelExportConfig {
  const config: IntelExportConfig = {
    sensorName: section.string("sensor_name", "hackerpot"),
    tlp: section.enum("tlp", TLP_LEVELS, "amber"),
    indicatorTtlSeconds: section.integer("indicator_ttl_seconds", DEFAULT_INDICATOR_TTL_SECONDS),
    minScore: section.integer("min_score", 0),
    toIdsScore: section.integer("to_ids_score", DEFAULT_TO_IDS_SCORE),
    taxii: section.boolean("taxii", false),
  };
  // Every exported id is derived from this name, so an empty one would make two sensors
  // publish colliding objects; a very long one ends up in every indicator name.
  if (config.sensorName.trim() === "" || config.sensorName.length > 128) section.fail("sensor_name", "must be 1-128 characters");
  // valid_until must lie after valid_from, which a zero TTL breaks for a source seen once.
  if (config.indicatorTtlSeconds === 0) section.fail("indicator_ttl_seconds", "must be greater than 0 — exported indicators have to expire");
  if (config.indicatorTtlSeconds > MAX_INDICATOR_TTL_SECONDS) section.fail("indicator_ttl_seconds", `must be at most ${MAX_INDICATOR_TTL_SECONDS} (ten years), got ${config.indicatorTtlSeconds}`);
  section.done();
  return config;
}

function parsePrivacy(section: Section): PrivacyConfig {
  const config: PrivacyConfig = {
    pseudonymize: section.boolean("pseudonymize", false),
    key: section.string("key", ""),
    scope: [],
    keepPrefixV4: section.integer("keep_prefix_v4", 0),
    keepPrefixV6: section.integer("keep_prefix_v6", 0),
    previousKeys: section.stringArray("previous_keys", []),
  };
  const scope = section.stringArray("scope", ["stores"]);
  for (const entry of scope) {
    if (entry !== "stores" && entry !== "sinks") section.fail("scope", `entries must be "stores" or "sinks", got "${entry}"`);
  }
  // Stores are always covered: a deployment that pseudonymised its syslog feed while writing
  // addresses in clear to its own disk would have the protection backwards.
  if (!scope.includes("stores")) section.fail("scope", 'must include "stores": sinks cannot be pseudonymised while the stores keep addresses in clear');
  config.scope = [...new Set(scope)] as PrivacyConfig["scope"];
  if (config.keepPrefixV4 > 32) section.fail("keep_prefix_v4", `must be from 0 to 32, got ${config.keepPrefixV4}`);
  if (config.keepPrefixV6 > 128) section.fail("keep_prefix_v6", `must be from 0 to 128, got ${config.keepPrefixV6}`);
  // A missing key is refused after the environment is applied (PRIVACY_KEY), not here.
  if (config.key !== "" && !isIndirectSecret(config.key) && config.key.length < MIN_PSEUDONYM_KEY_LENGTH) section.fail("key", `must be at least ${MIN_PSEUDONYM_KEY_LENGTH} characters from a random source`);
  if (config.previousKeys.length > MAX_PREVIOUS_PSEUDONYM_KEYS) section.fail("previous_keys", `lists ${config.previousKeys.length} keys; at most ${MAX_PREVIOUS_PSEUDONYM_KEYS} are looked up, each costing a read per score lookup until the rekey is done`);
  config.previousKeys.forEach((previous, index) => {
    if (!isIndirectSecret(previous) && previous.length < MIN_PSEUDONYM_KEY_LENGTH) section.fail(`previous_keys[${index}]`, `must be at least ${MIN_PSEUDONYM_KEY_LENGTH} characters from a random source`);
  });
  if (config.key !== "" && config.previousKeys.includes(config.key)) section.fail("previous_keys", "lists the current key; a previous key is one used before key, never key itself");
  section.done();
  return config;
}

function parseMetrics(section: Section): MetricsListenerConfig {
  const config: MetricsListenerConfig = {
    enabled: section.boolean("enabled", false),
    host: section.string("host", "127.0.0.1"),
    port: section.port("port", 9502),
    path: section.string("path", "/metrics"),
    allowedClients: section.ipList("allowed_clients", []),
    ...parseListenerTls(section),
  };
  if (!config.path.startsWith("/")) section.fail("path", `"${config.path}" does not start with "/", so no request could ever reach it`);
  section.done();
  return config;
}

/** `[dashboard.controls]`: each power off unless the file grants it. */
function parseDashboardControls(dashboard: Section): DashboardServiceConfig["controls"] {
  const section = dashboard.section("controls");
  const controls = {
    testRequest: section.boolean("test_request", false),
    previewPolicy: section.boolean("preview_policy", false),
    editPolicy: section.boolean("edit_policy", false),
    triage: section.boolean("triage", false),
    suppress: section.boolean("suppress", false),
    retireHoneytokens: section.boolean("retire_honeytokens", false),
  };
  section.done();
  return controls;
}

const DASHBOARD_SECTIONS = ["overview", "incidents", "statistics", "sessions", "actors", "intel", "fleet", "honeytokens"] as const;
const DASHBOARD_ROLES = ["viewer", "analyst", "admin"] as const;
const DASHBOARD_DEFAULT_ROLES = ["none", "viewer", "analyst", "admin"] as const;

/** `[<mode>.roles]`: provider group names per dashboard role. */
function parseDashboardRoles(parent: Section): DashboardRolesConfig {
  const section = parent.section("roles");
  const roles = { admin: section.stringArray("admin", []), analyst: section.stringArray("analyst", []), viewer: section.stringArray("viewer", []) };
  section.done();
  return roles;
}

/**
 * `[<mode>.tenants]`: tenant id → provider groups. `*` is the provider's own staff, who read
 * every tenant. Each id is validated like `[sensor] tenant`, so a typo is an error here rather
 * than a group that maps people to a tenant no sensor stamps.
 */
function parseDashboardTenants(parent: Section): Record<string, string[]> {
  const section = parent.section("tenants");
  const out: Record<string, string[]> = {};
  for (const id of section.keys()) {
    if (id !== "*") {
      const problem = tenantNameProblem(id);
      if (problem !== undefined) section.fail(id, `is not a usable tenant id: ${problem}`);
    }
    const groups = section.stringArray(id, []);
    if (groups.length === 0) section.fail(id, "lists no group, so nobody would be mapped to it");
    out[id] = groups;
  }
  section.done();
  return out;
}

/** `[dashboard.oidc]`: read whatever `auth` says, so a typo in it is caught either way. */
function parseDashboardOidc(dashboard: Section): DashboardOidcConfig {
  const section = dashboard.section("oidc");
  const config: DashboardOidcConfig = {
    provider: section.enum("provider", ["generic", "authentik"] as const, "generic"),
    issuer: section.string("issuer", ""),
    clientId: section.string("client_id", ""),
    clientSecret: section.string("client_secret", ""),
    redirectUri: section.string("redirect_uri", ""),
    scopes: section.stringArray("scopes", []),
    tokenEndpointAuth: section.enum("token_endpoint_auth", ["", "client_secret_basic", "client_secret_post", "none"] as const, ""),
    roleClaim: section.string("role_claim", ""),
    roles: parseDashboardRoles(section),
    defaultRole: section.enum("default_role", DASHBOARD_DEFAULT_ROLES, "none"),
    tenants: parseDashboardTenants(section),
    allowedDomains: section.stringArray("allowed_domains", []),
    requiredClaims: section.stringTable("required_claims") ?? {},
    postLogoutRedirectUri: section.string("post_logout_redirect_uri", ""),
    sessionIdleMs: section.integer("session_idle_ms", 1_800_000),
    sessionMaxMs: section.integer("session_max_ms", 43_200_000),
    maxSessions: section.integer("max_sessions", 1000),
    clockSkewMs: section.integer("clock_skew_ms", 60_000),
    discoveryTtlMs: section.integer("discovery_ttl_ms", 3_600_000),
  };
  if (config.sessionIdleMs <= 0) section.fail("session_idle_ms", "must be greater than 0 — a session that lapses at once signs nobody in");
  if (config.sessionMaxMs <= 0) section.fail("session_max_ms", "must be greater than 0 — a session that lapses at once signs nobody in");
  if (config.maxSessions < 1) section.fail("max_sessions", "must be at least 1");
  if (config.clockSkewMs < 0) section.fail("clock_skew_ms", "must not be negative");
  if (config.discoveryTtlMs < 1000) section.fail("discovery_ttl_ms", "must be at least 1000");
  section.done();
  return config;
}

/** `[dashboard.saml]`: read whatever `auth` says, so a typo in it is caught either way. */
function parseDashboardSaml(dashboard: Section): DashboardSamlConfig {
  const section = dashboard.section("saml");
  const config: DashboardSamlConfig = {
    idpMetadataUrl: section.string("idp_metadata_url", ""),
    idpMetadataFile: section.string("idp_metadata_file", ""),
    idpEntityId: section.string("idp_entity_id", ""),
    idpSsoUrl: section.string("idp_sso_url", ""),
    idpCertificates: section.stringArray("idp_certificates", []),
    spEntityId: section.string("sp_entity_id", ""),
    acsUrl: section.string("acs_url", ""),
    nameAttribute: section.string("name_attribute", ""),
    emailAttribute: section.string("email_attribute", "email"),
    groupsAttribute: section.string("groups_attribute", "groups"),
    nameIdFormat: section.string("name_id_format", ""),
    roles: parseDashboardRoles(section),
    defaultRole: section.enum("default_role", DASHBOARD_DEFAULT_ROLES, "none"),
    tenants: parseDashboardTenants(section),
    wantAssertionsSigned: section.boolean("want_assertions_signed", false),
    sessionIdleMs: section.integer("session_idle_ms", 1_800_000),
    sessionMaxMs: section.integer("session_max_ms", 43_200_000),
    maxSessions: section.integer("max_sessions", 1000),
    clockSkewMs: section.integer("clock_skew_ms", 60_000),
    metadataTtlMs: section.integer("metadata_ttl_ms", 3_600_000),
  };
  if (config.idpMetadataUrl !== "" && config.idpMetadataFile !== "") section.fail("idp_metadata_file", "and idp_metadata_url are two sources for one thing; give one");
  if (config.sessionIdleMs <= 0) section.fail("session_idle_ms", "must be greater than 0 — a session that lapses at once signs nobody in");
  if (config.sessionMaxMs <= 0) section.fail("session_max_ms", "must be greater than 0 — a session that lapses at once signs nobody in");
  if (config.maxSessions < 1) section.fail("max_sessions", "must be at least 1");
  if (config.clockSkewMs < 0 || config.clockSkewMs > 300_000) section.fail("clock_skew_ms", "must be between 0 and 300000: a longer window is an allowance for replaying old assertions, not for clock drift");
  if (config.metadataTtlMs < 1000) section.fail("metadata_ttl_ms", "must be at least 1000");
  section.done();
  return config;
}

/** `[dashboard.scim]`: provisioning. Off unless `enabled`. */
function parseDashboardScim(dashboard: Section): DashboardScimConfig {
  const section = dashboard.section("scim");
  const config: DashboardScimConfig = {
    enabled: section.boolean("enabled", false),
    token: section.string("token", ""),
    tokenSha256: section.string("token_sha256", ""),
    store: section.enum("store", ["memory", "file", "redis"] as const, "memory"),
    path: section.string("path", "data/scim.json"),
    maxUsers: section.integer("max_users", 10_000),
    maxGroups: section.integer("max_groups", 1_000),
    maxMembers: section.integer("max_members", 10_000),
  };
  if (config.enabled) {
    // The token may still arrive from DASHBOARD_SCIM_TOKEN, applied after the file and checked there.
    if (config.token !== "" && config.tokenSha256 !== "") section.fail("token_sha256", "and token are two forms of one credential; give one");
    if (config.token !== "" && config.token.length < 32 && !isIndirectSecret(config.token)) section.fail("token", "must be at least 32 characters from a random source (for example `openssl rand -hex 32`)");
    if (config.tokenSha256 !== "" && !/^[0-9a-fA-F]{64}$/.test(config.tokenSha256)) section.fail("token_sha256", "must be a SHA-256 digest written as 64 hex digits");
    if (config.store === "file" && config.path === "") section.fail("path", 'is required with store = "file"');
  }
  if (config.maxUsers < 1 || config.maxUsers > 100_000) section.fail("max_users", `must be between 1 and 100000, got ${config.maxUsers}`);
  if (config.maxGroups < 1 || config.maxGroups > 10_000) section.fail("max_groups", `must be between 1 and 10000, got ${config.maxGroups}`);
  if (config.maxMembers < 1 || config.maxMembers > 100_000) section.fail("max_members", `must be between 1 and 100000, got ${config.maxMembers}`);
  section.done();
  return config;
}

/**
 * The SAML options as `startDashboard` takes them, without the file reads: the metadata file
 * and certificate paths are read by `buildDashboardOptions`. Shared by the config check here.
 */
export function dashboardSamlOptions(config: DashboardSamlConfig): DashboardSamlOptions {
  return {
    ...(config.idpMetadataUrl !== "" ? { idpMetadataUrl: config.idpMetadataUrl } : {}),
    ...(config.idpEntityId !== "" ? { idpEntityId: config.idpEntityId } : {}),
    ...(config.idpSsoUrl !== "" ? { idpSsoUrl: config.idpSsoUrl } : {}),
    spEntityId: config.spEntityId,
    acsUrl: config.acsUrl,
    nameAttribute: config.nameAttribute,
    emailAttribute: config.emailAttribute,
    groupsAttribute: config.groupsAttribute,
    ...(config.nameIdFormat !== "" ? { nameIdFormat: config.nameIdFormat } : {}),
    roles: config.roles,
    defaultRole: config.defaultRole,
    ...(Object.keys(config.tenants).length > 0 ? { tenants: config.tenants } : {}),
    wantAssertionsSigned: config.wantAssertionsSigned,
    sessionIdleMs: config.sessionIdleMs,
    sessionMaxMs: config.sessionMaxMs,
    maxSessions: config.maxSessions,
    clockSkewMs: config.clockSkewMs,
    metadataTtlMs: config.metadataTtlMs,
  };
}

function parseDashboardForwardAuth(dashboard: Section): DashboardForwardAuthConfig {
  const section = dashboard.section("forward_auth");
  const config: DashboardForwardAuthConfig = {
    trustedProxies: section.ipList("trusted_proxies", []),
    userHeader: section.string("user_header", "x-authentik-username"),
    emailHeader: section.string("email_header", "x-authentik-email"),
    groupsHeader: section.string("groups_header", "x-authentik-groups"),
    groupsSeparator: section.string("groups_separator", "|"),
    roles: parseDashboardRoles(section),
    defaultRole: section.enum("default_role", DASHBOARD_DEFAULT_ROLES, "none"),
    tenants: parseDashboardTenants(section),
  };
  section.done();
  return config;
}

/**
 * The dashboard's options as `startDashboard` takes them for single sign-on. Shared by the
 * config check here and by `buildDashboardOptions`, so the file is validated by exactly the
 * code that will run it.
 */
export function dashboardOidcOptions(config: DashboardOidcConfig): DashboardOidcOptions {
  return {
    provider: config.provider,
    issuer: config.issuer,
    clientId: config.clientId,
    ...(config.clientSecret !== "" ? { clientSecret: config.clientSecret } : {}),
    redirectUri: config.redirectUri,
    ...(config.scopes.length > 0 ? { scopes: config.scopes } : {}),
    ...(config.tokenEndpointAuth !== "" ? { tokenEndpointAuth: config.tokenEndpointAuth } : {}),
    ...(config.roleClaim !== "" ? { roleClaim: config.roleClaim } : {}),
    roles: config.roles,
    defaultRole: config.defaultRole,
    ...(Object.keys(config.tenants).length > 0 ? { tenants: config.tenants } : {}),
    allowedDomains: config.allowedDomains,
    requiredClaims: config.requiredClaims,
    ...(config.postLogoutRedirectUri !== "" ? { postLogoutRedirectUri: config.postLogoutRedirectUri } : {}),
    sessionIdleMs: config.sessionIdleMs,
    sessionMaxMs: config.sessionMaxMs,
    maxSessions: config.maxSessions,
    clockSkewMs: config.clockSkewMs,
    discoveryTtlMs: config.discoveryTtlMs,
  };
}

export function dashboardForwardAuthOptions(config: DashboardForwardAuthConfig): DashboardForwardAuthOptions {
  return {
    trustedProxies: config.trustedProxies,
    userHeader: config.userHeader,
    emailHeader: config.emailHeader,
    groupsHeader: config.groupsHeader,
    groupsSeparator: config.groupsSeparator,
    roles: config.roles,
    defaultRole: config.defaultRole,
    ...(Object.keys(config.tenants).length > 0 ? { tenants: config.tenants } : {}),
  };
}

/**
 * Cross-field checks for the sign-in modes: each section is required by its mode, and refused
 * without it, because a filled-in `[dashboard.oidc]` under `auth = "basic"` looks like single
 * sign-on and is not.
 */
function checkDashboardAccess(section: Section, config: DashboardServiceConfig): void {
  const kind = config.auth.kind;
  if (kind !== "oidc" && config.oidc.issuer !== "") section.fail("oidc", 'is configured but auth is not "oidc", so nobody would sign in through it; set auth = "oidc" or remove the section');
  if (kind !== "forward_auth" && config.forwardAuth.trustedProxies.length > 0) section.fail("forward_auth", 'is configured but auth is not "forward_auth", so its headers would be ignored; set auth = "forward_auth" or remove the section');
  if (kind !== "saml" && config.saml.spEntityId !== "") section.fail("saml", 'is configured but auth is not "saml", so nobody would sign in through it; set auth = "saml" or remove the section');
  if (config.scim.enabled && kind !== "oidc" && kind !== "saml" && kind !== "forward_auth") {
    section.fail("scim", 'provisions the people who sign in through single sign-on, so it needs auth = "oidc", "saml" or "forward_auth"');
  }
  if (kind === "saml") {
    for (const [key, value] of [["sp_entity_id", config.saml.spEntityId], ["acs_url", config.saml.acsUrl]] as const) {
      if (value === "") section.fail(`saml.${key}`, 'is required with auth = "saml"');
    }
    const saml = config.saml;
    const hasMetadata = saml.idpMetadataUrl !== "" || saml.idpMetadataFile !== "";
    if (!hasMetadata && (saml.idpEntityId === "" || saml.idpSsoUrl === "" || saml.idpCertificates.length === 0)) {
      section.fail("saml", "needs the identity provider's metadata (idp_metadata_url or idp_metadata_file), or all of idp_entity_id, idp_sso_url and idp_certificates");
    } else if (saml.spEntityId !== "" && saml.acsUrl !== "") {
      // The metadata file and the certificates are read, and checked, when the dashboard
      // starts; a stand-in source lets the code that will run check everything else now.
      const options = dashboardSamlOptions(saml);
      if (options.idpMetadataUrl === undefined) options.idpMetadataUrl = "https://metadata.invalid/";
      const problem = validateAccess({ saml: options });
      if (problem !== undefined) section.fail("saml", problem.replace(/`auth\.saml\.(\w+)`/g, (_match, name: string) => name.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`)));
    }
  }
  if (section.has("role") && kind !== "basic" && kind !== "token") section.fail("role", "applies to the username/password or token account only; single sign-on and forward auth take roles from [roles]");
  if (section.has("tenants")) {
    if (kind !== "basic" && kind !== "token") section.fail("tenants", "applies to the username/password or token account only; single sign-on and forward auth map groups to tenants in their own [tenants] table");
    if (config.tenants.length === 0) section.fail("tenants", "is empty, so the account would read nothing; leave it out for an account that reads every tenant");
    const problem = tenantListProblem(config.tenants);
    if (problem !== undefined) section.fail("tenants", problem);
  }
  if (kind === "oidc") {
    for (const [key, value] of [["issuer", config.oidc.issuer], ["client_id", config.oidc.clientId], ["redirect_uri", config.oidc.redirectUri]] as const) {
      if (value === "") section.fail(`oidc.${key}`, 'is required with auth = "oidc"');
    }
    // A secret may still arrive from DASHBOARD_OIDC_CLIENT_SECRET, which is applied after the
    // file and re-checked there, so a stand-in is used for the check here.
    const options = dashboardOidcOptions(config.oidc);
    if (options.clientSecret === undefined && options.tokenEndpointAuth !== undefined && options.tokenEndpointAuth !== "none") options.clientSecret = "<from the environment>";
    const problem = validateAccess({ oidc: options });
    if (problem !== undefined) section.fail("oidc", problem.replace(/`auth\.oidc\.(\w+)`/g, (_match, name: string) => name.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`)));
  }
  if (kind === "forward_auth") {
    if (config.forwardAuth.trustedProxies.length === 0) section.fail("forward_auth.trusted_proxies", "must list the proxies allowed to assert identity; without it anybody who reaches the dashboard could send the headers themselves");
    const problem = validateAccess({ forwardAuth: dashboardForwardAuthOptions(config.forwardAuth) });
    if (problem !== undefined) section.fail("forward_auth", problem.replace(/`auth\.forwardAuth\.(\w+)`/g, (_match, name: string) => name.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`)));
  }
}

function parseDashboard(section: Section): DashboardServiceConfig {
  const username = section.string("username", "");
  const password = section.string("password", "");
  const token = section.string("token", "");
  const authMode = section.enum("auth", ["default", "basic", "token", "none", "oidc", "forward_auth", "saml"] as const, "default");
  let auth: DashboardServiceConfig["auth"];
  if (authMode === "none") auth = { kind: "none" };
  else if (authMode === "oidc") auth = { kind: "oidc" };
  else if (authMode === "forward_auth") auth = { kind: "forward_auth" };
  else if (authMode === "saml") auth = { kind: "saml" };
  else if (authMode === "token" || (authMode === "default" && token !== "")) {
    if (token.length < 16 && !isIndirectSecret(token)) section.fail("token", "must be at least 16 characters from a random source");
    auth = { kind: "token", token };
  } else if (authMode === "basic" || (authMode === "default" && (username !== "" || password !== ""))) {
    if (username === "" || password === "") section.fail(username === "" ? "username" : "password", "is required for basic auth");
    auth = { kind: "basic", username, password };
  } else auth = { kind: "default" };

  const hide = section.stringArray("hide", []);
  const unknown = hide.filter((name) => !(DASHBOARD_SECTIONS as readonly string[]).includes(name));
  if (unknown.length > 0) section.fail("hide", `${unknown.join(", ")} is not a section; use ${DASHBOARD_SECTIONS.join(", ")}`);

  const config: DashboardServiceConfig = {
    enabled: section.boolean("enabled", false),
    host: section.string("host", "127.0.0.1"),
    port: section.port("port", 9501),
    basePath: section.string("base_path", "/"),
    title: section.string("title", "hackerpot"),
    instance: section.string("instance", ""),
    auth,
    refusal: section.enum("refusal", ["unauthorized", "not-found", "close"] as const, "unauthorized"),
    allowedHosts: section.stringArray("allowed_hosts", []),
    allowedClients: section.ipList("allowed_clients", []),
    redactCredentials: section.boolean("redact_credentials", true),
    maskIp: section.boolean("mask_ip", false),
    hide: hide as DashboardServiceConfig["hide"],
    controls: parseDashboardControls(section),
    managementUrl: section.string("management_url", ""),
    publicUrl: section.string("public_url", ""),
    managementApiKey: section.string("management_api_key", ""),
    managementCa: section.string("management_ca", ""),
    managementCert: section.string("management_cert", ""),
    managementKey: section.string("management_key", ""),
    role: section.enum("role", DASHBOARD_ROLES, "admin"),
    tenants: section.stringArray("tenants", []),
    oidc: parseDashboardOidc(section),
    forwardAuth: parseDashboardForwardAuth(section),
    saml: parseDashboardSaml(section),
    scim: parseDashboardScim(section),
    sources: parseDashboardSources(section),
    sourceTimeoutMs: section.integer("source_timeout_ms", 5000),
    maxConcurrentSources: section.integer("max_concurrent_sources", 4),
  };
  if (config.publicUrl !== "" && !/^https?:\/\//i.test(config.publicUrl)) section.fail("public_url", `must be an http(s) URL, got "${config.publicUrl}"`);
  if ((config.managementCert === "") !== (config.managementKey === "")) {
    section.fail(config.managementCert === "" ? "management_cert" : "management_key", "needs its pair: a client certificate is presented with its key, and either alone is unusable");
  }
  checkDashboardAccess(section, config);
  // Every read of a multi-source page waits for the slowest source, so a deadline past a minute
  // is a page that hangs rather than one that reports a sensor down.
  if (config.sourceTimeoutMs === 0 || config.sourceTimeoutMs > MAX_SOURCE_TIMEOUT_MS) {
    section.fail("source_timeout_ms", `must be between 1 and ${MAX_SOURCE_TIMEOUT_MS}, got ${config.sourceTimeoutMs}`);
  }
  if (config.maxConcurrentSources === 0 || config.maxConcurrentSources > MAX_DASHBOARD_SOURCES) {
    section.fail("max_concurrent_sources", `must be between 1 and ${MAX_DASHBOARD_SOURCES}, got ${config.maxConcurrentSources}`);
  }
  const loopback = ["127.0.0.1", "::1", "localhost"].includes(config.host);
  // Checked here so the service fails at startup with the config section named, rather than
  // with the dashboard's own message after every other listener is already bound.
  if (config.enabled && !loopback && config.auth.kind === "default") {
    section.fail("auth", `is required when the dashboard binds ${config.host}: set username and password, a token, or auth = "none" if something in front of it authenticates`);
  }
  // Checked here as well as by the dashboard, so the file names the key at fault.
  if (config.controls.editPolicy && config.auth.kind === "none") {
    section.fail("controls", 'edit_policy needs authentication: it replaces the policy the honeypot runs, so it cannot be granted with auth = "none"');
  }
  if (config.controls.suppress && config.auth.kind === "none") {
    section.fail("controls", 'suppress needs authentication: a suppression stops incidents alerting, so it cannot be granted with auth = "none"');
  }
  if (config.controls.retireHoneytokens && config.auth.kind === "none") {
    section.fail("controls", 'retire_honeytokens needs authentication: it stops the honeypot watching a planted token, so it cannot be granted with auth = "none"');
  }
  if (config.auth.kind === "basic" && config.refusal !== "unauthorized") section.fail("refusal", "must be \"unauthorized\" with basic auth, or no browser could ever prompt for the password");
  section.done();
  return config;
}

/**
 * Most `[[dashboard.sources]]`. Every page load asks each one for incidents, stats, sessions,
 * actors and indicators, so the cap bounds the fan-out one viewer can cause and the memory a
 * merge holds; a fleet larger than this wants a SIEM rather than one page.
 */
export const MAX_DASHBOARD_SOURCES = 32;
/** Ceiling for `[dashboard] source_timeout_ms`. */
const MAX_SOURCE_TIMEOUT_MS = 60_000;
/** What a source name may contain. It becomes part of an environment variable name. */
const SOURCE_NAME = /^[a-z0-9][a-z0-9_-]{0,31}$/;

/** `[[dashboard.sources]]`: each named once, each an http(s) URL. Keys may come from the environment instead. */
function parseDashboardSources(dashboard: Section): DashboardSourceConfig[] {
  const sections = dashboard.sections("sources") ?? [];
  if (sections.length > MAX_DASHBOARD_SOURCES) dashboard.fail("sources", `lists ${sections.length} sources; at most ${MAX_DASHBOARD_SOURCES} are read`);
  const seen = new Set<string>();
  return sections.map((section: Section) => {
    const name = section.string("name");
    if (name === undefined) section.fail("name", "is required");
    if (!SOURCE_NAME.test(name)) section.fail("name", `"${name}" must be lowercase letters, digits, _ and -, at most 32 characters, starting with a letter or digit`);
    if (seen.has(name)) section.fail("name", `"${name}" is used by more than one source`);
    seen.add(name);
    const managementUrl = section.string("management_url");
    if (managementUrl === undefined) section.fail("management_url", "is required");
    if (!/^https?:\/\//i.test(managementUrl)) section.fail("management_url", `must be an http(s) URL, got "${managementUrl}"`);
    const tenants = section.stringArray("tenants", []);
    const problem = tenantListProblem(tenants);
    if (problem !== undefined) section.fail("tenants", problem);
    const source: DashboardSourceConfig = { name, managementUrl, apiKey: section.string("api_key", ""), tenants };
    section.done();
    return source;
  });
}

/** `[sensor]`: validated through the same rules the stamp is built with, so a default can never fail them. */
function parseSensor(section: Section): SensorConfig {
  const config: SensorConfig = {
    id: section.string("id", ""),
    site: section.string("site", ""),
    tags: section.stringArray("tags", []),
    tenant: section.string("tenant", ""),
  };
  const tenantProblem = config.tenant === "" ? undefined : tenantNameProblem(config.tenant);
  if (tenantProblem !== undefined) section.fail("tenant", tenantProblem);
  const idProblem = config.id === "" ? undefined : sensorNameProblem(config.id, MAX_SENSOR_ID_CHARS);
  if (idProblem !== undefined) section.fail("id", idProblem);
  const siteProblem = config.site === "" ? undefined : sensorNameProblem(config.site, MAX_SENSOR_ID_CHARS);
  if (siteProblem !== undefined) section.fail("site", siteProblem);
  const tagsProblem = sensorTagsProblem(config.tags);
  if (tagsProblem !== undefined) section.fail("tags", tagsProblem);
  section.done();
  return config;
}

/** The configuration used when no file is present — identical to hackerpot.toml as shipped. */
export function defaultConfig(source = "<defaults>"): HackerpotConfig {
  return parseConfig({}, source);
}
