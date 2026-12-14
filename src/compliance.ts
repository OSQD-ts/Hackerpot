import { existsSync, readFileSync } from "node:fs";
import type { HackerpotConfig } from "./config/schema.js";
import { buildPseudonymizer, fileEncryption } from "./config/build.js";
import { fipsMode } from "./internal/fips.js";
import { chronicleEndpoint } from "./notify/chronicle.js";
import { rotatedOperatorLogs, verifyOperatorLog, type OperatorLogEntry, type OperatorLogVerification } from "./oplog.js";
import { configHash } from "./sensor.js";
import { fileKeyId, parseFileKey } from "./stores/cipher.js";
import { VERSION } from "./version.js";

/**
 * An evidence pack for auditors: what this deployment is configured to do about retention,
 * privacy, access, logging integrity and encryption, and what the records say it did.
 *
 * Built for the question an auditor asks of every system in scope ("show me"), and answered
 * from what an operator already has: the config file and the files the service writes. It
 * reads, and nothing else: no store is opened for writing, no listener is bound, and nothing
 * is sent anywhere unless a running service is named, in which case only its `/sensor` and
 * `/ready` answers are read, to show that what runs is what the file says.
 *
 * Two rules shape every field. **No secret ever appears**: keys are listed by name, scope and
 * expiry, encryption keys by their derived key id, and URLs by scheme and host. **No address
 * appears either**: privacy requests are reported as the subject the operator log recorded,
 * which is the pseudonym when pseudonymisation is on. A compliance report that leaked what it
 * reports on would be its own finding.
 *
 * The control mapping is a convenience for the person assembling evidence, not an assessment.
 * Whether a control is met is the auditor's judgement, over far more than this one component.
 */

/**
 * Which frameworks the mapping names.
 *
 * @experimental
 */
export interface ControlReference {
  /** AICPA Trust Services Criteria (2017, revised points of focus 2022). */
  soc2: string[];
  /** ISO/IEC 27001:2022 Annex A. */
  iso27001: string[];
}

/**
 * One row of the control mapping.
 *
 * @experimental
 */
export interface ComplianceControl {
  id: string;
  title: string;
  references: ControlReference;
  /** `evidence`: the section holds what the control asks for. `gap`: it shows something to fix. */
  status: "evidence" | "gap";
  /** Which report section holds the evidence. */
  section: string;
  /** Why the status is what it is, in a sentence. */
  note: string;
}

/** @experimental */
export interface RetentionEvidence {
  store: string;
  enabled: boolean;
  /** Seconds, 0 when records are kept by count or size alone. */
  retentionSeconds: number;
  /** In words: "30d", "kept by count (max 10000)". */
  policy: string;
}

/** @experimental */
export interface SweepEvidence {
  store: string;
  at: string;
  removedHits: number;
  removedScores: number;
  cutoff: string;
}

/** @experimental */
export interface PrivacyRequestEvidence {
  at: string;
  action: string;
  /** As recorded: the pseudonym when pseudonymisation is on. */
  subject: string;
  actor: string;
  outcome: string;
  records?: number;
  errors?: number;
}

/** @experimental */
export interface KeyEvidence {
  name: string;
  scopes: string[];
  expires?: string;
  expired: boolean;
  /** `key` when the secret is in the file, `sha256` when only its digest is. */
  stored: "key" | "sha256";
}

/** @experimental */
export interface ChannelEvidence {
  channel: string;
  enabled: boolean;
  /** `tls`, `plaintext`, `loopback` (plaintext on this host only), or `off`. */
  transport: "tls" | "plaintext" | "loopback" | "off";
  detail: string;
}

/** @experimental */
export interface AtRestEvidence {
  store: string;
  enabled: boolean;
  status: "encrypted" | "pseudonymized" | "plaintext" | "delegated" | "off";
  detail: string;
}

/** @experimental */
export interface LiveEvidence {
  url: string;
  ok: boolean;
  version?: string;
  configHash?: string;
  /** True when the running service's config hash equals this file's. */
  matchesConfig?: boolean;
  ready?: string;
  error?: string;
}

/**
 * The whole pack. JSON-serialisable as it is: `--format json` prints exactly this.
 *
 * @experimental
 */
export interface ComplianceReport {
  kind: "hackerpot-compliance-evidence";
  /** Bumped when a field changes meaning. */
  schema: 1;
  generatedAt: string;
  period: { since?: string; until: string };
  product: { name: string; version: string; node: string };
  config: { source: string; hash: string; sensor: string; site?: string };
  sbom: { package: string; image: string; verify: string };
  retention: { stores: RetentionEvidence[]; sweeps: SweepEvidence[]; sweepsSource: string };
  privacy: { pseudonymize: boolean; scope: string[]; keyId?: string; requests: PrivacyRequestEvidence[]; counts: Record<string, number> };
  operatorLog: { enabled: boolean; path: string; files: string[]; verification?: OperatorLogVerification };
  keys: { management: KeyEvidence[]; unnamedApiKeys: number; serviceTokens: string[]; dashboardSources: string[] };
  access: {
    management: { enabled: boolean; bind: string; authentication: string; clientCertificates: string };
    dashboard: { enabled: boolean; bind: string; authentication: string; roles: string; mfa: string; allowedClients: number };
    metrics: { enabled: boolean; bind: string; allowedClients: number };
  };
  encryption: { atRest: AtRestEvidence[]; inTransit: ChannelEvidence[] };
  fips: { configured: boolean; active: boolean };
  live?: LiveEvidence;
  controls: ComplianceControl[];
  notice: string;
}

/** @experimental */
export interface ComplianceReportOptions {
  /** Only operator-log entries at or after this ISO instant count as sweeps and requests. */
  since?: string;
  /** The current time, for expiry checks and the report's own stamp. Default `Date.now()`. */
  now?: number;
  /** A running service's management API, to compare what runs against the file. */
  managementUrl?: string;
  /** A management key with `stats:read`, for `managementUrl`. */
  apiKey?: string;
  /** Deadline for each request to `managementUrl`. Default 5000 ms. */
  timeoutMs?: number;
  /** Injected for tests. Default the global `fetch`. */
  fetch?: typeof fetch;
}

/**
 * Said at the top and the bottom of every rendering, because it is the most important line.
 *
 * @experimental
 */
export const COMPLIANCE_NOTICE =
  "This report collects configuration and records from one hackerpot deployment as evidence. It is not legal advice and not an assessment: whether a control is met is for your auditor to judge, across every system in scope.";

const LOOPBACK = new Set(["127.0.0.1", "::1", "localhost"]);

function duration(seconds: number): string {
  if (seconds === 0) return "0";
  for (const [unit, size] of [["w", 604_800], ["d", 86_400], ["h", 3_600], ["m", 60]] as const) {
    if (seconds % size === 0) return `${seconds / size}${unit}`;
  }
  return `${seconds}s`;
}

/** Scheme and host of a URL, never its credentials, path or query. */
function origin(value: string): string {
  try {
    const url = new URL(value);
    return `${url.protocol}//${url.host}`;
  } catch {
    return "<unparseable url>";
  }
}

function urlTransport(value: string): ChannelEvidence["transport"] {
  try {
    const url = new URL(value);
    if (url.protocol === "https:" || url.protocol === "rediss:" || url.protocol === "wss:") return "tls";
    return LOOPBACK.has(url.hostname.replace(/^\[|\]$/g, "")) ? "loopback" : "plaintext";
  } catch {
    return "plaintext";
  }
}

/** Reads operator-log entries from the files given, oldest first, skipping lines that do not parse. */
function readEntries(files: readonly string[]): OperatorLogEntry[] {
  const entries: OperatorLogEntry[] = [];
  for (const file of files) {
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch {
      continue;
    }
    for (const line of text.split("\n")) {
      if (line.trim() === "") continue;
      try {
        const entry = JSON.parse(line) as OperatorLogEntry;
        if (typeof entry.action === "string" && typeof entry.ts === "string") entries.push(entry);
      } catch {
        // Verification reports a damaged line; the evidence lists only what can be read.
      }
    }
  }
  return entries;
}

function retentionEvidence(config: HackerpotConfig): RetentionEvidence[] {
  const { memory, file, redis, elastic, postgres, clickhouse } = config.store;
  const fileEnabled = file.enabled;
  const filePolicy = [
    file.maxBytes > 0 ? `rotate at ${file.maxBytes} bytes` : "no rotation",
    file.maxArchives > 0 ? `keep ${file.maxArchives} archives` : "keep every archive",
    file.maxArchiveAgeSeconds > 0 ? `delete archives after ${duration(file.maxArchiveAgeSeconds)}` : "no age limit",
  ].join(", ");
  return [
    { store: "memory", enabled: true, retentionSeconds: memory.retentionSeconds, policy: memory.retentionSeconds > 0 ? duration(memory.retentionSeconds) : `kept by count (max ${memory.maxHits})` },
    { store: "file", enabled: fileEnabled, retentionSeconds: file.maxArchiveAgeSeconds, policy: filePolicy },
    { store: "redis", enabled: redis.enabled, retentionSeconds: redis.retentionSeconds, policy: redis.retentionSeconds > 0 ? duration(redis.retentionSeconds) : `kept by count (max ${redis.maxHits})` },
    {
      store: "elastic",
      enabled: elastic.enabled,
      retentionSeconds: elastic.retentionSeconds,
      policy: elastic.retentionSeconds > 0 ? `${duration(elastic.retentionSeconds)}${elastic.ilm ? " (ILM policy)" : " (delete-by-query sweep)"}` : "kept until deleted",
    },
    {
      store: "postgres",
      enabled: postgres.enabled,
      retentionSeconds: postgres.retentionSeconds,
      policy:
        postgres.retentionSeconds > 0
          ? `${duration(postgres.retentionSeconds)}${config.sensor.tenant !== "" ? " (this tenant's rows deleted)" : ` (whole ${postgres.partition} partitions dropped, so up to one ${postgres.partition} longer)`}`
          : "kept until deleted",
    },
    { store: "clickhouse", enabled: clickhouse.enabled, retentionSeconds: clickhouse.retentionSeconds, policy: clickhouse.retentionSeconds > 0 ? `${duration(clickhouse.retentionSeconds)} (table TTL)` : "kept until deleted" },
  ];
}

function keyEvidence(config: HackerpotConfig, now: number): KeyEvidence[] {
  return config.management.keys.map((key) => {
    const expiresAt = key.expires !== undefined ? Date.parse(/^\d{4}-\d{2}-\d{2}$/.test(key.expires) ? `${key.expires}T00:00:00Z` : key.expires) : undefined;
    return {
      name: key.name,
      scopes: [...key.scopes],
      ...(key.expires !== undefined ? { expires: key.expires } : {}),
      expired: expiresAt !== undefined && Number.isFinite(expiresAt) && expiresAt <= now,
      stored: key.key !== undefined && key.key !== "" ? "key" : "sha256",
    };
  });
}

function dashboardAuthentication(config: HackerpotConfig): { authentication: string; roles: string; mfa: string } {
  const dashboard = config.dashboard;
  const kind = dashboard.auth.kind;
  if (kind === "oidc") {
    return {
      authentication: `OpenID Connect (${origin(dashboard.oidc.issuer)})`,
      roles: `from the ${dashboard.oidc.roleClaim} claim; default ${dashboard.oidc.defaultRole}`,
      mfa: "delegated to the identity provider",
    };
  }
  if (kind === "saml") {
    return {
      authentication: `SAML 2.0 (${dashboard.saml.idpMetadataUrl !== "" ? origin(dashboard.saml.idpMetadataUrl) : dashboard.saml.idpEntityId || "metadata file"})${dashboard.scim.enabled ? ", SCIM-provisioned" : ""}`,
      roles: `from the ${dashboard.saml.groupsAttribute} attribute; default ${dashboard.saml.defaultRole}`,
      mfa: "delegated to the identity provider",
    };
  }
  if (kind === "forward_auth") {
    return { authentication: `forward auth (${dashboard.forwardAuth.trustedProxies.length} trusted prox${dashboard.forwardAuth.trustedProxies.length === 1 ? "y" : "ies"})`, roles: "from the groups header", mfa: "delegated to the authenticating proxy" };
  }
  if (kind === "basic") return { authentication: "username and password (one account)", roles: dashboard.role, mfa: "not available: use single sign-on for MFA" };
  if (kind === "token") return { authentication: "bearer token (one account)", roles: dashboard.role, mfa: "not available: use single sign-on for MFA" };
  if (kind === "none") return { authentication: "none (something in front must authenticate)", roles: dashboard.role, mfa: "delegated to whatever is in front" };
  return { authentication: "none configured (loopback only)", roles: dashboard.role, mfa: "not applicable on loopback" };
}

function inTransit(config: HackerpotConfig): ChannelEvidence[] {
  const channels: ChannelEvidence[] = [];
  const listener = (channel: string, enabled: boolean, host: string, tls: boolean, detail: string): void => {
    channels.push({ channel, enabled, transport: !enabled ? "off" : tls ? "tls" : LOOPBACK.has(host) ? "loopback" : "plaintext", detail });
  };
  const m = config.management;
  listener("management API", m.enabled, m.host, m.tlsCert !== "", `${m.host}:${m.port}${m.tlsCert !== "" ? `, client certificates ${m.clientAuth}` : ""}`);
  listener("metrics listener", config.metrics.enabled, config.metrics.host, config.metrics.tlsCert !== "", `${config.metrics.host}:${config.metrics.port}`);
  // The dashboard serves plain HTTP and expects a TLS-terminating proxy when it leaves the host.
  listener("dashboard", config.dashboard.enabled, config.dashboard.host, false, `${config.dashboard.host}:${config.dashboard.port}; terminate TLS in front when it leaves the host`);
  const s = config.syslog;
  channels.push({ channel: "syslog", enabled: s.enabled, transport: !s.enabled ? "off" : s.protocol === "tls" ? "tls" : LOOPBACK.has(s.host) ? "loopback" : "plaintext", detail: `${s.protocol}://${s.host}:${s.port}${s.protocol === "tls" && !s.rejectUnauthorized ? ", certificate NOT verified" : ""}` });
  const url = (channel: string, enabled: boolean, value: string): void => {
    channels.push({ channel, enabled, transport: enabled ? urlTransport(value) : "off", detail: enabled ? origin(value) : "" });
  };
  url("splunk", config.splunk.enabled, config.splunk.url);
  channels.push({ channel: "kafka", enabled: config.kafka.enabled, transport: !config.kafka.enabled ? "off" : config.kafka.ssl.enabled ? "tls" : "plaintext", detail: config.kafka.enabled ? `${config.kafka.brokers.length} broker(s), SASL ${config.kafka.sasl.mechanism}` : "" });
  url("sentinel", config.sentinel.enabled, config.sentinel.endpoint);
  url("chronicle", config.chronicle.enabled, config.chronicle.endpoint !== "" ? config.chronicle.endpoint : chronicleEndpoint(config.chronicle.region));
  url("otel", config.otel.enabled, config.otel.endpoint);
  url("store: redis", config.store.redis.enabled, config.store.redis.url);
  url("store: elastic", config.store.elastic.enabled, config.store.elastic.node);
  const pg = config.store.postgres;
  // TLS here is the store's own `tls`, or `sslmode` in the URL, which the driver honours.
  const pgTls = pg.tls || /[?&]sslmode=(?:require|verify-ca|verify-full)\b/i.test(pg.url);
  channels.push({ channel: "store: postgres", enabled: pg.enabled, transport: !pg.enabled ? "off" : pgTls ? "tls" : urlTransport(pg.url), detail: pg.enabled ? `${origin(pg.url)}${pg.tls && !pg.tlsVerify ? ", certificate NOT verified" : ""}` : "" });
  url("store: clickhouse", config.store.clickhouse.enabled, config.store.clickhouse.url);
  const hooks = [...config.webhooks, ...config.management.webhooks];
  hooks.forEach((hook, index) => url(`webhook ${index + 1}`, true, hook.url));
  config.intel.feeds.forEach((feed, index) => url(`intel feed ${index + 1}`, config.intel.enabled, feed));
  if (config.dashboard.auth.kind === "oidc") url("identity provider", true, config.dashboard.oidc.issuer);
  if (config.dashboard.auth.kind === "saml" && config.dashboard.saml.idpMetadataUrl !== "") url("identity provider metadata", true, config.dashboard.saml.idpMetadataUrl);
  if (config.dashboard.managementUrl !== "") url("dashboard to management API", true, config.dashboard.managementUrl);
  return channels;
}

function atRest(config: HackerpotConfig): AtRestEvidence[] {
  const { file, redis, elastic, postgres } = config.store;
  const pseudonymized = config.privacy.pseudonymize;
  const rows: AtRestEvidence[] = [];
  let fileDetail = "";
  if (file.enabled && file.encrypt) {
    try {
      const options = fileEncryption(config);
      const key = options?.key === undefined ? undefined : typeof options.key === "string" ? parseFileKey(options.key) : options.key;
      fileDetail = `AES-256-GCM per line${key !== undefined ? `, key id ${fileKeyId(key)}` : ""}${file.oldKeys.length > 0 ? `, ${file.oldKeys.length} retired key(s) kept for reading` : ""}${file.kms !== "" ? `, data key wrapped by a key service (${file.kms.slice(0, file.kms.indexOf(":"))})` : ""}`;
    } catch (err) {
      fileDetail = `AES-256-GCM per line; the key could not be read here: ${(err as Error).message}`;
    }
  }
  rows.push({
    store: "file",
    enabled: file.enabled,
    status: !file.enabled ? "off" : file.encrypt ? "encrypted" : pseudonymized ? "pseudonymized" : "plaintext",
    detail: !file.enabled ? "" : file.encrypt ? fileDetail : `${file.path}${file.redact ? ", credentials redacted" : ""}${pseudonymized ? ", addresses pseudonymized" : ""}`,
  });
  rows.push({ store: "redis", enabled: redis.enabled, status: !redis.enabled ? "off" : "delegated", detail: redis.enabled ? `the Redis server's own encryption${pseudonymized ? "; addresses pseudonymized" : ""}` : "" });
  rows.push({ store: "elastic", enabled: elastic.enabled, status: !elastic.enabled ? "off" : "delegated", detail: elastic.enabled ? `the cluster's own encryption${pseudonymized ? "; addresses pseudonymized" : ""}` : "" });
  rows.push({ store: "postgres", enabled: postgres.enabled, status: !postgres.enabled ? "off" : "delegated", detail: postgres.enabled ? `the database server's own encryption${pseudonymized ? "; addresses pseudonymized" : ""}` : "" });
  const clickhouse = config.store.clickhouse;
  rows.push({ store: "clickhouse", enabled: clickhouse.enabled, status: !clickhouse.enabled ? "off" : "delegated", detail: clickhouse.enabled ? `the server's own encryption${pseudonymized ? "; addresses pseudonymized" : ""}` : "" });
  rows.push({ store: "operator log", enabled: config.oplog.enabled, status: !config.oplog.enabled ? "off" : "plaintext", detail: config.oplog.enabled ? "hash-chained for integrity, not encrypted; holds no captured traffic" : "" });
  return rows;
}

async function liveEvidence(options: ComplianceReportOptions, localHash: string): Promise<LiveEvidence> {
  const url = options.managementUrl!;
  const doFetch = options.fetch ?? fetch;
  const base = url.replace(/\/+$/, "");
  const headers: Record<string, string> = options.apiKey ? { authorization: `Bearer ${options.apiKey}` } : {};
  const timeoutMs = options.timeoutMs ?? 5_000;
  const evidence: LiveEvidence = { url: origin(url), ok: false };
  try {
    const ready = await doFetch(`${base}/ready`, { signal: AbortSignal.timeout(timeoutMs) });
    evidence.ready = ready.ok ? "ready" : `not ready (${ready.status})`;
    const sensor = await doFetch(`${base}/sensor`, { headers, signal: AbortSignal.timeout(timeoutMs) });
    if (!sensor.ok) {
      evidence.error = `GET /sensor answered ${sensor.status}${sensor.status === 401 || sensor.status === 403 ? ": the key needs stats:read" : ""}`;
      return evidence;
    }
    const summary = (await sensor.json()) as { version?: unknown; configHash?: unknown };
    if (typeof summary.version === "string") evidence.version = summary.version;
    if (typeof summary.configHash === "string") {
      evidence.configHash = summary.configHash;
      evidence.matchesConfig = summary.configHash === localHash;
    }
    evidence.ok = true;
  } catch (err) {
    evidence.error = (err as Error).message;
  }
  return evidence;
}

function controls(report: Omit<ComplianceReport, "controls" | "notice">): ComplianceControl[] {
  const enabledStores = report.retention.stores.filter((store) => store.enabled && store.store !== "memory");
  const unbounded = enabledStores.filter((store) => store.retentionSeconds === 0);
  const verification = report.operatorLog.verification;
  const expired = report.keys.management.filter((key) => key.expired).map((key) => key.name);
  const plaintext = report.encryption.inTransit.filter((channel) => channel.transport === "plaintext").map((channel) => channel.channel);
  const atRestPlain = report.encryption.atRest.filter((row) => row.status === "plaintext" && row.store !== "operator log").map((row) => row.store);
  const openDashboard = report.access.dashboard.enabled && report.access.dashboard.authentication.startsWith("none (something");
  const drift = report.live?.matchesConfig === false;
  return [
    {
      id: "retention",
      title: "Retention and disposal of captured data",
      references: { soc2: ["C1.2", "P4.2", "P4.3"], iso27001: ["A.5.33", "A.8.10"] },
      status: unbounded.length > 0 ? "gap" : "evidence",
      section: "retention",
      note: unbounded.length > 0 ? `${unbounded.map((store) => store.store).join(", ")} keep${unbounded.length === 1 ? "s" : ""} records with no age limit` : `${report.retention.sweeps.length} sweep(s) recorded in the period`,
    },
    {
      id: "privacy-requests",
      title: "Data-subject access and erasure requests",
      references: { soc2: ["P5.1", "P4.3"], iso27001: ["A.5.34"] },
      status: "evidence",
      section: "privacy",
      note: `${report.privacy.requests.length} request(s) in the period; addresses are ${report.privacy.pseudonymize ? "pseudonymized" : "kept in clear"}`,
    },
    {
      id: "operator-log",
      title: "Integrity of the administrative audit trail",
      references: { soc2: ["CC7.2", "CC4.1"], iso27001: ["A.8.15", "A.5.28"] },
      status: !report.operatorLog.enabled || verification === undefined || !verification.ok ? "gap" : "evidence",
      section: "operatorLog",
      note: !report.operatorLog.enabled ? "the operator log is off" : verification?.ok ? `chain intact over ${verification.entries} entries` : `chain broken: ${verification?.problem?.reason ?? "not verified"}`,
    },
    {
      id: "key-inventory",
      title: "Inventory and lifecycle of access keys",
      references: { soc2: ["CC6.1", "CC6.2", "CC6.3"], iso27001: ["A.5.17", "A.5.18"] },
      status: expired.length > 0 || report.keys.unnamedApiKeys > 0 ? "gap" : "evidence",
      section: "keys",
      note:
        expired.length > 0
          ? `expired keys still configured: ${expired.join(", ")}`
          : report.keys.unnamedApiKeys > 0
            ? `${report.keys.unnamedApiKeys} unnamed api_keys cannot be attributed in the operator log; use [[management.keys]]`
            : `${report.keys.management.length} named key(s), none expired`,
    },
    {
      id: "access-control",
      title: "Authentication and authorisation of operators",
      references: { soc2: ["CC6.1", "CC6.6"], iso27001: ["A.5.15", "A.8.2", "A.8.5"] },
      status: openDashboard ? "gap" : "evidence",
      section: "access",
      note: openDashboard ? "the dashboard relies on something in front to authenticate; show that as separate evidence" : `dashboard: ${report.access.dashboard.authentication}; MFA ${report.access.dashboard.mfa}`,
    },
    {
      id: "encryption",
      title: "Encryption in transit and at rest",
      references: { soc2: ["CC6.1", "CC6.7"], iso27001: ["A.8.24"] },
      status: plaintext.length > 0 || atRestPlain.length > 0 ? "gap" : "evidence",
      section: "encryption",
      note: plaintext.length > 0 ? `plaintext across a network: ${plaintext.join(", ")}` : atRestPlain.length > 0 ? `stored without encryption: ${atRestPlain.join(", ")}` : `FIPS mode ${report.fips.configured ? "on" : "off"}`,
    },
    {
      id: "configuration",
      title: "Configuration and change management",
      references: { soc2: ["CC8.1"], iso27001: ["A.8.9", "A.8.32"] },
      status: drift ? "gap" : "evidence",
      section: "config",
      note: drift ? "the running service's config hash differs from this file" : `config hash ${report.config.hash.slice(0, 16)}…`,
    },
    {
      id: "supply-chain",
      title: "Software supply chain and vulnerability management",
      references: { soc2: ["CC7.1", "CC9.2"], iso27001: ["A.5.21", "A.8.8"] },
      status: "evidence",
      section: "sbom",
      note: `version ${report.product.version}; SBOM attached to the release, image signed and attested`,
    },
  ];
}

/**
 * Collects the evidence pack. Reads the config and the files it names; with
 * `managementUrl`, also a running service's `/ready` and `/sensor`.
 *
 * @experimental
 */
export async function buildComplianceReport(config: HackerpotConfig, options: ComplianceReportOptions = {}): Promise<ComplianceReport> {
  const now = options.now ?? Date.now();
  const sinceMs = options.since !== undefined ? Date.parse(options.since) : undefined;
  if (sinceMs !== undefined && !Number.isFinite(sinceMs)) throw new Error(`since: "${options.since}" is not an ISO-8601 instant`);
  const hash = configHash(config);

  const oplogFiles = config.oplog.enabled && config.oplog.path !== "" ? [...rotatedOperatorLogs(config.oplog.path), ...(existsSync(config.oplog.path) ? [config.oplog.path] : [])] : [];
  const verification = oplogFiles.length > 0 ? verifyOperatorLog(oplogFiles) : undefined;
  const entries = readEntries(oplogFiles).filter((entry) => sinceMs === undefined || Date.parse(entry.ts) >= sinceMs);

  const sweeps: SweepEvidence[] = entries
    .filter((entry) => entry.action === "retention.sweep")
    .map((entry) => ({
      store: entry.target ?? "",
      at: entry.ts,
      removedHits: Number(entry.detail?.["removedHits"] ?? 0),
      removedScores: Number(entry.detail?.["removedScores"] ?? 0),
      cutoff: String(entry.detail?.["cutoff"] ?? ""),
    }));
  const requests: PrivacyRequestEvidence[] = entries
    .filter((entry) => entry.action.startsWith("privacy."))
    .map((entry) => ({
      at: entry.ts,
      action: entry.action,
      subject: entry.target ?? "",
      actor: entry.actor,
      outcome: entry.outcome,
      ...(typeof entry.detail?.["records"] === "number" ? { records: entry.detail["records"] as number } : {}),
      ...(typeof entry.detail?.["errors"] === "number" ? { errors: entry.detail["errors"] as number } : {}),
    }));
  const counts: Record<string, number> = {};
  for (const request of requests) counts[request.action] = (counts[request.action] ?? 0) + 1;

  let keyId: string | undefined;
  try {
    keyId = buildPseudonymizer(config)?.keyId;
  } catch {
    // A pseudonymisation key that only the environment holds; the report says it is on, without an id.
  }

  const dashboardAccess = dashboardAuthentication(config);
  const m = config.management;
  const partial: Omit<ComplianceReport, "controls" | "notice"> = {
    kind: "hackerpot-compliance-evidence",
    schema: 1,
    generatedAt: new Date(now).toISOString(),
    period: { ...(options.since !== undefined ? { since: new Date(sinceMs!).toISOString() } : {}), until: new Date(now).toISOString() },
    product: { name: "@osqd/hackerpot", version: VERSION, node: process.version },
    config: { source: config.source, hash, sensor: config.sensor.id || "(host name)", ...(config.sensor.site !== "" ? { site: config.sensor.site } : {}) },
    sbom: {
      package: `https://github.com/OSQD-ts/Hackerpot/releases/download/v${VERSION}/hackerpot-${VERSION}.cdx.json`,
      image: `ghcr.io/osqd-ts/hackerpot:${VERSION}`,
      verify: `cosign verify-attestation ghcr.io/osqd-ts/hackerpot:${VERSION} --type cyclonedx --certificate-identity-regexp '^https://github\\.com/OSQD-ts/Hackerpot/\\.github/workflows/(publish|docker)\\.yml@' --certificate-oidc-issuer https://token.actions.githubusercontent.com`,
    },
    retention: { stores: retentionEvidence(config), sweeps, sweepsSource: config.oplog.enabled ? "operator log (retention.sweep)" : "unavailable: the operator log is off" },
    privacy: { pseudonymize: config.privacy.pseudonymize, scope: [...config.privacy.scope], ...(keyId !== undefined ? { keyId } : {}), requests, counts },
    operatorLog: { enabled: config.oplog.enabled, path: config.oplog.path, files: oplogFiles, ...(verification !== undefined ? { verification } : {}) },
    keys: {
      management: keyEvidence(config, now),
      unnamedApiKeys: m.apiKeys.length,
      serviceTokens: Object.keys(config.serviceTokens.tokens).sort(),
      dashboardSources: config.dashboard.sources.map((source) => source.name),
    },
    access: {
      management: {
        enabled: m.enabled,
        bind: `${m.host}:${m.port}`,
        authentication: m.clientCertAuthOnly ? "client certificate" : `API key (${m.keys.length + m.apiKeys.length} configured)`,
        clientCertificates: m.tlsCert === "" ? "not applicable (no TLS)" : m.clientAuth,
      },
      dashboard: { enabled: config.dashboard.enabled, bind: `${config.dashboard.host}:${config.dashboard.port}`, ...dashboardAccess, allowedClients: config.dashboard.allowedClients.length },
      metrics: { enabled: config.metrics.enabled, bind: `${config.metrics.host}:${config.metrics.port}`, allowedClients: config.metrics.allowedClients.length },
    },
    encryption: { atRest: atRest(config), inTransit: inTransit(config) },
    fips: { configured: config.security.fips, active: fipsMode() },
  };
  if (options.managementUrl !== undefined) partial.live = await liveEvidence(options, hash);
  return { ...partial, controls: controls(partial), notice: COMPLIANCE_NOTICE };
}

// ---- rendering ----------------------------------------------------------------------

/** Escapes a value for a Markdown table cell. */
function cell(value: unknown): string {
  return String(value ?? "").replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function table(headers: string[], rows: unknown[][]): string {
  if (rows.length === 0) return "_None._\n";
  return `| ${headers.join(" | ")} |\n| ${headers.map(() => "---").join(" | ")} |\n${rows.map((row) => `| ${row.map(cell).join(" | ")} |`).join("\n")}\n`;
}

/**
 * The pack as Markdown, for attaching to an audit request or a ticket.
 *
 * @experimental
 */
export function renderComplianceMarkdown(report: ComplianceReport): string {
  const v = report.operatorLog.verification;
  const out: string[] = [];
  out.push(`# hackerpot compliance evidence\n`);
  out.push(`> ${report.notice}\n`);
  out.push(
    table(
      ["Field", "Value"],
      [
        ["Generated", report.generatedAt],
        ["Period", `${report.period.since ?? "all records"} to ${report.period.until}`],
        ["Version", `${report.product.name} ${report.product.version} on Node ${report.product.node}`],
        ["Config", report.config.source],
        ["Config hash", report.config.hash],
        ["Sensor", `${report.config.sensor}${report.config.site !== undefined ? ` (${report.config.site})` : ""}`],
        ["FIPS mode", `${report.fips.configured ? "configured" : "off"}${report.fips.active ? ", active in this process" : ""}`],
      ],
    ),
  );
  out.push(`## Control mapping\n`);
  out.push(table(["Control", "SOC 2", "ISO 27001", "Status", "Note"], report.controls.map((c) => [c.title, c.references.soc2.join(", "), c.references.iso27001.join(", "), c.status, c.note])));
  out.push(`## Retention\n`);
  out.push(table(["Store", "Enabled", "Policy"], report.retention.stores.map((s) => [s.store, s.enabled ? "yes" : "no", s.policy])));
  out.push(`Sweeps (${report.retention.sweepsSource}):\n`);
  out.push(table(["When", "Store", "Hits removed", "Scores removed", "Cutoff"], report.retention.sweeps.slice(-50).map((s) => [s.at, s.store, s.removedHits, s.removedScores, s.cutoff])));
  out.push(`## Privacy\n`);
  out.push(`Pseudonymisation: ${report.privacy.pseudonymize ? `on (${report.privacy.scope.join(" + ")})${report.privacy.keyId !== undefined ? `, key id ${report.privacy.keyId}` : ""}` : "off"}.\n`);
  out.push(table(["When", "Request", "Subject", "By", "Outcome", "Records"], report.privacy.requests.map((r) => [r.at, r.action, r.subject, r.actor, r.outcome, r.records ?? ""])));
  out.push(`## Operator log\n`);
  out.push(
    !report.operatorLog.enabled
      ? "The operator log is off.\n"
      : table(
          ["Field", "Value"],
          [
            ["Files", report.operatorLog.files.join(", ") || "(none written yet)"],
            ["Chain", v === undefined ? "not verified" : v.ok ? "intact" : `BROKEN at ${v.problem?.file} line ${v.problem?.line}: ${v.problem?.reason}`],
            ["Entries", v?.entries ?? 0],
            ["Head hash", v?.head ?? ""],
            ["Anchor", v?.anchor ?? ""],
          ],
        ),
  );
  out.push(`## Keys\n`);
  out.push(table(["Name", "Scopes", "Expires", "Expired", "Stored as"], report.keys.management.map((k) => [k.name, k.scopes.join(" "), k.expires ?? "never", k.expired ? "yes" : "no", k.stored])));
  out.push(`Unnamed api_keys: ${report.keys.unnamedApiKeys}. Service tokens: ${report.keys.serviceTokens.join(", ") || "none"}. Dashboard sources: ${report.keys.dashboardSources.join(", ") || "none"}.\n`);
  out.push(`## Access\n`);
  const a = report.access;
  out.push(
    table(
      ["Surface", "Enabled", "Bind", "Authentication", "Detail"],
      [
        ["Management API", a.management.enabled ? "yes" : "no", a.management.bind, a.management.authentication, `client certificates: ${a.management.clientCertificates}`],
        ["Dashboard", a.dashboard.enabled ? "yes" : "no", a.dashboard.bind, a.dashboard.authentication, `roles: ${a.dashboard.roles}; MFA: ${a.dashboard.mfa}; allowed clients: ${a.dashboard.allowedClients || "any"}`],
        ["Metrics", a.metrics.enabled ? "yes" : "no", a.metrics.bind, "none (no captured data)", `allowed clients: ${a.metrics.allowedClients || "any"}`],
      ],
    ),
  );
  out.push(`## Encryption\n`);
  out.push(table(["At rest", "Enabled", "Status", "Detail"], report.encryption.atRest.map((r) => [r.store, r.enabled ? "yes" : "no", r.status, r.detail])));
  out.push(table(["In transit", "Enabled", "Transport", "Detail"], report.encryption.inTransit.map((c) => [c.channel, c.enabled ? "yes" : "no", c.transport, c.detail])));
  if (report.live !== undefined) {
    const l = report.live;
    out.push(`## Running service\n`);
    out.push(
      table(
        ["Field", "Value"],
        [
          ["URL", l.url],
          ["Reachable", l.ok ? "yes" : `no${l.error !== undefined ? `: ${l.error}` : ""}`],
          ["Ready", l.ready ?? ""],
          ["Version", l.version ?? ""],
          ["Config hash", l.configHash ?? ""],
          ["Matches this config", l.matchesConfig === undefined ? "unknown" : l.matchesConfig ? "yes" : "NO"],
        ],
      ),
    );
  }
  out.push(`## Software bill of materials\n`);
  out.push(`Package SBOM: ${report.sbom.package}\n\nImage: ${report.sbom.image}, verify with:\n\n\`\`\`\n${report.sbom.verify}\n\`\`\`\n`);
  out.push(`---\n\n${report.notice}\n`);
  return out.join("\n");
}

const HTML_ESCAPES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

function escapeHtml(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => HTML_ESCAPES[ch]!);
}

/**
 * The pack as one self-contained HTML page: no script, no external resource, every value
 * escaped. Rendered from the Markdown's structure rather than by a Markdown library, because
 * the package takes no runtime dependency for a report.
 *
 * @experimental
 */
export function renderComplianceHtml(report: ComplianceReport): string {
  const lines = renderComplianceMarkdown(report).split("\n");
  const body: string[] = [];
  let inTable = false;
  let inCode = false;
  let header = true;
  for (const line of lines) {
    if (line.startsWith("```")) {
      body.push(inCode ? "</code></pre>" : "<pre><code>");
      inCode = !inCode;
      continue;
    }
    if (inCode) {
      body.push(escapeHtml(line));
      continue;
    }
    if (line.startsWith("| ")) {
      const cells = line
        .slice(2, -2)
        .split(/(?<!\\) \| /)
        .map((text) => text.replace(/\\\|/g, "|").replace(/\\\\/g, "\\"));
      if (cells.every((text) => text === "---")) continue;
      if (!inTable) {
        body.push("<table>");
        inTable = true;
        header = true;
      }
      const tag = header ? "th" : "td";
      body.push(`<tr>${cells.map((text) => `<${tag}>${escapeHtml(text)}</${tag}>`).join("")}</tr>`);
      header = false;
      continue;
    }
    if (inTable) {
      body.push("</table>");
      inTable = false;
    }
    if (line.startsWith("# ")) body.push(`<h1>${escapeHtml(line.slice(2))}</h1>`);
    else if (line.startsWith("## ")) body.push(`<h2>${escapeHtml(line.slice(3))}</h2>`);
    else if (line.startsWith("> ")) body.push(`<p class="notice">${escapeHtml(line.slice(2))}</p>`);
    else if (line === "---") body.push("<hr>");
    else if (line.trim() !== "") body.push(`<p>${escapeHtml(line.replace(/^_(.*)_$/, "$1"))}</p>`);
  }
  if (inTable) body.push("</table>");
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>hackerpot compliance evidence ${escapeHtml(report.generatedAt)}</title>
<style>
body { font: 14px/1.5 system-ui, sans-serif; max-width: 72rem; margin: 2rem auto; padding: 0 1rem; color: #1b1b1b; }
table { border-collapse: collapse; margin: 0.5rem 0 1.5rem; width: 100%; }
th, td { border: 1px solid #ccc; padding: 0.3rem 0.5rem; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
th { background: #f2f2f2; }
.notice { border-left: 4px solid #b26b00; padding: 0.5rem 0.75rem; background: #fff6e5; }
pre { background: #f6f6f6; padding: 0.75rem; overflow-x: auto; }
</style>
</head>
<body>
${body.join("\n")}
</body>
</html>
`;
}
