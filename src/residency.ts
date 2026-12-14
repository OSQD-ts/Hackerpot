/**
 * Data residency: which configured endpoints would receive data outside the declared region.
 *
 * `[residency] region = "eu"` makes startup refuse a configuration that sends captured data, or
 * the keys that protect it, to an endpoint not declared in that region. Every place this
 * process sends data to is listed (stores, SIEM sinks, webhooks, paging, reputation lookups, the
 * key service and the secret providers in use), each endpoint's host is classified, and any host
 * that is not in the region is a config error naming the key, unless the section is listed in
 * `exceptions`, which turns the refusal into a warning the operator chose.
 *
 * A host is in a region because the operator said so (`hosts`, `allowed_hosts`), because its
 * name says so (`kms.eu-central-1.amazonaws.com`, `cloudkms.europe-west3.rep.googleapis.com`,
 * `api.eu.opsgenie.com`), or because it is a loopback or private address (`private_is_local`),
 * which is the operator's own network. Anything else is "not declared" and refused: a global
 * name such as `cloudkms.googleapis.com` or `acme.atlassian.net` says nothing about where the
 * service keeps data, so it has to be declared by someone who checked.
 *
 * What this is not: proof. It reads configuration. It cannot see where a SaaS replicates data,
 * where a DNS name resolves today, or what a private address routes to; docs/operations/
 * residency.md says so. It is a guard against the configuration drifting out of what was
 * agreed, which is the failure that actually happens: a webhook to a US-hosted chat tool added
 * on a Friday, a reputation lookup turned on in a region that forbids it.
 */
import net from "node:net";
import type { HackerpotConfig } from "./config/schema.js";
import { ConfigError } from "./config/reader.js";
import { findSecretSites } from "./config/secret-sites.js";
import { parseKmsReference } from "./secrets/kms.js";
import { isSecretReference, parseSecretReference, referencesOf, type SecretReference } from "./secrets/refs.js";
import { chronicleEndpoint } from "./notify/chronicle.js";

/**
 * `[residency]`.
 * @experimental
 */
export interface ResidencyConfig {
  /** The region data must stay in: `eu`, `uk`, `ch`, `us`, `ca`, `au`, `jp`… Empty turns the check off. */
  region: string;
  /** Hosts, or suffixes with a leading dot, declared to be in `region`. */
  allowedHosts: string[];
  /** Host or `.suffix` → region, for endpoints in a named region (any region, not only this one). */
  hosts: Record<string, string>;
  /** Sections allowed to send outside the region on purpose (`reputation.abuseipdb`, `pagerduty`…): warned about, not refused. */
  exceptions: string[];
  /** Tenant → region, replacing `region` on a sensor whose `[sensor] tenant` is listed. */
  tenantRegions: Record<string, string>;
  /** Loopback, private and link-local addresses count as in the region. Default true. */
  privateIsLocal: boolean;
}

/** @experimental */
export function defaultResidencyConfig(): ResidencyConfig {
  return { region: "", allowedHosts: [], hosts: {}, exceptions: [], tenantRegions: {}, privateIsLocal: true };
}

/**
 * The sections an endpoint can belong to, which is what `exceptions` names.
 * @experimental
 */
export const RESIDENCY_SECTIONS = [
  "store.redis",
  "store.elastic",
  "store.postgres",
  "store.clickhouse",
  "store.file.kms",
  "syslog",
  "splunk",
  "kafka",
  "sentinel",
  "chronicle",
  "otel",
  "webhooks",
  "management.webhooks",
  "pagerduty",
  "opsgenie",
  "servicenow",
  "jira",
  "reputation.abuseipdb",
  "reputation.greynoise",
  "blockpush.cloudflare",
  "blockpush.aws",
  "blockpush.azure",
  "archive.s3",
  "archive.gcs",
  "archive.azure",
  "secrets.vault",
  "secrets.aws",
  "secrets.gcp",
  "secrets.azure",
] as const;

/** Region names: short lower-case words. */
export const REGION_NAME = /^[a-z]{2,12}$/;

/**
 * One place data is sent, and what the check made of it.
 * @experimental
 */
export interface ResidencyEndpoint {
  /** The section, as `exceptions` names it. */
  section: string;
  /** The config key holding the endpoint. */
  key: string;
  host: string;
  /** The region the host is in, `local` for the operator's own network, or undefined when nothing says. */
  region: string | undefined;
  /** How the region was decided: `declared`, `allowed_hosts`, `host name`, `private address`, `key location`, or `unknown`. */
  basis: string;
  /** In the region (or local). */
  ok: boolean;
  /** Out of the region but listed in `exceptions`. */
  excepted: boolean;
  /** A known fact about the service, such as "AbuseIPDB serves from the US only". */
  note?: string;
}

/** @experimental */
export interface ResidencyReport {
  /** The region checked against; empty when the check is off. */
  region: string;
  endpoints: ResidencyEndpoint[];
  /** One sentence per refused endpoint. */
  problems: string[];
  /** One sentence per excepted endpoint, and per reference whose value was not known yet. */
  warnings: string[];
}

// --- what a host name says ---------------------------------------------------------------

/** The residency region of an AWS region name. London and Zurich are not the EU. */
export function awsRegionFamily(region: string): string | undefined {
  if (region === "eu-west-2") return "uk";
  if (region === "eu-central-2") return "ch";
  if (region.startsWith("eu-")) return "eu";
  if (region.startsWith("us-")) return "us";
  if (region.startsWith("ca-")) return "ca";
  if (region === "ap-southeast-2" || region === "ap-southeast-4") return "au";
  if (region === "ap-northeast-1" || region === "ap-northeast-3") return "jp";
  if (region === "ap-southeast-1") return "sg";
  if (region.startsWith("ap-south-")) return "in";
  if (region.startsWith("sa-")) return "br";
  if (region.startsWith("il-")) return "il";
  return undefined;
}

/** The residency region of a Google Cloud location. London and Zurich are not the EU. */
export function gcpLocationFamily(location: string): string | undefined {
  if (location === "europe-west2") return "uk";
  if (location === "europe-west6") return "ch";
  if (location === "europe" || location === "eu" || location.startsWith("europe-")) return "eu";
  if (location === "us" || location.startsWith("us-")) return "us";
  if (location.startsWith("northamerica-northeast")) return "ca";
  if (location.startsWith("australia-")) return "au";
  if (location === "asia-northeast1" || location === "asia-northeast2") return "jp";
  if (location === "asia-southeast1") return "sg";
  if (location.startsWith("asia-south")) return "in";
  return undefined;
}

const AZURE_EU = new Set(["westeurope", "northeurope", "francecentral", "francesouth", "germanywestcentral", "germanynorth", "swedencentral", "swedensouth", "polandcentral", "italynorth", "spaincentral", "norwayeast"]);

/** The residency region of an Azure region name. Norway is listed with the EU as EEA. */
export function azureRegionFamily(region: string): string | undefined {
  if (AZURE_EU.has(region)) return "eu";
  if (region === "uksouth" || region === "ukwest") return "uk";
  if (region.startsWith("switzerland")) return "ch";
  if (region.startsWith("canada")) return "ca";
  if (region.startsWith("australia")) return "au";
  if (region.startsWith("japan")) return "jp";
  if (/^(?:east|west|central|northcentral|southcentral|westcentral)us\d?$/.test(region)) return "us";
  return undefined;
}

/** Services whose region is in their host name, and services known to serve from one region only. */
function regionFromHostName(host: string): { region: string; note?: string } | undefined {
  // `<region>.rds.amazonaws.com` too: an RDS or Aurora endpoint names its region before `rds`.
  const aws = /(?:^|\.)([a-z]{2}(?:-[a-z]+)+-\d)\.(?:vpce\.|rds\.)?amazonaws\.com(?:\.cn)?$/.exec(host);
  if (aws) {
    const region = awsRegionFamily(aws[1]!);
    return region !== undefined ? { region } : undefined;
  }
  const gcp = /(?:^|\.)([a-z]+(?:-[a-z]+\d*)?)\.rep\.googleapis\.com$/.exec(host);
  if (gcp) {
    const region = gcpLocationFamily(gcp[1]!);
    return region !== undefined ? { region } : undefined;
  }
  const elastic = /\.([a-z0-9-]+)\.(aws|gcp|azure)\.(?:found\.io|cloud\.es\.io|elastic-cloud\.com)$/.exec(host);
  if (elastic) {
    const name = elastic[1]!;
    const region = elastic[2] === "aws" ? awsRegionFamily(name) : elastic[2] === "gcp" ? gcpLocationFamily(name) : azureRegionFamily(name);
    return region !== undefined ? { region } : undefined;
  }
  // ClickHouse Cloud: <service>.<region>.<aws|gcp|azure>.clickhouse.cloud
  const clickhouse = /\.([a-z0-9-]+)\.(aws|gcp|azure)\.clickhouse\.cloud$/.exec(host);
  if (clickhouse) {
    const name = clickhouse[1]!;
    const region = clickhouse[2] === "aws" ? awsRegionFamily(name) : clickhouse[2] === "gcp" ? gcpLocationFamily(name) : azureRegionFamily(name);
    return region !== undefined ? { region } : undefined;
  }
  // Azure Monitor's data collection endpoints name their region: <dce>.<region>-1.ingest.monitor.azure.com.
  const dce = /\.([a-z]+\d?)-\d+\.ingest\.monitor\.azure\.com$/.exec(host);
  if (dce) {
    const region = azureRegionFamily(dce[1]!);
    return region !== undefined ? { region } : undefined;
  }
  // Google SecOps ingestion: <location>-malachiteingestion-pa.googleapis.com, the bare host being the US.
  const chronicle = /^(?:([a-z]+(?:-[a-z]+\d+)?)-)?malachiteingestion-pa\.googleapis\.com$/.exec(host);
  if (chronicle) {
    if (chronicle[1] === undefined) return { region: "us", note: "Google SecOps' unprefixed ingestion host is its US region; other regions use <region>-malachiteingestion-pa" };
    const region = gcpLocationFamily(chronicle[1]);
    return region !== undefined ? { region } : undefined;
  }
  if (host === "api.eu.opsgenie.com" || host === "events.eu.pagerduty.com") return { region: "eu" };
  if (host === "api.opsgenie.com") return { region: "us", note: "Opsgenie's default API is its US instance; EU accounts use region = \"eu\"" };
  if (host === "events.pagerduty.com") return { region: "us", note: "PagerDuty's default Events API is its US service region; EU accounts use events.eu.pagerduty.com" };
  if (host === "api.abuseipdb.com") return { region: "us", note: "AbuseIPDB serves lookups from the US only; each lookup sends the address" };
  if (host === "api.greynoise.io") return { region: "us", note: "GreyNoise serves lookups from the US only; each lookup sends the address" };
  return undefined;
}

function isLocalHost(host: string): boolean {
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  const bare = host.replace(/^\[|\]$/g, "");
  const version = net.isIP(bare);
  if (version === 4) {
    const [a, b] = bare.split(".").map(Number) as [number, number];
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }
  if (version === 6) {
    const lower = bare.toLowerCase();
    return lower === "::1" || lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("fe8") || lower.startsWith("fe9") || lower.startsWith("fea") || lower.startsWith("feb");
  }
  return false;
}

/** True when `host` is `entry` or under it. A leading dot on the entry is optional. */
function hostMatches(host: string, entry: string): boolean {
  const bare = entry.replace(/^\./, "").toLowerCase();
  return host === bare || host.endsWith(`.${bare}`);
}

/**
 * Where a host is, by the rules in the module comment, most specific first: a declaration wins
 * over what a name says, so an operator can correct a built-in rule.
 * @experimental
 */
export function classifyHost(host: string, residency: ResidencyConfig, region: string): { region: string | undefined; basis: string; note?: string } {
  const name = host.toLowerCase();
  let best: { entry: string; region: string } | undefined;
  for (const [entry, value] of Object.entries(residency.hosts)) {
    if (hostMatches(name, entry) && (best === undefined || entry.replace(/^\./, "").length > best.entry.length)) best = { entry: entry.replace(/^\./, ""), region: value };
  }
  if (best) return { region: best.region, basis: "declared" };
  if (residency.allowedHosts.some((entry) => hostMatches(name, entry))) return { region, basis: "allowed_hosts" };
  if (residency.privateIsLocal && isLocalHost(name)) return { region: "local", basis: "private address" };
  const known = regionFromHostName(name);
  if (known) return { region: known.region, basis: "host name", ...(known.note !== undefined ? { note: known.note } : {}) };
  return { region: undefined, basis: "unknown" };
}

// --- where this config sends data --------------------------------------------------------

interface Target {
  section: string;
  key: string;
  /** A URL, `host:port`, or a bare host. */
  address: string;
  /** For a key service: the key's own location, checked as well as the endpoint. */
  keyRegion?: { region: string | undefined; what: string };
}

function hostOf(address: string): string | undefined {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(address)) {
    try {
      return new URL(address).hostname.replace(/^\[|\]$/g, "").toLowerCase() || undefined;
    } catch {
      return undefined;
    }
  }
  const bracketed = /^\[([0-9a-f:]+)\](?::\d+)?$/i.exec(address);
  if (bracketed) return bracketed[1]!.toLowerCase();
  if (net.isIP(address) === 6) return address.toLowerCase();
  return address.replace(/:\d+$/, "").toLowerCase() || undefined;
}

/** The secret references a config uses: from the config as written, or remembered by a resolved one. */
function referencesIn(config: HackerpotConfig): SecretReference[] {
  const raws = new Set<string>();
  try {
    for (const site of findSecretSites(config, config.source)) if (site.reference) raws.add(site.raw);
  } catch {
    // A malformed reference is reported by loadConfig itself.
  }
  for (const raw of referencesOf(config)?.values() ?? []) if (isSecretReference(raw)) raws.add(raw);
  const out: SecretReference[] = [];
  for (const raw of raws) {
    try {
      const ref = parseSecretReference(raw);
      if (ref) out.push(ref);
    } catch {
      // As above.
    }
  }
  return out;
}

function targets(config: HackerpotConfig): Target[] {
  const out: Target[] = [];
  const add = (section: string, key: string, address: string, keyRegion?: Target["keyRegion"]): void => {
    if (address !== "") out.push({ section, key, address, ...(keyRegion ? { keyRegion } : {}) });
  };
  const { store } = config;
  if (store.redis.enabled) add("store.redis", "store.redis.url", store.redis.url);
  if (store.elastic.enabled) add("store.elastic", "store.elastic.node", store.elastic.node);
  if (store.postgres.enabled) add("store.postgres", "store.postgres.url", store.postgres.url);
  if (store.clickhouse.enabled) add("store.clickhouse", "store.clickhouse.url", store.clickhouse.url);
  if (config.syslog.enabled) add("syslog", "syslog.host", config.syslog.host);
  if (config.splunk.enabled) add("splunk", "splunk.url", config.splunk.url);
  if (config.kafka.enabled) config.kafka.brokers.forEach((broker, i) => add("kafka", `kafka.brokers[${i}]`, broker));
  if (config.sentinel.enabled) add("sentinel", "sentinel.endpoint", config.sentinel.endpoint);
  if (config.chronicle.enabled) add("chronicle", config.chronicle.endpoint !== "" ? "chronicle.endpoint" : "chronicle.region", config.chronicle.endpoint !== "" ? config.chronicle.endpoint : chronicleEndpoint(config.chronicle.region));
  if (config.otel.enabled) add("otel", "otel.endpoint", config.otel.endpoint);
  config.webhooks.forEach((hook, i) => add("webhooks", `webhooks[${i}].url`, hook.url));
  if (config.management.enabled) config.management.webhooks.forEach((hook, i) => add("management.webhooks", `management.webhooks[${i}].url`, hook.url));
  if (config.pagerduty.enabled) add("pagerduty", "pagerduty.url", config.pagerduty.url);
  if (config.opsgenie.enabled) add("opsgenie", config.opsgenie.url !== "" ? "opsgenie.url" : "opsgenie.region", config.opsgenie.url !== "" ? config.opsgenie.url : config.opsgenie.region === "eu" ? "https://api.eu.opsgenie.com" : "https://api.opsgenie.com");
  if (config.servicenow.enabled) {
    const instance = config.servicenow.instance;
    add("servicenow", "servicenow.instance", /^https?:\/\//i.test(instance) ? instance : instance !== "" ? `https://${instance}.service-now.com` : "");
  }
  if (config.jira.enabled) add("jira", "jira.base_url", config.jira.baseUrl);
  // Ticket sync sends case titles and comments to its own Jira and ServiceNow, counted under those sections.
  const sync = config.cases.sync;
  if (config.cases.enabled && sync.enabled) {
    if (sync.jira.enabled) add("jira", "cases.sync.jira.base_url", sync.jira.baseUrl);
    if (sync.servicenow.enabled) {
      const instance = sync.servicenow.instance;
      add("servicenow", "cases.sync.servicenow.instance", /^https?:\/\//i.test(instance) ? instance : instance !== "" ? `https://${instance}.service-now.com` : "");
    }
  }
  if (config.reputation.enabled) {
    if (config.reputation.abuseipdb.enabled) add("reputation.abuseipdb", "reputation.abuseipdb", "https://api.abuseipdb.com");
    if (config.reputation.greynoise.enabled) add("reputation.greynoise", "reputation.greynoise", "https://api.greynoise.io");
  }
  // Block push sends attacking addresses to the operator's own edge provider. The EDL connector
  // serves them from the management listener and sends nothing.
  if (config.blockpush.enabled) {
    const bp = config.blockpush;
    if (bp.cloudflare.enabled) add("blockpush.cloudflare", "blockpush.cloudflare.endpoint", bp.cloudflare.endpoint);
    if (bp.aws.enabled) {
      const region = bp.aws.scope === "CLOUDFRONT" ? "us-east-1" : bp.aws.region || config.secrets.aws.region;
      add("blockpush.aws", bp.aws.endpoint !== "" ? "blockpush.aws.endpoint" : "blockpush.aws.region", bp.aws.endpoint || (region !== "" ? `https://wafv2.${region}.amazonaws.com` : ""));
    }
    if (bp.azure.enabled) add("blockpush.azure", "blockpush.azure.endpoint", bp.azure.endpoint);
  }
  // The archive tier stores every rolled segment in the bucket: the bucket's endpoint is where
  // the evidence lives. AWS names the bucket's region in the host; the others are declared.
  if (config.archive.enabled) {
    const ar = config.archive;
    if (ar.provider === "s3") {
      const region = ar.s3.region || config.secrets.aws.region;
      add("archive.s3", ar.s3.endpoint !== "" ? "archive.s3.endpoint" : "archive.s3.region", ar.s3.endpoint || (region !== "" ? `https://s3.${region}.amazonaws.com` : ""));
    } else if (ar.provider === "gcs") {
      add("archive.gcs", "archive.gcs.endpoint", ar.gcs.endpoint);
    } else {
      add("archive.azure", ar.azure.endpoint !== "" ? "archive.azure.endpoint" : "archive.azure.account", ar.azure.endpoint || (ar.azure.account !== "" ? `https://${ar.azure.account}.blob.core.windows.net` : ""));
    }
  }

  // The key service: the endpoint the wrap and unwrap calls go to, and where the key itself is.
  const secrets = config.secrets;
  const awsRegion = secrets.aws.region;
  if (store.file.kms !== "") {
    try {
      const ref = parseKmsReference(store.file.kms);
      if (ref.scheme === "aws-kms") {
        const region = ref.region || awsRegion;
        add("store.file.kms", "secrets.aws.kms_endpoint", secrets.aws.kmsEndpoint || (region !== "" ? `https://kms.${region}.amazonaws.com` : ""), { region: region !== "" ? awsRegionFamily(region) : undefined, what: `the AWS KMS key's region ${region || "(not set)"}` });
      } else if (ref.scheme === "gcp-kms") {
        add("store.file.kms", "secrets.gcp.kms_endpoint", secrets.gcp.kmsEndpoint, { region: gcpLocationFamily(ref.location), what: `the Cloud KMS key's location ${ref.location}` });
      } else if (ref.scheme === "azure-kv-key") {
        add("store.file.kms", "store.file.kms", secrets.azure.endpoint !== "" ? secrets.azure.endpoint.replace("{vault}", ref.vault) : `https://${ref.vault}.${secrets.azure.vaultSuffix}`);
      } else {
        add("store.file.kms", "secrets.vault.address", secrets.vault.address);
      }
    } catch {
      // Refused by the schema already.
    }
  }

  // Secret providers, only those a reference actually uses: a provider receives no data, but
  // it is asked for the keys that protect it, and its location is part of the agreement.
  const refs = referencesIn(config);
  if (refs.some((ref) => ref.scheme === "vault")) add("secrets.vault", "secrets.vault.address", secrets.vault.address);
  const awsRefs = refs.filter((ref): ref is Extract<SecretReference, { scheme: "aws-sm" }> => ref.scheme === "aws-sm");
  for (const region of new Set(awsRefs.map((ref) => /^arn:[^:]+:secretsmanager:([a-z0-9-]+):/.exec(ref.secretId)?.[1] ?? awsRegion))) {
    add("secrets.aws", "secrets.aws.endpoint", secrets.aws.endpoint || (region !== "" ? `https://secretsmanager.${region}.amazonaws.com` : ""));
  }
  if (refs.some((ref) => ref.scheme === "gcp-sm")) add("secrets.gcp", "secrets.gcp.endpoint", secrets.gcp.endpoint);
  for (const vault of new Set(refs.flatMap((ref) => (ref.scheme === "azure-kv" ? [ref.vault] : [])))) {
    add("secrets.azure", "secrets.azure.endpoint", secrets.azure.endpoint !== "" ? secrets.azure.endpoint.replace("{vault}", vault) : `https://${vault}.${secrets.azure.vaultSuffix}`);
  }
  return out;
}

/**
 * The region this sensor is held to: its tenant's, when `tenant_regions` names it, else `region`.
 * @experimental
 */
export function effectiveRegion(config: HackerpotConfig): string {
  const residency = config.residency;
  const tenant = config.sensor.tenant;
  return (tenant !== "" ? residency.tenantRegions[tenant] : undefined) ?? residency.region;
}

/**
 * Every endpoint this config sends to, classified against the effective region. With the check
 * off (no region) the endpoints are still listed and classified, against nothing.
 * @experimental
 */
export function residencyReport(config: HackerpotConfig): ResidencyReport {
  const residency = config.residency;
  const region = effectiveRegion(config);
  const report: ResidencyReport = { region, endpoints: [], problems: [], warnings: [] };
  for (const target of targets(config)) {
    if (isSecretReference(target.address)) {
      // Not known until the reference is read; checked again on the resolved config.
      if (region !== "") report.warnings.push(`[${target.key}] is a secret reference; its host is checked once it is resolved`);
      continue;
    }
    const host = hostOf(target.address);
    if (host === undefined) continue;
    const found = classifyHost(host, residency, region);
    let ok = region === "" || found.region === region || found.region === "local";
    let basis = found.basis;
    let regionOf = found.region;
    // A key service's key has a location of its own: an EU endpoint in front of a US key is not EU.
    if (ok && region !== "" && target.keyRegion && target.keyRegion.region !== region && found.basis !== "declared") {
      ok = false;
      basis = "key location";
      regionOf = target.keyRegion.region;
    }
    const excepted = !ok && residency.exceptions.includes(target.section);
    const entry: ResidencyEndpoint = { section: target.section, key: target.key, host, region: regionOf, basis, ok, excepted, ...(found.note !== undefined ? { note: found.note } : {}) };
    report.endpoints.push(entry);
    if (ok) continue;
    const where = basis === "key location" ? `${target.keyRegion!.what}, which is ${regionOf === undefined ? "in no known region" : `in region ${regionOf}`}` : regionOf === undefined ? `${host}, which is not declared in any region` : `${host}, which is in region ${regionOf}`;
    const sentence = `[${target.key}] sends to ${where}, not ${region}${found.note !== undefined ? ` (${found.note})` : ""}`;
    if (excepted) report.warnings.push(`${sentence}; allowed by [residency] exceptions`);
    else report.problems.push(sentence);
  }
  return report;
}

/**
 * Throws a `ConfigError` listing every endpoint outside the effective region, and returns the
 * warnings. Does nothing without `[residency] region` (or a tenant region).
 * @experimental
 */
export function enforceResidency(config: HackerpotConfig): string[] {
  if (effectiveRegion(config) === "") return [];
  const report = residencyReport(config);
  if (report.problems.length > 0) {
    throw new ConfigError(
      `${config.source}: [residency] region is "${report.region}" but ${report.problems.length === 1 ? "one endpoint is" : `${report.problems.length} endpoints are`} outside it: ${report.problems.join("; ")}. Declare a host that is in the region with [residency] hosts or allowed_hosts, or list the section in [residency] exceptions to send there on purpose (docs/operations/residency.md)`,
    );
  }
  return report.warnings;
}
