import type { Section } from "./reader.js";
import type { HackerpotConfig } from "./schema.js";

/**
 * `[archive]` and `[holds]`: the object-storage tier for the file store's rolled segments, and
 * legal holds over captured hits. Parsed here rather than in `schema.ts`, as `[blockpush]` is, so
 * each section, its cross-checks and its builder are read in one place.
 */

/** @experimental */
export interface ArchiveS3Config {
  bucket: string;
  /** Empty: `[secrets.aws] region`, then AWS_REGION. */
  region: string;
  /** A MinIO or other S3-compatible URL. Empty: AWS. */
  endpoint: string;
  pathStyle: boolean;
  /** Empty: the `[secrets.aws]` credential chain (environment, web identity, instance role). */
  accessKeyId: string;
  secretAccessKey: string;
}

/** @experimental */
export interface ArchiveGcsConfig {
  bucket: string;
  endpoint: string;
}

/** @experimental */
export interface ArchiveAzureConfig {
  account: string;
  container: string;
  endpoint: string;
  accountKey: string;
  sasToken: string;
}

/** @experimental */
export interface ArchiveConfig {
  enabled: boolean;
  provider: "s3" | "gcs" | "azure";
  prefix: string;
  /** PEM private key (Ed25519, ECDSA P-256 or P-384) manifests are signed with. A secret reference is best. */
  signingKey: string;
  /** PEM public keys `archive verify` also trusts: keys used before a rotation. The signing key's own public half is always trusted. */
  verifyKeys: string[];
  /** Empty: `<[store.file] path>.archive.json`. */
  statePath: string;
  maxQueue: number;
  maxAttempts: number;
  retryBaseMs: number;
  scanIntervalSeconds: number;
  maxPendingSegments: number;
  deleteLocal: boolean;
  /** Delete objects this long after they were stored, unless a hold covers them. 0: never. */
  expireAfterSeconds: number;
  objectLegalHold: boolean;
  timeoutMs: number;
  maxObjectBytes: number;
  caFile: string;
  writeOnce: { enabled: boolean; mode: "governance" | "compliance"; retainSeconds: number };
  s3: ArchiveS3Config;
  gcs: ArchiveGcsConfig;
  azure: ArchiveAzureConfig;
}

/** @experimental */
export interface HoldsConfig {
  enabled: boolean;
  path: string;
}

/** Largest object the tier reads back: a segment rolls at 128 MB by default and compresses well. */
const MAX_OBJECT_BYTES_CEILING = 4 * 1024 * 1024 * 1024;

const httpUrl = (section: Section, key: string, value: string): string => {
  if (value !== "" && !/^https?:\/\/[^/\s]+/i.test(value)) section.fail(key, `must be an http(s) URL, got "${value}"`);
  return value;
};

/**
 * `[archive]` and its provider sections.
 * @experimental
 */
export function parseArchive(section: Section): ArchiveConfig {
  const s3s = section.section("s3");
  const s3: ArchiveS3Config = {
    bucket: s3s.string("bucket", ""),
    region: s3s.string("region", ""),
    endpoint: httpUrl(s3s, "endpoint", s3s.string("endpoint", "")),
    pathStyle: s3s.boolean("path_style", false),
    accessKeyId: s3s.string("access_key_id", ""),
    secretAccessKey: s3s.string("secret_access_key", ""),
  };
  if ((s3.accessKeyId === "") !== (s3.secretAccessKey === "")) s3s.fail(s3.accessKeyId === "" ? "access_key_id" : "secret_access_key", "is required with the other; leave both empty for the [secrets.aws] credential chain");
  s3s.done();
  const gs = section.section("gcs");
  const gcs: ArchiveGcsConfig = { bucket: gs.string("bucket", ""), endpoint: httpUrl(gs, "endpoint", gs.string("endpoint", "https://storage.googleapis.com")) };
  gs.done();
  const az = section.section("azure");
  const azure: ArchiveAzureConfig = {
    account: az.string("account", ""),
    container: az.string("container", ""),
    endpoint: httpUrl(az, "endpoint", az.string("endpoint", "")),
    accountKey: az.string("account_key", ""),
    sasToken: az.string("sas_token", ""),
  };
  az.done();
  const wo = section.section("write_once");
  const writeOnce = { enabled: wo.boolean("enabled", false), mode: wo.enum("mode", ["governance", "compliance"] as const, "governance"), retainSeconds: wo.duration("retain", 0) };
  if (writeOnce.enabled && writeOnce.retainSeconds < 86_400) wo.fail("retain", `must be at least 1 day with enabled = true, got ${writeOnce.retainSeconds} seconds`);
  wo.done();

  const config: ArchiveConfig = {
    enabled: section.boolean("enabled", false),
    provider: section.enum("provider", ["s3", "gcs", "azure"] as const, "s3"),
    prefix: section.string("prefix", "hackerpot/"),
    signingKey: section.string("signing_key", ""),
    verifyKeys: section.stringArray("verify_keys", []),
    statePath: section.string("state_path", ""),
    maxQueue: section.integer("max_queue", 1000),
    maxAttempts: section.integer("max_attempts", 8),
    retryBaseMs: section.integer("retry_base_ms", 2000),
    scanIntervalSeconds: section.duration("scan_interval", 60),
    maxPendingSegments: section.integer("max_pending_segments", 50),
    deleteLocal: section.boolean("delete_local", false),
    expireAfterSeconds: section.duration("expire_after", 0),
    objectLegalHold: section.boolean("object_legal_hold", false),
    timeoutMs: section.integer("timeout_ms", 60_000),
    maxObjectBytes: section.integer("max_object_bytes", 1024 * 1024 * 1024),
    caFile: section.string("ca_file", ""),
    writeOnce,
    s3,
    gcs,
    azure,
  };
  if (config.prefix !== "" && !/^[A-Za-z0-9._/-]{1,200}\/$/.test(config.prefix)) section.fail("prefix", `must be letters, digits, ".", "_", "-" and "/", ending in "/", got "${config.prefix}"`);
  if (config.maxQueue < 1 || config.maxQueue > 100_000) section.fail("max_queue", `must be from 1 to 100000, got ${config.maxQueue}`);
  if (config.maxAttempts < 1 || config.maxAttempts > 50) section.fail("max_attempts", `must be from 1 to 50, got ${config.maxAttempts}`);
  if (config.retryBaseMs < 100 || config.retryBaseMs > 600_000) section.fail("retry_base_ms", `must be from 100 to 600000, got ${config.retryBaseMs}`);
  if (config.scanIntervalSeconds < 5 || config.scanIntervalSeconds > 86_400) section.fail("scan_interval", `must be from 5 seconds to 1 day, got ${config.scanIntervalSeconds}`);
  if (config.maxPendingSegments < 0 || config.maxPendingSegments > 100_000) section.fail("max_pending_segments", `must be from 0 to 100000, got ${config.maxPendingSegments}`);
  if (config.timeoutMs < 1000 || config.timeoutMs > 600_000) section.fail("timeout_ms", `must be from 1000 to 600000, got ${config.timeoutMs}`);
  if (config.maxObjectBytes < 1024 * 1024 || config.maxObjectBytes > MAX_OBJECT_BYTES_CEILING) section.fail("max_object_bytes", `must be from 1048576 to ${MAX_OBJECT_BYTES_CEILING}, got ${config.maxObjectBytes}`);
  if (config.verifyKeys.length > 16) section.fail("verify_keys", "holds more than 16 keys");
  // Both ways round: an object can never be deleted while its write-once retention runs.
  if (writeOnce.enabled && config.expireAfterSeconds > 0 && config.expireAfterSeconds < writeOnce.retainSeconds) {
    section.fail("expire_after", `is shorter than [archive.write_once] retain (${writeOnce.retainSeconds}s); the store refuses to delete an object before its retention ends`);
  }
  if (config.enabled) {
    if (config.signingKey === "") section.fail("signing_key", "is required: manifests are signed (a PEM Ed25519 or ECDSA private key; a secret reference such as file:/run/secrets/archive.pem is best)");
    if (config.provider === "s3" && s3.bucket === "") s3s.fail("bucket", 'is required with provider = "s3"');
    if (config.provider === "gcs" && gcs.bucket === "") gs.fail("bucket", 'is required with provider = "gcs"');
    if (config.provider === "azure") {
      if (azure.account === "") az.fail("account", 'is required with provider = "azure"');
      if (azure.container === "") az.fail("container", 'is required with provider = "azure"');
      if (azure.accountKey === "" && azure.sasToken === "") az.fail("account_key", "or sas_token is required");
    }
  }
  section.done();
  return config;
}

/**
 * `[holds]`.
 * @experimental
 */
export function parseHolds(section: Section): HoldsConfig {
  const config: HoldsConfig = { enabled: section.boolean("enabled", false), path: section.string("path", "data/holds.json") };
  if (config.enabled && config.path === "") section.fail("path", "is required with enabled = true: holds are kept durably");
  section.done();
  return config;
}

/**
 * The cross-section checks: the tier reads the file store's segments.
 * @experimental
 */
export function archiveConfigProblem(config: HackerpotConfig): string | undefined {
  if (config.archive.enabled && !config.store.file.enabled) return "[archive] is enabled, but it uploads the file store's rolled segments and [store.file] is disabled";
  if (config.archive.enabled && config.store.file.maxBytes === 0) return "[archive] is enabled, but [store.file] max_bytes = 0 never rolls a segment, so nothing would be uploaded";
  if (config.archive.objectLegalHold && !config.holds.enabled) return "[archive] object_legal_hold is on, but [holds] is disabled, so there is nothing to place";
  return undefined;
}

