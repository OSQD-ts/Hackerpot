import { readFileSync } from "node:fs";
import { ConfigError } from "../config/reader.js";
import type { HackerpotConfig } from "../config/schema.js";
import { archiveConfigProblem } from "../config/archive.js";
import { effectiveFilePath, fileEncryption } from "../config/build.js";
import { SecretResolver } from "../config/secrets.js";
import { AwsProvider, GcpProvider, type ProviderContext } from "../secrets/providers.js";
import { KeyService } from "../secrets/kms.js";
import { RecordCipher } from "../stores/cipher.js";
import { dataKeyTenant } from "../stores/data-keys.js";
import { HoldService, type HoldServiceOptions } from "../holds/index.js";
import { fipsMode } from "../internal/fips.js";
import { defaultSensorId } from "../sensor.js";
import { archiveSigner, archiveVerifier, type ArchiveSigner, type ArchiveVerifier } from "./format.js";
import { archiveKeyring, ArchiveService, type ArchiveKeyring } from "./service.js";
import { azureBlobTarget, gcsTarget, s3Target, type ObjectTarget } from "./targets.js";

/**
 * Building the archive tier and the holds from the configuration `src/config/archive.ts` parses.
 */

/**
 * The holds the configuration describes, or undefined when `[holds]` is off.
 * @experimental
 */
export function createHolds(config: HackerpotConfig, options: Omit<HoldServiceOptions, "path"> = {}): HoldService | undefined {
  if (!config.holds.enabled) return undefined;
  return new HoldService({ ...options, path: config.holds.path });
}

/**
 * The sensor whose chain this config writes and reads: `[sensor] id`, else the hostname.
 * @experimental
 */
export function archiveSensor(config: HackerpotConfig): { id: string; tenant: string } {
  return { id: config.sensor.id === "" ? defaultSensorId() : config.sensor.id, tenant: config.sensor.tenant };
}

/** The state file: `state_path`, or beside the file store. */
export function archiveStatePath(config: HackerpotConfig): string {
  return config.archive.statePath !== "" ? config.archive.statePath : `${effectiveFilePath(config)}.archive.json`;
}

/** @experimental */
export interface ArchiveParts {
  target: ObjectTarget;
  signer: ArchiveSigner | undefined;
  verifiers: ArchiveVerifier[];
  keyring: ArchiveKeyring;
  storeCipher: RecordCipher | undefined;
}

/**
 * The target, keys and keyring `[archive]` describes, for the uploader and for the read-back
 * commands. Needs the resolved config (secret references read).
 * @experimental
 */
export function archiveParts(config: HackerpotConfig, options: { env?: NodeJS.ProcessEnv; onWarning?: (message: string) => void; requireSigner?: boolean } = {}): ArchiveParts {
  const ar = config.archive;
  const env = options.env ?? process.env;
  const ctx: ProviderContext = { timeoutMs: Math.min(ar.timeoutMs, 30_000), env, now: Date.now, warn: (message) => options.onWarning?.(message) };
  let ca: Buffer | undefined;
  if (ar.caFile !== "") {
    try {
      ca = readFileSync(ar.caFile);
    } catch (err) {
      throw new ConfigError(`[archive] ca_file "${ar.caFile}" could not be read: ${(err as Error).message}`);
    }
  }
  const transport = { timeoutMs: ar.timeoutMs, maxObjectBytes: ar.maxObjectBytes, ca };
  let target: ObjectTarget;
  if (ar.provider === "s3") {
    const region = ar.s3.region || config.secrets.aws.region || env["AWS_REGION"]?.trim() || env["AWS_DEFAULT_REGION"]?.trim() || (ar.s3.endpoint !== "" ? "us-east-1" : "");
    if (region === "") throw new ConfigError("[archive.s3] region: is required (or [secrets.aws] region, or AWS_REGION)");
    const provider = ar.s3.accessKeyId === "" ? new AwsProvider(config.secrets.aws, ctx) : undefined;
    const keys = { accessKeyId: ar.s3.accessKeyId, secretAccessKey: ar.s3.secretAccessKey };
    target = s3Target({
      ...transport,
      bucket: ar.s3.bucket,
      region,
      endpoint: ar.s3.endpoint,
      pathStyle: ar.s3.pathStyle,
      credentials: provider ? () => provider.credentialsFor(region) : async () => keys,
      ...(provider ? { onCredentialsRefused: () => provider.forgetCredentials() } : {}),
    });
  } else if (ar.provider === "gcs") {
    const provider = new GcpProvider(config.secrets.gcp, ctx);
    target = gcsTarget({ ...transport, bucket: ar.gcs.bucket, endpoint: ar.gcs.endpoint, token: () => provider.bearerToken(), onTokenRefused: () => provider.forgetToken() });
  } else {
    target = azureBlobTarget({ ...transport, account: ar.azure.account, container: ar.azure.container, endpoint: ar.azure.endpoint, accountKey: ar.azure.accountKey, sasToken: ar.azure.sasToken });
  }
  let signer: ArchiveSigner | undefined;
  try {
    signer = ar.signingKey !== "" ? archiveSigner(ar.signingKey) : undefined;
  } catch (err) {
    throw new ConfigError(`[archive] signing_key: ${(err as Error).message}`);
  }
  if (signer === undefined && options.requireSigner) throw new ConfigError("[archive] signing_key: is required to write to the archive");
  if (signer?.algorithm === "ed25519" && (config.security.fips || fipsMode())) throw new ConfigError("[archive] signing_key: FIPS mode signs only with ECDSA (P-256 or P-384), not Ed25519");
  const verifiers: ArchiveVerifier[] = [];
  if (signer) verifiers.push(archiveVerifier(signer.key.export({ type: "pkcs8", format: "pem" })));
  for (const [index, pem] of ar.verifyKeys.entries()) {
    try {
      verifiers.push(archiveVerifier(pem));
    } catch (err) {
      throw new ConfigError(`[archive] verify_keys[${index}]: ${(err as Error).message}`);
    }
  }
  const encryption = config.store.file.enabled ? fileEncryption(config) : undefined;
  const storeCipher = encryption ? new RecordCipher(encryption) : undefined;
  let keyService: KeyService | undefined;
  const keyring = archiveKeyring({
    storeCipher,
    kms: config.store.file.kms,
    keys: () => (keyService ??= new KeyService(new SecretResolver(config.secrets).providers)),
    tenant: dataKeyTenant(config),
  });
  return { target, signer, verifiers, keyring, storeCipher };
}

/** @experimental */
export interface ArchiveDependencies {
  holds?: HoldService | undefined;
  /** The file store's `segmentHeld`, so a held segment is never deleted after upload. */
  localHeld?: (segment: string) => Promise<boolean>;
  operatorLog?: HoldServiceOptions["operatorLog"];
  onError?: (error: Error) => void;
  onEvent?: (event: Record<string, unknown>) => void;
  env?: NodeJS.ProcessEnv;
}

/**
 * The uploader `[archive]` describes, or undefined when it is off.
 * @experimental
 */
export function createArchive(config: HackerpotConfig, deps: ArchiveDependencies = {}): ArchiveService | undefined {
  const ar = config.archive;
  if (!ar.enabled) return undefined;
  const problem = archiveConfigProblem(config);
  if (problem !== undefined) throw new ConfigError(problem);
  const parts = archiveParts(config, { ...(deps.env ? { env: deps.env } : {}), ...(deps.onError ? { onWarning: (message: string) => deps.onError?.(new Error(message)) } : {}), requireSigner: true });
  return new ArchiveService({
    target: parts.target,
    prefix: ar.prefix,
    sensor: archiveSensor(config),
    signer: parts.signer!,
    keyring: parts.keyring,
    storeCipher: parts.storeCipher,
    source: effectiveFilePath(config),
    statePath: archiveStatePath(config),
    maxQueue: ar.maxQueue,
    maxAttempts: ar.maxAttempts,
    retryBaseMs: ar.retryBaseMs,
    scanIntervalMs: ar.scanIntervalSeconds * 1000,
    maxPendingSegments: ar.maxPendingSegments,
    deleteLocal: ar.deleteLocal,
    localHeld: deps.localHeld,
    writeOnce: ar.writeOnce.enabled ? { mode: ar.writeOnce.mode, days: ar.writeOnce.retainSeconds / 86_400 } : undefined,
    expireAfterMs: ar.expireAfterSeconds * 1000,
    objectLegalHold: ar.objectLegalHold,
    holds: deps.holds,
    operatorLog: deps.operatorLog,
    onError: deps.onError,
    onEvent: deps.onEvent,
  });
}
