import type { Section } from "./reader.js";
import { isSecretReference } from "../secrets/refs.js";

/**
 * `[compliance]`: how the auditor evidence bundle is signed, where its backup and key-age
 * evidence comes from, and whether the management API serves it. See src/compliance-bundle.ts.
 * @experimental
 */
export interface ComplianceConfig {
  /** PEM private key (Ed25519, or ECDSA P-256/P-384) that signs bundles. "" = none. */
  signingKeyFile: string;
  /** HMAC-SHA256 key that signs bundles when no `signingKeyFile` is set. A secret reference is fine. */
  hmacSecret: string;
  /** Files or directories `hackerpot backup create` writes to, read for backup recency. */
  backupPaths: string[];
  /** Seconds; the newest backup older than this fails the backup control. 0: not checked. */
  maxBackupAgeSeconds: number;
  /** Seconds; a management key older than this fails the key rotation control. 0: not checked. */
  maxKeyAgeSeconds: number;
  /** Serve `GET /compliance/evidence` on the management API (scope `admin`). */
  serve: boolean;
}

/** Shortest HMAC key accepted: the digest's own size, so the key is never the weaker part. */
export const MIN_EVIDENCE_HMAC_CHARS = 32;

/** @experimental */
export function defaultComplianceConfig(): ComplianceConfig {
  return { signingKeyFile: "", hmacSecret: "", backupPaths: [], maxBackupAgeSeconds: 7 * 86_400, maxKeyAgeSeconds: 90 * 86_400, serve: false };
}

/**
 * `[compliance]`.
 * @experimental
 */
export function parseComplianceSection(section: Section): ComplianceConfig {
  const d = defaultComplianceConfig();
  const config: ComplianceConfig = {
    signingKeyFile: section.string("signing_key_file", d.signingKeyFile)!,
    hmacSecret: section.string("hmac_secret", d.hmacSecret)!,
    backupPaths: section.stringArray("backup_paths", d.backupPaths),
    maxBackupAgeSeconds: section.duration("max_backup_age", d.maxBackupAgeSeconds),
    maxKeyAgeSeconds: section.duration("max_key_age", d.maxKeyAgeSeconds),
    serve: section.boolean("serve", d.serve)!,
  };
  const hmacLength = config.hmacSecret.length;
  if (hmacLength > 0 && hmacLength < MIN_EVIDENCE_HMAC_CHARS && !isSecretReference(config.hmacSecret)) {
    section.fail("hmac_secret", `must be at least ${MIN_EVIDENCE_HMAC_CHARS} characters (openssl rand -base64 32)`);
  }
  if (config.backupPaths.length > 32) section.fail("backup_paths", "holds more than 32 paths");
  if (config.backupPaths.some((path) => path.trim() === "")) section.fail("backup_paths", "holds an empty path");
  // A route that would answer every request with "no key to sign with" is a route that looks
  // configured and is not; say so while the operator is looking at the file.
  if (config.serve && config.signingKeyFile === "" && config.hmacSecret === "") section.fail("serve", "needs signing_key_file or hmac_secret: an unsigned bundle proves nothing to an auditor");
  section.done();
  return config;
}
