import { createHash, createHmac, createPrivateKey, createPublicKey, sign as cryptoSign, timingSafeEqual, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { isIP } from "node:net";
import { basename, join } from "node:path";
import { gzipSync } from "node:zlib";
import { buildComplianceReport, type ComplianceReport, type ControlReference } from "./compliance.js";
import { effectiveFilePath, effectiveRetentionSeconds, fileEncryption } from "./config/build.js";
import { describeConfig } from "./config/load.js";
import type { HackerpotConfig } from "./config/schema.js";
import { mapRole, mapTenants } from "./dashboard/roles.js";
import type { DashboardRoleMap } from "./dashboard/types.js";
import { BACKUP_FORMAT } from "./backup.js";
import type { AccessGrant } from "./change-control/access.js";
import type { ChangeView } from "./change-control/index.js";
import { describeSelector, HOLDS_FILE_FORMAT, type LegalHold } from "./holds/index.js";
import { legacyKeyName, parseExpiry } from "./management/keys.js";
import { hashOperatorEntry, rotatedOperatorLogs, verifyOperatorLog, type OperatorLogEntry, type OperatorLogVerification } from "./oplog.js";
import { anchorsPathFor, readAnchors, verifyAnchors, type AnchorVerification, type OperatorLogAnchorRecord } from "./oplog-anchor.js";
import type { PolicyVersion } from "./policy/history.js";
import { readTar, writeTar } from "./rules/tar.js";
import { configHash } from "./sensor.js";
import { listArchives } from "./stores/archive.js";
import { RecordCipher } from "./stores/cipher.js";
import { forEachLine } from "./stores/rewrite.js";
import { VERSION } from "./version.js";

/**
 * The auditor evidence bundle: `hackerpot report evidence` and `GET /compliance/evidence`.
 *
 * `hackerpot report compliance` (src/compliance.ts) answers "what is this deployment set up to
 * do" as one readable page. An audit for SOC 2 or ISO/IEC 27001 asks the next question too: show
 * me, for the period under review, as files I can keep, check and cite. So the bundle is a
 * gzipped tar of one file per kind of evidence, with a machine-readable `index.json`, a
 * `manifest.json` holding every other file's SHA-256 and a `manifest.sig` over the manifest's
 * exact bytes: the layout and the signature format of a signed rule pack (src/rules/pack.ts),
 * so one verification routine serves both and an auditor learns one thing.
 *
 * Three properties are the point, and each has a test:
 *
 * - **Derived, never asserted.** Every control status (`pass`, `fail`, `not-applicable`) is
 *   computed from the config and the records at build time. Nothing here says a control is met
 *   because the code says so; a check with nothing to look at says `not-applicable` and why.
 * - **Deterministic.** The same config, records and period give the same bytes: the bundle's
 *   own time is the end of the period, files are written in path order with fixed tar metadata,
 *   and gzip carries no timestamp. Two runs can be compared by hash, and an auditor who rebuilds
 *   the bundle from the same backup gets the same one. (An ECDSA signature is randomised by
 *   design, so `manifest.sig` alone differs between runs when signing with ECDSA.)
 * - **No secret.** Keys appear by name and by a fingerprint of their digest, never by value or
 *   digest. As a last pass every file is scrubbed of every value the config redaction
 *   (`describeConfig`, behind `hackerpot config`) would hide, and of every secret-shaped value in
 *   the config besides, so a secret that reached an operator-log detail by mistake still stops here.
 *
 * Extension: other evidence (a legal hold register, approved config changes, time-limited admin
 * grants) is added with `registerEvidenceSection` and `registerEvidenceCheck`, or per call with
 * `sections` and `checks`. A section is one file; a check maps framework controls to sections
 * and derives a status from them. The built-in ones below use exactly that interface.
 */

/** @experimental */
export const EVIDENCE_FORMAT = "hackerpot-evidence/1";

/** @experimental */
export const EVIDENCE_FRAMEWORKS = ["soc2", "iso27001"] as const;

/** @experimental */
export type EvidenceFramework = (typeof EVIDENCE_FRAMEWORKS)[number];

/** @experimental */
export type EvidenceStatus = "pass" | "fail" | "not-applicable";

/**
 * Most operator-log entries read into one bundle. The chain is verified whole either way; past
 * this the extract keeps the newest entries of the period and says it was cut.
 * @experimental
 */
export const MAX_EVIDENCE_OPLOG_ENTRIES = 200_000;

/**
 * Slack between a store's retention and the oldest record it still holds before the record
 * counts as kept too long: sweeps run on an interval, and the file store prunes on rotation.
 * @experimental
 */
export const RETENTION_GRACE_SECONDS = 86_400;

/** Values shorter than this are not scrubbed: they would match ordinary words and break JSON. */
const MIN_SCRUB_CHARS = 6;

/**
 * Key names whose string values are secrets: the rule secret references use
 * (config/secret-sites.ts), as a second net behind `describeConfig`.
 */
const SECRET_NAME = /(?:key|keys|token|tokens|secret|secretid|password|headers|seed|keysha256|apikey)$/;

/** What replaces a scrubbed value. The config redaction's marker, so both read alike. */
const SCRUBBED = "«redacted»";

/** Largest bundle `verifyEvidenceBundle` opens. */
const MAX_BUNDLE_BYTES = 512 * 1024 * 1024;

const MANIFEST = "manifest.json";
const SIGNATURE = "manifest.sig";
const SIGNER_KEY = "signer.pub.pem";

// ---- the extension points -----------------------------------------------------------------

/**
 * What the operator log holds, read once for every section.
 * @experimental
 */
export interface EvidenceOperatorLog {
  enabled: boolean;
  /** The files read, oldest first. */
  files: string[];
  /** Every entry that parsed, oldest first, at most `MAX_EVIDENCE_OPLOG_ENTRIES` (the newest kept). */
  entries: OperatorLogEntry[];
  /** The entries inside the period. */
  inPeriod: OperatorLogEntry[];
  /** True when older entries were left out of `entries`. */
  truncated: boolean;
  /** The whole chain's verification, as `hackerpot oplog verify` gives it. */
  verification?: OperatorLogVerification | undefined;
  /** The time-stamp anchors checked against the chain, when a CA bundle was available. */
  anchors?: AnchorVerification | undefined;
  /** Every anchor record read. */
  anchorRecords: OperatorLogAnchorRecord[];
  /** Why the anchors were not checked, when they were not. */
  anchorsNote?: string | undefined;
}

/**
 * Everything a section or a check is handed.
 * @experimental
 */
export interface EvidenceContext {
  readonly config: HackerpotConfig;
  readonly framework: EvidenceFramework;
  /** ISO-8601, inclusive. */
  readonly period: { readonly from: string; readonly to: string };
  readonly fromMs: number;
  readonly toMs: number;
  /** The compliance report for the same config and period (src/compliance.ts). */
  readonly report: ComplianceReport;
  readonly oplog: EvidenceOperatorLog;
  /** The oldest record per store: read from the file store here, the rest as the options handed them in. */
  readonly oldestRecords: readonly OldestRecord[];
  readonly options: EvidenceBundleOptions;
  /** A section's content, once built. Sections are built in order, so a later one may read an earlier one. */
  section<T = unknown>(id: string): T | undefined;
}

/**
 * One file of evidence.
 * @experimental
 */
export interface EvidenceSection {
  /** Unique, `[a-z0-9-]`. Checks name sections by it. */
  id: string;
  title: string;
  /** The path in the bundle: `[a-z0-9-/]`, ending `.json` (pretty JSON) or `.jsonl` (an array, one value per line). */
  file: string;
  /** The content. Must be JSON-serialisable and depend only on the context, or the bundle stops being deterministic. */
  build(context: EvidenceContext): unknown;
}

/**
 * One check: which framework controls it speaks to, which sections hold its evidence, and a
 * status derived from them.
 * @experimental
 */
export interface EvidenceCheck {
  /** Unique, `[a-z0-9-]`. */
  id: string;
  title: string;
  references: ControlReference;
  /** Section ids. */
  evidence: string[];
  evaluate(context: EvidenceContext): { status: EvidenceStatus; note: string };
}

const SECTIONS: EvidenceSection[] = [];
const CHECKS: EvidenceCheck[] = [];
const ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const FILE = /^[a-z0-9][a-z0-9-]*(\/[a-z0-9][a-z0-9-]*)*\.jsonl?$/;
const RESERVED_FILES = new Set(["index.json", "controls.json", MANIFEST]);

function checkSection(section: EvidenceSection, taken: readonly EvidenceSection[]): void {
  if (!ID.test(section.id)) throw new Error(`evidence section id "${section.id}" must be lower-case letters, digits and dashes`);
  if (!FILE.test(section.file) || section.file.length > 100 || RESERVED_FILES.has(section.file)) throw new Error(`evidence section "${section.id}": file "${section.file}" must be a lower-case relative path ending .json or .jsonl, not a reserved name`);
  if (taken.some((other) => other.id === section.id)) throw new Error(`evidence section "${section.id}" is registered twice`);
  if (taken.some((other) => other.file === section.file)) throw new Error(`evidence section "${section.id}": file "${section.file}" is already another section's`);
}

/**
 * Adds a section to every bundle built after this call, after the built-in ones.
 * @experimental
 */
export function registerEvidenceSection(section: EvidenceSection): void {
  checkSection(section, SECTIONS);
  SECTIONS.push(section);
}

/**
 * Adds a check to every bundle built after this call.
 * @experimental
 */
export function registerEvidenceCheck(check: EvidenceCheck): void {
  if (!ID.test(check.id)) throw new Error(`evidence check id "${check.id}" must be lower-case letters, digits and dashes`);
  if (CHECKS.some((other) => other.id === check.id)) throw new Error(`evidence check "${check.id}" is registered twice`);
  CHECKS.push(check);
}

/**
 * The sections and checks registered now, built-in first.
 * @experimental
 */
export function evidenceRegistry(): { sections: readonly EvidenceSection[]; checks: readonly EvidenceCheck[] } {
  return { sections: [...SECTIONS], checks: [...CHECKS] };
}

// ---- options and results ------------------------------------------------------------------

/**
 * The oldest record one store holds, for the retention proof.
 * @experimental
 */
export interface OldestRecord {
  /** `file`, `redis`, `elastic`, or `served` for the stores as one process reads them together. */
  store: string;
  /** ISO-8601, absent for an empty store. */
  oldest?: string | undefined;
  /** How it was read. */
  source: string;
  error?: string | undefined;
}

/**
 * How the bundle is signed. A private key gives an asymmetric signature anybody holding the
 * public key can check; an HMAC key gives one only a holder of the same key can.
 * @experimental
 */
export type EvidenceSigner = { privateKeyPem: string | Buffer } | { hmacSecret: string };

/** @experimental */
export interface EvidenceBundleOptions {
  framework: EvidenceFramework;
  /** ISO-8601 instants; `to` is also the bundle's own time. */
  from: string;
  to: string;
  signer: EvidenceSigner;
  /** Extra sections and checks for this bundle alone, after the registered ones. */
  sections?: readonly EvidenceSection[];
  checks?: readonly EvidenceCheck[];
  /** Oldest records the caller read from stores this module cannot open offline (Redis, Elasticsearch). */
  oldestRecords?: readonly OldestRecord[];
  /** The policy versions, when the history is not a file this module can read (Redis, or a running service's). */
  policyVersions?: readonly PolicyVersion[];
  /** SBOM or provenance files to point to, by name and SHA-256. */
  supplyChainFiles?: readonly string[];
  /** Backup bundle files or directories to read. Default `[compliance] backup_paths`. */
  backupPaths?: readonly string[];
  /** SCIM-provisioned users and groups, when the directory is not a file this module can read. */
  scim?: { users: readonly ScimUserView[]; groups: readonly ScimGroupView[] } | undefined;
  /** The legal holds as a running service holds them. Default: read `[holds] path`. */
  holds?: readonly LegalHold[] | undefined;
  /** The config changes as a running service's change control lists them. Default: read `[change_control] state_path`. */
  changes?: readonly ChangeView[] | undefined;
  /** The access grants as a running service lists them. Default: read `[access] state_path`. */
  grants?: readonly AccessGrant[] | undefined;
}

/** The parts of a SCIM user an access review needs. Never an e-mail address. @experimental */
export interface ScimUserView {
  id: string;
  userName: string;
  active: boolean;
  lastModified?: number | undefined;
}

/** @experimental */
export interface ScimGroupView {
  id: string;
  displayName: string;
  members: readonly string[];
}

/** One row of `controls.json`. @experimental */
export interface EvidenceControlRow {
  control: string;
  title: string;
  status: EvidenceStatus;
  checks: string[];
}

/** One check's result in `controls.json`. @experimental */
export interface EvidenceCheckResult {
  id: string;
  title: string;
  status: EvidenceStatus;
  note: string;
  references: string[];
  evidence: string[];
}

/** `index.json`. @experimental */
export interface EvidenceIndex {
  format: typeof EVIDENCE_FORMAT;
  framework: EvidenceFramework;
  period: { from: string; to: string };
  generatedAt: string;
  product: { name: string; version: string };
  config: { source: string; hash: string; sensor: string; site?: string; tenant?: string };
  controls: { pass: number; fail: number; notApplicable: number; file: "controls.json" };
  sections: Array<{ id: string; title: string; file: string; sha256: string; bytes: number }>;
  signature: { algorithm: EvidenceAlgorithm; keyId: string; file: typeof SIGNATURE };
  notice: string;
}

/** @experimental */
export type EvidenceAlgorithm = "ed25519" | "ecdsa-p256-sha256" | "ecdsa-p384-sha384" | "hmac-sha256";

/** @experimental */
export interface EvidenceBundle {
  /** The `.tar.gz` bytes. */
  bytes: Buffer;
  /** SHA-256 of `bytes`, hex. */
  sha256: string;
  index: EvidenceIndex;
  controls: { rows: EvidenceControlRow[]; checks: EvidenceCheckResult[] };
  /** Every file in the bundle by path, before compression. */
  files: Map<string, Buffer>;
}

// ---- framework titles ---------------------------------------------------------------------

/** Short titles for the criteria and controls the built-in checks cite. An unknown id shows without one. */
const CONTROL_TITLES: Record<EvidenceFramework, Record<string, string>> = {
  soc2: {
    "A1.2": "Backup and recovery infrastructure",
    "C1.1": "Identification and maintenance of confidential information",
    "C1.2": "Disposal of confidential information",
    "CC4.1": "Ongoing and separate evaluations",
    "CC6.1": "Logical access security, infrastructure and architecture",
    "CC6.2": "Registration and authorisation of users",
    "CC6.3": "Role-based access, least privilege and removal",
    "CC6.6": "Protection against threats from outside the system boundary",
    "CC6.7": "Restriction of data transmission and movement",
    "CC7.1": "Detection of configuration changes and vulnerabilities",
    "CC7.2": "Monitoring of system components for anomalies",
    "CC8.1": "Change management",
    "P4.2": "Retention of personal information",
    "P4.3": "Disposal of personal information",
    "P5.1": "Access to personal information by data subjects",
  },
  iso27001: {
    "A.5.15": "Access control",
    "A.5.16": "Identity management",
    "A.5.17": "Authentication information",
    "A.5.18": "Access rights",
    "A.5.21": "Managing information security in the ICT supply chain",
    "A.5.28": "Collection of evidence",
    "A.5.31": "Legal, statutory, regulatory and contractual requirements",
    "A.5.33": "Protection of records",
    "A.5.34": "Privacy and protection of PII",
    "A.8.2": "Privileged access rights",
    "A.8.5": "Secure authentication",
    "A.8.8": "Management of technical vulnerabilities",
    "A.8.9": "Configuration management",
    "A.8.10": "Information deletion",
    "A.8.13": "Information backup",
    "A.8.15": "Logging",
    "A.8.24": "Use of cryptography",
    "A.8.32": "Change management",
  },
};

// ---- helpers ------------------------------------------------------------------------------

const sha256 = (data: string | Buffer): string => createHash("sha256").update(data).digest("hex");

/** Seconds between two instants, whole. */
const secondsBetween = (earlier: number, later: number): number => Math.max(0, Math.floor((later - earlier) / 1000));

/** Scheme and host of a URL, never its credentials, path or query. */
function origin(value: string): string {
  try {
    const url = new URL(value);
    return `${url.protocol}//${url.host}`;
  } catch {
    return "";
  }
}

/** What a key is known by in the bundle: a fingerprint of its stored digest, so neither the secret nor its digest leaves. */
function keyFingerprint(digestHex: string): string {
  return `fp:${sha256(`hackerpot/evidence/key-fingerprint/v1\u0000${digestHex.toLowerCase()}`).slice(0, 16)}`;
}

function digestOfKey(key: { key?: string | undefined; keySha256?: string | undefined }): string {
  return key.key !== undefined && key.key !== "" ? sha256(key.key) : (key.keySha256 ?? "").toLowerCase();
}

function instant(text: string): number | undefined {
  const at = parseExpiry(/^\d{4}-\d{2}-\d{2}$/.test(text) ? `${text}T00:00:00Z` : text);
  return at;
}

/** Reads entries from operator-log files, oldest first, skipping lines that do not parse. */
function readOperatorEntries(files: readonly string[]): { entries: OperatorLogEntry[]; truncated: boolean } {
  let entries: OperatorLogEntry[] = [];
  let truncated = false;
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
        if (entry !== null && typeof entry === "object" && typeof entry.action === "string" && typeof entry.ts === "string" && typeof entry.seq === "number") entries.push(entry);
      } catch {
        // The verification reports a damaged line; the extract carries what can be read.
      }
      if (entries.length > MAX_EVIDENCE_OPLOG_ENTRIES * 2) {
        entries = entries.slice(-MAX_EVIDENCE_OPLOG_ENTRIES);
        truncated = true;
      }
    }
  }
  if (entries.length > MAX_EVIDENCE_OPLOG_ENTRIES) {
    entries = entries.slice(-MAX_EVIDENCE_OPLOG_ENTRIES);
    truncated = true;
  }
  return { entries, truncated };
}

function readOperatorLog(config: HackerpotConfig, fromMs: number, toMs: number): EvidenceOperatorLog {
  const path = config.oplog.path;
  if (!config.oplog.enabled || path === "") return { enabled: false, files: [], entries: [], inPeriod: [], truncated: false, anchorRecords: [] };
  const files = [...rotatedOperatorLogs(path), ...(existsSync(path) ? [path] : [])];
  const { entries, truncated } = readOperatorEntries(files);
  const hashes = new Map<number, string>();
  let lastSeq: number | undefined;
  const verification =
    files.length > 0
      ? verifyOperatorLog(files, {
          onEntry: (entry) => {
            hashes.set(entry.seq, entry.hash);
            lastSeq = entry.seq;
          },
        })
      : undefined;
  const anchorsPath = anchorsPathFor(path);
  const anchorRecords = existsSync(anchorsPath) ? readAnchors(anchorsPath).anchors : [];
  let anchors: AnchorVerification | undefined;
  let anchorsNote: string | undefined;
  if (anchorRecords.length > 0 || (existsSync(anchorsPath) && statSync(anchorsPath).size > 0)) {
    if (verification === undefined || !verification.ok) anchorsNote = "the chain does not verify, so the anchors were not compared with it";
    else if (config.oplog.anchor.caFile === "") anchorsNote = "the anchors were not checked: set [oplog.anchor] ca_file";
    else {
      try {
        anchors = verifyAnchors(anchorsPath, { hashes, lastSeq }, readFileSync(config.oplog.anchor.caFile));
      } catch (error) {
        anchorsNote = `the anchors were not checked: ${(error as Error).message}`;
      }
    }
  }
  const inPeriod = entries.filter((entry) => {
    const at = Date.parse(entry.ts);
    return at >= fromMs && at <= toMs;
  });
  return { enabled: true, files, entries, inPeriod, truncated, verification, anchors, anchorRecords, anchorsNote };
}

/**
 * Every secret value the config holds: whatever `describeConfig` (the redaction behind
 * `hackerpot config`) hides, found by comparing its output with the plain config, plus each
 * string under a secret-shaped key, plus the credentials inside connection URLs. Exported so a
 * test can prove that none of them reaches a bundle.
 * @experimental
 */
export function configSecretValues(config: HackerpotConfig): string[] {
  const out = new Set<string>();
  const add = (value: string): void => {
    if (value.length >= MIN_SCRUB_CHARS) out.add(value);
  };
  /** Credentials in a URL; with `whole`, the URL itself (a chat webhook's path is its bearer secret). */
  const addUrl = (value: string, whole: boolean): void => {
    const match = /^[a-z][a-z0-9+.-]*:\/\/([^/@]*)@/i.exec(value);
    if (match !== null) {
      add(match[1]!);
      const colon = match[1]!.indexOf(":");
      if (colon !== -1) add(match[1]!.slice(colon + 1));
      add(value);
    }
    try {
      const url = new URL(value);
      if (url.search !== "" || (whole && url.pathname.length > 1)) add(value);
    } catch {
      // Not a URL after all.
    }
  };
  const plain = JSON.parse(JSON.stringify(config, (_key, value: unknown) => (value instanceof RegExp ? `/${value.source}/${value.flags}` : value))) as unknown;
  const shown = JSON.parse(describeConfig(config)) as unknown;
  const compare = (a: unknown, b: unknown): void => {
    if (typeof a === "string") {
      if (a !== "" && a !== b) {
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(a) && typeof b === "string" && b.includes("redacted")) addUrl(a, false);
        else add(a);
      }
      return;
    }
    if (Array.isArray(a)) a.forEach((entry, index) => compare(entry, Array.isArray(b) ? b[index] : undefined));
    else if (a !== null && typeof a === "object") for (const [key, value] of Object.entries(a)) compare(value, b !== null && typeof b === "object" ? (b as Record<string, unknown>)[key] : undefined);
  };
  compare(plain, shown);
  // The same key-name rule secret references use (config/secret-sites.ts), as a second net: a
  // credential under a name `describeConfig` does not know is still a credential.
  // A secret-named key marks its own string, the strings of a list under it (`api_keys`), and a
  // table of nothing but strings under it (`[service-tokens] tokens`, webhook `headers`); never a
  // whole section that happens to be named like one (`[honeytokens]`).
  // A webhook's URL is taken whole: a chat or automation webhook authorises by its path alone.
  const walk = (node: unknown, secret: boolean, hook: boolean, depth: number): void => {
    if (depth > 12) return;
    if (typeof node === "string") {
      if (secret && node !== "" && !/^(?:file|env|vault|aws-sm|gcp-sm|azure-kv):/.test(node) && !node.startsWith("/") && !node.includes("-----BEGIN CERTIFICATE")) add(node);
      if (/^[a-z][a-z0-9+.-]*:\/\//i.test(node)) addUrl(node, secret || hook);
      return;
    }
    if (Array.isArray(node)) node.forEach((entry) => walk(entry, secret && typeof entry === "string", hook, depth + 1));
    else if (node !== null && typeof node === "object") {
      const values = Object.values(node);
      const strings = values.length > 0 && values.every((value) => typeof value === "string");
      for (const [key, value] of Object.entries(node)) {
        const name = key.toLowerCase().replace(/_/g, "");
        walk(value, (secret && strings) || SECRET_NAME.test(name), hook || name.includes("webhook"), depth + 1);
      }
    }
  };
  walk(plain, false, false, 0);
  return [...out].sort((a, b) => b.length - a.length);
}

/** Replaces every secret in `text`, longest first so a secret containing another is taken whole. */
function scrub(text: string, secrets: readonly string[]): string {
  let output = text;
  for (const secret of secrets) {
    if (output.includes(secret)) output = output.split(secret).join(SCRUBBED);
    // JSON escapes some characters; a secret holding one appears escaped inside a string.
    const escaped = JSON.stringify(secret).slice(1, -1);
    if (escaped !== secret && output.includes(escaped)) output = output.split(escaped).join(SCRUBBED);
  }
  return output;
}

function serialise(file: string, content: unknown): string {
  if (file.endsWith(".jsonl")) return (Array.isArray(content) ? content : [content]).map((entry) => JSON.stringify(entry)).join("\n") + ((Array.isArray(content) && content.length === 0) ? "" : "\n");
  return `${JSON.stringify(content, null, 2)}\n`;
}

// ---- signing ------------------------------------------------------------------------------

function algorithmOf(key: KeyObject): EvidenceAlgorithm {
  if (key.asymmetricKeyType === "ed25519") return "ed25519";
  if (key.asymmetricKeyType === "ec") {
    const curve = key.asymmetricKeyDetails?.namedCurve;
    if (curve === "prime256v1" || curve === "P-256") return "ecdsa-p256-sha256";
    if (curve === "secp384r1" || curve === "P-384") return "ecdsa-p384-sha384";
    throw new Error(`an ECDSA key on curve ${curve ?? "unknown"} cannot sign evidence; use P-256 or P-384`);
  }
  throw new Error(`a ${key.asymmetricKeyType ?? "unknown"} key cannot sign evidence; use Ed25519, or ECDSA on P-256 or P-384`);
}

const digestOf = (algorithm: EvidenceAlgorithm): string | null => (algorithm === "ed25519" ? null : algorithm === "ecdsa-p256-sha256" ? "sha256" : "sha384");

/** The first 16 hex digits of the SHA-256 of a public key's SPKI DER: the rule packs' key id. */
function publicKeyId(key: KeyObject): string {
  const publicKey = key.type === "private" ? createPublicKey(key) : key;
  return sha256(publicKey.export({ type: "spki", format: "der" })).slice(0, 16);
}

function hmacKeyId(secret: string): string {
  return sha256(`hackerpot/evidence/hmac-key-id/v1\u0000${secret}`).slice(0, 16);
}

interface PreparedSigner {
  algorithm: EvidenceAlgorithm;
  keyId: string;
  publicPem?: string;
  sign(data: Buffer): string;
  secrets: string[];
}

function prepareSigner(signer: EvidenceSigner, fips: boolean): PreparedSigner {
  if ("hmacSecret" in signer) {
    const secret = signer.hmacSecret;
    if (secret.length < 32) throw new Error("the HMAC key must be at least 32 characters");
    return { algorithm: "hmac-sha256", keyId: hmacKeyId(secret), sign: (data) => createHmac("sha256", secret).update(data).digest("base64"), secrets: [secret] };
  }
  let key: KeyObject;
  try {
    key = createPrivateKey(signer.privateKeyPem);
  } catch (error) {
    throw new Error(`the signing key is not a PEM private key: ${(error as Error).message}`);
  }
  const algorithm = algorithmOf(key);
  if (fips && algorithm === "ed25519") throw new Error("FIPS mode signs evidence with ECDSA (P-256 or P-384) or HMAC-SHA256, not Ed25519");
  const publicPem = createPublicKey(key).export({ type: "spki", format: "pem" }).toString();
  return {
    algorithm,
    keyId: publicKeyId(key),
    publicPem,
    sign: (data) => cryptoSign(digestOf(algorithm), data, algorithm === "ed25519" ? key : { key, dsaEncoding: "der" }).toString("base64"),
    secrets: [String(signer.privateKeyPem)],
  };
}

// ---- the built-in sections ----------------------------------------------------------------

interface KeyRow {
  name: string;
  kind: "management key" | "unnamed api_key";
  fingerprint: string;
  scopes: string[];
  tenants: string[] | "all";
  stored: "key" | "sha256";
  expires: string | null;
  expired: boolean;
  daysToExpiry: number | null;
  /** When the key first appears: an operator-log entry adding it, else unknown. */
  created: string | null;
  /** When the key was last added, or its secret last changed, by the operator log. */
  lastRotated: string | null;
  /** Seconds since `lastRotated`, or a lower bound from the first log entry when it is unknown. */
  ageSeconds: number | null;
  ageIsLowerBound: boolean;
}

interface KeyEvent {
  at: string;
  seq: number;
  key: string;
  event: "added" | "removed" | "rotated" | "expired";
  actor: string;
  via: string;
}

/** Key lifecycle events from the operator log: reloads that added, removed or re-keyed a key, secret refreshes, expiries. */
function keyEvents(config: HackerpotConfig, entries: readonly OperatorLogEntry[]): KeyEvent[] {
  const events: KeyEvent[] = [];
  const names = (value: unknown): string[] => (Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string") : []);
  for (const entry of entries) {
    const base = { at: entry.ts, seq: entry.seq, actor: entry.actor, via: entry.action };
    if (entry.action === "config.reload" && entry.outcome === "ok") {
      const keys = (entry.detail?.["keys"] ?? undefined) as Record<string, unknown> | undefined;
      if (keys === undefined) continue;
      for (const key of names(keys["added"])) events.push({ ...base, key, event: "added" });
      for (const key of names(keys["removed"])) events.push({ ...base, key, event: "removed" });
      for (const key of names(keys["rotated"])) events.push({ ...base, key, event: "rotated" });
    } else if (entry.action === "secrets.rotate") {
      for (const site of names(entry.detail?.["rotated"])) {
        const named = /^management\.keys\[(\d+)\]\.(key|key_sha256)$/.exec(site);
        const legacy = /^management\.api_keys\[(\d+)\]$/.exec(site);
        const key = named !== null ? config.management.keys[Number(named[1])]?.name : legacy !== null ? legacyKeyName(Number(legacy[1])) : undefined;
        if (key !== undefined) events.push({ ...base, key, event: "rotated" });
      }
    } else if (entry.action === "keys.expired") {
      for (const key of names(entry.detail?.["keys"])) events.push({ ...base, key, event: "expired" });
    }
  }
  return events;
}

function keysSection(context: EvidenceContext): unknown {
  const { config, oplog, toMs } = context;
  const events = keyEvents(config, oplog.entries);
  const firstEntry = oplog.entries[0]?.ts;
  const rows: KeyRow[] = [];
  const row = (name: string, kind: KeyRow["kind"], digest: string, scopes: string[], tenants: string[] | "all", stored: KeyRow["stored"], expires: string | undefined): void => {
    const expiresAt = expires !== undefined ? instant(expires) : undefined;
    const own = events.filter((event) => event.key === name);
    const added = own.filter((event) => event.event === "added");
    const created = added[0]?.at ?? null;
    const renewed = own.filter((event) => event.event === "added" || event.event === "rotated").at(-1)?.at ?? null;
    const since = renewed ?? (oplog.enabled ? firstEntry : undefined);
    rows.push({
      name,
      kind,
      fingerprint: keyFingerprint(digest),
      scopes,
      tenants,
      stored,
      expires: expires ?? null,
      expired: expiresAt !== undefined && expiresAt <= toMs,
      daysToExpiry: expiresAt === undefined ? null : Math.floor((expiresAt - toMs) / 86_400_000),
      created,
      lastRotated: renewed,
      ageSeconds: since === undefined ? null : secondsBetween(Date.parse(since), toMs),
      ageIsLowerBound: renewed === null,
    });
  };
  config.management.apiKeys.forEach((secret, index) => row(legacyKeyName(index), "unnamed api_key", sha256(secret), ["admin"], "all", "key", undefined));
  for (const key of config.management.keys) row(key.name, "management key", digestOfKey(key), [...key.scopes], key.tenants !== undefined ? [...key.tenants] : "all", key.key !== undefined && key.key !== "" ? "key" : "sha256", key.expires);
  const configured = new Set(rows.map((entry) => entry.name));
  const revoked = [...new Set(events.filter((event) => event.event === "removed" && !configured.has(event.key)).map((event) => event.key))].sort();
  return {
    maxKeyAgeSeconds: config.compliance.maxKeyAgeSeconds,
    historySource: oplog.enabled ? "operator log: config.reload (keys added, removed, rotated), secrets.rotate, keys.expired" : "unavailable: the operator log is off",
    keys: rows,
    revoked,
    history: events.filter((event) => {
      const at = Date.parse(event.at);
      return at >= context.fromMs && at <= toMs;
    }),
    otherCredentials: {
      serviceTokens: Object.keys(config.serviceTokens.tokens).sort(),
      dashboardSources: config.dashboard.sources.map((source) => source.name),
      jwt: config.management.jwt.enabled ? { issuer: origin(config.management.jwt.issuer), jwks: origin(config.management.jwt.jwksUrl) } : null,
      secretRotations: oplog.inPeriod.filter((entry) => entry.action === "secrets.rotate").map((entry) => ({ at: entry.ts, seq: entry.seq, keys: entry.detail?.["rotated"] ?? [] })),
    },
  };
}

function roleMapView(roles: DashboardRoleMap): Record<string, string[]> {
  return { admin: [...(roles.admin ?? [])], analyst: [...(roles.analyst ?? [])], viewer: [...(roles.viewer ?? [])] };
}

function readScimFile(path: string): { users: ScimUserView[]; groups: ScimGroupView[] } | { error: string } {
  try {
    if (!existsSync(path)) return { users: [], groups: [] };
    const parsed = JSON.parse(readFileSync(path, "utf8")) as { users?: unknown; groups?: unknown };
    const users = (Array.isArray(parsed.users) ? parsed.users : [])
      .filter((user): user is Record<string, unknown> => user !== null && typeof user === "object" && typeof (user as { id?: unknown }).id === "string" && typeof (user as { userName?: unknown }).userName === "string")
      .map((user) => ({ id: String(user["id"]), userName: String(user["userName"]), active: user["active"] === true, ...(typeof user["lastModified"] === "number" ? { lastModified: user["lastModified"] } : {}) }));
    const groups = (Array.isArray(parsed.groups) ? parsed.groups : [])
      .filter((group): group is Record<string, unknown> => group !== null && typeof group === "object" && typeof (group as { id?: unknown }).id === "string")
      .map((group) => ({ id: String(group["id"]), displayName: String(group["displayName"] ?? ""), members: Array.isArray(group["members"]) ? (group["members"] as unknown[]).filter((m): m is string => typeof m === "string") : [] }));
    return { users, groups };
  } catch (error) {
    return { error: (error as Error).message };
  }
}

function accessReviewSection(context: EvidenceContext): unknown {
  const { config } = context;
  const m = config.management;
  const d = config.dashboard;
  const identities: Array<{ source: string; identity: string; holds: string[]; tenants: string[] | "all"; note?: string }> = [];
  m.apiKeys.forEach((_secret, index) => identities.push({ source: "management api_keys", identity: legacyKeyName(index), holds: ["admin"], tenants: "all", note: "unnamed: the operator log cannot tell its holders apart" }));
  for (const key of m.keys) identities.push({ source: "management keys", identity: key.name, holds: [...key.scopes], tenants: key.tenants !== undefined ? [...key.tenants] : "all" });
  if (m.clientCertAuthOnly) identities.push({ source: "management client certificates", identity: "any certificate that chains to [management] tls_ca", holds: ["admin"], tenants: "all", note: "client_cert_auth_only: a verified certificate alone admits, with every scope" });
  if (m.jwt.enabled) {
    for (const [claim, scopes] of Object.entries(m.jwt.scopes).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      identities.push({ source: `JWT claim (${m.jwt.scopeClaims.join(", ") || "scope"})`, identity: claim, holds: [...scopes], tenants: m.jwt.tenants[claim] !== undefined ? [...m.jwt.tenants[claim]!] : "all" });
    }
  }
  let dashboard: Record<string, unknown> = { enabled: d.enabled, auth: d.auth.kind };
  let roles: DashboardRoleMap | undefined;
  let tenantMap: Record<string, string[]> | undefined;
  let fallback: "none" | "viewer" | "analyst" | "admin" | undefined;
  if (d.auth.kind === "basic") dashboard = { ...dashboard, accounts: [{ identity: d.auth.username, role: d.role, tenants: d.tenants.length > 0 ? d.tenants : "all" }] };
  else if (d.auth.kind === "token") dashboard = { ...dashboard, accounts: [{ identity: "(bearer token holder)", role: d.role, tenants: d.tenants.length > 0 ? d.tenants : "all" }] };
  else if (d.auth.kind === "none" || d.auth.kind === "default") dashboard = { ...dashboard, accounts: [{ identity: d.auth.kind === "none" ? "anyone who reaches it" : "anyone on this host (loopback)", role: d.role, tenants: "all" }] };
  else if (d.auth.kind === "oidc") {
    roles = d.oidc.roles;
    tenantMap = d.oidc.tenants;
    fallback = d.oidc.defaultRole;
    dashboard = { ...dashboard, issuer: origin(d.oidc.issuer), roleClaim: d.oidc.roleClaim || "groups", roles: roleMapView(roles), defaultRole: fallback, tenants: tenantMap, allowedDomains: d.oidc.allowedDomains };
  } else if (d.auth.kind === "saml") {
    roles = d.saml.roles;
    tenantMap = d.saml.tenants;
    fallback = d.saml.defaultRole;
    dashboard = { ...dashboard, idp: d.saml.idpEntityId || origin(d.saml.idpMetadataUrl) || "metadata file", groupsAttribute: d.saml.groupsAttribute, roles: roleMapView(roles), defaultRole: fallback, tenants: tenantMap };
  } else if (d.auth.kind === "forward_auth") {
    roles = d.forwardAuth.roles;
    tenantMap = d.forwardAuth.tenants;
    fallback = d.forwardAuth.defaultRole;
    dashboard = { ...dashboard, trustedProxies: d.forwardAuth.trustedProxies.length, groupsHeader: d.forwardAuth.groupsHeader, roles: roleMapView(roles), defaultRole: fallback, tenants: tenantMap };
  }
  let scim: Record<string, unknown> = { enabled: d.scim.enabled };
  if (d.scim.enabled) {
    const directory = context.options.scim ?? (d.scim.store === "file" ? readScimFile(d.scim.path) : { error: `the directory is kept in ${d.scim.store}, which is not read offline` });
    if ("error" in directory) scim = { ...scim, store: d.scim.store, error: directory.error };
    else {
      const groupsOf = (id: string): string[] => directory.groups.filter((group) => group.members.includes(id)).map((group) => group.displayName).sort();
      scim = {
        ...scim,
        store: d.scim.store,
        users: [...directory.users]
          .sort((a, b) => (a.userName < b.userName ? -1 : a.userName > b.userName ? 1 : 0))
          .map((user) => {
            const groups = groupsOf(user.id);
            return {
              userName: user.userName,
              active: user.active,
              groups,
              role: user.active ? (mapRole(groups, roles, fallback) ?? "none") : "none (inactive)",
              tenants: mapTenants(groups, tenantMap) ?? "none",
              ...(user.lastModified !== undefined ? { lastModified: new Date(user.lastModified).toISOString() } : {}),
            };
          }),
        groups: directory.groups.map((group) => ({ name: group.displayName, members: group.members.length })).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
      };
    }
  }
  const sessions = context.oplog.inPeriod.filter((entry) => entry.action === "dashboard.login" || entry.action === "dashboard.logout" || entry.action.startsWith("scim."));
  return {
    management: { enabled: m.enabled, authentication: m.clientCertAuthOnly ? "client certificate" : "API key or bearer token", identities },
    dashboard,
    scim,
    tenants: { sensor: config.sensor.tenant || null, configured: Object.keys(config.tenants).sort() },
    signIns: { source: context.oplog.enabled ? "operator log: dashboard.login, dashboard.logout, scim.*" : "unavailable: the operator log is off", inPeriod: sessions.length, byIdentity: countBy(sessions.filter((entry) => entry.action === "dashboard.login").map((entry) => entry.actor)) },
  };
}

function countBy(values: readonly string[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const value of [...values].sort()) out[value] = (out[value] ?? 0) + 1;
  return out;
}

function oplogSection(context: EvidenceContext): unknown {
  const log = context.oplog;
  if (!log.enabled) return { enabled: false, note: "the operator log is off: set [oplog] path" };
  const first = log.inPeriod[0];
  const last = log.inPeriod.at(-1);
  return {
    enabled: true,
    files: log.files.map((file) => basename(file)),
    chain: log.verification ?? null,
    extract: {
      file: "oplog/extract.jsonl",
      entries: log.inPeriod.length,
      firstSeq: first?.seq ?? null,
      lastSeq: last?.seq ?? null,
      // The entry before the first in the extract: the extract links to it, and an auditor holding
      // the previous period's bundle can check that the two join.
      prev: first?.prev ?? null,
      head: last?.hash ?? null,
      truncated: log.truncated,
    },
    anchors: {
      configured: context.config.oplog.anchor.enabled,
      tsa: context.config.oplog.anchor.enabled ? origin(context.config.oplog.anchor.tsaUrl) : null,
      records: log.anchorRecords.length,
      verification: log.anchors ?? null,
      note: log.anchorsNote ?? null,
      file: "oplog/anchors.jsonl",
    },
    actions: countBy(log.inPeriod.map((entry) => entry.action)),
  };
}

function anchorsInPeriod(context: EvidenceContext): OperatorLogAnchorRecord[] {
  const log = context.oplog;
  const first = log.inPeriod[0]?.seq;
  const last = log.inPeriod.at(-1)?.seq;
  return log.anchorRecords.filter((anchor) => {
    const at = Date.parse(anchor.genTime);
    return (at >= context.fromMs && at <= context.toMs) || (first !== undefined && last !== undefined && anchor.seq >= first && anchor.seq <= last);
  }).map((anchor) => ({ ...anchor, tsa: origin(anchor.tsa) || anchor.tsa }));
}

/** The oldest record in the file store, read straight from its files (opened with the store key when sealed). */
async function oldestInFileStore(config: HackerpotConfig): Promise<OldestRecord> {
  const live = effectiveFilePath(config);
  const files = [...listArchives(live).reverse(), ...(existsSync(live) ? [live] : [])];
  let cipher: RecordCipher | undefined;
  try {
    const options = fileEncryption(config);
    if (options !== undefined) cipher = new RecordCipher(options);
  } catch (error) {
    return { store: "file", source: "file read", error: `the store key could not be read: ${(error as Error).message}` };
  }
  for (const file of files) {
    let oldest: string | undefined;
    let unreadable = 0;
    try {
      await forEachLine(file, (line) => {
        if (line.trim() === "") return;
        const text = cipher !== undefined ? cipher.open(line) : line;
        if (text === undefined) {
          unreadable += 1;
          return;
        }
        try {
          const record = JSON.parse(text) as { timestamp?: unknown; annotation?: unknown };
          if (typeof record.timestamp === "string" && record.annotation === undefined) {
            oldest = record.timestamp;
            return false;
          }
        } catch {
          // A damaged line is not the oldest record.
        }
        return undefined;
      });
    } catch (error) {
      return { store: "file", source: "file read", error: `${basename(file)}: ${(error as Error).message}` };
    }
    if (oldest !== undefined) return { store: "file", oldest, source: `file read (${basename(file)})` };
    if (unreadable > 0) return { store: "file", source: "file read", error: `${basename(file)}: ${unreadable} sealed line(s) no configured key opens` };
  }
  return { store: "file", source: "file read" };
}

async function retentionSection(context: EvidenceContext): Promise<unknown> {
  const { config, report, toMs, oldestRecords } = context;
  const retentionOf = (store: string): number => {
    const s = config.store;
    if (store === "file") return effectiveRetentionSeconds(config, s.file.maxArchiveAgeSeconds);
    if (store === "redis") return effectiveRetentionSeconds(config, s.redis.retentionSeconds);
    if (store === "elastic") return effectiveRetentionSeconds(config, s.elastic.retentionSeconds);
    if (store === "memory") return effectiveRetentionSeconds(config, s.memory.retentionSeconds);
    // `served`: every enabled store read together; the longest positive retention bounds them.
    const all = [s.file.enabled ? retentionOf("file") : -1, s.redis.enabled ? retentionOf("redis") : -1, s.elastic.enabled ? retentionOf("elastic") : -1, retentionOf("memory")].filter((value) => value >= 0);
    return all.includes(0) ? 0 : Math.max(0, ...all);
  };
  const proof = oldestRecords.map((record) => {
    const retentionSeconds = retentionOf(record.store);
    const at = record.oldest !== undefined ? Date.parse(record.oldest) : undefined;
    const ageSeconds = at !== undefined && Number.isFinite(at) ? secondsBetween(at, toMs) : null;
    return {
      store: record.store,
      source: record.source,
      oldest: record.oldest ?? null,
      ageSeconds,
      retentionSeconds,
      withinRetention: record.error !== undefined || retentionSeconds === 0 ? null : ageSeconds === null ? true : ageSeconds <= retentionSeconds + RETENTION_GRACE_SECONDS,
      ...(record.error !== undefined ? { error: record.error } : {}),
    };
  });
  const sweeps = context.oplog.inPeriod.filter((entry) => entry.action === "retention.sweep").map((entry) => ({ at: entry.ts, store: entry.target ?? "", removedHits: Number(entry.detail?.["removedHits"] ?? 0), removedScores: Number(entry.detail?.["removedScores"] ?? 0), cutoff: String(entry.detail?.["cutoff"] ?? "") }));
  const requests = context.oplog.inPeriod.filter((entry) => entry.action.startsWith("privacy.")).map((entry) => ({ at: entry.ts, action: entry.action, subject: entry.target ?? "", actor: entry.actor, outcome: entry.outcome, ...(typeof entry.detail?.["records"] === "number" ? { records: entry.detail["records"] } : {}) }));
  return {
    graceSeconds: RETENTION_GRACE_SECONDS,
    tenantOverride: config.sensor.tenant !== "" && (config.tenants[config.sensor.tenant]?.retentionSeconds ?? 0) > 0 ? { tenant: config.sensor.tenant, retentionSeconds: config.tenants[config.sensor.tenant]!.retentionSeconds } : null,
    stores: report.retention.stores,
    proof,
    sweeps,
    sweepsSource: report.retention.sweepsSource,
    privacy: { pseudonymize: report.privacy.pseudonymize, scope: report.privacy.scope, keyId: report.privacy.keyId ?? null, previousKeys: config.privacy.previousKeys.length, requests, counts: countBy(requests.map((request) => request.action)) },
  };
}

function encryptionSection(context: EvidenceContext): unknown {
  const { config, report } = context;
  const m = config.management;
  return {
    atRest: report.encryption.atRest,
    inTransit: report.encryption.inTransit,
    keyService: config.store.file.kms !== "" ? { scheme: config.store.file.kms.slice(0, config.store.file.kms.indexOf(":")), perTenant: config.store.file.kmsPerTenant } : null,
    tls: {
      management: { enabled: m.enabled && m.tlsCert !== "", clientAuth: m.clientAuth, clientCertAuthOnly: m.clientCertAuthOnly },
      metrics: { enabled: config.metrics.enabled && config.metrics.tlsCert !== "" },
      syslog: config.syslog.enabled ? { protocol: config.syslog.protocol, verifiesCertificate: config.syslog.protocol === "tls" ? config.syslog.rejectUnauthorized : null } : null,
    },
    fips: report.fips,
  };
}

async function changeControlSection(context: EvidenceContext): Promise<unknown> {
  const { config } = context;
  const settings = config.policyChange;
  let versions: readonly PolicyVersion[] | undefined = context.options.policyVersions;
  let versionsSource = versions !== undefined ? "the running service's history" : "";
  if (versions === undefined && settings.history.store === "file") {
    versionsSource = "the history file";
    versions = readPolicyHistoryFile(settings.history.path);
  }
  if (versions === undefined) versionsSource = settings.history.store === "memory" ? "unavailable: the history is kept in memory and forgotten on restart" : `unavailable offline: the history is kept in ${settings.history.store}`;
  const all = [...(versions ?? [])].sort((a, b) => a.seq - b.seq);
  const inPeriod = all.filter((version) => {
    const at = Date.parse(version.createdAt);
    return at >= context.fromMs && at <= context.toMs;
  });
  // The version in force when the period began, so the first change in it has a "before".
  const before = all.filter((version) => Date.parse(version.createdAt) < context.fromMs).at(-1);
  const view = (version: PolicyVersion): Record<string, unknown> => ({
    id: version.id,
    createdAt: version.createdAt,
    author: version.author,
    source: version.source,
    reason: version.reason,
    hash: version.hash,
    ...(version.rollbackOf !== undefined ? { rollbackOf: version.rollbackOf } : {}),
    ...(version.proposal !== undefined ? { proposal: version.proposal } : {}),
    approvedBy: version.approvedBy ?? [],
  });
  const policyEntries = context.oplog.inPeriod.filter((entry) => entry.action.startsWith("policy."));
  const reloads = context.oplog.inPeriod
    .filter((entry) => entry.action === "config.reload" || entry.action === "secrets.rotate")
    .map((entry) => ({ at: entry.ts, seq: entry.seq, action: entry.action, actor: entry.actor, outcome: entry.outcome, applied: entry.detail?.["applied"] ?? [], requiresRestart: entry.detail?.["requiresRestart"] ?? [] }));
  const unapproved = inPeriod.filter((version) => version.source !== "file" && (version.approvedBy ?? []).length === 0);
  return {
    settings: { requireApproval: settings.requireApproval, approversMin: settings.approversMin, history: settings.history.store, shadowSeconds: settings.shadowSeconds, proposalTtlSeconds: settings.proposalTtlSeconds },
    configHash: context.report.config.hash,
    versionsSource,
    versionAtStart: before !== undefined ? view(before) : null,
    versions: inPeriod.map(view),
    appliedWithoutApproval: unapproved.map((version) => version.id),
    policyEvents: policyEntries.map((entry) => ({ at: entry.ts, seq: entry.seq, action: entry.action, actor: entry.actor, outcome: entry.outcome, target: entry.target ?? null })),
    configReloads: reloads,
  };
}

function readPolicyHistoryFile(path: string): PolicyVersion[] {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return [];
  }
  const versions: PolicyVersion[] = [];
  for (const line of text.split("\n")) {
    if (line.trim() === "") continue;
    try {
      const { type, ...rest } = JSON.parse(line) as Record<string, unknown>;
      if (type === "version" && typeof rest["seq"] === "number" && typeof rest["hash"] === "string" && typeof rest["createdAt"] === "string") versions.push(rest as unknown as PolicyVersion);
    } catch {
      // A damaged line is the history's problem to report; the evidence lists what it can read.
    }
  }
  return versions;
}

// ---- legal holds, config change control, access grants ------------------------------------

/** An address or a pseudonym in free text (a hold's reason), masked: the bundle names no address. */
function maskAddresses(text: string): string {
  return text
    .replace(/\bph:[A-Za-z0-9:./~_-]+/g, "«address»")
    .replace(/[0-9A-Fa-f:.]*[:.][0-9A-Fa-f:.]+/g, (match) => (isIP(match.replace(/^[:.]+|[:.]+$/g, "")) !== 0 ? "«address»" : match));
}

/** True when `at` (ISO-8601) is inside the period. */
function inPeriod(context: EvidenceContext, at: string | undefined): boolean {
  if (at === undefined) return false;
  const ms = Date.parse(at);
  return ms >= context.fromMs && ms <= context.toMs;
}

/** Before or at the end of the period. */
function byEnd(context: EvidenceContext, at: string | undefined): boolean {
  return at !== undefined && Date.parse(at) <= context.toMs;
}

/** Reads a JSON state file offline; undefined when it does not exist yet. */
function readStateFile(path: string): { value?: unknown; error?: string } {
  if (path === "" || !existsSync(path)) return {};
  try {
    return { value: JSON.parse(readFileSync(path, "utf8")) as unknown };
  } catch (error) {
    return { error: `${basename(path)} cannot be read: ${(error as Error).message}` };
  }
}

/** The oplog entries of the period whose action starts with one of `prefixes`, without their detail. */
function eventsOf(context: EvidenceContext, prefixes: readonly string[]): Array<{ at: string; seq: number; action: string; actor: string; target: string | null; outcome?: string | undefined }> {
  return context.oplog.inPeriod
    .filter((entry) => prefixes.some((prefix) => entry.action.startsWith(prefix)))
    .map((entry) => ({ at: entry.ts, seq: entry.seq, action: entry.action, actor: entry.actor, target: entry.target ?? null, ...(entry.outcome !== undefined ? { outcome: entry.outcome } : {}) }));
}

function legalHoldsSection(context: EvidenceContext): unknown {
  const { config } = context;
  if (!config.holds.enabled) return { enabled: false, note: "[holds] is off: no legal hold can be set" };
  let holds: readonly LegalHold[] = [];
  let source: string;
  let error: string | undefined;
  if (context.options.holds !== undefined) {
    holds = context.options.holds;
    source = "the running service's holds";
  } else {
    source = "the holds file";
    const read = readStateFile(config.holds.path);
    const doc = read.value as { format?: unknown; holds?: unknown } | undefined;
    if (read.error !== undefined) error = read.error;
    else if (doc !== undefined && (doc === null || typeof doc !== "object" || doc.format !== HOLDS_FILE_FORMAT || !Array.isArray(doc.holds))) error = `${basename(config.holds.path)} is not a ${HOLDS_FILE_FORMAT} file`;
    else if (doc !== undefined) holds = (doc.holds as LegalHold[]).filter((hold) => typeof hold?.id === "string" && typeof hold.at === "string" && hold.selector !== null && typeof hold.selector === "object");
  }
  // Each hold as of the end of the period: set by then, and not lifted or expired before it began.
  const stateAtEnd = (hold: LegalHold): "active" | "lifted" | "expired" => (byEnd(context, hold.liftedAt) ? "lifted" : byEnd(context, hold.expiresAt) ? "expired" : "active");
  const relevant = holds.filter((hold) => byEnd(context, hold.at) && !(hold.liftedAt !== undefined && Date.parse(hold.liftedAt) < context.fromMs) && !(hold.expiresAt !== undefined && Date.parse(hold.expiresAt) < context.fromMs));
  const rows = [...relevant]
    .sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : a.id < b.id ? -1 : 1))
    .map((hold) => {
      const state = stateAtEnd(hold);
      return {
        id: hold.id,
        state,
        reason: maskAddresses(hold.reason),
        by: hold.by,
        at: hold.at,
        expiresAt: hold.expiresAt ?? null,
        // Counts and ranges only, as the operator log records them: never an address.
        selector: describeSelector(hold.selector),
        ...(state === "lifted" ? { liftedAt: hold.liftedAt, liftedBy: hold.liftedBy ?? null, liftReason: hold.liftReason !== undefined ? maskAddresses(hold.liftReason) : null } : {}),
      };
    });
  return {
    enabled: true,
    source,
    ...(error !== undefined ? { error } : {}),
    counts: {
      activeAtEnd: rows.filter((row) => row.state === "active").length,
      setInPeriod: relevant.filter((hold) => inPeriod(context, hold.at)).length,
      liftedInPeriod: relevant.filter((hold) => inPeriod(context, hold.liftedAt)).length,
      expiredInPeriod: relevant.filter((hold) => hold.liftedAt === undefined && inPeriod(context, hold.expiresAt)).length,
    },
    holds: rows,
    retention: holdRetention(config),
    events: eventsOf(context, ["hold."]),
  };
}

/** How each enabled store's retention treats a hold. */
function holdRetention(config: HackerpotConfig): Array<{ store: string; honoured: boolean; how: string }> {
  const s = config.store;
  const out: Array<{ store: string; honoured: boolean; how: string }> = [];
  if (s.memory.retentionSeconds > 0) out.push({ store: "memory", honoured: true, how: "held hits are kept by the expiry" });
  if (s.file.enabled) out.push({ store: "file", honoured: true, how: "a segment holding a held record is never pruned" });
  if (s.redis.enabled) out.push({ store: "redis", honoured: true, how: "held entries are moved aside by the sweep" });
  if (s.elastic.enabled) {
    const ilm = s.elastic.ilm && effectiveRetentionSeconds(config, s.elastic.retentionSeconds) > 0;
    out.push({ store: "elastic", honoured: !ilm, how: ilm ? "ILM deletes whole indices and cannot skip a held document" : "the sweep leaves out held documents" });
  }
  if (s.postgres.enabled) out.push({ store: "postgres", honoured: true, how: "a partition holding a held row is not dropped; only its other rows are deleted" });
  if (s.clickhouse.enabled) out.push({ store: "clickhouse", honoured: true, how: "the table TTL is removed and a sweep leaves out held rows" });
  return out;
}

/** The parts of a config change the bundle reads, from the state file or the running service. */
interface ChangeRecord {
  id: string;
  status: string;
  areas: string[];
  proposedAt: string;
  expiresAt: string;
  fileHash?: string;
  proposer?: { name: string; at: string } | undefined;
  approvals?: Array<{ by: string; at: string; breakGlass?: true }>;
  decision?: { status: string; by: string; at: string } | undefined;
  diff?: Array<{ path: string }>;
}

function readChangeState(path: string): { changes: ChangeRecord[]; error?: string } {
  const read = readStateFile(path);
  if (read.error !== undefined) return { changes: [], error: read.error };
  if (read.value === undefined) return { changes: [] };
  const state = read.value as { version?: unknown; changes?: unknown };
  if (state === null || typeof state !== "object" || state.version !== 1 || !Array.isArray(state.changes)) return { changes: [], error: `${basename(path)} is not a change-control state file` };
  return { changes: (state.changes as ChangeRecord[]).filter((change) => typeof change?.id === "string" && typeof change.proposedAt === "string" && Array.isArray(change.areas)) };
}

function configChangesSection(context: EvidenceContext): unknown {
  const { config } = context;
  const settings = config.changeControl;
  if (!settings.enabled) return { enabled: false, note: "[change_control] is off: a reload applies every part of the file without a second approval" };
  const read = context.options.changes !== undefined ? { changes: [...context.options.changes] as ChangeRecord[] } : readChangeState(settings.statePath);
  // A change as of the end of the period: a decision made after it does not count yet.
  const statusAtEnd = (change: ChangeRecord): string => {
    if (change.decision !== undefined && byEnd(context, change.decision.at)) return change.decision.status;
    return byEnd(context, change.expiresAt) ? "expired" : "pending";
  };
  const relevant = read.changes.filter((change) => {
    if (!byEnd(context, change.proposedAt)) return false;
    // Decided, or lapsed unanswered, before the period began: not part of it.
    return Date.parse(change.decision?.at ?? change.expiresAt) >= context.fromMs;
  });
  const rows = [...relevant]
    .sort((a, b) => (a.proposedAt < b.proposedAt ? -1 : a.proposedAt > b.proposedAt ? 1 : a.id < b.id ? -1 : 1))
    .map((change) => {
      const approvals = (change.approvals ?? []).filter((approval) => byEnd(context, approval.at));
      return {
        id: change.id,
        status: statusAtEnd(change),
        areas: [...change.areas],
        proposedAt: change.proposedAt,
        expiresAt: change.expiresAt,
        proposer: change.proposer !== undefined && byEnd(context, change.proposer.at) ? change.proposer.name : null,
        approvals: approvals.map((approval) => ({ by: approval.by, at: approval.at, ...(approval.breakGlass === true ? { breakGlass: true } : {}) })),
        decision: change.decision !== undefined && byEnd(context, change.decision.at) ? { status: change.decision.status, by: change.decision.by, at: change.decision.at } : null,
        // How many settings it touched; the values, before and after, stay in the state file.
        settingsChanged: Array.isArray(change.diff) ? change.diff.length : null,
      };
    });
  return {
    enabled: true,
    settings: { areas: [...settings.areas], approversMin: settings.approversMin, pendingTtlSeconds: settings.pendingTtlSeconds, breakGlass: settings.breakGlass },
    source: context.options.changes !== undefined ? "the running service's change control" : "the change-control state file",
    ...(read.error !== undefined ? { error: read.error } : {}),
    counts: countBy(rows.map((row) => row.status)),
    changes: rows,
    events: eventsOf(context, ["change."]),
  };
}

/** The parts of a grant the bundle reads. */
type GrantRecord = Pick<AccessGrant, "id" | "identity" | "scope" | "durationSeconds" | "reason" | "status" | "requestedAt" | "requestExpiresAt" | "approvedBy" | "approvedAt" | "expiresAt" | "endedBy" | "endedAt">;

function readGrantState(path: string): { grants: GrantRecord[]; error?: string } {
  const read = readStateFile(path);
  if (read.error !== undefined) return { grants: [], error: read.error };
  if (read.value === undefined) return { grants: [] };
  const state = read.value as { version?: unknown; grants?: unknown };
  if (state === null || typeof state !== "object" || state.version !== 1 || !Array.isArray(state.grants)) return { grants: [], error: `${basename(path)} is not an access-grant state file` };
  return { grants: (state.grants as GrantRecord[]).filter((grant) => typeof grant?.id === "string" && typeof grant.requestedAt === "string") };
}

function accessGrantsSection(context: EvidenceContext): unknown {
  const { config } = context;
  const settings = config.access;
  if (!settings.enabled || !config.management.enabled) return { enabled: false, note: settings.enabled ? "the management API is off, so no grant can be used" : "[access] is off: no elevation can be requested" };
  const read = context.options.grants !== undefined ? { grants: [...context.options.grants] as GrantRecord[] } : readGrantState(settings.statePath);
  /** A grant as of the end of the period. */
  const statusAtEnd = (grant: GrantRecord): string => {
    const ended = byEnd(context, grant.endedAt);
    if (grant.approvedAt !== undefined && byEnd(context, grant.approvedAt)) return ended ? "revoked" : byEnd(context, grant.expiresAt) ? "expired" : "active";
    return ended ? "rejected" : byEnd(context, grant.requestExpiresAt) ? "expired" : "requested";
  };
  const endOf = (grant: GrantRecord): string | undefined => grant.endedAt ?? (grant.approvedAt !== undefined ? grant.expiresAt : grant.requestExpiresAt);
  const relevant = read.grants.filter((grant) => {
    if (!byEnd(context, grant.requestedAt)) return false;
    const end = endOf(grant);
    return end === undefined || Date.parse(end) >= context.fromMs;
  });
  const uses = countBy(context.oplog.inPeriod.filter((entry) => entry.action === "access.use").map((entry) => String(entry.detail?.["grant"] ?? entry.target ?? "")));
  const rows = [...relevant]
    .sort((a, b) => (a.requestedAt < b.requestedAt ? -1 : a.requestedAt > b.requestedAt ? 1 : a.id < b.id ? -1 : 1))
    .map((grant) => {
      const approved = grant.approvedAt !== undefined && byEnd(context, grant.approvedAt);
      const ended = byEnd(context, grant.endedAt);
      return {
        id: grant.id,
        identity: grant.identity,
        scope: grant.scope,
        durationSeconds: grant.durationSeconds,
        reason: maskAddresses(grant.reason ?? ""),
        status: statusAtEnd(grant),
        requestedAt: grant.requestedAt,
        approvedBy: approved ? (grant.approvedBy ?? null) : null,
        approvedAt: approved ? grant.approvedAt : null,
        expiresAt: approved ? (grant.expiresAt ?? null) : null,
        endedBy: ended ? (grant.endedBy ?? null) : null,
        endedAt: ended ? grant.endedAt : null,
        usesInPeriod: uses[grant.id] ?? 0,
      };
    });
  return {
    enabled: true,
    settings: { maxDurationSeconds: settings.maxDurationSeconds, requestTtlSeconds: settings.requestTtlSeconds },
    source: context.options.grants !== undefined ? "the running service's grants" : "the access-grant state file",
    ...(read.error !== undefined ? { error: read.error } : {}),
    counts: {
      requested: relevant.filter((grant) => inPeriod(context, grant.requestedAt)).length,
      approved: relevant.filter((grant) => inPeriod(context, grant.approvedAt)).length,
      rejected: relevant.filter((grant) => grant.approvedAt === undefined && inPeriod(context, grant.endedAt)).length,
      revoked: relevant.filter((grant) => grant.approvedAt !== undefined && inPeriod(context, grant.endedAt)).length,
      expired: relevant.filter((grant) => grant.endedAt === undefined && inPeriod(context, grant.approvedAt !== undefined ? grant.expiresAt : grant.requestExpiresAt)).length,
    },
    grants: rows,
    events: eventsOf(context, ["access."]).filter((event) => event.action !== "access.use"),
    usesInPeriod: Object.values(uses).reduce((sum, n) => sum + n, 0),
  };
}

/**
 * Secret-shaped values in the change-control state: a pending change holds the proposed tables,
 * credentials included, which the config does not yet carry. The sections never read them; they
 * are scrubbed as a second net.
 */
function changeStateSecrets(config: HackerpotConfig): string[] {
  if (!config.changeControl.enabled) return [];
  const read = readStateFile(config.changeControl.statePath);
  const state = read.value as { approved?: { values?: unknown }; changes?: Array<{ values?: unknown }> } | undefined;
  if (state === undefined || state === null || typeof state !== "object") return [];
  const out = new Set<string>();
  const walk = (node: unknown, secret: boolean, depth: number): void => {
    if (depth > 12) return;
    if (typeof node === "string") {
      if (secret && node.length >= MIN_SCRUB_CHARS) out.add(node);
      return;
    }
    // The rule `configSecretValues` applies: a secret-named key marks its own string, the strings
    // of a list under it and a table of nothing but strings under it, never a whole subtree.
    if (Array.isArray(node)) node.forEach((entry) => walk(entry, secret && typeof entry === "string", depth + 1));
    else if (node !== null && typeof node === "object") {
      const values = Object.values(node);
      const strings = values.length > 0 && values.every((value) => typeof value === "string");
      for (const [key, value] of Object.entries(node)) walk(value, (secret && strings) || SECRET_NAME.test(key.toLowerCase().replace(/[_.]/g, "")), depth + 1);
    }
  };
  walk(state.approved?.values, false, 0);
  for (const change of Array.isArray(state.changes) ? state.changes : []) walk(change?.values, false, 0);
  return [...out];
}

async function backupHeader(path: string): Promise<Record<string, unknown> | undefined> {
  let header: Record<string, unknown> | undefined;
  try {
    await forEachLine(path, (line) => {
      try {
        const parsed = JSON.parse(line) as Record<string, unknown>;
        if (parsed["format"] === BACKUP_FORMAT) header = parsed;
      } catch {
        // Not a backup.
      }
      return false;
    });
  } catch {
    return undefined;
  }
  return header;
}

async function backupsSection(context: EvidenceContext): Promise<unknown> {
  const { config, toMs } = context;
  const paths = context.options.backupPaths ?? config.compliance.backupPaths;
  const candidates: string[] = [];
  const problems: string[] = [];
  for (const path of paths) {
    try {
      const stat = statSync(path);
      if (stat.isDirectory()) for (const name of readdirSync(path).sort()) {
        if (/\.(jsonl|ndjson|gz|bak|backup)$/i.test(name)) candidates.push(join(path, name));
      }
      else candidates.push(path);
    } catch (error) {
      problems.push(`${path}: ${(error as NodeJS.ErrnoException).code ?? (error as Error).message}`);
    }
  }
  const hash = configHash(config);
  const found: Array<{ file: string; created: string; version: string; configMatches: boolean; encryption: string; bytes: number }> = [];
  for (const file of candidates.slice(0, 1000)) {
    const header = await backupHeader(file);
    if (header === undefined || typeof header["created"] !== "string") continue;
    const created = Date.parse(header["created"]);
    // A backup made after the period is not evidence for it.
    if (!Number.isFinite(created) || created > toMs) continue;
    const encryption = (header["encryption"] as { mode?: unknown } | undefined)?.mode;
    found.push({ file: basename(file), created: header["created"], version: String(header["version"] ?? ""), configMatches: header["configHash"] === hash, encryption: typeof encryption === "string" ? encryption : "unknown", bytes: statSync(file).size });
  }
  found.sort((a, b) => (a.created < b.created ? -1 : a.created > b.created ? 1 : 0));
  const newest = found.at(-1);
  return {
    paths: [...paths],
    maxAgeSeconds: config.compliance.maxBackupAgeSeconds,
    newest: newest !== undefined ? { ...newest, ageSeconds: secondsBetween(Date.parse(newest.created), toMs) } : null,
    inPeriod: found.filter((backup) => Date.parse(backup.created) >= context.fromMs).length,
    backups: found.slice(-100),
    problems,
    verify: "hackerpot backup restore <file> (a dry run without --yes) checks every record, hash and the operator log's chain",
  };
}

function supplyChainSection(context: EvidenceContext): unknown {
  const files = (context.options.supplyChainFiles ?? []).map((path) => {
    try {
      const data = readFileSync(path);
      return { file: basename(path), sha256: sha256(data), bytes: data.length };
    } catch (error) {
      return { file: basename(path), error: (error as NodeJS.ErrnoException).code ?? (error as Error).message };
    }
  });
  return { version: VERSION, release: context.report.sbom, files };
}

// ---- the built-in checks ------------------------------------------------------------------

interface RetentionView {
  stores: Array<{ store: string; enabled: boolean; retentionSeconds: number }>;
  proof: Array<{ store: string; withinRetention: boolean | null; ageSeconds: number | null; retentionSeconds: number }>;
}

const BUILT_IN_CHECKS: EvidenceCheck[] = [
  {
    id: "retention",
    title: "Captured data is kept no longer than configured, and deleted",
    references: { soc2: ["C1.2", "P4.2", "P4.3"], iso27001: ["A.5.33", "A.8.10"] },
    evidence: ["retention"],
    evaluate(context) {
      const view = context.section<RetentionView>("retention");
      const unbounded = (view?.stores ?? []).filter((store) => store.enabled && store.store !== "memory" && store.retentionSeconds === 0).map((store) => store.store);
      const over = (view?.proof ?? []).filter((row) => row.withinRetention === false);
      if (unbounded.length > 0) return { status: "fail", note: `${unbounded.join(", ")} keep${unbounded.length === 1 ? "s" : ""} records with no age limit` };
      if (over.length > 0) return { status: "fail", note: over.map((row) => `${row.store} holds a record ${Math.round((row.ageSeconds ?? 0) / 86_400)} days old, past its ${Math.round(row.retentionSeconds / 86_400)}-day retention`).join("; ") };
      const proven = (view?.proof ?? []).filter((row) => row.withinRetention === true).map((row) => row.store);
      return { status: "pass", note: proven.length > 0 ? `oldest record within retention in ${proven.join(", ")}` : "every enabled store has an age limit; no store was probed for its oldest record" };
    },
  },
  {
    id: "privacy-requests",
    title: "Data-subject access and erasure requests are recorded",
    references: { soc2: ["P5.1", "P4.3"], iso27001: ["A.5.34"] },
    evidence: ["retention", "oplog-extract"],
    evaluate(context) {
      if (!context.oplog.enabled) return { status: "fail", note: "requests are not recorded: the operator log is off" };
      const count = context.oplog.inPeriod.filter((entry) => entry.action.startsWith("privacy.")).length;
      return { status: "pass", note: `${count} request(s) recorded in the period; addresses ${context.config.privacy.pseudonymize ? "pseudonymised" : "kept in clear"}` };
    },
  },
  {
    id: "operator-log",
    title: "The administrative audit trail is complete and unaltered",
    references: { soc2: ["CC7.2", "CC4.1"], iso27001: ["A.8.15", "A.5.28"] },
    evidence: ["oplog", "oplog-extract"],
    evaluate(context) {
      const log = context.oplog;
      if (!log.enabled) return { status: "fail", note: "the operator log is off" };
      if (log.verification === undefined) return { status: "fail", note: "the operator log has no file yet" };
      if (!log.verification.ok) return { status: "fail", note: `chain broken: ${log.verification.problem?.reason ?? "unknown"}` };
      return { status: "pass", note: `chain intact over ${log.verification.entries} entries; ${log.inPeriod.length} in the period` };
    },
  },
  {
    id: "oplog-anchoring",
    title: "The audit trail is time-stamped by an outside authority",
    references: { soc2: ["CC7.2"], iso27001: ["A.8.15", "A.5.28"] },
    evidence: ["oplog", "oplog-anchors"],
    evaluate(context) {
      const log = context.oplog;
      if (!context.config.oplog.anchor.enabled && log.anchorRecords.length === 0) return { status: "not-applicable", note: "[oplog.anchor] is not configured; keep each bundle's head hash somewhere else instead" };
      if (log.anchors === undefined) return { status: "fail", note: log.anchorsNote ?? "no anchor has been written" };
      if (!log.anchors.ok) return { status: "fail", note: log.anchors.problems[0]?.reason ?? "an anchor does not verify" };
      const inPeriod = log.anchorRecords.filter((anchor) => {
        const at = Date.parse(anchor.genTime);
        return at >= context.fromMs && at <= context.toMs;
      }).length;
      if (log.inPeriod.length > 0 && inPeriod === 0) return { status: "fail", note: "no anchor was made during the period" };
      return { status: "pass", note: `${log.anchors.verified} anchor(s) verified, ${inPeriod} in the period` };
    },
  },
  {
    id: "key-inventory",
    title: "Every access key is named, scoped and within its validity",
    references: { soc2: ["CC6.1", "CC6.2"], iso27001: ["A.5.16", "A.5.17"] },
    evidence: ["keys"],
    evaluate(context) {
      const m = context.config.management;
      if (!m.enabled && m.keys.length === 0 && m.apiKeys.length === 0) return { status: "not-applicable", note: "the management API is off and holds no keys" };
      const expired = context.report.keys.management.filter((key) => key.expired).map((key) => key.name);
      if (expired.length > 0) return { status: "fail", note: `expired keys still configured: ${expired.join(", ")}` };
      if (m.apiKeys.length > 0) return { status: "fail", note: `${m.apiKeys.length} unnamed api_keys cannot be attributed; use [[management.keys]]` };
      return { status: "pass", note: `${m.keys.length} named key(s), none expired` };
    },
  },
  {
    id: "key-rotation",
    title: "Access keys are rotated within the configured age",
    references: { soc2: ["CC6.1"], iso27001: ["A.5.17"] },
    evidence: ["keys"],
    evaluate(context) {
      const max = context.config.compliance.maxKeyAgeSeconds;
      const view = context.section<{ keys: KeyRow[] }>("keys");
      const keys = view?.keys ?? [];
      if (keys.length === 0) return { status: "not-applicable", note: "no management keys are configured" };
      if (max === 0) return { status: "not-applicable", note: "[compliance] max_key_age is 0" };
      if (!context.oplog.enabled) return { status: "fail", note: "key ages cannot be shown: the operator log is off" };
      const old = keys.filter((key) => key.ageSeconds !== null && key.ageSeconds > max);
      if (old.length > 0) return { status: "fail", note: `older than ${Math.round(max / 86_400)} days: ${old.map((key) => `${key.name} (${key.ageIsLowerBound ? "at least " : ""}${Math.round((key.ageSeconds ?? 0) / 86_400)} days)`).join(", ")}` };
      return { status: "pass", note: `every key renewed within ${Math.round(max / 86_400)} days` };
    },
  },
  {
    id: "access-review",
    title: "Every identity with access is listed with what it may do",
    references: { soc2: ["CC6.2", "CC6.3"], iso27001: ["A.5.15", "A.5.18", "A.8.2"] },
    evidence: ["access-review"],
    evaluate(context) {
      const { config } = context;
      if (config.management.apiKeys.length > 0) return { status: "fail", note: "unnamed api_keys hold admin and cannot be told apart" };
      if (config.dashboard.enabled && config.dashboard.auth.kind === "none") return { status: "fail", note: 'the dashboard runs with auth = "none": who has access is decided in front of it, not shown here' };
      if (config.dashboard.scim.enabled && config.dashboard.scim.store !== "file" && context.options.scim === undefined) return { status: "fail", note: `the SCIM directory (${config.dashboard.scim.store}) could not be read for the review` };
      return { status: "pass", note: "every key, mapping and provisioned user is in access-review.json" };
    },
  },
  {
    id: "authentication",
    title: "Operators authenticate, with MFA through single sign-on",
    references: { soc2: ["CC6.1", "CC6.6"], iso27001: ["A.8.5"] },
    evidence: ["access-review"],
    evaluate(context) {
      const control = context.report.controls.find((entry) => entry.id === "access-control");
      return { status: control?.status === "gap" ? "fail" : "pass", note: control?.note ?? "" };
    },
  },
  {
    id: "encryption-in-transit",
    title: "Data crossing a network is encrypted",
    references: { soc2: ["CC6.7"], iso27001: ["A.8.24"] },
    evidence: ["encryption"],
    evaluate(context) {
      const enabled = context.report.encryption.inTransit.filter((channel) => channel.enabled);
      if (enabled.length === 0) return { status: "not-applicable", note: "no listener or connection is enabled" };
      const plain = enabled.filter((channel) => channel.transport === "plaintext").map((channel) => channel.channel);
      return plain.length > 0 ? { status: "fail", note: `plaintext across a network: ${plain.join(", ")}` } : { status: "pass", note: `${enabled.length} channel(s): TLS, or loopback only` };
    },
  },
  {
    id: "encryption-at-rest",
    title: "Stored captures are encrypted",
    references: { soc2: ["CC6.1"], iso27001: ["A.8.24"] },
    evidence: ["encryption"],
    evaluate(context) {
      const stores = context.report.encryption.atRest.filter((row) => row.enabled && row.store !== "operator log");
      if (stores.length === 0) return { status: "not-applicable", note: "no persistent store is enabled" };
      const plain = stores.filter((row) => row.status === "plaintext").map((row) => row.store);
      return plain.length > 0 ? { status: "fail", note: `stored without encryption: ${plain.join(", ")}` } : { status: "pass", note: stores.map((row) => `${row.store}: ${row.status}`).join("; ") };
    },
  },
  {
    id: "change-control",
    title: "Policy changes are approved, versioned and kept",
    references: { soc2: ["CC8.1"], iso27001: ["A.8.32", "A.8.9"] },
    evidence: ["change-control"],
    evaluate(context) {
      const settings = context.config.policyChange;
      if (!settings.requireApproval) return { status: "fail", note: "[policy.change] require_approval is off: one person can change the policy" };
      if (settings.history.store === "memory") return { status: "fail", note: "the policy history is kept in memory and lost on restart" };
      const view = context.section<{ appliedWithoutApproval: string[] }>("change-control");
      if ((view?.appliedWithoutApproval ?? []).length > 0) return { status: "fail", note: `applied without an approval in the period: ${view!.appliedWithoutApproval.join(", ")}` };
      return { status: "pass", note: `approval by ${settings.approversMin} other, history in ${settings.history.store}` };
    },
  },
  {
    id: "legal-holds",
    title: "Records under a legal hold are kept from every deletion",
    references: { soc2: ["C1.1", "P4.2"], iso27001: ["A.5.28", "A.5.31", "A.5.33"] },
    evidence: ["legal-holds"],
    evaluate(context) {
      if (!context.config.holds.enabled) return { status: "not-applicable", note: "[holds] is off" };
      const view = context.section<{ error?: string; counts?: { activeAtEnd: number; setInPeriod: number; liftedInPeriod: number }; retention?: Array<{ store: string; honoured: boolean; how: string }> }>("legal-holds");
      if (view?.error !== undefined) return { status: "fail", note: `the holds cannot be read: ${view.error}` };
      const unhonoured = (view?.retention ?? []).filter((row) => !row.honoured);
      if (unhonoured.length > 0) return { status: "fail", note: unhonoured.map((row) => `${row.store}: ${row.how}`).join("; ") };
      const counts = view?.counts ?? { activeAtEnd: 0, setInPeriod: 0, liftedInPeriod: 0 };
      return { status: "pass", note: `${counts.activeAtEnd} active at the end of the period, ${counts.setInPeriod} set and ${counts.liftedInPeriod} lifted in it; every enabled store's retention and erasure keep held records` };
    },
  },
  {
    id: "config-change-approval",
    title: "Changes to protected configuration are approved by a second person",
    references: { soc2: ["CC8.1"], iso27001: ["A.8.32", "A.8.9"] },
    evidence: ["config-changes"],
    evaluate(context) {
      const settings = context.config.changeControl;
      if (!settings.enabled) return { status: "not-applicable", note: "[change_control] is off" };
      const view = context.section<{ error?: string; changes?: Array<{ id: string; status: string; proposer: string | null; approvals: Array<{ by: string; breakGlass?: true }> }> }>("config-changes");
      if (view?.error !== undefined) return { status: "fail", note: `the change-control state cannot be read: ${view.error}` };
      const approved = (view?.changes ?? []).filter((change) => change.status === "approved");
      const brokenGlass = approved.filter((change) => change.approvals.some((approval) => approval.breakGlass === true)).map((change) => change.id);
      if (brokenGlass.length > 0) return { status: "fail", note: `approved by the proposer under break_glass: ${brokenGlass.join(", ")}` };
      // A change nobody claimed needs one approval more, as the controller counts it.
      const short = approved.filter((change) => change.approvals.length < settings.approversMin + (change.proposer === null ? 1 : 0)).map((change) => change.id);
      if (short.length > 0) return { status: "fail", note: `approved with fewer approvals than required: ${short.join(", ")}` };
      return { status: "pass", note: `${approved.length} change(s) approved in the period, each by ${settings.approversMin} other person(s); areas: ${settings.areas.join(", ")}` };
    },
  },
  {
    id: "access-grants",
    title: "Elevated access is requested, approved by someone else and time-limited",
    references: { soc2: ["CC6.1", "CC6.2", "CC6.3"], iso27001: ["A.8.2", "A.5.18"] },
    evidence: ["access-grants"],
    evaluate(context) {
      const settings = context.config.access;
      if (!settings.enabled || !context.config.management.enabled) return { status: "not-applicable", note: settings.enabled ? "the management API is off" : "[access] is off" };
      const view = context.section<{ error?: string; grants?: Array<{ id: string; identity: string; approvedBy: string | null; durationSeconds: number; usesInPeriod: number }> }>("access-grants");
      if (view?.error !== undefined) return { status: "fail", note: `the grants cannot be read: ${view.error}` };
      const grants = view?.grants ?? [];
      const self = grants.filter((grant) => grant.approvedBy !== null && grant.approvedBy.trim().toLowerCase() === grant.identity.trim().toLowerCase()).map((grant) => grant.id);
      if (self.length > 0) return { status: "fail", note: `approved by the identity it elevates: ${self.join(", ")}` };
      const long = grants.filter((grant) => grant.approvedBy !== null && grant.durationSeconds > settings.maxDurationSeconds).map((grant) => grant.id);
      if (long.length > 0) return { status: "fail", note: `longer than max_duration (${settings.maxDurationSeconds}s): ${long.join(", ")}` };
      const approved = grants.filter((grant) => grant.approvedBy !== null).length;
      return { status: "pass", note: `${grants.length} request(s) in the period, ${approved} approved, each for at most ${Math.round(settings.maxDurationSeconds / 60)} minutes; ${grants.reduce((sum, grant) => sum + grant.usesInPeriod, 0)} request(s) made through a grant` };
    },
  },
  {
    id: "backups",
    title: "Backups are taken and recent",
    references: { soc2: ["A1.2"], iso27001: ["A.8.13"] },
    evidence: ["backups"],
    evaluate(context) {
      const view = context.section<{ paths: string[]; newest: { created: string; ageSeconds: number } | null; maxAgeSeconds: number }>("backups");
      if (view === undefined || view.paths.length === 0) return { status: "fail", note: "no backup location given: set [compliance] backup_paths" };
      if (view.newest === null) return { status: "fail", note: "no backup bundle found at the backup paths" };
      if (view.maxAgeSeconds > 0 && view.newest.ageSeconds > view.maxAgeSeconds) return { status: "fail", note: `the newest backup (${view.newest.created}) is older than ${Math.round(view.maxAgeSeconds / 86_400)} days` };
      return { status: "pass", note: `newest backup ${view.newest.created}` };
    },
  },
  {
    id: "supply-chain",
    title: "The software's bill of materials and provenance are available",
    references: { soc2: ["CC7.1"], iso27001: ["A.5.21", "A.8.8"] },
    evidence: ["supply-chain"],
    evaluate(context) {
      const view = context.section<{ files: Array<{ file: string; sha256?: string }> }>("supply-chain");
      const present = (view?.files ?? []).filter((file) => file.sha256 !== undefined);
      if (present.length === 0) return { status: "not-applicable", note: "no SBOM or provenance file was given; supply-chain.json names the release's and how to verify them" };
      return { status: "pass", note: `${present.map((file) => file.file).join(", ")} hashed into the bundle` };
    },
  },
];

const BUILT_IN_SECTIONS: EvidenceSection[] = [
  { id: "keys", title: "Management key inventory and rotation history", file: "keys.json", build: keysSection },
  { id: "access-review", title: "Access review: who holds which scopes and roles", file: "access-review.json", build: accessReviewSection },
  { id: "oplog", title: "Operator log: chain verification and anchors", file: "oplog/verification.json", build: oplogSection },
  { id: "oplog-extract", title: "Operator log entries in the period", file: "oplog/extract.jsonl", build: (context) => context.oplog.inPeriod },
  { id: "oplog-anchors", title: "RFC 3161 anchors of the period", file: "oplog/anchors.jsonl", build: anchorsInPeriod },
  { id: "retention", title: "Retention and privacy settings, with the oldest record per store", file: "retention-privacy.json", build: retentionSection },
  { id: "encryption", title: "Encryption at rest and in transit", file: "encryption.json", build: encryptionSection },
  { id: "change-control", title: "Change control: policy versions and config reloads", file: "change-control.json", build: changeControlSection },
  { id: "config-changes", title: "Config change control: protected changes proposed, approved, rejected or expired", file: "config-changes.json", build: configChangesSection },
  { id: "access-grants", title: "Time-limited access grants: requested, approved, revoked or expired", file: "access-grants.json", build: accessGrantsSection },
  { id: "legal-holds", title: "Legal holds in force during the period", file: "legal-holds.json", build: legalHoldsSection },
  { id: "backups", title: "Backup recency", file: "backups.json", build: backupsSection },
  { id: "supply-chain", title: "SBOM and provenance pointers", file: "supply-chain.json", build: supplyChainSection },
];

for (const section of BUILT_IN_SECTIONS) registerEvidenceSection(section);
for (const check of BUILT_IN_CHECKS) registerEvidenceCheck(check);

// ---- building -----------------------------------------------------------------------------

/**
 * Parses `from` and `to`, refusing a period that is not one.
 * @experimental
 */
export function evidencePeriod(from: string, to: string): { fromMs: number; toMs: number; from: string; to: string } {
  const fromMs = Date.parse(from);
  const toMs = Date.parse(to);
  if (!Number.isFinite(fromMs)) throw new Error(`from: "${from}" is not an ISO-8601 instant`);
  if (!Number.isFinite(toMs)) throw new Error(`to: "${to}" is not an ISO-8601 instant`);
  if (fromMs >= toMs) throw new Error("from must be before to");
  return { fromMs, toMs, from: new Date(fromMs).toISOString(), to: new Date(toMs).toISOString() };
}

/**
 * Builds the bundle. Reads the config, the files it names and whatever the options hand in;
 * writes nothing and sends nothing.
 * @experimental
 */
export async function buildEvidenceBundle(config: HackerpotConfig, options: EvidenceBundleOptions): Promise<EvidenceBundle> {
  if (!(EVIDENCE_FRAMEWORKS as readonly string[]).includes(options.framework)) throw new Error(`framework: "${options.framework}" is not one of ${EVIDENCE_FRAMEWORKS.join(", ")}`);
  const period = evidencePeriod(options.from, options.to);
  const signer = prepareSigner(options.signer, config.security.fips);
  const sections = [...SECTIONS];
  for (const extra of options.sections ?? []) {
    checkSection(extra, sections);
    sections.push(extra);
  }
  const checks = [...CHECKS, ...(options.checks ?? [])];
  const report = await buildComplianceReport(config, { since: period.from, now: period.toMs });
  const oplog = readOperatorLog(config, period.fromMs, period.toMs);
  const oldest: OldestRecord[] = [];
  if (config.store.file.enabled) oldest.push(await oldestInFileStore(config));
  oldest.push(...(options.oldestRecords ?? []).filter((record) => record.store !== "file" || !config.store.file.enabled));
  const built = new Map<string, unknown>();
  const context: EvidenceContext = {
    config,
    framework: options.framework,
    period: { from: period.from, to: period.to },
    fromMs: period.fromMs,
    toMs: period.toMs,
    report,
    oplog,
    oldestRecords: oldest,
    options,
    section: <T>(id: string) => built.get(id) as T | undefined,
  };

  const files = new Map<string, Buffer>();
  const secrets = [...configSecretValues(config), ...changeStateSecrets(config), ...signer.secrets].filter((value) => value.length >= MIN_SCRUB_CHARS).sort((a, b) => b.length - a.length);
  const put = (path: string, text: string): Buffer => {
    const data = Buffer.from(scrub(text, secrets), "utf8");
    files.set(path, data);
    return data;
  };
  const indexed: EvidenceIndex["sections"] = [];
  for (const section of sections) {
    let content: unknown;
    try {
      content = await section.build(context);
    } catch (error) {
      // One section that cannot be built is a finding in the bundle, not a bundle that is never made.
      content = { error: (error as Error).message };
    }
    built.set(section.id, content);
    const data = put(section.file, serialise(section.file, content));
    indexed.push({ id: section.id, title: section.title, file: section.file, sha256: sha256(data), bytes: data.length });
  }

  const results: EvidenceCheckResult[] = checks.map((check) => {
    let outcome: { status: EvidenceStatus; note: string };
    try {
      outcome = check.evaluate(context);
    } catch (error) {
      outcome = { status: "fail", note: `the check could not run: ${(error as Error).message}` };
    }
    const evidence = check.evidence.map((id) => sections.find((section) => section.id === id)?.file).filter((file): file is string => file !== undefined);
    return { id: check.id, title: check.title, status: outcome.status, note: outcome.note, references: [...check.references[options.framework]], evidence };
  });
  const titles = CONTROL_TITLES[options.framework];
  const byControl = new Map<string, EvidenceCheckResult[]>();
  for (const result of results) for (const control of result.references) byControl.set(control, [...(byControl.get(control) ?? []), result]);
  const rows: EvidenceControlRow[] = [...byControl.entries()]
    .sort(([a], [b]) => compareControls(a, b))
    .map(([control, list]) => ({
      control,
      title: titles[control] ?? "",
      status: list.some((result) => result.status === "fail") ? "fail" : list.some((result) => result.status === "pass") ? "pass" : "not-applicable",
      checks: list.map((result) => result.id),
    }));
  const frameworkName = options.framework === "soc2" ? "AICPA Trust Services Criteria (2017, revised points of focus 2022)" : "ISO/IEC 27001:2022 Annex A";
  put("controls.json", `${JSON.stringify({ framework: options.framework, frameworkName, period: { from: period.from, to: period.to }, rows, checks: results, notice: report.notice }, null, 2)}\n`);

  const index: EvidenceIndex = {
    format: EVIDENCE_FORMAT,
    framework: options.framework,
    period: { from: period.from, to: period.to },
    generatedAt: period.to,
    product: { name: "@osqd/hackerpot", version: VERSION },
    config: {
      source: report.config.source,
      hash: report.config.hash,
      sensor: report.config.sensor,
      ...(report.config.site !== undefined ? { site: report.config.site } : {}),
      ...(config.sensor.tenant !== "" ? { tenant: config.sensor.tenant } : {}),
    },
    controls: { pass: rows.filter((row) => row.status === "pass").length, fail: rows.filter((row) => row.status === "fail").length, notApplicable: rows.filter((row) => row.status === "not-applicable").length, file: "controls.json" },
    sections: indexed,
    signature: { algorithm: signer.algorithm, keyId: signer.keyId, file: SIGNATURE },
    notice: report.notice,
  };
  put("index.json", `${JSON.stringify(index, null, 2)}\n`);
  if (signer.publicPem !== undefined) files.set(SIGNER_KEY, Buffer.from(signer.publicPem, "utf8"));

  const manifestFiles: Record<string, string> = {};
  for (const path of [...files.keys()].sort()) manifestFiles[path] = sha256(files.get(path)!);
  const manifest = Buffer.from(`${JSON.stringify({ format: EVIDENCE_FORMAT, created: period.to, files: manifestFiles }, null, 2)}\n`, "utf8");
  files.set(MANIFEST, manifest);
  files.set(SIGNATURE, Buffer.from(`${JSON.stringify({ algorithm: signer.algorithm, keyId: signer.keyId, signature: signer.sign(manifest) }, null, 2)}\n`, "utf8"));

  const bytes = gzipSync(writeTar(files), { level: 9 });
  return { bytes, sha256: sha256(bytes), index, controls: { rows, checks: results }, files };
}

/** SOC 2 ids sort by family then number (CC6.10 after CC6.2); ISO ids by clause numbers. */
function compareControls(a: string, b: string): number {
  const split = (id: string): Array<string | number> => id.split(/(\d+)/).filter((part) => part !== "" && part !== ".").map((part) => (/^\d+$/.test(part) ? Number(part) : part));
  const left = split(a);
  const right = split(b);
  for (let i = 0; i < Math.max(left.length, right.length); i += 1) {
    const x = left[i];
    const y = right[i];
    if (x === y) continue;
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (typeof x === "number" && typeof y === "number") return x - y;
    return String(x) < String(y) ? -1 : 1;
  }
  return 0;
}

// ---- verifying ----------------------------------------------------------------------------

/** @experimental */
export interface EvidenceVerifyOptions {
  /** PEM public keys trusted to sign evidence. */
  signers?: readonly (string | Buffer)[];
  /** The HMAC key, for a bundle signed with one. */
  hmacSecret?: string | undefined;
}

/** @experimental */
export interface EvidenceVerification {
  /** True only when every file matches the manifest and the signature verifies with a trusted key. */
  ok: boolean;
  /** Every file is listed in the manifest with its hash, and nothing else is in the bundle. */
  intact: boolean;
  /** The signature verified with a key the caller trusts. */
  signed: boolean;
  signature?: { algorithm: string; keyId: string };
  framework?: string;
  period?: { from: string; to: string };
  controls?: { pass: number; fail: number; notApplicable: number };
  /** The operator-log extract recomputes and links entry to entry. */
  extract?: { ok: boolean; entries: number; problem?: string };
  files: number;
  problems: string[];
}

/**
 * Checks a bundle as an auditor would: every file against the manifest, the manifest against its
 * signature, and the operator-log extract entry by entry. Never throws on a bad bundle; says why.
 * @experimental
 */
export function verifyEvidenceBundle(bundle: Buffer, options: EvidenceVerifyOptions = {}): EvidenceVerification {
  const result: EvidenceVerification = { ok: false, intact: false, signed: false, files: 0, problems: [] };
  let files: Map<string, Buffer>;
  try {
    files = readTar(bundle, { maxFiles: 1024, maxBytes: MAX_BUNDLE_BYTES });
  } catch (error) {
    result.problems.push(`not a readable bundle: ${(error as Error).message}`);
    return result;
  }
  result.files = files.size;
  const manifestBytes = files.get(MANIFEST);
  const signatureBytes = files.get(SIGNATURE);
  if (manifestBytes === undefined) {
    result.problems.push(`${MANIFEST} is missing`);
    return result;
  }
  let manifest: { format?: unknown; files?: Record<string, string> };
  try {
    manifest = JSON.parse(manifestBytes.toString("utf8")) as typeof manifest;
  } catch {
    result.problems.push(`${MANIFEST} is not JSON`);
    return result;
  }
  if (manifest.format !== EVIDENCE_FORMAT || manifest.files === undefined || typeof manifest.files !== "object") {
    result.problems.push(`${MANIFEST} is not a ${EVIDENCE_FORMAT} manifest`);
    return result;
  }
  let intact = true;
  for (const [path, expected] of Object.entries(manifest.files)) {
    const data = files.get(path);
    if (data === undefined) {
      result.problems.push(`${path} is in the manifest but not in the bundle: it was removed`);
      intact = false;
    } else if (sha256(data) !== expected) {
      result.problems.push(`${path} does not match its hash in the manifest: it was changed`);
      intact = false;
    }
  }
  for (const path of files.keys()) {
    if (path === MANIFEST || path === SIGNATURE) continue;
    if (!(path in manifest.files)) {
      result.problems.push(`${path} is not in the manifest: it was added`);
      intact = false;
    }
  }
  result.intact = intact;

  if (signatureBytes === undefined) result.problems.push(`${SIGNATURE} is missing: the bundle is not signed`);
  else {
    let signature: { algorithm?: unknown; keyId?: unknown; signature?: unknown };
    try {
      signature = JSON.parse(signatureBytes.toString("utf8")) as typeof signature;
    } catch {
      signature = {};
    }
    if (typeof signature.algorithm !== "string" || typeof signature.keyId !== "string" || typeof signature.signature !== "string") result.problems.push(`${SIGNATURE} is malformed`);
    else {
      result.signature = { algorithm: signature.algorithm, keyId: signature.keyId };
      result.signed = checkSignature(signature as { algorithm: string; keyId: string; signature: string }, manifestBytes, options, result.problems);
    }
  }

  const index = files.get("index.json");
  if (index !== undefined) {
    try {
      const parsed = JSON.parse(index.toString("utf8")) as EvidenceIndex;
      result.framework = parsed.framework;
      result.period = parsed.period;
      result.controls = { pass: parsed.controls.pass, fail: parsed.controls.fail, notApplicable: parsed.controls.notApplicable };
    } catch {
      result.problems.push("index.json is not JSON");
    }
  }
  const extract = files.get("oplog/extract.jsonl");
  if (extract !== undefined) result.extract = verifyExtract(extract.toString("utf8"));
  if (result.extract !== undefined && !result.extract.ok) result.problems.push(`oplog/extract.jsonl: ${result.extract.problem}`);
  result.ok = result.intact && result.signed && (result.extract?.ok ?? true);
  return result;
}

function checkSignature(signature: { algorithm: string; keyId: string; signature: string }, manifest: Buffer, options: EvidenceVerifyOptions, problems: string[]): boolean {
  if (signature.algorithm === "hmac-sha256") {
    if (options.hmacSecret === undefined) {
      problems.push(`signed with an HMAC key (${signature.keyId}); give the same key to check it`);
      return false;
    }
    if (hmacKeyId(options.hmacSecret) !== signature.keyId) {
      problems.push(`signed with HMAC key ${signature.keyId}, not the one given`);
      return false;
    }
    const expected = createHmac("sha256", options.hmacSecret).update(manifest).digest();
    const given = Buffer.from(signature.signature, "base64");
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
      problems.push(`the signature does not match ${MANIFEST}: it was changed after signing`);
      return false;
    }
    return true;
  }
  const trusted: Array<{ key: KeyObject; keyId: string; algorithm: EvidenceAlgorithm }> = [];
  for (const pem of options.signers ?? []) {
    try {
      const key = createPublicKey(pem);
      trusted.push({ key, keyId: publicKeyId(key), algorithm: algorithmOf(key) });
    } catch (error) {
      problems.push(`a trusted key does not load: ${(error as Error).message}`);
    }
  }
  const signer = trusted.find((candidate) => candidate.keyId === signature.keyId);
  if (signer === undefined) {
    problems.push(`signed by key ${signature.keyId}, which is not among the trusted keys given; get the operator's public key by another channel and pass it with --signer`);
    return false;
  }
  if (signer.algorithm !== signature.algorithm) {
    problems.push(`the signature claims ${signature.algorithm}, but key ${signer.keyId} is ${signer.algorithm}`);
    return false;
  }
  const ok = cryptoVerify(digestOf(signer.algorithm), manifest, signer.algorithm === "ed25519" ? signer.key : { key: signer.key, dsaEncoding: "der" }, Buffer.from(signature.signature, "base64"));
  if (!ok) problems.push(`the signature does not match ${MANIFEST}: it was changed after signing, or signed by another key`);
  return ok;
}

/** Each entry hashes to its own `hash`, and links to the one before it. An empty extract is intact. */
function verifyExtract(text: string): { ok: boolean; entries: number; problem?: string } {
  let prev: string | undefined;
  let seq: number | undefined;
  let entries = 0;
  for (const line of text.split("\n")) {
    if (line === "") continue;
    let entry: OperatorLogEntry;
    try {
      entry = JSON.parse(line) as OperatorLogEntry;
    } catch {
      return { ok: false, entries, problem: `entry ${entries + 1} is not JSON` };
    }
    if (hashOperatorEntry(entry) !== entry.hash) return { ok: false, entries, problem: `seq ${entry.seq} does not match its hash: it was edited (or redacted while building the bundle)` };
    if (prev !== undefined && entry.prev !== prev) return { ok: false, entries, problem: `seq ${entry.seq} does not link to the entry before it` };
    if (seq !== undefined && entry.seq !== seq + 1) return { ok: false, entries, problem: `the sequence jumps from ${seq} to ${entry.seq}` };
    prev = entry.hash;
    seq = entry.seq;
    entries += 1;
  }
  return { ok: true, entries };
}

/**
 * The signer the config names: `[compliance] signing_key_file`, else `hmac_secret`. Undefined
 * when neither is set.
 * @experimental
 */
export function configuredEvidenceSigner(config: HackerpotConfig): EvidenceSigner | undefined {
  if (config.compliance.signingKeyFile !== "") {
    try {
      return { privateKeyPem: readFileSync(config.compliance.signingKeyFile) };
    } catch (error) {
      throw new Error(`[compliance] signing_key_file ${config.compliance.signingKeyFile} cannot be read (${(error as NodeJS.ErrnoException).code ?? "error"})`);
    }
  }
  if (config.compliance.hmacSecret !== "") return { hmacSecret: config.compliance.hmacSecret };
  return undefined;
}
