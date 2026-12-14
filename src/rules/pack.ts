import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { lstatSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { parse as parseToml } from "smol-toml";
import type { Detector } from "../detectors/types.js";
import { ruleDetector } from "./detector.js";
import { RULE_LIMITS, RuleError, parseDetectorRules, parseRuleTests, type DetectorRule, type RuleTest } from "./schema.js";
import { cleanPackPath, readTar } from "./tar.js";

/**
 * Rule packs: a directory or tarball of declarative detector rules, the tests that say what
 * they must and must not match, and a signed manifest.
 *
 * ```
 * acme-web/
 *   pack.toml        name, version, description
 *   rules/*.toml     [[rules]] … (or one rules.toml)
 *   tests/*.toml     [[tests]] … (or one tests.toml)
 *   manifest.json    every other file's SHA-256 — written by `hackerpot rules sign`
 *   manifest.sig     the signature over manifest.json's exact bytes
 * ```
 *
 * The signature covers the manifest, and the manifest covers every file by hash, so a pack is
 * accepted only exactly as it was signed: a file added, removed or changed after signing is
 * refused, and so is one the manifest does not list. Ed25519 and ECDSA (P-256 with SHA-256,
 * P-384 with SHA-384) are accepted; in FIPS mode only ECDSA, which is the conservative reading
 * of the approved set this process enforces elsewhere. A key is named by the first 16 hex
 * digits of the SHA-256 of its public key (SPKI DER), and only keys configured in
 * `[rules] signers` are trusted.
 */

/** @experimental */
export type PackAlgorithm = "ed25519" | "ecdsa-p256-sha256" | "ecdsa-p384-sha384";

/** @experimental */
export interface PackManifest {
  format: 1;
  name: string;
  version: string;
  created: string;
  /** SHA-256 hex of every file in the pack but the manifest and its signature, by path. */
  files: Record<string, string>;
}

/** @experimental */
export interface PackSignature {
  algorithm: PackAlgorithm;
  keyId: string;
  /** Base64. DER for ECDSA. */
  signature: string;
}

/**
 * A trusted public key.
 * @experimental
 */
export interface PackSigner {
  keyId: string;
  algorithm: PackAlgorithm;
  key: KeyObject;
}

/** @experimental */
export interface RulePack {
  name: string;
  version: string;
  description: string;
  rules: DetectorRule[];
  tests: RuleTest[];
  /** Where it was read from. */
  origin: string;
  /** Who signed it, when it was verified; undefined for an unsigned pack loaded with `allowUnsigned`. */
  signer?: { keyId: string; algorithm: PackAlgorithm } | undefined;
}

/**
 * The files of a pack, read into memory.
 * @experimental
 */
export interface PackSource {
  origin: string;
  files: Map<string, Buffer>;
}

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_PACK_BYTES = 8 * 1024 * 1024;
const MAX_FILES = 256;

/**
 * The size limits every signed bundle is read under: rule packs, and the deception kits that
 * share their format (src/kits).
 * @experimental
 */
export const PACK_LIMITS = Object.freeze({ fileBytes: MAX_FILE_BYTES, packBytes: MAX_PACK_BYTES, files: MAX_FILES });

/**
 * What a signed bundle is called in messages, and where its trust and its signing live. Rule
 * packs and deception kits are the same format (a manifest of hashes and a signature over it),
 * read and verified by the same code; only these words differ.
 * @experimental
 */
export interface BundleKind {
  /** "rule pack", "deception kit". */
  label: string;
  /** The config key listing the trusted keys, as a message names it: "[rules] signers". */
  signersKey: string;
  /** The config key that admits unsigned bundles: "[rules] allow_unsigned". */
  unsignedKey: string;
  /** The command that signs one: "hackerpot rules sign". */
  signCommand: string;
}

const RULE_PACK: BundleKind = { label: "rule pack", signersKey: "[rules] signers", unsignedKey: "[rules] allow_unsigned", signCommand: "hackerpot rules sign" };
const MANIFEST = "manifest.json";
const SIGNATURE = "manifest.sig";
const PACK_NAME = /^[a-z0-9][a-z0-9-]{0,62}$/;

const sha256 = (data: Buffer): string => createHash("sha256").update(data).digest("hex");

/**
 * Reads a pack from a directory, a `.tar` or a `.tar.gz`/`.tgz`. Synchronous: packs are read at
 * startup and on reload, never on the request path. Dotfiles and dot-directories (`.git`) are
 * skipped; symlinks are refused.
 * @experimental
 */
export function readPackSource(path: string, label: string = RULE_PACK.label): PackSource {
  let info: ReturnType<typeof statSync>;
  try {
    info = statSync(path);
  } catch (err) {
    throw new RuleError(`${label} ${path} cannot be read (${(err as NodeJS.ErrnoException).code ?? "error"})`);
  }
  if (info.isFile()) {
    if (info.size > MAX_PACK_BYTES) throw new RuleError(`${label} ${path} is larger than ${MAX_PACK_BYTES} bytes`);
    try {
      return { origin: path, files: readTar(readFileSync(path), { maxFiles: MAX_FILES, maxBytes: MAX_PACK_BYTES }) };
    } catch (err) {
      throw new RuleError(`${label} ${path}: ${(err as Error).message}`);
    }
  }
  if (!info.isDirectory()) throw new RuleError(`${label} ${path} is neither a directory nor a tar archive`);
  const files = new Map<string, Buffer>();
  let total = 0;
  const walk = (dir: string, prefix: string, depth: number): void => {
    if (depth > 4) throw new RuleError(`${label} ${path} nests directories deeper than 4`);
    for (const name of readdirSync(dir).sort()) {
      if (name.startsWith(".")) continue;
      const full = join(dir, name);
      const stat = lstatSync(full);
      const rel = prefix === "" ? name : `${prefix}/${name}`;
      if (stat.isSymbolicLink()) throw new RuleError(`${label} ${path}: ${rel} is a symbolic link, which a signature cannot cover`);
      if (stat.isDirectory()) {
        walk(full, rel, depth + 1);
        continue;
      }
      if (!stat.isFile()) throw new RuleError(`${label} ${path}: ${rel} is not a regular file`);
      if (stat.size > MAX_FILE_BYTES) throw new RuleError(`${label} ${path}: ${rel} is larger than ${MAX_FILE_BYTES} bytes`);
      total += stat.size;
      if (files.size >= MAX_FILES) throw new RuleError(`${label} ${path} holds more than ${MAX_FILES} files`);
      if (total > MAX_PACK_BYTES) throw new RuleError(`${label} ${path} holds more than ${MAX_PACK_BYTES} bytes`);
      files.set(rel, readFileSync(full));
    }
  };
  walk(path, "", 0);
  return { origin: path, files };
}

/**
 * A bundle's own files: everything but the manifest and the signature, sorted by path.
 * @experimental
 */
export function contentFiles(source: PackSource): Array<[string, Buffer]> {
  return [...source.files.entries()].filter(([path]) => path !== MANIFEST && path !== SIGNATURE).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
}

function readToml(source: PackSource, path: string): Record<string, unknown> {
  const data = source.files.get(path)!;
  if (data.length > MAX_FILE_BYTES) throw new RuleError(`rule pack ${source.origin}: ${path} is larger than ${MAX_FILE_BYTES} bytes`);
  try {
    return parseToml(data.toString("utf8")) as Record<string, unknown>;
  } catch (err) {
    throw new RuleError(`rule pack ${source.origin}: ${path} is not valid TOML: ${(err as Error).message.split("\n")[0]}`);
  }
}

/** The pack's name and version from `pack.toml`. */
function packMeta(source: PackSource): { name: string; version: string; description: string } {
  if (!source.files.has("pack.toml")) throw new RuleError(`rule pack ${source.origin} has no pack.toml`);
  const raw = readToml(source, "pack.toml");
  const unknown = Object.keys(raw).filter((key) => !["name", "version", "description"].includes(key));
  if (unknown.length > 0) throw new RuleError(`rule pack ${source.origin}: pack.toml has unknown key${unknown.length > 1 ? "s" : ""}: ${unknown.join(", ")}`);
  const name = raw["name"];
  const version = raw["version"] ?? "0.0.0";
  const description = raw["description"] ?? "";
  if (typeof name !== "string" || !PACK_NAME.test(name)) throw new RuleError(`rule pack ${source.origin}: pack.toml name must be lower-case letters, digits and dashes (at most 63)`);
  if (typeof version !== "string" || !/^[0-9A-Za-z.+-]{1,64}$/.test(version)) throw new RuleError(`rule pack ${source.origin}: pack.toml version must be a version string such as 1.2.0`);
  if (typeof description !== "string") throw new RuleError(`rule pack ${source.origin}: pack.toml description must be a string`);
  return { name, version, description: description.slice(0, 500) };
}

/**
 * Parses a pack's rules and tests, without looking at any signature. Use `loadRulePack` to load
 * one for real.
 * @experimental
 */
export function parsePack(source: PackSource): RulePack {
  const meta = packMeta(source);
  const rules: DetectorRule[] = [];
  const tests: RuleTest[] = [];
  for (const [path] of contentFiles(source)) {
    if (!path.endsWith(".toml") || path === "pack.toml") continue;
    if (path === "rules.toml" || /^rules\/[^/]+\.toml$/.test(path)) rules.push(...parseDetectorRules(readToml(source, path), `${meta.name}/${path}`));
    else if (path === "tests.toml" || /^tests\/[^/]+\.toml$/.test(path)) tests.push(...parseRuleTests(readToml(source, path), `${meta.name}/${path}`));
  }
  if (rules.length === 0) throw new RuleError(`rule pack ${source.origin} holds no rules (rules.toml or rules/*.toml)`);
  if (rules.length > RULE_LIMITS.rulesPerPack) throw new RuleError(`rule pack ${source.origin} holds more than ${RULE_LIMITS.rulesPerPack} rules`);
  if (tests.length > RULE_LIMITS.testsPerPack) throw new RuleError(`rule pack ${source.origin} holds more than ${RULE_LIMITS.testsPerPack} tests`);
  const ids = new Set<string>();
  for (const rule of rules) {
    if (ids.has(rule.id)) throw new RuleError(`rule pack ${source.origin}: two rules are called "${rule.id}"`);
    ids.add(rule.id);
  }
  for (const test of tests) {
    if (test.rule !== undefined && !ids.has(test.rule)) throw new RuleError(`rule pack ${source.origin}: test "${test.name}" names rule "${test.rule}", which the pack does not have`);
  }
  return { ...meta, rules, tests, origin: source.origin };
}

/**
 * The id a key is known by: the first 16 hex digits of the SHA-256 of its SPKI DER.
 * @experimental
 */
export function keyIdOf(key: KeyObject): string {
  const publicKey = key.type === "private" ? createPublicKey(key) : key;
  return sha256(publicKey.export({ type: "spki", format: "der" })).slice(0, 16);
}

function algorithmOf(key: KeyObject): PackAlgorithm {
  if (key.asymmetricKeyType === "ed25519") return "ed25519";
  if (key.asymmetricKeyType === "ec") {
    const curve = key.asymmetricKeyDetails?.namedCurve;
    if (curve === "prime256v1" || curve === "P-256") return "ecdsa-p256-sha256";
    if (curve === "secp384r1" || curve === "P-384") return "ecdsa-p384-sha384";
    throw new RuleError(`an ECDSA key on curve ${curve ?? "unknown"} cannot sign packs; use P-256 or P-384`);
  }
  throw new RuleError(`a ${key.asymmetricKeyType ?? "unknown"} key cannot sign packs; use Ed25519, or ECDSA on P-256 or P-384`);
}

const digestOf = (algorithm: PackAlgorithm): string | null => (algorithm === "ed25519" ? null : algorithm === "ecdsa-p256-sha256" ? "sha256" : "sha384");

/**
 * A trusted signer from a PEM public key (a private key is accepted and its public half used).
 * @experimental
 */
export function signerFromPem(pem: string | Buffer): PackSigner {
  let key: KeyObject;
  try {
    key = createPublicKey(pem);
  } catch (err) {
    throw new RuleError(`not a PEM public key: ${(err as Error).message}`);
  }
  return { key, algorithm: algorithmOf(key), keyId: keyIdOf(key) };
}

/**
 * Writes a pack's manifest and signs it. Answers the two files' contents; the caller writes them.
 * @experimental
 */
export function signPack(source: PackSource, privateKeyPem: string | Buffer, now: Date = new Date()): { manifest: Buffer; signature: Buffer; keyId: string; algorithm: PackAlgorithm } {
  const meta = packMeta(source);
  // Parsed first: signing a pack that does not load would sign a mistake.
  parsePack(source);
  return signBundle(source, meta, privateKeyPem, now);
}

/**
 * Writes the manifest of any signed bundle (a rule pack, a deception kit) for `meta`, and signs
 * it. The caller checks the bundle parses first.
 * @experimental
 */
export function signBundle(source: PackSource, meta: { name: string; version: string }, privateKeyPem: string | Buffer, now: Date = new Date()): { manifest: Buffer; signature: Buffer; keyId: string; algorithm: PackAlgorithm } {
  let key: KeyObject;
  try {
    key = createPrivateKey(privateKeyPem);
  } catch (err) {
    throw new RuleError(`not a PEM private key: ${(err as Error).message}`);
  }
  const algorithm = algorithmOf(key);
  const files: Record<string, string> = {};
  for (const [path, data] of contentFiles(source)) files[path] = sha256(data);
  const manifestDoc: PackManifest = { format: 1, name: meta.name, version: meta.version, created: now.toISOString(), files };
  const manifest = Buffer.from(`${JSON.stringify(manifestDoc, null, 2)}\n`);
  const raw = cryptoSign(digestOf(algorithm), manifest, algorithm === "ed25519" ? key : { key, dsaEncoding: "der" });
  const keyId = keyIdOf(key);
  const signatureDoc: PackSignature = { algorithm, keyId, signature: raw.toString("base64") };
  return { manifest, signature: Buffer.from(`${JSON.stringify(signatureDoc, null, 2)}\n`), keyId, algorithm };
}

/** @experimental */
export interface VerifyPackOptions {
  signers: readonly PackSigner[];
  /** Load a pack with no signature (its manifest, when present, is still checked). Default false. */
  allowUnsigned?: boolean;
  /** Accept only ECDSA. */
  fips?: boolean;
}

/**
 * Checks a pack's manifest and signature. Answers the signer, or undefined for an unsigned pack
 * that `allowUnsigned` let through. Throws `RuleError` saying why a pack is refused.
 * @experimental
 */
export function verifyPack(source: PackSource, options: VerifyPackOptions): { keyId: string; algorithm: PackAlgorithm } | undefined {
  return verifyBundle(source, options, RULE_PACK, () => packMeta(source));
}

/**
 * `verifyPack` for any signed bundle: `kind` words the refusals, and `meta` reads the name and
 * version the manifest must agree with (called only once the files match the manifest).
 * @experimental
 */
export function verifyBundle(source: PackSource, options: VerifyPackOptions, kind: BundleKind, meta: () => { name: string; version: string }): { keyId: string; algorithm: PackAlgorithm } | undefined {
  const where = `${kind.label} ${source.origin}`;
  const manifestBytes = source.files.get(MANIFEST);
  const signatureBytes = source.files.get(SIGNATURE);
  if (signatureBytes === undefined && !options.allowUnsigned) throw new RuleError(`${where} is not signed (no ${SIGNATURE}); sign it with \`${kind.signCommand}\`, or set ${kind.unsignedKey} = true to load unsigned ones`);
  if (manifestBytes === undefined) {
    if (signatureBytes !== undefined) throw new RuleError(`${where} has a signature but no ${MANIFEST}`);
    return undefined;
  }
  let manifest: PackManifest;
  try {
    manifest = JSON.parse(manifestBytes.toString("utf8")) as PackManifest;
  } catch {
    throw new RuleError(`${where}: ${MANIFEST} is not JSON`);
  }
  if (manifest === null || typeof manifest !== "object" || manifest.format !== 1 || typeof manifest.files !== "object" || manifest.files === null) throw new RuleError(`${where}: ${MANIFEST} is not a format 1 manifest`);

  let signer: { keyId: string; algorithm: PackAlgorithm } | undefined;
  if (signatureBytes !== undefined) {
    let signature: PackSignature;
    try {
      signature = JSON.parse(signatureBytes.toString("utf8")) as PackSignature;
    } catch {
      throw new RuleError(`${where}: ${SIGNATURE} is not JSON`);
    }
    if (typeof signature?.keyId !== "string" || typeof signature.signature !== "string" || typeof signature.algorithm !== "string") throw new RuleError(`${where}: ${SIGNATURE} is malformed`);
    if (options.fips && signature.algorithm === "ed25519") throw new RuleError(`${where} is signed with Ed25519, and FIPS mode accepts only ECDSA (P-256 or P-384) pack signatures`);
    const trusted = options.signers.find((candidate) => candidate.keyId === signature.keyId);
    if (trusted === undefined) throw new RuleError(`${where} is signed by key ${signature.keyId.slice(0, 16)}, which is not in ${kind.signersKey}`);
    if (trusted.algorithm !== signature.algorithm) throw new RuleError(`${where} claims ${signature.algorithm}, but key ${trusted.keyId} is ${trusted.algorithm}`);
    const ok = cryptoVerify(digestOf(trusted.algorithm), manifestBytes, trusted.algorithm === "ed25519" ? trusted.key : { key: trusted.key, dsaEncoding: "der" }, Buffer.from(signature.signature, "base64"));
    if (!ok) throw new RuleError(`${where}: the signature does not match ${MANIFEST}; the ${kind.label} was changed after it was signed, or signed by another key`);
    signer = { keyId: trusted.keyId, algorithm: trusted.algorithm };
  }

  // Exactly the files the manifest lists, each with its hash: nothing added, removed or changed.
  const listed = new Map(Object.entries(manifest.files));
  for (const [path, data] of contentFiles(source)) {
    const expected = listed.get(path);
    if (expected === undefined) throw new RuleError(`${where}: ${path} is not in ${MANIFEST}; it was added after signing`);
    if (expected !== sha256(data)) throw new RuleError(`${where}: ${path} does not match its hash in ${MANIFEST}; it was changed after signing`);
    listed.delete(path);
  }
  if (listed.size > 0) throw new RuleError(`${where}: ${[...listed.keys()].join(", ")} ${listed.size === 1 ? "is" : "are"} listed in ${MANIFEST} but missing`);
  const named = meta();
  if (manifest.name !== named.name || manifest.version !== named.version) throw new RuleError(`${where}: ${MANIFEST} names ${manifest.name} ${manifest.version}, the ${kind.label} itself ${named.name} ${named.version}`);
  for (const path of Object.keys(manifest.files)) if (cleanPackPath(path) !== path) throw new RuleError(`${where}: ${MANIFEST} lists an unusable path "${path}"`);
  return signer;
}

/**
 * Reads, verifies and parses one pack.
 * @experimental
 */
export function loadRulePack(path: string, options: VerifyPackOptions): RulePack {
  const source = readPackSource(path);
  const signer = verifyPack(source, options);
  return { ...parsePack(source), ...(signer !== undefined ? { signer } : {}) };
}

/**
 * `[rules]`: which packs load at startup, and whose signatures are trusted.
 * @experimental
 */
export interface RulesConfig {
  /** Pack directories or tarballs. */
  packs: string[];
  /** PEM public keys trusted to sign packs: file paths, or the PEM text itself. */
  signers: string[];
  /** Load packs that carry no signature. Default false. */
  allowUnsigned: boolean;
}

/**
 * The trusted signers `[rules] signers` names.
 * @experimental
 */
export function loadSigners(entries: readonly string[]): PackSigner[] {
  return entries.map((entry) => {
    const pem = entry.includes("-----BEGIN") ? entry : (() => {
      try {
        return readFileSync(entry, "utf8");
      } catch (err) {
        throw new RuleError(`signers: ${entry} cannot be read (${(err as NodeJS.ErrnoException).code ?? "error"})`);
      }
    })();
    try {
      return signerFromPem(pem);
    } catch (err) {
      throw new RuleError(`signers: ${entry.includes("-----BEGIN") ? "an inline key" : entry}: ${(err as Error).message}`);
    }
  });
}

/**
 * Every configured pack, verified, or a `RuleError` naming the first refused.
 * @experimental
 */
export function loadRulePacks(config: RulesConfig, options: { fips?: boolean } = {}): RulePack[] {
  if (config.packs.length === 0) return [];
  if (config.packs.length > RULE_LIMITS.packs) throw new RuleError(`packs: at most ${RULE_LIMITS.packs} packs`);
  const signers = loadSigners(config.signers);
  const packs = config.packs.map((path) => loadRulePack(path, { signers, allowUnsigned: config.allowUnsigned, ...(options.fips !== undefined ? { fips: options.fips } : {}) }));
  const names = new Set<string>();
  for (const pack of packs) {
    if (names.has(pack.name)) throw new RuleError(`packs: two packs are called "${pack.name}"`);
    names.add(pack.name);
  }
  return packs;
}

/**
 * One detector per rule of every pack.
 * @experimental
 */
export function packDetectors(packs: readonly RulePack[]): Detector[] {
  return packs.flatMap((pack) => pack.rules.map((rule) => ruleDetector(pack.name, rule)));
}
