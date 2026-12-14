/**
 * `hackerpot report evidence` and `hackerpot report evidence verify`: the command-line half of
 * `compliance-bundle.ts`.
 *
 * Building is offline, like `report compliance`: it reads the config and the files the service
 * writes, and opens a network store only with `--probe-stores`. Verifying needs no config at
 * all, because it is what an auditor runs on a bundle handed to them: the bundle, and the
 * operator's public key (or the shared HMAC key) obtained by another channel.
 */
import { readFileSync } from "node:fs";
import { rename, writeFile } from "node:fs/promises";
import { buildEvidenceBundle, configuredEvidenceSigner, EVIDENCE_FRAMEWORKS, verifyEvidenceBundle, type EvidenceFramework, type EvidenceSigner, type OldestRecord } from "./compliance-bundle.js";
import { createStore } from "./config/build.js";
import { ConfigError, parseDuration } from "./config/reader.js";
import type { HackerpotConfig } from "./config/schema.js";

export const EVIDENCE_USAGE = `report evidence options
  hackerpot report evidence --framework soc2|iso27001 --out <bundle.tar.gz> [options]
  --from <when>         Start of the period: an ISO-8601 instant, or a duration back
                        from --to such as 90d. Default 90d.
  --to <when>           End of the period, and the bundle's own time. Default now.
  --key <pem>           Sign with this private key (Ed25519, ECDSA P-256/P-384).
                        Default [compliance] signing_key_file, else hmac_secret, else
                        HACKERPOT_EVIDENCE_HMAC_SECRET.
  --backups <path>      A backup file or directory to read for recency; repeat.
                        Default [compliance] backup_paths.
  --sbom <file>         An SBOM or provenance file to hash into the bundle; repeat.
  --probe-stores        Also open Redis/Elasticsearch to find their oldest record.
  hackerpot report evidence verify <bundle> [--signer <pem>…] [--json]
                        Check every file, the signature and the operator-log extract;
                        exit 1 unless all hold. An HMAC key comes from
                        HACKERPOT_EVIDENCE_HMAC_SECRET.
  See docs/operations/compliance.md#the-evidence-bundle.`;

interface Io {
  out: (text: string) => void;
  err: (text: string) => void;
}

const defaultIo: Io = {
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
};

function takeOption(args: string[], name: string): string | undefined {
  const at = args.findIndex((arg) => arg === `--${name}` || arg.startsWith(`--${name}=`));
  if (at === -1) return undefined;
  const arg = args[at]!;
  if (arg.includes("=")) {
    args.splice(at, 1);
    return arg.slice(name.length + 3);
  }
  const value = args[at + 1];
  if (value === undefined || value.startsWith("-")) throw new ConfigError(`--${name}: expects a value`);
  args.splice(at, 2);
  return value;
}

function takeAll(args: string[], name: string): string[] {
  const values: string[] = [];
  for (let value = takeOption(args, name); value !== undefined; value = takeOption(args, name)) values.push(value);
  return values;
}

function takeFlag(args: string[], name: string): boolean {
  const at = args.indexOf(`--${name}`);
  if (at === -1) return false;
  args.splice(at, 1);
  return true;
}

/** An ISO instant, or a duration back from `base`. */
function when(text: string, base: number, flag: string): string {
  const seconds = /^\d/.test(text) && !text.includes("-") ? parseDuration(text) : undefined;
  const at = seconds !== undefined ? base - seconds * 1000 : Date.parse(text);
  if (!Number.isFinite(at)) throw new ConfigError(`--${flag}: "${text}" is neither an ISO-8601 instant nor a duration such as 90d`);
  return new Date(at).toISOString();
}

function hmacFromEnv(): string | undefined {
  return process.env["HACKERPOT_EVIDENCE_HMAC_SECRET"]?.trim() || undefined;
}

/**
 * `hackerpot report evidence …`. Resolves to the exit code: 0 when a bundle was written (gaps
 * or not: it is evidence, not a gate), and for `verify` 0 only when the bundle verifies.
 * @experimental
 */
export async function evidenceCommand(loadConfig: () => Promise<HackerpotConfig>, argv: string[], io: Io = defaultIo): Promise<number> {
  const args = [...argv];
  if (args[0] === "verify") return verifyCommand(args.slice(1), io);
  const framework = takeOption(args, "framework");
  const out = takeOption(args, "out");
  const toText = takeOption(args, "to");
  const fromText = takeOption(args, "from");
  const keyPath = takeOption(args, "key");
  const backups = takeAll(args, "backups");
  const sbom = takeAll(args, "sbom");
  const probe = takeFlag(args, "probe-stores");
  if (args.length > 0) throw new ConfigError(`report evidence: unexpected argument "${args[0]}"`);
  if (framework === undefined || !(EVIDENCE_FRAMEWORKS as readonly string[]).includes(framework)) throw new ConfigError(`report evidence: --framework must be one of ${EVIDENCE_FRAMEWORKS.join(", ")}`);
  if (out === undefined) throw new ConfigError("report evidence: --out <bundle.tar.gz> is required");
  const to = toText !== undefined ? when(toText, Date.now(), "to") : new Date().toISOString();
  const from = when(fromText ?? "90d", Date.parse(to), "from");
  const config = await loadConfig();
  let signer: EvidenceSigner | undefined;
  if (keyPath !== undefined) {
    try {
      signer = { privateKeyPem: readFileSync(keyPath) };
    } catch (error) {
      throw new ConfigError(`--key: ${keyPath} cannot be read (${(error as NodeJS.ErrnoException).code ?? "error"})`);
    }
  } else {
    try {
      signer = configuredEvidenceSigner(config);
    } catch (error) {
      throw new ConfigError((error as Error).message);
    }
    const env = hmacFromEnv();
    if (signer === undefined && env !== undefined) signer = { hmacSecret: env };
  }
  if (signer === undefined) throw new ConfigError("report evidence: nothing to sign with; pass --key <private key PEM>, or set [compliance] signing_key_file or hmac_secret (or HACKERPOT_EVIDENCE_HMAC_SECRET)");
  const oldestRecords: OldestRecord[] = [];
  if (probe && (config.store.redis.enabled || config.store.elastic.enabled)) {
    const built = createStore(config, (error) => io.err(`note: ${error.message}\n`));
    try {
      const hits = await built.store.list();
      oldestRecords.push({ store: "served", oldest: hits[0]?.timestamp, source: "every enabled store, read together" });
    } catch (error) {
      oldestRecords.push({ store: "served", source: "every enabled store, read together", error: (error as Error).message });
    } finally {
      await built.close();
    }
  }
  let bundle: Awaited<ReturnType<typeof buildEvidenceBundle>>;
  try {
    bundle = await buildEvidenceBundle(config, {
      framework: framework as EvidenceFramework,
      from,
      to,
      signer,
      ...(backups.length > 0 ? { backupPaths: backups } : {}),
      ...(sbom.length > 0 ? { supplyChainFiles: sbom } : {}),
      oldestRecords,
    });
  } catch (error) {
    throw new ConfigError(`report evidence: ${(error as Error).message}`);
  }
  const temporary = `${out}.${process.pid}.tmp`;
  await writeFile(temporary, bundle.bytes, { mode: 0o600 });
  await rename(temporary, out);
  const failed = bundle.controls.rows.filter((row) => row.status === "fail").map((row) => row.control);
  io.out(`${JSON.stringify({ path: out, sha256: bundle.sha256, framework, period: bundle.index.period, controls: bundle.index.controls, signature: bundle.index.signature }, null, 2)}\n`);
  io.err(`${bundle.controls.rows.length} ${framework} controls: ${bundle.index.controls.pass} pass, ${bundle.index.controls.fail} fail${failed.length > 0 ? ` (${failed.join(", ")})` : ""}, ${bundle.index.controls.notApplicable} not applicable; signed ${bundle.index.signature.algorithm}, key ${bundle.index.signature.keyId}; written to ${out}\n`);
  return 0;
}

function verifyCommand(argv: string[], io: Io): number {
  const args = [...argv];
  const json = takeFlag(args, "json");
  const signers = takeAll(args, "signer").map((entry) => {
    if (entry.includes("-----BEGIN")) return entry;
    try {
      return readFileSync(entry, "utf8");
    } catch (error) {
      throw new ConfigError(`--signer: ${entry} cannot be read (${(error as NodeJS.ErrnoException).code ?? "error"})`);
    }
  });
  const [file, ...extra] = args;
  if (file === undefined) throw new ConfigError("report evidence verify: expects a bundle file");
  if (extra.length > 0) throw new ConfigError(`report evidence verify: unexpected argument "${extra[0]}"`);
  let bytes: Buffer;
  try {
    bytes = readFileSync(file);
  } catch (error) {
    throw new ConfigError(`report evidence verify: ${file} cannot be read (${(error as NodeJS.ErrnoException).code ?? "error"})`);
  }
  const hmacSecret = hmacFromEnv();
  const result = verifyEvidenceBundle(bytes, { signers, ...(hmacSecret !== undefined ? { hmacSecret } : {}) });
  if (json) io.out(`${JSON.stringify(result, null, 2)}\n`);
  else {
    io.out(`${result.ok ? "verified" : "NOT VERIFIED"}: ${file}\n`);
    if (result.framework !== undefined) io.out(`framework ${result.framework}, ${result.period?.from} to ${result.period?.to}\n`);
    io.out(`files: ${result.files}, ${result.intact ? "every one matches the manifest" : "the manifest does NOT match"}\n`);
    if (result.signature !== undefined) io.out(`signature: ${result.signature.algorithm}, key ${result.signature.keyId}, ${result.signed ? "verified" : "NOT verified"}\n`);
    if (result.extract !== undefined) io.out(`operator-log extract: ${result.extract.entries} entries, ${result.extract.ok ? "every hash and link holds" : "BROKEN"}\n`);
    if (result.controls !== undefined) io.out(`controls: ${result.controls.pass} pass, ${result.controls.fail} fail, ${result.controls.notApplicable} not applicable\n`);
    for (const problem of result.problems) io.out(`problem: ${problem}\n`);
  }
  return result.ok ? 0 : 1;
}
