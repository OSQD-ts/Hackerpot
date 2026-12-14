/**
 * `hackerpot rules …`: detection rules as code.
 *
 * `rules export --format sigma --out <dir>` writes the detectors' signatures (and any packs
 * given) as Sigma rules with two field-mapping pipelines. `rules test <pack>` runs a pack's own
 * sample requests and exits 1 when one does not do what it says: the CI step. `rules verify
 * <pack>` checks a pack's manifest and signature against the trusted keys, exactly as `[rules]
 * packs` does at startup. `rules sign <pack> --key <pem>` writes the manifest and signs it.
 *
 * None of them binds a port or reads the hit store. stdout is the artifact or the report;
 * stderr is the conversation.
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { ConfigError } from "./config/reader.js";
import type { HackerpotConfig } from "./config/schema.js";
import { fipsMode } from "./internal/fips.js";
import { loadSigners, parsePack, readPackSource, signPack, verifyPack, type RulePack } from "./rules/pack.js";
import { RuleError } from "./rules/schema.js";
import { exportSigma } from "./rules/sigma.js";
import { runPackTests } from "./rules/testing.js";

export const RULES_USAGE = `rules commands
  hackerpot rules export --format sigma --out <dir>  The detectors' signatures as Sigma rules
  hackerpot rules test <pack> [--json] [--strict]    Run a pack's tests (exit 1 if any fails)
  hackerpot rules verify <pack> [--signer <pem>…]    Check a pack's manifest and signature
  hackerpot rules sign <pack-dir> --key <pem>        Write manifest.json and manifest.sig
  Options: --pack <dir|tar> (export; repeat; also exports those packs' rules);
  --packs-only (export only the packs); --strict (test: also fail on rules no test fires);
  --signer (verify: a trusted PEM public key; repeat; default: [rules] signers)`;

export interface RulesCliIo {
  out: (text: string) => void;
  err: (text: string) => void;
}

const defaultIo: RulesCliIo = {
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
};

function flag(args: string[], name: string): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === `--${name}`) {
      const value = args[i + 1];
      if (value === undefined || value.startsWith("--")) throw new ConfigError(`--${name}: expects a value`);
      args.splice(i, 2);
      return value;
    }
    if (arg.startsWith(`--${name}=`)) {
      args.splice(i, 1);
      return arg.slice(name.length + 3);
    }
  }
  return undefined;
}

function flags(args: string[], name: string): string[] {
  const out: string[] = [];
  for (let value = flag(args, name); value !== undefined; value = flag(args, name)) out.push(value);
  return out;
}

function boolFlag(args: string[], name: string): boolean {
  const index = args.indexOf(`--${name}`);
  if (index === -1) return false;
  args.splice(index, 1);
  return true;
}

function onePack(args: string[], what: string): string {
  const path = args.shift();
  if (path === undefined || path.startsWith("-")) throw new ConfigError(`rules ${what}: name the pack, a directory or a .tar/.tar.gz`);
  if (args.length > 0) throw new ConfigError(`rules ${what}: unexpected ${args.join(" ")}`);
  return path;
}

function readPack(path: string): RulePack {
  return parsePack(readPackSource(path));
}

/**
 * Runs `hackerpot rules …` and resolves to the exit code. `loadConfig` is called only by
 * `verify` without `--signer`, for `[rules] signers` and `[security] fips`.
 */
export async function rulesCommand(argv: string[], loadConfig: () => HackerpotConfig, io: RulesCliIo = defaultIo): Promise<number> {
  const args = [...argv];
  const command = args.shift();
  try {
    if (command === "export") {
      const format = flag(args, "format") ?? "sigma";
      if (format !== "sigma") throw new ConfigError(`rules export: --format must be "sigma", got "${format}"`);
      const out = flag(args, "out");
      if (out === undefined) throw new ConfigError("rules export: --out <dir> is required");
      const packs = flags(args, "pack").map(readPack);
      const packsOnly = boolFlag(args, "packs-only");
      if (packsOnly && packs.length === 0) throw new ConfigError("rules export: --packs-only needs at least one --pack");
      if (args.length > 0) throw new ConfigError(`rules export: unexpected ${args.join(" ")}`);
      const { files, skipped } = exportSigma({ packs, packsOnly });
      for (const file of files) {
        const target = join(out, file.path);
        await mkdir(dirname(target), { recursive: true });
        await writeFile(target, file.content);
      }
      io.err(`wrote ${files.length - 2} Sigma rule(s) and 2 pipelines to ${out}\n`);
      for (const note of skipped) io.err(`skipped ${note}\n`);
      return 0;
    }
    if (command === "test") {
      const json = boolFlag(args, "json");
      const strict = boolFlag(args, "strict");
      const pack = readPack(onePack(args, "test"));
      const report = await runPackTests(pack);
      if (json) io.out(`${JSON.stringify(report, null, 2)}\n`);
      else {
        io.out(`${report.pack} ${report.version}: ${report.rules} rule(s), ${report.tests} test(s)\n`);
        for (const result of report.results) io.out(`  ${result.ok ? "ok  " : "FAIL"} ${result.name} (expect ${result.expect}${result.rule ? ` ${result.rule}` : ""})${result.problem ? `: ${result.problem}` : ""}\n`);
        if (report.untested.length > 0) io.out(`  untested: ${report.untested.join(", ")} (no fire test covers ${report.untested.length === 1 ? "it" : "them"})\n`);
        io.out(`${report.passed} passed, ${report.failed} failed\n`);
      }
      if (report.tests === 0) {
        io.err("the pack has no tests (tests.toml or tests/*.toml); a rule nobody tested is a rule nobody knows works\n");
        return 1;
      }
      return report.failed > 0 || (strict && report.untested.length > 0) ? 1 : 0;
    }
    if (command === "verify") {
      const signerArgs = flags(args, "signer");
      const path = onePack(args, "verify");
      let signers: ReturnType<typeof loadSigners>;
      let fips = fipsMode();
      let allowUnsigned = false;
      if (signerArgs.length > 0) {
        signers = loadSigners(signerArgs.map((entry) => (existsSync(entry) ? readFileSync(entry, "utf8") : entry)));
      } else {
        const config = loadConfig();
        if (config.rules.signers.length === 0) throw new ConfigError("rules verify: no signers; pass --signer <pem> or set [rules] signers");
        signers = loadSigners(config.rules.signers);
        fips ||= config.security.fips;
        allowUnsigned = config.rules.allowUnsigned;
      }
      const source = readPackSource(path);
      const signer = verifyPack(source, { signers, allowUnsigned, fips });
      const pack = parsePack(source);
      io.out(signer !== undefined ? `${pack.name} ${pack.version}: signature ok (${signer.algorithm}, key ${signer.keyId}), ${pack.rules.length} rule(s)\n` : `${pack.name} ${pack.version}: UNSIGNED, loaded only because allow_unsigned is on, ${pack.rules.length} rule(s)\n`);
      return 0;
    }
    if (command === "sign") {
      const keyPath = flag(args, "key");
      if (keyPath === undefined) throw new ConfigError("rules sign: --key <private key PEM> is required");
      const path = onePack(args, "sign");
      if (!existsSync(path) || !statSync(path).isDirectory()) throw new ConfigError(`rules sign: ${path} must be the pack's directory; sign first, then tar it`);
      const source = readPackSource(path);
      const signed = signPack(source, readFileSync(keyPath));
      await writeFile(join(path, "manifest.json"), signed.manifest);
      await writeFile(join(path, "manifest.sig"), signed.signature);
      io.err(`signed ${path} (${signed.algorithm}, key ${signed.keyId}); trust it with [rules] signers = ["<the public key PEM>"]\n`);
      return 0;
    }
    io.err(`${RULES_USAGE}\n`);
    return command === undefined || command === "help" ? 0 : 1;
  } catch (err) {
    if (err instanceof RuleError) {
      io.err(`hackerpot: ${err.message}\n`);
      return 1;
    }
    throw err;
  }
}
