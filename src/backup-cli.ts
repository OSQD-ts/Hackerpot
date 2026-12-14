/**
 * `hackerpot backup …` and `hackerpot residency check`: the command-line half of `backup.ts`
 * and `residency.ts`.
 *
 * Like the other data commands, stdout is the artifact (a JSON report) and stderr the
 * conversation, and both work offline against what the configuration describes.
 */
import { ConfigError } from "./config/reader.js";
import type { HackerpotConfig } from "./config/schema.js";
import { createBackup, restoreBackup } from "./backup.js";
import { drillEntry, runBackupDrill, type DrillOptions } from "./backup-drill.js";
import { createOperatorLog } from "./config/build.js";
import { residencyReport } from "./residency.js";

export const BACKUP_USAGE = `backup commands
  hackerpot backup create --out <file> [--hits] [--plain]
                                         Bundle the honeytoken registry, triage, policy history,
                                         operator log and Redis keys (--hits: the hit store too);
                                         encrypted whenever the store has a key
  hackerpot backup restore <file> [--yes]
                                         Verify a bundle and say what it would replace; --yes
                                         restores it (see docs/operations/backup.md)
  hackerpot backup drill [<file>] [--target <dir>] [--keep] [--record]
                                         Restore the newest bundle in [backup.drill] dir (or <file>)
                                         into a scratch directory, start an isolated service on it,
                                         check it and time it against rto_seconds and rpo_seconds;
                                         --record writes backup.drill to the operator log`;

export const RESIDENCY_USAGE = `residency commands
  hackerpot residency check [--json]     Every endpoint data is sent to, and its region`;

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

function takeFlag(args: string[], name: string): boolean {
  const at = args.indexOf(`--${name}`);
  if (at === -1) return false;
  args.splice(at, 1);
  return true;
}

/**
 * `hackerpot backup <create|restore> …`. Resolves to the exit code.
 * @experimental
 */
export async function backupCommand(config: HackerpotConfig, argv: string[], io: Io = defaultIo, drillOptions: DrillOptions = {}): Promise<number> {
  const [verb, ...rest] = argv;
  const args = [...rest];
  const note = (message: string): void => io.err(`note: ${message}\n`);
  if (verb === "create") {
    const out = takeOption(args, "out");
    const hits = takeFlag(args, "hits");
    const plain = takeFlag(args, "plain");
    if (args.length > 0) throw new ConfigError(`backup create: unexpected argument "${args[0]}"`);
    if (out === undefined) throw new ConfigError("backup create: --out <file> is required");
    const result = await createBackup(config, out, { hits, plain, note });
    io.out(`${JSON.stringify({ path: result.path, encryption: result.header.encryption.mode, parts: result.manifest.parts, oplog: result.manifest.oplog, skipped: result.manifest.skipped }, null, 2)}\n`);
    const total = Object.values(result.manifest.parts).reduce((sum, part) => sum + (part?.records ?? 0), 0);
    io.err(`${total} record(s) in ${Object.keys(result.manifest.parts).length} part(s) written to ${out}${result.header.encryption.mode === "none" ? " (not encrypted)" : `, sealed with data key ${result.header.encryption.keyId}`}\n`);
    return 0;
  }
  if (verb === "restore") {
    const yes = takeFlag(args, "yes");
    const [file, ...extra] = args;
    if (file === undefined) throw new ConfigError("backup restore: expects a backup file");
    if (extra.length > 0) throw new ConfigError(`backup restore: unexpected argument "${extra[0]}"`);
    const report = await restoreBackup(config, file, { yes, note });
    io.out(`${JSON.stringify({ created: report.header.created, version: report.header.version, encryption: report.header.encryption.mode, verified: report.verified, dryRun: report.dryRun, parts: report.parts, movedAside: report.movedAside }, null, 2)}\n`);
    if (!yes) {
      const replacing = report.parts.filter((part) => part.nonEmpty).map((part) => part.part);
      io.err(`verified: every record, hash and count matches the manifest${report.manifest.parts.oplog ? ", and the operator log chain holds" : ""}.\n${replacing.length > 0 ? `would replace data that is there now: ${replacing.join(", ")} (moved aside, not deleted). ` : ""}Re-run with --yes to restore, with the service stopped.\n`);
      return 1;
    }
    io.err(`restored ${report.parts.filter((part) => part.restored).length} part(s)${report.movedAside.length > 0 ? `; ${report.movedAside.length} existing file(s) moved aside` : ""}. Start the service and check it (docs/operations/backup.md, "Restore drill").\n`);
    return 0;
  }
  if (verb === "drill") {
    const target = takeOption(args, "target");
    const keep = takeFlag(args, "keep");
    const record = takeFlag(args, "record");
    const [file, ...extra] = args;
    if (extra.length > 0 || file?.startsWith("-")) throw new ConfigError(`backup drill: unexpected argument "${extra[0] ?? file}"`);
    const result = await runBackupDrill(config, { ...drillOptions, ...(file !== undefined ? { bundle: file } : {}), ...(target !== undefined ? { target } : {}), keep, note });
    io.out(`${JSON.stringify(result, null, 2)}\n`);
    for (const c of result.checks) io.err(`${c.ok ? "ok    " : "FAILED"} ${c.name.padEnd(8)} ${c.detail}\n`);
    if (record) {
      // Off by default: a second process appending to the chain the service writes would break it.
      const log = createOperatorLog(config, (error) => note(`operator log: ${error.message}`));
      if (log === undefined) note("--record: the operator log is off ([oplog] path), so nothing was recorded");
      else log.record(drillEntry(result, "cli"));
    }
    io.err(`${result.ok ? "drill passed" : "drill FAILED"}${result.recoverySeconds !== undefined ? `: recovered in ${result.recoverySeconds} s` : ""}${result.backupAgeSeconds !== undefined ? ` from a bundle ${result.backupAgeSeconds} s old` : ""}${result.kept ? `; the restore is kept in ${result.target}` : ""}\n`);
    return result.ok ? 0 : 1;
  }
  io.err(`${verb === undefined ? "backup: expects a command" : `backup: unknown command "${verb}"`}\n\n${BACKUP_USAGE}\n`);
  return 1;
}

/**
 * `hackerpot residency check [--json]`: every endpoint and its region. Exit 1 when one is
 * outside the region (which a service start would refuse).
 * @experimental
 */
export function residencyCommand(config: HackerpotConfig, argv: string[], io: Io = defaultIo): number {
  const [verb, ...rest] = argv;
  if (verb !== "check") {
    io.err(`${verb === undefined ? "residency: expects a command" : `residency: unknown command "${verb}"`}\n\n${RESIDENCY_USAGE}\n`);
    return 1;
  }
  const args = [...rest];
  const json = takeFlag(args, "json");
  if (args.length > 0) throw new ConfigError(`residency check: unexpected argument "${args[0]}"`);
  const report = residencyReport(config);
  if (json) io.out(`${JSON.stringify(report, null, 2)}\n`);
  else {
    io.out(`region: ${report.region === "" ? "(not set: nothing is enforced)" : report.region}\n`);
    for (const e of report.endpoints) io.out(`${e.ok ? "ok    " : e.excepted ? "except" : "OUT   "} ${e.key.padEnd(34)} ${e.host.padEnd(40)} ${e.region ?? "undeclared"} (${e.basis})${e.note !== undefined ? ` — ${e.note}` : ""}\n`);
    for (const w of report.warnings) io.err(`warning: ${w}\n`);
  }
  io.err("note: this checks the configuration; it cannot show where a service stores or replicates data (docs/operations/residency.md)\n");
  return report.problems.length > 0 ? 1 : 0;
}
