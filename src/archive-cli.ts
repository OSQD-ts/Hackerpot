/**
 * `hackerpot archive …` and `hackerpot holds …`: the command-line half of the object-storage
 * tier (`src/archive/`) and of legal holds (`src/holds/`).
 *
 * As with the other data commands, stdout is the artifact (a JSON report, the restored records)
 * and stderr the conversation. The archive commands read the bucket the configuration names and
 * work without a running service; the holds commands change the holds file the service reads
 * again within 30 seconds.
 */
import { createWriteStream, existsSync } from "node:fs";
import { once } from "node:events";
import { ConfigError } from "./config/reader.js";
import type { HackerpotConfig } from "./config/schema.js";
import { buildDetectors, buildPolicy, buildPseudonymizer, buildResponseActions, createCaseService, createStore, createTriageService } from "./config/build.js";
import { archiveParts, archiveSensor, createHolds } from "./archive/build.js";
import { readChain, readRecords, selectSeqs } from "./archive/reader.js";
import { HoneypotEngine } from "./core.js";
import { formatReplaySummary, replayLog } from "./replay.js";
import { MemoryStore } from "./stores/index.js";
import { HoldError, type HoldState } from "./holds/index.js";
import { fipsMode } from "./internal/fips.js";
import type { HoneypotHit } from "./types.js";

export const ARCHIVE_USAGE = `archive commands
  hackerpot archive list [--sensor <id>] [--json]
                                         Every manifest this sensor stored, oldest first
  hackerpot archive verify [--sensor <id>] [--manifests-only] [--json]
                                         Check every signature, the chain, and each object's hash,
                                         key and record count; exit 1 on any problem
  hackerpot archive restore <seq|from-to|all> [--out <file>] [--yes] [--sensor <id>]
                                         Fetch, verify and open objects; --out writes the records
                                         as JSON Lines, --yes records them into the configured stores
  hackerpot archive replay <seq|from-to|all> [--sensor <id>] [--json]
                                         What the configured detectors make of archived records`;

export const HOLDS_USAGE = `holds commands
  hackerpot holds list [--state active|lifted|expired] [--json]
  hackerpot holds set --reason <text> [--ip <address>]… [--from <when>] [--to <when>]
                      [--case <id>] [--incident <id>]… [--fingerprint <fp>] [--detector <id>]
                      [--sensor <id>] [--site <site>] [--tenant <id>] [--expires <when>] [--by <name>]
                                         Keep matching hits from retention and erasure
  hackerpot holds lift <id> [--reason <text>] [--by <name>]
                                         Release a hold; it stays on record as lifted`;

interface Io {
  out: (text: string) => void;
  err: (text: string) => void;
}

const defaultIo: Io = {
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
};

/** Every `--name value` / `--name=value` of the given names, in order; booleans for the flags. */
function parseArgs(argv: readonly string[], valued: ReadonlySet<string>, flags: ReadonlySet<string>, command: string): { positional: string[]; values: Map<string, string[]>; flags: Set<string> } {
  const positional: string[] = [];
  const values = new Map<string, string[]>();
  const seen = new Set<string>();
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (!arg.startsWith("--")) {
      positional.push(arg);
      continue;
    }
    const eq = arg.indexOf("=");
    const name = arg.slice(2, eq === -1 ? undefined : eq);
    if (flags.has(name) && eq === -1) {
      seen.add(name);
      continue;
    }
    if (!valued.has(name)) throw new ConfigError(`${command}: unknown flag --${name}`);
    const value = eq !== -1 ? arg.slice(eq + 1) : argv[++i];
    if (value === undefined) throw new ConfigError(`${command}: --${name} expects a value`);
    values.set(name, [...(values.get(name) ?? []), value]);
  }
  return { positional, values, flags: seen };
}

/**
 * `hackerpot archive <list|verify|restore|replay> …`. Resolves to the exit code.
 * @experimental
 */
export async function archiveCommand(config: HackerpotConfig, argv: string[], io: Io = defaultIo): Promise<number> {
  const [verb, ...rest] = argv;
  if (verb !== "list" && verb !== "verify" && verb !== "restore" && verb !== "replay") {
    io.err(`${verb === undefined ? "archive: expects a command" : `archive: unknown command "${verb}"`}\n\n${ARCHIVE_USAGE}\n`);
    return 1;
  }
  const command = `archive ${verb}`;
  const args = parseArgs(rest, new Set(["sensor", "out"]), new Set(["json", "manifests-only", "yes"]), command);
  const ar = config.archive;
  if (ar.signingKey === "" && ar.verifyKeys.length === 0) throw new ConfigError(`${command}: [archive] has neither signing_key nor verify_keys, so no manifest can be verified`);
  const parts = archiveParts(config, { onWarning: (message) => io.err(`warning: ${message}\n`) });
  const sensor = args.values.get("sensor")?.[0] ?? archiveSensor(config).id;
  const chain = await readChain(parts.target, ar.prefix, sensor, parts.verifiers, { fips: config.security.fips || fipsMode() });
  const json = args.flags.has("json");

  if (verb === "list") {
    if (args.positional.length > 0) throw new ConfigError(`${command}: unexpected argument "${args.positional[0]}"`);
    const rows = chain.entries.map((entry) => ({
      seq: entry.manifest?.seq,
      created: entry.manifest?.created,
      source: entry.manifest?.source,
      records: entry.manifest?.object.records,
      bytes: entry.manifest?.object.bytes,
      first: entry.manifest?.object.first,
      last: entry.manifest?.object.last,
      encryption: entry.manifest?.encryption.mode,
      retention: entry.manifest?.retention,
      object: entry.manifest?.object.key,
      problems: entry.problems,
    }));
    if (json) io.out(`${JSON.stringify(rows, null, 2)}\n`);
    else for (const row of rows) io.out(`${String(row.seq ?? "?").padStart(6)}  ${row.created ?? "-"}  ${String(row.records ?? "?").padStart(7)} records  ${row.first ?? "-"} … ${row.last ?? "-"}  ${row.source ?? row.object ?? ""}${row.problems.length > 0 ? `  [${row.problems.join("; ")}]` : ""}\n`);
    io.err(`${rows.length} manifest(s) for sensor ${sensor} in ${parts.target.describe}${chain.ok ? "" : "; the chain does not verify (run hackerpot archive verify)"}\n`);
    return 0;
  }

  if (verb === "verify") {
    if (args.positional.length > 0) throw new ConfigError(`${command}: unexpected argument "${args.positional[0]}"`);
    const objects = !args.flags.has("manifests-only");
    const cutoff = ar.expireAfterSeconds > 0 ? Date.now() - ar.expireAfterSeconds * 1000 : undefined;
    const report: Array<{ seq: number | undefined; key: string; problems: string[]; expired?: boolean }> = [];
    let records = 0;
    for (const entry of chain.entries) {
      const problems = [...entry.problems];
      let expired = false;
      if (objects && entry.manifest !== undefined) {
        const read = await readRecords(parts.target, entry.manifest, parts.keyring);
        // An object the tier's own expiry was due to delete is expected to be gone.
        if (read.missing && cutoff !== undefined && Date.parse(entry.manifest.created) <= cutoff) expired = true;
        else if (read.problem !== undefined) problems.push(read.problem);
        records += read.lines.length;
      }
      report.push({ seq: entry.manifest?.seq, key: entry.key, problems, ...(expired ? { expired } : {}) });
    }
    const failed = report.filter((row) => row.problems.length > 0);
    if (json) io.out(`${JSON.stringify({ sensor, target: parts.target.describe, manifests: report.length, ok: failed.length === 0, head: chain.head, records: objects ? records : undefined, entries: report }, null, 2)}\n`);
    else for (const row of failed) io.out(`seq ${row.seq ?? "?"} (${row.key}): ${row.problems.join("; ")}\n`);
    const expiredCount = report.filter((row) => row.expired).length;
    io.err(
      failed.length === 0
        ? `verified: ${report.length} manifest(s) signed and chained${objects ? `, ${records} record(s) in their objects match` : " (objects not read)"}${expiredCount > 0 ? `; ${expiredCount} object(s) expired by [archive] expire_after` : ""}\n`
        : `${failed.length} of ${report.length} manifest(s) do not verify\n`,
    );
    return failed.length === 0 ? 0 : 1;
  }

  // restore and replay: the records of the selected objects, each object verified first.
  const [selection, ...extra] = args.positional;
  if (selection === undefined) throw new ConfigError(`${command}: expects a seq, a range from-to, or all`);
  if (extra.length > 0) throw new ConfigError(`${command}: unexpected argument "${extra[0]}"`);
  const present = chain.entries.flatMap((entry) => (entry.manifest !== undefined && entry.problems.length === 0 ? [entry.manifest.seq] : []));
  const seqs = selectSeqs(selection, present);
  if (seqs === undefined) throw new ConfigError(`${command}: "${selection}" is not a seq, a range from-to, or all`);
  if (!chain.ok) io.err(`warning: the chain does not verify; only manifests that verify on their own are read (run hackerpot archive verify)\n`);
  if (seqs.length === 0) {
    io.err(`${command}: no verified manifest matches "${selection}"\n`);
    return 1;
  }
  const bySeq = new Map(chain.entries.flatMap((entry) => (entry.manifest !== undefined ? [[entry.manifest.seq, entry.manifest] as const] : [])));
  const lines: string[] = [];
  let failed = 0;
  for (const seq of seqs) {
    const read = await readRecords(parts.target, bySeq.get(seq)!, parts.keyring);
    if (read.problem !== undefined) {
      failed += 1;
      io.err(`seq ${seq}: ${read.problem}; skipped\n`);
      continue;
    }
    lines.push(...read.lines);
  }

  if (verb === "replay") {
    if (args.flags.has("yes") || args.values.has("out")) throw new ConfigError(`${command}: --yes and --out belong to archive restore`);
    const engine = new HoneypotEngine({
      detectors: buildDetectors(config),
      responseActions: buildResponseActions(config),
      policy: buildPolicy(config),
      allowlist: config.allowlist,
      activityWindowMs: config.engine.activityWindowMs,
      fingerprintWindowMs: config.engine.fingerprintWindowMs,
      detectorTimeoutMs: config.engine.detectorTimeoutMs,
      shadowDetectors: config.engine.shadowDetectors,
      // Its own store: a replay never writes into a live one.
      store: new MemoryStore(),
      enricher: null,
    });
    const summary = await replayLog(engine, lines);
    io.out(json ? `${JSON.stringify(summary, null, 2)}\n` : formatReplaySummary(summary));
    return failed > 0 ? 1 : 0;
  }

  const out = args.values.get("out")?.[0];
  const yes = args.flags.has("yes");
  if (out !== undefined) {
    if (existsSync(out)) throw new ConfigError(`${command}: "${out}" already exists; choose a new file`);
    const file = createWriteStream(out, { mode: 0o600, flags: "wx" });
    for (const line of lines) if (!file.write(`${line}\n`)) await once(file, "drain");
    file.end();
    await once(file, "close");
    io.err(`wrote ${lines.length} record(s) from ${seqs.length - failed} object(s) to ${out}\n`);
  }
  if (yes) {
    const built = createStore(config, (error) => io.err(`hackerpot: store: ${error.message}\n`));
    let recorded = 0;
    let skipped = 0;
    try {
      for (const line of lines) {
        let hit: HoneypotHit;
        try {
          hit = JSON.parse(line) as HoneypotHit;
        } catch {
          skipped += 1;
          continue;
        }
        // Annotation lines and lines still sealed under an old key are not hits.
        if (typeof hit?.ip !== "string" || typeof hit.id !== "string") {
          skipped += 1;
          continue;
        }
        await built.store.record(hit);
        recorded += 1;
      }
    } finally {
      await built.close();
    }
    io.err(`recorded ${recorded} hit(s) into ${built.describe}${skipped > 0 ? `; ${skipped} line(s) that are not hits were skipped` : ""}. Restored hits add to the addresses' scores like any recorded hit.\n`);
  }
  if (out === undefined && !yes) {
    io.out(`${JSON.stringify({ sensor, objects: seqs.length - failed, records: lines.length }, null, 2)}\n`);
    io.err(`verified ${seqs.length - failed} object(s), ${lines.length} record(s). Re-run with --out <file> to write them, or --yes to record them into the configured stores.\n`);
    return 1;
  }
  return failed > 0 ? 1 : 0;
}

/**
 * `hackerpot holds <list|set|lift> …`. Resolves to the exit code.
 * @experimental
 */
export async function holdsCommand(config: HackerpotConfig, argv: string[], io: Io = defaultIo): Promise<number> {
  const [verb, ...rest] = argv;
  if (verb !== "list" && verb !== "set" && verb !== "lift") {
    io.err(`${verb === undefined ? "holds: expects a command" : `holds: unknown command "${verb}"`}\n\n${HOLDS_USAGE}\n`);
    return 1;
  }
  if (!config.holds.enabled) throw new ConfigError("holds: [holds] is not enabled in this configuration");
  const command = `holds ${verb}`;
  const log = (action: { actor: string; action: string; target?: string | undefined; detail?: Record<string, unknown> | undefined }): void => io.err(`${JSON.stringify({ kind: "operator", ...action })}\n`);
  try {
    if (verb === "list") {
      const args = parseArgs(rest, new Set(["state"]), new Set(["json"]), command);
      if (args.positional.length > 0) throw new ConfigError(`${command}: unexpected argument "${args.positional[0]}"`);
      const state = args.values.get("state")?.[0];
      if (state !== undefined && !["active", "lifted", "expired"].includes(state)) throw new ConfigError(`${command}: --state must be active, lifted or expired`);
      const holds = createHolds(config)!;
      const listed = holds.list(state as HoldState | undefined);
      if (args.flags.has("json")) io.out(`${JSON.stringify(listed, null, 2)}\n`);
      else for (const hold of listed) io.out(`${hold.id}  ${hold.state.padEnd(7)}  ${hold.at}  ${hold.by}  ${hold.reason.slice(0, 80)}\n`);
      if (listed.length === 0) io.err("no holds\n");
      return 0;
    }
    if (verb === "lift") {
      const args = parseArgs(rest, new Set(["reason", "by"]), new Set(), command);
      const [id, ...extra] = args.positional;
      if (id === undefined) throw new ConfigError(`${command}: expects a hold id`);
      if (extra.length > 0) throw new ConfigError(`${command}: unexpected argument "${extra[0]}"`);
      const holds = createHolds(config, { operatorLog: { record: log } })!;
      const hold = holds.lift(id, args.values.get("by")?.[0] ?? "cli", args.values.get("reason")?.[0]);
      io.out(`${JSON.stringify(hold, null, 2)}\n`);
      io.err(`lifted ${hold.id}; a running service reads the change within 30 seconds, and the next retention pass may remove what it kept\n`);
      return 0;
    }
    const args = parseArgs(rest, new Set(["reason", "ip", "from", "to", "case", "incident", "fingerprint", "detector", "sensor", "site", "tenant", "expires", "by"]), new Set(), command);
    if (args.positional.length > 0) throw new ConfigError(`${command}: unexpected argument "${args.positional[0]}"`);
    const one = (name: string): string | undefined => args.values.get(name)?.[0];
    const caseId = one("case");
    let closeCases: (() => Promise<void>) | undefined;
    let caseMembers: ((id: string) => Promise<{ incidents: string[]; ips: string[]; actors: string[] } | undefined>) | undefined;
    if (caseId !== undefined) {
      if (!config.triage.enabled || !config.cases.enabled) throw new ConfigError(`${command}: --case needs [cases] (and [triage]) enabled, to read the case's members`);
      const triage = createTriageService(config, { onError: (error) => io.err(`hackerpot: cases: ${error.message}\n`) });
      const cases = createCaseService({ ...config, cases: { ...config.cases, rules: [], escalation: { ...config.cases.escalation, webhookUrl: "", paging: [] } } }, triage?.service, { isLeader: () => false });
      if (triage === undefined || cases === undefined) throw new ConfigError(`${command}: could not open the case store`);
      closeCases = () => triage.close();
      caseMembers = async (id) => {
        try {
          const file = await cases.get(id);
          return {
            incidents: [...file.incidents],
            ips: file.cases.filter((member) => member.startsWith("ip:")).map((member) => member.slice(3)),
            actors: file.cases.filter((member) => member.startsWith("actor:")).map((member) => member.slice(6)),
          };
        } catch {
          return undefined;
        }
      };
    }
    try {
      const holds = createHolds(config, { operatorLog: { record: log }, pseudonymizer: buildPseudonymizer(config), ...(caseMembers ? { caseMembers } : {}) })!;
      const query: Record<string, string> = {};
      for (const name of ["fingerprint", "detector", "sensor", "site", "tenant"]) {
        const value = one(name);
        if (value !== undefined) query[name] = value;
      }
      const hold = await holds.set({
        reason: one("reason") ?? "",
        by: one("by") ?? "cli",
        expiresAt: one("expires"),
        ips: args.values.get("ip"),
        from: one("from"),
        to: one("to"),
        caseId,
        incidents: args.values.get("incident"),
        query,
      });
      io.out(`${JSON.stringify(hold, null, 2)}\n`);
      io.err(`set ${hold.id}; a running service reads it within 30 seconds\n`);
      return 0;
    } finally {
      await closeCases?.();
    }
  } catch (err) {
    if (err instanceof HoldError) throw new ConfigError(`${command}: ${err.message}`);
    throw err;
  }
}
