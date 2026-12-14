/**
 * `hackerpot cases …`: read explicit cases from a shell.
 *
 * Offline, like `hackerpot tokens`: these open the triage store the configuration describes (the
 * file, or Redis) directly and read it, so an on-call engineer can see the queue and a case's
 * timeline without a dashboard or a management key. Read-only on purpose: every change to a case
 * goes through the management API or the dashboard, which attribute it to a key or a person and
 * write it to the operator log.
 *
 * stdout is the artifact (the table, the case, or JSON); stderr is the conversation.
 */
import { ConfigError } from "./config/reader.js";
import { createCaseService, createTriageService } from "./config/build.js";
import type { HackerpotConfig } from "./config/schema.js";
import { caseSlaState, type CaseListing, type CaseQuery } from "./triage/case-service.js";
import { isCaseSeverity, type CaseFile } from "./triage/cases.js";
import { TriageError } from "./triage/service.js";
import { isTriageStatus } from "./triage/types.js";

export const CASES_USAGE = `cases commands
  hackerpot cases list [options]          The case queue: id, severity, status, owner, time left
    --open                                Only new and acknowledged cases
    --severity low|medium|high|critical   --status <status>   --owner <name>   --group <name>
    --json                                Print the listing as JSON
  hackerpot cases show <id> [--json]      One case: fields, members, targets, timeline, comments`;

interface Io {
  out: (text: string) => void;
  err: (text: string) => void;
}

const defaultIo: Io = {
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
};

const VALUE_FLAGS = new Set(["severity", "status", "owner", "group"]);

/** How long is left, or how long ago it passed, in the largest unit that reads well. */
export function formatRemaining(ms: number | undefined): string {
  if (ms === undefined) return "-";
  const past = ms < 0;
  let rest = Math.abs(ms) / 1000;
  const unit = rest >= 86_400 ? ["d", 86_400] : rest >= 3600 ? ["h", 3600] : rest >= 60 ? ["m", 60] : ["s", 1];
  rest = Math.floor(rest / (unit[1] as number));
  return past ? `${rest}${unit[0]} over` : `${rest}${unit[0]} left`;
}

function listRow(entry: CaseListing): string {
  const owner = entry.owner ?? entry.group ?? "-";
  const breached = entry.sla.breached.length > 0 ? ` breached:${entry.sla.breached.join(",")}` : "";
  return `${entry.id}  ${entry.severity.padEnd(8)} ${entry.status.padEnd(14)} ${owner.slice(0, 20).padEnd(20)} ${formatRemaining(entry.sla.remainingMs).padEnd(12)} ${String(entry.incidentCount).padStart(4)} inc  ${entry.title}${breached}\n`;
}

function showText(record: CaseFile, sla: ReturnType<typeof caseSlaState>): string {
  const lines = [
    `${record.id}  ${record.title}`,
    `severity ${record.severity}, status ${record.status}${record.mergedInto !== undefined ? `, merged into ${record.mergedInto}` : ""}`,
    `owner ${record.owner ?? "-"}, group ${record.group ?? "-"}${record.tenant !== undefined ? `, tenant ${record.tenant}` : ""}${record.rule !== undefined ? `, opened by rule ${record.rule}` : ""}`,
    `tags ${record.tags.length > 0 ? record.tags.join(", ") : "-"}`,
    `created ${record.createdAt} by ${record.createdBy}; activity ${record.firstActivity} .. ${record.lastActivity}`,
    `acknowledge by ${sla.acknowledgeDue ?? "-"}, resolve by ${sla.resolveDue ?? "-"} (${formatRemaining(sla.remainingMs)})`,
    `incidents (${record.incidents.length}): ${record.incidents.length > 0 ? record.incidents.join(", ") : "-"}`,
    `implicit cases: ${record.cases.length > 0 ? record.cases.join(", ") : "-"}`,
    `linked: ${record.links.length > 0 ? record.links.join(", ") : "-"}`,
  ];
  for (const breach of record.breaches) lines.push(`BREACH ${breach.kind} (${breach.severity}) due ${breach.dueAt}, noticed ${breach.at}${breach.escalated.length > 0 ? `, escalated to ${breach.escalated.join(", ")}` : ""}`);
  lines.push("", `timeline${record.timelineDropped > 0 ? ` (${record.timelineDropped} older events rotated out)` : ""}:`);
  for (const event of record.timeline) lines.push(`  ${event.at}  ${event.by.padEnd(20)} ${event.type}${event.detail !== undefined ? `  ${event.detail}` : ""}`);
  if (record.comments.length > 0) {
    lines.push("", "comments:");
    for (const comment of record.comments) lines.push(`  ${comment.at}  ${comment.author}:`, ...comment.text.split("\n").map((line) => `    ${line}`));
  }
  return `${lines.join("\n")}\n`;
}

/** `hackerpot cases <list|show> …`. Resolves to the exit code. */
export async function casesCommand(config: HackerpotConfig, argv: string[], io: Io = defaultIo): Promise<number> {
  const [verb, ...rest] = argv;
  if (verb !== "list" && verb !== "show") {
    io.err(`${verb === undefined ? "cases: expects a command" : `cases: unknown command "${verb}"`}\n\n${CASES_USAGE}\n`);
    return 1;
  }
  const positional: string[] = [];
  const values = new Map<string, string>();
  let json = false;
  let open = false;
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i] as string;
    if (arg === "--json") json = true;
    else if (arg === "--open" && verb === "list") open = true;
    else if (arg.startsWith("--")) {
      const name = arg.slice(2);
      if (verb !== "list" || !VALUE_FLAGS.has(name)) throw new ConfigError(`cases ${verb}: unknown flag ${arg}`);
      const value = rest[++i];
      if (value === undefined) throw new ConfigError(`cases ${verb}: ${arg} expects a value`);
      values.set(name, value);
    } else positional.push(arg);
  }
  if (!config.triage.enabled || !config.cases.enabled) throw new ConfigError("cases: [cases] (and [triage]) are not enabled in this configuration, so there is no case store to read");
  const triage = createTriageService(config, { onError: (error) => io.err(`hackerpot: cases: ${error.message}\n`) });
  // No timer, no rules, nobody escalated: this process only reads.
  const cases = createCaseService({ ...config, cases: { ...config.cases, rules: [], escalation: { ...config.cases.escalation, webhookUrl: "", paging: [] } } }, triage?.service, { isLeader: () => false });
  if (triage === undefined || cases === undefined) throw new ConfigError("cases: could not open the case store");
  try {
    if (verb === "list") {
      if (positional.length > 0) throw new ConfigError(`cases list: unexpected argument "${positional[0]}"`);
      const query: CaseQuery = { limit: 1000 };
      if (open) query.open = true;
      const severity = values.get("severity");
      if (severity !== undefined) {
        if (!isCaseSeverity(severity)) throw new ConfigError(`cases list: --severity must be low, medium, high or critical, got "${severity}"`);
        query.severity = severity;
      }
      const status = values.get("status");
      if (status !== undefined) {
        if (!isTriageStatus(status)) throw new ConfigError(`cases list: --status must be new, acknowledged, false_positive or resolved, got "${status}"`);
        query.status = status;
      }
      const owner = values.get("owner");
      if (owner !== undefined) query.owner = owner;
      const group = values.get("group");
      if (group !== undefined) query.group = group;
      const listed = await cases.list(query);
      if (json) io.out(`${JSON.stringify(listed, null, 2)}\n`);
      else if (listed.length === 0) io.err("no cases\n");
      else for (const entry of listed) io.out(listRow(entry));
      return 0;
    }
    const [id, ...extra] = positional;
    if (id === undefined) throw new ConfigError("cases show: expects a case id");
    if (extra.length > 0) throw new ConfigError(`cases show: unexpected argument "${extra[0]}"`);
    let record: CaseFile;
    try {
      record = await cases.get(id);
    } catch (error) {
      if (error instanceof TriageError) {
        io.err(`cases show: ${error.message}\n`);
        return 1;
      }
      throw error;
    }
    const sla = cases.slaState(record);
    io.out(json ? `${JSON.stringify({ ...record, sla }, null, 2)}\n` : showText(record, sla));
    return 0;
  } finally {
    await cases.close();
    await triage.close();
  }
}
