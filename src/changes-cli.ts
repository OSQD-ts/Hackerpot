/**
 * `hackerpot changes …`, `hackerpot access …` and `hackerpot config diff --live`: change control,
 * time-limited elevation and the live configuration preview from the command line.
 *
 * Every command talks to a running service's management API with a key of the caller's own:
 * the key's name is who a claim, an approval or a request is attributed to, and the identity
 * four-eyes approval compares, so each person needs a key of their own. `config diff --live`
 * reads `GET /config/effective` (admin) and compares it with the local file as the next reload
 * would read it; `--fleet` does so for every `[[dashboard.sources]]` sensor.
 *
 * stdout is the artifact (the listing, the diff); stderr is the conversation.
 */
import { ConfigError } from "./config/reader.js";
import { describeConfig } from "./config/load.js";
import type { HackerpotConfig } from "./config/schema.js";
import { classifyConfigDiff, diffConfigTrees, formatClassifiedDiff, type ChangeArea, type ClassifiedDiffEntry } from "./change-control/index.js";

export const CHANGES_USAGE = `changes commands (change control over protected configuration areas)
  hackerpot changes list                  Pending and recent changes, newest first
  hackerpot changes show <id>             One change and its diff (credentials redacted)
  hackerpot changes claim <id> --note <text>
                                          Say the change is yours; you then cannot approve it
  hackerpot changes approve <id> [--note <text>] [--break-glass]
  hackerpot changes reject <id> [--note <text>]`;

export const ACCESS_USAGE = `access commands (time-limited elevation on the management API)
  hackerpot access request --scope <scope> --for <30m|2h> --reason <text>
  hackerpot access list                   Requests and grants (your own, unless you hold admin)
  hackerpot access approve|reject|revoke <id> [--note <text>]
  Options for changes and access: --json;
  --management-url <url> (env: MANAGEMENT_URL; default: this config's [management] listener)
  --api-key <key> (env: MANAGEMENT_API_KEY)`;

export const CONFIG_DIFF_USAGE = `config diff
  hackerpot config diff --live [--target <url> | --fleet] [--api-key <key>] [--json]
                          The running node's effective configuration against this file, each
                          change marked hot (~), restart (!) or held by change control (#).
                          --fleet: every [[dashboard.sources]] sensor, with its own key.
                          Exit 1 when anything differs or a target cannot be read.`;

export interface ChangesCliIo {
  out: (text: string) => void;
  err: (text: string) => void;
  /** The HTTP client. `fetch` by default; replaced in tests. */
  fetch?: typeof fetch;
  env?: NodeJS.ProcessEnv;
}

const defaultIo: ChangesCliIo = {
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
};

/** Reads `--name value` and `--name=value`, removing them from `args`. */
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

function toggle(args: string[], name: string): boolean {
  const index = args.indexOf(`--${name}`);
  if (index === -1) return false;
  args.splice(index, 1);
  return true;
}

function rest(args: string[], command: string, count: number): string[] {
  const unknown = args.find((arg) => arg.startsWith("-"));
  if (unknown !== undefined) throw new ConfigError(`${command}: unknown option "${unknown}"`);
  if (args.length !== count) throw new ConfigError(count === 0 ? `${command}: unexpected argument "${args[0]}"` : `${command}: expects ${count === 1 ? "an id" : `${count} arguments`}`);
  return args;
}

interface Target {
  name: string;
  url: string;
  key: string;
}

/** This config's own management listener, as a URL a client on the same host can reach. */
function ownUrl(config: HackerpotConfig, command: string): string {
  const m = config.management;
  if (!m.enabled) throw new ConfigError(`${command}: no management API to ask: pass --management-url (or MANAGEMENT_URL), or enable [management] in this config`);
  const host = m.host.includes(":") ? `[${m.host}]` : m.host === "0.0.0.0" ? "127.0.0.1" : m.host;
  return `${m.tlsCert !== "" ? "https" : "http"}://${host}:${m.port}`;
}

function checkUrl(url: string, option: string): string {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new ConfigError(`${option}: "${url}" is not a URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") throw new ConfigError(`${option}: "${url}" is not http or https`);
  return url.replace(/\/+$/, "");
}

function resolveTarget(url: string | undefined, key: string | undefined, loadConfig: () => HackerpotConfig, command: string, option = "--management-url"): Target {
  let resolvedUrl = url;
  let resolvedKey = key;
  if (resolvedUrl === undefined || resolvedKey === undefined) {
    const config = loadConfig();
    resolvedUrl ??= ownUrl(config, command);
    resolvedKey ??= config.management.apiKeys[0] ?? config.management.keys.find((entry) => (entry.key ?? "") !== "" && entry.scopes.includes("admin"))?.key;
  }
  if (resolvedKey === undefined || resolvedKey === "") throw new ConfigError(`${command}: needs a management API key: pass --api-key or set MANAGEMENT_API_KEY`);
  return { name: resolvedUrl, url: checkUrl(resolvedUrl, option), key: resolvedKey };
}

async function call(io: ChangesCliIo, target: Target, method: "GET" | "POST", path: string, body?: unknown): Promise<{ status: number; data: Record<string, unknown> }> {
  const response = await (io.fetch ?? fetch)(`${target.url}${path}`, {
    method,
    headers: { authorization: `Bearer ${target.key}`, accept: "application/json", ...(body !== undefined ? { "content-type": "application/json" } : {}) },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(10_000),
  });
  const data = (await response.json().catch(() => ({}))) as Record<string, unknown>;
  return { status: response.status, data };
}

/** Runs one call and reports a refusal or an unreachable API on stderr; undefined when it failed. */
async function ask(io: ChangesCliIo, target: Target, method: "GET" | "POST", path: string, body?: unknown): Promise<Record<string, unknown> | undefined> {
  let answer: { status: number; data: Record<string, unknown> };
  try {
    answer = await call(io, target, method, path, body);
  } catch (err) {
    io.err(`hackerpot: could not reach ${target.url}: ${(err as Error).message}\n`);
    return undefined;
  }
  if (answer.status >= 400) {
    io.err(`hackerpot: ${typeof answer.data["error"] === "string" ? answer.data["error"] : `the management API answered ${answer.status}`}\n`);
    return undefined;
  }
  return answer.data;
}

type ChangeRow = { id: string; status: string; areas: string[]; proposedAt: string; expiresAt: string; proposer?: { name: string; note?: string }; approvals: Array<{ by: string; breakGlass?: boolean }>; approvalsNeeded: number; fileHash: string; diff: Array<{ path: string; before?: unknown; after?: unknown; secret?: boolean }> };

function changeLine(change: ChangeRow): string {
  return `${change.id}  ${change.status.padEnd(10)} ${change.proposedAt}  ${change.areas.join(",").padEnd(24)} ${change.approvals.length}/${change.approvalsNeeded} approval(s)  ${change.proposer !== undefined ? `by ${change.proposer.name}` : "unclaimed"}  file ${change.fileHash.slice(0, 12)}`;
}

const show = (value: unknown): string => (value === undefined ? "(unset)" : typeof value === "string" ? JSON.stringify(value) : JSON.stringify(value));

/** `hackerpot changes <list|show|claim|approve|reject> …`. Resolves to the exit code. */
export async function changesCommand(argv: string[], loadConfig: () => HackerpotConfig, io: ChangesCliIo = defaultIo): Promise<number> {
  const [verb, ...remaining] = argv;
  const args = [...remaining];
  const env = io.env ?? process.env;
  const json = toggle(args, "json");
  const url = flag(args, "management-url") ?? (env["MANAGEMENT_URL"]?.trim() || undefined);
  const key = flag(args, "api-key") ?? (env["MANAGEMENT_API_KEY"]?.trim() || undefined);
  const note = flag(args, "note");
  const breakGlass = toggle(args, "break-glass");
  if (verb !== "list" && verb !== "show" && verb !== "claim" && verb !== "approve" && verb !== "reject") {
    io.err(`${verb === undefined ? "changes: expects a command" : `changes: unknown command "${verb}"`}\n\n${CHANGES_USAGE}\n`);
    return 1;
  }
  if (breakGlass && verb !== "approve") throw new ConfigError("--break-glass: only with changes approve");
  const [id] = rest(args, `changes ${verb}`, verb === "list" ? 0 : 1);
  if (verb === "claim" && note === undefined) throw new ConfigError("changes claim: --note says what the change is for; it is the proposer's half of the record");
  const target = resolveTarget(url, key, loadConfig, "changes");
  const data =
    verb === "list"
      ? await ask(io, target, "GET", "/changes")
      : verb === "show"
        ? await ask(io, target, "GET", `/changes/${encodeURIComponent(id!)}`)
        : await ask(io, target, "POST", `/changes/${encodeURIComponent(id!)}/${verb}`, { ...(note !== undefined ? { note } : {}), ...(breakGlass ? { breakGlass: true } : {}) });
  if (data === undefined) return 1;
  if (json) {
    io.out(`${JSON.stringify(data, null, 2)}\n`);
    return 0;
  }
  if (verb === "list") {
    const changes = (data["changes"] ?? []) as ChangeRow[];
    for (const change of changes) io.out(`${changeLine(change)}\n`);
    io.err(`${changes.length} change(s); protected: ${((data["areas"] ?? []) as string[]).join(", ")}${data["pending"] !== undefined ? `; ${String(data["pending"])} waits for approval` : ""}\n`);
    return 0;
  }
  const change = data["change"] as ChangeRow;
  io.out(`${changeLine(change)}\n`);
  if (verb === "show") {
    if (change.proposer?.note !== undefined) io.out(`note: ${change.proposer.note}\n`);
    for (const entry of change.diff) {
      const what = entry.before === undefined ? `+ ${show(entry.after)}` : entry.after === undefined ? `- ${show(entry.before)}` : `${show(entry.before)} -> ${show(entry.after)}`;
      io.out(`  ${entry.path}: ${what}${entry.secret ? " (a credential; values not shown)" : ""}\n`);
    }
  } else if (verb === "approve") {
    io.err(change.status === "approved" ? `change ${change.id} is approved; the service reads its file again and applies it\n` : `approval recorded; ${change.approvalsNeeded - change.approvals.length} more needed\n`);
  }
  return 0;
}

type GrantRow = { id: string; identity: string; scope: string; durationSeconds: number; status: string; requestedAt: string; expiresAt?: string; approvedBy?: string; reason: string };

function grantLine(grant: GrantRow): string {
  return `${grant.id}  ${grant.status.padEnd(9)} ${grant.identity.padEnd(20)} ${grant.scope.padEnd(14)} ${String(grant.durationSeconds).padStart(6)}s  ${grant.expiresAt !== undefined ? `until ${grant.expiresAt}` : `asked ${grant.requestedAt}`}${grant.approvedBy !== undefined ? `  approved by ${grant.approvedBy}` : ""}  ${grant.reason}`;
}

/** `hackerpot access <request|list|approve|reject|revoke> …`. Resolves to the exit code. */
export async function accessCommand(argv: string[], loadConfig: () => HackerpotConfig, io: ChangesCliIo = defaultIo): Promise<number> {
  const [verb, ...remaining] = argv;
  const args = [...remaining];
  const env = io.env ?? process.env;
  const json = toggle(args, "json");
  const url = flag(args, "management-url") ?? (env["MANAGEMENT_URL"]?.trim() || undefined);
  const key = flag(args, "api-key") ?? (env["MANAGEMENT_API_KEY"]?.trim() || undefined);
  if (verb !== "request" && verb !== "list" && verb !== "approve" && verb !== "reject" && verb !== "revoke") {
    io.err(`${verb === undefined ? "access: expects a command" : `access: unknown command "${verb}"`}\n\n${ACCESS_USAGE}\n`);
    return 1;
  }
  let data: Record<string, unknown> | undefined;
  if (verb === "request") {
    const scope = flag(args, "scope");
    const duration = flag(args, "for");
    const reason = flag(args, "reason");
    rest(args, "access request", 0);
    if (scope === undefined || duration === undefined || reason === undefined) throw new ConfigError("access request: needs --scope, --for and --reason");
    const target = resolveTarget(url, key, loadConfig, "access");
    data = await ask(io, target, "POST", "/access/grants", { scope, duration, reason });
    if (data !== undefined && !json) {
      const grant = data["grant"] as GrantRow;
      io.out(`${grantLine(grant)}\n`);
      io.err(`request ${grant.id} waits for another admin: hackerpot access approve ${grant.id}\n`);
      return 0;
    }
  } else if (verb === "list") {
    rest(args, "access list", 0);
    data = await ask(io, resolveTarget(url, key, loadConfig, "access"), "GET", "/access/grants");
    if (data !== undefined && !json) {
      const grants = (data["grants"] ?? []) as GrantRow[];
      for (const grant of grants) io.out(`${grantLine(grant)}\n`);
      io.err(`${grants.length} request(s) and grant(s); longest grant ${String(data["maxDurationSeconds"])}s\n`);
      return 0;
    }
  } else {
    const note = flag(args, "note");
    const [id] = rest(args, `access ${verb}`, 1);
    data = await ask(io, resolveTarget(url, key, loadConfig, "access"), "POST", `/access/grants/${encodeURIComponent(id!)}/${verb}`, note !== undefined ? { note } : {});
    if (data !== undefined && !json) {
      io.out(`${grantLine(data["grant"] as GrantRow)}\n`);
      return 0;
    }
  }
  if (data === undefined) return 1;
  io.out(`${JSON.stringify(data, null, 2)}\n`);
  return 0;
}

/** What one target's comparison came to. */
export interface LiveDiffResult {
  target: string;
  ok: boolean;
  error?: string;
  configHash?: string;
  held?: ChangeArea[];
  pending?: string;
  changes?: ClassifiedDiffEntry[];
}

/**
 * The running node's effective configuration against the local file. Both sides are compared as
 * `hackerpot config` prints them, so credentials are redacted on both and a rotated secret
 * behind the same key does not show; a changed reference does.
 */
export async function liveDiff(local: HackerpotConfig, target: Target, io: ChangesCliIo): Promise<LiveDiffResult> {
  let answer: { status: number; data: Record<string, unknown> };
  try {
    answer = await call(io, target, "GET", "/config/effective");
  } catch (err) {
    return { target: target.name, ok: false, error: `could not reach ${target.url}: ${(err as Error).message}` };
  }
  if (answer.status >= 400) return { target: target.name, ok: false, error: typeof answer.data["error"] === "string" ? answer.data["error"] : `the management API answered ${answer.status}` };
  const remote = answer.data["config"];
  const control = (answer.data["changeControl"] ?? {}) as { enabled?: boolean; areas?: ChangeArea[]; pending?: { id: string } };
  const held = control.enabled === true ? (control.areas ?? []) : [];
  const mine = JSON.parse(describeConfig(local)) as Record<string, unknown>;
  const changes = classifyConfigDiff(diffConfigTrees(remote, mine), held);
  return {
    target: target.name,
    ok: true,
    configHash: String(answer.data["configHash"] ?? ""),
    held,
    ...(control.pending !== undefined ? { pending: control.pending.id } : {}),
    changes,
  };
}

/** `hackerpot config diff --live …`. Resolves to the exit code: 0 the same everywhere, 1 otherwise. */
export async function configDiffCommand(argv: string[], loadLocal: () => HackerpotConfig, loadResolved: () => Promise<HackerpotConfig>, io: ChangesCliIo = defaultIo): Promise<number> {
  const args = [...argv];
  const env = io.env ?? process.env;
  const json = toggle(args, "json");
  const live = toggle(args, "live");
  const fleet = toggle(args, "fleet");
  const url = flag(args, "target");
  const key = flag(args, "api-key") ?? (env["MANAGEMENT_API_KEY"]?.trim() || undefined);
  rest(args, "config diff", 0);
  if (!live) throw new ConfigError("config diff: only --live is supported: it compares this file with what a running node runs");
  if (fleet && url !== undefined) throw new ConfigError("config diff: --target and --fleet are exclusive");
  const local = loadLocal();
  let targets: Target[];
  if (fleet) {
    // The keys may be secret references, so the sources are read from the resolved config.
    const sources = (await loadResolved()).dashboard.sources;
    if (sources.length === 0) throw new ConfigError("config diff --fleet: no [[dashboard.sources]] in this config to compare against");
    targets = sources.map((source) => ({ name: source.name, url: checkUrl(source.managementUrl, `[[dashboard.sources]] ${source.name}`), key: key ?? source.apiKey }));
  } else {
    targets = [resolveTarget(url, key, () => local, "config diff", "--target")];
  }
  const results: LiveDiffResult[] = [];
  for (const target of targets) results.push(await liveDiff(local, target, io));
  if (json) io.out(`${JSON.stringify({ file: local.source, results }, null, 2)}\n`);
  let differs = false;
  for (const result of results) {
    if (!result.ok) {
      differs = true;
      io.err(`${result.target}: ${result.error}\n`);
      continue;
    }
    const changes = result.changes ?? [];
    if (changes.length > 0) differs = true;
    if (json) continue;
    if (targets.length > 1 || fleet) io.out(`== ${result.target}\n`);
    const lines = formatClassifiedDiff(changes);
    if (lines.length > 0) io.out(`${lines.join("\n")}\n`);
    const counts = (kind: string): number => changes.filter((entry) => entry.class === kind).length;
    io.err(
      changes.length === 0
        ? `${result.target}: runs what ${local.source} says (config ${result.configHash?.slice(0, 12)})\n`
        : `${result.target}: ${changes.length} difference(s): ${counts("hot")} applied by a reload, ${counts("restart")} need a restart, ${counts("held")} held by change control${result.pending !== undefined ? ` (change ${result.pending} pending)` : ""}\n`,
    );
  }
  return differs ? 1 : 0;
}
