/**
 * `hackerpot policy …`: the policy's versions from the command line.
 *
 * `policy diff <a.toml> <b.toml>` compares the policies two configuration files describe, rule
 * by rule, and exits 1 when they differ: a GitOps review step that says what a change to
 * `[policy]` does in words a reviewer reads, rather than as a text diff of TOML. It reads the
 * files as written, without the environment, because the files are what is under review.
 *
 * `policy history`, `show` and `rollback` talk to a running service's management API, with a
 * key of the caller's own (`policy:read` to read, `policy:write` to roll back): the key's name
 * is who a rollback is attributed to, and with four-eyes approval on it is the identity that
 * cannot also approve it.
 *
 * stdout is the artifact (the diff, the listing, the TOML of a version); stderr is the
 * conversation.
 */
import { ConfigError } from "./config/reader.js";
import { loadConfigFile } from "./config/load.js";
import type { HackerpotConfig, PolicyRuleConfig } from "./config/schema.js";
import { diffPolicies, formatPolicyDiff, policyHash, type PolicySpec } from "./policy/spec.js";

export const POLICY_USAGE = `policy commands
  hackerpot policy diff <a.toml> <b.toml>  Rule-level diff of two files' policies (exit 1 if they differ)
  hackerpot policy history                 The running service's policy versions, newest first
  hackerpot policy show <id>               One version, printed as [policy] TOML
  hackerpot policy rollback <id>           Put a version's rules back (a proposal, with approval on)
  Options: --json; --limit <n> (history); --reason <text> (rollback);
  --management-url <url> (env: MANAGEMENT_URL; default: this config's [management] listener)
  --api-key <key> (env: MANAGEMENT_API_KEY; a key with policy:read, or policy:write to roll back)`;

export interface PolicyCliIo {
  out: (text: string) => void;
  err: (text: string) => void;
  /** The HTTP client. `fetch` by default; replaced in tests. */
  fetch?: typeof fetch;
  env?: NodeJS.ProcessEnv;
}

const defaultIo: PolicyCliIo = {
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

function noExtra(args: string[], command: string): void {
  if (args.length > 0) throw new ConfigError(`policy ${command}: unexpected argument "${args[0]}"`);
}

const toml = (value: unknown): string => (typeof value === "string" ? JSON.stringify(value) : Array.isArray(value) ? `[${value.map(toml).join(", ")}]` : String(value));

const MATCH_KEYS: Array<[keyof PolicyRuleConfig["match"], string]> = [
  ["detector", "detector"],
  ["certain", "certain"],
  ["detectorResponds", "detector_responds"],
  ["minScore", "min_score"],
  ["maxScore", "max_score"],
  ["minConfidence", "min_confidence"],
  ["maxConfidence", "max_confidence"],
  ["minTotalScore", "min_total_score"],
  ["maxTotalScore", "max_total_score"],
  ["pathPrefix", "path_prefix"],
  ["pathPattern", "path_pattern"],
  ["method", "method"],
  ["ip", "ip"],
];

/** A spec as the `[policy]` section that describes it, so a version can be pasted into the file. */
export function specToToml(spec: PolicySpec): string {
  const lines = ["[policy]", `block_threshold = ${spec.blockThreshold}`, `tarpit_threshold = ${spec.tarpitThreshold}`];
  if (spec.preset !== undefined) lines.push(`preset = ${toml(spec.preset)}`);
  for (const rule of spec.rules) {
    lines.push("", "[[policy.rules]]", `id = ${toml(rule.id)}`);
    for (const [key, name] of MATCH_KEYS) if (rule.match[key] !== undefined) lines.push(`${name} = ${toml(rule.match[key])}`);
    lines.push(`respond_with = ${toml(rule.respondWith)}`);
    if (rule.fallbackAction !== undefined) lines.push(`fallback_action = ${toml(rule.fallbackAction)}`);
    if (rule.reason !== undefined) lines.push(`reason = ${toml(rule.reason)}`);
  }
  return `${lines.join("\n")}\n`;
}

/** `hackerpot policy <diff|history|show|rollback> …`. Resolves to the exit code. */
export async function policyCommand(argv: string[], loadConfig: () => HackerpotConfig, io: PolicyCliIo = defaultIo): Promise<number> {
  const [verb, ...rest] = argv;
  const args = [...rest];
  const json = args.includes("--json");
  const without = (list: string[]): string[] => list.filter((arg) => arg !== "--json");

  if (verb === "diff") {
    const files = without(args);
    const unknown = files.find((file) => file.startsWith("-"));
    if (unknown !== undefined) throw new ConfigError(`policy diff: unknown option "${unknown}"`);
    if (files.length !== 2) throw new ConfigError("policy diff: expects two configuration files, <a.toml> <b.toml>");
    const before = loadConfigFile(files[0]!).policy;
    const after = loadConfigFile(files[1]!).policy;
    const diff = diffPolicies(before, after);
    if (json) io.out(`${JSON.stringify({ from: files[0], to: files[1], fromHash: policyHash(before), toHash: policyHash(after), ...diff, text: formatPolicyDiff(diff) }, null, 2)}\n`);
    else {
      const lines = formatPolicyDiff(diff);
      if (lines.length > 0) io.out(`${lines.join("\n")}\n`);
    }
    io.err(diff.same ? `the policies in ${files[0]} and ${files[1]} decide every request alike\n` : `the policies differ: ${diff.added.length} rule(s) added, ${diff.removed.length} removed, ${diff.changed.length} changed${diff.settings.length > 0 ? `, ${diff.settings.length} setting(s)` : ""}${diff.reordered ? ", order changed" : ""}\n`);
    return diff.same ? 0 : 1;
  }

  if (verb === "history" || verb === "show" || verb === "rollback") {
    const env = io.env ?? process.env;
    const url = flag(args, "management-url") ?? (env["MANAGEMENT_URL"]?.trim() || undefined);
    const key = flag(args, "api-key") ?? (env["MANAGEMENT_API_KEY"]?.trim() || undefined);
    const limitText = verb === "history" ? flag(args, "limit") : undefined;
    const reason = verb === "rollback" ? flag(args, "reason") : undefined;
    const positional = without(args);
    const unknown = positional.find((arg) => arg.startsWith("-"));
    if (unknown !== undefined) throw new ConfigError(`policy ${verb}: unknown option "${unknown}"`);
    let id: string | undefined;
    if (verb === "history") noExtra(positional, verb);
    else {
      id = positional.shift();
      if (id === undefined) throw new ConfigError(`policy ${verb}: expects a version id`);
      noExtra(positional, verb);
    }
    let limit: number | undefined;
    if (limitText !== undefined) {
      limit = Number(limitText);
      if (!Number.isInteger(limit) || limit < 1 || limit > 500) throw new ConfigError(`--limit: "${limitText}" is not a whole number between 1 and 500`);
    }
    const target = resolveTarget(url, key, loadConfig);
    const call = async (method: "GET" | "POST", path: string, body?: unknown): Promise<{ status: number; data: Record<string, unknown> }> => {
      const response = await (io.fetch ?? fetch)(`${target.url}${path}`, {
        method,
        headers: { authorization: `Bearer ${target.key}`, accept: "application/json", ...(body !== undefined ? { "content-type": "application/json" } : {}) },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        signal: AbortSignal.timeout(10_000),
      });
      const data = (await response.json().catch(() => ({}))) as Record<string, unknown>;
      return { status: response.status, data };
    };
    let answer: { status: number; data: Record<string, unknown> };
    try {
      if (verb === "history") answer = await call("GET", `/policy/versions${limit !== undefined ? `?limit=${limit}` : ""}`);
      else if (verb === "show") answer = await call("GET", `/policy/versions/${encodeURIComponent(id!)}`);
      else answer = await call("POST", `/policy/rollback/${encodeURIComponent(id!)}`, reason !== undefined ? { reason } : {});
    } catch (err) {
      io.err(`hackerpot: could not reach ${target.url}: ${(err as Error).message}\n`);
      return 1;
    }
    if (answer.status >= 400) {
      io.err(`hackerpot: ${typeof answer.data["error"] === "string" ? answer.data["error"] : `the management API answered ${answer.status}`}\n`);
      return 1;
    }
    if (json) {
      io.out(`${JSON.stringify(answer.data, null, 2)}\n`);
      return 0;
    }
    if (verb === "history") {
      const live = answer.data["live"];
      const versions = (answer.data["versions"] ?? []) as Array<Record<string, unknown>>;
      for (const version of versions) {
        const mark = version["id"] === live ? "*" : " ";
        const extra = version["rollbackOf"] !== undefined ? ` (rollback to ${String(version["rollbackOf"])})` : version["proposal"] !== undefined ? ` (approved by ${((version["approvedBy"] as string[] | undefined) ?? []).join(", ")})` : "";
        io.out(`${mark} ${String(version["id"]).padStart(4)}  ${String(version["createdAt"])}  ${String(version["source"]).padEnd(9)} ${String(version["author"]).padEnd(20)} ${String(version["rules"]).padStart(3)} rule(s)  ${String(version["hash"]).slice(0, 12)}  ${String(version["reason"])}${extra}\n`);
      }
      io.err(`${versions.length} version(s), * marks the live one; history kept in ${String(answer.data["backend"])}\n`);
      return 0;
    }
    if (verb === "show") {
      const version = answer.data["version"] as Record<string, unknown> & { spec: PolicySpec };
      io.err(`version ${String(version["id"])}: ${String(version["source"])}, by ${String(version["author"])}, ${String(version["createdAt"])}, hash ${String(version["hash"])}\n${String(version["reason"])}\n`);
      io.out(specToToml(version.spec));
      return 0;
    }
    if (answer.data["proposal"] !== undefined) {
      const proposal = answer.data["proposal"] as Record<string, unknown>;
      io.out(`proposal ${String(proposal["id"])} waits for approval until ${String(proposal["expiresAt"])}\n`);
      io.err("approval is required here: another person approves it with POST /policy/proposals/<id>/approve or from the dashboard\n");
    } else {
      const version = answer.data["version"] as Record<string, unknown>;
      io.out(`version ${String(version["id"])} is live: the rules of version ${id}\n`);
    }
    return 0;
  }

  io.err(`${verb === undefined ? "policy: expects a command" : `policy: unknown command "${verb}"`}\n\n${POLICY_USAGE}\n`);
  return 1;
}

/** Where the remote commands go: the flags, the environment, else this config's own management listener. */
function resolveTarget(url: string | undefined, key: string | undefined, loadConfig: () => HackerpotConfig): { url: string; key: string } {
  let resolvedUrl = url;
  let resolvedKey = key;
  if (resolvedUrl === undefined || resolvedKey === undefined) {
    const config = loadConfig();
    const m = config.management;
    if (resolvedUrl === undefined) {
      if (!m.enabled) throw new ConfigError("policy: no management API to ask: pass --management-url (or MANAGEMENT_URL), or enable [management] in this config");
      const host = m.host.includes(":") ? `[${m.host}]` : m.host === "0.0.0.0" ? "127.0.0.1" : m.host;
      resolvedUrl = `${m.tlsCert !== "" ? "https" : "http"}://${host}:${m.port}`;
    }
    resolvedKey ??= m.apiKeys[0] ?? m.keys.find((entry) => (entry.key ?? "") !== "" && (entry.scopes.includes("admin") || entry.scopes.includes("policy:read") || entry.scopes.includes("policy:write")))?.key;
  }
  if (resolvedKey === undefined || resolvedKey === "") throw new ConfigError("policy: needs a management API key: pass --api-key or set MANAGEMENT_API_KEY");
  let parsed: URL;
  try {
    parsed = new URL(resolvedUrl);
  } catch {
    throw new ConfigError(`--management-url: "${resolvedUrl}" is not a URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") throw new ConfigError(`--management-url: "${resolvedUrl}" is not http or https`);
  return { url: resolvedUrl.replace(/\/+$/, ""), key: resolvedKey };
}
