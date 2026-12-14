/**
 * `hackerpot playbooks …`: response playbooks from a shell.
 *
 * `playbooks list` prints the playbooks `[playbooks] files` names. `playbooks validate [file…]`
 * parses them (or the files given) and checks each step against this configuration: a case step
 * without `[cases]`, a page to a sink that is off, a webhook to a host not allowed; it exits 1
 * when anything is wrong, so it is the CI step, and warns (without failing) about a webhook
 * secret written inline rather than as a secret reference. `playbooks test <file> --hit <json>` is a dry
 * run: what every playbook in the file would do for that incident, with no side effects at all.
 * Nothing is looked up, opened, nominated, paged or sent, and no state is read or written.
 *
 * None of them binds a port or reads the hit store. stdout is the report; stderr is the
 * conversation.
 */
import { existsSync, readFileSync } from "node:fs";
import { configuredPlaybooks, inlinePlaybookSecrets, playbookProblems } from "./config/playbooks.js";
import { ConfigError } from "./config/reader.js";
import type { HackerpotConfig } from "./config/schema.js";
import { loadPlaybookFiles, PlaybookError, type Playbook } from "./playbooks/schema.js";
import { dryRunPlaybook } from "./playbooks/service.js";
import { isSecretReference } from "./secrets/refs.js";
import { triggerHitOf } from "./playbooks/schema.js";
import type { HoneypotHit } from "./types.js";

export const PLAYBOOKS_USAGE = `playbooks commands
  hackerpot playbooks list [--json]                  The playbooks [playbooks] files names
  hackerpot playbooks validate [file…] [--json]      Parse and check them against the config (exit 1 if not)
  hackerpot playbooks test <file> --hit <json|@file> What each playbook in the file would do, no side effects
  Options (test): --playbook <name> (only that one); --assume <step>.<field>=<value>
  (what an earlier step would answer, for a condition on it; repeat); --json`;

export interface PlaybooksCliIo {
  out: (text: string) => void;
  err: (text: string) => void;
}

const defaultIo: PlaybooksCliIo = {
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
};

function flag(args: string[], name: string): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === `--${name}`) {
      const value = args[i + 1];
      if (value === undefined) throw new ConfigError(`--${name}: expects a value`);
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

function boolFlag(args: string[], name: string): boolean {
  const index = args.indexOf(`--${name}`);
  if (index === -1) return false;
  args.splice(index, 1);
  return true;
}

/**
 * The incident a dry run is for: a recorded incident as `/incidents` answers it, or the handful
 * of fields that matter, with everything else defaulted.
 */
export function hitFromJson(text: string): HoneypotHit {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (err) {
    throw new ConfigError(`--hit is not JSON: ${(err as Error).message}`);
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) throw new ConfigError("--hit must be a JSON object");
  const h = raw as Record<string, unknown>;
  const str = (key: string, fallback: string): string => (typeof h[key] === "string" ? (h[key] as string) : fallback);
  const num = (key: string, fallback: number): number => (typeof h[key] === "number" ? (h[key] as number) : fallback);
  // `detections` as recorded, or `detectors` as a plain list (with `proof` saying whether one proved it).
  const detections = Array.isArray(h["detections"])
    ? (h["detections"] as unknown[]).filter((d): d is Record<string, unknown> => d !== null && typeof d === "object").map((d) => ({ detector: String(d["detector"] ?? ""), score: typeof d["score"] === "number" ? d["score"] : 0, summary: String(d["summary"] ?? ""), ...(d["certain"] === true ? { certain: true } : {}) }))
    : Array.isArray(h["detectors"])
      ? (h["detectors"] as unknown[]).map((detector, i) => ({ detector: String(detector), score: 0, summary: "", ...(i === 0 && h["proof"] === true ? { certain: true } : {}) }))
      : [];
  const sensor = h["sensor"] !== null && typeof h["sensor"] === "object" ? (h["sensor"] as HoneypotHit["sensor"]) : undefined;
  const tenant = str("tenant", "");
  const site = str("site", "");
  return {
    id: str("id", "dry-run-incident"),
    timestamp: str("timestamp", new Date().toISOString()),
    ip: str("ip", "203.0.113.7"),
    method: str("method", "GET"),
    path: str("path", "/"),
    headers: {},
    detections: detections as HoneypotHit["detections"],
    score: num("score", 0),
    totalScore: num("totalScore", num("score", 0)),
    respondedWith: str("respondedWith", str("action", "not-found")),
    ...(typeof h["rule"] === "string" ? { rule: h["rule"] } : {}),
    ...(typeof h["fingerprint"] === "string" ? { fingerprint: h["fingerprint"] } : {}),
    ...(h["honeytoken"] !== undefined && h["honeytoken"] !== false ? { honeytoken: { id: "dry-run", kind: "aws-key", fingerprint: "", location: "" } as unknown as HoneypotHit["honeytoken"] } : {}),
    ...(sensor !== undefined ? { sensor } : tenant !== "" || site !== "" ? { sensor: { id: "dry-run", ...(tenant !== "" ? { tenant } : {}), ...(site !== "" ? { site } : {}) } as HoneypotHit["sensor"] } : {}),
  };
}

function describeTrigger(playbook: Playbook): string {
  const t = playbook.trigger;
  const parts: string[] = [];
  if (t.policyRule.length > 0) parts.push(`rule ${t.policyRule.join("|")}`);
  if (t.action.length > 0) parts.push(`action ${t.action.join("|")}`);
  if (t.detector.length > 0) parts.push(`detector ${t.detector.join("|")}`);
  if (t.minScore > 0) parts.push(`score >= ${t.minScore}`);
  if (t.proof) parts.push("proof");
  if (t.honeytoken) parts.push("honeytoken");
  if (t.tenant.length > 0) parts.push(`tenant ${t.tenant.join("|")}`);
  if (t.site.length > 0) parts.push(`site ${t.site.join("|")}`);
  if (t.sensorTag.length > 0) parts.push(`tag ${t.sensorTag.join("|")}`);
  return `${parts.join(", ")}; one per ${t.dedupBy}${t.dedupSeconds > 0 ? ` per ${t.dedupSeconds}s` : " while active"}`;
}

/**
 * Runs `hackerpot playbooks …` and resolves to the exit code. `loadConfig` is called by `list`
 * and `validate`, never by `test`.
 */
export async function playbooksCommand(argv: string[], loadConfig: () => HackerpotConfig, io: PlaybooksCliIo = defaultIo): Promise<number> {
  const args = [...argv];
  const command = args.shift();
  try {
    if (command === "list") {
      const json = boolFlag(args, "json");
      if (args.length > 0) throw new ConfigError(`playbooks list: unexpected ${args.join(" ")}`);
      const config = loadConfig();
      const playbooks = loadPlaybookFiles(config.playbooks.files);
      if (json) {
        io.out(`${JSON.stringify(playbooks.map((playbook) => ({ ...playbook, steps: playbook.steps.map(({ secret, ...step }) => ({ ...step, ...(secret !== undefined ? { secret: isSecretReference(secret) ? secret : "[redacted]" } : {}) })) })), null, 2)}\n`);
        return 0;
      }
      if (playbooks.length === 0) io.err(`no playbooks: [playbooks] files is empty${config.playbooks.enabled ? "" : " and [playbooks] is off"}\n`);
      for (const playbook of playbooks) {
        io.out(`${playbook.name}${playbook.enabled ? "" : " (disabled)"}  ${playbook.origin}\n  on: ${describeTrigger(playbook)}\n`);
        for (const step of playbook.steps) io.out(`  ${step.id.padEnd(20)} ${step.kind}${step.approval ? ", approval" : ""}${step.onlyIf !== undefined ? `, only if ${step.onlyIf}` : ""}${step.retries > 0 ? `, ${step.retries} retries` : ""}, on failure ${step.onFailure}\n`);
      }
      return 0;
    }
    if (command === "validate") {
      const json = boolFlag(args, "json");
      const config = loadConfig();
      let playbooks: Playbook[];
      let problems: string[];
      if (args.length > 0) {
        playbooks = loadPlaybookFiles(args);
        problems = playbookProblems(playbooks, config);
      } else {
        try {
          playbooks = configuredPlaybooks(config);
          problems = [];
        } catch (err) {
          if (!(err instanceof ConfigError)) throw err;
          playbooks = [];
          problems = [err.message];
        }
      }
      const warnings = inlinePlaybookSecrets(playbooks).map((where) => `${where}: the webhook secret is written inline; use a secret reference (vault:, env:, file:, aws-sm:, gcp-sm:, azure-kv:) so the file holds no key`);
      if (json) io.out(`${JSON.stringify({ ok: problems.length === 0, playbooks: playbooks.map((playbook) => playbook.name), problems, warnings }, null, 2)}\n`);
      else {
        for (const problem of problems) io.out(`FAIL ${problem}\n`);
        for (const warning of warnings) io.out(`WARN ${warning}\n`);
        if (problems.length === 0) io.out(`ok   ${playbooks.length} playbook(s), ${playbooks.reduce((sum, playbook) => sum + playbook.steps.length, 0)} step(s)\n`);
      }
      return problems.length === 0 ? 0 : 1;
    }
    if (command === "test") {
      const json = boolFlag(args, "json");
      const hitArg = flag(args, "hit");
      if (hitArg === undefined) throw new ConfigError('playbooks test: --hit <json|@file> is required, e.g. --hit \'{"ip":"203.0.113.7","detectors":["aws-credentials"],"proof":true}\'');
      const only = flag(args, "playbook");
      const outputs: Record<string, Record<string, unknown>> = {};
      for (let assumption = flag(args, "assume"); assumption !== undefined; assumption = flag(args, "assume")) {
        const match = /^([a-z0-9_-]+)\.([A-Za-z0-9_.-]+)=(.*)$/.exec(assumption);
        if (!match) throw new ConfigError(`--assume ${assumption}: expected <step>.<field>=<value>`);
        const [, step, field, value] = match;
        let target = (outputs[step!] ??= {});
        const parts = field!.split(".");
        for (const part of parts.slice(0, -1)) target = (target[part] ??= {}) as Record<string, unknown>;
        target[parts.at(-1)!] = /^-?\d+(\.\d+)?$/.test(value!) ? Number(value) : value === "true" ? true : value === "false" ? false : value;
      }
      const file = args.shift();
      if (file === undefined || file.startsWith("-")) throw new ConfigError("playbooks test: name the playbook file");
      if (args.length > 0) throw new ConfigError(`playbooks test: unexpected ${args.join(" ")}`);
      const hitText = hitArg.startsWith("@") ? readFileSync(hitArg.slice(1), "utf8") : !hitArg.trim().startsWith("{") && existsSync(hitArg) ? readFileSync(hitArg, "utf8") : hitArg;
      const hit = hitFromJson(hitText);
      const playbooks = loadPlaybookFiles([file]).filter((playbook) => only === undefined || playbook.name === only);
      if (playbooks.length === 0) throw new ConfigError(only !== undefined ? `playbooks test: ${file} has no playbook "${only}"` : `playbooks test: ${file} holds no playbooks`);
      const results = playbooks.map((playbook) => ({ ...dryRunPlaybook(playbook, triggerHitOf(hit), outputs), enabled: playbook.enabled }));
      if (json) io.out(`${JSON.stringify({ dryRun: true, incident: triggerHitOf(hit), results }, null, 2)}\n`);
      else {
        io.err("dry run: nothing is looked up, opened, nominated, paged or sent\n");
        for (const result of results) {
          io.out(`${result.playbook}: ${result.matched ? "would start" : "does not match this incident"}${result.enabled ? "" : " (disabled in the file)"}; dedup key ${result.dedupKey}\n`);
          if (!result.matched) continue;
          for (const step of result.steps) io.out(`  ${step.verdict.padEnd(23)} ${step.id} (${step.kind}): ${step.detail}\n`);
        }
      }
      return 0;
    }
    io.err(`${PLAYBOOKS_USAGE}\n`);
    return command === undefined || command === "help" ? 0 : 1;
  } catch (err) {
    if (err instanceof PlaybookError || err instanceof ConfigError) {
      io.err(`hackerpot: ${err.message}\n`);
      return 1;
    }
    throw err;
  }
}
