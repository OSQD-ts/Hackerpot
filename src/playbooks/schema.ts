import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { parse as parseToml } from "smol-toml";
import { ConfigError, Section } from "../config/reader.js";
import { regexProblem } from "../rules/schema.js";
import { isSecretReference, parseSecretReference, SecretReferenceError } from "../secrets/refs.js";
import { TRIAGE_STATUSES, type TriageStatus } from "../triage/types.js";
import type { HoneypotHit } from "../types.js";

/**
 * The response playbook: what a playbook file holds.
 *
 * A playbook is data, not code, like a rule pack: a trigger (which recorded incidents start a
 * run) and an ordered list of steps, each one of a fixed set of kinds wired to something the
 * service already does (look an address up, open a case, nominate a block, page, comment, wait,
 * compare, POST a webhook). No step runs a command, evaluates an expression or loads a module,
 * so a playbook can be reviewed as a diff and loaded without handing it the process.
 *
 * ```toml
 * [[playbooks]]
 * name = "proof-to-edge"
 * description = "A proven attacker: look it up, open a case, ask for an edge block."
 *
 * [playbooks.trigger]
 * proof = true
 * dedup_by = "source"
 * dedup = "6h"
 *
 * [[playbooks.steps]]
 * id = "lookup"
 * kind = "enrich"
 *
 * [[playbooks.steps]]
 * id = "known-bad"
 * kind = "condition"
 * field = "steps.lookup.reputation"
 * equals = "malicious"
 * else = "continue"
 *
 * [[playbooks.steps]]
 * id = "block"
 * kind = "block"
 * only_if = "known-bad"
 * approval = true
 * ```
 *
 * Read with the same `Section` accessors as the config file, so an unknown key, a key of another
 * step kind, or a value past its cap is refused with the file and the key it is in.
 */

/** @experimental */
export const PLAYBOOK_STEP_KINDS = ["enrich", "case", "block", "page", "annotate", "wait", "condition", "webhook"] as const;
/** @experimental */
export type PlaybookStepKind = (typeof PLAYBOOK_STEP_KINDS)[number];

/** What a step's failure does to its run, once its retries are spent. @experimental */
export type PlaybookOnFailure = "continue" | "stop" | "escalate";

/**
 * Bounds every playbook is held to, whatever its file says.
 * @experimental
 */
export const PLAYBOOK_LIMITS = {
  files: 64,
  fileBytes: 256 * 1024,
  playbooks: 128,
  steps: 32,
  retries: 10,
  /** Longest a single step may run, seconds. */
  timeoutSeconds: 600,
  /** Longest a wait step may wait, seconds: 7 days. */
  waitSeconds: 7 * 86_400,
  /** Longest a run is deduplicated against, seconds: 30 days. */
  dedupSeconds: 30 * 86_400,
  listEntries: 64,
  textChars: 1000,
  nameChars: 64,
} as const;

/** A playbook file or entry that cannot be used. @experimental */
export class PlaybookError extends ConfigError {
  override name = "PlaybookError";
}

/**
 * Which recorded incidents start a run. Every criterion present must hold; lists match any of
 * their entries.
 * @experimental
 */
export interface PlaybookTrigger {
  /** The policy rule that chose the response (`hit.rule`). */
  policyRule: string[];
  /** The response action that ran (`hit.respondedWith`). */
  action: string[];
  /** Any detector that fired. */
  detector: string[];
  /** The source's running score is at least this. 0: any. */
  minScore: number;
  /** Only incidents a detection proved. */
  proof: boolean;
  /** Only incidents that used a registered honeytoken. */
  honeytoken: boolean;
  tenant: string[];
  site: string[];
  sensorTag: string[];
  /** What a run is deduplicated on: one per address, per actor, per incident, or one for the playbook. */
  dedupBy: "source" | "actor" | "incident" | "playbook";
  /** How long after a run starts another for the same key is skipped, seconds. 0: only while one is active. */
  dedupSeconds: number;
}

/** @experimental */
export interface PlaybookCondition {
  /** `hit.<field>` or `steps.<step id>.<dotted path>`. */
  field: string;
  equals?: string | number | boolean | undefined;
  notEquals?: string | number | boolean | undefined;
  /** A restricted regular expression (the rule packs' shape), matched against the value as text. */
  matches?: string | undefined;
  gte?: number | undefined;
  lte?: number | undefined;
  /** What happens when it does not hold: end the run (`stop`, the default) or go on (`continue`, for `only_if`). */
  otherwise: "stop" | "continue";
}

/** @experimental */
export interface PlaybookStep {
  /** Lower-case letters, digits, `_` and `-`; unique in its playbook. */
  id: string;
  kind: PlaybookStepKind;
  /** Wait for a named person's approval (four-eyes, like block push) before the step runs. */
  approval: boolean;
  timeoutSeconds: number;
  retries: number;
  retryDelaySeconds: number;
  onFailure: PlaybookOnFailure;
  /** Run only when this earlier condition step held. */
  onlyIf?: string | undefined;
  // kind-specific, each read only for its kind
  /** enrich: also wait for a reputation lookup. */
  reputation?: boolean | undefined;
  /** case: `open`, `comment` or `update` the case this run opened. */
  caseAction?: "open" | "comment" | "update" | undefined;
  title?: string | undefined;
  severity?: "low" | "medium" | "high" | "critical" | undefined;
  owner?: string | undefined;
  group?: string | undefined;
  tags?: string[] | undefined;
  /** case update: the status to set. */
  status?: TriageStatus | undefined;
  /** case comment, annotate: the text. block: the reason. */
  text?: string | undefined;
  /** page: the paging sinks by name. */
  sinks?: string[] | undefined;
  /** wait: seconds. */
  waitSeconds?: number | undefined;
  condition?: PlaybookCondition | undefined;
  /** webhook: where to POST. */
  url?: string | undefined;
  /**
   * webhook: HMAC secret for the signature headers, as written: a secret reference (`vault:…`,
   * `env:…`, …) resolved when the playbooks load, or an inline value. Never shown by any view.
   */
  secret?: string | undefined;
}

/** @experimental */
export interface Playbook {
  name: string;
  description: string;
  /** False: loaded and validated, never triggered. */
  enabled: boolean;
  trigger: PlaybookTrigger;
  steps: PlaybookStep[];
  /** The file it came from. */
  origin: string;
}

const NAME = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const CASE_SEVERITIES = ["low", "medium", "high", "critical"] as const;
const CASE_STATUSES = TRIAGE_STATUSES;
const PAGING_NAMES = ["pagerduty", "opsgenie", "servicenow", "jira"] as const;

/** Placeholders a text field may use, replaced from the triggering incident. @experimental */
export const PLAYBOOK_PLACEHOLDERS = ["ip", "incident", "playbook", "run", "detectors", "score", "path", "method", "rule", "action", "tenant", "site"] as const;

function text(section: Section, key: string, required = false): string | undefined {
  const value = section.string(key);
  if (value === undefined || value.trim() === "") {
    if (required) section.fail(key, "is required");
    return undefined;
  }
  if (value.length > PLAYBOOK_LIMITS.textChars) section.fail(key, `is longer than ${PLAYBOOK_LIMITS.textChars} characters`);
  const unknown = [...value.matchAll(/\{([a-z_]+)\}/g)].map((m) => m[1]!).filter((name) => !(PLAYBOOK_PLACEHOLDERS as readonly string[]).includes(name));
  if (unknown.length > 0) section.fail(key, `uses {${unknown[0]}}, which is not a placeholder; use ${PLAYBOOK_PLACEHOLDERS.map((p) => `{${p}}`).join(", ")}`);
  return value;
}

function list(section: Section, key: string): string[] {
  const value = section.stringArray(key, []);
  if (value.length > PLAYBOOK_LIMITS.listEntries) section.fail(key, `holds more than ${PLAYBOOK_LIMITS.listEntries} entries`);
  if (value.some((entry) => entry === "" || entry.length > 256)) section.fail(key, "every entry must be 1 to 256 characters");
  return value;
}

function scalar(section: Section, key: string): string | number | boolean | undefined {
  const value = section.value(key);
  if (value === undefined) return undefined;
  if (typeof value === "bigint") return Number(value);
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return value;
  return section.fail(key, "must be a string, a number or a boolean");
}

function parseTrigger(section: Section): PlaybookTrigger {
  const trigger: PlaybookTrigger = {
    policyRule: list(section, "policy_rule"),
    action: list(section, "action"),
    detector: list(section, "detector"),
    minScore: section.number("min_score", 0),
    proof: section.boolean("proof", false),
    honeytoken: section.boolean("honeytoken", false),
    tenant: list(section, "tenant"),
    site: list(section, "site"),
    sensorTag: list(section, "sensor_tag"),
    dedupBy: section.enum("dedup_by", ["source", "actor", "incident", "playbook"] as const, "source"),
    dedupSeconds: section.duration("dedup", 3600),
  };
  if (trigger.minScore < 0) section.fail("min_score", `must not be negative, got ${trigger.minScore}`);
  if (trigger.dedupSeconds > PLAYBOOK_LIMITS.dedupSeconds) section.fail("dedup", `must be at most ${PLAYBOOK_LIMITS.dedupSeconds} seconds (30 days)`);
  // As for case rules: a trigger with nothing to match would run the playbook for every incident.
  const matchesSomething = trigger.policyRule.length + trigger.action.length + trigger.detector.length + trigger.tenant.length + trigger.site.length + trigger.sensorTag.length > 0 || trigger.minScore > 0 || trigger.proof || trigger.honeytoken;
  if (!matchesSomething) section.fail(undefined, "matches every incident: give at least one of policy_rule, action, detector, min_score, proof, honeytoken, tenant, site or sensor_tag");
  section.done();
  return trigger;
}

function parseCondition(step: Section): PlaybookCondition {
  const field = step.string("field", "");
  if (!/^(hit\.[a-z_A-Z]+|steps\.[a-z0-9_-]+(\.[A-Za-z0-9_-]+){0,6})$/.test(field)) step.fail("field", `must be hit.<field> or steps.<step id>.<path>, got "${field.slice(0, 64)}"`);
  const condition: PlaybookCondition = { field, otherwise: step.enum("else", ["stop", "continue"] as const, "stop") };
  const equals = scalar(step, "equals");
  if (equals !== undefined) condition.equals = equals;
  const notEquals = scalar(step, "not_equals");
  if (notEquals !== undefined) condition.notEquals = notEquals;
  const matches = step.string("matches");
  if (matches !== undefined) {
    const problem = regexProblem(matches);
    if (problem !== undefined) step.fail("matches", problem);
    condition.matches = matches;
  }
  const gte = step.number("gte");
  if (gte !== undefined) condition.gte = gte;
  const lte = step.number("lte");
  if (lte !== undefined) condition.lte = lte;
  if ([equals, notEquals, matches, gte, lte].every((value) => value === undefined)) step.fail(undefined, "compares nothing: give one of equals, not_equals, matches, gte or lte");
  return condition;
}

function parseStep(step: Section, earlier: ReadonlyMap<string, PlaybookStep>): PlaybookStep {
  const id = step.string("id", "");
  if (!NAME.test(id)) step.fail("id", `is required: lower-case letters, digits, "_" and "-", at most 64 characters, got "${id.slice(0, 64)}"`);
  if (earlier.has(id)) step.fail("id", `"${id}" is used by another step`);
  const kind = step.enum("kind", PLAYBOOK_STEP_KINDS, "enrich");
  if (!step.has("kind")) step.fail("kind", `is required: one of ${PLAYBOOK_STEP_KINDS.join(", ")}`);
  const parsed: PlaybookStep = {
    id,
    kind,
    approval: step.boolean("approval", false),
    timeoutSeconds: step.duration("timeout", 30),
    retries: step.integer("retries", 0),
    retryDelaySeconds: step.duration("retry_delay", 10),
    onFailure: step.enum("on_failure", ["continue", "stop", "escalate"] as const, "stop"),
  };
  if (parsed.timeoutSeconds < 1 || parsed.timeoutSeconds > PLAYBOOK_LIMITS.timeoutSeconds) step.fail("timeout", `must be from 1 to ${PLAYBOOK_LIMITS.timeoutSeconds} seconds, got ${parsed.timeoutSeconds}`);
  if (parsed.retries > PLAYBOOK_LIMITS.retries) step.fail("retries", `must be at most ${PLAYBOOK_LIMITS.retries}, got ${parsed.retries}`);
  if (parsed.retryDelaySeconds < 1 || parsed.retryDelaySeconds > 3600) step.fail("retry_delay", `must be from 1 to 3600 seconds, got ${parsed.retryDelaySeconds}`);
  const onlyIf = step.string("only_if");
  if (onlyIf !== undefined) {
    const target = earlier.get(onlyIf);
    if (target === undefined || target.kind !== "condition") step.fail("only_if", `"${onlyIf}" is not an earlier condition step`);
    parsed.onlyIf = onlyIf;
  }
  switch (kind) {
    case "enrich":
      parsed.reputation = step.boolean("reputation", true);
      break;
    case "case": {
      parsed.caseAction = step.enum("action", ["open", "comment", "update"] as const, "open");
      if (parsed.caseAction !== "open" && ![...earlier.values()].some((s) => s.kind === "case" && s.caseAction === "open")) step.fail("action", `"${parsed.caseAction}" needs an earlier case step that opens the case`);
      if (parsed.caseAction === "open") {
        parsed.title = text(step, "title") ?? "{playbook}: {ip}";
        parsed.severity = step.enum("severity", CASE_SEVERITIES, "medium");
        parsed.owner = text(step, "owner");
        parsed.group = text(step, "group");
        parsed.tags = list(step, "tags");
      } else if (parsed.caseAction === "comment") {
        parsed.text = text(step, "text", true);
      } else {
        const severity = step.string("severity");
        if (severity !== undefined) parsed.severity = step.enum("severity", CASE_SEVERITIES, "medium");
        const status = step.string("status");
        if (status !== undefined) parsed.status = step.enum("status", CASE_STATUSES, "acknowledged");
        parsed.owner = text(step, "owner");
        parsed.group = text(step, "group");
        if (step.has("tags")) parsed.tags = list(step, "tags");
        if (parsed.severity === undefined && parsed.status === undefined && parsed.owner === undefined && parsed.group === undefined && parsed.tags === undefined) step.fail(undefined, "changes nothing: give severity, status, owner, group or tags");
      }
      break;
    }
    case "block":
      parsed.text = text(step, "reason") ?? "Nominated by playbook {playbook} (run {run}) after incident {incident}.";
      break;
    case "page": {
      const sinks = list(step, "sinks");
      if (sinks.length === 0) step.fail("sinks", `is required: one or more of ${PAGING_NAMES.join(", ")}`);
      for (const sink of sinks) if (!(PAGING_NAMES as readonly string[]).includes(sink)) step.fail("sinks", `"${sink}" is not a paging sink; use ${PAGING_NAMES.join(", ")}`);
      parsed.sinks = [...new Set(sinks)];
      parsed.title = text(step, "title") ?? "Playbook {playbook}: {detectors} from {ip}";
      break;
    }
    case "annotate":
      parsed.text = text(step, "text", true);
      break;
    case "wait":
      parsed.waitSeconds = step.duration("duration", 0);
      if (parsed.waitSeconds < 1 || parsed.waitSeconds > PLAYBOOK_LIMITS.waitSeconds) step.fail("duration", `must be from 1 second to 7 days, got ${parsed.waitSeconds}`);
      break;
    case "condition":
      parsed.condition = parseCondition(step);
      if (parsed.condition.field.startsWith("steps.")) {
        const ref = parsed.condition.field.split(".")[1]!;
        if (!earlier.has(ref)) step.fail("field", `names step "${ref}", which is not an earlier step`);
      }
      break;
    case "webhook": {
      const url = step.string("url", "");
      if (!/^https?:\/\/[^/\s]+/i.test(url)) step.fail("url", `must be an http(s) URL, got "${url.slice(0, 64)}"`);
      parsed.url = url;
      const secret = step.string("secret");
      // A reference is checked for its shape here, so a typo fails at load like one in the config.
      if (secret !== undefined && isSecretReference(secret)) {
        try {
          parseSecretReference(secret);
        } catch (err) {
          if (err instanceof SecretReferenceError) step.fail("secret", err.message);
          throw err;
        }
      }
      if (secret !== undefined && secret !== "") parsed.secret = secret;
      break;
    }
  }
  step.done();
  return parsed;
}

/**
 * The playbooks of one parsed TOML document: a `[[playbooks]]` array.
 * @experimental
 */
export function parsePlaybooks(raw: Record<string, unknown>, origin: string): Playbook[] {
  const root = new Section(origin, "", raw);
  const entries = root.sections("playbooks") ?? [];
  root.done();
  const out: Playbook[] = [];
  for (const entry of entries) {
    const name = entry.string("name", "");
    if (!NAME.test(name)) entry.fail("name", `is required: lower-case letters, digits, "_" and "-", at most 64 characters, got "${name.slice(0, 64)}"`);
    const description = entry.string("description", "");
    if (description.length > PLAYBOOK_LIMITS.textChars) entry.fail("description", `is longer than ${PLAYBOOK_LIMITS.textChars} characters`);
    const enabled = entry.boolean("enabled", true);
    if (!entry.has("trigger")) entry.fail("trigger", "is required: say which incidents start a run");
    const trigger = parseTrigger(entry.section("trigger"));
    const stepSections = entry.sections("steps") ?? [];
    if (stepSections.length === 0) entry.fail("steps", "is required: at least one [[playbooks.steps]]");
    if (stepSections.length > PLAYBOOK_LIMITS.steps) entry.fail("steps", `at most ${PLAYBOOK_LIMITS.steps} steps, got ${stepSections.length}`);
    const steps = new Map<string, PlaybookStep>();
    for (const section of stepSections) {
      const step = parseStep(section, steps);
      steps.set(step.id, step);
    }
    entry.done();
    out.push({ name, description, enabled, trigger, steps: [...steps.values()], origin });
  }
  return out;
}

/**
 * Reads playbook files: each path a `.toml` file or a directory of them (not recursive; dotfiles
 * skipped). Names must be unique across every file. Synchronous: read at startup and by the
 * command line, never on the request path.
 * @experimental
 */
export function loadPlaybookFiles(paths: readonly string[]): Playbook[] {
  const files: string[] = [];
  for (const path of paths) {
    let info: ReturnType<typeof statSync>;
    try {
      info = statSync(path);
    } catch (err) {
      throw new PlaybookError(`playbook file ${path} cannot be read (${(err as NodeJS.ErrnoException).code ?? "error"})`);
    }
    if (info.isDirectory()) {
      for (const name of readdirSync(path).sort()) if (!name.startsWith(".") && name.endsWith(".toml")) files.push(join(path, name));
    } else files.push(path);
  }
  if (files.length > PLAYBOOK_LIMITS.files) throw new PlaybookError(`playbooks: at most ${PLAYBOOK_LIMITS.files} files, got ${files.length}`);
  const playbooks: Playbook[] = [];
  for (const file of files) playbooks.push(...parsePlaybookFile(file));
  if (playbooks.length > PLAYBOOK_LIMITS.playbooks) throw new PlaybookError(`playbooks: at most ${PLAYBOOK_LIMITS.playbooks} playbooks, got ${playbooks.length}`);
  const seen = new Map<string, string>();
  for (const playbook of playbooks) {
    const other = seen.get(playbook.name);
    if (other !== undefined) throw new PlaybookError(`playbooks: "${playbook.name}" is defined in both ${other} and ${playbook.origin}`);
    seen.set(playbook.name, playbook.origin);
  }
  return playbooks;
}

/** One file. @experimental */
export function parsePlaybookFile(file: string): Playbook[] {
  let data: Buffer;
  try {
    data = readFileSync(file);
  } catch (err) {
    throw new PlaybookError(`playbook file ${file} cannot be read (${(err as NodeJS.ErrnoException).code ?? "error"})`);
  }
  if (data.length > PLAYBOOK_LIMITS.fileBytes) throw new PlaybookError(`playbook file ${file} is larger than ${PLAYBOOK_LIMITS.fileBytes} bytes`);
  let raw: Record<string, unknown>;
  try {
    raw = parseToml(data.toString("utf8")) as Record<string, unknown>;
  } catch (err) {
    throw new PlaybookError(`playbook file ${file} is not valid TOML: ${(err as Error).message.split("\n")[0]}`);
  }
  try {
    return parsePlaybooks(raw, file);
  } catch (err) {
    if (err instanceof PlaybookError) throw err;
    throw new PlaybookError((err as Error).message);
  }
}

/**
 * The parts of an incident a run keeps: enough for the trigger, the dedup key and the
 * placeholders, and nothing of the request's headers or body.
 * @experimental
 */
export interface PlaybookTriggerHit {
  id: string;
  at: string;
  ip: string;
  method: string;
  /** Clipped to 256 characters. Attacker-written. */
  path: string;
  fingerprint?: string | undefined;
  detectors: string[];
  score: number;
  totalScore: number;
  proof: boolean;
  rule?: string | undefined;
  action: string;
  honeytoken: boolean;
  tenant?: string | undefined;
  site?: string | undefined;
  tags: string[];
}

/** @experimental */
export function triggerHitOf(hit: HoneypotHit): PlaybookTriggerHit {
  return {
    id: hit.id,
    at: hit.timestamp,
    ip: hit.ip,
    method: hit.method.slice(0, 16),
    path: hit.path.slice(0, 256),
    ...(hit.fingerprint !== undefined ? { fingerprint: hit.fingerprint } : {}),
    detectors: hit.detections.map((detection) => detection.detector).slice(0, 32),
    score: hit.score,
    totalScore: hit.totalScore,
    proof: hit.detections.some((detection) => detection.certain === true),
    ...(hit.rule !== undefined ? { rule: hit.rule } : {}),
    action: hit.respondedWith,
    honeytoken: hit.honeytoken !== undefined,
    ...(hit.sensor?.tenant !== undefined ? { tenant: hit.sensor.tenant } : {}),
    ...(hit.sensor?.site !== undefined ? { site: hit.sensor.site } : {}),
    tags: [...(hit.sensor?.tags ?? [])],
  };
}

/** Whether an incident starts a run of this playbook. Disabled playbooks match nothing. @experimental */
export function triggerMatches(playbook: Pick<Playbook, "enabled" | "trigger">, hit: PlaybookTriggerHit): boolean {
  if (!playbook.enabled) return false;
  const t = playbook.trigger;
  if (t.policyRule.length > 0 && (hit.rule === undefined || !t.policyRule.includes(hit.rule))) return false;
  if (t.action.length > 0 && !t.action.includes(hit.action)) return false;
  if (t.detector.length > 0 && !hit.detectors.some((detector) => t.detector.includes(detector))) return false;
  if (hit.totalScore < t.minScore) return false;
  if (t.proof && !hit.proof) return false;
  if (t.honeytoken && !hit.honeytoken) return false;
  if (t.tenant.length > 0 && (hit.tenant === undefined || !t.tenant.includes(hit.tenant))) return false;
  if (t.site.length > 0 && (hit.site === undefined || !t.site.includes(hit.site))) return false;
  if (t.sensorTag.length > 0 && !hit.tags.some((tag) => t.sensorTag.includes(tag))) return false;
  return true;
}

/** The key two runs of one playbook are deduplicated on. @experimental */
export function dedupKey(playbook: Pick<Playbook, "name" | "trigger">, hit: PlaybookTriggerHit): string {
  const by = playbook.trigger.dedupBy;
  const value = by === "incident" ? hit.id : by === "actor" ? (hit.fingerprint ?? hit.ip) : by === "playbook" ? "" : hit.ip;
  return `${playbook.name}|${hit.tenant ?? ""}|${by}|${value}`.slice(0, 512);
}

/** A text field with its placeholders filled from the incident and the run. @experimental */
export function fillPlaceholders(template: string, hit: PlaybookTriggerHit, context: { playbook: string; run: string }): string {
  const values: Record<string, string> = {
    ip: hit.ip,
    incident: hit.id,
    playbook: context.playbook,
    run: context.run,
    detectors: hit.detectors.join(", ") || "no detector",
    score: String(hit.totalScore),
    path: hit.path,
    method: hit.method,
    rule: hit.rule ?? "",
    action: hit.action,
    tenant: hit.tenant ?? "",
    site: hit.site ?? "",
  };
  return template.replace(/\{([a-z_]+)\}/g, (whole, name: string) => values[name] ?? whole).slice(0, PLAYBOOK_LIMITS.textChars);
}
