import { createHash } from "node:crypto";
import { attackToolUserAgentPatterns } from "../detectors/scanner-signature.js";
import { injectionSignatures } from "../detectors/payload-injection.js";
import { defaultDecoyPaths } from "../detectors/decoy-paths.js";
import { sensitiveFilePatterns } from "../detectors/sensitive-file.js";
import { webShellPatterns } from "../detectors/web-shell.js";
import type { RulePack } from "./pack.js";
import type { DetectorRule, RuleCondition } from "./schema.js";

/**
 * The detectors' signatures as Sigma rules, so a SIEM can look for the same probes in every
 * other web server's logs, and in HackerPot's own.
 *
 * Rules use Sigma's `webserver` log source and its field names (`cs-uri-stem`, `c-uri`,
 * `c-useragent`, `cs-method`), which every Sigma backend already maps to something. Two
 * pySigma processing pipelines come with the export, mapping those names onto HackerPot's JSON
 * log line and onto its ECS output (`pipelines/`), and a rule on HackerPot's own `verdict`
 * lines is included for the SIEM that receives them. The mapping is documented in
 * docs/detection/rules-as-code.md.
 *
 * Only signatures that are data are exported: the decoy paths, the attack-tool User-Agents,
 * the injection, sensitive-file and web-shell patterns, and any rule pack given. Detectors
 * that reason over time or state (bursts, brute force, novelty) have no single-event form, and
 * a Sigma rule pretending otherwise would be wrong in both directions.
 *
 * Ids are derived from each rule's name, so an export run again (or on another machine) keeps
 * the ids a SIEM has already filed alerts under.
 */

/** @experimental */
export interface SigmaFile {
  /** Relative path inside the output directory. */
  path: string;
  content: string;
}

/** @experimental */
export interface SigmaExportOptions {
  /** Rule packs to export with the built-in signatures. */
  packs?: readonly RulePack[];
  /** The rules' `date`. Default today. */
  date?: Date;
  /** Leave the built-in signatures out and export only the packs. */
  packsOnly?: boolean;
}

/**
 * Sigma webserver fields onto HackerPot's JSON log line and its ECS documents. The JSON line has
 * no field of its own for the query: `path` carries it after a `?` when one was sent, so both
 * `cs-uri-stem` and `cs-uri-query` read `path` there, and a `|contains` or `|re` match works.
 * @experimental
 */
export const SIGMA_FIELD_MAPPING = Object.freeze({
  json: { "cs-uri-stem": "path", "c-uri": "path", "cs-uri-query": "path", "c-useragent": "headers.user-agent", "cs-referer": "headers.referer", "cs-method": "method", "c-ip": "ip" },
  ecs: { "cs-uri-stem": "url.path", "c-uri": "url.original", "cs-uri-query": "url.query", "c-useragent": "user_agent.original", "cs-referer": "http.request.referrer", "cs-method": "http.request.method", "c-ip": "source.ip" },
} as const);

/** A UUID derived from a name: version 5's layout over SHA-256, stable across exports. */
function stableId(name: string): string {
  const hex = createHash("sha256").update(`hackerpot-sigma:${name}`).digest("hex");
  const variant = ((parseInt(hex[16]!, 16) & 0x3) | 0x8).toString(16);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-5${hex.slice(13, 16)}-${variant}${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

/** YAML single-quoted scalar: no escapes but a doubled quote, so a regex's backslashes survive as written. */
function q(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

type Selection = Record<string, string[]>;

interface SigmaRule {
  file: string;
  title: string;
  description: string;
  level: "informational" | "low" | "medium" | "high" | "critical";
  tags: string[];
  logsource: Record<string, string>;
  selections: Record<string, Selection>;
  condition: string;
  falsepositives: string[];
}

function render(rule: SigmaRule, date: string): string {
  const lines = [
    `title: ${q(rule.title)}`,
    `id: ${stableId(rule.file)}`,
    "status: experimental",
    `description: ${q(rule.description)}`,
    "references:",
    `    - ${q("https://github.com/OSQD-ts/Hackerpot/blob/main/docs/detection/rules-as-code.md")}`,
    "author: HackerPot",
    `date: ${date}`,
    "tags:",
    ...rule.tags.map((tag) => `    - ${tag}`),
    "logsource:",
    ...Object.entries(rule.logsource).map(([key, value]) => `    ${key}: ${value}`),
    "detection:",
  ];
  for (const [name, selection] of Object.entries(rule.selections)) {
    lines.push(`    ${name}:`);
    for (const [field, values] of Object.entries(selection)) {
      lines.push(`        ${field}:`);
      for (const value of values) lines.push(`            - ${q(value)}`);
    }
  }
  lines.push(`    condition: ${rule.condition}`, "falsepositives:", ...rule.falsepositives.map((fp) => `    - ${q(fp)}`), `level: ${rule.level}`);
  return `${lines.join("\n")}\n`;
}

/** `|re` with `|i` when the source pattern ignored case. */
function reField(field: string, pattern: RegExp): string {
  return `${field}|re${pattern.flags.includes("i") ? "|i" : ""}`;
}

function groupRegex(field: string, patterns: readonly RegExp[]): Selection {
  const out: Selection = {};
  for (const pattern of patterns) (out[reField(field, pattern)] ??= []).push(pattern.source);
  return out;
}

const WEB = { category: "webserver" };

function builtIns(): SigmaRule[] {
  const rules: SigmaRule[] = [];
  rules.push({
    file: "hackerpot_attack_tool_user_agent.yml",
    title: "HackerPot: attack tool User-Agent",
    description: "A request whose User-Agent names a security scanner or exploitation tool. HackerPot treats this as proof: the client says what it is.",
    level: "high",
    tags: ["attack.reconnaissance", "attack.t1595"],
    logsource: WEB,
    selections: { selection: groupRegex("c-useragent", attackToolUserAgentPatterns) },
    condition: "selection",
    falsepositives: ["Your own authorised scans: exclude their source addresses"],
  });
  for (const signature of injectionSignatures) {
    rules.push({
      file: `hackerpot_injection_${signature.kind.replace(/-/g, "_")}.yml`,
      title: `HackerPot: ${signature.kind.replace(/-/g, " ")} payload`,
      description: `An exploitation payload of the ${signature.kind} kind in the request target, as HackerPot's payload-injection detector matches it.`,
      level: "high",
      tags: ["attack.initial-access", "attack.t1190"],
      logsource: WEB,
      selections: { selection: groupRegex("c-uri", [signature.pattern]) },
      condition: "selection",
      falsepositives: ["Applications that legitimately carry code or markup in query strings"],
    });
  }
  const exact: string[] = [];
  const prefix: string[] = [];
  const anywhere: string[] = [];
  const patterns: RegExp[] = [];
  for (const decoy of defaultDecoyPaths) {
    if (decoy.path instanceof RegExp) patterns.push(decoy.path);
    else if (decoy.match === "prefix") prefix.push(decoy.path);
    else if (decoy.match === "anywhere") anywhere.push(decoy.path);
    else exact.push(decoy.path);
  }
  const decoySelections: Record<string, Selection> = {};
  if (exact.length > 0) decoySelections["selection_exact"] = { "cs-uri-stem": exact };
  if (prefix.length > 0) decoySelections["selection_prefix"] = { "cs-uri-stem|startswith": prefix };
  if (anywhere.length > 0) decoySelections["selection_anywhere"] = { "cs-uri-stem|contains": anywhere };
  if (patterns.length > 0) decoySelections["selection_pattern"] = groupRegex("cs-uri-stem", patterns);
  rules.push({
    file: "hackerpot_decoy_paths.yml",
    title: "HackerPot: request for a decoy path",
    description: "A request for one of the paths HackerPot serves as bait (.env, .git, backups, admin panels). On a site that does not serve them, a probe.",
    level: "medium",
    tags: ["attack.reconnaissance", "attack.t1595"],
    logsource: WEB,
    selections: decoySelections,
    condition: "1 of selection_*",
    falsepositives: ["A site that really serves one of these paths: drop that value"],
  });
  rules.push({
    file: "hackerpot_sensitive_file.yml",
    title: "HackerPot: request for a sensitive file type",
    description: "A request for a file type that should never be served from a web root: archives, dumps, keys, logs, configuration.",
    level: "medium",
    tags: ["attack.reconnaissance", "attack.t1595"],
    logsource: WEB,
    selections: { selection: groupRegex("cs-uri-stem", sensitiveFilePatterns) },
    condition: "selection",
    falsepositives: ["Download areas that serve archives on purpose"],
  });
  rules.push({
    file: "hackerpot_web_shell.yml",
    title: "HackerPot: web shell probe",
    description: "A request for a known web-shell filename, a script under an upload directory, or a command-execution parameter on a script.",
    level: "high",
    tags: ["attack.persistence", "attack.t1505.003", "attack.initial-access", "attack.t1190"],
    logsource: WEB,
    selections: { selection: groupRegex("c-uri", webShellPatterns) },
    condition: "selection",
    falsepositives: ["Legacy applications with scripts under an upload path"],
  });
  rules.push({
    file: "hackerpot_proof_verdict.yml",
    title: "HackerPot: proven attacker (verdict line)",
    description: "HackerPot wrote a verdict line for proof: a replayed honeytoken, a tool naming itself, a trap, a protocol violation. Safe to act on at the edge.",
    level: "high",
    tags: ["attack.reconnaissance", "attack.t1595"],
    logsource: { product: "hackerpot", service: "verdict" },
    selections: { selection: { kind: ["verdict"], reason: ["proof"] } },
    condition: "selection",
    falsepositives: ["None expected: no legitimate client produces proof"],
  });
  return rules;
}

const FIELD: Record<string, string> = { path: "cs-uri-stem", method: "cs-method", query: "cs-uri-query" };

/** A pack rule's conditions as Sigma field keys, or undefined when one has no web-log form (the body). */
function conditionKey(condition: RuleCondition): string | undefined {
  let field: string | undefined;
  if (condition.field in FIELD) field = FIELD[condition.field];
  else if (condition.field.startsWith("query:")) field = "cs-uri-query";
  else if (condition.field === "header:user-agent") field = "c-useragent";
  else if (condition.field === "header:referer") field = "cs-referer";
  else if (condition.field.startsWith("header:")) field = `cs-${condition.field.slice(7)}`;
  if (field === undefined) return undefined;
  const modifier = condition.op === "equals" ? "" : condition.op === "prefix" ? "|startswith" : condition.op === "suffix" ? "|endswith" : condition.op === "contains" ? "|contains" : `|re${condition.caseSensitive ? "" : "|i"}`;
  // Sigma's string matches ignore case already; a case-sensitive literal has a `|cased` modifier.
  return `${field}${modifier}${condition.caseSensitive && condition.op !== "regex" ? "|cased" : ""}`;
}

function packRule(pack: RulePack, rule: DetectorRule): SigmaRule | undefined {
  const keys = rule.conditions.map(conditionKey);
  if (keys.some((key) => key === undefined)) return undefined;
  const selections: Record<string, Selection> = {};
  rule.conditions.forEach((condition, index) => {
    const key = keys[index]!;
    if (rule.match === "all") {
      const selection = (selections["selection"] ??= {});
      // Two conditions on one field under "all" need two selections: one map key holds one list, which Sigma ORs.
      if (selection[key] !== undefined) selections[`selection_${index}`] = { [key]: [condition.value] };
      else selection[key] = [condition.value];
    } else {
      selections[`selection_${index}`] = { [key]: [condition.value] };
    }
  });
  if (rule.methods.length > 0) selections["selection_method"] = { "cs-method": rule.methods };
  const names = Object.keys(selections);
  const others = names.filter((name) => name !== "selection_method");
  let condition: string;
  if (rule.match === "all" || others.length === 0) condition = names.join(" and ");
  else condition = `${others.length > 1 ? `(${others.join(" or ")})` : others[0]}${rule.methods.length > 0 ? " and selection_method" : ""}`;
  return {
    file: `packs/${pack.name}/${rule.id}.yml`,
    title: `${pack.name}: ${rule.description}`.slice(0, 256),
    description: `${rule.description} (rule ${rule.id} of pack ${pack.name} ${pack.version}).`,
    level: rule.certain ? "high" : rule.score >= 8 ? "medium" : "low",
    tags: rule.attack.length > 0 ? rule.attack.map((technique) => `attack.${technique.toLowerCase()}`) : ["attack.reconnaissance"],
    logsource: WEB,
    selections,
    condition,
    falsepositives: ["Unknown"],
  };
}

function pipeline(name: string, mapping: Record<string, string>): string {
  const lines = [
    `name: ${q(name)}`,
    "priority: 20",
    "transformations:",
    "    - id: hackerpot_webserver_fields",
    "      type: field_name_mapping",
    "      mapping:",
    ...Object.entries(mapping).map(([from, to]) => `          ${from}: ${to}`),
    "      rule_conditions:",
    "          - type: logsource",
    "            category: webserver",
  ];
  return `${lines.join("\n")}\n`;
}

/**
 * The export: one file per rule, two pipelines, and a list of what was left out and why.
 * @experimental
 */
export function exportSigma(options: SigmaExportOptions = {}): { files: SigmaFile[]; skipped: string[] } {
  const date = (options.date ?? new Date()).toISOString().slice(0, 10);
  const rules = options.packsOnly ? [] : builtIns();
  const skipped: string[] = [];
  for (const pack of options.packs ?? []) {
    for (const rule of pack.rules) {
      const converted = packRule(pack, rule);
      if (converted === undefined) skipped.push(`${pack.name}.${rule.id}: reads the request body, which web server logs do not carry`);
      else rules.push(converted);
    }
  }
  const files: SigmaFile[] = rules.map((rule) => ({ path: rule.file, content: render(rule, date) }));
  files.push({ path: "pipelines/hackerpot-json.yml", content: pipeline("HackerPot JSON log lines", SIGMA_FIELD_MAPPING.json) });
  files.push({ path: "pipelines/hackerpot-ecs.yml", content: pipeline("HackerPot ECS documents", SIGMA_FIELD_MAPPING.ecs) });
  return { files, skipped };
}
