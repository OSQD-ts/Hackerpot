import type { Section } from "./reader.js";
import { CASE_LIMITS, CASE_SEVERITIES, type CaseSeverity } from "../triage/cases.js";
import { TRIAGE_LIMITS } from "../triage/types.js";
import { type CaseSyncConfig, defaultCaseSyncConfig, parseCaseSync } from "./case-sync.js";

/**
 * `[cases]`, `[cases.sla.<severity>]`, `[cases.escalation]` and `[[cases.rules]]`: case
 * management on top of triage.
 *
 * Kept beside the schema, like the paging sections, because it has its own handful of nested
 * tables and its own cross-checks. Read through the `Section` accessors like everything else, so
 * an unknown key is a startup error and every cap is refused rather than clamped.
 */

/** One severity's targets, in seconds. 0 is no target. @experimental */
export interface CaseSlaConfig {
  acknowledgeSeconds: number;
  resolveSeconds: number;
}

/** One `[[cases.rules]]` entry. Empty lists and 0 match everything. @experimental */
export interface CaseRuleConfig {
  name: string;
  detector: string[];
  site: string[];
  sensorTag: string[];
  tenant: string[];
  minScore: number;
  severity: CaseSeverity;
  owner: string;
  group: string;
  tags: string[];
  groupBy: "source" | "actor" | "rule";
  title: string;
}

/** `[cases]`. See `src/triage/case-service.ts` and docs/operations/cases.md. @experimental */
export interface CasesConfig {
  enabled: boolean;
  /** Most cases the triage store keeps. */
  maxCases: number;
  /** Most incidents per case. */
  maxIncidents: number;
  /** Most timeline events per case. */
  maxTimeline: number;
  /** How often response-time targets are checked, in seconds. */
  checkSeconds: number;
  /** Incidents waiting for the assignment rules. */
  maxQueue: number;
  sla: Record<CaseSeverity, CaseSlaConfig>;
  escalation: {
    /** POSTed `{"type":"case-sla-breach"}` on every breach. Empty for none. */
    webhookUrl: string;
    webhookSecret: string;
    timeoutMs: number;
    /** Paging sinks by name: `pagerduty`, `opsgenie`, `servicenow`, `jira`. Each must be enabled. */
    paging: Array<"pagerduty" | "opsgenie" | "servicenow" | "jira">;
    maxPerHour: number;
  };
  rules: CaseRuleConfig[];
  /** Two-way sync with Jira and ServiceNow. See `src/triage/ticket-sync.ts`. */
  sync: CaseSyncConfig;
}

const PAGING_NAMES = ["pagerduty", "opsgenie", "servicenow", "jira"] as const;

/** The defaults: off, no targets, nobody told, no rules. @experimental */
export function defaultCasesConfig(): CasesConfig {
  return {
    enabled: false,
    maxCases: 5000,
    maxIncidents: 500,
    maxTimeline: 200,
    checkSeconds: 60,
    maxQueue: 1000,
    sla: { low: { acknowledgeSeconds: 0, resolveSeconds: 0 }, medium: { acknowledgeSeconds: 0, resolveSeconds: 0 }, high: { acknowledgeSeconds: 0, resolveSeconds: 0 }, critical: { acknowledgeSeconds: 0, resolveSeconds: 0 } },
    escalation: { webhookUrl: "", webhookSecret: "", timeoutMs: 10_000, paging: [], maxPerHour: 30 },
    rules: [],
    sync: defaultCaseSyncConfig(),
  };
}

/**
 * `[cases]`. `triageEnabled` because cases live in the triage store; `pagingEnabled` names the
 * paging sinks that are on, so an escalation to one that is off is refused at startup rather
 * than discovered at the first breach.
 * @experimental
 */
export function parseCases(section: Section, triageEnabled: boolean, pagingEnabled: ReadonlySet<string>): CasesConfig {
  const d = defaultCasesConfig();
  const config: CasesConfig = {
    enabled: section.boolean("enabled", d.enabled),
    maxCases: section.integer("max_cases", d.maxCases),
    maxIncidents: section.integer("max_incidents", d.maxIncidents),
    maxTimeline: section.integer("max_timeline", d.maxTimeline),
    checkSeconds: section.duration("check_seconds", d.checkSeconds),
    maxQueue: section.integer("max_queue", d.maxQueue),
    sla: d.sla,
    escalation: d.escalation,
    rules: [],
    sync: d.sync,
  };
  const capped = (key: string, value: number, min: number, cap: number): void => {
    if (value < min || value > cap) section.fail(key, `must be from ${min} to ${cap}, got ${value}`);
  };
  capped("max_cases", config.maxCases, 1, CASE_LIMITS.maxCases);
  capped("max_incidents", config.maxIncidents, 1, CASE_LIMITS.maxIncidents);
  capped("max_timeline", config.maxTimeline, 10, CASE_LIMITS.maxTimeline);
  capped("check_seconds", config.checkSeconds, 1, 3600);
  capped("max_queue", config.maxQueue, 1, CASE_LIMITS.maxQueue);

  const sla = section.section("sla");
  for (const severity of CASE_SEVERITIES) {
    const table = sla.section(severity);
    const target: CaseSlaConfig = { acknowledgeSeconds: table.duration("acknowledge", 0), resolveSeconds: table.duration("resolve", 0) };
    if (target.acknowledgeSeconds > CASE_LIMITS.maxTargetSeconds) table.fail("acknowledge", `must be at most ${CASE_LIMITS.maxTargetSeconds} seconds (90 days)`);
    if (target.resolveSeconds > CASE_LIMITS.maxTargetSeconds) table.fail("resolve", `must be at most ${CASE_LIMITS.maxTargetSeconds} seconds (90 days)`);
    // A resolve target shorter than the acknowledge one would breach "resolve" on a case that is
    // still inside its time to be looked at: almost certainly two values swapped.
    if (target.acknowledgeSeconds > 0 && target.resolveSeconds > 0 && target.resolveSeconds < target.acknowledgeSeconds) table.fail("resolve", `is shorter than acknowledge (${target.resolveSeconds}s < ${target.acknowledgeSeconds}s)`);
    table.done();
    config.sla[severity] = target;
  }
  sla.done();

  const esc = section.section("escalation");
  config.escalation = {
    webhookUrl: esc.string("webhook_url", ""),
    webhookSecret: esc.string("webhook_secret", ""),
    timeoutMs: esc.integer("timeout_ms", d.escalation.timeoutMs),
    paging: [],
    maxPerHour: esc.integer("max_per_hour", d.escalation.maxPerHour),
  };
  for (const name of esc.stringArray("paging", [])) {
    if (!(PAGING_NAMES as readonly string[]).includes(name)) esc.fail("paging", `"${name}" is not a paging sink; use ${PAGING_NAMES.join(", ")}`);
    if (config.enabled && !pagingEnabled.has(name)) esc.fail("paging", `names "${name}", but [${name}] is not enabled, so a breach would be escalated nowhere`);
    if (!config.escalation.paging.includes(name as (typeof PAGING_NAMES)[number])) config.escalation.paging.push(name as (typeof PAGING_NAMES)[number]);
  }
  const url = config.escalation.webhookUrl;
  if (url !== "" && !/^https?:\/\//i.test(url) && !url.includes(":")) esc.fail("webhook_url", `must be an http(s) URL, got "${url.slice(0, 64)}"`);
  if (config.escalation.timeoutMs < 100 || config.escalation.timeoutMs > 120_000) esc.fail("timeout_ms", `must be from 100 to 120000, got ${config.escalation.timeoutMs}`);
  if (config.escalation.maxPerHour < 0 || config.escalation.maxPerHour > 10_000) esc.fail("max_per_hour", `must be from 0 to 10000, got ${config.escalation.maxPerHour}`);
  esc.done();

  const rules = section.sections("rules") ?? [];
  if (rules.length > CASE_LIMITS.maxRules) section.fail("rules", `at most ${CASE_LIMITS.maxRules} rules, got ${rules.length}`);
  const names = new Set<string>();
  for (const rule of rules) {
    const name = rule.string("name", "");
    if (name === "" || name.length > 64 || !/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(name)) rule.fail("name", `is required: letters, digits, "_", "." and "-", at most 64 characters, got "${name.slice(0, 64)}"`);
    if (names.has(name)) rule.fail("name", `"${name}" is used by another rule`);
    names.add(name);
    const parsed: CaseRuleConfig = {
      name,
      detector: rule.stringArray("detector", []),
      site: rule.stringArray("site", []),
      sensorTag: rule.stringArray("sensor_tag", []),
      tenant: rule.stringArray("tenant", []),
      minScore: rule.number("min_score", 0),
      severity: rule.enum("severity", CASE_SEVERITIES, "medium"),
      owner: rule.string("owner", ""),
      group: rule.string("group", ""),
      tags: rule.stringArray("tags", []),
      groupBy: rule.enum("group_by", ["source", "actor", "rule"] as const, "source"),
      title: rule.string("title", ""),
    };
    // A rule with nothing to match on would put every incident into cases: refuse it rather
    // than let one missing line turn the case queue into a second hit log.
    if (parsed.detector.length === 0 && parsed.site.length === 0 && parsed.sensorTag.length === 0 && parsed.tenant.length === 0 && parsed.minScore <= 0) {
      rule.fail(undefined, "matches every incident: give at least one of detector, site, sensor_tag, tenant or min_score");
    }
    if (parsed.minScore < 0) rule.fail("min_score", `must not be negative, got ${parsed.minScore}`);
    if (parsed.tags.length > CASE_LIMITS.maxTags) rule.fail("tags", `at most ${CASE_LIMITS.maxTags} tags`);
    if (parsed.tags.some((tag) => tag === "" || tag.length > CASE_LIMITS.maxTagChars)) rule.fail("tags", `every tag must be 1 to ${CASE_LIMITS.maxTagChars} characters`);
    for (const key of ["owner", "group"] as const) if (parsed[key].length > TRIAGE_LIMITS.maxFieldChars) rule.fail(key, `is longer than ${TRIAGE_LIMITS.maxFieldChars} characters`);
    if (parsed.title.length > CASE_LIMITS.maxTitleChars) rule.fail("title", `is longer than ${CASE_LIMITS.maxTitleChars} characters`);
    rule.done();
    config.rules.push(parsed);
  }

  config.sync = parseCaseSync(section.section("sync"), config.enabled);

  // Cases are kept in the triage store, beside the records they group.
  if (config.enabled && !triageEnabled) section.fail("enabled", "needs [triage] enabled = true: cases are kept in the triage store");
  section.done();
  return config;
}
