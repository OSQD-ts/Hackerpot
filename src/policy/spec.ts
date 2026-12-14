import { createHash } from "node:crypto";
import type { PolicyConfig, PolicyRuleConfig } from "../config/schema.js";
import { parseRules } from "../dashboard/preview.js";
import { PRESET_NAMES, type PresetName } from "./presets.js";

/**
 * A policy as data that can be stored, compared and rebuilt.
 *
 * A running policy is a function, and a function can be replaced but not compared, hashed or
 * shown in a review. Every version of the policy is therefore kept as the thing the
 * configuration file describes: the two ladder thresholds, an optional preset, and the rule
 * list with its patterns as text. That is exactly `[policy]` as `parseConfig` resolves it, so a
 * version from the file, from the dashboard and from the management API are one shape, and
 * the function is always built from it the same way (`policyFromSpec`).
 * @experimental
 */
export type PolicySpec = PolicyConfig;

/**
 * The ladder the dashboard's drafts have always fallen through to: no preset, block at 40, tarpit at 15.
 * @experimental
 */
export const DRAFT_DEFAULTS = { blockThreshold: 40, tarpitThreshold: 15 } as const;

/** JSON with every object's keys sorted and undefined values dropped, so a hash does not depend on key order. */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((entry) => (entry === undefined ? "null" : canonical(entry))).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((key) => record[key] !== undefined)
      .sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonical(record[key])}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

/**
 * The spec with everything that does not change a decision taken out: undefined fields, and
 * the record of which thresholds were written explicitly when no preset reads it.
 * @experimental
 */
export function normalizeSpec(spec: PolicySpec): PolicySpec {
  const explicit = spec.preset !== undefined && spec.explicitThresholds !== undefined && spec.explicitThresholds.length > 0 ? [...spec.explicitThresholds].sort() : undefined;
  return JSON.parse(
    canonical({
      blockThreshold: spec.blockThreshold,
      tarpitThreshold: spec.tarpitThreshold,
      preset: spec.preset,
      explicitThresholds: explicit,
      rules: spec.rules,
    }),
  ) as PolicySpec;
}

/**
 * SHA-256 over the normalised spec, as hex. Two versions with the same hash decide every request alike.
 * @experimental
 */
export function policyHash(spec: PolicySpec): string {
  return createHash("sha256").update(canonical(normalizeSpec(spec))).digest("hex");
}

/**
 * One setting or rule field that differs, named as the configuration file names it.
 * @experimental
 */
export interface PolicyFieldChange {
  field: string;
  before: unknown;
  after: unknown;
}

/**
 * What separates two policies, rule by rule.
 *
 * Rules are matched by id, because the id is what an incident names. Order is reported on its
 * own: rules are first-match-wins, so moving one is a change of behaviour even when no rule's
 * text changed.
 * @experimental
 */
export interface PolicyDiff {
  /** True when the two decide every request alike (equal hashes). */
  same: boolean;
  /** The ladder thresholds and the preset. */
  settings: PolicyFieldChange[];
  added: PolicyRuleConfig[];
  removed: PolicyRuleConfig[];
  changed: Array<{ id: string; fields: PolicyFieldChange[] }>;
  /** Set when the rules both sides share appear in a different order. */
  reordered?: { before: string[]; after: string[] } | undefined;
}

/** File names for the fields a rule carries, so a diff reads like the file it came from. */
const FIELD_NAMES: Record<string, string> = {
  respondWith: "respond_with",
  fallbackAction: "fallback_action",
  reason: "reason",
  detector: "detector",
  certain: "certain",
  detectorResponds: "detector_responds",
  minScore: "min_score",
  maxScore: "max_score",
  minConfidence: "min_confidence",
  maxConfidence: "max_confidence",
  minTotalScore: "min_total_score",
  maxTotalScore: "max_total_score",
  pathPrefix: "path_prefix",
  pathPattern: "path_pattern",
  method: "method",
  ip: "ip",
};

/** A rule as flat `field → value` pairs, in file names. */
function ruleFields(rule: PolicyRuleConfig): Map<string, unknown> {
  const fields = new Map<string, unknown>();
  for (const key of ["respondWith", "fallbackAction", "reason"] as const) if (rule[key] !== undefined) fields.set(FIELD_NAMES[key]!, rule[key]);
  for (const [key, value] of Object.entries(rule.match)) if (value !== undefined) fields.set(FIELD_NAMES[key] ?? key, value);
  return fields;
}

/**
 * Compares two policies. Pure.
 * @experimental
 */
export function diffPolicies(before: PolicySpec, after: PolicySpec): PolicyDiff {
  const a = normalizeSpec(before);
  const b = normalizeSpec(after);
  const settings: PolicyFieldChange[] = [];
  if (a.blockThreshold !== b.blockThreshold) settings.push({ field: "block_threshold", before: a.blockThreshold, after: b.blockThreshold });
  if (a.tarpitThreshold !== b.tarpitThreshold) settings.push({ field: "tarpit_threshold", before: a.tarpitThreshold, after: b.tarpitThreshold });
  if (a.preset !== b.preset) settings.push({ field: "preset", before: a.preset ?? null, after: b.preset ?? null });
  else if (canonical(a.explicitThresholds) !== canonical(b.explicitThresholds)) settings.push({ field: "preset thresholds set explicitly", before: a.explicitThresholds ?? [], after: b.explicitThresholds ?? [] });

  const beforeById = new Map(a.rules.map((rule) => [rule.id, rule]));
  const afterById = new Map(b.rules.map((rule) => [rule.id, rule]));
  const added = b.rules.filter((rule) => !beforeById.has(rule.id));
  const removed = a.rules.filter((rule) => !afterById.has(rule.id));
  const changed: PolicyDiff["changed"] = [];
  for (const rule of b.rules) {
    const old = beforeById.get(rule.id);
    if (old === undefined) continue;
    const was = ruleFields(old);
    const now = ruleFields(rule);
    const fields: PolicyFieldChange[] = [];
    for (const field of new Set([...was.keys(), ...now.keys()])) {
      if (canonical(was.get(field)) !== canonical(now.get(field))) fields.push({ field, before: was.get(field) ?? null, after: now.get(field) ?? null });
    }
    if (fields.length > 0) changed.push({ id: rule.id, fields });
  }
  const sharedBefore = a.rules.filter((rule) => afterById.has(rule.id)).map((rule) => rule.id);
  const sharedAfter = b.rules.filter((rule) => beforeById.has(rule.id)).map((rule) => rule.id);
  const reordered = sharedBefore.join("\u0000") !== sharedAfter.join("\u0000") ? { before: sharedBefore, after: sharedAfter } : undefined;
  return { same: policyHash(a) === policyHash(b), settings, added, removed, changed, ...(reordered !== undefined ? { reordered } : {}) };
}

/**
 * JSON, with the two line terminators JSON leaves raw escaped as well. The diff is what an
 * approver reads before a change goes live, so nothing in it may start a line of its own: a rule
 * id or a value carrying a newline could otherwise print a forged `+`/`-` line under it. An
 * ordinary rule id still reads `"id"`, as it always has.
 */
const json = (value: unknown): string => JSON.stringify(value).replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
const show = (value: unknown): string => (value === null || value === undefined ? "(unset)" : json(value));

/** One line per rule, the way the file would say it. */
function describeRule(rule: PolicyRuleConfig): string {
  return [...ruleFields(rule)].map(([field, value]) => `${field} = ${show(value)}`).join(", ");
}

/**
 * The diff as lines a reviewer reads: `+` added, `-` removed, `~` changed. Empty when the two
 * policies decide alike.
 * @experimental
 */
export function formatPolicyDiff(diff: PolicyDiff): string[] {
  const lines: string[] = [];
  for (const change of diff.settings) lines.push(`~ ${change.field}: ${show(change.before)} -> ${show(change.after)}`);
  for (const rule of diff.removed) lines.push(`- rule ${json(rule.id)}: ${describeRule(rule)}`);
  for (const rule of diff.added) lines.push(`+ rule ${json(rule.id)}: ${describeRule(rule)}`);
  for (const change of diff.changed) {
    lines.push(`~ rule ${json(change.id)}:`);
    for (const field of change.fields) lines.push(`    ${field.field}: ${show(field.before)} -> ${show(field.after)}`);
  }
  if (diff.reordered !== undefined) lines.push(`~ order: ${diff.reordered.before.map((id) => json(id).slice(1, -1)).join(", ")} -> ${diff.reordered.after.map((id) => json(id).slice(1, -1)).join(", ")}`);
  return lines;
}

/** Match keys a draft may carry. Anything else is refused rather than dropped. */
const DRAFT_MATCH_KEYS = new Set(["detector", "certain", "detectorResponds", "minScore", "maxScore", "minTotalScore", "maxTotalScore", "minConfidence", "maxConfidence", "path", "pathPrefix", "pathPattern", "method", "ip"]);
const DRAFT_RULE_KEYS = new Set(["id", "respondWith", "respond_with", "match", "fallbackAction", "reason"]);

const list = (value: unknown): string[] => (Array.isArray(value) ? (value as string[]) : [value as string]);

/**
 * A rule list posted as JSON (the dashboard's editor, the management API), as configuration
 * rules.
 *
 * Validated by the same reader the dashboard's preview uses, and stricter in one way: a key
 * the reader does not know is refused by name. A draft that silently lost a condition would
 * be reviewed, approved and applied as something other than what it says. `pathPrefix` is
 * accepted beside `path`, so a version read back from the API can be posted again unchanged.
 * @experimental
 */
export function draftRules(value: unknown): PolicyRuleConfig[] {
  if (Array.isArray(value)) {
    value.forEach((entry, index) => {
      if (typeof entry !== "object" || entry === null) return;
      for (const key of Object.keys(entry as object)) if (!DRAFT_RULE_KEYS.has(key)) throw new Error(`rules[${index}] has an unknown key "${key}"`);
      const match = (entry as Record<string, unknown>)["match"];
      if (typeof match === "object" && match !== null && !Array.isArray(match)) {
        for (const key of Object.keys(match)) if (!DRAFT_MATCH_KEYS.has(key)) throw new Error(`rules[${index}].match has an unknown key "${key}"`);
        const m = match as Record<string, unknown>;
        if (m["path"] !== undefined && m["pathPrefix"] !== undefined) throw new Error(`rules[${index}].match has both path and pathPrefix; they are the same key`);
        if (m["detectorResponds"] !== undefined && typeof m["detectorResponds"] !== "boolean") throw new Error(`rules[${index}].match.detectorResponds must be true or false`);
      }
    });
  }
  // `parseRules` does the validation; its output carries compiled patterns, so the text is
  // taken from the input once it has passed.
  const withPrefix = Array.isArray(value)
    ? value.map((entry) => {
        if (typeof entry !== "object" || entry === null) return entry;
        const raw = entry as Record<string, unknown>;
        const match = raw["match"] as Record<string, unknown> | undefined;
        if (match === undefined || typeof match !== "object" || match === null || match["pathPrefix"] === undefined) return entry;
        const { pathPrefix, ...rest } = match;
        return { ...raw, match: { ...rest, path: pathPrefix } };
      })
    : value;
  const parsed = parseRules(withPrefix);
  return parsed.map((rule, index) => {
    const raw = (withPrefix as Array<Record<string, unknown>>)[index]!;
    const m = (raw["match"] ?? {}) as Record<string, unknown>;
    const spec = rule.match as Exclude<typeof rule.match, (...args: never[]) => unknown>;
    const out: PolicyRuleConfig = {
      id: rule.id,
      respondWith: rule.respondWith,
      ...(rule.fallbackAction !== undefined ? { fallbackAction: rule.fallbackAction } : {}),
      ...(rule.reason !== undefined ? { reason: rule.reason } : {}),
      match: {
        ...(spec.detector !== undefined ? { detector: list(spec.detector) } : {}),
        ...(spec.certain !== undefined ? { certain: spec.certain } : {}),
        ...(m["detectorResponds"] !== undefined ? { detectorResponds: m["detectorResponds"] as boolean } : {}),
        ...(spec.minScore !== undefined ? { minScore: spec.minScore } : {}),
        ...(spec.maxScore !== undefined ? { maxScore: spec.maxScore } : {}),
        ...(spec.minConfidence !== undefined ? { minConfidence: spec.minConfidence } : {}),
        ...(spec.maxConfidence !== undefined ? { maxConfidence: spec.maxConfidence } : {}),
        ...(spec.minTotalScore !== undefined ? { minTotalScore: spec.minTotalScore } : {}),
        ...(spec.maxTotalScore !== undefined ? { maxTotalScore: spec.maxTotalScore } : {}),
        ...(m["path"] !== undefined ? { pathPrefix: list(m["path"]) } : {}),
        ...(m["pathPattern"] !== undefined ? { pathPattern: list(m["pathPattern"]) } : {}),
        ...(spec.method !== undefined ? { method: list(spec.method) } : {}),
        ...(spec.ip !== undefined ? { ip: [...spec.ip] } : {}),
      },
    };
    return out;
  });
}

/**
 * A whole policy posted as JSON: `{ rules, blockThreshold?, tarpitThreshold?, preset? }`.
 *
 * The thresholds default to the ladder the dashboard's drafts have always fallen through to,
 * so a rule list posted on its own means what it meant before there was a history.
 * @experimental
 */
export function draftSpec(payload: Record<string, unknown>): PolicySpec {
  const rules = draftRules(payload["rules"]);
  const threshold = (key: string, fallback: number): number => {
    const value = payload[key];
    if (value === undefined) return fallback;
    if (typeof value !== "number" || !Number.isInteger(value) || value < 0) throw new Error(`${key} must be a whole number of at least 0`);
    return value;
  };
  const blockThreshold = threshold("blockThreshold", DRAFT_DEFAULTS.blockThreshold);
  const tarpitThreshold = threshold("tarpitThreshold", DRAFT_DEFAULTS.tarpitThreshold);
  if (tarpitThreshold > blockThreshold) throw new Error(`tarpitThreshold (${tarpitThreshold}) must not exceed blockThreshold (${blockThreshold}); nothing would ever be tarpitted`);
  const preset = payload["preset"];
  if (preset !== undefined && (typeof preset !== "string" || !PRESET_NAMES.includes(preset as PresetName))) throw new Error(`preset must be one of ${PRESET_NAMES.join(", ")}`);
  const explicit = (["blockThreshold", "tarpitThreshold"] as const).filter((key) => payload[key] !== undefined).map((key) => (key === "blockThreshold" ? "block_threshold" : "tarpit_threshold") as "block_threshold" | "tarpit_threshold");
  return {
    blockThreshold,
    tarpitThreshold,
    ...(preset !== undefined ? { preset: preset as PresetName } : {}),
    ...(preset !== undefined && explicit.length > 0 ? { explicitThresholds: explicit } : {}),
    rules,
  };
}
