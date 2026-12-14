import type { Detection, DetectionContext, Detector } from "../detectors/types.js";
import { RULE_LIMITS, type DetectorRule, type RuleCondition } from "./schema.js";

/**
 * A declarative rule as a detector.
 *
 * Each condition is compiled once: a literal comparison lower-cases its needle up front, a
 * regular expression is built once without `g` or `y` (see `statelessPattern`). At request time
 * a value is cut to `RULE_LIMITS.scanChars` (`regexScanChars` for a pattern) before it is
 * compared, and a rule that reads the body runs in the body phase only, as every body detector
 * does, so in middleware a request nothing else flagged keeps its stream untouched.
 */

type Test = (value: string) => boolean;

function compile(condition: RuleCondition): Test {
  if (condition.op === "regex") {
    const pattern = new RegExp(condition.value, condition.caseSensitive ? "" : "i");
    return (value) => pattern.test(value.length > RULE_LIMITS.regexScanChars ? value.slice(0, RULE_LIMITS.regexScanChars) : value);
  }
  const needle = condition.caseSensitive ? condition.value : condition.value.toLowerCase();
  const prepare = (value: string): string => {
    const cut = value.length > RULE_LIMITS.scanChars ? value.slice(0, RULE_LIMITS.scanChars) : value;
    return condition.caseSensitive ? cut : cut.toLowerCase();
  };
  switch (condition.op) {
    case "equals":
      return (value) => prepare(value) === needle;
    case "prefix":
      return (value) => prepare(value).startsWith(needle);
    case "suffix":
      return (value) => prepare(value).endsWith(needle);
    default:
      return (value) => prepare(value).includes(needle);
  }
}

/** The values a field names in one request: none when it is absent, several for `query` and repeated headers. */
function valuesOf(field: RuleCondition["field"], ctx: DetectionContext): string[] {
  if (field === "path") return [ctx.path];
  if (field === "method") return [ctx.method];
  if (field === "body") return ctx.body === undefined ? [] : [ctx.body];
  if (field === "query") return Object.values(ctx.query);
  if (field.startsWith("query:")) {
    const value = ctx.query[field.slice(6)];
    return value === undefined ? [] : [value];
  }
  const raw = ctx.headers[field.slice(7)];
  if (raw === undefined) return [];
  return Array.isArray(raw) ? raw : [raw];
}

/**
 * The detector for one rule of one pack. Its id is `<pack>.<rule>`.
 * @experimental
 */
export function ruleDetector(pack: string, rule: DetectorRule): Detector {
  const id = `${pack}.${rule.id}`;
  const tests = rule.conditions.map((condition) => ({ condition, test: compile(condition) }));
  const methods = new Set(rule.methods);
  const needsBody = rule.conditions.some((condition) => condition.field === "body");
  return {
    id,
    description: rule.description,
    ...(needsBody ? { needsBody: true } : {}),
    inspect(ctx: DetectionContext): Detection | undefined {
      if (methods.size > 0 && !methods.has(ctx.method.toUpperCase())) return undefined;
      // A body rule in the first phase has nothing to read yet.
      if (needsBody && ctx.body === undefined && rule.match === "all") return undefined;
      const matched: string[] = [];
      for (const { condition, test } of tests) {
        const hit = valuesOf(condition.field, ctx).some(test);
        if (hit) matched.push(condition.field);
        if (rule.match === "all" && !hit) return undefined;
        if (rule.match === "any" && hit) break;
      }
      if (tests.length > 0 && matched.length === 0) return undefined;
      const detection: Detection = {
        detector: id,
        summary: rule.description,
        score: rule.score,
        metadata: { pack, rule: rule.id, matched },
      };
      if (rule.certain) detection.certain = true;
      if (rule.family !== undefined) detection.family = rule.family;
      if (rule.respondWith !== undefined) detection.respondWith = rule.respondWith;
      return detection;
    },
  };
}
