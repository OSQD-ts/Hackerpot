import { redactConfigValue } from "../config/load.js";
import { reloadClassOf } from "../config/reload.js";
import { areaOfParsedPath, type ChangeArea } from "./areas.js";

/**
 * Leaf-by-leaf differences between two configuration trees, with every credential redacted on
 * the way out, and the classification `hackerpot config diff --live` prints.
 */

/**
 * One changed value. `before` absent: added; `after` absent: removed.
 * @experimental
 */
export interface ConfigDiffEntry {
  path: string;
  before?: unknown;
  after?: unknown;
  /** The value is a credential: both sides are shown redacted, and differ underneath. */
  secret?: true;
}

const isTable = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof Date);

/** JSON with every object's keys sorted, so two equal trees compare equal whatever their key order. @experimental */
export function canonicalJson(value: unknown): string {
  if (value instanceof Date) return JSON.stringify(value.toISOString());
  if (Array.isArray(value)) return `[${value.map((entry) => canonicalJson(entry)).join(",")}]`;
  if (isTable(value)) {
    const keys = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

/** Most entries one diff carries: a pasted-in block of a hundred keys is summarised, not listed. @experimental */
export const MAX_DIFF_ENTRIES = 500;

/**
 * Every leaf that differs between `before` and `after`, under `prefix`. Tables are walked by
 * key; an array of tables by index; any other array is one value. A key whose name says it
 * holds a credential is one value too, compared as it is and shown redacted.
 * @experimental
 */
export function diffConfigTrees(before: unknown, after: unknown, prefix = ""): ConfigDiffEntry[] {
  const out: ConfigDiffEntry[] = [];
  const walk = (a: unknown, b: unknown, path: string, key: string): void => {
    if (out.length >= MAX_DIFF_ENTRIES) return;
    if (canonicalJson(a) === canonicalJson(b)) return;
    const secret = key !== "" && (redactConfigValue(key, a ?? "x") !== (a ?? "x") || redactConfigValue(key, b ?? "x") !== (b ?? "x"));
    if (!secret && isTable(a) && isTable(b)) {
      for (const name of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) walk(a[name], b[name], path === "" ? name : `${path}.${name}`, name);
      return;
    }
    if (!secret && Array.isArray(a) && Array.isArray(b) && [...a, ...b].some(isTable)) {
      for (let i = 0; i < Math.max(a.length, b.length); i += 1) walk(a[i], b[i], `${path}[${i}]`, key);
      return;
    }
    const entry: ConfigDiffEntry = { path };
    if (a !== undefined) entry.before = redactLeaf(key, a);
    if (b !== undefined) entry.after = redactLeaf(key, b);
    if (secret) entry.secret = true;
    out.push(entry);
  };
  walk(before, after, prefix, prefix.split(".").at(-1) ?? "");
  return out;
}

/** A value under a key, redacted the way `describeConfig` redacts it, tables included. */
function redactLeaf(key: string, value: unknown): unknown {
  const redacted = redactConfigValue(key, value);
  if (redacted !== value) return redacted;
  if (isTable(value)) return Object.fromEntries(Object.entries(value).map(([name, entry]) => [name, redactLeaf(name, entry)]));
  if (Array.isArray(value)) return value.map((entry) => redactLeaf(key, entry));
  return value;
}

/**
 * What a changed path comes to on the running node at its next reload.
 * @experimental
 */
export type DiffClass = "hot" | "restart" | "held";

/** @experimental */
export interface ClassifiedDiffEntry extends ConfigDiffEntry {
  class: DiffClass;
  /** For `held`: the protected area that holds it. */
  area?: ChangeArea;
}

/**
 * Classifies a diff of two printed configurations: `held` for a path in an area change control
 * protects on the running node (it waits for a second person, whatever happens after), `hot`
 * for one a reload applies, `restart` for the rest. Paths that are not settings are dropped.
 * @experimental
 */
export function classifyConfigDiff(entries: readonly ConfigDiffEntry[], held: readonly ChangeArea[]): ClassifiedDiffEntry[] {
  const out: ClassifiedDiffEntry[] = [];
  for (const entry of entries) {
    const reload = reloadClassOf(entry.path);
    if (reload === "none") continue;
    const area = areaOfParsedPath(entry.path, held);
    out.push(area !== undefined ? { ...entry, class: "held", area } : { ...entry, class: reload });
  }
  return out;
}

const show = (value: unknown): string => (value === undefined ? "(unset)" : typeof value === "string" ? JSON.stringify(value) : canonicalJson(value));

/**
 * A classified diff as lines for a terminal: one per path, grouped by class, each marked.
 * @experimental
 */
export function formatClassifiedDiff(entries: readonly ClassifiedDiffEntry[]): string[] {
  const lines: string[] = [];
  const groups: Array<[DiffClass, string]> = [
    ["hot", "applied by the next reload (SIGHUP)"],
    ["restart", "needs a restart"],
    ["held", "held by change control until a second person approves"],
  ];
  for (const [kind, title] of groups) {
    const members = entries.filter((entry) => entry.class === kind);
    if (members.length === 0) continue;
    if (lines.length > 0) lines.push("");
    lines.push(`${title}:`);
    const mark = kind === "hot" ? "~" : kind === "restart" ? "!" : "#";
    for (const entry of members) {
      const what = entry.before === undefined ? `+ ${show(entry.after)}` : entry.after === undefined ? `- ${show(entry.before)}` : `${show(entry.before)} -> ${show(entry.after)}`;
      lines.push(`  ${mark} ${entry.path}: ${what}${entry.secret ? " (a credential; values not shown)" : ""}${entry.area !== undefined ? ` [${entry.area}]` : ""}`);
    }
  }
  return lines;
}
