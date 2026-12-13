import { ConfigError } from "./reader.js";

/**
 * Config keys on their way out, and what replaced them.
 *
 * The stability promise (docs/start/stability.md) is that a key a release documents keeps
 * working until the next major, and that its removal is announced at least one minor release
 * ahead, in the place an operator is guaranteed to look: the service's own startup log. A
 * changelog entry alone is not that place. A config file outlives the person who wrote it,
 * and nobody re-reads release notes for a file that still validates.
 *
 * So a deprecated key is rewritten to its replacement before the schema reads the file, and
 * the rewrite is reported: `hackerpot serve` logs one `warning` line per key at startup, and
 * `hackerpot check` and `hackerpot config` print the same lines on stderr. The schema itself
 * only ever knows the current names, so a deprecated key cannot grow a second meaning.
 */

/** One entry in the table. Paths are dotted TOML paths, written with underscores. */
export interface DeprecatedConfigKey {
  /** The old key, e.g. `"store.file.max_size"`. */
  key: string;
  /**
   * Where its value now goes, e.g. `"store.file.max_bytes"`. Omitted when the key is
   * retired without a replacement: its value is then dropped, with the warning saying so.
   */
  replacement?: string;
  /** The release that deprecated it. */
  since: string;
  /** The release that stops accepting it: at the earliest the next major. */
  removal: string;
  /** Why, or what to do instead, when the replacement alone does not say. */
  note?: string;
}

/** What one deprecated key found in a file turned into. Carried on the resolved config. */
export interface ConfigDeprecation {
  key: string;
  replacement?: string;
  since: string;
  removal: string;
  /** The warning line, as logged. */
  message: string;
}

/**
 * The keys deprecated in this release line. Empty: no key in 0.x has been deprecated yet.
 * An entry here must also stay documented, marked deprecated, in hackerpot.toml and
 * docs/reference/configuration.md until `removal`.
 */
export const DEPRECATED_CONFIG_KEYS: readonly DeprecatedConfigKey[] = [];

type Raw = Record<string, unknown>;

function isTable(value: unknown): value is Raw {
  return typeof value === "object" && value !== null && !Array.isArray(value) && !(value instanceof Date);
}

/** Matches either spelling the file accepts for a section or key: hyphens or underscores. */
function lookup(table: Raw, name: string): string | undefined {
  if (Object.hasOwn(table, name)) return name;
  const hyphen = name.replace(/_/g, "-");
  return Object.hasOwn(table, hyphen) ? hyphen : undefined;
}

/** The table holding `path`'s last segment, or undefined when a parent is absent. */
function parentOf(raw: Raw, path: string[], create: boolean): Raw | undefined {
  let table = raw;
  for (const segment of path.slice(0, -1)) {
    const found = lookup(table, segment);
    if (found === undefined) {
      if (!create) return undefined;
      table[segment] = {};
      table = table[segment] as Raw;
      continue;
    }
    const next = table[found];
    if (!isTable(next)) return undefined;
    table = next;
  }
  return table;
}

/** A copy of every table along the way, so rewriting never mutates what the caller parsed. */
function cloneTables(value: Raw): Raw {
  const copy: Raw = {};
  for (const [key, entry] of Object.entries(value)) copy[key] = isTable(entry) ? cloneTables(entry) : entry;
  return copy;
}

/**
 * Rewrites deprecated keys in a parsed TOML table to their replacements, and says which it
 * found. Returns the original object untouched when there was nothing to rewrite.
 *
 * Setting both the old key and its replacement is refused: one of the two would be ignored,
 * and which one is exactly the kind of thing an operator should not have to guess.
 */
export function applyConfigDeprecations(raw: Raw, source: string, table: readonly DeprecatedConfigKey[] = DEPRECATED_CONFIG_KEYS): { raw: Raw; deprecations: ConfigDeprecation[] } {
  const present = table.filter((entry) => {
    const path = entry.key.split(".");
    const parent = parentOf(raw, path, false);
    return parent !== undefined && lookup(parent, path.at(-1)!) !== undefined;
  });
  if (present.length === 0) return { raw, deprecations: [] };

  const rewritten = cloneTables(raw);
  const deprecations: ConfigDeprecation[] = [];
  for (const entry of present) {
    const oldPath = entry.key.split(".");
    const oldParent = parentOf(rewritten, oldPath, false)!;
    const oldName = lookup(oldParent, oldPath.at(-1)!)!;
    const value = oldParent[oldName];
    delete oldParent[oldName];
    if (entry.replacement !== undefined) {
      const newPath = entry.replacement.split(".");
      const newParent = parentOf(rewritten, newPath, true);
      if (newParent === undefined) throw new ConfigError(`${source}: [${entry.key}] is deprecated in favour of ${entry.replacement}, whose section is not a table`);
      if (lookup(newParent, newPath.at(-1)!) !== undefined) {
        throw new ConfigError(`${source}: [${entry.key}] and its replacement [${entry.replacement}] are both set; remove ${entry.key}`);
      }
      newParent[newPath.at(-1)!] = value;
    }
    const instead = entry.replacement !== undefined ? `use ${entry.replacement} instead` : "it has no effect and is ignored";
    deprecations.push({
      key: entry.key,
      ...(entry.replacement !== undefined ? { replacement: entry.replacement } : {}),
      since: entry.since,
      removal: entry.removal,
      message: `${source}: [${entry.key}] is deprecated since ${entry.since} and will be removed in ${entry.removal}; ${instead}${entry.note ? ` (${entry.note})` : ""}`,
    });
  }
  return { raw: rewritten, deprecations };
}
