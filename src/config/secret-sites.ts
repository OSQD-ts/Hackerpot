import { ConfigError } from "./reader.js";
import { isEscapedLiteral, isSecretReference, parseSecretReference, SecretReferenceError } from "../secrets/refs.js";

/**
 * Where a config holds secrets that are references (or escaped literals) rather than values.
 *
 * Found by key NAME, the way `describeConfig` redacts, so a credential added to any section
 * later can be written as a reference without anybody remembering to register it: a key whose
 * name ends in `key`, `keys`, `token`, `tokens`, `secret`, `password`, `headers`, `url`,
 * `seed` or `key_sha256` may hold one, as may each value of a table or array under such a key.
 * Everything else is left alone: a decoy's response body that happens to say `file:/etc/passwd`
 * is content, not a locator, and must never be read from disk.
 *
 * `[secrets]` itself is skipped. A provider's own credential is a literal, `file:` or `env:`,
 * resolved by the provider when it logs in, never through another provider.
 */

/** Matched against the lower-cased key name with `_` removed, so `client_secret` and `clientSecret` agree. */
const SECRET_NAME = /(?:key|keys|token|tokens|secret|secretid|password|headers|url|seed|keysha256)$/;

/**
 * Most references one config may hold; past it a config is a list of secrets, not a deployment.
 * @experimental
 */
export const MAX_SECRET_REFERENCES = 256;

/** @experimental */
export interface SecretSite {
  /** The property path inside the resolved config object. */
  path: Array<string | number>;
  /** The key as an operator reads it: `store.file.old_keys[1]`. Never the value. */
  key: string;
  /** The reference or `literal:` value as written. */
  raw: string;
  /** False for a `literal:` value, which is unescaped rather than read. */
  reference: boolean;
}

/**
 * True for a key name that may carry a secret, and so may hold a reference.
 * @experimental
 */
export function mayHoldSecret(name: string): boolean {
  return SECRET_NAME.test(name.toLowerCase().replace(/_/g, ""));
}

function snake(segment: string): string {
  return segment.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
}

/**
 * `["store", "file", "oldKeys", 1]` as `store.file.old_keys[1]`.
 * @experimental
 */
export function displayKey(path: ReadonlyArray<string | number>): string {
  let out = "";
  for (const part of path) out += typeof part === "number" ? `[${part}]` : `${out === "" ? "" : "."}${snake(part)}`;
  return out;
}

function isTable(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof RegExp) && !(value instanceof Date);
}

/**
 * Every reference and escaped literal in a config. Throws `ConfigError` naming the key for a
 * value that starts with a scheme and does not parse, so a typo in a reference fails at load.
 * @experimental
 */
export function findSecretSites(config: object, source = "config"): SecretSite[] {
  const sites: SecretSite[] = [];
  const consider = (value: unknown, path: Array<string | number>): void => {
    if (typeof value !== "string") return;
    if (isEscapedLiteral(value)) {
      sites.push({ path, key: displayKey(path), raw: value, reference: false });
      return;
    }
    if (!isSecretReference(value)) return;
    try {
      parseSecretReference(value);
    } catch (err) {
      if (err instanceof SecretReferenceError) throw new ConfigError(`${source}: [${displayKey(path)}] ${err.message}`);
      throw err;
    }
    sites.push({ path, key: displayKey(path), raw: value, reference: true });
  };
  const walk = (node: unknown, path: Array<string | number>, depth: number): void => {
    // Configs are shallow; the cap only keeps a hand-built cyclic object from recursing forever.
    if (depth > 12) return;
    if (Array.isArray(node)) {
      node.forEach((entry, index) => walk(entry, [...path, index], depth + 1));
      return;
    }
    if (!isTable(node)) return;
    for (const [name, value] of Object.entries(node)) {
      if (depth === 0 && name === "secrets") continue;
      const at = [...path, name];
      if (mayHoldSecret(name)) {
        if (typeof value === "string") consider(value, at);
        else if (Array.isArray(value)) value.forEach((entry, index) => (typeof entry === "string" ? consider(entry, [...at, index]) : walk(entry, [...at, index], depth + 2)));
        else if (isTable(value)) {
          for (const [inner, entry] of Object.entries(value)) {
            if (typeof entry === "string") consider(entry, [...at, inner]);
            else walk(entry, [...at, inner], depth + 2);
          }
        }
        continue;
      }
      walk(value, at, depth + 1);
    }
  };
  walk(config, [], 0);
  if (sites.length > MAX_SECRET_REFERENCES) throw new ConfigError(`${source}: holds ${sites.length} secret references; at most ${MAX_SECRET_REFERENCES} are resolved`);
  return sites;
}

/**
 * The value at a property path, or undefined.
 * @experimental
 */
export function valueAt(root: unknown, path: ReadonlyArray<string | number>): unknown {
  let at: unknown = root;
  for (const part of path) {
    if (at === null || typeof at !== "object") return undefined;
    at = (at as Record<string | number, unknown>)[part];
  }
  return at;
}

/**
 * A copy of `root` with each path set to its value. Copy-on-write along the paths only, so the
 * parts of a config that hold no secret (compiled patterns, a resolver function handed in by
 * code) are shared rather than cloned, and the original is never changed.
 * @experimental
 */
export function withValues<T extends object>(root: T, values: ReadonlyArray<{ path: ReadonlyArray<string | number>; value: string }>): T {
  const copies = new Set<object>();
  const copy = (node: object): object => {
    const next = Array.isArray(node) ? [...node] : { ...node };
    copies.add(next);
    return next;
  };
  const out = copy(root) as T;
  for (const { path, value } of values) {
    let parent = out as Record<string | number, unknown>;
    for (let i = 0; i < path.length - 1; i += 1) {
      const part = path[i]!;
      const child = parent[part];
      if (child === null || typeof child !== "object") break;
      if (!copies.has(child)) parent[part] = copy(child);
      parent = parent[part] as Record<string | number, unknown>;
    }
    parent[path[path.length - 1]!] = value;
  }
  return out;
}
