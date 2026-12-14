import { existsSync, readFileSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { parse as parseToml } from "smol-toml";
import { applyEnvOverrides } from "./env.js";
import { ConfigError } from "./reader.js";
import { parseConfig, type HackerpotConfig } from "./schema.js";
import { findSecretSites } from "./secret-sites.js";
import { isSecretReference, referencesOf } from "../secrets/refs.js";
import { enforceResidency } from "../residency.js";

/**
 * Locating, reading, and parsing the TOML config file.
 *
 * Nothing here is required: with no file anywhere, `loadConfig()` returns the
 * built-in defaults, which is exactly how the standalone service behaved before
 * config files existed.
 */

/** Relative paths searched, in order, when no config file is named explicitly. */
export const CONFIG_SEARCH_PATHS = ["hackerpot.toml", "hackerpot.config.toml", "config/hackerpot.toml"] as const;

/** Checked last, so a container image can ship a default without one in the working directory. */
export const SYSTEM_CONFIG_PATH = "/etc/hackerpot/hackerpot.toml";

/** Environment variable naming an explicit config file. */
export const CONFIG_PATH_ENV = "HACKERPOT_CONFIG";

export function discoverConfigPath(cwd: string = process.cwd()): string | undefined {
  for (const candidate of CONFIG_SEARCH_PATHS) {
    const path = resolve(cwd, candidate);
    if (existsSync(path)) return path;
  }
  return existsSync(SYSTEM_CONFIG_PATH) ? SYSTEM_CONFIG_PATH : undefined;
}

/**
 * Rewrites a parsed file before the schema reads it. `[change_control]` uses this to put the
 * approved values of a protected area back where the file changed them (see
 * `src/change-control/index.ts`); it receives the file's text too, for the hash a change is
 * proposed under. Throws a `ConfigError` to refuse the file.
 * @experimental
 */
export type RawConfigTransform = (raw: Record<string, unknown>, text: string, source: string) => Record<string, unknown>;

/** Parses TOML text. `source` is only used to label errors. */
export function parseConfigText(text: string, source: string, transform?: RawConfigTransform): HackerpotConfig {
  let raw: Record<string, unknown>;
  try {
    raw = parseToml(text) as Record<string, unknown>;
  } catch (err) {
    throw new ConfigError(`${source}: invalid TOML — ${(err as Error).message}`);
  }
  return parseConfig(transform !== undefined ? transform(raw, text, source) : raw, source);
}

export function loadConfigFile(path: string, cwd: string = process.cwd(), transform?: RawConfigTransform): HackerpotConfig {
  const resolved = isAbsolute(path) ? path : resolve(cwd, path);
  if (!existsSync(resolved)) throw new ConfigError(`${resolved}: config file not found`);
  return parseConfigText(readFileSync(resolved, "utf8"), resolved, transform);
}

export interface LoadConfigOptions {
  /** An explicit file to load. Missing files are an error rather than a silent fallback. */
  path?: string | undefined;
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  /** Apply the environment-variable overrides on top of the file. Default true. */
  applyEnv?: boolean;
  /**
   * Refuse a config with an endpoint outside `[residency] region`. Default true; off only for
   * `hackerpot residency check`, which reports what a start would refuse.
   * @experimental
   */
  enforceResidency?: boolean;
  /** Rewrites the parsed file before the schema reads it. Not applied to the built-in defaults. @experimental */
  transform?: RawConfigTransform | undefined;
}

/**
 * Resolves the effective configuration: an explicitly named file, else
 * `HACKERPOT_CONFIG`, else the first file found in the search paths, else the
 * built-in defaults — with environment overrides applied last.
 */
export function loadConfig(options: LoadConfigOptions = {}): HackerpotConfig {
  const cwd = options.cwd ?? process.cwd();
  const env = options.env ?? process.env;

  const explicit = options.path ?? (env[CONFIG_PATH_ENV]?.trim() || undefined);
  const config = explicit !== undefined ? loadConfigFile(explicit, cwd, options.transform) : fromDiscovery(cwd, options.transform);

  const loaded = (options.applyEnv ?? true) ? applyEnvOverrides(config, env) : config;
  // A malformed secret reference fails here, naming the key, rather than when it is first read.
  findSecretSites(loaded, loaded.source);
  // An endpoint outside [residency] region fails here, before anything connects; one written as
  // a secret reference is checked again once resolved (config/secrets.ts).
  if (options.enforceResidency ?? true) enforceResidency(loaded);
  return loaded;
}

function fromDiscovery(cwd: string, transform?: RawConfigTransform): HackerpotConfig {
  const discovered = discoverConfigPath(cwd);
  return discovered !== undefined ? loadConfigFile(discovered, cwd, transform) : parseConfig({}, "<defaults>");
}

/** Placeholder shown in place of a secret. Non-empty secrets only, so "set" vs "unset" stays visible. */
const REDACTED = "«redacted»";

/**
 * Config keys whose values are credentials. Matched on the key name alone, so a key
 * added later to any section is covered without anyone remembering to update a path.
 * `tokens` is `[service-tokens] tokens` (name → secret) and the honeytoken detector's bait.
 */
const SECRET_KEYS = new Set(["apikey", "apikeys", "password", "secret", "token", "tokens", "headers", "key", "keysha256", "clientsecret", "oldkeys", "previouskeys", "routingkey", "apitoken", "pat"]);

/**
 * Replaces the userinfo in a connection URL, keeping scheme, host, port and path so the
 * value stays reviewable — those are what an operator is checking. Done as a textual
 * substitution rather than through `URL`, whose setters percent-encode the placeholder
 * and re-serialize the rest, turning a readable line into `redis://:%C2%AB…%C2%BB@host`.
 */
function redactUrlCredentials(value: string): string {
  return value.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/@]*@/i, `$1${REDACTED}@`);
}

/**
 * JSON view of a resolved config, with RegExp values rendered as the `/…/flags`
 * literals the file accepts, and **every credential redacted**. Backs `--print-config`.
 *
 * The redaction is the point. This is `npm run hackerpot config` — a validation command
 * people run casually, in CI, and over screen shares — and it printed the management
 * API keys, the webhook HMAC secrets, the Redis URL password, the Elasticsearch
 * password and the peer-feed API key verbatim to stdout, which in a container is
 * whatever collects the logs. Validating a config should never be the thing that
 * copies its secrets somewhere they are retained.
 *
 * Redaction is by key NAME rather than by path, so a credential added to any section
 * later is covered by default. `headers` is included because auth headers are the usual
 * way an operator attaches a bearer token to a webhook. Empty values are left as-is, so
 * the output still distinguishes "configured" from "not configured" — the thing an
 * operator is actually checking.
 */
export function describeConfig(config: HackerpotConfig): string {
  const references = referencesOf(config);
  if (references !== undefined && references.size > 0) {
    // A resolved config: show each secret's reference where its value now is, by putting the
    // references back on a copy. The values themselves would be redacted anyway; the reference
    // says more.
    const written = findReferencedCopy(config, references);
    return describeConfig(written);
  }
  return JSON.stringify(
    config,
    (key, value: unknown) => {
      if (value instanceof RegExp) return `/${value.source}/${value.flags}`;
      return redactConfigValue(key, value);
    },
    2,
  );
}

/**
 * One value as `describeConfig` shows it: a credential redacted by its key's name, a URL's
 * userinfo replaced, anything else as it is. Key names are compared without case or
 * underscores, so the TOML spelling (`api_keys`, `client_secret`) and the resolved one
 * (`apiKeys`, `clientSecret`) are redacted alike.
 * @experimental
 */
export function redactConfigValue(key: string, value: unknown): unknown {
  const name = key.toLowerCase().replace(/_/g, "");
  // A reference says where a secret lives, not what it is, and is what an operator reviews.
  if (name === "url" && typeof value === "string") return isSecretReference(value) ? value : redactUrlCredentials(value);
  if (!isSecretKey(name)) return value;
  if (typeof value === "string") return value === "" || isSecretReference(value) ? value : REDACTED;
  // Keep the shape so the count/keys stay reviewable; replace only the values.
  if (Array.isArray(value)) return value.map((entry: unknown) => (isSecretReference(entry) ? entry : REDACTED));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, entry]) => [k, isSecretReference(entry) ? entry : REDACTED]));
  return value;
}

/**
 * Whether a key name carries a credential: one of `SECRET_KEYS`, or a name ending in `apikey`,
 * `secret`, `password` or `token` (`management_api_key`, `client_secret`), so a credential
 * added later under a compound name is redacted without being listed.
 */
function isSecretKey(name: string): boolean {
  return SECRET_KEYS.has(name) || /(?:apikey|secret|password|token)$/.test(name);
}

/** A copy of a resolved config with the references it was resolved from put back. */
function findReferencedCopy(config: HackerpotConfig, references: ReadonlyMap<string, string>): HackerpotConfig {
  const walk = (node: unknown, key: string): unknown => {
    const reference = references.get(key);
    if (reference !== undefined && typeof node === "string") return reference;
    if (Array.isArray(node)) return node.map((entry, index) => walk(entry, `${key}[${index}]`));
    if (node === null || typeof node !== "object" || node instanceof RegExp || node instanceof Date) return node;
    return Object.fromEntries(Object.entries(node).map(([name, value]) => [name, walk(value, `${key === "" ? "" : `${key}.`}${name.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`)}`)]));
  };
  return walk(config, "") as HackerpotConfig;
}
