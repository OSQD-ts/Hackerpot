/**
 * Resolving the secret references in a loaded config.
 *
 * `loadConfig()` stays synchronous and returns the config as written: references in place, which
 * is exactly what `hackerpot config` prints. Everything that needs the values goes through
 * `resolveConfigSecrets()` (or `loadResolvedConfig()`), which reads each reference once per
 * pass, validates the values the way the file's own values are validated, and hands back a copy
 * with the values in. The service does this at startup, on SIGHUP, and on the `[secrets]
 * refresh_seconds` schedule.
 *
 * The two moments differ in what a failure means. At startup a reference that cannot be read
 * is a config error naming the key, because a service running without a credential it was told
 * to use is "looks configured but is not". On a reload or a refresh the same failure keeps the
 * value already in use for that key and says so: a Vault that is briefly unreachable must not
 * take away a management key that worked a minute ago. A reference that is new in the reloaded
 * file has no old value to keep, so it fails the reload as a whole, as any other bad edit does.
 */
import { MIN_PSEUDONYM_KEY_LENGTH } from "../privacy/pseudonym.js";
import { MIN_MARKER_SECRET_LENGTH } from "../marker.js";
import { MIN_SERVICE_TOKEN_LENGTH } from "../service-tokens.js";
import { parseFileKey } from "../stores/cipher.js";
import { SecretProviders, type ProviderContext } from "../secrets/providers.js";
import { parseSecretReference, referencesOf, rememberReferences, unescapeLiteral } from "../secrets/refs.js";
import { KeyService } from "../secrets/kms.js";
import { applyDataKeys } from "../stores/data-keys.js";
import { enforceResidency } from "../residency.js";
import type { SecretsConfig } from "../secrets/types.js";
import { loadConfig, type LoadConfigOptions } from "./load.js";
import { ConfigError } from "./reader.js";
import type { HackerpotConfig } from "./schema.js";
import { findSecretSites, valueAt, withValues, type SecretSite } from "./secret-sites.js";

/** References read at once. Enough to resolve a config in one round trip's time; few enough not to hammer a provider. */
const CONCURRENCY = 8;

/** @experimental */
export interface ResolveSecretsOptions {
  env?: NodeJS.ProcessEnv;
  now?: () => number;
  /**
   * The running, already-resolved config. When given, a reference that fails keeps the value
   * that config holds for the same key and reference, rather than failing the whole pass.
   */
  previous?: HackerpotConfig | undefined;
  /** Reused providers, so login tokens are kept between passes. Built from `config.secrets` when absent. */
  resolver?: SecretResolver | undefined;
}

/** @experimental */
export interface SecretResolution {
  /** A copy with every reference replaced by its value; the input itself when there were none. */
  config: HackerpotConfig;
  /** Keys whose reference was read in this pass. */
  resolved: string[];
  /** Keys whose reference failed and kept the running value, with the reason. */
  kept: Array<{ key: string; error: string }>;
  /** Risky but working setups, such as a secret file other users can read. Never values. */
  warnings: string[];
}

/**
 * The providers for one `[secrets]` section, kept for the life of the process so a Vault login
 * or a cloud access token is reused until shortly before it expires.
 * @experimental
 */
export class SecretResolver {
  readonly providers: SecretProviders;
  private readonly sink: { warnings: string[] | undefined } = { warnings: undefined };

  constructor(config: SecretsConfig, options: { env?: NodeJS.ProcessEnv; now?: () => number } = {}) {
    const ctx: ProviderContext = {
      timeoutMs: config.timeoutMs,
      env: options.env ?? process.env,
      now: options.now ?? Date.now,
      warn: (message) => {
        if (this.sink.warnings && !this.sink.warnings.includes(message)) this.sink.warnings.push(message);
      },
    };
    this.providers = new SecretProviders(config, ctx);
  }

  /** Runs one pass, collecting the warnings providers raise during it. */
  async collect<T>(run: () => Promise<T>): Promise<{ result: T; warnings: string[] }> {
    const warnings: string[] = [];
    this.sink.warnings = warnings;
    try {
      return { result: await run(), warnings };
    } finally {
      this.sink.warnings = undefined;
    }
  }
}

async function mapLimited<T, R>(items: readonly T[], limit: number, run: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < items.length) {
      const index = next;
      next += 1;
      out[index] = await run(items[index]!);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => worker()));
  return out;
}

/**
 * The checks the file's own values get, for a value that arrived through a reference. Keyed by
 * the last segment of the key, so a reference in a new section is checked the same way.
 */
function validateResolved(config: HackerpotConfig, sites: readonly SecretSite[]): void {
  for (const site of sites) {
    const value = valueAt(config, site.path);
    if (typeof value !== "string") continue;
    const fail = (message: string): never => {
      throw new ConfigError(`${config.source}: [${site.key}] ${message} (the value came from ${site.reference ? "a reference" : "a literal: value"})`);
    };
    if (value === "") fail("resolved to an empty value");
    const [top, second, third] = site.path;
    const last = site.path.filter((part) => typeof part === "string").pop();
    if (top === "privacy" && (last === "key" || last === "previousKeys") && value.length < MIN_PSEUDONYM_KEY_LENGTH) fail(`must be at least ${MIN_PSEUDONYM_KEY_LENGTH} characters from a random source`);
    if (top === "store" && second === "file" && (third === "key" || third === "oldKeys")) {
      try {
        parseFileKey(value);
      } catch (err) {
        fail((err as Error).message);
      }
    }
    if (top === "dashboard" && second === "auth" && third === "token" && value.length < 16) fail("must be at least 16 characters from a random source");
    if (last === "keySha256" && !/^[0-9a-fA-F]{64}$/.test(value)) fail("must be a SHA-256 digest written as 64 hex digits");
    if (last === "seed" && value.length < 16) fail("must be at least 16 characters from a random source");
    if (top === "markers" && last === "secret" && value.length < MIN_MARKER_SECRET_LENGTH) fail(`must be at least ${MIN_MARKER_SECRET_LENGTH} characters from a random source`);
    if (top === "serviceTokens" && value.length < MIN_SERVICE_TOKEN_LENGTH) fail(`must be at least ${MIN_SERVICE_TOKEN_LENGTH} characters from a random source`);
    if (last === "url" && (top === "webhooks" || top === "splunk" || (top === "management" && second === "webhooks")) && !/^https?:\/\//i.test(value)) fail("must resolve to an http(s) URL");
    if (top === "store" && second === "postgres" && third === "url" && !/^postgres(?:ql)?:\/\//i.test(value)) fail("must resolve to a postgres:// or postgresql:// URL");
  }
}

/**
 * Resolves every reference in `config`. Throws `ConfigError` naming each key that could not be
 * resolved (and, with `previous`, had no running value to keep). Never puts a value in an error.
 * @experimental
 */
export async function resolveConfigSecrets(config: HackerpotConfig, options: ResolveSecretsOptions = {}): Promise<SecretResolution> {
  const sites = findSecretSites(config, config.source);
  const makeResolver = (): SecretResolver => options.resolver ?? new SecretResolver(config.secrets, { ...(options.env ? { env: options.env } : {}), ...(options.now ? { now: options.now } : {}) });
  if (sites.length === 0) return finishResolution({ config, resolved: [], kept: [], warnings: [] }, makeResolver);
  const resolver = makeResolver();
  const unique = [...new Set(sites.filter((site) => site.reference).map((site) => site.raw))];
  const { result: outcomes, warnings } = await resolver.collect(() =>
    mapLimited(unique, CONCURRENCY, async (raw) => {
      try {
        return { raw, value: await resolver.providers.read(parseSecretReference(raw)!) };
      } catch (err) {
        return { raw, error: (err as Error).message };
      }
    }),
  );
  const byRaw = new Map(outcomes.map((outcome) => [outcome.raw, outcome]));
  const previousRefs = options.previous ? referencesOf(options.previous) : undefined;
  const values: Array<{ path: SecretSite["path"]; value: string }> = [];
  const resolved: string[] = [];
  const kept: SecretResolution["kept"] = [];
  const failed: string[] = [];
  for (const site of sites) {
    if (!site.reference) {
      values.push({ path: site.path, value: unescapeLiteral(site.raw) });
      continue;
    }
    const outcome = byRaw.get(site.raw)!;
    if ("value" in outcome && outcome.value !== undefined) {
      values.push({ path: site.path, value: outcome.value });
      resolved.push(site.key);
      continue;
    }
    const error = "error" in outcome ? (outcome.error ?? "unknown error") : "unknown error";
    const running = options.previous !== undefined && previousRefs?.get(site.key) === site.raw ? valueAt(options.previous, site.path) : undefined;
    if (typeof running === "string") {
      values.push({ path: site.path, value: running });
      kept.push({ key: site.key, error });
    } else {
      failed.push(`[${site.key}] ${error}`);
    }
  }
  if (failed.length > 0) {
    throw new ConfigError(`${config.source}: ${failed.length === 1 ? "a secret reference" : `${failed.length} secret references`} could not be resolved: ${failed.join("; ")}`);
  }
  const out = withValues(config, values);
  validateResolved(out, sites);
  rememberReferences(out, new Map(sites.map((site) => [site.key, site.reference ? site.raw : "literal:…"])));
  return finishResolution({ config: out, resolved, kept, warnings }, () => resolver);
}

/**
 * The steps that need the values in: the file store's data keys from a key service (only with
 * `[store.file] kms`, see stores/data-keys.ts), and the residency check over endpoints that
 * were references until now. The references a config was resolved from carry over to the copy.
 */
async function finishResolution(resolution: SecretResolution, resolver: () => SecretResolver): Promise<SecretResolution> {
  let config = resolution.config;
  const warnings = [...resolution.warnings];
  if (config.store.file.kms !== "") {
    const keys = await applyDataKeys(config, new KeyService(resolver().providers));
    const references = referencesOf(config);
    if (references !== undefined) rememberReferences(keys.config, references);
    config = keys.config;
    warnings.push(...keys.warnings);
    // Worth saying once: from now on the data does not open without this file.
    if (keys.created !== undefined) warnings.push(`[store.file] kms: made data key ${keys.created} and kept it wrapped in ${keys.path}; back that file up with the data, nothing opens without it`);
  }
  warnings.push(...enforceResidency(config).filter((warning) => !warning.includes("is a secret reference")));
  return { ...resolution, config, warnings };
}

/**
 * `loadConfig()` followed by `resolveConfigSecrets()`: the config every command that uses a
 * credential runs on. Warnings go to `onWarning` (the CLI prints them to stderr).
 * @experimental
 */
export async function loadResolvedConfig(options: LoadConfigOptions & { onWarning?: (message: string) => void } = {}): Promise<HackerpotConfig> {
  const config = loadConfig(options);
  const resolution = await resolveConfigSecrets(config, { ...(options.env ? { env: options.env } : {}) });
  for (const warning of resolution.warnings) options.onWarning?.(warning);
  return resolution.config;
}

/**
 * Keys whose value differs between two resolved configs built from `written` (the config as
 * loaded, references in place). What a refresh reports as rotated, by name only.
 * @experimental
 */
export function changedSecretKeys(written: HackerpotConfig, before: HackerpotConfig, after: HackerpotConfig): string[] {
  return findSecretSites(written, written.source)
    .filter((site) => site.reference && valueAt(before, site.path) !== valueAt(after, site.path))
    .map((site) => site.key);
}

/**
 * One line of `hackerpot secrets check`: a key, where it points, and whether it could be read.
 * @experimental
 */
export interface SecretCheck {
  key: string;
  /** The scheme (`file`, `vault`, …), or `literal` for an escaped value. */
  scheme: string;
  /** The reference as written: a locator, never a value. Empty for a literal. */
  reference: string;
  ok: boolean;
  error?: string;
}

/**
 * Reads every reference once and reports each by key, without stopping at the first failure
 * and without returning a value. Backs `hackerpot secrets check`, a CI or pre-deploy step.
 * @experimental
 */
export async function checkSecretReferences(config: HackerpotConfig, options: { env?: NodeJS.ProcessEnv } = {}): Promise<{ checks: SecretCheck[]; warnings: string[] }> {
  const sites = findSecretSites(config, config.source);
  const resolver = new SecretResolver(config.secrets, options.env ? { env: options.env } : {});
  const { result, warnings } = await resolver.collect(() =>
    mapLimited(sites, CONCURRENCY, async (site): Promise<SecretCheck> => {
      if (!site.reference) return { key: site.key, scheme: "literal", reference: "", ok: true };
      const ref = parseSecretReference(site.raw)!;
      try {
        const value = await resolver.providers.read(ref);
        if (value === "") return { key: site.key, scheme: ref.scheme, reference: site.raw, ok: false, error: "resolved to an empty value" };
        return { key: site.key, scheme: ref.scheme, reference: site.raw, ok: true };
      } catch (err) {
        return { key: site.key, scheme: ref.scheme, reference: site.raw, ok: false, error: (err as Error).message };
      }
    }),
  );
  return { checks: result, warnings };
}
