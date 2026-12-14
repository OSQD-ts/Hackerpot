import { enableFipsMode, FipsUnavailableError, type EnableFipsOptions } from "../internal/fips.js";
import { ConfigError } from "./reader.js";
import type { HackerpotConfig } from "./schema.js";

/**
 * Applies `[security]` to the process: FIPS mode, checked before anything binds.
 *
 * Kept out of `loadConfig` on purpose. Loading a config is a pure question ("what does this
 * file say?") that tests, `hackerpot config` and tools ask freely; switching the process into
 * FIPS mode narrows TLS for everything that runs afterwards. Every command that goes on to
 * use cryptography calls this once, right after loading.
 */

/**
 * NIST SP 800-131A Rev. 2 requires an HMAC key of at least 112 bits. Secrets here are text,
 * so the floor is counted in characters as the conservative reading: 14 bytes of UTF-8.
 */
export const FIPS_MIN_HMAC_KEY_BYTES = 14;

/** Config settings that are fine in general but use an algorithm or key FIPS mode cannot. */
export function fipsConfigProblems(config: HackerpotConfig): string[] {
  const problems: string[] = [];
  const short = (value: string): boolean => value !== "" && Buffer.byteLength(value, "utf8") < FIPS_MIN_HMAC_KEY_BYTES;
  const hooks = [...config.webhooks.map((hook) => ["webhooks", hook] as const), ...config.management.webhooks.map((hook) => ["management.webhooks", hook] as const)];
  for (const [where, hook] of hooks) {
    if (hook.secret !== undefined && short(hook.secret)) problems.push(`[${where}] secret for ${hook.url.replace(/\/\/[^/@]*@/, "//")} is shorter than ${FIPS_MIN_HMAC_KEY_BYTES} bytes, below the 112-bit HMAC key floor`);
  }
  if (short(config.blocklist.enforcer.secret)) problems.push(`[blocklist.enforcer] secret is shorter than ${FIPS_MIN_HMAC_KEY_BYTES} bytes, below the 112-bit HMAC key floor`);
  if (short(config.blockpush.edl.secret)) problems.push(`[blockpush.edl] secret is shorter than ${FIPS_MIN_HMAC_KEY_BYTES} bytes, below the 112-bit HMAC key floor`);
  return problems;
}

/**
 * Switches FIPS mode on when the config asks for it, or throws a `ConfigError` saying why it
 * cannot be: the provider is not in FIPS mode, or a setting needs something FIPS mode refuses.
 * A no-op when `[security] fips` is off.
 */
export function applySecurityConfig(config: HackerpotConfig, options: EnableFipsOptions = {}): void {
  if (!config.security.fips) return;
  const problems = fipsConfigProblems(config);
  if (problems.length > 0) throw new ConfigError(`${config.source}: [security] fips is on, but ${problems.join("; ")}`);
  try {
    enableFipsMode(options);
  } catch (err) {
    if (err instanceof FipsUnavailableError) throw new ConfigError(err.message);
    throw err;
  }
}
