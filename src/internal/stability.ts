/**
 * Which operator-facing surfaces are experimental.
 *
 * The TypeScript API marks its experimental exports with an `@experimental` TSDoc tag on the
 * declaration itself. Config keys, management routes and commands have no declaration to tag,
 * so they are listed here, once, and read by the surface reports in `api/`
 * (`scripts/api-report.ts`) and by docs/start/stability.md's test. An experimental surface
 * may change or go away in a minor release; everything not listed is covered by semver from
 * 1.0 on. Promoting a surface to stable is removing it from this file, which shows up as a
 * diff in every report.
 */

/**
 * Config sections and keys, as dotted TOML paths with underscores. An entry covers itself and
 * everything under it.
 */
export const EXPERIMENTAL_CONFIG_KEYS: readonly string[] = [
  // TAXII 2.1 serving: the collection layout may change as clients are tested against it.
  "intel.export.taxii",
  // Reading a fleet of sensors as one dashboard.
  "dashboard.sources",
  "dashboard.source_timeout_ms",
  "dashboard.max_concurrent_sources",
  // OpenTelemetry export: follows an upstream specification still moving for logs.
  "otel",
  // FIPS mode: the approved-algorithm set follows the validated providers.
  "security",
  // Incident triage and suppressions.
  "triage",
  "dashboard.controls.triage",
  "dashboard.controls.suppress",
  // Multiple customers on one installation.
  "sensor.tenant",
  "tenants",
  "store.redis.tenant_namespacing",
  "management.keys.tenants",
  "dashboard.tenants",
  "dashboard.oidc.tenants",
  "dashboard.forward_auth.tenants",
  "webhooks.tenants",
  "management.webhooks.tenants",
  // Controlled policy changes: versions, four-eyes approval, shadow comparison.
  "policy.change",
  "policy.history",
  // Secret references and providers, and pseudonym key rotation.
  "secrets",
  "privacy.previous_keys",
  // Paging and ticketing.
  "pagerduty",
  "opsgenie",
  "servicenow",
  "jira",
  "dashboard.public_url",
  // The honeytoken registry and reputation lookups.
  "honeytokens",
  "dashboard.controls.retire_honeytokens",
  "reputation",
];

/** Management API routes, by path prefix. */
export const EXPERIMENTAL_ROUTE_PREFIXES: readonly string[] = ["/taxii2", "/triage", "/suppressions", "/cases", "/policy", "/honeytokens"];

/** Management API routes, by last path segment: the triage routes hung under `/incidents/:id`. */
export const EXPERIMENTAL_ROUTE_SUFFIXES: readonly string[] = ["/triage", "/comments"];

/** Commands, as typed after `hackerpot`. */
export const EXPERIMENTAL_COMMANDS: readonly string[] = ["report compliance", "policy", "secrets check", "privacy rekey", "tokens"];

/** True when a dotted config path is experimental. */
export function isExperimentalConfigKey(path: string): boolean {
  const normalized = path.replace(/-/g, "_");
  return EXPERIMENTAL_CONFIG_KEYS.some((entry) => normalized === entry || normalized.startsWith(`${entry}.`));
}

/** True when a management route is experimental. */
export function isExperimentalRoute(path: string): boolean {
  if (EXPERIMENTAL_ROUTE_PREFIXES.some((prefix) => path === prefix || path.startsWith(`${prefix}/`) || path.startsWith(`^\\${prefix}`) || path.startsWith(`^${prefix}`))) return true;
  // A pattern's source ends in `$`; a suffix route is matched on the path without it.
  const bare = path.endsWith("$") ? path.slice(0, -1) : path;
  return EXPERIMENTAL_ROUTE_SUFFIXES.some((suffix) => bare.endsWith(suffix));
}
