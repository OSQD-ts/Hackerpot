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
  // Cloud SIEM sinks: their table and event mappings follow how detection content uses them.
  "sentinel",
  "chronicle",
  // FIPS mode: the approved-algorithm set follows the validated providers.
  "security",
  // Incident triage and suppressions.
  "triage",
  "dashboard.controls.triage",
  "dashboard.controls.suppress",
  // Explicit cases, response-time targets, escalation and assignment rules.
  "cases",
  // Multiple customers on one installation.
  "sensor.tenant",
  "tenants",
  "store.redis.tenant_namespacing",
  // Annotation lines merged into their hit by every read of the file store.
  "store.file.annotations",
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
  // Several replicas: the leader lease and shared paging groups.
  "cluster",
  // Envelope encryption with a key service, and data residency.
  "store.file.kms",
  "store.file.kms_key_file",
  "store.file.kms_per_tenant",
  "secrets.aws.kms_endpoint",
  "secrets.gcp.kms_endpoint",
  "residency",
  // Identity-provider tokens and request budgets on the management API.
  "management.jwt",
  "management.rate_limit",
  "management.tenant_rate_limit",
  "management.keys.rate_limit",
  // Operator log anchoring (RFC 3161) and shipping to the SIEM sinks.
  "oplog.anchor",
  "oplog.ship",
  // SAML 2.0 sign-in and SCIM provisioning for the dashboard.
  "dashboard.saml",
  "dashboard.scim",
  // Pushing proven attackers to the operator's own defences, and signed rule packs.
  "blockpush",
  "rules",
  // Hits in a time-partitioned PostgreSQL table.
  "store.postgres",
  // The ClickHouse hit store.
  "store.clickhouse",
  // Response playbooks.
  "playbooks",
  // The auditor evidence bundle: its signing key, backup and key-age evidence, and its route.
  "compliance",
  // Four-eyes approval for protected configuration areas, and time-limited elevation.
  "change_control",
  "access",
  // Deception kits.
  "kits",
  // The object-storage archive tier and legal holds.
  "archive",
  "holds",
  // Scheduled restore drills against recovery targets.
  "backup.drill",
];

/** Management API routes, by path prefix. */
export const EXPERIMENTAL_ROUTE_PREFIXES: readonly string[] = ["/taxii2", "/triage", "/suppressions", "/cases", "/policy", "/honeytokens", "/openapi.json", "/blockpush", "/playbooks", "/compliance", "/changes", "/access", "/config/effective", "/kits", "/holds"];

/** Management API routes, by last path segment: the triage routes hung under `/incidents/:id`. */
export const EXPERIMENTAL_ROUTE_SUFFIXES: readonly string[] = ["/triage", "/comments"];

/** Commands, as typed after `hackerpot`. */
export const EXPERIMENTAL_COMMANDS: readonly string[] = ["report compliance", "policy", "secrets check", "privacy rekey", "tokens", "backup", "residency check", "operator", "oplog anchor", "cases", "rules", "store migrate", "store status", "playbooks", "report evidence", "changes", "access", "config diff", "kits", "archive", "holds", "backup drill"];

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
