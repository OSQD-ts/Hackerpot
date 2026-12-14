import type { HackerpotConfig } from "./schema.js";

/**
 * Which parts of a config file can be applied to a running process, and which
 * cannot.
 *
 * `HoneypotEngine.reconfigure()` swaps detectors, response actions, the policy,
 * and the allowlist in place; the store, activity registry, and blocklist are
 * deliberately excluded because rebuilding them would discard the suspicion
 * scores, active blocks, and sliding windows an attacker has already accrued.
 * Listeners cannot be re-bound without dropping live connections.
 *
 * So a reload applies what it safely can and REFUSES the rest by name. Silently
 * ignoring a changed setting is the failure this project keeps designing out:
 * the operator edits a port, reloads, sees no error, and believes it took.
 */

/** Top-level sections that only take effect at startup, with why. */
const RESTART_REQUIRED: Array<{ key: string; select: (c: HackerpotConfig) => unknown; why: string }> = [
  { key: "server", select: (c) => c.server, why: "the HTTP listener is already bound" },
  { key: "store", select: (c) => c.store, why: "swapping the store would discard accrued scores" },
  { key: "blocklist", select: (c) => c.blocklist, why: "swapping the blocklist would drop active blocks" },
  { key: "privacy", select: (c) => c.privacy, why: "the store is wrapped with the pseudonymiser at startup, and a new key would split every address's records and scores in two" },
  { key: "engine.activity_window_ms", select: (c) => c.engine.activityWindowMs, why: "the sliding windows hold live per-IP history" },
  { key: "engine.fingerprint_window_ms", select: (c) => c.engine.fingerprintWindowMs, why: "the actor registry holds live fingerprint→IP history" },
  { key: "engine.detector_timeout_ms", select: (c) => c.engine.detectorTimeoutMs, why: "the engine reads it once when it is built" },
  { key: "engine.ignore_paths", select: (c) => [c.engine.ignorePaths, c.engine.ignorePathPatterns], why: "the engine reads it once when it is built" },
  { key: "port-scan", select: (c) => c.portScan, why: "the sentinel ports are already bound" },
  { key: "smtp", select: (c) => c.smtp, why: "the SMTP listener is already bound" },
  { key: "ssh", select: (c) => c.ssh, why: "the SSH listener is already bound" },
  { key: "ftp", select: (c) => c.ftp, why: "the FTP listener is already bound" },
  { key: "telnet", select: (c) => c.telnet, why: "the Telnet listener is already bound" },
  // The transport (a UDP socket, or a TCP connection with its own backoff state) is
  // opened at startup, and a rebuild would drop whatever the reconnect loop is holding.
  { key: "syslog", select: (c) => c.syslog, why: "the syslog transport is opened at startup" },
  // Each holds a queue of undelivered events and, for Kafka, a connected producer; a rebuild
  // would drop the queue the bounds exist to account for.
  // The credentials are swapped in place (see RELOADABLE); everything else rebuilds the sink.
  { key: "splunk", select: ({ splunk: { token: _token, ...rest } }) => rest, why: "the Splunk sink and its queue are built at startup" },
  { key: "kafka", select: (c) => c.kafka, why: "the Kafka producer is connected at startup" },
  { key: "sentinel", select: (c) => c.sentinel, why: "the Sentinel sink, its queue and its token are built at startup" },
  { key: "chronicle", select: (c) => c.chronicle, why: "the Chronicle sink, its queue and its service-account key are read at startup" },
  { key: "otel", select: ({ otel: { headers: _headers, ...rest } }) => rest, why: "the OpenTelemetry exporter and its push timer are built at startup" },
  // Each holds open groups (what is paged, what is folded, what is due to resolve) and a
  // request queue; a rebuild would forget which alerts are open and page for all of them again.
  { key: "pagerduty", select: (c) => c.pagerduty, why: "the PagerDuty sink and its open groups are built at startup" },
  { key: "opsgenie", select: (c) => c.opsgenie, why: "the Opsgenie sink and its open groups are built at startup" },
  { key: "servicenow", select: (c) => c.servicenow, why: "the ServiceNow sink and its open groups are built at startup" },
  { key: "jira", select: (c) => c.jira, why: "the Jira sink and its open groups are built at startup" },
  // Top-level webhooks are built once; only their credentials can move in place (see RELOADABLE).
  { key: "webhooks", select: (c) => c.webhooks.map(({ url: _url, secret: _secret, headers: _headers, ...rest }) => rest), why: "the webhook dispatcher and its per-hook state are built at startup" },
  { key: "secrets", select: (c) => c.secrets, why: "the secret providers and the refresh schedule are built at startup" },
  // Everything but the keys, which are swapped in place (see RELOADABLE).
  { key: "management", select: ({ management: { apiKeys: _apiKeys, keys: _keys, ...rest } }) => rest, why: "the management listener is already bound" },
  { key: "dashboard", select: (c) => withoutDashboardCredentials(c), why: "the dashboard listener is already bound" },
  { key: "metrics", select: (c) => c.metrics, why: "the metrics listener is already bound" },
  // Every listener was handed the stamp when it was built; a new identity part-way through a
  // run would also split one sensor's history in two on a fleet dashboard.
  { key: "sensor", select: (c) => c.sensor, why: "every listener stamps the identity it was built with" },
  { key: "tenants", select: (c) => c.tenants, why: "a tenant's retention is applied to the stores when they are built" },
  // Turning ingest on/off or flipping enforce changes how the blocklist itself is
  // composed (whether a non-enforcing feed child exists at all), which is decided
  // when the engine is built. The feed list and schedule are reloadable; these are not.
  { key: "intel.enabled", select: (c) => c.intel.enabled, why: "the blocklist composition is built at startup" },
  { key: "intel.enforce", select: (c) => c.intel.enforce, why: "whether ingest can reach the firewall is fixed at startup" },
  { key: "intel.export", select: (c) => c.intel.export, why: "the management API reads the export settings when it is built" },
  // The change controller, its history backing and its timers are built once; switching
  // approval on or off mid-run would leave proposals made under the other rule.
  { key: "policy.change", select: (c) => c.policyChange, why: "the policy change controller and its history are built at startup" },
  { key: "audit", select: (c) => c.audit, why: "the audit's windows and timer are built at startup" },
  { key: "oplog", select: (c) => c.oplog, why: "the operator log is opened at startup, and its chain continues in one file" },
  { key: "security.fips", select: (c) => c.security.fips, why: "FIPS mode is checked and the TLS defaults narrowed once, before any listener binds" },
  { key: "triage", select: (c) => c.triage, why: "the triage store is opened and wrapped around the hit store at startup" },
  { key: "cases", select: (c) => c.cases, why: "the case service, its rules, its target timer and ticket sync are built with the triage store at startup" },
  { key: "honeytokens", select: (c) => c.honeytokens, why: "the registry is opened at startup, and the detector and the management API share that one instance" },
  { key: "reputation", select: (c) => c.reputation, why: "the lookup service, its cache and its quotas are built at startup" },
  { key: "cluster", select: (c) => c.cluster, why: "the leader lease and the shared paging groups are set up at startup" },
  { key: "backup.drill", select: (c) => c.backup.drill, why: "the drill timer is started at startup" },
  { key: "blockpush", select: (c) => c.blockpush, why: "the connectors, their lists' state and the approval queue are built at startup" },
  { key: "playbooks", select: (c) => c.playbooks, why: "the playbooks are read and checked, and their runs' state loaded, at startup" },
  { key: "compliance", select: (c) => c.compliance, why: "the evidence route and its signing key are set up with the management API at startup" },
  // Reaching this list means the change was approved (or change control is off): the controller,
  // its state file and the grant store are each opened once.
  { key: "change_control", select: (c) => c.changeControl, why: "the change controller and its state file are opened at startup" },
  { key: "access", select: (c) => c.access, why: "the grant store and its expiry timer are built at startup" },
  // The store's active set reloads on every SIGHUP; where the store is and whom it trusts do not.
  { key: "kits", select: (c) => c.kits, why: "the kit store and its trusted keys are opened at startup (the active set itself reloads on SIGHUP)" },
  {
    key: "detectors.crawler-verification.published_ranges",
    select: (c) => [c.detectors["crawler-verification"].publishedRanges, c.detectors["crawler-verification"].rangesRefreshHours],
    why: "the range refresher is started at startup",
  },
];

/** Sections a reload applies. */
const RELOADABLE: Array<{ key: string; select: (c: HackerpotConfig) => unknown; when?: (running: HackerpotConfig, next: HackerpotConfig) => boolean }> = [
  { key: "detectors", select: (c) => c.detectors },
  // Packs are read and verified again by the detector rebuild; a pack that fails keeps the running detectors.
  { key: "rules", select: (c) => c.rules },
  { key: "engine.shadow_detectors", select: (c) => c.engine.shadowDetectors },
  { key: "responses", select: (c) => c.responses },
  { key: "policy", select: (c) => c.policy },
  { key: "allowlist", select: (c) => c.allowlist },
  // Feeds, schedule, and limits — the poller is rebuilt in place from these.
  { key: "intel", select: (c) => [c.intel.feeds, c.intel.refreshSeconds, c.intel.minScore, c.intel.apiKey, c.intel.ttlSeconds, c.intel.maxEntries] },
  { key: "logging", select: (c) => c.logging },
  { key: "service_tokens", select: (c) => c.serviceTokens },
  // Key rotation and revocation must not wait for a restart: a leaked key stops working on
  // the next SIGHUP. The listener itself is untouched.
  // Only while the API runs before and after: turning it on or off is a restart, and the keys
  // that come with that change are not "applied" to a listener that does not exist.
  { key: "management.keys", select: (c) => [c.management.apiKeys, c.management.keys], when: (a, b) => a.management.enabled && b.management.enabled },
  // Credentials a running sink, dispatcher or dashboard swaps in place, so a rotation (by hand or
  // by `[secrets] refresh_seconds`) needs no restart. Each only while the part runs before and
  // after and nothing but the credential changed; otherwise the restart entry above names it.
  { key: "splunk.token", select: (c) => c.splunk.token, when: (a, b) => a.splunk.enabled && b.splunk.enabled && sameRest("splunk", a, b) },
  { key: "otel.headers", select: (c) => c.otel.headers, when: (a, b) => a.otel.enabled && b.otel.enabled && sameRest("otel", a, b) },
  {
    key: "webhooks.credentials",
    select: (c) => c.webhooks.map((hook) => [hook.url, hook.secret, hook.headers]),
    when: (a, b) => a.webhooks.length > 0 && sameRest("webhooks", a, b),
  },
  {
    key: "dashboard.credentials",
    select: (c) => [c.dashboard.auth, c.dashboard.oidc.clientSecret],
    when: (a, b) => a.dashboard.enabled && b.dashboard.enabled && a.dashboard.auth.kind === b.dashboard.auth.kind && stableKey(withoutDashboardCredentials(a)) === stableKey(withoutDashboardCredentials(b)),
  },
];

/** `[dashboard]` without the credentials that `dashboard.credentials` swaps in place. */
function withoutDashboardCredentials(c: HackerpotConfig): unknown {
  const { auth, oidc, ...rest } = c.dashboard;
  const { clientSecret: _clientSecret, ...oidcRest } = oidc;
  const authShape = auth.kind === "basic" ? { kind: auth.kind, username: auth.username } : { kind: auth.kind };
  return { ...rest, auth: authShape, oidc: oidcRest };
}

/**
 * Whether the restart-only part of a section is unchanged, so its credential can move alone.
 * A credential swapped while the rest of its section waits for a restart would be half-applied.
 */
function sameRest(key: string, a: HackerpotConfig, b: HackerpotConfig): boolean {
  const entry = RESTART_REQUIRED.find((candidate) => candidate.key === key);
  return entry !== undefined && stableKey(entry.select(a)) === stableKey(entry.select(b));
}

/**
 * Stable comparison key. Plain JSON.stringify collapses every RegExp to `{}`, so
 * two different patterns would compare equal and a changed detector regex would
 * look like no change at all.
 */
function stableKey(value: unknown): string {
  return JSON.stringify(value, (_k, v: unknown) => (v instanceof RegExp ? `/${v.source}/${v.flags}` : v)) ?? "";
}

export interface ReloadPlan {
  /** Reloadable sections whose contents differ from the running config. */
  applied: string[];
  /** Changed sections that need a restart, each with the reason. */
  requiresRestart: Array<{ key: string; why: string }>;
  /** True when nothing at all differs — the reload is a no-op. */
  unchanged: boolean;
}

/** Diffs a freshly-parsed config against the running one. Pure; applies nothing. */
export function planReload(running: HackerpotConfig, next: HackerpotConfig): ReloadPlan {
  const applied = RELOADABLE.filter((s) => (s.when?.(running, next) ?? true) && stableKey(s.select(running)) !== stableKey(s.select(next))).map((s) => s.key);
  const requiresRestart = RESTART_REQUIRED.filter((s) => stableKey(s.select(running)) !== stableKey(s.select(next))).map((s) => ({ key: s.key, why: s.why }));
  return { applied, requiresRestart, unchanged: applied.length === 0 && requiresRestart.length === 0 };
}

/**
 * Where a reload takes each part of the resolved configuration, by path as `hackerpot config`
 * prints it (`management.apiKeys`, `webhooks[0].secret`): applied live, or not until a restart.
 * The path form of `RELOADABLE` above, for `hackerpot config diff --live`, which compares two
 * printed configurations rather than two parsed ones. The conditions some entries carry there
 * (a credential moves alone only while the rest of its section is unchanged) are not repeated:
 * the diff names every changed path, and the restart-only neighbour shows as one.
 */
const RELOADABLE_PATHS: readonly (string | RegExp)[] = [
  "detectors",
  "rules",
  "engine.shadowDetectors",
  "responses",
  "policy",
  "allowlist",
  "intel.feeds",
  "intel.refreshSeconds",
  "intel.minScore",
  "intel.apiKey",
  "intel.ttlSeconds",
  "intel.maxEntries",
  "logging",
  "serviceTokens",
  "management.apiKeys",
  "management.keys",
  "splunk.token",
  "otel.headers",
  /^webhooks\[\d+\]\.(url|secret|headers)(\.|\[|$)/,
  "dashboard.auth.token",
  "dashboard.auth.password",
  "dashboard.oidc.clientSecret",
];

/** Paths a reload neither applies nor refuses: where the file came from, and notes about it. */
const NOT_SETTINGS = ["source", "deprecations"];

/**
 * Whether a change at this path is applied by a reload (`hot`), needs a restart (`restart`), or
 * is not a setting at all (`none`).
 * @experimental
 */
export function reloadClassOf(path: string): "hot" | "restart" | "none" {
  const under = (prefix: string): boolean => path === prefix || path.startsWith(`${prefix}.`) || path.startsWith(`${prefix}[`);
  if (NOT_SETTINGS.some(under)) return "none";
  // A restart entry nested under a reloadable section wins: `intel.enabled` is not `intel.feeds`.
  if (RELOADABLE_PATHS.some((entry) => (typeof entry === "string" ? under(entry) : entry.test(path)))) {
    if (path.startsWith("detectors.crawler-verification.publishedRanges") || path.startsWith("detectors.crawler-verification.rangesRefreshHours")) return "restart";
    return "hot";
  }
  return "restart";
}
