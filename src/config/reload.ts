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
  { key: "splunk", select: (c) => c.splunk, why: "the Splunk sink and its queue are built at startup" },
  { key: "kafka", select: (c) => c.kafka, why: "the Kafka producer is connected at startup" },
  { key: "otel", select: (c) => c.otel, why: "the OpenTelemetry exporter and its push timer are built at startup" },
  // Everything but the keys, which are swapped in place (see RELOADABLE).
  { key: "management", select: ({ management: { apiKeys: _apiKeys, keys: _keys, ...rest } }) => rest, why: "the management listener is already bound" },
  { key: "dashboard", select: (c) => c.dashboard, why: "the dashboard listener is already bound" },
  { key: "metrics", select: (c) => c.metrics, why: "the metrics listener is already bound" },
  // Every listener was handed the stamp when it was built; a new identity part-way through a
  // run would also split one sensor's history in two on a fleet dashboard.
  { key: "sensor", select: (c) => c.sensor, why: "every listener stamps the identity it was built with" },
  // Turning ingest on/off or flipping enforce changes how the blocklist itself is
  // composed (whether a non-enforcing feed child exists at all), which is decided
  // when the engine is built. The feed list and schedule are reloadable; these are not.
  { key: "intel.enabled", select: (c) => c.intel.enabled, why: "the blocklist composition is built at startup" },
  { key: "intel.enforce", select: (c) => c.intel.enforce, why: "whether ingest can reach the firewall is fixed at startup" },
  { key: "intel.export", select: (c) => c.intel.export, why: "the management API reads the export settings when it is built" },
  { key: "audit", select: (c) => c.audit, why: "the audit's windows and timer are built at startup" },
  { key: "oplog", select: (c) => c.oplog, why: "the operator log is opened at startup, and its chain continues in one file" },
  {
    key: "detectors.crawler-verification.published_ranges",
    select: (c) => [c.detectors["crawler-verification"].publishedRanges, c.detectors["crawler-verification"].rangesRefreshHours],
    why: "the range refresher is started at startup",
  },
];

/** Sections a reload applies. */
const RELOADABLE: Array<{ key: string; select: (c: HackerpotConfig) => unknown; when?: (running: HackerpotConfig, next: HackerpotConfig) => boolean }> = [
  { key: "detectors", select: (c) => c.detectors },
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
];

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
