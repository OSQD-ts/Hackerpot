import type { Section } from "./reader.js";
import { CHANGE_AREAS } from "../change-control/areas.js";

/**
 * `[change_control]` and `[access]`: four-eyes approval for risky configuration, and
 * time-limited elevation on the management API. Parsed here rather than in `schema.ts` so the
 * two sections and their cross-checks are read in one place. Both off by default.
 */

/**
 * `[change_control]`. See docs/operations/change-control.md.
 * @experimental
 */
export interface ChangeControlConfig {
  enabled: boolean;
  /** Where the approved values of each protected area and the pending changes are kept. */
  statePath: string;
  /** The areas held for approval. `change_control` itself always is. */
  areas: string[];
  /** Approvals needed from people other than the proposer. One more for a change nobody claimed. */
  approversMin: number;
  /** Seconds a pending change waits before it expires. */
  pendingTtlSeconds: number;
  /** Seconds after which a pending change counts as overdue on `/metrics`. */
  alertAfterSeconds: number;
  /** Let a proposer approve their own change, with a reason, recorded as break-glass. */
  breakGlass: boolean;
}

/**
 * `[access]`: time-limited elevation of a management identity's scopes.
 * @experimental
 */
export interface AccessConfig {
  enabled: boolean;
  /** Where requests and grants are kept, so a grant survives a restart and still expires. */
  statePath: string;
  /** Longest grant that may be requested, in seconds. */
  maxDurationSeconds: number;
  /** Seconds a request waits for approval before it expires. */
  requestTtlSeconds: number;
}

/** Where the state lives when the file does not say: beside the other local output. @experimental */
export const DEFAULT_CHANGE_CONTROL_STATE = "data/change-control.json";
export const DEFAULT_ACCESS_STATE = "data/access-grants.json";

/** @experimental */
export function defaultChangeControlConfig(): ChangeControlConfig {
  return { enabled: false, statePath: DEFAULT_CHANGE_CONTROL_STATE, areas: [...CHANGE_AREAS], approversMin: 1, pendingTtlSeconds: 7 * 86_400, alertAfterSeconds: 86_400, breakGlass: false };
}

/** @experimental */
export function defaultAccessConfig(): AccessConfig {
  return { enabled: false, statePath: DEFAULT_ACCESS_STATE, maxDurationSeconds: 4 * 3600, requestTtlSeconds: 3600 };
}

/** `[change_control]`. Every bound refused rather than clamped. */
export function parseChangeControl(section: Section): ChangeControlConfig {
  const d = defaultChangeControlConfig();
  const config: ChangeControlConfig = {
    enabled: section.boolean("enabled", d.enabled),
    statePath: section.string("state_path", d.statePath),
    areas: section.stringArray("areas", d.areas),
    approversMin: section.integer("approvers_min", d.approversMin),
    pendingTtlSeconds: section.duration("pending_ttl", d.pendingTtlSeconds),
    alertAfterSeconds: section.duration("alert_after", d.alertAfterSeconds),
    breakGlass: section.boolean("break_glass", d.breakGlass),
  };
  const unknown = config.areas.filter((area) => !(CHANGE_AREAS as readonly string[]).includes(area));
  if (unknown.length > 0) section.fail("areas", `${unknown.map((area) => `"${area}"`).join(", ")} is not an area; use ${CHANGE_AREAS.join(", ")}`);
  if (config.statePath === "") section.fail("state_path", "is empty: pending changes and the approved values must survive a restart, or a restart would apply what nobody approved");
  if (config.approversMin < 1 || config.approversMin > 5) section.fail("approvers_min", `must be between 1 and 5, got ${config.approversMin}`);
  if (config.pendingTtlSeconds < 60) section.fail("pending_ttl", "must be at least a minute");
  if (config.alertAfterSeconds < 60) section.fail("alert_after", "must be at least a minute");
  section.done();
  return config;
}

/** `[access]`. */
export function parseAccess(section: Section): AccessConfig {
  const d = defaultAccessConfig();
  const config: AccessConfig = {
    enabled: section.boolean("enabled", d.enabled),
    statePath: section.string("state_path", d.statePath),
    maxDurationSeconds: section.duration("max_duration", d.maxDurationSeconds),
    requestTtlSeconds: section.duration("request_ttl", d.requestTtlSeconds),
  };
  if (config.statePath === "") section.fail("state_path", "is empty: a grant kept only in memory would outlive nothing, and one made before a restart could not be revoked after it");
  // A day is the ceiling: a longer standing need is a key with that scope, reviewed as one.
  if (config.maxDurationSeconds < 60 || config.maxDurationSeconds > 86_400) section.fail("max_duration", `must be between 1m and 24h, got ${config.maxDurationSeconds}s`);
  if (config.requestTtlSeconds < 60 || config.requestTtlSeconds > 7 * 86_400) section.fail("request_ttl", `must be between 1m and 7d, got ${config.requestTtlSeconds}s`);
  section.done();
  return config;
}
