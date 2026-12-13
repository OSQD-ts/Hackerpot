import type { Section } from "./reader.js";
import { PAGERDUTY_EVENTS_URL } from "../notify/pagerduty.js";
import { parseOpsgenieResponder } from "../notify/opsgenie.js";
import { JIRA_FIELD_ID, JIRA_PROJECT_KEY } from "../notify/jira.js";
import type { PagingGroupBy, PagingLevel } from "../notify/paging.js";

/**
 * `[pagerduty]`, `[opsgenie]`, `[servicenow]` and `[jira]`: the paging and ticketing sinks.
 *
 * Kept beside the schema rather than in it because the four share a dozen keys and their own
 * validation, and because the schema module is already the longest in the tree. Read by
 * `parseConfig` exactly like every other section: each key consumed through the `Section`
 * accessors, and an unknown key a startup error.
 */

/**
 * The keys every paging sink shares: what opens an alert, and how alerts are folded and bounded.
 * @experimental
 */
export interface PagingCommonConfig {
  enabled: boolean;
  /** Only incidents carrying proof open alerts. */
  proofOnly: boolean;
  /** With `proofOnly` off: the total score an incident needs. Proof always passes. */
  minScore: number;
  /** Total score at which an unproven incident maps to the `high` level. */
  highScore: number;
  redact: boolean;
  maskIp: boolean;
  /** What one alert covers. */
  groupBy: PagingGroupBy;
  /** New alerts and updates per hour, across every group. 0 = no cap. */
  maxPerHour: number;
  /** Follow-ups per open group per `updateWindowSeconds`. */
  maxUpdates: number;
  updateWindowSeconds: number;
  /** Resolve after this much silence from a group. 0 = never. */
  resolveAfterSeconds: number;
  /** Forget a group after this much silence. */
  groupTtlSeconds: number;
  maxGroups: number;
  /** Requests waiting at most; past it new ones are dropped and counted. */
  maxQueued: number;
  timeoutMs: number;
  /** Attempts per request before it is dropped. */
  maxRetries: number;
  /** Path to a PEM CA bundle. Empty uses the system store. */
  ca: string;
}

/** @experimental */
export interface PagerDutyConfig extends PagingCommonConfig {
  /** Events API v2 integration key. `PAGERDUTY_ROUTING_KEY` overrides it. */
  routingKey: string;
  url: string;
  severity: Record<PagingLevel, "critical" | "error" | "warning" | "info">;
  component: string;
  group: string;
}

/** @experimental */
export interface OpsgenieConfig extends PagingCommonConfig {
  /** API integration key. `OPSGENIE_API_KEY` overrides it. */
  apiKey: string;
  region: "us" | "eu";
  /** Empty uses the region's API. */
  url: string;
  /** `team:<name>`, `user:<username>`, `escalation:<name>`, `schedule:<name>`. */
  responders: string[];
  tags: string[];
  priority: Record<PagingLevel, "P1" | "P2" | "P3" | "P4" | "P5">;
}

/** @experimental */
export interface ServiceNowConfig extends PagingCommonConfig {
  /** Instance name or base URL. */
  instance: string;
  username: string;
  /** `SERVICENOW_PASSWORD` overrides it. */
  password: string;
  clientId: string;
  /** `SERVICENOW_CLIENT_SECRET` overrides it. */
  clientSecret: string;
  table: string;
  assignmentGroup: string;
  caller: string;
  category: string;
  urgency: Record<PagingLevel, "1" | "2" | "3">;
  impact: Record<PagingLevel, "1" | "2" | "3">;
  autoClose: boolean;
  closeCode: string;
}

/** @experimental */
export interface JiraConfig extends PagingCommonConfig {
  baseUrl: string;
  deployment: "cloud" | "datacenter";
  email: string;
  /** `JIRA_API_TOKEN` overrides it. */
  apiToken: string;
  /** `JIRA_PAT` overrides it. */
  pat: string;
  project: string;
  issueType: string;
  labels: string[];
  /** Priority names per level; a level absent leaves the project's default. */
  priority: Partial<Record<PagingLevel, string>>;
  /** Field id → template. */
  fields: Record<string, string>;
  autoClose: boolean;
  closeTransition: string;
}

const LEVELS: readonly PagingLevel[] = ["proof", "high", "low"];
/**
 * Ceilings: each is a bound on memory or on requests, and past it the setting stops meaning anything.
 * @experimental
 */
export const MAX_PAGING_GROUPS = 100_000;
/** @experimental */
export const MAX_PAGING_QUEUED = 10_000;
const MAX_RETRIES = 10;

function parsePagingCommon(section: Section, enabledByDefault: boolean): PagingCommonConfig {
  const config: PagingCommonConfig = {
    enabled: section.boolean("enabled", enabledByDefault),
    proofOnly: section.boolean("proof_only", true),
    minScore: section.integer("min_score", 0),
    highScore: section.integer("high_score", 40),
    redact: section.boolean("redact", true),
    maskIp: section.boolean("mask_ip", false),
    groupBy: section.enum("group_by", ["source_detector", "source", "actor", "detector"] as const, "source_detector"),
    maxPerHour: section.integer("max_per_hour", 20),
    maxUpdates: section.integer("max_updates", 3),
    updateWindowSeconds: section.duration("update_window", 3600),
    resolveAfterSeconds: section.duration("resolve_after", 0),
    groupTtlSeconds: section.duration("group_ttl", 86_400),
    maxGroups: section.integer("max_groups", 1000),
    maxQueued: section.integer("max_queued", 100),
    timeoutMs: section.integer("timeout_ms", 10_000),
    maxRetries: section.integer("max_retries", 3),
    ca: section.string("ca", ""),
  };
  if (config.updateWindowSeconds < 1) section.fail("update_window", "must be at least 1 second");
  if (config.groupTtlSeconds < 60) section.fail("group_ttl", "must be at least 60 seconds, or every incident opens a new alert");
  // A group forgotten before it falls quiet long enough is never resolved: the setting would do nothing.
  if (config.resolveAfterSeconds > config.groupTtlSeconds) section.fail("resolve_after", `(${config.resolveAfterSeconds}s) must not exceed group_ttl (${config.groupTtlSeconds}s), or groups are forgotten before they could be resolved`);
  if (config.maxGroups < 1 || config.maxGroups > MAX_PAGING_GROUPS) section.fail("max_groups", `must be between 1 and ${MAX_PAGING_GROUPS}, got ${config.maxGroups}`);
  if (config.maxQueued < 1 || config.maxQueued > MAX_PAGING_QUEUED) section.fail("max_queued", `must be between 1 and ${MAX_PAGING_QUEUED}, got ${config.maxQueued}`);
  if (config.timeoutMs < 1) section.fail("timeout_ms", "must be at least 1: a request with no deadline holds the queue forever against a service that stops answering");
  if (config.maxRetries < 1 || config.maxRetries > MAX_RETRIES) section.fail("max_retries", `must be between 1 and ${MAX_RETRIES}, got ${config.maxRetries}`);
  return config;
}

/** A `{ proof, high, low }` table, each value one of `allowed`, with the defaults filling what is left out. */
function levelTable<T extends string>(section: Section, key: string, allowed: readonly T[], defaults: Record<PagingLevel, T>): Record<PagingLevel, T> {
  const table = section.stringTable(key) ?? {};
  const result = { ...defaults };
  for (const [level, value] of Object.entries(table)) {
    if (!(LEVELS as readonly string[]).includes(level)) section.fail(`${key}.${level}`, `is not a level; use ${LEVELS.join(", ")}`);
    if (!allowed.includes(value as T)) section.fail(`${key}.${level}`, `must be one of ${allowed.map((a) => `"${a}"`).join(", ")}, got "${value}"`);
    result[level as PagingLevel] = value as T;
  }
  return result;
}

function httpUrl(section: Section, key: string, value: string): void {
  if (value !== "" && !/^https?:\/\//i.test(value)) section.fail(key, `must be an http(s) URL, got "${value}"`);
}

/** @experimental */
export function parsePagerDuty(section: Section): PagerDutyConfig {
  const routingKey = section.string("routing_key", "");
  const config: PagerDutyConfig = {
    ...parsePagingCommon(section, routingKey !== ""),
    routingKey,
    url: section.string("url", PAGERDUTY_EVENTS_URL),
    severity: levelTable(section, "severity", ["critical", "error", "warning", "info"] as const, { proof: "critical", high: "error", low: "warning" }),
    component: section.string("component", ""),
    group: section.string("group", ""),
  };
  httpUrl(section, "url", config.url);
  if (config.url === "") section.fail("url", "must not be empty");
  // The routing key is checked after the environment is applied (PAGERDUTY_ROUTING_KEY), in env.ts.
  section.done();
  return config;
}

/** @experimental */
export function parseOpsgenie(section: Section): OpsgenieConfig {
  const apiKey = section.string("api_key", "");
  const config: OpsgenieConfig = {
    ...parsePagingCommon(section, apiKey !== ""),
    apiKey,
    region: section.enum("region", ["us", "eu"] as const, "us"),
    url: section.string("url", ""),
    responders: section.stringArray("responders", []),
    tags: section.stringArray("tags", []),
    priority: levelTable(section, "priority", ["P1", "P2", "P3", "P4", "P5"] as const, { proof: "P1", high: "P2", low: "P3" }),
  };
  httpUrl(section, "url", config.url);
  const bad = config.responders.filter((spec) => parseOpsgenieResponder(spec) === undefined);
  if (bad.length > 0) section.fail("responders", `${bad.join(", ")} is not team:<name>, user:<username>, escalation:<name> or schedule:<name>`);
  if (config.tags.length > 20) section.fail("tags", "lists more than 20 tags");
  section.done();
  return config;
}

/** @experimental */
export function parseServiceNow(section: Section): ServiceNowConfig {
  const instance = section.string("instance", "");
  const config: ServiceNowConfig = {
    ...parsePagingCommon(section, instance !== ""),
    instance,
    username: section.string("username", ""),
    password: section.string("password", ""),
    clientId: section.string("client_id", ""),
    clientSecret: section.string("client_secret", ""),
    table: section.string("table", "incident"),
    assignmentGroup: section.string("assignment_group", ""),
    caller: section.string("caller", ""),
    category: section.string("category", "security"),
    urgency: levelTable(section, "urgency", ["1", "2", "3"] as const, { proof: "1", high: "2", low: "3" }),
    impact: levelTable(section, "impact", ["1", "2", "3"] as const, { proof: "2", high: "2", low: "3" }),
    autoClose: section.boolean("auto_close", false),
    closeCode: section.string("close_code", "Resolved by caller"),
  };
  if (config.enabled && config.instance === "") section.fail("instance", "is required when the ServiceNow sink is enabled");
  if (config.instance !== "" && !/^https?:\/\//i.test(config.instance) && !/^[a-z0-9][a-z0-9-]*$/i.test(config.instance)) section.fail("instance", `must be an instance name (acme for acme.service-now.com) or an http(s) URL, got "${config.instance}"`);
  if (!/^[a-z0-9_]+$/i.test(config.table)) section.fail("table", `"${config.table}" is not a table name`);
  if (config.enabled && config.clientId === "" && config.username === "") section.fail("username", "is required when the ServiceNow sink is enabled, unless client_id is set for OAuth");
  // The password and client secret are checked after the environment is applied, in env.ts.
  section.done();
  return config;
}

/** @experimental */
export function parseJira(section: Section): JiraConfig {
  const baseUrl = section.string("base_url", "");
  const priority = section.stringTable("priority") ?? {};
  for (const level of Object.keys(priority)) if (!(LEVELS as readonly string[]).includes(level)) section.fail(`priority.${level}`, `is not a level; use ${LEVELS.join(", ")}`);
  const config: JiraConfig = {
    ...parsePagingCommon(section, baseUrl !== ""),
    baseUrl,
    deployment: section.enum("deployment", ["cloud", "datacenter"] as const, "cloud"),
    email: section.string("email", ""),
    apiToken: section.string("api_token", ""),
    pat: section.string("pat", ""),
    project: section.string("project", ""),
    issueType: section.string("issue_type", "Task"),
    labels: section.stringArray("labels", []),
    priority: priority as Partial<Record<PagingLevel, string>>,
    fields: section.stringTable("fields") ?? {},
    autoClose: section.boolean("auto_close", false),
    closeTransition: section.string("close_transition", "Done"),
  };
  httpUrl(section, "base_url", config.baseUrl);
  if (config.enabled) {
    if (config.baseUrl === "") section.fail("base_url", "is required when the Jira sink is enabled");
    if (!JIRA_PROJECT_KEY.test(config.project)) section.fail("project", `must be a project key such as "SEC", got "${config.project}"`);
  }
  const spaced = config.labels.filter((label) => label === "" || /\s/.test(label));
  if (spaced.length > 0) section.fail("labels", "a Jira label cannot be empty or contain whitespace");
  const badFields = Object.keys(config.fields).filter((field) => !JIRA_FIELD_ID.test(field));
  if (badFields.length > 0) section.fail("fields", `${badFields.join(", ")} is not a field id (customfield_10010, or a system field name)`);
  // The credentials are checked after the environment is applied (JIRA_API_TOKEN, JIRA_PAT), in env.ts.
  section.done();
  return config;
}
