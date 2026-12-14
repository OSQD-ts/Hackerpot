import type { Section } from "./reader.js";
import { isIndirectSecret } from "../secrets/refs.js";
import { CASE_SEVERITIES, type CaseSeverity } from "../triage/cases.js";
import { TRIAGE_STATUSES, type TriageStatus } from "../triage/types.js";

/**
 * `[cases.sync]`, `[cases.sync.jira]` and `[cases.sync.servicenow]`: two-way ticket sync.
 *
 * Each system has its own connection settings rather than borrowing `[jira]` or `[servicenow]`:
 * the paging sinks file incidents into one project with one account, and a case queue is often
 * another project worked by people with their own accounts, so a deployment can run either, or
 * both, without one changing what the other does. The status and user tables are refused at
 * startup when a value is not a case status, so a typo is not discovered as a ticket that never
 * moves.
 */

/** @experimental */
export interface CaseSyncCommonConfig {
  enabled: boolean;
  /** The severity from which an open case gets a ticket by itself; `off` leaves it to a request. */
  openAt: CaseSeverity | "off";
  /** Copy comments both ways. */
  comments: boolean;
  /** HMAC or shared secret the inbound webhook carries. Empty: no webhook is accepted. */
  webhookSecret: string;
  /** Case owner → remote user. */
  users: Record<string, string>;
  timeoutMs: number;
  /** Path to a PEM CA bundle. */
  ca: string;
}

/** @experimental */
export interface CaseSyncJiraConfig extends CaseSyncCommonConfig {
  baseUrl: string;
  deployment: "cloud" | "datacenter";
  email: string;
  apiToken: string;
  pat: string;
  project: string;
  issueType: string;
  labels: string[];
  /** `hmac` (a system webhook's X-Hub-Signature) or `jwt` (a Connect app's Authorization: JWT). */
  webhookAuth: "hmac" | "jwt";
  /** Jira status name → case status. */
  inbound: Record<string, TriageStatus>;
  /** Case status → transition (or destination status) name. */
  outbound: Partial<Record<TriageStatus, string>>;
}

/** @experimental */
export interface CaseSyncServiceNowConfig extends CaseSyncCommonConfig {
  instance: string;
  username: string;
  password: string;
  clientId: string;
  clientSecret: string;
  table: string;
  assignmentGroup: string;
  category: string;
  commentField: "work_notes" | "comments";
  closeCode: string;
  /** State code → case status. */
  inbound: Record<string, TriageStatus>;
  /** Case status → state code. */
  outbound: Partial<Record<TriageStatus, string>>;
}

/** `[cases.sync]`. @experimental */
export interface CaseSyncConfig {
  enabled: boolean;
  /** Poll for changes this often, in seconds; 0 relies on webhooks alone. */
  pollSeconds: number;
  /** A webhook whose timestamp is further than this from now is refused. */
  webhookWindowSeconds: number;
  /** Pushes waiting at most. */
  maxQueue: number;
  /** Attempts per push. */
  maxRetries: number;
  jira: CaseSyncJiraConfig;
  servicenow: CaseSyncServiceNowConfig;
}

const DEFAULT_JIRA_INBOUND: Record<string, TriageStatus> = { "To Do": "new", Open: "new", Backlog: "new", "In Progress": "acknowledged", "In Review": "acknowledged", Done: "resolved", Closed: "resolved", Resolved: "resolved", "Won't Do": "false_positive" };
const DEFAULT_JIRA_OUTBOUND: Partial<Record<TriageStatus, string>> = { new: "To Do", acknowledged: "In Progress", resolved: "Done" };
/** ServiceNow's incident states: 1 New, 2 In Progress, 3 On Hold, 6 Resolved, 7 Closed, 8 Canceled. */
const DEFAULT_SN_INBOUND: Record<string, TriageStatus> = { "1": "new", "2": "acknowledged", "3": "acknowledged", "6": "resolved", "7": "resolved", "8": "false_positive" };
const DEFAULT_SN_OUTBOUND: Partial<Record<TriageStatus, string>> = { new: "1", acknowledged: "2", resolved: "6", false_positive: "8" };

function common(): CaseSyncCommonConfig {
  return { enabled: false, openAt: "off", comments: true, webhookSecret: "", users: {}, timeoutMs: 10_000, ca: "" };
}

/** The defaults: off, with the stock Jira workflow and ServiceNow incident states mapped. @experimental */
export function defaultCaseSyncConfig(): CaseSyncConfig {
  return {
    enabled: false,
    pollSeconds: 0,
    webhookWindowSeconds: 300,
    maxQueue: 1000,
    maxRetries: 3,
    jira: { ...common(), baseUrl: "", deployment: "cloud", email: "", apiToken: "", pat: "", project: "", issueType: "Task", labels: [], webhookAuth: "hmac", inbound: { ...DEFAULT_JIRA_INBOUND }, outbound: { ...DEFAULT_JIRA_OUTBOUND } },
    servicenow: { ...common(), instance: "", username: "", password: "", clientId: "", clientSecret: "", table: "incident", assignmentGroup: "", category: "security", commentField: "work_notes", closeCode: "Resolved by caller", inbound: { ...DEFAULT_SN_INBOUND }, outbound: { ...DEFAULT_SN_OUTBOUND } },
  };
}

function parseCommon(section: Section, d: CaseSyncCommonConfig): CaseSyncCommonConfig {
  const config: CaseSyncCommonConfig = {
    enabled: section.boolean("enabled", d.enabled),
    openAt: section.enum("open_at", ["off", ...CASE_SEVERITIES] as const, "off"),
    comments: section.boolean("comments", d.comments),
    webhookSecret: section.string("webhook_secret", d.webhookSecret),
    users: section.stringTable("users") ?? {},
    timeoutMs: section.integer("timeout_ms", d.timeoutMs),
    ca: section.string("ca", d.ca),
  };
  if (config.timeoutMs < 100 || config.timeoutMs > 120_000) section.fail("timeout_ms", `must be from 100 to 120000, got ${config.timeoutMs}`);
  if (Object.keys(config.users).length > 1000) section.fail("users", "at most 1000 users");
  const remote = Object.values(config.users);
  // Two owners on one remote user would make the way back ambiguous.
  const twice = remote.find((user, i) => remote.indexOf(user) !== i);
  if (twice !== undefined) section.fail("users", `"${twice.slice(0, 64)}" is mapped from two owners, so a change made by it could not be mapped back`);
  // A secret shorter than this is guessable by anyone who can reach the route.
  if (config.enabled && config.webhookSecret !== "" && !isIndirectSecret(config.webhookSecret) && config.webhookSecret.length < 16) section.fail("webhook_secret", "must be at least 16 characters");
  return config;
}

/** A status table: each value a case status, each key one of `keys` when given. */
function statusTable(section: Section, key: string, fallback: Record<string, TriageStatus>): Record<string, TriageStatus> {
  const raw = section.stringTable(key);
  if (raw === undefined) return { ...fallback };
  for (const [name, status] of Object.entries(raw)) if (!(TRIAGE_STATUSES as readonly string[]).includes(status)) section.fail(`${key}.${name}`, `must be a case status (${TRIAGE_STATUSES.join(", ")}), got "${status}"`);
  return raw as Record<string, TriageStatus>;
}

function outboundTable(section: Section, key: string, fallback: Partial<Record<TriageStatus, string>>): Partial<Record<TriageStatus, string>> {
  const raw = section.stringTable(key);
  if (raw === undefined) return { ...fallback };
  for (const name of Object.keys(raw)) if (!(TRIAGE_STATUSES as readonly string[]).includes(name)) section.fail(`${key}.${name}`, `is not a case status; use ${TRIAGE_STATUSES.join(", ")}`);
  return raw as Partial<Record<TriageStatus, string>>;
}

/** `[cases.sync]`. `casesEnabled` because a sync without cases has nothing to keep in step. @experimental */
export function parseCaseSync(section: Section, casesEnabled: boolean): CaseSyncConfig {
  const d = defaultCaseSyncConfig();
  const config: CaseSyncConfig = {
    enabled: section.boolean("enabled", d.enabled),
    pollSeconds: section.duration("poll_seconds", d.pollSeconds),
    webhookWindowSeconds: section.duration("webhook_window_seconds", d.webhookWindowSeconds),
    maxQueue: section.integer("max_queue", d.maxQueue),
    maxRetries: section.integer("max_retries", d.maxRetries),
    jira: d.jira,
    servicenow: d.servicenow,
  };
  if (config.pollSeconds !== 0 && (config.pollSeconds < 30 || config.pollSeconds > 3600)) section.fail("poll_seconds", `must be 0 (webhooks only) or from 30 to 3600, got ${config.pollSeconds}`);
  if (config.webhookWindowSeconds < 30 || config.webhookWindowSeconds > 3600) section.fail("webhook_window_seconds", `must be from 30 to 3600, got ${config.webhookWindowSeconds}`);
  if (config.maxQueue < 1 || config.maxQueue > 100_000) section.fail("max_queue", `must be from 1 to 100000, got ${config.maxQueue}`);
  if (config.maxRetries < 1 || config.maxRetries > 10) section.fail("max_retries", `must be from 1 to 10, got ${config.maxRetries}`);

  const j = section.section("jira");
  const jira: CaseSyncJiraConfig = {
    ...parseCommon(j, d.jira),
    baseUrl: j.string("base_url", ""),
    deployment: j.enum("deployment", ["cloud", "datacenter"] as const, "cloud"),
    email: j.string("email", ""),
    apiToken: j.string("api_token", ""),
    pat: j.string("pat", ""),
    project: j.string("project", ""),
    issueType: j.string("issue_type", "Task"),
    labels: j.stringArray("labels", []),
    webhookAuth: j.enum("webhook_auth", ["hmac", "jwt"] as const, "hmac"),
    inbound: statusTable(j, "inbound", d.jira.inbound),
    outbound: outboundTable(j, "outbound", d.jira.outbound),
  };
  if (jira.enabled) {
    if (!/^https?:\/\//i.test(jira.baseUrl)) j.fail("base_url", "is required: the Jira site, https://…");
    if (!/^[A-Z][A-Z0-9_]{0,254}$/.test(jira.project)) j.fail("project", `must be a project key such as "SOC", got "${jira.project}"`);
    if (jira.pat === "" && (jira.email === "" || jira.apiToken === "")) j.fail("api_token", "needs email and api_token, or pat");
  }
  if (jira.labels.some((label) => label === "" || /\s/.test(label))) j.fail("labels", "a Jira label cannot be empty or contain whitespace");
  j.done();

  const s = section.section("servicenow");
  const servicenow: CaseSyncServiceNowConfig = {
    ...parseCommon(s, d.servicenow),
    instance: s.string("instance", ""),
    username: s.string("username", ""),
    password: s.string("password", ""),
    clientId: s.string("client_id", ""),
    clientSecret: s.string("client_secret", ""),
    table: s.string("table", "incident"),
    assignmentGroup: s.string("assignment_group", ""),
    category: s.string("category", "security"),
    commentField: s.enum("comment_field", ["work_notes", "comments"] as const, "work_notes"),
    closeCode: s.string("close_code", "Resolved by caller"),
    inbound: statusTable(s, "inbound", d.servicenow.inbound),
    outbound: outboundTable(s, "outbound", d.servicenow.outbound),
  };
  if (servicenow.enabled) {
    if (servicenow.instance === "") s.fail("instance", "is required: the instance name or its URL");
    if (servicenow.clientId === "" && (servicenow.username === "" || servicenow.password === "")) s.fail("password", "needs username and password, or client_id and client_secret");
    if (servicenow.clientId !== "" && servicenow.clientSecret === "") s.fail("client_secret", "is required with client_id");
  }
  if (!/^[a-z0-9_]+$/i.test(servicenow.table)) s.fail("table", "must be a table name");
  for (const [state] of Object.entries(servicenow.inbound)) if (!/^-?\d{1,4}$/.test(state)) s.fail(`inbound.${state}`, "keys are state codes such as 1, 2, 6");
  for (const [status, state] of Object.entries(servicenow.outbound)) if (!/^-?\d{1,4}$/.test(state ?? "")) s.fail(`outbound.${status}`, `must be a state code such as "6", got "${state}"`);
  s.done();

  config.jira = jira;
  config.servicenow = servicenow;
  if (config.enabled) {
    if (!casesEnabled) section.fail("enabled", "needs [cases] enabled = true");
    if (!jira.enabled && !servicenow.enabled) section.fail("enabled", "is on but neither [cases.sync.jira] nor [cases.sync.servicenow] is enabled, so nothing is kept in step");
    // Neither a webhook nor a poll: a change made on the ticket would never arrive.
    if (config.pollSeconds === 0 && jira.enabled && jira.webhookSecret === "") j.fail("webhook_secret", "is required when [cases.sync] poll_seconds = 0: without it no change made in Jira would ever arrive");
    if (config.pollSeconds === 0 && servicenow.enabled && servicenow.webhookSecret === "") s.fail("webhook_secret", "is required when [cases.sync] poll_seconds = 0: without it no change made in ServiceNow would ever arrive");
  }
  section.done();
  return config;
}
