import {
  contentLines,
  expectOk,
  type PagingAdapter,
  type PagingContent,
  type PagingGroupRef,
  type PagingLevel,
  type PagingResolution,
  PagingSink,
  type PagingSinkOptions,
  pagingRequest,
  parseJson,
  resolutionText,
  serviceNowText,
  suppressedText,
} from "./paging.js";

/**
 * ServiceNow incidents through the Table API.
 *
 * One incident per group, its `correlation_id` the group's dedup key. Before opening, the sink
 * asks for an active incident with that correlation id, once per group (the group remembers the
 * `sys_id` it found or made), so a restart here adds to the ticket already open rather than
 * opening a second. Follow-ups are work notes. A quiet group gets a work note saying so and
 * stays open: a ticket belongs to the people working it, and closing one is `autoClose`'s
 * decision, off by default.
 *
 * Every value is plain text with controls stripped and `[code]` broken, so a quoted path cannot
 * become markup in a journal field.
 */

/**
 * ServiceNow's 1 (high) to 3 (low).
 * @experimental
 */
export type ServiceNowLevel = "1" | "2" | "3";

/** @experimental */
export interface ServiceNowSinkOptions extends PagingSinkOptions {
  /** The instance name (`acme` for acme.service-now.com) or its full base URL. */
  instance: string;
  /** Basic auth. */
  username?: string;
  password?: string;
  /** OAuth client credentials, used instead of basic auth when set. */
  clientId?: string;
  clientSecret?: string;
  /** The table incidents are written to. Default `incident`. */
  table?: string;
  /** `assignment_group`: a sys_id or a name. */
  assignmentGroup?: string;
  /** `caller_id`: a sys_id or a user name. */
  caller?: string;
  /** `category`. Default `security`. */
  category?: string;
  /** Urgency per level. Default proof 1, high 2, low 3. */
  urgency?: Partial<Record<PagingLevel, ServiceNowLevel>>;
  /** Impact per level. Default proof 2, high 2, low 3. */
  impact?: Partial<Record<PagingLevel, ServiceNowLevel>>;
  /** Resolve the incident (state 6) after `resolveAfterMs` instead of only noting it. Default false. */
  autoClose?: boolean;
  /** `close_code` for an automatic close. Default "Resolved by caller". */
  closeCode?: string;
  /** PEM CA bundle, for an on-premises instance behind a private CA. */
  ca?: string | Buffer;
}

const DEFAULT_URGENCY: Record<PagingLevel, ServiceNowLevel> = { proof: "1", high: "2", low: "3" };
const DEFAULT_IMPACT: Record<PagingLevel, ServiceNowLevel> = { proof: "2", high: "2", low: "3" };
const MAX_SHORT_DESCRIPTION = 160;
const MAX_DESCRIPTION = 4000;

/**
 * `acme` → `https://acme.service-now.com`; a URL is kept as it is, without a trailing slash.
 * @experimental
 */
export function serviceNowBaseUrl(instance: string): string {
  if (/^https?:\/\//i.test(instance)) return instance.replace(/\/+$/, "");
  return `https://${instance}.service-now.com`;
}

/** @experimental */
export class ServiceNowAdapter implements PagingAdapter {
  readonly id = "servicenow";
  private readonly opts: ServiceNowSinkOptions;
  private readonly base: string;
  private readonly table: string;
  private readonly urgency: Record<PagingLevel, ServiceNowLevel>;
  private readonly impact: Record<PagingLevel, ServiceNowLevel>;
  private token: { value: string; until: number } | undefined;

  constructor(options: ServiceNowSinkOptions) {
    if (options.instance === "") throw new Error("ServiceNowSink: an instance is required");
    if (!/^https?:\/\//i.test(options.instance) && !/^[a-z0-9][a-z0-9-]*$/i.test(options.instance)) throw new Error("ServiceNowSink: instance must be an instance name or an http(s) URL");
    const oauth = Boolean(options.clientId);
    if (oauth && !options.clientSecret) throw new Error("ServiceNowSink: client_id needs client_secret");
    if (!oauth && (!options.username || !options.password)) throw new Error("ServiceNowSink: a username and password, or OAuth client credentials, are required");
    const table = options.table ?? "incident";
    if (!/^[a-z0-9_]+$/i.test(table)) throw new Error("ServiceNowSink: table must be a table name");
    this.opts = options;
    this.base = serviceNowBaseUrl(options.instance);
    this.table = table;
    this.urgency = { ...DEFAULT_URGENCY, ...options.urgency };
    this.impact = { ...DEFAULT_IMPACT, ...options.impact };
  }

  async open(group: PagingGroupRef, content: PagingContent): Promise<string | undefined> {
    const existing = await this.find(group.key);
    if (existing !== undefined) {
      await this.note(existing, this.updateText(content));
      return existing;
    }
    const response = await this.call("POST", `/api/now/table/${this.table}`, this.incident(group.key, content));
    expectOk("servicenow", "creating the incident", response);
    const sysId = (parseJson(response.text) as { result?: { sys_id?: unknown } } | undefined)?.result?.sys_id;
    return typeof sysId === "string" ? sysId : undefined;
  }

  async update(group: PagingGroupRef, content: PagingContent): Promise<void> {
    const sysId = group.remoteId ?? (await this.find(group.key));
    if (sysId === undefined) return;
    await this.note(sysId, this.updateText(content));
  }

  async resolve(group: PagingGroupRef, resolution: PagingResolution): Promise<void> {
    const sysId = group.remoteId ?? (await this.find(group.key));
    if (sysId === undefined) return;
    const text = serviceNowText(resolutionText(resolution), MAX_DESCRIPTION);
    const body: Record<string, string> = this.opts.autoClose === true ? { state: "6", close_code: this.opts.closeCode ?? "Resolved by caller", close_notes: text } : { work_notes: text };
    const response = await this.call("PATCH", `/api/now/table/${this.table}/${encodeURIComponent(sysId)}`, body);
    expectOk("servicenow", this.opts.autoClose === true ? "resolving the incident" : "adding a work note", response);
  }

  async suppressed(count: number, windowMs: number, key: string): Promise<void> {
    const text = serviceNowText(suppressedText(count, windowMs), MAX_DESCRIPTION);
    const body: Record<string, string> = { short_description: serviceNowText(text, MAX_SHORT_DESCRIPTION), description: text, correlation_id: key, correlation_display: "HackerPot", urgency: "3", impact: "3", category: this.opts.category ?? "security" };
    this.assign(body);
    const response = await this.call("POST", `/api/now/table/${this.table}`, body);
    expectOk("servicenow", "creating the rate-cap incident", response);
  }

  /** The create body. */
  incident(key: string, content: PagingContent): Record<string, string> {
    const body: Record<string, string> = {
      short_description: serviceNowText(content.title, MAX_SHORT_DESCRIPTION),
      // Escaped line by line, so the newlines between them are ours and none can come from a value.
      description: contentLines(content).map(([label, value]) => `${label}: ${serviceNowText(value)}`).join("\n").slice(0, MAX_DESCRIPTION),
      correlation_id: key,
      correlation_display: "HackerPot",
      urgency: this.urgency[content.level],
      impact: this.impact[content.level],
      category: this.opts.category ?? "security",
    };
    this.assign(body);
    return body;
  }

  private assign(body: Record<string, string>): void {
    if (this.opts.assignmentGroup) body["assignment_group"] = this.opts.assignmentGroup;
    if (this.opts.caller) body["caller_id"] = this.opts.caller;
  }

  private updateText(content: PagingContent): string {
    return serviceNowText(`${content.title}. ${content.count} incident(s) in this group${content.folded > 0 ? `, ${content.folded} folded since the last note` : ""}.`, MAX_DESCRIPTION);
  }

  /** The `sys_id` of the active incident carrying this correlation id, if there is one. */
  private async find(key: string): Promise<string | undefined> {
    const query = new URLSearchParams({ sysparm_query: `correlation_id=${key}^active=true`, sysparm_fields: "sys_id", sysparm_limit: "1" });
    const response = await this.call("GET", `/api/now/table/${this.table}?${query.toString()}`);
    expectOk("servicenow", "looking up the open incident", response);
    const first = (parseJson(response.text) as { result?: Array<{ sys_id?: unknown }> } | undefined)?.result?.[0]?.sys_id;
    return typeof first === "string" ? first : undefined;
  }

  private async note(sysId: string, text: string): Promise<void> {
    const response = await this.call("PATCH", `/api/now/table/${this.table}/${encodeURIComponent(sysId)}`, { work_notes: text });
    expectOk("servicenow", "adding a work note", response);
  }

  private async call(method: "GET" | "POST" | "PATCH", path: string, body?: unknown): Promise<{ status: number; text: string }> {
    const authorization = await this.authorization();
    const response = await pagingRequest(`${this.base}${path}`, { method, headers: { authorization }, body, timeoutMs: this.opts.timeoutMs ?? 10_000, ca: this.opts.ca });
    // An expired or revoked token is fetched again on the next attempt, not reused until it lapses.
    if (response.status === 401) this.token = undefined;
    return response;
  }

  private async authorization(): Promise<string> {
    if (!this.opts.clientId) return `Basic ${Buffer.from(`${this.opts.username}:${this.opts.password}`).toString("base64")}`;
    if (this.token !== undefined && this.token.until > Date.now()) return `Bearer ${this.token.value}`;
    const form = new URLSearchParams({ grant_type: "client_credentials", client_id: this.opts.clientId, client_secret: this.opts.clientSecret ?? "" }).toString();
    const response = await pagingRequest(`${this.base}/oauth_token.do`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: form,
      timeoutMs: this.opts.timeoutMs ?? 10_000,
      ca: this.opts.ca,
    });
    expectOk("servicenow", "the OAuth token request", response);
    const parsed = parseJson(response.text) as { access_token?: unknown; expires_in?: unknown } | undefined;
    if (typeof parsed?.access_token !== "string") throw new Error("servicenow: the OAuth token response carried no access_token");
    const lifetime = typeof parsed.expires_in === "number" ? parsed.expires_in : 1800;
    // Renewed a minute early, so a token never expires between the check and the request.
    this.token = { value: parsed.access_token, until: Date.now() + Math.max(30, lifetime - 60) * 1000 };
    return `Bearer ${this.token.value}`;
  }
}

/**
 * A ServiceNow sink: the shared grouping and bounds, with the Table API on the far side.
 * @experimental
 */
export class ServiceNowSink extends PagingSink {
  constructor(options: ServiceNowSinkOptions) {
    super(new ServiceNowAdapter(options), options);
  }
}
