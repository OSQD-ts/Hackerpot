import { createHash, createHmac } from "node:crypto";
import { expectOk, pagingRequest, parseJson, serviceNowText } from "../notify/paging.js";
import { serviceNowBaseUrl } from "../notify/servicenow.js";
import type { CaseFile, CaseSeverity, CaseTicket } from "./cases.js";
import { hasOriginMarker, originMarker, type RemoteSnapshot, safeEqual, type TicketConnector, type TicketRef, type WebhookRequest, type WebhookVerdict, statusFromTable, userFromTable } from "./ticket-sync.js";
import type { TriageComment, TriageStatus } from "./types.js";

/**
 * ServiceNow's half of case ticket sync: one incident per case through the Table API.
 *
 * Status travels as the `state` code (`outbound`: case status → code; `inbound`: code → case
 * status), with `close_code` and `close_notes` sent alongside a resolving code, because the
 * incident table refuses a resolve without them. Assignees travel through `users` (case owner ↔
 * `sys_user` sys_id or user name). Comments go to `work_notes` (or `comments`, the customer-
 * visible journal), and come back from the journal table when polling.
 *
 * Inbound: an outbound REST message the instance sends from a business rule on the incident
 * table, with the shared secret in `X-Hackerpot-Secret` (or an HMAC of the timestamp and body in
 * `X-Hackerpot-Signature`), the send time in `X-Hackerpot-Timestamp`, and the JSON body
 * documented in docs/operations/cases.md#ticket-sync.
 */

/** @experimental */
export interface ServiceNowSyncOptions {
  instance: string;
  username?: string;
  password?: string;
  clientId?: string;
  clientSecret?: string;
  table?: string;
  /** `sys_id` or name; set on a new incident. */
  assignmentGroup?: string;
  category?: string;
  /** State code → case status. */
  inbound: Readonly<Record<string, TriageStatus>>;
  /** Case status → state code. */
  outbound: Readonly<Partial<Record<TriageStatus, string>>>;
  /** Case owner → `sys_user` sys_id or user name. */
  users: Readonly<Record<string, string>>;
  /** Journal field comments go to and come from. Default `work_notes`. */
  commentField?: "work_notes" | "comments";
  comments?: boolean;
  /** `close_code` sent with a resolving state. Default "Resolved by caller". */
  closeCode?: string;
  /** State codes that need `close_code` and `close_notes`. Default 6 and 7. */
  closingStates?: readonly string[];
  webhookSecret: string;
  timeoutMs?: number;
  ca?: string | Buffer;
  dashboardUrl?: string;
}

const URGENCY: Record<CaseSeverity, string> = { critical: "1", high: "2", medium: "2", low: "3" };
const IMPACT: Record<CaseSeverity, string> = { critical: "1", high: "2", medium: "3", low: "3" };
const SYS_ID = /^[0-9a-f]{32}$/;
const MAX_TEXT = 4000;

/** The correlation id a synced incident carries, naming its case. @experimental */
export function serviceNowCaseCorrelation(caseId: string): string {
  return `hackerpot-case-${caseId}`;
}

/** ServiceNow's `2024-05-01 12:00:00` (UTC through the Table API) as ISO-8601. */
export function serviceNowTime(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const text = /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(value) ? `${value.replace(" ", "T")}Z` : value;
  const at = Date.parse(text);
  return Number.isFinite(at) ? new Date(at).toISOString() : undefined;
}

/** A reference field as the Table API answers it: a string, or `{ value, link }`. */
function referenceValue(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  if (typeof value === "object" && value !== null && typeof (value as { value?: unknown }).value === "string") return (value as { value: string }).value;
  return undefined;
}

/** @experimental */
export class ServiceNowTicketConnector implements TicketConnector {
  readonly system = "servicenow" as const;
  private readonly opts: ServiceNowSyncOptions;
  private readonly base: string;
  private readonly table: string;
  private token: { value: string; until: number } | undefined;

  constructor(options: ServiceNowSyncOptions) {
    if (options.instance === "" || (!/^https?:\/\//i.test(options.instance) && !/^[a-z0-9][a-z0-9-]*$/i.test(options.instance))) throw new Error("[cases.sync.servicenow] instance must be an instance name or an http(s) URL");
    if (!options.clientId && (!options.username || !options.password)) throw new Error("[cases.sync.servicenow] a username and password, or OAuth client credentials, are required");
    const table = options.table ?? "incident";
    if (!/^[a-z0-9_]+$/i.test(table)) throw new Error("[cases.sync.servicenow] table must be a table name");
    this.opts = options;
    this.base = serviceNowBaseUrl(options.instance);
    this.table = table;
  }

  get comments(): boolean {
    return this.opts.comments !== false;
  }

  urlOf(sysId: string): string {
    return `${this.base}/nav_to.do?uri=${encodeURIComponent(`${this.table}.do?sys_id=${sysId}`)}`;
  }

  async open(record: CaseFile, assignee: string | undefined): Promise<TicketRef> {
    const lines = [`HackerPot case ${record.id}: ${record.title}`, `Severity: ${record.severity}`, `Incidents: ${record.incidents.length}`];
    if (this.opts.dashboardUrl) lines.push(`Case: ${this.opts.dashboardUrl.replace(/\/+$/, "")}/#cases?id=${encodeURIComponent(record.id)}`);
    lines.push(originMarker(record.id, "case"));
    const body: Record<string, string> = {
      short_description: serviceNowText(`[HackerPot] ${record.title}`, 160),
      description: lines.map((line) => serviceNowText(line, MAX_TEXT)).join("\n"),
      correlation_id: serviceNowCaseCorrelation(record.id),
      correlation_display: "HackerPot",
      category: this.opts.category ?? "security",
      urgency: URGENCY[record.severity],
      impact: IMPACT[record.severity],
    };
    if (this.opts.assignmentGroup) body["assignment_group"] = this.opts.assignmentGroup;
    const user = assignee !== undefined ? this.opts.users[assignee] : undefined;
    if (user !== undefined) body["assigned_to"] = user;
    const response = await this.call("POST", `/api/now/table/${this.table}`, body);
    expectOk("servicenow", "creating the case incident", response);
    const result = (parseJson(response.text) as { result?: { sys_id?: unknown; number?: unknown } } | undefined)?.result;
    if (typeof result?.sys_id !== "string") throw new Error("servicenow: the create answer carried no sys_id");
    return { id: result.sys_id, key: typeof result.number === "string" ? result.number : result.sys_id, url: this.urlOf(result.sys_id), comments: [] };
  }

  async lookup(idOrNumber: string): Promise<TicketRef> {
    const query = SYS_ID.test(idOrNumber) ? `sys_id=${idOrNumber}` : /^[A-Z]{2,8}\d{4,12}$/.test(idOrNumber) ? `number=${idOrNumber}` : undefined;
    if (query === undefined) throw new Error("a ServiceNow record is a 32-hex sys_id or a number such as INC0010042");
    const params = new URLSearchParams({ sysparm_query: query, sysparm_fields: "sys_id,number", sysparm_limit: "1" });
    const response = await this.call("GET", `/api/now/table/${this.table}?${params.toString()}`);
    expectOk("servicenow", "reading the incident", response);
    const first = (parseJson(response.text) as { result?: Array<{ sys_id?: unknown; number?: unknown }> } | undefined)?.result?.[0];
    if (typeof first?.sys_id !== "string") throw new Error(`servicenow: no ${this.table} record ${idOrNumber}`);
    const journal = await this.journal([first.sys_id], undefined);
    return { id: first.sys_id, key: typeof first.number === "string" ? first.number : first.sys_id, url: this.urlOf(first.sys_id), comments: journal.map((entry) => entry.remoteId) };
  }

  async setStatus(ticket: CaseTicket, status: TriageStatus, caseId: string): Promise<boolean> {
    const state = this.opts.outbound[status];
    if (state === undefined) return false;
    const body: Record<string, string> = { state };
    if ((this.opts.closingStates ?? ["6", "7"]).includes(state)) {
      body["close_code"] = this.opts.closeCode ?? "Resolved by caller";
      body["close_notes"] = serviceNowText(`Closed in HackerPot as ${status}. ${originMarker(caseId, "status")}`, MAX_TEXT);
    }
    await this.patch(ticket.id, body, "setting the state");
    return true;
  }

  async setAssignee(ticket: CaseTicket, owner: string | undefined): Promise<boolean> {
    const user = owner === undefined ? "" : this.opts.users[owner];
    if (user === undefined) return false;
    await this.patch(ticket.id, { assigned_to: user }, "assigning the incident");
    return true;
  }

  async addComment(ticket: CaseTicket, comment: TriageComment, caseId: string): Promise<string | undefined> {
    const lines = [...comment.text.split("\n").slice(0, 200), `— ${comment.author} in HackerPot ${originMarker(caseId, comment.id)}`];
    // Escaped line by line, so every newline is ours.
    await this.patch(ticket.id, { [this.opts.commentField ?? "work_notes"]: lines.map((line) => serviceNowText(line, MAX_TEXT)).join("\n") }, "adding a journal entry");
    // The Table API does not answer the journal entry's id; the marker keeps it from coming back.
    return undefined;
  }

  async poll(tickets: readonly CaseTicket[], sinceMs: number, nowMs: number): Promise<RemoteSnapshot[]> {
    const minutes = Math.max(1, Math.ceil((nowMs - sinceMs) / 60_000) + 1);
    const out: RemoteSnapshot[] = [];
    for (let at = 0; at < tickets.length; at += 50) {
      const ids = tickets
        .slice(at, at + 50)
        .map((t) => t.id)
        .filter((id) => SYS_ID.test(id));
      if (ids.length === 0) continue;
      // gs.minutesAgoStart is computed on the instance, in UTC: no time zone on this side to get wrong.
      const params = new URLSearchParams({
        sysparm_query: `sys_idIN${ids.join(",")}^sys_updated_on>=javascript:gs.minutesAgoStart(${minutes})`,
        sysparm_fields: "sys_id,number,state,assigned_to,sys_updated_on,sys_updated_by",
        sysparm_exclude_reference_link: "true",
        sysparm_limit: "50",
      });
      const response = await this.call("GET", `/api/now/table/${this.table}?${params.toString()}`);
      expectOk("servicenow", "reading changed incidents", response);
      const records = (parseJson(response.text) as { result?: unknown[] } | undefined)?.result ?? [];
      const journal = this.comments ? await this.journal(ids, minutes) : [];
      for (const value of records.slice(0, 50)) {
        const snapshot = this.snapshot(value);
        if (snapshot === undefined) continue;
        snapshot.comments = journal.filter((entry) => entry.ticketId === snapshot.ticketId);
        out.push(snapshot);
      }
    }
    return out;
  }

  /** Journal entries (work notes or comments) on these records, newest window only when `minutes` is given. */
  private async journal(ids: readonly string[], minutes: number | undefined): Promise<Array<RemoteSnapshot["comments"][number] & { ticketId: string }>> {
    const field = this.opts.commentField ?? "work_notes";
    const params = new URLSearchParams({
      sysparm_query: `element_idIN${ids.join(",")}^element=${field}${minutes !== undefined ? `^sys_created_on>=javascript:gs.minutesAgoStart(${minutes})` : ""}^ORDERBYsys_created_on`,
      sysparm_fields: "sys_id,element_id,value,sys_created_on,sys_created_by",
      sysparm_limit: "500",
    });
    const response = await this.call("GET", `/api/now/table/sys_journal_field?${params.toString()}`);
    expectOk("servicenow", "reading the journal", response);
    const out: Array<RemoteSnapshot["comments"][number] & { ticketId: string }> = [];
    for (const entry of ((parseJson(response.text) as { result?: unknown[] } | undefined)?.result ?? []).slice(0, 500)) {
      const e = entry as { sys_id?: unknown; element_id?: unknown; value?: unknown; sys_created_on?: unknown; sys_created_by?: unknown };
      if (typeof e.sys_id !== "string" || typeof e.element_id !== "string" || typeof e.value !== "string") continue;
      if (hasOriginMarker(e.value)) continue;
      out.push({ ticketId: e.element_id, remoteId: e.sys_id, author: typeof e.sys_created_by === "string" ? e.sys_created_by : "unknown", text: e.value, at: serviceNowTime(e.sys_created_on) ?? new Date().toISOString() });
    }
    return out;
  }

  verify(request: WebhookRequest): WebhookVerdict {
    const timestampHeader = request.headers["x-hackerpot-timestamp"];
    const seconds = typeof timestampHeader === "string" && /^\d{9,11}$/.test(timestampHeader) ? Number(timestampHeader) : undefined;
    const signature = request.headers["x-hackerpot-signature"];
    const secret = request.headers["x-hackerpot-secret"];
    if (typeof signature === "string" && signature !== "") {
      if (seconds === undefined) return { ok: false, reason: "stale" };
      const expected = createHmac("sha256", this.opts.webhookSecret).update(`${seconds}.${request.rawBody}`).digest("hex");
      if (!safeEqual(signature.replace(/^sha256=/i, "").toLowerCase(), expected)) return { ok: false, reason: "signature" };
    } else if (typeof secret !== "string" || !safeEqual(secret, this.opts.webhookSecret)) {
      return { ok: false, reason: "signature" };
    }
    const nonceHeader = request.headers["x-hackerpot-nonce"];
    const nonce = typeof nonceHeader === "string" && nonceHeader !== "" ? `nonce:${nonceHeader.slice(0, 128)}` : `body:${createHash("sha256").update(`${seconds ?? ""}.${request.rawBody}`).digest("hex")}`;
    return { ok: true, timestampMs: seconds !== undefined ? seconds * 1000 : undefined, nonce };
  }

  parseWebhook(body: unknown): RemoteSnapshot | undefined {
    const snapshot = this.snapshot(body);
    if (snapshot === undefined) return undefined;
    const b = body as { comment?: unknown; correlation_id?: unknown };
    if (typeof b.correlation_id === "string" && b.correlation_id.startsWith("hackerpot-case-c_")) snapshot.caseHint = b.correlation_id.slice("hackerpot-case-".length);
    if (this.comments && typeof b.comment === "object" && b.comment !== null) {
      const c = b.comment as { sys_id?: unknown; value?: unknown; sys_created_by?: unknown; sys_created_on?: unknown };
      if (typeof c.sys_id === "string" && typeof c.value === "string" && !hasOriginMarker(c.value)) {
        snapshot.comments.push({ remoteId: c.sys_id, author: typeof c.sys_created_by === "string" ? c.sys_created_by : snapshot.actor, text: c.value, at: serviceNowTime(c.sys_created_on) ?? snapshot.updatedAt });
      }
    }
    return snapshot;
  }

  private snapshot(value: unknown): RemoteSnapshot | undefined {
    if (typeof value !== "object" || value === null) return undefined;
    const v = value as Record<string, unknown>;
    if (typeof v["sys_id"] !== "string" || !SYS_ID.test(v["sys_id"])) return undefined;
    const updatedAt = serviceNowTime(v["sys_updated_on"]);
    if (updatedAt === undefined) return undefined;
    const snapshot: RemoteSnapshot = { ticketId: v["sys_id"], updatedAt, actor: typeof v["sys_updated_by"] === "string" ? v["sys_updated_by"] : "servicenow", comments: [], unmapped: [] };
    const state = referenceValue(v["state"]);
    if (state !== undefined) {
      const status = statusFromTable(this.opts.inbound, state);
      if (status !== undefined) snapshot.status = status;
      else snapshot.unmapped.push("status");
    }
    if ("assigned_to" in v) {
      const assigned = referenceValue(v["assigned_to"]);
      if (assigned === undefined || assigned === "") snapshot.owner = null;
      else {
        const owner = userFromTable(this.opts.users, assigned);
        if (owner !== undefined) snapshot.owner = owner;
        else snapshot.unmapped.push("owner");
      }
    }
    return snapshot;
  }

  private async patch(sysId: string, body: Record<string, string>, what: string): Promise<void> {
    if (!SYS_ID.test(sysId)) throw new Error("servicenow: not a sys_id");
    const response = await this.call("PATCH", `/api/now/table/${this.table}/${sysId}`, body);
    expectOk("servicenow", what, response);
  }

  private async call(method: "GET" | "POST" | "PATCH", path: string, body?: unknown): Promise<{ status: number; text: string }> {
    const authorization = await this.authorization();
    const response = await pagingRequest(`${this.base}${path}`, { method, headers: { authorization }, body, timeoutMs: this.opts.timeoutMs ?? 10_000, ca: this.opts.ca });
    if (response.status === 401) this.token = undefined;
    return response;
  }

  private async authorization(): Promise<string> {
    if (!this.opts.clientId) return `Basic ${Buffer.from(`${this.opts.username}:${this.opts.password}`).toString("base64")}`;
    if (this.token !== undefined && this.token.until > Date.now()) return `Bearer ${this.token.value}`;
    const form = new URLSearchParams({ grant_type: "client_credentials", client_id: this.opts.clientId, client_secret: this.opts.clientSecret ?? "" }).toString();
    const response = await pagingRequest(`${this.base}/oauth_token.do`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form, timeoutMs: this.opts.timeoutMs ?? 10_000, ca: this.opts.ca });
    expectOk("servicenow", "the OAuth token request", response);
    const parsed = parseJson(response.text) as { access_token?: unknown; expires_in?: unknown } | undefined;
    if (typeof parsed?.access_token !== "string") throw new Error("servicenow: the OAuth token response carried no access_token");
    const lifetime = typeof parsed.expires_in === "number" ? parsed.expires_in : 1800;
    this.token = { value: parsed.access_token, until: Date.now() + Math.max(30, lifetime - 60) * 1000 };
    return `Bearer ${this.token.value}`;
  }
}
