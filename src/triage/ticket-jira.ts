import { createHash, createHmac } from "node:crypto";
import { expectOk, jiraWikiText, pagingRequest, parseJson, plainText } from "../notify/paging.js";
import type { CaseFile, CaseTicket } from "./cases.js";
import { originMarker, type RemoteSnapshot, safeEqual, type TicketConnector, type TicketRef, type WebhookRequest, type WebhookVerdict, hasOriginMarker, statusFromTable, userFromTable } from "./ticket-sync.js";
import type { TriageComment, TriageStatus } from "./types.js";

/**
 * Jira's half of case ticket sync: one issue per case, Cloud (REST v3, ADF) or Data Center
 * (REST v2, wiki markup).
 *
 * Status goes out as a transition, because Jira has no "set status": the transition is found by
 * the name `outbound` gives for the case status, or failing that by its destination status,
 * whichever the issue's workflow offers now. Status comes in by the status name, through
 * `inbound`. Assignees travel through `users` in both directions (case owner ↔ account id on
 * Cloud, user name on Data Center); an owner or account not in it is left alone and counted.
 *
 * Webhooks are verified two ways, as Jira sends them: a system webhook with a secret signs the
 * body with HMAC-SHA256 in `X-Hub-Signature`; a Connect app sends `Authorization: JWT …` signed
 * HS256 with the shared secret, with the request's query-string hash (`qsh`) in its claims.
 */

/** @experimental */
export interface JiraSyncOptions {
  baseUrl: string;
  deployment?: "cloud" | "datacenter";
  email?: string;
  apiToken?: string;
  pat?: string;
  project: string;
  issueType?: string;
  labels?: readonly string[];
  /** Jira status name → case status. Matched without regard to case. */
  inbound: Readonly<Record<string, TriageStatus>>;
  /** Case status → transition name (or destination status name). */
  outbound: Readonly<Partial<Record<TriageStatus, string>>>;
  /** Case owner → Jira account id (Cloud) or user name (Data Center). */
  users: Readonly<Record<string, string>>;
  /** Copy comments both ways. Default true. */
  comments?: boolean;
  /** `hmac` (X-Hub-Signature) or `jwt` (Authorization: JWT, Connect apps). */
  webhookAuth: "hmac" | "jwt";
  webhookSecret: string;
  timeoutMs?: number;
  ca?: string | Buffer;
  /** `[dashboard] public_url`, for the link in a new issue. */
  dashboardUrl?: string;
}

/** The label a synced issue carries, naming its case: how a webhook for an issue not yet indexed finds it. @experimental */
export function jiraCaseLabel(caseId: string): string {
  return `hackerpot-case-${caseId}`;
}

const MAX_SUMMARY = 250;
const MAX_TEXT = 4000;

/** Text of an ADF document (Cloud) or wiki string (Data Center), flattened to plain text. */
export function jiraBodyText(body: unknown): string {
  if (typeof body === "string") return body;
  const out: string[] = [];
  const walk = (node: unknown, depth: number): void => {
    if (depth > 32 || typeof node !== "object" || node === null) return;
    const n = node as { type?: unknown; text?: unknown; content?: unknown };
    if (n.type === "text" && typeof n.text === "string") out.push(n.text);
    if (n.type === "hardBreak") out.push("\n");
    if (Array.isArray(n.content)) for (const child of n.content.slice(0, 1000)) walk(child, depth + 1);
    if (n.type === "paragraph" || n.type === "heading" || n.type === "listItem") out.push("\n");
  };
  walk(body, 0);
  return out.join("").replace(/\n{3,}/g, "\n\n").trim();
}

/** Jira's `2024-05-01T12:00:00.000+0000` as ISO-8601; undefined when it is not a time. */
export function jiraTime(value: unknown): string | undefined {
  if (typeof value !== "string" && typeof value !== "number") return undefined;
  const text = typeof value === "number" ? value : value.replace(/([+-]\d\d)(\d\d)$/, "$1:$2");
  const at = typeof text === "number" ? text : Date.parse(text);
  return Number.isFinite(at) ? new Date(at).toISOString() : undefined;
}

/** @experimental */
export class JiraTicketConnector implements TicketConnector {
  readonly system = "jira" as const;
  private readonly opts: JiraSyncOptions;
  private readonly cloud: boolean;
  private readonly base: string;
  private readonly api: string;
  private readonly authorization: string;

  constructor(options: JiraSyncOptions) {
    if (!/^https?:\/\//i.test(options.baseUrl)) throw new Error("[cases.sync.jira] base_url must be an http(s) URL");
    if (options.pat) this.authorization = `Bearer ${options.pat}`;
    else if (options.email && options.apiToken) this.authorization = `Basic ${Buffer.from(`${options.email}:${options.apiToken}`).toString("base64")}`;
    else throw new Error("[cases.sync.jira] an email and API token, or a personal access token, are required");
    this.opts = options;
    this.cloud = (options.deployment ?? "cloud") === "cloud";
    this.base = options.baseUrl.replace(/\/+$/, "");
    this.api = `${this.base}/rest/api/${this.cloud ? "3" : "2"}`;
  }

  get comments(): boolean {
    return this.opts.comments !== false;
  }

  urlOf(key: string): string {
    return `${this.base}/browse/${encodeURIComponent(key)}`;
  }

  async open(record: CaseFile, assignee: string | undefined): Promise<TicketRef> {
    const lines = [`HackerPot case ${record.id}: ${record.title}`, `Severity: ${record.severity}`, `Incidents: ${record.incidents.length}`];
    if (this.opts.dashboardUrl) lines.push(`Case: ${this.opts.dashboardUrl.replace(/\/+$/, "")}/#cases?id=${encodeURIComponent(record.id)}`);
    lines.push(originMarker(record.id, "case"));
    const fields: Record<string, unknown> = {
      project: { key: this.opts.project },
      issuetype: { name: this.opts.issueType ?? "Task" },
      summary: plainText(`[HackerPot] ${record.title}`, MAX_SUMMARY),
      description: this.document(lines),
      labels: [...(this.opts.labels ?? []), "hackerpot", jiraCaseLabel(record.id)],
    };
    const user = assignee !== undefined ? this.opts.users[assignee] : undefined;
    if (user !== undefined) fields["assignee"] = this.cloud ? { accountId: user } : { name: user };
    const response = await this.call("POST", "/issue", { fields });
    expectOk("jira", "creating the case issue", response);
    const created = parseJson(response.text) as { id?: unknown; key?: unknown } | undefined;
    if (typeof created?.key !== "string") throw new Error("jira: the create answer carried no issue key");
    return { id: created.key, key: created.key, url: this.urlOf(created.key), comments: [] };
  }

  async lookup(idOrKey: string): Promise<TicketRef> {
    if (!/^[A-Z][A-Z0-9_]*-\d{1,12}$/.test(idOrKey)) throw new Error("a Jira issue key looks like SEC-42");
    const response = await this.call("GET", `/issue/${encodeURIComponent(idOrKey)}?fields=comment`);
    expectOk("jira", "reading the issue", response);
    const issue = parseJson(response.text) as { key?: unknown; fields?: { comment?: { comments?: Array<{ id?: unknown }> } } } | undefined;
    if (typeof issue?.key !== "string") throw new Error("jira: the issue answer carried no key");
    const comments = (issue.fields?.comment?.comments ?? []).map((c) => c.id).filter((id): id is string => typeof id === "string");
    return { id: issue.key, key: issue.key, url: this.urlOf(issue.key), comments };
  }

  async setStatus(ticket: CaseTicket, status: TriageStatus): Promise<boolean> {
    const listed = await this.call("GET", `/issue/${encodeURIComponent(ticket.id)}/transitions`);
    expectOk("jira", "listing transitions", listed);
    const transitions = (parseJson(listed.text) as { transitions?: Array<{ id?: unknown; name?: unknown; to?: { name?: unknown } }> } | undefined)?.transitions ?? [];
    const wanted = this.opts.outbound[status]?.toLowerCase();
    const lower = (value: unknown): string => (typeof value === "string" ? value.toLowerCase() : "");
    const match =
      (wanted !== undefined ? transitions.find((t) => lower(t.name) === wanted) ?? transitions.find((t) => lower(t.to?.name) === wanted) : undefined) ??
      // Without an outbound name: any transition into a status that maps back to this one.
      (wanted === undefined ? transitions.find((t) => typeof t.to?.name === "string" && statusFromTable(this.opts.inbound, t.to.name) === status) : undefined);
    if (match === undefined || typeof match.id !== "string") return false;
    const done = await this.call("POST", `/issue/${encodeURIComponent(ticket.id)}/transitions`, { transition: { id: match.id } });
    expectOk("jira", "running a transition", done);
    return true;
  }

  async setAssignee(ticket: CaseTicket, owner: string | undefined): Promise<boolean> {
    const user = owner === undefined ? null : this.opts.users[owner];
    if (user === undefined) return false;
    const body = this.cloud ? { accountId: user } : { name: user };
    const response = await this.call("PUT", `/issue/${encodeURIComponent(ticket.id)}/assignee`, body);
    expectOk("jira", "assigning the issue", response);
    return true;
  }

  async addComment(ticket: CaseTicket, comment: TriageComment, caseId: string): Promise<string | undefined> {
    const lines = [...comment.text.split("\n").slice(0, 200), `— ${comment.author} in HackerPot ${originMarker(caseId, comment.id)}`];
    const response = await this.call("POST", `/issue/${encodeURIComponent(ticket.id)}/comment`, { body: this.document(lines) });
    expectOk("jira", "adding a comment", response);
    const id = (parseJson(response.text) as { id?: unknown } | undefined)?.id;
    return typeof id === "string" ? id : undefined;
  }

  async poll(tickets: readonly CaseTicket[], sinceMs: number, nowMs: number): Promise<RemoteSnapshot[]> {
    const out: RemoteSnapshot[] = [];
    // Relative minutes, so the window means the same thing whatever time zone the Jira user is in.
    const minutes = Math.max(1, Math.ceil((nowMs - sinceMs) / 60_000) + 1);
    for (let at = 0; at < tickets.length; at += 50) {
      const keys = tickets.slice(at, at + 50).map((t) => t.id).filter((key) => /^[A-Z][A-Z0-9_]*-\d{1,12}$/.test(key));
      if (keys.length === 0) continue;
      const jql = `key in (${keys.join(",")}) AND updated >= "-${minutes}m" ORDER BY updated ASC`;
      const response = await this.call("POST", this.cloud ? "/search/jql" : "/search", { jql, maxResults: 50, fields: ["status", "assignee", "updated", "comment", "labels"] });
      expectOk("jira", "searching for changed issues", response);
      const issues = (parseJson(response.text) as { issues?: unknown[] } | undefined)?.issues ?? [];
      for (const issue of issues.slice(0, 50)) {
        const snapshot = this.snapshot(issue, undefined, undefined);
        if (snapshot !== undefined) out.push(snapshot);
      }
    }
    return out;
  }

  verify(request: WebhookRequest): WebhookVerdict {
    if (this.opts.webhookAuth === "jwt") return this.verifyJwt(request);
    const header = request.headers["x-hub-signature"];
    const presented = typeof header === "string" ? header.replace(/^sha256=/i, "") : "";
    if (presented === "") return { ok: false, reason: "signature" };
    const expected = createHmac("sha256", this.opts.webhookSecret).update(request.rawBody).digest("hex");
    if (!safeEqual(presented.toLowerCase(), expected)) return { ok: false, reason: "signature" };
    const body = parseJson(request.rawBody) as { timestamp?: unknown } | undefined;
    const timestamp = typeof body?.timestamp === "number" ? body.timestamp : undefined;
    const identifier = request.headers["x-atlassian-webhook-identifier"];
    // Jira's own delivery id, or the signature itself: either names this one delivery.
    return { ok: true, timestampMs: timestamp, nonce: typeof identifier === "string" && identifier !== "" ? `id:${identifier}` : `sig:${expected}` };
  }

  private verifyJwt(request: WebhookRequest): WebhookVerdict {
    const header = request.headers["authorization"];
    const token = typeof header === "string" && /^JWT\s+/i.test(header) ? header.replace(/^JWT\s+/i, "").trim() : request.query.get("jwt") ?? "";
    const parts = token.split(".");
    if (parts.length !== 3) return { ok: false, reason: "signature" };
    const [head, payload, signature] = parts as [string, string, string];
    const decoded = parseJson(Buffer.from(head, "base64url").toString("utf8")) as { alg?: unknown } | undefined;
    // HS256 only: `none` and an asymmetric algorithm keyed with the shared secret are refused.
    if (decoded?.alg !== "HS256") return { ok: false, reason: "signature" };
    const expected = createHmac("sha256", this.opts.webhookSecret).update(`${head}.${payload}`).digest("base64url");
    if (!safeEqual(signature, expected)) return { ok: false, reason: "signature" };
    const claims = parseJson(Buffer.from(payload, "base64url").toString("utf8")) as { iat?: unknown; exp?: unknown; qsh?: unknown; jti?: unknown } | undefined;
    if (claims === undefined) return { ok: false, reason: "signature" };
    if (typeof claims.exp === "number" && claims.exp * 1000 < request.nowMs - 60_000) return { ok: false, reason: "stale" };
    if (typeof claims.qsh === "string" && claims.qsh !== "context-qsh" && claims.qsh !== jiraQsh("POST", request.rawPath, request.query)) return { ok: false, reason: "signature" };
    const iat = typeof claims.iat === "number" ? claims.iat * 1000 : undefined;
    return { ok: true, timestampMs: iat, nonce: typeof claims.jti === "string" && claims.jti !== "" ? `jti:${claims.jti}` : `jwt:${createHash("sha256").update(token).digest("hex")}` };
  }

  parseWebhook(body: unknown): RemoteSnapshot | undefined {
    if (typeof body !== "object" || body === null) return undefined;
    const b = body as { issue?: unknown; comment?: unknown; user?: { displayName?: unknown; name?: unknown }; timestamp?: unknown; webhookEvent?: unknown };
    const actor = typeof b.user?.displayName === "string" ? b.user.displayName : typeof b.user?.name === "string" ? b.user.name : "unknown";
    return this.snapshot(b.issue, b.comment, actor, jiraTime(b.timestamp));
  }

  /** An issue (from a search or a webhook) as what the sync compares. */
  private snapshot(value: unknown, comment: unknown, actor: string | undefined, fallbackTime?: string): RemoteSnapshot | undefined {
    if (typeof value !== "object" || value === null) return undefined;
    const issue = value as { key?: unknown; fields?: Record<string, unknown> };
    if (typeof issue.key !== "string") return undefined;
    const fields = issue.fields ?? {};
    const updatedAt = jiraTime(fields["updated"]) ?? jiraTime((comment as { updated?: unknown } | undefined)?.updated) ?? fallbackTime;
    if (updatedAt === undefined) return undefined;
    const snapshot: RemoteSnapshot = { ticketId: issue.key, updatedAt, actor: actor ?? "jira", comments: [], unmapped: [] };
    const labels = Array.isArray(fields["labels"]) ? (fields["labels"] as unknown[]) : [];
    const hint = labels.find((label): label is string => typeof label === "string" && label.startsWith("hackerpot-case-c_"));
    if (hint !== undefined) snapshot.caseHint = hint.slice("hackerpot-case-".length);
    const statusName = (fields["status"] as { name?: unknown } | undefined)?.name;
    if (typeof statusName === "string") {
      const status = statusFromTable(this.opts.inbound, statusName);
      if (status !== undefined) snapshot.status = status;
      else snapshot.unmapped.push("status");
    }
    if ("assignee" in fields) {
      const assignee = fields["assignee"] as { accountId?: unknown; name?: unknown; key?: unknown } | null;
      if (assignee === null) snapshot.owner = null;
      else {
        const value = this.cloud ? assignee?.accountId : (assignee?.name ?? assignee?.key);
        const owner = typeof value === "string" ? userFromTable(this.opts.users, value) : undefined;
        if (owner !== undefined) snapshot.owner = owner;
        else snapshot.unmapped.push("owner");
      }
    }
    if (this.comments) {
      const listed = comment !== undefined ? [comment] : ((fields["comment"] as { comments?: unknown[] } | undefined)?.comments ?? []);
      for (const entry of listed.slice(-100)) {
        if (typeof entry !== "object" || entry === null) continue;
        const c = entry as { id?: unknown; body?: unknown; author?: { displayName?: unknown; name?: unknown }; created?: unknown };
        if (typeof c.id !== "string") continue;
        const text = jiraBodyText(c.body);
        // Our own comment, back from Jira: never copied into the case a second time.
        if (hasOriginMarker(text)) continue;
        const author = typeof c.author?.displayName === "string" ? c.author.displayName : typeof c.author?.name === "string" ? c.author.name : "unknown";
        snapshot.comments.push({ remoteId: c.id, author, text, at: jiraTime(c.created) ?? updatedAt });
      }
    }
    return snapshot;
  }

  private document(lines: readonly string[]): unknown {
    if (!this.cloud) return lines.map((line) => jiraWikiText(line, MAX_TEXT)).join("\n");
    const content = lines.map((line) => plainText(line, MAX_TEXT)).map((text) => (text === "" ? { type: "paragraph", content: [] } : { type: "paragraph", content: [{ type: "text", text }] }));
    return { type: "doc", version: 1, content };
  }

  private call(method: "GET" | "POST" | "PUT", path: string, body?: unknown): Promise<{ status: number; text: string }> {
    return pagingRequest(`${this.api}${path}`, { method, headers: { authorization: this.authorization }, body, timeoutMs: this.opts.timeoutMs ?? 10_000, ca: this.opts.ca });
  }
}

/**
 * The query-string hash a Connect JWT carries: SHA-256 of `METHOD&path&sorted-query`, as
 * Atlassian defines it, with `jwt` itself left out of the query.
 * @experimental
 */
export function jiraQsh(method: string, path: string, query: URLSearchParams): string {
  const params = new Map<string, string[]>();
  for (const [name, value] of query) {
    if (name === "jwt") continue;
    params.set(name, [...(params.get(name) ?? []), value]);
  }
  const encode = (text: string): string => encodeURIComponent(text).replace(/[!'()*]/g, (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`);
  const canonicalQuery = [...params.keys()]
    .sort()
    .map((name) => `${encode(name)}=${(params.get(name) ?? []).map(encode).sort().join(",")}`)
    .join("&");
  const canonicalPath = path === "" ? "/" : path.replace(/\/+$/, "") || "/";
  return createHash("sha256").update(`${method.toUpperCase()}&${canonicalPath}&${canonicalQuery}`).digest("hex");
}
