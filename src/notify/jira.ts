import {
  adfDocument,
  contentLines,
  expectOk,
  jiraWikiText,
  type PagingAdapter,
  type PagingContent,
  type PagingGroupRef,
  type PagingLevel,
  type PagingResolution,
  PagingSink,
  type PagingSinkOptions,
  pagingRequest,
  parseJson,
  plainText,
  resolutionText,
  suppressedText,
} from "./paging.js";

/**
 * Jira issues, Cloud or Data Center.
 *
 * One issue per group, labelled with the group's dedup key. Before creating, the sink searches
 * for an unresolved issue carrying that label, once per group: the group remembers the issue key
 * it found or made, which is the cache that keeps this from querying Jira per incident. A
 * restart here finds the open issue and comments on it rather than filing a duplicate.
 * Follow-ups are comments, at most `maxUpdates` per `updateWindowMs`; a quiet group gets a
 * comment and the issue stays open unless `autoClose` names a transition to run.
 *
 * Cloud speaks REST v3 with Atlassian Document Format, where text nodes are inert by
 * construction. Data Center speaks REST v2 with wiki markup, where every character the renderer
 * acts on is escaped, so a path quoting `[~admin]` or `{html}` is shown, never rendered.
 */

/** @experimental */
export type JiraDeployment = "cloud" | "datacenter";

/** @experimental */
export interface JiraSinkOptions extends PagingSinkOptions {
  /** The site, e.g. `https://acme.atlassian.net` or `https://jira.example.com`. */
  baseUrl: string;
  /** Default `cloud`: REST v3 and ADF. `datacenter`: REST v2 and wiki markup. */
  deployment?: JiraDeployment;
  /** Basic auth: an Atlassian account email (Cloud) or a user name (Data Center), with `apiToken`. */
  email?: string;
  apiToken?: string;
  /** A Data Center personal access token, sent as a bearer token. Used instead of basic auth when set. */
  pat?: string;
  /** The project key. */
  project: string;
  /** Default `Task`. */
  issueType?: string;
  /** Labels on every issue, beside `hackerpot` and the group key. */
  labels?: readonly string[];
  /** Priority name per level. Empty leaves priority to the project's default. */
  priority?: Partial<Record<PagingLevel, string>>;
  /** Extra fields: field id → template with `{source}`, `{detectors}`, `{score}`, `{total_score}`, `{level}`, `{sensor}`, `{site}`, `{incident}`, `{link}`, `{group}`. */
  fields?: Record<string, string>;
  /** Run the transition named in `closeTransition` after `resolveAfterMs`. Default false. */
  autoClose?: boolean;
  /** Default `Done`. */
  closeTransition?: string;
  /** PEM CA bundle, for Data Center behind a private CA. */
  ca?: string | Buffer;
}

const LABEL = /^[^\s]{1,255}$/;
/** @experimental */
export const JIRA_FIELD_ID = /^(customfield_\d{1,12}|[a-z][a-zA-Z0-9_]{0,63})$/;
/** @experimental */
export const JIRA_PROJECT_KEY = /^[A-Z][A-Z0-9_]{0,254}$/;
const MAX_SUMMARY = 250;
const MAX_FIELD_VALUE = 1000;

/** @experimental */
export class JiraAdapter implements PagingAdapter {
  readonly id = "jira";
  private readonly opts: JiraSinkOptions;
  private readonly base: string;
  private readonly api: string;
  private readonly cloud: boolean;
  private readonly authorization: string;

  constructor(options: JiraSinkOptions) {
    if (!/^https?:\/\//i.test(options.baseUrl)) throw new Error("JiraSink: base_url must be an http(s) URL");
    if (!JIRA_PROJECT_KEY.test(options.project)) throw new Error("JiraSink: project must be a project key such as SEC");
    if (options.pat) this.authorization = `Bearer ${options.pat}`;
    else if (options.email && options.apiToken) this.authorization = `Basic ${Buffer.from(`${options.email}:${options.apiToken}`).toString("base64")}`;
    else throw new Error("JiraSink: an email and API token, or a personal access token, are required");
    for (const label of options.labels ?? []) if (!LABEL.test(label)) throw new Error(`JiraSink: label "${label}" contains whitespace`);
    for (const field of Object.keys(options.fields ?? {})) if (!JIRA_FIELD_ID.test(field)) throw new Error(`JiraSink: "${field}" is not a field id`);
    this.opts = options;
    this.cloud = (options.deployment ?? "cloud") === "cloud";
    this.base = options.baseUrl.replace(/\/+$/, "");
    this.api = `${this.base}/rest/api/${this.cloud ? "3" : "2"}`;
  }

  async open(group: PagingGroupRef, content: PagingContent): Promise<string | undefined> {
    const existing = await this.find(group.key);
    if (existing !== undefined) {
      await this.comment(existing, [this.updateLine(content)]);
      return existing;
    }
    const response = await this.call("POST", "/issue", { fields: this.fields(group.key, content) });
    expectOk("jira", "creating the issue", response);
    const key = (parseJson(response.text) as { key?: unknown } | undefined)?.key;
    return typeof key === "string" ? key : undefined;
  }

  async update(group: PagingGroupRef, content: PagingContent): Promise<void> {
    const issue = group.remoteId ?? (await this.find(group.key));
    if (issue === undefined) return;
    await this.comment(issue, [this.updateLine(content)]);
  }

  async resolve(group: PagingGroupRef, resolution: PagingResolution): Promise<void> {
    const issue = group.remoteId ?? (await this.find(group.key));
    if (issue === undefined) return;
    await this.comment(issue, [resolutionText(resolution)]);
    if (this.opts.autoClose !== true) return;
    const wanted = (this.opts.closeTransition ?? "Done").toLowerCase();
    const listed = await this.call("GET", `/issue/${encodeURIComponent(issue)}/transitions`);
    expectOk("jira", "listing transitions", listed);
    const transitions = (parseJson(listed.text) as { transitions?: Array<{ id?: unknown; name?: unknown }> } | undefined)?.transitions ?? [];
    const match = transitions.find((transition) => typeof transition.name === "string" && transition.name.toLowerCase() === wanted);
    if (match === undefined || typeof match.id !== "string") throw new Error(`jira: ${issue} offers no transition named "${this.opts.closeTransition ?? "Done"}"`);
    const done = await this.call("POST", `/issue/${encodeURIComponent(issue)}/transitions`, { transition: { id: match.id } });
    expectOk("jira", "running the close transition", done);
  }

  async suppressed(count: number, windowMs: number, key: string): Promise<void> {
    const text = suppressedText(count, windowMs);
    const fields: Record<string, unknown> = {
      project: { key: this.opts.project },
      issuetype: { name: this.opts.issueType ?? "Task" },
      summary: plainText(text, MAX_SUMMARY),
      description: this.cloud ? adfDocument([text]) : jiraWikiText(text, 4000),
      labels: [...(this.opts.labels ?? []), "hackerpot", key],
    };
    const response = await this.call("POST", "/issue", { fields });
    expectOk("jira", "creating the rate-cap issue", response);
  }

  /** The create body's `fields`. */
  fields(key: string, content: PagingContent): Record<string, unknown> {
    const lines = contentLines(content);
    const fields: Record<string, unknown> = {
      project: { key: this.opts.project },
      issuetype: { name: this.opts.issueType ?? "Task" },
      summary: plainText(content.title, MAX_SUMMARY),
      description: this.cloud ? adfDocument(lines.map(([label, value]) => `${label}: ${value}`)) : lines.map(([label, value]) => `*${label}:* ${jiraWikiText(value)}`).join("\n"),
      labels: [...(this.opts.labels ?? []), "hackerpot", key],
    };
    const priority = this.opts.priority?.[content.level];
    if (priority) fields["priority"] = { name: priority };
    for (const [field, template] of Object.entries(this.opts.fields ?? {})) fields[field] = this.fill(template, key, content);
    return fields;
  }

  /** A field template filled in, each value escaped for the deployment's format. */
  private fill(template: string, key: string, content: PagingContent): string {
    const values: Record<string, string> = {
      source: content.source,
      detectors: content.detectors.join(", "),
      score: String(content.score),
      total_score: String(content.totalScore),
      level: content.level,
      sensor: content.sensor ?? "",
      site: content.site ?? "",
      incident: content.incidentId,
      link: content.link ?? "",
      group: key,
    };
    const escaped = (value: string): string => (this.cloud ? plainText(value, MAX_FIELD_VALUE) : jiraWikiText(value, MAX_FIELD_VALUE));
    return template.replace(/\{([a-z_]+)\}/g, (whole, name: string) => (values[name] === undefined ? whole : escaped(values[name]))).slice(0, MAX_FIELD_VALUE);
  }

  private updateLine(content: PagingContent): string {
    return `${content.title}. ${content.count} incident(s) in this group${content.folded > 0 ? `, ${content.folded} folded since the last comment` : ""}.`;
  }

  /** The unresolved issue carrying this group's label, if there is one. */
  private async find(key: string): Promise<string | undefined> {
    const jql = `project = "${this.opts.project}" AND labels = "${key}" AND statusCategory != Done ORDER BY created DESC`;
    const response = await this.call("POST", this.cloud ? "/search/jql" : "/search", { jql, maxResults: 1, fields: ["key"] });
    expectOk("jira", "searching for the open issue", response);
    const first = (parseJson(response.text) as { issues?: Array<{ key?: unknown }> } | undefined)?.issues?.[0]?.key;
    return typeof first === "string" ? first : undefined;
  }

  private async comment(issue: string, paragraphs: string[]): Promise<void> {
    const body = this.cloud ? adfDocument(paragraphs) : paragraphs.map((text) => jiraWikiText(text, 4000)).join("\n");
    const response = await this.call("POST", `/issue/${encodeURIComponent(issue)}/comment`, { body });
    expectOk("jira", "adding a comment", response);
  }

  private call(method: "GET" | "POST", path: string, body?: unknown): Promise<{ status: number; text: string }> {
    return pagingRequest(`${this.api}${path}`, { method, headers: { authorization: this.authorization }, body, timeoutMs: this.opts.timeoutMs ?? 10_000, ca: this.opts.ca });
  }
}

/**
 * A Jira sink: the shared grouping and bounds, with the Jira REST API on the far side.
 * @experimental
 */
export class JiraSink extends PagingSink {
  constructor(options: JiraSinkOptions) {
    super(new JiraAdapter(options), options);
  }
}
