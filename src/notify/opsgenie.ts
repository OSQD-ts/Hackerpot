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
  plainText,
  resolutionText,
  suppressedText,
} from "./paging.js";

/**
 * Opsgenie through the Alert API.
 *
 * One alert per group, its `alias` the group's dedup key, so Opsgenie folds a repeat into the
 * open alert (raising its count) even after a restart here. Follow-ups are notes on the alias;
 * a group quiet for `resolveAfterMs` closes its alert.
 */

/** @experimental */
export type OpsgeniePriority = "P1" | "P2" | "P3" | "P4" | "P5";
/** @experimental */
export type OpsgenieRegion = "us" | "eu";

/** @experimental */
export interface OpsgenieResponder {
  type: "team" | "user" | "escalation" | "schedule";
  /** A team, escalation or schedule name, or a user's username. */
  name: string;
}

/** @experimental */
export interface OpsgenieSinkOptions extends PagingSinkOptions {
  /** An API integration key. Sent as `Authorization: GenieKey <key>`. */
  apiKey: string;
  /** Which Opsgenie instance. Default `us`. */
  region?: OpsgenieRegion;
  /** Overrides the region's API base URL. */
  url?: string;
  /** Who is notified. Empty leaves it to the integration's own routing. */
  responders?: readonly OpsgenieResponder[];
  /** Tags on every alert. */
  tags?: readonly string[];
  /** Priority per level. Default proof `P1`, high `P2`, low `P3`. */
  priority?: Partial<Record<PagingLevel, OpsgeniePriority>>;
  /** PEM CA bundle, for a proxy in front of Opsgenie. */
  ca?: string | Buffer;
}

/** @experimental */
export const OPSGENIE_URLS: Record<OpsgenieRegion, string> = { us: "https://api.opsgenie.com", eu: "https://api.eu.opsgenie.com" };
const DEFAULT_PRIORITY: Record<PagingLevel, OpsgeniePriority> = { proof: "P1", high: "P2", low: "P3" };
/** Opsgenie's own ceilings. */
const MAX_MESSAGE = 130;
const MAX_DESCRIPTION = 15_000;
const MAX_NOTE = 25_000;

/**
 * `team:SecOps`, `user:a@example.com`, `escalation:Night`, `schedule:Primary` → a responder.
 * @experimental
 */
export function parseOpsgenieResponder(spec: string): OpsgenieResponder | undefined {
  const match = /^(team|user|escalation|schedule):(.+)$/.exec(spec.trim());
  if (!match || match[2]!.trim() === "") return undefined;
  return { type: match[1] as OpsgenieResponder["type"], name: match[2]!.trim() };
}

/** @experimental */
export class OpsgenieAdapter implements PagingAdapter {
  readonly id = "opsgenie";
  private readonly opts: OpsgenieSinkOptions;
  private readonly base: string;
  private readonly priority: Record<PagingLevel, OpsgeniePriority>;

  constructor(options: OpsgenieSinkOptions) {
    if (options.apiKey === "") throw new Error("OpsgenieSink: an API key is required");
    const base = (options.url ?? OPSGENIE_URLS[options.region ?? "us"]).replace(/\/+$/, "");
    if (!/^https?:\/\//i.test(base)) throw new Error("OpsgenieSink: url must be an http(s) URL");
    this.opts = options;
    this.base = base;
    this.priority = { ...DEFAULT_PRIORITY, ...options.priority };
  }

  async open(group: PagingGroupRef, content: PagingContent): Promise<undefined> {
    await this.request("/v2/alerts", this.alert(group.key, content), "creating the alert");
    return undefined;
  }

  async update(group: PagingGroupRef, content: PagingContent): Promise<void> {
    const note = plainText(`${content.title}. ${content.count} incident(s) so far${content.folded > 0 ? `, ${content.folded} folded since the last note` : ""}.`, MAX_NOTE);
    await this.request(`/v2/alerts/${encodeURIComponent(group.key)}/notes?identifierType=alias`, { note, source: "HackerPot" }, "adding a note");
  }

  async resolve(group: PagingGroupRef, resolution: PagingResolution): Promise<void> {
    await this.request(`/v2/alerts/${encodeURIComponent(group.key)}/close?identifierType=alias`, { source: "HackerPot", note: resolutionText(resolution) }, "closing the alert");
  }

  async suppressed(count: number, windowMs: number, key: string): Promise<void> {
    const body: Record<string, unknown> = { message: plainText(suppressedText(count, windowMs), MAX_MESSAGE), alias: key, source: "HackerPot", priority: "P3", tags: [...(this.opts.tags ?? []), "rate-cap"], details: { suppressed: String(count) } };
    if (this.opts.responders && this.opts.responders.length > 0) body["responders"] = this.responders();
    await this.request("/v2/alerts", body, "creating the rate-cap alert");
  }

  /** The create-alert body. JSON escapes; plainText strips what a renderer might act on. */
  alert(alias: string, content: PagingContent): Record<string, unknown> {
    const details: Record<string, string> = {};
    for (const [label, value] of contentLines(content)) {
      if (details[label] === undefined) details[label] = plainText(value, 8000);
    }
    const body: Record<string, unknown> = {
      message: plainText(content.title, MAX_MESSAGE),
      alias,
      description: plainText(contentLines(content).map(([label, value]) => `${label}: ${value}`).join(" | "), MAX_DESCRIPTION),
      source: "HackerPot",
      entity: content.source,
      priority: this.priority[content.level],
      tags: [...(this.opts.tags ?? []), ...(content.proven ? ["proof"] : [])],
      details,
    };
    if (this.opts.responders && this.opts.responders.length > 0) body["responders"] = this.responders();
    return body;
  }

  /** Opsgenie names a user responder by `username`; a team, escalation or schedule by `name`. */
  private responders(): Array<Record<string, string>> {
    return (this.opts.responders ?? []).map((responder) => (responder.type === "user" ? { type: "user", username: responder.name } : { type: responder.type, name: responder.name }));
  }

  private async request(path: string, body: Record<string, unknown>, what: string): Promise<void> {
    const response = await pagingRequest(`${this.base}${path}`, {
      method: "POST",
      headers: { authorization: `GenieKey ${this.opts.apiKey}` },
      body,
      timeoutMs: this.opts.timeoutMs ?? 10_000,
      ca: this.opts.ca,
    });
    expectOk("opsgenie", what, response);
  }
}

/**
 * An Opsgenie sink: the shared grouping and bounds, with the Alert API on the far side.
 * @experimental
 */
export class OpsgenieSink extends PagingSink {
  constructor(options: OpsgenieSinkOptions) {
    super(new OpsgenieAdapter(options), options);
  }
}
